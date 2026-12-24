"""Harness for docker/demo-entrypoint.sh: runs the real script in a private PID
namespace with a stub ``python`` on PATH.

Past starting its two processes, the entrypoint's one job is to stop the app
(PID 1) when the mock ES dies, so the platform restarts the whole container
instead of serving empty grids. That only shows up with a real PID 1, so the
script runs under ``unshare --pid``; where an unprivileged pid namespace is not
available the runtime test skips rather than let ``kill 1`` reach the real init,
and the static pin below still holds the line.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
ENTRYPOINT = REPO / "docker" / "demo-entrypoint.sh"

# User + pid + mount namespaces, forked so the script is PID 1 of the new
# namespace; --kill-child tears the namespace down if the harness times out
# and kills unshare, so a failing run leaves no stray sleeper behind.
UNSHARE = ["unshare", "-Urpf", "--mount-proc", "--kill-child"]


def _pid_namespace_available() -> bool:
    if shutil.which("unshare") is None:
        return False
    try:
        probe = subprocess.run([*UNSHARE, "true"], capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0


needs_pid_namespace = pytest.mark.skipif(
    not _pid_namespace_available(),
    reason="unprivileged pid namespaces are not available here (unshare -Urpf failed)",
)


def _stub_python(stubbin: Path) -> None:
    """``python`` as the entrypoint sees it. The mock ES call exits after a
    second (long enough for the exec into the app to have happened, so the
    kill lands on the app and not on the shell that is about to exec).
    Anything else is the app: it must be PID 1 with a SIGTERM handler
    installed (the kernel delivers a signal to a namespace's init only when a
    handler exists) and otherwise runs for 30 s, well past the harness timeout.
    """
    real = Path(sys.executable).resolve()
    (stubbin / "python").write_text(
        "#!/bin/sh\n"
        'case "${1:-}" in *mock_es.py|*demo_grid.py) sleep 1; exit 0 ;; esac\n'
        f"exec '{real}' -c 'import signal, sys, time\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
        "time.sleep(30)'\n"
    )
    (stubbin / "python").chmod(0o755)


@needs_pid_namespace
@pytest.mark.parametrize("copies", ["0", "5"])
def test_mock_exit_stops_the_app(tmp_path: Path, copies: str) -> None:
    """Pins: when the mock ES process exits after startup, the entrypoint stops
    the app (PID 1) and says so on stderr.

    The old supervisor polled ``kill -0 $mock_pid`` from a detached subshell.
    Once the script had exec'd into uvicorn, the dead mock was reparented to
    PID 1, which never wait()s for it, so it stayed a zombie that ``kill -0``
    accepts; the loop never ended and the demo kept serving empty grids while
    /healthz reported healthy. The supervising subshell is now the mock's
    parent, so its own wait sees the exit.
    """
    stubbin = tmp_path / "stubbin"
    stubbin.mkdir()
    _stub_python(stubbin)
    script = tmp_path / "demo-entrypoint.sh"
    script.write_text(ENTRYPOINT.read_text())
    env = {
        "PATH": f"{stubbin}:{os.environ['PATH']}",
        "SOC_AI_DEMO": "true",
        "SOC_AI_DEMO_COPIES": copies,
        "HOME": str(tmp_path),
    }
    try:
        proc = subprocess.run(
            [*UNSHARE, "sh", str(script)],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("the app kept running after the mock ES exited")
    assert proc.returncode == 0, proc.stderr
    assert "stopping the app" in proc.stderr


def test_supervisor_is_the_mocks_parent() -> None:
    """Static pin for hosts without a usable pid namespace: the mock is started
    from inside the supervising subshell (which waits for it directly), and no
    ``kill -0`` poll is left anywhere in the script — on a zombie that test
    succeeds forever.
    """
    text = ENTRYPOINT.read_text()
    # Code lines only: the comment above the subshell names the old idiom to
    # explain why it is gone.
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "kill -0" not in code
    assert re.search(r"\(\s*set \+e\s*\n\s*start_grid\s*\n\s*rc=\$\?", code)
    body = re.search(r"start_grid\(\) \{\n(.*?)\n\}", code, re.DOTALL)
    assert body is not None
    assert "&" not in body[1]  # both grids stay children of the subshell


def _start(tmp_path: Path, env: dict[str, str]) -> tuple[list[str], list[str], dict[str, str]]:
    """The arguments of the grid and of the app, and the environment of the app.

    The stub records both and ends. ``kill 1`` is out of the copy of the script, so
    the test needs no namespace."""
    stubbin = tmp_path / "stubbin"
    stubbin.mkdir()
    (stubbin / "python").write_text(
        "#!/bin/sh\n"
        f"cd '{tmp_path}'\n"
        'case "$1" in -m) out=app; env > app.env ;; *) out=grid ;; esac\n'
        'printf "%s\\n" "$@" > "$out.part" && mv "$out.part" "$out.args"\n'
        "i=0; while [ ! -f grid.args ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done\n"
    )
    (stubbin / "python").chmod(0o755)
    text = ENTRYPOINT.read_text()
    assert text.count("kill 1 ") == 1
    script = tmp_path / "demo-entrypoint.sh"
    script.write_text(text.replace("kill 1 ", "true "))
    base = {"PATH": f"{stubbin}:/usr/bin:/bin", "HOME": str(tmp_path), "SOC_AI_DEMO": "true"}
    subprocess.run(["sh", str(script)], env={**base, **env}, check=True, timeout=30)
    app_env = dict(
        line.split("=", 1)
        for line in (tmp_path / "app.env").read_text().splitlines()
        if "=" in line
    )
    return (
        (tmp_path / "grid.args").read_text().splitlines(),
        (tmp_path / "app.args").read_text().splitlines(),
        app_env,
    )


DEMO = "/opt/soc-ai/scripts/demo"
FIXTURES = ["--port", "9200", "--fixtures", "/opt/soc-ai/soc_ai/demo/fixtures.json"]
APP = ["-m", "uvicorn", "soc_ai.main:app", "--host", "0.0.0.0", "--port", "8080"]


@pytest.mark.parametrize("env", [{}, {"SOC_AI_DEMO_COPIES": ""}, {"SOC_AI_DEMO_COPIES": "0"}])
def test_the_start_with_no_copies_is_the_start_of_the_release(
    tmp_path: Path, env: dict[str, str]
) -> None:
    """The two lines of release 1.6.2, and no variable that the caller did not set."""
    grid, app, app_env = _start(tmp_path, env)
    assert grid == [f"{DEMO}/mock_es.py", *FIXTURES]
    assert app == [*APP, "--no-proxy-headers"]
    assert not {"MALLOC_ARENA_MAX", "WEB_CONCURRENCY"} & set(app_env)


@pytest.mark.parametrize("copies", ["5", "30", "100"])
def test_the_start_with_copies(tmp_path: Path, copies: str) -> None:
    grid, app, app_env = _start(tmp_path, {"SOC_AI_DEMO_COPIES": copies, "WEB_CONCURRENCY": "4"})
    assert grid == [f"{DEMO}/demo_grid.py", *FIXTURES, "--history", f"{DEMO}/history.db"]
    limits = ["--limit-concurrency", "1500", "--timeout-graceful-shutdown", "10"]
    parser = ["--loop", "asyncio", "--http", "soc_ai.demo.edge:DemoProtocol"]
    # The queue of the system, and the connections that the app accepts in one step.
    queue = ["--backlog", "128"]
    assert app == [*APP, "--no-proxy-headers", *parser, *limits, *queue]
    assert app_env["MALLOC_ARENA_MAX"] == "2"
    assert app_env["WEB_CONCURRENCY"] == "1"  # a second worker holds none of the copies
