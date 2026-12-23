"""Harness for scripts/deploy-range.sh: the real script under bash with a stubbed PATH.

Range dogfood C7 (2026-10-05): ``GET /api/v1/about`` named no commit on the
range, which runs unreleased main from a synced tree with no version control
tool on the box. ``scripts/deploy.sh`` already stamps ``SOC_AI_COMMIT`` into the
production ``.env``. The range script now does the same.

Every outside tool is a stub. The ssh stub runs the one remote command that
writes the stamp against a local directory that stands in for the range, and
only logs the others: nothing here reaches a host, installs a package or
restarts a unit.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "deploy-range.sh"
SHA = "0123456789abcdef0123456789abcdef01234567"

_OK = "#!/bin/sh\nexit 0\n"
_REV_PARSE = f"#!/bin/sh\necho {SHA}\n"
# ssh TARGET COMMAND. The stamp command runs here, against the stand-in directory.
_SSH = """#!/bin/sh
printf '%s\\n' "$2" >> "$SSH_LOG"
case "$2" in
  *SOC_AI_COMMIT=*) sh -c "$2" ;;
esac
exit 0
"""
_STUBS = (("npm", _OK), ("rsync", _OK), ("uv", _OK), ("ssh", _SSH), ("git", _REV_PARSE))


def _deploy(tmp_path: Path, env_text: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run the script once against ``tmp_path/range``. ``env_text`` replaces its .env."""
    if shutil.which("bash") is None:
        pytest.skip("bash is not installed")
    stubs = tmp_path / "bin"
    stubs.mkdir(exist_ok=True)
    for name, body in _STUBS:
        path = stubs / name
        path.write_text(body)
        path.chmod(0o755)
    dest = tmp_path / "range"
    dest.mkdir(exist_ok=True)
    if env_text is not None:
        (dest / ".env").write_text(env_text)
    env = {
        "PATH": f"{stubs}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path),
        "SSH_LOG": str(tmp_path / "ssh.log"),
    }
    return subprocess.run(
        ["bash", str(SCRIPT), "range-test", str(dest)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _env_file(tmp_path: Path) -> Path:
    return tmp_path / "range" / ".env"


def test_the_range_deploy_stamps_the_commit_and_keeps_every_other_line(tmp_path: Path) -> None:
    before = [
        "SO_HOST=https://so.example.com",
        "SOC_AI_COMMIT=0000000000000000000000000000000000000000",
        "API_AUTH_REQUIRED=true",
        "# a comment the operator wrote",
        # Negative control: the sed is anchored, so a longer key stays.
        "MY_SOC_AI_COMMIT=keep-me",
        "ES_USERNAME=soc-ai",
    ]
    # The last line has no newline. The stamp must not join it.
    proc = _deploy(tmp_path, "\n".join(before))
    assert proc.returncode == 0, proc.stderr
    text = _env_file(tmp_path).read_text()
    assert text.endswith("\n")
    kept = [line for line in before if not line.startswith("SOC_AI_COMMIT=")]
    assert text.splitlines() == [*kept, f"SOC_AI_COMMIT={SHA}"]
    assert f"commit {SHA} stamped" in proc.stdout


def test_a_second_deploy_leaves_one_stamp(tmp_path: Path) -> None:
    assert _deploy(tmp_path, "SO_HOST=https://so.example.com\n").returncode == 0
    first = _env_file(tmp_path).read_text()
    proc = _deploy(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert _env_file(tmp_path).read_text() == first
    assert first == f"SO_HOST=https://so.example.com\nSOC_AI_COMMIT={SHA}\n"


def test_a_range_with_no_env_file_gets_one_line(tmp_path: Path) -> None:
    proc = _deploy(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert _env_file(tmp_path).read_text() == f"SOC_AI_COMMIT={SHA}\n"


def test_the_stamp_runs_before_the_restart(tmp_path: Path) -> None:
    """The unit reads .env at start, so the stamp must land before systemctl restart."""
    proc = _deploy(tmp_path, "")
    assert proc.returncode == 0, proc.stderr
    log = (tmp_path / "ssh.log").read_text()
    assert log.index("SOC_AI_COMMIT=") < log.index("systemctl restart soc-ai")


# ---------------------------------------------------------------------------
# The virtual environment on the range (range finding 8, 2026-12-12).
#
# The range held soc_ai-1.5.2, 1.5.3, 1.6.0 and 1.6.1 dist-info directories,
# and /healthz said 1.6.0 while the tree was 1.6.1. The cause was a pip stash
# left by an interrupted uninstall on 2026-10-04, ``~oc_ai-1.5.2.dist-info``.
# pip 23.3.2 reads the name soc-ai from that copy, then drops the copy as an
# invalid name, so the real installation is invisible to it and is never
# uninstalled. The same environment kept 113 packages the lock no longer
# names, among them opentelemetry-sdk 1.39.1 and logfire, whose pydantic plugin
# failed to import on every grid read.
#
# These tests run the whole remote block of the script under bash against a
# stand-in directory that reproduces that layout. The python in the stand-in
# venv is a stub: "-m pip" goes to a fake pip that writes and removes metadata
# directories the way pip does, "-c" is the import check, and anything else
# (the helper script) runs on the real interpreter with only the stand-in
# site-packages on its path. Nothing here installs a package or reaches a host.
# ---------------------------------------------------------------------------

TREE_VERSION = "1.6.1"
HELPER = REPO / "scripts" / "range_venv.py"

_LOCK = """\
# This file was autogenerated by uv via the following command:
#    uv export --extra postgres --extra ml --no-dev --no-hashes --no-emit-project
colorama==0.4.6 ; sys_platform == 'win32'
    # via click
fastapi==0.120.0
    # via soc-ai
opentelemetry-api==1.45.2
    # via
    #   pydantic-ai-slim
pydantic-ai-slim==1.107.7
    # via soc-ai
"""

# What the range site-packages held on 2026-12-12, cut down to one example of
# each kind: the stash, four soc-ai versions, two packages the lock no longer
# names, pip, and the locked packages.
_RANGE_LAYOUT = {
    "~oc_ai-1.5.2.dist-info": ("soc-ai", "1.5.2", True),
    "soc_ai-1.5.2.dist-info": ("soc-ai", "1.5.2", True),
    "soc_ai-1.5.3.dist-info": ("soc-ai", "1.5.3", True),
    "soc_ai-1.6.0.dist-info": ("soc-ai", "1.6.0", True),
    "soc_ai-1.6.1.dist-info": ("soc-ai", TREE_VERSION, True),
    "opentelemetry_sdk-1.39.1.dist-info": ("opentelemetry-sdk", "1.39.1", False),
    "logfire-4.3.0.dist-info": ("logfire", "4.3.0", False),
    "pip-23.3.2.dist-info": ("pip", "23.3.2", False),
    "fastapi-0.120.0.dist-info": ("fastapi", "0.120.0", False),
    "opentelemetry_api-1.45.2.dist-info": ("opentelemetry-api", "1.45.2", False),
    "pydantic_ai_slim-1.107.7.dist-info": ("pydantic-ai-slim", "1.107.7", False),
}

# A fake pip with the behaviour the deploy depends on. It never touches a
# directory outside $SITE.
_FAKE_PIP = r"""
import json, os, re, shutil, sys
from pathlib import Path

SITE = Path(os.environ["SITE"])

def canon(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def write(name, version, editable=False):
    d = SITE / f"{name.replace('-', '_')}-{version}.dist-info"
    d.mkdir(exist_ok=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    (d / "RECORD").write_text("")
    if editable:
        url = {"dir_info": {"editable": True}, "url": "file://" + os.getcwd()}
        (d / "direct_url.json").write_text(json.dumps(url))

def owned(name):
    for d in sorted(SITE.iterdir()):
        if d.name.endswith(".dist-info") and not d.name.startswith("~"):
            for line in (d / "METADATA").read_text().splitlines():
                if line.startswith("Name: ") and canon(line[6:]) == canon(name):
                    yield d

args = [a for a in sys.argv[1:] if a not in ("-q", "-y", "--no-deps")]
if args[:2] == ["install", "-r"]:
    for line in Path(args[2]).read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9._-]+)==(\S+)\s*$", line)
        if m:
            for d in owned(m[1]):
                shutil.rmtree(d)
            write(m[1], m[2])
elif args[:2] == ["install", "-e"]:
    # pip 23.3.2 beside the stash: it sees no soc-ai, so it removes none.
    version = os.environ.get("FAKE_EDITABLE_VERSION")
    if not version:
        m = re.search(r'^version = "([^"]+)"', Path("pyproject.toml").read_text(), re.M)
        version = m[1]
    write("soc-ai", version, editable=True)
    (SITE / "_editable_impl_soc_ai.pth").write_text(os.getcwd())
elif args[:1] == ["uninstall"]:
    for name in args[1:]:
        for d in list(owned(name))[:1]:
            shutil.rmtree(d)
elif args[:1] == ["check"]:
    sys.exit(int(os.environ.get("FAKE_PIP_CHECK_EXIT", "0")))
else:
    sys.exit(f"fake pip: no rule for {args}")
"""

_FAKE_PYTHON = """#!/bin/sh
printf 'python %s\\n' "$*" >> "$SSH_LOG"
if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then shift 2; exec "$REAL_PY" "$FAKE_PIP" "$@"; fi
if [ "$1" = "-c" ]; then exit "${IMPORT_EXIT:-0}"; fi
PYTHONPATH="$SITE" exec "$REAL_PY" -S "$@"
"""

# ssh TARGET COMMAND, with every command run against the stand-in.
_SSH_ALL = """#!/bin/sh
printf '%s\\n' "$2" >> "$SSH_LOG"
exec bash -c "$2"
"""

_LOG_TOOL = """#!/bin/sh
printf '%s %s\\n' "$(basename "$0")" "$*" >> "$SSH_LOG"
exit 0
"""

_CURL = """#!/bin/sh
printf '%s' "$HEALTHZ_BODY"
"""


def _healthz(version: str = TREE_VERSION, commit: str = SHA) -> str:
    body = {
        "status": "alive",
        "checks": "None.",
        "version": version,
        "commit": commit,
        "so_auth": "kratos",
        "misp_configured": False,
    }
    return json.dumps(body)


def _site(tmp_path: Path) -> Path:
    return tmp_path / "range" / ".venv" / "lib" / "python3.12" / "site-packages"


def _seed_range(tmp_path: Path) -> Path:
    """Build the stand-in range tree and its venv. Return the site-packages path."""
    dest = tmp_path / "range"
    site = _site(tmp_path)
    site.mkdir(parents=True)
    (dest / ".venv" / "lib64").symlink_to("lib")
    (dest / ".venv" / "bin").mkdir()
    python = dest / ".venv" / "bin" / "python"
    python.write_text(_FAKE_PYTHON)
    python.chmod(0o755)
    pyproject = f'[project]\nname = "soc-ai"\nversion = "{TREE_VERSION}"\n'
    (dest / "pyproject.toml").write_text(pyproject)
    (dest / "requirements-range.txt").write_text(_LOCK)
    # rsync is a stub, so the helper the deploy ships has to be copied in.
    if HELPER.exists():
        (dest / "scripts").mkdir()
        shutil.copy(HELPER, dest / "scripts" / HELPER.name)
    for dirname, (name, version, editable) in _RANGE_LAYOUT.items():
        d = site / dirname
        d.mkdir()
        (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        (d / "RECORD").write_text("")
        if editable:
            (d / "direct_url.json").write_text(
                json.dumps({"dir_info": {"editable": True}, "url": f"file://{dest}"})
            )
    (site / "_editable_impl_soc_ai.pth").write_text(str(dest))
    return site


def _deploy_full(
    tmp_path: Path, seed: Callable[[Path], None] | None = None, **env_extra: str
) -> subprocess.CompletedProcess[str]:
    """Run the script with its remote block executed against the stand-in range.

    ``seed`` gets the stand-in site-packages after the range layout is in place.
    """
    if shutil.which("bash") is None:
        pytest.skip("bash is not installed")
    site = _seed_range(tmp_path)
    if seed is not None:
        seed(site)
    stubs = tmp_path / "bin"
    stubs.mkdir()
    bodies = {
        "npm": _OK,
        "rsync": _OK,
        "uv": _OK,
        "git": _REV_PARSE,
        "ssh": _SSH_ALL,
        "chown": _LOG_TOOL,
        "systemctl": _LOG_TOOL,
        "journalctl": _LOG_TOOL,
        "curl": _CURL,
    }
    for name, body in bodies.items():
        path = stubs / name
        path.write_text(body)
        path.chmod(0o755)
    fake_pip = tmp_path / "fake_pip.py"
    fake_pip.write_text(_FAKE_PIP)
    env = {
        "PATH": f"{stubs}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path),
        "SSH_LOG": str(tmp_path / "ssh.log"),
        "SITE": str(site),
        "REAL_PY": sys.executable,
        "FAKE_PIP": str(fake_pip),
        "HEALTHZ_BODY": _healthz(),
        **env_extra,
    }
    return subprocess.run(
        ["bash", str(SCRIPT), "range-test", str(tmp_path / "range")],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _metadata_dirs(site: Path, name: str) -> list[str]:
    found = []
    for d in sorted(site.iterdir()):
        if d.name.endswith(".dist-info") and (d / "METADATA").is_file():
            meta = (d / "METADATA").read_text()
            if f"\nName: {name}\n" in meta:
                found.append(d.name)
    return found


def _ran(tmp_path: Path, prefix: str) -> bool:
    """True when a stub logged a call that starts with ``prefix``.

    The log also holds the text of the remote block, indented, so only a line
    that starts with the prefix is a call.
    """
    lines = (tmp_path / "ssh.log").read_text().splitlines()
    return any(line.startswith(prefix) for line in lines)


def test_the_range_deploy_leaves_one_soc_ai_and_only_the_locked_packages(
    tmp_path: Path,
) -> None:
    proc = _deploy_full(tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    site = _site(tmp_path)
    # The stash goes. It hid soc-ai from pip.
    assert not [p.name for p in site.iterdir() if p.name.startswith("~")]
    # One soc-ai, at the version of the synced tree.
    assert _metadata_dirs(site, "soc-ai") == [f"soc_ai-{TREE_VERSION}.dist-info"]
    # The packages the lock no longer names go. pip stays, the lock stays.
    assert _metadata_dirs(site, "opentelemetry-sdk") == []
    assert _metadata_dirs(site, "logfire") == []
    assert _metadata_dirs(site, "pip") == ["pip-23.3.2.dist-info"]
    assert _metadata_dirs(site, "opentelemetry-api") == ["opentelemetry_api-1.45.2.dist-info"]
    assert _metadata_dirs(site, "fastapi") == ["fastapi-0.120.0.dist-info"]
    assert (site / "_editable_impl_soc_ai.pth").is_file()


def _seed_wheel_copy(site: Path) -> None:
    """Make soc_ai-1.6.0 a wheel copy with its files, as a plain "pip install .[ml]" leaves it.

    That command ran on the range on 2026-10-05. Its metadata directory has a
    RECORD and no editable direct_url.json, and the package sits in
    site-packages beside the editable install.
    """
    meta = site / "soc_ai-1.6.0.dist-info"
    shutil.rmtree(meta)
    meta.mkdir()
    (meta / "METADATA").write_text("Metadata-Version: 2.1\nName: soc-ai\nVersion: 1.6.0\n")
    (meta / "INSTALLER").write_text("pip\n")
    package = site / "soc_ai"
    (package / "agents").mkdir(parents=True)
    (package / "__init__.py").write_text("")
    (package / "agents" / "__init__.py").write_text("")
    # RECORD names no bytecode here, as after an install with --no-compile.
    # The service wrote this file at run time.
    pyc = Path(importlib.util.cache_from_source(str(package / "__init__.py")))
    pyc.parent.mkdir()
    pyc.write_bytes(b"")
    venv = site.parents[2]
    (venv / "bin" / "soc-ai").write_text("#!/bin/sh\n")
    (venv.parent / "keep-me.txt").write_text("a file of the synced tree\n")
    outside = venv.parents[1] / "outside.txt"
    outside.write_text("a file outside the range\n")
    record = [
        "soc_ai/__init__.py,sha256=x,0",
        "soc_ai/agents/__init__.py,sha256=x,0",
        "../../../bin/soc-ai,sha256=x,0",
        "soc_ai-1.6.0.dist-info/METADATA,,",
        "soc_ai-1.6.0.dist-info/INSTALLER,,",
        "soc_ai-1.6.0.dist-info/RECORD,,",
        # Negative controls: a line that leaves the venv names nothing to remove.
        "../../../../keep-me.txt,,",
        f"{outside},,",
    ]
    (meta / "RECORD").write_text("\n".join(record) + "\n")


def test_the_range_deploy_removes_a_wheel_copy_of_soc_ai_with_its_files(tmp_path: Path) -> None:
    """The drop removes the files that a wheel copy lists, the way pip uninstall does.

    Removing only the metadata would orphan site-packages/soc_ai. The guard
    after the editable install would then stop every later deploy, and only
    a manual rm could repair the range.
    """
    proc = _deploy_full(tmp_path, seed=_seed_wheel_copy)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    site = _site(tmp_path)
    venv = site.parents[2]
    assert not (site / "soc_ai").exists()
    assert not (venv / "bin" / "soc-ai").exists()
    # Two modules, the bytecode of one, and the console script.
    assert "removed 4 files that soc_ai-1.6.0.dist-info lists" in proc.stdout
    assert _metadata_dirs(site, "soc-ai") == [f"soc_ai-{TREE_VERSION}.dist-info"]
    # The drop touches nothing outside the venv, whatever the RECORD says.
    assert (venv.parent / "keep-me.txt").is_file()
    assert (tmp_path / "outside.txt").is_file()
    # The other site-packages entries stay.
    assert (site / "_editable_impl_soc_ai.pth").is_file()
    assert (venv / "bin" / "python").is_file()


def test_a_file_that_no_record_lists_keeps_the_guard_closed(tmp_path: Path) -> None:
    """Negative control: the drop removes listed files only, never a whole directory.

    A file in site-packages/soc_ai that no RECORD names keeps the directory,
    and the guard stops the deploy before the restart.
    """

    def seed(site: Path) -> None:
        _seed_wheel_copy(site)
        (site / "soc_ai" / "stray.py").write_text("")

    proc = _deploy_full(tmp_path, seed=seed)
    assert proc.returncode != 0
    assert "a non-editable soc_ai copy sits in site-packages" in proc.stderr
    assert (_site(tmp_path) / "soc_ai" / "stray.py").is_file()
    assert not _ran(tmp_path, "systemctl restart")


def test_the_proof_runs_before_the_restart_and_the_version_check_after(tmp_path: Path) -> None:
    proc = _deploy_full(tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = (tmp_path / "ssh.log").read_text().splitlines()

    def first(prefix: str) -> int:
        return next(i for i, line in enumerate(lines) if line.startswith(prefix))

    restart = first("systemctl restart soc-ai")
    assert first("python scripts/range_venv.py clean") < first("python -m pip install -q -r")
    assert first("python -m pip install -q -r") < first("python scripts/range_venv.py extras")
    assert first("python scripts/range_venv.py drop") < first("python -m pip install -e")
    assert first("python -m pip install -e") < first("python scripts/range_venv.py verify")
    assert first("python scripts/range_venv.py verify") < restart
    assert first("python -m pip check") < restart
    assert first("python -c import soc_ai.main") < restart
    assert restart < first("python scripts/range_venv.py healthz")
    # pip, soc-ai and the three locked packages. colorama is for Windows only.
    assert "The environment matches the lock. It has 5 projects" in proc.stdout
    assert f"soc-ai {TREE_VERSION} at commit {SHA}" in proc.stdout


@pytest.mark.parametrize(
    ("env_extra", "message"),
    [
        # The editable install wrote metadata that disagrees with the tree.
        ({"FAKE_EDITABLE_VERSION": "1.6.0"}, "1.6.0"),
        # pip check finds a broken requirement.
        ({"FAKE_PIP_CHECK_EXIT": "1"}, ""),
        # The app does not import.
        ({"IMPORT_EXIT": "1"}, ""),
    ],
    ids=["stale-metadata", "pip-check", "import"],
)
def test_a_failed_proof_stops_the_deploy_before_the_restart(
    tmp_path: Path, env_extra: dict[str, str], message: str
) -> None:
    proc = _deploy_full(tmp_path, **env_extra)
    assert proc.returncode != 0
    assert message in proc.stderr
    assert not _ran(tmp_path, "systemctl restart")
    assert "healthy" not in proc.stdout


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (_healthz(version="1.6.0"), "reports version 1.6.0"),
        (_healthz(commit="f" * 40), "reports commit " + "f" * 40),
    ],
    ids=["version", "commit"],
)
def test_a_healthz_that_names_other_code_fails_the_deploy_loudly(
    tmp_path: Path, body: str, message: str
) -> None:
    proc = _deploy_full(tmp_path, HEALTHZ_BODY=body)
    assert proc.returncode != 0
    assert "DEPLOY VERSION CHECK FAILED" in proc.stderr
    assert message in proc.stderr
    assert _ran(tmp_path, "systemctl restart soc-ai")


# ---------------------------------------------------------------------------
# The helper on its own. Its lock parse decides what the deploy uninstalls, so
# a line it cannot read must stop the deploy.
# ---------------------------------------------------------------------------


def _helper() -> Any:
    spec = importlib.util.spec_from_file_location("range_venv", HELPER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["range_venv"] = module
    spec.loader.exec_module(module)
    return module


def test_the_lock_parse_reads_markers_extras_two_pins_and_urls(tmp_path: Path) -> None:
    lock = tmp_path / "requirements.txt"
    lock.write_text(
        "# header\n"
        "colorama==0.4.6 ; sys_platform == 'win32'\n"
        "    # via click\n"
        "Pydantic_AI.Slim[openai]==1.107.7\n"
        "numpy==1.26.4 ; python_version < '3.12'\n"
        "numpy==2.3.0 ; python_version >= '3.12'\n"
        "my-pkg @ https://example.com/my_pkg-1.0-py3-none-any.whl\n"
        "\n"
    )
    assert _helper().locked(lock) == {
        "colorama": {"0.4.6"},
        "pydantic-ai-slim": {"1.107.7"},
        "numpy": {"1.26.4", "2.3.0"},
        "my-pkg": None,
    }


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("fastapi==0.120.0\n-e ./vendor/thing\n", "is not a requirement line"),
        ("fastapi>=0.120\n", "is not a requirement line"),
        ("# a header and nothing else\n", "names no package"),
    ],
    ids=["editable-line", "unpinned", "empty"],
)
def test_a_lock_the_helper_cannot_read_stops_the_deploy(
    tmp_path: Path, text: str, message: str
) -> None:
    """Else every package on an unread line would count as an extra and be removed."""
    helper = _helper()
    site = _seed_range(tmp_path)
    lock = tmp_path / "requirements.txt"
    lock.write_text(text)
    with pytest.raises(helper.DeployError, match=message):
        helper.extras(site.parents[2], lock)


def test_verify_names_a_wrong_version_and_a_second_copy_of_any_package(tmp_path: Path) -> None:
    helper = _helper()
    site = _seed_range(tmp_path)
    venv = site.parents[2]
    dest = tmp_path / "range"
    found = helper.problems(venv, dest / "requirements-range.txt", dest / "pyproject.toml")
    assert "fastapi has 2 metadata directories" not in " ".join(found)
    for name, version in (("fastapi", "0.119.0"), ("pydantic-ai-slim", "1.107.0")):
        d = site / f"{name.replace('-', '_')}-{version}.dist-info"
        d.mkdir()
        (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    shutil.rmtree(site / "pydantic_ai_slim-1.107.7.dist-info")
    found = helper.problems(venv, dest / "requirements-range.txt", dest / "pyproject.toml")
    assert any(line.startswith("fastapi has 2 metadata directories") for line in found)
    assert "pydantic-ai-slim is 1.107.0. The lock pins 1.107.7." in found
    assert "opentelemetry-sdk 1.39.1 is installed. The lock does not name it." in found
    assert "pip stash debris is still in site-packages: ~oc_ai-1.5.2.dist-info." in found
