"""A log of the connections of the testbed tools, for the tests of start.sh.

``local_app.py`` holds a guard for the app, and its ``outbound.log`` names the attempts
of the app only. The other tools of a copy have no guard. ``watch`` puts an audit hook
into each of them, in the tree of one test. The hook writes one line for each address
that a tool binds, connects to or looks up, and it refuses each one outside this machine.
It does the same for each program that a tool starts.
"""

from __future__ import annotations

import ipaddress
import subprocess
import sys
from pathlib import Path

import pytest
from soc_ai.hunting.estate_model import ml_installed

from tests.test_testbed_start import Copy, _pids

_FUTURE = "from __future__ import annotations\n"
_HOOK = """
import os
import sys

# joblib starts lscpu to count the processors, but only when the process can use each
# processor of the machine. With a CPU affinity or a CPU quota it starts nothing, and the
# log would depend on the machine. No limit is below one processor, so one shows the start.
os.cpu_count = lambda: 1

_LOG = os.open(LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
_TOOL = ".".join(os.path.basename(word) for word in sys.argv[:2] if not word.startswith("-"))
_SOCKETS = ("socket.bind", "socket.connect", "socket.sendto", "socket.sendmsg")
_LOOKUPS = ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr")
_PROCESSES = ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn")


def _hook(event, args):
    if event in _PROCESSES:
        host = f"process {args[0]}"
    elif event in _SOCKETS and isinstance(args[1], tuple):
        host = args[1][0]
    elif event in _LOOKUPS and args[0] is not None:
        host = args[0]
    else:
        return
    host = host.decode() if isinstance(host, bytes) else str(host)
    os.write(_LOG, f"{_TOOL} {event} {host}\\n".encode())
    if host != "localhost" and not host.startswith("127.") and host != "::1":
        raise OSError("refused by the test")


sys.addaudithook(_hook)
"""


def watch(tree: Path) -> Path:
    """Watch each tool of ``tree`` that has no guard of its own. The result is the log.

    Call it before the start of a copy.
    """
    folder = tree / "scripts" / "testbed"
    log = tree / "tools.log"
    for tool in folder.glob("*.py"):
        text = tool.read_text()
        if tool.name != "local_app.py":
            assert text.count(_FUTURE) == 1, tool.name
            tool.write_text(text.replace(_FUTURE, f"{_FUTURE}\nimport tools_watch\n"))
    (folder / "tools_watch.py").write_text(_HOOK.replace("LOG_FILE", repr(str(log))))
    log.touch()
    return log


def seen(log: Path) -> list[tuple[str, str, str]]:
    """The lines of the log: the tool with its command, the call, and the host."""
    rows = [line.split(" ", 2) for line in log.read_text().splitlines()]
    return [(tool, event, host) for tool, event, host in rows]


def outside(log: Path) -> list[tuple[str, str, str]]:
    """The attempts that do not stay on this machine."""
    return [row for row in seen(log) if not _is_local(row[2])]


def _is_local(host: str) -> bool:
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def assert_no_way_out(copy: Copy, tools: set[str]) -> None:
    """No process of a watched copy tried to leave this machine.

    ``outbound.log`` tells it for the app, and the log of ``watch`` for the tools. Each
    tool of ``tools`` must have a line in that log, or the log proves nothing about it.
    """
    app = Path(f"/proc/{_pids(copy.data)['app']}/cmdline").read_text().split("\0")
    assert app[app.index("--outbound-log") + 1] == str(copy.data / "outbound.log")
    lines = (copy.data / "outbound.log").read_text().splitlines()
    # The app asks for the program uname one time. The guide names this line.
    assert [line for line in lines if " program=uname at=" not in line] == []
    log = copy.tree / "tools.log"
    assert outside(log) == []
    assert tools <= {tool for tool, _, _ in seen(log)}


def test_the_hook_logs_and_refuses_an_attempt_of_a_tool(tmp_path: Path) -> None:
    """Negative control: without it, an empty list of attempts proves nothing."""
    folder = tmp_path / "scripts" / "testbed"
    folder.mkdir(parents=True)
    (folder / "tool.py").write_text(
        f"{_FUTURE}import socket\n"
        "for host in ('192.0.2.9', 'bench.example.com'):\n"
        "    try:\n"
        "        socket.create_connection((host, 1), timeout=1)\n"
        "    except OSError as exc:\n"
        "        print(exc)\n"
    )
    log = watch(tmp_path)
    done = subprocess.run(
        [sys.executable, str(folder / "tool.py"), "go"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert done.stdout == "refused by the test\n" * 2
    assert outside(log) == [
        ("tool.py.go", "socket.getaddrinfo", "192.0.2.9"),
        ("tool.py.go", "socket.getaddrinfo", "bench.example.com"),
    ]


def _watched(tmp_path: Path, code: str) -> list[tuple[str, str, str]]:
    """The attempts of a tool with ``code``, on one processor of this machine."""
    folder = tmp_path / "scripts" / "testbed"
    folder.mkdir(parents=True)
    pin = "import os\nos.sched_setaffinity(0, {min(os.sched_getaffinity(0))})\n"
    (folder / "tool.py").write_text(f"{_FUTURE}{pin}{code}")
    log = watch(tmp_path)
    subprocess.run(
        [sys.executable, str(folder / "tool.py")],
        env={"PATH": "/usr/bin:/bin"},  # start.sh gives a tool no other variable of the caller
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return outside(log)


def test_the_hook_logs_and_refuses_a_program_of_a_tool(tmp_path: Path) -> None:
    code = (
        "import subprocess\n"
        "try:\n"
        "    subprocess.run(['true'])\n"
        "except OSError as exc:\n"
        "    assert str(exc) == 'refused by the test'\n"
        "else:\n"
        "    raise SystemExit('the program started')\n"
    )
    assert _watched(tmp_path, code) == [("tool.py", "subprocess.Popen", "process true")]


@pytest.mark.skipif(not ml_installed(), reason="the ml extra is not installed")
def test_the_hook_sees_the_processor_count_on_each_machine(tmp_path: Path) -> None:
    """A limit of the test process hid this start, and only the lab pipeline showed it."""
    code = (
        "from sklearn.cluster import KMeans\n"
        "KMeans(n_clusters=2, n_init=1).fit([[0.0], [0.1], [5.0], [5.1]])\n"
    )
    assert _watched(tmp_path, code) == [
        ("tool.py", "subprocess.Popen", "process lscpu"),
        ("tool.py", "subprocess.Popen", "process cat"),
    ]
