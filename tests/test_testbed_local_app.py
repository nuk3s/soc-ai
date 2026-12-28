"""scripts/testbed/local_app.py holds the app on this machine.

An audit hook stays for the life of the process, so each test runs its own one.
The remote addresses are documentation addresses, which no network routes.
"""

from __future__ import annotations

import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "scripts" / "testbed" / "local_app.py"

# An IPv6 socket for Python and an IPv4 socket for the kernel. A kernel with no
# IPv6 refuses a true one before the guard acts, and the guard reads the address.
IPV6 = "socket.socket(socket.AF_INET6, fileno=socket.socket().detach())"

# C looks these names up, and the interpreter raises no event for that lookup.
NAMED = (
    "socket.socket().connect(('grid.example.com', 80))",
    "socket.socket().connect_ex(('grid.example.com', 80))",
    f"{IPV6}.connect((b'grid.example.com', 80, 0, 0))",
    "socket.socket().bind(('grid.example.com', 80))",
    "socket.socket(type=socket.SOCK_DGRAM).sendto(b'x', ('grid.example.com', 80))",
    "socket.socket(type=socket.SOCK_DGRAM).sendto(b'x', 0, ('grid.example.com', 80))",
    "socket.socket(type=socket.SOCK_DGRAM).sendmsg([b'x'], [], 0, ('grid.example.com', 80))",
)
SPAWNS = ("spawn", "forkserver")

BEFORE = """
import asyncio, importlib.util, multiprocessing, os, socket, subprocess, sys, threading
spec = importlib.util.spec_from_file_location("local_app", sys.argv[1])
local_app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local_app)
local_app.install()
"""


def _guarded(code: str, install: str = "") -> subprocess.CompletedProcess[str]:
    before = BEFORE.replace("install()", f"install({install})")
    return subprocess.run(
        [sys.executable, "-c", before + code, str(TOOL)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


@pytest.mark.parametrize(
    "code",
    [
        "socket.create_connection(('192.0.2.53', 9200), timeout=2)",
        f"{IPV6}.connect(('2001:db8::53', 9200))",
        "socket.socket().connect_ex(('0.0.0.0', 9200))",
        "socket.socket(type=socket.SOCK_DGRAM).sendto(b'x', ('192.0.2.53', 53))",
        "socket.socket(type=socket.SOCK_DGRAM).sendmsg([b'x'], [], 0, ('192.0.2.53', 53))",
        "socket.getaddrinfo('grid.example.com', 443)",
        "socket.gethostbyname('grid.example.com')",
        "socket.getnameinfo(('192.0.2.53', 0), 0)",
        "socket.getnameinfo(('2001:db8::53', 0, 0, 0), socket.NI_NAMEREQD)",
        "asyncio.run(asyncio.open_connection('192.0.2.53', 9200))",
        "asyncio.run(asyncio.open_connection('grid.example.com', 9200))",
        "subprocess.run(['true'])",
        "asyncio.run(asyncio.create_subprocess_exec('true'))",
        "os.system('true')",
        "os.posix_spawn('/bin/true', ['true'], {})",
        "os.execv('/bin/true', ['true'])",
        "socket.gethostbyaddr('192.0.2.53')",
        *NAMED,
        *(f"multiprocessing.get_context('{m}').Process(target=print).start()" for m in SPAWNS),
    ],
)
def test_a_way_out_of_the_machine_is_refused(code: str) -> None:
    result = _guarded(code)

    assert result.returncode == 1
    assert "the testbed reaches only this machine" in result.stderr


def test_the_log_names_the_program_and_not_its_arguments() -> None:
    result = _guarded("subprocess.run(['true', 'changeme'])")

    assert "BLOCKED: subprocess.Popen 'true'" in result.stderr
    assert "changeme" not in result.stderr.partition("Traceback")[0]


def test_uvloop_does_not_load() -> None:
    """Its sockets give no audit event, so the guard cannot see them."""
    assert "ModuleNotFoundError" in _guarded("import uvloop").stderr


def test_this_machine_stays_in_reach() -> None:
    result = _guarded("""
server = socket.create_server(("127.0.0.1", 0))
port = server.getsockname()[1]
for host in ("127.0.0.1", "localhost"):
    socket.create_connection((host, port), timeout=5).close()
    socket.socket().connect((host, port))
    assert socket.socket().connect_ex((host, port)) == 0
async def client():
    _, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.close()
asyncio.run(client())
socket.getnameinfo(("127.0.0.1", port), socket.NI_NUMERICHOST | socket.NI_NUMERICSERV)
socket.socket(type=socket.SOCK_DGRAM).sendto(b"x", ("localhost", port))
multiprocessing.get_context("fork").Process(target=int).start()
one, two = socket.socketpair()
one.sendall(b"x")
assert two.recv(1) == b"x"
print("reached")
""")

    assert result.stdout == "reached\n", result.stderr


# --- the log of the attempts --------------------------------------------------

LINE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z (.*) at=(\S+)")


def _lines(log: Path) -> list[str]:
    found = [LINE.fullmatch(line) for line in log.read_text().splitlines()]
    assert all(found), log.read_text()
    return [m[1] for m in found if m]


@pytest.mark.parametrize(
    ("code", "line"),
    [
        (
            "socket.socket().connect(('192.0.2.53', 9200))",
            "refused socket.connect host=192.0.2.53 port=9200",
        ),
        (
            "socket.getaddrinfo('grid.example.com', 443)",
            "refused socket.getaddrinfo host=grid.example.com port=443",
        ),
        (
            "socket.getaddrinfo(b'grid.example.com', 'https')",
            "refused socket.getaddrinfo host=grid.example.com port=https",
        ),
        (
            "socket.gethostbyname('grid.example.com')",
            "refused socket.gethostbyname host=grid.example.com port=-",
        ),
        (
            "asyncio.run(asyncio.open_connection('grid.example.com', 9200))",
            "refused socket.getaddrinfo host=grid.example.com port=9200",
        ),
        (
            "socket.socket(type=socket.SOCK_DGRAM).sendto(b'x', ('192.0.2.53', 53))",
            "refused socket.sendto host=192.0.2.53 port=53",
        ),
        ("subprocess.run(['ssh', 'changeme'])", "refused subprocess.Popen program=ssh"),
        ("os.system('KEY=changeme true')", "refused os.system program=sh"),
        ("subprocess.run(['KEY=changeme true'])", "refused subprocess.Popen program=invalid"),
        ("os.execv('/bin/true', ['true'])", "refused os.exec program=/bin/true"),
        (
            "socket.gethostbyaddr('192.0.2.53')",
            "refused socket.gethostbyaddr host=192.0.2.53 port=-",
        ),
        *((code, "refused socket.getaddrinfo host=grid.example.com port=80") for code in NAMED),
        (
            "multiprocessing.set_executable('/bin/true')\n"
            "multiprocessing.get_context('spawn').Process(target=print).start()",
            "refused _posixsubprocess.fork_exec program=/bin/true",
        ),
    ],
)
def test_each_refused_attempt_is_one_line(tmp_path: Path, code: str, line: str) -> None:
    log = tmp_path / "outbound.log"

    result = _guarded(code, f"log={str(log)!r}")

    assert result.returncode == 1
    assert "the testbed reaches only this machine" in result.stderr
    assert _lines(log) == [line]
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


def test_the_line_never_holds_a_url(tmp_path: Path) -> None:
    log = tmp_path / "outbound.log"

    _guarded("socket.getaddrinfo('grid.example.com/a?key=changeme\\nx', 443)", f"log={str(log)!r}")

    assert _lines(log) == ["refused socket.getaddrinfo host=invalid port=443"]


def test_the_line_names_the_call_site_in_soc_ai(tmp_path: Path) -> None:
    log = tmp_path / "outbound.log"
    module = tmp_path / "soc_ai" / "client.py"
    module.parent.mkdir()
    module.write_text("import socket\ndef go():\n    socket.gethostbyname('grid.example.com')\n")
    code = f"sys.path.insert(0, {str(module.parent)!r})\nimport client\nclient.go()"

    _guarded(code, f"log={str(log)!r}")

    assert log.read_text().endswith(" at=soc_ai/client.py:3\n")


def test_without_the_offline_mode_the_guard_only_writes(tmp_path: Path) -> None:
    """The test raises the audit events itself, so no packet leaves this machine."""
    log = tmp_path / "outbound.log"
    code = """
sys.audit("socket.getaddrinfo", "grid.example.com", 443, 0, 0, 0)
sys.audit("socket.connect", None, ("192.0.2.53", 443))
sys.audit("socket.connect", None, ("127.0.0.1", 443))
subprocess.run(["true"], check=True)
print("went on")
"""
    result = _guarded(code, f"offline=False, log={str(log)!r}")

    assert result.stdout == "went on\n", result.stderr
    assert "BLOCKED" not in result.stderr
    assert _lines(log) == [
        "allowed socket.getaddrinfo host=grid.example.com port=443",
        "allowed socket.connect host=192.0.2.53 port=443",
        "allowed subprocess.Popen program=true",
    ]


def test_without_the_offline_mode_a_lookup_in_c_is_one_line(tmp_path: Path) -> None:
    """A second hook stops the lookup after the guard, so no packet leaves this machine."""
    log = tmp_path / "outbound.log"
    code = """
def stop(event, args):
    if event == "socket.getaddrinfo":
        raise RuntimeError("stopped")
sys.addaudithook(stop)
socket.socket().connect(("grid.example.com", 80))
"""
    result = _guarded(code, f"offline=False, log={str(log)!r}")

    assert "stopped" in result.stderr
    assert _lines(log) == ["allowed socket.getaddrinfo host=grid.example.com port=80"]


def test_a_full_disk_does_not_open_the_way_out() -> None:
    result = _guarded("socket.create_connection(('192.0.2.53', 9200))", "log='/dev/full'")

    assert result.returncode == 1
    assert "the testbed reaches only this machine" in result.stderr


def test_this_machine_gives_no_line(tmp_path: Path) -> None:
    log = tmp_path / "outbound.log"
    code = "s = socket.create_server(('127.0.0.1', 0)); socket.create_connection(s.getsockname())"

    assert _guarded(code, f"log={str(log)!r}").returncode == 0
    assert log.read_text() == ""
