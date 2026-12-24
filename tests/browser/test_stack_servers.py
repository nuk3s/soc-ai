"""The stacks of the browser tests share no port, and a stopped stack leaves nothing.

Each test uses free ports that the system chose, so no variable is necessary.
"""

from __future__ import annotations

import contextlib
import os
import socket
import struct
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.browser import stack_servers
from tests.browser.stack_servers import LOOPBACK, PortBusyError

pytestmark = pytest.mark.browser

# A server with a child that listens on the same port. The argument "leave" ends the
# parent and leaves the child.
_FORKS = """
import os, socket, sys, time
listener = socket.create_server(("127.0.0.1", int(sys.argv[1])))
if os.fork() and sys.argv[2:] == ["leave"]:
    sys.exit(0)
time.sleep(600)
"""
# Linux 6.3 can limit the local ports of one socket (ip(7)). This makes Linux choose one
# known port for a connection, as it can choose any port of ip_local_port_range.
_IP_LOCAL_PORT_RANGE = 51


@pytest.fixture
def port(monkeypatch: pytest.MonkeyPatch) -> Iterator[int]:
    """A free port of the range that Linux gives to connections. No stack uses it."""
    monkeypatch.setattr(stack_servers, "_held", {})
    with socket.create_server((LOOPBACK, 0)) as probe:
        number = int(probe.getsockname()[1])
    yield number
    for held in stack_servers._held.values():
        held.close()


@contextlib.contextmanager
def _connection_from(port: int) -> Iterator[None]:
    """A connection whose local port Linux chose. The client closes it first."""
    with socket.create_server((LOOPBACK, 0)) as server, socket.socket() as client:
        try:
            only = struct.pack("=I", port << 16 | port)
            client.setsockopt(socket.IPPROTO_IP, _IP_LOCAL_PORT_RANGE, only)
        except OSError:  # an older kernel: the client asks for the port itself
            client.bind((LOOPBACK, port))
        client.connect(server.getsockname())
        accepted, _ = server.accept()
        with accepted:
            yield
            client.close()


def _start(port: int, log: Path, *arguments: str) -> stack_servers.Server:
    with log.open("wb") as out:
        command = [sys.executable, "-c", _FORKS, str(port), *arguments]
        return stack_servers.start(command, port=port, log=out, cwd=log.parent)


def _wait_for_listener(port: int) -> None:
    for _ in range(400):
        if stack_servers.listens(port):
            return
        time.sleep(0.05)
    raise AssertionError(f"nothing listens on {port}")


def test_two_servers_cannot_have_one_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stack_servers, "_names", {})
    monkeypatch.setenv("SMOKE_ONE_PORT", "20001")
    assert stack_servers.stack_port("SMOKE_ONE_PORT", 20005) == 20001
    assert stack_servers.stack_port("SMOKE_ONE_PORT", 20005) == 20001
    with pytest.raises(PortBusyError, match="SMOKE_TWO_PORT and SMOKE_ONE_PORT"):
        stack_servers.stack_port("SMOKE_TWO_PORT", 20001)


def test_a_closed_connection_blocks_a_free_port(port: int) -> None:
    """The cause of "address already in use" with ports of the range of the system."""
    with _connection_from(port):
        pass
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # as asyncio does
        with pytest.raises(OSError, match="in use"):
            server.bind((LOOPBACK, port))


def test_linux_gives_a_held_port_to_no_connection(port: int) -> None:
    stack_servers._bind(port)
    with pytest.raises(OSError, match=r"[Aa]ddress"), _connection_from(port):
        pass
    # A server still gets it.
    with socket.create_server((LOOPBACK, port)):
        assert stack_servers.listens(port)


def test_a_busy_port_names_its_owner(port: int, tmp_path: Path) -> None:
    with (
        socket.create_server((LOOPBACK, port)),
        pytest.raises(PortBusyError, match=rf"Port {port} .*pid {os.getpid()}\)"),
    ):
        _start(port, tmp_path / "log")


@pytest.mark.parametrize("arguments", [(), ("leave",)])
def test_a_stop_ends_each_process_of_the_group(
    port: int, tmp_path: Path, arguments: tuple[str, ...]
) -> None:
    server = _start(port, tmp_path / "log", *arguments)
    _wait_for_listener(port)
    if arguments:
        assert server.process.wait(timeout=20) == 0  # over, and its child listens
    assert stack_servers.listens(port)
    stack_servers.stop(server)
    assert not stack_servers.listens(port)
    with pytest.raises(ProcessLookupError):
        os.killpg(server.process.pid, 0)
    # The same port serves again at once.
    stack_servers.stop(_start(port, tmp_path / "log"))


def test_a_server_that_exits_at_its_start_is_an_error_with_its_output(
    port: int, tmp_path: Path
) -> None:
    log = tmp_path / "log"
    command = [sys.executable, "-c", "print('no such grid', flush=True); raise SystemExit(3)"]
    with log.open("wb") as out, stack_servers.running(log) as servers:
        servers.append(stack_servers.start(command, port=port, log=out, cwd=tmp_path))
        url = f"http://{LOOPBACK}:{port}/"
        with pytest.raises(RuntimeError, match=r"exited with 3(.|\n)*no such grid"):
            stack_servers.wait_until_ready(url, servers, log=log, seconds=20)
