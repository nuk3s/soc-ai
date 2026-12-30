"""The ports and the processes of the stacks of the browser tests.

Each server of a stack has one port for the whole session. ``stack_port`` refuses a
number that another server has. The session holds each port from its start to its end
(``hold_ports``), because a module can stop its stack and start it again later. Between
the two, Linux gives a free port of its own range (``ip_local_port_range``) to any
connection as its local port. The closed connection then keeps the port for 60 s, and
the next start of the stack failed with "address already in use".

``start`` names the owner of a busy port. ``stop`` ends the whole process group and
waits until no process listens on the port.
"""

from __future__ import annotations

import contextlib
import errno
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO

REPO = Path(__file__).resolve().parents[2]
# The repo's own interpreter (uv-managed venv). Fall back to the runner's python
# (uv sets sys.executable to the project venv under ``uv run``).
_VENV_PY = REPO / ".venv" / "bin" / "python"
PY = str(_VENV_PY) if _VENV_PY.exists() else sys.executable

LOOPBACK = "127.0.0.1"
# The app refuses more than 1,200 requests of one address in a minute. The whole suite is
# one address, and a test that opens each page of a list can send more than that.
RATE_LIMIT = "100000"
# Linux keeps the port of a closed connection for 60 s.
_CLOSED_CONNECTION_S = 65.0
_STOP_S = 10.0

_names: dict[int, str] = {}
_held: dict[int, socket.socket] = {}


class PortBusyError(RuntimeError):
    """Another process has the port of a server of the tests."""


def stack_port(variable: str, default: int) -> int:
    """The port of one server: the value of the environment variable, or the default."""
    port = int(os.environ.get(variable, default))
    if (other := _names.setdefault(port, variable)) != variable:
        raise PortBusyError(f"{variable} and {other} both name port {port}. Give each its own.")
    return port


@contextlib.contextmanager
def hold_ports() -> Iterator[None]:
    """Hold each port of ``stack_port`` that is free now. ``start`` takes the others."""
    try:
        for port in _names:
            with contextlib.suppress(OSError):
                _bind(port)
        yield
    finally:
        while _held:
            _held.popitem()[1].close()


def _bind(port: int) -> None:
    """Bind the port and do not listen on it.

    Linux gives a bound port to no connection. A server can still bind the port, because
    both sockets set SO_REUSEADDR and this one never listens.
    """
    if port in _held:
        return
    holder = socket.socket()
    try:
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        holder.bind((LOOPBACK, port))
    except OSError:
        holder.close()
        raise
    _held[port] = holder


def _sockets(port: int) -> Iterator[tuple[bool, str]]:
    """The TCP sockets with this local port: whether each one listens, and its inode."""
    for table in ("tcp", "tcp6"):
        with contextlib.suppress(FileNotFoundError):
            for line in Path("/proc/net", table).read_text().splitlines()[1:]:
                field = line.split()
                if int(field[1].rpartition(":")[2], 16) == port:
                    yield field[3] == "0A", field[9]


def listens(port: int) -> bool:
    return any(listening for listening, _ in _sockets(port))


def owner(port: int) -> str:
    """The processes with a socket on the port. No arguments: they can hold a secret."""
    own = {str(os.fstat(held.fileno()).st_ino) for held in _held.values()}
    inodes = {inode for _, inode in _sockets(port)} - own
    found = set()
    for link in Path("/proc").glob("[0-9]*/fd/*"):
        with contextlib.suppress(OSError):
            target = os.readlink(link)
            if target.startswith("socket:[") and target[8:-1] in inodes:
                process = link.parents[1]
                found.add(f"{(process / 'comm').read_text().strip()} (pid {process.name})")
    if found:
        return ", ".join(sorted(found))
    if inodes:
        return "a closed connection, or a process of another user"
    return "no process that this user can see"


def _take(port: int) -> None:
    """Hold the port for a server. Wait for a closed connection, and for nothing else."""
    deadline = time.monotonic() + _CLOSED_CONNECTION_S
    while True:
        refused: OSError | None = None
        try:
            _bind(port)
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            refused = error
        # A listener with SO_REUSEPORT or on another address can share a bind.
        if refused is None and not listens(port):
            return
        if listens(port) or time.monotonic() > deadline:
            name = _names.get(port, "a server of the tests")
            raise PortBusyError(
                f"Port {port} ({name}) is busy. Its owner: {owner(port)}. "
                "Stop that process, or set the variable to a free port."
            ) from refused
        time.sleep(0.5)


@dataclass(frozen=True)
class Server:
    process: subprocess.Popen[bytes]
    port: int


def start(
    command: Sequence[str],
    *,
    port: int,
    log: IO[bytes],
    cwd: Path,
    env: dict[str, str] | None = None,
) -> Server:
    """Start a server in a process group of its own. A busy port is an error."""
    _take(port)
    process = subprocess.Popen(
        command, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True
    )
    return Server(process, port)


def start_grid(port: int, log: IO[bytes], *flags: str) -> Server:
    """The mock of Elasticsearch and of the LLM gateway."""
    script = str(REPO / "scripts" / "demo" / "mock_es.py")
    return start([PY, script, "--port", str(port), *flags], port=port, log=log, cwd=REPO)


def start_app(port: int, log: IO[bytes], *flags: str, cwd: Path, env: dict[str, str]) -> Server:
    """The real app. ``cwd`` is outside of the repository, so the app reads no .env."""
    command = [PY, "-m", "uvicorn", "soc_ai.main:app", "--host", LOOPBACK, "--port", str(port)]
    return start([*command, *flags], port=port, log=log, cwd=cwd, env=env)


def _signal(server: Server, number: int) -> bool:
    """Send a signal to the group of the server. False when the group has no process."""
    try:
        os.killpg(server.process.pid, number)
    except ProcessLookupError:
        return False
    return True


def stop(server: Server) -> None:
    """End the server and each process that it started, and wait for the free port.

    The server can be over while a child of it still listens, so the group gets the
    signal in each case.
    """
    for number in (signal.SIGTERM, signal.SIGKILL):
        _signal(server, number)
        deadline = time.monotonic() + _STOP_S
        while time.monotonic() < deadline:
            over = server.process.poll() is not None
            if over and not _signal(server, 0) and not listens(server.port):
                return
            time.sleep(0.05)
    raise PortBusyError(
        f"The server on port {server.port} did not stop. Its owner: {owner(server.port)}."
    )


def healthy(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:
            return bool(resp.status == 200)
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
        return False


@contextlib.contextmanager
def running(log: Path) -> Iterator[list[Server]]:
    """A list for the servers of one stack. The end stops them, the last one first.

    ``log`` is the output of the servers. An error of the start holds its text.
    """
    servers: list[Server] = []
    try:
        yield servers
    finally:
        failed = []
        for server in reversed(servers):
            try:
                stop(server)
            except PortBusyError as error:  # stop the others too
                failed.append(str(error))
        if failed:
            raise PortBusyError("\n".join([*failed, log.read_text(errors="replace")[-2000:]]))


def wait_until_ready(url: str, servers: Sequence[Server], *, log: Path, seconds: float) -> None:
    """Wait until each server listens and ``url`` answers 200, with each process alive."""
    deadline = time.monotonic() + seconds
    while True:
        for server in servers:
            if (code := server.process.poll()) is not None:
                raise RuntimeError(
                    f"The server on port {server.port} exited with {code} at its start. "
                    f"Owner of the port: {owner(server.port)}.\n{log.read_text(errors='replace')}"
                )
        if all(listens(server.port) for server in servers) and healthy(url):
            return
        if time.monotonic() > deadline:
            raise RuntimeError(
                f"{url} did not answer in {seconds:.0f} s.\n{log.read_text(errors='replace')}"
            )
        time.sleep(0.1)
