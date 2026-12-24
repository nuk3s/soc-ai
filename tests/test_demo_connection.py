"""The connection class of the demo with copies: a bad socket, and the names of uvicorn.

``test_demo_slow_bodies.py`` plays slow clients on a real server. Here a stand-in
transport gives the errors that a client cannot cause at will.
"""

from __future__ import annotations

import asyncio
import errno
import os
import socket
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import uvicorn
from soc_ai.demo import limits
from soc_ai.demo.edge import DemoProtocol, Watch
from uvicorn.protocols.http.h11_impl import H11Protocol, RequestResponseCycle
from uvicorn.server import ServerState

REPO = Path(__file__).resolve().parent.parent
REQUEST = b"GET /api/v1/me HTTP/1.1\r\nHost: demo\r\n\r\n"


class ResetSocket:
    """A socket that the client reset. It refuses each option."""

    def fileno(self) -> int:
        return 1_000_000  # no open file has this number

    def getsockname(self) -> tuple[str, int]:
        return "127.0.0.1", 8080

    def getpeername(self) -> tuple[str, int]:
        raise OSError(errno.ENOTCONN, "not connected")

    def setsockopt(self, *_option: Any) -> None:
        raise OSError(errno.EINVAL, "no option")

    def getsockopt(self, *_option: Any) -> bytes:
        raise OSError(errno.EINVAL, "no option")


class NamelessSocket(ResetSocket):
    def getsockname(self) -> tuple[str, int]:
        raise OSError(errno.EBADF, "no address")


class Transport:
    """The parts of an asyncio transport that uvicorn and the class use."""

    def __init__(self, line: Any) -> None:
        self.line = line
        self.kept = 0
        self.closing = self.aborted = False

    def get_extra_info(self, name: str) -> Any:
        return self.line if name == "socket" else None

    def set_write_buffer_limits(self, high: int) -> None:
        assert high == limits.SOCKET_BUFFER_BYTES

    def get_write_buffer_size(self) -> int:
        return self.kept

    def write(self, _data: bytes) -> None:
        pass

    def pause_reading(self) -> None:
        pass

    def resume_reading(self) -> None:
        pass

    def is_closing(self) -> bool:
        return self.closing

    def close(self) -> None:
        self.closing = True

    def abort(self) -> None:
        self.closing = self.aborted = True


@pytest.fixture(params=["reset", "none", "unix"])
def transport(request: pytest.FixtureRequest) -> Iterator[Transport]:
    """A socket that raises, no socket, and a real Unix socket, which has no TCP option."""
    if request.param == "unix":
        ours, theirs = socket.socketpair(socket.AF_UNIX)
        with ours, theirs:
            with pytest.raises(OSError):
                ours.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, 1)
            yield Transport(ours)
    else:
        yield Transport(ResetSocket() if request.param == "reset" else None)


async def _never(_scope: Any, _receive: Any, _send: Any) -> None:
    await asyncio.Event().wait()


def connection(
    kind: Callable[..., Any] = DemoProtocol, app: Any = _never, state: ServerState | None = None
) -> Any:
    config = uvicorn.Config(app, http="h11", lifespan="off", log_config=None)
    return kind(config=config, server_state=state or ServerState(), app_state={})


def numbers(watch: Watch) -> tuple[int, int, int]:
    counts = watch.counts()
    return counts["connections"], counts["requests"], counts["ended_by_a_limit"]


# -- a socket that refuses its options -----------------------------------------------


async def test_a_connection_with_a_bad_socket_is_counted_and_forgotten(
    transport: Transport,
) -> None:
    line = connection()
    line.connection_made(transport)
    assert line.watch.lines == {line}
    assert line.server_state.connections == {line}
    assert numbers(line.watch) == (1, 0, 0)
    line.connection_lost(ConnectionResetError())
    assert not line.watch.lines
    assert not line.server_state.connections
    assert numbers(line.watch) == (0, 0, 0)


async def test_a_limit_ends_a_connection_with_a_bad_socket(transport: Transport) -> None:
    line = connection()
    line.connection_made(transport)
    line.drop()
    assert transport.aborted
    assert numbers(line.watch) == (0, 0, 1)
    line.drop()  # a second end counts nothing
    line.connection_lost(None)
    assert not line.watch.lines
    assert numbers(line.watch) == (0, 0, 1)


async def test_the_request_of_a_bad_socket_is_counted_until_it_ends(transport: Transport) -> None:
    line = connection()
    line.connection_made(transport)
    line.data_received(REQUEST)
    await asyncio.sleep(0)
    assert numbers(line.watch) == (1, 1, 0)
    line.drop()  # it cancels the request
    line.connection_lost(None)
    assert line.watch.lines == {line}, "the request still works, so its count must stay"
    await asyncio.wait(line.server_state.tasks)
    assert not line.watch.lines
    assert numbers(line.watch) == (0, 0, 1)


async def test_a_bad_socket_does_not_stop_the_look_at_the_other_connections(
    transport: Transport,
) -> None:
    """Each one has an answer that its client does not take."""

    async def app(_scope: Any, _receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await _never(None, None, None)

    state = ServerState()
    lines = [connection(app=app, state=state) for _ in range(3)]
    for line in lines:
        each = Transport(transport.line)
        each.kept = 100_000
        line.connection_made(each)
        line.data_received(REQUEST)
    await asyncio.sleep(0)
    watch = lines[0].watch
    assert [line.unsent() for line in lines] == [100_000] * 3
    assert lines[0].eof_received() is True
    loop = asyncio.get_running_loop()
    for line in lines:
        line._marked = loop.time() - limits.TAKE_SECONDS - 200
    watch._look(loop)
    assert numbers(watch) == (0, 3, 3)
    for line in lines:
        line.connection_lost(None)
        line._cancel()
    await asyncio.wait(state.tasks)
    assert not watch.lines


async def test_a_socket_with_no_address_ends_and_leaves_no_count() -> None:
    line = connection()
    transport = Transport(NamelessSocket())
    line.connection_made(transport)
    assert transport.aborted
    line.connection_lost(None)
    assert not line.watch.lines
    assert not line.server_state.connections
    assert numbers(line.watch) == (0, 0, 0)


async def test_an_error_of_uvicorn_at_the_end_still_forgets_the_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fails(_self: Any, _exc: Any) -> None:
        raise RuntimeError

    line = connection()
    line.connection_made(Transport(None))
    monkeypatch.setattr(H11Protocol, "connection_lost", fails)
    with pytest.raises(RuntimeError):
        line.connection_lost(None)
    assert not line.watch.lines


async def test_a_limit_that_ends_a_request_leaves_no_error_in_the_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The defect: uvicorn logged an error and a status 500 for each such request.

    asyncio tells the end of the connection after the cancel, so the request ended while
    uvicorn still took the client for present.
    """
    line = connection()
    line.connection_made(Transport(None))
    line.data_received(REQUEST)
    await asyncio.sleep(0)
    line.drop()
    await asyncio.wait(line.server_state.tasks)
    line.connection_lost(None)
    assert [r.getMessage() for r in caplog.records] == []
    assert not line.watch.lines


# -- bytes that are no HTTP -------------------------------------------------------------

CHUNKED = b"POST /api/v1/me HTTP/1.1\r\nHost: demo\r\nTransfer-Encoding: chunked\r\n\r\n"


@pytest.mark.parametrize("started", [False, True])
async def test_a_bad_chunk_leaves_one_line_in_the_log_and_no_traceback(
    caplog: pytest.LogCaptureFixture, started: bool
) -> None:
    """The app still works on the request, and it answers after uvicorn refused the bytes."""
    bad = asyncio.Event()

    async def app(_scope: Any, _receive: Any, send: Any) -> None:
        start = {"type": "http.response.start", "status": 200, "headers": []}
        if started:
            await send(start)
            await send({"type": "http.response.body", "body": b"part", "more_body": True})
        await bad.wait()
        if not started:
            await send(start)
        await send({"type": "http.response.body", "body": b"x", "more_body": False})

    line = connection(app=app)
    transport = Transport(None)
    line.connection_made(transport)
    line.data_received(CHUNKED)
    await asyncio.sleep(0)
    line.data_received(b"zz\r\n")
    assert transport.closing
    bad.set()
    await asyncio.wait(line.server_state.tasks)
    line.connection_lost(None)
    assert [(r.levelname, r.getMessage(), r.exc_info) for r in caplog.records] == [
        ("WARNING", "Invalid HTTP request received.", None)
    ]
    assert not line.watch.lines


# -- the connection that ends for a new one ------------------------------------------------


@pytest.mark.parametrize(
    ("idle", "busy", "ends"),
    [
        ([30.0, 5.0, 0.1], [170.0], "idle 0"),  # the oldest idle one
        ([0.5, 0.1], [170.0, 60.0], "busy 0"),  # a young one waits for its first request
        ([0.5, 0.1], [], "idle 0"),
        ([0.5, 0.4, 0.1], [170.0], "idle 0"),  # a flood of young ones ends its own
    ],
)
def test_the_connection_that_ends_for_a_new_one(
    monkeypatch: pytest.MonkeyPatch, idle: list[float], busy: list[float], ends: str
) -> None:
    monkeypatch.setattr(limits, "CONNECTIONS", 5)
    now = 1_000.0
    crowd: Any = [
        SimpleNamespace(at_work=name == "busy", since=now - age, name=f"{name} {number}")
        for name, ages in (("idle", idle), ("busy", busy))
        for number, age in enumerate(ages)
    ]
    chosen: Any = Watch._least(crowd, now)
    assert chosen.name == ends


# -- the names of uvicorn --------------------------------------------------------------

# DemoProtocol overrides these methods of H11Protocol, so uvicorn must have and call them.
_METHODS = (
    "connection_made",
    "connection_lost",
    "eof_received",
    "on_response_complete",
    "_should_upgrade",
)
# It reads these attributes of the connection, and replaces ``app``.
_CONNECTION = ("app", "client", "cycle", "loop", "server_state", "transport")
# It reads these attributes of the request, and it sets ``keep_alive``.
_REQUEST = ("disconnected", "keep_alive", "more_body", "response_complete", "response_started")


def _changed(name: str) -> str:
    return (
        f"uvicorn changed {name}: check soc_ai/demo/edge.py DemoProtocol "
        "and run tests/test_demo_slow_bodies.py"
    )


@pytest.mark.parametrize("name", _METHODS)
def test_uvicorn_has_each_method_that_the_class_overrides(name: str) -> None:
    # Not hasattr: asyncio.Protocol has some of the names too.
    assert callable(vars(H11Protocol).get(name)), _changed(f"H11Protocol.{name}")


@pytest.mark.parametrize("name", _CONNECTION)
async def test_uvicorn_has_each_attribute_of_the_connection(name: str) -> None:
    assert name in vars(connection(H11Protocol)), _changed(f"H11Protocol.{name}")


@pytest.mark.parametrize("name", _REQUEST)
async def test_uvicorn_has_each_attribute_of_the_request(name: str) -> None:
    line = connection(H11Protocol)
    line.connection_made(Transport(None))
    line.data_received(REQUEST)
    cycle = getattr(line, "cycle", None)
    for task in line.server_state.tasks:
        task.cancel()
    assert isinstance(cycle, RequestResponseCycle), _changed("H11Protocol.cycle")
    assert name in vars(cycle), _changed(f"RequestResponseCycle.{name}")


# -- another system ----------------------------------------------------------------------


@pytest.mark.parametrize("demo", ["false", "true"])
def test_an_app_with_no_copies_needs_no_name_of_linux(tmp_path: Path, demo: str) -> None:
    """A real deployment and the replay demo load no part of the connection class."""
    script = (
        "import sys, socket\n"
        "sys.modules['termios'] = sys.modules['fcntl'] = None\n"
        "vars(socket).pop('TCP_USER_TIMEOUT', None)\n"
        "from soc_ai.main import create_app\n"
        "create_app()\n"
        "print('soc_ai.demo.edge' in sys.modules)\n"
    )
    env = {
        "PATH": os.environ["PATH"],
        "PYTHONPATH": str(REPO),
        "HOME": str(tmp_path),
        "SOC_AI_DATA_DIR": str(tmp_path / "data"),
        "SOC_AI_DEMO": demo,
        "SOC_AI_DEMO_COPIES": "0",
        "API_AUTH_REQUIRED": "false",
        "ES_HOSTS": "http://127.0.0.1:9200",
        "SO_HOST": "http://127.0.0.1:9200",
        "SO_USERNAME": "demo",
        "SO_PASSWORD": "changeme",
        "LITELLM_BASE_URL": "http://127.0.0.1:9200",
    }
    done = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip().endswith("False")
