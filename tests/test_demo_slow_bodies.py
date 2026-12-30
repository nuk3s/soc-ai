"""No connection of the interactive demo stays open without a bound.

A client that sent one byte of a body each second took the hosted demo to its memory
limit: a layer of Starlette lost the cancel of the time limit, and no count held the
request. A client that took no file did the same with the memory of its sockets. Each
test plays one such client on a real server with short limits.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import struct
import time
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import pytest_asyncio
import uvicorn
from scripts.demo import load_check
from soc_ai.demo import edge, egress, limits
from soc_ai.demo.edge import (
    Bodies,
    BodyClock,
    DemoDoor,
    DemoProtocol,
    FilePlaces,
    Share,
    Watch,
)
from soc_ai.demo.open_routes import find_route
from starlette.datastructures import Headers
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import FileResponse

from tests.demo_app import STATUS, Demo, running_demo, touch
from tests.demo_app import until as reached

pytestmark = pytest.mark.asyncio(loop_scope="module")

WRITE = "/api/v1/alerts/assign"
FILE = "/app/assets/large.js"
FILE_BYTES = 400_000


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("slow"), soc_ai_demo_copies=30) as demo:
        yield demo


@pytest_asyncio.fixture(loop_scope="module")
async def demo(app_demo: Demo) -> AsyncIterator[Demo]:
    yield app_demo
    await app_demo.fresh()


class Line:
    """One connection of a client."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer

    async def end(self, seconds: float = 10) -> bytes:
        """What came until the server ended the connection. Fails when it does not."""
        got = b""
        async with asyncio.timeout(seconds):
            with contextlib.suppress(ConnectionError):
                while part := await self.reader.read(65_536):
                    got += part
        # After an error of the connection, the reader raises it before it gives what came.
        return got + bytes(self.reader._buffer)  # type: ignore[attr-defined]


class LoopClock:
    """The clock of the event loop, which a test can stop and move.

    The limits of the server read this clock. On a busy machine, a client and the server of
    a test both stop for some time, and a real clock counts that time against the client.
    """

    def __init__(self, real: Callable[[], float]) -> None:
        self._real = real
        self._ahead = 0.0
        self._stopped: float | None = None

    def time(self) -> float:
        return self._real() + self._ahead if self._stopped is None else self._stopped

    def stop(self) -> None:
        """From here on, no timer ends before :meth:`move`. See :func:`turns`."""
        self._stopped = self.time()

    def move(self, seconds: float) -> None:
        if self._stopped is None:
            self._ahead += seconds
        else:
            self._stopped += seconds

    def go(self) -> None:
        self._ahead = self.time() - self._real()
        self._stopped = None


async def turns(true: Callable[[], bool], what: str, seconds: float = 30) -> None:
    """Wait for a state while the clock of the loop is stopped, so with no timer."""
    end = time.monotonic() + seconds
    while not true():
        assert time.monotonic() < end, f"not reached in {seconds:g} s: {what}"
        await asyncio.sleep(0)


class Server:
    """The demo on a real socket."""

    def __init__(self, demo: Demo, port: int) -> None:
        self.demo = demo
        self.port = port
        self.origin = f"http://127.0.0.1:{port}"
        self.watch: Watch | None = None
        self._lines: list[Line] = []

    @property
    def door(self) -> DemoDoor:
        layer: Any = self.demo.app.middleware_stack
        while not isinstance(layer, DemoDoor):
            layer = layer.app
        return layer

    async def open(self, first: str = "", source: str = "127.0.0.1", buffer: int = 0) -> Line:
        line = socket.socket()
        if buffer:
            line.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buffer)
            # The parts of a real network. Those of the loopback interface have 64 KB.
            line.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1_400)
        line.setblocking(False)
        line.bind((source, 0))
        await asyncio.get_running_loop().sock_connect(line, ("127.0.0.1", self.port))
        reader, writer = await asyncio.open_connection(sock=line, limit=1_024)
        writer.write(first.encode())
        self._lines.append(Line(reader, writer))
        return self._lines[-1]

    def head(self, method: str, path: str, *more: str) -> str:
        host = f"Host: 127.0.0.1:{self.port}"
        return "\r\n".join(
            [f"{method} {path} HTTP/1.1", host, f"Origin: {self.origin}", *more, "", ""]
        )

    def visitor(self, source: str = "127.0.0.9") -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.origin,
            headers={"Origin": self.origin},
            timeout=30,
            transport=httpx.AsyncHTTPTransport(local_address=source),
        )

    async def until(self, true: Callable[[], bool], seconds: float = 10) -> None:
        async with asyncio.timeout(seconds):
            while not true():  # noqa: ASYNC110 - the counts have no event
                await asyncio.sleep(0.01)

    def is_empty(self) -> bool:
        """Nothing is left of any request, in no count."""
        assert self.watch is not None
        counts = self.watch.counts()
        counts.pop("ended_by_a_limit")
        return (
            not any(counts.values())
            and not self.watch.lines
            and len(self.demo.edge.bodies) == 0
            and not self.door.by_address
            and not self.door.files._present
        )

    def close(self) -> None:
        for line in self._lines:
            line.writer.close()


@contextlib.asynccontextmanager
async def serve(demo: Demo, monkeypatch: pytest.MonkeyPatch, http: Any) -> AsyncIterator[Server]:
    listener = socket.create_server(("127.0.0.1", 0), backlog=1_024)
    # The clients of this process connect too, and the hook would refuse them.
    monkeypatch.setattr(
        egress, "_allowed", frozenset({*(egress._allowed or ()), listener.getsockname()})
    )
    config = uvicorn.Config(demo.app, loop="asyncio", http=http, lifespan="off", log_config=None)
    server = uvicorn.Server(config)
    served = asyncio.create_task(server.serve([listener]))
    made = Server(demo, listener.getsockname()[1])
    try:
        async with asyncio.timeout(10):
            while not server.started:  # noqa: ASYNC110 - uvicorn has no event
                await asyncio.sleep(0.01)
        made.watch = edge._WATCHES.setdefault(server.server_state, Watch())
        yield made
    finally:
        # A test that fails can leave a request, and the server would wait for it.
        for line in list(made.watch.lines if made.watch else ()):
            line.drop()
            line._cancel()
        made.close()
        server.should_exit = True
        await served


@pytest_asyncio.fixture(loop_scope="module")
async def server(demo: Demo, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Server]:
    monkeypatch.setattr(edge, "_LOOK_SECONDS", 0.05)
    async with serve(demo, monkeypatch, DemoProtocol) as made:
        yield made


@pytest_asyncio.fixture(loop_scope="module")
async def clock(server: Server, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[LoopClock]:
    loop = asyncio.get_running_loop()
    made = LoopClock(loop.time)
    monkeypatch.setattr(loop, "time", made.time)
    yield made
    made.go()  # the end of the server needs its timers


@pytest.fixture
def parts(monkeypatch: pytest.MonkeyPatch) -> Counter[BodyClock]:
    """The number of parts that the server took of each body that it waited for."""
    took: Counter[BodyClock] = Counter()
    real = BodyClock.receive

    async def receive(clock: BodyClock) -> Any:
        if not clock.unread:
            return await real(clock)
        took[clock] += 0  # the server waits for this body
        message = await real(clock)
        took[clock] += message["type"] == "http.request"
        return message

    monkeypatch.setattr(BodyClock, "receive", receive)
    return took


@pytest.fixture
def with_file(server: Server, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Server:
    """A large file of the console. A checkout with no built console has none."""
    path = tmp_path / "large.js"
    path.write_bytes(b"x" * FILE_BYTES)
    real = server.door.app

    async def app(scope: Any, receive: Any, send: Any) -> None:
        if scope["path"] == FILE:
            await FileResponse(path)(scope, receive, send)
        else:
            await real(scope, receive, send)

    monkeypatch.setattr(server.door, "app", app)
    return server


async def drip(line: Line, chunked: bool, pause: float = 0.02) -> None:
    """One byte of a body again and again, until the connection ends.

    The bytes go to the socket itself. A write of asyncio that fails ends the connection of
    the client, and an answer that the client did not read yet is then lost.
    """
    raw = line.writer.get_extra_info("socket")
    with (
        contextlib.suppress(OSError),
        socket.fromfd(raw.fileno(), raw.family, raw.type) as own,
    ):
        while not line.writer.is_closing() and not line.reader.at_eof():
            own.send(b"1\r\nx\r\n" if chunked else b"x")
            await asyncio.sleep(pause)


async def body_seconds_pass(server: Server, clock: LoopClock, parts: Counter[BodyClock]) -> None:
    """Move the stopped clock by the time limit of a body, while each client drips.

    The server takes a new part of each body in each step. So a limit that starts again with
    each part never ends a wait here. The clock then stands still at the limit, so no later
    limit of the connection can end the wait in its place.
    """
    waits = server.door.bodies._waits
    await turns(lambda: not any(wait.ended for wait in waits), "the end of the crowd")
    held = [wait.clock for wait in waits]
    assert held
    for _ in range(3):
        clock.move(limits.BODY_SECONDS / 4)
        before = parts.copy()
        await turns(
            lambda before=before: (  # type: ignore[misc]
                len(waits) < len(held) or all(parts[each] > before[each] for each in held)
            ),
            "a new part of each body",
        )
        assert [wait.clock for wait in waits] == held, "a wait ended before the limit"
    clock.move(limits.BODY_SECONDS / 4)
    await turns(lambda: not waits, "the end of each wait at the limit")


# -- the time limit of a body --------------------------------------------------


@pytest.mark.parametrize("steps", range(8))
async def test_a_part_that_comes_with_the_end_of_the_time_does_not_save_the_request(
    steps: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The defect: with 1 step between the two, the layer lost the cancel, and it never ended."""
    monkeypatch.setattr(edge, "_BODY_SECONDS", 60.0)
    loop = asyncio.get_running_loop()
    parts: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    clock = BodyClock(parts.get, unread=True)
    ended = asyncio.Event()

    async def app(_scope: Any, receive: Any, _send: Any) -> None:
        with pytest.raises(edge._Refused) as refused:
            await Bodies().read(Headers({"content-length": "100"}), receive, clock)
        assert refused.value.refusal is edge.REFUSE_SLOW_BODY
        ended.set()

    async def passes(request: Any, call_next: Callable[[Any], Awaitable[Any]]) -> Any:
        return await call_next(request)

    def end(left: int) -> None:
        if left:
            loop.call_soon(end, left - 1)
        else:
            clock.end()

    def part_and_end() -> None:
        parts.put_nowait({"type": "http.request", "body": b"x", "more_body": True})
        end(steps)

    layers = BaseHTTPMiddleware(BaseHTTPMiddleware(app, passes), passes)
    scope = {"type": "http", "method": "POST", "path": "/", "headers": []}
    request = asyncio.create_task(layers(scope, clock.receive, lambda _message: asyncio.sleep(0)))
    loop.call_later(0.02, part_and_end)
    try:
        await asyncio.wait_for(ended.wait(), 5)
    finally:
        request.cancel()
        await asyncio.wait({request})


@pytest.mark.parametrize("chunked", [False, True])
@pytest.mark.parametrize("http", [DemoProtocol, "h11", "httptools"])
async def test_a_slow_body_gets_the_refusal_and_loses_its_connection(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, http: Any, chunked: bool
) -> None:
    monkeypatch.setattr(edge, "_BODY_SECONDS", 0.3)
    length = "Transfer-Encoding: chunked" if chunked else "Content-Length: 30000"
    async with serve(demo, monkeypatch, http) as server:
        started = time.monotonic()
        lines = [await server.open(server.head("POST", WRITE, length)) for _ in range(20)]
        drips = [asyncio.create_task(drip(line, chunked)) for line in lines]
        ends = await asyncio.gather(*(line.end() for line in lines))
        assert time.monotonic() - started >= 0.3
        await asyncio.gather(*drips)
        answered = [end for end in ends if end]
        assert answered, "the refusal reached no client"
        for end in answered:
            assert end.startswith(b"HTTP/1.1 408 ")
            assert b"connection: close" in end.lower()
        await server.until(lambda: len(demo.edge.bodies) == 0 and server.door.awaited == 0)


@pytest.mark.parametrize("chunked", [False, True])
async def test_a_slow_body_costs_no_work_of_the_layers_of_the_app(
    server: Server,
    clock: LoopClock,
    parts: Counter[BodyClock],
    monkeypatch: pytest.MonkeyPatch,
    chunked: bool,
) -> None:
    """Each of these layers starts two tasks for each byte. A complete body still passes."""
    seen: list[str] = []
    real = server.door.app

    async def app(scope: Any, receive: Any, send: Any) -> None:
        seen.append(f"{scope['method']} {scope['path']}")
        await real(scope, receive, send)

    monkeypatch.setattr(server.door, "app", app)
    length = "Transfer-Encoding: chunked" if chunked else "Content-Length: 30000"
    clock.stop()
    line = await server.open(server.head("POST", WRITE, length))
    slow = asyncio.create_task(drip(line, chunked, pause=0))
    await turns(lambda: len(parts) == 1, "the wait for the body")
    await body_seconds_pass(server, clock, parts)
    clock.go()
    assert (await line.end()).startswith(b"HTTP/1.1 408 ")
    await slow
    assert seen == []
    async with server.visitor() as client:
        await client.get(STATUS)
        body = {"rule_name": "no such rule", "unassign": True}
        assert (await client.post(WRITE, json=body)).status_code == 200
    assert seen == [f"GET {STATUS}", f"POST {WRITE}"]
    await server.until(server.is_empty)


@pytest.mark.parametrize("chunked", [False, True])
async def test_a_body_above_the_largest_size_is_refused(server: Server, chunked: bool) -> None:
    """A chunked body states no size, so the count of its parts holds the limit."""
    length = f"Content-Length: {limits.WRITE_BODY_BYTES + 1}"
    head = server.head("POST", WRITE, "Transfer-Encoding: chunked" if chunked else length)
    line = await server.open(head)
    part = b"x" * 8_192
    for _ in range(5 if chunked else 0):
        line.writer.write(b"2000\r\n" + part + b"\r\n")
        await asyncio.sleep(0.01)
    end = await line.end()
    assert end.startswith(b"HTTP/1.1 413 ")
    await server.until(server.is_empty)


async def test_the_largest_body_on_a_slow_line_passes(
    server: Server, clock: LoopClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """32 KB in 4 s, which is a line with 64 kbit in one second. The test moves the clock."""
    came = 0
    real = DemoProtocol.data_received

    def data_received(line: DemoProtocol, data: bytes) -> None:
        nonlocal came
        came += len(data)
        real(line, data)

    async with server.visitor() as client:
        await client.get(STATUS)
        cookie = "; ".join(f"{name}={value}" for name, value in client.cookies.items())
    body = b'{"rule_name": "no such rule", "unassign": true}'.ljust(limits.WRITE_BODY_BYTES)
    head = server.head("POST", WRITE, f"Content-Length: {len(body)}", f"Cookie: {cookie}")
    clock.stop()
    line = await server.open(head.replace("\r\n\r\n", "\r\nContent-Type: application/json\r\n\r\n"))
    await turns(lambda: server.door.awaited == 1, "the wait for the body")
    monkeypatch.setattr(DemoProtocol, "data_received", data_received)
    for at in range(0, len(body), 1_024):
        clock.move(0.125)
        line.writer.write(body[at : at + 1_024])
        sent = at + 1_024
        await turns(lambda sent=sent: came >= sent or not server.door.awaited, "a part")  # type: ignore[misc]
        if not server.door.awaited:
            break  # the whole body came, or the server refused it
    clock.go()
    async with asyncio.timeout(20):
        assert (await line.reader.readline()).startswith(b"HTTP/1.1 200 ")


async def test_the_crowd_loses_a_wait_and_a_single_visitor_does_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(limits, "BODIES_AWAITED", 4)
    bodies = Bodies()

    async def never() -> dict[str, Any]:
        await asyncio.Event().wait()
        raise AssertionError

    def wait(visitor: str, address: str) -> asyncio.Task[bytes]:
        shares = (Share(visitor, 1, 1), Share(address, 1, 1))
        clock = BodyClock(never, unread=True)
        return asyncio.create_task(bodies.read(Headers(), clock.receive, clock, shares))

    single = wait("visitor", "home")
    await asyncio.sleep(0)
    crowd = []
    for number in range(20):
        crowd.append(wait(f"cookie {number % 3}", "attacker"))
        await asyncio.sleep(0.005)
    await reached(lambda: sum(task.done() for task in crowd) >= 17, "the end of 17 waits")
    assert not single.done()
    assert sum(task.done() for task in crowd) == 17
    assert len(bodies) == 4
    for task in (single, *crowd):
        task.cancel()
    await asyncio.wait({single, *crowd})
    assert len(bodies) == 0


# -- the counts ------------------------------------------------------------------


async def test_the_counts_return_to_zero_after_an_attack(
    server: Server, clock: LoopClock, parts: Counter[BodyClock]
) -> None:
    """The pile of the defect. Each request ends, and a normal visitor acts meanwhile."""
    assert server.watch is not None
    async with server.visitor() as other:
        await other.get(STATUS)
        clock.stop()
        lines = []
        for number in range(300):
            length = "Transfer-Encoding: chunked" if number % 2 else "Content-Length: 30000"
            lines.append(await server.open(server.head("POST", WRITE, length)))
        drips = [
            asyncio.create_task(drip(line, n % 2 == 1, pause=0)) for n, line in enumerate(lines)
        ]
        await turns(lambda: len(parts) == 300, "the wait for each body")
        assert (await touch(other)).status_code == 200
        assert server.watch.counts()["bodies"] <= limits.BODIES_AWAITED + 300
        await body_seconds_pass(server, clock, parts)
        clock.go()
        await asyncio.gather(*(line.end() for line in lines))
        await asyncio.gather(*drips)
        assert (await other.get("/api/v1/me")).status_code == 200
    await server.until(server.is_empty)


async def test_two_addresses_with_chunked_bodies_do_not_refuse_the_writes_of_a_third(
    server: Server,
) -> None:
    async with server.visitor() as other:
        await other.get(STATUS)
        head = server.head("POST", WRITE, "Transfer-Encoding: chunked")
        for number in range(400):
            await server.open(head, source=f"127.0.0.{5 + number % 2}")
        await server.until(lambda: server.door.awaited >= limits.BODIES_AWAITED)
        for _ in range(5):
            assert (await touch(other)).status_code == 200
            assert (await other.get("/api/v1/me")).status_code == 200


async def test_a_request_that_loses_its_cancel_still_ends(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last barrier in the app: the connection ends, and the cancel comes again."""
    monkeypatch.setattr(limits, "WORK_SECONDS", 0.2)
    monkeypatch.setattr(edge, "_CANCEL_AGAIN_SECONDS", 0.2)
    lost = 0

    async def stuck(_scope: Any, _receive: Any, _send: Any) -> None:
        nonlocal lost
        while lost < 2:
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                lost += 1
        await asyncio.Event().wait()

    monkeypatch.setattr(server.door, "app", stuck)
    line = await server.open(server.head("GET", "/api/v1/me"))
    assert await line.end() == b""
    await server.until(server.is_empty)
    assert lost == 2


async def test_the_load_check_reads_the_counts_and_no_route_gives_them(server: Server) -> None:
    line = await server.open()
    await server.until(lambda: (load_check.door_counts(os.getpid()) or {}).get("connections") == 1)
    line.writer.close()
    await server.until(lambda: (load_check.door_counts(os.getpid()) or {}).get("connections") == 0)


# -- the other waits of a connection -------------------------------------------------


@pytest.mark.parametrize("start", ["", "GET /api/v1/me HTTP/1.1\r\nHost: x\r\nX-A: "])
async def test_a_client_with_no_whole_request_loses_its_connection(
    server: Server, monkeypatch: pytest.MonkeyPatch, start: str
) -> None:
    """No request line, and headers that come one byte at a time."""
    monkeypatch.setattr(limits, "HEAD_SECONDS", 0.3)
    line = await server.open(start)
    dripping = asyncio.create_task(drip(line, False)) if start else None
    assert await line.end() == b""
    if dripping:
        await dripping
    await server.until(server.is_empty)


async def test_a_second_request_has_the_same_limit(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    line = await server.open(server.head("GET", "/healthz") + "GET /")
    async with asyncio.timeout(10):
        assert (await line.reader.readline()).startswith(b"HTTP/1.1 200 ")
    # Only now. The first request must not lose its connection to this limit.
    monkeypatch.setattr(limits, "HEAD_SECONDS", 0.3)
    assert b"HTTP/1.1 " not in await line.end()
    # uvicorn ends an idle connection after 5 s, and that end is not in this count.
    assert server.watch is not None and server.watch.ended == 1


@pytest.mark.parametrize("pause", [None, 0.02])
async def test_a_client_that_takes_no_answer_loses_its_connection(
    with_file: Server, monkeypatch: pytest.MonkeyPatch, pause: float | None
) -> None:
    """25 requests at one time, and no read, or one byte in each pause."""
    server = with_file
    line = await server.open(server.head("GET", FILE) * 25, buffer=4_096)
    line.writer.transport.pause_reading()  # type: ignore[attr-defined]
    assert server.watch is not None
    await server.until(
        lambda: (
            server.watch is not None
            and server.watch.ended == 0
            and any(each.unsent() for each in server.watch.lines)
        )
    )
    (held,) = server.watch.lines
    # Only now, so the test sees the connection before the limit can end it.
    monkeypatch.setattr(limits, "TAKE_SECONDS", 0.5)
    monkeypatch.setattr(limits, "TAKE_BYTES_PER_SECOND", 100_000)
    raw = line.writer.get_extra_info("socket")
    most = 0
    started = time.monotonic()
    while held.open and time.monotonic() - started < 10:
        most = max(most, held.unsent())
        assert len(held.works) == 1, "one connection has more than one answer at work"
        assert server.door.counts()["files"] == 1
        await asyncio.sleep(pause or 0.02)
        if pause:
            with contextlib.suppress(OSError):
                socket.fromfd(raw.fileno(), raw.family, raw.type).recv(1)
    assert not held.open
    # The buffer of the system, the part in the app, and the high mark of the transport.
    assert most <= 2 * limits.SOCKET_BUFFER_BYTES + 65_536 + limits.SOCKET_BUFFER_BYTES
    await server.until(server.is_empty)


async def test_a_client_that_takes_nothing_gets_no_time_for_the_bytes_that_wait(
    with_file: Server, clock: LoopClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The part of the answer that still waits for room in the app is not taken."""
    server = with_file
    monkeypatch.setattr(limits, "TAKE_SECONDS", 0.3)
    # At this speed, the 64 KB that wait would give the client 6 s more.
    monkeypatch.setattr(limits, "TAKE_BYTES_PER_SECOND", 10_000)
    clock.stop()
    line = await server.open(server.head("GET", FILE), buffer=4_096)
    line.writer.transport.pause_reading()  # type: ignore[attr-defined]
    watch = server.watch
    assert watch is not None
    await turns(lambda: any(each.unsent() for each in watch.lines), "an answer that waits")
    for _ in range(80):  # 4 s, with one look at the connection in each step
        clock.move(0.05)
        for _ in range(5):
            await asyncio.sleep(0)
        if watch.ended:
            break
    assert watch.ended == 1
    clock.go()
    await server.until(server.is_empty)


async def test_the_end_of_an_answer_comes_soon_after_the_client_took_it(
    with_file: Server, clock: LoopClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each pause between two looks is at most an eighth of the wait so far."""
    server = with_file
    loop = asyncio.get_running_loop()
    taken = 0.0
    pauses: list[tuple[float, float]] = []

    def unsent(_line: DemoProtocol) -> int:
        nonlocal taken
        taken = taken or loop.time() + 0.4
        return limits.UNTAKEN_BYTES + 1 if loop.time() < taken else 0

    async def pause(seconds: float) -> None:
        if taken and loop.time() < taken:
            pauses.append((loop.time() - (taken - 0.4), seconds))
        clock.move(seconds)
        await asyncio.sleep(0)

    monkeypatch.setattr(DemoProtocol, "unsent", unsent)
    monkeypatch.setattr(edge, "_LOOK_SECONDS", 60.0)
    # Only for this module. The server has pauses of its own.
    monkeypatch.setattr(edge, "asyncio", SimpleNamespace(**{**vars(asyncio), "sleep": pause}))
    clock.stop()  # only the pauses take time
    line = await server.open(server.head("GET", FILE, "Connection: close"))
    assert (await line.end()).endswith(b"x" * FILE_BYTES)
    assert pauses
    # The first pause has 1 ms. The second one is for the rounding of the numbers.
    late = [(waited, seconds) for waited, seconds in pauses if seconds > 0.002 + waited / 8]
    assert not late


async def test_a_large_answer_ends_when_the_client_has_all_of_it(
    with_file: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The defect: a slow client at the end of its connection lost the last 3 KB of a file."""
    server = with_file
    left = 1
    monkeypatch.setattr(DemoProtocol, "unsent", lambda _line: left)
    line = await server.open(server.head("GET", FILE, "Connection: close"))
    await line.reader.readexactly(FILE_BYTES)
    await asyncio.sleep(0.3)
    assert server.door.counts()["files"] == 1
    left = 0
    await line.end()
    await server.until(server.is_empty)


async def test_a_request_that_the_door_refuses_ends_its_connection(
    with_file: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Else each of the 25 requests waits for its place, one after the other."""
    server = with_file
    monkeypatch.setattr(limits, "FILE_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(server.door.files, "free", 0)
    line = await server.open(server.head("GET", FILE) * 25)
    end = await line.end(3)
    assert end.count(b"HTTP/1.1 503 ") == 1
    monkeypatch.setattr(limits, "REQUESTS_HELD", 0)
    line = await server.open(server.head("GET", "/api/v1/me") * 25)
    assert (await line.end(3)).count(b"HTTP/1.1 503 ") == 1


async def test_a_client_that_ends_its_side_first_has_the_same_limit(
    with_file: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = with_file
    line = await server.open(server.head("GET", FILE), buffer=4_096)
    first = await line.reader.read(1)
    line.writer.write_eof()
    whole = first + await line.end()
    assert whole.endswith(b"x" * FILE_BYTES)  # a client that reads gets its answer
    await server.until(server.is_empty)
    line = await server.open(server.head("GET", FILE), buffer=4_096)
    line.writer.transport.pause_reading()  # type: ignore[attr-defined]
    await server.until(
        lambda: server.watch is not None and any(each.unsent() for each in server.watch.lines)
    )
    line.writer.write_eof()
    # Only now. With these limits, the connection could end before the client ends its side.
    monkeypatch.setattr(limits, "TAKE_SECONDS", 0.3)
    monkeypatch.setattr(limits, "TAKE_BYTES_PER_SECOND", 100_000)
    await server.until(server.is_empty)
    assert server.watch is not None and server.watch.ended == 1


def reset(line: Line) -> None:
    """The client leaves with no regular end."""
    raw = line.writer.get_extra_info("socket")
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    line.writer.transport.abort()


@pytest.mark.parametrize("pipelined", [False, True])
async def test_a_client_that_is_gone_gives_its_places_back(
    with_file: Server, pipelined: bool
) -> None:
    """asyncio does not see the reset when the server reads no more of the connection."""
    server = with_file
    line = await server.open(server.head("GET", FILE) * (1 + pipelined), buffer=4_096)
    # The rest fits in the buffers of the system, so the app waits for the client only.
    await line.reader.readexactly(FILE_BYTES - 30_000)
    line.writer.transport.pause_reading()  # type: ignore[attr-defined]
    if not pipelined:
        line.writer.write_eof()
    await asyncio.sleep(0.2)
    assert server.door.counts()["files"] == 1
    reset(line)
    # Far below the 20 s of a slow reader.
    await server.until(server.is_empty, 5)


async def test_a_request_with_no_client_has_the_limit_of_a_request_with_no_answer(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not the longer one of a whole request, whose client can still take the answer."""

    async def never(_scope: Any, _receive: Any, _send: Any) -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(server.door, "app", never)
    line = await server.open(server.head("GET", "/api/v1/me"))
    await server.until(lambda: server.door.held == 1)
    reset(line)
    monkeypatch.setattr(limits, "WORK_SECONDS", 0.3)
    await server.until(server.is_empty, 5)


async def test_a_slow_line_gets_the_whole_file(
    with_file: Server, clock: LoopClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A little above the lowest speed. Each part that the client took moves the clock.

    The time is 60 times shorter here, so the file takes 6 s of that clock.
    """
    server = with_file
    monkeypatch.setattr(limits, "TAKE_SECONDS", limits.TAKE_SECONDS / 60)
    monkeypatch.setattr(limits, "TAKE_BYTES_PER_SECOND", limits.TAKE_BYTES_PER_SECOND * 60)
    speed = 1.1 * limits.TAKE_BYTES_PER_SECOND
    clock.stop()
    line = await server.open(server.head("GET", FILE, "Connection: close"), buffer=8_192)
    await line.reader.readuntil(b"\r\n\r\n")
    got = b""
    while len(got) < FILE_BYTES and (part := await line.reader.read(4_096)):
        got += part
        clock.move(len(part) / speed)
    clock.go()
    assert got == b"x" * FILE_BYTES
    assert await line.end() == b""
    assert server.watch is not None and server.watch.ended == 0


async def test_too_many_connections_end_an_idle_one_of_the_crowd(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(limits, "CONNECTIONS", 20)
    async with server.visitor() as other:
        await other.get(STATUS)
        crowd = [await server.open() for _ in range(60)]
        await server.until(lambda: server.watch is not None and server.watch.ended >= 41)
        assert server.watch is not None
        assert server.watch.counts()["connections"] <= 20
        # The oldest ones of the crowd ended, and the connection of the visitor did not.
        assert await crowd[0].end() == b""
        assert (await touch(other)).status_code == 200
        assert (await other.get("/healthz")).status_code == 200


async def test_a_full_server_still_answers_the_liveness_check(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No connection is idle, and each one has a request at work."""
    monkeypatch.setattr(limits, "CONNECTIONS", 5)
    never = asyncio.Event()
    real = server.door.app

    async def slow(scope: Any, receive: Any, send: Any) -> None:
        if scope["path"] != "/healthz":
            await never.wait()
        await real(scope, receive, send)

    monkeypatch.setattr(server.door, "app", slow)
    for _ in range(5):
        await server.open(server.head("GET", "/api/v1/me"))
    await server.until(lambda: server.door.held == 5)
    async with server.visitor() as host:
        assert (await host.get("/healthz")).status_code == 200
    await server.until(lambda: server.door.held == 4)
    never.set()


@pytest.mark.parametrize("path", [WRITE, "/healthz"])
async def test_a_request_with_two_lengths_gives_no_second_request(
    server: Server, path: str
) -> None:
    """With both headers, a proxy can take the second request for a part of the first."""
    inside = server.head("GET", "/healthz")
    body = f"0\r\n\r\n{inside}"
    both = (f"Content-Length: {len(body)}", "Transfer-Encoding: chunked")
    line = await server.open(server.head("POST", path, *both) + body)
    end = await line.end(3)
    assert end.startswith(b"HTTP/1.1 400 ")
    assert end.endswith(b"\r\n\r\nInvalid HTTP request received.")
    assert end.count(b"HTTP/1.1 ") == 1
    await server.until(server.is_empty)


async def test_a_new_visitor_keeps_the_connection_until_the_first_request_comes(
    server: Server, clock: LoopClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """All connections come from one address, and each other one has a request at work."""
    monkeypatch.setattr(limits, "CONNECTIONS", 20)
    never = asyncio.Event()
    real = server.door.app

    async def slow(scope: Any, receive: Any, send: Any) -> None:
        if scope["path"] != "/healthz":
            await never.wait()
        await real(scope, receive, send)

    monkeypatch.setattr(server.door, "app", slow)
    clock.stop()  # a real one could make the visitor old, see YOUNG_SECONDS
    for _ in range(20):
        await server.open(server.head("GET", "/api/v1/me"))
    await turns(lambda: server.door.held == 20, "20 requests at work")
    watch = server.watch
    assert watch is not None
    visitor = await server.open()
    for others in range(1, 6):  # the line of the visitor needs a moment, and others come
        await server.open()
        await turns(lambda others=others: watch.ended == 1 + others, "one end for each new one")  # type: ignore[misc]
        clock.move(0.02)
    clock.go()
    visitor.writer.write(server.head("GET", "/healthz").encode())
    async with asyncio.timeout(10):
        assert (await visitor.reader.readline()).startswith(b"HTTP/1.1 200 ")
    never.set()


# -- the places of the files -------------------------------------------------------------


async def _cookie(server: Server) -> str:
    async with server.visitor() as client:
        await client.get(STATUS)
        return "Cookie: " + "; ".join(f"{k}={v}" for k, v in client.cookies.items())


def _few_places(server: Server, monkeypatch: pytest.MonkeyPatch, places: int) -> None:
    monkeypatch.setattr(limits, "FILES_HELD", places)
    monkeypatch.setattr(server.door.files, "free", places)
    monkeypatch.setattr(limits, "FILE_PATIENCE_SECONDS", 0.2)
    monkeypatch.setattr(limits, "FILE_FREE_SECONDS", 0.5)
    monkeypatch.setattr(edge, "_PLACES_LOOK_SECONDS", 0.05)


@pytest.mark.parametrize("cookies", [True, False])
async def test_a_file_that_waits_gets_the_place_of_a_client_that_takes_nothing(
    with_file: Server, monkeypatch: pytest.MonkeyPatch, cookies: bool
) -> None:
    server = with_file
    _few_places(server, monkeypatch, 4)
    monkeypatch.setattr(limits, "FILE_WAIT_SECONDS", 5.0)
    for _ in range(4):
        own = [await _cookie(server)] if cookies else []
        line = await server.open(server.head("GET", FILE, *own), buffer=4_096)
        line.writer.transport.pause_reading()  # type: ignore[attr-defined]
    await server.until(lambda: server.door.files.free == 0)
    # With no file that waits, each of them keeps its place.
    await asyncio.sleep(1)
    assert server.watch is not None and server.watch.ended == 0
    visitor = await server.open(
        server.head("GET", FILE, "Connection: close", await _cookie(server)), source="127.0.0.9"
    )
    whole = await visitor.end(10)
    assert whole.startswith(b"HTTP/1.1 200 ")
    assert whole.endswith(b"x" * FILE_BYTES)
    assert server.watch.ended == 1, "more connections ended than files waited"


async def test_a_client_that_takes_its_file_fast_enough_keeps_its_place(
    with_file: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One client reads and one does not. The file that waits gets the place of the second."""
    server = with_file
    _few_places(server, monkeypatch, 2)
    monkeypatch.setattr(limits, "FILE_BYTES_PER_SECOND", 40_000)
    reads = await server.open(server.head("GET", FILE, "Connection: close"), buffer=8_192)
    stops = await server.open(server.head("GET", FILE), buffer=4_096)
    stops.writer.transport.pause_reading()  # type: ignore[attr-defined]
    await server.until(lambda: server.door.files.free == 0)
    visitor = asyncio.create_task(_whole(server))
    got = b""
    async with asyncio.timeout(20):
        while part := await reads.reader.read(4_096):
            got += part
            await asyncio.sleep(0.02)
    assert got.endswith(b"x" * FILE_BYTES)
    assert (await visitor).endswith(b"x" * FILE_BYTES)
    assert server.watch is not None and server.watch.ended == 1


async def _whole(server: Server) -> bytes:
    head = server.head("GET", FILE, "Connection: close", await _cookie(server))
    return await (await server.open(head)).end(20)


async def test_a_request_gets_the_place_of_a_client_that_takes_no_answer(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The places of the API. No request waits for one, so the door must free it at once."""
    monkeypatch.setattr(limits, "REQUESTS_HELD", 4)
    monkeypatch.setattr(limits, "FILE_FREE_SECONDS", 60.0)
    real = server.door.app

    async def app(scope: Any, receive: Any, send: Any) -> None:
        if scope["path"] != "/api/v1/large":
            await real(scope, receive, send)
            return
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"x" * FILE_BYTES})

    monkeypatch.setattr(server.door, "app", app)
    for _ in range(4):
        line = await server.open(server.head("GET", "/api/v1/large"), buffer=4_096)
        line.writer.transport.pause_reading()  # type: ignore[attr-defined]
    await server.until(lambda: server.door.held == 4)
    async with server.visitor() as visitor:
        # A client that is new keeps its place, so the request is refused.
        assert (await visitor.get("/api/v1/me")).status_code == 503
        monkeypatch.setattr(limits, "FILE_FREE_SECONDS", 0.5)
        await asyncio.sleep(0.8)
        assert (await visitor.get("/api/v1/me")).status_code == 200
    assert server.watch is not None and server.watch.ended == 1
    await server.until(lambda: server.door.held == 3)


async def test_requests_with_no_cookie_leave_places_for_the_visitors(
    with_file: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One client at an address that all visitors share. Its slow files have one share."""
    server = with_file
    # No slow file ends in this test. So a visitor that needs the place of one gets no file.
    monkeypatch.setattr(limits, "FILE_FREE_SECONDS", 60.0)
    for _ in range(limits.FILES_HELD):
        line = await server.open(server.head("GET", FILE), buffer=4_096)
        line.writer.transport.pause_reading()  # type: ignore[attr-defined]
    share = limits.FILES_HELD_PER_ADDRESS
    await server.until(lambda: server.door.files.waiting == limits.FILES_HELD - share)
    assert limits.FILES_HELD - server.door.files.free == share
    assert (await _whole(server)).startswith(b"HTTP/1.1 200 ")
    assert server.watch is not None and server.watch.ended == 0


async def test_the_page_has_a_place_when_slow_files_hold_all_of_theirs(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server.door.files, "free", 0)
    monkeypatch.setattr(limits, "FILE_WAIT_SECONDS", 0.5)
    async with server.visitor() as visitor:
        for path in ("/app/", "/app/needs-you"):  # 404 in a checkout with no built console
            assert (await visitor.get(path)).status_code in (200, 404)
        assert (await visitor.get("/app/assets/none.js")).status_code == 503


async def test_a_wait_for_a_place_ends_with_its_client(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Else a client that opens and closes connections fills the queue of the files."""
    monkeypatch.setattr(server.door.files, "free", 0)
    lines = [await server.open(server.head("GET", "/app/assets/none.js")) for _ in range(20)]
    await server.until(lambda: server.door.files.waiting == 20)
    for line in lines:
        reset(line)
    await server.until(lambda: server.door.files.waiting == 0, 3)
    assert not server.door.files._present
    assert server.door.files.free == 0
    monkeypatch.undo()


async def test_in_full_places_the_last_and_the_first_request_go_in_turn() -> None:
    """A new visitor does not wait behind the queue, and nobody waits there for ever."""
    places = FilePlaces(1, 100)
    assert await places.enter()
    order: list[int] = []

    async def wait(number: int) -> None:
        shares = (Share(f"visitor {number}", 1, 100),)
        assert await places.enter(shares)
        order.append(number)
        places.leave(shares)

    places._full_until = asyncio.get_running_loop().time() + 60
    tasks = []
    for number in range(6):
        tasks.append(asyncio.create_task(wait(number)))
        await asyncio.sleep(0.01)
    places.leave()
    await asyncio.gather(*tasks)
    assert order == [5, 0, 4, 1, 3, 2]


@pytest.mark.parametrize(("http", "lines"), [(DemoProtocol, 0), ("h11", 1), ("httptools", 1)])
async def test_a_start_with_no_limits_on_the_connections_says_so_one_time(
    demo: Demo,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    http: Any,
    lines: int,
) -> None:
    async with serve(demo, monkeypatch, http) as server:
        monkeypatch.setattr(server.door, "_server_checked", False)
        async with server.visitor() as other:
            # The first request is the liveness check, as in a container.
            for path in ("/healthz", "/healthz", STATUS, "/api/v1/me"):
                assert (await other.get(path)).status_code == 200
    told = [r for r in caplog.records if "no limits on its connections" in r.getMessage()]
    assert [r.levelname for r in told] == ["WARNING"] * lines


async def test_a_websocket_request_gets_an_ordinary_answer(server: Server) -> None:
    upgrade = ("Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13")
    line = await server.open(server.head("GET", "/healthz", *upgrade, "Sec-WebSocket-Key: eA=="))
    async with asyncio.timeout(10):
        assert (await line.reader.readline()).startswith(b"HTTP/1.1 200 ")
    assert server.watch is not None and len(server.watch.lines) == 1


async def test_no_open_route_gives_a_stream() -> None:
    """The product has three routes with an event stream. The demo closes each of them."""
    source = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (Path(edge.__file__).parents[1] / "api").rglob("*.py")
    )
    assert source.count("return EventSourceResponse(") == 3
    for path in ("/investigate", "/api/v1/hunts/chat/stream"):
        route = find_route("POST", path)
        assert route is not None and not route.open


async def test_the_load_check_judges_the_buffers_of_the_sockets() -> None:
    def faults(sockets: float) -> list[str]:
        return load_check.memory_faults(1, 1, 0, max_own=9, max_group=9, sockets=sockets)

    assert faults(load_check.MAX_SOCKET_MB) == []
    assert faults(209) == ["the buffers of the sockets reached 209 MB"]
    at_work = limits.REQUESTS_HELD + limits.FILES_HELD
    assert at_work * 2 * limits.SOCKET_BUFFER_BYTES < load_check.MAX_SOCKET_MB * 2**20


async def test_the_limits_fit_together() -> None:
    door = limits.REQUESTS_HELD + limits.FILES_HELD
    four_visitors = 4 * (75 + 27)
    assert door + limits.BODIES_AWAITED < limits.CONNECTIONS
    assert four_visitors < limits.CONNECTIONS
    assert limits.CONNECTIONS - door - limits.BODIES_AWAITED + limits.FILES_HELD >= 300
    pages = limits.PAGES_HELD + limits.PAGES_WAITING
    requests = door + limits.FILES_WAITING + pages + limits.BODIES_AWAITED
    script = (Path(__file__).parents[1] / "docker/demo-entrypoint.sh").read_text(encoding="utf-8")
    assert f"at most {requests:,} requests" in script
    assert requests < 1_500
    assert "--limit-concurrency 1500 " in script
    assert limits.BODY_SECONDS < limits.BODY_STOP_SECONDS < limits.WORK_SECONDS
    assert limits.FILE_WAIT_SECONDS < limits.WORK_SECONDS < limits.REQUEST_SECONDS
    largest = 387_256  # HuntVisuals-*.js of 2026-12-24
    assert largest / limits.TAKE_BYTES_PER_SECOND + limits.TAKE_SECONDS < limits.REQUEST_SECONDS
    # In full places, a client that keeps the lowest speed ends before a wait does.
    assert largest / limits.FILE_BYTES_PER_SECOND < limits.FILE_WAIT_SECONDS
    assert limits.FILE_PATIENCE_SECONDS + limits.FILE_FREE_SECONDS < limits.FILE_WAIT_SECONDS / 2
    assert door * 2 * limits.SOCKET_BUFFER_BYTES <= 21 * 2**20
