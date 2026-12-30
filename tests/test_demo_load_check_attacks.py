"""The attacks of ``scripts/demo/load_check.py`` on the connections of the demo.

A small server stands in for the demo. A phase must report no broken bound when the server
behaves, and it must report one when the server has the fault.

The server, the attackers, and the visitor share one process, and the bounds of these tests are
short. ``WorkClock`` thus leaves out the time in which this process did not work.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import functools
import json
import math
import multiprocessing
import os
import socket
import time
from collections import Counter
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest
import pytest_asyncio
from scripts.demo import load_check
from scripts.demo.load_check import AppConnections, Load
from soc_ai.demo import limits

FILE_BYTES = 400_000
START = "/app/assets/start-0a.js"
# The connections that the stand-in permits.
CONNECTIONS = 20


class WorkClock:
    """The time of the event loop, without the stalls of the process.

    A busy CPU can stop the process for a second. The server then answers nothing, and the
    waits of the visitor and of the server end all the same. Here a stall counts as ``STEP`` at
    most. The time that the loop waits for its next timer counts in full.
    """

    STEP = 0.01

    def __init__(self, loop: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        self._now = self._last = time.monotonic()
        self._select = loop._selector.select
        monkeypatch.setattr(loop._selector, "select", self._wait)
        monkeypatch.setattr(loop, "time", self.time)

    def time(self) -> float:
        self._add(self.STEP)
        return self._now

    def _add(self, most: float) -> None:
        now = time.monotonic()
        self._now += min(now - self._last, most)
        self._last = now

    def _wait(self, timeout: float | None = None) -> Any:
        self._add(self.STEP)
        events = self._select(timeout)
        # With no timer, the loop waits for an event only, and no bound is at work.
        self._add(math.inf if timeout is None else max(timeout, 0) + self.STEP)
        return events


class StandIn:
    """A server with places for files, as the demo has. Each fault is a switch."""

    def __init__(self, places: int) -> None:
        self.file = "/app/assets/large-1a.js"
        self.free = asyncio.Semaphore(places)
        self.places = places
        self.page = f'<script src="{START}"></script>'.encode()
        self.keeps_gone_clients = self.keeps_slow_clients = False
        self.ends_new_connections = self.ends_after_one_answer = False
        # The open connections with no request at work, and those with one.
        self.idle: list[asyncio.StreamWriter] = []
        self.at_work: list[asyncio.StreamWriter] = []
        self.connections = self.waiting = 0
        self.tasks: list[asyncio.Task[Any]] = []

    def counts(self) -> dict[str, int]:
        files = self.places - self.free._value
        return {
            "connections": self.connections,
            "requests": files + self.waiting,
            "files": files,
            "files_waiting": self.waiting,
        }

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        task = asyncio.current_task()
        assert task is not None
        self.tasks.append(task)
        gone = False
        if len(self.idle) + len(self.at_work) >= CONNECTIONS:
            first, then = self.at_work, self.idle
            if self.ends_new_connections:
                first, then = then, first
            (first or then)[0].transport.abort()
        self.idle.append(writer)
        try:
            while head := await reader.readuntil(b"\r\n\r\n"):
                self.idle.remove(writer)
                self.at_work.append(writer)
                await self.answer(head.split()[1].decode(), writer)
                self.at_work.remove(writer)
                if self.ends_after_one_answer:
                    return
                self.idle.append(writer)
        except asyncio.IncompleteReadError:
            pass
        except ConnectionError:
            gone = True
        finally:
            writer.close()
            for lines in (self.idle, self.at_work):
                if writer in lines:
                    lines.remove(writer)
            if not (gone and self.keeps_gone_clients):
                self.connections -= 1

    async def answer(self, path: str, writer: asyncio.StreamWriter) -> None:
        if path == load_check.CONSOLE:
            self.send(writer, self.page)
        elif path == START:
            await self.give_file(writer, b'import("./large-1a.js"),import("./small-2b.js")')
        elif path == "/app/assets/small-2b.js":
            self.send(writer, b'import("./start-0a.js")')
        elif path == self.file:
            await self.give_file(writer, b"x" * FILE_BYTES)
        elif path.startswith("/app/"):
            self.send(writer, b"", 404)
        else:
            self.send(writer, b"{}")
        await writer.drain()

    def send(self, writer: asyncio.StreamWriter, body: bytes, status: int = 200) -> None:
        head = f"HTTP/1.1 {status} -\r\nContent-Length: {len(body)}\r\n\r\n"
        writer.write(head.encode() + body)

    async def give_file(self, writer: asyncio.StreamWriter, body: bytes) -> None:
        self.waiting += 1
        try:
            async with asyncio.timeout(limits.FILE_WAIT_SECONDS):
                await self.free.acquire()
        except TimeoutError:
            self.send(writer, b"", 503)
            return
        finally:
            self.waiting -= 1
        try:
            writer.transport.set_write_buffer_limits(high=0)
            self.send(writer, body)
            clock = asyncio.get_running_loop().time
            end = clock() + limits.FILE_FREE_SECONDS
            taken = asyncio.ensure_future(writer.drain())
            while not (await asyncio.wait({taken}, timeout=0.02))[0]:
                if self.waiting and clock() > end and not self.keeps_slow_clients:
                    writer.transport.abort()
            await taken
        except ConnectionError:
            if self.keeps_gone_clients:
                raise  # the place stays
            self.free.release()
            raise
        self.free.release()


class NoMeter:
    """The process of the stand-in is the process of the test."""

    pids = (os.getpid(),)

    def ended(self) -> bool:
        return False


class StandInLoad(Load):
    def __init__(self, server: StandIn, url: str, **more: Any) -> None:
        super().__init__(url, NoMeter(), 0, [], **more)  # type: ignore[arg-type]
        self.server = server

    def counts(self) -> dict[str, int]:
        return self.server.counts()


@pytest_asyncio.fixture(params=[False, True], ids=["an address each", "one address"])
async def load(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[StandInLoad]:
    clock = WorkClock(asyncio.get_running_loop(), monkeypatch)
    monkeypatch.setattr(load_check, "time", SimpleNamespace(monotonic=clock.time))
    monkeypatch.setattr(load_check, "COUNTS_LATE_SECONDS", 0.2)
    monkeypatch.setattr(load_check, "GONE_CLIENT_SECONDS", 0.5)
    monkeypatch.setattr(load_check, "VISITOR_CONSOLE_SECONDS", 2.0)
    # The bounds of the check read the values of the server.
    monkeypatch.setattr(limits, "FILE_FREE_SECONDS", 0.3)
    monkeypatch.setattr(limits, "FILE_BYTES_PER_SECOND", 100_000)
    monkeypatch.setattr(limits, "FILE_WAIT_SECONDS", 1.0)
    monkeypatch.setattr(load_check, "HOLDER_LATE_SECONDS", 0.3)
    monkeypatch.setattr(load_check, "SLOW_READ_SECONDS", 0.05)
    monkeypatch.setattr(load_check, "ATTACK_START_SECONDS", 0.2)
    monkeypatch.setattr(load_check, "FULL_SECONDS", 1.5)
    stand_in = StandIn(places=6)
    listener = socket.create_server(("127.0.0.1", 0), backlog=256)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16_384)
    server = await asyncio.start_server(stand_in.handle, sock=listener)
    url = f"http://127.0.0.1:{listener.getsockname()[1]}"
    yield StandInLoad(stand_in, url, one_address=request.param)
    server.close()
    for task in stand_in.tasks:
        task.cancel()
    await asyncio.gather(*stand_in.tasks, return_exceptions=True)


def test_a_person_can_select_phases() -> None:
    assert load_check.chosen_phases("flood, slow") == {"flood", "slow"}
    # These visitors act, so each of them needs a copy.
    assert load_check.chosen_phases("work") == {"fill", "work"}
    with pytest.raises(argparse.ArgumentTypeError, match="no such phase: flod"):
        load_check.chosen_phases("flod,slow")


def test_the_live_connections_are_those_that_the_system_has() -> None:
    app = AppConnections(os.getpid())
    before = len(app.live())
    with socket.create_server(("127.0.0.1", 0)) as listener:
        client = socket.create_connection(listener.getsockname())
        accepted, _ = listener.accept()
        # The end of the client has a port of its own, and it is no connection of a server.
        assert len(app.live()) == before + 1
        load_check._abort(client)
        assert len(app.live()) == before
        accepted.close()


def test_the_age_of_a_connection_counts_until_the_app_closes_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 100.0
    monkeypatch.setattr(load_check.time, "monotonic", lambda: now)
    app = AppConnections(os.getpid())
    with socket.create_server(("127.0.0.1", 0)) as listener:
        client = socket.create_connection(listener.getsockname())
        accepted, _ = listener.accept()
        app.look()
        load_check._abort(client)
        now = 130.0
        app.look()  # the client is gone, and the app still holds the socket
        assert app.longest == 30
        accepted.close()
        now = 200.0
        app.look()
        assert app.longest == 30


def test_a_bound_that_the_script_cannot_judge_is_not_held_and_not_broken(
    load: StandInLoad,
) -> None:
    load._judge_life(longest=9, most=10, seconds=20)
    assert (load.broken, load.not_judged) == ([], [])
    load._judge_life(longest=9, most=10, seconds=10)
    assert load.not_judged.pop().endswith("at most: the attack took 10 s only")
    load._judge_life(longest=11, most=10, seconds=20)
    assert load.broken.pop() == "a slow connection stayed open for 11 s, and 10 s is the limit"
    load.readable = False
    load._judge_life(longest=0, most=10, seconds=20)
    assert load.not_judged.pop().endswith("cannot read the connections of the app")
    assert load.broken == []


async def test_with_no_counts_the_visitor_still_judges_the_gone_clients(
    load: StandInLoad,
) -> None:
    load.readable = False
    load.server.keeps_gone_clients = True
    await load.gone_clients(Counter(), 6)
    assert await load_check.left_open(load) == []
    assert len(load.not_judged) == 2
    (console,) = load.broken
    assert "503" in console


async def test_a_server_that_releases_gone_clients_breaks_no_bound(load: StandInLoad) -> None:
    seen: Counter[str] = Counter()
    await load.gone_clients(seen, 6)
    assert load.broken == []
    assert seen == {"took most of the file": 6, "console 200": 2}


async def test_the_places_of_gone_clients_break_two_bounds(load: StandInLoad) -> None:
    load.server.keeps_gone_clients = True
    await load.gone_clients(Counter(), 6)
    places, console = load.broken
    assert places == (
        "6 gone clients kept their places for more than 0 s: "
        "{'connections': 6, 'requests': 6, 'files': 6}"
    )
    assert "503" in console


async def test_an_attack_with_no_effect_is_no_good_result(load: StandInLoad) -> None:
    await load.largest_file()
    load.server.file = "gone"
    await load.gone_clients(Counter(), 2)
    assert "2 gone clients: 2 of them did not get the file" in load.broken


@pytest.mark.parametrize("bytes_each_time", [100, 0])
async def test_a_server_that_ends_slow_holders_breaks_no_bound(
    load: StandInLoad, bytes_each_time: int
) -> None:
    seen: Counter[str] = Counter()
    await load.file_holders(seen, 6, 3, bytes_each_time)
    assert load.broken == []
    # The clients had each place, so the visitor had to wait for the end of one.
    assert seen["held a file"] >= 6
    assert seen["console 200"] == 2


@pytest.mark.parametrize("bytes_each_time", [100, 0])
async def test_slow_holders_that_stay_break_two_bounds(
    load: StandInLoad, bytes_each_time: int
) -> None:
    load.server.keeps_slow_clients = True
    await load.file_holders(Counter(), 6, 3, bytes_each_time)
    console, holder = load.broken
    assert "kept the console from another visitor: ['/app/assets/start-0a.js 503']" in console
    assert ": one kept its place for " in holder


async def test_a_stall_of_the_process_is_no_fault_of_the_server(load: StandInLoad) -> None:
    """The defect: on a busy CPU, the stand-in refused the visitor after a stall."""

    async def stall() -> None:
        # The visitor is the first one with no place.
        while not load.server.waiting:  # noqa: ASYNC110 - a count has no event
            await asyncio.sleep(0)
        time.sleep(limits.FILE_WAIT_SECONDS + 0.2)  # noqa: ASYNC251 - the stall

    stalled = asyncio.create_task(stall())
    seen: Counter[str] = Counter()
    await load.file_holders(seen, 6, 3, 100)
    assert stalled.done()
    assert load.broken == []
    assert seen["console 200"] == 2


def test_a_holder_counts_only_while_a_visitor_waits() -> None:
    holder = load_check.Holder(started=10, ended=50)
    assert holder.kept_from(20, 24) == 4
    assert holder.kept_from(45, 60) == 5
    assert holder.kept_from(60, 70) < 0
    # A client that took more bytes can keep its place for longer.
    assert holder.may_keep() == limits.FILE_FREE_SECONDS + load_check.HOLDER_LATE_SECONDS
    quick = load_check.Holder(started=10, taken=3 * limits.FILE_BYTES_PER_SECOND)
    assert quick.may_keep() == holder.may_keep() + 3


async def test_an_attack_with_no_place_is_no_good_result(load: StandInLoad) -> None:
    await load.largest_file()
    load.server.file = "gone"
    await load.file_holders(Counter(), 2, 1, 0)
    assert "2 files at no bytes from 1 address: no client got a place" in load.broken


@pytest.mark.parametrize("more", [0, 60])
async def test_a_server_that_spares_new_connections_breaks_no_bound(
    load: StandInLoad, more: int
) -> None:
    seen: Counter[str] = Counter()
    await load.all_connections(seen, CONNECTIONS, more)
    assert load.broken == []
    assert seen["visitor 200"] > 4
    assert seen["healthz 200"] > 2


async def test_a_server_that_ends_new_connections_breaks_a_bound(load: StandInLoad) -> None:
    load.server.ends_new_connections = True
    seen: Counter[str] = Counter()
    await load.all_connections(seen, CONNECTIONS, 60)
    assert seen["visitor closed with no answer"] > 0
    assert any("connections of visitor got no answer" in fault for fault in load.broken)


def test_the_liveness_check_has_one_good_answer_and_a_visitor_can_get_a_refusal() -> None:
    def faults(**seen: int) -> list[str]:
        names = Counter({name.replace("_", " "): number for name, number in seen.items()})
        return load_check.connection_faults("attack", names)

    assert faults(visitor_200=9, visitor_503=1, healthz_200=9) == []
    assert faults(visitor_200=9, healthz_200=9, healthz_503=1) == [
        "attack: 1 of 10 connections of healthz got no answer"
    ]
    assert len(faults()) == 2  # a check with no question proves nothing


async def test_an_attack_that_did_not_reach_the_app_is_no_good_result(
    load: StandInLoad, monkeypatch: pytest.MonkeyPatch
) -> None:
    fault = f"{CONNECTIONS} connections at work, 0 more each second: "
    fault += "the app held 1 connections at most"
    monkeypatch.setattr(load, "counts", lambda: {"connections": 1})
    await load.all_connections(Counter(), CONNECTIONS, 0)
    assert load.broken == [fault]
    # The forward of a container can change the attack, and that is no fault of the app.
    load.broken.clear()
    load.forwarded = True
    await load.all_connections(Counter(), CONNECTIONS, 0)
    assert load.broken == []
    assert load.not_judged == [f"{fault}, and the port forward can be the cause"]


async def _forward(url: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """A port forward that takes all of an answer, also when the client takes nothing."""
    writer.transport.set_write_buffer_limits(high=2**30)
    parts = urlsplit(url)
    back, out = await asyncio.open_connection(parts.hostname, parts.port)

    async def pump(source: asyncio.StreamReader, target: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError):
            while part := await source.read(65_536):
                target.write(part)

    await asyncio.wait(
        {asyncio.create_task(pump(reader, out)), asyncio.create_task(pump(back, writer))},
        return_when=asyncio.FIRST_COMPLETED,
    )
    # The client keeps its connection, and the app does not know that.
    out.close()


def _run_forward(url: str, tell: Any) -> None:
    async def serve() -> None:
        handler = functools.partial(_forward, url)
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        tell.send(server.sockets[0].getsockname()[1])
        await server.serve_forever()

    asyncio.run(serve())


async def test_the_life_of_the_connection_of_the_client_breaks_no_bound(
    load: StandInLoad, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The defect: behind a port forward, the check called the life of the client broken."""
    monkeypatch.setattr(load_check, "MAX_ANSWER_SECONDS", 2.0)
    await load.largest_file()
    monkeypatch.setattr(load.server, "ends_after_one_answer", True)
    # The forward has a process of its own, as that of a container has.
    ours, theirs = multiprocessing.Pipe()
    forward = multiprocessing.get_context("spawn").Process(
        target=_run_forward, args=(load.url, theirs), daemon=True
    )
    forward.start()
    load.url = f"http://127.0.0.1:{await asyncio.to_thread(ours.recv)}"
    lines: list[dict[str, Any]] = []
    monkeypatch.setattr(load, "other_visitor", lambda *_: asyncio.sleep(0))
    monkeypatch.setattr("builtins.print", lambda text, **_: lines.append(json.loads(text)))
    await load.slow_readers(Counter(), 2, 4)
    forward.terminate()
    forward.join()
    assert lines[-1]["longest connection of the client"] > 2
    assert lines[-1]["longest connection of the app"] < 2
    assert load.broken == []


async def test_the_time_for_what_the_app_still_holds(
    load: StandInLoad, monkeypatch: pytest.MonkeyPatch
) -> None:
    held = {"requests": 1, "held": 0, "files": 1, "bodies": 0}
    monkeypatch.setattr(load_check, "door_counts", lambda _pid: held)
    monkeypatch.setattr(limits, "HEAD_SECONDS", -9.5)
    assert await load_check.left_open(load) == [
        f"the app still holds requests after the load: {held}"
    ]
    # The app can wait for a client that is gone as for a slow one, when a forward is there.
    await load.largest_file()
    load.forwarded = True
    waits = asyncio.create_task(load_check.left_open(load))
    await asyncio.sleep(1.2)
    assert not waits.done()
    held.update(requests=0, files=0)
    assert await waits == []
    size = 100 * limits.TAKE_BYTES_PER_SECOND
    most = limits.FILE_WAIT_SECONDS + limits.TAKE_SECONDS + 100
    assert load_check.forwarded_seconds(size) == most + 15
    assert load_check.forwarded_seconds(10**9) == limits.REQUEST_SECONDS + 15


async def test_the_largest_file_comes_from_the_scripts_of_the_app(load: StandInLoad) -> None:
    # The page names only the first script, and that one names the large one.
    assert await load.largest_file() == load_check.ConsoleFile(load.server.file, FILE_BYTES)


async def test_an_app_with_no_console_ends_the_check_with_a_reason(load: StandInLoad) -> None:
    load.server.page = b"<p>No console here.</p>"
    with pytest.raises(load_check.NoConsole, match="names no script on the page /app/"):
        await load.slow_readers(Counter(), 2, 1)
