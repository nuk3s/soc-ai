"""Hard requirement 5 of the interactive demo: one client cannot stop it for the others.

Each test plays one attack of the review of 2026-12-23. The limits of one address have two
cases. With ``PROXY_TRUSTED_IPS``, the address of each visitor is known. Without it, all
visitors can come from one address, and a limit of that address must not close the demo.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import socket
import time
from collections.abc import AsyncIterator, Callable
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import pytest_asyncio
import uvicorn
from soc_ai.demo import egress, limits, sandbox
from soc_ai.demo.edge import Answer, AnswerCache, Bodies, DemoDoor, Gate, Share, client_of
from soc_ai.demo.guard import (
    REFUSE_ADDRESS_BUSY,
    REFUSE_ADDRESS_FULL,
    REFUSE_ADDRESS_RATE,
    REFUSE_BUSY,
    REFUSE_ENDED,
    REFUSE_FULL,
    REFUSE_NEW_COPY_RATE,
    REFUSE_SHARE,
    REFUSE_SLOW_BODY,
    REFUSE_VISITOR_LIMIT,
)
from soc_ai.demo.sandbox import CURRENT, Rate, Statements, address_key
from soc_ai.store import investigations as inv_svc
from sqlalchemy import text
from starlette.datastructures import Headers

from tests.demo_abuse import assert_caches_in_bounds, read_different_pages
from tests.demo_app import (
    ORIGIN,
    REQUEST_SECONDS,
    RESET,
    STATUS,
    Clock,
    Demo,
    LimitedTransport,
    all_places,
    holding,
    own_sweep,
    refused,
    running_demo,
    touch,
    until,
)

pytestmark = pytest.mark.asyncio(loop_scope="module")

PROXY = "203.0.113.9"  # the peer of each visitor of tests/demo_app.py
ATTACKER = "198.51.100.5"
OTHER = "198.51.100.6"
MARK = "MARKER-7F3A"
HUNT = "/api/v1/hunt"


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("shares"), soc_ai_demo_copies=30) as demo:
        yield demo


@pytest_asyncio.fixture(loop_scope="module")
async def demo(app_demo: Demo) -> AsyncIterator[Demo]:
    yield app_demo
    await app_demo.fresh()
    app_demo.registry._lost_views.clear()


@pytest.fixture
def proxied(demo: Demo, monkeypatch: pytest.MonkeyPatch) -> Demo:
    """The host names its proxy, so the demo knows the address of each visitor."""
    monkeypatch.setattr(demo.settings, "proxy_trusted_ips", [PROXY])
    return demo


@contextlib.asynccontextmanager
async def come(demo: Demo, address: str | None = None) -> AsyncIterator[httpx.AsyncClient]:
    """A visitor with the cookie. ``address`` is the one that the proxy forwards."""
    async with demo.visitor(**({"X-Forwarded-For": address} if address else {})) as client:
        assert (await client.get(STATUS)).status_code == 200
        yield client


def _direct(demo: Demo, address: str) -> httpx.AsyncClient:
    """A visitor whose own address is the peer."""
    return httpx.AsyncClient(
        transport=LimitedTransport(app=demo.app, client=(address, 4711)),
        base_url=ORIGIN,
        headers={"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin"},
    )


# -- D-1: the caches -----------------------------------------------------------


async def test_different_reads_stay_in_the_bounds_of_the_caches(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``tests/scale/test_demo_caches.py`` sends 3,000 of them with the real bounds."""
    monkeypatch.setattr(limits, "COMPILED_SQL_CHARS", 60_000)
    async with come(demo) as reader, demo.with_copy() as (writer, _):
        assert await read_different_pages(demo, reader, writer, 300) == {200: 300}
    assert_caches_in_bounds(demo)


async def test_the_number_of_kept_statements_has_a_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(limits, "COMPILED_STATEMENTS", 3)
    kept = Statements()
    for name in "abcd":
        kept[name] = SimpleNamespace(string=name * 10)
        assert kept.get("a") is not None  # the oldest one, but the last in use
    assert list(kept) == ["c", "d", "a"]
    assert kept.chars == 30
    kept["a"] = SimpleNamespace(string="a")
    assert kept.chars == 21


async def test_a_count_of_calls_forgets_the_visitors_who_left() -> None:
    clock = Clock()
    rate = Rate(300, clock, keys=50)
    for minute in range(20):
        for visitor in range(40):
            for _ in range(300):
                assert rate.allow(f"{minute} {visitor}")
        assert sum(map(len, rate._events.values())) <= 40 * 300
        clock.now += 60
    assert rate.allow("the last one")
    assert list(rate._events) == ["the last one"]
    for visitor in range(200):
        rate.allow(str(visitor))
    assert len(rate._events) == 50


async def test_a_long_address_never_enters_the_shared_answers(demo: Demo) -> None:
    async with come(demo) as reader:
        for number in range(5):
            query = "&".join(["range=24h"] * (100 + number))
            assert (await reader.get(f"/api/v1/alerts?{query}")).status_code == 200
        assert len(demo.edge.cache) == 0


async def test_the_registers_of_the_visitors_have_a_bound(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = demo.registry
    for name in ("_new_copies", "_cookie_copies"):
        monkeypatch.setattr(getattr(registry, name), "_limit", 10**6)
    monkeypatch.setattr(sandbox, "_USAGE_KEPT", 5)
    for number in range(8):
        held = await registry.create(f"visitor-{number}")
        assert isinstance(held, sandbox.Copy)
        held.writing = 1
        await registry.settle_write(held, accepted=True)
        await registry.reset(f"visitor-{number}")
    assert list(registry._usage) == [f"visitor-{number}" for number in range(3, 8)]
    for number in range(limits.MAX_COPIES + 20):
        registry._lose_view(f"view-{number}")
    assert len(registry._lost_views) == limits.MAX_COPIES
    for number in range(5_000):
        registry.addresses.note(sandbox.Client(str(number)))
    assert len(registry.addresses._seen) == 4_096


# -- A-1, D-4, E-1: the reset --------------------------------------------------


async def test_a_loop_of_writes_and_resets_leaves_new_copies_for_the_others(demo: Demo) -> None:
    async with come(demo) as attacker, come(demo) as other:
        answers = []
        for _ in range(10):
            answers.append(await touch(attacker))
            assert (await attacker.post(RESET)).status_code == 200
        assert [answer.status_code for answer in answers[:2]] == [200, 200]
        assert all(refused(answer, REFUSE_NEW_COPY_RATE) for answer in answers[2:])
        assert (await touch(other)).status_code == 200
        demo.clock.now += 60
        assert (await touch(attacker)).status_code == 200


async def test_a_reset_does_not_start_the_counts_again(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy):
        copy.writes = limits.WRITES_PER_COPY - 1
        copy.investigations = limits.INVESTIGATIONS_PER_COPY
        copy.usage.cases = limits.CASES_PER_COPY
        demo.clock.now += 60
        assert (await client.post(RESET)).status_code == 200
        assert refused(await client.post(HUNT, json={"alert_id": "none"}), REFUSE_VISITOR_LIMIT)
        assert demo.registry.copies == 0
        # The case page of the demo counts too, and the last write of the visitor goes to it.
        case = await client.post("/api/v1/campaigns/1/case", json={"note": "One case."})
        assert refused(case, REFUSE_VISITOR_LIMIT), case.text
        assert (await client.get("/api/v1/me")).status_code == 200
        # The counts end two hours after the first copy.
        demo.clock.now += limits.COPY_LIFE_SECONDS
        assert (await client.get(STATUS)).json()["copy"] in ("none", "ended")
        assert (await touch(client)).status_code in (200, 409)
        assert (await touch(client)).status_code == 200


async def test_the_writes_of_one_minute_go_on_after_a_reset(demo: Demo) -> None:
    async with demo.with_copy() as (client, _):
        for _ in range(limits.WRITES_PER_MINUTE - 1):
            assert (await touch(client)).status_code == 200
        await client.post(RESET)
        answer = await touch(client)
        assert (answer.status_code, answer.json()["detail"]["reason"]) == (429, "demo_rate")
        assert demo.registry.copies == 0


async def test_a_new_case_counts_for_the_visitor(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy):
        answer = await client.post("/api/v1/campaigns/1/case", json={"note": "One case."})
        assert answer.status_code == 200, answer.text
        assert copy.usage.cases == 1
        assert (await client.post(RESET)).status_code == 200
        assert (await touch(client)).status_code == 200
        assert demo.copy_of(client).usage.cases == 1


async def test_one_address_with_many_cookies_leaves_new_copies_for_the_others(
    proxied: Demo,
) -> None:
    async with contextlib.AsyncExitStack() as stack:
        cookies = [await stack.enter_async_context(come(proxied, ATTACKER)) for _ in range(12)]
        for number, client in enumerate(cookies):
            answer = await touch(client)
            if number < limits.NEW_COPIES_PER_MINUTE_PER_ADDRESS:
                assert answer.status_code == 200
            else:
                assert refused(answer, REFUSE_ADDRESS_RATE)
        other = await stack.enter_async_context(come(proxied, OTHER))
        assert (await touch(other)).status_code == 200


# -- D-3: the open copies of one address ----------------------------------------


async def test_one_address_holds_three_open_copies(proxied: Demo) -> None:
    """The attacker is alone at first, so the limit holds before another one comes."""
    async with contextlib.AsyncExitStack() as stack:
        cookies = [await stack.enter_async_context(come(proxied, ATTACKER)) for _ in range(6)]
        for client in cookies[: limits.COPIES_PER_ADDRESS]:
            assert (await touch(client)).status_code == 200
        for client in cookies[limits.COPIES_PER_ADDRESS :]:
            proxied.clock.now += 61
            for held in cookies[: limits.COPIES_PER_ADDRESS]:
                await held.get("/api/v1/me")
            assert refused(await touch(client), REFUSE_ADDRESS_FULL)
        assert proxied.registry.copies == limits.COPIES_PER_ADDRESS
        other = await stack.enter_async_context(come(proxied, OTHER))
        assert (await touch(other)).status_code == 200
        # An idle copy of the address makes room for a new visitor of the address.
        proxied.clock.now += limits.COPY_EVICT_IDLE_SECONDS
        assert (await touch(cookies[-1])).status_code == 200
        assert proxied.registry.copies == limits.COPIES_PER_ADDRESS + 1


async def test_the_question_for_the_state_keeps_no_copy(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo.registry, "_limit", 1)
    async with demo.with_copy() as (client, copy), come(demo) as other:
        ends = (await client.get(STATUS)).json()["endsAt"]
        assert ends is not None
        seen = copy.seen
        demo.clock.now += limits.COPY_EVICT_IDLE_SECONDS - 1
        assert (await client.get(STATUS)).json()["copy"] == "active"
        assert copy.seen == seen
        assert refused(await touch(other), REFUSE_FULL)
        demo.clock.now += 1
        assert (await touch(other)).status_code == 200
        assert copy.closed


# -- the places of the investigations --------------------------------------------


@contextlib.contextmanager
def _at_work(*copies: sandbox.Copy) -> Any:
    for copy in copies:
        copy.starting += 1
    try:
        yield
    finally:
        for copy in copies:
            copy.starting -= 1


async def test_one_address_has_one_place_of_the_investigations(proxied: Demo) -> None:
    alert = {"alert_id": proxied.app.state.demo_fixtures["replays"][0]["alert_es_id"]}
    async with contextlib.AsyncExitStack() as stack:
        one, two, other = [
            await stack.enter_async_context(come(proxied, address))
            for address in (ATTACKER, ATTACKER, OTHER)
        ]
        for client in (one, two):
            assert (await touch(client)).status_code == 200
        with _at_work(proxied.copy_of(one)):
            assert refused(await two.post(HUNT, json=alert), REFUSE_ADDRESS_BUSY)
            assert (await other.post(HUNT, json=alert)).status_code == 200


async def test_one_address_alone_can_use_each_place_of_the_investigations(proxied: Demo) -> None:
    alert = {"alert_id": proxied.app.state.demo_fixtures["replays"][0]["alert_es_id"]}
    async with come(proxied, ATTACKER) as one, come(proxied, ATTACKER) as two:
        for client in (one, two):
            assert (await touch(client)).status_code == 200
        with _at_work(proxied.copy_of(one)):
            assert (await two.post(HUNT, json=alert)).status_code == 200


async def test_only_an_investigation_that_starts_counts(demo: Demo) -> None:
    rehunt = "/api/v1/investigations/rehunt"
    row = next(
        row
        for row in demo.app.state.demo_fixtures["investigations"]
        if row["alert_es_id"] == demo.app.state.demo_fixtures["replays"][0]["alert_es_id"]
    )
    async with demo.with_copy() as (client, copy):
        for body in ({"inv_ids": ["none"]}, {"inv_ids": []}):
            for _ in range(limits.INVESTIGATIONS_PER_COPY // 2):
                answer = await client.post(rehunt, json=body)
                assert (answer.status_code, answer.json()["started"]) == (200, [])
        assert copy.investigations == 0
        assert (await client.post(HUNT, json={"alert_id": "none"})).status_code == 404
        assert copy.investigations == 0
        answer = await client.post(rehunt, json={"inv_ids": [row["id"]]})
        assert len(answer.json()["started"]) == 1, answer.text
        assert copy.investigations == 1


async def test_one_cookie_has_one_place_also_during_a_reset(demo: Demo) -> None:
    async with demo.with_copy() as (_, copy):
        copy.closed = True  # the end works, and its investigation did not stop yet
        with _at_work(copy):
            copy.starting = limits.INVESTIGATIONS_AT_ONCE
            assert demo.registry.admit_start("another", None, 1, None) is REFUSE_BUSY
        copy.closed = False
        copy.starting = 0


# -- D-2: the gate ----------------------------------------------------------------


async def test_the_gate_keeps_places_for_the_other_visitors() -> None:
    gate = Gate(4, 6)
    greedy, calm = (Share("greedy", 2, 5),), (Share("calm", 2, 5),)
    assert [await gate.enter(greedy) for _ in range(2)] == [True, True]
    waiting = [asyncio.create_task(gate.enter(greedy)) for _ in range(3)]
    await asyncio.sleep(0)
    assert gate.free == 2
    assert gate.over_share(greedy)
    assert not gate.over_share(calm)
    assert await gate.enter(calm)  # past the three that wait
    late = asyncio.create_task(gate.enter(greedy))
    await asyncio.sleep(0)
    late.cancel()
    with pytest.raises(asyncio.CancelledError):
        await late
    for _ in range(5):
        gate.leave(greedy)
        await asyncio.sleep(0)
    assert all(await asyncio.gather(*waiting))
    gate.leave(calm)
    assert gate.free == 4
    assert not gate._present
    assert not gate._at_work
    assert not gate._queue


async def test_a_wait_that_ends_in_the_step_of_a_free_place_takes_no_place() -> None:
    """The defect: the place went to a cancelled wait, and a visitor got status 500."""
    gate = Gate(1, 10)
    assert await gate.enter()
    late = [asyncio.create_task(gate.enter()) for _ in range(3)]
    in_time = asyncio.create_task(gate.enter())
    await asyncio.sleep(0)
    for task in late:
        task.cancel()  # as the end of a time limit does it
    gate.leave()  # before a cancelled request can take itself out of the queue
    assert await in_time
    assert [type(end) for end in await asyncio.gather(*late, return_exceptions=True)] == [
        asyncio.CancelledError
    ] * 3
    assert (gate.free, gate.waiting) == (0, 0)
    gate.leave()
    assert gate.free == 1


async def test_a_file_that_waits_too_long_beside_a_free_place_gives_no_error(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same step for the files, through the door, with its real time limit."""
    monkeypatch.setattr(limits, "FILE_WAIT_SECONDS", 1.0)
    door = _door(demo)
    monkeypatch.setattr(door.files, "free", 0)
    loop = asyncio.get_running_loop()
    async with come(demo) as visitor:
        files = [asyncio.create_task(visitor.get("/app/assets/none.js")) for _ in range(3)]
        async with asyncio.timeout(5):
            while door.files.waiting < 3:  # noqa: ASYNC110 - the gate has no event
                await asyncio.sleep(0.001)
        # The loop is busy past the limit, so each wait ends in one step with the place.
        ends = loop.time() + 1.1
        errors: list[Exception] = []

        def free() -> None:
            try:
                door.files.leave()
            except Exception as error:
                errors.append(error)

        loop.call_at(ends, free)
        loop.call_soon(time.sleep, 1.2)
        answers = [answer.status_code for answer in await asyncio.gather(*files)]
    assert not errors
    assert 500 not in answers
    assert door.files.free == 1
    monkeypatch.undo()
    door.files.free = limits.FILES_HELD


async def test_a_turn_that_comes_with_the_end_of_the_request_goes_on() -> None:
    gate = Gate(1, 2)
    assert await gate.enter()
    first, second = (asyncio.create_task(gate.enter()) for _ in range(2))
    await asyncio.sleep(0)
    gate.leave()
    first.cancel()
    assert await second
    with pytest.raises(asyncio.CancelledError):
        await first
    gate.leave()
    assert gate.free == 1


@pytest.mark.parametrize("addresses", [(None, None), (ATTACKER, OTHER)])
async def test_one_visitor_with_many_slow_reads_does_not_hold_the_others(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, addresses: tuple[str | None, str | None]
) -> None:
    """One cookie has a share of the gate in both cases."""
    if addresses[0]:
        monkeypatch.setattr(demo.settings, "proxy_trusted_ips", [PROXY])
    async with (
        come(demo, addresses[0]) as attacker,
        come(demo, addresses[1]) as other,
        holding() as held,
    ):
        monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", held.slow)
        reads = [held.start(attacker.get("/api/v1/campaigns", params={"x": n})) for n in range(60)]
        most = limits.REQUESTS_IN_GATE_PER_COOKIE
        await until(
            lambda: sum(task.done() for task in reads) == 60 - most, "the refusals of the reads"
        )
        assert demo.edge._gate.waiting == most - limits.REQUESTS_AT_WORK_PER_COOKIE
        assert demo.edge._gate.free >= limits.REQUESTS_AT_WORK - limits.REQUESTS_AT_WORK_PER_COOKIE
        async with asyncio.timeout(20):
            assert (await other.get("/api/v1/me?x=1")).status_code == 200
        held.release.set()
        answers = await asyncio.gather(*reads)
        assert sum(answer.status_code == 200 for answer in answers) == (
            limits.REQUESTS_IN_GATE_PER_COOKIE
        )
        assert sum(refused(answer, REFUSE_SHARE) for answer in answers) == (
            60 - limits.REQUESTS_IN_GATE_PER_COOKIE
        )


async def test_one_address_with_many_cookies_has_a_share_of_the_gate(
    proxied: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with contextlib.AsyncExitStack() as stack:
        cookies = [await stack.enter_async_context(come(proxied, ATTACKER)) for _ in range(6)]
        other = await stack.enter_async_context(come(proxied, OTHER))
        held = await stack.enter_async_context(holding())
        monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", held.slow)
        reads = [
            held.start(cookies[n % 6].get("/api/v1/campaigns", params={"x": n})) for n in range(120)
        ]
        most = limits.REQUESTS_IN_GATE_PER_ADDRESS
        await until(
            lambda: sum(task.done() for task in reads) == 120 - most, "the refusals of the reads"
        )
        gate = proxied.edge._gate
        assert gate.free == limits.REQUESTS_AT_WORK - limits.REQUESTS_AT_WORK_PER_ADDRESS
        async with asyncio.timeout(20):
            assert (await other.get("/api/v1/me?x=1")).status_code == 200
        held.release.set()
        answers = await asyncio.gather(*reads)
        done = sum(answer.status_code == 200 for answer in answers)
        assert done == limits.REQUESTS_IN_GATE_PER_ADDRESS


async def test_a_shared_read_does_not_wait_in_the_queue_of_another_visitor(
    proxied: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The attacker asks for the shared page first, behind its own slow reads."""
    async with (
        come(proxied, ATTACKER) as attacker,
        come(proxied, OTHER) as other,
        holding() as held,
    ):
        monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", held.slow)
        reads = [
            held.start(attacker.get("/api/v1/campaigns", params={"x": n}))
            for n in range(limits.REQUESTS_AT_WORK_PER_COOKIE)
        ]
        gate = proxied.edge._gate
        await until(lambda: gate.free == limits.REQUESTS_AT_WORK - len(reads), "the reads at work")
        # More pages than the visitor has places, so some of them wait in both queues.
        pages = ["me", "leads", "hunts", "threats", "hosts", "rule-decisions"]
        shared = [held.start(attacker.get(f"/api/v1/{page}")) for page in pages]
        await until(lambda: gate.waiting == len(pages), "the shared reads in the queue")
        async with asyncio.timeout(20):
            answers = await asyncio.gather(*(other.get(f"/api/v1/{page}") for page in pages))
        assert [answer.status_code for answer in answers] == [200] * len(pages)
        assert not any(task.done() for task in shared)
        held.release.set()
        assert [answer.content for answer in await asyncio.gather(*shared)] == [
            answer.content for answer in answers
        ]
        await asyncio.gather(*reads)
        assert proxied.edge.cache._under_way == {}
        assert proxied.edge.cache._at_work == {}


async def test_many_visitors_who_come_together_do_the_shared_work_one_time() -> None:
    """The first one waits for its place, and only one of the others does the work."""
    cache = AnswerCache(Clock())
    turn = asyncio.Event()
    ran = 0

    @contextlib.asynccontextmanager
    async def late() -> AsyncIterator[None]:
        await turn.wait()
        yield

    async def work() -> Answer:
        nonlocal ran
        ran += 1
        await asyncio.sleep(0.01)
        return Answer(200, [], b"x")

    first = asyncio.create_task(cache.answer("same", work, late))
    await asyncio.sleep(0)
    others = await asyncio.gather(
        *(cache.answer("same", work, can_wait=lambda: True) for _ in range(20))
    )
    assert ran == 1
    turn.set()
    assert {answer.body for answer in (await first, *others)} == {b"x"}
    assert ran == 1


# -- slow bodies --------------------------------------------------------------------


async def test_requests_that_wait_for_a_body_hold_no_place(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(limits, "REQUESTS_HELD", 3)
    monkeypatch.setattr(limits, "BODIES_AWAITED", 8)
    # The number ends the waits here. On a loaded machine, the time could end them first.
    monkeypatch.setattr("soc_ai.demo.edge._BODY_SECONDS", REQUEST_SECONDS)
    door = _door(demo)

    async with come(demo) as attacker, come(demo) as other, holding() as held:

        async def never() -> AsyncIterator[bytes]:
            yield b"{"
            await held.release.wait()
            yield b"}"

        def settled() -> bool:
            """Each request waits for its body or has its refusal."""
            return len(door.bodies) + sum(task.done() for task in held.tasks) == len(held.tasks)

        path = "/api/v1/alerts/assign"
        for _ in range(12):
            held.start(attacker.post(path, content=never()))
            await until(settled, "the wait for the body")
        assert (len(door.bodies), sum(task.done() for task in held.tasks)) == (8, 4)
        assert door.held == 0
        for page in ("/api/v1/me", "/app/"):
            assert (await other.get(page)).status_code != 503
        # An action works too: its body comes at once, so its wait is not the oldest.
        assert (await touch(other)).status_code == 200
        ended = [task for task in held.tasks if task.done()]
        assert all(refused(task.result(), REFUSE_SLOW_BODY) for task in ended)
        held.release.set()
        await asyncio.gather(*held.tasks)
        assert door.held == len(door.bodies) == 0
        assert not door.by_address


async def test_270_connections_with_no_body_do_not_stop_the_pages(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The attack of the review on real sockets, with 6 cookies."""
    # On a loaded machine, the first waits could end before the last connection comes.
    monkeypatch.setattr("soc_ai.demo.edge._BODY_SECONDS", REQUEST_SECONDS)
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    monkeypatch.setattr(
        egress, "_allowed", frozenset({*(egress._allowed or ()), listener.getsockname()})
    )
    server = uvicorn.Server(
        uvicorn.Config(
            demo.app,
            loop="asyncio",
            lifespan="off",
            ws="none",
            log_config=None,
            timeout_graceful_shutdown=30,
        )
    )
    served = asyncio.create_task(server.serve([listener]))
    origin = f"http://127.0.0.1:{port}"
    writers = []
    try:
        async with httpx.AsyncClient(
            base_url=origin, headers={"Origin": origin}, timeout=30, trust_env=False
        ) as other:
            names = []
            for _ in range(6):
                line = (await other.get(STATUS)).headers["set-cookie"]
                names.append(line.partition(";")[0])
                other.cookies.clear()
            await other.get(STATUS)
            for number in range(270):
                _, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(
                    f"POST /api/v1/hunts/leads/8/dismiss HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                    f"Origin: {origin}\r\nCookie: {names[number % 6]}\r\n"
                    "Content-Length: 100\r\n\r\n".encode()
                )
                writers.append(writer)
            async with asyncio.timeout(20):
                while len(_door(demo).bodies) < limits.BODIES_AWAITED:  # noqa: ASYNC110 - the register has no event
                    await asyncio.sleep(0.01)
            for page in ("/app/", "/api/v1/me", "/healthz"):
                assert (await other.get(page)).status_code != 503, page
            assert (await touch(other)).status_code == 200
    finally:
        for writer in writers:
            writer.close()
        server.should_exit = True
        await served


async def test_one_address_has_a_share_of_the_door(
    proxied: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(limits, "REQUESTS_HELD_PER_ADDRESS", 2)
    async with (
        come(proxied, ATTACKER) as attacker,
        come(proxied, OTHER) as other,
        holding() as held,
    ):
        monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", held.slow)
        reads = [held.start(attacker.get("/api/v1/campaigns", params={"x": n})) for n in range(2)]
        await until(lambda: _door(proxied).held == 2, "the two reads in the door")
        assert refused(await attacker.get("/api/v1/me"), REFUSE_SHARE)
        assert (await other.get("/api/v1/me")).status_code == 200
        held.release.set()
        assert [answer.status_code for answer in await asyncio.gather(*reads)] == [200, 200]


def _door(demo: Demo) -> DemoDoor:
    door: Any = demo.app.middleware_stack
    while not isinstance(door, DemoDoor):
        door = door.app
    return door


async def test_two_first_loads_of_the_console_at_one_address_get_each_file(
    proxied: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A first load asks for about 90 files at one time, and HTTP/2 sends all of them."""
    door = _door(proxied)
    held: list[int] = []
    real = door.app

    async def slow(scope: Any, receive: Any, send: Any) -> None:
        held.append(limits.FILES_HELD - door.files.free)
        await asyncio.sleep(0.01)
        await real(scope, receive, send)

    async with come(proxied, ATTACKER) as one, come(proxied, ATTACKER) as two:
        monkeypatch.setattr(door, "app", slow)
        answers = await asyncio.gather(
            *(client.get(f"/app/assets/{n}.js") for n in range(90) for client in (one, two))
        )
    assert len(answers) == 180
    assert not {answer.status_code for answer in answers} & {429, 503}
    assert max(held) == limits.FILES_HELD_PER_ADDRESS
    assert door.held == 0
    assert door.files.free == limits.FILES_HELD
    assert not door.files._present


@pytest.mark.parametrize("named", [True, False])
async def test_files_that_nobody_takes_do_not_stop_the_other_visitors(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, named: bool
) -> None:
    """With no known address, each cookie has the share of an address."""
    if named:
        monkeypatch.setattr(demo.settings, "proxy_trusted_ips", [PROXY])
    monkeypatch.setattr(limits, "FILE_WAIT_SECONDS", 0.3)
    door = _door(demo)
    real = door.app

    async with (
        come(demo, ATTACKER) as attacker,
        come(demo, OTHER) as other,
        holding() as held,
    ):

        async def stuck(scope: Any, receive: Any, send: Any) -> None:
            if scope["path"].endswith("/stuck.js"):
                await held.release.wait()
            await real(scope, receive, send)

        monkeypatch.setattr(door, "app", stuck)
        files = [held.start(attacker.get("/app/assets/stuck.js")) for _ in range(300)]
        places = limits.FILES_HELD_PER_ADDRESS
        await until(lambda: limits.FILES_HELD - door.files.free == places, "the share of files")
        assert (await other.get("/api/v1/me")).status_code == 200
        assert (await other.get("/app/")).status_code != 503
        assert (await other.get("/app/assets/none.js")).status_code != 503
        # A file that waits too long gets a refusal, so the register does not stay full.
        await until(
            lambda: sum(task.done() for task in files) == 300 - places, "the refusals of the files"
        )
        assert not door.files._queue
        assert limits.FILES_HELD - door.files.free == places
        held.release.set()
        answers = [answer.status_code for answer in await asyncio.gather(*files)]
        assert answers.count(503) == 300 - places
    assert door.files.free == limits.FILES_HELD


async def test_a_body_that_comes_in_time_is_whole() -> None:
    parts = [b"a" * 10, b"b" * 10, b""]

    async def receive() -> dict[str, Any]:
        part = parts.pop(0)
        return {"type": "http.request", "body": part, "more_body": bool(parts)}

    bodies = Bodies()
    whole = await bodies.read(Headers({"content-length": "20"}), receive)
    assert whole == b"a" * 10 + b"b" * 10
    assert len(bodies) == 0


# -- D-5 and the rule of one address -------------------------------------------------


def test_the_key_of_an_address_is_the_network_of_one_customer() -> None:
    assert address_key("2001:db8:1:2::1") == address_key("2001:db8:1:2:ffff::9")
    assert address_key("2001:db8:1:2::1") == address_key("2001:db8:1:ff::1")  # one /56
    assert address_key("2001:db8:1:2::1") != address_key("2001:db8:1:102::1")
    assert address_key("fe80::1%eth0") == address_key("fe80::2")
    assert address_key("::ffff:192.0.2.1") == address_key("192.0.2.1") == "192.0.2.1"
    assert address_key("192.0.2.1") != address_key("192.0.2.2")
    assert address_key("not an address") is None


# One client with IPv4 and IPv6, and one client with two networks of the IPv6 prefix.
TWO_KEYS = [(ATTACKER, "2001:db8:1:2::9"), ("2001:db8:1:2::9", "2001:db8:1:102::9")]


@pytest.mark.parametrize("addresses", TWO_KEYS)
async def test_a_client_with_two_addresses_leaves_room_for_the_others(
    proxied: Demo, monkeypatch: pytest.MonkeyPatch, addresses: tuple[str, str]
) -> None:
    """The copies, the investigations, and the queue. The victim opens two pages at once."""
    alert = {"alert_id": proxied.app.state.demo_fixtures["replays"][0]["alert_es_id"]}

    async with contextlib.AsyncExitStack() as stack:
        cookies = [
            await stack.enter_async_context(come(proxied, address))
            for address in addresses
            for _ in range(6)
        ]
        made = [(await touch(client)).status_code for client in cookies]
        assert made.count(200) == 2 * limits.COPIES_PER_ADDRESS
        other = await stack.enter_async_context(come(proxied, OTHER))
        with _at_work(proxied.copy_of(cookies[0]), proxied.copy_of(cookies[6])):
            for client in (cookies[1], cookies[7]):
                assert refused(await client.post(HUNT, json=alert), REFUSE_ADDRESS_BUSY)
            assert (await other.post(HUNT, json=alert)).status_code == 200
        held = await stack.enter_async_context(holding())
        monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", held.slow)
        reads = [
            held.start(client.get("/api/v1/campaigns", params={"x": n}))
            for n in range(20)
            for client in cookies
        ]
        most = 2 * limits.REQUESTS_IN_GATE_PER_ADDRESS
        await until(
            lambda: sum(task.done() for task in reads) == len(reads) - most,
            "the refusals of the reads",
        )
        gate = proxied.edge._gate
        assert sum(gate._present[key] for key in gate._present if key.startswith("address")) == (
            most
        )
        pages = [
            held.start(other.get("/api/v1/me", params={"x": n}))
            for n in range(limits.REQUESTS_IN_GATE_PER_COOKIE)
        ]
        await until(
            lambda: (
                gate._present[f"address {OTHER}"] + sum(task.done() for task in pages) == len(pages)
            ),
            "the pages of the other visitor in the gate",
        )
        held.release.set()
        assert {answer.status_code for answer in await asyncio.gather(*pages)} == {200}
        await asyncio.gather(*reads)


async def test_two_addresses_at_their_shares_leave_a_page_for_a_third_one() -> None:
    page = limits.REQUESTS_IN_GATE_PER_COOKIE
    assert 2 * limits.REQUESTS_IN_GATE_PER_ADDRESS + page <= limits.REQUESTS_WAITING
    assert limits.REQUESTS_IN_GATE_PER_ADDRESS <= limits.REQUESTS_HELD_PER_ADDRESS
    assert 2 * limits.REQUESTS_HELD_PER_ADDRESS + page <= limits.REQUESTS_HELD
    assert 3 * limits.FILES_HELD_PER_ADDRESS <= limits.FILES_HELD
    assert 2 * limits.FILES_WAITING_PER_ADDRESS + 100 <= limits.FILES_WAITING
    assert 2 * limits.COPIES_PER_ADDRESS < limits.HOSTED_COPIES
    assert 2 * limits.NEW_COPIES_PER_MINUTE_PER_ADDRESS < limits.NEW_COPIES_PER_MINUTE
    assert 2 * limits.INVESTIGATIONS_AT_ONCE_PER_ADDRESS < limits.INVESTIGATIONS_AT_ONCE


async def test_one_ipv6_network_gets_the_cookies_of_one_address(proxied: Demo) -> None:
    given = 0
    for number in range(100):
        async with proxied.visitor(**{"X-Forwarded-For": f"2001:db8:1:2::{number:x}"}) as client:
            given += "set-cookie" in (await client.get(STATUS)).headers
    assert given == limits.NEW_COOKIES_PER_MINUTE


async def test_what_an_address_says_about_the_visitor(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    def source(peer: str, forwarded: str | None = None) -> str:
        headers = [] if forwarded is None else [(b"x-forwarded-for", forwarded.encode())]
        scope = {"type": "http", "client": (peer, 1), "headers": headers}
        return client_of(scope, demo.settings).source

    assert source("192.0.2.1") == "direct"
    assert source("192.0.2.1", "198.51.100.1") == "shared"  # a proxy that no setting names
    monkeypatch.setattr(demo.settings, "proxy_trusted_ips", ["192.0.2.1"])
    assert source("192.0.2.1", "198.51.100.1") == "named"
    assert source("192.0.2.1") == "shared"  # the proxy named nobody
    assert source("192.0.2.1", "unknown") == "shared"
    assert source("192.0.2.2") == "direct"


@pytest.mark.parametrize("header", [{}, {"X-Forwarded-For": ATTACKER}])
async def test_visitors_who_share_one_address_can_fill_the_demo(
    demo: Demo, header: dict[str, str]
) -> None:
    """No ``PROXY_TRUSTED_IPS``: the limits of one address do not hold for the proxy."""
    async with contextlib.AsyncExitStack() as stack:
        for _ in range(12):
            client = await stack.enter_async_context(demo.visitor(**header))
            await client.get(STATUS)
            assert (await touch(client)).status_code == 200
            demo.clock.now += 6
        assert demo.registry.copies == 12
        copies = list(demo.registry._copies.values())
        with _at_work(*copies[: limits.INVESTIGATIONS_AT_ONCE - 1]):
            last = demo.registry.admit_start("x", copies[-1], 1, copies[-1].client)
            assert last is None


@pytest.mark.parametrize("header", [{}, {"X-Forwarded-For": ATTACKER}])
async def test_a_client_with_many_cookies_does_not_keep_new_visitors_out(
    demo: Demo, header: dict[str, str]
) -> None:
    """All visitors share one address, as behind a published port of a container."""
    for _ in range(3 * limits.API_CALLS_PER_MINUTE_NO_COOKIE):
        async with demo.visitor(**header) as attacker:
            await attacker.get(STATUS)
            assert (await attacker.get("/api/v1/me", headers={"Cookie": ""})).status_code == 200
    # A new visitor with no cookie reads the sample data, and the first page gives a cookie.
    async with demo.visitor(**header) as other:
        for page in ("me", "needs-you", "alerts"):
            assert (await other.get(f"/api/v1/{page}")).status_code == 200
        assert (await other.get(STATUS)).status_code == 200
        assert (await touch(other)).status_code == 200


async def test_two_proxies_of_the_host_do_not_close_the_demo(demo: Demo) -> None:
    """The edge of a host can have several addresses, and each one forwards visitors."""
    async with contextlib.AsyncExitStack() as stack:
        for number in range(12):
            client = await stack.enter_async_context(_direct(demo, f"192.0.2.{number % 2 + 1}"))
            client.headers["X-Forwarded-For"] = "198.51.100.1"
            await client.get(STATUS)
            assert (await touch(client)).status_code == 200
            demo.clock.now += 6
        assert demo.registry.copies == 12


async def test_two_direct_addresses_have_the_limits_of_one_address(demo: Demo) -> None:
    async with _direct(demo, ATTACKER) as one, _direct(demo, OTHER) as other:
        await other.get(STATUS)
        for number in range(5):
            one.cookies.clear()
            await one.get(STATUS)
            answer = await touch(one)
            assert (answer.status_code == 200) == (number < limits.COPIES_PER_ADDRESS)
        assert (await touch(other)).status_code == 200


# -- A-2: the reader store --------------------------------------------------------------


async def test_a_savepoint_of_a_reader_leaves_the_template_as_it_is(demo: Demo) -> None:
    template = demo.folder / "template.db"
    before = hashlib.sha256(template.read_bytes()).hexdigest()
    token = CURRENT.set(demo.registry.reader)
    try:
        async with demo.registry.reader.state.db_sessionmaker() as db:
            inv_id = await db.scalar(text("SELECT id FROM investigations LIMIT 1"))
        async with demo.registry.reader.state.db_sessionmaker() as db:
            await inv_svc.add_event(db, inv_id, "note", {"text": MARK})
            found = await db.scalar(
                text("SELECT count(*) FROM investigation_events WHERE payload LIKE :mark"),
                {"mark": f"%{MARK}%"},
            )
            assert found == 1  # the control: the write is real, in the memory of the session
            await db.commit()
        async with demo.registry.reader.state.db_sessionmaker() as db:
            event = {"kind": "note", "payload": {"text": MARK}}
            assert await inv_svc.append_next_events(db, inv_id, [event])
        async with demo.registry.reader.state.db_sessionmaker() as db:
            await db.execute(text("SAVEPOINT a"))
            await db.execute(text("DELETE FROM leads"))
            await db.execute(text("RELEASE a"))
    finally:
        CURRENT.reset(token)
    assert hashlib.sha256(template.read_bytes()).hexdigest() == before
    async with demo.with_copy() as (_, copy):
        assert MARK.encode() not in copy.path.read_bytes()
    assert sorted(path.name for path in demo.folder.glob("template*")) == ["template.db"]
    assert template.stat().st_mode & 0o777 == 0o400, "nothing writes it after the build"


# -- the tests of this file share one demo ------------------------------------------------


async def test_a_test_that_fails_leaves_no_request_in_the_gate(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The defect: the reads of a failed test kept their places, and the next test hung."""
    gate = demo.edge._gate

    async def fails() -> None:
        async with come(demo) as visitor, holding() as held:
            monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", held.slow)
            for number in range(10):
                held.start(visitor.get("/api/v1/campaigns", params={"x": number}))
            await until(lambda: gate.waiting == 7, "the reads in the queue")
            raise AssertionError("planted")

    with pytest.raises(AssertionError, match="planted"):
        await fails()
    assert (gate.free, gate.waiting) == (limits.REQUESTS_AT_WORK, 0)
    assert not gate._present


async def test_a_request_with_no_answer_ends_at_the_limit(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """httpx ignores its own time limit for an app in the same process."""
    async with come(demo) as visitor, all_places(demo.edge._gate):
        monkeypatch.setattr("tests.demo_app.REQUEST_SECONDS", 0.2)
        with pytest.raises(httpx.ReadTimeout, match="/api/v1/me"):
            await visitor.get("/api/v1/me")
        assert demo.edge._gate.waiting == 0


# -- A-3: a copy that ends while its request waits ----------------------------------------


@pytest.mark.parametrize("page", ["needs-you", "needs-you/items", "alerts/empty-reason", "leads"])
async def test_a_request_whose_copy_ended_in_the_queue_gets_the_ended_refusal(
    demo: Demo, page: str
) -> None:
    gate = demo.edge._gate
    async with (
        demo.with_copy() as (client, copy),
        holding() as held,
        all_places(gate) as give_back,
    ):
        late = held.start(client.get(f"/api/v1/{page}"))
        state = held.start(client.get(STATUS))
        await until(lambda: gate.waiting == 2, "the two requests in the queue")
        await demo.registry.end(copy, "test")
        give_back()
        assert refused(await late, REFUSE_ENDED)
        assert (await state).json()["copy"] == "ended"


@pytest.mark.parametrize(("queued", "press"), [(True, True), (True, False), (False, False)])
async def test_the_press_after_the_ended_refusal_works(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, queued: bool, press: bool
) -> None:
    """The copy ends while its request waits in the queue, or while its route works."""
    gate = demo.edge._gate
    entered = asyncio.Event()

    async with contextlib.AsyncExitStack() as stack:
        client, copy = await stack.enter_async_context(demo.with_copy())
        held = await stack.enter_async_context(holding())

        async def slow(*_args: Any, **_kwargs: Any) -> None:
            entered.set()
            await held.release.wait()

        if queued:
            give_back = await stack.enter_async_context(all_places(gate))
        else:
            monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", slow)
        late = held.start(touch(client) if press else client.get("/api/v1/campaigns"))
        await until(
            lambda: gate.waiting if queued else entered.is_set(), "the request in the queue or work"
        )
        await demo.registry.end(copy, "test")
        held.release.set()
        if queued:
            give_back()
        assert refused(await late, REFUSE_ENDED)
        assert (await touch(client)).status_code == 200
        assert (await client.get(STATUS)).json()["copy"] == "active"


async def test_an_answer_of_a_copy_that_ended_is_no_answer(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with demo.with_copy() as (client, copy):

        async def ends(*_args: Any, **_kwargs: Any) -> None:
            copy.closed = True

        monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", ends)
        try:
            assert refused(await client.get("/api/v1/campaigns"), REFUSE_ENDED)
        finally:
            copy.closed = False


# -- E-2: a first write that the product refuses -------------------------------------------


BAD_WRITES: list[tuple[str, dict[str, Any], int]] = [
    ("hunts/leads/8/dismiss", {}, 422),
    ("campaigns/999/close", {"reason": "handled_outside", "note": "x"}, 404),
    ("hunt", {"alert_id": "none"}, 404),
]


@pytest.mark.parametrize(("path", "body", "status"), BAD_WRITES)
async def test_a_refused_first_write_leaves_no_copy(
    demo: Demo, path: str, body: dict[str, Any], status: int
) -> None:
    registry = demo.registry
    async with come(demo) as client:
        answer = await client.post(f"/api/v1/{path}", json=body)
        assert answer.status_code == status, answer.text
        assert (await client.get(STATUS)).json()["copy"] == "none"
        assert registry.copies == 0
        assert demo.files() == []
        assert demo.grid.views == {}
        assert not registry._new_copies._events[""]
        for _ in range(2):  # the count of the cookie is as before
            assert (await touch(client)).status_code == 200
            assert (await client.get(STATUS)).json()["copy"] == "active"
            assert (await client.post(RESET)).status_code == 200


async def test_a_loop_of_refused_first_writes_has_a_bound(demo: Demo) -> None:
    made = 0
    async with come(demo) as attacker, come(demo) as other:
        for _ in range(40):
            answer = await attacker.post("/api/v1/hunts/leads/8/dismiss", json={})
            made += answer.status_code == 422
        most = limits.REFUSED_FIRST_WRITES_PER_MINUTE + limits.NEW_COPIES_PER_MINUTE_PER_COOKIE
        assert made == most
        assert refused(answer, REFUSE_NEW_COPY_RATE)
        assert (await touch(other)).status_code == 200


async def test_an_accepted_write_keeps_the_copy_of_a_refused_one(demo: Demo) -> None:
    async with come(demo) as client:
        answers = await asyncio.gather(
            client.post("/api/v1/hunts/leads/8/dismiss", json={}),
            touch(client),
            client.post("/api/v1/hunts/leads/8/dismiss", json={}),
        )
        assert sorted(answer.status_code for answer in answers) == [200, 422, 422]
        assert (await client.get(STATUS)).json()["copy"] == "active"
        answer = await client.post("/api/v1/hunts/leads/8/dismiss", json={})
        assert answer.status_code == 422
        assert (await client.get(STATUS)).json()["copy"] == "active"


# -- the view of the grid -------------------------------------------------------------------


async def test_a_view_that_the_grid_did_not_drop_goes_later(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = demo.registry
    real = registry._http
    assert real is not None
    broken = True

    class Http:
        async def request(self, method: str, path: str) -> httpx.Response:
            if broken and method == "DELETE":
                raise httpx.ReadTimeout("planted")
            return await real.request(method, path)

    monkeypatch.setattr(registry, "_http", Http())
    async with demo.with_copy() as (client, copy):
        await client.post(RESET)
        assert copy.closed
        await registry.sweep()
        assert list(demo.grid.views) == [copy.token]
        broken = False
        await registry.sweep()
        assert demo.grid.views == {}
        assert not registry._lost_views


async def test_a_view_that_the_grid_makes_late_goes_too(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The PUT times out and the grid still serves it, after the DELETE of the app."""
    registry = demo.registry
    sweep = own_sweep(demo, monkeypatch)
    real = registry._http
    assert real is not None
    late: list[Callable[[], Any]] = []

    class Http:
        async def request(self, method: str, path: str) -> httpx.Response:
            if method == "PUT":
                late.append(lambda: real.request(method, path))
                raise httpx.ReadTimeout("planted")
            return await real.request(method, path)

    monkeypatch.setattr(registry, "_http", Http())
    async with come(demo) as client:
        assert refused(await touch(client), REFUSE_FULL)
        await sweep()
        assert demo.grid.views == {}
        await late[0]()
        assert len(demo.grid.views) == 1
        await sweep()
        assert demo.grid.views == {}
        assert not registry._lost_views
        # A view that never comes leaves the list too.
        demo.clock.now += 60
        assert refused(await touch(client), REFUSE_FULL)
        demo.clock.now += 60
        await sweep()
        assert not registry._lost_views
