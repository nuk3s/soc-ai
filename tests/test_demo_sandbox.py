"""The private copies of the interactive demo: isolation, limits, and the end of a copy.

Each test sends requests to the real app through its whole middleware stack. The
grid is a stand-in with the contract of ``X-Demo-View``.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import gc
import hashlib
import json
import math
import os
import re
import socket
import sqlite3
import sys
import tempfile
import time
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterator
from contextvars import copy_context
from types import SimpleNamespace
from typing import Any
from urllib.parse import unquote

import pytest
import pytest_asyncio
from pydantic_ai.models.function import FunctionModel
from scripts.demo import mock_es
from soc_ai.agent import authorized_activity
from soc_ai.campaigns import service as campaign_service
from soc_ai.demo import limits, sandbox
from soc_ai.demo.edge import INNER_KEY
from soc_ai.demo.guard import (
    REFUSE_BUSY,
    REFUSE_COOKIE,
    REFUSE_ENDED,
    REFUSE_FULL,
    REFUSE_LIMIT,
    REFUSE_OVERLOAD,
    REFUSE_OWN_BUSY,
    REFUSE_RATE,
    REFUSE_VISITOR_LIMIT,
    DemoRefusal,
)
from soc_ai.demo.sandbox import (
    CURRENT,
    GUARDED_NAMES,
    SHARED_NAMES,
    CopyEnded,
    SelectorEscape,
    Tripwire,
    listener_pid,
    resident_bytes,
)
from soc_ai.webui import autotriage, hunt_manager
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from tests.demo_app import RESET, STATUS, Clock, Demo, own_sweep, refused, running_demo, touch
from tests.demo_view_grid import _Handler

pytestmark = pytest.mark.asyncio(loop_scope="module")

MARK = "zebra-marker-7"
CLOSE = "/api/v1/campaigns/1/close"


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("demo")) as demo:
        yield demo


def _to_a_whole_second(clock: Clock) -> None:
    """Give a test a start of its own, whatever fractions the earlier tests added.

    A sum of whole seconds is exact from a whole second only. From 1002.2, 30 steps of
    60 seconds give 1799.9999999999998, which is under the idle time. The clock goes
    forward only, because the demo keeps times between two tests.
    """
    clock.now = float(math.ceil(clock.now))


@pytest.mark.parametrize("start", [1000.0, 1002.2, 5000.3])
async def test_an_idle_time_in_steps_is_exact_for_each_start(start: float) -> None:
    clock = Clock()
    clock.now = start
    _to_a_whole_second(clock)
    begin = clock()
    assert begin >= start
    for _ in range(limits.COPY_IDLE_SECONDS // 60):
        clock.now += 60
    assert clock() - begin == limits.COPY_IDLE_SECONDS


@pytest_asyncio.fixture(loop_scope="module")
async def demo(app_demo: Demo) -> AsyncIterator[Demo]:
    _to_a_whole_second(app_demo.clock)
    yield app_demo
    await app_demo.fresh()


_TIME = re.compile(
    r"\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)?"
    # An age. The first minute reads "now", and a slow test sees it turn into "1m".
    r'|"(?:now|\d+[smhd])"'
    # A number that moves with the clock. The value 0 stays, because a write can make it.
    r'|(?<="weight":)(?!0(?:\.0)?[,}])[\d.]+'
    r'|(?<="weight_now":)(?!0(?:\.0)?[,}])[\d.]+'
    r'|(?<="stale_hours":)[\d.]+'
)


def _plain(answer: Any) -> str:
    """The answer with no time in it. Two reads some seconds apart are then equal."""
    return _TIME.sub("#", unquote(answer.text))


def test_the_comparison_leaves_out_the_clock_and_nothing_else() -> None:
    def plain(text: str) -> str:
        return _plain(SimpleNamespace(text=text))

    assert plain('{"weight_now":0.27,"weight":1.5}') == plain('{"weight_now":0.269,"weight":1.4}')
    assert plain('{"stale_hours":120.0,"age":"54m"}') == plain('{"stale_hours":120.1,"age":"55m"}')
    assert plain('{"when":"now"}') == plain('{"when":"1m"}')
    for one, two in (
        ('{"when":"now"}', '{"when":null}'),
        ('{"title":"now open"}', '{"title":"1m open"}'),
        ('{"weight_now":0.27}', '{"weight_now":0.0}'),
        ('{"weight":0.27}', '{"weight":0}'),
        ('{"birth_weight":0.27}', '{"birth_weight":0.26}'),
        ('{"count":2}', '{"count":3}'),
    ):
        assert plain(one) != plain(two)


async def _pages(demo: Demo, client: Any) -> dict[str, str]:
    """The pages that the writes of the test change, and each detail page of a record."""
    rows = (await client.get("/api/v1/investigations?range=30d&limit=200")).json()["rows"]
    leads = (await client.get("/api/v1/leads")).json()
    paths = [
        "alerts?range=30d",
        "investigations?range=30d&limit=200",
        "needs-you",
        "needs-you/items",
        "notifications",
        "campaigns",
        "leads",
        "rule-decisions",
        "hosts",
        "hunts",
        "threats",
        "bulk/presses",
        "auto-triage",
        *(f"campaigns/{n}" for n in (1, 2, 3)),
        *(f"hunts/leads/{lead['id']}" for lead in leads),
        *(f"investigations/{row['id']}" for row in rows[:6]),
    ]
    pages = {}
    for path in paths:
        demo.clock.now += 1.1  # under the calls of one minute, also with no cookie
        answer = await client.get(f"/api/v1/{path}")
        assert answer.status_code == 200, f"{path}: {answer.text}"
        pages[path] = _plain(answer)
    return pages


def _differences(one: dict[str, str], two: dict[str, str]) -> list[str]:
    """The start of the difference on each page that is not equal."""
    found = []
    for path, page in one.items():
        if page != two[path]:
            at = next(
                (n for n, (x, y) in enumerate(zip(page, two[path], strict=False)) if x != y), 0
            )
            start = max(0, at - 60)
            found.append(f"{path}: {page[start : at + 60]!r} and {two[path][start : at + 60]!r}")
    return found


async def _write_everywhere(demo: Demo, client: Any) -> list[str]:
    """Each kind of write with the marker in each text field. The routes that took one."""
    done = []

    async def post(path: str, body: Any = None) -> Any:
        demo.clock.now += 2.5  # under the writes of one minute
        answer = await client.post(f"/api/v1/{path}", json=body)
        assert answer.status_code in (200, 202), f"{path}: {answer.status_code} {answer.text}"
        done.append(path)
        return answer.json()

    items = (await client.get("/api/v1/needs-you/items")).json()["items"]
    rules = [item["id"] for item in items if item["type"] == "rule"]
    await post(f"rule-decisions/{rules[0]}", {"decision": "leave_open", "note": MARK})
    await post(f"rule-decisions/{rules[0]}/end", {"decision": "leave_open"})
    await post(f"rule-decisions/{rules[1]}", {"decision": "acknowledge", "note": MARK})
    await post("campaigns/1/case", {"note": MARK})
    await post("campaigns/1/reopen", {"note": MARK})
    await post("campaigns/1/close", {"reason": "handled_outside", "note": MARK})
    await post("campaigns/1/reopen", {"note": MARK})
    await post("campaigns/2/revoke-authorization", {"reason": MARK})
    rows = (await client.get("/api/v1/investigations?range=30d&limit=200")).json()["rows"]
    ids = [row["id"] for row in rows if row["status"] == "complete"]
    for inv_id in ids[:2]:
        await post(
            f"investigations/{inv_id}/override", {"verdict": "false_positive", "rationale": MARK}
        )
    await post("alerts/ack-events", {"es_ids": demo.alerts[:20]})
    groups = (await client.get("/api/v1/alerts?range=30d")).json()["groups"]
    last = groups[-1]
    await post(
        "alerts/escalate-group",
        {"rule_name": last["name"], "kind": last["kind"], "range": "30d"},
    )
    lead = (await client.get("/api/v1/leads")).json()[0]["id"]
    await post(f"hunts/leads/{lead}/dismiss", {"reason": "known_change", "note": MARK})
    chosen = [{"type": "investigation", "id": inv_id} for inv_id in ids[4:8]]
    preview = await post("bulk/preview", {"scope": "investigations", "ids": chosen})
    plan = next(plan for plan in preview["plans"] if plan["verb"] == "archive")
    await post(
        "bulk/execute",
        {
            "token": preview["token"],
            "verb": "archive",
            "expected": plan["applies"],
            "note": MARK,
        },
    )
    return done


async def test_the_writes_of_one_visitor_reach_nobody_else(demo: Demo) -> None:
    """Requirements 1 and 2. B reads while A writes, and equals a visitor who is alone."""
    template = demo.folder / "template.db"
    before = hashlib.sha256(template.read_bytes()).hexdigest()
    async with (
        demo.with_copy() as (a, copy_a),
        demo.with_copy() as (b, copy_b),
        demo.with_copy() as (alone, _),
        demo.visitor() as reader,
    ):
        demo.registry._copies[copy_a.visitor_id].write_times.clear()
        at_first = await _pages(demo, b)
        done, _ = await asyncio.gather(_write_everywhere(demo, a), _pages(demo, b))
        assert len(done) == 15
        pages = {
            "b": await _pages(demo, b),
            "alone": await _pages(demo, alone),
            "reader": await _pages(demo, reader),
            "a": await _pages(demo, a),
        }
        for name in ("b", "alone", "reader"):
            assert _differences(at_first, pages[name]) == [], name
        changed = [path for path in pages["a"] if pages["a"][path] != pages["b"].get(path)]
        assert len(changed) >= 10, changed  # the control: the writes are real
        assert any(MARK in page for page in pages["a"].values())
        for name in ("b", "alone", "reader"):
            assert not any(MARK in page for page in pages[name].values()), name
        for file in (template, copy_b.path, demo.settings.soc_ai_data_dir / "soc-ai.db"):
            assert MARK.encode() not in file.read_bytes()
        held = [doc["_source"] for doc in demo.grid.views[copy_a.token]._docs.values()]
        assert any(MARK in json.dumps(source) for source in held)
        for token, view in demo.grid.views.items():
            if token != copy_a.token:
                assert MARK not in json.dumps([doc["_source"] for doc in view._docs.values()])
        assert demo.grid.reader_writes == []
    assert hashlib.sha256(template.read_bytes()).hexdigest() == before


async def test_the_minute_loop_of_the_app_adds_no_write_to_the_count(demo: Demo) -> None:
    """A test that lasts more than a minute meets a wake of the loop. The wake writes nothing."""
    async with demo.with_copy():
        assert await authorized_activity.record_expiries(demo.app.state) == 0
        assert demo.grid.reader_writes == []
        # The control: the count still holds an audit record that comes with no view.
        await demo.app.state.audit.log_kind("test", "session_start", {})
        assert any("/_doc/" in write for write in demo.grid.reader_writes)


async def test_no_line_of_the_log_holds_the_text_or_the_cookie(
    demo: Demo, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG", logger="soc_ai")
    async with demo.with_copy() as (client, copy):
        copy.write_times.clear()
        await _write_everywhere(demo, client)
        await demo.registry.end(copy, "test")
        assert caplog.text
        assert MARK not in caplog.text
        assert copy.visitor_id not in caplog.text


# -- the reader ----------------------------------------------------------------


async def test_reads_make_no_copy(demo: Demo) -> None:
    async with demo.arrived() as client:
        for path in ("alerts", "campaigns", "needs-you/items", "me"):
            await client.get(f"/api/v1/{path}")
        assert (await client.get(STATUS)).json() == {
            "demo": True,
            "interactive": True,
            "copy": "none",
            "endsAt": None,
        }
    assert demo.registry.copies == 0
    assert demo.files() == []


async def test_a_page_that_stores_its_result_works_for_a_reader_and_stores_nothing(
    demo: Demo,
) -> None:
    """The page of a rule stores the state of its alerts at a read. A store that
    refuses the write gives 500 there, so the store of the reader drops it."""
    template = demo.folder / "template.db"
    before = template.read_bytes()
    engine = demo.registry.reader.state.db_engine
    async with engine.connect() as conn:
        await conn.execute(text("DELETE FROM rule_alert_states"))
        await conn.commit()
    async with demo.visitor() as client:
        items = (await client.get("/api/v1/needs-you/items")).json()["items"]
        for item in items:
            if item["type"] == "rule":
                answer = await client.get(f"/api/v1/rule-decisions/{item['id']}")
                assert answer.status_code == 200
    assert template.read_bytes() == before
    assert sorted(path.name for path in demo.folder.iterdir()) == ["template.db"]


async def test_each_state_shows_the_stored_batch_of_auto_investigate(demo: Demo) -> None:
    """The start puts the batch on ``app.state``, so each private state needs it too."""
    batch = demo.app.state.demo_fixtures["autotriage"]
    async with demo.with_copy() as (_, copy):
        for state in (demo.registry.reader.state, copy.state):
            assert autotriage.get_status(state).hunted == batch["hunted"] > 0


# -- the selector --------------------------------------------------------------


async def test_a_state_shares_the_named_objects_only(demo: Demo) -> None:
    async with demo.with_copy() as (_, copy):
        assert copy.state.settings is demo.app.state.settings
        for name in SHARED_NAMES:
            assert getattr(copy.state, name) is getattr(demo.app.state, name)
        demo.app.state.new_cache_of_the_product = {}
        try:
            assert not hasattr(copy.state, "new_cache_of_the_product")
            copy.state.new_cache_of_the_product = {"a": 1}
            assert demo.app.state.new_cache_of_the_product == {}
        finally:
            del demo.app.state.new_cache_of_the_product
        for name in ("db_sessionmaker", "elastic", "audit"):
            own = getattr(copy.state, name)
            assert own is not getattr(demo.registry.reader.state, name)
            assert own is not demo.registry._real[name]
        # Some modules keep facts under the identity of the grid client.
        assert copy.state.elastic._client is not demo.registry.reader.state.elastic._client


@pytest.mark.parametrize("name", GUARDED_NAMES)
async def test_the_tripwire_stops_a_task_of_a_visitor(demo: Demo, name: str) -> None:
    shared = getattr(demo.app.state, name)
    assert isinstance(shared, Tripwire)
    async with demo.with_copy() as (_, copy):
        for visitor in (copy, demo.registry.reader):
            context = copy_context()
            context.run(CURRENT.set, visitor)
            with pytest.raises(SelectorEscape):
                context.run(getattr, shared, "anything")
            with pytest.raises(SelectorEscape):
                context.run(shared)
            with pytest.raises(SelectorEscape):
                context.run(setattr, shared, "anything", 1)


async def test_the_tripwire_lets_the_loops_of_the_process_through(demo: Demo) -> None:
    async with demo.app.state.db_sessionmaker() as db:
        assert await db.scalar(text("SELECT count(*) FROM investigations")) > 0


async def test_a_request_with_the_context_of_another_visitor_gets_its_own_state(
    demo: Demo,
) -> None:
    """The server starts a pipelined request in the context of the one before it, and
    a proxy sends two visitors through one connection. The context names no visitor."""
    async with demo.with_copy() as (a, copy_a), demo.arrived() as b:
        inv = (await a.get("/api/v1/investigations")).json()["rows"][0]["id"]
        answer = await a.post(
            f"/api/v1/investigations/{inv}/override",
            json={"verdict": "needs_more_info", "rationale": MARK},
        )
        assert answer.status_code == 200
        context = copy_context()
        context.run(CURRENT.set, copy_a)
        page = f"/api/v1/investigations/{inv}"
        seen = await asyncio.create_task(b.get(page), context=context)
        assert MARK not in seen.text
        assert MARK in (await a.get(page)).text
        # It gets no pass on the checks of an inner call either.
        with_origin = b.post("/api/v1/chat", json={}, headers={"Origin": "https://example.com"})
        assert (await asyncio.create_task(with_origin, context=context)).status_code == 403


async def test_a_press_replays_its_inner_routes_in_its_own_copy(demo: Demo) -> None:
    """An inner call has the mark of its app. It counts once, and no closed route opens."""
    from soc_ai.webui.inproc import Caller, call_route

    caller = Caller(username="anonymous", role="anonymous", headers=((b"host", b"127.0.0.1"),))
    async with demo.with_copy() as (_, copy):
        writes = copy.writes
        call = lambda method, path, **kw: call_route(copy.app, caller, method, path, **kw)  # noqa: E731
        lead = "/api/v1/hunts/leads/5/dismiss"
        status, _ = await call("POST", lead, json={"reason": "known_change", "note": MARK})
        assert status == 200
        async with copy.state.db_sessionmaker() as db:
            found = await db.scalar(text("SELECT status FROM leads WHERE id = 5"))
        assert found == "dismissed"
        async with demo.registry.reader.state.db_sessionmaker() as db:
            assert await db.scalar(text("SELECT status FROM leads WHERE id = 5")) != found
        assert copy.writes == writes
        status, body = await call("POST", "/api/v1/config/setting", json={})
        assert (status, body["detail"]["reason"]) == (403, "demo_mode")
        await demo.registry.end(copy, "test")
        status, body = await call("POST", lead, json={"reason": "known_change"})
        assert (status, body["detail"]["reason"]) == (409, "demo_ended")
    reader = demo.registry.reader.app
    status, body = await call_route(reader, caller, "POST", lead, json={"reason": "known_change"})
    assert (status, body["detail"]["reason"]) == (403, "demo_mode")


async def test_a_header_with_the_name_of_the_mark_selects_nothing(demo: Demo) -> None:
    async with demo.with_copy() as (_, copy), demo.visitor() as other:
        for name in (INNER_KEY, limits.GRID_VIEW_HEADER, "X-Demo-Copy"):
            for value in (copy.visitor_id, copy.token, "warm"):
                answer = await other.post(
                    f"/api/v1/hunts/leads/5/dismiss?{limits.COOKIE_NAME}={value}",
                    json={"reason": "known_change"},
                    headers={name: value},
                )
                assert refused(answer, REFUSE_COOKIE)
        assert demo.registry.copies == 1


# -- the life of a copy --------------------------------------------------------


async def test_a_copy_ends_after_the_idle_time_and_the_visitor_learns_it_once(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy):
        status = (await client.get(STATUS)).json()
        assert status["copy"] == "active"
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", status["endsAt"])
        demo.clock.now += limits.COPY_IDLE_SECONDS - 1
        assert (await client.get(STATUS)).json()["copy"] == "active"
        assert (await client.get("/api/v1/me")).status_code == 200  # a request keeps it
        demo.clock.now += limits.COPY_IDLE_SECONDS + 1
        # The visitor writes before the housekeeping wakes.
        assert refused(await touch(client), REFUSE_ENDED)
        await demo.registry.sweep()
        assert copy.closed
        assert demo.files() == []
        assert demo.grid.views == {}
        assert (await client.get(STATUS)).json()["copy"] == "ended"
        assert (await touch(client)).status_code == 200
        assert (await client.get(STATUS)).json()["copy"] == "active"


async def test_a_copy_ends_after_its_full_life_with_requests(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy):
        for _ in range(limits.COPY_LIFE_SECONDS // 600 - 1):
            demo.clock.now += 600
            await client.get("/api/v1/me")
            await demo.registry.sweep()
            assert not copy.closed
        demo.clock.now += 601
        await demo.registry.sweep()
        assert copy.closed
        # The page reads the state first, so the next write makes a copy at once.
        assert (await client.get(STATUS)).json()["copy"] == "ended"
        assert (await touch(client)).status_code == 200


async def test_the_reset_ends_the_copy_and_the_next_write_makes_a_new_one(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy), demo.with_copy() as (_, other):
        await client.post(
            "/api/v1/hunts/leads/5/dismiss", json={"reason": "known_change", "note": MARK}
        )
        answer = await client.post(RESET)
        assert answer.json() == {
            "demo": True,
            "interactive": True,
            "copy": "none",
            "endsAt": None,
        }
        assert copy.closed
        assert not other.closed
        assert demo.files() == [other.path.name]
        assert MARK not in (await client.get("/api/v1/hunts/leads/5")).text
        assert (await touch(client)).status_code == 200
        assert demo.copy_of(client) is not copy
    async with demo.visitor() as nobody:
        assert (await nobody.post(RESET)).json()["copy"] == "none"


async def _wait_for(check: Any) -> None:
    for _ in range(1_000):
        if check():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("the wait took too long")


@pytest.fixture
def model_that_waits(monkeypatch: pytest.MonkeyPatch) -> asyncio.Event:
    """A model that never answers, so an investigation runs until something ends it."""
    asked = asyncio.Event()

    async def wait(_messages: Any, _info: Any) -> Any:
        asked.set()
        await asyncio.Event().wait()

    for name in ("build_investigator_model", "build_synthesizer_model"):
        monkeypatch.setattr(
            f"soc_ai.agent.orchestrator.{name}", lambda *_a, **_k: FunctionModel(wait)
        )
    return asked


async def _investigate(copy: Any, alert_id: str) -> str:
    async def start() -> str:
        manager = hunt_manager.get_manager(copy.state)
        found = await manager.start(copy.state, alert_id=alert_id, started_by="anonymous")
        assert found is not None
        return found

    context = copy_context()
    context.run(CURRENT.set, copy)
    return await asyncio.create_task(start(), context=context)


async def test_the_end_during_an_investigation_leaves_nothing(
    demo: Demo, model_that_waits: asyncio.Event
) -> None:
    async def rows(state: Any) -> int:
        async with state.db_sessionmaker() as db:
            return int(await db.scalar(text("SELECT count(*) FROM investigations")))

    base, reader = await rows(demo.app.state), await rows(demo.registry.reader.state)
    async with demo.with_copy() as (_, copy), demo.with_copy() as (_, other):
        await _investigate(copy, demo.alerts[40])
        async with asyncio.timeout(20):
            await model_that_waits.wait()
        assert copy.running() == 1
        await demo.registry.end(copy, "test")
        assert copy.running() == 0
        left = [t for t in asyncio.all_tasks() if t.get_context().get(CURRENT) is copy]
        assert left == []
        assert demo.files() == [other.path.name]
        assert list(demo.grid.views) == [other.token]
        await asyncio.sleep(0.2)
        assert demo.files() == [other.path.name]
        assert await rows(other.state) == reader
    assert (await rows(demo.app.state), await rows(demo.registry.reader.state)) == (base, reader)


async def test_a_late_task_gets_an_error_and_makes_no_file(demo: Demo) -> None:
    async with demo.with_copy() as (_, copy):
        await demo.registry.end(copy, "test")
        with pytest.raises(CopyEnded):
            async with copy.state.db_sessionmaker() as db:
                await db.execute(text("SELECT 1"))
        copy.closed = False  # a thread that passed the check before the end
        with pytest.raises(OperationalError, match="unable to open"):
            async with copy.state.db_sessionmaker() as db:
                await db.execute(text("SELECT 1"))
        copy.closed = True
        answer = await copy.state.auth.request("POST", "/api/events/ack", json={})
        assert answer.status_code == 410
        assert demo.grid.views == {}
        assert demo.files() == []


async def test_a_request_that_the_end_cuts_gets_the_ended_refusal(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with demo.with_copy() as (client, copy):
        entered = asyncio.Event()

        async def slow(*_args: Any, **_kwargs: Any) -> None:
            entered.set()
            await asyncio.Event().wait()

        monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", slow)
        read = asyncio.create_task(client.get("/api/v1/campaigns"))
        await asyncio.wait_for(entered.wait(), 20)
        await demo.registry.end(copy, "test")
        assert refused(await read, REFUSE_ENDED)


async def test_1000_copies_use_the_same_slots_and_leave_nothing(demo: Demo) -> None:
    """Files, handles, views, and tasks go back to the start count."""
    registry = demo.registry
    limit = registry._new_copies._limit
    registry._new_copies._limit = 10**6

    def counts() -> tuple[int, int, int, int]:
        handles = len(os.listdir("/proc/self/fd"))
        return handles, len(demo.files()), len(demo.grid.views), len(asyncio.all_tasks())

    try:
        warm = await registry.create("warm")
        assert not isinstance(warm, DemoRefusal)
        await registry.end(warm, "test")
        gc.collect()
        before = counts()
        names = set()
        for number in range(1_000):
            copy = await registry.create(f"visitor-{number}")
            assert not isinstance(copy, DemoRefusal)
            assert copy.slot == 0
            names.add(copy.path.name)
            async with copy.state.db_sessionmaker() as db:
                await db.execute(text("UPDATE leads SET status = 'dismissed'"))
                await db.commit()
            await registry.end(copy, "test")
        gc.collect()
        after = counts()
        assert after[1:] == before[1:]
        assert after[0] <= before[0] + 5  # connections of the pools
        assert len(names) == 1_000  # no file name comes back
        assert len(registry._ended) <= 1_000
    finally:
        registry._new_copies._limit = limit


NO_ACTION = {limits.NO_ACTION_HEADER: "1"}


async def test_a_read_with_no_action_of_the_visitor_leaves_the_idle_time(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy):
        seen = copy.seen
        demo.clock.now += 60
        for path in ("me", "notifications", "alerts", "needs-you/items"):
            answer = await client.get(f"/api/v1/{path}", headers=NO_ACTION)
            assert answer.status_code == 200, path
        assert copy.seen == seen
        # The control: the same read with no mark, and then a write with the mark.
        assert (await client.get("/api/v1/me")).status_code == 200
        assert copy.seen == demo.clock.now
        demo.clock.now += 60
        body = {"rule_name": "no such rule", "unassign": True}
        write = await client.post("/api/v1/alerts/assign", json=body, headers=NO_ACTION)
        assert write.status_code == 200
        assert copy.seen == demo.clock.now


async def test_an_open_page_with_no_action_loses_its_copy(demo: Demo) -> None:
    """The timers of the page go on, and the copy ends after the idle time."""
    async with demo.with_copy() as (client, copy):
        for _ in range(limits.COPY_IDLE_SECONDS // 60):
            assert (await client.get(STATUS)).json()["copy"] == "active"
            demo.clock.now += 60
            assert (await client.get("/api/v1/me", headers=NO_ACTION)).status_code == 200
        await demo.registry.sweep()
        assert copy.closed
        assert (await client.get(STATUS)).json()["copy"] == "ended"


async def test_a_full_demo_ends_the_copy_of_a_page_that_a_visitor_forgot(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo.registry, "_limit", 1)
    async with demo.with_copy() as (forgotten, copy), demo.arrived() as other:
        demo.clock.now += limits.COPY_EVICT_IDLE_SECONDS - 1
        assert (await forgotten.get("/api/v1/me", headers=NO_ACTION)).status_code == 200
        assert refused(await touch(other), REFUSE_FULL)
        demo.clock.now += 1
        assert (await touch(other)).status_code == 200
        assert copy.closed


# -- the limits ----------------------------------------------------------------


async def test_a_full_demo_ends_an_idle_copy_and_no_active_one(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo.registry, "_limit", 2)
    async with (
        demo.with_copy() as (first, copy_1),
        demo.with_copy() as (_, copy_2),
        demo.arrived() as third,
    ):
        demo.clock.now += limits.COPY_EVICT_IDLE_SECONDS - 1
        await first.get("/api/v1/me")
        assert refused(await touch(third), REFUSE_FULL)
        assert (await third.get("/api/v1/alerts")).status_code == 200  # reads go on
        demo.clock.now += 1
        assert (await touch(third)).status_code == 200
        assert copy_2.closed
        assert not copy_1.closed
        assert demo.registry.copies == 2


async def test_new_copies_have_a_limit_for_each_minute(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo.registry, "_limit", 100)
    for number in range(limits.NEW_COPIES_PER_MINUTE):
        assert not isinstance(await demo.registry.create(f"v{number}"), DemoRefusal)
    assert await demo.registry.create("one more") is REFUSE_FULL
    demo.clock.now += 60
    assert not isinstance(await demo.registry.create("one more"), DemoRefusal)


async def test_no_new_copy_above_the_memory_limit(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with demo.with_copy() as (client, _), demo.arrived() as late:
        monkeypatch.setattr(sandbox, "resident_bytes", lambda _pids: 2**40 + 1)
        assert refused(await touch(late), REFUSE_FULL)
        assert (await touch(client)).status_code == 200  # a present copy goes on


async def test_the_memory_limit_ends_with_the_load(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The garbage of a burst stayed in use, so the limit refused each copy until a restart."""
    freed = []
    monkeypatch.setattr(sandbox, "resident_bytes", lambda _pids: 0 if freed else 2**40 + 1)
    monkeypatch.setattr(sandbox, "_give_back_memory", lambda: freed.append(1))
    monkeypatch.setattr(demo.registry, "_gave_back", None)
    monkeypatch.setattr(demo.registry, "_copy_ended", False)
    async with demo.arrived() as client:
        assert (await touch(client)).status_code == 200  # the start frees the memory itself
        await demo.registry.sweep()
    assert freed == [1]  # below the limit, the housekeeping does no such work


class _Ring:
    def __init__(self) -> None:
        self.ring = self
        self.held = bytearray(100_000)


async def test_the_garbage_of_a_burst_goes_back_to_the_system(demo: Demo) -> None:
    assert gc.get_freeze_count() > 100_000  # the objects of the start
    sandbox._give_back_memory()
    before = resident_bytes([os.getpid()])
    gc.disable()
    try:
        for _ in range(1_000):
            _Ring()
        assert resident_bytes([os.getpid()]) - before > 80_000_000
        sandbox._give_back_memory()
        assert resident_bytes([os.getpid()]) - before < 20_000_000
    finally:
        gc.enable()


@pytest.mark.parametrize("why", ["rate", "memory"])
async def test_a_new_copy_that_cannot_start_ends_no_other_copy(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, why: str
) -> None:
    monkeypatch.setattr(demo.registry, "_limit", 2)
    async with demo.with_copy() as (_, one), demo.with_copy() as (_, two), demo.arrived() as late:
        # Above the limit. At the limit, the sum of two floats can be a little below it.
        demo.clock.now += limits.COPY_EVICT_IDLE_SECONDS + 1
        with monkeypatch.context() as patch:
            if why == "rate":
                patch.setattr(demo.registry._new_copies, "_limit", 0)
            else:
                patch.setattr(sandbox, "resident_bytes", lambda _pids: 2**40 + 1)
            assert refused(await touch(late), REFUSE_FULL)
        assert not one.closed
        assert not two.closed
        # The control: with room for a start, the same request ends an idle copy.
        assert (await touch(late)).status_code == 200
        assert one.closed or two.closed


async def test_a_new_copy_is_in_wal_mode_before_its_first_connection(demo: Demo) -> None:
    """Two connections that both switch the mode give "database is locked"."""
    held = await demo.registry.create("fresh")
    assert not isinstance(held, DemoRefusal)
    with contextlib.closing(sqlite3.connect(f"file:{held.path}?mode=ro", uri=True)) as store:
        assert store.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        async with held.state.db_sessionmaker() as db:
            assert await db.scalar(text("PRAGMA journal_mode")) == "wal"
    # The template keeps its mode, because a reader opens it with no journal file.
    assert (demo.folder / "template.db").read_bytes()[18:20] == b"\x01\x01"


async def test_equal_first_writes_at_one_time_all_succeed(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo.registry._new_copies, "_limit", 10**6)
    monkeypatch.setattr(demo.edge._new_cookies, "_limit", 10**6)
    monkeypatch.setattr(demo.registry, "_limit", 1)
    codes: Counter[int] = Counter()
    for _ in range(60):
        async with demo.arrived() as client:
            answers = await asyncio.gather(*(touch(client) for _ in range(4)))
            codes.update(answer.status_code for answer in answers)
            await client.post(RESET)
    assert codes == {200: 240}


async def test_the_memory_check_counts_both_processes(demo: Demo) -> None:
    own = resident_bytes([os.getpid()])
    assert own > 50 * 1024 * 1024
    assert resident_bytes([os.getpid(), None, os.getppid()]) > own
    # The stand-in grid runs in this process.
    assert demo.registry._grid_pid == os.getpid()


def test_a_closed_handle_does_not_hide_the_process_of_a_listener() -> None:
    """The read of the handle list has a handle too, and it is closed before the links are read.

    It takes the lowest free number. With free numbers below the listener, the first link
    that fails comes before the link of the listener.
    """
    low = [os.open(os.devnull, os.O_RDONLY) for _ in range(8)]
    with socket.create_server(("127.0.0.1", 0)) as listener:
        for handle in low:
            os.close(handle)
        assert min(low) < listener.fileno()
        port = listener.getsockname()[1]
        assert listener_pid(port) == os.getpid()
    assert listener_pid(port) is None


async def test_a_grid_that_gives_no_view_gives_no_copy(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(limits, "GRID_VIEW_PATH", "/demo-view/bad{token}")
    async with demo.arrived() as client:
        assert refused(await touch(client), REFUSE_FULL)
    assert demo.registry.copies == 0
    assert demo.files() == []


async def test_the_writes_of_a_copy_have_two_limits(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy):
        for _ in range(limits.WRITES_PER_MINUTE - 1):
            assert (await touch(client)).status_code == 200
        assert refused(await touch(client), REFUSE_RATE)
        demo.clock.now += 60
        copy.writes = limits.WRITES_PER_COPY - 1
        assert (await touch(client)).status_code == 200
        assert refused(await touch(client), REFUSE_VISITOR_LIMIT)


STORE_BOUND = limits.STORE_FILE_BYTES + limits.STORE_JOURNAL_BYTES
GROW_ONE = text(
    "UPDATE hunts SET objective = objective || hex(zeroblob(32000))"
    " WHERE id = (SELECT id FROM hunts ORDER BY id LIMIT 1 OFFSET :row)"
)
GROW_ALL = text("UPDATE hunts SET objective = objective || hex(zeroblob(:bytes))")


def _size(demo: Demo, copy: sandbox.Copy) -> int:
    """The bytes of all files of a copy: the store, its log, and the index of the log."""
    size = 0
    for path in demo.folder.glob(f"{copy.path.name}*"):
        # The last connection that closes deletes the log, also between two lines here.
        with contextlib.suppress(FileNotFoundError):
            size += path.stat().st_size
    return size


async def _grow(demo: Demo, copy: sandbox.Copy) -> None:
    """Commit one changed row after another. Each commit leaves the files in their bound."""
    async with copy.state.db_sessionmaker() as db:
        rows = await db.scalar(text("SELECT count(*) FROM hunts"))
        for number in range(400):
            await db.execute(GROW_ONE, {"row": number % rows})
            assert _size(demo, copy) <= STORE_BOUND
            await db.commit()
            assert _size(demo, copy) <= STORE_BOUND


async def test_the_store_of_a_copy_has_a_size_limit(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy):
        with pytest.raises(OperationalError, match="full"):
            await _grow(demo, copy)
        assert limits.STORE_FILE_BYTES * 0.9 < copy.store_bytes() <= limits.STORE_FILE_BYTES
        assert _size(demo, copy) <= STORE_BOUND
        assert refused(await touch(client), REFUSE_LIMIT)
        assert (await client.get("/api/v1/leads")).status_code == 200


@contextlib.contextmanager
def _open_read(copy: sandbox.Copy) -> Iterator[Callable[[], int]]:
    """A read of a copy that stays open. It gives the sum that the read sees."""
    address = f"file:{copy.path}?mode=ro"
    with contextlib.closing(sqlite3.connect(address, uri=True, isolation_level=None)) as store:

        def total() -> int:
            found: int = store.execute("SELECT sum(length(objective)) FROM hunts").fetchone()[0]
            return found

        store.execute("BEGIN")
        total()  # the first SELECT starts the read
        yield total


async def test_a_read_that_stays_open_does_not_let_the_log_of_a_copy_grow(demo: Demo) -> None:
    """No checkpoint can empty the log under an open read. The log grew to 66 MB."""
    async with demo.with_copy() as (client, copy):
        with _open_read(copy) as total:
            before = total()
            with pytest.raises(OperationalError, match="interrupted"):
                await _grow(demo, copy)
            assert _size(demo, copy) <= STORE_BOUND
            # The read keeps its view, and a new read works beside it.
            assert total() == before
            assert (await client.get("/api/v1/leads")).status_code == 200
        # The read is over. The next connection with the long wait empties the log.
        await asyncio.sleep(limits.STORE_LOG_WAIT_AGAIN_SECONDS)
        async with copy.state.db_sessionmaker() as db:
            await db.execute(GROW_ONE, {"row": 0})
            await db.commit()
        assert (await touch(client)).status_code == 200


async def test_a_page_under_an_open_read_does_not_wait_at_each_connection(demo: Demo) -> None:
    """A request with 30 connections waited 1 s for each one, and it took over 30 s."""
    async with demo.with_copy() as (_, copy):
        with _open_read(copy):
            with pytest.raises(OperationalError, match="interrupted"):
                await _grow(demo, copy)
            started = time.monotonic()
            for _ in range(30):
                async with copy.state.db_sessionmaker() as db:
                    assert await db.scalar(text("SELECT count(*) FROM hunts"))
            assert time.monotonic() - started < 15


@pytest.mark.parametrize("statements", [1, 400])
async def test_one_large_write_does_not_pass_the_bound_of_a_copy(
    demo: Demo, statements: int
) -> None:
    """One transaction with one large statement, and one with many small ones."""

    async def write(db: AsyncSession) -> None:
        if statements == 1:
            await db.execute(GROW_ALL, {"bytes": 160_000})
        for number in range(statements):
            await db.execute(GROW_ONE, {"row": number % 16})

    async with demo.with_copy() as (client, copy):
        with _open_read(copy) as total:
            before = total()
            async with copy.state.db_sessionmaker() as db:
                with pytest.raises(OperationalError, match="interrupted"):
                    await write(db)
            assert _size(demo, copy) <= STORE_BOUND
        with _open_read(copy) as total:  # SQLite took the whole write back
            assert total() == before
        assert (await touch(client)).status_code == 200


OVERRIDE_BODY = {"verdict": "needs_more_info", "rationale": "The scan is known. " * 100}


@contextlib.asynccontextmanager
async def _at_store_limit(
    demo: Demo, copy: sandbox.Copy, monkeypatch: pytest.MonkeyPatch, which: str
) -> AsyncIterator[None]:
    """The copy with no room in its store file ("file") or in its log ("log")."""
    with monkeypatch.context() as patch:
        if which == "file":
            patch.setattr(limits, "STORE_FILE_BYTES", copy.store_bytes())
            # The check of the edge before the route leaves room for the usual write.
            patch.setattr(sandbox, "_STORE_RESERVE_BYTES", 0)
            full = await demo.registry._engines.make(copy.path, reader=False, check=copy.check_open)
            real = copy.state.db_sessionmaker.kw["bind"]
            copy.state.db_sessionmaker.configure(bind=full)
            try:
                yield
            finally:
                copy.state.db_sessionmaker.configure(bind=real)
        else:
            with _open_read(copy):
                async with copy.state.db_sessionmaker() as db:
                    await db.execute(GROW_ONE, {"row": 0})
                    await db.commit()
                # The log has more bytes than this, and no checkpoint can empty it.
                patch.setattr(limits, "STORE_JOURNAL_BYTES", limits.STORE_LOG_ROOM_BYTES)
                yield


@pytest.mark.parametrize("which", ["file", "log"])
async def test_a_write_at_a_store_limit_gives_the_words_of_the_demo(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    """SQLite refused the write, and the visitor got a 500 or words about a broken store."""
    rows = demo.app.state.demo_fixtures["investigations"]
    path = f"/api/v1/investigations/{rows[0]['id']}/override"
    scope = {"scope": "needs_you", "filter": {}}
    async with demo.with_copy() as (client, copy):
        async with _at_store_limit(demo, copy, monkeypatch, which):
            answers = [
                await client.post(path, json=OVERRIDE_BODY),  # the route lets the error go
                await client.post("/api/v1/bulk/preview", json=scope),
                # This route catches the error and answers 503 with words of its own.
                await client.post(CLOSE, json={"reason": "handled_outside", "note": "n" * 1_900}),
            ]
            for answer in answers:
                assert answer.status_code == 429, answer.text
                assert answer.json()["detail"] == {
                    "reason": "demo_limit",
                    "hint": "The demo stops here, because your copy is at its limit. "
                    "Reset your copy to continue.",
                }
            for page in ("needs-you/items", "investigations", "campaigns/1", "alerts", "leads"):
                assert (await client.get(f"/api/v1/{page}")).status_code == 200, page
            assert not copy.closed
        reset = await client.post(RESET)
        assert reset.status_code == 200
        assert (await client.get(STATUS)).json()["copy"] == "none"
        assert (await client.post(path, json=OVERRIDE_BODY)).status_code == 200


async def test_another_error_of_the_store_of_a_copy_stays_a_fault(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The words of the limit must not hide a defect."""
    rows = demo.app.state.demo_fixtures["investigations"]
    async with demo.with_copy() as (client, copy):
        async with copy.state.db_sessionmaker() as db:
            await db.execute(text("ALTER TABLE investigations RENAME TO away"))
            await db.commit()
        answer = await client.post(
            f"/api/v1/investigations/{rows[0]['id']}/override", json=OVERRIDE_BODY
        )
        assert answer.status_code == 500


async def test_investigations_have_their_limits(
    demo: Demo, model_that_waits: asyncio.Event, monkeypatch: pytest.MonkeyPatch
) -> None:
    replay = demo.app.state.demo_fixtures["replays"][0]["alert_es_id"]
    start = {"alert_id": replay}
    async with (
        demo.with_copy() as (a, copy_a),
        demo.with_copy() as (b, copy_b),
        demo.arrived() as c,
    ):
        assert demo.settings.investigation_run_timeout_s == limits.INVESTIGATION_SECONDS
        two = {"inv_ids": ["x", "y"]}
        assert refused(await a.post("/api/v1/investigations/rehunt", json=two), REFUSE_OWN_BUSY)
        await _investigate(copy_a, demo.alerts[40])
        assert refused(await a.post("/api/v1/hunt", json=start), REFUSE_OWN_BUSY)
        assert (await b.post("/api/v1/hunt", json=start)).status_code == 200
        assert copy_b.investigations == 1
        monkeypatch.setattr(limits, "INVESTIGATIONS_AT_ONCE", 1)
        # A busy demo makes no copy for a start that it refuses.
        assert refused(await c.post("/api/v1/hunt", json=start), REFUSE_BUSY)
        assert demo.registry.copies == 2
        copy_b.investigations = limits.INVESTIGATIONS_PER_COPY
        assert refused(await b.post("/api/v1/hunt", json=start), REFUSE_VISITOR_LIMIT)


@pytest.fixture
def sweep(demo: Demo, monkeypatch: pytest.MonkeyPatch) -> Callable[[], Any]:
    return own_sweep(demo, monkeypatch)


async def test_a_changed_copy_builds_its_campaigns_again(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, sweep: Callable[[], Any]
) -> None:
    """The refresh loop of the product serves the base only."""
    built = []

    async def refresh(state: Any) -> None:
        built.append((state, CURRENT.get()))

    monkeypatch.setattr(sandbox, "_refresh_campaigns", refresh)
    async with demo.with_copy() as (client, copy), demo.arrived():
        await sweep()
        await sweep()
        await _wait_for(lambda: built)
        await asyncio.sleep(0)
        assert built == [(copy.state, copy)]
        await touch(client)
        copy.starting = 1  # an investigation runs, so its verdict is not there yet
        await sweep()
        await asyncio.sleep(0.01)
        assert len(built) == 1
        copy.starting = 0
        await sweep()
        await _wait_for(lambda: len(built) == 2)


async def test_a_copy_has_one_campaign_build_at_a_time_and_keeps_it(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = asyncio.Event()
    started = []

    async def refresh(state: Any) -> None:
        started.append(state)
        await release.wait()

    monkeypatch.setattr(sandbox, "_refresh_campaigns", refresh)
    async with demo.with_copy() as (client, copy):
        await demo.registry.sweep()
        await _wait_for(lambda: started)
        first = copy.build
        assert first is not None
        await touch(client)
        await demo.registry.sweep()
        await asyncio.sleep(0.01)
        assert len(started) == 1
        assert copy.build is first
        release.set()
        await first
        await demo.registry.sweep()  # the later write still gets its build
        await _wait_for(lambda: len(started) == 2)


async def test_no_campaign_build_starts_in_the_middle_of_a_write(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, sweep: Callable[[], Any]
) -> None:
    """The build would read the store before the commit, and nothing would start a second one."""
    built = []

    async def refresh(state: Any) -> None:
        built.append(state)

    monkeypatch.setattr(sandbox, "_refresh_campaigns", refresh)
    async with demo.with_copy() as (_, copy):
        await sweep()
        await _wait_for(lambda: len(built) == 1)
        copy.writing += 1
        assert demo.registry.admit_write(copy) is None
        await sweep()
        await asyncio.sleep(0.01)
        assert len(built) == 1
        await demo.registry.settle_write(copy, accepted=True)
        await sweep()
        await _wait_for(lambda: len(built) == 2)


async def test_a_campaign_build_that_fails_starts_again(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, sweep: Callable[[], Any]
) -> None:
    """The limit of the log can interrupt the build, and then no write follows."""
    tries = []
    works = False

    async def interrupted(db: Any, **kwargs: Any) -> Any:
        # The refresh loop of the app builds the base two seconds after the start.
        if campaign_service.store_key(db) != str(copy.engine.url):
            return await real(db, **kwargs)
        tries.append(1)
        if not works:
            raise OperationalError("UPDATE campaigns", {}, sqlite3.OperationalError("interrupted"))
        return await real(db, **kwargs)

    async def wakes(count: int) -> None:
        for _ in range(count):
            await sweep()
            assert copy.build is not None
            await copy.build

    real = campaign_service.rebuild
    async with demo.with_copy() as (_, copy):
        monkeypatch.setattr(campaign_service, "rebuild", interrupted)
        await wakes(sandbox._BUILD_TRIES - 1)
        assert len(tries) == sandbox._BUILD_TRIES - 1
        works = True
        await wakes(2)
        assert len(tries) == sandbox._BUILD_TRIES
        assert copy.failed_builds == 0
        # A build that never works does not go on for the life of the copy.
        tries.clear()
        works = False
        campaign_service.forget_store(copy.engine.url)
        copy.dirty = True
        await wakes(2 * sandbox._BUILD_TRIES)
        assert len(tries) == sandbox._BUILD_TRIES


async def _campaigns_in(state: Any) -> list[Any]:
    """Each campaign of a store with its investigations."""
    async with state.db_sessionmaker() as db:
        rows = await db.execute(
            text(
                "SELECT c.id, c.status, m.run_id FROM campaigns c "
                "LEFT JOIN campaign_members m ON m.campaign_id = c.id ORDER BY 1, 3"
            )
        )
        return [tuple(row) for row in rows]


async def _make_false_positives(client: Any, run_ids: list[str]) -> None:
    assert run_ids
    for run_id in run_ids:
        answer = await client.post(
            f"/api/v1/investigations/{run_id}/override",
            json={"verdict": "false_positive", "rationale": "x"},
        )
        assert answer.status_code == 200


def _runs_of(campaigns: list[Any], campaign_id: int) -> list[str]:
    return [run_id for number, _, run_id in campaigns if number == campaign_id]


def _status_of(campaigns: list[Any], campaign_id: int) -> set[str]:
    return {status for number, status, _ in campaigns if number == campaign_id}


async def test_the_campaign_build_of_a_copy_reads_its_own_store(demo: Demo) -> None:
    template = demo.folder / "template.db"
    before = template.read_bytes()
    reader = demo.registry.reader.state
    async with demo.with_copy() as (client, copy), demo.with_copy() as (_, other):
        sample = await _campaigns_in(reader)
        await _make_false_positives(client, _runs_of(sample, 1))
        await sandbox._refresh_campaigns(copy.state)
        assert _status_of(sample, 1) == {"active"}
        assert _status_of(await _campaigns_in(copy.state), 1) == {"withdrawn"}
        # No other visitor gets the campaigns of this copy, also after a build.
        await sandbox._refresh_campaigns(other.state)
        assert await _campaigns_in(other.state) == sample
        assert await _campaigns_in(reader) == sample
    assert template.read_bytes() == before


async def test_a_change_in_the_middle_of_a_campaign_build_is_not_lost(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The build read the investigations, and then the visitor changed their verdicts."""
    real = campaign_service._standing_true_positives
    changed = False

    async def then_a_change(*args: Any) -> Any:
        nonlocal changed
        rows = await real(*args)
        if not changed:
            changed = True
            await _make_false_positives(client, _runs_of(at_first, 1))
        return rows

    async with demo.with_copy() as (client, copy):
        at_first = await _campaigns_in(copy.state)
        assert _status_of(at_first, 1) == {"active"}
        monkeypatch.setattr(campaign_service, "_standing_true_positives", then_a_change)
        await sandbox._refresh_campaigns(copy.state)
        assert changed
        await sandbox._refresh_campaigns(copy.state)
        assert _status_of(await _campaigns_in(copy.state), 1) == {"withdrawn"}


class _CHeap(ctypes.Structure):
    """``struct mallinfo2`` of glibc."""

    _fields_ = [
        (name, ctypes.c_size_t)
        for name in (
            *("arena", "ordblks", "smblks", "hblks", "hblkhd"),
            *("usmblks", "fsmblks", "uordblks", "fordblks", "keepcost"),
        )
    ]


def _used_bytes() -> int:
    """The bytes in use on the heap of Python and on the heap of C.

    The resident memory also holds the free memory that earlier tests left. The copies
    fill that part first, so after 200 other tests it grew by 2 MB, and alone by 23 MB.
    """
    gc.collect()
    with tempfile.TemporaryFile() as told:
        kept = os.dup(2)
        os.dup2(told.fileno(), 2)
        try:
            sys._debugmallocstats()  # it writes to the file number of stderr only
        finally:
            os.dup2(kept, 2)
            os.close(kept)
        told.seek(0)
        stats = told.read().decode()
    python = re.search(r"# bytes in allocated blocks\s*=\s*([\d,]+)", stats)
    assert python is not None, stats
    mallinfo2 = ctypes.CDLL("libc.so.6").mallinfo2
    mallinfo2.restype = _CHeap
    heap = mallinfo2()
    return int(python[1].replace(",", "")) + int(heap.uordblks) + int(heap.hblkhd)


async def test_the_sum_of_used_bytes_sees_both_heaps_and_no_free_memory() -> None:
    before = _used_bytes()
    small = [bytes(100) for _ in range(40_000)]  # the heap of Python
    large = [bytearray(10_000) for _ in range(400)]  # the heap of C
    held = _used_bytes() - before
    assert 8_000_000 < held < 12_000_000
    del small, large
    assert abs(_used_bytes() - before) < 500_000


async def test_30_copies_cost_less_than_8_mb(demo: Demo, monkeypatch: pytest.MonkeyPatch) -> None:
    """Copies are cheap only with one dialect and one cache of compiled statements.

    The views of the grid share the records of the sample data and their index, so more
    records add nothing for each copy. When this sum grows with the records, a view or a
    copy holds records of its own. Share them, and keep the limit.

    Measured: 30 copies cost 2.8 MB, and up to 3.4 MB in 40 runs under load. The limit
    leaves about 5 MB of margin.
    """
    monkeypatch.setattr(demo.registry, "_limit", 50)
    monkeypatch.setattr(sandbox, "resident_bytes", lambda _pids: 0)
    pages = ("alerts", "campaigns", "needs-you/items")

    async def visit(_number: int) -> None:
        client = demo.visitor()
        await client.get(STATUS)
        assert (await touch(client)).status_code == 200
        for page in pages:
            assert (await client.get(f"/api/v1/{page}")).status_code == 200
        demo.clock.now += 7

    async def used() -> int:
        """The bytes in use, with no build of the campaigns at work."""
        await demo.registry.sweep()
        builds = [held.build for held in demo.registry._copies.values() if held.build is not None]
        await asyncio.gather(*builds)
        return _used_bytes()

    for number in range(20):  # the process itself grows with its first visitors
        await visit(number)
    before = await used()
    for number in range(30):
        await visit(number)
    assert demo.registry.copies == 50
    grown = await used() - before
    # The stand-in grid is in this process, and its views are in this sum too.
    print(f"30 copies use {grown / 1024 / 1024:.1f} MB")
    assert grown < 8 * 1024 * 1024, f"{grown / 1024 / 1024:.1f} MB"


# -- the limits of the grid ----------------------------------------------------


def _grid_refuses(monkeypatch: pytest.MonkeyPatch, reason: str, after: int, path: str) -> None:
    """The grid takes ``after`` requests on ``path`` and refuses each later one."""
    seen = 0
    real = _Handler._route

    def route(self: Any) -> None:
        nonlocal seen
        if path in self.path:
            seen += 1
            if seen > after:
                self._body()
                error = mock_es._es_error(429, reason, "The copy of the demo is at its limit.")
                self._send(error.body, status=429)
                return
        real(self)

    monkeypatch.setattr(_Handler, "_route", route)


@pytest.mark.parametrize(
    ("reason", "refusal"), [("demo_view_limit", REFUSE_LIMIT), ("demo_grid_busy", REFUSE_OVERLOAD)]
)
async def test_a_write_that_the_grid_refuses_gives_the_words_of_the_demo(
    demo: Demo, monkeypatch: pytest.MonkeyPatch, reason: str, refusal: Any
) -> None:
    async with demo.with_copy() as (client, _):
        _grid_refuses(monkeypatch, reason, 0, "/api/events/ack")
        body = {"es_ids": demo.alerts[:3]}
        answer = await client.post("/api/v1/alerts/ack-events", json=body)
        assert refused(answer, refusal), answer.text


async def test_a_write_that_the_grid_stores_in_part_keeps_its_counts(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with demo.with_copy() as (client, _):
        _grid_refuses(monkeypatch, "demo_view_limit", 1, "/api/events/ack")
        body = {"es_ids": demo.alerts[:3]}
        answer = await client.post("/api/v1/alerts/ack-events", json=body)
        assert answer.status_code == 200, answer.text
        assert (answer.json()["acked"], answer.json()["failed"]) == (1, 2)


async def test_a_page_that_the_grid_is_too_busy_for_gives_the_words_of_the_demo(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with demo.visitor() as reader, demo.with_copy() as (client, _):
        _grid_refuses(monkeypatch, "demo_grid_busy", 0, "_search")
        for visitor in (reader, client):
            answer = await visitor.get("/api/v1/alerts?range=7d")
            assert refused(answer, REFUSE_OVERLOAD), answer.text
