"""Hard requirements 1 and 2 of the interactive demo, with two visitors who write.

1. No visitor can see or change the state of another visitor.
2. No text that a visitor typed is ever shown to another visitor.

Each open route runs here one time in the copy of one visitor and at the same time in
the copy of a second one, on equal ids. A third visitor and a reader with no copy then
read each page. ``tests/scale/test_demo_isolation.py`` does the same for each route on
its own, so a failure there names the route.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import pytest
import pytest_asyncio
from soc_ai.api.webui import routes_hosts
from soc_ai.demo import model
from soc_ai.demo.open_routes import DEMO_ROUTES
from soc_ai.demo.sandbox import CURRENT
from soc_ai.store.models import Investigation
from soc_ai.webui import host_activity, hunt_manager
from sqlalchemy import func, select

from tests.demo_abuse import (
    API,
    EMOTET,
    FINDING,
    HOST,
    KEPT_FOR_CLIENT,
    KEPT_ON_STATE,
    NO_TRACE,
    RECIPES,
    SEEN_BY_ALL,
    TOMCAT_ALERT,
    Writer,
    base_print,
    changed_by_others,
    differences,
    forget_kept,
    left_a_trace,
    page_list,
    read_pages,
    reader_pages,
    roomy_demo,
    rule_key,
    use,
)
from tests.demo_app import Demo
from tests.test_demo_model import write_history

pytestmark = pytest.mark.asyncio(loop_scope="module")

MARK = "zebra-marker-7"
OTHER_MARK = "walrus-marker-8"


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    folder = tmp_path_factory.mktemp("visitors")
    async with roomy_demo(folder, write_history(folder)) as demo:
        yield demo


@pytest_asyncio.fixture(loop_scope="module")
async def demo(app_demo: Demo) -> AsyncIterator[Demo]:
    yield app_demo
    await app_demo.fresh()


@contextlib.asynccontextmanager
async def _writer(demo: Demo, mark: str) -> AsyncIterator[Writer]:
    async with demo.with_copy() as (client, held):
        yield Writer(demo, client, held, mark)


async def test_each_open_route_has_a_use() -> None:
    """A route that somebody opens later fails here until it has an entry."""
    assert set(RECIPES) == {(route.method, route.path) for route in DEMO_ROUTES if route.open}


async def test_no_write_reaches_another_visitor(
    demo: Demo, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG", logger="soc_ai")
    pages = page_list(demo.app)
    frozen = await base_print(demo)
    own: list[str] = []
    async with demo.with_copy() as (watcher, watched), demo.visitor() as reader:
        before = await read_pages(watcher, pages)
        reader_before = await reader_pages(demo, pages)
        for method, path in RECIPES:
            async with _writer(demo, MARK) as one, _writer(demo, OTHER_MARK) as two:
                await asyncio.gather(use(one, method, path), use(two, method, path))
                own += [*one.own, *two.own]
                await demo.registry.end(one.held, "test")
                await demo.registry.end(two.held, "test")
        changed, after = await changed_by_others(demo, watcher, before)
        assert changed == []
        demo.edge.cache.__init__(demo.clock)  # type: ignore[misc]
        changed, reader_after = await changed_by_others(demo, reader, reader_before)
        assert changed == []
        # The records that only a writer has: the press, the case, and the investigation.
        assert len([path for path in own if "/cases/" in path]) >= 4
        for client in (watcher, reader):
            for path in own:
                assert (await client.get(path)).status_code == 404, path
        everything = json.dumps([after, reader_after])
        assert caplog.text
        for mark in (MARK, OTHER_MARK):
            assert mark not in everything
            assert mark not in caplog.text
            for file in (watched.path, demo.settings.soc_ai_data_dir / "soc-ai.db"):
                assert mark.encode() not in file.read_bytes()
    assert await base_print(demo) == frozen


async def test_a_copy_with_no_write_holds_no_trace(demo: Demo) -> None:
    """The control of ``left_a_trace``, which the test of each route asks."""
    async with _writer(demo, MARK) as w:
        await read_pages(w.client, SEEN_BY_ALL)
        assert not await left_a_trace(w)
        await use(w, "POST", f"{API}alerts/ack-events")  # an audit record only
        assert await left_a_trace(w)
    async with _writer(demo, MARK) as w:
        await use(w, "POST", f"{API}hunts/leads/{{lead_id}}/dismiss")  # a row of the store
        assert await left_a_trace(w)


async def test_the_comparison_finds_a_write_that_leaves_its_copy(demo: Demo) -> None:
    """The control. A write to the store that the reader reads must show. No session of
    the reader can write there, so the test writes to the file."""
    pages = page_list(demo.app)
    before = await reader_pages(demo, pages)

    (demo.folder / "template.db").chmod(0o600)  # the product makes the file read-only

    def write(rationale: str) -> str:
        with contextlib.closing(sqlite3.connect(demo.folder / "template.db")) as store:
            [told] = store.execute(
                "SELECT rationale FROM investigations WHERE id = ?", (FINDING,)
            ).fetchone()
            store.execute(
                "UPDATE investigations SET rationale = ? WHERE id = ?", (rationale, FINDING)
            )
            store.commit()
        return str(told)

    told = write(MARK)
    changed = differences(before, await reader_pages(demo, pages))
    write(told)
    assert any(FINDING in line for line in changed)
    assert MARK not in json.dumps(await reader_pages(demo, pages))


async def test_a_kept_answer_of_another_age_is_no_change(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The hosts page keeps the last grid event of each address for 60 s. A machine that the
    grid saw in this time has a new event for one visitor and an old one for the other.

    The sample history follows the hour and the day of the week. At night and at the weekend
    it has minutes in which no machine has a new event, so the test gives the event itself."""

    async def one_new_event(*_: Any, **__: Any) -> dict[str, str]:
        return {HOST: datetime.now(UTC).isoformat()}

    monkeypatch.setattr(host_activity, "fetch_newest_events", one_new_event)
    # A slow host must not let the old answers expire before the comparison.
    monkeypatch.setattr(routes_hosts, "_LIVE_SORT_TTL_S", float("inf"))
    hosts = f"{API}hosts"
    kept = routes_hosts._live_sort_kept
    async with demo.with_copy() as (watcher, watched):
        now = await read_pages(watcher, [hosts])
        assert now[hosts].count('"last_seen_from":"grid"') == 1
        # The state of a visitor who read the page before those events.
        for state in (watched.state, demo.registry.reader.state):
            old = dict.fromkeys(kept[watched.state.elastic], (time.monotonic(), None))
            kept[state.elastic] = old
        before = await read_pages(watcher, [hosts])
        assert differences(before, await reader_pages(demo, [hosts])) == []
        del kept[watched.state.elastic]
        assert differences(await read_pages(watcher, [hosts]), before) != []
        assert differences(now, await reader_pages(demo, [hosts])) != []
        assert (await changed_by_others(demo, watcher, before))[0] == []


async def test_each_kept_answer_goes_before_the_comparison(demo: Demo) -> None:
    """A new name of a cache would leave the drop with no effect."""
    async with demo.with_copy() as (watcher, watched):
        await read_pages(watcher, page_list(demo.app))
        own, client = vars(watched.state), watched.state.elastic
        assert [name for name in KEPT_ON_STATE if name not in own] == []
        assert all(client in cache for cache in KEPT_FOR_CLIENT)
        forget_kept(demo, watcher)
        assert [name for name in KEPT_ON_STATE if name in own] == []
        assert not any(client in cache for cache in KEPT_FOR_CLIENT)


async def test_the_comparison_finds_a_leak_into_a_copy(demo: Demo) -> None:
    """The control. A text of one visitor in the copy of another one, and one kept answer
    for two visitors."""
    pages = page_list(demo.app)
    async with demo.with_copy() as (watcher, watched), _writer(demo, MARK) as other:
        before = await read_pages(watcher, pages)
        with contextlib.closing(sqlite3.connect(watched.path, timeout=30)) as store:
            store.execute("UPDATE investigations SET rationale = ? WHERE id = ?", (MARK, FINDING))
            store.commit()
        changed, now = await changed_by_others(demo, watcher, before)
        assert any(FINDING in line for line in changed)
        assert MARK in json.dumps(now)

        await read_pages(other.client, pages)
        other.held.state._rule_summary_cache = watched.state._rule_summary_cache = (0.0, None)
        with pytest.raises(AssertionError, match="two visitors share _rule_summary_cache"):
            forget_kept(demo, watcher)


async def test_two_visitors_who_emptied_a_kept_answer_share_none(demo: Demo) -> None:
    """A bulk press puts ``None`` in the slot of an answer. Two copies then hold the same
    ``None``, and the comparison took it for one answer of two visitors. The comparison
    asks only when the clock moved a page, so that failure came and went."""
    press = ("POST", f"{API}bulk/execute")
    async with (
        demo.with_copy() as (watcher, _),
        _writer(demo, MARK) as one,
        _writer(demo, OTHER_MARK) as two,
    ):
        await asyncio.gather(use(one, *press), use(two, *press))
        for writer in (one, two):
            slots = vars(writer.held.state)
            assert None in [slots.get(name, "never set") for name in KEPT_ON_STATE]
        forget_kept(demo, watcher)


async def test_the_end_of_one_copy_does_not_touch_an_equal_investigation(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both visitors investigate the same alert. One of them leaves in the middle."""
    monkeypatch.setattr(model, "PAUSE_S", 0.3)
    async with _writer(demo, MARK) as leaves, _writer(demo, OTHER_MARK) as stays:
        started = await asyncio.gather(
            *(w.post("hunt", {"alert_id": TOMCAT_ALERT}) for w in (leaves, stays))
        )
        one, two = (answer["investigation_id"] for answer in started)
        assert one != two
        await asyncio.sleep(0.5)
        assert leaves.held.running() == stays.held.running() == 1
        await leaves.post("demo/reset")
        assert stays.held.running() == 1
        await hunt_manager.get_manager(stays.held.state).wait(two)
        assert (await stays.get(f"investigations/{two}"))["verdict"] == "true_positive"
        assert (await stays.client.get(f"{API}investigations/{one}")).status_code == 404
        assert (await leaves.client.get(f"{API}investigations/{two}")).status_code == 404
        async with demo.registry.reader.state.db_sessionmaker() as db:
            assert (
                await db.scalar(select(func.count()).where(Investigation.id.in_([one, two]))) == 0
            )


async def test_the_token_and_the_ids_of_one_visitor_are_worth_nothing_to_another(
    demo: Demo,
) -> None:
    chosen = {"scope": "investigations", "ids": [{"type": "investigation", "id": FINDING}]}
    async with _writer(demo, MARK) as one, _writer(demo, OTHER_MARK) as two:
        seen = await one.post("bulk/preview", chosen)
        body = {"token": seen["token"], "verb": "archive", "expected": 1}
        stolen = await two.send("POST", "bulk/execute", body)
        assert stolen.status_code in (403, 404, 409, 410), stolen.text
        press = (await one.post("bulk/execute", body))["press_id"]
        for step in ("undo", "stop"):
            answer = await two.send("POST", f"bulk/presses/{press}/{step}")
            assert answer.status_code == 404, answer.text
        rows = (await two.get("investigations?limit=200"))["rows"]
        assert FINDING in {row["id"] for row in rows}
        assert FINDING not in {r["id"] for r in (await one.get("investigations?limit=200"))["rows"]}


# -- the typed text ----------------------------------------------------------------


def _typed(schema: dict[str, Any], parts: dict[str, Any], *, strict: bool, depth: int = 0) -> Any:
    """A body with the marker in each text. ``strict`` keeps the permitted values."""
    if "$ref" in schema:
        return _typed(parts[schema["$ref"].rpartition("/")[2]], parts, strict=strict, depth=depth)
    if "anyOf" in schema:
        return _typed(schema["anyOf"][0], parts, strict=strict, depth=depth)
    if strict and ("enum" in schema or "const" in schema):
        return schema.get("const") or schema["enum"][0]
    match schema.get("type"):
        case "object" if depth < 5:
            fields = schema.get("properties") or {"key": {"type": "string"}}
            return {
                name: _typed(value, parts, strict=strict, depth=depth + 1)
                for name, value in fields.items()
            }
        case "array":
            return [_typed(schema.get("items", {}), parts, strict=strict, depth=depth + 1)]
        case "integer" | "number":
            return 1
        case "boolean":
            return False
    return MARK[: schema.get("maxLength", 100)]


async def test_a_text_in_each_field_reaches_nobody(
    demo: Demo, caplog: pytest.LogCaptureFixture
) -> None:
    """The marker is in each field, path, query, and header. Most requests get a refusal,
    and a refusal can also keep a text."""
    caplog.set_level("DEBUG")
    schema = demo.app.openapi()
    parts = schema["components"]["schemas"]
    pages = page_list(demo.app)
    headers = {"User-Agent": MARK, "Referer": f"http://{MARK}.example.com/", "X-Request-Id": MARK}
    codes = set()
    async with demo.with_copy() as (watcher, _), _writer(demo, MARK) as w:
        for method, path in RECIPES:
            if path.endswith("/demo/reset"):
                continue
            entry = schema["paths"][path][method.lower()]
            content = (entry.get("requestBody") or {}).get("content", {})
            wanted = content.get("application/json", {}).get("schema")
            filled = "".join(
                part if n % 2 == 0 else (rule_key(MARK) if part == "rule_key" else MARK)
                for n, part in enumerate(path.replace("}", "{").split("{"))
            )
            for strict in (False, True):
                w.held.write_times.clear()
                w.held.writes = w.held.investigations = 0
                body = None if wanted is None else _typed(wanted, parts, strict=strict)
                answer = await w.client.request(
                    method, f"{filled}?q={MARK}", json=body, headers=headers
                )
                codes.add(answer.status_code)
                assert answer.status_code < 500 or answer.status_code == 503, answer.text
        assert codes >= {200, 404, 422}, codes
        async with demo.visitor() as typist:  # a reader can type a search
            for path, entry in schema["paths"].items():
                if "get" not in entry:
                    continue
                query = "&".join(
                    f"{field['name']}={MARK}"
                    for field in entry["get"].get("parameters", [])
                    if field["in"] == "query"
                )
                filled = path.replace("{", "\0").replace("}", "\0").split("\0")
                filled[1::2] = [MARK] * len(filled[1::2])
                await typist.get(f"{''.join(filled)}?{query}", headers=headers)
                await typist.get(f"{API}search/entities?q={quote(MARK)}")
        shown = [await read_pages(watcher, pages), await reader_pages(demo, pages)]
        assert MARK not in json.dumps(shown)
        typed = [record for record in caplog.records if record.name.startswith("soc_ai")]
        assert typed
        assert not [record.getMessage() for record in typed if MARK in record.getMessage()]


async def test_a_page_that_reads_the_shared_store_gives_an_error(
    demo: Demo, caplog: pytest.LogCaptureFixture
) -> None:
    """The control of the tripwire, from a route of the app."""

    async def planted() -> None:
        assert CURRENT.get() is not None
        async with demo.app.state.db_sessionmaker() as db:
            await db.get(Investigation, EMOTET)

    demo.app.add_api_route("/api/v1/planted", planted)
    # The route must come before the files of the console.
    demo.app.router.routes.insert(0, demo.app.router.routes.pop())
    try:
        async with demo.with_copy() as (client, _):
            assert (await client.get("/api/v1/planted")).status_code == 500
        assert "touched the shared db_sessionmaker" in caplog.text
    finally:
        demo.app.router.routes.pop(0)


async def test_an_entry_with_no_trace_changes_no_page_of_its_own_visitor() -> None:
    assert {path.rpartition("/")[2] for _, path in NO_TRACE} == {"chat", "preview", "reset"}
