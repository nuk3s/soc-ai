"""An audit record that the grid does not take waits in the store (panel of 1.6.2, F5).

A stall of the grid lost 43 audit records of investigations, and no later write
brought them back. The tests use the real logger, the real store and the grid
double of ``test_audit_chain_concurrency``, which keeps a write whose answer
never comes. Each fault is on the grid side only.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai import main
from soc_ai.api.webui._decision_commit import record_failed
from soc_ai.audit.chain import verify_chain
from soc_ai.audit.logger import AuditLogger, AuditWriteError
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import audit_outbox
from soc_ai.store.audit_outbox import AuditOutbox
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import AuditOutboxRow
from soc_ai.tools.write_exec import execute_write_tool
from soc_ai.webui.audit_late import flush
from sqlalchemy import select, update

from tests.es_doubles import _bad_request, shard_limit_error
from tests.test_audit_chain_concurrency import _RacyES


class _Grid(_RacyES):
    """The grid double with a fault for the writes.

    ``refuse`` raises, and the record is not in the index. ``lose`` keeps the
    record and sends no answer. ``hang`` keeps nothing and sends no answer.
    """

    def __init__(self) -> None:
        super().__init__()
        self.refuse: Exception | None = None
        self.lose = False
        self.hang = False
        self.sent: list[dict[str, Any]] = []
        self.asked = asyncio.Event()

    async def index(self, **kw: Any) -> dict[str, Any]:
        self.sent.append({**kw, "body": dict(kw["body"])})
        self.asked.set()
        if self.refuse is not None:
            raise self.refuse
        if self.hang:
            await asyncio.sleep(3600)
        answer = await super().index(**kw)
        if self.lose:
            await asyncio.sleep(3600)
        return answer

    async def search(self, *, index: str, body: dict[str, Any], **kw: Any) -> dict[str, Any]:
        term = body["query"].get("term")
        if term is None:
            return await super().search(index=index, body=body, **kw)
        wanted = term["payload.outbox_id"]
        hits = [d for d in self.stored() if d["payload"].get("outbox_id") == wanted]
        return {"hits": {"hits": [{"_source": d} for d in hits]}}

    def heal(self) -> None:
        self.refuse, self.lose, self.hang = None, False, False


@pytest.fixture
async def outbox(settings_kratos: Settings) -> AsyncIterator[AuditOutbox]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield AuditOutbox(make_sessionmaker(engine))
    await engine.dispose()


@pytest.fixture
def fast(settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setattr(AuditLogger, "_write_timeout_s", lambda _self, *, mutating: 0.2)
    return settings_kratos


def _logger(grid: _Grid, settings: Settings, outbox: AuditOutbox | None) -> AuditLogger:
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=grid):
        return AuditLogger(settings, ElasticClient(settings), outbox=outbox)


async def _rows(outbox: AuditOutbox) -> list[AuditOutboxRow]:
    async with outbox._sessionmaker() as db:
        return list((await db.scalars(select(AuditOutboxRow).order_by(AuditOutboxRow.id))).all())


def _numbers(grid: _Grid) -> list[Any]:
    return [d["payload"].get("n") for d in grid.stored()]


async def test_43_records_of_a_stall_land_in_order(fast: Settings, outbox: AuditOutbox) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    await audit.log_kind("s", "tool_call", {"n": -1})
    grid.refuse = TimeoutError()
    for n in range(43):
        await audit.log_kind("s", "tool_call", {"n": n}, user="casey")
    health = audit.write_health
    assert (health.dropped, health.waiting) == (0, 43)
    assert "43 audit records wait in soc-ai." in health.describe()
    assert "soc-ai lost" not in health.describe()
    # A wake in the stall loses nothing, and it is no new loss.
    assert await flush(audit) == 0
    assert (health.dropped, health.waiting) == (0, 43)
    # The failed try of the wake is no 44th write (SS-43).
    assert health.consecutive_failures > 43
    assert "The last 43 audit writes failed." in health.describe()

    grid.heal()
    await audit.log_kind("s", "tool_call", {"n": 100})
    assert await flush(audit) == 43
    assert _numbers(grid) == [-1, 100, *range(43)]
    ok, broken = verify_chain(grid.stored())
    assert ok, broken
    late = grid.stored()[2]
    assert late["user"] == "casey"
    assert late["payload"]["late"] is True
    # The time of the action is in the payload, and the record has its own time.
    assert late["payload"]["first_tried_at"] < grid.stored()[1]["timestamp"] <= late["timestamp"]
    assert await _rows(outbox) == []
    assert health.waiting == 0
    assert "soc-ai wrote 43 audit records late." in health.describe()


@pytest.mark.parametrize("newer", [False, True])
async def test_a_record_that_landed_with_no_answer_is_written_once(
    fast: Settings, outbox: AuditOutbox, newer: bool
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.lose = True
    await audit.log_kind("s", "tool_call", {"n": 1})
    grid.heal()
    if newer:
        await audit.log_kind("s", "tool_call", {"n": 2})
    assert await flush(audit) == 1
    assert _numbers(grid) == ([1, 2] if newer else [1])
    assert verify_chain(grid.stored())[0]
    assert await _rows(outbox) == []


async def test_a_first_try_that_lands_after_the_read_is_not_written_twice(
    fast: Settings, outbox: AuditOutbox
) -> None:
    """The late request lands between the read of its id and the new claim: the 409 tells."""
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.hang = True
    await audit.log_kind("s", "tool_call", {"n": 1})
    grid.heal()
    first = grid.sent[0]
    search = grid.search

    async def lands_now(**kw: Any) -> dict[str, Any]:
        if not grid.docs:
            answer = await search(**kw)
            await _RacyES.index(grid, **first)
            return answer
        return await search(**kw)

    grid.search = lands_now  # type: ignore[method-assign]
    assert await flush(audit) == 1
    assert grid.conflicts == 1
    assert _numbers(grid) == [1]


async def test_a_repeated_request_with_a_failed_read_after_it_is_not_written_twice(
    fast: Settings, outbox: AuditOutbox
) -> None:
    """The create lands, the client repeats it and gets the 409, and the next read fails."""
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.refuse = TimeoutError()
    await audit.log_kind("s", "tool_call", {"n": 1})
    grid.heal()
    real_index, real_mget = grid.index, grid.mget
    read_fails = False

    async def repeats(**kw: Any) -> dict[str, Any]:
        nonlocal read_fails
        await real_index(**kw)
        read_fails = True
        return await real_index(**kw)

    async def mget(**kw: Any) -> dict[str, Any]:
        if read_fails:
            raise TimeoutError
        return await real_mget(**kw)

    grid.index, grid.mget = repeats, mget  # type: ignore[method-assign]
    assert await flush(audit) == 0
    assert grid.conflicts == 1
    grid.index, grid.mget = real_index, real_mget  # type: ignore[method-assign]
    assert await flush(audit) == 1
    assert _numbers(grid) == [1]
    assert await _rows(outbox) == []


async def test_a_row_of_a_restored_store_is_not_written_twice(
    fast: Settings, outbox: AuditOutbox
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.refuse = TimeoutError()
    await audit.log_kind("s", "tool_call", {"n": 1})
    row = (await _rows(outbox))[0]
    grid.heal()
    assert await flush(audit) == 1
    # The archive is older than the write, so it brings the row back.
    await outbox.keep(row.event, row.first_at)
    assert await flush(_logger(grid, fast, outbox)) == 0
    assert _numbers(grid) == [1]
    assert await _rows(outbox) == []


async def test_a_failed_delete_of_the_row_does_not_write_the_record_twice(
    fast: Settings, outbox: AuditOutbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.refuse = TimeoutError()
    await audit.log_kind("s", "tool_call", {"n": 1})
    grid.heal()
    with monkeypatch.context() as m:
        m.setattr(outbox, "drop", AsyncMock(side_effect=RuntimeError("database is locked")))
        with pytest.raises(RuntimeError):
            await flush(audit)
    assert len(await _rows(outbox)) == 1
    # The next wake deletes the row and sends nothing.
    await flush(audit)
    assert _numbers(grid) == [1]
    assert await _rows(outbox) == []
    assert (audit.write_health.late, audit.write_health.waiting) == (1, 0)


async def test_a_failed_save_of_the_tries_does_not_lose_them(
    fast: Settings, outbox: AuditOutbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.refuse = TimeoutError()
    await audit.log_kind("s", "tool_call", {"n": 1})
    grid.heal()
    # The late write lands with no answer, and the store does not save that try.
    grid.lose = True
    with monkeypatch.context() as m:
        m.setattr(outbox, "change", AsyncMock(side_effect=RuntimeError("database is locked")))
        with pytest.raises(RuntimeError):
            await flush(audit)
    grid.heal()
    await audit.log_kind("s", "tool_call", {"n": 2})
    assert await flush(audit) == 1
    assert _numbers(grid) == [1, 2]
    assert await _rows(outbox) == []


async def test_a_restored_row_waits_while_the_search_for_it_fails(
    fast: Settings, outbox: AuditOutbox
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.refuse = TimeoutError()
    await audit.log_kind("s", "tool_call", {"n": 1})
    row = (await _rows(outbox))[0]
    grid.heal()
    assert await flush(audit) == 1
    await outbox.keep(row.event, row.first_at)
    restarted = _logger(grid, fast, outbox)
    search = grid.search

    async def fails_for_the_id(*, index: str, body: dict[str, Any], **kw: Any) -> dict[str, Any]:
        if "term" in body["query"]:
            raise TimeoutError
        return await search(index=index, body=body, **kw)

    grid.search = fails_for_the_id  # type: ignore[method-assign]
    assert await flush(restarted) == 0
    assert _numbers(grid) == [1]
    assert restarted.write_health.waiting == 1
    grid.search = search  # type: ignore[method-assign]
    await flush(restarted)
    assert _numbers(grid) == [1]
    assert await _rows(outbox) == []


@pytest.mark.parametrize("read", ["mget", "search"])
async def test_a_read_with_no_answer_ends_the_wake_and_keeps_the_row(
    fast: Settings, outbox: AuditOutbox, read: str
) -> None:
    grid = _Grid()
    if read == "mget":
        # The row that closes an unanswered intent reads the tries of the intent.
        audit = _logger(grid, fast, outbox)
        grid.hang = True
        with pytest.raises(AuditWriteError):
            await audit.log_kind("s", "tool_call", {"n": 1, "phase": "intent"}, mutating=True)
    else:
        # A row of an earlier process: soc-ai searches the index for it.
        saved = {"session_id": "s", "kind": "tool_call", "user": "casey", "payload": {"n": 1}}
        await outbox.keep(saved, datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=5))
        audit = _logger(grid, fast, outbox)
    assert len(await _rows(outbox)) == 1
    grid.heal()

    async def no_answer(**_kw: Any) -> dict[str, Any]:
        await asyncio.sleep(3600)
        return {}

    setattr(grid, read, no_answer)
    async with asyncio.timeout(5):
        assert await flush(audit) == 0
    assert len(await _rows(outbox)) == 1


async def test_the_record_of_a_decision_that_failed_waits_under_fail_closed(
    fast: Settings, outbox: AuditOutbox
) -> None:
    """The record stops no action, so fail-closed has nothing to guard."""
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    assert fast.audit_fail_closed
    grid.refuse = TimeoutError()
    request: Any = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(audit=audit)))
    await record_failed(request, "s", "campaign_closed", {"n": 1}, by="casey", cause="store: X")
    assert (audit.write_health.aborted, audit.write_health.waiting) == (0, 1)
    grid.heal()
    assert await flush(audit) == 1
    assert [d["kind"] for d in grid.stored()] == ["campaign_close_failed"]


@pytest.mark.parametrize("lands", [True, False])
async def test_an_intent_with_no_answer_never_goes_again_as_an_intent(
    fast: Settings, outbox: AuditOutbox, lands: bool
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.lose, grid.hang = lands, not lands
    auth = AsyncMock()
    _result, error = await execute_write_tool(
        "ack_alert", {"alert_id": "alert-0001"}, auth=auth, settings=fast, audit=audit
    )
    assert error is not None
    auth.request.assert_not_called()
    # The row is no waiting record: it goes only when the intent landed.
    assert (audit.write_health.aborted, audit.write_health.waiting) == (1, 0)
    grid.heal()
    await flush(audit)
    if not lands:
        # The request can still land, so the row waits. It holds no other row.
        assert len(await _rows(outbox)) == 1
        await audit.log_kind("s", "tool_call", {"n": 2})
        await flush(audit)
        assert _numbers(grid) == [2]
    else:
        assert [d["payload"]["phase"] for d in grid.stored()] == ["intent", "result"]
        result = grid.stored()[1]
        assert result["kind"] == "tool_result"
        assert (result["payload"]["ok"], result["payload"]["sent"]) == (False, False)
    assert await _rows(outbox) == []
    assert verify_chain(grid.stored())[0]


async def test_an_unanswered_intent_waits_one_hour_at_most(
    fast: Settings, outbox: AuditOutbox
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.hang = True
    with pytest.raises(AuditWriteError):
        await audit.log_kind("s", "tool_call", {"tool": "t", "phase": "intent"}, mutating=True)
    grid.heal()
    async with outbox._sessionmaker() as db:
        old = datetime.now(UTC) - timedelta(hours=2)
        await db.execute(update(AuditOutboxRow).values(first_at=old))
        await db.commit()
    await flush(audit)
    assert await _rows(outbox) == []
    assert grid.stored() == []


async def test_a_refused_intent_leaves_no_row(fast: Settings, outbox: AuditOutbox) -> None:
    """Control: the grid answered, so the intent is not in the index."""
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.refuse = shard_limit_error()
    with pytest.raises(AuditWriteError):
        await audit.log_kind("s", "tool_call", {"tool": "t", "phase": "intent"}, mutating=True)
    assert await _rows(outbox) == []


async def test_a_cancelled_write_keeps_its_record(fast: Settings, outbox: AuditOutbox) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.hang = True
    task = asyncio.create_task(audit.log_kind("s", "tool_call", {"n": 7}))
    await grid.asked.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    grid.heal()
    assert await flush(audit) == 1
    assert _numbers(grid) == [7]


async def test_a_refused_record_is_lost_and_does_not_block_the_queue(
    fast: Settings, outbox: AuditOutbox
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    # The shard limit is a 400 too, but it is a state of the grid.
    grid.refuse = shard_limit_error()
    await audit.log_kind("s", "tool_call", {"n": 1})
    await audit.log_kind("s", "tool_call", {"n": 2})
    assert (audit.write_health.dropped, audit.write_health.waiting) == (0, 2)
    refusal = _bad_request("document_parsing_exception", "failed to parse")
    real = grid.index

    async def refuse_one(**kw: Any) -> dict[str, Any]:
        if kw["body"]["payload"]["n"] == 1:
            raise refusal
        return await real(**kw)

    grid.heal()
    grid.index = refuse_one  # type: ignore[method-assign]
    assert await flush(audit) == 1
    assert _numbers(grid) == [2]
    assert (audit.write_health.dropped, audit.write_health.waiting) == (1, 0)
    # A first try that the grid refuses for good is not kept.
    await audit.log_kind("s", "tool_call", {"n": 1})
    assert await _rows(outbox) == []


async def test_a_row_that_soc_ai_cannot_read_does_not_block_the_queue(
    fast: Settings, outbox: AuditOutbox, caplog: pytest.LogCaptureFixture
) -> None:
    """A newer release can keep a record of a type that this release does not know."""
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.refuse = TimeoutError()
    for n in (1, 2):
        await audit.log_kind("s", "tool_call", {"n": n})
    first = (await _rows(outbox))[0]
    await outbox.change(first.id, event={**first.event, "kind": "of_a_newer_release"})
    grid.heal()
    caplog.clear()
    assert await flush(audit) == 1
    assert await flush(audit) == 0
    assert _numbers(grid) == [2]
    assert [r.id for r in await _rows(outbox)] == [first.id]
    assert audit.write_health.waiting == 1
    assert caplog.text.count(f"in row {first.id} of audit_outbox") == 1
    # The line names the type and the field, and not the whole error of the check.
    assert "The fields that it cannot read are: kind." in caplog.text
    assert "errors.pydantic.dev" not in caplog.text


async def test_a_full_queue_and_a_failed_store_count_as_lost(
    fast: Settings, outbox: AuditOutbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.refuse = TimeoutError()
    monkeypatch.setattr(audit_outbox, "MAX_WAITING", 1)
    for n in range(3):
        await audit.log_kind("s", "tool_call", {"n": n})
    assert (audit.write_health.waiting, audit.write_health.dropped) == (1, 2)
    broken = _logger(grid, fast, AuditOutbox(lambda: 1 / 0))
    await broken.log_kind("s", "tool_call", {"n": 9})
    assert (broken.write_health.waiting, broken.write_health.dropped) == (0, 1)


async def test_the_store_holds_the_redacted_record(fast: Settings, outbox: AuditOutbox) -> None:
    grid = _Grid()
    settings = fast.model_copy(update={"audit_redact": True})
    audit = _logger(grid, settings, outbox)
    grid.refuse = TimeoutError()
    await audit.log_kind("s", "tool_call", {"text": "password=test-value"})
    row = (await _rows(outbox))[0]
    assert "test-value" not in str(row.event)
    grid.heal()
    await flush(audit)
    assert grid.stored()[0]["redacted"] is True


async def test_the_demo_sends_nothing(
    fast: Settings, outbox: AuditOutbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    grid = _Grid()
    audit = _logger(grid, fast, outbox)
    grid.refuse = TimeoutError()
    await audit.log_kind("s", "tool_call", {"n": 1})
    grid.heal()
    app = SimpleNamespace(state=SimpleNamespace(audit=audit))
    await main._send_waiting_audit(app, fast.model_copy(update={"soc_ai_demo": True}))
    assert grid.stored() == []
    await main._send_waiting_audit(app, fast)
    assert _numbers(grid) == [1]
