"""The audit trail writes one index per UTC month, and survives a full grid.

Measured on production, 2026-12-12: the audit logger made one index for each
UTC day and nothing removed them. 184 indices, soc-ai-audit-2026.05.29 to
soc-ai-audit-2026.12.07, held the trail, and the one-node grid stood at 1000 of
1000 shards. The write for the next day had to create a new index, and the
grid refused it::

    BadRequestError(400, 'validation_exception', 'Validation Failed: 1: this
    action would add [1] shards, but this cluster currently has [1000]/[1000]
    maximum normal shards open; ...')

Under ``audit_fail_closed`` every acknowledge, escalation and case write then
aborted, and no audit record exists after 12-07. The audit identity cannot
delete an index or raise the cluster limit, so the logger has to get past the
refusal on its own.

Two changes answer it, and these tests hold both:

- a new record goes to ``{alias}-YYYY.MM``, so the trail costs one shard a
  month and not one a day;
- when the grid refuses to create that index for the shard limit, the record
  goes to the newest audit index that exists, at the same ``seq`` and with the
  same ``prev_hash``, so the hash chain continues and no record is lost. The
  logger tries the monthly index again after a bounded interval.

The double is a one-node grid at its limit (``tests.es_doubles.DynamicMappingES``):
a new index consumes a free shard, and with none free the grid raises the exact
production error.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from elastic_transport import ConnectionError as TransportConnectionError
from elastic_transport import ConnectionTimeout
from elasticsearch import NotFoundError
from soc_ai.audit import logger as audit_logger
from soc_ai.audit.chain import GENESIS_PREV_HASH, compute_hash, verify_chain
from soc_ai.audit.logger import AuditLogger, AuditWriteError
from soc_ai.audit.schemas import AuditEvent
from soc_ai.audit.verify import verify_audit_chain
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient

from tests.es_doubles import DynamicMappingES, _meta, conflict_error, shard_limit_error
from tests.test_audit_verify import _FakeES

_ALIAS = "soc-ai-audit"
_MONTHLY = "soc-ai-audit-2026.12"
_DAY_06 = "soc-ai-audit-2026.12.06"
_DAY_07 = "soc-ai-audit-2026.12.07"
# The monthly name, and not the prefix of a daily name.
_MONTHLY_NAMED = re.compile(r"soc-ai-audit-2026\.12(?![.\d])")
# The first write after the deploy, five days after the last record landed.
_NOW = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)


class _FullGrid(DynamicMappingES):
    """A one-node grid that creates an index only while it has a free shard.

    The shared double, with the template right that the audit credential has
    on such a grid, so the template mapping applies to an index that a write
    creates.
    """

    def __init__(self, *, free_shards: int = 0) -> None:
        super().__init__(template_allowed=True, free_shards=free_shards)


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _chain(start_seq: int, n: int, prev_hash: str, start: datetime) -> list[dict[str, Any]]:
    """``n`` linked records the way the logger stamps them."""
    out: list[dict[str, Any]] = []
    for i in range(n):
        seq = start_seq + i
        content: dict[str, Any] = {
            "session_id": f"s{seq}",
            "user": "unknown",
            "kind": "tool_call",
            "payload": {"i": seq},
            "seq": seq,
            "prev_hash": prev_hash,
            "timestamp": (start + timedelta(minutes=i)).isoformat(),
        }
        digest = compute_hash(content, prev_hash)
        out.append({**content, "hash": digest})
        prev_hash = digest
    return out


def _prod_grid() -> tuple[_FullGrid, list[dict[str, Any]]]:
    """The production state of 2026-12-12: older daily indices, no free shard."""
    grid = _FullGrid(free_shards=0)
    day_06 = _chain(0, 3, GENESIS_PREV_HASH, datetime(2026, 12, 6, 10, tzinfo=UTC))
    day_07 = _chain(3, 3, day_06[-1]["hash"], datetime(2026, 12, 7, 10, tzinfo=UTC))
    grid.seed(_DAY_06, day_06)
    grid.seed(_DAY_07, day_07)
    # Names the pattern matches that are not this trail's own indices: another
    # deployment's trail, and an operator's restore copy. Neither may take a record.
    grid.store["soc-ai-audit-vm-2026.12.10"] = {}
    grid.store["soc-ai-audit-2026.12.09-restore"] = {}
    return grid, [*day_06, *day_07]


def _logger(grid: _FullGrid, settings: Settings) -> tuple[AuditLogger, _Clock]:
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=grid):
        elastic = ElasticClient(settings)
    audit = AuditLogger(settings, elastic)
    clock = _Clock()
    audit._clock = clock
    return audit, clock


def _event(n: int, at: datetime = _NOW) -> AuditEvent:
    return AuditEvent(
        session_id=f"live-{n}",
        kind="tool_call",
        payload={"tool": "ack_alert", "n": n},
        timestamp=at + timedelta(seconds=n),
    )


def _by_seq(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(records, key=lambda r: int(r["seq"]))


# ── the monthly name ──────────────────────────────────────────────────────────


def test_the_index_name_holds_the_year_and_the_month() -> None:
    audit_index_name = audit_logger.audit_index_name
    assert audit_index_name(_ALIAS, datetime(2026, 5, 7, 12, tzinfo=UTC)) == "soc-ai-audit-2026.05"
    assert audit_index_name(_ALIAS, datetime(2026, 12, 31, 23, 59, tzinfo=UTC)) == _MONTHLY


async def test_a_month_of_records_lands_in_one_index(settings_kratos: Settings) -> None:
    grid = _FullGrid(free_shards=5)
    audit, _clock = _logger(grid, settings_kratos)
    await audit.log(_event(0, datetime(2026, 5, 1, 0, 0, tzinfo=UTC)))
    await audit.log(_event(1, datetime(2026, 5, 31, 23, 0, tzinfo=UTC)))
    await audit.log(_event(2, datetime(2026, 6, 1, 0, 0, tzinfo=UTC)))
    assert sorted(grid.store) == ["soc-ai-audit-2026.05", "soc-ai-audit-2026.06"]
    assert sorted(grid.store["soc-ai-audit-2026.05"]) == ["seq-0", "seq-1"]
    assert grid.free_shards == 3


# ── the production state ──────────────────────────────────────────────────────


async def test_the_production_state_writes_to_the_newest_index_with_an_exact_link(
    settings_kratos: Settings,
) -> None:
    """The prod reproduction: no free shard, no monthly index, older daily indices.

    Before the fix the logger asked for ``soc-ai-audit-2026.12.12``, the grid
    refused to create it, and the mutating write raised AuditWriteError. Now the
    record lands in the newest existing audit index at the next seq.
    """
    assert settings_kratos.audit_fail_closed is True
    grid, seeded = _prod_grid()
    audit, _clock = _logger(grid, settings_kratos)

    await audit.log(_event(0), mutating=True)

    assert grid.located(6) == [_DAY_07]
    record = grid.store[_DAY_07]["seq-6"]
    assert record["prev_hash"] == seeded[-1]["hash"]
    assert _MONTHLY not in grid.store
    assert grid.free_shards == 0
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


async def test_a_create_refused_at_the_shard_limit_starts_the_fallback(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """Production today, through the explicit create of the merged design.

    The grid holds 1000 of 1000 shards and only daily indices. The audit
    credential holds no template right, so the logger asks the grid to create
    the monthly index with the audit mapping. The grid refuses that create
    for the shard limit. That is the same condition as a refused write: the
    record goes to the newest daily index with an exact link, one WARNING
    names the cause, and the index is not marked as created. The logger asks
    for the monthly index again after the retry interval. When a shard is
    free, the grid creates the monthly index with the audit mapping, and it
    takes the writes.
    """
    assert settings_kratos.audit_fail_closed is True
    grid = DynamicMappingES(template_allowed=False, free_shards=0)
    day_06 = _chain(0, 3, GENESIS_PREV_HASH, datetime(2026, 12, 6, 10, tzinfo=UTC))
    day_07 = _chain(3, 3, day_06[-1]["hash"], datetime(2026, 12, 7, 10, tzinfo=UTC))
    grid.seed(_DAY_06, day_06)
    grid.seed(_DAY_07, day_07)
    audit, clock = _logger(grid, settings_kratos)

    with caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"):
        for n in range(5):
            await audit.log(_event(n), mutating=True)
            clock.now += 1.0
    warnings = [
        r.getMessage()
        for r in caplog.records
        if r.levelno >= logging.WARNING and "template" not in r.getMessage()
    ]
    assert len(warnings) == 1, warnings
    assert "no free shard" in warnings[0]
    assert [grid.located(seq) for seq in range(6, 11)] == [[_DAY_07]] * 5
    assert grid.store[_DAY_07]["seq-6"]["prev_hash"] == day_07[-1]["hash"]
    assert audit.write_health.aborted == 0
    # One refused create, and no write ever asked for the monthly index.
    assert grid.create_calls == [_MONTHLY]
    assert _MONTHLY not in grid.index_calls
    assert audit._index_ensured != _MONTHLY

    # Past the retry interval the logger asks again. The grid is still full.
    clock.now += audit_logger._FALLBACK_RETRY_S
    await audit.log(_event(5), mutating=True)
    assert grid.create_calls == [_MONTHLY, _MONTHLY]
    assert grid.located(11) == [_DAY_07]

    # The operator frees shards. After the retry interval the monthly index
    # is created with the audit mapping and takes the writes.
    grid.free_shards = 10
    clock.now += audit_logger._FALLBACK_RETRY_S
    await audit.log(_event(6), mutating=True)
    await audit.log(_event(7), mutating=True)
    assert grid.create_calls == [_MONTHLY, _MONTHLY, _MONTHLY]
    mapping = grid.mappings[_MONTHLY]
    assert mapping["date_detection"] is False
    assert mapping["fields"]["seq"] == "long"
    assert mapping["fields"]["payload"] == "flattened"
    assert grid.located(12) == [_MONTHLY]
    assert grid.located(13) == [_MONTHLY]
    assert grid.store[_MONTHLY]["seq-12"]["prev_hash"] == grid.store[_DAY_07]["seq-11"]["hash"]
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


async def test_the_fallback_warns_once_and_then_reminds_at_a_slow_rate(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    grid, _seeded = _prod_grid()
    audit, clock = _logger(grid, settings_kratos)

    with caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"):
        for n in range(20):
            await audit.log(_event(n), mutating=n % 2 == 0)
            clock.now += 1.0
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1, [r.getMessage() for r in warnings]
    message = warnings[0].getMessage()
    assert _MONTHLY_NAMED.search(message)
    assert _DAY_07 in message
    assert "consolidate-audit-indices.sh" in message
    assert "—" not in message
    assert "–" not in message
    # One refused create on the monthly index, then every write went straight
    # to the fallback. The logger did not pay a refusal per record. The
    # refused request is the explicit create of the monthly index, so no
    # write asks for it.
    assert grid.create_calls.count(_MONTHLY) == 1
    assert grid.index_calls.count(_MONTHLY) == 0
    assert sorted(int(d["seq"]) for d in grid.store[_DAY_07].values()) == list(range(3, 26))

    # Past the retry interval the logger asks for the monthly index again.
    # The grid is still full, so the record goes to the fallback, with no new line.
    caplog.clear()
    clock.now += audit_logger._FALLBACK_RETRY_S
    with caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"):
        await audit.log(_event(30), mutating=True)
    assert grid.create_calls.count(_MONTHLY) == 2
    assert grid.located(26) == [_DAY_07]
    assert not [r for r in caplog.records if r.levelno == logging.WARNING]

    # Past the reminder interval one reminder line appears.
    caplog.clear()
    clock.now += audit_logger._FALLBACK_REMINDER_S
    with caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"):
        await audit.log(_event(31), mutating=True)
        await audit.log(_event(32), mutating=True)
    reminders = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(reminders) == 1
    assert _DAY_07 in reminders[0].getMessage()


async def test_the_logger_returns_to_the_monthly_index_when_a_shard_is_free(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    grid, _seeded = _prod_grid()
    audit, clock = _logger(grid, settings_kratos)
    await audit.log(_event(0), mutating=True)
    await audit.log(_event(1), mutating=True)
    assert grid.located(7) == [_DAY_07]

    # The operator frees shards. Inside the retry interval nothing changes.
    grid.free_shards = 10
    clock.now += 1.0
    await audit.log(_event(2), mutating=True)
    assert grid.located(8) == [_DAY_07]

    clock.now += audit_logger._FALLBACK_RETRY_S
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="soc_ai.audit.logger"):
        await audit.log(_event(3), mutating=True)
        await audit.log(_event(4), mutating=True)
    assert grid.located(9) == [_MONTHLY]
    assert grid.located(10) == [_MONTHLY]
    assert grid.store[_MONTHLY]["seq-9"]["prev_hash"] == grid.store[_DAY_07]["seq-8"]["hash"]
    back = [r.getMessage() for r in caplog.records if _MONTHLY_NAMED.search(r.getMessage())]
    assert len(back) == 1

    # A daily index, records written in the fallback, and the monthly index: one chain.
    view = _FakeES([])

    async def search(*, index: str, body: dict[str, Any], **kw: Any) -> dict[str, Any]:
        view._records = grid.records(index)
        return await _FakeES.search(view, index=index, body=body, **kw)

    view.search = search  # type: ignore[method-assign]
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=view):
        elastic = ElasticClient(settings_kratos)
    result = await verify_audit_chain(elastic, _ALIAS)
    assert result.ok is True, result
    assert result.records_verified == 11
    assert result.epochs == 1
    assert (result.first_seq, result.last_seq) == (0, 10)


async def test_with_no_audit_index_at_all_a_mutating_write_still_aborts(
    settings_kratos: Settings,
) -> None:
    grid = _FullGrid(free_shards=0)
    grid.store["soc-ai-audit-vm-2026.12.10"] = {}
    audit, _clock = _logger(grid, settings_kratos)

    with pytest.raises(AuditWriteError):
        await audit.log(_event(0), mutating=True)
    # A read is dropped, as before.
    await audit.log(_event(1), mutating=False)
    assert grid.records() == []
    assert grid.store["soc-ai-audit-vm-2026.12.10"] == {}


async def test_a_closed_index_is_not_a_fallback(settings_kratos: Settings) -> None:
    grid, _seeded = _prod_grid()
    grid.closed.add(_DAY_07)
    audit, _clock = _logger(grid, settings_kratos)
    await audit.log(_event(0), mutating=True)
    assert grid.located(6) == [_DAY_06]


async def test_a_fallback_index_that_vanished_is_replaced_by_the_next_newest(
    settings_kratos: Settings,
) -> None:
    """The fallback index is gone and the grid is still full.

    The write to it is refused for the shard limit like the monthly one was.
    The logger lists the indices again and the record goes to the newest one left.
    """
    grid, _seeded = _prod_grid()
    audit, clock = _logger(grid, settings_kratos)
    await audit.log(_event(0), mutating=True)
    assert grid.located(6) == [_DAY_07]

    moved = grid.store.pop(_DAY_07)
    grid.seed(_DAY_06, list(moved.values()))
    clock.now += 1.0
    await audit.log(_event(1), mutating=True)

    assert grid.located(7) == [_DAY_06]
    assert grid.store[_DAY_06]["seq-7"]["prev_hash"] == moved["seq-6"]["hash"]
    assert _DAY_07 not in grid.store
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


async def test_a_failed_listing_in_the_fallback_keeps_the_known_index(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """The retry of the monthly index is refused, and the listing then fails.

    The logger knows its fallback index, so the record goes there. Before,
    one failed listing aborted the mutating write, and each failed write
    logged one more WARNING on top of its ERROR.
    """
    grid, _seeded = _prod_grid()
    audit, clock = _logger(grid, settings_kratos)
    await audit.log(_event(0), mutating=True)
    assert grid.located(6) == [_DAY_07]

    async def listing_fails(**_kw: Any) -> dict[str, Any]:
        raise RuntimeError("ConnectionTimeout caused by ReadTimeoutError")

    grid.indices.resolve_index = listing_fails  # type: ignore[method-assign]
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"):
        for n in range(1, 6):
            clock.now += audit_logger._FALLBACK_RETRY_S
            await audit.log(_event(n), mutating=True)

    assert [grid.located(seq) for seq in range(7, 12)] == [[_DAY_07]] * 5
    assert audit.write_health.aborted == 0
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1, warnings
    assert _DAY_07 in warnings[0]
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


async def test_a_failed_listing_warns_once_an_hour_with_no_known_index(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """No fallback index is known: the write aborts, and the WARNING does not repeat."""
    grid, _seeded = _prod_grid()

    async def listing_fails(**_kw: Any) -> dict[str, Any]:
        raise RuntimeError("AuthorizationException(403, 'security_exception')")

    grid.indices.resolve_index = listing_fails  # type: ignore[method-assign]
    audit, clock = _logger(grid, settings_kratos)
    with caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"):
        for n in range(4):
            with pytest.raises(AuditWriteError):
                await audit.log(_event(n), mutating=True)
            clock.now += 1.0
    listing = [r for r in caplog.records if "cannot list the audit indices" in r.getMessage()]
    assert len(listing) == 1

    caplog.clear()
    clock.now += audit_logger._FALLBACK_REMINDER_S
    with (
        caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"),
        pytest.raises(AuditWriteError),
    ):
        await audit.log(_event(9), mutating=True)
    listing = [r for r in caplog.records if "cannot list the audit indices" in r.getMessage()]
    assert len(listing) == 1


async def test_a_seq_taken_in_the_fallback_index_is_resolved_there(
    settings_kratos: Settings,
) -> None:
    """Another writer holds seq 6 in the fallback index, and search cannot see it yet.

    The claim of seq 6 conflicts in the fallback index. The realtime multi-get
    must read the fallback index, the index where the conflict happened, and
    the record then takes seq 7 with the link to the other writer's record.
    """
    grid, seeded = _prod_grid()
    other = _chain(6, 1, seeded[-1]["hash"], datetime(2026, 12, 12, 9, tzinfo=UTC))
    grid.seed(_DAY_07, other)
    grid.hidden_from_search.add((_DAY_07, "seq-6"))
    audit, _clock = _logger(grid, settings_kratos)

    await audit.log(_event(0), mutating=True)

    assert grid.located(7) == [_DAY_07]
    assert grid.store[_DAY_07]["seq-7"]["prev_hash"] == other[0]["hash"]
    assert grid.store[_DAY_07]["seq-6"] == other[0]
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


async def test_an_unanswered_fallback_write_leaves_the_next_link_exact(
    settings_kratos: Settings,
) -> None:
    """The fallback write lands, its answer never arrives, and the bound expires.

    The head is then unknown. The next write re-reads it, finds the landed
    record in the fallback index, and links to it.
    """
    settings = settings_kratos.model_copy(update={"webui_grid_timeout_s": 1})
    grid, _seeded = _prod_grid()
    grid.hang_writes_to = _DAY_07
    audit, _clock = _logger(grid, settings)

    with pytest.raises(AuditWriteError):
        await audit.log(_event(0), mutating=True)
    assert grid.located(6) == [_DAY_07]

    await audit.log(_event(1), mutating=True)
    assert grid.located(7) == [_DAY_07]
    assert grid.store[_DAY_07]["seq-7"]["prev_hash"] == grid.store[_DAY_07]["seq-6"]["hash"]
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


async def test_a_failed_first_head_read_finds_the_head_of_a_full_month(
    settings_kratos: Settings,
) -> None:
    """The head search fails once at process start, in a month that holds an epoch.

    The logger then starts at genesis and claims seq 0, which the monthly
    index holds. A daily index made that claim succeed and start a new epoch.
    In a monthly index it conflicts, and the realtime probe moved the head 16
    positions for each attempt, never asking the search again: 128 positions
    for each write, and each mutating write aborted with claim_exhausted. A
    probe that finds every id of its span taken means the head is far ahead,
    so the next attempt reads the head with one search.
    """
    assert settings_kratos.audit_fail_closed is True
    grid = _FullGrid(free_shards=5)
    epoch = _chain(0, 2000, GENESIS_PREV_HASH, datetime(2026, 12, 1, tzinfo=UTC))
    grid.store[_MONTHLY] = {}
    grid.seed(_MONTHLY, epoch)
    real_search = grid.search
    searches = {"n": 0}

    async def search_fails_once(**kw: Any) -> dict[str, Any]:
        searches["n"] += 1
        if searches["n"] == 1:
            raise RuntimeError("503 search_phase_execution_exception")
        return await real_search(**kw)

    grid.search = search_fails_once  # type: ignore[method-assign]
    audit, _clock = _logger(grid, settings_kratos)

    await audit.log(_event(0), mutating=True)

    record = grid.store[_MONTHLY]["seq-2000"]
    assert record["prev_hash"] == epoch[-1]["hash"]
    assert audit.write_health.aborted == 0
    assert searches["n"] == 2
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


async def test_a_full_probe_span_rereads_the_head_without_the_unacknowledged_warning(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """The head search fails after the start: the claim walk goes on from the held head.

    The logger holds a head from the first search. Another writer then adds 40
    records, and the search goes down. The re-read after a full probe span
    fails too. The logger keeps the head it holds and does not restart at
    genesis. No write was unacknowledged, so the warning about an
    unacknowledged write does not appear.
    """
    grid = _FullGrid(free_shards=5)
    epoch = _chain(0, 40, GENESIS_PREV_HASH, datetime(2026, 12, 1, tzinfo=UTC))
    grid.store[_MONTHLY] = {}
    grid.seed(_MONTHLY, epoch)
    audit, _clock = _logger(grid, settings_kratos)
    await audit.log(_event(0), mutating=True)
    held = grid.store[_MONTHLY]["seq-40"]
    assert held["prev_hash"] == epoch[-1]["hash"]
    other_writer = _chain(41, 40, held["hash"], datetime(2026, 12, 2, tzinfo=UTC))
    grid.seed(_MONTHLY, other_writer)

    async def search_down(**_kw: Any) -> dict[str, Any]:
        raise RuntimeError("503 search_phase_execution_exception")

    grid.search = search_down  # type: ignore[method-assign]

    with caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"):
        await audit.log(_event(1), mutating=True)

    assert grid.store[_MONTHLY]["seq-81"]["prev_hash"] == other_writer[-1]["hash"]
    assert not [r for r in caplog.records if "unacknowledged" in r.getMessage()]
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


# ── a failed first head read in a new month (review 3, R16b) ──────────────────

_NOVEMBER = "soc-ai-audit-2026.11"
# The first write after a restart, in a month that holds no record yet.
_DEC_01 = datetime(2026, 12, 1, 0, 5, tzinfo=UTC)


def _november_epoch(grid: _FullGrid) -> list[dict[str, Any]]:
    nov = _chain(0, 50, GENESIS_PREV_HASH, datetime(2026, 11, 20, tzinfo=UTC))
    grid.store[_NOVEMBER] = {}
    grid.seed(_NOVEMBER, nov)
    return nov


def _search_fails(grid: _FullGrid, error: BaseException, times: int) -> dict[str, int]:
    """Make the first *times* head searches of *grid* raise *error*."""
    real_search = grid.search
    searches = {"n": 0}

    async def search(**kw: Any) -> dict[str, Any]:
        searches["n"] += 1
        if searches["n"] <= times:
            raise error
        return await real_search(**kw)

    grid.search = search  # type: ignore[method-assign]
    return searches


async def test_a_failed_first_head_read_in_a_new_month_links_to_the_month_before(
    settings_kratos: Settings,
) -> None:
    """The first head search after a restart times out once, in a month with no record.

    Before, any error on that read counted as an empty log. The logger started
    at genesis in the new monthly index, with no link to the November tail, so
    a deleted tail before the restart went unseen. The write now reads the head
    again and links to the tail.
    """
    grid = _FullGrid(free_shards=5)
    nov = _november_epoch(grid)
    searches = _search_fails(grid, ConnectionTimeout("the first search after the restart"), 1)
    audit, _clock = _logger(grid, settings_kratos)

    await audit.log(_event(0, _DEC_01), mutating=True)

    december = grid.store["soc-ai-audit-2026.12"]
    assert sorted(december) == ["seq-50"]
    assert december["seq-50"]["prev_hash"] == nov[-1]["hash"]
    assert searches["n"] == 2
    assert audit.write_health.aborted == 0
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


async def test_a_short_grid_outage_stops_the_action_and_ends_on_its_own(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """The grid does not answer the head read for a while after a restart.

    The audit trail is fail closed. A mutating write stops its action with the
    failure class of the read, so the analyst sees "soc-ai could not connect to
    the grid" and nothing changes in Security Onion. A record of a read is
    dropped with a warning. No record lands at genesis. When the grid answers
    again, the next write reads the head and links to the November tail, with
    no step by the operator.
    """
    assert settings_kratos.audit_fail_closed is True
    grid = _FullGrid(free_shards=5)
    nov = _november_epoch(grid)
    # Each write reads the head twice before it gives up: two writes, four failed reads.
    _search_fails(grid, TransportConnectionError("connection refused"), 4)
    audit, _clock = _logger(grid, settings_kratos)

    with caplog.at_level(logging.WARNING, logger="soc_ai.audit.logger"):
        with pytest.raises(AuditWriteError) as excinfo:
            await audit.log(_event(0, _DEC_01), mutating=True)
        await audit.log(_event(1, _DEC_01), mutating=False)

    assert excinfo.value.failure == "unreachable"
    assert grid.located(0) == [_NOVEMBER]
    assert not grid.store.get("soc-ai-audit-2026.12")
    assert audit.write_health.aborted == 1
    assert audit.write_health.dropped == 1
    assert audit.write_health.state() == "failing"
    assert any(
        "does not start the chain again at genesis" in r.getMessage() for r in caplog.records
    )

    await audit.log(_event(2, _DEC_01), mutating=True)

    december = grid.store["soc-ai-audit-2026.12"]
    assert sorted(december) == ["seq-50"]
    assert december["seq-50"]["prev_hash"] == nov[-1]["hash"]
    assert audit.write_health.state() == "degraded"
    ok, broken = verify_chain(_by_seq(grid.records()))
    assert (ok, broken) == (True, None)


async def test_a_missing_audit_index_still_starts_the_chain_at_genesis(
    settings_kratos: Settings,
) -> None:
    """Negative control: a 404 on the head read is an empty log, the same as before."""
    grid = _FullGrid(free_shards=5)
    _search_fails(
        grid,
        NotFoundError("index_not_found_exception", meta=_meta(404), body={}),
        5,
    )
    audit, _clock = _logger(grid, settings_kratos)

    await audit.log(_event(0, _DEC_01), mutating=True)

    record = grid.store["soc-ai-audit-2026.12"]["seq-0"]
    assert record["prev_hash"] == GENESIS_PREV_HASH
    assert audit.write_health.aborted == 0


# ── the refusal and the choice of index ───────────────────────────────────────


def test_the_shard_limit_refusal_is_recognised_in_each_known_wording() -> None:
    refused = audit_logger._shard_limit_refused
    assert refused(shard_limit_error())
    # Elasticsearch 7 counts primaries and replicas as "total shards".
    assert refused(
        shard_limit_error(
            "Validation Failed: 1: this action would add [2] total shards, but this "
            "cluster currently has [1000]/[1000] maximum shards open;"
        )
    )
    assert not refused(conflict_error())
    assert not refused(RuntimeError("ES down"))
    assert not refused(
        RuntimeError(
            "AuthorizationException(403, 'security_exception', 'action "
            "[indices:admin/auto_create] is unauthorized')"
        )
    )


def test_the_newest_audit_index_is_chosen_by_its_name() -> None:
    newest = audit_logger._newest_audit_index

    def entries(*names: str) -> list[dict[str, Any]]:
        return [{"name": n, "attributes": ["open"]} for n in names]

    assert newest(_ALIAS, entries(_DAY_06, _DAY_07, "soc-ai-audit-2026.11")) == _DAY_07
    # The monthly index of a month is newer than the daily ones of that month.
    assert newest(_ALIAS, entries(_DAY_07, _MONTHLY, "soc-ai-audit-2026.11.30")) == _MONTHLY
    assert (
        newest(
            _ALIAS,
            entries(
                "soc-ai-audit-vm-2027.01.02",
                "soc-ai-audit-2027.01.02-restore",
                "soc-ai-audit-2026.13.01",
                "soc-ai-audit-000001",
            ),
        )
        is None
    )
    assert newest(_ALIAS, [{"name": _DAY_07, "attributes": ["closed"]}]) is None
