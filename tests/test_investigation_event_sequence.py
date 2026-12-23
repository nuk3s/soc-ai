"""Each event of an investigation has its own sequence (review 2026-12-12, finding 9).

Six writers stored the next event of an investigation at the top sequence
plus one, and each read the top before its write. Two writers on one
investigation read the same top, for example a receipt of a rule decision
and the record of an inherited acknowledge. The store then held two events
with one sequence, and the order of the timeline was not defined.

One helper now owns the next sequence (:func:`inv_svc.add_event`), and a
unique index on (investigation, sequence) backs it (migration 0078). These
tests run the writers of the console at the same time on one investigation,
and they check the retry of a writer that loses the race.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from types import SimpleNamespace

import pytest
from soc_ai.config import Settings
from soc_ai.oracle import retry as oracle_retry
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Investigation, InvestigationEvent
from soc_ai.webui import rule_decisions
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

RULE = "ET POLICY actor-a outbound check"
ALERT = "alert-0001"


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def _run(maker: async_sessionmaker[AsyncSession]) -> str:
    """A finished investigation with the first event of its stream."""
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id=ALERT, started_by="tester", rule_name=RULE)
        await inv_svc.append_events(
            db, inv.id, [{"sequence": 1, "kind": "session_start", "payload": {}}]
        )
    return inv.id


async def _events(maker: async_sessionmaker[AsyncSession], inv_id: str) -> list[tuple[int, str]]:
    """(sequence, kind) of each event of the investigation, in the order of the store."""
    async with maker() as db:
        rows = await db.execute(
            select(InvestigationEvent.sequence, InvestigationEvent.kind)
            .where(InvestigationEvent.investigation_id == inv_id)
            .order_by(InvestigationEvent.sequence, InvestigationEvent.id)
        )
        return [(int(seq), str(kind)) for seq, kind in rows.all()]


async def test_the_writers_of_the_console_store_distinct_sequences(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    """The failure path of the finding: three writers of the console at once.

    A receipt of a rule decision, the record of an inherited acknowledge and
    six records of the Oracle retry queue go to one investigation in the same
    instant. Each writer read the same top sequence before the fix.
    """
    inv_id = await _run(maker)
    app_state = SimpleNamespace(db_sessionmaker=maker)
    row = SimpleNamespace(
        id=inv_id,
        alert_es_id=ALERT,
        rule_name=RULE,
        action_index=0,
        action={"tool_name": "ack_alert", "tool_args": {"alert_id": ALERT}},
    )

    async def receipt() -> None:
        await rule_decisions._write_receipts(
            app_state,
            [row],  # type: ignore[list-item]
            decision_id=1,
            by="analyst1",
            acknowledged={ALERT},
            already=set(),
        )

    async def inherited() -> None:
        async with maker() as db:
            await inv_svc.record_inherited_acks(
                db, source_id=inv_id, alert_ids=["alert-0002"], rule_name=RULE
            )

    await asyncio.gather(
        receipt(),
        inherited(),
        *(oracle_retry.drop_from_queue(maker, inv_id, f"reason {n}") for n in range(6)),
    )

    events = await _events(maker, inv_id)
    sequences = [seq for seq, _kind in events]
    # No writer lost its event, and no two events share a sequence.
    assert len(events) == 1 + 1 + 1 + 6
    assert len(set(sequences)) == len(sequences), events
    assert sequences == list(range(1, len(events) + 1))
    assert events[0] == (1, "session_start")


async def test_writers_through_the_helper_take_one_sequence_each(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    inv_id = await _run(maker)

    async def write(n: int) -> int:
        async with maker() as db:
            sequence = await inv_svc.add_event(db, inv_id, "note", {"n": n})
            await db.commit()
            return sequence

    stored = await asyncio.gather(*(write(n) for n in range(8)))

    assert sorted(stored) == list(range(2, 10))
    assert [seq for seq, _kind in await _events(maker, inv_id)] == list(range(1, 10))


async def test_a_writer_that_loses_the_race_takes_the_next_free_sequence(
    maker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first read of the top is stale: another writer stored sequence 1 after it."""
    inv_id = await _run(maker)
    real = inv_svc._top_sequence
    reads: list[str] = []

    async def stale_first(db: AsyncSession, run_id: str) -> int:
        reads.append(run_id)
        return 0 if len(reads) == 1 else await real(db, run_id)

    monkeypatch.setattr(inv_svc, "_top_sequence", stale_first)
    async with maker() as db:
        sequence = await inv_svc.add_event(db, inv_id, "note", {"n": 1})
        await db.commit()

    assert sequence == 2
    assert len(reads) == 2
    assert await _events(maker, inv_id) == [(1, "session_start"), (2, "note")]


async def test_the_retry_is_bounded(
    maker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    inv_id = await _run(maker)
    reads: list[str] = []

    async def always_stale(_db: AsyncSession, run_id: str) -> int:
        reads.append(run_id)
        return 0

    monkeypatch.setattr(inv_svc, "_top_sequence", always_stale)
    async with maker() as db:
        with pytest.raises(IntegrityError):
            await inv_svc.add_event(db, inv_id, "note", {"n": 1})

    assert len(reads) == inv_svc.ADD_EVENT_ATTEMPTS
    assert await _events(maker, inv_id) == [(1, "session_start")]


async def test_an_error_that_is_no_lost_race_is_not_tried_again(
    maker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An event of an investigation that does not exist breaks the foreign key."""
    real = inv_svc._top_sequence
    reads: list[str] = []

    async def counted(db: AsyncSession, run_id: str) -> int:
        reads.append(run_id)
        return await real(db, run_id)

    monkeypatch.setattr(inv_svc, "_top_sequence", counted)
    async with maker() as db:
        with pytest.raises(IntegrityError):
            await inv_svc.add_event(db, "no-such-investigation", "note", {})

    assert reads == ["no-such-investigation"]


async def test_the_helper_keeps_the_pending_writes_of_the_caller(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    """A rollback of the caller takes back its own change and the events together."""
    inv_id = await _run(maker)
    async with maker() as db:
        inv = await db.get(Investigation, inv_id)
        assert inv is not None
        inv.report = {"cleared": True}
        await inv_svc.add_event(db, inv_id, "action_dismissed", {"index": 0})
        await inv_svc.add_event(db, inv_id, "action_dismissed", {"index": 1})
        await db.rollback()

    assert await _events(maker, inv_id) == [(1, "session_start")]
    async with maker() as db:
        inv = await db.get(Investigation, inv_id)
        assert inv is not None
        assert inv.report is None


async def test_a_stream_event_on_a_taken_sequence_is_kept(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    """A batch with an explicit sequence that another writer took is not lost.

    The stream of a run numbers its own events. When another writer took one
    of those numbers first, each event of the batch goes after the last
    stored event, in the order of the batch.
    """
    inv_id = await _run(maker)
    async with maker() as db:
        assert await inv_svc.add_event(db, inv_id, "action_executed", {}) == 2
        await db.commit()
    async with maker() as db:
        await inv_svc.append_events(
            db,
            inv_id,
            [
                {"sequence": 2, "kind": "tool_call", "payload": {}},
                {"sequence": 3, "kind": "triage_report", "payload": {}},
            ],
        )

    assert await _events(maker, inv_id) == [
        (1, "session_start"),
        (2, "action_executed"),
        (3, "tool_call"),
        (4, "triage_report"),
    ]


async def test_a_stream_batch_keeps_its_own_numbers_when_they_are_free(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    inv_id = await _run(maker)
    async with maker() as db:
        await inv_svc.append_events(
            db,
            inv_id,
            [
                {"sequence": 5, "kind": "tool_call", "payload": {}},
                {"sequence": 3, "kind": "tool_return", "payload": {}},
            ],
        )

    assert await _events(maker, inv_id) == [
        (1, "session_start"),
        (3, "tool_return"),
        (5, "tool_call"),
    ]
