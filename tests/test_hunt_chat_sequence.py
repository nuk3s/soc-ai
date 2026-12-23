"""Each message of the chat of a hunt has its own sequence.

The chat of a hunt stores each message as an event of the hunt. The store
took the next sequence as the top sequence plus one, and it read the top
before its write. Two writers on one hunt read the same top: two analysts
ask at the same time, or a question and the pending answer of an earlier
one. The store then held two messages with one sequence, and the order of
the thread was not defined. Review 2026-12-12, finding 9, fixed the same
defect for the events of an investigation.

One helper now owns the next sequence (:func:`hunt_svc.add_event`), and a
unique index on (hunt, sequence) backs it (migration 0079). These tests run
the writers of the chat at the same time on one hunt, and they check the
retry of a writer that loses the race.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest
from soc_ai.config import Settings
from soc_ai.store import hunts as hunt_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import HuntEvent
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

# The trace of the hunt before its chat: three events of the stream.
_TRACE = [
    {"sequence": 1, "kind": "hunt_started", "payload": {"objective": "o"}},
    {"sequence": 2, "kind": "tool_call", "payload": {"tool_name": "t_x"}},
    {"sequence": 3, "kind": "done", "payload": {"partial": False}},
]


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def _hunt(maker: async_sessionmaker[AsyncSession]) -> str:
    """A finished hunt with the trace of its stream."""
    async with maker() as db:
        hunt = await hunt_svc.create(db, objective="Hunt the network.", started_by="tester")
        await hunt_svc.append_events(db, hunt.id, [dict(ev) for ev in _TRACE])
    return hunt.id


async def _events(maker: async_sessionmaker[AsyncSession], hunt_id: str) -> list[tuple[int, str]]:
    """(sequence, kind) of each event of the hunt, in the order of the store."""
    async with maker() as db:
        rows = await db.execute(
            select(HuntEvent.sequence, HuntEvent.kind)
            .where(HuntEvent.hunt_id == hunt_id)
            .order_by(HuntEvent.sequence, HuntEvent.id)
        )
        return [(int(seq), str(kind)) for seq, kind in rows.all()]


async def test_the_writers_of_the_chat_store_distinct_sequences(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    """The failure path: four questions and four pending answers at once on one hunt."""
    hunt_id = await _hunt(maker)

    async def ask(n: int) -> int:
        async with maker() as db:
            return (await hunt_svc.add_chat_user_message(db, hunt_id, f"question {n}")).sequence

    async def pending() -> int:
        async with maker() as db:
            return (await hunt_svc.create_pending_chat_assistant(db, hunt_id)).sequence

    stored = await asyncio.gather(*(ask(n) for n in range(4)), *(pending() for _ in range(4)))

    events = await _events(maker, hunt_id)
    sequences = [seq for seq, _kind in events]
    # No writer lost its message, and no two events share a sequence.
    assert len(events) == len(_TRACE) + 8
    assert len(set(sequences)) == len(sequences), events
    assert sequences == list(range(1, len(events) + 1))
    assert sorted(stored) == list(range(len(_TRACE) + 1, len(events) + 1))
    assert [kind for _seq, kind in events[: len(_TRACE)]] == [ev["kind"] for ev in _TRACE]


async def test_the_chat_thread_keeps_the_order_of_the_writes(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    hunt_id = await _hunt(maker)
    async with maker() as db:
        await hunt_svc.add_chat_user_message(db, hunt_id, "first")
        pending = await hunt_svc.create_pending_chat_assistant(db, hunt_id)
        await hunt_svc.finish_chat_assistant(db, pending.id, content="answer")
        await hunt_svc.add_chat_user_message(db, hunt_id, "second")
    async with maker() as db:
        thread = await hunt_svc.list_chat_messages(db, hunt_id)
    assert [(ev.sequence, ev.payload["content"]) for ev in thread] == [
        (4, "first"),
        (5, "answer"),
        (6, "second"),
    ]


async def test_a_writer_that_loses_the_race_takes_the_next_free_sequence(
    maker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first read of the top is stale: another writer stored sequence 3 after it."""
    hunt_id = await _hunt(maker)
    real = hunt_svc._top_sequence
    reads: list[str] = []

    async def stale_first(db: AsyncSession, of_hunt: str) -> int:
        reads.append(of_hunt)
        return 2 if len(reads) == 1 else await real(db, of_hunt)

    monkeypatch.setattr(hunt_svc, "_top_sequence", stale_first)
    async with maker() as db:
        ev = await hunt_svc.add_chat_user_message(db, hunt_id, "question")

    assert ev.sequence == 4
    assert len(reads) == 2
    assert (await _events(maker, hunt_id))[-1] == (4, hunt_svc.CHAT_USER)


async def test_the_question_and_its_chat_memory_row_land_once(
    maker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused insert takes back the event alone, so the memory row is not lost or doubled."""
    from soc_ai.store.models import ChatMemory

    hunt_id = await _hunt(maker)
    real = hunt_svc._top_sequence
    reads: list[str] = []

    async def stale_first(db: AsyncSession, of_hunt: str) -> int:
        reads.append(of_hunt)
        return 0 if len(reads) == 1 else await real(db, of_hunt)

    monkeypatch.setattr(hunt_svc, "_top_sequence", stale_first)
    async with maker() as db:
        await hunt_svc.add_chat_user_message(db, hunt_id, "the question")
    async with maker() as db:
        rows = (await db.scalars(select(ChatMemory).where(ChatMemory.thread_id == hunt_id))).all()
    assert [row.content for row in rows] == ["the question"]


async def test_an_error_that_is_no_lost_race_is_raised_at_once(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    """The foreign key refuses an event of a hunt that does not exist. No retry follows."""
    async with maker() as db:
        with pytest.raises(IntegrityError):
            await hunt_svc.add_event(db, "no-such-hunt", hunt_svc.CHAT_USER, {"content": "x"})


async def test_a_trace_batch_with_a_taken_sequence_goes_after_the_last_event(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    """The stream of a hunt numbers its own events. A taken number moves the batch to the end."""
    hunt_id = await _hunt(maker)
    async with maker() as db:
        await hunt_svc.add_chat_user_message(db, hunt_id, "question")
        await hunt_svc.append_events(
            db,
            hunt_id,
            [
                {"sequence": 4, "kind": "error", "payload": {"message": "late"}},
                {"sequence": 5, "kind": "done", "payload": {}},
            ],
        )
    assert (await _events(maker, hunt_id))[3:] == [
        (4, hunt_svc.CHAT_USER),
        (5, "error"),
        (6, "done"),
    ]
