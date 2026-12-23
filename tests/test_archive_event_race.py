"""C4 of the bulk plan: an archive and the event writes of investigations race.

An archive press writes the four archive columns of an investigation while
the investigation still gets events: a chat answer, an enrichment, a
follow-up. The archive UPDATE touches the ``investigations`` row only, and an
event is an INSERT into ``investigation_events`` at the next free sequence.
The race must lose no event and leave no row half archived: the four columns
are all set or all empty.

The module is in ``POSTGRES_MODULES``, so the job ``store-postgres`` runs it
on PostgreSQL, where the writes run at the same time. On SQLite the writers
take turns. The control: the event writes alone store every event.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store import archive as archive_store
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Investigation, InvestigationEvent
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

Maker = async_sessionmaker[AsyncSession]

RUNS = 12
ROUNDS = 3
EVENTS_PER_WRITE = 3


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[Maker]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def _runs(maker: Maker) -> list[str]:
    ids = []
    async with maker() as db:
        for i in range(RUNS):
            inv = await inv_svc.create(
                db, alert_es_id=f"alert-c4-{i}", started_by="seed", rule_name="ET RULE C4"
            )
            ids.append(inv.id)
    return ids


async def _events(maker: Maker) -> dict[str, list[int]]:
    async with maker() as db:
        rows = await db.execute(
            select(InvestigationEvent.investigation_id, InvestigationEvent.sequence)
        )
        out: dict[str, list[int]] = {}
        for inv_id, sequence in rows.all():
            out.setdefault(str(inv_id), []).append(int(sequence))
        return {k: sorted(v) for k, v in out.items()}


def _writes(maker: Maker, ids: list[str]) -> list[Any]:
    async def append(inv_id: str, n: int) -> None:
        async with maker() as db:
            await inv_svc.append_next_events(
                db,
                inv_id,
                [
                    {"kind": "note", "payload": {"round": n, "k": k}}
                    for k in range(EVENTS_PER_WRITE)
                ],
            )

    return [append(inv_id, n) for n in range(ROUNDS) for inv_id in ids]


async def _whole(maker: Maker) -> list[str]:
    """The ids of the rows whose four archive columns are neither all set nor all empty."""
    async with maker() as db:
        rows = (await db.scalars(select(Investigation))).all()
    out = []
    for row in rows:
        values = (row.archived_at, row.archived_by, row.archive_reason, row.archive_press_id)
        if any(v is None for v in values) and any(v is not None for v in values):
            out.append(row.id)
    return out


async def test_the_event_writes_alone_store_every_event(maker: Maker) -> None:
    """The control: the counts that the race must keep."""
    ids = await _runs(maker)
    await asyncio.gather(*_writes(maker, ids))
    events = await _events(maker)
    assert set(events) == set(ids)
    for inv_id in ids:
        assert events[inv_id] == list(range(1, ROUNDS * EVENTS_PER_WRITE + 1))


async def test_an_archive_and_the_event_writes_race_and_no_event_is_lost(maker: Maker) -> None:
    ids = await _runs(maker)

    async def archive(press_id: int) -> list[Any]:
        async with maker() as db:
            return await archive_store.archive(
                db, Investigation, ids, by="casey", reason="old_no_action", press_id=press_id
            )

    async def restore() -> list[Any]:
        async with maker() as db:
            return await archive_store.restore(db, Investigation, ids=ids, by="casey")

    jobs = [*_writes(maker, ids), archive(1), restore(), archive(2), restore(), archive(3)]
    out = await asyncio.gather(*jobs, return_exceptions=True)
    errors = [o for o in out if isinstance(o, BaseException)]
    assert errors == []
    events = await _events(maker)
    assert set(events) == set(ids)
    for inv_id in ids:
        # Every event is there, each at its own sequence, with no gap.
        assert events[inv_id] == list(range(1, ROUNDS * EVENTS_PER_WRITE + 1)), inv_id
    assert await _whole(maker) == []
    async with maker() as db:
        total = await db.scalar(select(func.count()).select_from(InvestigationEvent))
        archived = await db.scalar(
            select(func.count())
            .select_from(Investigation)
            .where(Investigation.archived_at.is_not(None))
        )
    assert total == RUNS * ROUNDS * EVENTS_PER_WRITE
    # Each archive and each restore is one statement over every id, so the
    # rows end in one state together.
    assert archived in (0, RUNS)
