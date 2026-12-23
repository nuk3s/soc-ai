"""The read rule of an archived campaign (plan decision 22, lane C acceptance).

A campaign returns from the archive on new activity. The read predicate is
``archived_at IS NULL OR last_event > archived_at``
(:func:`soc_ai.store.archive.not_archived`), so the archive needs no edit of
the engine for a new event:

* A rebuild with no new event keeps the campaign archived.
* A ``last_event`` after ``archived_at`` makes the campaign live again: the
  default list holds it and the Archived view does not.
* ``GET /campaigns?archived=only`` and the default list read the same rule.

The module is in ``POSTGRES_MODULES``: the rule compares two times in SQL,
and the job ``store-postgres`` proves it on the second dialect. The data is
synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import Settings
from soc_ai.store import archive as archive_store
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Campaign
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_campaign_facts import seed_hosts, seed_run
from tests.test_campaign_needs_you import _escalate

Maker = async_sessionmaker[AsyncSession]


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[Maker]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def _campaign(maker: Maker) -> int:
    """One campaign of two true positives of one actor on one target."""
    async with maker() as db:
        await seed_hosts(db)
        await seed_run(db, "alert-p1", event_hours_ago=5, report=_escalate("alert-p1"))
        await seed_run(db, "alert-p2", event_hours_ago=4, report=_escalate("alert-p2"))
        await campaign_svc.rebuild(db)
        (row,) = await campaign_svc.list_campaigns(db)
        return int(row.id)


async def _ids(maker: Maker, mode: archive_store.ArchivedMode) -> list[int]:
    async with maker() as db:
        return [int(r.id) for r in await campaign_svc.list_campaigns(db, archived=mode)]


async def _archive(maker: Maker, cid: int) -> None:
    async with maker() as db:
        written = await archive_store.archive(
            db, Campaign, [cid], by="casey", reason="old_no_action", press_id=3
        )
    assert written == [cid]


async def _predicate(maker: Maker, cid: int) -> tuple[bool, bool]:
    """``(not_archived, is_archived)`` of one campaign, read in SQL."""
    async with maker() as db:
        live = await db.scalar(
            select(Campaign.id).where(Campaign.id == cid, archive_store.not_archived(Campaign))
        )
        gone = await db.scalar(
            select(Campaign.id).where(Campaign.id == cid, archive_store.is_archived(Campaign))
        )
    return live is not None, gone is not None


async def test_an_archived_campaign_stays_archived_through_a_rebuild_with_no_new_event(
    maker: Maker,
) -> None:
    cid = await _campaign(maker)
    assert await _ids(maker, "exclude") == [cid]
    await _archive(maker, cid)
    assert await _ids(maker, "exclude") == []
    assert await _ids(maker, "only") == [cid]
    async with maker() as db:
        await campaign_svc.rebuild(db)
    assert await _predicate(maker, cid) == (False, True)
    assert await _ids(maker, "exclude") == []
    assert await _ids(maker, "only") == [cid]


async def test_an_archived_campaign_returns_when_last_event_moves_past_the_archive(
    maker: Maker,
) -> None:
    cid = await _campaign(maker)
    await _archive(maker, cid)
    assert await _predicate(maker, cid) == (False, True)
    # The control at the edge: an event at the time of the archive keeps it.
    async with maker() as db:
        row = await db.get(Campaign, cid)
        assert row is not None and row.archived_at is not None
        at = row.archived_at
        await db.execute(update(Campaign).where(Campaign.id == cid).values(last_event=at))
        await db.commit()
    assert await _predicate(maker, cid) == (False, True)
    # One second later is new activity: the campaign is live again, and its
    # archive columns stay as the record of the archive.
    async with maker() as db:
        await db.execute(
            update(Campaign).where(Campaign.id == cid).values(last_event=at + timedelta(seconds=1))
        )
        await db.commit()
    assert await _predicate(maker, cid) == (True, False)
    assert await _ids(maker, "exclude") == [cid]
    assert await _ids(maker, "only") == []
    async with maker() as db:
        row = await db.get(Campaign, cid)
        assert row is not None
        assert row.archived_at == at
        assert archive_store.row_is_archived(row) is False
        assert archive_store.archive_state(row) is None


async def test_a_new_event_through_the_engine_brings_the_campaign_back(maker: Maker) -> None:
    cid = await _campaign(maker)
    await _archive(maker, cid)
    async with maker() as db:
        await seed_run(
            db,
            "alert-p3",
            event_hours_ago=0,
            created_minutes_ago=0,
            report=_escalate("alert-p3"),
        )
        await campaign_svc.rebuild(db)
    assert await _ids(maker, "exclude") == [cid]
    assert await _ids(maker, "only") == []


async def test_a_second_archive_of_a_returned_campaign_writes_it_again(maker: Maker) -> None:
    """A campaign that returned on new activity is live, so a new press archives it."""
    cid = await _campaign(maker)
    await _archive(maker, cid)
    # The archive two hours ago, and an event one hour ago: the campaign returned.
    async with maker() as db:
        row = await db.get(Campaign, cid)
        assert row is not None and row.archived_at is not None
        now = row.archived_at
        await db.execute(
            update(Campaign)
            .where(Campaign.id == cid)
            .values(archived_at=now - timedelta(hours=2), last_event=now - timedelta(hours=1))
        )
        await db.commit()
    assert await _ids(maker, "only") == []
    # A new archive takes the time of now, after the event.
    await _archive(maker, cid)
    assert await _ids(maker, "only") == [cid]
