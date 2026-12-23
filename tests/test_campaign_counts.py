"""One alert count at one time (SD5).

Production, 2026-11-18: a rebuild added six investigations to campaign 2.
Only a GET of the campaign page read the grid, so the Dashboard row and the
Needs you row read the stored count of an older read (1,104) and the page
read the new count (1,118). The refresh loop now reads the grid for each
campaign whose content changed after its last read. When the grid does not
answer, the stored count stays, and each surface that shows it states the
time of the read.

The data is synthetic: placeholder addresses, names and rule names. Each
stored time is relative to now. The grid is a fake.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.api.webui.routes_campaigns import _events_out
from soc_ai.api.webui.routes_meta import NeedsYouItemOut, _campaign_items
from soc_ai.campaigns import refresh, service
from soc_ai.config import Settings
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store.auth import utcnow
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Campaign
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_campaign_facts import RULE_B, seed_run
from tests.test_campaign_service import _built, _Grid, _grid_answer


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    try:
        yield make_sessionmaker(engine)
    finally:
        await engine.dispose()


async def _read(
    maker: async_sessionmaker[AsyncSession], grid: _Grid, settings: Settings, **kw: Any
) -> int:
    async with maker() as db:
        return await service.refresh_behind(db, grid, settings, **kw)  # type: ignore[arg-type]


async def _row(maker: async_sessionmaker[AsyncSession], campaign_id: int) -> service.CampaignRow:
    async with maker() as db:
        (row,) = await service.list_campaigns(db, ids=[campaign_id])
        return row


async def _page_alerts(maker: async_sessionmaker[AsyncSession], campaign_id: int) -> int:
    async with maker() as db:
        view = await service.get_campaign(db, campaign_id)
    assert view is not None
    return view.events.alerts


async def _add_investigation(maker: async_sessionmaker[AsyncSession]) -> None:
    async with maker() as db:
        await seed_run(db, "alert-0009", rule=RULE_B, event_hours_ago=0.5, created_minutes_ago=1)
        await service.rebuild(db)


async def test_a_rebuild_that_adds_an_investigation_refreshes_the_stored_count(
    maker: async_sessionmaker[AsyncSession], settings_kratos: Settings
) -> None:
    campaign_id = await _built(maker)
    # The first read of a new campaign.
    assert await _read(maker, _Grid(_grid_answer(40)), settings_kratos) == 1
    row = await _row(maker, campaign_id)
    assert (row.alerts, row.alerts_behind) == (40, False)
    await _add_investigation(maker)
    # The rebuild changed the content: the stored count can be behind.
    row = await _row(maker, campaign_id)
    assert (row.alerts, row.alerts_behind) == (40, True)
    grid = _Grid(_grid_answer(46))
    assert await _read(maker, grid, settings_kratos) == 1
    assert grid.calls == 1
    row = await _row(maker, campaign_id)
    assert (row.alerts, row.alerts_behind) == (46, False)
    # Every surface states the same count: the row and the page.
    assert await _page_alerts(maker, campaign_id) == row.alerts
    # A campaign with a current read is no candidate: no second read.
    assert await _read(maker, grid, settings_kratos) == 0
    assert grid.calls == 1


async def test_with_the_grid_down_the_stored_count_stays_and_states_its_read(
    maker: async_sessionmaker[AsyncSession], settings_kratos: Settings
) -> None:
    """NEGATIVE CONTROL: the grid is down."""
    campaign_id = await _built(maker)
    await _read(maker, _Grid(_grid_answer(40)), settings_kratos)
    async with maker() as db:
        held = await db.get(Campaign, campaign_id)
        assert held is not None
        read_at = held.events_at
    await _add_investigation(maker)
    broken = _Grid()
    assert await _read(maker, broken, settings_kratos) == 1
    assert broken.calls == 1
    row = await _row(maker, campaign_id)
    assert (row.alerts, row.alerts_behind, row.alerts_at) == (40, True, read_at)
    # The page keeps the same stored count after the failed read, and states it.
    assert await _page_alerts(maker, campaign_id) == 40
    async with maker() as db:
        view = await service.get_campaign(db, campaign_id)
    assert view is not None
    assert _events_out(view.events, built_at=view.built_at).behind is True
    # The Needs you row states the time of the read.
    assert read_at is not None
    (item,) = _campaign_items([row])
    assert f"40 alert events at the grid read of {read_at:%Y-%m-%d %H:%M} UTC." in item.detail
    # The next wake tries again, and a grid that answers clears the mark.
    assert await _read(maker, _Grid(_grid_answer(46)), settings_kratos) == 1
    row = await _row(maker, campaign_id)
    assert (row.alerts, row.alerts_behind) == (46, False)
    (item,) = _campaign_items([row])
    assert "grid read" not in item.detail


async def test_an_ended_campaign_with_stored_events_reads_no_more(
    maker: async_sessionmaker[AsyncSession], settings_kratos: Settings
) -> None:
    """The existing rule holds: the grid forgets old records."""
    campaign_id = await _built(maker)
    await _read(maker, _Grid(_grid_answer(40)), settings_kratos)
    await _add_investigation(maker)
    # The end check reads the horizon after the last activity once (E2). It
    # finds no alert, and it reads no events: the stored count stays.
    grid = _Grid(EsSearchResult(total=0, took_ms=1, aggregations={"last": {"value": None}}))
    later = utcnow() + timedelta(days=30)
    assert await _read(maker, grid, settings_kratos, now=later) == 1
    assert await _read(maker, grid, settings_kratos, now=later + timedelta(hours=1)) == 0
    assert grid.calls == 1
    row = await _row(maker, campaign_id)
    assert (row.alerts, row.alerts_behind) == (40, True)


async def test_the_refresh_loop_step_reads_nothing_with_no_grid(
    maker: async_sessionmaker[AsyncSession], settings_kratos: Settings
) -> None:
    await _built(maker)
    grid = _Grid(_grid_answer(40))
    state = SimpleNamespace(db_sessionmaker=maker, elastic=None, settings=settings_kratos)
    await refresh._refresh_counts(SimpleNamespace(state=state), service)
    assert grid.calls == 0
    state = SimpleNamespace(db_sessionmaker=maker, elastic=grid, settings=settings_kratos)
    await refresh._refresh_counts(SimpleNamespace(state=state), service)
    assert grid.calls == 1


async def test_the_demo_reads_the_counts_once_with_no_reopen_and_no_end_check(
    maker: async_sessionmaker[AsyncSession],
    settings_kratos: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each row of the demo said that its alert count is not known until its page opened."""

    async def _never(*_a: object, **_k: object) -> int:
        raise AssertionError("the demo opens no campaign again and ends none")

    monkeypatch.setattr(service, "reopen_on_activity", _never)
    monkeypatch.setattr(service, "_ending", _never)
    grid = _Grid(_grid_answer(40))
    demo = settings_kratos.model_copy(update={"soc_ai_demo": True})
    app = SimpleNamespace(state=SimpleNamespace(db_sessionmaker=maker, elastic=grid, settings=demo))
    # A wake before the first campaign reads nothing, and the next wake still reads.
    await refresh._refresh_counts(app, service)
    assert grid.calls == 0
    campaign_id = await _built(maker)
    await refresh._refresh_counts(app, service)
    assert grid.calls == 1
    assert (await _row(maker, campaign_id)).alerts == 40
    await _add_investigation(maker)
    await refresh._refresh_counts(app, service)
    assert grid.calls == 1


async def test_a_failed_read_of_the_demo_does_not_end_its_one_read(
    maker: async_sessionmaker[AsyncSession], settings_kratos: Settings
) -> None:
    """The mock grid can start after the first wake, and a failed read raises nothing."""

    class _LateGrid(_Grid):
        async def search(self, *args: Any, **kwargs: Any) -> Any:
            if self.calls == 0:
                self.calls += 1
                raise ConnectionError("the mock grid is not up")
            return await super().search(*args, **kwargs)

    campaign_id = await _built(maker)
    grid = _LateGrid(_grid_answer(40))
    demo = settings_kratos.model_copy(update={"soc_ai_demo": True})
    app = SimpleNamespace(state=SimpleNamespace(db_sessionmaker=maker, elastic=grid, settings=demo))
    await refresh._refresh_counts(app, service)
    assert grid.calls == 1
    assert (await _row(maker, campaign_id)).alerts is None
    # The next wake reads again, and a good read ends the reads.
    await refresh._refresh_counts(app, service)
    assert grid.calls == 2
    assert (await _row(maker, campaign_id)).alerts == 40
    await _add_investigation(maker)
    await refresh._refresh_counts(app, service)
    assert grid.calls == 2


async def test_the_demo_loop_wakes_at_the_start(
    maker: async_sessionmaker[AsyncSession], settings_kratos: Settings
) -> None:
    """No request names the seeded campaigns, and the timer is five minutes."""
    await _built(maker)
    read = asyncio.Event()

    class _Told(_Grid):
        async def search(self, *args: Any, **kwargs: Any) -> Any:
            read.set()
            return await super().search(*args, **kwargs)

    grid = _Told(_grid_answer(40))
    demo = settings_kratos.model_copy(update={"soc_ai_demo": True})
    app = SimpleNamespace(state=SimpleNamespace(db_sessionmaker=maker, elastic=grid, settings=demo))
    task = asyncio.create_task(refresh.refresh_loop(app, idle_s=60, join_s=0))
    try:
        async with asyncio.timeout(10):
            await read.wait()
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def test_the_needs_you_item_states_the_activity_status_of_the_campaign(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    """Round 3, Q4: the Needs you row wears the state chip of the Campaigns list.

    The row wore "True positive" while the list read "Waits". The item names
    the activity status, so the chip states the same state and hover.
    """
    campaign_id = await _built(maker)
    row = await _row(maker, campaign_id)
    (item,) = _campaign_items([row])
    assert item.campaignStatus == row.status == "open"
    (ended,) = _campaign_items([replace(row, status="ended")])
    assert ended.campaignStatus == "ended"
    # NEGATIVE CONTROL: an item of another type names no campaign status.
    lead = NeedsYouItemOut(type="lead", id="1", title="Lead 1", detail="", href="/leads/1")
    assert lead.campaignStatus is None
