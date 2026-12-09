"""``huntDue`` reads the cap and the wake of the campaign hunt loop (lab round, X15).

The campaign page states "soc-ai starts a hunt on this campaign." while
``campaign_hunt.hunt_due`` is true. The loop starts no hunt behind a full
cap, and it reads a change for 24 hours only. A page that states a hunt
behind a full cap states a hunt that can never start: the change leaves the
24 hours before a slot is free. ``hunt_due`` answers with the rule of the
loop, in the order of the loop.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.campaigns import decisions
from soc_ai.hunting import campaign_hunt
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Campaign, Hunt
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_campaign_authorize_api import _do, client
from tests.test_campaign_authorize_api import seed_campaign as seed_api_campaign
from tests.test_campaign_hunt_loop import _change, _set, _start, console, maker
from tests.test_campaign_lead_loop import StoreConsole
from tests.test_campaign_lead_tags import seed_campaign

__all__ = ["client", "console", "maker"]

_LOOP_ON = "soc_ai.api.webui.routes_campaigns._hunt_loop_on"


async def _due(
    maker: async_sessionmaker[AsyncSession], campaign_id: int, now: datetime, *, cap: int = 2
) -> bool:
    async with maker() as db:
        return await campaign_hunt.hunt_due(db, campaign_id, cap=cap, now=now)


def _loop_hunt(hunt_id: str, status: str = "running") -> Hunt:
    """A hunt of the campaign hunt loop for another campaign."""
    return Hunt(
        id=hunt_id, objective="x", starter="campaign", started_by="campaign-hunt", status=status
    )


async def _in_flight(maker: async_sessionmaker[AsyncSession], count: int) -> None:
    async with maker() as db:
        db.add_all(_loop_hunt(f"01HUNTINFLIGHT{n}") for n in range(count))
        await db.commit()


async def _end_hunts(maker: async_sessionmaker[AsyncSession]) -> None:
    async with maker() as db:
        await db.execute(
            update(Hunt).where(Hunt.id.like("01HUNTINFLIGHT%")).values(status="complete")
        )
        await db.commit()


async def _second_campaign(maker: async_sessionmaker[AsyncSession], now: datetime) -> int:
    async with maker() as db:
        row = Campaign(
            status="active",
            seed_run_id="seed-2",
            title="actor-b against web-2",
            bottom_line="b",
            first_event=now,
            last_event=now,
            member_count=1,
            detail={},
            built_at=now,
        )
        db.add(row)
        await db.commit()
        return int(row.id)


async def test_a_full_cap_states_no_hunt_and_the_loop_starts_none(
    maker: async_sessionmaker[AsyncSession], console: StoreConsole
) -> None:
    """Two campaign hunts are in flight, and a reopen frees a change of 23 hours ago.

    The loop starts nothing behind the full cap. The change is 24 hours old
    before the two hunts end, so no hunt starts at all. The page must state
    no hunt at any of these times.
    """
    _run, campaign_id, _leads = await seed_campaign(maker)
    now = utcnow()
    await _in_flight(maker, 2)
    await _set(maker, campaign_id, decision="closed")
    await _change(maker, campaign_id, "party", now - timedelta(hours=23), names=["db-1"])
    await _set(maker, campaign_id, decision=None)

    assert await _start(maker, now, cap=2) == []
    assert await _due(maker, campaign_id, now) is False
    later = now + timedelta(minutes=30)
    assert await _start(maker, later, cap=2) == []
    assert await _due(maker, campaign_id, later) is False
    # The two hunts end after the change is 24 hours old: no hunt starts.
    await _end_hunts(maker)
    after = now + timedelta(minutes=61)
    assert await _due(maker, campaign_id, after) is False
    assert await _start(maker, after, cap=2) == []


async def test_a_free_slot_states_the_hunt_that_the_loop_starts(
    maker: async_sessionmaker[AsyncSession], console: StoreConsole
) -> None:
    # NEGATIVE CONTROL: one hunt in flight leaves one slot of two. The page
    # states the hunt, and the loop starts it.
    _run, campaign_id, _leads = await seed_campaign(maker)
    now = utcnow()
    await _in_flight(maker, 1)
    await _change(maker, campaign_id, "party", now - timedelta(hours=23), names=["db-1"])
    assert await _due(maker, campaign_id, now) is True
    assert await _due(maker, campaign_id, now, cap=1) is False
    assert len(await _start(maker, now, cap=2)) == 1


async def test_the_one_free_slot_goes_to_the_oldest_change(
    maker: async_sessionmaker[AsyncSession], console: StoreConsole
) -> None:
    """Two campaigns have a due change and one slot is free: the order of the loop decides."""
    _run, first, _leads = await seed_campaign(maker)
    now = utcnow()
    second = await _second_campaign(maker, now)
    await _in_flight(maker, 1)
    await _change(maker, first, "stage", now - timedelta(hours=2), to="action")
    await _change(maker, second, "stage", now - timedelta(hours=1), to="action")

    assert await _due(maker, first, now) is True
    assert await _due(maker, second, now) is False
    # NEGATIVE CONTROL: with two free slots the loop starts both, and both pages state it.
    assert await _due(maker, second, now, cap=3) is True
    (hunt_id,) = await _start(maker, now, cap=2)
    async with maker() as db:
        started = await db.get(Hunt, hunt_id)
        assert started is not None and started.campaign_id == first
    # The hunt of the first campaign answers its change, so the next free
    # slot is for the second campaign.
    assert await _due(maker, second, now, cap=3) is True


async def test_a_refused_campaign_takes_no_slot(
    maker: async_sessionmaker[AsyncSession], console: StoreConsole
) -> None:
    # NEGATIVE CONTROL: the loop skips a closed campaign and goes on, so the
    # one free slot is for the next campaign in the order.
    _run, first, _leads = await seed_campaign(maker)
    now = utcnow()
    second = await _second_campaign(maker, now)
    await _in_flight(maker, 1)
    await _change(maker, first, "stage", now - timedelta(hours=2), to="action")
    await _change(maker, second, "stage", now - timedelta(hours=1), to="action")
    await _set(maker, first, decision="closed")

    assert await _due(maker, first, now) is False
    assert await _due(maker, second, now) is True
    (hunt_id,) = await _start(maker, now, cap=2)
    async with maker() as db:
        started = await db.get(Hunt, hunt_id)
        assert started is not None and started.campaign_id == second


async def test_a_change_that_leaves_the_24_hours_before_the_next_wake_states_no_hunt(
    maker: async_sessionmaker[AsyncSession], console: StoreConsole
) -> None:
    """The loop wakes each 60 seconds, and a wake after the 24 hours starts no hunt."""
    _run, campaign_id, _leads = await seed_campaign(maker)
    now = utcnow()
    age = campaign_hunt.CHANGE_HORIZON - timedelta(seconds=30)
    await _change(maker, campaign_id, "party", now - age, names=["db-1"])
    assert await _due(maker, campaign_id, now) is False
    # The next wake can be 60 seconds from now. The loop starts nothing then.
    assert await _start(maker, now + campaign_hunt.LOOP_WAKE, cap=2) == []


async def test_a_change_inside_the_24_hours_at_the_next_wake_states_the_hunt(
    maker: async_sessionmaker[AsyncSession], console: StoreConsole
) -> None:
    # NEGATIVE CONTROL: the change is inside the 24 hours at the latest next
    # wake, so the page states the hunt and the loop starts it then.
    _run, campaign_id, _leads = await seed_campaign(maker)
    now = utcnow()
    age = campaign_hunt.CHANGE_HORIZON - timedelta(seconds=90)
    await _change(maker, campaign_id, "party", now - age, names=["db-1"])
    assert await _due(maker, campaign_id, now) is True
    assert len(await _start(maker, now + campaign_hunt.LOOP_WAKE, cap=2)) == 1


def test_the_cap_of_the_loop_is_the_setting_and_one_at_least() -> None:
    assert campaign_hunt.loop_cap(SimpleNamespace(lead_auto_hunt_concurrency=3)) == 3
    assert campaign_hunt.loop_cap(SimpleNamespace(lead_auto_hunt_concurrency=0)) == 1
    assert campaign_hunt.loop_cap(SimpleNamespace()) == 2


async def test_the_loop_sleeps_the_wake_and_starts_with_the_cap_that_the_page_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The page and the loop read one wake and one cap: a second value would part them."""
    from soc_ai import main

    sleeps: list[float] = []
    caps: list[int] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) > 1:
            raise asyncio.CancelledError

    async def fake_start(_state: Any, *, cap: int, now: datetime | None = None) -> list[str]:
        caps.append(cap)
        return []

    monkeypatch.setattr(main.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(campaign_hunt, "start_due", fake_start)
    settings = SimpleNamespace(soc_ai_demo=False, lead_auto_hunt=True, lead_auto_hunt_concurrency=3)
    app = SimpleNamespace(state=SimpleNamespace(settings=settings))
    with pytest.raises(asyncio.CancelledError):
        await main._campaign_hunt_loop(app)  # type: ignore[arg-type]
    assert sleeps[0] == campaign_hunt.LOOP_WAKE.total_seconds() == 60
    assert caps == [campaign_hunt.loop_cap(settings)] == [3]


def test_the_page_states_no_hunt_behind_a_full_cap(client: TestClient) -> None:
    """The route gives the cap of the settings to the rule (GET /campaigns/{id})."""
    campaign_id, _web_1, _web_2 = seed_api_campaign(client)
    url = f"/api/v1/campaigns/{campaign_id}"

    def add(hunt: Hunt) -> None:
        async def work(db: Any) -> None:
            db.add(hunt)
            await db.commit()

        _do(client, work)

    async def party(db: Any) -> None:
        db.add(decisions.change(campaign_id, "party", {"names": ["db-1"]}, utcnow()))
        await db.commit()

    _do(client, party)
    assert client.app.state.settings.lead_auto_hunt_concurrency == 2
    with patch(_LOOP_ON, return_value=True):
        add(_loop_hunt("01HUNTINFLIGHT0"))
        # NEGATIVE CONTROL: one hunt in flight leaves a slot, and the page states the hunt.
        assert client.get(url).json()["huntDue"] is True
        add(_loop_hunt("01HUNTINFLIGHT1"))
        assert client.get(url).json()["huntDue"] is False
