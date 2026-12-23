"""An archived record returns on new activity (decision 22 of the bulk plan).

Two paths that the read predicate alone did not cover:

- A campaign gets a new member after the archive whose event is older than
  the archive. The verdict of the alert landed late, or a hunt finding cites
  older documents. The campaign holds the new investigation, so the
  investigation has no item of its own. The campaign must return, or the
  true positive is in no queue.
- A lead gets a fresh sighting of an observation that it holds already. The
  store counts the sighting on the row and attaches no new row, so the
  join of the lead never runs. The lead must return.

Each case has a control: a rebuild with no new member keeps the campaign
archived, and a repeat over the same documents keeps the lead archived.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import Settings
from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
from soc_ai.hunting.weight import Kind
from soc_ai.store import archive as archive_store
from soc_ai.store.models import Campaign, CampaignMember, Lead
from sqlalchemy import select

from tests.test_campaign_facts import seed_hosts, seed_run
from tests.test_campaign_needs_you import _do, _escalate, _items, _needs_you
from tests.test_campaign_needs_you import client as campaign_client  # noqa: F401 - fixture
from tests.test_leads_store import _HOST, _NOW, _THRESHOLD, _db, _lead


def _campaign_state(client: TestClient, campaign_id: int) -> tuple[Any, list[str]]:
    async def read(db: Any) -> tuple[Any, list[str]]:
        row = await db.get(Campaign, campaign_id)
        members = await db.scalars(
            select(CampaignMember.run_id).where(CampaignMember.campaign_id == campaign_id)
        )
        return row.archived_at, sorted(members.all())

    found: tuple[Any, list[str]] = _do(client, read)
    return found


def _rebuild(client: TestClient) -> None:
    async def work(db: Any) -> None:
        await campaign_svc.rebuild(db)

    _do(client, work)


def test_a_late_verdict_that_joins_an_archived_campaign_brings_it_back(
    campaign_client: TestClient,  # noqa: F811 - fixture
) -> None:
    client = campaign_client

    async def first(db: Any) -> None:
        await seed_hosts(db)
        await seed_run(db, "alert-h1", event_hours_ago=5, report=_escalate("alert-h1"))
        await seed_run(db, "alert-h2", event_hours_ago=4, report=_escalate("alert-h2"))

    _do(client, first)
    _rebuild(client)
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    cid = int(row["id"])
    assert _needs_you(client)["campaigns"] == 1

    async def archive(db: Any) -> None:
        assert await archive_store.archive(
            db, Campaign, [cid], by="casey", reason="old_no_action", press_id=1
        ) == [cid]

    _do(client, archive)
    assert _needs_you(client)["campaigns"] == 0
    # The control: a rebuild with no new member keeps the archive.
    _rebuild(client)
    archived_at, before = _campaign_state(client, cid)
    assert archived_at is not None
    assert _needs_you(client)["campaigns"] == 0

    # The alert fired 30 minutes before the archive. Its verdict lands after it.
    async def late(db: Any) -> str:
        return await seed_run(
            db, "alert-h3", event_hours_ago=0.5, created_minutes_ago=0, report=_escalate("alert-h3")
        )

    late_id = _do(client, late)
    _rebuild(client)
    archived_at, members = _campaign_state(client, cid)
    assert late_id in members
    assert late_id not in before
    assert archived_at is None
    body = _needs_you(client)
    assert body["campaigns"] == 1
    assert [i.get("id") for i in _items(client)["items"] if i.get("type") == "campaign"] == [
        str(cid)
    ]
    assert [r["id"] for r in client.get("/api/v1/campaigns").json()["rows"]] == [cid]


@pytest.mark.asyncio
async def test_a_fresh_sighting_of_an_observation_brings_its_archived_lead_back(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        lead = await _lead(db)
        lead_id = int(lead.id)
    async with maker() as db:
        assert await archive_store.archive(
            db, Lead, [lead_id], by="casey", reason="old_no_action", press_id=1
        ) == [lead_id]

    async def sighting(sample_ids: list[str], at: Any) -> None:
        async with maker() as db:
            row = await record_observation(
                db,
                entity_kind=_HOST[0],
                entity_key=_HOST[1],
                kind=Kind.NOVEL_DESTINATION,
                spec_id="s",
                fingerprint=content_fingerprint("peers_out", "203.0.113.9"),
                summary="new outbound peer for this host: 203.0.113.9",
                evidence={"sample_ids": sample_ids},
                now=at,
            )
            assert row.lead_id == lead_id
            await form_leads(db, entity_keys=[_HOST], now=at, threshold=_THRESHOLD)

    async def archived() -> bool:
        async with maker() as db:
            row = await db.get(Lead, lead_id)
            assert row is not None
            return row.archived_at is not None

    # The control: a repeat over the same documents is no new sighting.
    await sighting(["d1"], _NOW + timedelta(hours=1))
    assert await archived()
    # A new document is a fresh sighting: the lead returns.
    await sighting(["d2", "d3"], _NOW + timedelta(hours=6))
    assert not await archived()
    async with maker() as db:
        row = await db.get(Lead, lead_id)
        assert row is not None
        assert (row.archived_by, row.archive_reason, row.archive_press_id) == (None, None, None)
    await engine.dispose()
