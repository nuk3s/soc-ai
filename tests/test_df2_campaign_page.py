"""The note of a reopen, the reason of a revoke and the changes of a campaign (dogfood 2).

CI2-04: the note of "Open again" was stored and no page stated it. CI2-05:
the reopen of a revoke named no person and no reason. CI2-07: a lower stage
left no change, and the change of an authorization held no expiry.

The data is synthetic: placeholder names, and each stored time is relative
to now. No test calls a real grid.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_campaigns
from soc_ai.campaigns import case_comments, decisions, service, since_decision
from soc_ai.config import Settings
from soc_ai.hunting import campaign_hunt
from soc_ai.store.auth import utcnow
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Campaign, CampaignChange, Investigation
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_campaign_authorize_api import _authorize, client, seed_campaign  # noqa: F401
from tests.test_campaign_facts import seed_hosts, seed_run
from tests.test_campaign_since_decision_api import _since


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    try:
        yield make_sessionmaker(engine)
    finally:
        await engine.dispose()


async def _campaign(maker: async_sessionmaker[AsyncSession], **last: Any) -> int:
    """One campaign of three alert investigations. ``last`` sets the third one."""
    async with maker() as db:
        await seed_hosts(db)
        for n in (1, 2, 3):
            over = last if n == 3 else {}
            await seed_run(db, f"alert-000{n}", event_hours_ago=4 - n, **over)
        await service.rebuild(db)
        return int((await db.scalars(select(Campaign.id))).one())


async def _decide(maker: async_sessionmaker[AsyncSession], campaign_id: int, decision: str) -> None:
    async with maker() as db:
        row = await db.get(Campaign, campaign_id)
        assert row is not None
        row.decision = decision
        row.close_reason = "test_over" if decision == "closed" else None
        row.decided_by = "casey"
        row.decided_at = utcnow() - timedelta(minutes=5)
        row.decision_basis = await decisions.basis_for(db, row)
        await db.commit()


async def _details(maker: async_sessionmaker[AsyncSession], type_: str) -> list[dict[str, Any]]:
    async with maker() as db:
        rows = await db.scalars(
            select(CampaignChange.detail)
            .where(CampaignChange.type == type_)
            .order_by(CampaignChange.id)
        )
        return [dict(d) for d in rows.all()]


# ── CI2-04 and CI2-05: the note and the reason ─────────────────────────────


@pytest.mark.parametrize(
    ("over", "words"),
    [
        (
            {"cause": "analyst", "reopened_by": "morgan", "reopened_note": "New traffic."},
            "Opened again on 2026-11-18 13:02 UTC by morgan. Note of morgan: New traffic.",
        ),
        (
            {"cause": "analyst", "reopened_by": "morgan", "reopened_note": "Is it over?"},
            "Opened again on 2026-11-18 13:02 UTC by morgan. Note of morgan: Is it over?",
        ),
        (
            {"cause": "revoked", "reopened_by": "admin", "reopened_note": "The test ended early"},
            "Opened again on 2026-11-18 13:02 UTC. admin revoked the authorization. "
            "Reason: The test ended early.",
        ),
        # A negative control: a change of an earlier release holds no note.
        (
            {"cause": "analyst", "reopened_by": "morgan"},
            "Opened again on 2026-11-18 13:02 UTC by morgan.",
        ),
        (
            {"cause": "revoked"},
            "Opened again on 2026-11-18 13:02 UTC. An analyst revoked the authorization.",
        ),
    ],
)
def test_the_reopen_states_the_person_and_the_note(over: dict[str, Any], words: str) -> None:
    since = _since(**over)
    assert since_decision.reopened_sentence(since) == words
    assert since_decision.why(since).startswith(f"{words} casey closed it on 2026-11-15")


async def test_the_payload_holds_the_note_of_open_again(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    campaign_id = await _campaign(maker)
    await _decide(maker, campaign_id, "closed")
    async with maker() as db:
        row = await db.get(Campaign, campaign_id)
        assert row is not None
        decisions.write_reopen(db, row, by="morgan", note="New traffic.", now=utcnow())
        await db.commit()
        out = routes_campaigns.since_out(await since_decision.since_decision(db, row))
    assert out is not None
    assert (out.reopenedBy, out.reopenedNote) == ("morgan", "New traffic.")


async def test_the_payload_holds_the_reason_of_a_revoke(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    campaign_id = await _campaign(maker)
    await _decide(maker, campaign_id, "authorized")
    async with maker() as db:
        row = await db.get(Campaign, campaign_id)
        assert row is not None
        decisions.write_revoked(
            db, row, by="admin", reason="The test ended early.", now=utcnow(), label="Backup test"
        )
        await db.commit()
        out = routes_campaigns.since_out(await since_decision.since_decision(db, row))
    assert out is not None
    assert (out.cause, out.reopenedBy) == ("revoked", "admin")
    assert out.reopenedNote == "The test ended early."


@pytest.mark.parametrize(
    "path", ["campaigns/{c}/revoke-authorization", "authorized-activity/{a}/revoke"]
)
def test_each_revoke_route_keeps_the_reason_for_the_page(client: TestClient, path: str) -> None:  # noqa: F811
    campaign_id, _web_1, _web_2 = seed_campaign(client)
    held = _authorize(client, campaign_id).json()["authorization"]["id"]
    res = client.post(
        "/api/v1/" + path.format(c=campaign_id, a=held), json={"reason": " The test ended early. "}
    )
    assert res.status_code == 200, res.text
    page = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    assert page["sinceDecision"]["reopenedNote"] == "The test ended early."
    assert page["changes"][0]["detail"]["reason"] == "The test ended early."


# ── CI2-07: a lower stage and the facts of an authorization ────────────────


async def _lower(maker: async_sessionmaker[AsyncSession]) -> None:
    """An analyst sets the investigation that proves Access to false positive."""
    async with maker() as db:
        inv = await db.scalar(
            select(Investigation).where(Investigation.alert_es_id == "alert-0003")
        )
        assert inv is not None
        inv.verdict = "false_positive"
        await db.commit()
        await service.rebuild(db)


async def test_a_lower_stage_writes_one_change_with_its_own_type(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    await _campaign(maker, report={"stage": "access"})
    await _lower(maker)
    assert await _details(maker, "stage_lowered") == [{"from": "access", "to": "attempt"}]
    assert await _details(maker, "stage") == []
    # A negative control: a rebuild with the same stage writes no second change.
    async with maker() as db:
        await seed_run(db, "alert-0004", event_hours_ago=0.5)
        await service.rebuild(db)
    assert len(await _details(maker, "stage_lowered")) == 1


async def test_a_lower_stage_keeps_the_close(maker: async_sessionmaker[AsyncSession]) -> None:
    campaign_id = await _campaign(maker, report={"stage": "access"})
    await _decide(maker, campaign_id, "closed")
    await _lower(maker)
    async with maker() as db:
        row = await db.get(Campaign, campaign_id)
        assert row is not None
        assert (row.stage, row.decision) == ("attempt", "closed")
    assert await _details(maker, "reopened") == []


def test_a_lower_stage_starts_no_hunt_and_no_case_comment() -> None:
    lowered = decisions.CHANGE_STAGE_LOWERED
    assert lowered in decisions.CHANGE_TYPES
    assert lowered not in campaign_hunt.TRIGGERS
    assert lowered not in case_comments.COMMENT_FOR


@pytest.mark.parametrize(
    ("now", "words"),
    [
        ("attempt", "The stage went from Access to Attempt."),
        ("access", "The stage did not change."),
    ],
)
def test_the_stage_sentence_states_a_fall(now: str, words: str) -> None:
    assert since_decision.stage_sentence(_since(stage_before="access", stage_now=now)) == words


async def test_an_authorization_stores_its_label_and_its_expiry(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    campaign_id = await _campaign(maker)
    async with maker() as db:
        row = await db.get(Campaign, campaign_id)
        assert row is not None
        decisions.write_authorize(
            db,
            row,
            authorization_id=1,
            label="Backup test",
            by="admin",
            basis={},
            now=utcnow(),
            expires_at=datetime(2027, 1, 26, 8, 8),
        )
        await db.commit()
    (detail,) = await _details(maker, "decided")
    assert detail["label"] == "Backup test"
    # The console reads a time with no zone as local time, so the zone is in the text.
    assert detail["expiresAt"] == "2027-01-26T08:08:00+00:00"
