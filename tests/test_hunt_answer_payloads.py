"""The answers of the hunts and the campaign of a lead in the API (LH3, LH4).

``CampaignOut.answers`` lists what the hunts that read the campaign found,
newest first, and ``CampaignOut.hunts`` lists those hunts with their answer.
``LeadDetailOut.answers`` lists what the other hunts that read the lead found.
``LeadDetailOut.campaign_context`` names the campaign of the lead and its
decision, and ``authorized`` counts the observations whose investigation
matched an authorization.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.hunting import hunt_answers
from soc_ai.main import create_app
from soc_ai.store.auth import utcnow
from soc_ai.store.models import AuthorizedActivity, Hunt, HuntEvent, Investigation, Lead
from sqlalchemy import update

from tests.test_campaign_lead_payloads import _do, _seed


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            yield test_client


_OBSERVATION = {"title": "No new traffic", "category": "observation", "hosts": ["10.40.50.7"]}


def _scheduled_hunt(client: TestClient, hunt_id: str, campaign_id: int, lead_id: int) -> None:
    async def work(db: Any) -> None:
        now = utcnow()
        db.add(
            Hunt(
                id=hunt_id,
                objective="Hunt the network.",
                kind="scheduled",
                starter="schedule",
                status="complete",
                report={"findings": [_OBSERVATION], "narrative": "Nothing new."},
                findings_count=1,
                created_at=now - timedelta(minutes=30),
                finished_at=now - timedelta(minutes=10),
            )
        )
        await db.flush()
        db.add(
            HuntEvent(
                hunt_id=hunt_id,
                sequence=0,
                kind="hunt_started",
                payload={
                    "objective": "Hunt the network.",
                    "campaign_ids": [campaign_id],
                    "earlier_refs": {"leads": [str(lead_id)]},
                },
            )
        )
        db.add(HuntEvent(hunt_id=hunt_id, sequence=1, kind="done", payload={"partial": False}))
        await db.commit()
        assert await hunt_answers.record(db, hunt_id, now=utcnow()) == 2

    _do(client, work)


def test_the_campaign_and_the_lead_show_the_answer_of_a_hunt_that_read_them(
    client: TestClient,
) -> None:
    seeded = _seed(client)
    campaign_id, lead_id = seeded["campaign"], seeded["own"][0]
    _scheduled_hunt(client, "01HUNTREAD", campaign_id, lead_id)
    detail = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    assert detail["answers"][0] == {
        "huntId": "01HUNTREAD",
        "huntAt": detail["answers"][0]["huntAt"],
        "starter": "schedule",
        "outcome": "no_new_event",
        "findingOrdinal": None,
        "findingTitle": None,
        "findingRunId": None,
        "findingVerdict": None,
        "findingConfidence": None,
        "findingWaits": False,
    }
    # The fold lists the hunt that read the campaign, with its answer.
    hunts = {h["id"]: h for h in detail["hunts"]}
    assert hunts["01HUNTREAD"]["answer"] == "no_new_event"
    lead = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert [(a["hunt_id"], a["outcome"]) for a in lead["answers"]] == [
        ("01HUNTREAD", "no_new_event")
    ]
    assert lead["campaign_context"] == {
        "id": campaign_id,
        "title": lead["campaign_context"]["title"],
        "decision": None,
        "decided_at": None,
        "decided_by": None,
        "closed_with_campaign": False,
        "closed_at": None,
        "closed_by_decision": None,
        "closed_by": None,
        "reopened_at": None,
    }
    # The negative control: a lead that the hunt did not read holds no answer.
    other = client.get(f"/api/v1/hunts/leads/{seeded['other']}").json()
    assert other["answers"] == []
    assert other["campaign_context"] is None


def test_a_lead_that_closed_with_its_campaign_says_so(client: TestClient) -> None:
    seeded = _seed(client)
    campaign_id, lead_id = seeded["campaign"], seeded["own"][0]
    res = client.post(f"/api/v1/campaigns/{campaign_id}/close", json={"reason": "accepted_risk"})
    assert res.status_code == 200, res.text
    lead = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert lead["status"] == "dismissed"
    context = lead["campaign_context"]
    assert (context["id"], context["decision"], context["closed_with_campaign"]) == (
        campaign_id,
        "closed",
        True,
    )
    assert context["decided_at"].endswith("Z")
    assert context["closed_at"].endswith("Z")

    # N4: a lead that joins the decided campaign later closes later. The
    # payload states the time of the close of the lead, apart from the
    # time of the decision.
    async def later(db: Any) -> None:
        when = utcnow() + timedelta(days=2)
        await db.execute(update(Lead).where(Lead.id == lead_id).values(dismissed_at=when))
        await db.commit()

    _do(client, later)
    context = client.get(f"/api/v1/hunts/leads/{lead_id}").json()["campaign_context"]
    assert context["closed_at"] > context["decided_at"]


def test_a_lead_that_closed_with_its_campaign_states_the_reopen(client: TestClient) -> None:
    """W4: the words follow the state of the campaign at read time, and the lead stays closed.

    Lead 73 read "Its campaign is closed" beside the chip "Campaign 2 · Open".
    """
    from soc_ai.campaigns import decisions
    from soc_ai.store.models import Campaign

    seeded = _seed(client)
    campaign_id, lead_id = seeded["campaign"], seeded["own"][0]
    res = client.post(f"/api/v1/campaigns/{campaign_id}/close", json={"reason": "test_over"})
    assert res.status_code == 200, res.text
    context = client.get(f"/api/v1/hunts/leads/{lead_id}").json()["campaign_context"]
    # A negative control: before the reopen the decision in force names its analyst.
    assert (context["closed_by_decision"], context["closed_by"]) == ("closed", "anonymous")
    assert context["reopened_at"] is None

    async def reopen(db: Any) -> None:
        row = await db.get(Campaign, campaign_id)
        db.add(decisions.reopen(row, decisions.CAUSE_ACTIVITY, utcnow() + timedelta(minutes=5)))
        await db.commit()

    _do(client, reopen)
    lead = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert lead["status"] == "dismissed"
    context = lead["campaign_context"]
    assert (context["decision"], context["closed_with_campaign"]) == (None, True)
    assert (context["closed_by_decision"], context["closed_by"]) == ("closed", "anonymous")
    assert context["reopened_at"] > context["closed_at"]


def test_the_lead_counts_its_authorized_observations(client: TestClient) -> None:
    seeded = _seed(client)
    lead_id = seeded["own"][0]

    async def work(db: Any) -> None:
        now = utcnow()
        record = AuthorizedActivity(
            label="The test of the lab",
            sources=[],
            target_address="10.40.50.7",
            rule_names=[],
            rule_class="any",
            starts_at=now - timedelta(days=1),
            expires_at=now + timedelta(days=1),
            created_by="admin",
        )
        db.add(record)
        await db.flush()
        await db.execute(
            update(Investigation)
            .where(Investigation.alert_es_id == "alert-1")
            .values(authorization_id=record.id)
        )
        await db.commit()

    _do(client, work)
    lead = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert lead["authorized"] == [{"label": "The test of the lab", "observations": 1}]
    # The negative control: a lead whose observations match no authorization.
    other = client.get(f"/api/v1/hunts/leads/{seeded['other']}").json()
    assert other["authorized"] == []


# ── The verdict of the finding behind new activity (CB3) ──────────────────


def _threat_hunt(client: TestClient, hunt_id: str, campaign_id: int, *, verdict: str) -> str:
    """A hunt that found new activity on a machine of the campaign, and the
    investigation of its finding with ``verdict``. The answer row is written
    as the hunt wrote it: the outcome and the ordinal, with no verdict."""
    from soc_ai.store.models import HuntAnswer

    from tests.test_campaign_facts import ACTOR, TARGET, seed_run

    finding = {"title": "SSH sessions continue", "category": "threat", "hosts": [ACTOR]}

    async def work(db: Any) -> str:
        now = utcnow()
        db.add(
            Hunt(
                id=hunt_id,
                objective="Hunt the network.",
                kind="scheduled",
                starter="schedule",
                status="complete",
                report={"findings": [finding], "narrative": "New activity."},
                findings_count=1,
                created_at=now - timedelta(minutes=30),
                finished_at=now - timedelta(minutes=10),
            )
        )
        await db.flush()
        run_id = await seed_run(
            db,
            f"{hunt_id}-f0",
            src=ACTOR,
            dst=TARGET,
            verdict=verdict,
            finding=(hunt_id, 0),
            event_hours_ago=0.5,
        )
        await db.execute(
            update(Investigation).where(Investigation.id == run_id).values(confidence=0.62)
        )
        await db.execute(
            update(Hunt)
            .where(Hunt.id == hunt_id)
            .values(finding_investigations={"0": {"state": "ended", "investigation_id": run_id}})
        )
        db.add(
            HuntAnswer(
                hunt_id=hunt_id,
                subject_type=hunt_answers.SUBJECT_CAMPAIGN,
                subject_id=campaign_id,
                outcome=hunt_answers.NEW_ACTIVITY,
                finding_ordinal=0,
                answered_at=now,
            )
        )
        await db.commit()
        return run_id

    out: str = _do(client, work)
    return out


def test_the_answer_of_new_activity_states_the_verdict_of_the_finding(
    client: TestClient,
) -> None:
    seeded = _seed(client)
    campaign_id = seeded["campaign"]
    run_id = _threat_hunt(client, "01HUNTFP", campaign_id, verdict="false_positive")
    (answer,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["answers"]
    assert (answer["outcome"], answer["findingTitle"]) == ("new_activity", "SSH sessions continue")
    assert (answer["findingRunId"], answer["findingVerdict"]) == (run_id, "false_positive")
    assert answer["findingConfidence"] == 0.62
    # A false positive waits on nothing.
    assert answer["findingWaits"] is False


def test_a_true_positive_of_the_finding_that_waits_says_so(client: TestClient) -> None:
    seeded = _seed(client)
    campaign_id = seeded["campaign"]
    run_id = _threat_hunt(client, "01HUNTTP", campaign_id, verdict="true_positive")
    (answer,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["answers"]
    assert (answer["findingRunId"], answer["findingVerdict"]) == (run_id, "true_positive")
    assert answer["findingWaits"] is True

    # The negative control: the analyst decides on the investigation. The
    # true positive then waits on nothing, and the answer reads it at once.
    async def settle(db: Any) -> None:
        await db.execute(
            update(Investigation).where(Investigation.id == run_id).values(verdict="false_positive")
        )
        await db.commit()

    _do(client, settle)
    (answer,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["answers"]
    assert (answer["findingVerdict"], answer["findingWaits"]) == ("false_positive", False)


def test_a_failed_investigation_with_a_verdict_gives_the_answer_its_verdict(
    client: TestClient,
) -> None:
    # The hunt page shows this verdict, so the campaign page states it too.
    campaign_id = _seed(client)["campaign"]
    run_id = _threat_hunt(client, "01HUNTERR", campaign_id, verdict="true_positive")

    async def failed(db: Any) -> None:
        await db.execute(
            update(Investigation).where(Investigation.id == run_id).values(status="error")
        )
        await db.commit()

    _do(client, failed)
    (answer,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["answers"]
    assert (answer["findingRunId"], answer["findingVerdict"]) == (run_id, "true_positive")
    # The rule of Needs you is unchanged: only a complete one waits.
    assert answer["findingWaits"] is False


def test_a_finding_with_no_investigation_has_no_verdict(client: TestClient) -> None:
    seeded = _seed(client)
    campaign_id = seeded["campaign"]
    run_id = _threat_hunt(client, "01HUNTRUN", campaign_id, verdict="true_positive")

    async def running(db: Any) -> None:
        await db.execute(
            update(Investigation)
            .where(Investigation.id == run_id)
            .values(status="running", verdict=None, confidence=None)
        )
        await db.commit()

    _do(client, running)
    (answer,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["answers"]
    assert answer["findingRunId"] == run_id
    assert (answer["findingVerdict"], answer["findingConfidence"]) == (None, None)
    assert answer["findingWaits"] is False


def _hunt_that_names(client: TestClient, hunt_id: str, campaign_id: int, run_id: str) -> None:
    """A hunt of new activity on the campaign, with ``run_id`` as the investigation
    of its finding."""
    from soc_ai.store.models import HuntAnswer

    async def work(db: Any) -> None:
        now = utcnow()
        finding = {"title": "SSH sessions continue", "category": "threat", "hosts": ["web-2"]}
        db.add(
            Hunt(
                id=hunt_id,
                objective="Hunt the network.",
                kind="scheduled",
                starter="schedule",
                status="complete",
                report={"findings": [finding], "narrative": "New activity."},
                findings_count=1,
                created_at=now - timedelta(minutes=30),
                finished_at=now - timedelta(minutes=10),
                finding_investigations={"0": {"state": "ended", "investigation_id": run_id}},
            )
        )
        await db.flush()
        db.add(
            HuntAnswer(
                hunt_id=hunt_id,
                subject_type=hunt_answers.SUBJECT_CAMPAIGN,
                subject_id=campaign_id,
                outcome=hunt_answers.NEW_ACTIVITY,
                finding_ordinal=0,
                answered_at=now,
            )
        )
        await db.commit()

    _do(client, work)


def test_a_finding_investigation_that_the_campaign_holds_waits_on_nothing(
    client: TestClient,
) -> None:
    """The campaign waits in the place of its member, as Needs you states it.

    The page read "It waits on you." for a member, and the page of that
    investigation read "Nothing waits on you."
    """
    from tests.test_campaign_authorization_needs_you import _seed as _seed_two_targets

    campaign_id, _inside, outside = _seed_two_targets(client)
    _hunt_that_names(client, "01HUNTHELD", campaign_id, outside)
    (answer,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["answers"]
    assert (answer["findingRunId"], answer["findingVerdict"]) == (outside, "true_positive")
    assert answer["findingWaits"] is False
    items = {i["id"] for i in client.get("/api/v1/needs-you/items").json()["items"]}
    assert outside not in items


def test_a_finding_investigation_beyond_the_authorization_waits(client: TestClient) -> None:
    from tests.test_campaign_authorization_needs_you import _authorize
    from tests.test_campaign_authorization_needs_you import _seed as _seed_two_targets

    campaign_id, _inside, outside = _seed_two_targets(client)
    _hunt_that_names(client, "01HUNTBEYOND", campaign_id, outside)
    assert _authorize(client, campaign_id).status_code == 200
    (answer,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["answers"]
    assert (answer["findingRunId"], answer["findingVerdict"]) == (outside, "true_positive")
    assert answer["findingWaits"] is True
    items = {i["id"] for i in client.get("/api/v1/needs-you/items").json()["items"]}
    assert outside in items
