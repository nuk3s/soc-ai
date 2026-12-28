"""The Needs you row of a reopened lead states the reopen and the earlier hunt (P1).

The walk of production of 2026-11-23 found the row of lead 12 reading "No
hunt read the lead, and the lead has no decision." and "Waits for 50 days".
The lead page and the Leads tab read "Reopened" and "The earlier lead hunt
ran 50 days ago and found no threat". The reopen of soc-ai clears
``hunt_id``, and the row read the hunt from ``hunt_id`` only. The row also
counted the wait from the day the lead formed.

The row now states the reopen and the answer of the earlier lead hunt in the
words of the Leads tab, and the wait counts from the reopen. The reopen rule
does not change: these tests drive the real rule and read what it leaves.

The data is synthetic: documentation addresses and invented names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui.needs_you_facts import UntriagedGroups
from soc_ai.config import Settings
from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
from soc_ai.hunting.weight import Kind
from soc_ai.main import create_app
from soc_ai.store import leads as leads_store
from soc_ai.store.models import Hunt, Lead
from soc_ai.webui.alerts_query import GroupPage

from tests.test_leads import _clean_hunt_closed

_HOST = ("host", "198.51.100.21")
_NO_GROUPS = "soc_ai.webui.alerts_query.fetch_groups"
_GROUPS = "soc_ai.api.webui.routes_alerts.untriaged_group_count"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            # With auto-hunt on, a lead that soc-ai reopened waits on the loop
            # and is no item. Production runs with the loop off.
            test_client.app.state.settings = test_client.app.state.settings.model_copy(
                update={"lead_auto_hunt": False}
            )
            yield test_client


async def _observe(db: Any, kind: Kind, member: str, *, now: datetime) -> None:
    await record_observation(
        db,
        entity_kind=_HOST[0],
        entity_key=_HOST[1],
        kind=kind,
        spec_id="s",
        fingerprint=content_fingerprint("dim", member),
        summary=f"{kind.value}: {member}",
        now=now,
    )


def _reopened_by_soc_ai(
    client: TestClient, *, hunt_days_ago: int, outcome_report: dict[str, Any] | None = None
) -> tuple[int, datetime, datetime]:
    """A lead that a clean hunt closed, and that soc-ai reopened 1 day ago.

    Returns the lead id, the time the lead formed and the time of the reopen.
    """
    now = datetime.now(UTC)
    formed_at = now - timedelta(days=hunt_days_ago, hours=1)
    reopen_at = now - timedelta(days=1)

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            await _observe(db, Kind.NOVEL_DESTINATION, "203.0.113.10", now=formed_at)
            await _observe(db, Kind.RARE_FOR_PEERS, "exampletool.exe", now=formed_at)
            await _observe(db, Kind.OFF_HOURS, "03:14", now=formed_at)
            first = await form_leads(db, entity_keys=[_HOST], now=formed_at)
            lead_id = first.formed[0]
            # The close stays inside the reopen horizon of the rule.
            await _clean_hunt_closed(db, lead_id, at=now - timedelta(days=3))
            hunt = await db.get(Hunt, "01HUNTCLEAN")
            assert hunt is not None
            hunt.created_at = (now - timedelta(days=hunt_days_ago)).replace(tzinfo=None)
            if outcome_report is not None:
                hunt.report = outcome_report
            await db.commit()
            await _observe(db, Kind.NOVEL_PROCESS, "examplehelper.exe", now=reopen_at)
            await form_leads(db, entity_keys=[_HOST], now=reopen_at)
            lead = await db.get(Lead, lead_id)
            assert lead is not None
            # The rule of soc-ai is unchanged: the lead is open and holds no hunt.
            assert (lead.status, lead.hunt_id) == ("open", None)
            return int(lead.id)

    return asyncio.run(go()), formed_at, reopen_at


def _item(client: TestClient, lead_id: int) -> dict[str, Any]:
    with (
        patch(_NO_GROUPS, AsyncMock(return_value=GroupPage([], 0))),
        patch(_GROUPS, AsyncMock(return_value=UntriagedGroups(0))),
    ):
        res = client.get("/api/v1/needs-you/items")
    assert res.status_code == 200, res.text
    items = {item["id"]: item for item in res.json()["items"]}
    return items[str(lead_id)]


def _moment(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def test_the_row_of_a_reopened_lead_states_the_reopen_and_the_earlier_hunt(
    client: TestClient,
) -> None:
    lead_id, formed_at, reopen_at = _reopened_by_soc_ai(client, hunt_days_ago=20)
    item = _item(client, lead_id)
    assert item["why"] == (
        "Reopened. No hunt read the lead since the reopen, and the lead has no decision. "
        "The earlier lead hunt ran 20 days ago and found no threat."
    )
    assert item["why"] != ny_facts.LEAD_NOT_HUNTED_WHY
    # The wait counts from the reopen, not from the day the lead formed.
    since = _moment(item["since"])
    assert abs(since - reopen_at) < timedelta(minutes=1)
    assert since - formed_at > timedelta(days=18)
    # No hunt read the lead since the reopen: the action is the hunt.
    assert item["action"]["label"] == ny_facts.LEAD_HUNT_ACTION.label
    # The Leads tab reads the same reopen and the same earlier hunt.
    row = next(r for r in client.get("/api/v1/leads?status=all").json() if r["id"] == lead_id)
    assert row["reopened"] is True
    assert row["newest_hunt"]["id"] == "01HUNTCLEAN"


def test_an_earlier_hunt_that_found_a_threat_reads_its_threat(client: TestClient) -> None:
    threat = {
        "findings": [
            {
                "category": "threat",
                "title": "Beacon to an external address",
                "detail": "A host of the test calls 203.0.113.10 each minute.",
            }
        ],
        "narrative": "n",
    }
    lead_id, _formed, _reopen = _reopened_by_soc_ai(client, hunt_days_ago=5, outcome_report=threat)
    why = _item(client, lead_id)["why"]
    assert why.endswith("The earlier lead hunt ran 5 days ago and found a threat.")
    # The newest hunt states the threat. No second sentence repeats it.
    assert "An earlier hunt found a threat" not in why


# ── Negative controls ───────────────────────────────────────────────────────


def _open_lead(client: TestClient, *, formed_days_ago: int) -> tuple[int, datetime]:
    formed_at = datetime.now(UTC) - timedelta(days=formed_days_ago)

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            lead = Lead(
                status="open",
                entities_json=[["host", "192.0.2.40"]],
                kinds_json=["catalog_match"],
                shadow=False,
                formed_at=formed_at.replace(tzinfo=None),
            )
            db.add(lead)
            await db.commit()
            return int(lead.id)

    return asyncio.run(go()), formed_at


def test_a_lead_that_no_hunt_ever_read_keeps_its_sentence_and_its_age(
    client: TestClient,
) -> None:
    lead_id, formed_at = _open_lead(client, formed_days_ago=6)
    item = _item(client, lead_id)
    assert item["why"] == ny_facts.LEAD_NOT_HUNTED_WHY
    assert abs(_moment(item["since"]) - formed_at) < timedelta(minutes=1)


def test_a_reopen_with_no_hunt_on_record_names_no_hunt(client: TestClient) -> None:
    """An analyst reopens a lead that no hunt read. The row claims no earlier hunt.

    The wait counts from the reopen: the lead waited on nothing while it was
    closed.
    """
    lead_id, formed_at = _open_lead(client, formed_days_ago=9)
    reopen_at = datetime.now(UTC) - timedelta(hours=5)

    async def close_and_reopen() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await leads_store.dismiss(
                db,
                lead_id,
                reason="benign_repeat",
                note=None,
                by="alice",
                now=reopen_at - timedelta(days=2),
            )
            await leads_store.reopen(db, lead_id, "alice", now=reopen_at)

    asyncio.run(close_and_reopen())
    item = _item(client, lead_id)
    assert item["why"] == ny_facts.LEAD_NOT_HUNTED_WHY
    assert "earlier lead hunt" not in item["why"]
    assert abs(_moment(item["since"]) - reopen_at) < timedelta(minutes=1)
    assert _moment(item["since"]) - formed_at > timedelta(days=8)


@pytest.mark.parametrize(
    ("status", "outcome", "days", "words"),
    [
        ("complete", "clean", 49, "The earlier lead hunt ran 49 days ago and found no threat."),
        ("complete", "threats", 2, "The earlier lead hunt ran 2 days ago and found a threat."),
        (
            "complete",
            "no_threat_confirmed",
            1,
            "The earlier lead hunt ran 1 day ago and confirmed no threat.",
        ),
        (
            "complete",
            "not_confirmed",
            3,
            "The earlier lead hunt ran 3 days ago and did not confirm a threat.",
        ),
        (
            "complete",
            "suspicious",
            2,
            "The earlier lead hunt ran 2 days ago and found the activity suspicious.",
        ),
        (
            "complete",
            "gap",
            4,
            "The earlier lead hunt ran 4 days ago and found no threat, with a visibility gap.",
        ),
        ("error", "failed", 49, "The earlier lead hunt of 49 days ago could not run."),
        ("complete", "", 7, "The earlier lead hunt ran 7 days ago."),
        (
            "investigating",
            "investigating",
            0,
            "The earlier lead hunt investigates its findings now.",
        ),
        ("running", "", 0, "The earlier lead hunt runs now."),
    ],
)
def test_the_earlier_hunt_reads_the_words_of_the_leads_tab(
    status: str, outcome: str, days: int, words: str
) -> None:
    """The words of huntOnRecordWords in frontend/src/lib/leadWords.ts."""
    now = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
    started = (now - timedelta(days=days, minutes=30)).isoformat()
    assert ny_facts.earlier_hunt_sentence(status, outcome, started, now=now) == words


# ── A reopen by an analyst (walk of the range 2026-11-23, F2) ───────────────
#
# The Reopen of an analyst keeps ``hunt_id``. The row of lead 2 read "The hunt
# of the lead ended, and the lead has no decision." and named neither the
# reopen nor the "No answer" of the earlier lead hunt.

_NO_ANSWER_NARRATIVE = (
    "I cannot determine whether 192.0.2.40 is malicious. The grid holds no flow of the host."
)


def _hunt_row(lead_id: int, hunt_id: str, *, started: datetime, report: dict[str, Any]) -> Hunt:
    return Hunt(
        id=hunt_id,
        objective="o",
        objective_hash="x",
        started_by="alice",
        kind="lead",
        starter="lead",
        status="complete",
        lead_id=lead_id,
        report=report,
        narrative=str(report.get("narrative") or ""),
        created_at=started.replace(tzinfo=None),
        finished_at=(started + timedelta(minutes=3)).replace(tzinfo=None),
    )


def _reopened_by_analyst(client: TestClient, *, hunt_days_ago: int) -> tuple[int, datetime]:
    """A lead whose hunt gave no answer, that an analyst dismissed and reopened.

    Returns the lead id and the time of the reopen.
    """
    lead_id, _formed = _open_lead(client, formed_days_ago=hunt_days_ago + 1)
    now = datetime.now(UTC)
    reopen_at = now - timedelta(hours=2)

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            report = {"findings": [], "narrative": _NO_ANSWER_NARRATIVE}
            started = now - timedelta(days=hunt_days_ago)
            hunt = _hunt_row(lead_id, "01HUNTNOANSWER", started=started, report=report)
            db.add(hunt)
            await db.commit()
            await leads_store.mark_hunting(db, lead_id, hunt_id=hunt.id)
            assert await leads_store.settle_after_hunt(db, hunt) == "waits"
            await leads_store.dismiss(
                db,
                lead_id,
                reason="benign_repeat",
                note=None,
                by="alice",
                now=reopen_at - timedelta(days=1),
            )
            await leads_store.reopen(db, lead_id, "alice", now=reopen_at)
            lead = await db.get(Lead, lead_id)
            assert lead is not None
            # The Reopen of an analyst keeps the hunt of the lead.
            assert (lead.status, lead.hunt_id) == ("open", "01HUNTNOANSWER")

    asyncio.run(go())
    return lead_id, reopen_at


def test_the_row_of_a_lead_an_analyst_reopened_states_the_reopen_and_the_earlier_answer(
    client: TestClient,
) -> None:
    lead_id, reopen_at = _reopened_by_analyst(client, hunt_days_ago=50)
    item = _item(client, lead_id)
    assert item["why"] == (
        "Reopened. No hunt read the lead since the reopen, and the lead has no decision. "
        "The earlier lead hunt ran 50 days ago and gave no answer."
    )
    assert abs(_moment(item["since"]) - reopen_at) < timedelta(minutes=1)
    # The lead names its hunt: the analyst decides on it.
    assert item["action"]["label"] == ny_facts.LEAD_DECIDE_ACTION.label


def _hunt_after_reopen(
    client: TestClient, lead_id: int, *, started: datetime, report: dict[str, Any]
) -> datetime:
    """Hunt again on a reopened lead. The hunt lands and the lead waits.

    Returns the end of the hunt.
    """

    async def go() -> datetime:
        async with client.app.state.db_sessionmaker() as db:
            hunt = _hunt_row(lead_id, "01HUNTAFTERREOPEN", started=started, report=report)
            db.add(hunt)
            await db.commit()
            await leads_store.mark_hunting(db, lead_id, hunt_id=hunt.id)
            # The settle rule leaves a lead that an analyst reopened to the analyst.
            assert await leads_store.settle_after_hunt(db, hunt) == "waits"
            assert hunt.finished_at is not None
            return hunt.finished_at.replace(tzinfo=UTC)

    return asyncio.run(go())


def test_a_hunt_after_the_reopen_states_that_hunt_and_no_reopen(client: TestClient) -> None:
    lead_id, reopen_at = _reopened_by_analyst(client, hunt_days_ago=50)
    ended = _hunt_after_reopen(
        client,
        lead_id,
        started=datetime.now(UTC) - timedelta(minutes=20),
        report={"findings": [], "narrative": "No malicious indication is found for 192.0.2.40."},
    )
    item = _item(client, lead_id)
    assert item["why"] == (
        "The hunt of the lead ended, and the lead has no decision. "
        "The newest lead hunt ran 20 minutes ago and found no threat."
    )
    assert "Reopened" not in item["why"]
    assert "earlier lead hunt" not in item["why"]
    # The wait counts from the end of the hunt that ran after the reopen.
    since = _moment(item["since"])
    assert abs(since - ended) < timedelta(minutes=1)
    assert since - reopen_at > timedelta(hours=1)


def test_a_hunt_after_a_reopen_by_soc_ai_states_that_hunt(client: TestClient) -> None:
    """The class covers both hands: soc-ai reopens, a hunt lands, the lead waits."""
    lead_id, _formed, reopen_at = _reopened_by_soc_ai(client, hunt_days_ago=20)
    gap = {
        "findings": [
            {
                "category": "visibility_gap",
                "title": "No flow data for the host",
                "detail": "The grid holds no connection record of 198.51.100.21.",
            }
        ],
        "narrative": "The hunt saw no flow of the host.",
    }
    ended = _hunt_after_reopen(
        client, lead_id, started=reopen_at + timedelta(minutes=30), report=gap
    )
    item = _item(client, lead_id)
    assert item["why"].startswith(ny_facts.LEAD_HUNTED_WHY)
    assert item["why"].endswith("and gave no answer.")
    assert "Reopened" not in item["why"]
    assert abs(_moment(item["since"]) - ended) < timedelta(minutes=1)


def test_a_hunted_lead_that_no_one_reopened_keeps_its_sentence_and_its_age(
    client: TestClient,
) -> None:
    """Negative control: a lead whose hunt waits with no reopen takes no new words."""
    lead_id, formed_at = _open_lead(client, formed_days_ago=4)

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            report = {"findings": [], "narrative": _NO_ANSWER_NARRATIVE}
            hunt = _hunt_row(
                lead_id, "01HUNTNOREOPEN", started=formed_at + timedelta(hours=1), report=report
            )
            db.add(hunt)
            await db.commit()
            await leads_store.mark_hunting(db, lead_id, hunt_id=hunt.id)
            assert await leads_store.settle_after_hunt(db, hunt) == "waits"

    asyncio.run(go())
    item = _item(client, lead_id)
    assert item["why"] == ny_facts.LEAD_HUNTED_WHY
    assert abs(_moment(item["since"]) - formed_at) < timedelta(minutes=1)


# ── The Hunt again confirm (walk of the range 2026-11-23, F3) ───────────────
#
# The confirm stated "soc-ai closes the lead when the new hunt finds no
# threat". The settle rule closes no lead that an analyst reopened
# (soc_ai/store/leads.py, settle_after_hunt and analyst_dismissed). The lead
# answer carries the fact, so the confirm can state the true result.


def _lead_fields(client: TestClient, lead_id: int) -> tuple[dict[str, Any], dict[str, Any]]:
    row = next(r for r in client.get("/api/v1/leads?status=all").json() if r["id"] == lead_id)
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    return row, detail


def test_a_lead_that_an_analyst_reopened_states_that_the_analyst_decides(
    client: TestClient,
) -> None:
    lead_id, _reopen = _reopened_by_analyst(client, hunt_days_ago=50)
    row, detail = _lead_fields(client, lead_id)
    assert row["analyst_decides"] is True
    assert detail["analyst_decides"] is True
    # The fact holds after a hunt that found no threat: the lead waits.
    _hunt_after_reopen(
        client,
        lead_id,
        started=datetime.now(UTC) - timedelta(minutes=20),
        report={"findings": [], "narrative": "No malicious indication is found for 192.0.2.40."},
    )
    row, detail = _lead_fields(client, lead_id)
    assert (row["status"], row["analyst_decides"]) == ("hunting", True)
    assert detail["analyst_decides"] is True


def test_a_lead_that_soc_ai_reopened_leaves_the_close_to_soc_ai(client: TestClient) -> None:
    """Negative control: the reopen of soc-ai sets no mark, and a clean hunt closes the lead."""
    lead_id, _formed, _reopen = _reopened_by_soc_ai(client, hunt_days_ago=20)
    row, detail = _lead_fields(client, lead_id)
    assert row["analyst_decides"] is False
    assert detail["analyst_decides"] is False
    fresh, _ = _open_lead(client, formed_days_ago=2)
    assert _lead_fields(client, fresh)[0]["analyst_decides"] is False


def test_an_earlier_hunt_with_no_start_time_states_no_age() -> None:
    now = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
    assert (
        ny_facts.earlier_hunt_sentence("complete", "clean", None, now=now)
        == "The earlier lead hunt found no threat."
    )
    assert (
        ny_facts.earlier_hunt_sentence("complete", "", None, now=now)
        == "The earlier lead hunt has no result on record."
    )
