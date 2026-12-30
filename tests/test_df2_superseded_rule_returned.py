"""A verdict of a person on a failed investigation counts for each reader (X-03, E-26).

It replaces the older verdict of its alert, so a reader that asks for the
status ``complete`` alone lost the threat: the queue, the campaign and its
authorization, the Hosts list, the Alerts rows, the finding card and the chat card.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.agent.orchestrator import _earlier_alert_verdict
from soc_ai.api.webui import _verdict_card, action_rules, routes_meta
from soc_ai.api.webui.routes_actions import _held_alert_ids
from soc_ai.api.webui.routes_alerts import _verdict_mix
from soc_ai.api.webui.routes_campaign_case import _member_alerts
from soc_ai.campaigns import authorization as campaign_auth
from soc_ai.campaigns import service as campaign_svc
from soc_ai.store.models import Investigation
from soc_ai.webui.alerts_query import AlertEvent
from sqlalchemy import select

from tests.test_campaign_authorization_needs_you import _authorize, _waiting
from tests.test_campaign_authorization_needs_you import _seed as _seed_campaign
from tests.test_campaign_authorize_api import _ESCALATE
from tests.test_campaign_case import _add_run, _opened, _so
from tests.test_campaign_case import client as case_client  # noqa: F401 - the fixture
from tests.test_campaign_facts import TARGET_2, seed_run
from tests.test_df2_superseded_rule_pages import (  # noqa: F401 - the fixture
    _ADDRESS,
    _RULE,
    _do,
    _override,
    _pair,
    _seed,
    client,
)
from tests.test_finding_restate import _seed_linked_hunts
from tests.test_hosts_api import _seed as _seed_hosts
from tests.test_p162_hunts_api_close import _investigate, _page, _seed_hunt

_SRC = "10.20.50.41"
_EMPTY: dict[str, Any] = {"verdict": None, "confidence": None, "report": None}
_BOTH = pytest.mark.parametrize("status", ["complete", "error"])
_PERSON = {"resolution": {"resolved_via": "manual", "resolved_by": "analyst1"}}


def _each(run_id: str) -> dict[str, list[str]]:
    return {"Needs you": [run_id], "campaign": [run_id], "Alerts": [run_id]}


def test_a_true_positive_of_a_person_on_a_failed_investigation_counts_for_each_reader(
    client: TestClient,  # noqa: F811
) -> None:
    _pair(client, verdict="true_positive")
    now = datetime.now(UTC).replace(tzinfo=None)

    async def read(db: Any) -> dict[str, list[str]]:
        queue = await db.scalars(select(Investigation.id).where(*routes_meta._needs_you_sql()))
        campaign = await campaign_svc._standing_true_positives(db, now)
        _counts, worst = await _verdict_mix(db, [_RULE], datetime(2026, 1, 1))
        return {
            "Needs you": list(queue.all()),
            "campaign": [inv.id for inv in campaign],
            "Alerts": [inv.id for inv in worst.values()],
        }

    assert _do(client, read) == _each("older")
    assert _override(client, "newer", "true_positive").status_code == 200
    assert _do(client, read) == _each("newer")

    async def requests(db: Any) -> bool:
        return action_rules.run_requests(await db.get(Investigation, "newer"))

    assert _do(client, requests)


@_BOTH
def test_the_hosts_list_counts_the_threat_of_the_analyst(
    client: TestClient,  # noqa: F811
    status: str,
) -> None:
    _seed_hosts(client)
    ends = {"src_ip": "10.40.0.119"}
    _seed(client, "older", hours=3, verdict="false_positive", **ends)
    _seed(client, "newer", hours=1, status=status, **_EMPTY, **ends)

    def confirmed() -> int:
        rows = client.get("/api/v1/hosts", params={"activity": "all"}).json()["rows"]
        row = next(r for r in rows if r["key"] == "agent:a-proxy")
        assert row["findings"]["confirmed"] == row["true_positives"]["count"]
        return int(row["findings"]["confirmed"])

    assert confirmed() == 0
    assert _override(client, "newer", "true_positive").status_code == 200
    assert confirmed() == 1


@_BOTH
def test_the_chat_card_states_the_leave_of_needs_you_that_the_apply_makes(
    client: TestClient,  # noqa: F811
    status: str,
) -> None:
    """The line of the card before the press agrees with the queue after it."""
    _seed(client, "newer", hours=1, status=status, **_EMPTY)
    assert _override(client, "newer", "needs_more_info").status_code == 200
    state = client.app.state

    async def card(db: Any) -> dict[str, bool]:
        inv = await db.get(Investigation, "newer")
        out: dict[str, bool] = {}
        for verdict in ("true_positive", "false_positive"):
            proposal = {"verdict": verdict, "recommended_actions": [_ESCALATE]}
            read = await _verdict_card.card_read(db, inv, proposal, state=state)
            out[verdict] = _verdict_card.LINE_NEEDS_YOU in read.lines
        return out

    assert _do(client, card) == {"true_positive": False, "false_positive": True}
    assert _override(client, "newer", "true_positive").status_code == 200

    async def waits(db: Any) -> bool:
        inv = await db.get(Investigation, "newer")
        return await _verdict_card.waits_in_needs_you(db, inv, state=state)

    assert _do(client, waits)


@_BOTH
def test_each_read_of_the_campaign_holds_the_true_positive_of_the_analyst(
    client: TestClient,  # noqa: F811
    status: str,
) -> None:
    campaign_id, _inside, _outside = _seed_campaign(client)

    async def again(db: Any) -> str:
        new = await seed_run(
            db, "alert-0003", dst=TARGET_2, event_hours_ago=1, created_minutes_ago=5
        )
        inv = await db.get(Investigation, new)
        inv.status, inv.verdict, inv.confidence = status, None, None
        return str(new)

    newer = _do(client, again)
    assert _override(client, newer, "true_positive").status_code == 200
    assert client.get("/api/v1/campaigns").status_code == 200

    async def members(db: Any) -> tuple[set[str], list[str]]:
        held = await campaign_auth.true_positive_members(db, campaign_id)
        alerts, _no_alert, _window = await _member_alerts(db, campaign_id)
        return {i.id for i in held}, alerts

    held, alerts = _do(client, members)
    assert newer in held
    assert "alert-0003" in alerts
    assert _authorize(client, campaign_id).status_code == 200
    page = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    own = client.get(f"/api/v1/investigations/{newer}").json()["campaign"]
    assert newer in {b["runId"] for b in page["beyond"]}
    assert (own["beyondAuthorization"], own["beyondWhy"]) == (True, "target")
    assert newer in _waiting(client)


@_BOTH
def test_a_verdict_on_a_failed_investigation_makes_no_automatic_case_comment(
    case_client: TestClient,  # noqa: F811
    status: str,
) -> None:
    """The campaign holds the new machine, and the case gets no comment with no press."""
    campaign_id = _opened(case_client)
    _add_run(case_client, "alert-0101", dst=TARGET_2, verdict="needs_more_info")

    async def end(db: Any) -> str:
        row = await db.scalar(
            select(Investigation).where(Investigation.alert_es_id == "alert-0101")
        )
        row.status = status
        await db.commit()
        return str(row.id)

    run_id = _do(case_client, end)
    assert _so(case_client).comments == []
    assert _override(case_client, run_id, "true_positive").status_code == 200
    assert case_client.get("/api/v1/campaigns").status_code == 200
    parties = case_client.get(f"/api/v1/campaigns/{campaign_id}").json()["parties"]
    assert "web-2" in {p["name"] for p in parties}
    assert len(_so(case_client).comments) == (1 if status == "complete" else 0)


# ── The alert that the analyst judged ───────────────────────────────────────


def _event() -> AlertEvent:
    return AlertEvent(
        es_id="ev-1",
        timestamp=datetime.now(UTC).isoformat(),
        src=_SRC,
        dst=_ADDRESS,
        severity="medium",
        host="-",
        src_ip=_SRC,
        dst_ip=_ADDRESS,
    )


@_BOTH
def test_the_own_verdict_of_an_alert_comes_before_the_verdict_of_its_pair(
    client: TestClient,  # noqa: F811
    status: str,
) -> None:
    """Another alert of the pair holds a newer true positive. This alert has its own answer."""
    _seed(client, "own", hours=3, status=status, **_EMPTY)
    assert _override(client, "own", "false_positive").status_code == 200
    _seed(client, "other", hours=1, alert_es_id="ev-2", verdict="true_positive")
    with patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[_event()])):
        res = client.get("/api/v1/alerts/events", params={"rule_name": _RULE, "range": "30d"})
    (row,) = res.json()
    assert (row["invId"], row["verdict"], row["investigated"]) == ("own", "false_positive", True)
    assert (row["inheritedReason"], row["verdictBy"] is not None) == (None, True)

    async def held(_db: Any) -> set[str]:
        request: Any = SimpleNamespace(app=client.app)
        return await _held_alert_ids(request, client.app.state.settings, _RULE, [_event()])

    assert _do(client, held) == set()


@_BOTH
def test_the_oracle_rule_reads_the_verdict_of_the_analyst(
    client: TestClient,  # noqa: F811
    status: str,
) -> None:
    _pair(client, status, verdict="false_positive")
    assert _override(client, "newer", "true_positive").status_code == 200
    ctx: Any = SimpleNamespace(db_sessionmaker=client.app.state.db_sessionmaker)

    async def earlier(_db: Any) -> str | None:
        return await _earlier_alert_verdict(ctx, "ev-1")

    assert _do(client, earlier) == "true_positive"


# ── The finding card of a hunt ──────────────────────────────────────────────


@pytest.mark.parametrize("older", ["complete", "error"])
def test_the_finding_card_keeps_the_verdict_of_a_person_over_a_later_failed_one(
    client: TestClient,  # noqa: F811
    older: str,
) -> None:
    hunt_id = _seed_hunt(client)
    first = _investigate(
        client, hunt_id, hours=3, status=older, verdict="false_positive", report=_PERSON
    )
    later = _investigate(
        client,
        hunt_id,
        hours=1,
        status="error",
        verdict="true_positive",
        link="investigating",
        report={},
    )
    hunt, finding = _page(client, hunt_id)
    assert (finding["investigationId"], finding["verdict"]) == (first, "false_positive")
    assert finding["failedInvestigationId"] == later
    assert hunt["outcome"] == "no_threat_confirmed"


@pytest.mark.parametrize("report", [_PERSON, {}], ids=["person", "model"])
def test_the_hunt_page_opens_for_a_failed_investigation_with_a_true_positive(
    client: TestClient,  # noqa: F811
    report: dict[str, Any],
) -> None:
    """A finding card loads no report, and the hunt page still opens for a failed one."""
    hunt_id = _seed_hunt(client)
    only = _investigate(
        client,
        hunt_id,
        hours=1,
        status="error",
        verdict="true_positive",
        link="investigating",
        report=report,
    )
    hunt, finding = _page(client, hunt_id)
    assert (finding["investigationId"], finding["verdict"]) == (only, "true_positive")
    assert hunt["outcome"] == "threats_confirmed"


@_BOTH
def test_a_restated_finding_names_the_verdict_of_the_analyst(
    client: TestClient,  # noqa: F811
    status: str,
) -> None:
    """The link to the earlier finding answers, so its line names the verdict too."""
    first, second, run = _seed_linked_hunts(client)

    async def fail(db: Any) -> None:
        row = await db.get(Investigation, run)
        row.status, row.report = status, _PERSON
        await db.commit()

    _do(client, fail)
    finding = client.get(f"/api/v1/hunts/{second}").json()["findings"][0]
    assert (finding["investigationId"], finding["verdict"]) == (run, "true_positive")
    restated = finding["restates"]
    assert (restated["huntId"], restated["answers"]) == (first, True)
    assert restated["verdict"] == "true_positive"
