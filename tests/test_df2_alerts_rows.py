"""The API of the Alerts rows in the second repair wave of the visual dogfood of 1.6.2.

* P-08: the row shows the worst verdict of the window, and it named the campaign
  of the newest investigation only.
* AL2-04: the note of a selection said "triaging 1 selected".
* X-21: the row named the person who deleted the investigation, with no time.

The data is synthetic: placeholder ids, addresses, names and rule names.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.campaigns import decisions
from soc_ai.store import rule_marks
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Campaign, CampaignMember, RuleMark
from soc_ai.webui import autotriage as at
from soc_ai.webui.alerts_query import AlertGroup, GroupPage
from soc_ai.webui.autotriage import Target

from tests.test_alert_row_marks import _RULE, _add, _row, _run, client

__all__ = ["client"]


def _campaign(client: TestClient, campaign_id: int, run_id: str, **over: Any) -> None:
    now = utcnow()
    fields: dict[str, Any] = {
        "status": "active",
        "seed_run_id": run_id,
        "title": f"campaign {campaign_id}",
        "bottom_line": "One machine attacks another machine.",
        "first_event": now - timedelta(hours=6),
        "last_event": now - timedelta(hours=1),
        "member_count": 1,
        "detail": {},
        "built_at": now,
        **over,
    }
    _add(
        client,
        Campaign(id=campaign_id, **fields),
        CampaignMember(
            campaign_id=campaign_id,
            run_id=run_id,
            link="seed",
            evidence={},
            direction="forward",
            verdict_differs=False,
        ),
    )


def _two_verdicts(client: TestClient) -> None:
    """An older true positive and a newer false positive of one rule."""
    _run(client, "INV-TP", hours_ago=5)
    _run(client, "INV-FP", verdict="false_positive", hours_ago=1)


def test_the_window_verdict_has_a_campaign_of_its_own(client: TestClient) -> None:
    _two_verdicts(client)
    _campaign(client, 3, "INV-TP")
    row = _row(client)
    assert (row["windowInvId"], row["invId"]) == ("INV-TP", "INV-FP")
    assert (row["campaign"], row["windowCampaign"]["id"]) == (None, 3)


def test_the_campaign_of_the_newest_investigation_stays_apart(client: TestClient) -> None:
    _two_verdicts(client)
    _campaign(client, 4, "INV-FP")
    row = _row(client)
    assert (row["campaign"]["id"], row["windowCampaign"]) == (4, None)


def test_one_investigation_gives_one_campaign(client: TestClient) -> None:
    _run(client, "INV-A")
    _campaign(client, 3, "INV-A")
    row = _row(client)
    assert row["campaign"] == row["windowCampaign"]
    assert row["campaign"]["id"] == 3


@pytest.mark.parametrize("waits", [True, False])
def test_the_window_campaign_states_the_wait_of_its_investigation(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, waits: bool
) -> None:
    """An investigation outside an authorization: the chip states its wait."""
    asked: list[str] = []

    async def beyond_waiting(_db: Any, links: Any, *, state: Any) -> frozenset[str]:
        asked.extend(run_id for run_id, link in links.items() if link.beyond)
        return frozenset(asked) if waits else frozenset()

    monkeypatch.setattr("soc_ai.api.webui.routes_meta.beyond_waiting", beyond_waiting)
    _two_verdicts(client)
    _campaign(client, 3, "INV-TP", decision=decisions.DECISION_AUTHORIZED, decided_at=utcnow())
    link = _row(client)["windowCampaign"]
    assert asked == ["INV-TP"]
    assert (link["decision"], link["beyondAuthorization"]) == ("authorized", True)
    assert link["beyondWaits"] is waits


@pytest.mark.parametrize(
    ("launched", "skipped", "note"),
    [
        (1, 0, "soc-ai investigates 1 selected alert."),
        (
            3,
            1,
            "soc-ai investigates 3 selected alerts. soc-ai skipped 1 alert. "
            "It is already triaged or in progress.",
        ),
        (
            1,
            2,
            "soc-ai investigates 1 selected alert. soc-ai skipped 2 alerts. "
            "They are already triaged or in progress.",
        ),
        (
            0,
            2,
            "soc-ai investigates no alert. Each selected alert is already triaged or in progress.",
        ),
        # Each id of the request was blank, so no alert was skipped.
        (0, 0, "soc-ai investigates no alert."),
    ],
)
def test_the_note_of_a_selection_is_a_sentence(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, launched: int, skipped: int, note: str
) -> None:
    targets = [Target(f"es-{i}", "", "", "") for i in range(launched)]
    monkeypatch.setattr(at, "plan_targets_for_ids", AsyncMock(return_value=(targets, skipped)))
    monkeypatch.setattr(at, "run_auto_triage", AsyncMock(return_value=None))
    answer = client.post("/api/v1/auto-triage", json={"alert_ids": ["es-0"]}).json()
    assert answer["note"] == note


def _linked_row(client: TestClient) -> dict[str, Any]:
    """The row as the Alerts page reads it: with the names of the persons."""
    group = AlertGroup(
        rule_name=_RULE,
        count=3,
        severity="high",
        latest_ts=datetime.now(UTC).isoformat(),
        latest_id="es-latest",
    )
    with (
        patch(
            "soc_ai.webui.alerts_query.fetch_groups",
            AsyncMock(return_value=GroupPage([group], 3)),
        ),
        patch("soc_ai.api.webui.routes_alerts._read_siblings", AsyncMock(return_value=None)),
    ):
        res = client.get("/api/v1/alerts", params={"range": "24h", "links": "true"})
    assert res.status_code == 200, res.text
    row: dict[str, Any] = res.json()["groups"][0]
    return row


def test_the_row_states_the_time_of_the_delete(client: TestClient) -> None:
    now = utcnow()
    for by, alert_id, marked_at in (
        ("analyst-1", "es-1", now - timedelta(minutes=30)),
        ("analyst-2", "es-2", now - timedelta(minutes=5)),
    ):
        _add(
            client,
            RuleMark(
                alert_id=alert_id,
                action=rule_marks.INVESTIGATION_DELETED,
                rule_name=_RULE,
                event_at=now - timedelta(hours=1),
                marked_by=by,
                marked_at=marked_at,
            ),
        )
    row = _linked_row(client)
    # The time belongs to the person that the row names: the newest delete.
    assert row["deletedBy"] == "analyst-2"
    assert datetime.fromisoformat(row["deletedAt"]) == (now - timedelta(minutes=5)).replace(
        tzinfo=UTC
    )


def test_a_row_with_no_delete_has_no_time(client: TestClient) -> None:
    now = utcnow()
    _add(
        client,
        RuleMark(
            alert_id="es-1",
            action=rule_marks.ACKNOWLEDGED,
            rule_name=_RULE,
            event_at=now,
            marked_by="analyst-1",
            marked_at=now,
        ),
    )
    row = _linked_row(client)
    assert (row["ackedBy"], row["deletedBy"], row["deletedAt"]) == ("analyst-1", None, None)
