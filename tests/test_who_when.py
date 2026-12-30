"""A time beside each name on an Alerts row (P-09).

The row named the owner, the person of the last acknowledge, the person who set
the verdict and the opener of a case, and it stated no time beside a name. The
data is synthetic.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_marks
from soc_ai.store.auth import utcnow
from soc_ai.store.models import AlertEscalation, Investigation
from soc_ai.webui.alerts_query import AlertEvent, AlertGroup, GroupPage

from tests.test_dogfood_20261019_r2a import _run, client

__all__ = ["client"]

RULE = "ET INFO NTLMv1 Session Setup Response"


def _set_verdict(client: TestClient, inv_id: str, by: str, via: str) -> None:
    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            await inv_svc.resolve(
                db,
                inv_id,
                verdict="true_positive",
                confidence=1.0,
                rationale=f"Verdict set by {by}.",
                recommended_actions=[],
                resolved_by=by,
                resolved_via=via,
            )

    asyncio.run(go())


def _row(client: TestClient, latest_id: str = "ev-1", **group: Any) -> dict[str, Any]:
    found = AlertGroup(
        rule_name=RULE,
        count=1,
        severity="low",
        latest_ts=datetime.now(UTC).isoformat(),
        latest_id=latest_id,
        kind="suricata",
        **group,
    )
    page = AsyncMock(return_value=GroupPage([found], 1))
    with patch("soc_ai.api.webui_api.aq.fetch_groups", page):
        res = client.get("/api/v1/alerts", params={"links": "true"})
    assert res.status_code == 200, res.text
    return dict(res.json()["groups"][0])


def _recent(value: str | None) -> bool:
    """The text is a time with a zone, and the act was in this test."""
    assert value is not None
    at = datetime.fromisoformat(value)
    assert at.tzinfo is not None
    return abs(datetime.now(UTC) - at) < timedelta(minutes=5)


# ── A time beside each name ─────────────────────────────────────────────────


@pytest.mark.parametrize("via", ["manual", "chat"])
def test_the_row_states_when_a_person_set_the_verdict(client: TestClient, via: str) -> None:
    inv_id = _run(client, alert_es_id="ev-1", rule_name=RULE)
    _set_verdict(client, inv_id, "analyst-1", via)
    row = _row(client)
    assert (row["verdictBy"], row["windowBy"], row["analystBy"]) == ("analyst-1",) * 3
    assert _recent(row["verdictSetAt"])
    assert row["verdictSetAt"] == row["windowSetAt"] == row["analystSetAt"]


def test_control_a_verdict_of_soc_ai_has_no_time_of_a_person(client: TestClient) -> None:
    _run(client, alert_es_id="ev-1", rule_name=RULE)
    row = _row(client)
    names = ("verdictSetAt", "windowSetAt", "analystSetAt", "ownedAt", "ackedAt")
    assert {name: row[name] for name in names} == dict.fromkeys(names)


def test_the_row_states_when_a_person_acknowledged(client: TestClient) -> None:
    pressed = utcnow() - timedelta(minutes=40)
    asyncio.run(
        rule_marks.note_acknowledged(
            client.app.state.db_sessionmaker,  # type: ignore[attr-defined]
            {"ev-1": pressed},
            by="analyst-1",
            times={"ev-1": utcnow() - timedelta(hours=1)},
            rules=RULE,
        )
    )
    row = _row(client)
    assert row["ackedBy"] == "analyst-1"
    assert datetime.fromisoformat(row["ackedAt"]) == pressed.replace(tzinfo=UTC)


def test_the_row_states_when_the_first_person_opened_the_case(client: TestClient) -> None:
    opened = utcnow() - timedelta(hours=5)

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            for alert, by, at in (
                ("ev-1", "analyst-1", opened),
                ("ev-2", "analyst-2", opened + timedelta(hours=1)),
            ):
                db.add(
                    AlertEscalation(
                        alert_id=alert, case_id="case-1", escalated_by=by, created_at=at
                    )
                )
            await db.commit()

    asyncio.run(go())
    (case,) = _row(client, escalated_ids=["ev-1", "ev-2"], escalated_count=2)["cases"]
    assert case["escalatedBy"] == "analyst-1"
    assert datetime.fromisoformat(case["escalatedAt"]) == opened.replace(tzinfo=UTC)


def test_an_event_states_when_a_person_set_its_verdict(client: TestClient) -> None:
    """The investigated alert, and another alert of the same two machines."""
    inv_id = _run(client, alert_es_id="ev-1", rule_name=RULE)

    async def ends() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await db.get(Investigation, inv_id)
            inv.src_ip, inv.dest_ip = "192.0.2.10", "192.0.2.20"
            await db.commit()

    asyncio.run(ends())
    _set_verdict(client, inv_id, "analyst-1", "chat")
    events = [
        AlertEvent(
            es_id=i,
            timestamp=datetime.now(UTC).isoformat(),
            src="192.0.2.10:1",
            dst="192.0.2.20:445",
            severity="low",
            host="sensor-1",
            src_ip="192.0.2.10",
            dst_ip="192.0.2.20",
            dst_port=445,
        )
        for i in ("ev-1", "ev-2")
    ]
    fetch = AsyncMock(return_value=events)
    with patch("soc_ai.api.webui.routes_alerts.aq.fetch_group_events", fetch):
        res = client.get("/api/v1/alerts/events", params={"rule_name": RULE})
    assert res.status_code == 200, res.text
    own, inherited = res.json()
    assert (own["investigated"], inherited["investigated"]) == (True, False)
    assert (own["verdictBy"], inherited["verdictBy"]) == ("analyst-1", "analyst-1")
    assert _recent(own["verdictSetAt"])
    assert own["verdictSetAt"] == inherited["verdictSetAt"]


def test_the_row_states_since_when_the_owner_has_the_rule(client: TestClient) -> None:
    assert client.post("/api/v1/alerts/assign", json={"rule_name": RULE}).status_code == 200
    assert _recent(_row(client)["ownedAt"])
    released = client.post("/api/v1/alerts/assign", json={"rule_name": RULE, "unassign": True})
    assert released.status_code == 200
    assert (_row(client)["owner"], _row(client)["ownedAt"]) == (None, None)
