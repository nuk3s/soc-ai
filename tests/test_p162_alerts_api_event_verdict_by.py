"""The person who set the verdict of one alert event (dogfood of the 1.6.2 panel, AL-01).

The row of a group names two or three investigations. An event can hold the
verdict of a person on another investigation, and the console then printed
"1.00" under the verdict of soc-ai. ``verdictBy`` names the person on the
event, for the investigation of the alert and for the one that it inherits.
The data is synthetic.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation
from soc_ai.webui.alerts_query import AlertEvent

from tests.test_dogfood_20261019_r2a import _override, client

__all__ = ["client"]

RULE = "ET INFO NTLMv1 Session Setup Response"
DST = "192.0.2.1"


def _run(client: TestClient, alert_id: str, src: str) -> str:
    """A false positive of soc-ai on an alert from ``src``."""

    async def _go() -> str:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await inv_svc.create(
                db,
                alert_es_id=alert_id,
                started_by="tester",
                rule_name=RULE,
                src_ip=src,
                dest_ip=DST,
            )
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict="false_positive", confidence=0.8
            )
            return str(inv.id)

    return asyncio.run(_go())


def _event(client: TestClient, alert_id: str, src: str) -> dict[str, Any]:
    event = AlertEvent(
        es_id=alert_id,
        timestamp=datetime.now(UTC).isoformat(),
        src=src,
        dst=DST,
        severity="low",
        host="—",
        src_ip=src,
        dst_ip=DST,
    )
    with patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[event])):
        res = client.get("/api/v1/alerts/events", params={"rule_name": RULE})
    assert res.status_code == 200, res.text
    return dict(res.json()[0])


@pytest.mark.parametrize(
    ("asked", "investigated"), [("ev-1", True), ("ev-2", False)], ids=["direct", "inherited"]
)
def test_the_event_names_the_person_behind_its_verdict(
    client: TestClient, asked: str, investigated: bool
) -> None:
    inv_id = _run(client, "ev-1", "192.0.2.29")
    _override(client, inv_id, "true_positive")
    event = _event(client, asked, "192.0.2.29")
    assert (event["invId"], event["investigated"]) == (inv_id, investigated)
    assert (event["verdict"], event["conf"]) == ("true_positive", 1.0)
    assert event["verdictBy"] == "alice"


@pytest.mark.parametrize(
    ("asked", "investigated"), [("ev-1", True), ("ev-2", False)], ids=["direct", "inherited"]
)
def test_control_a_verdict_of_soc_ai_names_no_person(
    client: TestClient, asked: str, investigated: bool
) -> None:
    # A person set the verdict on other machines. It is not the verdict of this event.
    other = _run(client, "ev-other", "192.0.2.77")
    _override(client, other, "true_positive")
    inv_id = _run(client, "ev-1", "192.0.2.29")
    event = _event(client, asked, "192.0.2.29")
    assert (event["invId"], event["investigated"]) == (inv_id, investigated)
    assert (event["verdict"], event["conf"]) == ("false_positive", 0.8)
    assert "verdictBy" in event
    assert event["verdictBy"] is None


async def test_the_store_names_only_a_person(client: TestClient) -> None:
    """A pipeline fallback stamps a resolution too, and no person set its verdict."""
    async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
        for inv_id, via in (("INV-CHAT", "chat"), ("INV-FALLBACK", None)):
            db.add(
                Investigation(
                    id=inv_id,
                    alert_es_id=f"ev-{inv_id}",
                    started_by="tester",
                    status="complete",
                    verdict="needs_more_info",
                    report={"resolution": {"resolved_via": via, "resolved_by": "alice"}},
                )
            )
        await db.commit()
        assert await inv_svc.verdict_persons(db, ["INV-CHAT", "INV-FALLBACK"]) == {
            "INV-CHAT": "alice"
        }
        assert await inv_svc.verdict_persons(db, []) == {}
