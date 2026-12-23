"""The time of a lead row of Needs you is the clock of the window (recheck 2026-12-16, finding 19).

The row labels its time "Newest observation". The window of the list and of
the bulk press reads the newest sighting of the observations (``born_at``),
or the formation time. The row read the newest document time
(``observed_at``) instead.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store.auth import utcnow
from soc_ai.store.models import EntityObservation, Lead

from tests.test_rule_bulk_handler import ORIGIN
from tests.test_rule_decision_api import _client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos.model_copy(update={"lead_auto_hunt": False}))


def _seed(client: TestClient, *, recorded_hours_ago: float, document_days_ago: float | None) -> int:
    async def work() -> int:
        now = utcnow()
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            formed = now - timedelta(days=45)
            lead = Lead(
                status="open",
                formed_at=formed,
                updated_at=formed,
                entities_json=[["host", "192.0.2.10"]],
                kinds_json=["novel_destination"],
                shadow=False,
            )
            db.add(lead)
            await db.flush()
            document = (
                None if document_days_ago is None else now - timedelta(days=document_days_ago)
            )
            db.add(
                EntityObservation(
                    entity_kind="host",
                    entity_key="192.0.2.10",
                    kind="novel_destination",
                    spec_id="s",
                    fingerprint=f"fp-{lead.id}",
                    summary="new outbound peer",
                    born_at=now - timedelta(hours=recorded_hours_ago),
                    first_seen_at=formed,
                    observed_at=document,
                    lead_id=lead.id,
                )
            )
            await db.commit()
            return int(lead.id)

    return asyncio.run(work())


def _iso(at: datetime) -> str:
    return at.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z")


def _leads(client: TestClient, **params: str) -> list[dict[str, Any]]:
    res = client.get("/api/v1/needs-you/items", params={"type": "lead", **params})
    assert res.status_code == 200, res.text
    return [i for i in res.json()["items"] if i["type"] == "lead"]


def _at(row: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(str(row["eventAt"]).replace("Z", "+00:00")).replace(tzinfo=None)


def test_a_lead_row_states_the_time_that_the_window_reads(client: TestClient) -> None:
    # The sweep wrote the observation 1 hour ago. Its document is 40 days old.
    lead = _seed(client, recorded_hours_ago=1, document_days_ago=40)
    now = utcnow()
    last_day = _leads(client, since=_iso(now - timedelta(hours=24)))
    assert [str(i["id"]) for i in last_day] == [str(lead)]
    assert _at(last_day[0]) >= now - timedelta(hours=24)
    assert _leads(client, until=_iso(now - timedelta(days=30))) == []
    res = client.post(
        "/api/v1/bulk/preview",
        json={
            "scope": "needs_you",
            "filter": {"until": _iso(now - timedelta(days=30)), "types": ["lead"]},
        },
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    assert res.json()["count"] == 0


def test_a_lead_with_no_document_time_states_the_time_of_its_sighting(
    client: TestClient,
) -> None:
    _seed(client, recorded_hours_ago=1, document_days_ago=None)
    now = utcnow()
    last_day = _leads(client, since=_iso(now - timedelta(hours=24)))
    assert last_day, "the lead is in the window of the last 24 hours"
    assert last_day[0]["eventAt"] is not None
    assert _at(last_day[0]) >= now - timedelta(hours=24)
