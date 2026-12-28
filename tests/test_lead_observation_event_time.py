"""A lead observation states the event time its investigation holds (AB2).

The lead page read "Recorded 2026-11-11 18:51 UTC. No document time is on
record." for an alert observation whose investigation holds the time of its
event (dogfood 2026-11-17). An alert observation and a hunt finding
observation are written with no document time. The lead payload now reads the
``event_at`` of the investigation behind each one.

The data is synthetic: placeholder addresses and ids.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import EntityObservation, Lead

_HOST = "192.0.2.41"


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


def _obs(lead_id: int, spec: str, fingerprint: str, **over: Any) -> EntityObservation:
    now = utcnow()
    fields: dict[str, Any] = {
        "entity_kind": "host",
        "entity_key": _HOST,
        "kind": "alert" if spec == "alert" else "hunt_finding",
        "spec_id": spec,
        "fingerprint": fingerprint,
        "birth_weight": 0.9,
        "born_at": now - timedelta(hours=2),
        "first_seen_at": now - timedelta(hours=2),
        "source": spec,
        "lead_id": lead_id,
    }
    fields.update(over)
    return EntityObservation(**fields)


def _seed(client: TestClient) -> dict[str, Any]:
    async def work() -> dict[str, Any]:
        async with client.app.state.db_sessionmaker() as db:
            now = utcnow().replace(microsecond=0)
            event = now - timedelta(days=5)
            finding_event = now - timedelta(days=3)
            # An alert run that holds the time of its alert.
            alert_run = await inv_svc.create(
                db,
                alert_es_id="alert-with-time",
                started_by="t",
                src_ip=_HOST,
                dest_ip="198.51.100.9",
            )
            # NEGATIVE CONTROL: a run whose event time is its creation time
            # holds no event time.
            bare_run = await inv_svc.create(
                db,
                alert_es_id="alert-no-time",
                started_by="t",
                src_ip=_HOST,
                dest_ip="198.51.100.10",
            )
            finding_run = await inv_svc.create(
                db,
                alert_es_id="finding-anchor",
                started_by="t",
                src_ip=_HOST,
                dest_ip="198.51.100.11",
            )
            finding_run.kind = "hunt"
            finding_run.hunt_id = "01HUNTEVENTTIME0000000000A"
            finding_run.finding_ordinal = 2
            for run in (alert_run, bare_run, finding_run):
                run.created_at = now - timedelta(hours=1)
            alert_run.event_at = event
            bare_run.event_at = bare_run.created_at
            finding_run.event_at = finding_event
            lead = Lead(status="open", shadow=False, formed_at=now, entities_json=[["host", _HOST]])
            db.add(lead)
            await db.flush()
            lead_id = int(lead.id)
            rows = {
                "alert": _obs(lead_id, "alert", "alert-with-time"),
                "bare": _obs(lead_id, "alert", "alert-no-time"),
                "finding": _obs(
                    lead_id,
                    "hunt",
                    "finding-fp",
                    evidence_json={"hunt_id": "01HUNTEVENTTIME0000000000A", "ordinal": 2},
                ),
                # A finding of another ordinal names no investigation.
                "other_finding": _obs(
                    lead_id,
                    "hunt",
                    "finding-fp-2",
                    evidence_json={"hunt_id": "01HUNTEVENTTIME0000000000A", "ordinal": 3},
                ),
                # An observation with its own document time keeps it.
                "own": _obs(
                    lead_id,
                    "alert",
                    "alert-with-time-2",
                    observed_at=now - timedelta(days=9),
                ),
            }
            for row in rows.values():
                db.add(row)
            await db.commit()
            return {
                "lead": lead_id,
                "ids": {name: int(row.id) for name, row in rows.items()},
                "event": event,
                "finding_event": finding_event,
                "own": now - timedelta(days=9),
            }

    return asyncio.run(work())


def test_the_lead_page_dates_an_observation_by_its_investigation(client: TestClient) -> None:
    seeded = _seed(client)
    body = client.get(f"/api/v1/hunts/leads/{seeded['lead']}").json()
    by_id = {int(o["id"]): o for o in body["observations"]}
    ids = seeded["ids"]

    def day(o: dict[str, Any]) -> str | None:
        return o["observed_at"][:16] if o["observed_at"] else None

    assert day(by_id[ids["alert"]]) == seeded["event"].isoformat()[:16]
    assert day(by_id[ids["finding"]]) == seeded["finding_event"].isoformat()[:16]
    assert day(by_id[ids["own"]]) == seeded["own"].isoformat()[:16]
    # NEGATIVE CONTROLS: no event time on record keeps the "No document
    # time" line.
    assert by_id[ids["bare"]]["observed_at"] is None
    assert by_id[ids["other_finding"]]["observed_at"] is None


def test_the_list_and_the_page_send_the_same_times(client: TestClient) -> None:
    """Panel 1.6.2, L4: one lead read "in 1 hour" in the list and "in 2 days" on its page."""
    seeded = _seed(client)
    window = {"first_seen": "2026-12-01T00:00:00Z", "last_seen": "2026-12-01T03:00:00Z"}
    query = "event.dataset:conn AND @timestamp:[2026-12-01T00:00:00Z TO 2026-12-01T03:00:00Z]"

    async def dated() -> None:
        async with client.app.state.db_sessionmaker() as db:
            row = await db.get(EntityObservation, seeded["ids"]["own"])
            row.evidence_json = {**window, "samples": ["the list sends no other key"]}
            row.rerun_query = query
            await db.commit()

    asyncio.run(dated())
    page = client.get(f"/api/v1/hunts/leads/{seeded['lead']}").json()
    rows = client.get("/api/v1/leads").json()
    [listed] = [lead for lead in rows if lead["id"] == seeded["lead"]]

    def times(observations: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
        out = []
        for o in observations:
            evidence = o["evidence"] or {}
            ends = (evidence.get("first_seen"), evidence.get("last_seen"))
            out.append((o["observed_at"] or "", o["born_at"], o["rerun_query"], ends))
        return sorted(out, key=str)

    assert times(listed["observations"]) == times(page["observations"])
    # The seed holds three observations with an event time.
    assert sum(1 for o in listed["observations"] if o["observed_at"]) == 3
    [own] = [o for o in listed["observations"] if o["rerun_query"]]
    assert own["evidence"] == window
    assert all(o["evidence"] is None for o in listed["observations"] if o is not own)
