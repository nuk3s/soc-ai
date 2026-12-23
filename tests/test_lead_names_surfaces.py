"""One name for a lead and for the hunt of a lead on each surface.

The Hunts page read "Lead 6 hunt: jdoe on jump01". The bell, the Notifications
page and the palette read "Lead 6 hunt: jdoe on 192.0.2.50" for the same hunt.
The related list named a lead by its address alone, and the lead page named
the machine.

The data is synthetic: placeholder addresses and names.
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
from soc_ai.store import host_dossier as dossier_store
from soc_ai.store.auth import utcnow
from soc_ai.store.models import (
    EntityObservation,
    HostDossier,
    HostDossierField,
    HostMachine,
    Hunt,
    Lead,
)
from sqlalchemy import update

NAMED = "192.0.2.50"
UNNAMED = "192.0.2.60"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            _seed(test_client)
            yield test_client


def _seed(client: TestClient) -> None:
    async def work() -> None:
        now = utcnow()
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            machine = HostMachine(
                machine_key="ip:j1", name="jump01", primary_ip=NAMED, address_count=1
            )
            db.add(machine)
            await db.flush()
            db.add(
                HostDossier(host_key=NAMED, ip=NAMED, machine_id=machine.id, address_kind="network")
            )
            await db.flush()
            await dossier_store.set_override(db, NAMED, "hostname", "jump01", actor="t")
            for lead_id, address, status in (
                (6, NAMED, "complete"),
                (7, NAMED, "running"),
                (8, UNNAMED, "complete"),
            ):
                db.add(
                    Hunt(
                        id=f"hunt-{lead_id}",
                        objective=(
                            f"[lead {lead_id}] Investigate jdoe, {address}. The lead formed "
                            "from an alert.\nObservations:\n- a logon"
                        ),
                        kind="lead",
                        starter="lead",
                        lead_id=lead_id,
                        status=status,
                        report={"findings": [], "narrative": "Nothing new."},
                        created_at=now - timedelta(minutes=20),
                        finished_at=None if status == "running" else now - timedelta(minutes=5),
                    )
                )
                db.add(
                    Lead(
                        id=lead_id,
                        status="open",
                        shadow=False,
                        formed_at=now,
                        entities_json=[["host", address], ["user", "jdoe"]],
                        hunt_id=f"hunt-{lead_id}",
                    )
                )
            await db.commit()

    asyncio.run(work())


def _rows(client: TestClient) -> dict[str, dict[str, Any]]:
    """The rows of the bell and of the Notifications page. Both read this route."""
    res = client.get("/api/v1/notifications", params={"limit": 50})
    assert res.status_code == 200, res.text
    return {r["id"]: r for r in res.json()}


def test_the_bell_names_the_machine_of_a_lead_hunt_as_the_hunt_list_does(
    client: TestClient,
) -> None:
    titles = {h["id"]: h["title"] for h in client.get("/api/v1/hunts").json()}
    assert titles["hunt-6"] == "Lead 6 hunt: jdoe on jump01"
    rows = _rows(client)
    assert rows["hunt-done:hunt-6"]["title"].endswith(titles["hunt-6"])
    assert rows["hunt:hunt-7"]["title"] == "Lead 7 hunt: jdoe on jump01"
    # NEGATIVE CONTROL: an address that the Hosts data does not name stays.
    assert rows["hunt-done:hunt-8"]["title"].endswith(f"Lead 8 hunt: jdoe on {UNNAMED}")


def test_the_palette_names_the_machine_of_a_lead_hunt(client: TestClient) -> None:
    hits = client.get("/api/v1/search/entities", params={"q": "jdoe"}).json()["hits"]
    labels = {h["value"]: h["label"] for h in hits if h["type"] == "hunt"}
    assert labels["hunt-6"] == "Lead 6 hunt: jdoe on jump01"
    assert labels["hunt-8"] == f"Lead 8 hunt: jdoe on {UNNAMED}"


def test_the_related_list_names_the_machine_of_a_lead_and_of_its_hunt(client: TestClient) -> None:
    items = client.get("/api/v1/hunts/hunt-6").json()["related"]["items"]
    assert [i["title"] for i in items if i["type"] == "lead"] == [
        f"Lead 6 on jump01 at {NAMED}, jdoe"
    ]
    activity = client.get("/api/v1/hunts/leads/6").json()["related_activity"]["items"]
    assert [i["title"] for i in activity if i["type"] == "hunt"] == ["Lead 6 hunt: jdoe on jump01"]
    other = client.get("/api/v1/hunts/hunt-8").json()["related"]["items"]
    assert [i["title"] for i in other if i["type"] == "lead"] == [f"Lead 8 on {UNNAMED}, jdoe"]


def test_each_surface_obeys_the_confidence_floor_of_the_settings(client: TestClient) -> None:
    async def work() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            await db.execute(
                update(HostDossierField)
                .where(HostDossierField.field == "hostname")
                .values(operator_value=None, inferred_value="jump01", inferred_confidence=0.5)
            )
            await db.commit()

    def titles() -> list[str]:
        activity = client.get("/api/v1/hunts/leads/6").json()["related_activity"]["items"]
        hits = client.get("/api/v1/search/entities", params={"q": "hunt-6"}).json()["hits"]
        return [
            _rows(client)["hunt:hunt-7"]["title"],
            *(i["title"] for i in activity if i["type"] == "hunt"),
            *(h["label"] for h in hits if h["type"] == "hunt"),
        ]

    asyncio.run(work())
    settings = client.app.state.settings  # type: ignore[attr-defined]
    settings.dossier_min_confidence = 0.6
    assert titles() == [f"Lead {n} hunt: jdoe on {NAMED}" for n in (7, 6, 6)]
    settings.dossier_min_confidence = 0.4
    assert titles() == [f"Lead {n} hunt: jdoe on jump01" for n in (7, 6, 6)]


def test_the_panel_of_the_related_leads_names_the_machine(client: TestClient) -> None:
    """The panel Related leads of a lead page showed the address alone."""

    async def work() -> None:
        now = utcnow()
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            # The page of a third machine: a lead that shares an account with
            # the lead of the page is no related lead.
            db.add(
                Lead(
                    id=9,
                    status="open",
                    shadow=False,
                    formed_at=now,
                    entities_json=[["host", "192.0.2.70"]],
                )
            )
            await db.flush()
            db.add_all(
                EntityObservation(
                    entity_kind="host",
                    entity_key=address,
                    kind="off_hours",
                    summary="Active in an hour outside its baseline.",
                    spec_id="off-hours-logon",
                    fingerprint=f"off-hours-{lead_id}",
                    born_at=now,
                    observed_at=now,
                    lead_id=lead_id,
                )
                for lead_id, address in ((6, NAMED), (8, UNNAMED), (9, "192.0.2.70"))
            )
            await db.commit()

    asyncio.run(work())
    names = {
        r["lead_id"]: r["machine_names"]
        for r in client.get("/api/v1/hunts/leads/9").json()["related"]
    }
    assert names[6] == {NAMED: "jump01"}
    # NEGATIVE CONTROL: an address that the Hosts data does not name has no entry.
    assert names[8] == {}
