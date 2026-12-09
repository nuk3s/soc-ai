"""The hunt detail states the class that started the hunt, as the list row does.

The hunt page and its flow strip read ``starter`` from the detail: a campaign
hunt starts its flow at the campaign and its brief names the change of the
campaign. The list row sent the field and the detail did not, so on a live
server every campaign hunt read as a hunt that is part of a campaign, and its
flow started at "Objective". The unit tests of the page mocked the field.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_hunts import HuntOut
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import hunts as hunt_svc


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    # The app is built after the patches enter: a with statement enters its
    # items in order.
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        TestClient(create_app()) as c,
    ):
        yield c


def _seed(client: TestClient, *, kind: str, starter: str, started_by: str) -> str:
    async def _go() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(
                db,
                objective="Hunt for beacons from 192.0.2.10",
                started_by=started_by,
                kind=kind,
                starter=starter,
            )
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                narrative="No host beacons.",
                report={"findings": [], "narrative": "No host beacons.", "confidence": 0.6},
            )
            return hunt.id

    return asyncio.run(_go())


@pytest.mark.parametrize(
    ("kind", "starter", "started_by", "expected"),
    [
        ("campaign", "campaign", "campaign-hunt", "campaign"),
        ("lead", "lead", "auto-hunt", "lead"),
        ("scheduled", "schedule", "scheduler", "schedule"),
        ("chat", "analyst", "avery", "analyst"),
        # NEGATIVE CONTROL: the sweep records a catalog run with the default
        # starter. The kind decides, on the detail as on the row.
        ("triggered", "analyst", "hunt-catalog", "catalog"),
    ],
)
def test_the_detail_states_the_starter_of_the_list_row(
    client: TestClient, kind: str, starter: str, started_by: str, expected: str
) -> None:
    hunt_id = _seed(client, kind=kind, starter=starter, started_by=started_by)
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    rows = {r["id"]: r for r in client.get("/api/v1/hunts").json()}
    assert detail["starter"] == expected
    assert detail["starter"] == rows[hunt_id]["starter"]
    # The stored kind stays the record. A campaign hunt sends `campaign`.
    assert detail["kind"] == kind


def test_the_detail_model_names_the_starter_field() -> None:
    assert HuntOut.model_fields["starter"].default == "analyst"
