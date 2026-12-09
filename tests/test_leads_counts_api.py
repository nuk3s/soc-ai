"""One read answers the lead count of every status (host page speed, 2026-11-24).

A host page sent twelve entity reads at once. Six of them were lead counts,
one for each tab and one for the open work of the hero, and each count
expanded the entity to every key of its machine again. ``GET /leads/counts``
answers the count of every status from one expansion and one scan.

The answer must be the answer of ``GET /leads/count`` for each status. The
comparison runs on a seeded store with campaign leads, hunts in each state, an
alias of the host, a user account named like the host, and leads of other
hosts. It runs with no entity and with each entity, with each window that
the lead tabs send, and with auto-hunt on and off.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_hunts import _LEAD_STATUS_FILTERS
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store.models import EntityObservation, Hunt, Lead

from tests.test_campaign_facts import seed_run
from tests.test_campaign_lead_tags import ACTOR, TARGET, THIRD, seed_machines

OTHER = "10.40.50.99"
UNKNOWN = "198.51.100.9"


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


def _ago(hours: float) -> datetime:
    """A stored time that many hours back from now. Relative, so no window rots."""
    return (datetime.now(UTC) - timedelta(hours=hours)).replace(tzinfo=None)


def _wire(hours: float) -> str:
    """The same time as the console sends it: ISO with the zone."""
    return (datetime.now(UTC) - timedelta(hours=hours)).isoformat()


def _auto_hunt(client: TestClient, on: bool) -> None:
    client.app.state.settings = client.app.state.settings.model_copy(  # type: ignore[attr-defined]
        update={"lead_auto_hunt": on}
    )


def _seed(client: TestClient) -> None:
    """Two campaign leads, and leads of each status and each hunt state."""

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            await seed_machines(db)
            await seed_run(db, "alert-1", src=ACTOR, dst=TARGET)
            plan: list[tuple[str, list[list[str]], float, float | None, str | None]] = [
                # status, entities, formed hours back, seen hours back, hunt status
                ("open", [["host", ACTOR]], 3, 2, None),
                ("open", [["host", "actor-a"]], 40, 30, None),
                ("open", [["host", ACTOR]], 24 * 6, 24 * 5, "complete"),
                ("open", [["host", ACTOR]], 24 * 10, None, None),
                ("hunting", [["host", ACTOR]], 24 * 6, 24 * 5, "running"),
                ("hunting", [["host", "ACTOR-A"]], 10, 9, "queued"),
                ("hunting", [["host", ACTOR]], 50, 49, "complete"),
                ("dismissed", [["host", ACTOR]], 24 * 25, 24 * 20, None),
                ("dismissed", [["host", ACTOR], ["user", "u1"]], 30, 1, None),
                ("promoted", [["host", TARGET]], 5, 1, "complete"),
                (
                    "fleet_condition",
                    [["host", ACTOR], ["host", TARGET], ["host", THIRD]],
                    80,
                    72,
                    None,
                ),
                ("open", [["user", ACTOR]], 4, 3, None),
                ("open", [["user", "actor-a"]], 4, 3, None),
                ("open", [["host", OTHER]], 2, 1, None),
                ("dismissed", [["host", OTHER]], 24 * 3, 24 * 2, None),
            ]
            for n, (status, entities, formed, seen, hunt_status) in enumerate(plan):
                lead = Lead(
                    status=status,
                    entities_json=entities,
                    kinds_json=["catalog_match"],
                    formed_at=_ago(formed),
                    shadow=False,
                )
                db.add(lead)
                await db.flush()
                if hunt_status is not None:
                    hunt_id = f"01HUNTCOUNTS{n:04d}"
                    db.add(Hunt(id=hunt_id, objective="x", status=hunt_status, lead_id=lead.id))
                    lead.hunt_id = hunt_id
                if seen is not None:
                    db.add(
                        EntityObservation(
                            entity_kind="host",
                            entity_key=str(entities[0][1]),
                            kind="catalog_match",
                            spec_id="catalog-x",
                            fingerprint=f"counts-{n}",
                            birth_weight=0.7,
                            born_at=_ago(seen),
                            first_seen_at=_ago(max(seen, formed)),
                            source="catalog",
                            lead_id=lead.id,
                        )
                    )
            await db.commit()

    asyncio.run(go())
    # The campaign route builds the campaign, and the step after it tags its leads.
    assert len(client.get("/api/v1/campaigns").json()["rows"]) == 1


def _get(client: TestClient, path: str, **params: str) -> dict[str, Any]:
    res = client.get(path, params=params)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


# The windows the lead tabs send: none, the presets of the page, and a custom
# window with an end.
_WINDOWS: tuple[tuple[float | None, float | None], ...] = (
    (None, None),
    (24, None),
    (24 * 7, None),
    (24 * 30, None),
    (96, 24),
)


@pytest.mark.parametrize("auto_hunt", [False, True])
def test_each_count_is_the_count_of_the_old_route(client: TestClient, auto_hunt: bool) -> None:
    _auto_hunt(client, auto_hunt)
    _seed(client)
    nonzero = 0
    for entity in (None, ACTOR, "actor-a", TARGET, UNKNOWN):
        for since_hours, until_hours in _WINDOWS:
            params: dict[str, str] = {}
            if entity is not None:
                params["entity"] = entity
            if since_hours is not None:
                params["since"] = _wire(since_hours)
            if until_hours is not None:
                params["until"] = _wire(until_hours)
            body = _get(client, "/api/v1/leads/counts", **params)
            assert set(body["counts"]) == set(_LEAD_STATUS_FILTERS)
            assert body["entity"] == entity
            for status in _LEAD_STATUS_FILTERS:
                old = _get(client, "/api/v1/leads/count", status=status, **params)
                assert body["counts"][status] == old, (entity, since_hours, until_hours, status)
                nonzero += old["total"] > 0
            assert (body["since"], body["until"]) == (
                body["counts"]["all"]["since"],
                body["counts"]["all"]["until"],
            )
    # The seed gives the comparison numbers to compare, or it proves nothing.
    assert nonzero > 100


def test_the_counts_of_a_host_leave_out_the_leads_of_other_hosts(client: TestClient) -> None:
    """NEGATIVE CONTROL: the entity filter of the new read still filters."""
    _auto_hunt(client, False)
    _seed(client)
    every = _get(client, "/api/v1/leads/counts")["counts"]
    host = _get(client, "/api/v1/leads/counts", entity=ACTOR)["counts"]
    other = _get(client, "/api/v1/leads/counts", entity=OTHER)["counts"]
    assert other["all"]["total"] == 2
    assert host["all"]["total"] < every["all"]["total"]
    # The lead on the alias of the machine joins the host. The lead on a user
    # account named like the alias does not.
    alias = _get(client, "/api/v1/leads/count", status="open", entity=ACTOR)["total"]
    assert host["open"]["total"] == alias
    assert host["all"]["in_campaign"] == 1


def test_the_counts_expand_the_entity_once(client: TestClient) -> None:
    from soc_ai.store import host_machines

    _seed(client)
    real = host_machines.entity_expansion
    calls: list[str] = []

    async def counted(db: Any, value: str) -> list[str]:
        calls.append(value)
        return await real(db, value)

    with patch.object(host_machines, "entity_expansion", counted):
        _get(client, "/api/v1/leads/counts", entity=ACTOR)
    assert calls == [ACTOR]


def test_the_counts_refuse_a_blank_entity_and_a_window_that_ends_first(
    client: TestClient,
) -> None:
    blank = client.get("/api/v1/leads/counts", params={"entity": "  "})
    assert blank.status_code == 422
    assert blank.json()["detail"]["reason"] == "entity_required"
    late = client.get("/api/v1/leads/counts", params={"since": _wire(1), "until": _wire(5)})
    assert late.status_code == 422
    assert late.json()["detail"]["reason"] == "bad_window"
