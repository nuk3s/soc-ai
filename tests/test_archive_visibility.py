"""Each list leaves out the archived records by default (plan section 4, item 5).

The test seeds one archived and one live record of each type that holds the
archive state, then calls every GET route of the app that takes no path
parameter. The text of the archived record must be absent from each answer,
unless the route is in :data:`ARCHIVE_VISIBLE_ROUTES` with a reason, or in
:data:`LANE_PENDING` with the lane that adds the filter. A new list route is
in the sweep with no change here.

Positive controls: the live record of each type is on its list, and the
Archived view of a store reader shows the archived record.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import archive as archive_store
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Campaign, Hunt, Investigation, Lead
from sqlalchemy import update

from tests.conftest_security import _mock_grid_search

ADMIN_PW = "archive-visibility-admin-pw"

# The text of each archived record. Each must be absent from every list.
ARCHIVED = {
    "investigation": "ARCHIVEDMARKERINV",
    "hunt": "ARCHIVEDMARKERHUNT",
    "lead": "archivedmarkerlead.example",
    "campaign": "ARCHIVEDMARKERCAMPAIGN",
}
LIVE = {
    "investigation": "LIVEMARKERINV",
    "hunt": "LIVEMARKERHUNT",
    "lead": "livemarkerlead.example",
    "campaign": "LIVEMARKERCAMPAIGN",
}

# The GET routes that show an archived record on purpose, with the reason.
# An entry needs a reason that an analyst would accept.
ARCHIVE_VISIBLE_ROUTES: dict[str, str] = {
    "/api/v1/by-itself": (
        "It counts the work that soc-ai did in the range. An archive later does not undo "
        "that work, and each row states in `archived` how many of its items are in the archive."
    ),
}

# The GET routes whose filter lands with the lane that owns the route file.
# The lane removes its entry when its filter lands. A pending route is not
# asserted, so the lanes merge in any order.
LANE_PENDING: dict[str, str] = {}


@pytest.fixture
def client(audit_settings: Settings) -> Iterator[TestClient]:
    settings = audit_settings.model_copy(
        update={"bootstrap_admin_password": SecretStr(ADMIN_PW), "api_rate_limit_per_min": 0}
    )
    fake_es = AsyncMock()
    fake_es.search = AsyncMock(side_effect=_mock_grid_search)
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
        TestClient(create_app(), raise_server_exceptions=False) as test_client,
    ):
        res = test_client.post("/api/v1/login", json={"username": "admin", "password": ADMIN_PW})
        assert res.status_code == 200, res.text
        _seed(test_client)
        yield test_client


def _seed(client: TestClient) -> None:
    async def work(maker: Any) -> None:
        now = utcnow()
        ids: dict[str, dict[str, Any]] = {"archived": {}, "live": {}}
        for side, marks in (("archived", ARCHIVED), ("live", LIVE)):
            async with maker() as db:
                inv = await inv_svc.create(
                    db,
                    alert_es_id=f"alert-{side}",
                    started_by="seed",
                    rule_name=marks["investigation"],
                    src_ip="10.0.0.5",
                    dest_ip="203.0.113.9",
                )
                await db.execute(
                    update(Investigation)
                    .where(Investigation.id == inv.id)
                    .values(
                        status="complete",
                        verdict="needs_more_info",
                        summary=marks["investigation"],
                        event_at=now - timedelta(hours=1),
                        finished_at=now,
                    )
                )
                hunt = await hunt_svc.create(db, objective=marks["hunt"], started_by="seed")
                await db.execute(
                    update(Hunt)
                    .where(Hunt.id == hunt.id)
                    .values(status="complete", finished_at=now, narrative=marks["hunt"])
                )
                lead = Lead(
                    status="open",
                    shadow=False,
                    entities_json=[["host", marks["lead"]]],
                    kinds_json=["alert"],
                )
                campaign = Campaign(
                    status="active",
                    seed_run_id=inv.id,
                    title=marks["campaign"],
                    bottom_line=marks["campaign"],
                    first_event=now - timedelta(days=2),
                    last_event=now - timedelta(days=1),
                    member_count=1,
                    detail={},
                    built_at=now,
                )
                db.add_all([lead, campaign])
                await db.commit()
                ids[side] = {
                    "investigation": inv.id,
                    "hunt": hunt.id,
                    "lead": lead.id,
                    "campaign": campaign.id,
                }
        for model, key in (
            (Investigation, "investigation"),
            (Hunt, "hunt"),
            (Lead, "lead"),
            (Campaign, "campaign"),
        ):
            async with maker() as db:
                written = await archive_store.archive(
                    db, model, [ids["archived"][key]], by="seed", reason="test", press_id=1
                )
                assert len(written) == 1

    asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]


def _list_routes(client: TestClient) -> list[APIRoute]:
    out = []
    for route in client.app.routes:  # type: ignore[attr-defined]
        if not isinstance(route, APIRoute) or "GET" not in route.methods:
            continue
        if route.dependant.path_params or not route.path.startswith("/api/v1/"):
            continue
        out.append(route)
    return out


def _query(route: APIRoute) -> dict[str, str]:
    """A value for each required query parameter: the first of a Literal, else a text."""
    from typing import Literal, get_args, get_origin

    out: dict[str, str] = {}
    for param in route.dependant.query_params:
        if not param.field_info.is_required():
            continue
        base = param.field_info.annotation
        if get_origin(base) is Literal:
            out[param.alias] = str(get_args(base)[0])
        else:
            out[param.alias] = LIVE["investigation"]
    return out


def test_no_list_shows_an_archived_record(client: TestClient) -> None:
    leaks: dict[str, list[str]] = {}
    answered = 0
    for route in _list_routes(client):
        if route.path in ARCHIVE_VISIBLE_ROUTES or route.path in LANE_PENDING:
            continue
        res = client.get(route.path, params=_query(route))
        if res.status_code != 200:
            continue
        answered += 1
        text = res.text
        found = [kind for kind, mark in ARCHIVED.items() if mark in text]
        if found:
            leaks[route.path] = found
    assert answered >= 50, answered
    assert not leaks, (
        "These lists show an archived record. Add archived_cond to the reader, or add the "
        f"route to ARCHIVE_VISIBLE_ROUTES with a reason: {leaks}"
    )


def test_the_live_record_of_each_type_is_on_its_list(client: TestClient) -> None:
    """The control: the sweep reads lists that hold the seeded records."""
    assert LIVE["investigation"] in client.get("/api/v1/investigations").text
    assert LIVE["hunt"] in client.get("/api/v1/hunts").text
    assert ARCHIVED["investigation"] not in client.get("/api/v1/investigations").text
    assert ARCHIVED["hunt"] not in client.get("/api/v1/hunts").text
    assert ARCHIVED["campaign"] not in client.get("/api/v1/campaigns").text

    # The campaign engine rebuilds the campaigns on the read of the route, so
    # the store reader is the control for the seeded campaigns.
    async def campaigns(maker: Any) -> tuple[list[str], list[str]]:
        from soc_ai.campaigns import service as campaign_svc

        async with maker() as db:
            live = [r.title for r in await campaign_svc.list_campaigns(db, active_only=False)]
            gone = [
                r.title
                for r in await campaign_svc.list_campaigns(db, active_only=False, archived="only")
            ]
            return live, gone

    live, gone = asyncio.run(campaigns(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]
    assert ARCHIVED["campaign"] not in live
    assert ARCHIVED["campaign"] in gone


def test_the_by_itself_list_counts_the_archived_record_that_it_names(client: TestClient) -> None:
    """The reason of its entry above: a row that names an archived record states it."""
    rows = {row["type"]: row for row in client.get("/api/v1/by-itself").json()["rows"]}
    lead = rows["lead_opened"]
    assert any(ARCHIVED["lead"] in name for name in lead["subjects"])
    assert (lead["count"], lead["archived"]) == (2, 1)
    unstated = [
        type_
        for type_, row in rows.items()
        if not row["archived"] and any(mark in str(row) for mark in ARCHIVED.values())
    ]
    assert not unstated, unstated


def test_each_listed_route_exists(client: TestClient) -> None:
    """An entry for a route that is gone fails, so the two lists stay true."""
    paths = {route.path for route in _list_routes(client)}
    stale = (set(ARCHIVE_VISIBLE_ROUTES) | set(LANE_PENDING)) - paths
    assert not stale, stale


def test_an_archived_true_positive_with_a_waiting_action_waits_on_nobody(
    settings_kratos: Settings,
) -> None:
    """The scan of the true positives that wait leaves out an archived run.

    The scan feeds ``pending_actions`` of Needs you and the waiting marks of
    the hosts, the alert groups, the threats and the entity page. Before the
    archive the run counts. After it, no count of Needs you holds it.
    """
    from soc_ai.webui.alerts_query import GroupPage

    from tests.test_needs_you_count import _ESCALATE, _seed_run

    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        TestClient(create_app()) as client,
        patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=GroupPage([], 0))),
    ):
        _seed_run(client, "INV-TP", alert_id="es-tp", verdict="true_positive", actions=[_ESCALATE])
        keys = ("pending_actions", "investigations_waiting", "decisions", "total")
        before = client.get("/api/v1/needs-you").json()
        assert before["pending_actions"] == 1

        async def go() -> None:
            async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
                await archive_store.archive(
                    db, Investigation, ["INV-TP"], by="casey", reason="old_no_action", press_id=1
                )

        asyncio.run(go())
        after = client.get("/api/v1/needs-you").json()
        assert {k: after[k] for k in keys} == dict.fromkeys(keys, 0)
        assert client.get("/api/v1/needs-you/items").json()["items"] == []
