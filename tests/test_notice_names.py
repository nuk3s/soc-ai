"""A Zeek notice has one name on the Alerts page and on its investigation.

The Alerts page names the row of an ``ATTACK`` notice after ``notice.note``.
The start of an investigation named it after ``event.dataset``, so each notice
investigation was "zeek.notice". The row reads its verdict by its name, so it
stayed "Untriaged" after the investigation ended (panel review of 1.6.2, F12).

The negative controls: an operational notice is in the row "zeek.notice" of
the page, so it keeps that name. A grid that does not answer keeps the stored
name and never blocks a new start.

The data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from elastic_transport import ConnectionTimeout
from elasticsearch import ApiError
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_hunts import resolve_alert_for_hunt
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.so_client import fields
from soc_ai.store import investigations as inv_svc
from soc_ai.webui.alerts_query import AlertGroup, GroupPage

from tests.anchor_grid import install
from tests.test_pending_action_rows import _seed

NOTE = "ATTACK::Execution_Service_Creation"
ATTACK_NOTICE = {"event": {"dataset": "zeek.notice"}, "notice": {"note": NOTE}}
OPERATIONAL_NOTICE = {
    "event": {"dataset": "zeek.notice"},
    "notice": {"note": "CaptureLoss::Too_Much_Loss"},
}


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


# ── The rule ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("source", "name"),
    [
        (ATTACK_NOTICE, NOTE),
        ({"event.dataset": "zeek.notice", "notice.note": [NOTE]}, NOTE),
        (OPERATIONAL_NOTICE, "zeek.notice"),
        ({"event": {"dataset": "zeek.notice"}}, "zeek.notice"),
        # The note counts on a Zeek notice only.
        ({"event": {"dataset": "zeek.conn"}, "notice": {"note": NOTE}}, "zeek.conn"),
        # A rule name comes first.
        ({**ATTACK_NOTICE, "rule": {"name": "ET SCAN thing"}}, "ET SCAN thing"),
        ({"event": {"category": "network"}}, "network"),
        ({}, None),
    ],
)
def test_the_name_of_a_document(source: dict[str, Any], name: str | None) -> None:
    assert fields.detection_name_of_source(source) == name


def test_the_name_with_no_notice_rows_on_the_page() -> None:
    """With the extra detections off, the page has no row for the note."""
    assert fields.detection_name_of_source(ATTACK_NOTICE, notices_by_note=False) == "zeek.notice"


@pytest.mark.parametrize(
    ("source", "extra", "name"),
    [
        (ATTACK_NOTICE, True, NOTE),
        (ATTACK_NOTICE, False, "zeek.notice"),
        (OPERATIONAL_NOTICE, True, "zeek.notice"),
    ],
)
def test_the_start_names_a_notice_as_the_page_does(
    source: dict[str, Any], extra: bool, name: str
) -> None:
    elastic: Any = SimpleNamespace(
        search=AsyncMock(return_value=SimpleNamespace(hits=[{"_id": "n1", "_source": source}]))
    )
    settings: Any = SimpleNamespace(events_index_pattern="logs-*", webui_extra_detections=extra)
    assert asyncio.run(resolve_alert_for_hunt(elastic, settings, "n1")) == (True, name)


# ── From the press to the row ────────────────────────────────────────────


class _Manager:
    """A hunt manager that stores the row of the start and runs no model."""

    def __init__(self) -> None:
        self.names: list[str | None] = []

    async def start(
        self,
        state: Any,
        *,
        alert_id: str,
        started_by: str,
        rule_name: str | None = None,
        **_: Any,
    ) -> str:
        self.names.append(rule_name)
        async with state.db_sessionmaker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=alert_id, started_by=started_by, rule_name=rule_name
            )
            return str(inv.id)


@pytest.fixture
def manager() -> Iterator[_Manager]:
    mgr = _Manager()
    with patch("soc_ai.webui.hunt_manager.get_manager", return_value=mgr):
        yield mgr


def _finalize(client: TestClient, inv_id: str) -> None:
    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await inv_svc.finalize(
                db, inv_id, status="complete", verdict="needs_more_info", confidence=0.3, report={}
            )

    asyncio.run(go())


def _row(client: TestClient) -> dict[str, Any]:
    group = AlertGroup(
        rule_name=NOTE,
        count=1,
        severity="HIGH",
        latest_ts="2026-06-17T14:46:22Z",
        latest_id="n1",
        kind="notice",
    )
    with patch(
        "soc_ai.api.webui_api.aq.fetch_groups", AsyncMock(return_value=GroupPage([group], 1))
    ):
        res = client.get("/api/v1/alerts")
    assert res.status_code == 200, res.text
    row: dict[str, Any] = res.json()["groups"][0]
    return row


def test_the_row_of_a_notice_has_the_verdict_of_its_investigation(
    client: TestClient, manager: _Manager
) -> None:
    install(client, alerts={"n1"}, sources={"n1": ATTACK_NOTICE})
    assert _row(client)["verdict"] == "untriaged"

    started = client.post("/api/v1/hunt", json={"alert_id": "n1"})
    assert started.status_code == 200, started.text
    inv_id = started.json()["investigation_id"]
    _finalize(client, inv_id)

    row = _row(client)
    assert (row["verdict"], row["invId"]) == ("needs_more_info", inv_id)
    assert client.get(f"/api/v1/investigations/{inv_id}").json()["name"] == NOTE


@pytest.mark.parametrize(
    ("source", "name", "kind"),
    [
        (ATTACK_NOTICE, NOTE, "notice"),
        (OPERATIONAL_NOTICE, "zeek.notice", "notice"),
        # NEGATIVE CONTROLS: a name that is no name of a notice keeps the default.
        ({"rule": {"name": "ET SCAN thing"}}, "ET SCAN thing", "suricata"),
        ({"rule": {"name": "ATTACK [test] thing"}}, "ATTACK [test] thing", "suricata"),
    ],
)
def test_the_start_stores_the_type_of_a_notice(
    client: TestClient, manager: _Manager, source: dict[str, Any], name: str, kind: str
) -> None:
    """The drawer finds the alerts of an investigation by its name and its type.

    An investigation that failed before its alert was loaded kept the default
    type, so the question of Escalate said that no alert of the notice fired.
    """
    install(client, alerts={"n1"}, sources={"n1": source})
    inv_id = client.post("/api/v1/hunt", json={"alert_id": "n1"}).json()["investigation_id"]
    read = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert (read["name"], read["kind"], read["meta"]["eventAt"]) == (name, kind, "")


# ── A new investigation of a row that an older release stored ────────────


def _old_row(
    client: TestClient, run_id: str, *, name: str | None = "zeek.notice", kind: str = "notice"
) -> None:
    _seed(client, run_id, alert_id=f"es-{run_id}", verdict="needs_more_info", kind=kind)

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            inv = await db.get(inv_svc.Investigation, run_id)
            inv.rule_name = name
            await db.commit()

    asyncio.run(go())


def _again(client: TestClient, route: str, run_id: str) -> Any:
    if route == "rehunt":
        return client.post("/api/v1/investigations/rehunt", json={"inv_ids": [run_id]})
    return client.post(f"/api/v1/investigations/{run_id}/request-more-info")


ROUTES = ["rehunt", "request-more-info"]


@pytest.mark.parametrize("route", ROUTES)
# An investigation that failed before its alert context keeps the birth kind.
@pytest.mark.parametrize("kind", ["notice", "suricata"])
def test_a_second_investigation_of_an_old_row_starts_with_the_note(
    client: TestClient, manager: _Manager, route: str, kind: str
) -> None:
    install(client, alerts={"es-OLD"}, sources={"es-OLD": ATTACK_NOTICE})
    _old_row(client, "OLD", kind=kind)
    res = _again(client, route, "OLD")
    assert res.status_code == 200, res.text
    assert manager.names == [NOTE]


@pytest.mark.parametrize("route", ROUTES)
def test_an_alert_that_left_the_grid_keeps_the_stored_name(
    client: TestClient, manager: _Manager, route: str
) -> None:
    install(client)
    _old_row(client, "OLD")
    res = _again(client, route, "OLD")
    assert res.status_code == 200, res.text
    assert manager.names == ["zeek.notice"]


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize(
    "error",
    [
        TimeoutError(),
        ConnectionTimeout("no answer"),
        ApiError("bad", meta=SimpleNamespace(status=503), body={}),  # type: ignore[arg-type]
    ],
)
def test_a_grid_that_does_not_answer_keeps_the_stored_name_and_starts(
    client: TestClient, manager: _Manager, route: str, error: Exception
) -> None:
    _old_row(client, "OLD")
    lookup = AsyncMock(side_effect=error)
    with patch("soc_ai.api.webui.routes_hunts.resolve_alert_for_hunt", lookup):
        res = _again(client, route, "OLD")
    assert res.status_code == 200, res.text
    assert manager.names == ["zeek.notice"]
    lookup.assert_awaited_once()


def test_one_batch_waits_for_a_dead_grid_once(client: TestClient, manager: _Manager) -> None:
    """The second notice starts with its stored name and asks the grid no more.
    A row with no name still needs the grid, so the batch skips it."""
    _old_row(client, "OLD1")
    _old_row(client, "OLD2")
    _old_row(client, "BARE", name=None)
    lookup = AsyncMock(side_effect=TimeoutError())
    with patch("soc_ai.api.webui.routes_hunts.resolve_alert_for_hunt", lookup):
        res = client.post(
            "/api/v1/investigations/rehunt", json={"inv_ids": ["OLD1", "OLD2", "BARE"]}
        )
    assert res.status_code == 200, res.text
    assert manager.names == ["zeek.notice", "zeek.notice"]
    assert res.json()["skipped"] == [{"invId": "BARE", "reason": "grid_unavailable"}]
    lookup.assert_awaited_once()


def test_a_named_rule_asks_the_grid_for_no_name(client: TestClient, manager: _Manager) -> None:
    _old_row(client, "OLD", name="ET SCAN thing", kind="suricata")
    lookup = AsyncMock(return_value=(True, "other"))
    with patch("soc_ai.api.webui.routes_hunts.resolve_alert_for_hunt", lookup):
        assert _again(client, "rehunt", "OLD").status_code == 200
    assert manager.names == ["ET SCAN thing"]
    lookup.assert_not_awaited()
