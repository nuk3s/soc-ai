"""The Alerts row marks an escalate that Security Onion did not answer (panel 1.6.2, F10 C).

The case can exist, and the alert holds no escalated flag, because no attach
went out. The row read like a row that nobody had touched.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import escalations as esc_svc
from soc_ai.webui.alerts_query import AlertEvent, AlertGroup, GroupPage

from tests import test_escalate_no_answer as lost
from tests.test_escalate_reservation import _ALERT, _RULE, _backdate, _db, _press


@pytest.fixture
def grid() -> lost._Grid:
    return lost._Grid()


@pytest.fixture
def client(settings_kratos: Settings, grid: lost._Grid) -> Iterator[TestClient]:
    yield from lost.client.__wrapped__(settings_kratos, grid)  # type: ignore[attr-defined]


def _list(client: TestClient, *, links: bool = True) -> tuple[dict[str, Any], list[str]]:
    """The one row of the list, and the claimed ids that the grid read got."""
    asked: list[str] = []

    async def fetch(*_a: Any, claimed_ids: Any = (), **_kw: Any) -> GroupPage:
        asked.extend(claimed_ids)
        group = AlertGroup(
            rule_name=_RULE,
            count=2,
            severity="high",
            latest_ts="2026-12-24T10:00:00Z",
            latest_id=_ALERT,
            unconfirmed_count=len(asked),
        )
        return GroupPage([group], 2)

    async def siblings(*_a: Any, **_kw: Any) -> None:
        return None

    with (
        patch("soc_ai.webui.alerts_query.fetch_groups", fetch),
        patch("soc_ai.api.webui.routes_alerts._read_siblings", siblings),
    ):
        params = {"links": "true"} if links else {}
        body = client.get("/api/v1/alerts", params=params).json()
    return body["groups"][0], asked


def _events(client: TestClient) -> dict[str, Any]:
    events = [
        AlertEvent(
            es_id=es_id,
            timestamp="2026-12-24T10:00:00Z",
            src="192.0.2.1",
            dst="192.0.2.2",
            host="h",
            severity="high",
        )
        for es_id in (_ALERT, "alert-filesrv-0002")
    ]

    async def fetch(*_a: Any, **_kw: Any) -> list[AlertEvent]:
        return events

    with patch("soc_ai.webui.alerts_query.fetch_group_events", fetch):
        body = client.get("/api/v1/alerts/events", params={"rule_name": _RULE}).json()
    return {e["id"]: e["escalationNote"] for e in body}


def test_a_lost_escalate_marks_the_row_and_its_event(client: TestClient, grid: lost._Grid) -> None:
    grid.faults = ["504"]
    _press(client)

    row, asked = _list(client)
    assert asked == [_ALERT]
    assert row["unconfirmedEscalations"] == 1
    notes = _events(client)
    assert "got no answer" in notes[_ALERT]
    assert notes["alert-filesrv-0002"] is None

    # The mark stays while the claim is open, also after the settling window.
    _backdate(client, minutes=60)
    assert _list(client)[1] == [_ALERT]


def test_a_confirmed_escalate_has_no_mark(client: TestClient) -> None:
    """Negative control: Security Onion answered, so the ledger holds the case."""
    assert _press(client)["escalated"] == 1
    row, asked = _list(client)
    assert (asked, row["unconfirmedEscalations"]) == ([], 0)
    assert _events(client)[_ALERT] is None


def test_a_claim_of_a_press_that_still_works_has_no_mark(client: TestClient) -> None:
    _db(client, lambda db: esc_svc.claim(db, [_ALERT], actor="now"))
    assert _list(client)[1] == []
    assert _events(client)[_ALERT] is None


def test_only_the_alerts_page_pays_for_the_mark(client: TestClient, grid: lost._Grid) -> None:
    grid.faults = ["504"]
    _press(client)
    assert _list(client, links=False)[1] == []


def test_the_list_answers_when_the_ledger_cannot_be_read(
    client: TestClient, grid: lost._Grid
) -> None:
    grid.faults = ["504"]
    _press(client)

    async def broken(*_a: Any, **_kw: Any) -> None:
        raise RuntimeError("store")

    with patch.object(esc_svc, "stranded", broken):
        row, asked = _list(client)
    assert (asked, row["unconfirmedEscalations"]) == ([], 0)
