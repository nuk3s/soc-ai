"""The acknowledge of one alert reads the alert again after a write with no answer (lane 2).

The execute route of an investigation writes one alert with "Acknowledge this
alert only", and the bulk Acknowledge of investigations replays that route.
After a write with no answer, soc-ai reads ``event.acknowledged`` of the alert
again. True: the write landed, and a press still stops on the slow grid. False
or no answer of the read: the write stays unconfirmed, because it can still end
after the read, and a press counts the alert as not confirmed.

The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.webui import bulk_writes
from soc_ai.webui.bulk_handlers.campaign import _ack_result

from tests.test_investigation_bulk_handler import (
    _do,
    _plan,
    _press,
    _preview,
    _seed_ack,
    client,
)

__all__ = ["client"]


@pytest.fixture(autouse=True)
def _no_pause() -> Iterator[None]:
    with patch.object(bulk_writes, "REREAD_PAUSE_S", 0.0):
        yield


def _timeout_tool(calls: list[str]) -> Any:
    from soc_ai.tools._registry import ToolSpec

    async def fn(alert_id: str, *, auth: Any, settings: Any = None) -> dict[str, Any]:
        calls.append(alert_id)
        raise httpx.ReadTimeout("read timed out")

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


def _execute(client: TestClient, inv_id: str, reread: Any) -> dict[str, Any]:
    calls: list[str] = []
    with (
        patch("soc_ai.tools.write_exec.get_tool", return_value=_timeout_tool(calls)),
        patch("soc_ai.api.webui._timeline._alert_currently_acked", AsyncMock(return_value=False)),
        patch("soc_ai.webui.bulk_writes.reread_acknowledged", reread),
    ):
        res = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        )
    assert res.status_code == 200, res.text
    assert len(calls) == 1
    body: dict[str, Any] = res.json()
    return body


def _executed(client: TestClient, inv_id: str) -> list[dict[str, Any]]:
    from soc_ai.store.models import InvestigationEvent
    from sqlalchemy import select

    async def work(db: Any) -> list[dict[str, Any]]:
        rows = await db.scalars(
            select(InvestigationEvent).where(
                InvestigationEvent.investigation_id == inv_id,
                InvestigationEvent.kind == "action_executed",
            )
        )
        return [dict(r.payload or {}) for r in rows.all()]

    found: list[dict[str, Any]] = _do(client, work)
    return found


def test_a_write_with_no_answer_that_landed_is_executed(client: TestClient) -> None:
    (inv_id,) = _seed_ack(client, 1)
    body = _execute(client, inv_id, AsyncMock(return_value=True))
    assert body["status"] == "executed"
    assert body["count"] == 1
    assert "A read after it found the alert acknowledged." in body["detail"]
    # A bulk press still stops on the slow grid.
    assert body["write_cause"] == "grid"
    assert [e.get("success") for e in _executed(client, inv_id)] == [True]


def test_a_write_with_no_answer_that_the_read_found_open_is_unconfirmed(
    client: TestClient,
) -> None:
    """Round 2 dogfood, safety S4: the write can still end after the read."""
    (inv_id,) = _seed_ack(client, 1)
    body = _execute(client, inv_id, AsyncMock(return_value=False))
    assert body["status"] == "error"
    assert body["write_cause"] == "grid"
    assert body["unconfirmed"] == 1
    assert _executed(client, inv_id) == []


def test_a_write_with_no_answer_and_no_read_stays_unconfirmed(client: TestClient) -> None:
    (inv_id,) = _seed_ack(client, 1)
    body = _execute(client, inv_id, AsyncMock(return_value=None))
    assert body["status"] == "error"
    assert body["unconfirmed"] == 1


def _press_two(client: TestClient, reread: Any) -> tuple[dict[str, Any], list[str]]:
    ids = _seed_ack(client, 2)
    calls: list[str] = []

    async def no_group(*_a: Any, **_k: Any) -> list[Any]:
        return []

    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", no_group),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_timeout_tool(calls)),
        patch("soc_ai.api.webui._timeline._alert_currently_acked", AsyncMock(return_value=False)),
        patch("soc_ai.webui.bulk_writes.reread_acknowledged", reread),
    ):
        answer = _preview(client, ids=ids)
        assert _plan(answer, "acknowledge")["alerts"] == 2
        press: dict[str, Any] = _press(client, answer, "acknowledge")
    return press, calls


def _parts(press: dict[str, Any]) -> int:
    return (
        press["alerts"]
        + press["alerts_failed"]
        + press["alerts_unconfirmed"]
        + press["alerts_no_write"]
    )


def test_an_investigation_press_stops_at_the_first_write_with_no_answer(
    client: TestClient,
) -> None:
    press, calls = _press_two(client, AsyncMock(return_value=None))
    assert len(calls) == 1
    assert press["held_back"] == 1
    assert (press["alerts"], press["alerts_unconfirmed"], press["alerts_no_write"]) == (0, 1, 1)
    assert _parts(press) == press["alerts_planned"] == 2


def test_an_investigation_press_counts_a_landed_write_and_still_stops(
    client: TestClient,
) -> None:
    press, calls = _press_two(client, AsyncMock(return_value=True))
    assert len(calls) == 1
    assert (press["done"], press["held_back"]) == (1, 1)
    assert (press["alerts"], press["alerts_failed"], press["alerts_no_write"]) == (1, 0, 1)
    assert press["cause"] == "grid"
    assert _parts(press) == 2


def test_an_investigation_press_counts_a_write_that_the_read_found_open_as_unconfirmed(
    client: TestClient,
) -> None:
    press, _calls = _press_two(client, AsyncMock(return_value=False))
    parts = (
        press["alerts"],
        press["alerts_failed"],
        press["alerts_unconfirmed"],
        press["alerts_no_write"],
    )
    assert parts == (0, 0, 1, 1)


def test_the_campaign_result_keeps_the_parts_of_its_failed_alerts() -> None:
    item, cause = _ack_result(
        "7", {"alerts": 2, "failed": 4, "heldBack": 3, "unconfirmed": 1, "cause": "grid"}
    )
    assert cause == "grid"
    parts = (item.alerts, item.alerts_failed, item.alerts_unconfirmed, item.alerts_no_write)
    assert parts == (2, 0, 1, 3)


def test_the_error_of_a_write_with_no_answer_states_that_security_onion_did_not_answer(
    client: TestClient,
) -> None:
    """Round 2 dogfood, bar R2-BAR-10: the row read "did not accept" for a write with no answer."""
    from soc_ai.tools.write_exec import GRID_CHECK

    (inv_id,) = _seed_ack(client, 1)
    body = _execute(client, inv_id, AsyncMock(return_value=None))
    assert body["error"] == f"Security Onion did not answer the acknowledge. {GRID_CHECK}"
