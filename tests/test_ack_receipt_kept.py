"""A repeat acknowledge by route keeps the receipt of the first write (range, ACK2-4).

The range, 2026-12-21: the card read "anonymous executed this action.
2026-12-19 19:51 UTC | Alert acknowledged in Security Onion." A second
POST of the execute route with the scope "alert" found the alert
acknowledged, made no write, and stored a new receipt "Already
acknowledged". The card then lost the person and the time of the write.

The data is synthetic: placeholder ids and rule names.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import _timeline

from tests.test_dogfood_20261006_investigation import (
    _ACK,
    _receipts,
    _seed,
    _write_tool,
    client,
)

__all__ = ["client"]


def _press(client: TestClient, inv_id: str, *, acked: bool, calls: list[Any]) -> dict[str, Any]:
    with (
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=acked)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        res = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        )
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _card(client: TestClient, inv_id: str) -> dict[str, Any]:
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=True)):
        action: dict[str, Any] = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"][0]
    return action


def test_a_repeat_press_keeps_the_receipt_of_the_write(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    calls: list[Any] = []
    first = _press(client, inv_id, acked=False, calls=calls)
    assert first["detail"] == "Alert acknowledged in Security Onion."
    before = _card(client, inv_id)

    again = _press(client, inv_id, acked=True, calls=calls)

    assert [c["alert_id"] for c in calls] == ["own"]
    assert again["status"] == "executed"
    assert again["detail"] == "This alert is already acknowledged in Security Onion."
    (receipt,) = _receipts(client, inv_id)
    assert receipt.get("note") is None
    after = _card(client, inv_id)
    assert after["appliedAt"] == before["appliedAt"]
    assert after["appliedDetail"] == before["appliedDetail"]
    assert after.get("appliedNote") == before.get("appliedNote")


def test_control_a_first_press_on_an_acknowledged_alert_stores_its_receipt(
    client: TestClient,
) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    calls: list[Any] = []
    _press(client, inv_id, acked=True, calls=calls)
    assert calls == []
    (receipt,) = _receipts(client, inv_id)
    assert receipt["note"] == "already_acknowledged"


@pytest.mark.parametrize(
    ("acked", "alert", "note"),
    [(0, "already", "Already acknowledged"), (0, None, None), (3, "already", None)],
)
def test_a_group_press_that_wrote_nothing_reads_as_already_acknowledged(
    acked: int, alert: str | None, note: str | None
) -> None:
    """Another press wrote each alert first, so the card names no person (NY-06)."""
    receipt = {
        "index": 0,
        "tool_name": "ack_alert",
        "success": True,
        "by": "analyst-1",
        "group": True,
        "acked": acked,
        "alert": alert,
    }
    event = SimpleNamespace(kind="action_executed", payload=receipt, sequence=1)
    (action,) = _timeline._build_actions([event], {"recommended_actions": [_ACK]})
    assert (action.applied, action.appliedNote) == (True, note)
