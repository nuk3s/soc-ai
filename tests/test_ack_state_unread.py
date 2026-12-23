"""The page states when it could not read the state of the alert (range, 2026-12-21, ACK2-5).

The range: a read of 42 investigations in one loop stated 3 acknowledged
alerts as not acknowledged. The probe of the alert state has a bound of
0.75 s at the default, and under load it gave no answer. The page read that
as an open alert. A second read stated each alert as acknowledged. The card
now states that soc-ai could not read the state. The scope of one alert
also reads the state: an acknowledged alert gave count 1 and the sentence
of a write.

The data is synthetic: placeholder ids and rule names.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from tests.test_dogfood_20261006_investigation import _ACK, _seed, client

__all__ = ["client"]

_UNREAD = (
    "soc-ai could not read the state of the alert from the grid. "
    "Security Onion can already hold the alert acknowledged."
)


def _card(client: TestClient, inv_id: str, state: Any) -> dict[str, Any]:
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=state)):
        action: dict[str, Any] = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"][0]
    return action


def test_the_card_states_a_read_of_the_alert_state_that_did_not_answer(
    client: TestClient,
) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    action = _card(client, inv_id, None)
    assert action["applied"] is False
    assert action["pendingNote"] == _UNREAD


def test_control_a_read_that_answered_adds_no_sentence(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    assert _card(client, inv_id, False)["pendingNote"] is None
    assert _card(client, inv_id, True)["applied"] is True


def test_the_scope_of_one_acknowledged_alert_states_no_write(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[])),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=True)),
    ):
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert (body["scope"], body["count"]) == ("alert", 0)
    assert body["sentence"] == "This alert is already acknowledged in Security Onion."


def test_control_the_scope_of_one_open_alert_states_the_write(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[])),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)),
    ):
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert (body["scope"], body["count"]) == ("alert", 1)
    assert body["sentence"] == "Acknowledge this alert in Security Onion."
