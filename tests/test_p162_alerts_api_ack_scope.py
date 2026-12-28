"""The scope of an acknowledge that writes one alert (dogfood of the 1.6.2 panel, AL-18).

The card "Acknowledge alert" showed "Acknowledge this alert" beside
"Acknowledge rule · 1 alert", and the two buttons wrote the same one alert.
The scope is now "alert" when the plan holds only the alert of the
investigation, and the console then shows one button. The count alone does not
decide it: one alert in the plan can be another alert of the rule. The data is
synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from tests.test_dogfood_20261006_investigation import (
    _ACK,
    _ev,
    _seed,
    _seed_tp_on,
    _write_tool,
    client,
)

__all__ = ["client"]

OWN = _ev("own", "192.0.2.1")
OTHER = _ev("e1", "192.0.2.2")
HELD = _ev("e3", "192.0.2.3")


def _run(client: TestClient) -> str:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    asyncio.run(_seed_tp_on(client, "e3"))
    return inv_id


def _scope(
    client: TestClient,
    inv_id: str,
    group: Sequence[Any],
    *,
    own_acked: bool = False,
) -> dict[str, Any]:
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=group)),
        patch("soc_ai.webui.alerts_query.count_group_events", AsyncMock(return_value=500)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=own_acked)),
    ):
        res = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope")
    assert res.status_code == 200, res.text
    return dict(res.json())


def test_a_plan_of_the_own_alert_alone_has_the_scope_alert(client: TestClient) -> None:
    body = _scope(client, _run(client), [OWN])
    assert body["scope"] == "alert"
    assert (body["count"], body["hosts"], body["held"]) == (1, 1, 0)
    # The sentence of the plan stays.
    assert body["sentence"] == (
        "Acknowledge 1 alert of this rule from the last 7 days on 1 machine."
    )


def test_the_scope_alert_still_names_the_alerts_that_stay_open(client: TestClient) -> None:
    body = _scope(client, _run(client), [OWN, HELD])
    assert body["scope"] == "alert"
    assert (body["count"], body["held"]) == (1, 1)
    assert body["sentence"].endswith(
        "soc-ai leaves 1 alert with a true positive or needs more info verdict open."
    )


def test_the_own_alert_outside_the_window_has_the_scope_alert(client: TestClient) -> None:
    """The read of the rule holds a held alert only, and the plan adds the own alert."""
    body = _scope(client, _run(client), [HELD])
    assert (body["scope"], body["count"], body["held"]) == ("alert", 1, 1)


def test_control_one_other_alert_keeps_the_scope_group(client: TestClient) -> None:
    body = _scope(client, _run(client), [OWN, OTHER])
    assert (body["scope"], body["count"]) == ("group", 2)


def test_control_a_plan_of_one_other_alert_keeps_the_scope_group(client: TestClient) -> None:
    """The own alert is acknowledged. The one alert of the plan is another alert of the rule."""
    body = _scope(client, _run(client), [OTHER], own_acked=True)
    assert (body["scope"], body["count"]) == ("group", 1)


def test_control_a_plan_with_no_alert_keeps_the_scope_group(client: TestClient) -> None:
    body = _scope(client, _run(client), [HELD], own_acked=True)
    assert (body["scope"], body["count"]) == ("group", 0)


def test_control_a_group_over_the_cap_keeps_the_scope_group(client: TestClient) -> None:
    """The press of the rule leaves the card open for the next alerts, so the two differ."""
    from soc_ai.api.webui.routes_alert_actions import _ACK_CAP

    inv_id = _run(client)
    held = {f"h{n}" for n in range(_ACK_CAP)}
    group = [OWN, *(_ev(es_id, "192.0.2.9") for es_id in sorted(held))]
    with patch("soc_ai.api.webui.routes_actions._held_alert_ids", AsyncMock(return_value=held)):
        body = _scope(client, inv_id, group)
    assert (body["scope"], body["count"]) == ("group", 1)
    assert "more alerts of this rule remain." in body["sentence"]


@pytest.mark.parametrize("press", ["alert", "group"])
def test_each_press_writes_the_one_alert(client: TestClient, press: str) -> None:
    inv_id = _run(client)
    calls: list[dict[str, Any]] = []
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[OWN, HELD])),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        body = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": press}
        ).json()
    assert body["status"] == "executed"
    assert [c["alert_id"] for c in calls] == ["own"]
