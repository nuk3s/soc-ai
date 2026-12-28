"""An acknowledge of a rule answers "group" while an alert older than 7 days is open (AL-18).

The press covers the last 7 days. The Alerts list decides by its own window
whether it hides the row. An answer with no cover kept the acknowledged rule on
the list of 24 hours. The data is synthetic.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from tests.test_dogfood_20261006_investigation import _ACK, _ev, _seed, _write_tool, client

__all__ = ["client"]


def test_an_open_alert_of_10_days_does_not_change_the_cover(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    calls: list[dict[str, Any]] = []

    async def read(*_a: Any, **kwargs: Any) -> list[Any]:
        """The grid holds two alerts of the last 7 days and one of 10 days."""
        week = [_ev("own", "192.0.2.1"), _ev("e1", "192.0.2.2")]
        old = [_ev("old", "192.0.2.3")]
        if kwargs.get("abs_from"):
            return old
        return week if kwargs.get("time_range") == "7d" else week + old

    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", read),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        res = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "group"}
        )
    body = res.json()
    assert (body["status"], body["count"], body["covered"]) == ("executed", 2, "group")
    assert body["detail"] == "Acknowledged 2 alerts of this rule from the last 7 days."
    assert len(calls) == 2
