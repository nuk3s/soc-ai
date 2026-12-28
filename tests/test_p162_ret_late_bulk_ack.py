"""A bulk acknowledge of investigations reads no cover of the rule (minor of AL-18).

Each acknowledge made one more grid read, which can take 3 seconds, and the bulk
press did not use the answer. The data is synthetic.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_actions

from tests.test_dogfood_20261006_investigation import _ACK, _ev, _seed, _write_tool
from tests.test_investigation_bulk_handler import (
    _ack_tool,
    _plan,
    _press,
    _preview,
    _seed_ack,
    client,
)

__all__ = ["client"]


def test_a_bulk_acknowledge_makes_no_read_of_the_other_alerts(client: TestClient) -> None:
    ids = _seed_ack(client, 3)
    calls: list[str] = []
    read = AsyncMock(return_value="group")
    with (
        patch.object(routes_actions, "_covered_by_one", read),
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[])),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_ack_tool(calls)),
        patch("soc_ai.api.webui._timeline._alert_currently_acked", AsyncMock(return_value=False)),
    ):
        answer = _preview(client, ids=ids)
        assert _plan(answer, "acknowledge")["applies"] == 3
        press: dict[str, Any] = _press(client, answer, "acknowledge")
    # The writes and the counts are the same as before.
    assert sorted(calls) == [f"alert-a{i}" for i in range(3)]
    assert (press["state"], press["done"], press["alerts"]) == ("done", 3, 3)
    read.assert_not_called()


@pytest.mark.parametrize("acked", [False, True], ids=["written", "done-already"])
def test_a_press_with_no_use_for_the_cover_makes_no_read(client: TestClient, acked: bool) -> None:
    """The card reads the answer, so its press still makes the read."""
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    read = AsyncMock(return_value=([_ev("own", "192.0.2.1")], True))
    with (
        patch.object(routes_actions, "_read_group", read),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=acked)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool([], {"ok": True})),
    ):

        def press(**more: Any) -> dict[str, Any]:
            res = client.post(
                f"/api/v1/investigations/{inv_id}/actions/0/execute",
                json={"scope": "alert", **more},
            )
            assert res.status_code == 200, res.text
            return dict(res.json())

        out = press(cover=False)
        assert (out["count"], out["covered"]) == (0 if acked else 1, "alert")
        read.assert_not_called()
        assert press()["covered"] == "group"
        read.assert_awaited_once()
