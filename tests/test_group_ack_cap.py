"""The group acknowledge of an action card states its cap of 199 alerts (review 3, Q16b).

Review 3, Q16b: a rule with 500 open alerts gave the scope "Acknowledge 199
alerts of this rule from the last 7 days on 1 machine." and the result
"Acknowledged 199 alerts of this rule from the last 7 days." Neither said
that 301 alerts remain. The read now asks for one alert more than the cap,
and both sentences state the cap and the alerts that remain.

The data is synthetic: placeholder ids, addresses and rule names.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from soc_ai.webui.alerts_query import AlertEvent

from tests.test_dogfood_20261006_investigation import _ACK, _seed, _write_tool, client

__all__ = ["client"]


def _events(n: int) -> list[AlertEvent]:
    return [
        AlertEvent(
            es_id=f"ev-{i:03d}",
            timestamp="2026-12-20T00:00:00Z",
            src="192.0.2.1",
            dst="192.0.2.200",
            severity="low",
            host="sensor",
            src_ip="192.0.2.1",
            dst_ip="192.0.2.200",
        )
        for i in range(n)
    ]


class _Fetch:
    """The group read: at most ``size`` of the ``total`` open alerts."""

    def __init__(self, total: int) -> None:
        self.total = total
        self.sizes: list[int] = []

    async def __call__(self, *_a: Any, size: int = 200, **_k: Any) -> list[AlertEvent]:
        self.sizes.append(size)
        return _events(min(size, self.total))


def _fixture(client: TestClient) -> str:
    return asyncio.run(_seed(client, alert_es_id="ev-000", rule_name="R", actions=[_ACK]))


def _grid(total: int, *, count: Any = None) -> Any:
    counter = count if count is not None else AsyncMock(return_value=total)
    return (
        patch("soc_ai.webui.alerts_query.fetch_group_events", _Fetch(total)),
        patch("soc_ai.webui.alerts_query.count_group_events", counter),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
    )


def test_the_scope_states_the_cap_and_the_alerts_that_remain(client: TestClient) -> None:
    inv_id = _fixture(client)
    fetch, count, probe = _grid(500)
    with fetch, count, probe:
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body["count"] == 199
    assert body["sentence"] == (
        "Acknowledge 199 alerts of this rule from the last 7 days on 1 machine. "
        "One press acknowledges at most 199 alerts. 301 more alerts of this rule remain."
    )


def test_the_result_states_the_alerts_that_remain(client: TestClient) -> None:
    inv_id = _fixture(client)
    calls: list[dict[str, Any]] = []
    fetch, count, probe = _grid(500)
    with (
        fetch,
        count,
        probe,
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
        patch("soc_ai.webui.bulk_writes.REREAD_PAUSE_S", 0),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert len(calls) == 199
    assert body["count"] == 199
    assert body["detail"].startswith(
        "Acknowledged 199 alerts of this rule from the last 7 days. "
        "One press acknowledges at most 199 alerts. 301 more alerts of this rule remain."
    )


def test_a_failed_count_still_states_that_alerts_remain(client: TestClient) -> None:
    inv_id = _fixture(client)
    fetch, count, probe = _grid(500, count=AsyncMock(side_effect=RuntimeError("down")))
    with fetch, count, probe:
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body["count"] == 199
    assert body["sentence"].endswith(
        "One press acknowledges at most 199 alerts. More alerts of this rule remain."
    )


def test_control_a_group_under_the_cap_states_no_cap(client: TestClient) -> None:
    inv_id = _fixture(client)
    counter = AsyncMock(return_value=199)
    fetch, count, probe = _grid(199, count=counter)
    with fetch, count, probe:
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body["count"] == 199
    assert "at most" not in body["sentence"]
    assert "remain" not in body["sentence"]
    # A group that the read holds whole takes no count.
    counter.assert_not_called()


# ── A second press takes the rest (owner default of Q16b) ──────────────────


def test_a_second_press_takes_the_next_alerts(client: TestClient) -> None:
    inv_id = _fixture(client)
    calls: list[dict[str, Any]] = []
    fetch, count, probe = _grid(500)
    with (
        fetch,
        count,
        probe,
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        first = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
        card = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"][0]
        again = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert first["detail"].endswith("Press Acknowledge again for the rest.")
    # The card stays pending and states what the first press did.
    assert card["applied"] is False
    assert card["pendingNote"].startswith("Acknowledged 199 alerts of this rule")
    assert again["status"] == "executed"
    assert again["detail"] != "Already executed. soc-ai did not repeat it."
    assert len(calls) == 2 * 199


def test_a_press_with_a_failed_write_can_be_pressed_again(client: TestClient) -> None:
    inv_id = _fixture(client)
    fetch, count, probe = _grid(3)

    class _OneFails:
        def __init__(self) -> None:
            self.calls = 0

        async def __call__(self, tool: str, args: dict[str, Any], **_kw: Any) -> Any:
            self.calls += 1
            if args["alert_id"] == "ev-001":
                return None, "HTTP 500: the write failed"
            return {"ok": True}, None

    writes = _OneFails()
    with fetch, count, probe, patch("soc_ai.tools.write_exec.execute_write_tool", writes):
        client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
        again = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert again["detail"] != "Already executed. soc-ai did not repeat it."
    assert writes.calls > 3


def test_control_a_whole_group_press_is_not_repeated(client: TestClient) -> None:
    inv_id = _fixture(client)
    calls: list[dict[str, Any]] = []
    fetch, count, probe = _grid(3)
    with (
        fetch,
        count,
        probe,
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
        # The grid holds the own alert acknowledged after the press.
        with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=True)):
            card = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"][0]
        again = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert card["applied"] is True
    assert again["detail"] == "Already executed. soc-ai did not repeat it."
    assert len(calls) == 3
