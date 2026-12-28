"""What the acknowledge of one alert covered (review of AL-18).

The card shows one button when the rule holds one open alert. Its press answered
covered "alert", and the Alerts list hides the row only for "group", so the
acknowledged row stayed behind the drawer. The answer is now "group" when no
other alert of the rule is open. The data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_actions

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


def _press(
    client: TestClient,
    fetch: AsyncMock,
    *,
    age: timedelta | None = timedelta(hours=1),
    acked: bool = False,
    result: Any = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    calls: list[dict[str, Any]] = []
    at = None if age is None else datetime.now(UTC) - age
    tool = result or _write_tool(calls, {"ok": True})
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", fetch),
        patch("soc_ai.store.investigations.lookup_time", AsyncMock(return_value=at)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=acked)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=tool),
    ):
        res = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        )
    assert res.status_code == 200, res.text
    return dict(res.json()), calls


@pytest.mark.parametrize(
    "still_open", [pytest.param([OWN], id="late-grid"), pytest.param([], id="grid-at-once")]
)
def test_the_one_open_alert_of_the_rule_covers_the_rule(
    client: TestClient, still_open: Sequence[Any]
) -> None:
    body, calls = _press(client, AsyncMock(return_value=still_open))
    assert (body["status"], body["count"], body["covered"]) == ("executed", 1, "group")
    assert body["detail"] == "Alert acknowledged in Security Onion."
    assert [c["alert_id"] for c in calls] == ["own"]


def test_an_alert_that_was_acknowledged_before_covers_the_rule_too(client: TestClient) -> None:
    body, calls = _press(client, AsyncMock(return_value=[]), acked=True)
    assert (body["count"], body["covered"], calls) == (0, "group", [])


@pytest.mark.parametrize("still_open", [[OWN, OTHER], [OTHER], [OWN, HELD], [HELD]])
def test_control_another_open_alert_keeps_the_row(
    client: TestClient, still_open: Sequence[Any]
) -> None:
    """A held alert is open too, so the row of the rule stays."""
    asyncio.run(_seed_tp_on(client, "e3"))
    body, _ = _press(client, AsyncMock(return_value=still_open))
    assert (body["status"], body["covered"]) == ("executed", "alert")


@pytest.mark.parametrize("age", [None, timedelta(days=31)])
def test_control_an_empty_read_that_cannot_hold_the_alert_proves_nothing(
    client: TestClient, age: timedelta | None
) -> None:
    body, _ = _press(client, AsyncMock(return_value=[]), age=age)
    assert body["covered"] == "alert"


def test_control_a_failed_read_changes_no_other_field(client: TestClient) -> None:
    body, calls = _press(client, AsyncMock(side_effect=RuntimeError("down")))
    assert (body["status"], body["count"], body["covered"]) == ("executed", 1, "alert")
    assert body["detail"] == "Alert acknowledged in Security Onion."
    assert len(calls) == 1


def test_control_a_late_read_does_not_hold_the_answer(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(routes_actions, "_COVERED_READ_TIMEOUT_S", 0.05)

    async def late(*_a: Any, **_k: Any) -> list[Any]:
        await asyncio.sleep(30)
        return []

    body, _ = _press(client, AsyncMock(side_effect=late))
    assert (body["status"], body["covered"]) == ("executed", "alert")


def test_the_read_comes_after_the_write_in_the_widest_range(client: TestClient) -> None:
    order: list[str] = []
    calls: list[dict[str, Any]] = []
    tool = _write_tool(calls, {"ok": True})

    async def read(*_a: Any, **kwargs: Any) -> list[Any]:
        order.append(f"read after {len(calls)}")
        assert (kwargs["time_range"], kwargs["hide_acked"]) == ("30d", True)
        return [OWN]

    _press(client, AsyncMock(side_effect=read), result=tool)
    assert order == ["read after 1"]


def test_control_a_refused_write_reads_no_other_alert(client: TestClient) -> None:
    from soc_ai.errors import SoApiError
    from soc_ai.tools._registry import ToolSpec

    async def refuse(alert_id: str, comment: str | None = None, **_k: Any) -> dict[str, Any]:
        raise SoApiError("ack_alert returned 500")

    fetch = AsyncMock(return_value=[OWN])
    tool = ToolSpec(name="ack_alert", read_only=False, description="", func=refuse)
    body, _ = _press(client, fetch, result=tool)
    assert (body["status"], body["covered"]) == ("error", None)
    fetch.assert_not_called()
