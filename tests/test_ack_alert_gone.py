"""An acknowledge of an alert that the grid no longer holds (range, 2026-12-21, ACK2-1).

The range: three investigations of September held an alert that the grid no
longer held. The oldest index of the grid was of 2026-09-21. Each page
offered "Acknowledge this alert", and the bulk plan counted the alerts. A
press sends a narrow write, then the write of 365 days.

The probe of the alert state now answers "gone" when the store knows the
time of the alert, the read is complete and the windows hold no hit. The
action rule then blocks the acknowledge with a plain sentence, the scope
states it, the execute route refuses with no write, and the bulk plan skips
the investigation. A read that does not answer, a partial answer and an
alert with no known time keep the old behavior.

The data is synthetic: placeholder ids and times.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import _timeline
from soc_ai.so_client.elastic import EsSearchResult, GridPartialResultsError
from soc_ai.webui.bulk_verbs import PressCtx

from tests.test_dogfood_20261006_investigation import _ACK, _seed, _write_tool, client
from tests.test_investigation_bulk_handler import _plan, _press, _preview, _seed_ack

__all__ = ["client"]

_GONE = "The grid no longer holds this alert. soc-ai cannot acknowledge it."
_AT = datetime(2026, 9, 2, 10, 0, tzinfo=UTC)


class _Grid:
    """A grid that holds ``held`` and answers each search with those ids."""

    def __init__(self, held: set[str] | None = None, *, error: Exception | None = None) -> None:
        self.held = held or set()
        self.error = error
        self.kwargs: list[dict[str, Any]] = []

    async def search(self, _index: str, query: dict[str, Any], **kw: Any) -> EsSearchResult:
        self.kwargs.append(kw)
        if self.error is not None:
            raise self.error
        hits = [
            {"_id": i, "_source": {"event": {"acknowledged": False}}}
            for i in sorted(self.held)
            if f"'{i}'" in str(query)
        ]
        return EsSearchResult(total=len(hits), took_ms=1, hits=hits)


def _settings() -> Any:
    from types import SimpleNamespace

    return SimpleNamespace(webui_grid_timeout_s=12, events_index_pattern="logs-*")


# ── the probe ─────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_the_probe_answers_gone_on_a_complete_miss_near_a_known_time() -> None:
    grid = _Grid()
    state = await _timeline._alert_ack_state(grid, _settings(), "ev-old", at=_AT)  # type: ignore[arg-type]
    assert state == _timeline.ALERT_GONE_STATE
    assert all(kw.get("require_complete") is True for kw in grid.kwargs)


@pytest.mark.asyncio
async def test_control_a_miss_with_no_known_time_is_no_answer() -> None:
    state = await _timeline._alert_ack_state(_Grid(), _settings(), "ev-old", at=None)  # type: ignore[arg-type]
    assert state is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [TimeoutError("slow"), GridPartialResultsError("1 of 9 shards failed", shards_failed=1)],
)
async def test_control_a_failed_or_partial_read_is_no_answer(error: Exception) -> None:
    grid = _Grid(error=error)
    state = await _timeline._alert_ack_state(grid, _settings(), "ev-old", at=_AT)  # type: ignore[arg-type]
    assert state is None


# ── the page, the scope and the execute route ───────────────────────────────


def _gone(state: Any) -> Any:
    return patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=state))


def test_the_page_blocks_the_acknowledge_of_a_gone_alert(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    with _gone(_timeline.ALERT_GONE_STATE):
        action = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"][0]
    assert action["blockedCode"] == "alert_gone"
    assert action["blockedReason"] == _GONE
    assert action["waits"] is False


def test_control_the_page_keeps_the_acknowledge_when_the_grid_does_not_answer(
    client: TestClient,
) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    with _gone(None):
        action = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"][0]
    assert action["blockedReason"] is None


def test_the_scope_of_a_gone_alert_offers_no_write(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[])),
        _gone(_timeline.ALERT_GONE_STATE),
    ):
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert (body["scope"], body["count"], body["alertGone"]) == ("alert", 0, True)
    assert body["sentence"] == _GONE


def test_the_execute_route_refuses_a_gone_alert_with_no_write(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    calls: list[dict[str, Any]] = []
    with (
        _gone(_timeline.ALERT_GONE_STATE),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        res = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        )
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["reason"] == "alert_gone"
    assert res.json()["detail"]["hint"] == _GONE
    assert calls == []


def test_the_group_acknowledge_leaves_out_a_gone_own_alert(client: TestClient) -> None:
    from tests.test_dogfood_20261006_investigation import _GROUP

    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    calls: list[dict[str, Any]] = []
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP)),
        _gone(_timeline.ALERT_GONE_STATE),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert "own" not in {c["alert_id"] for c in calls}
    assert {c["alert_id"] for c in calls} == {"e1", "e2", "e3"}


# ── the bulk plan ─────────────────────────────────────────────────────────────


def test_the_bulk_plan_skips_an_investigation_whose_alert_is_gone(client: TestClient) -> None:
    ids = _seed_ack(client, 2)
    client.app.state.elastic = _Grid({"alert-a1"})  # type: ignore[attr-defined]
    plan = _plan(_preview(client, ids=ids), "acknowledge")
    assert (plan["applies"], plan["alerts"]) == (1, 1)
    assert plan["skips"] == [{"reason": "alert_gone", "count": 1}]
    calls: list[str] = []

    async def fake_call(self: PressCtx, method: str, path: str, **_kw: Any) -> tuple[int, Any]:
        calls.append(path)
        return 200, {"status": "executed", "count": 1}

    with patch.object(PressCtx, "call", fake_call):
        press = _press(client, _preview(client, ids=ids), "acknowledge")
    assert calls == [f"/api/v1/investigations/{ids[1]}/actions/0/execute"]
    (skip,) = press["skipped"]
    assert skip["reason"] == "alert_gone"
    assert skip["hint"] == "The grid no longer holds the alert of the investigation."


def test_control_a_bulk_plan_with_no_grid_answer_counts_each_alert(client: TestClient) -> None:
    ids = _seed_ack(client, 2)
    client.app.state.elastic = _Grid(error=TimeoutError("slow"))  # type: ignore[attr-defined]
    plan = _plan(_preview(client, ids=ids), "acknowledge")
    assert (plan["applies"], plan["alerts"]) == (2, 2)
    assert plan["skips"] == []
