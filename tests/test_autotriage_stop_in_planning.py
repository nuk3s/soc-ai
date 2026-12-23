"""A Stop pressed while auto-triage plans ends the sweep with no investigation (review 3, Q16d).

Review 3, Q16d: the sweep claimed its slot with ``active`` before the
planning reads. A Stop in that window set ``cancelled``, and then
``status.reset(active=True, ...)`` cleared it, so the whole batch ran. The
sweep now reads the Stop after the plan and launches nothing.

The data is synthetic: placeholder ids, addresses and rule names.
"""

from __future__ import annotations

import types
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui import autotriage as at

from tests.test_autotriage import at_client, at_settings, fake_es

__all__ = ["at_client", "at_settings", "fake_es"]

_TARGET = at.Target(alert_es_id="ev-stop-1", rule_name="R", src_ip="192.0.2.1", dst_ip="192.0.2.2")


def _plan_with_stop(state: Any) -> Any:
    async def plan(*_a: Any, **_k: Any) -> Any:
        assert at.request_stop(state) is True
        return [_TARGET], 0, []

    return plan


def _state() -> Any:
    return types.SimpleNamespace(
        settings=types.SimpleNamespace(auto_triage_min_severity="high"),
    )


async def test_a_stop_during_the_planning_of_the_scheduled_sweep_launches_nothing() -> None:
    state = _state()
    worker = AsyncMock()
    with (
        patch.object(at, "plan_targets", _plan_with_stop(state)),
        patch.object(at, "plan_oracle_retries", AsyncMock(return_value=[])),
        patch.object(at, "_end_idle_write_pause", lambda *_a, **_k: None),
        patch.object(at, "run_auto_triage", worker),
    ):
        launched = await at.start_config_sweep(state, started_by="auto-triage:scheduler")
    status = at.get_status(state)
    assert launched == 0
    worker.assert_not_called()
    assert status.active is False
    assert status.cancelled is True
    assert status.finished_at is not None


async def test_control_a_stop_of_an_earlier_sweep_does_not_stop_the_next() -> None:
    state = _state()
    status = at.get_status(state)
    status.cancelled = True  # the Stop of the sweep before
    worker = AsyncMock()

    async def plan(*_a: Any, **_k: Any) -> Any:
        return [_TARGET], 0, []

    with (
        patch.object(at, "plan_targets", plan),
        patch.object(at, "plan_oracle_retries", AsyncMock(return_value=[])),
        patch.object(at, "_end_idle_write_pause", lambda *_a, **_k: None),
        patch.object(at, "run_auto_triage", worker),
    ):
        launched = await at.start_config_sweep(state, started_by="auto-triage:scheduler")
        if status._task is not None:
            await status._task
    assert launched == 1
    worker.assert_called_once()


def test_a_stop_during_the_planning_of_a_press_launches_nothing(
    at_client: TestClient, at_settings: Settings
) -> None:
    state = at_client.app.state  # type: ignore[attr-defined]
    worker = AsyncMock()
    with (
        patch.object(at, "plan_targets", _plan_with_stop(state)),
        patch.object(at, "run_auto_triage", worker),
    ):
        resp = at_client.post("/api/v1/auto-triage", json={"range": "24h"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["active"] is False
    assert body["note"] == "stopped before the first investigation"
    worker.assert_not_called()
    assert at.get_status(state).cancelled is True
