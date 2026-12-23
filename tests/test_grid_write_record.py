"""The Security Onion row of the Status page after a write that Security Onion refused.

Review 2026-12-12, round 3, finding F13 and its recheck: a manual write that
Security Onion refused with a 5xx or a 401 said "Open Status to see the state
of Security Onion." On Status, the Security Onion row read green "Up". Only
the write pause of auto-triage made the row degraded, and that pause opens
only for the unattended acknowledge. The scheduler is off by default.

The server now keeps a small record on app.state of the writes that Security
Onion did not accept or did not answer with the grid cause
(:class:`soc_ai.tools.write_exec.GridWriteRecord`). Each write path passes
the record to :func:`soc_ai.tools.write_exec.execute_write_tool`. The next
write that Security Onion takes closes it. While it is open, the Security
Onion leg of GET /health is degraded and says what happened, in the past
tense.

A second defect of the recheck: when the operator turns Continuous
Auto-Investigate off while a pause for Security Onion is open, no sweep
closes the pause, and the row stayed degraded. The leg now reads the pause
only while the scheduler setting is on.
"""

from __future__ import annotations

import ast
import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_meta import HealthComponentOut, _so_leg
from soc_ai.config import Settings
from soc_ai.errors import SoApiError
from soc_ai.main import create_app
from soc_ai.tools.write_exec import (
    GRID_RECORD_ATTR,
    SYSTEMIC_AUDIT,
    SYSTEMIC_GRID,
    GridWriteRecord,
    WriteError,
    grid_write_record,
)
from soc_ai.webui.alerts_query import AlertEvent
from soc_ai.webui.autotriage_health import WRITE_CAUSE_GRID, WritePause

_UP: dict[str, Any] = {"ok": True, "detail": "/api/info 200 OK", "state": "ok", "elapsed_ms": 3}
_T0 = datetime(2026, 12, 13, 1, 1, tzinfo=UTC)


def _refused(cause: str | None = SYSTEMIC_GRID, *, answered: bool = True) -> WriteError:
    return WriteError("ack_alert returned 500", cause, refused=True, answered=answered)


# ── the record ──────────────────────────────────────────────────────────────


def test_a_refused_write_with_the_grid_cause_opens_the_record() -> None:
    record = GridWriteRecord()
    assert not record.open
    record.note("ack_alert", _refused(), at=_T0)
    assert record.open
    assert (record.first_at, record.last_at, record.count, record.word) == (
        _T0,
        _T0,
        1,
        "acknowledge",
    )


def test_a_write_with_no_answer_counts_as_a_refused_write() -> None:
    record = GridWriteRecord()
    record.note("escalate_to_case", _refused(answered=False), at=_T0)
    assert (record.count, record.word) == (1, "escalation")


def test_each_refused_write_counts_and_the_last_names_the_write() -> None:
    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0)
    record.note("open_finding_case", _refused(), at=_T0 + timedelta(minutes=4))
    assert (record.first_at, record.last_at, record.count, record.word) == (
        _T0,
        _T0 + timedelta(minutes=4),
        2,
        "case write",
    )


def _case_error(tool: str, status: int | None) -> WriteError:
    """A case write that Security Onion answered with ``status``, or did not answer."""
    if status is None:
        return WriteError(
            "tool invocation failed: ConnectTimeout: x", SYSTEMIC_GRID, refused=True, answered=False
        )
    return WriteError(f"{tool} returned {status}: x", SYSTEMIC_GRID, refused=True)


@pytest.mark.parametrize("tool", ["open_finding_case", "open_campaign_case"])
@pytest.mark.parametrize("status", [502, None])
def test_a_case_write_with_no_proof_states_that_security_onion_did_not_confirm_it(
    tool: str, status: int | None
) -> None:
    """Review 2026-12-13: a 5xx or a silent create proves nothing, because the
    case can exist. The card says "did not confirm", and the row said "did not
    accept a case write"."""
    record = GridWriteRecord()
    record.note(tool, _case_error(tool, status), at=_T0)
    assert record.sentence() == (
        "Security Onion did not confirm a case write at 2026-12-13 01:01 UTC."
    )


@pytest.mark.parametrize("tool", ["open_finding_case", "open_campaign_case"])
def test_negative_control_a_refused_case_write_states_that_security_onion_did_not_accept_it(
    tool: str,
) -> None:
    record = GridWriteRecord()
    record.note(tool, _case_error(tool, 401), at=_T0)
    assert record.sentence() == (
        "Security Onion did not accept a case write at 2026-12-13 01:01 UTC."
    )


def test_more_writes_count_the_refused_and_the_unconfirmed_writes_apart() -> None:
    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0)
    record.note("open_campaign_case", _case_error("open_campaign_case", 503), at=_T0)
    record.note("ack_alert", _refused(), at=_T0 + timedelta(minutes=2))
    record.note(
        "open_finding_case", _case_error("open_finding_case", None), at=_T0 + timedelta(minutes=4)
    )
    assert record.sentence() == (
        "Security Onion did not accept 2 writes and did not confirm 2 writes since "
        "2026-12-13 01:01 UTC. The last one was a case write at 2026-12-13 01:05 UTC."
    )


def test_unconfirmed_writes_alone_state_that_security_onion_did_not_confirm_them() -> None:
    record = GridWriteRecord()
    record.note("open_campaign_case", _case_error("open_campaign_case", 500), at=_T0)
    record.note(
        "open_campaign_case",
        _case_error("open_campaign_case", 502),
        at=_T0 + timedelta(minutes=1),
    )
    assert record.sentence() == (
        "Security Onion did not confirm 2 writes since 2026-12-13 01:01 UTC. "
        "The last one was a case write at 2026-12-13 01:02 UTC."
    )


def test_a_write_that_security_onion_takes_closes_the_record() -> None:
    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0)
    record.note("ack_alert", None)
    assert not record.open
    assert (record.first_at, record.last_at, record.count, record.word) == (None, None, 0, "")


@pytest.mark.parametrize(
    "error",
    [
        # A 404 or a 400 for one alert says nothing of the grid.
        _refused(None),
        # The audit trail stopped the write before any request.
        WriteError("aborted", SYSTEMIC_AUDIT),
        # The tool refused an argument.
        "tool invocation failed: TypeError",
    ],
)
def test_negative_control_another_failure_leaves_the_record(error: str) -> None:
    record = GridWriteRecord()
    record.note("ack_alert", error, at=_T0)
    assert not record.open
    record.note("ack_alert", _refused(), at=_T0)
    record.note("ack_alert", error, at=_T0 + timedelta(minutes=1))
    assert (record.open, record.count, record.last_at) == (True, 1, _T0)


def test_the_record_lives_on_the_app_state_and_a_read_creates_nothing() -> None:
    state = SimpleNamespace()
    assert getattr(state, GRID_RECORD_ATTR, None) is None
    record = grid_write_record(state)
    assert grid_write_record(state) is record
    assert getattr(state, GRID_RECORD_ATTR) is record


# ── the leg ─────────────────────────────────────────────────────────────────


def _state(*, record: GridWriteRecord | None = None, pause_cause: str | None = None) -> Any:
    from soc_ai.webui.autotriage import _STATE_ATTR

    pause = WritePause()
    if pause_cause is not None:
        pause.record_failure(pause_cause, at=_T0)
    state = SimpleNamespace(settings=SimpleNamespace(auto_triage_schedule_enabled=True))
    setattr(state, _STATE_ATTR, SimpleNamespace(write_pause=pause))
    if record is not None:
        setattr(state, GRID_RECORD_ATTR, record)
    return state


def _leg(state: Any) -> dict[str, Any]:
    return HealthComponentOut(**_so_leg(state, dict(_UP))).model_dump()


def test_an_open_record_makes_the_leg_degraded_with_the_write_in_the_past_tense() -> None:
    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0)
    leg = _leg(_state(record=record))
    assert (leg["ok"], leg["state"], leg["kind"]) == (False, "degraded", "writes_refused")
    assert leg["detail"] == (
        "Security Onion did not accept an acknowledge at 2026-12-13 01:01 UTC. "
        "The API answers the health check."
    )
    assert leg["elapsed_ms"] == 3


def test_more_refused_writes_give_the_count_and_the_last_write() -> None:
    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0)
    record.note("ack_alert", _refused(), at=_T0 + timedelta(minutes=2))
    record.note("add_case_comment", _refused(), at=_T0 + timedelta(minutes=4))
    assert _leg(_state(record=record))["detail"] == (
        "Security Onion did not accept 3 writes since 2026-12-13 01:01 UTC. The last one was "
        "a comment at 2026-12-13 01:05 UTC. The API answers the health check."
    )


def test_a_record_and_a_pause_give_one_detail() -> None:
    record = GridWriteRecord()
    record.note("open_campaign_case", _case_error("open_campaign_case", 401), at=_T0)
    detail = _leg(_state(record=record, pause_cause=WRITE_CAUSE_GRID))["detail"]
    assert detail == (
        "Security Onion did not accept a case write at 2026-12-13 01:01 UTC. soc-ai paused "
        "automatic acknowledge. The API answers the health check."
    )


def test_a_closed_record_leaves_the_leg() -> None:
    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0)
    record.note("ack_alert", None)
    assert _so_leg(_state(record=record), dict(_UP)) == _UP


def test_a_pause_with_the_scheduler_off_leaves_the_leg() -> None:
    """The recheck of round 3: the pause stayed open after the operator turned
    the scheduler off, because only a sweep closes it."""
    state = _state(pause_cause=WRITE_CAUSE_GRID)
    assert _leg(state)["kind"] == "writes_refused"
    state.settings.auto_triage_schedule_enabled = False
    assert _so_leg(state, dict(_UP)) == _UP


def test_an_open_record_with_the_scheduler_off_still_makes_the_leg_degraded() -> None:
    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0)
    state = _state(record=record, pause_cause=WRITE_CAUSE_GRID)
    state.settings.auto_triage_schedule_enabled = False
    assert _leg(state)["detail"] == (
        "Security Onion did not accept an acknowledge at 2026-12-13 01:01 UTC. "
        "The API answers the health check."
    )


def test_a_leg_that_is_down_stays_down_with_an_open_record() -> None:
    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0)
    down = {"ok": False, "detail": "refused", "state": "down", "kind": "refused"}
    assert _so_leg(_state(record=record), dict(down)) == down


# ── each write path ─────────────────────────────────────────────────────────


def _calls_of_the_write(tree: ast.AST) -> list[ast.Call]:
    out: list[ast.Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if name == "execute_write_tool":
            out.append(node)
    return out


def test_each_write_path_passes_the_record() -> None:
    """Every call of the audited write path in soc_ai passes the record of app.state."""
    root = Path(__file__).resolve().parent.parent / "soc_ai"
    calls: dict[str, int] = {}
    missing: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for call in _calls_of_the_write(tree):
            where = f"{path.relative_to(root)}:{call.lineno}"
            calls[where] = 1
            if not any(kw.arg == "grid_record" for kw in call.keywords):
                missing.append(where)
    # The execute route (two writes), the group escalate, the campaign case,
    # the inherited acknowledge of auto-triage, the bounded acknowledge of
    # bulk_writes, the orchestrator write and the case comment of a campaign.
    # The group acknowledge, the acknowledge of an investigation and the rule
    # decision write through bulk_writes.ack_bounded since the merge of the
    # bulk lanes, so 8 calls remain.
    assert len(calls) >= 8, calls
    assert missing == []


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


def _ack_tool(error: Exception | None) -> Any:
    from soc_ai.tools._registry import ToolSpec

    async def fn(alert_id: str, *, auth: Any, settings: Any = None) -> dict[str, Any]:
        if error is not None:
            raise error
        return {"ok": True, "alert_linked": True, "case_id": "case-1"}

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


async def _up(*_a: Any, **_k: Any) -> dict[str, Any]:
    return {
        "es": {"ok": True, "detail": "up", "state": "ok"},
        "llm": {"ok": True, "detail": "up", "state": "ok"},
        "so": dict(_UP),
    }


def _so_health(client: TestClient) -> dict[str, Any]:
    from soc_ai.api.webui import routes_meta

    with patch.object(routes_meta, "_cached_health_probes", _up):
        resp = client.get("/api/v1/health")
    assert resp.status_code == 200, resp.text
    return dict(resp.json()["so"])


def _ack_events(client: TestClient, error: Exception | None) -> dict[str, Any]:
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_ack_tool(error)):
        resp = client.post("/api/v1/alerts/ack-events", json={"es_ids": ["a-1"]})
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def test_a_refused_acknowledge_of_the_alerts_page_turns_the_row_degraded(
    client: TestClient,
) -> None:
    assert _so_health(client)["ok"] is True
    body = _ack_events(client, SoApiError("SOC answered 502", status_code=502))
    assert (body["acked"], body["failed"], body["failed_cause"]) == (0, 1, "grid")
    so = _so_health(client)
    assert (so["ok"], so["state"], so["kind"]) == (False, "degraded", "writes_refused")
    assert so["detail"].startswith("Security Onion did not accept an acknowledge at ")
    assert so["detail"].endswith(" UTC. The API answers the health check.")


def test_the_next_write_that_security_onion_takes_turns_the_row_up(client: TestClient) -> None:
    _ack_events(client, SoApiError("SOC answered 401", status_code=401))
    assert _so_health(client)["ok"] is False
    assert _ack_events(client, None)["acked"] == 1
    assert _so_health(client) == _UP


def test_negative_control_a_refusal_of_one_alert_leaves_the_row_up(client: TestClient) -> None:
    body = _ack_events(client, SoApiError("SOC answered 404", status_code=404))
    assert (body["failed"], body["failed_cause"]) == (1, None)
    assert _so_health(client) == _UP


def _event(idx: int) -> AlertEvent:
    return AlertEvent(
        es_id=f"ev-{idx}",
        timestamp="2026-12-12T22:00:00Z",
        src="192.0.2.1",
        dst="192.0.2.2",
        severity="low",
        host="wks-1",
    )


async def _seed(client: TestClient) -> str:
    from soc_ai.store import investigations as inv_svc

    async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
        inv = await inv_svc.create(db, alert_es_id="own", started_by="tester", rule_name="R")
        inv.report = {"recommended_actions": [{"tool_name": "ack_alert", "rationale": "x"}]}
        inv.verdict = "false_positive"
        inv.status = "complete"
        await db.commit()
        return str(inv.id)


def test_a_refused_write_of_the_investigation_page_turns_the_row_degraded(
    client: TestClient,
) -> None:
    inv_id = asyncio.run(_seed(client))
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[_event(1)])),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch(
            "soc_ai.tools.write_exec.get_tool",
            return_value=_ack_tool(SoApiError("SOC answered 503", status_code=503)),
        ),
    ):
        resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "error"
    so = _so_health(client)
    assert so["kind"] == "writes_refused"
    # The group holds two alerts. The fan-out (bulk_writes.ack_bounded) stops
    # at the first refused write, so the second alert gets no write.
    assert "did not accept an acknowledge at " in so["detail"]


def test_a_refused_escalate_of_the_alerts_page_turns_the_row_degraded(client: TestClient) -> None:
    events = [_event(0)]

    async def fake_fetch(*_args: Any, **kwargs: Any) -> list[AlertEvent]:
        return [] if int(kwargs.get("offset", 0)) else events

    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", fake_fetch),
        patch("soc_ai.api.webui_api.aq.count_group_events", AsyncMock(return_value=1)),
        patch(
            "soc_ai.api.webui.routes_alert_actions._existing_case_links",
            AsyncMock(return_value={}),
        ),
        patch(
            "soc_ai.tools.write_exec.get_tool",
            return_value=_ack_tool(SoApiError("SOC answered 500", status_code=500)),
        ),
    ):
        resp = client.post(
            "/api/v1/alerts/escalate-group",
            json={"rule_name": "ET POLICY curl User-Agent Outbound", "range": "24h"},
        )
    assert resp.status_code == 200, resp.text
    assert resp.json()["failed_cause"] == "grid"
    assert _so_health(client)["detail"].startswith(
        "Security Onion did not accept an escalation at "
    )
