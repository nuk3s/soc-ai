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

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_meta import HealthComponentOut, _so_leg
from soc_ai.config import Settings
from soc_ai.errors import SoApiError, SoAuthError
from soc_ai.main import create_app
from soc_ai.so_client.auth import GENERIC_400_TEXT
from soc_ai.tools.write_exec import (
    ATTACH_TOOL,
    GRID_RECORD_ATTR,
    GROUP_CASE_TOOL,
    SYSTEMIC_AUDIT,
    SYSTEMIC_GRID,
    GridWriteRecord,
    WriteError,
    execute_write_tool,
    grid_write_record,
    refused_text,
)
from soc_ai.webui import bulk_writes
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


def _lost(text: str = "tool invocation failed: ReadTimeout: x", *, sent: bool = True) -> WriteError:
    return WriteError(text, SYSTEMIC_GRID, refused=True, answered=False, sent=sent)


def test_lost_writes_state_that_security_onion_did_not_confirm_them() -> None:
    """Panel of 1.6.2, F10: an acknowledge and an escalate that both landed and lost
    their answer read "Security Onion did not accept 2 writes"."""
    record = GridWriteRecord()
    record.note("ack_alert", _lost(), at=_T0)
    record.note("escalate_to_case", _lost(), at=_T0 + timedelta(minutes=1))
    assert record.sentence() == (
        "Security Onion did not confirm 2 writes since 2026-12-13 01:01 UTC. "
        "The last one was an escalation at 2026-12-13 01:02 UTC."
    )
    assert record.refused == 0


@pytest.mark.parametrize("tool", ["ack_alert", "escalate_to_case", "add_case_comment"])
def test_negative_control_a_write_that_never_left_was_not_accepted(tool: str) -> None:
    """A failed login or a connection that did not open changed nothing."""
    record = GridWriteRecord()
    record.note(tool, _lost("login failed", sent=False), at=_T0)
    assert record.sentence().startswith("Security Onion did not accept ")
    assert record.refused == 1


def test_a_settled_write_leaves_the_record_and_the_others_stay() -> None:
    """The reread of one acknowledge says nothing of a lost escalate."""
    record = GridWriteRecord()
    record.note("escalate_to_case", _lost(), at=_T0, target="a-1")
    record.note("ack_alert", _lost(), at=_T0 + timedelta(minutes=1), target="a-1")
    record.note("ack_alert", _lost(), at=_T0 + timedelta(minutes=2), target="a-2")
    record.settle("ack_alert", "a-2")
    record.settle("ack_alert", "a-1")
    assert record.sentence() == (
        "Security Onion did not confirm an escalation at 2026-12-13 01:01 UTC."
    )
    record.settle("escalate_to_case", "a-1")
    assert not record.open


def test_a_settled_alert_leaves_a_group_attach_open_for_the_other_alerts() -> None:
    """The case was open before the attach, so it says nothing of the other alerts."""
    record = GridWriteRecord()
    record.note_unconfirmed(ATTACH_TOOL, at=_T0, target=["a-1", "a-2"])
    record.settle("escalate_to_case", "a-1")
    assert record.unconfirmed == 1
    record.settle("escalate_to_case", "a-2")
    assert not record.open
    # NEGATIVE CONTROL: one alert proves the case that the write opened.
    record.note_unconfirmed(GROUP_CASE_TOOL, at=_T0, target=["a-1", "a-2"])
    record.settle("escalate_to_case", "a-1")
    assert not record.open


def test_negative_control_settle_leaves_a_refused_write_and_a_write_with_no_target() -> None:
    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0, target="a-1")
    record.note("ack_alert", _lost(), at=_T0)
    record.settle("ack_alert", "a-1")
    record.settle("ack_alert", "")
    assert record.count == 2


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
    state = SimpleNamespace(
        settings=SimpleNamespace(auto_triage_schedule_enabled=True, auto_ack_fp_enabled=True)
    )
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


def test_unconfirmed_writes_alone_give_the_leg_a_kind_of_its_own() -> None:
    record = GridWriteRecord()
    record.note("escalate_to_case", _lost(), at=_T0)
    leg = _leg(_state(record=record))
    assert (leg["state"], leg["kind"]) == ("degraded", "writes_unconfirmed")
    assert "did not confirm an escalation at " in leg["detail"]
    # The control: one refused write beside it is a failed write.
    record.note("ack_alert", _refused(), at=_T0)
    assert _leg(_state(record=record))["kind"] == "writes_refused"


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
    assert _leg(state)["kind"] == "writes_paused"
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

    async def fn(
        alert_id: str = "", alert_ids: Any = (), *, auth: Any, settings: Any = None
    ) -> dict[str, Any]:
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
    body = _ack_events(client, SoApiError("SOC answered 503", status_code=503))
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
    # A 5xx does not prove that no case exists, so the row claims no refusal
    # (panel of 1.6.2, F10). It read "did not accept an escalation".
    so = _so_health(client)
    assert so["kind"] == "writes_unconfirmed"
    assert so["detail"].startswith("Security Onion did not confirm an escalation at ")


# ── a lost answer, then a read that settles it ──────────────────────────────


@pytest.fixture
def no_pause() -> Iterator[None]:
    with patch.object(bulk_writes, "REREAD_PAUSE_S", 0.0):
        yield


@pytest.mark.parametrize("status", [502, 504])
def test_an_acknowledge_that_a_proxy_answered_got_no_answer(
    client: TestClient, no_pause: None, status: int
) -> None:
    """A 502 or a 504 of the proxy can follow a write that landed."""
    body = _ack_events(client, SoApiError(f"SOC answered {status}", status_code=status))
    assert (body["acked"], body["failed_cause"]) == (0, "grid")
    so = _so_health(client)
    assert so["kind"] == "writes_unconfirmed"
    assert so["detail"].startswith("Security Onion did not confirm an acknowledge at ")


@pytest.mark.parametrize("path", ["fan-out", "investigation"])
@pytest.mark.parametrize("status", [502, 503, 504])
def test_negative_control_a_login_that_a_proxy_answered_sent_no_acknowledge(
    client: TestClient, no_pause: None, status: int, path: str
) -> None:
    """The login failed, so no acknowledge left soc-ai and nothing can have landed."""
    lost = SoAuthError(f"login flow init failed: HTTP {status}", status_code=status)
    reread = AsyncMock(return_value=None)
    inv_id = asyncio.run(_seed(client))
    with (
        patch("soc_ai.webui.bulk_writes.reread_acknowledged", reread),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_ack_tool(lost)),
    ):
        if path == "fan-out":
            report = asyncio.run(
                bulk_writes.ack_bounded(
                    client.app.state,  # type: ignore[attr-defined]
                    ["a-1"],
                    session_id="t",
                    user="tester",
                )
            )
            assert (report.failed, report.unconfirmed, report.no_answer) == (["a-1"], [], False)
        else:
            resp = client.post(
                f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
            )
            assert resp.json()["status"] == "error", resp.text
            assert "Security Onion did not accept the acknowledge." in resp.text
    reread.assert_not_awaited()
    so = _so_health(client)
    assert so["kind"] == "writes_refused"
    assert so["detail"].startswith("Security Onion did not accept an acknowledge at ")


@pytest.mark.parametrize("path", ["fan-out", "investigation"])
def test_a_reread_that_finds_the_alert_acknowledged_settles_its_write_only(
    client: TestClient, no_pause: None, path: str
) -> None:
    record = grid_write_record(client.app.state)  # type: ignore[attr-defined]
    record.note("escalate_to_case", _lost(), at=_T0, target="own")
    inv_id = asyncio.run(_seed(client))
    lost = httpx.ReadTimeout("read timed out")
    with (
        patch("soc_ai.webui.bulk_writes.reread_acknowledged", AsyncMock(return_value=True)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_ack_tool(lost)),
    ):
        if path == "fan-out":
            assert _ack_events(client, lost)["acked"] == 1
        else:
            resp = client.post(
                f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
            )
            assert resp.json()["status"] == "executed", resp.text
    assert record.sentence() == (
        "Security Onion did not confirm an escalation at 2026-12-13 01:01 UTC."
    )


def test_a_later_press_that_finds_the_alert_acknowledged_settles_the_lost_write(
    client: TestClient, no_pause: None
) -> None:
    """The reread came too early, and the next press reads the alert first."""
    inv_id = asyncio.run(_seed(client))
    record = grid_write_record(client.app.state)  # type: ignore[attr-defined]
    record.note("ack_alert", _lost(), at=_T0, target="own")
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=True)):
        resp = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        )
    assert resp.json()["status"] == "executed", resp.text
    assert not record.open

    record.note("ack_alert", _lost(), at=_T0, target="a-9")
    asyncio.run(
        bulk_writes.ack_bounded(
            client.app.state,  # type: ignore[attr-defined]
            ["a-9"],
            session_id="t",
            user="tester",
            known_acked=["a-9"],
        )
    )
    assert not record.open


@pytest.mark.parametrize(
    ("tool", "facts"),
    [
        ("escalate_to_case", {"case_id": "case-1", "attach_unknown": True}),
        ("escalate_to_case", {"case_id": None, "create_unknown": True}),
        ("open_campaign_case", {"case_id": "case-1", "alerts_attach_unknown": ["a-1"]}),
    ],
)
async def test_a_result_with_a_lost_part_is_no_landed_write(
    settings_kratos: Settings, tool: str, facts: dict[str, Any]
) -> None:
    """The lost attach came back with no error, and it closed the record."""
    from soc_ai.tools._registry import ToolSpec

    async def write(facts: dict[str, Any]) -> None:
        async def fn(alert_id: str = "", *, auth: Any) -> dict[str, Any]:
            return facts

        spec = ToolSpec(name=tool, read_only=False, description="", func=fn)
        with patch("soc_ai.tools.write_exec.get_tool", return_value=spec):
            await execute_write_tool(
                tool,
                {"alert_id": "a-1"},
                auth=AsyncMock(),
                settings=settings_kratos,
                grid_record=record,
            )

    record = GridWriteRecord()
    record.note("ack_alert", _refused(), at=_T0)
    await write(facts)
    assert (record.count, record.unconfirmed) == (2, 1)
    # The control: a complete write closes the record.
    await write({"case_id": "case-1", "alert_linked": True, "alerts_attach_unknown": []})
    assert not record.open


# ── a case create after the generic 400 ─────────────────────────────────────

_CASE_ARGS: dict[str, Any] = {"case_title": "Beacon", "case_description": "One host."}
_CREATES: dict[str, dict[str, Any]] = {
    "escalate_to_case": {**_CASE_ARGS, "alert_id": "alert-0001"},
    GROUP_CASE_TOOL: {**_CASE_ARGS, "alert_ids": ["alert-0001"]},
    "open_finding_case": {**_CASE_ARGS, "alert_ids": ["alert-0001"]},
    "open_campaign_case": {**_CASE_ARGS, "alert_ids": ["alert-0001"]},
}


async def _create(settings: Settings, tool: str, status: int, text: str, **kw: Any) -> str:
    """Run the real tool against a Security Onion that answers the create with ``status``."""
    auth = AsyncMock()
    auth.request.return_value = httpx.Response(status, text=text)
    _result, error = await execute_write_tool(
        tool, dict(_CREATES[tool]), auth=auth, settings=settings, **kw
    )
    assert error is not None
    assert auth.request.await_count == 1
    return error


@pytest.mark.parametrize("tool", sorted(_CREATES))
async def test_status_names_a_case_create_that_got_the_generic_400(
    settings_kratos: Settings, tool: str
) -> None:
    """The case can exist, and the card sends the analyst to Status.

    The generic 400 names no cause, so it does not say that the next write
    fails too. The record left it out, and Status read "Up".
    """
    state = SimpleNamespace()
    error = await _create(
        settings_kratos, tool, 400, GENERIC_400_TEXT, grid_record=grid_write_record(state)
    )
    if tool != "escalate_to_case":  # its card adds the step (_escalate_error_text)
        shown = refused_text(tool, error)
        assert "did not confirm that it opened the case. Open Status" in shown
    leg = _so_leg(state, dict(_UP))
    assert (leg["state"], leg["kind"]) == ("degraded", "writes_unconfirmed")
    word = "an escalation" if tool in ("escalate_to_case", GROUP_CASE_TOOL) else "a case write"
    assert f"Security Onion did not confirm {word} at " in leg["detail"]


@pytest.mark.parametrize("tool", sorted(_CREATES))
async def test_negative_control_a_case_create_that_got_another_400_opened_no_case(
    settings_kratos: Settings, tool: str
) -> None:
    state = SimpleNamespace()
    await _create(
        settings_kratos, tool, 400, "The title is too long", grid_record=grid_write_record(state)
    )
    assert _so_leg(state, dict(_UP)) == _UP


def test_a_generic_400_of_one_acknowledge_leaves_the_record_closed() -> None:
    """NEGATIVE CONTROL: it can mean that the alert is acknowledged already."""
    record = GridWriteRecord()
    record.note(
        "ack_alert", WriteError(f"ack_alert returned 400: {GENERIC_400_TEXT}", refused=True)
    )
    assert not record.open
