"""The "audit chain" row of the doctor on a day with no audit record.

The hermetic walk of 2026-12-12 (state A): the store held investigations and
the audit indices held no record in 24 h, and the row said "The audit writes
fail." beside an Audit trail row that read Up. A restored store, or a store
older than the audit index, gives the same pair of facts with no failed
write. So that sentence was a guess.

The row now states what is known and what to check. It is a FAIL only on the
evidence of a real failed or stopped write: the record of the server, or a
stored action that the audit trail stopped.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

from soc_ai import doctor
from soc_ai.audit.write_health import AuditWriteHealth
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker
from soc_ai.tools import write_exec

import tests.test_autotriage as _autotriage
from tests.test_audit_verify_schedule import _result
from tests.test_audit_write_health import _seed_investigations
from tests.test_doctor import _migrate
from tests.test_doctor import _settings as _doctor_settings


async def _empty_window_row(settings: Settings, record: Any = None) -> doctor.CheckResult:
    verify = AsyncMock(return_value=_result(records_verified=0, first_seq=None, last_seq=None))
    with patch("soc_ai.audit.verify.verify_audit_chain", verify):
        return await doctor.check_audit_chain(settings, write_health=record)


async def _seed_stopped_ack(settings: Settings, *, cause: str | None, hours_ago: float = 1) -> None:
    """One auto-acknowledge that the store records as failed, with *cause*."""
    engine = make_engine(settings)
    try:
        async with make_sessionmaker(engine)() as db:
            inv = await inv_svc.create(db, alert_es_id="alert-stopped", started_by="auto-triage")
            inv.created_at = (datetime.now(UTC) - timedelta(hours=hours_ago)).replace(tzinfo=None)
            payload: dict[str, Any] = {"es_id": "alert-stopped", "success": False}
            if cause is not None:
                payload["cause"] = cause
            await inv_svc.add_event(db, inv.id, "auto_ack", payload)
            await db.commit()
    finally:
        await engine.dispose()


async def test_investigations_with_no_evidence_of_a_failed_write_warn(tmp_path: Path) -> None:
    """State A: the store holds work, and nothing shows a failed write."""
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    await _seed_investigations(settings, 7)
    row = await _empty_window_row(settings)
    assert row.status == "WARN", row
    assert "The audit writes fail." not in row.detail
    assert "7 investigations" in row.detail
    assert "No stored action shows a failed audit write." in row.detail
    assert "restored" in row.hint
    assert "audit writes check" in row.hint
    # Review 2026-12-12, round 3, state C: the CLI doctor cannot read the
    # record of the server. The row names the surface that states it.
    assert "Audit trail row on the Status page" in row.hint


async def test_the_server_record_with_no_failure_says_so(tmp_path: Path) -> None:
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    await _seed_investigations(settings, 2)
    row = await _empty_window_row(settings, AuditWriteHealth())
    assert row.status == "WARN", row
    assert "soc-ai has no record of a failed audit write since it started" in row.detail


async def test_a_stored_action_that_the_audit_trail_stopped_fails(tmp_path: Path) -> None:
    """The evidence of the CLI doctor, which cannot read the record of the server."""
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    await _seed_investigations(settings, 2)
    await _seed_stopped_ack(settings, cause=write_exec.SYSTEMIC_AUDIT)
    row = await _empty_window_row(settings)
    assert row.status == "FAIL", row
    assert "1 action" in row.detail
    assert "stopped" in row.detail


async def test_a_grid_failure_or_an_old_stop_is_no_evidence(tmp_path: Path) -> None:
    """The negative controls: the grid refused the acknowledge, or the stop is two days old."""
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    await _seed_investigations(settings, 2)
    await _seed_stopped_ack(settings, cause=write_exec.SYSTEMIC_GRID)
    await _seed_stopped_ack(settings, cause=write_exec.SYSTEMIC_AUDIT, hours_ago=48)
    row = await _empty_window_row(settings)
    assert row.status == "WARN", row


async def _seed_stopped_receipt(
    settings: Settings, *, created_hours_ago: float, at_hours_ago: float
) -> None:
    """One failed receipt of a finding case that the audit trail stopped."""
    engine = make_engine(settings)
    now = datetime.now(UTC)
    try:
        async with make_sessionmaker(engine)() as db:
            inv = await inv_svc.create(db, alert_es_id="finding-doc", started_by="tester")
            inv.created_at = (now - timedelta(hours=created_hours_ago)).replace(tzinfo=None)
            at = (now - timedelta(hours=at_hours_ago)).isoformat()
            payload = {"phase": "failed", "success": False, "cause": "audit", "at": at}
            await inv_svc.add_event(db, inv.id, "action_executed", payload)
            await db.commit()
    finally:
        await engine.dispose()


async def _count_and_statements(
    settings: Settings, since: datetime
) -> tuple[int | None, list[str]]:
    """The count of _audit_stopped_since, and the SQL of each statement it ran."""
    from sqlalchemy import event

    statements: list[str] = []
    real = doctor.make_engine

    def spying(settings_: Settings) -> Any:
        engine = real(settings_)

        def note(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
            statements.append(statement)

        event.listen(engine.sync_engine, "before_cursor_execute", note)
        return engine

    with patch.object(doctor, "make_engine", spying):
        count = await doctor._audit_stopped_since(settings, since)
    return count, statements


async def test_the_time_window_of_the_stopped_actions_is_in_the_query(tmp_path: Path) -> None:
    """Review 2026-12-12, round 3, finding 7: the query read every stopped action of the store.

    It filtered by time in Python. The window is now in the SQL, so an old
    store reads only the rows of the window.
    """
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    since = datetime.now(UTC) - timedelta(hours=24)
    count, statements = await _count_and_statements(settings, since)
    assert count == 0
    (select_sql,) = [s for s in statements if "investigation_events" in s]
    assert "investigations.created_at >=" in select_sql, select_sql
    # The cause and the time of a receipt: two reads of the JSON payload.
    assert select_sql.upper().count("JSON_EXTRACT") + select_sql.count("->>") >= 2, select_sql


async def test_the_window_keeps_each_stopped_action_by_its_own_time(tmp_path: Path) -> None:
    """A receipt counts by its own time. An automatic acknowledge counts by its investigation."""
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    # In the window: a recent receipt on an old investigation, and a recent stop.
    await _seed_stopped_receipt(settings, created_hours_ago=72, at_hours_ago=1)
    await _seed_stopped_ack(settings, cause=write_exec.SYSTEMIC_AUDIT, hours_ago=2)
    # Out of the window: an old receipt on a recent investigation, and an old stop.
    await _seed_stopped_receipt(settings, created_hours_ago=1, at_hours_ago=72)
    await _seed_stopped_ack(settings, cause=write_exec.SYSTEMIC_AUDIT, hours_ago=72)
    count, _statements = await _count_and_statements(
        settings, datetime.now(UTC) - timedelta(hours=24)
    )
    assert count == 2


def test_an_auto_ack_that_the_audit_trail_stopped_records_the_cause() -> None:
    """The store keeps the cause, so the doctor can read the stop later."""
    from soc_ai.agent.orchestrator import maybe_auto_ack_fp

    helpers = _autotriage.TestMaybeAutoAckFp
    ctx = helpers._make_ctx({"auto_ack_fp_enabled": True, "auto_ack_fp_threshold": 0.7})
    emit, audit, _captured = helpers._make_emit_audit()
    for cause, expected in ((write_exec.SYSTEMIC_AUDIT, "audit"), (None, None)):
        error = write_exec.WriteError("stopped", cause)
        write = AsyncMock(return_value=(None, error))
        with patch("soc_ai.agent.orchestrator.execute_write_tool", write):
            event = asyncio.run(
                maybe_auto_ack_fp(
                    helpers._make_report(),
                    "ev-stopped",
                    alert=helpers._make_alert(),
                    ctx=ctx,
                    emit_ev=emit,
                    audit_ev=audit,
                    investigated=True,
                    ioc_indicators=[],
                )
            )
        assert event is not None
        assert event.payload["success"] is False
        assert event.payload.get("cause") == expected
