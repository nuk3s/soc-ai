"""The Security Onion leg of /health while automatic acknowledge is paused for the grid.

Review 2026-12-12, round 3, state G: the toast and the error text said "Open
Status to see the state of Security Onion." On Status, the Security Onion
row read green "Up. It answered in 3 ms.", and the pill read "connected".
The API answered the health check and refused each acknowledge. Only the
jobs row stated the fault. While the write pause is open with the grid
cause, the leg is degraded and says that Security Onion did not accept an
acknowledge or did not answer it (panel of 1.6.2, F10).

The pause counts only while the setting of Continuous Auto-Investigate is on,
because only a scheduled sweep closes an idle pause (recheck of round 3).
tests/test_grid_write_record.py holds the record of the refused writes and the
pause with the setting off.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from soc_ai.api.webui.routes_meta import HealthComponentOut, _so_leg
from soc_ai.webui.autotriage_health import WRITE_CAUSE_AUDIT, WRITE_CAUSE_GRID, WritePause

_UP: dict[str, Any] = {"ok": True, "detail": "/api/info 200 OK", "state": "ok", "elapsed_ms": 3}


def _state(cause: str | None, *, auto_ack: bool = True) -> SimpleNamespace:
    from soc_ai.webui.autotriage import _STATE_ATTR

    pause = WritePause()
    if cause is not None:
        pause.record_failure(cause, at=datetime(2026, 12, 13, 1, 1, tzinfo=UTC))
    state = SimpleNamespace(
        settings=SimpleNamespace(auto_triage_schedule_enabled=True, auto_ack_fp_enabled=auto_ack)
    )
    setattr(state, _STATE_ATTR, SimpleNamespace(write_pause=pause))
    return state


def test_a_pause_for_the_grid_makes_the_leg_degraded() -> None:
    leg = HealthComponentOut(**_so_leg(_state(WRITE_CAUSE_GRID), dict(_UP))).model_dump()
    assert (leg["ok"], leg["state"], leg["kind"]) == (False, "degraded", "writes_paused")
    assert leg["detail"].startswith(
        "Security Onion did not accept an acknowledge or did not answer it at 2026-12-13 01:01 UTC."
    )
    assert leg["elapsed_ms"] == 3


def test_negative_control_a_pause_for_the_audit_trail_leaves_the_leg() -> None:
    assert _so_leg(_state(WRITE_CAUSE_AUDIT), dict(_UP)) == _UP


def test_a_pause_with_automatic_acknowledge_off_leaves_the_leg() -> None:
    """Scheduled jobs shows no pause in this state, so Dependencies shows none."""
    assert _so_leg(_state(WRITE_CAUSE_GRID, auto_ack=False), dict(_UP)) == _UP


def test_negative_control_no_pause_leaves_the_leg() -> None:
    assert _so_leg(_state(None), dict(_UP)) == _UP
    assert _so_leg(SimpleNamespace(), dict(_UP)) == _UP


def test_a_leg_that_is_down_stays_down() -> None:
    down = {"ok": False, "detail": "refused", "state": "down", "kind": "refused"}
    assert _so_leg(_state(WRITE_CAUSE_GRID), dict(down)) == down
