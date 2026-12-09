"""Mark as handled, and Put back in Needs you (owner decision 2026-11-23).

A true positive with no action that soc-ai can execute waited in Needs you,
and its row named "Override verdict" as the step. An analyst who agreed with
the verdict and did the work by hand had no control, and an override of a
correct verdict stored a false record: a resolution, a confidence of 1.0
and an escalate in place of the recommendations of the model.

* :func:`mark` writes the audit record ``needs_you_handled`` first, with
  ``mutating=True``, so a failed audit write stops the mark before the store
  write. It then appends the investigation event
  :data:`action_rules.HANDLED_EVENT` with the person and the time. A store
  write that fails after the audit record gets the audit record
  ``needs_you_handled_failed``.
* :func:`undo` is "Put back in Needs you": the audit record
  ``needs_you_handled_undone`` first, then the event
  :data:`action_rules.HANDLED_UNDONE_EVENT`. Its failure record is
  ``needs_you_handled_undo_failed``.
* :func:`handled_sentence` is the line of the investigation page.

The waits rule reads a mark that stands as one more source of "settled"
(:func:`soc_ai.api.webui.routes_meta.action_reads`). A mark never closes an
open write that the console can execute
(:func:`soc_ai.api.webui.action_rules.analyst_decided`). The mark writes no
verdict, no confidence and no ``resolution``, and it writes nothing to
Security Onion. The events are append-only: the decision record export keeps
both in its trace. The callers check the rule of the controls first
(:func:`soc_ai.api.webui.routes_meta.handled_controls`).
"""

from __future__ import annotations

import contextlib
import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.api.webui import action_rules
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation, InvestigationEvent

__all__ = [
    "AUDIT_SESSION",
    "handled_sentence",
    "mark",
    "standing_mark",
    "undo",
]

# The session id of the audit records of a mark and of its put back.
AUDIT_SESSION = "needs-you-handled"


async def _next_sequence(db: AsyncSession, inv_id: str) -> int:
    top = await db.scalar(
        select(func.max(InvestigationEvent.sequence)).where(
            InvestigationEvent.investigation_id == inv_id
        )
    )
    return int(top or 0) + 1


def _now_iso() -> str:
    return utcnow().isoformat(timespec="seconds") + "Z"


def _text_actions(inv: Investigation) -> list[dict[str, Any]]:
    """The recommended actions of the report: the index, the identity and the tool."""
    from soc_ai.api.webui._timeline import _action_identity  # noqa: PLC0415 - cycle

    report = inv.report if isinstance(inv.report, dict) else {}
    return [
        {
            "index": index,
            "action_key": _action_identity(rec),
            "tool_name": str(rec.get("tool_name") or ""),
        }
        for index, rec in enumerate(report.get("recommended_actions") or [])
        if isinstance(rec, dict)
    ]


async def _records(db: AsyncSession, inv_id: str) -> list[InvestigationEvent]:
    rows = await db.scalars(
        select(InvestigationEvent)
        .where(
            InvestigationEvent.investigation_id == inv_id,
            InvestigationEvent.kind.in_(action_rules.HANDLED_KINDS),
        )
        .order_by(InvestigationEvent.sequence, InvestigationEvent.id)
    )
    return list(rows.all())


def standing_mark(events: Sequence[Any]) -> dict[str, Any] | None:
    """The payload of the mark that stands, or None when no mark stands."""
    if not action_rules.handled_mark_stands(events):
        return None
    marks = [e for e in events if getattr(e, "kind", None) == action_rules.HANDLED_EVENT]
    newest = max(
        marks, key=lambda e: (int(getattr(e, "sequence", 0) or 0), int(getattr(e, "id", 0) or 0))
    )
    payload = getattr(newest, "payload", None)
    return dict(payload) if isinstance(payload, dict) else {}


async def mark(db: AsyncSession, inv: Investigation, *, by: str, audit: Any) -> str:
    """Mark one investigation as handled. Returns the id of the mark.

    The order: the audit record, then one store commit with the event. A
    failed audit write raises before the store write, and nothing changes.
    """
    mark_id, at = uuid.uuid4().hex[:12], _now_iso()
    actions = _text_actions(inv)
    await audit.log_kind(
        AUDIT_SESSION,
        "needs_you_handled",
        {
            "investigation_id": inv.id,
            "verdict": inv.verdict,
            "user": by,
            "mark_id": mark_id,
            "event_at": inv.event_at.isoformat() if inv.event_at else None,
            "actions": [a["tool_name"] for a in actions],
        },
        user=by,
        mutating=True,
    )
    event = {
        "sequence": await _next_sequence(db, inv.id),
        "kind": action_rules.HANDLED_EVENT,
        "payload": {
            "by": by,
            "at": at,
            "mark_id": mark_id,
            "verdict": inv.verdict,
            "actions": actions,
        },
    }
    inv_id = inv.id
    try:
        await inv_svc.append_events(db, inv_id, [event])
    except Exception as exc:
        # The audit record came first. The trail must state that the mark
        # did not happen.
        await db.rollback()
        with contextlib.suppress(Exception):
            await audit.log_kind(
                AUDIT_SESSION,
                "needs_you_handled_failed",
                {"investigation_id": inv_id, "mark_id": mark_id, "error": type(exc).__name__},
                user=by,
            )
        raise
    return mark_id


async def undo(db: AsyncSession, inv: Investigation, *, by: str, audit: Any) -> str | None:
    """Put one investigation back in Needs you: end the mark that stands.

    The audit record ``needs_you_handled_undone`` comes first and fails
    closed. A store write that then fails gets the record
    ``needs_you_handled_undo_failed``. Returns the id of the mark that ended.
    """
    standing = standing_mark(await _records(db, inv.id)) or {}
    mark_id = standing.get("mark_id")
    await audit.log_kind(
        AUDIT_SESSION,
        "needs_you_handled_undone",
        {"investigation_id": inv.id, "verdict": inv.verdict, "user": by, "mark_id": mark_id},
        user=by,
        mutating=True,
    )
    event = {
        "sequence": await _next_sequence(db, inv.id),
        "kind": action_rules.HANDLED_UNDONE_EVENT,
        "payload": {"by": by, "at": _now_iso(), "mark_id": mark_id},
    }
    inv_id = inv.id
    try:
        await inv_svc.append_events(db, inv_id, [event])
    except Exception as exc:
        # The audit record came first. The trail must state that the put
        # back did not happen.
        await db.rollback()
        with contextlib.suppress(Exception):
            await audit.log_kind(
                AUDIT_SESSION,
                "needs_you_handled_undo_failed",
                {"investigation_id": inv_id, "mark_id": mark_id, "error": type(exc).__name__},
                user=by,
            )
        raise
    return str(mark_id) if mark_id else None


def handled_sentence(events: Sequence[Any], *, verdict: str | None = None) -> str | None:
    """The line of the investigation page for a mark that stands, or None.

    "casey marked this investigation as handled at 2026-11-23 14:02 UTC. The
    verdict stays true positive. soc-ai wrote nothing to Security Onion."
    ``verdict`` is the verdict of the run now. The mark stays after an
    override, so the line then states that the verdict changed. The fallback
    words are those of :func:`soc_ai.webui.needs_you_clear.cleared_sentence`.
    """
    payload = standing_mark(events)
    if payload is None:
        return None
    at = str(payload.get("at") or "")
    by = str(payload.get("by") or "").strip() or "an unknown user"
    stamp = f"{at[:16].replace('T', ' ')} UTC" if len(at) >= 16 else "an unknown time"
    marked_with = str(payload.get("verdict") or "")
    changed = verdict is not None and bool(marked_with) and verdict != marked_with
    middle = (
        "The verdict changed after this mark." if changed else "The verdict stays true positive."
    )
    return (
        f"{by} marked this investigation as handled at {stamp}. {middle} "
        "soc-ai wrote nothing to Security Onion."
    )
