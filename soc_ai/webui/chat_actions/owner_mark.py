"""The owner mark that the take of a chat card replaced, for the Undo of that card.

The Undo cleared the owner of the rule, so a rule of a colleague had no owner
after a take and its Undo. The result of the press keeps the mark before the
take. The Undo names the card, and the route reads the mark from the row.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from soc_ai.store.assignments import AssignmentRecord

# The key of the mark in one result of a press (``ConfirmResultOut``).
KEY = "ownerMark"


@dataclass(frozen=True, slots=True)
class OwnerMark:
    """The time of the take, and the mark before it. ``before`` is None for a free rule."""

    taken_at: datetime
    before: AssignmentRecord | None


def mark_in(answer: Any) -> dict[str, Any] | None:
    """The mark to keep from the answer of a take (``AssignOut``), or None for another body."""
    if not isinstance(answer, Mapping) or "previousOwnedAt" not in answer:
        return None
    if answer.get("owner") is None or answer.get("ownedAt") is None:
        return None
    return {
        "takenAt": answer["ownedAt"],
        "owner": answer.get("previousOwner"),
        "state": answer.get("previousState"),
        "stateBy": answer.get("previousStateBy"),
        "ownedAt": answer.get("previousOwnedAt"),
    }


def _naive(value: Any) -> datetime:
    return datetime.fromisoformat(str(value)).astimezone(UTC).replace(tzinfo=None)


def mark_of(result: Any, rule: str) -> OwnerMark | None:
    """The mark that the press of a card replaced on ``rule``, or None when it kept none."""
    calls = result.get("results") if isinstance(result, Mapping) else None
    for call in calls or []:
        kept = call.get(KEY) if isinstance(call, Mapping) else None
        if not isinstance(kept, Mapping) or call.get("target") != rule:
            continue
        before: AssignmentRecord | None = None
        if kept.get("owner") is not None:
            before = {
                "owner": str(kept["owner"]),
                "state": str(kept["state"]),
                "state_by": kept.get("stateBy"),
                "assigned_at": _naive(kept["ownedAt"]),
            }
        return OwnerMark(taken_at=_naive(kept["takenAt"]), before=before)
    return None


__all__ = ["KEY", "OwnerMark", "mark_in", "mark_of"]
