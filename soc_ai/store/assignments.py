"""Store helpers for alert ownership assignments.

Each assignment ties a ``rule_name`` to an ``owner`` string
(username or ``token:<name>``) and a human triage ``state``.  One row per rule
— upserted on assign, deleted on unassign.

Triage states: ``owned`` (the default on assign) → ``in_review`` → ``done``.
The fourth conceptual state, ``unassigned``, is the ABSENCE of a row — so a
persisted ``state`` is always one of the three above.
"""

from __future__ import annotations

from collections.abc import Collection
from datetime import UTC, datetime
from typing import Any, TypedDict, cast

from sqlalchemy import CursorResult, delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store.models import AlertAssignment

# The persisted triage states (``unassigned`` is the absence of a row, so it is
# never stored). Kept here as the single source of truth for validation.
ASSIGNMENT_STATES: frozenset[str] = frozenset({"owned", "in_review", "done"})


class AssignmentRecord(TypedDict):
    """The owner and the state of one rule, and the person who set the state.

    ``assigned_at`` is when the owner took the rule, in naive UTC.
    """

    owner: str
    state: str
    state_by: str | None
    assigned_at: datetime


class OwnerDiffersError(Exception):
    """The owner of a rule is not one that the caller named. Nothing changed (P-09).

    ``record`` is the present assignment, or None when nobody owns the rule.
    """

    def __init__(self, record: AssignmentRecord | None) -> None:
        super().__init__("the owner of the rule is not the one that the caller named")
        self.record = record


# A write reads the owner first. Another write can land between the two, so the
# write names the owner that it read, and it starts again when that row is gone.
_WRITE_TRIES = 5


def _record(row: AlertAssignment) -> AssignmentRecord:
    return {
        "owner": row.owner,
        "state": row.state,
        "state_by": row.state_by,
        "assigned_at": row.assigned_at,
    }


async def _present(
    db: AsyncSession, rule_name: str, owners: Collection[str | None] | None
) -> AssignmentRecord | None:
    """The present assignment. Raises :class:`OwnerDiffersError` for an owner not in *owners*."""
    row = await db.scalar(
        select(AlertAssignment)
        .where(AlertAssignment.rule_name == rule_name)
        .execution_options(populate_existing=True)
    )
    record = _record(row) if row is not None else None
    if owners is not None and (record["owner"] if record else None) not in owners:
        raise OwnerDiffersError(record)
    return record


async def _wrote(db: AsyncSession, statement: Any) -> bool:
    """Run one conditional write and commit it. False when it met no row."""
    result = cast("CursorResult[Any]", await db.execute(statement))
    await db.commit()
    return bool(result.rowcount)


async def set_assignment(
    db: AsyncSession,
    rule_name: str,
    owner: str,
    *,
    owners: Collection[str | None] | None = None,
) -> AssignmentRecord | None:
    """Upsert: set *owner* for *rule_name*, creating the row if absent.

    Assigning (re)sets the triage state to ``owned`` — a fresh owner starts at
    the beginning of the triage flow, and re-assigning an in-review/done rule to
    a new owner resets it too (the new owner hasn't reviewed it yet). The name of
    the person who set the earlier state goes with that state. An owner who
    assigns the rule again keeps the time of the first assign.

    *owners* are the present owners that the caller accepts, with None for a
    rule that nobody owns. Any other owner raises :class:`OwnerDiffersError`
    and the row stays as it is. Without *owners* the write takes the rule from
    anyone. Returns the assignment before the write, or None.
    """
    for _ in range(_WRITE_TRIES):
        before = await _present(db, rule_name, owners)
        if before is None:
            now = datetime.now(UTC).replace(tzinfo=None)
            db.add(
                AlertAssignment(rule_name=rule_name, owner=owner, state="owned", assigned_at=now)
            )
            try:
                await db.commit()
            except IntegrityError:  # another caller took the rule first
                await db.rollback()
                continue
            return None
        values: dict[str, Any] = {"owner": owner, "state": "owned", "state_by": None}
        if before["owner"] != owner:
            values["assigned_at"] = datetime.now(UTC).replace(tzinfo=None)
        if await _wrote(
            db,
            update(AlertAssignment)
            .where(AlertAssignment.rule_name == rule_name, AlertAssignment.owner == before["owner"])
            .values(**values),
        ):
            return before
    raise OwnerDiffersError(await _present(db, rule_name, None))


async def set_state(
    db: AsyncSession,
    rule_name: str,
    state: str,
    by: str,
    *,
    owners: Collection[str | None] | None = None,
) -> bool:
    """Set the triage *state* on an existing assignment for *rule_name*.

    *by* is the caller. A colleague can set the state on a rule of another
    owner, so the row keeps the name (dogfood of the 1.6.2 panel, AL-16).

    Returns ``True`` when the state was applied, ``False`` when there is no
    assignment to update (state requires an owner — ``unassigned`` is the
    absence of a row, so there is nothing to set). Raises ``ValueError`` on an
    unknown state. *owners* is the rule of :func:`set_assignment`.
    """
    if state not in ASSIGNMENT_STATES:
        raise ValueError(f"unknown assignment state: {state!r}")
    for _ in range(_WRITE_TRIES):
        before = await _present(db, rule_name, owners)
        if before is None:
            return False
        # ``assigned_at`` stays: it is the time of the owner and not of the state (P-09).
        if await _wrote(
            db,
            update(AlertAssignment)
            .where(AlertAssignment.rule_name == rule_name, AlertAssignment.owner == before["owner"])
            .values(state=state, state_by=by),
        ):
            return True
    raise OwnerDiffersError(await _present(db, rule_name, None))


async def clear_assignment(
    db: AsyncSession, rule_name: str, *, owners: Collection[str | None] | None = None
) -> AssignmentRecord | None:
    """Remove the assignment for *rule_name* (no-op if none exists).

    Removing the row drops the owner AND the state together — the rule returns
    to the ``unassigned`` (no-row) state. *owners* is the rule of
    :func:`set_assignment`. Returns the assignment before the write, or None.
    """
    for _ in range(_WRITE_TRIES):
        before = await _present(db, rule_name, owners)
        if before is None or await _wrote(
            db,
            delete(AlertAssignment).where(
                AlertAssignment.rule_name == rule_name, AlertAssignment.owner == before["owner"]
            ),
        ):
            return before
    raise OwnerDiffersError(await _present(db, rule_name, None))


async def give_back_assignment(
    db: AsyncSession,
    rule_name: str,
    *,
    taken_by: str,
    taken_at: datetime,
    before: AssignmentRecord | None,
) -> bool:
    """Undo one take: put the mark *before* back. False when the mark of the take is gone.

    The mark of a take names *taken_by* since *taken_at*, in the state
    ``owned`` with no person who set it. Any other mark is a later change of
    a person, and the row stays as it is. *before* None leaves no owner. The
    owner, the state, its person and the time all come back.
    """
    mark = (
        AlertAssignment.rule_name == rule_name,
        AlertAssignment.owner == taken_by,
        AlertAssignment.assigned_at == taken_at,
        AlertAssignment.state == "owned",
        AlertAssignment.state_by.is_(None),
    )
    if before is None:
        return await _wrote(db, delete(AlertAssignment).where(*mark))
    return await _wrote(db, update(AlertAssignment).where(*mark).values(**before))


async def assignments_for_rules(
    db: AsyncSession, rule_names: list[str]
) -> dict[str, AssignmentRecord]:
    """Return ``rule_name → AssignmentRecord`` for assigned rules.

    Only rules with an assignment row appear in the mapping; an absent rule is
    ``unassigned`` (the caller treats a missing key as no owner / no state).
    """
    if not rule_names:
        return {}
    rows = (
        await db.scalars(select(AlertAssignment).where(AlertAssignment.rule_name.in_(rule_names)))
    ).all()
    return {row.rule_name: _record(row) for row in rows}


async def owners_for_rules(db: AsyncSession, rule_names: list[str]) -> dict[str, str]:
    """Return a mapping of rule_name → owner for any assigned rules in *rule_names*.

    Thin back-compat wrapper over :func:`assignments_for_rules` for callers that
    only need the owner (the state-aware callers use the richer helper directly).
    """
    return {
        rule: rec["owner"] for rule, rec in (await assignments_for_rules(db, rule_names)).items()
    }
