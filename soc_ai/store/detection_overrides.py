"""Persistence service for detection overrides (detection tuning).

A :class:`~soc_ai.store.models.DetectionOverride` row is an operator's soft,
reversible suppression of a noisy detection rule — a soc-ai-side ``mute`` that
hides the rule's alerts from the default alerts feed. Nothing here ever touches
Security Onion / Elasticsearch: the override lives only in the local store.

``active`` is the live flag: :func:`list_active` / :func:`muted_rule_names`
return only active rows, and :func:`deactivate` flips it (the row is kept for
audit, never deleted). Mutes are global (no per-host scope) in this MVP.

Each mute and each unmute is also one line of the decisions of the rule
(``rule_decisions``, :func:`soc_ai.store.rule_decisions.mute_record`), with
the person and the time, in the same commit. After an unmute the rule page
showed no record of either press (range walk 2026-11-22, w9).

An older version wrote a mute with no line. The unmute of such a mute writes
the mute line too, from the person, the time and the reason of the override.
"""

from __future__ import annotations

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.auth import utcnow
from soc_ai.store.models import DetectionOverride


def _active_of(rule_name: str, action: str) -> Select[tuple[DetectionOverride]]:
    """The active overrides of one rule with one action."""
    return select(DetectionOverride).where(
        DetectionOverride.rule_name == rule_name,
        DetectionOverride.action == action,
        DetectionOverride.active.is_(True),
    )


async def create(
    db: AsyncSession,
    *,
    rule_name: str,
    action: str = "mute",
    reason: str | None = None,
    created_by: str = "anonymous",
) -> DetectionOverride:
    """Create an active override (a soft mute) for ``rule_name``.

    A rule may carry more than one historical override row (each mute/un-mute
    leaves its trail), but only the active rows drive the feed suppression.

    A muted rule holds one mute. A second mute of the rule returns the mute in
    force, and it writes no second override and no second line. A panel that
    loaded before the mute still offers Mute for the rule.
    """
    in_force: DetectionOverride | None = await db.scalar(
        _active_of(rule_name[:512], action[:16])
        .order_by(DetectionOverride.created_at.desc(), DetectionOverride.id.desc())
        .limit(1)
    )
    if in_force is not None:
        return in_force
    override = DetectionOverride(
        rule_name=rule_name[:512],
        action=action[:16],
        reason=reason[:512] if reason else None,
        created_by=created_by[:128],
        active=True,
    )
    db.add(override)
    db.add(
        rd_store.mute_record(
            rule_name=rule_name,
            decision=rd_store.DECISION_MUTE,
            by=created_by,
            at=utcnow(),
            note=(reason or "").strip()[:512],
        )
    )
    await db.commit()
    await db.refresh(override)
    return override


async def list_active(db: AsyncSession) -> list[DetectionOverride]:
    """All currently-active overrides, newest first."""
    rows = await db.scalars(
        select(DetectionOverride)
        .where(DetectionOverride.active.is_(True))
        .order_by(DetectionOverride.created_at.desc(), DetectionOverride.id.desc())
    )
    return list(rows.all())


async def muted_rule_names(db: AsyncSession) -> set[str]:
    """Set of rule names with an active ``mute`` override — the feed suppression list."""
    rows = await db.scalars(
        select(DetectionOverride.rule_name).where(
            DetectionOverride.active.is_(True),
            DetectionOverride.action == "mute",
        )
    )
    return set(rows.all())


async def deactivate(db: AsyncSession, override_id: int, *, by: str = "anonymous") -> bool:
    """Un-mute: flip an override's ``active`` flag to False (kept for audit).

    Returns ``True`` if an active row was deactivated, ``False`` if the id is
    missing or already inactive (idempotent un-mute). ``by`` is the person of
    the line in the decisions of the rule.

    An unmute line stands after a mute line. When the record of the rule does
    not end with a mute line, an older version wrote this mute, and the mute
    line comes from the override.

    The unmute ends each active mute of the rule, so the rule is not muted
    after its unmute line. An older version let a second mute of a muted rule
    add a second active override.
    """
    override = await db.get(DetectionOverride, override_id)
    if override is None or not override.active:
        return False
    ended = (
        await db.scalars(
            _active_of(override.rule_name, override.action).order_by(
                DetectionOverride.created_at, DetectionOverride.id
            )
        )
    ).all()
    last = await rd_store.last_mute_record(db, override.rule_name)
    recorded = last is not None and last.decision == rd_store.DECISION_MUTE
    for row in ended:
        row.active = False
        if recorded:
            continue
        db.add(
            rd_store.mute_record(
                rule_name=row.rule_name,
                decision=rd_store.DECISION_MUTE,
                by=row.created_by,
                at=row.created_at,
                note=(row.reason or "").strip()[:512],
            )
        )
    db.add(
        rd_store.mute_record(
            rule_name=override.rule_name,
            decision=rd_store.DECISION_UNMUTE,
            by=by,
            at=utcnow(),
        )
    )
    await db.commit()
    return True
