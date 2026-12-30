"""The names of the persons who acted on the alerts of a rule (migration 0084).

The Alerts row takes its counts from the grid and its verdict from the
investigations that exist. Neither holds the name of a person, so the row could
not name who acknowledged its alerts, and a delete left it "Untriaged" with no
word on the delete (panel of 1.6.2, F6).

One alert has one mark for each action, and a later act replaces it. The mark
holds the time of the alert beside the time of the act. The page compares the
time of the alert with its window, as the counts of the row do: an alert of
last week that a person acknowledges today belongs to the window of last week.

The mark of a delete counts only while the alert has no investigation: the row
shows the verdict of an investigation that is still there or that came later.
The read leaves it out, so no writer has to remove it.

A mark is an addition to the audit trail, and the writes of an acknowledge are
done before it. So :func:`note_acknowledged` never raises.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.campaigns.facts import chunked
from soc_ai.event_time import as_utc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.dialect import is_sqlite
from soc_ai.store.models import Investigation, RuleMark

_LOGGER = logging.getLogger(__name__)

ACKNOWLEDGED = "acknowledged"
INVESTIGATION_DELETED = "investigation_deleted"

_NAME_MAX = 128
_RULE_MAX = 512


@dataclass(frozen=True)
class RuleNames:
    """The persons that the row of one rule names, each one None when no mark is in the window.

    ``acked_at`` is the time of the acknowledge of ``acked_by``, and
    ``deleted_at`` the time of the delete of ``deleted_by``, in naive UTC.
    """

    acked_by: str | None = None
    deleted_by: str | None = None
    deleted_at: datetime | None = None
    acked_at: datetime | None = None


def _naive(value: Any) -> datetime | None:
    at = as_utc(value)
    return at.astimezone(UTC).replace(tzinfo=None) if at is not None else None


async def _put(db: AsyncSession, rows: Sequence[dict[str, Any]]) -> None:
    """Insert each mark, or replace an older mark of the same alert and action. No commit."""
    insert = sqlite_insert if is_sqlite(db.get_bind()) else postgresql_insert
    stmt = insert(RuleMark)
    fields = ("rule_name", "event_at", "marked_by", "marked_at", "verdict")
    stmt = stmt.on_conflict_do_update(
        index_elements=["alert_id", "action"],
        set_={name: stmt.excluded[name] for name in fields},
        where=RuleMark.marked_at <= stmt.excluded.marked_at,
    )
    await db.execute(stmt, list(rows))


async def _stored_rules(db: AsyncSession, alert_ids: Iterable[str]) -> dict[str, str]:
    """The rule of each alert by its newest investigation. An alert with none has no entry."""
    out: dict[str, str] = {}
    for ids in chunked(sorted(set(alert_ids))):
        rows = await db.execute(
            select(Investigation.alert_es_id, Investigation.rule_name)
            .where(
                Investigation.alert_es_id.in_(ids),
                Investigation.rule_name.is_not(None),
                inv_svc.not_hunt_subject(),
            )
            .order_by(Investigation.created_at, Investigation.id)
        )
        out.update({str(alert_id): str(rule) for alert_id, rule in rows.all()})
    return out


async def note_acknowledged(
    maker: Any,
    landed: Mapping[str, datetime],
    *,
    by: str,
    times: Mapping[str, Any] | None = None,
    rules: str | Mapping[str, str] | None = None,
) -> None:
    """Note that ``by`` acknowledged each alert of ``landed``, at its time. Never raises.

    ``landed`` holds the writes that Security Onion answered. A write that a
    later read found done has no place in it, because the read names nobody.
    ``times`` holds the time of each alert, and ``rules`` the rule of all of
    them or of each. The store gives a time or a rule that the caller does not
    know. An alert with no known time or no known rule gets no mark: no row
    could show it.
    """
    if not landed or maker is None:
        return
    try:
        at = {a: _naive((times or {}).get(a)) for a in landed}
        at.update(
            {
                a: _naive(t)
                for a, t in (
                    await inv_svc.lookup_times(maker, [a for a, t in at.items() if t is None])
                ).items()
            }
        )
        named = dict.fromkeys(landed, rules) if isinstance(rules, str) else dict(rules or {})
        async with maker() as db:
            missing = [a for a in landed if not named.get(a)]
            if missing:
                named.update(await _stored_rules(db, missing))
            rows = [
                {
                    "alert_id": alert_id,
                    "action": ACKNOWLEDGED,
                    "rule_name": str(named[alert_id])[:_RULE_MAX],
                    "event_at": at[alert_id],
                    "marked_by": by[:_NAME_MAX],
                    "marked_at": moment,
                    "verdict": None,
                }
                # One order of the alerts for every writer, so two presses on
                # PostgreSQL wait on the rows in one order.
                for alert_id, moment in sorted(landed.items())
                if named.get(alert_id) and at.get(alert_id) is not None
            ]
            if rows:
                await _put(db, rows)
                await db.commit()
    except Exception:
        _LOGGER.warning(
            "The store did not keep who acknowledged %d alerts. The audit trail holds the name.",
            len(landed),
            exc_info=True,
        )


async def note_deleted(db: AsyncSession, inv: Investigation, *, by: str) -> None:
    """Note that ``by`` deletes the investigation. The caller commits it with the delete.

    An investigation that belongs to no alert leaves no mark: a hunt subject
    has a time anchor in place of an alert, and a backtest is a measurement.
    """
    alert_id = inv_svc.alert_group_id(inv)
    if not alert_id or not inv.rule_name or inv.event_at is None:
        return
    await _put(
        db,
        [
            {
                "alert_id": alert_id,
                "action": INVESTIGATION_DELETED,
                "rule_name": inv.rule_name,
                "event_at": inv.event_at,
                "marked_by": by[:_NAME_MAX],
                "marked_at": utcnow(),
                "verdict": inv.verdict,
            }
        ],
    )


async def names_for_rules(
    db: AsyncSession,
    rule_names: Sequence[str],
    since: datetime,
    until: datetime | None = None,
) -> dict[str, RuleNames]:
    """The person and the time of the newest act, for the alerts of each rule in the window.

    ``since`` and ``until`` are naive UTC and bound the time of the alert. The
    mark of a delete counts only while its alert has no investigation. A
    rule with no mark in the window has no entry.
    """
    window = [RuleMark.event_at >= since]
    if until is not None:
        window.append(RuleMark.event_at <= until)
    investigated = (
        select(Investigation.id)
        .where(
            Investigation.alert_es_id == RuleMark.alert_id,
            inv_svc.not_hunt_subject(),
            inv_svc.not_backtest(),
        )
        .exists()
    )
    found: dict[str, dict[str, tuple[str, datetime]]] = {}
    for names in chunked(sorted(set(rule_names))):
        for action, live in ((ACKNOWLEDGED, []), (INVESTIGATION_DELETED, [~investigated])):
            newest = (
                select(
                    RuleMark.rule_name.label("rule_name"),
                    RuleMark.marked_by.label("marked_by"),
                    RuleMark.marked_at.label("marked_at"),
                    func.row_number()
                    .over(
                        partition_by=RuleMark.rule_name,
                        order_by=(RuleMark.marked_at.desc(), RuleMark.id.desc()),
                    )
                    .label("rn"),
                )
                .where(RuleMark.action == action, RuleMark.rule_name.in_(names), *window, *live)
                .subquery()
            )
            rows = await db.execute(
                select(newest.c.rule_name, newest.c.marked_by, newest.c.marked_at).where(
                    newest.c.rn == 1
                )
            )
            for rule, by, at in rows.all():
                found.setdefault(str(rule), {})[action] = (str(by), at)
    out: dict[str, RuleNames] = {}
    for rule, acts in found.items():
        acked_by, acked_at = acts.get(ACKNOWLEDGED, (None, None))
        deleted_by, deleted_at = acts.get(INVESTIGATION_DELETED, (None, None))
        out[rule] = RuleNames(acked_by, deleted_by, deleted_at, acked_at)
    return out
