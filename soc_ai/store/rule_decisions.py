"""The store of the rule decisions (migration 0075).

``rule_decisions`` holds each decision of the analyst on the open false
positives of a rule: ``acknowledge`` once, or ``standing``, which also lets
soc-ai acknowledge each later false positive of the rule for a term, or
``leave_open``, which writes nothing and takes the rule out of the queue for
the same term.

The store cannot tell if the alert of an open false positive is still open:
an acknowledge from another investigation, from the inherited fan-out or from
Security Onion leaves no row. ``rule_alert_states`` holds what the grid stated
for each alert, and when (:mod:`soc_ai.webui.rule_decisions`).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, NamedTuple

from sqlalchemy import and_, func, not_, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.campaigns.facts import chunked
from soc_ai.so_client.fields import ATTACK_NOTE_PREFIX, NOTICE_DATASET
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation, RuleAlertState, RuleDecision

# The states that the grid can state for an alert.
STATE_OPEN = "open"
STATE_ACKNOWLEDGED = "acknowledged"
STATE_GONE = "gone"
STATES: tuple[str, ...] = (STATE_OPEN, STATE_ACKNOWLEDGED, STATE_GONE)
# The states that take an alert out of the selection.
CLOSED_STATES: tuple[str, ...] = (STATE_ACKNOWLEDGED, STATE_GONE)


def closed_state_sql(model: Any = Investigation) -> Any:
    """The SQL for a run whose alert the grid states as acknowledged or gone."""
    return (
        select(RuleAlertState.alert_es_id)
        .where(
            RuleAlertState.alert_es_id == model.alert_es_id,
            RuleAlertState.state.in_(CLOSED_STATES),
        )
        .exists()
    )


async def states_for(db: AsyncSession, alert_ids: Iterable[str]) -> dict[str, tuple[str, datetime]]:
    """The stored ``(state, read_at)`` of each alert. An alert with no read has no entry."""
    out: dict[str, tuple[str, datetime]] = {}
    for ids in chunked(sorted({a for a in alert_ids if a})):
        rows = await db.execute(
            select(RuleAlertState.alert_es_id, RuleAlertState.state, RuleAlertState.read_at).where(
                RuleAlertState.alert_es_id.in_(ids)
            )
        )
        for alert_id, state, read_at in rows.all():
            out[str(alert_id)] = (str(state), read_at)
    return out


async def record_states(db: AsyncSession, answers: Mapping[str, str], *, at: datetime) -> None:
    """Store the state that the grid stated for each alert, read at ``at``. Commits.

    A state outside :data:`STATES` is not stored.
    """
    wanted = {a: s for a, s in answers.items() if a and s in STATES}
    if not wanted:
        return
    for ids in chunked(sorted(wanted)):
        held = {
            row.alert_es_id: row
            for row in (
                await db.scalars(select(RuleAlertState).where(RuleAlertState.alert_es_id.in_(ids)))
            ).all()
        }
        for alert_id in ids:
            row = held.get(alert_id)
            if row is None:
                db.add(RuleAlertState(alert_es_id=alert_id, state=wanted[alert_id], read_at=at))
            else:
                row.state = wanted[alert_id]
                row.read_at = at
    await db.commit()


# ── The decisions ──────────────────────────────────────────────────────────

DECISION_ACKNOWLEDGE = "acknowledge"
DECISION_STANDING = "standing"
# The analyst leaves the false positives of the rule open (RU1). The decision
# writes nothing to Security Onion. It takes the rule out of the queue for a
# term and has no other effect: every reader that lifts a hold or starts an
# acknowledge names ``DECISION_STANDING``, so none of them reads this row.
DECISION_LEAVE_OPEN = "leave_open"
DECISIONS: tuple[str, ...] = (DECISION_ACKNOWLEDGE, DECISION_STANDING, DECISION_LEAVE_OPEN)
# The record of a mute and of an unmute of the rule (lab round 2026-11-22,
# EX2). The mute itself lives in ``detection_override``. The record is a line
# of the decisions of the rule and nothing more: every reader of a decision
# names ``DECISION_STANDING`` or ``DECISION_LEAVE_OPEN``, or the state
# ``acknowledging``, so none of them reads this row.
DECISION_MUTE = "mute"
DECISION_UNMUTE = "unmute"
MUTE_RECORDS: tuple[str, ...] = (DECISION_MUTE, DECISION_UNMUTE)
# The decisions whose background work acknowledges in Security Onion.
WRITING_DECISIONS: tuple[str, ...] = (DECISION_ACKNOWLEDGE, DECISION_STANDING)
# The decisions with a term: each ends after it, when the analyst ends it, or
# when the rule gets a true positive.
TERM_DECISIONS: tuple[str, ...] = (DECISION_STANDING, DECISION_LEAVE_OPEN)

# The states of the background work of a decision.
STATE_ACKNOWLEDGING = "acknowledging"
STATE_DONE = "done"
STATE_FAILED = "failed"

# The causes of the end of a standing decision.
CAUSE_EXPIRED = "expired"
CAUSE_ANALYST = "analyst"
CAUSE_TRUE_POSITIVE = "true_positive"
# The Undo of the bulk Dismiss that left the rule open ended the decision.
CAUSE_UNDONE = "undone"

# The most decisions that the history of one rule lists. The lines of the
# record of a mute have the same limit of their own (:func:`history`).
HISTORY_MAX = 20

# The key in ``detail`` of a decision that also acknowledges the open false
# positives on the machine pair of a true positive of the rule (F4). The
# table has no column for it, and ``detail`` holds the rest of a decision.
DETAIL_TP_PAIRS = "include_true_positive_pairs"


def includes_true_positive_pairs(row: RuleDecision) -> bool:
    """Whether the decision also takes the false positives on the machines of a true positive."""
    detail = row.detail if isinstance(row.detail, dict) else {}
    return detail.get(DETAIL_TP_PAIRS) is True


# The keys in ``detail`` of the window of a decision (bulk plan, decision 21).
# A decision with a window acts on the open false positives whose event time
# is in the window, and on the hold reasons of ``reasons`` only. The table has
# no column for them. The background work reads them again
# (:func:`soc_ai.webui.rule_decisions.execute`), so a decision "older than 30
# days" never acknowledges an alert of last week.
DETAIL_SINCE = "since"
DETAIL_UNTIL = "until"
DETAIL_REASONS = "reasons"
# The most alerts that the background work of a decision writes, for a bulk
# press that holds one budget of alerts over many rules (bulk plan, decision
# 29). The own alerts of the selection come first, then the inherited cluster.
DETAIL_MAX_ALERTS = "max_alerts"
# The alerts that the plan of a bulk press counted for the rule. The work of
# the decision writes no other alert. The result of the work replaces ``detail``
# and does not keep the ids: each write has its own audit record.
DETAIL_COUNTED = "counted_alerts"


@dataclass(frozen=True)
class DecisionWindow:
    """The window of a decision: naive UTC bounds of the event time, and the hold reasons.

    Each part that is None, or empty for ``reasons``, does not narrow the
    selection. A decision with no window acts on every age and every reason.
    """

    since: datetime | None = None
    until: datetime | None = None
    reasons: tuple[str, ...] = ()

    @property
    def narrows(self) -> bool:
        """True when one part of the window narrows the selection."""
        return self.since is not None or self.until is not None or bool(self.reasons)

    def to_detail(self) -> dict[str, Any]:
        """The keys of ``detail`` that hold the window. Empty for no window."""
        out: dict[str, Any] = {}
        if self.since is not None:
            out[DETAIL_SINCE] = self.since.isoformat()
        if self.until is not None:
            out[DETAIL_UNTIL] = self.until.isoformat()
        if self.reasons:
            out[DETAIL_REASONS] = list(self.reasons)
        return out


def _detail_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        found = datetime.fromisoformat(value)
    except ValueError:
        return None
    if found.tzinfo is None:
        return found
    return found.astimezone(UTC).replace(tzinfo=None)


def decision_window(row: RuleDecision) -> DecisionWindow:
    """The window that ``detail`` of a decision holds. No window for an older row."""
    detail = row.detail if isinstance(row.detail, dict) else {}
    raw = detail.get(DETAIL_REASONS)
    reasons = tuple(str(r) for r in raw if r) if isinstance(raw, list) else ()
    return DecisionWindow(
        since=_detail_time(detail.get(DETAIL_SINCE)),
        until=_detail_time(detail.get(DETAIL_UNTIL)),
        reasons=reasons,
    )


def decision_max_alerts(row: RuleDecision) -> int | None:
    """The most alerts that the decision writes, or None for no budget."""
    detail = row.detail if isinstance(row.detail, dict) else {}
    raw = detail.get(DETAIL_MAX_ALERTS)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        return None
    return raw


def decision_counted(row: RuleDecision) -> frozenset[str] | None:
    """The alerts that the decision can write, or None for each alert of its plan."""
    detail = row.detail if isinstance(row.detail, dict) else {}
    raw = detail.get(DETAIL_COUNTED)
    return frozenset(str(i) for i in raw) if isinstance(raw, list) else None


def new_decision(
    *,
    rule_name: str,
    decision: str,
    include_weak: bool,
    note: str,
    by: str,
    at: datetime,
    ends_at: datetime | None,
    include_true_positive_pairs: bool = False,
    window: DecisionWindow | None = None,
    max_alerts: int | None = None,
    counted: Sequence[str] | None = None,
) -> RuleDecision:
    """A new decision in the state ``acknowledging``. The caller adds and commits it.

    ``leave_open`` has no background work, so its state is ``done`` from the
    start: it never holds the next decision of the rule (:func:`running`).
    ``window`` narrows the selection of a decision ``acknowledge`` by event
    time and hold reason. ``detail`` keeps it, and the background work reads
    it again. ``max_alerts`` is the budget of alerts of a bulk press
    (:func:`decision_max_alerts`), and ``counted`` names the alerts that its
    plan counted (:func:`decision_counted`). A decision that writes nothing
    keeps none of them.
    """
    writes = decision in WRITING_DECISIONS
    detail: dict[str, Any] = {DETAIL_TP_PAIRS: True} if include_true_positive_pairs else {}
    if window is not None:
        detail.update(window.to_detail())
    if writes and max_alerts is not None:
        detail[DETAIL_MAX_ALERTS] = int(max_alerts)
    if writes and counted is not None:
        detail[DETAIL_COUNTED] = list(counted)
    return RuleDecision(
        detail=detail or None,
        rule_name=rule_name,
        decision=decision,
        include_weak=include_weak,
        note=note,
        decided_by=by,
        decided_at=at,
        state=STATE_ACKNOWLEDGING if writes else STATE_DONE,
        alerts=0,
        failed=0,
        investigations=0,
        acknowledged=0,
        finished_at=None if writes else at,
        ends_at=ends_at if decision in TERM_DECISIONS else None,
    )


def mute_record(
    *, rule_name: str, decision: str, by: str, at: datetime, note: str = ""
) -> RuleDecision:
    """The record of a mute or an unmute, in the state ``done``. The caller adds and commits it.

    A mute writes nothing to Security Onion, so the record counts no alert.
    """
    return RuleDecision(
        rule_name=rule_name[:512],
        decision=decision,
        include_weak=False,
        note=note,
        decided_by=by[:64],
        decided_at=at,
        state=STATE_DONE,
        alerts=0,
        failed=0,
        investigations=0,
        acknowledged=0,
        finished_at=at,
    )


async def last_mute_record(db: AsyncSession, rule_name: str) -> RuleDecision | None:
    """The record of a mute or an unmute of the rule that the store wrote last, or None.

    Only the mute store reads it, at an unmute
    (:func:`soc_ai.store.detection_overrides.deactivate`). The answer decides
    one thing: whether the record holds the mute line of the mute that ends.
    It decides no hold, no acknowledge, no decision in force and no queue item.
    """
    found: RuleDecision | None = await db.scalar(
        select(RuleDecision)
        .where(RuleDecision.rule_name == rule_name, RuleDecision.decision.in_(MUTE_RECORDS))
        .order_by(RuleDecision.id.desc())
        .limit(1)
    )
    return found


async def history(
    db: AsyncSession, rule_name: str, *, limit: int = HISTORY_MAX
) -> list[RuleDecision]:
    """The decisions of one rule and the lines of the record of its mutes, the newest first.

    ``limit`` holds for the decisions, and it holds apart for the lines of
    the record of a mute. A mute and an unmute have no condition. With one
    limit for both, ten pairs pushed the decision that wrote to Security Onion
    out of the list.
    """
    is_record = RuleDecision.decision.in_(MUTE_RECORDS)
    rows: list[RuleDecision] = []
    for part in (~is_record, is_record):
        rows.extend(
            (
                await db.scalars(
                    select(RuleDecision)
                    .where(RuleDecision.rule_name == rule_name, part)
                    .order_by(RuleDecision.decided_at.desc(), RuleDecision.id.desc())
                    .limit(max(1, limit))
                )
            ).all()
        )
    return sorted(rows, key=lambda row: (row.decided_at, row.id), reverse=True)


async def running(db: AsyncSession, rule_name: str, *, since: datetime) -> RuleDecision | None:
    """A decision of the rule whose background work runs, decided after ``since``.

    An older row in the state ``acknowledging`` lost its work to a restart,
    and it blocks no new decision.
    """
    found: RuleDecision | None = await db.scalar(
        select(RuleDecision)
        .where(
            RuleDecision.rule_name == rule_name,
            RuleDecision.state == STATE_ACKNOWLEDGING,
            RuleDecision.decided_at >= since,
        )
        .limit(1)
    )
    return found


async def finish(
    db: AsyncSession,
    decision_id: int,
    *,
    state: str,
    alerts: int,
    failed: int,
    investigations: int,
    detail: dict[str, Any],
    at: datetime,
) -> None:
    """Store the result of the background work of a decision. Commits."""
    await db.execute(
        update(RuleDecision)
        .where(RuleDecision.id == decision_id)
        .values(
            state=state,
            alerts=alerts,
            failed=failed,
            investigations=investigations,
            detail=detail,
            finished_at=at,
        )
    )
    await db.commit()


def of_rules_sql(rule_names: Sequence[str]) -> Any:
    """The SQL for an investigation that counts for one of the rules.

    An investigation counts for the rule of its name. An investigation of an
    ATTACK notice also counts for the rule ``zeek.notice``: it had that name
    in the earlier releases, and an open false positive can still have it.
    """
    own = Investigation.rule_name.in_(rule_names)
    if NOTICE_DATASET not in rule_names:
        return own
    return or_(
        own,
        and_(
            Investigation.kind == "notice", Investigation.rule_name.startswith(ATTACK_NOTE_PREFIX)
        ),
    )


def rules_of(inv: Investigation) -> tuple[str, ...]:
    """The rules that an investigation counts for: :func:`of_rules_sql` for one row."""
    name = inv.rule_name or ""
    if inv.kind == "notice" and name.startswith(ATTACK_NOTE_PREFIX):
        return (name, NOTICE_DATASET)
    return (name,)


def standing_true_positive_conds(rule_name: str) -> list[Any]:
    """The SQL of a true positive of the rule that stands (``standing_true_positives``)."""
    return [*inv_svc._standing_conds(), of_rules_sql([rule_name])]


async def standing_true_positives(
    db: AsyncSession, rule_name: str, *, limit: int = HISTORY_MAX
) -> list[Investigation]:
    """The true positives of the rule that stand, the newest event first."""
    rows = list(
        (
            await db.scalars(
                select(Investigation)
                .where(*standing_true_positive_conds(rule_name))
                .order_by(Investigation.event_at.desc(), Investigation.id.desc())
                .limit(max(1, limit))
            )
        ).all()
    )
    answered = await inv_svc.answered_ids(db, rows)
    return [inv for inv in rows if inv.id not in answered]


class MachineEnds(NamedTuple):
    """What one investigation says about its machines."""

    id: str
    src_ip: str | None
    dest_ip: str | None
    host_name: str | None


async def other_rule_true_positive_ends(
    db: AsyncSession, rule_name: str, *, since: datetime
) -> list[MachineEnds]:
    """The machines of each true positive of every other rule that stands.

    The question of the page is the machine, and :func:`standing_true_positives`
    reads one rule: a false positive on a machine with a confirmed infection
    gave no warning (pilot item 3). The caller compares the machines, because
    an address, a short name and a full name can name one machine, and SQL
    does not know that. An event before ``since`` is left out.
    """
    rows = await db.execute(
        select(
            Investigation.id, Investigation.src_ip, Investigation.dest_ip, Investigation.host_name
        ).where(
            *inv_svc._standing_conds(),
            Investigation.rule_name.is_not(None),
            Investigation.rule_name != rule_name,
            Investigation.event_at >= since,
        )
    )
    return [MachineEnds(str(i), src, dest, host) for i, src, dest, host in rows.all()]


async def unanswered(db: AsyncSession, run_ids: Iterable[str]) -> list[Investigation]:
    """The investigations of ``run_ids`` that no follow-up answered, the newest event first."""
    found: list[Investigation] = []
    for part in chunked(sorted(set(run_ids))):
        rows = await db.scalars(select(Investigation).where(Investigation.id.in_(part)))
        found.extend(rows.all())
    answered = await inv_svc.answered_ids(db, found)
    return sorted(
        (inv for inv in found if inv.id not in answered),
        key=lambda inv: (inv.event_at, inv.id),
        reverse=True,
    )


def _in_force_conds(now: datetime) -> list[Any]:
    return [
        RuleDecision.decision == DECISION_STANDING,
        RuleDecision.ended_at.is_(None),
        RuleDecision.ends_at.is_not(None),
        RuleDecision.ends_at > now,
    ]


def _true_positive_since_sql(rule_name: str, since: datetime) -> Any:
    """The SQL for a true positive of the rule that came at or after ``since``.

    A new investigation that ended with a true positive, an analyst who set a
    true positive, or a true positive of the rule that stands. A synthetic
    run, a backtest replay and a pipeline error say nothing about the rule.
    """
    resolved_at = Investigation.report["resolution"]["resolved_at"].as_string()
    return (
        select(Investigation.id)
        .where(
            of_rules_sql([rule_name]),
            Investigation.status == "complete",
            Investigation.verdict == "true_positive",
            Investigation.is_fallback.isnot(True),
            Investigation.is_synth_eval.isnot(True),
            inv_svc.not_backtest(),
            or_(
                func.coalesce(Investigation.finished_at, Investigation.created_at) >= since,
                and_(resolved_at.is_not(None), resolved_at >= since.isoformat()),
                not_(inv_svc.superseded_sql()),
            ),
        )
        .exists()
    )


def end_decision(row: RuleDecision, *, cause: str, at: datetime, by: str | None = None) -> None:
    """End a decision that has a term with its cause. The caller commits."""
    row.ended_at = at
    row.end_cause = cause
    row.ended_by = by


async def _end_cause(db: AsyncSession, row: RuleDecision, *, now: datetime) -> str | None:
    """The cause that ends the row now, or None while it is in force."""
    if row.ends_at is None or row.ends_at <= now:
        return CAUSE_EXPIRED
    if await db.scalar(select(_true_positive_since_sql(row.rule_name, row.decided_at))):
        return CAUSE_TRUE_POSITIVE
    return None


async def in_force(db: AsyncSession, rule_name: str, *, now: datetime) -> RuleDecision | None:
    """The standing decision in force for the rule, or None.

    A standing decision ends after its term, and at once when an
    investigation of the rule gets a true positive verdict. This read leaves
    out such a row before :func:`settle` states its end, so no write waits on
    the settle step.
    """
    rows = (
        await db.scalars(
            select(RuleDecision)
            .where(
                RuleDecision.rule_name == rule_name,
                RuleDecision.decision == DECISION_STANDING,
                RuleDecision.ended_at.is_(None),
            )
            .order_by(RuleDecision.decided_at.desc(), RuleDecision.id.desc())
        )
    ).all()
    for row in rows:
        if await _end_cause(db, row, now=now) is None:
            found: RuleDecision = row
            return found
    return None


async def left_open(
    db: AsyncSession, rule_names: Iterable[str], *, now: datetime
) -> dict[str, RuleDecision]:
    """The decision ``leave_open`` in force for each rule that has one (RU1).

    Only the queue and the page of the rule read it. It lifts no hold and
    starts no acknowledge: :func:`in_force` and :func:`standing_rows` never
    return such a row. The decision ends after its term and at once when the
    rule gets a true positive, as a standing decision does, and this read
    leaves out such a row before :func:`settle` states its end.
    """
    out: dict[str, RuleDecision] = {}
    for names in chunked(sorted({r for r in rule_names if r})):
        rows = await db.scalars(
            select(RuleDecision)
            .where(
                RuleDecision.rule_name.in_(names),
                RuleDecision.decision == DECISION_LEAVE_OPEN,
                RuleDecision.ended_at.is_(None),
            )
            .order_by(RuleDecision.decided_at.desc(), RuleDecision.id.desc())
        )
        for row in rows.all():
            if row.rule_name not in out and await _end_cause(db, row, now=now) is None:
                out[row.rule_name] = row
    return out


def decided_conds(since: datetime | None, until: datetime | None) -> list[Any]:
    """The SQL of a decision made in the window: ``decided_at`` from ``since`` to ``until``.

    Naive UTC bounds, inclusive. A bound that is None does not narrow.
    ``GET /rule-decisions`` reads the window of the page with it.
    """
    conds: list[Any] = []
    if since is not None:
        conds.append(RuleDecision.decided_at >= since)
    if until is not None:
        conds.append(RuleDecision.decided_at <= until)
    return conds


async def left_open_rows(
    db: AsyncSession,
    *,
    now: datetime,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[RuleDecision]:
    """Every decision ``leave_open`` whose term runs, the newest first.

    The list of the console. It reads the term only, as :func:`standing_rows`
    does: :func:`settle` ends the row of a rule that got a true positive.
    ``since`` and ``until`` bound ``decided_at`` (:func:`decided_conds`).
    """
    return list(
        (
            await db.scalars(
                select(RuleDecision)
                .where(
                    RuleDecision.decision == DECISION_LEAVE_OPEN,
                    RuleDecision.ended_at.is_(None),
                    RuleDecision.ends_at.is_not(None),
                    RuleDecision.ends_at > now,
                    *decided_conds(since, until),
                )
                .order_by(RuleDecision.decided_at.desc(), RuleDecision.id.desc())
            )
        ).all()
    )


async def settle(db: AsyncSession, *, now: datetime) -> list[RuleDecision]:
    """End each decision with a term whose term is over or whose rule got a true positive.

    The end of an expired decision is the end of its term. Commits. The rows
    that ended, for the audit records of the caller.
    """
    rows = list(
        (
            await db.scalars(
                select(RuleDecision).where(
                    RuleDecision.decision.in_(TERM_DECISIONS), RuleDecision.ended_at.is_(None)
                )
            )
        ).all()
    )
    ended: list[RuleDecision] = []
    for row in rows:
        cause = await _end_cause(db, row, now=now)
        if cause is None:
            continue
        at = row.ends_at if cause == CAUSE_EXPIRED and row.ends_at is not None else now
        end_decision(row, cause=cause, at=at)
        ended.append(row)
    if ended:
        await db.commit()
    return ended


async def count_acknowledged(db: AsyncSession, decision_id: int, count: int) -> None:
    """Add ``count`` acknowledges under a standing decision. Commits."""
    if count <= 0:
        return
    await db.execute(
        update(RuleDecision)
        .where(RuleDecision.id == decision_id)
        .values(acknowledged=RuleDecision.acknowledged + count)
    )
    await db.commit()


async def last_ended(db: AsyncSession, rule_names: Iterable[str]) -> dict[str, RuleDecision]:
    """The newest standing decision that ended, for each rule that has one."""
    out: dict[str, RuleDecision] = {}
    for names in chunked(sorted({r for r in rule_names if r})):
        rows = await db.scalars(
            select(RuleDecision)
            .where(
                RuleDecision.rule_name.in_(names),
                RuleDecision.decision == DECISION_STANDING,
                RuleDecision.ended_at.is_not(None),
            )
            .order_by(RuleDecision.ended_at.desc(), RuleDecision.id.desc())
        )
        for row in rows.all():
            out.setdefault(row.rule_name, row)
    return out


async def standing_rows(
    db: AsyncSession,
    *,
    now: datetime,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[RuleDecision]:
    """Every standing decision in force, the newest first.

    ``since`` and ``until`` bound ``decided_at`` (:func:`decided_conds`).
    """
    return list(
        (
            await db.scalars(
                select(RuleDecision)
                .where(*_in_force_conds(now), *decided_conds(since, until))
                .order_by(RuleDecision.decided_at.desc(), RuleDecision.id.desc())
            )
        ).all()
    )


async def ended_rows(
    db: AsyncSession,
    *,
    limit: int = HISTORY_MAX,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[RuleDecision]:
    """The standing decisions that ended, the newest end first.

    ``since`` and ``until`` bound ``decided_at`` (:func:`decided_conds`).
    """
    return list(
        (
            await db.scalars(
                select(RuleDecision)
                .where(
                    RuleDecision.decision == DECISION_STANDING,
                    RuleDecision.ended_at.is_not(None),
                    *decided_conds(since, until),
                )
                .order_by(RuleDecision.ended_at.desc(), RuleDecision.id.desc())
                .limit(max(1, limit))
            )
        ).all()
    )


__all__ = [
    "CAUSE_ANALYST",
    "CAUSE_EXPIRED",
    "CAUSE_TRUE_POSITIVE",
    "CLOSED_STATES",
    "DECISIONS",
    "DECISION_ACKNOWLEDGE",
    "DECISION_LEAVE_OPEN",
    "DECISION_MUTE",
    "DECISION_STANDING",
    "DECISION_UNMUTE",
    "DETAIL_MAX_ALERTS",
    "DETAIL_REASONS",
    "DETAIL_SINCE",
    "DETAIL_TP_PAIRS",
    "DETAIL_UNTIL",
    "HISTORY_MAX",
    "MUTE_RECORDS",
    "STATES",
    "STATE_ACKNOWLEDGED",
    "STATE_ACKNOWLEDGING",
    "STATE_DONE",
    "STATE_FAILED",
    "STATE_GONE",
    "STATE_OPEN",
    "TERM_DECISIONS",
    "WRITING_DECISIONS",
    "DecisionWindow",
    "closed_state_sql",
    "count_acknowledged",
    "decided_conds",
    "decision_counted",
    "decision_max_alerts",
    "decision_window",
    "end_decision",
    "ended_rows",
    "finish",
    "history",
    "in_force",
    "includes_true_positive_pairs",
    "last_ended",
    "last_mute_record",
    "left_open",
    "left_open_rows",
    "mute_record",
    "new_decision",
    "of_rules_sql",
    "record_states",
    "rules_of",
    "running",
    "settle",
    "standing_rows",
    "standing_true_positive_conds",
    "standing_true_positives",
    "states_for",
]
