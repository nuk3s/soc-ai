"""Rule decisions: the analyst decides once on the open false positives of a rule.

soc-ai gives a false positive verdict, and a guard of the automatic
acknowledge holds the write. The alert stays open on the grid, and the
analyst had to open each investigation and press once. soc-ai now prepares
the facts of the rule, and the analyst decides once
(:mod:`soc_ai.webui.rule_decisions`).

* ``GET /rule-decisions/{ruleKey}`` states the facts of one rule. The page
  asks the grid for the alerts of the rule when their state is older than
  5 minutes. When the grid does not answer, ``gridAnswered`` is false and
  ``readAt`` states the last read.
* ``POST /rule-decisions/{ruleKey}`` records a decision and acknowledges in
  the background. The server computes the selection again: it never takes a
  list from the client. The answer is 202 with the record.
* ``POST /rule-decisions/{ruleKey}/end`` ends the standing decision of the
  rule, or the decision ``leave_open`` when the body names it.
* ``GET /rule-decisions`` lists the standing decisions in force, the newest
  20 that ended, and the rules that an analyst left open. ``since`` and
  ``until`` bound the time of each decision (``decided_at``).

A decision ``acknowledge`` can carry a window (bulk plan, decision 21):
``since`` and ``until`` bound the event time of the open false positives, and
``reasons`` names the hold reasons or the groups. The decision keeps the
window in ``detail``, and the background work reads the selection again with
it. A standing decision and ``leave_open`` act on the whole rule, so each
refuses a window with 409.

The decision ``leave_open`` writes nothing to Security Onion (RU1). It takes
the rule out of Needs you for the term ``rule_decision_days``. No background
work runs for it, and no reader of a standing decision returns it.

``ruleKey`` is the rule name in base64url with no padding. A signed-in
analyst may decide, as on a campaign. The audit record comes first, and a
failed record changes nothing.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal, NoReturn
from urllib.parse import quote

from fastapi import BackgroundTasks, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from soc_ai.api.bounds import StoreInt, StoreTime, check_window
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.security import identify_caller
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui._decision_commit import commit_after_record
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import _iso_utc, router
from soc_ai.config import Settings
from soc_ai.secret_scrub import scrub_secrets
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import authorized_activity as authorized_svc
from soc_ai.store import detection_overrides as override_svc
from soc_ai.store import first_line as first_line_svc
from soc_ai.store import host_machines
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.archive import ArchivedMode
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation, RuleDecision
from soc_ai.webui import bulk_undo, feed_hold
from soc_ai.webui import rule_decisions as rd
from soc_ai.webui.bulk_writes import ACK_ALERT_CAP

_LOGGER = logging.getLogger(__name__)

# The most machines and samples that the page of a rule names.
MACHINES_MAX = 10
SAMPLES_MAX = 8
# A decision in the state "acknowledging" blocks a new decision of its rule
# for this long. An older one lost its work to a restart.
RUNNING_HOLD = timedelta(minutes=15)

_LOCKS: dict[str, asyncio.Lock] = {}


def _lock(rule_name: str) -> asyncio.Lock:
    """One lock for each rule in this process: two presses never decide twice."""
    lock = _LOCKS.get(rule_name)
    if lock is None:
        if len(_LOCKS) > 4096:
            _LOCKS.clear()
        lock = _LOCKS[rule_name] = asyncio.Lock()
    return lock


def _iso(value: datetime | None) -> str | None:
    return _iso_utc(value) or None if value is not None else None


def _rule_or_404(key: str) -> str:
    rule_name = rd.rule_from_key(key)
    if rule_name is None:
        raise api_error(404, "rule_not_found", "soc-ai knows no rule with this key.")
    return rule_name


# ── The shapes ─────────────────────────────────────────────────────────────


class ReasonOut(BaseModel):
    """One hold reason of a group, with its label and its count."""

    code: str
    label: str
    count: int


class GroupOut(BaseModel):
    """One group of the open false positives of a rule.

    ``sources`` and ``destinations`` count the distinct machines at each end.
    """

    count: int = 0
    reasons: list[ReasonOut] = Field(default_factory=list)
    sources: int = 0
    destinations: int = 0
    firstEvent: str | None = None
    lastEvent: str | None = None


class RuleMachineOut(BaseModel):
    """A machine of the rule: ``role`` is ``source`` or ``destination``.

    ``truePositive`` is true when the machine is an end of a true positive of
    the rule that stands (F4).
    """

    key: str
    name: str | None = None
    address: str | None = None
    role: Literal["source", "destination"]
    count: int
    truePositive: bool = False


class DayOut(BaseModel):
    """The open false positives of one UTC day, by group."""

    day: str
    confident: int = 0
    weak: int = 0


class SampleOut(BaseModel):
    """One sample investigation of a group."""

    id: str
    eventAt: str | None = None
    src: str | None = None
    dst: str | None = None
    confidence: float | None = None
    summary: str = ""
    group: str
    reason: str


class TruePositiveOut(BaseModel):
    """A true positive of the rule that stands."""

    id: str
    eventAt: str | None = None
    title: str


class MachineThreatOut(BaseModel):
    """A true positive of another rule that stands on a machine of the open false positives."""

    # The address or the host name that the open false positive holds.
    machine: str
    name: str | None = None
    address: str | None = None
    # The role from the Hosts data, in words.
    role: str | None = None
    ruleName: str
    investigationId: str
    eventAt: str | None = None


class PlanOut(BaseModel):
    """What the press of one choice writes, from the plan of the decision (F3).

    ``investigations`` counts the selected investigations. ``alerts`` counts
    their alerts that the grid holds open, ``inherit`` the open alerts that
    inherit their verdict, and ``held`` the alerts of the rule that a verdict
    of their own keeps open. ``capped`` is true when the scan of the grid
    stopped at its limit: more alerts can inherit the verdict.

    ``heldFeed`` counts the alerts of the rule that the choice leaves open
    because a blocklist or a MISP event lists an indicator, and
    ``heldFeedNote`` states them and the way to acknowledge one. ``held``
    does not count them.

    ``older`` counts the alerts of ``alerts`` whose event is older than the
    window of ``openAlerts`` (RU3a). A decision acknowledges the alert of a
    selected investigation at any age, and the count of the grid reads
    ``openAlertsDays``. The write exceeds that count by ``older``.

    ``countedAlerts`` names the alerts of ``alerts`` and ``inherit``. The page
    sends them back with its press, so the decision writes no alert that
    opened after the page read the plan. The list holds at most
    ``COUNTED_ALERTS_MAX`` alerts.
    """

    includeWeak: bool
    investigations: int
    alerts: int
    inherit: int
    held: int
    capped: bool = False
    includeTruePositivePairs: bool = False
    older: int = 0
    heldFeed: int = 0
    heldFeedNote: str = ""
    countedAlerts: list[str] = Field(default_factory=list)


class PairCountOut(BaseModel):
    """The open false positives on the machine pair of a true positive, by group (F4)."""

    confident: int = 0
    weak: int = 0


class AcknowledgesAloneOut(BaseModel):
    """soc-ai acknowledges the false positives of the rule by itself (F1).

    ``since`` is the first such acknowledge after the newest hold
    ``high_stakes`` of the rule, ``acknowledged`` counts them, and ``before``
    counts the open false positives that the hold ``high_stakes`` keeps
    open. The count compares no date. ``sentence`` states the fact for the
    analyst.
    """

    since: str | None = None
    acknowledged: int = 0
    before: int = 0
    sentence: str


class RuleMuteOut(BaseModel):
    """The active mute of the rule (RU2).

    A mute hides the alerts of the rule in soc-ai and writes nothing to
    Security Onion. ``id`` is the override that the unmute route takes.
    """

    id: int
    by: str
    at: str | None = None
    reason: str | None = None


class RuleDecisionOut(BaseModel):
    """One decision on a rule.

    ``state`` is ``acknowledging``, ``done`` or ``failed``. ``alerts`` counts
    the alerts that the decision acknowledged, ``failed`` the writes that
    failed, and ``investigations`` the receipts. ``endsAt``, ``endedAt`` and
    ``endCause`` hold the term and the end of a standing decision.
    ``acknowledged`` counts the acknowledges under a standing decision.
    ``unread`` is true when the grid did not answer before the first write.
    ``heldFeed`` counts the alerts that the decision left open for a feed hit,
    and ``heldFeedNote`` states them, as in the plan. ``notCounted`` counts
    the open alerts that the decision left open because the button did not
    count them, and ``notCountedNote`` states them.
    """

    id: int
    ruleKey: str
    ruleName: str
    decision: str
    includeWeak: bool = False
    by: str
    at: str | None = None
    note: str = ""
    state: str
    alerts: int = 0
    failed: int = 0
    investigations: int = 0
    unread: bool = False
    endsAt: str | None = None
    endedAt: str | None = None
    endCause: str | None = None
    acknowledged: int = 0
    href: str
    includeTruePositivePairs: bool = False
    # The window of a decision with one (bulk plan, decision 21): the bounds
    # of the event time, ISO-8601 UTC, and the hold reasons. Null and empty
    # for a decision on the whole rule.
    since: str | None = None
    until: str | None = None
    reasons: list[str] = Field(default_factory=list)
    heldFeed: int = 0
    heldFeedNote: str = ""
    notCounted: int = 0
    notCountedNote: str = ""


# The most held alerts that the page of a rule lists.
HELD_ALERTS_MAX = 50


class HeldAlertOut(BaseModel):
    """One alert that inherits a false positive and stays open, with the reason."""

    alertId: str
    eventAt: str | None = None
    src: str | None = None
    dst: str | None = None
    severity: str | None = None
    # ``ioc_hit`` or ``ioc_unread``, and the indicators of the alert behind it.
    reason: str
    indicators: list[str] = Field(default_factory=list)
    # The feeds that list the indicators, and MISP. Empty for an older record.
    feeds: list[str] = Field(default_factory=list)
    # The fact and the step of the analyst, in words.
    note: str
    # The investigation whose verdict the alert inherits.
    investigationId: str


def held_alert_out(alert: inv_svc.HeldInheritedAlert) -> HeldAlertOut:
    """One held alert for the page of its rule."""
    return HeldAlertOut(
        alertId=alert.alert_es_id,
        eventAt=_iso(alert.event_at),
        src=alert.src_ip or alert.host_name,
        dst=alert.dest_ip,
        severity=ny_facts.worst_severity([alert.severity]),
        reason=alert.reason,
        indicators=list(alert.indicators),
        feeds=rd.feed_names(alert.feeds),
        note=rd.held_alert_note(alert),
        investigationId=alert.source_id,
    )


class RulePageOut(BaseModel):
    """The facts of one rule, prepared for one decision (``GET /rule-decisions/{ruleKey}``)."""

    ruleKey: str
    ruleName: str
    severity: str | None = None
    readAt: str | None = None
    gridAnswered: bool = True
    confident: GroupOut = Field(default_factory=GroupOut)
    weak: GroupOut = Field(default_factory=GroupOut)
    machines: list[RuleMachineOut] = Field(default_factory=list)
    histogram: list[DayOut] = Field(default_factory=list)
    samples: list[SampleOut] = Field(default_factory=list)
    truePositives: list[TruePositiveOut] = Field(default_factory=list)
    # The newest true positive of each other rule on each internal machine of
    # the open false positives, at most MACHINE_THREATS_MAX (pilot item 3).
    machineThreats: list[MachineThreatOut] = Field(default_factory=list)
    # The machines with such a true positive, before the bound.
    machineThreatMachines: int = 0
    # The entries of the list, before the bound.
    machineThreatTotal: int = 0
    openAlerts: int | None = None
    standing: RuleDecisionOut | None = None
    history: list[RuleDecisionOut] = Field(default_factory=list)
    canStanding: bool = True
    canStandingWhy: str | None = None
    # The decision ``leave_open`` in force (RU1): the rule is out of Needs you
    # until ``endsAt``. It writes nothing and lifts no hold.
    leftOpen: RuleDecisionOut | None = None
    canLeaveOpen: bool = False
    canLeaveOpenWhy: str | None = None
    # The active mute of the rule (RU2). A muted rule has no open false
    # positive in the selection, so both groups are then empty.
    mute: RuleMuteOut | None = None
    investigationsHref: str
    # The term of a standing decision in days: the setting rule_decision_days.
    standingDays: int = 30
    # soc-ai acknowledges the false positives of the rule by itself (F1).
    selfAcknowledging: AcknowledgesAloneOut | None = None
    # The window of ``openAlerts`` and of the scan of a decision, in days (F3).
    openAlertsDays: int = rd.CLUSTER_DAYS
    # What each choice writes (F3). ``planKnown`` is false when the grid did
    # not answer: the count of the alerts is then unknown.
    plans: list[PlanOut] = Field(default_factory=list)
    planKnown: bool = False
    # The most events that the scan of the grid reads.
    scanMax: int = rd.CLUSTER_SCAN_MAX
    # The open false positives on the machine pair of a true positive of the
    # rule (F4). The main choice leaves them out.
    truePositivePairs: PairCountOut = Field(default_factory=PairCountOut)
    # The alerts that inherit a false positive of the rule and that soc-ai
    # leaves open for a blocklist or MISP fact of their own, at most
    # HELD_ALERTS_MAX, with their whole count and the sentence that names them.
    heldAlerts: list[HeldAlertOut] = Field(default_factory=list)
    heldAlertsTotal: int = 0
    heldAlertsWhy: str = ""


# One word of a reason filter: a hold reason or a group (rd.REASON_FILTERS).
ReasonWord = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[a-z_]+$")]

# The most reasons that one decision names.
REASONS_MAX = 20

# The most alerts that a plan names, and that a decision takes back. The own
# alerts of a rule have no cap, and the body of a request has one.
COUNTED_ALERTS_MAX = 10_000

AlertIdWord = Annotated[str, Field(min_length=1, max_length=512)]


class RuleDecisionIn(BaseModel):
    """A decision on a rule. ``includeWeak`` adds the group with weak evidence.

    ``includeTruePositivePairs`` adds the open false positives on the machine
    pair of a true positive of the rule. The default leaves them open (F4).
    ``leave_open`` writes nothing to Security Onion and reads neither flag.

    ``since``, ``until`` and ``reasons`` narrow a decision ``acknowledge`` to
    the open false positives whose event time is in the window and whose
    hold reason or group is in ``reasons`` (bulk plan, decision 21). A
    standing decision and ``leave_open`` act on the whole rule: each refuses
    them with 409.

    ``maxAlerts`` is the most alerts that the background work writes, its own
    alerts first and then the inherited cluster. A bulk press sends the part
    of its cap that is left (decision 29), and at most the count of its plan
    for the rule. ``countedAlerts`` names the alerts that this plan counted.
    The page of the rule sends the alerts of the plan of its button.
    It only narrows the decision: the background work writes no other alert,
    and it writes an alert of the list only when the selection of now holds
    it. With ``maxAlerts`` 0 the decision acknowledges no alert and closes the
    investigations whose alerts are acknowledged already. ``leave_open``
    writes nothing and ignores it.
    """

    decision: Literal["acknowledge", "standing", "leave_open"]
    includeWeak: bool = False
    includeTruePositivePairs: bool = False
    note: str = Field(default="", max_length=2000)
    since: StoreTime | None = None
    until: StoreTime | None = None
    reasons: list[ReasonWord] = Field(default_factory=list, max_length=REASONS_MAX)
    maxAlerts: int | None = Field(default=None, ge=0, le=ACK_ALERT_CAP)
    countedAlerts: list[AlertIdWord] | None = Field(default=None, max_length=COUNTED_ALERTS_MAX)


class RuleUndoOfIn(BaseModel):
    """The bulk press that an end reverses: ``pressId`` (:mod:`soc_ai.webui.bulk_undo`)."""

    pressId: StoreInt


class RuleDecisionEndIn(BaseModel):
    """The decision of the rule to end. The default is the standing decision.

    ``undo`` names the bulk Dismiss whose Undo ends the decision of ``leave_open``
    that the press made. The end then has the cause ``undone``, and the history
    of the rule marks the record.
    """

    decision: Literal["standing", "leave_open"] = "standing"
    undo: RuleUndoOfIn | None = None


class RuleDecisionsOut(BaseModel):
    """The standing decisions in force, the newest 20 that ended, and the rules left open."""

    standing: list[RuleDecisionOut] = Field(default_factory=list)
    ended: list[RuleDecisionOut] = Field(default_factory=list)
    leftOpen: list[RuleDecisionOut] = Field(default_factory=list)


def record_out(row: RuleDecision) -> RuleDecisionOut:
    detail = row.detail if isinstance(row.detail, dict) else {}
    window = rd_store.decision_window(row)
    held_feed = int(detail.get("held_feed") or 0)
    not_counted = int(detail.get("over_budget") or 0)
    return RuleDecisionOut(
        heldFeed=held_feed,
        heldFeedNote=rd.feed_hold_words(held_feed),
        notCounted=not_counted,
        notCountedNote=rd.not_counted_words(
            not_counted,
            capped=bool(detail.get("capped")),
            standing=row.decision == rd_store.DECISION_STANDING,
        ),
        since=_iso(window.since),
        until=_iso(window.until),
        reasons=list(window.reasons),
        id=int(row.id),
        ruleKey=rd.rule_key(row.rule_name),
        ruleName=row.rule_name,
        decision=row.decision,
        includeWeak=bool(row.include_weak),
        by=row.decided_by,
        at=_iso(row.decided_at),
        note=row.note or "",
        state=row.state,
        alerts=int(row.alerts or 0),
        failed=int(row.failed or 0),
        investigations=int(row.investigations or 0),
        unread=bool(detail.get("unread")),
        endsAt=_iso(row.ends_at),
        endedAt=_iso(row.ended_at),
        endCause=row.end_cause,
        acknowledged=int(row.acknowledged or 0),
        href=rd.rule_href(row.rule_name),
        includeTruePositivePairs=rd_store.includes_true_positive_pairs(row),
    )


# ── The facts of a rule ────────────────────────────────────────────────────


# What a rule item counts: an open false positive or a held inheriting alert.
RuleRow = rd.OpenFalsePositive | inv_svc.HeldInheritedAlert


def _ends(row: RuleRow | rd_store.MachineEnds) -> tuple[str | None, str | None]:
    return first_line_svc.alert_ends(row.src_ip, row.dest_ip, row.host_name)


def group_out(rows: Sequence[rd.OpenFalsePositive], *, past: bool = False) -> GroupOut:
    """The facts of one group: its count, its reasons, its machines and its span.

    ``past`` labels a hold that no longer applies to the rule in the past
    tense (F1).
    """
    reasons = Counter(row.reason for row in rows)
    times = [row.event_at for row in rows if row.event_at is not None]
    sources = {s for s, _t in map(_ends, rows) if s}
    targets = {t for _s, t in map(_ends, rows) if t}
    return GroupOut(
        count=len(rows),
        reasons=[
            ReasonOut(code=code, label=rd.hold_label(code, past=past), count=n)
            for code, n in sorted(reasons.items(), key=lambda kv: (rd.reason_rank(kv[0]), kv[0]))
        ],
        sources=len(sources),
        destinations=len(targets),
        firstEvent=_iso(min(times)) if times else None,
        lastEvent=_iso(max(times)) if times else None,
    )


def machine_counts(
    rows: Sequence[RuleRow],
) -> list[tuple[str, str, int]]:
    """``(role, value, count)`` of each machine, the most events first."""
    counts: Counter[tuple[str, str]] = Counter()
    for row in rows:
        source, target = _ends(row)
        if source:
            counts[("source", source)] += 1
        if target:
            counts[("destination", target)] += 1
    return [
        (role, value, n)
        for (role, value), n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0][1], kv[0][0]))
    ]


MACHINE_THREATS_MAX = 10
# The roles of a machine that many machines and many rules touch. One true
# positive on such a machine would put the warning on most rule pages.
_SHARED_ROLES = frozenset(
    {"domain controller", "hypervisor", "network device", "security appliance"}
)


def _machine_ends(row: RuleRow | rd_store.MachineEnds) -> set[str]:
    """Every value of ``row`` that names a machine of its alert.

    :func:`_ends`, and the host name of an alert with no source address. A
    host alert can name an outside destination and its machine by name only.
    On an alert with a whole flow, the host name is the sensor that wrote the
    document, and one sensor sees the alerts of many rules. So that name is
    left out.
    """
    ends = {end for end in _ends(row) if end}
    host = (row.host_name or "").strip()
    if host and not (row.src_ip or "").strip():
        ends.add(host)
    return ends


class _Machines:
    """The machines of the open false positives, and the one that a value names.

    Two values name one machine when the Hosts data gives them one record. The
    record holds each address and each name of the machine, in any case and
    with or without a domain. Two values with no record compare as text, and
    two names by the name rule of the Hosts data.
    """

    def __init__(self, ends: Iterable[str], labels: Mapping[str, Any]) -> None:
        self._labels = labels
        self._by_key: dict[str, str] = {}
        self._unknown: list[str] = []
        # An address stands for the machine before a name of it.
        for end in sorted(ends, key=lambda e: (not first_line_svc.is_address(e), e)):
            label = labels.get(end)
            if label is None:
                if self.of(end) is None:
                    self._unknown.append(end)
            elif label.role not in _SHARED_ROLES:
                self._by_key.setdefault(str(label.machine_key), end)

    def of(self, value: str) -> str | None:
        """The end of the open false positives that is the machine of ``value``, or None."""
        label = self._labels.get(value)
        if label is not None:
            return self._by_key.get(str(label.machine_key))
        for end in self._unknown:
            if end.casefold() == value.casefold():
                return end
            if first_line_svc.is_address(end) or first_line_svc.is_address(value):
                continue
            if host_machines._answers_to([end], value):
                return end
        return None


async def machine_threats(
    db: Any, settings: Settings, rule_name: str, rows: Sequence[RuleRow], *, since: datetime
) -> list[MachineThreatOut]:
    """The true positives of other rules on the internal machines of ``rows``, the newest first.

    A shared server and an outside address give no entry. The list changes no
    selection and no write.
    """
    ends = {end for row in rows for end in _machine_ends(row)}
    # A name that is no address comes from the host of an alert, an own machine.
    inside = {
        e for e in ends if not first_line_svc.is_address(e) or settings.network_is_internal(e)
    }
    if not inside:
        return []
    threats = await rd_store.other_rule_true_positive_ends(db, rule_name, since=since)
    ends_of = {threat.id: _machine_ends(threat) for threat in threats}
    labels = await ny_facts.labels_for(db, settings, inside.union(*ends_of.values()))
    machines = _Machines(inside, labels)
    on: dict[str, list[str]] = {}
    for run_id, values in ends_of.items():
        named = sorted({m for value in values if (m := machines.of(value)) is not None})
        if named:
            on[run_id] = named
    out: dict[tuple[str, str], MachineThreatOut] = {}
    for inv in await rd_store.unanswered(db, on):
        for machine in on[str(inv.id)]:
            if (machine, str(inv.rule_name)) in out:
                continue
            label = labels.get(machine)
            shown = ny_facts.machine_of(machine, labels)
            out[(machine, str(inv.rule_name))] = MachineThreatOut(
                machine=machine,
                name=shown.name if shown else None,
                address=shown.address if shown else None,
                role=label.role if label is not None else None,
                ruleName=str(inv.rule_name),
                investigationId=str(inv.id),
                eventAt=_iso(inv.event_at),
            )
    return list(out.values())


def histogram(rows: Sequence[rd.OpenFalsePositive]) -> list[DayOut]:
    """The open false positives of each UTC day, by group, the oldest day first."""
    days: dict[str, DayOut] = {}
    for row in rows:
        at = row.event_at or row.created_at
        if at is None:
            continue
        day = days.setdefault(at.strftime("%Y-%m-%d"), DayOut(day=at.strftime("%Y-%m-%d")))
        if row.group == rd.CONFIDENT:
            day.confident += 1
        else:
            day.weak += 1
    return [days[d] for d in sorted(days)]


def sample_rows(rows: Sequence[rd.OpenFalsePositive]) -> list[rd.OpenFalsePositive]:
    """At most 8 samples: the newest of each reason first, then the newest rows."""
    picked: list[rd.OpenFalsePositive] = []
    seen: set[str] = set()
    order = sorted(
        {r.reason for r in rows}, key=lambda c: (rd.group_of(c) != rd.CONFIDENT, rd.reason_rank(c))
    )
    for reason in order:
        first = next(r for r in rows if r.reason == reason)
        picked.append(first)
        seen.add(first.id)
    for row in rows:
        if len(picked) >= SAMPLES_MAX:
            break
        if row.id not in seen:
            picked.append(row)
            seen.add(row.id)
    return picked[:SAMPLES_MAX]


async def _headlines(db: Any, runs: Sequence[Investigation]) -> dict[str, str]:
    """The headline of each run under its mark, as the lists state it, with no credential."""
    from soc_ai.api.webui._timeline import list_headline  # noqa: PLC0415 - cycle

    marks = await authorized_svc.marks_for(db, [inv.authorization_id for inv in runs])
    return {
        inv.id: list_headline(
            inv.report,
            rationale=inv.rationale,
            summary=inv.summary,
            mark=marks.get(inv.authorization_id or 0),
        ).strip()
        for inv in runs
    }


async def _summaries(db: Any, run_ids: Sequence[str]) -> dict[str, str]:
    """The headline of each run of ``run_ids`` (:func:`_headlines`)."""
    if not run_ids:
        return {}
    found = await db.scalars(select(Investigation).where(Investigation.id.in_(list(run_ids))))
    return await _headlines(db, found.all())


async def _alert_kind(db: Any, rule_name: str, rows: Sequence[rd.OpenFalsePositive]) -> str | None:
    """The group type of the rule on the Alerts page, or None when soc-ai cannot tell.

    The open false positives tell it. A page with none reads the newest
    investigation of the rule: "Tune rule" opens the page of any rule, and a
    muted rule has no open false positive (RU2). A Zeek notice has its name
    in another field of the grid, so a count with the wrong type is wrong.
    """
    if rows:
        return "notice" if all(r.kind == "notice" for r in rows) else "suricata"
    stored = await db.scalar(
        select(Investigation.kind)
        .where(Investigation.rule_name == rule_name)
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .limit(1)
    )
    if stored is None:
        return None
    return "notice" if stored == "notice" else "suricata"


async def _open_alerts(
    elastic: ElasticClient, settings: Settings, rule_name: str, kind: str | None
) -> int | None:
    """The open alerts of the rule on the grid in the scan range.

    None when the grid failed, and when soc-ai does not know the type of the rule.
    """
    from soc_ai.webui import alerts_query as aq  # noqa: PLC0415 - lazy

    if kind is None:
        return None
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            return await aq.count_group_events(
                elastic,
                settings,
                rule_name=rule_name,
                kind=kind,
                time_range=rd.CLUSTER_RANGE,
                time_zone=settings.so_timezone,
                hide_acked=True,
            )
    except Exception:
        _LOGGER.warning("rule decisions: the grid did not count the alerts of rule %r", rule_name)
        return None


STANDING_NEEDS_ALL = (
    "A standing decision acts on the whole rule. Send it with no time window and no reason."
)
LEAVE_OPEN_NEEDS_ALL = (
    "Leave open acts on the whole rule. Send it with no time window and no reason."
)

AUTO_ACK_OFF_WHY = (
    "Automatic acknowledge is off. A standing decision acknowledges nothing while it is off."
)


def alone_since_words(alone: rd.AcknowledgesAlone) -> str:
    """The first sentence of a rule that soc-ai acknowledges by itself."""
    return (
        "soc-ai acknowledges the false positives of this rule by itself since "
        f"{alone.since:%Y-%m-%d} UTC."
    )


def alone_out(alone: rd.AcknowledgesAlone, before: int) -> AcknowledgesAloneOut:
    """The fact of F1 for the page. ``before`` counts the open holds ``high_stakes``.

    The sentence read "from before that date", and no code compared a date
    (RU3b). It now states what the count is.
    """
    sentence = alone_since_words(alone)
    if before > 0:
        alerts = "1 alert" if before == 1 else f"{before:,} alerts"
        sentence += f" The hold for a high-stakes alert keeps the {alerts} here open."
    return AcknowledgesAloneOut(
        since=_iso(alone.since),
        acknowledged=alone.acknowledged,
        before=before,
        sentence=sentence,
    )


def standing_refusal(
    true_positives: Sequence[Any],
    standing: RuleDecision | None,
    *,
    auto_ack: bool = True,
    alone: rd.AcknowledgesAlone | None = None,
) -> str | None:
    """Why the rule takes no standing decision now, or None.

    With ``auto_ack_fp_enabled`` off a standing decision writes nothing by
    itself, so the console does not offer a choice that does nothing. A rule
    that soc-ai acknowledges by itself gains nothing from a standing decision
    either (F1): the decision lifts the hold ``high_stakes`` only.
    """
    if not auto_ack:
        return AUTO_ACK_OFF_WHY
    if true_positives:
        # The console states the refusal before the cause. The cause names no
        # refusal again: the line read "no standing decision" twice (D17).
        return "This rule holds a true positive verdict that stands."
    if standing is not None:
        return "A standing decision is in force for this rule. End it first."
    if alone is not None:
        return f"{alone_since_words(alone)} A standing decision adds nothing."
    return None


def leave_open_refusal(true_positives: Sequence[Any], left: RuleDecision | None) -> str | None:
    """Why the rule takes no decision ``leave_open`` now, or None (RU1).

    A true positive of the rule ends the decision at once, so the console
    does not offer a choice that does nothing.
    """
    if true_positives:
        return "This rule holds a true positive verdict that stands."
    if left is not None and left.ends_at is not None:
        return (
            "An analyst left this rule open. The decision is in force until "
            f"{left.ends_at:%Y-%m-%d %H:%M} UTC."
        )
    return None


@router.get("/rule-decisions/{rule_key}", response_model=RulePageOut)
async def get_rule_decision(
    request: Request,
    rule_key: str,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> RulePageOut:
    """The facts of one rule for the decision. An unknown key gives 404 ``rule_not_found``."""
    rule_name = _rule_or_404(rule_key)
    state = request.app.state
    await rd.settle_decisions(state)
    answered = await rd.refresh_rule(state, rule_name)
    now = utcnow()
    async with state.db_sessionmaker() as db:
        rows = await rd.open_false_positives(
            db,
            threshold=settings.auto_ack_fp_threshold,
            rule_names=[rule_name],
            blocklist=feed_hold.loaded_blocklist(state),
        )
        held = await rd.held_alerts(db, settings, rule_names=[rule_name])
        true_positives = await rd_store.standing_true_positives(db, rule_name)
        titles = await _headlines(db, true_positives)
        standing = await rd_store.in_force(db, rule_name, now=now)
        left = (await rd_store.left_open(db, [rule_name], now=now)).get(rule_name)
        history = await rd_store.history(db, rule_name)
        severities = await ny_facts.run_severities(db, [r.id for r in rows])
        samples = sample_rows(rows)
        summaries = await _summaries(db, [r.id for r in samples])
        machines = machine_counts(rows)[:MACHINES_MAX]
        labels = await ny_facts.labels_for(db, settings, [value for _r, value, _n in machines])
        tp_pairs = await rd.true_positive_pairs(db, rule_name)
        threats = await machine_threats(
            db, settings, rule_name, [*rows, *held], since=now - timedelta(days=rd.CLUSTER_DAYS)
        )
        # With automatic acknowledge off, soc-ai acknowledges nothing by itself.
        alone = await rd.acknowledges_alone(db, rule_name) if settings.auto_ack_fp_enabled else None
        kind = await _alert_kind(db, rule_name, rows)
        mute = next(
            (o for o in await override_svc.list_active(db) if o.rule_name == rule_name[:512]), None
        )
    open_alerts = await _open_alerts(elastic, settings, rule_name, kind)
    # What each choice writes, from the function of the decision. A grid that
    # did not answer the read of this page gives no plan.
    plans = (
        await rd.plan_choices(state, rule_name, rows, tp_pairs=tp_pairs)
        if answered is not False and rows
        else None
    )
    on_pairs = [r for r in rows if rd.on_true_positive_pair(r, tp_pairs)]
    tp_machines = {end for pair in tp_pairs for end in pair}
    why = standing_refusal(
        true_positives, standing, auto_ack=settings.auto_ack_fp_enabled, alone=alone
    )
    past = alone is not None
    leave_why = leave_open_refusal(true_positives, left)
    # The alerts whose event is older than the window of the grid count (RU3a).
    cutoff = now - timedelta(days=rd.CLUSTER_DAYS)
    old_alerts = {r.alert_es_id for r in rows if (at := r.event_at or r.created_at) and at < cutoff}
    return RulePageOut(
        ruleKey=rd.rule_key(rule_name),
        ruleName=rule_name,
        severity=ny_facts.worst_severity(severities.values()),
        readAt=_iso(rd.read_at(rows)),
        gridAnswered=answered is not False,
        confident=group_out(rd.in_group(rows, rd.CONFIDENT), past=past),
        weak=group_out(rd.in_group(rows, rd.WEAK), past=past),
        machines=[
            RuleMachineOut(
                key=value,
                name=machine.name if machine else None,
                address=machine.address if machine else None,
                role="source" if role == "source" else "destination",
                count=n,
                truePositive=value in tp_machines,
            )
            for role, value, n in machines
            for machine in [ny_facts.machine_of(value, labels)]
        ],
        histogram=histogram(rows),
        samples=[
            SampleOut(
                id=r.id,
                eventAt=_iso(r.event_at),
                src=_ends(r)[0],
                dst=_ends(r)[1],
                confidence=r.confidence,
                summary=summaries.get(r.id, ""),
                group=r.group,
                reason=r.reason,
            )
            for r in samples
        ],
        truePositives=[
            TruePositiveOut(
                id=inv.id,
                eventAt=_iso(inv.event_at),
                title=titles[inv.id] or f"Investigation {inv.id}",
            )
            for inv in true_positives
        ],
        machineThreats=threats[:MACHINE_THREATS_MAX],
        machineThreatMachines=len({t.machine for t in threats}),
        machineThreatTotal=len(threats),
        openAlerts=open_alerts,
        standing=record_out(standing) if standing is not None else None,
        history=[record_out(row) for row in history],
        canStanding=why is None,
        canStandingWhy=why,
        leftOpen=record_out(left) if left is not None else None,
        canLeaveOpen=bool(rows or held) and leave_why is None,
        canLeaveOpenWhy=leave_why,
        mute=(
            RuleMuteOut(
                id=int(mute.id), by=mute.created_by, at=_iso(mute.created_at), reason=mute.reason
            )
            if mute is not None
            else None
        ),
        investigationsHref=(
            f"/investigations?verdict=false_positive&range=all&q={quote(rule_name, safe='')}"
        ),
        standingDays=settings.rule_decision_days,
        selfAcknowledging=(
            alone_out(alone, sum(1 for r in rows if r.reason == "high_stakes"))
            if alone is not None
            else None
        ),
        plans=[
            PlanOut(
                includeWeak=choice.include_weak,
                investigations=choice.investigations,
                alerts=choice.plan.own_open,
                inherit=len(choice.plan.cluster),
                held=choice.plan.held,
                capped=choice.plan.capped,
                heldFeed=choice.plan.feed_held,
                heldFeedNote=rd.feed_hold_words(choice.plan.feed_held),
                countedAlerts=rd.write_order(choice.plan)[:COUNTED_ALERTS_MAX],
                includeTruePositivePairs=choice.include_tp_pairs,
                older=sum(
                    1
                    for alert, state in choice.plan.own.items()
                    if state == rd_store.STATE_OPEN and alert in old_alerts
                ),
            )
            for choice in plans or []
        ],
        planKnown=plans is not None,
        truePositivePairs=PairCountOut(
            confident=len(rd.in_group(on_pairs, rd.CONFIDENT)),
            weak=len(rd.in_group(on_pairs, rd.WEAK)),
        ),
        heldAlerts=[held_alert_out(a) for a in held[:HELD_ALERTS_MAX]],
        heldAlertsTotal=len(held),
        heldAlertsWhy=rd.held_alerts_sentence(held),
    )


# ── The rules of Needs you (RS3) ───────────────────────────────────────────

# How long one read of the summary serves. Each open tab polls the count of
# Needs you every 15 seconds. A decision and a grid step drop the cache.
SUMMARY_TTL_S = 30.0

RULE_ACTION = ny_facts.NeedsYouActionOut(
    label="Decide on the rule",
    writes=(
        "Acknowledge writes to Security Onion. A standing decision also lets soc-ai "
        "acknowledge later false positives of the rule. Leave open writes nothing."
    ),
)

# The step of a rule that waits for its held alerts alone.
HELD_ACTION = ny_facts.NeedsYouActionOut(
    label="Examine the held alerts",
    writes="This opens the rule. It writes nothing to Security Onion.",
)

_END_WORDS = {
    rd_store.CAUSE_EXPIRED: "The standing decision of this rule ended at the end of its term.",
    rd_store.CAUSE_ANALYST: "An analyst ended the standing decision of this rule.",
    rd_store.CAUSE_TRUE_POSITIVE: (
        "The standing decision of this rule ended, because an investigation of the rule "
        "gave a true positive verdict."
    ),
}


# The severities whose tag does not explain the hold ``high_stakes``.
_BELOW_HIGH = frozenset({"medium", "low"})

# The cause of the hold ``high_stakes`` for a rule below High. The rule name can
# hold neither word, because soc-ai reads the classification of the alert too.
MALWARE_OR_EXPLOIT_WHY = "soc-ai treats the alerts of this rule as malware or exploit alerts."


@dataclass(frozen=True)
class RuleSummary:
    """One rule with open false positives, as the row of Needs you states it.

    A rule with held inheriting alerts and no open false positive has a
    summary too, with ``count`` 0: the alerts wait for a person.
    """

    rule_name: str
    count: int
    confident: int
    weak: int
    confidence: float | None
    severity: str | None
    machines: list[ny_facts.NeedsYouMachineOut]
    machines_more: int
    event_at: datetime | None
    # The oldest event of the members, and the start of the wait on the
    # analyst (:func:`wait_start`). They are two times: the first starts the
    # span of the events, the second the words "Waits for".
    oldest_event: datetime | None
    since: datetime | None
    end_cause: str | None
    # The count of each hold reason of the false positives of the rule.
    reasons: dict[str, int] = field(default_factory=dict)
    # The alerts that one Acknowledge of the row takes: the group confident
    # off the machine pairs of a true positive that stands (F4), up to the
    # alert cap of a press. The bulk plan of the rule counts the same.
    acknowledges: int = 0
    # The false positives of the group confident on the machine pairs of a
    # true positive that stands: the row button leaves them out.
    on_true_positive: int = 0
    # The alerts that inherit a false positive of the rule and stay open for a
    # blocklist or MISP fact of their own.
    held: Sequence[inv_svc.HeldInheritedAlert] = ()

    @property
    def key(self) -> str:
        return rd.rule_key(self.rule_name)

    @property
    def why(self) -> str:
        return rule_why(
            self.count,
            self.confident,
            self.weak,
            self.end_cause,
            self.held,
            reasons=self.reasons,
            severity=self.severity,
        )


def _plural(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def rule_why(
    count: int,
    confident: int,
    weak: int,
    end_cause: str | None = None,
    held: Sequence[inv_svc.HeldInheritedAlert] = (),
    *,
    reasons: Mapping[str, int] | None = None,
    severity: str | None = None,
) -> str:
    """Why a rule waits: the hold, the two groups, and the end of a standing decision.

    Held inheriting alerts come first. With a hit among them the sentence of
    the checked evidence is left out: the evidence is older than the hit, and
    the sentence read as an all-clear.

    A Low or Medium rule with the hold ``high_stakes`` states the cause of the
    hold, because its severity tag contradicts the chip of that hold (NY-02).
    """
    held_words = rd.held_alerts_sentence(held)
    if count == 0:
        return held_words
    head = (
        f"soc-ai holds the acknowledge of "
        f"{_plural(count, 'false positive', 'false positives')} of this rule."
    )
    if weak == 0:
        groups = "It has checked evidence." if count == 1 else "Each one has checked evidence."
    elif confident == 0:
        groups = "It has weak evidence." if count == 1 else "Each one has weak evidence."
    else:
        groups = (
            f"{confident:,} {'has' if confident == 1 else 'have'} checked evidence, and "
            f"{weak:,} {'has' if weak == 1 else 'have'} weak evidence."
        )
    hit = any(a.reason == "ioc_hit" for a in held)
    parts = [head] if hit and weak == 0 else [head, groups]
    if held_words:
        parts.insert(0, held_words)
    if severity in _BELOW_HIGH and (reasons or {}).get("high_stakes", 0) > 0:
        parts.append(MALWARE_OR_EXPLOIT_WHY)
    if end_cause in _END_WORDS:
        parts.append(_END_WORDS[end_cause])
    return " ".join(parts)


@dataclass(frozen=True)
class RuleRead:
    """One read of the open false positives for the rule items, before any filter.

    ``rows`` leaves out each rule that an analyst left open (RU1).
    ``severities`` holds the severity of each run, ``labels`` the Hosts data
    labels of the machines that the read named, ``in_force`` the rules with a
    standing decision in force, and ``end_causes`` the end of the last
    standing decision of each other rule. ``tp_pairs`` holds the machine
    pairs of the true positives of each rule that stand.
    """

    rows: list[rd.OpenFalsePositive]
    severities: dict[str, str]
    labels: dict[str, Any]
    in_force: frozenset[str]
    end_causes: dict[str, str | None]
    tp_pairs: dict[str, frozenset[rd.MachinePair]] = field(default_factory=dict)
    # The held inheriting alerts of the rules that no analyst left open.
    held: list[inv_svc.HeldInheritedAlert] = field(default_factory=list)


async def _read_rules(state: Any, *, archived: ArchivedMode = "exclude") -> RuleRead:
    """The open false positives and the facts of their rules, in one session."""
    settings = state.settings
    async with state.db_sessionmaker() as db:
        rows = await rd.open_false_positives(
            db,
            threshold=settings.auto_ack_fp_threshold,
            archived=archived,
            blocklist=feed_hold.loaded_blocklist(state),
        )
        # The archive holds investigations. A held alert is an open alert of Security
        # Onion, so the archived view lists none.
        held = await rd.held_alerts(db, settings) if archived == "exclude" else []
        names = {row.rule_name for row in rows} | {alert.rule_name for alert in held}
        # A rule that the analyst left open waits on no decision (RU1).
        left = await rd_store.left_open(db, names, now=utcnow())
        rows = [row for row in rows if row.rule_name not in left]
        held = [alert for alert in held if alert.rule_name not in left]
        if not rows and not held:
            return RuleRead([], {}, {}, frozenset(), {})
        severities = await ny_facts.run_severities(db, [r.id for r in rows])
        grouped = rd.by_rule(rows)
        tops = {name: machine_counts(group) for name, group in grouped.items()}
        for name, alerts in _held_by_rule(held).items():
            tops.setdefault(name, machine_counts(alerts))
        labels = await ny_facts.labels_for(
            db,
            settings,
            [
                value
                for counts in tops.values()
                for _r, value, _n in counts[: ny_facts.MAX_MACHINES]
            ],
        )
        now = utcnow()
        in_force = {row.rule_name for row in await rd_store.standing_rows(db, now=now)}
        ended = await rd_store.last_ended(db, [n for n in grouped if n not in in_force])
        tp_pairs = await rd.true_positive_pairs_of(db, grouped)
    return RuleRead(
        rows=rows,
        severities=severities,
        labels=labels,
        in_force=frozenset(in_force),
        end_causes={name: row.end_cause for name, row in ended.items()},
        tp_pairs=tp_pairs,
        held=held,
    )


def wait_start(row: RuleRow) -> datetime | None:
    """Since when one member of a rule waits on the analyst.

    The end of the investigation, as an investigation item of Needs you
    states it, else its start. A held alert carries the time of the
    investigation whose verdict it inherits, and that one can be days older
    than the alert. The wait then starts at the alert: the later time decides.
    """
    judged = getattr(row, "finished_at", None) or row.created_at
    return max((at for at in (judged, row.event_at) if at is not None), default=None)


def _held_by_rule(
    held: Iterable[inv_svc.HeldInheritedAlert],
) -> dict[str, list[inv_svc.HeldInheritedAlert]]:
    out: dict[str, list[inv_svc.HeldInheritedAlert]] = {}
    for alert in held:
        out.setdefault(alert.rule_name, []).append(alert)
    return out


def _summaries_of(
    read: RuleRead,
    rows: Sequence[rd.OpenFalsePositive],
    labels: dict[str, Any],
    held: Sequence[inv_svc.HeldInheritedAlert],
) -> list[RuleSummary]:
    """One summary for each rule of ``rows`` and of ``held``, in that order.

    The machines and the severity of a rule come from its open false
    positives, and from its held alerts only when it has none.
    """
    out: list[RuleSummary] = []
    held_of = _held_by_rule(held)
    grouped = rd.by_rule(rows)
    for name in dict.fromkeys([*grouped, *held_of]):
        group, alerts = grouped.get(name, []), held_of.get(name, [])
        tops = machine_counts(group or alerts)
        pairs = read.tp_pairs.get(name, frozenset())
        confident = rd.in_group(group, rd.CONFIDENT)
        members: list[RuleRow] = [*group, *alerts]
        times = [r.event_at for r in members if r.event_at is not None]
        starts = [at for r in members if (at := wait_start(r)) is not None]
        values = list(dict.fromkeys(value for _r, value, _n in tops))
        machines = [
            machine
            for value in values[: ny_facts.MAX_MACHINES]
            if (machine := ny_facts.machine_of(value, labels)) is not None
        ]
        out.append(
            RuleSummary(
                rule_name=name,
                count=len(group),
                confident=len(confident),
                weak=len(rd.in_group(group, rd.WEAK)),
                confidence=rd.median_confidence(group),
                severity=ny_facts.worst_severity(
                    [read.severities.get(r.id) for r in group] or [a.severity for a in alerts]
                ),
                machines=machines,
                machines_more=max(0, len(values) - ny_facts.MAX_MACHINES),
                event_at=max(times) if times else None,
                oldest_event=min(times) if times else None,
                since=min(starts) if starts else None,
                end_cause=read.end_causes.get(name),
                reasons=dict(Counter(r.reason for r in group)),
                acknowledges=min(
                    ACK_ALERT_CAP,
                    len(rd.selected(group, include_weak=False, tp_pairs=pairs)),
                ),
                on_true_positive=sum(1 for r in confident if rd.on_true_positive_pair(r, pairs)),
                held=alerts,
            )
        )
    return out


async def _cached_read(state: Any) -> tuple[RuleRead, list[RuleSummary]]:
    """The read of the rules and its summaries with no filter, at most once per TTL."""
    cached = getattr(state, "_rule_summary_cache", None)
    now = time.monotonic()
    if cached is not None and now - cached[0] < SUMMARY_TTL_S:
        held: tuple[RuleRead, list[RuleSummary]] = cached[1]
        return held
    read = await _read_rules(state)
    found = (read, _summaries_of(read, read.rows, read.labels, read.held))
    state._rule_summary_cache = (now, found)
    return found


def filter_rows(
    rows: Sequence[rd.OpenFalsePositive],
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    reasons: Sequence[str] | None = None,
) -> list[rd.OpenFalsePositive]:
    """The rows whose event time is in the window and whose reason or group is in ``reasons``."""
    wanted = frozenset(reasons or ())
    return [
        row for row in rows if rd.in_window(row, since, until) and rd.matches_reasons(row, wanted)
    ]


async def rule_reads(
    state: Any,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    reasons: Sequence[str] | None = None,
    archived: ArchivedMode = "exclude",
) -> tuple[list[rd.OpenFalsePositive], list[RuleSummary]]:
    """The open false positives under a filter, and the summary of each rule that holds one.

    The window bounds the event time of each false positive (naive UTC,
    inclusive), and ``reasons`` keeps the hold reasons and the groups that it
    names. A rule with no false positive under the filter is in no summary.
    The read with no filter comes from the cache of :func:`rule_summaries`.
    ``archived`` ``only`` reads the archived open false positives, with no
    cache.
    """
    if archived == "exclude":
        read, full = await _cached_read(state)
    else:
        read = await _read_rules(state, archived=archived)
        full = _summaries_of(read, read.rows, read.labels, read.held)
    if since is None and until is None and not reasons:
        return list(read.rows), full
    rows = filter_rows(read.rows, since=since, until=until, reasons=reasons)
    # A reason filter keeps the held alerts of that exact reason. A group of
    # the open false positives holds no held alert.
    held = [
        a
        for a in read.held
        if rd.in_window(a, since, until) and (not reasons or a.reason in reasons)
    ]
    # The machines of a rule under the filter can differ from its machines
    # with no filter. The labels of the new ones come in one more read.
    wanted = {
        value
        for counts in (
            *(machine_counts(g) for g in rd.by_rule(rows).values()),
            *(machine_counts(g) for g in _held_by_rule(held).values()),
        )
        for _r, value, _n in counts[: ny_facts.MAX_MACHINES]
    }
    labels = dict(read.labels)
    missing = [value for value in wanted if value not in labels]
    if missing:
        async with state.db_sessionmaker() as db:
            labels.update(await ny_facts.labels_for(db, state.settings, missing))
    return rows, _summaries_of(read, rows, labels, held)


async def rule_summaries(
    state: Any,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    reasons: Sequence[str] | None = None,
) -> list[RuleSummary]:
    """The rules with an open false positive or a held alert, read at most once per TTL.

    ``GET /needs-you`` counts them in ``rules_waiting`` and
    ``GET /needs-you/items`` lists them, from the same read, so the count and
    the list agree. ``since``, ``until`` and ``reasons`` are as in
    :func:`rule_reads`.
    """
    _rows, found = await rule_reads(state, since=since, until=until, reasons=reasons)
    return found


# ── The decision ───────────────────────────────────────────────────────────


async def _refuse_leave_open(
    db: Any, settings: Any, rule_name: str, rows: Sequence[rd.OpenFalsePositive], *, now: datetime
) -> None:
    """Raise the 409 of a decision ``leave_open`` that would do nothing (RU1).

    A rule with no open false positive and no held alert has no item in Needs you. A true
    positive that stands ends the decision at once. A rule that is left open
    takes no second decision of this type.
    """
    if not rows and not await rd.held_alerts(db, settings, rule_names=[rule_name]):
        raise api_error(
            409,
            "rule_nothing_open",
            "This rule has no open false positive and no held alert. No item of it waits in "
            "Needs you.",
        )
    true_positives = await rd_store.standing_true_positives(db, rule_name, limit=1)
    if true_positives:
        raise api_error(
            409, "rule_has_true_positive", leave_open_refusal(true_positives, None) or ""
        )
    left = (await rd_store.left_open(db, [rule_name], now=now)).get(rule_name)
    if left is not None:
        raise api_error(409, "rule_left_open", leave_open_refusal([], left) or "")


def _listed_in(
    rows: Sequence[rd.OpenFalsePositive], window: rd_store.DecisionWindow
) -> list[rd.OpenFalsePositive]:
    """The open false positives in the window that a blocklist or a MISP event lists."""
    return [r for r in rows if r.listed and rd.in_window(r, window.since, window.until)]


def _refuse_empty(
    rows: Sequence[rd.OpenFalsePositive], window: rd_store.DecisionWindow
) -> NoReturn:
    """Raise the 409 of an acknowledge that selects no false positive."""
    inside = [r for r in rows if rd.in_window(r, window.since, window.until)]
    listed = _listed_in(rows, window)
    if listed and len(listed) == len(inside):
        raise api_error(409, "rule_feed_hold", rd.feed_hold_words(len(listed)))
    raise api_error(
        409,
        "rule_nothing_open",
        "This rule has no open false positive to acknowledge in the window. Reload the page."
        if window.narrows
        else "This rule has no open false positive to acknowledge. Reload the page.",
    )


def _window_of(body: RuleDecisionIn) -> rd_store.DecisionWindow:
    """The window of a decision, or the refusal of a window on a decision of the whole rule."""
    since, until = check_window(body.since, body.until)
    window = rd_store.DecisionWindow(since, until, tuple(dict.fromkeys(body.reasons)))
    if window.narrows and body.decision == rd_store.DECISION_STANDING:
        raise api_error(409, "rule_standing_needs_all", STANDING_NEEDS_ALL)
    if window.narrows and body.decision == rd_store.DECISION_LEAVE_OPEN:
        raise api_error(409, "rule_leave_open_needs_all", LEAVE_OPEN_NEEDS_ALL)
    return window


@router.post("/rule-decisions/{rule_key}", response_model=RuleDecisionOut, status_code=202)
async def decide_rule(
    request: Request,
    rule_key: str,
    body: RuleDecisionIn,
    background: BackgroundTasks,
    settings: Settings = Depends(get_settings_dep),
) -> RuleDecisionOut:
    """Record a decision on the open false positives of a rule, then acknowledge in the background.

    The order: the audit record ``rule_decision_made``, then the record of the
    decision, then the commit. When the audit write fails, nothing changes and
    the route answers 503. The background work reads the selection again and
    acknowledges the alert of each selected investigation and of its
    inherited cluster. It never acknowledges an alert with a true positive, a
    needs more info or an analyst verdict, and it never acknowledges an alert
    with an indicator on a blocklist or in a MISP event. The record then
    states ``alerts``, ``failed`` and ``heldFeed``, and the audit record
    ``rule_decision_result`` follows.

    The decision ``leave_open`` writes nothing to Security Onion (RU1). Its
    record is ``done`` at once with a term, and no background work starts.

    ``since``, ``until`` and ``reasons`` narrow a decision ``acknowledge``
    (bulk plan, decision 21). The record keeps them, and the background work
    reads the selection again with them.

    Refusals: 404 ``rule_not_found``; 409 ``rule_decision_running``,
    ``rule_nothing_open``, ``rule_feed_hold``, ``rule_has_true_positive``,
    ``rule_auto_ack_off``,
    ``rule_decision_standing``, ``rule_acknowledges_alone``,
    ``rule_left_open``, ``rule_standing_needs_all`` and
    ``rule_leave_open_needs_all``; 422 ``bad_window``; 503
    ``audit_unavailable`` and ``store_unavailable``.
    """
    rule_name = _rule_or_404(rule_key)
    window = _window_of(body)
    by = await identify_caller(request)
    note = scrub_secrets(body.note.strip())
    state = request.app.state
    audit = getattr(state, "audit", None)
    await rd.settle_decisions(state)
    async with _lock(rule_name), state.db_sessionmaker() as db:
        now = utcnow()
        if await rd_store.running(db, rule_name, since=now - RUNNING_HOLD) is not None:
            raise api_error(
                409,
                "rule_decision_running",
                "soc-ai acknowledges the alerts of an earlier decision on this rule. Wait.",
            )
        rows = await rd.open_false_positives(
            db,
            threshold=settings.auto_ack_fp_threshold,
            rule_names=[rule_name],
            blocklist=feed_hold.loaded_blocklist(state),
        )
        tp_pairs = await rd.true_positive_pairs(db, rule_name)
        chosen = rd.selected(
            rows,
            include_weak=body.includeWeak,
            tp_pairs=tp_pairs,
            include_tp_pairs=body.includeTruePositivePairs,
            reasons=frozenset(window.reasons) or None,
            since=window.since,
            until=window.until,
        )
        if body.decision == rd_store.DECISION_LEAVE_OPEN:
            await _refuse_leave_open(db, settings, rule_name, rows, now=now)
        elif body.decision == rd_store.DECISION_STANDING:
            if not settings.auto_ack_fp_enabled:
                raise api_error(409, "rule_auto_ack_off", AUTO_ACK_OFF_WHY)
            true_positives = await rd_store.standing_true_positives(db, rule_name, limit=1)
            standing = await rd_store.in_force(db, rule_name, now=now)
            if true_positives:
                raise api_error(
                    409, "rule_has_true_positive", standing_refusal(true_positives, None) or ""
                )
            if standing is not None:
                raise api_error(409, "rule_decision_standing", standing_refusal([], standing) or "")
            alone = await rd.acknowledges_alone(db, rule_name)
            if alone is not None:
                raise api_error(
                    409, "rule_acknowledges_alone", standing_refusal([], None, alone=alone) or ""
                )
        elif not chosen:
            _refuse_empty(rows, window)
        # End the read snapshot: the write below starts its own.
        await db.rollback()
        writes = body.decision in rd_store.WRITING_DECISIONS
        ends_at = (
            now + timedelta(days=settings.rule_decision_days)
            if body.decision in rd_store.TERM_DECISIONS
            else None
        )
        made = {
            "rule_name": rule_name,
            "decision": body.decision,
            "include_weak": body.includeWeak,
            "note": note,
            "confident": len(rd.in_group(rows, rd.CONFIDENT)),
            "weak": len(rd.in_group(rows, rd.WEAK)),
            "selected": len(chosen) if writes else 0,
            **({"held_feed": len(_listed_in(rows, window))} if writes else {}),
            "ends_at": _iso(ends_at),
            "include_true_positive_pairs": body.includeTruePositivePairs,
            "on_true_positive_pairs": sum(1 for r in rows if rd.on_true_positive_pair(r, tp_pairs)),
            **window.to_detail(),
            **(
                {rd_store.DETAIL_MAX_ALERTS: body.maxAlerts}
                if writes and body.maxAlerts is not None
                else {}
            ),
            # The count only: the intent record of each write names its alert.
            **(
                {"counted_alerts": len(body.countedAlerts)}
                if writes and body.countedAlerts is not None
                else {}
            ),
        }
        try:
            if audit is not None:
                await audit.log_kind(
                    rd.AUDIT_SESSION, "rule_decision_made", made, user=by, mutating=True
                )
        except Exception as exc:
            _LOGGER.warning("rule decisions: the decision record failed, nothing saved: %s", exc)
            raise api_error(
                503,
                "audit_unavailable",
                "soc-ai could not write the audit record, so it did not record the decision. "
                "Try again.",
            ) from exc
        row = rd_store.new_decision(
            rule_name=rule_name,
            decision=body.decision,
            include_weak=body.includeWeak,
            note=note,
            by=by,
            at=now,
            ends_at=ends_at,
            include_true_positive_pairs=body.includeTruePositivePairs,
            window=window if window.narrows else None,
            max_alerts=body.maxAlerts,
            counted=body.countedAlerts,
        )
        db.add(row)
        await commit_after_record(
            request, db, rd.AUDIT_SESSION, "rule_decision_made", made, by=by, action="decision"
        )
        await db.refresh(row)
        out = record_out(row)
    if writes:
        background.add_task(rd.execute, state, out.id)
    rd.invalidate(state)
    return out


@router.post("/rule-decisions/{rule_key}/end", response_model=RuleDecisionOut)
async def end_rule_decision(
    request: Request, rule_key: str, body: RuleDecisionEndIn | None = None
) -> RuleDecisionOut:
    """End the standing decision in force for the rule. A signed-in analyst may end it.

    The audit record ``rule_decision_ended`` comes first and fails closed.
    From then on the hold ``high_stakes`` applies to the rule again.

    A body with ``decision`` ``leave_open`` ends that decision and no other
    (RU1): the rule waits in Needs you again. Each call ends one decision
    type, so the end of one never ends the other.

    Refusals: 404 ``rule_not_found``; 409 ``rule_no_standing`` and
    ``rule_not_left_open``; 503 ``audit_unavailable`` and ``store_unavailable``.
    """
    which = body.decision if body is not None else rd_store.DECISION_STANDING
    rule_name = _rule_or_404(rule_key)
    by = await identify_caller(request)
    state = request.app.state
    audit = getattr(state, "audit", None)
    await rd.settle_decisions(state)
    async with _lock(rule_name), state.db_sessionmaker() as db:
        now = utcnow()
        cause = rd_store.CAUSE_ANALYST
        if which == rd_store.DECISION_LEAVE_OPEN:
            row = (await rd_store.left_open(db, [rule_name], now=now)).get(rule_name)
            if row is None:
                raise api_error(409, "rule_not_left_open", "No analyst left this rule open.")
            if body is not None and body.undo is not None:
                # Only a press whose undo the caller runs now, and that made
                # this decision, marks the end (soc_ai.webui.bulk_undo).
                record = await bulk_undo.undo_record(
                    db, body.undo.pressId, "rule", rule_name, by=by
                )
                if record is None or record.get("decision_id") != int(row.id):
                    raise api_error(
                        409,
                        "rule_not_left_open",
                        "The rule does not hold the decision of this press now.",
                    )
                cause = rd_store.CAUSE_UNDONE
        else:
            row = await rd_store.in_force(db, rule_name, now=now)
            if row is None:
                raise api_error(
                    409, "rule_no_standing", "No standing decision is in force for this rule."
                )
        ended = {
            "decision_id": int(row.id),
            "rule_name": rule_name,
            "decision": which,
            "cause": cause,
        }
        if cause == rd_store.CAUSE_UNDONE and body is not None and body.undo is not None:
            ended["undo_of"] = body.undo.pressId
        try:
            if audit is not None:
                await audit.log_kind(
                    rd.AUDIT_SESSION, "rule_decision_ended", ended, user=by, mutating=True
                )
        except Exception as exc:
            _LOGGER.warning("rule decisions: the end record failed, nothing saved: %s", exc)
            raise api_error(
                503,
                "audit_unavailable",
                "soc-ai could not write the audit record, so the decision stays in force. "
                "Try again.",
            ) from exc
        rd_store.end_decision(row, cause=cause, at=now, by=by)
        await commit_after_record(
            request, db, rd.AUDIT_SESSION, "rule_decision_ended", ended, by=by, action="end"
        )
        await db.refresh(row)
        out = record_out(row)
    rd.invalidate(state)
    return out


@router.get("/rule-decisions", response_model=RuleDecisionsOut)
async def list_rule_decisions(
    request: Request,
    since: StoreTime | None = Query(default=None),
    until: StoreTime | None = Query(default=None),
) -> RuleDecisionsOut:
    """The standing decisions in force, the newest first, and the newest 20 that ended.

    ``leftOpen`` lists the rules that an analyst left open, so the console
    has a path to the end of each one (RU1). ``since`` and ``until`` keep the
    decisions made in the window (``decided_at``), for the time filter of the
    page. Refusal: 422 ``bad_window``.
    """
    start, end = check_window(since, until)
    await rd.settle_decisions(request.app.state)
    async with request.app.state.db_sessionmaker() as db:
        now = utcnow()
        standing = await rd_store.standing_rows(db, now=now, since=start, until=end)
        ended = await rd_store.ended_rows(db, since=start, until=end)
        left = await rd_store.left_open_rows(db, now=now, since=start, until=end)
    return RuleDecisionsOut(
        standing=[record_out(row) for row in standing],
        ended=[record_out(row) for row in ended],
        leftOpen=[record_out(row) for row in left],
    )


# ── The investigation page (RS6) ───────────────────────────────────────────


async def rule_decision_ref(
    db: Any, inv: Any, *, alert_acked: bool, threshold: float, blocklist: Any = None
) -> Any:
    """The rule decision that waits for an investigation, or None.

    Not None when the investigation is an open false positive of its rule:
    the page of the rule, the count of its open false positives, and the
    group of this one. An alert that the grid states as acknowledged on this
    read waits for nothing.
    """
    from soc_ai.api.webui._timeline import RuleDecisionRefOut  # noqa: PLC0415 - cycle

    if alert_acked or inv.verdict != "false_positive" or not inv.rule_name:
        return None
    rows = await rd.open_false_positives(
        db, threshold=threshold, rule_names=[inv.rule_name], blocklist=blocklist
    )
    mine = next((row for row in rows if row.id == inv.id), None)
    if mine is None:
        return None
    return RuleDecisionRefOut(href=rd.rule_href(inv.rule_name), count=len(rows), group=mine.group)


__all__ = [
    "LEAVE_OPEN_NEEDS_ALL",
    "REASONS_MAX",
    "RULE_ACTION",
    "STANDING_NEEDS_ALL",
    "SUMMARY_TTL_S",
    "GroupOut",
    "RuleDecisionEndIn",
    "RuleDecisionIn",
    "RuleDecisionOut",
    "RuleDecisionsOut",
    "RulePageOut",
    "RuleRead",
    "RuleSummary",
    "decide_rule",
    "end_rule_decision",
    "filter_rows",
    "get_rule_decision",
    "list_rule_decisions",
    "record_out",
    "rule_decision_ref",
    "rule_reads",
    "rule_summaries",
    "rule_why",
]
