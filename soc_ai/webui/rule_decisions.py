"""One decision for each rule: the open false positives of a rule.

soc-ai gives a false positive verdict, and then a guard of the automatic
acknowledge holds the write (:func:`soc_ai.agent.orchestrator.maybe_auto_ack_fp`).
The alert stays open on the grid, the investigation shows an open
Acknowledge, and no queue holds it. Production on 2026-11-18 held 1,215 such
investigations on 69 rules, and one rule alone held 471. The analyst had to
open each investigation and press once.

:func:`open_false_positives` is the one selection. Needs you, the page of a
rule, the decision and the investigation page read it, so no two surfaces
count the same rule two ways.

An open false positive is the standing false positive verdict of an alert
investigation whose acknowledge no one carried out:

* a complete false positive that is no pipeline fallback, no synthetic
  evaluation, no backtest replay, no promoted finding or lead and no hunt
  subject;
* the primary run of its alert (:func:`inv_svc.superseded_sql`);
* no analyst verdict on the alert, on this run or on any other run of it;
* the rule has no active mute (:func:`override_svc.muted_rule_names`): the
  analyst hid the alerts of the rule in soc-ai, so the rule waits on no one;
* the report recommends ``ack_alert``;
* no ``auto_ack`` that succeeded, no ``action_executed`` of ``ack_alert``
  that succeeded, no event of the old approval gate, and the analyst did not
  dismiss the acknowledge (the newest of ``action_dismissed`` and
  ``action_restored`` is not a dismissal).

The hold reason is the ``reason`` of the ``auto_ack_skipped`` event. The reason
``ioc_unread`` with the cause ``flow_unread`` reads as ``flow_unread``. A run
with no such event either has an ``auto_ack`` that failed or ran with the
automatic acknowledge off. The group ``confident`` holds the runs whose
evidence guards passed: the hold ``high_stakes``, a failed automatic
acknowledge, and an automatic acknowledge that was off for a run that meets
the threshold of now and read a record. Every other reason is the group
``weak``: soc-ai is not sure of these.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import statistics
import time
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

from sqlalchemy import and_, case, false, func, not_, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from soc_ai.campaigns.facts import chunked
from soc_ai.so_client import id_lookup
from soc_ai.so_client.fields import get_dotted
from soc_ai.store import detection_overrides as override_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.archive import ArchivedMode, archived_cond
from soc_ai.store.auth import utcnow
from soc_ai.store.investigations import FLOW_UNREAD
from soc_ai.store.models import Investigation, InvestigationEvent, RuleDecision
from soc_ai.webui import feed_hold
from soc_ai.webui.bulk_writes import AckReport

_LOGGER = logging.getLogger(__name__)

# The two groups of an open false positive.
CONFIDENT = "confident"
WEAK = "weak"
GROUPS: tuple[str, ...] = (CONFIDENT, WEAK)

# The reasons of a run with no ``auto_ack_skipped`` event. The automatic
# acknowledge failed, or it was off when the run ended.
REASON_AUTO_ACK_FAILED = "auto_ack_failed"
REASON_AUTO_ACK_OFF = "auto_ack_off"

# The reasons of the group ``confident``: the evidence guards passed.
CONFIDENT_REASONS = frozenset({"high_stakes", REASON_AUTO_ACK_FAILED, REASON_AUTO_ACK_OFF})

# A reason that names no Security Onion alert. A promoted finding anchors on
# cited telemetry, and nothing in Security Onion waits for an acknowledge.
_NO_ALERT_REASONS = frozenset({"promoted_finding"})

# The label of each hold reason, in the words of every surface (RS6). The
# sentence of the investigation card (``_timeline._ack_pending_note``) keeps
# its own words.
HOLD_LABELS: dict[str, str] = {
    "high_stakes": "The alert is high or critical, or a malware or exploit alert.",
    REASON_AUTO_ACK_FAILED: "The automatic acknowledge failed.",
    REASON_AUTO_ACK_OFF: "The automatic acknowledge was off.",
    "below_threshold": "The confidence is below the threshold of the automatic acknowledge.",
    "no_investigation": "The investigation retrieved nothing.",
    "uncited": "The report cites no evidence that resolves.",
    "ioc_hit": "An indicator of the alert matched a blocklist or a MISP event.",
    "ioc_unread": "soc-ai could not read the blocklist and MISP results of the alert.",
    FLOW_UNREAD: (
        "soc-ai could not read the records of the connection of the alert. "
        "Investigate the alert again."
    ),
    "oracle_dissent": "The Oracle gave another verdict and cited no evidence that resolves.",
    "oracle_other_verdict": "The Oracle gave a verdict that is not a false positive.",
    "earlier_true_positive": "An earlier investigation of the alert gave a true positive.",
    "earlier_runs_unread": "soc-ai could not read the earlier investigations of the alert.",
    "analyst_verdict": "An analyst set a verdict on the alert.",
    "analyst_verdict_unknown": "soc-ai could not read the analyst verdict of the alert.",
}
_UNKNOWN_LABEL = "soc-ai holds the acknowledge."

# The label of a hold that no longer applies to the rule (F1): soc-ai
# acknowledges the later false positives of the rule by itself.
HOLD_LABELS_PAST: dict[str, str] = {
    "high_stakes": (
        "The alert counted as high or critical, or as a malware or exploit alert, at that time."
    ),
}

# The order of the reasons on a surface: the confident reasons first.
_REASON_ORDER: tuple[str, ...] = tuple(HOLD_LABELS)

# The most runs one selection reads. The newest events first, so a cap
# leaves out the oldest. Production held 1,215.
SCAN_MAX = 20_000

# The event kinds that decide the hold reason and a dismissal.
_HOLD_EVENT_KINDS = ("auto_ack", "auto_ack_skipped", "action_dismissed", "action_restored")
_APPROVAL_KINDS = ("approval_request", "approval_required")


def hold_label(code: str | None, *, past: bool = False) -> str:
    """The label of a hold reason, for every surface.

    ``past`` gives the past tense of a hold that no longer applies to the
    rule (:func:`acknowledges_alone`). A reason with no past form keeps its
    label.
    """
    if past and (code or "") in HOLD_LABELS_PAST:
        return HOLD_LABELS_PAST[code or ""]
    return HOLD_LABELS.get(code or "", _UNKNOWN_LABEL)


# The most indicators that one sentence names. A count states the rest.
_INDICATORS_NAMED = 3


def named_indicators(indicators: Iterable[str]) -> str:
    """The first indicators in words: "a, b, c and 2 more"."""
    values = list(dict.fromkeys(indicators))
    rest = len(values) - _INDICATORS_NAMED
    if rest > 0:
        return f"{', '.join(values[:_INDICATORS_NAMED])} and {rest} more"
    return " and ".join([", ".join(values[:-1]), values[-1]] if len(values) > 1 else values)


def _held_fact(reason: str, indicators: Iterable[str], cause: str | None) -> str:
    """The fact behind the hold of an inheriting alert, with no full stop."""
    names = named_indicators(indicators)
    if reason == "ioc_hit":
        return f"a blocklist or a MISP event lists {names or 'an indicator'}"
    if cause == FLOW_UNREAD:
        return "soc-ai could not read the records of the connection of the alert"
    if cause == inv_svc.SOURCE_FLOW_UNREAD:
        return (
            "the investigation that gave the verdict could not read the records of its connection"
        )
    if names and cause != inv_svc.SOURCE_NO_RESULTS:
        return f"soc-ai has no blocklist or MISP result for {names}"
    if cause == inv_svc.SOURCE_NO_RESULTS:
        return "the investigation that gave the verdict recorded no blocklist and MISP results"
    return "soc-ai could not read the blocklist and MISP results"


def held_alert_note(alert: inv_svc.HeldInheritedAlert) -> str:
    """Why soc-ai leaves one inheriting alert open, and the step of the analyst."""
    fact = _held_fact(alert.reason, alert.indicators, alert.cause)
    # The name soc-ai keeps its lower case at the start of a sentence.
    head = fact if fact.startswith("soc-ai") else f"{fact[0].upper()}{fact[1:]}"
    step = (
        "Examine the hit before you acknowledge the alert."
        if alert.reason == "ioc_hit"
        else "Investigate the alert."
    )
    return f"{head}. {_feed_words(alert.feeds)}soc-ai leaves this alert open. {step}"


def feed_names(feeds: Iterable[Mapping[str, Any]]) -> list[str]:
    """The names of the feeds of a hold record, each one time."""
    return sorted({str(name) for row in feeds for name in row.get("feeds") or []})


def _feed_words(feeds: Iterable[Mapping[str, Any]]) -> str:
    """The feeds of the hits of one held alert, as a sentence with a space. Empty with none."""
    names = feed_names(feeds)
    if not names:
        return ""
    head = "Source of the hit" if len(names) == 1 else "Sources of the hit"
    return f"{head}: {named_indicators(names)}. "


def held_alerts_sentence(alerts: Sequence[inv_svc.HeldInheritedAlert]) -> str:
    """The held inheriting alerts of a rule in words. Empty with none.

    One clause for the hits and one for the results that soc-ai did not read:
    each asks another step of the analyst.
    """
    parts: list[str] = []
    for hit in (True, False):
        some = [a for a in alerts if (a.reason == "ioc_hit") is hit]
        if not some:
            continue
        names = [i for a in some for i in a.indicators]
        cause = some[0].cause if len({(a.cause, bool(a.indicators)) for a in some}) == 1 else None
        n = len(some)
        # A full record names a part of the alerts, so the count is a lower bound.
        least = "at least " if any(a.more for a in some) else ""
        head = least + ("1 alert" if n == 1 else f"{n:,} alerts")
        them = "it" if n == 1 else "them"
        step = f"Examine the hit before you acknowledge {them}." if hit else f"Investigate {them}."
        parts.append(
            f"soc-ai leaves {head} of this rule with a false positive verdict open, because "
            f"{_held_fact(some[0].reason, names, cause)}. {step}"
        )
    return " ".join(parts)


# The reasons of a hold for a blocklist or MISP fact.
_IOC_REASONS = ("ioc_hit", "ioc_unread")


async def _own_held(
    db: AsyncSession, rule_names: Sequence[str] | None, *, with_action: bool
) -> list[inv_svc.HeldInheritedAlert]:
    """The false positives that a blocklist or MISP fact holds with no recommended acknowledge.

    :func:`open_false_positives` keeps the investigations with a recommended
    acknowledge only, because the decision and the bulk write carry out that
    stored action. An investigation with none had no row on Needs you, also
    with a blocklist hit (audit walk-held-flows-3). It is a held alert here:
    a link and no write. ``with_action`` also gives the ones with a
    recommended acknowledge, for a surface that lists no open false positive.
    """
    # An alias: the conditions of the selection read the event table too.
    hold = aliased(InvestigationEvent)
    rows = (
        await db.execute(
            select(
                Investigation.id,
                Investigation.alert_es_id,
                Investigation.rule_name,
                Investigation.event_at,
                Investigation.created_at,
                Investigation.src_ip,
                Investigation.dest_ip,
                Investigation.host_name,
                Investigation.report["recommended_actions"],
                hold.payload,
            )
            .join(hold, hold.investigation_id == Investigation.id)
            .where(
                *selection_conds(rule_names),
                hold.kind == "auto_ack_skipped",
                hold.payload["reason"].as_string().in_(_IOC_REASONS),
            )
            .order_by(Investigation.event_at.desc(), Investigation.id.desc())
            .limit(SCAN_MAX)
        )
    ).all()
    rows = [row for row in rows if with_action or _ack_index(row[8]) is None]
    if not rows:
        return []
    ids = [str(row[1]) for row in rows]
    analyst = await inv_svc.analyst_verdicts_for_alerts(db, ids)
    states = await rd_store.states_for(db, ids)
    severities = await _severities(db, [str(row[0]) for row in rows])
    out: dict[str, inv_svc.HeldInheritedAlert] = {}
    for row in rows:
        alert_id, held = str(row[1]), row[9] if isinstance(row[9], dict) else {}
        if alert_id in analyst:
            continue
        state = states.get(alert_id)
        out[alert_id] = inv_svc.HeldInheritedAlert(
            alert_es_id=alert_id,
            reason=str(held.get("reason")),
            indicators=tuple(str(i) for i in held.get("indicators") or []),
            feeds=inv_svc.feeds_of_entry(held),
            cause=held.get("cause"),
            source_id=str(row[0]),
            rule_name=str(row[2]),
            event_at=row[3],
            created_at=row[4],
            src_ip=row[5],
            dest_ip=row[6],
            host_name=row[7],
            severity=severities.get(str(row[0])),
            grid_read_at=state[1] if state else None,
        )
    return list(out.values())


async def _severities(db: AsyncSession, run_ids: Sequence[str]) -> dict[str, str]:
    """The severity of the alert of each run, by the reader of Needs you."""
    from soc_ai.api.webui.needs_you_facts import run_severities  # noqa: PLC0415 - cycle

    return await run_severities(db, run_ids)


async def held_alerts(
    db: AsyncSession,
    settings: Any,
    *,
    rule_names: Sequence[str] | None = None,
    with_action: bool = False,
) -> list[inv_svc.HeldInheritedAlert]:
    """The alerts that a blocklist or MISP fact holds and that no other row states.

    The inheriting alerts, and the own alert of each investigation of
    :func:`_own_held`. A muted rule holds none (RU2).
    """
    own = await _own_held(db, rule_names, with_action=with_action)
    mine = {a.alert_es_id for a in own}
    found = own + [
        a
        for a in await inv_svc.held_inherited_alerts(
            db, window_days=settings.webui_inherit_window_days, rule_names=rule_names
        )
        if a.alert_es_id not in mine
    ]
    if not found:
        return []
    muted = await override_svc.muted_rule_names(db)
    return [a for a in found if a.rule_name not in muted]


def group_of(reason: str) -> str:
    """The group of a hold reason: ``confident`` or ``weak``."""
    return CONFIDENT if reason in CONFIDENT_REASONS else WEAK


def reason_rank(code: str) -> int:
    """The place of a reason in the order of a surface. An unknown code is last."""
    return _REASON_ORDER.index(code) if code in _REASON_ORDER else len(_REASON_ORDER)


# The words of a reason filter (bulk plan, decision 42): each hold reason, and
# the two groups. ``weak`` matches each reason of the group weak, so the chip
# "Weak evidence" of Needs you is one value.
REASON_FILTERS: tuple[str, ...] = (*HOLD_LABELS, CONFIDENT, WEAK)


def matches_reasons(row: OpenFalsePositive, reasons: Iterable[str] | None) -> bool:
    """Whether a row matches a reason filter: its hold reason or its group is in it.

    None or an empty filter matches every row.
    """
    wanted = frozenset(reasons or ())
    return not wanted or row.reason in wanted or row.group in wanted


def in_window(
    row: OpenFalsePositive | inv_svc.HeldInheritedAlert,
    since: datetime | None,
    until: datetime | None,
) -> bool:
    """Whether the event time of a row is in a window of naive UTC bounds.

    A row with no event time is in no window that has a bound: no fact puts it
    in the window.
    """
    if since is None and until is None:
        return True
    if row.event_at is None:
        return False
    return (since is None or row.event_at >= since) and (until is None or row.event_at <= until)


# ── The key of a rule ──────────────────────────────────────────────────────


def rule_key(rule_name: str) -> str:
    """The rule name in base64url with no padding: the ``ruleKey`` of the API."""
    return base64.urlsafe_b64encode(rule_name.encode("utf-8")).decode("ascii").rstrip("=")


def rule_from_key(key: str) -> str | None:
    """The rule name of a ``ruleKey``, or None when the key does not decode."""
    text = (key or "").strip()
    if not text or len(text) > 1024:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        name = raw.decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    if not name.strip() or rule_key(name) != text:
        return None
    return name


def rule_href(rule_name: str) -> str:
    """The console page of a rule."""
    return f"/needs-you/rule/{rule_key(rule_name)}"


# ── The selection ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class OpenFalsePositive:
    """One open false positive, with its rule, its group and its hold reason."""

    id: str
    alert_es_id: str
    rule_name: str
    group: str
    reason: str
    confidence: float | None
    event_at: datetime | None
    created_at: datetime | None
    src_ip: str | None
    dest_ip: str | None
    host_name: str | None
    kind: str
    # The index of the recommended ``ack_alert`` in the report, and the
    # action itself. A receipt names both.
    action_index: int
    action: dict[str, Any]
    # What the grid stated for the alert, and when (RS2). None when the grid
    # was not read yet: the alert then counts as open.
    grid_state: str | None = None
    grid_read_at: datetime | None = None
    # A blocklist or a MISP event lists an indicator of the investigation, at
    # its time or now. No decision on the rule selects the row
    # (:func:`selected`).
    listed: bool = False
    # When the investigation ended. The wait on the analyst starts here.
    finished_at: datetime | None = None


def _ack_index(actions: Any) -> int | None:
    """The index of the first recommended ``ack_alert``, or None."""
    if not isinstance(actions, list):
        return None
    for index, action in enumerate(actions):
        if isinstance(action, dict) and action.get("tool_name") == "ack_alert":
            return index
    return None


def _success_sql() -> Any:
    """The SQL for an ``auto_ack`` or ``action_executed`` event that succeeded."""
    # The CASE reads the flag only on the two kinds that write it as a JSON
    # boolean. PostgreSQL may evaluate the terms of an OR in any order, and a
    # cast of another kind's "success" that holds no boolean would fail.
    return (
        case(
            (
                InvestigationEvent.kind.in_(("auto_ack", "action_executed")),
                InvestigationEvent.payload["success"].as_boolean(),
            ),
            else_=false(),
        )
        == true()
    )


def _acknowledged_sql() -> Any:
    """The SQL for a run whose acknowledge an event carried out or closed.

    An ``auto_ack`` that succeeded, an ``action_executed`` of ``ack_alert``
    that succeeded, or an event of the old approval gate. The JSON paths
    render ``json_extract`` on SQLite and ``->>`` on PostgreSQL.
    """
    success = _success_sql()
    return (
        select(InvestigationEvent.id)
        .where(
            InvestigationEvent.investigation_id == Investigation.id,
            or_(
                and_(InvestigationEvent.kind == "auto_ack", success),
                and_(
                    InvestigationEvent.kind == "action_executed",
                    InvestigationEvent.payload["tool_name"].as_string() == "ack_alert",
                    success,
                ),
                InvestigationEvent.kind.in_(_APPROVAL_KINDS),
            ),
        )
        .exists()
    )


def selection_conds(
    rule_names: Sequence[str] | None = None,
    *,
    archived: ArchivedMode = "exclude",
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[Any]:
    """The SQL half of the selection. Python reads the events after it.

    An archived investigation waits on nobody (migration 0080): the archive
    of a rule item takes its open false positives out of the queue, and the
    rule leaves Needs you with them. ``archived`` ``only`` reads the archived
    ones, for the Restore of a rule item. ``since`` and ``until`` bound the
    event time (naive UTC, inclusive). A run with no event time is in no
    window that has a bound.
    """
    resolved_via = Investigation.report["resolution"]["resolved_via"].as_string()
    conds: list[Any] = [
        Investigation.status == "complete",
        Investigation.verdict == "false_positive",
        Investigation.is_fallback.isnot(True),
        Investigation.is_synth_eval.isnot(True),
        inv_svc.not_backtest(),
        Investigation.kind.not_in(inv_svc.PROMOTED_KINDS),
        inv_svc.not_hunt_subject(),
        func.coalesce(Investigation.alert_es_id, "") != "",
        func.coalesce(Investigation.rule_name, "") != "",
        or_(resolved_via.is_(None), resolved_via.not_in(inv_svc.ANALYST_RESOLUTIONS)),
        not_(_acknowledged_sql()),
        not_(inv_svc.superseded_sql()),
        # The grid states the alert as acknowledged or gone (RS2).
        not_(rd_store.closed_state_sql()),
    ]
    archive = archived_cond(Investigation, archived)
    if archive is not None:
        conds.append(archive)
    if since is not None:
        conds.append(Investigation.event_at >= since)
    if until is not None:
        conds.append(Investigation.event_at <= until)
    if rule_names is not None:
        conds.append(Investigation.rule_name.in_(sorted({r for r in rule_names if r})))
    return conds


async def _hold_events(db: AsyncSession, run_ids: Sequence[str]) -> dict[str, list[Any]]:
    """The hold and dismissal events of each run, in their order."""
    out: dict[str, list[Any]] = {}
    for ids in chunked(sorted(set(run_ids))):
        rows = await db.scalars(
            select(InvestigationEvent)
            .where(
                InvestigationEvent.investigation_id.in_(ids),
                InvestigationEvent.kind.in_(_HOLD_EVENT_KINDS),
            )
            .order_by(InvestigationEvent.sequence, InvestigationEvent.id)
        )
        for event in rows.all():
            out.setdefault(event.investigation_id, []).append(event)
    return out


def _dismissed(events: Sequence[Any], action: dict[str, Any], index: int) -> bool:
    """Whether the analyst dismissed the acknowledge, by the rule of the action card."""
    from soc_ai.api.webui._timeline import (  # noqa: PLC0415 - lazy: the api package imports this module
        _action_identity,
        _dismissals,
    )

    standing = _dismissals(list(events))
    return _action_identity(action) in standing or f"#idx:{index}" in standing


def read_nothing(tool_calls: int | None, es_searches: int | None) -> bool:
    """Whether the stored counts show a run that read no record.

    No tool call and no grid search. A run with no stored count of tool
    calls (an older run) shows nothing, so it is no proof of an empty read.
    """
    return tool_calls is not None and tool_calls == 0 and not es_searches


def _is_listed(
    events: Sequence[Any],
    feeds: feed_hold.StoredFeeds,
    addresses: Iterable[str | None],
    blocklist: Any,
) -> bool:
    """Whether a feed lists an indicator of a run: the hit that holds its acknowledge.

    Three readings, and one of them is sufficient: the hold ``ioc_hit`` that
    the unattended acknowledge recorded, a hit in the stored enrichment, and a
    hit of a stored indicator or of an address on the blocklist of now.
    """
    if feeds.hit or any(
        event.kind == "auto_ack_skipped" and (event.payload or {}).get("reason") == "ioc_hit"
        for event in events
    ):
        return True
    indicators = {**feeds.indicators, **{a: "ip" for a in addresses if a}}
    return feed_hold.lookup(blocklist, indicators).holds


def _feed_reason(reason: str, feeds: feed_hold.StoredFeeds, listed: bool) -> str:
    """The hold reason after the feed facts.

    A run with a confident reason met no feed check of its own when the
    automatic acknowledge was off, or when an older version recorded the hold.
    Its feed facts then give the reason, so the group ``confident`` holds no
    run with a hit or with results that soc-ai could not read.
    """
    if reason not in CONFIDENT_REASONS:
        return reason
    if listed:
        return "ioc_hit"
    if feeds.unread:
        return "ioc_unread"
    return FLOW_UNREAD if feeds.flow_unread else reason


def _reason_of(
    events: Sequence[Any],
    *,
    confidence: float | None,
    threshold: float,
    empty_read: bool,
) -> str:
    """The hold reason of a run: the newest ``auto_ack_skipped``, else the defaults.

    A run with no hold event ran while the automatic acknowledge was off, so no
    guard looked at it. Round 3, part 2 (F2): the group ``confident`` held
    such runs whatever their confidence, and a sample at 0.60 read as
    confident. Such a run now meets the two evidence guards that come first in
    :func:`soc_ai.agent.orchestrator.maybe_auto_ack_fp`, with the threshold of
    now: a confidence under the threshold gives ``below_threshold``, and a run
    that read no record gives ``no_investigation``. Both are the group
    ``weak``.
    """
    reason: str | None = None
    for event in events:
        if event.kind == "auto_ack_skipped":
            held = event.payload or {}
            reason = str(held.get("reason") or "")
            if reason == "ioc_unread" and held.get("cause") == FLOW_UNREAD:
                reason = FLOW_UNREAD
    if reason:
        return reason
    if any(event.kind == "auto_ack" for event in events):
        # The SQL left out every auto_ack that succeeded. The guards passed
        # on the way to the write that failed.
        return REASON_AUTO_ACK_FAILED
    if (confidence or 0.0) < threshold:
        return "below_threshold"
    if empty_read:
        return "no_investigation"
    return REASON_AUTO_ACK_OFF


async def open_false_positives(
    db: AsyncSession,
    *,
    threshold: float,
    rule_names: Sequence[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    archived: ArchivedMode = "exclude",
    blocklist: Any = None,
) -> list[OpenFalsePositive]:
    """The open false positives, the newest event first.

    ``threshold`` is the setting ``auto_ack_fp_threshold`` of now. It puts a
    run with no hold event in its group (:func:`_reason_of`), so every caller
    passes the same value. ``rule_names`` limits the read to those rules.
    None reads every rule. ``since``, ``until`` and ``archived`` are as in
    :func:`selection_conds`: the default reads every age and leaves out an
    archived investigation.
    ``blocklist`` is the blocklist that is loaded now
    (:func:`soc_ai.webui.feed_hold.loaded_blocklist`). A run with an indicator
    on it is ``listed``, as a run with a stored hit. None reads the stored
    facts only, for a caller that states no group and writes nothing.
    Six reads: the mutes, the runs, their events, their stored feed facts, the
    analyst verdicts of their alerts, and the grid states of the alerts. A run
    that the analyst decided on is in no group. An alert that the grid states
    as acknowledged or gone is in no group. An alert with no stored state counts as open.

    A muted rule is in no group (RU2). The mute reader is the reader of the
    Alerts feed: one more read of a small table. A mute only takes rows out
    of the selection, so it starts no write and lifts no hold.
    """
    conds = selection_conds(rule_names, archived=archived, since=since, until=until)
    muted = await override_svc.muted_rule_names(db)
    if muted:
        conds.append(Investigation.rule_name.not_in(sorted(muted)))
    rows = (
        await db.execute(
            select(
                Investigation.id,
                Investigation.alert_es_id,
                Investigation.rule_name,
                Investigation.confidence,
                Investigation.event_at,
                Investigation.created_at,
                Investigation.src_ip,
                Investigation.dest_ip,
                Investigation.host_name,
                Investigation.kind,
                Investigation.report["recommended_actions"],
                Investigation.tool_calls,
                Investigation.es_searches,
                Investigation.finished_at,
            )
            .where(*conds)
            .order_by(Investigation.event_at.desc(), Investigation.id.desc())
            .limit(SCAN_MAX)
        )
    ).all()
    candidates = [(row, index) for row in rows if (index := _ack_index(row[10])) is not None]
    if not candidates:
        return []
    events = await _hold_events(db, [str(row[0]) for row, _i in candidates])
    feeds = await feed_hold.stored_feeds(db, [str(row[0]) for row, _i in candidates])
    analyst = await inv_svc.analyst_verdicts_for_alerts(db, [str(row[1]) for row, _i in candidates])
    states = await rd_store.states_for(db, [str(row[1]) for row, _i in candidates])
    out: list[OpenFalsePositive] = []
    for row, index in candidates:
        run_id, alert_id = str(row[0]), str(row[1])
        if alert_id in analyst:
            continue
        run_events = events.get(run_id, [])
        action = row[10][index]
        if _dismissed(run_events, action, index):
            continue
        reason = _reason_of(
            run_events,
            confidence=row[3],
            threshold=threshold,
            empty_read=read_nothing(row[11], row[12]),
        )
        if reason in _NO_ALERT_REASONS:
            continue
        run_feeds = feeds.get(run_id, feed_hold.NO_FEEDS)
        listed = _is_listed(run_events, run_feeds, (row[6], row[7]), blocklist)
        reason = _feed_reason(reason, run_feeds, listed)
        grid = states.get(alert_id)
        out.append(
            OpenFalsePositive(
                id=run_id,
                alert_es_id=alert_id,
                rule_name=str(row[2]),
                group=group_of(reason),
                reason=reason,
                confidence=row[3],
                event_at=row[4],
                created_at=row[5],
                src_ip=row[6],
                dest_ip=row[7],
                host_name=row[8],
                kind=str(row[9] or "suricata"),
                action_index=index,
                action=action,
                grid_state=grid[0] if grid else None,
                grid_read_at=grid[1] if grid else None,
                listed=listed,
                finished_at=row[13],
            )
        )
    return out


def by_rule(rows: Iterable[OpenFalsePositive]) -> dict[str, list[OpenFalsePositive]]:
    """The open false positives of each rule, in the order given."""
    out: dict[str, list[OpenFalsePositive]] = {}
    for row in rows:
        out.setdefault(row.rule_name, []).append(row)
    return out


def in_group(rows: Iterable[OpenFalsePositive], group: str) -> list[OpenFalsePositive]:
    """The rows of one group."""
    return [row for row in rows if row.group == group]


def median_confidence(rows: Sequence[OpenFalsePositive]) -> float | None:
    """The median confidence of the group ``confident``, else of all rows, or None."""
    confident = [r.confidence for r in rows if r.group == CONFIDENT and r.confidence is not None]
    values = confident or [r.confidence for r in rows if r.confidence is not None]
    return float(statistics.median(values)) if values else None


# ── A rule that soc-ai acknowledges by itself (F1) ─────────────────────────


@dataclass(frozen=True)
class AcknowledgesAlone:
    """soc-ai acknowledges the later false positives of a rule by itself.

    ``since`` is the end of the first investigation whose automatic
    acknowledge succeeded after the newest hold ``high_stakes`` of the rule.
    ``acknowledged`` counts those acknowledges.
    """

    since: datetime
    acknowledged: int


def _rule_run_conds(rule_name: str) -> list[Any]:
    """The runs of a rule whose events say what the guard did on a live alert."""
    return [
        InvestigationEvent.investigation_id == Investigation.id,
        Investigation.rule_name == rule_name,
        Investigation.is_synth_eval.isnot(True),
        inv_svc.not_backtest(),
    ]


async def acknowledges_alone(db: AsyncSession, rule_name: str) -> AcknowledgesAlone | None:
    """Whether soc-ai now acknowledges the false positives of the rule by itself.

    From stored facts only. The newest hold ``high_stakes`` of the rule is the
    last time that the guard held the rule. Each automatic acknowledge that
    succeeded after it, with no rule decision behind it, shows that the guard
    lets the rule pass now. Production, 2026-11-13: a change of the guard let
    an Informational rule of a policy classification pass, and the holds of
    the rule from before stayed open.

    None when the rule has no such hold, or no such acknowledge after it. The
    event id gives the order: the event table holds no time.
    """
    reason = InvestigationEvent.payload["reason"].as_string()
    last_hold = await db.scalar(
        select(func.max(InvestigationEvent.id)).where(
            *_rule_run_conds(rule_name),
            InvestigationEvent.kind == "auto_ack_skipped",
            reason == "high_stakes",
        )
    )
    if last_hold is None:
        return None
    count, since = (
        await db.execute(
            select(
                func.count(InvestigationEvent.id),
                func.min(func.coalesce(Investigation.finished_at, Investigation.created_at)),
            ).where(
                *_rule_run_conds(rule_name),
                InvestigationEvent.kind == "auto_ack",
                InvestigationEvent.id > last_hold,
                _success_sql(),
                InvestigationEvent.payload["rule_decision"].as_string().is_(None),
            )
        )
    ).one()
    if not count or since is None:
        return None
    return AcknowledgesAlone(since=since, acknowledged=int(count))


# ── The grid state (RS2) ───────────────────────────────────────────────────


def _threshold(app_state: Any) -> float:
    """The setting ``auto_ack_fp_threshold`` of now: a hot change applies to the next read."""
    return float(app_state.settings.auto_ack_fp_threshold)


# The most ids that one grid search asks about.
GRID_BATCH = 200
# A stored state older than this is due for a new read. The page of a rule
# asks the grid for its rule when the state is older.
STATE_MAX_AGE = timedelta(minutes=5)
# The most alerts that one background step reads.
STEP_MAX = 1000


async def _lookup(
    app_state: Any,
    ids: list[str],
    times: Mapping[str, datetime] | None,
    margins: tuple[timedelta, ...],
    deadline: float,
) -> dict[str, str] | None:
    """The state of each of ``ids`` that one phase finds, or None when the grid did not answer.

    An id that the phase does not find has no entry.
    """
    if not ids:
        return {}
    settings = app_state.settings
    try:
        async with asyncio.timeout_at(deadline):
            result = await id_lookup.find_ids(
                app_state.elastic,
                settings.events_index_pattern,
                ids,
                times=times,
                margins=margins,
                source=["event.acknowledged"],
                require_complete=True,
            )
    except Exception:
        _LOGGER.warning("rule decisions: the grid did not answer for %d alerts", len(ids))
        return None
    found: dict[str, str] = {}
    for hit in result.hits:
        acknowledged = bool(get_dotted(hit.get("_source") or {}, "event.acknowledged"))
        found[str(hit.get("_id"))] = (
            rd_store.STATE_ACKNOWLEDGED if acknowledged else rd_store.STATE_OPEN
        )
    return found


async def _read_timed(
    app_state: Any, ids: list[str], times: Mapping[str, datetime], deadline: float
) -> dict[str, str]:
    """The near phase, then the far phase for the ids that the near window does not hold."""
    near = await _lookup(app_state, ids, times, (id_lookup.NEAR,), deadline)
    if near is None:
        return {}
    wider = [i for i in ids if i not in near]
    far = await _lookup(app_state, wider, times, (id_lookup.FAR,), deadline)
    if far is None:
        return near
    return {**near, **{i: far.get(i, rd_store.STATE_GONE) for i in wider}}


async def _read_untimed(app_state: Any, ids: list[str], deadline: float) -> dict[str, str]:
    """The phase with no window, for the ids with no stored time."""
    found = await _lookup(app_state, ids, None, (), deadline)
    return {} if found is None else {i: found.get(i, rd_store.STATE_GONE) for i in ids}


async def _read_batch(
    app_state: Any, ids: list[str], known_times: Mapping[str, datetime] | None = None
) -> dict[str, str]:
    """The state of each of ``ids`` that the grid answered for.

    The flag is read from ``_source``. An endpoint alert index maps no
    ``event.acknowledged``, so a query filter on it does not see the write of
    Security Onion. A shard that failed can hold the alert: a partial read is
    no answer, never ``gone``.

    The lookup searches a window around the event time that the store holds
    for each alert (:mod:`soc_ai.so_client.id_lookup`). A search with no
    window opened every shard and passed the grid timeout on a large grid:
    production logged 54 reads with no answer in 72 hours. An alert that no
    search finds is ``gone``.

    One bound covers the batch, but each phase answers for its own ids: the
    near window, the far window for the ids that the near window does not
    hold, and no window for the ids with no stored time. On the range the
    near search of 8 alerts took 8.3 s cold and the far search for one alert
    that aged out took 4.2 s more, so the whole batch answered nothing (round
    3 of review 2026-12-12). An id whose phase did not answer has no entry.
    ``known_times`` gives the time of an alert with no investigation of its
    own: the store holds none for it.
    """
    times = {
        **(known_times or {}),
        **await inv_svc.lookup_times(getattr(app_state, "db_sessionmaker", None), ids),
    }
    known = id_lookup.known_times(ids, times)
    deadline = asyncio.get_running_loop().time() + app_state.settings.webui_grid_timeout_s
    timed = [i for i in ids if i in known]
    untimed = [i for i in ids if i not in known]
    parts = await asyncio.gather(
        _read_timed(app_state, timed, known, deadline),
        _read_untimed(app_state, untimed, deadline),
    )
    return {i: part[i] for part in parts for i in ids if i in part}


async def read_grid_states(app_state: Any, alert_ids: Iterable[str]) -> dict[str, str] | None:
    """The state that the grid states for each alert, in bounded batches.

    None when the grid did not answer for one alert. The caller then keeps
    the last state, and a decision writes nothing.
    """
    wanted = list(dict.fromkeys(a for a in alert_ids if a))
    out: dict[str, str] = {}
    for start in range(0, len(wanted), GRID_BATCH):
        batch = wanted[start : start + GRID_BATCH]
        answers = await _read_batch(app_state, batch)
        if len(answers) < len(batch):
            return None
        out.update(answers)
    return out


async def refresh_states(
    app_state: Any,
    alert_ids: Iterable[str],
    known_times: Mapping[str, datetime] | None = None,
) -> bool:
    """Ask the grid for the alerts and store each answer. True when the grid answered.

    An alert with no answer keeps its last state. The answers of its batch
    and of the batches before it are stored, and the step stops there.
    """
    wanted = list(dict.fromkeys(a for a in alert_ids if a))
    for start in range(0, len(wanted), GRID_BATCH):
        batch = wanted[start : start + GRID_BATCH]
        answers = await _read_batch(app_state, batch, known_times)
        if answers:
            async with app_state.db_sessionmaker() as db:
                await rd_store.record_states(db, answers, at=utcnow())
        if len(answers) < len(batch):
            return False
    return True


def _event_times(held: Iterable[inv_svc.HeldInheritedAlert]) -> dict[str, datetime]:
    return {a.alert_es_id: a.event_at for a in held if a.event_at is not None}


def stale_alerts(
    rows: Iterable[OpenFalsePositive | inv_svc.HeldInheritedAlert],
    *,
    now: datetime,
    max_age: timedelta = STATE_MAX_AGE,
) -> list[str]:
    """The alerts whose state is due: no read first, then the oldest read."""
    due: dict[str, datetime | None] = {}
    for row in rows:
        if row.grid_read_at is None or now - row.grid_read_at >= max_age:
            due.setdefault(row.alert_es_id, row.grid_read_at)
    return sorted(due, key=lambda a: (due[a] is not None, due[a] or now, a))


def read_at(rows: Sequence[OpenFalsePositive]) -> datetime | None:
    """The time of the oldest grid read of the rows, or None when an alert was not read yet."""
    if not rows or any(row.grid_read_at is None for row in rows):
        return None
    return min(row.grid_read_at for row in rows if row.grid_read_at is not None)


async def background_step(app_state: Any, *, limit: int = STEP_MAX) -> bool | None:
    """Ask the grid for the alerts of the selection that are due, at most ``limit``.

    One step of the minute loop of the app. It first ends each standing
    decision whose term is over or whose rule got a true positive
    (:func:`settle_decisions`). True when the grid answered, False when it
    did not, and None when no alert was due.
    """
    await settle_decisions(app_state)
    async with app_state.db_sessionmaker() as db:
        rows = await open_false_positives(db, threshold=_threshold(app_state))
        held = await held_alerts(db, app_state.settings)
    due = stale_alerts([*rows, *held], now=utcnow())[: max(0, limit)]
    if not due:
        return None
    answered = await refresh_states(app_state, due, _event_times(held))
    invalidate(app_state)
    return answered


async def refresh_rule(app_state: Any, rule_name: str) -> bool | None:
    """Ask the grid for the alerts of one rule whose state is older than 5 minutes.

    True when the grid answered, False when it did not, and None when no
    alert was due. The page of a rule calls it.
    """
    async with app_state.db_sessionmaker() as db:
        rows = await open_false_positives(
            db, threshold=_threshold(app_state), rule_names=[rule_name]
        )
        held = await held_alerts(db, app_state.settings, rule_names=[rule_name])
    due = stale_alerts([*rows, *held], now=utcnow())
    if not due:
        return None
    return await refresh_states(app_state, due, _event_times(held))


# ── The decision (RS4) ─────────────────────────────────────────────────────

# The session id of the audit records of a rule decision.
AUDIT_SESSION = "rule-decisions"
# How far back the scan of the grid reads the alerts that inherit a verdict,
# and the most events that it reads. The page states the count of the open
# alerts of the rule in the same window.
CLUSTER_DAYS = 30
CLUSTER_RANGE = f"{CLUSTER_DAYS}d"
CLUSTER_SCAN_MAX = 2000
# The bounded fan-out of the writes, as on the Alerts page.
ACK_CONCURRENCY = 8
# The verdicts of an alert that a decision never acknowledges.
_HELD_VERDICTS = frozenset({"true_positive", "needs_more_info"})
# The words of the receipt on each investigation.
RECEIPT_DETAIL = "soc-ai acknowledged this alert with the decision on the rule."


# The machines of one alert or one investigation: its two ends, in no order.
MachinePair = frozenset[str]


def machine_pair(src: str | None, dst: str | None, host: str | None) -> MachinePair | None:
    """The machine pair of an alert: its source and its target. None with no end."""
    from soc_ai.store import first_line as first_line_svc  # noqa: PLC0415 - lazy

    source, target = first_line_svc.alert_ends(src, dst, host)
    ends = frozenset(end for end in (source, target) if end)
    return ends or None


async def true_positive_pairs(db: AsyncSession, rule_name: str) -> frozenset[MachinePair]:
    """The machine pair of each true positive of the rule that stands (F4)."""
    runs = await rd_store.standing_true_positives(db, rule_name, limit=SCAN_MAX)
    pairs = (machine_pair(r.src_ip, r.dest_ip, r.host_name) for r in runs)
    return frozenset(pair for pair in pairs if pair is not None)


async def true_positive_pairs_of(
    db: AsyncSession, rule_names: Iterable[str]
) -> dict[str, frozenset[MachinePair]]:
    """:func:`true_positive_pairs` for many rules in one read of each chunk of names.

    Each name of ``rule_names`` is a key of the answer, with no pair when the
    rule has no true positive that stands. The Needs you list reads it, so
    the count of a rule row equals the count of its press.
    """
    names = sorted({name for name in rule_names if name})
    found: dict[str, set[MachinePair]] = {name: set() for name in names}
    for chunk in chunked(names):
        runs = list(
            (
                await db.scalars(
                    select(Investigation)
                    .where(*inv_svc._standing_conds(), rd_store.of_rules_sql(chunk))
                    .order_by(Investigation.event_at.desc(), Investigation.id.desc())
                    .limit(SCAN_MAX)
                )
            ).all()
        )
        answered = await inv_svc.answered_ids(db, runs)
        for run in runs:
            pair = machine_pair(run.src_ip, run.dest_ip, run.host_name)
            if run.id in answered or pair is None:
                continue
            for name in rd_store.rules_of(run):
                if name in found:
                    found[name].add(pair)
    return {name: frozenset(pairs) for name, pairs in found.items()}


def on_true_positive_pair(row: OpenFalsePositive, tp_pairs: frozenset[MachinePair]) -> bool:
    """Whether an open false positive is on the machine pair of a true positive of its rule."""
    return machine_pair(row.src_ip, row.dest_ip, row.host_name) in tp_pairs


def selected(
    rows: Iterable[OpenFalsePositive],
    *,
    include_weak: bool,
    tp_pairs: frozenset[MachinePair],
    include_tp_pairs: bool = False,
    reasons: frozenset[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[OpenFalsePositive]:
    """The rows that a decision acts on.

    The group confident, and the group weak on request. A row on the machine
    pair of a true positive of the rule that stands is left out unless the
    analyst asks for it (F4): the true positive and the false positives on the
    same machines are a question for the analyst. Every caller passes the
    pairs, so no caller forgets them.

    A row that a feed lists is in no selection, whatever the caller asks for
    (answer 15 of the owner). A decision on a noisy rule does not cover a
    known bad address, so a person acknowledges that one alert.

    ``reasons`` keeps the rows whose hold reason or group is in it
    (:func:`matches_reasons`), and ``since`` and ``until`` keep the rows whose
    event time is in the window (:func:`in_window`). The window of a decision
    (bulk plan, decision 21): "older than 30 days, Acknowledge" acknowledges
    the old false positives only.
    """
    return [
        row
        for row in rows
        if not row.listed
        and (row.group == CONFIDENT or include_weak)
        and (include_tp_pairs or not on_true_positive_pair(row, tp_pairs))
        and matches_reasons(row, reasons)
        and in_window(row, since, until)
    ]


def feed_hold_words(count: int, *, rules: bool = False) -> str:
    """The alerts that a decision leaves open for a feed hit, and the way to acknowledge one.

    ``rules`` words the count of a bulk press, which can act on many rules.
    """
    if count <= 0:
        return ""
    of = "" if rules else " of this rule"
    if count == 1:
        return (
            f"soc-ai leaves 1 alert{of} open, because a blocklist or a MISP event "
            "lists an indicator of the alert. To acknowledge it, select it on the Alerts page "
            "and press Acknowledge."
        )
    return (
        f"soc-ai leaves {count:,} alerts{of} open, because a blocklist or a MISP "
        "event lists an indicator of each one. To acknowledge one of them, select it on the "
        "Alerts page and press Acknowledge."
    )


def not_counted_words(count: int, *, capped: bool = False, standing: bool = False) -> str:
    """The sentences of the open alerts that the plan of an Acknowledge did not count.

    ``capped`` tells that the scan of the grid stopped at its limit, so
    ``count`` is the least number of these alerts. ``standing`` tells that the
    decision is standing: a later sweep can acknowledge the alerts with no
    person, so the words ask for no press.
    """
    if count <= 0:
        return ""
    head = "At least " if capped else ""
    if count == 1:
        fact = f"{head}1 more alert stays open, because the button did not count it. "
        if standing:
            return fact + "The standing decision lets soc-ai acknowledge it later."
        return fact + ("To acknowledge it, select it on the Alerts page and press Acknowledge.")
    fact = f"{head}{count:,} more alerts stay open, because the button did not count them. "
    if standing:
        return fact + "The standing decision lets soc-ai acknowledge them later."
    return fact + ("To acknowledge them, select them on the Alerts page and press Acknowledge.")


@dataclass(frozen=True)
class AckPlan:
    """What a decision writes, worked out from the grid before the first write.

    ``own`` is the state that the grid states now for the alert of each
    selected investigation. ``cluster`` holds the open alerts that inherit
    the verdict of a selected investigation: the same rule and the same pair
    of machines. ``held`` counts the alerts of the cluster that the decision
    leaves open because a verdict of their own holds them. ``feed_held``
    counts the alerts that it leaves open because a feed lists an indicator:
    alerts of open false positives and alerts of the cluster.
    ``feed_held_own`` names the alerts of selected investigations among them.
    ``capped`` is true when the scan of the grid stopped at ``CLUSTER_SCAN_MAX`` events:
    more alerts can inherit the verdict.
    """

    own: dict[str, str]
    cluster: list[str]
    held: int
    capped: bool = False
    # The time of each alert to write: the event time of a selected
    # investigation, or the ``@timestamp`` of a scanned alert. The write
    # searches a narrow range around it (soc_ai.tools.ack_alert).
    times: dict[str, Any] = field(default_factory=dict)
    feed_held: int = 0
    feed_held_own: frozenset[str] = frozenset()

    @property
    def own_open(self) -> int:
        """The alerts of the selected investigations that the grid holds open."""
        return sum(1 for s in self.own.values() if s == rd_store.STATE_OPEN)

    @property
    def writes(self) -> list[str]:
        """The alerts to acknowledge, each once."""
        own_open = [a for a, s in self.own.items() if s == rd_store.STATE_OPEN]
        return list(dict.fromkeys([*own_open, *self.cluster]))


def _subject_keys(rule_name: str, rows: Iterable[OpenFalsePositive]) -> set[inv_svc.PairKey]:
    """The inheritance key of each row that names a subject.

    A key with no subject says only that the rule fired. It would match every
    alert of the rule with no subject, so it lends its verdict to none.
    """
    keys = {inv_svc.pair_key(rule_name, r.src_ip, r.dest_ip, r.host_name) for r in rows}
    return {key for key in keys if inv_svc.names_a_subject(key)}


def _kind_of(rows: Sequence[OpenFalsePositive]) -> str:
    """The group type of the rule on the Alerts page: a Zeek notice, else a rule name."""
    return "notice" if rows and all(r.kind == "notice" for r in rows) else "suricata"


@dataclass(frozen=True)
class ClusterScan:
    """The open alerts of a rule whose key names a subject of a scanned row.

    ``capped`` is true when the scan stopped at ``CLUSTER_SCAN_MAX`` events.
    One scan of all the rows of a rule serves each choice of the page: a
    choice keeps the alerts of its own keys (:func:`plan_from`).
    ``recorded`` holds each Zeek notice that a sweep left open for a feed hit
    and that the grid holds open now: the record and the document.
    """

    events: list[Any]
    capped: bool = False
    recorded: tuple[tuple[inv_svc.HeldInheritedAlert, Any], ...] = ()


async def _scan_cluster(
    app_state: Any, rule_name: str, rows: Sequence[OpenFalsePositive]
) -> ClusterScan | None:
    """The open alerts of the rule with the key of a row, and the open Zeek notices.

    None when the grid fails. The notices are the one of each row, and the
    ones that a sweep recorded as held (:func:`_recorded_feed_holds`). The
    scan of the rule ``zeek.notice`` finds none: no notice of the grid has that
    name. The investigation of an operational notice has it, and so has the
    one of an ATTACK notice from an earlier release. :func:`_read_notices`
    reads their documents. A later investigation of an ATTACK notice has the
    name of the notice, so the scan finds the open notices with that name.
    """
    from soc_ai.webui import alerts_query as aq  # noqa: PLC0415 - lazy
    from soc_ai.webui.autotriage import _event_key  # noqa: PLC0415 - lazy: a heavy module

    recorded = await _recorded_feed_holds(app_state, rule_name, rows)
    if recorded is None:
        return None
    keys = _subject_keys(rule_name, rows)
    if not keys:
        own = await _read_notices(app_state, rows)
        return None if own is None else ClusterScan(own, recorded=recorded)
    settings = app_state.settings
    found: list[Any] = []
    offset = 0
    capped = True
    try:
        while offset < CLUSTER_SCAN_MAX:
            page = await aq.fetch_group_events(
                app_state.elastic,
                settings,
                rule_name=rule_name,
                kind=_kind_of(rows),
                time_range=CLUSTER_RANGE,
                size=aq.MAX_EVENTS,
                offset=offset,
                time_zone=settings.so_timezone,
                hide_acked=True,
                read_indicators=True,
            )
            for event in page:
                if event.acknowledged or event.escalated:
                    continue
                if _event_key(rule_name, event) in keys:
                    found.append(event)
            if len(page) < aq.MAX_EVENTS:
                capped = False
                break
            offset += len(page)
    except Exception:
        _LOGGER.warning("rule decisions: the grid did not answer the scan of rule %r", rule_name)
        return None
    seen = {event.es_id for event in found}
    own = await _read_notices(app_state, [r for r in rows if r.alert_es_id not in seen])
    return None if own is None else ClusterScan([*found, *own], capped, recorded)


async def _read_notices(app_state: Any, rows: Sequence[OpenFalsePositive]) -> list[Any] | None:
    """The open Zeek notices of the rows, by id. None when the grid did not answer.

    The document of a notice can name an indicator that its investigation did
    not store, so the feed check of a decision needs it.
    """
    return await _read_open(
        app_state, {row.alert_es_id: row.event_at for row in rows if row.kind == "notice"}
    )


async def _read_open(app_state: Any, times: Mapping[str, datetime | None]) -> list[Any] | None:
    """The notices of ``times`` that the grid holds open now, by id. None: no answer.

    ``times`` maps each id to its event time, which narrows the search.
    """
    from soc_ai.webui import alerts_query as aq  # noqa: PLC0415 - lazy

    ids = list(times)
    settings = app_state.settings
    out: list[Any] = []
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            for start in range(0, len(ids), GRID_BATCH):
                found = await id_lookup.find_ids(
                    app_state.elastic,
                    settings.events_index_pattern,
                    ids[start : start + GRID_BATCH],
                    times=times,
                    require_complete=True,
                )
                events = [aq.event_of_hit(hit, read_indicators=True) for hit in found.hits]
                out += [e for e in events if not (e.acknowledged or e.escalated)]
    except Exception:
        _LOGGER.warning("rule decisions: the grid did not give the notices of %d rows", len(ids))
        return None
    return out


async def _feed_sources(
    db: AsyncSession,
    rule_name: str,
    keys: set[inv_svc.PairKey],
    alert_ids: Iterable[str],
    blocklist: Any,
) -> tuple[set[str], set[inv_svc.PairKey]]:
    """The alerts, and the keys of ``keys``, whose stored investigation a feed lists.

    The newest complete investigation of each alert decides. A later
    investigation that failed, runs or was cancelled, a pipeline fallback and
    an archive all take an investigation out of the open false positives.
    None of them takes back the hit that it stored. The alerts are
    ``alert_ids`` and each investigated alert of the rule with a key of
    ``keys``. An investigated alert lends its hit to the alerts with its key.
    """
    rows = await db.execute(
        select(
            Investigation.alert_es_id,
            Investigation.src_ip,
            Investigation.dest_ip,
            Investigation.host_name,
        )
        .where(
            Investigation.rule_name == rule_name,
            Investigation.status == "complete",
            Investigation.is_fallback.isnot(True),
            Investigation.is_synth_eval.isnot(True),
            inv_svc.not_backtest(),
            Investigation.kind.not_in(inv_svc.PROMOTED_KINDS),
            inv_svc.not_hunt_subject(),
            func.coalesce(Investigation.alert_es_id, "") != "",
        )
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .limit(SCAN_MAX)
    )
    ends: dict[str, tuple[inv_svc.PairKey, tuple[str | None, str | None]]] = {}
    for alert_id, src, dst, host in rows.all():
        key = inv_svc.pair_key(rule_name, src, dst, host)
        if key in keys:
            ends.setdefault(str(alert_id), (key, (src, dst)))
    own = await inv_svc.complete_verdicts_for_alerts(db, sorted({*alert_ids, *ends}))
    newest = {a: run for a, runs in own.items() if (run := inv_svc.newest_complete(runs))}
    events = await _hold_events(db, list(newest.values()))
    feeds = await feed_hold.stored_feeds(db, list(newest.values()))
    alerts = {
        alert_id
        for alert_id, run_id in newest.items()
        if _is_listed(
            events.get(run_id, []),
            feeds.get(run_id, feed_hold.NO_FEEDS),
            ends[alert_id][1] if alert_id in ends else (),
            blocklist,
        )
    }
    return alerts, {ends[a][0] for a in alerts if a in ends}


async def _held_cluster(
    db: AsyncSession,
    settings: Any,
    rule_name: str,
    events: Sequence[Any],
    selected_ids: set[str],
    listed_alerts: set[str],
) -> set[str]:
    """The alerts of the cluster that a verdict of their own holds open.

    The verdict of an alert is the run of that alert, else the run of the
    same rule and the same pair of machines. A true positive or a needs more
    info verdict holds it. A later run that failed, runs or was cancelled
    hides no such verdict: the newest complete run of the alert holds it too.
    A false positive of its own that the decision did not select holds it too:
    its acknowledge waits, was dismissed, or has weak evidence. An analyst
    verdict, and an earlier run that leaned true positive, hold it whatever
    the run says.

    A false positive and a pipeline fallback of an alert in ``listed_alerts``
    are left out here: the feed hit holds the alert, and the count of the feed
    hits states it.
    """
    ids = [e.es_id for e in events]
    if not ids:
        return set()
    direct = await inv_svc.latest_for_alerts(db, ids)
    own = await inv_svc.complete_verdicts_for_alerts(db, ids)
    keys = {
        e.es_id: inv_svc.pair_key(rule_name, e.src_ip, e.dst_ip, e.subject_host) for e in events
    }
    pairs = await inv_svc.latest_for_pairs(
        db, list(set(keys.values())), window_days=settings.webui_inherit_window_days
    )
    analyst = await inv_svc.analyst_verdicts_for_alerts(db, ids)
    earlier = await inv_svc.earlier_true_positive_runs(db, ids)
    held: set[str] = set()
    for alert_id in ids:
        run = direct.get(alert_id)
        if run is not None and run.status == "complete":
            by_feed = alert_id in listed_alerts
            if (run.verdict in _HELD_VERDICTS and not (by_feed and run.is_fallback)) or (
                run.verdict == "false_positive" and run.id not in selected_ids and not by_feed
            ):
                held.add(alert_id)
        else:
            pair = pairs.get(keys[alert_id])
            if pair is not None and (pair.verdict or "") in _HELD_VERDICTS:
                held.add(alert_id)
        if alert_id in own and own[alert_id][0][1] in _HELD_VERDICTS:
            held.add(alert_id)
        if alert_id in analyst or alert_id in earlier:
            held.add(alert_id)
    return held


async def _recorded_feed_holds(
    app_state: Any, rule_name: str, rows: Sequence[OpenFalsePositive]
) -> tuple[tuple[inv_svc.HeldInheritedAlert, Any], ...] | None:
    """The inheriting Zeek notices that a sweep left open for a feed hit, with their documents.

    The investigation of an operational Zeek notice has the name
    ``zeek.notice``, and so has the one of an ATTACK notice from an earlier
    release. No notice of the grid has that name, so the scan of that rule
    finds only the notices of the investigations. The records of the sweep
    name the others (verify of 2026-12-22, rv-hold-2: the plan counted 1 of 3
    held notices). The count writes nothing.

    A record states the hold of its sweep. The stored state of its alert can
    be minutes old, so the grid states here which notices are open now
    (pv-backend-3). Empty for a rule of another type, and None when the grid
    did not answer.
    """
    if _kind_of(rows) != "notice":
        return ()
    async with app_state.db_sessionmaker() as db:
        found = await inv_svc.held_inherited_alerts(
            db,
            window_days=app_state.settings.webui_inherit_window_days,
            rule_names=[rule_name],
        )
    held = {a.alert_es_id: a for a in found if a.reason == "ioc_hit"}
    events = await _read_open(app_state, {i: a.event_at for i, a in held.items()})
    if events is None:
        return None
    return tuple((held[e.es_id], e) for e in events if e.es_id in held)


def _recorded_listed(alert: inv_svc.HeldInheritedAlert, event: Any, blocklist: Any) -> bool:
    """Whether the feed hit of a recorded hold stands now.

    The document of the notice, or an indicator that the record names, is on
    the blocklist of now. soc-ai loads no list of the MISP events, so a hit
    that the record names as a MISP hit stands.
    """
    from soc_ai.agent.gates import MISP_FEED  # noqa: PLC0415 - lazy: a heavy module

    if any(MISP_FEED in (f.get("feeds") or ()) for f in alert.feeds):
        return True
    named = dict(feed_hold.typed_indicator(i) for i in alert.indicators)
    return feed_hold.lookup(blocklist, named).holds or _event_listed(event, blocklist)


def _event_listed(event: Any, blocklist: Any) -> bool:
    """Whether a feed lists an indicator of a scanned alert, on the blocklist of now.

    An alert whose document soc-ai cannot read counts as listed: soc-ai cannot
    say that no feed lists it.
    """
    named = getattr(event, "indicators", ())
    if named is None:
        return True
    indicators = dict(named)
    indicators.update({a: "ip" for a in (event.src_ip, event.dst_ip) if a})
    return feed_hold.lookup(blocklist, indicators).holds


async def plan_from(
    db: AsyncSession,
    settings: Any,
    rule_name: str,
    rows: Sequence[OpenFalsePositive],
    own: dict[str, str],
    scan: ClusterScan,
    *,
    listed: Sequence[OpenFalsePositive],
    blocklist: Any,
    tp_pairs: frozenset[MachinePair],
    include_tp_pairs: bool = False,
    since: datetime | None = None,
    until: datetime | None = None,
) -> AckPlan:
    """The plan of the selected ``rows`` from the grid state ``own`` and a scan.

    The cluster is each scanned alert with the key of a selected row that is
    no alert of a selected row. A verdict of its own holds an alert of the
    cluster open (:func:`_held_cluster`). An alert on the machine pair of a
    true positive of the rule stays out of the cluster unless the analyst
    asks for it (F4): the key of a row can match an alert of another host.
    ``since`` and ``until`` keep the alerts of the cluster whose time is in
    the window of the decision: a windowed decision acknowledges no alert
    outside its window.

    ``listed`` holds the open false positives of the rule that a feed lists.
    The plan writes none of their alerts and no alert with their key, as the
    sweep holds the group of such a source. The same applies to a listed
    investigation that is no open false positive now (:func:`_feed_sources`).
    An alert whose own document names an indicator on ``blocklist`` stays open
    too. ``feed_held`` counts them. For a rule of Zeek notices it also counts
    the held notices that a sweep recorded, when the grid holds them open and
    the feed hit stands now (:func:`_recorded_listed`), or when a feed lists
    the source investigation of the record.
    """
    from soc_ai.webui.autotriage import _event_key  # noqa: PLC0415 - lazy: a heavy module

    keys = _subject_keys(rule_name, rows)
    listed_keys = _subject_keys(rule_name, listed)
    listed_alerts = {r.alert_es_id for r in listed}
    # The document of an own alert can name an indicator that its investigation
    # did not store.
    own_held = frozenset(
        e.es_id for e in scan.events if e.es_id in own and _event_listed(e, blocklist)
    )
    mine = {r.alert_es_id for r in rows} | listed_alerts
    events = [
        e
        for e in scan.events
        if e.es_id not in mine
        and _event_key(rule_name, e) in keys | listed_keys
        and (include_tp_pairs or machine_pair(e.src_ip, e.dst_ip, e.subject_host) not in tp_pairs)
        and _event_in_window(e, since, until)
    ]
    fed_alerts, fed_keys = await _feed_sources(
        db,
        rule_name,
        {_event_key(rule_name, e) for e in events},
        [e.es_id for e in events],
        blocklist,
    )
    by_verdict = await _held_cluster(
        db, settings, rule_name, events, {r.id for r in rows}, fed_alerts
    )
    by_feed = {
        e.es_id
        for e in events
        if e.es_id not in by_verdict
        and (
            e.es_id in fed_alerts
            or _event_key(rule_name, e) in listed_keys | fed_keys
            or _event_listed(e, blocklist)
        )
    }
    if _kind_of([*rows, *listed]) == "notice":
        sources = {r.id for r in listed}
        recorded = {
            a.alert_es_id
            for a, event in scan.recorded
            if (a.source_id in sources or _recorded_listed(a, event, blocklist))
            and in_window(a, since, until)
            and (include_tp_pairs or machine_pair(a.src_ip, a.dest_ip, a.host_name) not in tp_pairs)
        }
        by_feed |= recorded - mine - by_verdict - {e.es_id for e in events}
    free = [e for e in events if e.es_id not in by_verdict and e.es_id not in by_feed]
    times: dict[str, Any] = {r.alert_es_id: r.event_at for r in rows if r.event_at is not None}
    times.update({e.es_id: getattr(e, "timestamp", None) for e in free})
    left_open = {
        r.alert_es_id
        for r in listed
        if in_window(r, since, until)
        and (include_tp_pairs or not on_true_positive_pair(r, tp_pairs))
    }
    return AckPlan(
        own={a: s for a, s in own.items() if a not in own_held},
        cluster=list(dict.fromkeys(e.es_id for e in free)),
        held=len({e.es_id for e in events if _event_key(rule_name, e) in keys} & by_verdict),
        capped=scan.capped,
        times=times,
        feed_held=len(left_open | own_held | by_feed),
        feed_held_own=own_held,
    )


def _event_in_window(event: Any, since: datetime | None, until: datetime | None) -> bool:
    """Whether the time of a scanned alert is in a window of naive UTC bounds.

    An alert whose time does not read is in no window that has a bound.
    """
    if since is None and until is None:
        return True
    raw = str(getattr(event, "timestamp", "") or "")
    try:
        at = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return False
    if at.tzinfo is not None:
        at = at.astimezone(UTC).replace(tzinfo=None)
    return (since is None or at >= since) and (until is None or at <= until)


async def plan_acknowledge(
    app_state: Any,
    rule_name: str,
    rows: Sequence[OpenFalsePositive],
    *,
    listed: Sequence[OpenFalsePositive],
    tp_pairs: frozenset[MachinePair],
    include_tp_pairs: bool = False,
    since: datetime | None = None,
    until: datetime | None = None,
) -> AckPlan | None:
    """The plan of a decision, or None when the grid did not answer.

    The grid states the alert of each row now, and the scan names the open
    alerts that inherit a verdict. A grid that does not answer gives no plan:
    the decision then writes nothing.
    """
    own = await read_grid_states(app_state, [r.alert_es_id for r in rows])
    if own is None:
        return None
    async with app_state.db_sessionmaker() as db:
        await rd_store.record_states(db, own, at=utcnow())
    scan = await _scan_cluster(app_state, rule_name, [*rows, *listed])
    if scan is None:
        return None
    async with app_state.db_sessionmaker() as db:
        return await plan_from(
            db,
            app_state.settings,
            rule_name,
            rows,
            own,
            scan,
            listed=listed,
            blocklist=feed_hold.loaded_blocklist(app_state),
            tp_pairs=tp_pairs,
            include_tp_pairs=include_tp_pairs,
            since=since,
            until=until,
        )


@dataclass(frozen=True)
class ChoicePlan:
    """The plan of one choice of the page: the groups that it selects."""

    include_weak: bool
    investigations: int
    plan: AckPlan
    include_tp_pairs: bool = False


# The plans of the page of a rule are as fresh as the grid state.
PLAN_MAX_AGE = STATE_MAX_AGE
# The count of a label is a promise of the next press, so it is fresher.
COUNT_MAX_AGE = timedelta(seconds=30)


async def plan_choices(
    app_state: Any,
    rule_name: str,
    rows: Sequence[OpenFalsePositive],
    *,
    tp_pairs: frozenset[MachinePair],
) -> list[ChoicePlan] | None:
    """The plan of each choice of the page of a rule, or None when the grid did not answer.

    The function of the decision (:func:`plan_from`) with the stored grid
    state of the rows: the page reads the state of each alert first
    (:func:`refresh_rule`). One scan of the grid serves every choice. The
    result stays in a cache for ``PLAN_MAX_AGE`` while the selection does not
    change, so the page stays fast.
    """
    # The blocklist itself is a part: a reload replaces the object, and the
    # plan then reads the new one.
    blocklist = feed_hold.loaded_blocklist(app_state)
    listed = [r for r in rows if r.listed]
    signature = (
        tuple(sorted((r.id, r.group, r.alert_es_id, r.listed) for r in rows)),
        tuple(sorted(tuple(sorted(pair)) for pair in tp_pairs)),
        blocklist,
    )
    cache: dict[str, tuple[float, Any, list[ChoicePlan]]] = (
        getattr(app_state, "_rule_plan_cache", None) or {}
    )
    now = time.monotonic()
    cached = cache.get(rule_name)
    if (
        cached is not None
        and cached[1] == signature
        and now - cached[0] < PLAN_MAX_AGE.total_seconds()
    ):
        return cached[2]
    scan = await _scan_cluster(app_state, rule_name, rows)
    if scan is None:
        return None
    out: list[ChoicePlan] = []
    tp_choices = (
        (False, True) if any(on_true_positive_pair(r, tp_pairs) for r in rows) else (False,)
    )
    async with app_state.db_sessionmaker() as db:
        for include_weak in (False, True):
            for include_tp in tp_choices:
                chosen = selected(
                    rows, include_weak=include_weak, tp_pairs=tp_pairs, include_tp_pairs=include_tp
                )
                own = {r.alert_es_id: r.grid_state or rd_store.STATE_OPEN for r in chosen}
                plan = await plan_from(
                    db,
                    app_state.settings,
                    rule_name,
                    chosen,
                    own,
                    scan,
                    listed=listed,
                    blocklist=blocklist,
                    tp_pairs=tp_pairs,
                    include_tp_pairs=include_tp,
                )
                taken = sum(1 for r in chosen if r.alert_es_id not in plan.feed_held_own)
                out.append(ChoicePlan(include_weak, taken, plan, include_tp))
    if len(cache) > 256:
        cache.clear()
    cache[rule_name] = (now, signature, out)
    app_state._rule_plan_cache = cache
    return out


# The severities of the hold reason ``high_stakes``.
_HIGH_SEVERITIES: frozenset[str] = frozenset({"high", "critical"})


class WriteCounts(NamedTuple):
    """The alerts that a press on one rule writes.

    ``alerts`` counts them for the default press, and ``every`` for the press
    with the weak evidence. ``high`` and ``every_high`` count the high or
    critical alerts, and the malware or exploit alerts, among them.
    ``feed_held`` counts the alerts that the default press leaves open because
    a feed lists an indicator of them. ``ids`` and ``every_ids`` name the
    alerts of the first two counts, so the press writes no other alert.
    """

    alerts: int
    every: int
    high: int
    every_high: int
    feed_held: int = 0
    # The ids of ``alerts`` and of ``every``, in the order of the writes.
    ids: tuple[str, ...] = ()
    every_ids: tuple[str, ...] = ()


def _high_writes(plan: AckPlan, rows: Sequence[OpenFalsePositive], scan: ClusterScan) -> int:
    """The high or critical alerts, and the malware or exploit alerts, that a plan writes.

    The scan states the severity of each alert. An own alert with the hold
    reason ``high_stakes`` counts too. When the grid states a lower severity
    for such an alert, its rule names malware or an exploit, and each alert of
    the rule then counts.
    """
    severity = {e.es_id: str(getattr(e, "severity", "") or "").lower() for e in scan.events}
    stakes = {r.alert_es_id for r in rows if r.reason == "high_stakes"}
    if any(severity.get(a, "high") not in _HIGH_SEVERITIES for a in stakes):
        return len(plan.writes)
    return sum(1 for a in plan.writes if a in stakes or severity.get(a) in _HIGH_SEVERITIES)


async def count_writes(
    app_state: Any,
    rule_name: str,
    confident: Sequence[OpenFalsePositive],
    weak: Sequence[OpenFalsePositive],
    *,
    listed: Sequence[OpenFalsePositive],
    tp_pairs: frozenset[MachinePair],
    since: datetime | None = None,
    until: datetime | None = None,
    fresh: bool = False,
) -> WriteCounts | None:
    """The alerts that a press on one rule writes, or None when the grid did not answer.

    The default press takes the rows ``confident``, and the option adds the
    rows ``weak``. The count is the plan of the decision (:func:`plan_from`):
    the own alerts that the grid holds open, and the open alerts that inherit
    a verdict. ``listed`` holds the open false positives of the rule that a
    feed lists: the plan leaves them, and the alerts with their key, open.
    The store alone knows one alert for each investigation, and a label with
    that count read "1 alert" for a press that wrote 25. The count stays
    in a cache for ``COUNT_MAX_AGE`` while the selection does not change,
    because the bulk bar asks again for each tick. A count of 0 stays in no
    cache: the console states that the press writes no alert, and an alert
    that opens after that line must show in the plan of the next press
    (check of 2026-12-22, S-first9-2). ``fresh`` reads the grid again: the
    press of a row follows its preview at once, and a stored count hid the
    alerts of the last seconds. The function writes nothing.
    """
    rows = [*confident, *weak]
    if not rows:
        return WriteCounts(0, 0, 0, 0)
    # The blocklist itself is a part of the key, as in :func:`plan_choices`.
    blocklist = feed_hold.loaded_blocklist(app_state)
    signature = (
        tuple(sorted((r.id, r.alert_es_id) for r in confident)),
        tuple(sorted((r.id, r.alert_es_id) for r in weak)),
        tuple(sorted(tuple(sorted(pair)) for pair in tp_pairs)),
        since,
        until,
        tuple(sorted((r.id, r.alert_es_id) for r in listed)),
        blocklist,
    )
    cache: dict[str, tuple[float, Any, WriteCounts]] = (
        getattr(app_state, "_rule_count_cache", None) or {}
    )
    now = time.monotonic()
    cached = cache.get(rule_name)
    if (
        not fresh
        and cached is not None
        and cached[1] == signature
        and now - cached[0] < COUNT_MAX_AGE.total_seconds()
    ):
        return cached[2]
    own = await read_grid_states(app_state, [r.alert_es_id for r in rows])
    if own is None:
        return None
    scan = await _scan_cluster(app_state, rule_name, [*rows, *listed])
    if scan is None:
        return None
    counts: list[tuple[tuple[str, ...], int, int]] = []
    async with app_state.db_sessionmaker() as db:
        for chosen in (list(confident), rows) if weak else (rows,):
            plan = await plan_from(
                db,
                app_state.settings,
                rule_name,
                chosen,
                {r.alert_es_id: own[r.alert_es_id] for r in chosen if r.alert_es_id in own},
                scan,
                listed=listed,
                blocklist=blocklist,
                tp_pairs=tp_pairs,
                since=since,
                until=until,
            )
            counts.append(
                (tuple(write_order(plan)), _high_writes(plan, chosen, scan), plan.feed_held)
            )
    (ids, high, feed_held), (every_ids, every_high, _) = counts[0], counts[-1]
    found = WriteCounts(len(ids), len(every_ids), high, every_high, feed_held, ids, every_ids)
    if not ids:
        return found
    if len(cache) > 256:
        cache.clear()
    cache[rule_name] = (now, signature, found)
    app_state._rule_count_cache = cache
    return found


async def _ack_report(
    app_state: Any,
    alert_ids: Sequence[str],
    *,
    session_id: str,
    user: str,
    times: Mapping[str, Any] | None = None,
    since: float | None = None,
    rule_name: str | None = None,
) -> AckReport:
    """Acknowledge each alert through the one bounded fan-out of the bulk verbs.

    :func:`soc_ai.webui.bulk_writes.ack_bounded`: a failure that every next
    write meets too stops the writes. The audit trail refused the intent
    record, or Security Onion refused or did not answer
    (:func:`soc_ai.tools.write_exec.systemic_failure`). Each alert with no
    write yet is then ``held_back`` with no write, for the same cause. The
    writes that already run at that time end as they end. Review 2026-12-12:
    on an audit outage the decision made one aborted write for each of its
    alerts. ``times`` holds the time of each alert, so each write searches a
    narrow range. ``since`` is the :func:`time.monotonic` time from before the
    read of the plan, and ``rule_name`` names the Alerts row of the alerts.
    """
    from soc_ai.webui.bulk_writes import ack_bounded  # noqa: PLC0415 - lazy

    report = await ack_bounded(
        app_state,
        alert_ids,
        session_id=session_id,
        user=user,
        times=times,
        since=since,
        rules=rule_name,
    )
    if report.cause is not None:
        _LOGGER.warning(
            "rule decisions: an acknowledge failed, and each next acknowledge fails too. "
            "The cause is %s. %d alerts get no write and are not acknowledged.",
            report.cause,
            len(report.held_back),
        )
    return report


async def _ack_each(
    app_state: Any, alert_ids: Sequence[str], *, session_id: str, user: str
) -> dict[str, bool]:
    """Acknowledge each alert through the audited write path. True for each write that landed.

    :func:`_ack_report` as a map: an alert that the grid holds acknowledged
    after the write is True, and each other alert is False.
    """
    report = await _ack_report(app_state, alert_ids, session_id=session_id, user=user)
    landed = report.landed()
    return {alert_id: landed.get(alert_id, False) for alert_id in dict.fromkeys(alert_ids)}


def receipt(
    row: OpenFalsePositive,
    *,
    decision_id: int,
    by: str,
    at: str,
    already: bool,
    rechecked: bool = False,
) -> dict[str, Any]:
    """The ``action_executed`` receipt that closes the Acknowledge of one investigation.

    ``alert`` states what the decision did to the alert: "written", "already",
    or None. ``rechecked`` is a write with no answer that a read then found
    acknowledged. The read does not say who acknowledged the alert, so the
    receipt claims no write (panel of 1.6.2, F6).
    """
    from soc_ai.api.webui._timeline import (  # noqa: PLC0415 - lazy: the api package imports this module
        _ACTION_TITLE,
        _action_identity,
    )

    payload: dict[str, Any] = {
        "index": row.action_index,
        "action_key": _action_identity(row.action),
        "tool_name": "ack_alert",
        "title": _ACTION_TITLE["ack_alert"],
        "success": True,
        "by": by,
        "at": at,
        "detail": RECEIPT_DETAIL,
        "rule_decision": decision_id,
        "rule_key": rule_key(row.rule_name),
        "alert": "already" if already else None if rechecked else "written",
    }
    if already:
        payload["note"] = "already_acknowledged"
    return payload


async def _write_receipts(
    app_state: Any,
    rows: Sequence[OpenFalsePositive],
    *,
    decision_id: int,
    by: str,
    acknowledged: set[str],
    already: set[str],
    rechecked: Collection[str] = (),
) -> int:
    """One receipt on each row whose alert the grid now holds acknowledged. The count."""
    from soc_ai.api.webui._shared import _iso_utc  # noqa: PLC0415 - lazy

    done = [r for r in rows if r.alert_es_id in acknowledged or r.alert_es_id in already]
    if not done:
        return 0
    at = _iso_utc(utcnow())
    async with app_state.db_sessionmaker() as db:
        # One order of the investigations for every writer of several, so two
        # of them on PostgreSQL wait on the index entries in one order.
        for row in sorted(done, key=lambda r: r.id):
            await inv_svc.add_event(
                db,
                row.id,
                "action_executed",
                receipt(
                    row,
                    decision_id=decision_id,
                    by=by,
                    at=at,
                    already=row.alert_es_id in already,
                    rechecked=row.alert_es_id in rechecked,
                ),
            )
        await db.commit()
    return len(done)


async def _audit_result(app_state: Any, payload: dict[str, Any], by: str) -> None:
    """The record of what the background work wrote. Best effort: the writes are done."""
    try:
        audit = getattr(app_state, "audit", None)
        if audit is not None:
            await audit.log_kind(AUDIT_SESSION, "rule_decision_result", payload, user=by)
    except Exception:
        _LOGGER.warning("rule_decision_result audit write failed (continuing)", exc_info=True)


def _budget_detail(budget: int | None) -> dict[str, int]:
    """The key of ``detail`` that keeps the budget of alerts of a decision. Empty for none."""
    return {} if budget is None else {rd_store.DETAIL_MAX_ALERTS: budget}


def write_order(plan: AckPlan) -> list[str]:
    """The alerts of the plan in the order of the writes under a budget.

    The own alerts come first, then the oldest alerts of the cluster: the
    scan gives the newest first.
    """
    writes = plan.writes
    return [*writes[: plan.own_open], *reversed(writes[plan.own_open :])]


def _within_budget(
    plan: AckPlan, budget: int | None, counted: frozenset[str] | None, detail: dict[str, Any]
) -> list[str]:
    """The alerts that the decision writes. ``detail["over_budget"]`` counts the rest of the plan.

    ``counted`` names the alerts that the plan of the press counted for
    the rule. Any other alert opened after that plan, or the caps of the
    press cut it, so it stays open. An alert past the budget stays open too.
    Each alert that stays open gets no write, and its investigation stays open.
    """
    writes = [a for a in write_order(plan) if counted is None or a in counted][:budget]
    over = len(plan.writes) - len(writes)
    if over:
        detail["over_budget"] = over
    return writes


async def _plan_decision(
    app_state: Any,
    rule_name: str,
    *,
    include_weak: bool,
    include_tp_pairs: bool,
    window: rd_store.DecisionWindow,
) -> tuple[list[OpenFalsePositive], AckPlan | None]:
    """The rows that a decision selects now, and its plan. None: the grid did not answer."""
    async with app_state.db_sessionmaker() as db:
        # The pairs are read again here, as the selection: a true positive
        # that came after the press still keeps its machines out.
        tp_pairs = await true_positive_pairs(db, rule_name)
        every = await open_false_positives(
            db,
            threshold=_threshold(app_state),
            rule_names=[rule_name],
            blocklist=feed_hold.loaded_blocklist(app_state),
        )
    rows = selected(
        every,
        include_weak=include_weak,
        tp_pairs=tp_pairs,
        include_tp_pairs=include_tp_pairs,
        reasons=frozenset(window.reasons) or None,
        since=window.since,
        until=window.until,
    )
    # No decision lifts a feed hit. The hit of an investigation outside the
    # window still holds the alerts that inherit its verdict.
    listed = [row for row in every if row.listed]
    if not rows and not listed:
        return rows, AckPlan({}, [], 0)
    plan = await plan_acknowledge(
        app_state,
        rule_name,
        rows,
        listed=listed,
        tp_pairs=tp_pairs,
        include_tp_pairs=include_tp_pairs,
        since=window.since,
        until=window.until,
    )
    if plan is None and not rows:
        # Nothing to write, so a grid that does not answer fails nothing. The
        # count then holds the alerts of the investigations only.
        plan = AckPlan({}, [], 0, feed_held=len({row.alert_es_id for row in listed}))
    return rows, plan


def _failure_detail(report: AckReport) -> dict[str, Any]:
    """The stop of the fan-out and the parts of its failures, for a bulk press.

    The press replays the decision: a systemic cause holds back the later
    rules, and ``refused`` counts the writes that Security Onion answered
    with an error.
    """
    detail: dict[str, Any] = {}
    if report.cause is not None:
        detail["cause"] = report.cause
        if report.answered:
            detail["answered"] = True
    parts = {
        "held_back": report.held_back,
        "unconfirmed": report.unconfirmed,
        "refused": report.refused,
    }
    detail.update({key: len(ids) for key, ids in parts.items() if ids})
    return detail


async def execute(app_state: Any, decision_id: int) -> None:
    """Carry out one decision in the background, then store and audit the result.

    The selection is read again here: the decision never takes a list from
    the client. A grid that does not answer before the first write gives the
    state ``failed`` with ``unread`` and no write and no receipt. Each write
    has its own audit records. Each investigation whose alert the grid then
    holds acknowledged gets a receipt, so no page offers its Acknowledge.

    A decision that writes nothing has no work here (RU1). ``leave_open``
    returns before the first read, so no caller can make it acknowledge.

    A decision of the rule page or of a bulk press names the alerts that its
    button counted. A decision of a bulk press also holds a budget of alerts
    (:func:`soc_ai.store.rule_decisions.decision_max_alerts`). The work then
    writes the first alerts of the plan up to the budget, the own alerts
    before the oldest of the cluster, and only the alerts that the press
    counted for the rule (:func:`soc_ai.store.rule_decisions.decision_counted`).
    ``detail["over_budget"]`` counts the rest.
    """
    maker = app_state.db_sessionmaker
    async with maker() as db:
        row = await db.get(RuleDecision, decision_id)
        if row is None or row.decision not in rd_store.WRITING_DECISIONS:
            return
        rule_name, by, include_weak = row.rule_name, row.decided_by, bool(row.include_weak)
        include_tp = rd_store.includes_true_positive_pairs(row)
        # The window of the decision (bulk plan, decision 21), read again here
        # with the selection: the work acts on the window of the press.
        # The budget of alerts of a bulk press (decision 29): the own alerts
        # and the inherited cluster together write no more than it.
        window, budget = rd_store.decision_window(row), rd_store.decision_max_alerts(row)
        counted = rd_store.decision_counted(row)
    detail: dict[str, Any] = {rd_store.DETAIL_TP_PAIRS: True} if include_tp else {}
    detail.update(window.to_detail(), **_budget_detail(budget))
    state = rd_store.STATE_FAILED
    acked: set[str] = set()
    failed: set[str] = set()
    receipts = 0
    since = time.monotonic()
    try:
        rows, plan = await _plan_decision(
            app_state,
            rule_name,
            include_weak=include_weak,
            include_tp_pairs=include_tp,
            window=window,
        )
        detail["selected"] = len(rows)
        if plan is None:
            detail["unread"] = True
        else:
            report = await _ack_report(
                app_state,
                _within_budget(plan, budget, counted, detail),
                session_id=f"rule-decision:{decision_id}",
                user=by,
                times=plan.times,
                since=since,
                rule_name=rule_name,
            )
            results = report.landed()
            acked = {a for a, ok in results.items() if ok}
            failed = {a for a, ok in results.items() if not ok}
            detail.update(_failure_detail(report))
            already = {a for a, s in plan.own.items() if s == rd_store.STATE_ACKNOWLEDGED}
            if acked:
                async with maker() as db:
                    await rd_store.record_states(
                        db, dict.fromkeys(acked, rd_store.STATE_ACKNOWLEDGED), at=utcnow()
                    )
            receipts = await _write_receipts(
                app_state,
                rows,
                decision_id=decision_id,
                by=by,
                acknowledged=acked,
                # An alert that another press wrote after the plan: the
                # receipt claims no write of this decision (L13).
                already=already | set(report.already_acknowledged),
                rechecked=report.rechecked,
            )
            detail.update(
                held=plan.held,
                held_feed=plan.feed_held,
                cluster=len(plan.cluster),
                already=len(already),
                capped=plan.capped,
            )
            state = rd_store.STATE_FAILED if failed and not acked else rd_store.STATE_DONE
    except Exception as exc:
        _LOGGER.warning("rule decisions: decision %s failed", decision_id, exc_info=True)
        detail["error"] = type(exc).__name__
    try:
        async with maker() as db:
            await rd_store.finish(
                db,
                decision_id,
                state=state,
                alerts=len(acked),
                failed=len(failed),
                investigations=receipts,
                detail=detail,
                at=utcnow(),
            )
    except Exception:
        # The writes and their audit records stand. The record keeps the
        # state "acknowledging", and the hold on a new decision of the rule
        # ends after RUNNING_HOLD of the route.
        _LOGGER.warning("rule decisions: the result of decision %s is not stored", decision_id)
    await _audit_result(
        app_state,
        {
            "decision_id": decision_id,
            "rule_name": rule_name,
            "state": state,
            "alerts": len(acked),
            "failed": len(failed),
            "investigations": receipts,
            **detail,
        },
        by,
    )
    invalidate(app_state)


# ── The standing decision (RS5) ────────────────────────────────────────────

# The actor of an end that no person made.
SYSTEM_ACTOR = "soc-ai"


async def settle_decisions(app_state: Any) -> list[RuleDecision]:
    """End each decision with a term whose term is over or whose rule got a true positive.

    Each end gets the audit record ``rule_decision_ended``, best effort: the
    end is already stored.
    """
    async with app_state.db_sessionmaker() as db:
        ended = await rd_store.settle(db, now=utcnow())
        records = [
            {
                "decision_id": int(row.id),
                "rule_name": row.rule_name,
                "decision": row.decision,
                "cause": row.end_cause,
                "ended_at": row.ended_at.isoformat() if row.ended_at else None,
            }
            for row in ended
        ]
    audit = getattr(app_state, "audit", None)
    for record in records:
        try:
            if audit is not None:
                await audit.log_kind(
                    AUDIT_SESSION, "rule_decision_ended", record, user=SYSTEM_ACTOR
                )
        except Exception:
            _LOGGER.warning("rule_decision_ended audit write failed (continuing)", exc_info=True)
    if ended:
        invalidate(app_state)
    return ended


async def standing_for_rules(maker: Any, rule_names: Iterable[str]) -> dict[str, int] | None:
    """The id of the standing decision in force for each rule that has one.

    None when the store did not answer. The caller then holds every write
    that a standing decision would allow.
    """
    wanted = sorted({r for r in rule_names if r})
    if maker is None or not wanted:
        return {}
    out: dict[str, int] = {}
    try:
        async with maker() as db:
            now = utcnow()
            for rule_name in wanted:
                row = await rd_store.in_force(db, rule_name, now=now)
                if row is not None:
                    out[rule_name] = int(row.id)
    except Exception:
        _LOGGER.warning("rule decisions: the standing decisions are unreadable", exc_info=True)
        return None
    return out


async def count_under(maker: Any, counts: dict[int, int]) -> None:
    """Add the acknowledges under each standing decision. Best effort."""
    if maker is None:
        return
    try:
        async with maker() as db:
            for decision_id, count in counts.items():
                await rd_store.count_acknowledged(db, decision_id, count)
    except Exception:
        _LOGGER.warning("rule decisions: the count under a decision failed", exc_info=True)


# ── The cache of the summary ───────────────────────────────────────────────


async def note_acknowledged(
    app_state: Any, alert_ids: Iterable[str], *, held_only: bool = False
) -> None:
    """Store that the grid holds these alerts as acknowledged, and read the rules afresh.

    Call it after a confirmed acknowledge. Before, the lines of a held alert
    stayed until the background read of its state, up to 5 minutes later.
    ``held_only`` keeps the alerts that a hold record names. The inherited
    fan-out writes many alerts, and no page reads the state of the others.
    Best-effort: the write landed, so this never raises.
    """
    ids = list(dict.fromkeys(a for a in alert_ids if a))
    if not ids:
        return
    try:
        async with app_state.db_sessionmaker() as db:
            if held_only:
                named = {
                    a.alert_es_id
                    for a in await inv_svc.held_inherited_alerts(
                        db, window_days=app_state.settings.webui_inherit_window_days
                    )
                }
                ids = [a for a in ids if a in named]
            await rd_store.record_states(
                db, dict.fromkeys(ids, rd_store.STATE_ACKNOWLEDGED), at=utcnow()
            )
        invalidate(app_state)
    except Exception:
        _LOGGER.warning(
            "rule decisions: the state of %d acknowledged alerts is not stored",
            len(ids),
            exc_info=True,
        )


def invalidate(app_state: Any) -> None:
    """Drop the cached summary of the open false positives: the next read is fresh."""
    if app_state is not None and hasattr(app_state, "_rule_summary_cache"):
        app_state._rule_summary_cache = None


__all__ = [
    "ACK_CONCURRENCY",
    "AUDIT_SESSION",
    "CLUSTER_DAYS",
    "CLUSTER_RANGE",
    "CLUSTER_SCAN_MAX",
    "CONFIDENT",
    "CONFIDENT_REASONS",
    "GRID_BATCH",
    "GROUPS",
    "HOLD_LABELS",
    "HOLD_LABELS_PAST",
    "PLAN_MAX_AGE",
    "REASON_AUTO_ACK_FAILED",
    "REASON_AUTO_ACK_OFF",
    "REASON_FILTERS",
    "RECEIPT_DETAIL",
    "SCAN_MAX",
    "STATE_MAX_AGE",
    "STEP_MAX",
    "SYSTEM_ACTOR",
    "WEAK",
    "AckPlan",
    "AcknowledgesAlone",
    "ChoicePlan",
    "ClusterScan",
    "MachinePair",
    "OpenFalsePositive",
    "acknowledges_alone",
    "background_step",
    "by_rule",
    "count_under",
    "execute",
    "feed_hold_words",
    "group_of",
    "hold_label",
    "in_group",
    "in_window",
    "invalidate",
    "machine_pair",
    "matches_reasons",
    "median_confidence",
    "not_counted_words",
    "note_acknowledged",
    "on_true_positive_pair",
    "open_false_positives",
    "plan_acknowledge",
    "plan_choices",
    "plan_from",
    "read_at",
    "read_grid_states",
    "reason_rank",
    "receipt",
    "refresh_rule",
    "refresh_states",
    "rule_from_key",
    "rule_href",
    "rule_key",
    "selected",
    "selection_conds",
    "settle_decisions",
    "stale_alerts",
    "standing_for_rules",
    "true_positive_pairs",
    "true_positive_pairs_of",
    "write_order",
]
