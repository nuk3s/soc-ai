"""The facts of a row of failed investigations (lab round 2026-11-22, QU5).

The rows of the failed view read "Failed. No investigation reached a
verdict." and stated no cause. No surface said whether soc-ai retries the
alert by itself, or whether a later investigation already gave the alert a
verdict (usability study 2026-11-22, B9). Each failed row now carries the
cause in one sentence, the verdict of a later investigation of the same
alert, or a later verdict that the alert inherits by the pair key. The view
states the retry rule from the settings in force.

The readers are batch reads for one page: one read of the error events, one
read of the later runs and one read of the pair keys.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select

from soc_ai.api.webui import _timeline
from soc_ai.campaigns.facts import chunked
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation, InvestigationEvent
from soc_ai.triage_models import is_pipeline_fallback
from soc_ai.webui import alerts_query as aq
from soc_ai.webui import autotriage_health

# The cause of a failed run in one sentence, by the class of
# :func:`_timeline._failure_kind`. Each is the first sentence of the cause on
# the failed-run card of the investigation page
# (frontend/src/lib/runFailure.ts, CAUSE). A test holds the two equal.
FAILURE_CAUSES: dict[str, str] = {
    "gateway": "The model gateway did not answer.",
    "token_limit": "The model hit its output limit before it wrote a verdict.",
    "time_limit": "The investigation hit its time limit before it reached a verdict.",
    "stopped": "The investigation stopped before it reached a verdict.",
    "grid": "The grid did not answer.",
    "other": "The investigation stopped on an error before it reached a verdict.",
}
# The causes that the card states apart from the classes. A restart and a
# cancel have their own status, and the failed view holds neither.
ALERT_GONE = "alert_gone"
UNRECORDED = "unrecorded"
OTHER_CAUSES: dict[str, str] = {
    ALERT_GONE: "The grid no longer holds the alert or the hunt of the investigation.",
    UNRECORDED: "soc-ai recorded no cause.",
}

# Where a later verdict comes from.
SOURCE_ALERT = "alert"
SOURCE_PAIR = "pair"


class LaterVerdictOut(BaseModel):
    """A verdict that an investigation started after a failed one gave its alert.

    ``source`` is ``alert`` for a later investigation of the same alert, and
    ``pair`` for a later investigation of another alert with the same rule,
    source and target, whose verdict the alert inherits
    (:func:`soc_ai.store.investigations.latest_for_pairs`, the rule of the
    Alerts list and of the sweep). ``at`` is when that investigation started,
    ISO-8601 UTC.
    """

    investigationId: str
    verdict: str
    confidence: float | None = None
    source: str
    at: str | None = None


class RetryRuleOut(BaseModel):
    """The retry rule of a failed alert, from the settings in force.

    ``enabled`` is the setting of Continuous Auto-Investigate: only a
    scheduled sweep retries a failed alert. ``sweepMinutes`` is the time
    between two sweeps, and ``sweepWindow`` the alerts that a sweep reads, in
    the range words of the console. ``firstWaitMinutes`` is the wait before
    the first retry, and each next wait doubles. ``limit`` is the count of
    those retries. After the limit, one retry starts every ``slowWaitHours``.
    ``sentence`` states the rule in words.
    """

    enabled: bool
    sweepMinutes: int
    sweepWindow: str
    firstWaitMinutes: int
    slowWaitHours: int
    limit: int
    sentence: str


@dataclasses.dataclass(frozen=True)
class FailedFacts:
    """The cause of one failed run, its class, and the later verdict of its alert."""

    kind: str
    cause: str
    later: LaterVerdictOut | None


def _range_words(window: str) -> str:
    """A range word as words: "24h" is "the last 24 hours"."""
    units = {"m": ("minute", "minutes"), "h": ("hour", "hours"), "d": ("day", "days")}
    number, unit = window[:-1], window[-1:]
    if not number.isdigit() or unit not in units:
        return f"the range {window}"
    n = int(number)
    return f"the last {n} {units[unit][0] if n == 1 else units[unit][1]}"


def retry_rule(settings: Any) -> RetryRuleOut:
    """The retry rule in force. The scheduled sweep reads :data:`aq.DEFAULT_RANGE`."""
    enabled = bool(getattr(settings, "auto_triage_schedule_enabled", False))
    minutes = int(getattr(settings, "auto_triage_schedule_interval_minutes", 5))
    limit = int(getattr(settings, "auto_triage_retry_limit", 2))
    return RetryRuleOut(
        enabled=enabled,
        sweepMinutes=minutes,
        sweepWindow=aq.DEFAULT_RANGE,
        firstWaitMinutes=int(autotriage_health.RETRY_FIRST_WAIT.total_seconds() // 60),
        slowWaitHours=int(autotriage_health.RETRY_SLOW_WAIT.total_seconds() // 3600),
        limit=limit,
        sentence=autotriage_health.retry_rule_sentence(
            enabled=enabled,
            interval_minutes=minutes,
            limit=limit,
            window_words=_range_words(aq.DEFAULT_RANGE),
        ),
    )


def cause_of(inv: Any, events: Sequence[Any]) -> tuple[str, str]:
    """(class, sentence) of the cause of a failed run.

    A pipeline fallback reads the marker of its report. Every other failed
    run reads its last ``error`` event, the record of the failed-run card
    (:func:`_timeline._failure_out`).
    """
    report = inv.report if isinstance(inv.report, dict) else {}
    if is_pipeline_fallback(report):
        marker = report.get("resolution") or {}
        hint = str(marker.get("hint") or "")
        kind = _timeline._failure_kind(
            {"phase": marker.get("phase"), "hint": hint}, str(marker.get("error_type") or ""), hint
        )
        kind = kind if kind in FAILURE_CAUSES else "other"
        return kind, FAILURE_CAUSES[kind]
    failure = _timeline._failure_out("error", list(events))
    if failure is None:
        return UNRECORDED, OTHER_CAUSES[UNRECORDED]
    if failure.permanent:
        return ALERT_GONE, OTHER_CAUSES[ALERT_GONE]
    kind = failure.kind if failure.kind in FAILURE_CAUSES else "other"
    return kind, FAILURE_CAUSES[kind]


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


def _has_verdict(verdict: str | None) -> bool:
    return bool((verdict or "").strip()) and verdict != "untriaged"


async def _error_events(db: Any, run_ids: Sequence[str]) -> dict[str, list[Any]]:
    out: dict[str, list[Any]] = {}
    for ids in chunked(sorted(set(run_ids))):
        rows = await db.scalars(
            select(InvestigationEvent)
            .where(InvestigationEvent.investigation_id.in_(ids), InvestigationEvent.kind == "error")
            .order_by(InvestigationEvent.sequence, InvestigationEvent.id)
        )
        for event in rows.all():
            out.setdefault(str(event.investigation_id), []).append(event)
    return out


async def _later_of_alert(
    db: Any, runs: Sequence[Any], groups: Mapping[str, str | None], refs: Sequence[Any]
) -> dict[str, LaterVerdictOut]:
    """The newest later run with a verdict in the group of each failed run."""
    by_group: dict[str, list[Any]] = {}
    for ref in refs:
        if ref.alert_es_id and (ref.status == "complete" or ref.analyst_set):
            by_group.setdefault(str(ref.alert_es_id), []).append(ref)
    wanted: dict[str, list[str]] = {}
    for inv in runs:
        group = groups.get(str(inv.id))
        if not group:
            continue
        wanted[str(inv.id)] = [
            str(ref.id)
            for ref in by_group.get(group, [])
            if str(ref.id) != str(inv.id) and ref.created_at > inv.created_at
        ]
    ids = sorted({i for found in wanted.values() for i in found})
    later: dict[str, Any] = {}
    for chunk in chunked(ids):
        rows = await db.execute(
            select(
                Investigation.id,
                Investigation.verdict,
                Investigation.confidence,
                Investigation.created_at,
            ).where(
                Investigation.id.in_(chunk),
                Investigation.is_fallback.isnot(True),
                inv_svc.not_backtest(),
            )
        )
        later.update({str(row.id): row for row in rows.all() if _has_verdict(row.verdict)})
    out: dict[str, LaterVerdictOut] = {}
    for run_id, found in wanted.items():
        held = [later[i] for i in found if i in later]
        if not held:
            continue
        newest = max(held, key=lambda row: (row.created_at, str(row.id)))
        out[run_id] = LaterVerdictOut(
            investigationId=str(newest.id),
            verdict=str(newest.verdict),
            confidence=newest.confidence,
            source=SOURCE_ALERT,
            at=_iso(newest.created_at),
        )
    return out


async def _later_of_pair(db: Any, settings: Any, runs: Sequence[Any]) -> dict[str, LaterVerdictOut]:
    """A later verdict that the alert of each failed run inherits by the pair key."""
    keyed = {
        str(inv.id): inv_svc.pair_key(inv.rule_name, inv.src_ip, inv.dest_ip, inv.host_name)
        for inv in runs
        if inv.rule_name and inv.kind != "hunt" and not inv_svc.is_hunt_subject(inv)
    }
    if not keyed:
        return {}
    found = await inv_svc.latest_for_pairs(
        db,
        sorted(set(keyed.values())),
        window_days=int(getattr(settings, "webui_inherit_window_days", 7)),
    )
    by_id = {str(inv.id): inv for inv in runs}
    out: dict[str, LaterVerdictOut] = {}
    for run_id, key in keyed.items():
        hit = found.get(key)
        inv = by_id[run_id]
        if hit is None or str(hit.id) == run_id or not _has_verdict(hit.verdict):
            continue
        if hit.created_at <= inv.created_at:
            continue
        out[run_id] = LaterVerdictOut(
            investigationId=str(hit.id),
            verdict=str(hit.verdict),
            confidence=hit.confidence,
            source=SOURCE_PAIR,
            at=_iso(hit.created_at),
        )
    return out


async def failed_facts(
    db: Any,
    settings: Any,
    runs: Sequence[Any],
    groups: Mapping[str, str | None],
    refs: Sequence[Any],
) -> dict[str, FailedFacts]:
    """The facts of each failed run, by run id.

    ``groups`` maps each run id to the key of its group, the key of the
    primacy rule. ``refs`` holds every run of those groups
    (:class:`soc_ai.store.investigations.RunRef`). A later investigation of
    the same alert comes first. A later verdict by the pair key counts only
    when the alert has none of its own.
    """
    if not runs:
        return {}
    events = await _error_events(db, [str(inv.id) for inv in runs])
    of_alert = await _later_of_alert(db, runs, groups, refs)
    of_pair = await _later_of_pair(db, settings, [i for i in runs if str(i.id) not in of_alert])
    out: dict[str, FailedFacts] = {}
    for inv in runs:
        kind, cause = cause_of(inv, events.get(str(inv.id), []))
        run_id = str(inv.id)
        out[run_id] = FailedFacts(
            kind=kind, cause=cause, later=of_alert.get(run_id) or of_pair.get(run_id)
        )
    return out
