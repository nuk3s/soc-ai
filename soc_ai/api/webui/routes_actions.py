"""Verdict/action mutations: execute-action, resolve, override."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import time
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal
from uuid import uuid4
from weakref import WeakValueDictionary

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from soc_ai.agent.gates import ioc_hit_indicators
from soc_ai.api.bounds import StoreInt
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.security import identify_caller
from soc_ai.api.webui import _timeline, action_rules
from soc_ai.api.webui import _verdict_card as verdict_card
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import (
    _iso_utc,
    router,
)
from soc_ai.api.webui._timeline import (
    _ACTION_TITLE,
    _action_identity,
    _executed_actions,
)
from soc_ai.api.webui.routes_alert_actions import ACK_COUNT_CHANGED, PAIR_ALERTS_CAP
from soc_ai.audit.write_health import AUDIT_FAILING
from soc_ai.campaigns import case as campaign_case
from soc_ai.campaigns import refresh as campaign_refresh
from soc_ai.campaigns import service as campaign_svc
from soc_ai.campaigns.member_actions import SETTLED_BY_READ
from soc_ai.config import Settings
from soc_ai.demo.guard import DEMO_READ_ONLY_HINT, is_demo
from soc_ai.run_meter import start_search_meter
from soc_ai.so_client import id_lookup
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import authorized_activity as authorized_svc
from soc_ai.store import escalations as esc_svc
from soc_ai.store import event_at as event_at_rule
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_marks
from soc_ai.store.auth import utcnow
from soc_ai.store.models import ChatMessage, Hunt, Investigation, InvestigationEvent
from soc_ai.tools._so_api import alert_time_text
from soc_ai.tools.escalate_to_case import _EVENT_ID_RE, fit_case_description, fit_case_title
from soc_ai.tools.write_exec import (
    FINDING_CASE_TOOL,
    GRID_CHECK,
    NO_SECOND_CASE,
    SYSTEMIC_AUDIT,
    WRITE_TOOLS,
    WriteError,
    execute_write_tool,
    grid_write_record,
    refused_text,
    systemic_failure,
)
from soc_ai.webui import alerts_query as aq
from soc_ai.webui import anchor_check, case_links, pair_cases
from soc_ai.webui.chat_actions.propose import audit_record, may_press
from soc_ai.webui.inproc import caller_of
from soc_ai.webui.no_answer import (
    held_sentence,
    note_for_alert,
    pair_note,
    unconfirmed_create_sentence,
)

if TYPE_CHECKING:
    from soc_ai.api.webui.routes_alert_actions import _PairPress

_LOGGER = logging.getLogger(__name__)

# The status of a refusal of the execute route, by the code of the rule. A
# write against the analyst verdict is a conflict. An anchor the grid did not
# answer for is a grid outage: the press can work later. Every other rule is
# a bad request.
_BLOCK_STATUS = {
    action_rules.CODE_ANALYST: 409,
    action_rules.CODE_AUTHORIZED: 409,
    action_rules.CODE_CAMPAIGN: 409,
    action_rules.CODE_NO_CAMPAIGN_CASE: 409,
    action_rules.CODE_ANCHOR_UNREAD: 503,
}
# The rules whose step is on the campaign page. The refusal carries its link.
_CAMPAIGN_STEP = (action_rules.CODE_CAMPAIGN, action_rules.CODE_NO_CAMPAIGN_CASE)

# Window for the group-scoped ack below. The drawer doesn't know which time
# window the Alerts screen is showing, so use a generous fixed one — wide
# enough to cover any realistic queue view, still bounded by _ACK_CAP.
_GROUP_ACK_RANGE = "7d"
# The same window, in the words the card and the receipt use.
_GROUP_ACK_RANGE_LABEL = "the last 7 days"
# The read of the other open alerts after an acknowledge of one alert: the
# widest range of the Alerts list, and the seconds that the answer waits for it.
_COVERED_RANGE = "30d"
_COVERED_SPAN = timedelta(days=30)
_COVERED_READ_TIMEOUT_S = 3.0


# ── Advisory action execution ──────────────────────────────────────────────
# Synth-first investigations recommend write actions in the report rather than
# pausing the agent mid-run, so the analyst executes them on demand from the
# report. These run through the single audited execute_write_tool path,
# restricted to the three write tools, with the alert id defaulted from
# the investigation when the model left it off.


class ExecuteActionResult(BaseModel):
    status: str  # "executed" | "error"
    title: str
    detail: str = ""
    error: str | None = None
    # How many alerts the write reached, when it wrote to alerts. The card
    # reports it after the write (dogfood 2026-10-06, first hour S2).
    count: int | None = None
    # What an executed ack covered, from the plan that the route used: "group"
    # for the alert group of the rule, "alert" for the one alert. A press of
    # the group scope can fall back to the one alert. A press of the one alert
    # is "group" when no other alert of the rule is open. The Alerts list hides
    # the whole rule only for "group". None for every other result, and for a
    # press of the group scope that left alerts of the rule open or that read
    # only a part of the grid. A press of the group scope covers the last 7
    # days, so an older alert can stay open under "group". The list hides a row
    # only when its own window is inside the last 24 hours, and it reads again.
    covered: Literal["group", "alert"] | None = None
    # The cause of the failed writes of a group ack: "audit" or "grid", as
    # AckGroupOut.failed_cause states it. The console says it in words. None
    # for every other result: the error of one write states its own cause.
    failed_cause: Literal["audit", "grid"] | None = None
    # True when the write that stopped a group ack got no answer, as
    # AckGroupOut.failed_no_answer states it. False for every other result.
    failed_no_answer: bool = False
    # The count of the failed writes of a group ack. A failure of one alert
    # names no shared cause, so the console reads this count to keep the rule
    # on the Alerts list after a press with a failed write. The guard read
    # failed_cause, and a press of 3 of 5 alerts hid the rule (review
    # 2026-12-12, round 3). 0 for every other result.
    failed: int = 0
    # The cause of a failed write of one alert or one case: "audit" or "grid"
    # when each next write meets the same failure, else None. A bulk press
    # stops on it (review of lane C, 2026-12-15: a press of 12
    # investigations made 12 writes in an outage). The console reads the
    # sentence of ``error``, which names the cause already, and reads
    # ``failed_cause`` for a group ack only.
    write_cause: Literal["audit", "grid"] | None = None
    # 1 when the write of the one alert got no answer and the read after it
    # could not settle it: the acknowledge can have taken effect. A bulk
    # press counts the alert as not confirmed (round 2, lane 2). 0 for every
    # other result.
    unconfirmed: int = 0
    # True when an escalate got no answer from Security Onion for the create or
    # for the attach: a case can exist, or the alert can be on it. The chat
    # card then states no failure and no end (audit 2026-12-22, sem-writes-1).
    case_unconfirmed: bool = False
    # True when the action was executed before this press: soc-ai wrote
    # nothing, and ``detail`` states the earlier write. The console then names
    # no person of this press.
    repeated: bool = False


def _write_cause(error: str | None) -> Literal["audit", "grid"] | None:
    """The cause of a failed write that each next write meets too, else None."""
    cause = systemic_failure(error)
    if cause == "audit":
        return "audit"
    if cause == "grid":
        return "grid"
    return None


def _case_id_from_result(result: Any) -> str:
    """The SO case id from an ``escalate_to_case`` tool result (id/caseId/case_id)."""
    if not isinstance(result, dict):
        return ""
    return str(result.get("id") or result.get("caseId") or result.get("case_id") or "")


def _observed_case_id(events: list[Any]) -> str | None:
    """The SO case id of THIS investigation's escalate, if any.

    Scans persisted successful ``action_executed`` events for an
    ``escalate_to_case`` execution and returns the case id the system observed:
    from SO's response when the press opened the case, or from the ledger or
    the case links when the alert of the run was already on one (persisted as
    ``case_id`` in both cases). This is the first case id an
    ``add_case_comment`` action may target. The second is the case of the
    campaign that holds the investigation, and
    :func:`soc_ai.api.webui.action_rules.comment_case` picks between the two.
    ``RecommendedAction.tool_args`` is fully model-authored and
    attacker-influenceable, so the model's free-form ``case_id`` is never
    trusted as a write target (F07). Returns the most recent one, or ``None``
    when this investigation opened no case.
    """
    found: str | None = None
    for e in events:
        if e.kind != "action_executed":
            continue
        p = e.payload or {}
        if not p.get("success") or p.get("tool_name") != "escalate_to_case":
            continue
        cid = p.get("case_id")
        if isinstance(cid, str) and cid:
            found = cid
    return found


def _escalate_outcome(result: Any) -> tuple[bool, str]:
    """``(linked, sentence)`` for an ``escalate_to_case`` result.

    An escalate is three writes and only the first is guaranteed. Creating the
    case always succeeds once Security Onion answers, so reading the outcome off
    that alone reported success for a press that put the alert on nothing: on
    the range, an alert that was no longer on the grid produced a case, an
    accepted attach that attached nothing, and "Case created: ...".

    ``linked`` is the only thing that decides whether an escalate happened, and
    it is what the caller keys the count and the ledger claim on. The three
    outcomes get three different sentences:

    * attached and stamped: the ordinary escalate.
    * attached, not stamped: the alert IS case work, but Security Onion's own
      alert list still shows it untriaged, so somebody will meet it there.
    * not attached: no escalate happened, and an empty case is now sitting in
      the queue under a title that reads like an incident. Name it, because
      only the operator can close or reuse it.
    """
    if not isinstance(result, dict):
        return False, "Security Onion returned no answer to the escalate."
    case_id = _case_id_from_result(result)
    named = f"case {case_id}" if case_id else "the case"
    if not result.get("alert_linked") and result.get("attach_unknown") and case_id:
        # The attach raised and can still land, so the case is not known to be
        # empty (cloud review 3, Q16c). The claim stays in flight, and the
        # analyst gets no order to close a case that can hold the alert.
        return False, (
            f"Security Onion opened the case {case_id}. The attach of the alert got no answer. "
            "soc-ai cannot confirm that the alert is on the case. "
            f"Open case {case_id} in Security Onion to check for the alert."
        )
    if result.get("create_unknown"):
        # Security Onion took the create and named no case. No attach went
        # out, so the case links never show the case (sem-writes-2).
        return False, (
            "Security Onion accepted the case and returned no case id. "
            f"{unconfirmed_create_sentence(str(result.get('case_title') or ''))}"
        )
    if not result.get("alert_linked"):
        reason = (
            str(result.get("link_error") or "").strip().rstrip(".")
            or f"{named} exists and the alert is not attached to it"
        )
        return False, (
            f"{reason[0].upper()}{reason[1:]}. soc-ai recorded no escalation. "
            f"Close or reuse {named}."
        )
    created = (
        f"soc-ai opened the case {case_id}." if case_id else "soc-ai opened a Security Onion case."
    )
    if not result.get("marked_escalated"):
        return True, (
            f"{created} The alert is attached to it. Security Onion did not mark the "
            "alert escalated. The alert still reads as untriaged in the alert list."
        )
    # The one write of the mark sets both flags (soc_ai/tools/escalate_to_case.py).
    return True, f"{created} The alert is attached to it and marked escalated and acknowledged."


def _action_detail(
    tool_name: str, result: Any, *, case_id: str = "", comment: str | None = None
) -> str:
    """One-line, analyst-facing confirmation of what the write tool did.

    ``case_id`` is the case that the server bound a comment to. The receipt
    names that case, whatever the answer of Security Onion holds. ``comment``
    is the text that the write sent, and the receipt keeps it (CI-31).
    """
    if not isinstance(result, dict):
        return ""
    if tool_name == "ack_alert":
        return "Alert acknowledged in Security Onion."
    if tool_name == "escalate_to_case":
        return _escalate_outcome(result)[1]
    if tool_name == "add_case_comment":
        case_id = case_id or result.get("case_id") or ""
        added = f"Comment added to case {case_id}." if case_id else "Comment added to case."
        return f"{added} Text of the comment: {comment}" if comment else added
    return ""


@dataclass(frozen=True)
class _AckPlan:
    """What a group ack will write, worked out before the write.

    The card used to say "Acknowledge alert" and the server acknowledged every
    unacknowledged alert of the rule from the last 7 days, a true positive
    among them (dogfood 2026-10-06, first hour S2). The plan is what the card
    states before the click and what the write then does, so the two agree.
    """

    ids: list[str]
    # Distinct hosts among the alerts the plan writes.
    hosts: int
    # Alerts the plan leaves alone because a person has to look at them.
    held: int
    # The time of each alert of ``ids`` that the read knows: the
    # ``@timestamp`` of the event, or the event time of the own alert in the
    # store. The write searches a narrow range around it.
    times: dict[str, Any] = field(default_factory=dict)
    # True when the group holds more open alerts than one press takes
    # (``_ACK_CAP``). ``remaining`` is the count of the alerts after this
    # press, or None when the count failed (review 3, Q16b).
    more: bool = False
    remaining: int | None = None
    # The alerts of ``ids`` with an indicator on a blocklist or in a MISP
    # event, and these indicators. The press still writes them: a person
    # decides, and the scope states the hit first (audit sem-hold-4).
    listed: int = 0
    listed_indicators: tuple[str, ...] = ()
    # True when Security Onion held the alert of this investigation
    # acknowledged before the press. The receipt states it.
    own_acked: bool = False
    # False when a part of the grid did not answer the read, so the rule can
    # have open alerts that the plan does not hold.
    whole: bool = True

    @property
    def covers_rule(self) -> bool:
        """Whether a press with no failed write leaves no known or possible open alert."""
        return self.whole and not self.more and not self.held


@dataclass(frozen=True)
class _GroupAckRead:
    """The group read of an ack: the plan, and whether the grid answered.

    plan None: the ack falls back to the one alert. unread True: the grid did
    not answer the group read. verdicts_unread True: the store did not answer
    the read of the verdicts of the group, so the ack cannot tell which
    alerts to leave open (review 3, Q16a). Neither, with no plan: the group
    is empty or the rule has no Suricata name.
    """

    plan: _AckPlan | None
    unread: bool = False
    verdicts_unread: bool = False

    @property
    def others_note(self) -> str | None:
        """The sentence of a one-alert ack after a failed read of the group, or None."""
        if self.unread:
            return _ACK_OTHERS_UNREAD
        if self.verdicts_unread:
            return _ACK_VERDICTS_UNREAD
        return None


# Verdicts a group ack does not close. A true positive needs a case, and a
# needs more info verdict waits on a person.
_HELD_VERDICTS = frozenset({"true_positive", "needs_more_info"})


def _event_attr(ev: aq.AlertEvent, name: str) -> str | None:
    """One address field of an alert, read defensively: a test double or an
    older event shape may not carry it."""
    value = getattr(ev, name, None)
    return value if isinstance(value, str) and value else None


def _event_host(ev: aq.AlertEvent) -> str | None:
    """The host one alert concerns: its source address, else its machine."""
    return (
        _event_attr(ev, "src_ip") or _event_attr(ev, "host_ip") or _event_attr(ev, "subject_host")
    )


async def _held_alert_ids(
    request: Request, settings: Settings, rule_name: str, events: list[aq.AlertEvent]
) -> set[str]:
    """The alerts whose own verdict is one a group ack must not close.

    The verdict of an alert is the one the Alerts grid shows on its event row:
    the run of that exact alert, else the run of the same rule and the same
    pair of addresses. A rule-wide standing verdict is not one of these. It is
    the verdict the ack acts on. A later run that failed, runs or was cancelled
    hides no verdict: the newest complete run of the alert holds it too.
    """
    async with request.app.state.db_sessionmaker() as db:
        direct = await inv_svc.latest_for_alerts(db, [ev.es_id for ev in events])
        own = await inv_svc.complete_verdicts_for_alerts(db, [ev.es_id for ev in events])
        keys = {
            ev.es_id: inv_svc.pair_key(
                rule_name,
                _event_attr(ev, "src_ip"),
                _event_attr(ev, "dst_ip"),
                _event_attr(ev, "subject_host"),
            )
            for ev in events
        }
        pairs = await inv_svc.latest_for_pairs(
            db, list(set(keys.values())), window_days=settings.webui_inherit_window_days
        )
    held: set[str] = set()
    for ev in events:
        run = direct.get(ev.es_id)
        if run is None or not (
            run.status == "complete" or inv_svc.failed_with_analyst_verdict(run)
        ):
            run = pairs.get(keys[ev.es_id])
        if run is not None and (run.verdict or "") in _HELD_VERDICTS:
            held.add(ev.es_id)
        if ev.es_id in own and own[ev.es_id][0][1] in _HELD_VERDICTS:
            held.add(ev.es_id)
    return held


def _recorded_hits(events: Iterable[Any]) -> tuple[str, ...]:
    """The indicators with a blocklist or MISP hit that the investigation recorded."""
    newest: Any = None
    for e in events:
        if e.kind == "enriched_alert_context":
            newest = e.payload
    return tuple(ioc_hit_indicators(newest))


def _listed_indicators(event: Any, blocklist: Any) -> list[str]:
    """The indicators of one alert that the blocklist that is loaded now holds.

    A lookup that raises gives no hit. The list warns a person before a press
    and holds no write.
    """
    out: list[str] = []
    for value, kind in getattr(event, "indicators", None) or ():
        try:
            if kind == "ip":
                found = blocklist.lookup_ip(value)
            elif kind == "domain":
                found = blocklist.lookup_domain(value)
            else:
                found = blocklist.lookup_hash(value)
        except Exception:
            _LOGGER.warning("group ack: the blocklist lookup of %r failed", value, exc_info=True)
            continue
        if found:
            out.append(value)
    return out


def _name_key(indicator: str) -> str:
    """One spelling of an indicator: a name has no case and can end with a dot."""
    return indicator.lower().rstrip(".")


def _hits_of_plan(
    request: Request,
    keep: Sequence[Any],
    ids: Sequence[str],
    own_alert_id: str | None,
    own_hits: Sequence[str],
) -> tuple[int, tuple[str, ...]]:
    """How many alerts of a plan have a hit, and the indicators of the hits.

    An alert has a hit when the loaded blocklist holds one of its indicators,
    or when the investigation recorded a blocklist or MISP hit on one of them
    (``own_hits``). Nothing here asks MISP for the other indicators.
    """
    blocklist = getattr(getattr(request.app.state, "enrichment", None), "blocklist", None)
    recorded = {_name_key(i) for i in own_hits}
    hits: dict[str, list[str]] = {}
    for ev in keep:
        found = _listed_indicators(ev, blocklist) if blocklist is not None else []
        found += [
            value
            for value, _kind in getattr(ev, "indicators", None) or ()
            if value not in found and _name_key(value) in recorded
        ]
        if found:
            hits[ev.es_id] = found
    if own_alert_id and own_hits and own_alert_id in ids:
        hits[own_alert_id] = [*hits.get(own_alert_id, []), *own_hits]
    return len(hits), tuple(dict.fromkeys(i for found in hits.values() for i in found))


async def _read_group(
    elastic: ElasticClient, settings: Settings, **query: Any
) -> tuple[list[aq.AlertEvent], bool]:
    """The events of a group, and whether each part of the grid answered the read.

    A skipped remote cluster gives a short answer with no error, and so does a
    failed shard under ``es_fail_on_partial_results=false``. The client notes
    what an accepted read left out on the search meter. The read has its own
    task, so its meter does not replace a meter of the caller.
    """

    async def read() -> tuple[list[aq.AlertEvent], bool]:
        meter = start_search_meter()
        events = await aq.fetch_group_events(elastic, settings, **query)
        return events, not meter.partial

    return await asyncio.create_task(read())


async def _group_ack_read(
    request: Request,
    *,
    rule_name: str,
    kind: str,
    settings: Settings,
    elastic: ElasticClient,
    own_alert_id: str | None,
    own_hits: Sequence[str] = (),
) -> _GroupAckRead:
    """Group-scoped ack: the unacked alerts of *rule_name* the ack will write.

    The recommendation card says "Acknowledge alert", but the analyst's intent
    is "this detection is handled" — a single-event ack left the rest of the
    group sitting in the queue after a successful "Executed ✓" (dogfood
    2026-07-15). Same contract as the settled bar / POST /alerts/ack-group.

    Two rules from dogfood 2026-10-06: an alert with a true positive or a needs
    more info verdict of its own is left alone, and the alert of this run is in
    the plan even when it sits outside the window, because the ack the analyst
    asked for must reach it.

    Returns no plan — so the caller falls back to the single-alert ack — both
    when the group fetch FAILED and when it came back EMPTY: an empty result is
    ambiguous (an already-clear group, OR a name that no alert of the type
    carries: an old investigation of a Zeek notice has the name "zeek.notice",
    and the read looks for it in ``notice.note``). ``kind`` is the type of the
    investigation, so a notice reads its own group (F12). The single-alert
    path is dataset-agnostic and idempotent, so it is correct for both (F28).
    A FAILED fetch also sets ``unread``: the scope read then states the alerts
    of the rule with no count, and the result of a fallback says that soc-ai
    acknowledged no other alert (owner decision 2026-11-23).
    """
    from soc_ai.api.webui.routes_alert_actions import _ACK_CAP  # noqa: PLC0415

    try:
        # One more than the cap, so the read sees that more alerts remain.
        events, whole = await _read_group(
            elastic,
            settings,
            rule_name=rule_name,
            kind=kind,
            time_range=_GROUP_ACK_RANGE,
            size=_ACK_CAP + 1,
            time_zone=settings.so_timezone,
            hide_acked=True,
            read_indicators=True,
        )
    except Exception:
        _LOGGER.warning(
            "group ack: event fetch failed for rule %r — falling back to single-alert ack",
            rule_name,
            exc_info=True,
        )
        return _GroupAckRead(plan=None, unread=True)
    if not events:
        # Ambiguous empty result — do NOT claim group success with acked=0 (that
        # falsely marks a non-Suricata alert handled while it stays unacked in SO,
        # F28). Fall back to the single-alert ack keyed on this investigation's own
        # alert_es_id, which is dataset-agnostic and idempotent.
        return _GroupAckRead(plan=None)
    more = len(events) > _ACK_CAP
    events = events[:_ACK_CAP]
    remaining = (
        await _remaining_after(settings, elastic, rule_name, kind, len(events)) if more else 0
    )
    try:
        held = await _held_alert_ids(request, settings, rule_name, events)
    except Exception:
        # The store did not answer, so the plan cannot tell an alert with a
        # true positive of its own from an open one. Fail closed: no group
        # plan, and the ack falls back to the one alert of this run. Before,
        # the plan held nothing back and named no hold, so a press closed a
        # true positive in Security Onion (review 3, Q16a).
        _LOGGER.warning("group ack: verdict lookup failed for rule %r", rule_name, exc_info=True)
        return _GroupAckRead(plan=None, verdicts_unread=True)
    keep = [ev for ev in events if ev.es_id not in held]
    ids = [ev.es_id for ev in keep]
    times: dict[str, Any] = {ev.es_id: getattr(ev, "timestamp", None) for ev in keep}
    # A grid that does not map the flag keeps an acknowledged alert in the read.
    own_acked = any(
        ev.es_id == own_alert_id and getattr(ev, "acknowledged", False) for ev in events
    )
    if own_alert_id and own_alert_id not in {ev.es_id for ev in events}:
        own_at = await inv_svc.lookup_time(request.app.state.db_sessionmaker, own_alert_id)
        own_state = await _timeline._alert_ack_state(elastic, settings, own_alert_id, at=own_at)
        own_acked = own_state is True
        # An alert that is acknowledged, or that the grid no longer holds,
        # takes no write. A write for a gone alert searched 365 days (ACK2-1).
        if own_state is not True and own_state != _timeline.ALERT_GONE_STATE:
            ids.append(own_alert_id)
            if own_at is not None:
                times[own_alert_id] = own_at
    hosts = {h for h in (_event_host(ev) for ev in keep) if h}
    listed, listed_indicators = _hits_of_plan(request, keep, ids, own_alert_id, own_hits)
    plan = _AckPlan(
        ids=ids,
        hosts=len(hosts),
        held=len(held),
        times=times,
        more=more,
        remaining=remaining,
        listed=listed,
        listed_indicators=listed_indicators,
        own_acked=own_acked,
        whole=whole,
    )
    return _GroupAckRead(plan=plan)


async def _remaining_after(
    settings: Settings, elastic: ElasticClient, rule_name: str, kind: str, taken: int
) -> int | None:
    """The open alerts of the group after a press that takes ``taken``, or None.

    The count has the filters of the read. It is a statement only: a failed
    count gives None, and the press goes on. The read already saw one more
    alert than the cap, so the answer is at least 1.
    """
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            matched = await aq.count_group_events(
                elastic,
                settings,
                rule_name=rule_name,
                kind=kind,
                time_range=_GROUP_ACK_RANGE,
                time_zone=settings.so_timezone,
                hide_acked=True,
            )
    except Exception:
        _LOGGER.info("group ack: the count of the group %r failed", rule_name, exc_info=True)
        return None
    return max(int(matched) - taken, 1)


def _alerts(n: int) -> str:
    return f"{n} alert{'s' if n != 1 else ''}"


def _hit_sentence(of: str, indicators: Sequence[str]) -> str:
    """The hit of the alerts that a press writes, with the indicators, or no words."""
    if not indicators:
        return ""
    from soc_ai.webui.rule_decisions import named_indicators  # noqa: PLC0415 - lazy

    return (
        f" A blocklist or a MISP event lists an indicator of {of}: "
        f"{named_indicators(indicators)}. Examine the hit before you acknowledge."
    )


def _ack_scope_sentence(plan: _AckPlan) -> str:
    """What the group ack will do, said before the click."""
    if not plan.ids:
        head = f"soc-ai has no alert of this rule to acknowledge from {_GROUP_ACK_RANGE_LABEL}."
    else:
        # The count of the machines in the plan. It is no filter of the write:
        # ", on 1 host" read as one (RU3c).
        hosts = f" on {plan.hosts} machine{'s' if plan.hosts != 1 else ''}" if plan.hosts else ""
        head = (
            f"Acknowledge {_alerts(len(plan.ids))} of this rule from "
            f"{_GROUP_ACK_RANGE_LABEL}{hosts}."
        )
    head += _hit_sentence(f"{plan.listed} of these alerts", plan.listed_indicators)
    if plan.held:
        head += (
            f" soc-ai leaves {_alerts(plan.held)} with a true positive or needs more "
            "info verdict open."
        )
    if plan.more:
        head += f" {_ack_cap_sentence(plan)}"
    return head


def _ack_cap_sentence(plan: _AckPlan) -> str:
    """The alerts of the group that one press does not take (review 3, Q16b)."""
    from soc_ai.api.webui.routes_alert_actions import _ACK_CAP  # noqa: PLC0415

    rest = (
        f"{plan.remaining:,} more alerts of this rule remain."
        if plan.remaining is not None and plan.remaining != 1
        else "1 more alert of this rule remains."
        if plan.remaining == 1
        else "More alerts of this rule remain."
    )
    return f"One press acknowledges at most {_ACK_CAP} alerts. {rest}"


# The next step for the alerts of a group that one press did not take. The
# card stays pending, so a second press takes the next alerts.
_ACK_REST_NEXT = "Press Acknowledge again for the rest."


_ACK_OVERTAKEN = "Another press acknowledged these alerts. soc-ai wrote nothing."


def _ack_done_sentence(plan: _AckPlan, acked: int, failed: int, *, overtaken: bool = False) -> str:
    """What the group ack did, said after the write.

    A press with a failed write states the counts in the words of the Alerts
    page (frontend/src/lib/groupWriteMessages.ts). The text said "Acknowledged
    0 of 5 alerts of this rule from the last 7 days. 5 failed.": the done word
    in an error, and a fragment (review 2026-12-12, round 3). ``overtaken`` is
    a press whose alerts another press acknowledged first.
    """
    if overtaken:
        text = _ACK_OVERTAKEN
    elif failed:
        scope = f"of this rule from {_GROUP_ACK_RANGE_LABEL}"
        head = (
            f"soc-ai acknowledged no alert {scope}."
            if acked == 0
            else f"soc-ai acknowledged {acked} of {_alerts(acked + failed)} {scope}."
        )
        text = f"{head} The acknowledge of {_alerts(failed)} failed."
    else:
        text = f"Acknowledged {_alerts(acked)} of this rule from {_GROUP_ACK_RANGE_LABEL}."
    if plan.held:
        text += (
            f" soc-ai left {_alerts(plan.held)} with a true positive or needs more "
            "info verdict open."
        )
    if plan.more:
        text += f" {_ack_cap_sentence(plan)} {_ACK_REST_NEXT}"
    return text


# The grid did not answer the group read. The press plans the group again, so
# the scope states the alerts of the rule with no count. ACK_COUNT_FAILED in
# frontend/src/components/ActionCard.tsx holds the same words.
_ACK_GROUP_UNREAD = (
    "soc-ai could not count the alerts. The acknowledge covers the unacknowledged alerts "
    f"of this rule from {_GROUP_ACK_RANGE_LABEL}. If the grid does not answer again, the "
    "acknowledge covers this alert only."
)
# The grid did not answer the group read at the press either, and the press
# wrote the one alert. The result says so.
_ACK_OTHERS_UNREAD = (
    f"soc-ai could not read the other alerts of this rule from {_GROUP_ACK_RANGE_LABEL}. "
    "soc-ai acknowledged no other alert."
)


# The store did not answer the read of the verdicts of the group. The scope
# states that the acknowledge covers this alert only, and the result states
# that soc-ai acknowledged no other alert (review 3, Q16a).
_ACK_VERDICTS_UNREAD_SCOPE = (
    "soc-ai could not read the verdicts of the other alerts of this rule from the store. "
    "The acknowledge covers this alert only."
)
_ACK_VERDICTS_UNREAD = (
    "soc-ai could not read the verdicts of the other alerts of this rule from the store. "
    "soc-ai acknowledged no other alert."
)


def _with_others_unread(detail: str, note: str | None) -> str:
    """The detail of a one-alert ack, with the sentence ``note`` when the
    press asked for the group and the read of the group failed."""
    if not note:
        return detail
    return " ".join(x for x in (detail, note) if x)


# Another press works on a case for the same rule and machines (L-11).
_PAIR_IN_FLIGHT = (
    "Another escalate of this rule on the same machines started first and has no result yet. "
    "soc-ai opened no case. Try again in a few minutes."
)


def _pair_case_opened(case_id: str) -> str:
    """The answer of a press that found the new case of another press for its pair."""
    return (
        f"Another escalate opened Security Onion case {case_id} for this rule and the same "
        "machines. soc-ai opened no case. Look at that case before you press again."
    )


async def _reserve_escalate(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    alert_id: str,
    *,
    user: str,
    inv_real_id: str,
    case_title: str,
    receipt: dict[str, Any],
    kind: str = "suricata",
    press: _PairPress | None = None,
) -> ExecuteActionResult | None:
    """Reserve ``alert_id`` in the escalation ledger BEFORE a case is opened.

    Returns ``None`` when the claim is ours and the caller may write, or the
    answer to give the analyst when it is not.

    This is the half of the duplicate-case guard the single-alert path did not
    have. Its own idempotency is the persisted ``action_executed`` marker, which
    is keyed to one investigation and one action, and the per-``(investigation,
    action)`` lock above, which is process-local. Neither can see a group
    escalate over the same alert running in the same instant, and the group path
    could not see this one either, because nothing reserved the alert until
    after the case was already open. Both presses passed their own check and
    Security Onion ended with two cases pointing at one alert — the same outcome
    the ledger was introduced to stop, reached through the door it did not
    cover.

    :func:`~soc_ai.api.webui.routes_alert_actions._reserve` is reused rather
    than reimplemented for one alert, so both paths answer "is this already on a
    case" from the same three sources in the same order (ledger, then Security
    Onion's case links, then a claim somebody else holds), and a stale claim the
    grid can disprove is released and retaken here exactly as it is there. A
    second reservation policy would be a second set of answers.

    ``case_title`` is the title that the create asks for. It goes on the claim
    here, right before the caller sends the create.

    ``press`` is this press in the list of the escalates at work. A press that
    holds another alert of the same rule and machines can open its case at the
    same time (:func:`~soc_ai.api.webui.routes_alert_actions._take_turn`). This
    press then opens none and frees its claim. It does not join that case,
    because the confirm did not name it.
    """
    from soc_ai.api.webui.routes_alert_actions import (  # noqa: PLC0415 - circular
        CREATE_NOT_RECORDED,
        _pair_of_investigation,
        _reserve,
        _take_turn,
    )

    title = str(receipt.get("title") or "")
    # Before the claim, so a store error here leaves no claim behind.
    subject = await _pair_of_investigation(request.app.state.db_sessionmaker, inv_real_id, kind)
    reserved = await _reserve(request, elastic, settings, [alert_id], caller=user)
    if alert_id in reserved.claimed:
        turn = await _take_turn(
            request,
            press,
            subject[0] if subject else ("", "", "", ""),
            [alert_id],
            title=case_title,
            taken_at=utcnow(),
            case_id=None,
            join=False,
        )
        if turn.started:
            return None
        error = CREATE_NOT_RECORDED
        if turn.waits:
            error = _PAIR_IN_FLIGHT
        elif turn.case_id:
            error = _pair_case_opened(turn.case_id)
        return ExecuteActionResult(status="error", title=title, error=error)
    if reserved.held:
        # An earlier escalate got no answer, and its case can exist. The
        # sentence names the case, or the title to look for (sem-writes-2).
        return ExecuteActionResult(
            status="error", title=title, error=held_sentence(reserved.held[0])
        )
    if reserved.retry_now:
        # The press that held the claim freed it or ended with no case id
        # while this press waited. A new press reads the result of it.
        return ExecuteActionResult(
            status="error",
            title=title,
            error=(
                "The other escalate of this alert ended with no case id. "
                "soc-ai opened no case. Try again now."
            ),
        )
    if reserved.in_flight:
        # Another press holds a young claim on this alert and its case did not
        # land while this press waited (cloud review 3, Q6). A second case is
        # the outcome the ledger exists to stop.
        return ExecuteActionResult(
            status="error",
            title=title,
            error=(
                "Another escalate of this alert started first and has no result yet. "
                "soc-ai opened no case. Try again in a few minutes."
            ),
        )
    if reserved.unresolved:
        # An earlier escalate claimed this alert and never came back with a case
        # id, and the grid could not be asked whether one exists. Opening a case
        # now might duplicate one; refusing leaves the alert where it is. Only
        # the second of those is reversible. Answered as an error rather than an
        # execution, so the card stays pressable once the grid is readable.
        return ExecuteActionResult(
            status="error",
            title=title,
            error=(
                "An earlier escalate of this alert is not settled. soc-ai could not read "
                "the Security Onion case index. soc-ai opened no case. Try again once "
                "the grid is readable."
            ),
        )
    # A case already exists. Same shape as the already-acknowledged arm in the
    # caller: ok-with-note, and persist the marker so the card reads applied
    # from now on rather than re-offering a duplicate.
    #
    # The marker names the case when the ledger or the case links name it. A
    # comment beside this escalate binds to the case of the run, and a marker
    # with no case left that comment off for good, with the advice "Escalate
    # the alert first" (review of the lane, defect 8). The id is read by the
    # server for the alert of this run. It is never the model's.
    case_id: str | None = None
    try:
        case_ids, _complete = await case_links.cases_of_alert(
            request.app.state.db_sessionmaker, elastic, settings, alert_id
        )
        case_id = case_ids[0] if case_ids else None
    except Exception:
        _LOGGER.warning("case lookup failed for an alert already on a case", exc_info=True)
    marker: dict[str, Any] = {**receipt, "success": True, "by": user}
    named = "a Security Onion case"
    if case_id:
        marker["case_id"] = case_id
        named = f"Security Onion case {case_id}"
    detail = f"This alert is already on {named}. {NO_SECOND_CASE}"
    await _persist_action_executed(request, inv_real_id, {**marker, "detail": detail})
    # The press wrote nothing, as for the finding that is on a case already.
    return ExecuteActionResult(status="executed", title=title, detail=detail, count=0)


async def _record_escalation(
    request: Request,
    *,
    alert_id: Any,
    case_id: str,
    linked: bool,
) -> bool:
    """Resolve this alert's ledger claim with the case that was opened for it.

    The claim itself was taken by :func:`_reserve_escalate` before the write, so
    there is a row here already and this only writes the answer onto it.

    A case id goes on the row only when the alert is genuinely attached to that
    case. Writing one for a case that attached nothing is the poisoning half of
    the range defect: the ledger would then refuse the case actually needed, on
    the strength of a link that does not exist. An unattached escalate leaves
    the bare claim standing, which reads as "soc-ai tried, outcome unknown", and
    the next press of either escalate settles it against the grid.

    Best-effort: the case exists either way, and a store failure must not change
    what the operator is told about the write. A failed write gets one more
    try (cloud review 3, Q16c), so a later press finds the case in the ledger.
    False when both tries failed. The caller then leaves the claim in flight,
    so no later press takes it over before the settling window ends.
    """
    if not isinstance(alert_id, str) or not alert_id or not linked or not case_id:
        return True
    from soc_ai.api.webui.routes_alert_actions import _record_cases  # noqa: PLC0415 - circular

    return not await _record_cases(request, {alert_id: case_id})


async def _end_escalate_press(
    request: Request,
    tool_name: str,
    tool_args: dict[str, Any],
    error: str | None,
    *,
    written: bool = True,
) -> None:
    """End the claim of the escalate of one alert, after its case id is on the ledger.

    The claim leaves the in-flight state (cloud review 3, Q6). A create that
    opened nothing frees it, so the next press can try again at once. Any
    other end marks the press as ended, and the next press compares a claim
    with no case id with the grid. Each other write has no claim. A case id
    that the store did not take, or an attach with no answer, keeps the claim
    in flight for the settling window (``written`` False, cloud review 3, Q16c).
    A create with no answer holds the claim for the same time, and the claim
    names the title of the case (audit 2026-12-22, sem-writes-2).
    """
    if tool_name != "escalate_to_case" or not written:
        return
    from soc_ai.api.webui.routes_alert_actions import (  # noqa: PLC0415 - circular
        _end_press,
        _hold_no_answer,
        _release_refused,
    )

    alert_id = str(tool_args.get("alert_id") or "")
    if error is not None and _escalate_opened_nothing(error):
        await _release_refused(request, [alert_id])
    elif error is not None:
        await _hold_no_answer(request, [alert_id], title=_asked_title(tool_args))
    else:
        await _end_press(request, [alert_id])


def _asked_title(tool_args: dict[str, Any]) -> str:
    """The title that the create request of an escalate carries."""
    return fit_case_title(str(tool_args.get("case_title") or ""))


def _escalate_error_text(tool_args: dict[str, Any], error: str) -> str:
    """The sentence of an escalate of one alert that returned an error.

    A create with no proof of a refusal can have opened a case. The card said
    "did not accept the escalation" for a 504 and offered a new press, and
    that press opened a second case (audit 2026-12-22, sem-writes-2).
    """
    shown = refused_text("escalate_to_case", error)
    if _escalate_opened_nothing(error):
        return shown
    if isinstance(error, WriteError) and error.refused:
        shown = f"Security Onion did not confirm that it opened the case. {GRID_CHECK}"
    return f"{shown} {unconfirmed_create_sentence(_asked_title(tool_args))}"


async def _persist_action_executed(
    request: Request,
    inv_real_id: str,
    payload: dict[str, Any],
) -> None:
    """Durably record an advisory-action execution as an investigation event.

    FR-030: without this a reload re-offered an already-executed escalate
    (duplicate SO cases). ``_build_actions`` reads the event back to mark the
    card applied. Best-effort: the write already happened in SO, so a failed
    bookkeeping insert must not turn the response into an error.
    """
    # Every receipt names its time (dogfood 2026-10-06, S3). The actor is the
    # caller's ``by``, which every call site sets.
    stamped = {**payload, "at": payload.get("at") or _now_iso()}
    try:
        async with request.app.state.db_sessionmaker() as db:
            await inv_svc.append_next_events(
                db, inv_real_id, [{"kind": "action_executed", "payload": stamped}]
            )
    except Exception:
        _LOGGER.warning(
            "failed to persist action_executed event for %s (action still executed)",
            inv_real_id,
            exc_info=True,
        )


def _now_iso() -> str:
    """Now, as the ISO UTC string the console localizes."""
    return _iso_utc(utcnow())


# The title of a case when the run names no rule. The override path and the
# execute route bind the same words.
_DEFAULT_CASE_TITLE = "soc-ai investigation"


def _text(value: Any) -> str:
    """A stored value as text: the stripped string, or empty for any other type."""
    return value.strip() if isinstance(value, str) else ""


def _case_line(inv_id: str) -> str:
    """The line of a case whose investigation has no headline for it."""
    return f"soc-ai investigation {inv_id} recommends this case."


def _case_headline(inv: Investigation) -> str | None:
    """The headline of ``inv`` that a Security Onion case can hold, else the neutral line.

    A gate that lowers the verdict stores a sentence about the answer of the
    model as the headline. It states no fact of the alert, and a case that held
    it alone told its reader nothing (review 3 of lane verdict-text). The words
    of an analyst stay.
    """
    from soc_ai.agent.model_answer import lowered_answer  # noqa: PLC0415 - heavy package

    lowered = lowered_answer(inv.report, rationale=inv.rationale, summary=inv.summary)
    return inv.rationale if lowered is None or lowered.analyst else _case_line(inv.id)


def _bind_case_text(
    tool_args: dict[str, Any],
    *,
    inv_id: str,
    rule_name: str | None,
    headline: str | None,
    rationale: Any,
) -> None:
    """Give an escalate the title and the description it needs.

    ``escalate_to_case`` refuses a call with no title or no description, and
    the model does not always send them. Five true positive runs on production
    held ``"tool_args": {}`` (review 2026-11-13), so Execute failed on the one
    action a true positive offers. The same holds for a value that is not
    text: a ``null`` title reached ``.strip()`` inside the tool.

    A field with text is kept. An empty field is bound from the run, the way
    :func:`_override_actions` binds it: the title is the rule name, and the
    description is the headline of the run (:func:`_case_headline`), else the
    reason of this action.
    Every source is a stored field of this investigation. No id is read from
    ``tool_args``, so the binding gives the model no new way to choose what
    the write reaches (F07).
    """
    title = _text(tool_args.get("case_title")) or _text(rule_name) or _DEFAULT_CASE_TITLE
    description = (
        _text(tool_args.get("case_description"))
        or _text(headline)
        or _text(rationale)
        or _case_line(inv_id)
    )
    # Security Onion refuses a title over 100 bytes. The cut is made here too,
    # for a bound title and for the title of the model, so the audit record
    # holds the text that is sent.
    tool_args["case_title"] = fit_case_title(title)
    tool_args["case_description"] = fit_case_description(description)


# ── The case of a promoted finding ─────────────────────────────────────────
# A finding is no alert, and Security Onion creates a case from a title and a
# description alone. "Escalate to case" on a finding run opens a case from the
# stored finding. Every part of the case is a stored field of the hunt or of
# the run. ``tool_args`` is never read: the model's alert id is the anchor
# document, which is cited telemetry, and a model-authored list of alerts to
# attach would be a write target the analyst did not see (F07).

# The description lists at most this many cited documents.
_CASE_DOCUMENTS_MAX = 50
_DEFAULT_FINDING_TITLE = "Hunt finding"


@dataclass(frozen=True)
class _FindingCase:
    """What the escalate of a promoted finding opens."""

    title: str
    description: str
    # The documents the finding cites. The alerts among them can go on the case.
    document_ids: list[str]
    # The hosts the finding names, lowercased. An alert goes on the case only
    # when it is on one of them.
    hosts: frozenset[str]
    # What the one-case guard keys on: the hunt and the finding. Not the run
    # and not the action, so an override, a second action and a later run all
    # meet the same record. A row that names no hunt finding keys on itself.
    identity: str
    hunt_id: str | None
    ordinal: int | None
    # The time of the hunt, else the event time of the run. The lookup of the
    # cited documents searches a window around this time, and then with no
    # window for a document that the windows miss (soc_ai.so_client.id_lookup).
    at: datetime | None = None


async def _stored_finding(db: Any, inv: Investigation) -> dict[str, Any] | None:
    """The finding this run was promoted from, or None when the hunt is gone.

    The link carries no foreign key, so it can dangle, and a stored report is
    not schema-checked.
    """
    if not inv.hunt_id or inv.finding_ordinal is None:
        return None
    hunt = await db.get(Hunt, inv.hunt_id)
    report = hunt.report if hunt is not None and isinstance(hunt.report, dict) else {}
    findings = report.get("findings")
    ordinal = int(inv.finding_ordinal)
    if not isinstance(findings, list) or not 0 <= ordinal < len(findings):
        return None
    finding = findings[ordinal]
    return finding if isinstance(finding, dict) else None


async def _finding_case(db: Any, inv: Investigation) -> _FindingCase:
    """The case of the finding run ``inv``, built from stored fields only.

    The title is the title of the finding. The description is the headline of
    the run, then the hosts and the documents the finding cites, then the run
    that judged it. The detail text of the finding stays out: the headline is
    the verdict of the investigation, and the detail is the earlier claim of
    the hunt.

    With the hunt gone, the run still names its title and the documents it
    read (``subject_json``), and the case is built from those.
    """
    from soc_ai.hunting.findings import (  # noqa: PLC0415 - lazy
        DOCUMENT_ID_RE,
        finding_document_ids,
    )

    finding = await _stored_finding(db, inv)
    ordinal = int(inv.finding_ordinal) if inv.hunt_id and inv.finding_ordinal is not None else None
    hosts: list[str] = []
    if finding is not None:
        title = _text(finding.get("title"))
        raw_hosts = finding.get("hosts")
        hosts = [
            str(h).strip()
            for h in (raw_hosts if isinstance(raw_hosts, list) else [])
            if isinstance(h, (str, int)) and not isinstance(h, bool) and str(h).strip()
        ]
        documents = finding_document_ids(finding)
    else:
        title = ""
        subject = inv.subject_json if isinstance(inv.subject_json, dict) else {}
        stored = subject.get("document_ids")
        documents = list(
            dict.fromkeys(
                d
                for d in (stored if isinstance(stored, list) else [])
                if isinstance(d, str) and DOCUMENT_ID_RE.match(d)
            )
        )
    lines = [
        _text(_case_headline(inv)) or _case_line(inv.id),
        "",
    ]
    if hosts:
        lines.append(f"Hosts: {', '.join(dict.fromkeys(hosts))}")
    if documents:
        lines.append(f"Cited documents: {', '.join(documents[:_CASE_DOCUMENTS_MAX])}")
        if len(documents) > _CASE_DOCUMENTS_MAX:
            lines.append(
                f"The list holds {_CASE_DOCUMENTS_MAX} of {len(documents)} cited documents."
            )
    lines.append(f"Source: soc-ai investigation {inv.id} of a hunt finding.")
    # The session holds the hunt that _stored_finding read, so this is no query.
    hunt = await db.get(Hunt, inv.hunt_id) if inv.hunt_id else None
    return _FindingCase(
        title=fit_case_title(title or _text(inv.rule_name) or _DEFAULT_FINDING_TITLE),
        description=fit_case_description("\n".join(lines)),
        document_ids=documents,
        hosts=frozenset(h.lower() for h in hosts),
        identity=f"hunt:{inv.hunt_id}:{ordinal}" if ordinal is not None else f"run:{inv.id}",
        hunt_id=inv.hunt_id if ordinal is not None else None,
        ordinal=ordinal,
        at=hunt.created_at if hunt is not None else event_at_rule.stored_event_time(inv.report),
    )


# The most alerts one finding case attaches: the cap of the group escalate
# (routes_alert_actions._ESCALATE_CAP). Each attach also acknowledges the
# alert in Security Onion, so the number is a blast radius, and the hunt model
# chose the list.
_FINDING_ATTACH_CAP = 25
# The fields of a cited alert that the attach plan reads.
_PLAN_FIELDS = [
    "event.acknowledged",
    "event.escalated",
    "source.ip",
    "destination.ip",
    "host.name",
    "host.ip",
]


@dataclass(frozen=True)
class _FindingState:
    """What the receipts of one finding say: its case, or a press with no result."""

    case_id: str | None
    # The intent of a press that recorded no result. A case can exist.
    open_intent: dict[str, Any] | None


async def _finding_state(request: Request, act: _LoadedAction, case: _FindingCase) -> _FindingState:
    """Read the one-case record of the finding, across runs and actions.

    The record is the ``action_executed`` receipts that carry ``finding_case``,
    on every run of the hunt finding and on this run. The first version read
    the other runs only and matched the receipt to one action, so one finding
    got a second case three ways: an override gave the action a new identity,
    a report held two escalate actions, and a receipt write failed after the
    case existed (review of the lane, defect 2).

    A press writes an intent before it calls Security Onion and a result
    after. An intent with no result is a press whose outcome soc-ai does not
    know: the case can exist.
    """
    async with request.app.state.db_sessionmaker() as db:
        return await _finding_receipt_state(db, act.inv_real_id, case.hunt_id, case.ordinal)


async def _finding_receipt_state(
    db: Any, run_id: str, hunt_id: str | None, ordinal: int | None
) -> _FindingState:
    """The one-case record of the finding of run ``run_id``, read on ``db``.

    ``_finding_state`` reads it for a press and for the confirm. The list of
    waiting actions reads it for a row (``finding_case_blocked``).
    """
    run_ids = {run_id}
    if hunt_id is not None and ordinal is not None:
        run_ids.update(
            (
                await db.scalars(
                    select(Investigation.id).where(
                        Investigation.hunt_id == hunt_id,
                        Investigation.finding_ordinal == ordinal,
                    )
                )
            ).all()
        )
    receipts = (
        await db.scalars(
            select(InvestigationEvent)
            .where(
                InvestigationEvent.investigation_id.in_(sorted(run_ids)),
                InvestigationEvent.kind == "action_executed",
            )
            .order_by(InvestigationEvent.id)
        )
    ).all()
    payloads = [e.payload or {} for e in receipts if (e.payload or {}).get("finding_case")]
    case_id: str | None = None
    settled: set[str] = set()
    for payload in payloads:
        if payload.get("phase") != "intent" and isinstance(payload.get("intent_id"), str):
            settled.add(payload["intent_id"])
        found = payload.get("case_id")
        if payload.get("success") and isinstance(found, str) and found:
            case_id = found
    open_intent = next(
        (
            payload
            for payload in reversed(payloads)
            if payload.get("phase") == "intent" and payload.get("intent_id") not in settled
        ),
        None,
    )
    return _FindingState(case_id=case_id, open_intent=open_intent)


async def finding_case_blocked(db: Any, run: Any) -> bool:
    """True when the escalate of the finding run ``run`` waits on "Try again".

    An earlier press recorded an intent and no result, and the finding is on
    no case. The scope route then answers ``retry`` and the card offers "Try
    again" and no Escalate. The row of the pending list reads the same record,
    so it offers no Escalate that only returns the blocked sentence. The keys
    are the ones ``_finding_case`` builds.
    """
    ordinal = int(run.finding_ordinal) if run.hunt_id and run.finding_ordinal is not None else None
    state = await _finding_receipt_state(
        db, run.id, run.hunt_id if ordinal is not None else None, ordinal
    )
    return state.case_id is None and state.open_intent is not None


def _already_on_case_sentence(case_id: str) -> str:
    return f"This finding is already on Security Onion case {case_id}. soc-ai opens no second case."


def _open_intent_sentence(case: _FindingCase) -> str:
    """A press started a case and recorded no result. Plain, with where to look."""
    return (
        "An earlier press started a Security Onion case for this finding, and soc-ai has "
        "no record of the result. A case can exist. soc-ai opens no case. Look in the "
        f'Cases page of Security Onion for the title "{case.title}".'
    )


@dataclass(frozen=True)
class _AttachPlan:
    """The cited alerts a finding case attaches, and the ones it leaves out."""

    attach: list[str]
    # Security Onion already holds a decision on the alert: acknowledged or escalated.
    decided: int = 0
    # The alert names none of the hosts of the finding.
    off_host: int = 0
    # soc-ai's ledger already has the alert on a case.
    on_case: int = 0
    # Past the cap.
    over_cap: int = 0

    @property
    def skipped(self) -> int:
        return self.decided + self.off_host + self.on_case + self.over_cap


def _alert_hosts(source: dict[str, Any]) -> set[str]:
    """Every host an alert document names: its endpoints and its machine."""
    out: set[str] = set()
    for path in ("source.ip", "destination.ip", "host.name", "host.ip"):
        value = aq._dig(source, path)
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str) and item.strip():
                out.add(item.strip().lower())
    return out


async def _finding_attach_plan(request: Request, case: _FindingCase) -> _AttachPlan | None:
    """Which cited alerts the case of a finding attaches. None: the grid did not answer.

    The hunt model chose the cited documents from everything the hunt read,
    and an attach also acknowledges the alert in Security Onion. So the plan
    is narrow, and the card states it before the press:

    * Only a document the alert feed holds. A Zeek record is cited evidence,
      and it is named in the description.
    * Not an alert that already carries a decision in Security Onion
      (acknowledged or escalated), and not one soc-ai's ledger has on a case.
    * Only an alert on a host the finding names.
    * At most :data:`_FINDING_ATTACH_CAP`, in the order the finding cites them.
    """
    state = request.app.state
    settings = state.settings
    ids = [d for d in case.document_ids if _EVENT_ID_RE.match(d)]
    if not ids:
        return _AttachPlan(attach=[])
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            result = await id_lookup.find_ids(
                state.elastic,
                settings.events_index_pattern,
                ids,
                times=case.at,
                query=lambda batch: aq.feed_ids_query(settings, batch),
                # Most cited documents are telemetry: the near window settles
                # them, so the far window asks only for the rest.
                settle=True,
                # The time of the hunt is near the documents and is not their
                # own time. A lead hunt can cite a document of its lead that
                # is older than both windows (review 2026-12-12).
                hint=True,
                source=_PLAN_FIELDS,
                # A shard that failed can hold the alert, and its decision.
                require_complete=True,
            )
    except Exception:
        _LOGGER.warning("finding case: the grid did not answer for the cited alerts", exc_info=True)
        return None
    sources = {str(hit.get("_id")): hit.get("_source") or {} for hit in result.hits}
    alerts = [doc_id for doc_id in ids if doc_id in sources]
    async with state.db_sessionmaker() as db:
        ledger = await esc_svc.cases_for_alerts(db, alerts)
    attach: list[str] = []
    decided = off_host = on_case = over_cap = 0
    for alert_id in alerts:
        source = sources[alert_id]
        if aq._source_acknowledged(source) or aq._source_escalated(source):
            decided += 1
        elif ledger.get(alert_id):
            on_case += 1
        elif not (_alert_hosts(source) & case.hosts):
            off_host += 1
        elif len(attach) >= _FINDING_ATTACH_CAP:
            over_cap += 1
        else:
            attach.append(alert_id)
    return _AttachPlan(
        attach=attach, decided=decided, off_host=off_host, on_case=on_case, over_cap=over_cap
    )


def _cited_alerts(n: int) -> str:
    """ "1 alert that the finding cites" / "2 alerts that the finding cites"."""
    return f"{_alerts(n)} that the finding cites"


def _finding_scope_sentence(plan: _AttachPlan) -> str:
    """What the escalate of a finding will do, said before the press."""
    parts = [_FINDING_CASE_SENTENCE]
    n = len(plan.attach)
    if n:
        parts.append(
            f"soc-ai attaches {_cited_alerts(n)}. Security Onion marks each attached "
            "alert escalated and acknowledged."
        )
    else:
        parts.append("soc-ai attaches no alert.")
    if plan.skipped:
        parts.append(f"soc-ai skips {_cited_alerts(plan.skipped)}.")
        reasons = (
            (plan.decided, "already has a decision", "already have a decision"),
            (plan.on_case, "is already on a case", "are already on a case"),
            (plan.off_host, "is not on a host of the finding", "are not on a host of the finding"),
            (plan.over_cap, "is over the limit", "are over the limit"),
        )
        limit = f" of {_FINDING_ATTACH_CAP}"
        for count, one, many in reasons:
            if count:
                tail = limit if "limit" in one else ""
                parts.append(f"{_alerts(count)} {one if count == 1 else many}{tail}.")
    return " ".join(parts)


def _finding_case_sentence(
    case_id: str, *, cited: int, attached: int, skipped: int, failed: int
) -> str:
    """What the escalate of a finding did, said after the write."""
    parts = [f"soc-ai opened the case {case_id} from the finding."]
    if cited == 0:
        parts.append("The finding cites no Security Onion alert, so the case holds no alert.")
    elif attached:
        parts.append(
            f"{_cited_alerts(attached)} {'is' if attached == 1 else 'are'} attached to it."
        )
    else:
        parts.append("soc-ai attached no alert.")
    if skipped:
        parts.append(f"soc-ai skipped {_cited_alerts(skipped)}.")
    if failed:
        parts.append(f"Security Onion did not attach {_cited_alerts(failed)}.")
    return " ".join(parts)


# One lock for each finding, across its runs and its actions. The per-action
# lock of the execute route cannot see a press on another action of the run.
_FINDING_LOCKS: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()


def _finding_lock(identity: str) -> asyncio.Lock:
    lock = _FINDING_LOCKS.get(identity)
    if lock is None:
        lock = asyncio.Lock()
        _FINDING_LOCKS[identity] = lock
    return lock


async def _record_intent(request: Request, inv_real_id: str, payload: dict[str, Any]) -> bool:
    """Record that a press is about to open a case. False when the store refused.

    Not best-effort, unlike a receipt: the intent is what stops a second case
    when the result is lost, so a press with no intent on record must not
    reach Security Onion.
    """
    try:
        async with request.app.state.db_sessionmaker() as db:
            await inv_svc.append_next_events(
                db, inv_real_id, [{"kind": "action_executed", "payload": payload}]
            )
    except Exception:
        _LOGGER.warning("finding case: the intent of the press was not stored", exc_info=True)
        return False
    return True


async def _open_finding_case(
    request: Request,
    act: _LoadedAction,
    *,
    inv_id: str,
    index: int,
    retry: bool = False,
    settings: Settings,
    elastic: ElasticClient,
) -> ExecuteActionResult:
    """Open one Security Onion case from the finding of a promoted run.

    MUST run under ``_action_lock(inv_id, index)``, after the action rule and
    after the check of this action's own receipt. It takes the lock of the
    finding itself for the whole press.

    One finding gets one case. The guard reads the record of the finding
    (:func:`_finding_state`), and the press writes to that record twice: an
    intent before the call to Security Onion and a result after. A press that
    finds a case opens none. A press that finds an intent with no result
    opens none either, and says that a case can exist and where to look: the
    result of that earlier press is unknown, and a second case is the one
    outcome nobody can take back.

    That state has one way out, ``retry``: the analyst looked at the Cases
    page, found no case with the title, and pressed "Try again". The press
    writes an audit record, settles the open intent as cleared and runs the
    open once more. Without it the finding stayed blocked for good after one
    5xx from Security Onion. A finding with a recorded case is not in that
    state, and ``retry`` changes nothing for it.

    The alerts the case attaches are the plan the card stated
    (:func:`_finding_attach_plan`). Each is reserved in the escalation ledger
    first, so a group escalate of the same alert opens no second case.
    """
    case = act.finding_case
    if case is None:  # the action rule passed, so the run is a promoted finding
        raise HTTPException(
            status_code=400, detail={"reason": "not_executable", "tool": act.tool_name}
        )
    async with _finding_lock(case.identity):
        return await _open_finding_case_locked(
            request,
            act,
            case,
            inv_id=inv_id,
            index=index,
            retry=retry,
            settings=settings,
            elastic=elastic,
        )


async def _open_finding_case_locked(
    request: Request,
    act: _LoadedAction,
    case: _FindingCase,
    *,
    inv_id: str,
    index: int,
    retry: bool,
    settings: Settings,
    elastic: ElasticClient,
) -> ExecuteActionResult:
    from soc_ai.api.webui.routes_alert_actions import (  # noqa: PLC0415 - circular
        _end_press,
        _hold_no_answer,
        _release_refused,
    )

    title = act.title
    case_title = fit_case_title(case.title)
    user = await identify_caller(request)
    receipt: dict[str, Any] = {
        "index": index,
        "action_key": act.action_key,
        "tool_name": act.tool_name,
        "title": title,
        "finding_case": True,
        "finding": case.identity,
    }

    state = await _finding_state(request, act, case)
    if state.case_id:
        detail = _already_on_case_sentence(state.case_id)
        await _persist_action_executed(
            request,
            act.inv_real_id,
            {
                **receipt,
                "success": True,
                "by": user,
                "note": "already_escalated",
                "case_id": state.case_id,
                "detail": detail,
            },
        )
        # The press wrote nothing, so the row reads it in the info tone.
        return ExecuteActionResult(status="executed", title=title, detail=detail, count=0)
    if state.open_intent is not None:
        if not retry:
            return ExecuteActionResult(
                status="error", title=title, error=_open_intent_sentence(case)
            )
        cleared = await _clear_open_intent(
            request,
            act,
            case,
            state.open_intent,
            session_id=f"action:{inv_id}",
            user=user,
            receipt=receipt,
        )
        if not cleared:
            return ExecuteActionResult(
                status="error",
                title=title,
                error="soc-ai could not record the retry, so it opened no case. Try again.",
            )

    plan = await _finding_attach_plan(request, case)
    if plan is None:
        raise HTTPException(
            status_code=_BLOCK_STATUS[action_rules.CODE_ANCHOR_UNREAD],
            detail={
                "reason": action_rules.CODE_ANCHOR_UNREAD,
                "hint": action_rules.FINDING_UNREAD,
                "tool": act.tool_name,
            },
        )
    claimed = await _claim_cited(request, elastic, settings, plan.attach, case_title, user=user)
    skipped = plan.skipped + len(plan.attach) - len(claimed)

    intent_id = uuid4().hex
    intent = {
        **receipt,
        "phase": "intent",
        "intent_id": intent_id,
        "success": False,
        "by": user,
        "at": _now_iso(),
        "case_title": case.title,
    }
    if not await _record_intent(request, act.inv_real_id, intent):
        # No call left, so the claims of this press are freed (cloud review 3, Q6).
        await _release_refused(request, claimed)
        return ExecuteActionResult(
            status="error",
            title=title,
            error="soc-ai could not record the press, so it opened no case. Try again.",
        )

    result, error = await execute_write_tool(
        FINDING_CASE_TOOL,
        {"case_title": case.title, "case_description": case.description, "alert_ids": claimed},
        auth=request.app.state.auth,
        settings=request.app.state.settings,
        audit=request.app.state.audit,
        session_id=f"action:{inv_id}",
        user=user,
        grid_record=grid_write_record(request.app.state),
    )
    settle = {**receipt, "intent_id": intent_id, "by": user}
    if error is not None:
        # The analyst reads the words of the console. The stored detail keeps
        # the raw answer of Security Onion, because the check of a refused
        # create reads it (review 2026-12-12, round 4).
        shown = refused_text(FINDING_CASE_TOOL, error)
        if _no_case_was_opened(error):
            # Security Onion refused the create, or the call never left. The
            # intent is settled as failed, and the next press can run. The
            # cause "audit" marks a press that the audit trail stopped: the
            # doctor counts it as the evidence of a failed audit write.
            failed: dict[str, Any] = {**settle, "phase": "failed", "success": False}
            failed["detail"] = str(error)
            cause = systemic_failure(error)
            if cause is not None:
                failed["cause"] = cause
            await _persist_action_executed(request, act.inv_real_id, failed)
            # No case exists, so the claims are freed for the next press
            # (cloud review 3, Q6), as the campaign case frees its claims.
            await _release_refused(request, claimed)
            return ExecuteActionResult(status="error", title=title, error=shown)
        # The call may have reached Security Onion. The intent stays open, and
        # the claims hold their alerts, so an escalate of one of them looks
        # for this case first (audit 2026-12-22, S-escalate-7).
        await _hold_no_answer(request, claimed, title=case_title)
        return ExecuteActionResult(
            status="error", title=title, error=f"{shown} {_open_intent_sentence(case)}"
        )
    body = result if isinstance(result, dict) else {}
    case_id = _case_id_from_result(body)
    if not case_id:
        # Security Onion took the create and named no case. The intent stays
        # open: a case exists, and soc-ai cannot name it.
        await _hold_no_answer(request, claimed, title=case_title)
        return ExecuteActionResult(
            status="error",
            title=title,
            error=(
                "Security Onion accepted the case and returned no case id. "
                f"{_open_intent_sentence(case)}"
            ),
        )
    attached = [a for a in (body.get("alerts_attached") or []) if isinstance(a, str)]
    unwritten = {
        alert_id
        for alert_id in attached
        if not await _record_escalation(request, alert_id=alert_id, case_id=case_id, linked=True)
    }
    # An attach with no answer can still land, so its claim stays in flight
    # too (cloud review 3, Q16c).
    unknown = {a for a in (body.get("alerts_attach_unknown") or []) if isinstance(a, str)}
    # The claim names the case, so a later escalate of the alert names it too.
    await _hold_no_answer(request, unknown, title=case_title, case_id=case_id)
    await _end_press(request, [a for a in claimed if a not in unwritten | unknown])
    cited = len(plan.attach) + plan.skipped
    detail = _finding_case_sentence(
        case_id,
        cited=cited,
        attached=len(attached),
        skipped=skipped,
        failed=len(claimed) - len(attached),
    )
    await _persist_action_executed(
        request,
        act.inv_real_id,
        {
            **settle,
            "phase": "done",
            "success": True,
            "detail": detail,
            "case_id": case_id,
            "alerts_attached": len(attached),
            "alerts_skipped": skipped,
        },
    )
    # One case was opened. The count is the write, like the escalate of an
    # alert: a case that holds no alert is still a case.
    return ExecuteActionResult(status="executed", title=title, detail=detail, count=1)


async def _claim_cited(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    attach: list[str],
    case_title: str,
    *,
    user: str,
) -> list[str]:
    """Reserve the cited alerts, and return those that the case may attach.

    Each claim names the case before its create leaves, so a later escalate of
    the alert looks for that case (audit 2026-12-22, S-escalate-3).
    """
    from soc_ai.api.webui.routes_alert_actions import (  # noqa: PLC0415 - circular
        _reserve,
        _start_create,
    )

    if not attach:
        return []
    reserved = await _reserve(request, elastic, settings, attach, caller=user)
    ours = [a for a in attach if a in set(reserved.claimed)]
    return await _start_create(request, ours, title=case_title)


async def _clear_open_intent(
    request: Request,
    act: _LoadedAction,
    case: _FindingCase,
    open_intent: dict[str, Any],
    *,
    session_id: str,
    user: str,
    receipt: dict[str, Any],
) -> bool:
    """Settle an intent with no result as cleared, on the analyst's word. False: not done.

    Two records, in this order, and the press goes on only when both are
    written. The audit record says who cleared the intent of which finding,
    so a second case is never anonymous. The store record settles the intent
    by its id, on whichever run of the finding holds it. The alerts that the
    lost create holds are then free for the new case.
    """
    from soc_ai.api.webui.routes_alert_actions import _end_hold  # noqa: PLC0415 - circular
    from soc_ai.audit.logger import AuditWriteError  # noqa: PLC0415 - lazy

    intent_id = open_intent.get("intent_id")
    audit = request.app.state.audit
    if audit is not None:
        try:
            await audit.log_kind(
                session_id,
                "tool_call",
                {
                    "tool": FINDING_CASE_TOOL,
                    "phase": "retry",
                    "finding": case.identity,
                    "cleared_intent": intent_id,
                    "case_title": case.title,
                },
                user=user,
                approved_by=user,
                mutating=True,
            )
        except AuditWriteError:
            _LOGGER.warning("finding case: the retry was not audited", exc_info=True)
            return False
    settled = await _record_intent(
        request,
        act.inv_real_id,
        {
            **receipt,
            "phase": "cleared",
            "intent_id": intent_id,
            "success": False,
            "by": user,
            "at": _now_iso(),
        },
    )
    if settled:
        by = str(open_intent.get("by") or "")
        await _end_hold(request, title=fit_case_title(case.title), actor=by)
    return settled


def _retry_confirm_sentence(case: _FindingCase) -> str:
    """The confirm of "Try again": look first, then press."""
    return (
        "Look at the Cases page of Security Onion first. Press Try again only if no case "
        f'has the title "{case.title}". soc-ai then opens one case and records your name.'
    )


def _no_case_was_opened(error: str) -> bool:
    """Whether a failed write is KNOWN to have opened no case.

    True for an audit abort, where the call never left, for an argument the
    tool refused before any request, and for a create that Security Onion
    answered with a 4xx. A 5xx or a transport fault can follow a create that
    took effect, so those are not known. The audit abort is read from the
    cause of the error (:class:`~soc_ai.tools.write_exec.WriteError`), so a
    change of its text cannot change the answer.
    """
    from soc_ai.tools.escalate_to_case import refused_before_a_case  # noqa: PLC0415 - lazy

    return systemic_failure(error) == SYSTEMIC_AUDIT or refused_before_a_case(error)


def _escalate_opened_nothing(error: str) -> bool:
    """Whether a failed ``escalate_to_case`` is KNOWN to have opened no case.

    :func:`_no_case_was_opened`, and a create that never left soc-ai: the
    login failed, or no connection opened. The hold of an alert blocks each
    new case for the settling window, so it needs a request that Security
    Onion can have received.
    """
    return _no_case_was_opened(error) or (isinstance(error, WriteError) and not error.sent)


# Per-(inv_id, index) execution locks serialize concurrent execute-action calls
# for the SAME advisory action (double-click, client retry, flaky-network
# auto-retry). Without this, two concurrent escalates both pass the "already
# executed?" idempotency check on the same pre-write snapshot and both POST
# /connect/case → duplicate SO cases (F029 — the very outcome the persisted
# ``action_executed`` marker exists to prevent, but the marker alone only covers
# the reload-replay case, not a concurrent race). Holding the lock across the
# whole handler makes the second caller read the FRESH event stream (with the
# first call's persisted marker) and return ok-with-note instead of writing
# again. A WeakValueDictionary auto-evicts a key's lock once no in-flight call
# references it, so the map can't grow unbounded.
_ACTION_LOCKS: WeakValueDictionary[tuple[str, int], asyncio.Lock] = WeakValueDictionary()


def _action_lock(inv_id: str, index: int) -> asyncio.Lock:
    """The shared ``asyncio.Lock`` for one ``(investigation, action index)``.

    Safe under single-threaded asyncio: the get-or-create never awaits, so two
    coroutines racing for the same key can't interleave and always receive the
    SAME lock object.
    """
    key = (inv_id, index)
    lock = _ACTION_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _ACTION_LOCKS[key] = lock
    return lock


async def _lock_address(request: Request, inv_id: str, index: int) -> str:
    """The id that the lock and the read of one execute key on.

    The address of a request is the id of an investigation, or the id of an
    alert: :func:`_load_action` resolves an alert id to its latest
    investigation. The lock keyed on the address, so the two addresses of one
    investigation took two locks. Each request then read the events before
    the other stored its receipt, and one comment action wrote two comments
    (review 2026-11-22, C11). A comment has no second guard. An escalate
    reserves its alert in the ledger, and an acknowledge of an acknowledged
    alert changes nothing.

    So a comment keys on the id of its investigation, whatever address
    reached the route. Each other action keeps the address of the request.
    The execute then refuses a comment that it finds under the lock of
    another address (:func:`_execute_action_locked`).
    """
    async with request.app.state.db_sessionmaker() as db:
        if await db.get(Investigation, inv_id) is not None:
            return inv_id
        inv = (await inv_svc.latest_for_alerts(db, [inv_id])).get(inv_id)
        if inv is None:
            return inv_id
        report = inv.report if isinstance(inv.report, dict) else {}
        recs = report.get("recommended_actions") or []
        rec = recs[index] if isinstance(recs, list) and 0 <= index < len(recs) else None
        comment = isinstance(rec, dict) and rec.get("tool_name") == "add_case_comment"
        return str(inv.id) if comment else inv_id


@dataclass(frozen=True)
class _LoadedAction:
    """One recommended action and the run it belongs to, read under one session."""

    inv_real_id: str
    alert_es_id: str | None
    rule_name: str | None
    # The type of the investigation: it decides which field holds the name.
    kind: str
    # The headline of the run for a case (:func:`_case_headline`).
    headline: str | None
    events: list[Any]
    anchors_a_hunt: bool
    # What the action rule reads about the run (:mod:`action_rules`).
    facts: action_rules.ActionFacts
    # The case a promoted finding opens, from the stored finding. None on
    # every other run.
    finding_case: _FindingCase | None
    rec: dict[str, Any]
    action_key: str
    tool_name: str
    title: str


async def _load_action(request: Request, inv_id: str, index: int) -> _LoadedAction:
    """Read the run and its ``index``-th recommended action, or raise 404."""
    async with request.app.state.db_sessionmaker() as db:
        got = await inv_svc.get_with_events(db, inv_id)
        if got is None:
            by_alert = await inv_svc.latest_for_alerts(db, [inv_id])
            inv0 = by_alert.get(inv_id)
            if inv0 is not None:
                got = await inv_svc.get_with_events(db, inv0.id)
        if got is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        inv, events = got
        report = inv.report or {}
        alert_es_id = inv.alert_es_id
        # Anchor-keyed hunt check: a fresh non-hunt row over a promoted
        # finding's or lead's anchor (a POST /investigate re-run) must not
        # launder the document past the kind-keyed guard below — the anchor
        # can be cited telemetry with no SO alert behind it, whatever THIS
        # row's kind says. The grid says below whether it is an alert.
        promoted = action_rules.promoted_kind(inv)
        anchor = (
            (await inv_svc.hunt_anchor_kinds(db, [alert_es_id])).get(alert_es_id)
            if alert_es_id and not promoted
            else None
        )
        # Every action route refuses a replay: the execute, the scope and the
        # dismissal. A replay's actions are closed on the page.
        _refuse_a_replay(inv)
        await _refuse_a_superseded_run(db, inv)
        analyst = (
            (await inv_svc.analyst_verdicts_for_alerts(db, [alert_es_id])).get(alert_es_id)
            if alert_es_id and not inv_svc.is_hunt_subject(inv)
            else None
        )
        alert_case = (
            (await esc_svc.cases_for_alerts(db, [alert_es_id])).get(alert_es_id)
            if alert_es_id and promoted is None
            else None
        )
        finding_case = (
            await _finding_case(db, inv) if promoted == action_rules.ANCHOR_FINDING else None
        )
        mark = (await authorized_svc.marks_for(db, [inv.authorization_id])).get(
            inv.authorization_id or 0
        )
        campaign = (await campaign_svc.links_of(db, [inv.id])).get(inv.id)
        # The case of the campaign that holds the run: the second case a
        # comment may target. A campaign that does not hold the run gives none.
        held_case = (
            await campaign_case.case_of(db, campaign.id)
            if campaign is not None and campaign_svc.held(campaign)
            else None
        )
        # The stored exclusion of an analyst, read on this session. The member
        # row behind ``campaign`` stays until a rebuild removes it, and a
        # rebuild can fail. An excluded run gets no case of the campaign.
        excluded = inv.id in await campaign_svc.excluded_runs(db, [inv.id])
    # The grid read waits until the store session is closed. A real alert
    # that a promotion anchors takes the write (dogfood 2026-10-21).
    anchor_status = (
        (await anchor_check.alert_status(request.app.state, [alert_es_id])).get(
            alert_es_id, anchor_check.UNKNOWN
        )
        if anchor is not None and alert_es_id
        else anchor_check.NOT_ALERT
    )
    anchors_a_hunt = promoted is not None or (
        anchor is not None and anchor_status != anchor_check.ALERT
    )
    facts = action_rules.ActionFacts(
        promoted=promoted,
        anchor=anchor,
        anchor_status=anchor_status,
        alert_id=alert_es_id,
        run_verdict=inv.verdict,
        analyst_verdict=analyst.verdict if analyst is not None else None,
        analyst_by=analyst.resolved_by if analyst is not None else None,
        case_id=_observed_case_id(list(events)),
        # The fact that closes the comment card (_timeline._build_actions).
        case_unknown=_timeline._escalate_done_with_no_case(_executed_actions(list(events))),
        # The words of a comment that this run cannot bind. It is no target.
        alert_case_id=alert_case,
        authorized=mark.label if mark is not None and mark.holds else None,
    )
    # The campaign that holds the run. The action stays executable.
    facts = action_rules.with_campaign(
        facts,
        campaign,
        case_id=held_case.case_id if held_case is not None else None,
        excluded=excluded,
    )
    recs = report.get("recommended_actions") or []
    if index < 0 or index >= len(recs):
        raise HTTPException(status_code=404, detail={"reason": "no_such_action"})
    rec = recs[index]
    tool_name = rec.get("tool_name", "")
    return _LoadedAction(
        inv_real_id=inv.id,
        alert_es_id=alert_es_id,
        rule_name=inv.rule_name,
        kind=inv.kind,
        headline=_case_headline(inv),
        events=list(events),
        anchors_a_hunt=anchors_a_hunt,
        facts=facts,
        finding_case=finding_case,
        rec=rec,
        # Idempotency identity is the action's CONTENT, not its list position: a
        # chat-resolve can replace recommended_actions and shift indexes (F04).
        action_key=_action_identity(rec),
        tool_name=tool_name,
        title=_ACTION_TITLE.get(tool_name, tool_name or "Action"),
    )


class ExecuteActionIn(BaseModel):
    """What the analyst confirmed. ``group`` is the plan the card stated;
    ``alert`` is "Acknowledge this alert only". Only an ack reads it."""

    scope: Literal["group", "alert"] = "group"
    # "Try again" on the case of a finding whose earlier press recorded no
    # result. The analyst confirmed that Security Onion holds no case with the
    # title. Only that state reads it.
    retry: bool = False
    # The case that the card of a comment named. It is never a write target:
    # the server binds the case from its own records. A press for another case
    # than the bound one writes nothing. Only a comment reads it.
    caseId: str | None = Field(default=None, max_length=128)
    # The count of alerts that the rule button stated: "Acknowledge rule · N
    # alerts". The press plans the group again, and a plan with another count
    # writes nothing (409 ``ack_count_changed``). Only a group ack reads it.
    # With no count the press writes the plan it reads, as before (review of
    # the bar 2026-12-19, finding 3).
    expected: int | None = Field(default=None, ge=0, le=1_000_000)
    # The confirm of an escalate stated the other alerts of the rule on the
    # same machines (``pairAlerts`` of the scope), and this is their count.
    # The press then puts them on the case too. The press reads them again, and
    # with another count it writes the one alert only and says so, because the
    # write has no undo. Without the count the press writes the one alert.
    # Only an escalate reads it.
    pairAlerts: int | None = Field(default=None, ge=1, le=1_000)

    # False from a caller that does not read ``covered`` of the result: the
    # press then makes no grid read for it and answers "alert". Only an ack of
    # the one alert reads it.
    cover: bool = True


@router.post(
    "/investigations/{inv_id}/actions/{index}/execute",
    response_model=ExecuteActionResult,
)
async def execute_action(
    request: Request,
    inv_id: str,
    index: StoreInt,
    body: ExecuteActionIn | None = None,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> ExecuteActionResult:
    """Execute one report-recommended write action against Security Onion.

    ``index`` is the position in ``report.recommended_actions`` (the SPA's
    advisory action cards are built in that order). This is the single
    analyst write path — the report recommends, the analyst executes here.

    Idempotent: a previously executed action (persisted ``action_executed``
    event) or an ack of an already-acked alert returns ok-with-note instead of
    writing again — no duplicate SO cases, no double acks. Concurrent executes of
    the same action are serialized (F029) so a double-click can't race the write.
    """
    from soc_ai.api.webui.routes_alert_actions import _pair_presses  # noqa: PLC0415 - circular

    # Serialize per (inv_id, index): a second concurrent caller blocks here, then
    # re-reads the event stream inside `_execute_action_locked` and sees the first
    # call's persisted marker — so it never fires a duplicate write. A comment
    # keys on its investigation, by each address of it (`_lock_address`).
    address = await _lock_address(request, inv_id, index)
    # The press is in the list of the escalates before it reads the ledger, and
    # it leaves the list after its result is on the ledger (L-11).
    async with _action_lock(address, index):
        with _pair_presses(request.app.state).press() as press:
            result = await _execute_action_locked(
                request,
                inv_id=address,
                index=index,
                scope=(body or ExecuteActionIn()).scope,
                retry=(body or ExecuteActionIn()).retry,
                confirmed_case=(body or ExecuteActionIn()).caseId,
                expected=(body or ExecuteActionIn()).expected,
                pair_alerts=(body or ExecuteActionIn()).pairAlerts,
                cover=(body or ExecuteActionIn()).cover,
                press=press,
                settings=settings,
                elastic=elastic,
            )
    if result.status == "executed":
        # The rule items of Needs you read a summary that holds for 30
        # seconds. After an acknowledge of the last open false positive of a
        # rule, the toast "Next that waits on you" named that rule (dogfood
        # round 2, R2-RANGE-3). The next read is fresh.
        from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

        rd.invalidate(request.app.state)
    return result


@dataclass(frozen=True)
class _Settled:
    """A write of one alert after the read that follows a write with no answer."""

    result: Any
    error: str | None
    # "grid" when the write got no answer and the read found it landed: the
    # write counts, and a bulk press still stops on the slow grid.
    cause: Literal["grid"] | None = None
    note: str = ""
    # 1 when the write got no answer and the read did not find it landed.
    unconfirmed: int = 0


async def _settle_no_answer(
    request: Request, tool_name: str, tool_args: dict[str, Any], result: Any, error: str | None
) -> _Settled:
    """Read an alert again after its acknowledge got no answer (round 2, lane 2).

    The range, 2026-12-18: writes that timed out landed in Security Onion, and
    the press stated none of them. True: the write landed, and the result says
    so. False or no answer of the read: the write stays unconfirmed, because
    Security Onion can end the update after the read (round 2 dogfood, safety
    S4). Every other write and every other error passes unchanged.
    """
    if tool_name != "ack_alert" or getattr(error, "answered", True) is not False:
        return _Settled(result, error)
    from soc_ai.webui.bulk_writes import reread_lost_acknowledge  # noqa: PLC0415 - lazy

    alert_time = tool_args.get("alert_time")
    state = await reread_lost_acknowledge(
        request.app.state,
        str(tool_args.get("alert_id") or ""),
        alert_time if isinstance(alert_time, str) else None,
    )
    if state is True:
        landed = {"alert_id": tool_args.get("alert_id"), "acknowledged": True, "rechecked": True}
        return _Settled(landed, None, "grid", SETTLED_BY_READ)
    return _Settled(result, error, unconfirmed=1)


async def _with_alert_time(request: Request, tool_name: str, tool_args: dict[str, Any]) -> None:
    """Put the event time of the alert of an acknowledge in ``tool_args``, when the store knows it.

    The time narrows the search of the write (:mod:`soc_ai.tools.ack_alert`).
    With no time the write sends the wide range. The bound ``alert_id`` is
    the alert of the investigation (:func:`_bound_tool_args`).
    """
    if tool_name != "ack_alert":
        return
    at = alert_time_text(
        await inv_svc.lookup_time(request.app.state.db_sessionmaker, tool_args.get("alert_id"))
    )
    if at is not None:
        tool_args["alert_time"] = at


def _bound_tool_args(act: _LoadedAction, *, confirmed_case: str | None = None) -> dict[str, Any]:
    """The arguments of the write, with its target bound on the server.

    SECURITY (F07): the write TARGET is bound server-side, never taken from the
    model. ``RecommendedAction.tool_args`` is fully model-authored (no
    validator) and assembled from attacker-influenceable enriched-alert context,
    so a present-but-wrong alert_id/case_id would ack/escalate/comment on a
    DIFFERENT SO object than the one the analyst approved in this investigation.

    ``confirmed_case`` is the case that the card of a comment named. It is
    compared with the bound case and never written to: a press for another
    case than the bound one is refused.
    """
    tool_name = act.tool_name
    # A stored report is not schema-checked on read. Arguments that are not an
    # object count as no arguments.
    stored_args = act.rec.get("tool_args")
    tool_args = dict(stored_args) if isinstance(stored_args, dict) else {}
    if tool_name in ("ack_alert", "escalate_to_case"):
        # Always OVERWRITE (not default-when-missing): the target is this
        # investigation's own alert, even when the model supplied an alert_id.
        if not act.alert_es_id:
            raise HTTPException(
                status_code=400,
                detail={"reason": "missing_alert_id", "tool": tool_name},
            )
        tool_args["alert_id"] = act.alert_es_id
        # The time of the alert is no argument of the model either: the write
        # takes it from the store (_with_alert_time), or sends the wide range.
        tool_args.pop("alert_time", None)
        if tool_name == "escalate_to_case":
            _bind_case_text(
                tool_args,
                inv_id=act.inv_real_id,
                rule_name=act.rule_name,
                headline=act.headline,
                rationale=act.rec.get("rationale"),
            )
    elif tool_name == "add_case_comment":
        # Bind to a case THIS investigation itself opened (a prior escalate the
        # system executed and observed), else to the case of the campaign that
        # holds this investigation, never the model's free-form case_id. No
        # such case → refuse rather than comment on an arbitrary/hostile case id.
        bound_case_id = action_rules.comment_case(act.facts)
        if not bound_case_id:
            raise HTTPException(
                status_code=400,
                detail={"reason": "no_case_for_comment", "tool": tool_name},
            )
        if confirmed_case is not None and confirmed_case != bound_case_id:
            # The card named one case, and the records now give another: the
            # campaign changed between the read and the press. No write.
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "case_changed",
                    "hint": (
                        "The case for this comment changed. soc-ai wrote no comment. "
                        "Load the page again."
                    ),
                    "tool": tool_name,
                },
            )
        tool_args["case_id"] = bound_case_id
        text = _timeline.comment_text(tool_args)
        if text is not None:
            tool_args["comment"] = text
    return tool_args


def _refuse_a_replay(inv: Investigation) -> None:
    """Refuse every write a backtest replay recommends.

    A backtest replay is a measurement on an alert an analyst already closed.
    Its recommendations are part of what the backtest measured, and none of
    them is a write to make. The detail page closes every action of a replay.
    This refusal holds for a client that skips the page.
    """
    if inv_svc.is_backtest(inv):
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "backtest_replay",
                "hint": (
                    "This investigation is a backtest replay. soc-ai executes no action for a "
                    "replay. Open the live investigation of the alert to act on it."
                ),
            },
        )


async def _refuse_a_superseded_run(db: Any, inv: Investigation) -> None:
    """Refuse every action route on a run that a newer run replaced.

    The page of a replaced run locks every action. The Investigations list
    offers Execute and Dismiss on the row, and a row read before a newer run
    started still offers them (dogfood 2026-10-19, R1-I1). This refusal holds
    for a stale row and for a client that skips the page. The rule is the
    detail page's, the one the override route reads.
    """
    from soc_ai.api.webui.routes_investigations import (  # noqa: PLC0415 - route cycle
        superseding_run_id,
    )

    newer = await superseding_run_id(db, inv)
    if newer:
        raise HTTPException(
            status_code=409,
            detail={
                "reason": "superseded",
                "invId": newer,
                "hint": f"Investigation {newer} replaced this one. Act on that investigation.",
            },
        )


def _refuse_a_comment_under_another_lock(act: _LoadedAction, address: str) -> None:
    """Refuse a comment that the execute finds under the lock of another address.

    The lock of a comment is the lock of its investigation
    (:func:`_lock_address`), and ``address`` is the key of the lock that this
    request holds. The two differ when the actions of the investigation
    changed after the route read the address. A request by the id of the
    investigation can hold the right lock at this moment, so this one writes
    nothing.
    """
    if act.tool_name == "add_case_comment" and address != act.inv_real_id:
        raise HTTPException(
            status_code=409,
            detail={
                "reason": "action_changed",
                "hint": (
                    "The actions of this investigation changed. soc-ai wrote no comment. "
                    "Load the page again."
                ),
                "tool": act.tool_name,
            },
        )


def _repeat_detail(tool_name: str, earlier: Mapping[str, Any]) -> str:
    """What a press states that found its action executed. ``earlier`` is the stored receipt.

    A second escalate read "Already executed." and named no case, so the
    analyst could not find the case that a colleague opened (second visual
    dogfood, NY2-04). An escalate has no undo, so its answer names the case.
    """
    if tool_name != "escalate_to_case":
        return "Already executed. soc-ai did not repeat it."
    case_id = earlier.get("case_id")
    stated = str(earlier.get("detail") or "").strip()
    # A press that found the case stored the last sentence of this answer.
    for same in (NO_SECOND_CASE, _NO_SECOND_CASE):
        stated = stated.removesuffix(same).strip()
    if not stated and case_id:
        stated = f"The case is {case_id}."
    if stated and not stated.endswith((".", "!", "?")):
        stated = f"{stated}."
    parts = ("This investigation is escalated already.", stated, _DID_NOT_OPEN_SECOND)
    return " ".join(part for part in parts if part)


async def _execute_action_locked(  # noqa: PLR0912, PLR0915 - one linear write path, a short branch per tool
    request: Request,
    *,
    inv_id: str,
    index: int,
    scope: str = "group",
    retry: bool = False,
    confirmed_case: str | None = None,
    expected: int | None = None,
    pair_alerts: int | None = None,
    cover: bool = True,
    press: _PairPress | None = None,
    settings: Settings,
    elastic: ElasticClient,
) -> ExecuteActionResult:
    """Execute the write action. MUST run under ``_action_lock(inv_id, index)``.

    The event stream (carrying the ``action_executed`` idempotency marker) is read
    AFTER the caller acquired the lock, so a concurrent double-click can't pass the
    "already executed?" check on a stale pre-write snapshot.
    """
    act = await _load_action(request, inv_id, index)
    events, action_key, tool_name, title = act.events, act.action_key, act.tool_name, act.title
    alert_es_id, inv_real_id = act.alert_es_id, act.inv_real_id
    if tool_name not in WRITE_TOOLS:
        raise HTTPException(
            status_code=400,
            detail={"reason": "not_executable", "tool": tool_name},
        )
    _refuse_a_comment_under_another_lock(act, inv_id)

    # The one action rule, the one the card, the list row and the needs-you
    # count read (V3-N2). A promoted finding's anchor is cited telemetry, not
    # an SO alert: there is nothing to ack/escalate, and the rule-keyed group
    # ack below must never see a finding title as a rule_name. The anchor rule
    # keys off the ANCHOR document (any promoted investigation over this
    # alert_es_id), not just this row's own kind. A write never acts against
    # an analyst verdict. The demo guard refuses every write before this.
    block = action_rules.action_block(act.facts, tool_name)
    if block is not None:
        refusal: dict[str, Any] = {"reason": block.code, "hint": block.reason, "tool": tool_name}
        if block.code in _CAMPAIGN_STEP:
            refusal["href"] = f"/campaigns/{act.facts.campaign_id}"
        raise HTTPException(status_code=_BLOCK_STATUS.get(block.code, 400), detail=refusal)

    # "Acknowledge this alert only" acts on the grid state, not on the record:
    # an earlier group ack can leave this alert open (dogfood 2026-10-06, S3),
    # and an ack of one alert is idempotent. Every other press checks the record.
    only_this_alert = tool_name == "ack_alert" and scope == "alert"

    # Already executed through this endpoint? Never write twice (the escalate
    # case would open a duplicate SO case) — confirm instead.
    executed = _executed_actions(events)
    earlier = executed.get(action_key) or executed.get(f"#idx:{index}")
    if not only_this_alert and earlier is not None:
        return ExecuteActionResult(
            status="executed",
            title=title,
            detail=_repeat_detail(tool_name, earlier),
            repeated=True,
        )

    if action_rules.opens_finding_case(act.facts, tool_name):
        # A promoted finding: the case comes from the stored finding, and no
        # argument of the model is read.
        return await _open_finding_case(
            request,
            act,
            inv_id=inv_id,
            index=index,
            retry=retry,
            settings=settings,
            elastic=elastic,
        )

    tool_args = _bound_tool_args(act, confirmed_case=confirmed_case)

    user = await identify_caller(request)
    receipt: dict[str, Any] = {
        "index": index,
        "action_key": action_key,
        "tool_name": tool_name,
        "title": title,
    }

    # Group-scoped ack (rule-keyed): the analyst's intent is "this detection is
    # handled", not "ack one event of it" — a single-event ack left the rest of
    # the group in the queue after a successful "Executed ✓". Falls back to the
    # single-alert ack when the run has no rule_name or the group fetch fails.
    # A failed read of the group, from the grid or the store, also sets
    # ``others_note``: the single-alert result then says that soc-ai
    # acknowledged no other alert. The writes do not change.
    others_note: str | None = None
    if tool_name == "ack_alert" and act.rule_name and not only_this_alert:
        from soc_ai.api.webui.routes_alert_actions import _ack_tally  # noqa: PLC0415

        since = time.monotonic()
        read = await _group_ack_read(
            request,
            rule_name=act.rule_name,
            kind=act.kind,
            settings=settings,
            elastic=elastic,
            own_alert_id=alert_es_id,
        )
        plan, others_note = read.plan, read.others_note
        # The button stated a count. A plan with another count, or no plan,
        # writes nothing: the label must state what one press writes.
        if expected is not None and (plan is None or len(plan.ids) != expected):
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "ack_count_changed",
                    "hint": ACK_COUNT_CHANGED,
                    "count": None if plan is None else len(plan.ids),
                },
            )
        if plan is not None:
            if not plan.ids:
                # Every alert the window holds waits on a person. Nothing was
                # written, so nothing is recorded and the card stays open. The
                # result states no cover, so the Alerts list keeps the rule.
                return ExecuteActionResult(
                    status="executed", title=title, detail=_ack_scope_sentence(plan), count=0
                )
            tally = await _ack_tally(
                request,
                plan.ids,
                session_id=f"action-ack-group:{act.rule_name}",
                caller=user,
                times=plan.times,
                since=since,
                rules=act.rule_name,
            )
            acked, failed = tally.acked, tally.failed
            # Another press wrote each alert after this one read the group.
            # The alerts are acknowledged, so the card is done (L13).
            overtaken = acked == 0 and failed == 0 and tally.already > 0
            detail = _ack_done_sentence(plan, acked, failed, overtaken=overtaken)
            if acked == 0 and not overtaken:
                return ExecuteActionResult(
                    status="error",
                    title=title,
                    error=detail,
                    count=0,
                    failed_cause=tally.cause,
                    failed_no_answer=tally.no_answer,
                    failed=failed,
                )
            # A press that left alerts of the rule open, by the cap or by a
            # failed write, records ``rest``. The card then stays pending, and
            # a second press takes the next alerts. Before, the card answered
            # "Already executed" to each later press (review 3, Q16b).
            rest = plan.more or failed > 0
            # The receipt covers the group, so it states what the press did to
            # the alert of this investigation, as ``_record_settled`` does. The
            # changes of a campaign name the person for that alert only (F6).
            own = (
                "already"
                if plan.own_acked or alert_es_id in tally.overtaken
                else "written"
                if alert_es_id in tally.written
                else None
            )
            await _persist_action_executed(
                request,
                inv_real_id,
                {
                    **receipt,
                    "success": True,
                    "by": user,
                    "detail": detail,
                    "group": True,
                    "acked": acked,
                    "alert": own,
                    "held": plan.held,
                    **({"rest": True} if rest else {}),
                },
            )
            return ExecuteActionResult(
                status="executed",
                title=title,
                detail=detail,
                count=acked,
                covered="group" if plan.covers_rule else None,
                failed_cause=tally.cause,
                failed_no_answer=tally.no_answer,
                failed=failed,
            )

    # Acking an alert that is ALREADY acked in SO (group-ack, auto-ack of
    # another run, the SO web UI): ok-with-note, and persist the execution so
    # the card reads applied from now on. ES-error fallback inside the helper
    # means a probe failure just runs the (harmless, idempotent) ack as before.
    acked_id = tool_args.get("alert_id") or alert_es_id
    ack_state = (
        await _timeline._alert_ack_state(
            elastic,
            settings,
            acked_id,
            at=await inv_svc.lookup_time(request.app.state.db_sessionmaker, acked_id),
        )
        if tool_name == "ack_alert"
        else None
    )
    if ack_state == _timeline.ALERT_GONE_STATE:
        # The grid no longer holds the alert. No write: the narrow search
        # finds nothing, and the fallback searched 365 days (ACK2-1).
        raise HTTPException(
            status_code=409,
            detail={
                "reason": action_rules.CODE_ALERT_GONE,
                "hint": action_rules.ALERT_GONE,
                "tool": tool_name,
            },
        )
    if ack_state is True:
        # An earlier write of this alert with no answer landed.
        grid_write_record(request.app.state).settle("ack_alert", str(acked_id or ""))
        marker = {**receipt, "success": True, "by": user, "note": "already_acknowledged"}
        if others_note:
            # The card reads the receipt after a reload. It then states that
            # soc-ai acknowledged no other alert, as the other fallback does.
            marker["detail"] = others_note
        # A receipt of this action that is already stored names the person
        # and the time of the write that acknowledged the alert. A repeat
        # press by route ("this alert only", or a stale page) made no write
        # and keeps it. The new receipt replaced it on the card (range,
        # 2026-12-21, ACK2-4).
        if action_key not in executed and f"#idx:{index}" not in executed:
            await _persist_action_executed(request, inv_real_id, marker)
        return ExecuteActionResult(
            status="executed",
            title=title,
            detail=_with_others_unread(
                "This alert is already acknowledged in Security Onion.", others_note
            ),
            count=0,
            covered=(
                await _covered_by_one(request, act, settings=settings, elastic=elastic)
                if only_this_alert and cover
                else "alert"
            ),
        )

    if tool_name == "escalate_to_case":
        # Reserve the alert BEFORE opening the case, so a group escalate racing
        # this press collides on the ledger's unique index instead of on
        # Security Onion's case queue. See _reserve_escalate.
        refused = await _reserve_escalate(
            request,
            elastic,
            settings,
            str(tool_args["alert_id"]),
            user=user,
            inv_real_id=inv_real_id,
            case_title=_asked_title(tool_args),
            receipt={**receipt, "note": "already_escalated"},
            kind=act.kind,
            press=press,
        )
        if refused is not None:
            return refused

    await _with_alert_time(request, tool_name, tool_args)
    result, error = await execute_write_tool(
        tool_name,
        tool_args,
        auth=request.app.state.auth,
        settings=request.app.state.settings,
        audit=request.app.state.audit,
        session_id=f"action:{inv_id}",
        user=user,
        grid_record=grid_write_record(request.app.state),
    )
    settled = await _settle_no_answer(request, tool_name, tool_args, result, error)
    result, error = settled.result, settled.error
    if error is not None:
        await _end_escalate_press(request, tool_name, tool_args, error)
        # The analyst reads the words of the console, and the raw answer of
        # Security Onion stays in the log (review 2026-12-12, round 3).
        return ExecuteActionResult(
            status="error",
            title=title,
            error=(
                _escalate_error_text(tool_args, error)
                if tool_name == "escalate_to_case"
                else refused_text(tool_name, error)
            ),
            write_cause=_write_cause(error),
            unconfirmed=settled.unconfirmed,
            case_unconfirmed=(
                tool_name == "escalate_to_case" and not _escalate_opened_nothing(error)
            ),
        )
    if tool_name == "ack_alert":
        from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

        await rd.note_acknowledged(request.app.state, [str(tool_args.get("alert_id") or "")])
        if not settled.note:
            await rule_marks.note_acknowledged(
                request.app.state.db_sessionmaker,
                {str(tool_args["alert_id"]): utcnow()},
                by=user,
                times={str(tool_args["alert_id"]): tool_args.get("alert_time")},
                rules=act.rule_name,
            )
    # The receipt keeps the same detail, so the card reads it after a reload.
    detail = _with_others_unread(
        _action_detail(
            tool_name,
            result,
            case_id=str(tool_args.get("case_id") or ""),
            comment=_timeline.comment_text(tool_args),
        ),
        others_note,
    )
    detail = " ".join(part for part in (detail, settled.note) if part)
    # An escalate that put the alert on no case is a failed escalate, whatever
    # Security Onion answered the case create with. It decides the status, the
    # persisted receipt and which ledger row is written.
    escalated = tool_name != "escalate_to_case" or _escalate_outcome(result)[0]
    exec_payload: dict[str, Any] = {
        **receipt,
        "success": escalated,
        "by": user,
        "detail": detail,
    }
    if tool_name == "ack_alert":
        # A write with no answer: the read after it does not say who
        # acknowledged the alert, so the receipt claims no write.
        exec_payload["alert"] = None if settled.note else "written"
    if only_this_alert:
        exec_payload["scope"] = "alert"
    if tool_name == "escalate_to_case":
        # Persist the SO-created case id so a later add_case_comment can bind its
        # write target to a case THIS investigation opened (F07). Recorded on an
        # unattached case too, so the empty case an operator has to deal with is
        # not only in a response they may have navigated away from. The
        # success=False on the receipt keeps it out of _observed_case_id.
        case_id = _case_id_from_result(result)
        if case_id:
            exec_payload["case_id"] = case_id
        written = await _record_escalation(
            request,
            alert_id=tool_args.get("alert_id"),
            case_id=case_id,
            linked=escalated,
        )
        # An attach with no answer keeps the claim in flight, as a case id
        # that the store did not take does (cloud review 3, Q16c).
        from soc_ai.api.webui.routes_alert_actions import (  # noqa: PLC0415 - circular
            _hold_no_answer,
        )

        body = result if isinstance(result, dict) else {}
        unknown = bool(body.get("attach_unknown") or body.get("create_unknown"))
        if unknown:
            await _hold_no_answer(
                request,
                [str(tool_args.get("alert_id") or "")],
                title=_asked_title(tool_args),
                case_id=case_id or None,
            )
        await _end_escalate_press(
            request, tool_name, tool_args, None, written=written and not unknown
        )
        if pair_alerts and escalated and case_id:
            others = await _attach_others(
                request,
                act,
                case_id,
                stated=pair_alerts,
                elastic=elastic,
                settings=settings,
                user=user,
            )
            detail = f"{detail} {others}".strip()
            exec_payload["detail"] = detail
    if tool_name == "add_case_comment":
        # The case that the comment went to, so the card of the done action
        # names and links it. The escalate filter of _observed_case_id keeps
        # this id out of the case binding.
        exec_payload["case_id"] = tool_args["case_id"]
    await _persist_action_executed(request, inv_real_id, exec_payload)
    if not escalated:
        body = result if isinstance(result, dict) else {}
        return ExecuteActionResult(
            status="error",
            title=title,
            error=detail,
            case_unconfirmed=bool(body.get("attach_unknown") or body.get("create_unknown")),
        )
    covered: Literal["group", "alert"] | None = "alert" if tool_name == "ack_alert" else None
    if only_this_alert and cover:
        covered = await _covered_by_one(request, act, settings=settings, elastic=elastic)
    return ExecuteActionResult(
        status="executed",
        title=title,
        detail=detail,
        count=1 if tool_name in ("ack_alert", "escalate_to_case") else None,
        covered=covered,
        write_cause=settled.cause,
    )


async def _covered_by_one(
    request: Request, act: _LoadedAction, *, settings: Settings, elastic: ElasticClient
) -> Literal["group", "alert"]:
    """What the acknowledge of the one alert covered: "group" when no other alert is open.

    The card shows one button when the rule holds one open alert, and the
    Alerts list hides a rule only for "group". With "alert" the acknowledged
    row stayed behind the drawer (review of AL-18). An open alert that the rule
    press holds for a person counts too, so its row stays.

    The read comes after the write, so it cannot stop or delay the write. The
    grid can still show the own alert open. An empty read is a proof only when
    the time of the own alert is inside the range that the read covers. The
    range is the widest one of the Alerts list, because the list hides the rule
    in each range. A read that fails, is late, or misses a part of the grid
    gives "alert".
    """
    if not act.rule_name or not act.alert_es_id:
        return "alert"
    try:
        async with asyncio.timeout(_COVERED_READ_TIMEOUT_S):
            events, whole = await _read_group(
                elastic,
                settings,
                rule_name=act.rule_name,
                kind=act.kind,
                time_range=_COVERED_RANGE,
                size=2,
                time_zone=settings.so_timezone,
                hide_acked=True,
            )
            if not whole:
                return "alert"
            if events:
                return "group" if {ev.es_id for ev in events} == {act.alert_es_id} else "alert"
            at = await inv_svc.lookup_time(request.app.state.db_sessionmaker, act.alert_es_id)
    except Exception:
        _LOGGER.info("ack: the read of the other alerts of the rule failed", exc_info=True)
        return "alert"
    if at is None:
        return "alert"
    at = at if at.tzinfo is not None else at.replace(tzinfo=UTC)
    return "group" if datetime.now(UTC) - at < _COVERED_SPAN else "alert"


async def _attach_others(
    request: Request,
    act: _LoadedAction,
    case_id: str,
    *,
    stated: int,
    elastic: ElasticClient,
    settings: Settings,
    user: str,
) -> str:
    """Put the other alerts of the rule and the machines on ``case_id``. Returns the sentence.

    ``stated`` is the count of the confirm. New alerts can come after it, and
    the write has no undo, so another count attaches none of them. Best effort:
    the alert of the investigation is on the case, and no failure here changes
    that.
    """
    from soc_ai.api.webui.routes_alert_actions import (  # noqa: PLC0415 - circular
        attach_pair,
        pair_alerts,
    )

    try:
        key, events = await pair_alerts(
            request,
            elastic,
            settings,
            inv_id=act.inv_real_id,
            kind=act.kind,
            time_range=_GROUP_ACK_RANGE,
        )
        if len(events) != stated:
            return _others_changed(stated, len(events))
        attached, failed, skipped = await attach_pair(
            request,
            elastic,
            settings,
            key=key,
            events=events,
            case_id=case_id,
            session_id=f"action:{act.inv_real_id}",
            caller=user,
        )
    except Exception:
        _LOGGER.warning("escalate: the other alerts were not attached", exc_info=True)
        return "soc-ai could not confirm the attach of the other alerts. Escalate them on Alerts."
    parts = []
    if attached:
        verb = "is" if attached == 1 else "are"
        parts.append(f"{_others(attached)} of this rule {verb} attached to it too.")
    if failed:
        parts.append(
            f"soc-ai could not confirm the attach of {_others(failed)}. "
            "Escalate the rule on Alerts."
        )
    if skipped:
        verb = "is" if skipped == 1 else "are"
        parts.append(f"{_others(skipped)} {verb} on another case or in another escalate.")
    return " ".join(parts)


def _others_changed(stated: int, now: int) -> str:
    """What the card says when the count of the other alerts is not the stated one."""
    head = f"The confirm stated {_others(stated)}, and soc-ai now finds"
    if not now:
        return f"{head} none."
    count = f"{now} or more" if now >= PAIR_ALERTS_CAP else str(now)
    return f"{head} {count}. soc-ai attached none of them. Escalate the rule on Alerts."


def _others(n: int) -> str:
    return f"{n} other alert{'s' if n != 1 else ''}"


# ── What a write will do, before the click ─────────────────────────────────


class ActionScopeOut(BaseModel):
    """What one recommended action will write, stated before the analyst confirms.

    ``scope`` is "group" for a rule-wide ack, "alert" for a write to the one
    alert of this run, "finding" for the case of a promoted finding, and
    "case" for a comment on the case that covers this run. An ack also reads
    "alert" when the rule-wide plan holds the alert of this run alone.
    ``count`` and ``hosts`` are None when the grid did not answer. A group
    ack whose group read failed reads scope group with no count, and an
    escalate whose read of the other alerts failed reads scope alert with none.
    """

    tool: str
    scope: str
    count: int | None = None
    hosts: int | None = None
    held: int = 0
    rangeLabel: str = ""
    sentence: str
    # An escalate: the cases the alert is already on. The press then opens no
    # second case (V3-N2). ``casesComplete`` is False when the grid did not
    # confirm the list. A comment: the one case that the press writes to, from
    # the records of soc-ai, or no case when the rule blocks the press.
    cases: list[_timeline.CaseRefOut] = []
    casesComplete: bool = False
    # An escalate of an alert on no case: the cases of other alerts with the
    # same rule and machines (:mod:`soc_ai.webui.pair_cases`). The confirm
    # names them. The press still opens a case.
    pairCases: list[_timeline.CaseRefOut] = []
    # An escalate that opens a case: the other open alerts of the rule on the
    # same machines. A press with this count puts them on the case too.
    pairAlerts: int = 0
    # An escalate that opens a case: what is known of an earlier escalate on the
    # same machines with no confirmed case. The confirm states it. The press
    # still opens a case.
    pairNote: str | None = None
    # A comment: the text that the press writes to the case, from the function
    # that the write reads (_timeline.comment_text).
    commentText: str | None = None
    # The case of a finding only: an earlier press recorded no result, so a
    # press opens no case. The card then offers "Try again" behind a confirm
    # that reads ``retrySentence``.
    retry: bool = False
    retrySentence: str | None = None
    # An ack only: the grid no longer holds the alert. The card offers no
    # write, and the press refuses with no write (ACK2-1).
    alertGone: bool = False


_ALERT_ONLY_ACK = "Acknowledge this alert in Security Onion."
_ALERT_ALREADY_ACKED = "This alert is already acknowledged in Security Onion."


async def _alert_only_scope(
    request: Request, act: _LoadedAction, *, settings: Settings, elastic: ElasticClient
) -> ActionScopeOut:
    """The scope of an ack of the one alert of the run, from the state of that alert.

    The route answered count 1 and the alert sentence with no read of the
    alert. An alert that the grid no longer holds then read as open (range,
    2026-12-21, ACK2-1). A read that does not answer keeps the alert sentence.
    """
    state = await _timeline._alert_ack_state(
        elastic,
        settings,
        act.alert_es_id,
        at=await inv_svc.lookup_time(request.app.state.db_sessionmaker, act.alert_es_id),
    )
    if state == _timeline.ALERT_GONE_STATE:
        return ActionScopeOut(
            tool=act.tool_name,
            scope="alert",
            count=0,
            sentence=action_rules.ALERT_GONE,
            alertGone=True,
        )
    if state is True:
        # The grid holds the alert acknowledged: the press writes nothing.
        # The route answered count 1 and the sentence of a write (ACK2-5).
        return ActionScopeOut(
            tool=act.tool_name, scope="alert", count=0, sentence=_ALERT_ALREADY_ACKED
        )
    return ActionScopeOut(
        tool=act.tool_name,
        scope="alert",
        count=1,
        sentence=_ALERT_ONLY_ACK + _hit_sentence("this alert", _recorded_hits(act.events)),
    )


_ESCALATE_SENTENCE = (
    "Open one Security Onion case for this alert. "
    "Security Onion marks the alert escalated and acknowledged."
)
# The question of an escalate whose count of the other alerts failed. It named
# one alert as a fact (NY2-05). The press then takes the one alert.
_PAIR_UNREAD = (
    "soc-ai cannot count the alerts now. The press opens one Security Onion case for this "
    "alert only. Security Onion marks the alert escalated and acknowledged."
)
_PAIR_MARK = "Security Onion marks each attached alert escalated and acknowledged."


async def _pair_count(
    request: Request, act: _LoadedAction, *, settings: Settings, elastic: ElasticClient
) -> int | None:
    """The other alerts that an escalate can put on its case. None when a read fails."""
    from soc_ai.api.webui.routes_alert_actions import pair_alerts  # noqa: PLC0415 - circular

    try:
        _key, events = await pair_alerts(
            request,
            elastic,
            settings,
            inv_id=act.inv_real_id,
            kind=act.kind,
            time_range=_GROUP_ACK_RANGE,
        )
    except Exception:
        _LOGGER.warning("escalate scope: the other alerts were not read", exc_info=True)
        return None
    return len(events)


async def _pair_lost_note(
    request: Request, act: _LoadedAction, *, settings: Settings, elastic: ElasticClient
) -> str | None:
    """The sentences on the lost escalates of the pair. None when a read fails."""
    from soc_ai.api.webui.routes_alert_actions import (  # noqa: PLC0415 - circular
        pair_lost_claims,
    )

    try:
        return pair_note(
            await pair_lost_claims(
                request,
                elastic,
                settings,
                inv_id=act.inv_real_id,
                kind=act.kind,
                time_range=_GROUP_ACK_RANGE,
            )
        )
    except Exception:
        _LOGGER.warning("escalate scope: the lost escalates were not read", exc_info=True)
        return None


def _escalate_scope_sentence(others: int | None) -> str:
    if others is None:
        return _PAIR_UNREAD
    if not others:
        return _ESCALATE_SENTENCE
    return (
        f"Open one Security Onion case and attach {others + 1} alerts of this rule on the same "
        f"machines from {_GROUP_ACK_RANGE_LABEL}. {_PAIR_MARK}"
    )


_FINDING_CASE_SENTENCE = "Open one Security Onion case for this finding."
_COMMENT_SENTENCE = "Add a comment to a Security Onion case."


def comment_scope_sentence(facts: action_rules.ActionFacts) -> str:
    """What a comment writes, with the case by its id and where the case comes from.

    The card named no case, and the analyst could not tell which case a
    press writes to (range walk 2026-11-22, w2). With no case the sentence
    stays general: the rule then blocks the press. It named "the case this
    investigation opened" when no stored receipt showed a case, also for an
    escalate that found the alert on a case and opened none (V4).
    """
    case_id = action_rules.comment_case(facts)
    if not case_id:
        return _COMMENT_SENTENCE
    head = f"Add a comment to Security Onion case {case_id}."
    if action_rules.comment_case_source(facts) == action_rules.CASE_FROM_CAMPAIGN:
        return f"{head} The case belongs to the campaign {facts.campaign_title}."
    return f"{head} soc-ai recorded this case when a person escalated this investigation."


_NO_SECOND_CASE = "soc-ai opens no second case."
# The end of the answer to a repeated escalate.
_DID_NOT_OPEN_SECOND = "soc-ai did not open a second case."


async def _finding_scope(
    request: Request, act: _LoadedAction, case: _FindingCase
) -> ActionScopeOut:
    """What the escalate of a finding will write: one case, and the alerts it attaches.

    ``count`` is the alerts the press attaches and marks, and ``held`` is the
    cited alerts it skips. The press reads the same record and the same plan.
    The grid can move between the two reads, and the receipt then states the
    real counts.
    """
    state = await _finding_state(request, act, case)
    if state.case_id:
        return ActionScopeOut(
            tool=act.tool_name,
            scope="finding",
            count=0,
            sentence=_already_on_case_sentence(state.case_id),
        )
    if state.open_intent is not None:
        return ActionScopeOut(
            tool=act.tool_name,
            scope="finding",
            count=0,
            sentence=_open_intent_sentence(case),
            retry=True,
            retrySentence=_retry_confirm_sentence(case),
        )
    plan = await _finding_attach_plan(request, case)
    if plan is None:
        return ActionScopeOut(
            tool=act.tool_name,
            scope="finding",
            sentence=f"{_FINDING_CASE_SENTENCE} {action_rules.FINDING_UNREAD}",
        )
    return ActionScopeOut(
        tool=act.tool_name,
        scope="finding",
        count=len(plan.attach),
        held=plan.skipped,
        sentence=_finding_scope_sentence(plan),
    )


def cases_sentence(case_ids: list[str], *, complete: bool) -> str:
    """Where the alert already is: "The alert is already on cases A, B."

    A list the grid did not confirm names its cases as a finding, like the
    Alerts escalate confirm: "soc-ai found the alert on case A."
    """
    noun = "case" if len(case_ids) == 1 else "cases"
    joined = ", ".join(case_ids)
    if complete:
        return f"The alert is already on {noun} {joined}."
    return f"soc-ai found the alert on {noun} {joined}."


@router.get(
    "/investigations/{inv_id}/actions/{index}/scope",
    response_model=ActionScopeOut,
)
async def action_scope(
    request: Request,
    inv_id: str,
    index: StoreInt,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> ActionScopeOut:
    """What the ``index``-th action will write, in the words the card shows.

    The ack plan is the one the execute route then writes, from the same
    helper, so the count on the card is the count of the write. The grid can
    move between the two reads. The receipt then states the real count.
    A failed group read answers scope group with no count, because the press
    plans the group again.
    """
    act = await _load_action(request, inv_id, index)
    if action_rules.opens_finding_case(act.facts, act.tool_name) and act.finding_case is not None:
        return await _finding_scope(request, act, act.finding_case)
    if act.tool_name == "escalate_to_case":
        # The cases the alert is already on, from the sources the execute
        # route asks before it opens a case. A promotion names cited
        # telemetry, and no case read applies to it.
        # The case read and the reads of the pair share one time limit, because
        # the console waits 20 s for this answer.
        ends_at = time.monotonic() + settings.webui_grid_timeout_s
        case_ids, complete = (
            await case_links.cases_of_alert(
                request.app.state.db_sessionmaker, elastic, settings, act.alert_es_id
            )
            if act.alert_es_id and act.facts.promoted is None
            else ([], False)
        )
        if case_ids:
            return ActionScopeOut(
                tool=act.tool_name,
                scope="alert",
                count=0,
                sentence=f"{cases_sentence(case_ids, complete=complete)} {_NO_SECOND_CASE}",
                cases=[
                    _timeline.CaseRefOut(id=c, url=case_links.case_url(settings, c))
                    for c in case_ids
                ],
                casesComplete=complete,
            )
        note, held_until = await note_for_alert(
            request.app.state.db_sessionmaker,
            (act.alert_es_id or "") if act.facts.promoted is None else "",
        )
        held = held_until is not None
        others: int | None = 0
        lost: str | None = None
        if act.facts.promoted is None and not held:
            try:
                async with asyncio.timeout(ends_at - time.monotonic()):
                    others, lost = await asyncio.gather(
                        _pair_count(request, act, settings=settings, elastic=elastic),
                        _pair_lost_note(request, act, settings=settings, elastic=elastic),
                    )
            except TimeoutError:
                # With no count, the press writes one alert.
                others = None
                _LOGGER.info("escalate scope: the grid did not answer for the pair in time")
        return ActionScopeOut(
            tool=act.tool_name,
            scope="alert",
            count=0 if held else None if others is None else 1,
            sentence=(
                note
                if note and held
                else " ".join(p for p in (note, _escalate_scope_sentence(others)) if p)
            ),
            pairAlerts=others or 0,
            # The note of the alert itself names the same lost case.
            pairNote=None if note else lost,
            pairCases=[
                _timeline.CaseRefOut(id=c, url=case_links.case_url(settings, c))
                for c in await pair_cases.cases_of_pair(
                    request.app.state.db_sessionmaker, act.inv_real_id
                )
            ],
        )
    if act.tool_name == "add_case_comment":
        bound = action_rules.comment_case(act.facts)
        return ActionScopeOut(
            tool=act.tool_name,
            scope="case",
            sentence=comment_scope_sentence(act.facts),
            cases=(
                [_timeline.CaseRefOut(id=bound, url=case_links.case_url(settings, bound))]
                if bound
                else []
            ),
            casesComplete=bool(bound),
            commentText=_timeline.comment_text(act.rec.get("tool_args")),
        )
    if act.tool_name != "ack_alert" or act.anchors_a_hunt:
        raise HTTPException(
            status_code=400,
            detail={"reason": "not_executable", "tool": act.tool_name},
        )
    read = (
        await _group_ack_read(
            request,
            rule_name=act.rule_name,
            kind=act.kind,
            settings=settings,
            elastic=elastic,
            own_alert_id=act.alert_es_id,
            own_hits=_recorded_hits(act.events),
        )
        if act.rule_name
        else _GroupAckRead(plan=None)
    )
    if read.unread:
        return ActionScopeOut(
            tool=act.tool_name,
            scope="group",
            rangeLabel=_GROUP_ACK_RANGE_LABEL,
            sentence=_ACK_GROUP_UNREAD,
        )
    plan = read.plan
    if read.verdicts_unread:
        return ActionScopeOut(
            tool=act.tool_name,
            scope="alert",
            count=1,
            sentence=_ACK_VERDICTS_UNREAD_SCOPE
            + _hit_sentence("this alert", _recorded_hits(act.events)),
        )
    if plan is None:
        return await _alert_only_scope(request, act, settings=settings, elastic=elastic)
    # The press of the rule and the press of the alert write the same one alert,
    # so the card shows one button (dogfood of the 1.6.2 panel, AL-18). One alert in the
    # plan can also be another alert of the rule. A group over the cap keeps
    # its button: that press leaves the card open for the next alerts.
    own_only = plan.ids == [act.alert_es_id] and not plan.more
    return ActionScopeOut(
        tool=act.tool_name,
        scope="alert" if own_only else "group",
        count=len(plan.ids),
        hosts=plan.hosts,
        held=plan.held,
        rangeLabel=_GROUP_ACK_RANGE_LABEL,
        sentence=_ack_scope_sentence(plan),
    )


# ── Dismiss a recommendation, and undo it ──────────────────────────────────


class ActionDismissOut(BaseModel):
    dismissed: bool
    by: str
    at: str


async def _record_dismissal(
    request: Request, inv_id: str, index: int, *, kind: str
) -> ActionDismissOut:
    """Store a dismissal (or its undo) of one recommendation, with the actor and time.

    Dismiss changed the card in one tab and nowhere else: a reload, a second
    tab or the next analyst saw the action pending again (dogfood 2026-10-06,
    first hour S4). The record is an investigation event, keyed on the
    action's identity like the execute receipt, so it follows the action
    across a chat-resolve re-index.

    The lock is the lock of the execute (:func:`_lock_address`). A dismissal
    by the alert address took the lock of the address, and a comment by any
    address took the lock of its investigation. The dismissal then answered
    "dismissed" while Security Onion wrote the comment (review 2026-11-22, V1).
    """
    address = await _lock_address(request, inv_id, index)
    async with _action_lock(address, index):
        act = await _load_action(request, inv_id, index)
        executed = _executed_actions(act.events)
        if act.action_key in executed or f"#idx:{index}" in executed:
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "already_executed",
                    "hint": "soc-ai already executed this action. You cannot dismiss it.",
                },
            )
        user = await identify_caller(request)
        at = _now_iso()
        async with request.app.state.db_sessionmaker() as db:
            await inv_svc.append_next_events(
                db,
                act.inv_real_id,
                [
                    dismissal_event(
                        kind=kind,
                        index=index,
                        action_key=act.action_key,
                        tool_name=act.tool_name,
                        by=user,
                        at=at,
                    )
                ],
            )
    # A dismissed action changes what waits in a campaign.
    campaign_refresh.request_refresh()
    return ActionDismissOut(dismissed=kind == "action_dismissed", by=user, at=at)


def dismissal_event(
    *,
    kind: str,
    index: int,
    action_key: str,
    tool_name: str,
    by: str,
    at: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The event of a dismissal, ``action_dismissed``, or of its undo, ``action_restored``.

    The dismiss route and the clear of Needs you
    (:mod:`soc_ai.webui.needs_you_clear`) write this one shape, so the action
    card reads both the same. ``extra`` adds keys to the payload: the clear
    adds its reason and its id.
    """
    payload: dict[str, Any] = {
        "index": index,
        "action_key": action_key,
        "tool_name": tool_name,
        "by": by,
        "at": at,
    }
    payload.update(extra or {})
    return {"kind": kind, "payload": payload}


@router.post(
    "/investigations/{inv_id}/actions/{index}/dismiss",
    response_model=ActionDismissOut,
)
async def dismiss_action(request: Request, inv_id: str, index: StoreInt) -> ActionDismissOut:
    """Dismiss one recommendation. Nothing is written to Security Onion."""
    return await _record_dismissal(request, inv_id, index, kind="action_dismissed")


@router.post(
    "/investigations/{inv_id}/actions/{index}/restore",
    response_model=ActionDismissOut,
)
async def restore_action(request: Request, inv_id: str, index: StoreInt) -> ActionDismissOut:
    """Undo a dismissal. The recommendation is pending again."""
    return await _record_dismissal(request, inv_id, index, kind="action_restored")


# ── Chat verdict resolution ────────────────────────────────────────────────


class ResolveIn(BaseModel):
    message_id: int
    token: str
    # The key of the card that the operator read (``verdictState``,
    # soc_ai.api.webui._verdict_card.card_read). The press refuses with 409
    # ``card_changed`` when the investigation changed after that read, so a
    # press never skips a warning that the card did not show. An older
    # console sends none, and the press then works only for a card with no
    # warning.
    seen: str | None = Field(default=None, max_length=64)


class ResolveUndoIn(BaseModel):
    message_id: StoreInt
    token: str = Field(max_length=128)


# The attribute of app.state that holds the lock of each proposal message.
_RESOLVE_LOCKS_ATTR = "_resolve_locks"


def _resolve_lock(state: Any, message_id: int) -> asyncio.Lock:
    """The lock of one proposal message in this process.

    The row lock of :func:`_locked_proposal` serializes two workers on
    PostgreSQL. SQLite renders no ``FOR UPDATE``, and its store serves one
    process, so this lock serializes the two calls there. The locks live on
    the app state: two apps in one test process keep two sets, as two
    workers do.
    """
    locks: WeakValueDictionary[int, asyncio.Lock] | None = getattr(state, _RESOLVE_LOCKS_ATTR, None)
    if locks is None:
        locks = WeakValueDictionary()
        setattr(state, _RESOLVE_LOCKS_ATTR, locks)
    lock = locks.get(message_id)
    if lock is None:
        lock = asyncio.Lock()
        locks[message_id] = lock
    return lock


async def _locked_proposal(db: Any, message_id: int) -> ChatMessage | None:
    """The proposal message, read under a row lock until the commit (decision 40).

    Two calls of one proposal read ``applied`` one after the other: the second
    waits for the commit of the first and then reads ``applied`` true. The
    read before this lock let two calls on PostgreSQL READ COMMITTED both pass
    the check and both resolve.
    """
    found = await db.execute(
        select(ChatMessage)
        .where(ChatMessage.id == message_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    row: ChatMessage | None = found.scalar_one_or_none()
    return row


@router.post("/investigations/{inv_id}/resolve")
async def resolve_investigation(request: Request, inv_id: str, body: ResolveIn) -> dict[str, Any]:
    """Apply a validated chat verdict proposal. Token + message gated, idempotent.

    Two calls of one proposal give one winner: the message row is read under
    a row lock (:func:`_locked_proposal`) and a lock of this process
    (:func:`_resolve_lock`), and the second call answers 409
    ``already_applied``.

    A newer investigation of the alert that replaced this one answers 409
    ``superseded`` with its id, as the override route does.

    The press reads the warning of the card again
    (:func:`_verdict_card.card_read`) and answers 409 ``card_changed`` when
    the key ``seen`` differs, or when the body holds no key and the card has
    a warning. A card that proposes the verdict that stands answers 409
    ``current_verdict``, as the console offers no Apply for it. The apply
    stores the earlier state and a one-time token
    in the meta of the message, in the same commit as the verdict, for
    ``POST /investigations/{id}/resolve/undo``.
    """
    # Not owner-scoped: any authenticated caller may apply a proposal, consistent
    # with the action-execute route. The actor is recorded for audit.
    resolved_by = await identify_caller(request)
    async with (
        _resolve_lock(request.app.state, body.message_id),
        request.app.state.db_sessionmaker() as db,
    ):
        msg = await _locked_proposal(db, body.message_id)
        if msg is None or msg.investigation_id != inv_id:
            raise HTTPException(status_code=404, detail={"reason": "proposal_not_found"})
        meta = msg.meta or {}
        if meta.get("kind") != "verdict_proposal" or meta.get("validation") != "pass":
            raise HTTPException(status_code=400, detail={"reason": "not_applyable"})
        if meta.get("token") != body.token:
            raise HTTPException(status_code=403, detail={"reason": "bad_token"})
        if meta.get("applied"):
            raise HTTPException(status_code=409, detail={"reason": "already_applied"})
        proposal = meta.get("proposal") or {}
        verdict = proposal.get("verdict")
        if not verdict:
            raise HTTPException(status_code=400, detail={"reason": "malformed_proposal"})
        inv = await db.get(Investigation, inv_id, populate_existing=True)
        if inv is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        newer = await verdict_card.superseded_by(db, inv)
        if newer:
            # The rule of the override route. An apply made an analyst
            # verdict stand for the alert over the newer investigation, and
            # blocked its Escalate (review of round 2, finding 2).
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "superseded",
                    "invId": newer,
                    "hint": verdict_card.LINE_SUPERSEDED.format(inv=newer),
                },
            )
        if verdict == inv.verdict:
            # The console offers no Apply for the verdict that stands. The
            # press replaced the confidence, the rationale and the resolution
            # of an analyst with no line in the warning (round 2 dogfood, U-4).
            raise api_error(409, "current_verdict", _HINT_CURRENT_VERDICT)
        # The card is read on each press. A press with no key is a console
        # that showed no warning, so a card with a warning refuses it (round 2
        # dogfood, safety S3).
        read = await verdict_card.card_read(db, inv, proposal, state=request.app.state)
        if (body.seen is None and read.lines) or (
            body.seen is not None and not secrets.compare_digest(read.key, body.seen)
        ):
            raise api_error(409, "card_changed", _HINT_CARD_CHANGED)
        # A proposal is model text too. A comment it recommends needs a case
        # that this investigation opened, like a comment in a report.
        actions = await verdict_card.proposal_actions(db, inv_id, proposal)
        # The undo of this apply: the earlier state, the presser, and the
        # newest event, so an action executed after the apply blocks the undo.
        # inv_svc.resolve marks the message applied in the same commit.
        msg.meta = {
            **meta,
            verdict_card.UNDO_KEY: {
                "token": secrets.token_urlsafe(16),
                "by": resolved_by,
                "at": _now_iso(),
                "before": {
                    **inv_svc.verdict_snapshot(inv),
                    "alert": await inv_svc.alert_snapshot(db, inv),
                },
                "sequence": await inv_svc.last_event_sequence(db, inv_id),
                # The clear of Needs you that stood before the apply. A later
                # clear blocks the undo (_verdict_card.undo_refusal).
                "cleared": verdict_card.clear_id(inv),
            },
        }
        updated = await inv_svc.resolve(
            db,
            inv_id,
            verdict=verdict,
            confidence=proposal.get("confidence"),
            rationale=proposal.get("rationale"),
            recommended_actions=actions,
            resolved_by=resolved_by,
            source_message_id=body.message_id,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
    return {"ok": True, "verdict": verdict}


_HINT_CARD_CHANGED = (
    "The investigation changed after you read this card, so soc-ai changed nothing. "
    "Read the card again."
)
_HINT_CURRENT_VERDICT = "The card proposes the current verdict, so soc-ai changed nothing."
_HINT_UNDO_DEMO = DEMO_READ_ONLY_HINT
_HINT_UNDO_SESSION = "An undo needs a session in the console. Log in to the console and press Undo."
_HINT_UNDO_NOTHING = "This verdict was not applied, so no undo applies."
_HINT_UNDO_DONE = "This verdict is undone already."
_HINT_UNDO_NOT_YOURS = (
    "Another operator applied this verdict. Only that operator or an admin can undo it."
)
_HINT_UNDO_TOKEN = "soc-ai does not know this undo. Read the chat again."  # noqa: S105 - a sentence
_HINT_UNDO_AUDIT = (
    f"{AUDIT_FAILING} The press changed nothing. Press Undo again when the audit trail works."
)
_HINT_UNDO_FAILED = "The store did not take the undo, so soc-ai changed nothing. Press Undo again."


@asynccontextmanager
async def _action_locks(inv: Investigation) -> AsyncIterator[None]:
    """Hold the lock of each recommended action of the investigation, by each address.

    The execute route holds the lock of one ``(address, index)`` while it
    writes and stores its receipt (:func:`execute_action`). With the locks,
    an execute that started before the undo ends first, and the undo then
    reads its receipt. An execute after the undo reads the restored list.
    The locks are taken in one order, so two undos cannot wait on each other.
    """
    report = inv.report if isinstance(inv.report, dict) else {}
    recs = report.get("recommended_actions")
    count = len(recs) if isinstance(recs, list) else 0
    addresses = sorted({inv.id, *([inv.alert_es_id] if inv.alert_es_id else [])})
    async with AsyncExitStack() as stack:
        for address in addresses:
            for index in range(count):
                await stack.enter_async_context(_action_lock(address, index))
        yield


async def _refuse_a_later_decision(
    request: Request,
    db: Any,
    inv: Investigation,
    meta: Mapping[str, Any],
    record: dict[str, Any],
    *,
    user: str,
) -> None:
    """Run :func:`_verdict_card.undo_refusal` again on the row as the store holds it now.

    The row is read under a row lock. PostgreSQL holds the lock until the
    commit of the restore, so an override that starts after this read waits
    for the restore and then stands. SQLite renders no ``FOR UPDATE``, and
    the read there still sees each commit before it. ``populate_existing``
    puts the values of the store on ``inv``, the object that the restore
    writes. A refusal comes after the intent record, so the result record
    states it before the 409.
    """
    found = await db.execute(
        select(Investigation)
        .where(Investigation.id == inv.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    refusal: tuple[str, str] | None = ("verdict_changed", verdict_card.HINT_CHANGED)
    if found.scalar_one_or_none() is not None:
        refusal = await verdict_card.undo_refusal(db, inv, int(record["message_id"]), meta)
    if refusal is None:
        return
    await audit_record(
        request.app.state,
        "chat_verdict_undo_result",
        {**record, "state": "refused", "reason": refusal[0], "undone_by": user},
        user=user,
    )
    raise api_error(409, refusal[0], refusal[1])


@router.post("/investigations/{inv_id}/resolve/undo")
async def undo_resolve(request: Request, inv_id: str, body: ResolveUndoIn) -> dict[str, Any]:
    """Undo the apply of a chat verdict card. The presser or an admin, one time.

    The earlier state comes back exactly (:func:`inv_svc.restore_verdict`):
    the verdict, the confidence, the rationale, who set the verdict, the
    recommended actions, and so the wait in Needs you. The actions that the
    apply added go.

    Refusals: 403 ``demo_mode``, ``session_required`` (a bearer token),
    ``not_your_apply`` or ``bad_token``; 404 ``proposal_not_found``; 409
    ``nothing_to_undo``, ``already_undone``, or a later decision of an
    operator that stands (:func:`_verdict_card.undo_refusal` names each
    reason: a later verdict, a later clear from Needs you, an executed
    action); 503
    ``audit_stopped``: the intent record ``chat_verdict_undo`` comes before
    the restore and fails closed. The record ``chat_verdict_undo_result``
    follows the restore. A restore that the store did not take answers 503
    ``undo_failed``: the result record then states ``failed`` and the type of
    the error, and the undo stays open.
    """
    settings = request.app.state.settings
    if is_demo(settings):
        raise api_error(403, "demo_mode", _HINT_UNDO_DEMO)
    caller = await caller_of(request)
    if not may_press(caller, settings):
        raise api_error(403, "session_required", _HINT_UNDO_SESSION)
    async with (
        _resolve_lock(request.app.state, body.message_id),
        request.app.state.db_sessionmaker() as db,
    ):
        msg = await _locked_proposal(db, body.message_id)
        if msg is None or msg.investigation_id != inv_id:
            raise HTTPException(status_code=404, detail={"reason": "proposal_not_found"})
        meta = dict(msg.meta or {})
        if meta.get("kind") != verdict_card.VERDICT_PROPOSAL:
            raise HTTPException(status_code=400, detail={"reason": "not_applyable"})
        undo = meta.get(verdict_card.UNDO_KEY)
        if not meta.get("applied") or not isinstance(undo, dict):
            raise api_error(409, "nothing_to_undo", _HINT_UNDO_NOTHING)
        if undo.get("done"):
            raise api_error(409, "already_undone", _HINT_UNDO_DONE)
        if not verdict_card.may_undo(undo, caller, settings):
            raise api_error(403, "not_your_apply", _HINT_UNDO_NOT_YOURS)
        if not secrets.compare_digest(str(undo.get("token") or ""), body.token):
            raise api_error(403, "bad_token", _HINT_UNDO_TOKEN)
        inv = await db.get(Investigation, inv_id, populate_existing=True)
        if inv is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        before = undo.get("before")
        if not isinstance(before, dict):
            raise api_error(409, "nothing_to_undo", _HINT_UNDO_NOTHING)
        async with _action_locks(inv):
            refusal = await verdict_card.undo_refusal(db, inv, int(msg.id), meta)
            if refusal is not None:
                raise api_error(409, refusal[0], refusal[1])
            record = {
                "investigation_id": inv_id,
                "message_id": int(msg.id),
                "applied_by": undo.get("by"),
                "applied_at": undo.get("at"),
                "replaces": inv.verdict,
                "restores": before.get("verdict"),
            }
            try:
                await audit_record(
                    request.app.state,
                    "chat_verdict_undo",
                    {**record, "undone_by": caller.username},
                    user=caller.username,
                    mutating=True,
                )
            except Exception:  # fail closed: nothing changed, and the undo stays open
                raise api_error(503, "audit_stopped", _HINT_UNDO_AUDIT) from None
            # The intent record waits on the audit trail, and an override of
            # another request can commit in that time. The restore then wrote
            # the snapshot over it and answered 200 (round 2 dogfood, safety
            # S2). The row is read again under a row lock, and the checks run
            # again, so a later decision answers 409.
            await _refuse_a_later_decision(request, db, inv, meta, record, user=caller.username)
            done = {"by": caller.username, "at": _now_iso()}
            kept = {k: v for k, v in undo.items() if k != "token"}
            try:
                restored = await inv_svc.restore_verdict(
                    db,
                    inv,
                    before,
                    message=msg,
                    meta={**meta, verdict_card.UNDO_KEY: {**kept, "done": done}},
                )
            except Exception as exc:
                # restore_verdict raises only before its commit lands, so the
                # store holds the apply and the undo stays open. The intent
                # record stands, and the trail must state the failure
                # (review of round 2, finding 5). The record fails open.
                with contextlib.suppress(Exception):
                    await db.rollback()
                _LOGGER.warning("verdict undo: the restore failed for %s", inv_id, exc_info=True)
                await audit_record(
                    request.app.state,
                    "chat_verdict_undo_result",
                    {
                        **record,
                        "state": "failed",
                        "error": type(exc).__name__,
                        "undone_by": caller.username,
                    },
                    user=caller.username,
                )
                raise api_error(503, "undo_failed", _HINT_UNDO_FAILED) from None
    await audit_record(
        request.app.state,
        "chat_verdict_undo_result",
        {
            **record,
            "state": "done",
            # The verdict of the snapshot: the row may not read again after
            # a failed step past the commit (inv_svc.restore_verdict).
            "verdict": before.get("verdict"),
            "leads_reopened": restored.leads_reopened,
            "undone_by": caller.username,
        },
        user=caller.username,
    )
    return {
        "ok": True,
        "verdict": before.get("verdict"),
        "undoneBy": done["by"],
        "undoneAt": done["at"],
    }


# ── Manual verdict override ────────────────────────────────────────────────

_VALID_VERDICTS = {"true_positive", "false_positive", "needs_more_info"}


def _override_headline(user: str, reason: str | None) -> str:
    """The rationale headline after an analyst override.

    The headline used to keep the model's text when the analyst gave no
    reason, and the old benign sentence then stood over a true positive
    (dogfood 2026-10-06, first hour S3).
    """
    text = (reason or "").strip().rstrip(".")
    return f"Verdict set by {user}: {text}." if text else f"Verdict set by {user}."


def _override_actions(
    verdict: str, *, user: str, rule_name: str | None, headline: str
) -> list[dict[str, Any]]:
    """The recommended actions that fit an analyst's verdict.

    A true positive gets one escalate and never an ack. A false positive gets
    one ack. A needs more info verdict gets none: the page offers Request
    more info. The case title and the description are bound here, from the
    rule and the analyst's words, because the escalate needs both.
    """
    if verdict == "true_positive":
        return [
            {
                "tool_name": "escalate_to_case",
                "tool_args": {
                    "case_title": fit_case_title(rule_name or _DEFAULT_CASE_TITLE),
                    "case_description": fit_case_description(headline),
                },
                "rationale": (
                    f"{user} set the verdict to true positive. "
                    "Open a Security Onion case for this alert."
                ),
            }
        ]
    if verdict == "false_positive":
        return [
            {
                "tool_name": "ack_alert",
                "tool_args": {},
                "rationale": f"{user} set the verdict to false positive. Acknowledge the alert.",
            }
        ]
    return []


class OverrideVerdictIn(BaseModel):
    verdict: str
    rationale: str | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


@router.post("/investigations/{inv_id}/override")
async def override_verdict(
    request: Request, inv_id: str, body: OverrideVerdictIn
) -> dict[str, Any]:
    """Manually override a completed investigation's verdict with analyst provenance."""
    if body.verdict not in _VALID_VERDICTS:
        valid = sorted(_VALID_VERDICTS)
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "invalid_verdict",
                "valid": valid,
                "hint": f"verdict accepts one of these values: {', '.join(valid)}.",
            },
        )
    resolved_by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        if inv.status == "running":
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "investigation_running",
                    "hint": "Wait for the investigation to complete before you override.",
                },
            )
        from soc_ai.api.webui.routes_investigations import (  # noqa: PLC0415 - route cycle
            superseding_run_id,
        )

        newer = await superseding_run_id(db, inv)
        if newer:
            # A record keeps the verdict it reached. An override on it changed
            # the verdict of a run the alert no longer stands on, and the
            # alert row never showed it (dogfood 2026-10-19, R2-D4).
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "superseded",
                    "invId": newer,
                    "hint": f"Investigation {newer} replaced this one. Override that one.",
                },
            )
        if (
            inv.verdict == "true_positive"
            and body.verdict == "false_positive"
            and not (body.rationale or "").strip()
        ):
            # A true positive that turns into a false positive needs a reason
            # on record. The rationale was optional, and one press closed a
            # threat with no word of why (review 2 B5).
            raise HTTPException(
                status_code=422,
                detail={
                    "reason": "rationale_required",
                    "hint": "State why the true positive is a false positive in the rationale.",
                },
            )
        headline = _override_headline(resolved_by, body.rationale)
        updated = await inv_svc.resolve(
            db,
            inv_id,
            verdict=body.verdict,
            confidence=body.confidence if body.confidence is not None else 1.0,
            rationale=headline,
            # The actions follow the new verdict. A true positive kept the
            # model's "Acknowledge alert" and its benign reason.
            recommended_actions=_override_actions(
                body.verdict, user=resolved_by, rule_name=inv.rule_name, headline=headline
            ),
            resolved_by=resolved_by,
            resolved_via="manual",
            source_message_id=None,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
    return {
        "ok": True,
        "verdict": body.verdict,
        "confidence": updated.confidence,
        "resolvedBy": resolved_by,
    }
