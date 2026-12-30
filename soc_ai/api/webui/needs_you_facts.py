"""The facts of one Needs you item, so the row is prepared for a decision.

``GET /needs-you/items`` listed a title, one sentence and a time for each
decision. The analyst opened each item to learn what it was: the dogfood of
2026-11-17 found the live lead as row 31 of 31, under 30 investigations of
134 days, and no row stated a verdict, an impact or a machine.

Each item now states its verdict, confidence, impact, severity, machines,
event time, why it waits and the action that waits with what that action
writes. A value that soc-ai does not hold is None, never a guess: a lead has
no verdict, the item of the alert groups names no machine, and a campaign has
no confidence of its own.

The readers here are batch reads for one list, one or two queries for every
type. Each takes the ids of the items it fills.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Literal, get_args

from pydantic import BaseModel
from sqlalchemy import select

from soc_ai.campaigns.facts import chunked
from soc_ai.store import first_line as first_line_svc
from soc_ai.store.models import (
    AlertAssignment,
    CampaignMember,
    EntityObservation,
    Hunt,
    Investigation,
    InvestigationEvent,
)
from soc_ai.triage_models import IMPACT_ORDER, TRUE_POSITIVE, is_pipeline_fallback, stored_impact

_LOGGER = logging.getLogger(__name__)

# The most machines one row names. The rest is a count.
MAX_MACHINES = 3

# The severities a stored alert document can state, the worst first. Any other
# value, and a document with none, is a severity soc-ai does not hold.
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

# The stored context events that hold the alert document of a run.
_CONTEXT_KINDS = ("enriched_alert_context", "alert_context")

# The entity types of a lead that name a machine.
_MACHINE_ENTITY_KINDS = frozenset({"host", "ip", "address"})


class NeedsYouMachineOut(BaseModel):
    """One machine of an item: its name and its address, each None when not held.

    ``machineKey`` is the key of the machine page, ``/hosts/{machineKey}``. It
    is None for an address that no machine of the Hosts data holds.
    """

    name: str | None = None
    address: str | None = None
    machineKey: str | None = None


class NeedsYouVerdictChangeOut(BaseModel):
    """The last change of a verdict by a person (decision P-09).

    ``by`` is the name of the person as the console shows it, and ``at`` the
    time, ISO-8601 UTC. ``fromVerdict`` is None when the record holds no
    earlier verdict. ``reason`` is None when the person gave none, and when a
    later entry without a change replaced it.
    """

    by: str
    at: str | None = None
    fromVerdict: str | None = None
    toVerdict: str
    reason: str | None = None


class NeedsYouAlertCountsOut(BaseModel):
    """The counts line of Needs you: the alert groups of the range (decisions P-01, P-02).

    The numbers come from the read of the Alerts list that counts the groups
    with no verdict: muted rules and groups with no open alert are hidden, as
    the list hides them. ``groups`` and ``events`` count the rows and their
    alert events. ``verdicts`` counts the groups under each value of the
    verdict filter of Alerts, so ``{href}&verdict={key}`` opens a list of that
    many groups. The five values add up to ``groups``.

    ``range`` is the range word of Alerts (``7d``) or ``custom``, ``label``
    its words, and ``since`` and ``until`` its bounds, ISO-8601 UTC. ``capped``
    is True when the range of the page is longer than 30 days, and the numbers
    then cover its last 30 days. ``floor`` is True when the group limit of the
    grid cut the list, and ``incomplete`` states what the grid left out of the
    read. Each number is then a minimum.
    """

    range: str
    label: str
    since: str
    until: str
    href: str
    capped: bool = False
    floor: bool = False
    incomplete: str | None = None
    groups: int
    events: int
    verdicts: dict[str, int]


class NeedsYouActionOut(BaseModel):
    """The action that waits on an item, and what the action writes.

    ``label`` is the words of the button. ``writes`` states what the action
    changes, and where: in soc-ai, or in Security Onion.
    """

    label: str
    writes: str


class NeedsYouRowActionOut(BaseModel):
    """One recommended action that the row can execute (lab round 2026-11-22, QU1).

    The press goes to the execute route that exists:
    ``POST /investigations/{investigationId}/actions/{index}/execute``. An ack
    takes the body ``{"scope": "group"}``, the default, or
    ``{"scope": "alert"}`` for the alert of the investigation alone. Dismiss
    is ``POST /investigations/{investigationId}/actions/{index}/dismiss``.

    ``investigationId`` and ``index`` are the keys of those routes. ``actionId``
    is the id of the action card on the investigation page. ``type`` is
    ``ack``, ``escalate`` or ``comment``. ``label`` is the words of the
    button. ``writes`` is the sentence of what the press writes. ``target``
    names what the action acts on, and ``targetType`` is ``alert``,
    ``case``, ``finding`` or ``lead``.

    ``alertCount`` is the count of the alerts that the press writes to in
    Security Onion, when soc-ai knows it before a grid read: 1 for the
    escalate of an alert. It is null for a comment, which writes to a case.
    ``alertCountFromScope`` is True when the count depends on the grid: an
    ack of the alerts of the rule, and the case of a finding with its cited
    alerts. ``GET /investigations/{investigationId}/actions/{index}/scope``
    then states the count and the sentence before the press, as the action
    card does. ``alertCount`` is then null.

    ``executable`` is False in the read-only demo, and ``reason`` then says why.
    """

    investigationId: str
    index: int
    actionId: str
    type: str
    label: str
    writes: str
    target: str | None = None
    targetType: str | None = None
    alertCount: int | None = None
    alertCountFromScope: bool = False
    executable: bool = True
    reason: str | None = None


# ── The actions ────────────────────────────────────────────────────────────

# What each recommended action writes. The keys are the tags of the action
# card (soc_ai.api.webui._timeline._ACTION_TAG). The ack of a run with a rule
# writes the group plan of the execute route: the unacknowledged alerts of the
# rule in the range of routes_actions._GROUP_ACK_RANGE_LABEL. The row read
# "Acknowledges the alert" over a press that wrote 34 alerts (usability study
# 2026-11-22, B11).
_ACTION_WRITES = {
    "ack": "Acknowledges the alerts of this rule from the last 7 days in Security Onion.",
    "escalate": "Opens a case in Security Onion.",
    "comment": "Adds a comment to the Security Onion case.",
}
# The ack of a run with no rule name writes the one alert of the run.
_ALERT_ACK_WRITES = "Acknowledges the alert in Security Onion."
# The escalate of a promoted finding opens a case from the stored finding.
_FINDING_ESCALATE_WRITES = "Opens a case in Security Onion from the stored finding."


def _writes_of(tag: str, target_type: str | None, *, rule_name: str | None = "rule") -> str | None:
    """What one action writes, in one sentence, or None for a tag that writes nothing known."""
    if tag == "escalate" and target_type == "finding":
        return _FINDING_ESCALATE_WRITES
    if tag == "ack" and not rule_name:
        return _ALERT_ACK_WRITES
    return _ACTION_WRITES.get(tag)


def row_actions(run: Any, waiting: Sequence[Any]) -> list[NeedsYouRowActionOut]:
    """The waiting actions of a run that its row can execute, in the order of the report.

    ``waiting`` holds the :class:`~soc_ai.api.webui._timeline.WaitingActionOut`
    of the run, under the one action rule
    (:func:`soc_ai.api.webui.routes_meta.waiting_actions_by_run`). The words
    and the counts follow the scope route of the action card
    (:func:`soc_ai.api.webui.routes_actions.action_scope`): an ack of a run
    with a rule writes the group plan, which the grid decides, and the case
    of a finding attaches its cited alerts, which the grid decides. The
    escalate of an alert writes one alert.

    The escalate of a finding that waits on "Try again" is left out: the
    investigation page offers that press behind its confirm.
    """
    rule_name = getattr(run, "rule_name", None)
    out: list[NeedsYouRowActionOut] = []
    for action in waiting:
        if getattr(action, "retry", False):
            continue
        tag = str(getattr(action, "type", "") or "")
        target_type = getattr(action, "targetType", None)
        writes = _writes_of(tag, target_type, rule_name=rule_name)
        label = str(getattr(action, "label", "") or "")
        if writes is None or not label:
            continue
        from_scope = (tag == "ack" and bool(rule_name)) or (
            tag == "escalate" and target_type == "finding"
        )
        out.append(
            NeedsYouRowActionOut(
                investigationId=str(run.id),
                index=int(action.index),
                actionId=str(action.id),
                type=tag,
                label=label,
                writes=writes,
                target=getattr(action, "target", None),
                targetType=target_type,
                alertCount=None if from_scope or tag == "comment" else 1,
                alertCountFromScope=from_scope,
                executable=bool(getattr(action, "executable", True)),
                reason=getattr(action, "reason", None),
            )
        )
    return out


CAMPAIGN_ACTION = NeedsYouActionOut(
    label="Decide on the campaign",
    writes=(
        "soc-ai stores the decision. Close can acknowledge the alerts and Case opens a case "
        "in Security Onion."
    ),
)
# The link of the row opens the investigation, as "Decide on the campaign" opens
# the campaign. The label was the name of the button "Override verdict" of that
# page, and the link opened no dialog (panel of 1.6.2, L5).
VERDICT_ACTION = NeedsYouActionOut(
    label="Decide on the verdict",
    writes="soc-ai stores the verdict. Nothing goes to Security Onion.",
)
# A hunted lead offers Read hunt, Dismiss and Hunt again (LEAD_STATE_ACTIONS
# in frontend/src/components/LeadsStrip.tsx). The step named Promote, and no
# lead offers it since 2026-10-07 (walk of the range 2026-11-23, F4).
LEAD_DECIDE_ACTION = NeedsYouActionOut(
    label="Decide on the lead",
    writes=(
        "Dismiss closes the lead in soc-ai. Hunt again starts one more hunt. "
        "Nothing goes to Security Onion."
    ),
)
LEAD_HUNT_ACTION = NeedsYouActionOut(
    label="Hunt the lead",
    writes="soc-ai starts a hunt. Nothing goes to Security Onion.",
)
# A true positive that waits with no action that the console can execute
# (round "decide once" part 2, OW2). The card "No automatic action" of the
# investigation page offers the acknowledge and the escalate.
NO_ACTION_ACTION = NeedsYouActionOut(
    label="Acknowledge or escalate",
    writes="The analyst decides on the investigation page.",
)
# A true positive that waits with no step that the console can write: the
# report recommends text actions only, or a promotion landed the run with no
# action or with writes that it blocks for good (owner decision 2026-11-23,
# range walk F1). The analyst does the work by hand and
# marks the investigation (soc_ai/webui/needs_you_handled.py).
HANDLED_ACTION = NeedsYouActionOut(
    label="Mark as handled",
    writes=(
        "soc-ai stores your name and the time. The verdict stays true positive. "
        "Nothing goes to Security Onion."
    ),
)


def _dismiss_action(writes: int) -> NeedsYouActionOut:
    """The Dismiss of the blocked writes of a run: one or each."""
    if writes == 1:
        return NeedsYouActionOut(
            label="Dismiss the recommended action",
            writes="Dismiss closes the action in soc-ai. Nothing goes to Security Onion.",
        )
    return NeedsYouActionOut(
        label="Dismiss each recommended action",
        writes="Dismiss closes each action in soc-ai. Nothing goes to Security Onion.",
    )


def no_action_action(run: Any) -> NeedsYouActionOut:
    """The step of a true positive with no waiting action, as its page offers it.

    The card "No automatic action" of the investigation page offers the
    acknowledge and the escalate only for a run with no recommended action
    and no write block. A promotion blocks each write (``writeBlockedReason``).
    The row of a promoted lead read "Acknowledge or escalate" over a page
    that offered neither (browser walk 2026-11-23, Q2).

    The page keeps Dismiss on each blocked write. A run waits with no waiting
    action only when each write is open and blocked, so a Dismiss of each one
    decides the run (:func:`action_rules.analyst_decided`). A run with no
    write that the console can ever execute names Mark as handled
    (:func:`action_rules.no_write_step`): text actions only, a promotion with
    no action, or writes that the promotion blocks for good (range walk
    2026-11-23, F1). The row named Override verdict, and an override of a
    correct verdict stored a false record (owner decision 2026-11-23).
    """
    from soc_ai.api.webui import action_rules  # noqa: PLC0415 - lazy
    from soc_ai.tools.write_exec import WRITE_TOOLS  # noqa: PLC0415 - lazy

    if action_rules.no_write_step(run):
        return HANDLED_ACTION
    report = run.report if isinstance(run.report, dict) else {}
    recommended = [rec for rec in report.get("recommended_actions") or [] if isinstance(rec, dict)]
    writes = sum(1 for rec in recommended if rec.get("tool_name") in WRITE_TOOLS)
    return _dismiss_action(writes) if writes else NO_ACTION_ACTION


ALERTS_ACTION = NeedsYouActionOut(
    label="Set a verdict on each group",
    writes=(
        "An investigation stores a verdict in soc-ai. An acknowledgement writes to Security Onion."
    ),
)


# The tags of the waiting actions, the largest effect first (round "decide
# once" part 2, OW3). An escalate opens a case, an acknowledge closes the
# alert, and a comment adds text to a case that exists.
_EFFECT_ORDER = ("escalate", "ack", "comment")


def _effect_rank(action: Any) -> int:
    tag = str(getattr(action, "type", "") or "")
    return _EFFECT_ORDER.index(tag) if tag in _EFFECT_ORDER else len(_EFFECT_ORDER)


def waiting_action(waiting: Sequence[Any]) -> NeedsYouActionOut | None:
    """The waiting action of a run with the largest effect, as the row states it, or None.

    ``waiting`` holds the :class:`~soc_ai.api.webui._timeline.WaitingActionOut`
    of the run, under the one action rule. An escalate comes before an
    acknowledge: a row of production stated the acknowledge of a true
    positive whose investigation also recommended an escalate (dogfood
    2026-11-17, N6). The order of the cards on the investigation page stays
    the order of the report. Two actions of one effect keep that order.
    """
    if not waiting:
        return None
    first = min(waiting, key=_effect_rank)
    tag = str(getattr(first, "type", "") or "")
    writes = _writes_of(tag, getattr(first, "targetType", None))
    label = str(getattr(first, "label", "") or "")
    if writes is None or not label:
        return None
    return NeedsYouActionOut(label=label, writes=writes)


# ── The words of why an item waits ─────────────────────────────────────────


def _plural(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


CAMPAIGN_WHY = "The campaign has no decision."
VERDICT_WHY = "The verdict needs more info."
LEAD_HUNTED_WHY = "The hunt of the lead ended, and the lead has no decision."
LEAD_NOT_HUNTED_WHY = "No hunt read the lead, and the lead has no decision."
# A lead that soc-ai reopened holds no hunt since the reopen. Its row read "No
# hunt read the lead" and "Waits for 50 days" over a lead that a hunt had
# closed, while the Leads tab and the lead page read "Reopened" and "The
# earlier lead hunt ran 50 days ago and found no threat" (walk of production
# 2026-11-23, P1). The row now states the reopen and the earlier hunt in the
# words of the Leads tab (frontend/src/lib/leadWords.ts, leadHuntResult and
# huntOnRecordWords), and the wait counts from the reopen. The Reopen of an
# analyst keeps hunt_id, and its row read the generic LEAD_HUNTED_WHY (walk of
# the range 2026-11-23, F2): the row reads the reopen from the decisions.
LEAD_REOPENED_WHY = (
    "Reopened. No hunt read the lead since the reopen, and the lead has no decision."
)
_EARLIER_THREAT = "An earlier hunt found a threat."

# The words of LEAD_OUTCOME_WORDS in leadWords.ts, by the outcome code of the
# newest hunt of the lead row (routes_hunts._lead_outcome_code).
_EARLIER_HUNT_WORDS = {
    "threats": "found a threat",
    "threat_found": "found a threat",
    "threats_confirmed": "confirmed a threat",
    "clean": "found no threat",
    "no_threat": "found no threat",
    "no_threat_confirmed": "confirmed no threat",
    "not_confirmed": "did not confirm a threat",
    "no_answer": "gave no answer",
    "suspicious": "found the activity suspicious",
    "gap": "found no threat, with a visibility gap",
    "no_threat_gap": "found no threat, with a visibility gap",
}
_THREAT_CODES = frozenset({"threats", "threat_found", "threats_confirmed"})
_STOPPED_HUNT = frozenset({"error", "cancelled", "interrupted"})


def _ago_words(seconds: float) -> str:
    """A past time in words, by the rule of ``agoWords`` in leadWords.ts."""
    if seconds < 60:
        return "less than a minute ago"
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{_plural(minutes, 'minute', 'minutes')} ago"
    hours = minutes // 60
    if hours < 24:
        return f"{_plural(hours, 'hour', 'hours')} ago"
    return f"{_plural(hours // 24, 'day', 'days')} ago"


def earlier_hunt_sentence(
    status: str,
    outcome: str,
    started_at: str | None,
    *,
    now: datetime,
    which: str = "earlier",
) -> str:
    """The earlier lead hunt of a reopened lead, in one sentence.

    ``status``, ``outcome`` and ``started_at`` are the fields of the newest
    hunt on the lead row (``LeadOut.newest_hunt``). The words follow
    ``huntOnRecordWords(hunt, which)`` in leadWords.ts, so the row and the
    Leads tab state one hunt in the same words. ``which`` is ``earlier`` or
    ``newest``. ``newest`` names a hunt that ran after the reopen.
    """
    name = f"The {which} lead hunt"
    started = _moment(started_at)
    ago = _ago_words(now.timestamp() - started) if started is not None else None
    if status == "investigating" or outcome == "investigating":
        return f"{name} investigates its findings now."
    if status in ("running", "queued"):
        return f"{name} runs now."
    if status in _STOPPED_HUNT or outcome == "failed":
        return f"{name} of {ago} could not run." if ago else f"{name} could not run."
    words = _EARLIER_HUNT_WORDS.get(outcome)
    if words is None:
        return f"{name} ran {ago}." if ago else f"{name} has no result on record."
    return f"{name} ran {ago} and {words}." if ago else f"{name} {words}."


def lead_reopened_why(
    hunt: Any, threat_hunts: int, *, now: datetime, after_reopen: bool = False
) -> str:
    """Why a reopened lead with a hunt on record waits: the reopen and the earlier hunt.

    ``hunt`` is the newest hunt of the lead (a ``LeadHuntOut``). ``threat_hunts``
    counts the hunts of the lead that found a threat. An older threat joins the
    sentence when the newest hunt found none, as on the Leads tab.

    ``after_reopen`` is True when ``hunt`` started after the reopen. The row
    then states that hunt and its answer under the sentence of a hunted lead,
    and no reopen: a hunt read the lead since (walk of the range 2026-11-23, F2).
    """
    outcome = str(getattr(hunt, "outcome", "") or "")
    earlier = earlier_hunt_sentence(
        str(getattr(hunt, "status", "") or ""),
        outcome,
        getattr(hunt, "started_at", None),
        now=now,
        which="newest" if after_reopen else "earlier",
    )
    older = f" {_EARLIER_THREAT}" if threat_hunts > 0 and outcome not in _THREAT_CODES else ""
    head = LEAD_HUNTED_WHY if after_reopen else LEAD_REOPENED_WHY
    return f"{head} {earlier}{older}"


def started_after(started: datetime | None, moment: str | None) -> bool:
    """Whether a hunt that started at ``started`` started after ``moment``, an ISO time."""
    begun, mark = _moment(iso(started)), _moment(moment)
    return begun is not None and mark is not None and begun > mark


def lead_reopen_at(lead: Any) -> str | None:
    """The time of the reopen that opened the lead, or None.

    None when the newest decision that opens or closes the lead is no reopen.
    A reopen by soc-ai and a reopen by an analyst both count: the lead waited
    on nothing while it was closed, so its wait starts at the reopen.
    """
    from soc_ai.api.webui.routes_hunts import _OPEN_CLOSE_ACTIONS  # noqa: PLC0415 - cycle
    from soc_ai.store.leads import decisions_of  # noqa: PLC0415 - light import

    for decision in reversed(decisions_of(lead)):
        if decision.get("action") in _OPEN_CLOSE_ACTIONS:
            at = decision.get("at") if decision.get("action") == "reopened" else None
            return str(at) if at else None
    return None


NO_ACTION_WHY = "soc-ai recommends no action. This true positive waits for a decision."
# soc-ai recommends one or more actions, and the console can execute none of
# them: a text-only action, or a write that a rule blocks.
NO_EXECUTABLE_ACTION_WHY = (
    "soc-ai recommends no action that the console can execute. "
    "This true positive waits for a decision."
)


def no_action_why(report: Any) -> str:
    """Why a true positive with no waiting action waits: the sentence fits its report."""
    recommended = isinstance(report, dict) and bool(report.get("recommended_actions"))
    return NO_EXECUTABLE_ACTION_WHY if recommended else NO_ACTION_WHY


def verdict_why(questions: Sequence[str], gap: str | None = None) -> str:
    """Why a verdict that needs more info waits: what soc-ai needs to know.

    ``questions`` is the list of open questions that the investigation page
    shows (:func:`open_questions_by_run`). The row read "The verdict needs
    more info." and stated no missing fact (round 3 part 2, P2). The first
    question stands whole. ``gap`` is the sentence of the reasoning that the
    page shows when the run stored no question
    (:func:`_timeline.open_question_gap`).
    """
    cleaned = [q.strip() for q in questions if q and q.strip()]
    if not cleaned:
        return f"{VERDICT_WHY} The reasoning says: {gap}" if gap else VERDICT_WHY
    first = cleaned[0] if cleaned[0].endswith((".", "?", "!")) else f"{cleaned[0]}."
    if len(cleaned) == 1:
        return f"{VERDICT_WHY} Open question: {first}"
    return f"{VERDICT_WHY} The first of {len(cleaned):,} open questions: {first}"


async def open_questions_by_run(db: Any, runs: Sequence[Investigation]) -> dict[str, list[str]]:
    """The open questions of each run, keyed by run id.

    The list is the one that the investigation page shows
    (:func:`_timeline._open_questions_out`): the evidence that a gate found
    missing, then the questions of the report, else of the transcript. The
    transcript is large, so the read takes its ``open_questions`` key alone.
    The evidence that a gate found missing is no question, so its entries have
    their own type (:class:`reason_short.MissingEvidence`).
    """
    from soc_ai.agent.gates import VERDICT_CHANGE_GATES  # noqa: PLC0415 - heavy
    from soc_ai.api.webui import _timeline  # noqa: PLC0415 - the module is large
    from soc_ai.api.webui.reason_short import MissingEvidence  # noqa: PLC0415 - lazy

    gate_kinds = [key for key, _field in VERDICT_CHANGE_GATES]
    events: dict[str, list[tuple[int, Any]]] = {}
    ids = sorted({str(inv.id) for inv in runs})
    for chunk in chunked(ids):
        rows = await db.execute(
            select(
                InvestigationEvent.investigation_id,
                InvestigationEvent.sequence,
                InvestigationEvent.payload["open_questions"],
            ).where(
                InvestigationEvent.investigation_id.in_(chunk),
                InvestigationEvent.kind == _TRANSCRIPT_KIND,
            )
        )
        for run_id, seq, questions in rows.all():
            payload = {"open_questions": questions}
            event = SimpleNamespace(kind=_TRANSCRIPT_KIND, payload=payload)
            events.setdefault(str(run_id), []).append((seq, event))
        gates = await db.execute(
            select(InvestigationEvent).where(
                InvestigationEvent.investigation_id.in_(chunk),
                InvestigationEvent.kind.in_(gate_kinds),
            )
        )
        for row in gates.scalars():
            events.setdefault(str(row.investigation_id), []).append((row.sequence, row))
    out: dict[str, list[str]] = {}
    for inv in runs:
        report = inv.report if isinstance(inv.report, dict) else {}
        ordered = [e for _seq, e in sorted(events.get(str(inv.id), []), key=lambda p: p[0])]
        change = _timeline._verdict_change_of(report, ordered) or {}
        missing = {str(m).strip() for m in change.get("missing") or []}
        out[str(inv.id)] = [
            MissingEvidence(q) if q in missing else q
            for q in _timeline._open_questions_out(report, ordered)
        ]
    return out


_TRANSCRIPT_KIND = "investigation_transcript"


def actions_why(count: int) -> str:
    """Why an investigation with waiting actions waits."""
    return f"{_plural(count, 'recommended action waits', 'recommended actions wait')} for a person."


def beyond_why(title: str, count: int) -> str:
    """Why an investigation beyond the authorization of its campaign waits.

    One sentence holds the two facts: the row states ``why`` in place of
    ``detail``, and the count of the waiting actions must stay on the row.
    """
    head = f"The investigation is beyond the authorization of the campaign {title}"
    if not count:
        return f"{head}."
    waits = _plural(count, "recommended action waits", "recommended actions wait")
    return f"{head}, and {waits} for a person."


# The verdicts of the verdict filter of Alerts, the worst first.
ALERT_VERDICTS: tuple[str, ...] = (
    "true_positive",
    "needs_more_info",
    "inconclusive",
    "false_positive",
    "untriaged",
)


@dataclass(frozen=True)
class AlertCounts:
    """The alert groups of one read of the Alerts list, their events and their verdicts."""

    groups: int
    events: int
    verdicts: Mapping[str, int]


def group_outcome(group: Any) -> str:
    """The verdict that a row of Alerts counts under, ``untriaged`` for none.

    The rule of ``outcomeOf`` in frontend/src/lib/alertFilters.ts: the
    verdict of the investigations in the window, else the standing verdict. A
    pipeline fallback reached no verdict. ``untriaged`` holds the groups of
    ``routes_alerts._waits_for_verdict``, the rule of the Alert groups chip.
    """
    in_window = getattr(group, "windowVerdict", None)
    if in_window in ALERT_VERDICTS:
        return str(in_window)
    if getattr(group, "fallback", False):
        return "untriaged"
    return group.verdict if group.verdict in ALERT_VERDICTS else "untriaged"


def alert_counts(groups: Iterable[Any]) -> AlertCounts:
    """The counts of the rows of the Alerts list.

    A group in two reads counts once, with the events of the first read: a cut
    read is followed by one read for each severe severity.
    """
    rows: dict[tuple[str, str], Any] = {}
    for group in groups:
        rows.setdefault((group.kind, group.name), group)
    verdicts = dict.fromkeys(ALERT_VERDICTS, 0)
    for group in rows.values():
        verdicts[group_outcome(group)] += 1
    return AlertCounts(
        groups=len(rows),
        events=sum(int(getattr(g, "count", 0) or 0) for g in rows.values()),
        verdicts=verdicts,
    )


@dataclass(frozen=True)
class UntriagedGroups:
    """The alert groups with no verdict in one window, from the reads of the Alerts list.

    ``count`` holds each group, and ``floor`` is True when the group limit of
    the grid cut the list. ``severe`` holds the severity and the rule name of
    each group of Critical or High severity, and ``severe_floor`` is True when
    a cut read can leave one out. ``incomplete`` states what the grid left out
    of the read, or None. It stands apart from ``floor``, whose text on the
    page names the group limit (panel 1.6.2, F4). ``failed`` counts the groups
    whose newest investigation failed. ``alerts`` holds the counts of every
    group of the read, for the counts line, or None when the read gave none.
    """

    count: int
    floor: bool = False
    severe: tuple[tuple[str, str], ...] = ()
    severe_floor: bool = False
    incomplete: str | None = None
    failed: int = 0
    alerts: AlertCounts | None = None


# The severities that the item of the alert groups names, the worst first.
SEVERE = ("critical", "high")
# The most rule names in the reason of the item. A name is never cut.
_SEVERE_NAMES = 2


def alert_group_title(groups: UntriagedGroups) -> str:
    """The title of the item: its Critical and High groups, else the count of the groups.

    The plain words "Alert groups with no verdict" are the heading of the group
    above the row, so the row said them twice (NY2-13).
    """
    if not groups.severe:
        lead = "At least " if groups.floor or groups.incomplete else ""
        have = _plural(groups.count, "alert group has", "alert groups have")
        return f"{lead}{have} no verdict"
    held = {severity for severity, _ in groups.severe}
    words = " or ".join(s.capitalize() for s in SEVERE if s in held)
    lead = "At least " if groups.severe_floor or groups.incomplete else ""
    n = len(groups.severe)
    return (
        f"{lead}{n} alert group of {words} severity has no verdict"
        if n == 1
        else f"{lead}{n} alert groups of {words} severity have no verdict"
    )


def alert_group_why(groups: UntriagedGroups, window: str) -> str:
    """Why the item of the alert groups waits. ``window`` reads "in the last 7 days"."""
    lead = "At least " if groups.floor or groups.incomplete else ""
    have = _plural(groups.count, "alert group has", "alert groups have")
    out = [f"{lead}{have} no verdict {window}."]
    if groups.severe:
        worst = sorted(groups.severe, key=lambda g: SEVERITY_ORDER.index(g[0]))
        out.append(f"The most severe: {', '.join(name for _, name in worst[:_SEVERE_NAMES])}.")
    if groups.failed:
        out.append(
            "The investigation of 1 group failed."
            if groups.failed == 1
            else f"The investigations of {groups.failed} groups failed."
        )
    if groups.incomplete:
        out.append(f"This read is incomplete: {groups.incomplete}.")
    return " ".join(out)


# ── Impact and severity ────────────────────────────────────────────────────


def run_impact(inv: Any) -> str | None:
    """The stored impact of a true positive, or None."""
    report = getattr(inv, "report", None)
    if is_pipeline_fallback(report):
        return None
    return stored_impact(report, getattr(inv, "verdict", None))


def worst_impact(values: Iterable[str | None]) -> str | None:
    """The worst stated impact, or None when no value states one."""
    stated = [v for v in values if v in IMPACT_ORDER]
    return min(stated, key=IMPACT_ORDER.index) if stated else None


def worst_severity(values: Iterable[str | None]) -> str | None:
    """The worst stated severity, or None when no value states one."""
    stated = [v for v in values if v in SEVERITY_ORDER]
    return min(stated, key=SEVERITY_ORDER.index) if stated else None


async def run_severities(db: Any, run_ids: Iterable[str]) -> dict[str, str]:
    """The severity of the alert document that each run stored, keyed by run id.

    The severity is ``severity_label`` of the stored alert context. A run of a
    hunt finding with no such label has the severity of the finding (P-02). A
    word outside :data:`SEVERITY_ORDER` gives no entry.
    """
    label = InvestigationEvent.payload["alert"]["severity_label"].as_string()
    out: dict[str, str] = {}
    wanted = sorted({str(r) for r in run_ids if r})
    for ids in chunked(wanted):
        rows = await db.execute(
            select(InvestigationEvent.investigation_id, label).where(
                InvestigationEvent.investigation_id.in_(ids),
                InvestigationEvent.kind.in_(_CONTEXT_KINDS),
            )
        )
        for run_id, value in rows.all():
            word = str(value or "").strip().lower()
            if word in SEVERITY_ORDER:
                current = out.get(str(run_id))
                out[str(run_id)] = worst_severity([current, word]) or word
    out.update(await _finding_severities(db, [r for r in wanted if r not in out]))
    return out


async def _finding_severities(db: Any, run_ids: Sequence[str]) -> dict[str, str]:
    """The severity of the hunt finding of each run, from the report of the hunt."""
    out: dict[str, str] = {}
    for ids in chunked(run_ids):
        rows = await db.execute(
            select(Investigation.id, Investigation.finding_ordinal, Investigation.hunt_id).where(
                Investigation.id.in_(ids),
                Investigation.hunt_id.is_not(None),
                Investigation.finding_ordinal.is_not(None),
            )
        )
        found = rows.all()
        # One read for each hunt: many findings can share one report.
        hunts = await db.execute(
            select(Hunt.id, Hunt.report).where(Hunt.id.in_({hunt for _, _, hunt in found}))
        )
        reports = {hunt: report for hunt, report in hunts.all() if isinstance(report, dict)}
        for run_id, ordinal, hunt in found:
            findings = reports.get(hunt, {}).get("findings")
            if not isinstance(findings, list) or not 0 <= ordinal < len(findings):
                continue
            finding = findings[ordinal]
            stated = finding.get("severity") if isinstance(finding, dict) else None
            word = str(stated or "").strip().lower()
            if word in SEVERITY_ORDER:
                out[str(run_id)] = word
    return out


async def campaign_impacts_and_severities(
    db: Any, campaign_ids: Iterable[int]
) -> dict[int, tuple[str | None, str | None]]:
    """(impact, severity) of each campaign: the worst of its true positive investigations.

    An investigation whose verdict differs from the campaign gives nothing.
    A campaign whose investigations state no impact has the impact None.
    """
    members: dict[int, list[str]] = {}
    for cids in chunked(sorted({int(c) for c in campaign_ids})):
        rows = await db.execute(
            select(CampaignMember.campaign_id, CampaignMember.run_id).where(
                CampaignMember.campaign_id.in_(cids), CampaignMember.verdict_differs.is_(False)
            )
        )
        for cid, run_id in rows.all():
            members.setdefault(int(cid), []).append(str(run_id))
    run_ids = sorted({r for runs in members.values() for r in runs})
    impacts: dict[str, str | None] = {}
    for ids in chunked(run_ids):
        found = await db.execute(
            select(Investigation.id, Investigation.verdict, Investigation.report).where(
                Investigation.id.in_(ids), Investigation.verdict == TRUE_POSITIVE
            )
        )
        for run_id, verdict, report in found.all():
            impacts[str(run_id)] = (
                None if is_pipeline_fallback(report) else stored_impact(report, verdict)
            )
    severities = await run_severities(db, run_ids)
    return {
        cid: (
            worst_impact(impacts.get(r) for r in runs),
            worst_severity(severities.get(r) for r in runs),
        )
        for cid, runs in members.items()
    }


# ── Machines ───────────────────────────────────────────────────────────────


def machine_of(
    value: str, labels: Mapping[str, first_line_svc.HostLabel]
) -> NeedsYouMachineOut | None:
    """One address or host name as a machine, with what the Hosts data adds."""
    text = value.strip()
    if not text:
        return None
    label = labels.get(text)
    key = label.machine_key if label else None
    if first_line_svc.is_address(text):
        return NeedsYouMachineOut(name=label.name if label else None, address=text, machineKey=key)
    return NeedsYouMachineOut(name=text, address=label.address if label else None, machineKey=key)


def capped(
    machines: Sequence[NeedsYouMachineOut], more: int = 0
) -> tuple[list[NeedsYouMachineOut] | None, int]:
    """At most :data:`MAX_MACHINES` machines, each once, and the count of the rest.

    No machine gives None: the item names none that soc-ai holds.
    """
    seen: set[tuple[str | None, str | None]] = set()
    unique: list[NeedsYouMachineOut] = []
    for machine in machines:
        key = (machine.name, machine.address)
        if key in seen:
            continue
        seen.add(key)
        unique.append(machine)
    if not unique:
        return None, max(0, more)
    return unique[:MAX_MACHINES], max(0, len(unique) - MAX_MACHINES) + max(0, more)


def run_machine_values(inv: Any) -> list[str]:
    """The addresses and names of a run: its source, then its target."""
    return first_line_svc.run_values(inv)


def run_directed(inv: Any, machines: Sequence[NeedsYouMachineOut] | None) -> bool:
    """True when the run holds a source and a target, and ``machines`` names the two in order.

    A row shows a direction only then (round "decide once" part 2, OW5). A
    finding run with no pair names its hosts, and the row shows no arrow.
    """
    source, target = first_line_svc.run_ends(inv)
    return _in_order(machines, source, target)


def _in_order(
    machines: Sequence[NeedsYouMachineOut] | None, source: str | None, target: str | None
) -> bool:
    """True when ``machines`` names the source first and the target second, and no more."""
    if not source or not target or source == target or not machines or len(machines) != 2:
        return False
    first, second = machines

    def names(machine: NeedsYouMachineOut, value: str) -> bool:
        return value in (machine.name, machine.address)

    return names(first, source) and names(second, target)


def row_machine_values(inv: Any, flow: tuple[str, str] | None) -> list[str]:
    """The addresses and names of a Needs you row: its source, then its target.

    A finding run with an anchor flow names the two ends of the flow, in the
    direction of the flow (lab round 2026-11-22, QU4). ``flow`` is
    :func:`soc_ai.api.webui.routes_investigations.finding_flow`, the rule of
    the Investigations list. Every other run names its stored ends
    (:func:`run_machine_values`). The stored ends stay as they are: the
    campaign rules read them.
    """
    return list(flow) if flow is not None else run_machine_values(inv)


def row_directed(
    inv: Any, machines: Sequence[NeedsYouMachineOut] | None, flow: tuple[str, str] | None
) -> bool:
    """True when the row shows a direction.

    A finding run shows the direction of its anchor flow, and no arrow when
    it holds no flow direction: its stored ends make the host that the
    finding names the victim, and the row read "external address, arrow,
    internal machine" for an internal machine that opened outbound sessions
    (usability study 2026-11-22, B5). Every other run keeps
    :func:`run_directed`.
    """
    if getattr(inv, "finding_ordinal", None) is not None:
        return flow is not None and _in_order(machines, *flow)
    return run_directed(inv, machines)


def lead_machine_values(entities: Any) -> list[str]:
    """The entity values of a lead that name a machine: a host or an address."""
    out: list[str] = []
    for entity in entities or []:
        if not isinstance(entity, list | tuple) or len(entity) != 2:
            continue
        kind, value = entity
        if str(kind or "").strip().lower() in _MACHINE_ENTITY_KINDS and str(value or "").strip():
            out.append(str(value).strip())
    return out


async def labels_for(db: Any, settings: Any, values: Iterable[str]) -> dict[str, Any]:
    """The Hosts data labels of the values, keyed as given. A failed read gives none."""
    wanted = [v for v in values if v]
    if not wanted:
        return {}
    return await first_line_svc.labels_for_settings(db, wanted, settings)


# ── The persons of a row ───────────────────────────────────────────────────


async def group_owners(db: Any, runs: Sequence[Any]) -> dict[str, tuple[str, str | None]]:
    """(owner, since) of the alert group of each investigation, keyed by run id.

    The owner mark is one for each rule. An investigation of a hunt finding
    has no alert group. The time is when the owner took the group. A change
    of the triage state keeps it.
    """
    rules = {
        str(inv.id): str(inv.rule_name)
        for inv in runs
        if inv.rule_name and getattr(inv, "finding_ordinal", None) is None
    }
    marks: dict[str, tuple[str, str | None]] = {}
    for names in chunked(sorted(set(rules.values()))):
        rows = await db.scalars(select(AlertAssignment).where(AlertAssignment.rule_name.in_(names)))
        for row in rows.all():
            marks[row.rule_name] = (row.owner, iso(row.assigned_at))
    return {run_id: marks[rule] for run_id, rule in rules.items() if rule in marks}


def _reason_of(rationale: str | None, by: str) -> str | None:
    """The reason that a person gave, without the lead "Verdict set by {name}"."""
    text = (rationale or "").strip()
    head = f"Verdict set by {by}"
    if text == f"{head}.":
        return None
    return text.removeprefix(f"{head}: ").strip() or None


def verdict_change(inv: Any) -> NeedsYouVerdictChangeOut | None:
    """The last change of the verdict by a person, or None.

    ``report["resolution"]`` is the newest record, and
    ``report["resolution_history"]`` holds the older ones. A record states the
    verdict that it replaced, so the verdict that it set is the one that the
    next record replaced. A record that set the same verdict again is no
    change. The store keeps the reason of the newest record only.
    """
    from soc_ai.store.investigations import ANALYST_RESOLUTIONS  # noqa: PLC0415 - lazy

    report = getattr(inv, "report", None)
    if not isinstance(report, dict):
        return None
    older = report.get("resolution_history")
    records = [*(older if isinstance(older, list) else []), report.get("resolution")]
    to = getattr(inv, "verdict", None)
    for age, record in enumerate(reversed(records)):
        if not isinstance(record, dict) or not to:
            return None
        before = record.get("original_verdict")
        by = str(record.get("resolved_by") or "")
        if by and record.get("resolved_via") in ANALYST_RESOLUTIONS and before != to:
            moment = _moment(str(record.get("resolved_at") or ""))
            return NeedsYouVerdictChangeOut(
                by=by,
                at=iso(datetime.fromtimestamp(moment, UTC)) if moment is not None else None,
                fromVerdict=before,
                toVerdict=str(to),
                reason=_reason_of(inv.rationale, by) if age == 0 else None,
            )
        to = before
    return None


# ── The reason of a campaign and of a lead (P-08) ──────────────────────────

_ALERT_VERDICT_FACTS = {
    "true_positive": "The alert {rule} is a true positive.",
    "needs_more_info": "The verdict of the alert {rule} needs more info.",
}


# "<title>: <scope> (3 events). threat: Trojan:Win64/Example; action: Quarantine."
_CATALOG_QUOTE = re.compile(r"(?:(?<= event\)\.)|(?<= events\)\.)) (?=[a-z][\w ]*: ).*$", re.DOTALL)


def observation_fact(observation: Any) -> str | None:
    """What soc-ai saw in one observation of a lead and why it is unusual, or None.

    One or two whole sentences, with at most ``MAX_CHARS`` characters together.
    A new value comes from the stored fields (:func:`wording.novelty_reason`).
    The observation of an alert stores "<rule>: true positive at 0.92", which is
    no sentence, so code writes one from its rule and its verdict. Each other
    text starts with what soc-ai saw, and its second sentence says why that is
    unusual: "This host is not normally active then." None when no whole
    sentence fits.
    """
    from soc_ai.api.webui.reason_short import (  # noqa: PLC0415 - lazy
        MAX_CHARS,
        first_sentence,
    )
    from soc_ai.hunting.wording import (  # noqa: PLC0415 - lazy
        novelty_reason,
        reword_legacy_summary,
    )
    from soc_ai.secret_scrub import scrub_secrets  # noqa: PLC0415 - lazy
    from soc_ai.sentence_end import first_sentences  # noqa: PLC0415 - lazy
    from soc_ai.store.leads import alert_rule_of  # noqa: PLC0415 - lazy

    if observation.source == "alert":
        evidence = observation.evidence_json
        verdict = evidence.get("verdict") if isinstance(evidence, dict) else None
        rule = alert_rule_of(observation)
        fired = _ALERT_VERDICT_FACTS.get(str(verdict), "The alert {rule} fired.").format(rule=rule)
        return fired if rule and len(fired) <= MAX_CHARS else None
    if observation.source == "profile" and (novel := novelty_reason(observation, MAX_CHARS)):
        return scrub_secrets(novel)
    text = reword_legacy_summary(
        observation.summary, observed_at=observation.observed_at, source=observation.source
    )
    if observation.source == "catalog":
        # The fields that a catalog row quotes after its count are no sentence.
        text = _CATALOG_QUOTE.sub("", text or "")
    sentence = first_sentence(text, complete=True)
    if sentence is None or len(sentence) > MAX_CHARS:
        return None
    both = first_sentences(" ".join((text or "").split()), 2, MAX_CHARS)
    # The second part counts only when it is a whole sentence too.
    more = both.removeprefix(sentence).strip() if both.startswith(sentence) else ""
    whole = bool(more) and more[:1].isupper() and first_sentence(more, complete=True) == more
    return scrub_secrets(both if whole else sentence)


def _observation_type_fact(observation: Any) -> str:
    """The type of an observation as a sentence, when no stored sentence fits the row.

    A machine name that is too long for the limit stays on line 1 of the row.
    """
    from soc_ai.api.webui.kind_labels import kind_label  # noqa: PLC0415 - lazy
    from soc_ai.api.webui.reason_short import first_that_fits  # noqa: PLC0415 - lazy

    label = kind_label(observation.kind) or "unusual activity"
    return first_that_fits(
        f"soc-ai observed this on {observation.entity_key}: {label}.",
        f"soc-ai observed this: {label}.",
        "soc-ai observed unusual activity.",
    )


async def lead_facts(db: Any, lead_ids: Iterable[int]) -> dict[int, str]:
    """What soc-ai observed for each lead, by lead id. One read for the page.

    The strongest observation states it, then the newest one. An observation
    of an alert comes last: it names a rule, and the others name what a machine
    did. When no observation has a sentence that fits, the type of the strongest
    one stands. A lead with no observation is not in the answer.
    """
    out: dict[int, str] = {}
    wanted = sorted(set(lead_ids))
    if not wanted:
        return out
    found = (
        await db.scalars(
            select(EntityObservation).where(
                EntityObservation.lead_id.in_(wanted), EntityObservation.dismissed_at.is_(None)
            )
        )
    ).all()
    ranked = sorted(found, key=lambda o: (o.birth_weight or 0.0, o.born_at, o.id), reverse=True)
    for observation in sorted(ranked, key=lambda o: o.source == "alert"):
        lead_id = int(observation.lead_id or 0)
        if lead_id not in out and (fact := observation_fact(observation)):
            out[lead_id] = fact
    for observation in ranked:
        out.setdefault(int(observation.lead_id or 0), _observation_type_fact(observation))
    return out


def _names_one_of(text: str, names: Iterable[str]) -> bool:
    return any(
        re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-]|\.\w)", text, re.IGNORECASE)
        for name in names
    )


# A time stamp at the start of a text: "2026-12-28 17:49 UTC: ", or "17:49 ".
_TIME_STAMP = re.compile(
    r"(?:\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?|\d{1,2}:\d{2}(?::\d{2})?)"
    r"(?:Z\b|\s*[+-]\d{2}(?::?\d{2})?\b|\s*[A-Z]{2,5}\b)?[:,]?\s*"
)

_VERDICT_ORDER = (TRUE_POSITIVE, "needs_more_info", "inconclusive", "false_positive")


async def _worst_first(db: Any, runs: Iterable[Investigation]) -> list[Investigation]:
    """The investigations with a verdict: true positive first, then the severity.

    The impact and the time of the event decide between two of one severity.
    """
    rated = [r for r in runs if r.verdict in _VERDICT_ORDER and not is_pipeline_fallback(r.report)]
    severities = await run_severities(db, [r.id for r in rated])

    def rank(run: Investigation) -> tuple[int, int, int, float, str]:
        severity, impact = severities.get(str(run.id)), run_impact(run)
        return (
            _VERDICT_ORDER.index(str(run.verdict)),
            SEVERITY_ORDER.index(severity) if severity else len(SEVERITY_ORDER),
            IMPACT_ORDER.index(impact) if impact in IMPACT_ORDER else len(IMPACT_ORDER),
            -(_moment(iso(run.event_at)) or 0.0),
            str(run.id),
        )

    return sorted(rated, key=rank)


async def campaign_fact(db: Any, campaign_id: int) -> str | None:
    """What the machines of a campaign did, or None for no campaign.

    With a stage, the investigation that proves the stage says it best:
    "jump01 ran PsExec on fs01 over SMB." Its first sentence stands when it is a
    true positive, soc-ai wrote the reason, and the sentence names one of its
    machines. Else code writes the sentence from the stage and the machines
    (:func:`soc_ai.campaigns.story.stage_fact`).

    With no stage, the most severe investigation says it (:func:`_worst_first`).
    The sentence "{source} acted against {target}." stood there. It repeated
    the title, and it stated the wrong direction when the source of the alert
    was the target of the attack.
    """
    from soc_ai.api.webui._timeline import list_headline  # noqa: PLC0415 - lazy
    from soc_ai.api.webui.reason_short import (  # noqa: PLC0415 - lazy
        MAX_CHARS,
        activity_sentence,
        first_sentence,
        set_by_a_person,
    )
    from soc_ai.campaigns import service, story  # noqa: PLC0415 - lazy
    from soc_ai.store import authorized_activity as authorized_svc  # noqa: PLC0415 - lazy

    view = await service.get_campaign(db, campaign_id)
    if view is None:
        return None

    async def told(run: Investigation, names: Sequence[str]) -> str | None:
        """The first sentence of soc-ai about ``run``, when it fits and names one of ``names``."""
        if set_by_a_person(run.report):
            return None
        marks = await authorized_svc.marks_for(db, [run.authorization_id])
        headline = list_headline(
            run.report,
            rationale=run.rationale,
            summary=run.summary,
            mark=marks.get(run.authorization_id or 0),
        )
        sentence = first_sentence(headline)
        if sentence is None or len(sentence) > MAX_CHARS or _TIME_STAMP.match(sentence):
            return None
        return sentence if _names_one_of(sentence, names) else None

    if (fact := story.stage_fact(view, MAX_CHARS)) is not None:
        proof = story.stage_proof(view)
        run = await db.get(Investigation, proof.run_id) if proof is not None else None
        if run is not None and run.verdict == TRUE_POSITIVE:
            return await told(run, story.proof_machines(view)) or fact
        return fact
    ids = [m.run_id for m in view.members]
    runs = [
        run
        for chunk in chunked(ids)
        for run in await db.scalars(select(Investigation).where(Investigation.id.in_(chunk)))
    ]
    worst = await _worst_first(db, runs)
    ends = {m.run_id: story.machine_names(view, m) for m in view.members}
    for run in worst:
        if run.verdict == worst[0].verdict and (said := await told(run, ends[run.id])):
            return said
    return next((fired for run in worst if (fired := activity_sentence(run))), None)


async def state_facts(maker: Any, items: Sequence[Any]) -> None:
    """Set the short reason of each campaign and each lead of one page (P-08).

    The reason stated the stage with a time stamp, or the state of the hunt of
    the lead. The row holds the time, and the chip holds the state. It now
    states what the machines did, or what soc-ai observed. A read that fails
    keeps the reason that the item has, without a time stamp at its start.
    """
    leads = [int(i.id) for i in items if i.type == "lead" and i.id.isdigit()]
    campaigns = [int(i.id) for i in items if i.type == "campaign" and i.id.isdigit()]
    facts: dict[tuple[str, str], str] = {}
    try:
        async with maker() as db:
            for lead_id, fact in (await lead_facts(db, leads)).items():
                facts["lead", str(lead_id)] = fact
            for campaign_id in campaigns:
                if told := await campaign_fact(db, campaign_id):
                    facts["campaign", str(campaign_id)] = told
    except Exception:
        _LOGGER.warning("needs-you items: the reasons were not read (continuing)", exc_info=True)
    for item in items:
        if told := facts.get((item.type, item.id)):
            item.reasonShort, item.reasonShortLabel = told, "why"
        elif item.type == "campaign":
            item.reasonShort = _TIME_STAMP.sub("", item.reasonShort, count=1)


# ── Times ──────────────────────────────────────────────────────────────────


def iso(value: datetime | None) -> str | None:
    """A stored time as ISO-8601 UTC, or None."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def _moment(value: str | None) -> float | None:
    """An ISO time as epoch seconds, or None when it does not parse."""
    if not value:
        return None
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    return at.timestamp()


# ── The order of the list ──────────────────────────────────────────────────

# An impact that the item does not state sorts as "unknown": the rule of the
# verdict sort of the Investigations list (inv_svc.SORT_VERDICT).
_UNKNOWN_IMPACT = IMPACT_ORDER.index("unknown")


# ── The two parts and the two age groups (lab round 2026-11-22, QU2) ─────────

# The part of an item. A campaign, a true positive, a lead and a "needs more
# info" investigation are threat decisions. A rule item and the item of the
# alert groups are housekeeping. Every investigation item is a threat
# decision: Needs you holds a true positive or a verdict that needs more info.
PART_THREAT = "threat"
PART_HOUSEKEEPING = "housekeeping"
_HOUSEKEEPING_TYPES = frozenset({"rule", "alerts"})

# The parts of GET /needs-you that each part of the queue sums. The two sets
# split routes_analytics.DECISION_PARTS, so the two counts add up to
# ``decisions``.
THREAT_COUNT_PARTS: tuple[str, ...] = (
    "campaigns",
    "investigations_waiting",
    "leads_needing_decision",
)
HOUSEKEEPING_COUNT_PARTS: tuple[str, ...] = ("untriaged_groups", "rules_waiting")

# The age group of an item: ``week`` when its newest event is at most 7 days
# old, else ``older``. An item with no event time is ``older``. The queue
# held 139-day-old items above the true positives of the day (usability study
# 2026-11-22, B15).
AGE_WEEK = "week"
AGE_OLDER = "older"
AGE_ORDER: tuple[str, ...] = (AGE_WEEK, AGE_OLDER)
WEEK = timedelta(days=7)


def part_of(item_type: str) -> str:
    """The part of an item of the given type: threat or housekeeping."""
    return PART_HOUSEKEEPING if item_type in _HOUSEKEEPING_TYPES else PART_THREAT


def age_group(event_at: str | None, now: datetime) -> str:
    """``week`` when the event is at most 7 days before ``now``, else ``older``."""
    moment = _moment(event_at)
    if moment is None:
        return AGE_OLDER
    return AGE_WEEK if now.timestamp() - moment <= WEEK.total_seconds() else AGE_OLDER


_WINDOW_UNITS = {"m": timedelta(minutes=1), "h": timedelta(hours=1), "d": timedelta(days=1)}


def window_age_group(window: str) -> str:
    """The age group of an item that counts a window, such as ``7d``, and names no event.

    The item of the alert groups counts the groups of its window, so each of
    its groups has an event inside the window. A window of at most 7 days is
    ``week``. A window that does not parse is ``older``.
    """
    number, unit = window[:-1], window[-1:]
    if not number.isdigit() or unit not in _WINDOW_UNITS:
        return AGE_OLDER
    return AGE_WEEK if int(number) * _WINDOW_UNITS[unit] <= WEEK else AGE_OLDER


def part_counts(parts: Mapping[str, int | None]) -> tuple[int, int]:
    """(threat, housekeeping): the decision parts of GET /needs-you in their two parts.

    A part that the server could not read counts 0, the rule of
    :func:`routes_analytics.split_needs_you`, so the two add up to
    ``decisions``.
    """
    threat = sum(parts.get(key) or 0 for key in THREAT_COUNT_PARTS)
    housekeeping = sum(parts.get(key) or 0 for key in HOUSEKEEPING_COUNT_PARTS)
    return threat, housekeeping


# ── The filter of the list (bulk plan, decisions 45 and 46) ─────────────────

# The words of the type filter of GET /needs-you/items. ``alerts`` and
# ``alert_group`` name the one item of the alert groups: the list names it
# ``alerts``, and the bulk verbs name its targets ``alert_group``.
ItemTypeWord = Literal["campaign", "investigation", "lead", "rule", "alerts", "alert_group"]
ITEM_TYPE_WORDS: tuple[str, ...] = get_args(ItemTypeWord)
# The keys of ``counts_by_type``: the item types of the bulk verbs.
COUNT_KEYS: tuple[str, ...] = ("investigation", "rule", "lead", "campaign", "alert_group")
# The span of the line "N investigations and M open false positives are older
# than 30 days. Show them."
OLDER_DAYS = 30
# The share of the queue that the largest rules hold: "5 rules hold 56% of the
# open false positives."
TOP_RULES = 5


def count_key(item_type: str) -> str:
    """The key of ``counts_by_type`` for an item type of the list."""
    return "alert_group" if item_type in ("alerts", "alert_group") else item_type


@dataclass(frozen=True)
class ItemsFilter:
    """The filter of the Needs you list: the window, the types, the reasons and the archive.

    ``since`` and ``until`` bound the event time of an item, as naive UTC:
    the event of an investigation, the newest observation of a lead, the
    last activity of a campaign and each open false positive of a rule. An
    item with no event time is in no window that has a bound. ``types`` holds
    the type words of the list (``alerts`` for the alert groups). ``reasons``
    names hold reasons or groups of the open false positives. Only a rule
    item has one, so a reason filter leaves out every other type.
    ``archived`` ``only`` lists the archived items.
    """

    since: datetime | None = None
    until: datetime | None = None
    types: frozenset[str] = frozenset()
    reasons: tuple[str, ...] = ()
    archived: str = "exclude"

    @property
    def windowed(self) -> bool:
        return self.since is not None or self.until is not None

    @property
    def narrows(self) -> bool:
        """True when the filter can leave out an item of the whole queue."""
        return self.windowed or bool(self.types) or bool(self.reasons) or self.archived != "exclude"

    def wants(self, item_type: str) -> bool:
        """Whether the items of a type can match the filter."""
        if self.reasons and item_type != "rule":
            return False
        if not self.types:
            return True
        return item_type in self.types or count_key(item_type) in {count_key(t) for t in self.types}

    def holds(self, at: datetime | None) -> bool:
        """Whether a naive UTC event time is in the window."""
        if not self.windowed:
            return True
        if at is None:
            return False
        moment = at.astimezone(UTC).replace(tzinfo=None) if at.tzinfo is not None else at
        return (self.since is None or moment >= self.since) and (
            self.until is None or moment <= self.until
        )


def window_span(window: str) -> timedelta:
    """A range word as a span: "7d" is 7 days. A word that does not parse is 7 days."""
    number, unit = window[:-1], window[-1:]
    if not number.isdigit() or unit not in _WINDOW_UNITS:
        return WEEK
    return int(number) * _WINDOW_UNITS[unit]


def window_overlaps(
    since: datetime | None, until: datetime | None, span: timedelta, now: datetime
) -> bool:
    """Whether a window of naive UTC bounds meets the last ``span`` before ``now``.

    The item of the alert groups counts its own window of 7 days. It stays in
    a filtered list only when the window of the page meets that window, and
    its line states its own window.
    """
    start = now - span
    return (until is None or until >= start) and (since is None or since <= now)


class NeedsYouAutoAckFailedOut(BaseModel):
    """The open false positives whose automatic acknowledge failed (decision 42).

    ``alerts`` counts them, ``rules`` counts their rules, and ``first`` and
    ``last`` are the oldest and the newest event, ISO-8601 UTC. The banner of
    Needs you states them, and its one press acknowledges them.
    """

    alerts: int = 0
    rules: int = 0
    first: str | None = None
    last: str | None = None


class NeedsYouRuleFactsOut(BaseModel):
    """The facts of the section "Rules with open false positives", under the filter.

    ``rules`` and ``false_positives`` count the rule items and their open
    false positives. ``top_rules`` is the count of the largest rules, at most
    5, and ``top_share`` the share of the false positives that they hold, in
    percent. ``reasons`` counts the open false positives of each hold reason
    and of each group (``confident``, ``weak``) under the window, before the
    reason filter, so each chip states its count. ``auto_ack_failed`` is
    null when no open false positive of the window holds that reason.
    ``alerts_known`` is False when the last health probe found the grid
    down: the count of the open alerts of a rule row is then not known, and
    the row button counts the false positives of the store.
    """

    rules: int = 0
    false_positives: int = 0
    top_rules: int = 0
    top_share: int = 0
    reasons: dict[str, int] = {}
    auto_ack_failed: NeedsYouAutoAckFailedOut | None = None
    alerts_known: bool = True
    # The alerts of the rule items that inherit a false positive and that
    # soc-ai leaves open for a blocklist or MISP fact of their own.
    held_alerts: int = 0


class NeedsYouOlderOut(BaseModel):
    """The items that are older than ``days`` days, for the line under the header.

    "21 investigations and 1,207 open false positives are older than 30
    days. Show them." ``investigations`` counts the investigations that wait
    with an event older than the cut, and ``false_positives`` the open false
    positives of the rule items with such an event. ``until`` is the cut,
    ISO-8601 UTC.
    """

    days: int = OLDER_DAYS
    until: str
    investigations: int = 0
    false_positives: int = 0


def rule_facts(window_rows: Sequence[Any], counts: Sequence[int]) -> NeedsYouRuleFactsOut:
    """The facts of the rule section.

    ``window_rows`` are the open false positives under the window, before the
    reason filter. ``counts`` holds the count of each rule item under the
    whole filter.
    """
    total = sum(counts)
    top = sorted(counts, reverse=True)[:TOP_RULES]
    reasons: dict[str, int] = {}
    failed = [row for row in window_rows if row.reason == "auto_ack_failed"]
    for row in window_rows:
        reasons[row.reason] = reasons.get(row.reason, 0) + 1
        reasons[row.group] = reasons.get(row.group, 0) + 1
    times = [row.event_at for row in failed if row.event_at is not None]
    return NeedsYouRuleFactsOut(
        rules=len(counts),
        false_positives=total,
        top_rules=len(top),
        top_share=round(100 * sum(top) / total) if total else 0,
        reasons=reasons,
        auto_ack_failed=(
            NeedsYouAutoAckFailedOut(
                alerts=len(failed),
                rules=len({row.rule_name for row in failed}),
                first=iso(min(times)) if times else None,
                last=iso(max(times)) if times else None,
            )
            if failed
            else None
        ),
    )


def order_key(item: Any) -> tuple[int, int, int, int, int, float, str, str]:
    """The sort key of one item: the age group, the part, then the order inside the part.

    ``week`` comes before ``older`` (QU2), so the cap of the list cuts the old
    items first. Inside an age group the threat decisions come before the
    housekeeping, so inside each part ``week`` comes before ``older`` too.

    The threat decisions sort by severity, the worst first (decision P-05). An
    item with no severity comes after them, and a lead comes last. Then the
    impact: succeeded, attempted, unknown, none, and no stated impact is
    unknown. Then a true positive before a verdict that needs more info, then
    the newest event, with no event time last. The type does not count, so a
    campaign takes the place of its severity. The type and the id keep the
    order stable.

    In the housekeeping the rules come first, by the count of the group
    ``confident``, the largest first, and then the newest event. The alert
    groups end the list.
    """
    kind = str(getattr(item, "type", ""))
    age = getattr(item, "ageGroup", None)
    moment = _moment(getattr(item, "eventAt", None))
    newest = -moment if moment is not None else float("inf")
    tail = (newest, kind, str(getattr(item, "id", "")))
    age_rank = AGE_ORDER.index(age) if age in AGE_ORDER else len(AGE_ORDER)
    if part_of(kind) == PART_HOUSEKEEPING:
        confident = int(getattr(item, "confident", 0) or 0) if kind == "rule" else 0
        return (age_rank, 1, 0 if kind == "rule" else 1, -confident, 0, *tail)
    impact = getattr(item, "impact", None)
    severity = getattr(item, "severity", None)
    if severity in SEVERITY_ORDER:
        severity_rank = SEVERITY_ORDER.index(severity)
    else:
        severity_rank = len(SEVERITY_ORDER) + (kind == "lead")
    return (
        age_rank,
        0,
        severity_rank,
        IMPACT_ORDER.index(impact) if impact in IMPACT_ORDER else _UNKNOWN_IMPACT,
        0 if getattr(item, "verdict", None) == TRUE_POSITIVE else 1,
        *tail,
    )
