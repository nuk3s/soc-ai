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

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Literal, get_args

from pydantic import BaseModel
from sqlalchemy import select

from soc_ai.campaigns.facts import chunked
from soc_ai.store import first_line as first_line_svc
from soc_ai.store.models import CampaignMember, Investigation, InvestigationEvent
from soc_ai.triage_models import IMPACT_ORDER, TRUE_POSITIVE, is_pipeline_fallback, stored_impact

# The most machines one row names. The rest is a count.
MAX_MACHINES = 3

# The severities a stored alert document can state, the worst first. Any other
# value, and a document with none, is a severity soc-ai does not hold.
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low")

# The stored context events that hold the alert document of a run.
_CONTEXT_KINDS = ("enriched_alert_context", "alert_context")

# The entity types of a lead that name a machine.
_MACHINE_ENTITY_KINDS = frozenset({"host", "ip", "address"})


class NeedsYouMachineOut(BaseModel):
    """One machine of an item: its name and its address, each None when not held."""

    name: str | None = None
    address: str | None = None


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
    """
    from soc_ai.agent.gates import VERDICT_CHANGE_GATES  # noqa: PLC0415 - heavy
    from soc_ai.api.webui import _timeline  # noqa: PLC0415 - the module is large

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
        out[str(inv.id)] = _timeline._open_questions_out(report, ordered)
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


@dataclass(frozen=True)
class UntriagedGroups:
    """The alert groups with no verdict in one window, from the reads of the Alerts list.

    ``count`` holds each group, and ``floor`` is True when the group limit of
    the grid cut the list. ``severe`` holds the severity and the rule name of
    each group of Critical or High severity, and ``severe_floor`` is True when
    a cut read can leave one out. ``incomplete`` states what the grid left out
    of the read, or None. It stands apart from ``floor``, whose text on the
    page names the group limit (panel 1.6.2, F4). ``failed`` counts the groups
    whose newest investigation failed.
    """

    count: int
    floor: bool = False
    severe: tuple[tuple[str, str], ...] = ()
    severe_floor: bool = False
    incomplete: str | None = None
    failed: int = 0


# The severities that the item of the alert groups names, the worst first.
SEVERE = ("critical", "high")
# The most rule names in the reason of the item. A name is never cut.
_SEVERE_NAMES = 2


def alert_group_title(groups: UntriagedGroups) -> str:
    """The title of the item: its Critical and High groups, else the plain words."""
    if not groups.severe:
        return "Alert groups with no verdict"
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

    The severity is ``severity_label`` of the stored alert context. A run with
    no context, and a label outside :data:`SEVERITY_ORDER`, has no entry.
    """
    label = InvestigationEvent.payload["alert"]["severity_label"].as_string()
    out: dict[str, str] = {}
    for ids in chunked(sorted({str(r) for r in run_ids if r})):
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
    if first_line_svc.is_address(text):
        return NeedsYouMachineOut(name=label.name if label else None, address=text)
    return NeedsYouMachineOut(name=text, address=label.address if label else None)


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

# The groups of the list, the most important first (NY2). A campaign is the
# unit of work. A true positive investigation comes before a lead, because its
# verdict is a fact and a lead is a question. The alert groups end the list:
# they are one item for many groups with no verdict. A rule with open false
# positives comes after the other investigations and before the alert groups
# (round 3, RS3).
GROUP_CAMPAIGN = 0
GROUP_TRUE_POSITIVE = 1
GROUP_LEAD = 2
GROUP_OTHER = 3
GROUP_RULE = 4
GROUP_ALERTS = 5

# An impact that the item does not state sorts as "unknown": the rule of the
# verdict sort of the Investigations list (inv_svc.SORT_VERDICT).
_UNKNOWN_IMPACT = IMPACT_ORDER.index("unknown")


def group_of(item_type: str, verdict: str | None) -> int:
    """The group of an item in the order of the list."""
    if item_type == "campaign":
        return GROUP_CAMPAIGN
    if item_type == "investigation":
        return GROUP_TRUE_POSITIVE if verdict == TRUE_POSITIVE else GROUP_OTHER
    if item_type == "lead":
        return GROUP_LEAD
    if item_type == "rule":
        return GROUP_RULE
    return GROUP_ALERTS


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


def order_key(item: Any) -> tuple[int, int, int, int, float, str, str]:
    """The sort key of one item: the age group, then the order inside an age group.

    ``week`` comes before ``older`` (QU2), so the cap of the list cuts the old
    items first. The two parts are two blocks of groups, so inside each part
    ``week`` comes before ``older`` too. Inside an age group the order is
    :func:`_group_order_key`.
    """
    age = getattr(item, "ageGroup", None)
    rank = AGE_ORDER.index(age) if age in AGE_ORDER else len(AGE_ORDER)
    return (rank, *_group_order_key(item))


def _group_order_key(item: Any) -> tuple[int, int, int, float, str, str]:
    """The sort key inside an age group: group, impact, severity, newest event, type and id.

    Inside a group the impact decides first: succeeded, attempted, unknown,
    none. An item with no impact sorts as unknown, so a group with no impact
    at all sorts by severity and time. Then the severity, the worst first,
    with no severity last. Then the newest event first, with no event time
    last. The type and the id keep the order stable.

    Inside the group of the rules, the count of the group ``confident``
    decides first, the largest first, and then the newest event.
    """
    impact = getattr(item, "impact", None)
    severity = getattr(item, "severity", None)
    moment = _moment(getattr(item, "eventAt", None))
    if str(getattr(item, "type", "")) == "rule":
        return (
            GROUP_RULE,
            -int(getattr(item, "confident", 0) or 0),
            0,
            -moment if moment is not None else float("inf"),
            "rule",
            str(getattr(item, "id", "")),
        )
    return (
        group_of(str(getattr(item, "type", "")), getattr(item, "verdict", None)),
        IMPACT_ORDER.index(impact) if impact in IMPACT_ORDER else _UNKNOWN_IMPACT,
        SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER),
        -moment if moment is not None else float("inf"),
        str(getattr(item, "type", "")),
        str(getattr(item, "id", "")),
    )
