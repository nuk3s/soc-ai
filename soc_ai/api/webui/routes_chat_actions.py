"""The card routes of the chat actions: read, confirm, undo and discard.

A chat turn writes a proposal row and a card in the answer
(:mod:`soc_ai.webui.chat_actions.propose`). The operator who asked presses
the card. The press replays the route of the action with the credentials of
the press (:func:`soc_ai.webui.inproc.call_route`), so the route keeps its
own refusals, its own audit order and its own role check. The role of the
operator comes from the inner route at the press, never from the proposal.

The order of the confirm (plan section 2): the session, the owner, the
token, ``expected``, the claim, the intent record ``chat_action_confirmed``
(fail closed), ``CHAT_ORIGIN``, then the work. A failed intent record puts
the proposal back to open and answers 503 ``audit_stopped``: nothing
changed. A bulk action replays ``POST /bulk/execute`` with the token of the
proposal, and that route makes the claim. Any other action claims here and
replays each :class:`~soc_ai.webui.chat_actions.registry.InnerCall`. The
loop stops at the first 401, 403, 429 or 5xx. A ``plan`` action reads its
count again before the claim and refuses a larger count.

A card is personal: only the operator who asked can press it, undo it or
discard it. A bearer token cannot press a card (403 ``session_required``).
With ``chat_actions_enabled`` off the press answers 409.
"""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select, update

from soc_ai.api.bounds import StoreInt
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import router
from soc_ai.audit.origin import CHAT_ORIGIN
from soc_ai.audit.write_health import AUDIT_FAILING
from soc_ai.demo.guard import DEMO_READ_ONLY_HINT, is_demo
from soc_ai.store import action_proposals
from soc_ai.store.identity import store_key
from soc_ai.store.models import ActionProposal, BulkPress
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_handlers.campaign import CAMPAIGN_REASONS_OPTION
from soc_ai.webui.bulk_handlers.investigation import DISMISS_REASONS, TRUE_POSITIVES_OPTION
from soc_ai.webui.bulk_handlers.lead import LEAD_REASONS_OPTION
from soc_ai.webui.bulk_writes import INNER_CALL_CAP
from soc_ai.webui.chat_actions import catalog_bulk, catalog_leads, done_lines, owner_mark, views
from soc_ai.webui.chat_actions.catalog_common import SEP
from soc_ai.webui.chat_actions.escalate_result import (
    EscalateOutcome,
    escalate_result,
    is_escalate_answer,
)
from soc_ai.webui.chat_actions.propose import TurnCtx, audit_record, may_press, resolve_targets
from soc_ai.webui.chat_actions.registry import (
    REGISTRY,
    ChatAction,
    FrozenAction,
    InnerCall,
    Reread,
)
from soc_ai.webui.inproc import REPLAY_TIMEOUT_S, Caller, call_route, caller_of

_LOGGER = logging.getLogger(__name__)

# The archive reasons of a card, with the default first. The bulk bar holds
# the same list (frontend/src/components/BulkBar.tsx, ARCHIVE_REASONS).
ARCHIVE_REASONS: tuple[tuple[str, str], ...] = (
    ("old_no_action", "Old, no action"),
    ("duplicate", "Duplicate"),
    ("test_activity", "Test activity"),
    ("other", "Other"),
)
# The words of a skip of a plan, for a line of the card.
_SKIP_WORDS: dict[str, str] = {
    "running": "the investigation still works",
    "changed": "the record changed after the read",
    "archived": "the record is in the archive already",
    "not_archived": "the record is not in the archive",
    "not_offered": "the verb does not apply",
    "gone": "the record no longer exists",
}
# The statuses that stop the loop of the inner calls.
_STOP_STATUSES = frozenset({401, 403, 429})
# The largest number of ids that one intent record names.
_INTENT_IDS_MAX = 500

# The Settings page names the setting "Chat actions". The sentence named the
# key, and an open card kept its live button (dogfood 2026-12-15, F15).
_HINT_OFF = "Chat actions are off. An admin can turn on Chat actions on the Settings page."
_HINT_SESSION = "A card needs a session in the console. Log in to the console and press the card."
_HINT_DEMO = DEMO_READ_ONLY_HINT
_HINT_NOT_FOUND = "soc-ai has no proposal with this id."
_HINT_NOT_YOURS = (
    "Another operator asked for this card. Ask in your own message to get your own card."
)
_HINT_BAD_TOKEN = "soc-ai does not know this card. Ask again."  # noqa: S105 - a sentence
_HINT_USED = "This card was pressed once. Ask again."
_HINT_REPLACED = "A newer card replaced this card. Use the newer card."
_HINT_DISCARDED = "This card was discarded. Ask again."
_HINT_EXPIRED = "This proposal is 15 minutes old. Ask again."
_HINT_COUNT = (
    "The card holds {count:,} records, and the press sent {expected:,}. Read the card again."
)
_HINT_GREW = (
    "The selection holds {now:,} records now, and the card holds {then:,}. "
    "soc-ai changed nothing. Ask again."
)
_HINT_VERDICT = "{alerts} the verdict true positive now. soc-ai changed nothing. Ask again."
_HINT_READ_AGAIN = "soc-ai could not read the records again. Press again."
# The refusal named the "intent record", a term of the mechanism (visual
# dogfood, HHC-51). The route does not know why the write failed, so the
# sentence names no cause.
_HINT_AUDIT = f"{AUDIT_FAILING} The press changed nothing. Press again when the audit trail works."
_HINT_AUDIT_UNDO = (
    f"{AUDIT_FAILING} The press changed nothing. Press Undo again when the audit trail works."
)
_HINT_GONE = "soc-ai no longer offers this action. Ask again."
_HINT_NO_UNDO = "This action has no undo."
_HINT_NOTHING = "The press changed no record, so no undo applies."
_HINT_UNDONE = "This press is undone already."
_HINT_HELD = "soc-ai stopped the press after an earlier refusal. It sent no request for this one."
_HINT_UNCHANGED = "The route changed none of these records. Each one changed after the card."
# The reason of a call that answered 2xx and changed no record. Such a call
# did not land, so its Undo has nothing to reverse.
NO_CHANGE = "no_change"
# The reasons of an acknowledge call that answered 2xx with failed writes in
# its body: no alert took the write, or only a part took it.
ACK_NONE = "not_acknowledged"
ACK_PART = "partly_acknowledged"
_HINT_ACK = "Security Onion did not take each acknowledge."
# The reason of a call that answered 2xx and states in its body that its
# write did not land (recheck 2026-12-16, finding 1).
NOT_WRITTEN = "not_written"
_HINT_NOT_WRITTEN = "The route did not make the change."
# The reasons of a group escalate that answered 2xx. ESCALATE_PART: some of
# its alerts are on a case, and others are not. ESCALATE_UNCONFIRMED: no alert
# is on a confirmed case, and a case can exist (audit 2026-12-22, sem-writes-1).
ESCALATE_PART = "partly_escalated"
ESCALATE_UNCONFIRMED = "escalate_unconfirmed"
_ESCALATE_REASON: dict[EscalateOutcome, str | None] = {
    "done": None,
    "part": ESCALATE_PART,
    "unconfirmed": ESCALATE_UNCONFIRMED,
    "failed": NOT_WRITTEN,
    "unchanged": NO_CHANGE,
}
# The reasons of a call that landed in part.
_PARTS = frozenset({ACK_PART, ESCALATE_PART})
# The reasons of a call that answered 2xx and changed no confirmed record.
_UNLANDED = frozenset({NO_CHANGE, ACK_NONE, NOT_WRITTEN, ESCALATE_UNCONFIRMED})
# The reason of a rule decision whose background work did not end in the wait
# of the press. The press does not know the result, so the card is partial.
DECISION_RUNNING = "decision_running"
# The reason of the assign route for a mark that another change replaced.
OWNER_DIFFERS = "owner_differs"
_LINE_RUNNING = "The acknowledge started. Open the rule page to read the result."
# How long a press waits for the background work of a rule decision. The
# decision route answers 202 before its writes, and the card read "The change
# is done." over a decision that failed (verify of round 2, v-chat-vc-02).
_DECISION_WAIT_S = 30.0
_DECISION_POLL_S = 0.05
_LINE_RESTART = "soc-ai stopped before the end of the press. Read the records to see what changed."

# The sentences of the warning of a write to Security Onion. The note of a
# card with the warning leaves them out and keeps the rest, for example "The
# grid did not answer. The alert count is not known."
_NO_UNDO = "No undo exists."
_WARNING = f"This writes to Security Onion. {_NO_UNDO}"
_WARNING_SENTENCES = frozenset(
    {
        "This writes the acknowledge to Security Onion.",
        "This writes to Security Onion.",
        _NO_UNDO,
    }
)
# The proposals whose press or undo works in this process, with the count of
# the requests that hold each. A card that reads claimed and is not here lost
# its work on a restart. The bulk engine keeps the same rule for a press
# (bulk_verbs.read_press). A count, so a second press that loses the claim
# does not end the hold of the first. The key is the store and the proposal id,
# because two stores can hold proposals with equal ids.
_RunKey = tuple[str, int]
_RUNNING: dict[_RunKey, int] = {}


async def _run_key(request: Request, proposal_id: int) -> _RunKey:
    """The key of a proposal in :data:`_RUNNING`. Does no query."""
    async with request.app.state.db_sessionmaker() as db:
        return store_key(db), proposal_id


def _hold(key: _RunKey) -> None:
    _RUNNING[key] = _RUNNING.get(key, 0) + 1


def _release(key: _RunKey) -> None:
    left = _RUNNING.get(key, 0) - 1
    if left > 0:
        _RUNNING[key] = left
    else:
        _RUNNING.pop(key, None)


# A bulk card that reads claimed and has no press row after this time lost its
# work between the claim and the press row.
_CLAIM_GRACE = timedelta(seconds=REPLAY_TIMEOUT_S)


class ConfirmIn(BaseModel):
    """One press of a card. ``expected`` must equal the count on the card."""

    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1, max_length=128)
    expected: int = Field(ge=0, le=1_000_000)
    reason: str = Field(default="", max_length=255)
    note: str = Field(default="", max_length=2000)
    # The reason of the leads of a Dismiss that holds leads and campaigns:
    # ``reason`` is then the reason of the campaigns (``leadReasons`` of the card).
    lead_reason: str = Field(default="", max_length=64)


class ChatActionSampleOut(BaseModel):
    """One sample row: store fields only. The console renders the title as text."""

    type: str
    id: str
    title: str
    href: str | None = None
    eventAt: str | None = None


class ChatActionWindowOut(BaseModel):
    since: datetime | None = None
    until: datetime | None = None
    label: str


class ChatActionReasonOut(BaseModel):
    value: str
    label: str


class ChatActionOut(BaseModel):
    """One card, as every reader of the thread sees it. No reader gets the token here.

    ``label`` is the button. ``window`` states the window, ``note`` the
    effect, and ``lines`` the records that the press leaves. ``warning`` is
    set for a write to Security Onion, and for a bulk card whose investigations
    changed after it. ``result`` is the result of the press:
    ``{"press": BulkPressOut}`` for a bulk action, else ``{"results": [...]}``.
    """

    id: int
    action: str
    state: str
    mine: bool
    proposedFor: str
    label: str
    note: str
    lines: list[str]
    count: int
    sample: list[ChatActionSampleOut]
    window: ChatActionWindowOut | None = None
    consoleHref: str | None = None
    stakes: str
    writesSo: bool
    warning: str | None = None
    highAlerts: int | None = None
    canUndo: bool
    expiresAt: datetime
    verb: str | None = None
    # The one record type of a bulk card, else None. The result line names
    # it: "Dismissed 2 leads." The line read "Dismissed 2 items." for a card
    # of leads (range test of 2026-12-21, CHAT2-10).
    itemType: str | None = None
    needsReason: bool = False
    reasons: list[ChatActionReasonOut] = Field(default_factory=list)
    # The reasons of the leads of a Dismiss that holds leads and campaigns.
    # ``reasons`` then holds the reasons of the campaigns, and the press sends
    # one of each. Empty for every other card.
    leadReasons: list[ChatActionReasonOut] = Field(default_factory=list)
    # The reason that the request named, when it is one of ``reasons`` or
    # ``leadReasons``. The card shows it chosen (dogfood 2026-12-16).
    reasonPick: str | None = None
    # True when a card of leads holds the reason "other" in its parameters. The
    # console then asks for words, and the press sends them as its note (L-07).
    needsNote: bool = False
    result: dict[str, Any] | None = None
    resultLine: str | None = None
    pressId: int | None = None
    # Who pressed a card that is not bulk, and when. A bulk card reads them
    # from its press (``result.press``), so they are null for it.
    claimed_by: str | None = None
    claimed_at: datetime | None = None
    # True when the setting chat_actions_enabled is off. The console draws an
    # open card with no button and with the sentence of the switch.
    actionsOff: bool = False
    # The true positives that a bulk card takes, from the option of its plan.
    # An Archive card with a count starts with no reason (decision D-16).
    truePositives: int | None = None


class ConfirmItemOut(BaseModel):
    type: str | None = None
    id: str | None = None
    reason: str | None = None
    hint: str | None = None


class ConfirmResultOut(BaseModel):
    """One inner call of a press: its status, and the refusal of the route.

    An acknowledge route answers 200 with its own counts in the body
    (``AckGroupOut``). ``acked``, ``failedAlerts``, ``heldBack``,
    ``unconfirmed``, ``alreadyAcked`` and ``cause`` keep them, so the card
    states what Security Onion took (dogfood 2026-12-15).
    """

    status: int | None = None
    reason: str | None = None
    hint: str | None = None
    target: str | None = None
    acked: int | None = None
    failedAlerts: int | None = None
    heldBack: int | None = None
    unconfirmed: int | None = None
    cause: str | None = None
    # The open alerts of the group that the call did not reach: one call takes
    # the cap of the route (``AckGroupOut.remaining``). The card stated "done"
    # for 199 of 463 alerts (recheck 2026-12-16, finding 3).
    remaining: int | None = None
    # The alerts that Security Onion already held acknowledged. The route
    # wrote none of them (``AckGroupOut.already_acked``).
    alreadyAcked: int | None = None
    # A part of the grid did not answer the read of the group, so alerts that
    # soc-ai did not read can stay open (``AckGroupOut.read_incomplete``).
    readIncomplete: bool | None = None
    # The owner mark that a take replaced, for its Undo (chat_actions.owner_mark).
    ownerMark: dict[str, Any] | None = None


class ConfirmOut(BaseModel):
    """The answer of a press or an undo. A bulk press that works on answers 202."""

    state: str
    pressId: int | None = None
    done: int = 0
    skipped: list[ConfirmItemOut] = Field(default_factory=list)
    failed: list[ConfirmItemOut] = Field(default_factory=list)
    results: list[ConfirmResultOut] = Field(default_factory=list)


# ── shared steps ──────────────────────────────────────────────────────────────


def _utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _enabled(request: Request) -> bool:
    """Whether the setting ``chat_actions_enabled`` is on."""
    return bool(getattr(request.app.state.settings, "chat_actions_enabled", True))


def _require_enabled(request: Request) -> None:
    if not _enabled(request):
        raise api_error(409, "chat_actions_off", _HINT_OFF)


def _refuse_closed(state: str) -> None:
    """The refusal of a press or a discard of a card that is not open."""
    if state == "expired":
        raise api_error(410, "expired", _HINT_EXPIRED)
    if state == "discarded":
        raise api_error(409, "discarded", _HINT_DISCARDED)
    if state == "superseded":
        # The refusal said that the card was pressed, and nobody pressed it
        # (visual dogfood, obs-4 of the chat).
        raise api_error(409, "already_used", _HINT_REPLACED)
    raise api_error(409, "already_used", _HINT_USED)


async def _presser(request: Request) -> Caller:
    """The caller of a press: a session, or the open posture. A demo and a bearer token are out."""
    settings = request.app.state.settings
    if is_demo(settings):
        raise api_error(403, "demo_mode", _HINT_DEMO)
    caller = await caller_of(request)
    if not may_press(caller, settings):
        raise api_error(403, "session_required", _HINT_SESSION)
    return caller


async def _row(request: Request, proposal_id: int) -> ActionProposal:
    async with request.app.state.db_sessionmaker() as db:
        row = await action_proposals.get(db, proposal_id)
    if row is None or row.source != "chat":
        raise api_error(404, "proposal_not_found", _HINT_NOT_FOUND)
    return row


def _is_mine(row: ActionProposal, caller: Caller) -> bool:
    return row.created_by == action_proposals.owner_key(caller.username)


def _stored(row: ActionProposal) -> dict[str, Any]:
    return dict(row.params) if isinstance(row.params, dict) else {}


def _result(row: ActionProposal) -> dict[str, Any]:
    return dict(row.result) if isinstance(row.result, dict) else {}


def _is_bulk(action: ChatAction | None) -> bool:
    return action is not None and action.target is not None and action.target.freeze == "bulk"


def _state_of(row: ActionProposal) -> str:
    if row.state == "open" and row.expires_at <= _utcnow():
        return "expired"
    return str(row.state)


def _expected_of(row: ActionProposal) -> int:
    stored = _stored(row)
    count = stored.get("count")
    return int(count) if isinstance(count, int) else int(row.target_count or 0)


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.astimezone(UTC).replace(tzinfo=None) if parsed.tzinfo else parsed


def _detail(body: Any) -> tuple[str | None, str | None]:
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict):
        return detail.get("reason"), detail.get("hint")
    if isinstance(detail, str):
        return None, detail
    return None, None


def _ctx(request: Request, caller: Caller, row: ActionProposal) -> TurnCtx:
    stored = _stored(row)
    return TurnCtx(
        state=request.app.state,
        caller=caller,
        scope_kind=str(stored.get("scope_kind") or row.surface or "general"),
        scope_key=stored.get("scope_key"),
        question=row.request_text or "",
        own_turns=(),
        surface=row.surface or "general",
        thread_ref=row.thread_ref or "",
        app=request.app,
    )


def _frozen(row: ActionProposal, action: ChatAction, body: ConfirmIn | None) -> FrozenAction:
    stored = _stored(row)
    params = action.params.model_validate(stored.get("params") or {})
    return FrozenAction(
        proposal_id=row.id,
        params=params,
        ids=tuple(str(t.get("id")) for t in (row.targets or []) if isinstance(t, dict)),
        count=int(row.target_count or 0),
        since=_time(stored.get("since")),
        until=_time(stored.get("until")),
        scope_key=stored.get("scope_key"),
        token=body.token if body is not None else "",
        expected=body.expected if body is not None else 0,
        reason=body.reason if body is not None else "",
        note=body.note if body is not None else "",
        lead_reason=body.lead_reason if body is not None else "",
        press_id=row.press_id,
        stored=stored,
    )


async def _intent(
    request: Request,
    caller: Caller,
    row: ActionProposal,
    action: ChatAction,
    *,
    undo: bool = False,
    ids: list[str] | None = None,
) -> None:
    """The intent record ``chat_action_confirmed``, before the first inner call. Fail closed."""
    keys = ids if ids is not None else [str(t.get("id")) for t in (row.targets or [])]
    await audit_record(
        request.app.state,
        "chat_action_confirmed",
        {
            "proposal_id": row.id,
            "action": action.id,
            "digest": row.digest,
            "count": _expected_of(row),
            "ids": keys[:_INTENT_IDS_MAX],
            "ids_more": max(0, len(keys) - _INTENT_IDS_MAX),
            "proposer": row.created_by,
            "confirmer": caller.username,
            "undo": undo,
            "press_id": row.press_id,
        },
        user=caller.username,
        mutating=True,
    )


async def _result_record(
    request: Request,
    caller: Caller,
    row: ActionProposal,
    action: ChatAction,
    out: ConfirmOut,
    *,
    undo: bool = False,
) -> None:
    await audit_record(
        request.app.state,
        "chat_action_result",
        {
            "proposal_id": row.id,
            "action": action.id,
            "undo": undo,
            "state": out.state,
            "press_id": out.pressId,
            "done": out.done,
            "failed": len(out.failed),
            "results": [r.model_dump() for r in out.results][:INNER_CALL_CAP],
        },
        user=caller.username,
    )


async def _calls(
    request: Request, caller: Caller, calls: list[InnerCall]
) -> tuple[list[ConfirmResultOut], int | None]:
    """Replay each inner call in order. The loop stops at the first 401, 403, 429 or 5xx."""
    results: list[ConfirmResultOut] = []
    stop: int | None = None
    for at, call in enumerate(calls):
        if stop is not None or at >= INNER_CALL_CAP:
            results.append(
                ConfirmResultOut(reason="held_back", hint=_HINT_HELD, target=call.target)
            )
            continue
        status, answer = await call_route(
            request.app,
            caller,
            call.method,
            call.path,
            json=call.json,
            query=call.query,
            wait_background=call.wait_background,
        )
        reason, hint = (None, None) if 200 <= status < 300 else _detail(answer)
        if 200 <= status < 300:
            # A route that answers 200 can state in its body that the write did
            # not land: the execute route of a step answers status "error" when
            # Security Onion refuses (recheck 2026-12-16, finding 1).
            reason, hint = _body_refusal(answer)
        target = call.target
        counts = _ack_counts(answer) if 200 <= status < 300 else {}
        if 200 <= status < 300 and (mark := owner_mark.mark_in(answer)) is not None:
            counts = {owner_mark.KEY: mark}
        decision = await _settled_decision(request, answer) if 200 <= status < 300 else None
        if decision is not None:
            counts, reason, hint = _decision_counts(decision)
        if counts.get("failedAlerts"):
            # The route answered 200, and its body names writes that did not
            # land. The HTTP status alone said "done" (dogfood 2026-12-15).
            reason = ACK_NONE if not counts.get("acked") else ACK_PART
            hint = _HINT_ACK
        elif counts.get("remaining"):
            # The call took the cap of the route, and open alerts of the group
            # stay. The press is partial, and the line names the rest.
            reason = ACK_NONE if not counts.get("acked") else ACK_PART
            hint = _remaining_sentence(int(counts["remaining"]))
        elif counts.get("readIncomplete"):
            # The route wrote each alert that it read, and it did not read every
            # alert of the group. The press is partial.
            took = counts.get("acked") or counts.get("alreadyAcked")
            reason = ACK_PART if took else ACK_NONE
            hint = _incomplete_sentence(1)
        done = answer.get("done") if isinstance(answer, dict) else None
        if 200 <= status < 300 and isinstance(done, list):
            # A lead bulk route names the leads that it changed in ``done`` and
            # the others in ``skipped``. The Undo reverses only the changed
            # leads, so a lead that another person closed after the card stays
            # closed (review F7). A call that changed none did not land.
            changed = [
                str(d["id"]) for d in done if isinstance(d, dict) and d.get("id") is not None
            ]
            if changed:
                target = SEP.join(changed)
            else:
                reason, hint = NO_CHANGE, _HINT_UNCHANGED
        results.append(
            ConfirmResultOut(status=status, reason=reason, hint=hint, target=target, **counts)
        )
        if status in _STOP_STATUSES or status >= 500:
            stop = status
    return results, stop


def _body_refusal(answer: Any) -> tuple[str | None, str | None]:
    """The reason and the hint of a 2xx body that states a write that did not land.

    ``ExecuteActionResult`` (a step of an investigation) answers 200 with
    ``status`` "error" and the sentence in ``error``. An executed group
    acknowledge with failed writes landed in part, and one that wrote no
    alert changed nothing. ``RuleDecisionOut`` states ``failed`` in
    ``state``. ``EscalateGroupOut`` states each alert that is on no confirmed
    case (:mod:`soc_ai.webui.chat_actions.escalate_result`). Every other body
    gives ``(None, None)``.
    """
    if not isinstance(answer, dict):
        return None, None
    if "title" in answer and isinstance(answer.get("status"), str):
        sentence = answer.get("error") or answer.get("detail") or None
        hint = sentence if isinstance(sentence, str) and sentence else _HINT_NOT_WRITTEN
        if answer["status"] == "error":
            return (ESCALATE_UNCONFIRMED if answer.get("case_unconfirmed") else NOT_WRITTEN), hint
        count, failed = answer.get("count"), answer.get("failed")
        if isinstance(failed, int) and failed > 0:
            return (ACK_PART if isinstance(count, int) and count > 0 else ACK_NONE), hint
        if count == 0:
            return NO_CHANGE, hint
        return None, None
    if "ruleKey" in answer and answer.get("state") == "failed":
        return NOT_WRITTEN, _HINT_NOT_WRITTEN
    if is_escalate_answer(answer):
        outcome, sentence = escalate_result(answer)
        escalate_reason = _ESCALATE_REASON[outcome]
        return escalate_reason, sentence if escalate_reason else None
    return None, None


async def _settled_decision(request: Request, answer: Any) -> dict[str, Any] | None:
    """The record of a rule decision after its background work, or None for another body.

    The decision route answers 202 with the state ``acknowledging`` and
    writes in the background. The press reads the row of the decision until
    its state changes, for at most :data:`_DECISION_WAIT_S`.
    """
    if not isinstance(answer, dict) or "ruleKey" not in answer:
        return None
    if answer.get("state") != "acknowledging":
        return None
    decision_id = answer.get("id")
    if not isinstance(decision_id, int) or isinstance(decision_id, bool):
        return None
    from soc_ai.store import rule_decisions as rd_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import RuleDecision  # noqa: PLC0415 - lazy

    deadline = time.monotonic() + _DECISION_WAIT_S
    while True:
        async with request.app.state.db_sessionmaker() as db:
            row = await db.get(RuleDecision, decision_id)
            if row is None:
                return None
            found = {
                "state": row.state,
                "alerts": int(row.alerts or 0),
                "failed": int(row.failed or 0),
                "detail": dict(row.detail) if isinstance(row.detail, dict) else {},
            }
        if found["state"] != rd_store.STATE_ACKNOWLEDGING or time.monotonic() >= deadline:
            return found
        await asyncio.sleep(_DECISION_POLL_S)


def _decision_counts(found: dict[str, Any]) -> tuple[dict[str, Any], str | None, str | None]:
    """The counts, the reason and the hint of a rule decision, as the bulk rule handler reads them.

    The decision counts each alert that it did not acknowledge in ``failed``,
    and keeps the alerts with no write and the writes that no read settled
    apart in ``detail``. A grid that did not answer before the first write
    gives the cause ``grid``.
    """
    from soc_ai.store import rule_decisions as rd_store  # noqa: PLC0415 - lazy

    state = found["state"]
    if state == rd_store.STATE_ACKNOWLEDGING:
        return {}, DECISION_RUNNING, _LINE_RUNNING
    acked, failed = int(found["alerts"]), int(found["failed"])
    detail = found["detail"]
    held = min(failed, int(detail.get("held_back") or 0))
    unconfirmed = min(failed - held, int(detail.get("unconfirmed") or 0))
    cause = "grid" if detail.get("unread") else detail.get("cause")
    counts = {
        "acked": acked,
        "failedAlerts": failed,
        "heldBack": held,
        "unconfirmed": unconfirmed,
        "cause": cause if isinstance(cause, str) else None,
        "remaining": 0,
    }
    if state == rd_store.STATE_FAILED or failed:
        return counts, (ACK_PART if acked else ACK_NONE), _HINT_ACK
    return counts, None, None


def _ack_counts(answer: Any) -> dict[str, Any]:
    """The counts of an acknowledge answer (``AckGroupOut``), or an empty dict for another body."""
    if not isinstance(answer, dict):
        return {}
    acked, failed = answer.get("acked"), answer.get("failed")
    if not isinstance(acked, int) or not isinstance(failed, int):
        return {}

    def count(key: str) -> int:
        value = answer.get(key)
        return value if isinstance(value, int) and value > 0 else 0

    cause = answer.get("failed_cause")
    return {
        "acked": acked,
        "failedAlerts": max(0, failed),
        "heldBack": count("held_back"),
        "unconfirmed": count("unconfirmed"),
        "cause": cause if isinstance(cause, str) else None,
        "remaining": count("remaining"),
        # The alerts that Security Onion already held acknowledged. They got
        # no write, and ``acked`` leaves them out (ack-events, 2026-12-21).
        "alreadyAcked": count("already_acked"),
        # A part of the grid did not answer the read of the group, so open
        # alerts can stay with no count (X-05).
        "readIncomplete": answer.get("read_incomplete") is True,
    }


def _incomplete_sentence(groups: int) -> str:
    """The sentence of the alert groups that soc-ai read only in part.

    The words of the Alerts page (``_READ_INCOMPLETE`` of routes_alert_actions.py)
    and of a bulk press (``_read_incomplete_note`` of bulk_verbs.py).
    """
    what = "this alert group" if groups == 1 else f"{groups:,} alert groups"
    return f"soc-ai did not read every alert of {what}. Some alerts can still be open."


def _remaining_sentence(remaining: int) -> str:
    """The sentence of the open alerts that one acknowledge call did not reach."""
    noun = "alert stays" if remaining == 1 else "alerts stay"
    return f"{remaining:,} {noun} open. Ask again for the rest."


def _landed(result: ConfirmResultOut) -> bool:
    """Whether an inner call changed its records: a 2xx answer that changed one or more."""
    return (
        result.status is not None and 200 <= result.status < 300 and result.reason not in _UNLANDED
    )


def _summary(results: list[ConfirmResultOut], record_type: str | None) -> ConfirmOut:
    landed = [r for r in results if _landed(r)]
    # An acknowledge that Security Onion took in part landed, and the press is
    # still partial: its failed writes stand in ``failed``.
    # A rule decision whose work did not end in the wait of the press is not
    # known to be whole either.
    whole = [r for r in landed if r.reason not in _PARTS | {DECISION_RUNNING}]
    failed = [
        ConfirmItemOut(type=record_type, id=r.target, reason=r.reason or "refused", hint=r.hint)
        for r in results
        if r not in whole
    ]
    if results and len(whole) == len(results):
        state = "done"
    elif landed:
        state = "partial"
    else:
        state = "failed"
    return ConfirmOut(state=state, done=len(landed), failed=failed, results=results)


def _press_out(press: dict[str, Any], status: int) -> ConfirmOut:
    def items(key: str) -> list[ConfirmItemOut]:
        return [
            ConfirmItemOut.model_validate(i) for i in press.get(key) or [] if isinstance(i, dict)
        ]

    return ConfirmOut(
        state=str(press.get("state") or "done"),
        pressId=press.get("press_id"),
        done=int(press.get("done") or 0),
        skipped=items("skipped"),
        failed=items("failed"),
        results=[ConfirmResultOut(status=status)],
    )


def _answer(out: ConfirmOut, status: int) -> Any:
    if status == 202:
        return JSONResponse(status_code=202, content=out.model_dump(mode="json"))
    return out


# ── the card ──────────────────────────────────────────────────────────────────


def _host_line(stored: dict[str, Any]) -> list[str]:
    """The line of a card whose filter keeps the records of the host of the host chat."""
    host = stored.get("host")
    return catalog_bulk.host_line(host if isinstance(host, str) else None)


def _skip_lines(plans: Any) -> list[str]:
    lines: list[str] = []
    for plan in plans or []:
        if not isinstance(plan, dict):
            continue
        for skip in plan.get("skips") or []:
            count = int(skip.get("count") or 0) if isinstance(skip, dict) else 0
            if count <= 0:
                continue
            noun = "item" if count == 1 else "items"
            words = _SKIP_WORDS.get(str(skip.get("reason")))
            lines.append(
                f"soc-ai leaves {count:,} {noun}: {words}."
                if words
                else f"soc-ai leaves {count:,} {noun}."
            )
    return lines


def _note_beside(note: str, warning: str | None) -> str:
    """The note of a card without the sentences of its warning."""
    if not warning:
        return note
    parts = re.split(r"(?<=\.)\s+", note.strip())
    return " ".join(p for p in parts if p and p not in _WARNING_SENTENCES)


async def _bulk_press_id(request: Request, row: ActionProposal) -> int | None:
    """The press of a bulk card: the id on the row, or the press row of the proposal.

    The confirm route writes the id on the row after ``/bulk/execute``
    answers. A restart in a press that works in the request leaves the row
    without it, and the press row names the proposal.
    """
    if row.press_id is not None:
        return int(row.press_id)
    async with request.app.state.db_sessionmaker() as db:
        found = await db.scalar(
            select(BulkPress.id)
            .where(BulkPress.proposal_id == row.id, BulkPress.undo_of.is_(None))
            .order_by(BulkPress.id)
            .limit(1)
        )
    return int(found) if found is not None else None


async def _undo_press(request: Request, press_id: int) -> dict[str, Any] | None:
    """The newest undo press of a press, with its progress, or None."""
    async with request.app.state.db_sessionmaker() as db:
        found = await db.scalar(
            select(BulkPress.id)
            .where(BulkPress.undo_of == press_id)
            .order_by(BulkPress.id.desc())
            .limit(1)
        )
    if found is None:
        return None
    return await bulk_verbs.read_press(request.app.state, int(found))


async def _end_claim(
    request: Request,
    row: ActionProposal,
    *,
    state: str,
    result: dict[str, Any],
    press_id: int | None,
) -> ActionProposal:
    """End a claimed row whose work is gone. One compare-and-set on ``claimed``."""
    async with request.app.state.db_sessionmaker() as db:
        await db.execute(
            update(ActionProposal)
            .where(
                ActionProposal.id == row.id,
                ActionProposal.state == "claimed",
                ActionProposal.claimed_at == row.claimed_at,
            )
            .values(state=state, result=result, press_id=press_id)
            .execution_options(synchronize_session=False)
        )
        await db.commit()
    return await _row(request, row.id)


async def _settle_bulk(
    request: Request, row: ActionProposal, press: dict[str, Any] | None, press_id: int | None
) -> ActionProposal:
    """End a bulk card that reads claimed when its press no longer works.

    The engine ends the proposal at the end of the press. A restart ends the
    press as stopped and leaves the proposal claimed, so the card takes the
    state of the press here. A claim with no press row past the grace lost
    its work before the press row.
    """
    if row.state != "claimed":
        return row
    if press is not None and press.get("state") != "running":
        final = str(press.get("state") or "failed")
        state = {"done": "done", "failed": "failed"}.get(final, "partial")
        if state == "partial" and not int(press.get("done") or 0):
            state = "failed"
        result = {"press_id": press_id, "state": final, "cause": press.get("cause")}
        return await _end_claim(request, row, state=state, result=result, press_id=press_id)
    if press is None and row.claimed_at is not None and row.claimed_at + _CLAIM_GRACE < _utcnow():
        result = {"press_id": None, "state": "stopped", "cause": "restart"}
        return await _end_claim(request, row, state="failed", result=result, press_id=None)
    return row


async def _settle_calls(request: Request, row: ActionProposal) -> ActionProposal:
    """End a card that is not bulk and reads claimed with no work in this process.

    A claim with no result lost its press: the card ends as failed with the
    cause ``restart``, and some calls can have landed. A claim with a result
    lost its undo: the card takes back the state of its press, and the undo
    try is kept with the cause ``restart``.
    """
    if row.state != "claimed" or await _run_key(request, row.id) in _RUNNING:
        return row
    result = _result(row)
    if "results" in result:
        calls = [ConfirmResultOut.model_validate(r) for r in result.get("results") or []]
        tries = [*result.get("undo_tries", []), {"state": "failed", "cause": "restart"}]
        kept = {**result, "undo_tries": tries}
        return await _end_claim(
            request, row, state=_summary(calls, None).state, result=kept, press_id=None
        )
    result = {"results": [], "landed": [], "cause": "restart", "by": row.claimed_by}
    return await _end_claim(request, row, state="failed", result=result, press_id=None)


def _named_reasons(plan: dict[str, Any], key: str) -> list[tuple[str, str]]:
    """The ``(value, label)`` reasons of one key of the plan options, or none."""
    named = (plan.get("options") or {}).get(key) if isinstance(plan, dict) else None
    if not isinstance(named, list):
        return []
    return [
        (str(r.get("value")), str(r.get("label")))
        for r in named
        if isinstance(r, dict) and r.get("value")
    ]


def _reasons_of(
    verb: str | None, plan: dict[str, Any], by_type: dict[str, Any]
) -> tuple[list[tuple[str, str]], bool, list[tuple[str, str]]]:
    """The reasons that a bulk card offers, whether its press needs one, and the lead reasons.

    A Dismiss of leads and campaigns offers the reasons of the campaigns and
    the reasons of the leads apart, as the bulk bar does. The card offered
    the reasons of the campaigns only, and each lead of the press failed
    with ``no_reason`` (integrated review 2026-12-15).

    A Dismiss that takes an investigation needs a reason too. The form of the
    row asks for one, and the bulk press asked for none (panel 1.6.2, M1).
    """
    if verb == "archive":
        return list(ARCHIVE_REASONS), False, []
    if verb != "dismiss":
        return [], False, []
    taken = plan.get("by_type") or by_type
    needs = bool(by_type.get("lead") or by_type.get("campaign") or taken.get("investigation"))
    named = _named_reasons(plan, "reasons")
    if not needs and not named:
        # A Dismiss of notifications takes no reason. The card offered the
        # reason menu of a lead, and the Notifications page has none
        # (dogfood 2026-12-15).
        return [], False, []
    leads = _named_reasons(plan, LEAD_REASONS_OPTION)
    campaigns = _named_reasons(plan, CAMPAIGN_REASONS_OPTION)
    if by_type.get("lead") and by_type.get("campaign") and leads:
        return campaigns or named, needs, leads
    return named or list(DISMISS_REASONS), needs, []


def _one_type(by_type: dict[str, Any]) -> str | None:
    """The one record type of the counts of a bulk card, or None for a mix or for none."""
    types = [str(t) for t, n in by_type.items() if isinstance(n, int) and n > 0]
    return types[0] if len(types) == 1 else None


def _reason_pick(
    stored: dict[str, Any],
    reasons: list[tuple[str, str]],
    lead_reasons: list[tuple[str, str]],
) -> str | None:
    """The reason that the request named, when the card offers it, else None."""
    pick = stored.get("reason_pick")
    offered = {value for value, _label in (*reasons, *lead_reasons)}
    return pick if isinstance(pick, str) and pick in offered else None


def _hides_values(action: ChatAction | None, mine: bool, caller: Caller) -> bool:
    """Whether the card hides its sample and its result from the caller.

    The values of an admin card come from routes that an analyst cannot
    read: a setting, a user, a token. An analyst who did not ask reads the
    state of such a card only (integrated review, 2026-12-15).
    """
    return action is not None and action.role == "admin" and not mine and caller.role != "admin"


def _card_warning(stored: dict[str, Any], plan: dict[str, Any]) -> tuple[str, int | None]:
    """The warning of a card that writes to Security Onion, and its count of high alerts.

    ``plan`` is the plan of a bulk Acknowledge, or empty for another card. It
    counts the high or critical alerts, and the malware or exploit alerts.
    The sentence names both, so it states no more than the count holds. A
    count that the plan does not know gives a sentence with no number. An
    Acknowledge of rules that writes no alert states only that no undo exists.
    An acknowledge by id also counts its alerts with the verdict true
    positive, because the write closes them with no undo.
    """
    if not isinstance(plan.get("high_alerts"), int):
        parts = [_WARNING]
        tps, high = stored.get("true_positives"), stored.get("high_alerts")
        if isinstance(tps, int) and tps > 0:
            noun = "alert has" if tps == 1 else "alerts have"
            parts.append(f"{tps:,} {noun} the verdict true positive.")
        if isinstance(high, int) and high > 0:
            noun = "alert is" if high == 1 else "alerts are"
            parts.append(f"{high:,} {noun} high or critical.")
        return " ".join(parts), high if isinstance(high, int) else None
    count, known = catalog_bulk.plan_high(plan, stored.get("options") or {})
    if count <= 0:
        by_type = stored.get("by_type")
        if catalog_bulk.closes_only(plan, by_type if isinstance(by_type, dict) else None):
            # The press writes no alert, and the note of the card says so.
            return _NO_UNDO, count
        return _WARNING, count
    if not known:
        words = (
            "The selection holds high or critical alerts, or malware or exploit alerts. "
            "Their count is not known."
        )
        return f"{_WARNING} {words}", None
    words = (
        "1 alert is high or critical, or a malware or exploit alert."
        if count == 1
        else f"{count:,} alerts are high or critical, or malware or exploit alerts."
    )
    return f"{_WARNING} {words}", count


def _true_positives(plan: dict[str, Any]) -> int | None:
    """The true positives of a bulk plan, or None when the plan counts none."""
    options = plan.get("options")
    count = options.get(TRUE_POSITIVES_OPTION) if isinstance(options, dict) else None
    return count if isinstance(count, int) and count > 0 else None


def _verb_of(row: ActionProposal) -> str:
    """The verb of a bulk card: the part of its action after "bulk."."""
    return (row.action or "").partition(".")[2]


async def _reread(
    request: Request, row: ActionProposal, action: ChatAction | None
) -> Reread | None:
    """What the store says now about the targets of a card that nobody pressed, or None.

    A pressed, discarded or replaced card keeps its own words: it records what
    the operator read.
    """
    spec = action.target if action is not None else None
    if row.state != "open" or spec is None or spec.reread is None:
        return None
    facts = _stored(row).get("facts") or {}
    if _is_bulk(action):
        # A press of another verb leaves another part of the targets.
        facts = {**facts, "verb": _verb_of(row), "count": _expected_of(row)}
    return await spec.reread(
        request.app.state,
        [t for t in row.targets or [] if isinstance(t, dict)],
        [s for s in row.sample or [] if isinstance(s, dict)],
        facts,
    )


def _newer_words(count: int) -> str:
    """The sentence of an open card whose alerts became true positives after it."""
    if count == 1:
        return "The verdict of 1 alert is newer than this card. Ask again."
    return f"The verdicts of {count:,} alerts are newer than this card. Ask again."


def _changed_line(row: ActionProposal, now: Reread | None) -> str | None:
    """The sentence of an open card that holds investigations that changed after it, or None."""
    if now is None or not now.changed:
        return None
    return catalog_bulk.changed_line(
        _verb_of(row), now.changed, row.targets or [], _expected_of(row)
    )


async def _card(request: Request, row: ActionProposal, caller: Caller) -> ChatActionOut:
    action = REGISTRY.get(row.action or "")
    # A bulk card freezes a selection. bulk.undo names one press by id, so its
    # card is the card of an action by ids: no filter lines, no verb.
    bulk = _is_bulk(action) if action is not None else (row.action or "").startswith("bulk.")
    verb = (row.action or "").split(".", 1)[1] if bulk else None
    mine = _is_mine(row, caller)
    press: dict[str, Any] | None = None
    undo_press: dict[str, Any] | None = None
    if bulk:
        press_id = await _bulk_press_id(request, row)
        if press_id is not None:
            press = await bulk_verbs.read_press(request.app.state, press_id)
            undo_press = await _undo_press(request, press_id)
        row = await _settle_bulk(request, row, press, press_id)
    else:
        row = await _settle_calls(request, row)
    stored = _stored(row)
    rows = list(row.sample or [])
    now = await _reread(request, row, action)
    if now is not None:
        if now.true_positives is not None:
            stored["true_positives"] = now.true_positives
        rows = list(now.sample)
    result = _result(row) or None
    claimed_by, claimed_at = (None, None) if bulk else _claim_of(row, result or {})
    if press is not None:
        result = {"press": _jsonable(press)}
        if undo_press is not None:
            result["undo"] = _jsonable(undo_press)
    plan = next((p for p in row.plans or [] if isinstance(p, dict)), {}) if bulk else {}
    stakes = action.stakes if action is not None else "store"
    warning, high = _card_warning(stored, plan)
    if now is not None and now.new_true_positives:
        warning = f"{warning} {_newer_words(now.new_true_positives)}"
    changed = _changed_line(row, now)
    if press is not None:
        can_undo = (
            mine
            and bool(press.get("can_undo"))
            and not (undo_press is not None and undo_press.get("state") == "running")
        )
    else:
        landed = result.get("landed") if isinstance(result, dict) else None
        can_undo = (
            mine
            and action is not None
            and action.undo is not None
            and row.state in ("done", "partial")
            and bool(landed)
            and not (isinstance(result, dict) and result.get("undo"))
            and _mark_changed(result) is None
        )
    since, until = _time(stored.get("since")), _time(stored.get("until"))
    words = stored.get("window_label")
    window = (
        ChatActionWindowOut(
            since=since.replace(tzinfo=UTC) if since else None,
            until=until.replace(tzinfo=UTC) if until else None,
            label=str(words),
        )
        if isinstance(words, str) and words
        else None
    )
    by_type = stored.get("by_type") if isinstance(stored.get("by_type"), dict) else {}
    reasons, needs_reason, lead_reasons = _reasons_of(verb, plan, by_type or {})
    sample = [
        ChatActionSampleOut(
            type=str(s.get("type") or ""),
            id=str(s.get("id") or ""),
            title=str(s.get("title") or ""),
            href=views.record_href(str(s.get("type") or ""), str(s.get("id") or "")),
            eventAt=str(s.get("event_at")) if s.get("event_at") else None,
        )
        for s in rows[:5]
        if isinstance(s, dict) and s.get("id") is not None
    ]
    params = stored.get("params") if isinstance(stored.get("params"), dict) else {}
    note = str(stored.get("effect") or (action.note if action is not None else ""))
    if changed and note:
        # The effect keeps the counts of the card, because the press compares
        # them. The samples state the verdicts of now (HHC-24).
        note = f"At the time of this card: {note}"
    hide = _hides_values(action, mine, caller)
    return ChatActionOut(
        id=row.id,
        action=row.action or "",
        state=_state_of(row),
        mine=mine,
        proposedFor=row.created_by,
        label=str(stored.get("label") or (action.label if action is not None else "")),
        note=_note_beside(note, warning),
        lines=[
            *catalog_bulk.filter_lines(params or {}, verb=verb),
            *_host_line(stored),
            *catalog_bulk.stored_lines(stored),
            *_skip_lines(row.plans),
        ]
        if bulk
        else [],
        count=_expected_of(row),
        sample=[] if hide else sample,
        window=window,
        consoleHref=stored.get("console_href")
        if isinstance(stored.get("console_href"), str)
        else None,
        stakes=stakes,
        writesSo=stakes == "grid_write",
        warning=" ".join(w for w in (warning if stakes == "grid_write" else None, changed) if w)
        or None,
        highAlerts=high,
        canUndo=can_undo,
        expiresAt=row.expires_at.replace(tzinfo=UTC),
        verb=verb,
        itemType=_one_type(by_type or {}) if bulk else None,
        needsReason=needs_reason,
        reasons=[ChatActionReasonOut(value=v, label=lbl) for v, lbl in reasons],
        leadReasons=[ChatActionReasonOut(value=v, label=lbl) for v, lbl in lead_reasons],
        reasonPick=_reason_pick(stored, reasons, lead_reasons),
        needsNote=catalog_leads.needs_note(row.action or "", params or {}),
        result=None if hide else result,
        resultLine=None
        if hide or press is not None
        else _result_line(
            result,
            fact=done_lines.done_line(
                row.action or "",
                params or {},
                [s for s in (row.sample or []) if isinstance(s, dict)],
            ),
        ),
        pressId=press.get("press_id") if press is not None else row.press_id,
        claimed_by=claimed_by,
        claimed_at=claimed_at,
        actionsOff=not _enabled(request),
        truePositives=_true_positives(plan),
    )


def _claim_of(row: ActionProposal, result: dict[str, Any]) -> tuple[str | None, datetime | None]:
    """Who pressed a card that is not bulk, and when, as aware UTC.

    An Undo claims the row again, so ``claimed_at`` of the row is then the
    time of the Undo. The result keeps the time of the press in ``at``. A
    result of an older server has no such time until an Undo stores it. When
    the older server made the Undo too, the time of the press is not known.
    """
    if not row.claimed_by:
        return None, None
    at = _time(result.get("at"))
    if at is None and not (result.get("undo") or result.get("undo_tries")):
        at = row.claimed_at
    return row.claimed_by, at.replace(tzinfo=UTC) if at is not None else None


def _jsonable(press: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in press.items():
        out[key] = value.isoformat() if isinstance(value, datetime) else value
    return out


def _result_line(result: dict[str, Any] | None, *, fact: str | None = None) -> str | None:
    """The line after the press of an action that is not bulk, or of a press that never began.

    ``fact`` states what the store holds after a press that is done
    (:mod:`soc_ai.webui.chat_actions.done_lines`). The line read "The change
    is done." and no more (range test of 2026-12-21, CHAT2-10). An undo
    changes the store again, so the line after an undo states no fact.
    """
    if not isinstance(result, dict):
        return None
    if result.get("cause") == "restart" and not result.get("results"):
        return _LINE_RESTART
    if "results" not in result:
        return None
    calls = [r for r in result.get("results") or [] if isinstance(r, dict)]
    if any(r.get("reason") == DECISION_RUNNING for r in calls):
        return _with_undo(_LINE_RUNNING, result)
    if any(isinstance(r.get("acked"), int) for r in calls):
        return _with_undo(_ack_line(calls), result)
    landed = [
        r
        for r in calls
        if isinstance(r.get("status"), int)
        and 200 <= r["status"] < 300
        and r.get("reason") not in _UNLANDED
    ]
    done, part = len(landed), sum(1 for r in landed if r.get("reason") in _PARTS)
    first = next((r for r in calls if r.get("hint")), None)
    hint = f" {first.get('hint')}" if first else ""
    if calls and done == len(calls) and not part:
        parts = ["The change is done."]
        if fact and not result.get("undo") and not result.get("undo_tries"):
            parts.append(fact)
    elif calls and done == len(calls):
        # Each call landed, and one or more landed in part: an executed group
        # acknowledge with failed writes. Its hint states the counts.
        parts = [f"The change is done in part.{hint}"]
    elif done:
        parts = [
            f"{done:,} of {len(calls):,} changes are done. {len(calls) - done:,} failed.{hint}"
        ]
    elif calls and all(r.get("reason") == ESCALATE_UNCONFIRMED for r in calls):
        # The case can exist, so the line states no failure and no end.
        parts = [f"soc-ai cannot confirm the change.{hint}"]
    else:
        parts = [f"The change failed.{hint}"]
    return _with_undo(" ".join(parts), result)


def _mark_changed(result: Any) -> str | None:
    """The hint of an undo that met an owner mark of a later change, or None.

    Another undo meets the same mark, so the card then offers none.
    """
    tries = result.get("undo_tries") if isinstance(result, dict) else None
    last = tries[-1] if isinstance(tries, list) and tries else None
    calls = last.get("results") if isinstance(last, dict) else None
    refused = [c for c in calls or [] if isinstance(c, dict) and c.get("reason") == OWNER_DIFFERS]
    return str(refused[0].get("hint") or "") if refused else None


def _with_undo(line: str, result: dict[str, Any]) -> str:
    """The result line with the sentence of the last undo."""
    parts = [line]
    undo = result.get("undo")
    tries = result.get("undo_tries")
    if isinstance(undo, dict):
        parts.append("The undo is done.")
    elif hint := _mark_changed(result):
        parts.append(f"The undo changed nothing. {hint.removesuffix(' soc-ai changed nothing.')}")
    elif isinstance(tries, list) and tries:
        parts.append("The last undo did not end. Undo again to put back the records that are left.")
    return " ".join(parts)


def _count_words(count: int, one: str, many: str) -> str:
    return f"{count:,} {one if count == 1 else many}"


# The sentence of each cause of an acknowledge that failed, as the bulk bar
# states it (frontend/src/lib/bulkWords.ts causeSentence).
_ACK_CAUSE: dict[str, str] = {
    "grid": "Security Onion did not answer.",
    "audit": AUDIT_FAILING,
}


def _ack_line(calls: list[dict[str, Any]]) -> str:
    """The line of an acknowledge press, from the counts of each answer, as the bulk bar states it.

    "Acknowledged 0 of 6 alerts. Security Onion did not confirm the
    acknowledge of 1 alert. 5 alerts got no write. Security Onion did not
    answer." The parts add up to the alerts of the calls, in the order and
    the words of ``bulkResultLine`` (frontend/src/lib/bulkWords.ts). The line
    counted writes for one part, and the numbers did not add up (dogfood
    2026-12-16, F13).
    """

    def total(key: str) -> int:
        return sum(r[key] for r in calls if isinstance(r.get(key), int))

    acked, failed = total("acked"), total("failedAlerts")
    held, unconfirmed = total("heldBack"), total("unconfirmed")
    already = total("alreadyAcked")
    other = max(0, failed - held - unconfirmed)
    whole = acked + failed
    parts = [
        f"Acknowledged {acked:,} of {_count_words(whole, 'alert', 'alerts')}."
        if acked < whole
        else f"Acknowledged {_count_words(acked, 'alert', 'alerts')}."
    ]
    if already:
        # The route reads the state of each alert first, and an alert that
        # Security Onion holds acknowledged gets no write. The line read
        # "Acknowledged 0 alerts." for a press of acknowledged alerts.
        # The order and the words of the Alerts page (screens/Alerts.tsx).
        verb = "was" if already == 1 else "were"
        if not whole:
            parts = []
        parts.append(
            f"{_count_words(already, 'alert', 'alerts')} {verb} already acknowledged "
            "in Security Onion."
        )
        if not whole:
            parts.append("soc-ai wrote nothing.")
    if other:
        parts.append(f"{_count_words(other, 'alert', 'alerts')} failed.")
    if unconfirmed:
        parts.append(
            "Security Onion did not confirm the acknowledge of "
            f"{_count_words(unconfirmed, 'alert', 'alerts')}."
        )
    if held:
        parts.append(f"{_count_words(held, 'alert', 'alerts')} got no write.")
    # A call that the route refused gives its own hint, for example a 502.
    refused = next(
        (r.get("hint") for r in calls if r.get("hint") and not isinstance(r.get("acked"), int)),
        None,
    )
    if refused:
        parts.append(str(refused))
    cause = next((r.get("cause") for r in calls if r.get("cause")), None)
    if isinstance(cause, str) and cause in _ACK_CAUSE:
        parts.append(_ACK_CAUSE[cause])
    elif other and not refused:
        # The route gives no cause for one alert that failed alone. The line
        # ended at "1 alert failed." (visual dogfood, HHC-26).
        noun = "alert" if other == 1 else "alerts"
        parts.append(
            f"soc-ai does not know the cause. Read the state of the {noun} in Security Onion."
        )
    remaining = total("remaining")
    if remaining:
        parts.append(_remaining_sentence(remaining))
    if incomplete := sum(1 for r in calls if r.get("readIncomplete")):
        parts.append(_incomplete_sentence(incomplete))
    return " ".join(parts)


@router.get("/chat/actions/{proposal_id}", response_model=ChatActionOut)
async def get_chat_action(request: Request, proposal_id: StoreInt) -> ChatActionOut:
    """One card of a chat answer: the label, the window, the sample, the state and the result.

    Every reader of a shared thread reads the card. The general chat is
    private to its operator, so a card of the general chat answers 404
    ``proposal_not_found`` to each other caller. ``mine`` is true for the
    operator who asked, and only that operator can press it. The answer
    never holds the token.
    """
    caller = await caller_of(request)
    row = await _row(request, proposal_id)
    if (row.surface or "general") == "general" and not _is_mine(row, caller):
        raise api_error(404, "proposal_not_found", _HINT_NOT_FOUND)
    return await _card(request, row, caller)


@router.post("/chat/actions/{proposal_id}/confirm", response_model=ConfirmOut)
async def confirm_chat_action(request: Request, proposal_id: StoreInt, body: ConfirmIn) -> Any:
    """Press a card. One press, one operator, one time.

    Refusals: 403 ``session_required``, ``not_your_proposal``, ``bad_token``
    or ``demo_mode``; 409 ``already_used``, ``discarded``, ``count_changed``,
    ``verdict_changed`` or ``chat_actions_off``; 410 ``expired``; 503 ``audit_stopped`` (nothing
    changed, and the card stays open). An inner route that refuses gives its
    own status and reason on the card. A bulk press that works in the
    background answers 202: read the card for the progress.
    """
    _require_enabled(request)
    caller = await _presser(request)
    row = await _row(request, proposal_id)
    if not _is_mine(row, caller):
        raise api_error(403, "not_your_proposal", _HINT_NOT_YOURS)
    action = REGISTRY.get(row.action or "")
    if action is None:
        raise api_error(409, "action_unknown", _HINT_GONE)
    if not secrets.compare_digest(row.token_hash, action_proposals.token_hash(body.token)):
        raise api_error(403, "bad_token", _HINT_BAD_TOKEN)
    state = _state_of(row)
    if state != "open":
        _refuse_closed(state)
    expected = _expected_of(row)
    if body.expected != expected:
        raise api_error(
            409, "count_changed", _HINT_COUNT.format(count=expected, expected=body.expected)
        )
    if _is_bulk(action):
        return await _confirm_bulk(request, caller, row, action, body)
    return await _confirm_calls(request, caller, row, action, body)


async def _confirm_bulk(
    request: Request, caller: Caller, row: ActionProposal, action: ChatAction, body: ConfirmIn
) -> Any:
    """A bulk card: the intent record, then the replay of ``POST /bulk/execute``, which claims.

    The press leaves an investigation that changed after the card, so a new
    verdict holds no press here.
    """
    try:
        now = await _reread(request, row, action)
        if now is not None:
            await _keep_words(request, row, now)
    except Exception:  # the titles are words: the press reads the state of each record itself
        _LOGGER.exception("chat action %s: the second read of the sample raised", row.id)
    try:
        await _intent(request, caller, row, action)
    except Exception:  # fail closed: no claim was made, the card stays open
        raise api_error(503, "audit_stopped", _HINT_AUDIT) from None
    calls = action.build(_frozen(row, action, body))
    origin = CHAT_ORIGIN.set(row.id)
    try:
        call = calls[0]
        status, answer = await call_route(
            request.app, caller, call.method, call.path, json=call.json, query=call.query
        )
    finally:
        CHAT_ORIGIN.reset(origin)
    if status not in (200, 202) or not isinstance(answer, dict):
        reason, hint = _detail(answer)
        raise api_error(status if status >= 400 else 502, reason or "refused", hint or _HINT_GONE)
    press_id = answer.get("press_id")
    if isinstance(press_id, int):
        async with request.app.state.db_sessionmaker() as db:
            await db.execute(
                update(ActionProposal)
                .where(ActionProposal.id == row.id, ActionProposal.press_id.is_(None))
                .values(press_id=press_id)
                .execution_options(synchronize_session=False)
            )
            await db.commit()
    out = _press_out(answer, status)
    await _result_record(request, caller, row, action, out)
    return _answer(out, status)


async def _confirm_calls(
    request: Request, caller: Caller, row: ActionProposal, action: ChatAction, body: ConfirmIn
) -> Any:
    """An action that is not bulk: the claim, the intent record, then each inner call."""
    try:
        frozen = _frozen(row, action, body)
    except ValidationError:
        raise api_error(409, "action_unknown", _HINT_GONE) from None
    if action.target is not None and action.target.freeze == "plan":
        window = (frozen.since, frozen.until)
        now = await resolve_targets(_ctx(request, caller, row), action, frozen.params, window)
        if isinstance(now, str):
            raise api_error(503, now, _HINT_READ_AGAIN)
        if now.count > int(row.target_count or 0):
            raise api_error(
                409,
                "count_changed",
                _HINT_GREW.format(now=now.count, then=int(row.target_count or 0)),
            )
    await _refuse_new_true_positives(request, row, action)
    key = await _run_key(request, row.id)
    _hold(key)
    try:
        return await _claim_and_press(request, caller, row, action, body, frozen)
    finally:
        _release(key)


async def _refuse_new_true_positives(
    request: Request, row: ActionProposal, action: ChatAction
) -> None:
    """Refuse the press of a card whose target became a true positive after it.

    The write has no undo, and the operator read another verdict. Another
    change of a verdict holds no press: the open row takes the words of now,
    so the pressed card says what the store held at the press.
    """
    try:
        now = await _reread(request, row, action)
    except Exception:  # fail closed: a verdict that is not known holds the press
        _LOGGER.exception("chat action %s: the second read of the verdicts raised", row.id)
        raise api_error(503, "resolve_failed", _HINT_READ_AGAIN) from None
    if now is None:
        return
    if now.new_true_positives:
        raise api_error(
            409,
            "verdict_changed",
            _HINT_VERDICT.format(
                alerts="1 alert has"
                if now.new_true_positives == 1
                else f"{now.new_true_positives:,} alerts have"
            ),
        )
    await _keep_words(request, row, now)


async def _keep_words(request: Request, row: ActionProposal, now: Reread) -> None:
    """Write the words of now on the open row, so the pressed card keeps what the press read."""
    sample = [dict(s) for s in now.sample]
    stored = _stored(row)
    if now.true_positives is not None:
        stored = {**stored, "true_positives": now.true_positives}
    if sample == list(row.sample or []) and stored == _stored(row):
        return
    async with request.app.state.db_sessionmaker() as db:
        await db.execute(
            update(ActionProposal)
            .where(ActionProposal.id == row.id, ActionProposal.state == "open")
            .values(sample=sample, params=stored)
            .execution_options(synchronize_session=False)
        )
        await db.commit()


async def _claim_and_press(
    request: Request,
    caller: Caller,
    row: ActionProposal,
    action: ChatAction,
    body: ConfirmIn,
    frozen: FrozenAction,
) -> Any:
    """The claim, the intent record, the inner calls and the end of the row."""
    state = request.app.state
    async with state.db_sessionmaker() as db:
        claimed = await action_proposals.claim(db, row.id, body.token, by=caller.username)
    if claimed == "already_used":
        # The state of the row after the claim: a newer card, a press or a
        # discard of another tab can land between the read and the claim.
        _refuse_closed(_state_of(await _row(request, row.id)))
    if claimed != "ok":
        status, hint = {
            "bad_token": (403, _HINT_BAD_TOKEN),
            "not_yours": (403, _HINT_NOT_YOURS),
            "expired": (410, _HINT_EXPIRED),
        }[claimed]
        raise api_error(status, "not_your_proposal" if claimed == "not_yours" else claimed, hint)
    pressed_at = datetime.now(UTC)
    try:
        await _intent(request, caller, row, action)
    except Exception:  # fail closed: give the claim back, nothing changed
        async with state.db_sessionmaker() as db:
            await action_proposals.reopen(db, row.id)
        raise api_error(503, "audit_stopped", _HINT_AUDIT) from None
    origin = CHAT_ORIGIN.set(row.id)
    try:
        results, stop = await _calls(request, caller, action.build(frozen))
    except Exception:  # an error of the loop ends the press as failed
        _LOGGER.exception("chat action %s: the press raised", row.id)
        results, stop = [ConfirmResultOut(status=500, reason="press_failed")], 500
    finally:
        CHAT_ORIGIN.reset(origin)
    record_type = action.target.record_type if action.target is not None else None
    out = _summary(results, record_type)
    # The targets of the calls that landed. A call with no target lands as "".
    landed = [r.target or "" for r in results if _landed(r)]
    async with state.db_sessionmaker() as db:
        await action_proposals.finish(
            db,
            row.id,
            state=out.state,
            result={
                "results": [r.model_dump() for r in results],
                "landed": landed,
                "cause": stop,
                "by": caller.username,
                "at": pressed_at.isoformat(),
            },
            press_id=None,
        )
    await _result_record(request, caller, row, action, out)
    return out


@router.post("/chat/actions/{proposal_id}/undo", response_model=ConfirmOut)
async def undo_chat_action(request: Request, proposal_id: StoreInt) -> Any:
    """Reverse the press of a card. Only the operator who asked can undo it.

    A bulk card replays ``POST /bulk/presses/{id}/undo``, which makes its
    own one-time claim. Another action replays its undo action over the
    calls that landed. An action with no undo answers 409 ``no_undo``. The
    intent record comes first and fails closed (503 ``audit_stopped``).
    """
    _require_enabled(request)
    caller = await _presser(request)
    row = await _row(request, proposal_id)
    if not _is_mine(row, caller):
        raise api_error(403, "not_your_proposal", _HINT_NOT_YOURS)
    action = REGISTRY.get(row.action or "")
    if action is None:
        raise api_error(409, "action_unknown", _HINT_GONE)
    if action.undo is None or action.undo not in REGISTRY:
        raise api_error(409, "no_undo", _HINT_NO_UNDO)
    undo = REGISTRY[action.undo]
    if _is_bulk(action):
        if row.press_id is None:
            raise api_error(409, "nothing_to_undo", _HINT_NOTHING)
        try:
            await _intent(request, caller, row, action, undo=True, ids=[])
        except Exception:  # fail closed
            raise api_error(503, "audit_stopped", _HINT_AUDIT_UNDO) from None
        frozen = FrozenAction(
            proposal_id=row.id,
            params=catalog_bulk.BulkUndoParams(press_id=int(row.press_id)),
            ids=(str(row.press_id),),
            count=1,
            since=None,
            until=None,
            scope_key=None,
            press_id=int(row.press_id),
        )
        origin = CHAT_ORIGIN.set(row.id)
        try:
            call = undo.build(frozen)[0]
            status, answer = await call_route(request.app, caller, call.method, call.path)
        finally:
            CHAT_ORIGIN.reset(origin)
        if status not in (200, 202) or not isinstance(answer, dict):
            reason, hint = _detail(answer)
            raise api_error(status if status >= 400 else 502, reason or "refused", hint or "")
        out = _press_out(answer, status)
        await _result_record(request, caller, row, action, out, undo=True)
        return _answer(out, status)
    return await _undo_calls(request, caller, row, action, undo)


async def _undo_calls(
    request: Request, caller: Caller, row: ActionProposal, action: ChatAction, undo: ChatAction
) -> Any:
    key = await _run_key(request, row.id)
    _hold(key)
    try:
        return await _undo_landed(request, caller, row, action, undo)
    finally:
        _release(key)


async def _undo_landed(
    request: Request, caller: Caller, row: ActionProposal, action: ChatAction, undo: ChatAction
) -> Any:
    """The undo of the calls that landed. Only a whole undo is final.

    An undo that puts back each record ends the undo of the card
    (``result.undo``). An undo that puts back some records takes them out of
    ``result.landed``, so the next undo takes only the records that are left.
    An undo that puts back none leaves ``landed`` as it was. Each such try
    stays in ``result.undo_tries``, and the card offers Undo again.
    """
    state = request.app.state
    result = _result(row)
    landed = [str(t) for t in result.get("landed") or [] if t]
    if row.state not in ("done", "partial") or not result.get("landed"):
        raise api_error(409, "nothing_to_undo", _HINT_NOTHING)
    if result.get("undo"):
        raise api_error(409, "already_undone", _HINT_UNDONE)
    if row.claimed_at is not None and not result.get("at") and not result.get("undo_tries"):
        # A press of an older server: the claim below takes the time of its row.
        result = {**result, "at": row.claimed_at.replace(tzinfo=UTC).isoformat()}
    # One claim on the undo: the row moves to claimed for the work, and the
    # compare holds claimed_at of the press, so a second undo claims nothing.
    async with state.db_sessionmaker() as db:
        claimed = await db.execute(
            update(ActionProposal)
            .where(
                ActionProposal.id == row.id,
                ActionProposal.state == row.state,
                ActionProposal.claimed_at == row.claimed_at,
            )
            .values(state="claimed", claimed_at=_utcnow(), result=result)
            .execution_options(synchronize_session=False)
        )
        await db.commit()
    if int(getattr(claimed, "rowcount", 0) or 0) != 1:
        raise api_error(409, "already_undone", _HINT_UNDONE)

    async def give_back(kept: dict[str, Any]) -> None:
        async with state.db_sessionmaker() as db:
            await db.execute(
                update(ActionProposal)
                .where(ActionProposal.id == row.id)
                .values(state=row.state, claimed_at=_utcnow(), result=kept)
                .execution_options(synchronize_session=False)
            )
            await db.commit()

    try:
        await _intent(request, caller, row, action, undo=True, ids=landed)
    except Exception:  # fail closed: the press stays as it was
        await give_back(result)
        raise api_error(503, "audit_stopped", _HINT_AUDIT_UNDO) from None
    base = _frozen(row, action, None)
    frozen = FrozenAction(
        proposal_id=row.id,
        params=base.params,
        ids=tuple(landed),
        count=len(landed),
        since=base.since,
        until=base.until,
        scope_key=base.scope_key,
        stored=base.stored,
    )
    origin = CHAT_ORIGIN.set(row.id)
    try:
        results, stop = await _calls(request, caller, undo.build(frozen))
    except Exception:  # an error of the loop ends the undo as failed
        _LOGGER.exception("chat action %s: the undo raised", row.id)
        results, stop = [ConfirmResultOut(status=500, reason="undo_failed")], 500
    finally:
        CHAT_ORIGIN.reset(origin)
    record_type = undo.target.record_type if undo.target is not None else None
    out = _summary(results, record_type)
    attempt = {
        "state": out.state,
        "results": [r.model_dump() for r in results],
        "cause": stop,
        "by": caller.username,
        # The time names its zone: a browser reads a time with no zone as local.
        "at": datetime.now(UTC).isoformat(),
    }
    if out.state == "done":
        await give_back({**result, "undo": attempt})
    else:
        put_back = {r.target for r in results if _landed(r)}
        left = [t for t in result.get("landed") or [] if str(t) not in put_back]
        tries = [*result.get("undo_tries", []), attempt]
        await give_back({**result, "landed": left, "undo_tries": tries})
    await _result_record(request, caller, row, action, out, undo=True)
    return out


@router.post("/chat/actions/{proposal_id}/discard", response_model=ChatActionOut)
async def discard_chat_action(request: Request, proposal_id: StoreInt) -> ChatActionOut:
    """Close an open card with no press. Only the operator who asked can discard it.

    A card that is not open answers 409 ``already_used``, a discarded card 409
    ``discarded``, and an expired card 410 ``expired``.
    """
    caller = await caller_of(request)
    row = await _row(request, proposal_id)
    if not _is_mine(row, caller):
        raise api_error(403, "not_your_proposal", _HINT_NOT_YOURS)
    async with request.app.state.db_sessionmaker() as db:
        changed = await db.execute(
            update(ActionProposal)
            .where(
                ActionProposal.id == row.id,
                ActionProposal.state == "open",
                ActionProposal.expires_at > _utcnow(),
            )
            .values(state="discarded")
            .execution_options(synchronize_session=False)
        )
        await db.commit()
    if int(getattr(changed, "rowcount", 0) or 0) != 1:
        # The state of the row after the update: a press or a discard of
        # another tab can land between the read and the update.
        _refuse_closed(_state_of(await _row(request, proposal_id)))
    fresh = await _row(request, proposal_id)
    return await _card(request, fresh, caller)


__all__ = [
    "ARCHIVE_REASONS",
    "DISMISS_REASONS",
    "ChatActionOut",
    "ConfirmIn",
    "ConfirmOut",
    "confirm_chat_action",
    "discard_chat_action",
    "get_chat_action",
    "undo_chat_action",
]
