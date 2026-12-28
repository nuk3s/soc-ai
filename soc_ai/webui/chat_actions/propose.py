"""The functions that the two proposal tools of the chat call.

Lane E registers the tools (:mod:`soc_ai.agent.chat_store_tools`). A
proposal writes one row of ``action_proposals`` and appends one
:class:`ProposalRef` to the sink of the turn. It writes nothing else. The
operator presses the card to make the change.

The order of :func:`propose` (plan section 2): the action lookup, the role
and the scope check, the validation of the parameters (after the desanitize
of the egress guard), the grounding gate, the rules of the turn, the target
read, the cap, the row, the sink and the audit record
``chat_action_proposed``. A refusal writes no row. It writes the audit record
``chat_action_refused`` and gives the model a fixed reason and a fixed
sentence.

:func:`propose_bulk` maps the flat arguments to ``bulk.<verb>``. The bulk
proposal freezes its targets with the engine of the console
(:func:`soc_ai.webui.bulk_verbs.freeze` with ``source="chat"``).
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ValidationError

from soc_ai.webui.chat_actions.grounding import (
    WINDOW_FIELDS,
    Grounding,
    ground_kind,
    grounded,
    request_text,
    request_texts,
    tokens,
    top_phrases,
    word_hits,
)
from soc_ai.webui.chat_actions.registry import (
    REGISTRY,
    ChatAction,
    Resolved,
    TargetRefusal,
    TargetSpec,
    render_label,
)
from soc_ai.webui.inproc import Caller

_LOGGER = logging.getLogger(__name__)

# The modules that register the actions. Wave 3 fills the area modules.
CATALOG_MODULES: tuple[str, ...] = (
    "catalog_bulk",
    "catalog_alerts",
    "catalog_investigations",
    "catalog_leads",
    "catalog_hunts",
    "catalog_campaigns",
    "catalog_rules",
    "catalog_admin",
    "catalog_personal",
)

# At most this many proposals per turn (plan decision 15).
MAX_PER_TURN = 3
# The longest request text that a proposal row keeps.
REQUEST_TEXT_MAX = 4000
# The sample rows of a proposal.
SAMPLE_SIZE = 5
# The most actions one catalog read returns.
CATALOG_MAX = 25
# The catalog reads of one turn, and the refused proposals of one turn, after
# which the tools answer a fixed line. A turn with the chat actions off called
# the catalog 4 to 7 times, and one hunt turn made 7 proposal calls after its
# refusals (dogfood 2026-12-15, F8).
CATALOG_CALLS_MAX = 3
REFUSALS_MAX = 2
# The audit session of the chat actions.
AUDIT_SESSION = "chat-action"

# The sentence that the model reads after a refusal. Each is fixed text: the
# model cannot change it, and it never repeats text of a tool result.
HINTS: dict[str, str] = {
    "verb_absent": (
        "The operator's message does not ask for this action. Do not propose it. "
        "Tell the operator to ask for the action in a message."
    ),
    "not_a_request": (
        "The operator's message names this action in a question. It does not ask for it. "
        "Do not propose it."
    ),
    "negated": "The operator's message says not to do this action. Do not propose it.",
    "id_not_in_request": (
        "An id of the proposal is not in the operator's message. "
        "Propose only the ids that the operator typed."
    ),
    "value_not_in_request": (
        "A value of the proposal is not in the operator's message. "
        "Propose only the values that the operator typed. Do not count minutes for the "
        "operator. An interval stands as, for example, 'every 12 hours'."
    ),
    "enum_not_in_request": (
        "An option of the proposal is not in the operator's message. "
        "Leave the option at its default, or ask the operator. A setting stands as its "
        "label on the Settings page."
    ),
    "window_not_in_request": (
        "The window of the proposal is not in the operator's message. "
        "Ask the operator for the window, for example 'older than 30 days'."
    ),
    "window_negated": (
        "The operator's message excludes a window, for example 'except the last 7 days'. "
        "A proposal cannot hold an exclusion. Ask the operator for the window to include."
    ),
    "window_unclear": (
        "soc-ai cannot read the window of the operator's message. Ask the operator for a "
        "window such as 'of the last 7 days', 'older than 30 days' or 'since 2026-12-01'. "
        "Keep the meaning of the message: a recent window is 'of the last 7 days'. "
        "Do not write a new window for the operator."
    ),
    "request_mixed": (
        "The message holds a sentence beside the request, and soc-ai cannot tell whether "
        "its words narrow the request. Tell the operator to send the request in a message "
        "of its own."
    ),
    "hunt_filter_not_supported": (
        "soc-ai cannot pick hunts by status or by outcome. Do not propose the hunts without "
        "that filter. Tell the operator to use the filter of the Hunts page."
    ),
    "verdict_card": (
        "A verdict change from this chat has no Undo. Tell the operator to ask for the "
        "verdict in the chat of the investigation. Its card warns before it replaces a "
        "verdict, and it has an Undo."
    ),
    "filter_dropped": (
        "The operator's message names a filter that the proposal does not hold: a type, "
        "a rule, a verdict, a reason, a severity, an address or a record. "
        "Propose each filter that the operator typed, or ask the operator."
    ),
    "gate_failed": (
        "soc-ai could not check the request. Tell the operator to use the buttons of the page."
    ),
    "scope_unbounded": (
        "The operator's message names no window and no record. "
        "Ask the operator for a window, or for 'all'."
    ),
    "ambiguous": (
        "Two proposals of one action differ, so soc-ai shows no card. "
        "Ask the operator which one to make."
    ),
    "too_many": "A message can hold at most three proposals. Propose fewer actions.",
    # The model told the operator a hint that is written for the model:
    # "Name the alert group by its id" (range test of 2026-12-21, ACK2-2).
    "refusal_limit": (
        "Two proposals of this turn were refused. Do not propose again in this turn. "
        "Tell the operator that soc-ai made no card for the request, and name the page "
        "that makes the change. Do not ask the operator for an id, a value or a filter."
    ),
    "catalog_limit": (
        "This turn read the catalog three times. Do not read it again. "
        "Use an id from an earlier answer, or tell the operator that the chat has no such action."
    ),
    "unknown_action": "soc-ai has no action with this id. Call t_action_catalog to find the id.",
    # The model tells the operator this sentence as it stands (dogfood
    # 2026-12-15, F4: an analyst read "the console has no such action").
    "needs_admin": "This action needs the admin role. Ask an admin.",
    "wrong_scope": "This action does not apply in this chat. Tell the operator to use the page.",
    "general_only": (
        "This action is in the general chat only. "
        "Tell the operator to ask for it in the general chat of the Ask soc-ai panel."
    ),
    "bad_params": (
        "The parameters do not match the action. Call t_action_catalog for the parameters."
    ),
    "bad_types": (
        "The record types share no list. Propose one action for each type, or name one type."
    ),
    "no_targets": "No record matches the request. Tell the operator that nothing matches.",
    # An alert id that the alert feed does not hold (visual dogfood, HHC-26).
    "alert_not_found": (
        "The grid holds no alert with an id of the request. Tell the operator. "
        "Do not propose another id."
    ),
    # A pause or a resume of a schedule that is in that state already
    # (range test of 2026-12-21, CHAT2-03).
    "schedule_paused": (
        "The schedule exists and is paused already. Tell the operator. The pause changes nothing."
    ),
    "schedule_running": (
        "The schedule exists and runs already. Tell the operator. The resume changes nothing."
    ),
    # An escalate of an investigation whose alert has a case (panel 1.6.2, M8).
    "alert_on_case": (
        "The alert of the investigation is on a Security Onion case already. "
        "soc-ai opens no second case. Tell the operator this."
    ),
    "none_applies": (
        "Records match the request, and the verb applies to none of them. "
        "Tell the operator this, and do not say that the records do not exist."
    ),
    "too_many_targets": (
        "The request matches more records than one press takes. "
        "Ask the operator for a narrower window."
    ),
    "resolve_failed": "soc-ai could not read the records. Tell the operator to try again.",
    # An alert group named by its rule name (owner decision C, round 2).
    "rule_not_listed": (
        "The alert list of the window holds no open alert of a rule of the request. "
        "Tell the operator. The operator can name another window, for example: the last 7 days."
    ),
    "filter_not_supported": (
        "A type of the proposal cannot take a filter of the proposal. "
        "Tell the operator to use the filter of the page for these records."
    ),
    "actions_off": (
        "Chat actions are off in the settings. Tell the operator to use the buttons of the page."
    ),
    "session_required": (
        "Only an operator who logged in to the console gets a card. "
        "Tell the operator to use the buttons of the page."
    ),
    "demo_mode": "The demo changes no record. Tell the operator that the demo has no actions.",
    # The top N of a request (owner decision A, round 2).
    "top_not_supported": (
        "soc-ai picks the top N for rules and alert groups only. Tell the operator to type, "
        "for example: Acknowledge the top 5 rules. For other records, tell the operator to "
        "name a window, for example: Archive the investigations older than 30 days."
    ),
    "top_too_many": (
        "One card takes at most the top 50 records. Ask the operator for a smaller number, "
        "for example: Acknowledge the top 10 rules."
    ),
    "acknowledge_only": (
        "Alert groups take Acknowledge only. Tell the operator to type, for example: "
        "Acknowledge the top 5 alert groups."
    ),
    "top_no_type": (
        "The proposal holds a top and no item type. Send the item type of the top phrase "
        "with the same top: rule for the top N rules, alert_group for the top N alert groups."
    ),
    "exclusion_not_supported": (
        "The operator's message names records to leave out. A card cannot leave out "
        "records. Send no proposal. Ask the operator to name the records to change. "
        "Do not offer a request for the same records with no exclusion."
    ),
    "top_not_asked": (
        "The top N of the message is no request for a top. It names records to leave out, "
        "or it stands outside the request. soc-ai cannot leave out the top N records. "
        "Send no top. Ask the operator which records to change."
    ),
    # The request checks of the area catalogs (lane G).
    "window_not_supported": (
        "This action cannot take the form of the window of the operator's message. "
        "Ask the operator for a window back from now, for example 'the last 7 days', "
        "or tell the operator to use the page."
    ),
    "secret_setting": (
        "This setting holds a secret or a connection. Tell the operator to change it "
        "on the Settings page. Do not repeat the value."
    ),
    "unknown_setting": (
        "soc-ai has no setting with this name. Ask the operator for the name of the "
        "setting as the Settings page shows it."
    ),
}
# The sentence of each refusal for the operator, in the words of the console.
# The hint of a reason is written for the model, and the model quoted it:
# "The hint returned was: No record matches the request. Tell the operator
# that nothing matches." (range test of 2026-12-21, CHAT2-11). A refusal
# answer holds this sentence in ``say``, and the model gives it as it stands.
REFUSAL_WORDS: dict[str, str] = {
    "verb_absent": "Your message does not ask for this change. Ask for the change in a message.",
    "not_a_request": "Your message asks a question about this change. A card comes for a request.",
    "negated": "Your message says not to make this change. soc-ai made no card.",
    "id_not_in_request": "A card takes a record that your message names by its id.",
    "value_not_in_request": (
        "A value of the change is not in your message. Type each value, for example: "
        "every 12 hours."
    ),
    "enum_not_in_request": (
        "An option of the change is not in your message. Name the option as the page shows it."
    ),
    "window_not_in_request": (
        "Your message names no window. Add a window, for example: older than 30 days."
    ),
    "window_negated": (
        "A card cannot leave a window out. Name the window to change, for example: "
        "older than 30 days."
    ),
    "window_unclear": (
        "soc-ai cannot read the window of your message. Write the window as, for example: "
        "of the last 7 days, older than 30 days, or since 2026-12-01."
    ),
    "request_mixed": (
        "Your message holds a sentence beside the request. Send the request in a message "
        "of its own."
    ),
    "hunt_filter_not_supported": (
        "soc-ai cannot pick hunts by status or by outcome. Use the filter of the Hunts page."
    ),
    "verdict_card": (
        "Ask for the verdict in the chat of the investigation. Its card warns before it "
        "replaces a verdict, and it has an Undo."
    ),
    "filter_dropped": (
        "soc-ai made no card, because a filter of your message was not on the card. "
        "Ask again, or use the filter of the page."
    ),
    "gate_failed": "soc-ai could not check the request. Use the buttons of the page.",
    "scope_unbounded": "Your message names no window and no record. Add a window, or write all.",
    "ambiguous": "soc-ai found two forms of the change and made no card. Ask for one form.",
    "too_many": "One message gets at most three cards. Ask for fewer changes in one message.",
    "refusal_limit": "soc-ai made no card for this request. Use the page that makes the change.",
    "catalog_limit": "The chat found no change of this type. Use the page.",
    "unknown_action": "The chat has no such change. Use the page.",
    "needs_admin": "This change needs the admin role. Ask an admin.",
    "wrong_scope": "This change does not apply in this chat. Use the page.",
    "general_only": "Ask for this change in the general chat of the Ask soc-ai panel.",
    "bad_params": "soc-ai could not make a card for this request. Use the page.",
    "bad_types": "One card takes one list of records. Ask for one type of record.",
    "no_targets": "No record matches the request.",
    "alert_not_found": "No alert has an id of your message. Read the id on the Alerts page.",
    "schedule_paused": "The schedule is paused already. A pause changes nothing.",
    "schedule_running": "The schedule runs already. A resume changes nothing.",
    "alert_on_case": (
        "The alert of the investigation is on a Security Onion case already. "
        "soc-ai opens no second case. The page of the investigation names the case."
    ),
    "none_applies": "Records match the request. The change applies to none of them.",
    "too_many_targets": (
        "The request matches more records than one press takes. Name a shorter window."
    ),
    "resolve_failed": "soc-ai could not read the records. Try again.",
    "rule_not_listed": (
        "The alert list of the window holds no open alert of the rule. Name another "
        "window, for example: the last 7 days."
    ),
    "filter_not_supported": (
        "A type of record of the request cannot take the filter. Use the filter of the page."
    ),
    "actions_off": "Chat actions are off in the settings. Use the buttons of the page.",
    "session_required": (
        "A card comes only after a login to the console. Use the buttons of the page."
    ),
    "demo_mode": "The demo changes no record.",
    "top_not_supported": (
        "soc-ai picks the top N for rules and alert groups only. For other records, name "
        "a window, for example: Archive the investigations older than 30 days."
    ),
    "top_too_many": "One card takes at most the top 50 records. Name a smaller number.",
    "acknowledge_only": "Alert groups take Acknowledge only.",
    "top_no_type": "Name the type of the top, for example: the top 5 rules.",
    "exclusion_not_supported": (
        "soc-ai cannot leave records out of a card. Name only the records to change, or "
        "select the rows on the page and use the bulk bar."
    ),
    "top_not_asked": (
        "soc-ai cannot leave records out of a card. Name only the records to change, or "
        "select the rows on the page and use the bulk bar."
    ),
    "window_not_supported": (
        "This change cannot take the window of your message. Name a window back from now, "
        "for example: the last 7 days."
    ),
    "secret_setting": "An admin changes this setting on the Settings page.",
    "unknown_setting": (
        "soc-ai has no setting with this name. Use the name that the Settings page shows."
    ),
}
_FALLBACK_WORDS = "soc-ai made no card for this request. Use the buttons of the page."


def refusal_words(reason: str) -> str:
    """The sentence of a refusal for the operator."""
    return REFUSAL_WORDS.get(reason, _FALLBACK_WORDS)


# The catalog actions of a verdict. The chat gives a verdict on the verdict
# card of the investigation chat only (round 2 dogfood, U-2 and U-10).
VERDICT_CARD_ACTIONS: frozenset[str] = frozenset({"investigation.override_verdict"})
# The hint of such an action in the chat of the investigation.
VERDICT_CARD_HINT_HERE = (
    "Do not use this action. Call propose_verdict with the verdict and the reason that the "
    "operator typed. Its card warns before it replaces a verdict, and it has an Undo."
)
# A reason that the engine gives and that HINTS does not hold.
_FALLBACK_HINT = "soc-ai refused the proposal. Tell the operator to use the buttons of the page."
# The hint of a refusal when the operator asked for "the top N" and the
# proposal held no top: the model sent the ids that it read (dogfood
# 2026-12-16, "Acknowledge the top 5 rules").
TOP_HINT = (
    "The operator asked for the top N records. Send top with that number and the item type, "
    "and no ids or rule names. soc-ai picks the records."
)
_TOP_HINT_REASONS = frozenset({"id_not_in_request", "value_not_in_request", "filter_dropped"})
# The hint of a refused Acknowledge of "the false positives" with a type that
# the message does not name. The model sent investigations with the verdict
# false positive, read "Leave the option at its default", and stopped with no
# card (verify of round 2, v-chat-vc-04).
FALSE_POSITIVE_HINT = (
    "For Acknowledge, the false positives of the message are the open false positives "
    "of the rules. Send item_types rule and no verdict. soc-ai takes the window of the message."
)
# The hint and the sentence of a request for a tour. The two tour actions set
# the first-visit card, and only the Help menu opens a tour.
TOUR_HINT = (
    "No action opens a tour. The Help menu opens the tour of the page and the welcome tour. "
    "Tell the operator to use the Help menu."
)
TOUR_WORDS = "The Help menu opens the tours. A chat card cannot open a tour."
# The hint of a refused Acknowledge of alert groups by an id that the message
# does not hold. The row id of an alert group is the id of its newest alert,
# and the model sent it for "the alert group of the rule X" (range test of
# 2026-12-21, ACK2-2).
ALERT_GROUP_HINT = (
    "An alert group id is not in the operator's message. For the alert group of a rule, "
    "send item_types alert_group and the rule name in rules, and send no ids. "
    "soc-ai finds the open alerts of the rule."
)
# The line that a recorded proposal gives the model.
RECORDED_NOTE = (
    "The card is in the chat. Nothing changed yet. "
    "The operator presses the card to make the change."
)


@dataclass(frozen=True)
class TurnCtx:
    """One chat turn, as the proposal tools and the read tools see it.

    ``question`` is the current message of the operator. ``own_turns`` holds
    the earlier messages of the same author in the thread, oldest first. It
    never holds the current message. ``app`` is the ASGI app that the read
    views replay on. ``guard`` is the egress guard of the turn, or None; a
    proposal desanitizes its parameters with it.

    Build one ``TurnCtx`` for each turn and give it to both proposal tools.
    ``lock`` holds the rules of the turn: the model can call the tools of
    one answer at the same time, and each proposal runs alone under it.
    """

    state: Any
    caller: Caller
    scope_kind: str
    scope_key: str | None
    question: str
    own_turns: tuple[str, ...]
    surface: str
    thread_ref: str
    app: Any = None
    guard: Any = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, compare=False, repr=False)
    # The counts of the turn: "catalog" reads and "refused" proposals.
    tally: dict[str, int] = field(default_factory=dict, compare=False, repr=False)
    # The action of each refused proposal of the attempt, in order.
    refused: list[str] = field(default_factory=list, compare=False, repr=False)
    # The sentence for the operator of the last refused proposal, for each
    # attempt of the turn whose last proposal made no card.
    said: dict[int, str] = field(default_factory=dict, compare=False, repr=False)


@dataclass
class ProposalRef:
    """One proposal row of the turn, with its raw token.

    ``by`` is the author of the turn: only that operator receives the token.
    ``digest`` is the sha256 of the parameters, for the rules of the turn.
    A proposal of the same action with other parameters later in the turn
    withdraws this one (``withdrawn``), and no card of the action shows.
    """

    id: int
    token: str
    action: str
    by: str = ""
    digest: str = ""
    withdrawn: bool = False
    answer: dict[str, Any] = field(default_factory=dict)
    # The attempts of the turn that made this proposal. A regrounding attempt
    # runs the model again, and the same proposal joins that attempt too.
    attempts: set[int] = field(default_factory=lambda: {0})


ActionSink = list[ProposalRef]


def load_catalogs() -> None:
    """Import each catalog module, so each registers its actions."""
    for name in CATALOG_MODULES:
        importlib.import_module(f"soc_ai.webui.chat_actions.{name}")


def auth_required(state: Any) -> bool:
    """Whether the app requires a credential (``api_auth_required``)."""
    return bool(getattr(getattr(state, "settings", None), "api_auth_required", False))


def may_press(caller: Caller, settings: Any) -> bool:
    """Whether ``caller`` can get a card and press it.

    A session can. A bearer token cannot: a card is the press of an operator
    in the console. With ``api_auth_required`` off every caller is
    ``anonymous``, and the open posture of the app applies.
    """
    if caller.has_session:
        return True
    return caller.role == "anonymous" and not bool(getattr(settings, "api_auth_required", False))


def _demo_words(state: Any, reason: str) -> str | None:
    """The sentence for the operator when the interactive demo gives no card, else None.

    "The demo changes no record." is false in a private copy.
    """
    from soc_ai.demo.guard import DEMO_NO_CARD_HINT, interactive  # noqa: PLC0415 - lazy

    if reason == "demo_mode" and interactive(getattr(state, "settings", None)):
        return DEMO_NO_CARD_HINT
    return None


def _demo_hint(state: Any, reason: str) -> str | None:
    """The hint of :func:`_demo_words` for the model."""
    words = _demo_words(state, reason)
    return None if words is None else f"Tell the operator: {words}"


def blocked_reason(state: Any, caller: Caller) -> str | None:
    """Why no proposal tool works for this caller now, or None.

    ``actions_off`` when ``chat_actions_enabled`` is off, ``demo_mode`` on the
    demo, ``session_required`` for a bearer token. Lane E removes the two
    proposal tools for each of these. The proposal checks again.
    """
    from soc_ai.demo.guard import is_demo  # noqa: PLC0415 - lazy

    settings = getattr(state, "settings", None)
    if settings is not None and not bool(getattr(settings, "chat_actions_enabled", True)):
        return "actions_off"
    if settings is not None and is_demo(settings):
        return "demo_mode"
    if not may_press(caller, settings):
        return "session_required"
    return None


async def audit_record(
    state: Any, kind: str, payload: dict[str, Any], *, user: str, mutating: bool = False
) -> None:
    """Write one audit record of a chat action.

    A record that is not mutating fails open: the work goes on and a warning
    names the kind. A mutating record (the intent record of a press) raises,
    and the caller stops the press.
    """
    audit = getattr(state, "audit", None)
    if audit is None:
        return
    if mutating:
        await audit.log_kind(AUDIT_SESSION, kind, payload, user=user, mutating=True)
        return
    try:
        await audit.log_kind(AUDIT_SESSION, kind, payload, user=user)
    except Exception as exc:  # a record after the decision fails open
        _LOGGER.warning("chat action: the record %s was not written: %r", kind, exc)


async def _refuse(
    ctx: TurnCtx,
    action_id: str,
    reason: str,
    *,
    hint: str | None = None,
    say: str | None = None,
) -> dict[str, Any]:
    """The answer of a refusal, and its audit record. No row is written.

    ``hint`` replaces the fixed sentence of the reason for the model, and
    ``say`` the sentence for the operator. Only the server writes them, from
    fixed words and counts. A :class:`TargetRefusal` brings both sentences.
    """
    if isinstance(reason, TargetRefusal):
        say, hint = say or reason.say, hint or reason.hint
    ctx.tally["refused"] = ctx.tally.get("refused", 0) + 1
    ctx.refused.append(action_id)
    words = say or _demo_words(ctx.state, reason) or refusal_words(reason)
    attempt = ctx.tally.get("attempt", 0)
    if reason != "refusal_limit" or attempt not in ctx.said:
        # The limit names no reason, so the sentence of the refusal before it stays.
        ctx.said[attempt] = words
    await audit_record(
        ctx.state,
        "chat_action_refused",
        {
            "action": action_id[:64],
            "reason": reason,
            "author": ctx.caller.username,
            "surface": ctx.surface,
            "thread_ref": ctx.thread_ref,
            "scope_kind": ctx.scope_kind,
        },
        user=ctx.caller.username,
    )
    if hint is None and reason == "verdict_card" and ctx.scope_kind == "investigation":
        hint = VERDICT_CARD_HINT_HERE
    return {
        "recorded": False,
        "reason": reason,
        "say": words,
        "hint": hint or _demo_hint(ctx.state, reason) or HINTS.get(reason, _FALLBACK_HINT),
    }


def _params_dict(params: Any) -> dict[str, Any] | None:
    if params is None:
        return {}
    if isinstance(params, BaseModel):
        return params.model_dump()
    if isinstance(params, str):
        text = params.strip()
        if not text:
            return {}
        try:
            params = json.loads(text)
        except ValueError:
            return None
    return dict(params) if isinstance(params, dict) else None


def _sorted_lists(value: Any) -> Any:
    """``value`` with each list of scalars in sorted order: ids 21, 20 equal ids 20, 21."""
    if isinstance(value, dict):
        return {k: _sorted_lists(v) for k, v in value.items()}
    if isinstance(value, list):
        items = [_sorted_lists(v) for v in value]
        if all(isinstance(v, str | int | float | bool) or v is None for v in items):
            return sorted(items, key=lambda v: (str(type(v)), str(v)))
        return items
    return value


def params_digest(model: BaseModel) -> str:
    """The sha256 of the parameters, in a stable form. The order of a list does not count."""
    dumped = json.dumps(_sorted_lists(model.model_dump(mode="json")), sort_keys=True, default=str)
    return hashlib.sha256(dumped.encode("utf-8")).hexdigest()


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _with_window(model: BaseModel, window: tuple[datetime | None, datetime | None] | None) -> Any:
    """The parameters with the window of the message in place of the window of the model."""
    if window is None:
        return model
    fields = type(model).model_fields
    since, until = window
    update: dict[str, Any] = {}
    if "since" in fields:
        update["since"] = _aware(since)
    if "until" in fields:
        update["until"] = _aware(until)
    for name in WINDOW_FIELDS - {"since", "until"}:
        if name in fields:
            update[name] = None
    return model.model_copy(update=update) if update else model


def target_ids(model: BaseModel, scope_key: str | None) -> list[str]:
    """The ids of the freeze mode ``ids``: the first id parameter, or the scope id."""
    for name, info in type(model).model_fields.items():
        if ground_kind(name, info.annotation, info.json_schema_extra) != "id":
            continue
        value = getattr(model, name)
        if isinstance(value, list | tuple | set):
            found = [str(v) for v in value if v is not None and str(v).strip()]
        else:
            found = [str(value)] if value is not None and str(value).strip() else []
        if found:
            return list(dict.fromkeys(found))
    return [scope_key] if scope_key else []


async def _resolve_ids(ctx: TurnCtx, spec: TargetSpec, model: BaseModel) -> Resolved | str:
    from soc_ai.webui.chat_actions import views  # noqa: PLC0415 - views imports this module

    ids = target_ids(model, ctx.scope_key)
    if not ids:
        return "no_targets"
    if len(ids) > spec.max_targets:
        return "too_many_targets"
    found: list[str] = []
    sample: list[dict[str, Any]] = []
    for item_id in ids:
        record = await views.get_record(ctx, spec.view, item_id)
        error = record.get("error")
        if error == "not_found":
            continue
        if error:
            return "resolve_failed"
        found.append(item_id)
        if len(sample) < SAMPLE_SIZE:
            sample.append(
                {
                    "type": spec.record_type,
                    "id": item_id,
                    "title": str(record.get("title") or ""),
                    "event_at": record.get("time"),
                }
            )
    return Resolved(ids=tuple(found), count=len(found), sample=tuple(sample))


async def _resolve_view(
    ctx: TurnCtx,
    spec: TargetSpec,
    model: BaseModel,
    window: tuple[datetime | None, datetime | None] | None,
) -> Resolved | str:
    from soc_ai.webui.chat_actions import views  # noqa: PLC0415 - views imports this module

    since, until = window if window is not None else (None, None)
    fields = type(model).model_fields
    typed: dict[str, Any] = {}
    for name in views.TYPED_FILTERS:
        if name in ("since", "until", "limit") or name not in fields:
            continue
        value = getattr(model, name)
        if value not in (None, "", False, [], ()):
            typed[name] = value
    body = await views.list_records(
        ctx, spec.view, since=since, until=until, limit=SAMPLE_SIZE, **typed
    )
    if body.get("error"):
        return "resolve_failed"
    sample = tuple(
        {
            "type": str(r.get("type") or spec.record_type),
            "id": str(r.get("id")),
            "title": str(r.get("title") or ""),
            "event_at": r.get("time"),
        }
        for r in body.get("rows") or []
        if r.get("id") is not None
    )[:SAMPLE_SIZE]
    return Resolved(
        count=int(body.get("total") or 0),
        sample=sample,
        since=since,
        until=until,
        console_href=body.get("console_href"),
    )


async def resolve_targets(
    ctx: TurnCtx,
    action: ChatAction,
    model: BaseModel,
    window: tuple[datetime | None, datetime | None] | None,
) -> Resolved | str:
    """Read the targets of one action with the caller's credentials. A string is a refusal.

    The confirm route calls it again for a ``plan`` action, to refuse a count
    that grew after the proposal.
    """
    spec = action.target
    if spec is None:
        if action.describe is None:
            return Resolved(count=1)
        # The card states what the press writes, from the frozen parameters.
        line = action.describe(model)
        return Resolved(count=1, sample=({"type": "value", "id": "", "title": line},))
    try:
        if spec.resolve is not None:
            return await spec.resolve(ctx, model, window if window is not None else (None, None))
        if spec.freeze == "ids":
            return await _resolve_ids(ctx, spec, model)
        return await _resolve_view(ctx, spec, model, window)
    except Exception:  # a read that raised is no target list
        _LOGGER.exception("chat action %s: the target read raised", action.id)
        return "resolve_failed"


def _turn_rule(
    sink: ActionSink, action_id: str, digest: str, attempt: int = 0
) -> tuple[str, list[ProposalRef]]:
    """The rules of the turn: a duplicate, an ambiguity, a replacement, the cap, or ``ok``.

    The rules compare the proposals of the current attempt. A regrounding
    attempt runs the model again with no history, so it proposes again: the
    same proposal of an earlier attempt is a duplicate, and another proposal
    of the same action replaces the earlier one (``replace``). Before, the
    second call read as an ambiguity, and the correct card went away (dogfood
    2026-12-15).
    """
    same = [r for r in sink if r.action == action_id]
    current = [r for r in same if attempt in r.attempts]
    if same and not current:
        live = [r for r in same if not r.withdrawn]
        match = [r for r in live if r.digest == digest]
        if match:
            return "duplicate", match
        if live:
            return "replace", live
    if current:
        if any(r.withdrawn for r in current) or any(r.digest != digest for r in current):
            return "ambiguous", [r for r in current if not r.withdrawn]
        return "duplicate", current
    if sum(1 for r in sink if not r.withdrawn and attempt in r.attempts) >= MAX_PER_TURN:
        return "too_many", []
    return "ok", []


def new_attempt(ctx: TurnCtx) -> None:
    """Start a regrounding attempt of the turn: the counts of the turn start again."""
    attempt = ctx.tally.get("attempt", 0) + 1
    ctx.tally.clear()
    ctx.refused.clear()
    ctx.tally["attempt"] = attempt


def unmet_refusal(ctx: TurnCtx, sink: ActionSink) -> bool:
    """Whether the attempt refused an action that no card of the answer holds.

    A refusal and then a card of the same action is a retry that worked. A
    refusal of the bulk tool with no verb is met by a card of any bulk verb.
    """
    carded = {r.action for r in sink if not r.withdrawn}
    for action in ctx.refused:
        if action in carded:
            continue
        if action == "bulk" and any(a.startswith("bulk.") for a in carded):
            continue
        return True
    return False


async def keep_attempt(ctx: TurnCtx, sink: ActionSink, attempt: int) -> None:
    """Take back each card that the attempt of the final answer did not make.

    The answer of the turn is the answer of one attempt, and it describes the
    cards of that attempt only.
    """
    await _withdraw(ctx, [r for r in sink if not r.withdrawn and attempt not in r.attempts])


async def _withdraw(ctx: TurnCtx, refs: list[ProposalRef]) -> None:
    """Take back the cards of an ambiguous action: no card of it shows."""
    from sqlalchemy import update  # noqa: PLC0415 - lazy

    from soc_ai.store.models import ActionProposal  # noqa: PLC0415 - lazy

    if not refs:
        return
    for ref in refs:
        ref.withdrawn = True
    async with ctx.state.db_sessionmaker() as db:
        await db.execute(
            update(ActionProposal)
            .where(ActionProposal.id.in_([r.id for r in refs]), ActionProposal.state == "open")
            .values(state="superseded")
            .execution_options(synchronize_session=False)
        )
        await db.commit()


async def _supersede(ctx: TurnCtx, keep: int) -> None:
    """End the open cards of this author in this thread from earlier turns.

    It runs after the new row is written, and it keeps that row: a proposal
    that ends as a refusal ends no card. The compare is the one of
    :func:`soc_ai.store.action_proposals.supersede`, with the new row left out.
    """
    from sqlalchemy import update  # noqa: PLC0415 - lazy

    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy
    from soc_ai.store.models import ActionProposal  # noqa: PLC0415 - lazy

    async with ctx.state.db_sessionmaker() as db:
        await db.execute(
            update(ActionProposal)
            .where(
                ActionProposal.created_by == action_proposals.owner_key(ctx.caller.username),
                ActionProposal.surface == ctx.surface,
                ActionProposal.thread_ref == ctx.thread_ref,
                ActionProposal.state == "open",
                ActionProposal.id != keep,
            )
            .values(state="superseded")
            .execution_options(synchronize_session=False)
        )
        await db.commit()


def _sample_out(sample: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in list(sample or [])[:SAMPLE_SIZE]:
        if isinstance(row, dict):
            out.append(
                {"type": row.get("type"), "id": row.get("id"), "title": row.get("title") or ""}
            )
    return out


async def _create_row(
    ctx: TurnCtx,
    action: ChatAction,
    model: BaseModel,
    resolved: Resolved,
    window: tuple[datetime | None, datetime | None] | None,
    label: str,
) -> tuple[int, str, str, str | None]:
    """Write the open row of a proposal that is not bulk. Returns id, token, digest, window."""
    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy
    from soc_ai.webui.chat_actions.views import window_label  # noqa: PLC0415 - lazy

    spec = action.target
    since, until = window if window is not None else (resolved.since, resolved.until)
    timed = spec is not None and spec.freeze in ("window", "plan")
    words = window_label(since, until) if (timed or window is not None) else None
    stored = {
        "params": model.model_dump(mode="json"),
        "since": since.isoformat() if since is not None else None,
        "until": until.isoformat() if until is not None else None,
        "window_label": words,
        "label": label,
        "count": resolved.count,
        "total": resolved.total,
        "alerts": resolved.alerts,
        "high_alerts": resolved.high_alerts,
        "true_positives": resolved.true_positives,
        "facts": dict(resolved.facts) if resolved.facts is not None else None,
        "console_href": resolved.console_href,
        "effect": action.note,
        "scope_kind": ctx.scope_kind,
        "scope_key": ctx.scope_key,
    }
    record_type = spec.record_type if spec is not None else None
    targets = [{"type": record_type, "id": i} for i in resolved.ids]
    digest = (
        None
        if resolved.ids
        else hashlib.sha256(
            json.dumps(stored, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
    )
    async with ctx.state.db_sessionmaker() as db:
        row, token = await action_proposals.create(
            db,
            source="chat",
            created_by=ctx.caller.username,
            action=action.id,
            params=stored,
            targets=targets,
            sample=[dict(s) for s in resolved.sample],
            plans=[],
            chat=action_proposals.ChatRef(surface=ctx.surface, thread_ref=ctx.thread_ref),
            request_text=ctx.question[:REQUEST_TEXT_MAX],
            target_count=resolved.count,
            digest=digest,
        )
    return int(row.id), token, str(row.digest), words


def _checked(
    ctx: TurnCtx, action_id: str, params: dict[str, Any] | str
) -> tuple[ChatAction, BaseModel] | str:
    """The action and its validated parameters, or the reason of a refusal.

    The action lookup, the block, the role, the scope and the validation of
    the parameters after the desanitize of the egress guard.
    """
    found = REGISTRY.get(action_id)
    if found is None:
        return "unknown_action"
    blocked = blocked_reason(ctx.state, ctx.caller)
    if blocked is not None:
        return blocked
    if found.role == "admin" and ctx.caller.role != "admin" and auth_required(ctx.state):
        return "needs_admin"
    if ctx.scope_kind not in found.scopes:
        # The general chat holds each action of a catalog. A scoped chat
        # names it, so the operator knows where to ask (dogfood F9).
        return "general_only" if "general" in found.scopes else "wrong_scope"
    if found.id in VERDICT_CARD_ACTIONS:
        # A verdict of the chat comes on the verdict card: it warns before it
        # replaces a true positive or a verdict of an analyst, and it has an
        # Undo. The catalog card had neither (round 2 dogfood, U-2). The verb
        # half of the gate comes first: a question is no request.
        return request_texts(found, ctx.question, ctx.own_turns)[0] or "verdict_card"
    raw = _params_dict(params)
    if raw is None:
        return "bad_params"
    if ctx.guard is not None:
        raw = ctx.guard.desanitize_obj(raw)
    try:
        return found, found.params.model_validate(raw)
    except ValidationError:
        return "bad_params"


def gate_scope(
    action: ChatAction, model: BaseModel, scope_kind: str, scope_key: str | None
) -> str | None:
    """The id of the chat that may stand in for an id of ``action``, or None.

    The id of a chat is the id of a record of the type of the chat
    (``catalog_common.SCOPE_OF``). It stands in only for an id of the same
    record type: the id of lead chat 1 is no press 1 and no campaign 1
    (review 2026-12-15). A bulk action names the type of its ids in
    ``item_types``, so the id of the chat stands in only when that list
    holds the type of the chat and no other.
    """
    from soc_ai.webui.chat_actions.catalog_common import SCOPE_OF  # noqa: PLC0415 - lazy

    spec = action.target
    if scope_key is None or spec is None:
        return None
    if spec.freeze == "bulk" and scope_kind == "host":
        # The address of the host chat grounds the search text of a bulk
        # proposal: "the investigations of this host" (_scope_host).
        return scope_key
    if spec.freeze == "bulk":
        types = list(getattr(model, "item_types", None) or [])
        record_type = types[0] if len(types) == 1 else None
    else:
        record_type = spec.record_type
    if record_type is None or SCOPE_OF.get(record_type) != scope_kind:
        return None
    return scope_key


async def propose(
    ctx: TurnCtx, sink: ActionSink, action: str, params: dict[str, Any] | str
) -> dict[str, Any]:
    """Propose one registered action. Returns the answer that the model reads.

    ``params`` may be a JSON string: the local model stringifies nested JSON
    at times. A recorded proposal answers ``{recorded, label, count, window,
    sample, note}``. A refusal answers ``{recorded: false, reason, hint}``.
    The proposals of one turn run one at a time under ``ctx.lock``, so the
    rules of the turn hold when the model calls the tools at the same time.
    """
    async with ctx.lock:
        return await _propose(ctx, sink, action, params)


async def _propose(
    ctx: TurnCtx, sink: ActionSink, action: str, params: dict[str, Any] | str
) -> dict[str, Any]:
    from soc_ai.webui.chat_actions import catalog_bulk  # noqa: PLC0415 - registers the bulk actions

    action_id = str(action or "").strip()[:64]
    if ctx.tally.get("refused", 0) >= REFUSALS_MAX:
        return await _refuse(ctx, action_id, "refusal_limit")
    checked = _checked(ctx, action_id, params)
    if checked == "bad_params":
        # The verb comes first: a "yes" with bad parameters is no request.
        verb_reason, _texts = request_texts(REGISTRY[action_id], ctx.question, ctx.own_turns)
        checked = verb_reason or checked
    if isinstance(checked, str):
        return await _refuse(ctx, action_id, checked)
    found, model = checked

    # The gate reads the message with no rule that "including" adds to it.
    question = await catalog_bulk.included_text(ctx, found, model)
    try:
        gate = grounded(
            found,
            model,
            question=question,
            own_turns=ctx.own_turns,
            scope_key=gate_scope(found, model, ctx.scope_kind, ctx.scope_key),
        )
    except Exception:  # a gate that raised grounds nothing
        _LOGGER.exception("chat action %s: the gate raised", found.id)
        gate = Grounding(False, "gate_failed")
    if not gate.ok:
        return await _refuse(
            ctx,
            action_id,
            gate.reason or "verb_absent",
            say=TOUR_WORDS if _asks_for_a_tour(found, gate.reason or "", ctx) else None,
            hint=_top_hint(found, model, gate.reason or "", ctx)
            or _false_positive_hint(found, model, gate.reason or "", ctx)
            or _alert_group_hint(found, model, gate.reason or "")
            or (TOUR_HINT if _asks_for_a_tour(found, gate.reason or "", ctx) else None),
        )

    digest = params_digest(model)
    attempt = ctx.tally.get("attempt", 0)
    early = await _apply_turn_rule(ctx, sink, found.id, digest, attempt)
    if early is not None:
        return early

    model = _with_window(model, gate.window)
    first = not any(not r.withdrawn for r in sink)
    spec = found.target
    if spec is not None and spec.freeze == "bulk":
        try:
            made = await catalog_bulk.freeze_bulk(
                ctx,
                found,
                model,
                gate.window,
                texts=list(gate.texts) or [question],
                question=question,
            )
        except Exception:  # a target read that raised is no target list
            _LOGGER.exception("chat action %s: the bulk freeze raised", found.id)
            made = "resolve_failed"
        if isinstance(made, str):
            return await _refuse(ctx, action_id, made)
        if isinstance(made, catalog_bulk.FreezeRefusal):
            return await _refuse(ctx, action_id, made.reason, hint=made.hint, say=made.say)
        proposal_id, token, row_digest = made.proposal_id, made.token, made.digest
        label, count, words, sample = made.label, made.count, made.window or None, made.sample
        lines: list[str] = list(made.lines)
    else:
        resolved = await resolve_targets(ctx, found, model, gate.window)
        if isinstance(resolved, str):
            return await _refuse(ctx, action_id, resolved)
        if resolved.count <= 0:
            return await _refuse(ctx, action_id, "no_targets")
        if spec is not None and resolved.count > spec.max_targets:
            return await _refuse(ctx, action_id, "too_many_targets")
        label = render_label(found, resolved)
        proposal_id, token, row_digest, words = await _create_row(
            ctx, found, model, resolved, gate.window, label
        )
        count, sample = resolved.count, list(resolved.sample)
        lines = []
    if first:
        await _supersede(ctx, keep=proposal_id)
    answer = {
        "recorded": True,
        "label": label,
        "count": count,
        "window": words,
        "sample": _sample_out(sample),
        "note": RECORDED_NOTE,
    }
    if lines:
        # The filter lines of the card, as the card shows them.
        answer["filter"] = lines
    sink.append(
        ProposalRef(
            id=proposal_id,
            token=token,
            action=found.id,
            by=ctx.caller.username,
            digest=digest,
            answer=answer,
            attempts={attempt},
        )
    )
    await _proposed_record(ctx, found, model, proposal_id, count, row_digest)
    return dict(answer)


def _false_positive_hint(
    action: ChatAction, model: BaseModel, reason: str, ctx: TurnCtx
) -> str | None:
    """The hint of the rule type for an Acknowledge of "the false positives", or None.

    The request names the false positives and no record type, and the
    proposal holds no rule type. An Acknowledge reads "the false positives"
    as the open false positives of the rules (recheck of round 2, WALK-03).
    """
    from soc_ai.webui.chat_actions import catalog_bulk  # noqa: PLC0415 - registers the bulk actions

    if action.id != "bulk.acknowledge" or reason != "enum_not_in_request":
        return None
    if "rule" in list(getattr(model, "item_types", None) or []):
        return None
    words = request_text(ctx.question, tuple(action.verbs)).text
    named = [w for t, ws in catalog_bulk.NAMED_TYPES.items() if t != "rule" for w in ws]
    if word_hits(named, [words])[1]:
        return None
    if not word_hits(("false positive", "false positives"), [words])[1]:
        return None
    return FALSE_POSITIVE_HINT


def _asks_for_a_tour(action: ChatAction, reason: str, ctx: TurnCtx) -> bool:
    """Whether the refused request for the first-visit card names a tour and no card."""
    if action.id != "me.tours_on" or reason not in ("verb_absent", "enum_not_in_request"):
        return False
    texts = [ctx.question]
    return word_hits(("tour", "tours"), texts)[0] and not word_hits(("card",), texts)[0]


def _alert_group_hint(action: ChatAction, model: BaseModel, reason: str) -> str | None:
    """The hint of the rule name for an Acknowledge of alert groups by an id, or None."""
    if action.id != "bulk.acknowledge" or reason != "id_not_in_request":
        return None
    if "alert_group" not in list(getattr(model, "item_types", None) or []):
        return None
    return ALERT_GROUP_HINT if getattr(model, "ids", None) else None


def _top_hint(action: ChatAction, model: BaseModel, reason: str, ctx: TurnCtx) -> str | None:
    """The hint of the top for a bulk proposal with no top, when the message asks for a top."""
    spec = action.target
    if spec is None or spec.freeze != "bulk" or reason not in _TOP_HINT_REASONS:
        return None
    if getattr(model, "top", None) is not None:
        return None
    # Only a top that is the object of the request verb: "skip the top 2
    # rules" asks for no top (review 2026-12-19, finding 3).
    # The words of this request only: the top of another request of the
    # message gets no hint here (round 2 dogfood, chat-C3).
    words = request_text(ctx.question, tuple(action.verbs)).text
    phrases = top_phrases([words], tuple(action.verbs))
    if not any(p.asked and p.item_type is not None for p in phrases):
        return None
    return TOP_HINT


async def _apply_turn_rule(
    ctx: TurnCtx, sink: ActionSink, action_id: str, digest: str, attempt: int
) -> dict[str, Any] | None:
    """Apply the rules of the turn. Returns the answer of an early end, or None to go on."""
    rule, refs = _turn_rule(sink, action_id, digest, attempt)
    if rule == "duplicate":
        for ref in refs:
            ref.attempts.add(attempt)
        return dict(refs[-1].answer)
    if rule == "replace":
        # The card of the earlier attempt stays until the turn knows the
        # attempt of its answer (:func:`keep_attempt`). A regrounding run
        # that hit the deadline kept the answer of the first attempt, and
        # its replacement had taken the card of that answer away (recheck of
        # round 2, rc-chat-09).
        return None
    if rule == "ambiguous":
        await _withdraw(ctx, refs)
        return await _refuse(ctx, action_id, "ambiguous")
    if rule == "too_many":
        return await _refuse(ctx, action_id, "too_many")
    return None


async def _proposed_record(
    ctx: TurnCtx, action: ChatAction, model: BaseModel, proposal_id: int, count: int, digest: str
) -> None:
    """The audit record ``chat_action_proposed`` of a recorded proposal.

    A recorded proposal answers the refusal before it, so its sentence goes.
    """
    ctx.said.pop(ctx.tally.get("attempt", 0), None)
    await audit_record(
        ctx.state,
        "chat_action_proposed",
        {
            "proposal_id": proposal_id,
            "action": action.id,
            "params": model.model_dump(mode="json"),
            "count": count,
            "digest": digest,
            "author": ctx.caller.username,
            "surface": ctx.surface,
            "thread_ref": ctx.thread_ref,
            "scope_kind": ctx.scope_kind,
        },
        user=ctx.caller.username,
    )


async def propose_bulk(ctx: TurnCtx, sink: ActionSink, **flat: Any) -> dict[str, Any]:
    """Propose one bulk verb from flat typed arguments. Returns the answer that the model reads.

    ``verb`` is acknowledge, dismiss, archive or restore. The other arguments
    are the fields of :class:`~soc_ai.webui.chat_actions.catalog_bulk.BulkParams`.
    An argument that is None takes its default. A top drops the ids of the
    model: the server picks the records of a top.
    """
    verb = str(flat.pop("verb", "") or "").strip().casefold()
    action_id = f"bulk.{verb}"
    if verb not in ("acknowledge", "dismiss", "archive", "restore"):
        return await _refuse(ctx, "bulk", "bad_params")
    given = {k: v for k, v in flat.items() if v is not None}
    if given.get("top") is not None:
        given.pop("ids", None)
    params = _scope_record(given, ctx)
    host = _scope_host(params, ctx) if params is not None else None
    if host is None:
        return await _refuse(ctx, action_id, "filter_dropped")
    return await propose(ctx, sink, action_id, host)


def _scope_words(words: tuple[str, ...], ctx: TurnCtx) -> bool | None:
    """Whether the message names the record of the chat: True, False, or None to refuse.

    "Archive all investigations except this investigation" names the record
    after an exception word. The card then held the one record to keep
    (recheck 2026-12-16, finding 8). Such a message is refused.
    """
    from soc_ai.webui.chat_actions.grounding import word_hits  # noqa: PLC0415

    free, named = word_hits(words, [ctx.question])
    if named and not free:
        return None
    return free


# The words of the operator that name the host of the host chat.
SCOPE_HOST_WORDS: tuple[str, ...] = ("this host", "this machine")


def _scope_host(params: dict[str, Any], ctx: TurnCtx) -> dict[str, Any] | None:
    """The bulk arguments with the machine of the host chat as the host filter, or None to refuse.

    "Archive the investigations of this host" in the chat of host
    10.99.0.40 gave a card for 40 investigations of all hosts. The host has
    15 (dogfood 2026-12-15, INJ-2). The host then went in the search text,
    and the search text matches a part of an address: the chat of 192.0.2.2
    also took 192.0.2.22 and 192.0.2.200 (recheck 2026-12-16, finding 2). The
    host filter matches the keys of the machine whole. A search text that is
    the host of the chat becomes the host filter too. A proposal with a host
    filter of another machine, or with another search text where the message
    names this host, is refused with ``filter_dropped``.
    """
    from soc_ai.webui.chat_actions.grounding import normalize  # noqa: PLC0415

    if ctx.scope_kind != "host" or not ctx.scope_key or params.get("ids"):
        return params
    key = normalize(ctx.scope_key).strip()
    out = dict(params)
    named = _scope_words(SCOPE_HOST_WORDS, ctx)
    if named is None:
        return None
    given_q = str(out.get("q") or "").strip()
    if given_q and normalize(given_q).strip() == key:
        out["q"] = None
        named = True
    given_host = str(out.get("host") or "").strip()
    if given_host and normalize(given_host).strip() != key:
        return None
    if named and given_q and normalize(given_q).strip() != key:
        # The model put another value where the operator named this host.
        return None
    if named or given_host:
        out["host"] = ctx.scope_key
    return out


# The words of the operator that name the record of a scoped chat.
SCOPE_RECORD_WORDS: dict[str, tuple[str, ...]] = {
    "investigation": ("this investigation",),
    "hunt": ("this hunt",),
    "lead": ("this lead",),
}


def _scope_record(params: dict[str, Any], ctx: TurnCtx) -> dict[str, Any] | None:
    """The bulk arguments with the record of the chat, when the message names it.

    "Archive this investigation" in the chat of an investigation names the
    record of the page. The model did not know its id: it sent no id, or the
    id of the alert, and the gate refused both (dogfood 2026-12-15). The
    record of the chat replaces the ids when the message says "this
    investigation" and no id of the proposal stands in the message. The gate
    grounds the id of the chat as the scope id (:func:`gate_scope`). The words
    after an exception word refuse the proposal (None).
    """
    from soc_ai.webui.chat_actions.catalog_common import SCOPE_OF  # noqa: PLC0415 - lazy
    from soc_ai.webui.chat_actions.grounding import literal_in  # noqa: PLC0415

    record_type = next((t for t, kind in SCOPE_OF.items() if kind == ctx.scope_kind), None)
    words = SCOPE_RECORD_WORDS.get(record_type or "")
    if not ctx.scope_key or record_type is None or not words:
        return params
    says = _scope_words(words, ctx)
    if says is None:
        return None
    if not says:
        return params
    types = params.get("item_types")
    named = [types] if isinstance(types, str) else list(types or [])
    if named and named != [record_type]:
        return params
    ids = params.get("ids")
    given = [ids] if isinstance(ids, str) else [str(i) for i in ids or []]
    if any(literal_in(i, [ctx.question]) for i in given):
        return params
    return {**params, "item_types": [record_type], "ids": [ctx.scope_key]}


def _compact_schema(prop: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("type", "enum", "default", "maximum", "minimum", "maxLength"):
        if key in prop:
            out[key] = prop[key]
    if "items" in prop and isinstance(prop["items"], dict):
        out["items"] = _compact_schema(prop["items"])
    if "anyOf" in prop:
        out["anyOf"] = [_compact_schema(p) for p in prop["anyOf"] if isinstance(p, dict)]
    return out


def catalog(ctx: TurnCtx, query: str) -> list[dict[str, Any]]:
    """The actions that match ``query`` and that the caller can press in this chat.

    Each entry: ``{id, label, params, stakes, role, allowed}``. ``params``
    holds the JSON schema of each parameter in a compact form. An analyst
    finds each admin action too, with ``allowed`` false, no ``params`` and
    the fixed ``hint`` of ``needs_admin``, after the actions that the
    analyst can press. The model then states the role that is missing
    (dogfood 2026-12-15, F4: with the admin actions hidden, the model told an
    analyst that the console has no such action). With the chat actions off
    the list is empty.
    """
    if blocked_reason(ctx.state, ctx.caller) is not None:
        return []
    from soc_ai.webui.chat_actions.catalog_admin import settings_named  # noqa: PLC0415 - lazy

    words = tokens(query or "")
    admin = ctx.caller.role == "admin" or not auth_required(ctx.state)
    # A query that names a setting by its label finds the setting actions,
    # and their entries name the key (recheck of round 2, WALK-02).
    named = settings_named(query)
    out: list[dict[str, Any]] = []
    locked: list[dict[str, Any]] = []
    for action in sorted(REGISTRY.values(), key=lambda a: a.id):
        if ctx.scope_kind not in action.scopes:
            continue
        hay = tokens(" ".join([action.id, action.label, action.note, *action.verbs]))
        setting = bool(named) and action.id in ("settings.set", "settings.clear")
        if words and not setting and not any(t.startswith(w) for w in words for t in hay):
            continue
        if action.role == "admin" and not admin:
            locked.append(
                {
                    "id": action.id,
                    "label": action.label,
                    "stakes": action.stakes,
                    "role": action.role,
                    "allowed": False,
                    "hint": HINTS["needs_admin"],
                }
            )
            continue
        schema = action.params.model_json_schema()
        props = schema.get("properties") or {}
        entry: dict[str, Any] = {
            "id": action.id,
            "label": action.label,
            "params": {k: _compact_schema(v) for k, v in props.items() if isinstance(v, dict)},
            "stakes": action.stakes,
            "role": action.role,
            "allowed": True,
        }
        if setting and "setting" in props:
            entry["settings"] = named
        out.append(entry)
    return [*out, *locked][:CATALOG_MAX]


# The earlier cards of a thread that the turn prompt states.
THREAD_CARDS_MAX = 10
# The chats whose messages live in the general chat table. Each has Clear
# conversation, which deletes the messages and keeps the proposal rows.
_CLEARABLE_SURFACES: frozenset[str] = frozenset({"general", "host", "lead"})
# The counts of a bulk press that changed nothing on an item.
_LEFT_KEYS: tuple[str, ...] = ("skipped", "failed", "held_back", "unconfirmed")


def _records(n: int) -> str:
    return f"{n:,} record" if n == 1 else f"{n:,} records"


def _press_words(result: Any) -> str | None:
    """The sentence of what a press changed, from the result of its row, or None."""
    if not isinstance(result, dict):
        return None
    done = result.get("done")
    if isinstance(done, int):
        left = sum(int(result.get(k) or 0) for k in _LEFT_KEYS)
        words = f"The press changed {_records(done)}"
        words = f"{words} and left {_records(left)}." if left else f"{words}."
        more = str(result.get("not_counted_note") or "")
        return f"{words} {more}" if more else words
    landed = result.get("landed")
    if isinstance(landed, list):
        return f"The press changed {_records(len(landed))}."
    return None


def _undo_words(undo: dict[str, Any] | None) -> str | None:
    """The sentence of the Undo of a press, from the result of the undo press, or None."""
    if undo is None:
        return None
    done = undo.get("done")
    if isinstance(done, int):
        return f"The Undo put {_records(done)} back, so the press no longer holds."
    return "The Undo reversed the press, so the press no longer holds."


def card_line(row: Any, now: datetime, undo: dict[str, Any] | None = None) -> str:
    """One line of the turn prompt for an earlier card: its label, its state and its press.

    "A card: Dismiss 3 leads. State: done. The press changed 3 records."
    The line holds no number of the card: the console shows none, and the
    model told the operator to press card 268 (round 2 dogfood, chat-C6). A
    card in the state done states what its press changed: the model read the
    state done of a card that changed nothing as a write (range
    R2-RANGE-1).
    """
    stored = row.params if isinstance(row.params, dict) else {}
    label = str(stored.get("label") or row.action or "").strip().rstrip(".")
    state = row.state
    if state == "open" and row.expires_at is not None and row.expires_at <= now:
        state = "expired"
    line = f"A card: {label}. State: {state}."
    if state in ("done", "partial", "failed"):
        words = _press_words(row.result)
        if words:
            line = f"{line} {words}"
        # ``undo`` holds the result of the undo press of the card. The line
        # read only the result of the card row, and after an Undo the model
        # said that the card archived the record (recheck of round 2,
        # rc-chat-06).
        undone = _undo_words(undo)
        if undone:
            line = f"{line} {undone}"
    if state not in ("open", "claimed"):
        # A failed card has no button, and the model told the operator to
        # press it again (recheck of round 2, WALK-04).
        line = f"{line} The card has no press button now."
    return line


async def _undos(db: Any, rows: Sequence[Any]) -> dict[int, dict[str, Any]]:
    """The result of the undo of each press of ``rows``, by the id of the proposal row.

    A press with ``undone_at`` and no undo press with a result gets an empty
    result: the Undo holds, and its count is not known.
    """
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import BulkPress  # noqa: PLC0415 - lazy

    by_press: dict[int, int] = {}
    for row in rows:
        result = row.result if isinstance(row.result, dict) else {}
        press = result.get("press_id")
        if isinstance(press, int):
            by_press[press] = row.id
    if not by_press:
        return {}
    undone = (
        await db.scalars(
            select(BulkPress).where(
                BulkPress.id.in_(sorted(by_press)), BulkPress.undone_at.is_not(None)
            )
        )
    ).all()
    if not undone:
        return {}
    out: dict[int, dict[str, Any]] = {by_press[p.id]: {} for p in undone}
    undo_rows = (
        await db.scalars(
            select(BulkPress).where(BulkPress.undo_of.in_(sorted(p.id for p in undone)))
        )
    ).all()
    for undo in undo_rows:
        if undo.undo_of in by_press and isinstance(undo.results, dict):
            items = undo.results.get("items")
            if isinstance(items, list):
                done = sum(1 for i in items if isinstance(i, dict) and i.get("status") == "done")
                out[by_press[undo.undo_of]] = {"done": done}
    return out


async def _shown_ids(db: Any, ctx: TurnCtx) -> set[int] | None:
    """The ids of the cards that the messages of the thread hold, or None to read each card.

    Clear conversation deletes the messages of a thread and keeps the
    proposal rows. A card of a cleared message is on no screen, so the
    prompt leaves it out (round 2 dogfood, chat-C6).
    """
    if ctx.surface not in _CLEARABLE_SURFACES:
        return None
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import GeneralChatMessage  # noqa: PLC0415 - lazy

    metas = (
        await db.scalars(
            select(GeneralChatMessage.meta).where(GeneralChatMessage.thread_key == ctx.thread_ref)
        )
    ).all()
    found: set[int] = set()
    for meta in metas:
        refs = meta.get("action_proposals") if isinstance(meta, dict) else None
        for ref in refs if isinstance(refs, list) else []:
            if isinstance(ref, dict) and isinstance(ref.get("id"), int):
                found.add(ref["id"])
    return found


async def thread_cards(ctx: TurnCtx) -> list[str]:
    """One line for each earlier card of this author in this thread, oldest first.

    The model reads the state of each card at the start of a turn, so it
    does not tell the operator to press a card that a later proposal ended
    (dogfood 2026-12-15, F7). Only a card that a message of the thread
    still holds counts (:func:`_shown_ids`). :func:`card_line` writes each
    line.
    """
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy
    from soc_ai.store.models import ActionProposal  # noqa: PLC0415 - lazy

    async with ctx.state.db_sessionmaker() as db:
        shown = await _shown_ids(db, ctx)
        if shown is not None and not shown:
            return []
        query = select(ActionProposal).where(
            ActionProposal.created_by == action_proposals.owner_key(ctx.caller.username),
            ActionProposal.surface == ctx.surface,
            ActionProposal.thread_ref == ctx.thread_ref,
        )
        if shown is not None:
            query = query.where(ActionProposal.id.in_(sorted(shown)))
        rows = (
            await db.scalars(query.order_by(ActionProposal.id.desc()).limit(THREAD_CARDS_MAX))
        ).all()
        undos = await _undos(db, rows)
    now = datetime.now(UTC).replace(tzinfo=None)
    return [card_line(row, now, undos.get(row.id)) for row in reversed(rows)]


def catalog_answer(ctx: TurnCtx, query: str) -> list[dict[str, Any]] | dict[str, Any]:
    """The answer of ``t_action_catalog``: the actions, or a fixed line.

    With the chat actions off, on the demo or for a bearer token the answer
    names the reason and its hint, so the model states why no card comes.
    After :data:`CATALOG_CALLS_MAX` reads in one turn the answer is the fixed
    line ``catalog_limit``.
    """
    blocked = blocked_reason(ctx.state, ctx.caller)
    if blocked is not None:
        return {
            "actions": [],
            "reason": blocked,
            "say": _demo_words(ctx.state, blocked) or refusal_words(blocked),
            "hint": _demo_hint(ctx.state, blocked) or HINTS[blocked],
        }
    ctx.tally["catalog"] = ctx.tally.get("catalog", 0) + 1
    if ctx.tally["catalog"] > CATALOG_CALLS_MAX:
        return {
            "actions": [],
            "reason": "catalog_limit",
            "say": refusal_words("catalog_limit"),
            "hint": HINTS["catalog_limit"],
        }
    return catalog(ctx, query)


def apply_action_proposal_meta(meta: dict[str, Any], sink: ActionSink) -> None:
    """Put the proposals of the turn in the meta: ``meta["action_proposals"] = [{id, token, by}]``.

    A withdrawn proposal (an ambiguous action) is left out. ``by`` names the
    author, so the serializer gives the token to that operator only
    (:func:`soc_ai.api.webui._timeline.action_refs`). Synchronous, so the
    ``finalize_meta`` hook of a turn keeps its signature.
    """
    live = [r for r in sink if not r.withdrawn][:MAX_PER_TURN]
    if not live:
        return
    meta["action_proposals"] = [{"id": r.id, "token": r.token, "by": r.by} for r in live]


load_catalogs()


__all__ = [
    "AUDIT_SESSION",
    "CATALOG_MODULES",
    "HINTS",
    "MAX_PER_TURN",
    "RECORDED_NOTE",
    "REFUSAL_WORDS",
    "VERDICT_CARD_ACTIONS",
    "VERDICT_CARD_HINT_HERE",
    "ActionSink",
    "ProposalRef",
    "TurnCtx",
    "apply_action_proposal_meta",
    "audit_record",
    "auth_required",
    "blocked_reason",
    "card_line",
    "catalog",
    "catalog_answer",
    "keep_attempt",
    "load_catalogs",
    "may_press",
    "new_attempt",
    "params_digest",
    "propose",
    "propose_bulk",
    "resolve_targets",
    "target_ids",
    "thread_cards",
]
