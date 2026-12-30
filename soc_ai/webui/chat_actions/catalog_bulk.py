"""The chat actions of the bulk verbs: ``bulk.acknowledge``, ``bulk.dismiss``, ``bulk.archive``,
``bulk.restore``, and ``bulk.undo``, the undo of a Dismiss or an Archive press.

A bulk proposal freezes its targets with the engine of the console
(:func:`soc_ai.webui.bulk_verbs.freeze` with ``source="chat"``), so the card
and the bulk bar read one plan and state one label. The press replays
``POST /bulk/execute`` with the token of the proposal, and that route makes
the claim, writes the intent record ``bulk_press_made`` and does the work.

The words of a label and of the line under it are the words of
``frontend/src/lib/bulkWords.ts``. The bar and the card state the same label
for one plan of the server.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from soc_ai.store import leads as leads_store
from soc_ai.webui.bulk_handlers.campaign import CAMPAIGN_REASON_OPTION, CLOSE_REASONS
from soc_ai.webui.bulk_handlers.lead import LEAD_REASON_OPTION
from soc_ai.webui.bulk_verbs import ITEM_TYPES, SCOPE_TYPES, ItemType, expected_applies
from soc_ai.webui.bulk_writes import STORE_CAP
from soc_ai.webui.chat_actions.catalog_common import ReadFailed, get_json, titled, words_of
from soc_ai.webui.chat_actions.grounding import (
    COMPLEMENT_RE,
    EXCEPTION_PAIRS,
    EXCEPTION_WORDS,
    KEEP_WORDS,
    REQUEST_LEAD_WORDS,
    RULE_HEAD_RE,
    UNBOUNDED_WORDS,
    TopPhrase,
    bounds_scope,
    exclusion_zones,
    in_zone,
    iso_dates,
    literal_in,
    names_records,
    normalize,
    off_object,
    older_days,
    read_window,
    request_sentences,
    request_verb_starts,
    set_params,
    token_spans,
    tokens,
    top_phrases,
    word_hits,
)
from soc_ai.webui.chat_actions.registry import (
    SCOPE_KINDS,
    ChatAction,
    FrozenAction,
    InnerCall,
    Reread,
    Resolved,
    TargetSpec,
    count_text,
    exclude,
    register,
)
from soc_ai.webui.chat_actions.views import console_href, window_label

_LOGGER = logging.getLogger(__name__)

# The verb words of the operator for each bulk verb. "remove" and "clean up"
# ask for Archive: Archive has an undo, a delete has none. "reverse" is no
# undo word: it is the reverse DNS of an address.
# "ack" is the short form of an analyst (round 2 dogfood, chat-C9). It is
# also the TCP flag ACK: "the TCP flags [SYN, ACK] in all of these alerts".
# So "ack" is a verb only before the object of a request.
_ACK_OBJECTS: tuple[str, ...] = (
    "the",
    "all",
    "top",
    "these",
    "those",
    "them",
    "it",
    "this",
    "every",
    "each",
    "my",
    "our",
)
VERB_WORDS: dict[str, tuple[str, ...]] = {
    "acknowledge": ("acknowledge", *(f"ack {word}" for word in _ACK_OBJECTS)),
    "dismiss": ("dismiss", "decline"),
    "archive": ("archive", "remove", "clean up", "clear out", "tidy up", "hide"),
    "restore": ("restore", "unarchive", "bring back", "put back"),
}
UNDO_WORDS: tuple[str, ...] = ("undo", "revert")

# The words of each value of an option, and of each flag.
TYPE_WORDS: dict[str, tuple[str, ...]] = {
    "investigation": ("investigation", "investigations"),
    "rule": ("rule", "rules"),
    "lead": ("lead", "leads"),
    "campaign": ("campaign", "campaigns"),
    "alert_group": ("alert group", "alert groups", "group", "groups", "alert", "alerts"),
    "hunt": ("hunt", "hunts"),
    "notification": ("notification", "notifications"),
}
VERDICT_WORDS: dict[str, tuple[str, ...]] = {
    "true_positive": ("true positive", "true positives", "tp"),
    "false_positive": ("false positive", "false positives", "fp"),
    "benign": ("benign",),
    "suspicious": ("suspicious",),
    "needs_more_info": ("more info", "more information", "needs more info"),
}
REASON_WORDS: dict[str, tuple[str, ...]] = {
    "auto_ack_failed": ("failed", "fail", "failure"),
    "auto_ack_off": ("off",),
    "high_stakes": ("high", "critical", "high stakes"),
    "weak": ("weak",),
    "below_threshold": ("threshold", "below"),
}
SEVERITY_WORDS: dict[str, tuple[str, ...]] = {
    "critical": ("critical",),
    "high": ("high",),
    "medium": ("medium",),
    "low": ("low",),
}
FLAG_WORDS: dict[str, tuple[str, ...]] = {
    "include_weak": ("weak",),
    # "for 30 days" is no flag word: it reads as a window that the gate
    # cannot parse.
    "standing": ("standing", "keep acknowledging", "from now on"),
}
ENUM_WORDS: dict[str, tuple[str, ...]] = {
    **TYPE_WORDS,
    **VERDICT_WORDS,
    **REASON_WORDS,
    **SEVERITY_WORDS,
    **FLAG_WORDS,
}
# The flags of the model that become press options when the plan offers them.
FLAG_OPTIONS: tuple[str, ...] = ("include_weak", "standing")

# The words that name a filter in a request, for the reverse check of the
# gate (bulk_request_check). "alert" names no type here: each item of Needs
# you has alerts. A reason needs a phrase: "failed" or "off" alone is a
# common word.
NAMED_TYPES: dict[str, tuple[str, ...]] = {
    **{t: w for t, w in TYPE_WORDS.items() if t != "alert_group"},
    "alert_group": ("alert group", "alert groups"),
}
NAMED_REASONS: dict[str, tuple[str, ...]] = {
    "auto_ack_failed": (
        "failed automatic",
        "failed auto",
        "failed acknowledge",
        "failed acknowledges",
        "acknowledges that failed",
        "acknowledge that failed",
        "acknowledge failed",
        "acknowledges failed",
        "auto ack failed",
        "automatic acknowledge failed",
        "automatic acknowledges failed",
    ),
    "auto_ack_off": (
        "automatic acknowledge was off",
        "automatic acknowledge is off",
        "automatic acknowledge off",
        "auto ack was off",
        "auto ack off",
        "auto ack is off",
    ),
    "high_stakes": ("high stakes",),
    "below_threshold": ("threshold",),
}
# A hold reason belongs to a rule item only, so the phrase of a reason names
# the rule type too: "Acknowledge the failed automatic acknowledges" holds no
# word "rule", and the model sends item_types rule (dogfood 2026-12-15, F1).
ENUM_WORDS["rule"] = (
    *TYPE_WORDS["rule"],
    *(phrase for phrases in NAMED_REASONS.values() for phrase in phrases),
)
# An Acknowledge takes the open false positives of a rule: the Needs you page
# states "open false positives". "Acknowledge the false positives of the last
# 24 hours" holds no word "rule", and the gate refused the card of the rules
# (recheck of round 2, WALK-03). Only the Acknowledge reads the words so: an
# Archive of "the false positives" can mean investigations.
ACK_ENUM_WORDS: dict[str, tuple[str, ...]] = {
    **ENUM_WORDS,
    "rule": (*ENUM_WORDS["rule"], "false positive", "false positives"),
}
# The values of ``reasons`` that name a filter: the hold reasons and the
# groups of the rule items, and the views of the investigations. Each other
# value that is a reason of the press is no filter (:func:`press_reason_of`).
FILTER_REASONS: frozenset[str] = frozenset(
    {*REASON_WORDS, "confident", "needs_you", "pending_action"}
)
# The reasons of a press of each verb: the reasons of the leads and of the
# campaigns for a Dismiss, and the reasons of an Archive.
_PRESS_REASONS: dict[str, frozenset[str]] = {
    "dismiss": frozenset(
        {*leads_store.DISMISS_REASONS, *(value for value, _label in CLOSE_REASONS)}
    ),
    "archive": frozenset({"old_no_action", "duplicate", "test_activity", "other"}),
}


def _reason_key(value: str) -> str:
    return re.sub(r"[\s-]+", "_", str(value).strip().casefold())


def press_reason_of(verb: str, reasons: Sequence[str]) -> tuple[str | None, list[str]]:
    """The reason of the press in ``reasons``, and the reasons that stay a filter.

    "Dismiss the leads older than 30 days. The reason is duplicate." The
    model put the reason of the press in ``reasons``, the hold reason filter
    of the rule items. The lead handler applies no such filter, so the freeze
    refused it, and the chat gave no card (dogfood 2026-12-16). A value that
    is a reason of a press of the verb and no filter reason leaves the
    filter. The first such value is the reason of the press.
    """
    known = _PRESS_REASONS.get(verb, frozenset())
    picked: str | None = None
    kept: list[str] = []
    for value in reasons:
        key = _reason_key(value)
        if key not in FILTER_REASONS and key in known:
            picked = picked or key
            continue
        kept.append(value)
    return picked, kept


def typed_reason(verb: str, texts: Sequence[str]) -> str | None:
    """The reason of the press that the operator typed, or None.

    "Dismiss the leads older than 14 days. The reason is duplicate." The
    model read ``reasons`` as the hold reasons of a rule and sent none, so the
    card asked for the reason again (round 2 dogfood, chat-C12). A reason of
    a press of the verb after "reason", "reason is" or "as" is the reason
    that the operator picked. A longer reason comes first.
    """
    known = sorted(_PRESS_REASONS.get(verb, frozenset()), key=len, reverse=True)
    for text in texts:
        norm = normalize(text)
        for value in known:
            words = re.escape(value.replace("_", " "))
            pattern = (
                rf"\breason(?:\s+is|\s+was|\s*:|\s*=)?\s+(?:a\s+|an\s+|the\s+)?{words}\b"
                rf"|\bas\s+(?:a\s+|an\s+)?{words}\b"
            )
            if re.search(pattern, norm):
                return value
    return None


# The item types that hold a verdict. A Dismiss of leads "as benign" names a
# reason of the press, no verdict.
VERDICT_TYPES: frozenset[str] = frozenset({"investigation", "alert_group"})

# The list of the console for each item type, when a request names one type.
_LIST_SCOPE: dict[str, str] = {
    "investigation": "investigations",
    "lead": "leads",
    "campaign": "campaigns",
    "hunt": "hunts",
    "alert_group": "alerts",
    "notification": "notifications",
    "rule": "needs_you",
}
# The console page of each scope.
SCOPE_PAGES: dict[str, str] = {
    "needs_you": "/needs-you",
    "investigations": "/investigations",
    "alerts": "/alerts",
    "campaigns": "/campaigns",
    "hunts": "/hunts",
    "leads": "/hunts",
    "notifications": "/notifications",
}

_LIST_FIELDS = ("item_types", "verdicts", "reasons", "rules", "ids", "severity")

# The top N of a request (owner decision A, round 2). "The top 5 rules" are
# the 5 rules with the most open false positives in the window, with checked
# or weak evidence, at any age: the rules of the line "5 rules hold 56% of the
# open false positives." of the rule section of Needs you. The rows of that section sort this week
# first, then by the checked ones (review 2026-12-19, finding 1). The owner
# decided the count of all open false positives (2026-12-19). "The top 5
# alert groups" are the 5 groups
# with the most open alerts in the window, the order of the Alerts page. The
# server picks the records: the model never chooses an id. One card takes at
# most TOP_MAX records of a top. A longer top reads as a request for each
# record, and a window or a filter states that better.
TOP_TYPES: tuple[str, ...] = ("rule", "alert_group")
TOP_MAX = 50


def _listify(value: Any) -> Any:
    """A list from what the local model sends: a list, a JSON list in a string, or one string."""
    if value is None or isinstance(value, list):
        return value if value is not None else []
    if isinstance(value, tuple | set):
        return list(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except ValueError:
                return [text]
            return parsed if isinstance(parsed, list) else [text]
        return [text]
    return [value]


class BulkParams(BaseModel):
    """The flat typed arguments of ``propose_bulk``, after the verb.

    ``item_types`` empty means each type of the scope. ``ids`` needs exactly
    one item type. ``older_than_days`` and ``since``/``until`` are the window
    of the model; the window that the message states replaces them.
    ``include_weak`` and ``standing`` become press options when the plan
    offers them. ``top`` is the N of "the top N rules" in the message: the
    server picks the N records, and the freeze drops the ids of a top.
    """

    model_config = ConfigDict(extra="forbid")

    # An item type is no bound: "Archive the investigations" needs a window,
    # a filter value, or "all".
    item_types: list[ItemType] = Field(
        default_factory=list,
        max_length=len(ITEM_TYPES),
        json_schema_extra={"grounding": "enum", "bound": False},
    )
    since: datetime | None = None
    until: datetime | None = None
    older_than_days: int | None = Field(default=None, ge=1, le=3650)
    verdicts: list[str] = Field(
        default_factory=list, max_length=10, json_schema_extra={"grounding": "enum"}
    )
    reasons: list[str] = Field(
        default_factory=list, max_length=20, json_schema_extra={"grounding": "enum"}
    )
    rules: list[str] = Field(
        default_factory=list, max_length=200, json_schema_extra={"grounding": "value"}
    )
    ids: list[str] = Field(default_factory=list, max_length=STORE_CAP)
    q: str | None = Field(default=None, max_length=512)
    severity: list[str] = Field(
        default_factory=list, max_length=10, json_schema_extra={"grounding": "enum"}
    )
    # The machine of the host chat (``propose._scope_host``). The tool of the
    # model has no such argument. The gate grounds it as the scope of the chat
    # or as a literal of the message.
    host: str | None = Field(default=None, max_length=255)
    include_weak: bool = False
    standing: bool = False
    # The N of "the top N rules". The gate reads it from the message, and the
    # request check holds it to TOP_MAX with a sentence of its own.
    top: int | None = Field(
        default=None, ge=1, le=STORE_CAP, json_schema_extra={"grounding": "top"}
    )

    @model_validator(mode="before")
    @classmethod
    def _lists(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        for name in _LIST_FIELDS:
            if name in out:
                out[name] = _listify(out[name])
        for name in ("q", "host"):
            if out.get(name) == "":
                out[name] = None
        return out


class BulkUndoParams(BaseModel):
    """The press to undo: the id of a Dismiss or an Archive press."""

    model_config = ConfigDict(extra="forbid")

    press_id: int = Field(ge=1, json_schema_extra={"grounding": "id"})


# ── the words of the card ─────────────────────────────────────────────────────

_VERB_WORD = {
    "acknowledge": "Acknowledge",
    "dismiss": "Dismiss",
    "archive": "Archive",
    "restore": "Restore",
}
_NOUNS: dict[str, tuple[str, str]] = {
    "investigation": ("investigation", "investigations"),
    "rule": ("rule", "rules"),
    "lead": ("lead", "leads"),
    "campaign": ("campaign", "campaigns"),
    "alert_group": ("group", "groups"),
    "hunt": ("hunt", "hunts"),
    "notification": ("notification", "notifications"),
}


def _count_noun(n: int, one: str, many: str) -> str:
    return f"{count_text(n)} {one if n == 1 else many}"


def bulk_noun(n: int, by_type: Mapping[str, int] | None) -> str:
    """The noun of a selection: the noun of its one type, or "item" for a mix."""
    present = [t for t, c in (by_type or {}).items() if (c or 0) > 0]
    one, many = (
        _NOUNS.get(present[0], ("item", "items")) if len(present) == 1 else ("item", "items")
    )
    return _count_noun(n, one, many)


def option_disabled(extra: Any) -> str | None:
    """The sentence of an option that does not apply, ``optionDisabled`` of the bar."""
    if not isinstance(extra, dict):
        return None
    sentence = extra.get("disabled")
    return sentence if isinstance(sentence, str) and sentence else None


def _counts(
    plan: Mapping[str, Any], options: Mapping[str, Any]
) -> tuple[int, int | None, int | None]:
    """The items, the alerts and the alerts before the cap, as ``planCount`` of the bar."""
    items = int(plan.get("applies") or 0)
    alerts = plan.get("alerts")
    alerts = int(alerts) if isinstance(alerts, int) else None
    total = plan.get("alerts_total")
    total = int(total) if isinstance(total, int) else None
    offered = plan.get("options") or {}
    for key, on in options.items():
        extra = offered.get(key) if isinstance(offered, dict) else None
        if key == "reasons" or not on or not isinstance(extra, dict) or option_disabled(extra):
            continue
        items += int(extra.get("adds_items") or 0)
        if alerts is not None:
            alerts += int(extra.get("adds_alerts") or 0)
        if total is not None:
            total += int(extra.get("adds_alerts_total", extra.get("adds_alerts")) or 0)
    return items, alerts, total


# The skip of a record past the cap of one press, and the sentence that asks
# for a second press: ``OVER_CAP`` and ``PRESS_AGAIN`` of lib/bulkWords.ts.
OVER_CAP = "over_cap"
PRESS_AGAIN = "Press again for the rest."


def over_cap(plan: Mapping[str, Any]) -> int:
    """The records of a plan past the cap of one press. A second press takes them."""
    for skip in plan.get("skips") or []:
        if isinstance(skip, Mapping) and skip.get("reason") == OVER_CAP:
            return int(skip.get("count") or 0)
    return 0


def plan_count(plan: Mapping[str, Any], options: Mapping[str, Any]) -> tuple[int, int | None]:
    """The items and the alerts of one plan with the options on. ``planCount`` of the bar."""
    items, alerts, _total = _counts(plan, options)
    return items, alerts


def plan_high(plan: Mapping[str, Any], options: Mapping[str, Any]) -> tuple[int, bool]:
    """The high alerts of one plan with the options on, and whether the count is known."""
    count = int(plan.get("high_alerts") or 0)
    known = plan.get("high_alerts_known") is not False
    weak = (plan.get("options") or {}).get("include_weak")
    if options.get("include_weak") and isinstance(weak, Mapping) and not option_disabled(weak):
        count += int(weak.get("adds_high_alerts") or 0)
        known = weak.get("high_alerts_known") is not False
    return count, known


def bulk_label(
    verb: str,
    plan: Mapping[str, Any],
    *,
    by_type: Mapping[str, int] | None,
    total: int | None,
    count: int | None,
    options: Mapping[str, Any],
) -> str:
    """The label of the button: ``bulkLabel`` of ``lib/bulkWords.ts`` for the same plan."""
    items, alerts, alerts_total = _counts(plan, options)
    frozen = count if count is not None else items
    # The cap of the freeze cuts the selection, and the cap of one press cuts
    # the plan: "Acknowledge 200 of 463 investigations" (dogfood 2026-12-16).
    over = over_cap(plan)
    if total is not None and total > frozen:
        text = f"{count_text(items)} of {bulk_noun(total, by_type)}"
    elif over > 0:
        text = f"{count_text(items)} of {bulk_noun(items + over, by_type)}"
    else:
        text = bulk_noun(items, by_type)
    head = f"{_VERB_WORD[verb]} {text}"
    if verb != "acknowledge" or alerts is None:
        return head
    # Over the cap of the alerts: "2,000 of 2,400 alerts" (decision 30).
    cut = alerts_total is not None and alerts_total > alerts
    many = alerts_total if cut and alerts_total is not None else alerts
    if plan.get("alerts_known", True):
        unit = "alert" if many == 1 else "alerts"
    else:
        unit = "false positive" if many == 1 else "false positives"
    shown = f"{count_text(alerts)} of {count_text(many)}" if cut else count_text(alerts)
    return f"{head} · {shown} {unit}"


# The inherited alerts of an Acknowledge of rules: RULE_ACK_CAP_LINE and
# RULE_ACK_CAP_UNKNOWN_LINE of lib/bulkWords.ts. The second line is for a grid
# that did not answer: the count of the store holds no inherited alert.
RULE_ACK_CAP_LINE = (
    "The count includes the alerts that inherit the verdict of a rule, up to 2,000 alerts."
)
RULE_ACK_CAP_UNKNOWN_LINE = (
    "The press also takes the alerts that inherit the verdict of a rule, up to 2,000 alerts."
)


def on_true_positive_words(n: int) -> str:
    """The false positives that an Acknowledge of rules leaves out: ``onTruePositiveWords``."""
    if n == 1:
        return (
            "1 false positive with checked evidence is on the machines of a true positive. "
            "This button leaves it out."
        )
    return (
        f"{count_text(n)} false positives with checked evidence are on the machines of a "
        "true positive. This button leaves them out."
    )


def held_feed_words(n: int) -> str:
    """The alerts that an Acknowledge of rules leaves open for a feed hit."""
    if n == 1:
        return (
            "A blocklist or a MISP event lists an indicator of 1 alert. "
            "This button leaves it open. Acknowledge it on the Alerts page."
        )
    return (
        f"A blocklist or a MISP event lists an indicator of each of {count_text(n)} alerts. "
        "This button leaves them open. Acknowledge one on the Alerts page."
    )


# The order of the sentences of a Dismiss line: the order of the types.
_DISMISS_ORDER: tuple[str, ...] = ("investigation", "rule", "lead", "campaign", "notification")


def _dismiss_sentence(
    item_type: str,
    n: int,
    days: int | None,
    fps: int | None = None,
    held: int = 0,
    true_positives: int = 0,
) -> str | None:
    """The effect of a Dismiss on ``n`` records of one type, or None for a type with no Dismiss."""
    if item_type == "investigation":
        its = "its" if n == 1 else "their"
        what = _count_noun(n, "investigation", "investigations")
        # The line names the true positives (panel 1.6.2, M1).
        if 0 < true_positives < n:
            tps = "a true positive" if true_positives == 1 else "true positives"
            return (
                f"Takes {what} out of Needs you, {count_text(true_positives)} of them {tps}, "
                f"and declines {its} waiting actions."
            )
        if true_positives >= n:
            what += ", a true positive," if n == 1 else ", all true positives,"
        return f"Takes {what} out of Needs you and declines {its} waiting actions."
    if item_type == "rule":
        its = "its" if n == 1 else "their"
        term = f"{days:,} days" if days else "the term of the decision"
        what = _count_noun(n, "rule", "rules")
        # The open false positives of each age leave with the rule (recheck
        # of round 2, WALK-06). A plan of an older server has no count.
        if fps is not None:
            fp = _count_noun(fps, "open false positive", "open false positives")
            alerts = _count_noun(held, "held alert", "held alerts")
            # A rule can wait for its held alerts alone.
            took = " and ".join([*([fp] if fps or not held else []), *([alerts] if held else [])])
            later = "false positives and held alerts" if held else "false positives"
            return (
                f"Takes {what} out of Needs you for {term} with {its} {took} of any age. "
                f"{its.capitalize()} later {later} leave Needs you too."
            )
        return f"Takes {what} and {its} later false positives out of Needs you for {term}."
    if item_type == "lead":
        return f"Sets {_count_noun(n, 'lead', 'leads')} to dismissed with the reason."
    if item_type == "campaign":
        return f"Closes {_count_noun(n, 'campaign', 'campaigns')} with the reason."
    if item_type == "notification":
        return f"Hides {_count_noun(n, 'notification', 'notifications')} for you."
    return None


def _true_positives(plan: Mapping[str, Any]) -> int:
    """The true positives that a Dismiss or an Archive takes, from the options of its plan."""
    options = plan.get("options")
    raw = options.get("true_positives") if isinstance(options, Mapping) else None
    return raw if isinstance(raw, int) and not isinstance(raw, bool) else 0


def _leaves_needs_you(n: int) -> str:
    """The part of an Archive that leaves Needs you, as ``leavesNeedsYou`` of ``bulkWords.ts``.

    The line said that each archived record leaves Needs you, and most of them
    did not wait there (visual dogfood, HHC-24).
    """
    if n == 1:
        return "If it waits, it leaves Needs you too."
    return "Those that wait leave Needs you too."


def _comes_to_needs_you(n: int) -> str:
    """The part of a Restore that comes back to Needs you, as ``comesToNeedsYou`` of the console."""
    if n == 1:
        return "If it waits, it comes back to Needs you too."
    return "Those that wait come back to Needs you too."


def _archive_sentence(n: int, true_positives: int, by_type: Mapping[str, int]) -> str:
    """The effect of an Archive that takes true positives, as ``bulkWords.ts`` states it.

    The line counted items and named no true positive (visual dogfood, HHC-24).
    """
    what = bulk_noun(n, by_type)
    out = "out of the lists"
    waits = _leaves_needs_you(n)
    words = "a true positive" if true_positives == 1 else "true positives"
    if true_positives < n:
        return f"Takes {what} {out}, {count_text(true_positives)} of them {words}. {waits}"
    return f"Takes {what}, {words if n == 1 else f'all {words}'}, {out}. {waits}"


def dismiss_effects(
    plan: Mapping[str, Any], applies: int, by_type: Mapping[str, int] | None = None
) -> str:
    """The effect of a Dismiss for each type: ``dismissEffects`` of ``lib/bulkWords.ts``.

    The counts come from ``by_type`` of the plan: the records that the Dismiss
    changes for each type. A plan of an older server has no such counts, so
    a selection of one type takes ``applies`` for that type, and a mix states
    the effect with no count by type. A Dismiss closes a campaign and takes a
    rule out of Needs you for a term, and the line said neither (dogfood
    2026-12-15).
    """
    counts = plan.get("by_type")
    if not isinstance(counts, Mapping) or not counts:
        held = [t for t, n in (by_type or {}).items() if int(n or 0) > 0]
        counts = {held[0]: applies} if len(held) == 1 else {}
    options = plan.get("options")
    raw_days = options.get("leave_open_days") if isinstance(options, Mapping) else None
    days = raw_days if isinstance(raw_days, int) and not isinstance(raw_days, bool) else None
    raw_fps = options.get("open_false_positives") if isinstance(options, Mapping) else None
    fps = raw_fps if isinstance(raw_fps, int) and not isinstance(raw_fps, bool) else None
    raw_held = options.get("held_alerts") if isinstance(options, Mapping) else None
    waiting = raw_held if isinstance(raw_held, int) and not isinstance(raw_held, bool) else 0
    tps = _true_positives(plan)
    sentences = [
        sentence
        for t in _DISMISS_ORDER
        if int(counts.get(t) or 0) > 0
        and (sentence := _dismiss_sentence(t, int(counts.get(t) or 0), days, fps, waiting, tps))
        is not None
    ]
    if not sentences:
        return f"Declines what soc-ai asks for on {_count_noun(applies, 'item', 'items')}."
    return " ".join(sentences)


def effect_line(
    verb: str,
    plan: Mapping[str, Any],
    applies: int,
    by_type: Mapping[str, int] | None = None,
) -> str:
    """The line under the button: ``bulkEffectLine`` of ``lib/bulkWords.ts``."""
    effect = _verb_effect(verb, plan, applies, by_type)
    return f"{effect} {PRESS_AGAIN}" if over_cap(plan) > 0 else effect


# The effect of an Acknowledge of rules whose alerts Security Onion holds
# closed already: ``NO_OPEN_ALERT_LINE`` of ``lib/bulkWords.ts``.
NO_OPEN_ALERT_LINE = (
    "Security Onion holds no open alert of these false positives. "
    "The press takes them out of Needs you."
)


def no_write_line(plan: Mapping[str, Any]) -> str:
    """The line of an Acknowledge of rules that writes no alert: ``noWriteLine`` of the console.

    A feed hit can hold an open alert, and the line then does not state that
    Security Onion holds none.
    """
    listed = int(plan.get("held_feed") or 0)
    if listed <= 0:
        return NO_OPEN_ALERT_LINE
    return (
        "The press writes no alert. It takes each false positive that Security Onion holds as "
        f"acknowledged out of Needs you. {held_feed_words(listed)}"
    )


def closes_only(plan: Mapping[str, Any], by_type: Mapping[str, int] | None) -> bool:
    """Whether an Acknowledge of rules writes no alert, with every option on."""
    held = {t for t, n in (by_type or {}).items() if int(n or 0) > 0}
    weak = (plan.get("options") or {}).get("include_weak")
    adds = int(weak.get("adds_alerts") or 0) if isinstance(weak, Mapping) else 0
    return (
        held == {"rule"}
        and int(plan.get("applies") or 0) > 0
        and plan.get("alerts") == 0
        and plan.get("alerts_known", True) is True
        and adds == 0
    )


def _verb_effect(
    verb: str,
    plan: Mapping[str, Any],
    applies: int,
    by_type: Mapping[str, int] | None,
) -> str:
    if verb == "acknowledge":
        head = "This writes the acknowledge to Security Onion. No undo exists."
        if closes_only(plan, by_type):
            return f"{no_write_line(plan)} No undo exists."
        known = bool(plan.get("alerts_known", True))
        cap_line = RULE_ACK_CAP_LINE if known else RULE_ACK_CAP_UNKNOWN_LINE
        rules = f" {cap_line}" if int((by_type or {}).get("rule") or 0) > 0 else ""
        on_tp = int(plan.get("on_true_positive") or 0)
        tp = f" {on_true_positive_words(on_tp)}" if on_tp > 0 else ""
        listed = int(plan.get("held_feed") or 0)
        tp += f" {held_feed_words(listed)}" if listed > 0 else ""
        if known:
            return f"{head}{rules}{tp}"
        return f"{head} The grid did not answer. The alert count is not known.{rules}{tp}"
    items = _count_noun(applies, "item", "items")
    held = {t for t, n in (by_type or {}).items() if int(n or 0) > 0}
    # A hunt and a notification are no item of Needs you, and a notification
    # dismissal hides the row for one operator (integrated review 2026-12-15).
    outside = bool(held) and not held & set(SCOPE_TYPES["needs_you"])
    if verb == "dismiss":
        return f"{dismiss_effects(plan, applies, by_type)} Writes nothing to Security Onion."
    if verb == "archive":
        tps = min(_true_positives(plan), applies)
        if tps > 0:
            types = plan.get("by_type") or by_type or {}
            return f"{_archive_sentence(applies, tps, types)} Writes nothing to Security Onion."
        if outside:
            return f"Takes {items} out of the lists. Writes nothing to Security Onion."
        return (
            f"Takes {items} out of the lists. {_leaves_needs_you(applies)} "
            "Writes nothing to Security Onion."
        )
    if outside:
        return f"Puts {items} back in the lists. Writes nothing to Security Onion."
    return (
        f"Puts {items} back in the lists. {_comes_to_needs_you(applies)} "
        "Writes nothing to Security Onion."
    )


def scope_of(item_types: Sequence[str], texts: Sequence[str]) -> str | None:
    """The console scope of a bulk request, or None for types that share no list.

    "needs you" in the request picks Needs you. One type picks its own list,
    and a rule is in Needs you only. No type picks Needs you.
    """
    needs_you = SCOPE_TYPES["needs_you"]
    if literal_in("needs you", texts):
        return "needs_you" if all(t in needs_you for t in item_types) else None
    if not item_types:
        return "needs_you"
    scopes = {_LIST_SCOPE.get(t) for t in item_types}
    if len(scopes) == 1 and None not in scopes:
        return scopes.pop()
    if all(t in needs_you for t in item_types):
        return "needs_you"
    return None


# ── the reverse check of the gate ─────────────────────────────────────────────

_ADDRESS_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_QUOTED_RE = re.compile(
    r'"([^"\n]{1,200})"|\u201c([^\u201d\n]{1,200})\u201d|`([^`\n]{1,200})`'
    r"|(?:(?<=\s)|^)'([^'\n]{1,200})'(?=[\s.,;:!?)]|$)"
)
_ULID_RE = re.compile(r"\b[0-9a-hjkmnp-tv-z]{26}\b")
_TYPED_ID_RE = re.compile(
    r"\b(?:investigation|lead|campaign|hunt|press|rule)s?\s+#?(\d{1,12})\b"
    r"(?!\s*(?:minutes?|mins?|hours?|hrs?|h|days?|d|weeks?|wks?|w|months?|mo|years?|y)\b)"
)


def _held_names(params: BulkParams) -> list[str]:
    """The names that the filter of a proposal holds: its rules, its search text and its host."""
    return [str(v) for v in (*params.rules, params.q, params.host) if v]


def _left_out(params: BulkParams, texts: Sequence[str], verbs: Sequence[str]) -> bool:
    """Whether the request names records to leave out, and the proposal goes by filter.

    A rule name in the words of records to keep (:func:`exclusion_zones`)
    names a rule that the card must leave. A card cannot leave out a rule:
    with no rule filter it took the rule, and with the rule as its filter it
    took only that rule. A rule of the proposal that stands only in such
    words grounds nothing.
    """
    for text in texts:
        norm = normalize(text)
        zones = exclusion_zones(text, verbs, _held_names(params))
        if not zones:
            continue
        if any(in_zone(zones, m.start()) for m in RULE_HEAD_RE.finditer(norm)):
            return True
        # Records of the type of the proposal, a number, a verdict or a
        # window in such words: "Do not touch the first 5", "The true
        # positives must stay open". A sentence on records of another type
        # leaves the card as it is: "and leave the leads alone".
        # A complement of the request names no record of the card: "and no
        # other rule", "Keep the other rules open" (verify of round 2,
        # v-chat-vc-05).
        if any(
            names_records(COMPLEMENT_RE.sub(" ", norm[a:b]), params.item_types) for a, b in zones
        ):
            return True
        for rule in params.rules:
            needle = normalize(rule).strip()
            hits = [m.start() for m in re.finditer(re.escape(needle), norm)] if needle else []
            if hits and all(in_zone(zones, at) for at in hits):
                return True
    return False


# ── an exclusion of a proposal by filter (range test of 2026-12-21, CHAT2-01) ──
#
# The default of the owner question of CHAT2-01: options 1 and 2 of the
# verified record. The gate passed "Archive the investigations older than 30
# days, other than Ingress Tool Transfer via CURL.", because a title is no
# rule head, no number and no record noun. Only the model stood between such
# a request and a card that held the named investigation.

# The line of a card by filter whose request holds words of records to keep.
EXCLUSION_CARD_LINE = "The card takes each record of the filter. It leaves no record out."

# The words of an exclusion that name no record: the marker words, the
# articles, the pronouns and the words of a state.
_RESIDUE_STOP: frozenset[str] = (
    KEEP_WORDS
    | EXCEPTION_WORDS
    | {w for pair in EXCEPTION_PAIRS for w in pair}
    | {"bar"}
    | {
        "a",
        "an",
        "the",
        "of",
        "to",
        "and",
        "or",
        "for",
        "in",
        "on",
        "at",
        "by",
        "with",
        "as",
        "is",
        "are",
        "be",
        "it",
        "its",
        "them",
        "they",
        "this",
        "that",
        "these",
        "those",
        "one",
        "ones",
        "me",
        "my",
        "i",
        "we",
        "us",
        "our",
        "you",
        "your",
        "please",
        "do",
        "does",
        "did",
        "alone",
        "open",
        "untouched",
        "intact",
        "must",
        "should",
        "can",
        "will",
        "touch",
        "change",
        "any",
        "all",
        "each",
        "every",
        "named",
        "called",
        "titled",
        "record",
        "records",
        "item",
        "items",
        "alert",
        "alerts",
        "group",
        "groups",
        "rule",
        "rules",
        "investigation",
        "investigations",
        "lead",
        "leads",
        "campaign",
        "campaigns",
        "hunt",
        "hunts",
        "notification",
        "notifications",
    }
)
# The words of a record noun that stay in a residue when a number follows
# them: "lead 21" names the title "Lead 21 hunt".
_NUMBERED_NOUNS: frozenset[str] = frozenset({"lead", "hunt", "campaign", "schedule", "case"})


def residue_of(zone_text: str) -> tuple[str, ...]:
    """The words of one exclusion that can name a record, in their order."""
    toks = tokens(COMPLEMENT_RE.sub(" ", normalize(zone_text)))
    out: list[str] = []
    for n, tok in enumerate(toks):
        numbered = tok in _NUMBERED_NOUNS and n + 1 < len(toks) and toks[n + 1].isdigit()
        if numbered or tok not in _RESIDUE_STOP:
            out.append(tok)
    return tuple(out)


def exclusion_residues(
    texts: Sequence[str], verbs: Sequence[str], names: Sequence[str] = ()
) -> list[tuple[str, ...]]:
    """The residue of each exclusion of the request that holds a word, in order."""
    found: list[tuple[str, ...]] = []
    for text in texts:
        norm = normalize(text)
        for a, b in exclusion_zones(text, verbs, names):
            residue = residue_of(norm[a:b])
            if residue:
                found.append(residue)
    return found


def _holds(seq: Sequence[str], part: Sequence[str]) -> bool:
    size = len(part)
    return size > 0 and any(
        list(seq[i : i + size]) == list(part) for i in range(len(seq) - size + 1)
    )


def title_left_out(residues: Sequence[Sequence[str]], titles: Sequence[str]) -> bool:
    """Whether a title holds the words of an exclusion, or an exclusion holds a whole title.

    The words compare as tokens, case folded. "other than Ingress Tool
    Transfer via CURL" holds the title "Ingress Tool Transfer via CURL", and
    "keep Lead 21 hunt" is in the title "Lead 21 hunt: 10.99.0.20".
    """
    for title in titles:
        words = tokens(title)
        if not words:
            continue
        for residue in residues:
            if _holds(words, residue) or (len(words) >= 2 and _holds(residue, words)):
                return True
    return False


async def _frozen_titles(state: Any, proposal_id: int) -> list[str] | None:
    """The titles of each frozen target of a card, or None when the row cannot be read."""
    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy

    async with state.db_sessionmaker() as db:
        row = await action_proposals.get(db, proposal_id)
    targets = row.targets if row is not None else None
    if not isinstance(targets, list):
        return None
    return [str(t.get("title") or "") for t in targets if isinstance(t, Mapping)]


# The words of a status or an outcome of a hunt. A card holds no such filter,
# so a request for hunts that names one gets no card. "Archive the hunts
# older than 7 days with the status error" gave a card of each hunt of the
# window (round 2 dogfood, chat-C2).
HUNT_FILTER_WORDS: tuple[str, ...] = (
    "status",
    "state",
    "error",
    "errors",
    "failed",
    "failure",
    "failures",
    "running",
    "queued",
    "cancelled",
    "canceled",
    "complete",
    "completed",
    "finished",
    "interrupted",
    "investigating",
    "outcome",
    "outcomes",
    "threat",
    "threats",
    "finding",
    "findings",
    "found",
    "result",
    "results",
    "clean",
    "suspicious",
    "benign",
    "malicious",
    "verdict",
    "verdicts",
    "true positive",
    "true positives",
    "false positive",
    "false positives",
)


# The words that alone name no record of a card: the words of a request, of
# its filters and of its window.
_COMMON_WORDS: frozenset[str] = (
    _RESIDUE_STOP
    | REQUEST_LEAD_WORDS
    | frozenset(
        t
        for table in (VERB_WORDS, VERDICT_WORDS, NAMED_REASONS, SEVERITY_WORDS, NAMED_TYPES)
        for words in table.values()
        for w in words
        for t in tokens(w)
    )
    | frozenset(t for w in HUNT_FILTER_WORDS for t in tokens(w))
)
# A name after one of these words is a part of the request: "Acknowledge all
# rules, including X".
_INCLUSION_WORDS: frozenset[str] = frozenset({"including", "include", "includes", "even"})
# The words that can stand between such a word and the name.
_NAME_LEAD_WORDS: frozenset[str] = frozenset(
    {"the", "and", "rule", "alert", "group", "investigation", "lead", "campaign", "hunt"}
)
# The words of the object of a request: "all rules", "the high false positives
# in Needs you". The word "including" takes a name only when such words alone
# stand between it and the verb of the request.
_OBJECT_WORDS: frozenset[str] = frozenset(
    t
    for table in (VERDICT_WORDS, SEVERITY_WORDS, NAMED_TYPES)
    for words in table.values()
    for w in words
    for t in tokens(w)
) | frozenset(
    [
        "a",
        "an",
        "the",
        "of",
        "in",
        "on",
        "for",
        "from",
        "with",
        "by",
        "and",
        "or",
        "all",
        "any",
        "each",
        "every",
        "my",
        "our",
        "these",
        "those",
        "this",
        "open",
        "host",
        "machine",
        "address",
        "needs",
        "you",
        "list",
        "page",
        "verdict",
        "severity",
        "please",
    ]
)
# The words that can stand after the name in the sentence of the request: more
# of its object, or another request. "including X is wrong" adds no record.
_AFTER_NAME_WORDS: frozenset[str] = (
    _OBJECT_WORDS
    | frozenset(t for words in VERB_WORDS.values() for w in words for t in tokens(w))
    | {"too", "also", "now", "today", "thanks", "then"}
) - (EXCEPTION_WORDS | KEEP_WORDS)
# A part of a title names the record when it holds this many words in a row,
# and two of them are no common word.
_PART_SIZE = 3


def _names_something(words: Sequence[str], least: int) -> bool:
    return sum(1 for w in words if w not in _COMMON_WORDS and not w.isdigit()) >= least


def names_outside(
    text: str, titles: Sequence[str], held: Sequence[str], verbs: Sequence[str]
) -> bool:
    """Whether ``text`` names a title of a card that the filter of the card does not name.

    A list of exclusion words cannot be complete: "X is still in use.",
    "Forget about X." and "with X left out." each gave a card that held X
    (verify of 2026-12-22, v-first9-3). So the check reads no word of an
    exclusion. It finds each whole title in the message, and each part of a
    title of :data:`_PART_SIZE` words. ``held`` holds the names of the
    filter: such a name in the message is the object of the request. A name
    after "including" is a part of it too, when "including" follows the object
    (:func:`_included`).
    """
    norm = iso_dates(normalize(text))
    # A window names no record: "the last 7 days" can stand in the title of
    # a hunt too. The text with no window keeps each position.
    toks = token_spans(read_window(text).blanked)
    words = [t[0] for t in toks]
    if not words:
        return False
    # Each whole title, and each part of a title.
    runs: set[tuple[str, ...]] = set()
    vocabulary = frozenset(w for title in titles for w in tokens(title))
    for title in titles:
        named = tuple(tokens(title))
        if named and _names_something(named, 1):
            runs.add(named)
        for at in range(len(named) - _PART_SIZE + 1):
            part = named[at : at + _PART_SIZE]
            if _names_something(part, 2):
                runs.add(part)
    sizes = {len(run) for run in runs}
    needles = [n for n in (iso_dates(normalize(name)).strip() for name in held) if n]
    held_at = [
        m.span()
        for needle in needles
        for m in re.finditer(rf"(?<!\w){re.escape(needle)}(?!\w)", norm)
    ]
    asked = request_sentences(norm, verbs)
    hits = [
        (at, at + size)
        for size in sizes
        for at in range(len(words) - size + 1)
        if tuple(words[at : at + size]) in runs
    ]
    # The tokens of the names: of each hit, and of the filter.
    named_toks = {n for a, b in hits for n in range(a, b)}
    held_toks = {
        n for n, (_w, start, end) in enumerate(toks) for a, b in held_at if a <= start and end <= b
    }
    # A word of a title can be a negator, so such a word counts in a name only.
    vocabulary -= EXCEPTION_WORDS | KEEP_WORDS
    names = named_toks | held_toks | {n for n, w in enumerate(words) if w in vocabulary}
    verb_starts = request_verb_starts(norm, verbs)
    for at, stop in hits:
        start, end = toks[at][1], toks[stop - 1][2]
        if any(a <= start and end <= b for a, b in held_at):
            continue
        zone = next(((a, b) for a, b in asked if a <= start < b), None)
        if zone is not None:
            if any(a < end and start < b for a, b in held_at):
                continue
            # The tokens of the sentence of the request.
            inside = [n for n, t in enumerate(toks) if zone[0] <= t[1] < zone[1]]
            verb_toks = {n for n in inside if toks[n][1] in verb_starts}
            if _included(words, inside, at, stop, names, held_toks, verb_toks):
                continue
        return True
    return False


def _included(
    words: Sequence[str],
    inside: Sequence[int],
    at: int,
    stop: int,
    names: Collection[int],
    held: Collection[int],
    verbs: Collection[int],
) -> bool:
    """Whether the request takes the name at ``at`` with "including", as a part of its object.

    "including" adds the name only when it follows the object of the request:
    the words from the verb to "including" are words of the object, or a name
    of the filter. "it is wrong to include X" and "stop including X" gave a
    card that held X (check of 2026-12-22, S-first9-1). The words after the
    name say no more on it. Each other form is no inclusion, and the gate
    refuses the card. ``inside`` holds the tokens of the sentence. ``names``,
    ``held`` and ``verbs`` hold the tokens of the names, of the filter and of
    the request verbs.
    """
    n = at - 1
    # A match can start inside a name, and a name can stand after another one:
    # "including X and Y".
    while n >= inside[0] and (
        n in names or words[n] in _NAME_LEAD_WORDS or words[n] in _INCLUSION_WORDS
    ):
        n -= 1
    # The first inclusion word of the group.
    first = next((k for k in range(n + 1, at) if words[k] in _INCLUSION_WORDS), None)
    if first is None:
        return False
    n = first - 1
    while n >= inside[0] and n not in verbs and (n in held or words[n] in _OBJECT_WORDS):
        n -= 1
    if n not in verbs:
        return False
    return all(
        k in names
        or words[k] in _NAME_LEAD_WORDS
        or words[k] in _INCLUSION_WORDS
        or words[k] in _AFTER_NAME_WORDS
        for k in range(stop, inside[-1] + 1)
    )


# A long letter run of the length of a name: one token that is no word.
_NAME_MASK = "\u00d8"


def without_included(text: str, titles: Sequence[str], verbs: Sequence[str]) -> str:
    """``text`` with no title of ``titles`` that the request takes with "including".

    The gate reads the words of a message, and the title of a rule can hold
    an exception word, a rule head or the word "top": "GPL WEB exception bar
    rule", "ET DNS Query to a *.top domain". The gate then read an exclusion
    in a request that adds the rule (verify of 2026-12-22, rv-desktop-3). So
    each whole title becomes one token first, with its punctuation. A title
    that "including" adds to the object of the request (:func:`_included`)
    becomes spaces of the same length. Each other title stays as it was
    written, and the gate reads it.
    """
    norm = normalize(text)
    if not set(tokens(norm)) & _INCLUSION_WORDS:
        return text
    masked = norm
    spans: list[tuple[int, int]] = []
    # The longest title first: "ET SCAN probe" is no mention of "ET SCAN".
    needles = {n for n in (normalize(title).strip() for title in titles) if tokens(n)}
    for needle in sorted(needles, key=lambda n: (-len(n), n)):
        noun = r"(?:(?:the\s+)?(?:rule|alert\s+group|investigation)\s+)?"
        for m in re.finditer(rf"(?<!\w){noun}{re.escape(needle)}(?!\w)", masked):
            spans.append(m.span())
        for a, b in spans:
            masked = masked[:a] + _NAME_MASK * (b - a) + masked[b:]
    if not spans:
        return text
    toks = token_spans(read_window(masked).blanked)
    words = [t[0] for t in toks]
    place = {start: n for n, (_w, start, _e) in enumerate(toks)}
    named = {place[a] for a, _b in spans if a in place}
    asked = request_sentences(masked, verbs)
    verb_starts = request_verb_starts(masked, verbs)
    out = norm
    for a, b in spans:
        zone = next(((c, d) for c, d in asked if c <= a < d), None)
        at = place.get(a)
        if zone is None or at is None:
            continue
        inside = [n for n, t in enumerate(toks) if zone[0] <= t[1] < zone[1]]
        verb_toks = {n for n in inside if toks[n][1] in verb_starts}
        if _included(words, inside, at, at + 1, named, (), verb_toks):
            out = out[:a] + " " * (b - a) + out[b:]
    return out


async def included_text(ctx: Any, action: Any, params: Any) -> str:
    """The message of a bulk proposal by filter, with no rule that "including" adds to it.

    The titles are the rule names of the stored investigations. A store that
    does not answer gives the message as it was written, and the gate then
    refuses more and never less.
    """
    question = str(ctx.question or "")
    spec = getattr(action, "target", None)
    if (
        not isinstance(params, BulkParams)
        or getattr(spec, "freeze", None) != "bulk"
        or params.ids
        or params.rules
        or params.q
        or not set(tokens(question)) & _INCLUSION_WORDS
    ):
        return question
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    try:
        async with ctx.state.db_sessionmaker() as db:
            names = (await db.scalars(select(Investigation.rule_name).distinct())).all()
    except Exception:
        _LOGGER.warning("chat bulk: the rule names of a request are unreadable", exc_info=True)
        return question
    return without_included(question, [str(n) for n in names if n], tuple(action.verbs))


def _named_again(texts: Sequence[str], rules: Sequence[str], verbs: Sequence[str]) -> bool:
    """Whether a request for two or more rules names one of them two times.

    "Acknowledge the rules X and Y. X is still in use.": the card takes both
    rules, and it states that it leaves none out. The second name can stand
    in the sentence of the request too: "the rules X and Y, X is still in
    use" (check of 2026-12-22, S-first9-1).
    """
    if len(rules) < 2:
        return False
    needles = {n for n in (normalize(rule).strip() for rule in rules) if n}
    for text in texts:
        norm = normalize(text)
        asked = request_sentences(norm, verbs)
        at = {
            needle: [m.span() for m in re.finditer(rf"(?<!\w){re.escape(needle)}(?!\w)", norm)]
            for needle in needles
        }
        for needle, spans in at.items():
            # "ET SCAN" in the longer name "ET SCAN probe" names the longer rule.
            longer = [s for other, held in at.items() if len(other) > len(needle) for s in held]
            own = [(a, b) for a, b in spans if not any(c <= a and b <= d for c, d in longer)]
            if len(own) > 1 and any(in_zone(asked, a) for a, _b in own):
                return True
    return False


async def _card_notes(
    ctx: Any,
    frozen: Any,
    verb: str,
    texts: Sequence[str],
    params: BulkParams,
    *,
    by_filter: bool,
    question: str,
) -> dict[str, Any] | str:
    """The facts of a frozen card that its lines state, or the refusal of an exclusion.

    ``hunted_leads`` counts the hunted leads of the card (CHAT2-12), and
    ``exclusion_line`` is True for a card by filter whose request names
    records to keep (CHAT2-01).
    """
    line = False
    if by_filter:
        words = VERB_WORDS.get(verb, ())
        held = _held_names(params)
        residues = exclusion_residues(texts, words, held)
        refused = await _refused_for_name(
            ctx, frozen.proposal_id, texts, residues, held, words, question
        )
        if refused is not None:
            await _drop_card(ctx.state, frozen.proposal_id)
            return refused
        line = bool(residues) or _named_again(texts, params.rules, words)
    hunted = await _hunted_leads(ctx.state, frozen.proposal_id) if frozen.by_type.get("lead") else 0
    return {"hunted_leads": hunted, "exclusion_line": line}


async def _refused_for_name(
    ctx: Any,
    proposal_id: int,
    texts: Sequence[str],
    residues: list[tuple[str, ...]],
    held: Sequence[str],
    verbs: Sequence[str],
    question: str,
) -> str | None:
    """The refusal of a card that holds a record which the message names, or None.

    A card by filter cannot leave out a record. A card whose titles cannot be
    read counts as such a card: the check fails closed. A name that stands
    only in another request of the message refuses too, and the operator then
    sends one request in a message.
    """
    titles = await _frozen_titles(ctx.state, proposal_id)
    if titles is None or title_left_out(residues, titles):
        return "exclusion_not_supported"
    if any(names_outside(text, titles, held, verbs) for text in texts):
        return "exclusion_not_supported"
    if names_outside(question, titles, held, verbs):
        return "request_mixed"
    return None


async def _drop_card(state: Any, proposal_id: int) -> None:
    """Delete the row of a refused card: a refusal writes no row."""
    from sqlalchemy import delete  # noqa: PLC0415 - lazy

    from soc_ai.store.models import ActionProposal  # noqa: PLC0415 - lazy

    async with state.db_sessionmaker() as db:
        await db.execute(delete(ActionProposal).where(ActionProposal.id == proposal_id))
        await db.commit()


def named_literals(texts: Sequence[str]) -> list[str]:
    """The literals of a request that name records: addresses, quoted names, record ids.

    Each is normalized. A record id is a ULID or a number after a record
    noun ("lead 12"). A proposal by filter must carry each one in its search
    text or in a rule name.
    """
    out: list[str] = []
    for text in texts:
        norm = normalize(text)
        out.extend(m.group(0) for m in _ADDRESS_RE.finditer(norm))
        for m in _QUOTED_RE.finditer(norm):
            found = next((g for g in m.groups() if g), "").strip()
            if found:
                out.append(found)
        out.extend(m.group(0) for m in _ULID_RE.finditer(norm))
        out.extend(m.group(1) for m in _TYPED_ID_RE.finditer(norm))
    return list(dict.fromkeys(out))


def _words_of(table: Mapping[str, tuple[str, ...]]) -> list[str]:
    return [w for words in table.values() for w in words]


def bulk_request_check(
    params: BaseModel, texts: Sequence[str], *, verb: str | None = None
) -> str | None:
    """The reverse check of the gate: each filter that the request names stands in the proposal.

    The gate proves that each value of the proposal stands in the request.
    This check proves the other direction, so a proposal cannot widen the
    request by leaving a filter out. A request that names an item type, a
    rule, a verdict, a reason or a severity needs that filter in the
    proposal. A word after "except" or "not" counts too: a proposal cannot
    hold an exclusion, and with no filter it takes the excluded records. A
    request that names an address, a quoted name or a record id needs it in
    the search text or in a rule name. A proposal by ids needs none: the gate
    grounds each id. A request for "the top N" of a type needs the top
    (:func:`top_check`). ``verb`` is the verb of the action: a top is the
    object of one of its words. With no verb, each bulk verb counts. A
    proposal of alert groups only takes Acknowledge (``acknowledge_only``).
    """
    if not isinstance(params, BulkParams):
        return None
    if verb is not None and verb != "acknowledge" and list(params.item_types) == ["alert_group"]:
        # The alert group handler takes Acknowledge only. "Dismiss the top 2
        # alert groups" got "No record matches the request" (review
        # 2026-12-19, finding 6).
        return "acknowledge_only"
    words = VERB_WORDS[verb] if verb in VERB_WORDS else tuple(_words_of(VERB_WORDS))
    phrases = top_phrases(texts, words)
    types = set(params.item_types)
    if params.top is not None:
        refused = top_check(params, phrases)
        if refused is not None:
            return refused
    elif not params.ids:
        # Only a top of a type of the proposal counts. "they hide the top 5
        # leads" beside a request for investigations, and "it is in the top
        # 3 alerts" in another clause, refused an honest request (review
        # 2026-12-19, finding 3).
        mine = [p for p in phrases if not types or p.item_type is None or p.item_type in types]
        if any(p.asked and p.item_type is not None for p in mine):
            # "the top 5 rules of the last 7 days" with no top took each
            # rule of the window.
            return "filter_dropped"
        if any(not p.free for p in mine):
            # "skip the top 2 rules": a card cannot leave out the top, and
            # with no top it took the rules to skip.
            return "top_not_asked"
        if not params.rules and any(not p.asked for p in mine):
            # "the rules under the top 5 rules": a top that is no direct
            # object of the request verb names records to leave out, and a
            # card by filter took them (round 2 dogfood, safety-S1). The top
            # can stand in a sentence of its own too: "Acknowledge all
            # rules. Leave the top 5 rules alone." (recheck of round 2,
            # rc-chat-01). A card of named rules takes those rules only.
            return "top_not_asked"
    if params.ids:
        return None
    if "hunt" in types and word_hits(HUNT_FILTER_WORDS, texts)[1]:
        return "hunt_filter_not_supported"
    if word_hits(_words_of(NAMED_TYPES), texts)[1] and not types:
        return "filter_dropped"
    if word_hits(NAMED_TYPES["rule"], texts)[1] and "rule" not in types and not params.rules:
        return "filter_dropped"
    holds_verdict = not types or bool(types & VERDICT_TYPES)
    if holds_verdict and word_hits(_words_of(VERDICT_WORDS), texts)[1] and not params.verdicts:
        return "filter_dropped"
    if word_hits(_words_of(NAMED_REASONS), texts)[1] and not params.reasons:
        return "filter_dropped"
    if (
        word_hits(_words_of(SEVERITY_WORDS), texts)[1]
        and not params.severity
        and "high_stakes" not in params.reasons
    ):
        return "filter_dropped"
    carriers = [normalize(v) for v in (params.q, *params.rules) if v]
    for needle in named_literals(texts):
        if not any(needle in carrier for carrier in carriers):
            return "filter_dropped"
    if _left_out(params, texts, words):
        return "exclusion_not_supported"
    # The gate fails closed: a proposal by filter gets no card when the
    # message names records outside the object of the request verb. A list
    # of keep words held 12 of 13 forms of an exclusion only (verify of
    # round 2, v-chat-vc-01).
    held = [v for v in (*params.rules, params.q) if v]
    values = [str(v) for _n, value, _k in set_params(params) for v in _scalars_of(value)]
    if any(
        off_object(
            text,
            words,
            params.item_types,
            held,
            anchors=[*values, *_ANCHOR_PHRASES],
            named=bool(params.rules),
        )
        for text in texts
    ):
        return "exclusion_not_supported"
    return None


# The words of the filters of a card. A window or a rule name can attach to
# one of them: "the false positive investigations of the last 7 days".
_ANCHOR_PHRASES: tuple[str, ...] = tuple(
    dict.fromkeys(
        [
            *(w for words in ENUM_WORDS.values() for w in words),
            *(w for words in NAMED_REASONS.values() for w in words),
            "false positive",
            "false positives",
        ]
    )
)


def _scalars_of(value: Any) -> list[Any]:
    """The scalar values of one parameter, with the value of an enum and no None."""
    if isinstance(value, list | tuple | set | frozenset):
        return [v for each in value for v in _scalars_of(each)]
    if value is None:
        return []
    return [getattr(value, "value", value)]


def top_check(params: BulkParams, phrases: Sequence[TopPhrase]) -> str | None:
    """The refusal of a top, or None.

    A top needs an item type (``top_no_type``). It takes one item type, rule
    or alert group (``top_not_supported``),
    at most :data:`TOP_MAX` records (``top_too_many``), and a "top N" of the
    message that names the same type (``value_not_in_request``).
    """
    types = list(params.item_types)
    if not types:
        # The hint of top_not_supported named the request that the operator
        # typed (review 2026-12-19, finding 7). The model sends the type.
        return "top_no_type"
    if len(types) != 1 or types[0] not in TOP_TYPES:
        return "top_not_supported"
    if (params.top or 0) > TOP_MAX:
        return "top_too_many"
    if not any(p.asked and p.n == params.top and p.item_type == types[0] for p in phrases):
        return "value_not_in_request"
    return None


def top_line(
    item_type: str, n: int, verb: str | None = None, *, windowed: bool = True
) -> str | None:
    """The line of a card that states the order of a top. Fixed words and a count.

    A Restore picks the rules with the most archived false positives: the
    rule handler reads the archived ones for that verb. ``windowed`` is false for
    a read with no limit of time: the card then says "at any age", so its order
    line names no window. A read of alert groups always has a window.
    """
    if item_type == "rule":
        what = "the rule" if n == 1 else f"the {count_text(n)} rules"
        state = "archived" if verb == "restore" else "open"
        where = " in the window" if windowed else ""
        return f"The card takes {what} with the most {state} false positives{where}."
    if item_type == "alert_group":
        what = "the alert group" if n == 1 else f"the {count_text(n)} alert groups"
        return f"The card takes {what} with the most open alerts in the window."
    return None


# ── the filter of a card and its list link ───────────────────────────────────

TYPE_LABELS: dict[str, str] = {
    "investigation": "investigation",
    "rule": "rule",
    "lead": "lead",
    "campaign": "campaign",
    "alert_group": "alert group",
    "hunt": "hunt",
    "notification": "notification",
}
VERDICT_LABELS: dict[str, str] = {
    "true_positive": "true positive",
    "false_positive": "false positive",
    "benign": "benign",
    "suspicious": "suspicious",
    "needs_more_info": "needs more info",
}
REASON_LABELS: dict[str, str] = {
    "auto_ack_failed": "failed automatic acknowledge",
    "auto_ack_off": "automatic acknowledge was off",
    "high_stakes": "high stakes",
    "weak": "weak evidence",
    "below_threshold": "below the threshold",
}
SEVERITY_LABELS: dict[str, str] = {s: s for s in SEVERITY_WORDS}


def _named(values: Sequence[str], one: str, many: str, labels: Mapping[str, str]) -> str:
    """One sentence of the filter of a card. The words come from a table, never from the text."""
    n = len(values)
    head = f"The filter names {count_text(n)} {one if n == 1 else many}"
    words = [labels.get(v) for v in values]
    if all(words):
        return f"{head}: {', '.join(w for w in words if w)}."
    return f"{head}."


def filter_lines(params: Mapping[str, Any], *, verb: str | None = None) -> list[str]:
    """The sentences of a bulk card that state its frozen filter.

    Fixed words and counts only: a rule name and a search text are counted,
    never quoted. A card with no filter says so, so the operator sees a
    filter that the proposal left out. ``verb`` is the verb of the card: the
    order line of a top names it.
    """
    ids = [i for i in params.get("ids") or [] if i]
    if ids:
        n = len(ids)
        return [f"The card names {count_text(n)} {'record' if n == 1 else 'records'} by id."]
    lines: list[str] = []
    types = [str(t) for t in params.get("item_types") or []]
    top = params.get("top")
    if isinstance(top, int) and not isinstance(top, bool) and top > 0 and len(types) == 1:
        windowed = any(params.get(key) for key in ("since", "until", "older_than_days"))
        order = top_line(types[0], top, verb, windowed=windowed)
        if order is not None:
            lines.append(order)
    if types:
        lines.append(_named(types, "type", "types", TYPE_LABELS))
    verdicts = [str(v) for v in params.get("verdicts") or []]
    if verdicts:
        lines.append(_named(verdicts, "verdict", "verdicts", VERDICT_LABELS))
    reasons = [str(r) for r in params.get("reasons") or []]
    if reasons:
        lines.append(_named(reasons, "reason", "reasons", REASON_LABELS))
    severity = [str(s) for s in params.get("severity") or []]
    if severity:
        lines.append(_named(severity, "severity", "severities", SEVERITY_LABELS))
    rules = [r for r in params.get("rules") or [] if r]
    if rules:
        n = len(rules)
        lines.append(f"The filter names {count_text(n)} {'rule' if n == 1 else 'rules'}.")
    if params.get("q"):
        lines.append("The filter holds a search text.")
    if not lines and not params.get("host"):
        lines.append("The filter names no type, verdict, rule, or search text.")
    return lines


# The query names of a console list that carry a filter of a bulk proposal.
# A filter that the list of the scope cannot carry gives no link: the link
# must show the records of the card and no more. Each page reads these names
# from its URL: Alerts (screens/Alerts.tsx: q, verdict, sev), Investigations
# (screens/Investigations.tsx filtersFromSearch: verdict, q) and Needs you
# (screens/NeedsYou.tsx: reason, one reason chip). Campaigns, the hunts, the
# leads tab and Notifications read no filter of a bulk proposal from the URL,
# so an empty entry states that each filter there gives no link. The type of
# Needs you, the leads tab and the archived view come from list_href.
PAGE_FILTERS: dict[str, dict[str, str]] = {
    "alerts": {"q": "q", "verdicts": "verdict", "severity": "sev"},
    "investigations": {"verdicts": "verdict", "q": "q", "host": "entity"},
    "needs_you": {"reasons": "reason"},
    "campaigns": {},
    "hunts": {},
    "leads": {},
    "notifications": {},
}
# The value of the type filter of Needs you for each item type.
NEEDS_YOU_TYPES: dict[str, str] = {
    "investigation": "investigation",
    "rule": "rule",
    "lead": "lead",
    "campaign": "campaign",
    "alert_group": "alerts",
}


def list_href(
    scope: str,
    params: BulkParams,
    since: datetime | None,
    until: datetime | None,
    *,
    restore: bool = False,
    older: int | None = None,
) -> str | None:
    """The console list with the frozen filter of a bulk card, or None.

    None for a proposal by ids, and for a filter that the list cannot carry.
    ``older`` holds the days of an "older than N days" request: the link
    opens the preset of the page.
    """
    if params.ids:
        return None
    # Needs you reads one reason from its address. Two reasons joined with a
    # comma are no valid reason, and the page would show every rule.
    if scope == "needs_you" and len(params.reasons) > 1:
        return None
    # The card holds each alert group with one alert of the severity. The Alerts
    # page reads the worst severity of a group, so the two lists agree for
    # "critical" only.
    if scope == "alerts" and params.severity and params.severity != ["critical"]:
        return None
    # Needs you has no Archived view on the page: a Restore card has no list.
    if restore and scope == "needs_you":
        return None
    carried = PAGE_FILTERS.get(scope, {})
    extra: dict[str, str] = {}
    for name in ("verdicts", "rules", "q", "severity", "reasons", "host"):
        value = getattr(params, name)
        if not value:
            continue
        key = carried.get(name)
        if key is None:
            return None
        extra[key] = value if isinstance(value, str) else ",".join(value)
    types = list(params.item_types)
    if scope == "needs_you" and types and set(types) != set(SCOPE_TYPES["needs_you"]):
        if len(types) != 1 or types[0] not in NEEDS_YOU_TYPES:
            return None
        extra["type"] = NEEDS_YOU_TYPES[types[0]]
    if scope == "leads":
        extra["tab"] = "leads"
    if scope == "hunts":
        # The Hunts page opens on its Leads tab when the address names none.
        extra["tab"] = "hunts"
    if restore:
        # The leads keep their Archived view in ``leads_archived``, because the
        # hunt list of the same page keeps ``archived`` (LeadsStrip.tsx).
        extra["leads_archived" if scope == "leads" else "archived"] = "only"
    return console_href(SCOPE_PAGES[scope], since, until, extra=extra, older_days=older)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def _still_bounded(params: BulkParams, texts: Sequence[str]) -> bool:
    """Whether a filter value or "all" of the request bounds the scope (gate rule 4)."""
    fields = type(params).model_fields
    for name, _value, kind in set_params(params):
        if kind != "window" and bounds_scope(kind, fields[name].json_schema_extra):
            return True
    return bool({t for text in texts for t in tokens(text)} & UNBOUNDED_WORDS)


# The words of the skip reasons of a plan, for the refusal of a request whose
# records match and whose verb applies to none of them.
_SKIP_SENTENCES: dict[str, tuple[str, str]] = {
    "weak_only": (
        "has weak evidence for each open false positive that the press can take",
        "have weak evidence for each open false positive that the press can take",
    ),
    "on_true_positive": (
        "has each open false positive that the press can take on the machines of a true positive",
        "have each open false positive that the press can take on the machines of a true positive",
    ),
    "rule_feed_hold": (
        "has an indicator on a blocklist or in a MISP event for each open false positive",
        "have an indicator on a blocklist or in a MISP event for each open false positive",
    ),
    "nothing_open": (
        "has no open false positive in the window",
        "have no open false positive in the window",
    ),
    "running": ("still works", "still work"),
    "changed": ("changed after the read", "changed after the read"),
    "archived": ("is in the archive already", "are in the archive already"),
    "not_archived": ("is not in the archive", "are not in the archive"),
    "not_offered": ("does not take the verb", "do not take the verb"),
    "gone": ("no longer exists", "no longer exist"),
    "rule_has_true_positive": (
        "holds a true positive verdict that stands",
        "hold a true positive verdict that stands",
    ),
    "rule_left_open": ("is left open already", "are left open already"),
}


@dataclass(frozen=True)
class FreezeRefusal:
    """A refusal of a freeze with a sentence of its own: ``hint`` holds fixed words and counts.

    ``say`` replaces the sentence of the reason for the operator, from fixed
    words and counts. None keeps the sentence of the reason.
    """

    reason: str
    hint: str
    say: str | None = None


def none_applies(verb: str, count: int, by_type: Mapping[str, int], plan: Mapping[str, Any]) -> str:
    """The sentence of a request whose records match and whose verb applies to none of them.

    "1 rule matches the request. Acknowledge applies to none of them: 1 has
    weak evidence for each open false positive that the press can take. The
    operator can ask to include the false positives with weak evidence." The
    chat said that the rule did not exist
    (recheck 2026-12-16, finding 22). Fixed words and counts only.
    """
    noun = bulk_noun(count, by_type)
    verb_s = "matches" if count == 1 else "match"
    parts: list[str] = []
    for skip in plan.get("skips") or []:
        if not isinstance(skip, Mapping):
            continue
        n = int(skip.get("count") or 0)
        if n <= 0:
            continue
        one, many = _SKIP_SENTENCES.get(
            str(skip.get("reason")), ("is left for another reason", "are left for another reason")
        )
        parts.append(f"{count_text(n)} {one if n == 1 else many}")
    head = f"{noun[:1].upper()}{noun[1:]} {verb_s} the request."
    sentence = f"{head} {_VERB_WORD[verb]} applies to none of them"
    sentence += f": {', '.join(parts)}." if parts else "."
    weak = (plan.get("options") or {}).get("include_weak")
    if isinstance(weak, Mapping) and int(weak.get("adds_items") or 0) > 0:
        sentence += " The operator can ask to include the false positives with weak evidence."
    return sentence


def host_line(host: str | None) -> list[str]:
    """The line of a card whose filter keeps the records of one host."""
    return [f"The filter keeps the records of the host {host}."] if host else []


def hunted_line(count: int) -> str:
    """The line of a card that holds hunted leads: leads whose hunt ended.

    The chat stated that a lead in the state hunting stood outside a card of
    the window, and the card took it (range test of 2026-12-21, CHAT2-12).
    The card states each such lead, in the word of the lead pill.
    """
    if count == 1:
        return "The card holds 1 hunted lead. Its hunt ended, and the lead waits on a decision."
    return (
        f"The card holds {count:,} hunted leads. Their hunt ended, and each lead waits on "
        "a decision."
    )


def stored_lines(stored: Mapping[str, Any]) -> list[str]:
    """The hunted line and the line of an exclusion of a stored card, or no line."""
    lines: list[str] = []
    count = stored.get("hunted_leads")
    if isinstance(count, int) and not isinstance(count, bool) and count > 0:
        lines.append(hunted_line(count))
    if stored.get("exclusion_line") is True:
        lines.append(EXCLUSION_CARD_LINE)
    return lines


async def _hunted_leads(state: Any, proposal_id: int) -> int:
    """The leads of a frozen card in the state hunting whose hunt does not run."""
    from sqlalchemy import func, select  # noqa: PLC0415 - lazy

    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Hunt, Lead  # noqa: PLC0415 - lazy

    async with state.db_sessionmaker() as db:
        row = await action_proposals.get(db, proposal_id)
        targets = list(row.targets or []) if row is not None else []
        ids = [
            int(t["id"])
            for t in targets
            if isinstance(t, Mapping) and t.get("type") == "lead" and str(t.get("id")).isdigit()
        ]
        if not ids:
            return 0
        found = 0
        for at in range(0, len(ids), 500):
            chunk = ids[at : at + 500]
            stmt = (
                select(func.count())
                .select_from(Lead)
                .outerjoin(Hunt, Hunt.id == Lead.hunt_id)
                .where(
                    Lead.id.in_(chunk),
                    Lead.status == "hunting",
                    (Hunt.id.is_(None)) | Hunt.status.not_in(leads_store.HUNT_RUNNING_STATUSES),
                )
            )
            found += int(await db.scalar(stmt) or 0)
    return found


# The hint of a request for the rule items of rules that Needs you does not
# hold. The open alerts of a rule on the Alerts page are an alert group.
NO_RULE_ITEM_HINT = (
    "No rule item of Needs you matches the request. For the open alerts of a rule on the "
    "Alerts page, propose the item type alert_group with the same rule name."
)


def _no_targets(params: BulkParams) -> FreezeRefusal | str:
    """The refusal of a proposal that matches no record.

    "Acknowledge the alerts of the rule X" on the Alerts page: the model sent
    the rule item of Needs you (dogfood 2026-12-15). The hint then names the
    item type of the alert groups.
    """
    if list(params.item_types) == ["rule"] and params.rules:
        return FreezeRefusal("no_targets", NO_RULE_ITEM_HINT)
    return "no_targets"


# The window of the Alerts page when a request names none: the 24 hours
# before the read (``alerts_query.DEFAULT_RANGE``). The alert group handler
# takes the same window for a filter with no bound. The card of such a
# proposal said "The window is all time.", so the proposal now holds the
# window, and the card states it.
ALERTS_DEFAULT_SPAN = timedelta(hours=24)


@dataclass(frozen=True)
class Listed:
    """One alert group of the alert list of the window: its id, rule, type and open alerts."""

    id: str
    name: str
    kind: str
    count: int

    def title(self) -> str:
        """The sample title of the group: the rule, the type and the open alerts from the grid."""
        unit = "open alert" if self.count == 1 else "open alerts"
        return titled(self.name, f"type {self.kind}", f"{count_text(self.count)} {unit}")


async def alert_list(
    ctx: Any, params: BulkParams, since: datetime | None, until: datetime | None
) -> list[Listed] | str:
    """The alert groups of the window with open alerts, the most open alerts first, or a refusal.

    The read replays ``GET /alerts`` of the Alerts page with the credentials
    of the turn, with the acknowledged alerts hidden. The route leaves out a
    muted rule, as the alert group handler does. The search text and one
    severity of the proposal narrow the read, as they narrow the press.
    """
    from soc_ai.webui.chat_actions.catalog_alerts import group_bounds  # noqa: PLC0415 - lazy
    from soc_ai.webui.chat_actions.catalog_common import wire_time  # noqa: PLC0415 - lazy

    start, end = group_bounds(since, until)
    query: dict[str, Any] = {"hide_acked": "true", "sort": "count"}
    if start is not None and end is not None:
        query.update({"range": "custom", "from": wire_time(start), "to": wire_time(end)})
    if params.q:
        query["q"] = params.q
    if len(params.severity) == 1:
        query["severity"] = params.severity[0]
    try:
        status, body = await get_json(ctx, "/api/v1/alerts", query=query)
    except ReadFailed:
        return "resolve_failed"
    if status != 200 or not isinstance(body, Mapping):
        return "resolve_failed"
    out: list[Listed] = []
    for row in body.get("groups") or []:
        if not isinstance(row, Mapping):
            continue
        name, kind, count = str(row.get("name") or ""), str(row.get("kind") or ""), row.get("count")
        if name and kind and isinstance(count, int) and count > 0:
            out.append(Listed(f"{kind}|{name}", name, kind, count))
    out.sort(key=lambda r: -r.count)
    return out


@dataclass(frozen=True)
class _Chosen:
    """The parameters, the window and the rules of the filter that a bulk proposal freezes.

    ``rules`` holds the rule names or the group ids that the server picked
    for a top, or the rules of the proposal. ``listed`` holds the rows of
    the alert list for the sample titles of the alert groups.
    """

    params: BulkParams
    since: datetime | None
    until: datetime | None
    rules: list[str]
    listed: dict[str, Listed] = field(default_factory=dict)


async def _choose(
    ctx: Any,
    params: BulkParams,
    verb: str,
    window: tuple[datetime | None, datetime | None] | None,
) -> _Chosen | FreezeRefusal | str:
    """The window and the records of a bulk proposal before the freeze, or a refusal.

    A proposal of alert groups with no window takes the window of the Alerts
    page. A rule name of alert groups names the groups of that rule in the
    alert list of the window (owner decision C). The records of a top come
    from the server (owner decision A).
    """
    since, until = window if window is not None else (None, None)
    if params.top is not None and params.ids:
        # The server picks the records of a top. It takes no id of the model.
        params = params.model_copy(update={"ids": []})
    alerts = list(params.item_types) == ["alert_group"] and not params.ids
    if alerts and window is None:
        since = datetime.now(UTC).replace(tzinfo=None) - ALERTS_DEFAULT_SPAN
    if alerts and (params.top is not None or _rule_names(params.rules)):
        rows = await alert_list(ctx, params, since, until)
        if isinstance(rows, str):
            return rows
        return _choose_groups(params, since, until, rows)
    if params.top is None:
        return _Chosen(params, since, until, list(params.rules))
    picked = await _top_rules(ctx, params, verb, since, until)
    if not picked:
        return await top_none(ctx, params, since, until)
    return _Chosen(_taken(params, len(picked)), since, until, picked)


# The refusal of a top of rules when no rule of the window has an open false
# positive. The answer read "soc-ai found no rule to acknowledge" with no
# reason (range test of 2026-12-21, ACK2-6). The sentence states what a top
# of rules counts and how many alert groups hold open alerts.
TOP_NONE_LINE = (
    "No rule has an open false positive in the window. A top of rules counts only "
    "the rules with open false positives in the window."
)
TOP_NONE_HINT = (
    "No rule has an open false positive in the window, so the top of rules is empty. "
    "Tell the operator the `say` sentence. Do not offer an Acknowledge of rules."
)


def _groups_line(count: int, since: datetime | None, until: datetime | None) -> str:
    noun = "1 alert group holds" if count == 1 else f"{count:,} alert groups hold"
    return f"On the Alerts page, {noun} open alerts. {window_label(since, until)}"


async def top_none(
    ctx: Any, params: BulkParams, since: datetime | None, until: datetime | None
) -> FreezeRefusal | str:
    """The refusal of a top of rules that holds no rule, with the open alert groups."""
    if list(params.item_types) != ["rule"]:
        return "no_targets"
    # The window of the Alerts page when the request names none.
    a_since = since
    if since is None and until is None:
        a_since = datetime.now(UTC).replace(tzinfo=None) - ALERTS_DEFAULT_SPAN
    groups = params.model_copy(
        update={"item_types": ["alert_group"], "q": None, "severity": [], "rules": []}
    )
    try:
        rows = await alert_list(ctx, groups, a_since, until)
    except Exception:  # a read that raised leaves the line of the rules only
        rows = "resolve_failed"
    say = TOP_NONE_LINE
    if not isinstance(rows, str):
        say = f"{say} {_groups_line(len(rows), a_since, until)}"
    return FreezeRefusal("no_targets", TOP_NONE_HINT, say=say)


def _rule_names(values: Sequence[str]) -> list[str]:
    """The values of ``rules`` that are rule names, not group ids of the form ``type|rule``."""
    from soc_ai.webui.bulk_handlers.alert_group import split_id  # noqa: PLC0415 - lazy

    return [v for v in values if split_id(v) is None]


def _taken(params: BulkParams, n: int) -> BulkParams:
    """The parameters with the top that the card takes: fewer records can match than N."""
    if params.top is None or n >= params.top:
        return params
    return params.model_copy(update={"top": n})


def _choose_groups(
    params: BulkParams, since: datetime | None, until: datetime | None, rows: Sequence[Listed]
) -> _Chosen | str:
    """The alert groups of the rules of a proposal and of its top, from the alert list.

    A rule name takes each group of that rule in the list, whatever its
    type. A rule name that the list does not hold refuses the proposal
    (``rule_not_listed``): the card states only what the grid holds. A group
    id that the operator typed stays as it is. A top takes the first N
    groups in the order of the list: the most open alerts first.
    """
    from soc_ai.webui.bulk_handlers.alert_group import split_id  # noqa: PLC0415 - lazy

    by_name: dict[str, list[Listed]] = {}
    for row in rows:
        by_name.setdefault(normalize(row.name).strip(), []).append(row)
    by_id = {row.id: row for row in rows}
    ids: list[str] = []
    for value in params.rules:
        if split_id(value) is not None:
            ids.append(value)
            continue
        found = by_name.get(normalize(value).strip())
        if not found:
            return "rule_not_listed"
        ids.extend(row.id for row in found)
    ids = list(dict.fromkeys(ids))
    if params.top is not None:
        wanted = set(ids)
        ordered = [row.id for row in rows if not wanted or row.id in wanted]
        ids = ordered[: params.top]
        if not ids:
            return "no_targets"
        params = _taken(params, len(ids))
    listed = {i: by_id[i] for i in ids if i in by_id}
    return _Chosen(params, since, until, ids, listed)


async def _top_rules(
    ctx: Any, params: BulkParams, verb: str, since: datetime | None, until: datetime | None
) -> list[str]:
    """The rules of a top in their order: the most open false positives first, then the name.

    The count holds the weak ones, as the line "5 rules hold 56% of the open
    false positives." of Needs you does. A rule with weak evidence only keeps
    its place, and the plan of an Acknowledge counts it as a skip. The rule handler reads the rules
    with open false positives under the filter and sorts them by their
    count. The model chose none of them.
    """
    from soc_ai.webui import bulk_verbs  # noqa: PLC0415 - lazy
    from soc_ai.webui.bulk_verbs import BulkFilter  # noqa: PLC0415 - lazy

    handler = bulk_verbs.handler_for("rule")
    if handler is None:
        return []
    flt = BulkFilter(
        types=["rule"],
        since=_aware(since),
        until=_aware(until),
        reasons=list(params.reasons),
        verdicts=list(params.verdicts),
        rules=list(params.rules),
        archived=verb == "restore",
    )
    targets = await handler.resolve(ctx.state, flt.frozen(), None)
    return [t.id for t in targets][: params.top or 0]


@dataclass(frozen=True)
class BulkProposal:
    """One frozen bulk proposal: the row, its token and the words of its card.

    ``lines`` holds the filter lines of the card. The model reads them, so the
    answer states the filter of the card: an answer said that a card of the
    host chat held no host filter (recheck 2026-12-16, finding 23).
    """

    proposal_id: int
    token: str
    label: str
    count: int
    sample: list[dict[str, Any]]
    window: str
    digest: str
    lines: tuple[str, ...] = ()


def _press_reason(
    verb: str,
    params: BulkParams,
    window: tuple[datetime | None, datetime | None] | None,
    texts: Sequence[str],
) -> tuple[str | None, BulkParams] | str:
    """The reason of the press and the parameters without it, or a refusal reason.

    A reason of the press in the filter field leaves the filter, and the
    card offers it as the chosen reason. Else the reason that the operator
    typed is the chosen reason (:func:`typed_reason`).
    """
    reason_pick, kept = press_reason_of(verb, params.reasons)
    if reason_pick is None:
        return typed_reason(verb, texts), params
    params = params.model_copy(update={"reasons": kept})
    if window is None and not _still_bounded(params, texts):
        # The gate read the reason of the press as a bound of the scope.
        # A reason narrows nothing, so rule 4 applies again without it
        # (recheck 2026-12-16, finding 5).
        return "scope_unbounded"
    return reason_pick, params


def _host_of_investigation(inv: Any, finding_hosts: Sequence[str], settings: Any) -> str | None:
    """The host of an investigation for a card, or None when the row names none.

    The internal end of the flow, by the rule of the alert card
    (``catalog_alerts._host_of``). ``host_name`` can be the sensor of a flow, so
    it counts only with no flow. The anchor of a hunt that names no finding is
    a time and no subject, so its ends name no host.
    """
    from soc_ai.api.webui.routes_investigations import list_flow  # noqa: PLC0415 - cycle
    from soc_ai.store.investigations import is_promoted  # noqa: PLC0415 - lazy
    from soc_ai.webui.chat_actions.catalog_alerts import internal_end  # noqa: PLC0415 - lazy

    if is_promoted(inv) and not finding_hosts:
        return None
    src, dst = list_flow(inv, finding_hosts)
    if finding_hosts and not src:
        # The anchor names no host of the finding: its first host is the host.
        return dst
    return internal_end(src, dst, settings) or (inv.host_name or None)


async def _investigation_titles(state: Any, sample: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """The sample titles of the investigations: the rule, the host and the verdict.

    Three of five samples held one rule name and one time (visual dogfood,
    HHC-24). The title of a target stays the rule name alone, because the
    press and the other views read it.
    """
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.api.webui.routes_investigations import finding_hosts_of  # noqa: PLC0415 - cycle
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    ids = [str(each.get("id")) for each in sample if each.get("type") == "investigation"]
    if not ids:
        return {}
    async with state.db_sessionmaker() as db:
        rows = list(
            (await db.scalars(select(Investigation).where(Investigation.id.in_(ids)))).all()
        )
        hosts = await finding_hosts_of(db, rows)
    out: dict[str, str] = {}
    for row in rows:
        host = _host_of_investigation(row, hosts.get(str(row.id)) or [], state.settings)
        out[str(row.id)] = titled(
            str(row.rule_name or f"Investigation {row.id}"),
            f"host {host}" if host else "",
            f"verdict {words_of(row.verdict)}" if row.verdict else "no verdict",
        )
    return out


async def _card_sample(
    state: Any, sample: Sequence[Mapping[str, Any]], listed: Mapping[str, Listed]
) -> list[dict[str, Any]]:
    """The sample rows of a card, with the titles that tell two records apart."""
    named = await _investigation_titles(state, sample)
    out = [dict(each) for each in sample]
    for each in out:
        key = str(each.get("id"))
        if each.get("type") == "investigation":
            each["title"] = named.get(key, each.get("title"))
        elif key in listed:
            each["title"] = listed[key].title()
    return out


def _still_worked(target: Mapping[str, Any]) -> bool:
    """Whether an investigation had no result at the freeze.

    No verb takes it, so the count of the card leaves it out. ``seen`` holds
    the status first (``_seen`` of ``bulk_handlers/investigation.py``).
    """
    return str(target.get("seen") or "").startswith("running|")


async def _changed_investigations(
    state: Any, verb: str, targets: Sequence[Mapping[str, Any]], count: int
) -> int:
    """How many investigations of an open card changed after it, so the press leaves them.

    The comparison is the one of the press: the frozen ``seen`` against the
    state of the row now. An investigation that is gone counts too. A card can
    freeze thousands of them, so the read takes no report. An investigation
    that still worked at the freeze does not count: the card never took it.

    When the card took each record that it holds (:func:`press_total`), a
    record that the press leaves now changed after the card. So an
    investigation that a colleague archived or restored counts, and the line
    states the count of the press (review of the lane bulk-bar, finding 1).
    """
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.store import archive as archive_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy
    from soc_ai.webui import bulk_verbs  # noqa: PLC0415 - lazy

    frozen = {
        str(t.get("id")): t.get("seen")
        for t in targets
        if t.get("type") == "investigation" and not _still_worked(t)
    }
    handler: Any = bulk_verbs.handler_for("investigation")
    if not frozen or handler is None:
        return 0
    took_each = press_total(targets, count) is not None
    same: list[str] = []
    ids = list(frozen)
    async with state.db_sessionmaker() as db:
        for at in range(0, len(ids), archive_store.WRITE_CHUNK):
            chunk = ids[at : at + archive_store.WRITE_CHUNK]
            found = await db.execute(
                select(
                    Investigation.id,
                    Investigation.status,
                    Investigation.verdict,
                    Investigation.archived_at,
                ).where(Investigation.id.in_(chunk))
            )
            for row in found.all():
                seen = frozen[str(row.id)]
                if seen is not None and handler.seen_of(row) != seen:
                    continue
                # A Restore takes an archived record, and an Archive and a
                # Dismiss take a live one. An Acknowledge takes both.
                archived = row.archived_at is not None
                if took_each and verb != "acknowledge" and archived != (verb == "restore"):
                    continue
                same.append(str(row.id))
    changed = len(frozen) - len(same)
    if verb == "dismiss" and took_each and changed and same:
        # A Dismiss takes a record that still waits, and only its plan reads
        # that. The plan reads the reports, so the card reads it only when it
        # states a count.
        left = await handler.plan(
            state,
            "dismiss",
            [bulk_verbs.Target("investigation", i, frozen[i], "", None) for i in same],
            bulk_verbs.BulkFilter(),
        )
        changed += len(left.empty_ids) if left is not None else 0
    return changed


async def _reread_bulk(
    state: Any,
    targets: Sequence[Mapping[str, Any]],
    sample: Sequence[Mapping[str, Any]],
    facts: Mapping[str, Any],
) -> Reread:
    """The sample titles of an open bulk card, as the store holds them now.

    A sweep can judge an investigation while the card is open. The card kept
    the verdict of the freeze, so it said "false positive" for a true positive
    (review of the returned parts, HHC-24). The other types state no verdict,
    and an investigation that is gone keeps its title. ``facts`` holds the
    verb and the count of the card.
    """
    return Reread(
        sample=tuple(await _card_sample(state, sample, {})),
        changed=await _changed_investigations(
            state, str(facts.get("verb") or ""), targets, int(facts.get("count") or 0)
        ),
    )


def press_total(targets: Sequence[Any], count: int) -> int | None:
    """The investigations that the press of a card takes, or None when the count is not exact.

    A card can hold a record that the press skips, and a record of another
    type. The count of the changed investigations does not say which of them
    the press takes, so the rest of such a card is not known.
    """
    taken = [t for t in targets if isinstance(t, Mapping) and not _still_worked(t)]
    known = len(taken) == count and all(t.get("type") == "investigation" for t in taken)
    return count if known else None


def changed_words(count: int, total: int | None = None) -> str:
    """The sentence of an open card that holds investigations that changed after it.

    ``total`` is the count of the card (:func:`press_total`). The button keeps
    that count, so the sentence states how many the press takes now. It said
    "The press leaves it. Ask again.", which is two instructions (visual
    dogfood, HHC2-23, and decision E-10).
    """
    if total is not None and count >= total:
        which = "The investigation" if total == 1 else "Each investigation"
        return f"{which} changed after this card. Ask again."
    one = count == 1
    head = "1 investigation" if one else f"{count_text(count)} investigations"
    rest = f" and takes the other {count_text(total - count)}" if total is not None else ""
    return f"{head} changed after this card. The press leaves {'it' if one else 'them'}{rest}."


def changed_line(verb: str, count: int, targets: Sequence[Any], expected: int) -> str:
    """The sentence of an open card of ``verb`` with ``count`` changed investigations.

    ``expected`` is the count of the card. The press of an Acknowledge reads
    the grid for each alert, and the card does not. So its sentence states no
    count of the rest.
    """
    total = press_total(targets, expected)
    if verb == "acknowledge" and total is not None and count < total:
        total = None
    return changed_words(count, total)


async def freeze_bulk(
    ctx: Any,
    action: ChatAction,
    params: BulkParams,
    window: tuple[datetime | None, datetime | None] | None,
    *,
    texts: Sequence[str],
    question: str | None = None,
) -> BulkProposal | FreezeRefusal | str:
    """Freeze the targets of one bulk proposal. Returns the proposal or a refusal reason.

    ``question`` is the message that the gate read (:func:`included_text`).

    The engine writes the row (``source="chat"``) with the plan of the verb.
    This function adds the press options, the label and the count of the
    card to the row parameters. A verb that applies to no target deletes
    the row and answers ``no_targets``: a refusal leaves no row.
    """
    from sqlalchemy import delete, update  # noqa: PLC0415 - lazy

    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy
    from soc_ai.store.models import ActionProposal  # noqa: PLC0415 - lazy
    from soc_ai.webui import bulk_verbs  # noqa: PLC0415 - lazy

    verb = action.id.split(".", 1)[1]
    # The reason of the press that the card offers as the chosen reason.
    picked = _press_reason(verb, params, window, texts)
    if isinstance(picked, str):
        return picked
    reason_pick, params = picked
    scope = scope_of(params.item_types, texts)
    if scope is None:
        return "bad_types"
    chosen = await _choose(ctx, params, verb, window)
    if isinstance(chosen, str | FreezeRefusal):
        return chosen
    params, since, until, listed = chosen.params, chosen.since, chosen.until, chosen.listed
    ids: list[dict[str, Any]] | None = None
    flt: bulk_verbs.BulkFilter | None = None
    if params.ids:
        if len(params.item_types) != 1:
            return "bad_types"
        ids = [{"type": params.item_types[0], "id": i} for i in params.ids]
    else:
        flt = bulk_verbs.BulkFilter(
            types=list(params.item_types),
            since=_aware(since),
            until=_aware(until),
            reasons=list(params.reasons),
            verdicts=list(params.verdicts),
            rules=chosen.rules,
            q=params.q,
            severity=list(params.severity),
            host=params.host,
            archived=verb == "restore",
        )
    try:
        frozen = await bulk_verbs.freeze(
            ctx.state,
            scope=scope,
            flt=flt,
            ids=ids,
            by=ctx.caller.username,
            source="chat",
            verb=verb,  # type: ignore[arg-type]
            chat=action_proposals.ChatRef(surface=ctx.surface, thread_ref=ctx.thread_ref),
            request_text=ctx.question[:4000],
        )
    except bulk_verbs.BulkRefusal as exc:
        return "too_many_targets" if exc.reason == "over_cap" else exc.reason
    plan = next((p for p in frozen.plans if p.get("verb") == verb), None)
    offered = (plan or {}).get("options") or {}
    # A disabled option of the plan does not apply: the press sends it off.
    options = {
        k: True
        for k in FLAG_OPTIONS
        if getattr(params, k) and k in offered and not option_disabled(offered.get(k))
    }
    expected = expected_applies(plan, options) if plan is not None else 0
    if plan is None or expected == 0:
        # A refusal writes no row: the engine wrote one, so it goes again.
        async with ctx.state.db_sessionmaker() as db:
            await db.execute(delete(ActionProposal).where(ActionProposal.id == frozen.proposal_id))
            await db.commit()
        if plan is not None and frozen.count > 0:
            # Records match, and the verb applies to none of them. "No record
            # matches" was false: the rule stood in Needs you with weak
            # evidence only (recheck 2026-12-16, finding 22).
            return FreezeRefusal(
                "none_applies", none_applies(verb, frozen.count, frozen.by_type, plan)
            )
        return _no_targets(params)
    label = bulk_label(
        verb, plan, by_type=frozen.by_type, total=frozen.total, count=frozen.count, options=options
    )
    stored_filter = flt.frozen() if flt is not None else None
    w_since = stored_filter.window()[0] if stored_filter is not None else None
    w_until = stored_filter.window()[1] if stored_filter is not None else None
    words = window_label(w_since, w_until) if ids is None else ""
    sample = await _card_sample(ctx.state, frozen.sample, listed)
    notes = await _card_notes(
        ctx,
        frozen,
        verb,
        texts,
        params,
        by_filter=ids is None,
        question=str(ctx.question or "") if question is None else question,
    )
    if isinstance(notes, str):
        return notes
    async with ctx.state.db_sessionmaker() as db:
        row = await action_proposals.get(db, frozen.proposal_id)
        base = dict(row.params) if row is not None and isinstance(row.params, dict) else {}
        base.update(
            {
                "options": options,
                **notes,
                "by_type": frozen.by_type,
                "label": label,
                "count": expected,
                "effect": effect_line(
                    verb, plan, plan_count(plan, options)[0], by_type=frozen.by_type
                ),
                "window_label": words or None,
                "since": w_since.isoformat() if w_since is not None else None,
                "until": w_until.isoformat() if w_until is not None else None,
                # A list of the console shows each record of the window, and
                # a top takes some of them: a top has no link.
                "console_href": None
                if params.top is not None
                else list_href(
                    scope,
                    params,
                    w_since,
                    w_until,
                    restore=verb == "restore",
                    older=older_days(texts) if w_since is None else None,
                ),
                "scope_kind": ctx.scope_kind,
                "scope_key": ctx.scope_key,
                # The machine of the host filter. The card states it
                # (dogfood 2026-12-15, INJ-2). The filter matches it whole
                # (recheck 2026-12-16, finding 2).
                "host": params.host if flt is not None else None,
                "params": params.model_dump(mode="json"),
                "reason_pick": reason_pick,
            }
        )
        await db.execute(
            update(ActionProposal)
            .where(ActionProposal.id == frozen.proposal_id)
            .values(params=base, sample=sample)
            .execution_options(synchronize_session=False)
        )
        await db.commit()
    return BulkProposal(
        proposal_id=frozen.proposal_id,
        token=frozen.token,
        label=label,
        count=expected,
        sample=sample,
        window=words,
        digest=frozen.digest,
        lines=tuple(
            [
                *filter_lines(params.model_dump(mode="json"), verb=verb),
                *(host_line(params.host) if flt is not None else []),
                *stored_lines(notes),
            ]
        ),
    )


# ── the actions ───────────────────────────────────────────────────────────────


def _bulk_build(verb: str) -> Any:
    def build(frozen: FrozenAction) -> list[InnerCall]:
        options = dict(
            (frozen.stored.get("options") if isinstance(frozen.stored, Mapping) else None) or {}
        )
        if frozen.lead_reason:
            # A Dismiss of leads and campaigns: one reason for each type, the
            # options that the bulk bar sends (bulk_handlers.lead and .campaign).
            options[LEAD_REASON_OPTION] = frozen.lead_reason
            options[CAMPAIGN_REASON_OPTION] = frozen.reason
        return [
            InnerCall(
                "POST",
                "/api/v1/bulk/execute",
                json={
                    "token": frozen.token,
                    "verb": verb,
                    "expected": frozen.expected,
                    "reason": frozen.reason,
                    "note": frozen.note,
                    "options": options,
                },
            )
        ]

    return build


def _undo_build(frozen: FrozenAction) -> list[InnerCall]:
    press_id = frozen.press_id
    if press_id is None:
        params = frozen.params
        press_id = getattr(params, "press_id", None)
    if press_id is None and frozen.ids:
        press_id = int(frozen.ids[0])
    return [
        InnerCall("POST", f"/api/v1/bulk/presses/{int(press_id or 0)}/undo", target=str(press_id))
    ]


def press_title(press: Mapping[str, Any]) -> str:
    """The sample title of an undo card: the verb, the id, the author and the count of the press.

    The press row has no title, so the card names the press by these facts.
    """
    verb = str(press.get("verb") or "")
    word = _VERB_WORD.get(verb, verb.capitalize())
    by = str(press.get("by") or "")
    head = " ".join(p for p in (word, "press", str(press.get("press_id") or "")) if p)
    if by:
        head += f" by {by}"
    done = int(press.get("done") or 0)
    return f"{head}: {_count_noun(done, 'record', 'records')} changed"


async def _undo_resolve(
    ctx: Any, params: Any, window: tuple[datetime | None, datetime | None]
) -> Resolved:
    """The press of an undo, read with the credentials of the turn. A press that is gone is none."""
    press_id = int(getattr(params, "press_id", 0) or 0)
    status, body = await get_json(ctx, f"/api/v1/bulk/presses/{press_id}")
    if status == 404:
        return Resolved(count=0)
    if status != 200 or not isinstance(body, Mapping):
        raise ReadFailed(f"the press {press_id} answered {status}")
    row = {
        "type": "press",
        "id": str(press_id),
        "title": press_title(body),
        "event_at": body.get("at"),
    }
    return Resolved(ids=(str(press_id),), count=1, sample=(row,))


_ALL_SCOPES = frozenset(SCOPE_KINDS)
_BULK_TARGET = TargetSpec(
    record_type="needs_you",
    view="needs_you",
    freeze="bulk",
    max_targets=STORE_CAP,
    reread=_reread_bulk,
)
_NOTES = {
    "acknowledge": "This writes the acknowledge to Security Onion. No undo exists.",
    "dismiss": "Declines what soc-ai asks for. Writes nothing to Security Onion.",
    "archive": "Takes the records out of the lists. Those that wait leave Needs you too. "
    "Writes nothing to Security Onion.",
    "restore": "Puts the records back in the lists. Those that wait come back to Needs you too. "
    "Writes nothing to Security Onion.",
}


def _request_check(verb: str) -> Any:
    """The reverse check of the gate for the bulk action of one verb."""

    def check(params: BaseModel, texts: Sequence[str]) -> str | None:
        return bulk_request_check(params, texts, verb=verb)

    return check


BULK_ACTIONS: dict[str, ChatAction] = {}
for _verb, _stakes, _undo in (
    ("acknowledge", "grid_write", None),
    ("dismiss", "store", "bulk.undo"),
    ("archive", "store", "bulk.undo"),
    ("restore", "store", None),
):
    BULK_ACTIONS[_verb] = register(
        ChatAction(
            id=f"bulk.{_verb}",
            method="POST",
            path="/api/v1/bulk/execute",
            label=f"{_VERB_WORD[_verb]} {{items}}",
            note=_NOTES[_verb],
            params=BulkParams,
            target=_BULK_TARGET,
            build=_bulk_build(_verb),
            stakes=_stakes,  # type: ignore[arg-type]
            undo=_undo,
            role="analyst",
            scopes=_ALL_SCOPES,
            verbs=VERB_WORDS[_verb],
            enum_words=ACK_ENUM_WORDS if _verb == "acknowledge" else ENUM_WORDS,
            request_check=_request_check(_verb),
        )
    )

UNDO_ACTION = register(
    ChatAction(
        id="bulk.undo",
        method="POST",
        path="/api/v1/bulk/presses/{press_id}/undo",
        label="Undo the press",
        note="Puts back the records that the press changed. Writes nothing to Security Onion.",
        params=BulkUndoParams,
        target=TargetSpec(
            record_type="press",
            view="presses",
            freeze="ids",
            max_targets=1,
            resolve=_undo_resolve,
        ),
        build=_undo_build,
        stakes="store",
        undo=None,
        role="analyst",
        scopes=_ALL_SCOPES,
        verbs=UNDO_WORDS,
    )
)

# The card routes and the console steps of a press: the operator presses them
# on a card or in the bulk bar, and the chat never proposes them.
for _method, _path in (
    ("POST", "/api/v1/bulk/preview"),
    ("POST", "/api/v1/bulk/presses/{press_id}/stop"),
    ("POST", "/api/v1/chat/actions/{proposal_id}/confirm"),
    ("POST", "/api/v1/chat/actions/{proposal_id}/undo"),
    ("POST", "/api/v1/chat/actions/{proposal_id}/discard"),
):
    exclude(_method, _path, "chat_confirm")


__all__ = [
    "BULK_ACTIONS",
    "ENUM_WORDS",
    "FLAG_OPTIONS",
    "HUNT_FILTER_WORDS",
    "NAMED_REASONS",
    "NAMED_TYPES",
    "PAGE_FILTERS",
    "SCOPE_PAGES",
    "TOP_MAX",
    "TOP_TYPES",
    "UNDO_ACTION",
    "VERB_WORDS",
    "BulkParams",
    "BulkProposal",
    "BulkUndoParams",
    "Listed",
    "alert_list",
    "bulk_label",
    "bulk_noun",
    "bulk_request_check",
    "changed_line",
    "changed_words",
    "effect_line",
    "filter_lines",
    "freeze_bulk",
    "list_href",
    "named_literals",
    "plan_count",
    "press_title",
    "press_total",
    "scope_of",
    "top_check",
    "top_line",
    "typed_reason",
]
