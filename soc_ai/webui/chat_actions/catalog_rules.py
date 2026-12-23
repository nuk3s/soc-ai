"""The chat actions of the rules: the rule decisions and the tuning of a detection.

A rule decision names its rule by the rule name. The route takes the
``ruleKey``, the rule name in base64url, and :func:`~.catalog_common.rule_key`
makes it. An Acknowledge acts on the open false positives of the rule at the
time of the press, inside the window of the request: the target freeze mode
is ``plan``, and the press reads the rule again before it replays.

The mute of a rule and the end of a suspension of the rule prior are admin
routes of ``routes_detection_tuning``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from soc_ai.webui.chat_actions.catalog_bulk import FLAG_WORDS, NAMED_REASONS, REASON_WORDS
from soc_ai.webui.chat_actions.catalog_common import (
    Params,
    ReadFailed,
    act,
    echo_target,
    get_json,
    listed,
    lookup_target,
    needs_words,
    per_target,
    rule_key,
    sample_row,
    seg,
    targets_of,
    text_field,
    wire_time,
)
from soc_ai.webui.chat_actions.grounding import word_hits
from soc_ai.webui.chat_actions.registry import FrozenAction, InnerCall, Resolved, TargetSpec

HoldReason = Literal["auto_ack_failed", "auto_ack_off", "high_stakes", "weak", "below_threshold"]
STANDING_WORDS: tuple[str, ...] = ("standing", "keep acknowledging", "from now on")
LEAVE_OPEN_WORDS: tuple[str, ...] = ("leave open", "leave it open", "left open", "dismiss")
_NO_SO = "Writes nothing to Security Onion."


class RuleParams(Params):
    """One rule by its name."""

    rule: str = text_field(max_length=512)


class AcknowledgeParams(Params):
    """The rule, the window of its open false positives, the hold reasons and the weak group."""

    rule: str = text_field(max_length=512)
    since: datetime | None = None
    until: datetime | None = None
    reasons: list[HoldReason] = Field(default_factory=list, max_length=5)
    include_weak: bool = False


class StandingParams(Params):
    """The rule of a standing decision, and the weak group."""

    rule: str = text_field(max_length=512)
    include_weak: bool = False


class MuteParams(Params):
    """The rule to mute, and the reason that the operator typed."""

    rule: str = text_field(max_length=512)
    reason: str | None = text_field(default=None, max_length=512)


def _rule_names(ctx: Any, params: BaseModel) -> list[str]:
    return listed(getattr(params, "rule", None))


def _rule_target() -> TargetSpec:
    """The rule of a decision, with the count of its open alerts from ``GET /rule-decisions/{key}``.

    A rule with no open false positive in its groups is no target. The count
    is one rule. ``alerts`` holds the open alerts that the page states.
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        name = str(getattr(params, "rule", "") or "")
        if not name:
            return Resolved()
        status, body = await get_json(ctx, f"/api/v1/rule-decisions/{seg(rule_key(name))}")
        if status in (404, 422):
            return Resolved()
        if status != 200 or not isinstance(body, Mapping):
            raise ReadFailed(f"GET rule answered {status}")
        groups = ["confident", "weak"] if getattr(params, "include_weak", False) else ["confident"]
        held = sum(
            int((body.get(g) or {}).get("count") or 0)
            for g in groups
            if isinstance(body.get(g), Mapping)
        )
        if held <= 0:
            return Resolved(since=window[0], until=window[1])
        alerts = body.get("openAlerts")
        sample = (sample_row("rule", rule_key(name), name),)
        return Resolved(
            ids=(name,),
            count=1,
            sample=sample,
            alerts=int(alerts) if isinstance(alerts, int) else None,
            since=window[0],
            until=window[1],
        )

    return TargetSpec("rule", "rules", "plan", 1, resolve=resolve)


def _named_reasons_check(params: BaseModel, texts: Sequence[str]) -> str | None:
    """The reverse check of an Acknowledge: a hold reason that the request names stands in it."""
    named = [w for words in NAMED_REASONS.values() for w in words]
    if word_hits(named, texts)[1] and not getattr(params, "reasons", None):
        return "filter_dropped"
    return None


def _decision_body(decision: str) -> Callable[[FrozenAction, str], dict[str, Any]]:
    def body(frozen: FrozenAction, target: str) -> dict[str, Any]:
        params = frozen.params
        out: dict[str, Any] = {"decision": decision}
        if decision != "leave_open":
            out["includeWeak"] = bool(getattr(params, "include_weak", False))
        if decision == "acknowledge":
            out["since"] = wire_time(getattr(params, "since", None))
            out["until"] = wire_time(getattr(params, "until", None))
            out["reasons"] = list(getattr(params, "reasons", []))
        return out

    return body


_DECIDE = "/api/v1/rule-decisions/{rule_key}"
_END = "/api/v1/rule-decisions/{rule_key}/end"


def _keyed(
    method: str, suffix: str, body: Callable[[FrozenAction, str], Any]
) -> Callable[[FrozenAction], list[InnerCall]]:
    """One replay for each rule name of the targets: the path holds its ``ruleKey``."""

    def build(frozen: FrozenAction) -> list[InnerCall]:
        calls: list[InnerCall] = []
        for name in targets_of(frozen, lambda p: listed(getattr(p, "rule", None))):
            calls.append(
                InnerCall(
                    method,
                    f"/api/v1/rule-decisions/{seg(rule_key(name))}{suffix}",
                    json=body(frozen, name),
                    target=name,
                )
            )
        return calls

    return build


_RULE = echo_target("rule", _rule_names, lambda p, i: i)
_REASONS = {**REASON_WORDS, "include_weak": FLAG_WORDS["include_weak"]}

act(
    "rule.acknowledge",
    "POST",
    _DECIDE,
    label="Acknowledge the open false positives of {items}",
    note=(
        "This writes the acknowledge to Security Onion for the open false positives of the rule "
        "in the window. No undo exists."
    ),
    params=AcknowledgeParams,
    target=_rule_target(),
    build=_keyed("POST", "", _decision_body("acknowledge")),
    stakes="grid_write",
    verbs=("acknowledge",),
    enum_words=_REASONS,
    request_check=_named_reasons_check,
)
act(
    "rule.acknowledge_standing",
    "POST",
    _DECIDE,
    label="Acknowledge {items} now and for the term",
    note=(
        "This writes the acknowledge to Security Onion for the open false positives of the rule, "
        "and for each new one until the term ends. No undo exists."
    ),
    params=StandingParams,
    target=_rule_target(),
    build=_keyed("POST", "", _decision_body("standing")),
    stakes="grid_write",
    verbs=("acknowledge", "keep acknowledging"),
    enum_words={"include_weak": FLAG_WORDS["include_weak"]},
    request_check=needs_words(*STANDING_WORDS),
)
act(
    "rule.leave_open",
    "POST",
    _DECIDE,
    label="Leave {items} open",
    note=(
        "Takes the rule and its later false positives out of Needs you for the term. "
        f"The alerts stay open. {_NO_SO}"
    ),
    params=RuleParams,
    target=_RULE,
    build=_keyed("POST", "", _decision_body("leave_open")),
    undo="rule.end_leave_open",
    verbs=("leave open", "leave it open", "dismiss"),
)
act(
    "rule.end_standing",
    "POST",
    _END,
    label="End the standing decision of the rule",
    note=f"soc-ai no longer acknowledges the new false positives of the rule. {_NO_SO}",
    params=RuleParams,
    target=_RULE,
    build=_keyed("POST", "/end", lambda f, t: {"decision": "standing"}),
    verbs=("end", "stop", "cancel"),
    request_check=needs_words(*STANDING_WORDS),
)
act(
    "rule.end_leave_open",
    "POST",
    _END,
    label="End the leave open decision of the rule",
    note=f"The rule and its false positives wait in Needs you again. {_NO_SO}",
    params=RuleParams,
    target=_RULE,
    build=_keyed("POST", "/end", lambda f, t: {"decision": "leave_open"}),
    undo="rule.leave_open",
    verbs=("end", "bring back", "put back"),
    request_check=needs_words(*LEAVE_OPEN_WORDS),
)
act(
    "rule.mute",
    "POST",
    "/api/v1/detection-tuning/override",
    label="Mute the rule",
    note="soc-ai hides the alerts of the rule and opens no investigation for them. "
    "Security Onion keeps the alerts.",
    params=MuteParams,
    target=_RULE,
    build=per_target(
        "POST",
        "/api/v1/detection-tuning/override",
        body=lambda f, t: {
            "rule_name": t,
            "action": "mute",
            "reason": getattr(f.params, "reason", None),
        },
    ),
    role="admin",
    verbs=("mute", "silence", "suppress"),
)
act(
    "rule.unmute",
    "POST",
    "/api/v1/detection-tuning/override/{override_id}/remove",
    label="Unmute the rule",
    note=f"soc-ai shows the alerts of the rule again and investigates them. {_NO_SO}",
    params=RuleParams,
    target=lookup_target(
        "rule",
        "/api/v1/detection-tuning",
        lambda body: [r for r in (body or {}).get("overrides") or [] if isinstance(r, Mapping)],
        wanted=lambda p: listed(getattr(p, "rule", None)),
        match_key="rule_name",
        keep=lambda row, p: bool(row.get("active", True)),
    ),
    build=per_target("POST", "/api/v1/detection-tuning/override/{0}/remove"),
    role="admin",
    verbs=("unmute",),
)
act(
    "rule.clear_prior",
    "POST",
    "/api/v1/detection-tuning/rule-prior/clear",
    label="End the suspension of the rule prior",
    note=f"The rule prior applies to the rule again after an analyst looked at it. {_NO_SO}",
    params=RuleParams,
    target=_RULE,
    build=per_target(
        "POST", "/api/v1/detection-tuning/rule-prior/clear", body=lambda f, t: {"rule_name": t}
    ),
    role="admin",
    verbs=("clear", "end", "lift"),
    request_check=needs_words("prior", "suspension", "suspended"),
)


__all__ = [
    "LEAVE_OPEN_WORDS",
    "STANDING_WORDS",
    "AcknowledgeParams",
    "MuteParams",
    "RuleParams",
    "StandingParams",
]
