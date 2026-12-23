"""The chat actions of the alerts: group writes, the owner of a rule, auto-triage and grid gaps.

A group write names its group by the rule name and the type of the
detection. The window of the message becomes the absolute bounds ``from_``
and ``to`` of the route, and the route reads the absolute window only with
both bounds. A window with no end ends at the press. A window with no start
takes the 366 days before its end, the longest window of the route. With no
window the route takes its own default, the last 24 hours, as the Alerts
page does. The note of the card states each rule.

An auto-triage takes a range of the Alerts page back from now. The target
read freezes the range at the proposal, and the sample title of the card
states it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field

from soc_ai.webui.chat_actions.catalog_common import (
    NoParams,
    Params,
    ReadFailed,
    act,
    all_at_once,
    both,
    clip,
    echo_target,
    fixed_call,
    get_json,
    id_field,
    join_id,
    listed,
    needs_window,
    needs_words,
    per_target,
    sample_row,
    split_id,
    text_field,
    titled,
    window_takes,
    wire_time,
    words_of,
)
from soc_ai.webui.chat_actions.grounding import normalize, word_hits
from soc_ai.webui.chat_actions.registry import FrozenAction, Resolved, TargetSpec

GroupKind = Literal["suricata", "sigma", "notice", "alert", "unnamed"]
Severity = Literal["critical", "high", "medium", "low", "unknown"]
KIND_WORDS: dict[str, tuple[str, ...]] = {
    "suricata": ("suricata", "nids"),
    "sigma": ("sigma", "hids", "elastic"),
    "notice": ("notice", "zeek notice"),
    "alert": ("alert type", "plain alert"),
    "unnamed": ("unnamed", "no name"),
}
SEVERITY_WORDS: dict[str, tuple[str, ...]] = {
    "critical": ("critical",),
    "high": ("high",),
    "medium": ("medium",),
    "low": ("low",),
    "unknown": ("unknown severity", "no severity"),
}
STATE_WORDS: dict[str, tuple[str, ...]] = {
    "owned": ("own", "owned", "assign", "take"),
    "in_review": ("in review", "review"),
    "done": ("done", "finished"),
}
# The ranges of the Alerts page (soc_ai.webui.alerts_query.TIME_RANGES), with
# their spans, shortest first. A window of the message takes the shortest
# range that holds it.
RANGES: tuple[tuple[str, timedelta], ...] = (
    ("15m", timedelta(minutes=15)),
    ("1h", timedelta(hours=1)),
    ("4h", timedelta(hours=4)),
    ("24h", timedelta(hours=24)),
    ("3d", timedelta(days=3)),
    ("7d", timedelta(days=7)),
    ("30d", timedelta(days=30)),
)
# The longest range of an auto-triage: the longest range of the Alerts page.
TRIAGE_LONGEST = RANGES[-1][1]
# The longest absolute window of a group write
# (``soc_ai.webui.alerts_query._MAX_ABS_WINDOW``). The route keeps the end
# and pulls a start that lies further back up to it. A test pins the equality.
GROUP_WINDOW_MAX = timedelta(days=366)
# The most alerts of POST /alerts/ack-events and of an auto-triage selection.
ACK_EVENTS_MAX = 199
TRIAGE_IDS_MAX = 50

_NO_SO = "Writes nothing to Security Onion."
_DEFAULT_WINDOW = (
    "With no window in the request, the press takes the last 24 hours. "
    "A window takes at most the 366 days before its end."
)


class GroupParams(Params):
    """One alert group: the rule name, the type of the detection, the window and the filters."""

    rule: str = text_field(max_length=512)
    kind: GroupKind = "suricata"
    since: datetime | None = None
    until: datetime | None = None
    q: str | None = text_field(default=None, max_length=2048)
    severity: Severity | None = None


class AckEventsParams(Params):
    """The alerts to acknowledge, by their Security Onion ids."""

    alert_ids: list[str] = id_field(default_factory=list, min_length=1, max_length=ACK_EVENTS_MAX)


class RuleParams(Params):
    """One rule by its name."""

    rule: str = text_field(max_length=512)


class StateParams(Params):
    """The rule whose triage state the press sets, and the state. The owner stays."""

    rule: str = text_field(max_length=512)
    state: Literal["owned", "in_review", "done"] = Field(json_schema_extra={"grounding": "enum"})


class EscalationParams(Params):
    """The alert of one escalation claim."""

    alert_id: str = id_field(min_length=1, max_length=512)


class TriageParams(Params):
    """The scope of an auto-triage: the window, the severities, a search, or the alert ids."""

    since: datetime | None = None
    severities: list[Severity] = Field(default_factory=list, max_length=5)
    q: str | None = text_field(default=None, max_length=2048)
    alert_ids: list[str] = id_field(default_factory=list, max_length=TRIAGE_IDS_MAX)


class GapParams(Params):
    """A grid gap that soc-ai did not see: the window and the detail that the operator typed."""

    since: datetime | None = None
    until: datetime | None = None
    detail: str | None = text_field(default=None, max_length=2000)


def _gap_line(params: BaseModel) -> str:
    """The sample line of a grid gap: the window, then the detail."""
    from soc_ai.webui.chat_actions.views import window_label  # noqa: PLC0415 - lazy

    line = window_label(getattr(params, "since", None), getattr(params, "until", None))
    detail = clip(getattr(params, "detail", None) or "")
    return f"{line} {detail}".strip()


class GapHitsParams(Params):
    """The hits of one closed gap, by their ids. The route needs the ids."""

    gap_id: int = id_field(ge=1)
    hit_ids: list[int] = id_field(min_length=1, max_length=500)


# ── the builds ────────────────────────────────────────────────────────────────


def group_bounds(
    since: datetime | None, until: datetime | None, *, now: datetime | None = None
) -> tuple[datetime | None, datetime | None]:
    """Both bounds of a group write, or neither.

    The route reads an absolute window only with both bounds, and takes its
    default of 24 hours otherwise. A window with no end ends at the press. A
    window with no start takes :data:`GROUP_WINDOW_MAX` before its end.
    """
    if since is None and until is None:
        return None, None
    if until is None:
        until = now if now is not None else datetime.now(UTC)
    if since is None:
        since = until - GROUP_WINDOW_MAX
    return since, until


def _group_body(frozen: FrozenAction, target: str) -> dict[str, Any]:
    params = frozen.params
    kind, rule = split_id(target, 2)
    since, until = group_bounds(getattr(params, "since", None), getattr(params, "until", None))
    return {
        "rule_name": rule,
        "kind": kind or "suricata",
        "q": getattr(params, "q", None),
        "severity": getattr(params, "severity", None),
        "from_": wire_time(since),
        "to": wire_time(until),
    }


def _group_ids(ctx: Any, params: BaseModel) -> list[str]:
    rule = str(getattr(params, "rule", "") or "")
    return [join_id(getattr(params, "kind", "suricata"), rule)] if rule else []


def _group_title(params: BaseModel, target: str) -> str:
    """The rule, and each filter of the press: the severity, the type and the search."""
    severity = getattr(params, "severity", None)
    q = getattr(params, "q", None)
    return titled(
        split_id(target, 2)[1],
        f"type {getattr(params, 'kind', 'suricata')}",
        f"severity {words_of(severity)}" if severity else "",
        f"search {q}" if q else "",
    )


def _blanked(texts: Sequence[str], params: BaseModel) -> list[str]:
    """The texts with the rule name and the search text of the proposal blanked.

    A word of a severity or of a type in a rule name is no filter: "ET SCAN
    High Port" names no severity.
    """
    out: list[str] = []
    for text in texts:
        norm = normalize(text)
        for value in (getattr(params, "rule", None), getattr(params, "q", None)):
            needle = normalize(str(value or "")).strip()
            if needle:
                norm = re.sub(re.escape(needle), " ", norm)
        out.append(norm)
    return out


def group_filters_check(params: BaseModel, texts: Sequence[str]) -> str | None:
    """The reverse check of a group write: each severity and type of the request stands in it.

    A request that names a severity or a type that the proposal does not
    hold gets ``filter_dropped``: the press would write to each severity or
    to another type of the rule.
    """
    rest = _blanked(texts, params)
    severity = getattr(params, "severity", None)
    for value, words in SEVERITY_WORDS.items():
        if value != severity and word_hits(words, rest)[1]:
            return "filter_dropped"
    kind = getattr(params, "kind", "suricata")
    for value, words in KIND_WORDS.items():
        if value != kind and word_hits(words, rest)[1]:
            return "filter_dropped"
    return None


# An alert id after the word "alert": "alert 9f8e7d6c5b4a", "alerts AbC123, DeF456
# and GhI789". An id holds a digit and at least six characters, so "the
# alerts that match" and "alerts of today" name no id.
_ALERT_HEAD_RE = re.compile(r"\balerts?\s+(?:ids?\s+)?")
_ALERT_ID_RE = re.compile(r"#?([\w\-]{6,})(?:\s*,\s*(?:and\s+)?|\s+and\s+)?")


def named_alert_ids(texts: Sequence[str]) -> list[str]:
    """The alert ids that a request names after the word "alert", normalized."""
    out: list[str] = []
    for text in texts:
        norm = normalize(text)
        for head in _ALERT_HEAD_RE.finditer(norm):
            at = head.end()
            while (m := _ALERT_ID_RE.match(norm, at)) is not None:
                found = m.group(1)
                if not any(c.isdigit() for c in found):
                    break
                out.append(found)
                at = m.end()
    return list(dict.fromkeys(out))


def triage_filters_check(params: BaseModel, texts: Sequence[str]) -> str | None:
    """The reverse check of an auto-triage: each filter that the request names stands in it.

    A severity of the request needs that severity in ``severities``. An
    address, a quoted text, a record id or an alert id of the request needs
    it in the search text or in the alert ids. Otherwise the press triages
    the alerts of the whole range, and the request asked for fewer
    (``filter_dropped``).
    """
    from soc_ai.webui.chat_actions.catalog_bulk import named_literals  # noqa: PLC0415 - lazy

    severities = set(getattr(params, "severities", None) or [])
    rest = _blanked(texts, params)
    for value, words in SEVERITY_WORDS.items():
        if value not in severities and word_hits(words, rest)[1]:
            return "filter_dropped"
    q = getattr(params, "q", None)
    ids = [normalize(str(i)) for i in getattr(params, "alert_ids", None) or []]
    carriers = [normalize(q)] if q else []
    for needle in [*named_literals(texts), *named_alert_ids(texts)]:
        if needle not in ids and not any(needle in carrier for carrier in carriers):
            return "filter_dropped"
    return None


def _rule_ids(ctx: Any, params: BaseModel) -> list[str]:
    return listed(getattr(params, "rule", None))


def range_of(since: datetime | None, *, now: datetime | None = None) -> str:
    """The shortest range of the Alerts page that holds the window from ``since`` to now.

    The target read of an auto-triage calls it at the proposal, so the press
    sends the range that the card states. A press later does not widen it.
    """
    if since is None:
        return "24h"
    at = since.astimezone(UTC) if since.tzinfo is not None else since.replace(tzinfo=UTC)
    span = (now if now is not None else datetime.now(UTC)) - at
    # The gate and this read take the clock at two moments.
    span -= timedelta(seconds=30)
    return next((name for name, size in RANGES if size >= span), RANGES[-1][0])


_RANGE_WORDS: dict[str, str] = {
    "15m": "the last 15 minutes",
    "1h": "the last hour",
    "4h": "the last 4 hours",
    "24h": "the last 24 hours",
    "3d": "the last 3 days",
    "7d": "the last 7 days",
    "30d": "the last 30 days",
}


def _triage_target() -> TargetSpec:
    """The range of an auto-triage, frozen at the proposal, as the one target of the card.

    The sample title states the range that the press sends, and each filter:
    the severities, the search and the alert ids. With alert ids the route
    triages the ids and no range applies.
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        ids = list(getattr(params, "alert_ids", []))
        severities = list(getattr(params, "severities", []))
        q = getattr(params, "q", None)
        found = range_of(window[0])
        scope = (
            f"{len(ids)} named alert" + ("" if len(ids) == 1 else "s")
            if ids
            else f"The alerts of {_RANGE_WORDS[found]}"
        )
        title = titled(
            scope,
            f"severity {words_of(severities)}" if severities else "",
            f"search {q}" if q else "",
        )
        sample = (sample_row("alert_range", found, title),)
        return Resolved(ids=(found,), count=1, sample=sample)

    return TargetSpec("alert_range", "", "ids", 1, resolve=resolve)


def _triage_body(frozen: FrozenAction) -> dict[str, Any]:
    params = frozen.params
    frozen_range = next((str(i) for i in frozen.ids if str(i) in _RANGE_WORDS), None)
    return {
        "range": frozen_range or range_of(getattr(params, "since", None)),
        "q": getattr(params, "q", None),
        "severities": list(getattr(params, "severities", [])),
        "alert_ids": list(getattr(params, "alert_ids", [])),
    }


def _gap_body(frozen: FrozenAction) -> dict[str, Any]:
    params = frozen.params
    return {
        "started_at": wire_time(getattr(params, "since", None)),
        "ended_at": wire_time(getattr(params, "until", None)),
        "detail": getattr(params, "detail", None),
    }


# ── the actions ───────────────────────────────────────────────────────────────


def _group_target() -> TargetSpec:
    """The alert group of the rule, read from the alert list of the window.

    The type and the count come from the grid. The card read
    "Security Onion - SOC Login Failure: type suricata" for a sigma rule,
    with no count: the type was the default of the parameters (dogfood
    2026-12-15). A rule that the list of the window does not hold is no
    target. A type that the operator named keeps the group of that type.
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        rule = str(getattr(params, "rule", "") or "")
        if not rule:
            return Resolved()
        since, until = group_bounds(getattr(params, "since", None), getattr(params, "until", None))
        query: dict[str, Any] = {"hide_acked": "true"}
        if since is not None and until is not None:
            query.update({"range": "custom", "from": wire_time(since), "to": wire_time(until)})
        q = getattr(params, "q", None)
        if q:
            query["q"] = q
        severity = getattr(params, "severity", None)
        if severity:
            query["severity"] = severity
        status, body = await get_json(ctx, "/api/v1/alerts", query=query)
        if status != 200 or not isinstance(body, Mapping):
            raise ReadFailed(f"GET /api/v1/alerts answered {status}")
        wanted = normalize(rule).strip()
        found = [
            g
            for g in body.get("groups") or []
            if isinstance(g, Mapping) and normalize(str(g.get("name") or "")).strip() == wanted
        ]
        kind = getattr(params, "kind", "suricata")
        same = [g for g in found if g.get("kind") == kind]
        group = same[0] if same else (found[0] if len(found) == 1 else None)
        if group is None:
            return Resolved()
        target = join_id(str(group.get("kind") or kind), rule)
        count = int(group.get("count") or 0)
        title = titled(
            rule,
            f"type {group.get('kind') or kind}",
            f"severity {words_of(severity)}" if severity else "",
            f"search {q}" if q else "",
        )
        return Resolved(
            ids=(target,),
            count=1,
            alerts=count,
            sample=(sample_row("alert_group", target, title),),
        )

    return TargetSpec("alert_group", "", "ids", 1, resolve=resolve)


_GROUP = _group_target()
_RULE = echo_target("rule", _rule_ids, lambda p, i: i)

act(
    "alerts.acknowledge_group",
    "POST",
    "/api/v1/alerts/ack-group",
    label="Acknowledge {open_alerts} of the rule",
    note=(
        "This writes the acknowledge to Security Onion for each open alert of the rule "
        f"in the window. No undo exists. {_DEFAULT_WINDOW}"
    ),
    params=GroupParams,
    target=_GROUP,
    build=per_target("POST", "/api/v1/alerts/ack-group", body=_group_body),
    stakes="grid_write",
    verbs=("acknowledge",),
    enum_words={**KIND_WORDS, **SEVERITY_WORDS},
    request_check=group_filters_check,
)
act(
    "alerts.escalate_group",
    "POST",
    "/api/v1/alerts/escalate-group",
    label="Escalate the alerts of the rule to a case",
    note=f"This writes a case to Security Onion. No undo exists. {_DEFAULT_WINDOW}",
    params=GroupParams,
    target=_GROUP,
    build=per_target("POST", "/api/v1/alerts/escalate-group", body=_group_body),
    stakes="grid_write",
    verbs=("escalate",),
    enum_words={**KIND_WORDS, **SEVERITY_WORDS},
    request_check=group_filters_check,
)
act(
    "alerts.acknowledge_events",
    "POST",
    "/api/v1/alerts/ack-events",
    label="Acknowledge the alerts by id",
    note="This writes the acknowledge to Security Onion for each named alert. No undo exists.",
    params=AckEventsParams,
    target=echo_target(
        "alert",
        lambda ctx, p: listed(getattr(p, "alert_ids", None)),
        lambda p, i: i,
        max_targets=ACK_EVENTS_MAX,
    ),
    build=all_at_once("POST", "/api/v1/alerts/ack-events", body=lambda f, ids: {"es_ids": ids}),
    stakes="grid_write",
    verbs=("acknowledge",),
)
act(
    "alerts.assign",
    "POST",
    "/api/v1/alerts/assign",
    label="Take the rule as its owner",
    note=f"Sets the operator who presses as the owner of the alerts of the rule. {_NO_SO}",
    params=RuleParams,
    target=_RULE,
    build=per_target(
        "POST", "/api/v1/alerts/assign", body=lambda f, t: {"rule_name": t, "state": None}
    ),
    undo="alerts.unassign",
    verbs=("assign", "take", "claim", "own"),
)
act(
    "alerts.set_state",
    "POST",
    "/api/v1/alerts/assign",
    label="Set the triage state of the rule",
    note=(
        "Moves the rule to the triage state of the request. The owner stays. "
        f"The rule needs an owner. {_NO_SO}"
    ),
    params=StateParams,
    target=echo_target(
        "rule",
        _rule_ids,
        lambda p, i: titled(i, f"state {words_of(getattr(p, 'state', ''))}"),
    ),
    build=per_target(
        "POST",
        "/api/v1/alerts/assign",
        body=lambda f, t: {"rule_name": t, "state": getattr(f.params, "state", None)},
    ),
    verbs=("move", "set", "mark", "put"),
    enum_words=STATE_WORDS,
)
act(
    "alerts.unassign",
    "POST",
    "/api/v1/alerts/assign",
    label="Clear the owner of the rule",
    note=f"The alerts of the rule have no owner after the press. {_NO_SO}",
    params=RuleParams,
    target=_RULE,
    build=per_target(
        "POST", "/api/v1/alerts/assign", body=lambda f, t: {"rule_name": t, "unassign": True}
    ),
    verbs=("unassign", "release", "drop the owner", "clear the owner"),
)
act(
    "alerts.check_escalation",
    "POST",
    "/api/v1/escalations/check",
    label="Check the escalation in Security Onion",
    note=(
        "Asks Security Onion about the escalation of the alert, and settles the claim on the "
        f"answer. {_NO_SO}"
    ),
    params=EscalationParams,
    target=echo_target(
        "alert", lambda ctx, p: listed(getattr(p, "alert_id", None)), lambda p, i: i
    ),
    build=per_target("POST", "/api/v1/escalations/check", body=lambda f, t: {"alert_id": t}),
    verbs=("check",),
    request_check=needs_words("escalation", "escalated", "escalate", "case"),
)
act(
    "alerts.auto_triage",
    "POST",
    "/api/v1/auto-triage",
    label="Start an auto-triage",
    note=(
        "Investigates the alerts of the window. The model works on each. It can write "
        "the acknowledge of a false positive to Security Onion. No undo exists."
    ),
    params=TriageParams,
    target=_triage_target(),
    build=fixed_call("POST", "/api/v1/auto-triage", body=_triage_body),
    stakes="grid_write",
    verbs=("auto triage", "triage", "start auto triage", "start an auto triage"),
    enum_words=SEVERITY_WORDS,
    request_check=both(window_takes(end=False, longest=TRIAGE_LONGEST), triage_filters_check),
)
act(
    "alerts.stop_auto_triage",
    "POST",
    "/api/v1/auto-triage/stop",
    label="Stop the auto-triage",
    note=f"The auto-triage stops after the alert that it works on now. {_NO_SO}",
    params=NoParams,
    build=fixed_call("POST", "/api/v1/auto-triage/stop"),
    verbs=("stop", "cancel", "abort"),
    request_check=needs_words("triage", "auto triage"),
)
act(
    "grid.record_gap",
    "POST",
    "/api/v1/grid/gaps",
    label="Record a gap of the grid",
    note=(
        "Records a window in which the grid did not deliver events. "
        "soc-ai reads the window again for missed alerts."
    ),
    params=GapParams,
    build=fixed_call("POST", "/api/v1/grid/gaps", body=_gap_body),
    role="admin",
    verbs=("record", "add", "log"),
    request_check=needs_window(start=True, end=True),
    describe=_gap_line,
)
act(
    "grid.mark_gap_hits_benign",
    "POST",
    "/api/v1/grid/gaps/{gap_id}/hits/benign",
    label="Mark the hits of the gap as benign",
    note=f"Marks the hits that the gap wrote as benign, with the gap as the note. {_NO_SO}",
    params=GapHitsParams,
    target=echo_target(
        "gap", lambda ctx, p: listed(getattr(p, "gap_id", None)), lambda p, i: f"Gap {i}"
    ),
    build=per_target(
        "POST",
        "/api/v1/grid/gaps/{0}/hits/benign",
        body=lambda f, t: {"ids": list(getattr(f.params, "hit_ids", [])) or None},
    ),
    verbs=("mark",),
    request_check=needs_words("benign"),
)


__all__ = [
    "ACK_EVENTS_MAX",
    "GROUP_WINDOW_MAX",
    "KIND_WORDS",
    "RANGES",
    "SEVERITY_WORDS",
    "TRIAGE_LONGEST",
    "AckEventsParams",
    "GapHitsParams",
    "GapParams",
    "GroupParams",
    "RuleParams",
    "StateParams",
    "TriageParams",
    "group_bounds",
    "group_filters_check",
    "named_alert_ids",
    "range_of",
    "triage_filters_check",
]
