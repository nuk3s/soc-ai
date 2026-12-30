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

import asyncio
import ipaddress
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field

from soc_ai.webui.chat_actions.catalog_common import (
    SAMPLE_SIZE,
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
from soc_ai.webui.chat_actions.registry import (
    FrozenAction,
    Reread,
    Resolved,
    TargetRefusal,
    TargetSpec,
)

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

# The span of the first search for an alert with no known time. An operator
# names an alert of a recent page, and a search with no window opens each
# index of the grid. An alert outside the span takes that search last.
_RECENT = timedelta(days=30)
# The most unknown ids that one refusal names.
_UNKNOWN_NAMED_MAX = 5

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


# The owner at the time of the card, in the facts of the row. The two cards use
# two names, because the Undo of a take replays the clear with the facts of the
# take. The presser owns the rule then, and not the owner of the card.
_TAKE_FROM = "take_from"
_CLEAR_FROM = "clear_from"


def _owner_target(fact: str) -> TargetSpec:
    """The rule of a take or a clear, with its present owner under ``fact``.

    The sample title names a colleague who owns the rule. The press sends the
    owner of the card as ``expected_owner``, so it changes nothing when another
    person took the rule after the card (P-09).
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        from soc_ai.store import assignments as assign_svc  # noqa: PLC0415 - lazy

        rule = str(getattr(params, "rule", "") or "")
        if not rule:
            return Resolved()
        async with ctx.state.db_sessionmaker() as db:
            record = (await assign_svc.assignments_for_rules(db, [rule])).get(rule)
        title = rule
        if record is not None and record["owner"] != ctx.caller.username:
            since = f"{record['assigned_at']:%Y-%m-%d %H:%M} UTC"
            title = titled(rule, f"the owner is {record['owner']} since {since}")
        return Resolved(
            ids=(rule,),
            count=1,
            sample=(sample_row("rule", rule, title),),
            facts={fact: record["owner"] if record is not None else None},
        )

    return TargetSpec("rule", "", "ids", 1, resolve=resolve)


def _owner_seen(frozen: FrozenAction, fact: str) -> dict[str, Any]:
    """``expected_owner`` of the press: the owner that the card stated.

    Empty for a card with no such fact: a card of an older server. The route
    then changes no mark of a colleague.
    """
    facts = frozen.stored.get("facts")
    if not isinstance(facts, Mapping) or fact not in facts:
        return {}
    return {"expected_owner": facts[fact]}


def _clear_body(frozen: FrozenAction, rule: str) -> dict[str, Any]:
    """The body of a clear, or of the Undo of a take.

    An Undo replays the clear with the facts of the take, so the fact
    ``take_from`` tells the two apart. The Undo names its card, and the route
    gives the rule back to the owner before the take.
    """
    body: dict[str, Any] = {"rule_name": rule, "unassign": True}
    facts = frozen.stored.get("facts")
    if isinstance(facts, Mapping) and _TAKE_FROM in facts:
        return {**body, "undo_of_card": frozen.proposal_id}
    return {**body, **_owner_seen(frozen, _CLEAR_FROM)}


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


def _inside(address: str | None, settings: Any) -> bool:
    """Whether an address is internal: private, or in a network of the settings."""
    from soc_ai.store.relay import is_internal  # noqa: PLC0415 - lazy

    if is_internal(address):
        return True
    try:
        found = ipaddress.ip_address(str(address or ""))
    except ValueError:
        return False
    return any(found in net for net in getattr(settings, "internal_cidrs", None) or [])


def _flow_ends(src: str | None, dst: str | None) -> list[str]:
    """The addresses of the flow that can name a machine. A loopback address names none."""
    ends = []
    for address in (src, dst):
        try:
            found = ipaddress.ip_address(str(address or ""))
        except ValueError:
            continue
        if not (found.is_loopback or found.is_unspecified):
            ends.append(str(address))
    return ends


def _host_is_sensor(source: Mapping[str, Any], event: Any, ends: Sequence[str]) -> bool:
    """Whether the ``host`` of an alert is the sensor that saw the flow, and no end of it.

    The type of the alert does not tell it: a Sigma rule also reads network
    data, and its alert then holds the sensor in ``host.name``. The dataset,
    the module and the observer stand on the alert or on the record in its
    envelope, so both are asked. The flow stays out of the documents, as in
    ``_source_label`` of the timeline: an alert with no sign of a sensor keeps
    its host name.
    """
    from soc_ai.so_client.fields import (  # noqa: PLC0415 - lazy
        envelope,
        get_dotted,
        names_the_shipper,
        unwrapped,
    )

    env = envelope(source)
    name = event.subject_host
    own_ip = unwrapped(source, env, "host.ip")
    if not name and not own_ip:
        # The address is the one of the log shipper, and nothing says that the
        # alert is about that machine.
        return event.host_ip not in ends
    if len(ends) == 1 and ends[0] not in listed(own_ip):
        # A logon record holds only the address of the remote client. The own
        # addresses of the host then say nothing about a sensor.
        own_ip = None
    network = event.kind in ("suricata", "notice")
    docs = [
        {
            "host": {"ip": own_ip},
            "event": {
                "dataset": get_dotted(layer, "event.dataset"),
                "module": "suricata" if network else get_dotted(layer, "event.module"),
            },
            "observer": {"name": get_dotted(layer, "observer.name")},
        }
        for layer in (source, env)
    ]
    return all(any(names_the_shipper(doc, name or "", end) for doc in docs) for end in ends)


def _host_of(source: Mapping[str, Any], event: Any, settings: Any) -> str | None:
    """The host of an alert for a card: the machine that it names, or an end of its flow.

    An alert on network data can name its sensor, so the internal end of the
    flow is then the host. The source is the host when both ends are internal.
    """
    own: str | None = event.subject_host or event.host_ip
    ends = _flow_ends(event.src_ip, event.dst_ip)
    if not ends or (own and not _host_is_sensor(source, event, ends)):
        return own
    return internal_end(event.src_ip, event.dst_ip, settings)


def internal_end(src: str | None, dst: str | None, settings: Any) -> str | None:
    """The end of a flow that is the host: the internal end, the source first."""
    ends = _flow_ends(src, dst)
    return next((a for a in ends if _inside(a, settings)), ends[0] if ends else None)


async def _feed_alerts(ctx: Any, ids: list[str]) -> dict[str, Mapping[str, Any]]:
    """The documents of ``ids`` that the alert feed holds, by id.

    One bounded read that asks for a complete answer: a part of an answer
    could read as an id with no alert. An alert that an investigation judged
    has a known time. Each other id is searched in :data:`_RECENT` first, and
    with no window last.
    """
    from soc_ai.so_client import id_lookup  # noqa: PLC0415 - lazy
    from soc_ai.store import investigations as inv_svc  # noqa: PLC0415 - lazy
    from soc_ai.webui import alerts_query as aq  # noqa: PLC0415 - lazy

    settings = ctx.state.settings
    known = await inv_svc.lookup_times(ctx.state.db_sessionmaker, ids)
    now = datetime.now(UTC)
    hinted = [i for i in ids if i not in known]
    times: dict[str, id_lookup.Time] = {
        **known,
        **dict.fromkeys(hinted, id_lookup.Span(now - _RECENT, now)),
    }
    try:
        async with asyncio.timeout(float(settings.webui_grid_timeout_s)):
            found = await id_lookup.find_ids(
                ctx.state.elastic,
                settings.events_index_pattern,
                ids,
                times=times,
                query=lambda batch: aq.feed_ids_query(settings, batch),
                settle=True,
                hint=hinted,
                require_complete=True,
            )
    except Exception as exc:
        raise ReadFailed("the grid did not answer for the alerts of the request") from exc
    return {str(hit.get("_id")): hit for hit in found.hits}


async def _verdicts_of(
    state: Any, ids: Sequence[str], facts: Mapping[str, Mapping[str, Any]]
) -> dict[str, str]:
    """The verdict that stands on each alert of ``ids``, by id.

    ``facts`` holds the rule and the subject of each alert (:func:`_facts_of`).

    The verdict of a person comes first, then the newest verdict of the alert.
    An alert with none takes the verdict of its rule and its flow or machine,
    as its row on the Alerts page does: the card said "no verdict" for an
    alert that the page shows as a true positive.
    """
    from soc_ai.store import investigations as inv_svc  # noqa: PLC0415 - lazy

    async with state.db_sessionmaker() as db:
        own = await inv_svc.complete_verdicts_for_alerts(db, ids)
        analyst = await inv_svc.analyst_verdicts_for_alerts(db, ids)
        keys = {
            i: inv_svc.pair_key(f.get("rule"), f.get("src"), f.get("dst"), f.get("machine"))
            for i, f in facts.items()
            if i not in own and i not in analyst
        }
        pairs = await inv_svc.latest_for_pairs(
            db,
            list(set(keys.values())),
            window_days=state.settings.webui_inherit_window_days,
        )
    return {
        **{i: pairs[key].verdict or "" for i, key in keys.items() if key in pairs},
        **{i: rows[0][1] for i, rows in own.items() if rows},
        **{i: a.verdict for i, a in analyst.items()},
    }


def _facts_of(rule: str | None, event: Any, host: str | None) -> dict[str, Any]:
    """What the row keeps of an alert, so that a later read needs no grid."""
    return {
        "rule": rule,
        "src": event.src_ip,
        "dst": event.dst_ip,
        "machine": event.subject_host,
        "host": host,
    }


def _alert_title(alert_id: str, facts: Mapping[str, Any], verdict: str | None) -> str:
    host = facts.get("host")
    return titled(
        str(facts.get("rule") or alert_id),
        f"host {host}" if host else "",
        f"verdict {words_of(verdict)}" if verdict else "no verdict",
    )


async def _reread_verdicts(
    state: Any,
    targets: Sequence[Mapping[str, Any]],
    sample: Sequence[Mapping[str, Any]],
    facts: Mapping[str, Any],
) -> Reread:
    """The verdicts of the frozen alerts of an open card, as the store holds them now.

    A card lives 15 minutes, and a sweep can judge its alert in that time. The
    card kept "no verdict", and the press closed the true positive with no
    undo (review 3 of the lane). The row of an older server holds no facts:
    its sample stays, and each true positive counts as new.
    """
    ids = [str(t.get("id")) for t in targets]
    alerts = facts.get("alerts") or {}
    counted = set(facts.get("true_positives") or [])
    verdicts = await _verdicts_of(state, ids, alerts)
    now = {i for i in ids if verdicts.get(i) == "true_positive"}
    rows = []
    for row in sample:
        alert_id = str(row.get("id"))
        known = alerts.get(alert_id)
        title = _alert_title(alert_id, known, verdicts.get(alert_id)) if known else row.get("title")
        rows.append({**row, "title": title})
    return Reread(
        sample=tuple(rows), true_positives=len(now), new_true_positives=len(now - counted)
    )


def _unknown_alerts(ids: list[str]) -> TargetRefusal:
    if len(ids) == 1:
        say = f"No alert has the id {ids[0]}."
    elif len(ids) <= _UNKNOWN_NAMED_MAX:
        say = f"No alert has these ids: {', '.join(ids)}."
    else:
        first = ", ".join(ids[:_UNKNOWN_NAMED_MAX])
        say = f"{len(ids)} ids of the request have no alert. The first ids are: {first}."
    hint = f"{say} Tell the operator this. Do not propose another id."
    return TargetRefusal("alert_not_found", say=say, hint=hint)


def _events_target() -> TargetSpec:
    """The alerts that the request names by id, read from the alert feed.

    The card named an alert by its document id only, and it offered a press
    for an id that the grid does not hold (visual dogfood, HHC-26). The
    write has no undo, so the card names the rule, the host and the verdict
    of each alert. One unknown id gives no card.
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved | TargetRefusal:
        from soc_ai.so_client.fields import detection_name_of_source  # noqa: PLC0415 - lazy
        from soc_ai.webui import alerts_query as aq  # noqa: PLC0415 - lazy

        ids = listed(getattr(params, "alert_ids", None))
        if not ids:
            return Resolved()
        settings = ctx.state.settings
        hits = await _feed_alerts(ctx, ids)
        unknown = [i for i in ids if i not in hits]
        if unknown:
            return _unknown_alerts(unknown)
        events = {i: aq.event_of_hit(hits[i]) for i in ids}
        by_note = getattr(settings, "webui_extra_detections", True)
        rules = {
            i: detection_name_of_source(hits[i].get("_source") or {}, notices_by_note=by_note)
            for i in ids
        }
        facts = {
            i: _facts_of(rules[i], e, _host_of(hits[i].get("_source") or {}, e, settings))
            for i, e in events.items()
        }
        verdicts = await _verdicts_of(ctx.state, ids, facts)
        true_positives = [i for i in ids if verdicts.get(i) == "true_positive"]
        sample = [
            {
                **sample_row("alert", i, _alert_title(i, facts[i], verdicts.get(i))),
                "event_at": events[i].timestamp or None,
            }
            for i in ids[:SAMPLE_SIZE]
        ]
        return Resolved(
            ids=tuple(ids),
            count=len(ids),
            sample=tuple(sample),
            high_alerts=sum(1 for e in events.values() if e.severity in ("critical", "high")),
            true_positives=len(true_positives),
            facts={"alerts": facts, "true_positives": true_positives},
        )

    return TargetSpec("alert", "", "ids", ACK_EVENTS_MAX, resolve=resolve, reread=_reread_verdicts)


_GROUP = _group_target()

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
    note=(
        "This opens one Security Onion case for each pair of machines and attaches the "
        f"alerts of the rule. No undo exists. {_DEFAULT_WINDOW}"
    ),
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
    label="Acknowledge {items}",
    note="This writes the acknowledge to Security Onion for each named alert. No undo exists.",
    params=AckEventsParams,
    target=_events_target(),
    build=all_at_once("POST", "/api/v1/alerts/ack-events", body=lambda f, ids: {"es_ids": ids}),
    stakes="grid_write",
    verbs=("acknowledge",),
)
act(
    "alerts.assign",
    "POST",
    "/api/v1/alerts/assign",
    label="Take the rule as its owner",
    note=(
        "Sets the operator who presses as the owner of the alerts of the rule. "
        "An undo gives the rule back to its earlier owner, when nobody changed the mark "
        f"after the press. {_NO_SO}"
    ),
    params=RuleParams,
    target=_owner_target(_TAKE_FROM),
    build=per_target(
        "POST",
        "/api/v1/alerts/assign",
        body=lambda f, t: {"rule_name": t, "state": None, **_owner_seen(f, _TAKE_FROM)},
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
    target=_owner_target(_CLEAR_FROM),
    build=per_target(
        "POST",
        "/api/v1/alerts/assign",
        body=_clear_body,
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
