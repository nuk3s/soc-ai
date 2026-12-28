"""The bulk verbs of one item type: the rule item of Needs you.

A rule item is the rule of one or more open false positives
(:mod:`soc_ai.webui.rule_decisions`). The verbs (bulk plan, decision 19):

* ``acknowledge`` replays ``POST /rule-decisions/{key}`` one rule at a time
  with ``wait_background=True``, so the press reads the result of each
  decision before the next rule. A decision that stops on a systemic cause
  (Security Onion refused or did not answer, or the audit trail refused the
  intent record) holds back each later rule. One press takes at most
  :data:`ACK_RULE_CAP` rules and :data:`ACK_ALERT_CAP` alerts. The alert cap
  is one budget for the press: each decision gets the part that is left in
  ``maxAlerts``, and its own alerts and its inherited cluster write no more.
  A rule with more alerts than the part that is left takes that part
  (decision 30). Each decision writes only the alerts that the plan counted
  for its rule (``Target.counted``). The option ``include_weak`` adds the group with weak
  evidence, and ``standing`` makes each decision standing when the press
  acts on the whole rule.
* ``dismiss`` replays the decision ``leave_open``: the rule leaves Needs you,
  also a rule that waits for its held alerts alone,
  for the term ``rule_decision_days``. One press makes at most
  :data:`INNER_CALL_CAP` of them. The undo replays
  ``POST /rule-decisions/{key}/end`` with ``leave_open``, and only while the
  decision of the press is the one in force.
* ``archive`` archives the open false positive investigations of each rule in
  the window of the press (decision 20). The alerts stay open in Security
  Onion. One press archives at most :data:`STORE_CAP` investigations, and a
  rule with more takes the part that is left. The undo restores the
  investigations that this press archived.
* ``restore`` puts back the archived open false positives of each rule in
  the window, for the Archived view.

The window of a target. A press on a filter holds the window in the frozen
filter. A press on a selection of ids has no filter, so the page sends the
window of each rule row in ``seen``: ``w|<since>|<until>|<reasons>``, with
ISO-8601 times and the reasons joined by a comma, each part empty when the
page sets none (:func:`window_seen`). The rule row states the false positives
of that window, so the press acts on the same false positives.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_verbs import (
    INTENT_CHUNK,
    BulkFilter,
    ItemResult,
    ItemStatus,
    ItemType,
    Plan,
    PressCtx,
    PressStopped,
    Target,
    Verb,
    preview_read,
    register,
)
from soc_ai.webui.bulk_writes import ACK_ALERT_CAP, ACK_RULE_CAP, INNER_CALL_CAP, STORE_CAP
from soc_ai.webui.grid_gap_probe import grid_seen_down

if TYPE_CHECKING:
    from soc_ai.webui.rule_decisions import WriteCounts

_LOGGER = logging.getLogger(__name__)

ITEM: ItemType = "rule"

# The reasons of a skip, as the console and the result read them.
SKIP_NOTHING_OPEN = "nothing_open"
# Each open false positive that the press can take has weak evidence. The rule
# can also hold a checked one on the machines of a true positive, or one that a
# feed lists. No option of the press takes those.
SKIP_WEAK_ONLY = "weak_only"
# The rule has open false positives, and each one that the press can take is on
# the machines of a true positive of the rule. The press leaves them out.
SKIP_ON_TRUE_POSITIVE = "on_true_positive"
SKIP_OVER_CAP = "over_cap"
# Each open false positive of the rule has an indicator on a feed.
SKIP_FEED_HOLD = "rule_feed_hold"
SKIP_CHANGED = "changed"
# The plan took no alert of the rule, and the rule holds open ones at the press.
SKIP_NOT_COUNTED = "not_counted"
SKIP_NOT_ARCHIVED = "not_archived"
# The refusal of the decision leave_open on a rule with a true positive that
# stands, as the route names it (routes_rule_decisions._refuse_leave_open).
SKIP_TRUE_POSITIVE = "rule_has_true_positive"
# The refusal of the decision leave_open on a rule that is left open already
# (routes_rule_decisions._refuse_leave_open).
SKIP_LEFT_OPEN = "rule_left_open"

# The sentence of the option ``standing`` under a window or a reason. A
# standing decision acts on the whole rule, so the plan offers it off with
# this sentence, and the bulk bar shows it beside the checkbox.
STANDING_NEEDS_ALL = (
    "A standing decision acts on the whole rule. Set the time filter to all and clear "
    "the reason to offer it."
)

# The hold reason of a high or critical alert, or a malware or exploit alert.
_HIGH_STAKES = "high_stakes"
# The verdict of each open false positive of a rule item.
_FALSE_POSITIVE = "false_positive"

_HINTS = {
    SKIP_NOTHING_OPEN: "The rule has no open false positive in the window.",
    SKIP_WEAK_ONLY: (
        "Each open false positive that the press can take has weak evidence. Turn on the option "
        "for weak evidence to acknowledge them."
    ),
    SKIP_ON_TRUE_POSITIVE: (
        "Each open false positive that the press can take is on the machines of a true "
        "positive. Decide on the rule."
    ),
    SKIP_OVER_CAP: "The press reached its cap. Press again for the rest.",
    SKIP_FEED_HOLD: (
        "A blocklist or a MISP event lists an indicator of each open false positive that the "
        "press can take. Acknowledge one of them on the Alerts page."
    ),
    SKIP_CHANGED: "The rule changed after the press. soc-ai left it.",
    SKIP_NOT_COUNTED: (
        "The button did not count the open alerts of the rule. Select the rule again and press "
        "Acknowledge."
    ),
    SKIP_NOT_ARCHIVED: "The rule has no archived false positive in the window.",
    SKIP_TRUE_POSITIVE: "This rule holds a true positive verdict that stands.",
    SKIP_LEFT_OPEN: "An analyst left this rule open already.",
}

# The keys of ``Target.counted``: the alerts of the default press, and the
# alerts of a press with the option for weak evidence.
COUNTED = "alerts"
COUNTED_WEAK = "with_weak"

# The prefix of the window of a rule row in ``seen``.
SEEN_PREFIX = "w"
SEEN_MAX = 128

# The route statuses that stop a press: each next replay meets them too.
_STOP_STATUSES = frozenset({401, 403, 429})
# The refusals of a standing decision. The press then makes the one-time
# acknowledge of the rule (design, section 4).
_STANDING_REFUSALS = frozenset(
    {
        "rule_auto_ack_off",
        "rule_has_true_positive",
        "rule_decision_standing",
        "rule_acknowledges_alone",
        "rule_standing_needs_all",
    }
)
# The audit session of the intent records of the investigations.
_AUDIT_SESSION = "bulk-press"


@dataclass(frozen=True)
class RuleWindow:
    """The window of one rule target: naive UTC bounds of the event time, and the reasons."""

    since: datetime | None = None
    until: datetime | None = None
    reasons: tuple[str, ...] = ()

    @property
    def narrows(self) -> bool:
        return self.since is not None or self.until is not None or bool(self.reasons)


def _iso(value: datetime | None) -> str:
    if value is None:
        return ""
    aware = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _naive(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def window_seen(since: datetime | None, until: datetime | None, reasons: Iterable[str] = ()) -> str:
    """The ``seen`` of a rule row: its window and its reasons, as the console sends it."""
    return "|".join((SEEN_PREFIX, _iso(since), _iso(until), ",".join(reasons)))[:SEEN_MAX]


def _parse_time(text: str) -> datetime | None:
    if not text:
        return None
    try:
        return _naive(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        return None


def parse_seen(seen: str | None) -> RuleWindow | None:
    """The window that a ``seen`` of :func:`window_seen` holds, or None for another ``seen``."""
    if not seen:
        return None
    parts = seen.split("|")
    if len(parts) != 4 or parts[0] != SEEN_PREFIX:
        return None
    reasons = tuple(r for r in parts[3].split(",") if r)
    return RuleWindow(_parse_time(parts[1]), _parse_time(parts[2]), reasons)


def window_of(target: Target, flt: BulkFilter) -> RuleWindow:
    """The window of a target: its ``seen`` when the page sent one, else the frozen filter."""
    found = parse_seen(target.seen)
    if found is not None:
        return found
    since, until = flt.window()
    return RuleWindow(since, until, tuple(flt.reasons))


def _threshold(state: Any) -> float:
    return float(state.settings.auto_ack_fp_threshold)


async def _rows_of(
    state: Any, names: Sequence[str], *, archived: str = "exclude"
) -> dict[str, list[Any]]:
    """The open false positives of each rule of ``names``, at every age. One session.

    A preview reads each set once for the plans of its verbs (``preview_read``).
    """
    from soc_ai.webui import feed_hold  # noqa: PLC0415 - lazy
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

    if not names:
        return {}
    mode: Literal["only", "exclude"] = "only" if archived == "only" else "exclude"

    async def read() -> dict[str, list[Any]]:
        async with state.db_sessionmaker() as db:
            rows = await rd.open_false_positives(
                db,
                threshold=_threshold(state),
                rule_names=list(names),
                archived=mode,
                blocklist=feed_hold.loaded_blocklist(state),
            )
        return rd.by_rule(rows)

    return await preview_read(("rule_rows", mode, tuple(names)), read)


def _in(rows: Iterable[Any], window: RuleWindow) -> list[Any]:
    """The rows in the window and of the reasons of the window."""
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

    wanted = frozenset(window.reasons)
    return [
        row
        for row in rows
        if rd.in_window(row, window.since, window.until) and rd.matches_reasons(row, wanted)
    ]


async def _held_of(state: Any, names: Sequence[str]) -> dict[str, list[Any]]:
    """The held alerts of each rule of ``names``, by the reader of the Needs you list.

    A rule can wait in Needs you for its held alerts alone. Dismiss takes such
    a rule too. Acknowledge and Archive act on open false positives only.
    """
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

    if not names:
        return {}

    async def read() -> dict[str, list[Any]]:
        out: dict[str, list[Any]] = {}
        async with state.db_sessionmaker() as db:
            for alert in await rd.held_alerts(db, state.settings, rule_names=list(names)):
                out.setdefault(alert.rule_name, []).append(alert)
        return out

    return await preview_read(("rule_held", tuple(names)), read)


def _held_in(alerts: Iterable[Any], window: RuleWindow) -> list[Any]:
    """The held alerts in the window and of the reasons of the window, as the list filters them."""
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

    return [
        a
        for a in alerts
        if rd.in_window(a, window.since, window.until)
        and (not window.reasons or a.reason in window.reasons)
    ]


async def _tp_pairs(state: Any, names: Sequence[str]) -> dict[str, frozenset[Any]]:
    """The machine pairs of the true positives of each rule that stand (F4).

    One batch read for all the names, the reader of the Needs you list, so a
    rule row and its plan count the same pairs. The plan read one query for
    each rule before (integrated review 2026-12-15).
    """
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

    async def read() -> dict[str, frozenset[Any]]:
        async with state.db_sessionmaker() as db:
            found = await rd.true_positive_pairs_of(db, names)
        return {name: found.get(name, frozenset()) for name in names}

    return await preview_read(("rule_pairs", tuple(names)), read)


def _skip(target_id: str, reason: str, hint: str | None = None) -> ItemResult:
    return ItemResult(ITEM, target_id, "skipped", reason, hint or _HINTS.get(reason))


def _refusal(answer: Any) -> tuple[str, str | None]:
    """The reason and the hint of a refusal of a route."""
    detail = answer.get("detail") if isinstance(answer, dict) else None
    if isinstance(detail, dict):
        return str(detail.get("reason") or "refused"), detail.get("hint")
    return "refused", str(detail) if detail else None


def _stops(status: int) -> bool:
    return status in _STOP_STATUSES or status >= 500


@dataclass
class _AckTally:
    """The count of the rules and the alerts of an Acknowledge press, and the cause of a stop."""

    rules: int = 0
    alerts: int = 0
    cause: str | None = None
    # True when Security Onion answered the write that stopped the press with an error.
    answered: bool = False


async def _decision_result(
    ctx: PressCtx,
    rule_name: str,
    decision_id: int,
    tally: _AckTally,
    hint: str | None,
    budget: int,
) -> ItemResult:
    """The result of one rule from the record of its decision, after its background work.

    A grid that did not answer before the first write, and a stop of the
    fan-out on a systemic cause, set ``tally.cause``: the press holds back
    each later rule. The alerts that the decision handled count to the alert
    cap of the press: the written ones and the failed ones, with the inherited
    cluster. A decision that still works counts its whole ``budget``.
    """
    from soc_ai.store import rule_decisions as rd_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import RuleDecision  # noqa: PLC0415 - lazy
    from soc_ai.webui.bulk_writes import refused_hint  # noqa: PLC0415 - lazy

    async with ctx.state.db_sessionmaker() as db:
        row = await db.get(RuleDecision, decision_id)
        if row is None:
            tally.alerts += budget
            return ItemResult(ITEM, rule_name, "unconfirmed", "decision_missing")
        standing = row.decision == rd_store.DECISION_STANDING
        state, written, failed = row.state, int(row.alerts or 0), int(row.failed or 0)
        detail = dict(row.detail) if isinstance(row.detail, dict) else {}
    tally.alerts += budget if state == rd_store.STATE_ACKNOWLEDGING else written + failed
    if detail.get("unread"):
        # The grid did not answer before the first write: no write.
        tally.cause = "grid"
        return ItemResult(ITEM, rule_name, "failed", "grid", "Security Onion did not answer.")
    if detail.get("cause"):
        tally.cause = str(detail["cause"])
        tally.answered = bool(detail.get("answered"))
    if state == rd_store.STATE_ACKNOWLEDGING:
        return ItemResult(ITEM, rule_name, "unconfirmed", "decision_running")
    # The parts of ``failed`` (round 2, lane 2): the decision counts each
    # alert that it did not acknowledge in ``failed``, and keeps the alerts
    # with no write and the writes that no read settled apart in ``detail``.
    held = min(failed, int(detail.get("held_back") or 0))
    unconfirmed = min(failed - held, int(detail.get("unconfirmed") or 0))
    hard = failed - held - unconfirmed
    # The hint holds the cause only. The four counts state the alerts.
    cause = refused_hint(hard, int(detail.get("refused") or 0))
    hint = " ".join(part for part in (cause, hint) if part) or None
    # A rule with a write that did not land is no success, also when a part of
    # its alerts landed. The status is the one that the alert group handler
    # gives, so the toast has no success tone and states the cause.
    status: ItemStatus = "done"
    if failed:
        status = "unconfirmed" if unconfirmed and not hard else "failed"
    elif not written and state != rd_store.STATE_DONE:
        status = "failed"
    return ItemResult(
        ITEM,
        rule_name,
        status,
        tally.cause if status != "done" else None,
        hint,
        alerts=written,
        alerts_failed=hard,
        alerts_unconfirmed=unconfirmed,
        alerts_no_write=held,
        held_feed=int(detail.get("held_feed") or 0),
        # The plan can name its alerts, or the cap of the press cut them. Each
        # alert past them is open, and the result states it (pv-backend-1).
        not_counted=int(detail.get("over_budget") or 0),
        not_counted_capped=bool(detail.get("capped")),
        not_counted_standing=standing,
    )


@dataclass
class _AckChoice:
    """The rows of one rule that an Acknowledge takes, with and without the weak option.

    ``on_true_positive`` counts the rows of the group confident that the
    press leaves out: they are on the machines of a true positive. ``listed``
    counts the rows that the press leaves out with each option, because a
    feed lists an indicator of them. ``left_on_pair`` is true when a row of
    either group that no feed lists is on the machines of a true positive.
    """

    confident: list[Any]
    weak: list[Any]
    on_true_positive: int = 0
    listed: int = 0
    left_on_pair: bool = False


def _ack_choice(rows: Sequence[Any], tp_pairs: frozenset[Any]) -> _AckChoice:
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

    confident = rd.selected(rows, include_weak=False, tp_pairs=tp_pairs)
    every = rd.selected(rows, include_weak=True, tp_pairs=tp_pairs)
    mine = {row.id for row in confident}
    held = sum(
        1 for row in rd.in_group(rows, rd.CONFIDENT) if rd.on_true_positive_pair(row, tp_pairs)
    )
    listed = sum(1 for row in rows if row.listed)
    left_on_pair = any(not row.listed and rd.on_true_positive_pair(row, tp_pairs) for row in rows)
    return _AckChoice(
        confident, [row for row in every if row.id not in mine], held, listed, left_on_pair
    )


def _empty_reason(choice: _AckChoice) -> str:
    """Why an Acknowledge takes no row of a rule: the skip reason."""
    if choice.weak:
        return SKIP_WEAK_ONLY
    if choice.left_on_pair:
        return SKIP_ON_TRUE_POSITIVE
    return SKIP_FEED_HOLD if choice.listed else SKIP_NOTHING_OPEN


@dataclass
class _AckFit:
    """The rules and the alerts of an Acknowledge press under its two caps."""

    rules: int = 0
    alerts: int = 0
    over: int = 0
    # The alerts that the press takes with the hold reason high_stakes. A
    # rule that takes a part of its alerts counts at most that part.
    high: int = 0
    # The rules that the press takes, by their place in the choices.
    taken: list[int] = field(default_factory=list)


def _fit(
    choices: Sequence[_AckChoice], *, include_weak: bool, budget: bulk_verbs.Budget
) -> _AckFit:
    """The caps of the press in the order of the targets, as the press applies them.

    A rule past :data:`ACK_RULE_CAP` or past the replays that are left of
    ``budget``, or after the alerts reach :data:`ACK_ALERT_CAP` or the alerts
    that are left of ``budget``, is over the cap. A rule with more alerts
    than the part of the cap that is left takes that part (decision 30).
    ``budget`` is the part of the caps of the press that the types before
    the rules left.
    """
    rule_cap = min(ACK_RULE_CAP, budget.calls)
    alert_cap = min(ACK_ALERT_CAP, budget.alerts)
    fit = _AckFit()
    for place, choice in enumerate(choices):
        chosen = len(choice.confident) + (len(choice.weak) if include_weak else 0)
        if not chosen:
            continue
        if fit.rules >= rule_cap or fit.alerts >= alert_cap:
            fit.over += 1
            continue
        take = min(chosen, alert_cap - fit.alerts)
        rows = [*choice.confident, *(choice.weak if include_weak else [])]
        high = sum(1 for row in rows if row.reason == _HIGH_STAKES)
        fit.rules += 1
        fit.taken.append(place)
        fit.alerts += take
        fit.high += min(high, take)
    return fit


async def _written_counts(
    state: Any,
    targets: Sequence[Target],
    flt: BulkFilter,
    choices: Sequence[_AckChoice],
    rows: dict[str, list[Any]],
    pairs: dict[str, frozenset[Any]],
    places: Sequence[int],
) -> dict[int, WriteCounts] | None:
    """The alerts that the press writes for each rule of ``places``, by its place.

    None when the grid did not answer for one rule in
    ``webui_grid_timeout_s``: a sum with a gap is no count.
    """
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

    if grid_seen_down(state) or getattr(state, "elastic", None) is None:
        return None
    gate = asyncio.Semaphore(rd.ACK_CONCURRENCY)

    async def one(place: int) -> WriteCounts | None:
        target, choice = targets[place], choices[place]
        window = window_of(target, flt)
        async with gate:
            return await rd.count_writes(
                state,
                target.id,
                choice.confident,
                choice.weak,
                listed=[row for row in rows.get(target.id, []) if row.listed],
                tp_pairs=pairs[target.id],
                since=window.since,
                until=window.until,
                # The press of a row follows its preview at once.
                fresh=bool(flt.rules),
            )

    try:
        async with asyncio.timeout(float(state.settings.webui_grid_timeout_s)):
            found = await asyncio.gather(*(one(place) for place in places))
    except Exception:
        _LOGGER.warning("bulk verbs: the grid did not count the alerts of the rules", exc_info=True)
        return None
    if any(counts is None for counts in found):
        return None
    return {place: counts for place, counts in zip(places, found, strict=True) if counts}


def _reached(places: Sequence[int], sizes: dict[int, int], cap: int) -> list[int]:
    """The rules of ``places`` that a press with ``cap`` alerts reaches, in their order.

    Each rule takes its alerts first come, first served. A rule after the
    spent cap waits for the next press. A rule with no alert to write takes
    no part of the cap.
    """
    out: list[int] = []
    left = cap
    for place in places:
        if not sizes[place] or left > 0:
            out.append(place)
            left -= min(sizes[place], left)
    return out


def _counted(
    targets: Sequence[Target],
    written: dict[int, WriteCounts],
    default: _AckFit,
    weak: _AckFit | None,
    cap: int,
) -> dict[str, dict[str, list[str]]]:
    """The alerts that the plan counted for each rule, for ``Target.counted``.

    Each rule takes its alerts in the order of the targets, up to ``cap``
    alerts for the press, as the label states. A rule that the plan does not
    take, or whose alerts are all past the cap, has no list, so the press
    leaves it. A rule with no alert to write has an empty list: its press
    closes the investigations whose alerts Security Onion holds closed.
    ``weak`` is None when no rule has weak evidence. A rule keeps the list
    :data:`COUNTED_WEAK` only when it differs from the list of the default
    press.
    """
    out: dict[str, dict[str, list[str]]] = {target.id: {} for target in targets}
    left = cap
    for place in _reached(default.taken, {p: len(w.ids) for p, w in written.items()}, cap):
        ids = written[place].ids[:left]
        out[targets[place].id][COUNTED] = list(ids)
        left -= len(ids)
    if weak is None:
        return out
    left = cap
    every: dict[str, list[str]] = {}
    for place in _reached(weak.taken, {p: len(w.every_ids) for p, w in written.items()}, cap):
        ids = written[place].every_ids[:left]
        every[targets[place].id] = list(ids)
        left -= len(ids)
    for name, lists in out.items():
        # The weak alerts of the rules before it can use the whole cap. The
        # press then writes no alert of this rule.
        found = every.get(name, [] if COUNTED in lists else None)
        if found is not None and found != lists.get(COUNTED):
            lists[COUNTED_WEAK] = found
    return out


def _high_part(high: int, matched: int, taken: int) -> tuple[int, bool]:
    """The high alerts of a press that takes ``taken`` of ``matched`` alerts, and if it is known.

    When the cap cuts the alerts, the plan does not state which ones the
    press takes. The count is then known only for no high alert and for high
    alerts only.
    """
    if matched <= taken or high == 0:
        return high, True
    return (taken, True) if high >= matched else (high, False)


class RuleHandler:
    """The bulk verbs of the rule items."""

    item_type: ItemType = ITEM
    # The fields of the filter that ``resolve`` applies (bulk_verbs.filter_gap).
    # Each rule item holds open false positives, so the verdict false_positive
    # is the one verdict that it applies.
    filter_fields = frozenset({"reasons", "rules", "verdicts"})
    filter_values: ClassVar[dict[str, frozenset[str]]] = {"verdicts": frozenset({_FALSE_POSITIVE})}

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]:
        """The rules with open false positives under the filter, the largest first.

        Ids are rule names. A rule that an analyst left open is no item, and
        the read leaves it out. The frozen filter holds absolute bounds, and
        each target holds them in ``seen`` too.
        """
        from soc_ai.api.webui import routes_rule_decisions as rules_route  # noqa: PLC0415 - lazy

        if ids is not None:
            names = list(dict.fromkeys(i for i in ids if i and i.strip()))
            return [Target(ITEM, name, None, name, None) for name in names]
        if any(v != _FALSE_POSITIVE for v in flt.verdicts):
            return []
        since, until = flt.window()
        _rows, summaries = await rules_route.rule_reads(
            state,
            since=since,
            until=until,
            reasons=flt.reasons or None,
            archived="only" if flt.archived else "exclude",
        )
        wanted = set(flt.rules)
        chosen = [s for s in summaries if not wanted or s.rule_name in wanted]
        chosen.sort(key=lambda s: (-s.count, s.rule_name))
        seen = window_seen(since, until, flt.reasons)
        return [Target(ITEM, s.rule_name, seen, s.rule_name, s.event_at) for s in chosen]

    async def plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        """The plan of one verb on the rule targets. The caps of the press apply here too."""
        names = [t.id for t in targets]
        if verb == "restore":
            rows = await _rows_of(state, names, archived="only")
            applies = sum(1 for t in targets if _in(rows.get(t.id, []), window_of(t, flt)))
            return Plan(
                verb=verb,
                applies=applies,
                can_undo=False,
                skips=_skips({SKIP_NOT_ARCHIVED: len(targets) - applies}),
            )
        rows = await _rows_of(state, names)
        if verb == "acknowledge":
            return await self._plan_ack(state, targets, flt, rows)
        if verb == "dismiss":
            # One replay of the decision for each rule, so the cap of the
            # inner calls of a press is the cap of the rules. The route
            # refuses a rule with a true positive that stands, so the plan
            # counts it as a skip (dogfood 2026-12-16: "Dismiss 1 rule" on a
            # rule that the press then refused).
            waiting = await _held_of(state, names)
            open_names = [
                t.id
                for t in targets
                if _in(rows.get(t.id, []), window_of(t, flt))
                or _held_in(waiting.get(t.id, []), window_of(t, flt))
            ]
            held = await _tp_rules(state, open_names)
            # The route refuses a rule that is left open already too, so the
            # plan counts it as a skip (recheck 2026-12-16, finding 17).
            left = await _left_open_rules(state, [n for n in open_names if n not in held])
            open_rules = len(open_names) - len(held) - len(left)
            # The replays of one press are one budget for each type, in the
            # order of the work (recheck 2026-12-16, finding 18).
            budget = bulk_verbs.plan_budget()
            applies = max(0, min(open_rules, INNER_CALL_CAP, budget.calls))
            budget.calls -= applies
            # The term of the decision, for the effect line of the console:
            # the rule and its later false positives leave Needs you for it.
            days = int(getattr(state.settings, "rule_decision_days", 30) or 30)
            # The decision takes the whole rule out of Needs you, so the open
            # false positives of each age leave with it, and not only the ones
            # of the window. The line states that count: a row of the 24 hour
            # window showed 1, and 247 left (recheck of round 2, WALK-06).
            taken = [n for n in open_names if n not in held and n not in left][:applies]
            leaving = sum(len(rows.get(n, [])) for n in taken)
            alerts = sum(len(waiting.get(n, [])) for n in taken)
            return Plan(
                verb=verb,
                applies=applies,
                can_undo=True,
                skips=_skips(
                    {
                        SKIP_NOTHING_OPEN: len(targets) - len(open_names),
                        SKIP_TRUE_POSITIVE: len(held),
                        SKIP_LEFT_OPEN: len(left),
                        SKIP_OVER_CAP: open_rules - applies,
                    }
                ),
                options={
                    "leave_open_days": days,
                    "open_false_positives": leaving,
                    "held_alerts": alerts,
                },
            )
        # The archive of the open false positives of each rule. A rule with
        # more than the part of the cap that is left takes that part.
        applies, records, matched, over = 0, 0, 0, 0
        for target in targets:
            found = len(_in(rows.get(target.id, []), window_of(target, flt)))
            if not found:
                continue
            matched += found
            if records >= STORE_CAP:
                over += 1
                continue
            applies += 1
            records += min(found, STORE_CAP - records)
        empty = len(targets) - applies - over
        return Plan(
            verb=verb,
            applies=applies,
            can_undo=True,
            skips=_skips({SKIP_NOTHING_OPEN: empty, SKIP_OVER_CAP: over}),
            options={"investigations": records, "investigations_total": matched},
        )

    async def _plan_ack(
        self,
        state: Any,
        targets: list[Target],
        flt: BulkFilter,
        rows: dict[str, list[Any]],
    ) -> Plan:
        pairs = await _tp_pairs(state, [t.id for t in targets])
        choices: list[_AckChoice] = []
        windowed = False
        for target in targets:
            window = window_of(target, flt)
            windowed = windowed or window.narrows
            choices.append(_ack_choice(_in(rows.get(target.id, []), window), pairs[target.id]))
        budget = bulk_verbs.plan_budget()
        alert_cap = min(ACK_ALERT_CAP, budget.alerts)
        confident = _fit(choices, include_weak=False, budget=budget)
        with_weak = _fit(choices, include_weak=True, budget=budget)
        # The types after the rules share the rest of the caps of the press.
        # Each rule costs one replay. The default press takes no weak alert.
        budget.calls -= confident.rules
        budget.alerts -= confident.alerts
        empty = [_empty_reason(c) for c in choices if not c.confident]
        skips = {
            SKIP_NOTHING_OPEN: empty.count(SKIP_NOTHING_OPEN),
            SKIP_FEED_HOLD: empty.count(SKIP_FEED_HOLD),
            SKIP_WEAK_ONLY: empty.count(SKIP_WEAK_ONLY),
            SKIP_ON_TRUE_POSITIVE: empty.count(SKIP_ON_TRUE_POSITIVE),
            SKIP_OVER_CAP: confident.over,
        }
        applies, alerts = confident.rules, confident.alerts
        weak_applies = with_weak.rules
        # The alerts that matched before the cap (decision 30). The label
        # states "2,000 of 2,400 alerts" when the cap cut them.
        matched = sum(len(c.confident) for c in choices)
        matched_weak = sum(len(c.weak) for c in choices)
        weak_alerts = with_weak.alerts - alerts
        # The high alerts come from the read of the alerts that the press
        # writes. The hold reasons of the store counted 1 beside a label of
        # 25 alerts (verify of 2026-12-22). With no answer of the grid, the
        # store states only that a rule holds such alerts.
        high, high_known = confident.high, confident.high == 0
        weak_high, weak_high_known = with_weak.high, with_weak.high == 0
        # The label states the alerts that the press writes: the open own
        # alerts and the open alerts that inherit a verdict. The store holds
        # one alert for each investigation, so its count read "1 alert" for a
        # press that wrote 25 (walk 2026-12-22). The budget of the press keeps
        # the count of the store.
        written = await _written_counts(
            state, targets, flt, choices, rows, pairs, sorted({*confident.taken, *with_weak.taken})
        )
        # A rule that the press takes states its held alerts from the same plan,
        # as its result does. The store alone has one alert for each
        # investigation, and no alert that inherits the verdict.
        held_feed = sum(c.listed for c in choices)
        has_weak = any(c.weak for c in choices)
        counted: dict[str, dict[str, list[str]]] = {}
        if written is not None:
            counted = _counted(
                targets, written, confident, with_weak if has_weak else None, alert_cap
            )
            # The store holds one alert for each investigation, so the counted
            # alerts can spend the cap before a rule that the store fit in.
            reached = _reached(
                confident.taken, {p: w.alerts for p, w in written.items()}, alert_cap
            )
            skips[SKIP_OVER_CAP] += applies - len(reached)
            applies = len(reached)
            weak_applies = len(
                _reached(with_weak.taken, {p: w.every for p, w in written.items()}, alert_cap)
            )
            held_feed += sum(written[p].feed_held - choices[p].listed for p in confident.taken)
            matched = sum(written[p].alerts for p in confident.taken)
            alerts = min(matched, alert_cap)
            every = sum(written[p].every for p in with_weak.taken)
            matched_weak = max(0, every - matched)
            weak_alerts = max(0, min(every, alert_cap) - alerts)
            high, high_known = _high_part(
                sum(written[p].high for p in confident.taken), matched, alerts
            )
            weak_high, weak_high_known = _high_part(
                sum(written[p].every_high for p in with_weak.taken), every, min(every, alert_cap)
            )
        options: dict[str, Any] = {}
        if has_weak:
            options["include_weak"] = {
                "adds_items": max(0, weak_applies - applies),
                "adds_alerts": weak_alerts,
                "adds_alerts_total": matched_weak,
                "adds_high_alerts": max(0, weak_high - high),
                "high_alerts_known": weak_high_known,
            }
        # A standing decision acts on the whole rule: the option applies only
        # when no target has a window, and the setting of the automatic
        # acknowledge is on (the route refuses it else). Else the plan offers
        # it off, with the sentence of the reason. The setting comes first:
        # with it off no window change offers the option, and the option was
        # absent with no reason (dogfood 2026-12-16).
        if not bool(getattr(state.settings, "auto_ack_fp_enabled", False)):
            from soc_ai.api.webui.routes_rule_decisions import (  # noqa: PLC0415 - cycle
                AUTO_ACK_OFF_WHY,
            )

            options["standing"] = {"disabled": AUTO_ACK_OFF_WHY}
        elif windowed:
            options["standing"] = {"disabled": STANDING_NEEDS_ALL}
        else:
            options["standing"] = {}
        # With no answer of the grid the plan counts the false positives of
        # the store. The label then reads "false positives", and the line
        # states that the count of the alerts is not known, as for a campaign
        # (dogfood 2026-12-16).
        return Plan(
            verb="acknowledge",
            applies=applies,
            alerts=alerts,
            alerts_total=matched if matched > alerts else None,
            high_alerts=high,
            high_alerts_known=high_known,
            on_true_positive=sum(c.on_true_positive for c in choices),
            held_feed=held_feed,
            alerts_known=written is not None,
            writes_so=True,
            can_undo=False,
            skips=_skips(skips),
            options=options,
            counted=counted,
        )

    async def apply(
        self, ctx: PressCtx, verb: Verb, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        """The work of one verb. One result for each target."""
        if verb == "acknowledge":
            async for result in self._acknowledge(ctx, targets):
                yield result
        elif verb == "dismiss":
            async for result in self._dismiss(ctx, targets):
                yield result
        elif verb in ("archive", "restore"):
            async for result in self._archive(ctx, verb, targets):
                yield result
        else:
            for target in targets:
                yield _skip(target.id, "not_offered")

    async def undo(
        self, ctx: PressCtx, verb: Verb, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]:
        """The undo of a Dismiss or an Archive press. One result for each done target."""
        if verb == "dismiss":
            async for result in self._end_left_open(ctx, done):
                yield result
        elif verb == "archive":
            async for result in self._restore_press(ctx, done):
                yield result
        else:
            for item in done:
                yield _skip(item.id, "no_undo")

    # ── Acknowledge ─────────────────────────────────────────────────────────

    async def _acknowledge(self, ctx: PressCtx, targets: list[Target]) -> AsyncIterator[ItemResult]:
        """One decision for each rule, one at a time, with the stop on a systemic cause."""
        tally = _AckTally()
        for target in targets:
            if tally.cause is not None:
                yield ItemResult(ITEM, target.id, "held_back", tally.cause)
                continue
            before = tally.alerts
            result = await self._ack_one(ctx, target, tally)
            # The alerts of the decision count to the one alert budget of the press.
            ctx.alerts += tally.alerts - before
            # A systemic cause of the decision ends the press with it, so the
            # toast states it. No cause changes nothing.
            ctx.halt(tally.cause, answered=tally.answered)
            yield result

    async def _ack_one(self, ctx: PressCtx, target: Target, tally: _AckTally) -> ItemResult:
        """The decision on one rule. A systemic cause goes to ``tally.cause``."""
        from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

        include_weak = bool(ctx.options.get("include_weak"))
        window = window_of(target, ctx.flt)
        rows = (await _rows_of(ctx.state, [target.id])).get(target.id, [])
        pairs = (await _tp_pairs(ctx.state, [target.id]))[target.id]
        choice = _ack_choice(_in(rows, window), pairs)
        chosen = [*choice.confident, *(choice.weak if include_weak else [])]
        if not chosen:
            return replace(_skip(target.id, _empty_reason(choice)), held_feed=choice.listed)
        # The part of the caps that is left: of the rules, and of the press
        # that the types before the rules used too.
        left = ctx.left()
        budget = min(ACK_ALERT_CAP - tally.alerts, left.alerts)
        if tally.rules >= ACK_RULE_CAP or budget <= 0 or left.calls <= 0:
            return _skip(target.id, SKIP_OVER_CAP)
        # The decision writes no more than the budget, with its inherited
        # cluster (decision 29), and only the alerts that the plan counted for
        # this rule. One total for the press let the first rule take the
        # count of the next one (pv-backend-1). A rule with no counted alert
        # still closes the investigations whose alerts Security Onion holds
        # closed.
        counted: list[str] | None = None
        if target.counted is not None:
            weak_ids = target.counted.get(COUNTED_WEAK) if include_weak else None
            counted = weak_ids if weak_ids is not None else target.counted.get(COUNTED)
            if counted is None:
                return _skip(target.id, SKIP_NOT_COUNTED)
            budget = min(budget, len(counted))
        tally.rules += 1
        # A rule that refuses a standing decision gets the one-time
        # acknowledge in one replay, so each rule costs one inner call.
        standing = (
            bool(ctx.options.get("standing"))
            and not window.narrows
            and not await _standing_refused(ctx.state, target.id)
        )
        body: dict[str, Any] = {
            "decision": "standing" if standing else "acknowledge",
            "includeWeak": include_weak,
            "note": ctx.note[:2000],
            "maxAlerts": budget,
        }
        if counted is not None:
            body["countedAlerts"] = counted
        if window.since is not None:
            body["since"] = _iso(window.since)
        if window.until is not None:
            body["until"] = _iso(window.until)
        if window.reasons:
            body["reasons"] = list(window.reasons)
        path = f"/api/v1/rule-decisions/{rd.rule_key(target.id)}"
        status, answer = await ctx.call("POST", path, json=body, wait_background=True)
        hint: str | None = None
        if status == 409 and standing:
            reason, hint = _refusal(answer)
            if reason in _STANDING_REFUSALS:
                # The rule refuses a standing decision. It still gets the
                # one-time acknowledge.
                body["decision"] = "acknowledge"
                status, answer = await ctx.call("POST", path, json=body, wait_background=True)
        if status != 202 or not isinstance(answer, dict):
            reason, refused = _refusal(answer)
            if _stops(status):
                tally.cause = reason
                return ItemResult(ITEM, target.id, "failed", reason, refused)
            return _skip(target.id, reason, refused)
        return await _decision_result(
            ctx, target.id, int(answer.get("id") or 0), tally, hint, budget
        )

    # ── Dismiss: leave open ─────────────────────────────────────────────────

    async def _dismiss(self, ctx: PressCtx, targets: list[Target]) -> AsyncIterator[ItemResult]:
        from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

        rows = await _rows_of(ctx.state, [t.id for t in targets])
        waiting = await _held_of(ctx.state, [t.id for t in targets])
        held = await _tp_rules(ctx.state, [t.id for t in targets])
        left = await _left_open_rules(ctx.state, [t.id for t in targets])
        cause: str | None = None
        for target in targets:
            if cause is not None:
                yield ItemResult(ITEM, target.id, "held_back", cause)
                continue
            window = window_of(target, ctx.flt)
            if not (
                _in(rows.get(target.id, []), window) or _held_in(waiting.get(target.id, []), window)
            ):
                yield _skip(target.id, SKIP_NOTHING_OPEN)
                continue
            if target.id in held:
                # The route refuses it: no replay, and the hint of the route.
                yield _skip(target.id, SKIP_TRUE_POSITIVE)
                continue
            if target.id in left:
                # The route refuses it too: no replay, as the plan counted it.
                yield _skip(target.id, SKIP_LEFT_OPEN)
                continue
            if ctx.calls >= INNER_CALL_CAP:
                # The plan stated the same cap: the rest waits for the next press.
                yield _skip(target.id, SKIP_OVER_CAP)
                continue
            status, answer = await ctx.call(
                "POST",
                f"/api/v1/rule-decisions/{rd.rule_key(target.id)}",
                json={"decision": "leave_open", "note": ctx.note[:2000]},
            )
            if status == 202 and isinstance(answer, dict):
                yield ItemResult(ITEM, target.id, "done", undo={"decision_id": answer.get("id")})
                continue
            reason, hint = _refusal(answer)
            if _stops(status):
                cause = reason
                ctx.halt(cause)
                yield ItemResult(ITEM, target.id, "failed", reason, hint)
            else:
                yield _skip(target.id, reason, hint)

    async def _end_left_open(
        self, ctx: PressCtx, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]:
        from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

        cause: str | None = None
        for item in done:
            if cause is not None:
                yield ItemResult(ITEM, item.id, "held_back", cause)
                continue
            made = (item.undo or {}).get("decision_id")
            if not isinstance(made, int) or await _left_open_id(ctx.state, item.id) != made:
                # The decision of the press ended, and the rule is open or
                # left open by a later decision. The undo leaves it as it is.
                yield _skip(item.id, SKIP_CHANGED)
                continue
            body: dict[str, Any] = {"decision": "leave_open"}
            if ctx.undo_of is not None:
                # The end names the press, so the history of the rule marks
                # the record as undone (dogfood round 2, U-7).
                body["undo"] = {"pressId": ctx.undo_of}
            status, answer = await ctx.call(
                "POST", f"/api/v1/rule-decisions/{rd.rule_key(item.id)}/end", json=body
            )
            if status == 200:
                yield ItemResult(ITEM, item.id, "done")
                continue
            reason, hint = _refusal(answer)
            if _stops(status):
                cause = reason
                ctx.halt(cause)
                yield ItemResult(ITEM, item.id, "failed", reason, hint)
            elif reason == "rule_not_left_open":
                yield _skip(item.id, SKIP_CHANGED, hint)
            else:
                yield _skip(item.id, reason, hint)

    # ── Archive and restore of the open false positives ─────────────────────

    async def _archive(
        self, ctx: PressCtx, verb: Verb, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        from soc_ai.store import archive as archive_store  # noqa: PLC0415 - lazy
        from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy
        from soc_ai.webui.bulk_handlers._archive import DEFAULT_REASON  # noqa: PLC0415 - lazy

        archiving = verb == "archive"
        rows = await _rows_of(
            ctx.state, [t.id for t in targets], archived="exclude" if archiving else "only"
        )
        records = 0
        for target in targets:
            if ctx.stop.is_set():
                raise PressStopped("stopped")
            ids = [row.id for row in _in(rows.get(target.id, []), window_of(target, ctx.flt))]
            if not ids:
                yield _skip(target.id, SKIP_NOTHING_OPEN if archiving else SKIP_NOT_ARCHIVED)
                continue
            if records >= STORE_CAP:
                yield _skip(target.id, SKIP_OVER_CAP)
                continue
            # A rule with more than the part of the cap that is left takes
            # that part. The rest stays for the next press (decision 30).
            ids = ids[: STORE_CAP - records]
            if not await _intent_ids(ctx, verb, target.id, ids):
                # Fail closed: the audit trail did not take the intent record.
                raise PressStopped("audit_stopped")
            written: list[str] = []
            for at in range(0, len(ids), archive_store.WRITE_CHUNK):
                chunk = ids[at : at + archive_store.WRITE_CHUNK]
                async with ctx.state.db_sessionmaker() as db:
                    if archiving:
                        landed = await archive_store.archive(
                            db,
                            Investigation,
                            chunk,
                            by=ctx.by,
                            reason=ctx.reason or DEFAULT_REASON,
                            press_id=ctx.press_id,
                        )
                    else:
                        landed = await archive_store.restore(
                            db, Investigation, ids=chunk, by=ctx.by
                        )
                written.extend(str(i) for i in landed)
            records += len(written)
            if not written:
                yield _skip(target.id, SKIP_CHANGED)
                continue
            yield ItemResult(
                ITEM,
                target.id,
                "done",
                undo={"press_id": ctx.press_id, "ids": written} if archiving else None,
            )

    async def _restore_press(
        self, ctx: PressCtx, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]:
        from soc_ai.store import archive as archive_store  # noqa: PLC0415 - lazy
        from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

        for item in done:
            if ctx.stop.is_set():
                raise PressStopped("stopped")
            undo = item.undo or {}
            press = undo.get("press_id")
            ids = [str(i) for i in undo.get("ids") or []]
            if not isinstance(press, int) or not ids:
                yield _skip(item.id, SKIP_CHANGED)
                continue
            written: list[Any] = []
            for at in range(0, len(ids), archive_store.WRITE_CHUNK):
                async with ctx.state.db_sessionmaker() as db:
                    written.extend(
                        await archive_store.restore(
                            db,
                            Investigation,
                            ids=ids[at : at + archive_store.WRITE_CHUNK],
                            press_id=press,
                            by=ctx.by,
                        )
                    )
            if written:
                yield ItemResult(ITEM, item.id, "done")
            else:
                yield _skip(item.id, SKIP_CHANGED)


async def _standing_refused(state: Any, rule_name: str) -> bool:
    """Whether the route refuses a standing decision on the rule now.

    The checks of ``decide_rule`` in the same order: the setting, a true
    positive that stands, a standing decision in force, and a rule whose
    alerts soc-ai acknowledges alone. The press then sends the one-time
    acknowledge in one replay. A refusal that comes after this read still
    gets the second replay of :meth:`RuleHandler._ack_one`.
    """
    from soc_ai.store import rule_decisions as rd_store  # noqa: PLC0415 - lazy
    from soc_ai.store.auth import utcnow  # noqa: PLC0415 - lazy
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

    if not bool(getattr(state.settings, "auto_ack_fp_enabled", False)):
        return True
    async with state.db_sessionmaker() as db:
        if await rd_store.standing_true_positives(db, rule_name, limit=1):
            return True
        if await rd_store.in_force(db, rule_name, now=utcnow()) is not None:
            return True
        return await rd.acknowledges_alone(db, rule_name) is not None


async def _tp_rules(state: Any, names: Sequence[str]) -> frozenset[str]:
    """The rules of ``names`` with a true positive that stands, as the route reads it.

    The route reads the newest true positive of the rule and refuses the
    decision ``leave_open`` when it stands (``standing_true_positives`` with
    ``limit=1``). The same read, one session for all the names.
    """
    from soc_ai.store import rule_decisions as rd_store  # noqa: PLC0415 - lazy

    wanted = tuple(dict.fromkeys(n for n in names if n))
    if not wanted:
        return frozenset()

    async def read() -> frozenset[str]:
        async with state.db_sessionmaker() as db:
            return frozenset(
                [n for n in wanted if await rd_store.standing_true_positives(db, n, limit=1)]
            )

    return await preview_read(("rule_tp", wanted), read)


async def _left_open_rules(state: Any, names: Sequence[str]) -> frozenset[str]:
    """The rules of ``names`` with a decision ``leave_open`` in force, as the route reads it."""
    from soc_ai.store import rule_decisions as rd_store  # noqa: PLC0415 - lazy
    from soc_ai.store.auth import utcnow  # noqa: PLC0415 - lazy

    wanted = tuple(dict.fromkeys(n for n in names if n))
    if not wanted:
        return frozenset()

    async def read() -> frozenset[str]:
        async with state.db_sessionmaker() as db:
            return frozenset((await rd_store.left_open(db, wanted, now=utcnow())).keys())

    return await preview_read(("rule_left_open", wanted), read)


async def _left_open_id(state: Any, rule_name: str) -> int | None:
    """The id of the decision ``leave_open`` in force for the rule, or None."""
    from soc_ai.store import rule_decisions as rd_store  # noqa: PLC0415 - lazy
    from soc_ai.store.auth import utcnow  # noqa: PLC0415 - lazy

    async with state.db_sessionmaker() as db:
        row = (await rd_store.left_open(db, [rule_name], now=utcnow())).get(rule_name)
    return int(row.id) if row is not None else None


def _skips(counts: dict[str, int]) -> list[dict[str, Any]]:
    return [{"reason": r, "count": n} for r, n in sorted(counts.items()) if n > 0]


async def _intent_ids(ctx: PressCtx, verb: str, rule_name: str, ids: Sequence[str]) -> bool:
    """The intent record of the investigations of one rule, before their write.

    The intent record of the press names the rule. The investigations of the
    rule come from the read at the press, so a second record names them,
    in chunks of :data:`INTENT_CHUNK`. False when the audit trail refused it.
    """
    audit = getattr(ctx.state, "audit", None)
    if audit is None:
        return True
    chunks = [list(ids[at : at + INTENT_CHUNK]) for at in range(0, len(ids), INTENT_CHUNK)]
    try:
        for n, chunk in enumerate(chunks, start=1):
            await audit.log_kind(
                _AUDIT_SESSION,
                "bulk_press_made",
                {
                    "press_id": ctx.press_id,
                    "verb": verb,
                    "type": "investigation",
                    "rule": rule_name,
                    "chunk": n,
                    "chunks": len(chunks),
                    "ids": chunk,
                },
                user=ctx.by,
                mutating=True,
            )
    except Exception:  # fail closed: the rows stay as they are
        _LOGGER.warning(
            "bulk press %s: the intent record of rule %r failed", ctx.press_id, rule_name
        )
        return False
    return True


register(RuleHandler())

__all__ = [
    "ITEM",
    "SEEN_PREFIX",
    "SKIP_NOTHING_OPEN",
    "SKIP_ON_TRUE_POSITIVE",
    "SKIP_OVER_CAP",
    "SKIP_WEAK_ONLY",
    "RuleHandler",
    "RuleWindow",
    "parse_seen",
    "window_of",
    "window_seen",
]
