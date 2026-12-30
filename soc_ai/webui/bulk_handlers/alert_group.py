"""The bulk verbs of one item type: Alert group (plan decision 19, lane C).

An alert group is the row of the Alerts page: the alerts of one rule, of one
type, inside the window and the filter of the page. Its id is
``type|rule_name``, for example ``suricata|ET POLICY curl User-Agent``. soc-ai
holds no record of a group, so the only verb is **Acknowledge**: it writes
the acknowledged flag of each open alert of the group to Security Onion and
has no undo. Dismiss and Archive are not offered.

The frozen filter of the press holds the window as absolute bounds, the
text ``q`` and the severity, so the press acknowledges the alerts that the
page showed. ``rules`` names the selected groups. A filter with no
``rules`` takes every group of the filter that the Alerts page lists (a
muted rule is not listed), and only when its ``types`` name
``alert_group``. A filter of Needs you with no type names no group: the
item of the alert groups there counts the untriaged groups of 7 days, and
the groups of the Alerts page are other groups (review of lane C,
2026-12-15). The time of the preview read is the ``seen`` of each target,
and the work never reads past the time of the preview on the server: a
window with no upper bound ends at that time, so an alert that arrives
after the preview gets no acknowledge. A severity that the alert routes do
not take refuses the preview with 422 ``bad_severity``.

One press acknowledges at most :data:`~soc_ai.webui.bulk_writes.ACK_ALERT_CAP`
alerts of at most :data:`~soc_ai.webui.bulk_writes.ACK_RULE_CAP` groups. The
work reads the open alerts of each group with the scan of the group
acknowledge (``routes_alert_actions._scan_group``) and writes them through
:func:`~soc_ai.webui.bulk_writes.ack_bounded`, the one bounded fan-out. A
group that the cap cut states the alerts that remain, and a group that the
cap did not reach is skipped with ``alert_cap``: press again for the rest.
A group whose read left out a part of the grid carries ``read_incomplete``, and
the press ends as ``partial``.
The first failure that each next write meets too holds back the other
groups, so a grid outage costs at most ``ACK_CONCURRENCY`` writes.

An id selection carries no window. It takes the default window of the
Alerts page, the 24 hours before the preview, with no text and no
severity. The console sends its selection as a filter with ``rules``.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_verbs import (
    BulkFilter,
    ItemResult,
    ItemStatus,
    ItemType,
    Plan,
    PressCtx,
    PressStopped,
    Target,
    Verb,
)

_LOGGER = logging.getLogger(__name__)

# The skip reasons of an alert group.
SKIP_BAD_GROUP = "bad_group"
SKIP_NO_ALERTS = "no_open_alerts"
SKIP_ALERT_CAP = "alert_cap"
SKIP_OVER_CAP = "over_cap"
SKIP_SEVERITIES = "many_severities"
SKIP_SCAN_BOUND = "scan_bound"
SKIP_READ_INCOMPLETE = "read_incomplete"

# A window with no lower bound reaches back this far: the longest absolute
# window that the alert queries take (alerts_query._MAX_ABS_WINDOW).
_LOOKBACK = timedelta(days=366)
# A press with no window takes the default window of the Alerts page
# (alerts_query.DEFAULT_RANGE), as absolute bounds that end at the preview.
_DEFAULT_SPAN = timedelta(hours=24)

_HINT_SEVERITY = "Use one of these severities: {values}."


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def split_id(group_id: str) -> tuple[str, str] | None:
    """``(type, rule_name)`` of a group id ``type|rule_name``, or None for a bad id."""
    from soc_ai.api.webui.routes_alert_actions import _VALID_GROUP_KINDS  # noqa: PLC0415 - cycle

    kind, sep, rule = group_id.partition("|")
    kind = kind.strip().lower()
    if not sep or kind not in _VALID_GROUP_KINDS or not rule.strip():
        return None
    return kind, rule


def _wire(at: datetime) -> str:
    """A stored time (naive UTC) as the alert routes read an absolute bound."""
    return at.replace(microsecond=0).isoformat() + "Z"


def _read_at(target: Target, ceiling: datetime | None = None) -> datetime:
    """The time of the preview read: the end of a window with no upper bound.

    ``ceiling`` is the time of the preview on the server. A ``seen`` that a
    client sent never reads past it, and a ``seen`` that is no time reads as
    the ceiling.
    """
    top = ceiling if ceiling is not None else _now()
    try:
        at = datetime.fromisoformat(str(target.seen))
    except ValueError:
        return top
    at = at.astimezone(UTC).replace(tzinfo=None) if at.tzinfo is not None else at
    return min(at, top)


def _severity(flt: BulkFilter) -> tuple[str | None, bool]:
    """The one severity of the filter, and False when the filter names more than one."""
    wanted = sorted({s.strip().lower() for s in flt.severity if s.strip()})
    if len(wanted) > 1:
        return None, False
    return (wanted[0] if wanted else None), True


def _check_severity(flt: BulkFilter) -> None:
    """Refuse a severity that the alert routes do not take (422 ``bad_severity``)."""
    from soc_ai.webui import alerts_query as aq  # noqa: PLC0415 - lazy

    bad = [
        s for s in flt.severity if s.strip() and s.strip().lower() not in aq.SELECTABLE_SEVERITIES
    ]
    if bad:
        raise bulk_verbs.BulkRefusal(
            422,
            "bad_severity",
            _HINT_SEVERITY.format(values=", ".join(aq.SELECTABLE_SEVERITIES)),
        )


def ack_body(kind: str, rule: str, flt: BulkFilter, read_at: datetime) -> Any:
    """The ``AckGroupIn`` of one group under the frozen filter of the press.

    The bounds are always absolute. A window with no upper bound ends at
    ``read_at``, and a press with no window takes the 24 hours before it.
    A relative range read at the press took the alerts that arrived after
    the preview (review of lane C, 2026-12-15).
    """
    from soc_ai.api.webui.routes_alert_actions import AckGroupIn  # noqa: PLC0415 - cycle
    from soc_ai.webui import alerts_query as aq  # noqa: PLC0415 - lazy

    since, until = flt.window()
    severity, _one = _severity(flt)
    end = until if until is not None else read_at
    if since is not None:
        start = since
    elif until is not None:
        start = end - _LOOKBACK
    else:
        start = end - _DEFAULT_SPAN
    return AckGroupIn(
        rule_name=rule,
        kind=kind,
        range=aq.DEFAULT_RANGE,
        q=(flt.q or "").strip() or None,
        severity=severity,
        from_=_wire(start),
        to=_wire(end),
    )


def _count(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def _trouble_sentence(landed: int, report: Any) -> str:
    """The hint of a group with writes that did not land, with each part in its own words.

    A write with no answer can have taken effect. The hint said "6 alerts got
    no acknowledge" for 6 writes with no answer, and Security Onion had
    acknowledged 2 of them (recheck 2026-12-16, finding 21).
    """
    parts = [f"soc-ai acknowledged {_count(landed, 'alert', 'alerts')} of the group."]
    # A write with no answer gets a read of its alert after it (round 2,
    # lane 2). The read settles it as acknowledged. A read that finds the
    # alert open settles nothing: the update can end after the read (round 2
    # dogfood, safety S4).
    rechecked = getattr(report, "rechecked", {}) or {}
    for state, words in ((True, "acknowledged"), (False, "open")):
        n = sum(1 for v in rechecked.values() if v is state)
        if n:
            alert = "the alert" if n == 1 else "the alerts"
            parts.append(
                f"Security Onion did not answer the write of {_count(n, 'alert', 'alerts')}. "
                f"A read after it found {alert} {words}."
            )
            if not state:
                write = "The write" if n == 1 else "The writes"
                parts.append(f"{write} can still take effect.")
    unread = sum(1 for alert_id in report.unconfirmed if alert_id not in rechecked)
    if unread:
        parts.append(
            f"Security Onion did not answer {_count(unread, 'write', 'writes')}. "
            f"{'It' if unread == 1 else 'They'} can have taken effect."
        )
    if report.failed:
        parts.append(f"{_count(len(report.failed), 'write', 'writes')} failed.")
    if report.held_back:
        parts.append(f"{_count(len(report.held_back), 'alert', 'alerts')} got no write.")
    return " ".join(parts)


class AlertGroupHandler:
    """Acknowledge of alert groups."""

    item_type: ItemType = "alert_group"
    # The fields of the filter that ``resolve`` applies (bulk_verbs.filter_gap).
    # A verdict is no field of it: the Alerts page applies the verdict in the
    # console and sends the groups that it lists in ``rules``.
    filter_fields = frozenset({"rules", "q", "severity"})

    # ── Resolve ─────────────────────────────────────────────────────────────

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]:
        """The groups of ``ids``, of ``flt.rules``, or of the filter as the Alerts page lists it.

        A filter with no ``rules`` takes the groups of the Alerts page only
        when its ``types`` name ``alert_group``.
        """
        seen = _now().isoformat()
        _check_severity(flt)
        _severity_value, one = _severity(flt)
        if not one:
            return []
        if ids is not None or flt.rules:
            wanted = ids if ids is not None else list(flt.rules)
            out: list[Target] = []
            for group_id in dict.fromkeys(wanted):
                parsed = split_id(group_id)
                if parsed is not None:
                    out.append(Target("alert_group", group_id, seen, parsed[1], None))
            return out
        if self.item_type not in flt.types:
            return []
        return await self._groups_of_filter(state, flt, seen)

    async def _groups_of_filter(self, state: Any, flt: BulkFilter, seen: str) -> list[Target]:
        from soc_ai.store import detection_overrides as override_svc  # noqa: PLC0415 - lazy
        from soc_ai.webui import alerts_query as aq  # noqa: PLC0415 - lazy

        settings = state.settings
        body = ack_body("suricata", "x", flt, _now())
        try:
            async with asyncio.timeout(settings.webui_grid_timeout_s):
                page = await aq.fetch_groups(
                    state.elastic,
                    settings,
                    time_range=body.range,
                    severity=body.severity,
                    oql=body.q,
                    abs_from=body.from_,
                    abs_to=body.to,
                    time_zone=settings.so_timezone,
                )
        except Exception as exc:  # the grid did not answer: the preview holds no group
            _LOGGER.warning("bulk resolve: the alert groups were not read: %r", exc)
            return []
        async with state.db_sessionmaker() as db:
            muted = await override_svc.muted_rule_names(db)
        out: list[Target] = []
        for group in page.groups:
            if group.rule_name in muted:
                continue
            try:
                latest: datetime | None = datetime.fromisoformat(
                    str(group.latest_ts).replace("Z", "+00:00")
                )
            except ValueError:
                latest = None
            out.append(
                Target(
                    "alert_group", f"{group.kind}|{group.rule_name}", seen, group.rule_name, latest
                )
            )
        return out

    # ── Plan ────────────────────────────────────────────────────────────────

    async def plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        """The plan of Acknowledge: the groups with open alerts and the count of the alerts.

        One count of the open alerts for each group, at most
        ``ACK_CONCURRENCY`` at once. A count that fails leaves the group in
        the plan and the alert count not known. The alert count of the plan
        is at most the cap of one press, and ``alerts_total`` states the
        open alerts before the cap when the cap cuts them (decision 30).
        """
        from soc_ai.webui.bulk_writes import (  # noqa: PLC0415 - the tests patch the caps
            ACK_ALERT_CAP,
            ACK_CONCURRENCY,
            ACK_RULE_CAP,
        )

        if verb != "acknowledge":
            return None
        why: dict[str, str | None] = {}
        counts: dict[str, int | None] = {}
        sem = asyncio.Semaphore(ACK_CONCURRENCY)

        now = _now()

        async def count(target: Target, kind: str, rule: str) -> None:
            async with sem:
                counts[target.id] = await self._count(
                    state, ack_body(kind, rule, flt, _read_at(target, now))
                )

        jobs = []
        groups = 0
        for target in targets:
            parsed = split_id(target.id)
            if parsed is None:
                why[target.id] = SKIP_BAD_GROUP
            elif groups >= ACK_RULE_CAP:
                why[target.id] = SKIP_OVER_CAP
            else:
                groups += 1
                why[target.id] = None
                jobs.append(count(target, *parsed))
        await asyncio.gather(*jobs)
        # The alerts that are left of the one budget of the press: the types
        # before the groups used a part of it. A group after the budget is
        # spent skips with alert_cap, as the press skips it.
        budget = bulk_verbs.plan_budget()
        cap = min(ACK_ALERT_CAP, budget.alerts)
        known = True
        # The open alerts before the cap, and the alerts of the groups that
        # the press takes.
        alerts = taken = 0
        for target in targets:
            if why.get(target.id) is not None:
                continue
            n = counts.get(target.id)
            if n is None:
                known = False
            elif n == 0:
                why[target.id] = SKIP_NO_ALERTS
            elif taken >= cap:
                alerts += n
                why[target.id] = SKIP_ALERT_CAP
            else:
                alerts += n
                taken += n
        budget.alerts -= min(taken, cap)
        skips = Counter(r for r in why.values() if r is not None)
        return Plan(
            verb="acknowledge",
            applies=sum(1 for r in why.values() if r is None),
            alerts=min(alerts, cap) if known else None,
            alerts_total=alerts if known and alerts > cap else None,
            alerts_known=known,
            writes_so=True,
            can_undo=False,
            skips=[{"reason": r, "count": n} for r, n in sorted(skips.items())],
            empty_ids=[t.id for t in targets if why.get(t.id) == SKIP_NO_ALERTS],
        )

    async def _count(self, state: Any, body: Any) -> int | None:
        """The open alerts of one group under the filter, or None when the count is not known.

        A count of 0 from a grid with a part that did not answer is not known
        either: the plan left the group out as one with no open alert.
        """
        from soc_ai.api.webui.routes_alert_actions import (  # noqa: PLC0415 - cycle
            _count_group,
            _with_gaps,
        )

        settings = state.settings
        try:
            async with asyncio.timeout(settings.webui_grid_timeout_s):
                n, gaps = await _with_gaps(_count_group(state.elastic, settings, body))
                return None if gaps and not n else int(n)
        except Exception as exc:  # the count stays unknown
            _LOGGER.warning("bulk plan: the count of %s failed: %r", body.rule_name, exc)
            return None

    # ── Apply ───────────────────────────────────────────────────────────────

    async def apply(
        self, ctx: PressCtx, verb: Verb, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        """Acknowledge the open alerts of each group, up to the cap of the press."""
        from soc_ai.webui.bulk_writes import (  # noqa: PLC0415 - the tests patch the caps
            ACK_ALERT_CAP,
            ACK_RULE_CAP,
        )

        if verb != "acknowledge":
            raise ValueError(f"the alert group handler does not apply {verb!r}")
        # The alerts that are left of the one budget of the press: the types
        # before the groups used a part of it.
        budget = min(ACK_ALERT_CAP, ctx.left().alerts)
        groups = 0
        stopped: str | None = None
        preview_at = await _preview_at(ctx)
        for target in targets:
            if ctx.stop.is_set():
                raise PressStopped("stopped")
            parsed = split_id(target.id)
            if parsed is None:
                yield ItemResult("alert_group", target.id, "skipped", SKIP_BAD_GROUP)
                continue
            if groups >= ACK_RULE_CAP:
                yield ItemResult(
                    "alert_group",
                    target.id,
                    "skipped",
                    SKIP_OVER_CAP,
                    f"One press takes at most {ACK_RULE_CAP} groups. Press again for the rest.",
                )
                continue
            groups += 1
            if stopped is not None:
                yield ItemResult("alert_group", target.id, "held_back", stopped)
                continue
            if budget <= 0:
                yield ItemResult(
                    "alert_group",
                    target.id,
                    "skipped",
                    SKIP_ALERT_CAP,
                    f"The press reached its cap of {ACK_ALERT_CAP:,} alerts. Press again for "
                    "this group.",
                )
                continue
            result, used, cause, answered = await self._one_group(
                ctx, target, *parsed, budget=budget, read_at=_read_at(target, preview_at)
            )
            budget -= used
            ctx.alerts += used
            stopped = cause
            if stopped is not None:
                ctx.halt(stopped, answered=answered)
            yield result

    async def _one_group(
        self,
        ctx: PressCtx,
        target: Target,
        kind: str,
        rule: str,
        *,
        budget: int,
        read_at: datetime,
    ) -> tuple[ItemResult, int, str | None, bool]:
        """Acknowledge the open alerts of one group, at most ``budget``.

        Returns the result, the writes that the group used of the budget, the
        cause of a failure that each next write meets too, or None, and
        whether Security Onion answered that write with an error. The
        count of a group that the scan cut is read before the first write,
        as the group acknowledge reads it: a grid that hides an acknowledged
        alert counts the open alerts only after the writes.
        """
        from soc_ai.api.webui.routes_alert_actions import (  # noqa: PLC0415 - cycle
            _count_group,
            _remaining,
            _scan_group,
            _with_gaps,
        )
        from soc_ai.webui.bulk_writes import ack_bounded, refused_hint  # noqa: PLC0415 - lazy

        settings = ctx.state.settings
        elastic = ctx.state.elastic
        body = ack_body(kind, rule, ctx.flt, read_at)
        since = time.monotonic()
        try:
            async with asyncio.timeout(settings.webui_grid_timeout_s):
                (events, handled, more), gaps = await _with_gaps(
                    _scan_group(elastic, settings, body, cap=budget)
                )
        except Exception as exc:  # the grid did not answer the read: no write
            _LOGGER.warning("bulk acknowledge: the read of %s failed: %r", rule, exc)
            failed = ItemResult(
                "alert_group",
                target.id,
                "failed",
                "grid_read",
                "soc-ai could not read the alerts of the group from the grid. No alert was "
                "acknowledged.",
            )
            return failed, 0, "grid", False
        matched: int | None = None
        if more:
            # Still before the first write. A failed count is a statement
            # only, and the writes go on.
            try:
                async with asyncio.timeout(settings.webui_grid_timeout_s):
                    matched = await _count_group(elastic, settings, body)
            except Exception:
                matched = None
        remaining = (
            _remaining(matched, len(handled) + len(events), more=True) if matched is not None else 0
        )
        if not events and more:
            # The scan reached its bound on handled alerts. Open alerts can
            # remain after them: this is no all-clear.
            left = f" {remaining:,} alerts of the group can remain open." if remaining else ""
            bound = ItemResult(
                "alert_group",
                target.id,
                "skipped",
                SKIP_SCAN_BOUND,
                f"soc-ai read {len(handled):,} alerts of the group. Security Onion holds each "
                f"of them as handled. Open alerts can remain after the read bound.{left}",
            )
            return bound, 0, None, False
        empty = ItemResult(
            "alert_group",
            target.id,
            "skipped",
            SKIP_NO_ALERTS,
            "Security Onion holds no open alert of the group in the window.",
        )
        if gaps:
            # A part of the grid did not answer: this is no all-clear.
            empty = ItemResult(
                "alert_group",
                target.id,
                "skipped",
                SKIP_READ_INCOMPLETE,
                "soc-ai found no open alert of the group. It did not read every alert of the "
                "group. Some alerts can still be open.",
                read_incomplete=True,
            )
        if not events:
            return empty, 0, None, False
        # The time of each alert narrows the search of its write.
        report = await ack_bounded(
            ctx.state,
            [ev.es_id for ev in events],
            session_id=f"ack-group:{rule}",
            user=ctx.by,
            times={ev.es_id: getattr(ev, "timestamp", None) for ev in events},
            since=since,
            rules=rule,
        )
        from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

        await rd.note_acknowledged(ctx.state, report.done)
        landed = len(report.done)
        used = landed + len(report.failed) + len(report.unconfirmed)
        trouble = len(report.failed) + len(report.unconfirmed) + len(report.held_back)
        if trouble:
            status: ItemStatus = (
                "unconfirmed" if report.unconfirmed and not report.failed else "failed"
            )
            partial = ItemResult(
                "alert_group",
                target.id,
                status,
                report.cause or "write_failed",
                # With no cause that stops the press, the toast states this
                # hint after its own counts, so the hint holds no count.
                _trouble_sentence(landed, report)
                if report.cause
                else refused_hint(len(report.failed), len(report.refused)),
                alerts=landed,
                alerts_failed=len(report.failed),
                alerts_unconfirmed=len(report.unconfirmed),
                alerts_no_write=len(report.held_back),
                read_incomplete=gaps,
            )
            return partial, used, report.cause, report.answered
        # A cause with each write landed: a write with no answer that the read
        # after it found acknowledged. The grid is slow, so the press stops
        # after this group too, and the hint states the write. The handler
        # dropped the cause, and a press of 3 groups of 1 alert gave 3
        # timeouts in a row (Fable review of round 2, lane 2).
        stop_note = _trouble_sentence(landed, report) if report.cause else None
        if not more and not landed:
            # Another press wrote each alert after this one read the group.
            return empty, used, None, False
        if not more:
            done = ItemResult(
                "alert_group",
                target.id,
                "done",
                None,
                stop_note,
                alerts=landed,
                read_incomplete=gaps,
            )
            return done, used, report.cause, report.answered
        hint = (
            f"{remaining:,} alerts of the group remain. Press again for the rest."
            if remaining
            else "Alerts of the group remain. Press again for the rest."
        )
        if stop_note is not None:
            hint = f"{stop_note} {hint}"
        cut = ItemResult(
            "alert_group",
            target.id,
            "done",
            SKIP_ALERT_CAP,
            hint,
            alerts=landed,
            read_incomplete=gaps,
        )
        return cut, used, report.cause, report.answered

    async def undo(
        self, ctx: PressCtx, verb: Verb, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]:
        """An Acknowledge has no undo: Security Onion holds it."""
        for item in done:
            yield ItemResult(
                "alert_group",
                item.id,
                "skipped",
                "no_undo",
                "Security Onion holds the acknowledge. soc-ai cannot undo it.",
            )


async def _preview_at(ctx: PressCtx) -> datetime:
    """The time of the preview on the server: the creation of the proposal of the press.

    The time now when the press has no proposal row.
    """
    from soc_ai.store.models import ActionProposal, BulkPress  # noqa: PLC0415 - lazy

    try:
        async with ctx.state.db_sessionmaker() as db:
            press = await db.get(BulkPress, ctx.press_id)
            proposal_id = press.proposal_id if press is not None else None
            proposal = (
                await db.get(ActionProposal, proposal_id) if proposal_id is not None else None
            )
    except Exception as exc:  # the store did not answer: the time now
        _LOGGER.warning("bulk acknowledge: the time of the preview was not read: %r", exc)
        return _now()
    if proposal is None or proposal.created_at is None:
        return _now()
    at: datetime = proposal.created_at
    return at.astimezone(UTC).replace(tzinfo=None) if at.tzinfo is not None else at


bulk_verbs.register(AlertGroupHandler())

__all__ = ["AlertGroupHandler", "ack_body", "split_id"]
