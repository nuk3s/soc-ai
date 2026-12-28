"""The bulk verbs of one item type: Investigation (plan decision 19, lane C).

* **Acknowledge** executes each waiting acknowledge action of an
  investigation, a true positive or another finished verdict, by a replay of
  ``POST /investigations/{id}/actions/{index}/execute`` as the operator, with
  the scope ``alert``. Each replay writes the one alert of its investigation,
  so the press writes no alert outside the selection and the frozen window,
  and the plan states the alert count. The scope ``group`` of the card
  writes each open alert of the rule from the last 7 days, and 200
  investigations then wrote 39,800 alerts (review of lane C, 2026-12-15). It
  writes to Security Onion and has no undo. One press makes at most
  :data:`~soc_ai.webui.bulk_writes.INNER_CALL_CAP` replays, so the plan
  takes the investigations whose actions fit and skips the rest with
  ``over_cap``. The first refusal that each next replay meets too (a grid
  or audit cause, 401, 403, 429 or a 5xx) holds back the rest.
* **Dismiss** takes an investigation out of Needs you with the clear of
  :mod:`soc_ai.webui.needs_you_clear`: a verdict that needs more info gets
  the clear record, and a true positive with waiting actions gets the clear
  record and a dismissal of each waiting action. Each clear has its own
  fail-closed audit record ``needs_you_cleared``. The undo is
  :func:`~soc_ai.webui.needs_you_clear.restore` of that clear only.
* **Archive** and **Restore** come from :class:`ArchiveMixin`. A running
  investigation is skipped with ``running``.

The filter of a press is the filter of the Investigations list that
:class:`BulkFilter` can state: the window on the event time, the verdicts,
the rule names of a chat proposal, the text ``q``, the Archived view, and
two views in ``reasons``:
``needs_you`` (the runs that wait on the analyst) and ``pending_action``
(the runs with a waiting action). The console offers "Select all that
match" only for such a filter. A filter press of the scope ``needs_you``
takes the investigations that the Needs you list holds.

The handler opens one store session for each read or write and holds none
across :meth:`PressCtx.call`.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, replace
from typing import Any, ClassVar

from sqlalchemy import and_, or_, select

from soc_ai.store import archive as archive_store
from soc_ai.store import host_machines
from soc_ai.store import investigations as inv_svc
from soc_ai.store.archive import ArchivedMode
from soc_ai.store.models import Investigation
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_handlers._archive import SKIP_ARCHIVED, SKIP_CHANGED, SKIP_GONE, ArchiveMixin
from soc_ai.webui.bulk_handlers.campaign import CLOSE_REASONS
from soc_ai.webui.bulk_handlers.lead import LEAD_REASON_OPTION
from soc_ai.webui.bulk_handlers.lead import REASON_LABELS as LEAD_REASON_LABELS
from soc_ai.webui.bulk_verbs import (
    PREVIEW_SCOPE,
    BulkFilter,
    ItemResult,
    ItemType,
    Plan,
    PressCtx,
    PressStopped,
    Target,
    Verb,
)

_LOGGER = logging.getLogger(__name__)

# The views of the Investigations list that a filter names in ``reasons``.
REASON_NEEDS_YOU = "needs_you"
REASON_PENDING_ACTION = "pending_action"
VIEW_REASONS = (REASON_NEEDS_YOU, REASON_PENDING_ACTION)

# The skip reasons of this type, beside those of the archive.
SKIP_RUNNING = "running"
SKIP_NO_ACK = "nothing_to_acknowledge"
SKIP_NO_DISMISS = "nothing_to_dismiss"
SKIP_OVER_CAP = "over_cap"
SKIP_NOT_CLEARED = "not_cleared"
SKIP_ACKED = "already_acknowledged"
# The grid no longer holds the alert of the investigation (range, ACK2-1).
SKIP_ALERT_GONE = "alert_gone"

_HINTS = {
    SKIP_RUNNING: "The investigation still runs. Wait for its verdict.",
    SKIP_NO_ACK: "The investigation has no acknowledge action that waits.",
    SKIP_NO_DISMISS: "The investigation does not wait in Needs you.",
    SKIP_OVER_CAP: (
        "One press makes at most {cap} acknowledge writes of investigations. Press again for "
        "the rest."
    ),
    SKIP_NOT_CLEARED: "Another clear or a restore changed the investigation after the press.",
    SKIP_ACKED: "Security Onion holds the alert of the investigation acknowledged.",
    SKIP_ALERT_GONE: "The grid no longer holds the alert of the investigation.",
}

# The reason of a clear that the press names when the operator gave none.
DEFAULT_DISMISS_REASON = "Dismissed with the bulk bar"

# The reasons of a Dismiss when the plan names none. The bulk bar holds the
# same list (frontend/src/components/BulkBar.tsx, DISMISS_REASONS).
DISMISS_REASONS: tuple[tuple[str, str], ...] = (
    ("benign", "Benign activity"),
    ("expected", "Expected activity"),
    ("duplicate", "Duplicate"),
    ("other", "Other"),
)
_REASON_OTHER = "other"

# The option of a Dismiss plan and of an Archive plan that counts the true positives it takes.
TRUE_POSITIVES_OPTION = "true_positives"

# A replay status after which each next replay fails too.
_SYSTEMIC_STATUSES = frozenset({401, 403, 429})


def _hint(reason: str) -> str | None:
    from soc_ai.webui.bulk_writes import INNER_CALL_CAP  # noqa: PLC0415 - the tests patch it

    text = _HINTS.get(reason)
    return text.format(cap=INNER_CALL_CAP) if text is not None else None


def dismiss_reason(ctx: PressCtx) -> str:
    """The words of the reason of a Dismiss, as the investigation page prints them.

    The store holds the label of the reason and never its code: the page read
    "Reason: benign." The words of the operator win. In a mix of leads and
    campaigns the note belongs to the lead reason "Other", so the
    investigations keep the label of their own reason (panel 1.6.2, M1).
    """
    code = (ctx.reason or "").strip()
    note = (ctx.note or "").strip()
    options = ctx.options if isinstance(ctx.options, dict) else {}
    of_the_leads = options.get(LEAD_REASON_OPTION) == _REASON_OTHER and code != _REASON_OTHER
    if note and not of_the_leads:
        return note
    labels = {**LEAD_REASON_LABELS, **dict(CLOSE_REASONS), **dict(DISMISS_REASONS)}
    return labels.get(code, code) or DEFAULT_DISMISS_REASON


def _seen(row: Any) -> str:
    """The state of a run that a press compares: its status and its verdict."""
    return f"{row.status}|{row.verdict or ''}"


def _title(row: Any) -> str:
    return str(row.rule_name or f"Investigation {row.id}")


class _NoAudit:
    """The audit of an app with no audit trail: each record is a no-op."""

    async def log_kind(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _audit_of(state: Any) -> Any:
    audit = getattr(state, "audit", None)
    return audit if audit is not None else _NoAudit()


@dataclass(frozen=True)
class _AckAction:
    index: int
    executable: bool


async def _waiting_by_run(state: Any, db: Any, rows: Sequence[Any]) -> dict[str, list[Any]]:
    """The waiting actions of each run, by the rule of the action card."""
    from soc_ai.api.webui.routes_meta import waiting_actions_by_run  # noqa: PLC0415 - cycle

    if not rows:
        return {}
    found: dict[str, list[Any]] = await waiting_actions_by_run(db, list(rows), state=state)
    return found


async def _acked_in_grid(state: Any, rows: Sequence[Any]) -> tuple[set[str], set[str]]:
    """The runs whose alert the grid holds acknowledged, and the runs whose alert is gone.

    One read of the grid gives both sets of run ids.

    The store knows no acknowledge that came from Security Onion or another
    path, so the plan counted such an alert, and the press made no write for
    it (round 2 dogfood, R2-RANGE-2). The read asks each alert with a known
    time in the near window of the id lookup, and no alert with no time: a
    search for one id with no window took 37.8 s on the range. The bound is
    the bound of the probe of the investigation page. A read that fails gives
    no run. The plan then counts the alert, and the execute route reads it
    again before its write.

    The read asks for a complete answer, in the near window and then the far
    window of each alert. A run whose alert has a known time and no hit in
    the answer is gone: the grid no longer holds the alert. The plan counted
    such an alert, and a press sent the write of 365 days (range, ACK2-1).
    """
    from soc_ai.api.webui._timeline import _acked_probe_timeout_s  # noqa: PLC0415 - cycle
    from soc_ai.so_client import id_lookup  # noqa: PLC0415 - lazy
    from soc_ai.so_client.fields import get_dotted  # noqa: PLC0415 - lazy

    elastic = getattr(state, "elastic", None)
    settings = getattr(state, "settings", None)
    runs = {str(r.alert_es_id): str(r.id) for r in rows if getattr(r, "alert_es_id", None)}
    if elastic is None or settings is None or not runs:
        return set(), set()
    times: dict[str, Any] = dict(await inv_svc.lookup_times(state.db_sessionmaker, list(runs)))
    for row in rows:
        alert_id = str(getattr(row, "alert_es_id", None) or "")
        if alert_id and alert_id not in times and row.event_at is not None:
            times[alert_id] = row.event_at
    timed = [alert_id for alert_id in runs if id_lookup.as_utc(times.get(alert_id)) is not None]
    if not timed:
        return set(), set()
    try:
        async with asyncio.timeout(_acked_probe_timeout_s(settings)):
            found = await id_lookup.find_ids(
                elastic,
                settings.events_index_pattern,
                timed,
                times={alert_id: times[alert_id] for alert_id in timed},
                source=["event.acknowledged"],
                require_complete=True,
            )
    except Exception as exc:  # the plan counts the alerts as before
        _LOGGER.info("bulk acknowledge: the read of the acknowledged alerts failed: %r", exc)
        return set(), set()
    held = {str(hit.get("_id")) for hit in found.hits}
    acked = {
        runs[str(hit.get("_id"))]
        for hit in found.hits
        if str(hit.get("_id")) in runs
        and bool(get_dotted(hit.get("_source") or {}, "event.acknowledged"))
    }
    gone = {runs[alert_id] for alert_id in timed if alert_id not in held}
    return acked, gone


def _ack_actions(waiting: Sequence[Any]) -> list[_AckAction]:
    """The waiting acknowledge actions of one run that the console can execute."""
    return [
        _AckAction(index=int(a.index), executable=bool(a.executable))
        for a in waiting
        if getattr(a, "type", None) == "ack" and bool(getattr(a, "executable", False))
    ]


def _filter_conds(flt: BulkFilter) -> list[Any]:
    """The SQL of the filter: the rules of ``inv_svc.query_page`` for the fields of the filter.

    The window bounds the event time, the clock of the list. A verdict
    matches as the list matches it: ``pipeline_error`` takes the fallback
    runs and the runs that died with no verdict, and a stored verdict takes
    the runs that are no fallback. ``rules`` keeps the runs of the named
    rules. The text matches the rule name and the two addresses. A backtest
    replay is out, as on the default list.
    """
    conds: list[Any] = [inv_svc.not_backtest()]
    since, until = flt.window()
    if since is not None:
        conds.append(Investigation.event_at >= since)
    if until is not None:
        conds.append(Investigation.event_at <= until)
    verdicts = [v for v in flt.verdicts if v]
    if verdicts:
        stored = [v for v in verdicts if v != inv_svc.PIPELINE_ERROR_VERDICT]
        terms: list[Any] = []
        if inv_svc.PIPELINE_ERROR_VERDICT in verdicts:
            terms.append(or_(Investigation.is_fallback.is_(True), inv_svc.failed_triage_sql()))
        if stored:
            terms.append(
                and_(Investigation.is_fallback.isnot(True), Investigation.verdict.in_(stored))
            )
        conds.append(or_(*terms))
    rules = [r for r in flt.rules if r]
    if rules:
        conds.append(Investigation.rule_name.in_(rules))
    needle = (flt.q or "").strip()
    if needle:
        conds.append(
            or_(
                Investigation.rule_name.icontains(needle, autoescape=True),
                Investigation.src_ip.icontains(needle, autoescape=True),
                Investigation.dest_ip.icontains(needle, autoescape=True),
            )
        )
    cond = archive_store.archived_cond(Investigation, "only" if flt.archived else "exclude")
    if cond is not None:
        conds.append(cond)
    return conds


class InvestigationHandler(ArchiveMixin):
    """Acknowledge, Dismiss, Archive and Restore of investigations."""

    item_type: ItemType = "investigation"
    # The fields of the filter that ``resolve`` applies (bulk_verbs.filter_gap).
    # ``reasons`` holds the views of the list only.
    filter_fields = frozenset({"verdicts", "q", "rules", "reasons", "host"})
    filter_values: ClassVar[dict[str, frozenset[str]]] = {"reasons": frozenset(VIEW_REASONS)}

    def __init__(self) -> None:
        super().__init__(Investigation)

    # ── The hooks of the archive ────────────────────────────────────────────

    def seen_of(self, row: Any) -> str | None:
        return _seen(row)

    def skip_reason(self, row: Any) -> str | None:
        return SKIP_RUNNING if row.status == "running" else None

    def skip_hint(self, reason: str) -> str | None:
        return _hint(reason) or super().skip_hint(reason)

    async def archive_plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        """The plan of the archive, with the count of the true positives that an Archive takes."""
        plan = await super().archive_plan(state, verb, targets, flt)
        if plan is None or verb != "archive":
            return plan
        rows = await self.rows_of(state, [t.id for t in targets])
        # The plan reads no page state either, so ``seen`` stays out.
        count = sum(
            1
            for t in targets
            if self._why_not(verb, replace(t, seen=None), rows.get(t.id)) is None
            and rows[t.id].verdict == "true_positive"
        )
        if count:
            plan.options[TRUE_POSITIVES_OPTION] = count
        return plan

    # ── Resolve ─────────────────────────────────────────────────────────────

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]:
        """The targets: the runs of ``ids`` that exist, else the runs of the filter.

        The filter order is the order of the list: the newest event first.
        Under the scope ``needs_you`` the filter takes the runs that Needs
        you lists, with no reason too: the page sends none, and the press
        took every run of the store (integrated review, 2026-12-15). A
        reason that is no view of the list is a hold reason of a rule, and
        it takes no run.
        """
        if ids is None and any(r not in VIEW_REASONS for r in flt.reasons):
            return []
        cols = (
            Investigation.id,
            Investigation.status,
            Investigation.verdict,
            Investigation.rule_name,
            Investigation.event_at,
        )
        async with state.db_sessionmaker() as db:
            if ids is not None:
                keys = archive_store.ids_for(Investigation, ids)
                rows: list[Any] = []
                for at in range(0, len(keys), archive_store.WRITE_CHUNK):
                    chunk = keys[at : at + archive_store.WRITE_CHUNK]
                    found = await db.execute(select(*cols).where(Investigation.id.in_(chunk)))
                    rows.extend(found.all())
                order = {key: n for n, key in enumerate(keys)}
                rows.sort(key=lambda r: order.get(r.id, 0))
            else:
                conds = _filter_conds(flt)
                host = (flt.host or "").strip()
                if host:
                    # The machine of the host chat: each of its keys, as the
                    # host page and the ``entity`` filter of the list read it.
                    keys = await host_machines.entity_expansion(db, host)
                    conds.append(inv_svc.entity_match_sql(keys))
                if PREVIEW_SCOPE.get() == "needs_you":
                    # The filter press of Needs you takes the investigations
                    # that its list holds, and no settled one. A false
                    # positive waits on its rule item, so the rule plan and
                    # its weak guard decide on it (integrated review
                    # 2026-12-15).
                    conds.append(await self._queue_cond(state, db, flt))
                views = [r for r in flt.reasons if r in VIEW_REASONS]
                if views:
                    conds.append(await self._view_cond(state, db, flt, views))
                found = await db.execute(
                    select(*cols)
                    .where(*conds)
                    .order_by(Investigation.event_at.desc(), Investigation.id.desc())
                )
                rows = list(found.all())
        return [Target("investigation", str(r.id), _seen(r), _title(r), r.event_at) for r in rows]

    async def _queue_cond(self, state: Any, db: Any, flt: BulkFilter) -> Any:
        """The condition of the investigations of the Needs you list (``_investigation_items``).

        A verdict that needs more info and that no clear took out, or a true
        positive that waits and that no campaign holds. The scan reads every
        age, as the list does, and the window of the filter bounds the event
        time. The Archived view reads the archived runs that would wait.
        """
        from soc_ai.api.webui.routes_meta import needs_you_runs  # noqa: PLC0415 - cycle

        mode: ArchivedMode = "only" if flt.archived else "exclude"
        waits = await needs_you_runs(db, since=None, state=state, archived=mode)
        return or_(inv_svc.waits_unsettled_sql(archived=mode), Investigation.id.in_(sorted(waits)))

    async def _view_cond(self, state: Any, db: Any, flt: BulkFilter, views: list[str]) -> Any:
        """The condition of the Needs you view or the pending action view of the list."""
        from soc_ai.api.webui.routes_meta import needs_you_runs  # noqa: PLC0415 - cycle

        since, until = flt.window()
        # The Archived view reads the archived runs that the rule would hold,
        # as the list does.
        archived: ArchivedMode = "only" if flt.archived else "exclude"
        if PREVIEW_SCOPE.get() == "needs_you":
            # The rule of the Needs you list (``_investigation_items``): one
            # scan at every age, and the window of the filter applies in the
            # SQL of the press.
            since = until = None
        waits = await needs_you_runs(db, since=since, until=until, state=state, archived=archived)
        if REASON_PENDING_ACTION in views:
            pending = sorted(run_id for run_id, n in waits.items() if n > 0)
            return Investigation.id.in_(pending)
        # The default mode contradicted the archive clause of the filter, and
        # the Archived view froze zero targets (integrated review 2026-12-15).
        return or_(
            inv_svc.waits_unsettled_sql(archived=archived), Investigation.id.in_(sorted(waits))
        )

    # ── Plan ────────────────────────────────────────────────────────────────

    async def plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        if verb in ("archive", "restore"):
            return await self.archive_plan(state, verb, targets, flt)
        rows = await self.rows_of(state, [t.id for t in targets])
        if verb == "dismiss":
            why = await self._dismissable(state, targets, rows)
            true_positives = sum(
                1 for t in targets if why[t.id] is None and rows[t.id].verdict == "true_positive"
            )
            return Plan(
                verb="dismiss",
                applies=sum(1 for t in targets if why[t.id] is None),
                writes_so=False,
                can_undo=True,
                skips=_skips(why),
                # The sample of a chat card leaves out each record that the
                # press skips: "Dismiss 3 investigations" listed 4.
                empty_ids=[t.id for t in targets if why[t.id] is not None],
                options={TRUE_POSITIVES_OPTION: true_positives} if true_positives else {},
            )
        if verb == "acknowledge":
            budget = bulk_verbs.plan_budget()
            fits, why = await self._acknowledgeable(state, targets, rows, budget)
            # The types after this one share the rest of the caps of the press.
            budget.calls -= sum(len(actions) for actions in fits.values())
            budget.alerts -= len(fits)
            # Each replay of the scope "alert" writes the one alert of its
            # investigation, so the count is at most one for each target.
            return Plan(
                verb="acknowledge",
                applies=len(fits),
                alerts=len(fits),
                alerts_known=True,
                writes_so=True,
                can_undo=False,
                skips=_skips(why),
            )
        return None

    async def _dismissable(
        self, state: Any, targets: list[Target], rows: dict[str, Any]
    ) -> dict[str, str | None]:
        """The skip reason of each target of a Dismiss, or None when the Dismiss takes it.

        A Dismiss takes a run that waits in Needs you: a verdict that needs
        more info and that no clear took out (``waits_unsettled_sql``), a
        true positive with a waiting action, or a true positive whose row
        step is the Dismiss of each blocked write
        (:func:`routes_meta.blocked_dismissals`, R2C-02).
        """
        from soc_ai.api.webui.routes_meta import blocked_dismissals  # noqa: PLC0415 - cycle

        unsettled: set[str] = set()
        async with state.db_sessionmaker() as db:
            nmi = [i for i, r in rows.items() if r.verdict == "needs_more_info"]
            if nmi:
                found = await db.scalars(
                    select(Investigation.id).where(
                        Investigation.id.in_(nmi),
                        inv_svc.waits_unsettled_sql(),
                        inv_svc.not_backtest(),
                    )
                )
                unsettled = {str(i) for i in found.all()}
            tps = [
                r
                for r in rows.values()
                if r.verdict == "true_positive" and not archive_store.row_is_archived(r)
            ]
            waiting = await _waiting_by_run(state, db, tps)
            blocked = await blocked_dismissals(
                db, [r for r in tps if not waiting.get(str(r.id))], state=state
            )
        out: dict[str, str | None] = {}
        for target in targets:
            row = rows.get(target.id)
            if row is None:
                out[target.id] = SKIP_GONE
            elif archive_store.row_is_archived(row):
                out[target.id] = SKIP_ARCHIVED
            elif target.id in unsettled or waiting.get(target.id) or blocked.get(target.id):
                out[target.id] = None
            else:
                out[target.id] = SKIP_NO_DISMISS
        return out

    async def _acknowledgeable(
        self,
        state: Any,
        targets: list[Target],
        rows: dict[str, Any],
        budget: bulk_verbs.Budget,
    ) -> tuple[dict[str, list[_AckAction]], dict[str, str | None]]:
        """The waiting acknowledge actions of each target that fits the cap, and each skip reason.

        The targets go in order. A target whose actions do not fit in the
        replays or the alerts that are left of ``budget`` skips with
        ``over_cap``. The budget is the part of the caps of the press that
        the types before this one left.
        """
        from soc_ai.webui.bulk_writes import INNER_CALL_CAP  # noqa: PLC0415 - the tests patch it

        call_cap = min(INNER_CALL_CAP, budget.calls)

        candidates = [r for r in rows.values() if r.status != "running" and r.verdict is not None]
        async with state.db_sessionmaker() as db:
            waiting = await _waiting_by_run(state, db, candidates)
        acked, gone = await _acked_in_grid(
            state, [r for r in candidates if _ack_actions(waiting.get(str(r.id), []))]
        )
        fits: dict[str, list[_AckAction]] = {}
        why: dict[str, str | None] = {}
        calls = 0
        for target in targets:
            row = rows.get(target.id)
            actions = _ack_actions(waiting.get(target.id, [])) if row is not None else []
            if row is None:
                why[target.id] = SKIP_GONE
            elif not actions:
                why[target.id] = SKIP_RUNNING if row.status == "running" else SKIP_NO_ACK
            elif target.id in acked:
                why[target.id] = SKIP_ACKED
            elif target.id in gone:
                why[target.id] = SKIP_ALERT_GONE
            elif calls + len(actions) > call_cap or len(fits) >= budget.alerts:
                why[target.id] = SKIP_OVER_CAP
            else:
                calls += len(actions)
                fits[target.id] = actions
                why[target.id] = None
        return fits, why

    # ── Apply ───────────────────────────────────────────────────────────────

    def apply(self, ctx: PressCtx, verb: Verb, targets: list[Target]) -> AsyncIterator[ItemResult]:
        if verb in ("archive", "restore"):
            return self.apply_archive(ctx, verb, targets)
        if verb == "dismiss":
            return self._apply_dismiss(ctx, targets)
        if verb == "acknowledge":
            return self._apply_acknowledge(ctx, targets)
        raise ValueError(f"the investigation handler does not apply {verb!r}")

    def _changed(self, target: Target, row: Any | None) -> str | None:
        if row is None:
            return SKIP_GONE
        if target.seen is not None and _seen(row) != target.seen:
            return SKIP_CHANGED
        return None

    async def _apply_dismiss(
        self, ctx: PressCtx, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        """Clear each target from Needs you, one audit record and one commit each."""
        from soc_ai.webui import needs_you_clear  # noqa: PLC0415 - cycle

        reason = dismiss_reason(ctx)
        audit = _audit_of(ctx.state)
        rows = await self.rows_of(ctx.state, [t.id for t in targets])
        eligible = await self._dismissable(ctx.state, targets, rows)
        for target in targets:
            if ctx.stop.is_set():
                raise PressStopped("stopped")
            row = rows.get(target.id)
            why = self._changed(target, row) or eligible.get(target.id)
            if why is not None:
                yield ItemResult("investigation", target.id, "skipped", why, self.skip_hint(why))
                continue
            assert row is not None
            item = needs_you_clear.WaitingInvestigation(
                id=row.id,
                verdict=str(row.verdict or ""),
                event_at=row.event_at,
                since=row.finished_at or row.created_at,
                title=_title(row),
                source=row.src_ip,
                destination=row.dest_ip,
                actions=0,
            )
            async with ctx.state.db_sessionmaker() as db:
                result = await needs_you_clear.clear_items(
                    db, [item], reason=reason, by=ctx.by, audit=audit, state=ctx.state
                )
                clear_id = None
                if not result.failed:
                    inv = await db.get(Investigation, row.id, populate_existing=True)
                    report = inv.report if inv is not None and isinstance(inv.report, dict) else {}
                    record = report.get(inv_svc.NEEDS_YOU_CLEARED_KEY)
                    clear_id = record.get("id") if isinstance(record, dict) else None
            if result.failed:
                # The audit trail or the store refused: each next clear meets
                # the same refusal, so the press stops here.
                yield ItemResult(
                    "investigation",
                    target.id,
                    "failed",
                    "audit_stopped" if result.error == "AuditWriteError" else "store",
                    "soc-ai did not clear the investigation. The audit trail or the store did "
                    "not answer.",
                )
                raise PressStopped("audit" if result.error == "AuditWriteError" else "error")
            yield ItemResult(
                "investigation",
                target.id,
                "done",
                undo={"clear_id": clear_id, "press_id": ctx.press_id},
            )

    async def _apply_acknowledge(
        self, ctx: PressCtx, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        """Replay the execute route for each waiting acknowledge action of each target."""
        rows = await self.rows_of(ctx.state, [t.id for t in targets])
        actions_of, eligible = await self._acknowledgeable(ctx.state, targets, rows, ctx.left())
        stopped: str | None = None
        for target in targets:
            if ctx.stop.is_set():
                raise PressStopped("stopped")
            row = rows.get(target.id)
            why = self._changed(target, row) or eligible.get(target.id)
            actions = actions_of.get(target.id)
            if why is not None:
                yield ItemResult("investigation", target.id, "skipped", why, self.skip_hint(why))
                continue
            if stopped is not None:
                yield ItemResult("investigation", target.id, "held_back", stopped)
                continue
            assert actions is not None
            alerts = 0
            unconfirmed = 0
            failure: tuple[str, str | None] | None = None
            for action in actions:
                status, body = await ctx.call(
                    "POST",
                    f"/api/v1/investigations/{target.id}/actions/{action.index}/execute",
                    # The press does not read ``covered``, so the route makes
                    # no grid read for it.
                    json={"scope": "alert", "cover": False},
                )
                answer = body if isinstance(body, dict) else {}
                cause = answer.get("failed_cause") or answer.get("write_cause")
                if cause in ("grid", "audit"):
                    # Each next write meets the same failure, also after an
                    # answer "executed" with some alerts written.
                    stopped = str(cause)
                    # A failed write that no read left unconfirmed got an
                    # answer. A cause with no failed write got none.
                    landed = status == 200 and answer.get("status") == "executed"
                    ctx.halt(
                        stopped,
                        answered=not int(answer.get("unconfirmed") or 0)
                        and not (landed and not int(answer.get("failed") or 0)),
                    )
                executed = status == 200 and answer.get("status") == "executed"
                if executed:
                    alerts += int(answer.get("count") or 0)
                    if not int(answer.get("failed") or 0):
                        # The write landed. A cause with no failed write is a
                        # write with no answer that the read after it found
                        # acknowledged: the press stops on the slow grid.
                        if stopped is None:
                            continue
                        break
                    failure = (str(cause or "write_failed"), _reason_of(body))
                    break
                if status in _SYSTEMIC_STATUSES or status >= 500:
                    stopped = stopped or f"http_{status}"
                    ctx.halt(stopped)
                unconfirmed = int(answer.get("unconfirmed") or 0)
                failure = (str(cause or answer.get("status") or f"http_{status}"), _reason_of(body))
                break
            # The alert of the investigation counts to the alert cap of the
            # press, also after a failed write.
            ctx.alerts += max(alerts, 1)
            if failure is None:
                yield ItemResult("investigation", target.id, "done", alerts=alerts)
            else:
                # The one alert of the investigation, when no write landed:
                # not confirmed when the write got no answer that a read
                # settled, else failed (round 2, lane 2).
                missing = 0 if alerts else 1
                yield ItemResult(
                    "investigation",
                    target.id,
                    "failed",
                    failure[0],
                    failure[1],
                    alerts=alerts,
                    alerts_failed=missing * (1 - unconfirmed),
                    alerts_unconfirmed=missing * unconfirmed,
                )

    # ── Undo ────────────────────────────────────────────────────────────────

    def undo(self, ctx: PressCtx, verb: Verb, done: list[ItemResult]) -> AsyncIterator[ItemResult]:
        if verb == "archive":
            return self.undo_archive(ctx, verb, done)
        if verb == "dismiss":
            return self._undo_dismiss(ctx, done)
        raise ValueError(f"the investigation handler has no undo of {verb!r}")

    async def _undo_dismiss(
        self, ctx: PressCtx, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]:
        """Restore each clear of the press, and no clear that came after it."""
        from soc_ai.webui import needs_you_clear  # noqa: PLC0415 - cycle

        audit = _audit_of(ctx.state)
        for item in done:
            if ctx.stop.is_set():
                raise PressStopped("stopped")
            clear_id = (item.undo or {}).get("clear_id")
            async with ctx.state.db_sessionmaker() as db:
                inv = await db.get(Investigation, item.id)
                report = inv.report if inv is not None and isinstance(inv.report, dict) else {}
                record = report.get(inv_svc.NEEDS_YOU_CLEARED_KEY)
                if not clear_id or not isinstance(record, dict) or record.get("id") != clear_id:
                    yield ItemResult(
                        "investigation",
                        item.id,
                        "skipped",
                        SKIP_NOT_CLEARED,
                        self.skip_hint(SKIP_NOT_CLEARED),
                    )
                    continue
                try:
                    await needs_you_clear.restore(db, item.id, by=ctx.by, audit=audit)
                except needs_you_clear.NotClearedError:
                    yield ItemResult(
                        "investigation",
                        item.id,
                        "skipped",
                        SKIP_NOT_CLEARED,
                        self.skip_hint(SKIP_NOT_CLEARED),
                    )
                    continue
                except Exception as exc:  # the audit trail or the store refused
                    _LOGGER.warning("bulk undo: the restore of %s failed: %r", item.id, exc)
                    yield ItemResult(
                        "investigation",
                        item.id,
                        "failed",
                        "audit_stopped",
                        "soc-ai did not restore the investigation. The audit trail or the store "
                        "did not answer.",
                    )
                    raise PressStopped("audit") from None
            yield ItemResult("investigation", item.id, "done")


def _skips(why: dict[str, str | None]) -> list[dict[str, Any]]:
    """The skips of a plan: the count of each skip reason."""
    counts = Counter(reason for reason in why.values() if reason is not None)
    return [{"reason": reason, "count": n} for reason, n in sorted(counts.items())]


def _reason_of(body: Any) -> str | None:
    """The sentence of a refusal of the replayed route, for the console."""
    if not isinstance(body, dict):
        return None
    detail = body.get("detail")
    if isinstance(detail, dict):
        hint = detail.get("hint")
        return str(hint) if hint else None
    error = body.get("error") or body.get("detail")
    return str(error)[:500] if error else None


bulk_verbs.register(InvestigationHandler())

__all__ = [
    "DEFAULT_DISMISS_REASON",
    "DISMISS_REASONS",
    "REASON_NEEDS_YOU",
    "REASON_PENDING_ACTION",
    "InvestigationHandler",
]
