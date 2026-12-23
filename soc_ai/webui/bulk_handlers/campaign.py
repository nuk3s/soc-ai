"""The bulk verbs of one item type: Campaign (plan decision 19, lane C).

* **Acknowledge** applies to a closed campaign with open alerts. It replays
  ``POST /campaigns/{id}/acknowledge`` as the operator: the route reads the
  close scope from the grid again and acknowledges what Security Onion still
  holds as open. It writes to Security Onion and has no undo. One press
  acknowledges at most :data:`~soc_ai.webui.bulk_writes.ACK_ALERT_CAP`
  alerts: the plan and the work read the close scope of each campaign and
  skip a campaign whose alerts do not fit in the rest of the budget with
  ``alert_cap``. A grid or audit cause in the ``acknowledged`` change of a
  campaign holds back the next campaigns.
* **Dismiss** closes a campaign with no decision by a replay of
  ``POST /campaigns/{id}/close`` with the reason of the press and
  ``acknowledge`` false. The reason is one of the close reasons; the plan
  names them in ``options["reasons"]`` and the bulk bar shows them. The plan
  names them in ``options["campaign_reasons"]`` too, a key that no other
  type uses, and a press can send ``options["campaign_reason"]``. The merge
  order of a mixed plan then decides nothing. The
  undo replays ``POST /campaigns/{id}/reopen`` for each campaign that still
  holds the close of the press: the same ``decided_at``. A later close with
  the same reason is the decision of an analyst, and the undo keeps it. The
  replay names the press (``undo``), so the route ends the close as an
  undone pair: the campaign waits as before the press, with the same reason,
  and no hunt starts (owner decision 2026-12-19).
* **Archive** and **Restore** come from :class:`ArchiveMixin`. The read rule
  of a campaign is ``archived_at IS NULL OR last_event > archived_at``, so a
  campaign with a new event returns from the archive, and a rebuild with no
  new event keeps the archive.

A replay counts against :data:`~soc_ai.webui.bulk_writes.INNER_CALL_CAP`.
The plan of a replay verb takes the campaigns that fit and skips the rest
with ``over_cap``. The first refusal that each next replay meets too (401,
403, 429, a 5xx, or a grid that does not answer) holds back the rest.

The filter of a press is the filter of the Campaigns page: the window on
``last_event`` and the Archived view. A filter press of the scope
``needs_you`` takes the campaigns that the Needs you list holds: the
campaigns with no decision, in the window by their last activity.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from collections.abc import AsyncIterator
from datetime import UTC
from typing import Any

from sqlalchemy import select

from soc_ai.store import archive as archive_store
from soc_ai.store.models import Campaign, CampaignChange
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_handlers._archive import (
    SKIP_ARCHIVED,
    SKIP_CHANGED,
    SKIP_GONE,
    ArchiveMixin,
)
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
from soc_ai.webui.bulk_writes import refused_hint

_LOGGER = logging.getLogger(__name__)

# The close reasons of ``CloseIn.reason``, with the words of the console
# (frontend/src/lib/campaignWords.ts, CLOSE_REASON_LABEL).
CLOSE_REASONS: tuple[tuple[str, str], ...] = (
    ("handled_outside", "Handled outside soc-ai"),
    ("accepted_risk", "Accepted risk"),
    ("test_over", "Test that is over"),
    ("false_positive", "False positive"),
)
_CLOSE_REASON_VALUES = frozenset(value for value, _label in CLOSE_REASONS)

# The options of a press that names the reason of the campaigns apart from
# the reason of the press: a Dismiss of Needs you with leads and campaigns.
CAMPAIGN_REASON_OPTION = "campaign_reason"
CAMPAIGN_REASONS_OPTION = "campaign_reasons"


def press_reason(ctx: PressCtx) -> str:
    """The close reason of the campaigns of a press.

    ``options["campaign_reason"]`` when the press names one, else the reason
    of the press.
    """
    named = ctx.options.get(CAMPAIGN_REASON_OPTION) if isinstance(ctx.options, dict) else None
    return (named if isinstance(named, str) and named else (ctx.reason or "")).strip()


# The skip reasons of this type, beside those of the archive.
SKIP_NOT_ACTIVE = "not_active"
SKIP_DECIDED = "decided"
SKIP_NOT_CLOSED = "not_closed"
SKIP_NO_ALERTS = "no_open_alerts"
SKIP_NO_REASON = "no_reason"
SKIP_OVER_CAP = "over_cap"
SKIP_ALERT_CAP = "alert_cap"
SKIP_NOT_DECIDED_BY_PRESS = "not_closed_by_press"

_HINTS = {
    SKIP_NOT_ACTIVE: "The campaign merged into another campaign or was withdrawn.",
    SKIP_DECIDED: "The campaign holds a decision. Open it again before a new decision.",
    SKIP_NOT_CLOSED: "Only a closed campaign has alerts to acknowledge.",
    SKIP_NO_ALERTS: "Security Onion holds no open alert of the campaign.",
    SKIP_NO_REASON: "Pick a reason to dismiss a campaign.",
    SKIP_OVER_CAP: "One press makes at most {cap} writes of campaigns. Press again for the rest.",
    SKIP_ALERT_CAP: (
        "One press acknowledges at most {alert_cap:,} alerts. Press again for this campaign."
    ),
    SKIP_NOT_DECIDED_BY_PRESS: "The campaign does not hold the close of this press now.",
}

_SYSTEMIC_STATUSES = frozenset({401, 403, 429})
_UNDO_NOTE = "Undo of a bulk press."


def _hint(reason: str) -> str | None:
    from soc_ai.webui.bulk_writes import (  # noqa: PLC0415 - the tests patch the caps
        ACK_ALERT_CAP,
        INNER_CALL_CAP,
    )

    text = _HINTS.get(reason)
    return text.format(cap=INNER_CALL_CAP, alert_cap=ACK_ALERT_CAP) if text is not None else None


def _decided_at(row: Any) -> str | None:
    """The time of the decision of a campaign, as the undo record of a press keeps it."""
    at = getattr(row, "decided_at", None)
    return at.isoformat() if at is not None else None


async def _scope_count(state: Any, campaign_id: int) -> int | None:
    """The open alerts of the close scope of one campaign, or None when the grid did not answer."""
    from soc_ai.campaigns import service as campaign_svc  # noqa: PLC0415 - cycle

    elastic: Any = getattr(state, "elastic", None)
    settings: Any = getattr(state, "settings", None)
    try:
        async with state.db_sessionmaker() as db:
            scope = await campaign_svc.close_scope(db, campaign_id, elastic, settings)
    except Exception as exc:  # a failed read leaves the count unknown
        _LOGGER.warning("bulk: the close scope of campaign %s failed: %r", campaign_id, exc)
        return None
    return scope.alerts if scope is not None else None


def _seen(row: Any) -> str:
    """The state of a campaign that a press compares: its status and its decision."""
    return f"{row.status}|{row.decision or ''}"


def _systemic(status: int) -> bool:
    return status in _SYSTEMIC_STATUSES or status >= 500


def _detail_of(body: Any) -> tuple[str, str | None]:
    """The reason and the sentence of a refusal of a replayed route."""
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict):
        hint = detail.get("hint")
        return str(detail.get("reason") or "refused"), str(hint) if hint else None
    return "refused", None


def _ack_result(campaign_id: str, detail: dict[str, Any]) -> tuple[ItemResult, str | None]:
    """The result of one campaign from its ``acknowledged`` change, and the cause of its failures.

    A campaign with failed writes is ``failed``, or ``unconfirmed`` when each
    failure is a write with no answer or an alert held back after it. It
    keeps the count of the alerts that landed.
    """
    acked = int(detail.get("alerts") or 0)
    failed = int(detail.get("failed") or 0)
    raw = detail.get("cause")
    cause = str(raw) if raw else None
    if not failed:
        return ItemResult("campaign", campaign_id, "done", alerts=acked), cause
    held = min(failed, int(detail.get("heldBack") or 0))
    unconfirmed = min(failed - held, int(detail.get("unconfirmed") or 0))
    hard = failed - unconfirmed - held
    status: ItemStatus = "unconfirmed" if unconfirmed and hard <= 0 else "failed"
    result = ItemResult(
        "campaign",
        campaign_id,
        status,
        cause or "write_failed",
        # The toast states the counts, so the hint holds the cause only.
        refused_hint(hard, int(detail.get("refused") or 0)),
        alerts=acked,
        alerts_failed=hard,
        alerts_unconfirmed=unconfirmed,
        alerts_no_write=held,
    )
    return result, cause


def _skips(why: dict[str, str | None]) -> list[dict[str, Any]]:
    counts = Counter(reason for reason in why.values() if reason is not None)
    return [{"reason": reason, "count": n} for reason, n in sorted(counts.items())]


class CampaignHandler(ArchiveMixin):
    """Acknowledge, Dismiss, Archive and Restore of campaigns."""

    item_type: ItemType = "campaign"
    # The filter takes the window and the archive flag only (bulk_verbs.filter_gap).
    filter_fields: frozenset[str] = frozenset()

    def __init__(self) -> None:
        super().__init__(Campaign)

    def seen_of(self, row: Any) -> str | None:
        return _seen(row)

    def skip_hint(self, reason: str) -> str | None:
        return _hint(reason) or super().skip_hint(reason)

    # ── Resolve ─────────────────────────────────────────────────────────────

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]:
        """The targets: the campaigns of ``ids`` that exist, else the campaigns of the filter.

        The filter takes the active campaigns of the list, the newest
        ``last_event`` first, inside the window on ``last_event``. Under the
        scope ``needs_you`` it takes the campaigns of the Needs you list: no
        decision, inside the window on the last activity. A closed campaign
        is no item of Needs you (integrated review 2026-12-15).
        """
        from soc_ai.campaigns import service as campaign_svc  # noqa: PLC0415 - cycle

        if bulk_verbs.PREVIEW_SCOPE.get() == "needs_you" and ids is None:
            return await self._needs_you_targets(state, flt)
        async with state.db_sessionmaker() as db:
            if ids is not None:
                keys = archive_store.ids_for(Campaign, ids)
                rows: list[Any] = []
                for at in range(0, len(keys), archive_store.WRITE_CHUNK):
                    chunk = keys[at : at + archive_store.WRITE_CHUNK]
                    found = await db.scalars(select(Campaign).where(Campaign.id.in_(chunk)))
                    rows.extend(found.all())
                order = {key: n for n, key in enumerate(keys)}
                rows.sort(key=lambda r: order.get(r.id, 0))
            else:
                stmt = select(Campaign).where(Campaign.status == campaign_svc.STATUS_ACTIVE)
                cond = archive_store.archived_cond(Campaign, "only" if flt.archived else "exclude")
                if cond is not None:
                    stmt = stmt.where(cond)
                since, until = flt.window()
                if since is not None:
                    stmt = stmt.where(Campaign.last_event >= since)
                if until is not None:
                    stmt = stmt.where(Campaign.last_event <= until)
                stmt = stmt.order_by(Campaign.last_event.desc(), Campaign.id.desc())
                rows = list((await db.scalars(stmt)).all())
        return [
            Target(
                "campaign", str(r.id), _seen(r), str(r.title or f"Campaign {r.id}"), r.last_event
            )
            for r in rows
        ]

    async def _needs_you_targets(self, state: Any, flt: BulkFilter) -> list[Target]:
        """The campaigns of the Needs you list under the filter, the newest activity first.

        The list reader chooses the campaigns, and the stored row of each one
        gives the state that the press compares (``_seen``). The list row
        holds the status of the API, which is no stored status, and each
        campaign of a press then skipped with ``changed`` (integrated review
        2026-12-15).
        """
        from soc_ai.api.webui.routes_meta import (  # noqa: PLC0415 - cycle
            campaign_clock,
            needs_you_campaign_rows,
        )

        since, until = flt.window()
        async with state.db_sessionmaker() as db:
            rows = await needs_you_campaign_rows(db, archived=flt.archived)

        def holds(row: Any) -> bool:
            at = campaign_clock(row)
            if since is None and until is None:
                return True
            if at is None:
                return False
            moment = at.astimezone(UTC).replace(tzinfo=None) if at.tzinfo is not None else at
            return (since is None or moment >= since) and (until is None or moment <= until)

        chosen = sorted(
            (r for r in rows if holds(r)),
            key=lambda r: (r.last_event, r.id),
            reverse=True,
        )
        stored = await self.rows_of(state, [str(r.id) for r in chosen])
        return [
            Target(
                "campaign",
                str(r.id),
                _seen(stored[str(r.id)]),
                str(r.title or f"Campaign {r.id}"),
                r.last_event,
            )
            for r in chosen
            if str(r.id) in stored
        ]

    # ── Plan ────────────────────────────────────────────────────────────────

    async def plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        if verb in ("archive", "restore"):
            return await self.archive_plan(state, verb, targets, flt)
        rows = await self.rows_of(state, [t.id for t in targets])
        if verb == "dismiss":
            # The replays of one press are one budget for each type, in the
            # order of the work (recheck 2026-12-16, finding 18).
            budget = bulk_verbs.plan_budget()
            why = self._dismissable(targets, rows, budget.calls)
            budget.calls -= sum(1 for v in why.values() if v is None)
            return Plan(
                verb="dismiss",
                applies=sum(1 for v in why.values() if v is None),
                writes_so=False,
                can_undo=True,
                skips=_skips(why),
                options={
                    "reasons": [{"value": v, "label": label} for v, label in CLOSE_REASONS],
                    CAMPAIGN_REASONS_OPTION: [
                        {"value": v, "label": label} for v, label in CLOSE_REASONS
                    ],
                },
            )
        if verb == "acknowledge":
            budget = bulk_verbs.plan_budget()
            why, alerts, known = await self._acknowledgeable(state, targets, rows, budget)
            # The types after the campaigns share the rest of the caps.
            budget.calls -= sum(1 for v in why.values() if v is None)
            budget.alerts -= alerts
            return Plan(
                verb="acknowledge",
                applies=sum(1 for v in why.values() if v is None),
                alerts=alerts if known else None,
                alerts_known=known,
                writes_so=True,
                can_undo=False,
                skips=_skips(why),
                # The sample of a chat card leaves these campaigns out, as it
                # leaves out a group with no open alert (final review F8).
                empty_ids=[t.id for t in targets if why.get(t.id) == SKIP_NO_ALERTS],
            )
        return None

    def _dismissable(
        self, targets: list[Target], rows: dict[str, Any], calls_left: int | None = None
    ) -> dict[str, str | None]:
        """The skip reason of each target of a Dismiss, or None when the close takes it.

        ``calls_left`` is the part of the replays of the press that the types
        before the campaigns left.
        """
        from soc_ai.campaigns import service as campaign_svc  # noqa: PLC0415 - cycle
        from soc_ai.webui.bulk_writes import INNER_CALL_CAP  # noqa: PLC0415 - the tests patch it

        why: dict[str, str | None] = {}
        calls = 0
        cap = INNER_CALL_CAP if calls_left is None else max(0, min(INNER_CALL_CAP, calls_left))
        for target in targets:
            row = rows.get(target.id)
            if row is None:
                why[target.id] = SKIP_GONE
            elif archive_store.row_is_archived(row):
                why[target.id] = SKIP_ARCHIVED
            elif row.status != campaign_svc.STATUS_ACTIVE:
                why[target.id] = SKIP_NOT_ACTIVE
            elif row.decision is not None:
                why[target.id] = SKIP_DECIDED
            elif calls >= cap:
                why[target.id] = SKIP_OVER_CAP
            else:
                calls += 1
                why[target.id] = None
        return why

    async def _acknowledgeable(
        self, state: Any, targets: list[Target], rows: dict[str, Any], budget: bulk_verbs.Budget
    ) -> tuple[dict[str, str | None], int, bool]:
        """The skip reason of each target of an Acknowledge, the open alerts, and whether known.

        One grid read of the close scope for each closed campaign, at most
        ``ACK_CONCURRENCY`` at once, before the budget. The reads went one
        after the other, and a grid that did not answer cost 10 s for each
        closed campaign (integrated review 2026-12-15). A failed read counts
        the campaign, and the alert count is then not known. A campaign whose
        alerts do not fit in the rest of the alert budget of the press skips
        with ``alert_cap``. ``budget`` is the part of the caps of the press
        that the types before the campaigns left.
        """
        from soc_ai.campaigns import decisions  # noqa: PLC0415 - cycle
        from soc_ai.campaigns import service as campaign_svc  # noqa: PLC0415 - cycle
        from soc_ai.webui.bulk_writes import (  # noqa: PLC0415 - the tests patch the caps
            ACK_ALERT_CAP,
            ACK_CONCURRENCY,
            INNER_CALL_CAP,
        )

        call_cap = min(INNER_CALL_CAP, budget.calls)
        alert_cap = min(ACK_ALERT_CAP, budget.alerts)

        def closed(row: Any) -> bool:
            return bool(
                row.status == campaign_svc.STATUS_ACTIVE
                and row.decision == decisions.DECISION_CLOSED
            )

        wanted = [int(r.id) for t in targets if (r := rows.get(t.id)) is not None and closed(r)]
        gate = asyncio.Semaphore(max(1, ACK_CONCURRENCY))

        async def count_of(campaign_id: int) -> int | None:
            async with gate:
                return await _scope_count(state, campaign_id)

        counts = dict(zip(wanted, await asyncio.gather(*map(count_of, wanted)), strict=True))
        why: dict[str, str | None] = {}
        alerts = 0
        known = True
        calls = 0
        for target in targets:
            row = rows.get(target.id)
            if row is None:
                why[target.id] = SKIP_GONE
                continue
            if not closed(row):
                why[target.id] = SKIP_NOT_CLOSED
                continue
            if calls >= call_cap:
                why[target.id] = SKIP_OVER_CAP
                continue
            count = counts.get(int(row.id))
            if count == 0:
                why[target.id] = SKIP_NO_ALERTS
                continue
            if count is not None and alerts + count > alert_cap:
                why[target.id] = SKIP_ALERT_CAP
                continue
            if count is None:
                known = False
            else:
                alerts += count
            calls += 1
            why[target.id] = None
        return why, alerts, known

    # ── Apply ───────────────────────────────────────────────────────────────

    def apply(self, ctx: PressCtx, verb: Verb, targets: list[Target]) -> AsyncIterator[ItemResult]:
        if verb in ("archive", "restore"):
            return self.apply_archive(ctx, verb, targets)
        if verb == "dismiss":
            return self._apply_dismiss(ctx, targets)
        if verb == "acknowledge":
            return self._apply_acknowledge(ctx, targets)
        raise ValueError(f"the campaign handler does not apply {verb!r}")

    def _changed(self, target: Target, row: Any | None) -> str | None:
        if row is None:
            return SKIP_GONE
        if target.seen is not None and _seen(row) != target.seen:
            return SKIP_CHANGED
        return None

    async def _apply_dismiss(
        self, ctx: PressCtx, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        """Close each campaign with the reason of the press, with no acknowledge."""
        reason = press_reason(ctx)
        rows = await self.rows_of(ctx.state, [t.id for t in targets])
        eligible = self._dismissable(targets, rows)
        stopped: str | None = None
        for target in targets:
            row = rows.get(target.id)
            why = self._changed(target, row) or eligible.get(target.id)
            if why is None and reason not in _CLOSE_REASON_VALUES:
                why = SKIP_NO_REASON
            if why is not None:
                yield ItemResult("campaign", target.id, "skipped", why, self.skip_hint(why))
                continue
            if stopped is not None:
                yield ItemResult("campaign", target.id, "held_back", stopped)
                continue
            status, body = await ctx.call(
                "POST",
                f"/api/v1/campaigns/{target.id}/close",
                json={"reason": reason, "note": ctx.note or "", "acknowledge": False},
            )
            if status == 200:
                # The identity of the close of the press: its time. The undo
                # opens a campaign again only while it holds this close.
                closed = await self.rows_of(ctx.state, [target.id])
                yield ItemResult(
                    "campaign",
                    target.id,
                    "done",
                    undo={
                        "reason": reason,
                        "press_id": ctx.press_id,
                        "decided_at": _decided_at(closed.get(target.id)),
                    },
                )
                continue
            code, hint = _detail_of(body)
            if _systemic(status):
                stopped = code
                ctx.halt(stopped)
            yield ItemResult("campaign", target.id, "failed", code, hint)

    async def _apply_acknowledge(
        self, ctx: PressCtx, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        """Replay the acknowledge of each closed campaign, and read the count it recorded.

        The close scope of each campaign is read before its replay, so the
        press holds one budget of ``ACK_ALERT_CAP`` alerts. A failed read
        writes nothing and holds back the rest: the route reads the same
        grid. The ``acknowledged`` change states the failed writes and their
        cause. A grid or audit cause holds back the next campaigns.
        """
        from soc_ai.campaigns import decisions  # noqa: PLC0415 - cycle
        from soc_ai.campaigns import service as campaign_svc  # noqa: PLC0415 - cycle
        from soc_ai.webui.bulk_writes import INNER_CALL_CAP  # noqa: PLC0415 - the tests patch it

        rows = await self.rows_of(ctx.state, [t.id for t in targets])
        stopped: str | None = None
        calls = 0
        for target in targets:
            row = rows.get(target.id)
            why = self._changed(target, row)
            if (
                why is None
                and row is not None
                and (
                    row.status != campaign_svc.STATUS_ACTIVE
                    or row.decision != decisions.DECISION_CLOSED
                )
            ):
                why = SKIP_NOT_CLOSED
            if why is None and (calls >= INNER_CALL_CAP or ctx.left().calls <= 0):
                why = SKIP_OVER_CAP
            if why is not None:
                yield ItemResult("campaign", target.id, "skipped", why, self.skip_hint(why))
                continue
            if stopped is not None:
                yield ItemResult("campaign", target.id, "held_back", stopped)
                continue
            count = await _scope_count(ctx.state, int(target.id))
            if count is None:
                stopped = "grid"
                ctx.halt(stopped)
                yield ItemResult(
                    "campaign",
                    target.id,
                    "failed",
                    "grid_read",
                    "soc-ai could not read the alerts of the campaign from the grid. No alert "
                    "was acknowledged.",
                )
                continue
            if count == 0:
                yield ItemResult(
                    "campaign", target.id, "skipped", SKIP_NO_ALERTS, self.skip_hint(SKIP_NO_ALERTS)
                )
                continue
            # The alerts that are left of the one budget of the press
            # (ACK_ALERT_CAP): the types before the campaigns used a part of it.
            if count > ctx.left().alerts:
                yield ItemResult(
                    "campaign", target.id, "skipped", SKIP_ALERT_CAP, self.skip_hint(SKIP_ALERT_CAP)
                )
                continue
            calls += 1
            before = await self._last_ack_change(ctx.state, int(target.id))
            status, body = await ctx.call("POST", f"/api/v1/campaigns/{target.id}/acknowledge")
            if status != 200:
                code, hint = _detail_of(body)
                if _systemic(status):
                    stopped = code
                    ctx.halt(stopped)
                ctx.alerts += count
                yield ItemResult("campaign", target.id, "failed", code, hint)
                continue
            change = await self._last_ack_change(ctx.state, int(target.id))
            detail = (
                change.detail
                if change is not None and change.id != getattr(before, "id", None)
                else {}
            ) or {}
            result, cause = _ack_result(target.id, detail)
            ctx.alerts += max(count, result.alerts + int(detail.get("failed") or 0))
            if cause in ("grid", "audit"):
                stopped = cause
                ctx.halt(stopped, answered=bool(detail.get("answered")))
            yield result

    async def _last_ack_change(self, state: Any, campaign_id: int) -> Any:
        """The newest ``acknowledged`` change of one campaign, or None."""
        from soc_ai.campaigns import decisions  # noqa: PLC0415 - cycle

        async with state.db_sessionmaker() as db:
            return await db.scalar(
                select(CampaignChange)
                .where(
                    CampaignChange.campaign_id == campaign_id,
                    CampaignChange.type == decisions.CHANGE_ACKNOWLEDGED,
                )
                .order_by(CampaignChange.id.desc())
                .limit(1)
            )

    # ── Undo ────────────────────────────────────────────────────────────────

    def undo(self, ctx: PressCtx, verb: Verb, done: list[ItemResult]) -> AsyncIterator[ItemResult]:
        if verb == "archive":
            return self.undo_archive(ctx, verb, done)
        if verb == "dismiss":
            return self._undo_dismiss(ctx, done)
        raise ValueError(f"the campaign handler has no undo of {verb!r}")

    async def _undo_dismiss(
        self, ctx: PressCtx, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]:
        """Open each campaign again that still holds the close of the press."""
        from soc_ai.campaigns import decisions  # noqa: PLC0415 - cycle

        rows = await self.rows_of(ctx.state, [i.id for i in done])
        stopped: str | None = None
        for item in done:
            row = rows.get(item.id)
            undo = item.undo or {}
            reason = undo.get("reason")
            decided_at = undo.get("decided_at")
            if (
                row is None
                or row.decision != decisions.DECISION_CLOSED
                or (reason is not None and row.close_reason != reason)
                or (decided_at is not None and _decided_at(row) != decided_at)
            ):
                yield ItemResult(
                    "campaign",
                    item.id,
                    "skipped",
                    SKIP_NOT_DECIDED_BY_PRESS,
                    self.skip_hint(SKIP_NOT_DECIDED_BY_PRESS),
                )
                continue
            if stopped is not None:
                yield ItemResult("campaign", item.id, "held_back", stopped)
                continue
            payload: dict[str, Any] = {"note": _UNDO_NOTE}
            if ctx.undo_of is not None and decided_at is not None:
                payload["undo"] = {"pressId": ctx.undo_of}
            status, body = await ctx.call(
                "POST", f"/api/v1/campaigns/{item.id}/reopen", json=payload
            )
            if status == 200:
                yield ItemResult("campaign", item.id, "done")
                continue
            code, hint = _detail_of(body)
            if _systemic(status):
                stopped = code
                ctx.halt(stopped)
            yield ItemResult("campaign", item.id, "failed", code, hint)
        if ctx.stop.is_set():
            raise PressStopped("stopped")


bulk_verbs.register(CampaignHandler())

__all__ = ["CLOSE_REASONS", "CampaignHandler"]
