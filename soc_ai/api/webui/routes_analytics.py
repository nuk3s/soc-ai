"""Analytics: two tiers, a lifecycle, a ledger, and the shadow-hit list.

The catalog reads as one list. A shipped analytic is a file in the repository
and is live unless an analyst retired it. A local analytic is a row and runs
only once an analyst has put it in shadow.

The shadow-hit routes live here rather than beside the other ``/hunts`` routes
for one reason: ``/hunts/{hunt_id}`` is registered in ``routes_hunts`` and
would swallow ``/hunts/shadow-hits``. The package imports its route modules in
name order, so these two land on the shared router first.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Annotated, Any, cast

import yaml
from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import and_, case, func, literal, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.api.bounds import TIME_HINT, StoreInt, StoreTime, check_window, time_in_range
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.security import identify_caller
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import (
    observation_source,
    router,
)
from soc_ai.api.webui.kind_labels import kind_label
from soc_ai.config import Settings
from soc_ai.hunting.catalog_tiers import Catalog, effective_catalog
from soc_ai.hunting.leads import (
    HitMachine,
    decays_from,
    machines_of,
    no_lead_reasons,
    read_hit,
)
from soc_ai.hunting.ledger import (
    HIT_COUNT_UNIT,
    HIT_SOURCES,
    Ledger,
    analytic_ledger,
    new_in_window,
    seen_again_in_window,
)
from soc_ai.hunting.self_heal import event_window, hold_words
from soc_ai.hunting.spec import (
    CATALOG_DIR,
    MAX_FIRE_BUDGET_PER_DAY,
    PRIOR_SWEEP_EVALUATORS,
    HuntSpec,
)
from soc_ai.hunting.weight import live_weight
from soc_ai.hunting.wording import reword_legacy_summary
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import analytics as analytics_store
from soc_ai.store import document_spans, host_machines
from soc_ai.store import grid_gaps as gap_store
from soc_ai.store.models import EntityObservation, HuntSpecSweep, PriorSpecRun

if TYPE_CHECKING:
    from sqlalchemy.engine import CursorResult

_LOGGER = logging.getLogger(__name__)

# The list shows a week. The detail view shows a month. The list is read at a
# glance and a month of counters on twenty rows hides the one that changed;
# the detail view is read to decide a retirement, and a week is too short to
# decide one on.
_LEDGER_DAYS_LIST = 7
_LEDGER_DAYS_DETAIL = 30

_MAX_SHADOW_HITS = 200
_MAX_RECENT_OBSERVATIONS = 50
_MAX_RECENT_ENTITIES = 20
_MAX_APPROVAL_RECEIPTS = 20

# The host page asks for one week. A host with more observations than this in
# one window is a fleet condition. The panel is not the place to read one.
_MAX_ENTITY_OBSERVATIONS = 200
_MAX_OBSERVATION_DAYS = 90

# The sources that write an analytic hit. ``candidate`` is the retired word
# for the same adapter, and rows written under it are still hits. A tier 3
# detector writes every hit as shadow with receipts, so its hits sit in the
# same list, where the Needs-you count already counts them.
#
# A ``profile`` analytic is an analytic too, and its departure is its hit. The
# list left it out, so the hits panel said "No analytic hit in the last 7
# days" while the Analytics tab showed ten observations from three live
# profile analytics. A shadow departure carries receipts, as a catalog hit
# does. An ``alert`` or a ``hunt`` observation is written under an adapter
# id and no analytic wrote it, so it stays out.
# The ledger owns the tuple, so the Analytics row and the hits list read one
# set of sources.
_HIT_SOURCES = HIT_SOURCES


def _not_found(analytic_id: str) -> HTTPException:
    return api_error(
        404,
        "analytic_not_found",
        f"No analytic has the id '{analytic_id}'. The Analytics tab lists every analytic.",
    )


class DailyLimitOut(BaseModel):
    """The daily hit limit of one analytic, and its counts by the rule of the hold.

    ``limit`` is the limit in force. ``file_limit`` is the limit of the YAML
    file. ``set_by`` and ``set_at`` name the analyst who raised the limit at an
    approval, while that limit is in force. ``count_24h`` counts the
    observations the analytic wrote or refreshed in the last 24 hours, by the
    rule of :func:`soc_ai.hunting.self_heal.count_hits`, shadow rows included.
    ``largest_day_7d`` is the largest of the seven counts of 24 hours over the
    last 7 days. The Approve control states both before the press (lab round
    2026-11-22, AN1).
    """

    limit: int
    file_limit: int
    set_by: str | None = None
    set_at: str | None = None
    count_24h: int = 0
    largest_day_7d: int = 0


class HitCountsOut(BaseModel):
    """The three hit counts of one analytic, by the one rule of every surface.

    ``new`` counts the hits first seen in the window. ``seen_again`` counts the
    hits first seen before the window whose newest sighting is in it.
    ``since`` and ``until`` are that window, and ``until`` is null when the
    window ends now. ``unread_any_age`` counts the shadow hits that nobody
    read, at any age. ``unit`` names what each number counts. The rule is in
    :mod:`soc_ai.hunting.ledger` (lab round 2026-11-22, WI2).
    """

    unit: str = HIT_COUNT_UNIT
    since: str
    until: str | None = None
    new: int = 0
    seen_again: int = 0
    unread_any_age: int = 0


class AnalyticRowOut(BaseModel):
    """One analytic as the list and the drawer header show it.

    ``observations_7d`` and the other ``_7d`` fields hold the window of the
    ledger the route read: 7 days on the list, 30 days on the detail.
    ``hit_counts`` states that window and the unit with the numbers.
    """

    id: str
    title: str
    level: str
    evaluator: str
    scope_kind: str
    tier: str
    status: str
    no_benign_baseline: bool = False
    observations_7d: int = 0
    leads_7d: int = 0
    hunted_7d: int = 0
    dismissed_7d: int = 0
    shadow_hits_7d: int = 0
    unread_shadow_hits: int = 0
    # The generalization check's sentences on a drafted analytic that still
    # names the entity of its one case. Empty for every other analytic.
    pinned: list[str] = []
    # The reason soc-ai moved this analytic from live to shadow, while that
    # demotion still holds it there. None for every other analytic. The row
    # and the drawer read it, so a hold never reads as an analyst's shadow.
    held_by_system: str | None = None
    # The daily hit limit and its counts. None when the file of the analytic
    # declares no limit: the hold then never moves it for its count.
    daily_limit: DailyLimitOut | None = None
    # The newest move from live to shadow by soc-ai, on any status: when and
    # why. None when soc-ai never moved the analytic.
    system_move_at: str | None = None
    system_move_why: str | None = None
    # The three hit counts, with their window and their unit. None from a
    # caller that builds a row with no ledger.
    hit_counts: HitCountsOut | None = None


class AnalyticsListOut(BaseModel):
    analytics: list[AnalyticRowOut]
    counts: dict[str, int]


class AnalyticVersionOut(BaseModel):
    from_status: str | None
    to_status: str
    who: str
    at: str
    why: str | None
    has_receipts: bool = False
    # True when soc-ai made the change: a shipped analytic that shipped in
    # shadow, or a demotion by the self-healing hold. The ledger names the
    # hand, so a system change never reads as an analyst's decision.
    system: bool = False
    # The numbers a system demotion was taken on. None on every other row.
    evidence: dict[str, Any] | None = None
    # The daily hit limit an approval set. None on every other row. The hand
    # that set it is ``who``.
    daily_limit: int | None = None


class GridGapHoldOut(BaseModel):
    """A hold of the daily hit limit, and the hits in its window that a grid gap wrote.

    ``hits`` counts the live hits of the analytic in the window of the hold.
    ``gap_hits`` counts the ones a grid gap wrote. ``spike_hits`` counts the
    gap hits that are spikes; a gap does not explain a spike, so they still
    count against the limit. ``return_offered`` is true when the other hits
    stay inside the limit and the hold names no other
    breach: the console then offers Return to live. The approval stays the
    operator's click. See :mod:`soc_ai.hunting.gap_recovery`.
    """

    analytic_id: str
    title: str
    hits: int
    gap_hits: int
    spike_hits: int = 0
    budget: int
    return_offered: bool
    gap_ids: list[int]
    held_at: str


def gap_hold_out(hold: Any) -> GridGapHoldOut:
    """One :class:`soc_ai.hunting.gap_recovery.GapHold` as the API states it."""
    return GridGapHoldOut(
        analytic_id=hold.analytic_id,
        title=hold.title,
        hits=hold.hits,
        gap_hits=hold.gap_hits,
        spike_hits=hold.spike_hits,
        budget=hold.budget,
        return_offered=hold.return_offered,
        gap_ids=list(hold.gap_ids),
        held_at=_iso(hold.held_at) or "",
    )


class AnalyticDetailOut(AnalyticRowOut):
    description: str
    spec_text: str
    reason: str | None = None
    ledger: dict[str, Any]
    versions: list[AnalyticVersionOut]
    recent: list[dict[str, Any]]
    # When the loop that runs this analytic last ran it: the catalog sweep for
    # a ``match`` analytic, the prior sweep for a ``profile`` one. None when
    # it has never run. ``runner_enabled`` is that loop's setting. The drawer
    # said "It has not run, or it found nothing" on a grid where the sweeps
    # were off, and the two cases need two sentences.
    last_run_at: str | None = None
    runner_enabled: bool = True
    # How often that loop runs, in minutes. The drawer says "waits for the
    # next sweep, every hour" for an analytic the loop has not run yet. It
    # said "not running", and the analytic looked broken (dogfood 2026-10-06 C6).
    sweep_interval_minutes: int | None = None
    # The shadow record of an analytic in shadow: when the shadow started,
    # when the shadow week ends, and the sweeps and hits since the start. The
    # approve box reads them. An analytic went live after 0 sweeps with a box
    # that asked for a reason and nothing else (dogfood 2026-10-06 W9). None
    # on any other status, and on a shadow row with no version on record.
    shadow_since: str | None = None
    shadow_ends_at: str | None = None
    shadow_sweeps: int | None = None
    shadow_hits: int | None = None
    # A hold of the daily hit limit that hits of a grid gap are part of. None
    # on every other analytic. The hold card states the counts and offers
    # Return to live when the gap hits alone broke the limit.
    gap_hold: GridGapHoldOut | None = None


class AnalyticCreateIn(BaseModel):
    spec_text: str = Field(min_length=10, max_length=20000)


class AnalyticStatusIn(BaseModel):
    to: str
    why: str | None = None
    # A new daily hit limit, with an approval to live only. A limit under the
    # limit of the file is refused.
    daily_limit: int | None = Field(default=None, ge=1, le=MAX_FIRE_BUDGET_PER_DAY)


class DryRunOut(BaseModel):
    """The 30-day dry run of one shadow analytic: how often it fires, and on what."""

    window_days: int = 0
    fires: int = 0
    entities: list[str] = []


class OverlapOut(BaseModel):
    """One live analytic that already observed the same documents."""

    analytic: str = ""
    documents: int = 0


class ReceiptsOut(BaseModel):
    """The evidence behind one shadow hit, in a fixed shape.

    A model rather than a free dictionary. The sweep writes this packet in
    pieces, and a packet that lost a key reached the card as ``undefined`` and
    rendered an empty receipts drawer that looked like a complete one. Every
    part now has a default, so a partial packet is visibly partial.
    """

    matched_ids: list[str] = []
    matched_fields: list[str] = []
    dry_run: DryRunOut | None = None
    overlap: list[OverlapOut] = []
    baseline: dict[str, Any] | None = None
    complete: bool = False
    missing: list[str] = []


class ShadowHitOut(BaseModel):
    """One shadow hit, with enough to render the card and open the receipts.

    ``state`` is ``hit`` only when the receipts are complete. Anything else
    reads ``could_not_run`` and ``missing`` names the part. A hit is never
    hidden: a shadow week that found a true positive and showed nothing is the
    outcome this layer exists to prevent.
    """

    id: int
    analytic_id: str
    analytic_title: str
    entity_kind: str
    entity_key: str
    born_at: str | None
    summary: str | None
    state: str
    missing: list[str]
    receipts: ReceiptsOut | None
    read: bool
    lead_id: int | None
    first_seen_at: str | None = None
    occurrences: int = 1
    # The machine the entity belongs to: the key the Hosts page uses, and the
    # name it shows. Null for an entity on no machine record. A hit is one
    # analytic and one value on one machine, and the row is one address.
    machine_key: str | None = None
    machine_name: str | None = None


class ShadowHitsOut(BaseModel):
    hits: list[ShadowHitOut]
    unread: int


class AnalyticHitOut(BaseModel):
    """One analytic hit, live or shadow, as the Analytic hits section renders it.

    The shadow half carries the same fields the shadow band already showed.
    Four fields are added for the joined list. ``analytic_status`` and ``tier``
    let the card carry the chips without a second call. ``lead_status`` tells
    the card whether a lead already holds the hit, which decides the action.
    ``document_count`` is the length of the evidence ids.

    ``analytic_status`` is the status of the analytic now. ``recorded_in_shadow``
    is the flag on the row, which is the status at the last sighting. The two
    differ from an approval until the next sweep refreshes the row.

    ``read`` is null on a live hit. A live hit has no read flag, and false
    there would draw an unread dot on a hit nobody can read.
    """

    id: int
    analytic_id: str
    analytic_title: str
    analytic_status: str
    # True when the row was written while the analytic was in shadow. This is
    # the flag that picks the half, so the card says where the hit was recorded
    # without reading the status as a fact about the hit.
    recorded_in_shadow: bool = False
    tier: str
    entity_kind: str
    entity_key: str
    born_at: str | None
    first_seen_at: str | None = None
    occurrences: int = 1
    summary: str | None
    state: str
    missing: list[str]
    receipts: ReceiptsOut | None
    read: bool | None
    lead_id: int | None
    lead_status: str | None
    # The end state of the lead that holds the hit, in the words of the lead
    # list: "Closed. The lead hunt found no threat." Null for an open lead.
    # The card printed the raw status, "was dismissed" and "was promoted",
    # beside a list that said something else (study 2026-11-22, D6).
    lead_label: str | None = None
    document_count: int
    # Whether ``analytic_id`` is an analytic the catalog lists. A hit whose
    # analytic was renamed or removed stays on the surface, so the card has to
    # know that the title opens no drawer.
    analytic_exists: bool = False
    # The document ids the hit cites: the column, then the evidence. A live
    # hit carries no receipts, so "Show evidence" read "No evidence." over a
    # row that counted three documents.
    document_ids: list[str] = []
    # Why the hit formed no lead, in the rule's numbers. Null on a hit a lead
    # holds. The card said "formed no lead and joined none" and gave no cause.
    no_lead_reason: str | None = None
    # Migration 0062. An analyst marked the hit benign: the reason, the hand
    # and the time. Null on a hit nobody marked.
    dismissed_reason: str | None = None
    dismissed_by: str | None = None
    dismissed_at: str | None = None
    # The note of the mark. The grid-gap review writes the gap and its hours
    # here, beside the reason ``grid_gap``.
    dismissed_note: str | None = None
    # The reason soc-ai moved the analytic from live to shadow, while that
    # hold lasts. A hit recorded live stays under Live and counts toward a
    # lead, and the card says why its analytic now reads shadow (R3-D11).
    analytic_held_by_system: str | None = None
    # The machine the entity belongs to: the key the Hosts page uses, and the
    # name it shows. Null for an entity on no machine record. The read mark
    # of a shadow hit is keyed on the machine: the same analytic and the same
    # value on another address of the machine is a repeat of the same hit.
    machine_key: str | None = None
    machine_name: str | None = None


class AnalyticHitCountsOut(BaseModel):
    """The four filter chips, counted over the window rather than over the page.

    A page of fifty rows on a night of three hundred must not report the page
    as the night. The shadow band learned this once already.
    """

    all: int = 0
    unread: int = 0
    live: int = 0
    shadow: int = 0


class AnalyticHitWindowOut(BaseModel):
    """The two parts of the hit list, each with its own window.

    The list holds the hits of the last ``days`` days, and every unread shadow
    hit at any age. The block labelled the sum "last 7 days", and on production
    39 of 249 hits were from those days (review 2026-11-12, F3). A count obeys
    the window on its label, or it states its own window. So the two parts are
    counted apart:

    - ``in_window``: hits that an analytic saw in the last ``days`` days, live
      and shadow, read and unread.
    - ``older_unread``: unread shadow hits that no analytic saw in those days.

    Their sum is ``counts.all``. Neither follows the filter or the page.

    ``since`` and ``until`` state the window the counts read. ``until`` is
    null when the window ends now. A caller that sends ``since`` sets the
    window of the page, and ``days`` is then the span in whole days, at
    least 1 (lab round 2026-11-22, WI1).
    """

    days: int = 7
    in_window: int = 0
    older_unread: int = 0
    since: str | None = None
    until: str | None = None
    # The three numbers of the block, by the rule of every surface
    # (lab round 2026-11-22, WI2). ``in_window`` is ``new`` plus
    # ``seen_again``. ``unread_any_age`` is ``counts.unread``.
    unit: str = HIT_COUNT_UNIT
    new: int = 0
    seen_again: int = 0
    unread_any_age: int = 0


class AnalyticHitGroupOut(BaseModel):
    """The hits of one analytic under the filter, counted over the whole list.

    On production 233 unread hits came from 3 analytics, and each card
    repeated the two decisions on its analytic (review 2026-11-12, F2). The
    block now renders one header for each analytic from this row: the count,
    the machines, and the decisions once.

    ``machines`` counts the machines that the host hits name. Two addresses of
    one machine are one machine. An address that no machine holds counts as
    one. ``accounts`` counts the user accounts that the hits name.
    """

    analytic_id: str
    analytic_title: str
    # The status of the analytic now, by the rule of :func:`_hit_row`.
    analytic_status: str
    tier: str
    analytic_exists: bool = True
    hits: int = 0
    unread: int = 0
    machines: int = 0
    accounts: int = 0
    newest_at: str | None = None
    # The hits of the group under the filter that are new in the window of
    # the list, and the ones seen again in it. ``unread`` is at any age.
    new: int = 0
    seen_again: int = 0
    # The reason soc-ai moved the analytic from live to shadow, while that
    # hold lasts. None on any other analytic. The header of the group states
    # it beside the shadow badge.
    held_by_system: str | None = None


class AnalyticHitsOut(BaseModel):
    hits: list[AnalyticHitOut]
    counts: AnalyticHitCountsOut
    window: AnalyticHitWindowOut = AnalyticHitWindowOut()
    groups: list[AnalyticHitGroupOut] = []


def _iso(value: Any) -> str | None:
    return None if value is None else value.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z")


def _row(
    spec_id: str,
    spec: HuntSpec,
    cat: Catalog,
    ledger: Ledger,
    pinned: list[str] | None = None,
    held_by_system: str | None = None,
    daily_limit: DailyLimitOut | None = None,
    system_move: Any | None = None,
) -> AnalyticRowOut:
    tier, status = cat.status_of(spec_id)
    return AnalyticRowOut(
        id=spec_id,
        title=spec.title,
        level=spec.level,
        evaluator=spec.evaluator,
        scope_kind=str(spec.scope_kind),
        tier=tier,
        status=status,
        no_benign_baseline=bool(spec.no_benign_baseline),
        observations_7d=ledger.observations,
        leads_7d=ledger.leads,
        hunted_7d=ledger.hunted,
        dismissed_7d=sum(ledger.dismissed.values()),
        shadow_hits_7d=ledger.shadow_hits,
        unread_shadow_hits=ledger.unread_shadow_hits,
        pinned=list(pinned or []),
        # A hold is a fact about the shadow status. Read on any other status
        # it would be a stale sentence.
        held_by_system=held_by_system if status == "shadow" else None,
        daily_limit=daily_limit,
        system_move_at=_iso(system_move.at) if system_move is not None else None,
        system_move_why=hold_words(system_move.why) if system_move is not None else None,
        hit_counts=HitCountsOut(
            since=_iso(ledger.since) or "",
            new=ledger.observations,
            seen_again=ledger.seen_again,
            unread_any_age=ledger.unread_shadow_hits,
        ),
    )


# The days the largest daily count of the Approve control reads.
_LIMIT_DAYS = 7


async def _daily_limits(
    db: AsyncSession, specs: Mapping[str, HuntSpec], *, now: datetime, settle: timedelta
) -> dict[str, DailyLimitOut]:
    """The daily hit limit of each analytic whose file declares one, with its counts.

    The counts read the rule of :func:`soc_ai.hunting.self_heal.count_hits`:
    an observation the analytic wrote or refreshed in a window of 24 hours,
    less a hit whose event window lies inside a grid gap. A shadow row counts
    too. The hold counts live rows only, and after an approval each refreshed
    row is live, so the count states what the hold reads after the press.

    A refresh moves ``born_at`` to the newest sighting. An older window then
    holds only the rows the analytic did not refresh after it, and the
    largest daily count is a lower bound for those days. Two queries and the
    read of the limits, for any number of analytics.
    """
    budgeted = {
        spec_id: spec.fire_budget_per_day
        for spec_id, spec in specs.items()
        if spec.fire_budget_per_day is not None
    }
    if not budgeted:
        return {}
    end = now.astimezone(UTC).replace(tzinfo=None) if now.tzinfo else now
    start = end - timedelta(days=_LIMIT_DAYS)
    # The hits of a window describe events up to a day or so older than the
    # write, so the gaps are read three days further back, as the hold does.
    gap_rows = await gap_store.overlapping(db, since=start - timedelta(days=3), until=end)
    gaps = gap_store.windows_of(gap_rows, settle=settle, now=end)
    rows = (
        await db.execute(
            select(
                EntityObservation.spec_id,
                EntityObservation.born_at,
                EntityObservation.observed_at,
                EntityObservation.evidence_json,
            ).where(
                EntityObservation.spec_id.in_(list(budgeted)),
                EntityObservation.born_at >= start,
                EntityObservation.born_at <= end,
            )
        )
    ).all()
    days: dict[str, list[int]] = {spec_id: [0] * _LIMIT_DAYS for spec_id in budgeted}
    for spec_id, born, observed_at, evidence in rows:
        if gaps:
            span = event_window(observed_at, evidence)
            if span is not None and any(w.holds_span(*span) for w in gaps):
                continue
        day = min(_LIMIT_DAYS - 1, max(0, int((end - born).total_seconds() // 86400)))
        days[str(spec_id)][day] += 1
    raised = await analytics_store.analyst_limits(db, list(budgeted))
    out: dict[str, DailyLimitOut] = {}
    for spec_id, file_limit in budgeted.items():
        mine = raised.get(spec_id)
        own = mine is not None and mine.value > file_limit
        out[spec_id] = DailyLimitOut(
            limit=analytics_store.daily_limit_in_force(file_limit, mine),
            file_limit=file_limit,
            set_by=mine.by if own and mine is not None else None,
            set_at=_iso(mine.at) if own and mine is not None else None,
            count_24h=days[spec_id][0],
            largest_day_7d=max(days[spec_id]),
        )
    return out


def _spec_text(analytic_id: str, state: Any) -> str:
    """The YAML of one analytic, from the row for a local one and the file otherwise.

    Raises ``OSError`` if the shipped file is gone. The catalog is loaded from
    the same directory, so this happens only when a deployment lists a file it
    no longer ships. The caller answers 404 and names the file.
    """
    if state is not None and state.spec_text:
        return str(state.spec_text)
    return (CATALOG_DIR / f"{analytic_id}.yaml").read_text()


async def _ledgers_for(
    db: AsyncSession, analytic_ids: list[str], *, since: datetime, now: datetime
) -> dict[str, Ledger]:
    """A ledger per analytic, in one call if the store has a bulk reader.

    The list page reads one ledger per analytic, and each one is four queries.
    Twenty analytics is eighty round trips on every poll. Imported lazily and
    used only if present, so this route works either side of the bulk reader
    landing.
    """
    from soc_ai.hunting import ledger as ledger_module  # noqa: PLC0415 - lazy

    bulk = getattr(ledger_module, "analytic_ledgers", None)
    if bulk is not None:
        try:
            got = await bulk(db, analytic_ids, since=since, now=now)
        except Exception:
            # A read path. A bulk reader that does not answer falls back to the
            # per-analytic one rather than emptying the Analytics tab.
            _LOGGER.warning("bulk ledger read failed; falling back", exc_info=True)
        else:
            return {
                spec_id: got.get(spec_id) or Ledger(analytic_id=spec_id, since=since)
                for spec_id in analytic_ids
            }
    return {
        spec_id: await analytic_ledger(db, spec_id, since=since, now=now)
        for spec_id in analytic_ids
    }


@router.get("/analytics", response_model=AnalyticsListOut)
async def list_analytics(
    request: Request,
    since: StoreTime | None = Query(default=None),
    until: StoreTime | None = Query(default=None),
) -> AnalyticsListOut:
    """Every analytic the app lists, with its tier, its status and a week of outcomes.

    ``since`` and ``until`` set the window of the outcomes by the time of
    each hit (bulk plan, decision 45). The default is the last 7 days.
    Refusal: 422 ``bad_window``.
    """
    start, end = check_window(since, until)
    now = end.replace(tzinfo=UTC) if end is not None else datetime.now(UTC)
    async with request.app.state.db_sessionmaker() as db:
        cat = await effective_catalog(db)
        ledgers = await _ledgers_for(
            db,
            list(cat.listed),
            since=start.replace(tzinfo=UTC)
            if start is not None
            else now - timedelta(days=_LEDGER_DAYS_LIST),
            now=now,
        )
        pinned = await analytics_store.pinned_analytics(db)
        holds = await analytics_store.system_holds(db)
        limits = await _daily_limits(
            db, cat.listed, now=now, settle=gap_store.settle_of(request.app.state.settings)
        )
        moves = await analytics_store.latest_system_demotion(db, list(cat.listed))
    rows = [
        _row(
            spec_id,
            spec,
            cat,
            ledgers[spec_id],
            pinned.get(spec_id),
            hold_words(holds[spec_id].why) if spec_id in holds else None,
            limits.get(spec_id),
            moves.get(spec_id),
        )
        for spec_id, spec in cat.listed.items()
    ]
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.status] = counts.get(row.status, 0) + 1
    return AnalyticsListOut(analytics=rows, counts=counts)


@router.get("/analytics/{analytic_id}", response_model=AnalyticDetailOut)
async def get_analytic(request: Request, analytic_id: str) -> AnalyticDetailOut:
    """One analytic with its ledger, its version history and its recent observations."""
    now = datetime.now(UTC)
    async with request.app.state.db_sessionmaker() as db:
        cat = await effective_catalog(db)
        spec = cat.listed.get(analytic_id)
        if spec is None:
            raise _not_found(analytic_id)
        ledger = await analytic_ledger(
            db, analytic_id, since=now - timedelta(days=_LEDGER_DAYS_DETAIL), now=now
        )
        versions = await analytics_store.versions(db, analytic_id)
        states = await analytics_store.states(db)
        since = now - timedelta(days=_LEDGER_DAYS_DETAIL)
        recent_rows = (
            await db.scalars(
                select(EntityObservation)
                .where(
                    EntityObservation.spec_id == analytic_id,
                    # The ledger's window and rule, so the per-entity counts
                    # add up to the ledger's count of new hits.
                    EntityObservation.source.in_(_HIT_SOURCES),
                    new_in_window(since.replace(tzinfo=None)),
                )
                .order_by(EntityObservation.born_at.desc())
                .limit(_MAX_RECENT_OBSERVATIONS)
            )
        ).all()
        last_run_at = await _last_run_at(db, analytic_id, evaluator=spec.evaluator)
        shadow_since = (
            _shadow_since(versions) if cat.status_of(analytic_id)[1] == "shadow" else None
        )
        shadow_record = (
            await _shadow_record(db, analytic_id, evaluator=spec.evaluator, since=shadow_since)
            if shadow_since is not None
            else None
        )
        gap_hold = await _gap_hold(request, db, analytic_id, versions=versions, now=now)
        limits = await _daily_limits(
            db,
            {analytic_id: spec},
            now=now,
            settle=gap_store.settle_of(request.app.state.settings),
        )
    state = states.get(analytic_id)
    by_entity: dict[str, dict[str, Any]] = {}
    for observation in recent_rows:
        entry = by_entity.setdefault(
            observation.entity_key,
            {"entity": observation.entity_key, "count": 0, "lead_id": None, "last": None},
        )
        # Observations, the unit the ledger counts. Occurrences counted the
        # repeat sightings inside each observation, so the drawer read
        # "OBSERVATIONS 5" beside "seen 7 times" for one entity.
        entry["count"] += 1
        entry["lead_id"] = entry["lead_id"] or observation.lead_id
        entry["last"] = entry["last"] or _iso(observation.born_at)
    try:
        spec_text = _spec_text(analytic_id, state)
    except OSError as exc:
        raise api_error(
            404,
            "spec_file_missing",
            f"The catalog lists '{analytic_id}' and this deployment does not ship its file. "
            "Reinstall the app or retire the analytic.",
        ) from exc
    # The newest row is the hold when a system demotion is the last word on
    # the analytic. An approval or a retirement after it ends the hold.
    newest = versions[-1] if versions else None
    held = (
        hold_words(newest.why)
        if newest is not None and analytics_store.is_system_demotion(newest)
        else None
    )
    return AnalyticDetailOut(
        **_row(
            analytic_id,
            spec,
            cat,
            ledger,
            # The first version row is the draft's. A later row never carries pins.
            analytics_store.pins_of(versions[0]) if versions else None,
            held,
            limits.get(analytic_id),
            next((v for v in reversed(versions) if analytics_store.is_system_demotion(v)), None),
        ).model_dump(),
        description=spec.description,
        spec_text=spec_text,
        reason=state.reason if state is not None else None,
        ledger=ledger.as_dict(),
        versions=[
            AnalyticVersionOut(
                from_status=version.from_status,
                to_status=version.to_status,
                who=version.who,
                at=_iso(version.at) or "",
                why=_version_why(version.why),
                # Receipts are a list, alone or beside a daily limit. The
                # first row of a drafted analytic carries its generalization
                # pins as a mapping, and those are no receipts.
                has_receipts=bool(analytics_store.receipts_of(version)),
                system=analytics_store.is_system_actor(version.who),
                evidence=analytics_store.evidence_of(version),
                daily_limit=analytics_store.daily_limit_of(version),
            )
            for version in versions
        ],
        recent=list(by_entity.values())[:_MAX_RECENT_ENTITIES],
        last_run_at=_iso(last_run_at),
        runner_enabled=_runner_enabled(request.app.state.settings, evaluator=spec.evaluator),
        sweep_interval_minutes=_runner_interval(
            request.app.state.settings, evaluator=spec.evaluator
        ),
        shadow_since=_iso(shadow_since),
        shadow_ends_at=_iso(shadow_since + timedelta(days=SHADOW_WEEK_DAYS))
        if shadow_since is not None
        else None,
        shadow_sweeps=shadow_record[0] if shadow_record is not None else None,
        shadow_hits=shadow_record[1] if shadow_record is not None else None,
        gap_hold=gap_hold,
    )


async def _gap_hold(
    request: Request, db: AsyncSession, analytic_id: str, *, versions: Any, now: datetime
) -> GridGapHoldOut | None:
    """The grid-gap line of a hold, when soc-ai holds the analytic and a gap wrote some hits."""
    from soc_ai.hunting import gap_recovery  # noqa: PLC0415 - lazy
    from soc_ai.store import grid_gaps as gap_store  # noqa: PLC0415 - lazy

    newest = versions[-1] if versions else None
    if newest is None or not analytics_store.is_system_demotion(newest):
        return None
    holds = await gap_recovery.gap_holds(
        db,
        settle=gap_store.settle_of(request.app.state.settings),
        now=now,
        analytic_id=analytic_id,
    )
    return gap_hold_out(holds[0]) if holds else None


# The shadow week: an analyst approves a shadow analytic to live after it.
SHADOW_WEEK_DAYS = 7


def _shadow_since(versions: Any) -> datetime | None:
    """When the current shadow began: the newest version row that moved to shadow."""
    for version in reversed(list(versions)):
        if version.to_status == "shadow":
            at: datetime | None = version.at
            return at
    return None


async def _shadow_record(
    db: AsyncSession, analytic_id: str, *, evaluator: str, since: datetime
) -> tuple[int, int]:
    """(sweeps, hits) of one analytic since its shadow began."""
    naive = since.replace(tzinfo=None) if since.tzinfo is not None else since
    if evaluator in PRIOR_SWEEP_EVALUATORS:
        sweeps = await db.scalar(
            select(func.count())
            .select_from(PriorSpecRun)
            .where(PriorSpecRun.spec_id == analytic_id, PriorSpecRun.created_at >= naive)
        )
    else:
        sweeps = await db.scalar(
            select(func.count())
            .select_from(HuntSpecSweep)
            .where(HuntSpecSweep.spec_id == analytic_id, HuntSpecSweep.created_at >= naive)
        )
    # The new hits since the shadow began, by the rule of every surface.
    hits = await db.scalar(
        select(func.count())
        .select_from(EntityObservation)
        .where(
            EntityObservation.spec_id == analytic_id,
            EntityObservation.source.in_(_HIT_SOURCES),
            EntityObservation.shadow.is_(True),
            new_in_window(naive),
        )
    )
    return int(sweeps or 0), int(hits or 0)


# The stored key of a drafted analytic's first version row
# (soc_ai.store.analytics.drafted_from). The ordinal in it counts from 0.
_DRAFTED_FROM_RE = re.compile(r"^drafted from hunt (?P<hunt>\S+) finding (?P<ordinal>\d+)$")


def _version_why(why: str | None) -> str | None:
    """The reason on a version row, in the words the hunt page uses.

    The stored key counts findings from 0, and the hunt page numbers them
    from F1. The version note read "finding 1" for the second finding on
    the page. The key stays as stored: the draft route looks it up.
    """
    m = _DRAFTED_FROM_RE.match(why or "")
    if m is None:
        return hold_words(why)
    return f"Drafted from finding F{int(m.group('ordinal')) + 1} of hunt {m.group('hunt')}."


async def _last_run_at(db: AsyncSession, analytic_id: str, *, evaluator: str) -> datetime | None:
    """The newest trail row of the loop that runs this analytic. None if it never ran."""
    if evaluator in PRIOR_SWEEP_EVALUATORS:
        newest: datetime | None = await db.scalar(
            select(func.max(PriorSpecRun.created_at)).where(PriorSpecRun.spec_id == analytic_id)
        )
        return newest
    swept: datetime | None = await db.scalar(
        select(func.max(HuntSpecSweep.created_at)).where(HuntSpecSweep.spec_id == analytic_id)
    )
    return swept


def _runner_enabled(settings: Any, *, evaluator: str) -> bool:
    """The setting of the loop that runs this analytic."""
    if evaluator in PRIOR_SWEEP_EVALUATORS:
        return bool(getattr(settings, "hunting_prior_sweep_enabled", True))
    return bool(getattr(settings, "hunt_spec_sweeps_enabled", False))


def _runner_interval(settings: Any, *, evaluator: str) -> int | None:
    """How often the loop that runs this analytic runs, in minutes."""
    name = (
        "hunting_prior_sweep_interval_minutes"
        if evaluator in PRIOR_SWEEP_EVALUATORS
        else "hunt_spec_sweep_interval_minutes"
    )
    value = getattr(settings, name, None)
    return int(value) if isinstance(value, int) and not isinstance(value, bool) else None


@router.post("/analytics", status_code=201, response_model=AnalyticRowOut)
async def create_analytic(request: Request, body: AnalyticCreateIn) -> AnalyticRowOut:
    """Store one local analytic as a candidate. It runs only once it is in shadow."""
    by = await identify_caller(request)
    now = datetime.now(UTC)
    async with request.app.state.db_sessionmaker() as db:
        try:
            state = await analytics_store.create_local(db, spec_text=body.spec_text, by=by)
        except (ValueError, yaml.YAMLError) as exc:
            # The store converts most parse failures to ValueError. A YAML
            # error from the loader itself is the same class of mistake and
            # reached the analyst as a 500 with an empty body.
            raise api_error(422, "bad_spec", str(exc)) from exc
        cat = await effective_catalog(db)
        ledger = await analytic_ledger(
            db, state.analytic_id, since=now - timedelta(days=_LEDGER_DAYS_LIST), now=now
        )
    return _row(state.analytic_id, cat.listed[state.analytic_id], cat, ledger)


@router.post("/analytics/{analytic_id}/status", response_model=AnalyticRowOut)
async def set_analytic_status(
    request: Request,
    analytic_id: str,
    body: AnalyticStatusIn,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> AnalyticRowOut:
    """Move one analytic to a new status.

    A retirement needs a reason: the sharpening loop reads it later, and a
    retirement with no reason is an analytic that disappeared. A shipped
    analytic that is still live can only be retired, because its file on disk
    is the analytic and an in-place local edit would make the repository and
    the database disagree about what ran. Once retired it comes back through
    shadow, where the sweep dry-runs it again, and never through candidate.
    """
    by = await identify_caller(request)
    now = datetime.now(UTC)
    if body.to not in analytics_store.STATUSES:
        raise api_error(
            422,
            "unknown_status",
            f"'{body.to}' is not an analytic status. "
            f"Use one of: {', '.join(analytics_store.STATUSES)}.",
        )
    if body.to == "retired" and not (body.why or "").strip():
        raise api_error(
            422,
            "reason_required",
            "A retirement needs a reason. Type why you retire this analytic.",
        )
    if body.daily_limit is not None and body.to != "live":
        raise api_error(
            422,
            "daily_limit_needs_approval",
            "A daily hit limit is set with an approval to live. Select Approve to set it.",
        )
    if not reason_is_readable(body.why):
        unreadable = api_error(
            422,
            "reason_unreadable",
            "Type the reason in words. The reason needs a word of 3 or more letters.",
        )
    else:
        unreadable = None
    async with request.app.state.db_sessionmaker() as db:
        # ``seed``: a shipped analytic that ships in shadow reads shadow before
        # its row exists, and an approval moves a row. The sweeps write it, and
        # this route writes it too, so an approval never waits on a sweep.
        cat = await effective_catalog(db, seed=True)
        if analytic_id not in cat.listed:
            raise _not_found(analytic_id)
        tier, status = cat.status_of(analytic_id)
        # A move the table refuses names its own reason first. A reason
        # matters on a move that happens.
        if unreadable is not None and body.to in analytics_store.allowed_transitions(tier, status):
            raise unreadable
        if body.daily_limit is not None and body.to in analytics_store.allowed_transitions(
            tier, status
        ):
            _check_daily_limit(body.daily_limit, cat.listed[analytic_id])
        try:
            if tier == "shipped" and status == "live":
                if body.to != "retired":
                    raise ValueError("a shipped analytic can only be retired")
                await analytics_store.retire_shipped(
                    db,
                    analytic_id,
                    shipped_text=_spec_text(analytic_id, None),
                    by=by,
                    why=body.why or "",
                )
            else:
                receipts = None
                if body.to == "live":
                    # An empty list is stored as nothing. A shadow analytic
                    # that never fired can still go live, and the version row
                    # must not claim receipts it does not hold.
                    receipts = await _receipts_for_approval(db, analytic_id) or None
                await analytics_store.transition(
                    db,
                    analytic_id,
                    to_status=body.to,
                    by=by,
                    why=body.why,
                    receipts=receipts,
                    daily_limit=body.daily_limit,
                )
        except analytics_store.SystemActorRefused as exc:
            # A person whose user name reads as a system hand. The list of
            # allowed targets would tell them the move is allowed.
            raise api_error(
                422,
                "system_actor_refused",
                f"The name '{by}' is a system name. A system name cannot approve or retire "
                "an analytic. Sign in with an analyst account.",
            ) from exc
        except ValueError as exc:
            allowed = sorted(analytics_store.allowed_transitions(tier, status))
            targets = ", ".join(allowed) if allowed else "no other status"
            raise api_error(
                422,
                "transition_not_allowed",
                f"An analytic at status '{status}' can move to: {targets}.",
            ) from exc
        except LookupError as exc:
            raise _not_found(analytic_id) from exc
        cat = await effective_catalog(db)
        if body.to == "shadow" and analytic_id in cat.specs:
            # The hourly sweep looks back 24 h. An analytic that enters shadow
            # runs once over the dry-run window now, so its first hit does not
            # wait for a document that may never come inside 24 h.
            await _first_shadow_run(
                db, cat.specs[analytic_id], elastic=elastic, settings=settings, now=now
            )
        ledger = await analytic_ledger(
            db, analytic_id, since=now - timedelta(days=_LEDGER_DAYS_LIST), now=now
        )
    return _row(analytic_id, cat.listed[analytic_id], cat, ledger)


def _check_daily_limit(limit: int, spec: HuntSpec) -> None:
    """Refuse a daily limit that the file does not allow. The analyst raises it, never lowers it.

    The hold of the daily hit limit is a rule soc-ai applies with no analyst.
    A limit under the limit of the file would make the rule stricter than its
    author set it, and an analytic with no limit in its file has no hold to
    raise.
    """
    file_limit = spec.fire_budget_per_day
    if file_limit is None:
        raise api_error(
            422,
            "daily_limit_not_declared",
            "The definition of this analytic declares no daily hit limit. "
            "soc-ai does not move this analytic to shadow for its count.",
        )
    if limit < file_limit:
        raise api_error(
            422,
            "daily_limit_below_file",
            f"The definition of the analytic sets a daily hit limit of {file_limit}. "
            f"Type {file_limit} or more.",
        )


async def _first_shadow_run(
    db: AsyncSession, spec: Any, *, elastic: Any, settings: Any, now: datetime
) -> None:
    """One sweep of a new shadow analytic over the dry-run window. Never fails the caller."""
    from soc_ai.hunting.receipts import DRY_RUN_WINDOW_DAYS  # noqa: PLC0415 - lazy
    from soc_ai.hunting.sweep import sweep_spec  # noqa: PLC0415 - lazy

    try:
        await sweep_spec(
            spec,
            elastic=elastic,
            settings=settings,
            session=db,
            since=f"now-{DRY_RUN_WINDOW_DAYS}d",
            until="now",
            now=now.replace(tzinfo=None),
            record=True,
            backfill=False,
            include_synth=False,
            shadow_ids=frozenset({spec.id}),
        )
        await db.commit()
    except Exception:
        _LOGGER.exception("first shadow run failed for %s", spec.id)


async def _receipts_for_approval(db: AsyncSession, analytic_id: str) -> list[dict[str, Any]]:
    """The receipts of this analytic's shadow hits, attached to the approval.

    An approval to live is a decision, and the version row has to hold the
    evidence it was taken on. Read later, "who approved this and why" is only
    answerable with the receipts they read.
    """
    rows = (
        await db.scalars(
            select(EntityObservation)
            .where(
                EntityObservation.spec_id == analytic_id,
                EntityObservation.shadow.is_(True),
            )
            .order_by(EntityObservation.born_at.desc())
            .limit(_MAX_APPROVAL_RECEIPTS)
        )
    ).all()
    out: list[dict[str, Any]] = []
    for observation in rows:
        evidence = observation.evidence_json if isinstance(observation.evidence_json, dict) else {}
        if isinstance(evidence.get("receipts"), dict):
            out.append(
                {
                    "entity": observation.entity_key,
                    "born_at": _iso(observation.born_at),
                    **evidence["receipts"],
                }
            )
    return out


def _retired_analytics(cat: Catalog) -> list[str]:
    """Analytics an analyst rejected. Their hits leave every hits surface.

    Retirement is the one status that hides a hit. The analyst said the
    analytic is wrong, so what it found is not work.

    An approval hides nothing. The hit is the evidence the approval rests on,
    and it stays a shadow hit, with its read state, until the sweep refreshes
    it as a live observation. Hiding on approval as well took the card off
    every hits surface for the life of the row: too shadow for the live half
    and gone from the shadow half.

    A hit whose analytic the catalog does not know at all stays visible, so a
    renamed or removed analytic cannot hide its hits.
    """
    return [sid for sid, (_tier, status) in cat.tiers.items() if status == "retired"] or [""]


def unread_shadow_hits_where(cat: Catalog) -> tuple[Any, ...]:
    """What makes an unread shadow hit. Every surface that shows one reads this.

    Five surfaces count the same rows: the hits filter, the Needs-you strip,
    the sidebar badge, the Dashboard card and the bell. The bell wrote its own
    query, so it counted a hit from a retired analytic that the page hid, sent
    the analyst to a block that did not hold it, and stayed at one while the
    page read zero. One clause is what keeps them from disagreeing.
    """
    return (
        *shadow_hits_where(cat),
        EntityObservation.read_at.is_(None),
    )


def shadow_hits_where(cat: Catalog) -> tuple[Any, ...]:
    """What makes a shadow hit, read or unread.

    The source is part of it. The Needs-you count read every shadow row and
    the hits list read the hit sources only, so a row the count held could be
    missing from the list it sent the analyst to.
    """
    return (
        EntityObservation.source.in_(_HIT_SOURCES),
        EntityObservation.shadow.is_(True),
        EntityObservation.spec_id.not_in(_retired_analytics(cat)),
    )


def _evidence_of(observation: EntityObservation) -> dict[str, Any]:
    return observation.evidence_json if isinstance(observation.evidence_json, dict) else {}


def _receipts_of(observation: EntityObservation) -> ReceiptsOut | None:
    """The receipts packet of one hit, or ``None`` when the sweep wrote none."""
    packet = _evidence_of(observation).get("receipts")
    return ReceiptsOut.model_validate(packet) if isinstance(packet, dict) else None


def _hit_state(
    observation: EntityObservation, receipts: ReceiptsOut | None
) -> tuple[str, list[str]]:
    """The state of one hit, and what the receipts are missing.

    The receipts are the proof a shadow analytic works, so the rule applies to
    a shadow hit only. A live analytic was approved on its receipts already.
    The sweep writes no packet for it, and reading the absent packet as
    ``could_not_run`` would mark every live hit broken.
    """
    if not observation.shadow:
        return "hit", []
    complete = bool(receipts and receipts.complete)
    return ("hit" if complete else "could_not_run"), list(
        receipts.missing if receipts else ["receipts"]
    )


def _document_count(observation: EntityObservation) -> int:
    """How many documents the hit cites. The card prints this number."""
    evidence = _evidence_of(observation)
    ids = evidence.get("sample_ids") or evidence.get("citations") or []
    return len(ids) if isinstance(ids, list) else 0


def _hit_document_ids(observation: EntityObservation) -> list[str]:
    """The documents a hit cites, deduplicated, at most ten: the column first."""
    evidence = _evidence_of(observation)
    ids: list[str] = [str(i) for i in (observation.document_ids or []) if i]
    for key in ("anchor_id", "alert_id"):
        if isinstance(evidence.get(key), str):
            ids.append(evidence[key])
    for key in ("sample_ids", "citations"):
        value = evidence.get(key)
        if isinstance(value, list):
            ids.extend(str(i) for i in value if isinstance(i, str) and i)
    return list(dict.fromkeys(ids))[:10]


@router.get("/hunts/shadow-hits", response_model=ShadowHitsOut)
async def list_shadow_hits(
    request: Request,
    limit: StoreInt = 50,
    since: StoreTime | None = Query(default=None),
    until: StoreTime | None = Query(default=None),
) -> ShadowHitsOut:
    """Shadow hits, unread first and then newest first.

    A hit without complete receipts reads ``could_not_run`` and names the
    missing part. It is still listed: the analyst must be able to see that an
    analytic fired and could not prove it.

    ``since`` and ``until`` keep the hits born in the window (bulk plan,
    decision 45). ``unread`` still counts every unread hit: the bell and the
    sidebar state that number. Refusal: 422 ``bad_window``.
    """
    start, end = check_window(since, until)
    window: list[Any] = []
    if start is not None:
        window.append(EntityObservation.born_at >= start)
    if end is not None:
        window.append(EntityObservation.born_at <= end)
    async with request.app.state.db_sessionmaker() as db:
        cat = await effective_catalog(db)
        rows = (
            await db.scalars(
                select(EntityObservation)
                .where(*shadow_hits_where(cat), *window)
                .order_by(
                    EntityObservation.read_at.is_not(None),
                    EntityObservation.born_at.desc(),
                )
                .limit(max(1, min(int(limit), _MAX_SHADOW_HITS)))
            )
        ).all()
        # Counted over the whole table, not over this page. The band, the bell
        # and the sidebar all render this number, and a count of the first 50
        # rows says "3 shadow hits need your read" on a night that has 60.
        unread = await _count_hits(db, *unread_shadow_hits_where(cat))
        machines = await machines_of(db, [r.entity_key for r in rows if r.entity_kind == "host"])
    hits: list[ShadowHitOut] = []
    for observation in rows:
        receipts = _receipts_of(observation)
        state, missing = _hit_state(observation, receipts)
        spec = cat.listed.get(observation.spec_id)
        machine = (
            machines.get(observation.entity_key) if observation.entity_kind == "host" else None
        )
        hits.append(
            ShadowHitOut(
                id=observation.id,
                analytic_id=observation.spec_id,
                analytic_title=spec.title if spec else observation.spec_id,
                entity_kind=observation.entity_kind,
                entity_key=observation.entity_key,
                born_at=_iso(observation.born_at),
                first_seen_at=_iso(observation.first_seen_at),
                occurrences=int(observation.occurrences or 1),
                summary=reword_legacy_summary(
                    observation.summary,
                    observed_at=observation.observed_at,
                    source=observation.source,
                ),
                state=state,
                missing=missing,
                receipts=receipts,
                read=observation.read_at is not None,
                lead_id=observation.lead_id,
                machine_key=machine.key if machine else None,
                machine_name=machine.name if machine else None,
            )
        )
    return ShadowHitsOut(hits=hits, unread=unread)


@router.post("/hunts/shadow-hits/{obs_id}/read")
async def mark_shadow_hit_read(request: Request, obs_id: StoreInt) -> dict[str, bool]:
    """Mark one shadow hit read. Opening the receipts is what reads it."""
    async with request.app.state.db_sessionmaker() as db:
        row = await db.get(EntityObservation, obs_id)
        if row is None or not row.shadow:
            raise api_error(
                404,
                "shadow_hit_not_found",
                f"No shadow hit has the id {obs_id}. "
                "The shadow band on the Hunts page lists every shadow hit.",
            )
        if row.read_at is None:
            # The same hit on the other addresses of the machine is read too.
            await read_hit(db, row, at=datetime.now(UTC).replace(tzinfo=None))
    return {"ok": True}


# The session id of the audit record a bulk read writes. The record names no
# investigation, so it gets a fixed id the audit search can find.
_READ_ALL_SESSION = "shadow-hits"


class ShadowHitsReadAllIn(BaseModel):
    # An ISO-8601 moment. A string, so a bad value gets a hint that names the
    # form, and a number is not taken as seconds since 1970.
    before: str
    # How many unread hits the analyst was shown in the confirm step. When
    # set, the route marks nothing and answers 409 if the write would mark
    # more. A sweep stamps ``born_at`` before it commits, so a hit born before
    # the mark can land after the count was read.
    expected: int | None = Field(default=None, ge=0)


class ShadowHitsReadAllOut(BaseModel):
    read: int


def _read_all_mark(raw: str) -> datetime:
    """The moment of a bulk read, as the naive UTC the store holds."""
    try:
        mark = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        mark = None
    if mark is None:
        raise api_error(
            422,
            "bad_before",
            "Send 'before' as an ISO-8601 time, such as 2026-10-14T09:30:00Z. "
            "The console sends the time it loaded the count.",
        )
    # A time before 1970 or past the calendar in UTC overflowed when the
    # route made it UTC, and the bell answered 500 (review 2026-12-12, round 2).
    if not time_in_range(mark):
        raise api_error(422, "bad_before", f"'before' is out of range. {TIME_HINT}")
    if mark.tzinfo is not None:
        mark = mark.astimezone(UTC).replace(tzinfo=None)
    return mark


async def _mark_shadow_hits_read(
    request: Request,
    *,
    before: str,
    expected: int | None,
    analytic_id: str | None = None,
) -> ShadowHitsReadAllOut:
    """Mark unread shadow hits born up to ``before`` as read, in one write.

    With ``analytic_id`` the write takes the hits of that analytic only. The
    rows are the ones :func:`unread_shadow_hits_where` names, the rows the
    needs-you count holds, so a hit of a retired analytic is not touched.

    The read is committed first. The audit record follows, and a failed audit
    write does not undo the read, the rule the dossier writes follow.
    """
    mark = _read_all_mark(before)
    now = datetime.now(UTC).replace(tzinfo=None)
    scope: tuple[Any, ...] = ()
    if analytic_id is not None:
        scope = (EntityObservation.spec_id == analytic_id,)
    async with request.app.state.db_sessionmaker() as db:
        cat = await effective_catalog(db)
        result = await db.execute(
            update(EntityObservation)
            .where(*unread_shadow_hits_where(cat), *scope, EntityObservation.born_at <= mark)
            .values(read_at=now)
            .execution_options(synchronize_session=False)
        )
        # cast: AsyncSession.execute is typed Result, but an UPDATE returns a
        # CursorResult, whose rowcount is the number of rows changed.
        read = int(cast("CursorResult[Any]", result).rowcount or 0)
        if expected is not None and read > expected:
            # More hits than the confirm step named. The write and the check
            # are one transaction, so the rollback leaves every hit unread.
            await db.rollback()
            raise api_error(
                409,
                "shadow_hits_changed",
                f"{read - expected} new shadow hits arrived after the count. "
                "Open the list again and confirm the new count.",
            )
        await db.commit()
    payload: dict[str, Any] = {"read": read, "before": mark.replace(tzinfo=UTC).isoformat()}
    if analytic_id is not None:
        payload["analytic_id"] = analytic_id
    try:
        audit = getattr(request.app.state, "audit", None)
        if audit is not None:
            await audit.log_kind(
                _READ_ALL_SESSION,
                "shadow_hits_read",
                payload,
                user=await identify_caller(request),
            )
    except Exception:
        _LOGGER.warning("shadow-hit bulk read audit write failed (continuing)", exc_info=True)
    return ShadowHitsReadAllOut(read=read)


@router.post("/hunts/shadow-hits/read-all", response_model=ShadowHitsReadAllOut)
async def mark_all_shadow_hits_read(
    request: Request, body: ShadowHitsReadAllIn
) -> ShadowHitsReadAllOut:
    """Mark every unread shadow hit born up to ``before`` as read, in one write.

    "Dismiss all" in the bell sends the moment it loaded the count. A hit born
    after that moment was not in the count the analyst saw, so it stays
    unread.
    """
    return await _mark_shadow_hits_read(request, before=body.before, expected=body.expected)


class ShadowHitsReadAnalyticIn(ShadowHitsReadAllIn):
    # The analytic whose unread hits the press reads.
    analytic_id: str


@router.post("/hunts/shadow-hits/read-analytic", response_model=ShadowHitsReadAllOut)
async def mark_analytic_shadow_hits_read(
    request: Request, body: ShadowHitsReadAnalyticIn
) -> ShadowHitsReadAllOut:
    """Mark the unread shadow hits of one analytic as read, in one write.

    The header of an analytic on the Hunts page offers "Mark N read". The
    page held 233 unread hits of 3 analytics, and each hit took one press
    (review 2026-11-12, F2). ``before`` is the moment the page loaded the
    count and ``expected`` is the N on the button, by the rule of
    :func:`mark_all_shadow_hits_read`. The analytic keeps its status.
    """
    analytic_id = body.analytic_id.strip()
    if not analytic_id:
        raise api_error(
            422,
            "analytic_required",
            "Name the analytic in 'analytic_id'. GET /hunts/hits lists the id of each group.",
        )
    return await _mark_shadow_hits_read(
        request, before=body.before, expected=body.expected, analytic_id=analytic_id
    )


# ---------------------------------------------------------------------------
# Analytic hits: one surface for the live half and the shadow half
# ---------------------------------------------------------------------------
#
# The shadow band showed the shadow half only, so nobody could see what a real
# hit looks like. This list holds both. A live hit carries the weight on the
# card. Under the All filter the unread shadow hits lead the order: Needs-you
# counts them, and a list of 147 live hits pushed the one it counted off the
# first page. The live half follows, then the read shadow hits.
#
# The routes sit here rather than beside the other /hunts routes for the reason
# the module docstring gives: ``/hunts/{hunt_id}`` in ``routes_hunts`` matches
# one path segment, and the package registers these modules in name order.

_HIT_FILTERS = ("all", "unread", "live", "shadow")
_MAX_HIT_DAYS = 30
_MAX_HITS = 200
# A window of 30 days holds far fewer hits than this. The bound keeps a typed
# offset from asking the store to skip an unbounded number of rows.
_MAX_HIT_OFFSET = 100_000


# A word of three letters or more, in any script. "';l" and "ok" hold none.
_READABLE_WORD_RE = re.compile(r"[^\W\d_]{3,}")


def reason_is_readable(text: str | None) -> bool:
    """True when a typed reason holds a word, or when no reason was typed.

    The range stored the approval reason "';l" on a live analytic (R3-D15).
    The version history is the record of why an analytic runs, so a reason
    with no word in it is refused.
    """
    stripped = (text or "").strip()
    return not stripped or bool(_READABLE_WORD_RE.search(stripped))


def _hit_bounds(
    days: int, hit_filter: str, limit: int, offset: int = 0
) -> tuple[int, str, int, int]:
    """Check the four query parameters, or refuse with a reason and a hint."""
    if not 1 <= days <= _MAX_HIT_DAYS:
        raise api_error(
            422,
            "bad_days",
            f"Ask for 1 to {_MAX_HIT_DAYS} days. The section shows 7 days by default.",
        )
    if hit_filter not in _HIT_FILTERS:
        raise api_error(
            422,
            "bad_filter",
            "Name a hit type in 'filter': all, unread, live or shadow.",
        )
    if not 1 <= limit <= _MAX_HITS:
        raise api_error(
            422,
            "bad_limit",
            f"Ask for 1 to {_MAX_HITS} hits. The section asks for 50 by default.",
        )
    if not 0 <= offset <= _MAX_HIT_OFFSET:
        raise api_error(
            422,
            "bad_offset",
            f"Ask for an offset from 0 to {_MAX_HIT_OFFSET}. "
            "The section asks for 0, then adds the page size for each page.",
        )
    return days, hit_filter, limit, offset


def _hit_window(
    days: int, since: datetime | None, until: datetime | None
) -> tuple[datetime, datetime | None, int]:
    """The window of the hit list: its start, its end, and its span in days.

    The end is None when the window ends now. With no ``since`` the window is
    the last ``days`` days. With a ``since``, the window is the window of the
    page that sent it. A window longer than the ceiling of ``days`` keeps its
    end and starts that ceiling before it, and the answer states that start.
    """
    now = datetime.now(UTC).replace(tzinfo=None)
    end = _naive(until)
    if since is None:
        return now - timedelta(days=days), end, days
    start = since.astimezone(UTC).replace(tzinfo=None) if since.tzinfo is not None else since
    if end is not None and end < start:
        raise api_error(
            422, "bad_window", "The window ends before it starts. Check since and until."
        )
    reference = end if end is not None else now
    start = max(start, reference - timedelta(days=_MAX_HIT_DAYS))
    span = max(0.0, (reference - start).total_seconds())
    return start, end, max(1, round(span / 86400))


def _naive(value: datetime | None) -> datetime | None:
    """A query time as the store keeps it: naive UTC."""
    if value is None or value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def _hit_row(
    observation: EntityObservation,
    cat: Catalog,
    lead_status: str | None,
    no_lead_reason: str | None = None,
    held_by_system: str | None = None,
    machine: HitMachine | None = None,
    lead_label: str | None = None,
) -> AnalyticHitOut:
    """One hit as the card renders it."""
    receipts = _receipts_of(observation)
    state, missing = _hit_state(observation, receipts)
    spec = cat.listed.get(observation.spec_id)
    tier, status = cat.status_of(observation.spec_id)
    shadow = bool(observation.shadow)
    # The status of the analytic now. The card offered "Approve analytic" on an
    # analytic the analyst had approved already, because it read the row flag as
    # the status. The catalog answers for every analytic it knows. For one it
    # lost, the flag on the row is the only answer left.
    now_status = status if observation.spec_id in cat.tiers else ("shadow" if shadow else "live")
    return AnalyticHitOut(
        id=observation.id,
        analytic_id=observation.spec_id,
        analytic_title=spec.title if spec else observation.spec_id,
        analytic_status=now_status,
        # The flag that put the row in one half or the other. It stays until
        # the sweep writes the row again, so the card can say where the hit was
        # recorded without calling an approved analytic provisional.
        recorded_in_shadow=shadow,
        tier=tier,
        entity_kind=observation.entity_kind,
        entity_key=observation.entity_key,
        born_at=_iso(observation.born_at),
        first_seen_at=_iso(observation.first_seen_at),
        occurrences=int(observation.occurrences or 1),
        summary=reword_legacy_summary(
            observation.summary,
            observed_at=observation.observed_at,
            source=observation.source,
        ),
        state=state,
        missing=missing,
        receipts=receipts,
        read=(observation.read_at is not None) if shadow else None,
        lead_id=observation.lead_id,
        lead_status=lead_status,
        lead_label=lead_label,
        document_count=_document_count(observation),
        analytic_exists=spec is not None,
        document_ids=_hit_document_ids(observation),
        no_lead_reason=(
            no_lead_reason
            if observation.lead_id is None and observation.dismissed_at is None
            else None
        ),
        dismissed_reason=observation.dismissed_reason,
        dismissed_by=observation.dismissed_by,
        dismissed_at=_iso(observation.dismissed_at),
        dismissed_note=observation.dismissed_note,
        analytic_held_by_system=held_by_system if now_status == "shadow" else None,
        machine_key=machine.key if machine else None,
        machine_name=machine.name if machine else None,
    )


@router.get("/hunts/hits", response_model=AnalyticHitsOut)
async def list_analytic_hits(
    request: Request,
    days: Annotated[StoreInt, Query(description="How many days the section covers. 1 to 30.")] = 7,
    hit_filter: str = Query(default="all", alias="filter"),
    limit: StoreInt = 50,
    offset: Annotated[StoreInt, Query(description="How many hits of the order to skip.")] = 0,
    since: Annotated[
        StoreTime | None,
        Query(description="The start of the window, an ISO time. It replaces days."),
    ] = None,
    until: Annotated[
        StoreTime | None,
        Query(description="The end of the window, an ISO time. Leave it out for now."),
    ] = None,
) -> AnalyticHitsOut:
    """Every analytic hit from the last ``days`` days, live and shadow, and
    every unread shadow hit at any age.

    Order under ``all``: the unread shadow hits first, newest first. Then the
    live hits, newest first. Then the read shadow hits, newest first. Needs-you
    counts the unread shadow hits, so they lead the list it sends the analyst
    to. The ``live`` filter is newest first. The ``shadow`` filter is unread
    first, then newest first. The ``unread`` filter is newest first.

    ``limit`` and ``offset`` page through that one order, so a page never
    repeats a hit of the page before it.

    ``counts`` is read over the whole window, not over the returned page. The
    chips would otherwise report the page as the night.

    ``window`` states the two parts of ``counts.all`` apart: the hits of the
    last ``days`` days, and the older unread shadow hits. The label of the
    block prints both, because one number under "last 7 days" held hits that
    were weeks old.

    ``since`` and ``until`` set the window of the page in place of ``days``.
    The Hunts page sends its time filter, so the block follows the filter of
    the page (lab round 2026-11-22, WI1). A window holds a hit when the newest
    sighting of the hit is in it.
    """
    from soc_ai.store.models import Lead  # noqa: PLC0415 - lazy, as the leads routes do

    days, hit_filter, limit, offset = _hit_bounds(days, hit_filter, limit, offset)
    start, end, days = _hit_window(days, since, until)
    # A hit is in the window when it is new in it or seen again in it: the
    # rule of every surface (soc_ai.hunting.ledger). With a window that ends
    # now, that is a newest sighting in the window.
    is_new = new_in_window(start, end)
    is_seen_again = seen_again_in_window(start, end)
    seen_in_window = or_(is_new, is_seen_again)
    async with request.app.state.db_sessionmaker() as db:
        cat = await effective_catalog(db)
        # The window bounds the live hits and the read shadow hits. An unread
        # shadow hit is listed at any age: the Needs-you count, the bell and
        # the sidebar count every one (unread_shadow_hits_where), and a hit
        # they count must be on the list they send the analyst to (R3-D9).
        in_window = (
            EntityObservation.source.in_(_HIT_SOURCES),
            or_(
                seen_in_window,
                and_(
                    EntityObservation.shadow.is_(True),
                    EntityObservation.read_at.is_(None),
                ),
            ),
        )
        # The flag on the row picks the half. The two halves therefore hold
        # every hit in the window except the retired ones, and no hit can fall
        # between them. Reading the analytic's status for the live half instead
        # hid every hit whose analytic the catalog no longer knows.
        retired = _retired_analytics(cat)
        is_shadow = (
            EntityObservation.shadow.is_(True),
            EntityObservation.spec_id.not_in(retired),
        )
        is_live = (
            EntityObservation.shadow.is_(False),
            EntityObservation.spec_id.not_in(retired),
        )
        unread_shadow = and_(*is_shadow, EntityObservation.read_at.is_(None))
        newest = (EntityObservation.born_at.desc(), EntityObservation.id.desc())
        where: tuple[Any, ...]
        order: tuple[Any, ...]
        if hit_filter == "live":
            where, order = is_live, newest
        elif hit_filter == "shadow":
            where, order = is_shadow, (EntityObservation.read_at.is_not(None), *newest)
        elif hit_filter == "unread":
            where, order = (unread_shadow,), newest
        else:
            # One query and one order, so an offset pages through all three
            # groups. Two queries joined in Python could not skip into the
            # second group.
            where = (or_(and_(*is_live), and_(*is_shadow)),)
            order = (
                case((unread_shadow, 0), (EntityObservation.shadow.is_(False), 1), else_=2),
                *newest,
            )
        rows = list(
            (
                await db.scalars(
                    select(EntityObservation)
                    .where(*in_window, *where)
                    .order_by(*order)
                    .offset(offset)
                    .limit(limit)
                )
            ).all()
        )
        counts = AnalyticHitCountsOut(
            live=await _count_hits(db, *in_window, *is_live),
            shadow=await _count_hits(db, *in_window, *is_shadow),
            unread=await _count_hits(
                db, *in_window, *is_shadow, EntityObservation.read_at.is_(None)
            ),
        )
        counts.all = counts.live + counts.shadow
        # The two parts of that total, each under its own window. ``born_at``
        # is the newest sighting, so a hit first seen a month back and seen
        # again this week is in the window.
        a_hit = (
            EntityObservation.source.in_(_HIT_SOURCES),
            or_(and_(*is_live), and_(*is_shadow)),
        )
        new = await _count_hits(db, *a_hit, is_new)
        seen_again = await _count_hits(db, *a_hit, is_seen_again)
        window = AnalyticHitWindowOut(
            days=days,
            in_window=new + seen_again,
            older_unread=await _count_hits(db, *a_hit, unread_shadow, ~seen_in_window),
            since=_iso(start),
            until=_iso(end),
            new=new,
            seen_again=seen_again,
            unread_any_age=counts.unread,
        )
        groups = await _hit_groups(
            db, cat, (*in_window, *where), unread_shadow, is_new=is_new, is_seen_again=is_seen_again
        )
        lead_ids = {int(r.lead_id) for r in rows if r.lead_id}
        lead_status: dict[int, str] = {}
        lead_label: dict[int, str | None] = {}
        if lead_ids:
            from soc_ai.api.webui.routes_hunts import (  # noqa: PLC0415 - lazy
                lead_end_labels,
            )

            held = (await db.scalars(select(Lead).where(Lead.id.in_(lead_ids)))).all()
            lead_status = {int(lead.id): str(lead.status) for lead in held}
            # The end state of each lead in the words of the lead list.
            lead_label = await lead_end_labels(db, held)
        # The analytics a system demotion holds in shadow, for the card of a
        # hit recorded while the analytic was live.
        holds = await analytics_store.system_holds(db)
        # The header of a group states the hold beside the shadow badge. Only
        # the drawer on the Analytics tab stated it (lab round 2026-11-22, AN1).
        for group in groups:
            if group.analytic_status == "shadow" and group.analytic_id in holds:
                group.held_by_system = hold_words(holds[group.analytic_id].why)
        # Why each hit with no lead formed none. One weighing per entity, for
        # the page on screen only.
        reasons = await no_lead_reasons(
            db,
            [
                (r.entity_kind, r.entity_key)
                for r in rows
                if r.lead_id is None and r.dismissed_at is None
            ],
        )
        # One read for the page: the machine of each host a hit is on.
        machines = await machines_of(db, [r.entity_key for r in rows if r.entity_kind == "host"])
    return AnalyticHitsOut(
        hits=[
            _hit_row(
                r,
                cat,
                lead_status.get(int(r.lead_id or 0)),
                reasons.get((r.entity_kind, r.entity_key)),
                holds[r.spec_id].why if r.spec_id in holds else None,
                machines.get(r.entity_key) if r.entity_kind == "host" else None,
                lead_label.get(int(r.lead_id or 0)),
            )
            for r in rows
        ],
        counts=counts,
        window=window,
        groups=groups,
    )


async def _count_hits(db: AsyncSession, *where: Any) -> int:
    return int((await db.scalar(select(func.count(EntityObservation.id)).where(*where))) or 0)


async def _hit_groups(
    db: AsyncSession,
    cat: Catalog,
    where: tuple[Any, ...],
    unread_shadow: Any,
    *,
    is_new: Any = None,
    is_seen_again: Any = None,
) -> list[AnalyticHitGroupOut]:
    """One group for each analytic that holds a hit under ``where``.

    Counted over the whole list and not over the page, by the rule of the
    chip counts. The groups that hold an unread hit come first, because
    Needs-you counts those hits. Then the newest sighting first.
    """
    from soc_ai.store.models import HostDossier  # noqa: PLC0415 - lazy, as the leads routes do

    rows = (
        await db.execute(
            select(
                EntityObservation.spec_id,
                EntityObservation.entity_kind,
                EntityObservation.entity_key,
                func.count(EntityObservation.id),
                func.sum(case((unread_shadow, 1), else_=0)),
                func.max(EntityObservation.born_at),
                func.max(case((EntityObservation.shadow.is_(True), 1), else_=0)),
                func.sum(case((is_new, 1), else_=0)) if is_new is not None else literal(0),
                func.sum(case((is_seen_again, 1), else_=0))
                if is_seen_again is not None
                else literal(0),
            )
            .where(*where)
            .group_by(
                EntityObservation.spec_id,
                EntityObservation.entity_kind,
                EntityObservation.entity_key,
            )
        )
    ).all()
    if not rows:
        return []
    # The machine behind each host key, one read for the list. Two addresses
    # of one machine are one machine. A key that no machine holds is its own.
    host_keys = sorted({str(key) for _spec, kind, key, *_rest in rows if kind != "user"})
    machine_of: dict[str, int] = {}
    for start in range(0, len(host_keys), 500):
        chunk = host_keys[start : start + 500]
        found = await db.execute(
            select(HostDossier.host_key, HostDossier.machine_id).where(
                HostDossier.host_key.in_(chunk), HostDossier.machine_id.is_not(None)
            )
        )
        machine_of.update({str(key): int(machine_id) for key, machine_id in found.all()})

    hits: dict[str, int] = {}
    unread: dict[str, int] = {}
    new: dict[str, int] = {}
    again: dict[str, int] = {}
    newest: dict[str, datetime] = {}
    shadow_flag: dict[str, bool] = {}
    machines: dict[str, set[str]] = {}
    accounts: dict[str, set[str]] = {}
    for spec_id, kind, key, n, n_unread, born, any_shadow, n_new, n_again in rows:
        spec = str(spec_id)
        hits[spec] = hits.get(spec, 0) + int(n or 0)
        unread[spec] = unread.get(spec, 0) + int(n_unread or 0)
        new[spec] = new.get(spec, 0) + int(n_new or 0)
        again[spec] = again.get(spec, 0) + int(n_again or 0)
        if born is not None and (spec not in newest or born > newest[spec]):
            newest[spec] = born
        shadow_flag[spec] = shadow_flag.get(spec, False) or bool(any_shadow)
        if kind == "user":
            accounts.setdefault(spec, set()).add(str(key))
        else:
            machine = machine_of.get(str(key))
            machines.setdefault(spec, set()).add(
                f"m:{machine}" if machine is not None else str(key)
            )

    out: list[AnalyticHitGroupOut] = []
    for spec, hit_count in hits.items():
        listed = cat.listed.get(spec)
        tier, status = cat.status_of(spec)
        # The catalog answers for an analytic it knows. For one it lost, the
        # flag on the rows is the only answer left (the rule of _hit_row).
        now_status = status if spec in cat.tiers else ("shadow" if shadow_flag[spec] else "live")
        out.append(
            AnalyticHitGroupOut(
                analytic_id=spec,
                analytic_title=listed.title if listed else spec,
                analytic_status=now_status,
                tier=tier,
                analytic_exists=listed is not None,
                hits=hit_count,
                unread=unread[spec],
                machines=len(machines.get(spec, ())),
                accounts=len(accounts.get(spec, ())),
                newest_at=_iso(newest.get(spec)),
                new=new[spec],
                seen_again=again[spec],
            )
        )
    out.sort(key=lambda g: g.analytic_id)
    out.sort(key=lambda g: g.newest_at or "", reverse=True)
    out.sort(key=lambda g: g.unread == 0)
    return out


# The parts of the needs-you count that wait on a decision of the analyst. An
# unread shadow hit is a review item: one press of Dismiss all reads every hit,
# so a count that one press clears is no decision. "Needs you 280" held 233
# unread hits in red, and the 47 decisions sat inside a number six times their
# size (production review 2026-11-12, ui-core 4).
#
# Each part counts one decision once. ``investigations_waiting`` counts each
# investigation that waits once: a waiting action or a verdict that needs more
# info. ``needs_more_info`` and ``pending_actions`` are its detail and no part:
# ``pending_actions`` counts actions, so an investigation with two waiting
# actions counted twice, and the top bar stated a number that the Needs you
# page did not list (integration of the campaign decisions, 2026-11-14).
DECISION_PARTS: tuple[str, ...] = (
    # The active campaigns with no decision. The analyst decides once on a
    # campaign, and its investigations count in no other part.
    "campaigns",
    "investigations_waiting",
    "leads_needing_decision",
    "untriaged_groups",
    # The rules with open false positives: the analyst decides once on each
    # rule (round 3, RS3).
    "rules_waiting",
)
REVIEW_PART = "unread_shadow_hits"


def split_needs_you(parts: Mapping[str, int | None]) -> tuple[int, int | None]:
    """(decisions, review) of the needs-you parts: the one rule of the split.

    ``decisions`` is the sum of the decision parts that were read, a floor when
    a part is None. ``review`` is the unread shadow hits, None when they were
    not read. ``GET /needs-you`` and ``GET /hunts/needs-you`` both call this,
    so the Dashboard tile, the bell, the sidebar and the Hunts strip state one
    split. ``GET /needs-you/items`` lists one item for each unit of
    ``decisions``, and its ``total`` is the same sum.
    """
    decisions = sum(parts.get(key) or 0 for key in DECISION_PARTS)
    return decisions, parts.get(REVIEW_PART)


class NeedsYouOut(BaseModel):
    """What waits on the analyst right now.

    The sidebar badge on Hunts and the Needs-you strip both read this. Two
    things wait: a shadow hit nobody has read, and a lead nobody has decided.
    The lead is a decision. The hit is review work, and ``review`` counts it
    apart (:func:`split_needs_you`). ``total`` is the sum of the two, kept for
    an older console.
    """

    unread_shadow_hits: int = 0
    leads_needing_decision: int = 0
    # The leads that wait on a decision. The badge and the strip state this
    # number in the accent color.
    decisions: int = 0
    # The unread shadow hits, in a neutral color beside the decisions.
    review: int = 0
    # Deprecated: decisions plus review. An older console reads it.
    total: int = 0
    # The live "A lead starts its own hunt" setting. The leads block reads it
    # here, because the config route is for admins and the block must say
    # which of the two rules this deployment runs.
    lead_auto_hunt: bool = True


@router.get("/hunts/needs-you", response_model=NeedsYouOut)
async def needs_you(request: Request) -> NeedsYouOut:
    """The Needs-you count.

    A lead waits on a decision when it is hunting and its hunt has finished. A
    hunt has finished when it is not running and not queued. A cancelled hunt
    and an interrupted hunt are terminal, so the lead behind one waits on a
    decision as well.

    A lead with no hunt waits only when nothing will start one for it: the
    auto-hunt loop is off, or the lead was reopened. The rule is the lead
    store's, and the Needs decision tab reads the same one.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Hunt, Lead  # noqa: PLC0415 - lazy

    auto_hunt = bool(getattr(request.app.state.settings, "lead_auto_hunt", False))
    async with request.app.state.db_sessionmaker() as db:
        cat = await effective_catalog(db)
        unread = await _count_hits(db, *unread_shadow_hits_where(cat))
        leads = int(
            (
                await db.scalar(
                    select(func.count(Lead.id))
                    .outerjoin(Hunt, Hunt.id == Lead.hunt_id)
                    .where(leads_store.needs_decision_clause(auto_hunt=auto_hunt))
                )
            )
            or 0
        )
    decisions, _review = split_needs_you(
        {"leads_needing_decision": leads, "unread_shadow_hits": unread}
    )
    return NeedsYouOut(
        unread_shadow_hits=unread,
        leads_needing_decision=leads,
        decisions=decisions,
        review=unread,
        total=unread + leads,
        lead_auto_hunt=auto_hunt,
    )


class EntityObservationOut(BaseModel):
    """One observation on one entity, as the host page lists it."""

    id: int
    kind: str
    # The analyst's words for `kind`. The panel prints this one.
    kind_label: str = ""
    spec_id: str
    source: str
    shadow: bool
    summary: str | None
    weight_now: float
    lead_id: int | None
    born_at: str | None
    # When the row was first written. The panel says "first seen 3d ago"
    # beside the sweep count, so a repeat reads as a duration and not a tally.
    first_seen_at: str | None = None
    occurrences: int
    read: bool
    # Whether ``spec_id`` is an analytic the catalog lists. An alert verdict
    # and a promoted hunt finding are recorded under a spec id that names the
    # adapter, so the row links to no analytic.
    analytic_exists: bool = False
    # Migration 0057. The statistic that departed, its value and the value of
    # the baseline it departed from. None on a row that predates them.
    statistic: str | None = None
    statistic_value: float | None = None
    baseline_value: float | None = None
    # The triage verdict an alert observation records. The host page counts
    # the verdicts of the last seven days in its first sentence. None for any
    # other source.
    verdict: str | None = None
    # The first and the last time of the events that the row describes. A
    # catalog hit states its first and its last matching document, and a rate
    # departure its hours. Any other row states its newest event in both. None
    # when the row names no time. ``born_at`` is the time of the sweep, and the host
    # page marked a departure there, hours after its events (HHC-43).
    event_start: str | None = None
    event_end: str | None = None


class EntityObservationsOut(BaseModel):
    entity: str
    days: int
    observations: list[EntityObservationOut]
    # The other keys the same machine is stored under: every address and every
    # name of the machine the entity belongs to. The host page keyed on an
    # address read zero observations while six sat under the machine's name.
    aliases: list[str] = Field(default_factory=list)


@router.get("/hunts/observations", response_model=EntityObservationsOut)
async def list_observations(
    request: Request,
    entity: str = Query(default="", description="The entity key. One entity per call."),
    days: int = Query(default=7, ge=1, le=_MAX_OBSERVATION_DAYS),
    since: StoreTime | None = Query(default=None),
    until: StoreTime | None = Query(default=None),
) -> EntityObservationsOut:
    """Every observation on one entity from every source, newest first.

    The live weight is computed on read, as it is on the lead page. A repeated
    single signal is visible here before it forms a lead.

    ``entity`` is required and must hold a value. The route checks it rather
    than the query validator, so a blank one answers ``entity_required``
    instead of the generic ``bad_request``. A blank entity used to match no row
    and read as "this host has no observations".

    This route sits beside the shadow-hit routes for the reason the module
    docstring gives. ``/hunts/{hunt_id}`` in ``routes_hunts`` matches one path
    segment and is registered first, so the same route defined there answers
    404 with ``hunt_id`` set to ``observations``.

    ``since`` and ``until`` set the window of the page (bulk plan, decision
    45). ``since`` replaces the span of ``days``, and ``until`` leaves out
    each observation born after it. Refusal: 422 ``bad_window``.
    """
    start, end = check_window(since, until)
    entity = entity.strip()
    if not entity:
        raise api_error(
            422,
            "entity_required",
            "Name the entity in the 'entity' parameter. One call reads one entity.",
        )
    now = datetime.now(UTC)
    born_since = start if start is not None else (now - timedelta(days=days)).replace(tzinfo=None)
    born: list[Any] = [EntityObservation.born_at >= born_since]
    if end is not None:
        born.append(EntityObservation.born_at <= end)
    async with request.app.state.db_sessionmaker() as db:
        cat = await effective_catalog(db)
        # Every address and every name of the entity's machine. A value that
        # names no machine expands to itself only, and a first label two
        # machines share joins neither.
        aliases = (await host_machines.entity_expansion(db, entity))[1:]
        # The key as asked matches any entity type. An alias joins HOST rows
        # only: a user account that shares a host's name is a different thing.
        keyed = EntityObservation.entity_key == entity
        if aliases:
            keyed = or_(
                keyed,
                and_(
                    EntityObservation.entity_kind == "host",
                    # Any case: host.name arrives as the agent spells it, and
                    # the key as asked joins in any case too.
                    func.lower(EntityObservation.entity_key).in_(
                        [a.lower() for a in (entity, *aliases)]
                    ),
                ),
            )
        rows = (
            await db.scalars(
                select(EntityObservation)
                .where(keyed, *born)
                .order_by(EntityObservation.born_at.desc(), EntityObservation.id.desc())
                .limit(_MAX_ENTITY_OBSERVATIONS)
            )
        ).all()
    return EntityObservationsOut(
        entity=entity,
        days=days,
        aliases=aliases,
        observations=[
            EntityObservationOut(
                id=observation.id,
                kind=observation.kind,
                kind_label=kind_label(observation.kind),
                spec_id=observation.spec_id,
                source=observation_source(observation.source),
                shadow=bool(observation.shadow),
                summary=reword_legacy_summary(
                    observation.summary,
                    observed_at=observation.observed_at,
                    source=observation.source,
                ),
                weight_now=round(
                    live_weight(
                        float(observation.birth_weight or 0.0),
                        born_at=decays_from(observation.observed_at, observation.born_at),
                        count=int(observation.occurrences or 1),
                        now=now,
                    ),
                    3,
                ),
                lead_id=observation.lead_id,
                born_at=_iso(observation.born_at),
                first_seen_at=_iso(observation.first_seen_at),
                occurrences=int(observation.occurrences or 1),
                read=observation.read_at is not None,
                analytic_exists=observation.spec_id in cat.listed,
                statistic=observation.statistic,
                statistic_value=observation.statistic_value,
                baseline_value=observation.baseline_value,
                verdict=_alert_verdict(observation),
                event_start=event_start,
                event_end=event_end,
            )
            for observation in rows
            for event_start, event_end in (_event_times(observation),)
        ],
    )


def _event_times(observation: EntityObservation) -> tuple[str | None, str | None]:
    """The start and the end of the events of an observation, in UTC.

    A catalog hit stores its first and its last matching document. The window
    of the self-healing hold does not read them, so they are read first. The
    query goes to the second read only: the query of most departures names the
    whole sweep, which is no event time.
    """
    span = document_spans.event_window(observation.evidence_json, None) or event_window(
        observation.observed_at, observation.evidence_json, observation.rerun_query
    )
    if span is None:
        return None, None
    return _iso(span[0].astimezone(UTC)), _iso(span[1].astimezone(UTC))


def _alert_verdict(observation: EntityObservation) -> str | None:
    """The verdict an alert observation records, or None."""
    if observation.source != "alert" or not isinstance(observation.evidence_json, dict):
        return None
    verdict = observation.evidence_json.get("verdict")
    return verdict if isinstance(verdict, str) and verdict else None
