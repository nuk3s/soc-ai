"""Entity pivot page (E3.5): a read-model answering "who is this and should I worry".

``GET /entity/{value}`` merges an entity's investigations (``src_ip``/``dest_ip``
match, or the host name for a name) and hunt findings (whose ``hosts[]`` names
it) into ONE time-sorted timeline, newest first. It also says what the value
is (an internal address, an external address, a host name, a user account or
a domain), how many leads and observations name it, and the first and last
time soc-ai saw it.

``GET /search/entities`` is the palette's server half. The palette searched
the investigations and alert groups it held, so a user named in a live lead,
a domain and a hunt id all answered "No matches" (dogfood 2026-10-06, 7.2 and
7.4).

Pure read-model: no new writes, no migration. The hunt-findings scan reads
report JSON in Python, so its bound is the real guardrail (see
:func:`soc_ai.store.hunts.findings_for_entity`). Analyst-readable (the blanket
``router`` auth), NOT admin-only.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Awaitable, Callable, Iterable, Sequence
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, Literal
from urllib.parse import quote

from fastapi import Depends, Query, Request
from pydantic import BaseModel
from sqlalchemy import and_, case, false, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.api.bounds import StoreTime, check_window
from soc_ai.api.deps import get_settings_dep
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import (
    _iso_utc,
    _sev,
    _verdict,
    router,
)
from soc_ai.api.webui._timeline import EntityRefOut
from soc_ai.config import Settings
from soc_ai.enrichment.blocklists import (
    FEED_PROFILES,
    BlocklistDB,
    feed_of_hit,
    feed_with_article,
)
from soc_ai.hunting.wording import reword_legacy_summary
from soc_ai.store import host_machines
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store import leads as leads_store
from soc_ai.store.models import (
    EntityObservation,
    HostDossierField,
    Hunt,
    Investigation,
    Lead,
)
from soc_ai.tools.enrichment import _stale_feeds
from soc_ai.webui.feed_hold import loaded_blocklist

_LOGGER = logging.getLogger(__name__)

# Bounds for the read-model queries. The investigation query is index-friendly
# (low-cardinality src/dst equality); the hunt-findings scan reads report JSON in
# Python, so its bound is the real guardrail (see findings_for_entity).
_INV_LIMIT = 50
_HUNT_SCAN_LIMIT = 100
# The newest leads the entity read scans for a name. Lead entities live in a
# JSON column, so the match runs in Python over a bounded set.
_LEAD_SCAN_LIMIT = 500
# The observations the entity read counts are the ones the host page lists.
_OBSERVATION_DAYS = 30
# Results per group in the palette search.
_SEARCH_CAP = 6
_SEARCH_MIN = 2

EntityType = Literal["address", "external_address", "host", "user", "domain", "name"]
_HINTS: tuple[str, ...] = ("address", "external_address", "host", "user", "domain")


class EntityTimelineItem(BaseModel):
    # One merged timeline entry — an investigation OR a hunt finding for this
    # entity. ``ts`` is a tz-aware ISO string so the browser localizes it (naive →
    # parsed as local time). ``link`` is the in-app SPA path to open the source.
    ts: str
    kind: Literal["investigation", "hunt_finding"]
    title: str
    # Investigation-only fields.
    verdict: str | None = None
    confidence: float | None = None
    # Hunt-finding-only fields.
    severity: str | None = None
    category: str | None = None
    # The verdict of the investigation of the finding that stands, by the rule
    # of Needs you. Null when that one is not complete or has no verdict.
    finding_verdict: str | None = None
    link: str


class EntityNewestObservationOut(BaseModel):
    # The sentence of the observation, and the time soc-ai wrote it.
    summary: str
    at: str | None = None
    # True when the analytic that wrote it is not live.
    shadow: bool = False
    # The reason when an analyst marked it benign. The newest observation with
    # no such mark comes first, so a reason here means that each one has it.
    dismissed_reason: str | None = None
    # True when an analyst marked a newer observation benign.
    newer_dismissed: bool = False


class EntityWaitingOut(BaseModel):
    # An investigation that waits, for a direct link.
    id: str
    title: str


class EntityNewestLeadOut(BaseModel):
    # The state and the result of a lead, with the names and the values of the
    # same fields of a row of ``GET /leads``.
    id: int
    status: str
    hunt_status: str | None = None
    hunt_outcome: str | None = None
    hunt_outcome_label: str | None = None
    # The threat findings of the hunt with no verdict: no investigation, one
    # in progress, or one that ended with no result.
    findings_without_verdict: int = 0
    dismissed_reason: str | None = None
    closed_by_hunt_verdicts: bool = False
    # The campaign that holds an open lead: the lead waits on it.
    campaign_id: int | None = None


class EntitySummaryOut(BaseModel):
    # Every investigation that names the entity or another key of its
    # machine. A SQL count: the timeline stops at a bound, and this does not.
    investigationCount: int = 0
    huntFindingCount: int = 0
    # The verdict of the most recent investigation touching this entity (if any) —
    # a one-glance "current disposition of this box".
    latestVerdict: str | None = None
    # Investigations with a true-positive verdict. The first line of the page
    # says this number before anything else.
    truePositiveCount: int = 0
    # Every lead that names the entity, and the ones still open: new, or under
    # a hunt. A closed lead is history; an open one waits on someone.
    leadCount: int = 0
    openLeadCount: int = 0
    # Observations on the entity in the last 30 days, from every source.
    observationCount: int = 0
    # The newest observation and the newest lead that these two counts hold.
    # The page states them first (dogfood 2026-12-25, HHC-20).
    newestObservation: EntityNewestObservationOut | None = None
    newestLead: EntityNewestLeadOut | None = None
    # The investigations that name the entity and wait on a decision, by the
    # rule of Needs you at any age: a true positive that waits, and a verdict
    # that needs more info and that no person settled (HHC-45). Null when the
    # read of that rule failed: the page then states no wait (walk
    # 2026-12-06, objects-w6).
    waitingCount: int | None = None
    # The part of that count that the entity filter of the Investigations list
    # does not hold: its alert does not name the entity, and its lead or its
    # hunt finding does. The page links each one.
    waitingDirect: list[EntityWaitingOut] = []


class EntityOut(BaseModel):
    value: str
    # Cheap classification: parseable as an IP → "ip", else "host". "unknown" is
    # reserved for an empty/blank value the router would never route to.
    kind: Literal["ip", "host", "unknown"]
    # What the value is, in the words the page uses. An address inside the
    # internal ranges is ``address``, any other address ``external_address``.
    # A name a machine answers to is ``host``. A name a lead or an observation
    # records as an account is ``user``, and a name a machine is joined to is
    # ``domain``. Any other name is ``name``: the page knows the text and
    # nothing about what it names.
    type: EntityType = "name"
    timeline: list[EntityTimelineItem] = []
    summary: EntitySummaryOut = EntitySummaryOut()
    # The primary address of the one machine the dossier knows by this name.
    # The page sends a known name to that host's page: a name that stopped on
    # "the timeline is empty" was a dead end. Null for an address.
    host_ip: str | None = None
    # The key of the machine this address or name belongs to, for the machine
    # page (`/hosts/<key>`). Null when no machine holds it, or when a name
    # belongs to two machines.
    host_key: str | None = None
    # The first name of the machine that holds the value, for the page line
    # "an address of web01". Null when no machine holds it.
    host_name: str | None = None
    # Every key the counts and the timeline read: the value first, then the
    # other addresses, names and the agent of its machine. A value no machine
    # holds reads itself only.
    machine_keys: list[str] = []
    # The first and the last time soc-ai recorded the entity: an investigation,
    # a hunt finding, a lead or an observation. Null when nothing names it.
    first_seen: str | None = None
    last_seen: str | None = None
    # For a domain: the machines joined to it. Null for any other type.
    domain_machines: int | None = None
    # The window of the timeline and the counts, as ISO-8601 UTC. Both are
    # null for a read at any age. ``window_until`` is null for a window that
    # ends now. The waiting count reads every age, as Needs you does.
    window_since: str | None = None
    window_until: str | None = None
    # The loaded feeds that list the value now, in a sentence. Null for a value
    # that no feed lists, for a type that has no lookup and for a lookup that
    # failed: a miss needs the scope of the feeds, and this page does not state it.
    feed_line: str | None = None


def _classify(value: str) -> Literal["ip", "host", "unknown"]:
    """IP if it parses as an IPv4/IPv6 address, else host. Blank → unknown."""
    if not value.strip():
        return "unknown"
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return "host"
    return "ip"


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def _naive(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.astimezone(UTC).replace(tzinfo=None) if value.tzinfo else value


async def _investigations(
    db: AsyncSession,
    keys: Sequence[str],
    since: datetime | None = None,
    until: datetime | None = None,
) -> tuple[list[Investigation], int, int]:
    """Real investigations that name one of *keys*: either end of the flow for
    an address, the reporting host for a name.

    Returns ``(the newest rows, bounded; the count of every match; the
    true-positive count of every match)``. The counts are SQL counts over the
    whole match set: a count of the bounded rows stops at the bound. The
    match is the one the Investigations list filter uses
    (:func:`soc_ai.store.investigations.entity_match_sql`), so the two pages
    count the same runs. Synth-eval runs and backtest replays never narrate
    an entity's history.

    ``since`` and ``until`` bound the time of the event, naive UTC. A row with
    no event time reads its creation time, the time the timeline shows.
    """
    match: Any = inv_svc.entity_match_sql(keys)
    when = func.coalesce(Investigation.event_at, Investigation.created_at)
    if since is not None:
        match = and_(match, when >= since)
    if until is not None:
        match = and_(match, when <= until)
    # Newest EVENT first, the order of the Investigations list: a run of today
    # on an event of 17 days ago sorts with the events of 17 days ago
    # (dogfood 2026-11-17, AB2). ``created_at`` stands in for a row with no
    # event time.
    rows = await db.scalars(
        select(Investigation)
        .where(match)
        .order_by(
            func.coalesce(Investigation.event_at, Investigation.created_at).desc(),
            Investigation.id.desc(),
        )
        .limit(_INV_LIMIT)
    )
    total, true_positives = (
        await db.execute(
            select(
                func.count(Investigation.id),
                func.coalesce(
                    func.sum(
                        case(
                            (
                                and_(
                                    Investigation.is_fallback.isnot(True),
                                    Investigation.verdict == "true_positive",
                                ),
                                1,
                            ),
                            else_=0,
                        )
                    ),
                    0,
                ),
            ).where(match)
        )
    ).one()
    return list(rows.all()), int(total or 0), int(true_positives or 0)


async def _waiting(
    request: Request,
    db: AsyncSession,
    keys: Sequence[str],
    findings_naming: Callable[..., Awaitable[list[dict[str, Any]]]],
) -> tuple[int | None, list[EntityWaitingOut]]:
    """The investigations of *keys* that wait on a decision, by the rule of Needs you.

    Returns ``(the count, the part that needs a direct link)``. *keys* holds
    the value first, then its aliases.

    Needs you holds two sets at any age: the true positives of
    :func:`routes_meta.request_needs_you_runs`, and the verdicts that need
    more info of :func:`inv_svc.waits_unsettled_sql`. The page read the first
    set only, and it said that nothing waits over an item of the second set
    (dogfood 2026-12-25, HHC-45). ``inv_svc.query_page`` joins the two sets
    in the same way for the list that the link of the page opens. The Hosts
    list keeps its own count, which holds the true positives only.

    An investigation names the value in three ways. Its alert names it, by
    the match of :func:`_investigations`, which the entity filter of the list
    reads too. Its lead names it, by the rule of
    :func:`investigation_entities`. It judges a hunt finding that names it:
    *findings_naming* reads the findings of given hunts that name it. The page
    of an account read the first way only, and it said that nothing waits over
    the investigation of its lead (review of the lane, 2026-12-25). A failed
    read gives None: the page cannot say that nothing waits.

    The match by finding starts from the investigations that wait, and never
    from the newest investigation of a finding. When the newest one failed,
    Needs you holds the older one that it did not replace (review 2 of the
    lane, 2026-12-26).

    The scan reads in a session of its own. On PostgreSQL a SQL error inside
    the scan, such as a statement timeout, aborts the transaction of its
    session, and the next read of the page then failed with
    InFailedSqlTransaction (skeptic round 4, objects-w6).
    :func:`routes_threats._older_waiting` does the same.
    """
    from soc_ai.api.webui import routes_meta  # noqa: PLC0415 - cycle

    try:
        async with request.app.state.db_sessionmaker() as scan_db:
            waits = await routes_meta.request_needs_you_runs(request, scan_db, since=None)
    except Exception:  # a failed scan is no count
        _LOGGER.warning("entity page: the read of the waiting investigations failed", exc_info=True)
        return None, []
    # One query over both sets, so no investigation counts two times.
    held = or_(
        and_(inv_svc.waits_unsettled_sql(), inv_svc.not_backtest()),
        Investigation.id.in_(sorted(waits)),
    )
    by_alert = inv_svc.entity_match_sql(keys)
    count = await db.scalar(select(func.count(Investigation.id)).where(by_alert, held))
    # The set that waits is small, so the match by lead runs in Python over it.
    others = (
        await db.execute(
            select(
                Investigation.id,
                Investigation.rule_name,
                Investigation.summary,
                Investigation.subject_json,
                Investigation.hunt_id,
                Investigation.finding_ordinal,
            )
            # A missing end of the flow makes the match NULL: that is no match.
            .where(held, func.coalesce(by_alert, false()).is_(False), _real_investigation())
            .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        )
    ).all()
    judged = {
        str(row.id): (str(row.hunt_id), int(row.finding_ordinal))
        for row in others
        if row.hunt_id and row.finding_ordinal is not None
    }
    findings = await findings_naming(db, hunt_ids={h for h, _o in judged.values()})
    named = {(str(f["hunt_id"]), int(f["ordinal"])) for f in findings}
    direct = {inv_id for inv_id, group in judged.items() if group in named}
    direct |= await _named_by_lead(
        db, {str(row.id): row.subject_json for row in others}, judged, keys
    )
    listed = [
        EntityWaitingOut(id=row.id, title=row.rule_name or row.summary or "Investigation")
        for row in others
        if row.id in direct
    ]
    return int(count or 0) + len(listed), listed


def _real_investigation() -> Any:
    return and_(Investigation.is_synth_eval.is_(False), inv_svc.not_backtest())


async def _named_by_lead(
    db: AsyncSession,
    subjects: dict[str, dict[str, Any] | None],
    judged: dict[str, tuple[str, int]],
    keys: Sequence[str],
) -> set[str]:
    """The investigations whose lead names the value, of the ones in *subjects*.

    The lead names its investigation, or the subject of the investigation
    names the lead: a new investigation of one finding keeps the subject. An
    archived lead counts too, because its investigation still waits.

    A lead can name an earlier investigation of the same hunt finding, which
    a later one replaced. *judged* holds the finding of each investigation in
    *subjects* that has one, so the lead leads to the one that waits.
    """
    if not subjects:
        return set()
    # The investigations that a lead can name, each with the ones that wait.
    held_by: dict[str, set[str]] = {inv_id: {inv_id} for inv_id in subjects}
    waits_on: dict[tuple[str, int], set[str]] = {}
    for inv_id, group in judged.items():
        waits_on.setdefault(group, set()).add(inv_id)
    siblings = await db.execute(
        select(Investigation.id, Investigation.hunt_id, Investigation.finding_ordinal).where(
            Investigation.hunt_id.in_({h for h, _o in waits_on}),
            Investigation.finding_ordinal.is_not(None),
            _real_investigation(),
        )
    )
    for row in siblings.all():
        group = (str(row.hunt_id), int(row.finding_ordinal))
        if group in waits_on:
            held_by.setdefault(str(row.id), set()).update(waits_on[group])
    by_lead: dict[int, set[str]] = {}
    for inv_id, subject in subjects.items():
        lead_id = subject.get("lead_id") if isinstance(subject, dict) else None
        if isinstance(lead_id, int):
            by_lead.setdefault(lead_id, set()).add(inv_id)
    leads = await db.scalars(
        select(Lead).where(or_(Lead.investigation_id.in_(list(held_by)), Lead.id.in_(by_lead)))
    )
    out: set[str] = set()
    for lead in leads.all():
        if _lead_kind(lead, keys[0], keys[1:]) is not None:
            out |= by_lead.get(lead.id, set())
            out |= held_by.get(lead.investigation_id or "", set())
    return out


def _lead_pairs(lead: Lead) -> list[tuple[str, str]]:
    """The ``(kind, key)`` pairs one lead names, whatever shape the row holds."""
    out: list[tuple[str, str]] = []
    for entry in lead.entities_json or []:
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            out.append((str(entry[0] or ""), str(entry[1] or "")))
        elif isinstance(entry, dict):
            out.append((str(entry.get("kind") or ""), str(entry.get("key") or "")))
    return out


def _lead_kind(lead: Lead, value: str, aliases: Sequence[str]) -> str | None:
    """The kind under which *lead* names *value*, or None. See :func:`_leads_naming`."""
    folded = value.casefold()
    host_keys = {a.casefold() for a in aliases} | {folded}
    for kind, key in _lead_pairs(lead):
        held = key.casefold()
        if held == folded or (kind == "host" and held in host_keys):
            return kind
    return None


async def _leads_naming(
    db: AsyncSession,
    value: str,
    aliases: Sequence[str] = (),
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[tuple[Lead, str]]:
    """The newest leads that name *value*, each with the kind the lead records.

    *value* matches an entity of any kind. An alias, another key of the
    value's machine, matches a host entity only: a user account that shares
    a host's name is a different thing. The leads route applies the same
    rule (``routes_hunts._lead_names``), so the count and the leads panel
    agree.

    ``since`` and ``until`` read the window rule of ``GET /leads``: the
    newest observation of the lead, or the dismissal time of a dismissed
    lead. An archived lead is out, as on the list.
    """
    from soc_ai.api.webui.routes_hunts import _where_lead_window  # noqa: PLC0415 - cycle
    from soc_ai.store.archive import not_archived  # noqa: PLC0415 - lazy

    stmt = (
        select(Lead)
        .where(not_archived(Lead))
        .order_by(Lead.formed_at.desc(), Lead.id.desc())
        .limit(_LEAD_SCAN_LIMIT)
    )
    rows = (await db.scalars(_where_lead_window(stmt, since, until))).all()
    named = ((lead, _lead_kind(lead, value, aliases)) for lead in rows)
    return [(lead, kind) for lead, kind in named if kind is not None]


async def _observations_naming(
    db: AsyncSession,
    value: str,
    *,
    since: datetime,
    aliases: Sequence[str] = (),
    until: datetime | None = None,
) -> tuple[int, set[str], datetime | None, datetime | None, EntityNewestObservationOut | None]:
    """How many observations name *value*, the kinds they record, the first
    and last time one was written, and the newest one.

    The newest one is the newest that no analyst marked benign. When each one
    has the mark, it is the newest of all, with its mark.

    The alias rule is the leads rule: *value* matches any kind, an alias
    matches a host row only. The observations route reads the same rule.
    """
    keyed: Any = func.lower(EntityObservation.entity_key) == value.lower()
    if aliases:
        keyed = or_(
            keyed,
            and_(
                EntityObservation.entity_kind == "host",
                func.lower(EntityObservation.entity_key).in_([a.lower() for a in aliases]),
            ),
        )
    in_window: list[Any] = [EntityObservation.born_at >= since]
    if until is not None:
        in_window.append(EntityObservation.born_at <= until)
    row = (
        await db.execute(
            select(
                func.count(EntityObservation.id),
                func.min(EntityObservation.first_seen_at),
                func.max(EntityObservation.born_at),
            ).where(keyed, *in_window)
        )
    ).one()
    kinds = set(
        (
            await db.scalars(select(EntityObservation.entity_kind).where(keyed).distinct().limit(4))
        ).all()
    )
    newest = await db.scalar(
        select(EntityObservation)
        .where(keyed, *in_window)
        .order_by(
            EntityObservation.dismissed_at.isnot(None),
            EntityObservation.born_at.desc(),
            EntityObservation.id.desc(),
        )
        .limit(1)
    )
    newer = newest is not None and newest.dismissed_at is None and newest.born_at < row[2]
    return int(row[0] or 0), kinds, row[1], row[2], _newest_observation(newest, newer=newer)


def _newest_observation(
    row: EntityObservation | None, *, newer: bool
) -> EntityNewestObservationOut | None:
    if row is None:
        return None
    summary = reword_legacy_summary(row.summary, observed_at=row.observed_at, source=row.source)
    if not (summary or "").strip():
        return None
    return EntityNewestObservationOut(
        summary=str(summary).strip(),
        at=_iso_utc(row.born_at) or None,
        shadow=bool(row.shadow),
        dismissed_reason=(row.dismissed_reason or "other") if row.dismissed_at else None,
        newer_dismissed=newer,
    )


async def _newest_lead(db: AsyncSession, lead: Lead | None) -> EntityNewestLeadOut | None:
    """The state and the result of *lead*, by the rules of the Leads list."""
    from soc_ai.api.webui.routes_hunts import (  # noqa: PLC0415 - cycle
        _lead_hunt_outcome,
        _lead_hunt_state,
    )

    if lead is None:
        return None
    hunt = await db.get(Hunt, lead.hunt_id) if lead.hunt_id else None
    verdicts = (await hunt_svc.finding_verdicts(db, [hunt.id])).get(hunt.id) if hunt else None
    hunt_status, label = _lead_hunt_state(hunt, verdicts)
    return EntityNewestLeadOut(
        id=lead.id,
        status=lead.status,
        hunt_status=hunt_status,
        hunt_outcome=_lead_hunt_outcome(hunt, verdicts),
        hunt_outcome_label=label,
        findings_without_verdict=max(0, verdicts.total - verdicts.decided) if verdicts else 0,
        dismissed_reason=lead.dismissed_reason,
        closed_by_hunt_verdicts=leads_store.closed_on_verdicts(lead),
        campaign_id=(await leads_store.campaign_leads(db, [lead.id])).get(lead.id),
    )


async def _domain_machines(db: AsyncSession, value: str) -> int:
    """The address rows joined to the domain *value*, by declaration or inference."""
    folded = value.lower()
    count = await db.scalar(
        select(func.count(func.distinct(HostDossierField.dossier_id))).where(
            HostDossierField.field == "domain_membership",
            or_(
                func.lower(HostDossierField.operator_value) == folded,
                func.lower(HostDossierField.inferred_value) == folded,
            ),
        )
    )
    return int(count or 0)


async def _finding_verdicts(
    db: AsyncSession, groups: Iterable[tuple[str, int]]
) -> dict[tuple[str, int], str]:
    """The verdict on each ``(hunt id, finding ordinal)``, of the investigation that stands.

    The rule of the hunt page (:func:`hunt_svc.takes_the_finding`): a new
    investigation that failed with no verdict replaces no earlier one, so the
    earlier verdict stands. One in progress replaces it, and the finding then
    has no verdict.
    """
    wanted = set(groups)
    rows = await db.execute(
        select(
            Investigation.hunt_id,
            Investigation.finding_ordinal,
            Investigation.status,
            Investigation.verdict,
            Investigation.is_fallback,
            inv_svc.analyst_verdict_sql().label("person"),
        )
        .where(
            Investigation.hunt_id.in_({h for h, _o in wanted}),
            Investigation.finding_ordinal.is_not(None),
            inv_svc.not_backtest(),
            hunt_svc.can_stand_sql(),
        )
        .order_by(Investigation.created_at, Investigation.id)
    )
    stands: dict[tuple[str, int], str] = {}
    by_person: set[tuple[str, int]] = set()
    for row in rows.all():
        group = (str(row.hunt_id), int(row.finding_ordinal))
        if not hunt_svc.takes_the_finding(row.status, row.person, group in by_person):
            continue
        (by_person.add if row.person else by_person.discard)(group)
        judged = hunt_svc.holds_verdict(row.status, row.verdict, row.is_fallback)
        stands[group] = (row.verdict or "") if judged else ""
    return {group: verdict for group, verdict in stands.items() if verdict and group in wanted}


def _in_window(at: Any, since: datetime | None, until: datetime | None) -> bool:
    """Whether a stored time is in the window. A record with no time is out of a window."""
    stamp = _naive(at) if isinstance(at, datetime) else None
    if stamp is None:
        return False
    return (since is None or stamp >= since) and (until is None or stamp <= until)


def _open(lead: Lead) -> bool:
    return lead.status in ("open", "hunting")


def _edge(stamps: Iterable[datetime | None], *, newest: bool) -> datetime | None:
    held = [s for s in (_naive(x) for x in stamps) if s is not None]
    if not held:
        return None
    return max(held) if newest else min(held)


async def _machine_keys(
    db: AsyncSession, value: str, machine: host_machines.Membership | None
) -> list[str]:
    """*value* first, then every other key its machine is stored under.

    The addresses and names come from
    :func:`soc_ai.store.host_machines.entity_expansion`. The agent id joins
    them. A value no machine holds expands to itself only.
    """
    if machine is None:
        return [value]
    keys = await host_machines.entity_expansion(db, value)
    folded = {k.casefold() for k in keys}
    for extra in (machine.agent_id, machine.key):
        if extra and extra.casefold() not in folded:
            folded.add(extra.casefold())
            keys.append(extra)
    return keys


def _machine_name(machine: host_machines.Membership | None) -> str | None:
    """The first name the machine answers to, or ``None``."""
    if machine is None:
        return None
    return (machine.names[0] if machine.names else None) or machine.agent_name


def _entity_type(
    value: str,
    *,
    kind: Literal["ip", "host", "unknown"],
    hint: str,
    machine: bool,
    user_named: bool,
    domain_count: int,
    settings: Settings,
) -> EntityType:
    """What the value is, in the words the page uses.

    An address is internal when it is inside the configured internal ranges,
    the rule of the hunt graph and the Threats direction. The egress predicate
    of the online lookups (``is_internal_ip``) also holds every address that is
    not global, so the page called a documentation address of an attacker
    internal (walk 2026-11-23, O1).
    """
    if kind == "ip":
        return "address" if settings.network_is_internal(value) else "external_address"
    if hint == "user":
        return "user"
    if hint == "domain":
        return "domain"
    if hint == "host" or machine:
        return "host"
    if user_named:
        return "user"
    if domain_count > 0:
        return "domain"
    return "name"


def _join(names: Sequence[str]) -> str:
    return " and ".join(filter(None, (", ".join(names[:-1]), names[-1])))


def _feed_line(
    blocklist: BlocklistDB | None, value: str, entity_type: EntityType, settings: Settings
) -> str | None:
    """The feeds that list the value now. A read of the loaded files, with no request.

    The page of an address on a loaded feed did not name the feed (panel
    1.6.2, I08). The Tor exit list has its own sentence, because it names no
    threat. The operator edits the seed list by hand, so its age says nothing.
    """
    if blocklist is None:
        return None
    value = value.strip()
    try:
        if entity_type == "external_address":
            noun, hits = "address", blocklist.lookup_ip(value)
        elif entity_type in ("name", "domain") and "." in value:
            noun, hits = entity_type, blocklist.lookup_domain(value)
        else:
            return None
    except Exception:
        _LOGGER.warning("entity page: the blocklist lookup failed", exc_info=True)
        return None
    feeds = list(dict.fromkeys(feed_of_hit(hit) for hit in hits))
    if not feeds:
        return None
    lines: list[str] = []
    labels = [
        profile.label if (profile := FEED_PROFILES.get(f)) else f for f in feeds if f != "tor"
    ]
    if labels:
        words = "feed" if len(labels) == 1 else "feeds"
        verb = "lists" if len(labels) == 1 else "list"
        lines.append(f"The {words} {_join(labels)} {verb} this {noun} now.")
    if "tor" in feeds:
        lines.append(f"The Tor exit list names this {noun} now.")
    for feed in _stale_feeds(blocklist, feeds, settings):
        if feed == "internal_seed":
            continue
        days = (datetime.now(UTC) - blocklist.file_mtimes[feed]).days
        file = "feed file" if len(feeds) == 1 else f"file of {feed_with_article(feed)}"
        lines.append(f"The {file} is {days} day{'' if days == 1 else 's'} old.")
    return " ".join(lines)


@router.get("/entity/{value}", response_model=EntityOut)
async def get_entity(
    request: Request,
    value: str,
    type_: str | None = Query(None, alias="type", max_length=24),
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    settings: Settings = Depends(get_settings_dep),
) -> EntityOut:
    """One screen of an entity's history: its investigations + hunt findings,
    merged and sorted newest-first, with the leads and observations that name
    it counted. An entity we know nothing about returns an empty timeline
    (200, not 404) — "no history" is a valid answer to look at.

    ``type`` is the caller's hint for a name: ``user`` or ``domain``. A link
    from a lead knows a user is a user, and a user that shares a name with a
    machine must not open the machine. A hint the route does not know is
    ignored.

    Synth-eval rows never reach this screen: both queries EXCLUDE them (see
    their docstrings). This page narrates a host's real history — including
    ``latestVerdict``, the box's current disposition — and a planted scenario
    describes nothing that happened on the box, so exclusion beats badging
    here. The runs stay visible (badged) on their list and detail surfaces.

    A blank value is a 400. It used to answer 200 with type "unknown" and an
    empty timeline, which reads as an entity with no history.

    ``since`` and ``until`` bound the timeline and the counts by the time of
    each record: the event time of an investigation, the time of a hunt
    finding, the newest observation of a lead and the time of an
    observation. With no bound the history reads every age, and the
    observations read 30 days. The waiting count reads every age, as Needs
    you does. A window that ends before it starts answers 422 ``bad_window``.
    """
    if not value.strip():
        raise api_error(
            400,
            "empty_entity",
            "The entity is empty. Send an IP address, a host name or a user name.",
        )
    kind = _classify(value)
    hint = (type_ or "").strip().lower()
    hint = hint if hint in _HINTS else ""
    start, end = check_window(since, until)
    obs_since = (
        start
        if start is not None
        else datetime.now(UTC).replace(tzinfo=None) - timedelta(days=_OBSERVATION_DAYS)
    )
    async with request.app.state.db_sessionmaker() as db:
        # A user or a domain is not a machine, whatever a machine is called.
        machine = (
            None
            if hint in ("user", "domain")
            else await host_machines.resolve_membership(db, value)
        )
        # Every key the machine is stored under: its addresses, its names and
        # its agent. The address of a machine and its name read one set of
        # records (dogfood 2026-10-19, R4-D2). A value no machine holds
        # reads itself only.
        keys = await _machine_keys(db, value, machine)
        aliases = keys[1:]
        investigations, investigation_total, true_positives = await _investigations(
            db, keys, start, end
        )
        leads = await _leads_naming(db, value, aliases, since=start, until=end)
        (
            observed,
            observed_kinds,
            obs_first,
            obs_last,
            newest_observation,
        ) = await _observations_naming(db, value, since=obs_since, aliases=aliases, until=end)
        # The leads come newest first.
        newest_lead = await _newest_lead(db, leads[0][0] if leads else None)
        domain_count = (
            await _domain_machines(db, value)
            if kind == "host" and hint in ("", "domain") and machine is None
            else 0
        )
        entity_type = _entity_type(
            value,
            kind=kind,
            hint=hint,
            machine=machine is not None,
            user_named=("user" in observed_kinds or any(k == "user" for _, k in leads)),
            domain_count=domain_count,
            settings=settings,
        )
        findings_naming = partial(
            hunt_svc.findings_for_entity,
            value=value,
            aliases=aliases,
            # The hosts of a finding are internal hosts. A user, an external
            # address and a domain are in its title only (HHC-11). A name with
            # a dot can be a domain that no record knows.
            named_in_title=entity_type in ("user", "external_address", "domain", "name"),
            domain=entity_type in ("domain", "name"),
        )
        findings = await findings_naming(db, scan_limit=_HUNT_SCAN_LIMIT)
        judged = await _finding_verdicts(db, [(f["hunt_id"], f["ordinal"]) for f in findings])
        waiting, waiting_direct = await _waiting(request, db, keys, findings_naming)
    if start is not None or end is not None:
        findings = [f for f in findings if _in_window(f.get("ts"), start, end)]
    host_key = machine.key if machine is not None else None
    host_ip = machine.primary_ip if machine is not None and kind == "host" else None

    items: list[EntityTimelineItem] = []
    for inv in investigations:
        items.append(
            EntityTimelineItem(
                # The time of the event that the investigation judges, the
                # time the Investigations list shows (AB2).
                ts=_iso_utc(inv.event_at or inv.created_at),
                kind="investigation",
                title=inv.rule_name or inv.summary or "Investigation",
                verdict=_verdict(inv.verdict),
                confidence=inv.confidence,
                link=f"/app/investigation/{inv.id}",
            )
        )
    for f in findings:
        items.append(
            EntityTimelineItem(
                ts=_iso_utc(f["ts"]),
                kind="hunt_finding",
                title=f["title"] or f["hunt_objective"] or "Hunt finding",
                severity=_sev(f["severity"]),
                category=f["category"],
                finding_verdict=judged.get((f["hunt_id"], f["ordinal"])),
                link=f"/app/hunts/{f['hunt_id']}",
            )
        )
    # Merge newest-first. ``ts`` is a tz-aware ISO string; a blank (no timestamp)
    # sorts last. String sort of ISO-8601 is chronological.
    items.sort(key=lambda it: it.ts, reverse=True)

    stamps_first: list[datetime | None] = [inv.created_at for inv in investigations]
    stamps_first += [f["ts"] for f in findings]
    stamps_first += [lead.formed_at for lead, _ in leads]
    stamps_last = list(stamps_first)
    # The time of the last change in force: the Undo of a bulk Dismiss moves
    # ``updated_at``, the change token, and not this time.
    stamps_last += [leads_store.changed_at(lead) for lead, _ in leads]
    first_seen = _edge([*stamps_first, obs_first], newest=False)
    last_seen = _edge([*stamps_last, obs_last], newest=True)

    return EntityOut(
        value=value,
        kind=kind,
        type=entity_type,
        host_ip=host_ip,
        host_key=host_key,
        host_name=_machine_name(machine),
        machine_keys=keys,
        timeline=items,
        first_seen=_iso_utc(first_seen) or None,
        last_seen=_iso_utc(last_seen) or None,
        domain_machines=domain_count if entity_type == "domain" else None,
        window_since=_iso_utc(start) or None,
        window_until=_iso_utc(end) or None,
        feed_line=_feed_line(loaded_blocklist(request.app.state), value, entity_type, settings),
        summary=EntitySummaryOut(
            investigationCount=investigation_total,
            huntFindingCount=len(findings),
            # investigations came back newest-first.
            latestVerdict=(_verdict(investigations[0].verdict) if investigations else None),
            truePositiveCount=true_positives,
            leadCount=len(leads),
            openLeadCount=sum(1 for lead, _ in leads if _open(lead)),
            observationCount=observed,
            newestObservation=newest_observation,
            newestLead=newest_lead,
            waitingCount=waiting,
            waitingDirect=waiting_direct,
        ),
    )


# ---------------------------------------------------------------------------
# Entity links: what an investigation names, and where each one opens
# ---------------------------------------------------------------------------


def _entity_href(value: str, entity_type: str, host_key: str | None) -> str:
    """The in-app path for one entity. A machine opens its page directly."""
    if host_key:
        return f"/hosts/{quote(host_key, safe='')}"
    suffix = f"?type={entity_type}" if entity_type in ("user", "domain") else ""
    return f"/entity/{quote(value, safe='')}{suffix}"


async def entity_refs(
    db: AsyncSession,
    settings: Settings,
    named: Sequence[tuple[str, str, str | None]],
) -> list[EntityRefOut]:
    """Resolve what a record names into links.

    *named* holds ``(value, role, type_hint)`` triples: ``role`` is where the
    record names the value, and ``type_hint`` is ``user``, ``domain`` or
    ``host`` when the record knows it, else ``None``. A value named twice keeps
    its first role. A blank value is skipped.
    """
    out: list[EntityRefOut] = []
    seen: set[str] = set()
    for raw, role, hint in named:
        value = (raw or "").strip()
        if not value or value == "-" or value.casefold() in seen:
            continue
        seen.add(value.casefold())
        if _is_ip(value):
            entity_type = "address" if settings.network_is_internal(value) else "external_address"
        elif hint in ("user", "domain"):
            entity_type = hint
        else:
            entity_type = "host"
        held = (
            None
            if entity_type in ("user", "domain", "external_address")
            else await host_machines.resolve_membership(db, value)
        )
        host_key = held.key if held is not None else None
        out.append(
            EntityRefOut(
                value=value,
                type=entity_type,
                role=role,
                host_key=host_key,
                href=_entity_href(value, entity_type, host_key),
            )
        )
    return out


async def investigation_entities(
    db: AsyncSession,
    settings: Settings,
    *,
    src: str | None,
    dst: str | None,
    reporter: str | None,
    subject: dict[str, Any] | None,
) -> list[EntityRefOut]:
    """Every entity one investigation names: both ends of the flow, the
    reporting host, and the entities of the lead a promoted run came from."""
    named: list[tuple[str, str, str | None]] = [
        (src or "", "source", None),
        (dst or "", "destination", None),
        (reporter or "", "reporter", "host"),
    ]
    lead_id = (subject or {}).get("lead_id") if isinstance(subject, dict) else None
    if isinstance(lead_id, int):
        lead = await db.get(Lead, lead_id)
        if lead is not None:
            for kind, key in _lead_pairs(lead):
                named.append((key, "lead", "user" if kind == "user" else None))
    return await entity_refs(db, settings, named)


# ---------------------------------------------------------------------------
# The palette's server half
# ---------------------------------------------------------------------------


class EntitySearchHitOut(BaseModel):
    """One palette hit the client cannot find in the lists it holds.

    ``label`` is the first line and ``detail`` the second. Two hits never
    share both: the detail names the source, the type or the id.
    """

    type: Literal["user", "domain", "address", "external_address", "hunt"]
    value: str
    label: str
    detail: str
    href: str


class EntitySearchOut(BaseModel):
    q: str
    hits: list[EntitySearchHitOut]


def _hunt_detail(hunt: Hunt, outcome_words: str | None = None) -> str:
    """The second line of a hunt hit: its id and its outcome.

    The outcome is the label of the hunt list ("3 confirmed · 1 not judged ·
    of 4 threat findings"). Without one the line names the run status.
    """
    if outcome_words:
        return f"Hunt {hunt.id} · {outcome_words}"
    status = {"complete": "finished", "running": "running", "error": "failed"}.get(
        hunt.status, hunt.status
    )
    return f"Hunt {hunt.id} · {status}"


def _hunt_outcome_words(hunt: Hunt, verdicts: Any) -> str | None:
    """The outcome label of one hunt, the words of the hunt list, or None."""
    from soc_ai.api.webui import routes_hunts  # noqa: PLC0415 - cycle
    from soc_ai.hunting import outcome as hunt_outcome  # noqa: PLC0415 - lazy

    try:
        _threats, outcome, _headline = routes_hunts._outcome_of(hunt, verdicts)
        words = hunt_outcome.outcome_label(outcome, routes_hunts._phase_counts(hunt, verdicts))
    except Exception:  # a malformed stored report costs the words, not the hit
        _LOGGER.warning("palette: the outcome of hunt %s did not read", hunt.id, exc_info=True)
        return None
    return words or None


def _hunt_label(hunt: Hunt, names: dict[str, str] | None = None) -> str:
    """The first line of a hunt hit: the plain title of the hunt list.

    The palette printed the whole objective. A lead hunt's objective is a
    13-line prompt for the model, and one result filled the panel (review
    2026-11-12). The title is one line: "Lead 49 hunt: 10.20.30.5", or the
    first line of an analyst's objective. ``names`` maps an address to the
    host name of the Hosts data, as on the hunt list.
    """
    from soc_ai.api.webui.routes_hunts import objective_headline  # noqa: PLC0415 - cycle

    title = " ".join(objective_headline(hunt.objective or "", names).split())
    return title or hunt.id


@router.get("/search/entities", response_model=EntitySearchOut)
async def search_entities(
    request: Request,
    q: str = Query("", max_length=253),
    settings: Settings = Depends(get_settings_dep),
) -> EntitySearchOut:
    """Users, domains, addresses and hunts that match *q*, for the palette.

    - A user is a key a lead or an observation records as an account.
    - A domain is a value of a machine's domain membership.
    - An address is an end of an investigation's flow that no machine holds,
      or the query itself when it is a whole address that no machine holds.
    - A hunt matches on its id or its objective.

    Machines are not here: the palette asks ``GET /hosts`` for them, so the
    palette and the Hosts list give one answer. Case is ignored. A query under
    two characters answers no hits.
    """
    from soc_ai.api.webui import routes_hunts  # noqa: PLC0415 - cycle

    needle = q.strip()
    if len(needle) < _SEARCH_MIN:
        return EntitySearchOut(q=needle, hits=[])
    folded = needle.casefold()
    like = f"%{folded}%"
    hits: list[EntitySearchHitOut] = []
    async with request.app.state.db_sessionmaker() as db:
        # Users: the account keys leads and observations record.
        users: dict[str, str] = {}
        for lead in (
            await db.scalars(select(Lead).order_by(Lead.formed_at.desc()).limit(_LEAD_SCAN_LIMIT))
        ).all():
            for kind, key in _lead_pairs(lead):
                if kind == "user" and folded in key.casefold() and key.casefold() not in users:
                    users[key.casefold()] = f"{key}|Account named in lead {lead.id}"
        for key in (
            await db.scalars(
                select(EntityObservation.entity_key)
                .where(
                    EntityObservation.entity_kind == "user",
                    func.lower(EntityObservation.entity_key).like(like),
                )
                .distinct()
                .limit(_SEARCH_CAP)
            )
        ).all():
            users.setdefault(key.casefold(), f"{key}|Account with observations")
        for packed in list(users.values())[:_SEARCH_CAP]:
            key, detail = packed.split("|", 1)
            hits.append(
                EntitySearchHitOut(
                    type="user",
                    value=key,
                    label=key,
                    detail=f"User · {detail}",
                    href=_entity_href(key, "user", None),
                )
            )

        # Domains: what machines are joined to.
        domains: dict[str, str] = {}
        for op, inferred in (
            await db.execute(
                select(HostDossierField.operator_value, HostDossierField.inferred_value)
                .where(
                    HostDossierField.field == "domain_membership",
                    or_(
                        func.lower(HostDossierField.operator_value).like(like),
                        func.lower(HostDossierField.inferred_value).like(like),
                    ),
                )
                .limit(200)
            )
        ).all():
            for candidate in (op, inferred):
                text = str(candidate or "").strip()
                if text and folded in text.casefold():
                    domains.setdefault(text.casefold(), text)
        for text in list(domains.values())[:_SEARCH_CAP]:
            joined = await _domain_machines(db, text)
            hits.append(
                EntitySearchHitOut(
                    type="domain",
                    value=text,
                    label=text,
                    detail=f"Domain · {joined} address{'es' if joined != 1 else ''} joined",
                    href=_entity_href(text, "domain", None),
                )
            )

        # Addresses no machine holds: the ones investigations name.
        addresses: list[str] = []
        if _is_ip(needle):
            addresses.append(str(ipaddress.ip_address(needle)))
        for src, dst in (
            await db.execute(
                select(Investigation.src_ip, Investigation.dest_ip)
                .where(
                    or_(
                        Investigation.src_ip.like(f"{needle}%"),
                        Investigation.dest_ip.like(f"{needle}%"),
                    ),
                    Investigation.is_synth_eval.is_(False),
                )
                .order_by(Investigation.created_at.desc())
                .limit(200)
            )
        ).all():
            for ip in (src, dst):
                if ip and str(ip).startswith(needle) and ip not in addresses:
                    addresses.append(str(ip))
        shown = 0
        for ip in addresses:
            if shown >= _SEARCH_CAP:
                break
            if await host_machines.resolve_membership(db, ip) is not None:
                continue
            internal = settings.network_is_internal(ip)
            hits.append(
                EntitySearchHitOut(
                    type="address" if internal else "external_address",
                    value=ip,
                    label=ip,
                    detail=(
                        "Internal address · no machine holds it"
                        if internal
                        else "External address · outside the internal ranges"
                    ),
                    href=_entity_href(ip, "address", None),
                )
            )
            shown += 1

        # Hunts: the id, whole or in part, or the objective. The hit shows the
        # title and the outcome, never the prompt.
        found = (
            await db.scalars(
                select(Hunt)
                .where(
                    or_(
                        func.lower(Hunt.id).like(like),
                        func.lower(Hunt.objective).like(like),
                    ),
                    Hunt.is_synth_eval.is_(False),
                )
                .order_by(Hunt.created_at.desc())
                .limit(_SEARCH_CAP)
            )
        ).all()
        verdicts = await hunt_svc.finding_verdicts(db, [h.id for h in found])
        names = await routes_hunts.host_names_for(
            db,
            [h.objective or "" for h in found],
            min_confidence=routes_hunts.title_confidence(settings),
        )
        for hunt in found:
            hits.append(
                EntitySearchHitOut(
                    type="hunt",
                    value=hunt.id,
                    label=_hunt_label(hunt, names),
                    detail=_hunt_detail(hunt, _hunt_outcome_words(hunt, verdicts.get(hunt.id))),
                    href=f"/hunts/{quote(hunt.id, safe='')}",
                )
            )
    return EntitySearchOut(q=needle, hits=hits)


__all__ = [
    "EntityOut",
    "EntitySearchOut",
    "entity_refs",
    "get_entity",
    "investigation_entities",
    "search_entities",
]
