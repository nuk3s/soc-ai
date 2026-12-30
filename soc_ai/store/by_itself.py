"""What soc-ai did by itself in a time range: the work that no person started.

``GET /by-itself`` serves this record. No page answered the question "What did
soc-ai do by itself?", and the bell mixes this work with the work of persons.
Each number here is a read of the store. Nothing reads the grid.

The types of work, and the record and the time of each:

* ``investigation``: an investigation that the automatic triage started, by
  its start. The actor is the scheduler or the Oracle retry queue.
* ``acknowledge``: an ``auto_ack`` event with ``success`` in one of those
  investigations. The event holds no time, so the end of the investigation
  dates it. A false positive verdict with no such event closed nothing in
  Security Onion, so it is not here.
* ``campaign``: a ``formed`` change of a campaign that is still active. A
  merged or withdrawn campaign is on no list.
* ``hunt_schedule``, ``hunt_lead`` and ``hunt_campaign``: a hunt that a
  schedule, the lead loop or the campaign loop started, by its start, with
  how it ended.
* ``lead_opened``: a lead, by ``formed_at``. A fleet condition is no lead.
* ``lead_closed``: a close that the settle rule or the verdicts of a hunt
  signed, by the time of that decision. It counts also when an analyst opened
  the lead again later.

An investigation that the rule prior closed is work of the triage too: no
model read the alert, but the investigation is on the list with its verdict.

The page that lists a type can filter on another time than the time of the
work: Campaigns reads the last event, and Leads reads the newest observation
or the dismissal. A state can also change after the work. So each row holds
where its page finds the work now (:class:`Listed`), and the route makes the
link from it.

The work of a person stays out: an investigation, a sweep or a hunt that a
person started, the acknowledges of those investigations, and a lead that
closed because the analyst decided its campaign. A lead that a changed
verdict closed stays out too: its record does not say who changed the
verdict. A backtest and an evaluation are measurements, so they stay out.

Three more types of work of soc-ai stay out, because a person or another
record started them: an automatic acknowledge in an investigation that a
person started, a hunt of the catalog, and an investigation that a hunt opened
(the actor ``system:hunt``).

:data:`UNKNOWN` names each type of work of soc-ai that the counts leave out.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import and_, case, false, func, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.campaigns.decisions import CHANGE_FORMED
from soc_ai.campaigns.facts import chunked
from soc_ai.hunting.campaign_hunt import CAMPAIGN_HUNT_ACTOR
from soc_ai.hunting.hunt_words import hunt_title, lead_entities
from soc_ai.hunting.outcome import public_outcome
from soc_ai.oracle.retry import STARTED_BY as ORACLE_RETRY_ACTOR
from soc_ai.store import first_line as first_line_svc
from soc_ai.store import hunts as hunts_svc
from soc_ai.store import leads as leads_svc
from soc_ai.store.archive import is_archived, row_is_archived
from soc_ai.store.models import (
    Campaign,
    CampaignChange,
    EntityObservation,
    Hunt,
    Investigation,
    InvestigationEvent,
    Lead,
)

INVESTIGATION = "investigation"
ACKNOWLEDGE = "acknowledge"
CAMPAIGN = "campaign"
HUNT_SCHEDULE = "hunt_schedule"
HUNT_LEAD = "hunt_lead"
HUNT_CAMPAIGN = "hunt_campaign"
LEAD_OPENED = "lead_opened"
LEAD_CLOSED = "lead_closed"

# The names that one row states.
SUBJECTS_MAX = 5

# The work that the counts leave out. The store holds no record of the first
# three: the alerts that a sweep checked, the verdicts that a newer one
# superseded, and the time of each acknowledge that an alert inherited. The
# store holds the last three, and the module text says why they stay out.
UNKNOWN: tuple[str, ...] = (
    "alerts_checked",
    "superseded_verdicts",
    "inherited_acknowledge_times",
    "acknowledges_in_person_investigations",
    "catalog_hunts",
    "hunt_opened_investigations",
)

# The actors of the investigations that no person started. The actor of a
# sweep that a person starts is "auto-triage:<user name>".
SCHEDULER_ACTOR = "auto-triage:scheduler"
_TRIAGE_ACTORS = (SCHEDULER_ACTOR, ORACLE_RETRY_ACTOR)
# The hands that soc-ai closes a lead with.
_LEAD_CLOSE_ACTORS = frozenset({leads_svc.AUTO_HUNT_ACTOR, leads_svc.SYSTEM_HUNT_ACTOR})
_LEAD_CLOSE_ACTIONS = frozenset({"closed_by_hunt", "dismissed", "promoted"})

# The ending of a hunt comes from its report. The newest hunts of a type get
# one, and the others count as ENDING_NOT_READ, so the endings add up to the
# count of the row.
ENDINGS_MAX = 500
ENDING_NOT_READ = "not_read"


@dataclass(frozen=True)
class Listed:
    """Where the page of a type finds the counted work now."""

    # The first and the last time that the filter of the page must hold, on
    # the clock of that page. Naive UTC.
    first: datetime
    last: datetime
    # Each item still has the state that the page filters on: the verdict
    # false positive, or a closed lead.
    in_state: bool = True


@dataclass(frozen=True)
class WorkRow:
    """One type of work in the range. ``at`` is naive UTC, the clock of the store."""

    type: str
    # The time of the last event of the type in the range.
    at: datetime
    count: int
    # At most SUBJECTS_MAX names, the newest first, each name one time.
    subjects: list[str]
    # How many different names the work has.
    subjects_total: int
    listed: Listed
    # How many of ``count`` are in the archive now. The page lists them in its
    # Archived view only.
    archived: int = 0
    # Hunts only: how many ended with each outcome (soc_ai.hunting.outcome.OUTCOMES).
    endings: dict[str, int] = field(default_factory=dict)


def _within(column: Any, since: datetime | None, until: datetime | None) -> list[Any]:
    """The bounds of the range on a time column. Both ends are in the range."""
    out: list[Any] = []
    if since is not None:
        out.append(column >= since)
    if until is not None:
        out.append(column <= until)
    return out


def _names(values: Iterable[str | None]) -> tuple[list[str], int]:
    """The first names of a list and the count of the different ones. An empty name is none."""
    found = list(dict.fromkeys(v.strip() for v in values if v and v.strip()))
    return found[:SUBJECTS_MAX], len(found)


def _by_triage() -> list[Any]:
    """The investigations that the automatic triage started, evaluations left out."""
    return [Investigation.started_by.in_(_TRIAGE_ACTORS), Investigation.is_synth_eval.is_(False)]


def _each(condition: Any) -> Any:
    """1 when the condition is true for each record of a group, else 0."""
    return func.min(case((condition, 1), else_=0))


# Where Investigations finds the records of a group. The page filters on the start.
_INVESTIGATIONS_LISTED = (
    func.min(Investigation.created_at),
    func.max(Investigation.created_at),
    _each(
        and_(Investigation.verdict == "false_positive", Investigation.is_fallback.isnot(True)),
    ),
    func.sum(case((is_archived(Investigation), 1), else_=0)),
)


def _rule_row(type_: str, rows: Sequence[Any]) -> WorkRow | None:
    """The row of a read that groups by rule, newest first.

    Each group is (rule name, count, last time, *_INVESTIGATIONS_LISTED).
    """
    if not rows:
        return None
    subjects, total = _names(row[0] for row in rows)
    listed = Listed(
        min(row[3] for row in rows),
        max(row[4] for row in rows),
        in_state=all(row[5] for row in rows),
    )
    return WorkRow(
        type_,
        rows[0][2],
        sum(int(row[1]) for row in rows),
        subjects,
        total,
        listed,
        archived=sum(int(row[6]) for row in rows),
    )


async def _investigated(
    db: AsyncSession, since: datetime | None, until: datetime | None
) -> WorkRow | None:
    last = func.max(Investigation.created_at)
    rows = await db.execute(
        select(
            Investigation.rule_name,
            func.count(Investigation.id),
            last,
            *_INVESTIGATIONS_LISTED,
        )
        .where(*_by_triage(), *_within(Investigation.created_at, since, until))
        .group_by(Investigation.rule_name)
        .order_by(last.desc(), Investigation.rule_name)
    )
    return _rule_row(INVESTIGATION, rows.all())


async def _acknowledged(
    db: AsyncSession, since: datetime | None, until: datetime | None
) -> WorkRow | None:
    ended = func.coalesce(Investigation.finished_at, Investigation.created_at)
    last = func.max(ended)
    # The CASE reads the flag on this event type only. PostgreSQL can evaluate
    # the terms in any order, and the "success" of another type may be no boolean.
    succeeded = case(
        (
            InvestigationEvent.kind == "auto_ack",
            InvestigationEvent.payload["success"].as_boolean(),
        ),
        else_=false(),
    )
    rows = await db.execute(
        select(
            Investigation.rule_name,
            func.count(InvestigationEvent.id),
            last,
            *_INVESTIGATIONS_LISTED,
        )
        .join(InvestigationEvent, InvestigationEvent.investigation_id == Investigation.id)
        .where(
            *_by_triage(),
            *_within(ended, since, until),
            InvestigationEvent.kind == "auto_ack",
            succeeded == true(),
        )
        .group_by(Investigation.rule_name)
        .order_by(last.desc(), Investigation.rule_name)
    )
    return _rule_row(ACKNOWLEDGE, rows.all())


async def _campaigns(
    db: AsyncSession, since: datetime | None, until: datetime | None
) -> WorkRow | None:
    rows = (
        await db.execute(
            select(Campaign, CampaignChange.created_at)
            .join(Campaign, Campaign.id == CampaignChange.campaign_id)
            .where(
                CampaignChange.type == CHANGE_FORMED,
                Campaign.status == "active",
                *_within(CampaignChange.created_at, since, until),
            )
            .order_by(CampaignChange.created_at.desc(), CampaignChange.id.desc())
        )
    ).all()
    if not rows:
        return None
    campaigns = [campaign for campaign, _at in rows]
    subjects, total = _names(campaign.title for campaign in campaigns)
    # GET /campaigns filters on the last event, and a campaign can form from
    # events that are older than the range.
    events = [campaign.last_event for campaign in campaigns]
    return WorkRow(
        CAMPAIGN,
        rows[0][1],
        len(rows),
        subjects,
        total,
        Listed(min(events), max(events)),
        archived=sum(1 for campaign in campaigns if row_is_archived(campaign)),
    )


_HUNT_STARTERS: tuple[tuple[str, Any], ...] = (
    (HUNT_SCHEDULE, Hunt.starter == "schedule"),
    # A lead hunt that an analyst starts has the same starter and a user name.
    (HUNT_LEAD, and_(Hunt.starter == "lead", Hunt.started_by == leads_svc.AUTO_HUNT_ACTOR)),
    (HUNT_CAMPAIGN, and_(Hunt.starter == "campaign", Hunt.started_by == CAMPAIGN_HUNT_ACTOR)),
)


async def _endings(db: AsyncSession, hunts: Sequence[tuple[str, str]]) -> dict[str, int]:
    """How many of the hunts ended with each outcome, by the rule of the Hunts page.

    ``hunts`` holds (id, status), the newest first.
    """
    read = hunts[:ENDINGS_MAX]
    ids = [hunt_id for hunt_id, _status in read]
    inputs = await hunts_svc.outcome_inputs(db, ids)
    verdicts = await hunts_svc.finding_verdicts(db, ids)
    out: dict[str, int] = {}
    for hunt_id, status in read:
        report = inputs.get(hunt_id) or hunts_svc.OutcomeInputs([], "")
        outcome = public_outcome(
            status, report.findings, report.narrative, verdicts.get(hunt_id), report.assessment
        )
        out[outcome] = out.get(outcome, 0) + 1
    if len(hunts) > len(read):
        out[ENDING_NOT_READ] = len(hunts) - len(read)
    return out


async def _hunt_titles(db: AsyncSession, objectives: Sequence[str], settings: Any) -> list[str]:
    """The title of each hunt. An address with a host name in the Hosts data reads as the name."""
    values = [v for o in objectives if (lead := lead_entities(o)) is not None for v in lead[1]]
    labels = await first_line_svc.labels_for_settings(db, values, settings) if values else {}
    names = {value: label.name for value, label in labels.items() if label.name}
    return [hunt_title(objective, names=names) for objective in objectives]


async def _hunts(
    db: AsyncSession, since: datetime | None, until: datetime | None, settings: Any
) -> list[WorkRow]:
    out: list[WorkRow] = []
    for type_, started in _HUNT_STARTERS:
        rows = (
            await db.execute(
                select(Hunt.id, Hunt.status, Hunt.objective, Hunt.created_at, Hunt.archived_at)
                .where(
                    started,
                    Hunt.is_synth_eval.is_(False),
                    *_within(Hunt.created_at, since, until),
                )
                .order_by(Hunt.created_at.desc(), Hunt.id.desc())
            )
        ).all()
        if not rows:
            continue
        # One schedule starts the same objective many times: it is one subject.
        objectives = list(dict.fromkeys(str(row.objective) for row in rows))
        titles = await _hunt_titles(db, objectives[:SUBJECTS_MAX], settings)
        out.append(
            WorkRow(
                type_,
                rows[0][3],
                len(rows),
                _names(titles)[0],
                len(objectives),
                Listed(rows[-1].created_at, rows[0].created_at),
                archived=sum(1 for row in rows if row.archived_at is not None),
                endings=await _endings(db, [(str(row.id), str(row.status)) for row in rows]),
            )
        )
    return out


async def _leads_listed(
    db: AsyncSession, leads: Sequence[Lead], since: datetime | None, until: datetime | None
) -> Listed:
    """Where the Leads tab finds the leads.

    The rule of ``routes_hunts._where_lead_window``: the newest observation,
    or the formation of a lead with none, or the time of a dismissal. A
    promoted lead has no such time of its close. One time of a lead in the
    range is enough, so another time adds nothing to the span.
    """
    newest: dict[int, datetime] = {}
    for chunk in chunked([int(lead.id) for lead in leads]):
        seen = await db.execute(
            select(EntityObservation.lead_id, func.max(EntityObservation.born_at))
            .where(EntityObservation.lead_id.in_(chunk))
            .group_by(EntityObservation.lead_id)
        )
        newest.update({int(lead_id): at for lead_id, at in seen.all()})
    times: list[datetime] = []
    for lead in leads:
        own = [newest.get(int(lead.id), lead.formed_at)]
        if lead.status == "dismissed" and lead.dismissed_at is not None:
            own.append(lead.dismissed_at)
        inside = [
            at for at in own if (since is None or at >= since) and (until is None or at <= until)
        ]
        times.append((inside or own)[0])
    return Listed(
        min(times),
        max(times),
        in_state=all(lead.status in leads_svc.CLOSED_STATUSES for lead in leads),
    )


async def _lead_row(
    db: AsyncSession,
    type_: str,
    found: Sequence[tuple[datetime, Lead]],
    since: datetime | None,
    until: datetime | None,
    settings: Any,
) -> WorkRow | None:
    """The row of (time, lead) pairs, the newest first."""
    if not found:
        return None
    leads = list({int(lead.id): lead for _at, lead in found}.values())
    shown = leads[:SUBJECTS_MAX]
    titles = await leads_svc.lead_titles(db, shown, settings)
    return WorkRow(
        type_,
        found[0][0],
        len(found),
        [titles[int(lead.id)] for lead in shown],
        len(leads),
        await _leads_listed(db, leads, since, until),
        archived=sum(1 for _at, lead in found if row_is_archived(lead)),
    )


async def _leads_opened(
    db: AsyncSession, since: datetime | None, until: datetime | None, settings: Any
) -> WorkRow | None:
    rows = await db.scalars(
        select(Lead)
        .where(Lead.status != "fleet_condition", *_within(Lead.formed_at, since, until))
        .order_by(Lead.formed_at.desc(), Lead.id.desc())
    )
    found = [(r.formed_at, r) for r in rows.all() if not leads_svc.formed_from_backtest(r)]
    return await _lead_row(db, LEAD_OPENED, found, since, until, settings)


def _closes_of(lead: Lead) -> list[datetime]:
    """The times at which soc-ai closed the lead."""
    out: list[datetime] = []
    for entry in leads_svc.decisions_of(lead):
        if entry.get("by") not in _LEAD_CLOSE_ACTORS:
            continue
        if entry.get("action") not in _LEAD_CLOSE_ACTIONS:
            continue
        try:
            out.append(datetime.fromisoformat(str(entry.get("at"))).replace(tzinfo=None))
        except ValueError:
            continue
    return out


async def _leads_closed(
    db: AsyncSession, since: datetime | None, until: datetime | None, settings: Any
) -> WorkRow | None:
    # A close writes ``updated_at``, and no later write moves it back. So a
    # lead with no change since the start of the range has no close in it.
    rows = await db.scalars(
        select(Lead).where(
            or_(Lead.decisions_json.is_not(None), Lead.dismissed_at.is_not(None)),
            *_within(Lead.updated_at, since, None),
        )
    )
    found = [
        (at, lead)
        for lead in rows.all()
        for at in _closes_of(lead)
        if (since is None or at >= since) and (until is None or at <= until)
        if not leads_svc.formed_from_backtest(lead)
    ]
    found.sort(key=lambda pair: (pair[0], pair[1].id), reverse=True)
    return await _lead_row(db, LEAD_CLOSED, found, since, until, settings)


async def work_rows(
    db: AsyncSession,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    settings: Any = None,
) -> list[WorkRow]:
    """One row for each type of work that soc-ai did by itself in the range, the newest first.

    The bounds are naive UTC, both in the range, and None is no bound. A type
    with no work has no row. ``settings`` holds the confidence that a host
    name needs before a title states it.
    """
    rows = [
        await _investigated(db, since, until),
        await _acknowledged(db, since, until),
        await _campaigns(db, since, until),
        *await _hunts(db, since, until, settings),
        await _leads_opened(db, since, until, settings),
        await _leads_closed(db, since, until, settings),
    ]
    return sorted((r for r in rows if r is not None), key=lambda r: r.at, reverse=True)
