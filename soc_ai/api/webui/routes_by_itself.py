"""``GET /by-itself``: what soc-ai did by itself in the time range of the page.

:mod:`soc_ai.store.by_itself` holds the rules: which record is the work of
soc-ai, and which is the work of a person. This module gives each type of
work the address of the page that lists it.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Literal
from urllib.parse import urlencode

from fastapi import Query, Request
from pydantic import BaseModel, Field

from soc_ai.api.bounds import TIME_MIN, StoreTime, check_window
from soc_ai.api.webui._shared import _iso_utc, _iso_z, router
from soc_ai.store import by_itself
from soc_ai.store.auth import utcnow

WorkType = Literal[
    "investigation",
    "acknowledge",
    "campaign",
    "hunt_schedule",
    "hunt_lead",
    "hunt_campaign",
    "lead_opened",
    "lead_closed",
]

# The page that lists each type of work, with its filter. The window follows.
# _href changes the filter when the page would hide the counted work.
_PAGES: dict[str, tuple[str, dict[str, str]]] = {
    by_itself.INVESTIGATION: ("/investigations", {"clock": "investigated"}),
    by_itself.ACKNOWLEDGE: (
        "/investigations",
        {"verdict": "false_positive", "clock": "investigated"},
    ),
    by_itself.CAMPAIGN: ("/campaigns", {}),
    by_itself.HUNT_SCHEDULE: ("/hunts", {"tab": "hunts", "kind": "scheduled"}),
    by_itself.HUNT_LEAD: ("/hunts", {"tab": "hunts", "kind": "lead"}),
    by_itself.HUNT_CAMPAIGN: ("/hunts", {"tab": "hunts", "kind": "campaign"}),
    by_itself.LEAD_OPENED: ("/hunts", {"tab": "leads", "leads": "all"}),
    by_itself.LEAD_CLOSED: ("/hunts", {"tab": "leads", "leads": "closed"}),
}
# The spans that each of those pages offers as a preset. A preset moves with
# the clock, so the link shows the same range as the page that it left.
_PRESETS = {1: "24h", 7: "7d", 30: "30d"}
# The page computes its bound a moment before the server reads the clock.
_PRESET_MARGIN = timedelta(minutes=5)


class ByItselfRowOut(BaseModel):
    """One type of work in the range."""

    type: WorkType
    # The time of the last such event in the range. ISO-8601 with an offset.
    at: str
    count: int
    # At most five names, the newest first: rules, campaigns, hunts or leads.
    subjects: list[str]
    # How many different names the work has. The console states the rest.
    subjectsTotal: int
    # Hunts only: the count of each outcome, in the words of `outcome` on
    # GET /hunts. `not_read` counts the hunts past the newest 500.
    endings: dict[str, int] = Field(default_factory=dict)
    # How many of `count` are in the archive now. The page of ``href`` leaves
    # them out unless each one is archived, so the console states this count.
    archived: int = 0
    # The page of the console that lists the work. The range is the same, or
    # wider when the page filters on another time than ``at``. The page is the
    # Archived view when ``archived`` equals ``count``.
    href: str


class ByItselfOut(BaseModel):
    """The counts of the range, and one row for each type with a count."""

    investigated: int = 0
    # The alerts that an automatic acknowledge closed in Security Onion.
    closed: int = 0
    campaigns: int = 0
    # The sum of the three hunt types.
    hunts: int = 0
    leadsOpened: int = 0
    leadsClosed: int = 0
    rows: list[ByItselfRowOut] = Field(default_factory=list)
    # The work of soc-ai that the counts leave out: soc_ai.store.by_itself.UNKNOWN.
    unknown: list[str] = Field(default_factory=lambda: list(by_itself.UNKNOWN))


def _window(since: datetime | None, until: datetime | None, now: datetime) -> dict[str, str]:
    """The range as the address of a page holds it. Naive UTC bounds.

    A custom range needs both ends. The start of a range with none is the
    earliest time that a route accepts, because Hunts has no preset for all.
    """
    if since is not None and until is None:
        span = now - since
        days = round(span / timedelta(days=1))
        if days in _PRESETS and abs(span - timedelta(days=days)) <= _PRESET_MARGIN:
            return {"range": _PRESETS[days]}
    return {
        "range": "custom",
        "from": _iso_z(since or TIME_MIN) or "",
        "to": _iso_z(until or now.replace(tzinfo=UTC)) or "",
    }


def _href(row: by_itself.WorkRow, since: datetime | None, until: datetime | None) -> str:
    """The address of the page that lists the work of the row.

    The page can filter on another time than the time of the work: a campaign
    forms today from the events of last week. The window then grows until it
    holds the counted work, and no more. A state that changed later drops its
    filter: a lead that an analyst opened again is not on the Closed tab. Work
    that is all in the archive opens the Archived view. No page lists live and
    archived work together, so ``archived`` states the part that the page hides.
    """
    path, query = _PAGES[row.type]
    query = dict(query)
    listed = row.listed
    if not listed.in_state:
        if row.type == by_itself.ACKNOWLEDGE:
            del query["verdict"]
        elif row.type == by_itself.LEAD_CLOSED:
            query["leads"] = "all"
    if row.archived == row.count:
        leads = row.type in (by_itself.LEAD_OPENED, by_itself.LEAD_CLOSED)
        query["leads_archived" if leads else "archived"] = "only"
    start = None if since is None else min(since, listed.first)
    end = None if until is None else max(until, listed.last)
    window = _window(start, end, max(utcnow(), listed.last))
    return f"{path}?{urlencode({**query, **window})}"


@router.get("/by-itself", response_model=ByItselfOut)
async def what_soc_ai_did_by_itself(
    request: Request,
    since: StoreTime | None = Query(default=None),
    until: StoreTime | None = Query(default=None),
) -> ByItselfOut:
    """What soc-ai did in the range with no person, from the store only.

    ``since`` and ``until`` bound the time of the work, and both ends are in
    the range. The work of a person, a backtest and an evaluation stay out:
    also a sweep that a person started, with its acknowledges.
    """
    start, end = check_window(since, until)
    async with request.app.state.db_sessionmaker() as db:
        rows = await by_itself.work_rows(
            db, since=start, until=end, settings=request.app.state.settings
        )
    count = {row.type: row.count for row in rows}
    return ByItselfOut(
        investigated=count.get(by_itself.INVESTIGATION, 0),
        closed=count.get(by_itself.ACKNOWLEDGE, 0),
        campaigns=count.get(by_itself.CAMPAIGN, 0),
        hunts=sum(
            count.get(t, 0)
            for t in (by_itself.HUNT_SCHEDULE, by_itself.HUNT_LEAD, by_itself.HUNT_CAMPAIGN)
        ),
        leadsOpened=count.get(by_itself.LEAD_OPENED, 0),
        leadsClosed=count.get(by_itself.LEAD_CLOSED, 0),
        rows=[
            ByItselfRowOut(
                type=row.type,  # type: ignore[arg-type]  # the store names the same words
                at=_iso_utc(row.at),
                count=row.count,
                subjects=row.subjects,
                subjectsTotal=row.subjects_total,
                endings=row.endings,
                archived=row.archived,
                href=_href(row, start, end),
            )
            for row in rows
        ],
    )
