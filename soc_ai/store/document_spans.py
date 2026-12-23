"""The time span that a document of a lead or of a hunt can come from.

A lookup by id searches a window around a known time
(:mod:`soc_ai.so_client.id_lookup`). The time of a cited document is often not
on record, and the console sent one point near it: the time of the
observation, or the start of the hunt. On the range the documents of lead 7
lay 28 h and 49.5 h before the time of their observation. The near window of
one day missed them, and the read fell to the slow far search (round 3 of
review 2026-12-12). This module gives the span that the cited documents can
come from, and each window of the lookup covers the whole span.

* An observation cites the documents of each of its sightings. One sighting
  reads the window of its sweep: the event window in its evidence, else
  :data:`SWEEP_WINDOW` before its newest document. A repeat keeps the ids of
  the earlier sightings, so the span of a row seen on more sweeps starts one
  sweep window before its first sighting.
* A hunt runs each query back from the time of the call, between the start
  and the end of the hunt. Its span starts before the start of the hunt by
  the widest window that a query of its trace names. With no such query the
  window is :data:`HUNT_WINDOW`, the default window of a hunt query.
* A lead hunt also cites the documents of its lead, each in the span of the
  observation that cites it.
* The store time of a document comes first: the event time of an
  investigation of it (:func:`soc_ai.store.investigations.known_event_times`).
  It is the time of the document itself, so it is no hint.

Every span here is a hint. An id that the windows of a hint miss is searched
with no window too, as before.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Text, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.so_client.id_lookup import Span, as_span, as_utc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import EntityObservation, Hunt, HuntEvent, InvestigationEvent

_LOGGER = logging.getLogger(__name__)

# The window that one sweep of an analytic reads: the hourly sweep reads 24 h.
SWEEP_WINDOW = timedelta(days=1)
# The default window of a hunt query (1440 minutes), and the widest window that
# a hunt span takes from its trace. The analytic tools of a hunt reach 90 days.
HUNT_WINDOW = timedelta(days=1)
MAX_HUNT_WINDOW = timedelta(days=90)

# The window of the events of a departure, in the query that shows it again.
# The lead page reads the same shape (frontend/src/lib/leadWords.ts).
_QUERY_WINDOW = re.compile(r'@timestamp:\["([^"]+)" TO "([^"]+)"\]')
# The window arguments of the read tools of a hunt, by unit.
_WINDOW_ARGS: dict[str, timedelta] = {
    "time_range_minutes": timedelta(minutes=1),
    "window_minutes": timedelta(minutes=1),
    "recent_minutes": timedelta(minutes=1),
    "lookback_hours": timedelta(hours=1),
    "lookback_days": timedelta(days=1),
    "baseline_days": timedelta(days=1),
}


def _span_of(first: str, last: str) -> Span | None:
    start, end = as_utc(first), as_utc(last)
    if start is None or end is None:
        return None
    return Span(start, end) if start <= end else Span(end, start)


def event_window(evidence: Any, rerun_query: str | None) -> Span | None:
    """The window of the events that an observation describes, or None.

    An analytic hit states its first and its last matching document. A
    departure states its hours in the query that shows it again.
    """
    if isinstance(evidence, Mapping):
        first, last = evidence.get("first_seen"), evidence.get("last_seen")
        if isinstance(first, str) and isinstance(last, str):
            span = _span_of(first, last)
            if span is not None:
                return span
    match = _QUERY_WINDOW.search(rerun_query or "")
    return None if match is None else _span_of(match.group(1), match.group(2))


def observation_ids(row: EntityObservation) -> list[str]:
    """The document ids that an observation cites: its column, then its evidence."""
    out: list[str] = [str(i) for i in (row.document_ids or []) if i]
    evidence = row.evidence_json
    if isinstance(evidence, Mapping):
        for key in ("anchor_id", "alert_id"):
            if evidence.get(key):
                out.append(str(evidence[key]))
        for key in ("sample_ids", "citations"):
            values = evidence.get(key)
            if isinstance(values, list):
                out.extend(str(v) for v in values if isinstance(v, str | int) and v != "")
    return list(dict.fromkeys(out))


def observation_span(row: EntityObservation) -> Span | None:
    """The span that the documents of one observation can come from (module note)."""
    end = as_utc(row.observed_at) or as_utc(row.born_at)
    if end is None:
        return None
    window = event_window(row.evidence_json, row.rerun_query)
    if window is not None:
        end = max(end, window.end)
    if int(row.occurrences or 1) <= 1:
        # One sighting: its documents lie in its own event window.
        start = window.start if window is not None else end - SWEEP_WINDOW
        return Span(min(start, end), end)
    starts = [end - SWEEP_WINDOW]
    if window is not None:
        starts.append(window.start)
    first = as_utc(row.first_seen_at)
    if first is not None:
        starts.append(first - SWEEP_WINDOW)
    return Span(min(starts), end)


def _union(a: Span | None, b: Span) -> Span:
    return b if a is None else Span(min(a.start, b.start), max(a.end, b.end))


async def lead_spans(db: AsyncSession, lead_id: int) -> dict[str, Span]:
    """Each document id of the lead, with the span of the observations that cite it."""
    rows = await db.scalars(
        select(EntityObservation).where(EntityObservation.lead_id == int(lead_id))
    )
    out: dict[str, Span] = {}
    for row in rows.all():
        span = observation_span(row)
        if span is None:
            continue
        for doc_id in observation_ids(row):
            out[doc_id] = _union(out.get(doc_id), span)
    return out


def _args(payload: Any) -> Mapping[str, Any]:
    args = payload.get("args") if isinstance(payload, Mapping) else None
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            return {}
    return args if isinstance(args, Mapping) else {}


def query_window(payloads: Iterable[Any]) -> timedelta:
    """The widest window that the tool calls of a hunt trace name, or the default."""
    widest = HUNT_WINDOW
    for payload in payloads:
        for name, value in _args(payload).items():
            unit = _WINDOW_ARGS.get(name)
            if unit is None or isinstance(value, bool) or not isinstance(value, int | float):
                continue
            if value > 0:
                # The count is capped first, so a huge number from the model
                # cannot overflow the window.
                widest = max(widest, unit * min(float(value), MAX_HUNT_WINDOW / unit))
    return widest


async def hunt_span(db: AsyncSession, hunt: Hunt, *, now: datetime | None = None) -> Span | None:
    """The span that the documents of the queries of a hunt can come from (module note).

    A hunt with no end yet ends now.
    """
    start = as_utc(hunt.created_at)
    if start is None:
        return None
    end = as_utc(hunt.finished_at) or (now or datetime.now(UTC))
    payloads = await db.scalars(
        select(HuntEvent.payload).where(HuntEvent.hunt_id == hunt.id, HuntEvent.kind == "tool_call")
    )
    return Span(start - query_window(payloads.all()), max(start, end))


@dataclass(frozen=True)
class CitedTimes:
    """The known times of the ids that a hunt cites (module note).

    ``times`` holds the span of each id that the store or the lead times.
    ``hints`` names the ids whose span is a hint: every id but one with a
    store time. ``hunt`` is the span of the hunt, for any other id.
    """

    times: Mapping[str, Span] = field(default_factory=dict)
    hints: frozenset[str] = frozenset()
    hunt: Span | None = None

    def of(self, ids: Iterable[str]) -> tuple[dict[str, Span], set[str]]:
        """The ``times`` and the ``hint`` of :func:`id_lookup.find_ids` for ``ids``.

        An id that the store and the lead do not time takes the span of the
        hunt, as a hint. With no span of the hunt it has no known time.
        """
        times: dict[str, Span] = {}
        hints: set[str] = set()
        for doc_id in ids:
            if doc_id in self.times:
                times[doc_id] = self.times[doc_id]
                if doc_id in self.hints:
                    hints.add(doc_id)
            elif self.hunt is not None:
                times[doc_id] = self.hunt
                hints.add(doc_id)
        return times, hints


async def cited_spans(
    db: AsyncSession,
    ids: Sequence[str],
    *,
    hunt: Hunt | None,
    lead_id: int | None = None,
) -> CitedTimes:
    """The known times of the ids that a hunt cites.

    The store time first, then the span of the observation of the lead that
    cites the id, then the span of the hunt (module note). ``lead_id`` is
    the lead of the hunt when the caller knows it, else the lead on the row.
    """
    wanted = [i for i in dict.fromkeys(ids) if i]
    out: dict[str, Span] = {}
    for doc_id, at in (await inv_svc.known_event_times(db, wanted)).items():
        span = as_span(at)
        if span is not None:
            out[doc_id] = span
    hints: set[str] = set()
    of_hunt = await hunt_span(db, hunt) if hunt is not None else None
    rest = [i for i in wanted if i not in out]
    lead = lead_id if lead_id is not None else (hunt.lead_id if hunt is not None else None)
    of_lead = await lead_spans(db, lead) if lead is not None and rest else {}
    for doc_id in rest:
        span = of_lead.get(doc_id)
        if span is not None:
            out[doc_id] = span
            hints.add(doc_id)
    return CitedTimes(times=out, hints=frozenset(hints), hunt=of_hunt)


async def console_span(
    maker: Any,
    doc_id: str,
    *,
    observation: int | None = None,
    hunt: str | None = None,
) -> Span | None:
    """The span of one document that a chip of the console names, or None.

    ``observation`` is the observation that cites the document, and ``hunt``
    the hunt that cites it. A store failure gives no span, so the lookup falls
    back to the time that the console sent.
    """
    if maker is None or (observation is None and not hunt):
        return None
    try:
        async with maker() as db:
            if observation is not None:
                row = await db.get(EntityObservation, int(observation))
                if row is not None:
                    return observation_span(row)
            if hunt:
                hunt_row = await db.get(Hunt, hunt)
                if hunt_row is not None:
                    times, _hints = (await cited_spans(db, [doc_id], hunt=hunt_row)).of([doc_id])
                    return times.get(doc_id)
    except Exception:
        _LOGGER.warning("The store did not give the span of document %s.", doc_id, exc_info=True)
    return None


# -- the time of a document with no scope (review 2026-12-13) ------------------
#
# A chip with no time and no record read the grid with no window. On the range
# that waited 12.0 s and answered 503, for a missing id and for a recent id. The
# store often holds the document already. stored_span reads it first.

# The newest events of investigations and of hunts that the read takes. The read
# runs before the slow search with no window, so it must cost less than that
# search. A document that only older events hold takes the search with no window.
STORED_EVENT_SCAN = 50_000
# The kinds of event that hold whole documents: the hits of a tool result, and
# the documents of the alert context.
STORED_DOCUMENT_KINDS = (
    "tool_result",
    "targeted_tool_result",
    "alert_context",
    "enriched_alert_context",
)
# The most rows of each source that the read parses after the text match.
_STORED_ROWS = 20
# How deep the walk goes into one payload, and how many nodes it reads.
_MAX_DEPTH = 8
_MAX_NODES = 20_000


def _like_text(doc_id: str) -> str:
    """A LIKE pattern for the id as a JSON string. ``\\`` escapes the wildcards."""
    escaped = doc_id.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f'%"{escaped}"%'


def _first(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None
    return value


def document_time(payload: Any, doc_id: str) -> datetime | None:
    """The time of the document ``doc_id`` that a stored payload holds, or None.

    A hit holds ``_id`` with ``_source["@timestamp"]`` or the ``fields`` form.
    A document of an alert context holds ``id`` with ``timestamp``. The walk is
    bounded, so a huge payload cannot stall the read.
    """
    stack: list[tuple[Any, int]] = [(payload, 0)]
    nodes = 0
    while stack and nodes < _MAX_NODES:
        node, depth = stack.pop()
        nodes += 1
        if isinstance(node, Mapping):
            raw: Any = None
            if node.get("_id") == doc_id:
                source, fields = node.get("_source"), node.get("fields")
                if isinstance(source, Mapping):
                    raw = source.get("@timestamp")
                if raw is None and isinstance(fields, Mapping):
                    raw = _first(fields.get("@timestamp"))
            elif node.get("id") == doc_id:
                raw = node.get("timestamp")
            at = as_utc(raw) if isinstance(raw, str) else None
            if at is not None:
                return at
            if depth < _MAX_DEPTH:
                stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list) and depth < _MAX_DEPTH:
            stack.extend((v, depth + 1) for v in node)
    return None


async def _stored_document_time(db: AsyncSession, doc_id: str) -> datetime | None:
    """The time of a document that a stored event of an investigation or of a hunt holds."""
    pattern = _like_text(doc_id)
    for model in (InvestigationEvent, HuntEvent):
        top = await db.scalar(select(func.max(model.id)))
        if top is None:
            continue
        payloads = await db.scalars(
            select(model.payload)
            .where(
                model.id > int(top) - STORED_EVENT_SCAN,
                model.kind.in_(STORED_DOCUMENT_KINDS),
                cast(model.payload, Text).like(pattern, escape="\\"),
            )
            .limit(_STORED_ROWS)
        )
        for payload in payloads.all():
            at = document_time(payload, doc_id)
            if at is not None:
                return at
    return None


async def _observation_span(db: AsyncSession, doc_id: str) -> Span | None:
    """The span of the observations that cite the document, or None."""
    pattern = _like_text(doc_id)
    rows = await db.scalars(
        select(EntityObservation)
        .where(
            cast(EntityObservation.document_ids, Text).like(pattern, escape="\\")
            | cast(EntityObservation.evidence_json, Text).like(pattern, escape="\\")
        )
        .limit(_STORED_ROWS)
    )
    out: Span | None = None
    for row in rows.all():
        if doc_id not in observation_ids(row):
            continue
        span = observation_span(row)
        if span is not None:
            out = _union(out, span)
    return out


def _cites(report: Any, doc_id: str) -> bool:
    findings = report.get("findings") if isinstance(report, Mapping) else None
    if not isinstance(findings, list):
        return False
    for finding in findings:
        citations = finding.get("citations") if isinstance(finding, Mapping) else None
        if isinstance(citations, list) and doc_id in citations:
            return True
    return False


async def _hunt_citation_span(db: AsyncSession, doc_id: str) -> Span | None:
    """The span of the hunts whose findings cite the document, or None."""
    rows = await db.scalars(
        select(Hunt)
        .where(cast(Hunt.report, Text).like(_like_text(doc_id), escape="\\"))
        .limit(_STORED_ROWS)
    )
    out: Span | None = None
    for hunt in rows.all():
        if not _cites(hunt.report, doc_id):
            continue
        span = await hunt_span(db, hunt)
        if span is not None:
            out = _union(out, span)
    return out


async def stored_span(maker: Any, doc_id: str) -> tuple[Span, bool] | None:
    """The time of a document that the store holds, with no record named. Or None.

    For a lookup by id that knows no time. The store time of an investigation
    of the document comes first (:func:`soc_ai.store.investigations.lookup_time`),
    and the caller reads it before this. Then, in order:

    1. a stored hit of the document in the newest events of the investigations
       and of the hunts (:data:`STORED_EVENT_SCAN`). It is the time of the
       document itself, so it is no hint.
    2. the span of the observations that cite the document, as a hint.
    3. the span of the hunts whose findings cite the document, as a hint.

    Returns the span and True when it is a hint. Each read matches the id in
    the JSON text first and then checks it exactly, because SQLite LIKE
    ignores the case of ASCII letters. A store failure gives no time, so the
    lookup searches with no window, as before.
    """
    if maker is None or not doc_id:
        return None
    try:
        async with maker() as db:
            at = await _stored_document_time(db, doc_id)
            if at is not None:
                return Span(at, at), False
            hint = await _observation_span(db, doc_id)
            if hint is None:
                hint = await _hunt_citation_span(db, doc_id)
            return (hint, True) if hint is not None else None
    except Exception:
        _LOGGER.warning("The store did not give the time of document %s.", doc_id, exc_info=True)
        return None


__all__ = [
    "HUNT_WINDOW",
    "MAX_HUNT_WINDOW",
    "STORED_DOCUMENT_KINDS",
    "STORED_EVENT_SCAN",
    "SWEEP_WINDOW",
    "CitedTimes",
    "cited_spans",
    "console_span",
    "document_time",
    "event_window",
    "hunt_span",
    "lead_spans",
    "observation_ids",
    "observation_span",
    "query_window",
    "stored_span",
]
