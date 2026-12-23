"""Find grid documents by id inside a time window on ``@timestamp``.

An ``ids`` query names no time, so the grid opens every shard of the events
index pattern for it. On the range (374 shards) one id took 37.8 s with no
time window. The same query with a window of two days took 0.2 s, because
the can-match phase skipped 362 shards. The console bounds one grid read at
``webui_grid_timeout_s`` (12 s), so the read with no window failed on each
call, and the anchor check answered "unknown" each time.

A caller that knows the time of a document gives it to :func:`find_ids`. The
function then makes at most three searches for a point in time, and one more
for a wide span (see below):

1. The near window: :data:`NEAR` on each side of the known time, two days in
   all. A known time is the ``@timestamp`` of the document that an earlier
   investigation stored, the time of the alert in the investigation, or the
   start of the hunt that cites the document. The margin covers the delay of
   ingest and the skew of a sensor clock.
2. The far window: :data:`FAR` on each side, only for the ids that the near
   window does not hold. A query of the model reaches at most 30 days
   (``query_events._MAX_TIME_RANGE_MINUTES``), so a document that a query of
   a hunt or an investigation found lies within 30 days of the time of that
   work. A document from another source can lie further out (see hint).
3. No window, only for the ids with no known time. The caller keeps its own
   time bound on that read.

A time can also be a hint: a time near the documents that is not the time of
each one. The start of a hunt is a hint for the documents that the hunt
cites, because a lead hunt can cite a document of its lead that is older
than the hunt by more than 30 days. The time of the alert of an investigation
is a hint for another document that the model names. With ``hint`` an id
that both windows miss also takes step 3, so the lookup finds each document
that a lookup with no time finds (review 2026-12-12).

An id that no search finds is not found. An error of any search propagates,
so a caller can still tell "not found" from "the grid did not answer".

A batch can hold ids of different times. One search covers the batch: each
group of ids with overlapping windows has its own clause, and one range over
all the groups bounds the search. The can-match phase skips each shard whose
documents lie outside that range. Elasticsearch also rewrites a ``should``
whose clauses all match nothing to "match none", so it can skip a shard that
lies between two groups too.

A known time can also be a :class:`Span`: the time range that the documents
of an id can come from. An observation cites the documents of each of its
sightings, and a hunt runs its queries back from the time of each call. On
the range the documents of lead 7 lay 28 h and 49.5 h before the time of
their observation, so the near window of the point missed them (round 3 of
review 2026-12-12). Each window of a span covers the whole span, with the
margin on each side. A span wider than twice the near margin first takes the
near window of its end. The newest documents come first in a list of evidence,
and that search costs few shards. A repeat of an observation keeps the ids of
its earlier sightings, so its span can reach back for weeks.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

from soc_ai.so_client.elastic import ElasticClient, EsSearchResult

# The half width of the near window and of the far window.
NEAR = timedelta(days=1)
FAR = timedelta(days=30)
# The searches of a lookup with a known time, in order.
MARGINS: tuple[timedelta, ...] = (NEAR, FAR)
TIME_FIELD = "@timestamp"


class Span(NamedTuple):
    """The time range that the documents of an id can come from, as aware UTC."""

    start: datetime
    end: datetime


# A known time of one id: a point, a span, an ISO string, or none.
Time = datetime | str | Span | None
# A known time: one for every id, one for each id, or none.
Times = Mapping[str, Time] | Time
# One window of a search: the first and the last time it holds.
Window = tuple[datetime, datetime]


def as_utc(value: datetime | str | None) -> datetime | None:
    """A time as aware UTC, or None. A naive time is UTC, as the store keeps it.

    A string is an ISO time. A string that does not parse is no time. A time
    whose far window leaves the calendar of Python is no time too, such as
    0001-01-01T00:00:00Z, the zero time that Go programs emit. The window of
    such a time raised OverflowError (review 2026-12-12), and its id now
    takes the search with no window.
    """
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            value = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    try:
        at = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        _ = (at - FAR, at + FAR)
    except OverflowError:
        return None
    return at


def as_span(value: Time) -> Span | None:
    """A known time as a :class:`Span`, or None. A point is a span of no width.

    The bounds of a span pass :func:`as_utc` each. A span with one bound that
    is no time is the point of the other bound, and a span whose bounds are in
    the wrong order is turned round.
    """
    if isinstance(value, tuple):
        start, end = as_utc(value[0]), as_utc(value[1])
        if start is None or end is None:
            one = start or end
            return None if one is None else Span(one, one)
        return Span(start, end) if start <= end else Span(end, start)
    at = as_utc(value)
    return None if at is None else Span(at, at)


def known_spans(ids: Sequence[str], times: Times) -> dict[str, Span]:
    """The known span of each id that has one."""
    if isinstance(times, Mapping):
        out: dict[str, Span] = {}
        for doc_id in ids:
            span = as_span(times.get(doc_id))
            if span is not None:
                out[doc_id] = span
        return out
    span = as_span(times)
    return {} if span is None else dict.fromkeys(ids, span)


def known_times(ids: Sequence[str], times: Times) -> dict[str, datetime]:
    """The known time of each id that has one, as aware UTC: the end of its span."""
    return {doc_id: span.end for doc_id, span in known_spans(ids, times).items()}


def plain_ids(ids: Sequence[str]) -> dict[str, Any]:
    """The ``ids`` clause of a set of document ids."""
    return {"ids": {"values": list(ids)}}


def _stamp(at: datetime) -> str:
    # isoformat writes the year with four digits. strftime writes "100" for
    # the year 100, and the date format of the grid refuses that.
    return at.astimezone(UTC).replace(microsecond=0, tzinfo=None).isoformat() + "Z"


def time_range(start: datetime, end: datetime) -> dict[str, Any]:
    """A ``range`` clause on ``@timestamp`` from ``start`` to ``end``, both included."""
    return {
        "range": {
            TIME_FIELD: {
                "gte": _stamp(start),
                "lte": _stamp(end),
                "format": "strict_date_optional_time",
            }
        }
    }


def merged(windows: Mapping[str, Window]) -> list[tuple[datetime, datetime, list[str]]]:
    """The ids in groups whose windows overlap, oldest first.

    Two windows that overlap join one group, and the group covers both.
    """
    out: list[tuple[datetime, datetime, list[str]]] = []
    for doc_id, (start, end) in sorted(windows.items(), key=lambda item: (item[1], item[0])):
        if out and start <= out[-1][1]:
            first, last, members = out[-1]
            out[-1] = (first, max(last, end), [*members, doc_id])
        else:
            out.append((start, end, [doc_id]))
    return out


def groups(
    times: Mapping[str, datetime | Span], margin: timedelta
) -> list[tuple[datetime, datetime, list[str]]]:
    """The ids in groups whose windows overlap, oldest first.

    Each id has the window ``margin`` on each side of its time, or on each
    side of its span.
    """
    windows: dict[str, Window] = {}
    for doc_id, value in times.items():
        span = as_span(value)
        if span is not None:
            windows[doc_id] = (span.start - margin, span.end + margin)
    return merged(windows)


def windows(span: Span, margins: Sequence[timedelta]) -> list[Window]:
    """The windows that a lookup searches for one span, in order.

    Each margin gives the window of the whole span with the margin on each
    side. A span wider than twice the first margin first takes the window of
    that margin around its end (module note): the window of the whole span is
    then more than twice as wide. A window that the window before it covers
    is left out.
    """
    out: list[Window] = []
    if margins and span.end - span.start > 2 * margins[0]:
        out.append((span.end - margins[0], span.end + margins[0]))
    for margin in margins:
        start, end = span.start - margin, span.end + margin
        if out and out[-1][0] <= start and end <= out[-1][1]:
            continue
        out.append((start, end))
    return out


def windowed(
    query: dict[str, Any], spans: Sequence[tuple[datetime, datetime, list[str]]]
) -> dict[str, Any]:
    """``query``, and each document inside the window of its own id.

    ``spans`` comes from :func:`groups`. One range covers all the groups. A
    batch of more than one group also has one clause for each group.
    """
    start = min(span[0] for span in spans)
    end = max(span[1] for span in spans)
    filters: list[dict[str, Any]] = [query, time_range(start, end)]
    if len(spans) > 1:
        filters.append(
            {
                "bool": {
                    "should": [
                        {"bool": {"filter": [plain_ids(members), time_range(first, last)]}}
                        for first, last, members in spans
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    return {"bool": {"filter": filters}}


async def find_ids(
    elastic: ElasticClient,
    index: str,
    ids: Sequence[str],
    *,
    times: Times = None,
    query: Callable[[list[str]], dict[str, Any]] = plain_ids,
    margins: Sequence[timedelta] = MARGINS,
    per_id: int = 1,
    settle: bool = False,
    hint: bool | Collection[str] = False,
    **search: Any,
) -> EsSearchResult:
    """The documents of ``ids``: in the windows of their times first, then with no window.

    ``query`` builds the query of a set of ids. The default is the bare
    ``ids`` clause, and a caller adds its own filter through it. ``margins``
    are the half widths of the windowed searches, in order (:func:`windows`):
    an id that one search finds is not asked again. ``per_id`` sets the size
    of each search in hits for each id asked. ``search`` goes to the search
    of the client unchanged (``source``, ``sort``, ``require_complete``).

    ``settle`` is for a ``query`` with a filter, such as the alert feed. A
    document in the window that the filter leaves out is no hit, and a wider
    window cannot change that. So after each windowed search but the last of
    an id, one search with no filter and no source finds those ids, and no
    wider search asks for them again. An anchor is often telemetry, and this
    saves the far search for it.

    ``hint`` says that the times are near the documents and are not their
    own times (module note): True for every id, or the ids whose times are
    hints. An id that every window misses then takes the search with no
    window too, under the time bound of the caller. With a hint the settle
    search also follows the last window, so a document that the filter
    leaves out costs no search with no window.

    The hits of all searches come back in one result, the windowed searches
    first. A blank id and a repeated id are asked once.
    """
    wanted = list(dict.fromkeys(i for i in ids if i))
    known = known_spans(wanted, times)
    plans = {doc_id: windows(span, margins) for doc_id, span in known.items()}
    hinted = set(wanted) if hint is True else set() if hint is False else set(hint)
    hits: list[dict[str, Any]] = []
    total = took = 0

    def _collect(result: Any) -> None:
        nonlocal total, took
        hits.extend(result.hits or [])
        total += int(getattr(result, "total", 0) or 0)
        took += int(getattr(result, "took_ms", 0) or 0)

    pending = [i for i in wanted if i in known]
    step = 0
    while pending:
        asked = [i for i in pending if step < len(plans[i])]
        if not asked:
            break
        spans = merged({i: plans[i][step] for i in asked})
        result = await elastic.search(
            index, windowed(query(asked), spans), size=per_id * len(asked), **search
        )
        _collect(result)
        found = {str(hit.get("_id")) for hit in result.hits or []}
        pending = [i for i in pending if i not in found]
        unsettled = [
            i for i in asked if i not in found and (step + 1 < len(plans[i]) or i in hinted)
        ]
        if settle and unsettled:
            present = await elastic.search(
                index,
                windowed(plain_ids(unsettled), merged({i: plans[i][step] for i in unsettled})),
                size=per_id * len(unsettled),
                source=False,
                require_complete=bool(search.get("require_complete", False)),
            )
            held = {str(hit.get("_id")) for hit in present.hits or []}
            pending = [i for i in pending if i not in held]
        step += 1
    untimed = [i for i in wanted if i not in known]
    # The windows of a hint can miss a document that the grid holds.
    untimed.extend(i for i in pending if i in hinted)
    if untimed:
        result = await elastic.search(index, query(untimed), size=per_id * len(untimed), **search)
        _collect(result)
    return EsSearchResult(total=total, took_ms=took, hits=hits)


__all__ = [
    "FAR",
    "MARGINS",
    "NEAR",
    "TIME_FIELD",
    "Span",
    "Time",
    "Times",
    "Window",
    "as_span",
    "as_utc",
    "find_ids",
    "groups",
    "known_spans",
    "known_times",
    "merged",
    "plain_ids",
    "time_range",
    "windowed",
    "windows",
]
