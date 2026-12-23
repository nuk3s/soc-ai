"""The id lookup of the grid searches a time window around the known time.

An ``ids`` query names no time, so the grid opened every shard for it. On the
range (374 shards) one id took 37.8 s with no window and 0.2 s with a window
of two days. :func:`soc_ai.so_client.id_lookup.find_ids` searches the near
window first, then the far window for the ids it did not find, and searches
with no window only an id with no known time.

The grid double evaluates the query against documents, so a window that
leaves a document out loses it, the way the grid does.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.so_client import id_lookup

from tests.doc_grid import DocGrid

T = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def _doc(doc_id: str, at: datetime) -> dict[str, Any]:
    return {"_id": doc_id, "@timestamp": at.isoformat()}


def ranges(query: Any) -> list[tuple[str, str]]:
    """Each ``@timestamp`` range of a query, as ``(gte, lte)``, in order."""
    out: list[tuple[str, str]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            spec = node.get("range")
            if isinstance(spec, dict) and "@timestamp" in spec:
                out.append((spec["@timestamp"]["gte"], spec["@timestamp"]["lte"]))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(query)
    return out


def stamp(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def near(at: datetime) -> tuple[str, str]:
    return (stamp(at - timedelta(days=1)), stamp(at + timedelta(days=1)))


def far(at: datetime) -> tuple[str, str]:
    return (stamp(at - timedelta(days=30)), stamp(at + timedelta(days=30)))


def test_a_known_time_searches_two_days_around_it_and_stops_on_a_hit() -> None:
    grid = DocGrid([_doc("ev-1", T - timedelta(hours=3))])
    result = asyncio.run(id_lookup.find_ids(grid, "logs-*", ["ev-1"], times=T))
    assert [h["_id"] for h in result.hits] == ["ev-1"]
    (search,) = grid.searches
    assert ranges(search["query"]) == [near(T)]


def test_a_miss_in_the_near_window_widens_once_to_thirty_days() -> None:
    grid = DocGrid([_doc("ev-1", T - timedelta(days=12))])
    result = asyncio.run(id_lookup.find_ids(grid, "logs-*", ["ev-1"], times={"ev-1": T}))
    assert [h["_id"] for h in result.hits] == ["ev-1"]
    assert [ranges(s["query"]) for s in grid.searches] == [[near(T)], [far(T)]]


def test_a_miss_in_both_windows_is_not_found_and_never_searches_with_no_window() -> None:
    """NEGATIVE CONTROL: a known time never falls back to the search of every shard."""
    grid = DocGrid([_doc("ev-1", T - timedelta(days=90))])
    result = asyncio.run(id_lookup.find_ids(grid, "logs-*", ["ev-1"], times=T))
    assert result.hits == []
    assert len(grid.searches) == 2
    assert all(ranges(s["query"]) for s in grid.searches)


def test_a_hint_time_searches_with_no_window_for_an_id_that_both_windows_miss() -> None:
    """Review 2026-12-12: the start of a hunt stood in for the time of a cited document.

    A lead hunt can cite a document of its lead that is older than the hunt
    by more than 30 days. Both windows around the hunt start missed it, and
    the lookup answered "not found" for a document that the grid holds. A
    time that is only near the documents is a hint: an id that both windows
    miss then takes the search with no window, as with no time.
    """
    from tests.anchor_grid import ids_of

    old = T - timedelta(days=45)
    grid = DocGrid([_doc("ev-new", T), _doc("ev-old", old)])
    result = asyncio.run(
        id_lookup.find_ids(grid, "logs-*", ["ev-new", "ev-old"], times=T, hint=True)
    )
    assert {h["_id"] for h in result.hits} == {"ev-new", "ev-old"}
    assert [ranges(s["query"]) for s in grid.searches] == [[near(T)], [far(T)], []]
    assert ids_of(grid.searches[2]["query"]) == ["ev-old"]


def test_a_hint_with_settle_asks_with_no_window_only_for_an_id_that_no_window_holds() -> None:
    """A document of the far window that the filter leaves out costs no search with no window."""
    from tests.anchor_grid import ids_of

    grid = DocGrid(
        [
            {**_doc("ev-zeek", T - timedelta(days=12)), "event.dataset": "zeek.conn"},
            {**_doc("ev-old", T - timedelta(days=45)), "tags": ["alert"]},
        ]
    )

    def only_alerts(ids: list[str]) -> dict[str, Any]:
        return {"bool": {"filter": [{"ids": {"values": ids}}, {"term": {"tags": "alert"}}]}}

    result = asyncio.run(
        id_lookup.find_ids(
            grid,
            "logs-*",
            ["ev-zeek", "ev-old"],
            times=T,
            query=only_alerts,
            settle=True,
            hint=True,
        )
    )
    assert [h["_id"] for h in result.hits] == ["ev-old"]
    assert [ranges(s["query"]) for s in grid.searches] == [
        [near(T)],
        [near(T)],
        [far(T)],
        [far(T)],
        [],
    ]
    assert ids_of(grid.searches[4]["query"]) == ["ev-old"]
    assert '"tags"' in json.dumps(grid.searches[4]["query"])


def test_an_id_with_no_known_time_searches_with_no_window() -> None:
    grid = DocGrid([_doc("ev-1", T - timedelta(days=90))])
    result = asyncio.run(id_lookup.find_ids(grid, "logs-*", ["ev-1"], times={"ev-2": T}))
    assert [h["_id"] for h in result.hits] == ["ev-1"]
    (search,) = grid.searches
    assert search["query"] == {"ids": {"values": ["ev-1"]}}


def test_a_batch_with_and_without_times_asks_each_part_its_own_way() -> None:
    grid = DocGrid([_doc("ev-new", T), _doc("ev-old", T - timedelta(days=200))])
    result = asyncio.run(
        id_lookup.find_ids(grid, "logs-*", ["ev-new", "ev-old"], times={"ev-new": T})
    )
    assert {h["_id"] for h in result.hits} == {"ev-new", "ev-old"}
    first, second = grid.searches
    assert ranges(first["query"]) == [near(T)]
    assert second["query"] == {"ids": {"values": ["ev-old"]}}


def test_ids_of_distant_times_get_one_window_each_inside_one_search() -> None:
    later = T + timedelta(days=10)
    grid = DocGrid([_doc("ev-a", T), _doc("ev-b", later)])
    result = asyncio.run(
        id_lookup.find_ids(grid, "logs-*", ["ev-a", "ev-b"], times={"ev-a": T, "ev-b": later})
    )
    assert {h["_id"] for h in result.hits} == {"ev-a", "ev-b"}
    (search,) = grid.searches
    # The bound of the search, then the window of each group.
    envelope = (near(T)[0], near(later)[1])
    assert ranges(search["query"]) == [envelope, near(T), near(later)]


def test_a_document_outside_the_window_of_its_own_id_is_not_found_by_another_window() -> None:
    """NEGATIVE CONTROL: the window of one id does not admit the document of another."""
    later = T + timedelta(days=10)
    grid = DocGrid([_doc("ev-a", later), _doc("ev-b", T)])
    result = asyncio.run(
        id_lookup.find_ids(
            grid,
            "logs-*",
            ["ev-a", "ev-b"],
            times={"ev-a": T, "ev-b": later},
            margins=(id_lookup.NEAR,),
        )
    )
    assert result.hits == []


def test_overlapping_windows_join_one_group() -> None:
    spans = id_lookup.groups(
        {"a": T, "b": T + timedelta(hours=30), "c": T + timedelta(days=9)}, id_lookup.NEAR
    )
    assert [members for _s, _e, members in spans] == [["a", "b"], ["c"]]
    assert spans[0][0] == T - timedelta(days=1)
    assert spans[0][1] == T + timedelta(hours=54)


def test_a_naive_time_is_utc_and_a_string_time_parses() -> None:
    naive = datetime(2026, 12, 1, 12, 0)
    assert id_lookup.as_utc(naive) == T
    assert id_lookup.as_utc("2026-12-01T12:00:00Z") == T
    assert id_lookup.as_utc("not a time") is None
    assert id_lookup.as_utc("") is None
    assert id_lookup.as_utc(None) is None


@pytest.mark.parametrize(
    "edge",
    [
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59Z",
        datetime(1, 1, 1, tzinfo=UTC),
        datetime(9999, 12, 31, 23, 59, tzinfo=UTC),
    ],
)
def test_a_time_whose_far_window_leaves_the_calendar_is_no_time(edge: Any) -> None:
    """Review 2026-12-12: the window of such a time raised OverflowError.

    0001-01-01T00:00:00Z is the zero time that Go programs emit. The id then
    takes the search with no window, and the batch still answers.
    """
    grid = DocGrid([_doc("ev-1", T), _doc("ev-2", T)])
    result = asyncio.run(
        id_lookup.find_ids(grid, "logs-*", ["ev-1", "ev-2"], times={"ev-1": edge, "ev-2": T})
    )
    assert {h["_id"] for h in result.hits} == {"ev-1", "ev-2"}
    assert [ranges(s["query"]) for s in grid.searches] == [[near(T)], []]
    assert id_lookup.as_utc(edge) is None
    assert id_lookup.known_times(["ev-1"], edge) == {}


def test_a_year_before_1000_is_stamped_with_four_digits() -> None:
    """The format strict_date_optional_time of the grid needs a year of four digits."""
    early = datetime(100, 6, 1, tzinfo=UTC)
    spec = id_lookup.time_range(early, early)["range"]["@timestamp"]
    assert spec["gte"] == "0100-06-01T00:00:00Z"
    assert spec["lte"] == "0100-06-01T00:00:00Z"


def test_the_caller_query_and_the_search_options_reach_the_grid() -> None:
    grid = DocGrid([{**_doc("ev-1", T), "tags": ["alert"]}])

    def only_alerts(ids: list[str]) -> dict[str, Any]:
        return {"bool": {"filter": [{"ids": {"values": ids}}, {"term": {"tags": "alert"}}]}}

    asyncio.run(
        id_lookup.find_ids(
            grid, "logs-*", ["ev-1"], times=T, query=only_alerts, per_id=2, source=False
        )
    )
    (search,) = grid.searches
    assert '"tags": "alert"' in json.dumps(search["query"])


@pytest.mark.parametrize("fail_from", [1, 2])
def test_a_grid_error_of_any_search_propagates(fail_from: int) -> None:
    """NEGATIVE CONTROL: a failed read is never "not found"."""
    grid = DocGrid([], fail_from=fail_from, error=ConnectionError("the grid is down"))
    with pytest.raises(ConnectionError):
        asyncio.run(id_lookup.find_ids(grid, "logs-*", ["ev-1"], times=T))


def test_no_ids_ask_nothing() -> None:
    grid = DocGrid([])
    result = asyncio.run(id_lookup.find_ids(grid, "logs-*", ["", ""], times=T))
    assert result.hits == []
    assert grid.searches == []


@pytest.mark.asyncio
async def test_the_store_gives_a_settled_event_time_and_never_the_start_of_a_run(
    settings_kratos: Settings,
) -> None:
    from soc_ai.store import investigations as inv_svc

    from tests.test_rule_decision_selection import maker_for, seed_fp

    maker = await maker_for(settings_kratos)
    event = datetime(2026, 11, 20, 8, 30)
    await seed_fp(maker, "ev-timed", report_extra={"event_time": event.isoformat() + "Z"})
    await seed_fp(maker, "ev-timed", report_extra={"event_time": "2026-11-21T08:30:00Z"})
    # A run of an older release: the time of its stored alert.
    await seed_fp(
        maker,
        "ev-context",
        events=[("alert_context", {"alert": {"timestamp": "2026-11-02T10:00:00Z"}})],
    )
    # NEGATIVE CONTROL: the event_at of this run is the start of the run.
    await seed_fp(maker, "ev-untimed")
    async with maker() as db:
        got = await inv_svc.known_event_times(
            db, ["ev-timed", "ev-context", "ev-untimed", "ev-none", ""]
        )
    assert got == {"ev-timed": event, "ev-context": datetime(2026, 11, 2, 10, 0)}


def test_settle_ends_the_search_for_a_document_that_the_filter_leaves_out() -> None:
    """A document in the near window that the filter leaves out costs no far search.

    The anchor check and the attach plan of a finding ask the alert feed for
    ids that are often telemetry. A far search for each one was a search of
    nearly every shard again.
    """
    from tests.anchor_grid import ids_of

    grid = DocGrid(
        [
            {**_doc("ev-zeek", T), "event.dataset": "zeek.conn"},
            {**_doc("ev-old", T - timedelta(days=12)), "tags": ["alert"]},
        ]
    )

    def only_alerts(ids: list[str]) -> dict[str, Any]:
        return {"bool": {"filter": [{"ids": {"values": ids}}, {"term": {"tags": "alert"}}]}}

    result = asyncio.run(
        id_lookup.find_ids(
            grid, "logs-*", ["ev-zeek", "ev-old"], times=T, query=only_alerts, settle=True
        )
    )
    assert [h["_id"] for h in result.hits] == ["ev-old"]
    assert [ranges(s["query"]) for s in grid.searches] == [[near(T)], [near(T)], [far(T)]]
    assert '"tags"' not in json.dumps(grid.searches[1]["query"])
    assert ids_of(grid.searches[2]["query"]) == ["ev-old"]


# -- a span of time (round 3 of review 2026-12-12) ------------------------------
#
# The lead page sent the time of an observation as one point. On the range the
# documents of lead 7 lay 28 h and 49.5 h before that time, so the near window
# of one day missed them, and the read fell to the slow far search. A known
# time can now be a span, and each window covers the whole span.


def window(start: datetime, end: datetime) -> tuple[str, str]:
    return (stamp(start), stamp(end))


def test_each_window_of_a_narrow_span_covers_the_whole_span() -> None:
    span = id_lookup.Span(T - timedelta(hours=20), T)
    grid = DocGrid([_doc("ev-1", T - timedelta(hours=40))])
    result = asyncio.run(id_lookup.find_ids(grid, "logs-*", ["ev-1"], times={"ev-1": span}))
    assert [h["_id"] for h in result.hits] == ["ev-1"]
    (search,) = grid.searches
    assert ranges(search["query"]) == [
        window(T - timedelta(hours=20) - id_lookup.NEAR, T + id_lookup.NEAR)
    ]


def test_a_wide_span_takes_the_near_window_of_its_end_and_then_the_whole_span() -> None:
    """Lead 7: an observation of 2026-10-23 17:27 cites a document of 2026-10-21 15:54."""
    start = T - timedelta(days=5)
    span = id_lookup.Span(start, T)
    grid = DocGrid(
        [_doc("ev-new", T - timedelta(hours=2)), _doc("ev-old", T - timedelta(hours=49.5))]
    )
    result = asyncio.run(id_lookup.find_ids(grid, "logs-*", ["ev-new", "ev-old"], times=span))
    assert {h["_id"] for h in result.hits} == {"ev-new", "ev-old"}
    assert [ranges(s["query"]) for s in grid.searches] == [
        [near(T)],
        [window(start - id_lookup.NEAR, T + id_lookup.NEAR)],
    ]


def test_a_miss_of_every_window_of_a_span_ends_with_the_far_window_of_the_span() -> None:
    """NEGATIVE CONTROL: a span with no hint never searches with no window."""
    start = T - timedelta(days=5)
    grid = DocGrid([_doc("ev-1", T - timedelta(days=90))])
    result = asyncio.run(
        id_lookup.find_ids(grid, "logs-*", ["ev-1"], times=id_lookup.Span(start, T))
    )
    assert result.hits == []
    assert [ranges(s["query"]) for s in grid.searches] == [
        [near(T)],
        [window(start - id_lookup.NEAR, T + id_lookup.NEAR)],
        [window(start - id_lookup.FAR, T + id_lookup.FAR)],
    ]


def test_a_hint_for_some_ids_searches_with_no_window_only_for_those_ids() -> None:
    """The store time of one id is its own time. The hunt span of the other is a hint."""
    from tests.anchor_grid import ids_of

    grid = DocGrid([_doc("ev-hint", T - timedelta(days=45))])
    result = asyncio.run(
        id_lookup.find_ids(grid, "logs-*", ["ev-stored", "ev-hint"], times=T, hint={"ev-hint"})
    )
    assert [h["_id"] for h in result.hits] == ["ev-hint"]
    assert [ranges(s["query"]) for s in grid.searches] == [[near(T)], [far(T)], []]
    assert ids_of(grid.searches[2]["query"]) == ["ev-hint"]


def test_a_span_with_its_bounds_in_the_wrong_order_is_turned_round() -> None:
    span = id_lookup.as_span(id_lookup.Span(T, T - timedelta(days=2)))
    assert span == id_lookup.Span(T - timedelta(days=2), T)
    assert id_lookup.as_span(T) == id_lookup.Span(T, T)
    assert id_lookup.as_span("not a time") is None


def test_a_span_of_a_short_hunt_takes_one_near_window() -> None:
    """A hunt with the default query window spans one day and its own length.

    The near window of its end would cover most of the same shards, so the
    lookup asks the whole span at once.
    """
    span = id_lookup.Span(T - timedelta(days=1, minutes=20), T)
    grid = DocGrid([_doc("ev-1", T - timedelta(hours=23))])
    asyncio.run(id_lookup.find_ids(grid, "logs-*", ["ev-1"], times=span))
    (search,) = grid.searches
    assert ranges(search["query"]) == [window(span.start - id_lookup.NEAR, T + id_lookup.NEAR)]
