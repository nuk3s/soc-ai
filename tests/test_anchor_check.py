"""The check of the anchor rule: does the alert feed hold a document.

:func:`soc_ai.webui.anchor_check.alert_status` answers a batch of document ids
with a few grid searches. The query is the alert filter of the Alerts page.
An anchor with a stored event time is asked in a window around that time,
and an anchor with no stored time is asked with no window. The answers stay
in a bounded cache per app, and a grid failure answers "unknown" for a hold
that grows while the failures repeat.

The negative controls plant each case on the path a loose check would miss:

* The grid holds a Zeek conn record and a CaptureLoss notice. A check by id
  alone calls them alerts. The alert filter leaves them out.
* The alert is 30 days old. A check with the time window of a page calls it
  telemetry.
* A planted synthetic alert is no alert, as in the feed.
* A grid failure and a partial read are not a "no".
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from elastic_transport import ConnectionError as EsConnectionError
from soc_ai.config import Settings

from tests.anchor_grid import ids_of
from tests.conftest import _base_settings_kwargs
from tests.doc_grid import DocGrid


class _Elastic:
    """An ElasticClient double for the check: answers from a set of alert ids."""

    def __init__(self, alerts: set[str], *, fail: BaseException | None = None) -> None:
        self.alerts = alerts
        self.fail = fail
        self.queries: list[dict[str, Any]] = []
        self.kwargs: list[dict[str, Any]] = []

    async def search(self, index: str, query: dict[str, Any], **kwargs: Any) -> Any:
        from soc_ai.so_client.elastic import EsSearchResult

        self.queries.append(query)
        self.kwargs.append(kwargs)
        if self.fail is not None:
            raise self.fail
        ids = ids_of(query) or []
        hits = [{"_id": i} for i in ids if i in self.alerts]
        return EsSearchResult(total=len(hits), took_ms=1, hits=hits)


def _state(elastic: _Elastic, **settings: Any) -> SimpleNamespace:
    return SimpleNamespace(
        elastic=elastic, settings=Settings(**_base_settings_kwargs(), **settings)
    )


def _feed_docs() -> list[dict[str, Any]]:
    """Documents as the grid holds them: alerts of each feed source, and telemetry."""
    now = datetime.now(UTC)
    recent = (now - timedelta(minutes=5)).isoformat()
    old = (now - timedelta(days=30)).isoformat()
    return [
        {"_id": "es-suricata", "tags": ["alert"], "event.dataset": "suricata.alert"},
        {"_id": "es-endpoint", "event.kind": "alert", "event.dataset": "endpoint.alerts"},
        {"_id": "es-sigma", "event.dataset": "sigma.alert"},
        {"_id": "es-notice", "event.dataset": "zeek.notice", "notice.note": "ATTACK::Discovery"},
        {"_id": "es-old", "tags": ["alert"], "@timestamp": old},
        {"_id": "es-zeek-conn", "event.dataset": "zeek.conn", "@timestamp": recent},
        {
            "_id": "es-capture-loss",
            "event.dataset": "zeek.notice",
            "notice.note": "CaptureLoss::Too_Much_Loss",
        },
        {"_id": "es-synth", "tags": ["alert"], "synth.scenario_id": "dcsync-1"},
    ]


@pytest.mark.parametrize(
    ("extra", "alerts"),
    [
        (True, {"es-suricata", "es-endpoint", "es-sigma", "es-notice", "es-old"}),
        (False, {"es-suricata", "es-endpoint", "es-old"}),
    ],
)
def test_the_check_reads_the_feed_of_the_alerts_page(extra: bool, alerts: set[str]) -> None:
    """The grid evaluates the query against documents.

    NEGATIVE CONTROLS: the 30-day-old alert is an alert, because the check has
    no time window. The Zeek conn record and the CaptureLoss notice are on the
    grid, and the feed leaves them out. A planted synthetic alert is no alert.
    """
    from soc_ai.webui import anchor_check

    grid = DocGrid(_feed_docs())
    ids = [str(d["_id"]) for d in _feed_docs()]
    state = SimpleNamespace(
        elastic=grid,
        settings=Settings(**_base_settings_kwargs(), webui_extra_detections=extra),
    )
    got = asyncio.run(anchor_check.alert_status(state, ids))
    assert {i for i, status in got.items() if status == anchor_check.ALERT} == alerts
    assert {i for i, status in got.items() if status == anchor_check.NOT_ALERT} == set(ids) - alerts
    assert len(grid.searches) == 1


def test_the_check_asks_for_a_complete_read_of_each_id() -> None:
    from soc_ai.webui import anchor_check

    elastic = _Elastic({"es-old"})
    got = asyncio.run(anchor_check.alert_status(_state(elastic), ["es-old", "es-zeek"]))
    assert got == {"es-old": anchor_check.ALERT, "es-zeek": anchor_check.NOT_ALERT}
    assert "@timestamp" not in json.dumps(elastic.queries[0])
    assert elastic.kwargs[0]["size"] == 2
    assert elastic.kwargs[0]["source"] is False
    assert elastic.kwargs[0]["require_complete"] is True


def test_the_feed_sources_are_the_sources_of_the_alerts_page() -> None:
    from soc_ai.webui import alerts_query

    on = Settings(**_base_settings_kwargs(), webui_extra_detections=True)
    off = Settings(**_base_settings_kwargs(), webui_extra_detections=False)
    assert alerts_query.feed_sources(on) == [
        on.webui_alerts_query,
        alerts_query.SIGMA_SOURCE_OQL,
        alerts_query.NOTICE_SOURCE_OQL,
    ]
    assert alerts_query.feed_sources(off) == [off.webui_alerts_query]


def test_the_cache_answers_the_second_call_with_no_search() -> None:
    from soc_ai.webui import anchor_check

    elastic = _Elastic({f"es-{n}" for n in range(15)})
    state = _state(elastic)
    ids = [f"es-{n}" for n in range(30)]
    first = asyncio.run(anchor_check.alert_status(state, ids))
    second = asyncio.run(anchor_check.alert_status(state, ids))
    assert first == second
    assert sum(1 for v in first.values() if v == anchor_check.ALERT) == 15
    assert len(elastic.queries) == 1


def test_the_cache_asks_again_after_its_ttl_and_holds_a_bounded_count() -> None:
    from soc_ai.webui import anchor_check

    now = [1000.0]
    cache = anchor_check.AnchorAlertCache(size=3, clock=lambda: now[0])
    assert anchor_check.ANSWER_TTL_S >= 3600
    for n in range(4):
        cache.put(("k", f"es-{n}"), anchor_check.ALERT)
    assert cache.get(("k", "es-0")) is None
    assert cache.get(("k", "es-3")) == anchor_check.ALERT
    now[0] += anchor_check.ANSWER_TTL_S + 1
    assert cache.get(("k", "es-3")) is None


@pytest.mark.parametrize(
    "fail",
    [
        EsConnectionError("down"),
        TimeoutError(),
        RuntimeError("partial search results"),
    ],
)
def test_a_grid_failure_answers_unknown_and_the_next_read_asks_again(
    fail: BaseException,
) -> None:
    from soc_ai.webui import anchor_check

    now = [1000.0]
    elastic = _Elastic({"es-wmi"}, fail=fail)
    state = _state(elastic)
    state.anchor_alert_cache = anchor_check.AnchorAlertCache(clock=lambda: now[0])
    got = asyncio.run(anchor_check.alert_status(state, ["es-wmi"]))
    assert got == {"es-wmi": anchor_check.UNKNOWN}
    # A failure stands for a short hold, so a poll does not ask a sick grid.
    asyncio.run(anchor_check.alert_status(state, ["es-wmi"]))
    assert len(elastic.queries) == 1
    now[0] += anchor_check.FAILURE_HOLD_S + 1
    elastic.fail = None
    assert asyncio.run(anchor_check.alert_status(state, ["es-wmi"])) == {
        "es-wmi": anchor_check.ALERT
    }
    assert len(elastic.queries) == 2


def test_a_partial_read_answers_unknown() -> None:
    """A shard that failed can hide the alert. That is "could not see"."""
    from soc_ai.so_client.elastic import GridPartialResultsError
    from soc_ai.webui import anchor_check

    elastic = _Elastic({"es-wmi"}, fail=GridPartialResultsError("1 of 3 shards failed"))
    got = asyncio.run(anchor_check.alert_status(_state(elastic), ["es-wmi", "es-other"]))
    assert got == {"es-wmi": anchor_check.UNKNOWN, "es-other": anchor_check.UNKNOWN}


def test_no_ids_ask_nothing() -> None:
    from soc_ai.webui import anchor_check

    elastic = _Elastic(set())
    assert asyncio.run(anchor_check.alert_status(_state(elastic), ["", ""])) == {}
    assert elastic.queries == []


T = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


@pytest.mark.asyncio
async def test_the_check_searches_around_the_settled_time_of_each_anchor(
    settings_kratos: Settings,
) -> None:
    """FINDING 4 (2026-12-12): the check searched every shard and passed the 12 s bound.

    An investigation stores the event time of its anchor. The check asks the
    feed in two days around that time. An anchor that the near window holds
    but the feed leaves out is telemetry, and it costs no wider search. Only
    an anchor that the near window does not hold is asked in the far window.
    An anchor with no stored time is asked with no window, as before.
    """
    from soc_ai.webui import anchor_check

    from tests.test_id_lookup import far, near, ranges
    from tests.test_rule_decision_selection import maker_for, seed_fp

    maker = await maker_for(settings_kratos)
    for doc_id in ("es-alert", "es-zeek", "es-far"):
        await seed_fp(maker, doc_id, report_extra={"event_time": T.isoformat()})
    grid = DocGrid(
        [
            {
                "_id": "es-alert",
                "tags": ["alert"],
                "@timestamp": (T - timedelta(hours=2)).isoformat(),
            },
            {"_id": "es-zeek", "event.dataset": "zeek.conn", "@timestamp": T.isoformat()},
            {
                "_id": "es-far",
                "tags": ["alert"],
                "@timestamp": (T - timedelta(days=12)).isoformat(),
            },
            {
                "_id": "es-untimed",
                "tags": ["alert"],
                "@timestamp": (T - timedelta(days=200)).isoformat(),
            },
        ]
    )
    state = SimpleNamespace(elastic=grid, settings=settings_kratos, db_sessionmaker=maker)
    got = await anchor_check.alert_status(
        state, ["es-alert", "es-zeek", "es-far", "es-untimed", "es-gone"]
    )
    assert got == {
        "es-alert": anchor_check.ALERT,
        "es-zeek": anchor_check.NOT_ALERT,
        "es-far": anchor_check.ALERT,
        "es-untimed": anchor_check.ALERT,
        "es-gone": anchor_check.NOT_ALERT,
    }
    # The feed in the near window, the documents of the near window, and the
    # feed with no window for the ids with no time. The feed in the far window
    # runs after them, in the background task of the cache.
    assert [ranges(s["query"]) for s in grid.searches] == [[near(T)], [near(T)], [], [far(T)]]
    feed = json.dumps(grid.searches[0]["query"])
    assert '"alert"' in feed
    assert '"alert"' not in json.dumps(grid.searches[1]["query"])


def test_a_failure_that_repeats_holds_longer_and_an_answer_ends_the_hold() -> None:
    """A dead grid costs the list one slow read in each hold, and the hold grows.

    GET /investigations?waits=true reads the anchors on each poll. A hold of
    15 s let each poll wait for the grid timeout again. The hold doubles on
    each failure in a row, to at most two minutes, and the first answer
    resets it.
    """
    from soc_ai.webui import anchor_check

    now = [1000.0]
    elastic = _Elastic({"es-wmi"}, fail=EsConnectionError("down"))
    state = _state(elastic)
    state.anchor_alert_cache = anchor_check.AnchorAlertCache(clock=lambda: now[0])

    def ask() -> str:
        return asyncio.run(anchor_check.alert_status(state, ["es-wmi"]))["es-wmi"]

    holds: list[float] = []
    for _ in range(6):
        reads = len(elastic.queries)
        assert ask() == anchor_check.UNKNOWN
        assert len(elastic.queries) == reads + 1
        hold = state.anchor_alert_cache.failure_hold(anchor_check.UNTIMED_PHASE)
        holds.append(hold)
        # Inside the hold, a poll asks the grid nothing.
        now[0] += hold - 1
        assert ask() == anchor_check.UNKNOWN
        assert len(elastic.queries) == reads + 1
        now[0] += 2
    assert holds == [15.0, 30.0, 60.0, 120.0, 120.0, 120.0]
    assert anchor_check.FAILURE_HOLD_MAX_S == 120.0

    elastic.fail = None
    assert ask() == anchor_check.ALERT
    elastic.fail = EsConnectionError("down again")
    state.anchor_alert_cache.put(("other", "x"), anchor_check.ALERT)
    assert (
        asyncio.run(anchor_check.alert_status(state, ["es-new"]))["es-new"] == anchor_check.UNKNOWN
    )
    hold = state.anchor_alert_cache.failure_hold(anchor_check.UNTIMED_PHASE)
    assert hold == anchor_check.FAILURE_HOLD_S


def test_concurrent_failures_of_one_outage_count_as_one_failure() -> None:
    """Review 2026-12-12: each failed call counted as one failure in a row.

    The needs-you count polls from each tab, and the list reads with
    waits=true, so calls run at the same time. Four calls that failed on one
    timeout of the grid held UNKNOWN for 120 s. One outage now counts once
    for each hold, so the hold starts at 15 s.
    """
    from soc_ai.webui import anchor_check

    now = [1000.0]
    elastic = _Elastic({"es-wmi"}, fail=EsConnectionError("down"))
    state = _state(elastic)
    cache = anchor_check.AnchorAlertCache(clock=lambda: now[0])
    state.anchor_alert_cache = cache

    async def four_polls() -> list[dict[str, str]]:
        return list(
            await asyncio.gather(*(anchor_check.alert_status(state, ["es-wmi"]) for _ in range(4)))
        )

    got = asyncio.run(four_polls())
    assert got == [{"es-wmi": anchor_check.UNKNOWN}] * 4
    assert cache.failure_hold(anchor_check.UNTIMED_PHASE) == anchor_check.FAILURE_HOLD_S
    # After the hold the next failure is the second in a row.
    now[0] += anchor_check.FAILURE_HOLD_S + 1
    asyncio.run(four_polls())
    assert cache.failure_hold(anchor_check.UNTIMED_PHASE) == 2 * anchor_check.FAILURE_HOLD_S


class _SlowGrid(DocGrid):
    """The document double. A search whose range matches ``slow`` waits past the bound."""

    def __init__(self, docs: list[dict[str, Any]], *, slow: Any) -> None:
        super().__init__(docs)
        self.slow = slow

    async def search(self, index: str, query: Any, **kwargs: Any) -> Any:
        from tests.test_id_lookup import ranges

        if self.slow(ranges(query)):
            self.searches.append({"index": index, "query": query, **kwargs})
            await asyncio.sleep(30)
        return await super().search(index, query, **kwargs)


async def _seeded_anchors(settings: Settings, *ids: str) -> Any:
    from tests.test_rule_decision_selection import maker_for, seed_fp

    maker = await maker_for(settings)
    for doc_id in ids:
        await seed_fp(maker, doc_id, report_extra={"event_time": T.isoformat()})
    return maker


def _near_docs() -> list[dict[str, Any]]:
    return [
        {"_id": "es-alert", "tags": ["alert"], "@timestamp": (T - timedelta(hours=2)).isoformat()},
        {"_id": "es-zeek", "event.dataset": "zeek.conn", "@timestamp": T.isoformat()},
        {"_id": "es-untimed", "tags": ["alert"], "@timestamp": T.isoformat()},
    ]


@pytest.mark.asyncio
async def test_a_slow_far_search_costs_only_the_ids_it_asks(settings_kratos: Settings) -> None:
    """Review 2026-12-12: one timeout covered the near, the settle and the far search.

    The waits list holds many anchors, and one aged out of the grid. The near
    window answers the others in 0.2 s. The far search for the one opens most
    shards and passes the bound. Before the fix every anchor of the batch
    answered UNKNOWN. The near answers now stand, and only the far id is
    UNKNOWN.
    """
    from soc_ai.webui import anchor_check

    from tests.test_id_lookup import far, near

    settings = settings_kratos.model_copy(update={"webui_grid_timeout_s": 1})
    maker = await _seeded_anchors(settings, "es-alert", "es-zeek", "es-aged")
    grid = _SlowGrid(_near_docs(), slow=lambda r: r == [far(T)])
    state = SimpleNamespace(elastic=grid, settings=settings, db_sessionmaker=maker)

    got = await anchor_check.alert_status(state, ["es-alert", "es-zeek", "es-aged", "es-untimed"])

    assert got == {
        "es-alert": anchor_check.ALERT,
        "es-zeek": anchor_check.NOT_ALERT,
        "es-aged": anchor_check.UNKNOWN,
        "es-untimed": anchor_check.ALERT,
    }
    from tests.test_id_lookup import ranges

    assert sorted(map(str, (ranges(s["query"]) for s in grid.searches))) == sorted(
        map(str, [[near(T)], [near(T)], [far(T)], []])
    )
    await _cancel_far(state)


@pytest.mark.asyncio
async def test_a_slow_search_with_no_window_costs_only_the_ids_with_no_time(
    settings_kratos: Settings,
) -> None:
    from soc_ai.webui import anchor_check

    settings = settings_kratos.model_copy(update={"webui_grid_timeout_s": 1})
    maker = await _seeded_anchors(settings, "es-alert", "es-zeek")
    grid = _SlowGrid(_near_docs(), slow=lambda r: r == [])
    state = SimpleNamespace(elastic=grid, settings=settings, db_sessionmaker=maker)

    got = await anchor_check.alert_status(state, ["es-alert", "es-zeek", "es-untimed"])

    assert got == {
        "es-alert": anchor_check.ALERT,
        "es-zeek": anchor_check.NOT_ALERT,
        "es-untimed": anchor_check.UNKNOWN,
    }


@pytest.mark.asyncio
async def test_an_answer_of_the_near_window_does_not_end_the_hold_of_the_far_search(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review 2026-12-12: one counter held the failures of every search.

    A detail page checked one healthy anchor, the count went back to 0, and
    the list waited for the slow far search again after 15 s.
    """
    from soc_ai.webui import anchor_check

    from tests.test_id_lookup import far

    monkeypatch.setattr(anchor_check, "FAR_TIMEOUT_S", 0.05)
    settings = settings_kratos.model_copy(update={"webui_grid_timeout_s": 1})
    maker = await _seeded_anchors(settings, "es-alert", "es-zeek", "es-aged")
    grid = _SlowGrid(_near_docs(), slow=lambda r: r == [far(T)])
    now = [1000.0]
    state = SimpleNamespace(
        elastic=grid,
        settings=settings,
        db_sessionmaker=maker,
        anchor_alert_cache=anchor_check.AnchorAlertCache(clock=lambda: now[0]),
    )
    cache = state.anchor_alert_cache

    assert (await anchor_check.alert_status(state, ["es-aged"]))["es-aged"] == "unknown"
    await cache.settle_far(5.0)
    assert cache.failure_hold(anchor_check.FAR_PHASE) == anchor_check.FAR_FAILURE_HOLD_S
    # A detail page checks one healthy anchor in its near window.
    assert (await anchor_check.alert_status(state, ["es-alert"]))["es-alert"] == "alert"
    now[0] += anchor_check.FAR_FAILURE_HOLD_S + 1
    assert (await anchor_check.alert_status(state, ["es-aged"]))["es-aged"] == "unknown"
    await cache.settle_far(5.0)
    # The second far failure in a row doubles the hold of the far search.
    assert cache.failure_hold(anchor_check.FAR_PHASE) == 2 * anchor_check.FAR_FAILURE_HOLD_S
    assert cache.failure_hold(anchor_check.NEAR_PHASE) == anchor_check.FAILURE_HOLD_S


# -- the far phase runs outside the request path (round 3 of review 2026-12-12) --
#
# On the range the 60 day far search for an anchor that the grid no longer holds
# took 27 s cold. The anchor stayed UNKNOWN, GET /investigations?waits=true held
# about 12 s, and the search ran again each time the hold expired. The far search
# now runs in a background task of the cache, and a call answers from the cache.


def _ranges(query: Any) -> list[tuple[str, str]]:
    from tests.test_id_lookup import ranges

    return ranges(query)


async def _cancel_far(state: Any) -> None:
    from soc_ai.webui import anchor_check

    for task in anchor_check.background_tasks(state):
        task.cancel()
        with contextlib.suppress(BaseException):
            await task


@pytest.mark.asyncio
async def test_a_list_call_never_waits_on_the_far_search(settings_kratos: Settings) -> None:
    from soc_ai.webui import anchor_check

    from tests.test_id_lookup import far

    settings = settings_kratos.model_copy(update={"webui_grid_timeout_s": 3})
    maker = await _seeded_anchors(settings, "es-alert", "es-zeek", "es-aged", "es-near")
    grid = _SlowGrid(
        [*_near_docs(), {"_id": "es-near", "tags": ["alert"], "@timestamp": T.isoformat()}],
        slow=lambda r: r == [far(T)],
    )
    state = SimpleNamespace(elastic=grid, settings=settings, db_sessionmaker=maker)
    loop = asyncio.get_running_loop()
    try:
        started = loop.time()
        got = await anchor_check.alert_status(state, ["es-alert", "es-zeek", "es-aged"])
        assert loop.time() - started < 1.0
        assert got == {
            "es-alert": anchor_check.ALERT,
            "es-zeek": anchor_check.NOT_ALERT,
            "es-aged": anchor_check.UNKNOWN,
        }
        # The far search runs. A second call answers at once and starts no other.
        far_searches = [s for s in grid.searches if [far(T)] == _ranges(s["query"])]
        searches = len(grid.searches)
        started = loop.time()
        again = await anchor_check.alert_status(state, ["es-aged"])
        assert loop.time() - started < 1.0
        assert again == {"es-aged": anchor_check.UNKNOWN}
        assert len(grid.searches) == searches
        assert far_searches
        # NEGATIVE CONTROL: a near answer does not wait for the far search.
        started = loop.time()
        near = await anchor_check.alert_status(state, ["es-near"])
        assert loop.time() - started < 0.2
        assert near == {"es-near": anchor_check.ALERT}
    finally:
        await _cancel_far(state)


@pytest.mark.asyncio
async def test_a_far_search_with_no_hit_answers_not_alert_on_a_later_call(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The answer that an aged-out alert had before the time windows, on a grid that answered."""
    from soc_ai.webui import anchor_check

    from tests.test_id_lookup import far

    monkeypatch.setattr(anchor_check, "FAR_WAIT_S", 0.0)
    maker = await _seeded_anchors(settings_kratos, "es-aged")
    grid = DocGrid(_near_docs())
    state = SimpleNamespace(elastic=grid, settings=settings_kratos, db_sessionmaker=maker)
    assert (await anchor_check.alert_status(state, ["es-aged"]))["es-aged"] == "unknown"
    await state.anchor_alert_cache.settle_far(5.0)
    searches = len(grid.searches)
    assert (await anchor_check.alert_status(state, ["es-aged"]))["es-aged"] == "not_alert"
    assert len(grid.searches) == searches
    from tests.test_id_lookup import ranges

    assert [far(T)] in [ranges(s["query"]) for s in grid.searches]


@pytest.mark.asyncio
async def test_a_far_search_that_fails_holds_for_minutes_growing_to_half_an_hour(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The hold of a failed far search starts at 5 minutes and stops at 30 minutes.

    Review 2026-12-12, round 3, finding 7: the hold grew to the life of an
    answer, 6 hours. Each unknown entry keeps the hold of its own put, so
    after a long grid outage a write on such an anchor answered "unknown
    anchor" for hours. The cap is now 30 minutes.
    """
    from soc_ai.webui import anchor_check

    monkeypatch.setattr(anchor_check, "FAR_TIMEOUT_S", 0.05)
    maker = await _seeded_anchors(settings_kratos, "es-aged")
    from tests.test_id_lookup import far

    grid = _SlowGrid(_near_docs(), slow=lambda r: r == [far(T)])
    now = [1000.0]
    cache = anchor_check.AnchorAlertCache(clock=lambda: now[0])
    state = SimpleNamespace(
        elastic=grid, settings=settings_kratos, db_sessionmaker=maker, anchor_alert_cache=cache
    )
    holds: list[float] = []
    for _ in range(9):
        assert (await anchor_check.alert_status(state, ["es-aged"]))["es-aged"] == "unknown"
        await cache.settle_far(5.0)
        hold = cache.failure_hold(anchor_check.FAR_PHASE)
        holds.append(hold)
        # Inside the hold a call asks the grid nothing.
        searches = len(grid.searches)
        now[0] += hold - 1
        assert (await anchor_check.alert_status(state, ["es-aged"]))["es-aged"] == "unknown"
        assert len(grid.searches) == searches
        now[0] += 2
    assert holds == [300.0, 600.0, 1200.0, 1800.0, 1800.0, 1800.0, 1800.0, 1800.0, 1800.0]
    assert anchor_check.FAR_FAILURE_HOLD_MAX_S == 1800.0
    # An answer still stands for 6 hours.
    assert anchor_check.ANSWER_TTL_S == 21600.0
    # The near phase keeps its own short hold.
    assert cache.failure_hold(anchor_check.NEAR_PHASE) == anchor_check.FAILURE_HOLD_S


@pytest.mark.asyncio
async def test_one_far_search_runs_at_a_time(settings_kratos: Settings) -> None:
    from soc_ai.webui import anchor_check

    from tests.test_id_lookup import ranges

    maker = await _seeded_anchors(settings_kratos, "es-aged", "es-gone")
    grid = _SlowGrid(_near_docs(), slow=lambda r: len(r) == 1 and r[0][0] < "2026-11-15")
    state = SimpleNamespace(elastic=grid, settings=settings_kratos, db_sessionmaker=maker)
    try:
        await asyncio.gather(
            anchor_check.alert_status(state, ["es-aged"]),
            anchor_check.alert_status(state, ["es-gone"]),
        )
        await anchor_check.alert_status(state, ["es-aged", "es-gone"])
        far_reads = [
            s for s in grid.searches if (r := ranges(s["query"])) and r[0][0] < "2026-11-15"
        ]
        assert len(far_reads) == 1
        assert len(anchor_check.background_tasks(state)) == 1
    finally:
        await _cancel_far(state)


class _HangFar:
    """The near window answers "not held". The far search hangs until it is cancelled."""

    def __init__(self) -> None:
        self.far_cancelled = 0

    async def search(self, index: str, query: dict[str, Any], **kwargs: Any) -> Any:
        from soc_ai.so_client import id_lookup
        from soc_ai.so_client.elastic import EsSearchResult

        wide = False
        for lo, hi in _ranges(query):
            a = datetime.fromisoformat(lo.replace("Z", "+00:00"))
            b = datetime.fromisoformat(hi.replace("Z", "+00:00"))
            wide = wide or (b - a) > 4 * id_lookup.NEAR
        if wide:
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                self.far_cancelled += 1
                raise
        return EsSearchResult(total=0, took_ms=1, hits=[])


def test_the_far_task_does_not_outlive_the_app(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lifespan cancels and drains the far task before the ES client closes.

    The review of 2026-12-12, round 3, probed this path. No test held it.
    """
    from unittest.mock import AsyncMock, patch

    from fastapi.testclient import TestClient
    from soc_ai.main import create_app
    from soc_ai.webui import anchor_check

    at = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    async def times(_maker: Any, ids: list[str]) -> dict[str, datetime]:
        return dict.fromkeys(ids, at)

    monkeypatch.setattr(anchor_check.inv_svc, "lookup_times", times)
    seen: dict[str, Any] = {}
    hang = _HangFar()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as client:
            app.state.elastic = hang  # the check reads state.elastic at call time
            assert client.portal is not None

            async def ask() -> dict[str, str]:
                out = await anchor_check.alert_status(app.state, ["id-a"])
                seen["task"] = anchor_check.background_tasks(app.state)[0]
                return out

            assert client.portal.call(ask) == {"id-a": anchor_check.UNKNOWN}
            assert not seen["task"].done()
    assert seen["task"].done()
    assert hang.far_cancelled == 1
