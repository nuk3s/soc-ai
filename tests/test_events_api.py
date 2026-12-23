"""One document from the grid, by id, for the evidence chips."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest
from elastic_transport import ApiResponseMeta, HttpHeaders, TransportError
from elasticsearch import BadRequestError
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            yield test_client


def test_a_document_comes_back_with_its_dataset_and_timestamp(client: TestClient) -> None:
    doc = {
        "@timestamp": "2026-09-18T10:00:00Z",
        "event": {"dataset": "system.security", "code": "4662"},
    }
    with patch("soc_ai.api.webui.routes_events.get_event_raw", AsyncMock(return_value=doc)):
        res = client.get("/api/v1/events/abc123")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["id"] == "abc123" and body["dataset"] == "system.security"
    assert body["timestamp"] == "2026-09-18T10:00:00Z"
    assert body["source"]["event"]["code"] == "4662"


def test_a_missing_document_is_a_404_with_a_hint(client: TestClient) -> None:
    with patch(
        "soc_ai.api.webui.routes_events.get_event_raw",
        AsyncMock(return_value={"error": "event not found", "event_id": "nope"}),
    ):
        res = client.get("/api/v1/events/nope")
    assert res.status_code == 404
    assert res.json()["detail"]["reason"] == "event_not_found"
    assert "aged out" in res.json()["detail"]["hint"]


def _es_meta(status: int) -> ApiResponseMeta:
    return ApiResponseMeta(
        status=status,
        http_version="1.1",
        headers=HttpHeaders({}),
        duration=0.0,
        node=None,  # type: ignore[arg-type]
    )


@pytest.mark.parametrize(
    "grid_failure",
    [TransportError("connection refused"), TimeoutError()],
    ids=["transport_error", "timeout"],
)
def test_an_unreachable_grid_is_a_retryable_503(
    client: TestClient, grid_failure: BaseException
) -> None:
    # The evidence chip must get the same retryable card every other grid read
    # answers with, not an unhandled 500.
    with patch("soc_ai.api.webui.routes_events.get_event_raw", AsyncMock(side_effect=grid_failure)):
        res = client.get("/api/v1/events/abc123")
    assert res.status_code == 503, res.text
    assert res.json()["detail"]["reason"] == "grid_unavailable"


def test_a_query_the_grid_rejects_is_a_400_not_a_500(client: TestClient) -> None:
    rejected = BadRequestError("failed to parse", meta=_es_meta(400), body={})
    with patch("soc_ai.api.webui.routes_events.get_event_raw", AsyncMock(side_effect=rejected)):
        res = client.get("/api/v1/events/abc123")
    assert res.status_code == 400, res.text
    assert res.json()["detail"]["reason"] == "bad_query"


def test_a_slow_grid_read_is_cut_at_the_console_timeout(
    client: TestClient, settings_kratos: Settings
) -> None:
    # The route, not the ES client's retry budget, decides how long the chip
    # request may block the browser.
    settings_kratos.webui_grid_timeout_s = 1

    async def never_answers(*_args: object, **_kwargs: object) -> dict[str, object]:
        await asyncio.sleep(5)
        return {}

    with patch("soc_ai.api.webui.routes_events.get_event_raw", never_answers):
        res = client.get("/api/v1/events/abc123")
    # With no known time the read is the search with no window. Its own
    # answer says that the search did not finish (review 2026-12-13).
    assert res.status_code == 504, res.text
    assert res.json()["detail"]["reason"] == "document_search_unfinished"


# -- the time window of the lookup (review 2026-12-12) -------------------------
#
# The route searched every shard of the grid for one id. On the range that took
# 37.8 s against the 12 s bound, so the chip answered 503 on each press. The
# lookup now searches around a known time: the time that the console sends, or
# the event time of an investigation of the document.

_T = "2026-12-01T12:00:00Z"


@pytest.fixture
def grid(settings_kratos: Settings) -> Iterator[tuple[TestClient, AsyncMock]]:
    fake_es = AsyncMock()
    fake_es.search.return_value = {
        "took": 1,
        "hits": {
            "total": {"value": 1, "relation": "eq"},
            "hits": [{"_id": "ev-1", "_source": {"@timestamp": _T}}],
        },
    }
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            yield test_client, fake_es


def _windows(fake_es: AsyncMock) -> list[list[tuple[str, str]]]:
    from tests.test_id_lookup import ranges

    return [ranges(call.kwargs["body"]["query"]) for call in fake_es.search.await_args_list]


def test_the_console_time_bounds_the_lookup(grid: tuple[TestClient, AsyncMock]) -> None:
    from datetime import UTC, datetime

    from tests.test_id_lookup import near

    client, fake_es = grid
    res = client.get("/api/v1/events/ev-1", params={"at": _T})
    assert res.status_code == 200, res.text
    assert _windows(fake_es) == [[near(datetime(2026, 12, 1, 12, 0, tzinfo=UTC))]]


def test_the_event_time_of_an_investigation_bounds_the_lookup(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    import functools
    from datetime import UTC, datetime

    from tests.test_id_lookup import near
    from tests.test_rule_decision_selection import seed_fp

    client, fake_es = grid
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
    assert client.portal is not None
    client.portal.call(functools.partial(seed_fp, maker, "ev-1", report_extra={"event_time": _T}))
    res = client.get("/api/v1/events/ev-1")
    assert res.status_code == 200, res.text
    assert _windows(fake_es) == [[near(datetime(2026, 12, 1, 12, 0, tzinfo=UTC))]]


def test_with_no_known_time_the_lookup_has_no_window(grid: tuple[TestClient, AsyncMock]) -> None:
    client, fake_es = grid
    res = client.get("/api/v1/events/ev-1", params={"at": "not a time"})
    assert res.status_code == 200, res.text
    assert _windows(fake_es) == [[]]


@pytest.mark.parametrize("edge", ["0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"])
def test_a_console_time_at_the_edge_of_the_calendar_is_no_time(
    grid: tuple[TestClient, AsyncMock], edge: str
) -> None:
    """Review 2026-12-12: the window of such a time raised OverflowError, a 500.

    0001-01-01T00:00:00Z is the zero time that Go programs emit.
    """
    client, fake_es = grid
    res = client.get("/api/v1/events/ev-1", params={"at": edge})
    assert res.status_code == 200, res.text
    assert _windows(fake_es) == [[]]


# -- a console time is near the document, not its own time (review 2026-12-12) --
#
# The hunt page sends the start of the hunt with each document chip. A lead
# hunt can cite a document of its lead that is older than the hunt by more than
# 30 days. Both windows missed it, and the drawer said that the grid holds no
# such document.

_OLD = "2026-10-17T12:00:00Z"


def _holds_only_with_no_window(fake_es: AsyncMock) -> None:
    """The grid holds ev-1 at _OLD: 45 days before _T, outside both windows of _T."""
    from tests.test_id_lookup import ranges

    async def answer(*_args: object, **kwargs: object) -> dict[str, object]:
        body = kwargs["body"]
        assert isinstance(body, dict)
        held = not ranges(body["query"]) or any(
            lo <= _OLD <= hi for lo, hi in ranges(body["query"])
        )
        hits = [{"_id": "ev-1", "_source": {"@timestamp": _OLD}}] if held else []
        return {"took": 1, "hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}

    fake_es.search.side_effect = answer


def test_a_document_older_than_both_windows_of_the_console_time_is_found(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    from datetime import UTC, datetime

    from tests.test_id_lookup import far, near

    client, fake_es = grid
    _holds_only_with_no_window(fake_es)
    res = client.get("/api/v1/events/ev-1", params={"at": _T})
    assert res.status_code == 200, res.text
    assert res.json()["timestamp"] == _OLD
    at = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    assert _windows(fake_es) == [[near(at)], [far(at)], []]


def test_the_store_time_of_the_document_comes_before_the_console_time(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    """The store holds the time of the document itself, so its near window finds it."""
    import functools
    from datetime import UTC, datetime

    from tests.test_id_lookup import near
    from tests.test_rule_decision_selection import seed_fp

    client, fake_es = grid
    _holds_only_with_no_window(fake_es)
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
    assert client.portal is not None
    client.portal.call(functools.partial(seed_fp, maker, "ev-1", report_extra={"event_time": _OLD}))
    res = client.get("/api/v1/events/ev-1", params={"at": _T})
    assert res.status_code == 200, res.text
    assert _windows(fake_es) == [[near(datetime(2026, 10, 17, 12, 0, tzinfo=UTC))]]


def test_a_document_that_no_search_finds_with_a_store_time_is_not_found(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    """NEGATIVE CONTROL: the store time is the time of the document, so it is no hint."""
    import functools
    from datetime import UTC, datetime

    from tests.test_id_lookup import far, near
    from tests.test_rule_decision_selection import seed_fp

    client, fake_es = grid
    fake_es.search.return_value = {
        "took": 1,
        "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
    }
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
    assert client.portal is not None
    client.portal.call(functools.partial(seed_fp, maker, "ev-1", report_extra={"event_time": _T}))
    res = client.get("/api/v1/events/ev-1", params={"at": _T})
    assert res.status_code == 404, res.text
    at = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    assert _windows(fake_es) == [[near(at)], [far(at)]]


# -- a document that the windows do not hold (round 3 of review 2026-12-12) ----
#
# On the range the search with no window takes 27 s to 38 s cold, past the 12 s
# bound. The chip of a document that aged out waited 12 s, answered 503, and the
# drawer said "Could not read the document." The near and far windows had
# answered cleanly with no hit. Only the last search did not answer. The route
# now gives that search a short bound of its own, and a miss of the windows with
# no answer of that search is a distinct not-found result.


def _windows_miss_and_the_plain_search_hangs(fake_es: AsyncMock) -> None:
    from tests.test_id_lookup import ranges

    async def answer(*_args: object, **kwargs: object) -> dict[str, object]:
        body = kwargs["body"]
        assert isinstance(body, dict)
        if not ranges(body["query"]):
            await asyncio.sleep(30)
        return {"took": 1, "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}

    fake_es.search.side_effect = answer


def test_the_last_search_has_a_short_bound_of_its_own() -> None:
    from soc_ai.api.webui import routes_events

    assert 2.0 <= routes_events.UNWINDOWED_BOUND_S <= 3.0


def test_a_miss_of_both_windows_with_no_answer_of_the_last_search_is_not_near_the_time(
    grid: tuple[TestClient, AsyncMock], monkeypatch: pytest.MonkeyPatch
) -> None:
    import time
    from datetime import UTC, datetime

    from soc_ai.api.webui import routes_events

    from tests.test_id_lookup import far, near

    monkeypatch.setattr(routes_events, "UNWINDOWED_BOUND_S", 0.2)
    client, fake_es = grid
    _windows_miss_and_the_plain_search_hangs(fake_es)
    started = time.monotonic()
    res = client.get("/api/v1/events/ev-1", params={"at": _T})
    assert time.monotonic() - started < 5
    assert res.status_code == 404, res.text
    detail = res.json()["detail"]
    assert detail["reason"] == "not_found_near_event_time"
    assert detail["window"] == {
        "start": "2026-11-01T12:00:00Z",
        "end": "2026-12-31T12:00:00Z",
        "days": 30,
    }
    assert detail["hint"] == (
        "The grid holds no document with this id within 30 days of the event time. "
        "The document may have aged out."
    )
    at = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    assert _windows(fake_es) == [[near(at)], [far(at)], []]


def test_a_transport_error_of_the_last_search_is_a_retryable_503(
    grid: tuple[TestClient, AsyncMock], settings_kratos: Settings
) -> None:
    """NEGATIVE CONTROL: the windows miss, then the grid drops the connection on the last search.

    The review of 2026-12-12, round 3, probed this path. A transport error is
    no answer, so the route knows nothing of the id.
    """
    from elastic_transport import ConnectionError as EsConnectionError

    from tests.test_id_lookup import ranges

    settings_kratos.es_max_retries = 0
    client, fake_es = grid

    async def answer(*_args: object, **kwargs: object) -> dict[str, object]:
        body = kwargs["body"]
        assert isinstance(body, dict)
        if not ranges(body["query"]):
            raise EsConnectionError("grid went away")
        return {"took": 1, "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}

    fake_es.search.side_effect = answer
    res = client.get("/api/v1/events/ev-1", params={"at": _T})
    assert res.status_code == 503, res.text


def test_a_window_that_does_not_answer_is_still_a_retryable_503(
    grid: tuple[TestClient, AsyncMock], settings_kratos: Settings
) -> None:
    """NEGATIVE CONTROL: unknown is not "not found" when a window did not answer."""
    settings_kratos.webui_grid_timeout_s = 1
    client, fake_es = grid

    async def hangs(*_args: object, **_kwargs: object) -> dict[str, object]:
        await asyncio.sleep(30)
        return {}

    fake_es.search.side_effect = hangs
    res = client.get("/api/v1/events/ev-1", params={"at": _T})
    assert res.status_code == 503, res.text
    assert res.json()["detail"]["reason"] == "grid_unavailable"


def test_with_no_known_time_a_search_that_does_not_finish_is_a_504_with_its_sentence(
    grid: tuple[TestClient, AsyncMock], settings_kratos: Settings
) -> None:
    """The store holds no time, and the search with no window does not finish in its bound.

    Review 2026-12-13: on the range the read waited 12.0 s and answered the
    generic 503 grid_unavailable for a missing id and for a recent id. The
    drawer said "The grid did not answer in time." The route knows nothing of
    the id, so the answer is no "not found". It now names the search that did
    not finish and the next step.
    """
    settings_kratos.webui_grid_timeout_s = 1
    client, fake_es = grid
    _windows_miss_and_the_plain_search_hangs(fake_es)
    res = client.get("/api/v1/events/ev-1")
    assert res.status_code == 504, res.text
    assert res.json()["detail"] == {
        "reason": "document_search_unfinished",
        "hint": (
            "The grid did not finish the search for this document in 1 s. soc-ai does not know "
            "the time of the document, so the search had no time window. Press Retry. A second "
            "search can be faster."
        ),
    }
    # The one search had no window.
    assert _windows(fake_es) == [[]]


@pytest.mark.parametrize(
    ("es_ok", "age_s", "status"), [(False, 5, 503), (True, 5, 504), (False, 600, 504)]
)
def test_a_grid_that_the_health_probe_found_down_keeps_the_grid_card(
    grid: tuple[TestClient, AsyncMock],
    settings_kratos: Settings,
    es_ok: bool,
    age_s: float,
    status: int,
) -> None:
    """Review 2026-12-13, a note: a grid that takes the connection and never
    answers gave the 504 of an unfinished search. That sentence names no fault
    of the grid. When the last health probe, at most 2 minutes old, found
    Elasticsearch down, the answer is the 503 grid card again. A probe that
    found it up, or an old probe, keeps the 504."""
    import time

    settings_kratos.webui_grid_timeout_s = 1
    client, fake_es = grid
    _windows_miss_and_the_plain_search_hangs(fake_es)
    leg = {"ok": es_ok, "detail": "x", "state": "ok" if es_ok else "down"}
    client.app.state._health_probe_cache = (  # type: ignore[attr-defined]
        time.monotonic() - age_s,
        {"es": leg, "llm": {"ok": True, "detail": "x"}, "so": {"ok": True, "detail": "x"}},
    )
    res = client.get("/api/v1/events/ev-1")
    assert res.status_code == status, res.text
    reason = res.json()["detail"]["reason"]
    assert reason == ("grid_unavailable" if status == 503 else "document_search_unfinished")


def test_the_sentence_names_the_bound_of_the_console(settings_kratos: Settings) -> None:
    from soc_ai.api.webui import routes_events

    settings_kratos.webui_grid_timeout_s = 12
    assert routes_events.unfinished_hint(settings_kratos).startswith(
        "The grid did not finish the search for this document in 12 s. "
    )


def test_the_step_of_an_unfinished_search_holds_on_every_surface(settings_kratos: Settings) -> None:
    """Walk 2026-12-13: the step "Open the document from an investigation or a
    hunt, which gives the time of the document." showed for a chip of the
    Cited evidence of an investigation page. The store reads the stored hits,
    the observations and the hunt findings for every chip, so a page of an
    investigation or a hunt gives no time that the store does not give. The
    step names the Retry button of the drawer, which each surface shows."""
    from soc_ai.api.webui import routes_events

    hint = routes_events.unfinished_hint(settings_kratos)
    assert "Open the document from" not in hint
    assert hint.endswith(" Press Retry. A second search can be faster.")


def test_the_console_states_the_unfinished_search_in_the_words_of_the_server(
    settings_kratos: Settings,
) -> None:
    """The drawer has a copy of the sentence for an answer with no hint."""
    import re
    from pathlib import Path

    from soc_ai.api.webui import routes_events

    drawer = (
        Path(__file__).resolve().parent.parent / "frontend/src/components/DocumentDrawer.tsx"
    ).read_text(encoding="utf-8")
    match = re.search(r"const SEARCH_UNFINISHED =\s*'([^']*)';", drawer)
    assert match, "DocumentDrawer.tsx has no SEARCH_UNFINISHED sentence"
    settings_kratos.webui_grid_timeout_s = 12
    server = routes_events.unfinished_hint(settings_kratos)
    assert match.group(1) == server.replace(" in 12 s.", ".", 1)


def test_a_window_with_a_store_time_that_does_not_answer_stays_a_503(
    grid: tuple[TestClient, AsyncMock], settings_kratos: Settings
) -> None:
    """NEGATIVE CONTROL: the 504 is for a read with no known time only."""
    import functools

    from tests.test_rule_decision_selection import seed_fp

    settings_kratos.webui_grid_timeout_s = 1
    client, fake_es = grid

    async def hangs(*_args: object, **_kwargs: object) -> dict[str, object]:
        await asyncio.sleep(30)
        return {}

    fake_es.search.side_effect = hangs
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
    assert client.portal is not None
    client.portal.call(functools.partial(seed_fp, maker, "ev-1", report_extra={"event_time": _T}))
    res = client.get("/api/v1/events/ev-1")
    assert res.status_code == 503, res.text
    assert res.json()["detail"]["reason"] == "grid_unavailable"


def test_a_window_that_read_only_some_shards_is_never_not_found(
    grid: tuple[TestClient, AsyncMock], settings_kratos: Settings
) -> None:
    """The route asks for a complete read (review 2026-12-12, round 3, finding 9).

    With es_fail_on_partial_results off, a window that read 3 of 5 shards and
    found no hit read as "The grid holds no document with this id." The
    shards that failed can hold the document.
    """
    settings_kratos.es_fail_on_partial_results = False
    client, fake_es = grid
    fake_es.search.return_value = {
        "took": 1,
        "timed_out": False,
        "_shards": {"total": 5, "successful": 3, "skipped": 0, "failed": 2},
        "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
    }
    res = client.get("/api/v1/events/ev-1", params={"at": _T})
    assert res.status_code == 503, res.text
    assert res.json()["detail"]["reason"] == "grid_unavailable"


# -- the span of the observation or of the hunt (round 3 of review 2026-12-12) --
#
# On lead 7 the observation of 2026-10-23 17:27 UTC cites documents of 28 h and
# 49.5 h before it. The 1 day window of the point missed them, and the read fell
# to the far window, which took 12 s to 22 s cold on the range. The chip now
# names its observation or its hunt, and the route searches their span.


def _holds_ev1_at(fake_es: AsyncMock, when: str) -> None:
    from tests.test_id_lookup import ranges

    async def answer(*_args: object, **kwargs: object) -> dict[str, object]:
        body = kwargs["body"]
        assert isinstance(body, dict)
        held = not ranges(body["query"]) or any(
            lo <= when <= hi for lo, hi in ranges(body["query"])
        )
        hits = [{"_id": "ev-1", "_source": {"@timestamp": when}}] if held else []
        return {"took": 1, "hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}}

    fake_es.search.side_effect = answer


def test_the_span_of_the_observation_bounds_the_lookup(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    from datetime import UTC, datetime, timedelta

    from soc_ai.store.models import EntityObservation

    from tests.test_id_lookup import near, window

    client, fake_es = grid
    at = datetime(2026, 10, 23, 17, 27, 41, tzinfo=UTC)
    _holds_ev1_at(fake_es, "2026-10-21T15:54:00Z")
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]

    async def seed() -> int:
        async with maker() as db:
            row = EntityObservation(
                entity_kind="host",
                entity_key="10.1.10.254",
                kind="above_baseline",
                spec_id="profile-connection-rate-spiked",
                fingerprint="fp-7",
                born_at=at.replace(tzinfo=None),
                first_seen_at=(at - timedelta(days=5)).replace(tzinfo=None),
                observed_at=at.replace(tzinfo=None),
                occurrences=13,
                document_ids=["ev-1"],
            )
            db.add(row)
            await db.commit()
            return int(row.id)

    assert client.portal is not None
    observation = client.portal.call(seed)
    res = client.get(
        "/api/v1/events/ev-1",
        params={"at": "2026-10-23T17:27:41.297000Z", "observation": observation},
    )
    assert res.status_code == 200, res.text
    assert res.json()["timestamp"] == "2026-10-21T15:54:00Z"
    start = at - timedelta(days=6)
    assert _windows(fake_es) == [
        [near(at)],
        [window(start - timedelta(days=1), at + timedelta(days=1))],
    ]


def test_the_span_of_the_hunt_bounds_the_lookup(grid: tuple[TestClient, AsyncMock]) -> None:
    from datetime import UTC, datetime, timedelta

    from soc_ai.store.models import Hunt, HuntEvent

    from tests.test_id_lookup import window

    client, fake_es = grid
    created = datetime(2026, 11, 23, 8, 22, 50, tzinfo=UTC)
    finished = datetime(2026, 11, 23, 8, 40, tzinfo=UTC)
    _holds_ev1_at(fake_es, "2026-11-20T20:00:00Z")
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]

    async def seed() -> None:
        async with maker() as db:
            db.add(
                Hunt(
                    id="01M83KWGNHRTWZCDHEWTQHP9RS",
                    objective="Find the beacon.",
                    status="complete",
                    created_at=created.replace(tzinfo=None),
                    finished_at=finished.replace(tzinfo=None),
                )
            )
            db.add(
                HuntEvent(
                    hunt_id="01M83KWGNHRTWZCDHEWTQHP9RS",
                    sequence=1,
                    kind="tool_call",
                    payload={
                        "tool_name": "t_query_events_oql",
                        "args": {"time_range_minutes": 4320},
                    },
                )
            )
            await db.commit()

    assert client.portal is not None
    client.portal.call(seed)
    res = client.get(
        "/api/v1/events/ev-1",
        params={"at": "2026-11-23T08:22:50+00:00", "hunt": "01M83KWGNHRTWZCDHEWTQHP9RS"},
    )
    assert res.status_code == 200, res.text
    day = timedelta(days=1)
    assert _windows(fake_es) == [
        [window(finished - day, finished + day)],
        [window(created - timedelta(days=3) - day, finished + day)],
    ]


# -- the time of a document that the store holds (review 2026-12-13) -----------
#
# A chip with no time read the grid with no window: 12.0 s on the range, then
# 503. The store often holds the document and its time already: a stored hit
# in the events of an investigation or of a hunt, an observation that cites
# it, or a hunt finding that cites it. The route now reads the store first.


def _seed_investigation_hit(client: TestClient, when: str) -> None:
    from soc_ai.store import investigations as inv_svc

    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]

    async def seed() -> None:
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="the-alert", started_by="tester", rule_name="R"
            )
            await inv_svc.append_events(
                db,
                inv.id,
                [
                    {
                        "sequence": 1,
                        "kind": "tool_result",
                        "payload": {
                            "tool_name": "t_query_events_oql",
                            "result": {
                                "hits": [
                                    {"_id": "ev-0", "_source": {"@timestamp": _T}},
                                    {"_id": "ev-1", "_source": {"@timestamp": when}},
                                ]
                            },
                        },
                    }
                ],
            )

    assert client.portal is not None
    client.portal.call(seed)


def test_a_stored_hit_of_an_investigation_gives_the_time_of_the_document(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    from datetime import UTC, datetime

    from tests.test_id_lookup import near

    client, fake_es = grid
    _holds_only_with_no_window(fake_es)
    _seed_investigation_hit(client, _OLD)
    _holds_ev1_at(fake_es, _OLD)
    res = client.get("/api/v1/events/ev-1")
    assert res.status_code == 200, res.text
    assert res.json()["timestamp"] == _OLD
    assert _windows(fake_es) == [[near(datetime(2026, 10, 17, 12, 0, tzinfo=UTC))]]


def test_a_stored_time_is_no_hint_so_a_miss_is_not_found(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    """NEGATIVE CONTROL: the time of a stored hit is the time of the document itself."""
    from datetime import UTC, datetime

    from tests.test_id_lookup import far, near

    client, fake_es = grid
    fake_es.search.return_value = {
        "took": 1,
        "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
    }
    _seed_investigation_hit(client, _OLD)
    res = client.get("/api/v1/events/ev-1")
    assert res.status_code == 404, res.text
    assert res.json()["detail"]["reason"] == "event_not_found"
    at = datetime(2026, 10, 17, 12, 0, tzinfo=UTC)
    assert _windows(fake_es) == [[near(at)], [far(at)]]


def test_a_stored_hit_of_a_hunt_gives_the_time_of_the_document(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    from datetime import UTC, datetime

    from soc_ai.store import hunts as hunt_svc

    from tests.test_id_lookup import near

    client, fake_es = grid
    _holds_ev1_at(fake_es, _OLD)
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]

    async def seed() -> None:
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective="Find the beacon.", started_by="tester")
            await hunt_svc.append_events(
                db,
                hunt.id,
                [
                    {
                        "sequence": 1,
                        "kind": "tool_result",
                        "payload": {"result": [{"_id": "ev-1", "fields": {"@timestamp": [_OLD]}}]},
                    }
                ],
            )

    assert client.portal is not None
    client.portal.call(seed)
    res = client.get("/api/v1/events/ev-1")
    assert res.status_code == 200, res.text
    assert _windows(fake_es) == [[near(datetime(2026, 10, 17, 12, 0, tzinfo=UTC))]]


def test_an_observation_that_cites_the_document_gives_its_span_as_a_hint(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    from datetime import UTC, datetime, timedelta

    from soc_ai.store.models import EntityObservation

    from tests.test_id_lookup import window

    client, fake_es = grid
    at = datetime(2026, 10, 23, 17, 27, 41, tzinfo=UTC)
    _holds_ev1_at(fake_es, "2026-10-21T15:54:00Z")
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]

    async def seed() -> None:
        async with maker() as db:
            db.add(
                EntityObservation(
                    entity_kind="host",
                    entity_key="10.1.10.254",
                    kind="above_baseline",
                    spec_id="profile-connection-rate-spiked",
                    fingerprint="fp-7",
                    born_at=at.replace(tzinfo=None),
                    first_seen_at=(at - timedelta(days=5)).replace(tzinfo=None),
                    observed_at=at.replace(tzinfo=None),
                    occurrences=13,
                    document_ids=["ev-1"],
                )
            )
            await db.commit()

    assert client.portal is not None
    client.portal.call(seed)
    res = client.get("/api/v1/events/ev-1")
    assert res.status_code == 200, res.text
    assert res.json()["timestamp"] == "2026-10-21T15:54:00Z"
    start = at - timedelta(days=6)
    assert _windows(fake_es) == [
        [window(at - timedelta(days=1), at + timedelta(days=1))],
        [window(start - timedelta(days=1), at + timedelta(days=1))],
    ]


def test_a_hunt_finding_that_cites_the_document_gives_the_span_of_the_hunt(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    from datetime import UTC, datetime, timedelta

    from soc_ai.store.models import Hunt

    from tests.test_id_lookup import window

    client, fake_es = grid
    created = datetime(2026, 11, 23, 8, 22, 50, tzinfo=UTC)
    finished = datetime(2026, 11, 23, 8, 40, tzinfo=UTC)
    _holds_ev1_at(fake_es, "2026-11-23T01:00:00Z")
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]

    async def seed() -> None:
        async with maker() as db:
            db.add(
                Hunt(
                    id="01M83KWGNHRTWZCDHEWTQHP9RT",
                    objective="Find the beacon.",
                    status="complete",
                    created_at=created.replace(tzinfo=None),
                    finished_at=finished.replace(tzinfo=None),
                    report={"findings": [{"title": "Beacon", "citations": ["ev-1", "ev-9"]}]},
                )
            )
            await db.commit()

    assert client.portal is not None
    client.portal.call(seed)
    res = client.get("/api/v1/events/ev-1")
    assert res.status_code == 200, res.text
    day = timedelta(days=1)
    assert _windows(fake_es) == [[window(created - day - day, finished + day)]]


def test_an_id_that_only_resembles_a_stored_id_takes_no_time(
    grid: tuple[TestClient, AsyncMock],
) -> None:
    """NEGATIVE CONTROL: the store match is exact. SQLite LIKE ignores the case of ASCII."""
    client, fake_es = grid
    _seed_investigation_hit(client, _OLD)
    res = client.get("/api/v1/events/EV-1")
    assert res.status_code == 200, res.text
    assert _windows(fake_es) == [[]]
