"""The acknowledge fan-out writes one alert at a time and states what landed (round 2, lane 2).

The range, 2026-12-18: a bulk press of 6 alerts gave 6 read timeouts of 30 s
one after the other. The auth client holds one write lock for each write, and
each queued write had passed the check of the stop before the first write
failed. The press stalled Elasticsearch for 5 minutes, acknowledged 2 of the 6
alerts in Security Onion and stated 0.

* :func:`soc_ai.webui.bulk_writes.ack_bounded` writes one alert at a time. The
  first write with no answer stops the fan-out, and each alert after it is
  ``held_back`` with no write.
* After a write with no answer, soc-ai reads ``event.acknowledged`` of the
  alert again in a narrow window around its time. True: the write landed.
  False: it did not land. "did not confirm" stays only when the read fails too.
* Each write passes the time of its alert, so the write searches a narrow range.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from soc_ai.config import Settings
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.tools import write_exec
from soc_ai.tools.write_exec import SYSTEMIC_AUDIT, SYSTEMIC_GRID, WriteError
from soc_ai.webui import bulk_writes

_T = "2026-12-18T10:00:00Z"


def _timeout() -> WriteError:
    """The error of a write that got no answer: a read timeout of the client."""
    return WriteError(
        "tool invocation failed: ReadTimeout: read timed out",
        SYSTEMIC_GRID,
        refused=True,
        answered=False,
    )


def _refused(cause: str | None) -> WriteError:
    return WriteError(f"refused ({cause})", cause, refused=cause != SYSTEMIC_AUDIT)


class _Elastic:
    """A grid read that answers ``event.acknowledged`` of each alert, or raises."""

    def __init__(self, states: dict[str, bool | None], *, fail: bool = False) -> None:
        self.states = states
        self.fail = fail
        self.queries: list[dict[str, Any]] = []

    async def search(self, _index: str, query: dict[str, Any], **_kw: Any) -> EsSearchResult:
        self.queries.append(query)
        if self.fail:
            raise httpx.ReadTimeout("the grid did not answer the read")
        hits = [
            {"_id": doc_id, "_index": "logs-x", "_source": {"event": {"acknowledged": state}}}
            for doc_id, state in self.states.items()
            if state is not None and doc_id in str(query)
        ]
        return EsSearchResult(total=len(hits), took_ms=1, hits=hits)


class _State:
    def __init__(self, elastic: _Elastic | None = None) -> None:
        self.auth = None
        self.audit = None
        self.settings = Settings.model_construct(  # type: ignore[arg-type]
            events_index_pattern="logs-*", webui_grid_timeout_s=5.0
        )
        self.elastic = elastic or _Elastic({})


class _Writes:
    """The write path: each write returns its planned error, and the calls are kept."""

    def __init__(self, errors: dict[str, WriteError | None]) -> None:
        self.errors = errors
        self.calls: list[dict[str, Any]] = []
        self.in_flight = 0
        self.peak = 0

    async def __call__(self, tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, Any]:
        self.calls.append(dict(args))
        self.in_flight += 1
        self.peak = max(self.peak, self.in_flight)
        try:
            await asyncio.sleep(0)
            error = self.errors.get(args["alert_id"])
            return (None, error) if error is not None else ({"ok": True}, None)
        finally:
            self.in_flight -= 1


@pytest.fixture(autouse=True)
def _no_pause() -> Iterator[None]:
    with patch.object(bulk_writes, "REREAD_PAUSE_S", 0.0):
        yield


def _run(
    writes: _Writes,
    ids: list[str],
    *,
    state: _State | None = None,
    times: dict[str, Any] | None = None,
) -> bulk_writes.AckReport:
    state = state or _State()
    with (
        patch.object(write_exec, "execute_write_tool", writes),
        patch.object(write_exec, "grid_write_record", lambda _s: write_exec.GridWriteRecord()),
    ):
        return asyncio.run(
            bulk_writes.ack_bounded(state, ids, session_id="t", user="tester", times=times)
        )


_SIX = [f"alert-00{i}" for i in range(1, 7)]
_TIMES = dict.fromkeys(_SIX, _T)


def test_the_writes_go_one_at_a_time() -> None:
    writes = _Writes({})
    report = _run(writes, _SIX)
    assert writes.peak == 1
    assert report.done == _SIX


def test_the_first_write_with_no_answer_stops_the_fan_out() -> None:
    # The press of the range: the third write timed out. The three alerts
    # after it get no write, and each is counted.
    writes = _Writes({"alert-003": _timeout()})
    state = _State(_Elastic({"alert-003": False}))
    report = _run(writes, _SIX, state=state, times=_TIMES)
    assert [c["alert_id"] for c in writes.calls] == ["alert-001", "alert-002", "alert-003"]
    assert report.done == ["alert-001", "alert-002"]
    assert report.held_back == ["alert-004", "alert-005", "alert-006"]
    assert report.cause == SYSTEMIC_GRID
    total = report.done + report.failed + report.unconfirmed + report.held_back
    assert sorted(total) == _SIX


def test_a_write_with_no_answer_that_landed_counts_as_acknowledged() -> None:
    writes = _Writes({"alert-003": _timeout()})
    state = _State(_Elastic({"alert-003": True}))
    report = _run(writes, _SIX, state=state, times=_TIMES)
    assert report.done == ["alert-001", "alert-002", "alert-003"]
    assert report.unconfirmed == []
    assert report.failed == []
    assert report.rechecked == {"alert-003": True}
    assert report.landed()["alert-003"] is True


def test_a_write_with_no_answer_that_the_read_found_open_stays_unconfirmed() -> None:
    """Round 2 dogfood, safety S4. The write can still end after the read.

    Security Onion runs the acknowledge as an update by query. The range had
    writes of 67 s, so a read 2 s after a timeout of 30 s that finds the alert
    open proves nothing. Only an answer of Security Onion makes a write failed.
    """
    writes = _Writes({"alert-003": _timeout()})
    state = _State(_Elastic({"alert-003": False}))
    report = _run(writes, _SIX, state=state, times=_TIMES)
    assert report.failed == []
    assert report.unconfirmed == ["alert-003"]
    assert report.rechecked == {"alert-003": False}
    assert report.landed()["alert-003"] is False


def test_a_reread_that_fails_too_leaves_the_write_unconfirmed() -> None:
    writes = _Writes({"alert-003": _timeout()})
    state = _State(_Elastic({}, fail=True))
    report = _run(writes, _SIX, state=state, times=_TIMES)
    assert report.unconfirmed == ["alert-003"]
    assert report.rechecked == {}


def test_a_reread_that_finds_no_alert_leaves_the_write_unconfirmed() -> None:
    writes = _Writes({"alert-003": _timeout()})
    state = _State(_Elastic({}))
    report = _run(writes, _SIX, state=state, times=_TIMES)
    assert report.unconfirmed == ["alert-003"]


def test_the_reread_searches_a_narrow_window_around_the_alert_time() -> None:
    writes = _Writes({"alert-003": _timeout()})
    elastic = _Elastic({"alert-003": True})
    _run(writes, _SIX, state=_State(elastic), times=_TIMES)
    (query,) = elastic.queries
    text = str(query)
    assert "2026-12-17T10:00:00Z" in text
    assert "2026-12-19T10:00:00Z" in text


def test_control_with_no_time_the_reread_makes_no_search_of_every_shard() -> None:
    # A search for one id with no window took 37.8 s on the range. With no
    # time the write stays unconfirmed.
    writes = _Writes({"alert-003": _timeout()})
    elastic = _Elastic({"alert-003": True})
    report = _run(writes, _SIX, state=_State(elastic))
    assert elastic.queries == []
    assert report.unconfirmed == ["alert-003"]


def test_each_write_passes_the_time_of_its_alert() -> None:
    writes = _Writes({})
    times: dict[str, Any] = {"alert-001": _T, "alert-002": None}
    _run(writes, ["alert-001", "alert-002", "alert-003"], times=times)
    assert writes.calls == [
        {"alert_id": "alert-001", "alert_time": "2026-12-18T10:00:00Z"},
        {"alert_id": "alert-002"},
        {"alert_id": "alert-003"},
    ]


def test_a_refusal_of_one_alert_does_not_stop_the_fan_out() -> None:
    writes = _Writes({"alert-002": _refused(None)})
    report = _run(writes, _SIX)
    assert len(writes.calls) == 6
    assert report.failed == ["alert-002"]
    assert report.cause is None


def test_the_report_states_that_the_stop_got_no_answer() -> None:
    # Recheck of round 2, RC-CON-05: the console names a stop with no answer
    # in its own words. A read after it that finds the alert acknowledged
    # does not change the cause of the stop.
    for found in (False, True):
        writes = _Writes({"alert-002": _timeout()})
        state = _State(_Elastic({"alert-002": found}))
        report = _run(writes, _SIX, state=state, times=_TIMES)
        assert report.cause == SYSTEMIC_GRID
        assert report.no_answer is True


def test_negative_control_a_refused_stop_got_an_answer() -> None:
    writes = _Writes({"alert-002": _refused(SYSTEMIC_GRID)})
    report = _run(writes, _SIX)
    assert report.cause == SYSTEMIC_GRID
    assert report.no_answer is False
