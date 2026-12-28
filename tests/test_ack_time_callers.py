"""Each acknowledge path passes the time of its alert, so its write searches near it (lane 2).

The range, 2026-12-18: an acknowledge with a 365-day range took 67 s or timed
out, and one with a 2-day range 0.1 to 2 s. ``ack_alert`` sends the narrow
range when its caller passes ``alert_time``. Each caller that knows the time
passes it: the inherited acknowledge of auto-triage, the group acknowledge of
the Alerts page, the acknowledge of events, the acknowledge of an
investigation, and the acknowledge of a closed campaign. The automatic
acknowledge of the orchestrator has its test in ``tests/test_agent.py``.

The data is synthetic: placeholder addresses and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.tools._so_api import narrow_date_range
from soc_ai.webui.alerts_query import AlertEvent

from tests.test_autotriage_write_pause import _Audit, _so, _Sweep, clock, settings

__all__ = ["clock", "settings"]

_RULE = "ET POLICY curl User-Agent Outbound"


# ── the inherited acknowledge of auto-triage, through the real write ─────────


def test_the_inherited_acknowledge_sends_the_narrow_range_of_each_alert(
    settings: Settings, clock: list[datetime]
) -> None:
    sweep = _Sweep(settings)
    auth = _so()
    sweep.run(_Audit(down=False), auth)
    bodies = [call.kwargs["json"] for call in auth.request.await_args_list]
    assert bodies, "the sweep made no write"
    want = narrow_date_range("2026-12-12T06:41:00.000Z", settings.so_timezone)
    assert {b["dateRange"] for b in bodies} == {want}
    assert sweep.status.inherited_acked == len(bodies)


# ── the routes ──────────────────────────────────────────────────────────────


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    # The acknowledge of events reads the state of each timed alert first.
    # The stand-in grid answers that read in full, with no hit.
    es = AsyncMock()
    es.search.return_value = {"hits": {"total": 0, "hits": []}, "took": 1}
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


def _event(idx: int, stamp: str) -> AlertEvent:
    return AlertEvent(
        es_id=f"ev-{idx}",
        timestamp=stamp,
        src="192.0.2.1",
        dst="192.0.2.2",
        severity="low",
        host="wks-1",
    )


class _Writes:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, Any]:
        self.calls.append(dict(args))
        return {"ok": True}, None


def test_the_group_acknowledge_passes_the_time_of_each_event(client: TestClient) -> None:
    events = [_event(1, "2026-12-12T22:00:00Z"), _event(2, "2026-12-12T23:30:00.500Z")]

    async def fetch(*_args: Any, **kwargs: Any) -> list[AlertEvent]:
        return [] if int(kwargs.get("offset", 0)) else events

    writes = _Writes()
    with (
        patch("soc_ai.api.webui_api.aq.fetch_group_events", fetch),
        patch("soc_ai.api.webui_api.aq.count_group_events", AsyncMock(return_value=2)),
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        res = client.post("/api/v1/alerts/ack-group", json={"rule_name": _RULE, "range": "24h"})
    assert res.status_code == 200, res.text
    assert writes.calls == [
        {"alert_id": "ev-1", "alert_time": "2026-12-12T22:00:00Z"},
        {"alert_id": "ev-2", "alert_time": "2026-12-12T23:30:00.500000Z"},
    ]


async def _seed(
    client: TestClient, alert_id: str, *, event_time: str | None, model_args: dict[str, Any]
) -> str:
    from soc_ai.store import investigations as inv_svc

    async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
        inv = await inv_svc.create(db, alert_es_id=alert_id, started_by="tester", rule_name="R")
        report: dict[str, Any] = {
            "recommended_actions": [
                {"tool_name": "ack_alert", "tool_args": model_args, "rationale": "x"}
            ]
        }
        if event_time is not None:
            report["event_time"] = event_time
        inv.report = report
        inv.verdict = "false_positive"
        inv.status = "complete"
        await db.commit()
        return str(inv.id)


def _execute_one(client: TestClient, inv_id: str) -> list[dict[str, Any]]:
    writes = _Writes()
    with (
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.api.webui.routes_actions.execute_write_tool", writes),
    ):
        res = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        )
    assert res.status_code == 200, res.text
    return writes.calls


def test_the_acknowledge_of_one_alert_passes_its_event_time_from_the_store(
    client: TestClient,
) -> None:
    inv_id = asyncio.run(
        _seed(client, "own-alert-1", event_time="2026-12-10T04:05:06Z", model_args={})
    )
    assert _execute_one(client, inv_id) == [
        {"alert_id": "own-alert-1", "alert_time": "2026-12-10T04:05:06Z"}
    ]


def test_a_time_that_the_model_wrote_never_reaches_the_write(client: TestClient) -> None:
    # The arguments of a recommended action are text of the model. The time of
    # the write comes from the store, or the write sends the wide range.
    inv_id = asyncio.run(
        _seed(
            client,
            "own-alert-2",
            event_time=None,
            model_args={"alert_id": "other-alert", "alert_time": "2020-01-01T00:00:00Z"},
        )
    )
    assert _execute_one(client, inv_id) == [{"alert_id": "own-alert-2"}]


def test_the_group_acknowledge_of_an_investigation_passes_the_event_times(
    client: TestClient,
) -> None:
    inv_id = asyncio.run(_seed(client, "own-alert-3", event_time=None, model_args={}))
    group = [_event(1, "2026-12-12T22:00:00Z"), _event(2, "2026-12-12T22:10:00Z")]
    writes = _Writes()
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=group)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        res = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert res.status_code == 200, res.text
    times = {c["alert_id"]: c.get("alert_time") for c in writes.calls}
    assert times["ev-1"] == "2026-12-12T22:00:00Z"
    assert times["ev-2"] == "2026-12-12T22:10:00Z"
    # The own alert lies outside the window and has no known time.
    assert times["own-alert-3"] is None


def test_the_acknowledge_of_events_passes_the_time_that_the_store_knows(
    client: TestClient,
) -> None:
    asyncio.run(_seed(client, "known-alert", event_time="2026-12-09T01:02:03Z", model_args={}))
    writes = _Writes()
    with patch("soc_ai.tools.write_exec.execute_write_tool", writes):
        res = client.post(
            "/api/v1/alerts/ack-events", json={"es_ids": ["known-alert", "plain-alert"]}
        )
    assert res.status_code == 200, res.text
    assert writes.calls == [
        {"alert_id": "known-alert", "alert_time": "2026-12-09T01:02:03Z"},
        {"alert_id": "plain-alert"},
    ]


# The Ack of a row of the Alerts page, and the Acknowledge of selected events,
# name alerts that no investigation judged. The store knows no time of them,
# so each write searched 365 days (Fable review of round 2, lane 2). The
# console now sends the ``@timestamp`` of each row with its id.

_LAYOUT = "%Y/%m/%d %I:%M:%S %p"


class _Audit2:
    async def log_kind(self, *_a: Any, **_k: Any) -> None:
        return None


class _SpanAuth:
    """The auth client of the real ``ack_alert``: the days of the range of each write."""

    def __init__(self) -> None:
        self.days: list[int] = []

    async def request(self, method: str, url: str, **kw: Any) -> Any:
        import httpx

        start, _sep, end = kw["json"]["dateRange"].partition(" - ")
        span = datetime.strptime(end, _LAYOUT) - datetime.strptime(start, _LAYOUT)
        self.days.append(round(span.total_seconds() / 86400))
        return httpx.Response(200, json={"updatedCount": 1})


def test_the_ack_of_alert_rows_sends_a_two_day_range(client: TestClient) -> None:
    auth = _SpanAuth()
    client.app.state.auth = auth  # type: ignore[attr-defined]
    client.app.state.audit = _Audit2()  # type: ignore[attr-defined]
    ids = [f"alertrow-{i:04d}" for i in range(6)]
    times = {i: "2026-12-18T10:00:00.123Z" for i in ids}
    res = client.post("/api/v1/alerts/ack-events", json={"es_ids": ids, "times": times})
    assert res.status_code == 200, res.text
    assert res.json()["acked"] == 6
    assert auth.days == [2] * 6


def test_the_store_time_wins_over_the_time_of_the_console(client: TestClient) -> None:
    asyncio.run(_seed(client, "known-alert", event_time="2026-12-09T01:02:03Z", model_args={}))
    writes = _Writes()
    times = {"known-alert": "2026-11-01T00:00:00Z", "plain-alert": "2026-12-14T05:06:07+01:00"}
    with patch("soc_ai.tools.write_exec.execute_write_tool", writes):
        res = client.post(
            "/api/v1/alerts/ack-events",
            json={"es_ids": ["known-alert", "plain-alert"], "times": times},
        )
    assert res.status_code == 200, res.text
    assert writes.calls == [
        {"alert_id": "known-alert", "alert_time": "2026-12-09T01:02:03Z"},
        {"alert_id": "plain-alert", "alert_time": "2026-12-14T04:06:07Z"},
    ]


def test_a_console_time_that_does_not_parse_or_names_no_target_is_dropped(
    client: TestClient,
) -> None:
    writes = _Writes()
    times = {"row-a": "yesterday", "row-b": "", "row-c": "2026-12-14T05:06:07Z"}
    with patch("soc_ai.tools.write_exec.execute_write_tool", writes):
        res = client.post(
            "/api/v1/alerts/ack-events", json={"es_ids": ["row-a", "row-b"], "times": times}
        )
    assert res.status_code == 200, res.text
    # No time: the write sends the wide range. The time of row-c names no
    # target of the press, so it reaches no write.
    assert writes.calls == [{"alert_id": "row-a"}, {"alert_id": "row-b"}]


@pytest.mark.parametrize("edge", ["0001-01-01T00:00:00+05:00", "9999-12-31T23:59:59-05:00"])
def test_a_console_time_at_the_edge_of_the_calendar_is_dropped(
    client: TestClient, edge: str
) -> None:
    """Round 2 dogfood, safety S5: the conversion to UTC raised OverflowError.

    The route answered 500 before any write. The time is dropped, as each
    other time that does not parse, and the write sends the wide range.
    """
    writes = _Writes()
    with patch("soc_ai.tools.write_exec.execute_write_tool", writes):
        res = client.post(
            "/api/v1/alerts/ack-events", json={"es_ids": ["row-edge"], "times": {"row-edge": edge}}
        )
    assert res.status_code == 200, res.text
    assert writes.calls == [{"alert_id": "row-edge"}]


def test_control_the_event_time_reader_drops_a_time_at_the_edge_of_the_calendar() -> None:
    from soc_ai.event_time import as_utc

    assert as_utc("0001-01-01T00:00:00+05:00") is None
    assert as_utc(datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=-5)))) is None
    assert as_utc("2026-12-14T05:06:07+01:00") == datetime(2026, 12, 14, 4, 6, 7, tzinfo=UTC)


def test_the_times_of_the_console_are_bounded(client: TestClient) -> None:
    from soc_ai.api.webui.routes_alert_actions import _ACK_CAP

    many = {f"row-{i}": "2026-12-14T05:06:07Z" for i in range(_ACK_CAP + 1)}
    res = client.post("/api/v1/alerts/ack-events", json={"es_ids": ["row-1"], "times": many})
    assert res.status_code == 422
    long = {"row-1": "2026-12-14T05:06:07Z" + "0" * 80}
    res = client.post("/api/v1/alerts/ack-events", json={"es_ids": ["row-1"], "times": long})
    assert res.status_code == 422


# ── the close scope of a campaign ───────────────────────────────────────────


def test_the_close_scope_of_a_campaign_keeps_the_time_of_each_alert() -> None:
    from soc_ai.campaigns import events as campaign_events

    class _Elastic:
        async def search(self, *_args: Any, **kw: Any) -> EsSearchResult:
            assert "@timestamp" in kw["source"]
            stamp = "2026-12-11T10:00:00Z"
            hits = [
                {"_id": "ca-1", "_source": {"@timestamp": stamp, "rule": {"name": "R"}}},
                {"_id": "ca-2", "_source": {"rule": {"name": "R"}}},
                {"_id": "ca-3", "_source": {"@timestamp": stamp, "event": {"acknowledged": True}}},
            ]
            return EsSearchResult(total=3, took_ms=1, hits=hits)

    pair = campaign_events.PairSpec(
        source="192.0.2.1",
        target="192.0.2.2",
        source_addresses=("192.0.2.1",),
        target_addresses=("192.0.2.2",),
        confirmed=frozenset({"R"}),
        investigations=1,
    )
    settings = Settings.model_construct(events_index_pattern="logs-*")  # type: ignore[arg-type]
    start = datetime(2026, 12, 11, tzinfo=UTC)
    scope = asyncio.run(
        campaign_events.read_close_scope(
            _Elastic(),  # type: ignore[arg-type]
            settings,
            pairs=[pair],
            start=start,
            end=datetime(2026, 12, 12, tzinfo=UTC),
        )
    )
    assert scope.alert_ids == ("ca-1", "ca-2")
    assert dict(scope.alert_times) == {"ca-1": "2026-12-11T10:00:00Z"}
    # The rule of each alert gives the name on its Alerts row (F6).
    assert dict(scope.alert_rules) == {"ca-1": "R", "ca-2": "R"}
