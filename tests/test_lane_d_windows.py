"""The time filter on the Hosts, Host detail, Entity and Backtest reads (decision 45).

Each route takes ``since`` and ``until`` and states its window. One test per
route: the count under a window equals a direct store query. The activity
of one host is a read of the grid, so its test checks the bounds of each
search and the interval of the chart. A window that ends before it starts
answers 422 ``bad_window`` on each route.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.deps import get_elastic
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store import backtests as bt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Backtest, HostDossier, HostMachine, Investigation
from soc_ai.webui.host_activity_window import fetch_host_activity_between, interval_of
from sqlalchemy import func, select, update

from tests.test_hosts_api import _seed as seed_estate

_IP = "10.40.0.119"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            yield test_client


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None, microsecond=0)


def _iso(value: datetime) -> str:
    return value.replace(tzinfo=UTC).isoformat()


def _do(client: TestClient, work: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await work(db)

    return asyncio.run(go())


# ── Hosts ────────────────────────────────────────────────────────────────────


def _new_machines(client: TestClient, since: datetime, until: datetime | None) -> int:
    """The machines first seen in the window: the earliest address of each machine."""

    async def work(db: Any) -> int:
        firsts = (
            await db.execute(
                select(HostDossier.machine_id, func.min(HostDossier.first_seen))
                .join(HostMachine, HostMachine.id == HostDossier.machine_id)
                .where(HostMachine.address_count > 0, HostDossier.address_kind != "container")
                .group_by(HostDossier.machine_id)
            )
        ).all()
        machine_firsts = dict(
            (await db.execute(select(HostMachine.id, HostMachine.first_seen))).all()
        )
        count = 0
        for machine_id, first in firsts:
            stamps = [s for s in (first, machine_firsts.get(machine_id)) if s is not None]
            at = min(stamps) if stamps else None
            if at is not None and at >= since and (until is None or at <= until):
                count += 1
        return count

    found: int = _do(client, work)
    return found


def test_the_hosts_window_bounds_new_and_states_itself(client: TestClient) -> None:
    seed_estate(client)
    default = client.get("/api/v1/hosts/summary").json()
    week = _now() - timedelta(days=7)
    assert default["new_in_window"] == default["new_7d"] == _new_machines(client, week, None)

    since = _now() - timedelta(days=35)
    summary = client.get("/api/v1/hosts/summary", params={"since": _iso(since)}).json()
    assert summary["new_in_window"] == _new_machines(client, since, None)
    assert summary["new_in_window"] > default["new_in_window"]
    # ``new_7d`` keeps its name: the machines of the 7 days to now, under any
    # window. The census card states "New in 7 days" over it. It counted the
    # window of the page under that label (review of lane D, finding 4).
    assert summary["new_7d"] == default["new_7d"] == _new_machines(client, week, None)
    assert summary["window_since"].startswith(since.date().isoformat())
    assert summary["window_until"] is None
    listed = client.get(
        "/api/v1/hosts", params={"since": _iso(since), "seen": "new", "activity": "all"}
    ).json()
    assert listed["total"] == summary["new_in_window"]
    assert listed["window_since"] == summary["window_since"]

    # A window that ends before the newest machine came: it is not new there.
    until = _now() - timedelta(days=3)
    old = client.get(
        "/api/v1/hosts/summary", params={"since": _iso(since), "until": _iso(until)}
    ).json()
    assert old["new_in_window"] == _new_machines(client, since, until)
    assert old["new_in_window"] < summary["new_in_window"]


def test_the_hosts_routes_refuse_a_window_that_ends_before_it_starts(client: TestClient) -> None:
    since, until = _now(), _now() - timedelta(days=1)
    for path in (
        "/api/v1/hosts",
        "/api/v1/hosts/summary",
        f"/api/v1/entity/{_IP}",
        "/api/v1/backtests",
    ):
        res = client.get(path, params={"since": _iso(since), "until": _iso(until)})
        assert res.status_code == 422, (path, res.text)
        assert res.json()["detail"]["reason"] == "bad_window", path


# ── Entity ───────────────────────────────────────────────────────────────────


def _seed_runs(client: TestClient, hours: list[float]) -> list[str]:
    async def work(db: Any) -> list[str]:
        ids = []
        for n, hours_ago in enumerate(hours):
            inv = await inv_svc.create(
                db, alert_es_id=f"ent-{n}", started_by="seed", rule_name=f"ET E {n}", src_ip=_IP
            )
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(
                    status="complete",
                    verdict="true_positive" if n == 0 else "false_positive",
                    event_at=_now() - timedelta(hours=hours_ago),
                )
            )
            ids.append(inv.id)
        await db.commit()
        return ids

    found: list[str] = _do(client, work)
    return found


def test_the_entity_counts_under_a_window_equal_the_store(client: TestClient) -> None:
    _seed_runs(client, [2, 5, 30, 24 * 10])
    since = _now() - timedelta(hours=24)

    async def store_count(db: Any) -> int:
        found = await db.scalar(
            select(func.count(Investigation.id)).where(
                inv_svc.entity_match_sql([_IP]), Investigation.event_at >= since
            )
        )
        return int(found or 0)

    every = client.get(f"/api/v1/entity/{_IP}").json()
    assert every["summary"]["investigationCount"] == 4
    assert every["window_since"] is None
    day = client.get(f"/api/v1/entity/{_IP}", params={"since": _iso(since)}).json()
    assert day["summary"]["investigationCount"] == _do(client, store_count) == 2
    assert day["summary"]["truePositiveCount"] == 1
    assert len([i for i in day["timeline"] if i["kind"] == "investigation"]) == 2
    assert day["window_since"] is not None
    # A custom window with an end.
    until = _now() - timedelta(hours=12)
    late = client.get(
        f"/api/v1/entity/{_IP}",
        params={"since": _iso(_now() - timedelta(days=30)), "until": _iso(until)},
    ).json()
    assert late["summary"]["investigationCount"] == 2
    assert late["window_until"] is not None


# ── Backtests ────────────────────────────────────────────────────────────────


def test_the_backtest_list_counts_the_runs_of_the_window(client: TestClient) -> None:
    async def seed(db: Any) -> None:
        for hours_ago in (1, 3, 50, 400):
            bt = await bt_svc.create(db, params={"window": "24h"}, started_by="seed")
            await db.execute(
                update(Backtest)
                .where(Backtest.id == bt.id)
                .values(status="complete", created_at=_now() - timedelta(hours=hours_ago))
            )
        await db.commit()

    _do(client, seed)
    since = _now() - timedelta(hours=24)

    async def store_count(db: Any) -> int:
        found = await db.scalar(select(func.count(Backtest.id)).where(Backtest.created_at >= since))
        return int(found or 0)

    every = client.get("/api/v1/backtests").json()
    assert every["total"] == 4
    assert len(every["runs"]) == 4
    day = client.get("/api/v1/backtests", params={"since": _iso(since)}).json()
    assert day["total"] == _do(client, store_count) == 2
    assert len(day["runs"]) == 2
    limited = client.get("/api/v1/backtests", params={"since": _iso(since), "limit": 1}).json()
    assert limited["total"] == 2
    assert len(limited["runs"]) == 1


# ── Host activity ────────────────────────────────────────────────────────────


class _RecordingElastic:
    """A grid stand-in that keeps each search and answers with nothing."""

    def __init__(self, alerts: int = 0) -> None:
        self.searches: list[dict[str, Any]] = []
        self.alerts = alerts

    async def search(self, index: str, query: dict[str, Any], **kw: Any) -> EsSearchResult:
        self.searches.append({"query": query, "aggs": kw.get("aggs")})
        names = set(kw.get("aggs") or {})
        if "src" in names:
            return EsSearchResult(total=self.alerts, took_ms=1, aggregations={})
        return EsSearchResult(total=0, took_ms=1, aggregations={})


def _ranges(node: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if isinstance(node, dict):
        stamp = node.get("range", {}).get("@timestamp") if "range" in node else None
        if isinstance(stamp, dict):
            out.append(stamp)
        for value in node.values():
            out.extend(_ranges(value))
    elif isinstance(node, list):
        for value in node:
            out.extend(_ranges(value))
    return out


def test_the_interval_of_the_chart_follows_the_span() -> None:
    start = datetime(2026, 12, 1)
    assert interval_of(start, start + timedelta(hours=24)) == "hour"
    assert interval_of(start, start + timedelta(days=7)) == "day"
    assert interval_of(start, start + timedelta(days=30)) == "day"
    assert interval_of(start, start + timedelta(days=200)) == "week"


@pytest.mark.asyncio
async def test_each_search_of_the_activity_ends_at_until(settings_kratos: Settings) -> None:
    elastic = _RecordingElastic(alerts=7)
    since = datetime(2026, 11, 1, tzinfo=UTC)
    until = datetime(2026, 11, 30, tzinfo=UTC)
    activity, interval = await fetch_host_activity_between(
        elastic,  # type: ignore[arg-type]
        settings_kratos,
        _IP,
        since=since,
        until=until,
    )
    assert interval == "day"
    assert activity.alerts == 7
    assert activity.window_end == "2026-11-30T00:00:00Z"
    assert len(elastic.searches) == 3
    for search in elastic.searches:
        bounds = _ranges(search["query"])
        assert bounds, search
        for bound in bounds:
            low = bound.get("gte")
            high = bound.get("lte")
            assert low is not None and str(low).startswith("2026-11-01"), bound
            assert high is not None and str(high).startswith("2026-11-30"), bound
    volume = next(s for s in elastic.searches if "volume" in (s["aggs"] or {}))
    histogram = volume["aggs"]["volume"]["date_histogram"]
    assert histogram["extended_bounds"] == {
        "min": "2026-11-01T00:00:00Z",
        "max": "2026-11-30T00:00:00Z",
    }
    assert histogram["calendar_interval"] == "day"


def test_the_activity_route_reads_the_window_beside_the_two_literals(client: TestClient) -> None:
    elastic = _RecordingElastic()
    client.app.dependency_overrides[get_elastic] = lambda: elastic  # type: ignore[attr-defined]
    try:
        since = _now() - timedelta(days=30)
        res = client.get(f"/api/v1/dossiers/{_IP}/activity", params={"since": _iso(since)})
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["interval"] == "day"
        assert body["window_start"].startswith(since.date().isoformat())
        # The literal keeps its answer.
        literal = client.get(f"/api/v1/dossiers/{_IP}/activity", params={"range": "7d"}).json()
        assert literal["interval"] == "day"
        assert literal["window_start"] is not None
        bad = client.get(
            f"/api/v1/dossiers/{_IP}/activity",
            params={"since": _iso(_now()), "until": _iso(_now() - timedelta(days=1))},
        )
        assert bad.status_code == 422
        assert bad.json()["detail"]["reason"] == "bad_window"
    finally:
        client.app.dependency_overrides.clear()  # type: ignore[attr-defined]
