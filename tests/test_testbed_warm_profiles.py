"""The profiles of a fresh testbed copy: ``scripts/testbed/warm_profiles.py``.

The last test runs the real sweeps against the search engine of the fake grid
with a short history.
"""

from __future__ import annotations

import gc
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from pydantic import SecretStr
from scripts.demo import mock_es
from scripts.testbed import seed_history, warm_profiles
from soc_ai.config import Settings
from soc_ai.dossier import profile_job
from soc_ai.hunting.estate_model import load_ml
from soc_ai.hunting.estate_model.job import run_estate_model
from soc_ai.so_client import fields, inventory
from soc_ai.so_client.elastic import ElasticClient, EsSearchResult
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import EntityObservation
from sqlalchemy import select


@pytest.fixture(autouse=True)
def no_collector() -> Iterator[None]:
    """A history is one large tree with no cycle, so the collector only reads it again.

    Its reads take a tenth of the time of a sweep.
    """
    gc.disable()
    yield
    gc.enable()


def _settings(tmp_path: Path, **changes: Any) -> Settings:
    values: dict[str, Any] = {
        "so_host": "http://127.0.0.1:1",
        "so_username": "analyst",
        "so_password": SecretStr("changeme"),
        "es_hosts": ["http://127.0.0.1:9200"],
        "litellm_base_url": "http://127.0.0.1:4000",
        "soc_ai_data_dir": tmp_path,
        "so_timezone": "UTC",
    }
    return Settings(_env_file=None, **(values | changes))


@pytest.mark.parametrize(
    ("url", "local"),
    [
        ("http://127.0.0.1:9200", True),
        ("http://localhost:9200", True),
        ("http://[::1]:9200", True),
        ("http://192.0.2.5:9200", False),
        ("http://127.0.0.1.example.com:9200", False),
        ("http://0.0.0.0:9200", False),
    ],
)
def test_the_profile_tool_accepts_only_this_machine(tmp_path: Path, url: str, local: bool) -> None:
    assert (warm_profiles.refusal(_settings(tmp_path, es_hosts=[url])) is None) is local


def test_the_profile_tool_refuses_one_far_grid_among_local_ones(tmp_path: Path) -> None:
    hosts = ["http://127.0.0.1:9200", "http://192.0.2.5:9200"]
    assert warm_profiles.refusal(_settings(tmp_path, es_hosts=hosts))


def test_the_profile_tool_refuses_a_server_store(tmp_path: Path) -> None:
    url = SecretStr("postgresql://store.example.com/soc")
    assert warm_profiles.refusal(_settings(tmp_path, soc_ai_database_url=url))


def test_a_refused_call_sends_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    far = _settings(tmp_path / "data", es_hosts=["http://192.0.2.5:9200"])
    with (
        patch("soc_ai.config.get_settings", return_value=far),
        patch.object(warm_profiles, "_run", side_effect=AssertionError("a step started")),
    ):
        assert warm_profiles.main([]) == warm_profiles.EXIT_REFUSED
    assert "Refused" in capsys.readouterr().err
    assert not (tmp_path / "data").exists()


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        ([{"probe": {}}], "composite"),
        ([{"probe": {"buckets": []}}, {"probe": {"buckets": []}}], "7 days"),
    ],
)
async def test_a_grid_that_cannot_feed_the_profiles_is_an_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    answers: list[dict[str, Any]],
    reason: str,
) -> None:
    """The sweeps read such a grid as a quiet network, so the tool must say it."""
    elastic = AsyncMock()
    elastic.search.side_effect = [
        EsSearchResult(total=0, took_ms=0, hits=[], aggregations=a) for a in answers
    ]
    settings = _settings(tmp_path / "data")
    result = await warm_profiles.warm(elastic, settings)
    assert reason in result["errors"][0]
    assert not (tmp_path / "data").exists()
    assert warm_profiles.report(result, as_json=False) == warm_profiles.EXIT_ERROR
    assert reason in capsys.readouterr().err


def _addresses(source: dict[str, Any]) -> set[str]:
    ends = {source.get(end, {}).get("ip") for end in ("source", "destination", "client")}
    return {a for a in ends if a} | set(source.get("host", {}).get("ip", []))


def _grid_client(docs: list[dict[str, Any]]) -> AsyncMock:
    """An Elasticsearch client that reads ``docs`` through the engine of the fake grid."""
    fields._clear_agg_field_cache()
    inventory._clear_cache()

    # The fake grid of a copy reads its documents through this index too. Without it, each
    # of the searches for one host reads every document.
    terms = mock_es.TermIndex(docs)

    async def search(*, body: dict[str, Any], **_: Any) -> dict[str, Any]:
        return mock_es.search_docs(body, terms.candidates(body.get("query")))

    client = AsyncMock()
    client.search = search
    client.field_caps.return_value = {}
    client.cluster.get_settings.return_value = {}
    return client


async def test_a_fresh_store_gets_baselines_roles_and_leads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The real sweeps read the history through the search engine of the fake grid."""
    monkeypatch.setattr(mock_es, "MEMORY", object())  # the testbed mode is on
    # This seed gives the new external port to the file server. Without the
    # workstations, that server still answers the other servers and keeps its role.
    history = seed_history.build(days=seed_history.MIN_DAYS, seed=7)
    fixture, departures = history.fixture, history.departures
    assert departures[0].host == "srv-file-01"
    # The servers alone, for the speed of the test: no workstation. Only the
    # workstations reach the printer, so it has no record here.
    stations = {m.ip for m in seed_history.network() if m.role == "workstation"}
    # One server has four days of records, so it stays in the state "learning".
    planted = {d.address for d in departures}
    young = next(m for m in seed_history.network() if m.group == "servers" and m.ip not in planted)
    late = (datetime.now(UTC) - timedelta(days=4)).isoformat()
    docs = [
        d
        for d in fixture["documents"]
        if not stations & _addresses(d["_source"])
        and (d["_source"]["@timestamp"] > late or young.ip not in _addresses(d["_source"]))
    ]

    client = _grid_client(docs)
    settings = _settings(tmp_path)
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=client):
        result = await warm_profiles.warm(ElasticClient(settings), settings)

    assert result["errors"] == []
    assert result["machines"] == len(seed_history.network()) - len(stations) - 1
    # Each server has a baseline under its address and, with an agent, under its name.
    assert result["measured_hosts"] >= 18
    assert result["observations"] >= 2
    assert result["leads"] >= 1
    assert result["without_baseline"] == [young.name]
    assert warm_profiles.report(result, as_json=False) == warm_profiles.EXIT_OK
    printed = capsys.readouterr().out
    assert f"no measured network baseline: {young.name}." in printed
    assert ("the ml extra is not installed" in printed) is (load_ml() is None)


async def test_the_network_model_compares_the_odd_host_with_its_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The planted group departure is an outlier of its learned group."""
    pytest.importorskip("sklearn")
    monkeypatch.setattr(mock_es, "MEMORY", object())  # the testbed mode is on
    history = seed_history.build(days=seed_history.MIN_DAYS)
    fixture, departures = history.fixture, history.departures
    odd = next(d for d in departures if d.expected == ("estate_outlier",))
    # The flow and DNS records alone, for the speed of the test.
    docs = [
        d
        for d in fixture["documents"]
        if d["_source"]["event"]["dataset"] in ("zeek.conn", "zeek.dns")
    ]
    settings = _settings(tmp_path, entity_profiles_enabled=True, estate_model_enabled=True)
    engine = make_engine(settings)
    try:
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=_grid_client(docs)):
            elastic = ElasticClient(settings)
            build = await profile_job.build_profiles(
                elastic, maker, settings, [ip_network("10.20.0.0/16")]
            )
            fit = await run_estate_model(
                db_sessionmaker=maker, settings=settings, elastic=elastic, audit=None
            )
        assert build.errors == fit.errors == []
        assert fit.state == "measured"
        assert fit.groups >= 2
        async with maker() as db:
            rows = (await db.scalars(select(EntityObservation))).all()
    finally:
        await engine.dispose()
    found = {row.entity_key: row.summary for row in rows if row.kind == "estate_outlier"}
    assert "learned group" in found[odd.address]
