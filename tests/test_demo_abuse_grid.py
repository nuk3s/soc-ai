"""The fake grid of the demo under a client that wants to do harm: its caches and its cost."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from scripts.demo import mock_es
from soc_ai.webui.host_activity import _either_endpoint

NOW = datetime(2026, 12, 23, 12, tzinfo=UTC)


def _flows(count: int) -> list[dict[str, Any]]:
    chosen = random.Random(7)
    return [
        {
            "_index": "logs-zeek-so",
            "_id": f"flow-{number}",
            "_source": {
                "@timestamp": mock_es._ms_text(
                    mock_es._dt_ms(NOW - timedelta(minutes=chosen.randrange(1_000)))
                ),
                "event": {"dataset": "zeek.conn"},
                "source": {"ip": f"10.20.0.{chosen.randrange(12)}"},
                "destination": {"ip": [f"10.20.0.{chosen.randrange(12)}", "192.0.2.1"]},
            },
        }
        for number in range(count)
    ]


def _newest(addresses: list[str]) -> dict[str, Any]:
    return {
        "filters": {"filters": {ip: _either_endpoint(ip) for ip in addresses}},
        "aggs": {"newest": {"max": {"field": "@timestamp"}}},
    }


def test_the_newest_record_of_each_address_comes_from_one_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The answer equals that of the general engine, which reads all records per address."""
    docs = _flows(400)
    # An address that no record has, and a network, which only the general engine reads.
    agg = _newest([*(f"10.20.0.{number}" for number in range(20)), "10.20.0.0/29"])
    reads = 0
    real = mock_es._matches

    def counted(clause: Any, doc: dict, now: datetime) -> bool:
        nonlocal reads
        reads += 1
        return real(clause, doc, now)

    monkeypatch.setattr(mock_es, "_matches", counted)
    fast = mock_es._one_agg(agg, docs, NOW)
    fast_reads, reads = reads, 0
    monkeypatch.setattr(mock_es, "_endpoint_of", lambda _clause: None)
    slow = mock_es._one_agg(agg, docs, NOW)
    assert fast == slow
    assert sum(bucket["doc_count"] > 0 for bucket in fast["buckets"].values()) == 13
    assert fast_reads < reads / 10


@pytest.mark.parametrize(
    "clause",
    [
        {"term": {"source.ip": "192.0.2.1"}},
        {"bool": {"should": [{"term": {"source.ip": "192.0.2.1"}}], "minimum_should_match": 1}},
        {**_either_endpoint("192.0.2.1"), "match_all": {}},
        _either_endpoint("192.0.2.0/24"),
        {"bool": {"should": []}},
        {},
        None,
    ],
)
def test_each_other_clause_goes_to_the_general_engine(clause: Any) -> None:
    assert mock_es._endpoint_of(clause) is None
    assert mock_es._endpoint_of(_either_endpoint("192.0.2.1")) == "192.0.2.1"


def test_the_index_of_the_fields_has_a_bound() -> None:
    index = mock_es.TermIndex(_flows(20))
    for number in range(500):
        index.candidates({"term": {f"field{number}": "x"}})
    assert len(index._fields) <= mock_es.TermIndex.MOST_FIELDS
    assert len(index.candidates({"term": {"destination.ip": "192.0.2.1"}})) == 20


def test_a_long_text_does_not_stay_in_a_cache() -> None:
    calls = []

    @mock_es._kept(2)
    def length(value: str, more: int) -> int:
        calls.append(value)
        return len(value) + more

    long = "x" * 10_000
    assert length(long, 1) == length(long, 1) == 10_001
    assert len(calls) == 2
    assert length("a", 1) == length("a", 1) == 2
    assert len(calls) == 3
