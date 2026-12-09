"""The hits of a plain query are a sample when the total is larger.

Production defect. The model called ``t_query_events_oql`` with
``max_results`` 30 on a set of 103 records. It read the 30 hits and wrote
"Zeek recorded no response for any of them" and "the queries form two
waves". Both statements were false for the whole set. The result of such a
query now states that its hits are a sample, and that a statement about all
records needs a ``groupby``.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.agent.toolset import _TOOL_RESULT_BUDGET_BYTES, _clamp_tool_result
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.tools.query_events import query_events_oql

pytestmark = pytest.mark.asyncio


def _elastic(settings: Settings, response: dict[str, Any]) -> ElasticClient:
    fake_es = AsyncMock()
    fake_es.search.return_value = response
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es):
        return ElasticClient(settings)


def _hit(n: int, *, pad: int = 0) -> dict[str, Any]:
    return {
        "_id": f"dns-{n:04d}",
        "_source": {
            "event": {"dataset": "zeek.dns"},
            "dns": {"query": {"name": f"host-{n}.example.org"}},
            "message": "x" * pad,
        },
    }


def _response(total: int, hits: list[dict[str, Any]], aggs: Any = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "took": 3,
        "hits": {"total": {"value": total, "relation": "eq"}, "hits": hits},
    }
    if aggs is not None:
        body["aggregations"] = aggs
    return body


async def test_a_sampled_result_states_that_its_hits_are_a_sample(
    settings_kratos: Settings,
) -> None:
    elastic = _elastic(settings_kratos, _response(103, [_hit(n) for n in range(30)]))
    result = await query_events_oql(
        "event.dataset:zeek.dns", elastic=elastic, settings=settings_kratos, max_results=30
    )
    assert result.sample is not None
    assert result.sample["returned"] == 30
    assert result.sample["total"] == 103
    note = result.sample["note"]
    assert "sample" in note
    assert "103" in note
    assert "| groupby <field>" in note
    assert "—" not in note
    assert "–" not in note


async def test_a_complete_result_has_no_sample(settings_kratos: Settings) -> None:
    elastic = _elastic(settings_kratos, _response(3, [_hit(n) for n in range(3)]))
    result = await query_events_oql(
        "event.dataset:zeek.dns", elastic=elastic, settings=settings_kratos
    )
    assert result.sample is None


async def test_a_groupby_result_has_no_sample(settings_kratos: Settings) -> None:
    buckets = {"buckets": [{"key": "NOERROR", "doc_count": 103}]}
    elastic = _elastic(settings_kratos, _response(103, [], {"by_dns_response_code_name": buckets}))
    result = await query_events_oql(
        "event.dataset:zeek.dns | groupby dns.response_code_name",
        elastic=elastic,
        settings=settings_kratos,
    )
    assert result.sample is None


async def test_the_sample_survives_the_size_clamp(settings_kratos: Settings) -> None:
    hits = [_hit(n, pad=2000) for n in range(25)]
    elastic = _elastic(settings_kratos, _response(400, hits))
    result = await query_events_oql(
        "event.dataset:zeek.dns", elastic=elastic, settings=settings_kratos, max_results=25
    )
    clamped = _clamp_tool_result(result.model_dump(mode="json"))
    assert len(json.dumps(clamped)) <= _TOOL_RESULT_BUDGET_BYTES
    assert clamped["__truncated__"] is True
    assert clamped["sample"]["total"] == 400
