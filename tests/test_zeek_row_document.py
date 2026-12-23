"""A Zeek row of the investigation page opens its document.

The detail lane of wave 2b (F1) gives each step the rows that the tool
returned, and a row with an Elasticsearch id offers "Open the document".
``t_query_zeek_logs`` kept the source of each hit alone, so a Zeek row had
no id and opened no document. The pivot now keeps ``_id`` and ``_index``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.api.webui._timeline import _build_timeline
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.tools.query_zeek import query_zeek_logs

_HITS = [
    {
        "_id": "zk-conn-1",
        "_index": ".ds-logs-zeek-so-2026.12.21-000001",
        "_source": {
            "@timestamp": "2026-12-21T08:47:01Z",
            "event": {"dataset": "zeek.conn", "module": "zeek"},
            "source": {"ip": "10.20.0.50", "port": 51000},
        },
    },
    {
        # A hit with no id: the row stays, with no id.
        "_source": {
            "@timestamp": "2026-12-21T08:47:02Z",
            "event": {"dataset": "zeek.dns", "module": "zeek"},
        },
    },
]


async def _pivot(settings: Settings) -> list[dict[str, Any]]:
    fake_es = AsyncMock()
    fake_es.search.return_value = {"took": 0, "hits": {"total": 2, "hits": _HITS}}
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es):
        elastic = ElasticClient(settings)
    return await query_zeek_logs("1:abc123==", elastic=elastic, settings=settings)


@pytest.mark.asyncio
async def test_the_pivot_keeps_the_id_and_the_index_of_each_hit(settings_kratos: Settings) -> None:
    rows = await _pivot(settings_kratos)
    assert rows[0]["_id"] == "zk-conn-1"
    assert rows[0]["_index"] == ".ds-logs-zeek-so-2026.12.21-000001"
    assert rows[0]["source"]["ip"] == "10.20.0.50"
    # NEGATIVE CONTROL: a hit with no id gets no id key.
    assert "_id" not in rows[1]
    assert "_index" not in rows[1]


@pytest.mark.asyncio
async def test_a_zeek_row_of_the_step_carries_the_document_id(settings_kratos: Settings) -> None:
    rows = await _pivot(settings_kratos)
    events = [
        SimpleNamespace(
            kind="tool_call",
            sequence=1,
            payload={
                "tool_name": "t_query_zeek_logs",
                "args": {"community_id": "1:abc123=="},
                "tool_call_id": "c1",
            },
        ),
        SimpleNamespace(
            kind="tool_result",
            sequence=2,
            payload={"tool_name": "t_query_zeek_logs", "result": rows, "tool_call_id": "c1"},
        ),
    ]
    step = _build_timeline(events, None)[0][0]
    assert [r.id for r in step.rows] == ["zk-conn-1", None]
    # The id and the index are no field of the row.
    assert "_id" not in step.rows[0].fields
    assert "_index" not in step.rows[0].fields
    assert step.rows[0].fields["source.ip"] == "10.20.0.50"
