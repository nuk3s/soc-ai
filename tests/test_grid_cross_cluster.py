"""A cross-cluster answer that skips a remote cluster is no complete read (review 3, R10).

With ``skip_unavailable=true``, the default since Elasticsearch 8.15, a remote
cluster that does not answer is skipped. The answer is HTTP 200, the top level
``_shards`` counts only the clusters that answered, and the skipped cluster is
named only in ``_clusters``. ``_check_complete`` read ``_shards`` alone, so an
absence read with ``require_complete=True`` took a dead search node for "no
events", and a rule decision marked open false positives as gone.

The response bodies follow the shape of the Elastic page on cross-cluster
search (``_clusters`` with ``total``, ``successful``, ``skipped``, ``running``,
``partial``, ``failed`` and ``details``).
"""

from __future__ import annotations

import copy
import logging
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from elastic_transport import ApiResponseMeta, HttpHeaders, NodeConfig, ObjectApiResponse
from soc_ai.config import Settings
from soc_ai.run_meter import start_search_meter
from soc_ai.so_client.elastic import ElasticClient, EsSearchResult, GridPartialResultsError

_SHARDS_OK = {"total": 4, "successful": 4, "skipped": 0, "failed": 0}
_HITS_EMPTY = {"total": {"value": 0, "relation": "eq"}, "hits": []}

# The remote `sensor-b` did not answer. Its shards are absent from `_shards`.
_ONE_REMOTE_SKIPPED: dict[str, Any] = {
    "took": 31,
    "timed_out": False,
    "num_reduce_phases": 3,
    "_shards": _SHARDS_OK,
    "_clusters": {
        "total": 3,
        "successful": 2,
        "skipped": 1,
        "running": 0,
        "partial": 0,
        "failed": 0,
        "details": {
            "(local)": {
                "status": "successful",
                "indices": "logs-*",
                "took": 21,
                "timed_out": False,
                "_shards": {"total": 2, "successful": 2, "skipped": 0, "failed": 0},
            },
            "sensor-a": {
                "status": "successful",
                "indices": "logs-*",
                "took": 30,
                "timed_out": False,
                "_shards": {"total": 2, "successful": 2, "skipped": 0, "failed": 0},
            },
            "sensor-b": {
                "status": "skipped",
                "indices": "logs-*",
                "timed_out": False,
                "failures": [
                    {
                        "shard": -1,
                        "index": None,
                        "reason": {
                            "type": "connect_transport_exception",
                            "reason": "[sensor-b][192.0.2.40:9300] connect_exception",
                        },
                    }
                ],
            },
        },
    },
    "hits": _HITS_EMPTY,
}


def _with_status(status: str) -> dict[str, Any]:
    """The answer above with the third cluster in ``status`` (partial or failed)."""
    body = copy.deepcopy(_ONE_REMOTE_SKIPPED)
    clusters = body["_clusters"]
    clusters["skipped"] = 0
    clusters[status] = 1
    clusters["details"]["sensor-b"]["status"] = status
    return body


# A single-cluster answer through the cross-cluster path: total 1, successful 1.
_SINGLE_CLUSTER: dict[str, Any] = {
    "took": 5,
    "timed_out": False,
    "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
    "_clusters": {
        "total": 1,
        "successful": 1,
        "skipped": 0,
        "running": 0,
        "partial": 0,
        "failed": 0,
        "details": {"(local)": {"status": "successful", "indices": "logs-*"}},
    },
    "hits": {"total": {"value": 2, "relation": "eq"}, "hits": [{"_id": "a"}, {"_id": "b"}]},
}

# A local search: Elasticsearch sends no `_clusters` part at all.
_NO_CLUSTERS_PART: dict[str, Any] = {
    "took": 4,
    "timed_out": False,
    "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
    "hits": {"total": {"value": 3, "relation": "eq"}, "hits": [{"_id": "c"}]},
}

# Every cluster answered.
_ALL_CLUSTERS_ANSWERED: dict[str, Any] = {
    **copy.deepcopy(_ONE_REMOTE_SKIPPED),
    "_clusters": {
        "total": 3,
        "successful": 3,
        "skipped": 0,
        "running": 0,
        "partial": 0,
        "failed": 0,
        "details": {},
    },
}


# The real client returns an ``ObjectApiResponse``, which is no ``dict``. The
# first version of the check read a plain ``dict`` only, so these tests passed
# with plain bodies while no search of the app saw a skipped cluster.
_META = ApiResponseMeta(
    status=200,
    http_version="1.1",
    headers=HttpHeaders(),
    duration=0.0,
    node=NodeConfig(scheme="http", host="127.0.0.1", port=9200),
)


def _es_returning(response: dict[str, Any]) -> AsyncMock:
    fake_es = AsyncMock()
    fake_es.search.return_value = ObjectApiResponse(body=response, meta=_META)
    return fake_es


async def _search(settings: Settings, response: dict[str, Any], **kwargs: Any) -> Any:
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=_es_returning(response)):
        client = ElasticClient(settings)
        return await client.search("*:logs-*", {"match_all": {}}, **kwargs)


@pytest.mark.parametrize(
    ("status", "body"),
    [
        ("skipped", _ONE_REMOTE_SKIPPED),
        ("partial", _with_status("partial")),
        ("failed", _with_status("failed")),
    ],
)
async def test_a_complete_read_refuses_an_answer_with_a_cluster_missing(
    settings_kratos: Settings, status: str, body: dict[str, Any]
) -> None:
    """The bug: this answer came back as total 0 with no error."""
    with pytest.raises(GridPartialResultsError) as excinfo:
        await _search(settings_kratos, body, require_complete=True)

    message = str(excinfo.value)
    assert "1 of 3 clusters" in message
    assert "sensor-b" in message
    assert status in message
    assert excinfo.value.reason is not None
    assert "sensor-b" in excinfo.value.reason


async def test_the_opt_out_does_not_apply_to_a_complete_read(settings_kratos: Settings) -> None:
    """``es_fail_on_partial_results=false`` never reaches a read that needs the whole grid."""
    settings_kratos.es_fail_on_partial_results = False
    with pytest.raises(GridPartialResultsError):
        await _search(settings_kratos, _ONE_REMOTE_SKIPPED, require_complete=True)


async def test_an_ordinary_read_keeps_the_answer_and_logs_the_skipped_cluster(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """An ordinary read is the same as before, with a warning. The owner decides the rule."""
    with caplog.at_level(logging.WARNING, logger="soc_ai.so_client.elastic"):
        result = await _search(settings_kratos, _ONE_REMOTE_SKIPPED)

    assert result.total == 0
    assert any(
        record.levelno == logging.WARNING and "sensor-b" in record.getMessage()
        for record in caplog.records
    ), caplog.text


@pytest.mark.parametrize(
    "body",
    [_SINGLE_CLUSTER, _NO_CLUSTERS_PART, _ALL_CLUSTERS_ANSWERED],
    ids=["single_cluster", "no_clusters_part", "all_clusters_answered"],
)
async def test_a_complete_cross_cluster_answer_passes(
    settings_kratos: Settings, body: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    """Negative control: a single-cluster grid and a full answer pass as before, with no warning."""
    with caplog.at_level(logging.WARNING, logger="soc_ai.so_client.elastic"):
        result = await _search(settings_kratos, body, require_complete=True)

    assert result.total == body["hits"]["total"]["value"]
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING], caplog.text


async def test_a_shard_failure_and_a_skipped_cluster_name_both_causes(
    settings_kratos: Settings,
) -> None:
    body = copy.deepcopy(_ONE_REMOTE_SKIPPED)
    body["_shards"] = {
        "total": 4,
        "successful": 3,
        "skipped": 0,
        "failed": 1,
        "failures": [{"reason": {"type": "no_shard_available_action_exception"}}],
    }
    with pytest.raises(GridPartialResultsError) as excinfo:
        await _search(settings_kratos, body, require_complete=True)

    message = str(excinfo.value)
    assert "1 of 4 shards failed" in message
    assert "1 of 3 clusters" in message


async def test_an_ordinary_read_carries_the_mark_of_the_skipped_cluster(
    settings_kratos: Settings,
) -> None:
    """The result and the meter of the investigation name the cluster that did not answer (F4)."""
    meter = start_search_meter()
    result = await _search(settings_kratos, _ONE_REMOTE_SKIPPED)

    assert result.incomplete == "1 of 3 clusters did not answer in full (sensor-b skipped)"
    assert meter.partial == {result.incomplete}
    assert result.model_dump(mode="json")["incomplete"] == result.incomplete


async def test_an_opted_in_partial_read_carries_the_mark_too(settings_kratos: Settings) -> None:
    settings_kratos.es_fail_on_partial_results = False
    body = copy.deepcopy(_NO_CLUSTERS_PART)
    body["_shards"] = {"total": 4, "successful": 3, "skipped": 0, "failed": 1}
    meter = start_search_meter()
    result = await _search(settings_kratos, body)

    assert result.incomplete == "1 of 4 shards failed"
    assert meter.partial == {"1 of 4 shards failed"}


async def test_a_whole_read_has_no_mark_and_no_new_key(settings_kratos: Settings) -> None:
    """Negative control: the payload that the model reads is the same as before."""
    meter = start_search_meter()
    result = await _search(settings_kratos, _ALL_CLUSTERS_ANSWERED)

    assert result.incomplete is None
    assert meter.partial == set()
    dumped = EsSearchResult(total=1, took_ms=1).model_dump(mode="json")
    assert "incomplete" not in dumped
    assert dumped["total_display"] == "1"
