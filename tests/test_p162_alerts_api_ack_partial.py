"""The Alerts list keeps a rule when the press cannot know that all its alerts are done.

A skipped remote cluster gives a short answer with no error. The press read the
short answer as "no other alert is open" and answered covered "group", so the
Alerts list hid a rule that still had open alerts (review 2 of AL-18). These
tests use the real grid client with a stub answer. The data is synthetic.
"""

from __future__ import annotations

import asyncio
import copy
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_actions
from soc_ai.run_meter import note_partial_read, start_search_meter

from tests.test_dogfood_20261006_investigation import (
    _ACK,
    _ev,
    _seed,
    _seed_tp_on,
    _write_tool,
    client,
)
from tests.test_grid_cross_cluster import (
    _ALL_CLUSTERS_ANSWERED,
    _NO_CLUSTERS_PART,
    _ONE_REMOTE_SKIPPED,
    _with_status,
)

__all__ = ["client"]

_FAILED_SHARD = {
    **_NO_CLUSTERS_PART,
    "_shards": {"total": 4, "successful": 3, "skipped": 0, "failed": 1},
}
_LATE = {**_NO_CLUSTERS_PART, "timed_out": True}


def _answer(body: dict[str, Any], *ids: str) -> dict[str, Any]:
    """The grid answer ``body`` with the alerts ``ids``."""
    out = copy.deepcopy(body)
    hits = [
        {
            "_id": es_id,
            "_index": "logs-test",
            "_source": {
                "@timestamp": "2026-10-06T00:00:00Z",
                "event": {"dataset": "suricata.alert", "severity_label": "medium"},
                "rule": {"name": "R"},
                "source": {"ip": f"192.0.2.{n}"},
                "destination": {"ip": "192.0.2.200"},
            },
        }
        for n, es_id in enumerate(ids, start=1)
    ]
    out["hits"] = {"total": {"value": len(hits), "relation": "eq"}, "hits": hits}
    return out


def _press(
    client: TestClient, answer: dict[str, Any], *, scope: str, tolerant: bool = True
) -> tuple[dict[str, Any], list[str]]:
    """Press the acknowledge with the real client. ``tolerant`` accepts a partial read."""
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    calls: list[dict[str, Any]] = []
    at = datetime.now(UTC) - timedelta(hours=1)
    elastic = client.app.state.elastic  # type: ignore[attr-defined]
    other_reads = elastic._client.search

    async def search(**kwargs: Any) -> Any:
        """Only the read of the rule gets the answer. The audit reads go on as before."""
        if "'rule.name': 'R'" in str(kwargs.get("body")):
            return answer
        return await other_reads(**kwargs)

    with (
        patch.object(elastic._client, "search", search),
        patch.object(elastic._settings, "es_fail_on_partial_results", not tolerant),
        patch("soc_ai.store.investigations.lookup_time", AsyncMock(return_value=at)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        res = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": scope}
        )
    assert res.status_code == 200, res.text
    return dict(res.json()), [c["alert_id"] for c in calls]


_PARTIAL = [
    pytest.param(_ONE_REMOTE_SKIPPED, id="skipped-cluster"),
    pytest.param(_with_status("partial"), id="partial-cluster"),
    pytest.param(_with_status("failed"), id="failed-cluster"),
    pytest.param(_FAILED_SHARD, id="failed-shard"),
    pytest.param(_LATE, id="search-time-out"),
]


@pytest.mark.parametrize("ids", [(), ("own",)], ids=["empty", "own-alert"])
@pytest.mark.parametrize("body", _PARTIAL)
def test_a_partial_read_after_one_alert_keeps_the_rule(
    client: TestClient, body: dict[str, Any], ids: tuple[str, ...]
) -> None:
    out, written = _press(client, _answer(body, *ids), scope="alert")
    assert (out["status"], out["count"], out["covered"]) == ("executed", 1, "alert")
    assert written == ["own"]


def test_a_skipped_cluster_keeps_the_rule_with_the_default_setting(client: TestClient) -> None:
    out, _ = _press(client, _answer(_ONE_REMOTE_SKIPPED), scope="alert", tolerant=False)
    assert out["covered"] == "alert"


@pytest.mark.parametrize("ids", [(), ("own",)], ids=["empty", "own-alert"])
@pytest.mark.parametrize("body", [_ALL_CLUSTERS_ANSWERED, _NO_CLUSTERS_PART])
def test_control_a_whole_read_covers_the_rule(
    client: TestClient, body: dict[str, Any], ids: tuple[str, ...]
) -> None:
    out, _ = _press(client, _answer(body, *ids), scope="alert")
    assert out["covered"] == "group"


# The press of the rule had the same fault: the plan came from the short answer.


@pytest.mark.parametrize("body", _PARTIAL)
def test_a_partial_plan_of_a_rule_keeps_the_rule(client: TestClient, body: dict[str, Any]) -> None:
    out, written = _press(client, _answer(body, "own", "e1"), scope="group")
    assert (out["status"], out["count"], out["covered"]) == ("executed", 2, None)
    assert sorted(written) == ["e1", "own"]


def test_control_a_whole_plan_of_a_rule_covers_the_rule(client: TestClient) -> None:
    out, _ = _press(client, _answer(_ALL_CLUSTERS_ANSWERED, "own", "e1"), scope="group")
    assert (out["count"], out["covered"]) == (2, "group")


def test_a_rule_press_that_leaves_an_alert_for_a_person_keeps_the_rule(client: TestClient) -> None:
    asyncio.run(_seed_tp_on(client, "e3"))
    out, written = _press(client, _answer(_ALL_CLUSTERS_ANSWERED, "own", "e3"), scope="group")
    assert (out["count"], out["covered"]) == (1, None)
    assert written == ["own"]


def test_a_rule_press_at_the_cap_keeps_the_rule(client: TestClient) -> None:
    ids = ("own", "e1", "e2")
    with patch("soc_ai.api.webui.routes_alert_actions._ACK_CAP", 2):
        out, written = _press(client, _answer(_ALL_CLUSTERS_ANSWERED, *ids), scope="group")
    assert (out["count"], out["covered"]) == (2, None)
    assert sorted(written) == ["e1", "own"]


async def test_the_read_does_not_replace_the_meter_of_the_caller() -> None:
    async def part(*_a: Any, **_k: Any) -> list[Any]:
        note_partial_read("1 of 2 clusters did not answer in full")
        return [_ev("own", "192.0.2.1")]

    meter = start_search_meter()
    with patch("soc_ai.webui.alerts_query.fetch_group_events", part):
        events, whole = await routes_actions._read_group(AsyncMock(), AsyncMock(), rule_name="R")
    note_partial_read("a later read of the caller")
    assert ([e.es_id for e in events], whole) == (["own"], False)
    assert meter.partial == {"a later read of the caller"}
