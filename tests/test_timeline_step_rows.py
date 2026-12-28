"""Review 1, F1: a tool step sends the rows that the tool returned to the model.

The store keeps each tool result as the model saw it. The timeline sent one
line of prose for it, so a Zeek pivot or a raw event read showed the query
only. Each test plants a stored shape of a real tool and reads the step.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui._timeline import STEP_ROWS_BOUND, _build_timeline
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc

SO = "https://so.example.test"


def _call(tool: str, args: dict[str, Any], result: Any) -> list[Any]:
    return [
        SimpleNamespace(
            kind="tool_call",
            sequence=1,
            payload={"tool_name": tool, "args": args, "tool_call_id": "c1"},
        ),
        SimpleNamespace(
            kind="tool_result",
            sequence=2,
            payload={"tool_name": tool, "result": result, "tool_call_id": "c1"},
        ),
    ]


def _step(events: list[Any], so_host: str | None = SO) -> Any:
    return _build_timeline(events, so_host)[0][0]


def test_a_zeek_pivot_sends_its_rows_with_each_field_whole() -> None:
    long_uri = "/api/" + "a" * 400
    rows = [
        {
            "ts": "2026-12-21T08:47:01Z",
            "source": {"ip": "10.20.0.50", "port": 51000},
            "http": {"uri": long_uri, "method": "POST"},
            "tags": ["one", "two"],
            "empty": None,
        },
        {"ts": "2026-12-21T08:47:02Z", "source": {"ip": "10.20.0.50"}},
    ]
    step = _step(_call("t_query_zeek_logs", {"community_id": "1:abc="}, rows))
    assert step.rowsSeen == 2
    assert step.rowsFound is None
    assert step.rowsBound is None
    first = step.rows[0]
    assert first.id is None
    assert first.fields["source.ip"] == "10.20.0.50"
    assert first.fields["source.port"] == "51000"
    # A long value comes whole. The page wraps it.
    assert first.fields["http.uri"] == long_uri
    assert first.fields["tags"] == "one, two"
    assert "empty" not in first.fields
    assert step.huntUrl == f"{SO}/#/hunt?q=network.community_id%3A%221%3Aabc%3D%22"


def test_an_event_search_keeps_the_document_id_and_the_found_count() -> None:
    result = {
        "total": 340,
        "took_ms": 5,
        "hits": [
            {"_id": "doc-1", "_index": "logs-x", "_source": {"event": {"dataset": "zeek.dns"}}},
            {"_id": "doc-2", "_index": "logs-x", "_source": {"event": {"dataset": "zeek.dns"}}},
        ],
        "aggregations": None,
    }
    step = _step(_call("t_query_events_oql", {"query": "source.ip:10.20.0.50"}, result))
    assert [r.id for r in step.rows] == ["doc-1", "doc-2"]
    assert step.rows[0].fields == {"event.dataset": "zeek.dns"}
    assert step.rowsSeen == 2
    assert step.rowsFound == 340
    assert step.huntUrl == f"{SO}/#/hunt?q=source.ip%3A10.20.0.50"


def test_a_clamped_result_states_the_count_that_the_grid_found() -> None:
    """``__total_items__`` counts the page of hits before the size cut. The
    line said "The tool found 25 records" under the title "9000 matches"."""
    result = {
        "total": 9000,
        "hits": [{"_id": "d", "_source": {"a": 1}}],
        "__truncated__": True,
        "__total_items__": 25,
        "__shown_items__": 1,
    }
    step = _step(_call("t_query_events_oql", {"query": "a:1"}, result))
    assert step.rowsFound == 9000
    assert step.rowsFoundAtLeast is None
    # A marker key of the clamp is no field.
    assert all(not k.startswith("__") for r in step.rows for k in r.fields)


def test_the_title_and_the_row_line_state_one_count() -> None:
    """F3 of the 1.6.2 panel: 26 matches, a page of 25 and 16 rows for the model."""
    hits = [{"_id": f"d{i}", "_source": {"a": i}} for i in range(16)]
    result = {"total": 26, "total_display": "26", "hits": hits, "__total_items__": 25}
    step = _step(_call("t_query_events_oql", {"query": "a:1"}, result))
    assert step.title == "Event search: 26 matches"
    assert (step.rowsFound, step.rowsSeen) == (26, 16)


def test_a_result_with_no_total_keeps_the_count_before_the_cut() -> None:
    result = {"items": [{"a": 1}], "__total_items__": 25}
    assert _step(_call("t_query_events_oql", {"query": "a:1"}, result)).rowsFound == 25


@pytest.mark.parametrize(
    "total",
    [
        {"total": 10000, "total_is_lower_bound": True, "total_display": "\u226510000"},
        {"total": {"value": 10000, "relation": "gte"}, "total_display": "\u226510000"},
    ],
)
def test_a_count_that_the_grid_stopped_reads_at_least_in_both_places(total: dict[str, Any]) -> None:
    result = {**total, "hits": [{"_id": "d", "_source": {"a": 1}}], "__total_items__": 25}
    step = _step(_call("t_query_events_oql", {"query": "a:1"}, result))
    assert step.title == "Event search: at least 10,000 matches"
    assert (step.rowsFound, step.rowsFoundAtLeast) == (10000, True)


def test_the_bound_cuts_the_rows_and_says_so() -> None:
    rows = [{"n": i} for i in range(STEP_ROWS_BOUND + 7)]
    step = _step(_call("t_query_zeek_logs", {"community_id": "1:x"}, rows))
    assert len(step.rows) == STEP_ROWS_BOUND
    assert step.rowsSeen == STEP_ROWS_BOUND + 7
    assert step.rowsBound == STEP_ROWS_BOUND


def test_a_raw_event_read_is_one_row_with_a_hunt_link_on_its_id() -> None:
    raw = {"event": {"dataset": "suricata.alert"}, "rule": {"name": "ET X"}}
    step = _step(_call("t_get_event_raw", {"event_id": "abc"}, raw))
    assert len(step.rows) == 1
    assert step.rows[0].fields == {"event.dataset": "suricata.alert", "rule.name": "ET X"}
    assert step.huntUrl == f"{SO}/#/hunt?q=_id%3A%22abc%22"


def test_a_raw_event_with_an_error_field_of_its_own_keeps_its_row() -> None:
    raw = {"@timestamp": "2026-01-01T00:00:00Z", "error": "x", "a": 1}
    step = _step(_call("t_get_event_raw", {"event_id": "abc"}, raw))
    assert step.rows is not None
    assert step.rows[0].fields["error"] == "x"
    # NEGATIVE CONTROL: the error record of the tool is no row.
    missing = {"error": "event not found", "event_id": "abc"}
    assert _step(_call("t_get_event_raw", {"event_id": "abc"}, missing)).rows is None


def test_a_secret_in_a_row_is_scrubbed() -> None:
    secret = "password=hunter2secret"
    step = _step(_call("t_query_zeek_logs", {"community_id": "1:x"}, [{"http": {"uri": secret}}]))
    assert "hunter2secret" not in step.rows[0].fields["http.uri"]


def test_the_detail_of_the_citation_cap_prints_two_decimals() -> None:
    event = SimpleNamespace(
        kind="citation_cap",
        sequence=1,
        payload={"original_confidence": 0.92, "capped_confidence": 0.92 * 0.9},
    )
    detail = _step([event]).detail
    assert "confidence 0.92 → 0.83 to respect citation coverage" in detail
    assert "0.828" not in detail


def test_no_grid_address_gives_no_link_and_keeps_the_rows() -> None:
    step = _step(_call("t_query_zeek_logs", {"community_id": "1:x"}, [{"a": 1}]), so_host=None)
    assert step.huntUrl is None
    assert step.rows is not None


def test_results_with_no_rows_send_none() -> None:
    # Negative controls: a summary dict, a failed call, an empty list, the
    # prefetch answer and a write tool send no rows.
    cases = [
        ("t_query_zeek_logs", {"total": 3, "summary": "three requests"}),
        ("t_query_events_oql", {"error": "bad query"}),
        ("t_query_zeek_logs", []),
        ("t_query_zeek_logs", {"prefetch_already_has_this": True, "hint": "read it"}),
        ("t_ack_alert", [{"a": 1}]),
        ("t_enrich_ip", {"geoip": {"country_name": "X"}}),
    ]
    for tool, result in cases:
        step = _step(_call(tool, {"community_id": "1:x"}, result))
        assert step.rows is None, tool
        assert step.rowsSeen is None, tool


def test_a_tool_with_no_query_for_hunt_has_no_link() -> None:
    step = _step(_call("t_enrich_ip", {"ip": "192.0.2.1"}, {"summary": "clean"}))
    assert step.huntUrl is None


# ── The detail route ───────────────────────────────────────────────────────


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    fake_es = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        TestClient(create_app(), client=("testclient", 50000)) as c,
    ):
        yield c


def _seed_pivot(client: TestClient) -> str:
    async def _go() -> str:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await inv_svc.create(db, alert_es_id="ev-f1", started_by="tester")
            await inv_svc.append_events(
                db,
                inv.id,
                [
                    {
                        "sequence": 1,
                        "kind": "tool_call",
                        "payload": {
                            "tool_name": "t_query_zeek_logs",
                            "args": {"community_id": "1:abc="},
                            "tool_call_id": "c1",
                        },
                    },
                    {
                        "sequence": 2,
                        "kind": "tool_result",
                        "payload": {
                            "tool_name": "t_query_zeek_logs",
                            "result": [{"source": {"ip": "10.20.0.50"}}],
                            "tool_call_id": "c1",
                        },
                    },
                ],
            )
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="false_positive",
                confidence=0.8,
                rationale="r",
                report={"verdict": "false_positive"},
            )
            return inv.id

    return asyncio.run(_go())


def _pivot_step(body: dict[str, Any]) -> dict[str, Any]:
    return next(s for s in body["timeline"] if s.get("tool") == "t_query_zeek_logs")


def test_the_detail_sends_the_rows_and_the_hunt_link(
    client: TestClient, settings_kratos: Settings
) -> None:
    step = _pivot_step(client.get(f"/api/v1/investigations/{_seed_pivot(client)}").json())
    assert step["rows"] == [{"id": None, "fields": {"source.ip": "10.20.0.50"}}]
    assert step["rowsSeen"] == 1
    host = str(settings_kratos.so_host).rstrip("/")
    assert step["huntUrl"] == f"{host}/#/hunt?q=network.community_id%3A%221%3Aabc%3D%22"


def test_the_demo_sends_the_rows_and_no_hunt_link(client: TestClient) -> None:
    inv_id = _seed_pivot(client)
    with patch("soc_ai.api.webui.routes_investigations.is_demo", return_value=True):
        step = _pivot_step(client.get(f"/api/v1/investigations/{inv_id}").json())
    assert step["rows"] is not None
    assert step["huntUrl"] is None
