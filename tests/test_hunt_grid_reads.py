"""The hunt page names an incomplete read of the grid (panel 1.6.2, F4).

A search that skipped a cluster counted as a full answer of a hunt, and the
page stated the result with no limit. The investigation page has the same line
(``tests/test_investigation_grid_reads.py``). The data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.hunt_recorder import HuntRecorder
from soc_ai.config import Settings
from soc_ai.run_meter import note_partial_read, start_search_meter

from tests import test_hunt_degraded_run as degraded

_PART = "1 of 2 clusters did not answer in full (sensor-b skipped)"
_DOWN = {
    "error": True,
    "type": "ConnectionTimeout",
    "reason": "grid_unavailable",
    "message": "The Security Onion grid did not answer this query.",
}
_REPORT = {"findings": [], "narrative": "No threat observed.", "confidence": 0.8}
_TAIL = "The answer of the hunt rests on an incomplete read."


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from degraded.client.__wrapped__(settings_kratos)  # type: ignore[attr-defined]


def _note(
    client: TestClient,
    *,
    partial: bool = False,
    result: Any = None,
    report: dict[str, Any] | None = None,
    finish: bool = True,
) -> str | None:
    """``gridNote`` of a hunt that the recorder of the product wrote."""

    async def go() -> str:
        maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
        recorder = HuntRecorder(maker, objective="Beacons", started_by="t", kind="chat")
        hunt_id = await recorder.start()
        assert hunt_id
        recorder.attach_search_meter(start_search_meter())
        if partial:
            note_partial_read(_PART)
        call = {"tool_name": "t_query_events_oql", "tool_call_id": "c1", "args": {}}
        answer = {"total": 1, "hits": [{"a": 1}]} if result is None else result
        await recorder.record("tool_call", 1, call)
        await recorder.record("tool_result", 2, {**call, "result": answer})
        if finish:
            await recorder.record("hunt_report", 3, report or _REPORT)
            await recorder.finish("complete")
        else:
            await recorder._flush()
        return hunt_id

    note: str | None = client.get(f"/api/v1/hunts/{asyncio.run(go())}").json()["gridNote"]
    return note


def test_a_skipped_cluster_shows_on_the_hunt_page(client: TestClient) -> None:
    assert _note(client, partial=True) == f"The grid answered in part: {_PART}. {_TAIL}"


def test_a_failed_read_shows_on_the_hunt_page(client: TestClient) -> None:
    assert _note(client, result=_DOWN) == f"1 read of the grid failed. {_TAIL}"


def test_a_whole_read_gives_no_note(client: TestClient) -> None:
    """NEGATIVE CONTROL. A query that the grid rejected is the fault of the query."""
    assert _note(client) is None
    rejected = {"error": True, "type": "GridQueryRejectedError", "message": "parse error"}
    assert _note(client, result=rejected) is None


def test_a_degraded_hunt_shows_the_note_too(client: TestClient) -> None:
    """The degraded mark speaks of the reasoning trace of the model, and never of the grid."""
    marked = {**_REPORT, "degraded": {"reason": "no_reasoning_trace"}}
    assert _note(client, partial=True, result=_DOWN, report=marked) == (
        f"1 read of the grid failed. The grid answered in part: {_PART}. {_TAIL}"
    )
    # NEGATIVE CONTROL: the mark alone is no incomplete read.
    assert _note(client, report=marked) is None


def test_a_running_hunt_has_no_note(client: TestClient) -> None:
    """NEGATIVE CONTROL: a hunt that runs has no answer yet."""
    assert _note(client, result=_DOWN, finish=False) is None
