"""The investigation page names the reads of the grid that failed (panel 1.6.2, F4).

A grid that stalled during an investigation showed green ticks on the steps
that failed and "1 to 5 minutes" for nine minutes. The panel of the host
vanished, or it said that the host had no other alerts.
"""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui._timeline import _build_timeline
from soc_ai.config import Settings
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation, InvestigationEvent

from tests import test_investigation_backend_truth as truth

_DOWN = {
    "error": True,
    "type": "ConnectionTimeout",
    "reason": "grid_unavailable",
    "message": "The Security Onion grid did not answer this query.",
}
_ID = "01GRIDREADS000000000000000"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from truth.client.__wrapped__(settings_kratos)  # type: ignore[attr-defined]


def _page(
    client: TestClient,
    *,
    gaps: dict[str, str],
    status: str = "running",
    report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    events: list[tuple[str, dict[str, Any]]] = [
        (
            "enriched_alert_context",
            {"alert": {"id": "doc-1", "source_ip": "192.0.2.20"}, "prefetch_gaps": gaps},
        ),
        ("tool_call", {"tool_name": "t_query_zeek_logs", "tool_call_id": "c", "args": {}}),
        (
            "tool_result",
            {"tool_name": "t_query_zeek_logs", "tool_call_id": "c", "result": _DOWN},
        ),
    ]
    verdict = report["verdict"] if report else None
    truth._seed(
        client,
        [
            Investigation(
                id=_ID,
                alert_es_id="doc-1",
                started_by="t",
                status=status,
                verdict=verdict,
                report=report,
                created_at=utcnow(),
            )
        ],
        [
            InvestigationEvent(investigation_id=_ID, sequence=i, kind=kind, payload=payload)
            for i, (kind, payload) in enumerate(events)
        ],
    )
    resp = client.get(f"/api/v1/investigations/{_ID}")
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def test_a_running_investigation_counts_its_failed_reads(client: TestClient) -> None:
    body = _page(client, gaps={"network.community_id": "ConnectionTimeout"})
    assert body["gridReadsFailed"] == 2
    # investigation_run_timeout_s is 900 by default.
    assert body["runLimitMinutes"] == 15
    # No verdict stands yet, so no sentence speaks of one.
    assert body["gridNote"] is None
    assert body["hostContextGap"] is False


@pytest.mark.parametrize("cause", ["ConnectionTimeout", "incomplete_read"])
def test_the_page_says_that_the_alerts_of_the_host_are_not_all_there(
    client: TestClient, cause: str
) -> None:
    report = {"verdict": "needs_more_info", "confidence": 0.4, "summary": "s"}
    body = _page(client, gaps={"host.alerts": cause}, status="complete", report=report)
    assert body["hostContextGap"] is True
    assert body["gridNote"].endswith("The verdict rests on an incomplete read.")


def test_a_failed_step_carries_the_mark_of_the_server() -> None:
    """The title of a follow-up check never says that it failed."""

    def ev(seq: int, kind: str, payload: dict[str, Any]) -> Any:
        return SimpleNamespace(kind=kind, sequence=seq, payload=payload)

    def check(seq: int, result: Any) -> list[Any]:
        tool = {"tool_name": "t_query_events_oql", "question": "Which hosts did it reach?"}
        return [
            ev(seq, "targeted_dispatch", tool),
            ev(seq + 1, "targeted_tool_result", {**tool, "result": result}),
        ]

    def call(seq: int, result: Any) -> list[Any]:
        tool = {"tool_name": "t_query_zeek_logs", "tool_call_id": f"c{seq}", "args": {}}
        return [ev(seq, "tool_call", tool), ev(seq + 1, "tool_result", {**tool, "result": result})]

    good = {"total": 1, "hits": [{"a": 1}]}
    events = [
        *check(0, "targeted dispatch error: ConnectionTimeout: Connection timed out"),
        *check(2, _DOWN),
        *check(4, good),
        *call(6, {"error": True, "message": "could not parse the filter"}),
        *call(8, good),
        # The answer of this check is still open.
        ev(10, "targeted_dispatch", {"tool_name": "t_query_events_oql"}),
    ]
    failed = {step.id: step.failed for step in _build_timeline(events)[0]}
    assert failed == {"e0": True, "e2": True, "e4": None, "e6": True, "e8": None, "e10": None}
