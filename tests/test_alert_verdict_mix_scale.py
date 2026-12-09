"""The verdict mix of the Alerts list holds at a large window (skeptic round 4, backend-r1).

The mix moved each alert to its standing run with one IN list over every
investigated alert of the window. Above 32766 alerts the read failed with
"too many SQL variables", so GET /api/v1/alerts answered 500. The read also
loaded the full row, report JSON included, of every investigated alert on
each poll. The mix now finds the standing run in SQL and loads a full row
only for the worst run of each rule.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from sqlalchemy import event, insert

_RULE = "ET SCAN Example Sweep"
_LEAD = "Lead 7: the same sweep"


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


def _ago(hours: float) -> datetime:
    return (datetime.now(UTC) - timedelta(hours=hours)).replace(tzinfo=None)


def _row(run_id: str, alert: str, verdict: str, hours: float, rule: str = _RULE) -> dict[str, Any]:
    return {
        "id": run_id,
        "alert_es_id": alert,
        "rule_name": rule,
        "status": "complete",
        "verdict": verdict,
        "confidence": 0.9,
        "is_fallback": False,
        "started_by": "anonymous",
        "report": {"verdict": verdict, "pad": "x" * 200},
        "created_at": _ago(hours),
        "finished_at": _ago(hours),
        "event_at": _ago(hours),
    }


def _seed(client: TestClient, rows: list[dict[str, Any]]) -> None:
    from soc_ai.store.models import Investigation

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            for at in range(0, len(rows), 5000):
                await db.execute(insert(Investigation), rows[at : at + 5000])
            await db.commit()

    asyncio.run(go())


def _mix(
    client: TestClient,
) -> tuple[dict[str, dict[str, int]], dict[str, Any], list[tuple[str, int]]]:
    """The mix of the rule over 30 days, and each statement with its count of bound values."""
    from soc_ai.api.webui.routes_alerts import _verdict_mix

    seen: list[tuple[str, int]] = []

    def record(
        _conn: Any, _cursor: Any, statement: str, params: Any, _ctx: Any, many: bool
    ) -> None:
        count = 0 if many or params is None else len(params)
        seen.append((statement, count))

    engine = client.app.state.db_engine.sync_engine
    event.listen(engine, "before_cursor_execute", record)

    async def go() -> tuple[dict[str, dict[str, int]], dict[str, Any]]:
        async with client.app.state.db_sessionmaker() as db:
            return await _verdict_mix(db, [_RULE], _ago(24 * 30))

    try:
        counts, worst = asyncio.run(go())
    finally:
        event.remove(engine, "before_cursor_execute", record)
    return counts, worst, seen


def test_the_mix_reads_a_window_of_more_alerts_than_the_store_binds(client: TestClient) -> None:
    n = 33_000
    _seed(client, [_row(f"run-{i}", f"es-{i}", "false_positive", 1 + i / 10_000) for i in range(n)])
    counts, worst, seen = _mix(client)
    assert counts == {_RULE: {"false_positive": n}}
    assert worst[_RULE].verdict == "false_positive"
    assert max(bound for _, bound in seen) < 1000


def test_the_mix_loads_a_full_row_only_for_the_worst_run_of_each_rule(client: TestClient) -> None:
    _seed(client, [_row(f"run-{i}", f"es-{i}", "false_positive", 2 + i) for i in range(50)])
    _, _, seen = _mix(client)
    full = [s for s, _ in seen if "report" in s.split("FROM", 1)[0]]
    assert len(full) == 1, full


def test_a_newer_run_of_another_rule_name_still_moves_the_alert(client: TestClient) -> None:
    """NEGATIVE CONTROL: the move to the standing run of the alert holds."""
    _seed(
        client,
        [
            _row("run-old", "es-1", "true_positive", 10),
            _row("run-lead", "es-1", "false_positive", 2, rule=_LEAD),
            _row("run-other", "es-2", "benign_true_positive", 5),
        ],
    )
    counts, worst, _ = _mix(client)
    assert counts == {_RULE: {"false_positive": 1, "benign_true_positive": 1}}
    # The false positive of the lead outranks the benign true positive.
    assert worst[_RULE].id == "run-lead"
