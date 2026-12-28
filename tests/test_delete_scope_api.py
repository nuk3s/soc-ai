"""GET /investigations/{id}/delete-scope: what the confirm of a delete names (F6).

A delete left the alert "Untriaged", and the confirm named neither the
verdict, nor the person who set it, nor the case. The answer reads the store
only. After an override the actions of the investigation change, so the case
of an earlier escalate shows on no card: the receipt and the ledger still
hold it.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import AlertEscalation, Investigation

from tests.test_campaign_facts import seed_run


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


def _do(client: TestClient, work: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:
            return await work(db)

    return asyncio.run(go())


def _scope(client: TestClient, run_id: str) -> Any:
    res = client.get(f"/api/v1/investigations/{run_id}/delete-scope")
    assert res.status_code == 200, res.text
    return res.json()


async def _resolve(db: Any, run_id: str, verdict: str, by: str) -> None:
    await inv_svc.resolve(
        db,
        run_id,
        verdict=verdict,
        confidence=1.0,
        rationale=None,
        recommended_actions=[],
        resolved_by=by,
        resolved_via="manual",
    )


def test_a_verdict_of_soc_ai_names_no_person_and_no_case(client: TestClient) -> None:
    run_id = _do(client, lambda db: seed_run(db, "alert-0001"))
    assert _scope(client, run_id) == {"verdict": "true_positive", "setBy": None, "cases": []}


def test_an_override_names_the_person_and_keeps_the_case_of_the_earlier_escalate(
    client: TestClient,
) -> None:
    async def work(db: Any) -> str:
        run_id = await seed_run(db, "alert-0001")
        await inv_svc.append_next_events(
            db,
            run_id,
            [
                {
                    "kind": "action_executed",
                    "payload": {
                        "tool_name": "escalate_to_case",
                        "success": True,
                        "by": "admin",
                        "case_id": "case-1",
                    },
                },
                # A failed press opened no case.
                {
                    "kind": "action_executed",
                    "payload": {
                        "tool_name": "escalate_to_case",
                        "success": False,
                        "by": "admin",
                        "case_id": "case-9",
                    },
                },
            ],
        )
        await _resolve(db, run_id, "false_positive", "analyst-2")
        return run_id

    assert _scope(client, _do(client, work)) == {
        "verdict": "false_positive",
        "setBy": "analyst-2",
        "cases": ["case-1"],
    }


def test_a_case_of_a_group_escalate_comes_from_the_ledger_one_time(client: TestClient) -> None:
    async def work(db: Any) -> str:
        run_id = await seed_run(
            db,
            "alert-0001",
            events=[
                {
                    "kind": "action_executed",
                    "payload": {
                        "tool_name": "escalate_to_case",
                        "success": True,
                        "case_id": "case-1",
                    },
                }
            ],
        )
        db.add(AlertEscalation(alert_id="alert-0001", case_id="case-1", escalated_by="admin"))
        # NEGATIVE CONTROL: the case of another alert.
        db.add(AlertEscalation(alert_id="alert-0002", case_id="case-2", escalated_by="admin"))
        await db.commit()
        return run_id

    run_id = _do(client, work)
    assert _scope(client, run_id)["cases"] == ["case-1"]


def test_an_investigation_with_a_pipeline_error_states_no_verdict(client: TestClient) -> None:
    async def work(db: Any) -> str:
        run_id = await seed_run(db, "alert-0001", verdict="needs_more_info")
        row = await db.get(Investigation, run_id)
        row.is_fallback = True
        await db.commit()
        return run_id

    assert _scope(client, _do(client, work))["verdict"] is None


def test_an_unknown_investigation_answers_404(client: TestClient) -> None:
    res = client.get("/api/v1/investigations/01JNOSUCHRUN000000000000AA/delete-scope")
    assert res.status_code == 404
