"""The action that a person applied, on a row of the Investigations list (review 2 B6).

The list showed "True positive 0.90 Complete" on an investigation that a
person had escalated to a case. The row model had no field for an applied
action. ``handled`` now names the newest action: an escalate, an
acknowledge, a comment, or a dismissal that no undo ended.

The data is synthetic: placeholder ids, names and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc

from tests.test_finding_rerun import _app_client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _app_client(settings_kratos)


def _seed(client: TestClient, alert: str, events: list[dict[str, Any]]) -> str:
    async def go() -> str:
        async with client.app.state.db_sessionmaker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=alert, started_by="casey", rule_name=f"ET TEST {alert}"
            )
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict="true_positive", confidence=0.9, report={}
            )
            if events:
                await inv_svc.append_next_events(db, inv.id, events)
            return str(inv.id)

    return asyncio.run(go())


def _rows(client: TestClient) -> dict[str, dict[str, Any]]:
    res = client.get("/api/v1/investigations", params={"range": "all"})
    assert res.status_code == 200, res.text
    return {r["id"]: r for r in res.json()["rows"]}


def test_a_row_names_the_newest_action_that_a_person_applied(client: TestClient) -> None:
    escalated = _seed(
        client,
        "alert-esc",
        [
            {
                "kind": "action_executed",
                "payload": {
                    "index": 0,
                    "tool_name": "escalate_to_case",
                    "success": True,
                    "by": "r.patel",
                    "at": "2026-12-20T10:00:00+00:00",
                    "case_id": "case-1",
                },
            }
        ],
    )
    dismissed = _seed(
        client,
        "alert-dis",
        [
            {
                "kind": "action_dismissed",
                "payload": {"index": 0, "tool_name": "escalate_to_case", "by": "j.chen", "at": "x"},
            }
        ],
    )
    restored = _seed(
        client,
        "alert-res",
        [
            {"kind": "action_dismissed", "payload": {"index": 0, "by": "j.chen", "at": "x"}},
            {"kind": "action_restored", "payload": {"index": 0, "by": "j.chen", "at": "y"}},
        ],
    )
    failed = _seed(
        client,
        "alert-fail",
        [
            {
                "kind": "action_executed",
                "payload": {"index": 0, "tool_name": "escalate_to_case", "success": False},
            }
        ],
    )
    untouched = _seed(client, "alert-none", [])
    rows = _rows(client)
    assert rows[escalated]["handled"]["action"] == "escalated"
    assert rows[escalated]["handled"]["caseId"] == "case-1"
    assert rows[escalated]["handled"]["at"] == "2026-12-20T10:00:00+00:00"
    assert rows[dismissed]["handled"]["action"] == "dismissed"
    # The row names the person who pressed (owner question of review 2 B6).
    assert rows[escalated]["handled"]["by"] == "r.patel"
    assert rows[dismissed]["handled"]["by"] == "j.chen"
    # NEGATIVE CONTROLS: an undone dismissal, a failed write and no action
    # name no action.
    assert rows[restored]["handled"] is None
    assert rows[failed]["handled"] is None
    assert rows[untouched]["handled"] is None
