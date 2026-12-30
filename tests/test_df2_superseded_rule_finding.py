"""The finding of a hunt keeps the verdict of a person over a later failed investigation (X-03)."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_entity import _finding_verdicts
from soc_ai.store import hunts as hunt_svc
from soc_ai.store.models import Investigation

from tests.test_df2_superseded_rule_pages import _do, client  # noqa: F401 - the fixture

_PERSON = {"resolution": {"resolved_via": "manual", "resolved_by": "analyst1"}}


@pytest.mark.parametrize(
    ("older_status", "report", "current"),
    [
        ("error", _PERSON, "older"),
        ("complete", _PERSON, "older"),
        # NEGATIVE CONTROL (HHC-20): a failed one that kept the verdict of its
        # report replaces an earlier verdict of the model.
        ("complete", {}, "newer"),
    ],
    ids=["failed, person", "complete, person", "complete, model"],
)
def test_a_finding_keeps_the_verdict_of_a_person_over_a_later_failed_one(
    client: TestClient,  # noqa: F811
    older_status: str,
    report: dict[str, Any],
    current: str,
) -> None:
    at = datetime(2026, 12, 1, 8)
    common: dict[str, Any] = {
        "alert_es_id": "doc",
        "kind": "hunt",
        "started_by": "t",
        "hunt_id": "H1",
        "finding_ordinal": 0,
        "subject_json": {"type": "hunt", "hunt_id": "H1"},
    }

    async def work(db: Any) -> tuple[Any, str, str]:
        older = {"status": older_status, "verdict": "false_positive", "report": report}
        newer = {"status": "error", "verdict": "needs_more_info", "report": {}}
        db.add(Investigation(id="older", created_at=at, **older, **common))
        db.add(Investigation(id="newer", created_at=at + timedelta(hours=1), **newer, **common))
        await db.flush()
        group = ("H1", 0)
        stands = (await hunt_svc.standing_runs(db, {group}))[group].id
        linked = (await hunt_svc.linked_runs(db, ["newer"]))["newer"].id
        return (await _finding_verdicts(db, [group]))[group], stands, linked

    verdict = {"older": "false_positive", "newer": "needs_more_info"}[current]
    assert _do(client, work) == (verdict, current, current)
