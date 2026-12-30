"""The citation counts on a row of the Investigations list (panel 1.6.2, M7).

The list stated the confidence of a verdict and no word on the citations that
are not in the evidence. The row counts them with the reader of the page and of
the Alerts row, so the three never differ.

The data is synthetic: placeholder ids and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc

from tests.test_finding_rerun import _app_client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _app_client(settings_kratos)


def _seed(
    client: TestClient,
    alert: str,
    *,
    resolved: int = 0,
    missing: int = 0,
    report: dict[str, Any] | None = None,
) -> str:
    checked = [f"alert.field_{i}" for i in range(resolved + missing)]

    async def go() -> str:
        async with client.app.state.db_sessionmaker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=alert, started_by="casey", rule_name=f"ET TEST {alert}"
            )
            await inv_svc.finalize(
                db,
                inv.id,
                status="complete",
                verdict="true_positive",
                confidence=0.9,
                report={"verdict": "true_positive", "citations": checked, **(report or {})},
            )
            if checked:
                found = [{"citation": c, "resolved": i < resolved} for i, c in enumerate(checked)]
                await inv_svc.append_next_events(
                    db,
                    inv.id,
                    [{"kind": "citation_validation", "payload": {"per_citation": found}}],
                )
            return str(inv.id)

    return asyncio.run(go())


def _rows(client: TestClient) -> dict[str, dict[str, Any]]:
    res = client.get("/api/v1/investigations", params={"range": "all"})
    assert res.status_code == 200, res.text
    return {r["id"]: r for r in res.json()["rows"]}


def test_each_row_sends_the_citation_counts_of_its_verdict(client: TestClient) -> None:
    some = _seed(client, "alert-some", resolved=8, missing=5)
    every = _seed(client, "alert-every", resolved=3)
    none = _seed(client, "alert-none")
    rows = _rows(client)
    assert rows[some]["citations"] == {"resolved": 8, "total": 13}
    assert rows[every]["citations"] == {"resolved": 3, "total": 3}
    # NEGATIVE CONTROL: the check judged no citation of this one.
    assert rows[none]["citations"] is None


def test_the_row_and_the_page_state_the_same_counts(client: TestClient) -> None:
    run_id = _seed(client, "alert-a", resolved=3, missing=2)
    page = client.get(f"/api/v1/investigations/{run_id}").json()["citations"]
    checked = [c["resolved"] for c in page if c["resolved"] is not None]
    assert _rows(client)[run_id]["citations"] == {"resolved": sum(checked), "total": len(checked)}


def test_a_manual_override_sends_no_counts(client: TestClient) -> None:
    """The page hides its note after an override, so the row does the same."""
    override = {"resolution": {"resolved_via": "manual", "resolved_by": "tester"}}
    run_id = _seed(client, "alert-a", resolved=1, missing=1, report=override)
    assert _rows(client)[run_id]["citations"] is None


def test_a_failed_read_of_the_citations_keeps_the_list(client: TestClient) -> None:
    run_id = _seed(client, "alert-a", resolved=1, missing=1)
    with patch.object(inv_svc, "citation_events", AsyncMock(side_effect=RuntimeError("no read"))):
        assert _rows(client)[run_id]["citations"] is None
    assert _rows(client)[run_id]["citations"] == {"resolved": 1, "total": 2}
