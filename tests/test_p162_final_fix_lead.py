"""A lead counts the verdict that the outcome of its hunt counts.

The lead page said that a finding had no verdict, and the hunt page counted
that verdict (final repair of the visual dogfood).
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import datetime
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store import leads as leads_store
from soc_ai.store.models import Hunt, Investigation, Lead

from tests.test_hunt_findings_investigated import _finding


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    fake_es = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


_FINDING = _finding(1, hosts=["192.0.2.1"], detail="Host 192.0.2.1.")

# The status, the verdict, and the person who set the verdict.
_Row = tuple[str, str | None, str | None]


async def _hunting_lead(maker: Any, rows: list[_Row], *, linked: int) -> tuple[int, str, list[str]]:
    """A lead in 'hunting' whose hunt has one threat finding with the investigations ``rows``."""
    async with maker() as db:
        lead = Lead(
            status="open",
            entities_json=[["host", "192.0.2.1"]],
            kinds_json=["alert"],
            weight_at_formation=1.5,
            shadow=False,
        )
        db.add(lead)
        await db.commit()
        await db.refresh(lead)
        lead_id = int(lead.id)
        hunt = await hunt_svc.create(
            db, objective="hunt", started_by="auto-hunt", kind="lead", lead_id=lead_id
        )
        hunt_id = str(hunt.id)
    ids: list[str] = []
    for minute, (status, verdict, person) in enumerate(rows):
        async with maker() as db:
            inv = await inv_svc.create(
                db,
                alert_es_id="tel-doc-00000001",
                started_by="system:hunt",
                kind="hunt",
                hunt_id=hunt_id,
                finding_ordinal=0,
            )
            if status != "running":
                report = {"resolution": {"resolved_via": "manual", "resolved_by": person}}
                await inv_svc.finalize(
                    db,
                    inv.id,
                    status=status,
                    verdict=verdict,
                    confidence=0.8,
                    report=report if person else None,
                )
            row = await db.get(Investigation, inv.id)
            assert row is not None
            row.created_at = datetime(2026, 12, 20, 10, minute)
            row.subject_json = {"type": "hunt", "hunt_id": hunt_id, "finding_ordinal": 0}
            await db.commit()
            ids.append(str(inv.id))
    async with maker() as db:
        await hunt_svc.finalize(
            db,
            hunt_id,
            status="complete",
            report={"findings": [_FINDING]},
            finding_plan={
                "0": hunt_svc.plan_entry("ended", investigation_id=ids[linked], origin="opened")
            },
        )
        await leads_store.mark_hunting(db, lead_id, hunt_id=hunt_id)
    return lead_id, hunt_id, ids


async def _settle(maker: Any, hunt_id: str) -> str:
    async with maker() as db:
        row = await db.get(Hunt, hunt_id)
        assert row is not None
        return await leads_store.settle_after_hunt(db, row)


@pytest.mark.parametrize(
    ("rows", "linked", "stands", "verdict", "outcome"),
    [
        pytest.param(
            [("error", "false_positive", "analyst1")],
            0,
            0,
            "false_positive",
            "no_threat_confirmed",
            id="an analyst set the verdict on the failed investigation",
        ),
        pytest.param(
            [("complete", "true_positive", None), ("error", None, None)],
            1,
            0,
            "true_positive",
            "threats_confirmed",
            id="the newer investigation failed and the earlier verdict stands",
        ),
    ],
)
def test_the_lead_counts_the_verdict_that_the_hunt_outcome_counts(
    client: TestClient,
    rows: list[_Row],
    linked: int,
    stands: int,
    verdict: str,
    outcome: str,
) -> None:
    maker = client.app.state.db_sessionmaker
    lead_id, hunt_id, ids = asyncio.run(_hunting_lead(maker, rows, linked=linked))

    before = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert client.get(f"/api/v1/hunts/{hunt_id}").json()["outcome"] == outcome
    assert before["hold_sentence"] is None

    assert asyncio.run(_settle(maker, hunt_id)) == "closed"
    after = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert after["status"] == "promoted"
    assert after["investigation_id"] == ids[stands]

    async def recorded() -> dict[str, Any]:
        async with maker() as db:
            lead = await db.get(Lead, lead_id)
            assert lead is not None
            return leads_store.decisions_of(lead)[-1]["verdicts"][0]

    assert asyncio.run(recorded()) == {
        "ordinal": 0,
        "investigation_id": ids[stands],
        "verdict": verdict,
        "confidence": 0.8,
    }


@pytest.mark.parametrize(
    ("rows", "sentence"),
    [
        pytest.param(
            [("error", None, None)],
            "1 of 1 threat findings has no verdict.",
            id="failed with no verdict",
        ),
        pytest.param(
            [("complete", "true_positive", None), ("running", None, None)],
            "1 of 1 threat findings has no verdict.",
            id="a newer one works",
        ),
        # The verdict that a model left on a failed investigation closes no lead.
        # The outcome of the hunt counts it, so the lead names it.
        pytest.param(
            [("error", "false_positive", None)],
            "1 of 1 threat findings has the verdict of a failed investigation. "
            "An analyst must confirm it.",
            id="a verdict of soc-ai on a failed one",
        ),
    ],
)
def test_control_a_verdict_that_settles_nothing_holds_the_lead(
    client: TestClient, rows: list[_Row], sentence: str
) -> None:
    maker = client.app.state.db_sessionmaker
    lead_id, hunt_id, _ids = asyncio.run(_hunting_lead(maker, rows, linked=len(rows) - 1))
    assert asyncio.run(_settle(maker, hunt_id)) == "waits"
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["status"] == "hunting"
    assert detail["hold_sentence"] == sentence
