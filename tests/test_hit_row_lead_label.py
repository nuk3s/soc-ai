"""The hit row states the end state of its lead in the words of the lead list (LE2).

Study 2026-11-22, D6: the hit row read "The lead that held this hit was
dismissed." for a lead that the list called "Closed. The lead hunt found no
threat.", and "was promoted" for a lead that soc-ai closed on the verdicts of
its hunt. GET /hunts/hits now sends ``lead_label``, and the card prints it.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_hunts import closed_on_verdicts_label, lead_end_label
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import leads as leads_store
from soc_ai.store.models import EntityObservation, Hunt, Lead

from tests.test_analytics_api import _seed_three_hits
from tests.test_hunt_not_confirmed import _seed as _seed_judged_lead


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


def _lead(status: str, *, reason: str | None = None, decisions: Any = None) -> Any:
    return SimpleNamespace(
        status=status, dismissed_reason=reason, decisions_json=decisions or [], dismissed_at=None
    )


def test_each_end_state_reads_the_words_of_the_lead_list() -> None:
    assert lead_end_label(_lead("dismissed", reason="hunt_clean")) == (
        "Closed. The lead hunt found no threat."
    )
    assert lead_end_label(_lead("dismissed", reason="campaign_closed")) == (
        "Closed. An analyst closed the campaign."
    )
    assert lead_end_label(_lead("dismissed", reason="benign_repeat")) == "Dismissed by an analyst."
    by_verdicts = [
        {
            "action": "promoted",
            "by": leads_store.SYSTEM_HUNT_ACTOR,
            "reason": leads_store.PROMOTED_FINDING_REASON,
        }
    ]
    label = "Did not confirm a threat · 1 finding needs more info"
    assert lead_end_label(_lead("promoted", decisions=by_verdicts), label) == (
        "Closed. The lead hunt did not confirm a threat · 1 finding needs more info."
    )
    assert lead_end_label(_lead("promoted", decisions=by_verdicts), "No threat confirmed") == (
        "Closed. The lead hunt confirmed no threat."
    )
    by_analyst = [{"action": "promoted", "by": "alice"}]
    assert lead_end_label(_lead("promoted", decisions=by_analyst)) == (
        "Closed. An investigation closed the lead."
    )
    # No end state names the word the console never defines.
    for status, reason, decisions in (
        ("promoted", None, by_verdicts),
        ("promoted", None, by_analyst),
        ("dismissed", "hunt_clean", None),
        ("dismissed", "known_change", None),
    ):
        words = lead_end_label(_lead(status, reason=reason, decisions=decisions), label) or ""
        assert "promoted" not in words.lower() and words
    # Negative control: an open lead has no end state, and the card keeps its
    # own sentence.
    for status in ("open", "hunting", "fleet_condition"):
        assert lead_end_label(_lead(status)) is None
    # A close on verdicts with no label states the rule.
    assert closed_on_verdicts_label(None).startswith("Closed. Every threat finding")


def test_the_hit_row_carries_the_end_state_of_its_lead(client: TestClient) -> None:
    ids = _seed_three_hits(client)
    judged = _seed_judged_lead(client, ["needs_more_info"])

    async def attach() -> tuple[int, int]:
        async with client.app.state.db_sessionmaker() as db:
            clean = Lead(
                status="dismissed",
                entities_json=[["host", "10.1.2.3"]],
                kinds_json=[],
                dismissed_reason=leads_store.HUNT_CLEAN_REASON,
                dismissed_by=leads_store.AUTO_HUNT_ACTOR,
            )
            open_lead = Lead(status="hunting", entities_json=[["host", "10.1.2.4"]], kinds_json=[])
            db.add_all([clean, open_lead])
            await db.commit()
            # The settle rule closes the judged lead on the verdict of its hunt.
            lead = await db.get(Lead, judged)
            assert lead is not None
            hunt = await db.get(Hunt, lead.hunt_id)
            assert hunt is not None
            await leads_store.settle_after_hunt(db, hunt)
            for hit, lead_id in (
                (ids["live"], clean.id),
                (ids["unread"], judged),
                (ids["read"], open_lead.id),
            ):
                row = await db.get(EntityObservation, hit)
                assert row is not None
                row.lead_id = lead_id
            await db.commit()
            return int(clean.id), int(open_lead.id)

    asyncio.run(attach())
    by_id = {h["id"]: h for h in client.get("/api/v1/hunts/hits").json()["hits"]}
    assert by_id[ids["live"]]["lead_label"] == "Closed. The lead hunt found no threat."
    assert by_id[ids["unread"]]["lead_status"] == "promoted"
    assert by_id[ids["unread"]]["lead_label"] == (
        "Closed. The lead hunt did not confirm a threat · 1 finding needs more info."
    )
    # Negative control: an open lead sends no end state.
    assert by_id[ids["read"]]["lead_label"] is None
    assert by_id[ids["read"]]["lead_status"] == "hunting"


def test_a_lead_closed_on_a_hunt_with_no_answer(client: TestClient) -> None:
    """An earlier build closed a lead on a hunt that now reads "No answer"
    (owner decision 2026-11-23). The lead stays closed, and its end state
    names the result of its hunt."""
    from soc_ai.api.webui.routes_hunts import lead_end_labels
    from soc_ai.store import hunts as hunt_svc

    closed_no_answer = _lead("dismissed", reason="hunt_clean")
    assert lead_end_label(closed_no_answer, "No answer") == "Closed. The lead hunt gave no answer."
    # Negative controls: a clean hunt and no label keep the clean close.
    assert lead_end_label(closed_no_answer, "No threat found") == (
        "Closed. The lead hunt found no threat."
    )
    assert lead_end_label(closed_no_answer) == "Closed. The lead hunt found no threat."
    assert lead_end_label(_lead("dismissed", reason="benign_repeat"), "No answer") == (
        "Dismissed by an analyst."
    )

    async def seed() -> dict[int, str | None]:
        async with client.app.state.db_sessionmaker() as db:
            leads = []
            for narrative in (
                "I cannot determine whether 10.20.30.5 is malicious. The grid holds no flows.",
                "No malicious indication. I cannot determine whether SMB was used.",
            ):
                hunt = await hunt_svc.create(
                    db, objective="[lead 1] look", started_by="auto-hunt", kind="lead"
                )
                observation = {"title": "DNS lookups", "category": "observation"}
                await hunt_svc.finalize(
                    db,
                    hunt.id,
                    status="complete",
                    narrative=narrative,
                    report={"findings": [observation], "narrative": narrative},
                )
                lead = Lead(
                    status="dismissed",
                    entities_json=[["host", "10.20.30.5"]],
                    kinds_json=[],
                    hunt_id=hunt.id,
                    dismissed_reason=leads_store.HUNT_CLEAN_REASON,
                    dismissed_by=leads_store.AUTO_HUNT_ACTOR,
                )
                db.add(lead)
                await db.commit()
                leads.append(lead)
            labels = await lead_end_labels(db, leads)
            return {i: labels[lead.id] for i, lead in enumerate(leads)}

    labels = asyncio.run(seed())
    assert labels == {
        0: "Closed. The lead hunt gave no answer.",
        1: "Closed. The lead hunt found no threat.",
    }
