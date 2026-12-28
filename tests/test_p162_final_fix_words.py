"""The texts of the final repair of the visual dogfood, as an analyst reads them."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.agent.orchestrator import _hint_for
from soc_ai.api.webui import routes_actions, routes_hunts
from soc_ai.api.webui._timeline import _HELD_CHECK_WORDS
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import leads as leads_store
from soc_ai.store.config_overrides import WHITELIST
from soc_ai.tools import tuning_heuristic
from soc_ai.webui import timeline_labels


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


def test_the_refusal_of_a_lead_closed_on_a_clean_hunt_claims_no_result() -> None:
    """An older release also closed a lead on a hunt that now reads "No answer"."""
    lead = SimpleNamespace(
        id=7,
        status="dismissed",
        dismissed_reason=leads_store.HUNT_CLEAN_REASON,
        dismissed_by=leads_store.AUTO_HUNT_ACTOR,
        dismissed_at=datetime(2026, 11, 1, 9, 0),
        decisions_json=[],
        investigation_id=None,
    )
    assert routes_hunts._lead_close_sentence(lead) == (
        "soc-ai closed lead 7 on 2026-11-01, after its hunt."
    )


def test_the_cause_of_a_failed_investigation_names_no_run_and_no_internals() -> None:
    partial = _hint_for(RuntimeError("partial search results: 1 of 3 shards failed"))
    retries = _hint_for(RuntimeError("Exceeded maximum output retries (3)"))
    assert partial is not None
    assert retries is not None
    assert "so the investigation stopped. soc-ai does not decide on a partial view" in partial
    for hint in (partial, retries):
        assert "run" not in hint.split()
        for word in ("retry_causes", "TriageReport", "this run"):
            assert word not in hint
    # The remedies of the operator stay.
    assert "Check the shard health in Elasticsearch" in partial
    assert "gateway route" in retries


def test_the_reasons_of_detection_tuning_name_the_verdict_and_the_analyst() -> None:
    calls = [
        {"alert_count": 300, "fp": 1, "tp": 0, "nmi": 0, "override_fp": 3},
        {"alert_count": 5, "fp": 0, "tp": 0, "nmi": 0, "override_fp": 2},
        {"alert_count": 50, "fp": 4, "tp": 0, "nmi": 1, "override_fp": 2},
        {"alert_count": 1531, "fp": 8, "tp": 0, "nmi": 0, "override_fp": 3},
        {"alert_count": 1531, "fp": 8, "tp": 0, "nmi": 0, "override_fp": 3, "is_burst": True},
    ]
    for call in calls:
        reason = tuning_heuristic.assess(**call)[2]
        assert f"an analyst changed {call['override_fp']} verdicts to false positive" in reason
        assert "FP-override" not in reason
        assert "AI trend" not in reason


def test_an_escalate_of_one_alert_says_that_it_acknowledges_the_alert() -> None:
    assert routes_actions._escalate_scope_sentence(0) == (
        "Open one Security Onion case for this alert. "
        "Security Onion marks the alert escalated and acknowledged."
    )
    done = {"case_id": "case-1", "alert_linked": True, "marked_escalated": True}
    assert routes_actions._escalate_outcome(done) == (
        True,
        "soc-ai opened the case case-1. The alert is attached to it and marked escalated and "
        "acknowledged.",
    )
    # NEGATIVE CONTROL: Security Onion did not mark the alert.
    lost = routes_actions._escalate_outcome({**done, "marked_escalated": False})[1]
    assert "acknowledged" not in lost


def test_the_check_names_the_connection_and_soc_ai_is_the_actor() -> None:
    assert _HELD_CHECK_WORDS["session_verdict_conflict"] == (
        "The connection check held the verdict at needs more info."
    )
    assert timeline_labels._t_retask({}) == "soc-ai started another check to close an evidence gap"


def test_the_setting_helps_name_a_value_and_an_investigation() -> None:
    helps = {spec.key: spec.help for spec in WHITELIST}
    for key in ("profile_estate_rare_hosts", "profile_estate_common_share"):
        assert "member" not in helps[key]
        assert "A new value that" in helps[key]
    retry = helps["auto_triage_retry_limit"]
    assert "soc-ai investigates the alert again once each 6 hours." in retry
    assert "runs again" not in retry
    assert "pipeline fallback" not in retry


def test_the_timeline_of_a_stopped_hunt_says_hunt_stopped(client: TestClient) -> None:
    maker = client.app.state.db_sessionmaker

    async def seed() -> str:
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective="hunt for beacons", started_by="admin")
            hunt_id = str(hunt.id)
            await hunt_svc.add_event(db, hunt_id, "error", {"message": "The gateway went away."})
            await db.commit()
            await hunt_svc.finalize(db, hunt_id, status="error")
        return hunt_id

    steps = client.get(f"/api/v1/hunts/{asyncio.run(seed())}").json()["timeline"]
    assert [(s["title"], s["detail"]) for s in steps if s["title"].startswith("Hunt ")] == [
        ("Hunt stopped", "The gateway went away.")
    ]
