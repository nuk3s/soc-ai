"""A hunt that confirms no threat and a hunt that could not confirm one (LE1).

Production, 2026-11-22: a closed lead read "0 confirmed · 1 not judged · of 1
threat finding" and, in the same row, "Hunt result: confirmed no threat". The
one threat finding of its hunt had the verdict needs more info.
``public_outcome`` counted that verdict as decided and gave
``no_threat_confirmed``. The code ``not_confirmed`` now holds such a hunt, and
``no_threat_confirmed`` means that each threat finding is a false positive.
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
from soc_ai.hunting import outcome as hunt_outcome
from soc_ai.hunting.outcome import FindingVerdicts
from soc_ai.main import create_app
from soc_ai.notify import HUNT_OUTCOME_TONE
from soc_ai.store import hunts as hunt_svc
from soc_ai.store.models import Hunt, Investigation, Lead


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


def _threat(n: int) -> dict[str, Any]:
    return {
        "title": f"Download from a first-seen bucket {n}",
        "category": "threat",
        "detail": "The host downloaded 73 KB.",
        "hosts": ["10.20.30.5"],
        "citations": [f"doc-{n:04d}"],
    }


def _seed(client: TestClient, verdicts: list[str | None], *, threats: bool = True) -> int:
    """A lead and its complete lead hunt.

    One threat finding for each entry of ``verdicts``, each with its
    investigation. None is an investigation that ended in error with no
    verdict. ``threats=False`` seeds a hunt whose one finding is an
    observation, and no investigation.
    """

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            lead = Lead(
                status="hunting",
                entities_json=[["host", "10.20.30.5"]],
                kinds_json=["catalog_match"],
                shadow=False,
            )
            db.add(lead)
            await db.commit()
            hunt = await hunt_svc.create(
                db,
                objective=f"[lead {lead.id}] look at this lead",
                started_by="admin",
                kind="lead",
                starter="lead",
                lead_id=lead.id,
            )
            findings: list[dict[str, Any]] = (
                [_threat(i) for i in range(len(verdicts))]
                if threats
                else [{"title": "Two DNS lookups", "category": "observation", "detail": "x"}]
            )
            plan: dict[str, Any] = {}
            for i, verdict in enumerate(verdicts if threats else []):
                run_id = f"01RUN{lead.id:03d}{i:02d}"
                db.add(
                    Investigation(
                        id=run_id,
                        alert_es_id=f"doc-{i:04d}",
                        kind="hunt",
                        hunt_id=hunt.id,
                        finding_ordinal=i,
                        status="complete" if verdict else "error",
                        verdict=verdict,
                    )
                )
                plan[str(i)] = hunt_svc.plan_entry(
                    hunt_svc.LINK_ENDED, investigation_id=run_id, origin=hunt_svc.ORIGIN_OPENED
                )
            narrative = "The hunt verdict is suspicious but unconfirmed."
            await hunt_svc.finalize(
                db,
                hunt.id,
                status=hunt_svc.STATUS_INVESTIGATING if plan else "complete",
                narrative=narrative,
                report={"findings": findings, "narrative": narrative},
                finding_plan=plan or None,
            )
            if plan:
                await hunt_svc.complete_investigating(db, hunt.id)
            row = await db.get(Hunt, hunt.id)
            assert row is not None
            row.created_at = (datetime.now(UTC) - timedelta(hours=2)).replace(tzinfo=None)
            lead.hunt_id = hunt.id
            await db.commit()
            return int(lead.id)

    return asyncio.run(go())


def _row(client: TestClient, lead_id: int) -> dict[str, Any]:
    rows = client.get("/api/v1/leads?status=all").json()
    return next(r for r in rows if r["id"] == lead_id)


@pytest.mark.parametrize(
    ("verdicts", "outcome", "label"),
    [
        (
            ["needs_more_info"],
            "not_confirmed",
            "Did not confirm a threat · 1 finding needs more info",
        ),
        (["inconclusive"], "not_confirmed", "Did not confirm a threat · 1 finding needs more info"),
        # The class: a failed run beside a false positive leaves a threat
        # finding open too.
        (
            ["false_positive", None],
            "not_confirmed",
            "Did not confirm a threat · 1 false positive · 1 finding needs more info",
        ),
        # Negative control: each threat finding is a false positive.
        (["false_positive", "false_positive"], "no_threat_confirmed", "No threat confirmed"),
        # Negative control: one true positive is a confirmed threat.
        (
            ["true_positive", "needs_more_info"],
            "threats_confirmed",
            "1 confirmed · 1 needs more info · of 2 threat findings",
        ),
    ],
)
def test_every_hunt_surface_reads_one_outcome_from_the_verdicts(
    client: TestClient, verdicts: list[str | None], outcome: str, label: str
) -> None:
    lead_id = _seed(client, verdicts)
    row = _row(client, lead_id)
    hunt_id = row["hunt_id"]
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    listed = next(h for h in client.get("/api/v1/hunts").json() if h["id"] == hunt_id)
    page = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert (detail["outcome"], detail["outcome_label"]) == (outcome, label)
    assert (listed["outcome"], listed["outcome_label"]) == (outcome, label)
    # The lead row and the lead page send the same code and the same words.
    assert (row["hunt_outcome"], row["hunt_outcome_label"]) == (outcome, label)
    assert (page["hunts"][0]["outcome"], page["hunts"][0]["outcome_label"]) == (outcome, label)
    # A hunt that did not confirm a threat found none on the record either.
    assert row["hunt_threat_count"] == (1 if outcome == "threats_confirmed" else 0)
    bell = next(
        n for n in client.get("/api/v1/notifications").json() if n["id"] == f"hunt-done:{hunt_id}"
    )
    assert bell["outcome"] == outcome
    assert bell["tone"] == HUNT_OUTCOME_TONE[outcome]


def test_a_hunt_with_no_threat_finding_still_found_no_threat(client: TestClient) -> None:
    """Negative control: a hunt with no threat finding has no verdict to read."""
    lead_id = _seed(client, [], threats=False)
    row = _row(client, lead_id)
    assert row["hunt_outcome"] == "clean"
    detail = client.get(f"/api/v1/hunts/{row['hunt_id']}").json()
    assert (detail["outcome"], detail["outcome_label"]) == ("no_threat", "No threat found")


def test_the_bell_states_the_count_and_waits_on_the_analyst(client: TestClient) -> None:
    from soc_ai.api.webui.routes_meta import (
        _TIER_CLOSURE,
        _TIER_DECISION,
        _TIER_THREAT,
        NotificationOut,
        _urgency_tier,
    )

    lead_id = _seed(client, ["needs_more_info"])
    hunt_id = _row(client, lead_id)["hunt_id"]
    bell = next(
        n for n in client.get("/api/v1/notifications").json() if n["id"] == f"hunt-done:{hunt_id}"
    )
    assert bell["title"].startswith(
        "Hunt finished: did not confirm a threat · 1 finding needs more info. "
    )
    assert bell["tone"] == "warn"
    stale = datetime.now(UTC) - timedelta(days=1)

    def tier(outcome: str) -> int:
        row = NotificationOut(id=f"hunt-done:{outcome}", tone="warn", title="t", when="now")
        row.outcome = outcome
        return _urgency_tier(row, stale_before=stale)

    assert tier("not_confirmed") == _TIER_DECISION
    # Negative controls: a confirmed threat leads, and a refuted hunt is a closure.
    assert tier("threats_confirmed") == _TIER_THREAT
    assert tier("no_threat_confirmed") == _TIER_CLOSURE


def test_the_one_code_set_names_the_new_code() -> None:
    assert "not_confirmed" in hunt_outcome.OUTCOMES
    assert hunt_outcome.OUTCOME_LABEL["not_confirmed"] == "Did not confirm a threat"
    assert "not_confirmed" in hunt_outcome.OPEN_THREAT_OUTCOMES
    assert "no_threat_confirmed" not in hunt_outcome.OPEN_THREAT_OUTCOMES
    for key in hunt_outcome.OUTCOMES:
        assert key in HUNT_OUTCOME_TONE
    # A caller that sends the older code over an open finding never prints a
    # clean label.
    open_one = FindingVerdicts(total=1, investigated=1, decided=1, threat_findings=1)
    assert hunt_outcome.outcome_label("no_threat_confirmed", open_one) == (
        "Did not confirm a threat · 1 finding needs more info"
    )
    assert hunt_outcome.outcome_label("not_confirmed") == "Did not confirm a threat"
    two = FindingVerdicts(total=2, investigated=2, decided=2, threat_findings=2)
    assert hunt_outcome.outcome_label("not_confirmed", two) == (
        "Did not confirm a threat · 2 findings need more info"
    )
    assert "not judged" not in hunt_outcome.threat_count_sentence(two)
