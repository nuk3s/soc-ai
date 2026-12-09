"""The lead list carries the result of the hunt (production review 2026-11-12).

Seven of eight open leads on production waited after a hunt that found no
threat. The lead row stated the outcome on the pill and nothing of what the
hunt said or could not check, so the analyst opened each lead to learn it. The
lead page had both facts. GET /leads now sends them on each row:
``hunt_answer`` and ``hunt_not_checked``.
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
from soc_ai.store import hunts as hunt_svc
from soc_ai.store.models import Hunt, Lead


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


def _seed_lead(client: TestClient, *, status: str = "hunting") -> int:
    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            lead = Lead(
                status=status,
                entities_json=[["host", "10.1.2.3"]],
                kinds_json=["catalog_match"],
                shadow=False,
            )
            db.add(lead)
            await db.commit()
            return int(lead.id)

    return asyncio.run(go())


def _seed_hunt(
    client: TestClient,
    lead_id: int,
    *,
    findings: list[dict[str, Any]],
    narrative: str,
    status: str = "complete",
    hours_ago: float = 2,
    attach: bool = True,
    assessment: str | None = None,
) -> str:
    """One lead hunt. ``attach`` names it on the lead, as a hunt start does."""
    report: dict[str, Any] = {"findings": findings, "narrative": narrative}
    if assessment is not None:
        report["assessment"] = assessment

    async def go() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(
                db,
                objective=f"[lead {lead_id}] look at this lead",
                started_by="admin",
                kind="lead",
                starter="lead",
                lead_id=lead_id,
            )
            if status != "running":
                await hunt_svc.finalize(
                    db,
                    hunt.id,
                    status=status,
                    narrative=narrative,
                    report=report,
                )
            row = await db.get(Hunt, hunt.id)
            assert row is not None
            # Relative to now. A fixed date leaves every window in time.
            row.created_at = (datetime.now(UTC) - timedelta(hours=hours_ago)).replace(tzinfo=None)
            if attach:
                lead = await db.get(Lead, lead_id)
                assert lead is not None
                lead.hunt_id = hunt.id
            await db.commit()
            return hunt.id

    return asyncio.run(go())


_THREAT = {"title": "HTTP service runs id as root", "category": "threat", "detail": "x"}
_GAP = {
    "title": "Container telemetry",
    "category": "visibility_gap",
    "detail": "The host has no agent. The hunt read the network flows alone.",
}
_NOTE = {"title": "Attribute writes", "category": "observation", "detail": "Two 4662 writes."}


def _row(client: TestClient, lead_id: int, status: str = "all") -> dict[str, Any]:
    rows = client.get(f"/api/v1/leads?status={status}").json()
    return next(r for r in rows if r["id"] == lead_id)


def test_the_lead_row_carries_the_answer_and_the_gaps_of_its_hunt(client: TestClient) -> None:
    lead_id = _seed_lead(client)
    _seed_hunt(
        client,
        lead_id,
        findings=[_NOTE, _GAP],
        narrative="No malicious indication on the host. The flows are DNS lookups.",
    )
    row = _row(client, lead_id)
    assert row["hunt_answer"] == "No malicious indication on the host."
    assert row["hunt_not_checked"] == ["Container telemetry. The host has no agent."]
    # The row and the lead page state one hunt in the same words.
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["hunts"][0]["answer"] == row["hunt_answer"]
    assert detail["hunts"][0]["not_checked"] == row["hunt_not_checked"]
    assert detail["hunt_answer"] == row["hunt_answer"]
    assert detail["hunt_not_checked"] == row["hunt_not_checked"]


def test_the_row_states_the_hunt_the_lead_names_and_no_earlier_one(client: TestClient) -> None:
    """The lead points at its newest hunt. The pill counts the earlier ones."""
    lead_id = _seed_lead(client)
    _seed_hunt(
        client,
        lead_id,
        findings=[_THREAT],
        narrative="The HTTP service ran id as root.",
        hours_ago=72,
        attach=False,
    )
    _seed_hunt(client, lead_id, findings=[], narrative="No threat is present. Nothing ran.")
    row = _row(client, lead_id)
    assert row["hunt_answer"] == "No threat is present."
    assert row["hunt_not_checked"] == []
    assert row["hunt_count"] == 2 and row["hunt_threat_count"] == 1


@pytest.mark.parametrize("status", ["error", "cancelled", "interrupted"])
def test_a_hunt_that_could_not_run_states_no_answer(client: TestClient, status: str) -> None:
    """NEGATIVE CONTROL. A stopped hunt answered nothing.

    Its narrative is a part of a report, and its gap findings are not what a
    whole hunt could not check. The row must not print either as a result.
    """
    lead_id = _seed_lead(client)
    _seed_hunt(
        client,
        lead_id,
        findings=[_GAP],
        narrative="No malicious indication so far.",
        status=status,
    )
    row = _row(client, lead_id)
    assert row["hunt_outcome"] == "failed"
    assert row["hunt_answer"] == ""
    assert row["hunt_not_checked"] == []


def test_a_running_hunt_and_a_lead_with_no_hunt_state_no_answer(client: TestClient) -> None:
    """NEGATIVE CONTROL. No finished hunt, no answer."""
    running = _seed_lead(client)
    _seed_hunt(client, running, findings=[], narrative="", status="running")
    no_hunt = _seed_lead(client, status="open")
    for lead_id in (running, no_hunt):
        row = _row(client, lead_id)
        assert row["hunt_answer"] == ""
        assert row["hunt_not_checked"] == []
    assert _row(client, no_hunt)["hunt_count"] == 0


def _seed_judged_hunt(client: TestClient, lead_id: int, verdict: str) -> str:
    """A lead hunt whose one threat finding has an investigation with ``verdict``."""
    from soc_ai.store.models import Investigation

    async def go() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(
                db,
                objective=f"[lead {lead_id}] look at this lead",
                started_by="admin",
                kind="lead",
                starter="lead",
                lead_id=lead_id,
            )
            run_id = f"01RUN{verdict.upper()[:8]}"
            db.add(
                Investigation(
                    id=run_id,
                    alert_es_id="doc-judged-1",
                    kind="hunt",
                    hunt_id=hunt.id,
                    finding_ordinal=0,
                    status="complete",
                    verdict=verdict,
                )
            )
            threat = {**_THREAT, "hosts": ["10.1.2.3"]}
            await hunt_svc.finalize(
                db,
                hunt.id,
                status=hunt_svc.STATUS_INVESTIGATING,
                narrative="The hunt found one threat.",
                report={"findings": [threat], "narrative": "The hunt found one threat."},
                finding_plan={
                    "0": hunt_svc.plan_entry(
                        hunt_svc.LINK_ENDED,
                        investigation_id=run_id,
                        origin=hunt_svc.ORIGIN_OPENED,
                    )
                },
            )
            await hunt_svc.complete_investigating(db, hunt.id)
            lead = await db.get(Lead, lead_id)
            assert lead is not None
            lead.hunt_id = hunt.id
            await db.commit()
            return hunt.id

    return asyncio.run(go())


@pytest.mark.parametrize(
    ("verdict", "outcome", "threats"),
    [("false_positive", "no_threat_confirmed", 0), ("true_positive", "threats_confirmed", 1)],
)
def test_the_row_the_page_and_the_record_read_one_outcome_after_the_verdicts(
    client: TestClient, verdict: str, outcome: str, threats: int
) -> None:
    """Dogfood 2026-11-17, shot b05: the card read "found a threat" beside
    "No threat confirmed". The investigation of the finding decides. The
    second case is the negative control: a confirmed threat stays a threat."""
    lead_id = _seed_lead(client)
    _seed_judged_hunt(client, lead_id, verdict)
    row = _row(client, lead_id)
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert (row["hunt_outcome"], row["hunt_threat_count"]) == (outcome, threats)
    assert (detail["hunt_outcome"], detail["hunt_threat_count"]) == (outcome, threats)
    assert detail["hunts"][0]["outcome"] == outcome


# The first sentence of range hunt O4 (owner decision 2026-11-23).
_CANNOT_DETERMINE = (
    "I cannot determine whether 10.20.30.5 is malicious, because the network capture plane "
    "carries no external traffic in the week. This hunt found no threat activity."
)


def test_the_lead_reads_no_answer_for_a_hunt_that_cannot_determine(client: TestClient) -> None:
    """The row read "Hunted · No threat found" over this hunt, and the hunt
    page read "No answer". The row, the page and the record read one code."""
    lead_id = _seed_lead(client)
    _seed_hunt(client, lead_id, findings=[_NOTE, _GAP], narrative=_CANNOT_DETERMINE)
    row = _row(client, lead_id)
    assert (row["hunt_outcome"], row["hunt_outcome_label"]) == ("no_answer", "No answer")
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["hunt_outcome"] == "no_answer"
    assert detail["hunts"][0]["outcome"] == "no_answer"
    assert detail["hunts"][0]["outcome_label"] == "No answer"
    # A gap-only lead hunt sent "gap", and the row read "No threat found,
    # visibility gap" beside a hunt page that read "No answer".
    gap_only = _seed_lead(client)
    _seed_hunt(client, gap_only, findings=[_GAP], narrative="The host has no agent.")
    assert (
        _row(client, gap_only)["hunt_outcome"],
        _row(client, gap_only)["hunt_outcome_label"],
    ) == (
        "no_answer",
        "No answer",
    )


def test_an_answer_a_threat_and_a_failed_query_keep_their_lead_codes(client: TestClient) -> None:
    """NEGATIVE CONTROL. Only a hunt that gave no answer changes its code."""
    answered = _seed_lead(client)
    _seed_hunt(
        client,
        answered,
        findings=[_NOTE, _GAP],
        narrative="No malicious indication. I cannot determine whether SMB was used.",
    )
    threat = _seed_lead(client)
    _seed_hunt(client, threat, findings=[_THREAT], narrative=_CANNOT_DETERMINE)
    failed = _seed_lead(client)
    run_failure = {"title": "net-rare-served-port: could not run", "category": "visibility_gap"}
    _seed_hunt(client, failed, findings=[_GAP, run_failure], narrative=_CANNOT_DETERMINE)
    assert _row(client, answered)["hunt_outcome"] == "clean"
    assert _row(client, threat)["hunt_outcome"] == "threats"
    # A failed query returns the lead to open, and the loop hunts it once more.
    assert _row(client, failed)["hunt_outcome"] == "failed"


def test_the_lead_reads_suspicious_for_a_hunt_that_states_a_suspicion(
    client: TestClient,
) -> None:
    """The row, the lead page and the hunt page read one code (design 2026-11-24)."""
    lead_id = _seed_lead(client)
    hunt_id = _seed_hunt(
        client,
        lead_id,
        findings=[_NOTE, _GAP],
        narrative="Suspicious. Two 4662 writes from an account that its profile does not hold.",
        assessment="suspicious",
    )
    row = _row(client, lead_id)
    assert (row["hunt_outcome"], row["hunt_outcome_label"]) == ("suspicious", "Suspicious")
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["hunt_outcome"] == "suspicious"
    assert (detail["hunts"][0]["outcome"], detail["hunts"][0]["outcome_label"]) == (
        "suspicious",
        "Suspicious",
    )
    assert client.get(f"/api/v1/hunts/{hunt_id}").json()["outcome"] == "suspicious"
    # A gap-only hunt that states a suspicion reads the same.
    gap_only = _seed_lead(client)
    _seed_hunt(client, gap_only, findings=[_GAP], narrative="Suspicious.", assessment="suspicious")
    assert _row(client, gap_only)["hunt_outcome"] == "suspicious"
    # NEGATIVE CONTROLS: a threat finding and a failed query keep their lead codes.
    threat = _seed_lead(client)
    _seed_hunt(client, threat, findings=[_THREAT], narrative="x", assessment="suspicious")
    assert _row(client, threat)["hunt_outcome"] == "threats"
    failed = _seed_lead(client)
    run_failure = {"title": "net-rare-served-port: could not run", "category": "visibility_gap"}
    _seed_hunt(
        client, failed, findings=[_NOTE, run_failure], narrative="x", assessment="suspicious"
    )
    assert _row(client, failed)["hunt_outcome"] == "failed"
    # The field no malicious indication with an answer keeps the code clean.
    answered = _seed_lead(client)
    _seed_hunt(
        client,
        answered,
        findings=[_NOTE],
        narrative="No malicious indication.",
        assessment="no_malicious_indication",
    )
    assert _row(client, answered)["hunt_outcome"] == "clean"


def test_two_gaps_with_one_sentence_read_once() -> None:
    """Review 2026-12-05, hunt-20: the Lead 20 row printed one gap twice."""
    from soc_ai.api.webui.routes_hunts import _gap_sentences

    gap = {
        "category": "visibility_gap",
        "title": "No process telemetry on host-a",
        "detail": "The grid ships no endpoint events for host-a.",
    }
    other = {**gap, "title": "No DNS logs on host-a"}
    hunt = Hunt(id="H-GAPS", objective="x", report={"findings": [gap, dict(gap), other]})
    assert _gap_sentences(hunt) == [
        "No process telemetry on host-a. The grid ships no endpoint events for host-a.",
        "No DNS logs on host-a. The grid ships no endpoint events for host-a.",
    ]
