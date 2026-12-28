"""The finding card of the hunt page after a failed Re-run (HHC-20).

The hunt page kept the outcome of the earlier verdict beside a finding with no
verdict. The card and the outcome now read the same investigation.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation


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


def _write(client: TestClient, work: Callable[[Any], Awaitable[Any]]) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:
            out = await work(db)
            await db.commit()
            return out

    return asyncio.run(go())


def _ago(hours: float) -> datetime:
    return (datetime.now(UTC) - timedelta(hours=hours)).replace(tzinfo=None)


# ── HHC-20: the finding card after a failed Re-run ──────────────────────────


def _seed_hunt(client: TestClient) -> str:
    async def work(db: Any) -> str:
        row = await hunt_svc.create(db, objective="Hunt the lead", started_by="t")
        finding = {
            "title": "Suspect activity",
            "detail": "5 events.",
            "severity": "medium",
            "category": "threat",
            "hosts": ["10.20.50.41"],
        }
        await hunt_svc.finalize(
            db,
            row.id,
            status="complete",
            report={"findings": [finding], "narrative": "Suspect activity."},
            finding_plan={"0": {"state": hunt_svc.LINK_QUEUED}},
        )
        return str(row.id)

    return str(_write(client, work))


def _investigate(
    client: TestClient,
    hunt_id: str,
    *,
    hours: float,
    status: str = "complete",
    verdict: str | None = None,
    link: str | None = None,
    link_on: str | None = None,
    origin: str = "manual",
    **fields: Any,
) -> str:
    """One investigation of the first finding of the hunt, and the link that names it."""

    async def work(db: Any) -> str:
        inv = await inv_svc.create(db, alert_es_id=f"ev-{hours}", started_by="t")
        await inv_svc.finalize(db, inv.id, status=status, verdict=verdict, confidence=0.4)
        row = await db.get(Investigation, inv.id)
        assert row is not None
        values = {
            "kind": "hunt",
            "hunt_id": hunt_id,
            "finding_ordinal": 0,
            "subject_json": {"type": "hunt", "hunt_id": hunt_id, "finding_ordinal": 0},
            "created_at": _ago(hours),
            **fields,
        }
        for name, value in values.items():
            setattr(row, name, value)
        if link is not None:
            await hunt_svc.set_finding_link(
                db, link_on or hunt_id, 0, link, investigation_id=inv.id, origin=origin
            )
        return str(inv.id)

    return str(_write(client, work))


def _page(client: TestClient, hunt_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    hunt = client.get(f"/api/v1/hunts/{hunt_id}").json()
    return hunt, hunt["findings"][0]


_VERDICTS = [
    ("needs_more_info", "not_confirmed"),
    ("false_positive", "no_threat_confirmed"),
    ("true_positive", "threats_confirmed"),
]


@pytest.mark.parametrize("status", ["error", "cancelled", "interrupted"])
@pytest.mark.parametrize(("verdict", "outcome"), _VERDICTS)
def test_a_failed_rerun_keeps_the_verdict_of_the_finding_and_the_outcome(
    client: TestClient, status: str, verdict: str, outcome: str
) -> None:
    hunt_id = _seed_hunt(client)
    older = _investigate(client, hunt_id, hours=3, verdict=verdict, link="ended")
    hunt, before = _page(client, hunt_id)
    assert (hunt["outcome"], before["verdict"]) == (outcome, verdict)
    newer = _investigate(client, hunt_id, hours=1, status=status, link="investigating")
    hunt, finding = _page(client, hunt_id)
    assert hunt["outcome"] == outcome
    assert (finding["investigationId"], finding["verdict"]) == (older, verdict)
    assert finding["investigation"]["id"] == older
    assert (finding["investigationStatus"], finding["confidence"]) == ("complete", 0.4)
    # The page can still say that the newest investigation gave no verdict.
    assert (before["failedInvestigationId"], finding["failedInvestigationId"]) == (None, newer)


def test_a_failed_rerun_keeps_the_person_who_set_the_verdict(client: TestClient) -> None:
    hunt_id = _seed_hunt(client)
    resolution = {
        "resolved_by": "analyst",
        "resolved_via": "manual",
        "resolved_at": "2026-12-20T10:00:00+00:00",
    }
    _investigate(
        client,
        hunt_id,
        hours=3,
        verdict="false_positive",
        link="ended",
        report={"resolution": resolution},
    )
    _investigate(client, hunt_id, hours=1, status="error", link="investigating")
    assert _page(client, hunt_id)[1]["verdictBy"] == "analyst"


@pytest.mark.parametrize(
    ("fields", "state"),
    [
        ({"status": "running"}, "running"),
        ({"verdict": "needs_more_info", "is_fallback": True}, "failed"),
    ],
    ids=["in progress", "pipeline error"],
)
def test_a_newer_investigation_that_replaces_the_older_one_stays_on_the_card(
    client: TestClient, fields: dict[str, Any], state: str
) -> None:
    # NEGATIVE CONTROL: Needs you lets both replace the older investigation.
    hunt_id = _seed_hunt(client)
    _investigate(client, hunt_id, hours=3, verdict="true_positive", link="ended")
    newer = _investigate(client, hunt_id, hours=1, link="investigating", **fields)
    hunt, finding = _page(client, hunt_id)
    # The outcome counts no verdict either.
    assert hunt["outcome"] == "threat_found"
    assert (finding["investigationId"], finding["investigationStatus"]) == (newer, state)
    assert finding["failedInvestigationId"] is None


def test_a_finding_whose_every_investigation_failed_reads_failed(client: TestClient) -> None:
    # NEGATIVE CONTROL: no earlier investigation stands.
    hunt_id = _seed_hunt(client)
    _investigate(client, hunt_id, hours=3, status="error", link="investigating")
    newer = _investigate(client, hunt_id, hours=1, status="error", link="investigating")
    hunt, finding = _page(client, hunt_id)
    assert hunt["outcome"] == "threat_found"
    assert (finding["investigationId"], finding["investigationStatus"]) == (newer, "failed")
    assert (finding["verdict"], finding["failedInvestigationId"]) == (None, None)


def test_a_reused_investigation_that_failed_again_keeps_its_verdict(client: TestClient) -> None:
    # The link names an investigation of another hunt. The outcome reads the
    # one that stands for the finding of that hunt, and the card reads it too.
    other = _seed_hunt(client)
    hunt_id = _seed_hunt(client)
    older = _investigate(client, other, hours=3, verdict="false_positive")
    newer = _investigate(
        client,
        other,
        hours=1,
        status="error",
        link="investigating",
        link_on=hunt_id,
        origin="reused",
    )
    hunt, finding = _page(client, hunt_id)
    assert hunt["outcome"] == "no_threat_confirmed"
    assert (finding["investigationId"], finding["verdict"]) == (older, "false_positive")
    assert finding["failedInvestigationId"] == newer
    assert (finding["investigationSubject"], finding["investigationOrigin"]) == (None, "reused")


# ── A newer investigation that failed and holds a verdict ───────────────────


def _by_analyst(client: TestClient, inv_id: str, verdict: str) -> None:
    async def work(db: Any) -> None:
        await inv_svc.resolve(
            db,
            inv_id,
            verdict=verdict,
            confidence=1.0,
            rationale=None,
            recommended_actions=None,
            resolved_by="analyst1",
            resolved_via="manual",
        )

    _write(client, work)


@pytest.mark.parametrize("status", ["error", "cancelled", "interrupted"])
@pytest.mark.parametrize(
    "by", ["analyst1", None], ids=["set by an analyst", "kept from the report"]
)
@pytest.mark.parametrize(("verdict", "outcome"), _VERDICTS)
def test_a_failed_investigation_with_a_verdict_answers_for_the_finding(
    client: TestClient, status: str, by: str | None, verdict: str, outcome: str
) -> None:
    # Review 2: the card said "ended with no verdict" over a newer
    # investigation whose verdict an analyst had set.
    hunt_id = _seed_hunt(client)
    older_verdict = "false_positive" if verdict != "false_positive" else "true_positive"
    _investigate(client, hunt_id, hours=3, verdict=older_verdict, link="ended")
    newer = _investigate(
        client,
        hunt_id,
        hours=1,
        status=status,
        verdict=None if by else verdict,
        link="investigating",
    )
    if by:
        _by_analyst(client, newer, verdict)
    hunt, finding = _page(client, hunt_id)
    assert hunt["outcome"] == outcome
    assert (finding["investigationId"], finding["verdict"]) == (newer, verdict)
    # The verdict line of the card and the brief ask for this status.
    assert finding["investigationStatus"] == "complete"
    assert (finding["verdictBy"], finding["failedInvestigationId"]) == (by, None)
    # The block keeps the end of the investigation, for the draft control.
    assert finding["investigation"]["status"] == status


def test_the_newest_investigation_with_a_verdict_stands_after_two_failures(
    client: TestClient,
) -> None:
    hunt_id = _seed_hunt(client)
    _investigate(client, hunt_id, hours=5, verdict="needs_more_info", link="ended")
    middle = _investigate(client, hunt_id, hours=3, status="error", link="investigating")
    _by_analyst(client, middle, "true_positive")
    newest = _investigate(client, hunt_id, hours=1, status="error", link="investigating")
    hunt, finding = _page(client, hunt_id)
    assert hunt["outcome"] == "threats_confirmed"
    assert (finding["investigationId"], finding["verdict"]) == (middle, "true_positive")
    assert (finding["verdictBy"], finding["failedInvestigationId"]) == ("analyst1", newest)


def test_a_failed_pipeline_error_holds_no_verdict(client: TestClient) -> None:
    # NEGATIVE CONTROL: the placeholder verdict of a pipeline error is none.
    hunt_id = _seed_hunt(client)
    older = _investigate(client, hunt_id, hours=3, verdict="true_positive", link="ended")
    newer = _investigate(
        client,
        hunt_id,
        hours=1,
        status="error",
        verdict="needs_more_info",
        link="investigating",
        is_fallback=True,
    )
    hunt, finding = _page(client, hunt_id)
    assert hunt["outcome"] == "threats_confirmed"
    assert (finding["investigationId"], finding["failedInvestigationId"]) == (older, newer)


def test_the_lead_of_a_failed_investigation_does_not_close_on_its_verdict(
    client: TestClient,
) -> None:
    # NEGATIVE CONTROL: a lead closes on a complete investigation or on the verdict of a person.
    from soc_ai.store import leads as leads_store
    from soc_ai.store.models import Hunt

    hunt_id = _seed_hunt(client)
    _investigate(client, hunt_id, hours=1, status="error", verdict="false_positive", link="ended")

    async def work(db: Any) -> Any:
        hunt = await db.get(Hunt, hunt_id)
        return await leads_store._subject_runs(db, hunt, hunt_svc.finding_links(hunt))

    run = _write(client, work)[0]
    # The outcome of the hunt counts this verdict, so the lead names it. It closes nothing.
    assert (run["verdict"], run["settles"]) == ("false_positive", False)


# ── The origin of the investigation on the card ─────────────────────────────


@pytest.mark.parametrize(
    ("started_by", "origin"), [("system:hunt", "opened"), ("analyst1", "manual")]
)
def test_a_failed_rerun_keeps_the_origin_of_the_investigation_on_the_card(
    client: TestClient, started_by: str, origin: str
) -> None:
    hunt_id = _seed_hunt(client)
    older = _investigate(
        client,
        hunt_id,
        hours=3,
        verdict="needs_more_info",
        link="ended",
        origin=origin,
        started_by=started_by,
    )
    before = _page(client, hunt_id)[1]
    _investigate(client, hunt_id, hours=1, status="error", link="investigating", origin="manual")
    after = _page(client, hunt_id)[1]
    assert (before["investigationId"], before["investigationOrigin"]) == (older, origin)
    assert (after["investigationId"], after["investigationOrigin"]) == (older, origin)
