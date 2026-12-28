"""The marks of an alert row: the citation counts and the lead (panel 1.6.2, M7).

The drawer stated that a verdict rests on citations that are not in the
evidence and that a lead holds the alert. The row stated neither, and an
analyst acknowledges from the row. The row reads both with the readers of the
drawer, so the two never differ.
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
from soc_ai.store.models import EntityObservation, Investigation, InvestigationEvent, Lead
from soc_ai.webui.alerts_query import AlertGroup, GroupPage

_RULE = "ET MALWARE Cobalt Strike Beacon Observed"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        TestClient(create_app()) as c,
    ):
        yield c


def _add(client: TestClient, *rows: Any) -> None:
    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            for row in rows:
                db.add(row)
                await db.flush()
            await db.commit()

    asyncio.run(go())


def _run(
    client: TestClient,
    run_id: str,
    *,
    verdict: str = "true_positive",
    hours_ago: float = 2,
    resolved: int = 0,
    missing: int = 0,
    unchecked: int = 0,
    report: dict[str, Any] | None = None,
) -> None:
    """A complete run with ``resolved`` + ``missing`` checked citations."""
    checked = [f"alert.field_{i}" for i in range(resolved + missing)]
    cited = [*checked, *(f"alert.later_{i}" for i in range(unchecked))]
    at = (datetime.now(UTC) - timedelta(hours=hours_ago)).replace(tzinfo=None)
    _add(
        client,
        Investigation(
            id=run_id,
            alert_es_id=f"es-{run_id}",
            rule_name=_RULE,
            status="complete",
            verdict=verdict,
            confidence=0.85,
            report={"verdict": verdict, "citations": cited, **(report or {})},
            started_by="scheduler",
            created_at=at,
            finished_at=at,
        ),
        InvestigationEvent(
            investigation_id=run_id,
            sequence=1,
            kind="citation_validation",
            payload={
                "per_citation": [
                    {"citation": c, "resolved": i < resolved} for i, c in enumerate(checked)
                ]
            },
        ),
    )


def _lead(client: TestClient, lead_id: int, run_id: str, *, key: str = "", **over: Any) -> None:
    fields: dict[str, Any] = {"status": "open", "shadow": False, **over}
    _add(
        client,
        Lead(id=lead_id, **fields),
        EntityObservation(
            entity_kind="host",
            entity_key=key or f"10.20.30.{lead_id}",
            kind="alert",
            spec_id="alert",
            fingerprint=f"es-{run_id}",
            lead_id=lead_id,
        ),
    )


def _row(client: TestClient) -> dict[str, Any]:
    page = GroupPage(
        [
            AlertGroup(
                rule_name=_RULE,
                count=3,
                severity="high",
                latest_ts=datetime.now(UTC).isoformat(),
                latest_id="es-latest",
                src_ip="10.20.30.5",
                dst_ip="198.51.100.7",
            )
        ],
        3,
    )
    with patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=page)):
        res = client.get("/api/v1/alerts", params={"range": "24h"})
    assert res.status_code == 200, res.text
    row: dict[str, Any] = res.json()["groups"][0]
    return row


def test_the_row_sends_the_citation_counts_of_the_verdict(client: TestClient) -> None:
    _run(client, "INV-A", verdict="false_positive", resolved=8, missing=5)
    row = _row(client)
    assert row["citations"] == {"resolved": 8, "total": 13}
    assert row["windowCitations"] == {"resolved": 8, "total": 13}


def test_the_window_verdict_has_counts_of_its_own(client: TestClient) -> None:
    _run(client, "INV-TP", hours_ago=5, resolved=1, missing=2)
    _run(client, "INV-FP", verdict="false_positive", hours_ago=1, resolved=4)
    row = _row(client)
    assert (row["windowInvId"], row["invId"]) == ("INV-TP", "INV-FP")
    assert row["windowCitations"] == {"resolved": 1, "total": 3}
    assert row["citations"] == {"resolved": 4, "total": 4}


def test_a_citation_that_the_check_did_not_judge_is_not_in_the_total(client: TestClient) -> None:
    _run(client, "INV-A", resolved=2, missing=1, unchecked=4)
    assert _row(client)["citations"] == {"resolved": 2, "total": 3}


def test_the_row_and_the_page_state_the_same_counts(client: TestClient) -> None:
    _run(client, "INV-A", resolved=3, missing=2, unchecked=1)
    page = client.get("/api/v1/investigations/INV-A").json()["citations"]
    checked = [c["resolved"] for c in page if c["resolved"] is not None]
    assert _row(client)["citations"] == {"resolved": sum(checked), "total": len(checked)}


@pytest.mark.parametrize(
    ("via", "expected"),
    [("manual", None), ("chat", {"resolved": 1, "total": 2})],
)
def test_an_override_sends_no_counts_and_a_chat_verdict_keeps_them(
    client: TestClient, via: str, expected: dict[str, int] | None
) -> None:
    """The page hides its note after a manual override only, so the row does the same."""
    _run(
        client,
        "INV-A",
        resolved=1,
        missing=1,
        report={"resolution": {"resolved_via": via, "resolved_by": "tester"}},
    )
    row = _row(client)
    assert (row["citations"], row["windowCitations"]) == (expected, expected)


@pytest.mark.parametrize("case", ["none checked", "pipeline error"])
def test_no_counts_without_a_checked_verdict(client: TestClient, case: str) -> None:
    if case == "none checked":
        _run(client, "INV-A", unchecked=3)
    else:
        _run(
            client,
            "INV-A",
            verdict="needs_more_info",
            missing=2,
            report={"resolution": {"provenance": "pipeline_fallback"}},
        )
        assert _row(client)["fallback"] is True
    assert _row(client)["citations"] is None


@pytest.mark.parametrize("verdict", ["true_positive", "needs_more_info"])
@pytest.mark.parametrize(
    "over", [{}, {"status": "hunting"}, {"shadow": True}], ids=["open", "hunting", "shadow"]
)
def test_an_open_lead_of_the_alert_is_on_the_row(
    client: TestClient, verdict: str, over: dict[str, Any]
) -> None:
    _run(client, "INV-A", verdict=verdict, resolved=1)
    _lead(client, 4, "INV-A", **over)
    row = _row(client)
    assert row["lead"] == row["windowLead"] == {"id": 4, "more": 0}


def test_the_row_names_the_newest_lead_once_and_counts_the_others(client: TestClient) -> None:
    _run(client, "INV-A", resolved=1)
    _lead(client, 4, "INV-A")
    _lead(client, 6, "INV-A")
    # The alert is an observation of each of its two hosts, on one lead.
    _add(
        client,
        EntityObservation(
            entity_kind="host",
            entity_key="10.20.30.99",
            kind="alert",
            spec_id="alert",
            fingerprint="es-INV-A",
            lead_id=6,
        ),
    )
    assert _row(client)["lead"] == {"id": 6, "more": 1}


def test_the_window_verdict_has_a_lead_of_its_own(client: TestClient) -> None:
    _run(client, "INV-TP", hours_ago=5)
    _run(client, "INV-FP", verdict="false_positive", hours_ago=1)
    _lead(client, 4, "INV-TP")
    row = _row(client)
    assert (row["lead"], row["windowLead"]) == (None, {"id": 4, "more": 0})


@pytest.mark.parametrize(
    "over",
    [
        {"status": "dismissed"},
        {"status": "promoted"},
        {"status": "fleet_condition"},
        {"archived_at": datetime(2026, 1, 1)},
    ],
    ids=["dismissed", "promoted", "fleet", "archived"],
)
def test_a_lead_that_is_not_open_is_not_on_the_row(
    client: TestClient, over: dict[str, Any]
) -> None:
    _run(client, "INV-A", resolved=1)
    _lead(client, 4, "INV-A", **over)
    assert _row(client)["lead"] is None


def test_a_lead_of_another_alert_is_not_on_the_row(client: TestClient) -> None:
    _run(client, "INV-A", resolved=1)
    _lead(client, 4, "INV-OTHER")
    assert _row(client)["lead"] is None


@pytest.mark.parametrize(
    ("reader", "lost", "kept"),
    [
        ("soc_ai.store.investigations.citation_events", "citations", "lead"),
        ("soc_ai.webui.related.leads_of_alerts", "lead", "citations"),
    ],
)
def test_a_read_that_fails_costs_its_mark_and_never_the_list(
    client: TestClient, reader: str, lost: str, kept: str
) -> None:
    _run(client, "INV-A", resolved=1, missing=1)
    _lead(client, 4, "INV-A")
    with patch(reader, AsyncMock(side_effect=RuntimeError("the store is gone"))):
        row = _row(client)
    assert row["invId"] == "INV-A"
    assert row[lost] is None
    assert row[kept] is not None
