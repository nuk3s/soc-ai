"""Each Alerts row states one reason in one whole sentence (decision P-08).

The server sends ``reasonShort`` and its
label for the investigation whose verdict the row shows. Needs you uses the same
function, so one investigation has one short reason. The data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_alerts
from soc_ai.store.models import Investigation
from soc_ai.webui.alerts_query import AlertGroup, GroupPage

from tests.test_alert_group_decision_fields import _RULE, _ago, client

__all__ = ["client"]

_LONG = (
    "The host sent one request with a chunked body to the management address of the "
    "appliance, and the answer of the appliance holds the output of a command."
)
_IDS = ["hmCBxqFkRt2vYw8uJ0sZ", "pQ7LdK3nVb9xEc5aTi1g"]


def _add(
    client: TestClient, run_id: str, *, rule: str = _RULE, hours: float = 1, **kw: Any
) -> None:
    verdict = kw.pop("verdict", "true_positive")
    report = {"verdict": verdict, "recommended_actions": [], **kw.pop("report", {})}

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            db.add(
                Investigation(
                    id=run_id,
                    alert_es_id=f"es-{run_id}",
                    rule_name=rule,
                    status="complete",
                    verdict=verdict,
                    confidence=0.8,
                    report=report,
                    started_by="scheduler",
                    created_at=_ago(hours),
                    finished_at=_ago(hours),
                    **kw,
                )
            )
            await db.commit()

    asyncio.run(go())


def _rows(client: TestClient, rules: Sequence[str] = (_RULE,)) -> list[dict[str, Any]]:
    groups = [
        AlertGroup(
            rule_name=rule,
            count=2,
            severity="medium",
            latest_ts=datetime.now(UTC).isoformat(),
            latest_id=f"es-latest-{rule}",
        )
        for rule in rules
    ]
    page = GroupPage(groups, 2 * len(groups))
    with patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=page)):
        res = client.get("/api/v1/alerts", params={"range": "24h"})
    assert res.status_code == 200, res.text
    return list(res.json()["groups"])


def _reason(row: dict[str, Any]) -> tuple[str | None, str | None]:
    return row["reasonShort"], row["reasonShortLabel"]


def test_a_short_first_sentence_is_the_reason(client: TestClient) -> None:
    _add(client, "INV-1", rationale="The request body holds a web shell. The host answered it.")
    assert _reason(_rows(client)[0]) == ("The request body holds a web shell.", "why")


def test_a_long_reason_stands_whole(client: TestClient) -> None:
    """It gave way to "The attack was attempted, and the verdict cites 2 records." """
    _add(
        client,
        "INV-1",
        rationale=f"{_LONG} The host is not patched.",
        report={"impact": "attempted", "citations": _IDS},
    )
    assert _reason(_rows(client)[0]) == (_LONG, "why")


def test_a_report_with_no_reason_states_the_activity(client: TestClient) -> None:
    ends = {"src_ip": "10.0.0.5", "dest_ip": "192.0.2.4"}
    _add(client, "INV-1", report={"impact": "attempted", "citations": _IDS}, **ends)
    assert _reason(_rows(client)[0]) == (
        f"The rule {_RULE} fired on traffic from 10.0.0.5 to 192.0.2.4.",
        "why",
    )


def test_a_verdict_that_needs_more_info_states_its_open_question(client: TestClient) -> None:
    question = "Which job started this download?"
    _add(
        client,
        "INV-1",
        verdict="needs_more_info",
        rationale="The host asked for one file.",
        report={"open_questions": [question]},
    )
    assert _reason(_rows(client)[0]) == (question, "open")


def test_the_reason_is_of_the_verdict_that_the_row_shows(client: TestClient) -> None:
    _add(client, "INV-OLD", hours=6, rationale="The host ran the dropped payload.")
    _add(
        client,
        "INV-NEW",
        verdict="false_positive",
        rationale="The scanner is an approved asset.",
    )
    row = _rows(client)[0]
    assert (row["invId"], row["windowInvId"]) == ("INV-NEW", "INV-OLD")
    assert _reason(row) == ("The host ran the dropped payload.", "why")


def test_the_questions_of_all_rows_come_from_one_read(client: TestClient) -> None:
    rules = [f"ET INFO Example Rule {n}" for n in range(5)]
    for n, rule in enumerate(rules):
        _add(client, f"INV-{n}", rule=rule, verdict="needs_more_info", rationale="One file.")
    with patch.object(
        routes_alerts, "open_questions_by_run", wraps=routes_alerts.open_questions_by_run
    ) as read:
        rows = _rows(client, rules)
    assert read.await_count == 1
    assert len(rows) == 5
    assert all(row["reasonShort"] for row in rows)


def test_a_failed_read_of_the_questions_keeps_the_list(client: TestClient) -> None:
    _add(client, "INV-1", verdict="needs_more_info", rationale="The host asked for one file.")
    with patch.object(routes_alerts, "open_questions_by_run", side_effect=RuntimeError("store")):
        row = _rows(client)[0]
    assert _reason(row) == ("The host asked for one file.", "why")


@pytest.mark.parametrize("fallback", [None, False, True])
def test_control_a_group_with_no_verdict_has_no_reason(
    client: TestClient, fallback: bool | None
) -> None:
    """``False`` is a failed run whose ``is_fallback`` column does not say so."""
    if fallback is not None:
        _add(
            client,
            "INV-1",
            verdict="needs_more_info",
            rationale="The model gave no answer.",
            report={"resolution": {"provenance": "pipeline_fallback"}},
            is_fallback=fallback,
        )
    row = _rows(client)[0]
    assert row["fallback"] is (fallback is not None)
    assert _reason(row) == (None, None)
