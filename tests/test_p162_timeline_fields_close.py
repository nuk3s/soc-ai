"""The closing parts of lane timeline-fields (dogfood of the 1.6.2 panel).

* A Security Onion case of an investigation whose verdict a check lowered does
  not open with the sentence that states no fact of the alert.
* The page names the case of an alert that has no escalate, so the override
  dialog can state it (CI-10).
* A waiting comment row holds the text that the press writes (CI-31).
* The host record has one name on one investigation timeline (CI-16).

The data is synthetic. The grid and Security Onion are fakes.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import _timeline
from soc_ai.hunting.step_words import tool_label

from tests import test_escalate_bound_text as alert_case
from tests import test_finding_case as finding_case
from tests.test_action_cases import _GRID, _detail, _ledger, _never
from tests.test_needs_you_count import client  # noqa: F401 - the shared fixture
from tests.test_pending_action_rows import _ACK, _ESCALATE, _pending_rows, _seed

_PLANTED = "Zq8vTr2LmXw9"
_GENERAL = "The evidence does not support the answer of the model."
_LOWERED = {
    "gate": "evidence_gate",
    "from_verdict": "true_positive",
    "to_verdict": "needs_more_info",
    "reason": "",
}
_REFUTED = {**_LOWERED, "to_verdict": "false_positive", "reason": "The server refused the request."}


def _store(client: TestClient, run_id: str, headline: str, **report: Any) -> None:  # noqa: F811
    """Give the investigation the headline and the report keys that a gate stores."""
    from soc_ai.store.models import Investigation

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            row = await db.get(Investigation, run_id)
            row.rationale = headline
            row.report = {**row.report, **report}
            await db.commit()

    asyncio.run(go())


# ── The text of a case ─────────────────────────────────────────────────────


def _finding_text(client: TestClient, headline: str, **report: Any) -> str:  # noqa: F811
    finding_case._setup(client)
    _store(client, "INV-FINDING", headline, **report)
    res, grid = finding_case._execute(client, "INV-FINDING")
    assert res.json()["status"] == "executed", res.text
    # The change of the text changes no binding.
    assert grid.attached == [finding_case._CITED_ALERT]
    text: str = grid.created[0]["description"]
    return text


def _alert_text(client: TestClient, headline: str, tool_args: Any, **report: Any) -> str:  # noqa: F811
    alert_case._seed(client, "INV-ALERT", tool_args=tool_args)
    _store(client, "INV-ALERT", headline, **report)
    res, grid = alert_case._execute(client, "INV-ALERT")
    assert res.status_code == 200, res.text
    assert grid.attached == [alert_case._ALERT]
    text: str = grid.created[0]["description"]
    return text


def test_the_case_of_a_lowered_finding_opens_with_the_neutral_line(client: TestClient) -> None:  # noqa: F811
    text = _finding_text(client, _GENERAL, verdict_change=_LOWERED)
    assert text.splitlines()[0] == "soc-ai investigation INV-FINDING recommends this case."
    assert _GENERAL not in text
    assert "Cited documents: " in text


def test_the_case_of_a_lowered_alert_has_the_neutral_line(client: TestClient) -> None:  # noqa: F811
    text = _alert_text(client, _GENERAL, {}, verdict_change=_LOWERED)
    assert text == "soc-ai investigation INV-ALERT recommends this case."


def test_control_the_text_of_the_model_stays_on_a_lowered_alert(client: TestClient) -> None:  # noqa: F811
    text = _alert_text(
        client,
        _GENERAL,
        {"case_description": "The upload used port 8080."},
        verdict_change=_LOWERED,
    )
    assert text == "The upload used port 8080."


@pytest.mark.parametrize(
    ("headline", "report"),
    [
        pytest.param("The request reached 192.0.2.10.", {}, id="no change"),
        pytest.param(_REFUTED["reason"], {"verdict_change": _REFUTED}, id="refuted"),
        pytest.param(
            "Verdict set by ana: the owner confirmed it.",
            {"verdict_change": _LOWERED, "resolution": {"resolved_via": "manual"}},
            id="analyst",
        ),
    ],
)
def test_control_another_headline_stays_in_the_case(
    client: TestClient,  # noqa: F811
    headline: str,
    report: dict[str, Any],
) -> None:
    assert _finding_text(client, headline, **report).splitlines()[0] == headline
    assert _alert_text(client, headline, {}, **report) == headline


# ── CI-10: the case of an alert with no escalate ───────────────────────────


@pytest.mark.parametrize("status", ["complete", "error"])
def test_a_page_with_no_escalate_names_the_case_of_the_ledger(
    client: TestClient,  # noqa: F811
    status: str,
) -> None:
    """The Alerts page opened the case. No read of the grid is necessary for it."""
    _seed(client, "INV-ACK", alert_id="es-ack", actions=[_ACK], status=status)
    _ledger(client, "es-ack", "case-ledger")
    grid = AsyncMock(return_value=["case-a"])
    with patch(_GRID, grid):
        page = _detail(client, "INV-ACK")
    assert [c["id"] for c in page["alertCases"]] == ["case-ledger"]
    # The grid did not confirm the case, so the console writes "found".
    assert (page["alertCasesComplete"], page["pairCases"]) == (False, [])
    grid.assert_not_awaited()


def test_control_the_case_changes_no_action_of_the_page(client: TestClient) -> None:  # noqa: F811
    _seed(client, "INV-ACK", alert_id="es-ack", actions=[_ACK])
    before = _detail(client, "INV-ACK")
    _ledger(client, "es-ack", "case-ledger")
    with patch(_GRID, _never):
        after = _detail(client, "INV-ACK")
    assert after["actions"] == before["actions"]
    assert before["alertCases"] == []


@pytest.mark.parametrize(
    "fields", [{"kind": "hunt"}, {"started_by": "backtest"}], ids=["finding", "replay"]
)
def test_control_a_finding_and_a_replay_name_no_case(
    client: TestClient,  # noqa: F811
    fields: dict[str, Any],
) -> None:
    _seed(client, "INV-X", alert_id="es-x", actions=[_ACK], **fields)
    _ledger(client, "es-x", "case-ledger")
    assert _detail(client, "INV-X")["alertCases"] == []


def test_control_an_investigation_in_progress_names_no_case(client: TestClient) -> None:  # noqa: F811
    _seed(client, "INV-NOW", alert_id="es-now", status="running")
    _ledger(client, "es-now", "case-ledger")
    assert _detail(client, "INV-NOW")["alertCases"] == []


# ── CI-31: the row of a waiting comment ────────────────────────────────────


def test_the_row_of_a_waiting_comment_holds_the_text_of_the_write(client: TestClient) -> None:  # noqa: F811
    escalated = {
        "index": 0,
        "success": True,
        "by": "ana",
        "tool_name": "escalate_to_case",
        "case_id": "case-7",
    }
    comment = {
        "tool_name": "add_case_comment",
        "tool_args": {"comment": f"  The script used password={_PLANTED} on the host. "},
        "rationale": "Add the second beacon to the case.",
    }
    _seed(
        client,
        "INV-CASE",
        alert_id="es-case",
        actions=[_ESCALATE, comment],
        events=[("action_executed", escalated)],
    )
    # NEGATIVE CONTROL: an action of another type has no text.
    _seed(client, "INV-ESC", alert_id="es-esc", actions=[_ESCALATE])
    rows = {r["id"]: r["waitingActions"] for r in _pending_rows(client)}
    (row,), (other,) = rows["INV-CASE"], rows["INV-ESC"]
    assert row["type"] == "comment"
    assert row["commentText"] == _detail(client, "INV-CASE")["actions"][1]["commentText"]
    assert row["commentText"].startswith("The script used password=")
    assert _PLANTED not in row["commentText"]
    assert other["commentText"] is None


# ── CI-16: one name for the host record ────────────────────────────────────


def test_the_host_record_has_one_name_on_the_timeline() -> None:
    step = _timeline._special_step("host_dossier", {"hosts": {"192.0.2.10": {}}})
    assert step is not None
    assert step[0] == f"{tool_label('t_host_dossier')}: asset context for 1 host"
    assert step[0].startswith("Host record: ")
