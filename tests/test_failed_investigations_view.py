"""The list of failed investigations states the cause and what soc-ai does next.

Lab round 2026-11-22, QU5 (usability study B9). A row of the failed view
carries its cause in one sentence and the verdict of a later investigation of
its alert, or a later verdict that the alert inherits by the pair key. The
view states the retry rule from the settings in force. The data is
synthetic: placeholder addresses and rule names.
"""

from __future__ import annotations

import asyncio
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from soc_ai.api.webui import failed_facts
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation, InvestigationEvent
from soc_ai.webui import autotriage_health

from tests.test_needs_you_items_facts import client

__all__ = ["client"]

_RULE = "ET POLICY Example Outbound Session"
_SRC = "10.20.30.5"
_DST = "10.40.50.7"
_FALLBACK = {
    "verdict": "needs_more_info",
    "confidence": 0.3,
    "summary": "Synth-first pipeline fallback.",
    "resolution": {
        "provenance": "pipeline_fallback",
        "phase": "synth_first_round1",
        "error_type": "UnexpectedModelBehavior",
        "hint": "the model hit its max_tokens cap before the verdict",
    },
}


def _run(
    seq: int,
    *,
    status: str,
    minutes_ago: float,
    verdict: str | None = None,
    alert: str | None = None,
    report: dict[str, Any] | None = None,
    src: str = _SRC,
    dst: str = _DST,
) -> Investigation:
    return Investigation(
        id=f"{seq:026d}",
        alert_es_id=alert or f"ev-{seq}",
        rule_name=_RULE,
        verdict=verdict,
        confidence=0.9 if verdict else None,
        status=status,
        src_ip=src,
        dest_ip=dst,
        started_by="auto-triage",
        created_at=utcnow() - timedelta(minutes=minutes_ago),
        report=report,
        is_fallback=report is _FALLBACK,
    )


def _error(run: Investigation, payload: dict[str, Any]) -> InvestigationEvent:
    return InvestigationEvent(investigation_id=run.id, sequence=1, kind="error", payload=payload)


def _seed(client: TestClient, rows: list[Any]) -> None:
    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            db.add_all([r for r in rows if isinstance(r, Investigation)])
            await db.flush()
            db.add_all([r for r in rows if isinstance(r, InvestigationEvent)])
            await db.commit()

    asyncio.run(go())


def _failed(client: TestClient, state: str | None = "live") -> dict[str, Any]:
    url = "/api/v1/investigations?verdict=pipeline_error&clock=investigated"
    res = client.get(f"{url}&error_state={state}" if state else url)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _rows(body: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["id"]: row for row in body["rows"]}


def test_each_failed_row_states_its_cause_in_one_sentence(client: TestClient) -> None:
    gateway = _run(1, status="error", minutes_ago=30)
    grid_gone = _run(2, status="error", minutes_ago=31)
    silent = _run(3, status="error", minutes_ago=32)
    fallback = _run(
        5, status="complete", verdict="needs_more_info", minutes_ago=34, report=_FALLBACK
    )
    _seed(
        client,
        [
            gateway,
            grid_gone,
            silent,
            fallback,
            _error(gateway, {"message": "Cannot connect to host engine:8888", "type": "X"}),
            _error(grid_gone, {"message": "alert not found: ev-2", "type": "SoNotFoundError"}),
        ],
    )
    rows = _rows(_failed(client, None))
    assert (rows[gateway.id]["failureKind"], rows[gateway.id]["failureCause"]) == (
        "gateway",
        "The model gateway did not answer.",
    )
    assert rows[grid_gone.id]["failureKind"] == "alert_gone"
    assert rows[silent.id]["failureCause"] == "soc-ai recorded no cause."
    # A pipeline fallback reads the marker of its report.
    assert rows[fallback.id]["failureKind"] == "token_limit"


def test_a_row_states_the_verdict_of_a_later_investigation_of_its_alert(
    client: TestClient,
) -> None:
    failed = _run(10, status="error", minutes_ago=60, alert="ev-a")
    later = _run(11, status="complete", minutes_ago=10, alert="ev-a", verdict="false_positive")
    _seed(client, [failed, later])
    # The later verdict replaced the failed investigation: it is handled.
    row = _rows(_failed(client, "handled"))[failed.id]
    assert row["laterVerdict"]["investigationId"] == later.id
    assert row["laterVerdict"]["verdict"] == "false_positive"
    assert row["laterVerdict"]["source"] == "alert"
    # NEGATIVE CONTROL. The later investigation is no failed row.
    assert later.id not in _rows(_failed(client, None))


def test_a_row_states_a_later_verdict_that_its_alert_inherits_by_the_pair_key(
    client: TestClient,
) -> None:
    failed = _run(20, status="error", minutes_ago=60, alert="ev-b")
    sibling = _run(21, status="complete", minutes_ago=5, alert="ev-c", verdict="false_positive")
    _seed(client, [failed, sibling])
    row = _rows(_failed(client, "live"))[failed.id]
    assert row["laterVerdict"] == {
        "investigationId": sibling.id,
        "verdict": "false_positive",
        "confidence": 0.9,
        "source": "pair",
        "at": row["laterVerdict"]["at"],
    }


def test_no_later_verdict_from_an_earlier_run_a_fallback_or_another_pair(
    client: TestClient,
) -> None:
    """NEGATIVE CONTROL on the path the rule would miss: a verdict before the failure,
    a later fallback and a later run of another flow give no later verdict."""
    earlier = _run(30, status="complete", minutes_ago=120, alert="ev-d", verdict="false_positive")
    failed = _run(31, status="error", minutes_ago=60, alert="ev-e")
    later_fallback = _run(
        32,
        status="complete",
        minutes_ago=5,
        alert="ev-e",
        verdict="needs_more_info",
        report=_FALLBACK,
    )
    other_flow = _run(
        33,
        status="complete",
        minutes_ago=5,
        alert="ev-f",
        verdict="true_positive",
        dst="10.40.50.8",
    )
    _seed(client, [earlier, failed, later_fallback, other_flow])
    rows = _rows(_failed(client, None))
    assert rows[failed.id]["laterVerdict"] is None


def test_the_failed_view_states_the_retry_rule_in_force(client: TestClient) -> None:
    settings = client.app.state.settings
    settings.auto_triage_schedule_enabled = False
    off = _failed(client)["retryRule"]
    assert off["enabled"] is False
    assert off["sentence"].startswith("Continuous Auto-Investigate is off.")
    settings.auto_triage_schedule_enabled = True
    settings.auto_triage_retry_limit = 2
    on = _failed(client)["retryRule"]
    assert (on["enabled"], on["limit"], on["sweepWindow"]) == (True, 2, "24h")
    assert (on["firstWaitMinutes"], on["slowWaitHours"]) == (15, 6)
    assert on["sentence"] == (
        "Continuous Auto-Investigate is on. A sweep starts every "
        f"{settings.auto_triage_schedule_interval_minutes} minutes and reads the alerts of "
        "the last 24 hours. The sweep investigates a failed alert of that window again. "
        "The first retry waits 15 minutes, and each next retry waits twice as long. "
        "After 2 retries, the sweep retries the alert once every 6 hours. "
        "A verdict on the alert resets the count."
    )
    # NEGATIVE CONTROL. Another view states no retry rule.
    other = client.get("/api/v1/investigations?verdict=false_positive").json()
    assert other["retryRule"] is None


def test_the_retry_sentence_follows_the_waits_of_the_rule() -> None:
    """The waits come from the constants of the rule, also at the edges."""
    none = autotriage_health.retry_rule_sentence(
        enabled=True, interval_minutes=1, limit=0, window_words="the last 24 hours"
    )
    assert "every 1 minute and" in none
    assert "Each retry waits 6 hours." in none
    many = autotriage_health.retry_rule_sentence(
        enabled=True, interval_minutes=5, limit=8, window_words="the last 24 hours"
    )
    assert "twice as long, up to 6 hours." in many
    assert autotriage_health.retry_wait(9, 8) == autotriage_health.RETRY_SLOW_WAIT


def test_the_row_causes_are_the_words_of_the_investigation_page() -> None:
    """One set of words: each cause opens the sentence of the failed-run card."""
    source = Path(__file__).resolve().parents[1] / "frontend/src/lib/runFailure.ts"
    block = source.read_text().split("const CAUSE", 1)[1].split("};", 1)[0]
    card = dict(re.findall(r"^\s+(\w+): '([^']+)',$", block, flags=re.M))
    for kind, sentence in failed_facts.FAILURE_CAUSES.items():
        assert card[kind].startswith(sentence), kind
