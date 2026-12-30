"""Each reader of an alert takes the verdict of a person on a failed investigation (X-03).

The primary investigation followed the analyst (decision E-26), and the
acknowledge of a rule, the verdict that a pair lends, the retry of a sweep and
the memory of the model still read the older investigation. Each test states
the same facts on a complete investigation as its control.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_actions import _held_alert_ids
from soc_ai.config import Settings
from soc_ai.hunting.estate import confirmed_windows
from soc_ai.store import investigations as inv_svc
from soc_ai.webui.alerts_query import AlertEvent

from tests.test_analyst_verdict_guard import _fan_out, _maker
from tests.test_df2_superseded_rule_pages import (  # noqa: F401 - the fixture
    _ADDRESS,
    _RULE,
    _ask,
    _do,
    _override,
    _pair,
    _seed,
    client,
)
from tests.test_inherited_ack_verdict_hold import (
    CITED,
    IDS,
    _acked,
    _coverage,
    _own_fp_with,
    _skip,
    _source,
)
from tests.test_inherited_ack_verdict_hold import RULE as ACK_RULE

_SRC = "10.20.50.41"
_KEY = inv_svc.pair_key(_RULE, _SRC, _ADDRESS, None)
_BOTH = pytest.mark.parametrize("status", ["complete", "error"])


def _event() -> AlertEvent:
    return AlertEvent(
        es_id="ev-1",
        timestamp=datetime.now(UTC).isoformat(),
        src=_SRC,
        dst=_ADDRESS,
        severity="medium",
        host="-",
        src_ip=_SRC,
        dst_ip=_ADDRESS,
    )


def _held(client: TestClient) -> set[str]:  # noqa: F811
    async def work(_db: Any) -> set[str]:
        request: Any = SimpleNamespace(app=client.app)
        return await _held_alert_ids(request, client.app.state.settings, _RULE, [_event()])

    return set(_do(client, work))


# ── The acknowledge of a rule, and the Alerts row ───────────────────────────


@_BOTH
@pytest.mark.parametrize(
    ("older", "analyst", "held"),
    [("false_positive", "true_positive", {"ev-1"}), ("needs_more_info", "false_positive", set())],
)
def test_the_acknowledge_of_a_rule_reads_the_verdict_of_the_analyst(
    client: TestClient,  # noqa: F811
    status: str,
    older: str,
    analyst: str,
    held: set[str],
) -> None:
    _pair(client, status, verdict=older, confidence=0.95)
    assert _override(client, "newer", analyst).status_code == 200
    assert _held(client) == held


def test_a_failed_investigation_with_no_person_lifts_no_hold(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL. The verdict that the model left on a failed one decides nothing."""
    _seed(client, "older", hours=3)
    _seed(client, "newer", hours=1, status="error", verdict="false_positive")
    assert _held(client) == {"ev-1"}

    async def lent(db: Any) -> str:
        return str((await inv_svc.latest_for_pairs(db, [_KEY], window_days=7))[_KEY].id)

    assert _do(client, lent) == "older"


@_BOTH
def test_the_alert_row_names_the_current_investigation(
    client: TestClient,  # noqa: F811
    status: str,
) -> None:
    _pair(client, status)
    assert _override(client, "newer", "false_positive").status_code == 200
    with patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[_event()])):
        res = client.get("/api/v1/alerts/events", params={"rule_name": _RULE, "range": "30d"})
    (row,) = res.json()
    assert (row["invId"], row["verdict"]) == ("newer", "false_positive")


# ── The store reads of a verdict ────────────────────────────────────────────


@_BOTH
def test_each_store_read_of_a_verdict_takes_the_verdict_of_the_analyst(
    client: TestClient,  # noqa: F811
    status: str,
) -> None:
    session = {"community_id": "1:test"}
    _seed(client, "older", hours=3, verdict="false_positive", **session)
    empty: dict[str, Any] = {"verdict": None, "confidence": None, "report": None}
    _seed(client, "newer", hours=1, status=status, **empty, **session)
    assert _override(client, "newer", "true_positive").status_code == 200

    async def reads(db: Any) -> dict[str, Any]:
        pair = {"rule_name": _RULE, "src_ip": _SRC, "dest_ip": _ADDRESS}
        prior = await inv_svc.prior_outcomes(db, **pair, exclude_id=None, window_days=7, limit=1)
        earlier = await inv_svc.earlier_verdicts(
            db, **pair, alert_es_id="ev-2", alert_at=None, window_days=7, limit=1
        )
        of_session = await inv_svc.session_verdicts(db, **session, window_minutes=600, limit=1)
        return {
            "the pair": (await inv_svc.latest_for_pairs(db, [_KEY], window_days=7))[_KEY].id,
            "the rule": (await inv_svc.latest_complete_for_rules(db, [_RULE]))[_RULE].id,
            "prior outcomes": prior[0]["id"],
            "earlier verdicts": earlier.newest[0].id if earlier else None,
            "the session": of_session[0]["id"],
            "true positives of the rule": (await inv_svc.verdict_counts_by_rule(db, [_RULE]))[
                _RULE
            ]["true_positive"],
            "overrides": (await inv_svc.override_counts_by_rule(db, [_RULE]))[_RULE][
                "overridden_to_tp"
            ],
            "confirmed machines": _ADDRESS in await confirmed_windows(db),
        }

    assert _do(client, reads) == {
        "the pair": "newer",
        "the rule": "newer",
        "prior outcomes": "newer",
        "earlier verdicts": "newer",
        "the session": "newer",
        "true positives of the rule": 1,
        "overrides": 1,
        "confirmed machines": True,
    }


def test_a_failed_row_states_the_later_verdict_of_the_analyst(
    client: TestClient,  # noqa: F811
) -> None:
    """The first of two failed investigations names the verdict that settled its alert."""
    empty: dict[str, Any] = {"verdict": None, "confidence": None, "report": None}
    _seed(client, "older", hours=3, status="error", **empty)
    _seed(client, "newer", hours=1, status="error", **empty)
    assert _override(client, "newer", "false_positive").status_code == 200
    rows = _ask(client, "investigations", verdict=inv_svc.PIPELINE_ERROR_VERDICT)["rows"]
    later = next(r["laterVerdict"] for r in rows if r["id"] == "older")
    assert (later["investigationId"], later["verdict"], later["source"]) == (
        "newer",
        "false_positive",
        "alert",
    )


# ── The sweep ───────────────────────────────────────────────────────────────


def test_a_sweep_investigates_no_alert_that_the_analyst_settled(
    client: TestClient,  # noqa: F811
) -> None:
    """A new investigation in progress would replace the verdict of the analyst."""
    _pair(client)

    async def state(db: Any) -> tuple[bool, int]:
        newest = (await inv_svc.latest_for_alerts(db, ["ev-1"]))["ev-1"]
        failed = await inv_svc.failed_runs_for_alerts(db, ["ev-1"])
        return inv_svc.blocks_rehunt(newest), failed["ev-1"].count if "ev-1" in failed else 0

    # NEGATIVE CONTROL: with no person on it, the alert is tried again.
    assert _do(client, state) == (False, 1)
    assert _override(client, "newer", "needs_more_info").status_code == 200
    assert _do(client, state) == (True, 0)


async def _analyst_on_a_failed_one(maker: Any, alert_id: str, verdict: str) -> str:
    async with maker() as db:
        inv = await inv_svc.create(db, alert_es_id=alert_id, started_by="t", rule_name=ACK_RULE)
        await inv_svc.finalize(db, inv.id, status="error")
        await inv_svc.resolve(
            db,
            inv.id,
            verdict=verdict,
            confidence=1.0,
            rationale=None,
            recommended_actions=None,
            resolved_by="analyst1",
            resolved_via="manual",
        )
        return str(inv.id)


def test_a_failed_investigation_with_no_evidence_lends_no_acknowledge(
    settings_kratos: Settings,
) -> None:
    """The verdict travels along the pair, and the evidence checks of the write still hold."""
    maker = asyncio.run(_maker(settings_kratos))
    source = asyncio.run(_analyst_on_a_failed_one(maker, "src-ev", "false_positive"))
    write, _status = _fan_out(settings_kratos, maker, source, IDS)
    write.assert_not_awaited()


def test_the_verdict_of_the_analyst_takes_back_no_hold_of_a_guard(
    settings_kratos: Settings,
) -> None:
    """The failed investigation read no indicator, so the hold of the older one stays."""
    maker = asyncio.run(_maker(settings_kratos))
    asyncio.run(_own_fp_with(maker, "ev-sib-1", [_skip("ioc_hit", "ev-sib-1")]))
    asyncio.run(_analyst_on_a_failed_one(maker, "ev-sib-1", "false_positive"))
    source = asyncio.run(_source(maker, citations=CITED, events=[_coverage(1.0)]))
    write, status = _fan_out(settings_kratos, maker, source, IDS)
    assert _acked(write) == ["src-ev", "ev-sib-2"]
    assert status.inherited_refused == {"own_hold": 1}


def test_a_held_alert_leaves_the_record_with_the_verdict_of_the_analyst(
    client: TestClient,  # noqa: F811
) -> None:
    """The alert has an answer of its own, so no page states that it waits on the hold."""
    _seed(client, "source", hours=3, verdict="false_positive", alert_es_id="ev-src")

    async def held(db: Any) -> list[str]:
        return [a.alert_es_id for a in await inv_svc.held_inherited_alerts(db, window_days=7)]

    async def record(db: Any) -> None:
        alert = inv_svc.HeldInheritedAlert("ev-1", "ioc_hit", (_ADDRESS,), source_id="source")
        await inv_svc.record_inherited_alert_holds(db, "source", "ioc_hit", [alert])

    _do(client, record)
    # The own investigation is of another pair, so only its own verdict can end the hold.
    empty: dict[str, Any] = {"verdict": None, "confidence": None, "report": None}
    _seed(client, "own", hours=1, status="error", src_ip="10.20.50.42", **empty)
    assert _do(client, held) == ["ev-1"]
    assert _override(client, "own", "false_positive").status_code == 200
    assert _do(client, held) == []
