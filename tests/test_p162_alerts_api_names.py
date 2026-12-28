"""The names that an Alerts row prints (dogfood of the 1.6.2 panel, AL-01 and AL-16).

``verdictBy`` is the person who set the verdict of the standing investigation,
and ``windowBy`` is the person who set the verdict of the investigation of the
page window. The row gave the verdict of a person to soc-ai. ``stateBy`` is the
person who set the triage state. The row named the owner only, and a colleague
can set the state. The data is synthetic.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import assignments as assign_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

from tests.test_dogfood_20261019_r2a import _override, _row, _run, client

__all__ = ["client"]

RULE = "ET INFO NTLMv1 Session Setup Response"
DAY = 24 * 60


def _wide_row(client: TestClient, latest_id: str, **window: str) -> dict[str, Any]:
    """The row in the window of the page: ``range_`` or ``from`` and ``to``."""
    from soc_ai.webui.alerts_query import AlertGroup, GroupPage

    group = AlertGroup(
        rule_name=RULE,
        count=2,
        severity="low",
        latest_ts="2026-10-19T10:00:00Z",
        latest_id=latest_id,
        kind="suricata",
    )
    page = AsyncMock(return_value=GroupPage([group], 1))
    with patch("soc_ai.api.webui_api.aq.fetch_groups", page):
        res = client.get("/api/v1/alerts", params=window)
    assert res.status_code == 200, res.text
    return dict(res.json()["groups"][0])


# ── AL-01: the person behind the verdict ────────────────────────────────────


def test_the_row_names_the_person_behind_both_verdicts(client: TestClient) -> None:
    inv_id = _run(client, alert_es_id="ev-1", rule_name=RULE)
    _override(client, inv_id, "true_positive")
    row = _row(client, RULE, "ev-1")
    assert (row["invId"], row["windowInvId"]) == (inv_id, inv_id)
    assert (row["verdictBy"], row["windowBy"]) == ("alice", "alice")


def test_the_window_verdict_of_another_alert_names_its_person(client: TestClient) -> None:
    """The chip shows the worst verdict of the window. Before, no name arrived with it."""
    person = _run(client, alert_es_id="ev-1", rule_name=RULE, age_minutes=60)
    _override(client, person, "true_positive")
    newest = _run(client, alert_es_id="ev-2", rule_name=RULE, verdict="false_positive")
    row = _row(client, RULE, "ev-2")
    assert (row["invId"], row["windowInvId"]) == (newest, person)
    # The control is in the same row: soc-ai set the standing verdict.
    assert (row["verdictBy"], row["windowBy"]) == (None, "alice")


def test_a_standing_verdict_before_the_window_names_its_person(client: TestClient) -> None:
    inv_id = _run(client, alert_es_id="ev-1", rule_name=RULE, age_minutes=3 * DAY)
    _override(client, inv_id, "false_positive")
    start = datetime.now(UTC) - timedelta(days=1)
    row = _wide_row(
        client,
        "ev-1",
        **{"from": start.isoformat(), "to": datetime.now(UTC).isoformat()},
    )
    assert (row["invId"], row["windowInvId"]) == (inv_id, None)
    assert (row["verdictBy"], row["windowBy"]) == ("alice", None)


def test_control_a_verdict_of_soc_ai_names_no_person(client: TestClient) -> None:
    _run(client, alert_es_id="ev-1", rule_name=RULE)
    row = _row(client, RULE, "ev-1")
    assert row["verdict"] == "false_positive"
    assert (row["verdictBy"], row["windowBy"]) == (None, None)


def test_control_a_newer_investigation_does_not_take_the_name(client: TestClient) -> None:
    """The verdict on the row is the one of soc-ai. ``analystBy`` names the earlier person."""
    older = _run(client, alert_es_id="ev-1", rule_name=RULE, age_minutes=90)
    _override(client, older, "true_positive")
    _run(client, alert_es_id="ev-1", rule_name=RULE, verdict="false_positive")
    row = _row(client, RULE, "ev-1")
    assert row["verdict"] == "false_positive"
    assert row["analystBy"] == "alice"
    assert (row["verdictBy"], row["windowBy"]) == (None, None)


# ── AL-16: the person who set the state ─────────────────────────────────────


async def test_the_store_keeps_who_set_the_state(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)

    async def read() -> Any:
        async with maker() as db:
            return (await assign_svc.assignments_for_rules(db, [RULE]))[RULE]["state_by"]

    async with maker() as db:
        await assign_svc.set_assignment(db, RULE, "bob")
    assert await read() is None
    async with maker() as db:
        assert await assign_svc.set_state(db, RULE, "in_review", "alice")
    assert await read() == "alice"
    async with maker() as db:
        assert await assign_svc.set_state(db, RULE, "done", "bob")
    assert await read() == "bob"
    # A new assignment starts the triage again, so no person has set its state.
    async with maker() as db:
        await assign_svc.set_assignment(db, RULE, "carol")
    assert await read() is None
    await engine.dispose()


def _assign(client: TestClient, caller: str, **body: Any) -> dict[str, Any]:
    with patch(
        "soc_ai.api.webui.routes_alert_actions.identify_caller", AsyncMock(return_value=caller)
    ):
        res = client.post("/api/v1/alerts/assign", json={"rule_name": RULE, **body})
    assert res.status_code == 200, res.text
    return dict(res.json())


def test_the_row_names_who_set_the_state(client: TestClient) -> None:
    assert _assign(client, "bob")["stateBy"] is None
    assert _row(client, RULE, "ev-1")["stateBy"] is None

    answer = _assign(client, "alice", state="in_review")
    assert (answer["owner"], answer["state"], answer["stateBy"]) == ("bob", "in_review", "alice")
    row = _row(client, RULE, "ev-1")
    assert (row["owner"], row["state"], row["stateBy"]) == ("bob", "in_review", "alice")

    # A new assignment clears the name, also for the same owner.
    assert _assign(client, "bob")["stateBy"] is None
    row = _row(client, RULE, "ev-1")
    assert (row["owner"], row["state"], row["stateBy"]) == ("bob", "owned", None)

    _assign(client, "alice", state="done")
    assert _assign(client, "bob", unassign=True)["stateBy"] is None
    row = _row(client, RULE, "ev-1")
    assert (row["owner"], row["state"], row["stateBy"]) == (None, None, None)
