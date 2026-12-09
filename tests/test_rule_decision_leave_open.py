"""The decision ``leave_open`` takes a rule out of the queue and writes nothing (RU1).

A rule item had two decisions, and both wrote to Security Onion. The third
decision writes nothing: the rule leaves Needs you for the term
``rule_decision_days``. It returns at the end of the term, when the rule gets
a true positive, and when the analyst ends the decision.

The negative controls sit on the paths that a careless reader would open: the
hold ``high_stakes`` of the automatic acknowledge, the inherited fan-out, the
background work of a decision, and the end route of a standing decision. The
grid and the Security Onion write are fakes, and the data is synthetic.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation, InvestigationEvent, RuleAlertState, RuleDecision
from soc_ai.webui import rule_decisions as rd
from sqlalchemy import func, select

from tests import test_autotriage as autotriage_tests
from tests.test_autotriage import (
    _FakeState,
    _seed_investigation,
    at_settings,  # noqa: F401 - the shared fixture
)
from tests.test_rule_decision_api import (
    KEY,
    WRITE_PATH,
    Audit,
    Down,
    client,  # noqa: F401 - the shared fixture
    decide,
    decision_row,
    grid,
    open_ids,
    receipts,
    run,
    seed,
    writer,
)
from tests.test_rule_decision_needs_you import groups  # noqa: F401 - the shared fixture
from tests.test_rule_decision_selection import OTHER_RULE, RULE, maker_for
from tests.test_rule_decision_standing import (
    _hit,
    auto_ack,
    ctx_for,
    standing,
)

ORCHESTRATOR_WRITE = "soc_ai.agent.orchestrator.execute_write_tool"


async def left_open(
    maker: Any, *, rule: str = RULE, ends_in: timedelta = timedelta(days=30)
) -> int:
    """One decision ``leave_open`` on the rule, made 5 minutes ago."""
    now = utcnow()
    async with maker() as db:
        row = rd_store.new_decision(
            rule_name=rule,
            decision="leave_open",
            include_weak=False,
            note="",
            by="analyst1",
            at=now - timedelta(minutes=5),
            ends_at=now + ends_in,
        )
        db.add(row)
        await db.commit()
        return int(row.id)


def leave_open(c: TestClient, **body: Any) -> Any:
    """The press. Every Security Onion write path is a fake that the test reads."""
    write = AsyncMock(return_value=({"ok": True}, None))
    with patch(WRITE_PATH, write), patch(ORCHESTRATOR_WRITE, write):
        answer = c.post(f"/api/v1/rule-decisions/{KEY}", json={"decision": "leave_open", **body})
    return answer, write


def snapshot(c: TestClient) -> dict[str, Any]:
    """Every fact that the decision must not change."""

    async def work(maker: Any) -> dict[str, Any]:
        async with maker() as db:
            runs = (
                await db.execute(
                    select(
                        Investigation.id,
                        Investigation.status,
                        Investigation.verdict,
                        Investigation.confidence,
                        Investigation.report,
                    ).order_by(Investigation.id)
                )
            ).all()
            events = await db.scalar(select(func.count(InvestigationEvent.id)))
            states = (
                await db.execute(
                    select(RuleAlertState.alert_es_id, RuleAlertState.state).order_by(
                        RuleAlertState.alert_es_id
                    )
                )
            ).all()
            return {
                "runs": [tuple(row) for row in runs],
                "events": events,
                "states": [tuple(row) for row in states],
            }

    found: dict[str, Any] = run(c, work)
    return found


def rule_items(c: TestClient) -> list[str]:
    items = c.get("/api/v1/needs-you/items").json()["items"]
    return [i["title"] for i in items if i["type"] == "rule"]


# ── The decision ────────────────────────────────────────────────────────────


def test_leave_open_takes_the_rule_out_of_the_queue_and_writes_nothing(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    g = grid(client)
    for alert in ("ev-1", "ev-2", "ev-sib"):
        g.add(alert)
    first = seed(client, "ev-1")
    second = seed(client, "ev-2", reason="below_threshold", confidence=0.5)
    seed(client, "ev-b1", rule=OTHER_RULE)
    assert client.get("/api/v1/needs-you").json()["rules_waiting"] == 2
    before = snapshot(client)

    answer, write = leave_open(client, note="A known scanner of the lab.")

    assert answer.status_code == 202
    record = answer.json()
    assert record["decision"] == "leave_open" and record["state"] == "done"
    assert record["alerts"] == 0 and record["investigations"] == 0
    row = decision_row(client, record["id"])
    term = client.app.state.settings.rule_decision_days  # type: ignore[attr-defined]
    assert row.ends_at == row.decided_at + timedelta(days=term)
    assert row.note == "A known scanner of the lab."
    # No acknowledge, on no path, and no alert of the grid changed.
    write.assert_not_awaited()
    assert not g.acked("ev-1") and not g.acked("ev-2") and not g.acked("ev-sib")
    # No investigation, no verdict, no event and no grid state changed.
    assert snapshot(client) == before
    assert receipts(client) == {}
    assert open_ids(client) >= {first, second}
    # The rule left the count and the list. The other rule still waits.
    count = client.get("/api/v1/needs-you").json()
    assert count["rules_waiting"] == 1
    assert rule_items(client) == [OTHER_RULE]
    # The record of the decision comes first and fails closed. No result
    # record follows, because no background work runs.
    audit: Audit = client.app.state.audit  # type: ignore[attr-defined]
    assert audit.kinds() == ["rule_decision_made"]
    assert audit.records[0][1]["decision"] == "leave_open" and audit.records[0][2] is True


def test_the_page_and_the_list_state_the_decision(client: TestClient) -> None:  # noqa: F811
    grid(client).add("ev-1")
    seed(client, "ev-1")
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["leftOpen"] is None and page["canLeaveOpen"] is True
    assert page["canLeaveOpenWhy"] is None

    answer, _write = leave_open(client)

    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["leftOpen"]["id"] == answer.json()["id"]
    assert page["leftOpen"]["endsAt"] is not None
    assert page["canLeaveOpen"] is False and page["canLeaveOpenWhy"]
    # NEGATIVE CONTROL: the page states no standing decision, and the rule
    # still takes one.
    assert page["standing"] is None and page["canStanding"] is True
    assert [h["decision"] for h in page["history"]] == ["leave_open"]
    listing = client.get("/api/v1/rule-decisions").json()
    assert [r["id"] for r in listing["leftOpen"]] == [answer.json()["id"]]
    assert listing["standing"] == [] and listing["ended"] == []


def test_a_failed_audit_record_stores_no_decision(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: the record comes first, and a failed record changes nothing."""
    seed(client, "ev-1")
    client.app.state.audit = Down()  # type: ignore[attr-defined]

    answer, write = leave_open(client)

    assert answer.status_code == 503
    assert answer.json()["detail"]["reason"] == "audit_unavailable"
    write.assert_not_awaited()

    async def rows(maker: Any) -> int:
        async with maker() as db:
            return int(await db.scalar(select(func.count(RuleDecision.id))) or 0)

    assert run(client, rows) == 0


def test_the_refusals_of_leave_open(client: TestClient) -> None:  # noqa: F811
    # A rule with no open false positive has no item to take out.
    nothing, _w = leave_open(client)
    assert nothing.status_code == 409
    assert nothing.json()["detail"]["reason"] == "rule_nothing_open"

    seed(client, "ev-1")
    first, _w = leave_open(client)
    assert first.status_code == 202
    again, _w = leave_open(client)
    assert again.status_code == 409
    assert again.json()["detail"]["reason"] == "rule_left_open"


def test_a_rule_with_a_true_positive_takes_no_leave_open(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: a true positive that stands keeps the rule in the queue."""
    seed(client, "ev-1")
    seed(client, "ev-tp", verdict="true_positive", actions=[], src_ip="192.0.2.77")

    answer, _write = leave_open(client)

    assert answer.status_code == 409
    assert answer.json()["detail"]["reason"] == "rule_has_true_positive"
    page = client.get(f"/api/v1/rule-decisions/{KEY}").json()
    assert page["canLeaveOpen"] is False


# ── The readers that lift a hold or start an acknowledge ────────────────────


@pytest.mark.asyncio
async def test_no_standing_reader_returns_a_leave_open_decision(
    settings_kratos: Settings,
) -> None:
    """NEGATIVE CONTROL: each reader that lifts a hold reads no ``leave_open`` row."""
    maker = await maker_for(settings_kratos)
    decision_id = await left_open(maker)
    now = utcnow()

    async with maker() as db:
        assert await rd_store.in_force(db, RULE, now=now) is None
        assert await rd_store.standing_rows(db, now=now) == []
        assert await rd_store.running(db, RULE, since=now - timedelta(hours=1)) is None
        found = await rd_store.left_open(db, [RULE], now=now)
        assert [int(row.id) for row in found.values()] == [decision_id]
    assert await rd.standing_for_rules(maker, [RULE]) == {}


@pytest.mark.asyncio
async def test_leave_open_never_lifts_the_hold_high_stakes(settings_kratos: Settings) -> None:
    """NEGATIVE CONTROL: the direct path of the automatic acknowledge keeps the hold."""
    maker = await maker_for(settings_kratos)
    decision_id = await left_open(maker)

    held, write = await auto_ack(ctx_for(settings_kratos, maker))

    write.assert_not_awaited()
    assert held.kind == "auto_ack_skipped" and held.payload["reason"] == "high_stakes"
    async with maker() as db:
        row = await db.get(RuleDecision, decision_id)
        assert row is not None and row.acknowledged == 0

    # Control: the same alert passes under a standing decision, so the test
    # reads the path that a lifted hold would open.
    await standing(maker)
    passed, write = await auto_ack(ctx_for(settings_kratos, maker))
    write.assert_awaited_once()
    assert passed.kind == "auto_ack"


def test_the_fan_out_keeps_the_hold_under_leave_open(
    at_settings: Settings,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: the inherited acknowledge keeps the hold ``high_stakes``."""
    from soc_ai.webui import autotriage as at

    es = AsyncMock()
    es.search.return_value = {
        "took": 1,
        "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [_hit("ev-sib")]},
    }
    state = _FakeState(at_settings, es)
    source = _seed_investigation(at_settings, rule_name=RULE, alert_es_id="src-ev")
    autotriage_tests.TestInheritedFpAutoAck._grounded_source(at_settings, source)
    asyncio.run(left_open(state.db_sessionmaker))
    status = at.AutoTriageStatus()
    acks = [
        at.InheritedAck(alert_es_id="ev-sib", rule_name=RULE, inherited_from=source, confidence=0.9)
    ]
    ctx = SimpleNamespace(auth=AsyncMock(), settings=at_settings, audit=Audit())
    write = AsyncMock(return_value=({"ok": True}, None))

    with patch(WRITE_PATH, write):
        asyncio.run(at._ack_inherited_fps(state, ctx, acks, status))

    write.assert_not_awaited()
    assert status.inherited_acked == 0
    assert status.inherited_refused == {"high_stakes": 1}


def test_the_background_work_of_a_leave_open_decision_writes_nothing(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: the work that acknowledges refuses a ``leave_open`` row.

    The route starts no background work for the decision. This test calls the
    work by hand, on the path that a later caller could open by mistake.
    """
    g = grid(client)
    g.add("ev-1")
    g.add("ev-sib")
    seed(client, "ev-1")
    answer, _w = leave_open(client)
    decision_id = answer.json()["id"]
    before = snapshot(client)
    write = writer(client)

    with patch(WRITE_PATH, write):
        asyncio.run(rd.execute(client.app.state, decision_id))

    write.assert_not_awaited()
    assert not g.acked("ev-1") and not g.acked("ev-sib")
    assert receipts(client) == {}
    assert snapshot(client) == before
    row = decision_row(client, decision_id)
    assert (row.state, row.alerts, row.failed, row.investigations) == ("done", 0, 0, 0)
    audit: Audit = client.app.state.audit  # type: ignore[attr-defined]
    assert "rule_decision_result" not in audit.kinds()


def test_an_acknowledge_decision_still_writes_while_the_rule_is_left_open(
    client: TestClient,  # noqa: F811
) -> None:
    """Control: ``leave_open`` blocks no later decision of the analyst."""
    grid(client).add("ev-1")
    seed(client, "ev-1")
    assert leave_open(client)[0].status_code == 202
    write = writer(client)

    answer = decide(client, write)

    assert answer.status_code == 202
    assert [c.args[1]["alert_id"] for c in write.await_args_list] == ["ev-1"]
    assert grid(client).acked("ev-1")


# ── The return of the item ──────────────────────────────────────────────────


def test_the_rule_returns_at_the_end_of_the_term(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    seed(client, "ev-1")
    decision_id = run(client, lambda maker: left_open(maker, ends_in=timedelta(seconds=-1)))

    assert rule_items(client) == [RULE]
    assert client.get("/api/v1/needs-you").json()["rules_waiting"] == 1
    (ended,) = asyncio.run(rd.settle_decisions(client.app.state))
    assert ended.id == decision_id and ended.end_cause == "expired"
    assert ended.ended_at == ended.ends_at


def test_the_rule_returns_when_it_gets_a_true_positive(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    seed(client, "ev-1")
    decision_id = run(client, left_open)
    assert rule_items(client) == []

    seed(client, "ev-tp", verdict="true_positive", actions=[], src_ip="192.0.2.77")
    rd.invalidate(client.app.state)

    # The read leaves the decision out before the settle step states its end.
    assert rule_items(client) == [RULE]
    (ended,) = asyncio.run(rd.settle_decisions(client.app.state))
    assert ended.id == decision_id and ended.end_cause == "true_positive"


def test_the_analyst_ends_the_decision(
    client: TestClient,  # noqa: F811
    groups: None,  # noqa: F811
) -> None:
    seed(client, "ev-1")
    answer, _w = leave_open(client)
    assert rule_items(client) == []
    # NEGATIVE CONTROL: the end of a standing decision ends no ``leave_open``.
    wrong = client.post(f"/api/v1/rule-decisions/{KEY}/end", json={})
    assert wrong.status_code == 409 and wrong.json()["detail"]["reason"] == "rule_no_standing"
    assert rule_items(client) == []

    ended = client.post(f"/api/v1/rule-decisions/{KEY}/end", json={"decision": "leave_open"})

    assert ended.status_code == 200
    body = ended.json()
    assert body["id"] == answer.json()["id"]
    assert body["endCause"] == "analyst" and body["endedAt"] is not None
    assert rule_items(client) == [RULE]
    assert client.get("/api/v1/rule-decisions").json()["leftOpen"] == []
    again = client.post(f"/api/v1/rule-decisions/{KEY}/end", json={"decision": "leave_open"})
    assert again.status_code == 409 and again.json()["detail"]["reason"] == "rule_not_left_open"


def test_the_end_of_leave_open_keeps_a_standing_decision_in_force(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: the two ends name two decisions."""
    seed(client, "ev-1")
    standing_id = run(client, standing)

    refused = client.post(f"/api/v1/rule-decisions/{KEY}/end", json={"decision": "leave_open"})

    assert refused.status_code == 409
    assert refused.json()["detail"]["reason"] == "rule_not_left_open"

    async def in_force(maker: Any) -> Any:
        async with maker() as db:
            return await rd_store.in_force(db, RULE, now=utcnow())

    row = run(client, in_force)
    assert row is not None and int(row.id) == standing_id
