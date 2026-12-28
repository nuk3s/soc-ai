"""The bulk verbs of the rule items of Needs you (bulk plan, lane B).

Acknowledge replays the decision route one rule at a time and stops on a
systemic cause. Dismiss replays the decision ``leave_open``, and its undo
ends it. Archive archives the open false positive investigations of each rule
in the window of the press, and its undo restores them.

The negative controls sit on the failure paths: a grid that refuses the first
write, the caps of one press, a window that leaves a newer false positive out,
and an intent record that the audit trail refuses. Each has a positive
control in the same module. The grid and the Security Onion write are fakes,
and the data is synthetic.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation
from soc_ai.tools import write_exec
from soc_ai.webui import bulk_verbs
from soc_ai.webui import rule_decisions as rd
from soc_ai.webui.bulk_handlers import rule as rule_handler
from soc_ai.webui.chat_actions import catalog_bulk
from sqlalchemy import select, update

from tests.test_rule_decision_api import RULE, Audit, Grid, _client
from tests.test_rule_decision_selection import seed_fp

WRITE_PATH = "soc_ai.tools.write_exec.execute_write_tool"
ORIGIN = {"Origin": "http://testserver"}
RULES = ("ET BULK rule-a", "ET BULK rule-b", "ET BULK rule-c")


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


def grid(client: TestClient) -> Grid:
    found: Grid = client.app.state.elastic  # type: ignore[attr-defined]
    return found


def audit(client: TestClient) -> Audit:
    found: Audit = client.app.state.audit  # type: ignore[attr-defined]
    return found


def run(client: TestClient, work: Any) -> Any:
    return asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]


def seed(client: TestClient, alert_id: str, rule: str, *, days_ago: float = 1, **kw: Any) -> str:
    """One open false positive of ``rule`` with its event ``days_ago`` days back."""

    async def work(maker: Any) -> str:
        run_id = await seed_fp(maker, alert_id, rule=rule, **kw)
        async with maker() as db:
            await db.execute(
                update(Investigation)
                .where(Investigation.id == run_id)
                .values(event_at=utcnow() - timedelta(days=days_ago))
            )
            await db.commit()
        return run_id

    out: str = run(client, work)
    grid(client).add(alert_id)
    grid(client).docs[alert_id]["rule"]["name"] = rule
    return out


def writer(client: TestClient, *, fail_first: bool = False) -> AsyncMock:
    """The Security Onion write. ``fail_first``: the first write meets a grid outage (502)."""
    calls: list[str] = []

    async def write(tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, str | None]:
        calls.append(args["alert_id"])
        if fail_first and len(calls) == 1:
            return None, write_exec.WriteError(
                "Security Onion answered 502", write_exec.SYSTEMIC_GRID, refused=True
            )
        grid(client).docs[args["alert_id"]]["event"]["acknowledged"] = True
        return {"ok": True}, None

    mock = AsyncMock(side_effect=write)
    mock.calls = calls  # type: ignore[attr-defined]
    return mock


def preview(client: TestClient, **body: Any) -> dict[str, Any]:
    res = client.post("/api/v1/bulk/preview", json={"scope": "needs_you", **body}, headers=ORIGIN)
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def plan_of(answer: dict[str, Any], verb: str) -> dict[str, Any]:
    return next(p for p in answer["plans"] if p["verb"] == verb)


def execute(
    client: TestClient, answer: dict[str, Any], verb: str, *, expected: int | None = None, **kw: Any
) -> Any:
    body = {
        "token": answer["token"],
        "verb": verb,
        "expected": plan_of(answer, verb)["applies"] if expected is None else expected,
        **kw,
    }
    return client.post("/api/v1/bulk/execute", json=body, headers=ORIGIN)


def wait(client: TestClient, press_id: int) -> dict[str, Any]:
    for _ in range(400):
        found: dict[str, Any] = client.get(f"/api/v1/bulk/presses/{press_id}").json()
        if found["state"] != "running":
            return found
        client.portal.call(asyncio.sleep, 0.01)  # type: ignore[union-attr]
    raise AssertionError(f"press {press_id} still runs")


def archived(client: TestClient) -> set[str]:
    async def work(maker: Any) -> set[str]:
        async with maker() as db:
            rows = await db.scalars(
                select(Investigation.id).where(Investigation.archived_at.is_not(None))
            )
            return set(rows.all())

    found: set[str] = run(client, work)
    return found


def rules_filter(**extra: Any) -> dict[str, Any]:
    return {"filter": {"types": ["rule"], **extra}}


# ── Acknowledge ──────────────────────────────────────────────────────────────


def test_the_plan_counts_the_rules_and_their_alerts(client: TestClient) -> None:
    for n, rule in enumerate(RULES):
        for i in range(n + 1):
            seed(client, f"ev-{n}-{i}", rule)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert answer["by_type"] == {"rule": 3}
    assert plan["applies"] == 3
    assert plan["alerts"] == 6
    assert plan["writes_so"] is True
    assert plan["can_undo"] is False
    # No window: the standing option is offered.
    assert "standing" in plan["options"]
    # The largest rule comes first, so a cap keeps the largest.
    assert [s["id"] for s in answer["sample"]] == list(reversed(RULES))


def test_a_grid_that_the_probe_found_down_makes_the_alert_count_unknown(
    client: TestClient,
) -> None:
    """Dogfood 2026-12-16: with the grid down the rule Acknowledge still read "alerts".

    The plan counts the false positives of the store. When the last health
    probe found the grid down, the count of the open alerts is not known, so
    the label reads "false positives" and the line states the unknown count.
    """
    for n, rule in enumerate(RULES):
        seed(client, f"ev-{n}", rule)
    state = client.app.state  # type: ignore[attr-defined]
    state._health_probe_cache = (time.monotonic(), {"es": {"ok": False, "kind": "refused"}})
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert plan["alerts_known"] is False
    # The store count stays, so the label can state the false positives.
    assert plan["alerts"] == 3
    # POSITIVE CONTROL: a probe that read the grid keeps the count known.
    state._health_probe_cache = (time.monotonic(), {"es": {"ok": True}})
    assert plan_of(preview(client, **rules_filter()), "acknowledge")["alerts_known"] is True
    # A probe older than 2 minutes says nothing of the grid now.
    state._health_probe_cache = (time.monotonic() - 600, {"es": {"ok": False}})
    assert plan_of(preview(client, **rules_filter()), "acknowledge")["alerts_known"] is True


def test_the_rule_facts_state_an_unknown_count_when_the_probe_found_the_grid_down(
    client: TestClient,
) -> None:
    """The rule row button reads the facts of the list: "false positives" with the grid down."""
    seed(client, "ev-0", RULES[0])
    state = client.app.state  # type: ignore[attr-defined]
    state._health_probe_cache = (time.monotonic(), {"es": {"ok": False, "kind": "refused"}})
    facts = client.get("/api/v1/needs-you/items").json()["rule_facts"]
    assert facts["alerts_known"] is False
    # POSITIVE CONTROL: a probe that read the grid.
    state._health_probe_cache = (time.monotonic(), {"es": {"ok": True}})
    assert client.get("/api/v1/needs-you/items").json()["rule_facts"]["alerts_known"] is True


def test_a_502_on_the_first_write_holds_back_the_later_rules(client: TestClient) -> None:
    for n, rule in enumerate(RULES):
        seed(client, f"ev-{n}", rule)
    answer = preview(client, **rules_filter())
    write = writer(client, fail_first=True)
    with patch(WRITE_PATH, write):
        res = execute(client, answer, "acknowledge")
        assert res.status_code == 202, res.text
        press = wait(client, res.json()["press_id"])

    # One write reached Security Onion. The two later rules got no replay.
    assert len(write.calls) == 1  # type: ignore[attr-defined]
    assert press["state"] == "failed"
    assert press["done"] == 0
    assert len(press["failed"]) == 1
    assert press["held_back"] == 2
    # The first rule failed on the grid, and the cause holds back the rest.
    assert press["failed"][0]["reason"] == "grid"
    assert press["failed"][0]["id"] == RULES[0]
    # The press states the cause, so the toast states it (dogfood 2026-12-16).
    assert press["cause"] == "grid"
    assert audit(client).kinds().count("rule_decision_made") == 1
    assert not any(grid(client).acked(f"ev-{n}") for n in range(3))


def test_a_press_of_one_rule_on_a_grid_that_fails_states_the_cause(client: TestClient) -> None:
    """Dogfood 2026-12-16: the press of one rule ended with no cause and no reason."""
    seed(client, "ev-one", RULES[0])
    answer = preview(client, **rules_filter())
    with patch(WRITE_PATH, writer(client, fail_first=True)):
        res = execute(client, answer, "acknowledge")
        press = wait(client, res.json()["press_id"])
    assert press["state"] == "failed"
    assert press["held_back"] == 0
    assert [f["reason"] for f in press["failed"]] == ["grid"]
    assert press["cause"] == "grid"


def test_a_grid_that_answers_acknowledges_each_rule(client: TestClient) -> None:
    """POSITIVE CONTROL: the same press with a grid that answers."""
    for n, rule in enumerate(RULES):
        seed(client, f"ev-{n}", rule)
    answer = preview(client, **rules_filter())
    write = writer(client)
    with patch(WRITE_PATH, write):
        res = execute(client, answer, "acknowledge")
        press = wait(client, res.json()["press_id"])
    assert press["state"] == "done", press
    assert press["done"] == 3
    assert press["alerts"] == 3
    # The route states the alerts of each rule, and they add up.
    counts = {r["id"]: r["alerts"] for r in press["rule_alerts"]}
    assert counts == dict.fromkeys(RULES, 1)
    assert press["held_back"] == 0
    assert press["cause"] is None
    assert all(grid(client).acked(f"ev-{n}") for n in range(3))
    # Each acknowledge is a decision of its rule, with its audit records.
    assert audit(client).kinds().count("rule_decision_made") == 3


def test_the_rule_cap_and_the_alert_cap_hold(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for n, rule in enumerate(RULES):
        seed(client, f"ev-{n}", rule)
    monkeypatch.setattr(rule_handler, "ACK_RULE_CAP", 2)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert plan["applies"] == 2
    assert {"reason": "over_cap", "count": 1} in plan["skips"]
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    assert press["done"] == 2
    assert [s["reason"] for s in press["skipped"]] == ["over_cap"]
    assert len(write.calls) == 2  # type: ignore[attr-defined]


def test_the_alert_cap_takes_the_rules_that_fit(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(client, "big-1", RULES[0])
    seed(client, "big-2", RULES[0])
    seed(client, "big-3", RULES[0])
    seed(client, "small-1", RULES[1])
    monkeypatch.setattr(rule_handler, "ACK_ALERT_CAP", 3)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert plan["applies"] == 1
    assert plan["alerts"] == 3
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    assert press["alerts"] == 3
    assert not grid(client).acked("small-1")


def test_a_rule_with_weak_evidence_only_counts_with_the_option(client: TestClient) -> None:
    seed(client, "strong-1", RULES[0])
    seed(client, "weak-1", RULES[1], reason="below_threshold", confidence=0.5)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert plan["applies"] == 1
    assert {"reason": "weak_only", "count": 1} in plan["skips"]
    assert plan["options"]["include_weak"] == {
        "adds_items": 1,
        "adds_alerts": 1,
        "adds_alerts_total": 1,
        "adds_high_alerts": 0,
        "high_alerts_known": True,
    }
    write = writer(client)
    with patch(WRITE_PATH, write):
        res = execute(client, answer, "acknowledge", expected=2, options={"include_weak": True})
        assert res.status_code == 202, res.text
        press = wait(client, res.json()["press_id"])
    assert press["done"] == 2
    assert grid(client).acked("weak-1")


@pytest.mark.parametrize("weak", [False, True], ids=["checked", "weak"])
def test_a_rule_on_the_machines_of_a_true_positive_states_that_reason(
    client: TestClient, weak: bool
) -> None:
    """The result said that the rule has no open false positive, and it had one (pilot, L17)."""
    kw: dict[str, Any] = {"reason": "below_threshold", "confidence": 0.5} if weak else {}
    seed(client, "ev-fp", RULES[0], **kw)
    seed(client, "ev-tp", RULES[0], verdict="true_positive")
    seed(client, "ev-other", RULES[1])
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert plan["applies"] == 1
    assert plan["skips"] == [{"reason": "on_true_positive", "count": 1}]
    # The result of the press states the reason in words.
    with patch(WRITE_PATH, writer(client)):
        res = execute(client, answer, "acknowledge")
        press = wait(client, res.json()["press_id"])
    assert press["done"] == 1, press
    (left,) = press["skipped"]
    assert (left["id"], left["reason"]) == (RULES[0], "on_true_positive")
    assert left["hint"] == (
        "Each open false positive that the press can take is on the machines of a true positive. "
        "Decide on the rule."
    )
    # The rule still keeps its false positive: the reason changes no write.
    assert not grid(client).acked("ev-fp")


def test_a_mixed_rule_claims_weak_evidence_only_for_what_the_press_can_take(
    client: TestClient,
) -> None:
    """The result said "each open false positive has weak evidence", and one has checked evidence.

    The checked one is on the machines of a true positive. The option for weak
    evidence does not take it (review 1 of the lane bulk-rule-words).
    """
    seed(client, "ev-checked", RULES[0])
    seed(client, "ev-tp", RULES[0], verdict="true_positive")
    other = {"src_ip": "192.0.2.77", "dest_ip": "203.0.113.77"}
    seed(client, "ev-weak", RULES[0], reason="below_threshold", confidence=0.5, **other)
    seed(client, "ev-other", RULES[1])
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert plan["skips"] == [{"reason": "weak_only", "count": 1}]
    assert plan["on_true_positive"] == 1
    write = writer(client)
    with patch(WRITE_PATH, write):
        res = execute(client, answer, "acknowledge")
        press = wait(client, res.json()["press_id"])
    assert write.calls == ["ev-other"]  # type: ignore[attr-defined]
    (left,) = press["skipped"]
    assert left["reason"] == "weak_only"
    assert left["hint"] == (
        "Each open false positive that the press can take has weak evidence. Turn on the option "
        "for weak evidence to acknowledge them."
    )
    # The option takes the weak one, and the checked one stays.
    answer = preview(client, **rules_filter())
    write = writer(client)
    with patch(WRITE_PATH, write):
        res = execute(client, answer, "acknowledge", expected=1, options={"include_weak": True})
        wait(client, res.json()["press_id"])
    assert write.calls == ["ev-weak"]  # type: ignore[attr-defined]


def test_a_false_positive_that_left_after_the_plan_still_reads_nothing_open(
    client: TestClient,
) -> None:
    """NEGATIVE CONTROL: the true positive stands, and the rule has no open false positive."""
    left = seed(client, "ev-fp", RULES[0], src_ip="192.0.2.77", dest_ip="203.0.113.77")
    seed(client, "ev-tp", RULES[0], verdict="true_positive")
    answer = preview(client, **rules_filter())
    assert plan_of(answer, "acknowledge")["applies"] == 1

    async def archive(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == left).values(archived_at=utcnow())
            )
            await db.commit()

    run(client, archive)
    with patch(WRITE_PATH, writer(client)):
        res = execute(client, answer, "acknowledge")
        press = wait(client, res.json()["press_id"])
    assert [s["reason"] for s in press["skipped"]] == ["nothing_open"]
    assert press["skipped"][0]["hint"] == "The rule has no open false positive in the window."


def test_the_planned_alerts_of_a_press_hold_the_options_that_it_turns_on(
    client: TestClient,
) -> None:
    """``alerts_planned`` counts the weak alerts of the option, as the label does.

    The press stored the alerts of the plan with no option. The progress
    line of a press with the weak evidence on then read "Acknowledged 300 of
    101 alerts" (integrated review 2026-12-15).
    """
    seed(client, "strong-1", RULES[0])
    seed(client, "weak-1", RULES[0], reason="below_threshold", confidence=0.5)
    seed(client, "weak-2", RULES[0], reason="below_threshold", confidence=0.5)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    weak = plan["options"]["include_weak"]
    assert (plan["alerts"], weak["adds_alerts"]) == (1, 2)
    write = writer(client)
    with patch(WRITE_PATH, write):
        res = execute(client, answer, "acknowledge", options={"include_weak": True})
        assert res.status_code == 202, res.text
        assert res.json()["alerts_planned"] == 3
        press = wait(client, res.json()["press_id"])
    assert (press["alerts"], press["alerts_planned"]) == (3, 3)


def test_control_the_planned_alerts_of_a_press_with_no_option(client: TestClient) -> None:
    seed(client, "strong-1", RULES[0])
    seed(client, "weak-1", RULES[0], reason="below_threshold", confidence=0.5)
    answer = preview(client, **rules_filter())
    with patch(WRITE_PATH, writer(client)):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    assert (press["alerts"], press["alerts_planned"]) == (1, 1)


def test_a_window_limits_the_acknowledge_and_turns_the_standing_option_off(
    client: TestClient,
) -> None:
    seed(client, "old-1", RULES[0], days_ago=40)
    seed(client, "new-1", RULES[0], days_ago=1)
    answer = preview(client, **rules_filter(older_than_days=30))
    plan = plan_of(answer, "acknowledge")
    assert plan["applies"] == 1
    assert plan["alerts"] == 1
    # The option is off with the sentence of the reason (integration 2026-12-15).
    assert plan["options"]["standing"] == {"disabled": rule_handler.STANDING_NEEDS_ALL}
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    assert press["done"] == 1
    assert grid(client).acked("old-1")
    assert not grid(client).acked("new-1")


def test_the_standing_option_makes_a_standing_decision(client: TestClient) -> None:
    seed(client, "ev-1", RULES[0])
    answer = preview(client, **rules_filter())
    with patch(WRITE_PATH, writer(client)):
        res = execute(client, answer, "acknowledge", options={"standing": True})
        press = wait(client, res.json()["press_id"])
    assert press["done"] == 1

    async def decisions(maker: Any) -> list[str]:
        async with maker() as db:
            return [row.decision for row in await rd_store.history(db, RULES[0])]

    assert run(client, decisions) == ["standing"]


# ── Dismiss and its undo ─────────────────────────────────────────────────────


def _left_open(client: TestClient, rule: str) -> bool:
    async def work(maker: Any) -> bool:
        async with maker() as db:
            return rule in await rd_store.left_open(db, [rule], now=utcnow())

    found: bool = run(client, work)
    return found


def test_dismiss_leaves_each_rule_open_and_its_undo_ends_the_decision(
    client: TestClient,
) -> None:
    seed(client, "ev-1", RULES[0])
    seed(client, "ev-2", RULES[1])
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "dismiss")
    assert plan["applies"] == 2
    assert plan["can_undo"] is True
    res = execute(client, answer, "dismiss")
    assert res.status_code == 200, res.text
    press = res.json()
    assert press["done"] == 2
    assert press["can_undo"] is True
    assert _left_open(client, RULES[0]) and _left_open(client, RULES[1])
    items = client.get("/api/v1/needs-you/items?type=rule").json()
    assert items["counts_by_type"]["rule"] == 0
    # Nothing went to Security Onion.
    assert not grid(client).acked("ev-1")

    undo = client.post(f"/api/v1/bulk/presses/{press['press_id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert undo.json()["done"] == 2
    assert not _left_open(client, RULES[0]) and not _left_open(client, RULES[1])
    items = client.get("/api/v1/needs-you/items?type=rule").json()
    assert items["counts_by_type"]["rule"] == 2


# ── Archive and its undo ─────────────────────────────────────────────────────


def test_archive_takes_the_false_positives_of_the_window_and_its_undo_restores_them(
    client: TestClient,
) -> None:
    old = seed(client, "old-1", RULES[0], days_ago=40)
    new = seed(client, "new-1", RULES[0], days_ago=1)
    other = seed(client, "old-2", RULES[1], days_ago=45)
    answer = preview(client, **rules_filter(older_than_days=30))
    plan = plan_of(answer, "archive")
    assert plan["applies"] == 2
    assert plan["writes_so"] is False
    assert plan["options"]["investigations"] == 2
    res = execute(client, answer, "archive", reason="old_no_action")
    assert res.status_code == 200, res.text
    press = res.json()
    assert press["done"] == 2
    assert archived(client) == {old, other}
    # The intent record of the investigations comes before their write.
    named = [
        p
        for k, p, m in audit(client).records
        if k == "bulk_press_made" and p.get("type") == "investigation"
    ]
    assert {i for p in named for i in p["ids"]} == {old, other}
    # The newer false positive keeps its rule in Needs you, and the alerts
    # stay open in Security Onion.
    items = client.get("/api/v1/needs-you/items?type=rule").json()["items"]
    assert [(i["title"], i["count"]) for i in items] == [(RULES[0], 1)]
    assert not grid(client).acked("old-1")
    assert new not in archived(client)

    undo = client.post(f"/api/v1/bulk/presses/{press['press_id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert archived(client) == set()
    items = client.get("/api/v1/needs-you/items?type=rule").json()["items"]
    assert {i["title"]: i["count"] for i in items} == {RULES[0]: 2, RULES[1]: 1}


def test_a_selection_of_ids_carries_the_window_of_the_row(client: TestClient) -> None:
    old = seed(client, "old-1", RULES[0], days_ago=40)
    seed(client, "new-1", RULES[0], days_ago=1)
    cut = datetime.now(UTC) - timedelta(days=30)
    seen = rule_handler.window_seen(None, cut)
    answer = preview(client, ids=[{"type": "rule", "id": RULES[0], "seen": seen}])
    assert plan_of(answer, "archive")["applies"] == 1
    res = execute(client, answer, "archive", reason="old_no_action")
    assert res.json()["done"] == 1
    assert archived(client) == {old}


def test_a_refused_intent_record_of_the_investigations_writes_nothing(
    client: TestClient,
) -> None:
    seed(client, "old-1", RULES[0], days_ago=40)
    answer = preview(client, **rules_filter())

    real = audit(client).log_kind

    async def refuse(session_id: str, kind: str, payload: dict[str, Any], **kw: Any) -> None:
        if payload.get("type") == "investigation":
            raise RuntimeError("the audit index did not answer")
        await real(session_id, kind, payload, **kw)

    with patch.object(audit(client), "log_kind", side_effect=refuse):
        press = execute(client, answer, "archive").json()
    assert press["done"] == 0
    assert press["held_back"] == 1
    assert press["cause"] == "audit_stopped"
    assert archived(client) == set()


def test_window_seen_reads_back(client: TestClient) -> None:
    cut = datetime(2026, 11, 15, tzinfo=UTC)
    seen = rule_handler.window_seen(None, cut, ["auto_ack_failed"])
    assert seen == "w||2026-11-15T00:00:00Z|auto_ack_failed"
    window = rule_handler.parse_seen(seen)
    assert window is not None
    assert window.until == datetime(2026, 11, 15)
    assert window.since is None
    assert window.reasons == ("auto_ack_failed",)
    assert rule_handler.parse_seen("complete") is None
    assert rd.rule_key(RULES[0])


# ── The caps of one press (review 2026-12-15) ────────────────────────────────


def _cluster(client: TestClient, n: int) -> None:
    """``n`` open alerts of ``RULE`` on the machine pair of its false positive: the cluster."""
    for i in range(n):
        grid(client).add(f"cluster-{i}")


def test_the_inherited_cluster_counts_to_the_alert_cap(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One false positive and 6 alerts of its cluster, under an alert cap of 3."""
    seed(client, "own-1", RULE)
    _cluster(client, 6)
    monkeypatch.setattr(rule_handler, "ACK_ALERT_CAP", 3)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    # The label states what the press writes: 3 of the 7 open alerts.
    assert (plan["alerts"], plan["alerts_total"], plan["alerts_known"]) == (3, 7, True)
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    assert len(write.calls) == 3  # type: ignore[attr-defined]
    # The own alert comes before the cluster.
    assert "own-1" in write.calls  # type: ignore[attr-defined]
    assert press["alerts"] == 3
    assert press["done"] == 1


def test_the_cluster_is_acknowledged_under_the_real_cap(client: TestClient) -> None:
    """POSITIVE CONTROL: the same rule with the real cap acknowledges its whole cluster."""
    seed(client, "own-1", RULE)
    _cluster(client, 6)
    answer = preview(client, **rules_filter())
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    assert len(write.calls) == 7  # type: ignore[attr-defined]
    assert press["alerts"] == 7


def test_the_label_states_the_alerts_that_the_press_writes(client: TestClient) -> None:
    """One stored false positive and 25 open alerts: the label read "1 alert"."""
    seed(client, "own-1", RULE)
    _cluster(client, 24)
    # NEGATIVE CONTROL: an open alert of another pair of machines, and a closed alert.
    grid(client).add("other-pair", src="198.51.100.77")
    grid(client).add("closed", acked=True)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert (plan["alerts"], plan["alerts_total"], plan["alerts_known"]) == (25, None, True)
    label = catalog_bulk.bulk_label(
        "acknowledge", plan, by_type={"rule": 1}, total=1, count=1, options={}
    )
    assert label == "Acknowledge 1 rule · 25 alerts"
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    assert len(write.calls) == 25  # type: ignore[attr-defined]
    assert press["alerts"] == 25


def test_a_rule_with_each_alert_acknowledged_leaves_needs_you_with_no_write(
    client: TestClient,
) -> None:
    """The plan takes the rule and writes 0 alerts. The press takes it out of the list."""
    seed(client, "own-1", RULE)
    grid(client).docs["own-1"]["event"]["acknowledged"] = True
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert (plan["applies"], plan["alerts"], plan["alerts_known"]) == (1, 0, True)
    effect = catalog_bulk.effect_line("acknowledge", plan, 1, by_type={"rule": 1})
    assert effect == f"{catalog_bulk.NO_OPEN_ALERT_LINE} No undo exists."
    # NEGATIVE CONTROL: with one open alert the line states the write.
    other = {**plan, "alerts": 1}
    assert "This writes the acknowledge" in catalog_bulk.effect_line(
        "acknowledge", other, 1, by_type={"rule": 1}
    )
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    assert write.calls == []  # type: ignore[attr-defined]
    assert (press["state"], press["done"], press["alerts"]) == ("done", 1, 0)
    assert preview(client, **rules_filter())["count"] == 0


def test_a_plan_of_no_alert_counts_an_alert_that_opens_after_it(client: TestClient) -> None:
    """The cache of the count kept the 0, so the press wrote an alert that no plan named."""
    seed(client, "own-1", RULE)
    event = grid(client).docs["own-1"]["event"]
    event["acknowledged"] = True
    assert plan_of(preview(client, **rules_filter()), "acknowledge")["alerts"] == 0
    event["acknowledged"] = False
    assert plan_of(preview(client, **rules_filter()), "acknowledge")["alerts"] == 1


def test_the_preview_of_one_rule_counts_the_alerts_of_now(client: TestClient) -> None:
    """The button read 3 alerts, and 2 more opened in the 30 seconds of the count."""
    seed(client, "own-1", RULE)
    _cluster(client, 2)
    row = {"filter": {"types": ["rule"], "rules": [RULE]}}
    assert plan_of(preview(client, **row), "acknowledge")["alerts"] == 3
    grid(client).add("later-1")
    grid(client).add("later-2")
    assert plan_of(preview(client, **row), "acknowledge")["alerts"] == 5


@pytest.mark.parametrize("closed", [False, True])
def test_a_press_writes_no_more_alerts_than_its_label_states(
    client: TestClient, closed: bool
) -> None:
    """Two alerts open between the preview and the press, and the press has no undo."""
    seed(client, "own-1", RULE)
    if closed:
        grid(client).docs["own-1"]["event"]["acknowledged"] = True
    else:
        # The fake grid sorts by id, and the real one gives the newest first.
        grid(client).add("z-old-1")
        grid(client).add("z-old-2")
    answer = preview(client, **rules_filter())
    stated = 0 if closed else 3
    assert plan_of(answer, "acknowledge")["alerts"] == stated
    grid(client).add("a-new-1")
    grid(client).add("a-new-2")
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    expected = set() if closed else {"own-1", "z-old-1", "z-old-2"}
    assert set(write.calls) == expected  # type: ignore[attr-defined]
    assert (press["state"], press["done"], press["alerts"]) == ("done", 1, stated)
    assert not grid(client).acked("a-new-1")


def test_the_plan_counts_the_high_alerts_that_the_press_writes(client: TestClient) -> None:
    """25 alerts of the severity high: the plan counted the 1 hold reason of the store."""
    seed(client, "own-1", RULE, reason="auto_ack_off")
    _cluster(client, 24)
    # The severity low of 4 alerts takes them out of the count.
    for i in range(4):
        grid(client).add(f"low-{i}")
        grid(client).docs[f"low-{i}"]["event"]["severity_label"] = "low"
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert (plan["alerts"], plan["high_alerts"], plan["high_alerts_known"]) == (29, 25, True)


def test_an_exploit_rule_with_a_low_severity_counts_each_alert(client: TestClient) -> None:
    """The hold reason high_stakes on a low alert comes from the class of the rule."""
    seed(client, "own-1", RULE)  # The seed holds the reason high_stakes.
    _cluster(client, 2)
    for doc in grid(client).docs.values():
        doc["event"]["severity_label"] = "low"
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert (plan["alerts"], plan["high_alerts"]) == (3, 3)


def test_a_cut_plan_with_some_high_alerts_does_not_state_their_count(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(client, "own-1", RULE)
    _cluster(client, 6)
    grid(client).docs["cluster-0"]["event"]["severity_label"] = "low"
    monkeypatch.setattr(rule_handler, "ACK_ALERT_CAP", 3)
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert (plan["alerts"], plan["high_alerts_known"]) == (3, False)
    assert plan["high_alerts"] > 0


def test_the_weak_option_adds_its_high_alerts(client: TestClient) -> None:
    seed(client, "own-1", RULE)
    seed(client, "weak-1", RULE, reason="below_threshold", confidence=0.5, src_ip="198.51.100.77")
    grid(client).add("weak-1", src="198.51.100.77")
    grid(client).add("weak-pair", src="198.51.100.77")
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert plan["high_alerts"] == 1
    assert plan["options"]["include_weak"]["adds_high_alerts"] == 2
    assert catalog_bulk.plan_high(plan, {}) == (1, True)
    assert catalog_bulk.plan_high(plan, {"include_weak": True}) == (3, True)


def test_a_grid_that_does_not_answer_the_count_makes_it_unknown(client: TestClient) -> None:
    """The health probe can state a grid that is up when one read fails."""
    seed(client, "own-1", RULE)
    _cluster(client, 24)
    grid(client).down = True
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert (plan["alerts"], plan["alerts_known"]) == (1, False)
    assert (plan["high_alerts"], plan["high_alerts_known"]) == (1, False)


def test_the_weak_option_adds_the_alerts_that_the_press_writes(client: TestClient) -> None:
    """The option adds the open alerts of the machine pair of the weak false positive."""
    seed(client, "own-1", RULE)
    seed(client, "weak-1", RULE, reason="below_threshold", confidence=0.5, src_ip="198.51.100.77")
    grid(client).add("weak-1", src="198.51.100.77")
    _cluster(client, 2)
    for i in range(3):
        grid(client).add(f"weak-pair-{i}", src="198.51.100.77")
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert plan["alerts"] == 3
    assert plan["options"]["include_weak"]["adds_alerts"] == 4


def test_a_rule_after_the_spent_cap_waits_for_the_next_press(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(client, "own-1", RULE)
    _cluster(client, 6)
    seed(client, "later-1", RULES[0])
    monkeypatch.setattr(rule_handler, "ACK_ALERT_CAP", 3)
    answer = preview(client, ids=[{"type": "rule", "id": RULE}, {"type": "rule", "id": RULES[0]}])
    # The plan states the rule that the press reaches, and the one that waits.
    plan = plan_of(answer, "acknowledge")
    assert (plan["applies"], plan["alerts"]) == (1, 3)
    assert plan["skips"] == [{"reason": "over_cap", "count": 1}]
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    # The cluster of the first rule spent the cap: the second rule got no replay.
    assert len(write.calls) == 3  # type: ignore[attr-defined]
    assert [(s["id"], s["reason"]) for s in press["skipped"]] == [(RULES[0], "over_cap")]
    assert not grid(client).acked("later-1")
    assert audit(client).kinds().count("rule_decision_made") == 1


def test_a_rule_over_the_alert_cap_takes_the_cap(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for i in range(3):
        seed(client, f"big-{i}", RULES[0])
    monkeypatch.setattr(rule_handler, "ACK_ALERT_CAP", 2)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "acknowledge")
    assert plan["applies"] == 1
    assert plan["alerts"] == 2
    assert plan["skips"] == []
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge").json()["press_id"])
    assert press["done"] == 1
    assert len(write.calls) == 2  # type: ignore[attr-defined]
    # The third false positive stays open for the next press.
    items = client.get("/api/v1/needs-you/items?type=rule").json()["items"]
    assert [(i["title"], i["count"]) for i in items] == [(RULES[0], 1)]


def test_the_weak_option_states_the_alerts_under_the_cap(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(client, "strong-1", RULES[0])
    seed(client, "weak-1", RULES[0], reason="below_threshold", confidence=0.5)
    seed(client, "weak-2", RULES[0], reason="below_threshold", confidence=0.5)
    monkeypatch.setattr(rule_handler, "ACK_ALERT_CAP", 2)
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert plan["alerts"] == 1
    # The option adds one alert, up to the cap of 2, and no rule. Before the
    # cap it adds both weak alerts.
    assert plan["options"]["include_weak"] == {
        "adds_items": 0,
        "adds_alerts": 1,
        "adds_alerts_total": 2,
        "adds_high_alerts": 0,
        # The cap cuts the alerts, and some of them are high.
        "high_alerts_known": False,
    }


def test_a_rule_over_the_store_cap_archives_the_cap(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for i in range(3):
        seed(client, f"old-{i}", RULES[0], days_ago=40)
    monkeypatch.setattr(rule_handler, "STORE_CAP", 2)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "archive")
    assert plan["applies"] == 1
    assert plan["skips"] == []
    assert plan["options"] == {"investigations": 2, "investigations_total": 3}
    press = execute(client, answer, "archive", reason="old_no_action").json()
    assert press["done"] == 1
    assert len(archived(client)) == 2


def test_the_dismiss_plan_holds_the_cap_of_the_inner_calls(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for n, rule in enumerate(RULES):
        seed(client, f"ev-{n}", rule)
    monkeypatch.setattr(rule_handler, "INNER_CALL_CAP", 2)
    monkeypatch.setattr(bulk_verbs, "INNER_CALL_CAP", 2)
    answer = preview(client, **rules_filter())
    plan = plan_of(answer, "dismiss")
    assert plan["applies"] == 2
    assert plan["skips"] == [{"reason": "over_cap", "count": 1}]
    press = execute(client, answer, "dismiss").json()
    assert press["done"] == 2
    assert press["held_back"] == 0
    assert [s["reason"] for s in press["skipped"]] == ["over_cap"]
    assert press["cause"] != "inner_call_cap"
    assert sum(_left_open(client, rule) for rule in RULES) == 2


def test_a_rule_that_refuses_standing_costs_one_inner_call(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A true positive of the rule that stands refuses the standing decision."""
    seed(client, "ev-1", RULES[0])
    seed(client, "ev-tp", RULES[0], verdict="true_positive", src_ip="192.0.2.77")
    answer = preview(client, **rules_filter())
    assert "standing" in plan_of(answer, "acknowledge")["options"]
    monkeypatch.setattr(bulk_verbs, "INNER_CALL_CAP", 1)
    with patch(WRITE_PATH, writer(client)):
        res = execute(client, answer, "acknowledge", options={"standing": True})
        press = wait(client, res.json()["press_id"])
    assert press["done"] == 1, press
    assert press["held_back"] == 0

    async def decisions(maker: Any) -> list[str]:
        async with maker() as db:
            return [row.decision for row in await rd_store.history(db, RULES[0])]

    assert run(client, decisions) == ["acknowledge"]


def test_the_undo_of_dismiss_leaves_a_later_decision(client: TestClient) -> None:
    seed(client, "ev-1", RULES[0])
    press = execute(client, preview(client, **rules_filter()), "dismiss").json()
    assert press["done"] == 1
    key = rd.rule_key(RULES[0])
    # An analyst ends the decision of the press, then leaves the rule open again.
    res = client.post(
        f"/api/v1/rule-decisions/{key}/end", json={"decision": "leave_open"}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    res = client.post(
        f"/api/v1/rule-decisions/{key}",
        json={"decision": "leave_open", "note": "a later decision"},
        headers=ORIGIN,
    )
    assert res.status_code == 202, res.text
    undo = client.post(f"/api/v1/bulk/presses/{press['press_id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert undo.json()["done"] == 0
    assert [s["reason"] for s in undo.json()["skipped"]] == ["changed"]
    assert _left_open(client, RULES[0])


def test_a_decision_writes_no_more_than_its_budget(client: TestClient) -> None:
    """The route takes ``maxAlerts`` and the background work holds it."""
    seed(client, "own-1", RULE)
    _cluster(client, 6)
    write = writer(client)
    with patch(WRITE_PATH, write):
        res = client.post(
            f"/api/v1/rule-decisions/{rd.rule_key(RULE)}",
            json={"decision": "acknowledge", "maxAlerts": 4},
            headers=ORIGIN,
        )
        assert res.status_code == 202, res.text
    assert len(write.calls) == 4  # type: ignore[attr-defined]

    async def detail(maker: Any) -> dict[str, Any]:
        async with maker() as db:
            row = (await rd_store.history(db, RULE))[0]
            return dict(row.detail or {})

    found = run(client, detail)
    assert found["max_alerts"] == 4
    assert found["over_budget"] == 3
    made = [p for k, p, _m in audit(client).records if k == "rule_decision_made"]
    assert made[-1]["max_alerts"] == 4


# ── The count of the row button (review 2026-12-15) ──────────────────────────


def _rule_item(client: TestClient, rule: str) -> dict[str, Any]:
    res = client.get("/api/v1/needs-you/items", headers=ORIGIN)
    assert res.status_code == 200, res.text
    found: dict[str, Any] = next(
        i for i in res.json()["items"] if i["type"] == "rule" and i["title"] == rule
    )
    return found


def test_the_row_count_of_a_rule_equals_its_plan(client: TestClient) -> None:
    """A true positive that stands keeps the false positives of its machines out of both."""
    for i in range(3):
        seed(client, f"ev-fp-{i}", RULES[0])
    seed(client, "ev-fp-other", RULES[0], src_ip="192.0.2.77", dest_ip="203.0.113.77")
    seed(client, "ev-tp", RULES[0], verdict="true_positive")
    item = _rule_item(client, RULES[0])
    plan = plan_of(preview(client, **rules_filter(rules=[RULES[0]])), "acknowledge")
    assert (item["count"], item["confident"]) == (4, 4)
    assert plan["alerts"] == 1
    assert item["acknowledges"] == plan["alerts"]


def test_the_row_count_equals_the_plan_with_no_true_positive(client: TestClient) -> None:
    """POSITIVE CONTROL: with no true positive, the row counts each confident false positive."""
    for i in range(3):
        seed(client, f"ev-fp-{i}", RULES[0])
    seed(client, "weak-1", RULES[0], reason="below_threshold", confidence=0.5)
    item = _rule_item(client, RULES[0])
    plan = plan_of(preview(client, **rules_filter(rules=[RULES[0]])), "acknowledge")
    assert item["acknowledges"] == plan["alerts"] == 3


def test_the_dismiss_plan_skips_a_rule_with_a_true_positive_that_stands(
    client: TestClient,
) -> None:
    """Dogfood 2026-12-16: "Dismiss 1 rule" on a rule that the route then refused.

    The route refuses the decision leave_open with 409 rule_has_true_positive.
    The plan now counts such a rule as a skip with the hint of the route, so
    the label states only the rules that the press dismisses.
    """
    seed(client, "ev-fp-0", RULES[0])
    seed(client, "ev-tp", RULES[0], verdict="true_positive")
    seed(client, "ev-fp-1", RULES[1])
    plan = plan_of(preview(client, **rules_filter()), "dismiss")
    assert plan["applies"] == 1
    assert {"reason": "rule_has_true_positive", "count": 1} in plan["skips"]
    answer = preview(client, **rules_filter())
    res = execute(client, answer, "dismiss")
    assert res.status_code in (200, 202), res.text
    press = wait(client, res.json()["press_id"])
    assert press["done"] == 1
    (skip,) = press["skipped"]
    assert (skip["id"], skip["reason"]) == (RULES[0], "rule_has_true_positive")
    assert skip["hint"] == "This rule holds a true positive verdict that stands."
    assert _left_open(client, RULES[1])
    assert not _left_open(client, RULES[0])


def test_control_the_dismiss_plan_counts_each_rule_with_no_true_positive(
    client: TestClient,
) -> None:
    """POSITIVE CONTROL: no true positive, each rule counts."""
    seed(client, "ev-fp-0", RULES[0])
    seed(client, "ev-fp-1", RULES[1])
    plan = plan_of(preview(client, **rules_filter()), "dismiss")
    assert plan["applies"] == 2
    assert not any(s["reason"] == "rule_has_true_positive" for s in plan["skips"])


@pytest.fixture
def client_off(settings_kratos: Settings) -> Iterator[TestClient]:
    """The app with the setting of the automatic acknowledge off."""
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": False}))


def test_the_standing_option_states_that_automatic_acknowledge_is_off(
    client_off: TestClient,
) -> None:
    """Dogfood 2026-12-16: with the setting off the option was absent with no reason."""
    from soc_ai.api.webui.routes_rule_decisions import AUTO_ACK_OFF_WHY

    seed(client_off, "ev-0", RULES[0])
    plan = plan_of(preview(client_off, **rules_filter()), "acknowledge")
    assert plan["options"]["standing"] == {"disabled": AUTO_ACK_OFF_WHY}
    # The setting is the first reason, also under a window.
    windowed = plan_of(
        preview(client_off, **rules_filter(newer_than_minutes=60 * 24 * 7)), "acknowledge"
    )
    assert windowed["options"]["standing"] == {"disabled": AUTO_ACK_OFF_WHY}


def test_control_the_standing_option_is_offered_with_the_setting_on(client: TestClient) -> None:
    """POSITIVE CONTROL: the setting on, no window, the option applies."""
    seed(client, "ev-0", RULES[0])
    plan = plan_of(preview(client, **rules_filter()), "acknowledge")
    assert plan["options"]["standing"] == {}


def test_the_row_and_the_plan_state_the_false_positives_on_true_positive_machines(
    client: TestClient,
) -> None:
    """Dogfood 2026-12-16: "12 with checked evidence" and "Acknowledge 9 alerts" with no reason.

    The row and the plan state the false positives with checked evidence that
    the button leaves out because they are on the machines of a true positive.
    """
    for i in range(3):
        seed(client, f"ev-fp-{i}", RULES[0])
    seed(client, "ev-fp-other", RULES[0], src_ip="192.0.2.77", dest_ip="203.0.113.77")
    seed(client, "ev-tp", RULES[0], verdict="true_positive")
    item = _rule_item(client, RULES[0])
    plan = plan_of(preview(client, **rules_filter(rules=[RULES[0]])), "acknowledge")
    assert (item["confident"], item["acknowledges"]) == (4, 1)
    assert item["onTruePositive"] == 3
    assert plan["on_true_positive"] == 3


def test_control_no_true_positive_states_no_false_positive_on_its_machines(
    client: TestClient,
) -> None:
    """POSITIVE CONTROL: no true positive, nothing on its machines."""
    for i in range(2):
        seed(client, f"ev-fp-{i}", RULES[0])
    item = _rule_item(client, RULES[0])
    plan = plan_of(preview(client, **rules_filter(rules=[RULES[0]])), "acknowledge")
    assert item["onTruePositive"] == 0
    assert plan["on_true_positive"] == 0
