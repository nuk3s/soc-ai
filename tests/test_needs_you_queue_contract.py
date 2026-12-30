"""The contract of the Needs you queue (lab round 2026-11-22, lane queue).

QU1: a row carries the bottom line of the verdict and each action it can
execute. QU2: the queue has two parts and two age groups. QU4: a row of a
hunt finding shows the direction of its anchor flow. The data is synthetic:
placeholder addresses, names and rule names.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui import routes_actions, routes_alerts, routes_analytics
from soc_ai.api.webui.needs_you_facts import UntriagedGroups

from tests.test_campaign_facts import (
    LEASED,
    OUTSIDE,
    TARGET,
    seed_hosts,
    seed_hunt,
    seed_run,
)
from tests.test_needs_you_items_facts import (
    _GROUPS,
    _by_id,
    _context,
    _do,
    _escalate,
    _items,
    client,
)

__all__ = ["client"]


def _ack(alert_id: str) -> dict[str, Any]:
    return {
        "tool_name": "ack_alert",
        "tool_args": {"alert_id": alert_id},
        "rationale": "Close the alert.",
    }


def _detail(client: TestClient, run_id: str) -> dict[str, Any]:
    res = client.get(f"/api/v1/investigations/{run_id}")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


# ── QU1. The bottom line and each action ──────────────────────────────────


def test_a_row_states_the_headline_of_the_investigation_page(client: TestClient) -> None:
    """B27: the row held the verdict and no reason. The row and the page read one function."""

    async def work(db: Any) -> tuple[str, str]:
        await seed_hosts(db)
        tp = await seed_run(
            db,
            "alert-h1",
            src=LEASED,
            dst=OUTSIDE,
            context=_context("alert-h1", LEASED, OUTSIDE, "High"),
            report={
                "recommended_actions": _escalate("alert-h1"),
                "rationale": "laptop-1 uploaded a web shell to the outside address.",
            },
        )
        nmi = await seed_run(
            db,
            "alert-h2",
            src=OUTSIDE,
            dst=OUTSIDE,
            verdict="needs_more_info",
            report={"rationale": "No record shows whether the session carried data."},
        )
        return tp, nmi

    tp, nmi = _do(client, work)
    items = _by_id(_items(client))
    for run in (tp, nmi):
        assert items[run]["headline"]
        assert items[run]["headline"] == _detail(client, run)["rationale"]


def test_a_row_carries_each_action_with_the_keys_of_the_execute_route(
    client: TestClient,
) -> None:
    async def work(db: Any) -> str:
        await seed_hosts(db)
        return await seed_run(
            db,
            "alert-a1",
            src=LEASED,
            dst=OUTSIDE,
            context=_context("alert-a1", LEASED, OUTSIDE, "High"),
            report={"recommended_actions": [*_escalate("alert-a1"), _ack("alert-a1")]},
        )

    run = _do(client, work)
    item = _by_id(_items(client))[run]
    escalate, ack = item["actions"]
    assert escalate == {
        "investigationId": run,
        "index": 0,
        "actionId": escalate["actionId"],
        "type": "escalate",
        "label": "Escalate to case",
        "writes": "Opens a case in Security Onion.",
        "target": escalate["target"],
        "targetType": "alert",
        "alertCount": 1,
        "alertCountFromScope": False,
        "executable": True,
        "reason": None,
    }
    assert escalate["actionId"]
    # The ack writes the group plan of the execute route. The grid decides
    # the count, and the scope route states it before the press.
    assert ack["index"] == 1
    assert ack["type"] == "ack"
    assert ack["label"] == "Acknowledge"
    assert ack["alertCount"] is None
    assert ack["alertCountFromScope"] is True
    assert ack["writes"] == (
        f"Acknowledges the alerts of this rule from {routes_actions._GROUP_ACK_RANGE_LABEL} "
        "in Security Onion."
    )
    # The one action of the older console keeps the largest effect.
    assert item["action"]["label"] == "Escalate to case"


def test_a_dismissed_action_and_an_item_with_no_action_carry_none(client: TestClient) -> None:
    """NEGATIVE CONTROL. A dismissed action is no action of the row. A verdict that
    needs more info, a lead and the alert groups carry no executable action."""

    async def work(db: Any) -> tuple[str, str]:
        await seed_hosts(db)
        dismissed = await seed_run(
            db,
            "alert-d1",
            src=LEASED,
            dst=OUTSIDE,
            report={"recommended_actions": [*_escalate("alert-d1"), _ack("alert-d1")]},
            events=[
                {
                    "kind": "action_dismissed",
                    "payload": {"index": 1, "tool_name": "ack_alert", "by": "analyst"},
                }
            ],
        )
        nmi = await seed_run(db, "alert-d2", src=OUTSIDE, dst=OUTSIDE, verdict="needs_more_info")
        return dismissed, nmi

    dismissed, nmi = _do(client, work)
    body = _items(client, groups=UntriagedGroups(4))
    items = _by_id(body)
    assert [a["type"] for a in items[dismissed]["actions"]] == ["escalate"]
    assert items[nmi]["actions"] == []
    assert items["alerts"]["actions"] == []
    assert items["alerts"]["headline"] is None


def test_a_finding_case_and_a_comment_state_no_fixed_count() -> None:
    """The case of a finding attaches its cited alerts, which the grid decides. A
    comment writes to a case and to no alert."""
    from soc_ai.api.webui._timeline import WaitingActionOut

    class Run:
        id = "run-1"
        rule_name = "Finding title"

    waiting = [
        WaitingActionOut(
            id="a", index=0, type="escalate", label="Escalate to case", targetType="finding"
        ),
        WaitingActionOut(id="b", index=1, type="comment", label="Add comment", targetType="case"),
        # NEGATIVE CONTROL: the escalate that waits on "Try again" is no row action.
        WaitingActionOut(
            id="c",
            index=2,
            type="escalate",
            label="Escalate to case",
            targetType="finding",
            retry=True,
        ),
    ]
    finding, comment = ny_facts.row_actions(Run(), waiting)
    assert (finding.alertCount, finding.alertCountFromScope) == (None, True)
    assert finding.writes == "Opens a case in Security Onion from the stored finding."
    assert (comment.alertCount, comment.alertCountFromScope) == (None, False)


def test_the_ack_of_a_run_with_no_rule_writes_its_one_alert() -> None:
    """The execute route writes the one alert when the run names no rule."""
    from soc_ai.api.webui._timeline import WaitingActionOut

    class Run:
        id = "run-2"
        rule_name = None

    (ack,) = ny_facts.row_actions(
        Run(), [WaitingActionOut(id="a", index=0, type="ack", label="Acknowledge")]
    )
    assert (ack.alertCount, ack.alertCountFromScope) == (1, False)
    assert ack.writes == "Acknowledges the alert in Security Onion."


# ── QU2. Two parts and two age groups ─────────────────────────────────────


def test_each_item_states_its_part_and_its_age_and_this_week_comes_first(
    client: TestClient,
) -> None:
    """B15: the top rows read "Waits for 139 days" above the true positives of the day."""

    async def work(db: Any) -> dict[str, str]:
        await seed_hosts(db)
        return {
            "old_tp": await seed_run(
                db,
                "alert-o1",
                src=LEASED,
                dst=OUTSIDE,
                event_hours_ago=24 * 30,
                report={"impact": "succeeded"},
            ),
            "new_tp": await seed_run(db, "alert-n1", src=LEASED, dst=OUTSIDE, event_hours_ago=2),
            "new_nmi": await seed_run(
                db, "alert-n2", src=OUTSIDE, dst=OUTSIDE, verdict="needs_more_info"
            ),
        }

    runs = _do(client, work)
    body = _items(client, groups=UntriagedGroups(5))
    order = [(i["id"], i["part"], i["ageGroup"]) for i in body["items"]]
    assert order == [
        (runs["new_tp"], "threat", "week"),
        (runs["new_nmi"], "threat", "week"),
        # The alert groups count the last 7 days, so the item is of this week.
        ("alerts", "housekeeping", "week"),
        # The old true positive states the worst impact and came first before.
        (runs["old_tp"], "threat", "older"),
    ]


def test_the_cap_cuts_the_old_items_first() -> None:
    """NEGATIVE CONTROL on the path the guard would miss: an old threat item with the
    worst impact sorts after a housekeeping item of this week."""

    def item(**over: Any) -> SimpleNamespace:
        base = {
            "type": "investigation",
            "id": "x",
            "verdict": "true_positive",
            "impact": None,
            "severity": None,
            "eventAt": None,
            "ageGroup": "week",
            "confident": 0,
        }
        return SimpleNamespace(**{**base, **over})

    old_tp = item(id="old", impact="succeeded", severity="critical", ageGroup="older")
    new_rule = item(type="rule", id="r", verdict="false_positive", confident=1)
    new_campaign = item(type="campaign", id="c")
    new_tp = item(id="new")
    ordered = sorted([old_tp, new_rule, new_tp, new_campaign], key=ny_facts.order_key)
    assert [i.id for i in ordered] == ["c", "new", "r", "old"]
    # Inside an age group the severity decides, and not the type (P-05).
    old_campaign = item(type="campaign", id="oc", ageGroup="older")
    assert sorted([old_tp, old_campaign], key=ny_facts.order_key) == [old_tp, old_campaign]


def test_the_age_group_reads_the_newest_event() -> None:
    now = datetime(2026, 11, 22, 12, 0, tzinfo=UTC)
    week = (now - timedelta(days=7)).isoformat()
    past = (now - timedelta(days=7, minutes=1)).isoformat()
    assert ny_facts.age_group(week, now) == "week"
    assert ny_facts.age_group(past, now) == "older"
    # NEGATIVE CONTROL: no event time is no event of this week.
    assert ny_facts.age_group(None, now) == "older"
    assert ny_facts.window_age_group(routes_alerts.NEEDS_YOU_ALERT_RANGE) == "week"
    assert ny_facts.window_age_group("30d") == "older"
    assert ny_facts.window_age_group("all") == "older"


def test_the_two_part_counts_add_up_to_the_decisions(client: TestClient) -> None:
    async def work(db: Any) -> None:
        await seed_hosts(db)
        await seed_run(db, "alert-c1", src=LEASED, dst=OUTSIDE)
        await seed_run(db, "alert-c2", src=OUTSIDE, dst=OUTSIDE, verdict="needs_more_info")

    _do(client, work)
    with patch(_GROUPS, AsyncMock(return_value=UntriagedGroups(3))):
        body = client.get("/api/v1/needs-you").json()
    assert (body["threat_decisions"], body["housekeeping_decisions"]) == (2, 3)
    assert body["threat_decisions"] + body["housekeeping_decisions"] == body["decisions"]


def test_the_two_parts_split_the_decision_parts_and_leave_the_review_out() -> None:
    """NEGATIVE CONTROL. Each decision part is in one part. The shadow hits are review."""
    threat, housekeeping = set(ny_facts.THREAT_COUNT_PARTS), set(ny_facts.HOUSEKEEPING_COUNT_PARTS)
    assert threat | housekeeping == set(routes_analytics.DECISION_PARTS)
    assert not threat & housekeeping
    assert routes_analytics.REVIEW_PART not in threat | housekeeping
    # A part that the server could not read counts 0, as in the decisions.
    assert ny_facts.part_counts({"campaigns": None, "rules_waiting": 2}) == (0, 2)


# ── QU4. The direction of a hunt finding ──────────────────────────────────

_HUNT = "01JHUNTQUEUE0000000000004"


def _finding_run(client: TestClient, src: str | None, dst: str | None, ends: Any) -> str:
    """A true positive of a finding that names laptop-1 alone, on an anchor flow.

    ``ends`` is the stored ends of the report, by the rule of finding_ends:
    the host that the finding names is the victim.
    """

    async def work(db: Any) -> str:
        await seed_hosts(db)
        await seed_hunt(
            db,
            _HUNT,
            report={
                "findings": [
                    {
                        "title": "SSH sessions to a new outside host",
                        "detail": "laptop-1 opened 12 SSH sessions to the outside address.",
                        "hosts": [LEASED],
                        "citations": [],
                    }
                ]
            },
        )
        return await seed_run(
            db, "doc-anchor-1", src=src, dst=dst, finding=(_HUNT, 0), report={"ends": ends}
        )

    run: str = _do(client, work)
    return run


def _list_row(client: TestClient, run: str) -> dict[str, Any]:
    rows = client.get("/api/v1/investigations?limit=50").json()["rows"]
    (row,) = [r for r in rows if r["id"] == run]
    return dict(row)


def test_a_finding_row_shows_the_direction_of_the_anchor_flow(client: TestClient) -> None:
    """B5: the row read "outside address, arrow, laptop-1" for an outbound flow of laptop-1."""
    stored = {"source": OUTSIDE, "target": LEASED}
    run = _finding_run(client, LEASED, OUTSIDE, stored)
    item = _by_id(_items(client))[run]
    assert [m["address"] for m in item["machines"]] == [LEASED, OUTSIDE]
    assert item["machinesDirected"] is True
    # The Investigations list states the same direction, from the same function.
    row = _list_row(client, run)
    assert (row["host"], row["dst"]) == (LEASED, OUTSIDE)
    # The direction block of the investigation page states it too.
    finding = _detail(client, run)["promotedFinding"]
    assert (finding["source"], finding["target"]) == (LEASED, OUTSIDE)
    # NEGATIVE CONTROL. The stored ends and the ends of the finding stay as
    # they were: the campaign rules read them.
    assert (finding["attacker"], finding["victim"]) == (OUTSIDE, LEASED)

    async def ends(db: Any) -> Any:
        from soc_ai.store.models import Investigation

        found = await db.get(Investigation, run)
        return found.report["ends"]

    assert _do(client, ends) == stored


def test_a_finding_row_with_no_flow_direction_shows_no_arrow(client: TestClient) -> None:
    """NEGATIVE CONTROL. An anchor with one end holds no direction: the stored
    ends name the machine, and the row draws no arrow."""
    run = _finding_run(client, LEASED, None, {"source": None, "target": LEASED})
    item = _by_id(_items(client))[run]
    assert item["machinesDirected"] is False
    finding = _detail(client, run)["promotedFinding"]
    assert (finding["source"], finding["target"]) == (None, None)


def test_a_finding_on_an_anchor_between_other_machines_shows_no_arrow(
    client: TestClient,
) -> None:
    """NEGATIVE CONTROL. An anchor flow that names no host of the finding is no flow
    of the finding: the list names the host of the finding, and so does the row."""
    run = _finding_run(client, OUTSIDE, TARGET, {"source": None, "target": LEASED})
    item = _by_id(_items(client))[run]
    assert item["machinesDirected"] is False
    assert [m["address"] for m in item["machines"]] == [LEASED]
    assert _list_row(client, run)["findingHosts"] == [LEASED]
