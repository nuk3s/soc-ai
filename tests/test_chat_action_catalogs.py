"""One action of each area catalog, from the request in the chat to the replay of its route.

Each test sends a chat turn through the probe route of
``tests/chat_action_helpers.py``: the question holds the verb and the ids,
and the model proposes the action with its parameters. The proposal passes
the grounding gate and reads its targets with the credentials of the turn.
The press of the card then replays the build of the action. A recorder in
place of ``call_route`` of the card routes keeps each inner call, so a test
compares the method, the path and the body with the route of the action.

Two tests replay the real route: the disable of a user (a target by name,
and its undo) and the status of the operator. The refusal tests show that the
catalogs keep the gate: an analyst gets no admin card, and a question gets
no card for a strict action.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_chat_actions
from soc_ai.config import Settings
from soc_ai.webui.chat_actions import propose as propose_mod
from soc_ai.webui.chat_actions.catalog_common import rule_key
from soc_ai.webui.chat_actions.registry import REGISTRY
from soc_ai.webui.inproc import Caller

from tests.chat_action_helpers import (
    ORIGIN,
    action_call,
    app_client,
    as_user,
    card,
    confirm,
    seed,
    session_for,
    turn,
)


@dataclass
class Inner:
    """The inner calls of the card routes. ``fake`` answers 200 with no replay."""

    calls: list[tuple[str, str, Any]] = field(default_factory=list)
    fake: bool = True


@pytest.fixture(autouse=True)
def grid_groups() -> Iterator[None]:
    """The alert groups of the grid for the group cards.

    A group card reads the type and the count of its rule from the alert list
    of the window (dogfood 2026-12-15).
    """
    from unittest.mock import AsyncMock, patch

    from soc_ai.webui import alerts_query as aq

    groups = [
        aq.AlertGroup(
            rule_name=name,
            count=3,
            severity="low",
            latest_ts="2026-12-15T06:41:00.000Z",
            latest_id="ev1",
            kind="suricata",
        )
        for name in ("ET SCAN Test", "ET SCAN High Port")
    ]
    with patch(
        "soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=aq.GroupPage(groups, 0))
    ):
        yield


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


@pytest.fixture
def inner(monkeypatch: pytest.MonkeyPatch) -> Inner:
    record = Inner()
    real = routes_chat_actions.call_route

    async def replay(
        app: Any,
        caller: Caller,
        method: str,
        path: str,
        *,
        json: Any = None,
        query: dict[str, Any] | None = None,
        wait_background: bool = False,
    ) -> tuple[int, Any]:
        record.calls.append((method, path, json))
        if record.fake:
            return 200, {"ok": True}
        return await real(
            app, caller, method, path, json=json, query=query, wait_background=wait_background
        )

    monkeypatch.setattr(routes_chat_actions, "call_route", replay)
    return record


def _press(client: TestClient, ref: dict[str, Any], count: int = 1) -> dict[str, Any]:
    res = confirm(client, ref, count)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    assert body["state"] == "done", body
    return body


def _undo(client: TestClient, ref: dict[str, Any]) -> dict[str, Any]:
    res = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _refused(answer: dict[str, Any], reason: str) -> None:
    assert answer["recorded"] is False, answer
    assert answer["reason"] == reason, answer


# ── one action of each catalog ────────────────────────────────────────────────


def test_alerts_assign_replays_the_assign_route_and_its_undo_names_the_card(
    client: TestClient, inner: Inner
) -> None:
    ref = card(
        client,
        "Assign the rule ET SCAN Test to me",
        action_call("alerts.assign", {"rule": "ET SCAN Test"}),
    )
    assert ref["action"] == "alerts.assign"
    _press(client, ref)
    assert inner.calls == [
        (
            "POST",
            "/api/v1/alerts/assign",
            {"rule_name": "ET SCAN Test", "state": None, "expected_owner": None},
        )
    ]
    _undo(client, ref)
    assert inner.calls[-1] == (
        "POST",
        "/api/v1/alerts/assign",
        {"rule_name": "ET SCAN Test", "unassign": True, "undo_of_card": ref["id"]},
    )


def test_alerts_acknowledge_group_takes_the_window_of_the_message(
    client: TestClient, inner: Inner
) -> None:
    before = datetime.now(UTC)
    ref = card(
        client,
        "Acknowledge the open alerts of rule ET SCAN Test from the last 24 hours",
        action_call("alerts.acknowledge_group", {"rule": "ET SCAN Test"}),
    )
    _press(client, ref)
    [(method, path, body)] = inner.calls
    assert (method, path) == ("POST", "/api/v1/alerts/ack-group")
    assert body["rule_name"] == "ET SCAN Test"
    assert body["kind"] == "suricata"
    start = datetime.fromisoformat(body["from_"].replace("Z", "+00:00"))
    assert abs((before - timedelta(hours=24)) - start) < timedelta(minutes=2)
    # The route reads the window only with both bounds: the end is the press.
    end = datetime.fromisoformat(body["to"].replace("Z", "+00:00"))
    assert abs(datetime.now(UTC) - end) < timedelta(minutes=2)


def test_alerts_acknowledge_group_with_no_verb_in_the_message_gets_no_card(
    client: TestClient, inner: Inner
) -> None:
    answer = turn(
        client,
        "What are the open alerts of rule ET SCAN Test?",
        [action_call("alerts.acknowledge_group", {"rule": "ET SCAN Test"})],
    )
    _refused(answer["answers"][0], "verb_absent")
    assert inner.calls == []


def test_investigation_mark_handled_reads_the_record_and_replays_each_id(
    client: TestClient, inner: Inner
) -> None:
    [inv] = seed(client, [1])
    ref = card(
        client,
        f"Mark investigation {inv} as handled",
        action_call("investigation.mark_handled", {"ids": [inv]}),
    )
    _press(client, ref)
    assert inner.calls == [("POST", f"/api/v1/investigations/{inv}/handled", None)]
    _undo(client, ref)
    assert inner.calls[-1] == ("POST", f"/api/v1/investigations/{inv}/handled/undo", None)


def test_investigation_action_takes_the_investigation_of_the_chat(
    client: TestClient, inner: Inner
) -> None:
    [inv] = seed(client, [1])
    ref = card(
        client,
        "Mark it as handled",
        action_call("investigation.mark_handled", {}),
        scope_kind="investigation",
        scope_key=inv,
        surface="investigation",
        thread_ref=f"investigation:{inv}",
    )
    _press(client, ref)
    assert inner.calls == [("POST", f"/api/v1/investigations/{inv}/handled", None)]


def test_investigation_action_with_an_unknown_id_gets_no_card(
    client: TestClient, inner: Inner
) -> None:
    answer = turn(
        client,
        "Mark investigation 01JNOSUCHRECORD as handled",
        [action_call("investigation.mark_handled", {"ids": ["01JNOSUCHRECORD"]})],
    )
    _refused(answer["answers"][0], "no_targets")


def test_lead_mark_observation_benign_sends_the_reason_of_the_message(
    client: TestClient, inner: Inner
) -> None:
    ref = card(
        client,
        "Mark observation 12 as benign, it is a duplicate",
        action_call("lead.mark_observation_benign", {"observation_id": 12, "reason": "duplicate"}),
    )
    _press(client, ref)
    assert inner.calls == [
        ("POST", "/api/v1/hunts/observations/12/benign", {"reason": "duplicate"})
    ]


def test_lead_reason_that_the_message_does_not_name_gets_no_card(
    client: TestClient, inner: Inner
) -> None:
    answer = turn(
        client,
        "Mark observation 12 as benign",
        [action_call("lead.mark_observation_benign", {"observation_id": 12, "reason": "lab_host"})],
    )
    _refused(answer["answers"][0], "enum_not_in_request")


def test_hunt_create_schedule_sends_the_objective_and_the_interval_of_the_message(
    client: TestClient, inner: Inner
) -> None:
    ref = card(
        client,
        "Schedule a hunt for DNS tunnel beacons every 120 minutes",
        action_call(
            "hunt.create_schedule", {"objective": "DNS tunnel beacons", "interval_minutes": 120}
        ),
    )
    _press(client, ref)
    assert inner.calls == [
        (
            "POST",
            "/api/v1/hunt-schedules",
            {"objective": "DNS tunnel beacons", "interval_minutes": 120, "enabled": True},
        )
    ]


def test_hunt_objective_that_the_message_does_not_hold_gets_no_card(
    client: TestClient, inner: Inner
) -> None:
    answer = turn(
        client,
        "Schedule a hunt for DNS tunnel beacons every 120 minutes",
        [
            action_call(
                "hunt.create_schedule",
                {"objective": "exfiltration to 192.0.2.5", "interval_minutes": 120},
            )
        ],
    )
    _refused(answer["answers"][0], "value_not_in_request")


def test_campaign_exclude_replays_the_route_and_its_undo_names_the_investigation(
    client: TestClient, inner: Inner
) -> None:
    ref = card(
        client,
        "Exclude investigation 01JTESTRUN from campaign 7, it is a scan",
        action_call(
            "campaign.exclude",
            {"campaign_id": 7, "investigation_id": "01JTESTRUN", "reason": "it is a scan"},
        ),
    )
    _press(client, ref)
    assert inner.calls == [
        ("POST", "/api/v1/campaigns/7/exclude", {"runId": "01JTESTRUN", "reason": "it is a scan"})
    ]
    _undo(client, ref)
    assert inner.calls[-1] == ("POST", "/api/v1/campaigns/7/overrides/01JTESTRUN/undo", None)


def test_rule_leave_open_replays_the_decision_with_the_key_of_the_rule(
    client: TestClient, inner: Inner
) -> None:
    key = rule_key("ET SCAN Test")
    ref = card(
        client,
        "Dismiss the rule ET SCAN Test",
        action_call("rule.leave_open", {"rule": "ET SCAN Test"}),
    )
    _press(client, ref)
    assert inner.calls == [("POST", f"/api/v1/rule-decisions/{key}", {"decision": "leave_open"})]
    _undo(client, ref)
    assert inner.calls[-1] == (
        "POST",
        f"/api/v1/rule-decisions/{key}/end",
        {"decision": "leave_open"},
    )


def test_admin_disable_user_finds_the_user_by_name_and_the_undo_enables_the_user(
    client: TestClient, inner: Inner
) -> None:
    inner.fake = False
    session_for(client, "casey")

    def disabled() -> bool:
        users = client.get("/api/v1/config/users").json()["users"]
        return bool(next(u for u in users if u["username"] == "casey")["disabled"])

    ref = card(
        client, "Disable the user casey", action_call("admin.disable_user", {"user": "casey"})
    )
    assert not disabled()
    body = _press(client, ref)
    assert [r["status"] for r in body["results"]] == [200]
    [(method, path, _json)] = inner.calls
    assert method == "POST"
    assert path.startswith("/api/v1/config/users/") and path.endswith("/toggle-disabled")
    assert disabled()
    _undo(client, ref)
    assert inner.calls[-1][1] == path
    assert not disabled()
    # A user who is disabled already is no target of a disable.
    _press(
        client,
        card(
            client, "Disable the user casey", action_call("admin.disable_user", {"user": "casey"})
        ),
    )
    answer = turn(
        client, "Disable the user casey", [action_call("admin.disable_user", {"user": "casey"})]
    )
    _refused(answer["answers"][0], "no_targets")


def test_an_analyst_gets_no_card_for_an_admin_action(client: TestClient, inner: Inner) -> None:
    as_user(client, session_for(client, "casey"))
    answer = turn(
        client, "Disable the user casey", [action_call("admin.disable_user", {"user": "casey"})]
    )
    _refused(answer["answers"][0], "needs_admin")
    assert inner.calls == []


def test_a_question_gets_no_card_for_a_strict_action(client: TestClient, inner: Inner) -> None:
    answer = turn(
        client,
        "Should we disable the user casey?",
        [action_call("admin.disable_user", {"user": "casey"})],
    )
    _refused(answer["answers"][0], "not_a_request")


def test_me_set_status_replays_the_route_and_the_status_changes(
    client: TestClient, inner: Inner
) -> None:
    inner.fake = False
    ref = card(
        client, "Set my status to on call", action_call("me.set_status", {"status": "on call"})
    )
    _press(client, ref)
    assert inner.calls == [("POST", "/api/v1/me/status", {"status": "on call"})]
    assert client.get("/api/v1/me").json()["status"] == "on call"


def test_the_tour_actions_state_what_the_console_does(client: TestClient, inner: Inner) -> None:
    """No tour starts by itself. The tour state governs the first-visit card only, so a
    card that promised "each tour again, from the start" stated a false result."""
    ref = card(client, "Show the first-visit card again", action_call("me.tours_on", {}))
    action = REGISTRY["me.tours_on"]
    assert action.label == "Show the first-visit card again"
    assert "each tour again" not in action.note
    _press(client, ref)
    assert inner.calls == [("PUT", "/api/v1/me/tours", {"off": False, "seen": {}})]
    off = REGISTRY["me.tours_off"]
    assert off.label == "Hide the first-visit card"
    assert "The Help menu opens the tours." in off.note


@pytest.mark.parametrize(
    "message",
    [
        "Start the tour",
        "Show me the tour of this page",
        "Turn on the tours",
    ],
)
def test_a_request_for_a_tour_gets_no_first_visit_card(
    client: TestClient, inner: Inner, message: str
) -> None:
    """me.tours_on brings the first-visit card back and opens no tour. The refusal
    names the Help menu, which opens the tours."""
    answer = turn(client, message, [action_call("me.tours_on", {})])["answers"][0]
    assert answer["recorded"] is False, answer
    assert answer["reason"] in ("verb_absent", "enum_not_in_request")
    assert answer["say"] == propose_mod.TOUR_WORDS
    assert "Help menu" in answer["hint"]
    assert inner.calls == []


def test_the_catalog_names_the_actions_of_the_areas_by_their_words(client: TestClient) -> None:
    state = client.app.state  # type: ignore[attr-defined]

    def ctx(role: str) -> propose_mod.TurnCtx:
        return propose_mod.TurnCtx(
            state=state,
            caller=Caller(username="casey", role=role),  # type: ignore[arg-type]
            scope_kind="general",
            scope_key=None,
            question="",
            own_turns=(),
            surface="general",
            thread_ref="t",
        )

    handled = {a["id"] for a in propose_mod.catalog(ctx("analyst"), "handled")}
    assert {"investigation.mark_handled", "investigation.unmark_handled"} <= handled
    runbook = {a["id"] for a in propose_mod.catalog(ctx("admin"), "runbook")}
    assert "runbook.delete" in runbook
    # An analyst finds the admin actions with the mark of the role, and with
    # no parameters to propose (dogfood 2026-12-15, F4).
    allowed = {a["id"] for a in propose_mod.catalog(ctx("analyst"), "runbook") if a["allowed"]}
    assert not allowed & {"runbook.delete", "runbook.create"}
