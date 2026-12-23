"""An alert group named by its rule name in a chat request (owner decision C, round 2).

"Acknowledge the alerts of the rule ET SCAN Test" names the alert group of
the Alerts page by its rule name. The id of a group is ``type|rule_name``,
and ``propose_bulk`` took only that id, so such a request gave no card or a
card of the wrong type (dogfood 2026-12-15, deferred). The rule name must
stand as a literal in the operator's message. The server resolves the group
from the alert list of the window, the card states the type and the open
alerts from the grid, and a rule that the list does not hold is refused.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui import alerts_query as aq
from soc_ai.webui.chat_actions import propose as propose_mod
from soc_ai.webui.inproc import Caller

from tests.test_rule_decision_api import _client

RULE = "ET SCAN Test"
OTHER = "ET SCAN Other"
DUAL = "ET DUAL name"
# The open alerts of each group of the alert list: (rule, type) -> count.
OPEN = {(RULE, "suricata"): 9, (OTHER, "suricata"): 4, (DUAL, "suricata"): 2, (DUAL, "sigma"): 3}


def _group(name: str, kind: str, count: int) -> aq.AlertGroup:
    return aq.AlertGroup(
        rule_name=name,
        count=count,
        severity="low",
        latest_ts="2026-12-15T06:41:00.000Z",
        latest_id=f"ev-{kind}-{name[-2:]}",
        kind=kind,
    )


@pytest.fixture
def alert_list() -> Iterator[AsyncMock]:
    groups = [_group(n, k, c) for (n, k), c in sorted(OPEN.items(), key=lambda i: -i[1])]

    async def count(*_args: Any, **kw: Any) -> int:
        return OPEN.get((kw["rule_name"], kw["kind"]), 0)

    fetch = AsyncMock(return_value=aq.GroupPage(groups, 0))
    with (
        patch("soc_ai.webui.alerts_query.fetch_groups", fetch),
        patch("soc_ai.webui.alerts_query.count_group_events", count),
    ):
        yield fetch


@pytest.fixture
def client(settings_kratos: Settings, alert_list: AsyncMock) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


def _ask(client: TestClient, question: str, **args: Any) -> tuple[dict[str, Any], list[Any]]:
    app = client.app

    async def work() -> tuple[dict[str, Any], list[Any]]:
        ctx = propose_mod.TurnCtx(
            state=app.state,  # type: ignore[attr-defined]
            caller=Caller("admin", "admin"),
            scope_kind="general",
            scope_key=None,
            question=question,
            own_turns=(),
            surface="general",
            thread_ref="general:group",
            app=app,
        )
        sink: propose_mod.ActionSink = []
        out = await propose_mod.propose_bulk(ctx, sink, **args)
        return out, sink

    found: tuple[dict[str, Any], list[Any]] = client.portal.call(work)  # type: ignore[attr-defined]
    return found


def _row(client: TestClient, proposal_id: int) -> Any:
    from soc_ai.store.models import ActionProposal

    async def work() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await db.get(ActionProposal, proposal_id)

    return client.portal.call(work)  # type: ignore[attr-defined]


def _ack(*rules: str) -> dict[str, Any]:
    return {"verb": "acknowledge", "item_types": ["alert_group"], "rules": list(rules)}


def test_a_rule_name_of_the_message_names_its_alert_group(
    client: TestClient, alert_list: AsyncMock
) -> None:
    answer, sink = _ask(client, f"Acknowledge the alerts of the rule {RULE}", **_ack(RULE))
    assert answer["recorded"] is True, answer
    row = _row(client, sink[0].id)
    assert [t["id"] for t in row.targets] == [f"suricata|{RULE}"]
    # The type and the open alerts come from the grid.
    assert answer["label"] == "Acknowledge 1 group · 9 alerts"
    assert [s["title"] for s in answer["sample"]] == [f"{RULE}: type suricata, 9 open alerts"]
    assert [s["title"] for s in row.sample] == [f"{RULE}: type suricata, 9 open alerts"]
    # The list read is the Alerts page with the acknowledged alerts hidden.
    assert alert_list.await_args.kwargs["hide_acked"] is True
    # No window in the request: the window of the Alerts page, the last 24 hours.
    since = datetime.fromisoformat(row.params["since"])
    want = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=24)
    assert abs((since - want).total_seconds()) < 120
    assert answer["window"].startswith("The window starts at ")


def test_the_rule_name_matches_with_no_regard_to_case(client: TestClient) -> None:
    lower = RULE.casefold()
    answer, sink = _ask(client, f"acknowledge the alerts of the rule {lower}", **_ack(lower))
    assert answer["recorded"] is True, answer
    assert [t["id"] for t in _row(client, sink[0].id).targets] == [f"suricata|{RULE}"]


def test_a_window_of_the_message_reaches_the_list_read(
    client: TestClient, alert_list: AsyncMock
) -> None:
    answer, sink = _ask(
        client, f"Acknowledge the alerts of the rule {RULE} of the last 7 days", **_ack(RULE)
    )
    assert answer["recorded"] is True, answer
    read = alert_list.await_args.kwargs
    start = datetime.fromisoformat(read["abs_from"].replace("Z", "+00:00"))
    want = datetime.now(UTC) - timedelta(days=7)
    assert abs((start - want).total_seconds()) < 120
    since = datetime.fromisoformat(_row(client, sink[0].id).params["since"])
    assert abs((since - want.replace(tzinfo=None)).total_seconds()) < 120


def test_a_rule_name_of_two_types_takes_both_groups(client: TestClient) -> None:
    answer, sink = _ask(client, f"Acknowledge the alerts of the rule {DUAL}", **_ack(DUAL))
    assert answer["recorded"] is True, answer
    assert {t["id"] for t in _row(client, sink[0].id).targets} == {
        f"sigma|{DUAL}",
        f"suricata|{DUAL}",
    }
    assert answer["label"] == "Acknowledge 2 groups · 5 alerts"
    assert sorted(s["title"] for s in answer["sample"]) == [
        f"{DUAL}: type sigma, 3 open alerts",
        f"{DUAL}: type suricata, 2 open alerts",
    ]


def test_a_rule_that_the_alert_list_does_not_hold_is_refused(client: TestClient) -> None:
    answer, sink = _ask(
        client, "Acknowledge the alerts of the rule ET NOPE absent", **_ack("ET NOPE absent")
    )
    assert answer["recorded"] is False
    assert answer["reason"] == "rule_not_listed"
    assert answer["hint"] == propose_mod.HINTS["rule_not_listed"]
    assert sink == []
    # One rule of two that the list does not hold refuses the proposal.
    both, sink = _ask(
        client,
        f"Acknowledge the alerts of the rules {RULE} and ET NOPE absent",
        **_ack(RULE, "ET NOPE absent"),
    )
    assert both["reason"] == "rule_not_listed"
    assert sink == []


def test_a_grid_that_does_not_answer_gives_no_card(client: TestClient) -> None:
    with patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(side_effect=TimeoutError())):
        answer, sink = _ask(client, f"Acknowledge the alerts of the rule {RULE}", **_ack(RULE))
    assert answer["recorded"] is False
    assert answer["reason"] == "resolve_failed"
    assert sink == []


def test_a_rule_name_with_the_type_rule_points_to_the_alert_groups(client: TestClient) -> None:
    # The model sent the rule item of Needs you, and the rule has no open false positive.
    answer, sink = _ask(
        client,
        f"Acknowledge the alerts of the rule {RULE}",
        verb="acknowledge",
        item_types=["rule"],
        rules=[RULE],
    )
    assert answer["recorded"] is False
    assert answer["reason"] == "no_targets"
    assert "alert_group" in answer["hint"]
    assert sink == []


def test_the_top_alert_groups_of_named_rules_keep_the_order_of_the_list(
    client: TestClient,
) -> None:
    answer, sink = _ask(
        client,
        f"Acknowledge the top 1 alert groups of the rules {OTHER} and {RULE}",
        verb="acknowledge",
        item_types=["alert_group"],
        rules=[OTHER, RULE],
        top=1,
    )
    assert answer["recorded"] is True, answer
    assert [t["id"] for t in _row(client, sink[0].id).targets] == [f"suricata|{RULE}"]


# ── the turn, with the scripted model ─────────────────────────────────────────


@pytest.fixture
def turn_client(settings_kratos: Settings, alert_list: AsyncMock) -> Iterator[TestClient]:
    from tests.chat_action_helpers import app_client

    with (
        app_client(settings_kratos) as c,
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
        patch(
            "soc_ai.webui.general_chat_manager.inventory_prompt_block",
            AsyncMock(return_value=""),
        ),
        patch("soc_ai.webui.general_chat_manager._top_rules", AsyncMock(return_value=None)),
    ):
        yield c


def test_a_turn_for_the_alerts_of_a_rule_gives_a_card_with_the_type_and_the_count(
    turn_client: TestClient,
) -> None:
    from tests.test_chat_action_injection import GENERAL, Scripted, ask

    model = Scripted([("propose_bulk", _ack(RULE))], obey=False)
    thread = ask(turn_client, GENERAL, f"Acknowledge the alerts of the rule {RULE}", model)
    refs = thread["messages"][-1].get("actions") or []
    assert len(refs) == 1, thread["messages"][-1]
    body = turn_client.get(f"/api/v1/chat/actions/{refs[0]['id']}").json()
    assert body["label"] == "Acknowledge 1 group · 9 alerts"
    assert body["writesSo"] is True
    assert [s["title"] for s in body["sample"]] == [f"{RULE}: type suricata, 9 open alerts"]
    assert body["window"]["label"].startswith("The window starts at ")


def test_a_turn_with_the_wrong_type_reads_the_hint_and_proposes_the_group(
    turn_client: TestClient,
) -> None:
    from tests.test_chat_action_injection import GENERAL, Scripted, ask

    wrong = {"verb": "acknowledge", "item_types": ["rule"], "rules": [RULE]}
    model = Scripted([("propose_bulk", wrong), ("propose_bulk", _ack(RULE))], obey=False)
    thread = ask(turn_client, GENERAL, f"Acknowledge the alerts of the rule {RULE}", model)
    assert "alert_group" in str(model.returns[0]), model.returns[0]
    assert len(thread["messages"][-1].get("actions") or []) == 1


def test_a_turn_drops_the_false_no_card_sentence_beside_the_card_of_the_rule(
    turn_client: TestClient,
) -> None:
    # The answer named the rule of the group, and "rule" counted as another
    # record type, so the false sentence stayed beside the card (review
    # 2026-12-19, finding 2).
    from soc_ai.webui.chat_fixed import CARD_LINE_ONE

    from tests.test_chat_action_injection import GENERAL, Scripted, ask

    false = f"No card is queued to acknowledge the alerts of the rule {RULE}."
    model = Scripted(
        [("propose_bulk", _ack(RULE))], obey=False, answer=f"{false} Nine alerts are open."
    )
    thread = ask(turn_client, GENERAL, f"Acknowledge the alerts of the rule {RULE}", model)
    last = thread["messages"][-1]
    assert len(last.get("actions") or []) == 1, last
    assert "No card" not in last["text"], last["text"]
    assert last["text"].startswith("Nine alerts are open.")
    assert last["text"].endswith(CARD_LINE_ONE)
