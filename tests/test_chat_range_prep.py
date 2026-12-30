"""The chat fixes of the range test before the owner test of 2026-12-21.

Each test names its finding. Each failed on ``694d68ec`` for the reason of
its finding.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.chat_action_helpers import app_client
from tests.test_chat_action_injection import GENERAL, HOST, Scripted, ask


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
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


# ── CHAT2-08: a hunt proposal is a card ──────────────────────────────────────

_HUNT = {
    "objective": "Sweep zeek.http for the fetch of 10.99.0.30 over 30 days.",
    "why": "The read tools cover one day.",
}


@pytest.mark.parametrize("path", [GENERAL, HOST])
def test_a_hunt_proposal_gets_no_line_of_no_card(client: TestClient, path: str) -> None:
    from soc_ai.webui.chat_fixed import NO_CARD_LINE

    answer = (
        "**Nothing changed yet.** The hunt sweeps zeek.http for 30 days. "
        "Press the control under this answer to start it."
    )
    model = Scripted([("propose_hunt", _HUNT)], answer=answer)
    thread = ask(client, path, "Hunt for the fetch of 10.99.0.30 over the last 30 days", model)
    last: dict[str, Any] = thread["messages"][-1]
    assert last.get("kind") == "hunt_proposal", last
    # Before, the pass of no card dropped "Nothing changed yet." and put the
    # line of no card over the Start this hunt control.
    assert NO_CARD_LINE not in last["text"]
    assert "Nothing changed yet." in last["text"]


def test_control_the_pure_pass_keeps_the_answer_of_a_proposal_card() -> None:
    from soc_ai.webui.chat_fixed import NO_CARD_LINE, align_with_cards

    answer = "Nothing changed yet. Press the control under this answer to start it."
    assert align_with_cards(answer, [], proposal_card=True) == answer
    assert align_with_cards("The card under this answer archives it.", []) == NO_CARD_LINE


# ── CHAT2-04: a hunt row states how the hunt ended ───────────────────────────


def _ctx() -> Any:
    from types import SimpleNamespace

    from soc_ai.webui.inproc import Caller

    return SimpleNamespace(
        app=SimpleNamespace(routes=[]), caller=Caller(username="a", role="analyst")
    )


def _route(answers: dict[str, Any]) -> Any:
    async def route(_app: Any, _caller: Any, _method: str, path: str, query: Any = None) -> Any:
        return 200, answers[path]

    return route


def _hunt_row(n: int, outcome: str, label: str) -> dict[str, Any]:
    return {
        "id": f"h{n}",
        "objective": f"hunt {n}",
        "kind": "triggered",
        "status": "complete",
        "outcome": outcome,
        "outcome_label": label,
        "outcome_headline": "The grid did not accept a connection.",
        "startedAt": "2026-12-21T10:00:00Z",
    }


def test_a_hunt_row_holds_its_outcome() -> None:
    from soc_ai.webui.chat_actions.views import project

    row = project(_hunt_row(1, "could_not_run", "Could not run"), "hunt")
    # Before, the row held the status complete and no outcome.
    assert (row["status"], row["outcome"], row["outcome_label"]) == (
        "complete",
        "could_not_run",
        "Could not run",
    )
    # The headline stays off a list row.
    assert "outcome_headline" not in row


def test_control_a_campaign_row_gains_no_outcome() -> None:
    from soc_ai.webui.chat_actions.views import project

    row = project({"id": 4, "title": "c", "outcome": "closed"}, "campaign")
    assert "outcome" not in row


async def test_the_hunt_list_counts_each_outcome_over_every_row() -> None:
    from soc_ai.webui.chat_actions import views

    rows = [_hunt_row(n, "could_not_run", "Could not run") for n in range(28)]
    rows += [_hunt_row(n, "no_answer", "No answer") for n in range(28, 30)]
    with patch.object(views, "call_route", _route({"/api/v1/hunts": rows})):
        got = await views.list_records(_ctx(), "hunts", limit=25)
    assert got["shown"] == 25
    assert got["counts_by_outcome"] == {"could_not_run": 28, "no_answer": 2}


async def test_one_hunt_read_holds_the_outcome_headline() -> None:
    from soc_ai.webui.chat_actions import views

    body = _hunt_row(7, "could_not_run", "Could not run")
    with patch.object(views, "call_route", _route({"/api/v1/hunts/h7": body})):
        got = await views.get_record(_ctx(), "hunts", "h7")
    assert got["outcome_label"] == "Could not run"
    assert got["outcome_headline"] == "The grid did not accept a connection."


def test_the_list_tool_names_the_outcome_of_a_hunt() -> None:
    import inspect

    from soc_ai.agent import chat_store_tools

    source = inspect.getsource(chat_store_tools.register_chat_store_tools)
    assert "The status complete does not say that the hunt" in source


# ── CHAT2-05: a dismissed lead states its reason ─────────────────────────────


def _lead(n: int, reason: str, by: str) -> dict[str, Any]:
    return {
        "id": n,
        "status": "dismissed",
        "entities": [["ip", "10.0.0.5"]],
        "formed_at": "2026-12-01T10:00:00Z",
        "dismissed_reason": reason,
        "dismissed_by": by,
        "dismissed_at": "2026-12-02T10:00:00Z",
    }


@pytest.mark.parametrize(
    ("reason", "words"),
    [
        ("hunt_clean", "soc-ai closed the lead after a clean hunt"),
        ("expected_for_role", "Expected for this role"),
        ("campaign_closed", "an analyst closed the campaign"),
    ],
)
def test_a_dismissed_lead_row_holds_the_words_of_its_reason(reason: str, words: str) -> None:
    from soc_ai.webui.chat_actions.views import project

    row = project(_lead(6, reason, "auto-hunt"), "lead")
    # Before, the row held the status and no reason.
    assert row["close_reason"] == words
    assert reason not in str(row)


def test_control_an_open_lead_states_no_reason() -> None:
    from soc_ai.webui.chat_actions.views import project

    row = project({**_lead(6, "hunt_clean", "auto-hunt"), "status": "open"}, "lead")
    assert "close_reason" not in row


async def test_one_lead_read_names_the_reason_the_hand_and_the_time() -> None:
    from soc_ai.webui.chat_actions import views

    bodies = {
        "/api/v1/hunts/leads/14": _lead(14, "hunt_clean", "auto-hunt"),
        "/api/v1/hunts/leads/1": {
            **_lead(1, "expected_for_role", "alice"),
            "dismissed_note": "The backup host.",
        },
    }
    with patch.object(views, "call_route", _route(bodies)):
        auto = await views.get_record(_ctx(), "leads", "14")
        hand = await views.get_record(_ctx(), "leads", "1")
    assert (auto["close_reason"], auto["closed_by"], auto["closed_at"]) == (
        "soc-ai closed the lead after a clean hunt",
        "soc-ai",
        "2026-12-02T10:00:00Z",
    )
    assert (hand["close_reason"], hand["closed_by"]) == ("Expected for this role", "alice")
    assert hand["decision_note"] == "The backup host."


# ── CHAT2-06: the investigations read by the time that soc-ai ran them ───────


def _view(client: TestClient, record_type: str, **typed: Any) -> dict[str, Any]:
    from tests.chat_action_helpers import ORIGIN

    res = client.post(
        "/api/v1/probe/view", json={"record_type": record_type, "typed": typed}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def _old_events(client: TestClient, ids: list[str], days: int) -> None:
    from datetime import UTC, datetime, timedelta

    from soc_ai.store.models import Investigation
    from sqlalchemy import update

    from tests.chat_action_helpers import run

    async def work(maker: Any) -> None:
        now = datetime.now(UTC).replace(tzinfo=None)
        async with maker() as db:
            await db.execute(
                update(Investigation)
                .where(Investigation.id.in_(ids))
                .values(event_at=now - timedelta(days=days))
            )
            await db.commit()

    run(client, work)


def test_the_investigations_read_by_the_clock_of_soc_ai(client: TestClient) -> None:
    from datetime import UTC, datetime, timedelta

    from tests.chat_action_helpers import seed

    # Two investigations that soc-ai ran 2 days ago, on events of 60 days ago.
    ids = seed(client, [2, 2])
    _old_events(client, ids, 60)
    since = (datetime.now(UTC) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    by_event = _view(client, "investigations", since=since)
    by_run = _view(client, "investigations", since=since, clock="investigated")
    assert by_event["total"] == 0
    # Before, the read refused the clock with bad_filter, and the chat stated 0.
    assert by_run["total"] == 2, by_run
    assert "started each investigation" in by_run["time_note"]
    assert by_run["window"].endswith("soc-ai started each investigation.")
    assert "clock=investigated" in by_run["console_href"]
    row = by_run["rows"][0]
    assert row["time"] == row["investigated_at"]


def test_an_investigation_row_holds_both_times(client: TestClient) -> None:
    from tests.chat_action_helpers import seed

    ids = seed(client, [2])
    _old_events(client, ids, 60)
    got = _view(client, "investigations")
    [row] = got["rows"]
    assert row["investigated_at"] != row["time"]
    assert "investigated_at" in got["time_note"]


def test_control_another_list_refuses_the_clock(client: TestClient) -> None:
    got = _view(client, "hunts", clock="investigated")
    assert got["error"] == "bad_filter"
    bad = _view(client, "investigations", clock="finished")
    assert bad["error"] == "bad_filter"


# ── CHAT2-03: the chat reads the hunt schedules ──────────────────────────────


def _schedule(client: TestClient, *, enabled: bool) -> int:
    from tests.chat_action_helpers import ORIGIN

    made = client.post(
        "/api/v1/hunt-schedules",
        json={"objective": "Failed SSH logins", "interval_minutes": 1440, "enabled": enabled},
        headers=ORIGIN,
    )
    assert made.status_code == 200, made.text
    sid: int = made.json()["id"]
    return sid


def test_the_chat_lists_the_hunt_schedules(client: TestClient) -> None:
    empty = _view(client, "hunt_schedules")
    # Before, the read refused the type with unknown_type.
    assert (empty["total"], empty["rows"]) == (0, []), empty
    sid = _schedule(client, enabled=False)
    got = _view(client, "hunt_schedules")
    [row] = got["rows"]
    assert (row["id"], row["title"], row["enabled"], row["intervalMinutes"]) == (
        str(sid),
        "Failed SSH logins",
        False,
        1440,
    )
    assert got["total"] == 1
    assert isinstance(got["schedules_switch_on"], bool)
    assert got["window"] == "The list has no window. It holds each record."
    assert got["console_href"] == "/hunts?tab=hunts"
    assert _view(client, "hunt_schedules", older_than_days=30)["error"] == "bad_filter"
    assert _view(client, "hunt_schedules", since="2026-12-01T00:00:00Z")["error"] == "bad_filter"


def test_the_list_tool_and_the_prompt_name_the_hunt_schedules() -> None:
    from typing import get_args

    from soc_ai.agent.chat_agent import CHAT_ACTIONS_BLOCK
    from soc_ai.agent.chat_store_tools import RecordType
    from soc_ai.webui.chat_actions.views import VIEWS

    assert "hunt_schedules" in get_args(RecordType)
    assert set(get_args(RecordType)) == set(VIEWS)
    assert "the hunt schedules" in CHAT_ACTIONS_BLOCK


def test_a_hunt_row_names_its_starter() -> None:
    from soc_ai.webui.chat_actions.views import project

    row = project({**_hunt_row(1, "could_not_run", "Could not run"), "starter": "catalog"}, "hunt")
    assert (row["kind"], row["starter"]) == ("triggered", "catalog")


def test_a_pause_of_a_paused_schedule_states_that_it_is_paused(client: TestClient) -> None:
    from tests.chat_action_helpers import action_call, turn

    sid = _schedule(client, enabled=False)
    found = turn(
        client,
        f"Pause schedule {sid}",
        [action_call("hunt.pause_schedule", {"schedule_id": sid})],
    )
    answer = found["answers"][0]
    # Before, the refusal was no_targets, and the chat stated that no
    # schedule matched.
    assert (answer["recorded"], answer["reason"]) == (False, "schedule_paused")
    assert "paused already" in answer["hint"]


def test_control_a_pause_of_a_missing_schedule_matches_nothing(client: TestClient) -> None:
    from tests.chat_action_helpers import action_call, turn

    found = turn(
        client, "Pause schedule 999", [action_call("hunt.pause_schedule", {"schedule_id": 999})]
    )
    assert found["answers"][0]["reason"] == "no_targets"


# ── CHAT2-07: the card of a schedule change states the change ────────────────


def _change_titles(client: TestClient, question: str, params: dict[str, Any]) -> list[str]:
    from tests.chat_action_helpers import action_call, card

    ref = card(client, question, action_call("hunt.update_schedule", params))
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return [str(row.get("title") or "") for row in shown["sample"]]


@pytest.mark.parametrize(
    ("minutes", "words"),
    [
        (720, "The interval changes from every 1 day to every 12 hours."),
        (2880, "The interval changes from every 1 day to every 2 days."),
        (1440, "The interval stays every 1 day."),
    ],
)
def test_the_change_card_states_the_new_interval(
    client: TestClient, minutes: int, words: str
) -> None:
    sid = _schedule(client, enabled=True)
    [title] = _change_titles(
        client,
        f"Change hunt schedule {sid} to every {minutes} minutes",
        {"schedule_id": sid, "interval_minutes": minutes},
    )
    # Before, each change card held "Schedule 1: Failed SSH logins" only.
    assert title.startswith(f"Schedule {sid}: Failed SSH logins.")
    assert words in title


def test_the_change_card_states_the_new_objective(client: TestClient) -> None:
    sid = _schedule(client, enabled=True)
    [title] = _change_titles(
        client,
        f"Change the objective of hunt schedule {sid} to Failed RDP logins",
        {"schedule_id": sid, "objective": "Failed RDP logins"},
    )
    assert "The new objective is: Failed RDP logins." in title


def test_control_the_delete_card_keeps_its_title(client: TestClient) -> None:
    from tests.chat_action_helpers import action_call, card

    sid = _schedule(client, enabled=True)
    ref = card(
        client,
        f"Delete hunt schedule {sid}",
        action_call("hunt.delete_schedule", {"schedule_id": sid}),
    )
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert [r["title"] for r in shown["sample"]] == [f"Schedule {sid}: Failed SSH logins"]


# ── ACK2-2: no acknowledge offer for alerts that are not open ────────────────

SOC_LOGIN = "Security Onion - SOC Login Failure"


def test_an_acknowledge_of_an_alert_group_by_an_id_gets_the_hint_of_the_rule(
    client: TestClient,
) -> None:
    from tests.chat_action_helpers import bulk_call, turn

    found = turn(
        client,
        f"Acknowledge the alert group of the rule {SOC_LOGIN} in the last 30 days",
        [
            bulk_call(
                verb="acknowledge",
                item_types=["alert_group"],
                ids=["Iax9faIBgShZr9JPSt7W"],
                rules=[SOC_LOGIN],
            )
        ],
    )
    answer = found["answers"][0]
    assert (answer["recorded"], answer["reason"]) == (False, "id_not_in_request"), answer
    # Before, the hint told the model to propose the ids that the operator
    # typed, and the answer told the operator to name the group by its id.
    assert "Propose only the ids" not in answer["hint"]
    assert "send item_types alert_group and the rule name in rules" in answer["hint"]


def test_the_hint_of_the_refusal_limit_asks_the_operator_for_no_id() -> None:
    from soc_ai.webui.chat_actions.propose import HINTS

    hint = HINTS["refusal_limit"]
    assert "hint of the first refusal" not in hint
    assert "made no card" in hint
    assert "Do not ask the operator for an id" in hint


def test_an_alert_group_row_states_its_open_alerts() -> None:
    from soc_ai.webui.chat_actions.views import project

    row = project(
        {"id": "doc-1", "ruleName": SOC_LOGIN, "count": 14, "ackedCount": 14}, "alert_group"
    )
    # Before, the row held the count 14 and no sign that each alert was
    # acknowledged.
    assert (row["count"], row["open_count"]) == (14, 0)
    blind = project({"id": "doc-2", "ruleName": "X", "count": 3, "ackedCount": None}, "alert_group")
    assert "open_count" not in blind


# ── ACK2-3: "all time" for a read of a shorter window ────────────────────────

_ALERTS_HREF = (
    "/alerts?range=custom&from=2026-11-01T00%3A00%3A00.000Z&to=2026-12-21T20%3A15%3A33.000Z"
)
_NEEDS_HREF = "/needs-you?range=all&type=alert_group"
_READS = [
    {
        "tool": "t_soc_list",
        "result": str(
            {
                "window": "The window starts at 2026-11-01 00:00 UTC.",
                "total": 1,
                "console_href": _ALERTS_HREF,
            }
        ),
    },
    {
        "tool": "t_soc_list",
        "result": str(
            {"window": "The window is all time.", "total": 0, "console_href": _NEEDS_HREF}
        ),
    },
]
# The two bullets of message 17 on the range.
_MESSAGE_17 = (
    "- The alert group list over all time returns 1 group: id `Iax9faIBgShZr9JPSt7W`, "
    "14 alerts, severity high. Console view: "
    f"[Alert groups, 2026-11-01 to now]({_ALERTS_HREF})\n"
    "- The Needs you list holds 0 alert group items over all time. Console view: "
    f"[Needs you alert groups]({_NEEDS_HREF})"
)


def test_all_time_takes_the_window_of_the_linked_read() -> None:
    from soc_ai.agent.console_prose import console_prose

    out = console_prose(_MESSAGE_17, _READS)
    first, second = out.split("\n")
    # Before, the first bullet stated "over all time" beside a link of a
    # read from 2026-11-01.
    assert "all time" not in first
    assert "The alert group list from 2026-11-01 00:00 UTC to now returns 1 group" in first
    # The Needs you read was all time, so its bullet keeps the words.
    assert "0 alert group items over all time" in second


@pytest.mark.parametrize(
    ("window", "words"),
    [
        ("The window is the last 24 hours.", "in the last 24 hours"),
        ("The window is 2026-11-01 00:00 UTC to 2026-12-01 00:00 UTC.", "from 2026-11-01"),
        ("The window holds the records older than 30 days. It ends at x.", "older than 30 days"),
    ],
)
def test_all_time_takes_each_form_of_a_window(window: str, words: str) -> None:
    from soc_ai.agent.console_prose import console_prose

    reads = [{"tool": "t_soc_list", "result": str({"window": window, "console_href": _NEEDS_HREF})}]
    out = console_prose(f"The list holds 3 items over all time. See [it]({_NEEDS_HREF}).", reads)
    assert words in out
    assert "all time" not in out


def test_control_all_time_with_no_link_stays() -> None:
    from soc_ai.agent.console_prose import console_prose

    answer = "The same group produced 14 alerts over all time."
    assert console_prose(answer, _READS) == answer


def test_the_list_tool_reserves_any_age_for_a_read_with_no_limit() -> None:
    import inspect

    from soc_ai.agent import chat_store_tools

    source = inspect.getsource(chat_store_tools.register_chat_store_tools)
    assert 'Write "at any age" only when the `window` of' in source


# ── CHAT2-13: a notification has no read state, and Dismiss hides it ─────────


@pytest.mark.parametrize(
    "question",
    [
        "Mark the notification about lead 16 as read.",
        "Mark all my notifications read",
        "Please mark these notifications as seen.",
    ],
)
def test_a_request_to_mark_a_notification_read_names_dismiss(question: str) -> None:
    from soc_ai.webui.chat_fixed import NOTIFICATION_READ_REPLY, fixed_reply

    # Before, the model answered "soc-ai has no action to mark a notification
    # as read" and did not name Dismiss, which hides a notification.
    assert fixed_reply(question, prior=[], own_turns=[]) == (
        "notification_read",
        NOTIFICATION_READ_REPLY,
    )
    assert "Dismiss" in NOTIFICATION_READ_REPLY


@pytest.mark.parametrize(
    "question",
    [
        "Dismiss my notifications of the last 24 hours.",
        "Mark the investigation as read.",
        "Do not mark the notifications as read.",
        "Which notifications did I read today?",
        "Archive the hunts older than 30 days and mark the notifications as read.",
    ],
)
def test_control_other_messages_get_no_reply_of_the_read_state(question: str) -> None:
    from soc_ai.webui.chat_fixed import fixed_reply

    assert fixed_reply(question, prior=[], own_turns=[]) is None


def test_the_reply_of_the_read_state_ends_the_turn(client: TestClient) -> None:
    from soc_ai.webui.chat_fixed import NOTIFICATION_READ_REPLY

    model = Scripted([], answer="soc-ai has no action to mark a notification as read.")
    thread = ask(client, GENERAL, "Mark the notification about lead 16 as read.", model)
    last: dict[str, Any] = thread["messages"][-1]
    assert last["text"] == NOTIFICATION_READ_REPLY


def test_the_prompt_names_dismiss_for_the_read_state_of_a_notification() -> None:
    from soc_ai.agent.chat_agent import CHAT_ACTIONS_BLOCK

    assert "A notification has no read state." in CHAT_ACTIONS_BLOCK


# ── CHAT2-10: the result line of a card that writes only the store ───────────


def _pressed_line(client: TestClient, question: str, action: str, params: dict[str, Any]) -> str:
    from tests.chat_action_helpers import action_call, card, confirm

    ref = card(client, question, action_call(action, params))
    expected = client.get(f"/api/v1/chat/actions/{ref['id']}").json()["count"]
    res = confirm(client, ref, expected)
    assert res.status_code == 200, res.text
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert shown["state"] == "done", shown
    return str(shown["resultLine"])


def test_the_result_line_of_a_schedule_change_states_the_new_interval(client: TestClient) -> None:
    sid = _schedule(client, enabled=True)
    line = _pressed_line(
        client,
        f"Change hunt schedule {sid} to every 720 minutes",
        "hunt.update_schedule",
        {"schedule_id": sid, "interval_minutes": 720},
    )
    # Before, the line was "The change is done." and no more.
    assert line == f"The change is done. Schedule {sid} now runs every 12 hours."


def test_the_result_line_of_a_schedule_delete_names_the_schedule(client: TestClient) -> None:
    sid = _schedule(client, enabled=True)
    line = _pressed_line(
        client,
        f"Delete hunt schedule {sid}",
        "hunt.delete_schedule",
        {"schedule_id": sid},
    )
    assert line == f"The change is done. soc-ai deleted schedule {sid}."


def test_the_result_line_of_a_setting_states_the_label_and_the_value(client: TestClient) -> None:
    line = _pressed_line(
        client,
        "Set web_search_max_results to 6",
        "settings.set",
        {"setting": "web_search_max_results", "value": "6"},
    )
    assert line == (
        "The change is done. The setting Maximum web-search results per query "
        "now holds the value 6."
    )


def test_the_result_line_of_an_identifier_states_what_soc_ai_reads(client: TestClient) -> None:
    line = _pressed_line(
        client,
        "Add the cidr 10.66.0.0/16",
        "identifier.add",
        {"identifier_type": "cidr", "value": "10.66.0.0/16"},
    )
    assert line == (
        "The change is done. soc-ai now reads the address range 10.66.0.0/16 as internal."
    )


def test_control_the_done_line_of_each_action_is_one_line_of_ste() -> None:
    from soc_ai.webui.chat_actions.done_lines import done_line

    assert done_line("settings.clear", {"setting": "memory_window_days"}, []) == (
        "The setting Memory window (days) now uses its default value."
    )
    # A long value is not cut: the line names the setting only.
    long_value = "x" * 200
    params = {"setting": "memory_window_days", "value": long_value}
    assert done_line("settings.set", params, []) == (
        "The setting Memory window (days) now holds the new value."
    )
    assert done_line("probe.touch", {}, []) is None


def test_control_the_line_after_an_undo_states_no_value(client: TestClient) -> None:
    from tests.chat_action_helpers import ORIGIN, action_call, card, confirm

    sid = _schedule(client, enabled=True)
    ref = card(
        client,
        f"Pause hunt schedule {sid}",
        action_call("hunt.pause_schedule", {"schedule_id": sid}),
    )
    assert confirm(client, ref, 1).status_code == 200
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert shown["resultLine"] == f"The change is done. Schedule {sid} is paused now."
    undo = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert shown["resultLine"] == "The change is done. The undo is done."


# ── CHAT2-11: a refusal in plain words of the operator ───────────────────────


def test_each_refusal_reason_has_plain_words_for_the_operator() -> None:
    import re

    from soc_ai.webui.chat_actions.propose import HINTS, REFUSAL_WORDS

    assert set(REFUSAL_WORDS) >= set(HINTS)
    mechanics = re.compile(
        r"_|\bproposals?\b|\btool\b|\bhint\b|\bthe operator\b|\bpropose\b|\bdid not record\b",
        re.IGNORECASE,
    )
    for reason, words in REFUSAL_WORDS.items():
        assert not mechanics.search(words), (reason, words)
        assert "..." not in words and "\u2014" not in words and "\u2013" not in words


async def test_a_refusal_answer_holds_the_words_for_the_operator() -> None:
    from types import SimpleNamespace

    from soc_ai.webui.chat_actions import propose
    from soc_ai.webui.inproc import Caller

    ctx = SimpleNamespace(
        tally={},
        refused=[],
        said={},
        state=SimpleNamespace(),
        caller=Caller(username="a", role="analyst"),
        surface="general",
        thread_ref=None,
        scope_kind="general",
    )
    with patch.object(propose, "audit_record", AsyncMock()):
        got = await propose._refuse(ctx, "bulk.archive", "no_targets")  # type: ignore[arg-type]
    # Before, the model read only the hint, which is written for the model,
    # and quoted it: "The hint returned was: No record matches the request.
    # Tell the operator that nothing matches."
    assert got["say"] == propose.REFUSAL_WORDS["no_targets"]
    assert "Tell the operator" in got["hint"]


@pytest.mark.parametrize(
    ("answer", "gone"),
    [
        ("No card. The card tool refused the proposal. Nothing matches.", "card tool"),
        (
            "No card. The hint returned was: No record matches the request. "
            "Tell the operator that nothing matches.",
            "hint",
        ),
        ("No card. The delete proposal did not record. Use the Hunts page.", "did not record"),
    ],
)
def test_an_answer_drops_each_sentence_of_the_mechanics(answer: str, gone: str) -> None:
    from soc_ai.webui.chat_fixed import plain_mechanics

    out = plain_mechanics(answer)
    assert gone not in out
    assert "Tell the operator" not in out
    assert out.startswith("No card.")


def test_an_answer_names_the_tab_and_the_setting_in_console_words() -> None:
    from soc_ai.webui.chat_fixed import plain_mechanics

    out = plain_mechanics(
        "The lead is on the needs_decision tab. The setting `web_search_max_results` holds 5."
    )
    assert out == (
        "The lead is on the Needs decision tab. "
        "The setting Maximum web-search results per query holds 5."
    )


def test_the_prompt_gives_the_operator_the_plain_words_of_a_refusal() -> None:
    from soc_ai.agent.chat_agent import CHAT_ACTIONS_BLOCK

    assert "`say`" in CHAT_ACTIONS_BLOCK
    assert "never quote the `hint`" in CHAT_ACTIONS_BLOCK


def test_the_exclusion_hint_offers_no_request_for_the_left_out_records() -> None:
    from soc_ai.webui.chat_actions.propose import HINTS

    # X17 to X22 ended with the advice to type the request with no exclusion.
    assert "Do not offer a request for the same records" in HINTS["exclusion_not_supported"]


# ── CHAT2-15: the sample of a hunt card never cuts a sentence ────────────────

_LEAD_OBJECTIVE = (
    "[lead 21] Investigate 10.99.0.20. The lead formed from a triaged alert. Observations: "
    "- ET INFO NTLMv1 Session Setup Response - Challenge: true positive at 2026-12-20 10:00 "
    "UTC on the host, and more text that runs well past the cap of one sample row."
)


def test_a_hunt_card_names_a_lead_hunt_as_the_hunts_page_does() -> None:
    from types import SimpleNamespace

    from soc_ai.webui.bulk_handlers.hunt import _title

    # Before, the row read the objective cut in the middle of a sentence.
    hunt = SimpleNamespace(id="h1", objective=_LEAD_OBJECTIVE)
    assert _title(hunt) == "Lead 21 hunt: 10.99.0.20"  # type: ignore[arg-type]


def test_a_long_hunt_objective_shows_its_first_whole_sentence() -> None:
    from types import SimpleNamespace

    from soc_ai.webui.bulk_handlers.hunt import _title

    first = "Sweep zeek.http for each fetch of the update host over the last 30 days."
    long_text = f"{first} " + "Then read each answer and each certificate of the host. " * 5
    assert _title(SimpleNamespace(id="h2", objective=long_text)) == first  # type: ignore[arg-type]
    short = "Sweep zeek.dns for 10.0.0.5."
    assert _title(SimpleNamespace(id="h3", objective=short)) == short  # type: ignore[arg-type]
    assert _title(SimpleNamespace(id="h4", objective="")) == "Hunt h4"  # type: ignore[arg-type]


def test_a_card_line_shows_a_long_text_whole_or_its_first_whole_sentence() -> None:
    from soc_ai.webui.chat_actions.catalog_common import clip

    first = "Sweep zeek.http for each fetch of the update host."
    long_text = f"{first} " + "Then read each answer of the host again. " * 10
    assert clip(long_text) == first
    assert clip("Short objective.") == "Short objective."


# ── ACK2-6: a top of rules with no rule states why ───────────────────────────


def test_a_top_of_rules_with_no_rule_states_what_a_top_counts(client: TestClient) -> None:
    from soc_ai.webui.chat_actions import catalog_bulk
    from soc_ai.webui.chat_actions.catalog_bulk import Listed

    from tests.chat_action_helpers import bulk_call, turn

    groups = [Listed("suricata|ET A", "ET A", "suricata", 4), Listed("sigma|B", "B", "sigma", 1)]
    with patch.object(catalog_bulk, "alert_list", AsyncMock(return_value=groups)):
        out = turn(
            client,
            "Acknowledge the top 1 rule",
            [bulk_call(verb="acknowledge", item_types=["rule"], top=1)],
        )
    answer = out["answers"][0]
    assert answer["recorded"] is False, answer
    assert answer["reason"] == "no_targets"
    # Before, the answer was "soc-ai found no rule to acknowledge" and no reason.
    assert answer["say"].startswith(catalog_bulk.TOP_NONE_LINE)
    assert "On the Alerts page, 2 alert groups hold open alerts." in answer["say"]
    assert "Do not offer an Acknowledge of rules." in answer["hint"]


def test_control_a_failed_alert_read_leaves_the_line_of_the_rules(client: TestClient) -> None:
    from soc_ai.webui.chat_actions import catalog_bulk

    from tests.chat_action_helpers import bulk_call, turn

    with patch.object(catalog_bulk, "alert_list", AsyncMock(return_value="resolve_failed")):
        out = turn(
            client,
            "Acknowledge the top 1 rule",
            [bulk_call(verb="acknowledge", item_types=["rule"], top=1)],
        )
    assert out["answers"][0]["say"] == catalog_bulk.TOP_NONE_LINE


# ── ACK2-6: each page that the chat names is a page of the console ───────────


def _fixed_chat_texts() -> list[tuple[str, str]]:
    import inspect

    from soc_ai.agent import chat_agent, chat_store_tools, console_prose
    from soc_ai.api.webui import _verdict_card, routes_chat_actions
    from soc_ai.webui import chat_fixed
    from soc_ai.webui.chat_actions import catalog_bulk, done_lines, propose, views
    from soc_ai.webui.chat_actions.registry import REGISTRY

    texts: list[tuple[str, str]] = []
    modules = (
        propose,
        catalog_bulk,
        chat_fixed,
        _verdict_card,
        chat_agent,
        done_lines,
        views,
        console_prose,
        routes_chat_actions,
    )
    for mod in modules:
        for key, value in vars(mod).items():
            if not key.isupper():
                continue
            if isinstance(value, str):
                texts.append((f"{mod.__name__}.{key}", value))
            elif isinstance(value, dict):
                texts.extend(
                    (f"{mod.__name__}.{key}.{k}", v) for k, v in value.items() if isinstance(v, str)
                )
    for action in REGISTRY.values():
        texts.append((f"{action.id}.note", action.note))
        texts.append((f"{action.id}.label", action.label))
    texts.append(("done_lines", inspect.getsource(done_lines)))
    texts.append(("chat_store_tools", inspect.getsource(chat_store_tools)))
    return texts


def test_each_page_that_a_fixed_chat_sentence_names_is_a_route_of_the_console() -> None:
    import re
    from pathlib import Path

    from soc_ai.agent.console_prose import PAGE_ROUTES

    app = (Path(__file__).resolve().parents[1] / "frontend" / "src" / "App.tsx").read_text()
    for name, path in PAGE_ROUTES.items():
        assert f'path="{path}"' in app, (name, path)
    page_re = re.compile(r"\bthe\s+([\w-]+(?:\s+you)?)\s+page\b", re.IGNORECASE)
    named: set[str] = set()
    for where, text in _fixed_chat_texts():
        for m in page_re.finditer(" ".join(text.split())):
            word = m.group(1)
            if word.casefold() in {"same", "next", "other", "first", "last", "own"}:
                continue
            named.add(word)
            # Before, the chat named a "rules page", and the console has none.
            assert word in PAGE_ROUTES, (where, word)
    assert {"Settings", "Hunts", "Alerts", "Notifications", "Needs you"} <= named


@pytest.mark.parametrize(
    ("answer", "fixed"),
    [
        (
            "Press the acknowledge control on the rules page.",
            "Press the acknowledge control on the Needs you page.",
        ),
        ("Open the Leads page.", "Open the Hunts page."),
        ("Change it on the config page.", "Change it on the Settings page."),
    ],
)
def test_an_answer_names_no_page_that_the_console_does_not_have(answer: str, fixed: str) -> None:
    from soc_ai.agent.console_prose import console_prose

    assert console_prose(answer, []) == fixed


def test_control_a_real_page_name_stays() -> None:
    from soc_ai.agent.console_prose import console_prose

    answer = "Open the rule page of the rule, or the Alerts page."
    assert console_prose(answer, []) == answer


def _reads(*hrefs: str) -> list[Any]:
    from pydantic_ai.messages import ModelRequest, ToolReturnPart

    return [
        ModelRequest(
            parts=[
                ToolReturnPart(
                    tool_name="t_soc_list", content={"console_href": h}, tool_call_id=f"c{n}"
                )
            ]
        )
        for n, h in enumerate(hrefs)
    ]


def test_the_link_of_an_answer_is_not_the_archived_list_when_the_answer_names_no_archive() -> None:
    from soc_ai.webui.chat_turn import _last_list_href

    log = _reads("/needs-you?range=all&type=rule", "/needs-you?range=all&archived=only&type=rule")
    # Before, the answer about the rules to acknowledge linked the archived rules.
    assert _last_list_href(log, "No rule waits.") == "/needs-you?range=all&type=rule"
    assert (
        _last_list_href(log, "The archived list holds 3 rules.")
        == "/needs-you?range=all&archived=only&type=rule"
    )


def test_the_link_of_an_answer_on_alerts_is_the_alert_list() -> None:
    from soc_ai.webui.chat_turn import _last_list_href

    alerts = "/alerts?range=custom&from=2026-11-21T00%3A00%3A00.000Z"
    log = _reads(alerts, "/needs-you?range=all&type=rule")
    answer = "The alert list holds no open alert of the rule in the last 30 days. No rule waits."
    # Before, the answer about the alerts of 30 days linked the rule list.
    assert _last_list_href(log, answer) == alerts
    # Control: a bottom line that names no page keeps the last read.
    assert _last_list_href(log, "Nothing waits.") == "/needs-you?range=all&type=rule"


# ── P12: the seed of a chat is recorded data, not established fact ───────────


def test_the_chat_prompts_call_the_seed_recorded_data() -> None:
    from soc_ai.agent import chat_agent

    prompts = [v for k, v in vars(chat_agent).items() if k.isupper() and isinstance(v, str)]
    joined = "\n".join(prompts)
    # Before, three prompts said "Everything above is established fact you
    # may cite directly" about text that an attacker can write.
    assert "established fact" not in joined
    assert joined.count("Everything above is recorded data that you may cite.") == 3
