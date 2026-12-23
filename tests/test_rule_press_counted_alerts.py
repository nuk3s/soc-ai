"""The Acknowledge press of rules writes the alerts that its preview counted for each rule.

An acknowledge has no undo. The press held one total for all its rules, so the
first rule could take the count of the next one: an alert that opened after the
preview got the acknowledge, a counted alert stayed open, and the result read
as a full success. The grid and the write are the fakes of
``test_rule_bulk_handler``, and the data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import rule_decisions as rd_store
from soc_ai.webui import alerts_query as aq
from soc_ai.webui import bulk_verbs
from soc_ai.webui import rule_decisions as rd
from soc_ai.webui.bulk_handlers import rule as rule_handler
from soc_ai.webui.bulk_verbs import Target
from soc_ai.webui.chat_actions import propose

from tests.chat_action_helpers import app_client, bulk_call, card, confirm
from tests.test_rule_bulk_handler import (
    RULES,
    WRITE_PATH,
    audit,
    execute,
    grid,
    plan_of,
    preview,
    rules_filter,
    run,
    seed,
    wait,
    writer,
)
from tests.test_rule_decision_api import RULE, Audit, Grid, _client

COUNTED_A = {"own-1", "z-old-1", "z-old-2"}
FOUR_LEFT = (
    "4 more alerts stay open, because the button did not count them. "
    "To acknowledge them, select them on the Alerts page and press Acknowledge."
)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


def _press(
    client: TestClient, answer: dict[str, Any], **kw: Any
) -> tuple[list[str], dict[str, Any]]:
    """Press Acknowledge with the token of ``answer``: the alerts written, and the ended press."""
    write = writer(client)
    with patch(WRITE_PATH, write):
        press = wait(client, execute(client, answer, "acknowledge", **kw).json()["press_id"])
    return list(write.calls), press  # type: ignore[attr-defined]


def _rule_a_with_three_alerts(client: TestClient) -> None:
    seed(client, "own-1", RULE)
    # The fake grid sorts by id, and the real one gives the newest first.
    grid(client).add("z-old-1")
    grid(client).add("z-old-2")


def _four_more_alerts(client: TestClient) -> None:
    for i in range(4):
        grid(client).add(f"a-new-{i}")


def test_a_rule_does_not_take_the_count_of_the_next_rule(client: TestClient) -> None:
    """Rule A had 3 open alerts and rule B had 1. Four more of rule A opened before the press."""
    _rule_a_with_three_alerts(client)
    seed(client, "b-0", RULES[0])
    answer = preview(client, ids=[{"type": "rule", "id": RULE}, {"type": "rule", "id": RULES[0]}])
    assert plan_of(answer, "acknowledge")["alerts"] == 4
    _four_more_alerts(client)
    written, press = _press(client, answer)
    assert set(written) == {*COUNTED_A, "b-0"}
    assert (press["state"], press["done"]) == ("done", 2)
    assert (press["alerts"], press["alerts_planned"]) == (4, 4)
    assert (press["not_counted"], press["not_counted_note"]) == (4, FOUR_LEFT)


def test_one_rule_alone_states_the_alerts_that_stay_open(client: TestClient) -> None:
    _rule_a_with_three_alerts(client)
    answer = preview(client, **rules_filter(rules=[RULE]))
    _four_more_alerts(client)
    written, press = _press(client, answer)
    assert set(written) == COUNTED_A
    assert (press["alerts"], press["not_counted"]) == (3, 4)


def test_a_new_alert_does_not_take_the_place_of_a_counted_one(client: TestClient) -> None:
    """One counted alert was acknowledged elsewhere, and a new false positive came in."""
    _rule_a_with_three_alerts(client)
    answer = preview(client, **rules_filter())
    grid(client).docs["z-old-2"]["event"]["acknowledged"] = True
    seed(client, "own-2-new", RULE)
    written, press = _press(client, answer)
    assert set(written) == {"own-1", "z-old-1"}
    assert (press["alerts"], press["alerts_no_write"], press["not_counted"]) == (2, 1, 1)


def test_three_rules_each_keep_their_own_count(client: TestClient) -> None:
    _rule_a_with_three_alerts(client)
    seed(client, "b-0", RULES[0])
    seed(client, "c-0", RULES[1])
    seed(client, "c-1", RULES[1])
    answer = preview(client, **rules_filter())
    _four_more_alerts(client)
    # A new false positive of rule B: its investigation came after the preview.
    seed(client, "b-1-new", RULES[0])
    written, press = _press(client, answer)
    assert set(written) == {*COUNTED_A, "b-0", "c-0", "c-1"}
    assert (press["done"], press["alerts"], press["not_counted"]) == (3, 6, 5)


def test_a_rule_whose_alerts_another_person_acknowledged_writes_nothing(
    client: TestClient,
) -> None:
    _rule_a_with_three_alerts(client)
    seed(client, "b-0", RULES[0])
    answer = preview(client, **rules_filter())
    for alert_id in COUNTED_A:
        grid(client).docs[alert_id]["event"]["acknowledged"] = True
    _four_more_alerts(client)
    written, press = _press(client, answer)
    assert written == ["b-0"]
    assert (press["alerts"], press["alerts_planned"], press["alerts_no_write"]) == (1, 4, 3)
    assert press["not_counted"] == 4


def test_control_a_press_on_an_unchanged_grid_states_none_left(client: TestClient) -> None:
    """POSITIVE CONTROL: the grid did not change, so no alert stays open."""
    _rule_a_with_three_alerts(client)
    written, press = _press(client, preview(client, **rules_filter()))
    assert set(written) == COUNTED_A
    assert (press["not_counted"], press["not_counted_note"]) == (0, "")


def test_a_rule_that_the_plan_did_not_take_gets_no_write(client: TestClient) -> None:
    """Rule B held weak evidence only at the preview, and a checked one came before the press."""
    seed(client, "own-1", RULE)
    seed(client, "weak-1", RULES[0], reason="below_threshold", confidence=0.5)
    answer = preview(client, **rules_filter())
    seed(client, "late-1", RULES[0])
    written, press = _press(client, answer)
    assert written == ["own-1"]
    (skip,) = press["skipped"]
    assert (skip["id"], skip["reason"]) == (RULES[0], "not_counted")


def test_the_weak_option_writes_the_alerts_that_it_counted(client: TestClient) -> None:
    seed(client, "strong-1", RULES[0])
    seed(client, "weak-1", RULES[0], reason="below_threshold", confidence=0.5)
    answer = preview(client, **rules_filter())
    seed(client, "weak-2-new", RULES[0], reason="below_threshold", confidence=0.5)
    written, press = _press(client, answer, options={"include_weak": True})
    assert set(written) == {"strong-1", "weak-1"}
    assert (press["alerts"], press["not_counted"]) == (2, 1)


def test_the_alerts_of_each_rule_hold_the_cap_of_the_press() -> None:
    """The lists of the plan add up to the label: the cap cuts them in the order of the rules."""
    counts = rule_handler._counted(
        [Target("rule", name, None, name, None) for name in ("a", "b", "c", "d")],
        {
            0: _counts(("a1",), ("a1", "a2", "a3")),
            1: _counts(("b1", "b2"), ("b1", "b2")),
            2: _counts((), ()),
        },
        rule_handler._AckFit(taken=[0, 1, 2]),
        rule_handler._AckFit(taken=[0, 1, 2]),
        2,
    )
    assert counts == {
        "a": {"alerts": ["a1"], "with_weak": ["a1", "a2"]},
        # The weak alerts of rule a use the whole cap of a press with them.
        "b": {"alerts": ["b1"], "with_weak": []},
        "c": {"alerts": []},
        "d": {},
    }


def _counts(ids: tuple[str, ...], every: tuple[str, ...]) -> Any:
    from soc_ai.webui.rule_decisions import WriteCounts

    return WriteCounts(len(ids), len(every), 0, 0, 0, ids, every)


def test_the_answers_and_the_records_do_not_state_the_counted_ids(client: TestClient) -> None:
    _rule_a_with_three_alerts(client)
    answer = preview(client, **rules_filter())
    assert "z-old-1" not in str(answer)
    _press(client, answer)
    (made,) = [p for k, p, _m in audit(client).records if k == "rule_decision_made"]
    assert made["counted_alerts"] == 3

    async def detail(maker: Any) -> dict[str, Any]:
        async with maker() as db:
            return dict((await rd_store.history(db, RULE))[0].detail or {})

    assert "counted_alerts" not in run(client, detail)


def _limit_the_scan(monkeypatch: pytest.MonkeyPatch, events: int) -> None:
    monkeypatch.setattr(aq, "MAX_EVENTS", events)
    monkeypatch.setattr(rd, "CLUSTER_SCAN_MAX", events)


def test_a_scan_at_its_limit_states_the_least_number(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scan stops at 4 events, so more alerts than the counted ones can be open."""
    _limit_the_scan(monkeypatch, 4)
    seed(client, "a-own", RULE)
    grid(client).add("z-old-1")
    answer = preview(client, **rules_filter())
    for i in range(6):
        grid(client).add(f"b-new-{i}")
    written, press = _press(client, answer)
    assert written == ["a-own"]
    assert press["not_counted"] == 3
    assert press["not_counted_note"].startswith("At least 3 more alerts stay open, because")


def test_the_weak_option_states_the_rules_that_the_cap_leaves(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The option adds no rule when the weak alerts of the first rule spend the cap."""
    monkeypatch.setattr(rule_handler, "ACK_ALERT_CAP", 3)
    _rule_a_with_three_alerts(client)
    seed(client, "weak-1", RULES[0], reason="below_threshold", confidence=0.5)
    answer = preview(client, ids=[{"type": "rule", "id": RULE}, {"type": "rule", "id": RULES[0]}])
    plan = plan_of(answer, "acknowledge")
    assert (plan["applies"], plan["alerts"]) == (1, 3)
    assert plan["options"]["include_weak"]["adds_items"] == 0


def test_a_standing_press_asks_for_no_press_on_the_later_alerts(client: TestClient) -> None:
    """The standing decision lets a later sweep acknowledge them with no person."""
    _rule_a_with_three_alerts(client)
    answer = preview(client, **rules_filter())
    _four_more_alerts(client)
    written, press = _press(client, answer, options={"standing": True})
    assert set(written) == COUNTED_A
    note = (
        "4 more alerts stay open, because the button did not count them. "
        "The standing decision lets soc-ai acknowledge them later."
    )
    assert (press["not_counted"], press["not_counted_note"]) == (4, note)
    record = client.get("/api/v1/rule-decisions").json()["standing"][0]
    assert (record["notCounted"], record["notCountedNote"]) == (4, note)


def test_a_standing_press_states_the_rules_that_got_a_one_time_decision() -> None:
    """Rule B refuses a standing decision, so the analyst acknowledges its later alert."""
    items = [
        {"not_counted": 4, "not_counted_standing": True},
        {"not_counted": 1, "not_counted_capped": True},
    ]
    assert bulk_verbs._not_counted_note(items) == (
        "At least 1 more alert stays open, because the button did not count it. "
        "To acknowledge it, select it on the Alerts page and press Acknowledge. "
        "4 more alerts stay open, because the button did not count them. "
        "The standing decision lets soc-ai acknowledge them later."
    )


@pytest.fixture
def chat_client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True})) as c:
        c.app.state.elastic = Grid()  # type: ignore[attr-defined]
        c.app.state.audit = Audit()  # type: ignore[attr-defined]
        yield c


def test_a_chat_card_writes_the_alerts_that_it_counted(chat_client: TestClient) -> None:
    client = chat_client
    _rule_a_with_three_alerts(client)
    seed(client, "b-0", RULES[0])
    ref = card(client, "Acknowledge all rules", bulk_call(verb="acknowledge", item_types=["rule"]))
    shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert "4 alerts" in shown["label"]
    _four_more_alerts(client)
    write = writer(client)
    with patch(WRITE_PATH, write):
        res = confirm(client, ref, shown["count"])
        assert res.status_code in (200, 202), res.text
        press = wait(client, client.get("/api/v1/bulk/presses").json()["rows"][0]["press_id"])
    assert set(write.calls) == {*COUNTED_A, "b-0"}  # type: ignore[attr-defined]
    assert (press["alerts"], press["not_counted_note"]) == (4, FOUR_LEFT)


def test_the_line_of_an_earlier_card_states_the_alerts_that_stay_open() -> None:
    """The model reads the line, so it does not say that the press took each open alert."""
    note = rd.not_counted_words(1)
    words = propose._press_words(
        {"done": 1, "skipped": 0, "not_counted": 1, "not_counted_note": note}
    )
    assert words == (
        "The press changed 1 record. 1 more alert stays open, because the button did not count "
        "it. To acknowledge it, select it on the Alerts page and press Acknowledge."
    )
