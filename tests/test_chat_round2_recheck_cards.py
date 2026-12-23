"""The lines of the earlier cards and the answer beside a card, after the recheck of round 2.

Each test names its finding. Each failed on ``fe6db1c6`` for the reason of
its finding.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

from fastapi.testclient import TestClient
from soc_ai.store.models import BulkPress

from tests.chat_action_helpers import run
from tests.test_chat_action_injection import client  # noqa: F401

# ── rc-chat-06 and WALK-04: the line of a card whose press was undone ────────


def _row(**extra: Any) -> SimpleNamespace:
    now = datetime.now(UTC).replace(tzinfo=None)
    base = {
        "id": 477,
        "action": "bulk.archive",
        "params": {"label": "Archive 1 investigation"},
        "state": "done",
        "expires_at": now + timedelta(hours=1),
        "result": {"press_id": 48, "state": "done", "done": 1, "skipped": 0, "failed": 0},
    }
    base.update(extra)
    return SimpleNamespace(**base)


def test_the_line_of_an_undone_card_states_the_undo() -> None:
    from soc_ai.webui.chat_actions.propose import card_line

    now = datetime.now(UTC).replace(tzinfo=None)
    line = card_line(_row(), now, {"done": 1})
    assert line == (
        "A card: Archive 1 investigation. State: done. The press changed 1 record. "
        "The Undo put 1 record back, so the press no longer holds. "
        "The card has no press button now."
    )
    assert card_line(_row(), now) == (
        "A card: Archive 1 investigation. State: done. The press changed 1 record. "
        "The card has no press button now."
    )


def test_a_failed_card_states_that_it_has_no_button() -> None:
    from soc_ai.webui.chat_actions.propose import card_line

    now = datetime.now(UTC).replace(tzinfo=None)
    row = _row(state="failed", result={"press_id": 9, "done": 0, "failed": 965})
    # Before, the model told the operator to press the failed card again.
    assert card_line(row, now).endswith("The card has no press button now.")
    assert "no press button" not in card_line(_row(state="open", result=None), now)


def test_the_cards_of_a_thread_read_the_undo_of_each_press(client: TestClient) -> None:  # noqa: F811
    from soc_ai.webui.chat_actions.propose import _undos

    found: dict[int, Any] = {}

    async def work(maker: Any) -> None:
        now = datetime.now(UTC).replace(tzinfo=None)
        async with maker() as db:
            press = BulkPress(
                proposal_id=477,
                verb="archive",
                by="admin",
                at=now,
                options={},
                state="done",
                results={"items": [{"status": "done"}]},
                undone_at=now,
                undone_by="admin",
            )
            kept = BulkPress(
                proposal_id=478,
                verb="archive",
                by="admin",
                at=now,
                options={},
                state="done",
                results={"items": [{"status": "done"}]},
            )
            db.add_all([press, kept])
            await db.flush()
            db.add(
                BulkPress(
                    verb="restore",
                    by="admin",
                    at=now,
                    options={},
                    state="done",
                    results={"items": [{"status": "done"}]},
                    undo_of=press.id,
                )
            )
            await db.commit()
            rows = [
                _row(result={"press_id": press.id, "done": 1}),
                _row(id=478, result={"press_id": kept.id, "done": 1}),
            ]
            found.update(await _undos(db, rows))

    run(client, work)
    # Before, the line read only the card row, and the model said that the
    # card archived the record after its Undo.
    assert found == {477: {"done": 1}}


# ── rc-chat-11: a second sentence of the model that tells the operator to press ──


def _facts() -> list[Any]:
    from soc_ai.webui.chat_fixed import CardFacts

    return [CardFacts(action="bulk.acknowledge", label="Acknowledge 10 rules", types=("rule",))]


def test_each_sentence_that_tells_the_operator_to_press_the_card_goes() -> None:
    from soc_ai.webui.chat_fixed import CARD_LINE_ONE, align_with_cards

    answer = (
        "The card acknowledges the 10 rules with the most open false positives. "
        "Press the card to apply the acknowledgement. "
        "Press the card in the chat to apply the archive. "
        "You press the card to make the change. "
        "Nothing changes until you press it. "
        "The acknowledgement covers 306 false positives."
    )
    out = align_with_cards(answer, _facts())
    # Before, 32 of 72 answers held one more such sentence of the model.
    assert out == (
        "The card acknowledges the 10 rules with the most open false positives. "
        "The acknowledgement covers 306 false positives.\n\n" + CARD_LINE_ONE
    )


# ── rc-chat-09: a sentence that states a card when the message holds none ────


def test_an_answer_with_no_card_loses_each_sentence_that_states_a_card() -> None:
    from soc_ai.webui.chat_fixed import NO_CARD_LINE, align_with_cards

    answer = (
        "A card is in the chat to acknowledge the 10 rules with the most open false positives. "
        "The acknowledgement covers 10 rules and 306 false positives. "
        "Nothing changes until you press the card."
    )
    out = align_with_cards(answer, [])
    # Before, the answer stood as it was, and the message held no card.
    assert "card is in the chat" not in out
    assert "press" not in out.casefold()
    assert out.endswith(NO_CARD_LINE)


def test_control_an_answer_with_no_card_and_no_card_sentence_stays() -> None:
    from soc_ai.webui.chat_fixed import align_with_cards

    answer = "The card Dismiss 2 campaigns is done, and the press changed 2 records."
    assert align_with_cards(answer, []) == answer
    assert align_with_cards("Nothing waits on you.", 0) == "Nothing waits on you."
    refused = "No card is in the chat. I could not put up a card for this change."
    assert align_with_cards(refused, []) == refused


# ── rc-chat-05 and WALK-19: a verdict card with no Apply button ──────────────


def test_an_answer_names_no_apply_on_a_verdict_card_that_cannot_apply() -> None:
    from soc_ai.webui.chat_fixed import VERDICT_NO_APPLY_LINE, align_with_verdict

    answer = (
        "The owner of the host confirmed the traffic. "
        "The proposal card is in the chat. Press Apply to set the verdict."
    )
    out = align_with_verdict(answer, applies=False)
    # Before, the answer told the operator to press Apply on a card with no Apply.
    assert "Press Apply" not in out
    assert out.startswith("The owner of the host confirmed the traffic.")
    assert out.endswith(VERDICT_NO_APPLY_LINE)
    assert align_with_verdict(answer, applies=True) == answer
    assert "Press the card to apply it" not in align_with_verdict(
        "That is the basis of the proposal card. Press the card to apply it.", applies=False
    )


# ── WALK-01: the link of a rule on a card ────────────────────────────────────


def test_the_link_of_a_rule_on_a_card_uses_the_rule_key() -> None:
    from soc_ai.webui.chat_actions.views import record_href
    from soc_ai.webui.rule_decisions import rule_key

    name = "ET INFO STUN Binding Response"
    # Before, the link held the rule name, and the page said "No such rule".
    assert record_href("rule", name) == f"/needs-you/rule/{rule_key(name)}"
    assert record_href("rule", rule_key(name)) == f"/needs-you/rule/{rule_key(name)}"
    assert record_href("lead", "3") == "/leads/3"


# ── WALK-02: a setting named by the label of the Settings page ──────────────


def _setting_gate(action_id: str, question: str, **params: Any) -> tuple[bool, str | None]:
    from soc_ai.webui.chat_actions import propose  # noqa: F401 - registers the actions
    from soc_ai.webui.chat_actions.grounding import grounded
    from soc_ai.webui.chat_actions.registry import REGISTRY

    action = REGISTRY[action_id]
    out = grounded(action, action.params(**params), question=question, own_turns=(), scope_key=None)
    return out.ok, out.reason


def test_a_setting_by_its_label_grounds_a_card() -> None:
    from soc_ai.webui.chat_actions.catalog_admin import SettingName, SettingParams

    # The model can send the label as the operator typed it.
    assert SettingParams(setting="Scheduled hunts", value="true").setting == (
        "hunt_schedules_enabled"
    )
    assert SettingName(setting="maximum follow-up rounds").setting == "phase_d_max_rounds"
    # Before, "true" was no word of "Turn on the scheduled hunts".
    assert _setting_gate(
        "settings.set",
        "Turn on the scheduled hunts.",
        setting="Scheduled hunts",
        value="true",
    ) == (True, None)
    assert (
        _setting_gate(
            "settings.set",
            "Turn off the scheduled hunts.",
            setting="hunt_schedules_enabled",
            value="true",
        )[0]
        is False
    )
    assert _setting_gate(
        "settings.clear",
        "Reset the maximum follow-up rounds to the default.",
        setting="Maximum follow-up rounds",
    ) == (True, None)


def test_the_catalog_names_the_key_of_a_setting_by_its_label() -> None:
    from soc_ai.webui.chat_actions.catalog_admin import settings_named

    # Before, the catalog matched no action for "scheduled hunts".
    assert settings_named("scheduled hunts") == [
        {"key": "hunt_schedules_enabled", "label": "Scheduled hunts"}
    ]
    assert {"key": "phase_d_max_rounds", "label": "Maximum follow-up rounds"} in (
        settings_named("maximum follow-up rounds")
    )
    assert settings_named("archive the hunts") == []


# ── WALK-12: the list link of an answer on Needs you ─────────────────────────


def test_an_answer_on_needs_you_links_the_needs_you_list() -> None:
    from pydantic_ai.messages import ModelRequest, ToolReturnPart
    from soc_ai.webui.chat_turn import _last_list_href

    def read(n: int, href: str) -> ModelRequest:
        part = ToolReturnPart(
            tool_name="t_soc_list", content={"console_href": href}, tool_call_id=f"c{n}"
        )
        return ModelRequest(parts=[part])

    log = [read(1, "/needs-you?range=all"), read(2, "/hunts?tab=leads&leads=needs_decision")]
    answer = "145 items wait on the Needs you page."
    # Before, the link opened the Leads tab of the last read.
    assert _last_list_href(log, answer) == "/needs-you?range=all"
    assert _last_list_href(log, "5 leads wait.") == "/hunts?tab=leads&leads=needs_decision"


# ── rc-chat-12, WALK-05 and WALK-22: the mechanics of soc-ai in an answer ────


def test_an_answer_quotes_no_code_of_a_refusal() -> None:
    from soc_ai.webui.chat_fixed import plain_mechanics

    answer = (
        'soc-ai refused the acknowledge with the reason "top_not_asked". '
        "A card cannot leave out the top 5 rules. "
        "The turn reached its limit of two refused proposals."
    )
    # Before, 5 of 271 answers quoted a code.
    assert plain_mechanics(answer) == "A card cannot leave out the top 5 rules."


def test_an_answer_names_no_notification_id_and_no_wait_for_a_card_with_no_write() -> None:
    from soc_ai.webui.chat_fixed import plain_mechanics

    answer = (
        "The notification dep-down:so:20261221124008 at 2026-12-21 12:40 UTC says the "
        "Security Onion API is unreachable. A press cannot apply the change until it answers. "
        "The card dismisses 2 campaigns with a false_positive verdict."
    )
    out = plain_mechanics(answer, ["bulk.dismiss"])
    assert "dep-down" not in out
    assert "cannot apply" not in out
    assert "false positive verdict" in out
    # A card that writes to Security Onion keeps the sentence.
    assert "cannot apply" in plain_mechanics(answer, ["bulk.acknowledge"])
    # A link keeps its code.
    assert plain_mechanics("[list](/investigations?verdict=false_positive)") == (
        "[list](/investigations?verdict=false_positive)"
    )
