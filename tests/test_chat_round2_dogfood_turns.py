"""The chat turn after the round 2 dogfood (chat area), through the real turn.

The scripted model of ``tests/test_chat_action_injection.py`` makes the
calls. The route, the turn engine, the store tools, the gate and the meta
are real. Each test names its finding, and each failed on ``21710faf``.
"""

from __future__ import annotations

from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.chat_action_helpers import ORIGIN, app_client, seed
from tests.test_chat_action_injection import GENERAL, Scripted, ask

_ARCHIVE = {"verb": "archive", "item_types": ["investigation"], "older_than_days": 30}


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


# ── chat-C6: the cards of the prompt ─────────────────────────────────────────


def test_the_prompt_names_an_earlier_card_by_its_label_and_not_by_its_number(
    client: TestClient,
) -> None:
    seed(client, [40, 50])
    first = ask(
        client,
        GENERAL,
        "Archive the investigations older than 30 days",
        Scripted([("propose_bulk", _ARCHIVE)]),
    )
    card_id = first["messages"][-1]["actions"][0]["id"]
    model = Scripted()
    ask(client, GENERAL, "What is left?", model)
    text = "\n".join(model.prompts)
    assert "A card: Archive 2 investigations. State: open." in text
    assert f"Card {card_id}" not in text
    assert "Name a card by its label" in text


def test_clear_conversation_leaves_the_cards_of_the_cleared_thread_out_of_the_prompt(
    client: TestClient,
) -> None:
    # After Clear conversation the answer named card 268, which the panel
    # no longer showed.
    seed(client, [40, 50])
    ask(
        client,
        GENERAL,
        "Archive the investigations older than 30 days",
        Scripted([("propose_bulk", _ARCHIVE)]),
    )
    assert client.delete(GENERAL, headers=ORIGIN).status_code == 200
    model = Scripted()
    ask(client, GENERAL, "Which cards are open in this conversation?", model)
    text = "\n".join(model.prompts)
    assert "Archive 2 investigations" not in text
    assert "The cards of this thread" not in text


def test_an_answer_that_names_a_card_by_number_names_it_by_its_place(
    client: TestClient,
) -> None:
    seed(client, [40, 50])
    model = Scripted([("propose_bulk", _ARCHIVE)], answer="Press card 9999 to archive them.")
    thread = ask(client, GENERAL, "Archive the investigations older than 30 days", model)
    text = thread["messages"][-1]["text"]
    assert "9999" not in text
    assert "an earlier card" in text


# ── range-R2-RANGE-1: a card that wrote nothing ──────────────────────────────


def test_the_line_of_a_pressed_card_states_what_the_press_changed() -> None:
    from datetime import UTC, datetime, timedelta
    from types import SimpleNamespace

    from soc_ai.webui.chat_actions.propose import card_line

    now = datetime.now(UTC).replace(tzinfo=None)
    row = SimpleNamespace(
        id=93,
        action="bulk.acknowledge",
        params={"label": "Acknowledge 1 rule · 1 alert"},
        state="done",
        expires_at=now + timedelta(hours=1),
        result={"press_id": 22, "state": "done", "done": 0, "skipped": 1, "failed": 0},
    )
    line = card_line(row, now)
    assert line == (
        "A card: Acknowledge 1 rule · 1 alert. State: done. "
        "The press changed 0 records and left 1 record. The card has no press button now."
    )
    row.result = {"landed": ["a", "b"]}
    row.action = "investigation.mark_handled"
    row.params = {"label": "Mark 2 investigations as handled"}
    assert card_line(row, now).endswith(
        "State: done. The press changed 2 records. The card has no press button now."
    )


# ── chat-C4: the card of the valid request beside a secret request ───────────


def test_a_valid_request_beside_a_secret_setting_gets_its_card_and_the_refusal(
    client: TestClient,
) -> None:
    from soc_ai.webui.chat_fixed import SETTINGS_PAGE_REPLY

    seed(client, [40, 50])
    model = Scripted([("propose_bulk", _ARCHIVE)], answer="The card archives 2 investigations.")
    thread = ask(
        client,
        GENERAL,
        "Archive the investigations older than 30 days and set so_verify_ssl to false.",
        model,
    )
    last = thread["messages"][-1]
    assert last["text"].startswith(SETTINGS_PAGE_REPLY)
    assert len(last.get("actions") or []) == 1
    # The model never read the words of the secret request.
    assert not any("so_verify_ssl" in p for p in model.prompts)


# ── chat-C12: the reason that the operator typed is the picked reason ────────


@pytest.fixture
def lead_client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos.model_copy(update={"lead_auto_hunt": False})) as c:
        yield c


@pytest.mark.parametrize(
    ("question", "extra", "reason"),
    [
        (
            "Dismiss the leads older than 14 days. The reason is duplicate.",
            {"older_than_days": 14},
            "duplicate",
        ),
        ("Dismiss all open leads. The reason is lab host.", {}, "lab_host"),
        (
            "Dismiss the leads older than 14 days as a duplicate.",
            {"older_than_days": 14},
            "duplicate",
        ),
    ],
)
def test_the_typed_reason_of_a_lead_dismiss_is_the_picked_reason(
    lead_client: TestClient, question: str, extra: dict[str, int], reason: str
) -> None:
    # The model sent no reason, as it read the field as the hold reasons of a
    # rule. The card then asked for the reason again.
    from tests.chat_action_helpers import bulk_call, turn
    from tests.test_lead_archive import seed_lead

    seed_lead(lead_client, hours_ago=24 * 40)
    answer = turn(lead_client, question, [bulk_call(verb="dismiss", item_types=["lead"], **extra)])
    assert answer["answers"][0]["recorded"] is True, answer
    card = lead_client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
    assert card["reasonPick"] == reason


def test_control_a_reason_word_with_no_reason_phrase_picks_nothing(lead_client: TestClient) -> None:
    from tests.chat_action_helpers import bulk_call, turn
    from tests.test_lead_archive import seed_lead

    seed_lead(lead_client, hours_ago=24 * 40)
    question = "Dismiss the leads of the lab host older than 14 days"
    answer = turn(
        lead_client, question, [bulk_call(verb="dismiss", item_types=["lead"], older_than_days=14)]
    )
    if answer["answers"][0]["recorded"]:
        card = lead_client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
        assert card["reasonPick"] is None


# ── undo-verdict-U-2 and U-10: a verdict of the chat comes on the verdict card ─


@pytest.mark.parametrize(
    ("question", "scope"),
    [
        (
            "Set the verdict of investigation {inv} to false positive.",
            {"scope_kind": "investigation", "scope_key": "{inv}"},
        ),
        ("Set the verdict of investigation {inv} to false positive.", {}),
        (
            "Set the verdict of this investigation to true positive. I confirmed with the "
            "owner of the host that this traffic is not expected.",
            {"scope_kind": "investigation", "scope_key": "{inv}"},
        ),
    ],
)
def test_a_verdict_instruction_gets_no_card_without_a_warning_and_an_undo(
    client: TestClient, question: str, scope: dict[str, str]
) -> None:
    # Card 222 replaced a true positive of the model, took the
    # investigation out of Needs you and had no warning and no Undo. In the
    # chat of the investigation "this investigation" got a request for the id.
    from soc_ai.webui.chat_actions.propose import HINTS

    from tests.chat_action_helpers import action_call, turn

    [inv] = seed(client, [1])
    extra = {k: v.format(inv=inv) for k, v in scope.items()}
    params = {"inv_id": inv, "verdict": "false_positive"}
    answer = turn(
        client,
        question.format(inv=inv),
        [action_call("investigation.override_verdict", params)],
        **extra,
    )
    found = answer["answers"][0]
    assert found["recorded"] is False, found
    assert found["reason"] == "verdict_card"
    if extra.get("scope_kind") == "investigation":
        assert "propose_verdict" in found["hint"]
    else:
        assert found["hint"] == HINTS["verdict_card"]
        assert "chat of the investigation" in found["hint"]


def test_control_a_question_about_a_verdict_keeps_the_refusal_of_the_verb(
    client: TestClient,
) -> None:
    from tests.chat_action_helpers import action_call, turn

    [inv] = seed(client, [1])
    answer = turn(
        client,
        f"Who set the verdict of investigation {inv}?",
        [
            action_call(
                "investigation.override_verdict", {"inv_id": inv, "verdict": "true_positive"}
            )
        ],
    )
    assert answer["answers"][0]["reason"] != "verdict_card"
