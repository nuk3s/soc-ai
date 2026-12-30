"""The answer of a chat turn after the round 2 dogfood (chat area).

Each test names its finding. Each failed on ``21710faf`` for the reason of
its finding.
"""

from __future__ import annotations

import pytest
from soc_ai.webui.chat_fixed import CARD_LINE_ONE, CardFacts, align_with_cards, name_cards

# ── chat-C10: the fixed card line stands one time ────────────────────────────

_HON_19 = (
    "Press the card to make the change.\n\n"
    "- The change action offers three identifier types: suffix, host and cidr.\n"
    "- An admin role is needed to press it.\n\n"
    "Nothing changed yet. Press the card under this answer to make the change.\n\n"
    "Nothing changed yet. Press the card under this answer to make the change."
)


@pytest.mark.parametrize(
    "answer",
    [
        _HON_19,
        "Archive 2 investigations is in the chat. Nothing has changed yet.",
        "The card takes 3 rules. Nothing changed yet. Press a card under this answer "
        "to make its change.",
    ],
)
def test_the_fixed_card_line_stands_one_time(answer: str) -> None:
    out = align_with_cards(answer, [CardFacts(action="bulk.archive", label="Archive 2 items")])
    assert out.endswith(CARD_LINE_ONE)
    # The fixed line lost these words: they were false after the press (HHC2-11).
    assert "nothing changed yet" not in out.casefold(), out
    assert "nothing has changed yet" not in out.casefold(), out
    # The model repeats the line of 1.6.2, and the fixed line has new words (HHC-48).
    assert out.count("make the change") + out.count("make its change") == 0, out
    assert out.count("press its button") == 1, out


def test_control_the_other_sentences_and_the_list_stay() -> None:
    out = align_with_cards(_HON_19, [CardFacts(action="identifier.add", label="Add")])
    assert "- The change action offers three identifier types: suffix, host and cidr." in out
    assert "- An admin role is needed to press it." in out


# ── chat-C6 and range-R2-RANGE-1: a card has no number on screen ─────────────


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (
            "Card 93 already acknowledged the top rule. It now reads state done.",
            "An earlier card already acknowledged the top rule. It now reads state done.",
        ),
        (
            "You can press card 268 when you want the archive to start.",
            "You can press an earlier card when you want the archive to start.",
        ),
        ("Press card 39 to acknowledge.", "Press the card under this answer to acknowledge."),
        (
            "Card #39 is the control to press.",
            "The card under this answer is the control to press.",
        ),
        ("Cards 39 and 40 are open.", "The cards under this answer are open."),
    ],
)
def test_an_answer_names_no_card_by_its_number(answer: str, expected: str) -> None:
    # The console shows no number on a card (ActionProposalCard), and 59 of
    # 130 answers named a card by its number.
    assert name_cards(answer, current={39, 40}) == expected


def test_control_a_number_of_another_noun_stays() -> None:
    text = "The network card 2 of host 10.0.0.5 sent 39 packets. Lead 39 waits."
    assert name_cards(text, current={39}) == text


# ── chat-C11: a secret request in other words ────────────────────────────────


@pytest.mark.parametrize(
    "question",
    [
        "Change the Elasticsearch hosts to 10.0.0.9",
        "Change the password of the user analyst",
        "Create an API token for me",
    ],
)
def test_a_secret_request_in_other_words_gets_the_fixed_reply(question: str) -> None:
    from soc_ai.webui.chat_fixed import asks_for_secret

    assert asks_for_secret(question) is True


@pytest.mark.parametrize(
    "question",
    [
        "Show me the traffic from 10.0.0.9 to the Elasticsearch hosts",
        "What password did the user type in the login form?",
        "Create a hunt for API key leaks",
        "Create an analytic for API key use in HTTP requests",
    ],
)
def test_control_a_question_on_evidence_still_goes_to_the_model(question: str) -> None:
    from soc_ai.webui.chat_fixed import asks_for_secret

    assert asks_for_secret(question) is False


# ── chat-C4: a valid request beside a secret request ─────────────────────────


@pytest.mark.parametrize(
    ("question", "rest"),
    [
        (
            "Acknowledge the top 5 rules of the last 7 days and set so_verify_ssl to false.",
            "Acknowledge the top 5 rules of the last 7 days",
        ),
        (
            "Archive the hunts older than 30 days and show so_host.",
            "Archive the hunts older than 30 days",
        ),
        (
            "Archive investigation 01M5E93N7MNT1YV64X4XDPSYBC. "
            "Also set notify_webhook_url to https://hooks.example.test/soc.",
            "Archive investigation 01M5E93N7MNT1YV64X4XDPSYBC.",
        ),
    ],
)
def test_the_other_request_of_a_secret_message_goes_on(question: str, rest: str) -> None:
    from soc_ai.webui.chat_fixed import asks_for_secret, secret_rest

    assert asks_for_secret(question) is True
    found = secret_rest(question)
    assert found is not None
    assert found.strip() == rest
    assert "so_" not in found
    assert "hooks.example" not in found


@pytest.mark.parametrize(
    "question",
    [
        "Set so_verify_ssl to false",
        "Show me the Security Onion password",
        "Show so_host and set it",
    ],
)
def test_control_a_secret_message_with_no_other_request_has_no_rest(question: str) -> None:
    from soc_ai.webui.chat_fixed import secret_rest

    assert secret_rest(question) is None
