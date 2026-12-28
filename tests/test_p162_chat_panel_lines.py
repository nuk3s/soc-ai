"""The fixed line under an answer with a card (lane chat-panel, HHC-48)."""

from __future__ import annotations

import pytest
from soc_ai.webui.chat_fixed import CARD_LINE_MANY, CARD_LINE_ONE, align_with_cards


def test_the_fixed_lines_name_the_button_of_the_card() -> None:
    assert CARD_LINE_ONE == (
        "Nothing changed yet. Read the card under this answer, then press its button."
    )
    assert CARD_LINE_MANY == (
        "Nothing changed yet. Read each card under this answer, then press its button."
    )


@pytest.mark.parametrize(
    "said",
    [
        CARD_LINE_ONE,
        CARD_LINE_MANY,
        "Read the card under this answer, then press its button.",
        "Read each card and press its button.",
        # The line before this change: a model can still write it.
        "Nothing changed yet. Press the card under this answer to make the change.",
        "Nothing changed yet. Press a card under this answer to make its change.",
    ],
)
@pytest.mark.parametrize(("cards", "line"), [(1, CARD_LINE_ONE), (2, CARD_LINE_MANY)])
def test_the_fixed_line_stands_one_time(said: str, cards: int, line: str) -> None:
    assert align_with_cards(f"3 rules match. {said}", cards) == f"3 rules match.\n\n{line}"


def test_a_sentence_on_the_buttons_of_a_device_stays() -> None:
    answer = "The smart card reader has a button. Read the event before the logon."
    assert align_with_cards(answer, 1) == f"{answer}\n\n{CARD_LINE_ONE}"
