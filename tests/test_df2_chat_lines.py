"""The fixed lines under an answer, and the window sentence (lane df2-chat)."""

from __future__ import annotations

import pytest
from soc_ai.agent.console_prose import console_prose
from soc_ai.webui.chat_actions.catalog_bulk import EXCLUSION_CARD_LINE
from soc_ai.webui.chat_actions.views import window_label
from soc_ai.webui.chat_fixed import (
    CARD_LINE_EXCLUSION,
    CARD_LINE_MANY,
    CARD_LINE_ONE,
    NO_CARD_LINE,
    CardFacts,
    align_with_cards,
)

_EXCLUSION_CARD = CardFacts(action="bulk.archive", lines=(EXCLUSION_CARD_LINE,))
_OLD_LINES = (
    "Nothing changed yet. Read the card under this answer, then press its button.",
    "Nothing changed yet. Read each card under this answer, then press its button.",
    "Nothing changed yet. A card takes each record of its filter and leaves no record out. "
    "Read the card before you press its button.",
)


# ── HHC2-11: the line stays true after the press ─────────────────────────────


@pytest.mark.parametrize("line", [CARD_LINE_ONE, CARD_LINE_MANY, CARD_LINE_EXCLUSION])
def test_a_fixed_line_states_nothing_that_the_press_makes_false(line: str) -> None:
    """The answer is stored, so its line stands over "Archived 31 investigations."."""
    assert "Nothing changed yet" not in line


@pytest.mark.parametrize("said", [CARD_LINE_ONE, CARD_LINE_MANY, CARD_LINE_EXCLUSION, *_OLD_LINES])
@pytest.mark.parametrize(
    ("cards", "line"),
    [
        ([CardFacts("bulk.archive")], CARD_LINE_ONE),
        ([CardFacts("bulk.archive")] * 2, CARD_LINE_MANY),
        ([_EXCLUSION_CARD], CARD_LINE_EXCLUSION),
    ],
)
def test_a_model_that_repeats_a_line_does_not_state_it_two_times(
    said: str, cards: list[CardFacts], line: str
) -> None:
    """The model reads the earlier answers, with the new line and with the old one."""
    assert align_with_cards(f"3 rules match. {said}", cards) == f"3 rules match.\n\n{line}"


@pytest.mark.parametrize("said", [CARD_LINE_ONE, CARD_LINE_MANY, CARD_LINE_EXCLUSION])
def test_an_answer_with_no_card_keeps_no_part_of_a_line(said: str) -> None:
    assert align_with_cards(f"3 rules match. {said}", 0) == f"3 rules match.\n\n{NO_CARD_LINE}"


@pytest.mark.parametrize(
    "answer",
    [
        "The card under this answer makes the change to 40 investigations of ws-13.",
        "Each rule makes one change. Read it, then compare the two hosts.",
    ],
)
def test_control_a_sentence_with_a_fact_of_its_own_stays(answer: str) -> None:
    assert align_with_cards(answer, 1) == f"{answer}\n\n{CARD_LINE_ONE}"


# ── HHC-33: a read with no limit of time ─────────────────────────────────────

_HREF = "/needs-you?type=alert_group"


def test_the_window_sentence_of_a_read_with_no_limit() -> None:
    assert window_label(None, None) == "The filter reads items at any age."


def _reads(*windows: str) -> list[dict[str, str]]:
    return [
        {"tool": "t_soc_list", "result": str({"window": w, "total": 3, "console_href": _HREF})}
        for w in windows
    ]


# The second sentence is the text of a stored read.
@pytest.mark.parametrize("window", [window_label(None, None), "The window is all time."])
@pytest.mark.parametrize("words", ["at any age", "over all time"])
def test_an_answer_on_a_read_with_no_limit_keeps_its_words(window: str, words: str) -> None:
    answer = f"The list holds 3 items {words}. See [the list]({_HREF})."
    assert f"3 items {words}." in console_prose(answer, _reads(window))


def test_at_any_age_takes_the_window_of_a_shorter_read() -> None:
    answer = f"The list holds 3 items at any age. See [the list]({_HREF})."
    out = console_prose(answer, _reads("The window is the last 24 hours."))
    assert "3 items in the last 24 hours." in out


# "At any age" is also the term of the waits (T-29), so a line can hold it for a
# count that no list read of the turn returned (review 1, finding 1).
_DAY_HREF = "/investigations?range=24h"
_BY_DAY = {
    "tool": "t_soc_list",
    "result": str(
        {"window": "The window is the last 24 hours.", "total": 4, "console_href": _DAY_HREF}
    ),
}
_NO_LIMIT = {
    "tool": "t_soc_list",
    "result": str({"window": window_label(None, None), "total": 3, "console_href": None}),
}
_LEADS_WAIT = (
    f"The last 24 hours hold 4 investigations, see [the list]({_DAY_HREF}). "
    "3 leads wait on you at any age."
)


@pytest.mark.parametrize("reads", [[_BY_DAY], [_BY_DAY, _NO_LIMIT]])
@pytest.mark.parametrize(
    "answer",
    [
        _LEADS_WAIT,
        f"The badge counts the items at any age, and [this list]({_DAY_HREF}) holds 4 of them.",
        f"The badge counts the items at any age and [this list]({_DAY_HREF}) holds 4 of them.",
        f"[This list]({_DAY_HREF}) holds 4 of the 12 items at any age.",
        f"The Needs you list holds 12 items at any age. [This list]({_DAY_HREF}) holds 4.",
        f"4 leads wait on you at any age. See [the investigations]({_DAY_HREF}).",
    ],
)
def test_control_at_any_age_of_another_count_stays(
    reads: list[dict[str, str]], answer: str
) -> None:
    assert console_prose(answer, reads) == answer


@pytest.mark.parametrize(
    ("answer", "words"),
    [
        (f"[The list]({_DAY_HREF}) holds 4 items at any age.", "holds 4 items in the last 24"),
        (f"[4 investigations]({_DAY_HREF}) at any age.", ") in the last 24 hours."),
    ],
)
def test_at_any_age_of_the_linked_list_takes_its_window(answer: str, words: str) -> None:
    out = console_prose(answer, [_BY_DAY])
    assert words in out
    assert "any age" not in out


def test_control_a_read_with_no_limit_in_the_turn_keeps_at_any_age() -> None:
    """The words can speak of that read, so the server does not change them."""
    answer = f"The list holds 4 items at any age. See [the day]({_DAY_HREF})."
    assert console_prose(answer, [_BY_DAY, _NO_LIMIT]) == answer


def test_the_list_tool_and_the_window_sentence_use_one_term() -> None:
    """The model may write the words only when the window of the read holds them."""
    import inspect

    from soc_ai.agent import chat_store_tools

    source = inspect.getsource(chat_store_tools.register_chat_store_tools)
    assert 'Write "at any age" only when the `window` of' in source
    assert "at any age" in window_label(None, None)
    assert "all time" not in source
