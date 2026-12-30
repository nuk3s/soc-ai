"""One rule for the end of a sentence: a headline never states a cut text.

``gates._headline_sentence`` and ``hunt_words.lead_sentence`` ended a sentence
at an initial, an abbreviation or a stop inside quotes. The data is synthetic.
"""

from __future__ import annotations

import pytest
from soc_ai.agent.gates import run_text
from soc_ai.api.webui import _timeline
from soc_ai.hunting.hunt_words import lead_sentence

_REST = "A second sentence follows."


def _headline(summary: str) -> str:
    """The headline of a report whose verdict a gate changed."""
    return run_text(
        {"summary": summary, "model_summary": "The text of the model."},
        rationale=None,
        summary=None,
    ).headline


@pytest.mark.parametrize(
    "first",
    [
        "The login came from J. Smith on ws-1.",
        "The account belongs to Dr. Smith.",
        "The scan came from the U.S. East region.",
        "The mail names Example Corp. Services as its sender.",
        'The note says "the host is safe. It is not" in one line.',
        "The note says 'the host is safe. It is not' in one line.",
        "The host (seen by sensor 40a. Then by 50b) sent a request.",
        "The host sent approx. 40 requests.",
    ],
)
def test_a_stop_inside_a_sentence_cuts_no_headline(first: str) -> None:
    text = f"{first} {_REST}"
    assert _headline(text) == first.removesuffix(".")
    assert lead_sentence(text) == first


@pytest.mark.parametrize(
    ("text", "headline", "lead"),
    [
        (
            "The host is clean. The scan got no answer.",
            "The host is clean",
            "The host is clean.",
        ),
        ("The host is clean.", "The host is clean.", "The host is clean."),
        ("Is the host clean? It is.", "Is the host clean?", "Is the host clean?"),
        # A mark that nothing closes holds no sentence open.
        ('The 5" disk is clean. The host is up.', 'The 5" disk is clean', 'The 5" disk is clean.'),
        (
            "The host (ws-1 is clean. It is up.",
            "The host (ws-1 is clean",
            "The host (ws-1 is clean.",
        ),
        (
            "In the '90s style. The host is up. All fine.",
            "In the '90s style",
            "In the '90s style.",
        ),
        ("", "", ""),
    ],
)
def test_control_a_sentence_that_ends_stands_alone(text: str, headline: str, lead: str) -> None:
    assert _headline(text) == headline
    assert lead_sentence(text) == lead


def test_the_row_of_a_changed_verdict_states_the_whole_sentence() -> None:
    summary = f"The login came from J. Smith on ws-1. {_REST}"
    row = _timeline.list_headline(
        {"summary": summary, "model_summary": "The text of the model."},
        rationale=None,
        summary=None,
        mark=None,
    )
    assert row == "The login came from J. Smith on ws-1."
