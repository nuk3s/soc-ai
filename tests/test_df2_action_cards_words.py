"""The end mark of a list headline (AL2-06), and the word "rules" of the alert step."""

from __future__ import annotations

import pytest
from soc_ai.api.webui._timeline import _detail_for, list_headline


@pytest.mark.parametrize(
    ("text", "row"),
    [
        (
            "The evidence does not support the answer of the model",
            "The evidence does not support the answer of the model.",
        ),
        ("The host is a scanner (approved)", "The host is a scanner (approved)."),
        # NEGATIVE CONTROLS: a text with an end mark, and no text.
        ("The host is a scanner.", "The host is a scanner."),
        ("Is the host a scanner?", "Is the host a scanner?"),
        ('The rule says "stop."', 'The rule says "stop."'),
        ("The rule says \u201cstop.\u201d", "The rule says \u201cstop.\u201d"),
        ("", ""),
    ],
)
def test_the_headline_of_a_row_ends_with_an_end_mark(text: str, row: str) -> None:
    assert list_headline({}, rationale=text, summary=None, mark=None) == row


@pytest.mark.parametrize(("rules", "words"), [(1, "1 rule name"), (12, "12 rules name")])
def test_the_alert_step_counts_rules(rules: int, words: str) -> None:
    payload = {"enrichments": {}, "host_alert_profile": {f"r{n}": 1 for n in range(rules)}}
    text = _detail_for("alert_context", payload)
    assert f"Alerts of {words} the host in the window." in text
    assert "alert type" not in text
