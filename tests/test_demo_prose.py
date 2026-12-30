"""The style of the texts of the sample data that a page shows.

A recording keeps its steps, its thoughts and its evidence lines as soc-ai wrote them. What
the page shows as a conclusion follows the style of the console: no dash as a pause, and no cut
text. A text that a person or a script wrote has no sentence of more than 25 words too.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from scripts.demo import corrections
from soc_ai.demo import fixtures as fx

MAX_WORDS = 25
_DASH = re.compile(r"[\u2013\u2014\u2026]|\.\.\.")
# The parts of a report that hold no prose: ids, names of fields and codes.
_NO_PROSE = frozenset(
    {"citations", "verdict", "resolution", "follow_up", "authorized_activity", "impact", "stage"}
)
_NO_TEXT_ARGS = frozenset({"alert_id"})


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            if key not in _NO_PROSE | _NO_TEXT_ARGS | {"tool_name", "charts", "event_time", "ends"}:
                yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


def _questions(events: list[dict[str, Any]]) -> list[str]:
    return [
        question
        for event in events
        if event["kind"] == "investigation_transcript"
        for question in event["payload"].get("open_questions") or []
    ]


def _shown() -> Iterator[tuple[str, bool, str]]:
    """The id of a record, whether a person or a script wrote the text, and the text."""
    doc = fx.load_fixtures()
    replays = [
        {**r["investigation"], "id": r["alert_es_id"], "events": r["events"], "origin": r["origin"]}
        for r in doc["replays"]
    ]
    for run in [*doc["investigations"], *replays]:
        written = run["origin"] == "sample"
        for text in _strings([run["summary"], run["report"], _questions(run["events"])]):
            yield run["id"], written, text
        # The headline of a recording is a written text (build_story._HEADLINES).
        if run["rationale"]:
            yield run["id"], True, run["rationale"]
    for hunt in doc["hunts"]:
        for text in _strings([hunt["narrative"], hunt["report"]]):
            yield hunt["id"], True, text


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.?!])\s+", text) if s]


def test_no_shown_text_holds_a_dash_or_a_cut() -> None:
    texts = list(_shown())
    assert len(texts) > 300
    assert [(rid, text) for rid, _written, text in texts if _DASH.search(text)] == []


def test_no_written_text_has_a_long_sentence_or_an_open_end() -> None:
    written = [(rid, text) for rid, by_hand, text in _shown() if by_hand]
    assert len(written) > 200
    long = [
        (rid, len(sentence.split()), sentence)
        for rid, text in written
        for sentence in _sentences(text)
        if len(sentence.split()) > MAX_WORDS
    ]
    assert long == []
    # A canned answer joins a reason to the next sentence, so a reason ends with a full stop.
    doc = fx.load_fixtures()
    reasons = [
        (run["id"], action["rationale"])
        for run in doc["investigations"]
        for action in (run["report"] or {}).get("recommended_actions") or []
    ]
    assert len(reasons) >= 29
    assert [(rid, text) for rid, text in reasons if text[-1] not in ".?!"] == []


def test_the_recordings_held_the_dashes_that_the_build_replaces() -> None:
    """The control: the rule finds the dash in the recorded text of a correction."""
    pairs = [
        pair
        for entry in [*corrections.CORRECTIONS.values(), *corrections.REPLAY_CORRECTIONS.values()]
        for pair in entry.text
    ]
    assert len([old for old, _new in pairs if _DASH.search(old)]) > 15
    assert not [new for _old, new in pairs if _DASH.search(new)]
