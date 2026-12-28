"""The words of the Auto-Investigate bell titles and of the retry sentence (SS-13, CI-03).

One investigation is an "investigation", one pass is a "sweep", and a new investigation of
the same alert is "Investigate again".
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from soc_ai.webui import autotriage_health as ah

ROOT = Path(__file__).resolve().parents[1]
ERROR = "ModelHTTPError in investigation_loop"
TEXTS = {
    "pause": ah.pause_text(datetime(2026, 12, 20, 12, 0, tzinfo=UTC), 5, ERROR),
    "gateway": ah.gateway_pause_text(2, ERROR),
    "alarm": ah.alarm_text(7, ERROR),
    "retry": ah.retry_rule_sentence(
        enabled=False, interval_minutes=5, limit=2, window_words="the last 24 hours"
    ),
}


@pytest.mark.parametrize("name", TEXTS)
def test_no_text_for_a_person_names_an_investigation_a_run(name: str) -> None:
    assert not re.search(r"\b(re-)?runs?\b", TEXTS[name], re.I), TEXTS[name]


@pytest.mark.parametrize("name", TEXTS)
def test_each_sentence_has_at_most_25_words(name: str) -> None:
    for sentence in TEXTS[name].split(". "):
        assert len(sentence.split()) <= 25, sentence


def test_the_retry_sentence_names_the_button() -> None:
    assert TEXTS["retry"].endswith("Investigate again to get a verdict.")


def test_no_reader_matches_an_old_title() -> None:
    old = re.compile(
        r"Auto-Investigate runs failed|runs failed, and no run|before each scheduled run\. A test"
    )
    files = [
        path
        for folder, kinds in (("soc_ai", {".py"}), ("frontend/src", {".ts", ".tsx"}))
        for path in (ROOT / folder).rglob("*")
        if path.suffix in kinds
    ]
    assert files
    held = [str(p.relative_to(ROOT)) for p in files if old.search(p.read_text(encoding="utf-8"))]
    assert held == []
