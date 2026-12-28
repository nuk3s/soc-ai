"""The console folds lowered investigations by the general sentence of the server."""

from __future__ import annotations

from pathlib import Path

from soc_ai.agent.gates import _NOT_SUPPORTED

ITEMS = Path(__file__).parents[1] / "frontend" / "src" / "lib" / "needsYouItems.ts"


def test_the_console_knows_the_general_sentence_of_a_lowered_verdict() -> None:
    """With another sentence, one line of Needs you holds unrelated rules again."""
    line = f"const LOWERED_LINE = '{_NOT_SUPPORTED.removesuffix('.')}';"
    assert line in ITEMS.read_text(encoding="utf-8")
