"""The sample data of the capture stack uses the action names of the console.

Dogfood of 1.6.3, CI-03: the page of a failed investigation printed "Re-run this
detection" beside the button "Investigate again".
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

_SEED = Path(__file__).resolve().parents[1] / "scripts" / "demo" / "seed_demo.py"
_RETIRED = re.compile(r"\bre-?run|\bthe run was\b", re.IGNORECASE)


def _texts() -> list[str]:
    """Each text of the seed that is no docstring."""
    tree = ast.parse(_SEED.read_text(encoding="utf-8"))
    docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
    return [
        n.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs
    ]


def test_the_sample_data_says_investigate_again_and_hunt_again() -> None:
    texts = _texts()
    assert [t for t in texts if _RETIRED.search(t)] == []
    assert "Investigate again when the model gateway answers." in texts
    assert {"Hunt again tomorrow", "Hunt again after containment"} <= set(texts)
    assert any("the hunt stopped" in t and "Hunt again to complete the sweep." in t for t in texts)
