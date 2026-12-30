"""The fold of presses leaves out one instruction of the server (visual dogfood 2, NY2-14).

The hint of a rule with weak evidence only ends with an instruction. The bulk
bar holds that option, and the record of a past press does not. The console
drops the instruction by its words, so the two texts must stay equal.
"""

from __future__ import annotations

import re
from pathlib import Path

from soc_ai.webui.bulk_handlers import rule

_FOLD = Path(__file__).parents[1] / "frontend/src/components/queue/BulkPressFold.tsx"


def test_the_fold_drops_the_words_of_the_server() -> None:
    found = re.search(r"WEAK_OPTION_HINT = '([^']+)'", _FOLD.read_text(encoding="utf-8"))
    assert found is not None
    hint = rule._HINTS[rule.SKIP_WEAK_ONLY]
    assert hint.endswith(f" {found.group(1)}")
    # NEGATIVE CONTROL: the line keeps the reason of the skip.
    assert hint.removesuffix(f" {found.group(1)}").endswith("has weak evidence.")
