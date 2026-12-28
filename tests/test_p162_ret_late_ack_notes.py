"""The notes of a pending acknowledge use the name of the setting (T-11)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.api.webui._timeline import FLOW_UNREAD, _ack_pending_note

_ON = "The automatic acknowledge is on. "


def _note(**payload: Any) -> str:
    note = _ack_pending_note([SimpleNamespace(kind="auto_ack_skipped", payload=payload)])
    assert note is not None
    return note


@pytest.mark.parametrize(
    "payload",
    [
        {"reason": "no_investigation"},
        {"reason": "oracle_dissent"},
        {"reason": "oracle_other_verdict"},
        {"reason": "uncited"},
        {"reason": "ioc_hit"},
        {"reason": "ioc_unread"},
        {"reason": "ioc_unread", "cause": FLOW_UNREAD},
    ],
    ids=lambda p: "-".join(p.values()),
)
def test_a_note_starts_with_the_name_of_the_setting(payload: dict[str, Any]) -> None:
    note = _note(**payload)
    assert note.startswith(_ON)
    assert "uto-ack" not in note


def test_the_note_of_a_low_confidence_names_the_threshold() -> None:
    assert _note(reason="below_threshold", confidence=0.7, threshold=0.9) == (
        "The automatic acknowledge is on. Confidence 0.70 is below the 0.90 threshold of the "
        "automatic acknowledge."
    )
