"""The card of an escalate with no answer carries the end of its hold (CI2-02)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from soc_ai.store import escalations as esc_svc
from soc_ai.webui import no_answer

from tests.test_escalate_no_answer import (  # noqa: F401 - pytest fixtures
    _card,
    _execute,
    _Grid,
    _seed_investigation,
    client,
    grid,
)
from tests.test_escalate_reservation import _RULE, _backdate


def test_the_card_carries_the_end_of_the_hold(client: TestClient, grid: _Grid) -> None:  # noqa: F811
    inv_id = _seed_investigation(client)
    assert _card(client, inv_id)["heldUntil"] is None
    grid.faults = ["timeout"]
    before = datetime.now(UTC)
    _execute(client, inv_id)
    card = _card(client, inv_id)
    held = datetime.fromisoformat(card["heldUntil"])
    assert before + esc_svc.SETTLING <= held <= before + esc_svc.SETTLING + timedelta(minutes=2)
    # The card prints the minute, so the end is a full minute, and the note
    # of the card states the same one.
    assert (held.second, held.microsecond) == (0, 0)
    assert f"until {held:%H:%M} UTC." in card["pendingNote"]
    # NEGATIVE CONTROL: after the hold the note stays, and nothing holds the press.
    _backdate(client, minutes=16)
    card = _card(client, inv_id)
    assert card["pendingNote"] and card["heldUntil"] is None


@pytest.mark.parametrize(("second", "minute"), [(0, 15), (1, 16), (59, 16)])
def test_the_hold_ends_on_the_next_full_minute(second: int, minute: int) -> None:
    claimed = datetime(2026, 12, 27, 8, 0, second)
    claim = esc_svc.OpenClaim(1, True, _RULE, None, claimed, True)
    note = no_answer.claim_note(claim)
    assert note is not None and note.endswith(f"until 08:{minute} UTC.")
