"""The chat card in a real browser: the order, the result and the focus (lane chat-cards).

The visual dogfood of 1.6.2 found that the button stood above the effect
(HHC-24), that a finished card read as a proposal (HHC-25), and that the
keyboard focus went to the page body after a press and after an Undo
(HHC-49). A browser drops the focus of a button that goes off, and jsdom does
not, so the focus is measured here.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, expect

from tests.browser.quiet_page import open_page
from tests.browser.test_chat_action_card import (
    _WAIT_MS,
    _ask,
    _login,
    card_stack,  # noqa: F401 - the fixture of the seeded stack with the scripted model
)

pytestmark = pytest.mark.browser


def _top(part: Locator) -> float:
    box = part.bounding_box()
    assert box is not None
    return box["y"]


@pytest.mark.parametrize("width", [1440, 390])
def test_the_card_reads_as_a_result_and_keeps_the_focus(
    page: Page,
    card_stack: dict[str, Any],  # noqa: F811 - the fixture
    width: int,
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    base = card_stack["base_url"]
    _login(page, base, card_stack["manifest"])
    open_page(page, f"{base}/app/investigations?range=all")
    _ask(page, "Archive the investigations older than 30 days")
    card = page.get_by_test_id("action-card").last
    press = card.get_by_test_id("action-press")
    expect(press).to_be_visible(timeout=_WAIT_MS)

    # Open: the effect, then the button, then the samples.
    effect, sample = card.get_by_test_id("action-note-line"), card.get_by_test_id("action-sample")
    assert _top(effect) < _top(press) < _top(sample)

    # Finished: the result is the title, and the keyboard is on it.
    press.focus()
    page.keyboard.press("Enter")
    result = card.get_by_test_id("action-result")
    expect(result).to_have_text(re.compile(r"^Archived \d+ investigations?\."), timeout=_WAIT_MS)
    expect(result).to_be_focused(timeout=_WAIT_MS)
    expect(card).not_to_contain_text("Proposed change")
    expect(card.get_by_test_id("action-by")).to_have_text(
        re.compile(r"^\S+, \d{4}-\d\d-\d\d \d\d:\d\d UTC\. Reason: Old, no action\.$")
    )
    undo = card.get_by_test_id("action-undo")
    assert _top(result) < _top(card.get_by_test_id("action-by")) < _top(undo)
    expect(card.get_by_test_id("action-sample")).to_have_count(0)
    # The next Tab reaches Undo.
    page.keyboard.press("Tab")
    expect(undo).to_be_focused()

    page.keyboard.press("Enter")
    undone = card.get_by_test_id("action-undo-line")
    expect(undone).to_be_focused(timeout=_WAIT_MS)
    expect(undone).to_have_text(re.compile(r"^Restored \d+ investigations?\."))
    # No part is wider than the card.
    assert card.evaluate("e => e.scrollWidth <= e.clientWidth + 1")
