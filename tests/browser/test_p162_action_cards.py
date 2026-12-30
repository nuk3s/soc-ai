"""The card of a waiting action keeps its height after "Confirm dismiss" (AL-19).

The card folded after the press, and the button of the next block moved under
the pointer. jsdom has no layout, so this check needs a browser.

The demo grid takes no write, so the test answers the write route itself.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.bar_seed import ACK_RUN
from tests.browser.quiet_page import open_page
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# The nearest button at a point, when it is outside the card of the press.
_FOREIGN_BUTTON = """([x, y]) => {
  const card = document.querySelector('[data-testid="action-card-0"]');
  const button = document.elementFromPoint(x, y)?.closest('button, a');
  return button && !card.contains(button) ? button.textContent : null; }"""


@pytest.fixture
def card(page: Page, bar_stack: dict[str, Any]) -> Locator:
    url = str(bar_stack["base_url"])
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, url, bar_stack["manifest"])

    def dismissed(route: Route) -> None:
        body = {"dismissed": True, "by": "analyst", "at": "2026-12-25T21:00:00Z"}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(body))

    page.route(f"**/api/v1/investigations/{ACK_RUN}/actions/*/dismiss", dismissed)
    open_page(page, f"{url}/app/alerts?range=30d&drawer={ACK_RUN}")
    found = page.get_by_role("dialog").get_by_test_id("action-card-0")
    expect(found).to_be_visible(timeout=_WAIT_MS)
    found.get_by_role("button", name=re.compile("^Dismiss")).click()
    expect(found.get_by_role("button", name="Confirm dismiss")).to_be_enabled(timeout=_WAIT_MS)
    return found


def _height(card: Locator) -> float:
    box = card.bounding_box()
    assert box is not None
    return box["height"]


def test_no_button_of_another_block_moves_under_the_pointer(page: Page, card: Locator) -> None:
    press = card.get_by_role("button", name="Confirm dismiss")
    box = press.bounding_box()
    assert box is not None
    before = _height(card)
    press.click()
    expect(card.get_by_test_id("action-dismissed")).to_be_visible(timeout=_WAIT_MS)
    assert _height(card) == pytest.approx(before, abs=1)
    x = box["x"] + box["width"] / 2
    for part in (0.1, 0.5, 0.9):
        assert page.evaluate(_FOREIGN_BUTTON, [x, box["y"] + box["height"] * part]) is None
    # The card takes its own height again when the pointer leaves it.
    page.mouse.move(5, 5, steps=4)
    page.wait_for_function(
        "h => document.querySelector('[data-testid=\"action-card-0\"]').offsetHeight < h",
        arg=before - 10,
    )


def test_the_keyboard_keeps_the_height_until_the_focus_leaves(page: Page, card: Locator) -> None:
    before = _height(card)
    card.get_by_role("button", name="Confirm dismiss").focus()
    page.keyboard.press("Enter")
    expect(card.get_by_test_id("action-dismissed")).to_be_visible(timeout=_WAIT_MS)
    assert _height(card) == pytest.approx(before, abs=1)
    expect(card).to_be_focused()
    page.keyboard.press("Tab")
    expect(card.get_by_test_id("action-undo-dismiss")).to_be_focused()
    assert _height(card) == pytest.approx(before, abs=1)
    page.keyboard.press("Tab")
    page.wait_for_function(
        "h => document.querySelector('[data-testid=\"action-card-0\"]').offsetHeight < h",
        arg=before - 10,
    )
