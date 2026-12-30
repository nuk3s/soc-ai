"""The question of a waiting action stays clear of the lower edge (WK2-07).

The key d scrolled the row before its question had a height, and the focus then
put Cancel on the edge of the window, which cut the ring of the button. jsdom has
no layout, so this check needs a browser.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Locator, Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# Put the lower edge of the row 4 px above the edge of the window.
_TO_THE_EDGE = """e => { const main = document.querySelector('main'); main.scrollTo(0, 0);
  const free = window.innerHeight - 4 - e.getBoundingClientRect().bottom;
  if (free > 0) main.style.paddingTop = `${free}px`; else main.scrollTo(0, -free); }"""
_BOTTOM = "e => Math.round(e.getBoundingClientRect().bottom)"


def _active_row(page: Page, stack: dict, height: int) -> Locator:
    """The highlighted true positive row, at the lower edge of the window."""
    page.set_viewport_size({"width": 1440, "height": height})
    open_page(page, f"{stack['base_url']}/app/needs-you")
    row = page.locator(
        "[data-testid=needs-you-item][data-type=investigation]",
        has=page.locator("[data-key-confirm=true]"),
    ).first
    expect(row).to_be_visible(timeout=_WAIT_MS)
    count = page.get_by_test_id("needs-you-item").count()
    for _ in range(count):
        if row.get_attribute("data-active") == "true":
            break
        active = page.locator("[data-testid=needs-you-item][data-active=true]")
        before = active.get_attribute("id") if active.count() else None
        page.keyboard.press("j")
        page.wait_for_function(
            """id => { const a = document.querySelector(
                 '[data-testid=needs-you-item][data-active=true]');
                 return a && a.id !== id; }""",
            arg=before,
            timeout=_WAIT_MS,
        )
    expect(row).to_have_attribute("data-active", "true")
    row.evaluate(_TO_THE_EDGE)
    assert abs(row.evaluate(_BOTTOM) - (height - 4)) <= 2
    return row


@pytest.mark.parametrize("height", [900, 800])
def test_the_key_d_leaves_the_whole_question_in_the_window(
    page: Page, demo_mode_stack: dict, height: int
) -> None:
    row = _active_row(page, demo_mode_stack, height)
    page.keyboard.press("d")
    cancel = row.get_by_role("button", name="Cancel")
    expect(cancel).to_be_focused(timeout=_WAIT_MS)
    # The queue effect arrives after the question and adds words to it.
    expect(row.get_by_role("button", name="Confirm dismiss")).to_be_enabled(timeout=_WAIT_MS)
    page.wait_for_function(
        """h => { const b = document.activeElement.getBoundingClientRect();
             return b.top > 0 && b.bottom <= h - 12; }""",
        arg=height,
        timeout=_WAIT_MS,
    )
