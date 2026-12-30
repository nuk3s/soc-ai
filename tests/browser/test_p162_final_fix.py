"""The Investigations list on a narrow window, measured in a browser.

At 390 px the list was 700 px wide in a panel of 340 px. Each verdict was cut,
and no line said that the list scrolls sideways.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# The chips and the controls that end past the right edge of the list.
_PAST = """t => {
  const edge = t.getBoundingClientRect().right;
  return [...t.querySelectorAll('[data-testid^=inv-name-], [data-testid^=inv-facts-] *, ' +
    '[role=columnheader] button, [data-testid=verdict-pill]')]
    .filter(e => e.getBoundingClientRect().right > edge + 1)
    .map(e => e.textContent);
}"""


def _open(page: Page, base: str, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    open_page(page, f"{base}/app/investigations?range=all")
    expect(page.locator("[data-testid^=inv-name-]").first).to_be_visible(timeout=_WAIT_MS)


@pytest.mark.parametrize("width", [360, 390, 640, 719])
def test_a_phone_shows_each_verdict_whole(page: Page, demo_mode_stack: dict, width: int) -> None:
    _open(page, demo_mode_stack["base_url"], width)
    table = page.get_by_test_id("investigations-table")
    assert table.evaluate("t => t.scrollWidth - t.clientWidth") <= 1
    assert table.evaluate(_PAST) == []
    facts = page.locator("[data-testid^=inv-facts-]").first
    expect(facts).to_be_visible()
    expect(page.get_by_test_id("investigations-scroll-cue")).to_have_count(0)


def test_a_wide_window_keeps_the_columns(page: Page, demo_mode_stack: dict) -> None:
    _open(page, demo_mode_stack["base_url"], 1440)
    expect(page.locator("[data-testid^=inv-facts-]")).to_have_count(0)
    expect(page.get_by_test_id("investigations-scroll-cue")).to_have_count(0)


def test_a_list_that_scrolls_says_so(page: Page, demo_mode_stack: dict) -> None:
    _open(page, demo_mode_stack["base_url"], 720)
    table = page.get_by_test_id("investigations-table")
    over = table.evaluate("t => t.scrollWidth - t.clientWidth") > 1
    expect(page.get_by_test_id("investigations-scroll-cue")).to_have_count(1 if over else 0)
    assert over, "the list fits at 720 px, so this test proves nothing"
