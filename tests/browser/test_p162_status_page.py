"""The time filter of Status in the head of the escalations panel (SS-06, D-34).

A panel cuts what passes its frame, and the menu of a custom range hangs under
the filter. The menu must stay whole at the width of a phone and of a desktop.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# The points of an element that the page shows: a cut part answers with the
# element behind it.
_CUT = """e => {
  const b = e.getBoundingClientRect(), out = [];
  for (const x of [b.left + 4, b.right - 4])
    for (const y of [b.top + 4, b.bottom - 4]) {
      const hit = document.elementFromPoint(x, y);
      if (!hit || !e.contains(hit)) out.push([Math.round(x), Math.round(y)]);
    }
  return out;
}"""


@pytest.mark.parametrize("width", [390, 1440])
def test_the_custom_range_menu_is_whole_in_the_panel(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{demo_mode_stack['base_url']}/app/operate")
    panel = page.locator("[data-tour='status-escalations']")
    segments = panel.get_by_test_id("time-segments")
    expect(segments).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("time-segments")).to_have_count(1)
    assert segments.evaluate("e => e.scrollWidth - e.clientWidth") <= 1
    segments.get_by_role("button", name="Custom date range").click()
    menu = page.get_by_test_id("custom-range-menu")
    expect(menu).to_be_visible(timeout=_WAIT_MS)
    # The menu opens with a short movement, and its last part can be below the
    # window until the page scrolls.
    menu.get_by_role("button", name="Apply").scroll_into_view_if_needed()
    page.wait_for_timeout(400)
    menu.evaluate("e => e.scrollIntoView({ block: 'center' })")
    assert menu.evaluate(_CUT) == []


def test_a_press_on_the_filter_keeps_the_range_in_the_address(
    page: Page, demo_mode_stack: dict
) -> None:
    page.set_viewport_size({"width": 1440, "height": 900})
    open_page(page, f"{demo_mode_stack['base_url']}/app/operate")
    panel = page.locator("[data-tour='status-escalations']")
    panel.get_by_role("button", name="7d").click()
    expect(panel.get_by_role("button", name="7d")).to_have_attribute(
        "aria-pressed", "true", timeout=_WAIT_MS
    )
    assert parse_qs(urlparse(page.url).query).get("range") == ["7d"]
    # The press moves no page: the panel stays in the window.
    expect(panel.get_by_test_id("time-segments")).to_be_in_viewport()
