"""The focus ring that a panel cut, and the field that showed none (panel of 1.6.2, L7).

A timeline row fills its panel, and the panel clips its content. The ring of
2 px stood 2 px outside the row, so the left and the right side of it were
gone. The search field of the command palette showed no ring at all.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Locator, Page, expect

from tests.browser.quiet_page import open_page
from tests.browser.test_demo_first_visit import EMOTET

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# The room of the ring on each side: the edge of the ring against the nearest
# parent that clips. A negative number is the part that nobody sees.
_RING = """e => {
  const s = getComputedStyle(e), r = e.getBoundingClientRect();
  const out = parseFloat(s.outlineOffset) + parseFloat(s.outlineWidth);
  let p = e.parentElement;
  while (p && getComputedStyle(p).overflowX === 'visible') p = p.parentElement;
  const c = p.getBoundingClientRect();
  return { style: s.outlineStyle, width: parseFloat(s.outlineWidth), color: s.outlineColor,
           left: r.left - out - c.left, right: c.right - r.right - out };
}"""


# Tailwind draws `outline-none` as a solid outline of 2 px with no color, so the
# style and the width alone do not show that a person sees the ring.
_NO_COLOR = ("transparent", "rgba(0, 0, 0, 0)")


def _whole_ring(control: Locator) -> None:
    ring = control.evaluate(_RING)
    assert ring["style"] == "solid" and ring["width"] == 2, ring
    assert ring["color"] not in _NO_COLOR, ring
    assert ring["left"] >= 0 and ring["right"] >= 0, ring


def _walk_to(page: Page, control: Locator) -> None:
    """Put the keyboard focus on the control with Tab, as an analyst does."""
    control.scroll_into_view_if_needed(timeout=_WAIT_MS)
    control.focus()
    page.keyboard.press("Shift+Tab")
    page.keyboard.press("Tab")
    expect(control).to_be_focused()


def _open_timeline(page: Page, base: str) -> None:
    """Open the investigation timeline, which is closed at the load (P-14)."""
    open_page(page, f"{base}/app/investigation/{EMOTET}")
    fold = page.get_by_role("button", name="Investigation timeline", exact=True)
    expect(fold).to_have_attribute("aria-expanded", "false", timeout=_WAIT_MS)
    fold.click()


def test_each_timeline_row_of_an_investigation_shows_its_whole_ring(
    page: Page, demo_mode_stack: dict
) -> None:
    _open_timeline(page, demo_mode_stack["base_url"])
    rows = page.locator("button[id^='tl-']")
    expect(rows.first).to_be_visible(timeout=_WAIT_MS)
    _walk_to(page, rows.first)
    _whole_ring(rows.first)
    # NEGATIVE CONTROL: the ring outside the row does not fit in the panel.
    rows.first.evaluate("e => { e.style.outlineOffset = '2px'; }")
    assert rows.first.evaluate(_RING)["left"] < 0


def test_the_folds_of_the_queries_show_their_whole_ring(page: Page, demo_mode_stack: dict) -> None:
    _open_timeline(page, demo_mode_stack["base_url"])
    closed = page.get_by_test_id("timeline-queries").first
    _walk_to(page, closed)
    _whole_ring(closed)
    page.keyboard.press("Enter")
    fold = page.get_by_test_id("timeline-queries-fold").first
    _walk_to(page, fold)
    _whole_ring(fold)


def test_the_search_field_of_the_palette_shows_a_whole_ring(
    page: Page, demo_mode_stack: dict
) -> None:
    open_page(page, f"{demo_mode_stack['base_url']}/app/needs-you")
    page.keyboard.press("Control+k")
    field = page.get_by_role("combobox", name="").and_(
        page.get_by_placeholder("Search commands, screens, hosts")
    )
    expect(field).to_be_focused(timeout=_WAIT_MS)
    _whole_ring(field)
    # NEGATIVE CONTROL: the class that hid the ring gives an outline with no color.
    field.evaluate("e => e.classList.add('outline-none')")
    assert field.evaluate(_RING)["color"] in _NO_COLOR
