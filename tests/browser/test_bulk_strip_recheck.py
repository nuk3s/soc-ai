"""The selection strip of the Hunts tab covers no row (recheck 2026-12-16, finding 15).

The strip held the bulk bar of the hunts. At 1024 px or less it wrapped to
two lines. As an overlay it lay over the first hunt row, so the operator
could not clear that row from its check box. The strip is now part of the
one bar at the bottom of the window (bulk-chat round 2), under the page, so
it covers no row at any width.
"""

from __future__ import annotations

from typing import Any

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page
from tests.browser.test_bulk_needs_you import _login, bulk_stack  # noqa: F401 - fixture

pytestmark = pytest.mark.browser

_BOXES = """() => [...document.querySelectorAll('main input[type=checkbox], main [role=checkbox]')]
  .filter((el) => el.offsetParent !== null)
  .map((el) => { const r = el.getBoundingClientRect();
    return {x: r.left + r.width / 2, y: r.top + r.height / 2}; })"""
_HIT = """([x, y]) => { const el = document.elementFromPoint(x, y); if (!el) return 'nothing';
  return el.closest('[data-testid=list-toolbar-selection]') ? 'IN-STRIP' : el.tagName; }"""


@pytest.mark.parametrize("width", [900, 1024, 1280])
def test_the_hunts_strip_covers_no_row(
    page: Page,
    bulk_stack: dict[str, Any],  # noqa: F811
    width: int,
) -> None:
    base = bulk_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 1000})
    _login(page, base, bulk_stack["manifest"])
    open_page(page, f"{base}/app/hunts?tab=hunts&range=30d")
    page.wait_for_function(f"({_BOXES})().length >= 3", timeout=20000)
    before = page.evaluate(_BOXES)
    assert len(before) >= 3, before
    page.mouse.click(before[1]["x"], before[1]["y"])
    strip = page.get_by_test_id("list-toolbar-selection")
    expect(strip).to_be_visible(timeout=20000)
    page.wait_for_timeout(500)
    after = page.evaluate(_BOXES)
    hits = [page.evaluate(_HIT, [b["x"], b["y"]]) for b in after[1:4]]
    assert all(h != "IN-STRIP" for h in hits), f"the strip lies over a row check box: {hits}"
    # The strip is in the bar under the page, and the tick moved no row.
    assert strip.evaluate("(el) => !!el.closest('[data-selection-bar]')")
    page_box = page.locator("#main-content").bounding_box()
    strip_box = strip.bounding_box()
    assert page_box is not None and strip_box is not None
    assert strip_box["y"] >= page_box["y"] + page_box["height"] - 1, (strip_box, page_box)
    assert [round(b["y"], 1) for b in after] == [round(b["y"], 1) for b in before]
