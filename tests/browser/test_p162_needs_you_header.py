"""The header of Needs you in a browser (lane needs-you-header).

With two digits in the counts of the type chips, the time filter moved to the
right edge and the links fell to a second row, so the header moved while a sweep
added rows (visual dogfood 2026-12-25, NY-15).

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.quiet_page import open_page
from tests.browser.still_page import boxes, wait_until_still

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
# The list, and the reads that put a late notice above its rows.
_READS = (
    r"/api/v1/needs-you/items",
    r"/api/v1/grid/gaps\?",
    r"/api/v1/leads\?",
    r"/api/v1/bulk/presses\?",
    r"/api/v1/rule-decisions",
)


def _open(page: Page, stack: dict, width: int, counts: dict[str, int] | None) -> dict[str, dict]:
    """Open the page with the counts in the list answer. Return the boxes."""

    def answer(route: Route) -> None:
        response = route.fetch()
        body = response.json()
        if counts is not None:
            body["counts_by_type"] = counts
        route.fulfill(response=response, body=json.dumps(body))

    page.unroute("**/api/v1/needs-you/items*")
    page.route("**/api/v1/needs-you/items*", answer)
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{stack['base_url']}/app/needs-you")
    expect(page.get_by_test_id("needs-you-item").first).to_be_visible(timeout=_WAIT_MS)
    wait_until_still(page, *_READS)
    # A late notice scrolls the page by its height, so that the rows stay. The place of the
    # header is its place at the top of the page.
    page.locator("main").evaluate("e => e.scrollTo(0, 0)")
    parts = {
        "title": page.get_by_role("heading", level=1, name="Needs you"),
        "chips": page.get_by_test_id("needs-you-filters"),
        "time": page.locator("[data-testid=needs-you-filters] + *"),
        "flow": page.get_by_role("link", name="How this flows"),
        "words": page.get_by_role("button", name="What the words mean"),
    }
    return dict(zip(parts, boxes(*parts.values()), strict=True))


def _counts(n: int) -> dict[str, int]:
    return {"campaign": n, "investigation": n, "lead": n, "rule": n, "alert_group": n}


def test_two_digits_in_the_chips_move_no_control_of_the_header(
    page: Page, demo_mode_stack: dict
) -> None:
    few = _open(page, demo_mode_stack, 1440, _counts(3))
    many = _open(page, demo_mode_stack, 1440, _counts(29))
    for name in ("time", "flow", "words"):
        for side in ("x", "y"):
            assert abs(few[name][side] - many[name][side]) <= 1, (name, few[name], many[name])


@pytest.mark.parametrize("width", [390, 1440])
def test_the_header_holds_its_links_in_the_window(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    header = _open(page, demo_mode_stack, width, None)
    for name in ("flow", "words"):
        box = header[name]
        assert box["x"] >= 0, (name, box)
        assert box["x"] + box["width"] <= width, (name, box)
        # The links stand above the chips, in the row of the title or under it.
        assert box["y"] + box["height"] <= header["chips"]["y"], (name, box)
        assert box["y"] + box["height"] >= header["title"]["y"], (name, box)
    # One page, with no scroll to the side.
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
