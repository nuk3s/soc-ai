"""The width of the longer words of the analytics (dogfood of 1.6.2, SS-14 and HHC-40).

* SS-14: a baseline row of Status names the unit of its blind count. The text must hold
  one line in its cell of 334 px, or the columns of the rows leave their line.
* HHC-40: in the table of the analytics, a line of the hits cell started or ended with a
  separator.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json

import pytest
from playwright.sync_api import Page, Route, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# The lines of an element, and the distance from the end of its text to its right edge.
_LINES = """e => {
  const text = document.createRange(); text.selectNodeContents(e);
  const rects = [...text.getClientRects()].filter(r => r.width > 0);
  const tops = new Set(rects.map(r => Math.round(r.top)));
  return { lines: tops.size, width: e.getBoundingClientRect().width,
           room: e.getBoundingClientRect().right - text.getBoundingClientRect().right };
}"""


def test_the_coverage_of_a_baseline_row_holds_one_line(page: Page, demo_mode_stack: dict) -> None:
    def coverage(route: Route) -> None:
        body = route.fetch().json()
        for spec in body["specs"]:
            if spec["evaluator"] == "profile":
                spec["coverage"] = {
                    **(spec["coverage"] or {}),
                    "last_run_at": body["last_sweep_at"],
                    "fired": 1,
                    "measured": 12,
                    "learning": 10,
                    "blind": 25,
                    "not_applicable": 23,
                }
        route.fulfill(status=200, content_type="application/json", body=json.dumps(body))

    page.route("**/api/v1/hunt-catalog*", coverage)
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{demo_mode_stack['base_url']}/app/operate", wait_until="networkidle")
    page.get_by_test_id("catalog-rows-line").click()
    cells = page.get_by_test_id("row-counts").filter(has_text="blind hosts 25")
    expect(cells.first).to_be_visible(timeout=_WAIT_MS)
    assert cells.count() > 1
    for i in range(cells.count()):
        found = cells.nth(i).evaluate(_LINES)
        assert found["width"] == pytest.approx(334, abs=1), found
        assert found["lines"] == 1, (cells.nth(i).inner_text(), found)
        assert found["room"] >= 0, (cells.nth(i).inner_text(), found)


@pytest.mark.parametrize("width", [1280, 1440])
def test_no_line_of_the_hits_cell_starts_with_a_separator(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(
        f"{demo_mode_stack['base_url']}/app/hunts?tab=analytics&range=30d",
        wait_until="networkidle",
    )
    cells = page.locator("[data-testid^='week-']")
    expect(cells.first).to_be_visible(timeout=_WAIT_MS)
    for i in range(cells.count()):
        parts = cells.nth(i).locator("> span")
        assert parts.count() >= 4, cells.nth(i).inner_text()
        for j in range(parts.count()):
            text = parts.nth(j).inner_text()
            assert parts.nth(j).evaluate(_LINES)["lines"] == 1, text
            assert not text.startswith((",", "·")), text
            assert text.endswith(",") == (j < parts.count() - 1), text
