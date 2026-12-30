"""The impact words of a scan stay whole on Investigations (second visual dogfood of 1.6.2).

CI2-11 and P-10: the row of a scan that got answers says "The scan got answers".
The words are longer than "Attack succeeded", and they stay on one line.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# The words end inside their cell and stay on one line. The next column starts after the cell.
_FITS = """e => {
  const range = document.createRange();
  range.selectNodeContents(e);
  const text = [...range.getClientRects()];
  const cell = e.parentElement.parentElement.getBoundingClientRect();
  return {
    past: Math.max(...text.map(r => r.right)) - cell.right,
    lines: new Set(text.map(r => Math.round(r.bottom))).size,
  };
}"""


@pytest.mark.parametrize("width", [390, 768, 1100, 1280, 1440])
def test_the_words_of_a_scan_fit_the_verdict_column(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    def scans(route: Route) -> None:
        """Each true positive of the page is a scan of a campaign at the stage Access."""
        response = route.fetch()
        body = response.json()
        for row in body["rows"]:
            if row["verdict"] == "true_positive" and not row.get("fallback"):
                row["impact"] = "succeeded"
                row["campaign"] = {
                    "id": 2,
                    "title": "A campaign",
                    "status": "open",
                    "stage": "access",
                    "differs": False,
                    "investigationStage": "reconnaissance",
                }
        route.fulfill(response=response, json=body)

    page.route(re.compile(r"/api/v1/investigations\?"), scans)
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{demo_mode_stack['base_url']}/app/investigations?range=all")
    chip = page.get_by_test_id("impact-chip").first
    expect(chip).to_have_text("The scan got answers", timeout=_WAIT_MS)
    fit = chip.evaluate(_FITS)
    assert fit["lines"] == 1 and fit["past"] <= 0.5, (width, fit)
