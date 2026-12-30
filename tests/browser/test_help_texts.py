"""The flow chart and the key sheet hold their texts (lane help-texts).

* NY2-11, NY2-12: a line of a box of the chart has 240 units. The words for the
  subject of a hit and of a lead are longer than "one entity", so each line must
  stay inside its box and off the next line.
* WK2-12, WK2-17: the key sheet fits a window of 800 px with no scroll.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# Each fault of the chart as a sentence. A box is a rect with a corner of 10
# units. A text that starts inside a box must end 14 units before its right
# edge, and two texts must not share a place.
_CHART_FAULTS = """svg => {
  const out = [];
  const texts = [...svg.querySelectorAll('text')].map(t => ({
    t: t.textContent, y: Number(t.getAttribute('y')), b: t.getBBox(),
  }));
  const boxes = [...svg.querySelectorAll('rect[rx="10"]')].map(r => r.getBBox());
  if (!boxes.length || !texts.length) return ['the chart has no box or no text'];
  for (const { t, b } of texts) {
    const box = boxes.find(r =>
      b.x >= r.x && b.x < r.x + r.width && b.y >= r.y && b.y < r.y + r.height);
    if (!box) continue;
    if (b.x + b.width > box.x + box.width - 14) out.push(`past the right edge: ${t}`);
    if (b.y + b.height > box.y + box.height) out.push(`past the bottom edge: ${t}`);
  }
  // The box of a line has the full line height, so compare the baselines.
  texts.forEach((a, i) => texts.slice(i + 1).forEach(c => {
    const sideBySide = a.b.x + a.b.width <= c.b.x || c.b.x + c.b.width <= a.b.x;
    if (!sideBySide && Math.abs(a.y - c.y) < 13) out.push(`on one place: ${a.t} / ${c.t}`);
  }));
  return out;
}"""


def test_each_line_of_the_flow_chart_stays_inside_its_box(
    page: Page, demo_mode_stack: dict
) -> None:
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{demo_mode_stack['base_url']}/app/needs-you?flow=1")
    drawer = page.get_by_role("dialog", name="How this flows")
    chart = drawer.locator("svg[viewBox='0 0 1600 1074']")
    expect(chart).to_be_visible(timeout=_WAIT_MS)
    expect(chart).to_contain_text("Observations on one machine,")
    page.evaluate("() => document.fonts.ready.then(() => true)")
    assert chart.evaluate(_CHART_FAULTS) == []
    # Negative control: a longer line does not fit a box, and the check says so.
    chart.evaluate(
        """svg => {
          const line = [...svg.querySelectorAll('text')]
            .find(t => t.textContent === 'Observations on one machine,');
          line.textContent = 'Observations on a machine, an address, a user';
        }"""
    )
    assert chart.evaluate(_CHART_FAULTS) == [
        "past the right edge: Observations on a machine, an address, a user"
    ]


@pytest.mark.parametrize("path", ["/alerts?range=30d", "/needs-you", "/hunts?tab=leads"])
def test_the_key_sheet_fits_a_window_of_800_px(
    page: Page, demo_mode_stack: dict, path: str
) -> None:
    page.set_viewport_size({"width": 1100, "height": 800})
    page.goto(f"{demo_mode_stack['base_url']}/app{path}")
    expect(page.locator("main h1").first).to_be_visible(timeout=_WAIT_MS)
    sheet = page.get_by_role("dialog", name="Keyboard shortcuts")
    page.keyboard.press("?")
    expect(sheet).to_be_visible(timeout=_WAIT_MS)
    # The page registers its row keys after its first read.
    expect(sheet.get_by_test_id("keys-page")).to_contain_text(
        "Move to the next or the previous", timeout=_WAIT_MS
    )
    expect(sheet).to_contain_text("Close the open panel, or clear the selection")
    page.evaluate("() => document.fonts.ready.then(() => true)")
    over = sheet.evaluate(
        "e => Math.max(...[...e.children].map(c => c.scrollHeight - c.clientHeight))"
    )
    assert over <= 0, over
