"""The time filter and the height of a decided row in a browser (slice ret-needs-you).

The focus ring of a middle segment of the time filter had square corners (WK-16).
A row that was closed after a look at its evidence kept the height of the open
form, with an empty space under the receipt (needs-you-rows, review 2).

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_CORNERS = """e => { const s = getComputedStyle(e);
  return [s.borderTopLeftRadius, s.borderTopRightRadius,
          s.borderBottomRightRadius, s.borderBottomLeftRadius].map(parseFloat); }"""


@pytest.mark.parametrize("width", [390, 1440])
def test_the_ring_of_each_time_segment_has_round_corners(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{demo_mode_stack['base_url']}/app/alerts", wait_until="networkidle")
    segments = page.get_by_test_id("time-segments").first.get_by_role("button")
    expect(segments.first).to_be_visible(timeout=_WAIT_MS)
    count = segments.count()
    assert count > 2
    at_rest = [segments.nth(i).evaluate(_CORNERS) for i in range(count)]
    # The joined look: only the outer corners of the group are round.
    assert at_rest[0] == [8, 0, 0, 8]
    assert at_rest[1] == [0, 0, 0, 0]
    assert at_rest[-1] == [0, 8, 8, 0]
    segments.first.focus()
    for i in range(count):
        if i:
            page.keyboard.press("Tab")
        segment = segments.nth(i)
        assert segment.evaluate("e => e.matches(':focus-visible')"), i
        corners = segment.evaluate(_CORNERS)
        assert min(corners) >= 4, (i, corners)
        # The outer corners keep the radius of the frame.
        if i == 0:
            assert corners == [8, 4, 4, 8]
        if i == count - 1:
            assert corners == [4, 8, 8, 4]
        # NEGATIVE CONTROL: the segment that the focus left is joined again.
        if i:
            assert segments.nth(i - 1).evaluate(_CORNERS) == at_rest[i - 1]


@pytest.mark.parametrize("width", [390, 1440])
def test_the_ring_of_a_custom_window_has_round_corners(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """On a phone the custom window has a line of its own under the presets."""
    page.set_viewport_size({"width": width, "height": 900})
    window = "range=custom&from=2026-12-20T00:00:00Z&to=2026-12-21T00:00:00Z"
    page.goto(f"{demo_mode_stack['base_url']}/app/alerts?{window}", wait_until="networkidle")
    group = page.get_by_test_id("time-segments").first
    custom = group.get_by_role("button", name="Custom date range")
    expect(custom).to_contain_text("Dec 20", timeout=_WAIT_MS)
    own_line = custom.evaluate("e => e.offsetTop > e.parentElement.firstElementChild.offsetTop")
    assert own_line is (width == 390)
    at_rest = custom.evaluate(_CORNERS)
    assert at_rest == ([0, 0, 8, 8] if own_line else [0, 8, 8, 0])
    group.get_by_role("button").nth(-2).focus()
    page.keyboard.press("Tab")
    assert custom.evaluate("e => e === document.activeElement && e.matches(':focus-visible')")
    # The corners at the frame keep the radius of the frame.
    assert custom.evaluate(_CORNERS) == ([4, 4, 8, 8] if own_line else [4, 8, 8, 4])


def test_a_closed_row_has_the_height_from_before_its_form(
    page: Page, demo_mode_stack: dict
) -> None:
    line = (
        "casey closed this item with no verdict at 2026-12-25 22:03 UTC. "
        "soc-ai wrote nothing to Security Onion."
    )
    # The demo refuses the press in the console, so the page reads no demo here.
    page.route("**/api/v1/demo-status", lambda route: route.fulfill(json={"demo": False}))
    page.route(
        "**/api/v1/investigations/*/close-no-verdict",
        lambda route: route.fulfill(json={"needsYouCleared": line}),
    )
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{demo_mode_stack['base_url']}/app/needs-you", wait_until="networkidle")
    row_id = (
        page.get_by_test_id("needs-you-item")
        .filter(has=page.get_by_test_id("needs-you-item-close"))
        .first.get_attribute("id", timeout=_WAIT_MS)
    )
    row = page.locator(f"[id='{row_id}']")
    tall = "e => e.offsetHeight"
    before = row.evaluate(tall)
    row.get_by_test_id("needs-you-item-close").click()
    form = row.get_by_test_id("needs-you-item-close-confirm")
    expect(form).to_be_visible()
    # A draw of the row while the form is open: the evidence opens and closes.
    row.get_by_test_id("needs-you-item-expand").click()
    expect(row.locator("[data-row-detail]")).to_be_visible(timeout=_WAIT_MS)
    row.get_by_test_id("needs-you-item-expand").click()
    expect(row.locator("[data-row-detail]")).to_have_count(0)
    assert row.evaluate(tall) > before + 40
    form.get_by_label("Reason").fill("An old test.")
    form.get_by_role("button", name="Close with no verdict").click()
    expect(row.get_by_test_id("needs-you-item-closed")).to_be_visible(timeout=_WAIT_MS)
    assert abs(row.evaluate(tall) - before) <= 1, (before, row.evaluate(tall))
