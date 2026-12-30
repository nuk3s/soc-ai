"""The bottom bar and the two Acknowledge buttons on a narrow window (dogfood round 2).

The dogfood of round 2 measured the bar and the ack line at 390 px and found:

* the label "Acknowledge rule · alert count not known" ran past its button
  and past the row on Needs you, on the Investigations list and on the card
  (R2-BAR-03, integration point 3);
* the bar took up to two thirds of a window of 900 px, and its last line lay
  under the bottom of a short window (R2-BAR-01);
* the labels of the bar ran past the window, so the count that a press
  writes was cut (R2-BAR-02);
* at 900 px the open Ask panel lay over most controls of the bar (R2-BAR-04);
* with a filter menu open, the first click on the bar only closed the menu
  (R2-BAR-05).

Runs only under ``-m browser``.
"""

from __future__ import annotations

from typing import Any

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import wait_until_quiet
from tests.browser.test_ack_buttons import _PLACES, _SCOPE
from tests.browser.test_bulk_needs_you import _login
from tests.browser.test_selection_bar import (
    _BAR_CONTROLS,
    PAGES,
    _base,
    _open,
    _shots,
    _tick_first_row,
)

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# Each button of a line: whole inside the window, its text inside its own
# border, and no text cut.
_LINE_BUTTONS = """(line) => [...line.querySelectorAll('button')].map((b) => {
  const r = b.getBoundingClientRect();
  const range = document.createRange();
  range.selectNodeContents(b);
  const t = range.getBoundingClientRect();
  return {
    name: (b.dataset.testid || b.innerText).trim().slice(0, 60),
    left: Math.round(r.left), right: Math.round(r.right),
    textLeft: Math.round(t.left), textRight: Math.round(t.right),
    inside: r.left >= 0 && r.right <= window.innerWidth + 0.5,
    textInside: t.left >= r.left - 0.5 && t.right <= r.right + 0.5,
    cut: b.scrollWidth > b.clientWidth + 1,
  };
})"""


@pytest.fixture
def logged_in(page: Page, bar_stack: dict[str, Any]) -> str:
    base = str(bar_stack["base_url"])
    page.set_viewport_size({"width": 1600, "height": 900})
    _login(page, base, bar_stack["manifest"])
    return base


@pytest.mark.parametrize("place", list(_PLACES))
def test_the_rule_label_with_no_count_is_whole_at_390_px(
    page: Page, logged_in: str, place: str
) -> None:
    """R2-BAR-03 and integration point 3: the label wraps inside its button."""
    page.route(
        _SCOPE, lambda route: route.fulfill(status=503, content_type="application/json", body="{}")
    )
    path, box_id, rule_id = _PLACES[place]
    page.set_viewport_size({"width": 390, "height": 900})
    page.goto(f"{logged_in}/app{path}", wait_until="domcontentloaded")
    line = page.get_by_test_id(box_id)
    expect(line).to_be_visible(timeout=_WAIT_MS)
    line.scroll_into_view_if_needed()
    rule = line.get_by_test_id(rule_id)
    expect(rule).to_have_text("Acknowledge rule · alert count not known", timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / f"narrow-ack-{place}-390.png"))
    buttons = line.evaluate(_LINE_BUTTONS)
    bad = [b for b in buttons if not (b["inside"] and b["textInside"]) or b["cut"]]
    assert not bad, f"{place} at 390 px: {bad}"


# The box of the bar, the window height and each control with its margin to
# the right edge of the window.
_BAR_BOX = """(id) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  if (!bar) return null;
  const r = bar.getBoundingClientRect();
  return {top: r.top, bottom: r.bottom, height: r.height, window: window.innerHeight};
}"""


_PAST_THE_PADDING = """(id) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  const b = bar.getBoundingClientRect();
  const right = b.right - parseFloat(getComputedStyle(bar).paddingRight);
  return [...bar.querySelectorAll('button, select, input, label')]
    .filter((el) => el.offsetParent !== null)
    .map((el) => ({name: (el.innerText || el.getAttribute('aria-label') || el.tagName)
      .trim().slice(0, 60), right: el.getBoundingClientRect().right}))
    .filter((c) => c.right > right + 0.5);
}"""


def _whole(page: Page, bar_id: str, where: str) -> None:
    """Each control of the bar takes a click at its centre, lies inside the
    window and keeps its whole label. The bar takes at most 45 percent of the
    height of the window, and no part of it lies under the window."""
    box = page.evaluate(_BAR_BOX, bar_id)
    assert box is not None, where
    assert box["bottom"] <= box["window"] + 0.5, f"{where}: the bar ends under the window {box}"
    assert box["height"] <= 0.45 * box["window"] + 0.5, f"{where}: the bar takes {box}"
    _clickable(page, bar_id, where)


def _clickable(page: Page, bar_id: str, where: str) -> None:
    """Each control of the bar takes a click at its centre, inside the window
    and with its whole label, once a bar that scrolls brings it into view."""
    controls = page.evaluate(_BAR_CONTROLS, bar_id)
    assert controls, f"{where}: the bar holds no control"
    # Each control stays inside the padding of the bar. A label that ran to
    # the edge of the window had run out of the bar (R2-BAR-02).
    spill = page.evaluate(_PAST_THE_PADDING, bar_id)
    assert not spill, f"{where}: controls past the padding of the bar {spill}"
    # A control in a bar that scrolls takes a click once it is in view.
    bad = []
    for n, c in enumerate(controls):
        if c["hit"] and c["inside"] and not c["cut"]:
            continue
        page.evaluate(
            """([id, n]) => {
                 const bar = document.querySelector(`[data-testid="${id}"]`);
                 const all = [...bar.querySelectorAll('button, select, input, a[href]')]
                   .filter((el) => el.offsetParent !== null);
                 all[n]?.scrollIntoView({block: 'center'});
               }""",
            [bar_id, n],
        )
        again = page.evaluate(_BAR_CONTROLS, bar_id)[n]
        if not (again["hit"] and again["inside"]) or again["cut"]:
            bad.append(again)
    assert not bad, f"{where}: {bad}"


@pytest.mark.parametrize("height", [900, 664])
def test_the_bar_of_all_that_match_is_whole_at_390_px(
    page: Page, logged_in: str, height: int
) -> None:
    """R2-BAR-01 and R2-BAR-02: the head box selects each row of the page."""
    path, bar_id, _stack = PAGES["investigations"]
    _open(page, logged_in, path, 390)
    page.set_viewport_size({"width": 390, "height": height})
    head = page.locator('main [title="Select all visible"]').first
    head.scroll_into_view_if_needed()
    head.click()
    expect(page.get_by_test_id(bar_id)).to_be_visible(timeout=_WAIT_MS)
    # The seed holds one page of rows. A longer list offers "Select all N
    # that match the filter" too.
    more = page.get_by_test_id("select-all-matching")
    if more.count() > 0:
        more.click()
    expect(page.get_by_test_id("bulk-acknowledge")).to_be_visible(timeout=_WAIT_MS)
    wait_until_quiet(page)
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / f"narrow-all-390x{height}.png"))
    _whole(page, bar_id, f"investigations at 390 x {height}")


@pytest.mark.parametrize("name", ["needs-you", "investigations", "campaigns", "leads", "hunts"])
def test_the_first_tick_opens_a_whole_bar_at_390_px(
    page: Page, request: pytest.FixtureRequest, name: str
) -> None:
    """R2-BAR-01 and R2-BAR-02 on each list: the first tick of one row."""
    path, bar_id, stack = PAGES[name]
    _open(page, _base(request, page, stack), path, 390)
    _tick_first_row(page, bar_id)
    wait_until_quiet(page)
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / f"narrow-{name}-390.png"))
    _whole(page, bar_id, f"{name} at 390 px")


@pytest.mark.parametrize("name", ["investigations", "campaigns", "hunts", "leads"])
def test_each_control_takes_a_click_beside_the_ask_panel_at_900_px(
    page: Page, request: pytest.FixtureRequest, name: str
) -> None:
    """R2-BAR-04: under 1024 px the open Ask panel lay over most controls."""
    path, bar_id, stack = PAGES[name]
    _open(page, _base(request, page, stack), path, 900)
    page.get_by_role("button", name="Ask soc-ai").first.click()
    expect(page.locator("[data-ask-panel]")).to_be_visible(timeout=_WAIT_MS)
    wait_until_quiet(page)
    _tick_first_row(page, bar_id)
    wait_until_quiet(page)
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / f"ask-{name}-900.png"))
    _clickable(page, bar_id, f"{name} at 900 px with the Ask panel open")


def test_the_bar_of_a_group_of_rules_is_whole_at_390_px(page: Page, logged_in: str) -> None:
    """R2-BAR-01 and R2-BAR-02: the rules of Needs you, with the option of a
    standing decision and its sentence."""
    _path, bar_id, _stack = PAGES["needs-you"]
    _open(page, logged_in, "/needs-you?type=rule", 390)
    group = page.locator('main [aria-label^="Select every row of the group: "]').first
    group.scroll_into_view_if_needed()
    group.click()
    expect(page.get_by_test_id(bar_id)).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("bulk-acknowledge")).to_be_visible(timeout=_WAIT_MS)
    wait_until_quiet(page)
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / "narrow-rules-390.png"))
    _whole(page, bar_id, "the rules of Needs you at 390 px")


def _open_menu(page: Page, menu: str) -> None:
    if menu == "Custom":
        page.get_by_role("button", name="Custom").first.click()
        expect(page.get_by_text("Custom range", exact=True)).to_be_visible(timeout=_WAIT_MS)
    else:
        page.get_by_test_id("multiselect-trigger").filter(has_text=menu).first.click()
        expect(page.locator("main label input[type=checkbox].accent-accent").first).to_be_visible(
            timeout=_WAIT_MS
        )


@pytest.mark.parametrize(
    ("name", "menu", "width"),
    [
        ("investigations", "Verdict", 1280),
        ("investigations", "Status", 390),
        ("needs-you", "Custom", 1280),
        ("notifications", "Urgency", 1280),
    ],
)
def test_the_first_click_on_the_bar_acts_with_a_filter_menu_open(
    page: Page, logged_in: str, name: str, menu: str, width: int
) -> None:
    """R2-BAR-05: the first click on Clear only closed the open menu."""
    path, bar_id, _stack = PAGES[name]
    _open(page, logged_in, path, width)
    _tick_first_row(page, bar_id)
    _open_menu(page, menu)
    clear = page.get_by_test_id(bar_id).get_by_role("button", name="Clear", exact=True)
    box = clear.bounding_box()
    assert box is not None
    page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    expect(page.get_by_test_id(bar_id)).to_have_count(0, timeout=5000)


def test_the_key_b_moves_the_focus_from_a_ticked_row_to_the_bar(page: Page, logged_in: str) -> None:
    """R2-BAR-07: the keyboard reached the bar after 153 presses of Tab."""
    path, bar_id, _stack = PAGES["investigations"]
    _open(page, logged_in, path, 1280)
    _tick_first_row(page, bar_id)
    page.keyboard.press("b")
    inside = page.evaluate("() => !!document.activeElement?.closest('[data-selection-bar]')")
    assert inside, page.evaluate("() => document.activeElement?.outerHTML.slice(0, 200)")
    # NEGATIVE CONTROL: the search field keeps the letter.
    search = page.get_by_placeholder("Search detection, host or IP")
    search.click()
    page.keyboard.press("b")
    expect(search).to_have_value("b")
