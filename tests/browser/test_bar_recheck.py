"""The bottom bar after the recheck of round 2 (console lane).

The recheck of the round 2 fixes measured the bar again and found:

* a hover on a verb changed the sentence of the line, the line changed its
  height, and the verb moved away from the pointer. A click at that point
  landed on a row of the list (RC-CON-01);
* at 390 px the fixed row of the bar held the whole sentence, so a short
  window showed only Acknowledge and Clear (RC-CON-03);
* the keyboard focus went under the fixed row (RC-CON-04).

Runs only under ``-m browser``.
"""

from __future__ import annotations

from typing import Any

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page, reload_page, wait_until_quiet
from tests.browser.test_bulk_needs_you import _login
from tests.browser.test_selection_bar import (
    PAGES,
    _base,
    _open,
    _shots,
    _tick_first_row,
)

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# The top of the bar and the box of each verb of the bar.
_BOXES = """(id) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  if (!bar) return null;
  const verbs = {};
  for (const el of bar.querySelectorAll('[data-testid^="bulk-"]')) {
    if (el.tagName !== 'BUTTON') continue;
    const r = el.getBoundingClientRect();
    verbs[el.dataset.testid] = [Math.round(r.left), Math.round(r.top), Math.round(r.bottom)];
  }
  return {top: Math.round(bar.getBoundingClientRect().top), verbs};
}"""


@pytest.fixture
def logged_in(page: Page, bar_stack: dict[str, Any]) -> str:
    base = str(bar_stack["base_url"])
    page.set_viewport_size({"width": 1600, "height": 900})
    _login(page, base, bar_stack["manifest"])
    return base


def _tick_the_rules(page: Page, base: str, width: int, height: int) -> str:
    _path, bar_id, _stack = PAGES["needs-you"]
    _open(page, base, "/needs-you?type=rule", width)
    page.set_viewport_size({"width": width, "height": height})
    group = page.locator('main [aria-label^="Select every row of the group: "]').first
    group.scroll_into_view_if_needed()
    group.click()
    expect(page.get_by_test_id(bar_id)).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("bulk-acknowledge")).to_be_enabled(timeout=_WAIT_MS)
    wait_until_quiet(page)
    return bar_id


@pytest.mark.parametrize("width", [390, 700, 900, 1100])
def test_a_hover_on_a_verb_moves_no_control(page: Page, logged_in: str, width: int) -> None:
    """RC-CON-01: the line keeps the height of its longest sentence."""
    bar_id = _tick_the_rules(page, logged_in, width, 900)
    page.mouse.move(5, 5)
    page.wait_for_timeout(200)
    rest = page.evaluate(_BOXES, bar_id)
    assert rest and rest["verbs"], rest
    lines = set()
    for verb in ("bulk-acknowledge", "bulk-dismiss", "bulk-archive"):
        button = page.get_by_test_id(verb)
        if button.count() == 0:
            continue
        button.scroll_into_view_if_needed()
        before = page.evaluate(_BOXES, bar_id)
        box = button.bounding_box()
        assert box is not None
        page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        page.wait_for_timeout(250)
        lines.add(page.get_by_test_id("bulk-line").inner_text())
        after = page.evaluate(_BOXES, bar_id)
        assert after == before, f"{width} px, hover on {verb}: {before} then {after}"
    # The hover changed the sentence, so the check measured a change.
    assert len(lines) >= 2, lines


@pytest.mark.parametrize("height", [664, 900])
def test_the_fixed_row_at_390_px_holds_clear_and_no_sentence(
    page: Page, logged_in: str, height: int
) -> None:
    """RC-CON-03: the sentence scrolls with the controls, and the first paint
    shows more than Acknowledge and Clear."""
    bar_id = _tick_the_rules(page, logged_in, 390, height)
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / f"recheck-rules-390x{height}.png"))
    fixed = page.evaluate(
        """(id) => {
          const bar = document.querySelector(`[data-testid="${id}"]`);
          const row = [...bar.querySelectorAll('*')]
            .find((el) => getComputedStyle(el).position === 'sticky');
          const r = row.getBoundingClientRect();
          return {height: r.height, line: !!row.querySelector('[data-testid="bulk-line"]')};
        }""",
        bar_id,
    )
    assert not fixed["line"], fixed
    assert fixed["height"] <= 48, fixed
    in_view = page.evaluate(
        """(id) => {
          const bar = document.querySelector(`[data-testid="${id}"]`);
          return [...bar.querySelectorAll('button, select, input')]
            .filter((el) => el.offsetParent !== null)
            .filter((el) => { const r = el.getBoundingClientRect();
              const x = r.left + r.width / 2, y = r.top + r.height / 2;
              const top = document.elementFromPoint(x, y);
              return !!top && (top === el || el.contains(top)); })
            .map((el) => el.dataset.testid || el.innerText.trim());
        }""",
        bar_id,
    )
    assert "bulk-dismiss" in in_view or "bulk-archive" in in_view, in_view


@pytest.mark.parametrize("height", [664, 900])
def test_the_focus_in_the_bar_stays_in_view_at_390_px(
    page: Page, logged_in: str, height: int
) -> None:
    """RC-CON-04: each control that takes the focus lies clear of the fixed row."""
    _tick_the_rules(page, logged_in, 390, height)
    page.keyboard.press("b")
    covered = []
    for _ in range(8):
        hit = page.evaluate(
            """() => {
              const el = document.activeElement;
              if (!el || !el.closest('[data-selection-bar]')) return null;
              const r = el.getBoundingClientRect();
              const x = r.left + Math.min(r.width / 2, 6), y = r.top + r.height / 2;
              const top = document.elementFromPoint(x, y);
              const label = el.closest('label');
              return {name: el.dataset.testid || el.innerText || el.tagName,
                ok: !!top && (top === el || el.contains(top) || (label && label.contains(top)))};
            }"""
        )
        if hit is None:
            break
        if not hit["ok"]:
            covered.append(hit["name"])
        page.keyboard.press("Tab")
        page.wait_for_timeout(150)
    assert not covered, f"390 x {height}: focus under the fixed row {covered}"


# Each button of a part of the page: whole inside the window, and its text
# inside its own border.
_BUTTONS_IN = """(sel) => [...document.querySelectorAll(sel)].flatMap((el) =>
  [...(el.tagName === 'BUTTON' ? [el] : el.querySelectorAll('button'))]).map((b) => {
  const r = b.getBoundingClientRect();
  const range = document.createRange();
  range.selectNodeContents(b);
  const t = range.getBoundingClientRect();
  return {
    name: (b.dataset.testid || b.innerText).trim().slice(0, 60),
    left: Math.round(r.left), right: Math.round(r.right),
    inside: r.left >= 0 && r.right <= window.innerWidth + 0.5,
    textInside: t.left >= r.left - 0.5 && t.right <= r.right + 0.5,
    cut: b.scrollWidth > b.clientWidth + 1,
  };
})"""


def test_the_settled_bar_and_the_head_of_an_investigation_are_whole_at_390_px(
    page: Page, logged_in: str
) -> None:
    """RC-CON-02 and RC-CON-11: the settled Acknowledge and the buttons of the
    head wrap inside the window."""
    # The seed holds no complete verdict with no recommended action, so the
    # read of the page drops the actions of the Nmap false positive. The page
    # then shows the settled bar.
    open_page(page, f"{logged_in}/app/investigations?range=all")
    page.get_by_text("ET SCAN Nmap Scripting Engine User-Agent Detected", exact=False).first.click()
    page.wait_for_url("**/app/investigation/**", timeout=_WAIT_MS)
    inv_id = page.url.rstrip("/").rsplit("/", 1)[-1]

    def no_actions(route: Any) -> None:
        answer = route.fetch()
        body = answer.json()
        body["actions"] = []
        route.fulfill(response=answer, json=body)

    page.route(f"**/api/v1/investigations/{inv_id}", no_actions)
    page.set_viewport_size({"width": 390, "height": 900})
    reload_page(page)
    expect(page.get_by_test_id("settled-ack")).to_be_visible(timeout=_WAIT_MS)
    wait_until_quiet(page)
    page.get_by_test_id("settled-ack").scroll_into_view_if_needed()
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / "recheck-settled-390.png"))
    bad = [
        b
        for b in page.evaluate(
            _BUTTONS_IN, '[data-testid="settled-bar"], [data-testid="verdict-toolbar"]'
        )
        if not (b["inside"] and b["textInside"]) or b["cut"]
    ]
    assert not bad, bad
    wide = page.evaluate(
        "() => document.getElementById('main-content').scrollWidth"
        " - document.getElementById('main-content').clientWidth"
    )
    assert wide <= 1, f"the page scrolls {wide} px sideways"


_COUNT_AND_FIRST = """(id) => {
  const row = document.querySelector(`[data-testid="${id}"] [data-testid="bulk-bar-controls"]`);
  const count = row.firstElementChild;
  const first = [...row.querySelectorAll('button, select')].find((el) => el.offsetParent !== null);
  const c = count.getBoundingClientRect();
  const strong = [count, ...count.querySelectorAll('*')]
    .some((el) => parseInt(getComputedStyle(el).fontWeight, 10) >= 600);
  const top = first ? first.getBoundingClientRect().top : null;
  return {countBottom: c.bottom, firstTop: top, strong};
}"""


@pytest.mark.parametrize("name", ["leads", "alerts", "investigations", "hunts"])
def test_the_count_of_each_bar_has_one_form_and_one_line_at_390_px(
    page: Page, request: pytest.FixtureRequest, name: str
) -> None:
    """RC-CON-10: one form of the count, and the controls start under it."""
    path, bar_id, stack = PAGES[name]
    _open(page, _base(request, page, stack), path, 390)
    _tick_first_row(page, bar_id)
    wait_until_quiet(page)
    got = page.evaluate(_COUNT_AND_FIRST, bar_id)
    assert not got["strong"], f"{name}: the count is bold {got}"
    assert got["firstTop"] is None or got["firstTop"] >= got["countBottom"] - 1, f"{name}: {got}"


# Each control of the bar after a scroll of the bar to it. The bar takes at most
# 40 percent of the window, so at 720 px beside the panel it scrolls. The
# script scrolls the bar down only, so a control under the panel stays there.
_CONTROLS_AFTER_SCROLL = """(id) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  return [...bar.querySelectorAll('button, select, input, a[href]')]
    .filter((el) => el.offsetParent !== null)
    .map((el) => {
      const from = el.getBoundingClientRect(), box = bar.getBoundingClientRect();
      bar.scrollTop += from.top + from.height / 2 - (box.top + box.height / 2);
      const r = el.getBoundingClientRect();
      const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      return {
        name: (el.innerText || el.getAttribute('aria-label') || el.tagName).trim().slice(0, 60),
        hit: !!top && (top === el || el.contains(top)),
      };
    });
}"""


@pytest.mark.parametrize("width", [720, 800])
@pytest.mark.parametrize("name", ["investigations", "campaigns"])
def test_no_control_of_the_bar_lies_under_the_ask_panel_at_720_to_800_px(
    page: Page, request: pytest.FixtureRequest, name: str, width: int
) -> None:
    """RC-CON-07: the panel takes the whole width where the page keeps less
    than about 200 px, or each control of the bar takes a click."""
    path, bar_id, stack = PAGES[name]
    _open(page, _base(request, page, stack), path, width)
    _tick_first_row(page, bar_id)
    wait_until_quiet(page)
    page.get_by_role("button", name="Ask soc-ai").first.click()
    panel = page.locator("[data-ask-panel]")
    expect(panel).to_be_visible(timeout=_WAIT_MS)
    wait_until_quiet(page)
    box = panel.bounding_box()
    assert box is not None
    if box["width"] >= width - 1:
        return
    controls = page.evaluate(_CONTROLS_AFTER_SCROLL, bar_id)
    assert controls, f"{name} at {width} px: the bar holds no control"
    hidden = [c for c in controls if not c["hit"]]
    assert not hidden, f"{name} at {width} px: controls under the panel {hidden} panel {box}"
