"""The fold arrow, the unsaved bar and the check boxes (second visual dogfood, lane settings).

SS-28: the fold arrow of a section of Settings had four places. SS2-08: the bar
of the unsaved changes floated 96 px above the lower edge and hid a row title.
WK2-15: a check box took a press on its drawn 16 px only.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.quiet_page import open_page, wait_until_quiet
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000


def _settle(page: Page, width: int) -> None:
    """The page has the new width and its fonts."""
    page.wait_for_function("(w) => document.documentElement.clientWidth === w", arg=width)
    page.evaluate("() => document.fonts.ready.then(() => null)")


@pytest.fixture
def base(page: Page, bar_stack: dict[str, Any]) -> str:
    url = str(bar_stack["base_url"])
    _login(page, url, bar_stack["manifest"])
    return url


# The left edge of the fold arrow and of the section, and the words of the head.
_ARROW = """(section) => {
  const fold = section.querySelector('button[aria-expanded]');
  const arrow = fold.querySelector('svg');
  return {
    arrow: Math.round(arrow.getBoundingClientRect().left),
    section: Math.round(section.getBoundingClientRect().left),
  };
}"""


@pytest.mark.parametrize("width", [390, 1440])
def test_the_fold_arrow_has_one_place_on_each_section(page: Page, base: str, width: int) -> None:
    page.goto(f"{base}/app/config#agent")
    links = page.locator("[data-tour='settings-sections'] a[href*='#']")
    # The list is complete when the groups of the server are in it.
    expect(links.filter(has_text="Triage automation")).to_have_count(1, timeout=_WAIT_MS)
    ids = [str(link.get_attribute("href")).split("#")[1] for link in links.all()]
    assert len(ids) >= 20, ids
    page.set_viewport_size({"width": width, "height": 900})
    _settle(page, width)
    places = {}
    for section in ids:
        page.evaluate("(id) => { window.location.hash = id; }", section)
        panel = page.locator(f"[id='{section}']")
        expect(panel.locator("button[aria-expanded] svg").first).to_be_visible(timeout=_WAIT_MS)
        places[section] = panel.evaluate(_ARROW)
    assert {p["arrow"] for p in places.values()} == {places["agent"]["section"]}, places


def _bar_and_page(page: Page) -> dict[str, float]:
    return page.evaluate(
        """() => {
          const bar = document.querySelector('[data-testid="apply-bar"]').getBoundingClientRect();
          const main = document.querySelector('main').getBoundingClientRect();
          return {top: bar.top, bottom: bar.bottom, edge: main.bottom};
        }"""
    )


def _switch(page: Page, base: str, width: int) -> Locator:
    """One unsaved change on Triage automation, with each row of the section open."""
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/config#triage-automation")
    _settle(page, width)
    panel = page.locator("#triage-automation")
    advanced = panel.get_by_role("button", name=re.compile("^Advanced"))
    expect(advanced).to_be_visible(timeout=_WAIT_MS)
    advanced.click()
    panel.locator("[data-setting-key='auto_triage_schedule_enabled'] [role='switch']").click()
    bar = page.get_by_test_id("apply-bar")
    expect(bar).to_be_visible()
    return bar


@pytest.mark.parametrize("width", [390, 1440])
def test_the_unsaved_bar_ends_16_px_above_the_page_edge(page: Page, base: str, width: int) -> None:
    bar = _switch(page, base, width)
    main = page.locator("main")
    for place in ("0", "e.scrollHeight"):
        main.evaluate(f"(e) => e.scrollTo(0, {place})")
        at = _bar_and_page(page)
        assert at["edge"] - at["bottom"] == pytest.approx(16, abs=1), (place, at)
    # At the end of the page the last row stands above the bar.
    last = page.locator("#triage-automation [data-setting-key]").last.bounding_box()
    assert last
    assert last["y"] + last["height"] <= at["top"], (last, at)
    bar.get_by_role("button", name="Discard", exact=True).click()
    expect(bar).to_have_count(0)


def test_the_update_notice_covers_no_control_of_the_unsaved_bar(page: Page, base: str) -> None:
    def newer(route: Route) -> None:
        route.fulfill(body='<script src="/app/assets/index-newer.js"></script>')

    page.route("**/app/index.html", newer)
    bar = _switch(page, base, 1440)
    notice = page.get_by_text("soc-ai was updated").locator("xpath=ancestor::*[@role='status']")
    expect(notice).to_be_visible(timeout=_WAIT_MS)
    for place in ("0", "e.scrollHeight"):
        page.locator("main").evaluate(f"(e) => e.scrollTo(0, {place})")
        over, under = notice.bounding_box(), bar.bounding_box()
        assert over
        assert under
        assert over["y"] + over["height"] <= under["y"], (place, over, under)
    bar.get_by_role("button", name="Discard", exact=True).click()
    # With no bar the notice stands at the edge again.
    expect(bar).to_have_count(0)
    box = notice.bounding_box()
    assert box
    assert box["y"] + box["height"] == pytest.approx(900 - 16, abs=1)


# For each check box on screen: its drawn size, the size of the area that takes
# a press, and each other control that stands in this area. The row under a group
# heading of Needs you takes the lower 3 px of the area of the heading. The edge of
# the window cuts the area of a box beside it, so a box counts when the 24 px around
# its middle are in the window.
_PRESS = """(boxes) => {
  const at = (x, y) => document.elementFromPoint(x, y);
  const out = {count: 0, sizes: [], small: [], taken: []};
  const view = {w: innerWidth, h: innerHeight};
  for (const box of boxes) {
    const r = box.getBoundingClientRect();
    const mid = {x: r.left + r.width / 2, y: r.top + r.height / 2};
    if (mid.y < 12 || mid.y + 12 > view.h || at(mid.x, mid.y) !== box) continue;
    out.count += 1;
    out.sizes.push(`${Math.round(r.width)}x${Math.round(r.height)}`);
    const reach = (dx, dy) => {
      let d = 0;
      while (d < 40 && at(mid.x + dx * (d + 0.5), mid.y + dy * (d + 0.5)) === box) d += 0.5;
      return d;
    };
    const wide = reach(-1, 0) + reach(1, 0);
    const high = reach(0, -1) + reach(0, 1);
    if (wide < 24 || high < 24) out.small.push(`${box.ariaLabel}: ${wide} x ${high}`);
    for (const el of document.querySelectorAll('main :is(button, a, input, select)')) {
      if (el === box) continue;
      for (const c of el.getClientRects()) {
        if (!c.width || !el.checkVisibility({visibilityProperty: true})) continue;
        const x = Math.min(c.right, r.right + 6) - Math.max(c.left, r.left - 6);
        const y = Math.min(c.bottom, r.bottom + 6) - Math.max(c.top, r.top - 6);
        if (x > 0.5 && y > 0.5)
          out.taken.push(`${el.ariaLabel || el.textContent} / ${box.ariaLabel}: ${x} x ${y}`);
      }
    }
  }
  return out;
}"""


def _assert_press_area(page: Page, at_least: int) -> None:
    found = page.locator("main [role='checkbox']").evaluate_all(_PRESS)
    assert found["count"] >= at_least, found
    assert set(found["sizes"]) == {"16x16"}, found
    assert found["small"] == [], found
    assert found["taken"] == [], found


@pytest.mark.parametrize("width", [360, 390])
def test_a_finger_selects_a_row_of_needs_you(page: Page, base: str, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    open_page(page, f"{base}/app/needs-you")
    _settle(page, width)
    head = page.get_by_test_id("needs-you-group-select").first
    expect(head).to_be_visible(timeout=_WAIT_MS)
    head.evaluate("(e) => e.scrollIntoView({block: 'center'})")
    _assert_press_area(page, 2)
    # A press 5 px outside the drawn box selects.
    box = head.bounding_box()
    assert box
    page.mouse.click(box["x"] - 5, box["y"] + box["height"] / 2)
    expect(head).to_have_attribute("aria-checked", "true")


@pytest.mark.parametrize("width", [360, 390])
def test_a_finger_selects_an_event_of_an_open_alert_group(
    page: Page, base: str, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    open_page(page, f"{base}/app/alerts?range=7d")
    _settle(page, width)
    opener = page.get_by_role("button", name=re.compile("^Show the events of ")).first
    expect(opener).to_be_visible(timeout=_WAIT_MS)
    opener.click()
    events = page.get_by_test_id("event-bucket-row")
    expect(events.first).to_be_visible(timeout=_WAIT_MS)
    wait_until_quiet(page)
    events.first.evaluate("(e) => e.scrollIntoView({block: 'center'})")
    _assert_press_area(page, 2)
