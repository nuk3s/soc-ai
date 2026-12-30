"""The row of the Alerts list, measured in a browser (dogfood of 2026-12-25).

* AL-13: at 390 px the table was 600 px wide in a panel of 340 px. The
  confidence was cut, and "Open investigation" was off the screen.
* AL-22: the names of the true positive rows started 17 px to the right.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.alerts_view import set_density
from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_LONG = "ET WEB_SERVER Tilde in URI - potential .php~ source disclosure vulnerability"

# The parts of each row that end past the right edge of the table.
_PAST_TABLE = """t => {
  const edge = t.getBoundingClientRect().right;
  const parts = '[data-testid^=alert-conf-], [data-testid=alert-actions-cell] button, ' +
    '[data-testid=alert-name], [data-testid=alert-reason], [data-testid=group-who] *';
  return [...t.querySelectorAll(parts)]
    .filter(e => e.getBoundingClientRect().right > edge)
    .map(e => e.textContent);
}"""

# The left edge of the first line of each rule name.
_NAME_EDGES = """t => [...new Set([...t.querySelectorAll('[data-testid=alert-name]')].map(e => {
  const r = document.createRange(); r.selectNodeContents(e);
  return Math.round(r.getClientRects()[0].left);
}))]"""


def _open(page: Page, base: str, width: int) -> None:
    """Open Alerts. The first group holds each part that a row can have."""

    def full(route: Route) -> None:
        response = route.fetch()
        body = response.json()
        body["groups"][0].update(
            name=_LONG,
            count=302,
            verdict="true_positive",
            conf=0.82,
            invId="INV-ROW",
            inherited=False,
            fallback=False,
            triaging=False,
            headline="The payload shows a request for a backup copy of the page source.",
            windowVerdict="true_positive",
            windowConf=0.82,
            windowInvId="INV-ROW",
            windowHeadline="The payload shows a request for a backup copy of the page source.",
            verdictCounts={"true_positive": 1, "needs_more_info": 1},
            src="192.0.2.76",
            dst="198.51.100.161",
            srcCount=2,
            host="so-sensor",
            windowLead={"id": 10, "more": 2},
            campaign={
                "id": 2,
                "title": "192.0.2.76 against 198.51.100.161",
                "status": "open",
                "stage": None,
                "differs": False,
                "decision": None,
            },
        )
        # The verdict of a person, and a later verdict that disagrees.
        body["groups"][1].update(
            verdict="false_positive",
            conf=0.9,
            invId="INV-LATER",
            inherited=False,
            fallback=False,
            triaging=False,
            windowVerdict="true_positive",
            windowConf=1.0,
            windowInvId="INV-PERSON",
            windowBy="analyst2",
            windowHeadline="Verdict set by analyst2: The host runs no such job.",
        )
        route.fulfill(response=response, json=body)

    page.route(re.compile(r"/api/v1/alerts\?"), full)
    page.set_viewport_size({"width": width, "height": 844})
    open_page(page, f"{base}/app/alerts?range=30d")
    expect(page.get_by_test_id("alert-name").filter(has_text=_LONG)).to_be_visible(timeout=_WAIT_MS)


@pytest.mark.parametrize("width", [360, 390, 640, 700, 819, 820])
def test_a_row_fits_a_narrow_window(page: Page, demo_mode_stack: dict, width: int) -> None:
    _open(page, demo_mode_stack["base_url"], width)
    table = page.get_by_test_id("alerts-table")
    assert table.evaluate("e => e.scrollWidth - e.clientWidth") <= 1, width
    assert table.locator("[data-testid^=alert-conf-]").count() > 0
    assert table.get_by_role("button", name=re.compile("^Open investigation: ")).count() > 0
    assert table.evaluate(_PAST_TABLE) == [], width


@pytest.mark.parametrize("width", [360, 390])
def test_the_compact_row_of_a_phone_wraps(page: Page, demo_mode_stack: dict, width: int) -> None:
    """The compact row kept its flow and its tags on one line, so they overlapped."""
    _open(page, demo_mode_stack["base_url"], width)
    set_density(page, "Compact density")
    table = page.get_by_test_id("alerts-table")
    expect(table.get_by_test_id("alert-reason")).to_have_count(0)
    assert table.evaluate(_PAST_TABLE) == [], width
    overlaps = table.evaluate(
        """t => [...t.querySelectorAll('[data-testid=group-who]')].flatMap(who => {
             const parts = [...who.querySelectorAll('a, [data-testid=flow-badge], button')]
               .map(e => e.getBoundingClientRect());
             return parts.flatMap((a, i) => parts.slice(i + 1).filter(b =>
               a.left < b.right - 1 && b.left < a.right - 1 &&
               a.top < b.bottom - 1 && b.top < a.bottom - 1).map(() => who.textContent)); })"""
    )
    assert overlaps == [], (width, overlaps)


@pytest.mark.parametrize("width", [360, 390])
def test_the_events_of_a_phone_scroll_in_their_own_box(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack["base_url"], width)
    page.get_by_role("button", name=re.compile("^Show the events of ")).nth(2).click()
    box = page.get_by_test_id("events-scroll")
    expect(box).to_be_visible(timeout=_WAIT_MS)
    expect(box).to_have_role("region")
    expect(box).to_have_accessible_name(re.compile(r"^Events of .+\. Scroll the table sideways\.$"))
    assert box.evaluate("e => e.scrollWidth - e.clientWidth") > 100
    table = page.get_by_test_id("alerts-table")
    assert table.evaluate("e => e.scrollWidth - e.clientWidth") <= 1


def test_a_table_that_scrolls_takes_the_arrow_keys(page: Page, demo_mode_stack: dict) -> None:
    """The events of an open row are wider than the card at 1024 px, and the box of the
    table had no tab stop, no role and no name (widths-themes-keys:obs-12)."""
    _open(page, demo_mode_stack["base_url"], 1024)
    table = page.get_by_test_id("alerts-table")
    # NEGATIVE CONTROL: closed rows fit, so the box is no stop.
    assert table.get_attribute("tabindex") is None
    page.get_by_role("button", name=re.compile("^Show the events of ")).nth(2).click()
    expect(table).to_have_attribute("tabindex", "0", timeout=_WAIT_MS)
    expect(table).to_have_role("region")
    expect(table).to_have_accessible_name("Alert groups. Scroll the table sideways.")
    table.focus()
    page.keyboard.press("ArrowRight")
    # No wait_for_function: the content policy of the console refuses its eval.
    for _ in range(50):
        if table.evaluate("e => e.scrollLeft") > 0:
            break
        page.wait_for_timeout(100)
    assert table.evaluate("e => e.scrollLeft") > 0


@pytest.mark.parametrize("width", [390, 1100, 1440])
def test_each_name_starts_at_one_left_edge(page: Page, demo_mode_stack: dict, width: int) -> None:
    _open(page, demo_mode_stack["base_url"], width)
    table = page.get_by_test_id("alerts-table")
    assert table.get_by_test_id("threat-mark").count() > 0
    assert len(table.evaluate(_NAME_EDGES)) == 1, width


# The links and the buttons of each title cell that a finger cannot press with
# confidence: under 28 px high, or less than 8 px from the next one.
_SMALL_TARGETS = """([cells, skip]) => [...document.querySelectorAll(cells)].flatMap(cell => {
  const parts = [...cell.querySelectorAll('a, button')]
    .filter(e => !(skip && e.matches(skip)))
    .map(e => [e.textContent || e.getAttribute('aria-label'), e.getBoundingClientRect()]);
  const small = parts.filter(([, r]) => r.height < 27.5).map(([t, r]) => [t, r.height]);
  const near = parts.flatMap(([t, a], i) => parts.slice(i + 1).filter(([, b]) => {
    const x = Math.max(b.left - a.right, a.left - b.right);
    const y = Math.max(b.top - a.bottom, a.top - b.bottom);
    return Math.max(x, y) < 7.5;
  }).map(([u]) => [t, u, 'near']));
  return [...small, ...near];
})"""


@pytest.mark.parametrize("width", [360, 390])
def test_a_finger_can_press_each_control_of_a_row(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """WK-35: the chips of a row were links of 18 px with 4 px between them."""
    base = demo_mode_stack["base_url"]
    _open(page, base, width)
    cells = "[data-testid=alert-title-cell]"
    assert page.locator(f"{cells} a").count() >= 2
    assert page.get_by_role("button", name="Open it").count() >= 1
    assert page.evaluate(_SMALL_TARGETS, [cells, None]) == [], width
    # The same chips stand on the Investigations list. Its fold "1 earlier" is no chip.
    open_page(page, f"{base}/app/investigations?range=30d")
    tags = "[data-testid^=inv-tags-]"
    expect(page.locator(tags).first).to_be_visible(timeout=_WAIT_MS)
    assert page.locator(f"{tags} a").count() >= 1
    assert page.evaluate(_SMALL_TARGETS, [tags, "button"]) == [], width


def test_the_chips_keep_their_height_on_a_wide_window(page: Page, demo_mode_stack: dict) -> None:
    """NEGATIVE CONTROL of the test above."""
    _open(page, demo_mode_stack["base_url"], 1440)
    lead = page.get_by_test_id("alerts-table").get_by_role("link", name="Lead 10 and 2 more")
    box = lead.bounding_box()
    assert box and box["height"] < 24, box


def test_a_wide_window_keeps_the_columns(page: Page, demo_mode_stack: dict) -> None:
    """NEGATIVE CONTROL, and the word "analyst" fits the column of the confidence."""
    _open(page, demo_mode_stack["base_url"], 1440)
    expect(page.get_by_test_id("tags-header")).to_be_visible()
    expect(page.get_by_test_id("alert-actions-row")).to_have_count(0)
    word = page.get_by_test_id("alerts-table").get_by_text("analyst", exact=True).first
    over = word.evaluate(
        "e => e.getBoundingClientRect().width - e.parentElement.getBoundingClientRect().width"
    )
    assert over <= 0, over
