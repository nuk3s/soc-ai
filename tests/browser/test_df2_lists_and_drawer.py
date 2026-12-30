"""Alerts and Investigations, measured in a browser (second visual dogfood of 1.6.2).

* CI2-17: the column title "Conf" was a cut label.
* WK2-10: at 768 px one row of Alerts was 250 px high.
* AL2-10: the bar of the drawer says that the alert group left the list.
* AL2-12: the longer title of the chart stays inside its panel.
* CI-46: "Show backtest replays" stood alone on a second line at 1440 px.
* X-13: a phone has no hover, so the delete button of a row never showed.
* X-15: the note over the list came late and moved the rows down by 32 px.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re
from itertools import pairwise
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.quiet_page import open_page
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# True when the text of a title fits its cell on one line.
_TITLE_FITS = """e => {
  const range = document.createRange();
  range.selectNodeContents(e);
  const text = [...range.getClientRects()];
  const cell = e.closest('[role=columnheader]') || e;
  const box = cell.getBoundingClientRect();
  const lines = new Set(text.map(r => Math.round(r.bottom)));
  return Math.max(...text.map(r => r.right)) <= box.right + 0.5
    && Math.min(...text.map(r => r.left)) >= box.left - 0.5 && lines.size === 1;
}"""

# The text that ends past the right edge of the list.
_PAST = """t => {
  const edge = t.getBoundingClientRect().right;
  return [...t.querySelectorAll('button, a, [data-testid]')]
    .filter(e => e.getBoundingClientRect().right > edge + 1).map(e => e.textContent);
}"""


def _alerts(page: Page, base: str, width: int, search: str = "") -> Locator:
    page.set_viewport_size({"width": width, "height": 1024})
    open_page(page, f"{base}/app/alerts?range=30d{search}")
    expect(page.get_by_test_id("alert-name").first).to_be_visible(timeout=_WAIT_MS)
    return page.get_by_test_id("alerts-table")


def _investigations(page: Page, base: str, width: int) -> Locator:
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{base}/app/investigations?range=all")
    expect(page.locator("[data-testid^=inv-name-]").first).to_be_visible(timeout=_WAIT_MS)
    return page.get_by_test_id("investigations-table")


@pytest.mark.parametrize("width", [1280, 1440])
def test_the_confidence_title_fits_on_alerts(page: Page, demo_mode_stack: dict, width: int) -> None:
    table = _alerts(page, demo_mode_stack["base_url"], width)
    title = table.get_by_text("Confidence", exact=True)
    title.click()
    # The sort caret shows, which is the widest form of the title.
    title = table.get_by_text(re.compile(r"^Confidence\W+$"))
    expect(title).to_be_visible()
    assert title.evaluate(_TITLE_FITS), width
    assert table.evaluate("t => t.scrollWidth - t.clientWidth") <= 1, width


@pytest.mark.parametrize("width", [1024, 1280, 1440])
def test_the_confidence_title_fits_on_investigations(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    table = _investigations(page, demo_mode_stack["base_url"], width)
    title = table.get_by_role("button", name="Sort by Confidence")
    title.click()
    expect(title).to_have_text(re.compile(r"^Confidence\W+$"))
    assert title.evaluate(_TITLE_FITS), width
    assert table.evaluate("t => t.scrollWidth - t.clientWidth") <= 1, width


def test_the_first_rows_of_alerts_are_low_at_768(page: Page, demo_mode_stack: dict) -> None:
    """The text column was 214 px wide, so a reason took five lines."""
    table = _alerts(page, demo_mode_stack["base_url"], 768)
    rows = table.locator("[data-testid^=alert-row-]")
    heights = rows.evaluate_all("es => es.map(e => e.getBoundingClientRect().height)")
    assert heights[0] < 200, heights
    cell = table.get_by_test_id("alert-title-cell").first.evaluate(
        "e => e.getBoundingClientRect().width"
    )
    assert cell > 400, cell
    assert table.evaluate("t => t.scrollWidth - t.clientWidth") <= 1


@pytest.mark.parametrize("width", [360, 1440])
def test_the_longer_title_of_the_chart_is_whole(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _alerts(page, demo_mode_stack["base_url"], width, "&verdict=true_positive")
    title = page.get_by_test_id("alert-outcomes-title")
    expect(title).to_contain_text("every view, severity, and verdict")
    panel = page.get_by_test_id("alert-outcomes").bounding_box()
    box = title.bounding_box()
    assert panel and box
    assert box["x"] + box["width"] <= panel["x"] + panel["width"], width
    assert title.evaluate("e => e.scrollWidth <= Math.max(e.clientWidth, e.offsetWidth) + 1")


@pytest.mark.parametrize("width", [360, 1440])
def test_the_drawer_bar_holds_the_line_of_a_group_that_left(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """The list drops the open group, as it does after an acknowledge.

    The demo takes no write. The list also reads its rows at the end of an open
    investigation, so the test answers one read with an investigation in progress.
    """
    table = _alerts(page, demo_mode_stack["base_url"], width)
    ended: list[bool] = []

    def one(route: Route) -> None:
        response = route.fetch()
        body = response.json()
        if not ended:
            body["status"] = "investigating"
        route.fulfill(response=response, json=body)

    def without(route: Route) -> None:
        response = route.fetch()
        body = response.json()
        body["groups"] = [g for g in body["groups"] if g["name"] != gone]
        route.fulfill(response=response, json=body)

    page.route(re.compile(r"/api/v1/investigations/\w+(\?|$)"), one)
    table.get_by_role("button", name=re.compile("^Open investigation: ")).nth(1).click()
    place = page.get_by_test_id("drawer-position")
    expect(place).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("running-block")).to_be_visible(timeout=_WAIT_MS)
    at = int(re.split(r"\D+", place.inner_text())[0]) - 1
    gone = page.get_by_test_id("alert-name").nth(at).inner_text()
    page.route(re.compile(r"/api/v1/alerts\?"), without)
    ended.append(True)
    line = page.get_by_test_id("drawer-left-list")
    expect(line).to_have_text("This alert group left the list.", timeout=_WAIT_MS)
    ends = page.evaluate(
        """() => ['drawer-prev', 'drawer-left-list', 'drawer-next', 'drawer-full-page']
          .map(id => document.querySelector(`[data-testid=${id}]`).getBoundingClientRect())
          .map(r => [r.left, r.right])"""
    )
    close = page.get_by_role("dialog").get_by_role("button", name="Close", exact=True).first
    box = close.bounding_box()
    assert box
    assert all(a[1] <= b[0] + 0.5 for a, b in pairwise(ends)), ends
    assert ends[-1][1] <= box["x"] + 0.5
    assert box["x"] + box["width"] <= width
    expect(page.get_by_test_id("drawer-next")).to_be_enabled()
    page.get_by_test_id("drawer-next").click()
    expect(place).to_have_text(re.compile(rf"^{at + 1} of "), timeout=_WAIT_MS)
    page.unroute_all(behavior="ignoreErrors")


def test_the_filters_of_investigations_are_one_line(page: Page, demo_mode_stack: dict) -> None:
    _investigations(page, demo_mode_stack["base_url"], 1440)
    replays = page.get_by_test_id("show-backtest-replays")
    expect(replays).to_have_text("Show replays")
    group = page.get_by_role("button", name="Group by detection")
    first, second = group.bounding_box(), replays.bounding_box()
    assert first and second
    assert first["y"] == second["y"]


@pytest.mark.parametrize("touch", [True, False])
def test_a_phone_shows_the_delete_button(
    page: Page, bar_stack: dict[str, Any], touch: bool
) -> None:
    browser = page.context.browser
    assert browser
    context = browser.new_context(
        viewport={"width": 390, "height": 844}, has_touch=touch, is_mobile=touch
    )
    try:
        phone = context.new_page()
        base = str(bar_stack["base_url"])
        _login(phone, base, bar_stack["manifest"])
        open_page(phone, f"{base}/app/investigations?range=all")
        buttons = phone.locator("[data-delete-opener]")
        expect(buttons.first).to_be_attached(timeout=_WAIT_MS)
        assert phone.evaluate("matchMedia('(hover: none)').matches") is touch
        # The pointer of the sign-in can stand on a row.
        phone.mouse.move(0, 0)
        # NEGATIVE CONTROL: a window with a mouse keeps the button hidden.
        # A touch window keeps the hover of the last press, so each row counts.
        assert buttons.count() > 5
        for i in range(5):
            expect(buttons.nth(i)).to_have_css("opacity", "1" if touch else "0")
    finally:
        context.close()


@pytest.mark.parametrize("width", [390, 1280])
@pytest.mark.parametrize("answer", ["count", "failed"])
def test_the_rows_stay_when_the_count_of_the_decisions_lands(
    page: Page, bar_stack: dict[str, Any], width: int, answer: str
) -> None:
    base = str(bar_stack["base_url"])
    _login(page, base, bar_stack["manifest"])
    held: list[Route] = []
    late = re.compile(r"/api/v1/needs-you(\?|$)")

    def hold(route: Route) -> None:
        held.append(route)

    page.route(late, hold)
    page.set_viewport_size({"width": width, "height": 900})
    with page.expect_request(late):
        page.goto(
            f"{base}/app/investigations?view=needs_you&range=all", wait_until="domcontentloaded"
        )
    row = page.locator("[data-testid^=inv-name-]").first
    expect(row).to_be_visible(timeout=_WAIT_MS)
    note = page.get_by_test_id("needs-you-page-note")
    expect(note).to_contain_text("lists every decision.")
    assert held
    before = row.bounding_box()
    # The note of a failed read has the text of the first paint, so the note
    # cannot show that the page handled the answer. The badge of the menu can:
    # it is absent before the first answer, and it reads "?" after a failed
    # read. A phone draws the menu only when it is open.
    badge = page.get_by_test_id("sidebar-needs-you-total")
    menu = page.locator('[aria-controls="shell-sidebar"]')
    if answer == "failed":
        if width < 640:
            menu.click()
        expect(page.get_by_test_id("sidebar")).to_be_visible()
        expect(badge).to_have_count(0)
    for route in held:
        if answer == "count":
            route.continue_()
        else:
            route.fulfill(status=503, content_type="application/json", body="{}")
    if answer == "failed":
        expect(badge).to_have_text("?", timeout=_WAIT_MS)
        if width < 640:
            page.keyboard.press("Escape")
            expect(page.get_by_test_id("sidebar")).to_have_count(0)
    want = (
        r"lists (all|at least) [\d,]+ decisions\.$" if answer == "count" else r"every decision\.$"
    )
    expect(note).to_have_text(re.compile(want), timeout=_WAIT_MS)
    assert row.bounding_box() == before
