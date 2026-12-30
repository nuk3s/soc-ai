"""The drawer, the keys and the messages of Alerts, measured in a browser
(visual dogfood of 2026-12-25, lane alerts-drawer).

* WK-13 and AL-37: at 360 px, 5 px of Close was outside the window, and "Full
  page" had two lines.
* WK-12: the frame of the density switch cut the focus ring.
* WK-03: the selection bar covered the verdict of the selected row at 390 px.
* AL-09: the row of a refused acknowledge went under the page.
* A late host name moved the rows: the highlighted row went out of view, and a
  press of the pointer landed on another row. The first fault showed under load
  after pipeline 4408. The trace of that pipeline holds no failure text.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from itertools import pairwise
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.alerts_view import view_menu
from tests.browser.held_reads import no_read_limit
from tests.browser.test_bulk_needs_you import _login
from tests.browser.test_focus_ring_rows import _RING, _walk_to, _whole_ring

pytestmark = pytest.mark.browser

_WAIT_MS = 20000
_ROWS = "[data-testid^=alert-row-]"
_HIGHLIGHT = "[data-group-key]:focus"
# The observers of the page act in the first frame, and React in the next one.
_TWO_FRAMES = "() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))"


@pytest.fixture
def alerts(page: Page, bar_stack: dict[str, Any]) -> Callable[..., None]:
    """Open Alerts at a width. The first group is a true positive."""
    base = str(bar_stack["base_url"])
    _login(page, base, bar_stack["manifest"])

    def open_at(width: int, height: int = 844, names: bool = True) -> None:
        page.set_viewport_size({"width": width, "height": height})
        page.goto(f"{base}/app/alerts?range=30d", wait_until="domcontentloaded")
        expect(page.locator(_ROWS).first).to_be_visible(timeout=_WAIT_MS)
        if names:
            # The names of the hosts add a line to each row.
            expect(page.get_by_test_id("host-label").first).to_be_visible(timeout=_WAIT_MS)

    return open_at


def _box(target: Locator) -> dict[str, float]:
    box = target.bounding_box()
    assert box is not None
    return dict(box)


def _bottom(target: Locator) -> float:
    box = _box(target)
    return box["y"] + box["height"]


def _open_drawer(page: Page) -> Locator:
    page.get_by_role("button", name=re.compile("^Open investigation: ")).first.click()
    drawer = page.get_by_role("dialog")
    expect(drawer.get_by_test_id("drawer-position")).to_be_visible(timeout=_WAIT_MS)
    expect(drawer.get_by_test_id("drawer-full-page")).to_be_visible(timeout=_WAIT_MS)
    # The drawer slides in.
    page.wait_for_timeout(500)
    return drawer


@pytest.mark.parametrize("width", [360, 390, 412, 439, 440, 640])
def test_the_head_of_the_drawer_fits(page: Page, alerts: Callable[..., None], width: int) -> None:
    alerts(width)
    drawer = _open_drawer(page)
    # The longest place of a list with two digits.
    drawer.get_by_test_id("drawer-position").evaluate("e => { e.textContent = '48 of 48'; }")
    close = _box(drawer.get_by_role("button", name="Close", exact=True))
    ring = 4  # the width and the offset of the focus ring
    assert close["x"] + close["width"] + ring <= width, (width, close)
    link = drawer.get_by_test_id("drawer-full-page")
    lines = link.evaluate(
        "e => { const r = document.createRange(); r.selectNodeContents(e.firstElementChild);"
        " return new Set([...r.getClientRects()].map(b => Math.round(b.top))).size; }"
    )
    assert lines == 1, width
    # The words go on a narrow window. A screen reader keeps them.
    for name in ("Previous", "Next"):
        button = drawer.get_by_role("button", name=name, exact=True)
        expect(button).to_have_count(1)
        assert (_box(button)["width"] > 50) == (width >= 440), (width, name)
    places = [
        _box(drawer.get_by_test_id(t))
        for t in ("drawer-prev", "drawer-position", "drawer-next", "drawer-full-page")
    ] + [close]
    for a, b in pairwise(places):
        assert a["x"] + a["width"] <= b["x"] + 0.5, (width, places)


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_the_case_button_of_the_drawer_is_whole(
    page: Page, alerts: Callable[..., None], width: int
) -> None:
    """CI-27: the longer name of the button wraps inside the drawer."""
    alerts(width)
    drawer = _open_drawer(page)
    button = drawer.get_by_test_id("drawer-escalate")
    expect(button).to_have_text(
        "Open one case for each pair of machines · last 24 hours", timeout=_WAIT_MS
    )
    button.scroll_into_view_if_needed()
    inside = button.evaluate(
        """e => { const r = document.createRange(); r.selectNodeContents(e);
             const t = r.getBoundingClientRect(), b = e.getBoundingClientRect();
             return t.left >= b.left && t.right <= b.right && t.top >= b.top &&
               t.bottom <= b.bottom && b.right <= window.innerWidth - 8; }"""
    )
    assert inside, width


def test_the_density_switch_shows_its_whole_ring(page: Page, alerts: Callable[..., None]) -> None:
    alerts(1440, 900)
    for name in ("Comfortable density", "Compact density"):
        button = view_menu(page).get_by_role("button", name=name)
        _walk_to(page, button)
        _whole_ring(button)
        # NEGATIVE CONTROL: the ring outside the button does not fit in the frame.
        button.evaluate("e => { e.style.outlineOffset = '2px'; }")
        ring = button.evaluate(_RING)
        assert min(ring["left"], ring["right"]) < 0, ring


def _last_row_in_view(page: Page) -> Locator:
    """Move the highlight down until the list scrolls, so the row is the last one."""
    top = page.locator("#main-content").evaluate("e => e.scrollTop")
    for _ in range(40):
        page.keyboard.press("j")
        page.wait_for_timeout(60)
        if page.locator("#main-content").evaluate("e => e.scrollTop") > top:
            break
    row = page.locator(_HIGHLIGHT)
    expect(row).to_have_count(1)
    main = _box(page.locator("#main-content"))
    assert abs(_bottom(row) - (main["y"] + main["height"])) < 3
    return row


def _scrolled(page: Page, move: Callable[[], None], by: int) -> None:
    """Scroll the list, and wait until the page is at its new place."""
    to = page.locator("#main-content").evaluate(
        "(e, by) => Math.max(0, Math.min(e.scrollTop + by, e.scrollHeight - e.clientHeight))", by
    )
    move()
    page.wait_for_function(
        "to => Math.abs(document.getElementById('main-content').scrollTop - to) < 1",
        arg=to,
        timeout=_WAIT_MS,
    )
    page.evaluate(_TWO_FRAMES)


def _wheel(page: Page, by: int) -> None:
    page.mouse.move(200, 300)
    _scrolled(page, lambda: page.mouse.wheel(0, by), by)


def test_the_bar_leaves_the_highlighted_row_in_view(
    page: Page, alerts: Callable[..., None]
) -> None:
    alerts(390)
    row = _last_row_in_view(page)
    page.keyboard.press("x")
    bar = page.get_by_test_id("alerts-bulk")
    expect(bar.get_by_test_id("bulk-acknowledge")).to_be_enabled(timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    assert _bottom(row.locator(_ROWS)) <= _box(bar)["y"] + 1


def test_a_scroll_of_the_analyst_ends_the_hold_of_the_row(
    page: Page, alerts: Callable[..., None]
) -> None:
    alerts(390)
    row = _last_row_in_view(page)
    page.keyboard.press("x")
    bar = page.get_by_test_id("alerts-bulk")
    expect(bar.get_by_test_id("bulk-acknowledge")).to_be_enabled(timeout=_WAIT_MS)
    _wheel(page, 900)
    # The bar gets higher, and the page stays where it is.
    before = _box(row)["y"]
    bar.evaluate("e => { e.style.paddingBottom = '60px'; }")
    page.wait_for_timeout(300)
    assert abs(_box(row)["y"] - before) < 1


def test_a_tick_of_the_pointer_moves_no_row(page: Page, alerts: Callable[..., None]) -> None:
    """NEGATIVE CONTROL of the hold: a row that moves under the pointer is an old fault."""
    alerts(390)
    key = _last_row_in_view(page).get_attribute("data-group-key")
    # The press moves the focus off the row, so the key names the row.
    row = page.locator(f'[data-group-key="{key}"]')
    before = _box(row)["y"]
    row.get_by_role("checkbox").first.click()
    expect(page.get_by_test_id("bulk-acknowledge")).to_be_enabled(timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    assert abs(_box(row)["y"] - before) < 1


def _refuse(page: Page) -> None:
    def down(route: Route) -> None:
        detail = {"reason": "grid_unavailable", "hint": "Security Onion did not answer. " * 4}
        route.fulfill(
            status=503, content_type="application/json", body=json.dumps({"detail": detail})
        )

    page.route("**/api/v1/alerts/ack-group", down)


def _press_a(page: Page) -> None:
    page.keyboard.press("a")
    ask = page.get_by_test_id("ack-confirm")
    if ask.count():
        ask.get_by_role("button", name="Acknowledge", exact=True).click()
    expect(page.get_by_test_id("toast-body")).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_timeout(300)


@pytest.mark.parametrize("width", [390, 1440])
def test_a_message_that_stays_leaves_the_row_in_view(
    page: Page, alerts: Callable[..., None], width: int
) -> None:
    _refuse(page)
    alerts(width)
    row = _last_row_in_view(page)
    full = _box(page.locator("#main-content"))["height"]
    _press_a(page)
    main = _box(page.locator("#main-content"))
    # The page keeps the band under it (decision D-04).
    assert main["height"] <= full - 80
    assert _bottom(row.locator(_ROWS)) <= main["y"] + main["height"] + 1


def _hold(page: Page, url: str) -> list[Route]:
    """Keep each request of the address open."""
    held: list[Route] = []

    def hold(route: Route) -> None:
        held.append(route)

    no_read_limit(page)
    page.route(url, hold)
    return held


def _hold_preview(page: Page) -> list[Route]:
    """Keep the plan of the bar open, so the bar gets its last height late."""
    return _hold(page, "**/api/v1/bulk/preview")


def _late_plan(page: Page, held: list[Route]) -> None:
    """Answer the plan. The bar then gets higher."""
    bar = page.get_by_test_id("alerts-bulk")
    for _ in range(40):
        if held:
            break
        page.wait_for_timeout(100)
    before = _box(bar)["height"]
    page.unroute("**/api/v1/bulk/preview")
    for route in held:
        route.continue_()
    expect(bar.get_by_test_id("bulk-acknowledge")).to_be_enabled(timeout=_WAIT_MS)
    # The data of this stack gives a short bar. The note of a real list adds a line.
    bar.evaluate("e => { e.style.paddingBottom = '60px'; }")
    page.wait_for_timeout(300)
    assert _box(bar)["height"] >= before + 30


def _whole_above_the_page_end(page: Page, row: Locator) -> None:
    assert _bottom(row.locator(_ROWS)) <= _bottom(page.locator("#main-content")) + 1


@pytest.mark.parametrize("key", ["a", "j", "pointer"])
def test_a_late_plan_of_the_bar_leaves_the_row_in_view(
    page: Page, alerts: Callable[..., None], key: str
) -> None:
    """The keys a and j ended the hold of the row, and the bar then grew over it.

    A press of the pointer ends the hold too. The message then holds the row again.
    """
    _refuse(page)
    held = _hold_preview(page)
    alerts(390)
    row = _last_row_in_view(page)
    page.keyboard.press("x")
    expect(page.get_by_test_id("alerts-bulk")).to_be_visible(timeout=_WAIT_MS)
    if key == "pointer":
        page.evaluate("() => { window.dispatchEvent(new PointerEvent('pointerdown')); }")
    if key != "j":
        _press_a(page)
    else:
        page.keyboard.press("j")
        page.wait_for_timeout(300)
    _late_plan(page, held)
    _whole_above_the_page_end(page, row)


_NAMES = "**/api/v1/hosts/names*"


def _hold_names(page: Page) -> list[Route]:
    """Take the names out of the list, and keep the read of the names open.

    The list carries the names, so the content of the page grows late only
    with an answer that has none.
    """

    def strip(route: Route) -> None:
        answer = route.fetch()
        body = answer.json()
        route.fulfill(response=answer, json={**body, "hosts": None})

    page.route("**/api/v1/alerts?*", strip)
    return _hold(page, _NAMES)


def _late_names(page: Page, held: list[Route]) -> None:
    """Answer the read of the host names. Each row then gets one more line."""
    assert held
    expect(page.get_by_test_id("host-label")).to_have_count(0)
    for route in held:
        route.continue_()
    page.unroute(_NAMES)
    expect(page.get_by_test_id("host-label").first).to_be_visible(timeout=_WAIT_MS)
    page.evaluate(_TWO_FRAMES)


# The point of the pointer: the group under it, and the control under it.
_UNDER = """([x, y]) => { const e = document.elementFromPoint(x, y);
  return [e?.closest('[data-group-key]')?.getAttribute('data-group-key'),
    e?.getAttribute('role') ?? e?.getAttribute('type')]; }"""


@pytest.mark.parametrize(
    ("width", "height", "nth"), [(390, 1500, 2), (1100, 900, 3), (1440, 900, 3)]
)
def test_the_host_names_move_no_row_under_the_pointer(
    page: Page, alerts: Callable[..., None], width: int, height: int, nth: int
) -> None:
    """The names landed after the rows and added a line to each row. The press on a
    tick box then ticked no row and opened the events of another one."""
    held = _hold(page, _NAMES)
    alerts(width, height, names=False)
    row = page.locator("[data-group-key]").nth(nth)
    tick = row.get_by_role("checkbox").first
    page.evaluate(_TWO_FRAMES)
    box = _box(tick)
    at = [box["x"] + box["width"] / 2, box["y"] + box["height"] / 2]
    page.mouse.move(*at)
    aimed = page.evaluate(_UNDER, at)
    assert aimed[0] == row.get_attribute("data-group-key")
    for route in held:
        route.continue_()
    expect(page.get_by_test_id("host-label").first).to_be_visible(timeout=_WAIT_MS)
    page.evaluate(_TWO_FRAMES)
    assert page.evaluate(_UNDER, at) == aimed
    page.mouse.click(*at)
    expect(tick).to_be_checked()
    # The rows came with their names, so the page asked for none.
    assert not held


@pytest.mark.parametrize(("width", "height"), [(390, 844), (390, 1500), (1280, 500)])
def test_a_late_host_name_leaves_the_row_in_view(
    page: Page, alerts: Callable[..., None], width: int, height: int
) -> None:
    """The line of a late name put the end of the highlighted row under the end of the
    page: 18 px at 390 x 844, and more in a window with rows above the row, which grow too."""
    held = _hold_names(page)
    alerts(width, height, names=False)
    row = _last_row_in_view(page)
    end = _bottom(row) + page.locator("#main-content").evaluate("e => e.scrollTop")
    _late_names(page, held)
    grown = _bottom(row) + page.locator("#main-content").evaluate("e => e.scrollTop")
    assert grown > end + 10
    _whole_above_the_page_end(page, row)


def test_a_late_host_name_brings_back_no_row_after_a_scroll(
    page: Page, alerts: Callable[..., None]
) -> None:
    """NEGATIVE CONTROL: the analyst scrolled the row out of view before the names."""
    held = _hold_names(page)
    alerts(390, names=False)
    row = _last_row_in_view(page)
    _wheel(page, -60)
    out = _bottom(row) - _bottom(page.locator("#main-content"))
    assert out > 3
    _late_names(page, held)
    assert _bottom(row) - _bottom(page.locator("#main-content")) >= out - 1


@pytest.mark.parametrize("scroll", ["wheel", "PageUp"])
def test_a_late_plan_moves_no_row_after_a_scroll(
    page: Page, alerts: Callable[..., None], scroll: str
) -> None:
    """NEGATIVE CONTROL: the analyst scrolled after the message."""
    _refuse(page)
    held = _hold_preview(page)
    alerts(390)
    row = _last_row_in_view(page)
    page.keyboard.press("x")
    expect(page.get_by_test_id("alerts-bulk")).to_be_visible(timeout=_WAIT_MS)
    _press_a(page)
    if scroll == "wheel":
        _wheel(page, -60)
    else:
        # Two pages are more than the list scrolled, so the key goes to the top.
        page.keyboard.press(scroll)
        page.evaluate(_TWO_FRAMES)
        _scrolled(page, lambda: page.keyboard.press(scroll), -900)
    before = _box(row)["y"]
    _late_plan(page, held)
    assert abs(_box(row)["y"] - before) < 1


def test_a_message_does_not_bring_back_a_row_that_was_out_of_view(
    page: Page, alerts: Callable[..., None]
) -> None:
    """NEGATIVE CONTROL: the analyst scrolled away from the row before the message."""
    _refuse(page)
    alerts(1440, 500)
    _last_row_in_view(page)
    for _ in range(6):
        page.keyboard.press("j")
    row = page.locator(_HIGHLIGHT)
    main = page.locator("#main-content")
    main.evaluate("e => e.scrollTo(0, 0)")
    page.wait_for_timeout(200)
    assert _box(row)["y"] > _box(main)["y"] + _box(main)["height"]
    top = main.evaluate("e => e.scrollTop")
    _press_a(page)
    assert abs(main.evaluate("e => e.scrollTop") - top) < 1
