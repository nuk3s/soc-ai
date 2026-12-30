"""The scroll keys move a page after a load and after a press on the menu.

The window of the console does not scroll, only ``main`` does. PageDown, Space and
End did nothing until a press in the page (cloud test of 1.7.0-rc1).

Space moves the page in small steps for about 200 ms. The rest of these steps moved the
next page when the menu opened it in that time (lab pipeline 4428).

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

from typing import Any

import pytest
from playwright.sync_api import Page, expect

from tests.browser.key_scroll import leave_in_a_key_scroll, place_at_rest
from tests.browser.quiet_page import open_page, wait_until_quiet
from tests.browser.still_page import wait_until_still

pytestmark = pytest.mark.browser

_WAIT_MS = 30_000
_TOP = "document.getElementById('main-content').scrollTop"
_ROOM = (
    "(() => { const m = document.getElementById('main-content');"
    " return m.scrollHeight - m.clientHeight; })()"
)


def _long_page(page: Page, *reads: str) -> None:
    wait_until_still(page, *reads)
    assert page.evaluate(_ROOM) > 400, "the page is too short for this test"
    assert page.evaluate(_TOP) == 0


def _walk_the_keys(page: Page) -> None:
    page.keyboard.press("PageDown")
    page.wait_for_function(f"() => {_TOP} > 100", timeout=_WAIT_MS)
    page.keyboard.press("End")
    page.wait_for_function(f"() => {_ROOM} - {_TOP} < 2", timeout=_WAIT_MS)
    page.keyboard.press("Home")
    page.wait_for_function(f"() => {_TOP} === 0", timeout=_WAIT_MS)
    page.keyboard.press("Space")
    page.wait_for_function(f"() => {_TOP} > 100", timeout=_WAIT_MS)


def test_the_scroll_keys_work_after_a_load_and_after_the_menu(
    page: Page, demo_mode_stack: dict[str, Any]
) -> None:
    page.set_viewport_size({"width": 1100, "height": 520})
    open_page(page, f"{demo_mode_stack['base_url']}/app/hosts")
    _long_page(page, r"/api/v1/hosts\?")
    _walk_the_keys(page)
    link = page.locator("nav a[href='/app/investigations']")
    link.focus()
    page.keyboard.press("Enter")
    page.wait_for_url("**/app/investigations*", timeout=_WAIT_MS)
    expect(page.locator("#main-content")).to_be_focused()
    _long_page(page, r"/api/v1/investigations\?")
    _walk_the_keys(page)


@pytest.mark.parametrize(
    ("leave", "place"),
    [("nav a[href='/app/investigations']", 0), ("back", 0), ("back", 150)],
    ids=["menu", "back-to-the-top", "back-to-a-place"],
)
def test_a_key_scroll_in_progress_does_not_move_the_next_page(
    page: Page, demo_mode_stack: dict[str, Any], leave: str, place: int
) -> None:
    """The menu opens a page at the top, and Back opens it at its own place."""
    page.set_viewport_size({"width": 1100, "height": 520})
    open_page(page, f"{demo_mode_stack['base_url']}/app/investigations")
    _long_page(page, r"/api/v1/investigations\?")
    page.evaluate(f"() => {{ {_TOP} = {place}; }}")
    assert place_at_rest(page) == place
    # The code of Investigations is in the page now, so it opens in one frame.
    page.locator("nav a[href='/app/hosts']").click()
    page.wait_for_url("**/app/hosts*", timeout=_WAIT_MS)
    _long_page(page, r"/api/v1/hosts\?")
    left_at = leave_in_a_key_scroll(page, leave)
    page.wait_for_url("**/app/investigations*", timeout=_WAIT_MS)
    wait_until_still(page)
    assert place_at_rest(page) == place, f"the scroll of Hosts was at {left_at} px"


def test_the_first_tab_after_a_load_finds_the_skip_link(
    page: Page, demo_mode_stack: dict[str, Any]
) -> None:
    open_page(page, f"{demo_mode_stack['base_url']}/app/hosts")
    page.keyboard.press("Tab")
    expect(page.get_by_test_id("skip-to-page")).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator("#main-content")).to_be_focused()


@pytest.mark.parametrize("key", ["PageDown", "End", "Space"])
def test_enter_opens_the_highlighted_row_after_a_scroll_key(
    page: Page, demo_mode_stack: dict[str, Any], key: str
) -> None:
    """Back restores the highlight and leaves the focus on no control."""
    page.set_viewport_size({"width": 1100, "height": 520})
    open_page(page, f"{demo_mode_stack['base_url']}/app/needs-you")
    expect(page.get_by_test_id("needs-you-item").first).to_be_visible(timeout=_WAIT_MS)
    page.keyboard.press("j")
    page.keyboard.press("Enter")
    page.wait_for_url(lambda url: "/app/needs-you" not in url, timeout=_WAIT_MS)
    opened = page.url
    # A Back before the page is on screen keeps the list and the focus on its row.
    expect(page.get_by_test_id("needs-you-item")).to_have_count(0, timeout=_WAIT_MS)
    page.go_back()
    wait_until_quiet(page)
    expect(page.get_by_test_id("needs-you-item").first).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_function("() => document.activeElement === document.body", timeout=_WAIT_MS)
    before = page.evaluate(_TOP)
    page.keyboard.press(key)
    page.wait_for_function(f"(top) => {_TOP} > top + 50", arg=before, timeout=_WAIT_MS)
    page.keyboard.press("Enter")
    page.wait_for_url(opened, timeout=_WAIT_MS)
