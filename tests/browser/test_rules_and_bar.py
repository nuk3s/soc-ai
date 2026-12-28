"""The bulk bar and the rule button after the visual dogfood (lane rules-and-bar).

* AL-37: at 390 px the count of the bar and its first control start at one left
  edge. The count stood at 24 px and the controls at 88 px.
* needs-you:obs-1: after a press with no Undo the focus is on the page. It was
  on the body.
* widths-themes-keys:obs-9: after the key b, Escape gives the focus back to the
  control of the row.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.test_bulk_needs_you import _login
from tests.browser.test_selection_bar import PAGES, _open, _settled, _tick_first_row

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# The left edge of the count and of each control of the first row of the bar.
_LEFT_EDGES = """(id) => {
  const row = document.querySelector(`[data-testid="${id}"] [data-testid="bulk-bar-controls"]`);
  const count = row.firstElementChild;
  const left = (el) => Math.round(el.getBoundingClientRect().left);
  const words = document.createRange();
  words.selectNodeContents(count);
  const controls = [...row.querySelectorAll('button, select, input')]
    .filter((el) => el.offsetParent !== null && !count.contains(el));
  return {
    count: Math.round(words.getBoundingClientRect().left),
    first: left(controls[0]),
    least: Math.min(...controls.map(left)),
  };
}"""


@pytest.fixture
def logged_in(page: Page, bar_stack: dict[str, Any]) -> str:
    base = str(bar_stack["base_url"])
    page.set_viewport_size({"width": 1600, "height": 900})
    _login(page, base, bar_stack["manifest"])
    return base


@pytest.mark.parametrize("width", [390, 360])
@pytest.mark.parametrize("name", ["alerts", "needs-you", "investigations"])
def test_the_count_and_the_controls_share_a_left_edge_on_a_phone(
    page: Page, logged_in: str, name: str, width: int
) -> None:
    path, bar_id, _stack = PAGES[name]
    _open(page, logged_in, path, width)
    _tick_first_row(page, bar_id)
    _settled(page, bar_id)
    got = page.evaluate(_LEFT_EDGES, bar_id)
    assert abs(got["count"] - got["first"]) <= 1, f"{name} at {width} px: {got}"
    assert got["least"] >= got["count"] - 1, f"{name} at {width} px: {got}"


def test_the_controls_keep_the_hanging_indent_on_a_wide_window(page: Page, logged_in: str) -> None:
    """NEGATIVE CONTROL: from 640 px the count hangs into the indent."""
    path, bar_id, _stack = PAGES["needs-you"]
    _open(page, logged_in, path, 1280)
    _tick_first_row(page, bar_id)
    _settled(page, bar_id)
    got = page.evaluate(_LEFT_EDGES, bar_id)
    assert got["least"] - got["count"] >= 60, got


def test_the_focus_goes_to_the_page_after_a_press_with_no_undo(page: Page, logged_in: str) -> None:
    path, bar_id, _stack = PAGES["investigations"]
    _open(page, logged_in, path, 1280)
    _tick_first_row(page, bar_id)
    _settled(page, bar_id)
    answer = {
        "press_id": 990002,
        "state": "done",
        "verb": "archive",
        "by": "admin",
        "at": "2026-12-25T16:00:00Z",
        "reason": "old_no_action",
        "note": "",
        "done": 1,
        "skipped": [],
        "failed": [],
        "held_back": 0,
        "unconfirmed": 0,
        "cause": None,
        "remaining": 0,
        "count": 1,
        "total": 1,
        "alerts": 0,
        "can_undo": False,
        "undone": False,
    }

    def write(route: Route) -> None:
        # The browser drops the focus of the button while the press is open.
        page.wait_for_timeout(300)
        route.fulfill(status=200, content_type="application/json", body=json.dumps(answer))

    page.route("**/api/v1/bulk/execute", write)
    archive = page.get_by_test_id(bar_id).get_by_test_id("bulk-archive")
    reason = page.get_by_test_id("bulk-archive-reason")
    if not reason.input_value():
        reason.select_option("old_no_action")
    expect(archive).to_be_enabled(timeout=_WAIT_MS)
    archive.focus()
    page.keyboard.press("Enter")
    expect(page.get_by_test_id("toast-body").filter(has_text="Archived")).to_be_visible(
        timeout=_WAIT_MS
    )
    expect(page.locator("#main-content")).to_be_focused(timeout=_WAIT_MS)


@pytest.mark.parametrize("name", ["investigations", "needs-you", "alerts"])
def test_the_focus_goes_back_to_the_row_after_the_key_b(
    page: Page, logged_in: str, name: str
) -> None:
    path, bar_id, _stack = PAGES[name]
    _open(page, logged_in, path, 1280)
    _tick_first_row(page, bar_id)
    before = page.evaluate(
        "() => { window.__from = document.activeElement; return window.__from.tagName; }"
    )
    assert before != "BODY"
    page.keyboard.press("b")
    assert page.evaluate("() => !!document.activeElement.closest('[data-selection-bar]')")
    page.keyboard.press("Escape")
    expect(page.get_by_test_id(bar_id)).to_have_count(0, timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    assert page.evaluate("() => document.activeElement === window.__from"), page.evaluate(
        "() => document.activeElement?.outerHTML.slice(0, 200)"
    )
