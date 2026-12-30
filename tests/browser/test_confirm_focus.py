"""The focus of the confirms, in a real browser (panel 1.6.2, M4 and M6).

A confirm that took the place of its button left the focus on the body. The
next Tab landed on the first control of the drawer, and the letters of a typed
reason were shortcuts of the page. jsdom shows no Tab order, and it keeps the
focus of a button that turns off, so these checks need a browser.

The demo grid takes no write, so the test answers each write route itself.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.bar_seed import ACK_RUN
from tests.browser.quiet_page import open_page
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000


def _answer(page: Page, url: str, body: dict[str, Any], status: int = 200) -> None:
    def fulfill(route: Route) -> None:
        route.fulfill(status=status, content_type="application/json", body=json.dumps(body))

    page.route(url, fulfill)


@pytest.fixture
def base(page: Page, bar_stack: dict[str, Any]) -> str:
    url = str(bar_stack["base_url"])
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, url, bar_stack["manifest"])
    return url


def _drawer(page: Page, base: str) -> Locator:
    """The investigation with a waiting action, in the drawer of Alerts."""
    open_page(page, f"{base}/app/alerts?range=30d&drawer={ACK_RUN}")
    drawer = page.get_by_role("dialog").filter(has=page.get_by_test_id("action-card-0"))
    expect(drawer).to_be_visible(timeout=_WAIT_MS)
    return drawer


def test_a_confirm_in_the_drawer_takes_the_focus_and_escape_closes_the_confirm_only(
    page: Page, base: str
) -> None:
    drawer = _drawer(page, base)
    card = drawer.get_by_test_id("action-card-0")
    opener = card.get_by_role("button", name="Dismiss this action")
    opener.focus()
    page.keyboard.press("Enter")
    cancel = card.get_by_role("button", name="Cancel")
    expect(cancel).to_be_focused()
    # The button of the write is beside Cancel in the Tab order.
    expect(card.get_by_role("button", name="Confirm dismiss")).to_be_enabled(timeout=_WAIT_MS)
    page.keyboard.press("Shift+Tab")
    expect(card.get_by_role("button", name="Confirm dismiss")).to_be_focused()
    page.keyboard.press("Escape")
    expect(card.get_by_test_id("dismiss-confirm")).to_have_count(0)
    expect(opener).to_be_focused()
    expect(drawer).to_be_visible()
    # Control: the next Escape closes the drawer.
    page.keyboard.press("Escape")
    expect(drawer).to_have_count(0)


def test_an_acknowledge_leaves_the_focus_on_its_card(page: Page, base: str) -> None:
    _answer(
        page,
        f"**/api/v1/investigations/{ACK_RUN}/actions/*/execute",
        {"status": "executed", "title": "t", "detail": "Done.", "count": 1, "covered": "alert"},
    )
    drawer = _drawer(page, base)
    card = drawer.get_by_test_id("action-card-0")
    card.get_by_test_id("action-ack-alert").focus()
    page.keyboard.press("Enter")
    expect(card.get_by_test_id("action-record")).to_be_visible(timeout=_WAIT_MS)
    expect(card).to_be_focused()
    # The next Tab goes on from the card. It started at the top of the drawer.
    page.keyboard.press("Tab")
    after = page.evaluate(
        """() => { const card = document.querySelector('[data-testid="action-card-0"]');
             const el = document.activeElement;
             return card.contains(el)
               || !!(card.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING); }"""
    )
    assert after, page.evaluate("document.activeElement.outerHTML.slice(0, 200)")


def test_the_letters_of_a_reason_stay_in_the_form_also_after_a_refusal(
    page: Page, base: str
) -> None:
    _answer(
        page,
        "**/api/v1/investigations/*/close-no-verdict",
        {"detail": {"reason": "refused", "hint": "The store did not answer."}},
        status=503,
    )
    open_page(page, f"{base}/app/needs-you")
    row = (
        page.get_by_test_id("needs-you-item")
        .filter(has=page.get_by_test_id("needs-you-item-close"))
        .first
    )
    row.scroll_into_view_if_needed()
    row_id = row.get_attribute("id")
    row = page.locator(f"[id='{row_id}']")
    row.get_by_test_id("needs-you-item-close").focus()
    page.keyboard.press("Enter")
    reason = row.get_by_label("Reason")
    expect(reason).to_be_focused()
    page.keyboard.type("Old work, good hash. ")
    expect(reason).to_have_value("Old work, good hash. ")
    assert re.search(r"/app/needs-you", page.url), page.url
    # The press goes off during the write, and Chromium drops its focus.
    page.keyboard.press("Tab")
    page.keyboard.press("Enter")
    expect(row.get_by_role("alert")).to_be_visible(timeout=_WAIT_MS)
    expect(reason).to_be_focused()
    page.keyboard.press("End")
    page.keyboard.type("o")
    expect(reason).to_have_value("Old work, good hash. o")
    page.keyboard.press("Escape")
    expect(reason).to_have_count(0)
    expect(row.get_by_test_id("needs-you-item-close")).to_be_focused()


def test_a_dialog_keeps_its_keys_over_the_drawer(page: Page, base: str) -> None:
    drawer = _drawer(page, base)
    opener = drawer.get_by_role("button", name="Override verdict").first
    opener.focus()
    page.keyboard.press("Enter")
    dialog = page.get_by_test_id("override-dialog")
    expect(dialog.get_by_role("combobox")).to_be_focused()
    for _ in range(6):
        page.keyboard.press("Tab")
        assert dialog.evaluate("e => e.contains(document.activeElement)")
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    expect(opener).to_be_focused()
    expect(drawer).to_be_visible()
