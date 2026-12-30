"""The mark of a capped Acknowledge stays inside the verdict column of Alerts.

The mark "Acknowledged 199. 1,204 left." kept one line of 180 px in a cell of
128 px. It ran under the confidence of the row, and past the screen at 390 px.
The grid of the stack takes no write, so the test answers the route itself.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.quiet_page import open_page
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000


@pytest.mark.parametrize("width", [390, 1440])
def test_the_mark_of_a_capped_acknowledge_stays_inside_its_cell(
    page: Page, bar_stack: dict[str, Any], width: int
) -> None:
    base = str(bar_stack["base_url"])
    _login(page, base, bar_stack["manifest"])

    def capped(route: Route) -> None:
        answer = {
            "acked": 199,
            "failed": 0,
            "total": 1403,
            "capped": True,
            "already_acked": 0,
            "remaining": 1204,
        }
        route.fulfill(status=200, content_type="application/json", body=json.dumps(answer))

    def large(route: Route) -> None:
        # The count left of the mark never passes the open count of the row.
        response = route.fetch()
        body = response.json()
        for group in body["groups"]:
            group["count"] = 1403
        route.fulfill(response=response, json=body)

    page.route("**/api/v1/alerts/ack-group", capped)
    page.route(re.compile(r"/api/v1/alerts\?"), large)
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{base}/app/alerts?range=30d")
    expect(page.get_by_test_id("group-ack-mark")).to_have_count(0)
    page.locator("[data-testid^=alert-row-]").first.wait_for(timeout=_WAIT_MS)
    page.keyboard.press("j")
    page.keyboard.press("a")
    # The first group holds a true positive, so the key asks first (F1). The
    # focus is on Cancel, and nothing is written before the press.
    ask = page.get_by_test_id("ack-confirm")
    expect(ask).to_contain_text("The alert group has a true positive verdict.", timeout=_WAIT_MS)
    expect(ask.get_by_role("button", name="Cancel")).to_be_focused()
    expect(page.get_by_test_id("group-ack-mark")).to_have_count(0)
    ask.get_by_role("button", name="Acknowledge", exact=True).click()
    mark = page.get_by_test_id("group-ack-mark").first
    expect(mark).to_have_text("Acknowledged 199. 1,204 left.", timeout=_WAIT_MS)
    inside = mark.evaluate(
        """e => { const c = e.parentElement.getBoundingClientRect();
             const r = document.createRange(); r.selectNodeContents(e);
             return [r.getBoundingClientRect().right - c.right, c.width]; }"""
    )
    assert inside[0] <= 1, inside
    box = mark.bounding_box()
    assert box and box["x"] + box["width"] <= width, box
    # The list polls, so a read can be in flight when the page closes.
    page.unroute_all(behavior="ignoreErrors")
