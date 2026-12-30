"""The investigation page of plan 1.7.0-rc2: the cited lines and the folds.

Each cited record is one readable line that opens the record (P-10). The panels
"Investigation" and "Alert details" and the investigation timeline are closed at
the load, and an opened one stays open for the visit (P-14).

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_FOLDS = ("Investigation", "Alert details", "Investigation timeline")

# The lines that a box cuts, and the width that the page scrolls sideways.
_CUT = """e => ({
  cut: [...e.querySelectorAll('[data-testid="cited-line"]')].filter((li) => {
    const b = li.getBoundingClientRect();
    return li.scrollWidth > li.clientWidth + 1 || b.right > window.innerWidth || b.width < 1;
  }).length,
  over: document.documentElement.scrollWidth - window.innerWidth,
})"""


def _cited(page: Page, base: str) -> dict:
    """An investigation of the demo with cited records that hold an event time."""
    rows = page.request.get(f"{base}/api/v1/investigations?limit=100").json()["rows"]
    for row in rows:
        if row["status"] != "complete":
            continue
        read = page.request.get(f"{base}/api/v1/investigations/{row['id']}").json()
        entries = (read.get("eventTimeline") or {}).get("entries") or []
        if len([e for e in entries if e["citedAs"]]) >= 2 and read["alert"]:
            return dict(read)
    raise AssertionError("no demo investigation cites two records with an event time")


@pytest.mark.parametrize("width", [390, 1440])
def test_the_cited_records_are_lines_and_the_record_parts_are_closed(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844 if width < 640 else 900})
    inv = _cited(page, base)

    # The demo stores no fact on the feeds, so the answer states it here.
    def unchecked(route: Route) -> None:
        body = route.fetch().json()
        route.fulfill(body=json.dumps({**body, "reputationUnchecked": True}))

    page.route(f"**/api/v1/investigations/{inv['id']}", unchecked)
    open_page(page, f"{base}/app/investigation/{inv['id']}")

    lines = page.get_by_test_id("cited-line")
    expect(lines.first).to_be_visible(timeout=_WAIT_MS)
    assert lines.count() >= 2
    for text in lines.all_inner_texts():
        assert " UTC, " in text, text
    found = page.get_by_test_id("cited-evidence").evaluate(_CUT)
    assert found["cut"] == 0, found
    assert found["over"] <= 0, found
    expect(page.get_by_test_id("reputation-unchecked")).to_be_visible()

    # The record parts are closed. The event timeline leads and is open.
    for name in _FOLDS:
        fold = page.get_by_role("button", name=name, exact=True)
        expect(fold).to_have_attribute("aria-expanded", "false")
    expect(page.get_by_role("button", name="Event timeline", exact=True)).to_have_attribute(
        "aria-expanded", "true"
    )

    # An opened fold stays open after another page and Back.
    page.get_by_role("button", name="Alert details", exact=True).click()
    expect(page.get_by_text("alert time", exact=True)).to_be_visible()
    page.evaluate("window.history.pushState({}, '', '/app/hosts')")
    page.evaluate("window.dispatchEvent(new PopStateEvent('popstate', { state: {} }))")
    expect(page.get_by_test_id("investigation-brief")).to_have_count(0, timeout=_WAIT_MS)
    page.go_back()
    opened = page.get_by_role("button", name="Alert details", exact=True)
    expect(opened).to_have_attribute("aria-expanded", "true", timeout=_WAIT_MS)
    # NEGATIVE CONTROL: a fold that nobody opened is closed.
    expect(page.get_by_role("button", name="Investigation timeline", exact=True)).to_have_attribute(
        "aria-expanded", "false"
    )

    # A line opens its record.
    page.get_by_test_id("cited-line").first.get_by_role("button").click()
    expect(page.get_by_role("dialog", name="Document")).to_be_visible(timeout=_WAIT_MS)
