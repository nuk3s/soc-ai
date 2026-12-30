"""The page form of a failed load and the rows of the health panel, as the browser draws them.

Dogfood 2026-12-25. SS-18: a page that did not load was one thin line, with the button
between two sentences. SS-16: the health panel had other names than Status.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re
from itertools import pairwise

import pytest
from playwright.sync_api import Locator, Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 30_000


def _box(part: Locator) -> dict[str, float]:
    expect(part).to_be_visible(timeout=_WAIT_MS)
    box = part.bounding_box()
    assert box
    return dict(box)


@pytest.mark.parametrize("width", [390, 1440])
def test_a_page_that_did_not_load_reads_from_the_top_down(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{demo_mode_stack['base_url']}/app/investigations")
    # The y of a title that did load.
    title_y = _box(page.locator("main").get_by_role("heading", level=1))["y"]
    page.route("**/*", lambda route: route.abort("connectionrefused"))
    # A press on the menu, which a phone keeps in a drawer: the same change of the route.
    page.evaluate("history.pushState({}, '', '/app/hosts')")
    page.evaluate("dispatchEvent(new PopStateEvent('popstate'))")

    state = page.locator("main").get_by_test_id("page-not-loaded")
    heading = _box(state.get_by_role("heading", name="This page did not load"))
    sentence = _box(state.get_by_text("soc-ai does not answer, is busy or has a new version."))
    button = state.get_by_role("button", name="Load the page again")
    at = _box(button)
    button.click()
    answer = _box(state.get_by_text("soc-ai did not answer. Try again in a minute."))
    parts = [heading, sentence, at, answer]
    for above, below in pairwise(parts):
        assert above["y"] + above["height"] <= below["y"], (above, below)
    # One left edge, the edge and the y of each other page title.
    assert max(p["x"] for p in parts) - min(p["x"] for p in parts) <= 1, parts
    assert abs(heading["y"] - title_y) <= 2, (heading, title_y)
    # obs-8: the pill follows in about 5 s, and the poll would need 60 s.
    expect(page.get_by_title(re.compile("^Dependencies"))).to_contain_text(
        "soc-ai does not answer", timeout=12_000
    )


@pytest.mark.parametrize("width", [390, 1440])
def test_the_error_text_of_a_health_row_is_smaller_and_under_its_sentence(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    down = {"ok": False, "state": "down", "detail": "ConnectError: All connection attempts failed"}
    page.route(
        "**/api/v1/health",
        lambda route: route.fulfill(json={"es": down, "llm": down, "so": down, "pcap": None}),
    )
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{demo_mode_stack['base_url']}/app/operate")
    names = page.get_by_test_id("status-dependency").locator("[data-part='name']")
    expect(names.first).to_be_visible(timeout=_WAIT_MS)
    page.get_by_test_id("topbar").locator("button[aria-haspopup='dialog'][data-state]").click()
    panel = page.get_by_role("dialog", name="Dependencies")
    rows = panel.get_by_test_id("health-row")
    expect(rows).to_have_count(3)
    # The panel moves up as it opens: two boxes read during the move do not compare.
    panel.evaluate("async e => { await Promise.all(e.getAnimations().map(a => a.finished)); }")
    # Status has the row of the audit trail too, which this answer does not hold.
    assert rows.locator("[data-part='name']").all_inner_texts() == names.all_inner_texts()[:3]
    assert rows.locator("[data-part='state']").all_inner_texts() == ["Down"] * 3
    for row in rows.all():
        reason, detail = row.locator("[data-part='reason']"), row.locator("[data-part='detail']")
        assert _box(reason)["y"] + _box(reason)["height"] <= _box(detail)["y"]
        size = "e => parseFloat(getComputedStyle(e).fontSize)"
        assert reason.evaluate(size) > detail.evaluate(size)
