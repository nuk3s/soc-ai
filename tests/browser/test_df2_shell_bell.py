"""The Notifications page and the bell, as the browser draws them (dogfood 2026-12-27).

SS2-05: on a phone, Dismiss all stood before the sentence that says what the page holds.
SS2-01: the faults of the panel pushed the link under the list out of view.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000


def _row(name: str, title: str) -> dict[str, Any]:
    return {"id": name, "tone": "danger", "title": title, "when": "5m", "href": None}


@pytest.mark.parametrize(("width", "under"), [(390, True), (1440, False)])
def test_dismiss_all_stands_under_the_count_sentence_on_a_phone(
    page: Page, demo_mode_stack: dict, width: int, under: bool
) -> None:
    rows = [_row(f"inv-done:T{n}", f"True positive: ET TEST {n}") for n in range(3)]
    page.route(re.compile(r"/api/v1/notifications(\?|$)"), lambda route: route.fulfill(json=rows))
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{demo_mode_stack['base_url']}/app/notifications")
    main = page.locator("main")
    button = main.get_by_test_id("notifications-dismiss-window")
    expect(button).to_have_count(1, timeout=_WAIT_MS)
    expect(button).to_be_enabled(timeout=_WAIT_MS)
    sentence = main.get_by_text("The list shows 3 notifications")
    expect(sentence).to_be_visible(timeout=_WAIT_MS)
    words, press = sentence.bounding_box(), button.bounding_box()
    assert words and press
    if under:
        assert press["y"] >= words["y"] + words["height"], (words, press)
        # The left edge of the sentence, and inside the window.
        assert abs(press["x"] - words["x"]) <= 1, (words, press)
        assert press["x"] + press["width"] <= width, press
    else:
        assert press["y"] < words["y"] + words["height"], (words, press)
    assert main.evaluate("e => e.scrollWidth - e.clientWidth") <= 1


@pytest.mark.parametrize("width", [390, 1440])
def test_the_faults_of_the_bell_keep_the_link_under_the_list_in_view(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    threats = [_row(f"inv-done:T{n}", f"True positive: ET TEST {n}") for n in range(12)]
    long = "Continuous Auto-Investigate is paused. The last 5 investigations failed. " * 3
    faults = [_row(f"inv-failed:F{n}", f"{long}{n}") for n in range(5)]

    def answer(route: Route) -> None:
        whole = "limit=200" in route.request.url
        route.fulfill(
            json=[*threats, *faults] if whole else threats,
            headers={} if whole else {"X-Notifications-More": "1"},
        )

    page.route(re.compile(r"/api/v1/notifications(\?|$)"), answer)
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{demo_mode_stack['base_url']}/app/hosts")
    expect(page.get_by_test_id("notif-badge")).to_have_text("!", timeout=_WAIT_MS)
    page.locator("[data-tour='bell']").click()
    box = page.get_by_test_id("bell-faults")
    expect(box.get_by_test_id("bell-title")).to_have_count(3)
    expect(box.get_by_test_id("bell-faults-below")).to_have_text(
        "2 more faults are lower in the list. Select Show more to see them."
    )
    expect(box.get_by_test_id("bell-title").first).to_be_in_viewport()
    expect(page.get_by_role("button", name="View all notifications")).to_be_in_viewport()
    panel = page.get_by_role("dialog", name="Notifications")
    assert panel.evaluate("e => e.scrollWidth - e.clientWidth") <= 1
