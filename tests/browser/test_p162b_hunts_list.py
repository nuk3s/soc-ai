"""The status of a hunt on a phone (visual dogfood of 1.6.2, second pass).

The place of a cell and the edge of its panel need a layout. The tests answer
the hunt route themselves.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, expect

from tests.browser.test_bulk_needs_you import _login
from tests.browser.test_p162_hunts_list import _hunt

pytestmark = pytest.mark.browser

_WAIT_MS = 20000


def _box(locator: Locator) -> dict[str, float]:
    box = locator.bounding_box()
    assert box is not None
    return dict(box)


@pytest.fixture
def hunts(page: Page, bar_stack: dict[str, Any]) -> None:
    """The Hunts tab with one hunt for each shape of the status cell."""
    base = str(bar_stack["base_url"])
    rows = [
        _hunt("not_confirmed", "Did not confirm a threat · 1 finding needs more info"),
        {**_hunt("no_answer", "No answer"), "degraded": True},
        {**_hunt("threats_confirmed", "1 confirmed, 0 need more info, of 1 threat finding")},
        {
            **_hunt("threats_confirmed", "2 confirmed, 1 needs more info, of 3 threat findings"),
            "objective": "Does any host send data to a rare external address? "
            "Read the last seven days of connections and name each host.",
        },
    ]
    for number, row in enumerate(rows):
        row["id"] = f"H-P162B-{number}"
    page.route(
        "**/api/v1/hunts?**",
        lambda route: route.fulfill(content_type="application/json", body=json.dumps(rows)),
    )
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, base, bar_stack["manifest"])
    page.goto(f"{base}/app/hunts?tab=hunts", wait_until="domcontentloaded")
    expect(page.get_by_test_id("hunt-row")).to_have_count(4, timeout=_WAIT_MS)


@pytest.mark.parametrize("width", [360, 390, 700, 768, 1100, 1440])
def test_the_status_of_a_hunt_is_in_view(page: Page, hunts: None, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    narrow = width < 768
    head = page.get_by_test_id("hunts-table-head").get_by_text("Status", exact=True)
    # The state after the resize: the head follows the width.
    expect(head).to_have_count(0 if narrow else 1, timeout=_WAIT_MS)
    # The status shows one time in a row.
    status = page.get_by_test_id("hunt-status")
    expect(status).to_have_count(4)
    edge = _box(page.get_by_test_id("hunts-list-scroll"))
    for row in page.get_by_test_id("hunt-row").all():
        cell, link = (
            _box(row.get_by_test_id("hunt-status")),
            row.get_by_test_id("hunt-row-objective"),
        )
        name = _box(link)
        if narrow:
            assert cell["y"] >= name["y"] + name["height"], (cell, name)
            assert cell["x"] + cell["width"] <= edge["x"] + edge["width"], (cell, edge)
        else:
            # NEGATIVE CONTROL: with room, the status stands in its own column.
            assert cell["x"] > name["x"] + name["width"], (cell, name)
