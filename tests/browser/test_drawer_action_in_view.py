"""The first action of the investigation drawer is in view (panel 1.6.2, U2).

The drawer drew the whole summary above the action, so the action of a long
summary ended at 1036 px of a window of 1440 by 900. The summary now stands
below it.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# Sample investigations with a long summary and an action that waits.
_RUNS = {
    "the Emotet true positive": "01DEMOPGZVMA2X3SZFE25S10GS",
    "the malware download true positive": "01DEMOP3XD42HDDHRAK52AD0PH",
}


@pytest.mark.parametrize("run", list(_RUNS))
def test_the_first_action_ends_inside_the_window(
    page: Page, demo_mode_stack: dict, run: str
) -> None:
    page.set_viewport_size({"width": 1440, "height": 900})
    base = demo_mode_stack["base_url"]
    open_page(page, f"{base}/app/alerts?range=30d&drawer={_RUNS[run]}")
    button = page.get_by_role("dialog").get_by_test_id("action-card-0").get_by_role("button").first
    expect(button).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_timeout(500)  # the drawer slides in
    box = button.bounding_box()
    assert box is not None
    bottom = box["y"] + box["height"]
    assert bottom <= 900, f"{run}: the action ends at {bottom:.0f} px of a window of 900 px"
