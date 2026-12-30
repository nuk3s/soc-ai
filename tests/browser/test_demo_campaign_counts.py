"""The Campaigns list of the demo states its alert counts at the first visit.

Each row said "The alert count is not known." until a visitor opened the page
of its campaign, because the refresh loop read no grid in the demo. The demo
has its bundled mock grid, and the loop now reads the counts once at startup.

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser


def test_no_row_of_the_campaigns_list_has_an_unknown_alert_count(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    unknown = page.get_by_text("The alert count is not known.")
    # The first wake of the loop comes two seconds after the start of the app.
    for _ in range(10):
        open_page(page, f"{base}/app/campaigns")
        expect(page.get_by_text("ws-ops-01 against app01").first).to_be_visible()
        if unknown.count() == 0:
            break
        page.wait_for_timeout(1000)
    expect(unknown).to_have_count(0)
    expect(page.get_by_text("4 alerts").first).to_be_visible()
