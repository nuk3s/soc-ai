"""The time filter of the Hunts page in a browser (bulk plan, decision 45).

A custom window lives in the address, so a reload keeps it: the filter
still shows the custom window and the list reads it. The two tabs of open
work of the leads state "at any age" on screen. Runs only under
``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_FROM = "2026-11-01T00:00"
_TO = "2026-11-08T12:00"


def test_a_custom_window_on_hunts_survives_a_reload(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 1000})
    hunts_reads: list[str] = []
    page.on(
        "request",
        lambda req: hunts_reads.append(req.url) if "/api/v1/hunts?" in req.url else None,
    )
    page.goto(
        f"{base}/app/hunts?tab=hunts&range=custom&from={_FROM}&to={_TO}",
        wait_until="networkidle",
    )
    expect(page.get_by_test_id("hunts-window")).to_be_visible(timeout=_WAIT_MS)
    page.reload(wait_until="networkidle")
    expect(page.get_by_test_id("hunts-window")).to_be_visible(timeout=_WAIT_MS)
    # The address still holds the window after the reload.
    query = parse_qs(urlparse(page.url).query)
    assert query.get("range") == ["custom"], page.url
    assert query.get("from") == [_FROM], page.url
    assert query.get("to") == [_TO], page.url
    # The list read after the reload sends both bounds.
    assert hunts_reads, "the page read no hunt list"
    last = parse_qs(urlparse(hunts_reads[-1]).query)
    assert "since" in last and "until" in last, hunts_reads[-1]


def test_the_tabs_of_open_work_state_at_any_age(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 1000})
    page.goto(f"{base}/app/hunts", wait_until="networkidle")
    for tab in ("needs_decision", "in_progress"):
        expect(page.get_by_test_id(f"leads-tab-anyage-{tab}")).to_have_text(
            "· at any age", timeout=_WAIT_MS
        )
    # NEGATIVE CONTROL: a tab that reads the window states no "at any age".
    expect(page.get_by_test_id("leads-tab-anyage-closed")).to_have_count(0)
