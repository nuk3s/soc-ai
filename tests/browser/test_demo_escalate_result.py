"""The Escalate of a Needs you row shows a recorded result in the public demo.

Outside review 2, G2: the demo never showed its main action at work. The
Escalate to case of each row was off, with the demo note as its hover. The row
now offers the press. The confirm opens, and its press shows a recorded result
that says that the demo changes no record. The demo server refuses each write,
and the press sends none.

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, Request

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000


def test_the_escalate_of_a_demo_row_shows_a_recorded_result(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    writes: list[str] = []

    def note(request: Request) -> None:
        if request.method != "GET" and "/api/v1/" in request.url:
            writes.append(f"{request.method} {request.url.replace(base, '')}")

    open_page(page, f"{base}/app/needs-you?range=30d")
    page.on("request", note)
    button = page.get_by_role("button", name="Escalate to case").first
    button.wait_for(timeout=_WAIT_MS)
    assert button.is_enabled()
    button.click()
    page.get_by_role("button", name="Open the case").first.click()
    result = page.get_by_test_id("waiting-action-demo-result").first
    result.wait_for(timeout=_WAIT_MS)
    assert "The demo changes no record." in result.inner_text()
    assert writes == []
