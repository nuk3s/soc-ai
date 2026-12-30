"""The health pill leaves "connected" when soc-ai holds a read.

The pill said "connected" for up to 105 s while soc-ai took each call and gave no answer
(panel of 1.6.2, M12).

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 30_000


def test_the_pill_leaves_connected_when_soc_ai_holds_the_read(
    page: Page, demo_mode_stack: dict[str, Any]
) -> None:
    up = {"ok": True, "state": "ok", "detail": "ok"}
    held: list[Route] = []
    hold = False

    def health(route: Route) -> None:
        if hold:
            held.append(route)
        else:
            route.fulfill(json={"es": up, "llm": up, "so": up, "pcap": None})

    page.route("**/api/v1/health", health)
    open_page(page, f"{demo_mode_stack['base_url']}/app/hosts")
    pill = page.get_by_title(re.compile("^Dependencies"))
    expect(pill).to_contain_text("connected", timeout=_WAIT_MS)
    hold = True
    expect(pill).to_contain_text("checking", timeout=20_000)
    assert held, "no read was held"
    page.unroute_all(behavior="ignoreErrors")
