"""A normal visit to the public demo gets no 403 answer.

The demo ``/me`` said that the anonymous visitor was an admin. The console then
sent each admin read of the Status page, the Settings page and the Hosts page,
and the demo refused each one with 403 ``demo_mode`` (cloud review 1, D2).
Needs you also sent a bulk preview on load, a POST that the demo refuses. A
visit to the main pages made about 14 such answers, and the Status panels
sent them again at each poll.

The visitor now has the analyst role, so the console does not send an admin
read. This check opens each main page of the demo and fails on any answer
with the status 403.

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, Response

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_PAGES = (
    "/app/needs-you",
    "/app/alerts",
    "/app/investigations",
    "/app/hunts",
    "/app/campaigns",
    "/app/hosts",
    "/app/operate",
    "/app/config",
    "/app/notifications",
)


def test_a_visit_to_the_main_pages_of_the_demo_gets_no_403(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    refused: list[str] = []
    current = {"path": ""}

    def note(response: Response) -> None:
        if response.status == 403:
            asked = f"{response.request.method} {response.url.replace(base, '')}"
            refused.append(f"{current['path']}: {asked}")

    page.on("response", note)
    for path in _PAGES:
        current["path"] = path
        open_page(page, f"{base}{path}")
        page.wait_for_timeout(500)
    assert not refused, "\n".join(refused)
