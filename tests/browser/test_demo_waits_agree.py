"""Needs you, the investigation page and the Alerts list state one wait in the demo.

Needs you listed the Emotet and web shell investigations with "Escalate to
case" as the step that waits. Their pages read "Nothing waits on you." and
folded the Escalate behind "Show the locked action", because the read-only
demo blocks each write (outside review 1, finding F2). The Alerts list showed
the triage state "Done" on the Emotet group in the same demo.

For each investigation that waits in Needs you on a recommended action, this
check opens the page. The page must state a wait, show the write of the step
as a disabled button with the reason of the block, and fold nothing away. The
Alerts row of the same rule must not read "Done".

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Any

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000


def _get(base: str, path: str) -> Any:
    with urllib.request.urlopen(f"{base}{path}", timeout=15) as resp:
        return json.loads(resp.read() or b"null")


def _waiting_on_an_action(base: str) -> list[dict[str, Any]]:
    """The investigation items of Needs you whose step is a recommended action."""
    items = _get(base, "/api/v1/needs-you/items?limit=200")["items"]
    return [
        i
        for i in items
        if i.get("type") == "investigation" and i.get("actions") and i.get("action")
    ]


def test_the_page_states_the_wait_that_needs_you_lists(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    items = _waiting_on_an_action(base)
    # The story holds the Emotet and the web shell investigations at least.
    titles = " ".join(i["title"] for i in items)
    assert "Emotet" in titles and "Webshell" in titles, titles
    for item in items:
        open_page(page, f"{base}/app{item['href']}")
        head = page.get_by_test_id("actions-head")
        expect(head).to_be_visible(timeout=_WAIT_MS)
        assert head.inner_text() != "Nothing waits on you.", item["id"]
        assert page.get_by_test_id("locked-actions-fold").count() == 0, item["id"]
        block = page.get_by_test_id("recommended-actions")
        write = block.get_by_role("button", name=item["action"]["label"], exact=True)
        expect(write.first).to_be_visible(timeout=_WAIT_MS)
        if item["action"]["label"] == "Escalate to case":
            # The Escalate of the demo takes the press and shows a recorded
            # result, as the row of Needs you does (final review F12).
            expect(write.first).to_be_enabled()
            continue
        # Each other write of the row step shows, off, with the reason of the block.
        expect(write.first).to_be_disabled()
        expect(block.get_by_test_id("action-blocked").first).to_be_visible()


def test_the_alerts_list_reads_no_done_over_a_wait(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    rules = {i["title"] for i in _waiting_on_an_action(base)}
    open_page(page, f"{base}/app/alerts?range=30d")
    rows = page.locator("[data-testid^=alert-row-]")
    expect(rows.first).to_be_visible(timeout=_WAIT_MS)
    seen: dict[str, list[str]] = {}
    for rule in rules:
        named = rows.filter(
            has=page.get_by_test_id("alert-name").filter(
                has_text=re.compile(f"^{re.escape(rule)}$")
            )
        )
        for n in range(named.count()):
            states = named.nth(n).locator("[data-triage-state]")
            seen.setdefault(rule, []).extend(
                states.nth(k).get_attribute("data-triage-state") or ""
                for k in range(states.count())
            )
    # Negative control: the check found the Emotet row.
    assert any("Emotet" in r for r in seen), seen
    assert not {r: s for r, s in seen.items() if "done" in s}, seen
