"""The item "Copy test report" of the Help menu, in a real browser on the demo.

The press puts the text on the clipboard of the browser, and the item then reads
"Copied". A page on plain HTTP has no clipboard: the console shows the text in a
box. The demo refuses each write, and the item writes nothing.

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

SIZES = ((1440, 900), (390, 844))
SLOW_MS = 30_000


def _press(page: Page, base: str) -> None:
    with page.expect_response("**/api/v1/me", timeout=SLOW_MS):
        page.goto(f"{base}/app/investigation/fileserver-7?range=24h")
    # The 404 of the page is the last error of the report, so the page shows it first.
    expect(page.get_by_text("No such investigation").first).to_be_visible(timeout=SLOW_MS)
    # The menu starts the read of the settings. A press waits 2.5 s for it, and a
    # loaded machine can pass that limit.
    with page.expect_response("**/api/v1/about/changed-settings", timeout=SLOW_MS):
        page.get_by_role("button", name="Help", exact=True).click()
    item = page.get_by_role("menuitem", name="Copy test report")
    box = item.bounding_box()
    width = page.viewport_size["width"]
    assert box and box["x"] >= 0 and box["x"] + box["width"] <= width
    item.click()


def _check(text: str) -> None:
    assert text.startswith("soc-ai test report\nVersion: ")
    assert "\nPage: /investigation/{id}\nQuery keys: range\nInvestigation: not known\n" in text
    assert re.search(r"^Browser: Chrome \d", text, re.M)
    assert re.search(r"^Role: demo$", text, re.M)
    assert re.search(r"^Changed settings: .*\bsoc_ai_demo\b", text, re.M)
    assert re.search(r"^Last error: 404 \w+, GET /api/v1/investigations/\{inv_id\}, ", text, re.M)
    for value in ("fileserver", "127.0.0.1", "24h", "anonymous"):
        assert value not in text


@pytest.mark.parametrize("size", SIZES)
def test_the_press_copies_the_report(
    page: Page, demo_mode_stack: dict, size: tuple[int, int]
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": size[0], "height": size[1]})
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=base)
    writes: list[str] = []
    page.on("request", lambda r: writes.append(r.url) if r.method != "GET" else None)
    _press(page, base)
    expect(page.get_by_role("menuitem", name="Copied")).to_be_visible()
    _check(page.evaluate("navigator.clipboard.readText()"))
    assert not writes


@pytest.mark.parametrize("size", SIZES)
def test_a_browser_with_no_clipboard_shows_the_report(
    page: Page, demo_mode_stack: dict, size: tuple[int, int]
) -> None:
    page.set_viewport_size({"width": size[0], "height": size[1]})
    page.add_init_script(
        "Object.defineProperty(Navigator.prototype, 'clipboard', { get: () => undefined })"
    )
    _press(page, demo_mode_stack["base_url"])
    box = page.get_by_role("textbox", name="Text of the test report")
    expect(box).to_be_visible()
    text = box.input_value()
    _check(text)
    # The whole text is selected, so one key press copies it.
    assert box.evaluate("(b) => b.selectionEnd - b.selectionStart") == len(text)
