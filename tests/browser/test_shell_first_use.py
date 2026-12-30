"""The parts of the shell that load on first use (review 1, C4).

The command palette, the Ask soc-ai panel and the glossary load their code on
the first open, so the entry chunk stays under its budget. Each one must open
from its key or its button on the first press.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000


def test_the_palette_opens_on_the_first_key(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1280, "height": 900})
    open_page(page, f"{base}/app/alerts")
    page.keyboard.press("Control+k")
    palette = page.get_by_role("dialog", name="Command palette")
    expect(palette).to_be_visible(timeout=_WAIT_MS)
    expect(palette.get_by_role("combobox")).to_be_focused()
    page.keyboard.press("Escape")
    expect(palette).to_have_count(0)
    # The "/" key opens it too, after the code is in.
    page.locator("main").click(position={"x": 5, "y": 5})
    page.keyboard.press("/")
    expect(palette).to_be_visible(timeout=_WAIT_MS)


def test_the_ask_panel_and_the_glossary_open_on_the_first_press(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1280, "height": 900})
    open_page(page, f"{base}/app/needs-you")
    bar = page.get_by_test_id("topbar")
    bar.locator("[data-tour='ask']").click()
    expect(page.locator("[data-ask-panel]")).to_be_visible(timeout=_WAIT_MS)
    # The open panel lies over the right end of the top bar at 1280 px, so
    # Escape closes it.
    page.keyboard.press("Escape")
    expect(page.locator("[data-ask-panel]")).to_have_count(0)
    bar.get_by_role("button", name="Help").click()
    page.get_by_role("menuitem", name="Glossary").click()
    glossary = page.get_by_role("dialog", name="Glossary")
    expect(glossary).to_be_visible(timeout=_WAIT_MS)
    expect(glossary.get_by_text("Shadow hit", exact=True)).to_be_visible()
    page.keyboard.press("Escape")
    expect(glossary).to_have_count(0)
