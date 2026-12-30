"""The "View" menu of the Alerts toolbar, for the browser tests (P-14)."""

from __future__ import annotations

from playwright.sync_api import Locator, Page, expect


def view_menu(page: Page) -> Locator:
    """The open View menu. It holds the density, the sort and Save view."""
    trigger = page.get_by_test_id("view-menu-trigger")
    if trigger.get_attribute("aria-expanded") != "true":
        trigger.click()
    menu = page.get_by_test_id("view-menu")
    expect(menu).to_be_visible()
    return menu


def set_density(page: Page, name: str) -> None:
    """Press "Compact density" or "Comfortable density", and close the menu."""
    button = view_menu(page).get_by_role("button", name=name)
    button.click()
    expect(button).to_have_attribute("aria-pressed", "true")
    page.keyboard.press("Escape")
    expect(page.get_by_test_id("view-menu")).to_have_count(0)
