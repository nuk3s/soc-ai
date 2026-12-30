"""A console file that the server refuses: the page does not reload again and again.

A busy server refuses one chunk of the console with 503 or 429. The console shows a state
in the place of the part, and the rest of the page works. A deploy removes the chunk that
an open page names, and one reload repairs that page. Both run on the demo with private
copies and on a console with the demo off.

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.quiet_page import open_page, pass_time, wait_until_quiet
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

SENTENCE = (
    "The console could not load this part. soc-ai does not answer, is busy or has a new version."
)
# A whole screen has the page form, with a heading.
PAGE_HEADING = "This page did not load"
PAGE_SENTENCE = "soc-ai does not answer, is busy or has a new version."
NO_ANSWER = "soc-ai did not answer. Try again in a minute."
BUTTON = "Load the page again"
WATCH_S = 30
SCREEN = re.compile(r"/app/assets/Alerts-[^/]+\.js$")
COPY_BAR = re.compile(r"/app/assets/DemoCopyBar-[^/]+\.js$")
# A browser that gives a page no status of its files.
NO_STATUS = "performance.getEntriesByType = () => []"
OPENERS = ("copies", "off")


class Watch:
    """The page loads and the refused requests of one tab."""

    def __init__(self, page: Page) -> None:
        self.page = page
        self.loads = 0
        self.refused = 0
        page.on("request", self._count)

    def _count(self, request: Any) -> None:
        if request.is_navigation_request() and request.frame == self.page.main_frame:
            self.loads += 1

    def refuse(self, file: re.Pattern[str], status: int, *, times: int | None = None) -> None:
        def answer(route: Route) -> None:
            if times is not None and self.refused >= times:
                route.continue_()
                return
            self.refused += 1
            if status == 200:  # the server gives its page for a file that is gone
                route.fulfill(status=200, content_type="text/html", body="<!doctype html>")
            else:
                route.fulfill(
                    status=status,
                    headers={"Retry-After": "60", "X-Demo-Refusal": "1"},
                    json={"detail": {"reason": "demo_overload"}},
                )

        self.page.route(file, answer)

    def picture(self, name: str) -> None:
        if folder := os.environ.get("CHUNK_PICTURES"):
            self.page.screenshot(path=str(Path(folder) / f"{name}.png"))


@pytest.fixture
def console(request: pytest.FixtureRequest, page: Page) -> Callable[[str], tuple[Watch, str]]:
    """Open a tab on one of the two servers. Gives its counts and the address."""

    def open_tab(server: str) -> tuple[Watch, str]:
        if server == "copies":
            base = str(request.getfixturevalue("demo_copies_stack"))
        else:
            stack = request.getfixturevalue("demo_stack")
            base = stack["base_url"]
            _login(page, base, stack["manifest"])
        # The clock of the tests gives a page no list of its files, and the console reads
        # the status of a refused file there. The page gets its own function back.
        page.add_init_script("window.__files = performance.getEntriesByType.bind(performance)")
        page.clock.install()
        page.add_init_script("performance.getEntriesByType = window.__files")
        return Watch(page), base

    return open_tab


@pytest.mark.parametrize("status", [503, 429])
@pytest.mark.parametrize("server", OPENERS)
def test_a_busy_server_starts_no_reload(
    console: Callable[[str], tuple[Watch, str]], server: str, status: int
) -> None:
    tab, base = console(server)
    page = tab.page
    tab.refuse(SCREEN, status)
    open_page(page, f"{base}/app/alerts")
    pass_time(page, WATCH_S)
    assert (tab.loads, tab.refused) == (1, 1)
    state = page.locator("main").get_by_test_id("page-not-loaded")
    expect(state.get_by_role("heading", name=PAGE_HEADING)).to_be_visible()
    expect(state).to_contain_text(PAGE_SENTENCE)
    expect(page.get_by_role("link", name=re.compile("^Investigations")).first).to_be_visible()
    tab.picture(f"screen-{server}-{status}")

    # The button loads the page. The server has time again, so the screen shows.
    page.unroute(SCREEN)
    state.get_by_role("button", name=BUTTON).click()
    expect(page.locator("main")).to_contain_text("Alerts")
    expect(page.get_by_test_id("page-not-loaded")).to_have_count(0)
    assert tab.loads == 2


@pytest.mark.parametrize("status", [503, 429])
def test_a_refused_banner_leaves_the_page(
    console: Callable[[str], tuple[Watch, str]], status: int
) -> None:
    tab, base = console("copies")
    page = tab.page
    tab.refuse(COPY_BAR, status)
    open_page(page, f"{base}/app/alerts")
    pass_time(page, WATCH_S)
    assert (tab.loads, tab.refused) == (1, 1)
    banner = page.get_by_test_id("demo-banner")
    expect(banner.get_by_test_id("part-not-loaded")).to_contain_text(SENTENCE)
    expect(page.locator("main")).to_contain_text("Alerts")
    expect(page.get_by_test_id("route-error")).to_have_count(0)
    tab.picture(f"banner-{status}")


@pytest.mark.parametrize("server", OPENERS)
def test_a_browser_with_no_status_reloads_once(
    console: Callable[[str], tuple[Watch, str]], server: str
) -> None:
    tab, base = console(server)
    page = tab.page
    page.add_init_script(NO_STATUS)
    tab.refuse(SCREEN, 503)
    open_page(page, f"{base}/app/alerts")
    pass_time(page, WATCH_S)
    assert (tab.loads, tab.refused) == (2, 2)
    expect(page.locator("main").get_by_test_id("page-not-loaded")).to_be_visible()


@pytest.mark.parametrize("gone", [200, 404])
@pytest.mark.parametrize("server", OPENERS)
def test_one_reload_repairs_the_page_after_a_deploy(
    console: Callable[[str], tuple[Watch, str]], server: str, gone: int
) -> None:
    tab, base = console(server)
    page = tab.page
    tab.refuse(SCREEN, gone, times=1)
    page.goto(f"{base}/app/alerts")
    expect(page.locator("main").get_by_role("heading", name="Alerts").first).to_be_visible()
    wait_until_quiet(page)
    pass_time(page, 5)
    assert (tab.loads, tab.refused) == (2, 1)
    expect(page.get_by_test_id("page-not-loaded")).to_have_count(0)
    tab.picture(f"deploy-{server}-{gone}")


@pytest.mark.parametrize("server", OPENERS)
def test_a_press_keeps_the_console_while_soc_ai_is_down(
    console: Callable[[str], tuple[Watch, str]], server: str
) -> None:
    """Panel of 1.6.2, M12: the reload put the error page of the browser over the console."""
    tab, base = console(server)
    page = tab.page
    page.goto(f"{base}/app/investigations")
    menu = page.get_by_role("link", name=re.compile("^Alerts")).first
    expect(menu).to_be_visible()
    loads = tab.loads
    # soc-ai refuses each connection from here.
    page.route("**/*", lambda route: route.abort("connectionrefused"))
    menu.click()
    state = page.locator("main").get_by_test_id("page-not-loaded")
    expect(state.get_by_role("heading", name=PAGE_HEADING)).to_be_visible()
    expect(state).to_contain_text(PAGE_SENTENCE)
    expect(page.get_by_text("soc-ai does not answer", exact=True)).to_be_visible(timeout=30_000)
    state.get_by_role("button", name=BUTTON).click()
    expect(state).to_contain_text(NO_ANSWER)
    expect(menu).to_be_visible()
    assert tab.loads == loads
    tab.picture(f"down-{server}")

    # soc-ai is back: the press loads the page.
    page.unroute("**/*")
    state.get_by_role("button", name=BUTTON).click()
    expect(page.locator("main").get_by_role("heading", name="Alerts").first).to_be_visible()
    assert tab.loads == loads + 1
