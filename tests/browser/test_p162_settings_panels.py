"""The section list and the setup checks of Settings (lane settings-panels).

At /config#users the active entry of the section list was at 1150 px in a
window of 900 px, and the end of the list was below the window. A long command
of a setup check broke in the middle of a path.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.stack_servers import stack_port
from tests.browser.test_bulk_needs_you import _login, seeded_stack

pytestmark = pytest.mark.browser

ES_PORT = stack_port("SMOKE_SETTINGS_PANELS_ES_PORT", 19463)
APP_PORT = stack_port("SMOKE_SETTINGS_PANELS_APP_PORT", 8963)

_WAIT_MS = 20000
_COMMAND = (
    "mkdir -p /var/lib/soc-ai-test/store/backups && cd /var/lib/soc-ai-test/store/backups && "
    "soc-ai backup --keep 14 --output /var/lib/soc-ai-test/store/backups/nightly.tar.gz"
)


@pytest.fixture(scope="module")
def stack() -> Iterator[dict[str, Any]]:
    with seeded_stack([], es_port=ES_PORT, app_port=APP_PORT) as running:
        yield running


def _open(page: Page, stack: dict[str, Any], section: str, width: int = 1440) -> Locator:
    page.set_viewport_size({"width": width, "height": 900})
    _login(page, stack["base_url"], stack["manifest"])
    page.goto(f"{stack['base_url']}/app/config#{section}")
    panel = page.locator(f"#{section}")
    expect(panel).to_be_visible(timeout=_WAIT_MS)
    # The list is complete when the groups of the server are in it.
    if width >= 1024:
        expect(_nav(page).get_by_role("link", name="Triage automation")).to_have_count(1)
    page.evaluate("() => document.fonts.ready.then(() => null)")
    return panel


def _nav(page: Page) -> Locator:
    return page.locator("[data-tour='settings-sections']")


def _assert_active_in_view(page: Page, name: str) -> None:
    active = _nav(page).locator("[aria-current]")
    expect(active).to_have_text(name)
    box = active.bounding_box()
    nav = _nav(page).bounding_box()
    assert box
    assert nav
    assert nav["y"] + nav["height"] <= 900, nav
    assert box["y"] >= nav["y"], (box, nav)
    assert box["y"] + box["height"] <= nav["y"] + nav["height"], (box, nav)


@pytest.mark.parametrize(
    ("section", "name"),
    [("users", "Users"), ("danger-zone", "Connections"), ("agent", "Agent")],
)
def test_the_active_section_is_in_view(
    page: Page, stack: dict[str, Any], section: str, name: str
) -> None:
    _open(page, stack, section)
    _assert_active_in_view(page, name)
    # The page itself did not move.
    assert page.evaluate("() => document.querySelector('main').scrollTop") == 0


def test_the_list_follows_a_change_of_the_address(page: Page, stack: dict[str, Any]) -> None:
    _open(page, stack, "agent")
    for section, name in (("danger-zone", "Connections"), ("agent", "Agent")):
        page.evaluate("(id) => { window.location.hash = id; }", section)
        expect(page.locator(f"#{section}")).to_be_visible(timeout=_WAIT_MS)
        _assert_active_in_view(page, name)


def test_a_link_from_a_scrolled_section_shows_the_active_entry(
    page: Page, stack: dict[str, Any]
) -> None:
    """The page kept the scroll of the section before, and the list moved under the top bar."""
    _open(page, stack, "diagnostics")
    link = page.get_by_test_id("doctor-fix-panel").first
    expect(link).to_be_visible(timeout=_WAIT_MS)
    main = page.locator("main")
    main.evaluate("(e) => e.scrollTo(0, 300)")
    assert main.evaluate("(e) => e.scrollTop") == 300
    # A press of the test driver can scroll the page first.
    link.evaluate("(e) => e.click()")
    expect(_nav(page).locator("[aria-current]")).not_to_have_text("Diagnostics")
    expect(main).to_have_js_property("scrollTop", 0)
    active = _nav(page).locator("[aria-current]").inner_text()
    _assert_active_in_view(page, active)
    # Control: Back puts the reader at the place of the section before.
    page.go_back()
    expect(_nav(page).locator("[aria-current]")).to_have_text("Diagnostics")
    expect(main).to_have_js_property("scrollTop", 300, timeout=_WAIT_MS)


@pytest.mark.parametrize("width", [360, 390, 1024, 1440])
def test_a_long_command_scrolls_on_one_line(page: Page, stack: dict[str, Any], width: int) -> None:
    def checks(route: Route) -> None:
        row = {"detail": "no backup archive.", "hint": f"Run `{_COMMAND}` each night."}
        rows = [
            {"name": "backups", "status": "WARN", **row},
            {"name": "index", "status": "FAIL", "detail": "no index matches.", "hint": ""},
        ]
        body = {"checked_at": "2026-12-25T10:00:00+00:00", "rows": rows}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(body))

    page.route("**/api/v1/health/preflight/detail", checks)
    panel = _open(page, stack, "diagnostics", width)
    command = panel.get_by_test_id("doctor-fix-command")
    expect(command).to_have_text(_COMMAND, timeout=_WAIT_MS)
    fit = command.evaluate(
        "(e) => { const r = document.createRange(); r.selectNodeContents(e);"
        " return {lines: new Set([...r.getClientRects()].map((b) => Math.round(b.top))).size,"
        " has: e.clientWidth, needs: e.scrollWidth, right: e.getBoundingClientRect().right,"
        " edge: e.closest('li').getBoundingClientRect().right}; }"
    )
    assert fit["lines"] == 1, fit
    assert fit["right"] <= fit["edge"], fit
    if width < 1024:
        assert fit["needs"] > fit["has"], fit
    # Each state word stands on one line inside its chip.
    for chip in panel.get_by_test_id("doctor-status").all():
        size = chip.evaluate(
            "(e) => { const c = e.closest('[data-tone]').getBoundingClientRect();"
            " const w = e.getBoundingClientRect();"
            " return {word: w.right, chip: c.right, height: c.height}; }"
        )
        assert size["word"] <= size["chip"], size
        assert size["height"] <= 24, size


def test_an_address_of_a_card_in_a_section_shows_the_active_entry(
    page: Page, stack: dict[str, Any]
) -> None:
    """The list scrolled up to its active entry, and the jump to the card then moved the page.

    The entry was at the first line of the list, so it went under the top bar.
    """
    _open(page, stack, "diagnostics")
    nav = _nav(page)
    before = nav.evaluate("(e) => e.scrollTop")
    page.evaluate("() => { window.location.hash = 'rag-reembed'; }")
    expect(nav.locator("[aria-current]")).to_have_text("Retrieval (RAG)")
    expect(page.locator("#rag-reembed")).to_be_visible(timeout=_WAIT_MS)
    main = page.locator("main")
    # Control: the list scrolled up, and the page went to the card.
    expect(main).not_to_have_js_property("scrollTop", 0, timeout=_WAIT_MS)
    page.wait_for_timeout(500)
    assert nav.evaluate("(e) => e.scrollTop") < before
    _assert_active_in_view(page, "Retrieval (RAG)")
    edge = main.bounding_box()
    active = nav.locator("[aria-current]").bounding_box()
    assert edge
    assert active
    assert active["y"] >= edge["y"], (active, edge)
    # No other element covers the entry.
    assert nav.locator("[aria-current]").evaluate(
        "(e) => { const b = e.getBoundingClientRect();"
        " return e.contains(document.elementFromPoint(b.x + b.width / 2, b.y + 2)); }"
    )
