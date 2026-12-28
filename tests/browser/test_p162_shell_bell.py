"""The top bar, the rail and the Notifications page, as the browser draws them.

Dogfood 2026-12-25. WK-25: the path of a machine with a long name read "Hosts / machine" on
a phone. SS-37: the system mark of the rail read as a work count. SS-05: a box with the
counts of Needs you stood over the list of Notifications. obs-5: a press of the keyboard
left the focus on the body.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Any
from urllib.parse import quote

import pytest
from playwright.sync_api import Page, Route, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_NAME = "prn-01.corp.example.com"
_UP = {"ok": True, "detail": "ok"}


def _get(url: str) -> Any:
    with urllib.request.urlopen(url, timeout=30) as answer:
        return json.load(answer)


def _rename(page: Page, base: str) -> str:
    """Give one machine of the demo a long name. Returns the path of its page."""
    row = next(r for r in _get(f"{base}/api/v1/hosts")["rows"] if ":" in r["key"])

    def answer(route: Route) -> None:
        text = route.fetch().text()
        route.fulfill(body=text.replace(row["name"], _NAME), content_type="application/json")

    page.route(re.compile(r"/api/v1/hosts/"), answer)
    return f"/hosts/{quote(row['key'], safe='')}"


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_the_path_of_a_machine_holds_its_name_or_no_second_part(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{base}/app{_rename(page, base)}", wait_until="networkidle")
    expect(page.locator("main h1").first).to_contain_text(_NAME, timeout=_WAIT_MS)
    path = page.get_by_test_id("topbar-breadcrumb")
    if width == 1440:
        expect(path).to_have_text(f"Hosts/{_NAME}")
        return
    expect(path).to_have_text("Hosts", timeout=_WAIT_MS)
    expect(page.get_by_test_id("topbar-crumb")).to_have_attribute("title", _NAME)
    over = page.get_by_test_id("topbar").evaluate("e => e.scrollWidth - e.clientWidth")
    assert over <= 1


def test_the_system_mark_of_the_rail_is_no_number_and_keeps_the_wrench_in_view(
    page: Page, demo_mode_stack: dict
) -> None:
    down = {"ok": False, "state": "down", "detail": "ConnectError"}
    page.route(
        "**/api/v1/health",
        lambda route: route.fulfill(json={"es": down, "llm": _UP, "so": _UP, "pcap": None}),
    )
    page.add_init_script("localStorage.setItem('soc-ai:navCollapsed', '1')")
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{demo_mode_stack['base_url']}/app/alerts", wait_until="networkidle")
    mark = page.get_by_test_id("sidebar-system-warnings")
    expect(mark).to_have_text("!", timeout=_WAIT_MS)
    link = page.get_by_role("link", name=re.compile(r"^Status, \d+ system warnings?$"))
    expect(link).to_be_visible()
    chip, icon = mark.bounding_box(), link.locator("svg").first.bounding_box()
    rail = page.get_by_test_id("sidebar").bounding_box()
    assert chip and icon and rail
    # The chip starts right of the centre of the wrench and ends inside the rail.
    assert chip["x"] >= icon["x"] + icon["width"] / 2, (chip, icon)
    assert chip["x"] + chip["width"] <= rail["x"] + rail["width"], (chip, rail)


def test_the_list_of_notifications_starts_in_the_upper_half(
    page: Page, demo_mode_stack: dict
) -> None:
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{demo_mode_stack['base_url']}/app/notifications?range=30d")
    first = page.get_by_test_id("notification-row").first
    expect(first).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("needs-you-block")).to_have_count(0)
    box = first.bounding_box()
    assert box
    assert box["y"] <= 450, box


@pytest.mark.parametrize("place", ["page", "bell"])
def test_the_focus_stays_near_a_press_of_the_keyboard(
    page: Page, demo_mode_stack: dict, place: str
) -> None:
    # The demo writes nothing, so the test answers for the server.
    page.route(
        "**/api/v1/hunts/shadow-hits/read-all", lambda route: route.fulfill(json={"read": 1})
    )
    base = demo_mode_stack["base_url"]
    page.goto(f"{base}/app/{'notifications' if place == 'page' else 'hosts'}")
    if place == "bell":
        page.locator("[data-tour='bell']").click()
    button = page.get_by_test_id("notifications-mark-hits-read")
    expect(button).to_be_enabled(timeout=_WAIT_MS)
    button.focus()
    page.keyboard.press("Enter")
    want = "main" if place == "page" else "[role='dialog'][aria-label='Notifications']"
    expect(page.locator(want)).to_be_focused(timeout=_WAIT_MS)


@pytest.mark.parametrize("width", [360, 1440])
def test_the_bell_marks_a_fault_that_its_first_rows_leave_out(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    def row(name: str, title: str) -> dict[str, Any]:
        return {"id": name, "tone": "danger", "title": title, "when": "5m", "href": None}

    threats = [row(f"inv-done:T{n}", f"True positive: ET TEST {n}") for n in range(12)]
    failed = row("inv-failed:B", "Triage failed, no verdict: ET TEST B")

    def answer(route: Route) -> None:
        # The whole window holds the fault, and the server cut that answer too.
        rows = [*threats, failed] if "limit=200" in route.request.url else threats
        route.fulfill(json=rows, headers={"X-Notifications-More": "1"})

    page.route(re.compile(r"/api/v1/notifications(\?|$)"), answer)
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{demo_mode_stack['base_url']}/app/hosts")
    expect(page.get_by_test_id("notif-badge")).to_have_text("!", timeout=_WAIT_MS)
    bell = page.locator("[data-tour='bell']")
    expect(bell).to_have_attribute("aria-label", re.compile(r"\b1 or more faults"))
    bell.click()
    line = page.get_by_test_id("bell-faults-below")
    expect(line).to_have_text("1 fault is lower in the list. Select Show more to load it.")
    expect(page.get_by_test_id("notif-summary")).to_have_text("12 loaded of 13+ notifications")
    panel = page.get_by_role("dialog", name="Notifications")
    assert panel.evaluate("e => e.scrollWidth - e.clientWidth") <= 1


@pytest.mark.parametrize("width", [360, 1440])
def test_a_list_that_the_server_cut_offers_no_empty_press(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    rows = [
        {"id": f"inv-done:T{n}", "tone": "danger", "title": f"ET TEST {n}", "when": "5m"}
        for n in range(3)
    ]
    # The same 3 rows with each limit, as after a press on 200 of 260.
    page.route(
        re.compile(r"/api/v1/notifications(\?|$)"),
        lambda route: route.fulfill(json=rows, headers={"X-Notifications-More": "1"}),
    )
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{demo_mode_stack['base_url']}/app/notifications?range=30d")
    main = page.locator("main")
    expect(main).to_contain_text(
        "3 loaded of 3+ notifications: 3 completed investigations. More notifications can exist, "
        "but the page cannot load them.",
        timeout=_WAIT_MS,
    )
    expect(main).not_to_contain_text("200 notifications at most")
    expect(page.get_by_role("button", name="Show more")).to_have_count(0)
    assert main.evaluate("e => e.scrollWidth - e.clientWidth") <= 1
