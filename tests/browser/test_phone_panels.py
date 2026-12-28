"""The panels and the tables of the console on a phone (final review R53 to R56).

At 390 px the health panel opened past the left edge of the window, and each
value of the Behavior profile broke one character for each line. The Addresses
table and the analytics table lost their last columns under the edge of the
card, and the page scrolled sideways into an empty area.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Locator, Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_WIDTHS = (360, 390, 640, 1024, 1440)


def _inside(page: Page, box: Locator) -> None:
    """The four edges of the box are inside the window."""
    expect(box).to_be_visible(timeout=_WAIT_MS)
    # The panel moves 8 px while it opens.
    page.wait_for_timeout(400)
    b = box.bounding_box()
    size = page.viewport_size
    assert b and size
    assert b["x"] >= 0, b
    assert b["x"] + b["width"] <= size["width"], (b, size)
    assert b["y"] >= 0, b
    assert b["y"] + b["height"] <= size["height"], (b, size)


@pytest.mark.parametrize("width", [360, 390])
def test_the_health_panel_and_the_bell_panel_open_inside_the_window(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 800})
    page.goto(f"{base}/app/hunts", wait_until="networkidle")
    bar = page.get_by_test_id("topbar")
    bar.locator("button[aria-haspopup='dialog'][data-state]").click()
    _inside(page, page.get_by_role("dialog", name="Dependencies"))
    bar.locator("[data-tour='bell']").click()
    bell = page.get_by_role("dialog", name="Notifications")
    _inside(page, bell)
    # The last control of the panel is in reach.
    _inside(page, bell.get_by_role("button", name="View all notifications"))


@pytest.mark.parametrize("width", [640, 1024, 1440])
def test_the_two_panels_keep_their_width_on_a_wide_window(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 800})
    page.goto(f"{base}/app/hunts", wait_until="networkidle")
    bar = page.get_by_test_id("topbar")
    for button, name, wide in (
        ("button[aria-haspopup='dialog'][data-state]", "Dependencies", 360),
        ("[data-tour='bell']", "Notifications", 332),
    ):
        bar.locator(button).click()
        panel = page.get_by_role("dialog", name=name)
        _inside(page, panel)
        box = panel.bounding_box()
        assert box
        assert box["width"] == wide, (name, box)
    # The panel is open on the bell. Its last control is in reach, and the
    # list above it keeps room for more than one row.
    _inside(page, panel.get_by_role("button", name="View all notifications"))
    rows = panel.get_by_test_id("bell-list").bounding_box()
    assert rows
    assert rows["height"] >= 160, rows


def _open_host(page: Page, base: str, name: str = "ws-it-02") -> None:
    """The page of one machine. ws-it-02 has a full profile."""
    rows = page.request.get(f"{base}/api/v1/hosts?limit=200").json()["rows"]
    href = next(r["href"] for r in rows if r["name"] == name)
    page.goto(f"{base}/app{href}", wait_until="networkidle")
    expect(page.get_by_test_id("host-addresses")).to_be_visible(timeout=_WAIT_MS)


@pytest.mark.parametrize("width", _WIDTHS)
def test_each_value_of_the_behavior_profile_has_room(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    _open_host(page, demo_mode_stack["base_url"])
    rows = page.get_by_test_id("behavioural-profile").locator("li")
    assert rows.count() > 0
    for row in rows.all():
        label, value, state = (row.locator("> span").nth(i).bounding_box() for i in range(3))
        assert label
        assert value
        assert state
        if width < 640:
            assert value["width"] > 200, value
            # The label and the state share line 1, and the value is under them.
            assert abs(label["y"] - state["y"]) < 8, (label, state)
            assert value["y"] >= state["y"] + state["height"], (value, state)
        else:
            # The wide row stays one line of three columns.
            assert value["width"] > 150, value
            assert label["x"] + label["width"] <= value["x"], (label, value)
            assert value["x"] + value["width"] <= state["x"], (value, state)


def _no_sideways_scroll(page: Page) -> None:
    over = page.evaluate(
        "() => { const m = document.querySelector('main'); return m.scrollWidth - m.clientWidth; }"
    )
    assert over <= 0, over


def _scroll_to_the_right_end(box: Locator) -> None:
    box.evaluate("e => { e.scrollLeft = e.scrollWidth; }")


def _inside_box(inner: Locator, outer: Locator) -> None:
    i, o = inner.bounding_box(), outer.bounding_box()
    assert i
    assert o
    assert i["x"] >= o["x"] - 1, (i, o)
    assert i["x"] + i["width"] <= o["x"] + o["width"] + 1, (i, o)


@pytest.mark.parametrize("width", _WIDTHS)
def test_the_addresses_table_scrolls_inside_its_panel(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    _open_host(page, demo_mode_stack["base_url"])
    _no_sideways_scroll(page)
    box = page.get_by_test_id("host-addresses-scroll")
    cue = page.get_by_test_id("host-addresses-scroll-cue")
    if width < 640:
        expect(cue).to_contain_text("Scroll it sideways")
    else:
        # NEGATIVE CONTROL: a table that fits states no scroll.
        expect(cue).to_have_count(0)
    _scroll_to_the_right_end(box)
    facts = box.get_by_role("button", name="Show the facts for").first
    _inside_box(facts, box)
    # The facts open whole in the part that is in view.
    facts.click()
    _inside_box(box.locator("[data-testid^='address-facts-']").first, box)
    _no_sideways_scroll(page)


@pytest.mark.parametrize("host", ["ws-it-02", "hv01.demo.example.com"])
@pytest.mark.parametrize("width", [360, 375, 390, 640, 1024, 1440])
def test_the_text_of_the_address_facts_stays_inside_the_panel(
    page: Page, demo_mode_stack: dict, width: int, host: str
) -> None:
    """The box of the facts fitted at 360 px, and the text in it ran past the edge."""
    page.set_viewport_size({"width": width, "height": 844})
    _open_host(page, demo_mode_stack["base_url"], host)
    box = page.get_by_test_id("host-addresses-scroll")
    _scroll_to_the_right_end(box)
    box.get_by_role("button", name="Show the facts for").first.click()
    facts = box.locator("[data-testid^='address-facts-']").first
    expect(facts.locator("dd").first).to_be_visible(timeout=_WAIT_MS)
    # One rectangle for each line of each text, as the browser draws it.
    lines = facts.evaluate(
        """(el) => {
          const out = [];
          const walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
          while (walk.nextNode()) {
            const range = document.createRange();
            range.selectNodeContents(walk.currentNode);
            for (const r of range.getClientRects())
              out.push({ text: walk.currentNode.data, left: r.left, right: r.right });
          }
          return out;
        }"""
    )
    outer = box.bounding_box()
    assert outer
    assert len(lines) > 4, lines
    cut = [
        line
        for line in lines
        if line["left"] < outer["x"] - 1 or line["right"] > outer["x"] + outer["width"] + 1
    ]
    assert not cut, (cut, outer)
    # From 640 px the label and the value stay side by side.
    label = facts.locator("dt").first.bounding_box()
    value = facts.locator("dd").first.bounding_box()
    assert label
    assert value
    if width >= 640:
        assert label["x"] + label["width"] <= value["x"], (label, value)


@pytest.mark.parametrize("width", _WIDTHS)
def test_the_analytics_table_scrolls_inside_its_panel(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{demo_mode_stack['base_url']}/app/hunts?tab=analytics", wait_until="networkidle")
    box = page.get_by_test_id("analytics-table-scroll")
    expect(box).to_be_visible(timeout=_WAIT_MS)
    _no_sideways_scroll(page)
    cue = page.get_by_test_id("analytics-table-scroll-cue")
    if width < 1440:
        expect(cue).to_contain_text("Scroll it sideways")
    else:
        # NEGATIVE CONTROL: a table that fits states no scroll.
        expect(cue).to_have_count(0)
    _scroll_to_the_right_end(box)
    # The name of each control states its row (M16): "Approve: <title>".
    for name in ("Approve: ", "Reject: "):
        _inside_box(box.get_by_role("button", name=name).first, box)


@pytest.mark.parametrize("width", _WIDTHS)
def test_the_text_of_a_hit_group_keeps_its_width_beside_the_buttons(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{demo_mode_stack['base_url']}/app/hunts?tab=analytics", wait_until="networkidle")
    buttons = page.get_by_role("button", name="Approve analytic")
    expect(buttons.first).to_be_visible(timeout=_WAIT_MS)
    for button in buttons.all():
        actions = button.locator("xpath=..")
        text = actions.locator("xpath=preceding-sibling::div[1]").bounding_box()
        row = actions.bounding_box()
        assert text
        assert row
        assert text["width"] >= 250, (text, row)
        if width < 640:
            assert row["y"] >= text["y"] + text["height"], (text, row)
        elif width >= 1024:
            # With room, the buttons stay beside the text.
            assert row["x"] >= text["x"] + text["width"], (text, row)
