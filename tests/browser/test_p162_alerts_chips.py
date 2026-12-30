"""The chip and the box of the same two machines on the Alerts list.

Visual dogfood of 1.6.2. AL-10: the box of a row at the foot of the window
opened under the window edge. WK-14: the chip was 208 to 215 px wide in a
cell of 160 px, and it did not wrap. WK-35: the chip was 18 px high on a
phone. The test adds siblings to each row of the real list response, so the
browser lays out a chip with the longest text on each row.

Runs only under ``-m browser``. See ``conftest.py`` for the stack fixture.
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.quiet_page import open_page, reload_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_MARGIN = 8
_LIST = re.compile(r".*/api/v1/alerts\?.*")

_SIBLINGS = [
    {
        "name": f"ET TEST sibling rule {i:02d} with a long name that wraps",
        "kind": "suricata",
        "verdict": "true_positive" if i < 2 else "untriaged",
        "conf": 0.8 if i < 2 else None,
        "invId": None,
        "signals": ["hosts"],
    }
    for i in range(9)
]


def _with_siblings(route: Route) -> None:
    """The real list response, with an opposite verdict beside each row."""
    response = route.fetch()
    body = response.json()
    for group in body.get("groups") or []:
        group.update(
            verdict="false_positive",
            windowVerdict="false_positive",
            fallback=False,
            siblings=_SIBLINGS,
            siblingCount=len(_SIBLINGS),
            siblingsPartial=True,
        )
    route.fulfill(response=response, json=body)


def _open_alerts(page: Page, stack: dict, width: int, height: int) -> Locator:
    base: str = stack["base_url"]
    manifest: dict = stack["manifest"]
    page.set_viewport_size({"width": width, "height": height})
    open_page(page, f"{base}/app/login")
    page.fill("#username", manifest["admin_user"])
    page.fill("#password", manifest["admin_password"])
    page.click('button:has-text("Sign in")')
    page.wait_for_url(re.compile(r"/app/(needs-you|alerts)"), timeout=20000)
    page.route(_LIST, _with_siblings)
    open_page(page, f"{base}/app/alerts")
    chips = page.get_by_test_id("same-flow-chip")
    expect(chips.first).to_be_visible(timeout=_WAIT_MS)
    assert chips.count() >= 3
    return chips


def _box(target: Locator) -> dict:
    """The box of an element in the window, after its animations end."""
    return target.evaluate(
        """async (el) => {
            await Promise.all(el.getAnimations().map((a) => a.finished));
            const r = el.getBoundingClientRect();
            return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, height: r.height };
        }"""
    )


def _assert_in_window(page: Page) -> dict:
    view = page.evaluate(
        """() => {
            const el = document.documentElement;
            return { w: el.clientWidth, h: el.clientHeight };
        }"""
    )
    popover = page.get_by_test_id("same-flow-popover")
    expect(popover).to_be_visible(timeout=_WAIT_MS)
    box = _box(popover)
    note = _box(page.get_by_test_id("same-flow-note"))
    assert box["left"] >= _MARGIN - 1 and box["right"] <= view["w"] - _MARGIN + 1, box
    assert box["top"] >= _MARGIN - 1 and box["bottom"] <= view["h"] - _MARGIN + 1, box
    assert note["top"] >= box["top"] and note["bottom"] <= box["bottom"], (box, note)
    # The eye sees what the numbers say: no part of the page covers the note.
    assert page.get_by_test_id("same-flow-note").evaluate(
        """(el) => {
            const r = el.getBoundingClientRect();
            const hit = document.elementFromPoint(r.left + 20, r.bottom - 4);
            return el.contains(hit);
        }"""
    )
    return box


@pytest.mark.parametrize(("width", "height"), [(1440, 900), (390, 844)])
@pytest.mark.parametrize("edge", ["first", "foot", "last"])
def test_the_whole_box_is_in_the_window(
    page: Page, demo_stack: dict, width: int, height: int, edge: str
) -> None:
    chips = _open_alerts(page, demo_stack, width, height)
    chip = chips.first if edge == "first" else chips.last
    if edge == "foot":
        # The chip touches the lower edge of the window.
        chip = chips.nth(chips.count() // 2)
        chip.evaluate("(el) => el.scrollIntoView({ block: 'end' })")
    else:
        chip.scroll_into_view_if_needed()
    chip.evaluate("(el) => el.click()")
    box = _assert_in_window(page)
    # The box covers its chip only when neither side has the room.
    at = _box(chip)
    room_below = height - at["bottom"] >= box["height"] + 16
    room_above = at["top"] >= box["height"] + 16
    if room_below:
        assert box["top"] >= at["bottom"], (at, box)
    elif room_above:
        assert box["bottom"] <= at["top"], (at, box)


def test_the_box_follows_its_chip_on_a_scroll(page: Page, demo_stack: dict) -> None:
    chips = _open_alerts(page, demo_stack, 1440, 900)
    chips.first.evaluate("(el) => el.click()")
    before = _assert_in_window(page)
    page.locator("main").evaluate("(el) => el.scrollBy(0, 60)")
    moved = page.locator("main").evaluate("(el) => el.scrollTop")
    assert moved > 0
    page.wait_for_function(
        "(top) => Math.abs(document.querySelector('[data-testid=same-flow-popover]')"
        ".getBoundingClientRect().top - top) > 1",
        arg=before["top"],
        timeout=_WAIT_MS,
    )
    _assert_in_window(page)


@pytest.mark.parametrize("width", [360, 390, 768, 1440])
def test_the_chip_stays_in_its_cell(page: Page, demo_stack: dict, width: int) -> None:
    chips = _open_alerts(page, demo_stack, width, 844)
    expect(chips.first).to_have_text(
        "At least 2 true positives are between the same two machines at about the same time."
    )
    for i in range(chips.count()):
        chip = _box(chips.nth(i))
        cell = _box(chips.nth(i).locator("xpath=ancestor::*[@data-testid='group-who']"))
        assert chip["right"] <= cell["right"] + 1, (i, chip, cell)
        # A finger needs 28 px on a phone (WK-35).
        if width < 640:
            assert chip["height"] >= 28, (i, chip)


def test_a_neutral_chip_is_28_px_high_on_a_phone_only(page: Page, demo_stack: dict) -> None:
    def neutral(route: Route) -> None:
        response = route.fetch()
        body = response.json()
        for group in body.get("groups") or []:
            group.update(siblings=_SIBLINGS[2:4], siblingCount=2, siblingsPartial=False)
        route.fulfill(response=response, json=body)

    _open_alerts(page, demo_stack, 390, 844)
    page.unroute(_LIST)
    page.route(_LIST, neutral)
    reload_page(page)
    chips = page.locator('[data-testid="same-flow-chip"][data-tone="neutral"]')
    expect(chips.first).to_be_visible(timeout=_WAIT_MS)
    assert _box(chips.first)["height"] >= 28
    # NEGATIVE CONTROL: a wide window keeps the height of a quiet tag.
    page.set_viewport_size({"width": 1440, "height": 844})
    assert _box(chips.first)["height"] < 24
