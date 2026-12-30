"""The chip of the same two machines in the row of the Alerts list, with its longer texts.

Second visual dogfood of 1.6.2, AL2-02, AL-20 and WK-14. The chips state the
time limit and the noun of the count, so they are longer. The test puts both
chips on the real list and measures them in the comfortable row and in the
compact row, where the flow line holds the addresses and the chip side by side.

Runs only under ``-m browser``. See ``conftest.py`` for the stack fixture.
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.alerts_view import set_density
from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_LIST = re.compile(r".*/api/v1/alerts\?.*")
_AMBER = "At least 2 true positives are between the same two machines at about the same time."
_GREY = "Same two machines, about the same time: at least 11 other alert groups"


def _sibling(i: int, verdict: str) -> dict:
    return {
        "name": f"ET TEST sibling rule {i:02d}",
        "kind": "suricata",
        "verdict": verdict,
        "conf": None,
        "invId": None,
        "signals": ["hosts"],
    }


def _with_both_chips(route: Route) -> None:
    """The real list response. The rows take the amber chip and the grey chip in turn."""
    response = route.fetch()
    body = response.json()
    for n, group in enumerate(body.get("groups") or []):
        opposite = "true_positive" if n % 2 == 0 else "untriaged"
        group.update(
            verdict="false_positive",
            windowVerdict="false_positive",
            fallback=False,
            siblings=[_sibling(i, opposite if i < 2 else "untriaged") for i in range(11)],
            siblingCount=11,
            siblingsPartial=True,
        )
    route.fulfill(response=response, json=body)


# One read of the page in one frame: the box of each chip, the box of its cell,
# the other parts of the flow line that the chip covers, and the cut text.
_MEASURE = """() => [...document.querySelectorAll('[data-testid=same-flow-chip]')].map((chip) => {
    const c = chip.getBoundingClientRect();
    const who = chip.closest('[data-testid=group-who]');
    const w = who.getBoundingClientRect();
    const covers = [...who.querySelectorAll('span, a, button')]
        .filter((el) => !el.contains(chip) && !chip.contains(el) && el.textContent.trim())
        .filter((el) => [...el.getClientRects()].some((r) =>
            r.right > c.left + 1 && r.left < c.right - 1 &&
            r.bottom > c.top + 1 && r.top < c.bottom - 1))
        .map((el) => el.textContent);
    return {
        tone: chip.dataset.tone,
        left: c.left, right: c.right, width: c.width, height: c.height,
        cellLeft: w.left, cellRight: w.right,
        cut: chip.scrollWidth - chip.clientWidth, covers,
    };
})"""


@pytest.mark.parametrize("density", ["Comfortable density", "Compact density"])
@pytest.mark.parametrize("width", [390, 768, 1024, 1440])
def test_both_chips_are_whole_in_their_cell(
    page: Page, demo_stack: dict, width: int, density: str
) -> None:
    base: str = demo_stack["base_url"]
    manifest: dict = demo_stack["manifest"]
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{base}/app/login")
    page.fill("#username", manifest["admin_user"])
    page.fill("#password", manifest["admin_password"])
    page.click('button:has-text("Sign in")')
    page.wait_for_url(re.compile(r"/app/(needs-you|alerts)"), timeout=20000)
    page.route(_LIST, _with_both_chips)
    open_page(page, f"{base}/app/alerts")
    chips = page.get_by_test_id("same-flow-chip")
    expect(chips.first).to_be_visible(timeout=_WAIT_MS)
    set_density(page, density)
    expect(page.locator('[data-tone="warning"][data-testid=same-flow-chip]').first).to_have_text(
        _AMBER
    )
    expect(page.locator('[data-tone="neutral"][data-testid=same-flow-chip]').first).to_have_text(
        _GREY
    )
    page.evaluate("() => document.fonts.ready.then(() => true)")
    boxes = page.evaluate(_MEASURE)
    assert {b["tone"] for b in boxes} == {"warning", "neutral"}
    for box in boxes:
        assert box["left"] >= box["cellLeft"] - 1, box
        assert box["right"] <= box["cellRight"] + 1, box
        assert box["cut"] <= 1, box
        assert box["covers"] == [], box
        # A narrow chip is a tall one, so a chip takes a line of its own.
        assert box["height"] <= 4 * 18 + 8, box
