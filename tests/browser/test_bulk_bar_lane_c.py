"""The bulk bars and the page window of lane C on the real demo stack.

The demo is read-only: the bulk preview answers 403 ``demo_mode``, and each
bar then shows its buttons off with the line "The demo changes no record."
The checks prove that the bars mount on the three lists of lane C and that
the demo writes nothing:

* Investigations: a row selection shows the bar of the three verbs.
* Campaigns: the window of the page stays in the address after a reload,
  and a row selection shows the bar.
* Alerts: a group selection shows the bar with Acknowledge only.

No page load here waits for "networkidle". The shell and the lists poll, so on
a loaded machine a later poll held that state for 10 s after the rows were on
screen (24 s in a measurement at a load of 30, 2026-12-22). Each check waits
for the content that it reads.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, expect

_WAIT_MS = 15000
_DEMO_LINE = "The demo changes no record."

pytestmark = pytest.mark.browser


def _open(page: Page, base: str, path: str) -> None:
    page.set_viewport_size({"width": 1440, "height": 1000})
    page.goto(f"{base}/app{path}")


def _bar_is_off(page: Page, verbs: list[str]) -> None:
    bar = page.get_by_test_id("bulk-bar")
    expect(bar).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("bulk-line")).to_have_text(_DEMO_LINE, timeout=_WAIT_MS)
    for verb in verbs:
        expect(page.get_by_test_id(f"bulk-{verb}")).to_be_disabled()


def test_the_investigations_bar_mounts_on_a_selection(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    _open(page, base, "/investigations?range=all")
    boxes = page.get_by_role("checkbox")
    expect(boxes.nth(1)).to_be_visible(timeout=_WAIT_MS)
    boxes.nth(1).click()
    _bar_is_off(page, ["acknowledge", "dismiss", "archive"])
    expect(page.get_by_test_id("inv-archived-chip")).to_be_visible()


def test_the_campaigns_window_survives_a_reload(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    _open(page, base, "/campaigns")
    expect(page.get_by_test_id("campaigns-header")).to_contain_text("at any age", timeout=_WAIT_MS)
    page.get_by_role("button", name="30d", exact=True).click()
    expect(page).to_have_url(re.compile(r"range=30d"), timeout=_WAIT_MS)
    page.reload()
    expect(page).to_have_url(re.compile(r"range=30d"))
    expect(page.get_by_test_id("campaigns-header")).to_contain_text(
        "with a last event in the", timeout=_WAIT_MS
    )
    # All time lists the campaigns of the demo, and a selection shows the bar.
    _open(page, base, "/campaigns?range=all")
    box = page.get_by_role("checkbox", name=re.compile(r"^Select the campaign "))
    expect(box.first).to_be_visible(timeout=_WAIT_MS)
    box.first.click()
    _bar_is_off(page, ["acknowledge", "dismiss", "archive"])
    # The head of the list selects all campaigns that match the filter.
    box.first.click()
    page.get_by_role("checkbox", name="Select all campaigns").click()
    expect(page.get_by_test_id("list-toolbar-selection")).to_contain_text(
        "that match the filter are selected", timeout=_WAIT_MS
    )
    _bar_is_off(page, ["acknowledge", "dismiss", "archive"])


def test_the_alerts_bar_offers_acknowledge_only(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    _open(page, base, "/alerts?range=30d")
    boxes = page.get_by_role("checkbox")
    expect(boxes.nth(1)).to_be_visible(timeout=_WAIT_MS)
    boxes.nth(1).click()
    _bar_is_off(page, ["acknowledge"])
    expect(page.get_by_test_id("bulk-dismiss")).to_have_count(0)


def _hit(page: Page, test_id: str) -> bool:
    """Whether the element at the centre of the control is the control or a child of it."""
    return bool(
        page.evaluate(
            """(id) => {
                const el = document.querySelector(`[data-testid="${id}"]`);
                if (!el) return false;
                const r = el.getBoundingClientRect();
                const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
                return !!top && (top === el || el.contains(top));
            }""",
            test_id,
        )
    )


@pytest.mark.parametrize("width", [900, 1280, 1600])
def test_no_strip_lies_over_the_investigations_bar(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """Dogfood 2026-12-16 (blocker): the selection strip lay over the bulk bar.

    A pointer at the centre of each verb hit the strip, so no verb took a
    click. The count, the verbs and Clear are now one bar at the bottom of
    the window (bulk-chat round 2), and each verb takes a click.
    """
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(f"{base}/app/investigations?range=all")
    boxes = page.get_by_role("checkbox")
    expect(boxes.nth(1)).to_be_visible(timeout=_WAIT_MS)
    boxes.nth(1).click()
    expect(page.get_by_test_id("bulk-bar")).to_be_visible(timeout=_WAIT_MS)
    for verb in ("acknowledge", "dismiss", "archive"):
        button = page.get_by_test_id(f"bulk-{verb}")
        expect(button).to_be_visible(timeout=_WAIT_MS)
        assert _hit(page, f"bulk-{verb}"), f"a control lies over bulk-{verb} at {width} px"
    # One strip, inside the bar at the bottom of the window.
    strip = page.get_by_test_id("list-toolbar-selection")
    expect(strip).to_have_count(1)
    assert strip.evaluate("(el) => !!el.closest('[data-selection-bar]')")


@pytest.mark.parametrize("width", [1280, 1600, 1920])
def test_no_strip_lies_over_the_alerts_bar(page: Page, demo_mode_stack: dict, width: int) -> None:
    """Dogfood 2026-12-16 (blocker): the strip hid "Acknowledge 1 group" on Alerts.

    The verb is now in the one bar at the bottom of the window (bulk-chat
    round 2).
    """
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(f"{base}/app/alerts?range=30d")
    boxes = page.get_by_role("checkbox")
    expect(boxes.nth(1)).to_be_visible(timeout=_WAIT_MS)
    boxes.nth(1).click()
    expect(page.get_by_test_id("bulk-acknowledge")).to_be_visible(timeout=_WAIT_MS)
    assert _hit(page, "bulk-acknowledge"), f"a control lies over bulk-acknowledge at {width} px"
