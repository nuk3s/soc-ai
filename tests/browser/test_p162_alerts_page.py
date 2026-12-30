"""The escalate question and the sweep band of Alerts, in a browser.

The question was one paragraph of eleven sentences in a red box (dogfood of
2026-12-25, AL-04 and AL-30). It now has a fold. The fold must fit a phone and
must answer to the keyboard, because the box keeps the focus inside.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000


def _open(page: Page, base: str, width: int, height: int) -> None:
    page.set_viewport_size({"width": width, "height": height})
    open_page(page, f"{base}/app/alerts?range=30d")
    expect(page.get_by_test_id("alert-name").first).to_be_visible(timeout=_WAIT_MS)


@pytest.mark.parametrize(("width", "height"), [(360, 740), (1440, 900), (1440, 420)])
def test_the_escalate_question_fits_with_its_fold_open(
    page: Page, demo_mode_stack: dict, width: int, height: int
) -> None:
    _open(page, demo_mode_stack["base_url"], width, height)
    page.get_by_role("checkbox", name="Select all alert groups").click()
    page.get_by_role("button", name="Escalate to cases").click()
    box = page.get_by_test_id("escalate-confirm")
    expect(box.get_by_role("button", name="Cancel")).to_be_focused()

    # The focus trap reaches the fold, and Enter opens it.
    page.keyboard.press("Shift+Tab")
    fold = box.get_by_role("button", name="Details")
    expect(fold).to_be_focused()
    page.keyboard.press("Enter")
    expect(box.get_by_test_id("escalate-confirm-details")).to_be_visible()

    assert box.evaluate("e => e.scrollWidth - e.clientWidth") <= 0
    rect = box.bounding_box()
    assert rect is not None
    assert rect["y"] >= 0
    assert rect["y"] + rect["height"] <= height
    # A low window scrolls the box, so the two buttons stay in reach.
    write = box.get_by_role("button", name="Open", exact=False).last
    write.scroll_into_view_if_needed()
    expect(write).to_be_in_viewport(ratio=1)


_SHORT = "ET MALWARE Quasar RAT CnC Checkin"
_LONG = "ET MALWARE Potential DNS Command and Control via TXT queries"
_ONE_WORD = "ET_EXAMPLE_" + "a" * 60
# (total, hunted, current): each status that one sweep passes through.
_STEPS = [
    (0, 0, None),
    (40, 0, _SHORT),
    (40, 2, _LONG),
    (40, 20, _SHORT),
    (40, 39, _ONE_WORD),
    (40, 40, _LONG),
]


@pytest.mark.parametrize("severities", [["critical", "high"], []], ids=["part", "all"])
@pytest.mark.parametrize(("width", "height"), [(360, 740), (768, 900), (1100, 900), (1440, 900)])
def test_stop_keeps_its_place_during_a_sweep(
    page: Page, demo_mode_stack: dict, width: int, height: int, severities: list[str]
) -> None:
    """A long rule name moved Stop from the right edge to a second line at the left (AL-11)."""
    status: dict = {}

    def answer(route: Route) -> None:
        route.fulfill(json=status)

    page.route("**/api/v1/auto-triage", answer)
    places = []
    for total, hunted, current in _STEPS:
        status = {
            "active": True,
            "total": total,
            "hunted": hunted,
            "skipped": 0,
            "failed": 0,
            "finished_at": None,
            "batch_id": "batch-1",
            "severities": severities,
            "note": None,
            "current": current,
            "tool_calls": 0,
        }
        _open(page, demo_mode_stack["base_url"], width, height)
        band = page.get_by_test_id("bulk-investigate-band")
        expect(band).to_be_visible(timeout=_WAIT_MS)
        if current:
            expect(band).to_contain_text(f"now: {current}")
        assert band.evaluate("e => e.scrollWidth - e.clientWidth") <= 0
        stop = band.get_by_role("button", name="Stop").bounding_box()
        box = band.bounding_box()
        assert stop is not None
        assert box is not None
        places.append((round(stop["x"] - box["x"]), round(stop["y"] - box["y"])))
        # The button is at the right of the first line, before the percentage.
        assert box["x"] + box["width"] - (stop["x"] + stop["width"]) < 60
    assert len(set(places)) == 1, places
