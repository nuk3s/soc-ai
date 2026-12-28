"""The Hunts list and its schedules in a real browser (visual dogfood of 1.6.2).

Chromium drops the focus of a button that goes off, and jsdom keeps it. The
lines of a chip and the place of a confirm need a layout. The tests answer the
hunt and schedule routes themselves.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000


def _schedule(number: int, objective: str) -> dict[str, Any]:
    return {
        "id": number,
        "objective": objective,
        "intervalMinutes": 60,
        "enabled": True,
        "lastRunAt": None,
        "createdBy": "admin-1",
        "createdAt": "2026-09-01T00:00:00+00:00",
    }


def _hunt(outcome: str, label: str) -> dict[str, Any]:
    return {
        "id": "H-P162",
        "objective": "Does srv-app-02 show signs of an attack?",
        "kind": "chat",
        "status": "complete",
        "findingCount": 1,
        "affectedHosts": 0,
        "hostsNamed": 1,
        "confidence": 0.7,
        "startedBy": "analyst-1",
        "when": "1m",
        "ts": datetime.now(UTC).isoformat(),
        "outcome": outcome,
        "outcome_label": label,
    }


@pytest.fixture
def hunts(page: Page, bar_stack: dict[str, Any]) -> str:
    """The Hunts tab with one hunt and three schedules that take each write."""
    base = str(bar_stack["base_url"])
    store = [_schedule(n, f"Sweep {word}") for n, word in ((1, "one"), (2, "two"), (3, "three"))]

    def answer(route: Route) -> None:
        method = route.request.method
        body: Any = {}
        if method == "GET":
            body = {"schedules": store, "masterSwitchEnabled": True}
        elif method == "DELETE":
            number = int(route.request.url.rsplit("/", 1)[1])
            store[:] = [s for s in store if s["id"] != number]
            body = {"deleted": True}
        elif method == "POST":
            body = _schedule(9, route.request.post_data_json["objective"])
            store.insert(0, body)
        elif method == "PUT":
            number = int(route.request.url.rsplit("/", 1)[1])
            body = next(s for s in store if s["id"] == number)
            body["objective"] = route.request.post_data_json["objective"]
        route.fulfill(content_type="application/json", body=json.dumps(body))

    page.route("**/api/v1/hunt-schedules**", answer)
    row = _hunt("not_confirmed", "Did not confirm a threat · 1 finding needs more info")
    page.route(
        "**/api/v1/hunts?**",
        lambda route: route.fulfill(content_type="application/json", body=json.dumps([row])),
    )
    # The totals count the one hunt of the list. The totals of the stack count its
    # own hunts, and a late "newest of" note then moves the schedules down 24 px.
    counts = {"hunts": 1, "findings": 1, "threat_findings": 0, "running": 0}
    totals = {**counts, "by_kind": {"chat": counts}}
    page.route(
        "**/api/v1/hunts/totals**",
        lambda route: route.fulfill(content_type="application/json", body=json.dumps(totals)),
    )
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, base, bar_stack["manifest"])
    page.goto(f"{base}/app/hunts?tab=hunts", wait_until="domcontentloaded")
    expect(page.get_by_test_id("schedule-row-1")).to_be_visible(timeout=_WAIT_MS)
    return base


def _press(page: Page, control: Locator) -> None:
    control.focus()
    page.keyboard.press("Enter")


def _at_width(page: Page, width: int) -> None:
    """Resize the window, and wait until the shell has the layout of that width.

    The shell learns of the width from a media query event. The first layout at
    390 px can still hold the sidebar of 212 px, and an objective of 25 px.
    """
    page.set_viewport_size({"width": width, "height": 900})
    sidebar = page.get_by_test_id("sidebar")
    if width < 640:
        expect(sidebar).to_have_count(0, timeout=_WAIT_MS)
    else:
        mode = "rail" if width < 900 else "wide"
        expect(sidebar).to_have_attribute("data-mode", mode, timeout=_WAIT_MS)


def _boxes(page: Page, *test_ids: str) -> list[dict[str, float]]:
    """The boxes in one read: a late answer above the row moves it between two reads.

    Each test id must name one element, and that element must take room. An
    element that is not shown has a box of zeros, and a box of zeros fits anywhere.
    """
    found: list[list[dict[str, float]]] = page.evaluate(
        """ids => ids.map(id =>
             [...document.querySelectorAll(`[data-testid="${id}"]`)].map(element => {
               const box = element.getBoundingClientRect();
               return { x: box.x, y: box.y, width: box.width, height: box.height };
             }))""",
        list(test_ids),
    )
    boxes: list[dict[str, float]] = []
    for test_id, matches in zip(test_ids, found, strict=True):
        assert len(matches) == 1, (test_id, matches)
        [box] = matches
        assert box["width"] > 0, (test_id, box)
        assert box["height"] > 0, (test_id, box)
        boxes.append(box)
    return boxes


def test_the_focus_stays_in_the_panel_after_add_and_save(page: Page, hunts: str) -> None:
    field = page.get_by_role("textbox", name="Hunt objective of the schedule")
    field.fill("Sweep new")
    _press(page, page.get_by_role("button", name="Add", exact=True))
    expect(page.get_by_test_id("schedule-row-9")).to_be_visible(timeout=_WAIT_MS)
    expect(field).to_be_focused()
    expect(field).to_have_value("")
    row = page.get_by_test_id("schedule-row-2")
    pencil = row.get_by_role("button", name="Edit schedule: ")
    _press(page, pencil)
    expect(field).to_be_focused()
    expect(row.get_by_text("In edit")).to_be_visible()
    field.fill("Sweep two, changed")
    _press(page, page.get_by_role("button", name="Save", exact=True))
    expect(row.get_by_text("Sweep two, changed")).to_be_visible(timeout=_WAIT_MS)
    expect(pencil).to_be_focused()


def test_the_focus_goes_to_the_next_row_after_a_delete(page: Page, hunts: str) -> None:
    row = page.get_by_test_id("schedule-row-2")
    _press(page, row.get_by_role("button", name="Delete schedule: "))
    expect(row.get_by_text("Delete this schedule?")).to_be_visible()
    expect(row.get_by_role("button", name="Cancel delete: ")).to_be_focused()
    _press(page, row.get_by_role("button", name="Confirm delete: "))
    expect(row).to_have_count(0)
    expect(page.get_by_test_id("schedule-row-3")).to_be_focused()


@pytest.mark.parametrize("width", [390, 1440])
def test_the_confirm_of_a_delete_fits_in_its_row(page: Page, hunts: str, width: int) -> None:
    _at_width(page, width)
    row = page.get_by_test_id("schedule-row-1")
    [before] = _boxes(page, "schedule-objective-1")
    _press(page, row.get_by_role("button", name="Delete schedule: "))
    expect(page.get_by_test_id("schedule-delete-confirm-1")).to_be_visible()
    outer, inner, after = _boxes(
        page, "schedule-row-1", "schedule-delete-confirm-1", "schedule-objective-1"
    )
    assert inner["x"] >= outer["x"], (inner, outer)
    assert inner["x"] + inner["width"] <= outer["x"] + outer["width"] + 0.5, (inner, outer)
    # The objective keeps a readable width, on one line as before.
    assert after["height"] == before["height"], (before, after)
    if width == 390:
        assert inner["y"] >= after["y"] + after["height"], (inner, after)


# Holds each media query event of the page until ``release`` runs.
_LATE_MEDIA_EVENTS = """
  const held = [];
  let open = false;
  const add = MediaQueryList.prototype.addEventListener;
  MediaQueryList.prototype.addEventListener = function (type, listener, options) {
    const late = event => { if (open) listener(event); else held.push(() => listener(event)); };
    return add.call(this, type, late, options);
  };
  window.heldMediaEvents = () => held.length;
  window.releaseMediaEvents = () => { open = true; held.splice(0).forEach(run => run()); };
"""


def test_the_measure_waits_for_the_shell_of_the_new_width(page: Page, hunts: str) -> None:
    """The early box is the box that the confirm test once took as its first.

    The test needs the media listener of the shell. Delete the test when the
    shell takes its width from CSS alone, because no early box is then possible.
    """
    page.add_init_script(_LATE_MEDIA_EVENTS)
    page.reload(wait_until="domcontentloaded")
    expect(page.get_by_test_id("schedule-row-1")).to_be_visible(timeout=_WAIT_MS)
    page.set_viewport_size({"width": 390, "height": 900})
    page.wait_for_function("() => window.heldMediaEvents() > 0", timeout=_WAIT_MS)
    # NEGATIVE CONTROL: the sidebar still takes its room, so the words wrap.
    [early] = _boxes(page, "schedule-objective-1")
    page.evaluate("() => { setTimeout(window.releaseMediaEvents, 500); }")
    _at_width(page, 390)
    [settled] = _boxes(page, "schedule-objective-1")
    assert early["height"] > settled["height"], (early, settled)
    assert settled["width"] > 100, (early, settled)


@pytest.mark.parametrize("width", [1100, 1280, 1440])
def test_the_chip_of_an_unconfirmed_hunt_holds_the_outcome_only(
    page: Page, hunts: str, width: int
) -> None:
    _at_width(page, width)
    chip = page.get_by_test_id("hunt-status-outcome")
    expect(chip).to_have_text("Did not confirm a threat", timeout=_WAIT_MS)
    expect(page.get_by_test_id("hunt-hosts-H-P162")).to_have_text("1")
    expect(page.get_by_test_id("hunt-status-counts")).to_be_visible()
    box, counts = _boxes(page, "hunt-status-outcome", "hunt-status-counts")
    # Three lines of the chip took 54 px.
    assert box["height"] <= 40, box
    assert counts["y"] >= box["y"] + box["height"], (box, counts)
