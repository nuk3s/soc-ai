"""The one bulk bar at the bottom of the window (bulk-chat round 2, lane 4).

The strip of a selection took its own row above the list on Investigations
and Alerts, so the first tick moved each row down about 115 px. On Hunts it
lay over the head row, and under 1024 px it wrapped over the first row. The
selection now goes to one bar at the bottom of the window, on Needs you,
Investigations, Alerts, Campaigns, the two Hunts tabs and Notifications.

Each check uses real pointer clicks at the widths of the owner decision:

* no row of the list moves on the first tick: the top of each row is equal
  before and after the tick;
* each control of the bar takes a pointer click at its centre, no control is
  cut, and the bar wraps on a narrow window;
* the last row scrolls clear of the bar;
* the result toast with Undo sits above the bar and clear of it;
* the bar follows the list in the tab order, and Escape clears the selection.

With ``BAR_SHOTS`` set to a folder, each page with a selection is saved there
at each width. Runs only under ``-m browser``.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page, wait_until_quiet
from tests.browser.still_page import wait_until_still
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000
WIDTHS = (1600, 1280, 900, 390)

# The pages of the owner decision, each with the address of a list that
# holds rows, the test id of its bar and its stack. The writable stack holds
# no campaign and no lead: the rebuild of the campaigns drops a seeded
# campaign. The read-only demo holds both, and its bar shows each control
# off with the line "The demo changes no record."
PAGES: dict[str, tuple[str, str, str]] = {
    "needs-you": ("/needs-you", "needs-you-bulk", "bar"),
    "investigations": ("/investigations?range=all", "inv-bulk-bar", "bar"),
    "alerts": ("/alerts?range=30d", "alerts-bulk", "bar"),
    "campaigns": ("/campaigns?range=all", "campaigns-bulk", "demo"),
    "hunts": ("/hunts?tab=hunts&range=30d", "hunts-bulk", "bar"),
    "leads": ("/hunts?tab=leads&leads=all&range=all", "leads-bulk-bar", "demo"),
    "notifications": ("/notifications", "notifications-bulk", "bar"),
}

# The reads of each list that can put a part above its rows, by the start of its address.
_READS: dict[str, tuple[str, ...]] = {
    "/needs-you": ("needs-you/items", "grid/gaps", "health$", "bulk/presses", "rule-decisions"),
    "/investigations": (r"investigations\?", "authorized-activity"),
    "/alerts": (r"alerts\?", "grid/gaps", "auto-triage"),
    "/campaigns": ("campaigns$",),
    "/hunts?tab=hunts": (r"hunts\?", "grid/gaps"),
    "/hunts?tab=leads": (r"leads\?", "leads/counts$", r"leads/counts\?", r"hunts\?", "grid/gaps"),
    "/notifications": (r"notifications\?limit=200",),
}

# The check boxes of the rows of the page, with the top of each. A box that
# selects the whole list is no row.
_ROW_BOXES = """() => [...document.querySelectorAll(
    'main input[type=checkbox], main [role=checkbox]')]
  .filter((el) => el.offsetParent !== null && !el.disabled)
  .filter((el) => !/\\ball\\b|every|on this list/i.test(
    `${el.getAttribute('aria-label') || ''} ${el.getAttribute('title') || ''}`))
  .map((el) => { const r = el.getBoundingClientRect();
    return {x: r.left + r.width / 2, y: r.top + r.height / 2, top: r.top,
      left: r.left, right: r.right}; })
  .filter((b) => b.y > 0 && b.y < window.innerHeight)"""

# Scroll the first row box of the page to the middle of the window.
_FIRST_ROW_TO_MIDDLE = """() => {
  const box = [...document.querySelectorAll('main input[type=checkbox], main [role=checkbox]')]
    .filter((el) => el.offsetParent !== null && !el.disabled)
    .find((el) => !/\\ball\\b|every|on this list/i.test(
      `${el.getAttribute('aria-label') || ''} ${el.getAttribute('title') || ''}`));
  if (!box) return false;
  box.scrollIntoView({block: 'center'});
  return true;
}"""

# Each control of the bar that a pointer can press: the centre of the
# control hits the control, the control is inside the window, and its label
# is not cut.
_BAR_CONTROLS = """(id) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  if (!bar) return null;
  const out = [];
  for (const el of bar.querySelectorAll('button, select, input, a[href]')) {
    if (el.offsetParent === null) continue;
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    const top = document.elementFromPoint(x, y);
    out.push({
      name: (el.innerText || el.getAttribute('aria-label') || el.tagName).trim().slice(0, 60),
      hit: !!top && (top === el || el.contains(top)),
      inside: r.left >= 0 && r.right <= window.innerWidth + 0.5
        && r.bottom <= window.innerHeight + 0.5,
      cut: el.tagName === 'BUTTON' && el.scrollWidth > el.clientWidth + 1,
    });
  }
  return out;
}"""


def _shots() -> Path | None:
    folder = os.environ.get("BAR_SHOTS")
    if not folder:
        return None
    path = Path(folder).expanduser()
    path.mkdir(parents=True, exist_ok=True)
    return path


def _open(page: Page, base: str, path: str, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{base}/app{path}")
    # The counts and the chips land after the list, so the measure waits for them.
    reads = next(reads for start, reads in _READS.items() if path.startswith(start))
    patterns = [f"/api/v1/{read}" for read in reads]
    wait_until_still(page, *patterns)
    # On a narrow window the first row is under the fold, so the page scrolls
    # it to the middle first.
    for _ in range(_WAIT_MS // 250):
        if page.evaluate(_FIRST_ROW_TO_MIDDLE):
            break
        page.wait_for_timeout(250)
    wait_until_still(page, *patterns)


def _tick_first_row(page: Page, bar_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    before = page.evaluate(_ROW_BOXES)
    assert before, "no row with a check box on screen"
    page.mouse.click(before[0]["x"], before[0]["y"])
    expect(page.get_by_test_id(bar_id)).to_be_visible(timeout=_WAIT_MS)
    wait_until_quiet(page)
    after = page.evaluate(_ROW_BOXES)
    return before, after


@pytest.fixture
def logged_in(page: Page, bar_stack: dict[str, Any]) -> str:
    base = str(bar_stack["base_url"])
    page.set_viewport_size({"width": 1600, "height": 900})
    _login(page, base, bar_stack["manifest"])
    return base


def _base(request: pytest.FixtureRequest, page: Page, stack: str) -> str:
    """The base address of the stack of a page, signed in where the stack asks."""
    if stack == "demo":
        return str(request.getfixturevalue("demo_mode_stack")["base_url"])
    bar = request.getfixturevalue("bar_stack")
    base = str(bar["base_url"])
    page.set_viewport_size({"width": 1600, "height": 900})
    _login(page, base, bar["manifest"])
    return base


@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("name", list(PAGES))
def test_the_first_tick_moves_no_row_and_each_control_takes_a_click(
    page: Page, request: pytest.FixtureRequest, name: str, width: int
) -> None:
    path, bar_id, stack = PAGES[name]
    _open(page, _base(request, page, stack), path, width)
    before, after = _tick_first_row(page, bar_id)

    # No row moves: the top of each row box is equal before and after.
    moved = [
        (round(b["top"], 1), round(a["top"], 1))
        for b, a in zip(before, after, strict=False)
        if abs(b["top"] - a["top"]) > 0.5
    ]
    assert len(after) == len(before), (len(before), len(after))
    assert not moved, f"{name} at {width} px: rows moved on the first tick {moved[:5]}"

    # The bar sits at the bottom of the window, under the page.
    bar = page.get_by_test_id(bar_id).bounding_box()
    assert bar is not None
    assert abs(bar["y"] + bar["height"] - 900) <= 1, (name, width, bar)
    page_box = page.locator("#main-content").bounding_box()
    assert page_box is not None
    assert page_box["y"] + page_box["height"] <= bar["y"] + 1, (page_box, bar)

    # Each control takes a pointer click at its centre, inside the window,
    # with a whole label.
    controls = page.evaluate(_BAR_CONTROLS, bar_id)
    assert controls, f"{name}: the bar holds no control"
    bad = [c for c in controls if not (c["hit"] and c["inside"]) or c["cut"]]
    assert not bad, f"{name} at {width} px: {bad}"

    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / f"{name}-{width}.png"))

    # A real click on Clear closes the bar, and no row moves back either.
    clear = page.get_by_test_id(bar_id).get_by_role("button", name="Clear", exact=True)
    box = clear.bounding_box()
    assert box is not None
    page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    expect(page.get_by_test_id(bar_id)).to_have_count(0, timeout=_WAIT_MS)
    again = page.evaluate(_ROW_BOXES)
    assert [round(b["top"], 1) for b in again[: len(before)]] == [
        round(b["top"], 1) for b in before[: len(again)]
    ]


@pytest.mark.parametrize("width", [1280, 390])
def test_the_bar_wraps_on_a_narrow_window_and_the_last_row_scrolls_clear(
    page: Page, logged_in: str, width: int
) -> None:
    path, bar_id, _stack = PAGES["investigations"]
    _open(page, logged_in, path, width)
    _tick_first_row(page, bar_id)
    bar = page.get_by_test_id(bar_id)
    # Three verbs, Re-investigate, Delete and Clear: one line at 1280 px,
    # more lines at 390 px, and no control outside the window.
    height = bar.bounding_box()["height"]  # type: ignore[index]
    if width == 390:
        assert height > 90, height
    page.evaluate("document.getElementById('main-content').scrollTo(0, 1e9)")
    wait_until_quiet(page)
    last = page.evaluate(
        """() => { const rows = [...document.querySelectorAll(
             'main input[type=checkbox], main [role=checkbox]')]
             .filter((el) => el.offsetParent !== null);
           return rows[rows.length - 1].getBoundingClientRect().bottom; }"""
    )
    top = bar.bounding_box()["y"]  # type: ignore[index]
    assert last <= top, f"the last row ends at {last} under the bar at {top}"


def _rows_at_rest(page: Page) -> None:
    """Wait until the row boxes stay in place for 600 ms: a list that reads
    again after a press moves its rows."""
    last = None
    still = 0
    for _ in range(_WAIT_MS // 200):
        tops = [round(b["top"]) for b in page.evaluate(_ROW_BOXES)]
        still = still + 1 if tops == last else 0
        if still >= 3:
            return
        last = tops
        page.wait_for_timeout(200)


def test_the_toast_sits_above_the_bar_and_undo_takes_a_click(page: Page, logged_in: str) -> None:
    # The probe rows of the seed only. The first row of the whole list can be
    # the waiting acknowledge of test_ack_buttons, and a failure before Undo
    # left it archived for each later test of the stack.
    _path, bar_id, _stack = PAGES["investigations"]
    _open(page, logged_in, "/investigations?range=all&q=BARTEST", 1280)
    _tick_first_row(page, bar_id)
    archive = page.get_by_test_id("bulk-archive")
    expect(archive).to_be_enabled(timeout=_WAIT_MS)
    box = archive.bounding_box()
    assert box is not None
    page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    toast = page.get_by_role("region", name="Notifications").get_by_role("status")
    expect(toast).to_contain_text(re.compile(r"Archived 1 "), timeout=_WAIT_MS)
    # The toast closes after 10 s, and a loaded machine can take longer to the
    # Undo. The pointer on the toast holds its clock.
    toast.hover()
    # The list reads again and drops the archived row. A second tick opens
    # the bar under the toast.
    _rows_at_rest(page)
    _tick_first_row(page, bar_id)
    toast.hover()
    bar_box = page.get_by_test_id(bar_id).bounding_box()
    toast_box = toast.bounding_box()
    assert bar_box is not None and toast_box is not None
    assert toast_box["y"] + toast_box["height"] <= bar_box["y"], (toast_box, bar_box)
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / "toast-above-bar-1280.png"))
    # Undo takes a real click at its centre.
    undo = toast.get_by_role("button", name="Undo")
    ubox = undo.bounding_box()
    assert ubox is not None
    hit = page.evaluate(
        "([x, y]) => document.elementFromPoint(x, y)?.closest('button')?.innerText",
        [ubox["x"] + ubox["width"] / 2, ubox["y"] + ubox["height"] / 2],
    )
    assert hit == "Undo", hit
    page.mouse.click(ubox["x"] + ubox["width"] / 2, ubox["y"] + ubox["height"] / 2)
    expect(page.get_by_role("region", name="Notifications")).to_contain_text(
        re.compile(r"Restored 1 "), timeout=_WAIT_MS
    )


def test_tab_reaches_the_bar_after_the_list_and_escape_clears(page: Page, logged_in: str) -> None:
    path, bar_id, _stack = PAGES["needs-you"]
    _open(page, logged_in, path, 1280)
    _tick_first_row(page, bar_id)
    # The last control of the page, then one Tab: the focus is in the bar.
    page.evaluate(
        """() => { const all = [...document.querySelectorAll(
             '#main-content :is(button, a[href], input, select, textarea, summary, [tabindex])')]
             .filter((el) => el.offsetParent !== null && !el.disabled && el.tabIndex >= 0);
           all[all.length - 1].focus(); }"""
    )
    page.keyboard.press("Tab")
    inside = page.evaluate("() => !!document.activeElement?.closest('[data-selection-bar]')")
    assert inside, page.evaluate("() => document.activeElement?.outerHTML.slice(0, 200)")
    page.keyboard.press("Escape")
    expect(page.get_by_test_id(bar_id)).to_have_count(0, timeout=_WAIT_MS)
    checked = page.evaluate(
        """() => [...document.querySelectorAll('main input[type=checkbox], main [role=checkbox]')]
             .filter((el) => el.checked || el.getAttribute('aria-checked') === 'true').length"""
    )
    assert checked == 0, checked
    # The focus went back to the page, so the next Tab starts there.
    assert page.evaluate("() => document.activeElement?.id") == "main-content"


# Each control of the bar on the column of the row boxes, from the top of
# the bar to its bottom. The bar opens under the pointer of a tick near the
# bottom of the window, so a control there takes the next click at that
# point (review of the bar 2026-12-19, finding 1).
_ON_THE_BOX_COLUMN = """([id, left, right]) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  if (!bar) return null;
  const r = bar.getBoundingClientRect();
  const hits = new Set();
  for (const x of [left, (left + right) / 2, right]) {
    for (let y = r.top + 1; y < r.bottom; y += 2) {
      const el = document.elementFromPoint(x, y);
      const ctl = el && el.closest('button, select, input, textarea, a[href], [role="button"]');
      if (ctl && bar.contains(ctl)) {
        const name = ctl.innerText || ctl.getAttribute('aria-label') || ctl.tagName;
        hits.add(name.trim().slice(0, 60));
      }
    }
  }
  return [...hits];
}"""


def _settled(page: Page, bar_id: str) -> None:
    """Wait until the plan of the server landed and the labels have their counts.

    The bar asks for the plan 250 ms after the last change of the selection.
    """
    expect(page.get_by_test_id(bar_id)).to_be_visible(timeout=_WAIT_MS)
    wait_until_quiet(page)


@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("name", list(PAGES))
def test_no_control_of_the_bar_lies_on_the_column_of_the_row_boxes(
    page: Page, request: pytest.FixtureRequest, name: str, width: int
) -> None:
    path, bar_id, stack = PAGES[name]
    _open(page, _base(request, page, stack), path, width)
    before, _after = _tick_first_row(page, bar_id)
    _settled(page, bar_id)
    box = before[0]
    hits = page.evaluate(_ON_THE_BOX_COLUMN, [bar_id, box["left"], box["right"]])
    assert hits == [], f"{name} at {width} px: controls on the column of the row boxes {hits}"


@pytest.mark.parametrize("width", [1280, 390])
def test_no_control_of_the_bar_lies_on_the_column_of_the_event_boxes(
    page: Page, logged_in: str, width: int
) -> None:
    """The events of an open group on Alerts have their boxes 22 px to the
    right of the group boxes. A tick of one event opens the bar with
    "Acknowledge 1 event", a write with no undo."""
    path, bar_id, _stack = PAGES["alerts"]
    _open(page, logged_in, path, width)
    page.locator("main [data-testid^=alert-row-]").first.click(position={"x": 200, "y": 12})
    event = page.get_by_role("checkbox", name=re.compile(r"^Select the event"))
    expect(event.first).to_be_visible(timeout=_WAIT_MS)
    event.first.scroll_into_view_if_needed()
    rect = event.first.bounding_box()
    assert rect is not None
    page.mouse.click(rect["x"] + rect["width"] / 2, rect["y"] + rect["height"] / 2)
    expect(page.get_by_test_id(bar_id)).to_be_visible(timeout=_WAIT_MS)
    _settled(page, bar_id)
    hits = page.evaluate(_ON_THE_BOX_COLUMN, [bar_id, rect["x"], rect["x"] + rect["width"]])
    assert hits == [], f"alerts at {width} px: controls on the column of the event boxes {hits}"


# A row box of the page whose centre can sit at the height ``want``: the
# page scrolls it there and answers the centre.
_ROW_AT = """(want) => {
  const main = document.getElementById('main-content');
  const boxes = [...document.querySelectorAll('main input[type=checkbox], main [role=checkbox]')]
    .filter((el) => el.offsetParent !== null && !el.disabled)
    .filter((el) => !/\\ball\\b|every|on this list/i.test(
      `${el.getAttribute('aria-label') || ''} ${el.getAttribute('title') || ''}`));
  for (const el of boxes) {
    const r = el.getBoundingClientRect();
    main.scrollBy(0, r.top + r.height / 2 - want);
    const r2 = el.getBoundingClientRect();
    if (Math.abs(r2.top + r2.height / 2 - want) <= 2) {
      return {x: r2.left + r2.width / 2, y: r2.top + r2.height / 2};
    }
  }
  return null;
}"""

# The verbs of a write that the bar holds, with the centre of each.
_BAR_WRITES = """(id) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  if (!bar) return [];
  const verb = /^(Acknowledge|Dismiss|Archive|Restore|Escalate|Assign|Bulk|Re-inv|Hunt|Delete)/;
  return [...bar.querySelectorAll('button')]
    .filter((b) => verb.test(b.innerText.trim()))
    .map((b) => { const r = b.getBoundingClientRect();
      return {name: b.innerText.trim(), y: r.top + r.height / 2}; });
}"""


@pytest.mark.parametrize("width", [900, 390])
@pytest.mark.parametrize("name", ["needs-you", "investigations", "alerts"])
def test_a_second_click_at_the_point_of_the_tick_writes_nothing(
    page: Page, logged_in: str, name: str, width: int
) -> None:
    """A row box at the height of each verb of the bar: one tick, then a
    second click at the same point. No write leaves the console."""
    path, bar_id, _stack = PAGES[name]
    writes: list[str] = []

    def refuse(route: Any) -> None:
        req = route.request
        if req.method != "GET" and not req.url.endswith("/bulk/preview"):
            writes.append(f"{req.method} {req.url}")
            route.abort()
        else:
            route.continue_()

    page.route("**/api/v1/**", refuse)
    # Pass 1: where the verbs of the bar sit at this width.
    _open(page, logged_in, path, width)
    _tick_first_row(page, bar_id)
    _settled(page, bar_id)
    heights = sorted({round(v["y"]) for v in page.evaluate(_BAR_WRITES, bar_id)})
    assert heights, f"{name} at {width} px: the bar holds no verb"
    tried = 0
    for y in heights:
        # Pass 2: a fresh page, a row box at the height of that verb.
        _open(page, logged_in, path, width)
        point = page.evaluate(_ROW_AT, y)
        if point is None:
            continue
        tried += 1
        wait_until_quiet(page)
        page.mouse.click(point["x"], point["y"])
        expect(page.get_by_test_id(bar_id)).to_be_visible(timeout=_WAIT_MS)
        _settled(page, bar_id)
        page.mouse.click(point["x"], point["y"])
        page.wait_for_timeout(1200)
        assert writes == [], f"{name} at {width} px, tick at {point}: {writes}"
    assert tried, f"{name} at {width} px: no row box reached the height of a verb"


# A press that works in the background, as the server answers it. The test
# answers the execute route and the read of the press with it, so Stop
# stays on screen.
_RUNNING = {
    "press_id": 990001,
    "state": "running",
    "verb": "archive",
    "by": "admin",
    "at": "2026-12-19T16:00:00Z",
    "reason": "old_no_action",
    "note": "",
    "done": 120,
    "skipped": [],
    "failed": [],
    "held_back": 0,
    "unconfirmed": 0,
    "cause": None,
    "remaining": 480,
    "count": 600,
    "total": 600,
    "alerts": 0,
    "alerts_planned": None,
    "can_undo": False,
    "undo_of": None,
    "undone_at": None,
    "undone_by": None,
}


@pytest.mark.parametrize("width", [1600, 1280])
def test_each_control_of_the_bar_takes_a_click_beside_the_open_ask_panel(
    page: Page, logged_in: str, width: int
) -> None:
    """Under 1652 px the Ask soc-ai panel lies over the page. Stop and Clear
    at the right end of the bar lay under it, and a click on Stop landed in
    the chat field (review of the bar 2026-12-19, finding 2)."""
    body = json.dumps(_RUNNING)
    page.route(
        "**/api/v1/bulk/execute",
        lambda route: route.fulfill(status=202, content_type="application/json", body=body),
    )
    page.route(
        f"**/api/v1/bulk/presses/{_RUNNING['press_id']}*",
        lambda route: route.fulfill(status=200, content_type="application/json", body=body),
    )
    path, bar_id, _stack = PAGES["investigations"]
    _open(page, logged_in, path, width)
    _tick_first_row(page, bar_id)
    # The first row is a true positive, so Archive waits for a reason (D-16).
    page.get_by_test_id("bulk-archive-reason").select_option("duplicate")
    archive = page.get_by_test_id("bulk-archive")
    expect(archive).to_be_enabled(timeout=_WAIT_MS)
    archive.click()
    expect(page.get_by_test_id("bulk-stop")).to_be_visible(timeout=_WAIT_MS)
    page.get_by_role("button", name="Ask soc-ai").first.click()
    expect(page.locator("[data-ask-panel]")).to_be_visible(timeout=_WAIT_MS)
    # The slide of the panel ends, and the bar wraps in its new width.
    wait_until_quiet(page)
    controls = page.evaluate(_BAR_CONTROLS, bar_id)
    names = [c["name"] for c in controls]
    assert "Stop" in names and "Clear" in names, names
    bad = [c for c in controls if not (c["hit"] and c["inside"]) or c["cut"]]
    assert not bad, f"{width} px with the Ask panel open: {bad}"
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / f"ask-open-{width}.png"))


_CHECKED = """() => [...document.querySelectorAll(
    'main input[type=checkbox], main [role=checkbox]')]
  .filter((el) => el.checked || el.getAttribute('aria-checked') === 'true').length"""


def test_escape_closes_the_filter_menu_and_keeps_the_selection(page: Page, logged_in: str) -> None:
    """Review of the bar 2026-12-19, finding 4: one Escape closed the
    Verdict menu and cleared the selection too."""
    path, bar_id, _stack = PAGES["investigations"]
    _open(page, logged_in, path, 1280)
    _tick_first_row(page, bar_id)
    page.get_by_test_id("multiselect-trigger").filter(has_text="Verdict").click()
    option = page.get_by_role("checkbox", name="True positive", exact=True)
    expect(option).to_be_visible(timeout=_WAIT_MS)
    option.focus()
    page.keyboard.press("Escape")
    expect(option).to_have_count(0, timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    expect(page.get_by_test_id(bar_id)).to_be_visible()
    assert page.evaluate(_CHECKED) == 1
    # NEGATIVE CONTROL: the next Escape clears the selection.
    page.keyboard.press("Escape")
    expect(page.get_by_test_id(bar_id)).to_have_count(0, timeout=_WAIT_MS)


def test_escape_closes_the_shortcut_sheet_of_alerts_and_keeps_the_selection(
    page: Page, logged_in: str
) -> None:
    path, bar_id, _stack = PAGES["alerts"]
    _open(page, logged_in, path, 1280)
    _tick_first_row(page, bar_id)
    page.evaluate("document.getElementById('main-content').focus()")
    page.keyboard.press("?")
    sheet = page.get_by_role("dialog", name="Keyboard shortcuts")
    expect(sheet).to_be_visible(timeout=_WAIT_MS)
    page.keyboard.press("Escape")
    expect(sheet).to_have_count(0, timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    expect(page.get_by_test_id(bar_id)).to_be_visible()
    assert page.evaluate(_CHECKED) == 1


@pytest.mark.parametrize(
    ("name", "delete"),
    [("investigations", "Delete"), ("hunts", "Delete")],
)
def test_escape_first_cancels_an_armed_delete_and_a_new_selection_resets_it(
    page: Page, logged_in: str, name: str, delete: str | re.Pattern[str]
) -> None:
    """An armed "Confirm delete (1)" stayed after Escape cleared the
    selection, so the next tick opened the bar with the delete ready."""
    path, bar_id, _stack = PAGES[name]
    _open(page, logged_in, path, 1280)
    before, _after = _tick_first_row(page, bar_id)
    bar = page.get_by_test_id(bar_id)
    bar.get_by_role("button", name=delete).click()
    confirm = bar.get_by_role("button", name=re.compile(r"^Confirm delete"))
    expect(confirm).to_be_visible(timeout=_WAIT_MS)
    page.keyboard.press("Escape")
    expect(confirm).to_have_count(0, timeout=_WAIT_MS)
    expect(bar).to_be_visible()
    assert page.evaluate(_CHECKED) == 1
    # Armed again, then Clear: a new tick shows no armed delete.
    bar.get_by_role("button", name=delete).click()
    expect(confirm).to_be_visible(timeout=_WAIT_MS)
    bar.get_by_role("button", name="Clear", exact=True).click()
    expect(bar).to_have_count(0, timeout=_WAIT_MS)
    page.mouse.click(before[1]["x"], before[1]["y"])
    expect(bar).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    expect(confirm).to_have_count(0)
    expect(bar.get_by_role("button", name=delete)).to_be_visible()


def test_enter_on_a_control_of_the_bar_presses_it_on_alerts(page: Page, logged_in: str) -> None:
    """Review of the bar 2026-12-19, finding 8: with a highlighted row,
    Enter on Clear of the bar opened the drawer of the row and did not press
    Clear. The keyboard path j, x, then Enter on the bar failed on Alerts."""
    path, bar_id, _stack = PAGES["alerts"]
    _open(page, logged_in, path, 1280)
    page.evaluate("document.getElementById('main-content').focus()")
    page.keyboard.press("j")
    page.keyboard.press("x")
    bar = page.get_by_test_id(bar_id)
    expect(bar).to_be_visible(timeout=_WAIT_MS)
    assert page.evaluate(_CHECKED) == 1
    bar.get_by_role("button", name="Clear", exact=True).focus()
    page.keyboard.press("Enter")
    expect(bar).to_have_count(0, timeout=_WAIT_MS)
    assert page.evaluate(_CHECKED) == 0
    assert "drawer=" not in page.url, page.url
    expect(page.get_by_role("dialog")).to_have_count(0)


# The top of each check box of the page, in the order of the page. The page
# adds and removes no row while the bar closes, so the place pairs the boxes.
_ALL_BOX_TOPS = """() => [...document.querySelectorAll(
    'main input[type=checkbox], main [role=checkbox]')]
  .filter((el) => el.offsetParent !== null)
  .map((el) => el.getBoundingClientRect().top)"""


@pytest.mark.parametrize("width", [1280, 390])
@pytest.mark.parametrize("name", ["investigations", "notifications", "alerts"])
@pytest.mark.parametrize("how", ["untick", "clear", "escape"])
def test_no_row_moves_when_the_bar_closes_at_the_end_of_the_list(
    page: Page, logged_in: str, name: str, width: int, how: str
) -> None:
    """Review of the bar 2026-12-19, finding 5: at the end of a list the bar
    closed, the page grew by the height of the bar, and each row moved down
    by that height. The next check box was no longer under the pointer."""
    path, bar_id, _stack = PAGES[name]
    _open(page, logged_in, path, width)
    page.evaluate("document.getElementById('main-content').scrollTo(0, 1e9)")
    wait_until_quiet(page)
    boxes = page.evaluate(_ROW_BOXES)
    assert boxes, "no row box on screen at the end of the list"
    # The page scrolls up by the height of the bar once it opens, and the bar
    # takes at most 40 percent of the window. A row that lay higher than that
    # height under the top bar went under the top bar, and the untick hit the
    # top bar (recheck of round 2: the line of the bar keeps the height of its
    # longest sentence). The row is the first one lower than that height.
    clear_of_top = 52 + 0.4 * 900 + 10
    low = [b for b in boxes if b["y"] >= clear_of_top]
    upper = [b for b in boxes if b["y"] < 900 / 2] or boxes[:1]
    box = low[0] if low else upper[-1]
    page.mouse.click(box["x"], box["y"])
    bar = page.get_by_test_id(bar_id)
    expect(bar).to_be_visible(timeout=_WAIT_MS)
    _settled(page, bar_id)
    # The page ends above the bar, so it now scrolls further by the height of
    # the bar. The operator scrolls to the end again.
    page.evaluate("document.getElementById('main-content').scrollTo(0, 1e9)")
    wait_until_quiet(page)
    before = page.evaluate(_ALL_BOX_TOPS)
    ticked = page.evaluate(
        """() => { const el = [...document.querySelectorAll(
             'main input[type=checkbox], main [role=checkbox]')]
             .find((b) => b.offsetParent !== null
               && (b.checked || b.getAttribute('aria-checked') === 'true'));
           if (!el) return null;
           const r = el.getBoundingClientRect();
           return {x: r.left + r.width / 2, y: r.top + r.height / 2}; }"""
    )
    assert ticked is not None
    if how == "untick":
        page.mouse.click(ticked["x"], ticked["y"])
    elif how == "clear":
        bar.get_by_role("button", name="Clear", exact=True).click()
    else:
        page.evaluate("document.getElementById('main-content').focus()")
        page.keyboard.press("Escape")
    expect(bar).to_have_count(0, timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    after = page.evaluate(_ALL_BOX_TOPS)
    assert len(after) == len(before), (len(before), len(after))
    moved = sorted({round(a - b) for b, a in zip(before, after, strict=True) if abs(a - b) > 0.5})
    assert not moved, f"{name} at {width} px, {how}: the rows moved by {moved} px"
    # The page still scrolls to its last row, and the space under it goes
    # away once the page scrolls up.
    page.mouse.wheel(0, -2000)
    page.wait_for_timeout(400)
    reserve = page.evaluate(
        "() => document.querySelector('[data-testid=selection-bar-reserve]')?.offsetHeight ?? 0"
    )
    assert reserve == 0, reserve


def test_the_row_keys_act_after_j_from_a_focused_button(page: Page, logged_in: str) -> None:
    """The keys x, o and i did nothing while a button of the page had the focus
    (panel 1.6.2, M5). j takes the focus to the row that it highlights."""
    path, bar_id, _stack = PAGES["alerts"]
    _open(page, logged_in, path, 1280)
    page.get_by_role("button", name="Hide acknowledged").focus()
    page.keyboard.press("j")
    focused = "() => document.activeElement?.getAttribute('data-group-key')"
    first = page.evaluate(focused)
    assert first, page.evaluate("() => document.activeElement?.outerHTML.slice(0, 200)")
    page.keyboard.press("x")
    expect(page.get_by_test_id(bar_id)).to_be_visible(timeout=_WAIT_MS)
    row = page.locator(f'[data-group-key="{first}"]')
    expect(row.get_by_role("checkbox").first).to_be_checked()
    # From a button outside the rows, x acts on the highlighted row too.
    page.get_by_role("button", name="Hide acknowledged").focus()
    page.keyboard.press("x")
    expect(page.get_by_test_id(bar_id)).to_have_count(0, timeout=_WAIT_MS)
    # Enter on a button presses the button and opens no drawer.
    page.keyboard.press("Enter")
    page.wait_for_timeout(300)
    assert page.get_by_role("dialog").count() == 0
