"""The rows of a list keep their place on the screen while the page loads.

A line above the list that waits for its own read pushed each row down when the
read landed after the rows (pipeline repair 2026-12-27). The Needs you view of
Investigations moved by 32 px, and a press that an analyst aimed at one row hit
another row. Each test holds one read, waits for the rows, lets the read
answer, and compares the place of the first row.

The rows wait for the notices above them, with a limit. The tests of a late
notice hold its read past that limit.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.bar_seed import ACK_RUN
from tests.browser.held_reads import no_read_limit
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000
_COUNT = "**/api/v1/needs-you"
_HEALTH = "**/api/v1/health"
_GAPS = "**/api/v1/grid/gaps?*"
_NAMES = "**/api/v1/hosts/names?*"
_GAP = {
    "id": 1,
    "source": "probe",
    "plane": None,
    "started_at": "2026-12-20T10:00:00Z",
    "ended_at": "2026-12-20T13:00:00Z",
    "open": False,
    "duration_s": 10800,
    "detail": "",
    "hits_to_review": 0,
}
_GAP_ANSWER = {"since": "2026-12-20T00:00:00Z", "until": "2026-12-21T00:00:00Z", "gaps": [_GAP]}


@pytest.fixture
def base(page: Page, bar_stack: dict[str, Any]) -> str:
    url = str(bar_stack["base_url"])
    page.set_viewport_size({"width": 1600, "height": 900})
    _login(page, url, bar_stack["manifest"])
    # The page after the login still sends reads. One that starts while the next
    # page loads stays in the hold of a test, or never ends for the browser.
    page.goto("about:blank")
    return url


def _answer(route: Route, body: dict[str, Any]) -> None:
    route.fulfill(status=200, content_type="application/json", body=json.dumps(body))


def _hold(page: Page, pattern: str) -> Callable[[Callable[[Route], None]], None]:
    """Hold each request of the pattern. The result answers all, now and later."""
    held: list[Route] = []
    then: list[Callable[[Route], None]] = []

    def on(route: Route) -> None:
        if then:
            then[0](route)
        else:
            held.append(route)

    def release(answer: Callable[[Route], None]) -> None:
        assert held, f"the page sent no request of {pattern}"
        then.append(answer)
        for route in held:
            answer(route)

    no_read_limit(page)
    page.route(pattern, on)
    return release


# A list waits 2 s for the names of its machines (NAMES_WAIT_MS, lib/hostNames),
# and 1.5 s for the notices above it (NOTICE_WAIT_MS, lib/noticeWait). A slow
# machine can pass a limit while the test holds the read, so the page of the
# test has no such limit. The unit tests of the two files cover the limits.
_NAMES_LIMIT = 2000
_NOTICE_LIMIT = 1500


def _no_limit(page: Page, *limits: int) -> None:
    page.add_init_script(
        f"""(() => {{
  const real = window.setTimeout;
  const off = {json.dumps(limits)};
  window.setTimeout = (fn, ms, ...rest) => real(fn, off.includes(ms) ? 600000 : ms, ...rest);
}})()"""
    )


# The place of each row of the list: the check boxes of its rows.
_TOPS = """(boxes) => boxes.map((b) => Math.round(b.getBoundingClientRect().top * 2) / 2)"""


def _answer_names(route: Route) -> None:
    ips = parse_qs(urlsplit(route.request.url).query)["ip"]
    host = {"name": "files-server-01", "role": "file_server", "roleGuess": False}
    _answer(route, {"hosts": {ip: {"key": ip, **host} for ip in ips}})


def _without_names(route: Route) -> None:
    """The answer of the Alerts list with no names, as an older server sends it."""
    answer = route.fetch()
    route.fulfill(response=answer, json={**answer.json(), "hosts": None})


def _top(row: Locator) -> float:
    box = row.bounding_box()
    assert box is not None
    return box["y"]


def _painted(page: Page) -> None:
    """Two frames: the rows are painted, and the page took note of it."""
    page.evaluate(
        "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() =>"
        " setTimeout(r, 0))))"
    )


@pytest.mark.parametrize("answer", ["count", "failed"])
@pytest.mark.parametrize("width", [1280, 900, 390])
def test_the_count_of_the_needs_you_view_moves_no_row(
    page: Page, base: str, width: int, answer: str
) -> None:
    _no_limit(page, _NAMES_LIMIT)
    release = _hold(page, _COUNT)
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/investigations?view=needs_you&range=all", wait_until="domcontentloaded")
    row = page.get_by_test_id(f"waiting-action-{ACK_RUN}-0")
    expect(row).to_be_visible(timeout=_WAIT_MS)
    head = page.get_by_test_id("investigations-count")
    expect(head).to_be_visible()
    before = _top(row)
    with page.expect_response(_COUNT):
        if answer == "count":
            release(lambda route: route.continue_())
        else:
            release(lambda route: route.fulfill(status=503, body="{}"))
    note = page.get_by_test_id("needs-you-page-note")
    expect(note).to_contain_text("lists all" if answer == "count" else "lists every decision.")
    _painted(page)
    assert _top(row) == before


@pytest.mark.parametrize("width", [1280, 390])
@pytest.mark.parametrize("notice", ["fault", "gap"])
def test_a_late_notice_moves_no_row_of_needs_you(
    page: Page, base: str, notice: str, width: int
) -> None:
    release = _hold(page, _HEALTH if notice == "fault" else _GAPS)
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/needs-you", wait_until="domcontentloaded")
    row = page.get_by_test_id("needs-you-item").first
    expect(row).to_be_visible(timeout=_WAIT_MS)
    if notice == "gap":
        # The API of Security Onion is down on this stack, so its line comes too.
        expect(page.get_by_test_id("needs-you-fault")).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    before = _top(row)
    if notice == "fault":
        release(lambda route: route.continue_())
    else:
        release(lambda route: _answer(route, _GAP_ANSWER))
    line = page.get_by_test_id("needs-you-fault" if notice == "fault" else "grid-gap-strip")
    expect(line).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    assert abs(_top(row) - before) <= 0.5
    # The notice stands on the screen, over the rows.
    expect(line).to_be_in_viewport()
    assert _top(line) < before


@pytest.mark.parametrize("width", [1280, 390])
@pytest.mark.parametrize(
    ("path", "list_id"),
    [("/alerts", "alerts-table"), ("/hunts?tab=hunts&range=30d", "hunts-list-scroll")],
    ids=["alerts", "hunts"],
)
def test_a_late_gap_moves_no_row_of_a_list(
    page: Page, base: str, path: str, list_id: str, width: int
) -> None:
    _no_limit(page, _NAMES_LIMIT)
    release = _hold(page, _GAPS)
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app{path}", wait_until="domcontentloaded")
    row = page.get_by_test_id(list_id).get_by_role("checkbox").nth(1)
    expect(row).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    before = _top(row)
    release(lambda route: _answer(route, _GAP_ANSWER))
    line = page.get_by_test_id("grid-gap-strip")
    expect(line).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    assert abs(_top(row) - before) <= 0.5
    expect(line).to_be_in_viewport()


def test_a_notice_that_lands_before_the_rows_leaves_the_page_at_its_top(
    page: Page, base: str
) -> None:
    """The page scrolls for rows on the screen only. A list opens at its head."""
    release = _hold(page, "**/api/v1/needs-you/items*")
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{base}/app/needs-you", wait_until="domcontentloaded")
    expect(page.get_by_test_id("needs-you-fault")).to_be_visible(timeout=_WAIT_MS)
    release(lambda route: route.continue_())
    expect(page.get_by_test_id("needs-you-item").first).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    assert page.locator("#main-content").evaluate("(el) => el.scrollTop") == 0


@pytest.mark.parametrize("width", [1280, 390])
@pytest.mark.parametrize(
    ("path", "list_id"),
    [("/alerts", "alerts-table"), ("/investigations?range=all", "investigations-table")],
    ids=["alerts", "investigations"],
)
def test_the_names_of_the_machines_come_with_the_rows(
    page: Page, base: str, path: str, list_id: str, width: int
) -> None:
    """The names landed after the rows, and each row below a wrapped flow moved."""
    _no_limit(page, _NAMES_LIMIT)
    # The list of Alerts carries the names. Without them, the page asks for them.
    page.route("**/api/v1/alerts?*", _without_names)
    release = _hold(page, _NAMES)
    page.set_viewport_size({"width": width, "height": 900})
    with page.expect_request(_NAMES, timeout=_WAIT_MS):
        page.goto(f"{base}/app{path}", wait_until="domcontentloaded")
    _painted(page)
    boxes = page.get_by_test_id(list_id).get_by_role("checkbox")
    # The head of the list holds one box, and no row is on the screen.
    assert boxes.count() <= 1
    release(_answer_names)
    expect(boxes.nth(1)).to_be_visible(timeout=_WAIT_MS)
    first = boxes.evaluate_all(_TOPS)
    if width == 1280:
        expect(page.get_by_test_id("host-label").first).to_be_visible()
    page.wait_for_load_state("networkidle")
    _painted(page)
    assert boxes.evaluate_all(_TOPS) == first


# Write down each place of the first row, of the title and of the scroll, one
# time for each frame that shows the row. A place that does not change is one
# entry of the list.
_WATCH = """(row) => {
  window.__places = [];
  const look = () => {
    const el = document.querySelector(row);
    if (el) {
      const at = [el, document.querySelector('#main-content h1')].map(
        (e) => Math.round(e.getBoundingClientRect().top * 2) / 2);
      at.push(document.getElementById('main-content').scrollTop);
      const text = JSON.stringify(at);
      if (window.__places.at(-1) !== text) window.__places.push(text);
    }
    requestAnimationFrame(look);
  };
  look();
}"""
_NEEDS_YOU_ROW = "[data-testid=needs-you-item]"
_ALERT_ROW = "[data-testid^=alert-row-]"
_HUNT_ROW = "[data-testid=hunt-row]"


def _places(page: Page) -> list[str]:
    _painted(page)
    places: list[str] = page.evaluate("() => window.__places")
    return places


class _Gaps:
    """The answers of the read of the gaps: held while closed."""

    def __init__(self, page: Page) -> None:
        self.closed = False
        self.gaps: list[dict[str, Any]] = [_GAP]
        self.held: list[Route] = []
        no_read_limit(page)
        page.route(_GAPS, self._on)

    def _on(self, route: Route) -> None:
        if self.closed:
            self.held.append(route)
        else:
            _answer(route, {**_GAP_ANSWER, "gaps": self.gaps})

    def open(self) -> None:
        self.closed = False
        assert self.held, "the page sent no read of the gaps"
        for route in self.held:
            self._on(route)
        self.held = []


@pytest.mark.parametrize(
    ("path", "row", "rows_read", "pattern", "line_id"),
    [
        ("/needs-you", _NEEDS_YOU_ROW, "/needs-you/items", _HEALTH, "needs-you-fault"),
        ("/needs-you", _NEEDS_YOU_ROW, "/needs-you/items", _GAPS, "grid-gap-strip"),
        ("/alerts", _ALERT_ROW, "/alerts?", _GAPS, "grid-gap-strip"),
        ("/hunts?tab=hunts&range=30d", _HUNT_ROW, "/hunts?", _GAPS, "grid-gap-strip"),
    ],
    ids=["needs-you-fault", "needs-you-gap", "alerts-gap", "hunts-gap"],
)
def test_a_notice_comes_with_the_rows_and_nothing_moves(
    page: Page, base: str, path: str, row: str, rows_read: str, pattern: str, line_id: str
) -> None:
    """The rows wait for the notice, so no row and no button above it moves."""
    _no_limit(page, _NAMES_LIMIT, _NOTICE_LIMIT)
    release = _hold(page, pattern)
    page.set_viewport_size({"width": 1280, "height": 900})
    with page.expect_response(lambda r: f"/api/v1{rows_read}" in r.url, timeout=_WAIT_MS):
        page.goto(f"{base}/app{path}", wait_until="domcontentloaded")
    page.evaluate(_WATCH, row)
    _painted(page)
    expect(page.locator(row)).to_have_count(0)
    if pattern == _GAPS:
        release(lambda route: _answer(route, _GAP_ANSWER))
    else:
        release(lambda route: route.continue_())
    expect(page.locator(row).first).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id(line_id)).to_be_visible()
    page.wait_for_load_state("networkidle")
    places = _places(page)
    assert len(places) == 1, places
    assert json.loads(places[0])[2] == 0


@pytest.mark.parametrize(
    ("path", "row"),
    [("/alerts?range=30d", _ALERT_ROW), ("/hunts?tab=hunts&range=30d", _HUNT_ROW)],
    ids=["alerts", "hunts"],
)
def test_a_press_on_the_time_filter_moves_nothing_under_a_strip(
    page: Page, base: str, path: str, row: str
) -> None:
    """The strip left the page while its read loaded, and the page scrolled when
    it came back. The next press then hit another control."""
    _no_limit(page, _NAMES_LIMIT, _NOTICE_LIMIT)
    gaps = _Gaps(page)
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{base}/app{path}", wait_until="domcontentloaded")
    expect(page.locator(row).first).to_be_visible(timeout=_WAIT_MS)
    strip = page.get_by_test_id("grid-gap-strip")
    expect(strip).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_load_state("networkidle")
    _painted(page)
    page.evaluate(_WATCH, row)
    segment = page.get_by_test_id("time-segments").first.get_by_role(
        "button", name="7d", exact=True
    )
    before = _top(segment)
    gaps.closed = True
    with page.expect_request(_GAPS):
        segment.click()
    _painted(page)
    expect(strip).to_be_visible()
    gaps.open()
    page.wait_for_load_state("networkidle")
    places = _places(page)
    assert len(places) == 1, places
    assert _top(segment) == before


@pytest.mark.parametrize("first", ["late strip", "scroll", "no scroll"])
def test_a_late_strip_moves_no_row_after_back(page: Page, base: str, first: str) -> None:
    """The restore of the scroll place wrote the old place over the scroll of
    the strip, and the rows moved."""
    _no_limit(page, _NAMES_LIMIT)
    gaps = _Gaps(page)
    gaps.closed = first == "late strip"
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{base}/app/alerts", wait_until="domcontentloaded")
    row = page.locator(_ALERT_ROW).first
    expect(row).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    if gaps.closed:
        gaps.open()
    strip = page.get_by_test_id("grid-gap-strip")
    expect(strip).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    if first == "scroll":
        page.mouse.move(640, 600)
        page.mouse.wheel(0, 150)
        page.wait_for_function("() => document.getElementById('main-content').scrollTop === 150")
        _painted(page)
    page.locator('a[href="/app/investigations"]').first.click()
    page.wait_for_url("**/app/investigations*")
    expect(page.get_by_test_id("investigations-count")).to_be_visible(timeout=_WAIT_MS)
    gaps.closed = True
    page.go_back()
    expect(row).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    before = _top(row)
    gaps.open()
    expect(strip).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    assert abs(_top(row) - before) <= 0.5


def test_the_scroll_of_a_late_strip_is_not_the_place_of_the_page(page: Page, base: str) -> None:
    """A reload with no gap opened the page 54 px down, with its title above
    the view."""
    gaps = _Gaps(page)
    gaps.closed = True
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{base}/app/hunts?tab=hunts&range=30d", wait_until="domcontentloaded")
    row = page.locator(_HUNT_ROW).first
    expect(row).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    gaps.open()
    expect(page.get_by_test_id("grid-gap-strip")).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    main = page.locator("#main-content")
    assert main.evaluate("(el) => el.scrollTop") > 0
    gaps.gaps = []
    page.reload(wait_until="domcontentloaded")
    expect(row).to_be_visible(timeout=_WAIT_MS)
    _painted(page)
    assert main.evaluate("(el) => el.scrollTop") == 0
