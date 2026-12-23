"""The time filter of each page in a browser (bulk plan, decision 45; lane D2).

Each page with a page window opens on the default of decision 45:

    Needs you      all time        Hosts          7 days
    Alerts         24 hours        Host detail    24 hours
    Investigations as before       Entity         24 hours
    Hunts          7 days          Notifications  24 hours
    Campaigns      all time        Status         30 days
    Backtest       all time

A custom window lives in the address, so a reload keeps it: the address still
names the window, and the filter shows the custom window with no preset
pressed. Runs only under ``-m browser``, after ``npm run build``.

Decision 45 keeps the default of Investigations "as now": 24 hours, and 30
days in the demo, where the seeded records are older. The browser stack runs
the demo. Alerts opens the demo at 30 days too, with its first read (outside
review 2, A5): the server marks the page of the demo, so the first render
knows it.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_FROM = "2026-11-01T00:00"
_TO = "2026-11-08T12:00"
# The address that the demo fixtures hold and that no machine holds.
_ENTITY = "162.243.103.246"


def _get(base: str, path: str) -> Any:
    with urllib.request.urlopen(f"{base}{path}", timeout=15) as resp:
        return json.loads(resp.read() or b"null")


def _pages(base: str) -> list[tuple[str, str, str]]:
    """(name, path, default preset) of each page with a page window."""
    rows = _get(base, "/api/v1/hosts?limit=200")["rows"]
    jump = next(r for r in rows if r["name"] == "jump01")
    return [
        ("needs-you", "/needs-you", "all"),
        # The demo opens Alerts on 30 days with the first read (A5).
        ("alerts", "/alerts", "30d"),
        # "As now": the demo opens the list on 30 days (impliedRange).
        ("investigations", "/investigations", "30d"),
        ("hunts", "/hunts", "7d"),
        ("campaigns", "/campaigns", "all"),
        ("hosts", "/hosts", "7d"),
        ("host", f"/hosts/{quote(jump['key'], safe='')}", "24h"),
        ("entity", f"/entity/{_ENTITY}", "24h"),
        ("notifications", "/notifications", "24h"),
        ("status", "/operate", "30d"),
        ("backtest", "/backtest", "all"),
    ]


def _segments(page: Page) -> Any:
    """The preset segments of the time filter of the page."""
    segments = page.get_by_test_id("time-segments").first
    expect(segments).to_be_visible(timeout=_WAIT_MS)
    return segments


def test_each_page_opens_on_the_default_of_decision_45(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 1000})
    alert_reads: list[str] = []
    page.on(
        "request",
        lambda req: alert_reads.append(req.url) if "/api/v1/alerts?" in req.url else None,
    )
    for name, path, default in _pages(base):
        alert_reads.clear()
        page.goto(f"{base}/app{path}", wait_until="networkidle")
        segments = _segments(page)
        if name == "alerts":
            # A plain landing on an empty window can widen the list after its
            # first read. The first read is the default of the page.
            assert alert_reads, "the Alerts page read no alert list"
            first = parse_qs(urlparse(alert_reads[0]).query)
            assert first.get("range") == [default], (name, alert_reads[0])
            continue
        pressed = segments.locator("button[aria-pressed='true']")
        expect(pressed).to_have_count(1, timeout=_WAIT_MS)
        assert pressed.inner_text().strip() == default, (name, pressed.inner_text())


def test_a_custom_window_stays_in_the_address_after_a_reload(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 1000})
    for name, path, _default in _pages(base):
        sep = "&" if "?" in path else "?"
        page.goto(
            f"{base}/app{path}{sep}range=custom&from={_FROM}&to={_TO}",
            wait_until="networkidle",
        )
        _segments(page)
        page.reload(wait_until="networkidle")
        segments = _segments(page)
        query = parse_qs(urlparse(page.url).query)
        assert query.get("range") == ["custom"], (name, page.url)
        assert query.get("from") == [_FROM], (name, page.url)
        assert query.get("to") == [_TO], (name, page.url)
        # The filter shows the custom window: no preset is pressed, and the
        # custom control states the two bounds.
        expect(segments.locator("button[aria-pressed='true']")).to_have_count(0)
        expect(segments.get_by_role("button", name="Custom date range")).to_contain_text(
            "to", timeout=_WAIT_MS
        )


def test_the_host_page_reads_the_window_of_30_days(page: Page, demo_mode_stack: dict) -> None:
    """A preset that the toggle of 24h and 7d did not offer."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 1000})
    reads: list[str] = []
    page.on(
        "request",
        lambda req: reads.append(req.url) if "/activity?" in req.url else None,
    )
    host = next(p for n, p, _ in _pages(base) if n == "host")
    page.goto(f"{base}/app{host}?range=30d", wait_until="networkidle")
    expect(page.get_by_test_id("kpi-alerts")).to_contain_text(
        "Alerts raised · Last 30d", timeout=_WAIT_MS
    )
    assert reads, "the host page read no activity"
    assert "since" in parse_qs(urlparse(reads[-1]).query), reads[-1]


@pytest.mark.parametrize("width", [390, 1280])
def test_the_custom_range_menu_and_apply_stay_inside_the_window(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """Review M2, range R2C-06: the menu hung from the left edge of the filter.

    On Notifications and Status the filter sits at the right of the header,
    so the menu ended 57 px and 23 px past the window and cut Apply.
    """
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 900})
    for path in ("/notifications", "/operate"):
        page.goto(f"{base}/app{path}", wait_until="networkidle")
        segments = _segments(page)
        segments.get_by_role("button", name="Custom date range").click()
        menu = page.get_by_test_id("custom-range-menu")
        expect(menu).to_be_visible(timeout=_WAIT_MS)
        apply = menu.get_by_role("button", name="Apply")
        box = menu.bounding_box()
        apply_box = apply.bounding_box()
        assert box and apply_box, path
        assert box["x"] >= 0, (path, width, box)
        assert box["x"] + box["width"] <= width, (path, width, box)
        assert apply_box["x"] + apply_box["width"] <= width, (path, width, apply_box)
        page.keyboard.press("Escape")
