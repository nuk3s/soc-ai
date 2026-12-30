"""The Hosts table and the peers of a host in a narrow window (WK2-09, WK-04).

At 390 px a full scroll of the Hosts table left no row with a name, and the
labels of the peer map were 4 px high.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Locator, Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000


def _open(page: Page, stack: dict, path: str, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    open_page(page, f"{stack['base_url']}/app{path}")


def _box(locator: Locator) -> dict[str, float]:
    box = locator.bounding_box()
    assert box
    return dict(box)


@pytest.mark.parametrize("width", [390, 768, 1000])
def test_the_name_stays_in_view_after_a_sideways_scroll(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, "/hosts", width)
    row = page.locator("[data-testid^='machine-row-agent']").first
    expect(row).to_be_visible(timeout=_WAIT_MS)
    box = page.get_by_test_id("hosts-table-scroll")
    expect(page.get_by_test_id("hosts-table-scroll-cue")).to_be_visible(timeout=_WAIT_MS)
    box.evaluate("e => { e.scrollLeft = e.scrollWidth; }")
    assert box.evaluate("e => e.scrollLeft") > 0
    edge = _box(box)
    name = row.locator("[data-testid^='machine-link-']")
    head = page.get_by_role("columnheader", name=re.compile("^Host"))
    for el in (name, head):
        at = _box(el)
        assert at["x"] >= edge["x"] - 1, (at, edge)
        assert at["x"] + at["width"] <= edge["x"] + edge["width"], (at, edge)
    # The pinned cell is opaque and stands over the cells that pass under it.
    cell = row.locator("td").first
    assert not re.search(
        r"rgba\(.*, 0\)", cell.evaluate("e => getComputedStyle(e).backgroundColor")
    )
    assert cell.evaluate(
        """e => { const r = e.getBoundingClientRect();
             const y = r.top + r.height / 2;
             return [0.3, 0.7, 0.95].every(f =>
               e.contains(document.elementFromPoint(r.left + r.width * f, y))); }"""
    )
    # The pinned column leaves room for the other columns.
    assert _box(cell)["width"] <= 0.5 * edge["width"]
    # The last column is in view, and a press on it opens the host.
    last = row.locator("td").last
    href = str(name.get_attribute("href"))
    hit = last.evaluate(
        """e => { const r = e.getBoundingClientRect();
             return document.elementFromPoint(r.left + 3, r.top + 3).closest('a')
               ?.getAttribute('href'); }"""
    )
    assert hit == href, "a middle click on the last cell opens no host"
    corner = _box(last)
    page.mouse.click(corner["x"] + 3, corner["y"] + 3)
    page.wait_for_url(f"**{href}*", timeout=_WAIT_MS)


def _host_with_peers(page: Page, stack: dict) -> str:
    """The page of a machine whose activity holds a peer in the last 7 days."""
    base = stack["base_url"]
    rows = page.request.get(f"{base}/api/v1/hosts?limit=50&sort=events").json()["rows"]
    for row in rows:
        got = page.request.get(f"{base}/api/v1/dossiers/{row['primary_ip']}/activity?range=7d")
        if got.ok and got.json().get("peers"):
            return str(row["href"])
    raise AssertionError("no machine of the demo has a peer")


@pytest.mark.parametrize("width", [390, 1440])
def test_the_peers_have_a_list_that_a_phone_can_read(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, _host_with_peers(page, demo_mode_stack) + "?range=7d", width)
    graph = page.get_by_test_id("host-peer-graph")
    expect(graph.get_by_test_id("graph-canvas")).to_be_attached(timeout=_WAIT_MS)
    peers = graph.get_by_test_id("peer-list")
    if width >= 480:
        # NEGATIVE CONTROL: the map of a wide window has labels of full size.
        expect(peers).to_be_hidden()
        return
    expect(peers).to_be_visible()
    # The map stays above the list.
    assert _box(graph.get_by_test_id("graph-canvas"))["y"] < _box(peers)["y"]
    sizes = peers.evaluate(
        """e => [...e.querySelectorAll('a, span')]
             .map(x => parseFloat(getComputedStyle(x).fontSize))"""
    )
    assert sizes and min(sizes) >= 12, sizes
    whole = _box(graph)
    for item in peers.get_by_role("listitem").all():
        at = _box(item)
        assert at["x"] + at["width"] <= whole["x"] + whole["width"] + 1, (at, whole)
        assert item.evaluate("e => e.scrollWidth <= e.clientWidth")
