"""The graph panels and the hunt page in a real browser (picture review of 1.6.3).

WK-04: the Peers map of a phone showed half of the graph on some opens. React
Flow reads the size of its panel in an observer of its own. A fit that ran
before that read placed the drawing for the first height of the panel. These
tests hold each observer back, as a busy browser does, so the old code fails
on every open.

obs-10: after Hunt again the focus fell to the body.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.quiet_page import open_page
from tests.browser.still_page import HOST_READS, boxes, wait_until_still
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# Each size read arrives 150 ms late.
_LATE_SIZES = """
const Real = window.ResizeObserver;
window.ResizeObserver = class extends Real {
  constructor(callback) {
    super((entries, observer) => setTimeout(() => callback(entries, observer), 150));
  }
};
"""

# The panel, the middle of the drawing against the middle of the panel, and
# the nodes that leave the panel.
_PLACE = """() => {
  const canvas = document.querySelector('[data-testid=graph-canvas]');
  const panel = canvas.getBoundingClientRect();
  const nodes = [...canvas.querySelectorAll('.react-flow__node')];
  const boxes = nodes.map((n) => n.getBoundingClientRect());
  const top = Math.min(...boxes.map((b) => b.top));
  const bottom = Math.max(...boxes.map((b) => b.bottom));
  return {
    nodes: boxes.length,
    shift: Math.abs((top + bottom) / 2 - (panel.top + panel.bottom) / 2),
    outside: boxes.filter((b) =>
      b.top < panel.top - 1 || b.bottom > panel.bottom + 1 ||
      b.left < panel.left - 1 || b.right > panel.right + 1).length,
  };
}"""


def _drawing_fits(page: Page) -> None:
    canvas = page.get_by_test_id("graph-canvas").first
    expect(canvas).to_be_visible(timeout=_WAIT_MS)
    expect(canvas.locator(".react-flow__node").first).to_be_visible(timeout=_WAIT_MS)
    # Longer than the late size read and the fit after it.
    page.wait_for_timeout(700)
    place = page.evaluate(_PLACE)
    assert place["nodes"] > 1, place
    assert place["outside"] == 0, place
    assert place["shift"] <= 3, place


@pytest.mark.parametrize("width", [360, 390, 768, 1440])
def test_the_peers_map_fits_its_panel_when_the_size_arrives_late(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.add_init_script(_LATE_SIZES)
    page.set_viewport_size({"width": width, "height": 844})
    rows = page.request.get(f"{base}/api/v1/hosts?limit=200").json()["rows"]
    href = next(r["href"] for r in rows if r["name"] == "ws-it-02")
    open_page(page, f"{base}/app{href}")
    _drawing_fits(page)
    wait_until_still(page, *HOST_READS)
    # The hint stands under the drawing, not on it.
    canvas, hint = boxes(
        page.get_by_test_id("graph-canvas").first, page.get_by_text("Drag to move.").first
    )
    assert hint["y"] >= canvas["y"] + canvas["height"], (canvas, hint)


@pytest.mark.parametrize("width", [390, 1440])
def test_the_hunt_map_and_the_investigation_graph_fit_their_panels(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.add_init_script(_LATE_SIZES)
    page.set_viewport_size({"width": width, "height": 844})
    hunts = page.request.get(f"{base}/api/v1/hunts").json()
    done = [h["id"] for h in hunts if h["status"] == "complete"]
    with_map = 0
    for hunt_id in done:
        report = page.request.get(f"{base}/api/v1/hunts/{hunt_id}").json()
        if not any(f["hosts"] for f in report["findings"]):
            continue
        open_page(page, f"{base}/app/hunts/{hunt_id}")
        _drawing_fits(page)
        with_map += 1
        if with_map == 2:
            break
    assert with_map > 0
    investigation = next(iter(demo_mode_stack["fixtures"]["investigations"]))["id"]
    open_page(page, f"{base}/app/investigation/{investigation}")
    # The panel opens itself when the graph holds a compromised host.
    scope = page.get_by_role("button", name="Entity scope").first
    expect(scope).to_be_visible(timeout=_WAIT_MS)
    if scope.get_attribute("aria-expanded") == "false":
        scope.click()
    _drawing_fits(page)


def test_a_touch_device_reads_the_touch_words(browser: Any, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    context = browser.new_context(
        viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True
    )
    try:
        page = context.new_page()
        rows = page.request.get(f"{base}/api/v1/hosts?limit=200").json()["rows"]
        href = next(r["href"] for r in rows if r["name"] == "ws-it-02")
        open_page(page, f"{base}/app{href}")
        expect(page.get_by_text("Drag to move. Pinch to zoom.")).to_be_visible(timeout=_WAIT_MS)
        expect(page.get_by_text("Hold Ctrl or Cmd")).to_have_count(0)
    finally:
        context.close()


def _start_answers(page: Page, status: int, body: dict[str, Any]) -> None:
    """The answer of the start of a hunt. No hunt starts."""

    def answer(route: Route) -> None:
        if route.request.method != "POST":
            route.fallback()
            return
        route.fulfill(status=status, content_type="application/json", body=json.dumps(body))

    page.route("**/api/v1/hunts/chat", answer)


def test_hunt_again_moves_the_focus_to_the_heading_of_the_new_hunt(
    page: Page, bar_stack: dict[str, Any]
) -> None:
    base = str(bar_stack["base_url"])
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, base, bar_stack["manifest"])
    hunts = page.request.get(f"{base}/api/v1/hunts").json()
    ended = [h["id"] for h in hunts if h["status"] == "complete" and h["kind"] != "lead"]
    first, second = ended[:2]
    open_page(page, f"{base}/app/hunts/{first}")
    again = page.get_by_role("button", name="Hunt again")
    heading = page.get_by_test_id("hunt-title")
    # NEGATIVE CONTROL: a hunt that a link opens takes no focus.
    expect(heading).to_be_visible(timeout=_WAIT_MS)
    expect(heading).not_to_be_focused()
    # A start that fails gives the focus back to the button.
    _start_answers(page, 503, {"detail": "The new hunt did not start."})
    again.focus()
    page.keyboard.press("Enter")
    expect(page.get_by_text("The new hunt did not start.")).to_be_visible(timeout=_WAIT_MS)
    expect(again).to_be_focused()
    # The start works. The heading of the other hunt takes the focus.
    page.unroute("**/api/v1/hunts/chat")
    _start_answers(page, 200, {"hunt_id": second})
    page.keyboard.press("Enter")
    page.wait_for_url(f"**/hunts/{second}", timeout=_WAIT_MS)
    expect(heading).to_be_focused(timeout=_WAIT_MS)
