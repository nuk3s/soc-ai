"""The buttons of the graph panels on a phone (WK-04, returned part of lane hunt-page).

The zoom buttons lay on the drawing. At 360 and 390 px they covered two labels
of the Peers map. In a narrow panel they now have a row of their own.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

from typing import Any

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

# The box of the buttons, the box of the drawing, and each label that the
# buttons cover.
_COVER = """() => {
  const canvas = document.querySelector('[data-testid=graph-canvas]');
  const bar = document.querySelector('[data-testid=graph-toolbar]')
    || canvas.querySelector('button[aria-label="Zoom in"]').parentElement;
  const b = bar.getBoundingClientRect();
  const c = canvas.getBoundingClientRect();
  const labels = [...canvas.querySelectorAll('.react-flow__node *')]
    .filter((e) => e.childElementCount === 0 && e.textContent.trim());
  return {
    labels: labels.length,
    inCanvas: canvas.contains(bar),
    barBottom: b.bottom,
    canvasTop: c.top,
    sideways: b.left < c.left - 1 || b.right > c.right + 1,
    covered: labels.filter((e) => {
      const r = e.getBoundingClientRect();
      return r.left < b.right && r.right > b.left && r.top < b.bottom && r.bottom > b.top;
    }).map((e) => e.textContent),
  };
}"""


def _measure(page: Page) -> dict[str, Any]:
    canvas = page.get_by_test_id("graph-canvas").first
    expect(canvas).to_be_visible(timeout=_WAIT_MS)
    expect(canvas.locator(".react-flow__node").first).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_timeout(700)
    place: dict[str, Any] = page.evaluate(_COVER)
    assert place["labels"] > 1, place
    return place


def _check(place: dict[str, Any], width: int) -> None:
    if width < 640:
        assert place["covered"] == [], place
        assert place["barBottom"] <= place["canvasTop"] + 1, place
        assert not place["sideways"], place
    else:
        # NEGATIVE CONTROL: a wide panel keeps the buttons on the drawing.
        assert place["inCanvas"], place


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_the_buttons_cover_no_label_of_the_peers_map(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    rows = page.request.get(f"{base}/api/v1/hosts?limit=200").json()["rows"]
    checked = 0
    for row in rows:
        if row["name"] not in ("ws-it-02", "hv01.demo.example.com"):
            continue
        page.goto(f"{base}/app{row['href']}", wait_until="networkidle")
        _check(_measure(page), width)
        checked += 1
    assert checked > 0


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_the_buttons_cover_no_label_of_the_hunt_map_and_the_entity_map(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    hunts = page.request.get(f"{base}/api/v1/hunts").json()
    for hunt in hunts:
        if hunt["status"] != "complete":
            continue
        report = page.request.get(f"{base}/api/v1/hunts/{hunt['id']}").json()
        if any(f["hosts"] for f in report["findings"]):
            page.goto(f"{base}/app/hunts/{hunt['id']}", wait_until="networkidle")
            break
    else:
        pytest.fail("no hunt with a map")
    _check(_measure(page), width)
    investigation = next(iter(demo_mode_stack["fixtures"]["investigations"]))["id"]
    page.goto(f"{base}/app/investigation/{investigation}", wait_until="networkidle")
    scope = page.get_by_role("button", name="Entity scope").first
    expect(scope).to_be_visible(timeout=_WAIT_MS)
    if scope.get_attribute("aria-expanded") == "false":
        scope.click()
    _check(_measure(page), width)
