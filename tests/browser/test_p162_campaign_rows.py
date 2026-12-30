"""The stage colours of a campaign on their real grounds (lane campaign-rows, WK-10, D-15).

The unit test holds the values. This test reads the colours that the browser draws, with each
colour scheme that a browser can ask for. Runs only under ``-m browser``.
"""

from __future__ import annotations

import json
from typing import Any, Literal

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

# Each drawn stage mark with its colour and the first solid colour under it.
_MARKS = """() => {
  const ground = e => {
    for (let n = e.parentElement; n; n = n.parentElement) {
      const c = getComputedStyle(n).backgroundColor;
      if (/^rgb\\(/.test(c)) return c;
    }
    return 'rgb(0, 0, 0)';
  };
  const out = [];
  const read = (kind, sel, style, svg) => document.querySelectorAll(sel).forEach(e =>
    out.push([kind, getComputedStyle(e)[style], ground(svg ? e.closest('svg') : e)]));
  read('ladder', '[data-reached=true] > span[aria-hidden]', 'backgroundColor', false);
  read('timeline', '[data-stage=STAGE] > rect[rx]', 'fill', true);
  read('graph', '[data-testid=graph-link][data-stage=STAGE] > path:first-of-type', 'stroke', true);
  return out;
}"""


def _luminance(rgb: str) -> float:
    parts = [int(p) / 255 for p in rgb[4:-1].split(",")]
    r, g, b = (c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in parts)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _at_stage(body: dict[str, Any], stage: str) -> None:
    """Give each part of the campaign the one stage."""
    for part in (*body["members"], *body["graph"]["edges"]):
        part["stage"] = stage
    proof = next(s for s in body["ladder"] if s["reached"])
    body["ladder"] = [{**proof, "stage": stage, "heldBy": None}]
    body["stage"] = stage


@pytest.mark.parametrize("scheme", ["dark", "light"])
@pytest.mark.parametrize("stage", ["reconnaissance", "attempt", "access", "action", "movement"])
def test_each_stage_mark_is_3_to_1_on_its_ground(
    page: Page, demo_mode_stack: dict, stage: str, scheme: Literal["dark", "light"]
) -> None:
    def handle(route: Route) -> None:
        response = route.fetch()
        body = response.json()
        _at_stage(body, stage)
        route.fulfill(response=response, body=json.dumps(body))

    page.route("**/api/v1/campaigns/2", handle)
    page.emulate_media(color_scheme=scheme)
    page.set_viewport_size({"width": 1440, "height": 900})
    open_page(page, f"{demo_mode_stack['base_url']}/app/campaigns/2")
    expect(page.get_by_test_id("stage-ladder")).to_be_visible(timeout=15000)
    marks = page.evaluate(_MARKS.replace("STAGE", stage))
    assert {m[0] for m in marks} == {"ladder", "timeline", "graph"}
    faint = [(kind, c, g, round(_contrast(c, g), 2)) for kind, c, g in marks if _contrast(c, g) < 3]
    assert faint == []
