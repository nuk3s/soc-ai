"""The investigation page and drawer, second repair wave of the visual dogfood.

A line of the meta line started with a dot (AL2-08), the step bar wrapped to a
line that started with an arrow (CI2-15), and on a phone the campaign strip
stood between the top bar and the verdict (CI-42).

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# Each dot of the meta line: whether it starts a line, and whether it shows. A
# dot left of a box that clips does not show. ``cut`` counts the other
# characters that such a box cuts.
_DOTS = """e => {
  const box = [...e.querySelectorAll('*')].find((x) => getComputedStyle(x).overflowX === 'clip');
  const left = box ? box.getBoundingClientRect().left : -Infinity;
  const glyphs = [];
  const walk = document.createTreeWalker(e, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    for (let i = 0; i < n.data.length; i++) {
      if (!n.data[i].trim()) continue;
      const r = document.createRange();
      r.setStart(n, i);
      r.setEnd(n, i + 1);
      const b = r.getBoundingClientRect();
      const dot = n.data[i] === '\\u00b7';
      glyphs.push({ dot, left: b.left, right: b.right, y: b.top + b.height / 2 });
    }
  }
  return {
    dots: glyphs.flatMap((g, i) =>
      g.dot ? [{ starts: Math.abs(g.y - glyphs[i - 1].y) > 8, shows: g.right > left + 0.5 }] : [],
    ),
    cut: glyphs.filter((g) => !g.dot && g.left < left - 0.5).length,
  };
}"""

# The steps of the strip in order: the top of each, and whether an arrow comes
# before its words.
_STEPS = """e => [...e.querySelectorAll('li')].map((li) => {
  const words = li.querySelector('span').getBoundingClientRect();
  const arrow = li.querySelector(':scope > svg');
  return { top: words.top, before: !!arrow && arrow.getBoundingClientRect().left < words.left };
})"""


def _ids(page: Page, base: str, *, campaign: bool = False) -> list[str]:
    """The ids of complete investigations of the demo."""
    rows = page.request.get(f"{base}/api/v1/investigations?limit=100").json()["rows"]
    ids = [r["id"] for r in rows if r["status"] == "complete" and r["kind"] == "suricata"]
    if campaign:
        read = (page.request.get(f"{base}/api/v1/investigations/{i}").json() for i in ids)
        ids = [r["id"] for r in read if r.get("campaign")]
    assert ids
    return ids


def _sized(page: Page, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    page.wait_for_function("w => window.innerWidth === w", arg=width)


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_no_line_of_the_meta_line_starts_with_a_dot(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    _sized(page, width)
    started = 0
    for inv_id in _ids(page, base)[:4]:
        for path in (f"/investigation/{inv_id}", f"/alerts?range=30d&drawer={inv_id}"):
            open_page(page, f"{base}/app{path}")
            meta = page.get_by_test_id("investigation-meta")
            expect(meta).to_be_visible(timeout=_WAIT_MS)
            found = meta.evaluate(_DOTS)
            assert len(found["dots"]) >= 2, (path, found)
            # A dot inside a line shows, a dot at a line start does not, and
            # the box cuts no word.
            for dot in found["dots"]:
                assert dot["shows"] is not dot["starts"], (path, found)
            assert found["cut"] == 0, (path, found)
            started += sum(d["starts"] for d in found["dots"])
    if width < 640:
        assert started, "no meta line wrapped, so the test measured nothing"


@pytest.mark.parametrize("width", [360, 390])
def test_no_line_of_the_step_bar_starts_with_an_arrow(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    _sized(page, width)
    open_page(page, f"{base}/app/investigation/{_ids(page, base)[0]}")
    strip = page.get_by_test_id("flow-strip")
    expect(strip).to_be_visible(timeout=_WAIT_MS)
    steps = strip.evaluate(_STEPS)
    assert len({round(s["top"]) for s in steps}) > 1, steps
    assert not any(s["before"] for s in steps), steps


@pytest.mark.parametrize("width", [390, 639, 640, 1280])
def test_the_campaign_strip_follows_the_brief_on_a_phone_only(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    _sized(page, width)
    inv_id = _ids(page, base, campaign=True)[0]
    open_page(page, f"{base}/app/investigation/{inv_id}")
    strip = page.get_by_test_id("investigation-campaign")
    expect(strip).to_have_count(1, timeout=_WAIT_MS)
    expect(strip).to_be_visible()
    at = strip.bounding_box()
    brief = page.get_by_test_id("investigation-brief").bounding_box()
    chip = (
        page.get_by_test_id("investigation-answer").locator("[data-verdict]").first.bounding_box()
    )
    assert at
    assert brief
    assert chip
    if width < 640:
        assert at["y"] >= brief["y"] + brief["height"], (at, brief)
        assert chip["y"] <= 844 * 0.55, chip
    else:
        # NEGATIVE CONTROL: the campaign leads the page where it has room.
        assert at["y"] + at["height"] <= brief["y"], (at, brief)
