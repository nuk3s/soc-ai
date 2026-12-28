"""The brief of an investigation on a phone (dogfood 2026-12-24, CI-42 and CI-43).

At 390 px the buttons stood between the title and the verdict. The meta line
under the title wrapped between a dot and the words after it.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# Each dot of the meta line that is not on the line of the character after it.
_HANGING_DOTS = """e => {
  const chars = [];
  const walk = document.createTreeWalker(e, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    for (let i = 0; i < n.data.length; i++) {
      if (!n.data[i].trim()) continue;
      const r = document.createRange();
      r.setStart(n, i);
      r.setEnd(n, i + 1);
      const b = r.getBoundingClientRect();
      chars.push([n.data[i], b.top + b.height / 2]);
    }
  }
  const dots = chars.flatMap(([c], i) => (c === '\\u00b7' ? [i] : []));
  const alone = (i) => !chars[i + 1] || Math.abs(chars[i][1] - chars[i + 1][1]) > 8;
  return { dots: dots.length, hanging: dots.filter(alone).length };
}"""


def _complete(page: Page, base: str) -> list[str]:
    """The ids of six complete investigations of the demo."""
    rows = page.request.get(f"{base}/api/v1/investigations?limit=100").json()["rows"]
    ids = [r["id"] for r in rows if r["status"] == "complete" and r["kind"] == "suricata"]
    assert len(ids) >= 6
    return ids[:6]


@pytest.mark.parametrize("width", [360, 390])
def test_no_line_of_the_meta_line_ends_with_a_dot(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    for inv_id in _complete(page, base):
        for path in (f"/investigation/{inv_id}", f"/alerts?range=30d&drawer={inv_id}"):
            page.goto(f"{base}/app{path}", wait_until="networkidle")
            meta = page.get_by_test_id("investigation-meta")
            expect(meta).to_be_visible(timeout=_WAIT_MS)
            found = meta.evaluate(_HANGING_DOTS)
            assert found["dots"] >= 2, found
            assert found["hanging"] == 0, (path, found, meta.inner_text())


@pytest.mark.parametrize("width", [360, 390, 640, 1280])
def test_the_verdict_stands_above_the_buttons_on_a_phone(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{base}/app/investigation/{_complete(page, base)[0]}", wait_until="networkidle")
    bar = page.get_by_test_id("verdict-toolbar")
    expect(bar).to_have_count(1, timeout=_WAIT_MS)
    buttons = bar.bounding_box()
    answer = page.get_by_test_id("investigation-answer")
    chip = answer.locator("[data-verdict]").first.bounding_box()
    assert buttons
    assert chip
    if width < 640:
        assert chip["y"] + chip["height"] < buttons["y"], (chip, buttons)
        assert chip["y"] + chip["height"] <= 844 * 0.7, chip
    else:
        # NEGATIVE CONTROL: the buttons stay in the head where they have room.
        assert buttons["y"] + buttons["height"] < chip["y"], (chip, buttons)
    over = page.evaluate(
        "() => { const m = document.querySelector('main'); return m.scrollWidth - m.clientWidth; }"
    )
    assert over <= 0, over


@pytest.mark.parametrize("width", [360, 390, 640, 1280])
@pytest.mark.parametrize("layout", ["page", "drawer"])
def test_the_menu_button_and_its_list_stay_in_the_text_column(
    page: Page, demo_mode_stack: dict, width: int, layout: str
) -> None:
    """The menu button wrapped and stood 10 px left of the text (CI-42)."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    inv_id = _complete(page, base)[0]
    path = f"/investigation/{inv_id}" if layout == "page" else f"/alerts?range=30d&drawer={inv_id}"
    page.goto(f"{base}/app{path}", wait_until="networkidle")
    more = page.get_by_test_id("investigation-more")
    expect(more).to_be_visible(timeout=_WAIT_MS)
    text = page.get_by_test_id("investigation-meta").bounding_box()
    button = more.bounding_box()
    assert text
    assert button
    assert button["x"] >= text["x"] - 0.5, (button, text)
    # The words of the first quiet button start at the text column too.
    if layout == "drawer" or width < 640:
        first = page.get_by_test_id("verdict-toolbar").locator("button").first.bounding_box()
        assert first
        assert abs(first["x"] + 10 - text["x"]) <= 1.5, (first, text)
    more.click()
    found = page.get_by_role("menu", name="More actions")
    expect(found).to_be_visible()
    page.wait_for_timeout(400)
    box = found.bounding_box()
    assert box
    assert box["x"] >= 0, box
    assert box["x"] + box["width"] <= width, box
