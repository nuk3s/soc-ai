"""Text that runs into a neighbour or breaks inside a word (final review F16, F17).

* F16: at 1440 px the Status cell "Escalated by r.patel" of the demo
  Investigations list ran into the When cell. The demo notes above the rows of
  Needs you and Investigations sat on the left border of their panel.
* F17: at 390 px the chat header broke the name "Ask soc-ai" as "Ask soc-" and
  "ai", and an address chip broke an IP address inside an octet.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# The right edge of the text of an element against the right edge of its
# grid cell. The box of a block keeps the width of the cell while its text
# runs past it, so the check reads the text.
_PAST_CELL = """e => {
  let cell = e;
  const grid = (el) => getComputedStyle(el).gridTemplateColumns.includes('px');
  while (cell.parentElement && !grid(cell.parentElement)) {
    cell = cell.parentElement;
  }
  const text = document.createRange(); text.selectNodeContents(e);
  return text.getBoundingClientRect().right - cell.getBoundingClientRect().right;
}"""


def test_the_status_cell_keeps_the_name_of_the_person_inside(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{base}/app/investigations?range=30d", wait_until="networkidle")
    chips = page.get_by_test_id("inv-handled")
    expect(chips.first).to_contain_text("by", timeout=_WAIT_MS)
    for i in range(chips.count()):
        past = chips.nth(i).evaluate(_PAST_CELL)
        assert past <= 1, (chips.nth(i).inner_text(), past)


@pytest.mark.parametrize("path", ["/needs-you", "/investigations"])
def test_a_demo_note_keeps_the_padding_of_its_panel(
    page: Page, demo_mode_stack: dict, path: str
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{base}/app{path}", wait_until="networkidle")
    note = page.locator("[data-testid=demo-list-note], [data-testid=demo-window-note]").first
    expect(note).to_be_visible(timeout=_WAIT_MS)
    gap = note.evaluate(
        """e => {
          let box = e.parentElement;
          while (box && getComputedStyle(box).borderLeftWidth === '0px') box = box.parentElement;
          const text = document.createRange(); text.selectNodeContents(e);
          return text.getBoundingClientRect().left - (box ? box.getBoundingClientRect().left : 0);
        }"""
    )
    assert gap >= 8, gap


def test_the_chat_header_keeps_the_name_of_the_product_whole(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(f"{base}/app/needs-you", wait_until="networkidle")
    page.locator("[data-tour='ask']").click()
    title = page.get_by_test_id("ask-panel-title")
    expect(title).to_contain_text("Ask soc-ai", timeout=_WAIT_MS)
    line = title.evaluate("e => parseFloat(getComputedStyle(e).lineHeight)")
    box = title.bounding_box()
    assert box and box["height"] <= line * 1.5, (box, line)


# The panel slides in over 24 px for 240 ms. A box that the check read during the
# slide ended past the edge at 430 px, because Close ends 16 px inside the panel
# (L-12: the test failed one time under load).
_SLIDE_ENDED = "e => Promise.all(e.getAnimations().map(a => a.finished)).then(() => true)"


@pytest.mark.parametrize("width", [360, 390, 430])
def test_the_chat_header_fits_with_a_thread(page: Page, demo_mode_stack: dict, width: int) -> None:
    """The empty panel has no message count and no Clear button, so the check above
    did not see the wrap of the title. With a thread the count read "2" over
    "messages" at 390 px, and Close ended past the edge at 360 px."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{base}/app/needs-you", wait_until="networkidle")
    page.locator("[data-tour='ask']").click()
    box = page.locator("[data-ask-panel] textarea").first
    box.fill("Which machine is new?")
    box.press("Enter")
    clear = page.get_by_role("button", name="Clear conversation")
    expect(clear).to_be_visible(timeout=_WAIT_MS)
    assert page.locator("[data-ask-panel]").evaluate(_SLIDE_ENDED)
    close = page.get_by_role("button", name="Close Ask soc-ai").bounding_box()
    assert close and close["x"] + close["width"] <= width, close
    title = page.get_by_test_id("ask-panel-title")
    count = page.locator("[data-ask-panel] span", has_text=re.compile(r"^\d+ messages?$")).first
    if width < 400:
        expect(count).to_be_hidden()
    else:
        expect(count).to_be_visible()
    for part in [title] if width < 400 else [title, count]:
        line = part.evaluate("e => parseFloat(getComputedStyle(e).lineHeight)")
        size = part.bounding_box()
        assert size and size["height"] <= line * 1.5, (part.inner_text(), size, line)


def test_an_address_chip_keeps_each_address_whole(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(f"{base}/app/investigation/01DEMOPGZVMA2X3SZFE25S10GS", wait_until="networkidle")
    addresses = page.locator("[data-testid=verdict-endpoints] [data-testid^=endpoint-]")
    expect(addresses.first).to_be_visible(timeout=_WAIT_MS)
    for i in range(addresses.count()):
        lines = addresses.nth(i).evaluate(
            """e => { const r = document.createRange(); r.selectNodeContents(e);
                 return new Set([...r.getClientRects()].map(b => Math.round(b.top))).size; }"""
        )
        assert lines == 1, (addresses.nth(i).inner_text(), lines)


def test_the_older_preset_of_needs_you_keeps_one_line(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(f"{base}/app/needs-you", wait_until="networkidle")
    older = page.get_by_test_id("time-segments").locator("button", has_text="older than 30d")
    expect(older).to_be_visible(timeout=_WAIT_MS)
    lines = older.evaluate(
        """e => { const r = document.createRange(); r.selectNodeContents(e);
             return new Set([...r.getClientRects()].map(b => Math.round(b.top))).size; }"""
    )
    assert lines == 1, lines
    # The segments stay inside the window.
    box = page.get_by_test_id("time-segments").bounding_box()
    assert box and box["x"] + box["width"] <= 390, box


@pytest.mark.parametrize("width", [390, 1440])
def test_the_beyond_tag_of_needs_you_stays_inside_its_column(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """The tag was 149 px wide in a column of 128 px. It ran under the machine chip."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/needs-you", wait_until="networkidle")
    tag = page.get_by_test_id("needs-you-item-beyond").first
    expect(tag).to_be_visible(timeout=_WAIT_MS)
    past = tag.evaluate(
        """e => e.getBoundingClientRect().right -
             e.closest('[data-testid=needs-you-item-marks]').parentElement.getBoundingClientRect().right"""
    )
    assert past <= 1, past


@pytest.mark.parametrize("width", [360, 390, 640, 1024, 1440])
def test_the_beyond_chip_of_campaigns_ends_before_the_stage_bar(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """The chip was 165 px wide in a column of 96 px, and the stage bar covered it (R42)."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/campaigns", wait_until="networkidle")
    chip = page.get_by_test_id("campaign-beyond-chip").first
    expect(chip).to_be_visible(timeout=_WAIT_MS)
    row = page.locator("[data-testid^='campaign-row-']", has=chip).first
    mark = chip.bounding_box()
    stage = row.get_by_test_id("campaign-row-stage").bounding_box()
    assert mark and stage
    beside = mark["x"] + mark["width"] <= stage["x"]
    above = mark["y"] + mark["height"] <= stage["y"]
    assert beside or above, (mark, stage)
    # From 768 px the chip has a column of its own beside the stage bar.
    assert beside or width < 768, (mark, stage)
    # The words stay whole inside the chip.
    assert chip.evaluate("e => e.scrollWidth - e.clientWidth") <= 1
