"""The rows of Needs you and the shared Row in a browser (lane needs-you-rows).

At 390 px the marks of a true positive took four lines above the sentence, and
one digit of the wait changed the layout of the right column (NY-26). The open
evidence and the fold of the decided rows started 40 px left of the headline
(NY-20). The check boxes were the 13 px boxes of the browser, and the ring of a
link had square corners (WK-16). A highlighted row had a rail and no frame
(WK-15). At 1920 px a headline was about 1,270 px wide (WK-29).

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from playwright.sync_api import Locator, Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_X = "e => e.getBoundingClientRect().x"
# The x of the first letter: a link and its box can start at two places.
_TEXT_X = """e => { const r = document.createRange(); r.selectNodeContents(e);
  return r.getClientRects()[0].x; }"""


def _open(page: Page, stack: dict, width: int, height: int = 900) -> None:
    page.set_viewport_size({"width": width, "height": height})
    open_page(page, f"{stack['base_url']}/app/needs-you")
    expect(page.get_by_test_id("needs-you-item").first).to_be_visible(timeout=_WAIT_MS)


def _true_positive(page: Page) -> Locator:
    return page.locator(
        "[data-testid=needs-you-item][data-type=investigation]",
        has=page.locator("[data-testid=needs-you-item-marks] [data-verdict=true_positive]"),
    ).first


@pytest.mark.parametrize("width", [390, 1440])
def test_the_marks_take_two_lines_at_most(page: Page, demo_mode_stack: dict, width: int) -> None:
    _open(page, demo_mode_stack, width, 844)
    # The verdict and the impact, then the confidence and the authorization. The
    # heading states the severity (P-07 of 1.7.0-rc2).
    rows = (
        page.get_by_test_id("needs-you-item-marks")
        .filter(has=page.locator("[data-verdict=true_positive]"))
        .filter(visible=True)
    )
    expect(rows.filter(has=page.get_by_test_id("needs-you-item-beyond")).first).to_be_visible()
    for marks in rows.all():
        # A mark of 20 px and a mark of 18 px on one line differ by 1 px at the top.
        found = marks.evaluate(
            """e => { const marks = [...e.children].flatMap(line => [...line.children]);
                 const mid = marks.map(c => { const r = c.getBoundingClientRect();
                 return r.top + r.height / 2; }).sort((a, b) => a - b);
                 return [marks.length,
                   mid.filter((y, i) => i === 0 || y - mid[i - 1] > 6).length]; }"""
        )
        assert found[0] >= 3, found
        assert found[1] == 2, found


@pytest.mark.parametrize("width", [390, 1440])
def test_the_wait_stands_before_the_time_on_one_line(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """P-07 of 1.7.0-rc2 puts both on line 1. One digit of the wait moves neither."""
    _open(page, demo_mode_stack, width)
    row = _true_positive(page)
    age = row.get_by_test_id("needs-you-item-age")
    time = row.get_by_test_id("needs-you-item-event")
    for words in ("Waits for 1 day", "Waits for 30 days"):
        age.evaluate("(e, words) => { e.textContent = words; }", words)
        wait, event = age.bounding_box(), time.bounding_box()
        assert wait and event
        assert wait["x"] + wait["width"] <= event["x"], (words, wait, event)
        middle = [box["y"] + box["height"] / 2 for box in (wait, event)]
        assert abs(middle[0] - middle[1]) <= 3, (words, wait, event)


def test_the_evidence_and_the_fold_start_in_the_column_of_the_headline(
    page: Page, demo_mode_stack: dict
) -> None:
    # One decision of this browser session whose item the list does not hold.
    now = datetime.now(UTC)
    receipt = {
        "key": "investigation:gone",
        "row": "investigation:gone",
        "headline": "A decided item",
        "href": "/investigation/gone",
        "sentence": "analyst1 closed this item.",
        "at": now.isoformat(),
        "undo": None,
    }
    stored = json.dumps(json.dumps([receipt]))
    page.add_init_script(
        "const d = new Date().toISOString().slice(0, 10);"
        # The receipts belong to the user of the session (lib/sessionReceipts.ts).
        "sessionStorage.setItem('soc-ai.needsYou.decidedBy', 'anonymous');"
        f"sessionStorage.setItem('soc-ai.needsYou.decided.' + d, {stored});"
    )
    _open(page, demo_mode_stack, 1440)
    row = _true_positive(page)
    head = row.get_by_test_id("needs-you-item-title").evaluate(_TEXT_X)
    row.get_by_test_id("needs-you-item-expand").click()
    evidence = row.locator("[data-row-detail] h5", has_text="Cited evidence")
    expect(evidence).to_be_visible(timeout=_WAIT_MS)
    assert abs(evidence.evaluate(_TEXT_X) - head) <= 1
    fold = page.get_by_test_id("needs-you-decided")
    fold.locator("summary").click()
    decided = fold.get_by_test_id("needs-you-decided-item").get_by_role("link").first
    assert abs(decided.evaluate(_TEXT_X) - head) <= 1


def test_the_check_box_and_the_rings_have_the_look_of_the_console(
    page: Page, demo_mode_stack: dict
) -> None:
    _open(page, demo_mode_stack, 1440)
    for name in ("needs-you-select", "needs-you-group-select"):
        box = page.get_by_test_id(name).first
        size = box.bounding_box()
        assert size and (size["width"], size["height"]) == (16, 16), (name, size)
        assert box.get_attribute("role") == "checkbox"
    # Space toggles the box from the keyboard.
    box = page.get_by_test_id("needs-you-select").first
    box.focus()
    page.keyboard.press("Space")
    expect(box).to_have_attribute("aria-checked", "true")
    page.keyboard.press("Space")
    expect(box).to_have_attribute("aria-checked", "false")
    radius = "e => parseFloat(getComputedStyle(e).borderTopLeftRadius)"
    flows = page.get_by_role("link", name="How this flows")
    title = _true_positive(page).get_by_test_id("needs-you-item-title").get_by_role("link")
    assert flows.evaluate(radius) > 0
    assert title.evaluate(radius) > 0


def test_a_highlighted_row_has_a_frame_and_a_rail(page: Page, demo_mode_stack: dict) -> None:
    _open(page, demo_mode_stack, 1440)
    row = page.get_by_test_id("needs-you-item").first
    shadow = "e => getComputedStyle(e).boxShadow"
    # NEGATIVE CONTROL: a row at rest has no frame.
    assert "inset" not in row.evaluate(shadow)
    page.keyboard.press("j")
    expect(row).to_have_attribute("data-active", "true")
    assert "1px inset" in row.evaluate(shadow)
    expect(row.get_by_test_id("row-rail")).to_be_visible()


def test_a_headline_is_80_characters_wide_at_most_at_1920(
    page: Page, demo_mode_stack: dict
) -> None:
    _open(page, demo_mode_stack, 1920, 1080)
    over = page.get_by_test_id("needs-you-item-title").evaluate_all(
        """all => all.map(e => {
             const probe = document.createElement('span');
             probe.style.cssText = 'position:absolute;width:80ch';
             e.appendChild(probe);
             const limit = probe.getBoundingClientRect().width;
             probe.remove();
             return e.getBoundingClientRect().width - limit; })"""
    )
    assert over and max(over) <= 1, over


@pytest.mark.parametrize("width", [390, 1440, 1920])
@pytest.mark.parametrize(
    "path", ["/needs-you", "/hunts?tab=leads", "/campaigns", "/entity/203.0.113.246"]
)
def test_each_list_of_the_shared_row_fits(
    page: Page, demo_mode_stack: dict, path: str, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{demo_mode_stack['base_url']}/app{path}")
    # The body of a Row: the headline box is in the second cell of its grid.
    expect(page.locator("main li").first).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    over = page.evaluate(
        "Math.max(document.documentElement.scrollWidth - innerWidth,"
        " document.querySelector('main').scrollWidth - document.querySelector('main').clientWidth)"
    )
    assert over <= 1, f"{path} at {width} px scrolls sideways by {over} px"


def test_the_close_starts_in_the_column_of_the_text_at_390(
    page: Page, demo_mode_stack: dict
) -> None:
    """The quiet close has a line of its own on a phone, and its label stood 10 px right (NY-27)."""
    _open(page, demo_mode_stack, 390, 844)
    row = page.get_by_test_id("needs-you-item").filter(
        has=page.get_by_test_id("needs-you-item-close")
    )
    step = row.first.get_by_test_id("needs-you-item-action")
    close = row.first.get_by_test_id("needs-you-item-close")
    below = close.evaluate("e => e.getBoundingClientRect().y") - step.evaluate(
        "e => e.getBoundingClientRect().bottom"
    )
    assert below >= 0, below
    assert abs(close.evaluate(_TEXT_X) - step.evaluate(_X)) <= 1.5
