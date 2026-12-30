"""The layout of Needs you in a browser (lane needs-you-page, second visual dogfood).

At 390 px the right edge cut the rule name "ATTACK::Execution_Service_Creation"
in the line of the same activity (P-01). The wait of a fold line broke between "1"
and "minute" (NY2-09). A receipt broke between the name and the time of a decision
(NY2-16), and at 80 characters in a wide column (CI-49). The link "Open Status"
stood under the warning icon (SS2-16).

Each test sends its own items through the route of the list, so no test depends
on the texts of the demo. Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_LONG = "ATTACK::Execution_Service_Creation"
# How far the text of an element passes the right edge of the text column of its row.
_PAST = """(e) => {
  const r = document.createRange(); r.selectNodeContents(e);
  const right = Math.max(...[...r.getClientRects()].map((c) => c.right));
  // The note stands in the text column of the row.
  const note = e.closest('[data-testid=needs-you-item-siblings]');
  return right - note.parentElement.getBoundingClientRect().right; }"""


def _item(ident: str, title: str, **over: Any) -> dict[str, Any]:
    return {
        "type": "investigation",
        "id": ident,
        "title": title,
        "detail": "The verdict needs more info.",
        "since": "2026-08-12T10:00:00Z",
        "href": f"/investigation/{ident}",
        "stage": None,
        "verdict": "needs_more_info",
        "headline": f"The host {ident} read one page.",
        "part": "threat",
        "ageGroup": "week",
        **over,
    }


def _open(page: Page, stack: dict, items: list[dict[str, Any]], width: int) -> None:
    def answer(route: Route) -> None:
        route.fulfill(json={"items": items, "total": len(items), "unknown": []})

    page.route("**/api/v1/needs-you/items*", answer)
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{stack['base_url']}/app/needs-you")
    expect(page.get_by_test_id("needs-you-list")).to_be_visible(timeout=_WAIT_MS)


@pytest.mark.parametrize("width", [390, 1440])
def test_a_long_rule_name_of_the_same_activity_shows_whole(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    items = [
        _item("one", "ET SCAN Example", relatedGroupId="g1"),
        _item("two", _LONG, relatedGroupId="g1"),
    ]
    _open(page, demo_mode_stack, items, width)
    line = page.get_by_test_id("needs-you-item-siblings").filter(has_text=_LONG)
    name = line.get_by_text(_LONG, exact=True)
    expect(name).to_be_visible()
    assert name.evaluate(_PAST) <= 1
    assert name.evaluate(_LINES) == 1


# The count of the lines that the text of an element takes.
_LINES = """(e) => {
  const r = document.createRange(); r.selectNodeContents(e);
  const mid = [...r.getClientRects()].filter((c) => c.width > 0)
    .map((c) => c.top + c.height / 2).sort((a, b) => a - b);
  return mid.filter((y, i) => i === 0 || y - mid[i - 1] > 6).length; }"""


def test_the_longest_wait_of_a_fold_holds_one_line(page: Page, demo_mode_stack: dict) -> None:
    same = {"headline": "The evidence shows no download.", "since": datetime.now(UTC).isoformat()}
    items = [_item(f"i{n}", f"ET SCAN Example {n}", **same) for n in range(3)]
    _open(page, demo_mode_stack, items, 1440)
    wait = page.get_by_test_id("needs-you-fold-wait")
    expect(wait).to_have_text("Longest wait Under 1 minute")
    # The label and the value stand on line 1 of the row (P-07).
    assert wait.evaluate(_LINES) == 1


def _decided(page: Page, stack: dict, sentence: str, width: int) -> Locator:
    """The receipt of one stored decision in the open fold."""
    at = datetime.now(UTC).isoformat()
    receipt = {
        "key": "investigation:gone",
        "row": "investigation:gone",
        "headline": "A decided item",
        "href": "/investigation/gone",
        "sentence": sentence,
        "at": at,
        "undo": None,
    }
    page.add_init_script(
        "const d = new Date().toISOString().slice(0, 10);"
        "sessionStorage.setItem('soc-ai.needsYou.decidedBy', 'anonymous');"
        "sessionStorage.setItem('soc-ai.needsYou.decided.' + d,"
        f" {json.dumps(json.dumps([receipt]))});"
    )
    _open(page, stack, [_item("one", "ET SCAN Example")], width)
    page.get_by_test_id("needs-you-decided").locator("summary").click()
    note = page.get_by_test_id("needs-you-decided-receipt")
    expect(note).to_be_visible()
    return note


_CASE = "soc-ai opened the case Example1. The alert is attached to it and marked "
# The lines of "Decided by <name> <time>" in a receipt, and those of its clock time.
_UNIT_LINES = """(e) => {
  const walk = document.createTreeWalker(e, NodeFilter.SHOW_TEXT);
  const all = []; let text = '';
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    all.push([n, text.length]); text += n.data; }
  const lines = (from, to) => {
    const r = document.createRange();
    const at = (i) => { const [n, s] = all.filter(([, s]) => s <= i).pop(); return [n, i - s]; };
    r.setStart(...at(from)); r.setEnd(...at(to));
    const mid = [...r.getClientRects()].filter((c) => c.width > 0).map((c) => c.top + c.height / 2)
      .sort((a, b) => a - b);
    return mid.filter((y, i) => i === 0 || y - mid[i - 1] > 6).length; };
  const unit = text.indexOf('Decided by'); const clock = text.indexOf('08:39', unit);
  const end = text.indexOf('UTC', clock) + 3;
  return [lines(unit, end - 1), lines(clock, end - 1)]; }"""


@pytest.mark.parametrize("width", [390, 1440])
def test_the_name_and_the_time_of_a_decision_stay_together(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    # Each length of the sentence moves the break to another word.
    said = "Decided by analyst1 2026-12-27 08:39 UTC"
    for words in ("escalated.", "escalated and acknowledged.", "escalated and acknowledged now."):
        note = _decided(page, demo_mode_stack, f"{_CASE}{words} {said}", width)
        unit, clock = note.evaluate(_UNIT_LINES)
        # "UTC" stood alone on a line.
        assert clock == 1, words
        if width == 1440:
            assert unit == 1, words


def test_a_receipt_of_one_sentence_holds_one_line_in_a_wide_column(
    page: Page, demo_mode_stack: dict
) -> None:
    said = "analyst2 set the verdict to false positive. The verdict before was true positive."
    note = _decided(page, demo_mode_stack, said, 1440)
    assert note.locator("> span").evaluate(_LINES) == 1


def test_the_link_to_status_starts_in_the_column_of_the_fault(
    page: Page, demo_mode_stack: dict
) -> None:
    def down(route: Route) -> None:
        response = route.fetch()
        leg = {"ok": False, "detail": "refused", "kind": "refused"}
        audit = {"ok": False, "detail": "refused", "kind": "failing"}
        body = {**response.json(), "es": leg, "so": leg, "llm": leg, "audit": audit}
        route.fulfill(response=response, body=json.dumps(body))

    page.route("**/api/v1/health", down)
    _open(page, demo_mode_stack, [_item("one", "ET SCAN Example")], 1440)
    fault = page.get_by_test_id("needs-you-fault")
    expect(fault).to_be_visible(timeout=_WAIT_MS)
    text = fault.get_by_test_id("needs-you-fault-sentence").bounding_box()
    link = fault.get_by_role("link", name="Open Status").bounding_box()
    assert text and link
    # The text takes the whole line, so the link stands under it.
    assert link["y"] >= text["y"] + text["height"] - 1, (text, link)
    assert abs(text["x"] - link["x"]) <= 1, (text, link)
