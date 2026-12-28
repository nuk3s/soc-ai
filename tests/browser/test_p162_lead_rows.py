"""The Leads panel, the lead page, and the dismiss form in a real browser (visual dogfood of 1.6.2).

The line of the select box, the growth of a text area, the width of a chip,
and the ends of a wrapped line need a layout. The tests answer the lead routes
themselves.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, expect

from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 20000
_WIDTHS = [360, 390, 768, 1024, 1440, 1920]

_NOW = datetime.now(UTC).isoformat()
_HUNT = {
    "id": "H-P162",
    "status": "error",
    "outcome": "failed",
    "outcome_label": "Could not run",
    "threat_findings": 0,
    "steps": 5,
    "elapsed_sec": 3,
    "started_at": _NOW,
    "started_by": "auto-hunt",
    "answer": "",
    "not_checked": [],
    "cause": "The hunt could not read the grid.",
}
_LEAD: dict[str, Any] = {
    "id": 9162,
    "status": "hunting",
    "formed_at": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
    "updated_at": _NOW,
    "entities": [["host", "192.0.2.10"]],
    "machine_names": {},
    "kinds": ["alert", "above_baseline"],
    "kind_labels": ["alert", "rate spiked"],
    "weight_at_formation": 1.0,
    "weight_now": 0.4,
    "weight_by_kind": [],
    "scope_count": 1,
    "hunt_id": "H-P162",
    "hunt_status": "error",
    "hunt_outcome": "failed",
    "hunt_outcome_label": "Could not run",
    "hunt_answer": "",
    "hunt_not_checked": [],
    "hunt_count": 1,
    "hunt_threat_count": 0,
    "newest_hunt": _HUNT,
    "hunts": [_HUNT],
    "single_signal": True,
    "shadow": False,
    "observations": [],
    "dismissed_reason": None,
    "dismissed_note": None,
    "dismissed_by": None,
    "dismissed_at": None,
    "dismiss_reasons": ["known_change", "other"],
    "decisions": [],
    "related": [],
    "promoted_findings": [],
    "investigation_id": None,
    "campaign": None,
}
_COUNTS = {"needs_decision": 1, "in_progress": 0, "closed": 11, "fleet_condition": 0, "all": 15}


@pytest.fixture
def base(page: Page, bar_stack: dict[str, Any]) -> str:
    """A signed-in console that holds one lead, whose hunt stopped."""

    def answer(pattern: str, body: Any) -> None:
        page.route(
            pattern,
            lambda route: route.fulfill(content_type="application/json", body=json.dumps(body)),
        )

    answer("**/api/v1/leads?**", [_LEAD])
    answer("**/api/v1/leads/counts**", _COUNTS)
    answer("**/api/v1/hunts/leads/9162", _LEAD)
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, str(bar_stack["base_url"]), bar_stack["manifest"])
    return str(bar_stack["base_url"])


def _box(target: Locator) -> dict[str, float]:
    found = target.bounding_box()
    assert found is not None
    return dict(found)


def _open_leads(page: Page, base: str) -> Locator:
    page.goto(f"{base}/app/hunts?tab=leads", wait_until="domcontentloaded")
    row = page.get_by_test_id("lead-9162")
    expect(row).to_be_visible(timeout=_WAIT_MS)
    return row


@pytest.mark.parametrize("width", _WIDTHS)
def test_the_select_box_stands_on_the_line_of_the_title(page: Page, base: str, width: int) -> None:
    """The box stood beside the filters when they wrapped (HHC-36, WK-22)."""
    page.set_viewport_size({"width": width, "height": 900})
    _open_leads(page, base)
    # One read for the two boxes: a line over the panel can still wrap.
    found = page.get_by_test_id("leads-strip").evaluate(
        """panel => {
             const title = panel.querySelector('[data-testid="leads-title"]')
               .getBoundingClientRect();
             const box = panel.querySelector('[data-testid="leads-select-all"] [role="checkbox"]')
               .getBoundingClientRect();
             return { apart: Math.abs((title.top + title.bottom) / 2 - (box.top + box.bottom) / 2),
                      left: box.right <= title.left }; }"""
    )
    assert found["apart"] <= 2
    assert found["left"]


def test_the_chip_of_a_stopped_hunt_fits_its_column(page: Page, base: str) -> None:
    """HHC-18, D-22: "Hunt stopped" takes one line in the state column."""
    chip = _open_leads(page, base).get_by_test_id("lead-status")
    expect(chip).to_have_text("Hunt stopped")
    column = _box(chip.locator("xpath=.."))
    size = _box(chip)
    assert size["x"] + size["width"] <= column["x"] + column["width"]
    assert size["height"] <= 24


_NOTE = "The change CHG-1042 of the storage team moved the nightly copy to this host. " * 4


@pytest.mark.parametrize("width", [360, 390, 1024, 1440])
def test_the_note_of_a_dismissal_grows_to_four_lines(page: Page, base: str, width: int) -> None:
    """WK-21: a field of one line showed the last words of the note only."""
    page.set_viewport_size({"width": width, "height": 900})
    row = _open_leads(page, base)
    row.get_by_role("button", name="Dismiss: ").click()
    note = row.get_by_label("Note")
    assert _box(note)["height"] == 28
    note.fill(_NOTE)
    shown = note.evaluate(
        """e => { const s = getComputedStyle(e);
             return { lines: (e.clientHeight - parseFloat(s.paddingTop)
                               - parseFloat(s.paddingBottom))
                        / parseFloat(s.lineHeight),
                      hidden: e.scrollHeight - e.clientHeight }; }"""
    )
    # Four lines at most. A shorter note shows whole, and a longer one scrolls.
    assert 1 < shown["lines"] <= 4
    assert shown["hidden"] <= 1 or shown["lines"] == 4
    frame, field = _box(row), _box(note)
    assert field["x"] + field["width"] <= frame["x"] + frame["width"]
    note.fill("")
    assert _box(note)["height"] == 28


@pytest.mark.parametrize("width", [360, 390, 768, 1024, 1440])
def test_the_buttons_of_the_dismiss_form_share_a_line(page: Page, base: str, width: int) -> None:
    """HHC-52: Cancel stood alone under the note."""
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/leads/9162", wait_until="domcontentloaded")
    page.get_by_role("button", name="Dismiss", exact=True).click(timeout=_WAIT_MS)
    tops = page.get_by_test_id("lead-next").evaluate(
        """aside => [...aside.querySelectorAll('button')]
             .filter(b => ['Confirm dismiss', 'Cancel'].includes(b.textContent.trim()))
             .map(b => b.getBoundingClientRect().top)"""
    )
    assert len(tops) == 2
    assert tops[0] == tops[1]


# The separators that show at an end of a line. A separator that its box clips
# does not show.
_LOOSE_DOTS_JS = """line => {
  const leaves = [];
  const walk = document.createTreeWalker(line, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const text = walk.currentNode.textContent.trim();
    if (!text) continue;
    const range = document.createRange();
    range.selectNodeContents(walk.currentNode);
    const node = walk.currentNode.parentElement;
    for (const rect of range.getClientRects()) leaves.push({ text, rect, node });
  }
  const clipped = ({ rect, node }) => {
    for (let e = node; e; e = e.parentElement) {
      if (['clip', 'hidden'].includes(getComputedStyle(e).overflowX)
          && rect.right <= e.getBoundingClientRect().left + 1) return true;
      if (e === line) return false;
    }
    return false;
  };
  const words = leaves.filter(l => l.text !== '·');
  return leaves.filter(l => l.text === '·' && !clipped(l)).filter(dot => {
    const same = words.filter(w => w.rect.top < dot.rect.bottom && dot.rect.top < w.rect.bottom);
    return !same.some(w => w.rect.right <= dot.rect.left + 1)
      || !same.some(w => w.rect.left >= dot.rect.right - 1);
  }).length;
}"""


@pytest.mark.parametrize("width", [360, 390, 430, 520, 768, 1440])
def test_no_line_of_the_lead_facts_ends_with_a_separator(page: Page, base: str, width: int) -> None:
    """HHC-52: a wrap left a separator at the end of a line."""
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/leads/9162", wait_until="domcontentloaded")
    line = page.get_by_test_id("lead-meta-line")
    expect(line).to_contain_text("The weight fell to 0.40.", timeout=_WAIT_MS)
    expect(line).to_contain_text("·")
    assert line.evaluate(_LOOSE_DOTS_JS) == 0
    scoring = page.get_by_test_id("lead-scoring-toggle")
    assert _box(scoring)["x"] >= _box(line)["x"]


@pytest.mark.parametrize("width", [360, 390, 768, 1440])
def test_the_scoring_control_stands_at_its_separator(page: Page, base: str, width: int) -> None:
    """The padding of the button added to the gap after its separator."""
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/leads/9162", wait_until="domcontentloaded")
    line = page.get_by_test_id("lead-meta-line")
    expect(line).to_contain_text("The weight fell to 0.40.", timeout=_WAIT_MS)
    # The arrow of the chevron is the ink of the button. The text of another
    # part starts at the end of the box of its separator.
    found = page.get_by_test_id("lead-scoring-toggle").evaluate(
        """button => {
             const text = e => { const r = document.createRange(); r.selectNodeContents(e);
                                 return r.getBoundingClientRect(); };
             const ink = button.querySelector('svg').firstElementChild.getBoundingClientRect();
             const dot = button.parentElement.previousElementSibling;
             const word = [...button.querySelectorAll('span')]
               .flatMap(s => [...s.childNodes]).find(n => n.nodeType === 3);
             return { apart: ink.left - dot.getBoundingClientRect().right,
                      lift: text(word).top - text(dot).top, left: ink.left }; }"""
    )
    assert abs(found["apart"]) <= 2
    assert abs(found["lift"]) <= 0.5
    # At the start of a line, the box of the line does not clip the arrow.
    assert found["left"] >= _box(line)["x"]
