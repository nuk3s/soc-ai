"""The rows of Alerts, measured in a browser (second visual dogfood of 1.6.2).

* AL2-05: the flow of a compact row broke after its arrow beside a warning mark.
* AL2-09: at 390 px the shield of a true positive stood alone on a line.
* AL2-14: the notes of the verdict column ended in a line of one word.
* WK2-13: "+1" started a line at 390 px. The words of the count stay on one line.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.alerts_view import set_density
from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# The rows whose shield starts under the last line of the name.
_LONE_SHIELDS = """t => [...t.querySelectorAll('[data-testid=alert-name]')].flatMap(e => {
  const shield = e.parentElement.querySelector('[data-testid=threat-mark]').getBoundingClientRect();
  const range = document.createRange();
  range.selectNodeContents(e);
  const last = [...range.getClientRects()].pop();
  return shield.top < last.bottom && shield.bottom > last.top ? [] : [e.textContent];
})"""

# The rows whose shield covers the last word, or ends past the box of the name.
_MISPLACED_SHIELDS = """t => [...t.querySelectorAll('[data-testid=alert-name]')].flatMap(e => {
  const shield = e.parentElement.querySelector('[data-testid=threat-mark]').getBoundingClientRect();
  const range = document.createRange();
  range.selectNodeContents(e);
  const last = [...range.getClientRects()].pop();
  const box = e.parentElement.getBoundingClientRect();
  return shield.left >= last.right && shield.right <= box.right + 0.5 ? [] : [e.textContent];
})"""

# The widths of the lines of a text.
_LINES = """e => {
  const range = document.createRange();
  range.selectNodeContents(e);
  const lines = new Map();
  for (const r of range.getClientRects()) {
    const top = Math.round(r.top);
    const [left, right] = lines.get(top) || [r.left, r.right];
    lines.set(top, [Math.min(left, r.left), Math.max(right, r.right)]);
  }
  return [...lines.entries()].sort((a, b) => a[0] - b[0]).map(([, [l, r]]) => r - l);
}"""


def _name(i: int) -> str:
    """A name whose last word ends at another place of the line for each row."""
    return f"ET SCAN Web App Scan with {'a' * (i + 1)} request in progress"


def _open(page: Page, base: str, width: int, over: dict[str, Any]) -> None:
    """Open Alerts with 24 true positive rows of one alert, each with ``over``."""

    def rows(route: Route) -> None:
        response = route.fetch()
        body = response.json()
        first = {
            **body["groups"][0],
            "count": 1,
            "verdict": "true_positive",
            "conf": 0.8,
            "invId": "INV-ROW",
            "inherited": False,
            "fallback": False,
            "triaging": False,
            "muted": False,
            "windowVerdict": "true_positive",
            "windowConf": 0.8,
            "windowInvId": "INV-ROW",
            "verdictCounts": {"true_positive": 1},
            "lastAttempt": None,
            "src": "192.0.2.176",
            "dst": "198.51.100.161",
            "verdictSrc": None,
            "verdictDst": None,
            "windowSrc": None,
            "windowDst": None,
            "host": "so-sensor-1",
            "srcCount": 1,
            "siblings": [],
            "siblingCount": 0,
            **over,
        }
        body["groups"] = [{**first, "id": f"row-{i}", "name": _name(i)} for i in range(24)]
        route.fulfill(response=response, json=body)

    page.route(re.compile(r"/api/v1/alerts\?"), rows)
    page.set_viewport_size({"width": width, "height": 900})
    open_page(page, f"{base}/app/alerts?range=30d")
    expect(page.get_by_test_id("alert-name")).to_have_count(24, timeout=_WAIT_MS)


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_the_shield_shares_a_line_with_a_word(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack["base_url"], width, {})
    table = page.get_by_test_id("alerts-table")
    assert table.evaluate(_LONE_SHIELDS) == [], width
    assert table.evaluate(_MISPLACED_SHIELDS) == [], width


def test_the_shield_adds_no_line_to_a_compact_name(page: Page, demo_mode_stack: dict) -> None:
    """The name of a compact row takes the width of its text. A name with room stays on one line."""
    _open(page, demo_mode_stack["base_url"], 1440, {})
    set_density(page, "Compact density")
    expect(page.get_by_test_id("alert-reason")).to_have_count(0)
    for i in range(6):
        assert len(page.get_by_test_id("alert-name").nth(i).evaluate(_LINES)) == 1, _name(i)
    table = page.get_by_test_id("alerts-table")
    assert table.evaluate(_LONE_SHIELDS) == []
    assert table.evaluate(_MISPLACED_SHIELDS) == []


@pytest.mark.parametrize("width", [1280, 1440])
def test_a_warning_leaves_the_flow_of_a_compact_row_on_one_line(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    opposite = {"kind": "suricata", "verdict": "false_positive", "conf": 0.9, "invId": "INV-2"}
    siblings = [{**opposite, "name": f"Rule {i}"} for i in range(3)]
    _open(page, demo_mode_stack["base_url"], width, {"siblings": siblings, "siblingCount": 3})
    set_density(page, "Compact density")
    chips = page.get_by_test_id("same-flow-chip")
    expect(chips.first).to_have_attribute("data-tone", "warning")
    expect(page.get_by_test_id("alert-reason")).to_have_count(0)
    tops = page.get_by_test_id("flow-badge").evaluate_all(
        "es => es.map(e => [...e.children].map(c => Math.round(c.getBoundingClientRect().bottom)))"
    )
    assert len(tops) == 24
    assert [t for t in tops if max(t) - min(t) > 3] == [], width


@pytest.mark.parametrize(("width", "compact"), [(390, False), (1440, False), (1440, True)])
def test_the_count_of_the_other_sources_stays_on_one_line(
    page: Page, demo_mode_stack: dict, width: int, compact: bool
) -> None:
    _open(page, demo_mode_stack["base_url"], width, {"srcCount": 6})
    if compact:
        set_density(page, "Compact density")
        expect(page.get_by_test_id("alert-reason")).to_have_count(0)
    count = page.get_by_text("5 more sources", exact=True)
    expect(count).to_have_count(24)
    assert len(count.first.evaluate(_LINES)) == 1
    table = page.get_by_test_id("alerts-table")
    assert table.evaluate("e => e.scrollWidth - e.clientWidth") <= 1


def test_no_note_of_the_verdict_column_ends_in_one_word(page: Page, demo_mode_stack: dict) -> None:
    over = {
        "verdictCounts": {"true_positive": 1, "needs_more_info": 1},
        "lastAttempt": {"id": "INV-F", "status": "error", "ago": "14m"},
    }
    _open(page, demo_mode_stack["base_url"], 1440, over)
    row = page.get_by_test_id("alert-row-row-0")
    notes = [
        row.get_by_test_id("verdict-mix-line"),
        row.get_by_text("last retry failed 14m ago", exact=True),
    ]
    for note in notes:
        lines = note.evaluate(_LINES)
        assert len(lines) >= 2, lines
        assert lines[-1] >= 0.5 * max(lines), lines
    for count in ("1 true positive,", "1 needs more info"):
        assert len(notes[0].get_by_text(count, exact=True).evaluate(_LINES)) == 1, count
