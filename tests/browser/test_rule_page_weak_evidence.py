"""The page of a rule with weak evidence only (lane rule-page, NY2-06).

The page told the analyst to read the samples first, and its one filled button
was the write with no undo. The samples start below the window. The warning
stands above the acknowledge, and its link brings the samples into view.

The demo story holds no rule with weak evidence only, so the test takes the
checked group out of the answer of the server. It presses no button that
writes. Runs only under ``-m browser``.
"""

from __future__ import annotations

from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.test_rule_decision_page import DROPBOX, _get, _open, _rule

pytestmark = pytest.mark.browser

_WAIT_MS = 20000

_FILL = "(el) => getComputedStyle(el).backgroundColor"
# True when the top of the element is inside the scroll box of the page.
_IN_VIEW = """(el) => {
  const box = document.querySelector('main').getBoundingClientRect();
  const top = el.getBoundingClientRect().top;
  return top >= box.top && top < box.bottom;
}"""


def _weak_only(route: Route) -> None:
    answer = route.fetch()
    detail: dict[str, Any] = answer.json()
    detail["confident"] = {**detail["confident"], "count": 0, "reasons": []}
    detail["samples"] = [s for s in detail["samples"] if s["group"] == "weak"]
    detail["plans"] = []
    detail["planKnown"] = False
    route.fulfill(response=answer, json=detail)


@pytest.mark.parametrize(("width", "height"), [(1440, 900), (390, 844)])
def test_weak_evidence_only_gives_the_samples_before_the_write(
    page: Page, demo_mode_stack: dict, width: int, height: int
) -> None:
    base = demo_mode_stack["base_url"]
    rule = _rule(_get(base, "/api/v1/needs-you/items"), DROPBOX)
    page.set_viewport_size({"width": width, "height": height})
    path = f"/needs-you/rule/{rule['id']}"
    page.route(f"**/api/v1/rule-decisions/{rule['id']}", _weak_only)
    _open(page, base, path)

    write = page.get_by_test_id("rule-acknowledge")
    expect(write).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("rule-weak-first")).to_have_text(
        "soc-ai is not sure of these verdicts. Read the samples first."
    )
    # The acknowledge has the look of the other choices.
    other = page.get_by_test_id("rule-leave-open")
    assert write.evaluate(_FILL) == other.evaluate(_FILL)
    link = page.get_by_role("link", name="Read the samples first.")
    link_box, write_box = link.bounding_box(), write.bounding_box()
    assert link_box is not None and write_box is not None
    assert link_box["y"] + link_box["height"] <= write_box["y"]

    samples = page.get_by_test_id("rule-group-weak-samples")
    assert samples.evaluate(_IN_VIEW) is False
    address = page.url
    link.click()
    expect(page.locator("#rule-samples-weak")).to_be_focused(timeout=_WAIT_MS)
    page.wait_for_function(
        f"() => ({_IN_VIEW})(document.querySelector('[data-testid=\"rule-group-weak-samples\"]'))",
        timeout=_WAIT_MS,
    )
    assert page.url == address


def test_checked_evidence_keeps_the_filled_acknowledge(page: Page, demo_mode_stack: dict) -> None:
    """NEGATIVE CONTROL: the real rule has two checked false positives."""
    base = demo_mode_stack["base_url"]
    rule = _rule(_get(base, "/api/v1/needs-you/items"), DROPBOX)
    _open(page, base, f"/needs-you/rule/{rule['id']}")
    write = page.get_by_test_id("rule-acknowledge")
    expect(write).to_be_visible(timeout=_WAIT_MS)
    assert write.evaluate(_FILL) != page.get_by_test_id("rule-leave-open").evaluate(_FILL)
    expect(page.get_by_test_id("rule-weak-first")).to_have_count(0)
