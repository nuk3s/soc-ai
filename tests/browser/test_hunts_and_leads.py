"""The pill of a lead and the fact line of a hunt in a real browser (lane hunts-and-leads).

HHC2-02: the pill "Hunt found no threat" is longer than each other pill of a
lead row. It takes 140 px on one line, and the state column has 128 px. So it
wraps to two lines at a space, and no word is cut. The tests answer the lead
routes themselves.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

from typing import Any

import pytest
from playwright.sync_api import Page, expect

from tests.browser.test_p162_lead_rows import (  # noqa: F401 - base is a fixture
    _HUNT,
    _LEAD,
    _LOOSE_DOTS_JS,
    _WAIT_MS,
    _box,
    _open_leads,
    base,
)

pytestmark = pytest.mark.browser

_CLEAN = {
    "status": "complete",
    "outcome": "clean",
    "outcome_label": "No threat found",
    "answer": "No malicious indication: the hunt read 1 record.",
    "cause": "",
}


# The hunt stated a threat, and an investigation gave it the verdict false positive.
_CLEARED = {
    **_CLEAN,
    "outcome": "no_threat_confirmed",
    "outcome_label": "No threat confirmed",
    "answer": "Suspicious: the hunt read 1 record.",
}


def _answer_with_a_clean_hunt(page: Page, result: dict[str, str] = _CLEAN) -> None:
    hunt = {**_HUNT, **result}
    lead = {
        **_LEAD,
        "hunt_status": "complete",
        "hunt_outcome": result["outcome"],
        "hunt_outcome_label": result["outcome_label"],
        "hunt_answer": result["answer"],
        "newest_hunt": hunt,
        "hunts": [hunt],
        "true_positive_alerts": 1,
    }
    page.route("**/api/v1/leads?**", lambda route: route.fulfill(json=[lead]))
    page.route("**/api/v1/hunts/leads/9162", lambda route: route.fulfill(json=lead))


@pytest.mark.parametrize(
    ("result", "words"),
    [(_CLEAN, "Hunt found no threat"), (_CLEARED, "No threat confirmed")],
    ids=["clean", "cleared"],
)
@pytest.mark.parametrize("width", [390, 768, 1440])
def test_the_longer_pill_stays_in_its_column_with_whole_words(
    page: Page,
    base: str,  # noqa: F811
    width: int,
    result: dict[str, str],
    words: str,
) -> None:
    _answer_with_a_clean_hunt(page, result)
    page.set_viewport_size({"width": width, "height": 900})
    chip = _open_leads(page, base).get_by_test_id("lead-status")
    expect(chip).to_have_text(words, timeout=_WAIT_MS)
    column, size = _box(chip.locator("xpath=..")), _box(chip)
    assert size["x"] + size["width"] <= column["x"] + column["width"]
    # Two lines at most. The text overflows no box, so no word is cut.
    assert size["height"] <= 40
    assert chip.evaluate("e => [e, ...e.children].every(c => c.scrollWidth <= c.clientWidth + 1)")


def test_the_lead_page_states_the_verdict_under_the_result_of_the_hunt(
    page: Page,
    base: str,  # noqa: F811
) -> None:
    _answer_with_a_clean_hunt(page)
    page.goto(f"{base}/app/leads/9162", wait_until="domcontentloaded")
    expect(page.get_by_test_id("lead-true-positive-alerts")).to_have_text(
        "1 alert of this lead has a true positive verdict.", timeout=_WAIT_MS
    )
    expect(page.get_by_test_id("lead-status")).to_have_attribute("data-tone", "neutral")


@pytest.mark.parametrize("width", [360, 390, 430, 768, 1440])
def test_no_line_of_the_hunt_facts_ends_with_a_separator(
    page: Page, demo_mode_stack: dict[str, Any], width: int
) -> None:
    """HHC-52: a wrap left a separator at the end of a line of the hunt page."""
    url = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    hunts = page.request.get(f"{url}/api/v1/hunts").json()
    lead_hunt = next(h for h in hunts if h["kind"] == "lead" and h["status"] == "complete")
    page.goto(f"{url}/app/hunts/{lead_hunt['id']}", wait_until="domcontentloaded")
    line = page.get_by_test_id("hunt-meta")
    expect(line).to_contain_text("Lead hunt", timeout=_WAIT_MS)
    expect(line).to_contain_text("·")
    assert line.evaluate(_LOOSE_DOTS_JS) == 0
