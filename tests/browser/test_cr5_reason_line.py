"""The reason line of each row of Needs you in a browser (decision P-08).

The API gives one sentence for each row in ``reasonShort``, and the console prints it. This
test reads the two together, because a lead row printed the state of its hunt while the API
held the right sentence. Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Any

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
# A count of the citations, the state of a hunt, and a time stamp at the start of a line.
_NO_REASON = re.compile(
    r"\bcites?\b|\bcitations?\b|\blookups?\b.*\bverdict\b"
    r"|\bhunt of the lead\b|\bhunt (?:reads?|ran|runs|ended|waits|has|is)\b"
    r"|\bno hunt\b|\bwaits? on (?:a|your) decision\b"
    r"|^\d{4}-\d{2}-\d{2}|^\d{1,2}:\d{2}",
    re.IGNORECASE,
)
_LABELS = {"why": "Why:", "open": "Open:"}


@pytest.mark.parametrize(
    "line",
    [
        "The verdict cites 3 records.",
        "The hunt of the lead ended with no answer.",
        "The lead waits on a decision.",
        "2026-12-28 17:49 UTC: the host sent data.",
        "17:49 the host sent data.",
    ],
)
def test_control_the_pattern_finds_a_line_that_is_no_reason(line: str) -> None:
    assert _NO_REASON.search(line)


@pytest.mark.parametrize("width", [1440, 390])
def test_the_reason_line_of_each_row_is_the_reason_of_the_api(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    with urllib.request.urlopen(f"{base}/api/v1/needs-you/items", timeout=20) as answer:
        items: list[dict[str, Any]] = json.load(answer)["items"]
    page.set_viewport_size({"width": width, "height": 900 if width > 600 else 844})
    open_page(page, f"{base}/app/needs-you")
    rows = page.get_by_test_id("needs-you-item")
    expect(rows.first).to_be_visible(timeout=_WAIT_MS)

    seen = {"investigation": 0, "campaign": 0, "lead": 0}
    for item in items:
        if item["type"] not in seen:
            continue  # A rule and the alert groups state their count, and no reason.
        row = page.locator(f'[id="queue-{item["type"]}-{item["id"]}"]')
        line = row.get_by_test_id("needs-you-item-reason")
        expect(line).to_have_count(1)
        text = " ".join((line.text_content() or "").split())
        assert text == f"{_LABELS[item['reasonShortLabel']]} {item['reasonShort']}", item["id"]
        assert not _NO_REASON.search(item["reasonShort"]), text
        assert text[-1] in ".?!" and ".." not in text, text
        seen[item["type"]] += 1
    assert min(seen.values()) >= 1 and seen["lead"] >= 2, seen
    assert page.get_by_test_id("needs-you-item-reason").count() == sum(seen.values())


def test_a_lead_row_states_what_soc_ai_observed(page: Page, demo_mode_stack: dict) -> None:
    """The line states one observation of the lead, as the page of the lead lists it."""
    base = demo_mode_stack["base_url"]
    observed = {
        str(row["lead_id"]): set()
        for row in demo_mode_stack["fixtures"]["tables"]["entity_observations"]
        if row.get("lead_id")
    }
    for row in demo_mode_stack["fixtures"]["tables"]["entity_observations"]:
        if row.get("lead_id"):
            observed[str(row["lead_id"])].add(" ".join(str(row["summary"]).split()))
    open_page(page, f"{base}/app/needs-you")
    leads = page.locator('[data-testid="needs-you-item"][data-type="lead"]')
    expect(leads.first).to_be_visible(timeout=_WAIT_MS)
    for row in leads.all():
        lead_id = (row.get_attribute("id") or "").rpartition("-")[2]
        line = " ".join((row.get_by_test_id("needs-you-item-reason").text_content() or "").split())
        said = line.removeprefix("Why: ")
        assert line.startswith("Why: ")
        assert any(summary.startswith(said) for summary in observed[lead_id]), (lead_id, said)
