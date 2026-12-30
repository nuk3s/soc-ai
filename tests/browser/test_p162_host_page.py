"""The host page and the Hosts list in a narrow window (dogfood of 1.6.2).

WK-24: at 360 px the chip column of the Work box took a third of the line, and
a line with no chip stood in a column of its own. HHC-50: at 390 px the column
Work, which explains the order of the Hosts list, was off the screen.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

from itertools import pairwise

import pytest
from playwright.sync_api import Page, expect

from tests.browser.quiet_page import open_page
from tests.browser.still_page import HOST_READS, boxes, wait_until_still

pytestmark = pytest.mark.browser

_WAIT_MS = 15000


def _open(page: Page, stack: dict, path: str, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    open_page(page, f"{stack['base_url']}/app{path}")


def _machine_with_a_threat_line(page: Page, stack: dict) -> str:
    """The page of a machine with a true positive that waits: a line with a chip."""
    rows = page.request.get(f"{stack['base_url']}/api/v1/hosts?limit=200").json()["rows"]
    waits = [r for r in rows if (r.get("waiting") or {}).get("count")]
    assert waits, "no machine of the demo has a true positive that waits"
    return str(waits[0]["href"])


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_the_work_lines_use_the_width_of_the_box(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, _machine_with_a_threat_line(page, demo_mode_stack), width)
    work = page.get_by_test_id("host-situation")
    chip = work.get_by_test_id("situation-threat").first
    expect(chip).to_be_visible(timeout=_WAIT_MS)
    wait_until_still(page, *HOST_READS)
    line = work.locator("li", has=page.get_by_test_id("situation-threat")).first
    texts = work.get_by_test_id("situation-text").all()
    items = work.get_by_role("listitem").all()
    found = boxes(work, chip, line.get_by_test_id("situation-text"), *texts, *items)
    whole, mark, text = found[:3]
    if width < 480:
        assert mark["y"] + mark["height"] <= text["y"] + 1, (mark, text)
        # Each line, with a chip or with none, starts at the edge of the list.
        for start in found[3 : 3 + len(texts)]:
            assert abs(start["x"] - whole["x"]) <= 1, (start, whole)
        # The lines stand further apart than a chip from its own text.
        inner = text["y"] - (mark["y"] + mark["height"])
        for above, below in pairwise(found[3 + len(texts) :]):
            assert below["y"] - (above["y"] + above["height"]) > inner + 2, (above, below, inner)
    else:
        # NEGATIVE CONTROL: with room, the chip and the text stand in two columns.
        assert text["x"] >= mark["x"] + mark["width"], (mark, text)
        assert mark["y"] < text["y"] + text["height"], (mark, text)


@pytest.mark.parametrize("width", [360, 390, 700, 768, 1100, 1440])
def test_the_work_of_a_machine_is_in_view_on_the_hosts_list(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, "/hosts", width)
    panel = page.get_by_test_id("hosts-table-scroll")
    work = panel.locator("[data-testid^='machine-findings-']")
    expect(work.first).to_be_visible(timeout=_WAIT_MS)
    [edge] = boxes(panel)
    for cell in work.all():
        right = cell.evaluate(
            """e => { const r = document.createRange(); r.selectNodeContents(e);
                 return Math.max(...[...r.getClientRects()].map(b => b.right)); }"""
        )
        assert right <= edge["x"] + edge["width"], (cell.inner_text(), right, edge)
    # NEGATIVE CONTROL: the column stays where the panel shows it.
    head = page.get_by_role("columnheader", name="Work")
    expect(head).to_have_count(0 if width < 768 else 1)
