"""The lists and the panels that lost their room in a narrow window (round 2).

The page of the Hunts list scrolled sideways into an empty area. On a host
page the sentence of an observation, the value of a fact and the name of an
account each kept a column of a few pixels, and so did the name of an
investigation and a withheld fact. The two Lead quality tables lost
their last columns under the edge of the panel, and an icon of a campaign
page stood alone on a line above its text.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Locator, Page, expect

from tests.browser.quiet_page import open_page
from tests.browser.still_page import HOST_READS, boxes, wait_until_still
from tests.browser.test_bulk_needs_you import _login

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_WIDTHS = (360, 390, 480, 640, 768, 1024, 1100, 1440)


def _open(page: Page, stack: dict, path: str, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    open_page(page, f"{stack['base_url']}/app{path}")


def _open_host(page: Page, stack: dict, name: str, width: int) -> None:
    rows = page.request.get(f"{stack['base_url']}/api/v1/hosts?limit=200").json()["rows"]
    _open(page, stack, next(r["href"] for r in rows if r["name"] == name), width)
    expect(page.get_by_test_id("host-addresses")).to_be_visible(timeout=_WAIT_MS)
    wait_until_still(page, *HOST_READS)


# Holds the read of the observations: the page sends it when ``sendLateRead`` runs.
_LATE_READ = """
  const send = window.fetch;
  let go;
  const released = new Promise(resolve => { go = resolve; });
  window.fetch = async (input, init) => {
    if (String(input?.url ?? input).includes('/hunts/observations')) await released;
    return send(input, init);
  };
  window.sendLateRead = go;
"""


def test_the_measure_waits_for_a_late_read_of_the_host_page(
    page: Page, demo_mode_stack: dict
) -> None:
    """The early place is the place that a check of two reads once took as its first."""
    page.add_init_script(_LATE_READ)
    rows = page.request.get(f"{demo_mode_stack['base_url']}/api/v1/hosts?limit=200").json()["rows"]
    href = next(r["href"] for r in rows if r["name"] == "ws-sales-02")
    _open(page, demo_mode_stack, href, 360)
    role = page.get_by_test_id("field-role")
    expect(role).to_be_visible(timeout=_WAIT_MS)
    # NEGATIVE CONTROL: the network is idle, and the page still grows or folds a part.
    [early] = boxes(role)
    page.evaluate("() => { setTimeout(window.sendLateRead, 500); }")
    wait_until_still(page, *HOST_READS)
    [settled] = boxes(role)
    assert abs(early["y"] - settled["y"]) > 12, (early, settled)


def _no_sideways_scroll(page: Page) -> None:
    over = page.locator("main").evaluate("m => m.scrollWidth - m.clientWidth")
    assert over <= 0, over


def _inside(inner: Locator, outer: Locator) -> None:
    i, o = boxes(inner, outer)
    assert i["x"] >= o["x"] - 1, (i, o)
    assert i["x"] + i["width"] <= o["x"] + o["width"] + 1, (i, o)


def _lines(locator: Locator) -> int:
    """The number of lines that the browser draws for the text."""
    return int(
        locator.evaluate(
            """e => { const r = document.createRange(); r.selectNodeContents(e);
                 return new Set([...r.getClientRects()].map(b => Math.round(b.top))).size; }"""
        )
    )


@pytest.mark.parametrize("width", _WIDTHS)
def test_the_hunts_list_scrolls_inside_its_panel(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, "/hunts?tab=hunts", width)
    rows = page.get_by_test_id("hunt-row")
    expect(rows.first).to_be_visible(timeout=_WAIT_MS)
    _no_sideways_scroll(page)
    box = page.get_by_test_id("hunts-list-scroll")
    cue = page.get_by_test_id("hunts-list-scroll-cue")
    if width < 1100:
        expect(cue).to_contain_text("Scroll it sideways")
    else:
        # NEGATIVE CONTROL: a list that fits states no scroll.
        expect(cue).to_have_count(0)
    box.evaluate("e => { e.scrollLeft = e.scrollWidth; }")
    _inside(rows.first.get_by_role("button", name="Delete hunt"), box)
    _no_sideways_scroll(page)


@pytest.mark.parametrize("width", [*_WIDTHS, 720])
def test_the_hosts_table_scrolls_inside_its_panel(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """720 px is a window of 1440 px at 200% zoom (panel of 1.6.2, M22)."""
    _open(page, demo_mode_stack, "/hosts", width)
    table = page.get_by_test_id("hosts-table")
    expect(table).to_be_visible(timeout=_WAIT_MS)
    _no_sideways_scroll(page)
    box = page.get_by_test_id("hosts-table-scroll")
    cue = page.get_by_test_id("hosts-table-scroll-cue")
    if width < 1100:
        expect(cue).to_contain_text("Scroll it sideways")
        expect(page.get_by_role("region", name="Hosts. Scroll the table sideways.")).to_be_visible()
    else:
        # NEGATIVE CONTROL: a table that fits states no scroll.
        expect(cue).to_have_count(0)
    box.evaluate("e => { e.scrollLeft = e.scrollWidth; }")
    _inside(table.locator("th").last, box)
    _no_sideways_scroll(page)


def test_a_filter_menu_of_the_hosts_table_opens_whole_under_its_button(
    page: Page, demo_mode_stack: dict
) -> None:
    _open(page, demo_mode_stack, "/hosts", 720)
    # The menu is taller than the room under its button at 844 px.
    page.set_viewport_size({"width": 720, "height": 1300})
    button = page.get_by_role("button", name="Filter by role")
    button.click(timeout=_WAIT_MS)
    menu = page.get_by_role("menu")
    expect(menu).to_be_visible()
    m, b = boxes(menu, button)
    assert abs(m["y"] - (b["y"] + b["height"] + 4)) <= 2, (m, b)
    assert m["x"] >= 0 and m["x"] + m["width"] <= 720, m
    # The point at each corner belongs to the menu, so no box clips it.
    whole = menu.evaluate(
        """e => { const r = e.getBoundingClientRect();
             return [[r.left + 6, r.top + 6], [r.right - 6, r.top + 6],
                     [r.left + 6, r.bottom - 6], [r.right - 6, r.bottom - 6]]
               .every(([x, y]) => e.contains(document.elementFromPoint(x, y))); }"""
    )
    assert whole, m


@pytest.mark.parametrize("width", _WIDTHS)
def test_the_sentence_of_an_observation_has_room(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open_host(page, demo_mode_stack, "ws-it-02", width)
    rows = page.locator("li[data-testid^='observation-']")
    expect(rows.first).to_be_visible(timeout=_WAIT_MS)
    for row in rows.all():
        text, weight, whole = boxes(
            row.locator("[data-testid^='observation-text-']"),
            row.get_by_text("weight ", exact=False).last,
            row,
        )
        if width < 1024:
            # The sentence has a line of its own at the width of the row.
            assert text["width"] >= whole["width"] - 34, text
            assert weight["y"] >= text["y"] + text["height"], (text, weight)
        else:
            # With room, the row stays one line of columns.
            assert text["width"] >= 200, text
            assert weight["x"] >= text["x"] + text["width"], (text, weight)


@pytest.mark.parametrize("host", ["vpn01", "bkp01"])
@pytest.mark.parametrize("width", _WIDTHS)
def test_the_name_of_an_investigation_of_a_host_has_room(
    page: Page, demo_mode_stack: dict, width: int, host: str
) -> None:
    _open_host(page, demo_mode_stack, host, width)
    rows = page.get_by_test_id("host-investigation-row")
    expect(rows.first).to_be_visible(timeout=_WAIT_MS)
    for row in rows.all():
        name, when, whole = boxes(
            row.locator("> span").first, row.get_by_test_id("host-investigation-when"), row
        )
        # The time and the verdict, with its confidence, end inside the row.
        for part in row.locator("> *").all():
            _inside(part, row)
        if width < 1024:
            # The name has a line of its own at the width of the row.
            assert name["width"] >= whole["width"] - 28, name
            assert when["y"] >= name["y"] + name["height"], (name, when)
        else:
            # With room, the row stays one line of columns.
            assert name["width"] >= 300, name
            assert when["x"] >= name["x"] + name["width"], (name, when)
    _no_sideways_scroll(page)


@pytest.mark.parametrize("table", ["lead-quality-weeks", "lead-quality-types"])
@pytest.mark.parametrize("width", _WIDTHS)
def test_a_lead_quality_table_shows_its_last_column(
    page: Page, demo_mode_stack: dict, width: int, table: str
) -> None:
    _open(page, demo_mode_stack, "/hunts?tab=analytics", width)
    box = page.get_by_test_id(f"{table}-scroll")
    expect(box).to_be_visible(timeout=_WAIT_MS)
    cue = page.get_by_test_id(f"{table}-scroll-cue")
    if width == 360:
        expect(cue).to_contain_text("Scroll it sideways")
    elif width >= 640:
        # NEGATIVE CONTROL: a table that fits states no scroll.
        expect(cue).to_have_count(0)
    box.evaluate("e => { e.scrollLeft = e.scrollWidth; }")
    _inside(page.get_by_test_id(table).locator("th").last, box)
    # The box itself is inside the window, so the last column is in reach.
    [edge] = boxes(box)
    assert edge["x"] + edge["width"] <= width
    _no_sideways_scroll(page)


@pytest.mark.parametrize("host", ["ws-it-02", "ws-sales-02"])
@pytest.mark.parametrize("width", _WIDTHS)
def test_the_source_of_a_fact_stays_inside_the_panel(
    page: Page, demo_mode_stack: dict, width: int, host: str
) -> None:
    _open_host(page, demo_mode_stack, host, width)
    metas = page.locator("[data-testid^='fact-source-']")
    expect(metas.first).to_be_visible(timeout=_WAIT_MS)
    for meta in metas.all():
        row, box = boxes(meta.locator("xpath=ancestor::*[@data-field]/div[1]"), meta)
        assert box["x"] + box["width"] <= row["x"] + row["width"] + 1, (box, row)


@pytest.mark.parametrize("host", ["ws-it-02", "ws-sales-02"])
@pytest.mark.parametrize("width", _WIDTHS)
def test_the_value_of_a_fact_stays_on_one_line(
    page: Page, demo_mode_stack: dict, width: int, host: str
) -> None:
    _open_host(page, demo_mode_stack, host, width)
    for field in ("mac", "role", "domain_membership"):
        row = page.get_by_test_id(f"field-{field}").locator("> div").first
        value = row.locator("> div").first
        expect(value).to_be_visible(timeout=_WAIT_MS)
        label, text = boxes(row.locator("> span").first, value)
        assert text["width"] >= 130, (field, text)
        assert _lines(value) == 1, (field, value.inner_text())
        # The label stays beside the value.
        assert label["y"] < text["y"] + 12, (field, label, text)


@pytest.mark.parametrize("width", [*_WIDTHS, 820])
def test_the_edit_button_of_a_fact_stays_beside_the_source(
    page: Page, demo_stack: dict, width: int
) -> None:
    # The session of an administrator. The demo session shows no Edit button.
    _login(page, demo_stack["base_url"], demo_stack["manifest"])
    _open_host(page, demo_stack, "dc-01", width)
    metas = page.get_by_test_id("host-facts").locator("[data-testid^='fact-source-']")
    expect(metas.first).to_be_visible(timeout=_WAIT_MS)
    for meta in metas.all():
        row = meta.locator("xpath=ancestor::*[@data-field]/div[1]")
        edit = row.get_by_role("button", name="Edit")
        m, e, value = boxes(meta, edit, row.locator("> div").first)
        assert e["x"] >= m["x"] + m["width"], (m, e)
        assert e["y"] < m["y"] + m["height"], (m, e)
        assert m["y"] < e["y"] + e["height"], (m, e)
        _inside(edit, row)
        if width >= 1024:
            # NEGATIVE CONTROL: with room, the row stays one line.
            assert m["x"] >= value["x"] + 150, (m, value)


@pytest.mark.parametrize("width", _WIDTHS)
def test_the_value_of_a_withheld_fact_has_room(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open_host(page, demo_mode_stack, "prn-02", width)
    text = page.get_by_test_id("withheld-role")
    expect(text).to_have_text("IoT device · low confidence", timeout=_WAIT_MS)
    field = page.get_by_test_id("field-role").locator("> div").first
    # A value beside the label breaks between two words at 360 px and at 390 px.
    assert _lines(text) <= (1 if width >= 480 else 2), boxes(text)
    # The confidence is beside the value or under it, inside the row.
    value, confidence = boxes(
        field.locator("> div").first, field.get_by_test_id("withheld-confidence")
    )
    assert (
        confidence["x"] >= value["x"] + value["width"]
        or confidence["y"] >= value["y"] + value["height"]
    ), (value, confidence)
    _inside(field.get_by_test_id("withheld-confidence"), field)
    if width >= 768:
        # NEGATIVE CONTROL: with room, the row stays one line.
        assert confidence["x"] >= value["x"] + value["width"], (value, confidence)


@pytest.mark.parametrize(("host", "name"), [("ws-it-02", "it-admin-07"), ("ws-sales-02", "a.kim")])
@pytest.mark.parametrize("width", _WIDTHS)
def test_the_name_of_an_account_stays_whole(
    page: Page, demo_mode_stack: dict, width: int, host: str, name: str
) -> None:
    _open_host(page, demo_mode_stack, host, width)
    logons = page.get_by_test_id("host-user-logons").first
    expect(logons).to_be_visible(timeout=_WAIT_MS)
    account = logons.locator("xpath=preceding-sibling::span[1]")
    expect(account).to_have_text(name)
    assert _lines(account) == 1, boxes(account)
    # The count and the time are beside the name or under it, inside the row.
    a, b = boxes(account, logons)
    assert b["x"] >= a["x"] + a["width"] or b["y"] >= a["y"] + a["height"] - 1, (a, b)
    _inside(logons, logons.locator("xpath=.."))
    if width in (640, 768, 1440):
        # NEGATIVE CONTROL: with room, the row stays one line.
        assert b["x"] >= a["x"] + a["width"], (a, b)


@pytest.mark.parametrize("width", _WIDTHS)
def test_an_icon_of_a_campaign_stays_beside_its_text(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, "/campaigns/2", width)
    for block, text in (
        ("campaign-decision", "campaign-decision-state"),
        ("campaign-beyond-banner", "campaign-beyond-text"),
    ):
        words = page.get_by_test_id(block).get_by_test_id(text)
        expect(words).to_be_visible(timeout=_WAIT_MS)
        icon, box = boxes(page.get_by_test_id(block).locator("svg").first, words)
        assert icon["x"] + icon["width"] <= box["x"], (block, icon, box)
        # The icon is on the first line of the text.
        assert box["y"] - 2 <= icon["y"] <= box["y"] + 6, (block, icon, box)
        assert box["width"] >= 200, (block, box)


@pytest.mark.parametrize("width", [360, 390])
def test_the_reason_of_an_action_wraps_a_long_field_name(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, "/investigation/01DEMOP3XD42HDDHRAK52AD0PH", width)
    reasons = page.get_by_test_id("action-rationale")
    expect(reasons.first).to_be_visible(timeout=_WAIT_MS)
    for reason in reasons.all():
        assert reason.evaluate("e => e.scrollWidth - e.clientWidth") <= 0, reason.inner_text()
    _no_sideways_scroll(page)


@pytest.mark.parametrize("width", _WIDTHS)
def test_no_machine_covers_the_mark_beyond_the_authorization(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, "/campaigns/2", width)
    marks = page.get_by_test_id("graph-link-outside")
    expect(marks.first).to_be_visible(timeout=_WAIT_MS)
    covered = page.evaluate(
        """() => {
          const box = (e) => e.getBoundingClientRect();
          const others = ['graph-node', 'graph-link-label']
            .flatMap((id) => [...document.querySelectorAll(`[data-testid="${id}"]`)]);
          const over = [];
          for (const mark of document.querySelectorAll('[data-testid="graph-link-outside"] rect')) {
            const m = box(mark), svg = box(mark.closest('svg'));
            if (m.bottom > svg.bottom || m.right > svg.right) over.push('the edge of the graph');
            for (const o of others) {
              const b = box(o);
              if (Math.min(m.right, b.right) - Math.max(m.left, b.left) > 1
                  && Math.min(m.bottom, b.bottom) - Math.max(m.top, b.top) > 1)
                over.push(o.textContent);
            }
          }
          return {others: others.length, over};
        }"""
    )
    assert covered["others"] >= 2, covered
    assert covered["over"] == [], covered


@pytest.mark.parametrize("width", _WIDTHS)
def test_revoke_does_not_divide_the_record_of_the_authorization(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, "/campaigns/2", width)
    bar = page.get_by_test_id("campaign-decision")
    revoke = bar.get_by_test_id("campaign-revoke")
    expect(revoke).to_be_visible(timeout=_WAIT_MS)
    state, inside, button = boxes(
        bar.get_by_test_id("campaign-decision-state"),
        bar.get_by_test_id("campaign-decision-inside"),
        revoke,
    )
    if width < 640:
        assert button["y"] >= inside["y"] + inside["height"], (inside, button)
        assert abs(button["x"] - state["x"]) <= 1, (state, button)
    elif width >= 1024:
        # NEGATIVE CONTROL: with room, the button is beside the sentence.
        assert button["x"] >= state["x"] + state["width"], (state, button)
        assert button["y"] < inside["y"], (inside, button)


@pytest.mark.parametrize("width", _WIDTHS)
def test_the_first_column_of_a_lead_quality_table_has_room(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, "/hunts?tab=analytics", width)
    weeks = page.get_by_test_id("lead-quality-weeks").locator("tbody td:first-child")
    types = page.get_by_test_id("lead-quality-types").locator("tbody td:first-child")
    expect(weeks.first).to_be_visible(timeout=_WAIT_MS)
    for week in weeks.all():
        assert _lines(week) == 1, week.inner_text()
    for cell in types.all():
        [box] = boxes(cell)
        assert box["width"] >= 160, cell.inner_text()
