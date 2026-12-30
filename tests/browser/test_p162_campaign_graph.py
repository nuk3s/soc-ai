"""The graphics and the tables of the campaign page in a narrow window and with the keyboard.

Dogfood of 1.6.3, lane campaign-graph. CI-14: at 390 px the attack graph cut its target
machine and the Investigations table cut its headings, with no line about a scroll. WK-11: the
timeline opened on its empty part. widths-themes-keys:obs-12: no box that scrolls had a tab
stop. Runs only under ``-m browser``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_PHONES = (360, 390)

# The parts of `sel` that leave the panel of the box, by their text.
_OUTSIDE = """(box, sel) => {
  const panel = box.getBoundingClientRect();
  return [...box.querySelectorAll(sel)]
    .filter(e => e.getClientRects().length)
    .filter(e => { const r = e.getBoundingClientRect();
                   return r.left < panel.left - 1 || r.right > panel.right + 1; })
    .map(e => e.textContent || e.tagName);
}"""

# The machine boxes of the graph whose text or marks leave the box.
_OVERFULL = """box => [...box.querySelectorAll('[data-testid=graph-node]')].filter(n => {
  const b = n.getBoundingClientRect();
  return [...n.querySelectorAll('*')].some(e => [...e.getClientRects()].some(r =>
    r.width && (r.left < b.left - 1 || r.right > b.right + 1
                || r.top < b.top - 1 || r.bottom > b.bottom + 1)));
}).map(n => n.textContent)"""

# The counts of the arrows that a machine box covers.
_COVERED = """box => {
  const nodes = [...box.querySelectorAll('[data-testid=graph-node]')]
    .map(n => n.getBoundingClientRect());
  return [...box.querySelectorAll('[data-testid=graph-link-label]')].filter(l => {
    const r = l.getBoundingClientRect();
    return nodes.some(n => r.left < n.right - 0.5 && r.right > n.left + 0.5
                           && r.top < n.bottom && r.bottom > n.top);
  }).map(l => l.textContent);
}"""

# The counts and the count marks of the arrows that cover an arrow head or each other.
_ON_A_HEAD = """box => {
  const all = s => [...box.querySelectorAll(s)];
  const over = all('[data-testid=graph-link-label], [data-testid=graph-link-outside]');
  const heads = all('[data-testid=graph-link] polygon');
  const hit = (a, b) => {
    const r = a.getBoundingClientRect(), q = b.getBoundingClientRect();
    return r.left < q.right - 0.5 && r.right > q.left + 0.5
      && r.top < q.bottom - 0.5 && r.bottom > q.top + 0.5;
  };
  return over.filter((l, i) => heads.concat(over.slice(i + 1)).some(h => hit(l, h)))
    .map(l => l.textContent);
}"""


# Each count that is off the line of its own arrow, or on the line of another arrow. The
# lines and the counts of the arrows are in one order. A related session has no count.
_OFF_ITS_LINE = """box => {
  const all = s => [...box.querySelectorAll(s)];
  const lines = all('[data-testid=graph-link][data-related=false]').map(g => {
    const path = g.querySelector('path');
    const half = Number(path.getAttribute('stroke-width')) / 2;
    const at = path.getScreenCTM();
    const n = Math.ceil(path.getTotalLength());
    const points = Array.from({length: n + 1},
      (_, i) => path.getPointAtLength(i).matrixTransform(at));
    return { half, points };
  });
  const faults = [];
  all('[data-testid=graph-link-label] rect').forEach((rect, i) => {
    const r = rect.getBoundingClientRect();
    lines.forEach(({ half, points }, j) => {
      const grow = i === j ? 0 : half;
      const on = points.some(p => p.x > r.left - grow && p.x < r.right + grow
                                  && p.y > r.top - grow && p.y < r.bottom + grow);
      const text = rect.parentElement.textContent;
      if (i === j && !on) faults.push(`${text} is off its line`);
      if (i !== j && on) faults.push(`${text} is on line ${j}`);
    });
  });
  return faults;
}"""


def _open(page: Page, base: str, campaign: int, width: int, folds: str = "") -> None:
    page.set_viewport_size({"width": width, "height": 844})
    open_page(page, f"{base}/app/campaigns/{campaign}{folds}")
    expect(page.get_by_test_id("attack-graph")).to_be_visible(timeout=_WAIT_MS)


def _change(page: Page, change: Any) -> None:
    """Give the page the campaign of the demo with a change of its data."""

    def handle(route: Route) -> None:
        response = route.fetch()
        body = response.json()
        change(body)
        route.fulfill(response=response, body=json.dumps(body))

    page.route("**/api/v1/campaigns/2", handle)


def _third_column(body: dict[str, Any]) -> None:
    target = next(p for p in body["parties"] if p["role"] == "target")
    key = "net:192.0.2.77"
    beyond = {"machineKey": key, "name": "192.0.2.77", "addresses": ["192.0.2.77"], "beyond": True}
    body["parties"].append({**target, **beyond})
    edge = {**body["graph"]["edges"][0], "source": target["machineKey"], "target": key}
    body["graph"]["edges"].append({**edge, "beyond": True})


def _fan(actors: int, targets: int) -> Any:
    """Each of `actors` machines acts on each of `targets` machines."""

    def change(body: dict[str, Any]) -> None:
        parties = {}
        for role, count, net in (("actor", actors, "198.51.100"), ("target", targets, "192.0.2")):
            first = next(p for p in body["parties"] if p["role"] == role)
            parties[role] = [
                {
                    **first,
                    "machineKey": f"net:{net}.{70 + i}",
                    "name": f"{role}-{i}",
                    "addresses": [f"{net}.{70 + i}"],
                    "beyond": False,
                }
                for i in range(count)
            ]
        edge = body["graph"]["edges"][0]
        body["parties"] = parties["actor"] + parties["target"]
        body["graph"]["edges"] = [
            {**edge, "source": a["machineKey"], "target": t["machineKey"], "alerts": 2 + i}
            for i, (a, t) in enumerate((a, t) for a in parties["actor"] for t in parties["target"])
        ]

    return change


def _passing(body: dict[str, Any]) -> None:
    """One arrow passes the middle column, and one arrow joins two machines of that column."""
    bases = {r: next(p for p in body["parties"] if p["role"] == r) for r in ("actor", "target")}
    names = [("actor", 0), ("actor", 1), ("target", 0), ("target", 1), ("further", 0)]
    keys = {}
    parties = []
    for i, (role, n) in enumerate(names):
        address = f"192.0.2.{80 + i}"
        keys[f"{role}-{n}"] = f"net:{address}"
        parties.append(
            {
                **bases["actor" if role == "actor" else "target"],
                "machineKey": f"net:{address}",
                "name": f"{role}-{n}",
                "addresses": [address],
                "beyond": role == "further",
            }
        )
    edge = body["graph"]["edges"][0]
    pairs = [
        ("actor-0", "target-0"),
        ("actor-1", "target-0"),
        ("target-1", "actor-0"),
        ("actor-0", "further-0"),
        ("target-0", "target-1"),
    ]
    body["parties"] = parties
    body["graph"]["edges"] = [
        {**edge, "source": keys[a], "target": keys[b], "alerts": 3 + i}
        for i, (a, b) in enumerate(pairs)
    ]


def _long_names(body: dict[str, Any]) -> None:
    names = ("192.168.148.161", "finance-reports-archive-server-02.example.com")
    for party, name in zip(body["parties"], names, strict=False):
        party["name"] = name
        party["addresses"] = ["192.168.248.161"]


def _scrolls(box: Locator) -> bool:
    return bool(box.evaluate("e => e.scrollWidth > e.clientWidth + 1"))


def _wait_until_it_fits(page: Page, box: Locator) -> None:
    """The sidebar slides in after a change to a desktop width, so the box narrows for a moment."""
    page.wait_for_function(
        "e => e.scrollWidth <= e.clientWidth + 1", arg=box.element_handle(), timeout=_WAIT_MS
    )


@pytest.mark.parametrize("width", _PHONES)
@pytest.mark.parametrize("campaign", [1, 2])
def test_the_attack_graph_of_two_columns_is_whole_on_a_phone(
    page: Page, demo_mode_stack: dict, width: int, campaign: int
) -> None:
    _open(page, demo_mode_stack["base_url"], campaign, width)
    box = page.get_by_test_id("attack-graph")
    assert box.evaluate(_OUTSIDE.replace("panel = box", "panel = box.parentElement"), "*") == []
    assert box.evaluate(_OVERFULL) == []
    expect(page.get_by_test_id("graph-link-label").first).to_be_attached()
    assert box.evaluate(_COVERED) == []
    expect(page.get_by_test_id("graph-scroll-cue")).to_have_count(0)


@pytest.mark.parametrize("width", [*_PHONES, 900])
@pytest.mark.parametrize(("actors", "targets"), [(1, 2), (1, 4), (3, 1), (2, 2)])
def test_no_count_covers_the_head_of_an_arrow(
    page: Page, demo_mode_stack: dict, width: int, actors: int, targets: int
) -> None:
    _change(page, _fan(actors, targets))
    _open(page, demo_mode_stack["base_url"], 2, width)
    box = page.get_by_test_id("attack-graph")
    expect(page.get_by_test_id("graph-link-label")).to_have_count(actors * targets)
    assert box.evaluate(_ON_A_HEAD) == []
    assert box.evaluate(_COVERED) == []
    expect(page.get_by_test_id("graph-scroll-cue")).to_have_count(0)


@pytest.mark.parametrize("width", [*_PHONES, 900, 1440])
@pytest.mark.parametrize(
    ("actors", "targets"), [(1, 1), (1, 2), (1, 3), (1, 4), (2, 1), (3, 1), (2, 2), (2, 4), (4, 2)]
)
def test_each_count_stands_on_the_line_of_its_own_arrow(
    page: Page, demo_mode_stack: dict, width: int, actors: int, targets: int
) -> None:
    """Three actors and one target: the count of one actor stood on the line of another."""
    _change(page, _fan(actors, targets))
    _open(page, demo_mode_stack["base_url"], 2, width)
    box = page.get_by_test_id("attack-graph")
    expect(page.get_by_test_id("graph-link-label")).to_have_count(actors * targets)
    assert box.evaluate(_OFF_ITS_LINE) == []
    assert box.evaluate(_ON_A_HEAD) == []
    assert box.evaluate(_COVERED) == []
    assert box.evaluate(_OVERFULL) == []
    expect(page.get_by_test_id("graph-scroll-cue")).to_have_count(0)


@pytest.mark.parametrize("width", [390, 1440])
def test_no_count_stands_on_an_arrow_that_passes_the_middle_column(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """The count of target-0 to target-1 stood on the arrow of actor-0 to further-0."""
    _change(page, _passing)
    _open(page, demo_mode_stack["base_url"], 2, width)
    box = page.get_by_test_id("attack-graph")
    expect(page.get_by_test_id("graph-link-label")).to_have_count(5)
    assert box.evaluate(_OFF_ITS_LINE) == []
    assert box.evaluate(_ON_A_HEAD) == []
    assert box.evaluate(_COVERED) == []
    assert box.evaluate(_OVERFULL) == []


@pytest.mark.parametrize("width", _PHONES)
def test_a_long_machine_name_wraps_inside_its_box(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _change(page, _long_names)
    _open(page, demo_mode_stack["base_url"], 2, width)
    box = page.get_by_test_id("attack-graph")
    assert "finance-reports-archive-server-02.example.com" in (box.text_content() or "")
    assert box.evaluate(_OVERFULL) == []
    assert box.evaluate(_OUTSIDE.replace("panel = box", "panel = box.parentElement"), "*") == []


def test_a_graph_of_three_columns_names_its_scroll_and_takes_the_keyboard(
    page: Page, demo_mode_stack: dict
) -> None:
    _change(page, _third_column)
    base = demo_mode_stack["base_url"]
    _open(page, base, 2, 390)
    expect(page.get_by_test_id("graph-node")).to_have_count(3)
    expect(page.get_by_test_id("graph-scroll-cue")).to_be_visible()
    expect(page.get_by_test_id("graph-scroll-fade")).to_have_count(1)
    region = page.get_by_role("region", name="Attack graph. Scroll the chart sideways.")
    region.focus()
    page.keyboard.press("ArrowRight")
    page.wait_for_function(
        "() => document.querySelector('[data-testid=attack-graph-scroll]').scrollLeft > 0"
    )
    region.evaluate("e => { e.scrollLeft = e.scrollWidth; }")
    expect(page.get_by_test_id("graph-scroll-fade")).to_have_count(0)
    # NEGATIVE CONTROL: a desktop shows the three columns with no scroll line.
    page.set_viewport_size({"width": 1440, "height": 900})
    expect(page.get_by_test_id("graph-scroll-cue")).to_have_count(0)
    _wait_until_it_fits(page, page.get_by_test_id("attack-graph-scroll"))


@pytest.mark.parametrize("width", _PHONES)
def test_each_investigation_of_the_campaign_is_a_block_on_a_phone(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    _open(page, base, 2, width, "?folds=investigations")
    members = page.get_by_test_id("campaign-members")
    if members.count() == 0:
        page.get_by_role("button", name="Investigations", exact=True, expanded=False).click()
    expect(members).to_be_visible(timeout=_WAIT_MS)
    assert members.evaluate("e => e.tagName") == "UL"
    assert members.evaluate(_OUTSIDE, "*") == []
    rows = members.locator(":scope > li")
    assert rows.count() > 0
    for i in range(rows.count()):
        expect(rows.nth(i).get_by_text("True positive").first).to_be_visible()
    # NEGATIVE CONTROL: a desktop keeps the five columns.
    page.set_viewport_size({"width": 1440, "height": 900})
    expect(page.get_by_test_id("campaign-members").get_by_role("columnheader")).to_have_count(5)


@pytest.mark.parametrize("width", _PHONES)
@pytest.mark.parametrize("campaign", [1, 2])
def test_the_timeline_opens_on_its_first_mark(
    page: Page, demo_mode_stack: dict, width: int, campaign: int
) -> None:
    _open(page, demo_mode_stack["base_url"], campaign, width)
    box = page.get_by_test_id("campaign-timeline-scroll")
    assert _scrolls(box)
    first = page.get_by_test_id("timeline-mark").first.locator("rect").first.bounding_box()
    names = page.get_by_test_id("timeline-names").bounding_box()
    view = box.bounding_box()
    assert first and names and view
    assert first["x"] >= names["x"] + names["width"] - 1, (first, names)
    assert first["x"] + first["width"] <= view["x"] + view["width"], (first, view)
    # The part of the chart that is past the names has a fade at its cut edge.
    fade = page.get_by_test_id("timeline-scroll-fade-left")
    moved = box.evaluate("e => e.scrollLeft") > 2
    expect(fade).to_have_count(1 if moved else 0)
    box.evaluate("e => { e.scrollLeft = 60; }")
    expect(fade).to_have_count(1)
    at = fade.bounding_box()
    assert at and abs(at["x"] - (names["x"] + names["width"])) <= 8, (at, names)
    box.evaluate("e => { e.scrollLeft = 0; }")
    expect(fade).to_have_count(0)
    # The place is set one time. A scroll of the analyst stays.
    box.evaluate("e => { e.scrollLeft = 3; }")
    page.set_viewport_size({"width": width + 4, "height": 844})
    page.wait_for_timeout(300)
    assert box.evaluate("e => e.scrollLeft") == 3
    # NEGATIVE CONTROL: a chart that fits has no scroll and no tab stop.
    page.set_viewport_size({"width": 1440, "height": 900})
    expect(page.get_by_test_id("timeline-scroll-cue")).to_have_count(0)
    _wait_until_it_fits(page, box)
    assert box.get_attribute("tabindex") is None


def test_each_box_that_scrolls_takes_the_keyboard(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    _open(page, base, 2, 390)
    for fold in ("Alerts", "Machines"):
        button = page.get_by_role("button", name=fold, exact=True, expanded=False)
        if button.count():
            button.click()
    names = {
        "Timeline": "Timeline. Scroll the chart sideways.",
        "Alerts": "Alerts. Scroll the table sideways.",
        "Machines": "Machines. Scroll the table sideways.",
    }
    for name in names.values():
        region = page.get_by_role("region", name=name)
        expect(region).to_have_attribute("tabindex", "0", timeout=_WAIT_MS)
        region.evaluate("e => { e.scrollLeft = 0; }")
        region.focus()
        page.keyboard.press("ArrowRight")
        page.wait_for_function(
            "n => document.querySelector(`[aria-label='${n}']`).scrollLeft > 0", arg=name
        )
    # NEGATIVE CONTROL: at 1440 px each of them fits, so none is a tab stop.
    page.set_viewport_size({"width": 1440, "height": 900})
    for name in names.values():
        expect(page.get_by_role("region", name=name)).to_have_count(0)
