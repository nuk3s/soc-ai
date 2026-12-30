"""Needs you of 1.7.0-rc2 in a browser: the counts line, the headings, the fold, the row.

The plan reads the votes of 14 testers (P-01 to P-09). The layout is at risk at two
widths, so each test runs at 1440 and at 390 px. Runs only under ``-m browser``, after
``npm run build``.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_OVER = """() => Math.max(document.documentElement.scrollWidth - innerWidth,
  document.querySelector('main').scrollWidth - document.querySelector('main').clientWidth)"""
_WIDTHS = pytest.mark.parametrize("width", [1440, 390])


def _get(base: str, path: str) -> Any:
    with urllib.request.urlopen(f"{base}/api/v1{path}", timeout=20) as answer:
        return json.load(answer)


def _open(page: Page, stack: dict, width: int, query: str = "") -> None:
    page.set_viewport_size({"width": width, "height": 900 if width > 600 else 844})
    open_page(page, f"{stack['base_url']}/app/needs-you{query}")
    expect(page.get_by_test_id("needs-you-item").first).to_be_visible(timeout=_WAIT_MS)


def _box(of: Locator) -> dict[str, float]:
    box = of.bounding_box()
    assert box
    return dict(box)


def _middle(of: Locator) -> float:
    box = _box(of)
    return box["y"] + box["height"] / 2


@_WIDTHS
def test_the_counts_line_gives_the_numbers_of_alerts(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, width)
    line = page.get_by_test_id("counts-line")
    alerts = _get(demo_mode_stack["base_url"], "/needs-you/items")["alerts"]
    expect(line).to_contain_text(alerts["label"])
    expect(line.get_by_test_id("counts-line-alerts")).to_contain_text(str(alerts["groups"]))
    assert sum(alerts["verdicts"].values()) == alerts["groups"]
    first = _box(page.get_by_test_id("needs-you-item").first)
    assert _box(line)["y"] < _box(page.get_by_test_id("needs-you-filters"))["y"] < first["y"]
    assert page.evaluate(_OVER) <= 1
    if width == 1440:
        # One line on a wide page.
        assert _box(line)["height"] < 60
    # The link of a number opens the list that gives the number.
    number = line.get_by_test_id("counts-line-true_positive")
    expect(number).to_contain_text(str(alerts["verdicts"]["true_positive"]))
    number.get_by_role("link").click()
    page.wait_for_url(lambda url: "verdict=true_positive" in url, timeout=_WAIT_MS)


@_WIDTHS
def test_the_line_obeys_the_time_filter(page: Page, demo_mode_stack: dict, width: int) -> None:
    _open(page, demo_mode_stack, width, "?range=30d")
    expect(page.get_by_test_id("counts-line-range")).to_have_text("Last 30 days")


@_WIDTHS
def test_the_list_of_the_work_opens_under_the_line(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, width)
    expect(page.get_by_test_id("by-itself-list")).to_have_count(0)
    page.get_by_test_id("counts-line-by-itself").click()
    work = page.get_by_test_id("by-itself-list")
    expect(work.get_by_test_id("by-itself-row").first).to_be_visible(timeout=_WAIT_MS)
    line = _box(page.get_by_test_id("counts-line"))
    assert _box(work)["y"] >= line["y"] + line["height"]
    assert ".." not in work.inner_text()
    assert page.evaluate(_OVER) <= 1


@_WIDTHS
def test_the_headings_state_each_severity_the_worst_first(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, width)
    order = ["critical", "high", "medium", "low", "info", "none", "lead"]
    ages = page.locator("section[data-part=threat] section[data-age]")
    assert ages.count() >= 1
    for age in ages.all():
        groups = age.locator("section[data-group]")
        names = [str(g.get_attribute("data-group")) for g in groups.all()]
        assert names == sorted(names, key=order.index), names
        for group in groups.all():
            rows = group.get_by_test_id("needs-you-item").count()
            expect(group.get_by_test_id("needs-you-group-heading")).to_contain_text(f"· {rows}")


@_WIDTHS
def test_the_fold_of_the_buttons_keeps_its_button_in_place(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, width)
    button = page.get_by_role("button", name="What the buttons do")
    expect(button).to_have_count(1)
    button.scroll_into_view_if_needed()
    before = _box(button)
    button.click()
    expect(page.get_by_test_id("buttons-fold").get_by_role("term").first).to_be_visible()
    assert _box(button) == before
    assert page.evaluate(_OVER) <= 1


def _synthetic(route: Route) -> None:
    """The real answer with a person on the first true positive."""
    answer = route.fetch()
    data = answer.json()
    row = next(i for i in data["items"] if i.get("actions"))
    row["owner"], row["ownerSince"] = "analyst2", row["since"]
    route.fulfill(json=data)


@_WIDTHS
def test_a_row_has_two_lines_and_a_line_for_the_owner(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.route("**/api/v1/needs-you/items*", _synthetic)
    _open(page, demo_mode_stack, width)
    row = page.get_by_test_id("needs-you-item").filter(has_text="analyst2 owns this alert group")
    title = row.get_by_test_id("needs-you-item-title")
    reason = row.get_by_test_id("needs-you-item-reason")
    group = row.get_by_role("group")
    wait = row.get_by_test_id("needs-you-item-age")
    owner = row.get_by_test_id("needs-you-item-person-owner")
    expect(owner).to_contain_text("analyst2 owns this alert group since ")
    assert _middle(title) < _middle(reason) < _middle(owner)
    if width == 1440:
        # Line 1 holds the wait at its right end. Line 2 holds the buttons.
        assert abs(_middle(title) - _middle(wait)) <= 4
        assert abs(_middle(reason) - _middle(group)) <= 4
        assert _box(reason)["x"] + _box(reason)["width"] <= _box(group)["x"]
    else:
        assert _middle(title) < _middle(wait) < _middle(reason) < _middle(group)
    assert page.evaluate(_OVER) <= 1


@_WIDTHS
def test_an_open_confirm_takes_the_whole_line(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, width)
    row = page.get_by_test_id("needs-you-item").filter(
        has=page.locator("[data-key-action=escalate]")
    )
    row.first.locator("[data-key-action=escalate]").click()
    confirm = row.first.get_by_test_id("waiting-action-confirm")
    expect(confirm).to_be_visible()
    body = _box(row.first.get_by_test_id("row-line-2"))
    assert _box(confirm)["width"] >= body["width"] - 2
    assert page.evaluate(_OVER) <= 1


@_WIDTHS
def test_the_name_of_a_machine_opens_its_page(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    _open(page, demo_mode_stack, width)
    page.get_by_test_id("needs-you-machine").first.click()
    page.wait_for_url(lambda url: "/hosts/" in url or "/entity/" in url, timeout=_WAIT_MS)
