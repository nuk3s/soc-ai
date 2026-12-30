"""The selection bar on a phone, and the key b (visual dogfood 2, lane bulk-bar).

* WK2-08: at 390 px the bar took 338 px of a window of 844 px, with three verbs
  that were off and two labelled lists.
* NY2-02: the bar shows at most 40 percent of the window, and no mark said
  that its text continues below the visible part.
* WK2-16: the key b put the focus on the first control that was not off, so the
  target depended on the time of the key.

The browser answers the preview, so each selection is the same on each run. Runs
only under ``-m browser``.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.test_bulk_needs_you import _login
from tests.browser.test_selection_bar import _BAR_CONTROLS

pytestmark = pytest.mark.browser

_WAIT_MS = 20000
_BAR = "inv-bulk-bar"


def _plan(verb: str, applies: int, by_type: dict[str, int], **more: Any) -> dict[str, Any]:
    ack = verb == "acknowledge"
    return {
        "verb": verb,
        "applies": applies,
        "alerts": applies if ack else None,
        "alerts_known": True,
        "writes_so": ack,
        "can_undo": not ack,
        "skips": [],
        "by_type": by_type,
        "options": {},
        **more,
    }


def _preview(by_type: dict[str, int], plans: list[dict[str, Any]]) -> dict[str, Any]:
    count = sum(by_type.values())
    return {
        "proposal_id": 990010,
        "token": "preview-of-the-test",
        "expires_at": "2099-01-01T00:00:00Z",
        "count": count,
        "total": count,
        "cap": 2000,
        "by_type": by_type,
        "digest": "d",
        "sample": [],
        "plans": plans,
    }


_ONE = {"investigation": 1}
_TP = {"options": {"true_positives": 1}}
_REASONS = [{"value": "benign", "label": "Benign activity"}]
_MIX = {"lead": 2, "campaign": 1}

_ONE_TRUE_POSITIVE = _preview(
    _ONE,
    [
        _plan("acknowledge", 0, {}),
        _plan("dismiss", 1, _ONE, **_TP),
        _plan("archive", 1, _ONE, **_TP),
    ],
)
_NO_TRUE_POSITIVE = _preview(
    _ONE,
    [_plan("acknowledge", 0, {}), _plan("dismiss", 0, {}), _plan("archive", 1, _ONE)],
)
_LEADS_AND_CAMPAIGN = _preview(
    _MIX,
    [
        _plan("acknowledge", 0, {}),
        _plan(
            "dismiss",
            3,
            _MIX,
            options={
                "reasons": _REASONS,
                "campaign_reasons": _REASONS,
                "lead_reasons": _REASONS,
            },
        ),
        _plan("archive", 3, _MIX),
    ],
)
# The line of a press on rules holds five sentences, so the bar scrolls.
_RULES = {"rule": 9}
_NINE_RULES = _preview(
    _RULES,
    [
        _plan("acknowledge", 9, _RULES, on_true_positive=3, held_feed=4),
        _plan("dismiss", 9, _RULES),
        _plan("archive", 9, _RULES),
    ],
)

# The verbs of the bar, and each list with the text beside it and in it.
_SHOWN = """(id) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  const lists = {};
  for (const el of bar.querySelectorAll('select')) {
    const beside = [...el.closest('label').childNodes].filter((n) => n !== el)
      .map((n) => n.textContent).join('');
    lists[el.getAttribute('aria-label')] = [beside, el.selectedOptions[0].textContent];
  }
  return {
    height: bar.getBoundingClientRect().height,
    verbs: [...bar.querySelectorAll('[data-testid^="bulk-"]')]
      .filter((el) => el.tagName === 'BUTTON').map((el) => el.innerText.trim()),
    lists,
  };
}"""


def _tick(page: Page, stack: dict[str, Any], answer: dict[str, Any], width: int) -> None:
    """Sign in, answer each preview with ``answer``, and tick one row of the seed."""
    base = str(stack["base_url"])
    _login(page, base, stack["manifest"])
    page.route(
        "**/api/v1/bulk/preview",
        lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(answer)
        ),
    )
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{base}/app/investigations?range=all&q=BARTEST", wait_until="domcontentloaded")
    row = page.get_by_role("checkbox", name="ET BARTEST probe").first
    expect(row).to_be_visible(timeout=_WAIT_MS)
    row.click()
    expect(page.get_by_test_id("bulk-archive")).to_have_text(
        re.compile(r"^Archive \d"), timeout=_WAIT_MS
    )


def test_the_bar_of_one_true_positive_is_low_at_390_px(
    page: Page, bar_stack: dict[str, Any]
) -> None:
    _tick(page, bar_stack, _ONE_TRUE_POSITIVE, 390)
    shown = page.evaluate(_SHOWN, _BAR)
    assert shown["verbs"] == ["Dismiss 1 investigation", "Archive 1 investigation"]
    assert shown["lists"] == {
        "Dismiss reason": ["", "Dismiss reason"],
        "Archive reason": ["", "Archive reason"],
    }
    # A verb and its list share one line.
    for verb in ("dismiss", "archive"):
        button = page.get_by_test_id(f"bulk-{verb}").bounding_box()
        reason = page.get_by_test_id(f"bulk-{verb}-reason").bounding_box()
        assert button is not None and reason is not None
        assert reason["x"] > button["x"] + button["width"], (verb, button, reason)
        assert abs(reason["y"] - button["y"]) <= 4, (verb, button, reason)
    # The page holds the controls of Investigations too. Needs you has none of them.
    assert shown["height"] <= 260, shown
    bad = [c for c in page.evaluate(_BAR_CONTROLS, _BAR) if not c["inside"] or c["cut"]]
    assert not bad, bad
    # NEGATIVE CONTROL: from 640 px each verb and each label stays (D-27, R2-BAR-09).
    page.set_viewport_size({"width": 900, "height": 844})
    expect(page.get_by_test_id("bulk-acknowledge")).to_have_text("Acknowledge", timeout=_WAIT_MS)
    assert page.evaluate(_SHOWN, _BAR)["lists"] == {
        "Dismiss reason": ["Dismiss reason", "Pick a reason"],
        "Archive reason": ["Archive reason", "Pick a reason"],
    }


@pytest.mark.parametrize(
    ("answer", "verbs", "lists"),
    [
        (
            _NO_TRUE_POSITIVE,
            ["Archive 1 investigation"],
            {"Archive reason": ["Archive reason", "Old, no action"]},
        ),
        (
            _LEADS_AND_CAMPAIGN,
            ["Dismiss 3 items", "Archive 3 items"],
            {
                "Dismiss reason": ["", "Dismiss reason"],
                "Reason for the leads": ["", "Reason for the leads"],
                "Archive reason": ["Archive reason", "Old, no action"],
            },
        ),
    ],
    ids=["no-true-positive", "leads-and-a-campaign"],
)
def test_each_list_keeps_a_name_in_view_at_390_px(
    page: Page,
    bar_stack: dict[str, Any],
    answer: dict[str, Any],
    verbs: list[str],
    lists: dict[str, list[str]],
) -> None:
    _tick(page, bar_stack, answer, 390)
    shown = page.evaluate(_SHOWN, _BAR)
    assert (shown["verbs"], shown["lists"]) == (verbs, lists)
    assert shown["height"] <= 0.4 * 844 + 1, shown
    bad = [c for c in page.evaluate(_BAR_CONTROLS, _BAR) if not c["inside"] or c["cut"]]
    # A control under the fold of the bar is in reach with a scroll.
    assert not [c for c in bad if c["cut"]], bad


# The shade above the row of Clear: its height, its opacity, its place over the
# row, and what a pointer hits there.
_SHADE = """(id) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  const row = bar.querySelector('[data-testid="bulk-bar-fixed"]');
  const css = getComputedStyle(row, '::before');
  return {
    more: bar.scrollHeight - bar.clientHeight - bar.scrollTop > 1,
    mark: bar.hasAttribute('data-more'),
    drawn: css.content !== 'none' && css.display !== 'none' && parseFloat(css.height) >= 12,
    pointer: css.pointerEvents,
  };
}"""


def test_a_shade_says_that_the_text_of_the_bar_continues_at_390_px(
    page: Page, bar_stack: dict[str, Any]
) -> None:
    _tick(page, bar_stack, _NINE_RULES, 390)
    bar = page.get_by_test_id(_BAR)
    expect(bar).to_have_attribute("data-more", "", timeout=_WAIT_MS)
    assert page.evaluate(_SHADE, _BAR) == {
        "more": True,
        "mark": True,
        "drawn": True,
        "pointer": "none",
    }
    bar.evaluate("(el) => el.scrollTo(0, el.scrollHeight)")
    expect(bar).not_to_have_attribute("data-more", "", timeout=_WAIT_MS)
    end = page.evaluate(_SHADE, _BAR)
    assert (end["more"], end["drawn"]) == (False, False), end
    # The last sentence ends above the row of Clear.
    line = page.get_by_test_id("bulk-line").bounding_box()
    row = page.get_by_test_id("bulk-bar-fixed").bounding_box()
    assert line is not None and row is not None
    assert line["y"] + line["height"] <= row["y"] + 1, (line, row)
    # The mark follows the size of the window, with no scroll.
    bar.evaluate("(el) => el.scrollTo(0, 0)")
    expect(bar).to_have_attribute("data-more", "", timeout=_WAIT_MS)
    page.set_viewport_size({"width": 1280, "height": 844})
    expect(bar).not_to_have_attribute("data-more", "", timeout=_WAIT_MS)


# The lower edges of the bar and of the row of Clear, the lower edge of the
# button, and whether the row covers the last pixels of the bar.
_FOOT = """(id) => {
  const bar = document.querySelector(`[data-testid="${id}"]`);
  const row = bar.querySelector('[data-testid="bulk-bar-fixed"]');
  const box = bar.getBoundingClientRect();
  const at = document.elementFromPoint(box.left + box.width / 3, box.bottom - 3);
  return {
    gap: box.bottom - row.getBoundingClientRect().bottom,
    covered: row.contains(at),
    clear: box.bottom - [...row.querySelectorAll('button')].pop().getBoundingClientRect().bottom,
    height: box.height,
  };
}"""


@pytest.mark.parametrize("width", [320, 390, 639])
def test_no_text_of_the_bar_shows_under_the_row_of_clear(
    page: Page, bar_stack: dict[str, Any], width: int
) -> None:
    """Cut text stood in the 8 px under the row (review of the lane, NY2-02)."""
    _tick(page, bar_stack, _NINE_RULES, width)
    bar = page.get_by_test_id(_BAR)
    if width < 639:
        expect(bar).to_have_attribute("data-more", "", timeout=_WAIT_MS)
    for part in (0, 0.5, 1):
        bar.evaluate("(el, p) => el.scrollTo(0, p * (el.scrollHeight - el.clientHeight))", part)
        foot = page.evaluate(_FOOT, _BAR)
        assert abs(foot["gap"]) <= 1 and foot["covered"], (part, foot)
        # Clear keeps its distance from the edge of the window.
        assert 7 <= foot["clear"] <= 12, (part, foot)
        assert foot["height"] <= 0.4 * 844 + 1, (part, foot)


def test_the_key_b_goes_to_the_bar_and_enter_writes_nothing(
    page: Page, bar_stack: dict[str, Any]
) -> None:
    """The first preview never answers, so each verb is off at the first key b."""
    base = str(bar_stack["base_url"])
    _login(page, base, bar_stack["manifest"])
    writes: list[str] = []

    def answer(route: Route) -> None:
        req = route.request
        if req.url.endswith("/bulk/preview"):
            return  # The plan never arrives.
        if req.method != "GET":
            writes.append(f"{req.method} {req.url}")
            route.abort()
            return
        route.continue_()

    page.route("**/api/v1/**", answer)
    page.set_viewport_size({"width": 1280, "height": 844})
    page.goto(f"{base}/app/alerts?range=30d", wait_until="domcontentloaded")
    expect(page.locator("main [data-group-key]").first).to_be_visible(timeout=_WAIT_MS)
    page.locator("#main-content").focus()
    page.keyboard.press("j")
    page.keyboard.press("x")
    bar = page.get_by_test_id("alerts-bulk")
    expect(bar).to_be_visible(timeout=_WAIT_MS)
    page.keyboard.press("b")
    expect(bar).to_be_focused(timeout=_WAIT_MS)
    expect(bar).to_have_accessible_name("The selection")
    ring = bar.evaluate(
        """(el) => { const css = getComputedStyle(el);
             return [css.outlineStyle, parseFloat(css.outlineOffset)]; }"""
    )
    # The ring stands inside the bar, because the window ends at its edge.
    assert ring[0] == "solid" and ring[1] < 0, ring
    # Enter opens no row, and "a" and "e" of the highlighted row do nothing.
    for key in ("Enter", "a", "e"):
        page.keyboard.press(key)
        expect(bar).to_be_focused()
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert "drawer=" not in page.url, page.url
    assert writes == []
    # The next Tab goes to the first control of the bar that works.
    page.keyboard.press("Tab")
    assert bar.evaluate(
        """(el) => document.activeElement === [...el.querySelectorAll(
             'button, select, input, a[href]')].find((c) => !c.disabled)"""
    )
    page.keyboard.press("b")
    expect(bar).to_be_focused()
