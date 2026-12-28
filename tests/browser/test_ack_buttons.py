"""The two Acknowledge buttons of an investigation (bulk-chat round 2, lane 4).

The row Acknowledge asked "the rule or this alert" in a confirm before it
wrote. The owner decided: two buttons that each write at once, and each
label states what one press writes, "Acknowledge this alert" and
"Acknowledge rule · N alerts". The count comes from the scope read of the
action, the read that the confirm made before.

The checks press each button with a real pointer click on the three places
of the step: the row of Needs you, the row of the Investigations list and
the card of the investigation page. The demo grid takes no write, so the
test answers the execute route itself and reads the body of the request:
one click sends one write with its scope, and no confirm opens. The test
also answers the scope read with a fixed count. The true positive of the
seed holds the alerts of its rule, so the server counts 0 for the rule, and
a rule button with a count of 0 takes no press.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.bar_seed import ACK_RUN
from tests.browser.held_reads import no_read_limit
from tests.browser.test_bulk_needs_you import OLD_RULE, _login
from tests.browser.test_selection_bar import _shots

pytestmark = pytest.mark.browser

_WAIT_MS = 20000
_EXECUTE = f"**/api/v1/investigations/{ACK_RUN}/actions/*/execute"
_SCOPE = f"**/api/v1/investigations/{ACK_RUN}/actions/*/scope"
_SCOPE_ANSWER = {
    "tool": "ack_alert",
    "scope": "group",
    "count": 12,
    "hosts": 2,
    "held": 0,
    "rangeLabel": "the last 7 days",
    "sentence": "Acknowledge 12 alerts of this rule from the last 7 days on 2 machines.",
    "cases": [],
    "casesComplete": False,
    "retry": False,
    "retrySentence": None,
}
_ANSWER = {
    "status": "executed",
    "title": "Acknowledge alert",
    "detail": "soc-ai acknowledged 1 alert in Security Onion.",
    "error": None,
    "count": 1,
    "covered": "alert",
    "failed": 0,
}


def _catch_writes(page: Page) -> list[dict[str, Any]]:
    """Answer each execute request of the run, and keep its body."""
    bodies: list[dict[str, Any]] = []

    def answer(route: Route) -> None:
        bodies.append(route.request.post_data_json or {})
        route.fulfill(status=200, content_type="application/json", body=json.dumps(_ANSWER))

    page.route(_EXECUTE, answer)
    page.route(
        _SCOPE,
        lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(_SCOPE_ANSWER)
        ),
    )
    return bodies


def _click(page: Page, button: Locator) -> None:
    """A real pointer click at the centre of the button, after a hit test."""
    button.scroll_into_view_if_needed()
    box = button.bounding_box()
    assert box is not None
    x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
    hit = page.evaluate(
        "([x, y]) => document.elementFromPoint(x, y)?.closest('button')?.innerText ?? null",
        [x, y],
    )
    assert hit == button.inner_text(), f"another control lies over the button: {hit}"
    page.mouse.click(x, y)


def _wait_for(bodies: list[dict[str, Any]], page: Page, n: int) -> None:
    for _ in range(_WAIT_MS // 100):
        if len(bodies) >= n:
            return
        page.wait_for_timeout(100)
    raise AssertionError(f"{len(bodies)} writes, {n} expected")


@pytest.fixture
def logged_in(page: Page, bar_stack: dict[str, Any]) -> str:
    base = str(bar_stack["base_url"])
    page.set_viewport_size({"width": 1600, "height": 900})
    _login(page, base, bar_stack["manifest"])
    return base


@pytest.mark.parametrize("width", [1280, 390])
def test_the_needs_you_row_writes_this_alert_on_one_click(
    page: Page, logged_in: str, width: int
) -> None:
    bodies = _catch_writes(page)
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{logged_in}/app/needs-you", wait_until="networkidle")
    line = page.get_by_test_id(f"waiting-action-{ACK_RUN}-0")
    expect(line).to_be_visible(timeout=_WAIT_MS)
    # The row reads its count when it comes into view.
    line.scroll_into_view_if_needed()
    rule = line.get_by_test_id("waiting-action-ack-rule")
    expect(rule).to_have_text("Acknowledge rule · 12 alerts", timeout=_WAIT_MS)
    one = line.get_by_test_id("waiting-action-ack-alert")
    expect(one).to_have_text("Acknowledge this alert")
    # Each button is whole: the two buttons wrap on a narrow window. No box
    # of the page around a button overflows sideways, so no box cuts a label
    # or scrolls it out of view.
    for button in (one, rule):
        assert button.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1")
        wide = button.evaluate(
            """(el) => { const out = [];
                 for (let p = el.parentElement; p && p.id !== 'main-content'; p = p.parentElement) {
                   if (getComputedStyle(p).overflowX !== 'visible'
                       && p.scrollWidth > p.clientWidth + 1) out.push(p.className.slice(0, 80));
                 }
                 const r = el.getBoundingClientRect();
                 const row = el.closest('[data-testid="needs-you-item"]').getBoundingClientRect();
                 if (r.right > row.right + 0.5) out.push('past the row');
                 return out; }"""
        )
        assert not wide, f"the button overflows at {width} px: {wide}"
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / f"ack-needs-you-{width}.png"))
    _click(page, one)
    _wait_for(bodies, page, 1)
    assert bodies == [{"scope": "alert"}], bodies
    expect(page.get_by_test_id("waiting-action-confirm")).to_have_count(0)


def test_the_investigations_row_writes_the_rule_on_one_click(page: Page, logged_in: str) -> None:
    bodies = _catch_writes(page)
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{logged_in}/app/investigations?view=needs_you&range=all", wait_until="networkidle")
    line = page.get_by_test_id(f"waiting-action-{ACK_RUN}-0")
    expect(line).to_be_visible(timeout=_WAIT_MS)
    line.scroll_into_view_if_needed()
    rule = line.get_by_test_id("waiting-action-ack-rule")
    expect(rule).to_have_text("Acknowledge rule · 12 alerts", timeout=_WAIT_MS)
    expect(rule).to_be_enabled()
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / "ack-investigations-1280.png"))
    _click(page, rule)
    _wait_for(bodies, page, 1)
    # The press carries the count of the label (review of the bar 2026-12-19).
    assert bodies == [{"scope": "group", "expected": 12}], bodies
    expect(page.get_by_test_id("waiting-action-confirm")).to_have_count(0)


def test_a_changed_count_writes_nothing_and_the_row_states_the_new_count(
    page: Page, logged_in: str
) -> None:
    """The first scope read answers 12 alerts. The real server then plans
    the group at the press, finds another count and writes nothing. The row
    states it and reads the count again from the real server (review of the
    bar 2026-12-19, finding 3)."""
    reads: list[str] = []

    def scope(route: Route) -> None:
        reads.append(route.request.url)
        if len(reads) == 1:
            body = json.dumps(_SCOPE_ANSWER)
            route.fulfill(status=200, content_type="application/json", body=body)
        else:
            route.continue_()

    page.route(_SCOPE, scope)
    answers: list[int] = []
    page.on(
        "response",
        lambda r: answers.append(r.status) if r.url.endswith("/execute") else None,
    )
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{logged_in}/app/investigations?view=needs_you&range=all", wait_until="networkidle")
    line = page.get_by_test_id(f"waiting-action-{ACK_RUN}-0")
    expect(line).to_be_visible(timeout=_WAIT_MS)
    rule = line.get_by_test_id("waiting-action-ack-rule")
    expect(rule).to_have_text("Acknowledge rule · 12 alerts", timeout=_WAIT_MS)
    _click(page, rule)
    expect(line.get_by_role("alert")).to_have_text(
        "The alerts of this rule changed after soc-ai counted them. "
        "soc-ai acknowledged no alert. The button now states the new count.",
        timeout=_WAIT_MS,
    )
    # The true positive of the seed holds the alerts of its rule, so the real
    # server counts 0, and a count of 0 takes no press.
    expect(rule).to_have_text("Acknowledge rule · 0 alerts", timeout=_WAIT_MS)
    expect(rule).to_be_disabled()
    assert answers == [409], answers
    assert len(reads) == 2, reads


def test_the_investigation_page_writes_each_scope_on_one_click(page: Page, logged_in: str) -> None:
    bodies = _catch_writes(page)
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{logged_in}/app/investigation/{ACK_RUN}", wait_until="networkidle")
    card = page.get_by_test_id("action-card-0")
    rule = card.get_by_test_id("action-ack-rule")
    expect(rule).to_have_text("Acknowledge rule · 12 alerts", timeout=_WAIT_MS)
    # The scope line states the count before the click, as the confirm did.
    expect(card.get_by_test_id("action-scope")).to_be_visible()
    one = card.get_by_test_id("action-ack-alert")
    expect(one).to_have_text("Acknowledge this alert")
    card.scroll_into_view_if_needed()
    shots = _shots()
    if shots is not None:
        page.screenshot(path=str(shots / "ack-investigation-page-1280.png"))
    _click(page, one)
    _wait_for(bodies, page, 1)
    assert bodies == [{"scope": "alert"}], bodies
    expect(page.get_by_test_id("action-confirm")).to_have_count(0)


# The address of each place of the two buttons, and the test id of the box
# that holds them.
_PLACES = {
    "needs-you": ("/needs-you", f"waiting-action-{ACK_RUN}-0", "waiting-action-ack-rule"),
    "investigations": (
        "/investigations?view=needs_you&range=all",
        f"waiting-action-{ACK_RUN}-0",
        "waiting-action-ack-rule",
    ),
    "investigation": (f"/investigation/{ACK_RUN}", "action-card-0", "action-ack-rule"),
}

# The left and right of each button of the line, by its test id or its text.
_BUTTON_EDGES = """(line) => [...line.querySelectorAll('button')].map((b) => {
  const r = b.getBoundingClientRect();
  return [b.dataset.testid || b.innerText.trim(), Math.round(r.left * 2) / 2,
    Math.round(r.right * 2) / 2, Math.round(r.top * 2) / 2];
})"""


def _settled_edges(page: Page, line: Locator) -> list[list[Any]]:
    """The edges of the buttons after the page above the line stopped to move.

    The scope read is held, but the other reads of the page are not. A block
    above the list landed after the first measure and moved the whole line by
    32 px, so the test blamed the count for it (final integration 2026-12-26).
    """
    edges = line.evaluate(_BUTTON_EDGES)
    same = 0
    for _ in range(_WAIT_MS // 100):
        page.wait_for_timeout(100)
        now = line.evaluate(_BUTTON_EDGES)
        same = same + 1 if now == edges else 0
        edges = now
        if same == 10:
            return edges
    raise AssertionError(f"the line did not stop to move: {edges}")


@pytest.mark.parametrize("width", [1280, 900, 390])
@pytest.mark.parametrize("answer", ["count", "failed"])
@pytest.mark.parametrize("place", list(_PLACES))
def test_no_button_of_the_line_moves_when_the_count_lands(
    page: Page, logged_in: str, place: str, answer: str, width: int
) -> None:
    """The rule label changed its width when the count landed, so the
    buttons beside it moved. A click timed with the answer wrote the group
    in place of the one alert or the Dismiss (review of the bar 2026-12-19,
    finding 7)."""
    held: list[Route] = []

    def hold(route: Route) -> None:
        held.append(route)

    # Needs you reads the same scope after the login. End that page first.
    page.goto("about:blank")
    no_read_limit(page)
    page.route(_SCOPE, hold)
    path, box_id, rule_id = _PLACES[place]
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{logged_in}/app{path}", wait_until="domcontentloaded")
    line = page.get_by_test_id(box_id)
    expect(line).to_be_visible(timeout=_WAIT_MS)
    line.scroll_into_view_if_needed()
    rule = line.get_by_test_id(rule_id)
    expect(rule).to_have_text("Acknowledge rule · counting alerts", timeout=_WAIT_MS)
    for _ in range(_WAIT_MS // 100):
        if held:
            break
        page.wait_for_timeout(100)
    before = _settled_edges(page, line)
    for route in held:
        if answer == "count":
            body = json.dumps(_SCOPE_ANSWER)
            route.fulfill(status=200, content_type="application/json", body=body)
        else:
            route.fulfill(status=503, content_type="application/json", body="{}")
    want = (
        "Acknowledge rule · 12 alerts"
        if answer == "count"
        else ("Acknowledge rule · alert count not known")
    )
    expect(rule).to_have_text(want, timeout=_WAIT_MS)
    after = line.evaluate(_BUTTON_EDGES)
    # Each button beside the rule button keeps its left, right and top. The
    # rule button keeps its left and top. Where the buttons share one line,
    # it keeps its right too. On a narrow row it fills its own line.
    # The card of the investigation page states the scope in a line above
    # its buttons. The line keeps the height of its longest form from the
    # first paint, so the buttons keep their top too (round 2 integration,
    # point 2: the card moved down 18 px when the scope read answered).

    def edges(rows: list[list[Any]], rule_right: bool) -> list[list[Any]]:
        out = []
        for name, left, right, top in rows:
            keep = [name, left, right if name != rule_id or rule_right else None]
            out.append([*keep, top])
        return out

    one_line = len({row[3] for row in before}) == 1
    assert edges(after, one_line) == edges(before, one_line), (
        f"{place} at {width} px, {answer}: before {before}, after {after}"
    )


@pytest.mark.parametrize("query", ["", "?type=rule"])
def test_a_press_on_a_rule_row_keeps_the_page(page: Page, logged_in: str, query: str) -> None:
    """Verify 2026-12-22 (blocker): one press replaced Needs you with the error page.

    The handler read the width of the button after the event, so the page
    failed when React had an update of the row to draw first. The view of the
    rules gives that order. The test answers the write: no request leaves
    the machine.
    """
    writes: list[Any] = []
    answer = {
        "press_id": 9001,
        "state": "done",
        "verb": "acknowledge",
        "by": "demo-admin",
        "at": "2026-12-22T10:00:00Z",
        "reason": "",
        "note": "",
        "done": 1,
        "skipped": [],
        "failed": [],
        "held_back": 0,
        "unconfirmed": 0,
        "cause": None,
        "remaining": 0,
        "count": 1,
        "total": 1,
        "alerts": 2,
        "can_undo": False,
        "undone": False,
    }

    def write(route: Route) -> None:
        writes.append(route.request.post_data_json)
        route.fulfill(status=200, content_type="application/json", body=json.dumps(answer))

    page.route("**/api/v1/bulk/execute", write)
    errors: list[str] = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(f"{logged_in}/app/needs-you{query}", wait_until="networkidle")
    if not query:
        # The section of the rules is closed by default.
        page.get_by_test_id("needs-you-rules-show").first.click(timeout=_WAIT_MS)
    row = page.get_by_test_id("needs-you-item").filter(has_text=OLD_RULE)
    button = row.get_by_test_id("needs-you-rule-ack")
    expect(button).to_be_enabled(timeout=_WAIT_MS)
    before = button.bounding_box()
    assert before
    # A press with another count than the label writes nothing and states the
    # new count. The next press writes. The page stays at each press.
    for _ in range(3):
        with page.expect_response("**/api/v1/bulk/preview"):
            _click(page, button)
        expect(page.get_by_text("This page could not load")).to_have_count(0)
        expect(button).to_be_enabled(timeout=_WAIT_MS)
        after = button.bounding_box()
        assert after
        assert after["x"] == before["x"]
        assert after["width"] >= before["width"], (before, after)
        if writes:
            break
    assert len(writes) == 1, writes
    assert not errors, errors
    expect(page.get_by_test_id("needs-you-item").filter(has_text=OLD_RULE)).to_be_visible()
