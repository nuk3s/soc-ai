"""The end of the chat thread in a real browser (lane df2-chat, HHC2-04).

The state line above the input and the first step of a turn each hid 20 to 25 px of
the last line. The test gives the panel its conversation and its health answer, so
each line comes at a known moment. A card and the form of an answer also come after
the scroll to the end (review 1, finding 2), so the test gives the cards too.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.test_chat_action_card import _WAIT_MS, _login

pytestmark = pytest.mark.browser

_DOWN = {"ok": False, "detail": "Connection refused"}
_UP = {"ok": True, "detail": "ok"}
_TURNS = [
    message
    for n in range(8)
    for message in (
        {"role": "user", "text": f"Which alerts did host {n} raise?"},
        {
            "role": "assistant",
            "text": f"Host {n} raised no alert in the last 24 hours. The query gave no record.",
            "tools": "t_query_events_oql",
        },
    )
]
_LIST = "document.querySelector('[data-ask-panel] [role=log]')"
# The last text of the thread is whole, and nothing is under it.
_END_IN_VIEW = f"""(last) => {{
  const list = {_LIST};
  const found = [...list.querySelectorAll('*')].filter(
    (e) => e.children.length <= 1 && e.textContent.trim() === last);
  if (!found.length) return false;
  const line = found[found.length - 1].getBoundingClientRect();
  return line.bottom <= list.getBoundingClientRect().bottom
    && list.scrollHeight - list.clientHeight - list.scrollTop <= 1;
}}"""
_FOOTER = "Tools used: 1 event query"
_STEP = "Preparing a proposed change"
_END = f"{_LIST}.scrollHeight - {_LIST}.clientHeight - {_LIST}.scrollTop"
_DISCARDED = "The card was discarded. Nothing changed."


_REFUSED = "soc-ai cannot write the audit trail. The press changed nothing. Press again later."
_ERROR_IN_VIEW = f"""() => {{
  const line = document.querySelector('[data-testid="action-error"]')?.getBoundingClientRect();
  const list = {_LIST}.getBoundingClientRect();
  return !!line && line.top >= list.top && line.bottom <= list.bottom;
}}"""


def _top_in_view(card_id: int) -> str:
    """The card does not fit, and the list shows its top."""
    return f"""() => {{
      const card = document.querySelector('[data-chat-card="{card_id}"]').getBoundingClientRect();
      const list = {_LIST}.getBoundingClientRect();
      return card.height > list.height && Math.abs(card.top - list.top - 16) <= 2;
    }}"""


def _answer(text: str, *cards: int) -> dict[str, Any]:
    return {
        "role": "assistant",
        "text": text,
        "tools": "propose_bulk",
        "actions": [{"id": n, "token": f"tok-{n}"} for n in cards],
    }


def _card(card_id: int, state: str, samples: int = 3) -> dict[str, Any]:
    """The JSON of one card, as the route /chat/actions/{id} gives it."""
    until = datetime.now(UTC) + timedelta(minutes=10)
    return {
        "id": card_id,
        "action": "bulk.archive",
        "state": state,
        "mine": True,
        "proposedFor": "casey",
        "label": "Archive 21 investigations",
        "note": "Takes 21 items out of the lists. Writes nothing to Security Onion.",
        "lines": [f"Line {n} of the card." for n in range(4)],
        "count": 21,
        "sample": [
            {"type": "investigation", "id": f"INV-{n}", "title": f"Record {n}", "href": None}
            for n in range(samples)
        ],
        "window": {"since": None, "until": None, "label": "The filter reads items at any age."},
        "consoleHref": None,
        "stakes": "store",
        "writesSo": False,
        "warning": None,
        "highAlerts": None,
        "canUndo": False,
        "expiresAt": until.isoformat(),
        "verb": "archive",
        "itemType": "investigation",
        "needsReason": False,
        "reasons": [{"value": "old_no_action", "label": "Old, no action"}],
        "result": None,
        "resultLine": None,
        "pressId": None,
    }


class _Server:
    """The thread and the health answer that the panel reads."""

    def __init__(self, page: Page) -> None:
        self._page = page
        self.thread: dict[str, Any] = {"messages": _TURNS, "pending": False}
        self.cards: dict[int, dict[str, Any]] = {}
        self.reads: dict[int, Route] = {}
        self._held: list[Route] = []
        self._health: dict[str, Any] | None = None
        page.route(re.compile(r"/api/v1/chat$"), lambda r: r.fulfill(json=self.thread))
        page.route(re.compile(r"/api/v1/chat/actions/\d+$"), self._hold_card)
        page.route(re.compile(r"/api/v1/health(\?.*)?$"), self._answer)

    def _hold_card(self, route: Route) -> None:
        self.reads[int(route.request.url.rsplit("/", 1)[1])] = route

    def land(self, card_id: int) -> None:
        # The read of the card can come after the panel shows that it loads.
        for _ in range(_WAIT_MS // 50):
            if card_id in self.reads:
                break
            self._page.wait_for_timeout(50)
        self.reads.pop(card_id).fulfill(json=self.cards[card_id])

    def _answer(self, route: Route) -> None:
        if self._health is None:
            self._held.append(route)
        else:
            route.fulfill(json=self._health)

    def grid_is_down(self) -> None:
        self._health = {"es": _DOWN, "llm": _UP, "so": _UP}
        for route in self._held:
            route.fulfill(json=self._health)


@pytest.fixture
def panel(page: Page, demo_stack: dict[str, Any]) -> Callable[[tuple[int, int]], _Server]:
    def show(size: tuple[int, int]) -> _Server:
        page.set_viewport_size({"width": size[0], "height": size[1]})
        _login(page, demo_stack["base_url"], demo_stack["manifest"])
        server = _Server(page)
        page.goto(f"{demo_stack['base_url']}/app/hosts", wait_until="load")
        page.locator("[data-ask-soc-ai]").first.click()
        expect(page.get_by_text(_FOOTER)).to_have_count(8, timeout=_WAIT_MS)
        assert page.evaluate(f"{_LIST}.scrollHeight > {_LIST}.clientHeight + 200")
        page.wait_for_function(_END_IN_VIEW, arg=_FOOTER, timeout=_WAIT_MS)
        return server

    return show


@pytest.mark.parametrize("size", [(1440, 900), (390, 844)])
def test_the_last_line_is_whole_when_the_state_line_comes(
    page: Page, panel: Callable[[tuple[int, int]], _Server], size: tuple[int, int]
) -> None:
    server = panel(size)
    before = page.evaluate(f"{_LIST}.clientHeight")
    server.grid_is_down()
    expect(page.get_by_test_id("chat-state")).to_be_visible(timeout=_WAIT_MS)
    assert page.evaluate(f"{_LIST}.clientHeight") < before
    page.wait_for_function(_END_IN_VIEW, arg=_FOOTER, timeout=_WAIT_MS)


def test_the_first_step_of_a_turn_is_whole(
    page: Page, panel: Callable[[tuple[int, int]], _Server]
) -> None:
    server = panel((1440, 900))
    waiting = [*_TURNS, {"role": "user", "text": "Archive all investigations"}]
    server.thread = {"messages": waiting, "pending": True, "progress_tools": []}
    box = page.get_by_label("Your question")
    box.fill("Archive all investigations")
    box.press("Enter")
    # The list is at its end with the mark of the wait, before the step comes.
    expect(page.locator("[data-ask-panel] .animate-blink")).to_have_count(3, timeout=_WAIT_MS)
    page.wait_for_function(
        f"() => {_LIST}.scrollHeight - {_LIST}.clientHeight - {_LIST}.scrollTop <= 1",
        timeout=_WAIT_MS,
    )
    server.thread = {**server.thread, "progress_tools": ["propose_bulk"]}
    expect(page.get_by_text(_STEP)).to_be_attached(timeout=_WAIT_MS)
    page.wait_for_function(_END_IN_VIEW, arg=_STEP, timeout=_WAIT_MS)


def test_control_a_reader_who_scrolled_up_stays(
    page: Page, panel: Callable[[tuple[int, int]], _Server]
) -> None:
    server = panel((1440, 900))
    page.locator("[data-ask-panel] [role=log]").hover()
    page.mouse.wheel(0, -200)
    page.wait_for_function(
        f"() => {_LIST}.scrollHeight - {_LIST}.clientHeight - {_LIST}.scrollTop >= 199",
        timeout=_WAIT_MS,
    )
    top = page.evaluate(f"{_LIST}.scrollTop")
    server.grid_is_down()
    expect(page.get_by_test_id("chat-state")).to_be_visible(timeout=_WAIT_MS)
    # A scroll would start in the frames after the line.
    moved = page.evaluate(
        f"""(top) => new Promise((done) => {{
          let left = 20;
          const look = () => {{
            if (Math.abs({_LIST}.scrollTop - top) > 1) done(true);
            else if (--left === 0) done(false);
            else requestAnimationFrame(look);
          }};
          requestAnimationFrame(look);
        }})""",
        top,
    )
    assert moved is False


def _open_with(page: Page, demo_stack: dict[str, Any], server: _Server) -> None:
    page.goto(f"{demo_stack['base_url']}/app/hosts", wait_until="load")
    page.locator("[data-ask-soc-ai]").first.click()
    loading = page.get_by_text("Loading the card")
    expect(loading).to_have_count(len(server.cards), timeout=_WAIT_MS)
    page.wait_for_function(
        f"() => {_LIST}.scrollHeight > {_LIST}.clientHeight && {_END} <= 1", timeout=_WAIT_MS
    )


def _signed_in(page: Page, demo_stack: dict[str, Any], size: tuple[int, int]) -> _Server:
    page.set_viewport_size({"width": size[0], "height": size[1]})
    _login(page, demo_stack["base_url"], demo_stack["manifest"])
    return _Server(page)


@pytest.mark.parametrize("size", [(1440, 900), (390, 844)])
def test_the_end_is_whole_when_the_cards_of_the_thread_load(
    page: Page, demo_stack: dict[str, Any], size: tuple[int, int]
) -> None:
    """The panel opens on a thread with cards, two times, and each card loads late."""
    server = _signed_in(page, demo_stack, size)
    server.thread = {
        "messages": [*_TURNS, *(_answer(f"Read card {n}.", n) for n in (1, 2, 3))],
        "pending": False,
    }
    server.cards = {n: _card(n, "discarded") for n in (1, 2, 3)}
    _open_with(page, demo_stack, server)
    for _open in range(2):
        for n in (3, 1, 2):
            before = page.evaluate(f"{_LIST}.scrollHeight")
            server.land(n)
            page.wait_for_function(
                f"(was) => {_LIST}.scrollHeight > was && {_END} <= 1", arg=before, timeout=_WAIT_MS
            )
        expect(page.get_by_text(_DISCARDED)).to_have_count(3)
        page.get_by_role("button", name="Close Ask soc-ai").click()
        page.locator("[data-ask-soc-ai]").first.click()
        expect(page.get_by_text("Loading the card")).to_have_count(3, timeout=_WAIT_MS)


@pytest.mark.parametrize("during_the_scroll", [False, True])
def test_the_top_of_a_card_that_does_not_fit_stays_when_an_earlier_card_loads(
    page: Page, demo_stack: dict[str, Any], during_the_scroll: bool
) -> None:
    server = _signed_in(page, demo_stack, (1440, 900))
    server.thread = {
        "messages": [*_TURNS, _answer("Read card 1.", 1), _answer("Read card 2.", 2)],
        "pending": False,
    }
    server.cards = {1: _card(1, "discarded"), 2: _card(2, "open", samples=60)}
    _open_with(page, demo_stack, server)
    top_in_view = _top_in_view(2)
    server.land(2)
    if not during_the_scroll:
        page.wait_for_function(top_in_view, timeout=_WAIT_MS)
    server.land(1)
    expect(page.get_by_text(_DISCARDED)).to_have_count(1, timeout=_WAIT_MS)
    page.wait_for_function(top_in_view, timeout=_WAIT_MS)


@pytest.mark.parametrize("size", [(1440, 900), (390, 844)])
@pytest.mark.parametrize(
    ("samples", "place"), [(3, "end"), (60, "top"), (60, "button at the lower edge")]
)
def test_the_reason_of_a_refused_press_is_whole(
    page: Page, demo_stack: dict[str, Any], size: tuple[int, int], samples: int, place: str
) -> None:
    """Review 2, finding 1. A card of 60 records does not fit, so the panel shows its top."""
    server = _signed_in(page, demo_stack, size)
    server.thread = {"messages": [*_TURNS, _answer("Read card 1.", 1)], "pending": False}
    server.cards = {1: _card(1, "open", samples=samples)}
    page.route(
        re.compile(r"/api/v1/chat/actions/1/confirm$"),
        lambda r: r.fulfill(status=503, json={"detail": _REFUSED}),
    )
    _open_with(page, demo_stack, server)
    server.land(1)
    fits = place == "end"
    in_place = f"() => {_END} <= 1" if fits else _top_in_view(1)
    page.wait_for_function(in_place, timeout=_WAIT_MS)
    if place == "button at the lower edge":
        page.locator("[data-ask-panel] [role=log]").hover()
        up = page.evaluate(
            f"""() => {{
              const press = document.querySelector('[data-testid="action-press"]');
              return {_LIST}.getBoundingClientRect().bottom - press.getBoundingClientRect().bottom;
            }}"""
        )
        top = page.evaluate(f"{_LIST}.scrollTop")
        page.mouse.wheel(0, 2 - up)
        page.wait_for_function(
            f"(to) => Math.abs({_LIST}.scrollTop - to) <= 1", arg=top + 2 - up, timeout=_WAIT_MS
        )
    page.get_by_test_id("action-press").click()
    expect(page.get_by_test_id("action-error")).to_have_text(_REFUSED, timeout=_WAIT_MS)
    page.wait_for_function(_ERROR_IN_VIEW, timeout=_WAIT_MS)
    if fits:
        page.wait_for_function(f"() => {_END} <= 1", timeout=_WAIT_MS)
    server.grid_is_down()
    expect(page.get_by_test_id("chat-state")).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_function(_ERROR_IN_VIEW, timeout=_WAIT_MS)
    if fits:
        page.wait_for_function(f"() => {_END} <= 1", timeout=_WAIT_MS)
