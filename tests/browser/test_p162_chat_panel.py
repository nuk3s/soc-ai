"""The chat panel in a real browser (lane chat-panel).

* HHC-23: a card loads after its answer and grows. The thread stopped at the title
  bar of the card, and the buttons were below the visible part.
* HHC-47: the question of Clear conversation fits on a phone, and the keyboard
  works on it.
* L-12: the header of the panel fits after the slide of the panel.
* A read of the stored conversation that lands late takes no press and no question.

Runs only under ``-m browser``.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.browser.held_reads import no_read_limit
from tests.browser.test_chat_action_card import (
    _WAIT_MS,
    _login,
    card_stack,  # noqa: F401 - the fixture of the seeded stack with the scripted model
)

pytestmark = pytest.mark.browser

# Whether each button of the last card is inside the visible part of the thread.
_IN_VIEW = """() => {
  const list = document.querySelector('[data-ask-panel] [role=log]').getBoundingClientRect();
  const cards = document.querySelectorAll('[data-testid=action-card][data-state=open]');
  if (!cards.length) return false;
  const card = cards[cards.length - 1];
  const buttons = '[data-testid=action-press], [data-testid=action-discard]';
  return [...card.querySelectorAll(buttons)].every((b) => {
    const r = b.getBoundingClientRect();
    return r.top >= list.top && r.bottom <= list.bottom;
  });
}"""
_CARD_ENDS_IN_VIEW = """() => {
  const list = document.querySelector('[data-ask-panel] [role=log]').getBoundingClientRect();
  const cards = document.querySelectorAll('[data-testid=action-card][data-state=open]');
  const card = cards[cards.length - 1].getBoundingClientRect();
  return card.bottom <= list.bottom || Math.abs(card.top - list.top - 16) <= 1;
}"""


def _say(page: Page, question: str) -> None:
    """Ask, and wait for the end of the turn: the progress mark goes.

    The count of the messages is right after the read of the stored thread.
    """
    expect(page.get_by_test_id("ask-reading")).to_have_count(0, timeout=_WAIT_MS)
    before = page.get_by_test_id("ask-message-count")
    count = int(before.inner_text().split()[0]) if before.count() else 0
    box = page.get_by_label("Your question")
    box.fill(question)
    box.press("Enter")
    expect(before).to_have_text(f"{count + 2} messages", timeout=_WAIT_MS)


@pytest.mark.parametrize("size", [(1440, 900), (390, 844)])
def test_the_buttons_of_a_card_that_arrives_are_in_view(
    page: Page,
    card_stack: dict[str, Any],  # noqa: F811 - the fixture
    size: tuple[int, int],
) -> None:
    page.set_viewport_size({"width": size[0], "height": size[1]})
    base = card_stack["base_url"]
    _login(page, base, card_stack["manifest"])
    page.goto(f"{base}/app/hosts", wait_until="networkidle")
    page.locator("[data-ask-soc-ai]").first.click()
    expect(page.get_by_label("Your question")).to_be_visible(timeout=_WAIT_MS)
    for _ in range(3):
        _say(page, "What does the list of investigations hold?")
    _say(page, "Archive the investigations older than 30 days")
    expect(page.get_by_test_id("action-press").last).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_function(_IN_VIEW, timeout=5000)
    page.wait_for_function(_CARD_ENDS_IN_VIEW, timeout=5000)

    # The panel opens with the card that waits. The browser holds the key of the card.
    page.reload(wait_until="networkidle")
    if page.locator("[data-ask-panel]").count() == 0:
        page.locator("[data-ask-soc-ai]").first.click()
    expect(page.get_by_test_id("action-press").last).to_be_visible(timeout=_WAIT_MS)
    page.wait_for_function(_IN_VIEW, timeout=5000)

    # A new card replaces the card on the server, and the old card says so (obs-4).
    _say(page, "Archive the investigations older than 30 days")
    expect(page.get_by_text("A newer card replaced this card.").last).to_be_visible(
        timeout=_WAIT_MS
    )
    expect(page.get_by_test_id("action-press")).to_have_count(1)


@pytest.mark.parametrize("width", [1440, 360])
def test_clear_conversation_asks_in_place(
    page: Page,
    card_stack: dict[str, Any],  # noqa: F811 - the fixture
    width: int,
) -> None:
    page.set_viewport_size({"width": width, "height": 844})
    base = card_stack["base_url"]
    _login(page, base, card_stack["manifest"])
    page.goto(f"{base}/app/hosts", wait_until="networkidle")
    # The case before this one can leave a conversation, so the read says which of the
    # two controls to press. The panel shows neither one before its read lands.
    with page.expect_response(re.compile(r"/api/v1/chat$"), timeout=_WAIT_MS) as thread:
        page.locator("[data-ask-soc-ai]").first.click()
    has_messages = bool(thread.value.json()["messages"])
    chip = page.get_by_role("button", name="What datasets do I have?")
    clear = page.get_by_role("button", name="Clear conversation")
    expect(clear if has_messages else chip).to_be_visible(timeout=_WAIT_MS)
    if not has_messages:
        chip.click()
        # The question left the page with its press. The box has the keyboard (obs-10).
        expect(page.get_by_label("Your question")).to_be_focused()
    clear.click()
    confirm = page.get_by_test_id("ask-clear-confirm")
    expect(confirm.get_by_role("button", name="Cancel")).to_be_focused()
    assert confirm.evaluate("e => e.scrollWidth <= e.clientWidth + 1")
    page.keyboard.press("Escape")
    expect(confirm).to_have_count(0)
    expect(clear).to_be_focused()
    # The turn ends before the delete, so its answer does not come back.
    expect(page.get_by_test_id("ask-message-count")).to_have_text(
        re.compile(r"^\d*[02468] messages$"), timeout=_WAIT_MS
    )
    page.keyboard.press("Enter")
    confirm.get_by_role("button", name="Clear conversation").click()
    expect(chip).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_label("Your question")).to_be_focused()


def test_a_late_read_takes_no_press_and_no_question(
    page: Page,
    card_stack: dict[str, Any],  # noqa: F811 - the fixture
) -> None:
    """The read holds an older conversation and lands after the next question."""
    page.set_viewport_size({"width": 1440, "height": 844})
    base = card_stack["base_url"]
    _login(page, base, card_stack["manifest"])
    page.goto(f"{base}/app/hosts", wait_until="networkidle")
    page.locator("[data-ask-soc-ai]").first.click()
    expect(page.locator("[data-ask-panel]")).to_be_visible(timeout=_WAIT_MS)
    _say(page, "What does the list of investigations hold?")
    count = page.get_by_test_id("ask-message-count")
    before = int(count.inner_text().split()[0])
    page.get_by_role("button", name="Close Ask soc-ai").click()

    held: list[tuple[Route, Any]] = []

    def hold(route: Route) -> None:
        """Take the answer of the first read now, and give it to the page later."""
        if route.request.method == "GET" and not held:
            held.append((route, route.fetch()))
        else:
            route.continue_()

    no_read_limit(page)
    page.route(re.compile(r"/api/v1/chat$"), hold)
    with page.expect_request(re.compile(r"/api/v1/chat$"), timeout=_WAIT_MS):
        page.locator("[data-ask-soc-ai]").first.click()
    panel = page.locator("[data-ask-panel]")
    expect(panel.get_by_text("Reading the conversation")).to_be_visible(timeout=_WAIT_MS)
    # A question that the read takes away is no control to press.
    chip = panel.get_by_role("button", name="What datasets do I have?")
    expect(chip).to_have_count(0)
    question = "Which analyst owns the oldest investigation?"
    box = page.get_by_label("Your question")
    box.fill(question)
    with page.expect_response(
        lambda r: r.url.endswith("/api/v1/chat") and r.request.method == "POST", timeout=_WAIT_MS
    ):
        box.press("Enter")
    box.fill("A half-typed question")
    assert len(held) == 1
    route, answer = held[0]
    with page.expect_response(lambda r: r.request == route.request, timeout=_WAIT_MS):
        route.fulfill(response=answer)

    # The question stays, its answer arrives, and the typed text stays.
    expect(count).to_have_text(f"{before + 2} messages", timeout=_WAIT_MS)
    expect(panel.get_by_text(question, exact=True)).to_have_count(1)
    expect(box).to_have_value("A half-typed question")


def test_the_header_ends_past_the_edge_only_during_the_slide(
    page: Page,
    card_stack: dict[str, Any],  # noqa: F811 - the fixture
) -> None:
    """The cause of L-12: the first frame of the slide, and its end."""
    page.set_viewport_size({"width": 430, "height": 844})
    base = card_stack["base_url"]
    _login(page, base, card_stack["manifest"])
    page.goto(f"{base}/app/needs-you", wait_until="networkidle")
    # Hold the slide of the panel itself, so the check reads its first frame.
    page.add_style_tag(content="[data-ask-panel] { animation-play-state: paused !important; }")
    page.locator("[data-ask-soc-ai]").first.click()
    panel = page.locator("[data-ask-panel]")
    expect(panel).to_be_attached(timeout=_WAIT_MS)
    ends = panel.evaluate(
        """e => {
          const close = e.querySelector('[aria-label="Close Ask soc-ai"]');
          const [slide] = e.getAnimations();
          slide.currentTime = 0;
          const first = close.getBoundingClientRect().right;
          slide.finish();
          return [first, close.getBoundingClientRect().right];
        }"""
    )
    assert ends[0] > 430, ends
    assert ends[1] <= 430, ends
