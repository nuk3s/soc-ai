"""Leave a page while a scroll key still moves it, and read where the next page rests.

Space moves the page in small steps for about 200 ms. Chromium adds the rest of the steps
to a new place that a script writes, so the next page stood at the wrong place (lab
pipeline 4428).
"""

from __future__ import annotations

from playwright.sync_api import Page

# One call in the page waits for the first step and leaves, so a slow machine cannot end
# the scroll before the press.
_LEAVE = """(leave) => new Promise((resolve, reject) => {
  const main = document.getElementById('main-content');
  const end = performance.now() + 10000;
  const look = () => {
    const at = main.scrollTop;
    if (at === 0) {
      if (performance.now() > end) reject(new Error('Space moved nothing'));
      else requestAnimationFrame(look);
      return;
    }
    if (leave === 'back') history.back();
    else document.querySelector(leave).click();
    resolve(at);
  };
  look();
})"""
# 30 frames in a row with no move.
_AT_REST = """() => new Promise((resolve) => {
  const main = document.getElementById('main-content');
  let last = -1, frames = 0;
  const look = () => {
    frames = main.scrollTop === last ? frames + 1 : 0;
    last = main.scrollTop;
    if (frames >= 30) resolve(last); else requestAnimationFrame(look);
  };
  look();
})"""


def leave_in_a_key_scroll(page: Page, leave: str) -> float:
    """Press Space at the top of the page, and leave in the first steps of its scroll.

    ``leave`` is the selector of a control, or ``back``. Returns the place at that time.
    """
    page.evaluate("() => document.activeElement.blur()")
    page.keyboard.press("Space")
    at: float = page.evaluate(_LEAVE, leave)
    return at


def place_at_rest(page: Page) -> float:
    """The scroll place of the page after its last move."""
    top: float = page.evaluate(_AT_REST)
    return top
