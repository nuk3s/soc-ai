"""Back returns each page at the place that the analyst scrolled to (round 4, fA).

The analyst scrolled a list, opened a row and pressed Back. Needs you, the
Hosts list and the campaign page came back at the place. The Investigations
list, the Hunts tabs, the host page and the entity page came back at the top,
so the analyst lost the row. Every list page and every object page now keeps
its place through one hook (``frontend/src/lib/pageScroll.ts``).

The walk runs on three pages of the demo: the Investigations list, the Hosts
list and a host page. On each page it scrolls the element that scrolls the
page, opens a link of the page, goes Back and reads the place. A fresh open of
the same page from the sidebar starts at the top: that is the negative
control. Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any
from urllib.parse import quote

import pytest
from playwright.sync_api import Page

from tests.browser.quiet_page import open_page
from tests.browser.still_page import HOST_READS, wait_until_still

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
# The page scrolls inside the content pane of the shell. A short window makes
# each page of the demo longer than the window.
_VIEW = {"width": 1100, "height": 520}

# The element that scrolls the page: the scroll box with the most room, out of
# the sidebar. The walk marks it, so each read reads the same element.
_MARK_BOX = """() => {
  const boxes = [...document.querySelectorAll('*')].filter((e) => {
    const s = getComputedStyle(e);
    return (s.overflowY === 'auto' || s.overflowY === 'scroll')
      && e.scrollHeight > e.clientHeight + 40 && !e.closest('aside, nav')
      && e.tagName !== 'TEXTAREA';
  });
  boxes.sort((a, b) => (b.scrollHeight - b.clientHeight) - (a.scrollHeight - a.clientHeight));
  document.querySelectorAll('[data-scroll-box]')
    .forEach((e) => e.removeAttribute('data-scroll-box'));
  const box = boxes[0];
  if (!box) return 0;
  box.setAttribute('data-scroll-box', '1');
  return box.scrollHeight - box.clientHeight;
}"""

# A link of the page to another page, on screen in the scrolled box. A link
# of a row comes first: that is the link that the analyst opens.
_MARK_LINK = """() => {
  const box = document.querySelector('[data-scroll-box]');
  const here = decodeURIComponent(location.pathname);
  const links = [...box.querySelectorAll('a[href^="/app/"]')].filter((a) => {
    const r = a.getBoundingClientRect();
    return !a.target && decodeURIComponent(new URL(a.href).pathname) !== here && a.checkVisibility()
      && r.width > 0 && r.top > 60 && r.bottom < innerHeight - 10;
  });
  const outOfRow = (a) => Number(!a.closest('tr, li, [role=row]'));
  links.sort((a, b) => outOfRow(a) - outOfRow(b));
  if (!links.length) return null;
  links[0].setAttribute('data-walk-link', '1');
  return links[0].getAttribute('href');
}"""

_AT = """(y) => {
  const box = document.querySelector('[data-scroll-box]');
  return !!box && Math.abs(box.scrollTop - y) <= 4;
}"""


def _get(base: str, path: str) -> Any:
    with urllib.request.urlopen(f"{base}{path}", timeout=15) as resp:
        return json.loads(resp.read() or b"null")


def _walk(page: Page, base: str, path: str, sidebar: str, *reads: str) -> None:
    open_page(page, f"{base}/app{path}")
    # The skeleton of a page scrolls too, so the room of the page comes after its reads.
    wait_until_still(page, *reads)
    room = page.evaluate(_MARK_BOX)
    assert room >= 120, f"{path}: the page has {room} px to scroll at {_VIEW}"
    place = min(600, room - 20)
    page.evaluate("(y) => { document.querySelector('[data-scroll-box]').scrollTop = y; }", place)
    page.wait_for_function(_AT, arg=place, timeout=_WAIT_MS)
    href = page.evaluate(_MARK_LINK)
    assert href, f"{path}: no link of the page on screen at {place} px"
    # The place is the place at the press: a panel that lands late can move
    # the page a few pixels after the scroll.
    page.evaluate(
        """() => window.addEventListener('pointerdown', () => {
             window.__leftAt = document.querySelector('[data-scroll-box]').scrollTop;
           }, { capture: true, once: true })"""
    )
    page.locator("[data-walk-link]").first.click()
    page.wait_for_url(lambda url: href.split("?", 1)[0] in url, timeout=_WAIT_MS)
    left_at = page.evaluate("() => window.__leftAt")
    assert left_at is not None and left_at > 100, f"{path}: left at {left_at} px"

    page.go_back()
    page.wait_for_url(f"**/app{path.split('?', 1)[0]}*", timeout=_WAIT_MS)
    page.wait_for_function(_MARK_BOX, timeout=_WAIT_MS)
    page.wait_for_function(_AT, arg=left_at, timeout=_WAIT_MS)

    # NEGATIVE CONTROL: a fresh open from the sidebar is no Back, so it starts
    # at the top. It opens from the linked page, which the walk goes forward
    # to.
    page.go_forward()
    page.wait_for_url(lambda url: href.split("?", 1)[0] in url, timeout=_WAIT_MS)
    page.locator("aside a, nav a").filter(has_text=sidebar).first.click()
    page.wait_for_url(lambda url: href.split("?", 1)[0] not in url, timeout=_WAIT_MS)
    page.wait_for_function(_MARK_BOX, timeout=_WAIT_MS)
    page.wait_for_function(_AT, arg=0, timeout=_WAIT_MS)


def test_back_returns_three_pages_to_their_scroll_place(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size(_VIEW)
    rows = _get(base, "/api/v1/hosts?limit=200")["rows"]
    jump = next(r for r in rows if r["name"] == "jump01")
    _walk(page, base, "/investigations", "Investigations", r"/api/v1/investigations\?")
    _walk(page, base, "/hosts", "Hosts", r"/api/v1/hosts\?")
    # On the host page the sidebar opens the Hosts list, and the control
    # reads the list.
    _walk(page, base, f"/hosts/{quote(jump['key'], safe='')}", "Hosts", *HOST_READS)
