"""A layout check measures a page that is still.

The host page paints its Brief first. Later reads then grow the parts above the facts, or
fold them. ``networkidle`` is no proof that they ended: it comes 500 ms after the last
request, and a loaded machine can take longer to send the next one. Two boxes then had a
different page under them (gate under load 2026-12-27): the source of a fact stood 60 px
under its own Edit button.

``wait_until_still`` waits for the state of the page. ``boxes`` reads each box of a
comparison in one call, so a later change cannot come between them.
"""

from __future__ import annotations

from playwright.sync_api import Locator, Page
from playwright.sync_api import TimeoutError as PlaywrightTimeout

_WAIT_MS = 15000

# The reads of a machine page that change its height, as patterns of the address.
HOST_READS = (
    r"/api/v1/me$",
    r"/api/v1/hosts/[^/?]+$",
    r"/api/v1/grid/gaps\?",
    r"/api/v1/dossiers/[^/]+/activity\?",
    r"/api/v1/hunts/observations\?",
    r"/api/v1/investigations\?(?!.*since=)",
    r"/api/v1/investigations\?.*since=",
    r"/api/v1/threats\?",
    r"/api/v1/leads\?status=all",
    r"/api/v1/leads\?status=open_or_hunting",
)

# The browser records a resource when its answer ended, so a read that the page did not
# send yet is open too. The page is still when its size is equal in five frames in a row.
_OPEN = """(reads) => {
  const ended = performance.getEntriesByType('resource').map((r) => r.name);
  const open = reads.filter((read) => !ended.some((name) => new RegExp(read).test(name)));
  const main = document.querySelector('main');
  if (!main) return [...open, 'no page'];
  if (main.querySelector('[aria-busy="true"], [aria-label="loading"]')) open.push('a loading part');
  if (document.fonts.status !== 'loaded') open.push('a font');
  const size = [main.scrollHeight, main.scrollWidth, main.clientHeight, main.clientWidth].join();
  const last = window.__stillPage ?? {};
  const frames = open.length === 0 && last.size === size ? last.frames + 1 : 0;
  window.__stillPage = { size, frames };
  if (frames < 5) open.push('a change of the size');
  return open;
}"""


def wait_until_still(page: Page, *reads: str) -> None:
    """Wait until each read ended, no part loads and the size of the page stays."""
    try:
        page.wait_for_function(
            f"(reads) => ({_OPEN})(reads).length === 0", arg=list(reads), timeout=_WAIT_MS
        )
    except PlaywrightTimeout as error:
        raise AssertionError(f"{page.url} waits for {page.evaluate(_OPEN, list(reads))}") from error


def boxes(*targets: Locator) -> list[dict[str, float]]:
    """The boxes of the targets in one read of the page.

    Each target must name one element, and that element must take room. An element that is
    not shown has a box of zeros, and a box of zeros fits anywhere.
    """
    found: list[dict[str, float]] = targets[0].page.evaluate(
        """(elements) => elements.map((element) => {
             const { x, y, width, height } = element.getBoundingClientRect();
             return { x, y, width, height };
           })""",
        [target.element_handle() for target in targets],
    )
    for target, box in zip(targets, found, strict=True):
        assert box["width"] > 0, (target, box)
        assert box["height"] > 0, (target, box)
    return found
