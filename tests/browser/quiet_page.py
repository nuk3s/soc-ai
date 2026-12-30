"""Open a page and wait until it is quiet.

``wait_until="networkidle"`` waits 500 ms of real time after the last request of a page
load, and the suite loads about 1,100 pages that way. ``open_page`` waits for the state
that those 500 ms stand for:

* the document and its fonts loaded, and no request is open;
* no timer of 500 ms or less waits. The console puts a scroll place back after 200 ms and
  asks for the plan of a selection after 250 ms. A page that starts such a timer again and
  again is quiet 500 ms after its last change, as with ``networkidle``;
* no animation of 500 ms or less runs, such as the slide of a panel;
* the page then drew ``_FRAMES`` frames in a row with no change of its size or
  its text. A busy machine draws its frames later, so the wait gets longer there.
"""

from __future__ import annotations

import time
from itertools import count
from weakref import WeakKeyDictionary

from playwright.sync_api import Frame, Page, Request, Response
from playwright.sync_api import TimeoutError as PlaywrightTimeout

_WAIT_S = 30.0  # the default limit of a page load
_FRAMES = 5
_SHORT_MS = 500

# The timers of the page that wait for a short time, and the reads that it started.
_RECORD = """(limit) => {
  const reads = (window.__reads = []);
  const read = window.fetch;
  window.fetch = (what, ...rest) => {
    reads.push(new URL(what?.url ?? what, location.href).href);
    return read.call(window, what, ...rest);
  };
  const open = (window.__shortTimers = new Set());
  const set = window.setTimeout, clear = window.clearTimeout;
  window.setTimeout = (run, ms, ...args) => {
    if (typeof run !== 'function' || (ms ?? 0) > limit) return set.call(window, run, ms, ...args);
    const id = set.call(window, () => { open.delete(id); run(...args); }, ms);
    open.add(id);
    return id;
  };
  window.clearTimeout = (id) => { open.delete(id); clear.call(window, id); };
}"""

# The reads of this list that no longer wait on this document. The browser records a read
# when its answer ended, so a read of this document is over when it has as many records as
# starts. A read with no start belongs to the document before this one.
_OVER = """(urls) => {
  const ended = performance.getEntriesByType('resource').map((entry) => entry.name);
  const times = (list, url) => list.filter((name) => name === url).length;
  return urls.filter((url) => window.__reads
    && times(window.__reads, url) <= times(ended, url));
}"""

# One look for each frame. A new key starts the count again.
_QUIET = """([key, frames, limit]) => {
  if (!document.body) return false;  // the page only starts to load
  const main = document.querySelector('main') ?? document.body;
  const size = [main.scrollHeight, main.scrollWidth, main.clientHeight, main.clientWidth,
    document.body.getElementsByTagName('*').length, document.body.textContent.length,
    performance.getEntriesByType('resource').length].join();
  const loads = document.readyState !== 'complete' || document.fonts.status !== 'loaded'
    || document.getAnimations().some((move) => move.playState === 'running'
      && move.effect.getComputedTiming().endTime <= limit);
  const now = performance.now();
  const last = window.__quietPage ?? {};
  const same = !loads && last.key === key && last.size === size;
  const since = !loads && last.size === size ? last.since : now;
  const waits = (window.__shortTimers?.size ?? 0) > 0 && now - since < limit;
  window.__quietPage = { key, size, since, frames: same && !waits ? last.frames + 1 : 0 };
  return window.__quietPage.frames >= frames;
}"""


def _loads_page(request: Request) -> bool:
    return request.is_navigation_request() and request.frame.parent_frame is None


class _Requests:
    """The open requests of the document that one page shows."""

    def __init__(self, page: Page) -> None:
        self.open: set[Request] = set()
        self._loads = False
        page.add_init_script(f"({_RECORD})({_SHORT_MS})")
        page.on("request", self._start)
        page.on("response", self._answer)
        page.on("framenavigated", self._shown)
        page.on("requestfinished", self._end)
        page.on("requestfailed", self._end)

    def _start(self, request: Request) -> None:
        # document.fonts holds the state of the fonts.
        if not _loads_page(request) and request.resource_type != "font":
            self.open.add(request)

    def _answer(self, response: Response) -> None:
        """The answer of a page load. The new document comes next."""
        if _loads_page(response.request):
            self._loads = True

    def _shown(self, frame: Frame) -> None:
        """A new document is on the page. Some requests of the old one get no end.

        The event also comes for a move inside the document, and that one ends no request.
        """
        if frame.parent_frame is None and self._loads:
            self._loads = False
            self.open.clear()

    def _end(self, request: Request) -> None:
        self.open.discard(request)

    def drop_reads_that_are_over(self, page: Page) -> None:
        """Forget each read of an old document that got no end from the browser."""
        reads = {request for request in self.open if request.resource_type == "fetch"}
        over = page.evaluate(_OVER, [request.url for request in reads])
        self.open -= {request for request in reads if request.url in over}


_requests: WeakKeyDictionary[Page, _Requests] = WeakKeyDictionary()


def _watch(page: Page) -> _Requests:
    if page not in _requests:
        _requests[page] = _Requests(page)
    return _requests[page]


def wait_until_quiet(page: Page) -> None:
    """Wait for the state above. ``open_page`` must have opened the page, or a request that
    started before this call is not in the count."""
    requests = _watch(page)
    deadline = time.monotonic() + _WAIT_S
    for look in count(1):
        left = (deadline - time.monotonic()) * 1000
        open_now = sorted(request.url for request in requests.open)
        if left <= 0:
            raise AssertionError(f"{page.url} is not quiet. Its open requests: {open_now}")
        if open_now:
            page.wait_for_timeout(20)
            if look % 50 == 0:  # about one time in a second
                requests.drop_reads_that_are_over(page)
            continue
        try:
            page.wait_for_function(_QUIET, arg=[look, _FRAMES, _SHORT_MS], timeout=left)
        except PlaywrightTimeout as error:
            raise AssertionError(f"{page.url} still loads a part or changes its size") from error
        if not requests.open:
            return


def open_page(page: Page, url: str) -> None:
    """Go to the address and wait until the page is quiet."""
    _watch(page)
    page.goto(url)
    wait_until_quiet(page)


def reload_page(page: Page) -> None:
    """Load the page again and wait until it is quiet."""
    _watch(page)
    page.reload()
    wait_until_quiet(page)


def pass_time(page: Page, seconds: int) -> None:
    """Let the page live through this time on its own clock (``page.clock.install()``).

    Each step moves the clock by one second, so each timer of the page fires in its order.
    The page is quiet before the next step, so an answer of the server and the timer that
    follows it have their place in the time, as they have in real time.
    """
    for _ in range(seconds):
        page.clock.run_for(1000)
        wait_until_quiet(page)
