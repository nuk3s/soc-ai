"""A read that a test holds has no time limit.

The console stops a read after 20 s (``REQUEST_TIMEOUT_MS``, lib/api.ts) and shows
that the read failed. A test that holds a read compares the page before and after
the answer. When the machine stood still for 20 s, the limit came before the first
look of the test, so the page showed the failure and no loading state (gate under
load 2026-12-27). The unit tests of lib/api cover the limit.
"""

from __future__ import annotations

from playwright.sync_api import Page

_NO_LIMIT = "() => { AbortSignal.timeout = () => new AbortController().signal; }"


def no_read_limit(page: Page) -> None:
    """Take the time limit from each read of this page, now and after a load."""
    page.add_init_script(f"({_NO_LIMIT})()")
    page.evaluate(_NO_LIMIT)
