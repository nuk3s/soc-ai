"""Every seeded investigation of the public demo opens with no crash card.

The demo seeds the investigations of ``soc_ai/demo/fixtures.json``. Six hunt
investigations had a subject with no ``finding_ordinals`` and no
``document_ids``, so their page threw during render and showed the crash card
of ``ErrorBoundary`` (outside review 2, finding A1). A check of one page per
feature did not see it, because no check opened those six pages.

This check opens each seeded investigation in turn. It fails on the crash card,
on a page error, or on a page that does not show the investigation brief. A
seed change that drops a field the page reads fails here.

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page
from playwright.sync_api import TimeoutError as PlaywrightTimeout

from tests.browser.quiet_page import open_page

pytestmark = pytest.mark.browser

_WAIT_MS = 15000

# The crash card of ErrorBoundary, by its test id and by its heading. The
# heading also matches the card of a release before the test id.
_CRASH = '[data-testid=route-error], :text("This page could not load")'
_LOADED = "[data-testid=investigation-brief]"


def test_every_seeded_investigation_opens(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    ids = [inv["id"] for inv in demo_mode_stack["fixtures"]["investigations"]]
    assert ids, "the demo fixtures hold no investigation"
    errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    failures: dict[str, str] = {}
    for inv_id in ids:
        errors.clear()
        open_page(page, f"{base}/app/investigation/{inv_id}")
        try:
            page.wait_for_selector(f"{_LOADED}, {_CRASH}", timeout=_WAIT_MS)
        except PlaywrightTimeout:
            failures[inv_id] = "neither the page nor the crash card in time"
            continue
        crash = page.locator(_CRASH)
        if crash.count():
            failures[inv_id] = "crash card: " + " ".join(crash.first.inner_text().split())
        elif errors:
            failures[inv_id] = "page error: " + "; ".join(errors)
        elif not page.locator(_LOADED).count():
            failures[inv_id] = "no investigation brief"
    assert not failures, f"{len(failures)} of {len(ids)} seeded investigations fail: {failures}"
