"""Start hunt in the demo says that the page is a recorded sample.

The demo opens a stored hunt on another subject. The objective "Find new
services on servers" opened a hunt for SSH lateral movement, and no text of the
page said why (final review, R46).

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

NOTE = "The demo starts no hunt. This page shows a recorded hunt as a sample."


def test_start_hunt_opens_a_page_that_names_its_sample(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{base}/app/hunts")
    page.get_by_role("button", name="New hunt").first.click()
    page.get_by_role("textbox").last.fill("Find new services on servers")
    page.get_by_role("button", name=re.compile("^Start hunt")).click()
    page.wait_for_url(re.compile(r"/app/hunts/01"))
    expect(page.get_by_text(NOTE)).to_be_visible()
    expect(page.get_by_text(NOTE)).to_have_count(1)
    # NEGATIVE CONTROL: the same hunt from its address starts nothing.
    page.goto(f"{base}/app/hunts?tab=hunts&range=30d")
    page.get_by_text("Logons of svc-backup outside its backup window").first.click()
    page.wait_for_url(re.compile(r"/app/hunts/01"))
    expect(page.get_by_role("heading", level=1)).to_be_visible()
    expect(page.get_by_text(NOTE)).to_have_count(0)


def test_the_host_page_of_a_queued_lead_promises_no_hunt(page: Page, demo_mode_stack: dict) -> None:
    """The lead page and the host page state the same wait for lead 8."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{base}/app/hosts/10.20.10.40")
    work = page.get_by_test_id("host-situation")
    expect(work).to_contain_text("Lead 8 waits on auto-hunt. The demo starts no hunt.")
    expect(page.get_by_text("within a minute")).to_have_count(0)
    page.goto(f"{base}/app/leads/8")
    expect(
        page.get_by_text("The lead waits on auto-hunt. The demo starts no hunt.")
    ).to_be_visible()
    # The page of the last hunt of the lead states the same wait.
    page.goto(f"{base}/app/hunts/01DEMOPM1CRBHKX9QJG97BFTR0")
    expect(
        page.get_by_text("The lead waits on auto-hunt. The demo starts no hunt.")
    ).to_be_visible()
    expect(page.get_by_text("Lead 8 waits on you")).to_have_count(0)
