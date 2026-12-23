"""A refused press of the demo reads as the demo, and as no fault.

Six controls of the demo gave a red box with "The API refused", a "failed:"
line, a wrong reason or no message at all (final review, R41). Three more, Hunt
this lead and the two presses of the notifications, gave the refusal an alert
role. Each one now states the demo sentence once, in the neutral tone. The
presses of the runbooks, the backtest, the hunt page, the lead page, the
investigation page, the campaign page and the Analytics tab follow the same rule.

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

# The web shell investigation: its alert has no recording.
WEB_SHELL = "01DEMOD76ECJH7M1PRCCFE1TEM"
# A finding investigation with open questions: the press is a write.
OPEN_QUESTIONS = "01DEMO7C4TTN4E7W99ZWHG3MTX"
BLOCKED = "The read-only demo blocks this action. A live deployment runs it."
READ_ONLY = "The demo is read-only. It replays stored investigations. This action is off."
NO_RECORDING = (
    "The demo cannot replay this investigation. A live deployment starts a new investigation."
)


@pytest.fixture
def desk(page: Page) -> Page:
    page.set_viewport_size({"width": 1440, "height": 900})
    page.set_default_timeout(15000)
    return page


def _calm(page: Page, sentence: str) -> None:
    """The sentence shows once, and no word of the page blames the API."""
    expect(page.get_by_text(sentence)).to_have_count(1)
    expect(page.get_by_text(sentence)).to_be_visible()
    text = page.locator("body").inner_text()
    assert "The API refused" not in text
    assert "failed:" not in text
    assert "aged out" not in text
    for box in page.get_by_role("alert").all():
        assert sentence not in box.inner_text()


def test_re_run_of_an_alert_with_no_recording(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/investigation/{WEB_SHELL}")
    desk.get_by_role("button", name="Re-run investigation").first.click()
    confirm = desk.get_by_role("dialog").get_by_role("button", name=re.compile("Re-run"))
    if confirm.count():
        confirm.first.click()
    _calm(desk, NO_RECORDING)


def test_investigate_again_with_the_open_questions(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/investigation/{OPEN_QUESTIONS}")
    desk.get_by_role("button", name=re.compile("Investigate again")).first.click()
    _calm(desk, READ_ONLY)


def test_bulk_investigate(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/alerts")
    desk.get_by_role("button", name=re.compile("^Bulk Investigate")).first.click()
    desk.get_by_role("button", name="Start the sweep").click()
    _calm(desk, READ_ONLY)


def test_bulk_hunt_again(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/hunts?tab=hunts&range=30d")
    expect(desk.get_by_text("Logons of svc-backup outside its backup window")).to_be_visible()
    # The first box selects the whole page, and the second is a running hunt.
    boxes = desk.get_by_role("checkbox")
    boxes.nth(2).click()
    boxes.nth(3).click()
    desk.get_by_role("button", name=re.compile(r"^Hunt again \(2\)")).click()
    _calm(desk, READ_ONLY)


def test_record_authorized_activity_on_a_campaign(desk: Page, demo_mode_stack: dict) -> None:
    refused: list[str] = []
    desk.on("response", lambda r: refused.append(r.url) if r.status == 403 else None)
    desk.goto(f"{demo_mode_stack['base_url']}/app/campaigns/1")
    desk.get_by_role("button", name="Record authorized activity").first.click()
    dialog = desk.get_by_test_id("authorize-campaign-dialog")
    expect(dialog).to_be_visible()
    _calm(desk, BLOCKED)
    assert "Only an admin" not in dialog.inner_text()
    assert refused == []


@pytest.mark.parametrize("place", ["page", "bell"])
def test_the_x_of_a_notification_keeps_the_row(
    desk: Page, demo_mode_stack: dict, place: str
) -> None:
    posts: list[str] = []
    desk.on("request", lambda r: posts.append(r.url) if r.method == "POST" else None)
    if place == "page":
        desk.goto(f"{demo_mode_stack['base_url']}/app/notifications?range=30d")
        rows = desk.get_by_test_id("notification-row")
        close = rows.get_by_role("button", name="Dismiss")
    else:
        desk.goto(f"{demo_mode_stack['base_url']}/app/hosts", wait_until="networkidle")
        desk.get_by_role("button", name=re.compile("^Notifications")).first.click()
        rows = desk.get_by_role("button", name="Dismiss", exact=True)
        close = rows
    expect(close.first).to_be_visible()
    before = rows.count()
    close.first.click()
    _calm(desk, BLOCKED)
    assert rows.count() == before
    assert posts == []


def test_hunt_this_lead(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/hunts?tab=leads&range=30d")
    desk.get_by_role("button", name="Hunt this lead").first.click()
    _calm(desk, READ_ONLY)


@pytest.mark.parametrize("path", ["/app/needs-you", "/app/leads/5"])
def test_hunt_this_lead_on_needs_you_and_on_the_lead_page(
    desk: Page, demo_mode_stack: dict, path: str
) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}{path}")
    desk.get_by_role("button", name="Hunt this lead").first.click()
    _calm(desk, READ_ONLY)


@pytest.mark.parametrize("place", ["page", "bell"])
@pytest.mark.parametrize(
    ("control", "sentence"),
    [("notifications-mark-hits-read", READ_ONLY), ("notifications-dismiss-window", BLOCKED)],
)
def test_the_two_presses_of_the_notifications(
    desk: Page, demo_mode_stack: dict, place: str, control: str, sentence: str
) -> None:
    if place == "page":
        desk.goto(f"{demo_mode_stack['base_url']}/app/notifications?range=30d")
    else:
        desk.goto(f"{demo_mode_stack['base_url']}/app/hosts", wait_until="networkidle")
        desk.get_by_role("button", name=re.compile("^Notifications")).first.click()
    desk.get_by_test_id(control).click()
    _calm(desk, sentence)
    # The press changed nothing, so its button stays.
    expect(desk.get_by_test_id(control)).to_be_enabled()


# The investigation that failed, and a hunt that found a threat.
ERROR_INVESTIGATION = "01DEMODSC002931CYDZFNHTV9P"
THREAT_HUNT = "01DEMOQ6WY2VH216A77XQYWJVB"
SAMPLE_HUNT = "01DEMOHUNT000000000000SSH1"


def _no_red(page: Page) -> None:
    """The sentence stands in the frame of the demo, and no red or amber text holds it."""
    expect(page.get_by_test_id("demo-refusal")).to_have_count(1)
    tones = page.get_by_test_id("demo-refusal").evaluate(
        "el => [...el.querySelectorAll('*'), el, el.parentElement].map(n => n.className).join(' ')"
    )
    assert "text-danger" not in tones
    assert "text-warn" not in tones


def test_load_starter_pack(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/runbooks")
    desk.get_by_role("button", name="Load starter pack").click()
    _calm(desk, READ_ONLY)
    _no_red(desk)


@pytest.mark.parametrize("press", ["Approve", "Save changes"])
def test_the_editor_of_a_runbook(desk: Page, demo_mode_stack: dict, press: str) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/runbooks")
    # The first runbook of the seed is a draft, so its editor offers Approve.
    desk.get_by_role("button", name="Edit", exact=True).first.click()
    desk.get_by_label("Title").fill("IP lookup services, changed")
    desk.get_by_role("button", name=press, exact=True).click()
    _calm(desk, READ_ONLY)
    _no_red(desk)


def test_draft_a_runbook_from_history(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/runbooks")
    desk.get_by_role("button", name="Draft from history", exact=True).click()
    _calm(desk, "The demo is read-only. The admin config is off.")
    _no_red(desk)


def test_start_a_backtest(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/backtest")
    desk.get_by_role("button", name="Run backtest").click()
    desk.get_by_role("button", name="Start backtest").click()
    _calm(desk, READ_ONLY)
    _no_red(desk)


@pytest.mark.parametrize("press", ["Open an investigation", "Draft an analytic"])
def test_a_finding_of_a_hunt(desk: Page, demo_mode_stack: dict, press: str) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/hunts/{THREAT_HUNT}")
    desk.get_by_role("button", name=press).first.click()
    _calm(desk, READ_ONLY)
    _no_red(desk)


def test_dismiss_a_lead(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/leads/5")
    desk.get_by_role("button", name="Dismiss", exact=True).click()
    desk.get_by_test_id("dismiss-reason-select").select_option(index=1)
    desk.get_by_role("button", name="Confirm dismiss").click()
    _calm(desk, READ_ONLY)
    _no_red(desk)


def test_reopen_a_lead(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/leads/1")
    desk.get_by_test_id("lead-reopen").click()
    _calm(desk, READ_ONLY)
    _no_red(desk)


def test_close_with_no_verdict(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/needs-you")
    desk.get_by_test_id("needs-you-item-close").first.click()
    form = desk.get_by_test_id("needs-you-item-close-confirm")
    form.get_by_label("Reason").fill("No evidence is left.")
    form.get_by_role("button", name="Close with no verdict").click()
    _calm(desk, BLOCKED)
    _no_red(desk)


def test_override_a_verdict(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/investigation/{WEB_SHELL}")
    desk.get_by_role("button", name="Override verdict").first.click()
    dialog = desk.get_by_role("dialog")
    dialog.get_by_role("combobox").select_option("false_positive")
    dialog.get_by_role("textbox").fill("The team tested the server.")
    dialog.get_by_role("button", name="Confirm override").click()
    _calm(desk, BLOCKED)
    _no_red(desk)


def test_delete_an_investigation(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/investigation/{ERROR_INVESTIGATION}")
    desk.get_by_test_id("investigation-more").click()
    desk.get_by_text("Delete investigation").click()
    desk.get_by_role("button", name="Confirm delete").click()
    _calm(desk, READ_ONLY)
    _no_red(desk)


@pytest.mark.parametrize(("campaign", "press"), [(2, "Revoke"), (3, "Open again")])
def test_undo_the_decision_of_a_campaign(
    desk: Page, demo_mode_stack: dict, campaign: int, press: str
) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/campaigns/{campaign}")
    desk.get_by_role("button", name=press, exact=True).click()
    # The confirm takes a reason or a note.
    form = desk.get_by_test_id("campaign-decision")
    if form.get_by_role("textbox").count():
        form.get_by_role("textbox").first.fill("The test ended.")
    desk.get_by_role("button", name=press, exact=True).last.click()
    _calm(desk, BLOCKED)
    _no_red(desk)


@pytest.mark.parametrize("press", ["Mark read", "Mark 2 read"])
def test_mark_the_hits_of_an_analytic_read(desk: Page, demo_mode_stack: dict, press: str) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/hunts?tab=analytics&range=30d")
    desk.get_by_role("button", name=press, exact=True).first.click()
    _calm(desk, READ_ONLY)
    _no_red(desk)
    assert "Try again" not in desk.locator("body").inner_text()


def test_hunt_again_on_the_sample_hunt_gives_the_button_back(
    desk: Page, demo_mode_stack: dict
) -> None:
    """The demo answers with the id of the hunt on the page, so the page does not change."""
    desk.goto(f"{demo_mode_stack['base_url']}/app/hunts/{SAMPLE_HUNT}")
    again = desk.get_by_role("button", name="Hunt again", exact=True)
    again.click()
    expect(
        desk.get_by_text("The demo starts no hunt. This page shows a recorded hunt as a sample.")
    ).to_be_visible()
    expect(again).to_be_enabled()
    expect(desk.get_by_role("button", name="Starting")).to_have_count(0)
