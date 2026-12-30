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

from tests.browser.quiet_page import open_page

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
    # The bell shows the faults of the demo first: "Triage failed: ET MALWARE". A title of a
    # notification is no answer to the press (dogfood 2026-12-27, SS2-01).
    for title in page.get_by_test_id("bell-title").all_inner_texts():
        text = text.replace(title, "")
    assert "The API refused" not in text
    assert "failed:" not in text
    assert "aged out" not in text
    for box in page.get_by_role("alert").all():
        assert sentence not in box.inner_text()


def test_investigate_again_on_an_alert_with_no_recording(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/investigation/{WEB_SHELL}")
    desk.get_by_role("button", name="Investigate again", exact=True).first.click()
    confirm = desk.get_by_role("dialog").get_by_role(
        "button", name=re.compile("Replace the analyst verdict|Start a live investigation")
    )
    if confirm.count():
        confirm.first.click()
    _calm(desk, NO_RECORDING)


def test_investigate_again_with_the_open_questions(desk: Page, demo_mode_stack: dict) -> None:
    desk.goto(f"{demo_mode_stack['base_url']}/app/investigation/{OPEN_QUESTIONS}")
    desk.get_by_role("button", name="Investigate again with these questions").first.click()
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
        open_page(desk, f"{demo_mode_stack['base_url']}/app/hosts")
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


@pytest.mark.parametrize(
    ("place", "control", "sentence"),
    [
        # The page offers no press on a shadow hit (dogfood 2026-12-27, SS2-02).
        ("bell", "notifications-mark-hits-read", READ_ONLY),
        ("page", "notifications-dismiss-window", BLOCKED),
        ("bell", "notifications-dismiss-window", BLOCKED),
    ],
)
def test_the_two_presses_of_the_notifications(
    desk: Page, demo_mode_stack: dict, place: str, control: str, sentence: str
) -> None:
    if place == "page":
        desk.goto(f"{demo_mode_stack['base_url']}/app/notifications?range=30d")
    else:
        open_page(desk, f"{demo_mode_stack['base_url']}/app/hosts")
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
    desk.get_by_role("button", name="Edit: ").first.click()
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
    # The name of the button ends with the analytic or the hit.
    desk.get_by_role("button", name=f"{press}: ").first.click()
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
        desk.get_by_text("The demo starts no hunt. This page shows a sample hunt.")
    ).to_be_visible()
    expect(again).to_be_enabled()
    expect(desk.get_by_role("button", name="Starting")).to_have_count(0)


@pytest.mark.parametrize("width", [1440, 390])
@pytest.mark.parametrize("form", ["demo_copies_stack", "demo_mode_stack"])
def test_no_page_of_the_demo_offers_what_the_demo_cannot_do(
    page: Page, request: pytest.FixtureRequest, form: str, width: int
) -> None:
    """The sign-in page, a host page, and a settled verdict with open questions."""
    stack = request.getfixturevalue(form)
    base_url = stack if isinstance(stack, str) else stack["base_url"]
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base_url}/app/login")
    expect(page.get_by_role("heading", name="The demo has no accounts")).to_be_visible()
    expect(page.locator("body")).not_to_contain_text(re.compile("admin access|Sign in"))
    page.get_by_role("button", name="Open the console").click()
    expect(page).to_have_url(re.compile("/app/needs-you"))

    page.goto(f"{base_url}/app/hosts/10.20.0.20")
    line = "The demo does not show the controls that declare values and resolve disagreements."
    expect(page.get_by_text(line)).to_be_visible()
    expect(page.locator("body")).not_to_contain_text("Sign in")

    page.goto(f"{base_url}/app/investigation/01DEMOPGZVMA2X3SZFE25S10GS")
    questions = page.get_by_test_id("open-questions")
    expect(questions).to_contain_text("Residual open questions")
    expect(questions.get_by_role("button", name="Resolve in chat")).to_be_visible()
    expect(questions.get_by_role("button", name=re.compile("Investigate again"))).to_have_count(0)


def test_a_document_that_the_demo_refuses_to_read(desk: Page, demo_copies_stack: str) -> None:
    """The demo gives its own reason, and Retry reads the document."""
    hint = "The demo has too many requests now. Try again in one minute."
    body = {"detail": {"reason": "demo_overload", "hint": hint}}
    desk.route("**/api/v1/events/**", lambda r: r.fulfill(status=503, json=body))
    desk.goto(f"{demo_copies_stack}/app/hunts/{THREAT_HUNT}")
    desk.get_by_title(re.compile("document id. Open it")).first.click()
    drawer = desk.get_by_role("dialog", name="Document")
    expect(drawer.get_by_test_id("demo-refusal")).to_have_text(hint)
    expect(drawer).not_to_contain_text("The grid did not answer")
    desk.unroute("**/api/v1/events/**")
    drawer.get_by_role("button", name="Retry").click()
    expect(drawer.get_by_test_id("demo-refusal")).to_have_count(0)
    expect(drawer).to_contain_text("event.dataset")


def test_the_replay_demo_sends_no_write_before_the_status_answers(
    desk: Page, demo_mode_stack: dict
) -> None:
    """The mark in the page names the form, so a held status read opens no action."""
    writes: list[str] = []
    desk.on("request", lambda r: writes.append(r.url) if r.method != "GET" else None)
    desk.route("**/api/v1/demo-status", lambda route: None)
    desk.goto(f"{demo_mode_stack['base_url']}/app/alerts")
    expect(desk.get_by_test_id("demo-banner")).to_contain_text("Nothing here is live.")
    expect(desk.get_by_text("Volume and outcomes")).to_be_visible()
    expect(desk.get_by_role("button", name=re.compile("^Open investigation")).first).to_be_visible()
    desk.keyboard.press("j")
    desk.keyboard.press("a")
    expect(desk.get_by_text(BLOCKED).first).to_be_visible()
    assert writes == []


def test_a_refused_read_of_an_investigation_keeps_its_title_in_words(
    page: Page, demo_mode_stack: dict
) -> None:
    """On a phone the title had one letter on each line, beside the long id."""
    page.set_viewport_size({"width": 390, "height": 844})
    page.route(
        f"**/api/v1/investigations/{WEB_SHELL}*",
        lambda route: route.fulfill(
            status=503, json={"detail": {"reason": "demo_overload", "hint": "The demo is busy."}}
        ),
    )
    page.goto(f"{demo_mode_stack['base_url']}/app/investigation/{WEB_SHELL}")
    title = page.get_by_test_id("investigation-page-title")
    expect(title).to_have_text("Investigation")
    lines = title.evaluate("e => e.offsetHeight / parseFloat(getComputedStyle(e).lineHeight)")
    assert lines < 1.5
    assert page.evaluate("document.documentElement.scrollWidth") <= 390
