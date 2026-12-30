"""Every page of the public demo shows content: the guard that keeps it from going stale.

One check per page against the real demo stack (``demo_mode_stack``: the app in
SOC_AI_DEMO mode seeding ``soc_ai/demo/fixtures.json``, behind the bundled mock
grid). Each check asserts the feature's key content: a non-empty list, a count
above zero, the control that only renders with data. A console change that
empties a page in the demo, or a fixture rebuild that drops a feature, fails
here.

The checks read counts from the API where the page prints them, so they assert
that the pages agree with each other, not a number copied into this file.
Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import quote

import pytest
from playwright.sync_api import Browser, Locator, Page, expect

from tests.browser.quiet_page import open_page

_WAIT_MS = 15000

pytestmark = pytest.mark.browser


def _get(base: str, path: str) -> Any:
    with urllib.request.urlopen(f"{base}{path}", timeout=15) as resp:
        return json.loads(resp.read() or b"null")


def _open(page: Page, base: str, path: str) -> None:
    open_page(page, f"{base}/app{path}")


def _see(page: Page, text: str | re.Pattern[str]) -> None:
    expect(page.get_by_text(text).first).to_be_visible(timeout=_WAIT_MS)


def _in_dom(page: Page, text: str | re.Pattern[str]) -> None:
    """The text is on the page, scrolled into view or not."""
    expect(page.get_by_text(text).first).to_be_attached(timeout=_WAIT_MS)


def _head(page: Page, title: str, note: str | re.Pattern[str]) -> Locator:
    """The section head with the heading ``title`` and the note ``note``.

    A section head holds the title in its heading, then the count and the
    window beside it (one head for every section, f8ac87d5). The title held
    the window and the count as one string, such as "Users · 7d".
    """
    head = page.locator("[data-section-head]").filter(
        has=page.get_by_role("heading", name=title, exact=True)
    )
    expect(head.first).to_be_attached(timeout=_WAIT_MS)
    expect(head.first).to_contain_text(note, timeout=_WAIT_MS)
    return head.first


def _lead(base: str, state: str) -> dict[str, Any]:
    leads = _get(base, "/api/v1/leads?status=all&limit=200")
    for lead in leads:
        hunted = lead.get("hunt_status") == "complete" and (lead.get("hunt_threat_count") or 0)
        if state == "hunted_threat" and hunted and lead["status"] == "hunting":
            return lead
        # A lead that soc-ai closed on the true positives of its hunt. The
        # story also holds promoted leads with no true positive (DM1.3).
        confirmed = lead.get("hunt_outcome") == "threats_confirmed"
        if state == "promoted_threat" and confirmed and lead["status"] == "promoted":
            return lead
        if state == lead["status"]:
            return lead
    raise AssertionError(f"no lead in state {state}")


# --- Home page: the queue -----------------------------------------------------


def test_home_page_alerts_and_status_hold_data(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    needs = _get(base, "/api/v1/needs-you")
    parts = (
        "leads_needing_decision",
        "unread_shadow_hits",
        "untriaged_groups",
        "needs_more_info",
        "pending_actions",
    )
    # Every part holds data. The needs-more-info items are the old item and
    # the hunt findings of the study states (DM1.1, DM1.2, DM1.3).
    assert all(needs[p] > 0 for p in parts), needs
    # The needs-more-info run on bkp01 has a later run with a verdict, so it
    # waits on nobody and is no item.
    items = {i["id"] for i in _get(base, "/api/v1/needs-you/items")["items"]}
    assert "01DEMO8GD7CWRX6QSRMFWGQX8S" not in items
    # The tile counts each decision once: a campaign, an investigation that
    # waits, a lead, an alert group and a rule with open false positives. The
    # waiting actions are detail: one investigation can hold two. The unread
    # shadow hits are a review count.
    decisions = (
        "campaigns",
        "investigations_waiting",
        "leads_needing_decision",
        "untriaged_groups",
        "rules_waiting",
    )
    assert all(needs[p] > 0 for p in decisions), needs
    assert needs["decisions"] == sum(needs[p] for p in decisions)
    assert needs["review"] == needs["unread_shadow_hits"]
    assert needs["total"] == needs["decisions"] + needs["review"]
    # The root opens the queue. The Dashboard is gone (design refresh
    # 2026-11-22): its counts are on the home page, its chart is on Alerts and
    # its operator panels are on Status.
    _open(page, base, "/")
    page.wait_for_url(re.compile(r"/app/needs-you"), timeout=_WAIT_MS)
    # One sentence states the two parts (panel of 1.6.2, O3).
    expect(page.get_by_test_id("needs-you-total")).to_contain_text(
        re.compile(
            rf"^{needs['threat_decisions']} threat decisions? and "
            rf"{needs['housekeeping_decisions']} housekeeping decisions? wait on you\.$"
        ),
        timeout=_WAIT_MS,
    )
    assert needs["threat_decisions"] + needs["housekeeping_decisions"] == needs["decisions"]
    _see(page, re.compile(r"Review \d+ hits in this gap"))
    # A healthy system shows no line of the system state (panel of 1.6.2, O3).
    expect(page.get_by_test_id("needs-you-fault")).to_have_count(0)
    # The rows of the list state the items. No chart draws them again (panel of
    # 1.6.2, O2).
    expect(page.get_by_test_id("needs-you-item").first).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("queue-timeline")).to_have_count(0)
    # A stored link to the Dashboard opens the home page.
    _open(page, base, "/dashboard")
    page.wait_for_url(re.compile(r"/app/needs-you"), timeout=_WAIT_MS)
    _open(page, base, "/alerts")
    _in_dom(page, re.compile(r"Volume and outcomes"))
    _open(page, base, "/operate")
    _in_dom(page, re.compile(r"The last sweep checked \d+ alerts\. It investigated \d+\."))


# --- Alerts ----------------------------------------------------------------------


def test_alerts_show_groups_a_verdict_mix_and_a_shared_flow(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    groups = _get(base, "/api/v1/alerts?range=24h&hide_acked=true&links=true")["groups"]
    assert len(groups) >= 8
    assert any(g.get("siblings") for g in groups), "no group shares a flow"
    _open(page, base, "/alerts")
    _see(page, "ETPRO TROJAN Win32/Emotet CnC Activity (POST)")
    _in_dom(page, re.compile(r"1 true positive, 1 false positive"))
    _in_dom(page, "A true positive is between the same two machines at about the same time.")


def test_alerts_link_an_escalated_alert_to_its_case(demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    groups = _get(base, "/api/v1/alerts?range=24h&hide_acked=false&links=true")["groups"]
    linked = [g for g in groups if g.get("escalatedCount") and g.get("cases")]
    assert linked, "no escalated group names its case"


def test_alert_group_expands_to_its_events(demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    rule = quote("ET WEB_SPECIFIC_APPS Possible SQL Injection UNION SELECT")
    rows = _get(base, f"/api/v1/alerts/events?rule_name={rule}&range=24h")
    assert len(rows) >= 5


# --- Investigations ------------------------------------------------------------


def test_investigations_list_waiting_actions_and_replays(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    listing = _get(base, "/api/v1/investigations?limit=100")
    assert listing["total"] >= 10
    assert listing["backtestReplays"] >= 1
    _open(page, base, "/investigations")
    _see(page, re.compile(r"\d+ backtest replays not counted"))
    _open(page, base, "/investigations?actions=pending")
    _see(page, "Escalate to case")


def test_investigation_page_shows_citations_follow_up_note_and_blocked_action(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    runs = {i["id"]: i for i in demo_mode_stack["fixtures"]["investigations"]}
    psexec = "01DEMOMN84EQQ566EMY50AFMFS"
    # A cited grid document opens in the drawer.
    cite = next(c for c in runs[psexec]["report"]["citations"] if re.fullmatch(r"\w{20}", c))
    assert _get(base, f"/api/v1/events/{cite}")["id"] == cite
    _open(page, base, f"/investigation/{psexec}")
    # The brief holds the citations in a section with its own label (the
    # investigation brief, c4ba1a9d). The label lost its colon.
    _see(page, re.compile(r"^Cited evidence$"))
    _see(page, cite)
    # The answered follow-up of a needs-more-info run.
    nmi = next(
        i for i in runs.values() if (i.get("report") or {}).get("follow_up") and i["verdict"]
    )
    _open(page, base, f"/investigation/{nmi['id']}")
    _see(page, re.compile(r"A newer investigation on this alert reached true positive"))
    # The analyst's verdict note.
    noted = next(
        i for i in runs.values() if (i.get("rationale") or "").startswith("Verdict set by")
    )
    _open(page, base, f"/investigation/{noted['id']}")
    # The headline is the note itself, and the receipt of the override names
    # the analyst once (the investigation brief, c4ba1a9d, triage-4). The
    # receipt took the place of the "Set by" block (9e7d8d99, triage-x2).
    who, note = re.fullmatch(r"Verdict set by (\S+): (.+)", noted["rationale"], re.S).groups()
    expect(page.get_by_test_id("verdict-headline")).to_have_text(note.strip(), timeout=_WAIT_MS)
    expect(page.get_by_test_id("override-receipt")).to_contain_text(
        f"{who} set the verdict to", timeout=_WAIT_MS
    )
    # A backtest replay: its action is blocked, and the page says why.
    replay = next(i for i in runs.values() if i.get("started_by") == "backtest")
    _open(page, base, f"/investigation/{replay['id']}")
    _in_dom(page, "Not executable. This investigation is a backtest replay.")


def test_investigation_page_shows_the_same_flow_block(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    smb = next(
        i
        for i in demo_mode_stack["fixtures"]["investigations"]
        if i["rule_name"].startswith("ET POLICY SMB2")
    )
    _open(page, base, f"/investigation/{smb['id']}")
    _in_dom(page, "A true positive is between the same two machines at about the same time.")


# --- Hunts, analytics, leads -----------------------------------------------------


def test_hunts_page_holds_leads_hits_hunts_and_schedules(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    leads = _get(base, "/api/v1/leads?status=all&limit=200")
    states = {(lead["status"], lead.get("hunt_status")) for lead in leads}
    assert ("open", None) in states  # new, left to the analyst
    assert ("hunting", "running") in states  # in progress
    assert ("hunting", "complete") in states  # hunted, waits on a decision
    assert ("promoted", "complete") in states  # closed by soc-ai on verdicts
    assert any(lead.get("dismissed_reason") not in (None, "hunt_clean") for lead in leads)
    hits = _get(base, "/api/v1/hunts/hits?days=7&filter=all&limit=50&offset=0")
    assert hits["hits"], "no analytic hit in 7 days"
    assert _get(base, "/api/v1/hunts/shadow-hits?limit=10")["unread"] > 0
    kinds = {h["kind"] for h in _get(base, "/api/v1/hunts")}
    assert {"chat", "lead", "scheduled", "triggered"} <= kinds
    assert len(_get(base, "/api/v1/hunt-schedules")) >= 2
    # The console has one tab for each job. The plain address opens the leads.
    _open(page, base, "/hunts")
    # A lead row is a Row: its state column shows the short word, and the chip
    # keeps the whole state in data-label (3b347903, bf9ea6db).
    hunted = page.locator('[data-testid="lead-status"][data-label="Hunted · Threat found"]')
    expect(hunted.first).to_be_visible(timeout=_WAIT_MS)
    expect(hunted.first).to_have_text("Threat found")
    _open(page, base, "/hunts?tab=analytics")
    # The label states the two windows apart. Their sum is the hits on the list.
    window = hits["window"]
    assert window["in_window"] + window["older_unread"] == hits["counts"]["all"] > 0
    # The three numbers of every surface, with the window (lab round 2026-11-22, WI2).
    assert window["in_window"] == window["new"] + window["seen_again"]
    _in_dom(
        page,
        f"last 7 days: {window['new']} new · {window['seen_again']} seen again · "
        f"{window['unread_any_age']} unread at any age",
    )
    _open(page, base, "/hunts?tab=hunts")
    _in_dom(page, "Scheduled hunts")


def test_analytics_tab_shows_a_held_analytic_and_a_failed_sweep(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    held = [a for a in _get(base, "/api/v1/analytics")["analytics"] if a.get("held_by_system")]
    assert held, "no analytic held by soc-ai"
    # The analytic that soc-ai held after the grid gap. The other held
    # analytic broke the daily limit of an approval (DM1.7) and has no gap hold.
    (gap,) = [a for a in held if a["id"] == "profile-connection-rate-collapsed"]
    detail = _get(base, f"/api/v1/analytics/{gap['id']}")
    assert detail["gap_hold"] and detail["gap_hold"]["return_offered"]
    _open(page, base, "/hunts?tab=analytics")
    _in_dom(page, "Paused by soc-ai")
    _in_dom(page, re.compile(r"\d+ of \d+ sweeps failed in 24 h"))


def test_hunt_page_shows_finding_verdicts_and_a_shared_investigation(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    promoted = _lead(base, "promoted_threat")
    _open(page, base, f"/hunts/{promoted['hunt_id']}")
    _see(page, "True positive")
    _in_dom(page, re.compile(r"F\d shares this investigation\."))


def test_lead_page_shows_the_timeline_and_a_grid_gap_mark(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    lead = _lead(base, "hunted_threat")
    _open(page, base, f"/leads/{lead['id']}")
    _see(page, "Hunted · Threat found")
    _head(page, "Timeline", re.compile(r"\d+ observations"))
    _in_dom(page, re.compile(r"Marked benign by \S+: The grid held no data"))


# --- Hosts and entities ----------------------------------------------------------


def test_hosts_list_holds_the_estate(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    rows = _get(base, "/api/v1/hosts?limit=200")["rows"]
    assert len(rows) >= 12
    roles = {r["role"]["state"] for r in rows}
    assert {"declared", "inferred"} <= roles
    assert roles & {"low_confidence", "stale"}
    assert any(r["flags"]["conflict"] for r in rows)
    _open(page, base, "/hosts")
    _see(page, f"{len(rows)} machines")
    _in_dom(page, "domain controller")


def test_host_page_agrees_with_its_entity_page(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    rows = _get(base, "/api/v1/hosts?limit=200")["rows"]
    jump = next(r for r in rows if r["name"] == "jump01")
    host_runs = _get(
        base, f"/api/v1/investigations?entity={quote(jump['key'])}&limit=100&since=2000-01-01"
    )
    summary = _get(base, f"/api/v1/entity/{jump['primary_ip']}")["summary"]
    leads = _get(base, f"/api/v1/leads/count?status=all&entity={jump['primary_ip']}")
    seen = _get(base, f"/api/v1/hunts/observations?entity={jump['primary_ip']}&days=7")
    assert host_runs["total"] >= 2
    assert host_runs["total"] == summary["investigationCount"]
    assert leads["total"] == summary["leadCount"] >= 1
    assert len(seen["observations"]) == summary["observationCount"] >= 1
    # Every count of the host page reads the window of its 24h and 7d buttons.
    _open(page, base, f"/hosts/{quote(jump['key'], safe='')}?range=7d")
    _see(page, "jump01")
    # The title of the panel holds no window and no count. The note states
    # the window, and the badge states the count (c4798bda, shell-w10).
    runs_head = _head(page, "Investigations on this host", "Last 7d")
    expect(runs_head.locator("[data-tone]").first).to_have_text(
        re.compile(r"^[1-9][\d,]*$"), timeout=_WAIT_MS
    )
    _head(page, "Users", "Last 7d")
    _head(page, "Peers", "Last 7d")
    seen_head = _head(page, "Observations on this host", "Last 7d")
    # The count of the rows is the badge beside the title.
    expect(seen_head.locator("[data-tone]").first).to_have_text(
        re.compile(r"^[1-9][\d,]*$"), timeout=_WAIT_MS
    )


def test_entity_pages_for_an_address_and_a_user(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    _open(page, base, "/entity/203.0.113.246")
    _see(page, "203.0.113.246")
    _in_dom(page, re.compile(r"[1-9] investigations?"))
    _open(page, base, "/entity/it-admin-07")
    # The chip states the type, and the block states the newest lead (HHC-20).
    expect(page.get_by_test_id("entity-type")).to_have_text("user", timeout=_WAIT_MS)
    expect(page.get_by_test_id("entity-worry")).to_contain_text(
        re.compile(r"[Ll]ead \d+"), timeout=_WAIT_MS
    )
    _in_dom(page, re.compile(r"[1-9] leads?"))


# --- Notifications, Status, Backtest, Runbooks, Settings ---------------------------


def test_notifications_hold_the_gap_and_the_held_analytic(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    ids = [n["id"] for n in _get(base, "/api/v1/notifications?limit=60")]
    assert any(i.startswith("grid-gap:") for i in ids)
    assert any(i.startswith("analytic-held:") for i in ids)
    assert any(i.startswith("lead:") for i in ids)
    _open(page, base, "/notifications")
    # The page shows the newest events first. The gap is older than the
    # first page, so "Show more" loads it.
    page.get_by_role("button", name="Show more").click()
    _see(page, re.compile(r"Most hosts sent no network flow documents"))
    _in_dom(page, re.compile(r"soc-ai moved the analytic"))


def test_status_page_shows_jobs_sweeps_and_an_unanswered_escalation(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    assert _get(base, "/api/v1/escalations/stranded")["total"] >= 1
    _open(page, base, "/operate")
    _see(page, "Dependencies")
    _in_dom(page, re.compile(r"The last sweep checked \d+ alerts\. It investigated \d+\."))
    _in_dom(page, "Escalations awaiting an answer")
    _in_dom(page, re.compile(r"\d+ of \d+ sweeps failed in 24 h"))


def test_backtest_lists_past_runs_with_a_cancelled_one(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    runs = _get(base, "/api/v1/backtests?limit=20")["runs"]
    assert len(runs) >= 3
    assert "cancelled" in {r["status"] for r in runs}
    _open(page, base, "/backtest")
    _see(page, "Past backtests")
    _in_dom(page, "Cancelled")


def test_runbooks_list_several_and_one_links_a_rule(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    books = _get(base, "/api/v1/runbooks")
    assert len(books) >= 4
    assert any(b["linked_rules"] for b in books)
    _open(page, base, "/runbooks")
    _see(page, books[0]["title"])


@pytest.mark.parametrize("width", [1440, 390])
def test_a_runbook_card_shows_its_whole_description(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    _open(page, demo_mode_stack["base_url"], "/runbooks")
    cards = page.locator('[data-testid^="runbook-preview-"]')
    expect(cards.first).to_be_visible(timeout=_WAIT_MS)
    boxes = cards.evaluate_all(
        "els => els.map(e => [e.dataset.testid, e.scrollHeight, e.clientHeight])"
    )
    assert len(boxes) >= 4
    assert [b for b in boxes if b[1] != b[2]] == []


def test_settings_render_locked(page: Page, demo_mode_stack: dict) -> None:
    _open(page, demo_mode_stack["base_url"], "/config")
    _see(page, "Read-only demo")


# --- Tours and chat ------------------------------------------------------------------


def _visitor(browser: Browser, **context: Any) -> Page:
    """A page of a person: automation never sees the card or a tour
    (navigator.webdriver). The caller closes ``page.context``."""
    ctx = browser.new_context(**context)
    ctx.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => false})")
    return ctx.new_page()


_CARD_TEXT = (
    "soc-ai investigates the alerts on your Security Onion grid and hunts for threats that "
    "raised none. The model can only read. You approve its actions, except for "
    "a few automatic writes."
)


def test_the_help_menu_turns_off_a_tour_that_cannot_start(
    page: Page, demo_mode_stack: dict
) -> None:
    """Settings of the demo shows no control of its tour (walk 2026-12-22,
    card-3). Alerts shows them, so the item is on there."""
    base = demo_mode_stack["base_url"]
    _open(page, base, "/config")
    expect(page.get_by_text("Read-only demo").first).to_be_visible(timeout=_WAIT_MS)
    page.get_by_role("button", name="Help", exact=True).click()
    item = page.get_by_role("menuitem", name="Tour this page")
    expect(item).to_have_attribute("aria-disabled", "true")
    expect(item).to_have_accessible_description("The page does not show the controls of its tour.")
    _open(page, base, "/alerts")
    page.get_by_role("button", name="Help", exact=True).click()
    expect(item).to_be_visible()
    expect(item).not_to_have_attribute("aria-disabled", "true")


def test_a_visitor_gets_the_first_visit_card(browser: Browser, demo_mode_stack: dict) -> None:
    """The card of the demo holds one button. It opens the campaign of jump01
    against fs01, and the browser keeps that the visitor saw the card."""
    page = _visitor(browser)
    try:
        _open(page, demo_mode_stack["base_url"], "/needs-you")
        card = page.get_by_test_id("intro-card")
        expect(card).to_be_visible(timeout=_WAIT_MS)
        expect(card).to_have_attribute("aria-modal", "true")
        expect(card).to_be_focused()
        expect(card).to_contain_text(_CARD_TEXT)
        expect(page.get_by_test_id("intro-card-demo")).to_have_text(
            "This is sample data, and actions are off."
        )
        link = card.get_by_role("link", name="a few automatic writes")
        expect(link).to_have_attribute(
            "href", "https://nuk3s.github.io/soc-ai/SAFETY_MODEL/#unattended-writes-and-egress"
        )
        expect(page.get_by_test_id("tour-card")).to_have_count(0)
        expect(card.get_by_role("button")).to_have_count(1)
        # Tab stays inside the card, in both directions.
        button = card.get_by_role("button", name="See an example attack")
        page.keyboard.press("Shift+Tab")
        expect(button).to_be_focused()
        page.keyboard.press("Tab")
        expect(link).to_be_focused()
        button.click()
        expect(card).to_have_count(0)
        page.wait_for_url("**/app/campaigns/*", timeout=_WAIT_MS)
        expect(page.get_by_role("heading", name="jump01 against fs01").first).to_be_visible(
            timeout=_WAIT_MS
        )
        page.reload()
        expect(page.get_by_test_id("topbar")).to_be_visible(timeout=_WAIT_MS)
        expect(page.get_by_test_id("intro-card")).to_have_count(0)
    finally:
        page.context.close()


def test_a_first_visit_starts_no_tour_and_the_help_menu_holds_the_tours(
    browser: Browser, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    page = _visitor(browser)
    try:
        _open(page, base, "/needs-you")
        expect(page.get_by_test_id("intro-card")).to_be_visible(timeout=_WAIT_MS)
        page.keyboard.press("Escape")
        # An automatic tour waited up to 5 s for its page. Give each page more.
        for path in ("/needs-you", "/alerts"):
            _open(page, base, path)
            page.wait_for_timeout(6000)
            expect(page.get_by_test_id("tour-card")).to_have_count(0)
            expect(page.get_by_test_id("intro-card")).to_have_count(0)
        for item in ("Tour this page", "Tour soc-ai from the start"):
            page.get_by_role("button", name="Help", exact=True).click()
            page.get_by_role("menuitem", name=item).click()
            tour = page.get_by_test_id("tour-card")
            expect(tour).to_be_visible(timeout=_WAIT_MS)
            expect(tour.get_by_role("button", name="Turn off tours")).to_have_count(0)
            page.keyboard.press("Escape")
            expect(tour).to_have_count(0)
    finally:
        page.context.close()


@pytest.mark.parametrize("seen", [{"intro-card": 1}, {"welcome": 1}, {"alerts": 2}])
def test_a_visitor_of_an_earlier_build_gets_no_card(
    browser: Browser, demo_mode_stack: dict, seen: dict[str, int]
) -> None:
    page = _visitor(browser)
    state = json.dumps(json.dumps({"off": False, "seen": seen}))
    page.add_init_script(f"localStorage.setItem('soc-ai.tours', {state})")
    try:
        _open(page, demo_mode_stack["base_url"], "/needs-you")
        expect(page.get_by_test_id("topbar")).to_be_visible(timeout=_WAIT_MS)
        page.wait_for_timeout(2000)
        expect(page.get_by_test_id("intro-card")).to_have_count(0)
        expect(page.get_by_test_id("tour-card")).to_have_count(0)
    finally:
        page.context.close()


def test_no_shortcut_acts_behind_the_first_visit_card(
    browser: Browser, demo_mode_stack: dict
) -> None:
    """The key c opened Ask soc-ai under the dim, and the focus went there (walk
    2026-12-22, card-1). After the card, each key acts again."""
    page = _visitor(browser)
    try:
        _open(page, demo_mode_stack["base_url"], "/needs-you")
        card = page.get_by_test_id("intro-card")
        expect(card).to_be_visible(timeout=_WAIT_MS)
        expect(card).to_be_focused()
        for key in ("c", "/", "?", "Control+k", "g", "a", "j", "d"):
            page.keyboard.press(key)
            page.wait_for_timeout(150)
            expect(page.get_by_role("dialog")).to_have_count(1)
            expect(card).to_be_focused()
        assert page.url.endswith("/app/needs-you")
        page.keyboard.press("Escape")
        expect(card).to_have_count(0)
        page.keyboard.press("Control+k")
        expect(page.get_by_role("dialog", name="Command palette")).to_be_visible(timeout=_WAIT_MS)
        page.keyboard.press("Escape")
        page.keyboard.press("c")
        expect(page.get_by_role("dialog", name="Ask soc-ai")).to_be_visible(timeout=_WAIT_MS)
    finally:
        page.context.close()


@pytest.mark.parametrize("width", [360, 390])
def test_a_tap_beside_the_first_visit_card_closes_it_on_the_page(
    browser: Browser, demo_mode_stack: dict, width: int
) -> None:
    """A phone has no Escape key, and the one button of the demo opens another
    page (walk 2026-12-22, card-2). The Help menu shows the card again."""
    page = _visitor(browser, viewport={"width": width, "height": 844}, has_touch=True)
    try:
        _open(page, demo_mode_stack["base_url"], "/needs-you")
        card = page.get_by_test_id("intro-card")
        expect(card).to_be_visible(timeout=_WAIT_MS)
        # A tap on the text of the card closes nothing.
        page.get_by_test_id("intro-card-demo").tap()
        expect(card).to_be_visible()
        page.touchscreen.tap(width / 2, 820)
        expect(card).to_have_count(0)
        assert page.url.endswith("/app/needs-you")
        page.get_by_role("button", name="Help", exact=True).tap()
        page.get_by_role("menuitem", name="About soc-ai").tap()
        expect(card).to_be_visible(timeout=_WAIT_MS)
        expect(card.get_by_role("button")).to_have_count(1)
        page.touchscreen.tap(width / 2, 820)
        expect(card).to_have_count(0)
        assert page.url.endswith("/app/needs-you")
    finally:
        page.context.close()


def test_escape_closes_the_first_visit_card_on_the_page(
    browser: Browser, demo_mode_stack: dict
) -> None:
    page = _visitor(browser)
    try:
        _open(page, demo_mode_stack["base_url"], "/needs-you")
        card = page.get_by_test_id("intro-card")
        expect(card).to_be_visible(timeout=_WAIT_MS)
        page.keyboard.press("Escape")
        expect(card).to_have_count(0)
        assert page.url.endswith("/app/needs-you")
        expect(page.locator("#main-content")).to_be_focused()
    finally:
        page.context.close()


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/api/v1/hunts/leads/4/chat", {"message": "What did the hunt find?"}),
        ("/api/v1/chat", {"message": "What did overnight look like?"}),
    ],
)
def test_lead_and_general_chat_answer_in_the_demo(
    demo_mode_stack: dict, path: str, body: dict
) -> None:
    req = urllib.request.Request(
        f"{demo_mode_stack['base_url']}{path}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            reply = json.loads(resp.read())
    except urllib.error.HTTPError as exc:  # pragma: no cover - the failure message
        raise AssertionError(f"{path}: {exc.code} {exc.read()[:200]!r}") from exc
    texts = [m.get("text") or m.get("content") for m in reply.get("messages", [])]
    assert any(t for t in texts[1:]), reply


# --- The states of the usability study (lab round 2026-11-22, DM1) ----------------
#
# scripts/demo/story_states.py seeds each state as stored rows, and the product
# computes it. Each check opens the page of one state and reads the text or the
# mark that proves it. docs/dev/dogfood-2026-11-22/demo-states.md lists them.


def _testid(page: Page, test_id: str, text: str | re.Pattern[str] | None = None) -> Any:
    found = page.get_by_test_id(test_id)
    if text is not None:
        found = found.filter(has_text=text)
    expect(found.first).to_be_attached(timeout=_WAIT_MS)
    return found.first


def test_state_one_activity_with_three_verdicts(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    tp = "01DEMOP3XD42HDDHRAK52AD0PH"
    related = _get(base, f"/api/v1/investigations/{tp}")["related"]
    assert related["verdictsDiffer"]
    assert set(related["verdicts"]) == {"true_positive", "false_positive", "needs_more_info"}
    assert {i["relation"] for i in related["items"]} >= {"same_detection", "cites_alert"}
    _open(page, base, f"/investigation/{tp}")
    _testid(page, "related-verdicts")
    _testid(page, "related-verdicts-differ", "The verdicts on this activity differ")
    _open(page, base, "/needs-you")
    _testid(page, "needs-you-item-related", "2 other verdicts on this activity differ.")


def test_state_needs_you_holds_both_parts_and_both_age_groups(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    items = _get(base, "/api/v1/needs-you/items")["items"]
    groups = {(i["part"], i["ageGroup"]) for i in items}
    assert groups >= {
        ("threat", "week"),
        ("threat", "older"),
        ("housekeeping", "week"),
        ("housekeeping", "older"),
    }
    old_nmi = [i for i in items if i["ageGroup"] == "older" and i["type"] == "investigation"]
    assert old_nmi, "no needs-more-info item older than a week"
    _open(page, base, "/needs-you")
    for part in ("Threat decisions", "Housekeeping"):
        section = page.get_by_role("region", name=part)
        expect(section.first).to_be_attached(timeout=_WAIT_MS)
        for age in ("This week", "Older"):
            expect(
                section.first.get_by_test_id("needs-you-age-heading").filter(has_text=age).first
            ).to_be_attached(timeout=_WAIT_MS)
    # The row states its one short reason (P-08 of 1.7.0-rc2).
    _in_dom(page, old_nmi[0]["reasonShort"])
    fold = _testid(page, "needs-you-left-open")
    fold.get_by_role("button", name="Rules left open", exact=True, expanded=False).click()
    _testid(page, "needs-you-left-open-facts", re.compile(r"r\.patel left it open at"))


def test_state_a_rule_left_open_and_a_muted_rule(page: Page, demo_mode_stack: dict) -> None:
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    left = _get(base, f"/api/v1/rule-decisions/{ss.rule_key(ss.LEFT_OPEN_RULE)}")
    assert left["leftOpen"] and left["leftOpen"]["decision"] == "leave_open"
    muted = _get(base, f"/api/v1/rule-decisions/{ss.rule_key(ss.MUTED_RULE)}")
    assert muted["mute"] and muted["confident"]["count"] == 0
    rules = {i.get("title") for i in _get(base, "/api/v1/needs-you/items")["items"]}
    assert ss.LEFT_OPEN_RULE not in rules and ss.MUTED_RULE not in rules
    _open(page, base, f"/needs-you/rule/{ss.rule_key(ss.LEFT_OPEN_RULE)}")
    _testid(page, "rule-left-open", re.compile(r"r\.patel left this rule open at .* UTC\."))
    _open(page, base, f"/needs-you/rule/{ss.rule_key(ss.MUTED_RULE)}")
    _testid(page, "rule-mute-state", re.compile(r"j\.chen muted this rule at .* UTC\."))


def test_state_lead_hunt_outcomes(page: Page, demo_mode_stack: dict) -> None:
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    leads = {lead["id"]: lead for lead in _get(base, "/api/v1/leads?status=all&limit=200")}
    assert leads[ss.L_NOT_CONFIRMED]["hunt_outcome"] == "not_confirmed"
    assert leads[ss.L_ALL_FP]["hunt_outcome"] == "no_threat_confirmed"
    assert leads[ss.L_REOPENED]["reopened"] is True
    assert leads[ss.L_REOPENED]["newest_hunt"]["outcome"] == "clean"
    _open(page, base, f"/leads/{ss.L_NOT_CONFIRMED}")
    _testid(
        page,
        f"lead-hunt-outcome-{ss.H_NOT_CONFIRMED}",
        "Did not confirm a threat · 1 finding needs more info",
    )
    _testid(page, "lead-state-sentence", "did not confirm a threat")
    _open(page, base, f"/leads/{ss.L_ALL_FP}")
    _testid(page, f"lead-hunt-outcome-{ss.H_ALL_FP}", "No threat confirmed")
    _open(page, base, f"/leads/{ss.L_REOPENED}")
    _testid(page, "lead-state-sentence", re.compile(r"ran 3 days ago and found no threat"))
    _in_dom(page, "Reopened by soc-ai. A new observation arrived, of a type the lead did not hold.")
    _open(page, base, "/hunts?leads=all")
    _testid(
        page,
        f"lead-hunt-result-{ss.L_REOPENED}",
        "Hunt result: not hunted since the reopen. The earlier lead hunt ran 3 days ago",
    )


def test_state_authorized_campaign_beyond_its_authorization(
    page: Page, demo_mode_stack: dict
) -> None:
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    campaign = _get(base, f"/api/v1/campaigns/{ss.CAMPAIGN_AUTHORIZED}")
    assert campaign["decision"]["type"] == "authorized"
    assert [b["machine"]["name"] for b in campaign["beyond"]] == ["dc02"]
    states = {a["id"]: a for a in campaign["authorizations"]}
    assert states[ss.AUTH_EARLIER_ID]["state"] == "expired"
    _open(page, base, f"/campaigns/{ss.CAMPAIGN_AUTHORIZED}")
    _testid(
        page,
        "beyond-why",
        "The report names dc02. dc02 is 10.20.0.11. The authorization does not list this machine.",
    )
    expect(page.locator('[data-testid="graph-link-outside"][data-count="1"]').first).to_be_attached(
        timeout=_WAIT_MS
    )
    _testid(
        page,
        "campaign-authorizations",
        re.compile(r"An earlier authorization .* expired .* 2 investigations keep its mark\."),
    )
    # The investigation beyond the authorization states the reason on its page.
    _open(page, base, f"/investigation/{ss.B_RUNS['b3']}")
    _testid(page, "investigation-campaign-beyond-why", "dc02")


def test_state_campaign_closed_as_a_false_positive(page: Page, demo_mode_stack: dict) -> None:
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    campaign = _get(base, f"/api/v1/campaigns/{ss.CAMPAIGN_CLOSED}")
    assert campaign["decision"]["reason"] == "false_positive"
    _open(page, base, f"/campaigns/{ss.CAMPAIGN_CLOSED}")
    _testid(
        page,
        "campaign-bottom-line",
        re.compile(
            rf"^{campaign['decision']['by']} closed this campaign as a false positive on "
            r"\d{4}-\d{2}-\d{2}\."
        ),
    )
    _testid(page, "campaign-decision-state", "Reason: False positive.")


def test_state_campaign_stage_with_an_inferred_time(page: Page, demo_mode_stack: dict) -> None:
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    campaign = _get(base, f"/api/v1/campaigns/{ss.CAMPAIGN_JUMP}")
    assert campaign["title"] == "jump01 against fs01"
    access = next(s for s in campaign["ladder"] if s["stage"] == "access")
    assert access["heldBy"]["stage"] == "action"
    assert access["heldBy"]["at"] < access["firstAt"]
    _open(page, base, f"/campaigns/{ss.CAMPAIGN_JUMP}")
    flag = page.locator(
        '[data-testid="timeline-flag"][data-stage="access"][data-inferred="true"]'
    ).first
    expect(flag).to_be_attached(timeout=_WAIT_MS)
    expect(flag.locator('[data-mark="inferred"]').first).to_be_attached(timeout=_WAIT_MS)
    _testid(page, "timeline-flag-proof")
    _testid(page, "timeline-key-inferred", "Inferred time of a stage")


def test_state_hunt_lines_on_a_campaign(page: Page, demo_mode_stack: dict) -> None:
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    campaign = _get(base, f"/api/v1/campaigns/{ss.CAMPAIGN_JUMP}")
    answers = {a["huntId"]: a for a in campaign["answers"]}
    assert answers[ss.H_CAMPAIGN_TP]["findingVerdict"] == "true_positive"
    # The campaign holds this investigation, so the campaign waits in its place.
    assert answers[ss.H_CAMPAIGN_TP]["findingWaits"] is False
    assert answers[ss.H_CAMPAIGN_FP]["findingVerdict"] == "false_positive"
    assert answers[ss.H_CAMPAIGN_FP]["findingWaits"] is False
    _open(page, base, f"/campaigns/{ss.CAMPAIGN_JUMP}")
    line = _testid(page, "campaign-hunt-answer")
    expect(line).to_contain_text("true positive 0.88.", timeout=_WAIT_MS)
    expect(line).not_to_contain_text("It waits on you.")
    expect(_testid(page, "campaign-row-waits")).to_contain_text("This campaign waits on your")
    # The fold "Leads and hunts" lists both hunts. The danger color marks a
    # true positive that waits on its own, so neither hunt takes it.
    fold = _testid(page, "fold-leads-hunts")
    fold.get_by_role("button", name="Leads and hunts", exact=True, expanded=False).click()
    tp_mark = _testid(page, f"campaign-hunt-answer-{ss.H_CAMPAIGN_TP}")
    fp_mark = _testid(page, f"campaign-hunt-answer-{ss.H_CAMPAIGN_FP}")
    assert "--danger" not in (tp_mark.get_attribute("style") or "")
    assert "--danger" not in (fp_mark.get_attribute("style") or "")


def test_a_hunt_page_names_a_sample_hunt(page: Page, demo_mode_stack: dict) -> None:
    from scripts.demo import story_states as ss

    _open(page, demo_mode_stack["base_url"], f"/hunts/{ss.H_CAMPAIGN_TP}")
    expect(page.get_by_text("sample hunt", exact=True).first).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_text("recorded investigation", exact=True)).to_have_count(0)


def test_state_hunt_assessment(page: Page, demo_mode_stack: dict) -> None:
    """The outcome reads the assessment of the hunt (design 2026-11-24)."""
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    rows = {r["id"]: r for r in _get(base, "/api/v1/hunts")}
    assert (rows[ss.H_SUSPICIOUS]["outcome"], rows[ss.H_SUSPICIOUS]["assessment"]) == (
        "suspicious",
        "suspicious",
    )
    _open(page, base, f"/hunts/{ss.H_SUSPICIOUS}")
    _testid(page, "hunt-disposition", "Suspicious")
    _testid(page, "hunt-next", "The hunt states a suspicion.")
    # The example of the owner: a confirmed finding, and a hunt that states a
    # suspicion. The chip states the verdict, and the sentence the assessment.
    _open(page, base, f"/hunts/{ss.H_CAMPAIGN_TP}")
    _testid(page, "hunt-disposition", "1 threat finding confirmed")
    _testid(
        page,
        "hunt-outcome-headline",
        "The hunt states that the activity is suspicious. The verdicts of the investigations "
        "decide the outcome.",
    )


def test_state_approval_undone_above_the_daily_limit(page: Page, demo_mode_stack: dict) -> None:
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    detail = _get(base, f"/api/v1/analytics/{ss.LIMIT_ANALYTIC}")
    limit = detail["daily_limit"]
    assert detail["status"] == "shadow" and detail["held_by_system"]
    assert limit["set_by"] == "r.patel" and limit["limit"] > limit["file_limit"]
    assert limit["count_24h"] > limit["limit"]
    _open(page, base, "/hunts?tab=analytics")
    group = _testid(page, f"analytic-group-{ss.LIMIT_ANALYTIC}")
    expect(group.get_by_test_id("analytic-group-held").first).to_contain_text(
        "Paused by soc-ai. The analytic wrote 5 hits in 24 hours. "
        f"Its daily hit limit is {ss.ANALYST_LIMIT}.",
        timeout=_WAIT_MS,
    )
    group.get_by_role("button", name="Approve analytic").click()
    _testid(page, "approve-daily-limit-line", f"The daily hit limit is {limit['limit']}.")


def test_state_a_live_analytic_blind_on_its_last_sweep(page: Page, demo_mode_stack: dict) -> None:
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    specs = {s["id"]: s for s in _get(base, "/api/v1/hunt-catalog")["specs"]}
    blind = specs[ss.BLIND_ANALYTIC]
    assert blind["status"] == "live" and blind["blind"] is True and blind["last_error"] is None
    _open(page, base, "/hunts?tab=analytics")
    _testid(page, f"analytic-blind-{ss.BLIND_ANALYTIC}", "blind on the last sweep")


def test_state_failed_investigations_with_and_without_a_later_verdict(
    page: Page, demo_mode_stack: dict
) -> None:
    from scripts.demo import story_states as ss

    base = demo_mode_stack["base_url"]
    rows = {
        r["id"]: r
        for r in _get(
            base,
            "/api/v1/investigations?verdict=pipeline_error&error_state=live&clock=investigated"
            "&since=2000-01-01&limit=100",
        )["rows"]
    }
    fallback = "01DEMOFA11BACKSYNTHERR0000"
    assert rows[fallback]["laterVerdict"]["investigationId"] == ss.LATER_INV
    assert rows[ss.NO_VERDICT_INV]["laterVerdict"] is None
    assert rows[ss.NO_VERDICT_INV]["failureKind"] == "gateway"
    _open(page, base, "/investigations?view=failed")
    _testid(page, f"inv-failure-{fallback}", "A later investigation gave a verdict: true positive.")
    _testid(page, f"inv-failure-{ss.NO_VERDICT_INV}", "The model gateway did not answer.")
