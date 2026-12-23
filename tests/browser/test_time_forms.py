"""One time form on every page (round 3 part 2, P1).

An absolute time reads UTC with the label, and its tooltip states the local
time with its zone. A relative time ("14h", "4h ago") has a tooltip that
states the UTC time and the local time. The Alerts rows gave the local time
alone, the Hunts rows a raw ISO time, the Investigations list the UTC time
alone, and the rule samples, the Campaigns list and the lead page gave no
tooltip.

Each time of the console renders through ``<UtcTime>`` (``data-time=
"absolute"``) or ``<RelTime>`` (``data-time="relative"``). On each page the
test reads every such element, and it hovers one of each type that the page
shows. Runs only under ``-m browser``, after ``npm run build``.

A time that dates a record on an object page renders through the
``<UtcTime>`` of ``components/RelTime.tsx`` (``data-time="utc"``). It reads
UTC with the label, and its tooltip states the age and the local time
(round 3, H2, commit 6b5f9aa0). The lead page dates its header and its
records so.

A sentence, a chart and a card state times too. The bell, Needs you, the
investigation header, the hunt page and the campaign page stated a time in
UTC with no local time in the tooltip (walk 2026-12-22, held-flows-8). The
two scans at the end read each absolute time that a page shows, in an element
of a time component or outside it. They read the Status page of the writable
stack too: the demo shows no check of the setup.
"""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Any
from urllib.parse import quote

import pytest
from playwright.sync_api import Browser, Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_LOCAL = r"Local time: \d{4}-\d{2}-\d{2} \d{2}:\d{2} \S+"
_UTC = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC"
# A relative time: an optional name ("Event"), the UTC time, the local time,
# then an optional sentence ("Recorded 2026-11-18 15:20 UTC.").
_RELATIVE_TITLE = re.compile(rf"^(?:[A-Z][a-z]+(?: [a-z]+)? )?{_UTC}\. {_LOCAL}(?:\. .+)?$")
# An absolute time: the local time, or the local times of both ends.
_ABSOLUTE_TITLE = re.compile(rf"^{_LOCAL}(?: to \d{{4}}-\d{{2}}-\d{{2}} \d{{2}}:\d{{2}} \S+)?$")
# A time that dates a record: the age, then the local time.
_UTC_TITLE = re.compile(rf"^(?:now|\d+(?:m|h|d|mo|y) ago)\. {_LOCAL}$")
_UTC_TEXT = re.compile(rf"^{_UTC}$")
_ABSOLUTE_TEXT = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?::\d{2})?.* UTC$")
_ISO = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}")

_TIMES = """() => [...document.querySelectorAll('[data-time]')]
  .filter((el) => el.getBoundingClientRect().width > 0)
  .map((el) => ({type: el.dataset.time, text: (el.textContent || '').trim(),
                 title: el.getAttribute('title')}))"""


# Each absolute time that the page shows, with the tooltip that covers it: the
# title of an element around it, or the <title> of its mark in a chart. The
# breaks are the places where a line ends inside the date or before the zone.
# A time can hold more than one element, so the scan joins the text of a block.
_SHOWN = r"""() => {
  document.querySelectorAll('details').forEach((d) => { d.open = true; });
  const day = '\\d{4}-\\d{2}-\\d{2}', clock = '\\d{2}:\\d{2}(?::\\d{2})?';
  const re = new RegExp(`${day} ${clock}(?: to (?:${day} )?${clock})? UTC`, 'g');
  const blocks = new Map();
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    let el = walk.currentNode.parentElement;
    if (!el || !el.getClientRects().length || el.closest('script, style')) continue;
    while (el.parentElement && getComputedStyle(el).display.startsWith('inline')) {
      el = el.parentElement;
    }
    blocks.set(el, [...(blocks.get(el) ?? []), walk.currentNode]);
  }
  const range = document.createRange();
  const out = [];
  for (const nodes of blocks.values()) {
    const chars = nodes.flatMap((node) => [...node.data].map((c, i) => ({ c, node, i })));
    for (const m of chars.map((x) => x.c).join('').matchAll(re)) {
      const el = chars[m.index].node.parentElement;
      let title = null;
      for (let x = el; x && x !== document.body && !title; x = x.parentElement) {
        const own = x.getAttribute('title') || x.querySelector(':scope > title')?.textContent || '';
        if (own.includes('Local time')) title = own;
      }
      const breaks = [];
      let last = null;
      for (let k = 0; k < m[0].length; k += 1) {
        const { c, node, i } = chars[m.index + k];
        if (c === ' ') continue;
        range.setStart(node, i);
        range.setEnd(node, i + 1);
        const top = range.getClientRects()[0]?.top;
        if (top === undefined) continue;
        const rest = m[0].slice(k);
        if (last !== null && top - last > 4 && (m[0][k - 1] !== ' ' || rest === 'UTC')) {
          breaks.push(`${m[0].slice(0, k)}|${rest}`);
        }
        last = top;
      }
      out.push({text: m[0], title, breaks, at: el.closest('[data-testid]')?.dataset.testid ?? ''});
    }
  }
  return out;
}"""


# The dates alone of an element whose text takes more than one line.
_BROKEN_DATES = r"""(el) => {
  const walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
  const chars = [];
  while (walk.nextNode()) {
    [...walk.currentNode.data].forEach((c, i) => chars.push({ c, node: walk.currentNode, i }));
  }
  const range = document.createRange();
  const top = ({ node, i }) => {
    range.setStart(node, i);
    range.setEnd(node, i + 1);
    return range.getClientRects()[0].top;
  };
  return [...chars.map((x) => x.c).join('').matchAll(/\d{4}-\d{2}-\d{2}/g)]
    .filter((m) => top(chars[m.index + 9]) - top(chars[m.index]) > 4)
    .map((m) => m[0]);
}"""


def _get(base: str, path: str) -> Any:
    with urllib.request.urlopen(f"{base}{path}", timeout=15) as resp:
        return json.loads(resp.read() or b"null")


def _pages(base: str) -> dict[str, tuple[str, set[str]]]:
    """Each page with the types of time that it must show."""
    rows = _get(base, "/api/v1/hosts?limit=200")["rows"]
    jump = next(r for r in rows if r["name"] == "jump01")
    leads = _get(base, "/api/v1/leads?status=all&limit=200")
    lead = next(lead for lead in leads if lead.get("hunt_id"))
    items = _get(base, "/api/v1/needs-you/items")["items"]
    rule = next(i for i in items if i["type"] == "rule")
    return {
        "alerts": ("/alerts?range=30d", {"relative", "absolute"}),
        "hunts": ("/hunts?tab=hunts", {"relative", "absolute"}),
        "investigations": ("/investigations", {"relative"}),
        "rule": (f"/needs-you/rule/{rule['id']}", {"absolute"}),
        "campaigns": ("/campaigns", {"absolute"}),
        "lead": (f"/leads/{lead['id']}", {"relative", "utc"}),
        # The header of the host dates its facts in UTC with the age in the
        # hover (c76dc666), so the page shows record times too.
        "host": (f"/hosts/{quote(jump['key'], safe='')}", {"absolute", "utc"}),
    }


def _check(page: Page, name: str, wanted: set[str]) -> None:
    times = page.evaluate(_TIMES)
    shown = {t["type"] for t in times}
    assert wanted <= shown, f"{name} shows {shown}, wants {wanted}"
    for t in times:
        assert not _ISO.search(t["text"]), f"{name}: raw ISO time {t}"
        if t["text"] in ("", "—"):
            assert t["title"] is None, f"{name}: no time with a tooltip {t}"
            continue
        if t["type"] == "relative":
            assert t["title"] and _RELATIVE_TITLE.match(t["title"]), f"{name}: {t}"
        elif t["type"] == "utc":
            assert _UTC_TEXT.match(t["text"]), f"{name}: {t}"
            assert t["title"] and _UTC_TITLE.match(t["title"]), f"{name}: {t}"
        else:
            assert _ABSOLUTE_TEXT.search(t["text"]), f"{name}: {t}"
            assert t["title"] and _ABSOLUTE_TITLE.match(t["title"]), f"{name}: {t}"
    # A hover on one time of each type: the tooltip is the title of the
    # element under the pointer.
    for kind in sorted(shown):
        one = page.locator(f'[data-time="{kind}"]').filter(has_text=re.compile(r"\d")).first
        one.scroll_into_view_if_needed()
        one.hover()
        title = one.get_attribute("title") or ""
        pattern = {"relative": _RELATIVE_TITLE, "utc": _UTC_TITLE}.get(kind, _ABSOLUTE_TITLE)
        assert pattern.match(title), f"{name}: hover on a {kind} time read {title!r}"


def test_each_page_states_its_times_in_one_form(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 1000})
    for name, (path, wanted) in _pages(base).items():
        page.goto(f"{base}/app{path}", wait_until="networkidle")
        first = "relative" if "relative" in wanted else "absolute"
        expect(page.locator(f'[data-time="{first}"]').first).to_be_visible(timeout=_WAIT_MS)
        if name == "alerts":
            # The event rows of a group state absolute times. Open the first group.
            page.get_by_test_id("alert-last-seen").first.click()
            expect(page.get_by_test_id("event-time").first).to_be_visible(timeout=_WAIT_MS)
        _check(page, name, wanted)


def _object_pages(base: str) -> dict[str, str]:
    """The pages that state a time in a sentence, in a chart or in a card."""
    items = _get(base, "/api/v1/needs-you/items")["items"]
    rule = next(i for i in items if i["type"] == "rule")
    leads = _get(base, "/api/v1/leads?status=all&limit=200")
    hunt = next(lead["hunt_id"] for lead in leads if lead.get("hunt_id"))
    return {
        "needs you": "/needs-you",
        "notifications": "/notifications",
        "alerts": "/alerts?range=30d",
        "campaigns": "/campaigns?range=30d",
        "campaign 1": "/campaigns/1",
        "campaign 2": "/campaigns/2",
        "investigation": "/investigation/01DEMOE67RSGFX292RYZ23WVQY",
        "hunt": f"/hunts/{hunt}",
        "rule": f"/needs-you/rule/{rule['id']}",
    }


def test_each_absolute_time_gives_the_local_time(browser: Browser, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    context = browser.new_context(
        viewport={"width": 1440, "height": 1000}, timezone_id="America/New_York"
    )
    page = context.new_page()
    try:
        bare: list[str] = []
        for name, path in _object_pages(base).items():
            page.goto(f"{base}/app{path}", wait_until="networkidle")
            expect(page.locator("main [data-time]").first).to_be_visible(timeout=_WAIT_MS)
            shown = page.evaluate(_SHOWN)
            assert shown, f"{name} shows no absolute time"
            bare += [f"{name}: {t['text']} in {t['at']}" for t in shown if not t["title"]]
            # The marks of a chart state both clocks in their hover.
            marks = page.locator("svg title").all_text_contents()
            bare += [
                f"{name}: chart mark {m!r}"
                for m in marks
                if re.search(_UTC, m) and "Local time" not in m
            ]
            if name == "campaign 1":
                # The card of an arrow of the attack graph is under no pointer,
                # so it states both times in its text.
                page.get_by_test_id("graph-link").first.locator('[role="button"]').focus()
                card = page.get_by_test_id("graph-tooltip")
                expect(card).to_contain_text(re.compile(_UTC), timeout=_WAIT_MS)
                expect(card).to_contain_text(re.compile(_LOCAL))
        # The bell states the time of each row, with the age in the tooltip.
        page.get_by_test_id("topbar").get_by_role("button", name=re.compile("otification")).click()
        at = page.get_by_test_id("topbar").get_by_test_id("notification-at").first
        expect(at).to_be_visible(timeout=_WAIT_MS)
        assert _UTC_TITLE.match(at.get_attribute("title") or ""), at.get_attribute("title")
        assert bare == []
    finally:
        context.close()


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_a_time_never_breaks_in_its_date_or_before_its_zone(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """At 360 px and 390 px, "UTC" stood alone on a line on Alerts, on
    Campaigns and on a campaign, and a date broke after a hyphen (walk
    2026-12-22, 390-12). The bottom line of a campaign states a date alone."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 900})
    broken: list[str] = []
    for name, path in _object_pages(base).items():
        page.goto(f"{base}/app{path}", wait_until="networkidle")
        expect(page.locator("main [data-time]").first).to_be_visible(timeout=_WAIT_MS)
        shown = page.evaluate(_SHOWN)
        assert shown, f"{name} shows no absolute time"
        broken += [f"{name}: {b}" for t in shown for b in t["breaks"]]
        if name == "campaign 1":
            line = page.get_by_test_id("campaign-bottom-line")
            expect(line).to_contain_text(re.compile(r"on \d{4}-\d{2}-\d{2}\."))
            broken += [f"{name}: {d}" for d in line.evaluate(_BROKEN_DATES)]
    assert broken == []


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_a_stale_fact_of_a_host_keeps_its_date_on_one_line(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """At 390 px, "server, stale since 2026-12-18" broke after a hyphen."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 900})
    broken: list[str] = []
    dated = 0
    for row in _get(base, "/api/v1/hosts?limit=200")["rows"]:
        page.goto(f"{base}/app/hosts/{quote(row['key'], safe='')}", wait_until="networkidle")
        facts = page.get_by_test_id("host-facts")
        expect(facts).to_be_visible(timeout=_WAIT_MS)
        dated += len(re.findall(r"stale since \d{4}-\d{2}-\d{2}", facts.inner_text()))
        broken += [f"{row['name']}: {d}" for d in facts.evaluate(_BROKEN_DATES)]
    assert dated, "no host of the demo shows a stale fact with its date"
    assert broken == []


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_the_checks_of_status_state_their_times_in_one_form(
    page: Page, demo_stack: dict, width: int
) -> None:
    """A check of Setup health states when soc-ai started. The time had no
    local time, and it broke in its date at 360 px and before its zone at
    1440 px."""
    base, manifest = demo_stack["base_url"], demo_stack["manifest"]
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/login", wait_until="networkidle")
    page.fill("#username", manifest["admin_user"])
    page.fill("#password", manifest["admin_password"])
    page.click('button:has-text("Sign in")')
    page.wait_for_url(re.compile(r"/app/(needs-you|alerts)"), timeout=20000)
    page.goto(f"{base}/app/operate", wait_until="networkidle")
    # The first read of the checks waits for each timeout of the dead hosts.
    dated = page.get_by_test_id("setup-health-row").filter(has_text=re.compile(_UTC))
    expect(dated.first).to_be_visible(timeout=60000)
    shown = page.evaluate(_SHOWN)
    assert [t["at"] for t in shown if t["at"] == "setup-health-row"]
    assert [f"{t['text']} in {t['at']}" for t in shown if not t["title"]] == []
    assert [b for t in shown for b in t["breaks"]] == []
