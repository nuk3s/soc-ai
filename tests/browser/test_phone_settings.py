"""Three Settings panels at the width of a phone (round 2: Data sources, Detection tuning, Users).

At 390 px the fixed columns of Data sources and Detection tuning were wider
than the panel. The panel hides its overflow, so no finger reached the Status
column or the Mute button. In Users the controls of a row lay over its text.
The panels follow their own width: at a window of 640 px to 1100 px the
Settings column is also too narrow for the fixed columns of Detection tuning.

Set ``SETTINGS_SHOTS_DIR`` to a directory to keep a picture of each panel.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.stack_servers import stack_port
from tests.browser.test_bulk_needs_you import _login, seeded_stack

pytestmark = pytest.mark.browser

ES_PORT = stack_port("SMOKE_SETTINGS_ES_PORT", 19426)
APP_PORT = stack_port("SMOKE_SETTINGS_APP_PORT", 8935)

_WAIT_MS = 20000
_WIDTHS = (360, 390, 640, 1024, 1440)
# A rule of 27 alerts on the mock grid: with four false positives it is nominated.
_RULE = "SURICATA STREAM excessive retransmissions"
# A rule of the grid of the seeded stack. A muted rule stays in the nominated rules.
_MUTED_RULE = "ET INFO Observed Self-Signed TLS Certificate (External)"

# One mute, and three accounts beside the admin: a long name, a disabled
# account and an account that signed in.
_SEED = f"""
import asyncio, sys
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from soc_ai.store import auth, detection_overrides
from soc_ai.store.models import User
from tests.test_rule_decision_selection import seed_fp

async def main(db_path):
    engine = create_async_engine("sqlite+aiosqlite:///" + db_path)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    for n in range(4):
        await seed_fp(maker, f"settings-fp-{{n}}", rule={_RULE!r})
    async with maker() as db:
        await detection_overrides.create(
            db, rule_name={_MUTED_RULE!r}, reason="fired 412 times, 5 triaged: all false positive",
            created_by="demo-admin",
        )
        for name in ("jordan.doe-nightshift", "sam", "kim"):
            await auth.create_user(db, name, "changeme")
        await db.execute(update(User).where(User.username == "sam").values(disabled=True))
        await db.execute(
            update(User).where(User.username != "sam").values(last_login_at=auth.utcnow())
        )
        await db.commit()
    await engine.dispose()

asyncio.run(main(sys.argv[1]))
"""


@pytest.fixture(scope="module")
def settings_stack() -> Iterator[dict[str, Any]]:
    with seeded_stack([_SEED], es_port=ES_PORT, app_port=APP_PORT) as stack:
        yield stack


# Each line of text and each control of a panel, as the browser draws it. A
# word that the browser broke over two lines counts in `broken`.
_LAYOUT = """(root) => {
  const items = [], broken = [];
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const node = walk.currentNode;
    if (!node.data.trim() || node.parentElement.closest('select, .sr-only')) continue;
    const range = document.createRange();
    const control = node.parentElement.closest('button');
    range.selectNodeContents(node);
    if (!control)
      for (const r of range.getClientRects())
        if (r.width > 1) items.push({what: node.data.trim(), r});
    for (const m of node.data.matchAll(/[A-Za-z0-9]+/g)) {
      range.setStart(node, m.index);
      range.setEnd(node, m.index + m[0].length);
      const tops = new Set([...range.getClientRects()].map((r) => Math.round(r.top)));
      if (tops.size > 1) broken.push(m[0]);
    }
  }
  for (const el of root.querySelectorAll('button, select, input')) {
    const r = el.getBoundingClientRect();
    if (r.width) items.push({what: el.getAttribute('aria-label') || el.textContent, r});
  }
  // Each table of a panel has the width of the panel and hides its overflow.
  const page = root.getBoundingClientRect();
  const cut = items
    .filter(({r}) => r.left < page.left - 1 || r.right > page.right + 1)
    .map(({what, r}) => `${what}: ${Math.round(r.left)} to ${Math.round(r.right)}`);
  const over = [];
  for (let i = 0; i < items.length; i++)
    for (let j = i + 1; j < items.length; j++) {
      const a = items[i].r, b = items[j].r;
      const x = Math.min(a.right, b.right) - Math.max(a.left, b.left);
      const y = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
      if (x > 2 && y > 4) over.push(`${items[i].what} / ${items[j].what}`);
    }
  return {count: items.length, cut, over, broken};
}"""


def _open(page: Page, stack: dict[str, Any], section: str, width: int) -> Locator:
    page.set_viewport_size({"width": width, "height": 844})
    _login(page, stack["base_url"], stack["manifest"])
    # No wait for "networkidle": this step cancels a font of the page after the
    # sign-in, and the request for its fallback can stay open under page.route.
    page.goto(f"{stack['base_url']}/app/config#{section}")
    panel = page.locator(f"#{section}")
    expect(panel).to_be_visible(timeout=_WAIT_MS)
    return panel


def _full_rows(page: Page) -> None:
    """The two tables with the longest cells: the store of this test has no such record."""

    def tuning(route: Route) -> None:
        answer = route.fetch()
        body = answer.json()
        for row in body["nominations"]:
            row.update(
                prior_covered=1240,
                prior_agreements=36,
                prior_disagreements=2,
                prior_unchecked=1202,
                prior_covered_internal=1100,
                prior_covered_known_external=140,
                prior_disagreements_known_external=2,
                prior_suspended=True,
            )
        route.fulfill(response=answer, json=body)

    rows = [
        {
            "rule": "uncertainty",
            "reason": "low_confidence_true_positive",
            "count": 12,
            "overlap": 3,
        },
        {"rule": "classic", "reason": "high_severity", "count": 7, "overlap": 3},
    ]
    tally = {
        "mode": "shadow",
        "days": 7,
        "would_escalate": 12,
        "classic": 7,
        "both": 3,
        "by_reason": rows,
    }
    page.route("**/api/v1/detection-tuning", tuning)
    page.route("**/oracle-shadow*", lambda route: route.fulfill(json=tally))


def _shot(page: Page, name: str, width: int) -> None:
    shots = os.environ.get("SETTINGS_SHOTS_DIR")
    if shots:
        Path(shots).mkdir(parents=True, exist_ok=True)
        page.locator("main").evaluate("e => { e.scrollTop = 0; }")
        page.set_viewport_size({"width": width, "height": 2400})
        page.screenshot(path=str(Path(shots) / f"{name}-{width}.png"))
        page.set_viewport_size({"width": width, "height": 844})


def _readable(panel: Locator) -> None:
    """No text and no control is cut, lies on another, or breaks inside a word."""
    panel.page.evaluate("() => document.fonts.ready.then(() => null)")
    found = panel.evaluate(_LAYOUT)
    assert found["count"] > 10, found
    assert not found["cut"], found["cut"]
    assert not found["over"], found["over"]
    assert not found["broken"], found["broken"]


@pytest.mark.parametrize("width", _WIDTHS)
def test_each_data_source_shows_its_status_beside_its_name(
    page: Page, settings_stack: dict[str, Any], width: int
) -> None:
    panel = _open(page, settings_stack, "data-sources", width)
    rows = panel.locator("[data-setting-key^='source:']")
    expect(rows.first).to_be_visible(timeout=_WAIT_MS)
    _shot(page, "data-sources", width)
    _readable(panel)
    for row in rows.all():
        name = row.locator("> div").first.bounding_box()
        status = row.locator("> div").last.bounding_box()
        assert name
        assert status
        assert name["width"] >= 150, name
        assert name["x"] + name["width"] <= status["x"], (name, status)


@pytest.mark.parametrize("width", _WIDTHS)
def test_a_finger_reaches_mute_and_unmute(
    page: Page, settings_stack: dict[str, Any], width: int
) -> None:
    _full_rows(page)
    panel = _open(page, settings_stack, "detection-tuning", width)
    expect(panel.get_by_text("low_confidence_true_positive")).to_be_visible(timeout=_WAIT_MS)
    expect(panel.get_by_text("Suspended").first).to_be_visible(timeout=_WAIT_MS)
    mute = panel.get_by_role("button", name="Mute", exact=True).first
    expect(mute).to_be_visible(timeout=_WAIT_MS)
    expect(panel.get_by_role("button", name="Unmute").first).to_be_visible(timeout=_WAIT_MS)
    _shot(page, "detection-tuning", width)
    _readable(panel)
    # A press at the place of the button, with no scroll of a hidden box.
    mute.evaluate("e => e.scrollIntoView({block: 'center', inline: 'nearest'})")
    box = mute.bounding_box()
    assert box
    unmutes = panel.get_by_role("button", name="Unmute")
    before = unmutes.count()
    page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    expect(unmutes).to_have_count(before + 1, timeout=_WAIT_MS)
    # The newest mute is first. Take it back, so the next width starts the same.
    unmutes.first.click()
    expect(unmutes).to_have_count(before, timeout=_WAIT_MS)


@pytest.mark.parametrize("width", [620, 680, 700, 1040, 1060])
def test_the_oracle_table_breaks_no_reason_inside_a_word(
    page: Page, settings_stack: dict[str, Any], width: int
) -> None:
    """At these windows the panel is 566 to 588 px wide, too narrow for the columns."""
    _full_rows(page)
    panel = _open(page, settings_stack, "detection-tuning", width)
    table = panel.get_by_test_id("oracle-shadow-tally")
    expect(table.get_by_text("low_confidence_true_positive")).to_be_visible(timeout=_WAIT_MS)
    # The routed answer of the other table must end before the test does.
    expect(panel.get_by_text("Suspended").first).to_be_visible(timeout=_WAIT_MS)
    _shot(page, "oracle-table", width)
    _readable(table)


@pytest.mark.parametrize("width", _WIDTHS)
def test_the_controls_of_a_user_do_not_cover_the_text(
    page: Page, settings_stack: dict[str, Any], width: int
) -> None:
    panel = _open(page, settings_stack, "users", width)
    role = panel.get_by_label("Role of jordan.doe-nightshift")
    expect(role).to_be_visible(timeout=_WAIT_MS)
    _shot(page, "users", width)
    _readable(panel)
    # The confirmation and the banner of a new password are readable too.
    role.locator("xpath=../..").get_by_role("button", name="Reset password").click()
    _readable(panel)
    panel.get_by_role("button", name="Reset the password").click()
    expect(panel.get_by_role("button", name="Copy")).to_be_visible(timeout=_WAIT_MS)
    _shot(page, "users-new-password", width)
    _readable(panel)


@pytest.mark.parametrize("width", [360, 390, 480, 1024])
def test_a_fix_control_of_diagnostics_shows_its_whole_label(
    page: Page, settings_stack: dict[str, Any], width: int
) -> None:
    panel = _open(page, settings_stack, "diagnostics", width)
    controls = panel.locator(
        "[data-testid='doctor-fix-controls'] a, [data-testid='doctor-fix-controls'] button"
    )
    expect(controls.first).to_be_visible(timeout=_WAIT_MS)
    _shot(page, "diagnostics", width)
    cut = panel.evaluate(
        """(root) => {
          const right = root.getBoundingClientRect().right;
          return [...root.querySelectorAll('[data-testid="doctor-fix-controls"] :is(a, button)')]
            .filter((e) => e.getBoundingClientRect().right > right || e.scrollWidth > e.clientWidth)
            .map((e) => e.textContent);
        }"""
    )
    assert cut == []


@pytest.mark.parametrize("width", [390, 1440])
def test_the_bar_of_the_unsaved_changes_leaves_the_staged_row_in_view(
    page: Page, settings_stack: dict[str, Any], width: int
) -> None:
    """The bar is sticky at the bottom of the view (L8 of the 1.6.2 panel)."""
    panel = _open(page, settings_stack, "triage-automation", width)
    expect(panel.locator("[data-setting-key]").first).to_be_visible(timeout=_WAIT_MS)
    panel.get_by_role("button", name="Advanced", exact=False).first.click()
    page.evaluate("() => document.fonts.ready.then(() => null)")
    # Put a low row at the bottom edge of the view, where the bar comes.
    toggle = panel.locator("[data-setting-key='hunt_schedules_enabled'] [role='switch']")
    row = panel.locator("[data-setting-key='hunt_schedules_enabled']")
    expect(row).to_be_visible(timeout=_WAIT_MS)
    row.evaluate("e => e.scrollIntoView({block: 'end'})")
    start = row.bounding_box()
    assert start
    assert start["y"] + start["height"] > 800, "the row must start under the place of the bar"
    # The DOM click, because a mouse click of the test tool can scroll by itself.
    toggle.evaluate("e => e.click()")
    bar = page.get_by_test_id("apply-bar")
    expect(bar).to_be_visible(timeout=_WAIT_MS)
    row_box, bar_box = row.bounding_box(), bar.bounding_box()
    assert row_box
    assert bar_box
    assert row_box["y"] + row_box["height"] <= bar_box["y"], (row_box, bar_box)
    bar.get_by_role("button", name="Discard", exact=True).click()
    expect(bar).to_have_count(0)
    assert page.locator("main").evaluate("e => e.style.scrollPaddingBottom") == ""
