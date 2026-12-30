"""The Alerts page of the second candidate, in a browser.

* P-09: the page asks before a press on the owner mark of another person, and
  the server refuses a press that names an earlier owner. Two users take part.
* P-11: the key a asks for the true positive of an analyst.
* P-14: the density, the sort and Save view stand in the View menu.
* P-08: a closed row states one short reason, and the open row the whole one.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.alerts_view import view_menu
from tests.browser.stack_servers import stack_port
from tests.browser.test_bulk_needs_you import seeded_stack

pytestmark = pytest.mark.browser

_WAIT_MS = 20000
ES_PORT = stack_port("SMOKE_CR2_ALERTS_ES_PORT", 19446)
APP_PORT = stack_port("SMOKE_CR2_ALERTS_APP_PORT", 8947)
_ROWS = "[data-testid^=alert-row-]"
_STAMP = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC"

_USERS = """
import asyncio, sys
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from soc_ai.store import auth

async def main(db_path):
    engine = create_async_engine("sqlite+aiosqlite:///" + db_path)
    async with async_sessionmaker(engine, expire_on_commit=False)() as db:
        for name in ("analyst1", "analyst2"):
            await auth.create_user(db, name, "changeme-1")
        await db.commit()
    await engine.dispose()

asyncio.run(main(sys.argv[1]))
"""


@pytest.fixture(scope="module")
def two_users() -> Iterator[str]:
    with seeded_stack([_USERS], es_port=ES_PORT, app_port=APP_PORT) as stack:
        yield str(stack["base_url"])


def _open(page: Page, base: str, user: str) -> None:
    page.goto(f"{base}/app/login", wait_until="domcontentloaded")
    page.fill("#username", user)
    page.fill("#password", "changeme-1")
    page.click('button:has-text("Sign in")')
    page.wait_for_url(re.compile(r"/app/(needs-you|alerts)"), timeout=_WAIT_MS)
    page.goto(f"{base}/app/alerts?range=30d", wait_until="domcontentloaded")
    expect(page.locator(_ROWS).first).to_be_visible(timeout=_WAIT_MS)


def _row(page: Page, rule: str) -> Locator:
    return page.locator("[data-group-key]").filter(
        has=page.get_by_test_id("alert-name").get_by_text(rule, exact=True)
    )


def _expand(page: Page, rule: str) -> Locator:
    row = _row(page, rule)
    row.get_by_role("button", name=f"Show the events of {rule}").click()
    return row.get_by_test_id("alert-row-more")


def test_a_release_of_a_colleague_asks_with_the_present_owner(
    page: Page, two_users: str, request: pytest.FixtureRequest
) -> None:
    browser = page.context.browser
    assert browser is not None
    second = browser.new_context()
    request.addfinalizer(second.close)
    other = second.new_page()
    _open(page, two_users, "analyst1")
    _open(other, two_users, "analyst2")
    free = (
        page.locator("[data-group-key]")
        .filter(has_not=page.get_by_test_id("alert-owner"))
        .filter(has=page.get_by_role("button", name=re.compile("^Open investigation: ")))
    )
    rule = free.first.get_by_test_id("alert-name").inner_text()

    # analyst2 takes the group while no read of the list reaches analyst1.
    lists = re.compile(r"/api/v1/alerts\?")
    page.route(lists, lambda route: route.abort())
    mine = _expand(page, rule)
    theirs = _expand(other, rule)
    theirs.get_by_role("button", name=re.compile("^Assign ")).click()
    expect(_row(other, rule).get_by_test_id("alert-owner")).to_have_text(
        "Owner: analyst2", timeout=_WAIT_MS
    )

    # The drawer states the owner and the time.
    _row(other, rule).get_by_role("button", name=re.compile("^Open investigation: ")).click()
    expect(other.get_by_test_id("drawer-who").get_by_test_id("group-act-owner")).to_have_text(
        re.compile(rf"^analyst2 owns this alert group since {_STAMP}\.$"), timeout=_WAIT_MS
    )

    ask = page.get_by_test_id("owner-confirm")
    page.unroute(lists)
    mine.get_by_role("button", name=re.compile("^Assign ")).click()
    expect(ask).to_contain_text(re.compile(rf"analyst2 owns .+ since {_STAMP}\. After"))
    expect(ask.get_by_role("button", name="Cancel")).to_be_focused()
    page.keyboard.press("Escape")
    expect(ask).to_have_count(0)

    # The refusal read the list again, so the row names the owner.
    release = mine.get_by_role("button", name=re.compile("^Release from analyst2"))
    expect(release).to_be_visible(timeout=_WAIT_MS)
    release.click()
    expect(ask).to_contain_text(re.compile(rf"analyst2 owns .+ since {_STAMP}\. After"))
    ask.get_by_role("button", name="Cancel").click()
    expect(_row(page, rule).get_by_test_id("alert-owner")).to_have_text("Owner: analyst2")

    release.click()
    ask.get_by_role("button", name="Release from analyst2").click()
    expect(_row(page, rule).get_by_test_id("alert-owner")).to_have_count(0, timeout=_WAIT_MS)
    expect(mine.get_by_role("button", name=re.compile("^Assign "))).to_be_visible()


# The number of lines that a text has in the browser.
_LINES = """e => {
  const range = document.createRange();
  range.selectNodeContents(e);
  return new Set([...range.getClientRects()].map(r => Math.round(r.top))).size;
}"""


def test_each_row_states_one_short_reason(page: Page, two_users: str) -> None:
    """The row prints the whole sentence of the API, on two lines or less at 1440 px."""
    page.set_viewport_size({"width": 1440, "height": 900})
    _open(page, two_users, "analyst1")
    expect(page.get_by_test_id("alert-reason").first).to_be_visible(timeout=_WAIT_MS)
    groups = page.request.get(f"{two_users}/api/v1/alerts?range=30d").json()["groups"]
    stated = [g for g in groups if g["reasonShort"]]
    expect(page.get_by_test_id("alert-reason")).to_have_count(len(stated))
    for group in stated:
        line = _row(page, group["name"]).get_by_test_id("alert-reason")
        text = line.inner_text()
        label = {"why": "Why", "open": "Open"}[group["reasonShortLabel"]]
        assert text == f"{label}: {group['reasonShort']}"
        # Each report of the demo data has a sentence in the limit of the server
        # (MAX_CHARS in reason_short.py), so no row of this page passes it.
        assert re.fullmatch(r"(?:Why|Open): .{1,160}(?<=[.?!])", text), text
        assert line.evaluate(_LINES) <= 2, text


def test_the_open_row_states_the_whole_reason_one_time(page: Page, two_users: str) -> None:
    """The open row adds the whole reason only when the closed row states less."""
    _open(page, two_users, "analyst1")
    groups = page.request.get(f"{two_users}/api/v1/alerts?range=30d").json()["groups"]
    stated = [g for g in groups if g["reasonShort"] and g["windowHeadline"]]
    more = [g for g in stated if g["windowHeadline"] != g["reasonShort"]]
    whole = [g for g in stated if g["windowHeadline"] == g["reasonShort"]]
    assert more and whole, "the demo data has a row of each type"

    _expand(page, more[0]["name"])
    full = _row(page, more[0]["name"]).get_by_test_id("alert-reason-full")
    expect(full).to_be_visible(timeout=_WAIT_MS)
    assert more[0]["windowHeadline"] in full.inner_text()

    expect(_expand(page, whole[0]["name"])).to_be_visible(timeout=_WAIT_MS)
    row = _row(page, whole[0]["name"])
    expect(row.get_by_test_id("alert-reason")).to_contain_text(whole[0]["windowHeadline"])
    expect(row.get_by_test_id("alert-reason-full")).to_have_count(0)


def test_the_key_a_asks_when_an_analyst_set_true_positive(page: Page, two_users: str) -> None:
    """P-11: a newer investigation gives false positive. The key wrote with no question."""

    def reversed_verdict(route: Route) -> None:
        response = route.fetch()
        body = response.json()
        body["groups"][0].update(
            verdict="false_positive",
            invId="INV-NEW",
            windowVerdict="false_positive",
            windowInvId="INV-NEW",
            windowBy=None,
            fallback=False,
            triaging=False,
            analystVerdict="true_positive",
            analystBy="analyst2",
            analystInvId="INV-OLD",
        )
        body["groups"] = body["groups"][:1]
        route.fulfill(response=response, json=body)

    writes: list[str] = []
    page.on("request", lambda r: writes.append(r.url) if "/alerts/ack" in r.url else None)
    page.route(re.compile(r"/api/v1/alerts\?"), reversed_verdict)
    _open(page, two_users, "analyst1")
    page.keyboard.press("j")
    page.keyboard.press("a")
    ask = page.get_by_test_id("ack-confirm")
    expect(ask).to_contain_text("analyst2 set the verdict to true positive.")
    expect(ask.get_by_role("button", name="Cancel")).to_be_focused()
    page.keyboard.press("Enter")
    expect(ask).to_have_count(0)
    assert writes == []


@pytest.mark.parametrize("width", [390, 1440])
def test_the_view_menu_holds_the_choices_and_a_saved_view_loads(
    page: Page, two_users: str, width: int
) -> None:
    """P-14: the density, the sort and Save view stand in one menu, by keyboard too."""
    page.set_viewport_size({"width": width, "height": 844})
    _open(page, two_users, "analyst1")
    toolbar = page.get_by_test_id("list-toolbar-views")
    expect(toolbar.get_by_role("button", name="Save view")).to_have_count(0)
    expect(page.get_by_test_id("alerts-sort")).to_have_count(0)

    page.get_by_test_id("view-menu-trigger").focus()
    page.keyboard.press("Enter")
    menu = page.get_by_test_id("view-menu")
    box = menu.bounding_box()
    assert box is not None
    assert box["x"] >= 0 and box["x"] + box["width"] <= width, box
    assert menu.evaluate("e => e.scrollWidth - e.clientWidth") <= 0
    page.keyboard.press("Tab")
    expect(menu.get_by_role("button", name="Comfortable density")).to_be_focused()
    page.keyboard.press("Tab")
    page.keyboard.press("Enter")
    compact = menu.get_by_role("button", name="Compact density")
    expect(compact).to_have_attribute("aria-pressed", "true")
    expect(page.get_by_test_id("alert-reason")).to_have_count(0)
    menu.get_by_label("Sort", exact=True).select_option("sev")
    expect(page).to_have_url(re.compile("sort=sev"))

    # The view stores the filters of the page.
    page.keyboard.press("Escape")
    expect(menu).to_have_count(0)
    expect(page.get_by_test_id("view-menu-trigger")).to_be_focused()
    page.get_by_role("button", name="Hide acknowledged").click()
    page.keyboard.press("Escape")
    view_menu(page).get_by_role("button", name="Save view").click()
    menu.get_by_label("Name this view").fill(f"Night {width}")
    assert menu.evaluate("e => e.scrollWidth - e.clientWidth") <= 0
    page.keyboard.press("Enter")
    expect(menu).to_have_count(0, timeout=_WAIT_MS)
    hide = page.get_by_role("button", name="Hide acknowledged")
    expect(hide).to_have_attribute("aria-pressed", "false")
    hide.click()
    expect(hide).to_have_attribute("aria-pressed", "true")
    toolbar.get_by_role("button", name=f"Night {width}", exact=True).click()
    expect(hide).to_have_attribute("aria-pressed", "false")


def test_the_open_row_names_the_detector_and_the_sensor(page: Page, two_users: str) -> None:
    _open(page, two_users, "analyst1")
    groups = page.request.get(f"{two_users}/api/v1/alerts?range=30d").json()["groups"]
    group = next(g for g in groups if g["host"] and g["src"] and g["dst"])
    row = _row(page, group["name"])
    expect(
        row.get_by_test_id("alert-owner").or_(row.get_by_test_id("group-who")).first
    ).to_be_visible()
    expect(row).not_to_contain_text(f"on {group['host']}")
    more = _expand(page, group["name"])
    expect(more).to_contain_text(group["kind"])
    expect(more.get_by_test_id("alert-row-sensor")).to_have_text(f"on {group['host']}")
