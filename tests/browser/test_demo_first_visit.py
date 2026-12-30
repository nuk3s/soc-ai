"""The first ten minutes of a visitor of the demo with private copies, in a browser.

The steps have the order of a first visit: Needs you, investigate an alert, acknowledge
it, escalate another one, change a verdict, dismiss an action and undo it, ask a
question, decide on a rule, open a host with its baseline, and reset the copy. A second
visitor with a browser profile of its own looks at the same pages and sees no change.

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest
from playwright.sync_api import Browser, Page, expect

from tests.browser.quiet_page import open_page, pass_time

pytestmark = pytest.mark.browser

EMOTET = "01DEMOPGZVMA2X3SZFE25S10GS"  # a true positive with an escalate that waits
WEB_SHELL = "01DEMOD76ECJH7M1PRCCFE1TEM"  # the same
REASON = "The team tested this host today."
CLOUD_RULE = "ET INFO Observed DNS Query to .cloud TLD"
WIDTHS = {"desktop": (1440, 900), "phone": (390, 844)}


class Visitor:
    """One browser profile, with the calls that it sent."""

    def __init__(self, browser: Browser, base_url: str, size: tuple[int, int]) -> None:
        self.base_url = base_url
        context = browser.new_context(viewport={"width": size[0], "height": size[1]})
        # The console shows no first-visit card to an automated browser.
        context.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => false})")
        self.context = context
        self.page: Page = context.new_page()
        self.page.set_default_timeout(20_000)
        self.faults: list[str] = []
        self.writes: list[str] = []
        self.page.on("pageerror", lambda error: self.faults.append(str(error)))
        self.page.on("response", self._answer)

    def _answer(self, response: Any) -> None:
        if "/api/" not in response.url:
            return
        line = f"{response.request.method} {response.status} {response.url}"
        if response.request.method != "GET":
            self.writes.append(line)
        if response.status >= 500 or response.status == 429:
            self.faults.append(line)

    def open(self, path: str) -> None:
        open_page(self.page, f"{self.base_url}/app/{path}")

    def read(self, path: str) -> Any:
        return self.page.evaluate("p => fetch(p).then(r => r.json())", f"/api/v1/{path}")

    def status(self, path: str) -> int:
        return int(self.page.evaluate("p => fetch(p).then(r => r.status)", path))

    def press(self, name: str | re.Pattern[str], *, last: bool = False) -> None:
        found = self.page.get_by_role("button", name=name, exact=isinstance(name, str))
        (found.last if last else found.first).click()

    def wait_for(self, check: Callable[[], bool], seconds: int = 60) -> None:
        for _ in range(seconds * 2):
            if check():
                return
            self.page.wait_for_timeout(500)
        raise AssertionError("the wait took too long")

    def copy(self) -> str:
        return str(self.read("demo-status")["copy"])


@pytest.fixture
def arrive(browser: Browser, demo_copies_stack: str) -> Callable[[str], Visitor]:
    made: list[Visitor] = []

    def visitor(width: str) -> Visitor:
        made.append(Visitor(browser, demo_copies_stack, WIDTHS[width]))
        return made[-1]

    yield visitor
    for each in made:
        each.page.evaluate("fetch('/api/v1/demo/reset', {method: 'POST'}).then(r => r.status)")
        each.context.close()


# What a visitor sees of the records that the first one changes.
_WATCHED = (
    "alerts?range=30d",
    "investigations?range=30d&limit=200",
    "needs-you",
    "rule-decisions",
    f"investigations/{EMOTET}",
    f"investigations/{WEB_SHELL}",
    "bulk/presses",
)
_CLOCK = re.compile(r'\d{4}-\d\d-\d\d[T ][\d:.]+|"(?:now|\d+[smhd])"')


def _watched(visitor: Visitor) -> dict[str, str]:
    script = "p => fetch(p).then(r => r.text())"
    return {
        path: _CLOCK.sub("#", visitor.page.evaluate(script, f"/api/v1/{path}")) for path in _WATCHED
    }


def _made(visitor: Visitor) -> list[str]:
    """The investigations that are not in the sample data."""
    rows = visitor.read("investigations?range=30d&limit=200")["rows"]
    return [row["id"] for row in rows if not row["id"].startswith("01DEMO")]


@pytest.mark.parametrize("width", sorted(WIDTHS))
def test_the_first_ten_minutes(arrive: Callable[[str], Visitor], width: str) -> None:
    visitor, other = arrive(width), arrive(width)
    page = visitor.page

    # The first page: what the demo is, with no copy yet.
    visitor.open("")
    expect(page.get_by_test_id("intro-card")).to_contain_text(
        "This is sample data, and your actions change only your own copy."
    )
    page.keyboard.press("Escape")
    other.open("needs-you")
    other.page.keyboard.press("Escape")
    before = _watched(other)
    visitor.open("needs-you")
    expect(page.locator("main")).to_contain_text("Needs you")
    assert visitor.copy() == "none"

    # Investigate an alert. The script works, and the page says that it is a script.
    alert = visitor.read(f"alerts/events?range=30d&rule_name={CLOUD_RULE}")
    events = alert["events"] if isinstance(alert, dict) else alert
    assert events
    visitor.open("alerts?range=30d")
    row = page.get_by_role("button", name=re.compile("^Investigate"))
    row.last.click()
    visitor.wait_for(lambda: bool(_made(visitor)))
    [mine] = _made(visitor)
    visitor.wait_for(lambda: visitor.read(f"investigations/{mine}")["status"] == "complete")
    assert visitor.copy() == "active"
    visitor.open(f"investigation/{mine}")
    expect(page.get_by_test_id("demo-origin").first).to_have_text("scripted model")
    assert visitor.read(f"investigations/{mine}")["verdict"] == "false_positive"

    # Acknowledge its alert.
    page.get_by_test_id("action-ack-alert").first.click()
    expect(page.locator("main")).to_contain_text(re.compile("cknowledged"))
    assert visitor.read(f"investigations/{mine}")["actions"][0]["applied"] is True

    # Ask a suggested question. The answer says that no model gave it.
    visitor.press(re.compile("^Ask soc-ai"))
    page.get_by_role("button", name=re.compile(r"\?$")).first.click()
    expect(page.get_by_text(re.compile("The demo asks no model")).first).to_be_visible()
    page.keyboard.press("Escape")

    # Escalate another alert, and open the case page.
    visitor.open(f"investigation/{WEB_SHELL}")
    visitor.press("Escalate to case")
    visitor.press("Open the case")
    link = page.locator('a[href*="/demo/cases/"]')
    expect(link.first).to_be_visible()
    case = str(link.first.get_attribute("href"))
    with visitor.context.expect_page() as opened:
        link.first.click()
    expect(opened.value.locator("body")).to_contain_text("Sample case.")
    opened.value.close()

    # Dismiss an action and undo it. Then change the verdict.
    visitor.open(f"investigation/{EMOTET}")
    visitor.press("Dismiss this action")
    visitor.press("Confirm dismiss")
    visitor.press(re.compile("^Undo"))
    expect(page.get_by_role("button", name="Dismiss this action").first).to_be_visible()
    visitor.press("Override verdict")
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("combobox").select_option(label="False positive")
    dialog.get_by_role("textbox").fill(REASON)
    dialog.get_by_role("button", name="Confirm override").click()
    expect(dialog).to_have_count(0)
    assert visitor.read(f"investigations/{EMOTET}")["verdict"] == "false_positive"
    expect(page.locator("main")).to_contain_text(REASON)

    # Decide on a rule.
    visitor.open("needs-you")
    visitor.press("Show the rules")
    page.locator('a[href*="/needs-you/rule"]').filter(has_text="SMB2").first.click()
    visitor.press(re.compile("^Leave open"))
    expect(page.get_by_role("button", name="Put the rule back in Needs you")).to_be_visible()

    # A host with its baseline. This page needs no write.
    visitor.open("hosts/10.20.0.20")
    expect(page.get_by_test_id("host-behavior")).to_contain_text("baseline")

    # The other visitor sees none of it, and cannot open the records of the first one.
    assert other.copy() == "none"
    assert _watched(other) == before
    other.open(f"investigation/{EMOTET}")
    expect(other.page.locator("main")).to_contain_text("rue positive")
    assert REASON not in other.page.content()
    assert other.status(case) == 404
    assert other.status(f"/api/v1/investigations/{mine}") == 404
    assert visitor.status(case) == 200

    # Reset the copy. The sample data is back.
    visitor.press("Reset my copy")
    with page.expect_navigation(wait_until="networkidle"):  # the page loads again
        page.get_by_role("dialog").get_by_role("button", name="Reset my copy").click()
    visitor.wait_for(lambda: visitor.copy() == "none")
    assert visitor.read(f"investigations/{EMOTET}")["verdict"] == "true_positive"
    assert visitor.status(case) == 404
    assert len(visitor.writes) >= 8, visitor.writes
    assert visitor.faults == []
    assert other.faults == []
    assert other.writes == []


@pytest.mark.parametrize("width", sorted(WIDTHS))
def test_a_page_of_the_demo_has_no_sideways_scroll(
    arrive: Callable[[str], Visitor], width: str
) -> None:
    visitor = arrive(width)
    for path in ("needs-you", "alerts?range=30d", f"investigation/{EMOTET}", "hosts/10.20.0.20"):
        visitor.open(path)
        extra = visitor.page.evaluate(
            "document.documentElement.scrollWidth - document.documentElement.clientWidth"
        )
        assert extra <= 0, path


def test_an_open_page_with_no_action_marks_its_reads(demo_copies_stack: str, page: Page) -> None:
    """The bell of an open page reads each 15 s. The server sets the idle time of a copy
    back for each read with no mark, so a page that a visitor left must mark its reads."""
    reads: list[bool] = []
    page.on(
        "request",
        lambda r: (
            reads.append("x-demo-no-action" in r.headers)
            if "/api/v1/notifications" in r.url
            else None
        ),
    )
    page.clock.install()
    open_page(page, f"{demo_copies_stack}/app/needs-you")
    page.get_by_role("button", name="About this demo").wait_for()
    pass_time(page, 25)  # longer than the 20 s after the load
    reads.clear()
    pass_time(page, 16)  # one bell read
    assert reads and all(reads)
    page.mouse.click(700, 5)
    reads.clear()
    pass_time(page, 16)
    assert reads and not reads[0]
