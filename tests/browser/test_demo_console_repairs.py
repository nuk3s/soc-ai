"""The end of a private copy, a replaced action, and the chat of the demo, in a browser.

The copies of the first stack end after a few seconds. A test moves the clock of the page
forward and fires no timer, so only a move or a focus can show the note about the end.

Runs only under ``-m browser`` (the default coverage run ignores tests/browser).
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import pytest
from playwright.sync_api import Browser, Page, Request, expect

from tests.browser.conftest import DEMO_FIXTURES
from tests.browser.stack_servers import PY, REPO, running, stack_port, start, wait_until_ready
from tests.browser.test_bulk_needs_you import _login, seeded_stack

pytestmark = pytest.mark.browser

GRID_PORT = stack_port("SMOKE_REPAIRS_GRID_PORT", 19430)
APP_PORT = stack_port("SMOKE_REPAIRS_APP_PORT", 8939)
LIVE_ES_PORT = stack_port("SMOKE_REPAIRS_LIVE_ES_PORT", 19432)
LIVE_APP_PORT = stack_port("SMOKE_REPAIRS_LIVE_APP_PORT", 8941)

EMOTET = "01DEMOPGZVMA2X3SZFE25S10GS"  # a true positive with an escalate that waits
ENDED = "The demo ended your copy and shows the sample data again. Load the page again."
WIDTHS = [1440, 390]
IDLE_SECONDS = 5

# The app with short copies. The counts of new copies have their own tests.
_APP = f"""
import sys, uvicorn
from soc_ai.demo import limits
limits.COPY_IDLE_SECONDS = {IDLE_SECONDS}
limits.NEW_COPIES_PER_MINUTE = limits.NEW_COPIES_PER_MINUTE_PER_ADDRESS = 100
from soc_ai.main import app
uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]), proxy_headers=False,
            loop="asyncio", http="h11", access_log=False)
"""


@pytest.fixture(scope="module")
def short_copies() -> Iterator[str]:
    """The stack of ``conftest.demo_copies_stack`` with copies that end after a few seconds."""
    scripts = REPO / "scripts" / "demo"
    with TemporaryDirectory(prefix="soc-ai-repairs-") as workdir:
        work = Path(workdir)
        history = work / "history.db"
        for step in (
            ["build_history.py", "--out", str(history)],
            ["demo_grid.py", "--index-history", str(history)],
        ):
            command = [PY, str(scripts / step[0]), *step[1:]]
            subprocess.run(command, check=True, cwd=str(REPO), capture_output=True)
        grid = f"http://127.0.0.1:{GRID_PORT}"
        env = {
            "PATH": "/usr/bin:/bin",
            "PYTHONPATH": str(REPO),
            "HOME": str(work),
            "SOC_AI_DATA_DIR": str(work / "data"),
            "SOC_AI_DEMO": "true",
            "SOC_AI_DEMO_COPIES": "5",
            "SO_TIMEZONE": "UTC",
            "API_AUTH_REQUIRED": "false",
            "ES_HOSTS": grid,
            "SO_HOST": grid,
            "SO_USERNAME": "demo",
            "SO_PASSWORD": "changeme",
            "LITELLM_BASE_URL": grid,
        }
        app_log = work / "app.log"
        with app_log.open("wb") as log, running(app_log) as servers:
            command = [PY, str(scripts / "demo_grid.py"), "--port", str(GRID_PORT)]
            command += ["--fixtures", str(DEMO_FIXTURES), "--history", str(history)]
            servers.append(start(command, port=GRID_PORT, log=log, cwd=work, env=env))
            command = [PY, "-c", _APP, str(APP_PORT)]
            servers.append(start(command, port=APP_PORT, log=log, cwd=work, env=env))
            base_url = f"http://127.0.0.1:{APP_PORT}"
            wait_until_ready(f"{base_url}/api/v1/demo-status", servers, log=app_log, seconds=90)
            yield base_url


@pytest.fixture(scope="module")
def live_stack() -> Iterator[dict[str, Any]]:
    """A deployment with the demo off, with a store of its own."""
    with seeded_stack([], es_port=LIVE_ES_PORT, app_port=LIVE_APP_PORT) as stack:
        yield stack


@pytest.fixture
def visit(browser: Browser) -> Iterator[Callable[[int], Page]]:
    """A new visitor, whose page clock a test can move."""
    contexts = []

    def new(width: int) -> Page:
        context = browser.new_context(viewport={"width": width, "height": 900})
        contexts.append(context)
        context.clock.install()
        page = context.new_page()
        page.set_default_timeout(20_000)
        return page

    yield new
    for context in contexts:
        context.close()


def _read(page: Page, path: str) -> Any:
    return page.evaluate("p => fetch('/api/v1/' + p).then(r => r.json())", path)


def _calls(page: Page) -> list[str]:
    """Each write and each read of the state of the copy, from now on."""
    seen: list[str] = []

    def note(request: Request) -> None:
        if "/api/v1/" in request.url and (
            request.method != "GET" or request.url.endswith("/demo-status")
        ):
            seen.append(f"{request.method} {request.url.split('/api/v1/')[1]}")

    page.on("request", note)
    return seen


def _dismiss(page: Page) -> None:
    page.get_by_role("button", name="Dismiss", exact=True).first.click()
    page.get_by_role("button", name="Confirm dismiss").click()
    expect(page.get_by_test_id("action-dismissed").first).to_be_visible()


def _override(page: Page) -> None:
    page.get_by_role("button", name="Override verdict").first.click()
    dialog = page.get_by_role("dialog")
    # The scripted investigation is a false positive, and the sample is a true positive.
    options = dialog.get_by_role("combobox").locator("option:not([disabled])").all_inner_texts()
    wanted = next(o for o in ("False positive", "Needs more info") if o in options)
    dialog.get_by_role("combobox").select_option(label=wanted)
    dialog.get_by_role("textbox").fill("The team tested this host today.")
    dialog.get_by_role("button", name="Confirm override").click()


def _end(page: Page) -> None:
    """Wait until the copy is over. The page does not know it, because no timer was due."""
    expect(page.get_by_role("button", name="Reset my copy")).to_be_visible()
    page.wait_for_timeout(IDLE_SECONDS * 1000 + 3_000)
    expect(page.get_by_test_id("demo-copy-ended")).to_have_count(0)


def _a_minute_later(page: Page) -> None:
    """Move the clock over the pause of the banner. This fires no timer."""
    now = int(page.evaluate("Date.now()"))
    page.clock.set_system_time(datetime.fromtimestamp((now + 61_000) / 1000, UTC))
    moved = int(page.evaluate("Date.now()")) - now
    assert 61_000 <= moved < 70_000, moved


def _focus(page: Page) -> None:
    page.evaluate("window.dispatchEvent(new Event('focus'))")


def _own_investigation(page: Page, base: str) -> str:
    """Start an investigation and wait for its end. The reads keep the copy."""
    page.goto(f"{base}/app/alerts?range=30d", wait_until="networkidle")
    page.get_by_role("button", name=re.compile("^Investigate")).last.click()
    for _ in range(120):
        rows = _read(page, "investigations?range=30d&limit=200")["rows"]
        mine = [r["id"] for r in rows if not r["id"].startswith("01DEMO")]
        if mine and _read(page, f"investigations/{mine[0]}")["status"] == "complete":
            return str(mine[0])
        page.wait_for_timeout(500)
    raise AssertionError("the investigation did not end")


@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("own", [True, False], ids=["own", "sample"])
def test_a_press_after_the_end_of_the_copy_says_that_the_copy_ended(
    visit: Callable[[int], Page], short_copies: str, own: bool, width: int
) -> None:
    page = visit(width)
    if own:
        record = _own_investigation(page, short_copies)
        page.goto(f"{short_copies}/app/investigation/{record}")
    else:
        record = EMOTET
        page.goto(f"{short_copies}/app/investigation/{record}")
        _dismiss(page)
    expect(page.get_by_role("button", name="Override verdict").first).to_be_visible()
    _end(page)
    _a_minute_later(page)
    _focus(page)
    expect(page.get_by_test_id("demo-copy-ended")).to_be_visible()

    calls = _calls(page)
    _override(page)
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_test_id("demo-refusal")).to_have_text(ENDED)
    expect(page.locator("body")).not_to_contain_text("Check the id in the address")
    assert [c for c in calls if not c.startswith("GET")] == []
    page.keyboard.press("Escape")

    with page.expect_navigation(wait_until="networkidle"):
        page.get_by_role("button", name="Load the page again").click()
    path = "needs-you" if own else f"investigation/{record}"
    expect(page).to_have_url(re.compile(f"/app/{path}$"))
    expect(page.locator("main")).not_to_contain_text("No such investigation")
    expect(page.get_by_test_id("demo-copy-ended")).to_have_count(0)

    # A press after the load works and makes a new copy.
    if own:
        page.goto(f"{short_copies}/app/investigation/{EMOTET}")
    _dismiss(page)
    expect(page.get_by_role("button", name="Reset my copy")).to_be_visible()


@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("cause", ["query", "hash", "focus"])
def test_a_move_or_a_focus_shows_the_end_before_a_timer(
    visit: Callable[[int], Page], short_copies: str, cause: str, width: int
) -> None:
    page = visit(width)
    page.goto(f"{short_copies}/app/investigation/{EMOTET}")
    _dismiss(page)
    page.goto(f"{short_copies}/app/hunts?tab=hunts&range=30d", wait_until="networkidle")
    _end(page)

    def act() -> None:
        if cause == "query":
            page.get_by_role("tab", name=re.compile("^Leads")).click()
            expect(page).not_to_have_url(re.compile("tab=hunts"))
        elif cause == "hash":
            page.evaluate("location.hash = 'analytic-hits'")
        else:
            _focus(page)

    calls = _calls(page)
    # NEGATIVE CONTROL: a focus soon after the last read asks nothing.
    _focus(page)
    page.wait_for_timeout(1_000)
    assert "GET demo-status" not in calls
    _a_minute_later(page)
    page.wait_for_timeout(1_000)
    assert "GET demo-status" not in calls, "a timer asked, so the test proves nothing"
    act()
    expect(page.get_by_test_id("demo-copy-ended")).to_be_visible(timeout=4_000)
    assert calls.count("GET demo-status") == 1


def _new_action_has_its_buttons(page: Page, record: str) -> None:
    """The card after the override is equal to the card after a reload."""
    expect(page.get_by_role("dialog")).to_have_count(0)
    action = _read(page, f"investigations/{record}")["actions"][0]
    assert (action["title"], action["dismissed"]) == ("Acknowledge alert", False)
    for _ in range(2):
        card = page.get_by_test_id("action-card-0")
        expect(card).to_contain_text("Acknowledge alert")
        expect(card.get_by_test_id("action-dismissed")).to_have_count(0)
        expect(card.get_by_role("button", name="Dismiss", exact=True)).to_be_visible()
        expect(card.get_by_role("button", name=re.compile("^Acknowledge")).first).to_be_visible()
        page.reload(wait_until="networkidle")


@pytest.mark.parametrize("width", WIDTHS)
def test_an_override_after_a_dismissal_in_a_copy(
    page: Page, demo_copies_stack: str, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{demo_copies_stack}/app/investigation/{EMOTET}")
    _dismiss(page)
    _override(page)
    _new_action_has_its_buttons(page, EMOTET)
    # The copies of one address have a limit, and the other tests need them.
    page.evaluate("fetch('/api/v1/demo/reset', {method: 'POST'}).then(r => r.status)")


def test_an_override_after_a_dismissal_with_the_demo_off(
    page: Page, live_stack: dict[str, Any]
) -> None:
    base = live_stack["base_url"]
    _login(page, base, live_stack["manifest"])
    rows = _read(page, "investigations?range=30d&limit=200")["rows"]
    for row in rows:
        if row["verdict"] != "true_positive":
            continue
        actions = _read(page, f"investigations/{row['id']}")["actions"]
        if actions and not actions[0].get("applied") and not actions[0].get("dismissed"):
            break
    else:
        raise AssertionError("no true positive with an open action")
    page.goto(f"{base}/app/investigation/{row['id']}")
    _dismiss(page)
    _override(page)
    _new_action_has_its_buttons(page, row["id"])


@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("form", ["demo_copies_stack", "demo_mode_stack"])
def test_the_chat_keeps_its_answers_and_its_questions(
    page: Page, request: pytest.FixtureRequest, form: str, width: int
) -> None:
    stack = request.getfixturevalue(form)
    base = stack if isinstance(stack, str) else stack["base_url"]
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/investigation/{EMOTET}")
    # The panel has the scope of the page after the page read its record.
    expect(page.get_by_role("button", name="Override verdict").first).to_be_visible()
    page.get_by_role("button", name=re.compile("^Ask soc-ai")).first.click()
    panel = page.get_by_role("dialog", name="Ask soc-ai")
    expect(panel.get_by_test_id("ask-scope-title")).to_have_text("This investigation")
    questions = panel.get_by_role("button", name=re.compile(r"\?$"))
    first = questions.nth(0).inner_text()
    questions.nth(0).click()
    expect(panel.get_by_test_id("ask-message-count")).to_have_text("2 messages")
    second = questions.nth(1).inner_text()
    questions.nth(1).click()
    expect(panel.get_by_text(second, exact=True)).to_have_count(2)  # the message and the button
    expect(panel.get_by_text(first, exact=True)).to_have_count(2)
    expect(questions).to_have_count(3)


@pytest.mark.parametrize("width", WIDTHS)
def test_the_refusal_of_hunt_with_this_takes_the_width_of_the_window(
    page: Page, demo_copies_stack: str, width: int
) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{demo_copies_stack}/app/hunts?tab=analytics", wait_until="networkidle")
    calls = _calls(page)
    page.get_by_role("button", name="Hunt with this").first.click()
    refusal = page.get_by_test_id("demo-refusal")
    expect(refusal).to_contain_text("The demo has no sample hunt for this analytic.")
    box = refusal.bounding_box()
    assert box is not None
    assert box["x"] >= 0 and box["x"] + box["width"] <= width, box
    assert box["width"] >= 280, box
    assert [c for c in calls if not c.startswith("GET")] == []


def test_hunt_with_this_in_the_demo_with_no_copies_opens_a_sample_hunt(
    page: Page, demo_mode_stack: dict[str, Any]
) -> None:
    page.goto(f"{demo_mode_stack['base_url']}/app/hunts?tab=analytics", wait_until="networkidle")
    page.get_by_role("button", name="Hunt with this").first.click()
    expect(page.get_by_test_id("analytic-hunt-confirm")).to_contain_text(
        "The demo starts no new hunt. This button opens a sample hunt."
    )
    page.get_by_role("button", name="Open a sample").click()
    expect(page).to_have_url(re.compile("/app/hunts/01DEMO"))
    expect(page.get_by_text("This page shows a sample hunt.")).to_be_visible()
