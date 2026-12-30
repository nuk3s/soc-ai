"""The width of two text fields of Settings, and the focus and the draft (lane settings-page).

The default alerts query needs 240 px, and its field had 174 px for text. The
placeholder of the token name needed 280 px in a field of 234 px. The console
cuts no text.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from playwright.sync_api import Locator, Page, Route, expect

from tests.browser.held_reads import no_read_limit
from tests.browser.key_scroll import leave_in_a_key_scroll, place_at_rest
from tests.browser.stack_servers import stack_port
from tests.browser.test_bulk_needs_you import _login, seeded_stack

pytestmark = pytest.mark.browser

ES_PORT = stack_port("SMOKE_SETTINGS_PAGE_ES_PORT", 19462)
APP_PORT = stack_port("SMOKE_SETTINGS_PAGE_APP_PORT", 8962)

_WAIT_MS = 20000

# The width that a text needs in the font of the field, and the width that the
# field has for text.
_TEXT_FIT = """(field) => {
  const css = getComputedStyle(field);
  const probe = document.createElement('span');
  probe.style.cssText = 'position:absolute;visibility:hidden;white-space:pre';
  probe.style.font = css.font;
  probe.style.letterSpacing = css.letterSpacing;
  probe.textContent = field.value || field.placeholder;
  document.body.append(probe);
  const need = probe.getBoundingClientRect().width;
  probe.remove();
  return {
    need,
    has: field.clientWidth - parseFloat(css.paddingLeft) - parseFloat(css.paddingRight),
  };
}"""


@pytest.fixture(scope="module")
def stack() -> Iterator[dict[str, Any]]:
    with seeded_stack([], es_port=ES_PORT, app_port=APP_PORT) as running:
        yield running


def _open(page: Page, stack: dict[str, Any], section: str, width: int) -> Locator:
    page.set_viewport_size({"width": width, "height": 844})
    _login(page, stack["base_url"], stack["manifest"])
    page.goto(f"{stack['base_url']}/app/config#{section}")
    panel = page.locator(f"#{section}")
    expect(panel).to_be_visible(timeout=_WAIT_MS)
    page.evaluate("() => document.fonts.ready.then(() => null)")
    return panel


@pytest.mark.parametrize("width", [360, 390, 1024, 1440])
def test_the_alerts_query_fits_in_its_field(page: Page, stack: dict[str, Any], width: int) -> None:
    panel = _open(page, stack, "queries", width)
    field = panel.locator("[data-setting-key='webui_alerts_query'] input")
    expect(field).to_have_value("tags:alert OR event.kind:alert", timeout=_WAIT_MS)
    fit = field.evaluate(_TEXT_FIT)
    assert fit["need"] > 200, fit
    assert fit["need"] <= fit["has"], fit


@pytest.mark.parametrize("width", [360, 390, 1440])
def test_the_placeholder_of_the_token_name_fits(
    page: Page, stack: dict[str, Any], width: int
) -> None:
    panel = _open(page, stack, "api-tokens", width)
    field = panel.get_by_label("Token name")
    expect(field).to_be_visible(timeout=_WAIT_MS)
    fit = field.evaluate(_TEXT_FIT)
    assert fit["need"] > 50, fit
    assert fit["need"] <= fit["has"], fit
    # At a wide window the button stands on the line of the field, under the label.
    button = panel.get_by_role("button", name="Create token").bounding_box()
    box = field.bounding_box()
    assert button
    assert box
    if width < 640:
        # A phone has no room for the two side by side, so the button is below.
        assert button["y"] >= box["y"] + box["height"], (box, button)
    else:
        middle = button["y"] + button["height"] / 2
        assert box["y"] <= middle <= box["y"] + box["height"], (box, button)


def test_the_keyboard_stays_in_an_edit_of_connections(page: Page, stack: dict[str, Any]) -> None:
    panel = _open(page, stack, "danger-zone", 1440)
    row = panel.locator("[data-setting-key='so_host']")
    edit = row.get_by_role("button", name="Edit")
    expect(edit).to_be_visible(timeout=_WAIT_MS)
    edit.focus()
    page.keyboard.press("Enter")
    expect(row.get_by_label("Value")).to_be_focused()
    row.get_by_role("button", name="Cancel").focus()
    page.keyboard.press("Enter")
    expect(edit).to_be_focused()


def test_an_edit_survives_a_visit_to_another_page(page: Page, stack: dict[str, Any]) -> None:
    panel = _open(page, stack, "triage-automation", 1440)
    switch = panel.get_by_role("switch").first
    expect(switch).to_be_visible(timeout=_WAIT_MS)
    before = switch.get_attribute("aria-checked")
    switch.click()
    bar = page.get_by_test_id("apply-bar")
    expect(bar).to_be_visible()
    page.get_by_role("link", name="Hosts", exact=True).first.click()
    expect(page).to_have_url(f"{stack['base_url']}/app/hosts")
    # The old page stays on screen until the code of the next page is loaded.
    expect(page.get_by_test_id("settings-header")).to_have_count(0, timeout=_WAIT_MS)
    page.go_back()
    expect(bar).to_be_visible(timeout=_WAIT_MS)
    assert panel.get_by_role("switch").first.get_attribute("aria-checked") != before
    bar.get_by_role("button", name="Discard", exact=True).click()
    expect(bar).to_have_count(0)
    page.reload()
    expect(panel.get_by_role("switch").first).to_be_visible(timeout=_WAIT_MS)
    expect(bar).to_have_count(0)


# The controls of the bar that a press in their middle does not reach, and the
# controls that stand outside the bar.
_COVERED = """(bar) => {
  const edge = bar.getBoundingClientRect();
  const controls = [...bar.querySelectorAll('button')];
  const bad = controls.filter((el) => {
    const r = el.getBoundingClientRect();
    const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    return !el.contains(top) || r.left < edge.left || r.right > edge.right;
  });
  return {count: controls.length, bad: bad.map((el) => el.ariaLabel || el.textContent)};
}"""


@pytest.mark.parametrize("width", [320, 360, 390, 480, 640, 700, 1024, 1440])
def test_a_finger_reaches_each_control_of_the_bar(
    page: Page, stack: dict[str, Any], width: int
) -> None:
    """At 390 px Discard covered the x of a chip, so a press there dropped each edit."""
    panel = _open(page, stack, "triage-automation", width)
    bar = page.get_by_test_id("apply-bar")
    for number, key in enumerate(("auto_ack_fp_enabled", "auto_triage_schedule_enabled"), 1):
        panel.locator(f"[data-setting-key='{key}'] [role='switch']").click(timeout=_WAIT_MS)
        expect(bar.locator("[data-testid^='chip-']")).to_have_count(number)
        found = bar.evaluate(_COVERED)
        assert found == {"count": 2 * number + 2, "bad": []}, found
    # A press on the x drops its own edit and no other.
    drop = bar.locator("[data-testid='chip-auto_ack_fp_enabled'] button").last.bounding_box()
    assert drop
    page.mouse.click(drop["x"] + drop["width"] / 2, drop["y"] + drop["height"] / 2)
    expect(bar.get_by_test_id("chip-auto_ack_fp_enabled")).to_have_count(0)
    expect(bar.get_by_test_id("chip-auto_triage_schedule_enabled")).to_be_visible()


def test_a_return_during_an_open_apply_shows_the_saved_value(
    page: Page, stack: dict[str, Any]
) -> None:
    """The bar called a saved value unsaved, because the answer went to the closed page."""
    panel = _open(page, stack, "queries", 1440)
    field = panel.locator("[data-setting-key='webui_alerts_query'] input")
    expect(field).to_be_visible(timeout=_WAIT_MS)
    before = field.input_value()
    held: list[Route] = []
    path = "**/api/v1/config/setting"

    def hold(route: Route) -> None:
        held.append(route)

    no_read_limit(page)
    page.route(path, hold)
    field.fill(f"{before} OR tags:test")
    bar = page.get_by_test_id("apply-bar")
    bar.get_by_role("button", name="Apply changes").click()
    page.get_by_role("link", name="Hosts", exact=True).first.click()
    expect(page.get_by_test_id("settings-header")).to_have_count(0, timeout=_WAIT_MS)
    page.go_back()
    expect(bar.get_by_text("unsaved")).to_be_visible(timeout=_WAIT_MS)
    expect(bar.get_by_role("button", name="Discard", exact=True)).to_be_disabled()
    assert len(held) == 1
    held[0].continue_()
    expect(bar.get_by_text("Applied 1 change.")).to_be_visible(timeout=_WAIT_MS)
    expect(bar.get_by_text("unsaved")).to_have_count(0)
    expect(field).to_have_value(f"{before} OR tags:test")
    page.unroute(path)
    row = panel.locator("[data-setting-key='webui_alerts_query']")
    row.get_by_role("button", name="Use the default").click()
    expect(field).to_have_value(before, timeout=_WAIT_MS)


def test_a_section_opens_at_the_top_while_a_key_still_scrolls(
    page: Page, stack: dict[str, Any]
) -> None:
    """The rest of the scroll of Space moved the next section (lab pipeline 4428)."""
    _open(page, stack, "hunting", 1100)
    page.set_viewport_size({"width": 1100, "height": 420})
    for section in ("triage-automation", "hunting"):
        assert place_at_rest(page) == 0
        left_at = leave_in_a_key_scroll(page, f"main nav a[href='#{section}']")
        expect(page).to_have_url(f"{stack['base_url']}/app/config#{section}")
        assert place_at_rest(page) == 0, f"{section}: the scroll was at {left_at} px"
        room = "(m) => m.scrollHeight - m.clientHeight"
        assert page.locator("#main-content").evaluate(room) > 300, "the section is too short"
