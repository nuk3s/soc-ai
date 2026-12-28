"""The page header and the top bar at the width of a phone (review M1).

At 390 px the sidebar is a rail of 64 px and the column is 326 px wide. The
h1 of a list page broke one letter for each line, because the actions kept
their place on line 1. The top bar needed up to 520 px, so the Ask button
stood past the right edge and the bell was half cut.

Runs only under ``-m browser``, after ``npm run build``.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser

_WAIT_MS = 15000
_WIDTH = 390
_PAGES = (
    ("Needs you", "/needs-you"),
    ("Alerts", "/alerts"),
    ("Investigations", "/investigations"),
    ("Hunts", "/hunts"),
    ("Campaigns", "/campaigns"),
    ("Hosts", "/hosts"),
    ("Notifications", "/notifications"),
    ("Status", "/operate"),
)


def test_the_title_of_each_list_page_stays_on_one_line(page: Page, demo_mode_stack: dict) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": _WIDTH, "height": 844})
    for title, path in _PAGES:
        page.goto(f"{base}/app{path}", wait_until="networkidle")
        h1 = page.locator("main h1").first
        expect(h1).to_have_text(title, timeout=_WAIT_MS)
        box = h1.bounding_box()
        line = h1.evaluate("e => parseFloat(getComputedStyle(e).lineHeight)")
        assert box, title
        # One line of the title: the words are whole.
        assert box["height"] <= line * 1.5, (title, box, line)


def test_each_control_of_the_top_bar_is_inside_the_window(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": _WIDTH, "height": 844})
    for title, path in _PAGES:
        page.goto(f"{base}/app{path}", wait_until="networkidle")
        bar = page.get_by_test_id("topbar")
        expect(bar).to_be_visible(timeout=_WAIT_MS)
        ask = bar.locator("[data-tour='ask']")
        expect(ask).to_be_visible(timeout=_WAIT_MS)
        over = bar.evaluate("e => e.scrollWidth - e.clientWidth")
        assert over <= 1, (title, over)
        for control in (ask, bar.locator("[data-tour='bell']")):
            box = control.bounding_box()
            assert box, title
            assert box["x"] + box["width"] <= _WIDTH, (title, box)
        # The UTC clock hides on a narrow bar, and the two buttons keep
        # their names.
        expect(bar.get_by_test_id("topbar-clock")).to_be_hidden()
        expect(ask).to_have_accessible_name("Ask soc-ai")
        expect(bar.locator("button[aria-haspopup='dialog'][data-state]")).to_have_accessible_name(
            "connected"
        )


# Final review F5: the test above visits the list pages only. On a hunt page
# the short name of the hunt stayed on one line, and the bar pushed the bell
# half out of the window and Help and Ask past the right edge.
_DETAIL_PAGES = (
    ("hunt of lead 4", "/hunts/01DEMOQ6WY2VH216A77XQYWJVB"),
    ("hunt of lead 3", "/hunts/01DEMOR4C7VTSRS5E93QW1GXYN"),
    ("missing hunt", "/hunts/01DEMOQ6WY2VH216A77XQ0"),
    ("campaign 1", "/campaigns/1"),
    ("campaign 2", "/campaigns/2"),
    ("lead 4", "/leads/4"),
    # A raw address has no short form, and no check ran on it (N-g3-1).
    ("external address", "/entity/203.0.113.10"),
    ("external IPv6 address", "/entity/2001:db8:85a3:1234:5678:8a2e:370:7334"),
    ("address with no host record", "/hosts/198.51.100.5"),
)


@pytest.mark.parametrize("width", [360, _WIDTH, 768])
def test_each_control_of_the_top_bar_is_inside_the_window_on_a_detail_page(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    for title, path in _DETAIL_PAGES:
        page.goto(f"{base}/app{path}", wait_until="networkidle")
        bar = page.get_by_test_id("topbar")
        ask = bar.locator("[data-tour='ask']")
        expect(ask).to_be_visible(timeout=_WAIT_MS)
        # The name of the page lands after the first paint.
        page.wait_for_timeout(500)
        over = bar.evaluate("e => e.scrollWidth - e.clientWidth")
        assert over <= 1, (title, over)
        for control in (ask, bar.locator("[data-tour='bell']")):
            box = control.bounding_box()
            assert box, title
            assert box["x"] + box["width"] <= width, (title, box)


def test_a_wide_bar_names_the_address_and_a_phone_keeps_it_in_the_hover(
    page: Page, demo_mode_stack: dict
) -> None:
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{base}/app/entity/203.0.113.10", wait_until="networkidle")
    # NEGATIVE CONTROL: with room the address stays in the bar.
    expect(page.get_by_test_id("topbar-crumb2")).to_have_text("203.0.113.10", timeout=_WAIT_MS)
    page.set_viewport_size({"width": _WIDTH, "height": 844})
    expect(page.get_by_test_id("topbar-crumb2")).to_have_count(0)
    expect(page.get_by_test_id("topbar-crumb")).to_have_attribute("title", "203.0.113.10")


def test_the_count_sentence_of_hosts_keeps_its_words_whole(
    page: Page, demo_mode_stack: dict
) -> None:
    """Final review F4: at 390 px the sentence "24 machines · 24 addresses" broke
    one character for each line beside the long freshness note of a deployment
    with no sweep schedule, and it took about 900 px of height."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": _WIDTH, "height": 844})
    page.goto(f"{base}/app/hosts", wait_until="networkidle")
    count = page.get_by_test_id("hosts-count")
    expect(count).to_contain_text("machines", timeout=_WAIT_MS)
    box = count.bounding_box()
    line = count.evaluate("e => parseFloat(getComputedStyle(e.parentElement).lineHeight)")
    assert box, "no count sentence"
    assert box["height"] <= line * 2.5, (box, line)
    assert box["width"] >= 120, box


def test_a_wide_bar_keeps_the_clock_and_the_words(page: Page, demo_mode_stack: dict) -> None:
    """NEGATIVE CONTROL: the full form of the bar stays where it has room."""
    base = demo_mode_stack["base_url"]
    for width in (768, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        page.goto(f"{base}/app/investigations", wait_until="networkidle")
        bar = page.get_by_test_id("topbar")
        expect(bar.get_by_test_id("topbar-clock")).to_be_visible(timeout=_WAIT_MS)
        words = bar.locator(".topbar-ask-words")
        expect(words).to_be_visible()
        assert (words.bounding_box() or {}).get("width", 0) > 40, width
        assert bar.evaluate("e => e.scrollWidth - e.clientWidth") <= 1, width


def test_the_sidebar_is_a_drawer_under_640_px(page: Page, demo_mode_stack: dict) -> None:
    """Review M1 and review G3, finding 13: the drawer of the sidebar.

    The rail of 64 px left the page 326 px at 390 px, and a stored Expand
    brought back the sidebar of 212 px. The drawer is closed at the start and
    takes no room. The stored choice does not apply under 640 px.
    """
    base = demo_mode_stack["base_url"]
    page.add_init_script("localStorage.setItem('soc-ai:navCollapsed', '0')")
    page.set_viewport_size({"width": _WIDTH, "height": 844})
    page.goto(f"{base}/app/needs-you", wait_until="networkidle")
    menu = page.get_by_test_id("topbar-menu")
    expect(menu).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("sidebar")).to_have_count(0)
    main = page.locator("main").bounding_box()
    assert main and main["x"] <= 1 and main["width"] >= _WIDTH - 1, main
    menu.click()
    drawer = page.get_by_role("dialog", name="Menu")
    expect(drawer).to_be_visible(timeout=_WAIT_MS)
    box = drawer.bounding_box()
    assert box and box["x"] == 0 and box["width"] == 212, box
    page.keyboard.press("Escape")
    expect(page.get_by_test_id("sidebar")).to_have_count(0)
    expect(menu).to_be_focused()
    # A press on a link of the drawer opens the page and closes the drawer.
    menu.click()
    drawer.get_by_role("link", name="Alerts").first.click()
    expect(page.locator("main h1").first).to_have_text("Alerts", timeout=_WAIT_MS)
    expect(page.get_by_test_id("sidebar")).to_have_count(0)
    # A press outside the drawer closes it.
    menu.click()
    page.mouse.click(_WIDTH - 20, 400)
    expect(page.get_by_test_id("sidebar")).to_have_count(0)
    # The Ask panel still opens from the top bar.
    page.get_by_test_id("topbar").locator("[data-tour='ask']").click()
    expect(page.locator("[data-ask-panel]")).to_be_visible(timeout=_WAIT_MS)


@pytest.mark.parametrize(("width", "mode", "size"), [(768, "rail", 64), (1100, "wide", 212)])
def test_the_sidebar_starts_as_the_rail_under_900_px(
    page: Page, demo_mode_stack: dict, width: int, mode: str, size: int
) -> None:
    """Between 640 and 900 px the sidebar starts as the rail of 64 px."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/alerts", wait_until="networkidle")
    sidebar = page.get_by_test_id("sidebar")
    expect(sidebar).to_have_attribute("data-mode", mode, timeout=_WAIT_MS)
    page.wait_for_timeout(300)
    box = sidebar.bounding_box()
    assert box and round(box["width"]) == size, box
    expect(page.get_by_test_id("topbar-menu")).to_have_count(0)


@pytest.mark.parametrize("width", [390, 500, 640])
def test_the_demo_banner_grows_with_its_text(page: Page, demo_mode_stack: dict, width: int) -> None:
    """Review G3: the banner was 36 px high, and a second line was cut."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{base}/app/needs-you", wait_until="networkidle")
    banner = page.get_by_test_id("demo-banner")
    expect(banner).to_be_visible(timeout=_WAIT_MS)
    assert banner.evaluate("e => e.scrollHeight - e.clientHeight") <= 0
    # The shell starts under the banner and ends at the bottom of the window.
    banner_box = banner.bounding_box()
    bar_box = page.get_by_test_id("topbar").bounding_box()
    assert banner_box and bar_box, width
    assert abs(bar_box["y"] - (banner_box["y"] + banner_box["height"])) <= 1, (banner_box, bar_box)
    assert page.evaluate("document.documentElement.scrollHeight - window.innerHeight") <= 1


def test_the_campaign_timeline_and_stage_ladder_fit_a_phone(
    page: Page, demo_mode_stack: dict
) -> None:
    """Final review F11. At 390 px the timeline cut "Expires, later at 2026-12-"
    at the right edge and clipped the right markers. The five columns of the
    stage ladder broke "Reconna issance" inside the word. The timeline now
    scrolls sideways, and the ladder stacks in one column."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": _WIDTH, "height": 844})
    for campaign in (1, 2):
        page.goto(f"{base}/app/campaigns/{campaign}", wait_until="networkidle")
        chart = page.get_by_test_id("campaign-timeline")
        expect(chart).to_be_visible(timeout=_WAIT_MS)
        cut = chart.evaluate(
            """e => { const svg = e.querySelector('svg'); const box = svg.getBoundingClientRect();
                 return [...svg.querySelectorAll('text, circle, rect')]
                   .filter(t => t.getBoundingClientRect().right > box.right + 1)
                   .map(t => t.textContent || t.tagName); }"""
        )
        assert cut == [], (campaign, cut)
        steps = page.get_by_test_id("stage-ladder").locator(":scope > li")
        lefts = {round((steps.nth(i).bounding_box() or {}).get("x", -1)) for i in range(5)}
        assert len(lefts) == 1, (campaign, lefts)
    # NEGATIVE CONTROL: a desktop keeps the five steps in one row.
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{base}/app/campaigns/1", wait_until="networkidle")
    steps = page.get_by_test_id("stage-ladder").locator(":scope > li")
    expect(steps.first).to_be_visible(timeout=_WAIT_MS)
    lefts = {round((steps.nth(i).bounding_box() or {}).get("x", -1)) for i in range(5)}
    assert len(lefts) == 5, lefts


_CUSTOM = "range=custom&from=2026-12-01T00:00:00Z&to=2026-12-10T00:00:00Z"


@pytest.mark.parametrize(
    "path",
    [
        "/needs-you",
        "/hosts",
        "/campaigns",
        "/hunts",
        "/investigations",
        "/alerts",
        "/notifications",
        "/operate",
    ],
)
@pytest.mark.parametrize("query", ["", _CUSTOM])
def test_the_time_filter_stays_inside_a_phone(
    page: Page, demo_mode_stack: dict, path: str, query: str
) -> None:
    """A custom window ran up to 224 px past the right edge of a phone, because the
    label of each segment keeps one line. The presets of Needs you, Hunts and
    Investigations ended past the edge too."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": _WIDTH, "height": 844})
    page.goto(f"{base}/app{path}?{query}", wait_until="networkidle")
    group = page.get_by_test_id("time-segments").first
    expect(group).to_be_visible(timeout=_WAIT_MS)
    box = group.bounding_box()
    assert box and box["x"] >= 0 and box["x"] + box["width"] <= _WIDTH, box
    # Each text stays inside its segment, and no two segments overlap.
    past = group.evaluate(
        """g => [...g.querySelectorAll('button')].map(b => {
             const r = document.createRange(); r.selectNodeContents(b);
             const [text, box] = [r.getBoundingClientRect(), b.getBoundingClientRect()];
             return Math.max(text.right - box.right, text.bottom - box.bottom); })"""
    )
    assert max(past) <= 1, past
    if query:
        expect(group).to_contain_text("Dec 1 00:00 UTC")


@pytest.mark.parametrize(
    "path",
    [
        "/needs-you",
        "/alerts",
        "/investigations",
        "/hunts",
        "/campaigns",
        "/hosts",
        "/runbooks",
        "/notifications",
        "/operate",
    ],
)
def test_a_list_page_is_no_wider_than_a_phone(page: Page, demo_mode_stack: dict, path: str) -> None:
    """The search field of Hosts, the view controls of Alerts and the actions of
    Runbooks ran past the right edge, and the whole page scrolled sideways."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": _WIDTH, "height": 844})
    page.goto(f"{base}/app{path}", wait_until="networkidle")
    expect(page.locator("main h1").first).to_be_visible(timeout=_WAIT_MS)
    assert page.locator("main").evaluate("e => e.scrollWidth - e.clientWidth") <= 1, path


@pytest.mark.parametrize("width", [640, 820, 1024, 1100, 1280])
def test_the_stage_ladder_keeps_its_words_and_times_in_each_step(
    page: Page, demo_mode_stack: dict, width: int
) -> None:
    """Five columns started at 640 px. "Reconnaissance" broke inside the word, and a
    time ran up to 72 px over the text of the next step."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{base}/app/campaigns/2", wait_until="networkidle")
    ladder = page.get_by_test_id("stage-ladder")
    expect(ladder).to_be_visible(timeout=_WAIT_MS)
    past = ladder.evaluate(
        """l => [...l.querySelectorAll('[data-testid=ladder-time]')].map(t => {
             const r = document.createRange(); r.selectNodeContents(t);
             const li = t.closest('li').getBoundingClientRect();
             return r.getBoundingClientRect().right - li.right; })"""
    )
    assert past and max(past) <= 1, past
    lines = ladder.locator("li").first.evaluate(
        """li => { const r = document.createRange();
             const e = [...li.querySelectorAll('div')]
               .find(d => d.textContent === 'Reconnaissance');
             r.selectNodeContents(e); return r.getClientRects().length; }"""
    )
    assert lines == 1, lines


def test_the_campaign_timeline_keeps_the_lane_names_and_names_its_scroll(
    page: Page, demo_mode_stack: dict
) -> None:
    """Before a scroll nothing said that the chart goes on. After it the names of the
    lanes left the view, so a mark had no name."""
    base = demo_mode_stack["base_url"]
    page.set_viewport_size({"width": _WIDTH, "height": 844})
    page.goto(f"{base}/app/campaigns/1", wait_until="networkidle")
    box = page.get_by_test_id("campaign-timeline-scroll")
    expect(box).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_test_id("timeline-scroll-cue")).to_be_visible()
    expect(page.get_by_test_id("timeline-scroll-fade")).to_have_count(1)
    names = page.get_by_test_id("timeline-names")
    before = names.bounding_box()
    box.evaluate("e => { e.scrollLeft = e.scrollWidth; }")
    expect(page.get_by_test_id("timeline-scroll-fade")).to_have_count(0)
    after = names.bounding_box()
    assert before and after and abs(before["x"] - after["x"]) <= 1, (before, after)
    # NEGATIVE CONTROL: a chart that fits has no cue and no scroll.
    page.set_viewport_size({"width": 1440, "height": 900})
    expect(page.get_by_test_id("timeline-scroll-cue")).to_have_count(0)
    # The sidebar slides in after the change of the width, so the box narrows for a moment.
    page.wait_for_function(
        "e => e.scrollWidth - e.clientWidth <= 1", arg=box.element_handle(), timeout=_WAIT_MS
    )
