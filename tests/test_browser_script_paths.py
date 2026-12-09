"""The browser scripts follow the pages of the console.

The design refresh of 2026-11-22 removed the Dashboard. The sign-in opens
Needs you, and a stored /dashboard link redirects to it. The Auto-Investigate
panel moved to Status, at /app/operate. scripts/dogfood_degraded.mjs still
waited for /app/dashboard after the sign-in, so the harness timed out before
it walked one grid state. With that wait fixed, two of its shots still opened
/app/dashboard and captured the queue in place of the Auto-Investigate panel.

These tests read the scripts. They do not run them.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_SRC = _ROOT / "frontend" / "src"
_DOGFOOD = _ROOT / "scripts" / "dogfood_degraded.mjs"

_SIGN_IN_CLICK = re.compile(r"""button:has-text\(\\?["']Sign in\\?["']\)""")
_JS_WAIT = re.compile(r"waitForURL\(\s*/((?:\\/|[^/\n])+)/")
_PY_WAIT = re.compile(r"""wait_for_url\(\s*re\.compile\(\s*r?["']([^"']+)["']""")


def _sign_in_target() -> str:
    """The page that Login.tsx opens when no deep link waits."""
    login = (_SRC / "screens" / "Login.tsx").read_text(encoding="utf-8")
    targets = set(re.findall(r"takePostLoginRedirect\(\) \?\? '([^']+)'", login))
    assert len(targets) == 1, targets
    return targets.pop()


def _redirected_paths() -> set[str]:
    """The console paths that App.tsx sends to another page."""
    app = (_SRC / "App.tsx").read_text(encoding="utf-8")
    return set(re.findall(r'<Route path="([^"]+)" element=\{<Navigate ', app))


def _browser_scripts() -> list[Path]:
    files = [*_ROOT.joinpath("scripts").rglob("*.mjs"), *_ROOT.joinpath("scripts").rglob("*.py")]
    files += sorted(_ROOT.joinpath("tests", "browser").glob("*.py"))
    return [p for p in sorted(files) if _SIGN_IN_CLICK.search(p.read_text(encoding="utf-8"))]


def _waits_after_sign_in(text: str) -> list[str]:
    """The first URL wait after each sign-in click, as a Python pattern."""
    found: list[str] = []
    for click in _SIGN_IN_CLICK.finditer(text):
        tail = text[click.end() :]
        js, py = _JS_WAIT.search(tail), _PY_WAIT.search(tail)
        nearest = min((m for m in (js, py) if m), key=lambda m: m.start(), default=None)
        if nearest is None:
            continue
        pattern = nearest.group(1)
        found.append(pattern.replace("\\/", "/") if nearest is js else pattern)
    return found


def test_the_console_still_has_the_shape_these_tests_read() -> None:
    assert _sign_in_target() == "/needs-you"
    assert "/dashboard" in _redirected_paths()
    assert _DOGFOOD in _browser_scripts()


def test_each_sign_in_wait_matches_the_page_that_the_sign_in_opens() -> None:
    url = f"http://127.0.0.1:8907/app{_sign_in_target()}"
    misses = {
        p.relative_to(_ROOT).as_posix(): pattern
        for p in _browser_scripts()
        for pattern in _waits_after_sign_in(p.read_text(encoding="utf-8"))
        if not re.search(pattern, url)
    }
    assert misses == {}, f"these waits never see {url}: {misses}"


def test_the_sign_in_check_rejects_the_old_dashboard_wait() -> None:
    """Negative control: the old wait of the harness fails the check above."""
    old = "await page.click('button:has-text(\"Sign in\")');\n"
    old += "await page.waitForURL(/\\/app\\/(dashboard|alerts)/, { timeout: 30_000 });"
    (pattern,) = _waits_after_sign_in(old)
    assert not re.search(pattern, f"http://127.0.0.1:8907/app{_sign_in_target()}")


def test_no_script_opens_a_path_that_the_console_redirects() -> None:
    """A redirected path captures another page under the name of the old one."""
    hits = [
        f"{p.relative_to(_ROOT).as_posix()}: /app{path}"
        for p in sorted(_ROOT.joinpath("scripts").rglob("*"))
        if p.suffix in {".mjs", ".js", ".py", ".sh"}
        for path in _redirected_paths()
        if re.search(rf"/app{re.escape(path)}(?![\w-])", p.read_text(encoding="utf-8"))
    ]
    assert hits == [], hits


def test_the_harness_shoots_the_auto_investigate_panel_after_the_sweep() -> None:
    """The sweep from Alerts puts its degraded mark on the Auto-Investigate
    panel. The panel is on Status, so the shot after the sweep opens Status."""
    text = _DOGFOOD.read_text(encoding="utf-8")
    shots = re.findall(r"name: '([\w-]+)',\s*path: '([^']+)'", text)
    names = [name for name, _ in shots]
    assert ("status-after-run-sweep", "/app/operate") in shots
    # The shot after the sweep comes after the Alerts screen that starts it.
    assert names.index("alerts") < names.index("status-after-run-sweep")


# scripts/ui-walkthrough.mjs. Step 05 pressed the first button of the home page
# with a verdict word and waited for an investigation page. A queue row has no
# such button: the row opens through its link, and its buttons are writes.
# Step 02 probed the home page for words that only the Dashboard showed.

_WALKTHROUGH = _ROOT / "scripts" / "ui-walkthrough.mjs"

# The public mirror leaves the walkthrough script out
# (scripts/public-mirror-exclude.txt). These tests read the script, so they
# failed in a clone of the public repository. The CI of release 1.6.1 found it.
_needs_walkthrough = pytest.mark.skipif(
    not _WALKTHROUGH.exists(),
    reason="scripts/ui-walkthrough.mjs is not in this tree (public clone)",
)


def _steps() -> dict[str, str]:
    """The body of each step of the walkthrough, by its name."""
    text = _WALKTHROUGH.read_text(encoding="utf-8")
    parts = re.split(r"await step\(page, '([\w-]+)'", text)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def _open_investigation_label() -> str:
    source = (_SRC / "lib" / "needsYouItems.ts").read_text(encoding="utf-8")
    block = source.split("NEEDS_YOU_OPEN", 1)[1].split("};", 1)[0]
    (label,) = re.findall(r"investigation: '([^']+)'", block)
    return label


@_needs_walkthrough
def test_the_walkthrough_opens_an_investigation_by_the_link_of_a_queue_row() -> None:
    body = _steps()["05-investigation-detail"]
    assert "/app/needs-you" in body
    assert f"getByRole('link', {{ name: /^{_open_investigation_label()}/ }})" in body


@_needs_walkthrough
def test_the_walkthrough_presses_no_button_on_the_home_page() -> None:
    """Negative control: the script points at a live deploy by default. A
    button of a queue row is a write, so the way in is a link only."""
    body = _steps()["05-investigation-detail"]
    assert "getByRole('button')" not in body
    assert "False positive|True positive" not in body


@_needs_walkthrough
def test_the_walkthrough_probes_auto_investigate_on_status() -> None:
    steps = _steps()
    probes = [name for name, body in steps.items() if "hasAutoInvestigate:" in body]
    assert probes, "no step probes the Auto-Investigate word"
    for name in probes:
        assert "/app/operate" in steps[name], name
    for name, body in steps.items():
        assert "Investigation outcomes" not in body, name
