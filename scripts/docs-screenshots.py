#!/usr/bin/env python3
"""Capture docs/img/screenshot-*.png from a local, synthetic demo instance.

Boots the same stack ``tests/browser/conftest.py``'s ``demo_stack`` fixture
does — ``seed_demo.py`` (fresh SQLite, TEST-NET-only data) + ``mock_es.py``
(local ES/LLM mock) + the real app under ``uvicorn``, launched with a scrubbed
env and cwd'd OUTSIDE the repo so a developer ``.env`` can never leak in — then
drives the built SPA with sync Playwright and writes each named shot.

Requires ``frontend/dist`` to exist (``cd frontend && npm ci && npm run
build``) so the app has something to serve at ``/app``, and the Playwright
Python package + a chromium browser installed (``uv run playwright install
chromium`` if the cache is empty).

Usage:
    uv run python scripts/docs-screenshots.py
    uv run python scripts/docs-screenshots.py --out docs/img --viewport 1440x900 --scale 2
    uv run python scripts/docs-screenshots.py --only alerts,operate   # iterate on a subset
    uv run python scripts/docs-screenshots.py --headed --keep         # watch it / poke around after

    # The status of the hosted demo: SOC_AI_DEMO on, so the topbar and the
    # Operator entry state a healthy stack (the README shot):
    uv run python scripts/docs-screenshots.py --only investigation --demo-mode

    # Point at a stack you already booted (skips seed+boot — fast iteration):
    uv run python scripts/docs-screenshots.py --base http://127.0.0.1:8921 \\
        --manifest /tmp/soc-ai-docshots-XXXX/manifest.json --only needs-you

NEVER point ``--base`` at anything but a stack this script (or the fixture it
mirrors) itself booted — the whole point of the seed-locally pipeline is that
no real alert, IP, or hostname can ever land in a shipped screenshot.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from playwright.sync_api import Page

REPO = Path(__file__).resolve().parents[1]
# The repo's own interpreter (uv-managed venv) — same fallback conftest.py uses
# so this also works when invoked with a bare `python3` outside `uv run`.
_VENV_PY = REPO / ".venv" / "bin" / "python"
PY = str(_VENV_PY) if _VENV_PY.exists() else sys.executable

# Distinct from the browser-test harness (ES 19402 / app 8913) and the older
# scripts/demo/run_demo_capture.sh (ES 19200 / app 8901), so this script can
# run alongside either without a port collision.
DEFAULT_ES_PORT = 19420
DEFAULT_APP_PORT = 8921

_HEALTH_TIMEOUT_S = 45.0  # bounded startup wait (seed + migrations + uvicorn boot)
_SETTLE_MS = 700  # let count-up / fade-in animations finish before the shot

# ---------------------------------------------------------------------------
# stack boot — mirrors tests/browser/conftest.py's demo_stack fixture exactly
# ---------------------------------------------------------------------------


def _healthy(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:
            return resp.status == 200
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
        return False


def _terminate(proc: subprocess.Popen[bytes] | None) -> None:
    """Best-effort clean shutdown: SIGTERM the whole process group, then wait."""
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
        proc.wait(timeout=5)


def _app_env(work: Path, data: Path, mock_base: str, *, demo_mode: bool) -> dict[str, str]:
    """The scrubbed environment of the app.

    Only the demo settings and a minimal PATH, so a developer .env can NEVER
    leak in. Every host is a 127.0.0.1 mock or a reserved example.com
    placeholder, so nothing here can carry a real IP, hostname, or credential
    into a screenshot.

    By default the app runs as a plain install. Its SO_HOST does not resolve,
    so the Security Onion probe and the doctor checks of a real grid fail, and
    the console states "1 down" and a count of system warnings (cloud review,
    Part 2 item 6). ``demo_mode`` runs the app as the hosted demo runs it
    (render.yaml, docker-compose.demo.yml): SOC_AI_DEMO on, the probes answer
    for the replayed demo, and the login is off because the demo refuses every
    POST. The startup hook of the demo also seeds soc_ai/demo/fixtures.json
    next to the seed_demo.py store, so the counts of the shell grow.
    """
    env = {
        "PATH": "/usr/bin:/bin",
        # The app imports soc_ai from THIS checkout, and so serves this
        # checkout's frontend/dist. Without it a git worktree runs the
        # code and the SPA build that the venv's editable install names.
        "PYTHONPATH": str(REPO),
        "HOME": str(work),
        "SOC_AI_DATA_DIR": str(data),
        "SO_HOST": "https://securityonion.demo.example.com",
        "SO_USERNAME": "soc-ai@demo.example.com",
        "SO_PASSWORD": "demo-password-unused",
        "ES_HOSTS": mock_base,
        "LITELLM_BASE_URL": mock_base,
    }
    if demo_mode:
        env.update(
            {
                "SOC_AI_DEMO": "true",
                "API_AUTH_REQUIRED": "false",
                # The hosted demo points Security Onion at the loopback mock.
                # The egress guard of the demo refuses any other address.
                "SO_HOST": mock_base,
            }
        )
    return env


@contextmanager
def demo_stack(es_port: int, app_port: int, *, demo_mode: bool = False) -> Iterator[dict]:
    """Boot seed_demo.py + mock_es.py + uvicorn; yield ``{base_url, manifest}``.

    Tears both long-lived processes down on exit, even if a shot fails.
    """
    if _healthy(f"http://127.0.0.1:{app_port}/healthz"):
        raise RuntimeError(
            f"something is already serving :{app_port} — kill the stale demo app first "
            "(pkill -f 'uvicorn soc_ai.main') or pass a different --app-port"
        )

    with TemporaryDirectory(prefix="soc-ai-docshots-") as workdir:
        work = Path(workdir)
        data = work / "data"

        print("== seeding demo store ==")
        subprocess.run(
            [PY, str(REPO / "scripts" / "demo" / "seed_demo.py"), "--data-dir", str(data)],
            check=True,
            cwd=str(REPO),
            capture_output=True,
        )
        manifest_path = data.parent / "manifest.json"  # seed writes <data>/../manifest.json
        manifest = json.loads(manifest_path.read_text())

        mock_proc: subprocess.Popen[bytes] | None = None
        app_proc: subprocess.Popen[bytes] | None = None
        app_log = work / "app.log"
        try:
            print(f"== starting mock ES/LLM on :{es_port} ==")
            mock_proc = subprocess.Popen(
                [PY, str(REPO / "scripts" / "demo" / "mock_es.py"), str(es_port)],
                cwd=str(REPO),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )

            print(f"== starting soc-ai on :{app_port} (cwd={work}, no .env reachable) ==")
            mock_base = f"http://127.0.0.1:{es_port}"
            env = _app_env(work, data, mock_base, demo_mode=demo_mode)
            with app_log.open("wb") as logf:
                app_proc = subprocess.Popen(
                    [
                        PY,
                        "-m",
                        "uvicorn",
                        "soc_ai.main:app",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(app_port),
                    ],
                    cwd=str(work),  # OUTSIDE the repo — no .env reachable
                    env=env,
                    stdout=logf,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )

            base_url = f"http://127.0.0.1:{app_port}"
            print("== waiting for the app to report healthy ==")
            deadline = time.monotonic() + _HEALTH_TIMEOUT_S
            while time.monotonic() < deadline:
                if _healthy(f"{base_url}/healthz"):
                    break
                if app_proc.poll() is not None:
                    log = app_log.read_text(errors="replace") if app_log.exists() else ""
                    raise RuntimeError(
                        f"app exited during startup (rc={app_proc.returncode}).\n{log}"
                    )
                time.sleep(0.5)
            else:
                log = app_log.read_text(errors="replace") if app_log.exists() else ""
                raise RuntimeError(f"app did not become healthy in {_HEALTH_TIMEOUT_S}s.\n{log}")

            yield {"base_url": base_url, "manifest": {**manifest, "demo_mode": demo_mode}}
        finally:
            _terminate(app_proc)
            _terminate(mock_proc)


# ---------------------------------------------------------------------------
# shots — each takes (page, base, manifest, out_dir), navigates, waits for a
# known element (never a spinner), settles, and writes the PNG.
# ---------------------------------------------------------------------------


def _login(page: Page, base: str, manifest: dict) -> None:
    page.goto(f"{base}/app/login", wait_until="networkidle")
    page.fill("#username", manifest["admin_user"])
    page.fill("#password", manifest["admin_password"])
    page.click('button:has-text("Sign in")')
    page.wait_for_url(re.compile(r"/app/(needs-you|alerts)"), timeout=20000)


def _settle(page: Page, ms: int = _SETTLE_MS) -> None:
    page.wait_for_timeout(ms)


def shoot_alerts(page: Page, base: str, manifest: dict, out: Path) -> None:
    """/app/alerts — grouped queue, Operate collapsed (the day-1 sidebar look)."""
    page.goto(f"{base}/app/alerts", wait_until="networkidle")
    page.get_by_text("ET MALWARE Win32/Emotet CnC Activity (POST)", exact=False).first.wait_for(
        state="visible", timeout=20000
    )
    # "Open investigation" renders on every row with a verdict. Wait for it
    # directly so the shot never lands before rows finish paint.
    page.get_by_text("Open investigation", exact=True).first.wait_for(
        state="visible", timeout=10000
    )
    _settle(page)
    page.screenshot(path=str(out / "screenshot-alerts.png"))
    print("  captured screenshot-alerts.png")


def shoot_investigation(page: Page, base: str, manifest: dict, out: Path) -> None:
    """/app/investigation/<id> — verdict, actions, timeline."""
    page.goto(f"{base}/app/investigation/{manifest['inv_emotet']}", wait_until="networkidle")
    page.get_by_text(
        re.compile(r"investigation timeline|model reasoning|verdict", re.IGNORECASE)
    ).first.wait_for(state="visible", timeout=15000)
    _settle(page, 1200)  # timeline + graph render
    page.screenshot(path=str(out / "screenshot-investigation.png"))
    print("  captured screenshot-investigation.png")


def shoot_investigations(page: Page, base: str, manifest: dict, out: Path) -> None:
    """/app/investigations — the list, verdicts + confidence."""
    page.goto(f"{base}/app/investigations", wait_until="networkidle")
    page.get_by_text("Emotet", exact=False).first.wait_for(state="visible", timeout=20000)
    _settle(page)
    page.screenshot(path=str(out / "screenshot-investigations.png"))
    print("  captured screenshot-investigations.png")


def shoot_needs_you(page: Page, base: str, manifest: dict, out: Path) -> None:
    """/app/needs-you: the home page, the queue.

    The Dashboard held this place until the design refresh of 2026-11-22. The
    shot waits for the count and for the first item of the list. The fake SO_HOST
    of this stack makes the Security Onion probe fail, so the fault line names
    that failure. That is the true state of the stack, and the shot waits for the
    line and keeps it. With ``--demo-mode`` each probe answers and the page
    shows no such line, so the shot waits for the list only.
    """
    page.goto(f"{base}/app/needs-you", wait_until="networkidle")
    page.get_by_test_id("needs-you-total").wait_for(state="visible", timeout=15000)
    page.get_by_test_id("needs-you-item").first.wait_for(state="visible", timeout=15000)
    if not manifest.get("demo_mode"):
        page.get_by_test_id("needs-you-fault").wait_for(state="visible", timeout=15000)
    page.mouse.move(0, 0)
    _settle(page, 1500)  # the counts of the list
    page.screenshot(path=str(out / "screenshot-needs-you.png"))
    print("  captured screenshot-needs-you.png")


def shoot_hunt(page: Page, base: str, manifest: dict, out: Path) -> None:
    """/app/hunts/<id> — a completed hunt's disposition + visual summary."""
    page.goto(f"{base}/app/hunts/{manifest['hunt']}", wait_until="networkidle")
    # The outcome chip of the brief (OUTCOME_LABELS in frontend/src/lib/labels.ts).
    page.get_by_text(
        re.compile(
            r"^(No threat found|No threat confirmed|Did not confirm a threat|Threats? (found|confirmed)"
            r"|Suspicious|No answer|\d+ confirmed)"
        )
    ).first.wait_for(state="visible", timeout=15000)
    page.get_by_text("Visual summary", exact=False).first.wait_for(state="visible", timeout=10000)
    _settle(page, 1000)
    page.screenshot(path=str(out / "screenshot-hunt.png"))
    print("  captured screenshot-hunt.png")


def shoot_operate(page: Page, base: str, manifest: dict, out: Path) -> None:
    """/app/operate: the Status page, scrolled to its Analytics panel, Operate force-expanded.

    /operate is itself one of the Sidebar "Operate" group's own routes, so the
    group force-expands automatically (Sidebar.tsx's operateForceExpanded) —
    correct behavior, nothing to click.
    """
    page.goto(f"{base}/app/operate", wait_until="networkidle")
    page.get_by_text("Model fitness", exact=True).first.wait_for(state="visible", timeout=15000)
    page.get_by_text("Runbooks", exact=True).first.wait_for(state="visible", timeout=10000)
    # The Status page puts the Analytics panel (#catalog) below the
    # dependency and health cards; the docs caption names that panel, so
    # scroll the page column until the panel sits at the top.
    catalog = page.locator("#catalog")
    catalog.get_by_text("Analytics", exact=True).first.wait_for(state="attached", timeout=10000)
    catalog.get_by_test_id("catalog-rows-line").click()
    catalog.evaluate(
        "el => { el.scrollIntoView({block: 'start'});"
        " document.getElementById('main-content')?.scrollBy(0, -24); }"
    )
    _settle(page)
    page.screenshot(path=str(out / "screenshot-operate.png"))
    print("  captured screenshot-operate.png")


def shoot_config_day1(page: Page, base: str, manifest: dict, out: Path) -> None:
    """/app/config#triage-automation — day-1 rows + the collapsed Advanced fold.

    Triage automation carries five day-1 settings (the four auto-triage
    knobs and auto-ack) plus several non-day1 settings (inheritance,
    scheduled hunts, ...), so a
    fresh session (no localStorage) renders exactly the wave's thesis: the
    day-1 rows up front, everything else behind a collapsed "Advanced (N)"
    fold. Being inside the Operate group, this also force-expands that
    sidebar group — same correct behavior as the /operate shot.
    """
    page.goto(f"{base}/app/config#triage-automation", wait_until="networkidle")
    page.get_by_text("Triage automation", exact=True).first.wait_for(state="visible", timeout=15000)
    page.get_by_text("Continuous auto-investigate", exact=False).first.wait_for(
        state="visible", timeout=10000
    )
    page.get_by_text(re.compile(r"Advanced \(\d+\)")).first.wait_for(state="visible", timeout=10000)
    _settle(page)
    page.screenshot(path=str(out / "screenshot-config-day1.png"))
    print("  captured screenshot-config-day1.png")


def shoot_hosts(page: Page, base: str, manifest: dict[str, Any], out: Path) -> None:
    """/app/hosts: the machine list in attention order, no filter.

    The census cards fold away by default, so "Last swept" is hidden; the
    header line "State of <time>." is the visible sign of a loaded sweep.
    """
    page.goto(f"{base}/app/hosts", wait_until="networkidle")
    page.get_by_text(re.compile(r"State of .+UTC")).first.wait_for(state="visible", timeout=15000)
    rows = page.locator("tbody tr")
    rows.filter(has_text="web-proxy-01").first.wait_for(state="visible", timeout=15000)
    rows.filter(has_text="dc-01").first.wait_for(state="visible", timeout=10000)
    _settle(page)
    page.screenshot(path=str(out / "screenshot-hosts.png"))
    print("  captured screenshot-hosts.png")


def shoot_host(page: Page, base: str, manifest: dict[str, Any], out: Path) -> None:
    """/app/hosts/<key>: the proxy machine, the top of its page (banner, Peers, Volume, Users).

    The waits on Addresses and the containers line make sure the whole page
    has loaded; those parts sit below the fold of the shot.
    """
    key = urllib.parse.quote(manifest["host_proxy"], safe="")
    page.goto(f"{base}/app/hosts/{key}", wait_until="networkidle")
    addresses = page.get_by_test_id("host-addresses")
    addresses.wait_for(state="visible", timeout=15000)
    # The address the DNS name joined: the last row, so every row has painted.
    addresses.get_by_test_id("address-row-198.51.100.8").wait_for(state="visible", timeout=10000)
    page.get_by_test_id("host-containers").get_by_text(
        "3 containers on this machine", exact=False
    ).wait_for(state="visible", timeout=10000)
    _settle(page, 1200)  # hero + KPI strip + briefing
    page.screenshot(path=str(out / "screenshot-host.png"))
    print("  captured screenshot-host.png")


SHOTS: dict[str, Callable[[Page, str, dict, Path], None]] = {
    "alerts": shoot_alerts,
    "investigation": shoot_investigation,
    "investigations": shoot_investigations,
    "needs-you": shoot_needs_you,
    "hunt": shoot_hunt,
    "operate": shoot_operate,
    "config-day1": shoot_config_day1,
    "hosts": shoot_hosts,
    "host": shoot_host,
}


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------


def _parse_viewport(spec: str) -> tuple[int, int]:
    m = re.fullmatch(r"(\d+)x(\d+)", spec)
    if not m:
        raise SystemExit(f"--viewport must look like 1440x900, got {spec!r}")
    return int(m.group(1)), int(m.group(2))


def _run_shots(
    base: str,
    manifest: dict,
    names: list[str],
    out_dir: Path,
    width: int,
    height: int,
    scale: float,
    headed: bool,
) -> int:
    from playwright.sync_api import sync_playwright

    failures: list[str] = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=not headed)
        try:
            ctx = browser.new_context(
                viewport={"width": width, "height": height},
                device_scale_factor=scale,
            )
            page = ctx.new_page()
            page.emulate_media(reduced_motion="reduce")
            page.on(
                "pageerror", lambda exc: print(f"  PAGE ERROR: {str(exc)[:200]}", file=sys.stderr)
            )

            if manifest.get("demo_mode"):
                # The demo refuses the POST of a login, and its auth is off.
                page.goto(f"{base}/app/", wait_until="networkidle")
                print("demo mode: no login")
            else:
                _login(page, base, manifest)
                print(f"logged in as {manifest['admin_user']}")

            for name in names:
                try:
                    # Park the pointer in the sidebar's empty corner. The last
                    # click (Sign in, a Dismiss) leaves it over a row or a
                    # button, and the shot then paints that hover state.
                    page.mouse.move(0, 0)
                    SHOTS[name](page, base, manifest, out_dir)
                except Exception as exc:  # report and keep shooting the rest
                    failures.append(name)
                    print(f"  FAILED {name}: {exc}", file=sys.stderr)
        finally:
            browser.close()

    if failures:
        print(f"\n{len(failures)} shot(s) failed: {', '.join(failures)}", file=sys.stderr)
        return 1
    print(f"\ndone — {len(names)} shot(s) written to {out_dir}")
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--out", default=str(REPO / "docs" / "img"), help="output directory")
    ap.add_argument("--viewport", default="1440x900", help="WIDTHxHEIGHT CSS viewport")
    ap.add_argument(
        "--scale", type=float, default=2, help="device scale factor (2 -> 2880x1800 PNGs)"
    )
    ap.add_argument("--only", default=None, help=f"comma-separated subset of: {', '.join(SHOTS)}")
    ap.add_argument("--headed", action="store_true", help="show the browser window")
    ap.add_argument(
        "--keep",
        action="store_true",
        help="leave the booted demo stack running after the shots (Ctrl-C to stop)",
    )
    ap.add_argument(
        "--base", default=None, help="use an already-running instance instead of booting one"
    )
    ap.add_argument("--manifest", default=None, help="manifest.json path (required with --base)")
    ap.add_argument(
        "--demo-mode",
        action="store_true",
        help="run the app with SOC_AI_DEMO on, as the hosted demo runs it (a healthy status)",
    )
    ap.add_argument("--es-port", type=int, default=DEFAULT_ES_PORT)
    ap.add_argument("--app-port", type=int, default=DEFAULT_APP_PORT)
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    width, height = _parse_viewport(args.viewport)
    names = args.only.split(",") if args.only else list(SHOTS)
    unknown = [n for n in names if n not in SHOTS]
    if unknown:
        print(f"unknown shot name(s): {unknown} — choices: {list(SHOTS)}", file=sys.stderr)
        return 2

    if args.base:
        if not args.manifest:
            print("--base requires --manifest <path to manifest.json>", file=sys.stderr)
            return 2
        manifest = json.loads(Path(args.manifest).read_text())
        return _run_shots(
            args.base, manifest, names, out_dir, width, height, args.scale, args.headed
        )

    with demo_stack(args.es_port, args.app_port, demo_mode=args.demo_mode) as stack:
        rc = _run_shots(
            stack["base_url"],
            stack["manifest"],
            names,
            out_dir,
            width,
            height,
            args.scale,
            args.headed,
        )
        if args.keep:
            print(f"--keep set: stack still running at {stack['base_url']} — Ctrl-C to stop")
            try:
                while True:
                    time.sleep(3600)
            except KeyboardInterrupt:
                print("\nstopping.")
        return rc


if __name__ == "__main__":
    sys.exit(main())
