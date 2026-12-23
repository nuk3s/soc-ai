"""Needs you: archive every item older than 30 days in one press, then Undo (bulk plan, item 9).

The test stands up the seeded stack of ``conftest.demo_stack`` with more
records: three investigations that need more info and the open false
positives of one rule, each with an event of 40 days or more. It filters
Needs you to "older than 30 days", selects all that match the filter,
presses Archive, and reads the count of the header: it falls. It presses
Undo in the toast, and the count returns to its first value.

The press opens no confirm. The count is the count of the server (the
header states ``matching`` of ``GET /needs-you/items``). Runs only under
``-m browser``.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import pytest
from playwright.sync_api import Page, expect

from tests.browser.conftest import PY, REPO, _healthy, _terminate

pytestmark = pytest.mark.browser

_WAIT_MS = 20000
ES_PORT = int(os.environ.get("SMOKE_BULK_ES_PORT", "19412"))
APP_PORT = int(os.environ.get("SMOKE_BULK_APP_PORT", "8923"))
OLD_RULE = "ET BULKTEST old rule"

# The records of this test, written into the seeded store before the app starts.
_SEED = """
import asyncio, sys
from datetime import timedelta
from sqlalchemy import update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation
from tests.test_rule_decision_selection import seed_fp

async def main(db_path):
    engine = create_async_engine("sqlite+aiosqlite:///" + db_path)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    for n, days in enumerate((40, 55, 70)):
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=f"bulktest-old-{n}", started_by="seed",
                rule_name=f"ET BULKTEST old probe {n}",
            )
            await db.execute(
                update(Investigation).where(Investigation.id == inv.id).values(
                    status="complete", verdict="needs_more_info",
                    event_at=utcnow() - timedelta(days=days), finished_at=utcnow(),
                )
            )
            await db.commit()
    for n, days in enumerate((45, 50)):
        run_id = await seed_fp(maker, f"bulktest-fp-{n}", rule="OLD_RULE_NAME")
        async with maker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == run_id).values(
                    event_at=utcnow() - timedelta(days=days)
                )
            )
            await db.commit()
    await engine.dispose()

asyncio.run(main(sys.argv[1]))
""".replace("OLD_RULE_NAME", OLD_RULE)


@pytest.fixture(scope="module")
def bulk_stack() -> Iterator[dict[str, Any]]:
    """The seeded demo stack of ``conftest.demo_stack`` with the old records of this test."""
    with seeded_stack([_SEED], es_port=ES_PORT, app_port=APP_PORT) as stack:
        yield stack


@contextmanager
def seeded_stack(seeds: list[str], *, es_port: int, app_port: int) -> Iterator[dict[str, Any]]:
    """The seeded demo stack with more records: each seed is a script that takes the store path."""
    with TemporaryDirectory(prefix="soc-ai-bulk-") as workdir:
        work = Path(workdir)
        data = work / "data"
        subprocess.run(
            [PY, str(REPO / "scripts" / "demo" / "seed_demo.py"), "--data-dir", str(data)],
            check=True,
            cwd=str(REPO),
            capture_output=True,
        )
        manifest = json.loads((data.parent / "manifest.json").read_text())
        for seed in seeds:
            subprocess.run(
                [PY, "-c", seed, str(data / "soc-ai.db")],
                check=True,
                cwd=str(REPO),
                capture_output=True,
                env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPO), "HOME": str(work)},
            )
        mock_proc = app_proc = None
        app_log = work / "app.log"
        try:
            mock_proc = subprocess.Popen(
                [PY, str(REPO / "scripts" / "demo" / "mock_es.py"), str(es_port)],
                cwd=str(REPO),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            mock_base = f"http://127.0.0.1:{es_port}"
            env = {
                "PATH": "/usr/bin:/bin",
                "PYTHONPATH": str(REPO),
                "HOME": str(work),
                "SOC_AI_DATA_DIR": str(data),
                "SO_HOST": "https://securityonion.demo.example.com",
                "SO_USERNAME": "soc-ai@demo.example.com",
                "SO_PASSWORD": "demo-password-unused",
                "ES_HOSTS": mock_base,
                "LITELLM_BASE_URL": mock_base,
            }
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
                    cwd=str(work),
                    env=env,
                    stdout=logf,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            base_url = f"http://127.0.0.1:{app_port}"
            # The startup runs the migrations. A loaded machine took 150 s.
            deadline = time.monotonic() + 240.0
            while not _healthy(f"{base_url}/healthz"):
                if app_proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(app_log.read_text(errors="replace"))
                time.sleep(0.5)
            yield {"base_url": base_url, "manifest": manifest}
        finally:
            _terminate(app_proc)
            _terminate(mock_proc)


def _login(page: Page, base: str, manifest: dict[str, Any]) -> None:
    page.goto(f"{base}/app/login", wait_until="networkidle")
    page.fill("#username", manifest["admin_user"])
    page.fill("#password", manifest["admin_password"])
    page.click('button:has-text("Sign in")')
    page.wait_for_url(re.compile(r"/app/(needs-you|alerts)"), timeout=_WAIT_MS)


def _matching(page: Page) -> int:
    """The count of the header under the filter: "N of M items, older than 30 days."."""
    text = page.get_by_test_id("needs-you-total").inner_text()
    found = re.match(r"^([\d,]+) of ([\d,]+) items?, older than 30 days\.$", text)
    assert found, text
    return int(found.group(1).replace(",", ""))


def test_archive_every_old_item_and_undo(page: Page, bulk_stack: dict[str, Any]) -> None:
    base = bulk_stack["base_url"]
    _login(page, base, bulk_stack["manifest"])
    page.goto(f"{base}/app/needs-you?range=older:30d", wait_until="networkidle")
    expect(page.get_by_test_id("needs-you-total")).to_have_text(
        re.compile(r"older than 30 days\.$"), timeout=_WAIT_MS
    )
    before = _matching(page)
    # The three old investigations and the old rule of this test.
    assert before >= 4, before

    # Select each row on screen, then every item that matches the filter.
    for box in page.get_by_test_id("needs-you-select").all():
        if box.is_visible() and box.is_enabled() and not box.is_checked():
            box.check()
    page.get_by_test_id("select-all-matching").click(timeout=_WAIT_MS)
    # The strip states what the press takes. Under a page window the header
    # also counts the alert groups of the window, which have no check box,
    # and the strip then names its scope (integration 2026-12-15).
    strip = page.get_by_test_id("list-toolbar-selection")
    expect(strip).to_contain_text("that match the filter are selected.")
    found = re.search(
        r"All ([\d,]+) items( with a check box)? that match the filter are selected\.",
        strip.inner_text(),
    )
    assert found, strip.inner_text()
    taken = int(found.group(1).replace(",", ""))
    assert 4 <= taken <= before, (taken, before)
    assert (taken < before) == bool(found.group(2)), (taken, before, found.group(0))

    bar = page.get_by_test_id("needs-you-bulk")
    archive = bar.get_by_test_id("bulk-archive")
    expect(archive).to_be_enabled(timeout=_WAIT_MS)
    expect(archive).to_have_text(re.compile(r"^Archive [\d,]+ (item|investigation|rule)s?$"))
    archive.click()

    # No confirm opens. The toast states the result and offers Undo.
    toast = page.get_by_test_id("toast-body").filter(has_text="Archived")
    expect(toast).to_be_visible(timeout=_WAIT_MS)
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(page.get_by_test_id("needs-you-total")).not_to_have_text(
        re.compile(rf"^{before:,} of "), timeout=_WAIT_MS
    )
    after = _matching(page)
    assert after < before, (before, after)

    toast.get_by_role("button", name="Undo").click()
    expect(page.get_by_test_id("toast-body").filter(has_text="Restored")).to_be_visible(
        timeout=_WAIT_MS
    )
    expect(page.get_by_test_id("needs-you-total")).to_have_text(
        re.compile(rf"^{before:,} of "), timeout=_WAIT_MS
    )
