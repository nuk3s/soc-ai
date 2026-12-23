"""The bulk archive under budget: 2,000 of 20,000 investigations in one press.

Production held 1,207 old false positives when the plan was written, and the
cap of one press is 2,000 records (soc_ai.webui.bulk_writes.STORE_CAP). This
case seeds 20,000 investigations, half of them older than 30 days. It
previews "older than 30 days" through the engine, presses Archive, and
checks the wall time of each step and the result. The preview reads the
whole filter set to state the total, and the press writes 2,000 rows in
chunks of 500.

The handler is the test handler of tests/test_bulk_press.py: the archive of
the investigations through ArchiveMixin, with a filter on the time of the
investigation. The lane of the investigations owns the real handler.
"""

from __future__ import annotations

import asyncio
import time
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store.auth import utcnow
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Investigation
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_writes import STORE_CAP
from soc_ai.webui.inproc import Caller
from sqlalchemy import func, insert, select
from ulid import ULID

from tests.test_bulk_press import InvHandler

pytestmark = pytest.mark.scale

ROWS = 20_000
# The measurement on the development box (2026-12-15): 0.4 s for the preview
# and 0.2 s for the press on SQLite. The budgets carry a wide margin for a
# shared runner, because one wrong query grows past them by a large factor.
PREVIEW_SECONDS = 30.0
PRESS_SECONDS = 60.0


async def _run(settings: Settings) -> dict[str, Any]:
    engine = make_engine(settings)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    now = utcnow()
    rows = [
        {
            "id": str(ULID()),
            "alert_es_id": f"alert-{n}",
            "kind": "suricata",
            "is_synth_eval": False,
            "rule_name": f"ET RULE {n % 97}",
            "verdict": "false_positive",
            "status": "complete",
            "started_by": "scale",
            "created_at": now - timedelta(days=60 if n % 2 else 1),
            "event_at": now - timedelta(days=60 if n % 2 else 1),
        }
        for n in range(ROWS)
    ]
    async with maker() as db:
        for at in range(0, ROWS, 2000):
            await db.execute(insert(Investigation), rows[at : at + 2000])
        await db.commit()

    state = SimpleNamespace(db_sessionmaker=maker, settings=settings, audit=None)
    before = bulk_verbs.registered().get("investigation")
    bulk_verbs.register(InvHandler())  # type: ignore[arg-type]
    try:
        started = time.perf_counter()
        frozen = await bulk_verbs.freeze(
            state,
            scope="investigations",
            flt=bulk_verbs.BulkFilter(older_than_days=30),
            ids=None,
            by="scale",
            source="console",
        )
        preview_s = time.perf_counter() - started
        plan = next(p for p in frozen.plans if p["verb"] == "archive")
        started = time.perf_counter()
        status, press = await bulk_verbs.execute(
            SimpleNamespace(state=state),
            Caller(username="scale", role="admin"),
            token=frozen.token,
            verb="archive",
            expected=plan["applies"],
            reason="old_no_action",
        )
        if status == 202:
            while press["state"] == "running":
                await asyncio.sleep(0.2)
                found = await bulk_verbs.read_press(state, press["press_id"])
                assert found is not None
                press = found
        press_s = time.perf_counter() - started
    finally:
        bulk_verbs.unregister("investigation")
        if before is not None:
            bulk_verbs.register(before)
    async with maker() as db:
        archived = await db.scalar(
            select(func.count(Investigation.id)).where(Investigation.archived_at.is_not(None))
        )
    await engine.dispose()
    return {
        "preview_s": preview_s,
        "press_s": press_s,
        "total": frozen.total,
        "count": frozen.count,
        "press": press,
        "archived": archived,
    }


def test_archive_2000_of_20000_investigations_inside_the_budget(settings_kratos: Settings) -> None:
    out = asyncio.run(_run(settings_kratos))
    print(f"preview {out['preview_s']:.1f} s, press {out['press_s']:.1f} s")
    assert out["total"] == ROWS // 2
    assert out["count"] == STORE_CAP
    assert out["press"]["state"] == "done"
    assert out["press"]["done"] == STORE_CAP
    assert out["archived"] == STORE_CAP
    assert out["preview_s"] <= PREVIEW_SECONDS, f"preview {out['preview_s']:.1f} s"
    assert out["press_s"] <= PRESS_SECONDS, f"press {out['press_s']:.1f} s"
