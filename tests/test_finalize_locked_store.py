"""The end of an investigation reaches the store when the store is locked for a moment.

``finalize`` set the verdict on the row and then read the event time. The read
flushed the verdict update first. When another writer held the store at that
moment, the error counted as a failed read of the event time: the update was
lost, and the investigation stayed in work (integration of wave 1, problem 1).

The lock is a real SQLite write lock of a second connection. The first error of
the store releases it, so no test depends on a duration.
"""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import pytest
import pytest_asyncio
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Investigation
from sqlalchemy import event, text
from sqlalchemy.exc import OperationalError

ALERT_AT = utcnow().replace(microsecond=0) - timedelta(hours=3)


class Store:
    def __init__(self, engine: Any, inv_id: str) -> None:
        self.engine = engine
        self.maker = make_sessionmaker(engine)
        self.inv_id = inv_id
        self.errors = 0
        self.lock: sqlite3.Connection | None = None

    def hold(self, *, until_errors: int) -> None:
        """Hold the write lock until the store gave ``until_errors`` errors."""
        self.lock = sqlite3.connect(self.engine.url.database, isolation_level=None)
        self.lock.execute("BEGIN IMMEDIATE")

        @event.listens_for(self.engine.sync_engine, "handle_error")
        def _count(_context: Any) -> None:
            self.errors += 1
            if self.errors >= until_errors:
                self.release()

    def release(self) -> None:
        if self.lock is not None:
            self.lock.close()
            self.lock = None

    async def finalize(self) -> None:
        async with self.maker() as db:
            await db.execute(text("PRAGMA busy_timeout=20"))
            await inv_svc.finalize(
                db,
                self.inv_id,
                status="complete",
                verdict="true_positive",
                confidence=0.9,
                report={"verdict": "true_positive", "confidence": 0.9},
            )

    async def row(self) -> Investigation:
        async with self.maker() as db:
            row = await db.get(Investigation, self.inv_id)
            assert row is not None
            return row


@pytest_asyncio.fixture
async def store(settings_kratos: Settings) -> AsyncIterator[Store]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    async with make_sessionmaker(engine)() as db:
        inv = await inv_svc.create(db, alert_es_id="ev-1", started_by="analyst1")
        await inv_svc.append_events(
            db,
            inv.id,
            [
                {
                    "kind": "alert_context",
                    "sequence": 1,
                    "payload": {"alert": {"timestamp": f"{ALERT_AT.isoformat()}Z"}},
                }
            ],
        )
    held = Store(engine, inv.id)
    yield held
    held.release()
    await engine.dispose()


async def test_a_lock_for_a_moment_loses_no_verdict(store: Store) -> None:
    store.hold(until_errors=1)
    await store.finalize()
    row = await store.row()
    assert store.errors == 1
    assert (row.status, row.verdict, row.confidence) == ("complete", "true_positive", 0.9)
    assert row.event_at == ALERT_AT


async def test_a_failed_read_of_the_event_time_loses_no_verdict(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fails(db: Any, _ids: Any) -> dict[str, Any]:
        await db.execute(text("SELECT * FROM no_such_table"))
        raise AssertionError("the read must fail")

    before = (await store.row()).event_at
    monkeypatch.setattr(inv_svc, "alert_event_times", fails)
    await store.finalize()
    row = await store.row()
    assert (row.status, row.verdict) == ("complete", "true_positive")
    assert row.event_at == before


async def test_a_store_that_stays_locked_gives_the_error_to_the_caller(store: Store) -> None:
    """NEGATIVE CONTROL: the tries have an end, and the caller learns of the loss."""
    store.hold(until_errors=99)
    with pytest.raises(OperationalError):
        await store.finalize()
    store.release()
    assert (await store.row()).status == "running"
