"""Migration 0077: the actor of the Dismiss of a failed investigation (owner, 2026-11-24).

The Dismiss of a failed investigation and its Undo stored no actor:
``error_dismissed_at`` (migration 0021) held a time only. The column
``error_dismissed_by`` holds the caller of the Dismiss. A repeat Dismiss keeps
the first time and the first actor. The Undo clears both. A row that was
dismissed before the migration keeps its time and has no actor. The module
runs on PostgreSQL too (``tests/conftest.py``, ``POSTGRES_MODULES``).

The data is synthetic: placeholder actors and rule names.
"""

from __future__ import annotations

import pytest
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Investigation
from sqlalchemy import Connection, inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_campaign_store import _downgrade_to, _upgrade_to

pytestmark = pytest.mark.asyncio


def _columns(connection: Connection) -> dict[str, dict[str, object]]:
    return {str(c["name"]): dict(c) for c in inspect(connection).get_columns("investigations")}


async def _failed(maker: async_sessionmaker[AsyncSession], alert_es_id: str) -> str:
    async with maker() as db:
        inv = await inv_svc.create(
            db, alert_es_id=alert_es_id, started_by="t", rule_name="ET Example Failure"
        )
        await inv_svc.finalize(db, inv.id, status="error")
        return inv.id


async def _stamp(maker: async_sessionmaker[AsyncSession], inv_id: str) -> tuple[object, object]:
    async with maker() as db:
        row = await db.get(Investigation, inv_id)
        assert row is not None
        return row.error_dismissed_at, row.error_dismissed_by


async def test_the_head_is_0077_and_the_actor_column_is_a_nullable_short_string(
    settings_kratos: Settings,
) -> None:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    async with engine.connect() as conn:
        columns = await conn.run_sync(_columns)
        head = await conn.execute(text("SELECT version_num FROM alembic_version"))
        assert head.scalar_one() == "0077"
    await engine.dispose()
    by = columns["error_dismissed_by"]
    assert by["nullable"] is True
    # The length of ``started_by``, the other actor column of the model.
    assert getattr(by["type"], "length", None) == 64
    assert getattr(columns["started_by"]["type"], "length", None) == 64
    assert columns["error_dismissed_at"]["nullable"] is True


async def test_a_downgrade_drops_the_actor_and_keeps_the_time(settings_kratos: Settings) -> None:
    """Down to 0076 and up again: a row dismissed before the change has a time and no actor."""
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    old = await _failed(maker, "ev-old")
    kept = await _failed(maker, "ev-kept")
    async with maker() as db:
        assert await inv_svc.dismiss_error(db, old, by="casey") is not None
    at_before, by_before = await _stamp(maker, old)
    assert at_before is not None
    assert by_before == "casey"

    async with engine.begin() as conn:
        await conn.run_sync(_downgrade_to, "0076")
        down = await conn.run_sync(_columns)
        head = await conn.execute(text("SELECT version_num FROM alembic_version"))
        assert head.scalar_one() == "0076"
        await conn.run_sync(_upgrade_to, "head")
        up = await conn.run_sync(_columns)
    assert "error_dismissed_by" not in down
    # NEGATIVE CONTROL: the downgrade drops the actor only.
    assert "error_dismissed_at" in down
    assert "error_dismissed_by" in up

    at_after, by_after = await _stamp(maker, old)
    assert at_after == at_before
    assert by_after is None
    # A row that nobody dismissed holds neither value.
    assert await _stamp(maker, kept) == (None, None)
    await engine.dispose()


async def test_a_repeat_dismiss_keeps_the_first_time_and_the_first_actor(
    settings_kratos: Settings,
) -> None:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    inv_id = await _failed(maker, "ev-repeat")
    async with maker() as db:
        first = await inv_svc.dismiss_error(db, inv_id, by="casey")
        assert first is not None
        assert first.row.error_dismissed_by == "casey"
        assert first.wrote is True
    first_at, _by = await _stamp(maker, inv_id)
    async with maker() as db:
        again = await inv_svc.dismiss_error(db, inv_id, by="token:drew")
        assert again is not None
        assert again.row.error_dismissed_by == "casey"
        # NEGATIVE CONTROL: the repeat states that it wrote nothing.
        assert again.wrote is False
    assert await _stamp(maker, inv_id) == (first_at, "casey")
    await engine.dispose()


async def test_an_undo_clears_both_and_a_new_dismiss_stores_the_new_actor(
    settings_kratos: Settings,
) -> None:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    inv_id = await _failed(maker, "ev-undo")
    other = await _failed(maker, "ev-other")
    async with maker() as db:
        await inv_svc.dismiss_error(db, inv_id, by="casey")
        await inv_svc.dismiss_error(db, other, by="casey")
        undone = await inv_svc.undo_dismiss_error(db, inv_id)
        assert undone is not None
        assert (undone.row.error_dismissed_at, undone.row.error_dismissed_by) == (None, None)
        assert undone.wrote is True
        repeat = await inv_svc.undo_dismiss_error(db, inv_id)
        assert repeat is not None
        assert repeat.wrote is False
        assert await inv_svc.undo_dismiss_error(db, "INV-NONE") is None
        assert await inv_svc.dismiss_error(db, "INV-NONE", by="casey") is None
    assert await _stamp(maker, inv_id) == (None, None)
    # NEGATIVE CONTROL: the Undo acts on one row.
    other_at, other_by = await _stamp(maker, other)
    assert other_at is not None
    assert other_by == "casey"

    async with maker() as db:
        second = await inv_svc.dismiss_error(db, inv_id, by="token:drew")
        assert second is not None
        assert second.wrote is True
    second_at, second_by = await _stamp(maker, inv_id)
    assert second_at is not None
    assert second_by == "token:drew"
    await engine.dispose()


async def test_the_actor_fits_the_column(settings_kratos: Settings) -> None:
    """``token:`` and a token name of 64 characters exceed the column. PostgreSQL refuses that."""
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    inv_id = await _failed(maker, "ev-long")
    long_actor = "token:" + "a" * 64
    async with maker() as db:
        assert await inv_svc.dismiss_error(db, inv_id, by=long_actor) is not None
    _at, by = await _stamp(maker, inv_id)
    assert by == long_actor[:64]
    await engine.dispose()
