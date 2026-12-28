"""Store behaviour that only a live PostgreSQL can show.

Every test here skips unless SOC_AI_TEST_DATABASE_URL names a PostgreSQL
server (see the ``postgres_store`` fixture in tests/conftest.py). The CI job
``store-postgres`` runs them, with the store test modules, as ``-m postgres``.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store import escalations as esc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.ids import add_with_next_id
from soc_ai.store.models import AlertEscalation, BulkPress, Hunt
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from tests.conftest import POSTGRES_TEST_URL

pytestmark = pytest.mark.skipif(
    not POSTGRES_TEST_URL, reason="SOC_AI_TEST_DATABASE_URL names no PostgreSQL server"
)


async def test_the_run_points_the_store_at_postgres(
    settings_kratos: Settings, postgres_store: str | None
) -> None:
    """The guard on the harness: a green PostgreSQL run must have used PostgreSQL."""
    assert postgres_store is not None
    engine = make_engine(settings_kratos)
    try:
        assert engine.dialect.name == "postgresql"
        assert engine.url.database == postgres_store.rsplit("/", 1)[1]
        assert not (settings_kratos.soc_ai_data_dir / "soc-ai.db").exists()
    finally:
        await engine.dispose()


async def test_the_session_runs_in_utc(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    try:
        async with engine.connect() as conn:
            zone = (await conn.execute(text("SHOW timezone"))).scalar_one()
    finally:
        await engine.dispose()
    assert zone == "UTC"


async def test_a_server_default_is_utc_under_another_session_zone(
    settings_kratos: Settings,
) -> None:
    """The DDL default is UTC by itself; it does not lean on the session zone.

    The negative control is the zone: a session in UTC-10 that inserted with a
    plain ``now()`` default stores a stamp ten hours behind the UTC clock.
    """
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("SET LOCAL timezone = 'Pacific/Honolulu'"))
            await conn.execute(
                text(
                    "INSERT INTO hunts (id, objective, kind, status, started_by) "
                    "VALUES ('01HUNTZONE0000000000000000', 'x', 'chat', 'running', 'a')"
                )
            )
        async with make_sessionmaker(engine)() as db:
            created = await db.scalar(
                select(Hunt.created_at).where(Hunt.id == "01HUNTZONE0000000000000000")
            )
    finally:
        await engine.dispose()
    now = datetime.now(UTC).replace(tzinfo=None)
    assert created is not None and created.tzinfo is None
    assert abs(created - now) < timedelta(minutes=5)


async def test_an_aware_value_reaches_asyncpg_as_naive_utc(settings_kratos: Settings) -> None:
    """asyncpg refuses an aware value for a column without a timezone."""
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    aware = datetime(2026, 10, 4, 12, 0, tzinfo=timezone(timedelta(hours=-5)))
    try:
        async with make_sessionmaker(engine)() as db:
            db.add(Hunt(id="01HUNTAWAREPG0000000000000", objective="x", finished_at=aware))
            await db.commit()
            stored = await db.scalar(
                select(Hunt.finished_at).where(Hunt.id == "01HUNTAWAREPG0000000000000")
            )
    finally:
        await engine.dispose()
    assert stored == datetime(2026, 10, 4, 17, 0)


async def test_two_starts_at_once_migrate_the_store_once(settings_kratos: Settings) -> None:
    """The advisory lock serialises the chain: both starts succeed, one runs it."""
    first, second = make_engine(settings_kratos), make_engine(settings_kratos)
    try:
        await asyncio.gather(run_migrations(first), run_migrations(second))
        async with first.connect() as conn:
            rows = (await conn.execute(text("SELECT version_num FROM alembic_version"))).all()
    finally:
        await first.dispose()
        await second.dispose()
    assert len(rows) == 1


async def test_doctor_reads_a_postgres_store_without_showing_the_password(
    settings_kratos: Settings,
) -> None:
    from soc_ai.doctor import check_store

    fresh = await check_store(settings_kratos)
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    await engine.dispose()
    at_head = await check_store(settings_kratos)
    url = settings_kratos.soc_ai_database_url
    assert url is not None
    # The userinfo as it sits in the URL: ":password@". A leak has that shape.
    userinfo = (
        ":" + url.get_secret_value().split("://", 1)[1].split("@", 1)[0].split(":", 1)[1] + "@"
    )
    lines = [f"{r.name} {r.status} {r.detail} {r.hint}" for r in fresh + at_head]
    assert all(userinfo not in line for line in lines)
    assert [(r.name, r.status) for r in fresh] == [("store", "PASS"), ("store fts5", "INFO")]
    assert "is fresh" in fresh[0].detail
    assert [(r.name, r.status) for r in at_head] == [("store", "PASS"), ("store fts5", "INFO")]
    assert "at migration head" in at_head[0].detail
    assert at_head[0].detail.startswith("PostgreSQL ")


async def test_ten_creates_at_once_get_ten_ids(settings_kratos: Settings) -> None:
    """Each INSERT reads the highest id, and all but one of a round lose it.

    With three tries, four creates at one time already lost a press.
    """
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)

    async def create() -> int:
        async with maker() as db:
            row = await add_with_next_id(
                db,
                BulkPress,
                verb="archive",
                by="analyst1",
                at=datetime.now(UTC).replace(tzinfo=None),
                state="running",
                options={},
            )
            await db.commit()
            return int(row.id)

    try:
        for _round in range(5):
            ids = await asyncio.gather(*(create() for _ in range(10)))
            assert len(set(ids)) == 10
    finally:
        await engine.dispose()


# ── two claims of an escalate at one time ───────────────────────────────────
#
# PostgreSQL lets two transactions write at one time, and SQLite does not. So an
# insert of an alert waits here for the end of a claim that is not committed yet.

type _Press = Callable[[AsyncSession, list[str], str], Awaitable[tuple[list[str], list[str]]]]
type _Two = tuple[tuple[list[str], list[str]], tuple[list[str], list[str]]]


@asynccontextmanager
async def _store(settings: Settings) -> AsyncIterator[tuple[AsyncEngine, async_sessionmaker[Any]]]:
    engine = make_engine(settings)
    try:
        await run_migrations(engine)
        yield engine, make_sessionmaker(engine)
    finally:
        await engine.dispose()


async def _until_one_waits_on_a_lock(engine: AsyncEngine) -> None:
    waits = text(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE datname = current_database() AND wait_event_type = 'Lock'"
    )
    async with asyncio.timeout(60), engine.connect() as conn:
        while not (await conn.execute(waits)).scalar_one():
            await conn.rollback()  # the view keeps its rows inside one transaction
            await asyncio.sleep(0.01)


async def _press_inside_a_press(
    engine: AsyncEngine,
    maker: async_sessionmaker[Any],
    press: _Press,
    first_ids: list[str],
    second_ids: list[str],
    *,
    hold_at: str,
    lost: bool = False,
) -> _Two:
    """Hold the first press inside its transaction until the second one waits on its lock.

    ``hold_at`` names the call of the session that holds: ``execute`` after the
    first write, or ``commit`` before it takes effect. ``lost`` rolls the first
    press back in place of that commit.
    """
    held, let_go = asyncio.Event(), asyncio.Event()

    async def first() -> tuple[list[str], list[str]]:
        async with maker() as db:
            real = getattr(db, hold_at)

            async def hold(*args: Any, **kwargs: Any) -> Any:
                if held.is_set():
                    return await real(*args, **kwargs)
                out = await real(*args, **kwargs) if hold_at == "execute" else None
                held.set()
                await let_go.wait()
                if hold_at == "commit":
                    await (db.rollback() if lost else real())
                return out

            setattr(db, hold_at, hold)
            return await press(db, first_ids, "analyst-a")

    async def second() -> tuple[list[str], list[str]]:
        await held.wait()
        async with maker() as db:
            return await press(db, second_ids, "analyst-b")

    async with asyncio.timeout(120), asyncio.TaskGroup() as group:
        one, two = group.create_task(first()), group.create_task(second())
        await _until_one_waits_on_a_lock(engine)
        let_go.set()
    return one.result(), two.result()


async def _claim(db: AsyncSession, ids: list[str], actor: str) -> tuple[list[str], list[str]]:
    return await esc.claim(db, ids, actor=actor)


_THREE = ["a-1", "a-2", "a-3"]


async def test_a_claim_inside_another_claim_takes_none_of_its_alerts(
    settings_kratos: Settings,
) -> None:
    """The second claim waits for the commit of the first one, so one case opens."""
    async with _store(settings_kratos) as (engine, maker):
        one, two = await _press_inside_a_press(
            engine, maker, _claim, _THREE, [*_THREE, "b-1"], hold_at="commit"
        )
    assert one == (_THREE, [])
    assert two == (["b-1"], _THREE)


async def test_a_claim_takes_the_alerts_of_a_claim_that_the_store_did_not_keep(
    settings_kratos: Settings,
) -> None:
    """The first claim rolls back, so no press holds its alerts and none is lost."""
    async with _store(settings_kratos) as (engine, maker):
        _one, two = await _press_inside_a_press(
            engine, maker, _claim, _THREE, _THREE, hold_at="commit", lost=True
        )
        async with maker() as db:
            rows = (await db.scalars(select(AlertEscalation))).all()
    assert two == (_THREE, [])
    assert {(r.alert_id, r.escalated_by) for r in rows} == {(a, "analyst-b") for a in _THREE}


async def test_two_claims_in_opposite_orders_both_get_an_answer(
    settings_kratos: Settings,
) -> None:
    """Each claim held an alert that the other one waited for: a deadlock, and a 500."""
    async with _store(settings_kratos) as (engine, maker):
        one, two = await _press_inside_a_press(
            engine, maker, _claim, _THREE, _THREE[::-1], hold_at="execute"
        )
    assert one == (_THREE, [])
    assert two == ([], _THREE[::-1])


async def test_two_takeovers_in_opposite_orders_both_get_an_answer(
    settings_kratos: Settings,
) -> None:
    now = datetime.now(UTC).replace(tzinfo=None)
    async with _store(settings_kratos) as (engine, maker):
        async with maker() as db:
            await esc.claim(db, _THREE, actor="earlier")
            await esc.end_press(db, _THREE)
            read = await esc.open_claims(db, _THREE, now=now)

        async def retake(
            db: AsyncSession, ids: list[str], actor: str
        ) -> tuple[list[str], list[str]]:
            return await esc.retake_settled(db, {a: read[a] for a in ids}, actor=actor, now=now)

        one, two = await _press_inside_a_press(
            engine, maker, retake, _THREE, _THREE[::-1], hold_at="execute"
        )
    assert one == (_THREE, [])
    assert two == ([], _THREE[::-1])
