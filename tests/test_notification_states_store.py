"""The notifications that one operator dismissed (migration 0080, the store half).

A dismissal follows the operator to each browser and hides the row from no
other operator. The undo of a press restores only the dismissals of that
press. Lane D owns the route and the console. These tests hold the store.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest
from soc_ai.config import Settings
from soc_ai.store import notification_states as states
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

Maker = async_sessionmaker[AsyncSession]


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[Maker]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def test_a_dismissal_is_personal_and_one_time(maker: Maker) -> None:
    async with maker() as db:
        assert await states.dismiss(db, "casey", ["n1", "n2", "n2", ""], press_id=1) == ["n1", "n2"]
        assert await states.dismiss(db, "casey", ["n2", "n3"], press_id=2) == ["n3"]
        assert await states.dismissed_ids(db, "casey") == {"n1", "n2", "n3"}
        assert await states.dismissed_ids(db, "casey", ["n1", "x"]) == {"n1"}
        assert await states.dismissed_ids(db, "analyst-b") == set()
        assert await states.dismiss(db, "casey", ["x" * 200], press_id=None) == []


async def test_restore_by_press_and_by_id(maker: Maker) -> None:
    async with maker() as db:
        await states.dismiss(db, "casey", ["n1", "n2"], press_id=1)
        await states.dismiss(db, "casey", ["n3"], press_id=2)
        await states.dismiss(db, "analyst-b", ["n1"], press_id=1)
        assert sorted(await states.restore(db, "casey", press_id=1)) == ["n1", "n2"]
        assert await states.dismissed_ids(db, "casey") == {"n3"}
        # Another operator keeps the dismissal of the same id.
        assert await states.dismissed_ids(db, "analyst-b") == {"n1"}
        assert await states.restore(db, "casey", notification_ids=["n3", "n9"]) == ["n3"]
        with pytest.raises(ValueError):
            await states.restore(db, "casey")


async def test_two_writers_of_one_dismissal_store_one_row(maker: Maker) -> None:
    async def write(press: int) -> list[str]:
        async with maker() as db:
            return await states.dismiss(db, "casey", ["n1", "n2", "n3"], press_id=press)

    first, second = await asyncio.gather(write(1), write(2))
    assert sorted(first + second) == ["n1", "n2", "n3"]
    async with maker() as db:
        assert await states.dismissed_ids(db, "casey") == {"n1", "n2", "n3"}
