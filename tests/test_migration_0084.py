"""Migration 0084: who acknowledged an alert last, and who deleted its investigation (F6).

The upgrade adds the table ``rule_marks`` and keeps each other row. The
downgrade drops the table with rows in place, and a second upgrade works. The
module is in ``POSTGRES_MODULES``, so both dialects run it.
"""

from __future__ import annotations

import pytest
from soc_ai.config import Settings
from soc_ai.store.db import make_engine
from sqlalchemy import Connection, inspect, text
from sqlalchemy.exc import IntegrityError

from tests.test_migration_0082 import _downgrade_to, _upgrade_to

_ROW = (
    "INSERT INTO rule_marks (id, alert_id, action, rule_name, event_at, marked_by, marked_at) "
    "VALUES ({id}, 'alert-1', '{action}', 'R', '2026-12-01 08:00:00', 'admin', "
    "'2026-12-02 08:00:00')"
)


def _tables(connection: Connection) -> set[str]:
    return set(inspect(connection).get_table_names())


async def test_0084_upgrade_downgrade_and_a_second_upgrade(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0083")
        before = await conn.run_sync(_tables)
        await conn.run_sync(_upgrade_to, "0084")
        assert await conn.run_sync(_tables) == before | {"rule_marks"}
        await conn.execute(text(_ROW.format(id=1, action="acknowledged")))
        await conn.execute(text(_ROW.format(id=2, action="investigation_deleted")))
        await conn.run_sync(_downgrade_to, "0083")
        assert await conn.run_sync(_tables) == before
        await conn.run_sync(_upgrade_to, "0084")
        assert (await conn.execute(text("SELECT count(*) FROM rule_marks"))).scalar_one() == 0
    await engine.dispose()


async def test_one_alert_has_one_mark_of_each_action(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0084")
        await conn.execute(text(_ROW.format(id=1, action="acknowledged")))
        with pytest.raises(IntegrityError):
            async with conn.begin_nested():
                await conn.execute(text(_ROW.format(id=2, action="acknowledged")))
    await engine.dispose()
