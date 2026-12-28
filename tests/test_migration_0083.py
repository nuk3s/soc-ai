"""Migration 0083: the audit records that wait for the grid (panel of 1.6.2, F5).

The upgrade adds the table ``audit_outbox``. The downgrade drops it with rows
in place, and a second upgrade works. The module is in ``POSTGRES_MODULES``, so
both dialects run it.
"""

from __future__ import annotations

from soc_ai.config import Settings
from soc_ai.store.db import make_engine
from sqlalchemy import Connection, inspect, text

from tests.test_migration_0082 import _downgrade_to, _upgrade_to


def _tables(connection: Connection) -> set[str]:
    return set(inspect(connection).get_table_names())


async def test_0083_upgrade_downgrade_and_a_second_upgrade(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0082")
        before = await conn.run_sync(_tables)
        await conn.run_sync(_upgrade_to, "0083")
        assert await conn.run_sync(_tables) == before | {"audit_outbox"}
        await conn.execute(
            text(
                "INSERT INTO audit_outbox (id, state, event, first_at, tries) "
                "VALUES (1, 'waiting', '{}', '2026-12-01 08:00:00', '[]')"
            )
        )
        row = (await conn.execute(text("SELECT if_landed FROM audit_outbox"))).scalar_one()
        assert not row
        await conn.run_sync(_downgrade_to, "0082")
        assert await conn.run_sync(_tables) == before
        await conn.run_sync(_upgrade_to, "0083")
        assert (await conn.execute(text("SELECT count(*) FROM audit_outbox"))).scalar_one() == 0
    await engine.dispose()
