"""Migration 0085: who set the triage state of an alert group (dogfood of the 1.6.2 panel, AL-16).

The upgrade adds the nullable column ``alert_assignments.state_by``. An earlier
row keeps its values and reads NULL. The downgrade drops the column with rows
in place, and a second upgrade works. The module is in ``POSTGRES_MODULES``, so
both dialects run it.
"""

from __future__ import annotations

from soc_ai.config import Settings
from soc_ai.store.db import make_engine
from sqlalchemy import Connection, inspect, text

from tests.test_migration_0082 import _downgrade_to, _upgrade_to

_KEPT = "SELECT id, rule_name, owner, state, assigned_at FROM alert_assignments ORDER BY id"


def _columns(connection: Connection) -> dict[str, bool]:
    return {
        c["name"]: bool(c["nullable"]) for c in inspect(connection).get_columns("alert_assignments")
    }


def _unique(connection: Connection) -> bool:
    return any(
        ix["unique"] and ix["column_names"] == ["rule_name"]
        for ix in inspect(connection).get_indexes("alert_assignments")
    )


async def test_0085_upgrade_downgrade_and_a_second_upgrade(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0084")
        columns = await conn.run_sync(_columns)
        unique = await conn.run_sync(_unique)
        assert "state_by" not in columns
        await conn.execute(
            text(
                "INSERT INTO alert_assignments (id, rule_name, owner, state, assigned_at) "
                "VALUES (1, 'ET RULE', 'alice', 'in_review', '2026-12-01 08:00:00')"
            )
        )
        before = (await conn.execute(text(_KEPT))).all()

        await conn.run_sync(_upgrade_to, "0085")
        assert await conn.run_sync(_columns) == {**columns, "state_by": True}
        assert (await conn.execute(text(_KEPT))).all() == before
        read = text("SELECT state_by FROM alert_assignments")
        assert (await conn.execute(read)).scalar_one() is None
        await conn.execute(text("UPDATE alert_assignments SET state_by = 'bob'"))

        await conn.run_sync(_downgrade_to, "0084")
        assert await conn.run_sync(_columns) == columns
        assert await conn.run_sync(_unique) == unique
        assert (await conn.execute(text(_KEPT))).all() == before

        await conn.run_sync(_upgrade_to, "0085")
        assert (await conn.execute(read)).scalar_one() is None
    await engine.dispose()
