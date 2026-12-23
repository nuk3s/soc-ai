"""Migration 0081: the end of the press of an escalation claim.

Cloud review 3, Q6. The upgrade adds ``alert_escalations.press_ended_at``.
Each existing claim keeps its values, and the new column reads NULL. The
downgrade drops the column with rows in place, and a second upgrade works.
The module is in ``POSTGRES_MODULES``, so both dialects run it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from alembic import command
from soc_ai.config import Settings
from soc_ai.store.db import _migration_config, make_engine
from sqlalchemy import Connection, inspect, text

AT = datetime(2026, 12, 1, 8, 0, 0)


def _upgrade_to(connection: Connection, revision: str) -> None:
    cfg = _migration_config()
    cfg.attributes["connection"] = connection
    command.upgrade(cfg, revision)


def _downgrade_to(connection: Connection, revision: str) -> None:
    cfg = _migration_config()
    cfg.attributes["connection"] = connection
    command.downgrade(cfg, revision)


def _seed(connection: Connection) -> None:
    """Two claims in the schema of 0080: one with a case id, one open."""
    connection.execute(
        text(
            "INSERT INTO alert_escalations (id, alert_id, case_id, escalated_by, created_at) "
            "VALUES (1, 'alert-0001', 'case-1', 'casey', :at), "
            "(2, 'alert-0002', NULL, 'casey', :at)"
        ),
        {"at": AT},
    )


def _rows(connection: Connection) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in connection.execute(
            text(
                "SELECT id, alert_id, case_id, escalated_by, created_at "
                "FROM alert_escalations ORDER BY id"
            )
        )
    ]


def _columns(connection: Connection) -> set[str]:
    return {c["name"] for c in inspect(connection).get_columns("alert_escalations")}


async def test_0081_adds_the_column_and_keeps_each_claim(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0080")
        await conn.run_sync(_seed)
        before = await conn.run_sync(_rows)
        await conn.run_sync(_upgrade_to, "0081")
        after = await conn.run_sync(_rows)
        assert "press_ended_at" in await conn.run_sync(_columns)
        ends = (
            await conn.execute(text("SELECT press_ended_at FROM alert_escalations ORDER BY id"))
        ).all()
        assert [tuple(r) for r in ends] == [(None,), (None,)]
    await engine.dispose()
    assert before == after


async def test_0081_downgrade_with_rows_and_a_second_upgrade(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0080")
        await conn.run_sync(_seed)
        before = await conn.run_sync(_rows)
        await conn.run_sync(_upgrade_to, "0081")
        await conn.execute(
            text("UPDATE alert_escalations SET press_ended_at = :at WHERE id = 2"), {"at": AT}
        )
        await conn.run_sync(_downgrade_to, "0080")
        assert "press_ended_at" not in await conn.run_sync(_columns)
        after = await conn.run_sync(_rows)
        await conn.run_sync(_upgrade_to, "0081")
        again = await conn.run_sync(_rows)
        assert "press_ended_at" in await conn.run_sync(_columns)
    await engine.dispose()
    assert before == after == again
