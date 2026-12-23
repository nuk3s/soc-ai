"""Migration 0082: the case of an escalate that got no answer.

Audit 2026-12-22, sem-writes-2. The upgrade adds
``alert_escalations.no_answer_title`` and ``no_answer_case_id``. Each existing
claim keeps its values, and the new columns read NULL. The downgrade drops the
columns with rows in place, and a second upgrade works. The module is in
``POSTGRES_MODULES``, so both dialects run it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from alembic import command
from soc_ai.config import Settings
from soc_ai.store.db import _migration_config, make_engine
from sqlalchemy import Connection, inspect, text

AT = datetime(2026, 12, 1, 8, 0, 0)
_NEW = {"no_answer_title", "no_answer_case_id"}


def _upgrade_to(connection: Connection, revision: str) -> None:
    cfg = _migration_config()
    cfg.attributes["connection"] = connection
    command.upgrade(cfg, revision)


def _downgrade_to(connection: Connection, revision: str) -> None:
    cfg = _migration_config()
    cfg.attributes["connection"] = connection
    command.downgrade(cfg, revision)


def _seed(connection: Connection) -> None:
    """Two claims in the schema of 0081: one with a case id, one open."""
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


async def test_0082_adds_the_columns_and_keeps_each_claim(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0081")
        await conn.run_sync(_seed)
        before = await conn.run_sync(_rows)
        await conn.run_sync(_upgrade_to, "0082")
        after = await conn.run_sync(_rows)
        assert await conn.run_sync(_columns) >= _NEW
        ends = (
            await conn.execute(
                text("SELECT no_answer_title, no_answer_case_id FROM alert_escalations ORDER BY id")
            )
        ).all()
        assert [tuple(r) for r in ends] == [(None, None), (None, None)]
    await engine.dispose()
    assert before == after


async def test_0082_downgrade_with_rows_and_a_second_upgrade(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0081")
        await conn.run_sync(_seed)
        before = await conn.run_sync(_rows)
        await conn.run_sync(_upgrade_to, "0082")
        await conn.execute(text("UPDATE alert_escalations SET no_answer_title = 't' WHERE id = 2"))
        await conn.run_sync(_downgrade_to, "0081")
        assert not _NEW & await conn.run_sync(_columns)
        after = await conn.run_sync(_rows)
        await conn.run_sync(_upgrade_to, "0082")
        again = await conn.run_sync(_rows)
        assert await conn.run_sync(_columns) >= _NEW
    await engine.dispose()
    assert before == after == again
