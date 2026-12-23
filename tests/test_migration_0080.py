"""Migration 0080: the archive state, the chat author and the tables of the bulk verbs.

C5 of the plan: the migration both ways with rows, on SQLite and on
PostgreSQL (the module is in ``POSTGRES_MODULES``).

- The upgrade adds four nullable columns and one partial index to each of
  ``investigations``, ``hunts``, ``leads`` and ``campaigns``, and the column
  ``author`` to the two chat tables. Each existing row keeps its values, and
  each new column reads NULL.
- It creates ``action_proposals``, ``bulk_presses`` and
  ``notification_states``. The unique token hash and the unique pair of an
  operator and a notification refuse a second row.
- The downgrade drops them with rows in place, and no other row changes. A
  second upgrade works.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest
from alembic import command
from soc_ai.config import Settings
from soc_ai.store.db import _migration_config, make_engine
from sqlalchemy import Connection, inspect, text
from sqlalchemy.exc import IntegrityError

ARCHIVE_TABLES = ("investigations", "hunts", "leads", "campaigns")
ARCHIVE_COLUMNS = {"archived_at", "archived_by", "archive_reason", "archive_press_id"}
NEW_TABLES = {"action_proposals", "bulk_presses", "notification_states"}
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
    """One row of each touched table, in the schema of 0079."""
    connection.execute(
        text(
            "INSERT INTO investigations (id, alert_es_id, kind, is_synth_eval, status, "
            "started_by, rule_name) VALUES ('inv-1', 'alert-1', 'suricata', false, "
            "'complete', 'seed', 'ET RULE')"
        )
    )
    connection.execute(
        text(
            "INSERT INTO hunts (id, objective, kind, status, is_synth_eval, started_by, starter, "
            "findings_total, findings_investigated) VALUES ('hunt-1', 'hunt the thing', 'chat', "
            "'complete', false, 'seed', 'analyst', 0, 0)"
        )
    )
    connection.execute(
        text(
            "INSERT INTO leads (id, status, weight_at_formation, scope_count, shadow, "
            "single_signal) VALUES (1, 'open', 1.0, 1, false, false)"
        )
    )
    connection.execute(
        text(
            "INSERT INTO campaigns (id, status, seed_run_id, title, bottom_line, first_event, "
            "last_event, member_count, detail, built_at) VALUES (1, 'active', 'inv-1', "
            "'actor-a against web-1', 'a', :at, :at, 1, '{}', :at)"
        ),
        {"at": AT},
    )
    connection.execute(
        text(
            "INSERT INTO chat_messages (id, investigation_id, role, content, status) "
            "VALUES (1, 'inv-1', 'user', 'why', 'done')"
        )
    )
    connection.execute(
        text(
            "INSERT INTO general_chat_messages (id, thread_key, role, content, status) "
            "VALUES (1, 'casey', 'user', 'hello', 'done')"
        )
    )


def _columns(connection: Connection, table: str) -> set[str]:
    return {c["name"] for c in inspect(connection).get_columns(table)}


def _indexes(connection: Connection, table: str) -> set[str]:
    return {str(ix["name"]) for ix in inspect(connection).get_indexes(table)}


def _tables(connection: Connection) -> set[str]:
    return set(inspect(connection).get_table_names())


def _base_rows(connection: Connection) -> dict[str, Any]:
    return {
        "inv": connection.execute(
            text("SELECT id, alert_es_id, status, rule_name FROM investigations")
        ).all(),
        "hunt": connection.execute(text("SELECT id, objective, status FROM hunts")).all(),
        "lead": connection.execute(text("SELECT id, status FROM leads")).all(),
        "campaign": connection.execute(text("SELECT id, title, status FROM campaigns")).all(),
        "chat": connection.execute(text("SELECT id, content FROM chat_messages")).all(),
        "general": connection.execute(text("SELECT id, content FROM general_chat_messages")).all(),
    }


def _fill_new(connection: Connection) -> None:
    """Rows in the new columns and tables, so the downgrade drops them with data."""
    for table in ARCHIVE_TABLES:
        connection.execute(
            text(
                f"UPDATE {table} SET archived_at = :at, archived_by = 'casey', "
                "archive_reason = 'old_no_action', archive_press_id = 1"
            ),
            {"at": AT},
        )
    connection.execute(text("UPDATE chat_messages SET author = 'casey'"))
    connection.execute(text("UPDATE general_chat_messages SET author = 'casey'"))
    connection.execute(
        text(
            "INSERT INTO action_proposals (id, token_hash, source, created_by, created_at, "
            "expires_at, state, params, targets, target_count, digest, sample, plans) VALUES "
            "(1, :h, 'console', 'casey', :at, :at, 'open', '{}', '[]', 0, :d, '[]', '[]')"
        ),
        {"h": "a" * 64, "d": "b" * 64, "at": AT},
    )
    connection.execute(
        text(
            'INSERT INTO bulk_presses (id, proposal_id, verb, "by", "at", options, state) '
            "VALUES (1, 1, 'archive', 'casey', :at, '{}', 'done')"
        ),
        {"at": AT},
    )
    connection.execute(
        text(
            "INSERT INTO notification_states (id, username, notification_id, dismissed_at) "
            "VALUES (1, 'casey', 'inv:inv-1', :at)"
        ),
        {"at": AT},
    )


async def test_0080_adds_the_columns_and_keeps_each_row(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0079")
        await conn.run_sync(_seed)
        before = await conn.run_sync(_base_rows)
        await conn.run_sync(_upgrade_to, "0080")
        after = await conn.run_sync(_base_rows)
        for table in ARCHIVE_TABLES:
            assert await conn.run_sync(_columns, table) >= ARCHIVE_COLUMNS
            assert f"ix_{table}_archived" in await conn.run_sync(_indexes, table)
            nulls = (
                await conn.execute(
                    text(
                        f"SELECT archived_at, archived_by, archive_reason, archive_press_id "
                        f"FROM {table}"
                    )
                )
            ).all()
            assert [tuple(r) for r in nulls] == [(None, None, None, None)]
        for table in ("chat_messages", "general_chat_messages"):
            assert "author" in await conn.run_sync(_columns, table)
        assert await conn.run_sync(_tables) >= NEW_TABLES
        authors = (await conn.execute(text("SELECT author FROM chat_messages"))).all()
        assert [tuple(r) for r in authors] == [(None,)]
    await engine.dispose()
    assert before == after


async def test_0080_unique_rows_refuse_a_second_row(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0079")
        await conn.run_sync(_seed)
        await conn.run_sync(_upgrade_to, "0080")
        await conn.run_sync(_fill_new)
    with pytest.raises(IntegrityError):
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO notification_states (username, notification_id, dismissed_at) "
                    "VALUES ('casey', 'inv:inv-1', :at)"
                ),
                {"at": AT},
            )
    with pytest.raises(IntegrityError):
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO action_proposals (token_hash, source, created_by, created_at, "
                    "expires_at, state, params, targets, target_count, digest, sample, plans) "
                    "VALUES (:h, 'chat', 'b', :at, :at, 'open', '{}', '[]', 0, :d, '[]', '[]')"
                ),
                {"h": "a" * 64, "d": "c" * 64, "at": AT},
            )
    # The control: another operator dismisses the same notification.
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO notification_states (username, notification_id, dismissed_at) "
                "VALUES ('analyst-b', 'inv:inv-1', :at)"
            ),
            {"at": AT},
        )
    await engine.dispose()


async def test_0080_downgrade_with_rows_and_a_second_upgrade(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0079")
        await conn.run_sync(_seed)
        before = await conn.run_sync(_base_rows)
        await conn.run_sync(_upgrade_to, "0080")
        await conn.run_sync(_fill_new)
        await conn.run_sync(_downgrade_to, "0079")
        for table in ARCHIVE_TABLES:
            assert not ARCHIVE_COLUMNS & await conn.run_sync(_columns, table)
            assert f"ix_{table}_archived" not in await conn.run_sync(_indexes, table)
        for table in ("chat_messages", "general_chat_messages"):
            assert "author" not in await conn.run_sync(_columns, table)
        assert not NEW_TABLES & await conn.run_sync(_tables)
        after = await conn.run_sync(_base_rows)
        await conn.run_sync(_upgrade_to, "0080")
        again = await conn.run_sync(_base_rows)
        assert await conn.run_sync(_tables) >= NEW_TABLES
    await engine.dispose()
    assert before == after == again
