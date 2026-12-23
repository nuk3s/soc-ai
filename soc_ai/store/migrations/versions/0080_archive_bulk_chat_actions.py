"""archive, bulk presses and chat actions: the state of the bulk verbs

Four new columns on ``investigations``, ``hunts``, ``leads`` and
``campaigns``, one partial index on each, one new column on each of the two
chat tables, and three new tables. No existing value changes.

The archive takes a record out of Needs you and out of the default lists. It
changes no verdict, no resolution and no decision.

* ``archived_at`` is the time of the archive, naive UTC. NULL means that the
  record is not archived.
* ``archived_by`` names the operator, and ``archive_reason`` holds the reason
  that the operator picked.
* ``archive_press_id`` names the bulk press that archived the record. The
  undo of a press restores the records of that press only, so it cannot
  restore a record that a later press archived.
* ``ix_<table>_archived`` is a partial index on ``archived_at IS NOT NULL``.
  It serves the Archived view of each list. The default read
  ``archived_at IS NULL`` matches almost every row and needs no index.

``chat_messages.author`` and ``general_chat_messages.author`` name the
operator who wrote a user message. Several operators can write in one
thread, and a proposal of a chat action is personal.

``action_proposals`` holds the frozen scope of a bulk press from the console
and the proposals of the chat. ``token_hash`` holds the sha256 of a one-time
token. The press claims the row with one compare-and-set UPDATE from
``open`` to ``claimed``. ``bulk_presses`` holds one row for each press.
``notification_states`` holds the notifications that one operator dismissed.

The new columns are nullable with no default, so the upgrade is a change of
the schema only on SQLite and on PostgreSQL. No fill runs. The downgrade
drops the indexes, the columns and the tables.

Revision ID: 0080
Revises: 0079
Create Date: 2026-12-15
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0080"
down_revision = "0079"
branch_labels = None
depends_on = None

# The tables that take the archive state.
ARCHIVE_TABLES = ("investigations", "hunts", "leads", "campaigns")
# The two chat tables that take the author of a message.
CHAT_TABLES = ("chat_messages", "general_chat_messages")

_ARCHIVED = "archived_at IS NOT NULL"


def _archive_index(table: str) -> str:
    return f"ix_{table}_archived"


def upgrade() -> None:
    for table in ARCHIVE_TABLES:
        op.add_column(table, sa.Column("archived_at", sa.DateTime(), nullable=True))
        op.add_column(table, sa.Column("archived_by", sa.String(length=64), nullable=True))
        op.add_column(table, sa.Column("archive_reason", sa.String(length=255), nullable=True))
        op.add_column(table, sa.Column("archive_press_id", sa.Integer(), nullable=True))
        op.create_index(
            _archive_index(table),
            table,
            ["archived_at"],
            sqlite_where=sa.text(_ARCHIVED),
            postgresql_where=sa.text(_ARCHIVED),
        )
    for table in CHAT_TABLES:
        op.add_column(table, sa.Column("author", sa.String(length=64), nullable=True))

    op.create_table(
        "action_proposals",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=8), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("state", sa.String(length=12), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=True),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("targets", sa.JSON(), nullable=False),
        sa.Column("target_count", sa.Integer(), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("sample", sa.JSON(), nullable=False),
        sa.Column("plans", sa.JSON(), nullable=False),
        sa.Column("surface", sa.String(length=16), nullable=True),
        sa.Column("thread_ref", sa.String(length=64), nullable=True),
        sa.Column("message_id", sa.Integer(), nullable=True),
        sa.Column("request_text", sa.Text(), nullable=True),
        sa.Column("claimed_by", sa.String(length=64), nullable=True),
        sa.Column("claimed_at", sa.DateTime(), nullable=True),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("press_id", sa.Integer(), nullable=True),
    )
    op.create_index(
        "ix_action_proposals_token_hash", "action_proposals", ["token_hash"], unique=True
    )
    op.create_index("ix_action_proposals_thread", "action_proposals", ["surface", "thread_ref"])
    op.create_index("ix_action_proposals_owner", "action_proposals", ["created_by", "state"])

    op.create_table(
        "bulk_presses",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("proposal_id", sa.Integer(), nullable=True),
        sa.Column("verb", sa.String(length=16), nullable=False),
        sa.Column("by", sa.String(length=64), nullable=False),
        sa.Column("at", sa.DateTime(), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        sa.Column("options", sa.JSON(), nullable=False),
        sa.Column("state", sa.String(length=12), nullable=False),
        sa.Column("results", sa.JSON(), nullable=True),
        sa.Column("undone_at", sa.DateTime(), nullable=True),
        sa.Column("undone_by", sa.String(length=64), nullable=True),
        sa.Column("undo_of", sa.Integer(), nullable=True),
    )
    op.create_index("ix_bulk_presses_at", "bulk_presses", ["at"])

    op.create_table(
        "notification_states",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("notification_id", sa.String(length=128), nullable=False),
        sa.Column("dismissed_at", sa.DateTime(), nullable=False),
        sa.Column("press_id", sa.Integer(), nullable=True),
        sa.UniqueConstraint("username", "notification_id", name="uq_notification_states_user"),
    )


def downgrade() -> None:
    op.drop_table("notification_states")
    op.drop_index("ix_bulk_presses_at", table_name="bulk_presses")
    op.drop_table("bulk_presses")
    op.drop_index("ix_action_proposals_owner", table_name="action_proposals")
    op.drop_index("ix_action_proposals_thread", table_name="action_proposals")
    op.drop_index("ix_action_proposals_token_hash", table_name="action_proposals")
    op.drop_table("action_proposals")
    for table in CHAT_TABLES:
        op.drop_column(table, "author")
    for table in ARCHIVE_TABLES:
        op.drop_index(_archive_index(table), table_name=table)
        op.drop_column(table, "archive_press_id")
        op.drop_column(table, "archive_reason")
        op.drop_column(table, "archived_by")
        op.drop_column(table, "archived_at")
