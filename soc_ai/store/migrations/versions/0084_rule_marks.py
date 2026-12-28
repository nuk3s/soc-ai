"""rule marks: who acknowledged an alert last, and who deleted its investigation

One CREATE TABLE, ``rule_marks``, with one index and one unique pair. No other table changes, and
no fill runs: the audit trail holds the names of the earlier writes.

Panel of 1.6.2, F6. The Alerts row reads its counts from the grid and its
verdict from the investigations that exist. Neither names a person, so an
acknowledge and a delete left the row with no name (soc_ai.store.rule_marks).

The downgrade drops the table. The audit trail keeps its records.

Revision ID: 0084
Revises: 0083
Create Date: 2026-12-25
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0084"
down_revision = "0083"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "rule_marks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("alert_id", sa.String(length=512), nullable=False),
        sa.Column("action", sa.String(length=24), nullable=False),
        sa.Column("rule_name", sa.String(length=512), nullable=False),
        sa.Column("event_at", sa.DateTime(), nullable=False),
        sa.Column("marked_by", sa.String(length=128), nullable=False),
        sa.Column("marked_at", sa.DateTime(), nullable=False),
        sa.Column("verdict", sa.String(length=32), nullable=True),
        sa.UniqueConstraint("alert_id", "action", name="uq_rule_marks_alert_action"),
    )
    op.create_index("ix_rule_marks_rule_event", "rule_marks", ["rule_name", "event_at"])


def downgrade() -> None:
    op.drop_index("ix_rule_marks_rule_event", table_name="rule_marks")
    op.drop_table("rule_marks")
