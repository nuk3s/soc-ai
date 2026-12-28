"""audit outbox: the audit records that wait for the grid

One CREATE TABLE, ``audit_outbox``. No other table changes, and no fill runs.

Panel of 1.6.2, F5. The grid was the only place of an audit record. A stall of
the grid lost 43 records, and a restart during an acknowledge left an intent
with no result. The row of a record waits here until the record is in the audit
index (soc_ai.store.audit_outbox).

The downgrade drops the table. The records that still wait are then lost, so
wait until Status names no waiting record before a downgrade.

Revision ID: 0083
Revises: 0082
Create Date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0083"
down_revision = "0082"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_outbox",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("state", sa.String(length=12), nullable=False),
        sa.Column("event", sa.JSON(), nullable=False),
        sa.Column("first_at", sa.DateTime(), nullable=False),
        sa.Column("tries", sa.JSON(), nullable=False),
        sa.Column("if_landed", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_table("audit_outbox")
