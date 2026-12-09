"""investigations.error_dismissed_by: the actor of the Dismiss of a failed investigation

One ADD COLUMN on ``investigations``. No other value changes.

The owner, 2026-11-24: the Dismiss of a failed investigation and its Undo
store the actor. ``error_dismissed_at`` (migration 0021) holds the time of the
Dismiss only. The new column holds the caller of the Dismiss: a user name,
``token:<name>`` or ``anonymous``, the value of ``identify_caller``. The
length is that of ``started_by``, the other actor column of the table.

* A Dismiss writes both columns. A repeat Dismiss keeps the first time and
  the first actor. The Undo writes NULL to both.
* No fill: the store holds no actor of an earlier Dismiss. A row that was
  dismissed before this migration keeps its time and has no actor, and the
  console states the time alone.

SQLite ADD COLUMN is metadata-only for a nullable column with no default.

Revision ID: 0077
Revises: 0076
Create Date: 2026-11-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0077"
down_revision = "0076"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "investigations",
        sa.Column("error_dismissed_by", sa.String(length=64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("investigations", "error_dismissed_by")
