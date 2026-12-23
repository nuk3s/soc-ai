"""escalation press end: the ledger knows when the press of a claim ended

One ADD COLUMN on ``alert_escalations``, ``press_ended_at``. No other value
changes.

Cloud review 3, Q6. Two Escalate presses on one alert opened two cases. The
second press found the claim of the first press, saw no case link on the grid
yet, released the claim and opened a case of its own. The ledger could not
tell a press that is still opening its case from a press that ended with no
case id. Both rows held a claim with no case id.

* ``press_ended_at`` is the time that the press of the claim ended with no
  case id, naive UTC. NULL while the press runs, and NULL on a claim that
  has its case id.

A claim with no case id, no end and an age under the settling window belongs
to a press in flight, and no other press releases it. This migration leaves
NULL on each row, also on a claim of an earlier release and on a claim of a
process that died. The start of the app runs after the migration and ends the
press of each such claim (``escalations.end_presses_at_start``), because no
press survives a restart. The next press then compares the claim with the
case links of the grid at once.

SQLite ADD COLUMN is metadata-only for a nullable column with no default. The
same is true on PostgreSQL. No fill runs. The downgrade drops the column.

Revision ID: 0081
Revises: 0080
Create Date: 2026-12-21
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0081"
down_revision = "0080"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alert_escalations", sa.Column("press_ended_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("alert_escalations", "press_ended_at")
