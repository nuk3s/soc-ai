"""assignment state by: who set the triage state of an alert group

One new nullable column, ``alert_assignments.state_by``. No existing value
changes, and no fill runs: an earlier row reads NULL, and the audit trail holds
the names of the earlier writes.

Dogfood of the 1.6.2 panel, AL-16. The row named the owner only. A colleague
can set "In review" or "Done" on the group of another person, and the row then
gave that state to the owner.

The downgrade drops the column. The audit trail keeps its records.

Revision ID: 0085
Revises: 0084
Create Date: 2026-12-25
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0085"
down_revision = "0084"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("alert_assignments", sa.Column("state_by", sa.String(length=128), nullable=True))


def downgrade() -> None:
    op.drop_column("alert_assignments", "state_by")
