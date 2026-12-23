"""escalation no answer: the ledger names the case of a press that got no answer

Two ADD COLUMN on ``alert_escalations``, ``no_answer_title`` and
``no_answer_case_id``. No other value changes.

Audit of the held stack, 2026-12-22, sem-writes-2. Security Onion can create
a case and lose the answer, for example on a timeout, a 504 or a 200 with an
empty body. No attach follows such a create, so no case link names the alert.
soc-ai ended the press, the next press found no case link, and it opened a
second case.

* ``no_answer_title`` is the title of the case that a press asked for. The
  press writes it before the create leaves soc-ai, and clears it when the
  result is known. NULL on every other claim.
* ``no_answer_case_id`` is the case of a press whose attach got no answer.
  NULL when the create got no answer, because soc-ai then knows no case id.
  It is not ``case_id``: the ledger reads ``case_id`` as "the alert is on
  this case", and no answer proves that.

SQLite ADD COLUMN is metadata-only for a nullable column with no default. The
same is true on PostgreSQL. No fill runs. The downgrade drops the columns.

Revision ID: 0082
Revises: 0081
Create Date: 2026-12-22
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0082"
down_revision = "0081"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "alert_escalations", sa.Column("no_answer_title", sa.String(length=128), nullable=True)
    )
    op.add_column(
        "alert_escalations", sa.Column("no_answer_case_id", sa.String(length=128), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("alert_escalations", "no_answer_case_id")
    op.drop_column("alert_escalations", "no_answer_title")
