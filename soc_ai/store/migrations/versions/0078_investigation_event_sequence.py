"""investigation events: one sequence for one event of an investigation

One unique index on ``investigation_events (investigation_id, sequence)``,
``ux_investigation_events_sequence``. Before the index, the migration gives
each event of an investigation with a repeated sequence its own sequence.

Review 2026-12-12, finding 9: six writers stored the next event of an
investigation at the top sequence plus one, and each read the top before its
write. Two writers on one investigation read the same top and stored two
events with one sequence. The order of the timeline was then not defined. The
writers now take the next sequence through
:func:`soc_ai.store.investigations.add_event`, and this index refuses a second
event at a taken sequence.

The fill:

1. One grouped read finds the investigations that hold a repeated sequence.
   Only those change.
2. For each of them, one read takes the id and the sequence of its events,
   never the payload, in the order sequence, then id. The table has no time
   column. The primary key is the order of the inserts on both dialects, so
   it orders two events with one sequence as they were written.
3. Each event gets its sequence, or one more than the event before it when
   that is higher. An event keeps its value until the first repeat, and a
   gap absorbs a shift where it can. The new values rise along the order of
   step 2, so two events with different sequences keep their order, and no
   event is lost.
4. One UPDATE for each event whose value moves.

No table stores the sequence of an event as a reference. The readers order
by it, and the timeline names a step ``e<sequence>`` only for the page on
screen. The new values therefore break no link.

The downgrade drops the index. It does not restore a repeated sequence: the
schema of 0077 accepts the new values, and the old ones carried no order.

Revision ID: 0078
Revises: 0077
Create Date: 2026-12-12
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0078"
down_revision = "0077"
branch_labels = None
depends_on = None

_INDEX = "ux_investigation_events_sequence"


def upgrade() -> None:
    renumber(op.get_bind())
    op.create_index(_INDEX, "investigation_events", ["investigation_id", "sequence"], unique=True)


def renumber(bind: sa.Connection) -> int:
    """Give each event of an investigation with a repeated sequence its own. Returns the moves."""
    runs_sql = sa.text(
        "SELECT DISTINCT investigation_id FROM investigation_events "
        "GROUP BY investigation_id, sequence HAVING COUNT(*) > 1 "
        "ORDER BY investigation_id"
    )
    events_sql = sa.text(
        "SELECT id, sequence FROM investigation_events "
        "WHERE investigation_id = :run ORDER BY sequence, id"
    )
    update_sql = sa.text("UPDATE investigation_events SET sequence = :sequence WHERE id = :id")
    moved = 0
    for (run,) in bind.execute(runs_sql).all():
        values = []
        last: int | None = None
        for event_id, sequence in bind.execute(events_sql, {"run": run}).all():
            new = int(sequence) if last is None or int(sequence) > last else last + 1
            if new != int(sequence):
                values.append({"sequence": new, "id": event_id})
            last = new
        if values:
            bind.execute(update_sql, values)
        moved += len(values)
    return moved


def downgrade() -> None:
    op.drop_index(_INDEX, table_name="investigation_events")
