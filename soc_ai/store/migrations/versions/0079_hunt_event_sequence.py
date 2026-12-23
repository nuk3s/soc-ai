"""hunt events: one sequence for one event of a hunt

One unique index on ``hunt_events (hunt_id, sequence)``,
``ux_hunt_events_sequence``. Before the index, the migration gives each event
of a hunt with a repeated sequence its own sequence.

The chat of a hunt stores each message as an event of the hunt. The store
took the next sequence as the top sequence plus one, and it read the top
before its write. Two writers on one hunt read the same top and stored two
messages with one sequence. The order of the thread was then not defined.
Migration 0078 fixed the same defect for the events of an investigation
(review 2026-12-12, finding 9). The writers of the chat now take the next
sequence through :func:`soc_ai.store.hunts.add_event`, and this index refuses
a second event at a taken sequence.

The fill has the steps of 0078:

1. One grouped read finds the hunts that hold a repeated sequence. Only
   those change.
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

No table stores the sequence of a hunt event as a reference. The readers
order by it. The new values therefore break no link.

The downgrade drops the index. It does not restore a repeated sequence: the
schema of 0078 accepts the new values, and the old ones carried no order.

Revision ID: 0079
Revises: 0078
Create Date: 2026-12-13
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0079"
down_revision = "0078"
branch_labels = None
depends_on = None

_INDEX = "ux_hunt_events_sequence"


def upgrade() -> None:
    renumber(op.get_bind())
    op.create_index(_INDEX, "hunt_events", ["hunt_id", "sequence"], unique=True)


def renumber(bind: sa.Connection) -> int:
    """Give each event of a hunt with a repeated sequence its own. Returns the moves."""
    hunts_sql = sa.text(
        "SELECT DISTINCT hunt_id FROM hunt_events "
        "GROUP BY hunt_id, sequence HAVING COUNT(*) > 1 "
        "ORDER BY hunt_id"
    )
    events_sql = sa.text(
        "SELECT id, sequence FROM hunt_events WHERE hunt_id = :hunt ORDER BY sequence, id"
    )
    update_sql = sa.text("UPDATE hunt_events SET sequence = :sequence WHERE id = :id")
    moved = 0
    for (hunt,) in bind.execute(hunts_sql).all():
        values = []
        last: int | None = None
        for event_id, sequence in bind.execute(events_sql, {"hunt": hunt}).all():
            new = int(sequence) if last is None or int(sequence) > last else last + 1
            if new != int(sequence):
                values.append({"sequence": new, "id": event_id})
            last = new
        if values:
            bind.execute(update_sql, values)
        moved += len(values)
    return moved


def downgrade() -> None:
    op.drop_index(_INDEX, table_name="hunt_events")
