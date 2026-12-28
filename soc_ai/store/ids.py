"""The ids of the rows that an audit record names by number.

``via_bulk_press``, ``press_id`` and ``proposal_id`` of the audit trail are
primary keys of the store. The audit index is on the grid, and it outlives the
store. A restore of an older archive turned a plain key back, so the next
presses took ids that the audit trail had given to earlier presses (panel of
1.6.2, I04).

:func:`next_id` gives an id with a floor from the clock: the seconds since
2020, or the highest id of the table plus 1 when that is larger. The clock goes
on during a restore, so a later press gets a later id. The ids stay integers
in order, and they fit a 32-bit column until 2088. An id from before this rule
is small, so an archive from before it is safe too.

Two cases can still give an id twice: a clock that is set back past the
earlier presses, and more than one press for each second of the whole time
between the first press and the restore.
"""

from __future__ import annotations

import time
from typing import Any

from sqlalchemy import case, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from soc_ai.store.dialect import is_sqlite

ID_EPOCH = 1_577_836_800
"""2020-01-01T00:00:00Z, in seconds."""

# The INSERT statements of one row. PostgreSQL can run two of them at once, and
# both then read one highest id. The lock below lets one INSERT of a table go at
# a time, so the tries cover a writer without the lock, such as an older
# release. SQLite runs one writer at a time.
_TRIES = 3


async def _one_insert_at_a_time(db: AsyncSession, table: str) -> None:
    """Wait for the other creates of ``table`` on PostgreSQL. The commit ends the lock.

    Three tries alone lost a press when four creates came at one time.
    """
    if is_sqlite(db):
        return
    await db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:name))"), {"name": f"next_id:{table}"}
    )


def next_id(column: InstrumentedAttribute[int]) -> Any:
    """The next id of the table of ``column``, as a subquery of the INSERT."""
    floor = int(time.time()) - ID_EPOCH
    after = func.coalesce(func.max(column), 0) + 1
    return select(case((after > floor, after), else_=floor)).scalar_subquery()


async def add_with_next_id[T](db: AsyncSession, model: type[T], /, **fields: Any) -> T:
    """Add one row of ``model`` with its next id, and flush it. The caller commits.

    A duplicate key rolls the session back and tries again, so the caller
    holds no other change in ``db``.
    """
    tries = _TRIES
    while True:
        row = model(id=next_id(model.id), **fields)  # type: ignore[attr-defined, call-arg]
        await _one_insert_at_a_time(db, model.__tablename__)  # type: ignore[attr-defined]
        db.add(row)
        try:
            await db.flush()
        except IntegrityError:
            await db.rollback()
            tries -= 1
            if not tries:
                raise
        else:
            return row


__all__ = ["ID_EPOCH", "add_with_next_id", "next_id"]
