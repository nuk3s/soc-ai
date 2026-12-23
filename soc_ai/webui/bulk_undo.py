"""The proof that a replayed write is the Undo of a bulk press (owner decision 2026-12-19).

The Undo of a bulk Dismiss gives the earlier state back: a campaign and a
lead read as if the press never happened. The undo replays the reopen route
of each record, as the operator, with the press that it reverses. The route
then writes a reopen that names the close of the press, and each reader of
the wait time and the reason skips the pair.

A route takes that mark only for a press whose undo runs now. The press must
be a Dismiss, its undo claim (``undone_at``) must be held by the caller, and
its result for the record must be ``done`` with the undo record that the
route compares. Any other reopen stays a reopen of the analyst. So a request
cannot hide a decision that no press made.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store.models import BulkPress

# The verb of the presses whose undo reopens a record.
_DISMISS = "dismiss"
# The column width of ``bulk_presses.undone_by``.
_BY_MAX = 64


async def undo_records(
    db: AsyncSession, press_id: int, item_type: str, *, by: str
) -> dict[str, Mapping[str, Any] | None] | None:
    """The undo records of one type of a Dismiss press whose undo the caller runs now.

    The answer maps the id of each record of the press to its undo record,
    which can be empty. The value is None for a record whose result is not
    ``done``. The first result of a record decides. The answer is None when
    the press is no Dismiss, or when nobody or another operator holds its
    undo claim.

    One read of the press. A route that reverses many records reads it once
    for each request: a read for each record did work that grew with the
    square of the press (review of the lane, 2026-12-19).
    """
    row = await db.get(BulkPress, int(press_id), populate_existing=True)
    if row is None or row.verb != _DISMISS or row.undo_of is not None:
        return None
    if row.undone_at is None or (row.undone_by or "") != by[:_BY_MAX]:
        return None
    results = row.results if isinstance(row.results, Mapping) else {}
    out: dict[str, Mapping[str, Any] | None] = {}
    for item in results.get("items") or []:
        if not isinstance(item, Mapping) or item.get("type") != item_type:
            continue
        key = str(item.get("id"))
        if key in out:
            continue
        undo = item.get("undo")
        if item.get("status") != "done":
            out[key] = None
        else:
            out[key] = undo if isinstance(undo, Mapping) else {}
    return out


async def undo_record(
    db: AsyncSession, press_id: int, item_type: str, item_id: str, *, by: str
) -> Mapping[str, Any] | None:
    """The undo record of one record of a Dismiss press whose undo the caller runs now.

    None when the press is no Dismiss, when nobody or another operator holds
    its undo claim, or when the press did not write the record. The answer is
    the ``undo`` mapping of the result, which can be empty
    (:func:`undo_records`).
    """
    records = await undo_records(db, press_id, item_type, by=by)
    return None if records is None else records.get(str(item_id))


__all__ = ["undo_record", "undo_records"]
