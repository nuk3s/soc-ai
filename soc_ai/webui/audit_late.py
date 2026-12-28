"""Send the audit records that wait in the store (panel of 1.6.2, F5).

The watcher of the audit writes (:func:`soc_ai.main._audit_write_watch_loop`)
calls :func:`flush` at each wake. The rows go in the order of their ids, and
the first row that the grid does not take ends the wake, so the records keep
their order. A row leaves the store only after its record is in the index. When
the store does not take the delete, the memory of the outbox keeps the fact, so
the next wake deletes the row and sends nothing.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final

from pydantic import ValidationError

from soc_ai.audit.logger import AuditLogger
from soc_ai.store.audit_outbox import OUTBOX_ID, AuditOutbox

if TYPE_CHECKING:
    from soc_ai.store.models import AuditOutboxRow

_LOGGER = logging.getLogger(__name__)

# The rows of one read of the store, and the time that one wake may take. The
# watcher also raises the alarm of failed writes, so a long queue takes more
# than one wake.
_PAGE: Final = 100
_WAKE_BUDGET_S: Final = 20.0

# How long an unanswered intent can still land. An idle soc-ai claims no new
# seq, so nothing else ends the wait of the row that closes the intent.
_LANDS_WITHIN: Final = timedelta(hours=1)


async def flush(audit: Any) -> int:
    """Send the waiting records in order, until one does not land. The count that landed."""
    outbox = getattr(audit, "outbox", None)
    if not isinstance(audit, AuditLogger) or outbox is None:
        return 0
    before = audit.write_health.late
    after = 0
    end = time.monotonic() + _WAKE_BUDGET_S
    try:
        while rows := await outbox.page(after, _PAGE):
            for row in rows:
                after = row.id
                if time.monotonic() > end or not await _send(audit, outbox, row):
                    return audit.write_health.late - before
    finally:
        audit.write_health.waiting = await outbox.waiting()
        landed = audit.write_health.late - before
        if landed:
            _LOGGER.info("The grid took the audit records that waited. Count: %d.", landed)
    return landed


async def _send(audit: AuditLogger, outbox: AuditOutbox, row: AuditOutboxRow) -> bool:
    """One row. False when the grid does not take its record now."""
    outbox_id = str(row.event["payload"][OUTBOX_ID])
    if outbox_id in outbox.finished:
        await _finish(outbox, row, outbox_id)
        return True
    tries = outbox.unsaved_tries.get(outbox_id) or [dict(t) for t in row.tries or []]
    if row.if_landed:
        try:
            async with _limit(audit):
                landed = await audit.tries_landed(tries)
        except Exception as exc:
            _LOGGER.debug("soc-ai cannot read the unanswered intent of row %s: %r", row.id, exc)
            return False
        if landed is None and datetime.now(UTC).replace(tzinfo=None) - row.first_at < _LANDS_WITHIN:
            return True
        if not landed:
            await outbox.drop(row.id)
            return True
        # The intent is in the index, so its result goes there too.
        tries = []
        await outbox.change(row.id, if_landed=False, tries=tries)
    try:
        sent_before = await _sent_before(audit, row, outbox_id)
    except Exception as exc:
        # The record can be in the index, and a write can succeed on a grid
        # that does not answer a search. So the row waits.
        _LOGGER.debug("soc-ai cannot look for the late record of row %s: %r", row.id, exc)
        return False
    if sent_before:
        await outbox.drop(row.id)
        return True
    try:
        outcome, tries = await audit.send_late(row.event, row.first_at, tries)
    except ValidationError as exc:
        # A newer release wrote the row, and this one does not know its type.
        # The row stays for that release, and the next row goes.
        if row.id not in outbox.unreadable:
            outbox.unreadable.add(row.id)
            _LOGGER.warning(
                "soc-ai cannot read the waiting audit record in row %d of audit_outbox. It "
                "keeps the row and sends the next one. The type of the record is %r. The "
                "fields that it cannot read are: %s.",
                row.id,
                str(row.event.get("kind"))[:80],
                ", ".join(sorted({".".join(map(str, e["loc"])) for e in exc.errors()})) or "none",
            )
        return True
    if outcome == "waits":
        outbox.unsaved_tries[outbox_id] = tries
        await outbox.change(row.id, tries=tries)
        del outbox.unsaved_tries[outbox_id]
        return False
    await _finish(outbox, row, outbox_id)
    return True


def _limit(audit: AuditLogger) -> asyncio.Timeout:
    """The time limit of one read here: the same as of a best-effort write.

    The grid client repeats a read for more than a minute. In that time the
    watcher raises no alarm. The ``except`` of the caller keeps the row.
    """
    return asyncio.timeout(audit._write_timeout_s(mutating=False))


async def _finish(outbox: AuditOutbox, row: AuditOutboxRow, outbox_id: str) -> None:
    """Delete a row whose record landed, or that the grid refuses each time."""
    outbox.finished.add(outbox_id)
    outbox.unsaved_tries.pop(outbox_id, None)
    await outbox.drop(row.id)
    outbox.finished.discard(outbox_id)


async def _sent_before(audit: AuditLogger, row: AuditOutboxRow, outbox_id: str) -> bool:
    """Whether the index holds the record of a row that an earlier process kept.

    A stop between the write and the delete of the row, and a restored backup,
    bring such a row back. Raises when the search fails or is partial.
    """
    if row.first_at >= audit.write_health.started_at.astimezone(UTC).replace(tzinfo=None):
        return False
    async with _limit(audit):
        return await audit.holds_outbox_id(outbox_id)


__all__ = ["flush"]
