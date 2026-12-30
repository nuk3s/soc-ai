"""Send the audit records that wait in the store (panel of 1.6.2, F5).

The watcher of the audit writes (:func:`soc_ai.main._audit_write_watch_loop`)
calls :func:`flush` at each wake. The rows go in the order of their ids, and
the first row that the grid does not take ends the wake, so the records keep
their order. A row leaves the store only after its record is in the index. When
the store does not take the delete, the memory of the outbox keeps the fact, so
the next wake deletes the row and sends nothing.

The closing record of a write that a stop of soc-ai cut goes the same way
(P-13). Two reads come first: the index tells whether the intent or a result of
the write is there, and the grid tells whether an acknowledge shows on its
alert. No function here sends a write to Security Onion.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final

from pydantic import ValidationError

from soc_ai.audit.logger import AuditLogger
from soc_ai.audit.verify import _raise_if_partial
from soc_ai.so_client import id_lookup
from soc_ai.so_client.fields import get_dotted
from soc_ai.store.audit_outbox import (
    NOT_KNOWN,
    OUTBOX_ID,
    WRITE_ID,
    AuditOutbox,
    closes_stopped_write,
    recorded_after,
)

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

# The time between two reads of the alerts of the stopped acknowledges.
_REREAD_EVERY_S: Final = 300.0


async def flush(audit: Any) -> int:
    """Send the waiting records in order, until one does not land. The count that landed."""
    outbox = getattr(audit, "outbox", None)
    if not isinstance(audit, AuditLogger) or outbox is None:
        return 0
    landed = await _flush(audit, outbox)
    await _settle_stopped(audit, outbox)
    return landed


async def _flush(audit: AuditLogger, outbox: AuditOutbox) -> int:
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
    closes = closes_stopped_write(row)
    if closes:
        ready = await _ready_to_close(audit, outbox, row)
        if ready is not None:
            return ready
    tries = outbox.unsaved_tries.get(outbox_id) or [dict(t) for t in row.tries or []]
    if row.if_landed and not closes:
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
        sent_before = not closes and await _sent_before(audit, row, outbox_id)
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
    if closes_stopped_write(row):
        await outbox.keep_stopped(row)
    else:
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


async def _ready_to_close(
    audit: AuditLogger, outbox: AuditOutbox, row: AuditOutboxRow
) -> bool | None:
    """None when the closing record of a stopped write must go now, else the answer of the row.

    The intent and each result of the write carry its ``write_id``, so one
    search tells what the index holds. A result there means that the write is
    closed already. No intent there: it can still land, so the row waits first.
    After the wait, a row with ``if_landed`` goes, because its write left only
    after its intent landed. Any other write can have left with no intent
    (``audit_fail_closed`` off), so its record goes to the index, and the
    write stays held.
    """
    write_id = str(row.event["payload"][WRITE_ID])
    try:
        async with _limit(audit):
            records = await _records_of(audit, write_id)
    except Exception as exc:
        _LOGGER.debug("soc-ai cannot look for the stopped write of row %s: %r", row.id, exc)
        return False
    results = [r for r in records if r.get("phase") == "result"]
    if any(r.get("outcome") == NOT_KNOWN for r in results):
        # An earlier send landed, and the store did not take that fact.
        await _finish(outbox, row, write_id)
        return True
    args = row.event["payload"].get("args") or {}
    if any(r.get("ok") is True for r in results) and recorded_after(
        str(row.event["payload"].get("tool")), args
    ):
        await outbox.mark_landed(row)
        return True
    if results:
        outbox.stopped.forget(write_id)
        await outbox.drop(row.id)
        return True
    if not records:
        now = datetime.now(UTC)
        if now - outbox.no_intent_since.setdefault(write_id, now) < _LANDS_WITHIN:
            return True
        if row.if_landed:
            outbox.no_intent_since.pop(write_id, None)
            outbox.stopped.forget(write_id)
            await outbox.drop(row.id)
            return True
    else:
        outbox.no_intent_since.pop(write_id, None)
        if row.if_landed:
            # The write can have left. A later search that finds less changes nothing.
            await outbox.change(row.id, if_landed=False)
    payload = row.event["payload"]
    if payload.get("tool") == "ack_alert" and "grid_acknowledged" not in payload:
        acknowledged = await _acknowledged(audit, payload.get("args") or {})
        if acknowledged is not None:
            row.event = {
                **row.event,
                "payload": {**payload, "grid_acknowledged": acknowledged},
            }
            await outbox.change(row.id, event=row.event)
        if acknowledged:
            outbox.stopped.forget(write_id)
    return None


async def _records_of(audit: AuditLogger, write_id: str) -> list[dict[str, Any]]:
    """The payloads of the audit records of one write. Raises on a failed or partial read."""
    pattern = f"{audit._settings.audit_index_alias}-*"
    resp = await audit._elastic._client.search(
        index=pattern, body={"size": 10, "query": {"term": {f"payload.{WRITE_ID}": write_id}}}
    )
    _raise_if_partial(pattern, resp, consequence="soc-ai cannot tell if a write has a result")
    hits = resp["hits"]["hits"]
    return [(hit.get("_source") or {}).get("payload") or {} for hit in hits]


async def _acknowledged(audit: AuditLogger, args: Mapping[str, Any]) -> bool | None:
    """Whether the grid holds the alert of ``args`` acknowledged. None when soc-ai cannot tell.

    A search for one id with no time can take a minute, so an alert with no
    time gets no read.
    """
    alert_id = str(args.get("alert_id") or "")
    at = id_lookup.as_utc(args.get("alert_time"))
    if not alert_id or at is None:
        return None
    try:
        async with _limit(audit):
            found = await id_lookup.find_ids(
                audit._elastic,
                audit._settings.events_index_pattern,
                [alert_id],
                times={alert_id: at},
                margins=(id_lookup.NEAR,),
                source=["event.acknowledged"],
                require_complete=True,
            )
    except Exception as exc:
        _LOGGER.debug("soc-ai cannot read the alert of a stopped acknowledge: %r", exc)
        return None
    for hit in found.hits:
        if str(hit.get("_id")) == alert_id:
            return bool(get_dotted(hit.get("_source") or {}, "event.acknowledged"))
    return None


async def _settle_stopped(audit: AuditLogger, outbox: AuditOutbox) -> None:
    """Take the stopped acknowledges that show on their alerts off the Status page."""
    now = time.monotonic()
    if now >= outbox.reread_at:
        outbox.reread_at = now + _REREAD_EVERY_S
        acks = [w for w in outbox.stopped.shown() if w.tool == "ack_alert"]
        for write in acks:
            if write.closed_at is None or not write.args.get("alert_time"):
                continue
            acknowledged = await _acknowledged(audit, write.args)
            if acknowledged is None:
                break
            if acknowledged:
                outbox.stopped.forget(write.write_id)
    await outbox.drop_settled()


__all__ = ["flush"]
