"""The audit records that wait for the grid (migration 0083).

The grid holds the audit trail, and it was the only place of a record. A
record whose write failed was lost: one stall lost 43 of them (panel of 1.6.2,
F5). The audit logger now keeps such a record here, and the watcher of the
audit writes sends the rows in the order of their ids
(:mod:`soc_ai.webui.audit_late`).

A record that stopped its action under ``audit_fail_closed`` is not kept,
because the action did not run. No function here raises for a store that fails:
the record then counts as lost, as it did before.

The table is also the journal of the open writes to Security Onion (P-13). A
stop of soc-ai inside such a write left an intent with no result, and no page
said so. :meth:`AuditOutbox.open_write` saves the closing record of a write
before its intent goes out, with the result "not known". The end of the write
deletes the row. A row that a stopped process left becomes a waiting record
(:meth:`AuditOutbox.leave`), and it stays as ``not_known`` after its record is
in the index. :class:`StoppedWrites` holds those writes for the Status page and
for the automatic writers, which send none of them again.

The comment of a campaign also has a record in the store, and that record comes
after the write. Its row stays until the commit of that record
(:meth:`AuditOutbox.recorded_in`). A stop between the two leaves a row whose
write landed (``landed``), and the next step of the campaign records the
comment and sends nothing.

An error is no proof that nothing landed. An acknowledge or a campaign comment
that left soc-ai and got no clear refusal keeps its row as ``not_known``
(:meth:`AuditOutbox.hold`). Its own result says so, and no other result closes
it.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from uuid import uuid4

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store.models import AuditOutboxRow

_LOGGER = logging.getLogger(__name__)

WAITING: Final = "waiting"
OPEN_WRITE: Final = "open_write"
"""A write to Security Onion that this process has not ended."""
NOT_KNOWN: Final = "not_known"
"""A stopped write whose closing record is in the index. It is the ``outcome`` too."""
LANDED: Final = "landed"
"""A comment that Security Onion took, and that the campaign did not record yet."""

WRITE_ID: Final = "write_id"
"""The payload key that the intent and the closing record of one write share."""

UNCONFIRMED: Final = "unconfirmed"
"""The payload key of a write that Security Onion did not confirm. No stop cut it."""

SHOWN_FOR: Final = timedelta(hours=24)
"""How long the Status page names a stopped write after its record is in the index."""

MAX_WAITING: Final = 20_000
"""The most rows that wait. A record past it is lost, and Status counts it."""

OUTBOX_ID: Final = "outbox_id"
"""The payload key that names one row for good.

A restored backup, and a stop of the process between the write and the delete
of the row, bring back a row whose record is in the index. A search for the id
finds that record.
"""


_ESCALATES: Final = frozenset({"escalate_to_case", "open_group_case", "attach_to_case"})


def recorded_after(tool: str, args: Mapping[str, Any]) -> bool:
    """Whether the store records a landed write of ``tool`` after its result.

    True for the comment of a campaign, which names its ``change_id``.
    """
    return tool == "add_case_comment" and "change_id" in args


def _alerts(args: Mapping[str, Any]) -> frozenset[str]:
    ids = args.get("alert_ids")
    found = [args.get("alert_id"), *(ids if isinstance(ids, list) else [])]
    return frozenset(str(i) for i in found if i)


@dataclass(frozen=True)
class StoppedWrite:
    """One write to Security Onion whose result is not known.

    A stop of soc-ai cut it, or Security Onion did not confirm it
    (``unconfirmed``). With ``landed``, Security Onion took the write, and only
    the record of the campaign is missing. ``retry`` marks an acknowledge that
    this process can send again, as it did before the journal. A restart ends
    that, and holds the write.
    """

    write_id: str
    tool: str
    args: Mapping[str, Any]
    at: datetime
    # When its closing record landed. None while that record waits.
    closed_at: datetime | None = None
    landed: bool = False
    unconfirmed: bool = False
    retry: bool = False

    @property
    def alerts(self) -> frozenset[str]:
        return _alerts(self.args)

    def same(self, tool: str, args: Mapping[str, Any]) -> bool:
        """Whether a write of ``tool`` with ``args`` has the effect of this one."""
        if self.tool in _ESCALATES and tool in _ESCALATES:
            return bool(self.alerts & _alerts(args))
        if tool != self.tool:
            return False
        if tool == "ack_alert":
            return bool(self.alerts & _alerts(args))
        if tool == "add_case_comment":
            # The title in the text of a campaign comment can change, so the
            # change that it states identifies it.
            key = "change_id" if "change_id" in self.args else "comment"
            return all(self.args.get(k) == args.get(k) for k in ("case_id", key))
        return dict(self.args) == dict(args)


class StoppedWrites:
    """The stopped writes whose result nobody knows yet. Every time is aware UTC."""

    def __init__(self) -> None:
        self.writes: dict[str, StoppedWrite] = {}
        # True after a write left the list and its row can still be in the store.
        self.settled = False

    def shown(self, now: datetime | None = None) -> list[StoppedWrite]:
        """The writes that the Status page names, the oldest first."""
        now = now or datetime.now(UTC)
        return sorted(
            (
                w
                for w in self.writes.values()
                if not (w.landed or w.retry) and (not w.closed_at or now - w.closed_at < SHOWN_FOR)
            ),
            key=lambda w: w.at,
        )

    def forget(self, write_id: str) -> None:
        if self.writes.pop(write_id, None) is not None:
            self.settled = True

    def find(self, tool: str, args: Mapping[str, Any]) -> StoppedWrite | None:
        """The write with the same effect that no automatic writer sends again, or None."""
        same = (w for w in self.writes.values() if w.same(tool, args))
        return next((w for w in same if not w.retry), None)

    def settle(self, tool: str, args: Mapping[str, Any]) -> None:
        """Take out the writes that a landed write or a read of the grid settles.

        An attach to an open case says nothing of its other alerts, so it stays for them.
        """
        for write in [w for w in self.writes.values() if w.same(tool, args)]:
            left = write.alerts - _alerts(args)
            if write.tool == "attach_to_case" and left:
                kept = {**write.args, "alert_ids": sorted(left)}
                self.writes[write.write_id] = replace(write, args=kept)
            else:
                self.forget(write.write_id)


def _payload(row: AuditOutboxRow) -> dict[str, Any]:
    event = row.event if isinstance(row.event, dict) else {}
    payload = event.get("payload")
    return payload if isinstance(payload, dict) else {}


def closes_stopped_write(row: AuditOutboxRow) -> bool:
    """Whether the record of ``row`` closes a write whose result is not known."""
    payload = _payload(row)
    return payload.get("outcome") == NOT_KNOWN and bool(payload.get(WRITE_ID))


def _aware(at: datetime) -> datetime:
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def _naive_now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


class AuditOutbox:
    """The table ``audit_outbox`` of one store."""

    def __init__(self, sessionmaker: Any) -> None:
        self._sessionmaker = sessionmaker
        # What a failed store write must not lose, by outbox_id: the rows that
        # are finished and not deleted yet, and the unanswered tries that the
        # row does not hold yet. After a restart, a search of the index for the
        # id replaces them.
        self.finished: set[str] = set()
        self.unsaved_tries: dict[str, list[dict[str, Any]]] = {}
        # The rows that this release cannot read. One warning for each row.
        self.unreadable: set[int] = set()
        self.stopped = StoppedWrites()
        # The first search of this process that found no intent, by write_id.
        self.no_intent_since: dict[str, datetime] = {}
        # The monotonic time of the next read of the stopped acknowledges.
        self.reread_at = 0.0

    async def keep(
        self,
        event: dict[str, Any],
        first_at: datetime,
        *,
        tries: Sequence[dict[str, Any]] = (),
        if_landed: bool = False,
    ) -> int | None:
        """Save one record. The id of its row, or None when the record is not kept."""
        payload = {**(event.get("payload") or {})}
        payload.setdefault(OUTBOX_ID, uuid4().hex)
        try:
            async with self._sessionmaker() as db:
                rows = await db.scalar(select(func.count()).select_from(AuditOutboxRow))
                if int(rows or 0) >= MAX_WAITING:
                    return None
                row = AuditOutboxRow(
                    state=WAITING,
                    event={**event, "payload": payload},
                    first_at=first_at,
                    tries=list(tries),
                    if_landed=if_landed,
                )
                db.add(row)
                await db.commit()
                return int(row.id)
        except Exception:
            _LOGGER.warning("soc-ai could not keep an audit record in its store.", exc_info=True)
            return None

    async def open_write(
        self, event: dict[str, Any], at: datetime, *, needs_intent: bool = False
    ) -> int | None:
        """Save the closing record of a write that starts now. None when the store fails.

        ``event`` holds the :data:`WRITE_ID`. With ``needs_intent``, the write
        leaves only after its intent is in the index (``audit_fail_closed``).
        An index with no intent then proves that the write never left. The
        caller decides about a write whose row the store does not take.
        """
        payload = event["payload"]
        row = AuditOutboxRow(
            state=OPEN_WRITE,
            event={**event, "payload": {**payload, OUTBOX_ID: payload[WRITE_ID]}},
            first_at=at.astimezone(UTC).replace(tzinfo=None),
            tries=[],
            if_landed=needs_intent,
        )
        try:
            async with self._sessionmaker() as db:
                db.add(row)
                await db.commit()
                return int(row.id)
        except Exception:
            _LOGGER.warning(
                "soc-ai could not save an open write in its store. It sends no automatic write "
                "now. If soc-ai stops during the write of a person, the audit trail can hold "
                "an intent with no result.",
                exc_info=True,
            )
            return None

    async def end_write(self, row_id: int) -> None:
        """Delete the row of a write that ended.

        A row that stays does no harm: the next start finds the result of its
        write in the index.
        """
        try:
            await self.drop(row_id)
        except Exception:
            _LOGGER.warning("soc-ai could not delete the row of an ended write.", exc_info=True)

    async def hold(self, row_id: int, write: StoppedWrite) -> None:
        """Keep the row of a write that ended, and that Security Onion did not confirm.

        The logger has the result of the write, so the row waits for no send. A
        row that the store does not change stays open, and the next start finds
        the result.
        """
        now = _naive_now()
        for same in [w for w in self.stopped.writes.values() if w.same(write.tool, write.args)]:
            self.stopped.forget(same.write_id)
        self.stopped.writes[write.write_id] = replace(write, closed_at=_aware(now))
        try:
            async with self._sessionmaker() as db:
                row = await db.get(AuditOutboxRow, row_id)
                if row is not None:
                    row.state = NOT_KNOWN
                    row.first_at = now
                    row.event = {**row.event, "payload": {**_payload(row), UNCONFIRMED: True}}
                    await db.commit()
        except Exception:
            _LOGGER.warning("soc-ai could not hold an unconfirmed write.", exc_info=True)

    async def leave(self, row_id: int | None = None) -> int:
        """Turn the open writes that lost their process into waiting records. The count.

        ``row_id`` names the write of one cancelled task. With no id, the start
        of the server calls this before any writer works, so each open row is
        from a process that stopped. The new row gets a new id: an intent that
        waits in the store then goes to the index first. A write whose result
        waits in the store has its closing record already.
        """
        opened = select(AuditOutboxRow).where(AuditOutboxRow.state == OPEN_WRITE)
        if row_id is not None:
            opened = opened.where(AuditOutboxRow.id == row_id)
        left: list[StoppedWrite] = []
        async with self._sessionmaker() as db:
            rows = list((await db.scalars(opened.order_by(AuditOutboxRow.id))).all())
            if not rows:
                return 0
            waiting = await db.scalars(
                select(AuditOutboxRow).where(AuditOutboxRow.state == WAITING)
            )
            closed = {
                _payload(row).get(WRITE_ID): _payload(row).get("ok")
                for row in waiting.all()
                if _payload(row).get("phase") == "result"
            }
            for row in rows:
                write = _stopped(row)
                if closed.get(write.write_id) is True and recorded_after(write.tool, write.args):
                    row.state = LANDED
                    left.append(replace(write, landed=True))
                    continue
                if write.write_id not in closed:
                    db.add(
                        AuditOutboxRow(
                            state=WAITING,
                            event=row.event,
                            first_at=row.first_at,
                            tries=[],
                            if_landed=row.if_landed,
                        )
                    )
                    left.append(write)
                await db.delete(row)
            await db.commit()
        self.stopped.writes.update({w.write_id: w for w in left})
        return len(left)

    async def load_stopped(self) -> None:
        """Read the stopped writes of earlier processes. The start of the server calls it.

        The automatic writers send no acknowledge and no comment again, so the
        rows of those stay until a landed write or a read settles them. The row
        of another write goes after :data:`SHOWN_FOR`.
        """
        await self.leave()
        old = _naive_now() - SHOWN_FOR
        stmt = select(AuditOutboxRow).where(AuditOutboxRow.state.in_((WAITING, NOT_KNOWN, LANDED)))
        async with self._sessionmaker() as db:
            for row in (await db.scalars(stmt.order_by(AuditOutboxRow.id))).all():
                if not closes_stopped_write(row):
                    continue
                write = _stopped(row)
                held = write.tool in ("ack_alert", "add_case_comment")
                if row.state == NOT_KNOWN and row.first_at < old and not held:
                    await db.delete(row)
                    continue
                # A process can send an unanswered acknowledge more than once.
                # One entry then stands for all of them: the newest.
                if write.unconfirmed:
                    for tried in list(self.stopped.writes.values()):
                        if tried.unconfirmed and tried.same(write.tool, write.args):
                            self.stopped.forget(tried.write_id)
                self.stopped.writes[write.write_id] = write
            await db.commit()

    async def keep_stopped(self, row: AuditOutboxRow) -> None:
        """The closing record of ``row`` landed. Its row stays while its result is not known."""
        write_id = str(_payload(row)[WRITE_ID])
        write = self.stopped.writes.get(write_id)
        if write is None:
            await self.drop(row.id)
            return
        now = _naive_now()
        await self.change(row.id, state=NOT_KNOWN, first_at=now, tries=[])
        # A settle can come during the commit.
        if write_id in self.stopped.writes:
            self.stopped.writes[write_id] = replace(write, closed_at=_aware(now))

    async def mark_landed(self, row: AuditOutboxRow) -> None:
        """The index holds the result of ``row``: Security Onion took the write.

        The row stays until the campaign records the comment (:meth:`recorded_in`).
        """
        await self.change(row.id, state=LANDED)
        write = replace(_stopped(row), landed=True)
        self.stopped.writes[write.write_id] = write

    async def recorded_in(self, db: AsyncSession, write_id: str) -> None:
        """Delete the row of a landed write in the transaction that records it.

        The caller commits, and then takes the write out of :attr:`stopped`.
        """
        rows = await db.scalars(
            select(AuditOutboxRow).where(AuditOutboxRow.state.in_((OPEN_WRITE, LANDED)))
        )
        for row in rows.all():
            if _payload(row).get(WRITE_ID) == write_id:
                await db.delete(row)

    async def drop_settled(self) -> None:
        """Delete the rows of the stopped writes that are settled now."""
        if not self.stopped.settled:
            return
        self.stopped.settled = False
        try:
            async with self._sessionmaker() as db:
                rows = await db.scalars(
                    select(AuditOutboxRow).where(AuditOutboxRow.state == NOT_KNOWN)
                )
                for row in rows.all():
                    if _payload(row).get(WRITE_ID) not in self.stopped.writes:
                        await db.delete(row)
                await db.commit()
        except Exception:
            self.stopped.settled = True
            raise

    async def page(self, after: int, limit: int) -> list[AuditOutboxRow]:
        """The next rows that wait, in the order of their ids."""
        stmt = (
            select(AuditOutboxRow)
            .where(AuditOutboxRow.state == WAITING, AuditOutboxRow.id > after)
            .order_by(AuditOutboxRow.id)
            .limit(limit)
        )
        async with self._sessionmaker() as db:
            return list((await db.scalars(stmt)).all())

    async def change(self, row_id: int, **values: Any) -> None:
        async with self._sessionmaker() as db:
            await db.execute(
                update(AuditOutboxRow).where(AuditOutboxRow.id == row_id).values(**values)
            )
            await db.commit()

    async def drop(self, row_id: int) -> None:
        async with self._sessionmaker() as db:
            await db.execute(delete(AuditOutboxRow).where(AuditOutboxRow.id == row_id))
            await db.commit()

    async def waiting(self) -> int:
        """The records that wait. A row that closes an unproven intent is not one yet."""
        stmt = select(func.count()).where(
            AuditOutboxRow.state == WAITING, AuditOutboxRow.if_landed.is_(False)
        )
        async with self._sessionmaker() as db:
            return int(await db.scalar(stmt) or 0)


def _stopped(row: AuditOutboxRow) -> StoppedWrite:
    payload = _payload(row)
    args = payload.get("args")
    try:
        at = _aware(datetime.fromisoformat(str(payload.get("started_at"))))
    except ValueError:
        at = _aware(row.first_at)
    return StoppedWrite(
        write_id=str(payload.get(WRITE_ID)),
        tool=str(payload.get("tool")),
        args=args if isinstance(args, dict) else {},
        at=at,
        closed_at=_aware(row.first_at) if row.state == NOT_KNOWN else None,
        landed=row.state == LANDED,
        unconfirmed=payload.get(UNCONFIRMED) is True,
    )


__all__ = [
    "LANDED",
    "MAX_WAITING",
    "NOT_KNOWN",
    "OPEN_WRITE",
    "OUTBOX_ID",
    "SHOWN_FOR",
    "UNCONFIRMED",
    "WAITING",
    "WRITE_ID",
    "AuditOutbox",
    "StoppedWrite",
    "StoppedWrites",
    "closes_stopped_write",
    "recorded_after",
]
