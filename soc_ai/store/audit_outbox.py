"""The audit records that wait for the grid (migration 0083).

The grid holds the audit trail, and it was the only place of a record. A
record whose write failed was lost: one stall lost 43 of them (panel of 1.6.2,
F5). The audit logger now keeps such a record here, and the watcher of the
audit writes sends the rows in the order of their ids
(:mod:`soc_ai.webui.audit_late`).

A record that stopped its action under ``audit_fail_closed`` is not kept,
because the action did not run. No function here raises for a store that fails:
the record then counts as lost, as it did before.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from datetime import datetime
from typing import Any, Final
from uuid import uuid4

from sqlalchemy import delete, func, select, update

from soc_ai.store.models import AuditOutboxRow

_LOGGER = logging.getLogger(__name__)

WAITING: Final = "waiting"

MAX_WAITING: Final = 20_000
"""The most rows that wait. A record past it is lost, and Status counts it."""

OUTBOX_ID: Final = "outbox_id"
"""The payload key that names one row for good.

A restored backup, and a stop of the process between the write and the delete
of the row, bring back a row whose record is in the index. A search for the id
finds that record.
"""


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


__all__ = ["MAX_WAITING", "OUTBOX_ID", "WAITING", "AuditOutbox"]
