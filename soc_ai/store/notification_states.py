"""The notifications that one operator dismissed (migration 0080).

The bell and the Notifications page hid a dismissed row in the local storage
of one browser. The table ``notification_states`` holds the dismissal on the
server, so it follows the operator to each browser, and no other operator
sees it. ``press_id`` names the bulk press, so the undo of the press
restores only the dismissals of that press.

A notification id is the id that ``GET /notifications`` gives each row.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from sqlalchemy import String, delete, exists, literal, select
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store.auth import utcnow
from soc_ai.store.dialect import is_sqlite
from soc_ai.store.models import NotificationState

# The longest notification id that the table holds.
NOTIFICATION_ID_MAX = 128


def _clean(notification_ids: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in notification_ids:
        text = str(raw)
        if not text or len(text) > NOTIFICATION_ID_MAX or text in seen:
            continue
        seen.add(text)
        out.append(text)
    return out


async def dismiss(
    db: AsyncSession, username: str, notification_ids: Iterable[str], *, press_id: int | None
) -> list[str]:
    """Dismiss the ids for one operator. Returns the ids that were not dismissed before.

    The unique pair (operator, id) holds one row for each dismissal. A
    second writer of the same pair loses its insert and keeps the first row.
    The function commits.
    """
    wanted = _clean(notification_ids)
    if not wanted:
        return []
    have = await dismissed_ids(db, username, wanted)
    fresh = [n for n in wanted if n not in have]
    if not fresh:
        return []
    now = utcnow()
    rows = [
        {"username": username[:64], "notification_id": n, "dismissed_at": now, "press_id": press_id}
        for n in fresh
    ]
    insert = sqlite_insert if is_sqlite(db.get_bind()) else postgresql_insert
    stmt = insert(NotificationState).on_conflict_do_nothing(
        index_elements=["username", "notification_id"]
    )
    await db.execute(stmt, rows)
    await db.commit()
    # The ids that this call wrote: another writer can have taken some.
    mine = await db.scalars(
        select(NotificationState.notification_id).where(
            NotificationState.username == username[:64],
            NotificationState.notification_id.in_(fresh),
            NotificationState.dismissed_at == now,
        )
    )
    written = set(mine.all())
    return [n for n in fresh if n in written]


async def restore(
    db: AsyncSession,
    username: str,
    *,
    notification_ids: Iterable[str] | None = None,
    press_id: int | None = None,
) -> list[str]:
    """Remove the dismissals of one operator, by id, by press, or both. Returns the ids.

    With ``press_id``, only the dismissals of that press go, so the undo of a
    press leaves a dismissal of another press. The function commits.
    """
    if notification_ids is None and press_id is None:
        raise ValueError("restore needs notification ids or a press id")
    conds: list[Any] = [NotificationState.username == username[:64]]
    if press_id is not None:
        conds.append(NotificationState.press_id == press_id)
    if notification_ids is not None:
        wanted = _clean(notification_ids)
        if not wanted:
            return []
        conds.append(NotificationState.notification_id.in_(wanted))
    found = list((await db.scalars(select(NotificationState.notification_id).where(*conds))).all())
    if found:
        await db.execute(delete(NotificationState).where(*conds))
        await db.commit()
    return found


async def dismissed_ids(
    db: AsyncSession, username: str, notification_ids: Iterable[str] | None = None
) -> set[str]:
    """The ids that one operator dismissed, inside ``notification_ids`` when it is given."""
    stmt = select(NotificationState.notification_id).where(
        NotificationState.username == username[:64]
    )
    if notification_ids is not None:
        wanted = _clean(notification_ids)
        if not wanted:
            return set()
        stmt = stmt.where(NotificationState.notification_id.in_(wanted))
    return set((await db.scalars(stmt)).all())


def dismissed_sql(username: str, prefix: Any, row_id: Any) -> Any:
    """The SQL for "this operator dismissed the notification of this record".

    ``prefix`` is the start of the notification id with its colon, a text or an
    expression, and ``row_id`` the text id of the record. A reader that puts it
    in its WHERE needs no records past its limit to fill the places of the
    dismissed ones. The unique pair (operator, id) serves the lookup.
    """
    start = literal(prefix, String) if isinstance(prefix, str) else prefix
    return exists().where(
        NotificationState.username == username[:64],
        NotificationState.notification_id == start.concat(row_id),
    )


__all__ = ["NOTIFICATION_ID_MAX", "dismiss", "dismissed_ids", "dismissed_sql", "restore"]
