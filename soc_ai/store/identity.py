"""The identity of a store, for the caches that one process holds.

Two stores can hold equal ids, equal counts, and equal times. A module-level
cache or register that keys on these alone gives the facts of one store to a
reader of the other store. The key of such a cache starts with
:func:`store_key`. A deployment has one store, so the key adds nothing there.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession


def store_key(db: AsyncSession) -> str:
    """The URL of the store that the session reads, with no password. Does no query."""
    bind: Any = db.bind
    if isinstance(bind, AsyncConnection):
        bind = bind.engine
    return str(getattr(bind, "url", ""))
