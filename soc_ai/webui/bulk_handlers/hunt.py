"""The bulk verbs of one item type: Hunt.

Archive is the only bulk verb of a hunt (decision 19 of the bulk plan). It
takes the hunt out of the Hunts list and keeps the record, its events and
its findings. A hunt that still runs or still investigates its findings is
skipped with the reason ``running``. Restore puts an archived hunt back.
Delete stays an admin action of its own route with the audit record
``hunt_deleted``.

The filter of a preview selects the hunts that started in the window, by
the clock of ``GET /hunts`` (``created_at``), and the archived hunts when
``archived`` is true. ``seen`` is the status of the hunt as the page read
it.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from soc_ai.store import archive as archive_store
from soc_ai.store import hunts as hunt_svc
from soc_ai.store.models import Hunt
from soc_ai.webui.bulk_handlers._archive import ArchiveMixin
from soc_ai.webui.bulk_verbs import BulkFilter, ItemType, Target, register

# The skip of a hunt that still runs.
SKIP_RUNNING = "running"

# The longest title of a sample row.
_TITLE_MAX = 160


def _title(hunt: Hunt) -> str:
    """The title of a hunt row, as the Hunts page names the hunt.

    A lead hunt reads "Lead 21 hunt: 10.99.0.20". Another title shows whole,
    or as its first whole sentence when it is long. The row read the
    objective cut in the middle of a sentence, and the console never cuts a
    sentence (range test of 2026-12-21, CHAT2-15).
    """
    from soc_ai.hunting.hunt_words import first_sentence, hunt_title  # noqa: PLC0415 - lazy

    text = " ".join(hunt_title(str(hunt.objective or "")).split())
    if not text:
        return f"Hunt {hunt.id}"
    if len(text) <= _TITLE_MAX:
        return text
    return first_sentence(text) or text


class HuntHandler(ArchiveMixin):
    """Archive and restore of hunts."""

    item_type: ItemType = "hunt"
    # The filter takes the window and the archive flag only (bulk_verbs.filter_gap).
    filter_fields: frozenset[str] = frozenset()

    def __init__(self) -> None:
        super().__init__(Hunt)

    def seen_of(self, row: Any) -> str | None:
        return str(row.status)

    def skip_reason(self, row: Any) -> str | None:
        return SKIP_RUNNING if row.status in hunt_svc.OPEN_STATUSES else None

    def skip_hint(self, reason: str) -> str | None:
        if reason == SKIP_RUNNING:
            return "The hunt still runs. Archive it after it ends."
        return super().skip_hint(reason)

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]:
        async with state.db_sessionmaker() as db:
            if ids is not None:
                keys = archive_store.ids_for(Hunt, ids)
                hunts: list[Hunt] = []
                for at in range(0, len(keys), archive_store.WRITE_CHUNK):
                    chunk = keys[at : at + archive_store.WRITE_CHUNK]
                    hunts.extend((await db.scalars(select(Hunt).where(Hunt.id.in_(chunk)))).all())
                hunts.sort(key=lambda h: (h.created_at, h.id), reverse=True)
            else:
                stmt = select(Hunt).order_by(Hunt.created_at.desc(), Hunt.id.desc())
                cond = archive_store.archived_cond(Hunt, "only" if flt.archived else "exclude")
                if cond is not None:
                    stmt = stmt.where(cond)
                since, until = flt.window()
                if since is not None:
                    stmt = stmt.where(Hunt.created_at >= since)
                if until is not None:
                    stmt = stmt.where(Hunt.created_at <= until)
                hunts = list((await db.scalars(stmt)).all())
        return [Target("hunt", str(h.id), None, _title(h), h.created_at) for h in hunts]


register(HuntHandler())

__all__ = ["SKIP_RUNNING", "HuntHandler"]
