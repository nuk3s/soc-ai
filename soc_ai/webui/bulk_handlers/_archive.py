"""The archive and the restore of one model, for the handlers of the bulk verbs.

:class:`ArchiveMixin` gives a handler the plan, the work and the undo of the
verbs ``archive`` and ``restore`` on one of the four models that hold the
archive state (:mod:`soc_ai.store.archive`). A handler of a type calls
``super().__init__(Model)`` and keeps its own ``resolve``. It routes the
verbs ``archive`` and ``restore`` of its ``plan``, ``apply`` and ``undo`` to
:meth:`archive_plan`, :meth:`apply_archive` and :meth:`undo_archive`, or it
inherits ``apply`` and ``undo`` as they are.

Two hooks change the work for one type:

* :meth:`ArchiveMixin.skip_reason` names why a row is not archived, for
  example ``running`` for an investigation or a hunt that still runs.
* :meth:`ArchiveMixin.seen_of` gives the state of a row that the page
  showed. A target whose ``seen`` differs at the press is skipped with the
  reason ``changed``.

The work opens one store session for each chunk of
:data:`soc_ai.store.archive.WRITE_CHUNK` ids and holds none between chunks.
It reads Stop between chunks. An archive writes nothing to Security Onion.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import AsyncIterator, Sequence
from typing import Any

from sqlalchemy import select

from soc_ai.store import archive as archive_store
from soc_ai.webui.bulk_verbs import (
    BulkFilter,
    ItemResult,
    ItemType,
    Plan,
    PressCtx,
    PressStopped,
    Target,
    Verb,
    preview_read,
)

# The reasons of a skip, as the console and the result read them.
SKIP_GONE = "gone"
SKIP_CHANGED = "changed"
SKIP_ARCHIVED = "archived"
SKIP_NOT_ARCHIVED = "not_archived"

# The archive reason of a press that sent none.
DEFAULT_REASON = "other"

_HINTS = {
    SKIP_GONE: "The record is gone from the store.",
    SKIP_CHANGED: "The record changed after the page loaded. soc-ai left it.",
    SKIP_ARCHIVED: "The record is archived already.",
    SKIP_NOT_ARCHIVED: "The record is not archived.",
}


class ArchiveMixin:
    """``archive`` and ``restore`` of one model, for a bulk handler."""

    item_type: ItemType

    def __init__(self, model: Any) -> None:
        self.model = model

    def skip_reason(self, row: Any) -> str | None:
        """Why the archive leaves ``row``, or None. The default leaves no row."""
        return None

    def seen_of(self, row: Any) -> str | None:
        """The state of ``row`` that the page showed, or None to skip the check."""
        return None

    def skip_hint(self, reason: str) -> str | None:
        """The sentence of a skip reason, for the console."""
        return _HINTS.get(reason)

    async def rows_of(self, state: Any, ids: Sequence[str]) -> dict[str, Any]:
        """The rows of ``ids`` that exist, by the id as text. One session, closed on return.

        A preview reads them once for the plans of its verbs (``preview_read``).
        """
        keys = archive_store.ids_for(self.model, ids)
        if not keys:
            return {}

        async def read() -> dict[str, Any]:
            out: dict[str, Any] = {}
            async with state.db_sessionmaker() as db:
                for at in range(0, len(keys), archive_store.WRITE_CHUNK):
                    chunk = keys[at : at + archive_store.WRITE_CHUNK]
                    rows = await db.scalars(select(self.model).where(self.model.id.in_(chunk)))
                    out.update({str(row.id): row for row in rows.all()})
            return out

        found: dict[str, Any] = await preview_read(("rows", self.model.__name__, tuple(keys)), read)
        return dict(found)

    def _why_not(self, verb: Verb, target: Target, row: Any | None) -> str | None:
        """The skip reason of one target, or None when the verb changes it."""
        if row is None:
            return SKIP_GONE
        if target.seen is not None:
            now = self.seen_of(row)
            if now is not None and now != target.seen:
                return SKIP_CHANGED
        archived = archive_store.row_is_archived(row)
        if verb == "archive":
            if archived:
                return SKIP_ARCHIVED
            return self.skip_reason(row)
        return None if archived else SKIP_NOT_ARCHIVED

    async def archive_plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        """The plan of ``archive`` or ``restore`` on the targets. None for another verb.

        A preview reads the rows once. ``applies`` counts the targets that the
        verb changes, and each other target is a skip with its reason. An
        archive has an undo, and a restore has none: archive the records again.
        """
        if verb not in ("archive", "restore"):
            return None
        rows = await self.rows_of(state, [t.id for t in targets])
        skips: Counter[str] = Counter()
        applies = 0
        for target in targets:
            # The page state is no reason to skip at the preview: the preview
            # reads the store now, and the press compares the state again.
            why = self._why_not(
                verb, Target(target.type, target.id, None, "", None), rows.get(target.id)
            )
            if why is None:
                applies += 1
            else:
                skips[why] += 1
        return Plan(
            verb=verb,
            applies=applies,
            writes_so=False,
            can_undo=verb == "archive",
            skips=[{"reason": reason, "count": n} for reason, n in sorted(skips.items())],
        )

    async def apply_archive(
        self, ctx: PressCtx, verb: Verb, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        """Archive or restore the targets. One result for each target.

        The targets that changed, that are gone or that the verb does not
        change are skipped first. The writes then go in chunks, and Stop ends
        the work between two chunks (:class:`PressStopped`). A row that
        another press took between the read and the write is skipped.
        """
        if verb not in ("archive", "restore"):
            raise ValueError(f"ArchiveMixin does not apply {verb!r}")
        rows = await self.rows_of(ctx.state, [t.id for t in targets])
        eligible: list[Target] = []
        for target in targets:
            why = self._why_not(verb, target, rows.get(target.id))
            if why is None:
                eligible.append(target)
            else:
                yield ItemResult(target.type, target.id, "skipped", why, self.skip_hint(why))
        for at in range(0, len(eligible), archive_store.WRITE_CHUNK):
            if ctx.stop.is_set():
                raise PressStopped("stopped")
            chunk = eligible[at : at + archive_store.WRITE_CHUNK]
            ids = [t.id for t in chunk]
            async with ctx.state.db_sessionmaker() as db:
                if verb == "archive":
                    written = await archive_store.archive(
                        db,
                        self.model,
                        ids,
                        by=ctx.by,
                        reason=ctx.reason or DEFAULT_REASON,
                        press_id=ctx.press_id,
                    )
                else:
                    written = await archive_store.restore(db, self.model, ids=ids, by=ctx.by)
            landed = {str(w) for w in written}
            lost = SKIP_ARCHIVED if verb == "archive" else SKIP_NOT_ARCHIVED
            for target in chunk:
                if target.id in landed:
                    undo = {"press_id": ctx.press_id} if verb == "archive" else None
                    yield ItemResult(target.type, target.id, "done", undo=undo)
                else:
                    yield ItemResult(target.type, target.id, "skipped", lost, self.skip_hint(lost))

    async def undo_archive(
        self, ctx: PressCtx, verb: Verb, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]:
        """Reverse an archive press: restore the rows that this press archived.

        The restore reads ``archive_press_id``, so a row that a later press
        archived again stays archived and is skipped with ``changed``. A
        restore press has no undo.
        """
        if verb != "archive":
            raise ValueError(f"ArchiveMixin has no undo of {verb!r}")
        by_press: dict[int | None, list[ItemResult]] = {}
        for item in done:
            press = (item.undo or {}).get("press_id")
            by_press.setdefault(press if isinstance(press, int) else None, []).append(item)
        for press, items in by_press.items():
            for at in range(0, len(items), archive_store.WRITE_CHUNK):
                if ctx.stop.is_set():
                    raise PressStopped("stopped")
                chunk = items[at : at + archive_store.WRITE_CHUNK]
                if press is None:
                    for item in chunk:
                        yield ItemResult(
                            item.type,
                            item.id,
                            "skipped",
                            SKIP_CHANGED,
                            self.skip_hint(SKIP_CHANGED),
                        )
                    continue
                async with ctx.state.db_sessionmaker() as db:
                    written = await archive_store.restore(
                        db, self.model, ids=[i.id for i in chunk], press_id=press, by=ctx.by
                    )
                landed = {str(w) for w in written}
                for item in chunk:
                    if item.id in landed:
                        yield ItemResult(item.type, item.id, "done")
                    else:
                        yield ItemResult(
                            item.type,
                            item.id,
                            "skipped",
                            SKIP_CHANGED,
                            self.skip_hint(SKIP_CHANGED),
                        )

    async def plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        return await self.archive_plan(state, verb, targets, flt)

    def apply(self, ctx: PressCtx, verb: Verb, targets: list[Target]) -> AsyncIterator[ItemResult]:
        return self.apply_archive(ctx, verb, targets)

    def undo(self, ctx: PressCtx, verb: Verb, done: list[ItemResult]) -> AsyncIterator[ItemResult]:
        return self.undo_archive(ctx, verb, done)


__all__ = [
    "DEFAULT_REASON",
    "SKIP_ARCHIVED",
    "SKIP_CHANGED",
    "SKIP_GONE",
    "SKIP_NOT_ARCHIVED",
    "ArchiveMixin",
]
