"""The archive state of investigations, hunts, leads and campaigns (migration 0080).

The archive takes a record out of Needs you and out of the default lists.
It changes no verdict, no resolution and no decision, and it writes nothing
to Security Onion. Four columns on each of the four tables hold it:
``archived_at``, ``archived_by``, ``archive_reason`` and
``archive_press_id``.

Read rules:

* :func:`not_archived` is the predicate of a live record. A list reader and
  a Needs you reader add it. A campaign returns from the archive on new
  activity, so its form reads ``last_event > archived_at`` too.
* :func:`archived_cond` maps the ``archived`` parameter of a list reader to
  a predicate: ``exclude`` (the default) keeps the live rows, ``only`` keeps
  the archived rows, ``include`` keeps both.
* An evidence reader keeps archived rows and adds no predicate:
  ``prior_outcomes``, ``earlier_verdicts``, the rule prior,
  ``superseded_sql``, the verdict counts and the campaign engine.

Writes: :func:`archive` and :func:`restore` are compare-and-set UPDATE
statements, so two presses that share ids write each id once.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator, Sequence
from typing import Any, Literal

from sqlalchemy import ColumnElement, and_, or_, update
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store.auth import utcnow
from soc_ai.store.models import Campaign, Hunt, Investigation, Lead

_LOGGER = logging.getLogger(__name__)

ArchivedMode = Literal["exclude", "only", "include"]
"""The ``archived`` parameter of a list reader."""

ARCHIVED_MODES: tuple[ArchivedMode, ...] = ("exclude", "only", "include")

# The models that hold the archive state.
ARCHIVABLE: tuple[type[Any], ...] = (Investigation, Hunt, Lead, Campaign)

# The ids of one UPDATE statement.
WRITE_CHUNK = 500
# A 64-bit number has at most 19 digits. A longer id names no row.
_MAX_INT_DIGITS = 19


def _check_model(model: Any) -> None:
    if model not in ARCHIVABLE:
        raise ValueError(f"{getattr(model, '__name__', model)!r} holds no archive state")


def not_archived(model: Any) -> ColumnElement[bool]:
    """The predicate of a row that is not archived.

    A campaign returns from the archive on new activity: the row is live
    when ``archived_at`` is NULL, or when ``last_event`` is later than
    ``archived_at``. A rebuild with no new event and no new member keeps the
    archive. A rebuild that gives the campaign a new held member clears its
    archive, because the event of that member can be older than the archive
    (``soc_ai.campaigns.service._return_on_new_member``). The other three
    types read ``archived_at IS NULL``. A lead clears its archive when the
    store attaches a new observation or an observation of the lead fires
    again (:func:`soc_ai.store.leads.clear_archive`), and a new
    investigation is a new row.
    """
    _check_model(model)
    if model is Campaign:
        return or_(Campaign.archived_at.is_(None), Campaign.last_event > Campaign.archived_at)
    live: ColumnElement[bool] = model.archived_at.is_(None)
    return live


def is_archived(model: Any) -> ColumnElement[bool]:
    """The predicate of an archived row: the negation of :func:`not_archived`."""
    _check_model(model)
    if model is Campaign:
        return and_(Campaign.archived_at.is_not(None), Campaign.last_event <= Campaign.archived_at)
    archived: ColumnElement[bool] = model.archived_at.is_not(None)
    return archived


def archived_cond(model: Any, mode: ArchivedMode) -> ColumnElement[bool] | None:
    """The predicate of the ``archived`` parameter of a list reader, or None for ``include``."""
    if mode == "exclude":
        return not_archived(model)
    if mode == "only":
        return is_archived(model)
    if mode == "include":
        _check_model(model)
        return None
    raise ValueError(f"unknown archived mode {mode!r}")


def row_is_archived(row: Any) -> bool:
    """Whether one loaded row is archived, by the read rule of its type."""
    at = getattr(row, "archived_at", None)
    if at is None:
        return False
    if isinstance(row, Campaign):
        return not (row.last_event is not None and row.last_event > at)
    return True


def archive_state(row: Any) -> dict[str, Any] | None:
    """The archive state of one row for an answer: ``{at, by, reason, press_id}``, or None."""
    if not row_is_archived(row):
        return None
    return {
        "at": row.archived_at,
        "by": row.archived_by,
        "reason": row.archive_reason,
        "press_id": row.archive_press_id,
    }


def ids_for(model: Any, ids: Iterable[Any]) -> list[Any]:
    """The ids in the type of the primary key, without repeats. A bad id is left out."""
    numeric = model in (Lead, Campaign)
    out: list[Any] = []
    seen: set[Any] = set()
    for raw in ids:
        if numeric:
            text = str(raw).strip()
            if not (text.isascii() and text.isdigit()) or len(text) > _MAX_INT_DIGITS:
                continue
            key: Any = int(text)
        else:
            key = str(raw)
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def _chunks(items: Sequence[Any], size: int = WRITE_CHUNK) -> Iterator[Sequence[Any]]:
    for at in range(0, len(items), size):
        yield items[at : at + size]


async def archive(
    db: AsyncSession,
    model: Any,
    ids: Iterable[Any],
    *,
    by: str,
    reason: str,
    press_id: int,
) -> list[Any]:
    """Archive the rows of ``ids`` that are not archived. Returns the ids written.

    One compare-and-set UPDATE for each chunk of :data:`WRITE_CHUNK` ids, with
    :func:`not_archived` in the WHERE clause. Two presses that share ids
    therefore write each id once: on PostgreSQL the second UPDATE waits for
    the row lock and reads the row again. An id that names no row, or a row
    that is archived, is not in the answer. A campaign that returned from the
    archive on new activity is live, so a second archive writes it again.

    The write keeps ``leads.updated_at``: an archive is no change of the lead.
    The function commits.
    """
    _check_model(model)
    keys = ids_for(model, ids)
    if not keys:
        return []
    values: dict[str, Any] = {
        "archived_at": utcnow(),
        "archived_by": by[:64],
        "archive_reason": reason[:255],
        "archive_press_id": press_id,
    }
    if model is Lead:
        values["updated_at"] = Lead.updated_at
    written: list[Any] = []
    for chunk in _chunks(keys):
        result = await db.execute(
            update(model)
            .where(model.id.in_(list(chunk)), not_archived(model))
            .values(**values)
            .returning(model.id)
            .execution_options(synchronize_session=False)
        )
        written.extend(result.scalars().all())
    await db.commit()
    return written


async def restore(
    db: AsyncSession,
    model: Any,
    *,
    ids: Sequence[Any] | None = None,
    press_id: int | None = None,
    by: str,
) -> list[Any]:
    """Restore archived rows by id, by press, or both. Returns the ids written.

    With ``press_id``, only the rows that the press archived come back, so
    the undo of a press cannot restore a row that a later press archived.
    The write clears the four columns in one statement, so a row is archived
    or not, and never half of each. A row that is not archived is not in the
    answer. The function commits. ``by`` names the operator for the log: the
    audit record of the press holds the ids.
    """
    _check_model(model)
    if ids is None and press_id is None:
        raise ValueError("restore needs ids or a press id")
    conds: list[Any] = [model.archived_at.is_not(None)]
    if press_id is not None:
        conds.append(model.archive_press_id == press_id)
    values: dict[str, Any] = {
        "archived_at": None,
        "archived_by": None,
        "archive_reason": None,
        "archive_press_id": None,
    }
    if model is Lead:
        values["updated_at"] = Lead.updated_at
    batches: list[list[Any] | None]
    if ids is None:
        batches = [None]
    else:
        keys = ids_for(model, ids)
        batches = [list(chunk) for chunk in _chunks(keys)]
    written: list[Any] = []
    for chunk in batches:
        where = [*conds] if chunk is None else [*conds, model.id.in_(chunk)]
        result = await db.execute(
            update(model)
            .where(*where)
            .values(**values)
            .returning(model.id)
            .execution_options(synchronize_session=False)
        )
        written.extend(result.scalars().all())
    await db.commit()
    if written:
        _LOGGER.info(
            "archive: %s restored %d %s rows (press %s)",
            by,
            len(written),
            model.__tablename__,
            press_id,
        )
    return written


__all__ = [
    "ARCHIVABLE",
    "ARCHIVED_MODES",
    "WRITE_CHUNK",
    "ArchivedMode",
    "archive",
    "archive_state",
    "archived_cond",
    "ids_for",
    "is_archived",
    "not_archived",
    "restore",
    "row_is_archived",
]
