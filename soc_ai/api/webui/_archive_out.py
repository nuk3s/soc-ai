"""The archive state of one record, as a read route answers it.

A read of one investigation or one campaign, and each row of the Archived
view of a list, carry ``archived``: when, by whom and why the record went to
the archive, or null. Archive takes a record out of Needs you and out of the
default lists. It changes no verdict and no decision, and Restore puts the
record back (:mod:`soc_ai.store.archive`).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from soc_ai.api.webui._shared import _iso_z
from soc_ai.store import archive as archive_store


class ArchiveStateOut(BaseModel):
    """The archive state of one record. A record that is not archived answers null."""

    at: str
    by: str | None = None
    reason: str | None = None


def archive_out(row: Any) -> ArchiveStateOut | None:
    """The archive state of one row for an answer, or None when it is not archived.

    A campaign with an event after its archive is live again, by the read
    rule of :func:`soc_ai.store.archive.row_is_archived`.
    """
    state = archive_store.archive_state(row)
    if state is None:
        return None
    return ArchiveStateOut(at=_iso_z(state["at"]) or "", by=state["by"], reason=state["reason"])


__all__ = ["ArchiveStateOut", "archive_out"]
