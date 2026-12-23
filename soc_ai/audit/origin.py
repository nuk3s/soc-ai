"""The origin of a write: the chat proposal or the bulk press that caused it.

Two context variables. The confirm route of a chat card sets
:data:`CHAT_ORIGIN` to the proposal id, and the bulk engine sets
:data:`BULK_PRESS` to the press id. An inner route that the press replays
in process runs in a copy of the context, so it reads the same values.
:meth:`soc_ai.audit.logger.AuditLogger.log` stamps them on each record as
``via_chat_proposal`` and ``via_bulk_press``, before the hash of the chain.

The variables live here, in a module with no imports of the app, so the audit
logger can read them with no import cycle. :mod:`soc_ai.webui.inproc`
exports the same objects.
"""

from __future__ import annotations

from contextvars import ContextVar

# The id of the chat proposal whose press caused the write. None outside a press.
CHAT_ORIGIN: ContextVar[int | None] = ContextVar("soc_ai_chat_origin", default=None)
# The id of the bulk press that caused the write. None outside a press.
BULK_PRESS: ContextVar[int | None] = ContextVar("soc_ai_bulk_press", default=None)

__all__ = ["BULK_PRESS", "CHAT_ORIGIN"]
