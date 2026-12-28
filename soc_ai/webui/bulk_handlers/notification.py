"""The bulk verbs of one item type: Notification.

Dismiss is the only bulk verb of a notification (decision 19 of the bulk
plan). A dismissal is server state for each operator, in the table
``notification_states`` (:mod:`soc_ai.store.notification_states`). It
follows the operator to each browser, and it hides the row from no other
operator. The undo of a press restores only the dismissals of that press.

A notification is no record of the store: ``GET /notifications`` builds
each row from the store and the health state at the read. An id is the
``id`` of such a row, for example ``inv:<id>`` or ``dep-down:<name>:<time>``.

* A selection of ids keeps each id of at most 128 characters. A row that the
  server marks undismissible is left out: the unread shadow hits and the
  count of more leads have their own Mark read, and a broken audit chain
  must not leave the bell from one press.
* The filter of a preview selects the dismissible rows of the list whose
  moment (``at``) is in the window. The rows come from the builder of
  ``GET /notifications`` with its largest limit and ``events_only``, as the
  bell and the page read it: the lead rows and the shadow hit rows are a
  count of Needs you, and no press of the window takes them. A row with no
  moment states a condition now, so it is in each window that ends now or
  later.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import AsyncIterator
from contextvars import ContextVar
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from starlette.requests import Request

from soc_ai.store import notification_states
from soc_ai.store.notification_states import NOTIFICATION_ID_MAX
from soc_ai.webui import bulk_verbs as _engine
from soc_ai.webui.bulk_handlers._archive import SKIP_CHANGED
from soc_ai.webui.bulk_verbs import (
    BulkFilter,
    BulkRefusal,
    ItemResult,
    ItemType,
    Plan,
    PressCtx,
    PressStopped,
    Target,
    Verb,
    register,
)

_LOGGER = logging.getLogger(__name__)

# The skip of an id that the operator dismissed before.
SKIP_DISMISSED = "dismissed"

# The ids of the rows that no press dismisses, by their prefix. The shadow
# hits and the count of more leads are read state of their own. A broken
# audit chain is dismissible only for some findings, and the list says which.
_NEVER_DISMISSIBLE = ("shadow-hit:", "lead-more")
_AUDIT_CHAIN_PREFIX = "audit-chain-break:"

# The ids of one store write.
_CHUNK = 500

_HINTS = {
    SKIP_DISMISSED: "You dismissed this notification before.",
    SKIP_CHANGED: "The dismissal changed after the press. soc-ai left it.",
}
_HINT_UNAVAILABLE = (
    "soc-ai could not read the notifications of the window. Select the notifications "
    "on the page, or try again."
)


def _bound(value: datetime | None) -> datetime | None:
    """A naive UTC bound as an aware time, for the builder of the list."""
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _moment(row: Any) -> datetime | None:
    raw = getattr(row, "at", None)
    if not isinstance(raw, str) or not raw:
        return None
    try:
        found = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return found if found.tzinfo is not None else found.replace(tzinfo=UTC)


def _stand_in_request(state: Any, operator: str | None) -> Request:
    """A request with no credential that holds the app state, for the builder of the list.

    The rows of ``GET /notifications`` come from the store and the health
    state of the app. ``operator`` names the person of the preview: the list
    leaves out the rows that this person dismissed before it counts to its
    limit. The list counted them, so a preview of a window with 260 rows named
    200 rows, the same ones after each press (visual dogfood, SS-04).
    """
    from soc_ai.api.webui.routes_meta import NOTIF_OPERATOR_SCOPE  # noqa: PLC0415 - cycle

    scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/notifications",
        "raw_path": b"/api/v1/notifications",
        "query_string": b"",
        "headers": [],
        "app": SimpleNamespace(state=state),
        NOTIF_OPERATOR_SCOPE: operator,
    }
    return Request(scope)


async def window_rows(state: Any, since: datetime | None, until: datetime | None) -> list[Any]:
    """The rows of ``GET /notifications`` with the largest limit, in the window.

    The rows are the ones that the operator of the preview did not dismiss.

    The read is the read of the bell and the page: ``events_only``, so the
    lead rows and the shadow hit rows stay out. The console states them as
    counts of Needs you, and a press of the window took rows that no surface
    showed (review of lane D, finding 2). A row is in the window when its
    moment is in it. A row with no moment is in when the window ends now or
    later. Raises :class:`BulkRefusal` (503 ``notifications_unavailable``)
    when the list cannot be read.
    """
    from soc_ai.api.webui import routes_meta  # noqa: PLC0415 - cycle

    build = routes_meta.list_notifications
    offered = inspect.signature(build).parameters
    kwargs: dict[str, Any] = {
        "limit": routes_meta.NOTIF_MAX_LIMIT,
        "events_only": True,
        "after": None,
    }
    if "since" in offered:
        kwargs["since"] = _bound(since)
    if "until" in offered:
        kwargs["until"] = _bound(until)
    try:
        rows = await build(_stand_in_request(state, _preview_operator()), **kwargs)
    except Exception as exc:  # the press needs the list, and a wrong list is worse
        _LOGGER.warning("bulk notifications: the list could not be read: %r", exc)
        raise BulkRefusal(503, "notifications_unavailable", _HINT_UNAVAILABLE) from exc
    lo, hi = _bound(since), _bound(until)
    now = datetime.now(UTC)
    out: list[Any] = []
    for row in rows:
        at = _moment(row)
        if at is None:
            # A row with no moment states a condition now: it is in each
            # window that ends now or later.
            if hi is None or hi >= now:
                out.append(row)
            continue
        if (lo is None or at >= lo) and (hi is None or at <= hi):
            out.append(row)
    return out


def _preview_operator() -> str | None:
    """The operator of the preview that plans now, when the engine names one.

    The engine names the operator in the context variable
    ``bulk_verbs.PREVIEW_BY`` while it resolves and plans. An engine with
    no such variable names nobody, and the plan then counts each target.
    """
    var = getattr(_engine, "PREVIEW_BY", None)
    if not isinstance(var, ContextVar):
        return None
    by = var.get()
    return by if isinstance(by, str) and by else None


async def _dismissed_before(state: Any, targets: list[Target]) -> set[str]:
    """The targets that the operator of the preview dismissed before.

    A failed read gives no id: the press then skips each such id with the
    reason ``dismissed``, and the result states it.
    """
    by = _preview_operator()
    if by is None or not targets:
        return set()
    try:
        async with state.db_sessionmaker() as db:
            return await notification_states.dismissed_ids(db, by, [t.id for t in targets])
    except Exception as exc:  # the count of the plan is the only loss
        _LOGGER.warning("bulk notifications: the dismissals could not be read: %r", exc)
        return set()


def _clean(ids: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in ids:
        text = str(raw)
        if not text or len(text) > NOTIFICATION_ID_MAX or text in seen:
            continue
        if text.startswith(_NEVER_DISMISSIBLE):
            continue
        seen.add(text)
        out.append(text)
    return out


class NotificationHandler:
    """Dismiss of notifications, per operator."""

    item_type: ItemType = "notification"
    # The filter takes the window and the archive flag only (bulk_verbs.filter_gap).
    filter_fields: frozenset[str] = frozenset()

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]:
        if ids is None:
            since, until = flt.window()
            rows = await window_rows(state, since, until)
            return [
                Target("notification", str(row.id), None, str(row.title), _moment(row))
                for row in rows
                if getattr(row, "dismissible", True)
                and not str(row.id).startswith(_NEVER_DISMISSIBLE)
            ]
        wanted = _clean(ids)
        known: dict[str, Any] = {}
        if any(i.startswith(_AUDIT_CHAIN_PREFIX) for i in wanted):
            # The list says which finding of the audit chain an operator may
            # dismiss. When it cannot be read, no such id goes in.
            try:
                known = {str(row.id): row for row in await window_rows(state, None, None)}
            except BulkRefusal:
                known = {}
            wanted = [
                i
                for i in wanted
                if not i.startswith(_AUDIT_CHAIN_PREFIX)
                or (i in known and getattr(known[i], "dismissible", True))
            ]
        out: list[Target] = []
        for notification_id in wanted:
            row = known.get(notification_id)
            title = str(row.title) if row is not None else notification_id
            out.append(Target("notification", notification_id, None, title, _moment(row)))
        return out

    async def plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        if verb != "dismiss":
            return None
        # A row that the operator dismissed before is no part of the count of
        # the button. A second press of a window counted each row of the
        # window again and ended with done 0 (review of lane D, finding 2).
        before = await _dismissed_before(state, targets)
        return Plan(
            verb="dismiss",
            applies=len(targets) - len(before),
            writes_so=False,
            can_undo=True,
            skips=[{"reason": SKIP_DISMISSED, "count": len(before)}] if before else [],
        )

    async def apply(
        self, ctx: PressCtx, verb: Verb, targets: list[Target]
    ) -> AsyncIterator[ItemResult]:
        if verb != "dismiss":
            raise ValueError(f"a notification takes no {verb!r}")
        for at in range(0, len(targets), _CHUNK):
            if ctx.stop.is_set():
                raise PressStopped("stopped")
            chunk = [t.id for t in targets[at : at + _CHUNK]]
            async with ctx.state.db_sessionmaker() as db:
                fresh = set(
                    await notification_states.dismiss(db, ctx.by, chunk, press_id=ctx.press_id)
                )
            for notification_id in chunk:
                if notification_id in fresh:
                    yield ItemResult(
                        "notification",
                        notification_id,
                        "done",
                        undo={"press_id": ctx.press_id, "user": ctx.by},
                    )
                else:
                    yield ItemResult(
                        "notification",
                        notification_id,
                        "skipped",
                        SKIP_DISMISSED,
                        _HINTS[SKIP_DISMISSED],
                    )

    async def undo(
        self, ctx: PressCtx, verb: Verb, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]:
        """Restore the dismissals of the press, for the operator who dismissed them."""
        if verb != "dismiss":
            raise ValueError(f"a notification has no undo of {verb!r}")
        groups: dict[tuple[int | None, str], list[str]] = {}
        for item in done:
            undo = item.undo or {}
            press = undo.get("press_id")
            user = undo.get("user")
            key = (press if isinstance(press, int) else None, str(user or ctx.by))
            groups.setdefault(key, []).append(item.id)
        for (press, user), ids in groups.items():
            for at in range(0, len(ids), _CHUNK):
                if ctx.stop.is_set():
                    raise PressStopped("stopped")
                chunk = ids[at : at + _CHUNK]
                restored: set[str] = set()
                if press is not None:
                    async with ctx.state.db_sessionmaker() as db:
                        restored = set(
                            await notification_states.restore(
                                db, user, notification_ids=chunk, press_id=press
                            )
                        )
                for notification_id in chunk:
                    if notification_id in restored:
                        yield ItemResult("notification", notification_id, "done")
                    else:
                        yield ItemResult(
                            "notification",
                            notification_id,
                            "skipped",
                            SKIP_CHANGED,
                            _HINTS[SKIP_CHANGED],
                        )


register(NotificationHandler())

__all__ = [
    "SKIP_DISMISSED",
    "NotificationHandler",
    "window_rows",
]
