"""``ack_alert`` write tool — acknowledge a SOC alert.

Routes via SO 3.0.0's web-API endpoint ``POST /api/events/ack`` (the same
endpoint the SO web UI uses when the analyst clicks the bell icon on an
alert row). v1 originally aimed at the Connect API ``/connect/event/ack``
which is paywalled and never reachable on an OSS grid; this implementation
uses the always-available web path through Kratos cookie auth.

Body shape (matches the SO web UI's hunt route, ``soc_id`` shortcut):

    POST /api/events/ack
    {
        "searchFilter":    "*",
        "eventFilter":     {"soc_id": "<es-_id>"},
        "dateRange":       "<narrow or wide range, see below>",
        "dateRangeFormat": "YYYY/MM/DD h:mm:ss a",
        "timezone":        "America/New_York",
        "escalate":        false,
        "acknowledge":     true   /* false = un-ack */
    }

The ``soc_id`` shortcut is supported by the SO server because the web UI
uses it whenever the alert detail panel is expanded (the JS sends only
``{soc_id}`` instead of every field). For us, every alert id we
investigate IS its ES ``_id`` (== ``soc_id``), so we always use this
path.

The date range (round 2 of the bulk-chat release). Security Onion searches the
range for the pinned id before it writes, so the range sets the cost of one
acknowledge. A caller that knows the ``@timestamp`` of the alert passes it as
``alert_time``, and the write sends :func:`_so_api.narrow_date_range`: one day
on each side, in the zone of the request. Measured on the range grid on
2026-12-18: a 365-day range took 67 s or timed out, and a 2-day range 0.1 to
2 s. A bulk press of 6 alerts gave 6 read timeouts of 30 s in a row.

When the narrow write answers 400, the write goes again ONCE with the wide
range (:func:`_so_api.wide_date_range`). Security Onion answers one generic
400 for a range that holds no match, so the wide write settles a narrow range
that missed: an acknowledge never matches nothing with no sign. A wide write
that lands after a narrow miss logs a warning and counts in
``socai_ack_narrow_misses_total``, so a narrow range that never matches shows
on a live grid. A write with no time of its alert sends the wide range at
once. A narrow write that gets no answer, or an answer of 401, 403, 429 or
5xx, takes no wide write: a wide search makes a slow grid slower.

Measured on the range grid on 2026-12-19, after the fix: one narrow
acknowledge answered 200 with ``updatedCount`` 1 in 6.2 s with the login,
and Security Onion stated 3.4 s of work. It read the bounds in
America/New_York as written. A second acknowledge of the same alert answered
200 in 0.1 s, so an alert that is acknowledged already takes no wide write
on that grid.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import httpx

from soc_ai.config import Settings
from soc_ai.errors import SoApiError
from soc_ai.metrics import get_metrics
from soc_ai.so_client.auth import SoAuthClient, no_retry_after_400
from soc_ai.tools._registry import tool
from soc_ai.tools._so_api import (
    DATE_RANGE_FORMAT,
    DEFAULT_TIMEZONE,
    narrow_date_range,
    wide_date_range,
)

# ES-style document ids are URL-safe alphanumeric tokens, typically 20-char
# base58 strings or sequential ``alert-NNN`` slugs. Whitespace, braces,
# quotes, or control chars in the id would be injection paths in headers,
# JSON bodies, and audit log entries — reject before any HTTP call.
# Mirror add_case_comment's _CASE_ID_RE guard style (same error type and
# message shape).
_EVENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")

# Scope filter for the ack. Security Onion ANDs this with the ``eventFilter``
# pin, so anything narrower than "everything" silently excludes alerts that do
# not match it. This used to be the literal ``tags:alert``, which held only
# while every alert soc-ai could show carried Security Onion's own tag. Elastic
# Defend endpoint alerts do not: Elastic's package pipeline writes them, they
# never reach the tag-deriving pipeline, and they carry ``event.kind:alert``
# instead.
#
# Measured on a live SO 3.x grid on 2026-09-05, one variable changed per probe,
# same session and same auth:
#   tags:alert + soc_id=<sigma alert, tagged>    -> 200, updatedCount 1
#   tags:alert + soc_id=<Defend endpoint alert>  -> 400, still unacknowledged
#   *          + soc_id=<Defend endpoint alert>  -> 200, updatedCount 1
# The last probe ran over a window holding roughly fifteen documents and still
# updated exactly one, which is the evidence that the pin, not the scope, is
# what narrows the write.
#
# Deliberately NOT derived from ``webui_alerts_query``: the feed unions that
# setting with other sources, so a feed-visible alert can miss it, and a grid
# whose operator narrowed the setting would get a narrowed ack scope with it.
# Leaning on the pin is safe because ``_EVENT_ID_RE`` rejects an empty or
# malformed id before any HTTP call, so an ack can never go out unpinned.
_ACK_SCOPE_FILTER = "*"

_LOGGER = logging.getLogger(__name__)


# The answer of a narrow write that sends the write again with the wide range.
_NO_MATCH_STATUS = httpx.codes.BAD_REQUEST


def _ack_body(alert_id: str, date_range: str, timezone: str) -> dict[str, Any]:
    return {
        "searchFilter": _ACK_SCOPE_FILTER,
        "eventFilter": {"soc_id": alert_id},
        "dateRange": date_range,
        "dateRangeFormat": DATE_RANGE_FORMAT,
        "timezone": timezone,
        "escalate": False,
        "acknowledge": True,
    }


def _refusal(resp: httpx.Response) -> SoApiError:
    detail = f"ack_alert returned {resp.status_code}: {resp.text[:300]}"
    if resp.status_code == httpx.codes.BAD_REQUEST:
        # SO 3.0 returns this same generic 400 for an expired srv-token
        # (CSRF), a zero-match event filter, and an already-acknowledged
        # alert alike — the body does not distinguish them.
        detail += (
            " (note: SO 3.0 returns this generic 400 for expired srv-token, "
            "zero-match filter, or already-acknowledged alerts alike)"
        )
    return SoApiError(detail, status_code=resp.status_code, url="/api/events/ack")


@tool(read_only=False, description="Acknowledge a SOC alert. Optional comment.")
async def ack_alert(
    alert_id: str,
    comment: str | None = None,
    *,
    alert_time: str | None = None,
    auth: SoAuthClient,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """POST /api/events/ack with the alert id; mark the alert acknowledged.

    Returns ``{"alert_id": ..., "acknowledged": true, "raw": <api-response>}``
    on 2xx, or raises :class:`SoApiError` on 4xx/5xx. ``comment`` is accepted
    for caller convenience but the SO 3.0.0 ack endpoint has no comment field,
    so it never reaches the SO record. When a comment is supplied the result
    also carries ``"comment_persisted": False`` so the caller is not left
    believing SO now holds that context — only soc-ai's own audit trail records
    the intended comment.

    ``alert_time`` is the ``@timestamp`` of the alert as an ISO string, from
    the grid or the store. The write then sends the narrow range first (module
    note). ``date_range`` of the result names the range of the write that
    landed: ``narrow`` or ``wide``. The time only narrows the search: the
    ``soc_id`` pin alone picks the document, so a wrong time costs one wide
    write and never reaches another alert.
    """
    if not _EVENT_ID_RE.match(alert_id):
        raise ValueError(
            f"invalid alert_id {alert_id!r}: expected an ES-style id matching "
            r"[A-Za-z0-9_-]{8,128}"
        )
    timezone = settings.so_timezone if settings is not None else DEFAULT_TIMEZONE
    narrow = narrow_date_range(alert_time, timezone)
    used = "narrow"
    resp: httpx.Response | None = None
    if narrow is not None:
        resp = await auth.request(
            "POST", "/api/events/ack", json=_ack_body(alert_id, narrow, timezone)
        )
        if resp.status_code == _NO_MATCH_STATUS:
            _LOGGER.info(
                "ack_alert: the narrow range of %s matched no open alert; "
                "the write goes again once with the wide range",
                alert_id,
            )
            resp = None
    if resp is None:
        used = "wide"
        body = _ack_body(alert_id, wide_date_range(zone=timezone), timezone)
        if narrow is None:
            resp = await auth.request("POST", "/api/events/ack", json=body)
        else:
            # The fallback goes once on the wire. The auth client sent the
            # narrow write again after its 400 with a new srv-token, so the
            # 400 of this write is a real answer and takes no retry.
            with no_retry_after_400():
                resp = await auth.request("POST", "/api/events/ack", json=body)
    if resp.status_code >= httpx.codes.BAD_REQUEST:
        raise _refusal(resp)
    if used == "wide" and narrow is not None:
        # The narrow range missed and the wide range matched. On the range
        # grid an alert that was acknowledged already answered 200, so the
        # narrow 400 was a miss: the time or the zone of the range is wrong.
        # It shows as a warning and a count, because each acknowledge then
        # pays a search of 365 days (Fable review of round 2, lane 2).
        _LOGGER.warning(
            "ack_alert: the narrow range %s in the zone %s matched no alert %s, and the "
            "wide range acknowledged it. Check the time of the alert and the zone of "
            "Security Onion.",
            narrow,
            timezone,
            alert_id,
        )
        await get_metrics().record_ack_narrow_miss()

    parsed: Any = None
    if resp.content:
        try:
            parsed = resp.json()
        except ValueError:
            parsed = None

    result: dict[str, Any] = {
        "alert_id": alert_id,
        "acknowledged": True,
        "raw": parsed,
        "date_range": used,
    }
    if comment is not None:
        # SO 3.0.0's ack endpoint has no comment field, so the supplied comment
        # never lands in the SO record. Flag that explicitly rather than letting
        # the caller assume it persisted (only the audit trail keeps the intent).
        result["comment_persisted"] = False
    return result
