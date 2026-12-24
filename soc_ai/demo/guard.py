"""Demo-mode egress refusal. Every outbound-client constructor calls
``assert_egress_allowed`` first, so zero egress holds by construction —
per docs/dev/superpowers/specs/2026-07-12-demo-site-design.md."""

from __future__ import annotations

import ipaddress
import os
import sqlite3
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from soc_ai.demo import limits

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}

# Truthy env spellings for the ambient fallback (mirrors pydantic's bool coercion).
_TRUTHY = {"1", "true", "yes", "on", "t", "y"}

# The hint of each 403 ``demo_mode`` that a write gets. One sentence for the
# middleware and for the routes that check the flag themselves. An analyst
# reads it, so it says "investigations", never "runs" (owner rule).
DEMO_READ_ONLY_HINT = "The demo is read-only. It replays stored investigations. This action is off."

# The hint of the 403 ``demo_mode`` for an alert that the demo holds no
# recording of. The alert is on the Alerts page, so the 404 "not on the grid"
# of a live deployment is false here. The page of the alert can show a stored
# investigation with the chip "recorded investigation", so the hint does not say
# that the demo has no recording.
DEMO_NO_RECORDING_HINT = (
    "The demo cannot replay this investigation. A live deployment starts a new investigation."
)

# ── Words of the interactive demo ───────────────────────────────────────────
# The two hints above belong to the demo with SOC_AI_DEMO_COPIES=0. The words
# below belong to the demo with copies. Each hint of a refusal starts with "The
# demo", because the console finds a demo refusal by these words
# (``isDemoSentence`` in frontend/src/lib/demo.tsx).

# An action that is on no open route (soc_ai/demo/open_routes.py).
DEMO_CLOSED_ACTION_HINT = "The demo does not support this action. A live deployment runs it."
# An admin read (``require_admin_api``).
DEMO_ADMIN_OFF_HINT = "The demo does not show the admin settings."
# An alert that is not in the sample data.
DEMO_NO_ALERT_HINT = "The demo does not have this alert."
# The answer to a chat question that has no recorded answer.
DEMO_NO_ANSWER_TEXT = (
    "The demo has no recorded answer to this question. Choose a suggested question. "
    "A live deployment asks your model and your grid."
)
# The reason of the tool that proposes a chat card.
DEMO_NO_CARD_HINT = "The demo gives no action cards. Use the buttons of the page."
# The state "ended" of a copy. The console shows it as a note. It is no refusal.
DEMO_COPY_ENDED_NOTE = "Your copy ended. The demo shows the sample data again."

# The page in place of a page of the console, when the demo has no place for the request.
DEMO_BUSY_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>The demo is busy</title>
</head>
<body>
<h1>The demo is busy</h1>
<p>Load the page again in {seconds} seconds.</p>
</body>
</html>
"""


@dataclass(frozen=True)
class DemoRefusal:
    """One refusal of the interactive demo: the status, the reason and the hint."""

    status: int
    reason: str
    hint: str
    # The value of the Retry-After header, in seconds. None sends no header.
    retry_after: int | None = None

    def content(self) -> dict[str, dict[str, str]]:
        """The body, in the shape of each refusal of the API."""
        return {"detail": {"reason": self.reason, "hint": self.hint}}

    def headers(self) -> dict[str, str]:
        return {} if self.retry_after is None else {"Retry-After": str(self.retry_after)}

    def page(self) -> str:
        """The refusal for a person who loads a page. It asks for no other file."""
        return DEMO_BUSY_PAGE.format(seconds=self.retry_after or 60)


REFUSE_CLOSED = DemoRefusal(403, "demo_mode", DEMO_CLOSED_ACTION_HINT)
REFUSE_COOKIE = DemoRefusal(
    403,
    "demo_cookie",
    "The demo needs a cookie for this action. "
    "Permit cookies for this site and load the page again.",
)
REFUSE_ORIGIN = DemoRefusal(
    403,
    "demo_origin",
    "The demo accepts an action from its own page only. "
    "Open the address of the demo and try again.",
)
REFUSE_ENDED = DemoRefusal(
    409,
    "demo_ended",
    "The demo ended your copy and shows the sample data again. Load the page again.",
)
REFUSE_TOO_LARGE = DemoRefusal(
    413,
    "demo_too_large",
    f"The demo accepts at most {limits.TYPED_TEXT_CHARS:,} characters in one text "
    f"and {limits.WRITE_BODY_BYTES // 1024} KB in one request.",
)
REFUSE_PRESS_SIZE = DemoRefusal(
    413,
    "demo_too_large",
    f"The demo accepts at most {limits.ALERTS_PER_PRESS} alerts in one action. "
    "Select fewer alerts.",
)
REFUSE_LIMIT = DemoRefusal(
    429,
    "demo_limit",
    "The demo stops here, because your copy is at its limit. Reset your copy to continue.",
)
# The count of the visitor goes on after a reset, so this hint offers no reset.
REFUSE_VISITOR_LIMIT = DemoRefusal(
    429,
    "demo_limit",
    "The demo stops here, because you did the most actions that it permits in two hours. "
    "You can still read each page.",
)
REFUSE_RATE = DemoRefusal(
    429,
    "demo_rate",
    "The demo gets too many requests from you. Try again in one minute.",
    retry_after=60,
)
REFUSE_NEW_COPY_RATE = DemoRefusal(
    429,
    "demo_rate",
    f"The demo makes {limits.NEW_COPIES_PER_MINUTE_PER_COOKIE} new copies in one minute "
    "for one visitor. Try again in one minute.",
    retry_after=60,
)
REFUSE_ADDRESS_RATE = DemoRefusal(
    429,
    "demo_rate",
    f"The demo makes {limits.NEW_COPIES_PER_MINUTE_PER_ADDRESS} new copies in one minute "
    "for one network address. Try again in one minute.",
    retry_after=60,
)
REFUSE_BUSY = DemoRefusal(
    429,
    "demo_busy",
    "The demo is busy with other investigations. Try again in one minute.",
    retry_after=60,
)
REFUSE_OWN_BUSY = DemoRefusal(
    429,
    "demo_busy",
    "The demo does one investigation at a time in your copy. Try again when it ends.",
    retry_after=20,
)
REFUSE_ADDRESS_BUSY = DemoRefusal(
    429,
    "demo_busy",
    "The demo does one investigation at a time for one network address. "
    "Try again when the other one ends.",
    retry_after=20,
)
REFUSE_SHARE = DemoRefusal(
    429,
    "demo_busy",
    "The demo still works on your other requests. Try again in a few seconds.",
    retry_after=5,
)
REFUSE_ADDRESS_FULL = DemoRefusal(
    503,
    "demo_full",
    f"The demo keeps {limits.COPIES_PER_ADDRESS} copies for one network address. "
    "You can read each page. Try the action again in a few minutes.",
    retry_after=300,
)
REFUSE_FULL = DemoRefusal(
    503,
    "demo_full",
    "The demo has no free copy now. You can read each page. Try the action again in a few minutes.",
    retry_after=300,
)
REFUSE_OVERLOAD = DemoRefusal(
    503,
    "demo_overload",
    "The demo has too many requests now. Try again in one minute.",
    retry_after=60,
)
REFUSE_SLOW_BODY = DemoRefusal(
    408,
    "demo_overload",
    "The demo did not get the complete request in time. Try the action again.",
)

DEMO_REFUSALS: tuple[DemoRefusal, ...] = (
    REFUSE_CLOSED,
    REFUSE_COOKIE,
    REFUSE_ORIGIN,
    REFUSE_ENDED,
    REFUSE_TOO_LARGE,
    REFUSE_PRESS_SIZE,
    REFUSE_LIMIT,
    REFUSE_VISITOR_LIMIT,
    REFUSE_RATE,
    REFUSE_NEW_COPY_RATE,
    REFUSE_ADDRESS_RATE,
    REFUSE_BUSY,
    REFUSE_OWN_BUSY,
    REFUSE_ADDRESS_BUSY,
    REFUSE_SHARE,
    REFUSE_ADDRESS_FULL,
    REFUSE_FULL,
    REFUSE_OVERLOAD,
    REFUSE_SLOW_BODY,
)


# SQLITE_FULL: the store file is at ``STORE_FILE_BYTES``. SQLITE_INTERRUPT: the write
# took the log to its limit, see ``_bound_log`` in soc_ai/demo/sandbox.py.
_STORE_LIMIT_CODES = frozenset({sqlite3.SQLITE_FULL, sqlite3.SQLITE_INTERRUPT})


def is_store_limit(error: BaseException | None) -> bool:
    """Whether SQLite refused a write because the files of a copy are at their limit.

    ``REFUSE_LIMIT`` is the answer. SQLite took the write back, so the copy stays readable.
    """
    return (
        isinstance(error, sqlite3.OperationalError)
        and getattr(error, "sqlite_errorcode", None) in _STORE_LIMIT_CODES
    )


class DemoCopyStatusOut(BaseModel):
    """``GET /api/v1/demo-status`` of the interactive demo.

    ``endsAt`` is set only while ``copy`` is ``active``: the UTC time, in ISO
    8601 with a ``Z``, at which the copy ends if no action comes. With no copies the
    route answers ``{"demo": <flag>}`` alone, as before.
    """

    demo: Literal[True] = True
    interactive: Literal[True] = True
    copy_state: Literal["none", "active", "ended"] = Field(serialization_alias="copy")
    ends_at: str | None = Field(default=None, serialization_alias="endsAt")


def _demo_on(settings: Any) -> bool:
    """Whether *settings* carries a genuine demo flag.

    Strict ``is True`` on purpose: many call sites accept duck-typed settings
    (``SimpleNamespace``, test Mocks). A ``MagicMock`` auto-creates truthy
    attributes, which must never flip the guard on; the real ``Settings``
    field is a genuine bool (env-only), so ``is True`` is exact for it.
    """
    return getattr(settings, "soc_ai_demo", False) is True


def is_demo(settings: Any) -> bool:
    """Public predicate: whether *settings* carries a genuine demo flag.

    Same strict ``is True`` semantics as the internal guard, exported so
    non-egress callers (e.g. the health-status probes) can branch on demo mode
    without importing a private helper or re-deriving the flag.
    """
    return _demo_on(settings)


def demo_copies(settings: Any) -> int:
    """The number of private copies that the demo permits. 0 outside the demo.

    ``SOC_AI_DEMO_COPIES`` has no effect when ``SOC_AI_DEMO`` is off. The strict
    type test keeps a test Mock at 0, as in :func:`_demo_on`.
    """
    if not _demo_on(settings):
        return 0
    copies = getattr(settings, "soc_ai_demo_copies", 0)
    return copies if type(copies) is int and copies > 0 else 0


def interactive(settings: Any) -> bool:
    """Whether this is the demo that gives each visitor a private copy."""
    return demo_copies(settings) > 0


def actions_closed(settings: Any) -> bool:
    """Whether this is the demo that refuses each action.

    A condition that blocks an action because of the demo asks this function.
    It is false in a real deployment and in the demo with copies. It does not
    say that a route is open: :mod:`soc_ai.demo.open_routes` decides that.
    A condition about egress, admin reads or the words of the demo keeps
    :func:`is_demo`.
    """
    return _demo_on(settings) and not interactive(settings)


def demo_public_origin(settings: Any) -> str:
    """The public origin of the interactive demo. Empty permits loopback names only."""
    if not interactive(settings):
        return ""
    origin = getattr(settings, "soc_ai_demo_public_origin", "")
    return origin if isinstance(origin, str) else ""


class DemoEgressBlocked(RuntimeError):
    """Demo mode refused to construct an outbound network client."""

    def __init__(self, what: str) -> None:
        super().__init__(f"demo mode: outbound {what} is disabled")


def assert_egress_allowed(settings: Any, what: str) -> None:
    """Raise :class:`DemoEgressBlocked` when the demo flag is set."""
    if _demo_on(settings):
        raise DemoEgressBlocked(what)


def _bare_hostname(host: str) -> str:
    """Extract the bare hostname from a URL, ``host:port``, or bare host.

    Fail-closed: an unparseable value is returned as-is, which won't match the
    loopback set — in demo mode that means BLOCKED, never accidentally allowed.
    """
    value = str(host).strip()
    if not value:
        return value
    # A bare IP literal (incl. IPv6 like ``::1``) must not be split on colons.
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return value
    if "://" not in value:
        # Force netloc parsing so ``host:port`` / ``[::1]:9200`` resolve.
        value = "//" + value
    try:
        return urlsplit(value).hostname or str(host)
    except ValueError:
        return str(host)


def assert_loopback_only(settings: Any, host: str, what: str) -> None:
    """Demo mode allows this client only against loopback (the bundled mock)."""
    if not _demo_on(settings):
        return
    bare = _bare_hostname(host)
    try:
        is_loopback_ip = ipaddress.ip_address(bare).is_loopback
    except ValueError:
        is_loopback_ip = False
    if bare not in _LOOPBACK and not is_loopback_ip:
        raise DemoEgressBlocked(f"{what} (non-loopback host {host!r})")


def assert_ambient_egress_allowed(what: str) -> None:
    """:func:`assert_egress_allowed` for call paths with no ``Settings`` in scope.

    Resolves the flag from the cached application settings; when settings are
    not constructible (bare environments, e.g. unit tests driving a refresh
    helper directly), falls back to the raw ``SOC_AI_DEMO`` env var — the flag
    is env-only, so the variable is authoritative either way.
    """
    try:
        from soc_ai.config import get_settings  # noqa: PLC0415 — lazy: config is heavy

        demo = _demo_on(get_settings())
    except Exception:
        demo = os.environ.get("SOC_AI_DEMO", "").strip().lower() in _TRUTHY
    if demo:
        raise DemoEgressBlocked(what)
