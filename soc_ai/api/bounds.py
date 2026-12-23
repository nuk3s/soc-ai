"""The bounds of a number or a time that a route reads from its address.

An INTEGER of the SQLite store is a signed 64-bit number. The sqlite3
driver raises ``OverflowError`` when it binds a larger Python int, so a route
that passed a path or query number to a query answered 500. One example is
``GET /investigations?offset=99999999999999999999``. The measurement on the
range found 26 writes with an integer id in the path that answered 500, such
as ``POST /campaigns/{id}/acknowledge``. The local measurement on the code
before the fix found 33 such writes. A time had the same defect.
``GET /threats?until=0001-01-01T00:00:00Z`` subtracted 24 hours from the
first day of the calendar (review 2026-12-12, finding 7).

Every integer path or query parameter is a :data:`StoreInt`, and every time
query parameter is a :data:`StoreTime`. A value outside the bounds fails
validation, so the route answers 422 and names the parameter. A value inside
the bounds reaches the route, which answers as before: an id that names no
row is still a 404. A parameter with a tighter bound of its own, such as
``Query(le=200)``, keeps that bound.

The PostgreSQL store is narrower. Its id columns are INTEGER, which holds 32
bits, and the asyncpg driver refuses to bind a number from 2**31. The
SQLAlchemy ``DBAPIError`` of that refusal answered 500 for an id that passed
the 64-bit bound, such as ``GET /hunts/leads/2147483648`` (review 2026-12-12,
round 2). :func:`refused_bind_bits` finds the refusal of either driver, and
:func:`request_out_of_range` finds the request value that explains an
overflow. The safety net in :mod:`soc_ai.main` reads both.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, tzinfo
from typing import Annotated
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import AfterValidator, Field
from starlette.requests import Request

# The range of a SQLite INTEGER.
SQL_INT_MIN = -(2**63)
SQL_INT_MAX = 2**63 - 1

# The earliest time a route accepts. No event of the grid is older than the
# Unix epoch, and the margin keeps a window that a route subtracts from a
# time inside the calendar.
TIME_MIN = datetime(1970, 1, 1, tzinfo=UTC)
# The latest time a route accepts: the last moment of the calendar in UTC.
# A route subtracts from a time and never adds to it, so a time up to the end
# of the calendar is safe. A time with an offset can pass the end once it is
# made UTC, and this bound refuses it.
TIME_MAX = datetime.max.replace(tzinfo=UTC)

TIME_HINT = "Send a time from 1970-01-01T00:00:00Z to 9999-12-31T23:59:59Z."

StoreInt = Annotated[int, Field(ge=SQL_INT_MIN, le=SQL_INT_MAX)]
"""A whole number that the store can hold.

Declare the parameter as ``x: StoreInt = 0``, or as
``x: Annotated[StoreInt, Query(ge=0)] = 0`` when it needs a ``Query``.
FastAPI drops the bounds of ``x: StoreInt = Query(0)``: a ``Query`` default
replaces the metadata of a top-level ``Annotated`` type.
"""


def time_in_range(value: datetime, zone: tzinfo = UTC) -> bool:
    """Whether a time lies from :data:`TIME_MIN` to :data:`TIME_MAX`.

    A naive time is a wall time in ``zone``. The store keeps a naive time in
    UTC, so UTC is the default. The alert routes read a naive bound in
    ``so_timezone``, so they give that zone. The check then reads the time
    as the route reads it. The comparison of two aware times subtracts their
    offsets as durations, so it cannot overflow.
    """
    aware = value if value.tzinfo is not None else value.replace(tzinfo=zone)
    return TIME_MIN <= aware <= TIME_MAX


def zone_of(name: object) -> tzinfo:
    """The zone that ``name`` names, or UTC for a name that names no zone."""
    if not isinstance(name, str) or not name:
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return UTC


def _check_time(value: datetime) -> datetime:
    if not time_in_range(value):
        raise ValueError(TIME_HINT)
    return value


StoreTime = Annotated[datetime, AfterValidator(_check_time)]
"""A time that the store and the date arithmetic of a route can hold."""


def _naive_utc(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def check_window(
    since: datetime | None, until: datetime | None
) -> tuple[datetime | None, datetime | None]:
    """The bounds of a window as the store keeps them, or a refusal with the fix.

    Each bound becomes naive UTC, the form of every stored time. A window
    that ends before it starts answers 422 ``bad_window``. A route that takes
    ``since`` and ``until`` as :data:`StoreTime` calls it after validation.
    The leads routes had this check first (``routes_hunts._check_lead_window``).
    """
    start, end = _naive_utc(since), _naive_utc(until)
    if start is not None and end is not None and end < start:
        # The HTTPException of FastAPI, built here: soc_ai.api.webui._errors
        # imports the route package, which imports this module.
        from fastapi import HTTPException  # noqa: PLC0415 - lazy, keeps the module light

        raise HTTPException(
            status_code=422,
            detail={
                "reason": "bad_window",
                "hint": "The window ends before it starts. Check since and until.",
            },
        )
    return start, end


# The message of the sqlite3 driver when it binds an int past 64 bits.
_SQLITE_BIND_OVERFLOW = "too large to convert to SQLite INTEGER"
# The message of the asyncpg codec when it binds an int past the column type,
# for example "value out of int32 range". An id column of the PostgreSQL store
# is an INTEGER, which holds 32 bits.
_ASYNCPG_BIND_OVERFLOW = re.compile(r"out of int(16|32|64) range")
# A chain of causes longer than this is not a bind of the store driver.
_MAX_CAUSES = 8
_INT_TEXT = re.compile(r"[+-]?\d+")
# A 64-bit number has at most 19 digits. A longer text is out of range.
_MAX_INT_DIGITS = 19


def store_int_from_text(text: str) -> int | None:
    """The number that a text of ASCII digits names, or ``None``.

    A route that reads a number from a text parameter uses this function.
    It returns ``None`` for a text with another character, and for a number
    past :data:`SQL_INT_MAX`. isdigit() accepts a superscript two, which
    int() does not read, and int() refuses a text of more than 4300 digits.
    Both answered 500 on ``GET /needs-you/dismiss-scope`` (review 2026-12-12,
    round 3).
    """
    if not text.isascii() or not text.isdigit():
        return None
    digits = text.lstrip("0")
    if len(digits) > _MAX_INT_DIGITS:
        return None
    number = int(digits or "0")
    return number if number <= SQL_INT_MAX else None


def _text_out_of_range(text: str, bits: int, zone: tzinfo = UTC) -> bool:
    """Whether a path or query value is a number past ``bits`` bits, or a time out of range.

    int() reads the digits after the zeros in front, and never the full text.
    Pydantic reads a number with 5000 zeros in front, but int() refuses a text
    of more than 4300 digits, and the safety net raised ValueError for such a
    value (review 2026-12-12, round 3).

    A route reads a naive time in UTC or in ``zone``, the ``so_timezone`` of
    the app. The value explains an overflow when either reading is out of
    range. The net read a naive time in UTC only. An alert route reads it in
    ``so_timezone``, so the net let that route answer 500 (review 2026-12-12,
    round 4).
    """
    value = text.strip()
    if _INT_TEXT.fullmatch(value):
        digits = value.lstrip("+-").lstrip("0")
        if len(digits) > _MAX_INT_DIGITS:
            return True
        number = -int(digits or "0") if value.startswith("-") else int(digits or "0")
        return not -(2 ** (bits - 1)) <= number < 2 ** (bits - 1)
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return not time_in_range(moment) or not time_in_range(moment, zone)


def refused_bind_bits(exc: BaseException) -> int | None:
    """The width in bits of a store column that refused a number, or ``None``.

    The sqlite3 driver raises ``OverflowError`` for a number past 64 bits.
    The asyncpg driver raises ``OverflowError`` for a number past the column
    type, and it is the cause of a ``DataError``. SQLAlchemy then raises a
    ``DBAPIError`` from that ``DataError``. The function follows the causes
    from ``exc`` to the ``OverflowError`` of the driver.
    """
    link: BaseException | None = exc
    for _ in range(_MAX_CAUSES):
        if link is None:
            return None
        if isinstance(link, OverflowError):
            text = str(link)
            if _SQLITE_BIND_OVERFLOW in text:
                return 64
            match = _ASYNCPG_BIND_OVERFLOW.search(text)
            if match is not None:
                return int(match.group(1))
        link = link.__cause__
    return None


def request_out_of_range(request: Request, bits: int = 64) -> bool:
    """Whether a path or query value is a number past ``bits`` bits, or a time out of range.

    The function cannot read the JSON body: the route read it, and the
    request of an exception handler cannot read it a second time.

    The safety net calls it from an exception handler, so it never raises. A
    value that it cannot read explains nothing.
    """
    values = [*request.path_params.values(), *request.query_params.values()]
    zone = _zone_of_app(request)
    return any(_explains(str(value), bits, zone) for value in values)


def _zone_of_app(request: Request) -> tzinfo:
    """The ``so_timezone`` of the app, or UTC when the app has no settings."""
    state = getattr(request.scope.get("app"), "state", None)
    return zone_of(getattr(getattr(state, "settings", None), "so_timezone", None))


def _explains(text: str, bits: int, zone: tzinfo) -> bool:
    try:
        return _text_out_of_range(text, bits, zone)
    except (ValueError, OverflowError):
        return False
