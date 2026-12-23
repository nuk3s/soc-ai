"""Request-shape helpers shared by the Security Onion write tools.

Security Onion's web API takes a human date range on the routes that resolve a
document set server-side (``/api/events/ack``, ``/api/case/events``) because the
web UI builds one from its date picker. soc-ai has no picker.

The server parses each bound of the range as a wall-clock time in the
``timezone`` of the request (``util.ParseDateRange`` of securityonion-soc:
``time.ParseInLocation`` with ``time.LoadLocation(zone)``, and UTC when the
zone does not load). So each bound is written in that zone here. The helper
before round 2 wrote UTC wall-clock times: a zone east of UTC then lost the
newest hours of the range, and a narrow range would have matched no alert.

Two ranges:

* :func:`narrow_date_range`: :data:`NARROW_MARGIN` on each side of the time of
  the alert. An acknowledge that knows the time of its alert sends it.
  Measured on the range grid on 2026-12-18 (one node, 627 shards): one alert
  id over 365 days took 67 s or timed out, and over 2 days 0.1 to 2 s.
* :func:`wide_date_range`: 365 days back from now, with :data:`WIDE_PAD` on
  each bound for the hour when the clocks go back. An acknowledge with no time
  of its alert, the fallback of a narrow acknowledge that matched nothing,
  and the case writes send it. The per-document pin does the narrowing.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

# The SO server parses the range with Go's ``time.Parse``, so the FORMAT it
# expects is the canonical Go reference time (2006-01-02T15:04:05) projected
# through the layout the web UI uses (i18n.timePickerSample, en-us). Sending a
# moment.js-style format string here returns 400 "could not be processed".
DATE_RANGE_FORMAT = "2006/01/02 3:04:05 PM"

# SO's default timezone when the caller has no configured one.
DEFAULT_TIMEZONE = "America/New_York"

# The half width of a narrow range: two days in all, the window that the range
# measurement timed. The same margin as the near window of the id lookup
# (soc_ai.so_client.id_lookup.NEAR). It covers a caller whose time of the
# alert is the time of its event and not the ``@timestamp`` of the document.
NARROW_MARGIN = timedelta(days=1)

# The span of the wide range.
WIDE_DAYS = 365

# The pad on each bound of the wide range: the largest clock change of the tz
# database (2 hours, Antarctica/Troll). When the clocks go back, one wall-clock
# time names two instants, and Go's ``time.Date`` takes the offset in force at
# the wall-clock time read as UTC: the first instant in a zone west of UTC,
# the second east of it. The end of a range that ended at ``now`` then read up
# to one clock change early in the west, so the newest alerts fell outside,
# and the start read that much late in the east (review Q5, measured with
# go1.27.5). The narrow range keeps its margin of a day, which holds its alert.
WIDE_PAD = timedelta(hours=2)

_NOON = 12


def _zone(name: str | None) -> tzinfo:
    """The zone that Security Onion parses the range in: UTC when the name does not load.

    Go's ``time.LoadLocation`` gives UTC for an empty name and an error for an
    unknown name, and Security Onion then takes UTC.
    """
    if not name:
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


def _wall(at: datetime, zone: tzinfo) -> str:
    """``at`` as a wall-clock time in ``zone``, in the layout of :data:`DATE_RANGE_FORMAT`.

    Built by hand: ``strftime("%p")`` follows the locale of the process, and
    Go parses only ``AM`` and ``PM``.
    """
    local = at.astimezone(zone)
    hour = local.hour % _NOON or _NOON
    half = "AM" if local.hour < _NOON else "PM"
    return (
        f"{local.year:04d}/{local.month:02d}/{local.day:02d} "
        f"{hour}:{local.minute:02d}:{local.second:02d} {half}"
    )


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def zoned_date_range(start: datetime, end: datetime, zone: str | None) -> str:
    """The range from ``start`` to ``end`` as Security Onion reads it in ``zone``.

    A naive time is UTC, as the store keeps it.
    """
    where = _zone(zone)
    return f"{_wall(_aware(start), where)} - {_wall(_aware(end), where)}"


def _as_utc(value: datetime | str | None) -> datetime | None:
    """A time of an alert as aware UTC, or None for no time and a time that does not parse."""
    # Lazy: the id lookup imports the client of the grid, and the write tools
    # stay light to import.
    from soc_ai.so_client.id_lookup import as_utc  # noqa: PLC0415

    return as_utc(value)


def alert_time_text(value: datetime | str | None) -> str | None:
    """A time of an alert as the ISO string that ``ack_alert`` takes, in UTC. None for no time.

    A caller puts the value in the arguments of the write, and the audit
    record of the write keeps the arguments as JSON, so the time travels as a
    string.
    """
    point = _as_utc(value) if isinstance(value, str | datetime) else None
    if point is None:
        return None
    return point.replace(tzinfo=None).isoformat() + "Z"


def narrow_date_range(
    at: datetime | str | None, zone: str | None, *, margin: timedelta = NARROW_MARGIN
) -> str | None:
    """``margin`` on each side of ``at``, as Security Onion reads it in ``zone``. None for no time.

    ``at`` is the ``@timestamp`` of the alert, an aware time, a naive UTC time
    or an ISO string. A time that does not parse, or that lies at the edge of
    the calendar, gives None, and the caller sends the wide range.
    """
    point = _as_utc(at)
    if point is None:
        return None
    return zoned_date_range(point - margin, point + margin, zone)


def wide_date_range(
    now: datetime | None = None, *, days: int = WIDE_DAYS, zone: str | None = None
) -> str:
    """A ``days``-wide date range that ends ``now``, as Security Onion reads it in ``zone``.

    ``zone`` is the ``timezone`` that the request sends. None writes UTC. Each
    bound takes :data:`WIDE_PAD`, so the range holds ``days`` back from ``now``
    in the hour when the clocks go back.
    """
    end = _aware(now or datetime.now(UTC))
    return zoned_date_range(end - timedelta(days=days) - WIDE_PAD, end + WIDE_PAD, zone)


__all__ = [
    "DATE_RANGE_FORMAT",
    "DEFAULT_TIMEZONE",
    "NARROW_MARGIN",
    "WIDE_DAYS",
    "WIDE_PAD",
    "alert_time_text",
    "narrow_date_range",
    "wide_date_range",
    "zoned_date_range",
]
