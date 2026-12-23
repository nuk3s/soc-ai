"""The range of an acknowledge or an escalate holds its alerts when the clocks go back (review Q5).

Security Onion parses each bound of ``dateRange`` as a wall-clock time in the
``timezone`` of the request (``util.ParseDateRange``: ``time.ParseInLocation``).
In the hour when the clocks go back, one wall-clock time names two instants.
Go's ``time.Date`` takes the offset in force at the wall-clock time read as
UTC. A zone west of UTC then gets the first instant, and a zone east of UTC
the second. Measured with go1.27.5 on 2026-12-21, see ``_GO_MEASURED``.

The wide range ended at ``now`` exactly. In New York at 06:40Z on
1 November 2026, the second 01:40, Security Onion read the end as 05:40Z, and
an alert of 06:35Z lay outside the range. In a zone east of UTC the start
moved one hour later in the same way. The narrow range keeps a margin of one
day on each side, so it holds its alert in each case.

Each test uses a fixed clock and ``zoneinfo``, never the zone of the machine.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from soc_ai.tools import _so_api

_LAYOUT = "%Y/%m/%d %I:%M:%S %p"

# Zones with a clock change: west of UTC, east of UTC, a change of 30 minutes
# (Lord Howe) and a change of 2 hours (Troll). Tokyo and UTC have none.
_CHANGE_ZONES = (
    "America/New_York",
    "America/Los_Angeles",
    "Europe/Berlin",
    "Pacific/Auckland",
    "Australia/Lord_Howe",
    "Antarctica/Troll",
)
_FIXED_ZONES = ("Asia/Tokyo", "UTC")

# ``time.ParseInLocation("2006/01/02 3:04:05 PM", text, loc).UTC()``, go1.27.5,
# 2026-12-21. Each wall-clock time except Tokyo falls in the hour that repeats.
_GO_MEASURED = (
    ("America/New_York", "2026/11/01 1:40:00 AM", datetime(2026, 11, 1, 5, 40, tzinfo=UTC)),
    ("Pacific/Auckland", "2026/04/05 2:30:00 AM", datetime(2026, 4, 4, 14, 30, tzinfo=UTC)),
    ("Europe/Berlin", "2026/10/25 2:30:00 AM", datetime(2026, 10, 25, 1, 30, tzinfo=UTC)),
    ("Antarctica/Troll", "2026/10/25 1:30:00 AM", datetime(2026, 10, 25, 1, 30, tzinfo=UTC)),
    ("Asia/Tokyo", "2026/12/21 6:41:01 AM", datetime(2026, 12, 20, 21, 41, 1, tzinfo=UTC)),
)


def _go_parse(text: str, zone: str) -> datetime:
    """One bound as Security Onion reads it: Go's ``time.Date`` in ``zone``, as aware UTC.

    Go first reads the wall-clock time as UTC and takes the offset in force
    then. When the instant that offset gives lies outside the period of that
    offset, Go takes the offset in force at that instant.
    """
    where = ZoneInfo(zone)
    guess = datetime.strptime(text, _LAYOUT).replace(tzinfo=UTC)
    offset = guess.astimezone(where).utcoffset()
    assert offset is not None
    point = guess - offset
    second = point.astimezone(where).utcoffset()
    assert second is not None
    return point if second == offset else guess - second


def _go_bounds(date_range: str, zone: str) -> tuple[datetime, datetime]:
    start, sep, end = date_range.partition(" - ")
    assert sep, date_range
    return _go_parse(start, zone), _go_parse(end, zone)


def _autumn_change(zone: str, year: int = 2026) -> datetime:
    """The instant in ``year`` when the clocks of ``zone`` go back."""
    where = ZoneInfo(zone)
    at = datetime(year, 1, 1, tzinfo=UTC)
    last = at.astimezone(where).utcoffset()
    while at.year == year:
        offset = at.astimezone(where).utcoffset()
        assert offset is not None and last is not None
        if offset < last:
            return at
        last = offset
        at += timedelta(minutes=30)
    raise AssertionError(f"{zone} has no clock change in {year}")


def _around(point: datetime, hours: int = 3) -> list[datetime]:
    """Each 10 minutes from ``hours`` before ``point`` to ``hours`` after it."""
    return [point + timedelta(minutes=m) for m in range(-60 * hours, 60 * hours + 1, 10)]


# ── the reader of the tests reads as Go reads ───────────────────────────────


@pytest.mark.parametrize(("zone", "text", "want"), _GO_MEASURED)
def test_the_reader_of_the_tests_gives_the_instant_that_go_gave(
    zone: str, text: str, want: datetime
) -> None:
    assert _go_parse(text, zone) == want


def test_a_zone_west_of_utc_reads_the_first_instant_and_east_the_second() -> None:
    # The reason that the end moves in the west and the start in the east.
    first_ny = datetime(2026, 11, 1, 5, 40, tzinfo=UTC)
    assert _go_parse("2026/11/01 1:40:00 AM", "America/New_York") == first_ny
    second_berlin = datetime(2026, 10, 25, 1, 30, tzinfo=UTC)
    assert _go_parse("2026/10/25 2:30:00 AM", "Europe/Berlin") == second_berlin


# ── the proof of the gap ────────────────────────────────────────────────────


def test_the_wide_range_holds_an_alert_of_the_last_hour_in_the_second_one_am() -> None:
    # 06:40Z on 1 November 2026 is the second 01:40 in New York. The alert is
    # 5 minutes old. The end "1:40:00 AM" read as 05:40Z left it outside.
    now = datetime(2026, 11, 1, 6, 40, tzinfo=UTC)
    alert = now - timedelta(minutes=5)
    for date_range in (
        _so_api.wide_date_range(now, zone="America/New_York"),
        _so_api.narrow_date_range(alert, "America/New_York"),
    ):
        start, end = _go_bounds(date_range, "America/New_York")
        assert start <= alert <= end, date_range


def test_the_wide_range_holds_an_alert_of_365_days_in_a_zone_east_of_utc() -> None:
    # 365 days before now is 13:30Z on 4 April 2026, the first 02:30 in
    # Auckland. Go reads that start as the second 02:30, one hour later.
    now = datetime(2027, 4, 4, 13, 30, tzinfo=UTC)
    alert = now - timedelta(days=_so_api.WIDE_DAYS) + timedelta(minutes=20)
    zone = "Pacific/Auckland"
    start, end = _go_bounds(_so_api.wide_date_range(now, zone=zone), zone)
    assert start <= alert <= end


@pytest.mark.parametrize("zone", _CHANGE_ZONES)
def test_the_wide_range_holds_the_newest_alert_near_the_clock_change(zone: str) -> None:
    for now in _around(_autumn_change(zone)):
        start, end = _go_bounds(_so_api.wide_date_range(now, zone=zone), zone)
        assert end >= now, (zone, now)
        assert start <= now - timedelta(days=_so_api.WIDE_DAYS), (zone, now)


@pytest.mark.parametrize("zone", _CHANGE_ZONES)
def test_the_wide_range_holds_the_oldest_alert_when_its_start_meets_the_change(zone: str) -> None:
    span = timedelta(days=_so_api.WIDE_DAYS)
    for oldest in _around(_autumn_change(zone)):
        now = oldest + span
        start, end = _go_bounds(_so_api.wide_date_range(now, zone=zone), zone)
        assert start <= oldest, (zone, now)
        assert end >= now, (zone, now)


@pytest.mark.parametrize("zone", _CHANGE_ZONES + _FIXED_ZONES)
def test_the_narrow_range_holds_its_alert_near_the_clock_change(zone: str) -> None:
    change = _autumn_change(zone) if zone in _CHANGE_ZONES else datetime(2026, 10, 25, tzinfo=UTC)
    margin = _so_api.NARROW_MARGIN
    for at in _around(change) + _around(change + margin) + _around(change - margin):
        text = _so_api.narrow_date_range(at, zone)
        assert text is not None
        start, end = _go_bounds(text, zone)
        assert start <= at <= end, (zone, at)


# ── the pad stays small ─────────────────────────────────────────────────────


def test_the_pad_covers_the_largest_clock_change_of_the_zones() -> None:
    for zone in _CHANGE_ZONES:
        change = _autumn_change(zone)
        where = ZoneInfo(zone)
        before = (change - timedelta(minutes=1)).astimezone(where).utcoffset()
        after = change.astimezone(where).utcoffset()
        assert before is not None and after is not None
        assert before - after <= _so_api.WIDE_PAD, zone


@pytest.mark.parametrize("zone", _FIXED_ZONES)
def test_a_zone_with_no_clock_change_gets_the_pad_and_no_more(zone: str) -> None:
    now = datetime(2026, 12, 21, 21, 41, 1, tzinfo=UTC)
    start, end = _go_bounds(_so_api.wide_date_range(now, zone=zone), zone)
    assert end == now + _so_api.WIDE_PAD
    assert start == now - timedelta(days=_so_api.WIDE_DAYS) - _so_api.WIDE_PAD


def test_the_narrow_range_takes_no_pad() -> None:
    at = datetime(2026, 12, 19, 20, 0, tzinfo=UTC)
    text = _so_api.narrow_date_range(at, "Asia/Tokyo")
    assert text is not None
    assert _go_bounds(text, "Asia/Tokyo") == (
        at - _so_api.NARROW_MARGIN,
        at + _so_api.NARROW_MARGIN,
    )
