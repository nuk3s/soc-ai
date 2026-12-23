"""An acknowledge searches near the time of its alert (round 2 of the bulk-chat release, lane 2).

Measured on the range (one node, 627 shards, no free memory): each
acknowledge sent a 365-day ``dateRange``. A search for one alert id over 365
days took 67 s or timed out, and the same search over 2 days took 0.1 to 2 s.

Security Onion parses each bound of ``dateRange`` as a wall-clock time in the
``timezone`` of the request (``util.ParseDateRange``: ``time.ParseInLocation``
with ``time.LoadLocation(zone)``, and UTC when the zone does not load). The
old helper wrote UTC wall-clock times, so a zone east of UTC lost the newest
hours of the range. A narrow range must convert, or it matches no alert.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock
from zoneinfo import ZoneInfo

import httpx
import pytest
from soc_ai.config import Settings
from soc_ai.errors import SoApiError
from soc_ai.tools import _so_api
from soc_ai.tools.ack_alert import ack_alert

_LAYOUT = "%Y/%m/%d %I:%M:%S %p"


def _parse_in(text: str, zone: str) -> datetime:
    """One bound as Security Onion reads it: a wall-clock time in ``zone``, as aware UTC."""
    return datetime.strptime(text, _LAYOUT).replace(tzinfo=ZoneInfo(zone)).astimezone(UTC)


def _bounds(date_range: str, zone: str) -> tuple[datetime, datetime]:
    start, sep, end = date_range.partition(" - ")
    assert sep, date_range
    return _parse_in(start, zone), _parse_in(end, zone)


# ── the range ───────────────────────────────────────────────────────────────


def test_a_zone_west_of_utc_gets_its_own_wall_clock() -> None:
    # 02:30 UTC on 19 December is 21:30 on 18 December in New York (UTC-5).
    at = datetime(2026, 12, 19, 2, 30, tzinfo=UTC)
    text = _so_api.narrow_date_range(at, "America/New_York")
    assert text == "2026/12/17 9:30:00 PM - 2026/12/19 9:30:00 PM"
    assert _bounds(text, "America/New_York") == (
        at - _so_api.NARROW_MARGIN,
        at + _so_api.NARROW_MARGIN,
    )


def test_a_zone_east_of_utc_gets_its_own_wall_clock() -> None:
    # 20:00 UTC on 19 December is 05:00 on 20 December in Tokyo (UTC+9).
    at = datetime(2026, 12, 19, 20, 0, tzinfo=UTC)
    text = _so_api.narrow_date_range(at, "Asia/Tokyo")
    assert text == "2026/12/19 5:00:00 AM - 2026/12/21 5:00:00 AM"
    assert _bounds(text, "Asia/Tokyo") == (at - _so_api.NARROW_MARGIN, at + _so_api.NARROW_MARGIN)


def test_the_range_holds_its_alert_across_a_day_boundary_in_each_zone() -> None:
    # One minute before midnight UTC: the date differs in each zone.
    at = datetime(2026, 12, 31, 23, 59, 30, tzinfo=UTC)
    for zone in ("America/Los_Angeles", "UTC", "Europe/Berlin", "Asia/Kolkata", "Pacific/Auckland"):
        start, end = _bounds(_so_api.narrow_date_range(at, zone), zone)
        assert start <= at <= end, zone
        assert end - start == 2 * _so_api.NARROW_MARGIN, zone


def test_a_summer_time_takes_the_summer_offset() -> None:
    # New York is UTC-4 in July.
    at = datetime(2026, 7, 4, 12, 0, tzinfo=UTC)
    text = _so_api.narrow_date_range(at, "America/New_York")
    assert text == "2026/07/03 8:00:00 AM - 2026/07/05 8:00:00 AM"


def test_an_iso_string_and_a_naive_time_read_as_utc() -> None:
    expect = _so_api.narrow_date_range(datetime(2026, 12, 19, 2, 30, tzinfo=UTC), "Asia/Tokyo")
    assert _so_api.narrow_date_range("2026-12-19T02:30:00.123Z", "Asia/Tokyo") == expect
    assert _so_api.narrow_date_range(datetime(2026, 12, 19, 2, 30), "Asia/Tokyo") == expect


def test_no_time_gives_no_narrow_range() -> None:
    for value in (None, "", "not a time", "0001-01-01T00:00:00Z"):
        assert _so_api.narrow_date_range(value, "UTC") is None, value


def test_a_zone_that_does_not_load_reads_as_utc_as_security_onion_reads_it() -> None:
    at = datetime(2026, 12, 19, 2, 30, tzinfo=UTC)
    assert _so_api.narrow_date_range(at, "Not/AZone") == _so_api.narrow_date_range(at, "UTC")
    assert _so_api.narrow_date_range(at, "") == _so_api.narrow_date_range(at, "UTC")


def test_noon_and_midnight_take_twelve_on_the_clock() -> None:
    assert (
        _so_api.zoned_date_range(
            datetime(2026, 1, 1, 0, 0, tzinfo=UTC), datetime(2026, 1, 1, 12, 0, tzinfo=UTC), "UTC"
        )
        == "2026/01/01 12:00:00 AM - 2026/01/01 12:00:00 PM"
    )


def test_the_wide_range_ends_now_in_a_zone_east_of_utc() -> None:
    # The old helper wrote the UTC wall clock. Tokyo read it 9 hours early,
    # so the alerts of the last 9 hours lay outside the range.
    now = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    start, end = _bounds(_so_api.wide_date_range(now, zone="Asia/Tokyo"), "Asia/Tokyo")
    assert end == now + _so_api.WIDE_PAD
    assert start == now - timedelta(days=365) - _so_api.WIDE_PAD


def test_the_wide_range_ends_now_in_a_zone_west_of_utc() -> None:
    now = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    start, end = _bounds(_so_api.wide_date_range(now, zone="America/New_York"), "America/New_York")
    pad = _so_api.WIDE_PAD
    assert (start, end) == (now - timedelta(days=365) - pad, now + pad)


# ── the write ───────────────────────────────────────────────────────────────

_AT = "2026-12-19T02:30:00Z"
_WIDE_SPAN = timedelta(days=_so_api.WIDE_DAYS) + 2 * _so_api.WIDE_PAD


def _auth(*responses: Any) -> AsyncMock:
    auth = AsyncMock()
    auth.request.side_effect = list(responses)
    return auth


def _ranges(auth: AsyncMock) -> list[str]:
    return [call.kwargs["json"]["dateRange"] for call in auth.request.call_args_list]


def _settings(zone: str = "America/New_York") -> Settings:
    return Settings.model_construct(so_timezone=zone)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_an_acknowledge_with_the_alert_time_sends_the_narrow_range_once() -> None:
    auth = _auth(httpx.Response(200, json={"updatedCount": 1}))
    result = await ack_alert("alert-0001", alert_time=_AT, auth=auth, settings=_settings())
    assert _ranges(auth) == ["2026/12/17 9:30:00 PM - 2026/12/19 9:30:00 PM"]
    assert auth.request.call_args.kwargs["json"]["timezone"] == "America/New_York"
    assert result["acknowledged"] is True
    assert result["date_range"] == "narrow"


@pytest.mark.asyncio
async def test_a_narrow_write_that_matches_nothing_falls_back_once_to_the_wide_range() -> None:
    # Security Onion answers one generic 400 for a range that holds no alert.
    auth = _auth(
        httpx.Response(400, text="The request could not be processed."),
        httpx.Response(200, json={"updatedCount": 1}),
    )
    result = await ack_alert("alert-0001", alert_time=_AT, auth=auth, settings=_settings())
    narrow, wide = _ranges(auth)
    assert narrow == "2026/12/17 9:30:00 PM - 2026/12/19 9:30:00 PM"
    start, end = _bounds(wide, "America/New_York")
    assert end - start == _WIDE_SPAN
    assert result["acknowledged"] is True
    assert result["date_range"] == "wide"


@pytest.mark.asyncio
async def test_a_wide_write_that_matches_nothing_raises_after_one_fallback() -> None:
    auth = _auth(
        httpx.Response(400, text="The request could not be processed."),
        httpx.Response(400, text="The request could not be processed."),
    )
    with pytest.raises(SoApiError, match="400"):
        await ack_alert("alert-0001", alert_time=_AT, auth=auth, settings=_settings())
    assert auth.request.await_count == 2


@pytest.mark.asyncio
async def test_a_narrow_write_with_no_answer_takes_no_wide_write() -> None:
    # A timeout says that the grid is slow. A wide search makes it slower.
    auth = _auth(httpx.ReadTimeout("read timed out"))
    with pytest.raises(httpx.ReadTimeout):
        await ack_alert("alert-0001", alert_time=_AT, auth=auth, settings=_settings())
    assert auth.request.await_count == 1


@pytest.mark.asyncio
async def test_a_narrow_write_that_the_grid_refuses_takes_no_wide_write() -> None:
    auth = _auth(httpx.Response(502, text="bad gateway"))
    with pytest.raises(SoApiError, match="502"):
        await ack_alert("alert-0001", alert_time=_AT, auth=auth, settings=_settings())
    assert auth.request.await_count == 1


@pytest.mark.asyncio
async def test_control_an_acknowledge_with_no_time_sends_the_wide_range_once() -> None:
    auth = _auth(httpx.Response(200, json={}))
    result = await ack_alert("alert-0001", auth=auth, settings=_settings())
    (wide,) = _ranges(auth)
    start, end = _bounds(wide, "America/New_York")
    assert end - start == _WIDE_SPAN
    assert result["date_range"] == "wide"


@pytest.mark.asyncio
async def test_a_time_that_does_not_parse_sends_the_wide_range_once() -> None:
    auth = _auth(httpx.Response(400, text="The request could not be processed."))
    with pytest.raises(SoApiError):
        await ack_alert("alert-0001", alert_time="yesterday", auth=auth, settings=_settings())
    assert auth.request.await_count == 1


@pytest.mark.asyncio
async def test_the_narrow_range_is_in_the_zone_of_the_settings() -> None:
    auth = _auth(httpx.Response(200, json={}))
    await ack_alert("alert-0001", alert_time=_AT, auth=auth, settings=_settings("Asia/Tokyo"))
    assert _ranges(auth) == ["2026/12/18 11:30:00 AM - 2026/12/20 11:30:00 AM"]


@pytest.mark.asyncio
async def test_the_case_writes_send_the_wide_range_in_their_zone() -> None:
    # The attach and the mark of an escalate send the same wide range. In
    # Tokyo the old range ended 9 hours before now.
    from soc_ai.tools import escalate_to_case

    auth = _auth(httpx.Response(200, json={}), httpx.Response(200, json={}))
    before = datetime.now(UTC).replace(microsecond=0)
    await escalate_to_case._post_attach(auth, "case-1", "alert-0001", "Asia/Tokyo")
    await escalate_to_case._post_mark(auth, "alert-0001", "Asia/Tokyo")
    for date_range in _ranges(auth):
        _start, end = _bounds(date_range, "Asia/Tokyo")
        assert end >= before, date_range


# ── a narrow range that misses shows on a live grid (Fable review) ──────────
#
# A narrow range that never matches gives a 400, and the wide write then
# lands. The fallback logged that at INFO only, so a fault of the narrow range
# would give a wide search for each acknowledge and no sign. The range grid,
# 2026-12-19: an acknowledge of an alert that was acknowledged already
# answered 200, so a narrow 400 that the wide write settles is a miss of the
# narrow range.


@pytest.fixture
def fresh_metrics() -> Any:
    from soc_ai import metrics

    saved = metrics._GLOBAL
    metrics._GLOBAL = metrics._Metrics()
    yield metrics
    metrics._GLOBAL = saved


@pytest.mark.asyncio
async def test_a_narrow_miss_that_the_wide_write_settles_warns_and_counts(
    fresh_metrics: Any, caplog: pytest.LogCaptureFixture
) -> None:
    auth = _auth(
        httpx.Response(400, text="The request could not be processed."),
        httpx.Response(200, json={"updatedCount": 1}),
    )
    with caplog.at_level("WARNING", logger="soc_ai.tools.ack_alert"):
        await ack_alert("alert-0001", alert_time=_AT, auth=auth, settings=_settings())
    warnings = [r for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == 1
    text = warnings[0].getMessage()
    assert "alert-0001" in text
    assert "America/New_York" in text
    assert fresh_metrics.get_metrics().ack_narrow_misses_total == 1
    assert "socai_ack_narrow_misses_total 1" in fresh_metrics.render("test")


@pytest.mark.asyncio
async def test_control_a_narrow_write_that_lands_does_not_count(
    fresh_metrics: Any, caplog: pytest.LogCaptureFixture
) -> None:
    auth = _auth(httpx.Response(200, json={"updatedCount": 1}))
    with caplog.at_level("WARNING", logger="soc_ai.tools.ack_alert"):
        await ack_alert("alert-0001", alert_time=_AT, auth=auth, settings=_settings())
    assert not [r for r in caplog.records if r.levelname == "WARNING"]
    assert fresh_metrics.get_metrics().ack_narrow_misses_total == 0
    assert "socai_ack_narrow_misses_total 0" in fresh_metrics.render("test")


@pytest.mark.asyncio
async def test_control_a_wide_write_that_misses_too_does_not_count(fresh_metrics: Any) -> None:
    # Both ranges miss: the alert is gone, or the id is wrong. The narrow
    # range is no fault then, and the write raises.
    auth = _auth(
        httpx.Response(400, text="The request could not be processed."),
        httpx.Response(400, text="The request could not be processed."),
    )
    with pytest.raises(SoApiError):
        await ack_alert("alert-0001", alert_time=_AT, auth=auth, settings=_settings())
    assert fresh_metrics.get_metrics().ack_narrow_misses_total == 0


@pytest.mark.asyncio
async def test_control_a_write_with_no_time_does_not_count(fresh_metrics: Any) -> None:
    auth = _auth(httpx.Response(200, json={"updatedCount": 1}))
    await ack_alert("alert-0001", auth=auth, settings=_settings())
    assert fresh_metrics.get_metrics().ack_narrow_misses_total == 0
