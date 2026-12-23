"""The wide fallback of an acknowledge goes once on the wire (Fable review of round 2, lane 2).

The auth client sends a write again once after the generic 400 of Security
Onion, because SO answers that 400 for an expired srv-token too. One
acknowledge of an alert that was acknowledged already, or that the narrow
range missed, sent 2 narrow and 2 wide requests: two searches of 365 days,
67 s each or a timeout on the range.

The narrow write keeps the retry, and the retry gets a new srv-token. The
wide fallback comes right after it with that token, so it takes no retry. A
write with no time of its alert keeps the retry on its one wide write.

The tests use the real ``KratosAuth`` with a mock transport.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import datetime
from unittest.mock import AsyncMock

import httpx
import pytest
from soc_ai.config import Settings
from soc_ai.errors import SoApiError
from soc_ai.so_client.auth import KratosAuth
from soc_ai.tools.ack_alert import ack_alert

_LAYOUT = "%Y/%m/%d %I:%M:%S %p"
_GENERIC_400 = "The request could not be processed. Contact a server admin"
_ALERT = "abcdefgh12345678"
_STAMP = "2026-12-18T10:00:00Z"


def _days(date_range: str) -> int:
    start, _sep, end = date_range.partition(" - ")
    span = datetime.strptime(end, _LAYOUT) - datetime.strptime(start, _LAYOUT)
    return round(span.total_seconds() / 86400)


def _auth(
    settings: Settings, answer: Callable[[int], httpx.Response]
) -> tuple[KratosAuth, list[int]]:
    """A real ``KratosAuth`` whose grid answers each request with ``answer(days)``."""
    spans: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        days = _days(json.loads(request.content)["dateRange"])
        spans.append(days)
        return answer(days)

    auth = KratosAuth(settings)
    auth._client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="https://so.test"
    )
    auth._logged_in = True
    auth._srv_token = "t"
    auth._srv_token_at = time.monotonic()
    auth._refresh_srv_token = AsyncMock()  # type: ignore[method-assign]
    return auth, spans


async def test_an_acknowledged_alert_sends_one_wide_request(settings_kratos: Settings) -> None:
    auth, spans = _auth(settings_kratos, lambda _d: httpx.Response(400, text=_GENERIC_400))
    with pytest.raises(SoApiError):
        await ack_alert(_ALERT, alert_time=_STAMP, auth=auth, settings=settings_kratos)
    # The narrow write and its retry with a new srv-token, then one wide write.
    assert spans == [2, 2, 365]


async def test_a_narrow_miss_that_the_wide_write_settles_sends_one_wide_request(
    settings_kratos: Settings,
) -> None:
    def answer(days: int) -> httpx.Response:
        if days > 2:
            return httpx.Response(200, json={"updatedCount": 1})
        return httpx.Response(400, text=_GENERIC_400)

    auth, spans = _auth(settings_kratos, answer)
    result = await ack_alert(_ALERT, alert_time=_STAMP, auth=auth, settings=settings_kratos)
    assert result["date_range"] == "wide"
    assert spans == [2, 2, 365]


async def test_control_the_narrow_write_keeps_its_retry_after_an_expired_token(
    settings_kratos: Settings,
) -> None:
    # The first answer is the 400 of an expired srv-token. The retry lands,
    # so the write stays narrow and no wide write goes.
    answers = iter([httpx.Response(400, text=_GENERIC_400)])

    def answer(_days: int) -> httpx.Response:
        return next(answers, httpx.Response(200, json={"updatedCount": 1}))

    auth, spans = _auth(settings_kratos, answer)
    result = await ack_alert(_ALERT, alert_time=_STAMP, auth=auth, settings=settings_kratos)
    assert result["date_range"] == "narrow"
    assert spans == [2, 2]


async def test_control_a_write_with_no_time_keeps_the_retry_of_its_wide_write(
    settings_kratos: Settings,
) -> None:
    # No narrow write went before it, so the srv-token can be old.
    answers = iter([httpx.Response(400, text=_GENERIC_400)])

    def answer(_days: int) -> httpx.Response:
        return next(answers, httpx.Response(200, json={"updatedCount": 1}))

    auth, spans = _auth(settings_kratos, answer)
    result = await ack_alert(_ALERT, auth=auth, settings=settings_kratos)
    assert result["date_range"] == "wide"
    assert spans == [365, 365]


async def test_control_other_writes_keep_the_retry_after_a_wide_fallback(
    settings_kratos: Settings,
) -> None:
    # The skip of the retry holds for the one wide fallback only.
    auth, spans = _auth(settings_kratos, lambda _d: httpx.Response(400, text=_GENERIC_400))
    with pytest.raises(SoApiError):
        await ack_alert(_ALERT, alert_time=_STAMP, auth=auth, settings=settings_kratos)
    spans.clear()
    resp = await auth.request(
        "POST",
        "/api/events/ack",
        json={"dateRange": "2026/12/17 5:00:00 AM - 2026/12/19 5:00:00 AM"},
    )
    assert resp.status_code == 400
    assert spans == [2, 2]
