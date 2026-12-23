"""The alert groups item of Needs you under the page window (lane D2).

The item takes the window of the page, capped at its last 30 days, and
states the window and the cap. With no window it keeps the 7 days of the
badge. ``routes_alerts.untriaged_group_count`` reads the window as an
absolute window of the Alerts list. The grid is a fake, and the data is
synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_alerts, routes_meta
from soc_ai.config import Settings

from tests.test_rule_decision_api import _client

NOW = datetime(2026, 12, 15, 12, 0, 0)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


def _items(client: TestClient, **params: Any) -> dict[str, Any]:
    res = client.get("/api/v1/needs-you/items", params=params)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _alert_item(body: dict[str, Any]) -> dict[str, Any] | None:
    found = [i for i in body["items"] if i["type"] == "alerts"]
    return found[0] if found else None


# -- the window and its cap ----------------------------------------------------


def test_a_window_in_the_cap_keeps_its_bounds() -> None:
    since = NOW - timedelta(days=1)
    assert routes_alerts.needs_you_alert_window(since, None, NOW) == (since, NOW, False)


def test_a_window_with_no_start_keeps_its_last_30_days() -> None:
    until = NOW - timedelta(days=30)
    start, end, capped = routes_alerts.needs_you_alert_window(None, until, NOW)
    assert (start, end, capped) == (until - timedelta(days=30), until, True)


def test_a_long_window_keeps_its_last_30_days() -> None:
    start, end, capped = routes_alerts.needs_you_alert_window(NOW - timedelta(days=90), None, NOW)
    assert (start, end, capped) == (NOW - timedelta(days=30), NOW, True)


def test_the_preset_of_30_days_is_no_cut_window() -> None:
    """The page computes the bounds a moment before the server reads them."""
    since = NOW - timedelta(days=30, seconds=4)
    assert routes_alerts.needs_you_alert_window(since, None, NOW) == (since, NOW, False)


# -- the grid read -------------------------------------------------------------


def _queue(*verdicts: str) -> SimpleNamespace:
    groups = [SimpleNamespace(verdict=v, fallback=False) for v in verdicts]
    return SimpleNamespace(groups=groups, truncated=False)


def test_the_count_reads_an_absolute_window_of_the_alerts_list() -> None:
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=None)))
    listed = AsyncMock(return_value=_queue("untriaged", "untriaged", "false_positive"))
    since = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=90)
    with (
        patch.object(routes_alerts, "list_alerts", listed),
        patch.object(routes_alerts, "get_elastic", lambda _r: None),
    ):
        import asyncio

        count, floor = asyncio.run(
            routes_alerts.untriaged_group_count(request, since=since)  # type: ignore[arg-type]
        )
    assert (count, floor) == (2, False)
    kwargs = listed.call_args.kwargs
    assert kwargs["range_"] == "custom"
    low = datetime.fromisoformat(kwargs["from_"].replace("Z", "+00:00"))
    high = datetime.fromisoformat(kwargs["to"].replace("Z", "+00:00"))
    assert kwargs["from_"].endswith("Z") and kwargs["to"].endswith("Z")
    # The read keeps the last 30 days of the window.
    assert high - low == timedelta(days=30)


def test_with_no_window_the_count_reads_the_7_days_of_the_badge() -> None:
    """POSITIVE CONTROL: the badge read does not change."""
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=None)))
    listed = AsyncMock(return_value=_queue("untriaged"))
    with (
        patch.object(routes_alerts, "list_alerts", listed),
        patch.object(routes_alerts, "get_elastic", lambda _r: None),
    ):
        import asyncio

        asyncio.run(routes_alerts.untriaged_group_count(request))  # type: ignore[arg-type]
    kwargs = listed.call_args.kwargs
    assert kwargs["range_"] == "7d"
    assert kwargs["from_"] is None and kwargs["to"] is None


# -- the item ------------------------------------------------------------------


def _counts(whole: int, window: int) -> AsyncMock:
    """The grid count: ``whole`` for the 7 days of the badge, ``window`` for a window."""

    async def count(_request: Any, **kwargs: Any) -> tuple[int, bool]:
        windowed = kwargs.get("since") is not None or kwargs.get("until") is not None
        return (window if windowed else whole), False

    return AsyncMock(side_effect=count)


def test_the_item_reads_the_window_of_the_page(client: TestClient) -> None:
    since = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    with patch.object(routes_alerts, "untriaged_group_count", _counts(61, 9)):
        body = _items(client, since=since)
    item = _alert_item(body)
    assert item is not None
    assert item["count"] == 9
    assert item["detail"] == "9 alert groups have no verdict in the last 7 days."
    assert item["href"] == "/alerts?range=7d&verdict=untriaged"
    assert body["counts_by_type"]["alert_group"] == 9
    assert body["matching"] == sum(body["counts_by_type"].values())
    # The total stays the whole queue: the 61 groups of the badge.
    assert body["total"] == 61


def test_the_item_states_the_floor_of_its_own_window(client: TestClient) -> None:
    """The floor mark of the console reads the floor of the window, not of the 7 days.

    The console marked a count of the window with the floor of the 7 day read
    of ``GET /needs-you`` (review of lane H 2026-12-15).
    """
    since = (datetime.now(UTC) - timedelta(days=7)).isoformat()

    async def floor_of_window(_request: Any, **kwargs: Any) -> tuple[int, bool]:
        windowed = kwargs.get("since") is not None or kwargs.get("until") is not None
        return (12, True) if windowed else (200, False)

    counts = AsyncMock(side_effect=floor_of_window)
    with patch.object(routes_alerts, "untriaged_group_count", counts):
        body = _items(client, since=since)
    item = _alert_item(body)
    assert item is not None
    assert item["floor"] is True
    assert item["why"].startswith("At least 12 alert groups")


def test_an_exact_window_states_no_floor(client: TestClient) -> None:
    """NEGATIVE CONTROL: the 7 day read is a floor, and the window is exact."""
    since = (datetime.now(UTC) - timedelta(days=7)).isoformat()

    async def floor_of_week(_request: Any, **kwargs: Any) -> tuple[int, bool]:
        windowed = kwargs.get("since") is not None or kwargs.get("until") is not None
        return (5, False) if windowed else (200, True)

    counts = AsyncMock(side_effect=floor_of_week)
    with patch.object(routes_alerts, "untriaged_group_count", counts):
        body = _items(client, since=since)
    item = _alert_item(body)
    assert item is not None
    assert item["floor"] is False
    assert item["count"] == 5


def test_a_cut_window_states_the_cap(client: TestClient) -> None:
    """Older than 30 days: the item reads the 30 days before the end of the window."""
    until = datetime.now(UTC) - timedelta(days=30)
    with patch.object(routes_alerts, "untriaged_group_count", _counts(61, 4)):
        body = _items(client, until=until.isoformat())
    item = _alert_item(body)
    assert item is not None
    assert item["detail"].startswith("4 alert groups have no verdict from ")
    assert item["detail"].endswith(f" UTC. {routes_meta.ALERT_CAP_SENTENCE}")
    assert "30 days" in routes_meta.ALERT_CAP_SENTENCE
    # The row of the console prints ``why``. The cap sentence stood in
    # ``detail`` only, and no text on screen said that a cap cut the window
    # (review of lane H 2026-12-15).
    assert item["why"] == item["detail"]
    assert item["href"].startswith("/alerts?range=custom&from=")
    assert item["ageGroup"] == "older"


def test_a_window_in_the_cap_states_no_cap(client: TestClient) -> None:
    since = (datetime.now(UTC) - timedelta(hours=24)).isoformat()
    with patch.object(routes_alerts, "untriaged_group_count", _counts(61, 2)):
        body = _items(client, since=since)
    item = _alert_item(body)
    assert item is not None
    assert routes_meta.ALERT_CAP_SENTENCE not in item["detail"]
    assert routes_meta.ALERT_CAP_SENTENCE not in item["why"]
    assert item["ageGroup"] == "week"


def test_at_all_time_the_item_keeps_the_7_days_of_the_badge(client: TestClient) -> None:
    """NEGATIVE CONTROL: no window reads no window."""
    counts = _counts(61, 9)
    with patch.object(routes_alerts, "untriaged_group_count", counts):
        body = _items(client)
    item = _alert_item(body)
    assert item is not None
    assert item["detail"] == "61 alert groups have no verdict in the last 7 days."
    assert body["counts_by_type"]["alert_group"] == 61
    windows = [(c.kwargs.get("since"), c.kwargs.get("until")) for c in counts.call_args_list]
    assert all(w == (None, None) for w in windows)


def test_a_window_with_no_group_has_no_item(client: TestClient) -> None:
    since = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    with patch.object(routes_alerts, "untriaged_group_count", _counts(61, 0)):
        body = _items(client, since=since)
    assert _alert_item(body) is None
    assert body["counts_by_type"]["alert_group"] == 0


def test_a_failed_grid_read_names_the_alerts(client: TestClient) -> None:
    since = (datetime.now(UTC) - timedelta(days=2)).isoformat()

    async def fail(_request: Any, **kwargs: Any) -> tuple[int, bool]:
        if kwargs.get("since") is not None:
            raise TimeoutError("grid")
        return 61, False

    with patch.object(routes_alerts, "untriaged_group_count", AsyncMock(side_effect=fail)):
        body = _items(client, since=since)
    assert "alerts" in body["unknown"]
    assert _alert_item(body) is None
