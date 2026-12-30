"""The alert groups item of Needs you under the page window (lane D2).

The item takes the window of the page, capped at its last 30 days, and
states the window and the cap. With no window it keeps the 7 days of the
badge. ``routes_alerts.untriaged_group_count`` reads the window as an
absolute window of the Alerts list. The grid is a fake, and the data is
synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_alerts, routes_meta
from soc_ai.api.webui.needs_you_facts import UntriagedGroups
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


def _group(verdict: str = "untriaged", **over: Any) -> SimpleNamespace:
    """One row of the Alerts list, with the fields that the count reads."""
    row = {"kind": "suricata", "name": "ET TEST rule", "sev": "low", "fallback": False}
    return SimpleNamespace(
        **(row | {"verdict": verdict, "windowVerdict": None, "attemptFailed": False} | over)
    )


def _queue(*groups: str | SimpleNamespace, **over: Any) -> SimpleNamespace:
    rows = [
        g if isinstance(g, SimpleNamespace) else _group(g, name=f"r{i}")
        for i, g in enumerate(groups)
    ]
    return SimpleNamespace(**({"groups": rows, "truncated": False, "incomplete": None} | over))


async def _read(listed: AsyncMock, **window: Any) -> Any:
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=None)))
    with (
        patch.object(routes_alerts, "list_alerts", listed),
        patch.object(routes_alerts, "get_elastic", lambda _r: None),
    ):
        return await routes_alerts.untriaged_group_count(request, **window)  # type: ignore[arg-type]


def test_the_count_reads_an_absolute_window_of_the_alerts_list() -> None:
    listed = AsyncMock(return_value=_queue("untriaged", "untriaged", "false_positive"))
    since = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=90)
    groups = asyncio.run(_read(listed, since=since))
    assert (groups.count, groups.floor) == (2, False)
    kwargs = listed.call_args.kwargs
    assert kwargs["range_"] == "custom"
    low = datetime.fromisoformat(kwargs["from_"].replace("Z", "+00:00"))
    high = datetime.fromisoformat(kwargs["to"].replace("Z", "+00:00"))
    assert kwargs["from_"].endswith("Z") and kwargs["to"].endswith("Z")
    # The read keeps the last 30 days of the window.
    assert high - low == timedelta(days=30)


def test_with_no_window_the_count_reads_the_7_days_of_the_badge() -> None:
    """POSITIVE CONTROL: the badge read does not change."""
    listed = AsyncMock(return_value=_queue("untriaged"))
    asyncio.run(_read(listed))
    kwargs = listed.call_args.kwargs
    assert kwargs["range_"] == "7d"
    assert kwargs["from_"] is None and kwargs["to"] is None


# -- the item ------------------------------------------------------------------


def _counts(whole: int, window: int) -> AsyncMock:
    """The grid count: ``whole`` for the 7 days of the badge, ``window`` for a window."""

    async def count(_request: Any, **kwargs: Any) -> UntriagedGroups:
        windowed = kwargs.get("since") is not None or kwargs.get("until") is not None
        return UntriagedGroups(window if windowed else whole)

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

    async def floor_of_window(_request: Any, **kwargs: Any) -> UntriagedGroups:
        windowed = kwargs.get("since") is not None or kwargs.get("until") is not None
        return UntriagedGroups(12, True) if windowed else UntriagedGroups(200)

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

    async def floor_of_week(_request: Any, **kwargs: Any) -> UntriagedGroups:
        windowed = kwargs.get("since") is not None or kwargs.get("until") is not None
        return UntriagedGroups(5) if windowed else UntriagedGroups(200, True)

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

    async def fail(_request: Any, **kwargs: Any) -> UntriagedGroups:
        if kwargs.get("since") is not None:
            raise TimeoutError("grid")
        return UntriagedGroups(61)

    with patch.object(routes_alerts, "untriaged_group_count", AsyncMock(side_effect=fail)):
        body = _items(client, since=since)
    assert "alerts" in body["unknown"]
    assert _alert_item(body) is None


# -- the severity and the names (panel 1.6.2, M2) -------------------------------

_HIGH = "ET MALWARE Test CnC Checkin"
_CRITICAL = "ET MALWARE Test Beacon"


def _severe_item(
    client: TestClient, listed: AsyncMock, **params: Any
) -> tuple[Any, dict[str, Any]]:
    with patch.object(routes_alerts, "list_alerts", listed):
        body = _items(client, **params)
    return _alert_item(body), body


@pytest.mark.parametrize("windowed", [False, True], ids=["all_time", "window"])
def test_a_high_group_gives_the_row_its_severity_and_its_name(
    client: TestClient, windowed: bool
) -> None:
    listed = AsyncMock(return_value=_queue(_group(), _group(sev="high", name=_HIGH)))
    params = {"since": (datetime.now(UTC) - timedelta(days=7)).isoformat()} if windowed else {}
    item, body = _severe_item(client, listed, **params)
    assert item["severity"] == "high"
    assert item["title"] == "1 alert group of High severity has no verdict"
    assert item["why"] == (
        f"2 alert groups have no verdict in the last 7 days. The most severe: {_HIGH}."
    )
    assert item["detail"] == item["why"]
    # The place and the counts of the row stay (design A).
    assert item["part"] == "housekeeping"
    assert body["total"] == body["counts_by_type"]["alert_group"] == 2


def test_the_row_names_two_rules_the_critical_one_first(client: TestClient) -> None:
    listed = AsyncMock(
        return_value=_queue(
            _group(sev="high", name=_HIGH),
            _group(sev="high", name="ET MALWARE Test third"),
            _group(sev="critical", name=_CRITICAL),
        )
    )
    item, _ = _severe_item(client, listed)
    assert item["severity"] == "critical"
    assert item["title"] == "3 alert groups of Critical or High severity have no verdict"
    assert item["why"].endswith(f" The most severe: {_CRITICAL}, {_HIGH}.")


def test_a_critical_group_alone_reads_critical(client: TestClient) -> None:
    listed = AsyncMock(return_value=_queue(_group(sev="critical", name=_CRITICAL)))
    item, _ = _severe_item(client, listed)
    assert item["title"] == "1 alert group of Critical severity has no verdict"


def test_a_low_group_alone_gives_the_count_of_the_groups(client: TestClient) -> None:
    """NEGATIVE CONTROL. A High group with a verdict is not named."""
    listed = AsyncMock(
        return_value=_queue(_group(), _group("false_positive", sev="high", name=_HIGH))
    )
    item, _ = _severe_item(client, listed)
    assert item["severity"] is None
    assert item["title"] == "1 alert group has no verdict"
    assert item["why"] == "1 alert group has no verdict in the last 7 days."


def _by_severity(first: SimpleNamespace, **severe: Any) -> AsyncMock:
    async def listed(_request: Any, **kwargs: Any) -> SimpleNamespace:
        answer = severe.get(kwargs["severity"], _queue()) if kwargs["severity"] else first
        if isinstance(answer, Exception):
            raise answer
        return answer

    return AsyncMock(side_effect=listed)


def test_a_cut_read_still_names_a_rare_high_group(client: TestClient) -> None:
    """The read keeps the groups with the most events. One event is the first it drops."""
    first = _queue(_group(name="ET SCAN Test noise"), truncated=True)
    listed = _by_severity(first, high=_queue(_group(sev="high", name=_HIGH)))
    item, _ = _severe_item(client, listed)
    assert item["severity"] == "high"
    # The read of the severity was whole, so its count is no floor.
    assert item["title"] == "1 alert group of High severity has no verdict"
    # The noise and the group of the severity read: the count holds both.
    assert item["why"].startswith("At least 2 alert groups have no verdict")
    assert _HIGH in item["why"]
    windows = {(c.kwargs["range_"], c.kwargs["hide_acked"]) for c in listed.call_args_list}
    assert windows == {("7d", True)}


@pytest.mark.parametrize("windowed", [False, True], ids=["all_time", "window"])
def test_a_cut_read_with_no_waiting_group_still_has_the_item(
    client: TestClient, windowed: bool
) -> None:
    """Each of the noisiest groups has a verdict, and the High group is past the cut."""
    first = _queue(_group("false_positive", name="ET SCAN Test noise"), truncated=True)
    listed = _by_severity(first, high=_queue(_group(sev="high", name=_HIGH)))
    params = {"since": (datetime.now(UTC) - timedelta(days=7)).isoformat()} if windowed else {}
    item, body = _severe_item(client, listed, **params)
    assert item["title"] == "1 alert group of High severity has no verdict"
    assert item["why"].startswith("At least 1 alert group has no verdict")
    assert body["total"] == body["counts_by_type"]["alert_group"] == 1


def test_the_count_holds_the_groups_that_the_title_names(client: TestClient) -> None:
    first = _queue(_group(name="ET SCAN Test noise"), truncated=True)
    severe = _queue(*(_group(sev="high", name=f"ET MALWARE Test {i}") for i in range(3)))
    item, body = _severe_item(client, _by_severity(first, high=severe))
    assert item["title"] == "3 alert groups of High severity have no verdict"
    assert item["why"].startswith("At least 4 alert groups have no verdict")
    assert body["total"] == 4


def test_a_cut_read_with_a_failed_severity_read_and_no_group_is_unknown(
    client: TestClient,
) -> None:
    """Nothing was found and a part was not read, so the page does not state zero."""
    first = _queue(_group("false_positive"), truncated=True)
    item, body = _severe_item(client, _by_severity(first, critical=TimeoutError("grid")))
    assert item is None
    assert "alerts" in body["unknown"]


def test_a_cut_read_with_no_waiting_group_at_all_has_no_item(client: TestClient) -> None:
    """NEGATIVE CONTROL. Each read answered, and each group has a verdict."""
    first = _queue(_group("false_positive"), truncated=True)
    item, body = _severe_item(client, _by_severity(first))
    assert item is None
    assert body["total"] == 0
    assert "alerts" not in body["unknown"]


def test_a_group_in_two_reads_counts_once(client: TestClient) -> None:
    high = _group(sev="high", name=_HIGH)
    item, _ = _severe_item(client, _by_severity(_queue(high, truncated=True), high=_queue(high)))
    assert item["title"] == "1 alert group of High severity has no verdict"


def test_a_failed_severity_read_keeps_the_count(client: TestClient) -> None:
    first = _queue(_group(), _group(sev="high", name=_HIGH), truncated=True)
    listed = _by_severity(first, critical=TimeoutError("grid"))
    item, body = _severe_item(client, listed)
    assert "alerts" not in body["unknown"]
    assert item["title"] == "At least 1 alert group of High severity has no verdict"
    assert item["why"].startswith("At least 2 alert groups have no verdict")


def test_a_whole_read_reads_the_grid_once() -> None:
    """NEGATIVE CONTROL. Only a cut read costs the two more reads."""
    listed = AsyncMock(return_value=_queue(_group(sev="high", name=_HIGH)))
    asyncio.run(_read(listed))
    assert listed.await_count == 1


# -- an incomplete read (panel 1.6.2, F4) ----------------------------------------

_SKIPPED = "1 of 2 clusters did not answer in full (sensor-b skipped)"


@pytest.mark.parametrize("windowed", [False, True], ids=["all_time", "window"])
def test_an_incomplete_read_states_its_cause(client: TestClient, windowed: bool) -> None:
    listed = AsyncMock(return_value=_queue(_group(), incomplete=_SKIPPED))
    params = {"since": (datetime.now(UTC) - timedelta(days=7)).isoformat()} if windowed else {}
    item, _ = _severe_item(client, listed, **params)
    assert item["why"] == (
        "At least 1 alert group has no verdict in the last 7 days. "
        f"This read is incomplete: {_SKIPPED}."
    )
    assert (item["count"], item["floor"]) == (1, True)


def test_an_incomplete_severity_read_states_its_cause(client: TestClient) -> None:
    severe = _queue(_group(sev="high", name=_HIGH), incomplete=_SKIPPED)
    item, _ = _severe_item(client, _by_severity(_queue(_group(), truncated=True), high=severe))
    assert item["title"] == "At least 1 alert group of High severity has no verdict"
    assert item["why"].endswith(f" This read is incomplete: {_SKIPPED}.")


def test_the_floor_of_the_badge_keeps_the_group_limit_as_its_cause(client: TestClient) -> None:
    """The text of the strip names the group limit, which is false for a skipped cluster."""
    listed = AsyncMock(return_value=_queue(_group(), incomplete=_SKIPPED))
    with patch.object(routes_alerts, "list_alerts", listed):
        assert client.get("/api/v1/needs-you").json()["alert_floor"] is False


# -- a failed investigation (panel 1.6.2, M24) -----------------------------------


@pytest.mark.parametrize("windowed", [False, True], ids=["all_time", "window"])
def test_the_row_states_the_failed_investigations(client: TestClient, windowed: bool) -> None:
    listed = AsyncMock(return_value=_queue(_group(name="a", attemptFailed=True), _group(name="b")))
    params = {"since": (datetime.now(UTC) - timedelta(days=7)).isoformat()} if windowed else {}
    item, _ = _severe_item(client, listed, **params)
    assert item["why"] == (
        "2 alert groups have no verdict in the last 7 days. The investigation of 1 group failed."
    )


def test_the_row_counts_more_than_one_failure(client: TestClient) -> None:
    rows = [_group(name=f"r{i}", attemptFailed=True) for i in range(3)]
    item, _ = _severe_item(client, AsyncMock(return_value=_queue(*rows)))
    assert item["why"].endswith(" The investigations of 3 groups failed.")


def test_a_high_group_whose_triage_ended_in_a_fallback_has_an_item(client: TestClient) -> None:
    """A pipeline fallback is a failure with a placeholder verdict. No other item holds it."""
    fallback = _group("needs_more_info", sev="high", name=_HIGH, fallback=True, attemptFailed=True)
    item, body = _severe_item(client, AsyncMock(return_value=_queue(fallback)))
    assert item["title"] == "1 alert group of High severity has no verdict"
    assert item["why"].endswith(f"The most severe: {_HIGH}. The investigation of 1 group failed.")
    assert body["total"] == body["counts_by_type"]["alert_group"] == 1


def test_a_fallback_with_a_verdict_in_the_window_is_not_counted(client: TestClient) -> None:
    """NEGATIVE CONTROL. The list shows the group under the verdict of the window."""
    group = _group("needs_more_info", fallback=True, windowVerdict="false_positive")
    item, body = _severe_item(client, AsyncMock(return_value=_queue(group)))
    assert item is None
    assert body["total"] == 0
