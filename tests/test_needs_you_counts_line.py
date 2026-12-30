"""The counts line of Needs you (decisions P-01 and P-02).

The line states the alert groups, the events and the verdicts of one range. A
number that differs from the Alerts list of the same range is false, so the
tests compare the two answers. The grid is a fake, and the data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui import routes_alerts
from soc_ai.config import Settings
from soc_ai.webui.alerts_query import AlertGroup, GroupPage

from tests.test_campaign_facts import seed_run
from tests.test_rule_decision_api import _client

_READ = "untriaged_group_count"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


def _row(name: str, verdict: str = "untriaged", **over: Any) -> SimpleNamespace:
    base = {"kind": "suricata", "count": 2, "fallback": False, "windowVerdict": None}
    return SimpleNamespace(**(base | {"name": name, "verdict": verdict} | over))


def _rows() -> list[SimpleNamespace]:
    return [
        _row("tp", "true_positive", count=5),
        # A later false positive does not hide the true positive of the window.
        _row("tp-window", "false_positive", windowVerdict="true_positive"),
        _row("nmi", "needs_more_info"),
        _row("fp", "false_positive"),
        _row("none"),
        # A pipeline fallback reached no verdict.
        _row("fallback", "needs_more_info", fallback=True),
        # An investigation in flight does not take the group out of the chip.
        _row("in-flight", triaging=True),
    ]


def _groups(**over: Any) -> ny_facts.UntriagedGroups:
    return ny_facts.UntriagedGroups(3, alerts=ny_facts.alert_counts(_rows()), **over)


def _get(client: TestClient, groups: ny_facts.UntriagedGroups, **params: Any) -> dict[str, Any]:
    with patch.object(routes_alerts, _READ, AsyncMock(return_value=groups)):
        res = client.get("/api/v1/needs-you/items", params=params)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def test_the_verdicts_add_up_and_no_verdict_is_the_rule_of_the_chip() -> None:
    counts = ny_facts.alert_counts(_rows())
    assert (counts.groups, counts.events) == (7, 17)
    assert counts.verdicts == {
        "true_positive": 2,
        "needs_more_info": 1,
        "inconclusive": 0,
        "false_positive": 1,
        "untriaged": 3,
    }
    assert sum(counts.verdicts.values()) == counts.groups
    waits = [r for r in _rows() if routes_alerts._waits_for_verdict(r)]  # type: ignore[arg-type]
    assert counts.verdicts["untriaged"] == len(waits)


def test_a_group_of_two_reads_counts_once() -> None:
    """A cut read is followed by one read for each severe severity."""
    counts = ny_facts.alert_counts([_row("a", count=9), _row("a", count=1), _row("b", count=1)])
    assert (counts.groups, counts.events, counts.verdicts["untriaged"]) == (2, 10, 2)


def test_at_all_time_the_line_states_the_last_7_days(client: TestClient) -> None:
    line = _get(client, _groups())["alerts"]
    assert (line["range"], line["label"], line["href"]) == (
        "7d",
        "Last 7 days",
        "/alerts?range=7d",
    )
    span = datetime.fromisoformat(line["until"]) - datetime.fromisoformat(line["since"])
    assert span == timedelta(days=7)
    assert (line["groups"], line["events"]) == (7, 17)
    assert (line["capped"], line["floor"], line["incomplete"]) == (False, False, None)


@pytest.mark.parametrize(
    ("days", "range_", "label", "capped"),
    [
        (1, "24h", "Last 24 hours", False),
        (30, "30d", "Last 30 days", False),
        (90, "30d", "Last 30 days", True),
    ],
)
def test_under_a_range_the_line_states_that_range(
    client: TestClient, days: int, range_: str, label: str, capped: bool
) -> None:
    since = datetime.now(UTC) - timedelta(days=days)
    line = _get(client, _groups(), since=since.isoformat())["alerts"]
    assert (line["range"], line["label"], line["capped"]) == (range_, label, capped)


def test_a_past_window_states_its_bounds(client: TestClient) -> None:
    now = datetime.now(UTC)
    since, until = now - timedelta(days=5), now - timedelta(days=3)
    line = _get(client, _groups(), since=since.isoformat(), until=until.isoformat())["alerts"]
    assert line["range"] == "custom"
    assert line["label"].startswith("From ")
    assert line["href"].startswith("/alerts?range=custom&from=")


def test_the_line_marks_an_incomplete_read(client: TestClient) -> None:
    line = _get(client, _groups(floor=True, incomplete="1 of 2 clusters did not answer"))["alerts"]
    assert (line["floor"], line["incomplete"]) == (True, "1 of 2 clusters did not answer")


def test_a_read_with_no_counts_and_a_failed_read_give_no_line(client: TestClient) -> None:
    assert _get(client, ny_facts.UntriagedGroups(3))["alerts"] is None
    client.app.state._needs_you_alert_cache = None  # type: ignore[attr-defined]
    with patch.object(routes_alerts, _READ, AsyncMock(side_effect=RuntimeError("grid"))):
        body = client.get("/api/v1/needs-you/items").json()
    assert body["alerts"] is None
    assert body["unknown"] == ["alerts"]


def test_the_outcome_of_a_row_is_the_outcome_of_the_alerts_page() -> None:
    """The branches of ``outcomeOf`` in frontend/src/lib/alertFilters.ts."""
    found = Counter(ny_facts.group_outcome(r) for r in _rows())
    assert found["true_positive"] == 2
    row = _row("x", "needs_more_info", fallback=True, windowVerdict="false_positive")
    assert ny_facts.group_outcome(row) == "false_positive"


def test_the_numbers_equal_the_alerts_list_of_the_same_range(client: TestClient) -> None:
    """One fake grid answers the two routes, and Needs you reads it one time."""
    now = datetime.now(UTC)
    page = GroupPage(
        [
            AlertGroup(
                rule_name=f"ET TEST rule {n}",
                count=n + 1,
                severity="medium",
                latest_ts=(now - timedelta(hours=n + 1)).isoformat(),
                latest_id=f"ev-{n}",
            )
            for n in range(4)
        ],
        10,
    )

    async def seed() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            for n, verdict in enumerate(["true_positive", "needs_more_info", "false_positive"]):
                await seed_run(db, f"ev-{n}", rule=f"ET TEST rule {n}", verdict=verdict)

    asyncio.run(seed())
    grid = AsyncMock(return_value=page)
    with patch("soc_ai.webui.alerts_query.fetch_groups", grid):
        line = client.get("/api/v1/needs-you/items").json()["alerts"]
        assert grid.await_count == 1
        listed = client.get(f"/api/v1{line['href']}&hide_acked=true").json()["groups"]
    assert (line["groups"], line["events"]) == (len(listed), sum(g["count"] for g in listed))
    found = Counter(g["windowVerdict"] or g["verdict"] for g in listed)
    assert {k: n for k, n in line["verdicts"].items() if n} == dict(found)
    assert line["verdicts"]["untriaged"] == 1
