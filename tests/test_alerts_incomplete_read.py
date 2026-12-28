"""The Alerts list of a grid that answered in part says so (panel 1.6.2, F4).

One of two clusters did not answer. The list went from 45 groups to 36 with
"updated now" and no word, because the client logged the fact and dropped it.
"""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_alerts
from soc_ai.config import Settings
from soc_ai.webui.alerts_query import AlertGroup, GroupPage

from tests.test_rule_decision_api import _client

_SKIPPED = "1 of 2 clusters did not answer in full (sensor-b skipped)"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


def _page(incomplete: str | None) -> GroupPage:
    group = AlertGroup(
        rule_name="ET SCAN Test Detection",
        count=3,
        severity="high",
        latest_ts="2026-12-24T10:00:00Z",
        latest_id="ev-1",
    )
    return GroupPage([group], 3, incomplete=incomplete)


@pytest.mark.parametrize("incomplete", [_SKIPPED, None], ids=["skipped_cluster", "whole_read"])
def test_the_list_sends_what_the_read_left_out(client: TestClient, incomplete: str | None) -> None:
    with patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=_page(incomplete))):
        body = client.get("/api/v1/alerts").json()
    assert body["incomplete"] == incomplete
    assert body["truncated"] is False
    assert [g["name"] for g in body["groups"]] == ["ET SCAN Test Detection"]


async def test_the_floor_of_needs_you_keeps_the_group_limit_as_its_only_cause() -> None:
    """Its text says "The grid stopped at its group limit", which is false here."""
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=None)))
    queue = SimpleNamespace(
        groups=[
            SimpleNamespace(
                verdict="untriaged",
                fallback=False,
                windowVerdict=None,
                attemptFailed=False,
                kind="suricata",
                name="ET TEST rule",
                sev="low",
            )
        ],
        truncated=False,
        incomplete=_SKIPPED,
    )
    with (
        patch.object(routes_alerts, "list_alerts", AsyncMock(return_value=queue)),
        patch.object(routes_alerts, "get_elastic", lambda _r: None),
    ):
        groups = await routes_alerts.untriaged_group_count(request)  # type: ignore[arg-type]
    assert (groups.count, groups.floor, groups.incomplete) == (1, False, _SKIPPED)
