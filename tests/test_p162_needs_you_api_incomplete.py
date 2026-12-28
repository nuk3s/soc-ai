"""``GET /needs-you`` marks an alert count from an incomplete read (dogfood of 1.6.3, AL-34).

``alert_floor`` names the group limit of the grid. A skipped cluster is another cause, so it
has a field of its own.
"""

from __future__ import annotations

from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.needs_you_facts import UntriagedGroups
from soc_ai.config import Settings

from tests.test_rule_decision_api import _client

_READ = "soc_ai.api.webui.routes_alerts.untriaged_group_count"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


@pytest.mark.parametrize(
    ("groups", "floor", "incomplete"),
    [
        (UntriagedGroups(count=2, incomplete="1 of 2 clusters did not answer"), False, True),
        (UntriagedGroups(count=2, floor=True), True, False),
        (UntriagedGroups(count=2), False, False),
    ],
    ids=["incomplete", "group_limit", "whole"],
)
def test_the_count_marks_an_incomplete_read(
    client: TestClient, groups: UntriagedGroups, floor: bool, incomplete: bool
) -> None:
    with patch(_READ, AsyncMock(return_value=groups)):
        body = client.get("/api/v1/needs-you").json()
    assert (body["alert_floor"], body["alert_incomplete"]) == (floor, incomplete)


def test_a_failed_read_is_unknown_and_not_incomplete(client: TestClient) -> None:
    with patch(_READ, AsyncMock(side_effect=TimeoutError("grid"))):
        body = client.get("/api/v1/needs-you").json()
    assert "untriaged_groups" in body["unknown"]
    assert body["alert_incomplete"] is False
