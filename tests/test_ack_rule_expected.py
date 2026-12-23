"""The count of the rule button against the count of the press (review of
the bar 2026-12-19, finding 3).

The rule button of an ack states "Acknowledge rule · N alerts" from the scope
read. The press sent only the scope, and the server planned the group again
at the press. On a page that stayed open the label stated 12 while one press
acknowledged 57, with no undo. The console now sends the count of the label
as ``expected``, and the server refuses a press whose plan holds another
count. Nothing is written, and the console reads the new count.

Every refusal has a negative control beside it: a press with the stated
count, and a press with no count from an older console.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app

from tests.test_dogfood_20261006_investigation import _GROUP, _ack_fixture, _write_tool


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


def _press(
    client: TestClient, inv_id: str, body: dict[str, Any] | None, group: Any
) -> tuple[Any, list[dict[str, Any]]]:
    calls: list[dict[str, Any]] = []
    fetch = group if isinstance(group, AsyncMock) else AsyncMock(return_value=group)
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", fetch),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute", json=body)
    return resp, calls


def test_a_press_with_the_count_of_the_plan_writes_the_group(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    # e1, e2 and the alert of this run. e3 holds a true positive.
    resp, calls = _press(client, inv_id, {"scope": "group", "expected": 3}, _GROUP)
    assert resp.status_code == 200, resp.text
    assert resp.json()["count"] == 3
    assert sorted(c["alert_id"] for c in calls) == ["e1", "e2", "own"]


def test_a_press_with_another_count_writes_nothing_and_states_the_new_count(
    client: TestClient,
) -> None:
    inv_id = _ack_fixture(client)
    resp, calls = _press(client, inv_id, {"scope": "group", "expected": 2}, _GROUP)
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert detail["reason"] == "ack_count_changed"
    assert detail["count"] == 3
    assert detail["hint"] == (
        "The alerts of this rule changed after soc-ai counted them. "
        "soc-ai acknowledged no alert. The button now states the new count."
    )
    assert calls == []
    # Nothing was written, so the action still waits: a press with the new
    # count writes the group.
    again, calls = _press(client, inv_id, {"scope": "group", "expected": 3}, _GROUP)
    assert again.status_code == 200, again.text
    assert again.json()["count"] == 3
    assert len(calls) == 3


def test_a_press_with_a_count_writes_nothing_when_the_group_read_fails(
    client: TestClient,
) -> None:
    """The label stated a count, and the press would write this alert only."""
    inv_id = _ack_fixture(client)
    down = AsyncMock(side_effect=RuntimeError("grid down"))
    resp, calls = _press(client, inv_id, {"scope": "group", "expected": 3}, down)
    assert resp.status_code == 409, resp.text
    assert resp.json()["detail"]["reason"] == "ack_count_changed"
    assert resp.json()["detail"]["count"] is None
    assert calls == []


def test_a_press_with_no_count_keeps_the_old_contract(client: TestClient) -> None:
    """NEGATIVE CONTROL: an older console and the label "alert count not
    known" send no count. The press plans the group and writes it."""
    inv_id = _ack_fixture(client)
    resp, calls = _press(client, inv_id, {"scope": "group"}, _GROUP)
    assert resp.status_code == 200, resp.text
    assert len(calls) == 3


def test_this_alert_only_ignores_a_count(client: TestClient) -> None:
    """NEGATIVE CONTROL: "Acknowledge this alert" writes one alert. A count
    in its body checks nothing."""
    inv_id = _ack_fixture(client)
    resp, calls = _press(client, inv_id, {"scope": "alert", "expected": 99}, _GROUP)
    assert resp.status_code == 200, resp.text
    assert [c["alert_id"] for c in calls] == ["own"]


def test_the_count_is_never_negative(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    resp, calls = _press(client, inv_id, {"scope": "group", "expected": -1}, _GROUP)
    assert resp.status_code == 422
    assert calls == []
