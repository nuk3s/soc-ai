"""The group acknowledge of an action card fails closed when the store does not answer (Q16a).

Review 3, Q16a: the group read caught any error of the verdict read and held
no alert back. A press then wrote each alert of the group, an alert with a
true positive of its own too, and the scope sentence named no hold. The
read now gives no group plan on a store error. The press falls back to the
one alert of the investigation, and both sentences name the store.

The data is synthetic: placeholder ids, addresses and rule names.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from tests.test_dogfood_20261006_investigation import (
    _GROUP,
    _ack_fixture,
    _write_tool,
    client,
)

__all__ = ["client"]

_SCOPE = (
    "soc-ai could not read the verdicts of the other alerts of this rule from the store. "
    "The acknowledge covers this alert only."
)
_RESULT = (
    "Alert acknowledged in Security Onion. soc-ai could not read the verdicts of the "
    "other alerts of this rule from the store. soc-ai acknowledged no other alert."
)


def _store_down() -> Any:
    return patch(
        "soc_ai.store.investigations.latest_for_pairs",
        AsyncMock(side_effect=RuntimeError("the store did not answer")),
    )


def test_a_store_failure_states_the_one_alert_before_the_press(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        _store_down(),
    ):
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body["scope"] == "alert"
    assert body["count"] == 1
    assert body["sentence"] == _SCOPE


def test_a_store_failure_writes_the_one_alert_only(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
        _store_down(),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    # e3 holds a true positive of its own. No alert of the group takes a write.
    assert [c["alert_id"] for c in calls] == ["own"]
    assert body["status"] == "executed"
    assert body["count"] == 1
    assert body["detail"] == _RESULT


def test_a_store_failure_after_a_counted_scope_writes_nothing(client: TestClient) -> None:
    # The button stated a count of the group. The press reads no group plan,
    # so the count changed, and the press writes nothing. Before, the plan
    # held 4 alerts with the true positive e3, and the press wrote each.
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
        _store_down(),
    ):
        res = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"expected": 4}
        )
    assert res.status_code == 409, res.text
    assert calls == []


def test_control_a_store_that_answers_holds_the_true_positive(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
    ):
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body["scope"] == "group"
    assert body["held"] == 1
