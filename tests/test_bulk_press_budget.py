"""One press holds one budget of alerts and one of replays (integrated review, 2026-12-15).

The cap of 2,000 alerts and the cap of 200 replays held for each item type
alone. A press of investigations and rules then wrote more alerts than the
cap, and it planned rules that it held back with ``inner_call_cap``. The
types now share both budgets, in the order of the work:

* An Acknowledge press of investigations and rules writes at most the alert
  cap, and its plan states the capped count.
* The plan of the rules counts the replays of the investigations before
  them, so the press does what its plan states.

The grid and the Security Onion write are fakes, and the data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.test_rule_bulk_handler import WRITE_PATH, execute, plan_of, preview, seed, wait, writer
from tests.test_rule_decision_api import _client

ROUTE_WRITE = "soc_ai.api.webui.routes_actions.execute_write_tool"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


def _mixed(client: TestClient) -> dict[str, Any]:
    """Three investigations of rule-a, and the rules rule-b (two alerts) and rule-c (one)."""
    inv = [seed(client, f"a-{i}", "ET BULK rule-a") for i in range(3)]
    seed(client, "b-0", "ET BULK rule-b")
    seed(client, "b-1", "ET BULK rule-b")
    seed(client, "c-0", "ET BULK rule-c")
    ids = [{"type": "investigation", "id": i} for i in inv]
    ids += [{"type": "rule", "id": "ET BULK rule-b"}, {"type": "rule", "id": "ET BULK rule-c"}]
    return preview(client, ids=ids)


def _press(client: TestClient, answer: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    write = writer(client)
    with patch(WRITE_PATH, write), patch(ROUTE_WRITE, write):
        res = execute(client, answer, "acknowledge")
        assert res.status_code == 202, res.text
        press = wait(client, res.json()["press_id"])
    return press, list(write.calls)


def test_one_acknowledge_press_holds_one_alert_budget_across_the_types(
    client: TestClient,
) -> None:
    with (
        patch("soc_ai.webui.bulk_writes.ACK_ALERT_CAP", 2),
        patch("soc_ai.webui.bulk_handlers.rule.ACK_ALERT_CAP", 2),
    ):
        answer = _mixed(client)
        plan = plan_of(answer, "acknowledge")
        assert (plan["applies"], plan["alerts"]) == (2, 2)
        press, calls = _press(client, answer)
    assert len(calls) == 2
    assert press["alerts"] == 2
    assert press["done"] == plan["applies"]


def test_control_with_room_in_the_budget_each_type_writes(client: TestClient) -> None:
    answer = _mixed(client)
    plan = plan_of(answer, "acknowledge")
    assert (plan["applies"], plan["alerts"]) == (5, 6)
    press, calls = _press(client, answer)
    assert len(calls) == 6
    assert press["done"] == 5


def test_the_plan_of_a_later_type_counts_the_replays_of_the_types_before_it(
    client: TestClient,
) -> None:
    with (
        patch("soc_ai.webui.bulk_writes.INNER_CALL_CAP", 3),
        patch("soc_ai.webui.bulk_verbs.INNER_CALL_CAP", 3),
    ):
        answer = _mixed(client)
        plan = plan_of(answer, "acknowledge")
        assert plan["applies"] == 3
        assert {"reason": "over_cap", "count": 2} in plan["skips"]
        press, _calls = _press(client, answer)
    assert press["done"] == plan["applies"]
    assert press["held_back"] == 0
    assert press["state"] == "done"
