"""The page states the wait of a true positive that Needs you lists with no waiting action.

Range 2026-12-21, R2C-02. Needs you listed a true positive with "Waits for
92 days" and the step "Dismiss the recommended action". Each recommended
write was blocked by a rule of a fact that can change, so no action waited
and "Mark as handled" did not apply. The page read "Nothing waits on you."
and put the Dismiss in a shut fold, because the page record held no fact of
that wait. The record now carries ``waitsNoActionStep``: the label of the row
step, by the rule of the row.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from soc_ai.api.webui import _timeline

from tests.test_needs_you_handled import _page
from tests.test_needs_you_no_card_step import _seed_lead_run
from tests.test_one_wait_rule import _items
from tests.test_threats_api import _ESCALATE, _seed_hosts, _seed_run, client  # noqa: F401

_COMMENT = {
    "tool_name": "add_case_comment",
    "tool_args": {"comment": "The host sent exploit requests."},
    "rationale": "Note the exploit requests on the case.",
}


def test_a_blocked_write_that_can_open_gives_the_step_of_the_row(
    client: TestClient,  # noqa: F811
) -> None:
    _seed_hosts(client)
    run = _seed_run(client, "r-comment", actions=[_COMMENT])
    item = _items(client)[run]
    assert item["action"]["label"] == "Dismiss the recommended action"
    page = _page(client, run)
    (card,) = page["actions"]
    assert card["blockedReason"] and not card["waits"]
    assert page["canMarkHandled"] is False
    # The page and the row read one rule.
    assert page["waitsNoActionStep"] == item["action"]["label"]
    # The Dismiss decides the run: the run leaves Needs you, and the page
    # states no wait.
    res = client.post(f"/api/v1/investigations/{run}/actions/0/dismiss", json={})
    assert res.status_code == 200, res.text
    assert run not in _items(client)
    assert _page(client, run)["waitsNoActionStep"] is None


def test_a_waiting_action_gives_no_step(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: the count of the waiting actions states that wait."""
    _seed_hosts(client)
    run = _seed_run(client, "r-escalate", actions=[_ESCALATE])
    assert run in _items(client)
    assert _page(client, run)["waitsNoActionStep"] is None


def test_mark_as_handled_gives_no_step(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: the page states that wait with "Mark as handled"."""
    _seed_hosts(client)
    run = _seed_lead_run(client, 10, actions=[_ESCALATE])
    page = _page(client, run)
    assert page["canMarkHandled"] is True
    assert page["waitsNoActionStep"] is None


def test_a_false_positive_gives_no_step(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: Needs you holds no false positive by this rule."""
    _seed_hosts(client)
    run = _seed_run(client, "r-fp", verdict="false_positive", actions=[_COMMENT])
    assert _page(client, run)["waitsNoActionStep"] is None


_ACK_GONE = {
    "tool_name": "ack_alert",
    "tool_args": {"alert_id": "r-gone"},
    "rationale": "Close the alert in Security Onion.",
}


def test_an_acknowledge_of_a_gone_alert_waits_on_the_page_as_in_needs_you(
    client: TestClient,  # noqa: F811
) -> None:
    """The merge of the must fix brief (F2, R2C-02) and wave 2a (ACK2-1).

    Needs you reads no grid, so it lists a true positive whose alert the grid
    no longer holds with the step "Acknowledge". The page blocked that
    acknowledge with ``waits`` false and stated no step, so it read "Nothing
    waits on you." over the listed investigation. The page now counts the
    wait and keeps the block, so the write is off and the Dismiss is on.
    """
    _seed_hosts(client)
    run = _seed_run(client, "r-gone", actions=[_ACK_GONE])
    item = _items(client)[run]
    assert item["action"]["label"] == "Acknowledge"
    gone = AsyncMock(return_value=_timeline.ALERT_GONE_STATE)
    with patch("soc_ai.api.webui._timeline._alert_ack_state", gone):
        page = _page(client, run)
    (card,) = page["actions"]
    assert card["blockedCode"] == "alert_gone"
    assert card["waits"] is True
    # The dismiss of the card decides the investigation.
    res = client.post(f"/api/v1/investigations/{run}/actions/0/dismiss", json={})
    assert res.status_code == 200, res.text
    assert run not in _items(client)


def test_control_a_gone_alert_of_a_run_that_needs_you_does_not_list_waits_on_no_one(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: a false positive that Needs you does not list waits on no one."""
    _seed_hosts(client)
    run = _seed_run(client, "r-gone-auth", actions=[_ACK_GONE], verdict="false_positive")
    assert run not in _items(client)
    gone = AsyncMock(return_value=_timeline.ALERT_GONE_STATE)
    with patch("soc_ai.api.webui._timeline._alert_ack_state", gone):
        (card,) = _page(client, run)["actions"]
    assert card["blockedCode"] == "alert_gone"
    assert card["waits"] is False
