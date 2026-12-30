"""A take or a release of the mark of a colleague names the owner that the caller saw (P-09).

One press released the rule of a colleague, and the bulk take took it, with no
check on the server. The data is synthetic.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from tests.test_dogfood_20261019_r2a import _row, client

__all__ = ["client"]

RULE = "ET INFO NTLMv1 Session Setup Response"


def _press(client: TestClient, caller: str, **body: Any) -> Any:
    with patch(
        "soc_ai.api.webui.routes_alert_actions.identify_caller", AsyncMock(return_value=caller)
    ):
        return client.post("/api/v1/alerts/assign", json={"rule_name": RULE, **body})


@pytest.mark.parametrize("unassign", [True, False], ids=["release", "take"])
@pytest.mark.parametrize(
    "seen",
    [{}, {"expected_owner": None}, {"expected_owner": "analyst-3"}],
    ids=["no owner named", "nobody seen", "another person seen"],
)
def test_a_press_on_the_mark_of_a_colleague_is_refused(
    client: TestClient, unassign: bool, seen: dict[str, Any]
) -> None:
    owned_at = _press(client, "analyst-2").json()["ownedAt"]
    res = _press(client, "analyst-1", unassign=unassign, **seen)
    assert res.status_code == 409, res.text
    detail = res.json()["detail"]
    since = owned_at[:16].replace("T", " ")
    assert detail == {
        "reason": "owner_differs",
        "hint": f"analyst-2 owns this alert group since {since} UTC. soc-ai changed nothing.",
        "rule_name": RULE,
        "owner": "analyst-2",
        "ownedAt": owned_at,
    }
    row = _row(client, RULE, "ev-1")
    assert (row["owner"], row["state"]) == ("analyst-2", "owned")


def test_a_press_that_names_the_colleague_takes_and_releases(client: TestClient) -> None:
    _press(client, "analyst-2")
    taken = _press(client, "analyst-1", expected_owner="analyst-2")
    assert taken.status_code == 200, taken.text
    assert (taken.json()["owner"], taken.json()["previousOwner"]) == ("analyst-1", "analyst-2")
    freed = _press(client, "analyst-2", unassign=True, expected_owner="analyst-1")
    assert freed.status_code == 200, freed.text
    assert (freed.json()["owner"], freed.json()["previousOwner"]) == (None, "analyst-1")
    assert _row(client, RULE, "ev-1")["owner"] is None


def test_a_release_of_a_mark_that_is_gone_is_refused(client: TestClient) -> None:
    res = _press(client, "analyst-1", unassign=True, expected_owner="analyst-2")
    assert res.status_code == 409
    detail = res.json()["detail"]
    assert (detail["owner"], detail["ownedAt"]) == (None, None)
    assert detail["hint"] == "Nobody owns this alert group now. soc-ai changed nothing."


def test_control_the_own_mark_and_the_state_need_no_name(client: TestClient) -> None:
    assert _press(client, "analyst-1").status_code == 200
    assert _press(client, "analyst-1").status_code == 200
    assert _press(client, "analyst-1", expected_owner="analyst-1").status_code == 200
    # A change of the state keeps the owner, so a colleague can make it.
    assert _press(client, "analyst-2", state="in_review").status_code == 200
    # A press that names an owner holds for the state too.
    res = _press(client, "analyst-2", state="done", expected_owner="analyst-3")
    assert (res.status_code, res.json()["detail"]["owner"]) == (409, "analyst-1")
    assert _row(client, RULE, "ev-1")["state"] == "in_review"
    assert _press(client, "analyst-1", unassign=True).status_code == 200


@pytest.mark.parametrize("seen", [None, "analyst-2"], ids=["nobody", "a colleague"])
def test_a_take_from_an_old_page_is_refused_for_the_owner_too(
    client: TestClient, seen: str | None
) -> None:
    """The caller owns the rule already, and the page still shows another owner."""
    owned_at = _press(client, "analyst-1").json()["ownedAt"]
    _press(client, "analyst-1", state="in_review")
    res = _press(client, "analyst-1", expected_owner=seen)
    assert res.status_code == 409, res.text
    detail = res.json()["detail"]
    assert (detail["reason"], detail["owner"]) == ("owner_differs", "analyst-1")
    row = _row(client, RULE, "ev-1")
    # The refused take did not set the state back to "owned".
    assert (row["owner"], row["state"]) == ("analyst-1", "in_review")
    assert row["ownedAt"][:19] == owned_at[:19]


def test_the_audit_record_of_a_take_holds_the_earlier_owner(client: TestClient) -> None:
    _press(client, "analyst-2")
    with patch("soc_ai.audit.logger.AuditLogger.log_kind", new_callable=AsyncMock) as log_kind:
        _press(client, "analyst-1")  # refused, so no record
        _press(client, "analyst-1", expected_owner="analyst-2")
    (call,) = log_kind.await_args_list
    payload = call.kwargs["payload"]
    assert (payload["action"], payload["owner"], payload["previous_owner"]) == (
        "assign",
        "analyst-1",
        "analyst-2",
    )


def test_the_audit_record_of_a_release_holds_the_earlier_owner(client: TestClient) -> None:
    _press(client, "analyst-2")
    with patch("soc_ai.audit.logger.AuditLogger.log_kind", new_callable=AsyncMock) as log_kind:
        _press(client, "analyst-1", unassign=True)  # refused, so no record
        _press(client, "analyst-1", unassign=True, expected_owner="analyst-2")
    (call,) = log_kind.await_args_list
    payload = call.kwargs["payload"]
    assert (payload["action"], payload["owner"], payload["previous_owner"]) == (
        "unassign",
        None,
        "analyst-2",
    )
