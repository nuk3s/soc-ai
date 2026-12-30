"""The escalate of a run names the cases its alert is already on (V3-N2).

The alert of the range was on two Security Onion cases. The action card of
its run read "Open one Security Onion case for this alert.", and the execute
route then opened no case, because the alert was already on one. The Alerts
escalate confirm names and links the cases. The card and the row of the
pending-action list now do the same, from the same two sources the execute
route asks: the escalation ledger first, then the case links of Security
Onion.
"""

from __future__ import annotations

import asyncio
import dataclasses
import time
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from soc_ai.api.webui import action_rules

from tests.anchor_grid import install
from tests.test_action_rule import _ANCHORED_BY_LEAD, _hunt_subject
from tests.test_needs_you_count import client  # noqa: F401 - the shared fixture
from tests.test_pending_action_rows import _ACK, _COMMENT, _ESCALATE, _ESCALATE_2, _ago, _seed

_GRID = "soc_ai.webui.case_links.all_case_ids_for_alert"
_COUNT = "soc_ai.api.webui.routes_actions._pair_count"


def _ledger(client: TestClient, alert_id: str, case_id: str) -> None:  # noqa: F811
    from soc_ai.store.models import AlertEscalation

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            db.add(AlertEscalation(alert_id=alert_id, case_id=case_id, escalated_by="ana"))
            await db.commit()

    asyncio.run(go())


def _detail(client: TestClient, run_id: str) -> dict[str, Any]:  # noqa: F811
    res = client.get(f"/api/v1/investigations/{run_id}")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def test_the_card_names_every_case_of_the_alert(client: TestClient) -> None:  # noqa: F811
    """An anchor outside the alert feed: the write is off, and the cases show."""
    install(client, telemetry={"es-wmi"})
    _seed(client, "INV-WMI", alert_id="es-wmi", actions=[_ESCALATE], hours_ago=2)
    _seed(client, "INV-LEAD-17", alert_id="es-wmi", kind="lead")
    _hunt_subject(client, "INV-LEAD-17")
    grid = AsyncMock(return_value=["case-a", "case-b"])
    with patch(_GRID, grid):
        detail = _detail(client, "INV-WMI")
    assert detail["actions"][0]["blockedReason"] == _ANCHORED_BY_LEAD
    assert [c["id"] for c in detail["alertCases"]] == ["case-a", "case-b"]
    assert all(
        c["url"] is None or c["url"].endswith(f"/#/case/{c['id']}") for c in detail["alertCases"]
    )
    assert detail["alertCasesComplete"] is True
    assert grid.await_args is not None and grid.await_args.args[2] == "es-wmi"


def test_a_failed_grid_read_keeps_the_ledger_case(client: TestClient) -> None:  # noqa: F811
    """The ledger answers when the grid does not. The list is then partial."""
    _seed(client, "INV-ESC", alert_id="es-esc", actions=[_ESCALATE])
    _ledger(client, "es-esc", "case-ledger")
    with patch(_GRID, AsyncMock(side_effect=TimeoutError())):
        detail = _detail(client, "INV-ESC")
    assert [c["id"] for c in detail["alertCases"]] == ["case-ledger"]
    assert detail["alertCasesComplete"] is False


def test_a_run_with_no_waiting_escalate_asks_the_grid_nothing(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL. One grid read per page load, only when it can matter."""
    _seed(client, "INV-ACK", alert_id="es-ack", actions=[_ACK])
    _seed(client, "INV-FINDING", alert_id="es-telemetry", actions=[_ESCALATE], kind="hunt")
    grid = AsyncMock(return_value=["case-a"])
    with patch(_GRID, grid):
        assert _detail(client, "INV-ACK")["alertCases"] == []
        assert _detail(client, "INV-FINDING")["alertCases"] == []
    grid.assert_not_awaited()


def test_the_scope_of_an_escalate_names_the_cases(client: TestClient) -> None:  # noqa: F811
    """The row of the pending-action list reads the scope before its confirm."""
    _seed(client, "INV-ON-CASE", alert_id="es-on-case", actions=[_ESCALATE])
    with patch(_GRID, AsyncMock(return_value=["case-a", "case-b"])):
        scope = client.get("/api/v1/investigations/INV-ON-CASE/actions/0/scope").json()
    assert scope["count"] == 0
    assert [c["id"] for c in scope["cases"]] == ["case-a", "case-b"]
    assert scope["sentence"] == (
        "The alert is already on cases case-a, case-b. soc-ai opens no second case."
    )


def test_the_scope_of_an_escalate_with_no_case_opens_one(client: TestClient) -> None:  # noqa: F811
    """Control: no case on the grid and none in the ledger. The press opens one."""
    _seed(client, "INV-NEW-CASE", alert_id="es-new", actions=[_ESCALATE])
    with patch(_GRID, AsyncMock(return_value=[])):
        scope = client.get("/api/v1/investigations/INV-NEW-CASE/actions/0/scope").json()
    assert scope["count"] == 1
    assert scope["cases"] == []
    assert scope["sentence"] == (
        "Open one Security Onion case for this alert. "
        "Security Onion marks the alert escalated and acknowledged."
    )


def test_a_partial_case_list_says_found(client: TestClient) -> None:  # noqa: F811
    """A list the grid did not confirm names the case as a finding."""
    _seed(client, "INV-PART", alert_id="es-part", actions=[_ESCALATE])
    _ledger(client, "es-part", "case-ledger")
    with patch(_GRID, AsyncMock(side_effect=TimeoutError())):
        scope = client.get("/api/v1/investigations/INV-PART/actions/0/scope").json()
    assert scope["sentence"] == (
        "soc-ai found the alert on case case-ledger. soc-ai opens no second case."
    )


# ── A page with no action, and an alert of the same pair (panel 1.6.2, M8) ──


def _pair(client: TestClient, run_id: str, **fields: Any) -> None:  # noqa: F811
    """Give the run a rule and its two ends, or its machine."""
    from soc_ai.store.models import Investigation
    from sqlalchemy import update

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == run_id).values(**fields)
            )
            await db.commit()

    asyncio.run(go())


_FLOW = {"rule_name": "ET TEST pair", "src_ip": "192.0.2.10", "dest_ip": "198.51.100.7"}


def _scope(client: TestClient, run_id: str) -> dict[str, Any]:  # noqa: F811
    res = client.get(f"/api/v1/investigations/{run_id}/actions/0/scope")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def test_an_investigation_with_no_action_names_the_case(client: TestClient) -> None:  # noqa: F811
    """The card "No automatic action" offered an escalate of an alert on a case."""
    _seed(client, "INV-BARE", alert_id="es-bare")
    _ledger(client, "es-bare", "case-ledger")
    with patch(_GRID, AsyncMock(return_value=["case-ledger"])):
        detail = _detail(client, "INV-BARE")
    assert [c["id"] for c in detail["alertCases"]] == ["case-ledger"]
    assert detail["alertCasesComplete"] is True


async def _never(*_args: Any, **_kwargs: Any) -> Any:
    await asyncio.sleep(60)


def test_a_grid_that_does_not_answer_does_not_hold_the_page(client: TestClient) -> None:  # noqa: F811
    """The page comes from the store. The read of the cases gets a short limit."""
    _seed(client, "INV-STALL", alert_id="es-stall")
    _ledger(client, "es-stall", "case-ledger")
    began = time.monotonic()
    with patch(_GRID, _never):
        detail = _detail(client, "INV-STALL")
    assert time.monotonic() - began < 6
    assert [c["id"] for c in detail["alertCases"]] == ["case-ledger"]
    assert detail["alertCasesComplete"] is False


def test_the_scope_of_an_escalate_has_one_time_limit(client: TestClient) -> None:  # noqa: F811
    """The console stops after 20 s. The part of the answer from the store must arrive."""
    _seed(client, "INV-SLOW", alert_id="es-slow", actions=[_ESCALATE])
    client.app.state.settings.webui_grid_timeout_s = 2
    routes = "soc_ai.api.webui.routes_actions"
    began = time.monotonic()
    with (
        patch(_GRID, _never),
        patch(_COUNT, _never),
        patch(f"{routes}._pair_lost_note", _never),
    ):
        scope = _scope(client, "INV-SLOW")
    assert time.monotonic() - began < 5
    # The count did not arrive, so the scope states none (NY2-05).
    assert (scope["count"], scope["pairAlerts"]) == (None, 0)


def test_a_page_that_offers_no_escalate_asks_the_grid_nothing(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL. A finding, a replay and a run with no end offer no such card."""
    _seed(client, "INV-F", alert_id="es-f", kind="hunt")
    _seed(client, "INV-R", alert_id="es-r", started_by="backtest")
    _seed(client, "INV-E", alert_id="es-e", status="error")
    for alert in ("es-f", "es-r", "es-e"):
        _ledger(client, alert, "case-ledger")
    grid = AsyncMock(return_value=["case-a"])
    with patch(_GRID, grid):
        for run_id in ("INV-F", "INV-R"):
            assert _detail(client, run_id)["alertCases"] == []
        # The dialog "Set a verdict" of a failed investigation names the case of
        # the ledger, and the grid is not read for it (CI-10).
        assert [c["id"] for c in _detail(client, "INV-E")["alertCases"]] == ["case-ledger"]
    grid.assert_not_awaited()


def test_the_case_of_another_alert_of_the_pair_is_named(client: TestClient) -> None:  # noqa: F811
    """The rule and the two machines are the same, and nothing named the case."""
    _seed(client, "INV-FIRST", alert_id="es-first", actions=[_ESCALATE], hours_ago=3)
    _seed(client, "INV-SECOND", alert_id="es-second", actions=[_ESCALATE])
    _seed(client, "INV-THIRD", alert_id="es-third")
    for run_id in ("INV-FIRST", "INV-SECOND", "INV-THIRD"):
        _pair(client, run_id, **_FLOW)
    _ledger(client, "es-first", "case-7")
    # The grid of this file answers no search, so the count of the pair is set here.
    with patch(_GRID, AsyncMock(return_value=[])), patch(_COUNT, AsyncMock(return_value=0)):
        scope = _scope(client, "INV-SECOND")
        detail = _detail(client, "INV-SECOND")
        bare = _detail(client, "INV-THIRD")
        own = _detail(client, "INV-FIRST")
    assert [c["id"] for c in scope["pairCases"]] == ["case-7"]
    # Information, and no block: the press still opens one case.
    assert (scope["count"], scope["cases"]) == (1, [])
    assert scope["sentence"] == (
        "Open one Security Onion case for this alert. "
        "Security Onion marks the alert escalated and acknowledged."
    )
    assert [c["id"] for c in detail["pairCases"]] == ["case-7"]
    assert detail["alertCases"] == []
    assert detail["actions"][0]["waits"] is True
    assert detail["actions"][0]["blockedReason"] is None
    assert [c["id"] for c in bare["pairCases"]] == ["case-7"]
    # The alert with the case names its own case and no second list.
    assert [c["id"] for c in own["alertCases"]] == ["case-7"]
    assert own["pairCases"] == []


def test_a_detection_with_no_flow_pairs_by_its_machine(client: TestClient) -> None:  # noqa: F811
    host = {"rule_name": "ET TEST host", "src_ip": None, "dest_ip": None}
    _seed(client, "INV-H1", alert_id="es-h1")
    _seed(client, "INV-H2", alert_id="es-h2", actions=[_ESCALATE])
    _seed(client, "INV-H3", alert_id="es-h3", actions=[_ESCALATE])
    _pair(client, "INV-H1", **host, host_name="host-a")
    _pair(client, "INV-H2", **host, host_name="host-a")
    _pair(client, "INV-H3", **host, host_name="host-b")
    _ledger(client, "es-h1", "case-7")
    with patch(_GRID, AsyncMock(return_value=[])):
        assert [c["id"] for c in _scope(client, "INV-H2")["pairCases"]] == ["case-7"]
        assert _scope(client, "INV-H3")["pairCases"] == []


def test_no_case_of_another_pair_is_named(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL. Each near miss has a case, and none is of the pair.

    Another rule, another target, the reverse flow, a finding on the same
    two machines, a claim with no case, and a case that is too old.
    """
    from soc_ai.store.models import AlertEscalation
    from sqlalchemy import update

    _seed(client, "INV-SUBJECT", alert_id="es-subject", actions=[_ESCALATE])
    _pair(client, "INV-SUBJECT", **_FLOW)
    near: dict[str, dict[str, Any]] = {
        "rule": {**_FLOW, "rule_name": "ET TEST other"},
        "target": {**_FLOW, "dest_ip": "198.51.100.8"},
        "reverse": {**_FLOW, "src_ip": _FLOW["dest_ip"], "dest_ip": _FLOW["src_ip"]},
        "finding": {**_FLOW, "kind": "hunt"},
        "claim": _FLOW,
        "old": _FLOW,
    }
    for name, fields in near.items():
        _seed(client, f"INV-{name}", alert_id=f"es-{name}")
        _pair(client, f"INV-{name}", **fields)
        _ledger(client, f"es-{name}", f"case-{name}")

    async def edit() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await db.execute(
                update(AlertEscalation)
                .where(AlertEscalation.alert_id == "es-claim")
                .values(case_id=None)
            )
            await db.execute(
                update(AlertEscalation)
                .where(AlertEscalation.alert_id == "es-old")
                .values(created_at=_ago(24 * 40))
            )
            await db.commit()

    asyncio.run(edit())
    with patch(_GRID, AsyncMock(return_value=[])):
        assert _scope(client, "INV-SUBJECT")["pairCases"] == []


def test_a_run_with_no_machine_names_no_case(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL. A rule alone names no pair of machines."""
    bare = {"rule_name": "ET TEST bare", "src_ip": None, "dest_ip": None, "host_name": None}
    _seed(client, "INV-N1", alert_id="es-n1")
    _seed(client, "INV-N2", alert_id="es-n2", actions=[_ESCALATE])
    _pair(client, "INV-N1", **bare)
    _pair(client, "INV-N2", **bare)
    _ledger(client, "es-n1", "case-7")
    with patch(_GRID, AsyncMock(return_value=[])):
        assert _scope(client, "INV-N2")["pairCases"] == []


def test_a_failed_read_of_the_pair_keeps_the_scope(client: TestClient) -> None:  # noqa: F811
    _seed(client, "INV-BROKEN", alert_id="es-broken", actions=[_ESCALATE])
    _pair(client, "INV-BROKEN", **_FLOW)
    with (
        patch(_GRID, AsyncMock(return_value=[])),
        patch(_COUNT, AsyncMock(return_value=0)),
        patch("soc_ai.webui.pair_cases._read", AsyncMock(side_effect=RuntimeError("store"))),
    ):
        scope = _scope(client, "INV-BROKEN")
    assert (scope["count"], scope["pairCases"]) == (1, [])


# ── The reason of a comment beside an escalate that is on a case ────────────

_NO_CASE = "This investigation opened no Security Onion case. Escalate the alert first."
_ON_CASE_A = (
    "The alert is on Security Onion case case-a. This investigation holds no record of the case."
)


def _comment_card(detail: dict[str, Any]) -> tuple[str | None, str | None, Any]:
    card = next(a for a in detail["actions"] if a["tag"] == "comment")
    return card["blockedCode"], card["blockedReason"], card["case"]


def test_a_comment_names_the_case_that_only_the_grid_knows(client: TestClient) -> None:  # noqa: F811
    """The page offers no escalate, and the comment asked for one.

    The case is no target of the comment, and the escalate still waits: Needs
    you reads no grid.
    """
    _seed(client, "INV-GRID", alert_id="es-grid", actions=[_ESCALATE, _COMMENT])
    with patch(_GRID, AsyncMock(return_value=["case-a", "case-b"])):
        detail = _detail(client, "INV-GRID")
    assert [c["id"] for c in detail["alertCases"]] == ["case-a", "case-b"]
    assert _comment_card(detail) == ("no_case_for_comment", _ON_CASE_A, None)
    escalate = detail["actions"][0]
    assert (escalate["blockedReason"], escalate["waits"]) == (None, True)


def test_a_comment_with_no_case_on_the_grid_keeps_the_escalate_step(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL. No case, and a grid that did not answer."""
    _seed(client, "INV-NONE", alert_id="es-none", actions=[_ESCALATE, _COMMENT])
    for grid in (AsyncMock(return_value=[]), AsyncMock(side_effect=TimeoutError())):
        with patch(_GRID, grid):
            detail = _detail(client, "INV-NONE")
        assert _comment_card(detail) == ("no_case_for_comment", _NO_CASE, None)


def test_the_case_of_the_grid_changes_no_other_reason(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL. A done escalate with no known case, and the case of the ledger."""
    _seed(client, "INV-LEDGER", alert_id="es-ledger", actions=[_ESCALATE, _COMMENT])
    _ledger(client, "es-ledger", "case-ledger")
    _seed(
        client,
        "INV-UNKNOWN",
        alert_id="es-unknown",
        actions=[_ESCALATE, _ESCALATE_2, _COMMENT],
        events=[
            (
                "action_executed",
                {"index": 0, "success": True, "by": "ana", "tool_name": "escalate_to_case"},
            )
        ],
    )
    with patch(_GRID, AsyncMock(return_value=["case-a"])):
        ledger = _comment_card(_detail(client, "INV-LEDGER"))
        unknown = _comment_card(_detail(client, "INV-UNKNOWN"))
    assert ledger[1] is not None and "case case-ledger." in ledger[1]
    assert unknown[1] == action_rules.COMMENT_CASE_UNKNOWN


def test_the_grid_names_no_case_for_a_comment_of_a_campaign() -> None:
    """A campaign keeps its own step. An excluded investigation is in no campaign.

    The comment of an excluded investigation asked for an escalate while the
    ledger named the case of the alert.
    """
    held = action_rules.ActionFacts(alert_id="es-x", campaign_id=7, alert_case_id="case-a")
    block = action_rules.action_block(held, "add_case_comment")
    assert block is not None and block.code == action_rules.CODE_NO_CAMPAIGN_CASE
    excluded = dataclasses.replace(held, campaign_excluded=True)
    block = action_rules.action_block(excluded, "add_case_comment")
    assert block is not None
    assert (block.code, block.reason) == (action_rules.CODE_NO_CASE, _ON_CASE_A)
