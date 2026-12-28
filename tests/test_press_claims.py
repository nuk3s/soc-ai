"""What the changes of a campaign claim of each press on an alert (panel of 1.6.2, F6).

The page says that a person acknowledged the alert of an investigation only
when the record states that this alert got its write from this press. Three
reviews each found one more write path that broke the rule. So this file
goes through each route that stores a receipt which
:mod:`soc_ai.campaigns.member_actions` reads, and reads the claim back.

``already`` False is the claim of a write, True is an alert that was done
before the press, and None is no claim.

The data is synthetic: placeholder ids, addresses and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.campaigns.member_actions import SETTLED_BY_READ, actions_of
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_decisions as rd_store
from soc_ai.store.auth import utcnow
from soc_ai.webui import bulk_writes
from soc_ai.webui import rule_decisions as rd
from soc_ai.webui.alerts_query import AlertEvent

from tests.test_dogfood_20261006_investigation import _ACK, _ESC, _seed, client

__all__ = ["client"]

_RULE = "ET SCAN Placeholder Rule"
_STATE = "soc_ai.api.webui._timeline._alert_ack_state"


@pytest.fixture(autouse=True)
def _no_pause() -> Iterator[None]:
    with patch.object(bulk_writes, "REREAD_PAUSE_S", 0.0):
        yield


def _event(es_id: str, *, acknowledged: bool = False) -> AlertEvent:
    return AlertEvent(
        es_id=es_id,
        timestamp="2026-12-20T00:00:00Z",
        src="192.0.2.1",
        dst="192.0.2.200",
        severity="high",
        host="sensor",
        acknowledged=acknowledged,
    )


def _run(client: TestClient, action: dict[str, Any] = _ACK) -> str:
    verdict = "false_positive" if action is _ACK else "true_positive"
    return asyncio.run(
        _seed(client, alert_es_id="own-alert", rule_name=_RULE, actions=[action], verdict=verdict)
    )


def _claims(client: TestClient, run_id: str) -> list[bool | None]:
    """``already`` of each act on the alert, the newest first."""

    async def work() -> list[bool | None]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return [a.already for a in await actions_of(db, [run_id]) if a.action != "verdict"]

    return asyncio.run(work())


def _store(client: TestClient, run_id: str, payload: dict[str, Any]) -> None:
    async def work() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            await inv_svc.append_next_events(
                db, run_id, [{"kind": "action_executed", "payload": payload}]
            )

    asyncio.run(work())


class _Write:
    """The write tool. It refuses ``refuses`` and gives no answer for ``lost``."""

    def __init__(self, *, refuses: str = "", lost: str = "") -> None:
        self.refuses, self.lost = refuses, lost
        self.wrote: list[str] = []

    def spec(self, name: str) -> Any:
        from soc_ai.tools._registry import ToolSpec

        async def fn(alert_id: str, *, auth: Any, settings: Any = None, **_k: Any) -> Any:
            if alert_id == self.refuses:
                raise ValueError("no such alert")
            if alert_id == self.lost:
                raise httpx.ReadTimeout("read timed out")
            self.wrote.append(alert_id)
            return {"id": "case-1", "alert_linked": True, "marked_escalated": True}

        return ToolSpec(name=name, read_only=False, description="", func=fn)


def _execute(
    client: TestClient,
    run_id: str,
    write: _Write,
    events: list[AlertEvent],
    *,
    own: Any = False,
    scope: str = "group",
) -> dict[str, Any]:
    """A press on the action card. ``own`` is the state of the alert by its id."""
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=events)),
        patch(_STATE, AsyncMock(return_value=own)),
        patch("soc_ai.tools.write_exec.get_tool", write.spec),
        patch("soc_ai.webui.bulk_writes.reread_acknowledged", AsyncMock(return_value=True)),
    ):
        res = client.post(
            f"/api/v1/investigations/{run_id}/actions/0/execute", json={"scope": scope}
        )
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


# ── The action card, the group of the rule ─────────────────────────────────


def test_the_card_claims_the_write_of_its_alert(client: TestClient) -> None:
    run = _run(client)
    write = _Write()
    _execute(client, run, write, [_event("own-alert"), _event("other-alert")])
    assert write.wrote == ["own-alert", "other-alert"]
    assert _claims(client, run) == [False]


def test_the_card_claims_a_write_of_its_alert_beside_a_refused_one(client: TestClient) -> None:
    run = _run(client)
    write = _Write(refuses="other-alert")
    _execute(client, run, write, [_event("own-alert"), _event("other-alert")])
    assert write.wrote == ["own-alert"]
    assert _claims(client, run) == [False]


def test_the_card_claims_no_write_that_security_onion_refused(client: TestClient) -> None:
    """Review 3: the receipt said "1 of 2 alerts", and the page named the person."""
    run = _run(client)
    write = _Write(refuses="own-alert")
    body = _execute(client, run, write, [_event("own-alert"), _event("other-alert")])
    assert (body["status"], write.wrote) == ("executed", ["other-alert"])
    assert _claims(client, run) == [None]


def test_the_card_claims_no_write_after_a_grid_that_stopped(client: TestClient) -> None:
    """The first write gets no answer, so the alert of the investigation is held back."""
    run = _run(client)
    write = _Write(lost="other-alert")
    body = _execute(client, run, write, [_event("other-alert"), _event("own-alert")])
    assert (body["status"], body["failed"], write.wrote) == ("executed", 1, [])
    assert _claims(client, run) == [None]


@pytest.mark.parametrize("hides", [True, False])
def test_the_card_names_an_alert_that_was_acknowledged_before(
    client: TestClient, hides: bool
) -> None:
    """A stale page. The grid hides the alert from the group, or it does not map the flag."""
    run = _run(client)
    write = _Write()
    events = [_event("other-alert")]
    if not hides:
        events.insert(0, _event("own-alert", acknowledged=True))
    _execute(client, run, write, events, own=True)
    assert "other-alert" in write.wrote
    assert _claims(client, run) == [True]


def test_the_card_claims_no_write_of_an_alert_that_the_grid_lost(client: TestClient) -> None:
    from soc_ai.api.webui._timeline import ALERT_GONE_STATE

    run = _run(client)
    write = _Write()
    _execute(client, run, write, [_event("other-alert")], own=ALERT_GONE_STATE)
    assert write.wrote == ["other-alert"]
    assert _claims(client, run) == [None]


def test_the_card_does_not_say_who_acknowledged_after_a_lost_answer(client: TestClient) -> None:
    run = _run(client)
    body = _execute(client, run, _Write(lost="own-alert"), [_event("own-alert")])
    assert body["status"] == "executed"
    assert _claims(client, run) == [None]


def test_a_press_with_every_write_refused_is_no_act(client: TestClient) -> None:
    run = _run(client)
    body = _execute(client, run, _Write(refuses="own-alert"), [_event("own-alert")])
    assert body["status"] == "error"
    assert _claims(client, run) == []


# ── The action card, one alert ─────────────────────────────────────────────


@pytest.mark.parametrize("scope", ["alert", "group"])
def test_an_acknowledge_of_the_one_alert_claims_its_write(client: TestClient, scope: str) -> None:
    """The scope ``group`` with an empty group falls back to the one alert."""
    run = _run(client)
    write = _Write()
    _execute(client, run, write, [], scope=scope)
    assert write.wrote == ["own-alert"]
    assert _claims(client, run) == [False]


def test_an_acknowledge_of_the_one_alert_that_was_done_before(client: TestClient) -> None:
    run = _run(client)
    write = _Write()
    _execute(client, run, write, [], own=True, scope="alert")
    assert write.wrote == []
    assert _claims(client, run) == [True]


def test_an_acknowledge_of_the_one_alert_with_no_answer_claims_no_write(
    client: TestClient,
) -> None:
    """The read after the write found the alert acknowledged. It does not say by whom."""
    run = _run(client)
    body = _execute(client, run, _Write(lost="own-alert"), [], scope="alert")
    assert (body["status"], body["write_cause"]) == ("executed", "grid")
    assert _claims(client, run) == [None]


def test_an_escalate_of_the_card_claims_its_write(client: TestClient) -> None:
    run = _run(client, _ESC)
    write = _Write()
    with patch(
        "soc_ai.api.webui.routes_alert_actions.case_ids_for_alerts", AsyncMock(return_value={})
    ):
        body = _execute(client, run, write, [])
    assert (body["status"], write.wrote) == ("executed", ["own-alert"])
    assert _claims(client, run) == [False]


def test_an_escalate_of_an_alert_on_a_case_claims_no_write(client: TestClient) -> None:
    run = _run(client, _ESC)
    write = _Write()
    links = AsyncMock(return_value={"own-alert": "case-9"})
    with patch("soc_ai.api.webui.routes_alert_actions.case_ids_for_alerts", links):
        body = _execute(client, run, write, [])
    assert (body["status"], write.wrote) == ("executed", [])
    assert _claims(client, run) == [True]


def test_an_escalate_that_security_onion_refused_is_no_act(client: TestClient) -> None:
    run = _run(client, _ESC)
    with patch(
        "soc_ai.api.webui.routes_alert_actions.case_ids_for_alerts", AsyncMock(return_value={})
    ):
        body = _execute(client, run, _Write(refuses="own-alert"), [])
    assert body["status"] == "error"
    assert _claims(client, run) == []


def test_a_dismiss_of_the_action_is_no_act(client: TestClient) -> None:
    """NEGATIVE CONTROL: a dismiss writes nothing to Security Onion."""
    run = _run(client)
    res = client.post(f"/api/v1/investigations/{run}/actions/0/dismiss", json={})
    assert res.status_code == 200, res.text
    assert _claims(client, run) == []


# ── The decision on a rule ─────────────────────────────────────────────────


def _decide(
    client: TestClient,
    write: _Write,
    *,
    state: str = rd_store.STATE_OPEN,
    overtaken: bool = False,
) -> str:
    """A decision on the rule that acknowledges the alert of one investigation.

    ``state`` is the state of that alert in the grid before the decision. With
    ``overtaken``, another person acknowledges the alert after the plan.
    """
    run = _run(client)
    app = client.app.state  # type: ignore[attr-defined]

    async def work() -> None:
        async with app.db_sessionmaker() as db:
            found = await rd.open_false_positives(db, threshold=0.0, rule_names=[_RULE])
        assert [r.id for r in found] == [run]
        plan = rd.AckPlan({"own-alert": state}, [], 0)
        async with app.db_sessionmaker() as db:
            decision = rd_store.RuleDecision(
                rule_name=_RULE,
                decision=rd_store.DECISION_ACKNOWLEDGE,
                decided_by="analyst-2",
                decided_at=utcnow(),
                state=rd_store.STATE_ACKNOWLEDGING,
            )
            db.add(decision)
            await db.commit()
            decision_id = int(decision.id)

        async def planned(*_a: Any, **_kw: Any) -> Any:
            if overtaken:
                await bulk_writes.ack_bounded(app, ["own-alert"], session_id="s", user="admin")
            return found, plan

        with patch.object(rd, "_plan_decision", planned):
            await rd.execute(app, decision_id)

    with (
        patch("soc_ai.tools.write_exec.get_tool", write.spec),
        patch("soc_ai.webui.bulk_writes.reread_acknowledged", AsyncMock(return_value=True)),
    ):
        asyncio.run(work())
    return run


@pytest.mark.parametrize(
    ("write", "state", "claims"),
    [
        (_Write(), rd_store.STATE_OPEN, [False]),
        (_Write(), rd_store.STATE_ACKNOWLEDGED, [True]),
        # The read after a lost answer does not say who acknowledged.
        (_Write(lost="own-alert"), rd_store.STATE_OPEN, [None]),
        (_Write(refuses="own-alert"), rd_store.STATE_OPEN, []),
    ],
)
def test_a_decision_on_the_rule_claims_only_the_write_of_the_alert(
    client: TestClient, write: _Write, state: str, claims: list[bool | None]
) -> None:
    assert _claims(client, _decide(client, write, state=state)) == claims


def test_a_decision_on_the_rule_claims_no_write_of_another_press(client: TestClient) -> None:
    """The guard of the fan-out sends no second write, so the receipt claims none (L13)."""
    write = _Write()
    assert _claims(client, _decide(client, write, overtaken=True)) == [True]
    assert write.wrote == ["own-alert"]


# ── The receipts of an earlier release ─────────────────────────────────────


@pytest.mark.parametrize(
    ("over", "already"),
    [
        # One alert, one write: the receipt states the write.
        ({"detail": "Alert acknowledged in Security Onion."}, False),
        ({"note": "already_acknowledged"}, True),
        # The receipt of a group names no alert.
        ({"group": True, "acked": 2}, None),
        ({"group": True, "acked": 1, "rest": True}, None),
        # The decision on a rule wrote no word on a lost answer.
        ({"rule_decision": 7}, None),
        ({"rule_decision": 7, "note": "already_acknowledged"}, True),
        # The write got no answer.
        ({"detail": f"Alert acknowledged in Security Onion. {SETTLED_BY_READ}"}, None),
        # A state from a newer release.
        ({"alert": "another-state"}, None),
    ],
)
def test_a_receipt_with_no_state_of_the_alert_claims_what_it_states(
    client: TestClient, over: dict[str, Any], already: bool | None
) -> None:
    run = _run(client)
    at = "2026-12-20T00:00:00Z"
    _store(
        client,
        run,
        {"tool_name": "ack_alert", "success": True, "by": "analyst-2", "at": at, **over},
    )
    assert _claims(client, run) == [already]
