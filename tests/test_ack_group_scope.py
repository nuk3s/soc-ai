"""The count of the Acknowledge of the card "No automatic action" (panel 1.6.2, M20).

The button read "Acknowledge rule · alert count not known" on each page, also
when the grid answered. The new read ``GET /alerts/ack-group/scope`` states the
count, and ``expected`` makes the press write that count or nothing. The read
and the write use one plan, and the plan holds the alert of the investigation
when that alert is older than the window.

The data is synthetic: placeholder ids, addresses and rule names.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.store import escalations
from soc_ai.store.models import InvestigationEvent
from soc_ai.webui import alerts_query as aq
from soc_ai.webui.alerts_query import AlertEvent
from sqlalchemy import select

from tests.test_dogfood_20261006_investigation import _seed, client

__all__ = ["client"]

_RULE = "ET SCAN Placeholder Rule"
_SCOPE = "/api/v1/alerts/ack-group/scope"


def _event(idx: int, *, acknowledged: bool = False) -> AlertEvent:
    return AlertEvent(
        es_id=f"ev-{idx}",
        timestamp="2026-12-20T00:00:00Z",
        src="192.0.2.1",
        dst="192.0.2.200",
        severity="high",
        host="sensor",
        acknowledged=acknowledged,
    )


class _Grid:
    """A group of ``events`` on a grid, and the writes that reach it.

    ``hides`` is a grid whose index can filter an acknowledged alert.
    ``own`` is the state of the alert of the investigation.
    """

    def __init__(
        self,
        events: list[AlertEvent],
        *,
        hides: bool = False,
        own: Any = "gone",
        own_at: datetime | None = None,
        error: Exception | None = None,
    ) -> None:
        self.events = events
        self.hides = hides
        self.own = own
        self.own_at = own_at
        self.error = error
        self.writes: list[str] = []
        self.kinds: list[str] = []

    def _shown(self, hide_acked: bool) -> list[AlertEvent]:
        if hide_acked and self.hides:
            return [e for e in self.events if not e.acknowledged]
        return self.events

    async def fetch(
        self, *_a: Any, offset: int = 0, size: int = 200, hide_acked: bool = True, **kw: Any
    ) -> list[AlertEvent]:
        if self.error is not None:
            raise self.error
        self.kinds.append(kw["kind"])
        return self._shown(hide_acked)[offset : offset + size]

    async def count(self, *_a: Any, **_k: Any) -> int:
        return len(self._shown(True))

    async def write(self, _tool: str, args: dict[str, Any], **_k: Any) -> tuple[Any, None]:
        self.writes.append(args["alert_id"])
        return {"acknowledged": True}, None

    def __enter__(self) -> _Grid:
        self._patches = [
            patch("soc_ai.webui.alerts_query.fetch_group_events", self.fetch),
            patch("soc_ai.webui.alerts_query.count_group_events", self.count),
            patch(
                "soc_ai.api.webui.routes_alert_actions._own_alert_state",
                AsyncMock(side_effect=lambda *_a, **_k: self.own),
            ),
            patch(
                "soc_ai.store.investigations.lookup_time",
                AsyncMock(side_effect=lambda *_a, **_k: self.own_at),
            ),
            patch("soc_ai.tools.write_exec.execute_write_tool", self.write),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        for p in self._patches:
            p.stop()


def _run(client: TestClient, *, own: str = "own-1", rule: str = _RULE) -> str:
    return asyncio.run(
        _seed(client, alert_es_id=own, rule_name=rule, actions=[], verdict="true_positive")
    )


def _scope(client: TestClient, **params: str) -> Any:
    return client.get(_SCOPE, params={"rule_name": _RULE, **params})


def _press(client: TestClient, **body: Any) -> Any:
    return client.post("/api/v1/alerts/ack-group", json={"rule_name": _RULE, **body})


def _records(client: TestClient, run_id: str) -> list[dict[str, Any]]:
    async def work() -> list[dict[str, Any]]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            rows = await db.scalars(
                select(InvestigationEvent).where(
                    InvestigationEvent.investigation_id == run_id,
                    InvestigationEvent.kind == "analyst_settled",
                )
            )
            return [dict(e.payload) for e in rows.all()]

    return asyncio.run(work())


# ── The read states what the press writes ──────────────────────────────────


def test_the_read_states_the_count_of_the_write_and_writes_nothing(client: TestClient) -> None:
    grid = _Grid([_event(1), _event(2, acknowledged=True), _event(3)])
    with grid:
        resp = _scope(client)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert grid.writes == []
        press = _press(client, expected=body["count"])
    assert (body["scope"], body["count"], body["already"]) == ("group", 2, 1)
    assert body["rangeLabel"] == "the last 24 hours"
    assert body["sentence"] == "Acknowledge 2 alerts of this rule from the last 24 hours."
    assert press.status_code == 200, press.text
    assert sorted(grid.writes) == ["ev-1", "ev-3"]


def test_one_alert_is_one_alert(client: TestClient) -> None:
    with _Grid([_event(1)]):
        body = _scope(client).json()
    assert body["sentence"] == "Acknowledge 1 alert of this rule from the last 24 hours."


def test_the_read_takes_the_type_of_the_row(client: TestClient) -> None:
    with _Grid([_event(1)]) as grid:
        _scope(client, kind="notice")
    assert set(grid.kinds) == {"notice"}


def test_a_type_that_the_write_refuses_is_refused_by_the_read(client: TestClient) -> None:
    with _Grid([_event(1)]):
        assert _scope(client, kind="bogus").status_code == 422
        assert _press(client, kind="bogus").status_code == 422


# ── The cap and the scan bound ─────────────────────────────────────────────


def test_the_read_states_the_cap_and_the_rest(client: TestClient) -> None:
    with _Grid([_event(i) for i in range(500)]):
        body = _scope(client).json()
    assert body["count"] == 199
    assert body["sentence"] == (
        "Acknowledge 199 alerts of this rule from the last 24 hours. "
        "One press acknowledges at most 199 alerts. 301 more alerts of this rule remain."
    )


def test_the_scan_bound_is_no_cap(client: TestClient) -> None:
    """The scan stops at 2,000 alerts. Fewer than 199 of them can be open."""
    events = [_event(i, acknowledged=i >= 5) for i in range(2400)]
    with _Grid(events):
        body = _scope(client).json()
    assert body["count"] == 5
    assert body["sentence"] == (
        "Acknowledge 5 alerts of this rule from the last 24 hours. "
        "soc-ai read the newest 2,000 alerts of this rule. More alerts can wait."
    )


# ── A changed count, and a grid that fails ─────────────────────────────────


def test_a_changed_count_writes_nothing(client: TestClient) -> None:
    run = _run(client)
    with _Grid([_event(1), _event(2)]) as grid:
        resp = _press(client, expected=1, investigation_id=run)
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert (detail["reason"], detail["count"]) == ("ack_count_changed", 2)
    assert detail["hint"] == (
        "The alerts of this rule changed after soc-ai counted them. "
        "soc-ai acknowledged no alert. The button now states the new count."
    )
    assert grid.writes == []
    assert _records(client, run) == []


def test_control_a_press_with_no_count_writes_the_group(client: TestClient) -> None:
    """The Alerts console sends no count."""
    with _Grid([_event(1), _event(2)]) as grid:
        assert _press(client).status_code == 200
    assert len(grid.writes) == 2


@pytest.mark.parametrize("error", [TimeoutError(), TimeoutError("slow")])
def test_a_grid_that_fails_gives_503(client: TestClient, error: Exception) -> None:
    with _Grid([], error=error) as grid:
        assert _scope(client).status_code == 503
        assert _press(client, expected=0).status_code == 503
    assert grid.writes == []


# ── The alert of the investigation ─────────────────────────────────────────

_OLD = datetime.now(UTC) - timedelta(days=3)


def test_an_older_alert_of_the_investigation_is_in_the_count_and_in_the_write(
    client: TestClient,
) -> None:
    run = _run(client)
    with _Grid([_event(1), _event(2)], own="open", own_at=_OLD) as grid:
        body = _scope(client, investigation_id=run).json()
        press = _press(client, expected=3, investigation_id=run)
    assert body["count"] == 3
    assert body["sentence"] == (
        "Acknowledge the alert of this investigation and "
        "2 other alerts of this rule from the last 24 hours."
    )
    assert press.json()["acked"] == 3
    assert sorted(grid.writes) == ["ev-1", "ev-2", "own-1"]


def test_only_the_older_alert(client: TestClient) -> None:
    run = _run(client)
    with _Grid([], own="open", own_at=_OLD) as grid:
        body = _scope(client, investigation_id=run).json()
        _press(client, expected=1, investigation_id=run)
    assert body["count"] == 1
    assert body["sentence"] == (
        "Acknowledge the alert of this investigation. "
        "soc-ai has no other alert of this rule to acknowledge from the last 24 hours."
    )
    assert grid.writes == ["own-1"]
    assert len(_records(client, run)) == 1


def test_the_older_alert_is_in_a_press_at_the_cap(client: TestClient) -> None:
    run = _run(client)
    with _Grid([_event(i) for i in range(199)], own="open", own_at=_OLD) as grid:
        body = _scope(client, investigation_id=run).json()
        press = _press(client, expected=199, investigation_id=run).json()
    assert body["count"] == 199
    assert "1 more alert of this rule remains." in body["sentence"]
    assert "own-1" in grid.writes and len(grid.writes) == 199
    assert (press["capped"], press["remaining"]) == (True, 1)


def test_control_the_alert_in_the_window_counts_once(client: TestClient) -> None:
    run = _run(client, own="ev-1")
    with _Grid([_event(1), _event(2)], own="open"):
        assert _scope(client, investigation_id=run).json()["count"] == 2


@pytest.mark.parametrize("state", ["handled", "gone"])
def test_control_an_alert_with_nothing_to_write_adds_no_count(
    client: TestClient, state: Any
) -> None:
    run = _run(client)
    with _Grid([_event(1)], own=state, own_at=_OLD):
        assert _scope(client, investigation_id=run).json()["count"] == 1


def test_control_an_investigation_of_another_rule_adds_no_alert(client: TestClient) -> None:
    run = _run(client, rule="ET SCAN Another Rule")
    with _Grid([_event(1)], own="open", own_at=_OLD) as grid:
        assert _scope(client, investigation_id=run).json()["count"] == 1
        _press(client, investigation_id=run)
    assert grid.writes == ["ev-1"]


def test_control_cited_telemetry_of_a_promotion_adds_no_alert(client: TestClient) -> None:
    """The anchor of a promoted finding can be a document that is no alert."""
    from soc_ai.webui import anchor_check

    run = _run(client)
    with (
        _Grid([_event(1)], own="open", own_at=_OLD),
        patch(
            "soc_ai.store.investigations.hunt_anchor_kinds",
            AsyncMock(return_value={"own-1": "finding"}),
        ),
        patch(
            "soc_ai.webui.anchor_check.alert_status",
            AsyncMock(return_value={"own-1": anchor_check.NOT_ALERT}),
        ),
    ):
        assert _scope(client, investigation_id=run).json()["count"] == 1


@pytest.mark.parametrize(
    ("event", "state"),
    [
        ({"acknowledged": False, "escalated": False}, "open"),
        ({"acknowledged": True}, "handled"),
        # Found on the test grid: the alert of the investigation is on a case,
        # the scan hides it, and the count held it as an open alert.
        ({"acknowledged": False, "escalated": True}, "handled"),
        (None, "gone"),
        (RuntimeError("down"), "open"),
    ],
)
def test_the_state_of_the_alert_reads_both_flags(
    settings_kratos: Any, event: Any, state: str
) -> None:
    from soc_ai.api.webui.routes_alert_actions import _own_alert_state

    hits = [] if event is None else [{"_id": "own-1", "_source": {"event": event}}]
    find = (
        AsyncMock(side_effect=event)
        if isinstance(event, Exception)
        else AsyncMock(return_value=SimpleNamespace(hits=hits))
    )
    with patch("soc_ai.so_client.id_lookup.find_ids", find):
        got = asyncio.run(_own_alert_state(AsyncMock(), settings_kratos, "own-1", at=_OLD))
    assert got == state


# ── Nothing to write ───────────────────────────────────────────────────────


@pytest.mark.parametrize("hides", [True, False])
def test_acknowledged_alerts_still_let_a_press_record_the_decision(
    client: TestClient, hides: bool
) -> None:
    run = _run(client)
    with _Grid([_event(1, acknowledged=True)], hides=hides) as grid:
        body = _scope(client, investigation_id=run).json()
        press = _press(client, expected=0, investigation_id=run)
        after = _scope(client, investigation_id=run).json()
    assert (body["count"], body["already"], body["recorded"]) == (0, 1, False)
    assert body["sentence"] == (
        "Security Onion already holds the alerts of this rule as acknowledged or on a case. "
        "The press records your decision. It writes nothing to Security Onion."
    )
    assert press.status_code == 200, press.text
    assert press.json()["recorded"] is True
    assert grid.writes == []
    [record] = _records(client, run)
    assert (record["action"], record["alerts"]) == ("ack", 1)
    # The decision is on record, so a second press has nothing to do.
    assert after["recorded"] is True
    assert after["sentence"] == (
        "soc-ai has no alert of this rule to acknowledge from the last 24 hours. "
        "Your team already recorded a decision on this investigation."
    )


def test_the_acknowledged_older_alert_lets_a_press_record_the_decision(
    client: TestClient,
) -> None:
    run = _run(client)
    with _Grid([], own="handled", own_at=_OLD) as grid:
        body = _scope(client, investigation_id=run).json()
        _press(client, expected=0, investigation_id=run)
    assert (body["count"], body["already"]) == (0, 1)
    assert grid.writes == []
    assert len(_records(client, run)) == 1


def _claim(client: TestClient, alert_id: str) -> None:
    """The ledger row that an escalate from Alerts writes."""

    async def work() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            await escalations.claim(db, [alert_id], actor="alice")

    asyncio.run(work())


def test_an_escalate_from_alerts_is_the_decision(client: TestClient) -> None:
    """An escalate from Alerts names no investigation, so only the ledger holds
    it. Needs you reads the ledger, and the card asked for the decision again."""
    run = _run(client)
    _claim(client, "own-1")
    with _Grid([], own="handled", own_at=_OLD):
        body = _scope(client, investigation_id=run).json()
    assert (body["count"], body["already"], body["recorded"]) == (0, 1, True)
    assert "The press records your decision." not in body["sentence"]
    assert _records(client, run) == []


def test_control_the_escalate_of_another_alert_is_no_decision(client: TestClient) -> None:
    run = _run(client)
    _claim(client, "own-2")
    with _Grid([], own="handled", own_at=_OLD):
        assert _scope(client, investigation_id=run).json()["recorded"] is False


def test_control_the_escalate_of_a_hunt_anchor_is_no_decision(client: TestClient) -> None:
    """The alert of a hunt investigation is a time anchor, as in Needs you."""
    run = _run(client)
    _claim(client, "own-1")
    with (
        _Grid([_event(1, acknowledged=True)]),
        patch("soc_ai.store.investigations.is_hunt_subject", return_value=True),
    ):
        assert _scope(client, investigation_id=run).json()["recorded"] is False


def test_no_alert_at_all(client: TestClient) -> None:
    run = _run(client)
    with _Grid([]):
        body = _scope(client, investigation_id=run).json()
        press = _press(client, expected=0, investigation_id=run)
    assert (body["count"], body["already"]) == (0, 0)
    assert body["sentence"] == (
        "soc-ai has no alert of this rule to acknowledge from the last 24 hours."
    )
    assert press.json()["recorded"] is False
    assert _records(client, run) == []


def test_the_page_size_stays_over_the_cap() -> None:
    from soc_ai.api.webui.routes_alert_actions import _ACK_CAP

    assert aq.MAX_EVENTS > _ACK_CAP


# ── The action card reads the group by the type of the investigation (F12) ──

_ACK_ACTION = {"tool_name": "ack_alert", "rationale": "benign"}


def _notice_run(client: TestClient, kind: str) -> str:
    from soc_ai.store.models import Investigation

    async def work() -> str:
        inv_id = await _seed(
            client, alert_es_id="own-1", rule_name="ATTACK::Discovery", actions=[_ACK_ACTION]
        )
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await db.get(Investigation, inv_id)
            inv.kind = kind
            await db.commit()
        return inv_id

    return asyncio.run(work())


@pytest.mark.parametrize("kind", ["notice", "suricata"])
def test_the_action_card_asks_for_the_alerts_of_its_type(client: TestClient, kind: str) -> None:
    """A Zeek notice has its name in ``notice.note``. A read of ``rule.name``
    found nothing, so "Acknowledge rule" covered one alert of a notice."""
    run = _notice_run(client, kind)
    probe = patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value="gone"))
    with _Grid([_event(i) for i in range(500)]) as grid, probe:
        with patch(
            "soc_ai.webui.alerts_query.count_group_events", AsyncMock(return_value=500)
        ) as count:
            body = client.get(f"/api/v1/investigations/{run}/actions/0/scope").json()
        press = client.post(f"/api/v1/investigations/{run}/actions/0/execute", json={})
    assert body["count"] == 199
    assert press.json()["count"] == 199
    assert set(grid.kinds) == {kind}
    assert {c.kwargs["kind"] for c in count.await_args_list} == {kind}
