"""The Alerts row names who acknowledged last, who deleted the investigation and who
opened the case (panel of 1.6.2, F6; migration 0084).

The row took its counts from the grid and its verdict from the investigations
that exist, and neither names a person.

* Each acknowledge of a person leaves a mark for the alert, and each path that
  writes one is here. A write that nobody can attribute leaves none.
* The window of the page compares the time of the alert, as the counts do.
* The mark of a delete counts only while the alert has no investigation.

The data is synthetic: placeholder ids, addresses, names and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store import escalations as esc_svc
from soc_ai.store import event_at as event_at_rule
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_marks
from soc_ai.store.models import AlertEscalation, Investigation, RuleMark
from soc_ai.tools.write_exec import SYSTEMIC_GRID, WriteError
from soc_ai.webui import bulk_writes
from soc_ai.webui.alerts_query import AlertEvent, AlertGroup, GroupPage
from soc_ai.webui.escalation_check import check_claim
from sqlalchemy import select

from tests.test_escalate_dedup import _event as _escalate_event
from tests.test_escalate_dedup import _Grid

RULE = "ET POLICY curl User-Agent Outbound"
_NOW = datetime.now(UTC).replace(microsecond=0)
RECENT = _NOW - timedelta(hours=2)
OLD = _NOW - timedelta(hours=30)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            app.state.audit = None
            yield test_client


def _do(client: TestClient, work: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await work(db)

    return asyncio.run(go())


def _iso(at: datetime) -> str:
    return at.isoformat().replace("+00:00", "Z")


def _event(alert_id: str, at: datetime = RECENT) -> AlertEvent:
    return AlertEvent(
        es_id=alert_id,
        timestamp=_iso(at),
        src="192.0.2.1",
        dst="192.0.2.2",
        severity="low",
        host="wks-1",
    )


def _row(client: TestClient, *, links: bool = True, **group: Any) -> dict[str, Any]:
    params = {k: group.pop(k) for k in ("range", "from", "to") if k in group}
    page = GroupPage(
        [
            AlertGroup(
                rule_name=RULE,
                count=3,
                severity="low",
                latest_ts=_iso(RECENT),
                latest_id="alert-9",
                **group,
            )
        ],
        3,
    )
    with (
        patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=page)),
        patch("soc_ai.api.webui.routes_alerts._read_siblings", AsyncMock(return_value=None)),
        patch("soc_ai.api.webui.routes_alerts.case_ids_for_alerts", AsyncMock(return_value={})),
    ):
        res = client.get("/api/v1/alerts", params={**params, "links": str(links).lower()})
    assert res.status_code == 200, res.text
    row: dict[str, Any] = res.json()["groups"][0]
    return row


def _writes(error: Any = None) -> Any:
    return patch(
        "soc_ai.tools.write_exec.execute_write_tool",
        AsyncMock(return_value=(None, error) if error else ({"ok": True}, None)),
    )


def _ack_group(client: TestClient, by: str, events: list[AlertEvent]) -> dict[str, Any]:
    with (
        patch("soc_ai.api.webui.routes_alert_actions.identify_caller", AsyncMock(return_value=by)),
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=events)),
        _writes(),
    ):
        res = client.post("/api/v1/alerts/ack-group", json={"rule_name": RULE})
    assert res.status_code == 200, res.text
    out: dict[str, Any] = res.json()
    return out


async def _seed(
    db: Any, alert_id: str = "alert-1", *, at: datetime = RECENT, started_by: str = "tester"
) -> str:
    inv = await inv_svc.create(db, alert_es_id=alert_id, started_by=started_by, rule_name=RULE)
    inv.event_at = at.replace(tzinfo=None)
    inv.report = {event_at_rule.EVENT_TIME_KEY: _iso(at)}
    inv.status = "complete"
    inv.verdict = "true_positive"
    await db.commit()
    return str(inv.id)


def _delete(client: TestClient, inv_id: str, by: str) -> None:
    with patch(
        "soc_ai.api.webui.routes_investigations.identify_caller", AsyncMock(return_value=by)
    ):
        res = client.delete(f"/api/v1/investigations/{inv_id}")
    assert res.status_code == 200, res.text


def _marks(client: TestClient) -> dict[tuple[str, str], RuleMark]:
    async def read(db: Any) -> Any:
        return (await db.scalars(select(RuleMark))).all()

    return {(m.alert_id, m.action): m for m in _do(client, read)}


# ── The row ────────────────────────────────────────────────────────────────


def test_the_row_names_who_acknowledged_and_who_deleted(client: TestClient) -> None:
    before = _row(client)
    assert (before["ackedBy"], before["deletedBy"]) == (None, None)
    inv_id = _do(client, _seed)
    _ack_group(client, "analyst-1", [_event("alert-1"), _event("alert-2")])
    _delete(client, inv_id, "admin")
    row = _row(client)
    assert (row["ackedBy"], row["deletedBy"], row["verdict"]) == ("analyst-1", "admin", "untriaged")
    mark = _marks(client)[("alert-1", rule_marks.INVESTIGATION_DELETED)]
    assert mark.verdict == "true_positive"
    # Only the Alerts page asks for the names.
    assert _row(client, links=False)["ackedBy"] is None


def test_the_last_acknowledge_gives_the_name(client: TestClient) -> None:
    _ack_group(client, "analyst-1", [_event("alert-1"), _event("alert-2")])
    _ack_group(client, "analyst-2", [_event("alert-1")])
    assert _row(client)["ackedBy"] == "analyst-2"
    assert len(_marks(client)) == 2


def test_an_old_alert_acknowledged_today_belongs_to_its_own_window(client: TestClient) -> None:
    _ack_group(client, "analyst-1", [_event("alert-old", OLD)])
    # The counts of the last 24 hours do not hold the alert.
    assert _row(client)["ackedBy"] is None
    assert _row(client, range="7d")["ackedBy"] == "analyst-1"
    around = {"from": _iso(OLD - timedelta(hours=1)), "to": _iso(OLD + timedelta(hours=1))}
    assert _row(client, **around)["ackedBy"] == "analyst-1"
    after = {"from": _iso(OLD + timedelta(hours=1)), "to": _iso(_NOW)}
    assert _row(client, **after)["ackedBy"] is None


def test_a_new_investigation_ends_the_mark_of_the_delete(client: TestClient) -> None:
    _delete(client, _do(client, _seed), "admin")
    # NEGATIVE CONTROL: an investigation of another alert, and a backtest, end nothing.
    _do(client, lambda db: _seed(db, "alert-2"))
    _do(client, lambda db: _seed(db, started_by=inv_svc.BACKTEST_ACTOR))
    assert _row(client)["deletedBy"] == "admin"
    newer = _do(client, _seed)
    assert _row(client)["deletedBy"] is None
    _delete(client, newer, "analyst-2")
    assert _row(client)["deletedBy"] == "analyst-2"


def test_a_delete_of_one_of_two_investigations_names_nobody(client: TestClient) -> None:
    """The alert still has an investigation, so the row shows its verdict and no delete."""
    older = _do(client, _seed)
    newer = _do(client, _seed)

    async def age(db: Any) -> None:
        inv = await db.get(Investigation, older)
        inv.created_at = inv.created_at - timedelta(hours=2)
        inv = await db.get(Investigation, newer)
        inv.created_at = inv.created_at - timedelta(hours=1)
        await db.commit()

    _do(client, age)
    _delete(client, older, "admin")
    row = _row(client)
    assert (row["deletedBy"], row["verdict"], row["invId"]) == (None, "true_positive", newer)
    # The delete of the last one names its person.
    _delete(client, newer, "analyst-2")
    assert _row(client)["deletedBy"] == "analyst-2"


def test_a_hunt_subject_and_a_backtest_leave_no_mark(client: TestClient) -> None:
    async def subject(db: Any) -> str:
        inv_id = await _seed(db)
        inv = await db.get(Investigation, inv_id)
        inv.subject_json = {"type": inv_svc.HUNT_SUBJECT_TYPE}
        await db.commit()
        return inv_id

    _delete(client, _do(client, subject), "admin")
    _delete(client, _do(client, lambda db: _seed(db, started_by=inv_svc.BACKTEST_ACTOR)), "admin")
    assert _marks(client) == {}


def test_the_case_names_who_opened_it(client: TestClient) -> None:
    async def ledger(db: Any) -> None:
        start = _NOW.replace(tzinfo=None)
        for n, (alert, by) in enumerate(
            [("alert-1", "analyst-1"), ("alert-2", "analyst-2"), ("alert-3", "unknown")]
        ):
            db.add(
                AlertEscalation(
                    alert_id=alert,
                    case_id="case-1" if n < 2 else "case-2",
                    escalated_by=by,
                    created_at=start + timedelta(minutes=n),
                )
            )
        await db.commit()

    _do(client, ledger)
    row = _row(client, escalated_ids=["alert-2", "alert-3"], escalated_count=2)
    # The first escalate opened the case. A row with no person names nobody.
    assert [(c["id"], c["escalatedBy"]) for c in row["cases"]] == [
        ("case-1", "analyst-1"),
        ("case-2", None),
    ]


@pytest.mark.parametrize("path", ["group", "check"])
def test_a_case_that_soc_ai_found_names_no_opener(client: TestClient, path: str) -> None:
    """An ended claim with no case, and then a case that Security Onion holds.

    The person of the claim pressed Escalate. Another person can have opened the case.
    """

    async def claim(db: Any) -> None:
        await esc_svc.claim(db, ["ev-0"], actor="analyst-1")
        await esc_svc.end_press(db, ["ev-0"])

    _do(client, claim)
    if path == "group":
        grid = _Grid([_escalate_event(0)])
        grid.case_links["ev-0"] = ["case-so"]
        assert grid.press(client).json()["already_escalated"] == 1
    else:
        links = AsyncMock(return_value={"ev-0": "case-so"})
        with patch("soc_ai.webui.escalation_check.case_ids_for_alerts", links):
            state = client.app.state  # type: ignore[attr-defined]
            asyncio.run(check_claim(state.db_sessionmaker, state.elastic, state.settings, "ev-0"))
    row = _row(client, escalated_ids=["ev-0"], escalated_count=1)
    assert [(c["id"], c["escalatedBy"]) for c in row["cases"]] == [("case-so", None)]


def test_a_later_escalate_to_a_found_case_does_not_name_its_person_as_the_opener(
    client: TestClient,
) -> None:
    """A read found the case of the first alert. A later press added an alert to it."""

    async def ledger(db: Any) -> None:
        await esc_svc.claim(db, ["alert-1"], actor="analyst-1")
        await esc_svc.end_press(db, ["alert-1"])
        await esc_svc.record_case(db, "alert-1", "case-x", found=True)
        await esc_svc.claim(db, ["alert-2"], actor="analyst-2")
        await esc_svc.record_case(db, "alert-2", "case-x")

    _do(client, ledger)
    row = _row(client, escalated_ids=["alert-1", "alert-2"], escalated_count=2)
    assert [(c["id"], c["escalatedBy"]) for c in row["cases"]] == [("case-x", None)]


def test_a_found_case_that_the_create_returned_keeps_its_opener(client: TestClient) -> None:
    """The create gave the case id and the attach got no answer. The link then shows the attach."""

    async def claim(db: Any) -> None:
        await esc_svc.claim(db, ["ev-0"], actor="analyst-1")
        await esc_svc.hold_no_answer(db, "ev-0", title=RULE, case_id="case-1")

    _do(client, claim)
    grid = _Grid([_escalate_event(0)])
    grid.case_links["ev-0"] = ["case-1"]
    assert grid.press(client).json()["already_escalated"] == 1
    row = _row(client, escalated_ids=["ev-0"], escalated_count=1)
    assert [(c["id"], c["escalatedBy"]) for c in row["cases"]] == [("case-1", "analyst-1")]


# ── The writers ────────────────────────────────────────────────────────────


def _acked(client: TestClient) -> dict[str, tuple[str, str]]:
    return {
        alert_id: (m.marked_by, m.rule_name)
        for (alert_id, action), m in _marks(client).items()
        if action == rule_marks.ACKNOWLEDGED
    }


def test_the_acknowledge_of_events_takes_the_rule_from_the_grid(client: TestClient) -> None:
    hits = [
        {
            "_id": "alert-1",
            "_source": {"rule": {"name": RULE}, "event": {"acknowledged": False}},
        }
    ]
    search = AsyncMock(return_value=EsSearchResult(total=1, took_ms=1, hits=hits))
    body = {"es_ids": ["alert-1"], "times": {"alert-1": _iso(RECENT)}}
    with (
        patch.object(client.app.state.elastic, "search", search),  # type: ignore[attr-defined]
        patch(
            "soc_ai.api.webui.routes_alert_actions.identify_caller",
            AsyncMock(return_value="analyst-1"),
        ),
        _writes(),
    ):
        assert client.post("/api/v1/alerts/ack-events", json=body).json()["acked"] == 1
    assert _acked(client) == {"alert-1": ("analyst-1", RULE)}
    assert _row(client)["ackedBy"] == "analyst-1"


def test_the_acknowledge_of_a_campaign_takes_the_rule_of_its_scope(client: TestClient) -> None:
    from soc_ai.api.webui.routes_campaigns import _acknowledge_ids

    request: Any = SimpleNamespace(app=client.app)
    with _writes():
        asyncio.run(
            _acknowledge_ids(
                request,
                1,
                ["alert-1"],
                "analyst-1",
                {"alert-1": _iso(RECENT)},
                rules={"alert-1": RULE},
            )
        )
    assert _acked(client) == {"alert-1": ("analyst-1", RULE)}


def test_the_acknowledge_of_one_alert_from_its_card(client: TestClient) -> None:
    async def seed(db: Any) -> str:
        inv_id = await _seed(db)
        inv = await db.get(Investigation, inv_id)
        inv.verdict = "false_positive"
        inv.report = {
            **inv.report,
            "recommended_actions": [
                {"tool_name": "ack_alert", "tool_args": {"alert_id": "alert-1"}, "rationale": "r"}
            ],
        }
        await db.commit()
        return inv_id

    inv_id = _do(client, seed)
    with (
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch(
            "soc_ai.api.webui.routes_actions.identify_caller", AsyncMock(return_value="analyst-1")
        ),
        patch(
            "soc_ai.api.webui.routes_actions.execute_write_tool",
            AsyncMock(return_value=({"ok": True}, None)),
        ),
    ):
        res = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", params={"scope": "alert"}
        )
    assert res.json()["status"] == "executed", res.text
    assert _acked(client) == {"alert-1": ("analyst-1", RULE)}


def test_only_a_write_that_security_onion_answered_names_a_person(client: TestClient) -> None:
    """A read that finds the alert acknowledged after a lost answer names nobody."""
    lost = WriteError("ReadTimeout", SYSTEMIC_GRID, refused=True, answered=False)
    state = client.app.state  # type: ignore[attr-defined]
    times = {"alert-1": _iso(RECENT)}
    with (
        _writes(lost),
        patch.object(bulk_writes, "reread_acknowledged", AsyncMock(return_value=True)),
    ):
        report = asyncio.run(
            bulk_writes.ack_bounded(
                state, ["alert-1"], session_id="s", user="analyst-1", times=times, rules=RULE
            )
        )
    assert report.done == ["alert-1"]
    with _writes(WriteError("no such alert", None, refused=True)):
        asyncio.run(
            bulk_writes.ack_bounded(
                state, ["alert-2"], session_id="s", user="analyst-1", times=times, rules=RULE
            )
        )
    assert _marks(client) == {}


def test_a_press_that_another_press_overtook_takes_no_name(client: TestClient) -> None:
    state = client.app.state  # type: ignore[attr-defined]
    times = {"alert-1": _iso(RECENT)}

    async def both() -> None:
        for by in ("analyst-1", "analyst-2"):
            await bulk_writes.ack_bounded(
                state, ["alert-1"], session_id="s", user=by, times=times, rules=RULE, since=0.0
            )

    with _writes():
        asyncio.run(both())
    assert _acked(client) == {"alert-1": ("analyst-1", RULE)}


def test_the_store_gives_the_time_and_the_rule_that_a_caller_does_not_know(
    client: TestClient,
) -> None:
    _do(client, _seed)
    state = client.app.state  # type: ignore[attr-defined]
    with _writes():
        asyncio.run(
            bulk_writes.ack_bounded(state, ["alert-1", "alert-2"], session_id="s", user="analyst-1")
        )
    # alert-2 has no known rule and no known time, so no row could name it.
    assert _acked(client) == {"alert-1": ("analyst-1", RULE)}


def test_a_cancel_keeps_the_names_of_the_writes_that_landed(client: TestClient) -> None:
    state = client.app.state  # type: ignore[attr-defined]
    second = asyncio.Event()

    async def write(_tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, Any]:
        if args["alert_id"] == "alert-2":
            second.set()
            await asyncio.sleep(30)
        return {"ok": True}, None

    async def press() -> None:
        ids = ["alert-1", "alert-2"]
        task = asyncio.create_task(
            bulk_writes.ack_bounded(
                state,
                ids,
                session_id="s",
                user="analyst-1",
                times=dict.fromkeys(ids, _iso(RECENT)),
                rules=RULE,
            )
        )
        await second.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    with patch("soc_ai.tools.write_exec.execute_write_tool", write):
        asyncio.run(press())
    assert _acked(client) == {"alert-1": ("analyst-1", RULE)}


def test_a_store_that_refuses_the_mark_does_not_fail_the_press(client: TestClient) -> None:
    with patch.object(rule_marks, "_put", AsyncMock(side_effect=RuntimeError("store"))):
        assert _ack_group(client, "analyst-1", [_event("alert-1")])["acked"] == 1
    assert _marks(client) == {}


def test_an_older_act_does_not_replace_a_newer_one(client: TestClient) -> None:
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
    now = _NOW.replace(tzinfo=None)

    async def notes() -> None:
        for by, at in (("analyst-2", now), ("analyst-1", now - timedelta(seconds=5))):
            await rule_marks.note_acknowledged(
                maker, {"alert-1": at}, by=by, times={"alert-1": RECENT}, rules=RULE
            )

    asyncio.run(notes())
    assert _acked(client) == {"alert-1": ("analyst-2", RULE)}
