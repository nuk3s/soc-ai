"""Dogfood 2026-10-06, the investigation page: the backend half of the fixes.

Each block names the finding it closes. Every positive test has a negative
control beside it: the path the guard must leave alone.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui._timeline import _alert_ack_state, _build_actions
from soc_ai.config import Settings
from soc_ai.main import create_app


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


async def _seed(
    client: TestClient,
    *,
    alert_es_id: str,
    actions: list[dict[str, Any]],
    rule_name: str | None = None,
    verdict: str | None = None,
    confidence: float | None = None,
    status: str = "complete",
    summary: str | None = None,
    rationale: str | None = None,
    model_summary: str | None = None,
) -> str:
    from soc_ai.store import investigations as inv_svc

    async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
        inv = await inv_svc.create(
            db, alert_es_id=alert_es_id, started_by="tester", rule_name=rule_name
        )
        inv.report = {"recommended_actions": actions, "summary": summary or ""}
        if model_summary is not None:
            inv.report = {**inv.report, "model_summary": model_summary}
        inv.verdict = verdict
        inv.confidence = confidence
        inv.status = status
        inv.rationale = rationale
        await db.commit()
        return str(inv.id)


def _write_tool(calls: list[dict[str, Any]], result: dict[str, Any]) -> Any:
    from soc_ai.tools._registry import ToolSpec

    async def fn(
        alert_id: str, comment: str | None = None, *, auth: Any, settings: Any = None
    ) -> dict[str, Any]:
        calls.append({"alert_id": alert_id})
        return result

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


# ── S3: every executed action names who and when, and the card follows the grid ──

_ACK = {"tool_name": "ack_alert", "rationale": "benign"}
_ESC = {"tool_name": "escalate_to_case", "rationale": "case it"}


def _marker(payload: dict[str, Any]) -> SimpleNamespace:
    return SimpleNamespace(kind="action_executed", payload={"success": True, **payload})


def test_an_executed_action_names_its_actor_and_time() -> None:
    ev = _marker(
        {
            "index": 1,
            "tool_name": "escalate_to_case",
            "by": "alice",
            "at": "2026-10-06T11:09:00+00:00",
            "detail": "soc-ai created case 7.",
        }
    )
    out = _build_actions([ev], {"recommended_actions": [_ACK, _ESC]})
    assert out[1].applied is True
    assert out[1].appliedBy == "alice"
    assert out[1].appliedAt == "2026-10-06T11:09:00+00:00"
    assert out[1].appliedDetail == "soc-ai created case 7."
    # Negative control: the sibling nobody executed names nobody.
    assert out[0].applied is False
    assert out[0].appliedBy is None and out[0].appliedAt is None


def test_an_auto_ack_names_auto_ack_and_the_run_time() -> None:
    ev = SimpleNamespace(kind="auto_ack", payload={"success": True})
    out = _build_actions([ev], {"recommended_actions": [_ACK]}, ran_at="2026-10-06T03:12:00+00:00")
    assert out[0].applied is True
    assert out[0].appliedBy == "auto-ack"
    assert out[0].appliedAt == "2026-10-06T03:12:00+00:00"


def test_an_ack_the_grid_shows_unacknowledged_does_not_read_executed() -> None:
    """The range case: a group ack covered eight other alerts of the rule, and
    the alert of this run stayed unacknowledged. The card said "Executed"."""
    ev = _marker(
        {
            "index": 0,
            "tool_name": "ack_alert",
            "by": "anonymous",
            "group": True,
            "at": "2026-10-06T11:09:00+00:00",
        }
    )
    report = {"recommended_actions": [_ACK]}
    stale = _build_actions([ev], report, alert_unacked=True)[0]
    assert stale.applied is False
    assert stale.pendingNote is not None and "not acknowledged" in stale.pendingNote
    assert "other alerts of this rule" in stale.pendingNote
    # The earlier write is still named, so nothing is hidden.
    assert stale.appliedBy == "anonymous"
    # Negative control: a grid that did not answer proves nothing. The record stands.
    assert _build_actions([ev], report, alert_unacked=False)[0].applied is True


def test_the_grid_rule_touches_only_the_ack() -> None:
    ev = _marker({"index": 0, "tool_name": "escalate_to_case", "by": "alice"})
    out = _build_actions([ev], {"recommended_actions": [_ESC]}, alert_unacked=True)
    assert out[0].applied is True


def test_an_auto_ack_the_grid_undid_is_offered_again() -> None:
    ev = SimpleNamespace(kind="auto_ack", payload={"success": True})
    out = _build_actions([ev], {"recommended_actions": [_ACK]}, alert_unacked=True)
    assert out[0].applied is False
    assert out[0].pendingNote == "Security Onion shows this alert as not acknowledged."


def test_the_ack_probe_has_three_answers(settings_kratos: Settings) -> None:
    def es(hits: list[dict[str, Any]]) -> Any:
        return SimpleNamespace(search=AsyncMock(return_value=SimpleNamespace(hits=hits)))

    acked = es([{"_id": "a", "_source": {"event": {"acknowledged": True}}}])
    unacked = es([{"_id": "a", "_source": {"event": {"acknowledged": False}}}])
    boom = SimpleNamespace(search=AsyncMock(side_effect=RuntimeError("down")))
    assert asyncio.run(_alert_ack_state(acked, settings_kratos, "a")) is True
    assert asyncio.run(_alert_ack_state(unacked, settings_kratos, "a")) is False
    # A miss, an error and no id are "the grid did not say", never "not acked".
    assert asyncio.run(_alert_ack_state(es([]), settings_kratos, "a")) is None
    assert asyncio.run(_alert_ack_state(boom, settings_kratos, "a")) is None
    assert asyncio.run(_alert_ack_state(acked, settings_kratos, None)) is None


def test_an_execute_receipt_carries_its_time(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="es-t-1", actions=[_ESC]))
    calls: list[dict[str, Any]] = []
    with (
        patch(
            "soc_ai.tools.write_exec.get_tool",
            return_value=_write_tool(
                calls, {"id": "C-1", "alert_linked": True, "marked_escalated": True}
            ),
        ),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)),
    ):
        assert (
            client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()["status"]
            == "executed"
        )
        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
    action = detail["actions"][0]
    assert action["applied"] is True
    assert action["appliedBy"]
    assert action["appliedAt"] and action["appliedAt"].endswith("+00:00")


# ── First hour S2: the ack states its scope before the click ────────────────


def _ev(es_id: str, src_ip: str) -> Any:
    from soc_ai.webui.alerts_query import AlertEvent

    return AlertEvent(
        es_id=es_id,
        timestamp="2026-10-06T00:00:00Z",
        src=src_ip,
        dst="192.0.2.200",
        severity="medium",
        host="sensor",
        src_ip=src_ip,
        dst_ip="192.0.2.200",
    )


_GROUP = [_ev("e1", "192.0.2.1"), _ev("e2", "192.0.2.1"), _ev("e3", "192.0.2.2")]


async def _seed_tp_on(client: TestClient, es_id: str) -> None:
    from soc_ai.store import investigations as inv_svc

    async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
        inv = await inv_svc.create(db, alert_es_id=es_id, started_by="t", rule_name="R")
        inv.verdict = "true_positive"
        inv.status = "complete"
        await db.commit()


def _ack_fixture(client: TestClient) -> str:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    asyncio.run(_seed_tp_on(client, "e3"))
    return inv_id


def test_the_ack_scope_names_count_hosts_window_and_held(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
    ):
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body["scope"] == "group"
    # e1 and e2, plus the alert of this run, which sits outside the window.
    # e3 carries a true positive verdict of its own and is held back.
    assert body["count"] == 3
    assert body["hosts"] == 1
    assert body["held"] == 1
    assert body["sentence"] == (
        "Acknowledge 3 alerts of this rule from the last 7 days on 1 machine. "
        "soc-ai leaves 1 alert with a true positive or needs more info verdict open."
    )


def test_the_group_ack_writes_the_plan_and_reports_the_count(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert body["status"] == "executed"
    assert body["count"] == 3
    assert body["detail"].startswith("Acknowledged 3 alerts of this rule from the last 7 days.")
    assert sorted(c["alert_id"] for c in calls) == ["e1", "e2", "own"]
    # Negative control: the true positive alert is never acknowledged.
    assert "e3" not in {c["alert_id"] for c in calls}


@pytest.mark.parametrize("verdict", ["true_positive", "needs_more_info"])
@pytest.mark.parametrize("later", ["running", "error", "cancelled"])
def test_a_later_attempt_does_not_end_the_hold_of_the_group_ack(
    client: TestClient, later: str, verdict: str
) -> None:
    """The newest investigation of any status hid the verdict of the alert."""
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    asyncio.run(_seed(client, alert_es_id="e3", rule_name="R", actions=[], verdict=verdict))
    asyncio.run(_seed(client, alert_es_id="e3", rule_name="R", actions=[], status=later))
    calls: list[dict[str, Any]] = []
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        scope = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
        client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert (scope["count"], scope["held"]) == (3, 1)
    assert sorted(c["alert_id"] for c in calls) == ["e1", "e2", "own"]


def test_acknowledge_this_alert_only_writes_one_alert(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    fetch = AsyncMock(return_value=_GROUP)
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", fetch),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        body = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        ).json()
        assert body["status"] == "executed"
        assert [c["alert_id"] for c in calls] == ["own"]
        # One read after the write tells the Alerts list if the rule has another
        # open alert (review of AL-18). It adds no write.
        assert (fetch.await_count, body["covered"]) == (1, "alert")
        # After an earlier write that left this alert open, "this alert only"
        # still writes. Negative control: a group press repeats nothing.
        again = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        ).json()
        assert again["status"] == "executed"
        assert [c["alert_id"] for c in calls] == ["own", "own"]
        group = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
        assert group["detail"] == "Already executed. soc-ai did not repeat it."
        assert len(calls) == 2


def test_the_escalate_scope_is_one_case_for_this_alert(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ESC]))
    body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body == {
        "tool": "escalate_to_case",
        "scope": "alert",
        "count": 1,
        "hosts": None,
        "held": 0,
        "rangeLabel": "",
        "sentence": (
            "Open one Security Onion case for this alert. "
            "Security Onion marks the alert escalated and acknowledged."
        ),
        # No case on the grid of this fixture, and none in the ledger. The
        # grid read of the fixture does not answer, so the list is not
        # confirmed (2026-10-20, V3-N2).
        "cases": [],
        "casesComplete": False,
        # The cases of other alerts of the pair, on an escalate only (M8).
        "pairCases": [],
        "pairAlerts": 0,
        "pairNote": None,
        "commentText": None,
        # Only the case of a finding with a press that has no result sets these.
        "retry": False,
        "retrySentence": None,
        # Only an ack of an alert that the grid no longer holds sets it (ACK2-1).
        "alertGone": False,
    }


def test_an_ack_with_no_group_falls_back_to_this_alert(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    with patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[])):
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body["scope"] == "alert"
    assert body["sentence"] == "Acknowledge this alert in Security Onion."


# ── Owner decision 2026-11-23: a failed group read states the press ────────
# The scope read answered "this alert" when the grid did not answer the group
# read, and the button read "Acknowledge this alert". The press plans the group
# again and can acknowledge the alerts of the rule. A failed read now answers
# scope group with no count. The write does not change.

# The same words as ACK_COUNT_FAILED in frontend/src/components/ActionCard.tsx.
# frontend/src/components/ActionCard.test.tsx pins the same literal.
_UNREAD_SCOPE = (
    "soc-ai could not count the alerts. The acknowledge covers the unacknowledged alerts "
    "of this rule from the last 7 days. If the grid does not answer again, the "
    "acknowledge covers this alert only."
)
_OTHERS_UNREAD = (
    "soc-ai could not read the other alerts of this rule from the last 7 days. "
    "soc-ai acknowledged no other alert."
)


def _receipts(client: TestClient, inv_id: str) -> list[dict[str, Any]]:
    from soc_ai.store import investigations as inv_svc

    async def read() -> list[dict[str, Any]]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            found = await inv_svc.get_with_events(db, inv_id)
            assert found is not None
            return [dict(e.payload) for e in found[1] if e.kind == "action_executed"]

    return asyncio.run(read())


def test_the_unread_scope_sentence_is_the_words_of_the_console() -> None:
    from soc_ai.api.webui import routes_actions

    assert routes_actions._ACK_GROUP_UNREAD == _UNREAD_SCOPE
    assert routes_actions._ACK_OTHERS_UNREAD == _OTHERS_UNREAD


def test_the_ack_scope_names_the_rule_when_the_group_read_fails(client: TestClient) -> None:
    inv_id = _ack_fixture(client)
    with (
        patch(
            "soc_ai.webui.alerts_query.fetch_group_events",
            AsyncMock(side_effect=RuntimeError("down")),
        ),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
    ):
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body == {
        "tool": "ack_alert",
        "scope": "group",
        "count": None,
        "hosts": None,
        "held": 0,
        "rangeLabel": "the last 7 days",
        "sentence": _UNREAD_SCOPE,
        "cases": [],
        "casesComplete": False,
        # The cases of other alerts of the pair, on an escalate only (M8).
        "pairCases": [],
        "pairAlerts": 0,
        "pairNote": None,
        "commentText": None,
        "retry": False,
        "retrySentence": None,
        "alertGone": False,
    }


def test_an_ack_with_no_rule_name_is_this_alert(client: TestClient) -> None:
    """NEGATIVE CONTROL: no rule name gives no group read and no group scope."""
    inv_id = asyncio.run(_seed(client, alert_es_id="own", actions=[_ACK]))
    fetch = AsyncMock(side_effect=RuntimeError("down"))
    with patch("soc_ai.webui.alerts_query.fetch_group_events", fetch):
        body = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
    assert body["scope"] == "alert"
    assert body["count"] == 1
    assert body["sentence"] == "Acknowledge this alert in Security Onion."
    fetch.assert_not_called()


def test_the_label_and_the_write_agree_when_the_grid_returns_between_the_reads(
    client: TestClient,
) -> None:
    """The scope read fails and the press read answers. The press writes the
    group plan and states the real count."""
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    fetch = AsyncMock(side_effect=[RuntimeError("down"), _GROUP])
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", fetch),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        scope = client.get(f"/api/v1/investigations/{inv_id}/actions/0/scope").json()
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert scope["scope"] == "group"
    assert scope["count"] is None
    assert body["status"] == "executed"
    assert body["count"] == 3
    # The press left e3 open for a person, so the Alerts list keeps the rule.
    assert body["covered"] is None
    assert body["detail"].startswith("Acknowledged 3 alerts of this rule from the last 7 days.")
    assert _OTHERS_UNREAD not in body["detail"]
    assert sorted(c["alert_id"] for c in calls) == ["e1", "e2", "own"]
    assert "e3" not in {c["alert_id"] for c in calls}


def test_the_result_states_that_a_fallback_acked_no_other_alert(client: TestClient) -> None:
    """The grid fails at the press too. The press writes the one alert, and
    the result says that soc-ai acknowledged no other alert."""
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    with (
        patch(
            "soc_ai.webui.alerts_query.fetch_group_events",
            AsyncMock(side_effect=RuntimeError("down")),
        ),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert body["status"] == "executed"
    assert body["count"] == 1
    assert body["detail"] == f"Alert acknowledged in Security Onion. {_OTHERS_UNREAD}"
    assert [c["alert_id"] for c in calls] == ["own"]


def test_an_already_acked_alert_names_the_unread_group(client: TestClient) -> None:
    """The grid fails at the press and the alert is already acknowledged. The
    answer states that soc-ai acknowledged no other alert. The receipt keeps
    the keys of an already-acknowledged receipt."""
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    with (
        patch(
            "soc_ai.webui.alerts_query.fetch_group_events",
            AsyncMock(side_effect=RuntimeError("down")),
        ),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=True)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
        action = client.get(f"/api/v1/investigations/{inv_id}").json()["actions"][0]
    assert body["status"] == "executed"
    assert body["count"] == 0
    assert body["detail"] == (
        f"This alert is already acknowledged in Security Onion. {_OTHERS_UNREAD}"
    )
    assert calls == []
    assert action["appliedNote"] == "Already acknowledged"
    # The card states after a reload that soc-ai acknowledged no other alert.
    assert action["appliedDetail"] == _OTHERS_UNREAD
    (receipt,) = _receipts(client, inv_id)
    assert set(receipt) == {
        "index", "action_key", "tool_name", "title", "success", "by", "note", "at", "detail",
    }  # fmt: skip
    assert receipt["detail"] == _OTHERS_UNREAD


def test_an_already_acked_alert_of_an_empty_group_names_no_unread_group(
    client: TestClient,
) -> None:
    """NEGATIVE CONTROL: an empty group read is no failed read."""
    inv_id = _ack_fixture(client)
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=[])),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=True)),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert body["detail"] == "This alert is already acknowledged in Security Onion."


def test_this_alert_only_while_the_grid_is_down_names_no_unread_group(client: TestClient) -> None:
    """NEGATIVE CONTROL: "Acknowledge this alert only" plans no group. The read
    after its write can fail, and the result then names no unread group."""
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    fetch = AsyncMock(side_effect=RuntimeError("down"))
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", fetch),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        body = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json={"scope": "alert"}
        ).json()
    assert [c["alert_id"] for c in calls] == ["own"]
    assert body["detail"] == "Alert acknowledged in Security Onion."
    assert body["covered"] == "alert"


# The Alerts drawer hid the whole rule after any executed press of the group
# scope, also after a one-alert fallback. The result now states what the ack
# covered, from the plan that the route used, and the console reads it.


def _press(client: TestClient, inv_id: str, *, acked: bool, body: Any = None) -> dict[str, Any]:
    calls: list[dict[str, Any]] = []
    with (
        patch(
            "soc_ai.webui.alerts_query.fetch_group_events",
            AsyncMock(side_effect=RuntimeError("down")),
        ),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=acked)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        out: dict[str, Any] = client.post(
            f"/api/v1/investigations/{inv_id}/actions/0/execute", json=body
        ).json()
    return out


def test_the_result_states_that_a_fallback_covered_this_alert_only(client: TestClient) -> None:
    written = _press(client, _ack_fixture(client), acked=False)
    assert (written["status"], written["count"], written["covered"]) == ("executed", 1, "alert")
    already = _press(client, _ack_fixture(client), acked=True)
    assert (already["status"], already["count"], already["covered"]) == ("executed", 0, "alert")
    only = _press(client, _ack_fixture(client), acked=False, body={"scope": "alert"})
    assert (only["status"], only["count"], only["covered"]) == ("executed", 1, "alert")


def test_a_real_group_ack_states_that_it_covered_the_group(client: TestClient) -> None:
    """NEGATIVE CONTROL: a group ack that leaves no alert open says group. A
    repeat press writes nothing and states no cover."""
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP[:2])),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
        again = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert body["covered"] == "group"
    assert body["count"] == 3
    assert set(body) == {
        "status",
        "title",
        "detail",
        "error",
        "count",
        "covered",
        "failed_cause",
        "failed_no_answer",
        "failed",
        "write_cause",
        "unconfirmed",
        "case_unconfirmed",
        "repeated",
    }
    assert body["case_unconfirmed"] is False
    assert (body["repeated"], again["repeated"]) == (False, True)
    assert body["failed"] == 0
    assert body["failed_cause"] is None
    assert body["failed_no_answer"] is False
    assert body["write_cause"] is None
    assert again["detail"] == "Already executed. soc-ai did not repeat it."
    assert again["covered"] is None
    assert len(calls) == 3


# ── First hour S4: a dismissal is stored with the actor and the time ───────


def test_a_dismissal_is_stored_and_can_be_undone(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", actions=[_ACK, _ESC]))
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        out = client.post(f"/api/v1/investigations/{inv_id}/actions/0/dismiss")
        assert out.status_code == 200
        assert out.json()["dismissed"] is True and out.json()["by"] and out.json()["at"]
        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
        assert detail["actions"][0]["dismissed"] is True
        assert detail["actions"][0]["dismissedBy"] == out.json()["by"]
        assert detail["actions"][0]["dismissedAt"] == out.json()["at"]
        # Negative control: the sibling is not dismissed.
        assert detail["actions"][1]["dismissed"] is False
        # The dismissal stays out of the timeline.
        assert not any("dismiss" in step["title"].lower() for step in detail["timeline"])

        undo = client.post(f"/api/v1/investigations/{inv_id}/actions/0/restore").json()
        assert undo["dismissed"] is False
        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
        assert detail["actions"][0]["dismissed"] is False


def test_an_executed_action_cannot_be_dismissed(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", actions=[_ESC]))
    calls: list[dict[str, Any]] = []
    with patch(
        "soc_ai.tools.write_exec.get_tool",
        return_value=_write_tool(calls, {"id": "C-1", "alert_linked": True}),
    ):
        client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute")
    resp = client.post(f"/api/v1/investigations/{inv_id}/actions/0/dismiss")
    assert resp.status_code == 409


def test_the_newest_dismissal_record_wins() -> None:
    from soc_ai.api.webui._timeline import _dismissals

    def ev(kind: str, seq: int) -> SimpleNamespace:
        return SimpleNamespace(kind=kind, sequence=seq, payload={"index": 0, "by": "a"})

    assert "#idx:0" not in _dismissals([ev("action_dismissed", 1), ev("action_restored", 2)])
    assert "#idx:0" in _dismissals([ev("action_restored", 1), ev("action_dismissed", 2)])
    # Order is by sequence, not by list position.
    assert "#idx:0" not in _dismissals([ev("action_restored", 3), ev("action_dismissed", 2)])


# ── Investigation S1: an older run names the newer run and its verdict ──────


def test_an_older_run_names_the_newer_run_and_its_verdict(client: TestClient) -> None:
    old = asyncio.run(
        _seed(client, alert_es_id="es-s1", actions=[], verdict="needs_more_info", confidence=0.5)
    )
    new = asyncio.run(
        _seed(client, alert_es_id="es-s1", actions=[], verdict="true_positive", confidence=0.65)
    )
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        older = client.get(f"/api/v1/investigations/{old}").json()
        newer = client.get(f"/api/v1/investigations/{new}").json()
    assert older["supersededBy"] == new
    assert older["supersededRun"] == {
        "id": new,
        "status": "complete",
        "verdict": "true_positive",
        "conf": 0.65,
    }
    # Negative control: the newest run names no newer run.
    assert newer["supersededBy"] is None
    assert newer["supersededRun"] is None


def test_a_running_newer_run_has_no_verdict_yet(client: TestClient) -> None:
    old = asyncio.run(
        _seed(client, alert_es_id="es-s1b", actions=[], verdict="needs_more_info", confidence=0.5)
    )
    new = asyncio.run(_seed(client, alert_es_id="es-s1b", actions=[], status="running"))
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        older = client.get(f"/api/v1/investigations/{old}").json()
    assert older["supersededRun"] == {"id": new, "status": "running", "verdict": None, "conf": None}


# ── First hour S3: an override replaces the headline and the actions ───────


def _override_seed(client: TestClient) -> str:
    return asyncio.run(
        _seed(
            client,
            alert_es_id="es-ov",
            rule_name="ET INFO Outbound MSSQL",
            actions=[{**_ACK, "rationale": "Benign MSSQL traffic."}],
            verdict="false_positive",
            confidence=0.8,
            rationale="Benign MSSQL traffic on a non-standard port.",
        )
    )


def test_a_true_positive_override_escalates_and_drops_the_ack(client: TestClient) -> None:
    inv_id = _override_seed(client)
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        out = client.post(
            f"/api/v1/investigations/{inv_id}/override",
            json={"verdict": "true_positive", "rationale": "PCAP shows exfiltration"},
        ).json()
        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert out["resolvedBy"]
    assert detail["rationale"] == f"Verdict set by {out['resolvedBy']}: PCAP shows exfiltration."
    tags = [a["tag"] for a in detail["actions"]]
    assert tags == ["escalate"]
    # Negative control: the benign ack and its reason are gone.
    assert "Benign" not in " ".join(a["rationale"] for a in detail["actions"])


def test_an_override_with_no_reason_names_the_analyst(client: TestClient) -> None:
    inv_id = _override_seed(client)
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        out = client.post(
            f"/api/v1/investigations/{inv_id}/override", json={"verdict": "needs_more_info"}
        ).json()
        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert detail["rationale"] == f"Verdict set by {out['resolvedBy']}."
    assert detail["actions"] == []


_MSSQL_SUMMARY = "The MSSQL traffic is a known backup job. It runs each night at 02:00."


def _row_headlines(client: TestClient, inv_id: str) -> dict[str, str | None]:
    """The headline of one investigation on the three lists that print it."""
    from soc_ai.api.webui.routes_alerts import _headline
    from soc_ai.store.models import Investigation

    async def alerts_row() -> str | None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return _headline(await db.get(Investigation, inv_id))

    rows = client.get("/api/v1/investigations").json()["rows"]
    items = client.get("/api/v1/needs-you/items").json()["items"]
    return {
        "investigations": next(r["headline"] for r in rows if r["id"] == inv_id),
        "needs_you": next(i["headline"] for i in items if i["id"] == inv_id),
        "alerts": asyncio.run(alerts_row()),
    }


def _override(
    client: TestClient, summary: str | None, *, model_summary: str | None = None, **body: Any
) -> tuple[str, str]:
    """An override of a false positive. Returns the id and the analyst.

    With ``model_summary`` a gate refuted the claim of the model, and the
    summary is the reason of the gate.
    """
    inv_id = asyncio.run(
        _seed(
            client,
            alert_es_id="es-ov-row",
            rule_name="ET INFO Outbound MSSQL",
            actions=[],
            verdict="false_positive",
            confidence=0.8,
            summary=summary,
            rationale="Benign MSSQL traffic on a non-standard port.",
            model_summary=model_summary,
        )
    )
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        out = client.post(
            f"/api/v1/investigations/{inv_id}/override", json={"verdict": "true_positive", **body}
        ).json()
    return inv_id, out["resolvedBy"]


def test_a_row_after_an_override_with_no_reason_keeps_the_words_of_soc_ai(
    client: TestClient,
) -> None:
    """The row read "Verdict set by admin." and said nothing of the alert (pilot, L17).

    The words name their author, so a benign sentence is not read as the reason
    of the true positive.
    """
    inv_id, by = _override(client, _MSSQL_SUMMARY)
    said = f"Before {by} set the verdict, soc-ai wrote: The MSSQL traffic is a known backup job."
    assert _row_headlines(client, inv_id) == dict.fromkeys(
        ("investigations", "needs_you", "alerts"), said
    )
    # The page keeps the plain line: its summary stands under it.
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert detail["rationale"] == f"Verdict set by {by}."


@pytest.mark.parametrize(
    ("summary", "body", "line"),
    [
        (None, {}, "Verdict set by {by}."),
        (
            _MSSQL_SUMMARY,
            {"rationale": "PCAP shows theft"},
            "Verdict set by {by}: PCAP shows theft.",
        ),
    ],
    ids=["no-summary", "a-reason"],
)
def test_a_row_after_another_override_keeps_its_line(
    client: TestClient, summary: str | None, body: dict[str, Any], line: str
) -> None:
    """NEGATIVE CONTROLS: a run with no summary, and an override with a reason."""
    inv_id, by = _override(client, summary, **body)
    assert set(_row_headlines(client, inv_id).values()) == {line.format(by=by)}


def test_the_words_of_soc_ai_on_a_row_follow_the_mark_and_hold_no_secret() -> None:
    """A mark that holds drops a denied authorization from the summary first."""
    from soc_ai.api.webui._timeline import list_headline

    mark: Any = SimpleNamespace(holds=True)
    text = "No authorization covers this scan. The scan reached 3 hosts."
    row = {"rationale": "Verdict set by ana.", "summary": text}
    assert list_headline({}, **row, mark=mark) == (
        "Before ana set the verdict, soc-ai wrote: The scan reached 3 hosts."
    )
    assert list_headline({}, **row, mark=None).endswith("No authorization covers this scan.")
    assert list_headline({}, rationale=None, summary="An open port at 10.0.0.5", mark=None) == (
        "An open port at 10.0.0.5."
    )


def _said(summary: str) -> str:
    from soc_ai.api.webui._timeline import list_headline

    line = list_headline({}, rationale="Verdict set by ana.", summary=summary, mark=None)
    head = "Before ana set the verdict, soc-ai wrote: "
    assert line.startswith(head)
    return line.removeprefix(head)


@pytest.mark.parametrize(
    "first",
    [
        "The host sent approx. 40 requests to 10.0.0.5.",
        "The host ran a shell (e.g. PowerShell) at night.",
        "The source is in the U.S. Office range.",
        "The backup starts at 2 a.m. UTC each night.",
        "The alert matches rule No. 40 of the set.",
        "The count is 40 vs. 3 on other days.",
    ],
)
def test_the_first_sentence_of_a_row_does_not_stop_at_an_abbreviation(first: str) -> None:
    assert _said(f"{first} It is benign.") == first


def test_a_short_answer_ends_the_first_sentence_of_a_row() -> None:
    """NEGATIVE CONTROL: "No." is a sentence when no number follows it."""
    assert _said("No. The host is a scanner.") == "No."
    assert _said("The host runs v4.1. It is benign.") == "The host runs v4.1."


@pytest.mark.parametrize(
    ("summary", "first"),
    [
        ("**Benign.** The `svchost.exe` call is normal.", "Benign."),
        ("**The `svchost.exe` call is normal.** It is benign.", "The svchost.exe call is normal."),
        ("## Verdict\n\nThe call is normal. It is benign.", "The call is normal."),
        ("- The call is normal.\n- It is benign.", "The call is normal."),
        ("## Only a heading", "Only a heading."),
        ("The pattern .ds-logs-*-so-* gave 3 rows.", "The pattern .ds-logs-*-so-* gave 3 rows."),
    ],
)
def test_the_words_of_soc_ai_on_a_row_hold_no_marks(summary: str, first: str) -> None:
    assert _said(summary) == first


def test_the_rule_page_and_the_campaign_page_keep_the_words_of_soc_ai(client: TestClient) -> None:
    """Both pages printed the bare "Verdict set by ana." of an override with no reason."""
    from soc_ai.api.webui.routes_rule_decisions import _summaries
    from soc_ai.api.webui.routes_threats import _what_happened
    from soc_ai.store.models import Investigation
    from soc_ai.webui.rule_decisions import rule_key

    inv_id, by = _override(client, _MSSQL_SUMMARY)
    said = f"Before {by} set the verdict, soc-ai wrote: The MSSQL traffic is a known backup job."
    key = rule_key("ET INFO Outbound MSSQL")
    page = client.get(f"/api/v1/rule-decisions/{key}").json()
    assert [t["title"] for t in page["truePositives"]] == [said]

    async def read() -> tuple[dict[str, str], str]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await db.get(Investigation, inv_id)
            return await _summaries(db, [inv_id]), _what_happened(inv, {})

    samples, campaign = asyncio.run(read())
    assert samples == {inv_id: said}
    assert campaign == said


def test_the_rule_page_and_the_campaign_page_keep_the_reason_of_an_override(
    client: TestClient,
) -> None:
    """NEGATIVE CONTROL: a reason stays the line of the row."""
    from soc_ai.webui.rule_decisions import rule_key

    _inv_id, by = _override(client, _MSSQL_SUMMARY, rationale="PCAP shows theft")
    key = rule_key("ET INFO Outbound MSSQL")
    page = client.get(f"/api/v1/rule-decisions/{key}").json()
    assert [t["title"] for t in page["truePositives"]] == [
        f"Verdict set by {by}: PCAP shows theft."
    ]


_GATE_SUMMARY = "The claim of a scan has no cited evidence. No entry matches."
_MODEL_SUMMARY = "The host scans the network. It is a threat."


def _every_headline(client: TestClient, inv_id: str) -> dict[str, str | None]:
    """The headline on the lists, the rule page, the campaign page and the page."""
    from soc_ai.api.webui.routes_rule_decisions import _summaries
    from soc_ai.api.webui.routes_threats import _what_happened
    from soc_ai.store.models import Investigation
    from soc_ai.webui.rule_decisions import rule_key

    async def read() -> tuple[dict[str, str], str]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            inv = await db.get(Investigation, inv_id)
            return await _summaries(db, [inv_id]), _what_happened(inv, {})

    samples, campaign = asyncio.run(read())
    rule_page = client.get(f"/api/v1/rule-decisions/{rule_key('ET INFO Outbound MSSQL')}").json()
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
    return {
        **_row_headlines(client, inv_id),
        "rule_page": next(t["title"] for t in rule_page["truePositives"]),
        "rule_sample": samples[inv_id],
        "campaign": campaign,
        "page": detail["rationale"],
    }


def test_the_reason_of_an_override_leads_after_a_gate_refuted_the_claim(
    client: TestClient,
) -> None:
    """The sentence of the gate argues against the claim. It took the place of the
    reason of the analyst, with no author, on a confirmed true positive."""
    inv_id, by = _override(
        client, _GATE_SUMMARY, model_summary=_MODEL_SUMMARY, rationale="PCAP shows theft"
    )
    assert set(_every_headline(client, inv_id).values()) == {
        f"Verdict set by {by}: PCAP shows theft."
    }


def test_an_override_with_no_reason_names_soc_ai_after_a_gate_refuted_the_claim(
    client: TestClient,
) -> None:
    inv_id, by = _override(client, _GATE_SUMMARY, model_summary=_MODEL_SUMMARY)
    shown = _every_headline(client, inv_id)
    # The page keeps the plain line: its summary stands under it.
    assert shown.pop("page") == f"Verdict set by {by}."
    assert set(shown.values()) == {
        f"Before {by} set the verdict, soc-ai wrote: The claim of a scan has no cited evidence."
    }


@pytest.mark.parametrize(
    ("resolution", "rationale", "line"),
    [
        ({"resolved_via": "chat"}, "The PCAP shows theft.", "The PCAP shows theft."),
        # NEGATIVE CONTROLS: no person set the verdict, or the chat gave no reason.
        (None, "Escalate the host.", "The claim of a scan has no cited evidence"),
        (
            {"provenance": "pipeline_fallback"},
            "Escalate the host.",
            "The claim of a scan has no cited evidence",
        ),
        ({"resolved_via": "chat"}, None, "The claim of a scan has no cited evidence"),
    ],
    ids=["chat", "no-person", "fallback", "chat-no-reason"],
)
def test_only_a_reason_that_a_person_wrote_or_applied_replaces_the_sentence_of_the_gate(
    resolution: dict[str, Any] | None, rationale: str | None, line: str
) -> None:
    """A verdict that an analyst applied in chat lost its reason the same way."""
    from soc_ai.api.webui._timeline import _run_text, list_headline

    report: dict[str, Any] = {"summary": _GATE_SUMMARY, "model_summary": _MODEL_SUMMARY}
    if resolution is not None:
        report["resolution"] = resolution
    # The row ends the sentence, and the page keeps the stored one (AL2-06).
    row = f"{line.removesuffix('.')}."
    assert list_headline(report, rationale=rationale, summary=None, mark=None) == row
    inv: Any = SimpleNamespace(rationale=rationale, summary=None)
    if resolution == {"resolved_via": "chat"}:
        # The page has no line for the text of the model after an analyst verdict, so
        # the summary holds it, with its author (panel 1.6.2, CI-01).
        both = f"{_GATE_SUMMARY}\n\nThe model wrote: {_MODEL_SUMMARY}"
        assert _run_text(report, inv) == (both, line, None)
    else:
        assert _run_text(report, inv) == (_GATE_SUMMARY, line, _MODEL_SUMMARY)


def test_the_escalate_an_override_adds_carries_a_case_title() -> None:
    from soc_ai.api.webui.routes_actions import _override_actions

    (esc,) = _override_actions(
        "true_positive", user="a", rule_name="R1", headline="Verdict set by a."
    )
    assert esc["tool_args"] == {"case_title": "R1", "case_description": "Verdict set by a."}
    (ack,) = _override_actions("false_positive", user="a", rule_name="R1", headline="h")
    assert ack["tool_name"] == "ack_alert"


# ── Investigation W4: the two fields the range saw rejected ────────────────


def test_soc_ai_alert_names_query_the_grid_field() -> None:
    from soc_ai.so_client.oql import GroupBy, Term, parse_oql, validate_oql

    ast = parse_oql("event_action:allowed AND source_ip:192.0.2.1 | groupby host_name")
    validate_oql(ast)
    fields = sorted(t.field for t in ast.filter_.children if isinstance(t, Term))  # type: ignore[union-attr]
    assert fields == ["event.action", "source.ip"]
    assert ast.pipes == (GroupBy(fields=("host.name",)),)


def test_the_ssh_auth_field_soc_ai_reads_is_queryable() -> None:
    from soc_ai.so_client.oql import parse_oql, validate_oql

    validate_oql(parse_oql("system.auth.ssh.event:Failed"))


def test_an_unknown_field_is_still_refused() -> None:
    from soc_ai.errors import OqlValidationError
    from soc_ai.so_client.oql import parse_oql, validate_oql

    with pytest.raises(OqlValidationError):
        validate_oql(parse_oql("event_actions:allowed"))
    with pytest.raises(OqlValidationError):
        validate_oql(parse_oql("system.cpu.total:1"))


# ── Investigation C1: the headline instruction ─────────────────────────────


def test_the_report_prompt_keeps_paths_out_of_the_headline() -> None:
    from soc_ai.agent import prompts

    texts = [v for v in vars(prompts).values() if isinstance(v, str)]
    assert any("Keep field paths, document ids and tool names out of it." in t for t in texts)
    # Negative control: the old wording that asked for a citation inside the
    # rationale text is gone.
    assert not any("must reference at least one citation" in t for t in texts)


# ── O1: the Oracle line, and the failed-run hint ───────────────────────────


def test_the_oracle_line_says_why_no_review_ran(settings_kratos: Settings) -> None:
    from soc_ai.api.webui.routes_investigations import _oracle_line

    inv = SimpleNamespace(status="complete", confidence=0.7)
    off = settings_kratos.model_copy(update={"oracle_enabled": False})
    on = settings_kratos.model_copy(
        update={"oracle_enabled": True, "oracle_escalate_below_confidence": 0.7}
    )
    assert _oracle_line(off, inv, False) == (  # type: ignore[arg-type]
        "The Oracle is off on this deployment. No verdict goes to a review."
    )
    assert _oracle_line(on, inv, False) == (  # type: ignore[arg-type]
        "Oracle review: not needed. Confidence 0.70 is above the review band."
    )
    low = SimpleNamespace(status="complete", confidence=0.55)
    assert _oracle_line(on, low, False) == (  # type: ignore[arg-type]
        "Oracle review: not run. Confidence 0.55 is under 0.70."
    )
    assert _oracle_line(on, low, True).startswith("Oracle review: done.")  # type: ignore[arg-type]
    # Negative control: no line repeats the old internal words.
    for line in (_oracle_line(off, inv, False), _oracle_line(on, inv, False)):  # type: ignore[arg-type]
        assert "local verdict" not in line


def test_the_failed_run_hint_names_no_setting() -> None:
    from soc_ai.api.webui._timeline import _failure_out

    stored = SimpleNamespace(
        kind="error",
        payload={
            "message": "investigation cancelled before reaching a verdict",
            "phase": "run_cancelled",
            "hint": "the per-target cap fired; it is floored above investigation_run_timeout_s",
        },
    )
    out = _failure_out("error", [stored])
    assert out is not None and out.hint is not None
    assert "investigation_run_timeout_s" not in out.hint
    assert out.hint.startswith("This investigation stopped before a verdict.")
    # Negative control: a phase with no analyst sentence keeps its stored hint.
    other = SimpleNamespace(
        kind="error", payload={"message": "boom", "phase": "synth", "hint": "Check the gateway."}
    )
    other_out = _failure_out("error", [other])
    assert other_out is not None and other_out.hint == "Check the gateway."


# ── Hunting C4: a promoted investigation names its finding first ───────────


def test_a_promoted_investigation_names_its_finding(client: TestClient) -> None:
    from soc_ai.store import hunts as hunt_svc
    from soc_ai.store import investigations as inv_svc

    findings = [
        {"title": "Port scan", "detail": "A scan.", "hosts": ["192.0.2.9"], "citations": ["d0"]},
        {
            "title": "HTTP service executes id command as root",
            "detail": "The response holds uid=0.",
            "severity": "high",
            "hosts": ["192.0.2.40", "198.51.100.30"],
            "citations": ["doc-1", "doc-2"],
        },
    ]

    async def go() -> tuple[str, str]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            hunt = await hunt_svc.create(db, objective="Read each document id.", started_by="a")
            await hunt_svc.finalize(db, hunt.id, status="complete", report={"findings": findings})
            promoted = await inv_svc.create(
                db,
                alert_es_id="doc-1",
                started_by="a",
                kind="hunt",
                hunt_id=hunt.id,
                finding_ordinal=1,
            )
            plain = await inv_svc.create(db, alert_es_id="es-plain", started_by="a")
            return str(promoted.id), str(plain.id)

    promoted_id, plain_id = asyncio.run(go())
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        promoted = client.get(f"/api/v1/investigations/{promoted_id}").json()
        plain = client.get(f"/api/v1/investigations/{plain_id}").json()
    pf = promoted["promotedFinding"]
    assert pf["label"] == "F2"
    assert pf["title"] == "HTTP service executes id command as root"
    assert pf["citations"] == ["doc-1", "doc-2"]
    assert pf["hosts"] == ["192.0.2.40", "198.51.100.30"]
    assert pf["detail"] == "The response holds uid=0."
    # The run names no flow, so the shared builder claims no attacker.
    assert pf["attacker"] is None
    # Negative control: an alert investigation has no promoted finding.
    assert plain["promotedFinding"] is None


# ── First hour W4: the drawer's Alert details name the user ────────────────


def test_alert_details_carry_the_user_and_the_host() -> None:
    from soc_ai.api.webui._timeline import _alert_meta

    inv = SimpleNamespace(alert_es_id="es-1", rule_name="R")
    meta = _alert_meta(
        {
            "rule_name": "R",
            "user_name": "svc_backup",
            "host_name": "ws-01",
            "source_ip": "192.0.2.1",
        },
        {},
        inv,  # type: ignore[arg-type]
    )
    assert meta is not None
    assert meta["user"] == "svc_backup" and meta["host"] == "ws-01"
    # Negative control: an alert that names no user says None, never a dash.
    bare = _alert_meta({"rule_name": "R"}, {}, inv)  # type: ignore[arg-type]
    assert bare is not None and bare["user"] is None and bare["host"] is None


# ── First hour W11: a running run names its step and an estimate ──────────


def test_a_running_run_names_its_step_and_the_typical_run_time(client: TestClient) -> None:
    from datetime import timedelta

    from soc_ai.store import investigations as inv_svc

    async def go() -> str:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            for i, minutes in enumerate((2, 3, 4)):
                done = await inv_svc.create(db, alert_es_id=f"es-done-{i}", started_by="t")
                done.status = "complete"
                done.verdict = "false_positive"
                done.finished_at = done.created_at + timedelta(minutes=minutes)
            running = await inv_svc.create(db, alert_es_id="es-run", started_by="t")
            await db.commit()
            await inv_svc.append_events(
                db,
                running.id,
                [
                    {
                        "sequence": 1,
                        "kind": "tool_call",
                        "payload": {"tool_name": "t_search_events", "tool_call_id": "c1"},
                    }
                ],
            )
            return str(running.id)

    run_id = asyncio.run(go())
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        detail = client.get(f"/api/v1/investigations/{run_id}").json()
    assert detail["status"] == "investigating"
    assert detail["currentStep"]
    assert detail["typicalRun"] == {"lowMin": 2, "highMin": 4, "medianMin": 3, "samples": 3}


def test_a_finished_run_carries_no_estimate(client: TestClient) -> None:
    inv_id = asyncio.run(
        _seed(client, alert_es_id="es-fin", actions=[], verdict="false_positive", confidence=0.9)
    )
    with patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=None)):
        detail = client.get(f"/api/v1/investigations/{inv_id}").json()
    assert detail["currentStep"] is None
    assert detail["typicalRun"] is None


def test_a_group_ack_that_wrote_nothing_states_no_cover(client: TestClient) -> None:
    """Every alert of the rule waits on a person, and the alert of the press is
    acknowledged already. The press writes nothing. The result states no
    cover, so the Alerts list keeps the rule."""
    inv_id = _ack_fixture(client)
    calls: list[dict[str, Any]] = []
    with (
        patch(
            "soc_ai.webui.alerts_query.fetch_group_events",
            AsyncMock(return_value=[_ev("e3", "192.0.2.2")]),
        ),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=True)),
        patch("soc_ai.tools.write_exec.get_tool", return_value=_write_tool(calls, {"ok": True})),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert (body["status"], body["count"], body["covered"]) == ("executed", 0, None)
    assert calls == []
    assert _receipts(client, inv_id) == []
