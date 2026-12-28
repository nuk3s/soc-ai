"""The findings of the review of the area catalogs, each pinned by a test.

Each test failed on the catalogs before the fix. A test sends a chat turn
through the probe route of ``tests/chat_action_helpers.py``, and a recorder
in place of ``call_route`` of the card routes keeps each inner call. A
recorder with ``fake`` off replays the real route.

The findings: a window with one bound that the group writes dropped, the
window forms that a route cannot take, the values that a card did not
state, the scope of an action, the group acknowledge of an investigation,
the reasons that a route needs, the targets that a press does not change,
the starts of model work, a blank value, a secret setting, a dropped filter
and the keys of a saved view.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_chat_actions
from soc_ai.api.webui.routes_alert_actions import AckGroupIn
from soc_ai.config import Settings
from soc_ai.store.models import Campaign, Lead
from soc_ai.webui import alerts_query
from soc_ai.webui.chat_actions import catalog_hunts, catalog_investigations
from soc_ai.webui.chat_actions.catalog_alerts import range_of
from soc_ai.webui.chat_actions.catalog_common import WINDOW_FORM, ReadFailed
from soc_ai.webui.chat_actions.registry import REGISTRY, FrozenAction
from soc_ai.webui.inproc import Caller

from tests.chat_action_helpers import (
    ORIGIN,
    action_call,
    app_client,
    audit,
    card,
    confirm,
    rows,
    run,
    seed,
    session_for,
    turn,
)


@dataclass
class Inner:
    """The inner calls of the card routes. ``fake`` answers 200 with no replay."""

    calls: list[tuple[str, str, Any]] = field(default_factory=list)
    answers: list[tuple[int, Any]] = field(default_factory=list)
    fake: bool = True


@pytest.fixture(autouse=True)
def grid_groups() -> Iterator[None]:
    """The alert groups of the grid for the group cards.

    A group card reads the type and the count of its rule from the alert list
    of the window (dogfood 2026-12-15).
    """
    from unittest.mock import AsyncMock, patch

    from soc_ai.webui import alerts_query as aq

    groups = [
        aq.AlertGroup(
            rule_name=name,
            count=3,
            severity="low",
            latest_ts="2026-12-15T06:41:00.000Z",
            latest_id="ev1",
            kind="suricata",
        )
        for name in ("ET SCAN Test", "ET SCAN High Port")
    ]
    with patch(
        "soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=aq.GroupPage(groups, 0))
    ):
        yield


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


@pytest.fixture
def inner(monkeypatch: pytest.MonkeyPatch) -> Inner:
    record = Inner()
    real = routes_chat_actions.call_route

    async def replay(
        app: Any,
        caller: Caller,
        method: str,
        path: str,
        *,
        json: Any = None,
        query: dict[str, Any] | None = None,
        wait_background: bool = False,
    ) -> tuple[int, Any]:
        record.calls.append((method, path, json))
        if record.fake:
            record.answers.append((200, {"ok": True}))
            return 200, {"ok": True}
        out: tuple[int, Any] = await real(
            app, caller, method, path, json=json, query=query, wait_background=wait_background
        )
        record.answers.append(out)
        return out

    monkeypatch.setattr(routes_chat_actions, "call_route", replay)
    return record


def _answer(client: TestClient, question: str, action: str, params: Any, **extra: Any) -> Any:
    found = turn(client, question, [action_call(action, params)], **extra)
    return found["answers"][0]


def _refused(answer: dict[str, Any], reason: str) -> None:
    assert answer["recorded"] is False, answer
    assert answer["reason"] == reason, answer


def _shown(client: TestClient, ref: dict[str, Any]) -> dict[str, Any]:
    res = client.get(f"/api/v1/chat/actions/{ref['id']}")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _titles(client: TestClient, ref: dict[str, Any]) -> str:
    return " | ".join(s["title"] for s in _shown(client, ref)["sample"])


def _press(client: TestClient, ref: dict[str, Any], count: int = 1) -> dict[str, Any]:
    res = confirm(client, ref, count)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _now() -> datetime:
    return datetime.now(UTC)


def _lead(client: TestClient, status: str = "open") -> int:
    async def work(maker: Any) -> int:
        async with maker() as db:
            lead = Lead(
                status=status,
                shadow=False,
                entities_json=[["host", "10.0.0.5"]],
                kinds_json=["alert"],
            )
            db.add(lead)
            await db.commit()
            return int(lead.id)

    found: int = run(client, work)
    return found


def _campaign(client: TestClient, title: str = "actor-a against web-1") -> int:
    [inv] = seed(client, [1])

    async def work(maker: Any) -> int:
        now = datetime.now(UTC).replace(tzinfo=None)
        async with maker() as db:
            row = Campaign(
                seed_run_id=inv,
                title=title,
                bottom_line="x",
                first_event=now - timedelta(hours=3),
                last_event=now - timedelta(hours=1),
                member_count=1,
                detail={},
                built_at=now,
            )
            db.add(row)
            await db.commit()
            return int(row.id)

    found: int = run(client, work)
    return found


def _frozen(action_id: str, params: dict[str, Any], ids: tuple[str, ...]) -> FrozenAction:
    action = REGISTRY[action_id]
    return FrozenAction(
        proposal_id=1,
        params=action.params.model_validate(params),
        ids=ids,
        count=len(ids),
        since=None,
        until=None,
        scope_key=None,
    )


# ── a group write with one bound of a window ──────────────────────────────────


@pytest.mark.parametrize(
    ("action", "verb"),
    [("alerts.acknowledge_group", "Acknowledge"), ("alerts.escalate_group", "Escalate")],
)
@pytest.mark.parametrize(
    ("tail", "start", "end"),
    [
        ("from the last 1 hour", timedelta(hours=1), None),
        ("older than 3 days", None, timedelta(days=3)),
    ],
)
def test_a_group_write_sends_both_bounds_of_a_window_with_one_bound(
    client: TestClient,
    inner: Inner,
    action: str,
    verb: str,
    tail: str,
    start: timedelta | None,
    end: timedelta | None,
) -> None:
    # The route reads the window only with both bounds. One bound gave the
    # default of 24 hours: "older than 3 days" wrote the newest alerts.
    before = _now()
    ref = card(
        client,
        f"{verb} the alerts of rule ET SCAN Test {tail}",
        action_call(action, {"rule": "ET SCAN Test"}),
    )
    _press(client, ref)
    [(_m, _p, body)] = inner.calls
    parsed = AckGroupIn(**body)
    settings = client.app.state.settings  # type: ignore[attr-defined]
    built = alerts_query.build_filter(
        settings,
        time_range=parsed.range,
        severity=parsed.severity,
        oql=parsed.q,
        abs_from=parsed.from_,
        abs_to=parsed.to,
        time_zone=settings.so_timezone,
    )
    [ranged] = [f["range"]["@timestamp"] for f in built["bool"]["filter"] if "range" in f]
    assert set(ranged) == {"gte", "lte"}, ranged
    low, high = _time(body["from_"]), _time(body["to"])
    if start is not None:
        assert abs(low - (before - start)) < timedelta(minutes=2)
        assert abs(high - _now()) < timedelta(minutes=2)
    if end is not None:
        assert abs(high - (before - end)) < timedelta(minutes=2)
        assert high - low == timedelta(days=366)


def test_a_group_write_with_no_window_takes_the_default_of_the_route(
    client: TestClient, inner: Inner
) -> None:
    ref = card(
        client,
        "Acknowledge the open alerts of rule ET SCAN Test",
        action_call("alerts.acknowledge_group", {"rule": "ET SCAN Test"}),
    )
    _press(client, ref)
    [(_m, _p, body)] = inner.calls
    assert body["from_"] is None and body["to"] is None


# ── a filter that the proposal drops ─────────────────────────────────────────


def test_a_group_write_refuses_a_proposal_that_drops_a_named_severity_or_type(
    client: TestClient, inner: Inner
) -> None:
    question = "Acknowledge the low alerts of rule ET SCAN Test from the last 24 hours"
    dropped = _answer(client, question, "alerts.acknowledge_group", {"rule": "ET SCAN Test"})
    _refused(dropped, "filter_dropped")
    ref = card(
        client,
        question,
        action_call("alerts.acknowledge_group", {"rule": "ET SCAN Test", "severity": "low"}),
    )
    assert "severity low" in _titles(client, ref)
    sigma = _answer(
        client,
        "Escalate the sigma alerts of rule ET SCAN Test",
        "alerts.escalate_group",
        {"rule": "ET SCAN Test"},
    )
    _refused(sigma, "filter_dropped")
    # A word of a severity in the rule name is no filter.
    card(
        client,
        "Acknowledge the alerts of rule ET SCAN High Port from the last 24 hours",
        action_call("alerts.acknowledge_group", {"rule": "ET SCAN High Port"}),
    )


# ── the window forms that a route cannot take ─────────────────────────────────


@pytest.mark.parametrize(
    ("action", "question", "params"),
    [
        ("alerts.auto_triage", "Triage the alerts older than 3 days", {}),
        ("alerts.auto_triage", "Triage the alerts between 2026-12-01 and 2026-12-02", {}),
        ("alerts.auto_triage", "Triage the alerts of the last 40 days", {}),
        ("analytic.mark_all_hits_read", "Mark the shadow hits of the last 1 hour as read", {}),
        (
            "analytic.mark_analytic_hits_read",
            "Mark the hits of analytic local-abc from the last 1 hour as read",
            {"analytic_id": "local-abc"},
        ),
        ("backtest.start", "Start a backtest of the alerts older than 60 days", {}),
        (
            "hunt.start",
            "Hunt for DNS tunnel beacons before 2026-12-01",
            {"objective": "DNS tunnel beacons"},
        ),
    ],
)
def test_a_window_that_the_route_cannot_take_gets_no_card(
    client: TestClient, inner: Inner, action: str, question: str, params: dict[str, Any]
) -> None:
    from soc_ai.webui.chat_actions.propose import HINTS

    answer = _answer(client, question, action, params)
    _refused(answer, WINDOW_FORM)
    assert answer["hint"] == HINTS[WINDOW_FORM]
    assert inner.calls == []


def test_an_auto_triage_states_and_sends_the_range_that_it_freezes(
    client: TestClient, inner: Inner
) -> None:
    ref = card(
        client, "Triage the alerts of the last 2 days", action_call("alerts.auto_triage", {})
    )
    assert "the last 3 days" in _titles(client, ref)
    _press(client, ref)
    assert inner.calls[-1][2]["range"] == "3d"
    # A press later does not widen a range of 24 hours.
    t0 = _now()
    assert range_of(t0 - timedelta(hours=24), now=t0 + timedelta(seconds=5)) == "24h"


def test_a_mark_of_the_hits_read_sends_the_end_of_the_window_or_the_proposal(
    client: TestClient, inner: Inner
) -> None:
    before = _now()
    ref = card(
        client,
        "Mark the shadow hits older than 2 days as read",
        action_call("analytic.mark_all_hits_read", {}),
    )
    _press(client, ref)
    sent = _time(inner.calls[-1][2]["before"])
    assert abs(sent - (before - timedelta(days=2))) < timedelta(minutes=2)
    ref = card(
        client, "Mark the unread shadow hits as read", action_call("analytic.mark_all_hits_read")
    )
    proposed = _now()
    _press(client, ref)
    sent = _time(inner.calls[-1][2]["before"])
    assert sent <= proposed.replace(microsecond=0) + timedelta(seconds=1)


def test_a_backtest_and_a_hunt_send_the_days_of_the_window(
    client: TestClient, inner: Inner
) -> None:
    ref = card(client, "Start a backtest of the last 60 days", action_call("backtest.start", {}))
    _press(client, ref)
    assert inner.calls[-1][2]["window_days"] == 60
    ref = card(client, "Start a backtest", action_call("backtest.start", {}))
    _press(client, ref)
    assert inner.calls[-1][2]["window_days"] == 30
    ref = card(
        client,
        "Hunt for DNS tunnel beacons in the last 2 days",
        action_call("hunt.start", {"objective": "DNS tunnel beacons"}),
    )
    assert "the last 2 days" in _titles(client, ref)
    _press(client, ref)
    assert inner.calls[-1][2] == {"objective": "DNS tunnel beacons", "range_days": 2}


# ── the values that a card states ─────────────────────────────────────────────


def test_the_card_of_a_role_change_states_the_role(client: TestClient, inner: Inner) -> None:
    session_for(client, "casey")
    session_for(client, "dana")
    ref = card(
        client,
        "Make casey an analyst and make dana an admin",
        action_call("admin.set_role", {"user": "casey", "role": "admin"}),
    )
    assert _titles(client, ref) == "casey: role admin"


def test_a_verdict_of_the_chat_comes_on_the_verdict_card(client: TestClient, inner: Inner) -> None:
    # The catalog card of a verdict had no warning and no Undo (round 2
    # dogfood, U-2). The verdict card of the investigation chat has both.
    a, b = seed(client, [1, 1])
    answer = turn(
        client,
        f"Mark investigation {a} as a false positive and investigation {b} as a true positive",
        [action_call("investigation.override_verdict", {"inv_id": a, "verdict": "true_positive"})],
    )
    assert answer["answers"][0]["recorded"] is False
    assert answer["answers"][0]["reason"] == "verdict_card"


def test_the_card_of_a_lead_dismissal_and_of_a_campaign_close_states_the_reason(
    client: TestClient, inner: Inner
) -> None:
    lead = _lead(client)
    ref = card(
        client,
        f"Dismiss lead {lead} as a duplicate",
        action_call("lead.dismiss", {"lead_ids": [lead], "reason": "duplicate"}),
    )
    assert "reason duplicate" in _titles(client, ref)
    campaign = _campaign(client)
    ref = card(
        client,
        f"Close campaign {campaign} as an accepted risk",
        action_call("campaign.close", {"campaign_ids": [campaign], "reason": "accepted_risk"}),
    )
    assert "reason accepted risk" in _titles(client, ref)


def test_the_card_of_an_authorized_activity_states_its_values(
    client: TestClient, inner: Inner
) -> None:
    [inv] = seed(client, [1])
    ref = card(
        client,
        f"Authorize the activity of investigation {inv} as pentest-week "
        "with source 10.0.0.5 and rule ET SCAN Test",
        action_call(
            "investigation.authorize_activity",
            {
                "investigation_id": inv,
                "label": "pentest-week",
                "sources": ["10.0.0.5"],
                "rule_names": ["ET SCAN Test"],
            },
        ),
    )
    shown = _titles(client, ref)
    for part in ("label pentest-week", "sources 10.0.0.5", "rules ET SCAN Test", "for 7 days"):
        assert part in shown, shown


def test_the_title_of_an_analytic_status_states_the_status() -> None:
    action = REGISTRY["analytic.set_status"]
    params = action.params.model_validate(
        {"analytic_id": "an-1", "status": "live", "daily_limit": 5}
    )
    title = catalog_hunts._status_title({"title": "DNS beacons"}, params)
    assert title == "DNS beacons: status live, daily hit limit 5"


def test_a_state_of_a_rule_is_its_own_action_and_its_card_states_the_state(
    client: TestClient, inner: Inner
) -> None:
    # The Undo of an assign cleared the owner when the press set only the state.
    _refused(
        _answer(
            client,
            "Take the rule ET SCAN Test in review",
            "alerts.assign",
            {"rule": "ET SCAN Test", "state": "in_review"},
        ),
        "bad_params",
    )
    ref = card(
        client,
        "Set the rule ET SCAN Test in review",
        action_call("alerts.set_state", {"rule": "ET SCAN Test", "state": "in_review"}),
    )
    assert _titles(client, ref) == "ET SCAN Test: state in review"
    assert REGISTRY["alerts.set_state"].undo is None
    _press(client, ref)
    assert inner.calls == [
        ("POST", "/api/v1/alerts/assign", {"rule_name": "ET SCAN Test", "state": "in_review"})
    ]


# ── the scope of an action ────────────────────────────────────────────────────

_LEAD_CHAT = {"scope_kind": "lead", "scope_key": "1", "surface": "lead", "thread_ref": "lead:1"}


@pytest.mark.parametrize(
    ("question", "action", "params"),
    [
        ("Open a case for the campaign", "campaign.open_case", {}),
        ("Acknowledge the alerts", "campaign.acknowledge", {}),
        ("Revoke the token", "admin.revoke_token", {"id": 1}),
        (
            "Set auto_ack_fp_enabled to false",
            "settings.set",
            {"setting": "auto_ack_fp_enabled", "value": "1"},
        ),
    ],
)
def test_an_action_of_another_record_type_does_not_apply_in_a_lead_chat(
    client: TestClient, inner: Inner, question: str, action: str, params: dict[str, Any]
) -> None:
    # The id of the lead chat grounded the id of a campaign, of a token and a
    # value of a setting that the operator did not type.
    _lead(client)
    _campaign(client)
    # Each of these is an action of the general chat, and the refusal names it
    # (dogfood 2026-12-15, F9).
    _refused(_answer(client, question, action, params, **_LEAD_CHAT), "general_only")
    assert inner.calls == []


async def test_a_view_target_takes_the_id_of_the_chat_only_of_its_own_record_type() -> None:
    lead_chat = SimpleNamespace(scope_kind="lead", scope_key="1")
    target = REGISTRY["campaign.open_case"].target
    assert target is not None and target.resolve is not None
    params = REGISTRY["campaign.open_case"].params.model_validate({})
    found = await target.resolve(lead_chat, params, (None, None))
    assert found.count == 0 and found.ids == ()


def test_a_lead_action_takes_the_lead_of_the_chat(client: TestClient, inner: Inner) -> None:
    lead = _lead(client)
    chat = {**_LEAD_CHAT, "scope_key": str(lead), "thread_ref": f"lead:{lead}"}
    ref = card(
        client,
        "Dismiss the lead as a duplicate",
        action_call("lead.dismiss", {"reason": "duplicate"}),
        **chat,
    )
    _press(client, ref)
    assert inner.calls == [("POST", f"/api/v1/hunts/leads/{lead}/dismiss", {"reason": "duplicate"})]


# ── the group acknowledge of an investigation ─────────────────────────────────


def _step_reads(scope: dict[str, Any]) -> Any:
    async def fake(ctx: Any, path: str, *, query: dict[str, Any] | None = None) -> Any:
        if path.endswith("/scope"):
            return 200, scope
        return 200, {
            "title": "ET SCAN Test",
            "actions": [{"id": "a0", "tag": "ack", "title": "Acknowledge"}],
        }

    return fake


async def test_the_group_acknowledge_states_the_count_of_the_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentence = "Acknowledge 312 alerts of this rule from the last 7 days on 4 machines."
    monkeypatch.setattr(
        catalog_investigations,
        "get_json",
        _step_reads({"scope": "group", "count": 312, "sentence": sentence}),
    )
    action = REGISTRY["investigation.acknowledge"]
    assert action.target is not None and action.target.resolve is not None
    ctx = SimpleNamespace(scope_kind="general", scope_key=None)
    params = action.params.model_validate({"inv_id": "01JTESTINV"})
    found = await action.target.resolve(ctx, params, (None, None))
    assert found.ids == ("01JTESTINV#0",)
    assert found.alerts == 312
    assert found.sample[0]["title"] == sentence
    [call] = action.build(_frozen("investigation.acknowledge", {}, ("01JTESTINV#0",)))
    assert call.json == {"scope": "group", "retry": False}
    # A group that the grid did not count gets no card.
    monkeypatch.setattr(
        catalog_investigations, "get_json", _step_reads({"scope": "group", "count": None})
    )
    with pytest.raises(ReadFailed):
        await action.target.resolve(ctx, params, (None, None))


def test_the_acknowledge_of_the_one_alert_needs_the_words_of_the_request(
    client: TestClient, inner: Inner
) -> None:
    [inv] = seed(client, [1])
    _refused(
        _answer(
            client,
            f"Acknowledge the alert of investigation {inv}",
            "investigation.acknowledge_alert",
            {"inv_id": inv},
        ),
        "enum_not_in_request",
    )
    _refused(
        _answer(
            client,
            f"Acknowledge only this alert of investigation {inv}",
            "investigation.acknowledge",
            {"inv_id": inv, "scope": "alert"},
        ),
        "bad_params",
    )
    [call] = REGISTRY["investigation.acknowledge_alert"].build(
        _frozen("investigation.acknowledge_alert", {}, ("01JTESTINV#0",))
    )
    assert call.json == {"scope": "alert", "retry": False}


# ── the reasons that a route needs ────────────────────────────────────────────


def test_a_close_with_no_verdict_sends_the_reason_of_the_request(
    client: TestClient, inner: Inner
) -> None:
    [inv] = seed(client, [1])
    _refused(
        _answer(
            client,
            f"Close investigation {inv} with no verdict",
            "investigation.close_no_verdict",
            {"ids": [inv]},
        ),
        "bad_params",
    )
    inner.fake = False
    ref = card(
        client,
        f"Close investigation {inv} with no verdict because the host is gone",
        action_call("investigation.close_no_verdict", {"ids": [inv], "reason": "the host is gone"}),
    )
    confirm(client, ref, 1)
    assert inner.calls[-1][2] == {"reason": "the host is gone"}
    status, answer = inner.answers[-1]
    assert not (status == 422 and answer["detail"]["reason"] == "reason_required"), answer
    # The Undo of a put back closes again with a fixed reason.
    [back] = REGISTRY["investigation.close_no_verdict"].build(
        _frozen("investigation.reopen_no_verdict", {"ids": [inv]}, (inv,))
    )
    assert back.json == {"reason": catalog_investigations.UNDO_CLOSE_REASON}


@pytest.mark.parametrize(
    ("action", "verb"), [("campaign.exclude", "Exclude"), ("campaign.include", "Include")]
)
def test_an_exclusion_and_an_inclusion_send_the_reason_of_the_request(
    client: TestClient, inner: Inner, action: str, verb: str
) -> None:
    question = f"{verb} investigation 01JTESTRUN in campaign 7 because it is the same actor"
    member = {"campaign_id": 7, "investigation_id": "01JTESTRUN"}
    _refused(_answer(client, question, action, member), "bad_params")
    ref = card(client, question, action_call(action, {**member, "reason": "it is the same actor"}))
    assert "reason it is the same actor" in _titles(client, ref)
    _press(client, ref)
    assert inner.calls[-1][2] == {"runId": "01JTESTRUN", "reason": "it is the same actor"}


@pytest.mark.parametrize(
    ("question", "action", "params"),
    [
        (
            "Revoke the authorization of campaign 7",
            "campaign.revoke_authorization",
            {"campaign_ids": [7]},
        ),
        (
            "Authorize campaign 7 until 2026-12-30",
            "campaign.authorize",
            {"campaign_ids": [7]},
        ),
        ("Mark the hits of gap 3 as benign", "grid.mark_gap_hits_benign", {"gap_id": 3}),
    ],
)
def test_a_parameter_that_the_route_needs_is_required(
    client: TestClient, inner: Inner, question: str, action: str, params: dict[str, Any]
) -> None:
    _refused(_answer(client, question, action, params), "bad_params")


# ── the targets that a press does not change ─────────────────────────────────


def test_a_closed_lead_is_no_target_of_a_dismiss_and_an_open_lead_no_target_of_a_reopen(
    client: TestClient, inner: Inner
) -> None:
    closed = _lead(client, "dismissed")
    _refused(
        _answer(
            client,
            f"Dismiss lead {closed} as a duplicate",
            "lead.dismiss",
            {"lead_ids": [closed], "reason": "duplicate"},
        ),
        "no_targets",
    )
    opened = _lead(client)
    _refused(
        _answer(client, f"Reopen lead {opened}", "lead.reopen", {"lead_ids": [opened]}),
        "no_targets",
    )
    ref = card(
        client,
        f"Dismiss leads {opened} and {closed} as a duplicate",
        action_call("lead.bulk_dismiss", {"lead_ids": [opened, closed], "reason": "duplicate"}),
    )
    assert _shown(client, ref)["count"] == 1
    _press(client, ref)
    assert inner.calls[-1][2] == {"ids": [opened], "expected": 1, "reason": "duplicate"}


def test_a_paused_schedule_is_no_target_of_a_pause(client: TestClient, inner: Inner) -> None:
    made = client.post(
        "/api/v1/hunt-schedules",
        json={"objective": "DNS tunnel beacons", "interval_minutes": 120, "enabled": False},
        headers=ORIGIN,
    )
    assert made.status_code == 200, made.text
    sid = made.json()["id"]
    _refused(
        _answer(client, f"Pause schedule {sid}", "hunt.pause_schedule", {"schedule_id": sid}),
        "schedule_paused",
    )
    ref = card(
        client,
        f"Resume schedule {sid}",
        action_call("hunt.resume_schedule", {"schedule_id": sid}),
    )
    assert "DNS tunnel beacons" in _titles(client, ref)


def test_the_disable_and_the_enable_of_a_user_send_the_wanted_state() -> None:
    user = {"user": "casey"}
    [disable] = REGISTRY["admin.disable_user"].build(_frozen("admin.disable_user", user, ("4",)))
    [enable] = REGISTRY["admin.enable_user"].build(_frozen("admin.enable_user", user, ("4",)))
    assert disable.json == {"disabled": True}
    assert enable.json == {"disabled": False}


# ── the starts of model work ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("question", "action", "params"),
    [
        ("Rehunt hunts h1, h2, h3 and h4", "hunt.rehunt", {"hunt_ids": ["h1", "h2", "h3", "h4"]}),
        (
            "Re-investigate investigations i1, i2, i3 and i4",
            "investigation.reinvestigate",
            {"ids": ["i1", "i2", "i3", "i4"]},
        ),
        ("Hunt leads 11, 12, 13 and 14", "lead.hunt", {"lead_ids": [11, 12, 13, 14]}),
    ],
)
def test_a_card_starts_the_model_for_at_most_three_targets(
    client: TestClient, inner: Inner, question: str, action: str, params: dict[str, Any]
) -> None:
    _refused(_answer(client, question, action, params), "too_many_targets")


# ── a blank value, a secret setting and the keys of a saved view ─────────────


@pytest.mark.parametrize("value", ["", "   "])
def test_a_blank_value_gets_no_card(client: TestClient, inner: Inner, value: str) -> None:
    _refused(
        _answer(
            client,
            "Set notify_verify_ssl to true",
            "settings.set",
            {"setting": "notify_verify_ssl", "value": value},
        ),
        "bad_params",
    )
    _refused(
        _answer(
            client,
            "Set the os of host 192.0.2.5 to linux",
            "host.set_field",
            {"ip": "192.0.2.5", "field": "os", "value": value},
        ),
        "bad_params",
    )
    assert client.app.state.settings.notify_verify_ssl is True  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("setting", "value", "reason"),
    [
        ("litellm_api_key", "sk-live-9f8e7d6c5b4a", "secret_setting"),
        ("so_host", "https://so2.example.com", "secret_setting"),
        ("notify_webhook_url", "https://hooks.example.com/T0/B0/xyzSECRET", "secret_setting"),
        ("no_such_setting", "quartz-17", "unknown_setting"),
    ],
)
def test_a_secret_or_a_connection_setting_gets_no_card_and_no_record_holds_it(
    client: TestClient, inner: Inner, setting: str, value: str, reason: str
) -> None:
    from soc_ai.webui.chat_actions.propose import HINTS

    for question, action, params in (
        (f"Set {setting} to {value}", "settings.set", {"setting": setting, "value": value}),
        (f"Clear {setting}", "settings.clear", {"setting": setting}),
    ):
        answer = _answer(client, question, action, params)
        _refused(answer, reason)
        # The model reads the hint of the reason, not the fallback (review F11).
        assert answer["hint"] == HINTS[reason]
    assert rows(client) == []
    assert value not in str(audit(client).records)


def test_a_saved_view_stores_only_the_filters_of_its_page(client: TestClient, inner: Inner) -> None:
    question = "Save the investigations view with search night as night shift"
    view = {"screen": "investigations", "name": "night shift"}
    _refused(
        _answer(
            client,
            question,
            "me.save_view",
            {**view, "filters": {"text that the operator never typed": "", "q": "night"}},
        ),
        "bad_params",
    )
    _refused(
        _answer(client, question, "me.save_view", {**view, "filters": {"role": "night"}}),
        "bad_params",
    )
    ref = card(client, question, action_call("me.save_view", {**view, "filters": {"q": "night"}}))
    assert _titles(client, ref) == "night shift: page investigations, search night"


def test_a_stale_disable_card_does_not_enable_the_user(client: TestClient, inner: Inner) -> None:
    """The toggle route reads the state that the card wants (review F2 and F15).

    The route inverted the state, so a card "Disable the user" that another
    admin made stale before the press enabled the user again.
    """
    inner.fake = False
    session_for(client, "casey")

    def user() -> dict[str, Any]:
        users = client.get("/api/v1/config/users").json()["users"]
        found: dict[str, Any] = next(u for u in users if u["username"] == "casey")
        return found

    ref = card(
        client, "Disable the user casey", action_call("admin.disable_user", {"user": "casey"})
    )
    res = client.post(f"/api/v1/config/users/{user()['id']}/toggle-disabled", headers=ORIGIN)
    assert res.status_code == 200 and user()["disabled"] is True
    assert confirm(client, ref, 1).json()["state"] == "failed"
    assert user()["disabled"] is True


def test_the_toggle_route_with_no_body_still_inverts_the_state(client: TestClient) -> None:
    """The console sends no body, and the route inverts the state as before."""
    session_for(client, "casey")
    users = client.get("/api/v1/config/users").json()["users"]
    uid = next(u["id"] for u in users if u["username"] == "casey")
    path = f"/api/v1/config/users/{uid}/toggle-disabled"
    assert client.post(path, headers=ORIGIN).json()["disabled"] is True
    assert client.post(path, headers=ORIGIN).json()["disabled"] is False
    refused = client.post(path, json={"disabled": False}, headers=ORIGIN)
    assert refused.status_code == 409
    assert refused.json()["detail"] == {
        "reason": "no_change",
        "hint": "The user is enabled already.",
    }


def test_each_reason_of_the_gate_has_its_own_hint() -> None:
    """Each refusal of the gate and of the request checks tells the model what to do.

    The request checks of the area catalogs answered three reasons with no
    hint, and the model read the fallback (review F11, F17 and F20).
    """
    from typing import get_args

    from soc_ai.webui.chat_actions.grounding import GateReason
    from soc_ai.webui.chat_actions.propose import HINTS

    assert [r for r in get_args(GateReason) if r not in HINTS] == []
    assert {"window_not_supported", "secret_setting", "unknown_setting"} <= set(
        get_args(GateReason)
    )


def _lead_status(client: TestClient, lead_id: int) -> str:
    async def work(maker: Any) -> str:
        async with maker() as db:
            lead = await db.get(Lead, lead_id)
            assert lead is not None
            return str(lead.status)

    found: str = run(client, work)
    return found


def _dismiss_lead(client: TestClient, lead_id: int) -> None:
    res = client.post(
        "/api/v1/hunts/leads/bulk-dismiss",
        json={"ids": [lead_id], "expected": 1, "reason": "duplicate"},
        headers=ORIGIN,
    )
    assert res.status_code == 200 and res.json()["done"], res.text


def test_the_undo_of_a_lead_dismiss_reopens_only_the_leads_that_the_press_changed(
    client: TestClient, inner: Inner
) -> None:
    """A lead that another person closes between the card and the press stays closed.

    The lead bulk route answers 200 with the changed leads in ``done``. The
    landed target named each lead of the call, so the Undo reopened a lead
    that the press skipped (review F7, lane G edit 8).
    """
    inner.fake = False
    first, second = _lead(client), _lead(client)
    ref = card(
        client,
        f"Dismiss leads {first} and {second} as a duplicate",
        action_call("lead.bulk_dismiss", {"lead_ids": [first, second], "reason": "duplicate"}),
    )
    _dismiss_lead(client, second)  # another analyst, after the card
    pressed = _press(client, ref, 2)
    assert pressed["results"][0]["target"] == str(first)
    assert (_lead_status(client, first), _lead_status(client, second)) == (
        "dismissed",
        "dismissed",
    )
    undo = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert (_lead_status(client, first), _lead_status(client, second)) == ("open", "dismissed")


def test_a_lead_dismiss_that_changed_no_lead_has_no_undo(client: TestClient, inner: Inner) -> None:
    """A 200 with an empty ``done`` lands nothing, so the Undo reopens no lead.

    Before the guard the empty target fell back to the leads of the card, and
    the Undo reopened each lead that another person had closed.
    """
    inner.fake = False
    lead = _lead(client)
    ref = card(
        client,
        f"Dismiss lead {lead} as a duplicate",
        action_call("lead.bulk_dismiss", {"lead_ids": [lead], "reason": "duplicate"}),
    )
    _dismiss_lead(client, lead)
    pressed = confirm(client, ref, 1).json()
    assert pressed["state"] == "failed"
    assert pressed["results"][0]["reason"] == "no_change"
    undo = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert undo.status_code == 409
    assert _lead_status(client, lead) == "dismissed"
