"""The press of a chat card: the confirm matrix (plan section 4, item 3).

``POST /api/v1/chat/actions/{id}/confirm`` presses a card. The order is the
session, the owner, the token, ``expected``, the claim, the intent record
``chat_action_confirmed``, ``CHAT_ORIGIN`` and then the replay of each inner
call with the credentials of the press.

The matrix: a bad token, a second press, an expired card, another user, a
bearer token, an analyst on an admin action, a cross-origin cookie, the
demo, a wrong ``expected``, the order of the intent record, an audit
outage, the stamp ``via_chat_proposal`` on each inner record, and an inner
route with background work. Each refusal has a positive control in this
module: the same card pressed right.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import auth as auth_svc
from soc_ai.store.models import ActionProposal, Investigation
from sqlalchemy import select, update

from tests.chat_action_helpers import (
    ORIGIN,
    action_call,
    app_client,
    as_user,
    audit,
    bulk_call,
    card,
    confirm,
    proposal,
    run,
    seed,
    session_for,
    set_role,
)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def _calls(client: TestClient) -> list[str]:
    return [t for t in audit(client).timeline if t.startswith("call:")]


def _touch_card(client: TestClient, n: int = 2) -> tuple[dict[str, Any], list[str]]:
    ids = seed(client, [1] * n)
    ref = card(client, "touch " + " ".join(ids), action_call("probe.touch", {"ids": ids}))
    return ref, ids


def _reason(res: Any) -> str:
    detail = res.json()["detail"]
    return str(detail["reason"])


# ── the press ─────────────────────────────────────────────────────────────────


def test_a_press_replays_each_call_after_the_intent_record(client: TestClient) -> None:
    ref, ids = _touch_card(client)
    res = confirm(client, ref, 2)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["state"] == "done"
    assert body["done"] == 2
    assert [r["status"] for r in body["results"]] == [200, 200]
    timeline = audit(client).timeline
    intent = timeline.index("audit:chat_action_confirmed")
    first = timeline.index(f"call:touch:{ids[0]}")
    assert intent < first
    assert timeline.index("audit:chat_action_result") > timeline.index(f"call:touch:{ids[1]}")
    # The intent record is mutating, names both people and the ids.
    _kind, payload, mutating = next(
        r for r in audit(client).records if r[0] == "chat_action_confirmed"
    )
    assert mutating is True
    assert payload["proposer"] == "admin"
    assert payload["confirmer"] == "admin"
    assert payload["ids"] == ids
    assert proposal(client, ref["id"]).state == "done"


def test_each_inner_audit_record_carries_via_chat_proposal(client: TestClient) -> None:
    ref, _ids = _touch_card(client)
    assert confirm(client, ref, 2).status_code == 200
    inner = audit(client).of("probe_touch")
    assert len(inner) == 2
    assert all(p["via_chat_proposal"] == ref["id"] for p in inner)
    # The proposal record itself came before the press: it names no origin.
    assert "via_chat_proposal" not in audit(client).of("chat_action_proposed")[0]


def test_a_bad_token_is_refused_with_zero_calls(client: TestClient) -> None:
    ref, _ids = _touch_card(client)
    res = confirm(client, {**ref, "token": "not-the-token"}, 2)
    assert res.status_code == 403
    assert _reason(res) == "bad_token"
    assert _calls(client) == []
    assert confirm(client, ref, 2).status_code == 200


def test_a_second_press_is_refused(client: TestClient) -> None:
    ref, _ids = _touch_card(client)
    assert confirm(client, ref, 2).status_code == 200
    calls = len(_calls(client))
    res = confirm(client, ref, 2)
    assert res.status_code == 409
    assert _reason(res) == "already_used"
    assert len(_calls(client)) == calls


def test_an_expired_card_answers_410_and_reads_expired(client: TestClient) -> None:
    ref, _ids = _touch_card(client)

    async def age(maker: Any) -> None:
        async with maker() as db:
            await db.execute(
                update(ActionProposal)
                .where(ActionProposal.id == ref["id"])
                .values(expires_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=1))
            )
            await db.commit()

    run(client, age)
    res = confirm(client, ref, 2)
    assert res.status_code == 410
    assert _reason(res) == "expired"
    assert client.get(f"/api/v1/chat/actions/{ref['id']}").json()["state"] == "expired"
    assert _calls(client) == []


def test_another_user_cannot_press_the_card(client: TestClient) -> None:
    ref, _ids = _touch_card(client)
    as_user(client, session_for(client, "dana"))
    res = confirm(client, ref, 2)
    assert res.status_code == 403
    assert _reason(res) == "not_your_proposal"
    assert _calls(client) == []


def test_a_bearer_token_cannot_press_a_card(client: TestClient) -> None:
    ref, _ids = _touch_card(client)

    async def mint(maker: Any) -> str:
        async with maker() as db:
            return await auth_svc.create_api_token(db, "automation", 1)

    token = run(client, mint)
    client.cookies.clear()
    res = confirm(client, ref, 2, headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 403
    assert _reason(res) == "session_required"
    assert _calls(client) == []


def test_an_analyst_on_an_admin_action_gets_the_inner_403_on_the_card(
    client: TestClient,
) -> None:
    # erin asks as an admin and gets the card; the role changes before the press.
    cookie = session_for(client, "erin", role="admin")
    as_user(client, cookie)
    ref = card(
        client,
        "set retention_days to 30",
        action_call("probe.setting", {"key": "retention_days", "value": "30"}),
    )
    set_role(client, "erin", "analyst")
    res = confirm(client, ref, 1)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["state"] == "failed"
    assert body["results"][0]["status"] == 403
    assert body["results"][0]["reason"] == "admin_required"
    assert "call:setting" not in audit(client).timeline
    view = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert view["state"] == "failed"
    assert view["result"]["results"][0]["status"] == 403
    assert view["resultLine"]


def test_an_admin_presses_the_admin_action(client: TestClient) -> None:
    ref = card(
        client,
        "set retention_days to 30",
        action_call("probe.setting", {"key": "retention_days", "value": "30"}),
    )
    res = confirm(client, ref, 1)
    assert res.status_code == 200, res.text
    assert res.json()["state"] == "done"
    assert "call:setting" in audit(client).timeline


def test_a_cross_origin_cookie_is_refused(client: TestClient) -> None:
    ref, _ids = _touch_card(client)
    res = confirm(client, ref, 2, headers={"Origin": "https://evil.example"})
    assert res.status_code == 403
    assert _reason(res) == "bad_origin"
    assert _calls(client) == []
    assert proposal(client, ref["id"]).state == "open"


def test_the_demo_refuses_the_press(settings_kratos: Settings) -> None:
    demo = settings_kratos.model_copy(
        update={"soc_ai_demo": True, "es_hosts": ["http://127.0.0.1:9200"]}
    )
    with app_client(demo, login=False) as c:
        res = c.post(
            "/api/v1/chat/actions/1/confirm", json={"token": "x", "expected": 1}, headers=ORIGIN
        )
        assert res.status_code == 403
        assert _reason(res) == "demo_mode"


def test_a_wrong_expected_writes_nothing_and_leaves_the_card_open(client: TestClient) -> None:
    ref, _ids = _touch_card(client)
    res = confirm(client, ref, 3)
    assert res.status_code == 409
    assert _reason(res) == "count_changed"
    assert _calls(client) == []
    assert "chat_action_confirmed" not in audit(client).kinds()
    assert proposal(client, ref["id"]).state == "open"
    assert confirm(client, ref, 2).status_code == 200


def test_an_audit_outage_answers_503_and_keeps_the_card_open(client: TestClient) -> None:
    ref, _ids = _touch_card(client)
    audit(client).refuse_mutating = True
    res = confirm(client, ref, 2)
    assert res.status_code == 503
    assert _reason(res) == "audit_stopped"
    assert _calls(client) == []
    assert proposal(client, ref["id"]).state == "open"
    assert client.get(f"/api/v1/chat/actions/{ref['id']}").json()["state"] == "open"
    audit(client).refuse_mutating = False
    assert confirm(client, ref, 2).status_code == 200


def test_a_background_inner_route_answers_before_its_work_ends(client: TestClient) -> None:
    ref = card(client, "slow", action_call("probe.slow", {}))
    started = time.monotonic()
    res = confirm(client, ref, 1)
    answered = time.monotonic()
    assert res.status_code == 200, res.text
    assert res.json()["state"] == "done"
    state = client.app.state  # type: ignore[attr-defined]
    # The work sleeps 0.6 s. The press answered first, and the work ended later.
    assert answered - started < 0.5
    assert getattr(state, "probe_bg_done", None) is None
    deadline = time.monotonic() + 3
    while getattr(state, "probe_bg_done", None) is None and time.monotonic() < deadline:
        time.sleep(0.05)
    assert state.probe_bg_done is not None


def test_the_loop_stops_at_the_first_403_or_5xx(client: TestClient) -> None:
    ref, ids = _touch_card(client, 3)
    client.app.state.probe_status = {ids[1]: 502}  # type: ignore[attr-defined]
    res = confirm(client, ref, 3)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["state"] == "partial"
    assert body["done"] == 1
    assert [r["status"] for r in body["results"]] == [200, 502, None]
    assert body["results"][2]["reason"] == "held_back"
    assert f"call:touch:{ids[2]}" not in audit(client).timeline
    assert [f["id"] for f in body["failed"]] == [ids[1], ids[2]]


def test_a_plan_action_refuses_a_count_that_grew(client: TestClient) -> None:
    state = client.app.state  # type: ignore[attr-defined]
    state.probe_plan_count = 3
    ref = card(client, "tally the last 7 days", action_call("probe.plan", {}))
    state.probe_plan_count = 5
    res = confirm(client, ref, 3)
    assert res.status_code == 409
    assert _reason(res) == "count_changed"
    assert _calls(client) == []
    state.probe_plan_count = 2
    assert confirm(client, ref, 3).status_code == 200


# ── undo and discard ──────────────────────────────────────────────────────────


def test_undo_replays_the_undo_action_over_the_calls_that_landed(client: TestClient) -> None:
    ref, ids = _touch_card(client, 3)
    client.app.state.probe_status = {ids[2]: 409}  # type: ignore[attr-defined]
    assert confirm(client, ref, 3).json()["state"] == "partial"
    view = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert view["canUndo"] is True
    res = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert res.status_code == 200, res.text
    assert res.json()["done"] == 2
    untouched = [t for t in audit(client).timeline if t.startswith("call:untouch:")]
    assert untouched == [f"call:untouch:{ids[0]}", f"call:untouch:{ids[1]}"]
    assert all(p["via_chat_proposal"] == ref["id"] for p in audit(client).of("probe_untouch"))
    confirmed = audit(client).of("chat_action_confirmed")
    assert confirmed[-1]["undo"] is True
    again = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert again.status_code == 409
    assert _reason(again) == "already_undone"
    assert client.get(f"/api/v1/chat/actions/{ref['id']}").json()["canUndo"] is False


def test_undo_of_an_action_with_no_undo_and_by_another_user_is_refused(
    client: TestClient,
) -> None:
    (inv_id,) = seed(client, [1])
    ref = card(client, f"poke {inv_id}", action_call("probe.grid", {"ids": [inv_id]}))
    assert confirm(client, ref, 1).status_code == 200
    res = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert res.status_code == 409
    assert _reason(res) == "no_undo"
    ref2, _ids = _touch_card(client)
    assert confirm(client, ref2, 2).status_code == 200
    as_user(client, session_for(client, "frank"))
    res = client.post(f"/api/v1/chat/actions/{ref2['id']}/undo", headers=ORIGIN)
    assert res.status_code == 403


def test_discard_closes_an_open_card(client: TestClient) -> None:
    ref, _ids = _touch_card(client)
    res = client.post(f"/api/v1/chat/actions/{ref['id']}/discard", headers=ORIGIN)
    assert res.status_code == 200, res.text
    assert res.json()["state"] == "discarded"
    assert confirm(client, ref, 2).status_code == 409
    again = client.post(f"/api/v1/chat/actions/{ref['id']}/discard", headers=ORIGIN)
    assert again.status_code == 409


# ── the card ──────────────────────────────────────────────────────────────────


def test_the_card_holds_server_text_and_no_token(client: TestClient) -> None:
    ref, ids = _touch_card(client)
    body = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert body["label"] == "Touch 2 investigations"
    assert body["note"] == "Touches the records. Writes nothing to Security Onion."
    assert body["mine"] is True
    assert body["proposedFor"] == "admin"
    assert body["state"] == "open"
    assert body["count"] == 2
    assert [s["id"] for s in body["sample"]] == ids
    assert body["sample"][0]["href"] == f"/investigation/{ids[0]}"
    assert body["stakes"] == "store"
    assert body["writesSo"] is False
    assert body["canUndo"] is False
    assert ref["token"] not in res_text(client, ref["id"])
    assert client.get("/api/v1/chat/actions/999999").status_code == 404


def res_text(client: TestClient, proposal_id: int) -> str:
    return client.get(f"/api/v1/chat/actions/{proposal_id}").text


# ── a bulk card ───────────────────────────────────────────────────────────────


def _archived(client: TestClient) -> set[str]:
    async def work(maker: Any) -> set[str]:
        async with maker() as db:
            found = await db.scalars(
                select(Investigation.id).where(Investigation.archived_at.is_not(None))
            )
            return set(found.all())

    found: set[str] = run(client, work)
    return found


def test_a_bulk_card_replays_bulk_execute_and_its_undo(client: TestClient) -> None:
    old = seed(client, [40, 45])
    seed(client, [2])
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )
    view = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert view["label"] == "Archive 2 investigations"
    assert view["verb"] == "archive"
    assert view["count"] == 2
    assert view["window"]["label"].startswith("The window ends at ")
    assert view["consoleHref"].startswith("/investigations?range=custom&from=1970-01-01")
    assert view["reasons"][0]["value"] == "old_no_action"
    res = confirm(client, ref, 2, reason="old_no_action")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["state"] == "done"
    assert body["done"] == 2
    assert isinstance(body["pressId"], int)
    assert _archived(client) == set(old)
    made = audit(client).of("bulk_press_made")
    assert made and all(p["via_chat_proposal"] == ref["id"] for p in made)
    assert all(p["source"] == "chat" for p in made)
    view = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    assert view["state"] == "done"
    assert view["pressId"] == body["pressId"]
    assert view["result"]["press"]["done"] == 2
    assert view["canUndo"] is True
    # A second press: the bulk route refuses the token.
    again = confirm(client, ref, 2)
    assert again.status_code == 409
    undo = client.post(f"/api/v1/chat/actions/{ref['id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert _archived(client) == set()
    assert client.get(f"/api/v1/chat/actions/{ref['id']}").json()["canUndo"] is False


def test_a_bulk_card_with_a_wrong_expected_writes_nothing(client: TestClient) -> None:
    seed(client, [40, 45])
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )
    res = confirm(client, ref, 5)
    assert res.status_code == 409
    assert _reason(res) == "count_changed"
    assert _archived(client) == set()
    audit(client).refuse_mutating = True
    res = confirm(client, ref, 2)
    assert res.status_code == 503
    assert _archived(client) == set()
    audit(client).refuse_mutating = False
    assert confirm(client, ref, 2).status_code == 200
