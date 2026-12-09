"""The authorization on the campaign page (A6).

``CampaignOut`` states the authorization of the campaign, the true positive
investigations beyond it with the reason, and the excluded investigations. A
member states whether its mark holds and whether an analyst included it. An
arrow of the attack graph is beyond when an investigation beyond the
authorization is on its pair.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from tests.test_campaign_authorize_api import _authorize, _do, client, seed_campaign
from tests.test_campaign_facts import RULE, TARGET, TARGET_2, seed_run

__all__ = ["client"]


def test_a_campaign_with_no_authorization_states_none(client: TestClient) -> None:
    campaign_id, _web_1, _web_2 = seed_campaign(client)
    body = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    assert (body["authorization"], body["beyond"], body["excluded"]) == (None, [], [])
    assert {m["authorized"] for m in body["members"]} == {False}
    assert {m["included"] for m in body["members"]} == {False}
    assert {e["beyond"] for e in body["graph"]["edges"]} == {False}


def test_the_page_states_the_authorization_and_the_activity_beyond_it(
    client: TestClient,
) -> None:
    campaign_id, web_1, web_2 = seed_campaign(client)
    unauthorized = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    body = _authorize(client, campaign_id).json()
    held = body["authorization"]
    assert (held["label"], held["note"], held["by"], held["state"]) == (
        "Red team test",
        "The owner runs the test.",
        "anonymous",
        "active",
    )
    assert sorted(held["machineKeys"]) == ["agent:a1", "ip:t1"]
    assert (held["inside"], held["outside"]) == (3, 1)
    assert held["startsAt"] == body["firstEvent"]
    assert held["at"] and held["expiresAt"]
    assert body["decision"]["type"] == "authorized"

    (beyond,) = body["beyond"]
    assert (beyond["runId"], beyond["why"], beyond["label"]) == (web_2, "target", RULE)
    assert (beyond["sourceKey"], beyond["targetKey"]) == ("agent:a1", "ip:t2")
    assert beyond["eventAt"]
    # The reason names the machine: the target address, its machine and its name.
    assert beyond["machine"] == {
        "place": "target",
        "found": TARGET_2,
        "key": "ip:t2",
        "name": "web-2",
        "address": TARGET_2,
        "carriers": 1,
    }

    flags = {m["runId"]: m["authorized"] for m in body["members"]}
    assert all(flags[r] for r in web_1)
    assert flags[web_2] is False
    # The arrows keep the meaning of the engine. The page draws the pairs
    # beyond the authorization from the list ``beyond``.
    before = {(e["source"], e["target"]): e["beyond"] for e in unauthorized["graph"]["edges"]}
    assert {(e["source"], e["target"]): e["beyond"] for e in body["graph"]["edges"]} == before


def test_the_reason_of_a_name_in_the_report_states_the_machine_of_that_name(
    client: TestClient,
) -> None:
    """The two ends are listed. The text of the report puts the name of
    another machine beside the listed address. The investigation stays
    beyond, and the reason names the word, the machine and its address."""
    campaign_id, web_1, _web_2 = seed_campaign(client)

    async def work(db: Any) -> str:
        return await seed_run(
            db,
            "alert-0010",
            event_hours_ago=1.5,
            created_minutes_ago=5,
            report={"summary": f"actor-a ran web exploitation against web-2 at {TARGET}."},
        )

    named = _do(client, work)
    body = _authorize(client, campaign_id).json()
    by_run = {b["runId"]: b for b in body["beyond"]}
    assert by_run[named]["why"] == "machine"
    assert (by_run[named]["sourceKey"], by_run[named]["targetKey"]) == ("agent:a1", "ip:t1")
    assert by_run[named]["machine"] == {
        "place": "report",
        "found": "web-2",
        "key": "ip:t2",
        "name": "web-2",
        "address": TARGET_2,
        "carriers": 1,
    }
    page = client.get(f"/api/v1/investigations/{named}").json()["campaign"]
    assert (page["beyondAuthorization"], page["beyondWhy"]) == (True, "machine")
    assert page["beyondMachine"] == by_run[named]["machine"]
    # A negative control: an investigation whose report names no other machine is inside.
    assert not set(web_1) & set(by_run)
    inside = client.get(f"/api/v1/investigations/{web_1[0]}").json()["campaign"]
    assert (inside["beyondAuthorization"], inside["beyondMachine"]) == (False, None)


def test_a_revoked_authorization_covers_nothing_and_lists_nothing_beyond(
    client: TestClient,
) -> None:
    campaign_id, _web_1, _web_2 = seed_campaign(client)
    assert _authorize(client, campaign_id).status_code == 200
    res = client.post(
        f"/api/v1/campaigns/{campaign_id}/revoke-authorization", json={"reason": "Ended."}
    )
    body = res.json()
    assert body["authorization"]["state"] == "revoked"
    assert body["beyond"] == []
    assert body["decision"] is None
    assert {m["authorized"] for m in body["members"]} == {False}


def test_the_page_lists_an_excluded_investigation(client: TestClient) -> None:
    campaign_id, web_1, _web_2 = seed_campaign(client)
    res = client.post(
        f"/api/v1/campaigns/{campaign_id}/exclude",
        json={"runId": web_1[2], "reason": "Another test."},
    )
    (excluded,) = res.json()["excluded"]
    assert (excluded["runId"], excluded["label"], excluded["by"], excluded["reason"]) == (
        web_1[2],
        RULE,
        "anonymous",
        "Another test.",
    )
    assert excluded["at"]


def test_a_row_of_the_list_states_the_authorization_and_the_count_beyond_it(
    client: TestClient,
) -> None:
    campaign_id, _web_1, _web_2 = seed_campaign(client)
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    assert (row["authorization"], row["beyond"]) == (None, 0)
    body = _authorize(client, campaign_id).json()
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    assert row["authorization"] == {
        "expiresAt": body["authorization"]["expiresAt"],
        "state": "active",
    }
    assert row["beyond"] == 1
    client.post(f"/api/v1/campaigns/{campaign_id}/revoke-authorization", json={"reason": "Ended."})
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    assert (row["authorization"]["state"], row["beyond"]) == ("revoked", 0)


# ── The action that waits on each investigation beyond (CB4) ───────────────


def _needs_you_action(client: TestClient, run_id: str) -> Any:
    items = client.get("/api/v1/needs-you/items").json()["items"]
    found = [i for i in items if i["type"] == "investigation" and i["id"] == run_id]
    return found[0]["action"] if found else None


def test_each_row_beyond_states_the_action_of_its_needs_you_row(client: TestClient) -> None:
    from soc_ai.store.models import Investigation
    from sqlalchemy import update

    from tests.test_campaign_authorize_api import _ESCALATE

    campaign_id, _web_1, web_2 = seed_campaign(client)
    (beyond,) = _authorize(client, campaign_id).json()["beyond"]
    # A true positive with no action that the console can execute waits for
    # a decision: the Needs you row and the row beyond state one action.
    assert (beyond["runId"], beyond["waits"], beyond["actions"]) == (web_2, True, 0)
    assert beyond["action"] == _needs_you_action(client, web_2)
    assert beyond["action"]["label"] == "Acknowledge or escalate"

    async def recommend(db: Any) -> None:
        report = {"recommended_actions": [_ESCALATE]}
        await db.execute(
            update(Investigation).where(Investigation.id == web_2).values(report=report)
        )
        await db.commit()

    _do(client, recommend)
    (beyond,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["beyond"]
    assert (beyond["waits"], beyond["actions"]) == (True, 1)
    assert beyond["action"] == _needs_you_action(client, web_2)
    assert beyond["action"]["writes"] == "Opens a case in Security Onion."


def test_a_row_beyond_with_a_text_only_action_states_the_step_of_its_page(
    client: TestClient,
) -> None:
    """The page lists the text-only action and offers no acknowledge (walk 2026-11-23, Q2)."""
    from soc_ai.store.models import Investigation
    from sqlalchemy import update

    campaign_id, _web_1, web_2 = seed_campaign(client)
    _authorize(client, campaign_id)

    async def recommend(db: Any) -> None:
        text_only = {"tool_name": "isolate_host", "tool_args": {}, "rationale": "Isolate it."}
        report = {"recommended_actions": [text_only]}
        await db.execute(
            update(Investigation).where(Investigation.id == web_2).values(report=report)
        )
        await db.commit()

    _do(client, recommend)
    (beyond,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["beyond"]
    assert (beyond["waits"], beyond["actions"]) == (True, 0)
    # The campaign row and the Needs you row state one step.
    assert beyond["action"] == _needs_you_action(client, web_2)
    assert beyond["action"]["label"] == "Mark as handled"


def test_a_row_beyond_with_a_text_only_action_leaves_after_the_mark_and_the_authorization_stays(
    client: TestClient,
) -> None:
    """Mark as handled on an investigation beyond the authorization (owner decision 2026-11-23)."""
    from soc_ai.store.models import Investigation
    from sqlalchemy import update

    campaign_id, _web_1, web_2 = seed_campaign(client)
    _authorize(client, campaign_id)

    async def recommend(db: Any) -> None:
        text_only = {"tool_name": "isolate_host", "tool_args": {}, "rationale": "Isolate it."}
        await db.execute(
            update(Investigation)
            .where(Investigation.id == web_2)
            .values(report={"recommended_actions": [text_only]})
        )
        await db.commit()

    _do(client, recommend)
    before = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    res = client.post(f"/api/v1/investigations/{web_2}/handled")
    assert res.status_code == 200, res.text
    after = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    (beyond,) = after["beyond"]
    assert (beyond["runId"], beyond["waits"], beyond["action"]) == (web_2, False, None)
    assert _needs_you_action(client, web_2) is None
    # NEGATIVE CONTROL: the mark changes no authorization and no decision.
    for key in ("authorization", "authorizations", "decision", "status", "excluded"):
        assert after[key] == before[key], key


def test_a_row_beyond_with_an_escalate_that_a_promotion_blocks_leaves_after_the_mark(
    client: TestClient,
) -> None:
    """The row beyond and the Needs you row name Mark as handled (range walk 2026-11-23, F1)."""
    from soc_ai.store.models import Investigation
    from sqlalchemy import update

    from tests.test_campaign_authorize_api import _ESCALATE

    campaign_id, _web_1, web_2 = seed_campaign(client)
    _authorize(client, campaign_id)

    async def promote(db: Any) -> None:
        await db.execute(
            update(Investigation)
            .where(Investigation.id == web_2)
            .values(kind="lead", report={"recommended_actions": [_ESCALATE]})
        )
        await db.commit()

    _do(client, promote)
    (beyond,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["beyond"]
    assert (beyond["runId"], beyond["waits"], beyond["actions"]) == (web_2, True, 0)
    assert beyond["action"] == _needs_you_action(client, web_2)
    assert beyond["action"]["label"] == "Mark as handled"
    res = client.post(f"/api/v1/investigations/{web_2}/handled")
    assert res.status_code == 200, res.text
    (beyond,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["beyond"]
    assert (beyond["waits"], beyond["action"]) == (False, None)
    assert _needs_you_action(client, web_2) is None


def test_a_row_beyond_that_the_analyst_handled_waits_on_nothing(client: TestClient) -> None:
    from soc_ai.api.webui import action_rules
    from soc_ai.store.models import InvestigationEvent

    campaign_id, _web_1, web_2 = seed_campaign(client)
    _authorize(client, campaign_id)

    async def settle(db: Any) -> None:
        db.add(
            InvestigationEvent(
                investigation_id=web_2,
                sequence=99,
                kind=action_rules.SETTLED_EVENT,
                payload={"by": "admin"},
            )
        )
        await db.commit()

    _do(client, settle)
    (beyond,) = client.get(f"/api/v1/campaigns/{campaign_id}").json()["beyond"]
    # The negative control: Needs you holds no row for it, and the row beyond
    # states no action.
    assert _needs_you_action(client, web_2) is None
    assert (beyond["runId"], beyond["waits"], beyond["actions"], beyond["action"]) == (
        web_2,
        False,
        0,
        None,
    )
