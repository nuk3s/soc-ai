"""The case that a comment of an investigation goes to (range walk 2026-11-22, w2).

The walk could not add a case comment in any state. The card said "Escalate
the alert first" on an investigation whose Escalate the campaign blocks, and
it stayed off after the analyst opened the case of the campaign.

A comment goes to the one case that covers the investigation, by a stored
link only: the case that the escalate of the investigation opened, else the
case of the campaign that holds the investigation. The negative controls
plant a case on each path that the rule must refuse: the case of another
campaign, a case id of the model, a case id of the request, an investigation
that the campaign does not hold, and a case id that no ``case`` change holds.

The data is synthetic: placeholder addresses, names and rule names. The grid
and Security Onion are fakes.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from soc_ai.api.webui import action_rules
from soc_ai.api.webui.action_rules import ActionFacts
from soc_ai.campaigns import case as campaign_case
from soc_ai.campaigns.service import CampaignLink
from soc_ai.store.models import Campaign

from tests.test_campaign_case import (  # noqa: F401 - ``client`` is the shared fixture
    _case_rows,
    _do,
    _press,
    _so,
    client,
)
from tests.test_campaign_facts import ACTOR_2, OUTSIDE, TARGET, TARGET_2, seed_hosts, seed_run

_ORIGIN = {"Origin": "http://testserver"}
# The receipt keeps the text that the write sent (CI-31).
RECEIPT = "Comment added to case case-77. Text of the comment: The upload used port 8080."
_NO_CAMPAIGN_CASE = (
    "The campaign of this investigation has no Security Onion case. Open the case on the campaign."
)


def _actions(alert_id: str, *, model_case: str = "CASE-EVIL") -> dict[str, Any]:
    """An escalate and a comment. The case id of the comment is the model's."""
    return {
        "recommended_actions": [
            {
                "tool_name": "escalate_to_case",
                "tool_args": {"alert_id": alert_id, "case_title": "t", "case_description": "d"},
                "rationale": "Open a case for the upload.",
            },
            {
                "tool_name": "add_case_comment",
                "tool_args": {"case_id": model_case, "comment": "The upload used port 8080."},
                "rationale": "Record the port on the case.",
            },
        ]
    }


def _seed(client: TestClient, *, model_case: str = "CASE-EVIL") -> dict[str, Any]:  # noqa: F811
    """Two campaigns and three investigations outside them.

    ``a`` is held by campaign ``A`` and ``b`` by campaign ``B``. ``alone``
    is in no campaign. ``differs`` is a needs-more-info verdict on the
    session of campaign ``A``: the campaign does not hold it.
    """

    async def work(db: Any) -> dict[str, Any]:
        await seed_hosts(db)
        return {
            "a": await seed_run(
                db,
                "alert-a001",
                community_id="1:sess-a",
                report=_actions("alert-a001", model_case=model_case),
            ),
            "a_2": await seed_run(db, "alert-a002", event_hours_ago=1),
            "b": await seed_run(
                db,
                "alert-b001",
                src=ACTOR_2,
                dst=TARGET_2,
                report=_actions("alert-b001", model_case=model_case),
            ),
            "b_2": await seed_run(db, "alert-b002", src=ACTOR_2, dst=TARGET_2, event_hours_ago=1),
            "alone": await seed_run(
                db,
                "alert-x001",
                src=OUTSIDE,
                dst=OUTSIDE,
                report=_actions("alert-x001", model_case=model_case),
            ),
            "differs": await seed_run(
                db,
                "alert-d001",
                src=TARGET,
                dst=OUTSIDE,
                verdict="needs_more_info",
                community_id="1:sess-a",
                event_hours_ago=1.9,
                report=_actions("alert-d001", model_case=model_case),
            ),
        }

    runs: dict[str, Any] = _do(client, work)
    feed = client.app.state.elastic
    feed.alerts = {a: {"rule": {"name": "x"}} for a in ("alert-a001", "alert-a002")}
    rows = client.get("/api/v1/campaigns").json()["rows"]
    by_member: dict[str, int] = {}
    for row in rows:
        detail = client.get(f"/api/v1/campaigns/{row['id']}").json()
        for member in detail["members"]:
            by_member[member["runId"]] = int(row["id"])
    runs["A"], runs["B"] = by_member[runs["a"]], by_member[runs["b"]]
    assert runs["A"] != runs["B"]
    return runs


def _comment_card(client: TestClient, run_id: str) -> dict[str, Any]:  # noqa: F811
    res = client.get(f"/api/v1/investigations/{run_id}")
    assert res.status_code == 200, res.text
    card: dict[str, Any] = next(a for a in res.json()["actions"] if a["tag"] == "comment")
    return card


def _execute(client: TestClient, run_id: str, body: dict[str, Any] | None = None) -> Any:  # noqa: F811
    return client.post(
        f"/api/v1/investigations/{run_id}/actions/1/execute", json=body or {}, headers=_ORIGIN
    )


def _scope(client: TestClient, run_id: str) -> dict[str, Any]:  # noqa: F811
    res = client.get(f"/api/v1/investigations/{run_id}/actions/1/scope")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


# ── No case: the card states the one step, and nothing is written ──────────


def test_a_held_investigation_with_no_campaign_case_states_the_step_on_the_campaign(
    client: TestClient,  # noqa: F811
) -> None:
    runs = _seed(client)
    card = _comment_card(client, runs["a"])
    assert card["blockedCode"] == "no_campaign_case"
    assert card["blockedReason"] == _NO_CAMPAIGN_CASE
    assert card["noteHref"] == f"/campaigns/{runs['A']}"
    assert (card["case"], card["caseFrom"]) == (None, None)
    res = _execute(client, runs["a"])
    assert res.status_code == 409, res.text
    detail = res.json()["detail"]
    assert (detail["reason"], detail["hint"]) == ("no_campaign_case", _NO_CAMPAIGN_CASE)
    assert detail["href"] == f"/campaigns/{runs['A']}"
    assert _so(client).comments == []


def test_an_investigation_in_no_campaign_keeps_the_escalate_step(client: TestClient) -> None:  # noqa: F811
    """A negative control: no case and no campaign give no write and the old sentence."""
    runs = _seed(client)
    card = _comment_card(client, runs["alone"])
    assert (card["blockedCode"], card["blockedReason"]) == (
        "no_case_for_comment",
        action_rules.NO_CASE,
    )
    assert (card["case"], card["noteHref"]) == (None, None)
    res = _execute(client, runs["alone"])
    assert (res.status_code, res.json()["detail"]["reason"]) == (400, "no_case_for_comment")
    assert _so(client).comments == []


def test_the_scope_of_a_comment_with_no_case_names_no_case_of_the_investigation(
    client: TestClient,  # noqa: F811
) -> None:
    """No stored receipt shows a case, and the scope states no case (review 2026-11-22, V4).

    The sentence read "the Security Onion case this investigation opened"
    above the block "This investigation opened no Security Onion case."
    ``alone`` is in no campaign, and the campaign of ``a`` has no case yet.
    """
    runs = _seed(client)
    for run in ("alone", "a"):
        scope = _scope(client, runs[run])
        assert scope["cases"] == []
        assert scope["sentence"] == "Add a comment to a Security Onion case.", run
    # A negative control: a case of the campaign is in the sentence by its id.
    assert _press(client, runs["A"]).status_code == 200
    assert _scope(client, runs["a"])["sentence"].startswith(
        "Add a comment to Security Onion case case-77. "
    )


# ── The case of the campaign ───────────────────────────────────────────────


def test_the_comment_goes_to_the_case_of_the_campaign_that_holds_the_investigation(
    client: TestClient,  # noqa: F811
) -> None:
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    card = _comment_card(client, runs["a"])
    assert (card["blockedCode"], card["blockedReason"]) == (None, None)
    assert card["case"] == {"id": "case-77", "url": "https://so.example.com/#/case/case-77"}
    assert card["caseFrom"] == "campaign"
    scope = _scope(client, runs["a"])
    assert scope["scope"] == "case"
    assert scope["cases"] == [card["case"]]
    assert scope["sentence"] == (
        "Add a comment to Security Onion case case-77. "
        "The case belongs to the campaign actor-a against web-1."
    )
    res = _execute(client, runs["a"], {"caseId": "case-77"})
    assert res.status_code == 200, res.text
    body = res.json()
    assert (body["status"], body["detail"]) == ("executed", RECEIPT)
    # The model wrote CASE-EVIL. The server bound the case of the campaign.
    assert _so(client).comments == [
        {"caseId": "case-77", "description": "The upload used port 8080."}
    ]
    done = _comment_card(client, runs["a"])
    assert (done["applied"], done["appliedDetail"]) == (True, RECEIPT)
    assert done["case"] == card["case"]
    # A second press writes no second comment.
    again = _execute(client, runs["a"], {"caseId": "case-77"})
    assert again.json()["detail"] == "Already executed. soc-ai did not repeat it."
    assert len(_so(client).comments) == 1


def test_the_case_stays_the_case_of_the_campaign_after_the_decision_is_reopened(
    client: TestClient,  # noqa: F811
) -> None:
    """The case stays in Security Onion after a reopen, and the row keeps its id."""
    runs = _seed(client)
    _press(client, runs["A"])
    assert client.post(f"/api/v1/campaigns/{runs['A']}/reopen", json={}).status_code == 200
    card = _comment_card(client, runs["a"])
    assert (card["blockedReason"], card["case"]["id"]) == (None, "case-77")


def test_an_investigation_of_another_campaign_cannot_write_to_the_case(
    client: TestClient,  # noqa: F811
) -> None:
    """A negative control on each path: the model names the case, and the request names it."""
    runs = _seed(client, model_case="case-77")
    _press(client, runs["A"])
    card = _comment_card(client, runs["b"])
    assert (card["blockedCode"], card["case"]) == ("no_campaign_case", None)
    assert card["noteHref"] == f"/campaigns/{runs['B']}"
    for body in ({}, {"caseId": "case-77"}):
        res = _execute(client, runs["b"], body)
        assert (res.status_code, res.json()["detail"]["reason"]) == (409, "no_campaign_case")
    # An investigation in no campaign, and one whose verdict differs on the
    # session of the campaign, are held by no campaign.
    for run in ("alone", "differs"):
        assert _comment_card(client, runs[run])["case"] is None
        res = _execute(client, runs[run], {"caseId": "case-77"})
        assert (res.status_code, res.json()["detail"]["reason"]) == (400, "no_case_for_comment")
    assert _so(client).comments == []


def test_an_excluded_investigation_cannot_write_to_the_case(client: TestClient) -> None:  # noqa: F811
    """A negative control: the card named the case, then the campaign lost the investigation."""
    runs = _seed(client)
    _press(client, runs["A"])
    assert _comment_card(client, runs["a"])["case"]["id"] == "case-77"
    assert client.post(f"/api/v1/campaigns/{runs['A']}/reopen", json={}).status_code == 200
    excluded = client.post(
        f"/api/v1/campaigns/{runs['A']}/exclude",
        json={"runId": runs["a"], "reason": "Another activity."},
    )
    assert excluded.status_code == 200, excluded.text
    res = _execute(client, runs["a"], {"caseId": "case-77"})
    assert res.json()["detail"]["reason"] == "no_case_for_comment"
    assert _so(client).comments == []


def test_the_press_refuses_a_case_that_the_card_did_not_name(client: TestClient) -> None:  # noqa: F811
    """The card named one case. A press for another case writes nothing."""
    runs = _seed(client)
    _press(client, runs["A"])
    res = _execute(client, runs["a"], {"caseId": "case-other"})
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["reason"] == "case_changed"
    assert _so(client).comments == []
    assert _comment_card(client, runs["a"])["applied"] is False


def test_a_case_id_that_no_case_change_holds_is_no_case_of_the_campaign(
    client: TestClient,  # noqa: F811
) -> None:
    """A negative control: the row names a case, and soc-ai has no record that it opened one."""
    runs = _seed(client)

    async def foreign(db: Any) -> None:
        row = await db.get(Campaign, runs["A"])
        row.case_id = "case-foreign"
        row.decision = "case"
        await db.commit()

    _do(client, foreign)
    card = _comment_card(client, runs["a"])
    assert (card["blockedCode"], card["case"]) == ("no_campaign_case", None)
    assert _execute(client, runs["a"], {"caseId": "case-foreign"}).status_code == 409
    assert _so(client).comments == []


# ── The case of the escalate comes first ───────────────────────────────────


def test_the_case_of_the_escalate_of_the_investigation_comes_first(client: TestClient) -> None:  # noqa: F811
    """An investigation that opened a case keeps it when a campaign with a case holds it."""
    runs = _seed(client)
    _press(client, runs["A"])

    async def own(db: Any) -> None:
        from soc_ai.store import investigations as inv_svc

        await inv_svc.append_events(
            db,
            runs["a"],
            [
                {
                    "sequence": 50,
                    "kind": "action_executed",
                    "payload": {
                        "index": 0,
                        "tool_name": "escalate_to_case",
                        "success": True,
                        "by": "analyst-1",
                        "case_id": "case-own",
                        "detail": "soc-ai created case case-own.",
                    },
                }
            ],
        )

    _do(client, own)
    card = _comment_card(client, runs["a"])
    assert (card["case"]["id"], card["caseFrom"]) == ("case-own", "escalate")
    assert _scope(client, runs["a"])["sentence"] == (
        "Add a comment to Security Onion case case-own. "
        "soc-ai recorded this case when a person escalated this investigation."
    )
    assert _execute(client, runs["a"], {"caseId": "case-own"}).json()["status"] == "executed"
    assert [c["caseId"] for c in _so(client).comments] == ["case-own"]


# ── The existing comment path stays as it is ───────────────────────────────


def test_a_failed_intent_record_writes_no_comment(client: TestClient) -> None:  # noqa: F811
    """A negative control: the audit record of the intent comes first and fails closed."""
    runs = _seed(client)
    _press(client, runs["A"])
    client.app.state.audit.down = {"tool_call"}
    res = _execute(client, runs["a"], {"caseId": "case-77"})
    assert res.status_code == 200, res.text
    assert res.json()["status"] == "error"
    assert _so(client).comments == []
    assert _comment_card(client, runs["a"])["applied"] is False


def test_the_comment_of_an_analyst_counts_as_no_comment_of_soc_ai(client: TestClient) -> None:  # noqa: F811
    """A negative control: one comment of soc-ai for one change, and no other record."""
    runs = _seed(client)
    _press(client, runs["A"])
    assert _execute(client, runs["a"], {"caseId": "case-77"}).json()["status"] == "executed"
    assert [t for t, _d in _case_rows(client, runs["A"]) if t == "case_comment"] == []
    assert client.get(f"/api/v1/campaigns/{runs['A']}").json()["case"]["comments"] == 0

    async def new_machine(db: Any) -> None:
        await seed_run(db, "alert-a101", dst=TARGET_2, event_hours_ago=0.5, created_minutes_ago=5)

    _do(client, new_machine)
    assert client.get("/api/v1/campaigns").status_code == 200
    # The one comment of soc-ai for the new machine, after the comment of the analyst.
    assert len(_so(client).comments) == 2
    assert client.get(f"/api/v1/campaigns/{runs['A']}").json()["case"]["comments"] == 1


# ── The rule itself ────────────────────────────────────────────────────────


def _link(**over: Any) -> CampaignLink:
    fields: dict[str, Any] = {
        "id": 2,
        "title": "actor-a against web-1",
        "status": "open",
        "stage": None,
        "differs": False,
    }
    return CampaignLink(**{**fields, **over})


def test_only_a_campaign_that_holds_the_investigation_gives_its_case() -> None:
    facts = ActionFacts(alert_id="alert-a001", run_verdict="true_positive")
    held = action_rules.with_campaign(facts, _link(), case_id="case-77")
    assert action_rules.comment_case(held) == "case-77"
    assert action_rules.comment_case_source(held) == "campaign"
    assert action_rules.action_block(held, "add_case_comment") is None
    # Negative controls: a verdict that differs, an investigation beyond the
    # authorization and no campaign hold nothing, whatever case the caller read.
    for link in (_link(differs=True), _link(beyond=True), None):
        loose = action_rules.with_campaign(facts, link, case_id="case-77")
        assert action_rules.comment_case(loose) is None
        block = action_rules.action_block(loose, "add_case_comment")
        assert block is not None and block.code == "no_case_for_comment"
    # The case of the escalate of the investigation comes first.
    own = action_rules.with_campaign(
        ActionFacts(alert_id="alert-a001", case_id="case-own"), _link(), case_id="case-77"
    )
    assert action_rules.comment_case(own) == "case-own"
    assert action_rules.comment_case_source(own) == "escalate"


def test_a_decided_campaign_with_no_case_states_the_decision() -> None:
    facts = ActionFacts(alert_id="alert-a001", run_verdict="true_positive")
    closed = action_rules.with_campaign(
        facts, _link(decision="closed", decided_at="2026-11-15T14:02:00Z")
    )
    block = action_rules.action_block(closed, "add_case_comment")
    assert block is not None
    assert (block.code, block.reason) == (
        "no_campaign_case",
        "The campaign of this investigation has no Security Onion case. "
        "The analyst closed the campaign on 2026-11-15 14:02 UTC. No action waits.",
    )
    # A negative control: a case does not lift the rule of the analyst verdict.
    against = action_rules.with_campaign(
        ActionFacts(
            alert_id="alert-a001",
            run_verdict="true_positive",
            analyst_verdict="false_positive",
            analyst_by="analyst-1",
        ),
        _link(),
        case_id="case-77",
    )
    block = action_rules.action_block(against, "add_case_comment")
    assert block is not None and block.code == "analyst_verdict"


def test_the_case_of_a_campaign_that_is_not_active_is_no_case(client: TestClient) -> None:  # noqa: F811
    runs = _seed(client)
    _press(client, runs["A"])

    async def read(db: Any) -> tuple[Any, Any, Any]:
        found = await campaign_case.case_of(db, runs["A"])
        other = await campaign_case.case_of(db, runs["B"])
        row = await db.get(Campaign, runs["A"])
        row.status = "merged"
        await db.commit()
        return found, other, await campaign_case.case_of(db, runs["A"])

    found, other, merged = _do(client, read)
    assert found is not None and found.case_id == "case-77"
    assert (other, merged) == (None, None)
