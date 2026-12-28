"""The write path of a case comment: which case a comment can reach (review 2026-11-22).

A comment reaches a case only when a stored link shows that the case covers
the investigation at the moment of the press. Each test here holds one guard
of that rule, and each negative control plants a case on the path that the
guard must still let through or must still refuse.

The data is synthetic: placeholder addresses, names and rule names. The grid
and Security Onion are fakes.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import action_rules, routes_actions
from soc_ai.api.webui._timeline import COMMENT_CASE_UNKNOWN
from soc_ai.api.webui.action_rules import ActionFacts
from soc_ai.campaigns import service as campaign_svc
from soc_ai.campaigns import threat_parts
from soc_ai.store.auth import utcnow
from soc_ai.store.models import CampaignMember, CampaignRunOverride, Investigation
from sqlalchemy import select

from tests.test_campaign_case import (  # noqa: F401 - ``client`` is the shared fixture
    _do,
    _press,
    _so,
    client,
)
from tests.test_comment_case import _ORIGIN, RECEIPT, _comment_card, _link, _seed

_SECOND = "The upload came from one address."


def _add_comment(client: TestClient, run_id: str, *, comment: str = _SECOND) -> int:  # noqa: F811
    """Add one comment action to the report of an investigation. Its index."""

    async def work(db: Any) -> int:
        row = await db.get(Investigation, run_id)
        report = dict(row.report or {})
        actions = list(report.get("recommended_actions") or [])
        actions.append(
            {
                "tool_name": "add_case_comment",
                "tool_args": {"case_id": "CASE-EVIL", "comment": comment},
                "rationale": "Record a second fact on the case.",
            }
        )
        report["recommended_actions"] = actions
        row.report = report
        await db.commit()
        return len(actions) - 1

    index: int = _do(client, work)
    return index


def _execute_at(
    client: TestClient,  # noqa: F811
    address: str,
    index: int,
    body: dict[str, Any] | None = None,
) -> Any:
    return client.post(
        f"/api/v1/investigations/{address}/actions/{index}/execute",
        json=body or {},
        headers=_ORIGIN,
    )


def _exclude(client: TestClient, campaign_id: int, run_id: str) -> Any:  # noqa: F811
    return client.post(
        f"/api/v1/campaigns/{campaign_id}/exclude",
        json={"runId": run_id, "reason": "Another activity."},
    )


# ── C2: the receipt of a done comment is no case of the investigation ──────


def _receipt(tool_name: str, case_id: str | None, *, success: bool = True) -> Any:
    payload: dict[str, Any] = {"tool_name": tool_name, "success": success}
    if case_id is not None:
        payload["case_id"] = case_id
    return SimpleNamespace(kind="action_executed", payload=payload)


def test_only_the_receipt_of_a_done_escalate_names_the_case_of_the_investigation() -> None:
    """The receipt of a done comment carries a case id, and it binds no later comment."""
    comment = _receipt("add_case_comment", "case-77")
    assert routes_actions._observed_case_id([comment]) is None
    # Negative controls: the escalate keeps its case beside a comment receipt,
    # and a failed escalate names none.
    own = _receipt("escalate_to_case", "case-own")
    assert routes_actions._observed_case_id([own, comment]) == "case-own"
    failed = _receipt("escalate_to_case", "case-empty", success=False)
    assert routes_actions._observed_case_id([failed, comment]) is None


def test_a_done_comment_gives_no_case_to_a_later_comment_of_an_excluded_investigation(
    client: TestClient,  # noqa: F811
) -> None:
    """The first comment went to the case of the campaign. The campaign then lost the
    investigation, and the receipt of that comment is no link to the case."""
    runs = _seed(client)
    second = _add_comment(client, runs["a"])
    assert _press(client, runs["A"]).status_code == 200
    first = _execute_at(client, runs["a"], 1, {"caseId": "case-77"})
    assert first.json()["status"] == "executed", first.text
    # The receipt of the done comment names the case: the card links it.
    done = _comment_card(client, runs["a"])
    assert (done["applied"], done["case"]["id"]) == (True, "case-77")
    assert client.post(f"/api/v1/campaigns/{runs['A']}/reopen", json={}).status_code == 200
    assert _exclude(client, runs["A"], runs["a"]).status_code == 200
    # A press with no case, and a press of a card that still names the case.
    for body in ({}, {"caseId": "case-77"}):
        res = _execute_at(client, runs["a"], second, body)
        assert res.status_code == 400, res.text
        assert res.json()["detail"]["reason"] == "no_case_for_comment"
    assert _so(client).comments == [
        {"caseId": "case-77", "description": "The upload used port 8080."}
    ]


def test_a_second_comment_goes_to_the_case_while_the_campaign_holds_the_investigation(
    client: TestClient,  # noqa: F811
) -> None:
    """A negative control: the campaign is the link of each comment, the first and the second."""
    runs = _seed(client)
    second = _add_comment(client, runs["a"])
    assert _press(client, runs["A"]).status_code == 200
    assert _execute_at(client, runs["a"], 1, {"caseId": "case-77"}).json()["status"] == "executed"
    res = _execute_at(client, runs["a"], second, {"caseId": "case-77"})
    assert res.status_code == 200, res.text
    assert res.json()["detail"] == f"Comment added to case case-77. Text of the comment: {_SECOND}"
    assert _so(client).comments == [
        {"caseId": "case-77", "description": "The upload used port 8080."},
        {"caseId": "case-77", "description": _SECOND},
    ]


# ── C4: an open comment on the campaign case and the part "handled" ────────


def _parts(client: TestClient, runs: dict[str, Any], *names: str) -> dict[str, str]:  # noqa: F811
    """The part of each named investigation in the split of the true positives."""

    async def work(db: Any) -> dict[str, str]:
        found = await threat_parts.split(db, [runs[n] for n in names], state=client.app.state)
        return {n: found.parts[runs[n]] for n in names}

    out: dict[str, str] = _do(client, work)
    return out


def _part_counts(client: TestClient) -> dict[str, int]:  # noqa: F811
    res = client.get(
        "/api/v1/investigations", params={"verdict": "true_positive", "tp_parts": "true"}
    )
    assert res.status_code == 200, res.text
    parts = res.json()["truePositiveParts"]
    return {k: int(parts[k]) for k in ("total", "waiting", "decided", "handled")}


def test_an_open_comment_on_the_case_of_the_campaign_keeps_the_investigation_out_of_handled(
    client: TestClient,  # noqa: F811
) -> None:
    """The action records read the case of the campaign, as the card and the route do.

    Investigation ``a`` holds a blocked escalate and a comment. The case of
    the campaign makes the comment a write that the console can execute, so
    the investigation is not handled while the comment is open. Investigation
    ``a_2`` holds no action: the ledger row of its alert decides it.
    """
    runs = _seed(client)
    # No case: nothing of the campaign can execute, and no alert is on a case.
    assert _parts(client, runs, "a", "a_2") == {"a": "waits", "a_2": "waits"}
    assert _press(client, runs["A"]).status_code == 200
    # The decision of the campaign is in force and covers both.
    assert _parts(client, runs, "a", "a_2") == {"a": "decided", "a_2": "decided"}
    assert client.post(f"/api/v1/campaigns/{runs['A']}/reopen", json={}).status_code == 200
    # The case stays after the reopen, and both alerts are on it in the ledger.
    # The open comment of ``a`` can execute, so ``a`` waits.
    assert _parts(client, runs, "a", "a_2") == {"a": "waits", "a_2": "handled"}
    assert _part_counts(client) == {"total": 5, "waiting": 4, "decided": 0, "handled": 1}
    res = _execute_at(client, runs["a"], 1, {"caseId": "case-77"})
    assert res.json()["status"] == "executed", res.text
    # The analyst added the comment: each action that can execute is done.
    assert _parts(client, runs, "a", "a_2") == {"a": "handled", "a_2": "handled"}
    assert _part_counts(client) == {"total": 5, "waiting": 3, "decided": 0, "handled": 2}


def test_the_case_of_a_campaign_moves_no_part_of_another_campaign(client: TestClient) -> None:  # noqa: F811
    """A negative control: the comment of ``b`` reads its own campaign, which has no case."""
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    assert client.post(f"/api/v1/campaigns/{runs['A']}/reopen", json={}).status_code == 200
    # ``b`` holds the same two actions as ``a``. Its campaign has no case, so
    # its comment cannot execute, and no alert of it is on a case.
    assert _parts(client, runs, "b", "b_2", "alone") == {
        "b": "waits",
        "b_2": "waits",
        "alone": "waits",
    }
    # The dismissal of the one action that can execute decides ``a``.
    dismissed = client.post(
        f"/api/v1/investigations/{runs['a']}/actions/1/dismiss", headers=_ORIGIN
    )
    assert dismissed.status_code == 200, dismissed.text
    assert _parts(client, runs, "a", "b") == {"a": "handled", "b": "waits"}


# ── C5: the stored exclusion decides, with or with no rebuild ──────────────


def _fail_the_rebuild(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each rebuild of the campaigns fails from now on, as on a locked store."""

    async def refuse(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("database is locked")

    monkeypatch.setattr(campaign_svc, "rebuild", refuse)


def _stored(client: TestClient, run_id: str) -> tuple[list[int], list[str]]:  # noqa: F811
    """The campaigns of the member rows and the override types of one investigation."""

    async def work(db: Any) -> tuple[list[int], list[str]]:
        members = await db.scalars(
            select(CampaignMember.campaign_id).where(CampaignMember.run_id == run_id)
        )
        overrides = await db.scalars(
            select(CampaignRunOverride.type).where(CampaignRunOverride.run_id == run_id)
        )
        return [int(c) for c in members.all()], [str(t) for t in overrides.all()]

    out: tuple[list[int], list[str]] = _do(client, work)
    return out


def _scope_at(client: TestClient, run_id: str, index: int) -> dict[str, Any]:  # noqa: F811
    res = client.get(f"/api/v1/investigations/{run_id}/actions/{index}/scope")
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def test_an_excluded_investigation_cannot_write_to_the_case_while_the_rebuild_fails(
    client: TestClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The exclusion is stored, and the member row still stands: the rebuild failed.

    The card and the route read the stored exclusion. They give the answer
    that the investigation gets after a rebuild: no case, and no write.
    The case of the campaign attached the alert, so the reason names that case and
    asks for no escalate (panel 1.6.2, M8).
    """
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    assert _comment_card(client, runs["a"])["case"]["id"] == "case-77"
    _fail_the_rebuild(monkeypatch)
    excluded = _exclude(client, runs["A"], runs["a"])
    assert excluded.status_code == 200, excluded.text
    assert excluded.json()["stale"] is True
    assert _stored(client, runs["a"]) == ([runs["A"]], ["excluded"])
    card = _comment_card(client, runs["a"])
    assert (card["case"], card["caseFrom"]) == (None, None)
    assert (card["blockedCode"], card["blockedReason"]) == (
        "no_case_for_comment",
        action_rules.alert_on_case_sentence("case-77"),
    )
    scope = _scope_at(client, runs["a"], 1)
    assert (scope["cases"], scope["casesComplete"]) == ([], False)
    # A press of the card that named the case, and a press with no case.
    for body in ({"caseId": "case-77"}, {}):
        res = _execute_at(client, runs["a"], 1, body)
        assert res.status_code == 400, res.text
        assert res.json()["detail"]["reason"] == "no_case_for_comment"
    assert _so(client).comments == []


def test_an_exclusion_takes_the_case_from_no_other_investigation_of_the_campaign(
    client: TestClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A negative control: the exclusion is of one investigation. The campaign keeps its case."""
    runs = _seed(client)
    index = _add_comment(client, runs["a_2"])
    assert _press(client, runs["A"]).status_code == 200
    _fail_the_rebuild(monkeypatch)
    assert _exclude(client, runs["A"], runs["a"]).status_code == 200
    card = _comment_card(client, runs["a_2"])
    assert (card["case"]["id"], card["caseFrom"]) == ("case-77", "campaign")
    res = _execute_at(client, runs["a_2"], index, {"caseId": "case-77"})
    assert res.status_code == 200, res.text
    assert _so(client).comments == [{"caseId": "case-77", "description": _SECOND}]


def test_the_undo_of_an_exclusion_gives_the_case_back(
    client: TestClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A negative control: the stored rows decide. With no exclusion the member row is the link."""
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    _fail_the_rebuild(monkeypatch)
    assert _exclude(client, runs["A"], runs["a"]).status_code == 200
    assert _execute_at(client, runs["a"], 1, {"caseId": "case-77"}).status_code == 400
    undone = client.post(f"/api/v1/campaigns/{runs['A']}/overrides/{runs['a']}/undo")
    assert undone.status_code == 200, undone.text
    assert _stored(client, runs["a"]) == ([runs["A"]], [])
    assert _comment_card(client, runs["a"])["case"]["id"] == "case-77"
    res = _execute_at(client, runs["a"], 1, {"caseId": "case-77"})
    assert res.status_code == 200, res.text
    assert [c["caseId"] for c in _so(client).comments] == ["case-77"]


def test_only_an_exclusion_among_the_overrides_is_an_exclusion(client: TestClient) -> None:  # noqa: F811
    """A negative control on the read: an inclusion is an override, and it excludes nothing."""
    runs = _seed(client)

    async def read(db: Any) -> frozenset[str]:
        for run, type_, anchor in (("a", "excluded", None), ("a_2", "included", runs["a"])):
            db.add(
                CampaignRunOverride(
                    run_id=runs[run],
                    type=type_,
                    campaign_id=runs["A"],
                    anchor_run_id=anchor,
                    by="analyst-1",
                    reason="A planted row.",
                    created_at=utcnow(),
                )
            )
        await db.flush()
        found = await campaign_svc.excluded_runs(db, [runs["a"], runs["a_2"], runs["b"], ""])
        await db.rollback()
        return found

    assert _do(client, read) == frozenset({runs["a"]})


def test_the_rule_gives_an_excluded_investigation_the_answer_of_no_campaign() -> None:
    facts = ActionFacts(alert_id="alert-a001", run_verdict="true_positive")
    held = action_rules.with_campaign(facts, _link(), case_id="case-77")
    assert action_rules.comment_case(held) == "case-77"
    excluded = action_rules.with_campaign(facts, _link(), case_id="case-77", excluded=True)
    assert action_rules.comment_case(excluded) is None
    assert action_rules.comment_case_source(excluded) is None
    block = action_rules.action_block(excluded, "add_case_comment")
    assert block is not None
    assert (block.code, block.reason) == ("no_case_for_comment", action_rules.NO_CASE)
    # A decision in force on the campaign changes no word of that answer.
    decided = action_rules.with_campaign(
        facts,
        _link(decision="case", decided_at="2026-11-15T14:02:00Z"),
        case_id="case-77",
        excluded=True,
    )
    assert action_rules.action_block(decided, "add_case_comment") == block
    # Negative controls: the exclusion moves no other rule of the member row.
    # The Escalate keeps the block of the campaign, and the note stays.
    escalate = action_rules.action_block(excluded, "escalate_to_case")
    assert escalate is not None and escalate.code == "campaign"
    assert action_rules.action_block(held, "escalate_to_case") == escalate
    assert action_rules.action_note(excluded) == action_rules.action_note(held)
    assert action_rules.action_waits(excluded, "ack_alert") is False
    # The case that the escalate of the investigation opened stays its case.
    own = action_rules.with_campaign(
        ActionFacts(alert_id="alert-a001", case_id="case-own"),
        _link(),
        case_id="case-77",
        excluded=True,
    )
    assert action_rules.comment_case(own) == "case-own"


# ── C10: the card and the route close a comment by one rule ────────────────


def _plant_escalate_receipt(
    client: TestClient,  # noqa: F811
    run_id: str,
    *,
    success: bool = True,
    case_id: str | None = None,
) -> None:
    """The receipt of the escalate of one investigation, as the execute route stores it."""
    payload: dict[str, Any] = {
        "index": 0,
        "tool_name": "escalate_to_case",
        "success": success,
        "by": "analyst-1",
        "note": "already_escalated",
    }
    if case_id is not None:
        payload["case_id"] = case_id

    async def work(db: Any) -> None:
        from soc_ai.store import investigations as inv_svc

        await inv_svc.append_events(
            db, run_id, [{"sequence": 50, "kind": "action_executed", "payload": payload}]
        )

    _do(client, work)


def test_the_route_refuses_the_comment_that_the_card_closes_as_case_not_known(
    client: TestClient,  # noqa: F811
) -> None:
    """The escalate of the investigation is done, and its receipt names no case.

    The alert is on a case that soc-ai does not know. The card closes the
    comment with that reason. The case of the campaign is no answer to it:
    the route refuses the press with the sentence of the card.
    """
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    _plant_escalate_receipt(client, runs["a"])
    card = _comment_card(client, runs["a"])
    assert (card["applied"], card["appliedNote"]) == (True, COMMENT_CASE_UNKNOWN)
    assert (card["case"], card["caseFrom"]) == (None, None)
    assert (card["blockedCode"], card["blockedReason"]) == (
        "no_case_for_comment",
        COMMENT_CASE_UNKNOWN,
    )
    scope = _scope_at(client, runs["a"], 1)
    assert (scope["cases"], scope["casesComplete"]) == ([], False)
    # The escalate found the alert on a case and opened none (V4).
    assert scope["sentence"] == "Add a comment to a Security Onion case."
    # A press with no case, and a press that names the case of the campaign.
    for body in ({}, {"caseId": "case-77"}):
        res = _execute_at(client, runs["a"], 1, body)
        assert res.status_code == 400, res.text
        detail = res.json()["detail"]
        assert (detail["reason"], detail["hint"]) == ("no_case_for_comment", COMMENT_CASE_UNKNOWN)
    assert _so(client).comments == []


def test_a_failed_escalate_leaves_the_comment_on_the_case_of_the_campaign(
    client: TestClient,  # noqa: F811
) -> None:
    """A negative control: a failed escalate put the alert on no case, so no case is unknown."""
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    _plant_escalate_receipt(client, runs["a"], success=False)
    card = _comment_card(client, runs["a"])
    assert (card["applied"], card["blockedCode"]) == (False, None)
    assert (card["case"]["id"], card["caseFrom"]) == ("case-77", "campaign")
    res = _execute_at(client, runs["a"], 1, {"caseId": "case-77"})
    assert res.status_code == 200, res.text
    assert [c["caseId"] for c in _so(client).comments] == ["case-77"]


def test_the_rule_gives_no_case_to_a_comment_while_the_case_of_the_escalate_is_not_known() -> None:
    facts = ActionFacts(alert_id="alert-a001", run_verdict="true_positive", case_unknown=True)
    for known in (
        facts,
        action_rules.with_campaign(facts, _link(), case_id="case-77"),
        action_rules.with_campaign(facts, _link(decision="closed")),
    ):
        assert action_rules.comment_case(known) is None
        assert action_rules.comment_case_source(known) is None
        block = action_rules.action_block(known, "add_case_comment")
        assert block is not None
        assert (block.code, block.reason) == ("no_case_for_comment", COMMENT_CASE_UNKNOWN)
    # Negative controls: the fact moves no rule of an acknowledge or of an
    # escalate, in a campaign or out of one.
    plain = ActionFacts(alert_id="alert-a001", run_verdict="true_positive")
    for with_fact, without in (
        (facts, plain),
        (
            action_rules.with_campaign(facts, _link(), case_id="case-77"),
            action_rules.with_campaign(plain, _link(), case_id="case-77"),
        ),
    ):
        for tool in ("ack_alert", "escalate_to_case", None):
            assert action_rules.action_block(with_fact, tool) == action_rules.action_block(
                without, tool
            )
            assert action_rules.action_waits(with_fact, tool) == action_rules.action_waits(
                without, tool
            )
    # A receipt that names the case is the first link, as before.
    own = ActionFacts(alert_id="alert-a001", case_id="case-own")
    assert action_rules.comment_case(own) == "case-own"
    assert action_rules.action_block(own, "add_case_comment") is None


# ── C11: one comment action writes one comment, by each address ────────────

_ALREADY = "Already executed. soc-ai did not repeat it."
_ADDED = RECEIPT


def _hold_the_first_comment(client: TestClient, seconds: float = 1.0) -> None:  # noqa: F811
    """Hold the first comment inside its write until a second comment arrives.

    Two requests that hold two locks both reach Security Onion, and the
    second one ends the wait at once. With one lock no second comment
    arrives, and the wait ends after ``seconds``.
    """
    so = _so(client)
    plain = so.request
    arrived = asyncio.Event()
    seen = 0

    async def request(method: str, url: str, **kwargs: Any) -> Any:
        nonlocal seen
        if url == "/api/case/comments":
            seen += 1
            if seen == 1:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(arrived.wait(), timeout=seconds)
            else:
                arrived.set()
        return await plain(method, url, **kwargs)

    so.request = request  # type: ignore[method-assign]


def _press_together(client: TestClient, addresses: list[str]) -> list[Any]:  # noqa: F811
    """One press of the comment for each address, all at the same time."""
    answers: dict[int, Any] = {}
    start = threading.Barrier(len(addresses))

    def press(n: int, address: str) -> None:
        start.wait()
        answers[n] = _execute_at(client, address, 1, {"caseId": "case-77"})

    threads = [threading.Thread(target=press, args=(n, a)) for n, a in enumerate(addresses)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return [answers[n] for n in range(len(addresses))]


@pytest.mark.parametrize(
    "pair",
    [("a", "alert-a001"), ("a", "a"), ("alert-a001", "alert-a001")],
    ids=["investigation-and-alert", "investigation-twice", "alert-twice"],
)
def test_two_presses_of_one_comment_write_one_comment_by_each_address(
    client: TestClient,  # noqa: F811
    pair: tuple[str, str],
) -> None:
    """The id of the investigation and the id of its alert reach one comment action.

    The first pair is the defect: two addresses took two locks. The other two
    pairs are the negative controls: one address took one lock before.
    """
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    _hold_the_first_comment(client)
    answers = _press_together(client, [runs.get(address, address) for address in pair])
    assert [res.status_code for res in answers] == [200, 200], [res.text for res in answers]
    assert sorted(res.json()["detail"] for res in answers) == sorted([_ADDED, _ALREADY])
    assert _so(client).comments == [
        {"caseId": "case-77", "description": "The upload used port 8080."}
    ]


def test_the_alert_address_still_writes_the_comment_of_its_investigation(
    client: TestClient,  # noqa: F811
) -> None:
    """A negative control: the address of the alert stays an address of the comment."""
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    audit = client.app.state.audit
    plain = audit.log_kind
    sessions: list[tuple[str, str]] = []

    async def log_kind(session_id: str, kind: str, payload: dict[str, Any], **kw: Any) -> None:
        sessions.append((session_id, kind))
        await plain(session_id, kind, payload, **kw)

    audit.log_kind = log_kind
    res = _execute_at(client, "alert-a001", 1, {"caseId": "case-77"})
    assert res.status_code == 200, res.text
    assert res.json()["detail"] == _ADDED
    # The receipt is on the investigation, and each address reads it.
    done = _comment_card(client, runs["a"])
    assert (done["applied"], done["case"]["id"]) == (True, "case-77")
    for address in (runs["a"], "alert-a001"):
        assert _execute_at(client, address, 1, {"caseId": "case-77"}).json()["detail"] == _ALREADY
    assert len(_so(client).comments) == 1
    # One intent record, written before the write. Its session names the
    # investigation, as the session of a press by the id of the investigation.
    session = f"action:{runs['a']}"
    assert sessions == [(session, "tool_call"), (session, "tool_result")]


def test_only_a_comment_keys_its_lock_on_the_investigation(client: TestClient) -> None:  # noqa: F811
    """A negative control: an escalate and an acknowledge keep the address of the request."""
    runs = _seed(client)
    request = SimpleNamespace(app=client.app)

    def address(inv_id: str, index: int) -> str:
        found: str = asyncio.run(routes_actions._lock_address(request, inv_id, index))  # type: ignore[arg-type]
        return found

    # The comment is action 1 of investigation ``a``, and the escalate is action 0.
    assert address("alert-a001", 1) == runs["a"]
    assert address(runs["a"], 1) == runs["a"]
    assert address("alert-a001", 0) == "alert-a001"
    assert address(runs["a"], 0) == runs["a"]
    # An address of no investigation, and an action that the report does not hold.
    assert address("alert-none", 1) == "alert-none"
    assert address("alert-a001", 7) == "alert-a001"
    assert address("alert-a002", 0) == "alert-a002"


def _dismiss_during_the_comment(
    client: TestClient,  # noqa: F811
    comment_at: str,
    dismiss_at: str,
) -> tuple[Any, Any]:
    """Press the comment, and dismiss it while Security Onion writes the comment.

    The write waits up to 1 s for the answer of the dismissal. A dismissal that
    shares the lock of the comment waits for the receipt, so the write ends
    after the 1 s. A dismissal under another lock answers first.
    """
    so = _so(client)
    plain = so.request
    entered = threading.Event()
    answered = threading.Event()

    async def request(method: str, url: str, **kwargs: Any) -> Any:
        if url == "/api/case/comments":
            entered.set()
            for _ in range(50):
                if answered.is_set():
                    break
                await asyncio.sleep(0.02)
        return await plain(method, url, **kwargs)

    so.request = request  # type: ignore[method-assign]
    answers: dict[str, Any] = {}

    def press() -> None:
        answers["comment"] = _execute_at(client, comment_at, 1, {"caseId": "case-77"})

    thread = threading.Thread(target=press)
    thread.start()
    assert entered.wait(timeout=10)
    dismissed = client.post(
        f"/api/v1/investigations/{dismiss_at}/actions/1/dismiss", headers=_ORIGIN
    )
    answered.set()
    thread.join()
    return answers["comment"], dismissed


@pytest.mark.parametrize(
    "pair",
    [("alert-a001", "alert-a001"), ("a", "a"), ("a", "alert-a001"), ("alert-a001", "a")],
    ids=[
        "alert-twice",
        "investigation-twice",
        "investigation-then-alert",
        "alert-then-investigation",
    ],
)
def test_a_dismissal_during_a_comment_waits_for_the_receipt_by_each_address(
    client: TestClient,  # noqa: F811
    pair: tuple[str, str],
) -> None:
    """The dismissal and the execute of one comment share one lock (review 2026-11-22, V1).

    The dismissal by the alert address took the lock of the address, and the
    comment took the lock of its investigation. The dismissal then answered
    "dismissed" while Security Onion wrote the comment. The pairs with the id
    of the investigation are the negative controls.
    """
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    comment_at, dismiss_at = (runs.get(address, address) for address in pair)
    comment, dismissed = _dismiss_during_the_comment(client, comment_at, dismiss_at)
    assert (comment.status_code, comment.json()["detail"]) == (200, _ADDED), comment.text
    assert dismissed.status_code == 409, dismissed.text
    assert dismissed.json()["detail"] == {
        "reason": "already_executed",
        "hint": "soc-ai already executed this action. You cannot dismiss it.",
    }
    card = _comment_card(client, runs["a"])
    assert (card["applied"], card["dismissed"]) == (True, False)
    assert len(_so(client).comments) == 1


def test_a_dismissal_by_the_alert_address_still_dismisses_the_comment(
    client: TestClient,  # noqa: F811
) -> None:
    """A negative control: with no write in flight, the alert address dismisses the comment."""
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200
    dismissed = client.post("/api/v1/investigations/alert-a001/actions/1/dismiss", headers=_ORIGIN)
    assert (dismissed.status_code, dismissed.json()["dismissed"]) == (200, True), dismissed.text
    card = _comment_card(client, runs["a"])
    assert (card["applied"], card["dismissed"]) == (False, True)
    assert _so(client).comments == []


def test_a_comment_under_the_lock_of_another_address_writes_nothing(
    client: TestClient,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The route read the address, and the actions of the investigation then changed.

    The request holds the lock of the alert address, and the action under
    that lock is a comment. The lock of a comment is the lock of its
    investigation, so the route writes nothing.
    """
    runs = _seed(client)
    assert _press(client, runs["A"]).status_code == 200

    async def stale(request: Any, inv_id: str, index: int) -> str:
        return inv_id

    monkeypatch.setattr(routes_actions, "_lock_address", stale)
    res = _execute_at(client, "alert-a001", 1, {"caseId": "case-77"})
    assert res.status_code == 409, res.text
    detail = res.json()["detail"]
    assert (detail["reason"], detail["hint"]) == (
        "action_changed",
        "The actions of this investigation changed. soc-ai wrote no comment. Load the page again.",
    )
    assert _so(client).comments == []
    # Negative controls: the same request by the id of the investigation writes
    # the comment, and an escalate by the id of the alert keeps its own rule.
    escalate = _execute_at(client, "alert-a001", 0)
    assert (escalate.status_code, escalate.json()["detail"]["reason"]) == (409, "campaign")
    assert _execute_at(client, runs["a"], 1, {"caseId": "case-77"}).json()["detail"] == _ADDED
