"""Mark as handled for a true positive whose writes a promotion blocks for good.

Range walk 2026-11-23, F1. A true positive that a lead promotion landed
recommends one write, "Escalate to case". The console cannot execute it: the
card is off with "A promoted lead has no Security Onion alert to act on."
The row named "Dismiss the recommended action", and "Mark as handled" did not
show, because :func:`action_rules.no_write_step` read every write tool as a
step. The only ways out of Needs you were a Dismiss of a correct
recommendation or an override of a correct verdict.

The mark now also applies when each recommended write is open and blocked by
a rule that reads a fixed fact of the investigation
(:func:`action_rules.fixed_block`). A write that can execute, or that a rule
of a fact that can change blocks, keeps its step. A mark counts only while
that rule holds, so a write that opens again waits again.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import itertools
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from soc_ai.api.webui import action_rules
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation, InvestigationEvent
from soc_ai.webui import anchor_check
from sqlalchemy import func, select, update

from tests.test_hosts_api import _list as _hosts
from tests.test_needs_you_handled import (  # noqa: F401
    LINE,
    _events,
    _mark,
    _marks,
    _page,
    _refused,
    _undo,
    client,
)
from tests.test_needs_you_no_card_step import _seed_lead_run
from tests.test_one_wait_rule import _ACK, _TEXT_ONLY, _count, _items, _parts, _surfaces
from tests.test_threats_api import _ESCALATE, _do, _seed_hosts, _seed_run, _threats

_COMMENT = {
    "tool_name": "add_case_comment",
    "tool_args": {"comment": "The host sent exploit requests."},
    "rationale": "Note the exploit requests on the case.",
}


def _waiting_on_hosts(client: TestClient) -> int:  # noqa: F811
    """The true positives that wait on the machine mainsrv of the Hosts list."""
    rows = {row["key"]: row for row in _hosts(client, activity="all")["rows"]}
    return int(rows["ip:m1"]["waiting"]["count"])


def _readers(client: TestClient, run_id: str) -> dict[str, Any]:  # noqa: F811
    """Each reader of the waits rule, for one run and for the totals."""
    count = _count(client)
    parts = _parts(client)
    on_tile, in_items = _surfaces(client, run_id)
    return {
        "items": in_items,
        "tile": on_tile,
        "decisions": count["decisions"],
        "investigations_waiting": count["investigations_waiting"],
        "threat_decisions": count["threat_decisions"],
        "parts": (parts["waiting"], parts["handled"]),
        "threats": _threats(client)["waiting"],
        "host_page": _threats(client, host="mainsrv")["waiting"],
        "hosts": _waiting_on_hosts(client),
    }


def _plant_mark(client: TestClient, run_id: str) -> None:  # noqa: F811
    """A mark that stands, written past the route: the route refuses these runs."""

    async def work(db: Any) -> None:
        top = await db.scalar(
            select(func.max(InvestigationEvent.sequence)).where(
                InvestigationEvent.investigation_id == run_id
            )
        )
        await inv_svc.append_events(
            db,
            run_id,
            [
                {
                    "sequence": int(top or 0) + 1,
                    "kind": action_rules.HANDLED_EVENT,
                    "payload": {
                        "by": "casey",
                        "at": "2026-11-23T14:02:00Z",
                        "mark_id": "planted",
                        "verdict": "true_positive",
                        "actions": [],
                    },
                }
            ],
        )

    _do(client, work)


def _set_kind(client: TestClient, run_id: str, kind: str) -> None:  # noqa: F811
    """Change the kind of a stored run: a promotion that no longer holds."""

    async def work(db: Any) -> None:
        await db.execute(update(Investigation).where(Investigation.id == run_id).values(kind=kind))
        await db.commit()

    _do(client, work)


# ── The range case end to end ──────────────────────────────────────────────


def test_a_promoted_lead_with_one_blocked_escalate_end_to_end(client: TestClient) -> None:  # noqa: F811
    _seed_hosts(client)
    run = _seed_lead_run(client, 10, actions=[_ESCALATE])

    item = _items(client)[run]
    assert item["why"] == ny_facts.NO_EXECUTABLE_ACTION_WHY
    assert item["action"] == ny_facts.HANDLED_ACTION.model_dump()
    assert item["canMarkHandled"] is True
    # The row offers no write of its own: the escalate cannot execute.
    assert item["actions"] == []
    page = _page(client, run)
    assert (page["canMarkHandled"], page["canUndoHandled"], page["needsYouHandled"]) == (
        True,
        False,
        None,
    )
    (card,) = page["actions"]
    assert card["blockedReason"] == action_rules.PROMOTED_LEAD
    assert card["blockedCode"] == action_rules.CODE_PROMOTED
    assert not card["dismissed"]

    before = _readers(client, run)
    assert (before["items"], before["tile"]) == (True, True)
    assert before["parts"] == (1, 0)
    assert (before["threats"], before["host_page"], before["hosts"]) == (1, 1, 1)

    res = _mark(client, run)
    assert res.status_code == 200, res.text
    assert LINE.fullmatch(res.json()["needsYouHandled"]), res.text
    assert res.json()["canUndoHandled"] is True

    after = _readers(client, run)
    assert (after["items"], after["tile"]) == (False, False)
    for key in ("decisions", "investigations_waiting", "threat_decisions"):
        assert after[key] == before[key] - 1, key
    assert after["parts"] == (0, 1)
    assert (after["threats"], after["host_page"], after["hosts"]) == (0, 0, 0)
    page = _page(client, run)
    assert (page["canMarkHandled"], page["canUndoHandled"]) == (False, True)
    assert page["needsYouHandled"] == res.json()["needsYouHandled"]
    # The mark writes no dismissal: the blocked card keeps its Dismiss.
    (card,) = page["actions"]
    assert (card["blockedCode"], card["dismissed"]) == (action_rules.CODE_PROMOTED, False)
    assert _marks(client, run) == ["analyst_handled"]

    res = _undo(client, run)
    assert res.status_code == 200, res.text
    assert res.json() == {"needsYouHandled": None, "canUndoHandled": False}
    assert _readers(client, run) == before
    item = _items(client)[run]
    assert (item["action"], item["canMarkHandled"]) == (ny_facts.HANDLED_ACTION.model_dump(), True)


def test_two_blocked_writes_and_a_text_action_of_a_lead_name_mark_as_handled(
    client: TestClient,  # noqa: F811
) -> None:
    _seed_hosts(client)
    run = _seed_lead_run(client, 11, actions=[_ESCALATE, _ACK, _TEXT_ONLY])
    item = _items(client)[run]
    assert (item["action"], item["canMarkHandled"]) == (ny_facts.HANDLED_ACTION.model_dump(), True)
    assert _mark(client, run).status_code == 200
    assert run not in _items(client)


def test_a_promoted_finding_with_a_blocked_acknowledge_names_mark_as_handled(
    client: TestClient,  # noqa: F811
) -> None:
    """The acknowledge of a finding is off for good. Its escalate is no such write."""
    _seed_hosts(client)
    run = _seed_run(client, "es-finding-1", actions=[_ACK], finding=("hunt-1", 0))
    page = _page(client, run)
    (card,) = page["actions"]
    assert card["blockedReason"] == action_rules.PROMOTED_FINDING
    assert page["canMarkHandled"] is True
    assert _items(client)[run]["action"] == ny_facts.HANDLED_ACTION.model_dump()
    assert _mark(client, run).status_code == 200
    assert run not in _items(client)


# ── The negative controls of the rule of the mark ──────────────────────────


def test_a_finding_escalate_that_can_execute_keeps_its_step_with_or_without_a_mark(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: one write that can execute means no mark.

    The blocked acknowledge beside it does not change that.
    """
    _seed_hosts(client)
    run = _seed_run(client, "es-finding-2", actions=[_ESCALATE, _ACK], finding=("hunt-2", 0))
    item = _items(client)[run]
    assert item["action"]["label"] == "Escalate to case"
    assert item["canMarkHandled"] is False
    assert _page(client, run)["canMarkHandled"] is False
    _refused(client, run, 409, "not_waiting")
    # A mark past the route does not close the open write either.
    _plant_mark(client, run)
    assert run in _items(client)
    assert _surfaces(client, run) == (True, True)
    page = _page(client, run)
    assert (page["canMarkHandled"], page["canUndoHandled"]) == (False, False)


def test_a_comment_with_no_case_keeps_the_dismiss_with_or_without_a_mark(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: a block that can change keeps the Dismiss: an escalate opens the case."""
    _seed_hosts(client)
    run = _seed_run(client, "r-comment", actions=[_COMMENT])
    card = _page(client, run)["actions"][0]
    assert card["blockedCode"] == action_rules.CODE_NO_CASE
    item = _items(client)[run]
    assert item["action"]["label"] == "Dismiss the recommended action"
    assert item["canMarkHandled"] is False
    _refused(client, run, 409, "not_waiting")
    # A mark counts only while each write is closed for good.
    _plant_mark(client, run)
    assert run in _items(client)
    assert _items(client)[run]["action"]["label"] == "Dismiss the recommended action"
    page = _page(client, run)
    assert (page["canMarkHandled"], page["canUndoHandled"]) == (False, False)


def test_an_anchor_block_with_the_code_of_a_promotion_keeps_the_dismiss(
    client: TestClient,  # noqa: F811
) -> None:
    """NEGATIVE CONTROL: the anchor rule shares the code of the promotion rule.

    The anchor rule reads an answer of the grid, and that answer can change.
    """
    _seed_hosts(client)
    run = _seed_run(client, "es-anchor", actions=[_ESCALATE])
    # A promoted finding uses the alert of the run as its anchor.
    _seed_run(client, "es-anchor", actions=[], finding=("hunt-3", 0), verdict="false_positive")
    answer = AsyncMock(return_value={"es-anchor": anchor_check.NOT_ALERT})
    with patch.object(anchor_check, "alert_status", answer):
        card = _page(client, run)["actions"][0]
        assert card["blockedCode"] == action_rules.CODE_ANCHORED == action_rules.CODE_PROMOTED
        assert card["blockedReason"] == action_rules.anchor_refusal("finding")
        item = _items(client)[run]
        assert item["action"]["label"] == "Dismiss the recommended action"
        assert item["canMarkHandled"] is False
        _refused(client, run, 409, "not_waiting")


def test_a_dismiss_of_the_blocked_escalate_still_decides(client: TestClient) -> None:  # noqa: F811
    """NEGATIVE CONTROL: the Dismiss of the card stays a decision, and it writes no mark."""
    _seed_hosts(client)
    run = _seed_lead_run(client, 14, actions=[_ESCALATE])
    res = client.post(f"/api/v1/investigations/{run}/actions/0/dismiss", json={})
    assert res.status_code == 200, res.text
    assert run not in _items(client)
    assert _surfaces(client, run) == (False, False)
    assert _marks(client, run) == []
    page = _page(client, run)
    assert (page["canMarkHandled"], page["canUndoHandled"]) == (False, False)
    _refused(client, run, 409, "not_waiting")


# ── A block that goes away ─────────────────────────────────────────────────


def test_a_write_that_can_execute_again_waits_again_after_the_mark(
    client: TestClient,  # noqa: F811
) -> None:
    """The promotion no longer holds: the escalate can execute, and the mark closes nothing."""
    _seed_hosts(client)
    run = _seed_lead_run(client, 15, actions=[_ESCALATE])
    assert _mark(client, run).status_code == 200
    assert run not in _items(client)
    _set_kind(client, run, "suricata")
    item = _items(client)[run]
    assert item["action"]["label"] == "Escalate to case"
    assert item["canMarkHandled"] is False
    page = _page(client, run)
    assert page["actions"][0]["blockedReason"] is None
    assert (page["canMarkHandled"], page["canUndoHandled"]) == (False, False)
    _refused(client, run, 409, "not_waiting", undo=True)


def test_a_write_that_another_rule_blocks_waits_again_after_the_mark(
    client: TestClient,  # noqa: F811
) -> None:
    """The promotion no longer holds and a block that can change follows: the Dismiss is back."""
    _seed_hosts(client)
    run = _seed_lead_run(client, 16, actions=[_COMMENT])
    assert _page(client, run)["actions"][0]["blockedCode"] == action_rules.CODE_PROMOTED
    assert _items(client)[run]["canMarkHandled"] is True
    assert _mark(client, run).status_code == 200
    assert run not in _items(client)
    _set_kind(client, run, "suricata")
    assert _page(client, run)["actions"][0]["blockedCode"] == action_rules.CODE_NO_CASE
    item = _items(client)[run]
    assert item["action"]["label"] == "Dismiss the recommended action"
    assert item["canMarkHandled"] is False
    assert _surfaces(client, run) == (True, True)


# ── The rule ────────────────────────────────────────────────────────────────


def _run(kind: str, actions: list[dict[str, Any]], *, subject: Any = None) -> Any:
    return SimpleNamespace(
        kind=kind,
        subject_json=subject,
        report={"recommended_actions": actions},
        status="complete",
        verdict="true_positive",
        is_fallback=False,
        is_synth_eval=False,
        started_by="auto-triage",
    )


def test_the_fixed_block_is_the_promotion_rule_alone() -> None:
    lead = action_rules.ActionFacts(promoted=action_rules.ANCHOR_LEAD)
    finding = action_rules.ActionFacts(promoted=action_rules.ANCHOR_FINDING)
    alert = action_rules.ActionFacts(alert_id="es-1")
    for tool in ("ack_alert", "escalate_to_case", "add_case_comment"):
        assert action_rules.fixed_block(lead, tool), tool
        assert not action_rules.fixed_block(alert, tool), tool
    assert action_rules.fixed_block(finding, "ack_alert")
    assert action_rules.fixed_block(finding, "add_case_comment")
    # NEGATIVE CONTROL: the escalate of a finding opens a case from the finding.
    assert not action_rules.fixed_block(finding, "escalate_to_case")
    # A text action is no write, and a question about the run alone is no write.
    assert not action_rules.fixed_block(lead, "isolate_host")
    assert not action_rules.fixed_block(lead, None)
    # NEGATIVE CONTROL: the anchor rule has the code of the promotion and is no fixed block.
    anchored = action_rules.ActionFacts(alert_id="es-1", anchor=action_rules.ANCHOR_LEAD)
    assert action_rules.action_block(anchored, "escalate_to_case") is not None
    assert not action_rules.fixed_block(anchored, "escalate_to_case")


def test_a_fixed_block_closes_the_write_whatever_the_other_facts() -> None:
    """No other fact opens a write that a fixed block closes: the mark can never hide a write."""
    tools = ("ack_alert", "escalate_to_case", "add_case_comment")
    for promoted, anchor, status, alert, analyst, case, authorized, demo in itertools.product(
        (action_rules.ANCHOR_LEAD, action_rules.ANCHOR_FINDING),
        (None, action_rules.ANCHOR_LEAD),
        (anchor_check.ALERT, anchor_check.NOT_ALERT, anchor_check.UNKNOWN),
        (None, "es-1"),
        (None, "true_positive", "false_positive"),
        (None, "case-1"),
        (None, "exploit test"),
        (False, True),
    ):
        facts = action_rules.ActionFacts(
            promoted=promoted,
            anchor=anchor,
            anchor_status=status,
            alert_id=alert,
            run_verdict="true_positive",
            analyst_verdict=analyst,
            analyst_by="casey" if analyst else None,
            case_id=case,
            authorized=authorized,
            demo=demo,
        )
        for tool in tools:
            if action_rules.fixed_block(facts, tool):
                assert action_rules.action_block(facts, tool) is not None, (facts, tool)


def test_no_write_step_reads_each_write() -> None:
    hunt_subject = {"type": "hunt", "hunt_id": "hunt-1"}
    assert action_rules.no_write_step(_run("lead", [_ESCALATE]))
    assert action_rules.no_write_step(_run("lead", [_ESCALATE, _ACK, _TEXT_ONLY]))
    assert action_rules.no_write_step(_run("hunt", [_ACK], subject=hunt_subject))
    assert action_rules.no_write_step(_run("suricata", [_TEXT_ONLY]))
    assert action_rules.no_write_step(_run("lead", []))
    # NEGATIVE CONTROLS: a write that can execute, or that a fact that can change blocks.
    assert not action_rules.no_write_step(_run("hunt", [_ESCALATE, _ACK], subject=hunt_subject))
    assert not action_rules.no_write_step(_run("suricata", [_ESCALATE]))
    assert not action_rules.no_write_step(_run("suricata", [_COMMENT, _TEXT_ONLY]))
    assert not action_rules.no_write_step(_run("suricata", []))
