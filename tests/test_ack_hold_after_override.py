"""The hold sentence of an analyst verdict after a later override (review round 3, T10).

An ``auto_ack_skipped`` event of reason ``analyst_verdict`` names the analyst
verdict that stood when the run finished. The action card read "An analyst set
this alert to needs more info. soc-ai does not acknowledge it." after an
analyst had set the alert to true positive. The read model now drops the
sentence when the analyst verdict that stands now differs from the verdict in
the event. The negative controls: the same verdict keeps the sentence, and a
caller that did not read the present verdict keeps it too.

The grid is a fake, and the data is synthetic.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

from fastapi.testclient import TestClient
from soc_ai.api.webui._timeline import (
    _ack_pending_note,
    _action_identity,
    _build_actions,
    _earlier_receipts,
)
from soc_ai.store import investigations as inv_svc

from tests.test_rule_decision_api import client, grid, seed  # noqa: F401
from tests.test_rule_decision_selection import ack_action

NMI_NOTE = "An analyst set this alert to needs more info. soc-ai does not acknowledge it."


def _held(verdict: str) -> Any:
    return SimpleNamespace(
        kind="auto_ack_skipped",
        payload={"reason": "analyst_verdict", "analyst_verdict": verdict},
        sequence=1,
    )


def test_the_hold_sentence_names_the_analyst_verdict_that_still_stands() -> None:
    """NEGATIVE CONTROL: the same verdict now keeps the sentence."""
    note = _ack_pending_note(
        [_held("needs_more_info")], analyst_verdict="needs_more_info", analyst_read=True
    )
    assert note == NMI_NOTE


def test_a_later_override_drops_the_stale_hold_sentence() -> None:
    for present in ("true_positive", "false_positive", None):
        assert (
            _ack_pending_note(
                [_held("needs_more_info")], analyst_verdict=present, analyst_read=True
            )
            is None
        ), present


def test_a_caller_that_did_not_read_the_present_verdict_keeps_the_sentence() -> None:
    """NEGATIVE CONTROL: no read is no evidence of an override."""
    assert _ack_pending_note([_held("needs_more_info")]) == NMI_NOTE
    assert (
        _ack_pending_note([_held("needs_more_info")], analyst_verdict="true_positive") == NMI_NOTE
    )


def test_another_hold_reason_keeps_its_sentence_after_an_override() -> None:
    """NEGATIVE CONTROL: the rule reads the analyst hold only."""
    held = SimpleNamespace(kind="auto_ack_skipped", payload={"reason": "high_stakes"}, sequence=1)
    note = _ack_pending_note([held], analyst_verdict="true_positive", analyst_read=True)
    assert note is not None
    assert note.startswith("soc-ai holds this acknowledge.")


def test_the_ack_card_follows_the_present_analyst_verdict() -> None:
    report = {"recommended_actions": [ack_action("ev-1")]}
    events = [_held("needs_more_info")]
    (stale,) = _build_actions(events, report, analyst_verdict="true_positive", analyst_read=True)
    (kept,) = _build_actions(events, report, analyst_verdict="needs_more_info", analyst_read=True)
    assert stale.pendingNote is None
    assert kept.pendingNote == NMI_NOTE


def _override(client: TestClient, run_id: str, verdict: str) -> None:  # noqa: F811
    async def work(maker: Any) -> None:
        async with maker() as db:
            await inv_svc.resolve(
                db,
                run_id,
                verdict=verdict,
                confidence=None,
                rationale="The analyst read the payload.",
                recommended_actions=None,
                resolved_by="analyst1",
                resolved_via="manual",
            )
            await db.commit()

    asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]


def _ack_note(client: TestClient, run_id: str) -> Any:  # noqa: F811
    page = client.get(f"/api/v1/investigations/{run_id}").json()
    (card,) = [a for a in page["actions"] if a["tag"] == "ack"]
    return card["pendingNote"]


def test_the_page_drops_the_hold_sentence_after_an_override(client: TestClient) -> None:  # noqa: F811
    grid(client).add("ev-1")
    run_id = seed(
        client,
        "ev-1",
        reason=None,
        events=[
            (
                "auto_ack_skipped",
                {
                    "es_id": "ev-1",
                    "reason": "analyst_verdict",
                    "analyst_verdict": "needs_more_info",
                },
            )
        ],
    )
    _override(client, run_id, "needs_more_info")
    assert _ack_note(client, run_id) == NMI_NOTE

    _override(client, run_id, "true_positive")
    assert _ack_note(client, run_id) is None


# ── F6: the person and the case after an override (panel 1.6.2) ────────────


def _receipt(tool: str, at: str, **over: Any) -> tuple[str, dict[str, Any]]:
    payload = {
        "tool_name": tool,
        "success": True,
        "by": "analyst2",
        "at": at,
        "action_key": f"key-of-{tool}",
        **over,
    }
    return "action_executed", payload


def _earlier(client: TestClient, run_id: str) -> list[tuple[Any, ...]]:  # noqa: F811
    rows = client.get(f"/api/v1/investigations/{run_id}").json()["earlierReceipts"]
    return [(r["action"], r["by"], r["caseId"], r["already"]) for r in rows]


def test_an_override_keeps_who_opened_the_case_and_who_acknowledged(client: TestClient) -> None:  # noqa: F811
    """An override replaces the actions, so no card named the person any more."""
    grid(client).add("ev-1")
    day = "2026-01-01T0{}:00:00+00:00".format
    run_id = seed(
        client,
        "ev-1",
        reason=None,
        events=[
            _receipt("escalate_to_case", day(1), case_id="case-7", alert="written"),
            # An acknowledge that left alerts of the rule open.
            _receipt("ack_alert", day(2), rest=True, group=True, alert="written"),
            # A press on the card "No automatic action".
            ("analyst_settled", {"action": "ack", "by": "analyst3", "at": day(3)}),
            # NEGATIVE CONTROL: a write that failed changed nothing.
            _receipt("add_case_comment", day(4), success=False),
        ],
    )
    # NEGATIVE CONTROL: with no override the cards state each press.
    assert _earlier(client, run_id) == []

    _override(client, run_id, "false_positive")

    assert _earlier(client, run_id) == [
        ("escalated", "analyst2", "case-7", False),
        ("acknowledged", "analyst2", None, False),
        ("acknowledged", "analyst3", None, None),
    ]


def test_a_verdict_set_in_chat_keeps_the_earlier_presses_too() -> None:
    """An apply in chat replaces the actions as an override does."""
    kind, payload = _receipt("escalate_to_case", "2026-01-01T00:00:00+00:00", case_id="case-7")
    event = SimpleNamespace(kind=kind, payload=payload, sequence=1, investigation_id="r")
    report = {
        "recommended_actions": [ack_action("ev-1")],
        "resolution": {"resolved_via": "chat", "resolved_at": "2026-01-02T00:00:00"},
    }
    (act,) = _earlier_receipts([event], report)
    assert (act.action, act.by) == ("escalated", "analyst2")


def test_a_press_that_a_present_action_states_is_no_earlier_receipt() -> None:
    """NEGATIVE CONTROLS: the card of the action states it, and so does a later press."""
    action = ack_action("ev-1")
    key = _action_identity(action)
    report = {
        "recommended_actions": [action],
        "resolution": {"resolved_via": "manual", "resolved_at": "2026-01-02T00:00:00"},
    }

    def event(at: str, **over: Any) -> Any:
        kind, payload = _receipt("ack_alert", at, **over)
        return SimpleNamespace(kind=kind, payload=payload, sequence=1, investigation_id="r")

    before, after = "2026-01-01T00:00:00+00:00", "2026-01-03T00:00:00+00:00"
    assert _earlier_receipts([event(before, action_key=key)], report) == []
    assert _earlier_receipts([event(after)], report) == []
    assert len(_earlier_receipts([event(before)], report)) == 1
    # A pipeline that resolved the run is no override of a person.
    backfill = {**report, "resolution": {**report["resolution"], "resolved_via": "oracle"}}
    assert _earlier_receipts([event(before)], backfill) == []
