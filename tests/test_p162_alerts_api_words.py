"""The words of a case receipt and of a refused Undo (dogfood of the 1.6.2 panel, CI-25, HHC-51).

A receipt said "created case", and each page says "open a case". A receipt now
says "opened the case". A stored receipt keeps its old words, and the card
still finds the case in it. The refusal of an Undo spoke of an "intent record".
It now has the one sentence of a failed audit write. The data is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_actions import _escalate_outcome, _finding_case_sentence
from soc_ai.audit.write_health import AUDIT_FAILING
from soc_ai.store import investigations as inv_svc

from tests.chat_action_helpers import audit
from tests.test_action_case_link import _escalate_card
from tests.test_campaign_case import client
from tests.test_chat_verdict_undo import _analyst_tp, _apply, _card, _undo
from tests.test_chat_verdict_undo import client as undo_client
from tests.test_comment_case import _comment_card, _do, _seed

__all__ = ["client", "undo_client"]

_ATTACHED = {"id": "case-7", "alert_linked": True, "marked_escalated": True}


@pytest.mark.parametrize(
    ("result", "linked", "sentence"),
    [
        (
            _ATTACHED,
            True,
            "soc-ai opened the case case-7. The alert is attached to it and marked escalated "
            "and acknowledged.",
        ),
        (
            {**_ATTACHED, "marked_escalated": False},
            True,
            "soc-ai opened the case case-7. The alert is attached to it. Security Onion did not "
            "mark the alert escalated. The alert still reads as untriaged in the alert list.",
        ),
        (
            {"alert_linked": True, "marked_escalated": True},
            True,
            "soc-ai opened a Security Onion case. The alert is attached to it and marked "
            "escalated and acknowledged.",
        ),
        (
            {"id": "case-7", "alert_linked": False, "attach_unknown": True},
            False,
            "Security Onion opened the case case-7. The attach of the alert got no answer. "
            "soc-ai cannot confirm that the alert is on the case. "
            "Open case case-7 in Security Onion to check for the alert.",
        ),
    ],
)
def test_the_receipt_of_an_escalate_says_opened(
    result: dict[str, Any], linked: bool, sentence: str
) -> None:
    assert _escalate_outcome(result) == (linked, sentence)


def test_the_receipt_of_a_finding_says_opened() -> None:
    assert _finding_case_sentence("case-7", cited=2, attached=2, skipped=0, failed=0).startswith(
        "soc-ai opened the case case-7 from the finding. "
    )


def test_a_stored_receipt_with_the_old_words_still_reads(client: TestClient) -> None:
    """The card keeps the words of the record, and the comment keeps its case."""
    runs = _seed(client)
    old = "soc-ai created case case-own. The alert is attached to it and marked escalated."

    async def store(db: Any) -> None:
        payload = {
            "index": 0,
            "tool_name": "escalate_to_case",
            "success": True,
            "by": "analyst-1",
            "case_id": "case-own",
            "detail": old,
        }
        await inv_svc.append_events(
            db,
            runs["alone"],
            [{"sequence": 50, "kind": "action_executed", "payload": payload}],
        )

    _do(client, store)
    card = _escalate_card(client, runs["alone"])
    assert (card["applied"], card["appliedDetail"]) == (True, old)
    assert card["case"]["id"] == "case-own"
    comment = _comment_card(client, runs["alone"])
    assert (comment["case"]["id"], comment["caseFrom"]) == ("case-own", "escalate")


def test_the_refused_undo_states_the_one_audit_sentence(undo_client: TestClient) -> None:
    inv_id, mid = _analyst_tp(undo_client)
    assert _apply(undo_client, inv_id, mid).status_code == 200
    token = _card(undo_client, inv_id, mid)["undoToken"]
    audit(undo_client).refuse_mutating = True
    res = _undo(undo_client, inv_id, mid, token)
    assert res.status_code == 503, res.text
    detail = res.json()["detail"]
    assert detail["reason"] == "audit_stopped"
    assert detail["hint"] == (
        f"{AUDIT_FAILING} The press changed nothing. Press Undo again when the audit trail works."
    )
