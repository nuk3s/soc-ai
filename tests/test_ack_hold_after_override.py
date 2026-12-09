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
from soc_ai.api.webui._timeline import _ack_pending_note, _build_actions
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
