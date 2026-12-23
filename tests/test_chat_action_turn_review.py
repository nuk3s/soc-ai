"""The rules of a turn and the bulk card after the review of lane F.

* The model calls the proposal tools of one answer at the same time
  (pydantic-ai runs them as concurrent tasks). The rules of the turn hold.
* A bulk proposal that ends as a refusal ends no card of an earlier turn.
* A window of thousands of years and a gate that raises end as a refusal
  with the record ``chat_action_refused``, never as an error of the turn.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import patch

import pytest
from fastapi import APIRouter, Request
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui.chat_actions import propose as propose_mod
from soc_ai.webui.inproc import caller_of

from tests.chat_action_helpers import (
    ORIGIN,
    ProbeTurn,
    app_client,
    audit,
    bulk_call,
    card,
    proposal,
    rows,
    seed,
    turn,
)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        r = APIRouter(prefix="/api/v1/probe")

        @r.post("/parallel")
        async def parallel(request: Request, body: ProbeTurn) -> dict[str, Any]:
            ctx = propose_mod.TurnCtx(
                state=request.app.state,
                caller=await caller_of(request),
                scope_kind=body.scope_kind,
                scope_key=body.scope_key,
                question=body.question,
                own_turns=tuple(body.own_turns),
                surface=body.surface,
                thread_ref=body.thread_ref,
                app=request.app,
            )
            sink: propose_mod.ActionSink = []
            # The tool calls of one model answer, as concurrent tasks.
            answers = await asyncio.gather(
                *(propose_mod.propose_bulk(ctx, sink, **c.args) for c in body.calls)
            )
            meta: dict[str, Any] = {}
            propose_mod.apply_action_proposal_meta(meta, sink)
            return {"answers": answers, "meta": meta}

        c.app.include_router(r)  # type: ignore[attr-defined]
        yield c


def _parallel(client: TestClient, question: str, calls: list[dict[str, Any]]) -> dict[str, Any]:
    res = client.post(
        "/api/v1/probe/parallel", json={"question": question, "calls": calls}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


# ── concurrent tool calls of one answer ───────────────────────────────────────


def test_two_different_proposals_of_one_action_at_the_same_time_give_no_card(
    client: TestClient,
) -> None:
    seed(client, [40, 50, 2, 3])
    out = _parallel(
        client,
        "Archive all false positive investigations older than 30 days, the weak ones too",
        [
            bulk_call(verb="archive", item_types=["investigation"], verdicts=["false_positive"]),
            bulk_call(
                verb="archive",
                item_types=["investigation"],
                verdicts=["false_positive"],
                include_weak=True,
            ),
        ],
    )
    assert "action_proposals" not in out["meta"], out
    assert any(a.get("reason") == "ambiguous" for a in out["answers"])
    assert not [r for r in rows(client) if r.state == "open"]


def test_four_proposals_at_the_same_time_give_no_card_and_no_open_row(
    client: TestClient,
) -> None:
    seed(client, [40, 50, 2, 3])
    out = _parallel(
        client,
        "Archive all false positive and benign investigations of the last 90 days, weak ones too",
        [
            bulk_call(verb="archive", item_types=["investigation"], verdicts=["false_positive"]),
            bulk_call(verb="archive", item_types=["investigation"], verdicts=["benign"]),
            bulk_call(
                verb="archive", item_types=["investigation"], verdicts=["false_positive", "benign"]
            ),
            bulk_call(
                verb="archive",
                item_types=["investigation"],
                verdicts=["false_positive", "benign"],
                include_weak=True,
            ),
        ],
    )
    assert "action_proposals" not in out["meta"], out
    assert not [r for r in rows(client) if r.state == "open"]


def test_control_one_proposal_with_the_same_lock_gives_one_card(client: TestClient) -> None:
    seed(client, [40, 50, 2, 3])
    call = bulk_call(verb="archive", item_types=["investigation"], verdicts=["false_positive"])
    out = _parallel(
        client, "Archive all false positive investigations older than 30 days", [call, call]
    )
    refs = out["meta"]["action_proposals"]
    assert len(refs) == 1
    assert {r.id for r in rows(client) if r.state == "open"} == {refs[0]["id"]}


# ── a refused bulk proposal ends no card ──────────────────────────────────────


def test_a_refused_bulk_proposal_keeps_the_open_card_of_an_earlier_turn(
    client: TestClient,
) -> None:
    seed(client, [40, 50, 2])
    ref = card(
        client,
        "Archive the investigations older than 30 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )
    out = turn(
        client,
        "Archive the investigations older than 900 days",
        [bulk_call(verb="archive", item_types=["investigation"])],
    )
    assert out["answers"][0] == {
        "recorded": False,
        "reason": "no_targets",
        "say": propose_mod.REFUSAL_WORDS["no_targets"],
        "hint": propose_mod.HINTS["no_targets"],
    }
    assert proposal(client, ref["id"]).state == "open"
    # The control: a recorded proposal of a later turn ends the earlier card.
    newer = card(
        client,
        "Archive the investigations older than 45 days",
        bulk_call(verb="archive", item_types=["investigation"]),
    )
    assert proposal(client, ref["id"]).state == "superseded"
    assert proposal(client, newer["id"]).state == "open"


# ── a huge window and a gate that raises ──────────────────────────────────────


@pytest.mark.parametrize(
    "question",
    [
        "Archive the investigations older than 3000 years",
        "Archive all the investigations before 1960-01-01",
    ],
)
def test_a_window_before_1970_is_a_refusal_with_its_record(
    client: TestClient, question: str
) -> None:
    seed(client, [40])
    out = turn(client, question, [bulk_call(verb="archive", item_types=["investigation"])])
    assert out["answers"][0]["recorded"] is False
    assert out["answers"][0]["reason"] == "no_targets"
    assert "chat_action_refused" in audit(client).kinds()
    assert rows(client) == []


def test_a_gate_that_raises_is_a_refusal_with_its_record(client: TestClient) -> None:
    seed(client, [40])
    with patch.object(propose_mod, "grounded", side_effect=OverflowError("date value")):
        out = turn(
            client,
            "Archive the investigations older than 30 days",
            [bulk_call(verb="archive", item_types=["investigation"])],
        )
    assert out["answers"][0]["reason"] == "gate_failed"
    assert audit(client).of("chat_action_refused")[-1]["reason"] == "gate_failed"
    assert rows(client) == []
