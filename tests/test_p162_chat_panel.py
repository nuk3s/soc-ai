"""The reads of a chat answer that the grid did not answer (lane chat-panel, HHC-27)."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel
from soc_ai.agent.toolset import untrusted
from soc_ai.webui.chat_turn import _write_partial_answer, run_chat_turn

from tests.test_chat_turn import _ctx, _Finish, _patched, _spec, _state

GRID_DOWN = {
    "error": True,
    "type": "ConnectionError",
    "reason": "grid_unavailable",
    "message": "The Security Onion grid did not answer this query.",
}
REJECTED = {"error": True, "type": "GridQueryRejectedError", "reason": "query_rejected"}
NO_HIT = {"total": 0, "hits": []}
DUPLICATE = {"duplicate_call": True, "tool_name": "t_query_events_oql", "args": {}, "hint": "Same."}

Call = tuple[str, dict[str, Any], Any]


def _log(*calls: Call) -> list[ModelMessage]:
    """The message log of a turn that made ``calls``: tool, arguments, result."""
    log: list[ModelMessage] = []
    for n, (tool, args, result) in enumerate(calls):
        call_id = f"call-{n}"
        log.append(ModelResponse(parts=[ToolCallPart(tool, args, tool_call_id=call_id)]))
        log.append(
            ModelRequest(parts=[ToolReturnPart(tool, untrusted(result), tool_call_id=call_id)])
        )
    return log


class _Run:
    def __init__(self, text: str, log: list[ModelMessage]) -> None:
        self.output = text
        self._log = log

    def all_messages(self) -> list[ModelMessage]:
        return self._log


async def _turn(*runs: _Run) -> dict[str, Any]:
    """The meta that one turn stores. More than one run: the later ones correct the answer."""
    from soc_ai.webui.chat_turn import TurnInputs

    state = _state(chat_regrounding_attempts=len(runs) - 1)
    left = list(runs)

    class _Agent:
        async def run(self, prompt: str) -> _Run:
            return left.pop(0)

    async def prepare() -> TurnInputs:
        return TurnInputs(
            ctx=_ctx(state),
            seed_context="",
            question="Which alerts did srv-web-02 raise?",
            build_agent=lambda *_a, **_k: _Agent(),
        )

    finish = _Finish()
    with _patched():
        await run_chat_turn(state, _spec(prepare=prepare, finish=finish))
    assert finish.last["status"] == "done", finish.last
    assert not left
    return finish.last["meta"]


OQL = "t_query_events_oql"


async def test_a_read_that_the_grid_did_not_answer_is_stored() -> None:
    meta = await _turn(_Run("No record.", _log((OQL, {"q": "a"}, GRID_DOWN))))
    assert meta["failed_tools"] == [OQL]
    assert meta["tools"] == [OQL]


@pytest.mark.parametrize(
    "result",
    [
        # A tool that catches its own exception states the class and no reason.
        {"error": True, "type": "ConnectionTimeout", "message": "Connection timed out"},
        # A list of the chat states the reason of the route in ``error``.
        {"error": "grid_unavailable", "hint": "The grid did not answer.", "status": 503},
    ],
)
async def test_each_form_of_a_grid_failure_counts(result: dict[str, Any]) -> None:
    meta = await _turn(_Run("No record.", _log(("t_field_values", {"f": "a"}, result))))
    assert meta["failed_tools"] == ["t_field_values"]


@pytest.mark.parametrize(
    "result",
    [
        NO_HIT,
        # The grid answered: the query was wrong.
        REJECTED,
        # Another service failed. The line names the grid.
        {"error": "greynoise HTTP 500", "ip": "192.0.2.10"},
        # A grid document with a field ``error`` of its own.
        {"@timestamp": "2026-12-01T00:00:00Z", "error": True, "type": "ConnectionError"},
    ],
)
async def test_another_result_is_no_failure_of_the_grid(result: dict[str, Any]) -> None:
    meta = await _turn(_Run("No record.", _log((OQL, {"q": "a"}, result))))
    assert "failed_tools" not in meta


async def test_a_failed_call_counts_one_time() -> None:
    meta = await _turn(
        _Run(
            "No record.",
            _log((OQL, {"q": "a"}, GRID_DOWN), (OQL, {"q": "a"}, DUPLICATE)),
        )
    )
    assert meta["failed_tools"] == [OQL]
    # Two queries that failed are two failures.
    meta = await _turn(
        _Run("No record.", _log((OQL, {"q": "a"}, GRID_DOWN), (OQL, {"q": "b"}, GRID_DOWN)))
    )
    assert meta["failed_tools"] == [OQL, OQL]


async def test_the_same_call_that_succeeded_later_is_no_failure() -> None:
    meta = await _turn(
        _Run("No record.", _log((OQL, {"q": "a"}, GRID_DOWN), (OQL, {"q": "a"}, NO_HIT)))
    )
    assert "failed_tools" not in meta


async def test_a_corrected_answer_keeps_the_failure_of_the_first_attempt() -> None:
    # The second attempt asks the same query. soc-ai does not send it again, so
    # its result names no failure, and the answer still lacks the data.
    first = _Run("The host 192.0.2.77 did it.", _log((OQL, {"q": "a"}, GRID_DOWN)))
    second = _Run("No record.", _log((OQL, {"q": "a"}, DUPLICATE)))
    meta = await _turn(first, second)
    assert meta["regrounding_attempts"] == 1
    assert meta["failed_tools"] == [OQL]


async def test_a_partial_answer_stores_the_failed_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[TextPart("No record.")])

    monkeypatch.setattr(
        "soc_ai.webui.chat_turn.build_investigator_model", lambda _s: FunctionModel(answer)
    )
    done = await _write_partial_answer(
        MagicMock(),
        _spec(prepare=None, finish=None),
        guard=None,
        gathered=_log((OQL, {"q": "a"}, GRID_DOWN), (OQL, {"q": "b"}, NO_HIT)),
    )
    assert done is not None
    assert done[1]["partial"] is True
    assert done[1]["failed_tools"] == [OQL]
