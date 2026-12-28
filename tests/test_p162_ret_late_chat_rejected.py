"""The queries of a chat answer that the grid rejected (HHC-27).

The grid answered "this query is wrong", and no later query repaired it. The
answer can then say "no record", and the footer named the query as a whole read.
"""

from __future__ import annotations

from types import SimpleNamespace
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
from soc_ai.api.webui import _timeline, routes_hunts
from soc_ai.webui.chat_turn import _write_partial_answer

from tests.test_chat_turn import _spec
from tests.test_p162_chat_panel import (
    DUPLICATE,
    GRID_DOWN,
    NO_HIT,
    OQL,
    REJECTED,
    _log,
    _Run,
    _turn,
)

_A, _B = {"q": "a"}, {"q": "b"}


async def _rejected(*runs: Any) -> tuple[Any, Any]:
    meta = await _turn(*(_Run("No record.", log) for log in runs))
    return meta.get("rejected_tools"), meta.get("failed_tools")


@pytest.mark.parametrize(
    "result",
    [REJECTED, {"error": "query_rejected", "hint": "The filter is wrong.", "status": 400}],
    ids=["read-tool", "list-of-the-chat"],
)
async def test_a_rejected_query_is_stored_apart(result: dict[str, Any]) -> None:
    assert await _rejected(_log((OQL, _A, result))) == ([OQL], None)


async def test_a_rejected_query_counts_one_time() -> None:
    log = _log((OQL, _A, REJECTED), (OQL, _A, DUPLICATE), (OQL, _B, REJECTED))
    assert await _rejected(log) == ([OQL, OQL], None)


async def test_control_a_later_answer_of_the_same_tool_repairs_it() -> None:
    assert await _rejected(_log((OQL, _A, REJECTED), (OQL, _B, NO_HIT))) == (None, None)


@pytest.mark.parametrize(
    "later",
    [
        ("t_field_values", {"f": "a"}, NO_HIT),
        (OQL, _A, DUPLICATE),
        (OQL, _B, {"error": "refused", "hint": "No."}),
    ],
    ids=["another-tool", "duplicate", "refusal"],
)
async def test_a_result_that_is_no_answer_of_the_tool_repairs_nothing(later: Any) -> None:
    assert await _rejected(_log((OQL, _A, REJECTED), later)) == ([OQL], None)


@pytest.mark.parametrize("order", [(REJECTED, NO_HIT), (NO_HIT, REJECTED)])
async def test_a_query_of_the_same_step_repairs_nothing(order: tuple[Any, Any]) -> None:
    """The model wrote the two queries together, so neither one corrects the other."""
    calls: list[ModelMessage] = [
        ModelResponse(
            parts=[
                ToolCallPart(OQL, _A, tool_call_id="one"),
                ToolCallPart(OQL, _B, tool_call_id="two"),
            ]
        ),
        ModelRequest(
            parts=[
                ToolReturnPart(OQL, untrusted(order[0]), tool_call_id="one"),
                ToolReturnPart(OQL, untrusted(order[1]), tool_call_id="two"),
            ]
        ),
    ]
    assert await _rejected(calls) == ([OQL], None)


async def test_control_a_grid_that_is_down_keeps_its_own_key() -> None:
    assert await _rejected(_log((OQL, _A, GRID_DOWN))) == (None, [OQL])
    both = _log((OQL, _A, REJECTED), (OQL, _B, GRID_DOWN))
    assert await _rejected(both) == ([OQL], [OQL])


async def test_a_corrected_answer_keeps_the_rejected_query_of_the_first_attempt() -> None:
    first = _Run("The host 192.0.2.77 did it.", _log((OQL, _A, REJECTED)))
    kept = await _turn(first, _Run("No record.", _log((OQL, _A, DUPLICATE))))
    assert (kept["regrounding_attempts"], kept["rejected_tools"]) == (1, [OQL])
    first = _Run("The host 192.0.2.77 did it.", _log((OQL, _A, REJECTED)))
    repaired = await _turn(first, _Run("No record.", _log((OQL, _B, NO_HIT))))
    assert "rejected_tools" not in repaired


async def test_a_partial_answer_stores_the_rejected_query(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(_messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[TextPart("No record.")])

    monkeypatch.setattr(
        "soc_ai.webui.chat_turn.build_investigator_model", lambda _s: FunctionModel(answer)
    )
    done = await _write_partial_answer(
        MagicMock(),
        _spec(prepare=None, finish=None),
        guard=None,
        gathered=_log(("t_field_values", {"f": "a"}, NO_HIT), (OQL, _A, REJECTED)),
    )
    assert done is not None
    assert done[1]["rejected_tools"] == [OQL]


@pytest.mark.parametrize(
    ("meta", "rejected"),
    [
        ({"tools": ["t_x"], "rejected_tools": ["t_x", "t_x"]}, ["t_x", "t_x"]),
        ({"rejected_tools": []}, None),
        ({"tools": ["t_x"], "failed_tools": ["t_x"]}, None),
        ({"rejected_tools": "t_x"}, None),
        (None, None),
    ],
)
def test_each_chat_sends_the_rejected_queries(meta: Any, rejected: list[str] | None) -> None:
    row: Any = SimpleNamespace(id=1, role="assistant", content="An answer.", meta=meta)
    assert _timeline._chat_msg_out(row).rejectedTools == rejected
    event: Any = SimpleNamespace(kind="chat", payload={"content": "An answer.", "meta": meta})
    assert routes_hunts._hunt_chat_msg_out(event).rejectedTools == rejected
