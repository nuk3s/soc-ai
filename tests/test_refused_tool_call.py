"""A tool call that soc-ai refuses leaves a result in the records (P6 of the test harness).

The model can ask for a write by the name of a recommended action. The agent
has no such tool, so the framework answers with a retry prompt and no tool
result. The step then read "running" on a complete investigation. The data is
synthetic.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pydantic_ai import Agent
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from soc_ai.agent.evidence import (
    count_successful_tool_calls,
    recorded_run_retrieved_evidence,
)
from soc_ai.agent.orchestrator import _walk_message
from soc_ai.api.webui._timeline import _build_timeline


async def _run(tool: str, args: dict[str, Any]) -> tuple[list[Any], list[Any]]:
    """The messages of a real agent whose model calls ``tool`` one time, and its events."""

    def model(messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        if len(messages) == 1:
            return ModelResponse(parts=[ToolCallPart(tool, args, tool_call_id="call-1")])
        return ModelResponse(parts=[TextPart("done")])

    agent = Agent(FunctionModel(model), retries=2)

    @agent.tool_plain
    def t_read(count: int) -> dict[str, Any]:
        return {"total": count, "hits": [{"_id": "doc-1"}]}

    result = await agent.run("go")
    events: list[Any] = []

    def factory(kind: str, payload: dict[str, Any]) -> Any:
        return SimpleNamespace(kind=kind, payload=payload, sequence=len(events) + 1)

    for message in result.all_messages():
        async for event in _walk_message(message, factory):
            events.append(event)
    return result.all_messages(), events


@pytest.mark.asyncio
async def test_a_refused_write_has_a_result_and_its_step_reads_refused() -> None:
    messages, events = await _run("ack_alert", {"alert_id": "ev-1"})
    (answer,) = [e for e in events if e.kind == "tool_result"]
    assert answer.payload["tool_call_id"] == "call-1"
    result = answer.payload["result"]
    assert (result["refused"], result["reason"]) == (True, "write_not_allowed")

    timeline, tool_calls, pivots, _oracle = _build_timeline(events, terminal=True)
    (step,) = [s for s in timeline if s.tool == "ack_alert"]
    assert (step.title, step.group) == ("Acknowledge: refused", "Decision")
    assert step.detail.startswith("refused: soc-ai does not let the model write to Security Onion.")
    assert (tool_calls, pivots) == (0, 0)
    # The record is no evidence, live or stored.
    assert count_successful_tool_calls(messages) == 0
    assert not recorded_run_retrieved_evidence([(e.kind, e.payload) for e in events])


@pytest.mark.asyncio
async def test_the_record_of_bad_arguments_quotes_no_argument_of_the_model() -> None:
    """A gate reads the stored results, so an invented value must not stand in one."""
    _messages, events = await _run("t_read", {"count": "invented-value-0001"})
    (answer,) = [e for e in events if e.kind == "tool_result"]
    assert answer.payload["result"]["reason"] == "bad_arguments"
    assert "invented" not in str(answer.payload["result"])


@pytest.mark.asyncio
async def test_control_a_call_that_ran_keeps_its_result() -> None:
    messages, events = await _run("t_read", {"count": 1})
    (answer,) = [e for e in events if e.kind == "tool_result"]
    assert answer.payload["result"]["total"] == 1
    assert count_successful_tool_calls(messages) == 1


@pytest.mark.parametrize(("terminal", "word"), [(True, "no result recorded"), (False, "running")])
def test_a_step_with_no_result_never_reads_running_after_the_end(terminal: bool, word: str) -> None:
    call = SimpleNamespace(
        kind="tool_call",
        sequence=1,
        payload={"tool_name": "ack_alert", "args": {}, "tool_call_id": "call-1"},
    )
    (step,) = _build_timeline([call], terminal=terminal)[0]
    assert step.title == f"Acknowledge: {word}"


@pytest.mark.asyncio
async def test_a_refused_call_is_no_evidence_of_a_hunt() -> None:
    from soc_ai.api import hunt_runner

    messages, _events = await _run("t_read", {"count": "invented-value-0001"})
    gathered: list[Any] = []
    results: list[dict[str, Any]] = []
    from soc_ai.agent.orchestrator import StepEvent

    def factory(kind: str, payload: dict[str, Any]) -> StepEvent:
        return StepEvent(kind=kind, session_id="s", payload=payload, sequence=1)

    for message in messages:
        node = SimpleNamespace(model_response=message)
        async for _ev in hunt_runner._stream_node(node, factory, None, gathered, results):
            pass
    assert results == []


DOCUMENTS: list[dict[str, Any]] = [
    {"_id": "doc-1", "refused": True, "message": "The peer refused the session."},
    {"_id": "doc-1", "refused": True, "reason": "bad_arguments", "message": "x"},
    {"_id": "doc-1", "refused": "true", "error_code": "refused"},
]


@pytest.mark.asyncio
@pytest.mark.parametrize("document", DOCUMENTS)
async def test_a_document_with_a_field_refused_is_evidence_of_a_hunt(
    document: dict[str, Any],
) -> None:
    """pv-backend-5: a raw document has its own fields at the top level of the result."""
    from pydantic_ai.messages import ModelRequest, ToolReturnPart
    from soc_ai.agent.orchestrator import StepEvent
    from soc_ai.api import hunt_runner
    from soc_ai.webui.timeline_labels import _tool_result_title

    def factory(kind: str, payload: dict[str, Any]) -> StepEvent:
        return StepEvent(kind=kind, session_id="s", payload=payload, sequence=1)

    part = ToolReturnPart("t_get_event_raw", document, tool_call_id="call-1")
    node = SimpleNamespace(model_response=ModelRequest(parts=[part]))
    results: list[dict[str, Any]] = []
    async for _ev in hunt_runner._stream_node(node, factory, None, [], results):
        pass
    assert [r["result"] for r in results] == [document]

    events = [
        SimpleNamespace(
            kind=kind,
            sequence=n,
            payload={"tool_name": "t_get_event_raw", "args": {}, "tool_call_id": "call-1", **more},
        )
        for n, (kind, more) in enumerate(
            [("tool_call", {}), ("tool_result", {"result": document})], start=1
        )
    ]
    (step,) = _build_timeline(events, terminal=True)[0]
    assert not step.title.endswith(": refused")
    assert not step.detail.startswith("refused:")
    title = _tool_result_title({"tool_name": "t_get_event_raw", "result": document})
    assert not title.endswith(": refused")


@pytest.mark.parametrize("tool", ["ack_alert", "t_missing", "t_read"])
def test_each_record_of_a_refused_call_holds_the_mark(tool: str) -> None:
    """POSITIVE CONTROL: the mark follows the record that soc-ai writes."""
    from soc_ai.agent.evidence import is_refused_call
    from soc_ai.agent.orchestrator import refused_call_result

    text = "Unknown tool name: x" if tool == "t_missing" else "not valid"
    assert is_refused_call(refused_call_result(tool, text))
