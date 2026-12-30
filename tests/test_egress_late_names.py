"""A name that soc-ai learns during the work is replaced in each later request (M18).

The redaction runs when a text is composed, and the model client sends the whole
message log again with each request. A name that a tool result taught the guard
at request 2 stood in clear in the question, the objective and the earlier
results of each later request. The analyst model now carries a wrapper that
replaces the learned names in a copy of the log before each request.

The end-to-end tests read the request bodies through the fake model server of
``test_egress_field_redaction``.
"""

from __future__ import annotations

import json
import re
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic_ai import Agent
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    RetryPromptPart,
    SystemPromptPart,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel
from soc_ai.agent.chat_agent import CHAT_PROMPTS
from soc_ai.agent.context import InvestigationContext
from soc_ai.agent.egress_guard import EgressGuard
from soc_ai.agent.prompts import oql_primer_block
from soc_ai.config import Settings

from tests.scaling import LINEAR_BOUND, SCALE_STEP, cpu_seconds, scaling
from tests.test_egress_field_redaction import (
    HOST,
    USER,
    _assert_bodies_clean,
    _FakeModelServer,
    _guard,
    _RawTool,
)


def _with_tool_result(bodies: list[str]) -> list[str]:
    """The bodies that carry a tool result. The first request can hold the typed name."""
    out = [b for b in bodies if any(m["role"] == "tool" for m in json.loads(b)["messages"])]
    assert len(out) >= 2, "fewer than two requests carried a tool result"
    return out


def _ctx(settings: Settings, guard: EgressGuard | None = None) -> InvestigationContext:
    ctx = InvestigationContext(settings=settings, auth=AsyncMock(), elastic=AsyncMock())
    ctx.egress_guard = guard
    return ctx


# ---------------------------------------------------------------------------
# End to end: a hunt, a chat turn, an investigation loop, a swarm worker
# ---------------------------------------------------------------------------


async def _hunt_bodies(settings: Settings, objective: str) -> list[str]:
    from soc_ai.api import hunt_runner

    server = _FakeModelServer()
    with (
        patch("soc_ai.agent.models._build_provider", lambda _s: server.provider()),
        patch("soc_ai.agent.toolset.get_event_raw", _RawTool()),
        patch.object(hunt_runner, "inventory_prompt_block", AsyncMock(return_value="")),
    ):
        events = [ev async for ev in hunt_runner.run_hunt(_ctx(settings), objective=objective)]
    assert "error" not in [e.kind for e in events], events[-1].payload
    return server.bodies


@pytest.mark.parametrize("strict", [False, True])
async def test_a_hunt_objective_name_leaves_no_later_request(
    settings_kratos: Settings, strict: bool
) -> None:
    settings_kratos.analyst_cloud_redaction = True
    settings_kratos.analyst_redaction_fail_closed = strict
    bodies = await _hunt_bodies(settings_kratos, f"What did {USER} do on {HOST}?")
    _assert_bodies_clean(_with_tool_result(bodies))
    # The name stood in the system prompt and in the user message.
    messages = json.loads(bodies[-1])["messages"]
    assert re.search(r"What did USER_\d+ do on HOST_\d+\?", messages[0]["content"])
    assert re.search(r"What did USER_\d+ do on HOST_\d+\?", messages[1]["content"])


async def test_a_hunt_keeps_its_static_prompt_when_a_user_has_the_name_of_a_field(
    settings_kratos: Settings,
) -> None:
    """A user named ``source`` turned ``source.ip`` of the query guide into ``USER_01.ip``."""
    settings_kratos.analyst_cloud_redaction = True
    result = {"hits": [{"user.name": "source"}, {"user.name": "user"}], "total": 2}
    with patch.object(_RawTool, "__call__", AsyncMock(return_value=result)):
        bodies = await _hunt_bodies(settings_kratos, "Read the logons of source")
    first, last = (json.loads(b)["messages"][0]["content"] for b in (bodies[0], bodies[-1]))
    assert "Read the logons of source" in first
    assert re.search(r"Read the logons of USER_\d+", last)
    primer = oql_primer_block(flavor="hunt")
    assert "source.ip" in primer and "user.name" in primer
    assert primer in last
    # Only the objective differs.
    assert re.sub(r"Read the logons of USER_\d+", "Read the logons of source", last) == first


async def _chat_bodies(
    settings: Settings, question: str, seed: str = "A quiet day.", **inputs: Any
) -> list[str]:
    from soc_ai.webui.chat_turn import ChatTurnSpec, TurnInputs, run_chat_turn

    server = _FakeModelServer()
    ctx = _ctx(settings)
    finished: list[tuple[str, str]] = []

    async def _finish(*, content: str, status: str, meta: Any) -> None:
        finished.append((status, content))

    async def _prepare() -> TurnInputs:
        return TurnInputs(ctx=ctx, seed_context=seed, question=question, **inputs)

    state = MagicMock()
    state.settings = settings
    state.db_sessionmaker = None
    spec = ChatTurnSpec(row_id=1, label="chat", timeout_s=30, finish=_finish, prepare=_prepare)
    with (
        patch("soc_ai.agent.models._build_provider", lambda _s: server.provider()),
        patch("soc_ai.agent.toolset.get_event_raw", _RawTool()),
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
    ):
        await run_chat_turn(state, spec)
    assert finished and finished[-1][0] == "done", finished
    return server.bodies


async def test_a_chat_question_name_leaves_no_later_request(settings_kratos: Settings) -> None:
    settings_kratos.analyst_cloud_redaction = True
    bodies = await _chat_bodies(
        settings_kratos, f"What do we know about user {USER}?", seed=f"Notes on {USER}."
    )
    _assert_bodies_clean(_with_tool_result(bodies))
    messages = json.loads(bodies[-1])["messages"]
    assert re.search(r"Notes on USER_\d+\.", messages[0]["content"])
    assert re.search(r"about user USER_\d+\?", messages[1]["content"])
    assert oql_primer_block(flavor="triage") in messages[0]["content"]


async def test_a_chat_keeps_its_static_prompt_when_a_user_has_the_name_of_a_field(
    settings_kratos: Settings,
) -> None:
    settings_kratos.analyst_cloud_redaction = True
    result = {"hits": [{"user.name": "alert"}], "total": 1}
    with patch.object(_RawTool, "__call__", AsyncMock(return_value=result)):
        bodies = await _chat_bodies(settings_kratos, "Who is alert?")
    first, last = (json.loads(b)["messages"] for b in (bodies[0], bodies[-1]))
    assert first[0] == last[0]
    assert "alert" in last[0]["content"]
    assert re.search(r"Who is USER_\d+\?", last[1]["content"])


@pytest.mark.parametrize("seed_user", [None, "verdict"])
@pytest.mark.parametrize("shape", sorted(CHAT_PROMPTS))
async def test_each_chat_prompt_keeps_its_static_text_as_the_first_request_sent_it(
    settings_kratos: Settings, shape: str, seed_user: str | None
) -> None:
    """The pass over the whole prompt changes the template before it leaves.

    Three templates hold a private address in an example, and a name of the seed
    can be a word of each one. The raw template then stands nowhere in the
    prompt, and a late user named ``investigation`` broke the action
    ``investigation.reinvestigate``.
    """
    settings_kratos.analyst_cloud_redaction = True
    late = ["investigation", "query", "dns", "lead", "hunt", "alert"]
    result = {"hits": [{"user.name": name} for name in late], "total": len(late)}
    seed = "Notes on investigation."
    with patch.object(_RawTool, "__call__", AsyncMock(return_value=result)):
        bodies = await _chat_bodies(
            settings_kratos,
            "Who is investigation?",
            seed=seed,
            system_prompt=CHAT_PROMPTS[shape],
            egress_seed={"user": {"name": seed_user}} if seed_user else None,
        )
    first, last = (json.loads(b)["messages"][0]["content"] for b in (bodies[0], bodies[-1]))
    assert seed in first
    assert ("USER_01" in first) is (seed_user is not None)
    assert re.search(r"Notes on USER_\d+\.", last)
    # Only the data block differs.
    assert re.sub(r"Notes on USER_\d+\.", seed, last) == first


async def test_with_redaction_off_each_request_is_as_before(settings_kratos: Settings) -> None:
    settings_kratos.analyst_cloud_redaction = False
    bodies = await _chat_bodies(settings_kratos, f"What do we know about user {USER}?")
    for body in _with_tool_result(bodies):
        messages = json.loads(body)["messages"]
        assert f"about user {USER}?" in messages[1]["content"]
        assert not re.search(r"\bUSER_\d+\b", json.dumps(messages))


async def _investigator_requests(
    settings: Settings, guard: EgressGuard | None, output_type: Any = None
) -> list[list[ModelMessage]]:
    """The message logs that a tool loop built by ``build_investigator`` sends."""
    from soc_ai.agent.orchestrator import build_investigator

    seen: list[list[ModelMessage]] = []

    def _respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        seen.append(messages)
        if len(seen) == 1:
            return ModelResponse(parts=[ToolCallPart("t_get_event_raw", {"event_id": "evt-1"})])
        return ModelResponse(parts=[TextPart("done")])

    with patch("soc_ai.agent.toolset.get_event_raw", _RawTool()):
        agent = build_investigator(
            FunctionModel(_respond),
            _ctx(settings, guard),
            system_prompt="Query user.name and source.ip.",
            output_type=output_type or str,
        )
        await agent.run(f"Focus on {USER}.")
    return seen


async def test_each_tool_loop_of_the_investigator_builder_replaces_a_late_name(
    settings_kratos: Settings,
) -> None:
    """The one loop, the advocates and the plane workers share this builder."""
    seen = await _investigator_requests(settings_kratos, _guard())
    parts = [p for m in seen[-1] for p in m.parts]
    assert parts[0].content == "Query user.name and source.ip."
    assert re.fullmatch(r"Focus on USER_\d+\.", str(parts[1].content))


async def test_a_swarm_worker_replaces_a_late_name(settings_kratos: Settings) -> None:
    from soc_ai.agent import orchestrator as orch
    from soc_ai.agent.swarm.briefs import Brief
    from soc_ai.agent.swarm.runner import WorkerSpec, run_worker, worker_context

    guard = _guard()
    logs: list[tuple[str, list[ModelMessage]]] = []

    def _respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        closing = "Your tool budget is spent" in (info.instructions or "")
        logs.append(("closer" if closing else "worker", messages))
        if closing:
            args = {
                "claim": "The budget ran out.",
                "evidence": [],
                "counterpoint": "None.",
                "confidence": "none",
                "gaps": [],
            }
            return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, args)])
        call = ToolCallPart("t_get_event_raw", {"event_id": f"evt-{len(logs)}"})
        return ModelResponse(parts=[call])

    model = FunctionModel(_respond)
    events: list[Any] = []

    def _ev(kind: str, payload: dict[str, Any]) -> Any:
        return orch.StepEvent(session_id="s", sequence=len(events), kind=kind, payload=payload)

    with (
        patch("soc_ai.agent.toolset.get_event_raw", _RawTool()),
        patch("soc_ai.agent.orchestrator.build_synthesizer_model", return_value=model),
    ):
        wctx = worker_context(_ctx(settings_kratos, guard), visible_tools=None, tool_allowlist=None)
        agent = orch.build_investigator(
            model, wctx, system_prompt="Worker prompt.", output_type=Brief
        )
        outcome = await run_worker(
            WorkerSpec(
                role="plane_network",
                label="the network worker",
                claim="No claim.",
                agent=agent,
                user_msg=f"Focus on {USER}.",
                tool_calls_limit=2,
                request_limit=5,
            ),
            strategy="planes",
            settings=settings_kratos,
            guard=guard,
            make_ev=_ev,
            emit=events.append,
        )
    assert outcome.status == "limit"
    assert outcome.wrote_brief, outcome.brief.error
    assert [kind for kind, _ in logs].count("closer") == 1
    for _kind, messages in logs[1:]:
        text = "\n".join(str(getattr(p, "content", "")) for m in messages for p in m.parts)
        assert not re.search(rf"\b{USER}\b", text)
        assert re.search(r"Focus on USER_\d+\.", text)


async def test_the_partial_reports_replay_no_late_name(settings_kratos: Settings) -> None:
    """The closing passes replay the log, and the log holds the first request."""
    from soc_ai.agent.orchestrator import _synthesize_partial_triage
    from soc_ai.api.hunt_runner import _synthesize_partial_hunt
    from soc_ai.webui.chat_turn import ChatTurnSpec, _write_partial_answer

    settings_kratos.analyst_cloud_redaction = True
    server = _FakeModelServer()
    server.probes = 2
    guard = _guard()
    result = guard.sanitize_obj({"hits": [{"user.name": USER}]})
    log: list[Any] = [
        ModelRequest(parts=[SystemPromptPart("Static."), UserPromptPart(f"Focus on {USER}.")]),
        ModelResponse(parts=[ToolCallPart("t_get_event_raw", {"event_id": USER}, "c1")]),
        ModelRequest(parts=[ToolReturnPart("t_get_event_raw", result, "c1")]),
    ]
    spec = ChatTurnSpec(
        row_id=1, label="chat", timeout_s=30, finish=AsyncMock(), prepare=AsyncMock()
    )
    with patch("soc_ai.agent.models._build_provider", lambda _s: server.provider()):
        await _synthesize_partial_triage(settings_kratos, guard, log)
        await _synthesize_partial_hunt(
            _ctx(settings_kratos, guard), objective=f"Focus on {USER}", gathered=log
        )
        answer = await _write_partial_answer(settings_kratos, spec, guard=guard, gathered=log)
    assert answer is not None
    assert len(server.bodies) == 3
    _assert_bodies_clean(server.bodies)


# ---------------------------------------------------------------------------
# The relabel
# ---------------------------------------------------------------------------


def _relabelled(guard: EgressGuard, *parts: Any) -> list[Any]:
    out: list[Any] = []
    for part in parts:
        response = isinstance(part, ToolCallPart | TextPart)
        message = ModelResponse(parts=[part]) if response else ModelRequest(parts=[part])
        out.extend(guard.relabel_messages([message])[0].parts)
    return out


def test_an_earlier_tool_result_is_relabelled_after_a_later_one_teaches_the_name() -> None:
    guard = _guard()
    first = guard.sanitize_obj({"rows": [{"note": f"seen: {USER}"}], "by": {USER: 4}})
    assert first["rows"][0]["note"] == f"seen: {USER}"
    label = guard.sanitize_obj({"user": {"name": USER}})["user"]["name"]
    messages: list[Any] = [ModelRequest(parts=[ToolReturnPart("t", first, "c1")])]
    out = guard.relabel_messages(messages)
    assert out[0].parts[0].content == {"rows": [{"note": f"seen: {label}"}], "by": {label: 4}}
    # The log of the agent does not change: the gates and the store read it.
    assert messages[0].parts[0].content["rows"][0]["note"] == f"seen: {USER}"


def test_a_tool_argument_keeps_its_parameter_names() -> None:
    guard = _guard()
    guard.learn({"user": {"name": [USER, "query", "user"]}})
    label = guard.sanitize_obj({"user": {"name": USER}})["user"]["name"]
    args = {"query": f"user.name:{USER}"}
    as_dict, as_json = _relabelled(
        guard, ToolCallPart("t", args, "c1"), ToolCallPart("t", json.dumps(args), "c2")
    )
    assert as_dict.args == {"query": f"user.name:{label}"}
    assert json.loads(as_json.args) == {"query": f"user.name:{label}"}


def test_a_field_name_in_an_earlier_message_stays() -> None:
    """The label of a user named ``source`` broke the queries of the log."""
    guard = _guard()
    guard.learn({"user": {"name": ["source", "user"]}})
    text = 'Query source.ip:192.0.2.7 AND user.name:source, then {"user": 1}. Ask user.'
    (part,) = _relabelled(guard, UserPromptPart(text))
    labels = re.findall(r"USER_\d+", part.content)
    assert part.content == (
        f'Query source.ip:192.0.2.7 AND user.name:{labels[0]}, then {{"user": 1}}. Ask {labels[1]}.'
    )


def test_a_full_name_goes_with_its_domain_after_the_short_name_is_learned() -> None:
    guard = EgressGuard(extra_hosts=(), extra_suffixes=())
    (first,) = _relabelled(guard, UserPromptPart("Is filesrv07.corp.example.com up?"))
    assert "filesrv07" in first.content
    guard.learn({"host": {"name": [HOST, "printsrv.corp.example.com"]}})
    (part,) = _relabelled(guard, UserPromptPart("Is filesrv07.corp.example.com up?"))
    assert re.fullmatch(r"Is HOST_\d+ up\?", part.content)


def test_a_text_that_repeats_a_field_name_takes_linear_time() -> None:
    guard = _guard()
    guard.learn({"user": {"name": "user"}})

    def run(count: int) -> None:
        _relabelled(guard, UserPromptPart("user." * count))

    assert scaling(run, 20_000 // SCALE_STEP, 20_000, rounds=3) < LINEAR_BOUND
    assert cpu_seconds(run, 20_000) < 10


def test_a_name_after_an_escaped_line_break_is_replaced() -> None:
    """The enriched alert stands as JSON text in the middle of a prompt."""
    guard = _guard()
    guard.learn({"user": {"name": USER}})
    text = "The alert: " + json.dumps({"message": f"Account Name:\t\t{USER}\n{USER}"}) + " End."
    (part,) = _relabelled(guard, UserPromptPart(text))
    assert USER not in part.content


def test_an_escaped_line_break_of_a_nested_or_cut_json_text_is_read() -> None:
    guard = _guard()
    guard.learn({"user": {"name": USER}})
    event = {"message": f"Account Name:\t\t{USER}\n{USER}"}
    nested = json.dumps({"message": json.dumps(event)})
    texts = [
        f"The alert: {nested} End.",
        # A payload that is cut has no end, so no parser reads it.
        f"The alert: {json.dumps(event)[:-4]}",
        f"The alert: {json.dumps([event['message']])} End.",
        f"The alert: {event!r} End.",
        # A backslash of the value stands before the tab.
        "The alert: " + json.dumps({"message": f"C:\\\t{USER}"}) + " End.",
    ]
    for part in _relabelled(guard, *(UserPromptPart(t) for t in texts)):
        assert USER not in part.content


@pytest.mark.parametrize(
    "text",
    [
        r"Is C:\tops1 a tool?",
        r"Is C:\new\rops1 a tool?",
        "The alert: " + json.dumps({"path": r"C:\tops1"}) + " End.",
        "The alert: " + json.dumps({"message": json.dumps({"path": r"C:\tops1"})}) + " End.",
    ],
)
def test_a_windows_path_is_no_escaped_line_break(text: str) -> None:
    guard = _guard()
    guard.learn({"user": {"name": "ops1"}})
    (part,) = _relabelled(guard, UserPromptPart(text))
    assert part.content == text


def test_a_retry_prompt_and_an_instruction_are_relabelled() -> None:
    guard = _guard()
    guard.learn({"user": {"name": USER}})
    (retry, text) = _relabelled(guard, RetryPromptPart(f"no field {USER}"), TextPart(f"{USER} ok"))
    assert USER not in str(retry.content)
    assert USER not in text.content
    message = ModelRequest(parts=[], instructions=f"The objective: {USER}")
    assert USER not in str(guard.relabel_messages([message])[0].instructions)


def test_a_retry_prompt_keeps_its_fields_when_a_user_has_the_name_of_one() -> None:
    """The model then still reads which field of its answer is wrong."""
    guard = _guard()
    for name in ("msg", "loc", USER):
        guard.learn({"user": {"name": name}})
    errors: Any = [
        {"type": "missing", "loc": ("a", USER), "msg": f"Field {USER}", "input": {"q": USER}}
    ]
    (retry,) = _relabelled(guard, RetryPromptPart(errors))
    assert [list(e) for e in retry.content] == [["type", "loc", "msg", "input"]]
    assert USER not in str(retry.content)
    assert "Field USER_" in retry.model_response()


def test_a_static_text_stays_and_the_text_around_it_does_not() -> None:
    guard = _guard()
    guard.keep_static("Use zeek and source.ip.\n## The objective\n")
    guard.learn({"host": {"name": "zeek"}, "user": {"name": "source"}})
    (part,) = _relabelled(
        guard, SystemPromptPart("Use zeek and source.ip.\n## The objective\nIs source on zeek?")
    )
    assert part.content.startswith("Use zeek and source.ip.\n## The objective\n")
    assert re.search(r"Is USER_\d+ on HOST_\d+\?$", part.content)


def test_the_model_is_the_same_object_with_no_guard() -> None:
    from soc_ai.agent.guarded_model import GuardedModel, guarded_model

    model = FunctionModel(lambda _m, _i: ModelResponse(parts=[TextPart("ok")]))
    assert guarded_model(model, None) is model
    # A test double of a context holds a mock in the place of the guard.
    assert guarded_model(model, MagicMock()) is model
    wrapped = guarded_model(model, _guard())
    assert isinstance(wrapped, GuardedModel)
    assert wrapped.wrapped is model
    assert wrapped.model_name == model.model_name


def test_the_builder_keeps_the_model_with_the_redaction_off(settings_kratos: Settings) -> None:
    from soc_ai.agent.orchestrator import build_investigator

    model = FunctionModel(lambda _m, _i: ModelResponse(parts=[TextPart("ok")]))
    assert build_investigator(model, _ctx(settings_kratos)).model is model


async def test_a_streamed_request_is_relabelled() -> None:
    from soc_ai.agent.guarded_model import guarded_model

    guard = _guard()
    seen: list[list[ModelMessage]] = []

    async def _stream(messages: list[ModelMessage], _info: AgentInfo) -> Any:
        seen.append(messages)
        yield "ok"

    agent = Agent(guarded_model(FunctionModel(stream_function=_stream), guard))
    guard.learn({"user": {"name": USER}})
    async with agent.run_stream(f"Focus on {USER}") as result:
        assert await result.get_output() == "ok"
    assert USER not in str(seen[0][0].parts[0].content)
