"""The limit of an agent run ends as a ``TimeoutError`` at each step of the run."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from anyio import ClosedResourceError
from pydantic_ai import Agent
from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from soc_ai.agent.run_deadline import run_deadline

from tests.loop_clock import pass_time

_LIMIT_S = 300
# The steps of the event loop that the sweep covers. The first model response and
# two tool calls end inside them.
_STEPS = 60


def _endless_agent() -> Any:
    """A real agent that calls one tool again and again."""

    async def _model(_messages: list[Any], _info: AgentInfo) -> ModelResponse:
        await asyncio.sleep(0)
        return ModelResponse(parts=[ToolCallPart(tool_name="t_read", args={})])

    agent: Any = Agent(FunctionModel(_model), output_type=str)

    @agent.tool_plain
    async def t_read() -> str:
        await asyncio.sleep(0)
        return "1 document"

    return agent


async def _end_at(step: int, bound: Any) -> str:
    """The name of the error that leaves ``bound`` when the limit passes at ``step``."""
    entered = asyncio.Event()

    async def _clock() -> None:
        await entered.wait()
        for _ in range(step):
            await asyncio.sleep(0)
        pass_time(_LIMIT_S)

    clock = asyncio.create_task(_clock())
    try:
        async with bound(_LIMIT_S):
            entered.set()
            await _endless_agent().run("q")
    except Exception as error:
        return type(error).__name__
    finally:
        await clock
    return "no error"


def test_the_limit_is_a_timeout_at_each_step_of_the_run() -> None:
    ends = [asyncio.run(_end_at(step, run_deadline)) for step in range(_STEPS)]
    assert ends == ["TimeoutError"] * _STEPS


def test_the_plain_timeout_loses_the_limit_at_some_steps() -> None:
    """The control of the sweep: it reaches the steps that need ``run_deadline``.

    When this fails after an upgrade of pydantic-ai, the library may have repaired
    the fault. ``run_deadline`` can then go."""
    ends = {asyncio.run(_end_at(step, asyncio.timeout)) for step in range(_STEPS)}
    assert ends == {"TimeoutError", "ClosedResourceError"}


async def test_a_closed_stream_before_the_limit_keeps_its_type() -> None:
    with pytest.raises(ClosedResourceError):
        async with run_deadline(_LIMIT_S):
            raise ClosedResourceError


async def _fails_after_the_limit() -> None:
    async with run_deadline(_LIMIT_S):
        pass_time(_LIMIT_S)
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            raise ValueError("real fault") from None


async def test_another_error_after_the_limit_keeps_its_type() -> None:
    with pytest.raises(ValueError, match="real fault"):
        await _fails_after_the_limit()


async def test_a_cancel_from_outside_stays_a_cancel() -> None:
    async def _bounded() -> None:
        async with run_deadline(_LIMIT_S):
            await asyncio.sleep(30)

    task = asyncio.create_task(_bounded())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
