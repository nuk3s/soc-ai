"""The analyst model with the egress guard in front of each request.

The redaction of a prompt runs once, when the prompt is composed. The model
client then sends the whole message log again with each request, so a name that
a later tool result taught the guard stood in clear in the question, the
objective and the earlier results of each later request (finding M18).

:class:`GuardedModel` replaces the learned names in a copy of the log before
each request (:meth:`~soc_ai.agent.egress_guard.EgressGuard.relabel_messages`).
The log of the agent does not change. The gates and the store read that log.

There is no residue check here on purpose. The check would find only what the
replacement skips by design, and it would end a hunt in the middle of its work
with no report. The composed prompts keep their own check.
"""

from __future__ import annotations

import dataclasses
from collections.abc import AsyncGenerator, Iterable
from contextlib import asynccontextmanager
from typing import Any

from pydantic_ai import RunContext
from pydantic_ai.messages import ModelMessage, ModelResponse
from pydantic_ai.models import Model, ModelRequestParameters, StreamedResponse
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.settings import ModelSettings
from pydantic_ai.usage import RequestUsage

from soc_ai.agent.egress_guard import EgressGuard


class GuardedModel(WrapperModel):
    """A model that reads the message log with each learned name replaced."""

    def __init__(self, wrapped: Model, guard: EgressGuard) -> None:
        # Not ``WrapperModel.__init__``: it reads any other object as the name of
        # a model and builds a provider for it. ``wrapped`` is a built model.
        super(WrapperModel, self).__init__()
        self.wrapped = wrapped
        self._guard = guard

    def _outbound(
        self, messages: list[ModelMessage], params: ModelRequestParameters
    ) -> tuple[list[ModelMessage], ModelRequestParameters]:
        """The copy of the log and of the instructions that leaves."""
        relabelled = self._guard.relabel_messages(messages)
        if params.instruction_parts:
            # The client reads the instructions from here, and from the log
            # only when this list is None.
            parts = [
                dataclasses.replace(part, content=self._guard.relabel_prompt(part.content))
                for part in params.instruction_parts
            ]
            params = dataclasses.replace(params, instruction_parts=parts)
        return relabelled, params

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        messages, params = self._outbound(messages, model_request_parameters)
        return await self.wrapped.request(messages, model_settings, params)

    async def count_tokens(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> RequestUsage:
        messages, params = self._outbound(messages, model_request_parameters)
        return await self.wrapped.count_tokens(messages, model_settings, params)

    @asynccontextmanager
    async def request_stream(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
        run_context: RunContext[Any] | None = None,
    ) -> AsyncGenerator[StreamedResponse]:
        messages, params = self._outbound(messages, model_request_parameters)
        async with self.wrapped.request_stream(
            messages, model_settings, params, run_context
        ) as stream:
            yield stream


def guarded_model(model: Model, guard: Any, *, static: Iterable[str] = ()) -> Model:
    """*model* behind *guard*, or *model* itself when there is no guard.

    ``static`` is the version-controlled text of the system prompt or of the
    instructions. The guard leaves it as it is
    (:meth:`~soc_ai.agent.egress_guard.EgressGuard.keep_static`).
    """
    if not isinstance(guard, EgressGuard):
        return model
    guard.keep_static(*static)
    return GuardedModel(model, guard)


def static_text(template: str, field: str) -> list[str]:
    """The text of a prompt *template* around its one placeholder ``{field}``."""
    return template.format(**{field: "\x00"}).split("\x00")


__all__ = ["GuardedModel", "guarded_model", "static_text"]
