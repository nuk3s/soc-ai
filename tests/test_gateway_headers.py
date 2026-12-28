"""A model request carries no data about the soc-ai host in its headers (panel 1.6.2, L12).

The OpenAI SDK adds the OS, the CPU type, the Python version and its own
version to each request (``x-stainless-*``). pydantic-ai and httpx write their
versions into the User-Agent. The tests capture each kind of gateway call with
a mock transport and read the headers that would leave. No request leaves the
process.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from pydantic_ai import Agent
from soc_ai.agent._gateway_retry import RetryingAsyncTransport
from soc_ai.agent.context_budget import _fetch_window
from soc_ai.agent.models import build_investigator_model
from soc_ai.config import Settings
from soc_ai.eval.oracle_client import call_oracle
from soc_ai.oracle.client import _build_oracle_model, _call_oracle_raw
from soc_ai.rag.runbook_embeddings import embed_texts, rerank_scores
from soc_ai.webui import probes
from soc_ai.webui.autotriage import probe_gateway

from tests.conftest import _base_settings_kwargs

_KEY = "test-gateway-key"
# A retry count and a timeout. Neither one says anything about the host.
_KEPT = {"x-stainless-retry-count", "x-stainless-read-timeout"}

_COMPLETION = {
    "id": "c1",
    "object": "chat.completion",
    "created": 0,
    "model": "analyst",
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "ok"},
            "finish_reason": "stop",
        }
    ],
}


def _settings() -> Settings:
    kwargs = _base_settings_kwargs()
    kwargs["litellm_base_url"] = "http://gw.example.com:4000"
    kwargs["litellm_api_key"] = SecretStr(_KEY)
    return Settings(**kwargs)


def _answer(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if path.endswith("/embeddings"):
        return httpx.Response(200, json={"data": [{"index": 0, "embedding": [0.1, 0.2]}]})
    if path.endswith("/rerank"):
        return httpx.Response(200, json={"results": [{"index": 0, "relevance_score": 0.5}]})
    if path.endswith(("/models", "/model/info")):
        return httpx.Response(200, json={"data": []})
    return httpx.Response(200, json=_COMPLETION)


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    """Route every httpx client through a mock transport and keep each request.

    The event hooks of the client stay, because the headers are their work.
    """
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _answer(request)

    def routed(real: type[Any]) -> type[Any]:
        class _Client(real):  # type: ignore[misc]
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                kwargs.pop("verify", None)
                kwargs["transport"] = httpx.MockTransport(handler)
                super().__init__(*args, **kwargs)

        return _Client

    monkeypatch.setattr(httpx, "AsyncClient", routed(httpx.AsyncClient))
    monkeypatch.setattr(httpx, "Client", routed(httpx.Client))
    return seen


def _assert_no_host_data(request: httpx.Request) -> None:
    sdk = {name for name in request.headers if name.startswith("x-stainless-")}
    assert sdk <= _KEPT, f"the SDK headers {sorted(sdk - _KEPT)} left with the request"
    assert request.headers.get_list("user-agent") == ["soc-ai"]


async def _no_op(_request: httpx.Request) -> None:
    return None


@pytest.mark.parametrize(
    "build",
    [
        pytest.param(build_investigator_model, id="investigator"),
        pytest.param(lambda s: _build_oracle_model(s, _no_op)[0], id="oracle-tool-loop"),
        pytest.param(lambda s: probes._build_probe_model(s)[0], id="fitness-probe"),
    ],
)
async def test_an_agent_call_carries_no_host_data(
    build: Callable[[Settings], Any], sent: list[httpx.Request]
) -> None:
    """pydantic-ai sets its User-Agent for each request, so a real Agent makes the call."""
    result = await Agent(build(_settings())).run("hello")
    assert result.output == "ok"
    (request,) = sent
    _assert_no_host_data(request)
    assert request.headers["authorization"] == f"Bearer {_KEY}"
    # The two headers about the call stay, so the filter is not a blanket cut.
    assert request.headers["x-stainless-retry-count"] == "0"


async def test_the_residue_hook_reads_the_final_request() -> None:
    """The Oracle check runs last, so it sees the headers that leave."""
    checked: list[dict[str, str]] = []

    async def residue_hook(request: httpx.Request) -> None:
        checked.append(dict(request.headers))

    left: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        left.append(dict(request.headers))
        return _answer(request)

    model, client = _build_oracle_model(
        _settings(), residue_hook, transport=httpx.MockTransport(handler)
    )
    await Agent(model).run("hello")
    await client.aclose()
    assert checked == left
    assert checked[0]["user-agent"] == "soc-ai"


async def test_a_retried_request_carries_no_host_data(monkeypatch: pytest.MonkeyPatch) -> None:
    """The transport sends a request again after a 503. Each copy is clean."""
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(503) if len(sent) == 1 else _answer(request)

    def transport(**_kwargs: Any) -> RetryingAsyncTransport:
        return RetryingAsyncTransport(
            max_retries=1, base_delay_s=0.0, inner=httpx.MockTransport(handler)
        )

    monkeypatch.setattr("soc_ai.agent.models.RetryingAsyncTransport", transport)
    await Agent(build_investigator_model(_settings())).run("hello")
    assert len(sent) == 2
    for request in sent:
        _assert_no_host_data(request)


def _eval_oracle(settings: Settings) -> Any:
    return call_oracle(
        base_url=str(settings.litellm_base_url),
        api_key=_KEY,
        verify_ssl=False,
        model="oracle",
        max_tokens=16,
        system_prompt="system",
        user_message="hello",
    )


@pytest.mark.parametrize(
    ("call", "path"),
    [
        pytest.param(
            lambda s: _call_oracle_raw("hello", settings=s),
            "/v1/chat/completions",
            id="oracle-single-call",
        ),
        pytest.param(probe_gateway, "/v1/chat/completions", id="gateway-ping"),
        pytest.param(lambda s: embed_texts(["hello"], settings=s), "/v1/embeddings", id="embed"),
        pytest.param(
            lambda s: rerank_scores("hello", ["text"], settings=s), "/rerank", id="rerank"
        ),
        pytest.param(probes.list_gateway_models, "/v1/models", id="model-list"),
        pytest.param(
            lambda s: _fetch_window(s, "http://gw.example.com:4000", "analyst"),
            "/model/info",
            id="model-window",
        ),
        pytest.param(_eval_oracle, "/v1/chat/completions", id="eval-oracle"),
    ],
)
async def test_a_plain_gateway_call_names_soc_ai_only(
    call: Callable[[Settings], Awaitable[Any] | Any], path: str, sent: list[httpx.Request]
) -> None:
    answer = call(_settings())
    if inspect.isawaitable(answer):
        await answer
    (request,) = sent
    assert request.url.path == path
    _assert_no_host_data(request)
    assert request.headers["authorization"] == f"Bearer {_KEY}"


async def test_the_reachability_check_names_soc_ai_only(sent: list[httpx.Request]) -> None:
    """The check before a model battery sends no key, and also no library version."""
    assert await probes.gateway_unreachable(_settings()) is None
    (request,) = sent
    _assert_no_host_data(request)
    assert "authorization" not in request.headers


@pytest.mark.parametrize("key", [None, SecretStr("")])
async def test_a_gateway_with_no_key_also_sees_soc_ai_only(
    key: SecretStr | None, sent: list[httpx.Request]
) -> None:
    settings = _settings().model_copy(update={"litellm_api_key": key})
    await probes.list_gateway_models(settings)
    await _fetch_window(settings, "http://gw.example.com:4000", "analyst")
    await embed_texts(["hello"], settings=settings)
    assert len(sent) == 3
    for request in sent:
        _assert_no_host_data(request)
        assert "authorization" not in request.headers
