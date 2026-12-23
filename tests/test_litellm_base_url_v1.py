"""The gateway base URL gives one /v1 in each final address.

Every client appends ``/v1`` to ``litellm_base_url``. setup.sh offered
``https://openrouter.ai/api/v1`` as the default of the cloud route, so each
chat call went to ``/api/v1/v1/chat/completions`` and each probe to
``/api/v1/v1/models`` (cloud review 3, I2). Settings now drops one trailing
``/v1``, so a base with and without the suffix gives the same final address.
A ``/v1`` segment inside the path stays.

The tests capture each request with a mock transport. No request leaves the
process.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
from soc_ai.agent.models import _build_provider
from soc_ai.config import Settings
from soc_ai.webui import probes

from tests.conftest import _base_settings_kwargs

# (the base as the operator writes it, the chat address, the model list address)
CASES = [
    (
        "https://gw.example.com/api",
        "https://gw.example.com/api/v1/chat/completions",
        "https://gw.example.com/api/v1/models",
    ),
    (
        "https://gw.example.com/api/",
        "https://gw.example.com/api/v1/chat/completions",
        "https://gw.example.com/api/v1/models",
    ),
    (
        "https://gw.example.com/api/v1",
        "https://gw.example.com/api/v1/chat/completions",
        "https://gw.example.com/api/v1/models",
    ),
    (
        "https://gw.example.com/api/v1/",
        "https://gw.example.com/api/v1/chat/completions",
        "https://gw.example.com/api/v1/models",
    ),
    (
        "http://localhost:4000",
        "http://localhost:4000/v1/chat/completions",
        "http://localhost:4000/v1/models",
    ),
    (
        "http://localhost:4000/v1",
        "http://localhost:4000/v1/chat/completions",
        "http://localhost:4000/v1/models",
    ),
    (
        "https://gw.example.com/v1/tenant",
        "https://gw.example.com/v1/tenant/v1/chat/completions",
        "https://gw.example.com/v1/tenant/v1/models",
    ),
    (
        "https://gw.example.com/v10",
        "https://gw.example.com/v10/v1/chat/completions",
        "https://gw.example.com/v10/v1/models",
    ),
]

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


def _settings(base: str) -> Settings:
    kwargs = _base_settings_kwargs()
    kwargs["litellm_base_url"] = base
    return Settings(**kwargs)


def _capture(monkeypatch: pytest.MonkeyPatch, body: dict[str, Any]) -> list[str]:
    """Route every httpx.AsyncClient through a mock transport and log each URL."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json=body)

    real_client = httpx.AsyncClient

    class _Client(real_client):  # type: ignore[misc, valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            kwargs.pop("verify", None)
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _Client)
    return seen


@pytest.mark.parametrize(("base", "chat", "_models"), CASES)
async def test_the_model_client_sends_the_chat_call_to_one_v1(
    base: str, chat: str, _models: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _capture(monkeypatch, _COMPLETION)
    provider = _build_provider(_settings(base))
    await provider.client.chat.completions.create(
        model="analyst", messages=[{"role": "user", "content": "hello"}]
    )
    assert seen == [chat]


@pytest.mark.parametrize(("base", "_chat", "models"), CASES)
async def test_the_probe_lists_the_models_at_one_v1(
    base: str, _chat: str, models: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _capture(monkeypatch, {"data": [{"id": "analyst"}]})
    ids, error = await probes.list_gateway_models(_settings(base))
    assert error is None
    assert ids == ["analyst"]
    assert seen == [models]


def test_a_console_override_drops_the_trailing_v1_too() -> None:
    """A console override reaches Settings through setattr, with validate_assignment."""
    settings = _settings("http://localhost:4000")
    settings.litellm_base_url = "https://gw.example.com/api/v1/"  # type: ignore[assignment]
    assert str(settings.litellm_base_url) == "https://gw.example.com/api"


def test_the_drop_logs_one_warning_for_each_base(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger="soc_ai.config")
    _settings("https://gw-once.example.com/api/v1")
    _settings("https://gw-once.example.com/api/v1")
    lines = [r.getMessage() for r in caplog.records if "gw-once.example.com" in r.getMessage()]
    assert lines == [
        "LITELLM_BASE_URL ends in /v1. soc-ai adds /v1 to each call, "
        "so it uses https://gw-once.example.com/api."
    ]


def test_the_warning_holds_no_user_and_no_password(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger="soc_ai.config")
    settings = _settings("http://svc:changeme@gw.example.com/v1")
    lines = [r.getMessage() for r in caplog.records if "LITELLM_BASE_URL" in r.getMessage()]
    assert lines == [
        "LITELLM_BASE_URL ends in /v1. soc-ai adds /v1 to each call, "
        "so it uses http://gw.example.com."
    ]
    assert "changeme" not in caplog.text
    # The calls keep the user and the password.
    assert "svc:changeme@" in str(settings.litellm_base_url)


def test_the_warning_keeps_the_port_of_the_gateway(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger="soc_ai.config")
    _settings("http://svc:changeme@gw-port.example.com:4000/api/v1")
    assert "so it uses http://gw-port.example.com:4000/api." in caplog.text


def test_a_base_with_no_trailing_v1_logs_nothing(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger="soc_ai.config")
    _settings("https://gw-quiet.example.com/v1/tenant")
    assert not [r for r in caplog.records if "LITELLM_BASE_URL" in r.getMessage()]


def test_a_gateway_under_a_v1_root_path_takes_the_base_with_v1_v1() -> None:
    """Review of item 4, R-14: .env.example tells such a gateway to write /v1/v1.

    The drop removes one /v1, so the base keeps the root path and each client
    adds its own /v1 after it.
    """
    from soc_ai.config import Settings

    settings = Settings(
        **{**_base_settings_kwargs(), "litellm_base_url": "http://gw.example/v1/v1"}
    )
    assert str(settings.litellm_base_url).rstrip("/") == "http://gw.example/v1"
    env = " ".join((Path(__file__).resolve().parents[1] / ".env.example").read_text().split())
    assert "write the base with /v1/v1" in env
