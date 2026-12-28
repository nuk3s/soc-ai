"""A login error with no text of its own names its type (SS-16).

``httpx.ReadError`` often holds an empty text. The setup check then said "Kratos login
flow init failed:" and nothing after the colon.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from soc_ai.config import Settings
from soc_ai.errors import SoAuthError
from soc_ai.so_client import auth as auth_mod


def _client(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, answer: Callable[..., httpx.Response]
) -> Any:
    def make(_settings: Settings) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url="https://so.example", transport=httpx.MockTransport(answer)
        )

    monkeypatch.setattr(auth_mod, "_make_async_client", make)
    return auth_mod.KratosAuth(settings)


@pytest.mark.parametrize(
    ("text", "ending"),
    [
        ("", "ReadError"),
        ("  ", "ReadError"),
        # NEGATIVE CONTROL: an error with a text keeps it.
        ("connection reset by peer", "connection reset by peer"),
    ],
)
async def test_the_start_of_a_login_flow_names_the_error(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch, text: str, ending: str
) -> None:
    def answer(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadError(text)

    client = _client(settings_kratos, monkeypatch, answer)
    with pytest.raises(SoAuthError) as err:
        await client._fetch_login_flow("/auth/self-service/login/browser")
    assert str(err.value) == f"Kratos login flow init failed: {ending}"


async def test_the_read_of_a_started_flow_names_the_error(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    def answer(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadError("")

    client = _client(settings_kratos, monkeypatch, answer)
    with pytest.raises(SoAuthError) as err:
        await client._fetch_flow_by_id("f1")
    assert str(err.value) == "Kratos login flow init failed: ReadError"
