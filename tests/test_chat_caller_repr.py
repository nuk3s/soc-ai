"""The caller of a chat turn never prints its credentials.

A chat POST passes its caller to the turn as an argument
(:class:`soc_ai.webui.inproc.Caller`). The caller holds the headers of the
request for the read replays: the session cookie, or the bearer token. Its
``repr`` and its ``str`` name the user and the role only, so a log line, an
exception text or the repr of a turn object never holds the cookie.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from soc_ai.config import Settings
from soc_ai.store import auth as auth_svc
from soc_ai.webui import host_chat_manager
from soc_ai.webui.chat_actions.propose import TurnCtx
from soc_ai.webui.chat_turn import ChatActions
from soc_ai.webui.inproc import Caller

from tests.chat_action_helpers import ORIGIN, app_client, as_user, session_for

COOKIE = "s3cr3t-session-cookie-value"
BEARER = "s3cr3t-bearer-token-value"
HOST_IP = "192.0.2.5"
HOST = f"/api/v1/dossiers/{HOST_IP}/chat"


def _caller() -> Caller:
    return Caller(
        username="casey",
        role="analyst",
        headers=(
            (b"cookie", f"{auth_svc.SESSION_COOKIE}={COOKIE}".encode()),
            (b"authorization", f"Bearer {BEARER}".encode()),
            (b"origin", b"http://testserver"),
        ),
        client=("192.0.2.9", 5555),
    )


def _clean(text: str) -> None:
    assert COOKIE not in text, text
    assert BEARER not in text, text
    assert "cookie" not in text.lower(), text


def test_the_repr_and_the_str_of_a_caller_hold_no_cookie() -> None:
    caller = _caller()
    for text in (repr(caller), str(caller), f"{caller}", f"{caller!r}", "%s" % (caller,)):  # noqa: UP031
        _clean(text)
        assert "casey" in text
        assert "analyst" in text
    # The control: the headers do hold the cookie, for the replay.
    assert any(COOKIE.encode() in v for _k, v in caller.headers)


def test_the_repr_of_a_turn_holds_no_cookie() -> None:
    caller = _caller()
    turn = TurnCtx(
        state=None,
        caller=caller,
        scope_kind="host",
        scope_key=HOST_IP,
        question="What is this host?",
        own_turns=(),
        surface="host",
        thread_ref=f"host:{HOST_IP}",
    )
    actions = ChatActions(
        caller=caller,
        app=None,
        scope_kind="host",
        scope_key=HOST_IP,
        surface="host",
        thread_ref=f"host:{HOST_IP}",
    )
    for text in (repr(turn), str(turn), repr(actions), str(actions)):
        _clean(text)
        assert "Caller(username='casey', role='analyst')" in text


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos) as c:
        yield c


def test_the_caller_of_a_chat_post_holds_no_cookie_in_its_repr(client: TestClient) -> None:
    cookie = session_for(client, "casey")
    as_user(client, cookie)
    seen: list[Any] = []

    def start(self: Any, state: Any, **kwargs: Any) -> None:
        seen.append(kwargs["caller"])

    with patch.object(host_chat_manager.HostChatManager, "start", start):
        res = client.post(HOST, json={"message": "What is this host?"}, headers=ORIGIN)
    assert res.status_code == 200, res.text
    (caller,) = seen
    # The control: the caller of the POST carries the session cookie.
    assert any(cookie.encode() in v for _k, v in caller.headers)
    assert cookie not in repr(caller)
    assert cookie not in str(caller)
    assert repr(caller) == "Caller(username='casey', role='analyst')"


def _answer(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    return ModelResponse(parts=[TextPart("The host is a web server.")])


def test_a_chat_turn_logs_no_cookie(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    cookie = session_for(client, "casey")
    as_user(client, cookie)
    caplog.set_level(logging.DEBUG)
    model = FunctionModel(_answer)
    with (
        patch("soc_ai.webui.chat_turn.build_investigator_model", return_value=model),
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
    ):
        res = client.post(HOST, json={"message": "What is this host?"}, headers=ORIGIN)
        assert res.status_code == 200, res.text
        deadline = time.monotonic() + 30
        while client.get(HOST).json()["pending"]:
            assert time.monotonic() < deadline, "the chat turn did not end"
            asyncio.run(asyncio.sleep(0.05))
    thread = client.get(HOST).json()
    assert thread["messages"][-1]["text"] == "The host is a web server."
    assert caplog.records, "the turn logged nothing, so the check proves nothing"
    for record in caplog.records:
        assert cookie not in record.getMessage()
        assert cookie not in str(record.args or "")
