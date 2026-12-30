"""A write that can have landed does not go again after a restart (P-13).

``KratosAuth.request`` sends a write again after the generic 400, because an
expired srv-token gives that answer. Security Onion can store a comment first
and then answer the generic 400. The second request then made a second comment,
or its answer hid the first one and the journal let the comment go again.

The retry hid the first answer of an automatic acknowledge in the same way.

These tests use the real ``KratosAuth`` and the real write tools over a scripted HTTP
transport. The transport counts the requests and keeps the comments that the
case holds.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from pydantic import SecretStr
from soc_ai.api.webui.routes_meta import _so_leg
from soc_ai.config import Settings
from soc_ai.so_client.auth import GENERIC_400_TEXT, ConnectAuth, KratosAuth, watch_generic_400
from soc_ai.store.audit_outbox import AuditOutbox
from soc_ai.tools.write_exec import HELD_AFTER_STOP, execute_write_tool
from soc_ai.webui.audit_late import flush

from tests.test_audit_outbox import _logger, _rows, outbox  # noqa: F401 - fixtures
from tests.test_open_writes_restart import (
    ALERT,
    _CampaignStep,
    _one_result_for_each_intent,
    _restart,
    _World,
    campaign,  # noqa: F401 - fixture
)

COMMENTS = "/api/case/comments"
GENERIC = (400, f"{GENERIC_400_TEXT}. Contact a server admin")


class _Wire:
    """Security Onion behind the auth client. ``script`` holds the next answers of a write.

    An answer is an exception, or a status with a body. After the script, each
    write lands and gets 200. ``stored`` counts the comments on the case.
    """

    def __init__(self, settings: Settings) -> None:
        self.script: list[Exception | tuple[int, str]] = []
        self.stores: list[bool] = []
        self.posts = 0
        self.stored = 0
        self.auth = KratosAuth(settings)
        self.auth._client = httpx.AsyncClient(
            transport=httpx.MockTransport(self._answer), base_url="https://so.example.com"
        )
        self.auth._logged_in = True
        self.auth._srv_token = "t"
        self.auth._srv_token_at = time.monotonic()
        # A new login of the same session. The login flow has its own tests.
        self.auth._relogin_if_stale = AsyncMock()  # type: ignore[method-assign]

    def next(self, answer: Exception | tuple[int, str], *, stored: bool) -> None:
        self.script.append(answer)
        self.stores.append(stored)

    def _answer(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"srvToken": "new"})
        self.posts += 1
        answer = self.script.pop(0) if self.script else (200, json.dumps({"id": "c-1"}))
        self.stored += self.stores.pop(0) if self.stores else True
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer[0], text=answer[1])


FIRST: dict[str, Exception | tuple[int, str]] = {
    "generic 400": GENERIC,
    "timeout": httpx.ReadTimeout("no answer"),
    "lost connection": httpx.RemoteProtocolError("the peer closed the connection"),
    "500": (500, "error"),
    "504": (504, "gateway timeout"),
}
SECOND: dict[str, Exception | tuple[int, str]] = {
    "connection error": httpx.ConnectError("no route"),
    "403": (403, "forbidden"),
    "404": (404, "not found"),
    "200": (200, "{}"),
}


@pytest.mark.parametrize("restart", [True, False], ids=["restart", "no restart"])
@pytest.mark.parametrize("second", SECOND)
@pytest.mark.parametrize("first", FIRST)
async def test_a_comment_that_can_have_landed_goes_one_time(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    campaign: _CampaignStep,  # noqa: F811
    first: str,
    second: str,
    restart: bool,
) -> None:
    """The case holds the comment, and the first answer does not say so."""
    world = _World()
    wire = _Wire(settings_kratos)
    campaign.auth = wire.auth
    wire.next(FIRST[first], stored=True)
    wire.next(SECOND[second], stored=second == "200")
    audit, state = await _restart(world, settings_kratos, outbox)
    assert await campaign.step(audit) is False
    for _ in range(2):
        if restart:
            audit, state = await _restart(world, settings_kratos, outbox)
        await flush(audit)
        assert await campaign.step(audit) is False
    assert (wire.posts, wire.stored) == (1, 1)
    assert "Check that the case case-7 holds the comment." in _so_leg(state, {"ok": True})["detail"]
    _one_result_for_each_intent(world)


@pytest.mark.parametrize(
    "refusal",
    [httpx.ConnectError("no route"), (400, "the case id is not valid"), (403, "x"), (404, "x")],
    ids=["connection error", "400 with a cause", "403", "404"],
)
async def test_a_comment_whose_only_request_was_refused_goes_again(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    campaign: _CampaignStep,  # noqa: F811
    refusal: Any,
) -> None:
    """The control: the only request of the write got a refusal, so the case holds nothing."""
    world = _World()
    wire = _Wire(settings_kratos)
    campaign.auth = wire.auth
    wire.next(refusal, stored=False)
    assert await campaign.step(_logger(world, settings_kratos, outbox)) is False
    assert (wire.posts, wire.stored) == (1, 0)
    audit, _state = await _restart(world, settings_kratos, outbox)
    await flush(audit)
    assert await campaign.step(audit) is True
    assert await campaign.step(audit) is False
    assert (wire.posts, wire.stored) == (2, 1)


@pytest.mark.parametrize("second", ["connection error", "403", "404", "200", "generic 400"])
async def test_a_refused_session_sends_the_comment_with_a_new_login(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    campaign: _CampaignStep,  # noqa: F811
    second: str,
) -> None:
    """The script assumes that Security Onion answers 401 before it reads the comment.

    The second request is then the first one that can land. No live grid proved the assumption.
    """
    world = _World()
    wire = _Wire(settings_kratos)
    campaign.auth = wire.auth
    lands = second in ("200", "generic 400")
    wire.next((401, "x"), stored=False)
    wire.next({**SECOND, **FIRST}[second], stored=lands)
    await campaign.step(_logger(world, settings_kratos, outbox))
    assert (wire.posts, wire.stored) == (2, int(lands))
    audit, _state = await _restart(world, settings_kratos, outbox)
    await flush(audit)
    await campaign.step(audit)
    assert wire.stored == 1


async def _auto_ack(wire: _Wire, settings: Settings, audit: Any, args: dict[str, Any]) -> Any:
    _result, error = await execute_write_tool(
        "ack_alert", args, auth=wire.auth, settings=settings, audit=audit, user="auto-ack"
    )
    return error


REFUSED: dict[str, Exception | tuple[int, str]] = {
    "connection error": httpx.ConnectError("no route"),
    "400 with a cause": (400, "the filter is not valid"),
    "403": (403, "forbidden"),
    "404": (404, "not found"),
}
AFTER_A_GENERIC_400 = {**REFUSED, "500": (500, "x"), "generic 400": GENERIC}


@pytest.mark.parametrize("dated", [True, False], ids=["narrow range", "wide range"])
@pytest.mark.parametrize(
    "answers",
    [
        *([(500, "x")], [(502, "x")], [(503, "x")], [httpx.ReadTimeout("no answer")]),
        *([GENERIC, second] for second in AFTER_A_GENERIC_400.values()),
        [GENERIC, (401, "x"), (401, "x")],
    ],
    ids=[
        *("500", "502", "503", "timeout"),
        *(f"generic 400, {second}" for second in AFTER_A_GENERIC_400),
        "generic 400, 401",
    ],
)
async def test_an_acknowledge_that_can_have_landed_is_held_after_a_restart(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    answers: list[Any],
    dated: bool,
) -> None:
    """The client and the tool send an acknowledge again, and the last answer hides the first."""
    world = _World()
    wire = _Wire(settings_kratos)
    args = {"alert_id": ALERT}
    if dated:
        args["alert_time"] = datetime.now(UTC).isoformat()
    # The wide write follows a 400 of the narrow one, and it meets the last answer again.
    for answer in [*answers, answers[-1]]:
        wire.next(answer, stored=False)
    assert await _auto_ack(wire, settings_kratos, _logger(world, settings_kratos, outbox), args)
    posts = wire.posts
    wire.script.clear()
    for _ in range(2):
        audit, state = await _restart(world, settings_kratos, outbox)
        assert await _auto_ack(wire, settings_kratos, audit, args) == HELD_AFTER_STOP
        await flush(audit)
        detail = _so_leg(state, {"ok": True})["detail"]
        assert f"Check that the alert {ALERT} is acknowledged." in detail
    assert wire.posts == posts
    assert len(await _rows(outbox)) == 1
    _one_result_for_each_intent(world)


async def test_a_wide_refusal_does_not_hide_the_generic_400_of_the_narrow_write(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
) -> None:
    world = _World()
    wire = _Wire(settings_kratos)
    args = {"alert_id": ALERT, "alert_time": datetime.now(UTC).isoformat()}
    for answer in (GENERIC, GENERIC, (403, "x")):
        wire.next(answer, stored=False)
    assert await _auto_ack(wire, settings_kratos, _logger(world, settings_kratos, outbox), args)
    assert wire.posts == 3
    audit, _state = await _restart(world, settings_kratos, outbox)
    assert await _auto_ack(wire, settings_kratos, audit, args) == HELD_AFTER_STOP
    assert wire.posts == 3


@pytest.mark.parametrize("refusal", REFUSED)
async def test_a_refused_acknowledge_goes_again_after_a_restart(
    settings_kratos: Settings,
    outbox: AuditOutbox,  # noqa: F811
    refusal: str,
) -> None:
    """The control: each request of the write got a refusal, so nothing landed."""
    world = _World()
    wire = _Wire(settings_kratos)
    wire.next(REFUSED[refusal], stored=False)
    args = {"alert_id": ALERT}
    assert await _auto_ack(wire, settings_kratos, _logger(world, settings_kratos, outbox), args)
    assert await _rows(outbox) == []
    audit, _state = await _restart(world, settings_kratos, outbox)
    assert await _auto_ack(wire, settings_kratos, audit, args) is None
    assert wire.posts == 2


async def test_the_connect_client_reports_the_generic_400_of_a_write(
    settings_kratos: Settings,
) -> None:
    """The tool of an acknowledge hides the answer of its narrow range from the journal."""
    settings = settings_kratos.model_copy(
        update={"so_client_id": "id", "so_client_secret": SecretStr("s")}
    )
    auth = ConnectAuth(settings)
    auth._token = "t"
    auth._expires_at = datetime.now(UTC) + timedelta(hours=1)
    auth._client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(GENERIC[0], text=GENERIC[1])),
        base_url="https://so.example.com",
    )
    with watch_generic_400() as seen:
        await auth.request("GET", "/api/info")
        assert seen == []
        await auth.request("POST", "/api/events/ack")
    assert seen == [True]
