"""One press sends one case create, also through the retry of the auth client.

Audit of the held stack, 2026-12-22, S-escalate-4 and S-escalate-5.
``KratosAuth.request`` sends a write again after the generic 400, because an
expired srv-token gives that answer. A case create is not idempotent, and
Security Onion can store the case before it answers 400. One press then sent
two creates, and the 4xx freed the claim of the alert for a third one.

These tests use the real ``KratosAuth`` over a fake transport.
"""

from __future__ import annotations

import time
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from soc_ai.config import Settings
from soc_ai.so_client.auth import KratosAuth
from soc_ai.tools.escalate_to_case import refused_before_a_case
from soc_ai.tools.write_exec import WriteError, execute_write_tool

_GENERIC = "The request could not be processed. Contact a server admin"
_ARGS = {"alert_id": "alert-0001", "case_title": "T", "case_description": "D"}


class _Wire:
    """The transport under the auth client. ``answers`` holds the faults of each URL."""

    def __init__(self, auth: KratosAuth, answers: dict[str, list[Any]]) -> None:
        self.sent: list[str] = []
        self.answers = answers
        auth._client.request = self.request  # type: ignore[method-assign]

    async def request(self, method: str, url: str, **_kwargs: Any) -> httpx.Response:
        self.sent.append(url)
        req = httpx.Request(method, "http://x")
        queue = self.answers.get(url) or []
        if queue:
            answer = queue.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return httpx.Response(answer[0], text=answer[1], request=req)
        body: dict[str, Any] = {"id": "case-1", "count": 1, "srvToken": "new"}
        return httpx.Response(200, json=body, request=req)


def _auth(settings: Settings, *, token_age_s: float = 0.0) -> KratosAuth:
    auth = KratosAuth(settings)
    auth._logged_in = True
    auth._session_token = "session"
    auth._srv_token = "old"
    auth._srv_token_at = time.monotonic() - token_age_s
    return auth


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("escalate_to_case", _ARGS),
        ("open_finding_case", {"case_title": "T", "case_description": "D"}),
        ("open_campaign_case", {"case_title": "T", "case_description": "D"}),
    ],
)
async def test_a_create_with_the_generic_400_is_sent_one_time(
    settings_kratos: Settings, tool: str, args: dict[str, Any]
) -> None:
    auth = _auth(settings_kratos)
    wire = _Wire(auth, {"/api/case/": [(400, _GENERIC)]})

    _result, error = await execute_write_tool(tool, args, auth=auth, settings=settings_kratos)

    assert wire.sent.count("/api/case/") == 1
    assert error is not None
    assert not refused_before_a_case(error), "the generic 400 is no proof of no case"

    # The 400 can come from an expired srv-token, so the next write gets a new one.
    await execute_write_tool(tool, args, auth=auth, settings=settings_kratos)
    assert wire.sent[1:3] == ["/api/info", "/api/case/"]
    await auth.aclose()


@pytest.mark.asyncio
async def test_no_second_request_hides_the_first_create(settings_kratos: Settings) -> None:
    """S-escalate-5: the retry got a connection error, and the error then said
    that no create left soc-ai."""
    auth = _auth(settings_kratos)
    wire = _Wire(auth, {"/api/case/": [(400, _GENERIC), httpx.ConnectError("down")]})

    _result, error = await execute_write_tool(
        "escalate_to_case", _ARGS, auth=auth, settings=settings_kratos
    )

    assert wire.sent == ["/api/case/"]
    assert isinstance(error, WriteError)
    assert error.sent
    await auth.aclose()


@pytest.mark.asyncio
async def test_an_attach_with_the_generic_400_is_sent_one_time(settings_kratos: Settings) -> None:
    auth = _auth(settings_kratos)
    wire = _Wire(auth, {"/api/case/events": [(400, _GENERIC)]})

    result, error = await execute_write_tool(
        "escalate_to_case", _ARGS, auth=auth, settings=settings_kratos
    )

    assert error is None
    assert wire.sent == ["/api/case/", "/api/case/events"]
    assert (result["case_id"], result["attach_unknown"]) == ("case-1", True)
    await auth.aclose()


@pytest.mark.asyncio
async def test_a_create_gets_a_new_token_when_the_token_is_a_minute_old(
    settings_kratos: Settings,
) -> None:
    auth = _auth(settings_kratos, token_age_s=90.0)
    wire = _Wire(auth, {})

    await execute_write_tool("escalate_to_case", _ARGS, auth=auth, settings=settings_kratos)

    assert wire.sent[:2] == ["/api/info", "/api/case/"]
    await auth.aclose()


def test_a_400_that_names_its_cause_is_a_refusal() -> None:
    assert refused_before_a_case("escalate_to_case returned 400: title is too long (117/100)")
    assert refused_before_a_case("open_finding_case returned 403: The request could not be")


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["escalate_to_case", "open_finding_case"])
@pytest.mark.parametrize(
    ("answer", "unknown"),
    [
        ((504, "gateway timeout"), True),
        ((400, _GENERIC), True),
        ((200, ""), True),
        (httpx.ReadTimeout("timed out"), True),
        (httpx.DecodingError("not gzip"), True),
        ((403, "forbidden"), False),
        (httpx.ConnectError("no route"), False),
    ],
)
async def test_one_audit_field_marks_each_create_with_no_known_result(
    settings_kratos: Settings, tool: str, answer: Any, unknown: bool
) -> None:
    """S-escalate-8. Only the record of a 200 with an empty body had the field."""
    auth = _auth(settings_kratos)
    _Wire(auth, {"/api/case/": [answer]})
    audit = AsyncMock()

    await execute_write_tool(tool, _ARGS, auth=auth, settings=settings_kratos, audit=audit)

    [intent, result] = [call.args[2] for call in audit.log_kind.await_args_list]
    assert (intent["phase"], result["phase"]) == ("intent", "result")
    assert result.get("create_unknown", False) is unknown
    await auth.aclose()
