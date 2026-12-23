"""The in-process replay of a route with the credentials of the operator who pressed.

A bulk press and the press of a chat card call the existing routes through
the whole ASGI app (:func:`soc_ai.webui.inproc.call_route`). The six cases
of the probe of the platform design, and the wait for background work:

1. A replay with the cookie and the Origin of the press changes the state.
2. The same replay without Origin and Referer gets 403 ``bad_origin``.
3. A replay with no session gets 401 ``no_session``.
4. An admin route replayed as an admin passes the admin gate.
5. A context variable that the confirm route sets is visible in the inner
   route.
6. A route with a background task answers before the task ends, unless the
   caller waits for it.

The test app gets a probe router after start. The probe router has no auth
and no CSRF dependency, so the inner route alone decides each refusal.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import APIRouter, BackgroundTasks, Request
from fastapi.testclient import TestClient
from pydantic import SecretStr
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import auth as auth_svc
from soc_ai.webui import inproc
from soc_ai.webui.inproc import CHAT_ORIGIN, Caller, call_route, caller_of

ADMIN_PW = "inproc-admin-pw-1"
ORIGIN = {"Origin": "http://testserver"}
SEEN: dict[str, Any] = {}


def _probe() -> APIRouter:
    r = APIRouter(prefix="/api/v1/probe")

    @r.post("/inner-origin")
    async def inner_origin() -> dict[str, Any]:
        SEEN["origin"] = CHAT_ORIGIN.get()
        return {"origin": CHAT_ORIGIN.get()}

    @r.post("/inner-bg")
    async def inner_bg(background: BackgroundTasks) -> dict[str, bool]:
        async def slow() -> None:
            await asyncio.sleep(0.4)
            SEEN["bg_done"] = time.monotonic()

        background.add_task(slow)
        return {"ok": True}

    @r.get("/caller")
    async def who(request: Request) -> dict[str, str]:
        caller = await caller_of(request)
        return {"username": caller.username, "role": caller.role, "repr": repr(caller)}

    @r.post("/confirm")
    async def confirm(request: Request, what: str) -> list[Any]:
        caller = await caller_of(request)
        app = request.app
        if what == "status":
            return list(
                await call_route(app, caller, "POST", "/api/v1/me/status", json={"status": "via"})
            )
        if what == "status-no-origin":
            bare = Caller(
                username=caller.username,
                role=caller.role,
                headers=tuple(h for h in caller.headers if h[0] not in (b"origin", b"referer")),
                client=caller.client,
                scheme=caller.scheme,
                server=caller.server,
            )
            return list(
                await call_route(app, bare, "POST", "/api/v1/me/status", json={"status": "x"})
            )
        if what == "admin":
            return list(
                await call_route(
                    app,
                    caller,
                    "POST",
                    "/api/v1/config/setting",
                    json={"key": "no_such_setting", "value": "1"},
                )
            )
        if what == "origin":
            token = CHAT_ORIGIN.set(42)
            try:
                return list(await call_route(app, caller, "POST", "/api/v1/probe/inner-origin"))
            finally:
                CHAT_ORIGIN.reset(token)
        if what in ("bg", "bg-wait"):
            SEEN.pop("bg_done", None)
            started = time.monotonic()
            out = await call_route(
                app, caller, "POST", "/api/v1/probe/inner-bg", wait_background=what == "bg-wait"
            )
            SEEN["bg_returned"] = time.monotonic()
            SEEN["bg_elapsed"] = SEEN["bg_returned"] - started
            return list(out)
        if what == "read":
            return list(
                await call_route(app, caller, "GET", "/api/v1/investigations", query={"limit": 1})
            )
        raise AssertionError(what)

    return r


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    settings = settings_kratos.model_copy(
        update={"api_auth_required": True, "bootstrap_admin_password": SecretStr(ADMIN_PW)}
    )
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            app.include_router(_probe())
            res = test_client.post(
                "/api/v1/login", json={"username": "admin", "password": ADMIN_PW}
            )
            assert res.status_code == 200, res.text
            yield test_client


def _analyst(client: TestClient) -> str:
    async def work(maker: Any) -> str:
        async with maker() as db:
            user = await auth_svc.create_user(db, "analyst-r", "longpassword1", role="analyst")
            return await auth_svc.create_session(db, user, ttl_hours=1)

    found: str = asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]
    return found


def test_a_replay_with_the_cookie_and_the_origin_changes_the_state(client: TestClient) -> None:
    res = client.post("/api/v1/probe/confirm", params={"what": "status"}, headers=ORIGIN)
    assert res.json()[0] == 200, res.text
    assert client.get("/api/v1/me").json()["status"] == "via"


def test_a_replay_without_origin_gets_bad_origin(client: TestClient) -> None:
    res = client.post("/api/v1/probe/confirm", params={"what": "status-no-origin"}, headers=ORIGIN)
    status, body = res.json()
    assert status == 403
    assert body["detail"]["reason"] == "bad_origin"
    assert client.get("/api/v1/me").json()["status"] == ""


def test_a_replay_with_no_session_gets_no_session(client: TestClient) -> None:
    client.cookies.clear()
    res = client.post("/api/v1/probe/confirm", params={"what": "status"}, headers=ORIGIN)
    status, body = res.json()
    assert status == 401
    assert body["detail"]["reason"] == "no_session"


def test_an_admin_route_passes_the_gate_for_an_admin_and_refuses_an_analyst(
    client: TestClient,
) -> None:
    res = client.post("/api/v1/probe/confirm", params={"what": "admin"}, headers=ORIGIN)
    status, _body = res.json()
    # Past the gate: the route refuses the unknown key itself.
    assert status not in (401, 403)
    assert status in (400, 422)
    client.cookies.set(auth_svc.SESSION_COOKIE, _analyst(client))
    res = client.post("/api/v1/probe/confirm", params={"what": "admin"}, headers=ORIGIN)
    status, _body = res.json()
    assert status == 403


def test_the_inner_route_reads_the_context_variable(client: TestClient) -> None:
    res = client.post("/api/v1/probe/confirm", params={"what": "origin"}, headers=ORIGIN)
    assert res.json() == [200, {"origin": 42}]
    assert SEEN["origin"] == 42
    assert CHAT_ORIGIN.get() is None


def test_a_background_task_does_not_hold_the_replay(client: TestClient) -> None:
    res = client.post("/api/v1/probe/confirm", params={"what": "bg"}, headers=ORIGIN)
    assert res.json() == [200, {"ok": True}]
    assert SEEN["bg_elapsed"] < 0.3
    assert "bg_done" not in SEEN or SEEN["bg_done"] > SEEN["bg_returned"]


def test_wait_background_waits_for_the_task(client: TestClient) -> None:
    res = client.post("/api/v1/probe/confirm", params={"what": "bg-wait"}, headers=ORIGIN)
    assert res.json() == [200, {"ok": True}]
    assert SEEN["bg_elapsed"] >= 0.35
    assert SEEN["bg_done"] <= SEEN["bg_returned"]


def test_a_read_replay_takes_a_query(client: TestClient) -> None:
    res = client.post("/api/v1/probe/confirm", params={"what": "read"}, headers=ORIGIN)
    status, body = res.json()
    assert status == 200
    assert body["rows"] == []


def test_the_caller_names_the_role_and_hides_the_cookie(client: TestClient) -> None:
    cookie = client.cookies.get(auth_svc.SESSION_COOKIE)
    assert cookie
    answer = client.get("/api/v1/probe/caller").json()
    assert answer["username"] == "admin"
    assert answer["role"] == "admin"
    assert cookie not in answer["repr"]
    assert answer["repr"] == "Caller(username='admin', role='admin')"
    client.cookies.set(auth_svc.SESSION_COOKIE, _analyst(client))
    assert client.get("/api/v1/probe/caller").json()["role"] == "analyst"


def test_a_bearer_token_is_the_token_role(client: TestClient) -> None:
    async def mint(maker: Any) -> str:
        async with maker() as db:
            return await auth_svc.create_api_token(db, "automation", 1)

    token = asyncio.run(mint(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]
    client.cookies.clear()
    answer = client.get("/api/v1/probe/caller", headers={"Authorization": f"Bearer {token}"}).json()
    assert answer == {
        "username": "token:automation",
        "role": "token",
        "repr": "Caller(username='token:automation', role='token')",
    }
    assert token not in answer["repr"]


def test_the_repr_and_str_of_a_caller_hold_no_header() -> None:
    caller = Caller(
        username="casey",
        role="admin",
        headers=(
            (b"cookie", b"soc_ai_session=SECRET-COOKIE"),
            (b"authorization", b"Bearer scai_X"),
        ),
    )
    for text in (repr(caller), str(caller), f"{caller}", f"{caller!r}"):
        assert "SECRET-COOKIE" not in text
        assert "scai_X" not in text
    assert caller.has_session
    assert not Caller(username="token:a", role="token").has_session


async def test_a_path_outside_the_api_is_refused() -> None:
    with pytest.raises(ValueError):
        await call_route(object(), Caller("a", "admin"), "GET", "/healthz")
    assert inproc.API_PREFIX == "/api/v1/"
