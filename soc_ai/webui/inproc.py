"""In-process replay of an API route with the credentials of the operator who pressed.

A bulk press and the press of a chat card call the existing routes of the
app. The route holds the refusal rules, the audit order and the role check,
so a replay of the route writes what the button of the route writes. A
direct call of a handler skips ``Depends`` and the middleware, so the replay
goes through the whole ASGI app: the auth, the CSRF check, the demo lock and
the rate limiter.

:class:`Caller` holds what the replay needs from the request of the press:
the headers that carry the identity (cookie, authorization, origin, referer,
host, user agent and the forwarded headers), the client address, the scheme
and the server. Its ``repr`` names the user and the role only, so a log line
never holds the session cookie. A chat turn receives the caller as an
explicit argument of ``manager.start``. No context variable carries it.

Two context variables name the origin of a write (:mod:`soc_ai.audit.origin`):
:data:`CHAT_ORIGIN` and :data:`BULK_PRESS`. The replay runs the app in a task
that copies the context, so the inner route and its audit records read them.
"""

from __future__ import annotations

import asyncio
import json as _json
import logging
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import unquote, urlencode

from starlette.requests import Request

from soc_ai.audit.origin import BULK_PRESS, CHAT_ORIGIN

Role = Literal["admin", "analyst", "token", "anonymous"]

# The request headers that a replay copies. Each one carries the identity of
# the caller or a fact that an inner check reads.
FORWARDED_HEADERS: frozenset[bytes] = frozenset(
    {
        b"cookie",
        b"authorization",
        b"origin",
        b"referer",
        b"host",
        b"user-agent",
        b"x-forwarded-for",
        b"x-forwarded-proto",
        b"x-forwarded-host",
    }
)

# The prefix of every route that a replay may call.
API_PREFIX = "/api/v1/"
# The longest wait for the answer of one replay.
REPLAY_TIMEOUT_S = 120.0

_LOGGER = logging.getLogger(__name__)

# The tasks of the replays that still run their background work. A task with
# no strong reference can be collected while it runs.
_RUNNING: set[asyncio.Task[Any]] = set()


@dataclass(frozen=True, repr=False)
class Caller:
    """The operator of one request, with the headers that a replay sends again.

    ``username`` is the actor name that ``identify_caller`` gives: a user
    name, ``token:<name>`` or ``anonymous``. ``role`` is ``admin`` or
    ``analyst`` for a session, ``token`` for a bearer token and
    ``anonymous`` for no credential.
    """

    username: str
    role: Role
    headers: tuple[tuple[bytes, bytes], ...] = ()
    client: Any = None
    scheme: str = "http"
    server: Any = None

    @property
    def has_session(self) -> bool:
        """Whether a session cookie authenticated the caller. A bearer token is no session."""
        return self.role in ("admin", "analyst")

    def __repr__(self) -> str:
        # Never the headers: they hold the session cookie or the bearer token.
        return f"Caller(username={self.username!r}, role={self.role!r})"

    __str__ = __repr__


async def caller_of(request: Request) -> Caller:
    """The caller of ``request``, with the headers that a replay copies."""
    from soc_ai.store import auth as auth_svc  # noqa: PLC0415 - lazy, keeps the import light
    from soc_ai.webui.deps import current_user  # noqa: PLC0415 - lazy

    headers = tuple(
        (bytes(k).lower(), bytes(v))
        for k, v in request.scope.get("headers", [])
        if bytes(k).lower() in FORWARDED_HEADERS
    )
    common: dict[str, Any] = {
        "headers": headers,
        "client": request.scope.get("client"),
        "scheme": str(request.scope.get("scheme") or "http"),
        "server": request.scope.get("server"),
    }
    authz = request.headers.get("authorization", "")
    if authz.lower().startswith("bearer "):
        async with request.app.state.db_sessionmaker() as db:
            token = await auth_svc.check_api_token(db, authz[7:].strip())
        if token is not None:
            return Caller(username=f"token:{token.name}", role="token", **common)
    user = await current_user(request)
    if user is not None:
        role: Role = "admin" if user.role == "admin" else "analyst"
        return Caller(username=user.username, role=role, **common)
    return Caller(username="anonymous", role="anonymous", **common)


async def call_route(
    app: Any,
    caller: Caller,
    method: str,
    path: str,
    *,
    json: Any = None,
    query: dict[str, Any] | None = None,
    wait_background: bool = False,
) -> tuple[int, Any]:
    """Replay one route of ``app`` as ``caller``. Returns the status and the JSON body.

    The request goes through the whole ASGI app, so the auth, the CSRF
    check, the demo lock, the rate limiter and the role check of the route
    apply to the caller. A body that is no JSON comes back as text.

    The app runs in a task that copies the current context, so the inner
    route reads :data:`CHAT_ORIGIN` and :data:`BULK_PRESS`. The call returns
    when the body of the answer is complete. A route with a background task
    (``BackgroundTasks``) answers before that work ends, so a confirm of a
    rule decision does not wait for several hundred acknowledges. With
    ``wait_background`` the call waits for the work too: a bulk press that
    must stop on a systemic failure of one rule before it starts the next.

    An answer that does not come in :data:`REPLAY_TIMEOUT_S` gives 504
    ``replay_timeout``. A route that raises gives the 500 of the app.
    """
    verb = method.upper()
    if not path.startswith(API_PREFIX):
        raise ValueError(f"a replay calls an API route only, not {path!r}")
    raw = b"" if json is None else _json.dumps(json, default=str).encode("utf-8")
    headers = [(k, v) for k, v in caller.headers if k not in (b"content-type", b"content-length")]
    if json is not None:
        headers.append((b"content-type", b"application/json"))
    headers.append((b"content-length", str(len(raw)).encode("ascii")))
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": verb,
        "scheme": caller.scheme,
        "path": unquote(path),
        "raw_path": path.encode("utf-8"),
        "query_string": urlencode(query, doseq=True).encode("utf-8") if query else b"",
        "root_path": "",
        "headers": headers,
        "client": caller.client,
        "server": caller.server,
    }
    answered = asyncio.Event()
    status = 0
    chunks: list[bytes] = []
    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": raw, "more_body": False}
        # The client stays until the answer is complete, then it leaves.
        await answered.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = int(message["status"])
        elif message["type"] == "http.response.body":
            chunks.append(bytes(message.get("body", b"")))
            if not message.get("more_body", False):
                answered.set()

    task = asyncio.create_task(app(scope, receive, send))
    _RUNNING.add(task)
    task.add_done_callback(_settle)
    waiter = asyncio.create_task(answered.wait())
    try:
        done, _pending = await asyncio.wait(
            {task, waiter}, timeout=REPLAY_TIMEOUT_S, return_when=asyncio.FIRST_COMPLETED
        )
    finally:
        if not waiter.done():
            waiter.cancel()
    if not done:
        _LOGGER.warning("replay: %s %s gave no answer in %.0f s", verb, path, REPLAY_TIMEOUT_S)
        return 504, {
            "detail": {
                "reason": "replay_timeout",
                "hint": "The route did not answer in time. Open the record to see its state.",
            }
        }
    if wait_background and not task.done():
        await asyncio.wait({task})
    if not answered.is_set():
        # The app ended with no complete answer: it raised before it sent one.
        return 500, {
            "detail": {
                "reason": "replay_failed",
                "hint": "The route stopped with an error. Open the record to see its state.",
            }
        }
    body = b"".join(chunks)
    if not body:
        return status, None
    try:
        return status, _json.loads(body)
    except ValueError:
        return status, body.decode("utf-8", errors="replace")


def _settle(task: asyncio.Task[Any]) -> None:
    """Drop the task, and read its error so that asyncio does not log it a second time."""
    _RUNNING.discard(task)
    if not task.cancelled() and task.exception() is not None:
        _LOGGER.warning("replay: the route raised: %r", task.exception())


__all__ = [
    "API_PREFIX",
    "BULK_PRESS",
    "CHAT_ORIGIN",
    "FORWARDED_HEADERS",
    "REPLAY_TIMEOUT_S",
    "Caller",
    "Role",
    "call_route",
    "caller_of",
]
