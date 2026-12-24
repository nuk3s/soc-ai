"""The edge of the interactive demo: the cookie, the origin, the limits, and the cache."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
import pytest_asyncio
import uvicorn
from soc_ai.demo import edge as demo_edge
from soc_ai.demo import egress, limits
from soc_ai.demo.edge import Answer, AnswerCache, Cookies, Gate, body_refusal, origin_ok
from soc_ai.demo.guard import (
    REFUSE_CLOSED,
    REFUSE_COOKIE,
    REFUSE_ORIGIN,
    REFUSE_OVERLOAD,
    REFUSE_PRESS_SIZE,
    REFUSE_RATE,
    REFUSE_SHARE,
    REFUSE_SLOW_BODY,
    REFUSE_TOO_LARGE,
)
from soc_ai.demo.open_routes import DEMO_ROUTES
from starlette.datastructures import Headers

from tests.demo_app import ORIGIN, STATUS, Clock, Demo, refused, running_demo, touch

pytestmark = pytest.mark.asyncio(loop_scope="module")

HOSTED = "https://demo.example.com"


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("demo")) as demo:
        yield demo


@pytest_asyncio.fixture(loop_scope="module")
async def demo(app_demo: Demo) -> AsyncIterator[Demo]:
    yield app_demo
    await app_demo.fresh()


# -- the cookie ----------------------------------------------------------------


async def test_only_the_page_and_the_status_set_the_cookie(demo: Demo) -> None:
    async with demo.visitor() as client:
        for path in ("/api/v1/alerts", "/api/v1/me", "/healthz", "/app/assets/x.js", "/"):
            assert "set-cookie" not in (await client.get(path)).headers, path
        for path in ("/app/", STATUS):
            line = (await client.get(path)).headers["set-cookie"]
            name, _, rest = line.partition("=")
            assert name == "soc_ai_demo"
            assert rest.split("; ")[1:] == ["Max-Age=7200", "Path=/", "HttpOnly", "SameSite=Lax"]
    assert demo.registry.copies == 0


async def test_a_visitor_keeps_the_cookie_and_its_time_starts_again(demo: Demo) -> None:
    """A copy can start late in the life of the cookie, so each status read renews it."""
    async with demo.arrived() as client:
        first = client.cookies[limits.COOKIE_NAME]
        again = await client.get(STATUS)
        assert again.cookies[limits.COOKIE_NAME] == first


async def test_an_id_that_the_server_did_not_make_is_no_visitor(demo: Demo) -> None:
    async with demo.with_copy() as (client, copy):
        good = client.cookies[limits.COOKIE_NAME]
        name = limits.COOKIE_NAME
        signature = good.partition(".")[2]
        false = [
            f"{name}={copy.visitor_id}",
            f"{name}={copy.visitor_id}.{'A' * 43}",
            f"{name}={'A' * 22}.{signature}",
            f"{name}={good}x",
            f"{name}=",
            f"{name}={'../' * 20}",
            f"{name}={'a' * 8_000}",
            f"{name}={good}; {name}={good}",
            f"other={good}",
            f"{limits.COOKIE_NAME_SECURE}={good}",
        ]
        async with demo.visitor() as other:
            for cookie in false:
                answer = await other.post(
                    "/api/v1/alerts/assign", json={}, headers={"Cookie": cookie}
                )
                assert refused(answer, REFUSE_COOKIE), cookie[:60]
        assert demo.registry.copies == 1
        assert demo.files() == [copy.path.name]
        # The control: the true cookie works from another connection.
        async with demo.visitor(Cookie=f"{name}={good}") as same:
            assert (await touch(same)).status_code == 200


def _of(cookies: Cookies, value: str) -> str | None:
    return cookies.read(Headers({"cookie": f"{cookies.name}={value}"}))


async def test_a_restart_makes_a_new_key_and_an_https_origin_a_secure_cookie() -> None:
    old, new = Cookies(secure=True), Cookies(secure=True)
    visitor = old.new_id()
    line = old.header(visitor)
    assert line.startswith("__Host-soc_ai_demo=")
    assert line.endswith("; Path=/; HttpOnly; SameSite=Lax; Secure")
    value = line.partition("=")[2].partition(";")[0]
    assert _of(old, value) == visitor
    assert _of(new, value) is None
    assert len({old.new_id() for _ in range(1_000)}) == 1_000


async def test_new_cookies_have_a_limit_for_each_address(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo.settings, "proxy_trusted_ips", ["203.0.113.9"])

    async def arrive() -> bool:
        async with demo.visitor(**{"X-Forwarded-For": "198.51.100.5"}) as client:
            return "set-cookie" in (await client.get("/app/")).headers

    came = [await arrive() for _ in range(limits.NEW_COOKIES_PER_MINUTE + 2)]
    assert came == [True] * limits.NEW_COOKIES_PER_MINUTE + [False] * 2


# -- the origin ----------------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://example.com"},
        {"Origin": "null"},
        {"Origin": ""},
        {"Origin": "http://127.0.0.1:9200"},
        {"Origin": "https://127.0.0.1:8080", "Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
        {"Sec-Fetch-Site": "none"},
        # A foreign name that points to this machine (DNS rebinding).
        {"Origin": "http://demo.example.com:8080", "Host": "demo.example.com:8080"},
        {"Content-Type": "text/plain", "Origin": "https://example.com"},
    ],
)
async def test_a_write_from_another_origin_makes_no_copy(
    demo: Demo, headers: dict[str, str]
) -> None:
    """Each open route, also those with no body, which a form of another site can send."""
    async with demo.arrived() as client:
        for route in DEMO_ROUTES:
            if route.open:
                demo.clock.now += 1
                path = route.path.replace("{", "").replace("}", "")
                answer = await client.request(route.method, path, headers=headers)
                assert refused(answer, REFUSE_ORIGIN), path
        assert demo.registry.copies == 0
        assert demo.files() == []


async def test_a_write_that_names_no_origin_is_refused(demo: Demo) -> None:
    async with demo.arrived() as client:
        del client.headers["Origin"]
        assert refused(await touch(client), REFUSE_ORIGIN)
        del client.headers["Sec-Fetch-Site"]
        assert refused(await touch(client), REFUSE_ORIGIN)
        client.headers["Origin"] = ORIGIN
        assert (await touch(client)).status_code == 200


@pytest.mark.parametrize(
    ("origin", "host", "public", "allowed"),
    [
        (HOSTED, "demo.example.com", HOSTED, True),
        # A proxy that ends TLS can send its own name as the host.
        (HOSTED, "10.0.0.1:10000", HOSTED, True),
        ("http://demo.example.com", "demo.example.com", HOSTED, False),
        ("https://other.example.com", "demo.example.com", HOSTED, False),
        ("https://demo.example.com.example.net", "demo.example.com", HOSTED, False),
        ("http://127.0.0.1:8080", "127.0.0.1:8080", HOSTED, False),
        ("http://localhost:8080", "localhost:8080", "", True),
        ("http://[::1]:8080", "[::1]:8080", "", True),
        ("http://127.0.0.1:8080", "127.0.0.1:9000", "", False),
        ("http://192.0.2.10:8080", "192.0.2.10:8080", "", False),
        ("http://[::1", "[::1", "", False),
    ],
)
async def test_the_origin_rule(origin: str, host: str, public: str, allowed: bool) -> None:
    assert origin_ok(Headers({"origin": origin, "host": host}), public) is allowed


async def test_no_other_origin_can_read_an_answer(demo: Demo) -> None:
    """The product permits SO_HOST. In the demo that is the fake grid on this machine."""
    async with demo.visitor() as client:
        for origin in ("https://example.com", demo.grid.url, "http://127.0.0.1:9200"):
            headers = {"Origin": origin, "Access-Control-Request-Method": "POST"}
            for method in ("OPTIONS", "GET"):
                answer = await client.request(method, "/api/v1/alerts", headers=headers)
                assert "access-control-allow-origin" not in answer.headers


# -- closed routes -------------------------------------------------------------


async def test_each_closed_route_gives_the_refusal_and_makes_no_copy(demo: Demo) -> None:
    async with demo.arrived() as client:
        for route in DEMO_ROUTES:
            if not route.open:
                path = route.path.replace("{", "").replace("}", "")
                answer = await client.request(route.method, path, json={})
                assert refused(answer, REFUSE_CLOSED), path
                assert answer.headers["x-content-type-options"] == "nosniff"
        for method, path in (("POST", "/api/v1/new"), ("PATCH", "/"), ("PROPFIND", "/app/")):
            assert refused(await client.request(method, path), REFUSE_CLOSED)
        for path in ("/api/v1/config", "/api/v1/config/users", "/metrics"):
            assert (await client.get(path)).status_code == 403
        assert demo.registry.copies == 0


@pytest.mark.parametrize(
    "path", ["/__writes", "/__writes/reset", "/__degrade", "/__mode", "/__stats", "/demo-view/x"]
)
async def test_no_control_of_the_grid_or_of_a_test_is_on_the_public_port(
    demo: Demo, path: str
) -> None:
    async with demo.arrived() as client:
        for address in (path, f"/api/v1{path}"):
            assert (await client.get(address)).status_code == 404
            assert refused(await client.post(address), REFUSE_CLOSED)
            assert refused(await client.put(address), REFUSE_CLOSED)
    assert demo.grid.views == {}


async def test_a_chat_needs_no_copy_and_no_cookie(demo: Demo) -> None:
    async with demo.visitor() as client:
        answer = await client.post("/api/v1/chat", json={"message": "hello"})
        assert answer.status_code == 200
    assert demo.registry.copies == 0


# -- the body ------------------------------------------------------------------


async def test_a_body_has_a_size_limit(demo: Demo) -> None:
    async with demo.arrived() as client:
        path = "/api/v1/alerts/assign"
        big = b'{"a":"' + b"x" * limits.WRITE_BODY_BYTES + b'"}'

        async def chunks() -> AsyncIterator[bytes]:
            for at in range(0, len(big), 1_000):
                yield big[at : at + 1_000]

        for content in (big, chunks()):
            answer = await client.post(path, content=content)
            assert refused(answer, REFUSE_TOO_LARGE)
        assert demo.registry.copies == 0


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ({"note": "x" * 2_000}, None),
        ({"note": "x" * 2_001}, REFUSE_TOO_LARGE),
        ({"x" * 2_001: 1}, REFUSE_TOO_LARGE),
        ({"a": [{"b": {"c": "x" * 2_001}}]}, REFUSE_TOO_LARGE),
        ({"es_ids": ["a"] * 50}, None),
        ({"es_ids": ["a"] * 51}, REFUSE_PRESS_SIZE),
        ({"es_ids": ["a"], "times": {str(n): "x" for n in range(51)}}, REFUSE_PRESS_SIZE),
    ],
)
async def test_the_text_and_the_lists_of_a_body_have_limits(body: Any, expected: Any) -> None:
    assert body_refusal(json.dumps(body).encode()) is expected


async def test_a_body_that_is_no_json_goes_to_the_route_that_refuses_it() -> None:
    assert body_refusal(b"") is None
    assert body_refusal(b"note=x") is None
    assert body_refusal(b"[" * 20_000 + b"]" * 20_000) is REFUSE_TOO_LARGE
    # The route reads UTF-16 as JSON too, so the check does.
    assert body_refusal(json.dumps({"a": "x" * 2_001}).encode("utf-16")) is REFUSE_TOO_LARGE


async def test_a_body_that_never_ends_gives_up_its_request(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo_edge, "_BODY_SECONDS", 0.05)

    async def slow() -> AsyncIterator[bytes]:
        yield b"{"
        await asyncio.sleep(0.5)
        yield b"}"

    async with demo.arrived() as client:
        answer = await client.post("/api/v1/alerts/assign", content=slow())
        assert refused(answer, REFUSE_SLOW_BODY)


# -- the rates -----------------------------------------------------------------


async def test_the_calls_of_a_visitor_have_their_own_count(demo: Demo) -> None:
    """All visitors can share one address, so one of them must not use the calls of all."""
    async with demo.arrived() as busy, demo.arrived() as calm:
        for _ in range(limits.API_CALLS_PER_MINUTE):
            answer = await busy.get("/api/v1/me")
            if answer.status_code == 429:
                break
        answer = await busy.get("/api/v1/me")
        assert refused(answer, REFUSE_RATE)
        assert answer.headers["retry-after"] == "60"
        assert (await calm.get("/api/v1/me")).status_code != 429
        assert (await busy.get("/healthz")).status_code == 200
        demo.clock.now += 60
        assert (await busy.get("/api/v1/me")).status_code != 429


async def test_a_read_with_no_action_gets_each_limit_and_each_refusal(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mark changes the idle time of the copy, and nothing else."""
    mark = {limits.NO_ACTION_HEADER: "1"}
    async with demo.with_copy() as (client, copy):
        plain, marked = [
            await client.get("/api/v1/needs-you", headers=headers) for headers in ({}, mark)
        ]
        assert (marked.status_code, marked.json().keys()) == (200, plain.json().keys())
        # The writes: a closed route, another origin, and a body above the limit.
        closed = await client.post("/api/v1/users", json={}, headers=mark)
        assert refused(closed, REFUSE_CLOSED)
        body = {"rule_name": "no such rule", "unassign": True}
        foreign = {**mark, "Origin": "https://other.example.com"}
        answer = await client.post("/api/v1/alerts/assign", json=body, headers=foreign)
        assert refused(answer, REFUSE_ORIGIN)
        body["rule_name"] = "x" * limits.WRITE_BODY_BYTES
        answer = await client.post("/api/v1/alerts/assign", json=body, headers=mark)
        assert refused(answer, REFUSE_TOO_LARGE)
        # The queue and the share of the visitor.
        with monkeypatch.context() as patch:
            patch.setattr(demo.edge._gate, "over_share", lambda _shares: True)
            assert refused(await client.get("/api/v1/me", headers=mark), REFUSE_SHARE)
        # The count of a minute: each marked read counts.
        demo.clock.now += 60
        seen = copy.seen
        for _ in range(limits.API_CALLS_PER_MINUTE):
            assert (await client.get("/api/v1/me", headers=mark)).status_code == 200
        assert refused(await client.get("/api/v1/me", headers=mark), REFUSE_RATE)
        assert copy.seen == seen


async def test_a_fast_reader_stays_below_the_count(demo: Demo) -> None:
    """One page of the console sends up to 27 calls, and a fast reader opens 11 in a minute."""
    async with demo.arrived() as client:
        answers = {(await client.get("/api/v1/me")).status_code for _ in range(11 * 27)}
        assert 429 not in answers


async def test_the_calls_with_no_cookie_count_for_the_address(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo.settings, "proxy_trusted_ips", ["203.0.113.9"])
    named = demo.visitor(**{"X-Forwarded-For": "198.51.100.5"})
    async with named as client, demo.arrived() as known:
        demo.clock.now += 60
        for _ in range(limits.API_CALLS_PER_MINUTE_NO_COOKIE):
            assert (await client.get("/api/v1/me")).status_code != 429
        assert refused(await client.get("/api/v1/me"), REFUSE_RATE)
        assert (await known.get("/api/v1/me")).status_code != 429


async def test_the_gate_bounds_the_work_and_the_wait() -> None:
    gate = Gate(2, 3)
    assert await gate.enter()
    assert await gate.enter()
    waiting = [asyncio.create_task(gate.enter()) for _ in range(3)]
    await asyncio.sleep(0)
    assert await gate.enter() is False
    gate.leave()
    done, _ = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
    assert [task.result() for task in done] == [True]
    gate.leave()
    gate.leave()
    assert all(await asyncio.gather(*waiting))


async def test_too_many_requests_at_one_time_get_a_refusal(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = asyncio.Event()

    async def slow(*_args: Any, **_kwargs: Any) -> None:
        await release.wait()

    monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", slow)
    most = limits.REQUESTS_AT_WORK + limits.REQUESTS_WAITING
    # One visitor has a share of the places only, so several visitors fill them.
    async with contextlib.AsyncExitStack() as stack:
        clients = [
            await stack.enter_async_context(demo.arrived())
            for _ in range(most // limits.REQUESTS_IN_GATE_PER_COOKIE + 2)
        ]
        client = clients[0]
        # Each path is another one, or the readers share one answer.
        reads = [
            asyncio.create_task(clients[n % len(clients)].get("/api/v1/campaigns", params={"x": n}))
            for n in range(most + 3)
        ]
        done: set[Any] = set()
        while len(done) < 3:
            done, _ = await asyncio.wait(reads, return_when=asyncio.FIRST_COMPLETED)
            await asyncio.sleep(0.01)
        assert all(refused(task.result(), REFUSE_OVERLOAD) for task in done)
        assert (await client.get("/healthz")).status_code == 200
        release.set()
        answers = await asyncio.gather(*reads)
        assert sum(answer.status_code == 200 for answer in answers) == most


async def test_a_client_that_reads_slowly_holds_no_place(demo: Demo) -> None:
    """The work ends, the place is free, and only then the answer leaves."""
    stuck = asyncio.Event()
    leave = asyncio.Event()

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body":
            stuck.set()
            await leave.wait()

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/me",
        "query_string": b"x=1",
        "headers": [],
        "client": ("203.0.113.10", 1),
    }
    slow = asyncio.create_task(demo.edge(scope, receive, send))
    await asyncio.wait_for(stuck.wait(), 10)
    assert demo.edge._gate.free == limits.REQUESTS_AT_WORK
    leave.set()
    await slow
    assert demo.edge._leaving == 0


# -- the door ------------------------------------------------------------------


async def test_the_app_holds_a_bounded_number_of_requests(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(limits, "REQUESTS_HELD", 3)
    release = asyncio.Event()

    async def slow(*_args: Any, **_kwargs: Any) -> None:
        await release.wait()

    async with demo.arrived() as client:
        monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", slow)
        held = [
            asyncio.create_task(client.get("/api/v1/campaigns", params={"x": n})) for n in range(3)
        ]
        door = demo.app.middleware_stack
        while not isinstance(door, demo_edge.DemoDoor):
            door = door.app
        async with asyncio.timeout(10):
            while door.held < 3:  # noqa: ASYNC110 - the door has no event
                await asyncio.sleep(0.01)
        assert refused(await client.get("/api/v1/me"), REFUSE_OVERLOAD)
        # The console has places of its own.
        assert (await client.get("/app/")).status_code != 503
        assert (await client.get("/healthz")).status_code == 200
        release.set()
        await asyncio.gather(*held)
        assert door.held == 0
        assert (await client.get("/api/v1/me")).status_code == 200


async def test_an_answer_before_the_end_of_the_body_closes_the_connection(demo: Demo) -> None:
    """The server keeps the start of a body for the life of its connection."""

    async def closes(method: str, path: str, origin: str = ORIGIN, **headers: str) -> bool:
        sent: list[Any] = []

        async def receive() -> dict[str, Any]:
            await asyncio.Event().wait()
            raise AssertionError

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        lines = {"host": ORIGIN.partition("//")[2], "origin": origin, **headers}
        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "query_string": b"",
            "headers": [(k.replace("_", "-").encode(), v.encode()) for k, v in lines.items()],
            "client": ("203.0.113.11", 1),
            "state": {},
        }
        await asyncio.wait_for(demo.app(scope, receive, send), 10)
        assert sent[-1]["type"] == "http.response.body"
        return (b"connection", b"close") in sent[0]["headers"]

    assert await closes("POST", "/api/v1/none", content_length="9")
    assert await closes("POST", "/api/v1/chat", "https://example.com", content_length="9")
    assert await closes("POST", "/api/v1/chat", content_length=str(limits.WRITE_BODY_BYTES + 1))
    assert await closes("GET", STATUS, transfer_encoding="chunked")
    assert await closes("GET", "/healthz", content_length="9")
    assert not await closes("GET", STATUS)
    async with demo.arrived() as client:
        assert "connection" not in (await touch(client)).headers


async def test_a_file_that_nobody_reads_loses_its_connection(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo_edge, "_SEND_SECONDS", 0.05)

    async def receive() -> dict[str, Any]:
        await asyncio.Event().wait()
        raise AssertionError

    async def send(_message: dict[str, Any]) -> None:
        await asyncio.Event().wait()

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/app/",
        "query_string": b"",
        "headers": [],
        "client": ("203.0.113.12", 1),
    }
    waiting = asyncio.create_task(demo.edge(scope, receive, send))
    done, _ = await asyncio.wait({waiting}, timeout=10)
    waiting.cancel()
    assert done, "the edge waits for this client with no end"
    assert isinstance(waiting.exception(), TimeoutError)


async def test_real_connections_with_unfinished_bodies_do_not_stop_new_copies(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A burst on real sockets. Each connection ends, and the next visitor gets a copy."""
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    # The burst comes from this process too, and the hook refuses it.
    monkeypatch.setattr(
        egress, "_allowed", frozenset({*(egress._allowed or ()), listener.getsockname()})
    )
    server = uvicorn.Server(
        uvicorn.Config(demo.app, loop="asyncio", lifespan="off", ws="none", log_config=None)
    )
    served = asyncio.create_task(server.serve([listener]))
    origin = f"http://127.0.0.1:{port}"
    head = f"POST /api/v1/chat HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\n"
    lines = []
    try:
        for _ in range(300):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(f"{head}Content-Length: 30000\r\n\r\n".encode() + b"a" * 29_000)
            lines.append((reader, writer))
        # The newest 100 wait for their body, for a time. The server ends each one.
        over = lines[limits.API_CALLS_PER_MINUTE_NO_COOKIE :]
        async with asyncio.timeout(20):
            ends = await asyncio.gather(*(reader.read() for reader, _ in over))
        assert all(b"connection: close" in end for end in ends)
        async with httpx.AsyncClient(
            base_url=origin, headers={"Origin": origin}, timeout=30, trust_env=False
        ) as client:
            await client.get("/app/")
            assert (await touch(client)).status_code == 200
    finally:
        for _, writer in lines:
            writer.close()
        server.should_exit = True
        await served


# -- the shared answers of the readers ------------------------------------------


def _key(path: str, query: str = "", method: str = "GET", **headers: str) -> str | None:
    scope = {"path": path, "query_string": query.encode(), "method": method}
    return AnswerCache.key(scope, Headers(headers))


async def test_a_typed_search_never_enters_the_shared_answers() -> None:
    assert _key("/api/v1/alerts", "range=24h&limit=50")
    for query in (
        "q=zebra",
        "range=24h&q=zebra",
        "search=x",
        "range=24h%20zebra",
        "range=" + "x" * 33,
        "zebra",
        "from=2026-12-01T00:00:00Z",
    ):
        assert _key("/api/v1/alerts", query) is None, query
    assert _key(STATUS) is None
    assert _key("/healthz") is None
    assert _key("/api/v1/alerts", method="HEAD") is None
    assert _key("/api/v1/alerts", authorization="Bearer x") is None


async def test_readers_share_an_answer_and_a_copy_does_not(demo: Demo) -> None:
    async with demo.visitor() as one, demo.arrived() as two, demo.with_copy() as (own, _):
        demo.grid.seen.clear()
        first = await one.get("/api/v1/alerts?range=24h")
        asked = demo.grid.seen[""]
        assert asked > 0
        assert (await two.get("/api/v1/alerts?range=24h")).content == first.content
        assert demo.grid.seen[""] == asked
        kept = len(demo.edge.cache)
        assert (await own.get("/api/v1/alerts?range=24h")).status_code == 200
        assert sum(demo.grid.seen.values()) > asked  # its own read of its own view
        assert len(demo.edge.cache) == kept
        await one.get("/api/v1/alerts?range=24h&q=zebra")
        assert len(demo.edge.cache) == kept
        demo.clock.now += limits.ANSWER_CACHE_SECONDS
        await one.get("/api/v1/alerts?range=24h")
        assert demo.grid.seen[""] > asked


async def test_the_shared_answers_have_a_bound_and_run_one_time() -> None:
    cache = AnswerCache(Clock())
    ran = 0

    async def work(size: int = 10, status: int = 200) -> Answer:
        nonlocal ran
        ran += 1
        await asyncio.sleep(0.01)
        return Answer(status, [], b"x" * size)

    await asyncio.gather(*(cache.answer("same", work) for _ in range(20)))
    assert ran == 1
    await cache.answer("bad", lambda: work(status=500))
    await cache.answer("big", lambda: work(limits.ANSWER_CACHE_ENTRY_BYTES + 1))
    assert len(cache) == 1
    for number in range(limits.ANSWER_CACHE_ENTRIES + 20):
        await cache.answer(f"small {number}", lambda: work(1))
    assert len(cache) == limits.ANSWER_CACHE_ENTRIES
    for number in range(80):
        await cache.answer(f"large {number}", lambda: work(limits.ANSWER_CACHE_ENTRY_BYTES))
    assert cache.size <= limits.ANSWER_CACHE_BYTES
    assert cache.size == sum(len(answer.body) for _, answer in cache._kept.values())


async def test_equal_reads_do_not_wait_for_a_read_that_failed() -> None:
    cache = AnswerCache(Clock())
    ran = 0

    async def fails_first() -> Answer:
        nonlocal ran
        ran += 1
        mine = ran
        await asyncio.sleep(0.01)
        if mine == 1:
            raise RuntimeError("the first read failed")
        return Answer(200, [], b"x")

    results = await asyncio.gather(
        *(cache.answer("same", fails_first) for _ in range(3)), return_exceptions=True
    )
    assert isinstance(results[0], RuntimeError)
    assert [getattr(result, "body", None) for result in results[1:]] == [b"x", b"x"]


async def test_nobody_keeps_an_answer_of_the_api(demo: Demo) -> None:
    async with demo.with_copy() as (client, _):
        for path in ("/api/v1/alerts", STATUS, "/api/v1/none", "/api/v1/config"):
            answer: httpx.Response = await client.get(path)
            assert answer.headers.get_list("cache-control") == ["no-store"], path


async def test_the_browser_sends_a_form_to_the_demo_only(demo: Demo) -> None:
    async with demo.visitor() as client:
        policy = (await client.get(STATUS)).headers["content-security-policy"]
        assert policy.endswith("; form-action 'self'")


async def test_an_error_of_a_route_stays_an_error(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fails(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("planted")

    monkeypatch.setattr("soc_ai.campaigns.service.ensure_fresh", fails)
    async with demo.arrived() as client:
        assert (await client.get("/api/v1/campaigns")).status_code == 500
        monkeypatch.undo()
        assert (await client.get("/api/v1/campaigns")).status_code == 200
