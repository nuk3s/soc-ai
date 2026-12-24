"""The entry of the door of the interactive demo, with raw requests on a real server."""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator
from typing import Any

import pytest
import pytest_asyncio
from soc_ai.demo import limits
from soc_ai.demo.edge import DemoProtocol, Gate
from soc_ai.demo.guard import REFUSE_OVERLOAD, REFUSE_SHARE
from uvicorn.protocols.http.h11_impl import H11Protocol

from tests.demo_app import Demo, running_demo
from tests.test_demo_slow_bodies import WRITE, Server, serve

pytestmark = pytest.mark.asyncio(loop_scope="module")

BAD = b"\r\n\r\nInvalid HTTP request received."


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def app_demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("entry"), soc_ai_demo_copies=30) as demo:
        yield demo


@pytest_asyncio.fixture(loop_scope="module")
async def server(app_demo: Demo, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Server]:
    async with serve(app_demo, monkeypatch, DemoProtocol) as made:
        yield made


# -- the length of a body ------------------------------------------------------

LENGTH = "Content-Length: {}"
CHUNKED = "Transfer-Encoding: chunked"


@pytest.mark.parametrize(
    ("lines", "end_of_line"),
    [
        # h11 accepts the first eight, and it reads the body as chunks.
        ((LENGTH, CHUNKED), "\r\n"),
        ((CHUNKED, LENGTH), "\r\n"),
        (("Content-Length: 0", CHUNKED), "\r\n"),
        ((LENGTH, LENGTH, CHUNKED), "\r\n"),
        ((LENGTH, "transfer-encoding: CHUNKED"), "\r\n"),
        ((LENGTH, "Transfer-Encoding:\r\n chunked"), "\r\n"),
        ((LENGTH, "X-Other: a\nTransfer-Encoding: chunked"), "\r\n"),
        ((LENGTH, CHUNKED), "\n"),
        # h11 refuses these itself.
        ((LENGTH, "Transfer-Encoding: identity"), "\r\n"),
        ((LENGTH, "Transfer-Encoding : chunked"), "\r\n"),
        (("Transfer-Encoding: chunked, chunked",), "\r\n"),
        ((CHUNKED, CHUNKED), "\r\n"),
        (("Content-Length: +{}",), "\r\n"),
        (("Content-Length: 4 2",), "\r\n"),
        (("Content-Length: 5", LENGTH), "\r\n"),
    ],
)
async def test_a_request_with_an_unclear_length_gives_one_400_and_no_second_request(
    server: Server, monkeypatch: pytest.MonkeyPatch, lines: tuple[str, ...], end_of_line: str
) -> None:
    """A proxy can read such a body in another way than the demo."""
    seen: list[str] = []
    real = server.door.app

    async def app(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope["path"])
        await real(scope, receive, send)

    monkeypatch.setattr(server.door, "app", app)
    body = f"0\r\n\r\n{server.head('GET', '/healthz')}"
    head = server.head("POST", WRITE, *(line.format(len(body)) for line in lines))
    line = await server.open(head.replace("\r\n", end_of_line) + body)
    end = await line.end(3)
    assert end.startswith(b"HTTP/1.1 400 ")
    assert end.endswith(BAD)
    assert end.count(b"HTTP/1.1 ") == 1
    assert seen == []
    await server.until(server.is_empty)


@pytest.mark.parametrize("lines", [(LENGTH, LENGTH), ("Content-Length:  {}  ",), (CHUNKED,)])
async def test_a_request_with_one_clear_length_reaches_the_app(
    server: Server, lines: tuple[str, ...]
) -> None:
    body = "2\r\n{}\r\n0\r\n\r\n" if CHUNKED in lines else "{}"
    head = server.head("POST", WRITE, "Connection: close", *(x.format(len(body)) for x in lines))
    line = await server.open(head + body)
    end = await line.end(3)
    assert end.startswith(b"HTTP/1.1 403 ")
    assert b'"demo_cookie"' in end


# -- a malformed request while the app works -----------------------------------


@pytest.mark.parametrize("on_its_way", [False, True])
async def test_a_bad_chunk_leaves_one_plain_line_in_the_log(
    server: Server,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    on_its_way: bool,
) -> None:
    """The defect: h11 took no answer any more, and the log got a traceback.

    The bytes come before the refusal of the door, or while a part of a file is on its way.
    """
    if on_its_way:
        monkeypatch.setattr(server.door, "app", _large_answer)
    else:
        monkeypatch.setattr(limits, "REQUESTS_HELD", 0)
    path = "/app/assets/large.js" if on_its_way else WRITE
    head = server.head("GET" if on_its_way else "POST", path, CHUNKED)
    if on_its_way:
        line = await server.open(head, buffer=4_096)
        await line.reader.readuntil(b"\r\n\r\n")
        line.writer.write(b"zz\r\n")
        assert b"HTTP/1.1 " not in await line.end()
    else:
        line = await server.open(head + "zz\r\n")
        end = await line.end()
        assert end.startswith(b"HTTP/1.1 400 ")
        assert BAD.strip() in end
        assert end.count(b"HTTP/1.1 ") == 1
    await server.until(server.is_empty)
    lines = [r for r in caplog.records if r.name in ("uvicorn.error", "asyncio")]
    refused = [r for r in lines if r.getMessage() == "Invalid HTTP request received."]
    assert [(r.levelname, r.exc_info) for r in refused] == [("WARNING", None)]
    assert not [r for r in lines if r.exc_info or r.levelname == "ERROR"]


async def test_uvicorn_calls_the_method_that_the_class_overrides() -> None:
    assert "send_400_response" in vars(H11Protocol)


async def _large_answer(_scope: Any, _receive: Any, send: Any) -> None:
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"x" * 400_000, "more_body": False})


# -- the refusal that a person sees --------------------------------------------

BROWSER = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"


async def _no_place(*_args: Any) -> bool:
    """The wait for a place that never comes. The time limit of the door ends it."""
    await asyncio.Event().wait()
    return True


@pytest.mark.parametrize("path", ["/app/", "/app/alerts", "/api/v1/me"])
@pytest.mark.parametrize(
    ("accept", "page"),
    [
        (BROWSER, True),
        ("TEXT/HTML ; q=0.5", True),
        ("*/*", False),  # a script, a font, and a program
        ("text/css,*/*;q=0.1", False),
        ("application/json", False),
        (None, False),
    ],
)
async def test_a_full_demo_gives_a_page_to_a_person_and_json_to_a_program(
    server: Server, monkeypatch: pytest.MonkeyPatch, path: str, accept: str | None, page: bool
) -> None:
    monkeypatch.setattr(limits, "FILE_WAIT_SECONDS", 0.01)
    monkeypatch.setattr(limits, "REQUESTS_HELD", 0)
    monkeypatch.setattr(Gate, "enter", _no_place)
    async with server.visitor() as client:
        client.headers.pop("accept")
        answer = await client.get(path, headers={} if accept is None else {"Accept": accept})
    assert answer.status_code == 503
    assert answer.headers["retry-after"] == "60"
    assert answer.headers["x-demo-refusal"] == "demo_overload"
    assert answer.headers["connection"] == "close"
    assert answer.headers["cache-control"] == "no-store"
    if page:
        assert answer.headers["content-type"] == "text/html; charset=utf-8"
        assert "<p>Load the page again in 60 seconds.</p>" in answer.text
        assert not re.search(r"<script|<link|<img|src=|href=|url\(", answer.text)
    else:
        assert answer.json() == REFUSE_OVERLOAD.content()


async def test_the_page_names_the_shorter_wait_of_the_share_of_an_address(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Gate, "over_share", lambda _gate, _shares: True)
    async with server.visitor() as client:
        answer = await client.get("/app/", headers={"Accept": BROWSER})
        script = await client.get("/app/assets/x.js", headers={"Accept": "*/*"})
    assert (answer.status_code, answer.headers["retry-after"]) == (429, "5")
    assert "<p>Load the page again in 5 seconds.</p>" in answer.text
    assert script.json() == REFUSE_SHARE.content()
