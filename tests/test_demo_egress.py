"""The audit hook of the interactive demo. A planted connection must not leave."""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
from collections.abc import AsyncIterator, Callable, Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from typing import Any

import httpx
import pytest
import pytest_asyncio
from soc_ai.demo import egress
from soc_ai.demo.egress import EgressRefused
from soc_ai.demo.guard import DemoEgressBlocked


class _Hello(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args: Any) -> None:
        return


@pytest.fixture
def two_servers() -> Iterator[tuple[int, int]]:
    """Two servers on loopback, so a hook that does nothing lets both through."""
    servers = [HTTPServer(("127.0.0.1", 0), _Hello) for _ in range(2)]
    for server in servers:
        # ``shutdown`` waits for the end of one poll. The default is 0.5 s.
        Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    yield servers[0].server_port, servers[1].server_port
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest_asyncio.fixture
async def armed(two_servers: tuple[int, int]) -> AsyncIterator[tuple[int, int]]:
    egress.install("127.0.0.1", two_servers[0])
    yield two_servers
    egress.release()


async def test_only_the_grid_is_reachable(armed: tuple[int, int]) -> None:
    grid, other = armed
    async with httpx.AsyncClient(trust_env=False) as client:
        assert (await client.get(f"http://127.0.0.1:{grid}/")).status_code == 200
        for url in (f"http://127.0.0.1:{other}/", "http://203.0.113.9/", "http://example.com/"):
            with pytest.raises(httpx.ConnectError):
                await client.get(url)
    assert egress.seen == {f"127.0.0.1:{grid}": 1}
    assert len(egress.refused) == 3
    egress.release()
    async with httpx.AsyncClient(trust_env=False) as client:  # the control
        assert (await client.get(f"http://127.0.0.1:{other}/")).status_code == 200


def _udp(port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(b"x", ("127.0.0.1", port))


def _unix(_port: int) -> None:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect("/nonexistent/socket")


@pytest.mark.parametrize(
    "act",
    [
        lambda port: socket.create_connection(("127.0.0.1", port)),
        lambda _port: socket.create_connection(("::1", 9200)),
        _udp,
        _unix,
        lambda _port: socket.getaddrinfo("example.com", 80),
        lambda _port: socket.gethostbyname("example.com"),
        lambda _port: socket.gethostbyaddr("192.0.2.1"),
        lambda _port: socket.getnameinfo(("192.0.2.1", 80), 0),
        lambda _port: subprocess.run(["true"], check=False),
        lambda _port: os.system("true"),
        lambda _port: os.posix_spawn("/bin/true", ["true"], {}),
    ],
)
async def test_the_hook_refuses_each_way_out(
    armed: tuple[int, int], act: Callable[[int], Any]
) -> None:
    with pytest.raises(EgressRefused) as error:
        act(armed[1])
    assert isinstance(error.value, DemoEgressBlocked)
    assert isinstance(error.value, PermissionError)


async def test_the_loop_and_its_threads_work_with_the_hook(armed: tuple[int, int]) -> None:
    """The server of the demo binds its port after the start of the app."""
    assert await asyncio.to_thread(lambda: 1) == 1
    server = await asyncio.start_server(lambda _r, _w: None, "127.0.0.1", 0)
    server.close()
    await server.wait_closed()
    assert egress.refused == {}


async def test_the_record_of_the_hook_has_a_bound(armed: tuple[int, int]) -> None:
    for number in range(300):
        with pytest.raises(EgressRefused):
            socket.gethostbyname(f"host-{number}.example.com")
    assert len(egress.refused) == 100
