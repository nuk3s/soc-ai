"""The interactive demo in one process, with a stand-in grid and a clock of the test."""

from __future__ import annotations

import contextlib
import functools
import re
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
from soc_ai.config import Settings
from soc_ai.demo import limits, sandbox
from soc_ai.demo.edge import DemoEdge
from soc_ai.demo.guard import DemoRefusal
from soc_ai.demo.sandbox import Copy, DemoRegistry
from soc_ai.main import create_app

from tests.conftest import _base_settings_kwargs
from tests.demo_view_grid import ViewGrid

ORIGIN = "http://127.0.0.1:8080"
STATUS = "/api/v1/demo-status"
RESET = "/api/v1/demo/reset"


def demo_settings(grid_url: str, data: Path, **update: Any) -> Settings:
    """Settings of the interactive demo. The flag is env-only, so it comes by a copy."""
    empty = str(data / "no-feeds")
    settings = Settings(
        **{
            **_base_settings_kwargs(),
            "es_hosts": [grid_url],
            "so_host": grid_url,
            "litellm_base_url": grid_url,
            "soc_ai_data_dir": data,
            "blocklist_data_dir": empty,
            "maxmind_data_dir": empty,
            "cloud_prefix_data_dir": empty,
            "api_rate_limit_per_min": 120,
        }
    )
    return settings.model_copy(update={"soc_ai_demo": True, "soc_ai_demo_copies": 5, **update})


class Clock:
    """The clock of the registry and of the edge. It moves only when a test moves it."""

    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


class Demo:
    """The running demo and its parts."""

    def __init__(self, app: Any, grid: ViewGrid, settings: Settings, clock: Clock) -> None:
        self.app = app
        self.grid = grid
        self.settings = settings
        self.clock = clock
        self.registry: DemoRegistry = app.state.demo_registry
        layer = app.middleware_stack
        while not isinstance(layer, DemoEdge):
            layer = layer.app
        self.edge = layer
        self.folder = settings.soc_ai_data_dir / sandbox.COPIES_DIR
        # The open alerts. A rule decision of the sample data acknowledged the others.
        self.alerts = [
            doc["_id"]
            for doc in app.state.demo_fixtures["alerts"]
            if not doc["_source"]["event"]["acknowledged"]
        ]

    def visitor(self, **headers: str) -> httpx.AsyncClient:
        """A browser with a cookie jar of its own."""
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=self.app, raise_app_exceptions=False, client=("203.0.113.9", 4711)
            ),
            base_url=ORIGIN,
            headers={"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin", **headers},
            timeout=60,
        )

    @contextlib.asynccontextmanager
    async def arrived(self) -> AsyncIterator[httpx.AsyncClient]:
        """A visitor that holds the cookie."""
        async with self.visitor() as client:
            assert (await client.get(STATUS)).json()["copy"] == "none"
            yield client

    @contextlib.asynccontextmanager
    async def with_copy(self) -> AsyncIterator[tuple[httpx.AsyncClient, Copy]]:
        """A visitor that wrote one time, and its copy."""
        async with self.arrived() as client:
            answer = await touch(client)
            assert answer.status_code == 200, answer.text
            yield client, self.copy_of(client)

    def copy_of(self, client: httpx.AsyncClient) -> Copy:
        return self.registry._copies[client.cookies[limits.COOKIE_NAME].partition(".")[0]]

    def files(self) -> list[str]:
        """The files of the copies, without the template and the journals."""
        names = (path.name for path in self.folder.iterdir())
        return sorted(name for name in names if re.fullmatch(r"copy-.*\.db", name))

    async def fresh(self) -> None:
        """No copy, no kept answer, and no count, for the next test."""
        for held in list(self.registry._copies.values()):
            await self.registry.end(held, "test")
        self.registry._ended.clear()
        self.edge.cache.__init__(self.clock)  # type: ignore[misc]
        for rate in (
            self.edge._visitor_calls,
            self.edge._address_calls,
            self.edge._new_cookies,
            self.registry._new_copies,
            self.registry._cookie_copies,
            self.registry._address_copies,
            self.registry._cookie_refused,
            self.registry._address_refused,
        ):
            rate._events.clear()
        self.registry._usage.clear()
        self.registry.addresses._seen.clear()
        self.grid.reader_writes.clear()


def refused(answer: httpx.Response, refusal: DemoRefusal) -> bool:
    """Whether the answer is this refusal, with its status and its words."""
    return bool(answer.status_code == refusal.status and answer.json() == refusal.content())


async def touch(client: httpx.AsyncClient) -> httpx.Response:
    """A small write that makes the copy and changes no record."""
    return await client.post(
        "/api/v1/alerts/assign", json={"rule_name": "no such rule", "unassign": True}
    )


@contextlib.asynccontextmanager
async def running_demo(data: Path, **update: Any) -> AsyncIterator[Demo]:
    """Start the real app as the interactive demo, and stop it at the end."""
    grid = ViewGrid().start()
    clock = Clock()
    settings = demo_settings(grid.url, data, **update)
    try:
        with (
            patch("soc_ai.main.get_settings", return_value=settings),
            # A test process is larger than the hosted demo.
            patch.object(limits, "NEW_COPY_RSS_STOP_BYTES", 2**40),
            patch("soc_ai.demo.sandbox.DemoRegistry", functools.partial(DemoRegistry, clock=clock)),
        ):
            app = create_app()
            async with app.router.lifespan_context(app):
                yield Demo(app, grid, settings, clock)
    finally:
        grid.stop()
