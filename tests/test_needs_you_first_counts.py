"""The first read of Needs you after a start states the alert count of each campaign.

The refresh loop reads the count from the grid some time after the start, and
the campaign page reads it on a visit. The first read of
``GET /needs-you/items`` came before both, so its campaign rows had no count
and a later read had it. The suite turns the loop off, so the app of each test
is a server at its first read. The data is synthetic.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_meta
from soc_ai.campaigns import service
from soc_ai.config import Settings
from soc_ai.webui.alerts_query import GroupPage

from tests.chat_action_helpers import app_client
from tests.test_campaign_service import _built, _Grid, _grid_answer


class _Counted(_Grid):
    """A grid that counts the reads of campaign events. The page reads the grid for more."""

    async def search(self, index: str, query: dict[str, Any], **kwargs: Any) -> Any:
        if "pairs" not in (kwargs.get("aggs") or {}):
            raise ConnectionError("this grid answers the read of a campaign only")
        return await super().search(index, query, **kwargs)


class _Hangs(_Counted):
    """A grid that takes the read and does not answer. The wait of the page ends at that step.

    The wait also covers the store work before the read. A short real wait ended
    before that work on a busy machine, and the grid then got no read.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__(_grid_answer(40), delay=60)
        self.waits: list[asyncio.Timeout] = []
        real = asyncio.timeout

        def timeout(delay: float | None) -> asyncio.Timeout:
            made = real(delay)
            if delay == routes_meta.FIRST_COUNTS_WAIT_S:
                self.waits.append(made)
            return made

        monkeypatch.setattr(asyncio, "timeout", timeout)

    async def search(self, index: str, query: dict[str, Any], **kwargs: Any) -> Any:
        if "pairs" in (kwargs.get("aggs") or {}):
            for wait in self.waits:
                wait.reschedule(asyncio.get_running_loop().time())
        return await super().search(index, query, **kwargs)


@pytest.fixture
def client(settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    # No test here measures the wait, so a slow machine must not end it.
    monkeypatch.setattr(routes_meta, "FIRST_COUNTS_WAIT_S", 301.0)
    with (
        patch("soc_ai.webui.alerts_query.fetch_groups", AsyncMock(return_value=GroupPage([], 0))),
        app_client(settings_kratos) as c,
    ):
        c.portal.call(_built, c.app.state.db_sessionmaker)  # type: ignore[union-attr, attr-defined]
        yield c


def _detail(client: TestClient) -> str:
    res = client.get("/api/v1/needs-you/items")
    assert res.status_code == 200, res.text
    (item,) = [i for i in res.json()["items"] if i["type"] == "campaign"]
    return str(item["detail"])


def _grid(client: TestClient, grid: Any) -> Any:
    client.app.state.elastic = grid  # type: ignore[attr-defined]
    return grid


def test_the_first_read_states_the_alert_count(client: TestClient) -> None:
    grid = _grid(client, _Counted(_grid_answer(40)))
    assert "40 alerts." in _detail(client)
    assert "40 alerts." in _detail(client)
    # The store holds the count, so the second read asks the grid nothing.
    assert grid.calls == 1


def test_a_grid_that_does_not_answer_holds_one_read_for_a_short_time(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    grid = _grid(client, _Hangs(monkeypatch))
    start = time.monotonic()
    assert "alert" not in _detail(client)
    assert "alert" not in _detail(client)
    assert time.monotonic() - start < 30
    assert grid.calls == 1
    # The page set its own wait, once. The limit of a grid read is a longer one.
    assert len(grid.waits) == 1
    # After the wait between two tries, a grid that answers gives the count.
    client.app.state._first_counts_tried = {}  # type: ignore[attr-defined]
    _grid(client, _Counted(_grid_answer(40)))
    assert "40 alerts." in _detail(client)


def test_a_grid_that_the_health_probe_found_down_gets_no_read(client: TestClient) -> None:
    client.app.state._health_probe_cache = (time.monotonic(), {"es": {"ok": False}})  # type: ignore[attr-defined]
    grid = _grid(client, _Counted(_grid_answer(40)))
    assert "alert" not in _detail(client)
    assert grid.calls == 0


def test_control_the_loop_still_reads_a_count_that_the_page_did_not_get(
    client: TestClient, settings_kratos: Settings
) -> None:
    _grid(client, _Counted())
    assert "alert" not in _detail(client)
    maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]

    async def wake() -> int:
        async with maker() as db:
            grid: Any = _Counted(_grid_answer(40))
            return await service.refresh_behind(db, grid, settings_kratos)

    assert client.portal.call(wake) == 1  # type: ignore[union-attr]
    assert "40 alerts." in _detail(client)
