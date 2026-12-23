"""The acknowledge of events reads the state of each alert before its write.

A real grid, 2026-12-21: a second press of POST /api/v1/alerts/ack-events on
the same alert sent a second write to Security Onion and answered acked 1,
already_acked 0. The route now reads the state of each alert with a known
time first. An alert that the grid holds acknowledged gets no write and
counts in ``already_acked``. A read that fails or answers in part sends no
write at all, as the group acknowledge does.

The data is synthetic: placeholder ids and times.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from elastic_transport import ConnectionTimeout
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.so_client.elastic import EsSearchResult, GridPartialResultsError

_STAMP = "2026-12-18T10:00:00.123Z"


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


class _Writes:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def __call__(self, tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, Any]:
        self.calls.append(str(args["alert_id"]))
        return {"ok": True}, None


def _hit(alert_id: str, *, acked: bool) -> dict[str, Any]:
    return {"_id": alert_id, "_source": {"event": {"acknowledged": acked}}}


def _post(client: TestClient, ids: list[str], *, times: bool = True) -> Any:
    body: dict[str, Any] = {"es_ids": ids}
    if times:
        body["times"] = dict.fromkeys(ids, _STAMP)
    return client.post("/api/v1/alerts/ack-events", json=body)


def test_a_repeat_acknowledge_sends_no_second_write(client: TestClient) -> None:
    search = AsyncMock(
        return_value=EsSearchResult(total=1, took_ms=1, hits=[_hit("ev-a", acked=True)])
    )
    writes = _Writes()
    with (
        patch.object(client.app.state.elastic, "search", search),  # type: ignore[attr-defined]
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        res = _post(client, ["ev-a"])
    assert res.status_code == 200, res.text
    assert writes.calls == []
    body = res.json()
    assert body["acked"] == 0
    assert body["already_acked"] == 1
    assert body["failed"] == 0
    # The read asks for a complete answer, so a partial answer is no "open".
    assert search.await_args is not None
    assert search.await_args.kwargs.get("require_complete") is True


def test_only_the_open_alerts_take_a_write(client: TestClient) -> None:
    hits = [_hit("ev-a", acked=True), _hit("ev-b", acked=False)]
    search = AsyncMock(return_value=EsSearchResult(total=2, took_ms=1, hits=hits))
    writes = _Writes()
    with (
        patch.object(client.app.state.elastic, "search", search),  # type: ignore[attr-defined]
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        res = _post(client, ["ev-a", "ev-b"])
    assert res.status_code == 200, res.text
    assert writes.calls == ["ev-b"]
    assert (res.json()["acked"], res.json()["already_acked"]) == (1, 1)


@pytest.mark.parametrize(
    "error",
    [
        ConnectionTimeout("the grid did not answer"),
        GridPartialResultsError("2 of 9 shards failed", shards_failed=2, shards_total=9),
    ],
)
def test_a_failed_read_sends_no_write(client: TestClient, error: Exception) -> None:
    search = AsyncMock(side_effect=error)
    writes = _Writes()
    with (
        patch.object(client.app.state.elastic, "search", search),  # type: ignore[attr-defined]
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        res = _post(client, [f"ev-{i}" for i in range(6)])
    assert res.status_code == 503, res.text
    assert writes.calls == []


def test_control_an_alert_with_no_time_takes_its_write_with_no_read(client: TestClient) -> None:
    # No read with no window: one id with no window took 37.8 s on the range.
    search = AsyncMock(side_effect=AssertionError("no read for an alert with no time"))
    writes = _Writes()
    with (
        patch.object(client.app.state.elastic, "search", search),  # type: ignore[attr-defined]
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        res = _post(client, ["ev-untimed"], times=False)
    assert res.status_code == 200, res.text
    assert writes.calls == ["ev-untimed"]
    assert res.json()["acked"] == 1
