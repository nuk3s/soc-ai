"""Two overlapping calls of ``POST /hunt`` start one investigation (panel of 1.6.2, L13).

The route read the newest investigation of the alert, and the row of a new one
existed only after more reads. Two calls that read before either row existed
both started an investigation. The route now holds one lock for each alert
from that read until the row exists.

The data is synthetic: placeholder ids and rule names.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation
from sqlalchemy import select

from tests.test_dogfood_20261006_investigation import client

__all__ = ["client"]


async def _slow_start(_self: Any, state: Any, *, alert_id: str, started_by: str, **_kw: Any) -> str:
    """The start of an investigation: the row exists a moment after the call."""
    await asyncio.sleep(0.2)
    async with state.db_sessionmaker() as db:
        inv = await inv_svc.create(db, alert_es_id=alert_id, started_by=started_by, rule_name="R")
        return str(inv.id)


def _start(client: TestClient, ids: list[str], start: Any = _slow_start) -> list[Any]:
    with (
        patch(
            "soc_ai.api.webui.routes_hunts.resolve_alert_for_hunt",
            AsyncMock(return_value=(True, "R")),
        ),
        patch("soc_ai.webui.hunt_manager.HuntManager.start", start),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        calls = [pool.submit(client.post, "/api/v1/hunt", json={"alert_id": i}) for i in ids]
        return [c.result() for c in calls]


def _rows(client: TestClient) -> list[str]:
    async def read() -> list[str]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return list((await db.scalars(select(Investigation.alert_es_id))).all())

    return asyncio.run(read())


def test_two_overlapping_starts_of_one_alert_make_one_investigation(client: TestClient) -> None:
    answers = _start(client, ["alert-1", "alert-1"])
    assert sorted(a.status_code for a in answers) == [200, 409]
    started = next(a for a in answers if a.status_code == 200).json()["investigation_id"]
    refused = next(a for a in answers if a.status_code == 409).json()["detail"]
    assert refused["reason"] == "hunt_in_progress"
    assert refused["running_inv_id"] == started
    assert refused["hint"] == (
        "An investigation is already running for this alert. "
        "Open it, or cancel it before you start another."
    )
    assert _rows(client) == ["alert-1"]


def test_control_two_alerts_both_start(client: TestClient) -> None:
    answers = _start(client, ["alert-1", "alert-2"])
    assert [a.status_code for a in answers] == [200, 200]
    assert sorted(_rows(client)) == ["alert-1", "alert-2"]


@pytest.mark.parametrize("ending", ["none", "raises"])
def test_control_a_start_that_failed_frees_the_alert(client: TestClient, ending: str) -> None:
    calls: list[str] = []

    async def first_fails(self: Any, state: Any, **kw: Any) -> str | None:
        calls.append(kw["alert_id"])
        if len(calls) > 1:
            return await _slow_start(self, state, **kw)
        await asyncio.sleep(0.1)
        if ending == "raises":
            raise RuntimeError("the start failed")
        return None

    client._transport.raise_server_exceptions = False  # type: ignore[attr-defined]
    answers = _start(client, ["alert-1", "alert-1"], first_fails)
    assert sorted(a.status_code for a in answers)[0] == 200
    assert calls == ["alert-1", "alert-1"]
    assert _rows(client) == ["alert-1"]
