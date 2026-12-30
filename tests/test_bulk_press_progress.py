"""The progress of an Acknowledge press, and its record after a restart (review 2026-12-15).

An Acknowledge press saved its progress after each 100 results. One result
of a rule is the whole decision of the rule, so a press of fewer than 100
rules read done 0 and alerts 0 while it wrote to Security Onion. A restart
then left a record of zero alerts and zero held back for writes that landed.

* An Acknowledge press saves its progress after each result.
* After a restart, the target that the work was on is ``unconfirmed``, because
  Security Onion can hold its acknowledge (P-13). Each later target is held
  back with the cause ``restart``.

The grid and the Security Onion write are fakes, and the data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.webui import bulk_verbs

from tests.test_rule_bulk_handler import (
    RULES,
    WRITE_PATH,
    execute,
    grid,
    preview,
    rules_filter,
    seed,
)
from tests.test_rule_decision_api import _client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


def _press(client: TestClient, press_id: int) -> dict[str, Any]:
    found: dict[str, Any] = client.get(f"/api/v1/bulk/presses/{press_id}").json()
    return found


def test_an_acknowledge_press_states_its_progress_and_its_restart(client: TestClient) -> None:
    for n, rule in enumerate(RULES):
        seed(client, f"ev-{n}", rule)
    answer = preview(client, **rules_filter())
    calls: list[str] = []
    gate = asyncio.Event()

    async def write(tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, str | None]:
        calls.append(args["alert_id"])
        if len(calls) == 3:
            # The write of the third rule hangs: the press still works.
            await gate.wait()
        grid(client).docs[args["alert_id"]]["event"]["acknowledged"] = True
        return {"ok": True}, None

    with patch(WRITE_PATH, AsyncMock(side_effect=write)):
        res = execute(client, answer, "acknowledge")
        assert res.status_code == 202, res.text
        press_id = res.json()["press_id"]
        for _ in range(300):
            if len(calls) >= 3:
                break
            client.portal.call(asyncio.sleep, 0.01)  # type: ignore[union-attr]
        mid = _press(client, press_id)
        assert mid["state"] == "running"
        assert (mid["done"], mid["alerts"], mid["remaining"]) == (2, 2, 1)
        # A restart: the new process holds no work of the press.
        running = bulk_verbs._running(client.app.state)  # type: ignore[attr-defined]
        kept = running.pop(press_id)
        after = _press(client, press_id)
        running[press_id] = kept
        client.portal.call(gate.set)  # type: ignore[union-attr]
        for _ in range(300):
            if _press(client, press_id)["state"] != "running":
                break
            client.portal.call(asyncio.sleep, 0.01)  # type: ignore[union-attr]
    assert after["state"] == "stopped"
    assert after["cause"] == "restart"
    assert (after["done"], after["alerts"]) == (2, 2)
    assert (after["unconfirmed"], after["held_back"]) == (1, 0)
    assert (after["alerts_unconfirmed"], after["alerts_no_write"]) == (1, 0)
