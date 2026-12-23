"""Two overlapping presses of a group acknowledge write each alert once (review 3, T6).

Review 3, T6 asked for tests of overlapping requests and of a cancel at the
finish. The cancel at the finish of an investigation has its tests in
``tests/test_runner_cancel_at_finish.py``. These tests press the group
acknowledge of one action card twice at the same time. The execute route
holds the lock of the action while it writes and stores its receipt, so the
second press reads the receipt and writes nothing.

The data is synthetic: placeholder ids, addresses and rule names.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from tests.test_dogfood_20261006_investigation import _ACK, _GROUP, _seed, client

__all__ = ["client"]


class _SlowWrites:
    """The write path: each write waits, so the two presses overlap."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.in_flight = 0
        self.most = 0

    async def __call__(self, tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, Any]:
        self.in_flight += 1
        self.most = max(self.most, self.in_flight)
        try:
            await asyncio.sleep(0.05)
            self.calls.append(str(args["alert_id"]))
        finally:
            self.in_flight -= 1
        return {"ok": True}, None


def _two_presses(client: TestClient, path: str, body: dict[str, Any] | None = None) -> list[Any]:
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(client.post, path, json=body) for _ in range(2)]
        return [f.result() for f in futures]


def test_two_overlapping_presses_of_a_card_write_each_alert_once(client: TestClient) -> None:
    inv_id = asyncio.run(_seed(client, alert_es_id="own", rule_name="R", actions=[_ACK]))
    writes = _SlowWrites()
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_GROUP)),
        patch("soc_ai.api.webui._timeline._alert_ack_state", AsyncMock(return_value=False)),
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        answers = _two_presses(client, f"/api/v1/investigations/{inv_id}/actions/0/execute")
    assert [a.status_code for a in answers] == [200, 200]
    details = [a.json()["detail"] for a in answers]
    # One press wrote the group, and the other read its receipt.
    assert details.count("Already executed. soc-ai did not repeat it.") == 1
    assert sum(d.startswith("Acknowledged 4 alerts of this rule") for d in details) == 1
    assert sorted(writes.calls) == ["e1", "e2", "e3", "own"]
    # The writes go one at a time, also across the two presses.
    assert writes.most == 1
