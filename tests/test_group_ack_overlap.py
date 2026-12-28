"""Two overlapping presses of a group acknowledge write each alert once (review 3, T6).

Review 3, T6 asked for tests of overlapping requests and of a cancel at the
finish. The cancel at the finish of an investigation has its tests in
``tests/test_runner_cancel_at_finish.py``. These tests press the group
acknowledge of one action card twice at the same time. The execute route
holds the lock of the action while it writes and stores its receipt, so the
second press reads the receipt and writes nothing.


The panel of 1.6.2 (L13) sent two calls of one group route at the same time.
Each one wrote each alert and answered "acked 2, already_acked 0". The guard
is in the shared fan-out (``ack_bounded``), so each group press has it: a press
sends no write for an alert whose write landed after the press read the grid.

The data is synthetic: placeholder ids, addresses and rule names.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_alert_actions import AckGroupIn
from soc_ai.store.models import InvestigationEvent
from soc_ai.tools.write_exec import WriteError
from soc_ai.webui import bulk_writes
from sqlalchemy import select

from tests.test_dogfood_20261006_investigation import _ACK, _GROUP, _seed, client

__all__ = ["client"]

# A test that waits for an event fails after this time. No result depends on it.
_GUARD_S = 60.0


class _SlowWrites:
    """The write path: each write waits, so the two presses overlap.

    With ``go`` set to an event, a write waits for that event and for no fixed time.
    """

    def __init__(self) -> None:
        self.go: threading.Event | None = None
        self.calls: list[str] = []
        self.in_flight = 0
        self.most = 0

    async def __call__(self, tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, Any]:
        self.in_flight += 1
        self.most = max(self.most, self.in_flight)
        try:
            if self.go is None:
                await asyncio.sleep(0.05)
            else:
                await asyncio.to_thread(self.go.wait, _GUARD_S)
            self.calls.append(str(args["alert_id"]))
        finally:
            self.in_flight -= 1
        return {"ok": True}, None


def _two_presses(
    client: TestClient,
    path: str,
    body: dict[str, Any] | None = None,
    go: threading.Event | None = None,
) -> list[Any]:
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(client.post, path, json=body) for _ in range(2)]
        if go is not None:
            # A press that ends with an error must not hold the writes of the other.
            for future in futures:
                future.add_done_callback(lambda _f: go.set())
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


_TWO = _GROUP[:2]
_GROUP_PATH = "/api/v1/alerts/ack-group"
_EVENTS_PATH = "/api/v1/alerts/ack-events"
_BODIES: dict[str, dict[str, Any]] = {
    _GROUP_PATH: {"rule_name": "R"},
    _EVENTS_PATH: {"es_ids": ["e1", "e2"]},
}


class _FirstFails(_SlowWrites):
    """The first write of an alert fails for that alert alone. Each later write lands."""

    async def __call__(self, tool: str, args: dict[str, Any], **kw: Any) -> tuple[Any, Any]:
        await super().__call__(tool, args, **kw)
        if len(self.calls) == 1:
            return None, WriteError("no such alert", None, refused=True)
        return {"ok": True}, None


def _overlap(client: TestClient, path: str, writes: _SlowWrites) -> list[dict[str, Any]]:
    """Two presses that both read the grid before the first write lands.

    A press that reads the grid after a write landed writes again, and that is
    correct. With a fixed time in the write, a busy machine could send the
    second press that late. The writes now wait until both presses are inside
    the fan-out, which comes after the read of each one.
    """
    inside: list[str] = []
    real = bulk_writes.ack_bounded
    writes.go = go = threading.Event()

    async def ack_bounded(*args: Any, **kwargs: Any) -> Any:
        inside.append(path)
        if len(inside) == 2:
            go.set()
        return await real(*args, **kwargs)

    with (
        patch.object(bulk_writes, "ack_bounded", ack_bounded),
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_TWO)),
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        answers = _two_presses(client, path, _BODIES[path], go)
    assert len(inside) == 2, "a press did not reach the fan-out"
    assert [a.status_code for a in answers] == [200, 200]
    return [a.json() for a in answers]


@pytest.mark.parametrize("path", [_GROUP_PATH, _EVENTS_PATH])
def test_two_overlapping_group_presses_write_each_alert_once(client: TestClient, path: str) -> None:
    writes = _SlowWrites()
    answers = _overlap(client, path, writes)
    assert sorted(writes.calls) == ["e1", "e2"]
    assert [a["acked"] + a["already_acked"] for a in answers] == [2, 2]
    assert sum(a["acked"] for a in answers) == 2
    assert [a["failed"] for a in answers] == [0, 0]


@pytest.mark.parametrize("path", [_GROUP_PATH, _EVENTS_PATH])
def test_control_a_failed_write_lets_the_other_press_write(client: TestClient, path: str) -> None:
    writes = _FirstFails()
    answers = _overlap(client, path, writes)
    # The alert whose write failed takes a second write, and the other takes one.
    assert sorted(writes.calls) == ["e1", "e1", "e2"]
    assert sum(a["acked"] for a in answers) == 2
    assert sorted(a["failed"] for a in answers) == [0, 1]


def test_a_later_press_that_reads_the_alert_open_writes_again(client: TestClient) -> None:
    """The guard holds for a press in progress only: Security Onion can open an alert again."""
    writes = _SlowWrites()
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", AsyncMock(return_value=_TWO)),
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        first = client.post(_GROUP_PATH, json=_BODIES[_GROUP_PATH]).json()
        second = client.post(_GROUP_PATH, json=_BODIES[_GROUP_PATH]).json()
    assert (first["acked"], second["acked"]) == (2, 2)
    assert writes.calls == ["e1", "e2", "e1", "e2"]


def _receipts(client: TestClient, inv_id: str) -> list[dict[str, Any]]:
    async def read() -> list[dict[str, Any]]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            rows = await db.scalars(
                select(InvestigationEvent.payload).where(
                    InvestigationEvent.investigation_id == inv_id,
                    InvestigationEvent.kind == "action_executed",
                )
            )
            return [json.loads(r) if isinstance(r, str) else r for r in rows.all()]

    return asyncio.run(read())


def test_a_card_whose_alerts_another_press_wrote_is_done(client: TestClient) -> None:
    """The card read each alert open, and a group press wrote them before the card did."""
    inv_id = asyncio.run(_seed(client, alert_es_id="e1", rule_name="R", actions=[_ACK]))
    writes = _SlowWrites()
    state = client.app.state  # type: ignore[attr-defined]

    async def read_then_lose(*_a: Any, **_kw: Any) -> list[Any]:
        await bulk_writes.ack_bounded(state, ["e1", "e2"], session_id="other", user="analyst-2")
        return _TWO

    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", read_then_lose),
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        body = client.post(f"/api/v1/investigations/{inv_id}/actions/0/execute").json()
    assert writes.calls == ["e1", "e2"]
    assert body["status"] == "executed"
    assert body["detail"] == "Another press acknowledged these alerts. soc-ai wrote nothing."
    assert body["count"] == 0
    receipt = _receipts(client, inv_id)[0]
    # The receipt closes the card and claims no write.
    assert (receipt["success"], receipt["acked"], receipt["alert"]) == (True, 0, "already")


@pytest.mark.parametrize("path", [_GROUP_PATH, _EVENTS_PATH])
def test_a_group_press_whose_alerts_another_press_wrote_writes_nothing(
    client: TestClient, path: str
) -> None:
    """The other press wrote after the read of this press and before its first write."""
    writes = _SlowWrites()
    state = client.app.state  # type: ignore[attr-defined]

    async def lose() -> None:
        await bulk_writes.ack_bounded(state, ["e1", "e2"], session_id="other", user="analyst-2")

    async def group_read(*_a: Any, **_kw: Any) -> list[Any]:
        await lose()
        return _TWO

    async def events_read(*_a: Any, **_kw: Any) -> set[str]:
        await lose()
        return set()

    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", group_read),
        patch.object(bulk_writes, "read_acknowledged", events_read),
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        body = client.post(path, json=_BODIES[path]).json()
    assert writes.calls == ["e1", "e2"]
    assert (body["acked"], body["already_acked"], body["failed"]) == (0, 2, 0)


def test_a_bulk_press_whose_alerts_another_press_wrote_skips_the_group(
    client: TestClient,
) -> None:
    from soc_ai.webui.bulk_handlers.alert_group import SKIP_NO_ALERTS, AlertGroupHandler
    from soc_ai.webui.bulk_verbs import Target

    state = client.app.state  # type: ignore[attr-defined]
    writes = _SlowWrites()

    async def read_then_lose(*_a: Any, **_kw: Any) -> list[Any]:
        await bulk_writes.ack_bounded(state, ["e1", "e2"], session_id="other", user="analyst-2")
        return _TWO

    ctx = SimpleNamespace(state=state, flt=SimpleNamespace(), by="analyst-1", press_id=1)
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", read_then_lose),
        patch(
            "soc_ai.webui.bulk_handlers.alert_group.ack_body", lambda *_a: AckGroupIn(rule_name="R")
        ),
        patch("soc_ai.tools.write_exec.execute_write_tool", writes),
    ):
        result, used, cause, _answered = asyncio.run(
            AlertGroupHandler()._one_group(
                ctx,  # type: ignore[arg-type]
                Target("alert_group", "suricata|R", {}, "R", None),
                "suricata",
                "R",
                budget=10,
                read_at=datetime(2026, 12, 24),
            )
        )
    assert writes.calls == ["e1", "e2"]
    assert (result.status, result.reason, used, cause) == ("skipped", SKIP_NO_ALERTS, 0, None)


def test_a_campaign_counts_the_alerts_that_another_press_wrote(client: TestClient) -> None:
    """The change of the campaign states the alerts of its scope that are acknowledged."""
    from soc_ai.api.webui.routes_campaigns import _acknowledge_ids

    app = client.app
    writes = _SlowWrites()

    async def close() -> dict[str, Any]:
        since = time.monotonic()
        state = app.state  # type: ignore[attr-defined]
        await bulk_writes.ack_bounded(state, ["e1", "e2"], session_id="other", user="analyst-2")
        request: Any = SimpleNamespace(app=app)
        return await _acknowledge_ids(request, 1, ["e1", "e2"], "analyst-1", None, since)

    with patch("soc_ai.tools.write_exec.execute_write_tool", writes):
        detail = asyncio.run(close())
    assert writes.calls == ["e1", "e2"]
    # The page must not name this person for the two writes of the other press.
    assert detail == {"alerts": 2, "failed": 0, "by": "analyst-1", "already": 2}
