"""The rule items of an Acknowledge press count their alerts in four parts (round 2, lane 2).

The rule handler collapsed the result of each decision into one result for the
rule, so the alert counts of a stop and its cause were lost (dogfood
2026-12-16, F13). Each write of a decision passes the time of its alert, so
Security Onion searches a narrow range.

The grid and the Security Onion write are fakes, and the data is synthetic.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Investigation
from soc_ai.tools import write_exec
from soc_ai.webui import bulk_writes
from sqlalchemy import update

from tests.test_rule_bulk_handler import (
    RULES,
    WRITE_PATH,
    execute,
    grid,
    preview,
    rules_filter,
    run,
)
from tests.test_rule_decision_api import _client
from tests.test_rule_decision_selection import seed_fp

EVENT_AT = utcnow().replace(microsecond=0) - timedelta(days=3)


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with patch.object(bulk_writes, "REREAD_PAUSE_S", 0.0):
        yield from _client(settings_kratos.model_copy(update={"auto_ack_fp_enabled": True}))


def seed(client: TestClient, alert_id: str, rule: str) -> None:
    """One open false positive of ``rule`` with its event at :data:`EVENT_AT`."""

    async def work(maker: Any) -> None:
        run_id = await seed_fp(maker, alert_id, rule=rule)
        async with maker() as db:
            await db.execute(
                update(Investigation).where(Investigation.id == run_id).values(event_at=EVENT_AT)
            )
            await db.commit()

    run(client, work)
    grid(client).add(alert_id)
    grid(client).docs[alert_id]["rule"]["name"] = rule


class Writer:
    """The Security Onion write: no answer on call number ``timeout_on``, and each call."""

    def __init__(self, client: TestClient, timeout_on: int | None = None) -> None:
        self.client = client
        self.timeout_on = timeout_on
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, Any]:
        self.calls.append(dict(args))
        if len(self.calls) == self.timeout_on:
            return None, write_exec.WriteError(
                "tool invocation failed: ReadTimeout: read timed out",
                write_exec.SYSTEMIC_GRID,
                refused=True,
                answered=False,
            )
        grid(self.client).docs[args["alert_id"]]["event"]["acknowledged"] = True
        return {"ok": True}, None


def _press(client: TestClient, writer: Writer, reread: Any) -> dict[str, Any]:
    answer = preview(client, **rules_filter())
    with (
        patch(WRITE_PATH, writer),
        patch("soc_ai.webui.bulk_writes.reread_acknowledged", reread),
    ):
        res = execute(client, answer, "acknowledge")
        assert res.status_code == 202, res.text
        return wait(client, res.json()["press_id"])


def wait(client: TestClient, press_id: int) -> dict[str, Any]:
    """The press after its end. The machine of the gates is loaded, so the wait is long."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        found: dict[str, Any] = client.get(f"/api/v1/bulk/presses/{press_id}").json()
        if found["state"] != "running":
            return found
        client.portal.call(asyncio.sleep, 0.05)  # type: ignore[union-attr]
    raise AssertionError(f"press {press_id} still runs")


def _items(client: TestClient, press_id: int) -> dict[str, dict[str, Any]]:
    async def work(maker: Any) -> list[dict[str, Any]]:
        from soc_ai.store.models import BulkPress

        async with maker() as db:
            row = await db.get(BulkPress, press_id)
            assert row is not None
            return list((row.results or {}).get("items") or [])

    found: list[dict[str, Any]] = run(client, work)
    return {i["id"]: i for i in found}


def _parts(press: dict[str, Any]) -> int:
    return (
        press["alerts"]
        + press["alerts_failed"]
        + press["alerts_unconfirmed"]
        + press["alerts_no_write"]
    )


def test_a_rule_whose_write_got_no_answer_counts_each_part(client: TestClient) -> None:
    # Four alerts of the first rule. The second write gets no answer, and the
    # read after it finds the alert open. The write can still end after the
    # read, so the alert is not confirmed (round 2 dogfood, safety S4). The
    # last two alerts get no write, and the later rules are held back.
    for i in range(4):
        seed(client, f"ev-a-{i}", RULES[0])
    seed(client, "ev-b-0", RULES[1])
    seed(client, "ev-c-0", RULES[2])
    writer = Writer(client, timeout_on=2)
    press = _press(client, writer, AsyncMock(return_value=False))
    # The writes stop at the write with no answer: two writes of the first rule.
    assert len(writer.calls) == 2
    assert {c["alert_id"] for c in writer.calls} <= {f"ev-a-{i}" for i in range(4)}
    assert press["alerts_planned"] == 6
    assert (press["alerts"], press["alerts_failed"], press["alerts_unconfirmed"]) == (1, 0, 1)
    # Two alerts of the first rule, and one alert of each held rule.
    assert press["alerts_no_write"] == 4
    assert _parts(press) == press["alerts_planned"]
    item = _items(client, press["press_id"])[RULES[0]]
    assert (item["alerts"], item["alerts_unconfirmed"], item["alerts_no_write"]) == (1, 1, 2)
    assert "alerts_failed" not in item
    assert press["cause"] == "grid"


def test_a_rule_whose_reread_failed_counts_the_alert_as_unconfirmed(client: TestClient) -> None:
    for i in range(3):
        seed(client, f"ev-a-{i}", RULES[0])
    writer = Writer(client, timeout_on=2)
    press = _press(client, writer, AsyncMock(return_value=None))
    assert (press["alerts"], press["alerts_unconfirmed"], press["alerts_no_write"]) == (1, 1, 1)
    assert _parts(press) == 3
    item = _items(client, press["press_id"])[RULES[0]]
    assert item["alerts_unconfirmed"] == 1
    assert "alerts_failed" not in item


def test_each_write_of_a_rule_decision_passes_the_time_of_its_alert(client: TestClient) -> None:
    seed(client, "ev-a-0", RULES[0])
    writer = Writer(client)
    press = _press(client, writer, AsyncMock(return_value=None))
    assert press["state"] == "done", press
    assert writer.calls == [{"alert_id": "ev-a-0", "alert_time": EVENT_AT.isoformat() + "Z"}]
    assert (press["alerts"], press["alerts_no_write"]) == (1, 0)


def test_the_hint_of_a_refused_write_states_the_cause_and_no_count(client: TestClient) -> None:
    # The toast states the counts, and then the hint of the first failed
    # item. It read "1 alert failed. 1 alert failed." and named no cause.
    seed(client, "ev-a-0", RULES[0])
    refusal = write_exec.WriteError("ack_alert returned 400", refused=True)
    writer = AsyncMock(return_value=(None, refusal))
    press = _press(client, writer, AsyncMock(return_value=None))  # type: ignore[arg-type]
    assert (press["alerts"], press["alerts_failed"], press["cause"]) == (0, 1, None)
    assert [f["hint"] for f in press["failed"]] == ["Security Onion did not accept the write."]


def test_a_failed_write_with_no_known_cause_claims_none(client: TestClient) -> None:
    seed(client, "ev-a-0", RULES[0])
    writer = AsyncMock(return_value=(None, write_exec.WriteError("a tool error")))
    press = _press(client, writer, AsyncMock(return_value=None))  # type: ignore[arg-type]
    assert press["alerts_failed"] == 1
    assert [f["hint"] for f in press["failed"]] == [None]


@pytest.mark.parametrize(
    ("error", "hint"),
    [
        (
            write_exec.WriteError("ack_alert returned 400", refused=True),
            "Security Onion did not accept the write.",
        ),
        (write_exec.WriteError("a tool error"), None),
    ],
)
def test_a_rule_with_one_failed_alert_of_two_is_no_success(
    client: TestClient, error: write_exec.WriteError, hint: str | None
) -> None:
    # The rule was "done", so the toast had the success tone, and the cause
    # did not reach it. An alert group with the same result is "failed".
    for i in range(2):
        seed(client, f"ev-a-{i}", RULES[0])
    writer = AsyncMock(side_effect=[({"ok": True}, None), (None, error)])
    press = _press(client, writer, AsyncMock(return_value=None))  # type: ignore[arg-type]
    assert (press["alerts"], press["alerts_failed"], press["cause"]) == (1, 1, None)
    assert press["state"] == "failed"
    assert [(f["id"], f["hint"]) for f in press["failed"]] == [(RULES[0], hint)]


def test_a_press_with_one_full_rule_and_one_part_rule_is_partial(client: TestClient) -> None:
    seed(client, "ev-a-0", RULES[0])
    for i in range(2):
        seed(client, f"ev-b-{i}", RULES[1])
    refusal = write_exec.WriteError("ack_alert returned 400", refused=True)

    async def writer(_tool: str, args: dict[str, Any], **_kw: Any) -> tuple[Any, Any]:
        return (None, refusal) if args["alert_id"] == "ev-b-1" else ({"ok": True}, None)

    press = _press(client, writer, AsyncMock(return_value=None))  # type: ignore[arg-type]
    assert (press["alerts"], press["alerts_failed"], press["done"]) == (2, 1, 1)
    assert press["state"] == "partial"
    assert len(press["failed"]) == 1


def test_a_rule_with_an_unconfirmed_write_is_unconfirmed(client: TestClient) -> None:
    for i in range(2):
        seed(client, f"ev-a-{i}", RULES[0])
    press = _press(client, Writer(client, timeout_on=2), AsyncMock(return_value=False))
    assert (press["alerts"], press["alerts_failed"], press["alerts_unconfirmed"]) == (1, 0, 1)
    assert (press["done"], press["unconfirmed"], press["failed"]) == (0, 1, [])
    assert _items(client, press["press_id"])[RULES[0]]["reason"] == "grid"
