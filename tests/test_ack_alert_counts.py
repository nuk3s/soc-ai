"""A press states its alerts in four parts that add up to the alerts of its plan (round 2, lane 2).

Dogfood 2026-12-16, F13: "the numbers do not add up". The group and the rule
handlers collapsed the result of each write into one result for each group
or rule, so the press counted items for the trouble and alerts for the
acknowledge. The range, 2026-12-18: a press of 6 alerts acknowledged 2 in
Security Onion and stated 0.

Each item of an Acknowledge now counts its alerts: acknowledged (``alerts``),
``alerts_failed``, ``alerts_unconfirmed`` and ``alerts_no_write``. The press
adds them up. An item that the press never reached has no count of its own,
so an ended press counts the rest of its plan as alerts with no write.

The data is synthetic: placeholder addresses and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.webui import bulk_verbs, bulk_writes
from soc_ai.webui.alerts_query import AlertEvent
from soc_ai.webui.bulk_verbs import ItemResult

ORIGIN = {"Origin": "http://testserver"}
RULE_A = "ET POLICY curl User-Agent Outbound"
RULE_B = "ET SCAN Possible Nmap User-Agent"
STAMP = "2026-12-15T08:00:00Z"


class Audit:
    async def log_kind(self, *_args: Any, **_kwargs: Any) -> None:
        return None


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
        patch.object(bulk_writes, "REREAD_PAUSE_S", 0.0),
    ):
        app = create_app()
        with TestClient(app) as c:
            app.state.audit = Audit()
            yield c


def _events(prefix: str, n: int) -> list[AlertEvent]:
    return [
        AlertEvent(
            es_id=f"{prefix}-{i}",
            timestamp=STAMP,
            src="192.0.2.1",
            dst="192.0.2.2",
            severity="low",
            host="wks-1",
        )
        for i in range(n)
    ]


class Grid:
    def __init__(self, groups: dict[str, int]) -> None:
        self.events = {rule: _events(rule[:6].replace(" ", "x"), n) for rule, n in groups.items()}

    async def fetch(self, *_args: Any, **kw: Any) -> list[AlertEvent]:
        events = self.events.get(kw["rule_name"], [])
        offset = int(kw.get("offset") or 0)
        return events[offset : offset + int(kw.get("size") or 200)]

    async def count(self, *_args: Any, **kw: Any) -> int:
        return len(self.events.get(kw["rule_name"], []))


class Tool:
    """The ``ack_alert`` tool: the planned failure of each write, and the arguments of each call."""

    def __init__(self, errors: dict[str, Exception]) -> None:
        self.errors = errors
        self.calls: list[dict[str, Any]] = []

    def spec(self) -> Any:
        from soc_ai.tools._registry import ToolSpec

        async def fn(
            alert_id: str,
            comment: str | None = None,
            *,
            alert_time: str | None = None,
            auth: Any,
            settings: Any = None,
        ) -> dict[str, Any]:
            self.calls.append({"alert_id": alert_id, "alert_time": alert_time})
            error = self.errors.get(alert_id)
            if error is not None:
                raise error
            return {"ok": True}

        return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


def _flt(*rules: str) -> dict[str, Any]:
    return {
        "types": ["alert_group"],
        "rules": [f"suricata|{r}" for r in rules],
        "newer_than_minutes": 1440,
    }


def _press(client: TestClient, grid: Grid, tool: Tool, reread: Any, *rules: str) -> dict[str, Any]:
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", grid.fetch),
        patch("soc_ai.webui.alerts_query.count_group_events", grid.count),
    ):
        res = client.post(
            "/api/v1/bulk/preview", json={"scope": "alerts", "filter": _flt(*rules)}, headers=ORIGIN
        )
        assert res.status_code == 200, res.text
        answer = res.json()
        plan = next(p for p in answer["plans"] if p["verb"] == "acknowledge")
        body = {"token": answer["token"], "verb": "acknowledge", "expected": plan["applies"]}
        with (
            patch("soc_ai.tools.write_exec.get_tool", return_value=tool.spec()),
            patch("soc_ai.webui.bulk_writes.reread_acknowledged", reread),
        ):
            res = client.post("/api/v1/bulk/execute", json=body, headers=ORIGIN)
            assert res.status_code == 202, res.text
            press: dict[str, Any] = res.json()
            for _ in range(400):
                if press["state"] != "running":
                    return press
                asyncio.run(asyncio.sleep(0.05))
                press = client.get(f"/api/v1/bulk/presses/{press['press_id']}").json()
    raise AssertionError("the press did not end")


def _items(client: TestClient, press_id: int) -> dict[str, dict[str, Any]]:
    async def work(maker: Any) -> list[dict[str, Any]]:
        from soc_ai.store.models import BulkPress

        async with maker() as db:
            row = await db.get(BulkPress, press_id)
            assert row is not None
            return list((row.results or {}).get("items") or [])

    found = asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]
    return {i["id"]: i for i in found}


def _parts(press: dict[str, Any]) -> int:
    return (
        press["alerts"]
        + press["alerts_failed"]
        + press["alerts_unconfirmed"]
        + press["alerts_no_write"]
    )


_TIMEOUT = httpx.ReadTimeout("read timed out")


def test_the_press_of_the_range_states_what_landed_and_adds_up(client: TestClient) -> None:
    # Six alerts. The third write gets no answer, and the read after it
    # finds the alert open. The write can still end after the read, so the
    # alert is not confirmed (round 2 dogfood, safety S4). The three alerts
    # after it get no write.
    grid = Grid({RULE_A: 6})
    first = grid.events[RULE_A][2].es_id
    tool = Tool({first: _TIMEOUT})
    press = _press(client, grid, tool, AsyncMock(return_value=False), RULE_A)
    assert len(tool.calls) == 3
    assert press["alerts_planned"] == 6
    assert (press["alerts"], press["alerts_failed"], press["alerts_unconfirmed"]) == (2, 0, 1)
    assert press["alerts_no_write"] == 3
    assert _parts(press) == press["alerts_planned"]
    assert press["cause"] == "grid"
    item = _items(client, press["press_id"])[f"suricata|{RULE_A}"]
    assert (item["status"], item["reason"]) == ("unconfirmed", "grid")
    assert (item["alerts"], item["alerts_unconfirmed"], item["alerts_no_write"]) == (2, 1, 3)
    assert "alerts_failed" not in item
    assert item["hint"] == (
        "soc-ai acknowledged 2 alerts of the group. Security Onion did not answer the write "
        "of 1 alert. A read after it found the alert open. The write can still take effect. "
        "3 alerts got no write."
    )


def test_a_write_with_no_answer_that_landed_counts_as_acknowledged(client: TestClient) -> None:
    grid = Grid({RULE_A: 6})
    tool = Tool({grid.events[RULE_A][2].es_id: _TIMEOUT})
    press = _press(client, grid, tool, AsyncMock(return_value=True), RULE_A)
    assert (press["alerts"], press["alerts_failed"], press["alerts_no_write"]) == (3, 0, 3)
    assert _parts(press) == 6
    item = _items(client, press["press_id"])[f"suricata|{RULE_A}"]
    assert "A read after it found the alert acknowledged." in item["hint"]


def test_a_reread_that_fails_leaves_the_alert_unconfirmed(client: TestClient) -> None:
    grid = Grid({RULE_A: 6})
    tool = Tool({grid.events[RULE_A][2].es_id: _TIMEOUT})
    press = _press(client, grid, tool, AsyncMock(return_value=None), RULE_A)
    assert (press["alerts"], press["alerts_unconfirmed"], press["alerts_no_write"]) == (2, 1, 3)
    assert _parts(press) == 6
    item = _items(client, press["press_id"])[f"suricata|{RULE_A}"]
    assert item["status"] == "unconfirmed"


def test_the_groups_that_the_press_never_reached_count_as_no_write(client: TestClient) -> None:
    # The second group is held back with no read: its 4 planned alerts got
    # no write.
    grid = Grid({RULE_A: 6, RULE_B: 4})
    tool = Tool({grid.events[RULE_A][2].es_id: _TIMEOUT})
    press = _press(client, grid, tool, AsyncMock(return_value=False), RULE_A, RULE_B)
    assert len(tool.calls) == 3
    assert press["alerts_planned"] == 10
    assert (press["alerts"], press["alerts_unconfirmed"], press["alerts_no_write"]) == (2, 1, 7)
    assert _parts(press) == 10
    items = _items(client, press["press_id"])
    assert items[f"suricata|{RULE_B}"]["status"] == "held_back"


def test_each_write_of_a_group_passes_the_time_of_its_alert(client: TestClient) -> None:
    grid = Grid({RULE_A: 3})
    tool = Tool({})
    press = _press(client, grid, tool, AsyncMock(return_value=None), RULE_A)
    assert press["state"] == "done"
    assert [c["alert_time"] for c in tool.calls] == ["2026-12-15T08:00:00Z"] * 3
    assert (press["alerts"], press["alerts_no_write"]) == (3, 0)


def test_control_a_clean_press_has_no_part_of_trouble(client: TestClient) -> None:
    grid = Grid({RULE_A: 4, RULE_B: 2})
    press = _press(client, grid, Tool({}), AsyncMock(return_value=None), RULE_A, RULE_B)
    assert press["state"] == "done"
    assert (press["alerts"], press["alerts_failed"], press["alerts_unconfirmed"]) == (6, 0, 0)
    assert press["alerts_no_write"] == 0


# ── the item result and the press ─────────────────────────────────────────


def test_an_item_result_keeps_its_alert_counts_through_the_store() -> None:
    item = ItemResult(
        "rule",
        "ET X",
        "failed",
        "grid",
        alerts=2,
        alerts_failed=1,
        alerts_unconfirmed=4,
        alerts_no_write=3,
    )
    raw = item.to_json()
    assert raw["alerts_failed"] == 1
    assert raw["alerts_unconfirmed"] == 4
    assert raw["alerts_no_write"] == 3
    assert ItemResult.from_json(raw) == item
    # A count of zero stays out of the stored row, as ``alerts`` does.
    assert "alerts_failed" not in ItemResult("rule", "ET X", "done", alerts=2).to_json()


def _row(
    items: list[dict[str, Any]],
    *,
    planned: int | None,
    state: str,
    count: int | None = None,
    new: bool = True,
    cause: str | None = None,
) -> Any:
    """A stored press row. ``new`` marks a press of this release, which states its alert parts."""
    from datetime import UTC, datetime

    results: dict[str, Any] = {
        "items": items,
        "count": len(items) if count is None else count,
        "alerts_planned": planned,
        "cause": cause,
    }
    if new:
        results["alert_parts"] = True
    return SimpleNamespace(
        id=1,
        state=state,
        verb="acknowledge",
        by="admin",
        at=datetime(2026, 12, 18, tzinfo=UTC).replace(tzinfo=None),
        reason="",
        note="",
        results=results,
        undo_of=None,
        undone_at=None,
        undone_by=None,
    )


def test_an_ended_press_counts_the_rest_of_its_plan_as_no_write() -> None:
    items = [
        {"type": "rule", "id": "a", "status": "failed", "alerts": 5, "alerts_failed": 1},
        {"type": "rule", "id": "b", "status": "held_back", "reason": "grid"},
    ]
    out = bulk_verbs.press_out(_row(items, planned=20, state="failed"))
    assert (out["alerts"], out["alerts_failed"], out["alerts_unconfirmed"]) == (5, 1, 0)
    assert out["alerts_no_write"] == 14
    assert _parts(out) == 20


def test_a_running_press_counts_no_rest_yet() -> None:
    items = [{"type": "rule", "id": "a", "status": "done", "alerts": 5}]
    out = bulk_verbs.press_out(_row(items, planned=20, state="running"))
    assert out["alerts_no_write"] == 0


def test_a_press_with_no_plan_count_counts_the_parts_of_its_items_only() -> None:
    items = [{"type": "rule", "id": "a", "status": "failed", "alerts": 1, "alerts_no_write": 2}]
    out = bulk_verbs.press_out(_row(items, planned=None, state="failed"))
    assert out["alerts_no_write"] == 2


# ── a write with no answer that landed still stops the press (Fable review) ──

RULE_C = "ET INFO Observed DNS Query to example domain"


def test_the_last_write_of_a_group_with_no_answer_that_landed_stops_the_press(
    client: TestClient,
) -> None:
    # Group A of 3 alerts: the third write gets no answer, and the read
    # after it finds the alert acknowledged. Group B of 4 alerts gets no
    # write. The handler dropped the cause of the stop, so the press wrote
    # the 4 alerts of group B on the slow grid.
    grid = Grid({RULE_A: 3, RULE_B: 4})
    tool = Tool({grid.events[RULE_A][2].es_id: _TIMEOUT})
    press = _press(client, grid, tool, AsyncMock(return_value=True), RULE_A, RULE_B)
    assert len(tool.calls) == 3
    assert press["cause"] == "grid"
    assert (press["alerts"], press["alerts_failed"], press["alerts_unconfirmed"]) == (3, 0, 0)
    assert press["alerts_no_write"] == 4
    assert _parts(press) == 7
    items = _items(client, press["press_id"])
    first = items[f"suricata|{RULE_A}"]
    assert first["status"] == "done"
    assert "A read after it found the alert acknowledged." in first["hint"]
    assert items[f"suricata|{RULE_B}"]["status"] == "held_back"


def test_three_groups_of_one_alert_stop_after_the_first_write_with_no_answer(
    client: TestClient,
) -> None:
    grid = Grid({RULE_A: 1, RULE_B: 1, RULE_C: 1})
    tool = Tool({evs[0].es_id: _TIMEOUT for evs in grid.events.values()})
    press = _press(client, grid, tool, AsyncMock(return_value=True), RULE_A, RULE_B, RULE_C)
    assert len(tool.calls) == 1
    assert press["cause"] == "grid"
    assert press["state"] == "partial"
    assert (press["alerts"], press["alerts_no_write"]) == (1, 2)


def test_a_cut_group_with_no_answer_that_landed_stops_the_press(client: TestClient) -> None:
    # The cap cuts group A at 2 alerts, and the second write gets no answer
    # that the read finds acknowledged. The cut result kept no cause either.
    grid = Grid({RULE_A: 3, RULE_B: 2})
    tool = Tool({grid.events[RULE_A][1].es_id: _TIMEOUT})
    with patch.object(bulk_writes, "ACK_ALERT_CAP", 2):
        press = _press(client, grid, tool, AsyncMock(return_value=True), RULE_A, RULE_B)
    assert len(tool.calls) == 2
    assert press["cause"] == "grid"
    items = _items(client, press["press_id"])
    assert items[f"suricata|{RULE_A}"]["status"] == "done"
    assert "A read after it found the alert acknowledged." in items[f"suricata|{RULE_A}"]["hint"]
    assert items[f"suricata|{RULE_B}"]["status"] in ("held_back", "skipped")


def test_the_log_of_a_stop_after_a_write_that_landed_states_the_read(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The log read "a write failed, and each next write fails too ... 0
    # alerts get no write" for a write that landed.
    tool = Tool({"alert-0001": _TIMEOUT})
    state = SimpleNamespace(auth=None, settings=None, audit=Audit())
    with (
        patch("soc_ai.tools.write_exec.get_tool", return_value=tool.spec()),
        patch("soc_ai.webui.bulk_writes.reread_acknowledged", AsyncMock(return_value=True)),
        caplog.at_level("WARNING", logger="soc_ai.webui.bulk_writes"),
    ):
        report = asyncio.run(
            bulk_writes.ack_bounded(state, ["alert-0001"], session_id="s", user="admin")
        )
    assert report.done == ["alert-0001"]
    assert report.cause == "grid"
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "a write failed" not in text
    assert "found the alert acknowledged" in text


# ── the rest of the plan of an ended press (Fable review) ───────────────────
#
# An ended press counted each planned alert that no item counts as "got no
# write". That held for a target that the press never reached, and for an
# item that was held back or skipped. It did not hold for a rule whose
# decision still writes, or for a press that the release before this one
# stored with writes that got no answer.


def test_a_press_stored_before_the_upgrade_states_no_alert_parts() -> None:
    # The item shape of 48abb8e8: one alert group, 6 writes, 2 landed and 4
    # with no answer. It holds no alert parts. The console keeps the item line
    # for it: "Security Onion did not confirm the writes of 1 item."
    item = {
        "type": "alert_group",
        "id": "suricata|ET A",
        "status": "unconfirmed",
        "reason": "grid",
        "hint": "soc-ai acknowledged 2 alerts of the group. Security Onion did not answer 4 "
        "writes. They can have taken effect.",
        "alerts": 2,
    }
    out = bulk_verbs.press_out(_row([item], planned=6, state="partial", new=False, cause="grid"))
    assert out["alerts"] == 2
    assert (out["alerts_failed"], out["alerts_unconfirmed"], out["alerts_no_write"]) == (
        None,
        None,
        None,
    )
    assert out["unconfirmed"] == 1


def test_a_rule_whose_decision_still_writes_counts_as_not_confirmed() -> None:
    # The decision did not end inside the wait. Its writes stand, so its
    # alerts are not confirmed. They are no alerts with no write.
    item = ItemResult("rule", "ET POLICY x", "unconfirmed", "decision_running").to_json()
    out = bulk_verbs.press_out(_row([item], planned=40, state="partial"))
    assert (out["alerts"], out["alerts_failed"], out["alerts_unconfirmed"]) == (0, 0, 40)
    assert out["alerts_no_write"] == 0
    assert _parts(out) == 40


def test_a_decision_still_writing_beside_a_held_back_rule_states_no_alert_parts() -> None:
    # The rest of the plan holds the alerts of both rules, and no count tells
    # them apart. So the press states no alert parts, and the console keeps
    # the item line.
    items = [
        ItemResult("rule", "ET A", "unconfirmed", "decision_running").to_json(),
        ItemResult("rule", "ET B", "held_back", "grid").to_json(),
    ]
    out = bulk_verbs.press_out(_row(items, planned=50, state="partial", cause="grid"))
    assert (out["alerts_failed"], out["alerts_unconfirmed"], out["alerts_no_write"]) == (
        None,
        None,
        None,
    )


def test_a_decision_still_writing_beside_an_unreached_target_states_no_alert_parts() -> None:
    items = [ItemResult("rule", "ET A", "unconfirmed", "decision_missing").to_json()]
    out = bulk_verbs.press_out(_row(items, planned=50, state="stopped", count=2, cause="stopped"))
    assert out["alerts_no_write"] is None


def test_control_a_failed_item_with_no_write_counts_its_alerts_as_no_write() -> None:
    # The grid did not answer the read of the group: no write went.
    item = ItemResult("alert_group", "suricata|ET A", "failed", "grid_read").to_json()
    out = bulk_verbs.press_out(_row([item], planned=6, state="failed", cause="grid"))
    assert (out["alerts"], out["alerts_failed"], out["alerts_unconfirmed"]) == (0, 0, 0)
    assert out["alerts_no_write"] == 6


def test_a_new_press_marks_that_it_states_alert_parts(client: TestClient) -> None:
    grid = Grid({RULE_A: 2})
    press = _press(client, grid, Tool({}), AsyncMock(return_value=None), RULE_A)

    async def work(maker: Any) -> dict[str, Any]:
        from soc_ai.store.models import BulkPress

        async with maker() as db:
            row = await db.get(BulkPress, press["press_id"])
            assert row is not None
            return dict(row.results or {})

    results = asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]
    assert results.get("alert_parts") is True
    assert press["alerts_no_write"] == 0


def test_the_hint_of_a_refused_group_states_the_cause_and_no_count(client: TestClient) -> None:
    # The toast states the counts before the hint. The hint said "soc-ai
    # acknowledged 1 alert of the group. 1 write failed." after them.
    from soc_ai.errors import SoApiError

    grid = Grid({RULE_A: 2})
    refusal = SoApiError("ack_alert returned 400", status_code=400)
    tool = Tool({grid.events[RULE_A][0].es_id: refusal})
    press = _press(client, grid, tool, AsyncMock(return_value=None), RULE_A)
    assert (press["alerts"], press["alerts_failed"], press["cause"]) == (1, 1, None)
    assert [f["hint"] for f in press["failed"]] == ["Security Onion did not accept the write."]


@pytest.mark.parametrize(
    ("detail", "hint"),
    [
        ({"alerts": 0, "failed": 1, "refused": 1}, "Security Onion did not accept the write."),
        ({"alerts": 1, "failed": 2, "refused": 2}, "Security Onion did not accept the writes."),
        ({"alerts": 1, "failed": 2, "refused": 1}, None),
        ({"alerts": 1, "failed": 2}, None),
    ],
)
def test_the_hint_of_a_campaign_states_the_cause_and_no_count(
    detail: dict[str, Any], hint: str | None
) -> None:
    from soc_ai.webui.bulk_handlers.campaign import _ack_result

    result, cause = _ack_result("1", detail)
    assert (result.status, result.hint, cause) == ("failed", hint, None)
