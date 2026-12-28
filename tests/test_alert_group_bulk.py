"""The bulk Acknowledge of alert groups (plan decision 19, lane C acceptance).

An alert group id is ``type|rule_name``. The frozen filter of the press holds
the window as absolute bounds, the text and the severity. Each write goes
through ``bulk_writes.ack_bounded``.

* One press stops at ``ACK_ALERT_CAP`` (2,000) alerts and states the alerts
  that remain.
* A grid outage makes at most ``ACK_CONCURRENCY`` writes, and the other
  groups are held back. The control: a grid that answers takes each write.
* The frozen filter reaches the read of the group: the window, the text and
  the severity of the page.
* Dismiss and Archive are not offered, and an Acknowledge has no undo.

The data is synthetic: placeholder addresses and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.errors import SoApiError
from soc_ai.main import create_app
from soc_ai.store.models import RuleMark
from soc_ai.webui import bulk_writes
from soc_ai.webui.alerts_query import AlertEvent
from sqlalchemy import select

ORIGIN = {"Origin": "http://testserver"}
RULE_A = "ET POLICY curl User-Agent Outbound"
RULE_B = "ET SCAN Possible Nmap User-Agent"


class Audit:
    async def log_kind(self, *_args: Any, **_kwargs: Any) -> None:
        return None


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            app.state.audit = Audit()
            yield c


def _events(prefix: str, n: int) -> list[AlertEvent]:
    return [
        AlertEvent(
            es_id=f"{prefix}-{i}",
            timestamp="2026-12-15T08:00:00Z",
            src="192.0.2.1",
            dst="192.0.2.2",
            severity="low",
            host="wks-1",
        )
        for i in range(n)
    ]


class Grid:
    """The alert reads of the grid: the open alerts of each rule, and each read it got."""

    def __init__(self, groups: dict[str, int]) -> None:
        self.events = {rule: _events(rule[:6], n) for rule, n in groups.items()}
        self.reads: list[dict[str, Any]] = []

    async def fetch(self, *_args: Any, **kw: Any) -> list[AlertEvent]:
        self.reads.append(kw)
        events = self.events.get(kw["rule_name"], [])
        offset = int(kw.get("offset") or 0)
        return events[offset : offset + int(kw.get("size") or 200)]

    async def count(self, *_args: Any, **kw: Any) -> int:
        self.reads.append(kw)
        return len(self.events.get(kw["rule_name"], []))


def _tool(error: Exception | None, calls: list[str]) -> Any:
    from soc_ai.tools._registry import ToolSpec

    async def fn(alert_id: str, *, auth: Any, settings: Any = None) -> dict[str, Any]:
        calls.append(alert_id)
        if error is not None:
            raise error
        return {"ok": True}

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


def _flt(*rules: str, **extra: Any) -> dict[str, Any]:
    return {
        "types": ["alert_group"],
        "rules": [f"suricata|{r}" for r in rules],
        "newer_than_minutes": 1440,
        **extra,
    }


def _preview(client: TestClient, grid: Any, flt: dict[str, Any]) -> dict[str, Any]:
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", grid.fetch),
        patch("soc_ai.webui.alerts_query.count_group_events", grid.count),
    ):
        res = client.post(
            "/api/v1/bulk/preview", json={"scope": "alerts", "filter": flt}, headers=ORIGIN
        )
    assert res.status_code == 200, res.text
    answer: dict[str, Any] = res.json()
    return answer


def _plan(answer: dict[str, Any], verb: str) -> dict[str, Any]:
    return next(p for p in answer["plans"] if p["verb"] == verb)


def _press(client: TestClient, grid: Any, answer: dict[str, Any], tool: Any) -> dict[str, Any]:
    body = {
        "token": answer["token"],
        "verb": "acknowledge",
        "expected": _plan(answer, "acknowledge")["applies"],
    }
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", grid.fetch),
        patch("soc_ai.webui.alerts_query.count_group_events", grid.count),
        patch("soc_ai.tools.write_exec.get_tool", return_value=tool),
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


def _results(client: TestClient, press_id: int) -> list[dict[str, Any]]:
    async def work(maker: Any) -> list[dict[str, Any]]:
        from soc_ai.store.models import BulkPress

        async with maker() as db:
            row = await db.get(BulkPress, press_id)
            assert row is not None
            return list((row.results or {}).get("items") or [])

    found: list[dict[str, Any]] = asyncio.run(work(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]
    return found


def test_the_plan_counts_the_open_alerts_of_each_group(client: TestClient) -> None:
    grid = Grid({RULE_A: 30, RULE_B: 12})
    answer = _preview(client, grid, _flt(RULE_A, RULE_B))
    assert answer["by_type"] == {"alert_group": 2}
    plan = _plan(answer, "acknowledge")
    assert (plan["applies"], plan["alerts"], plan["alerts_known"]) == (2, 42, True)
    # Under the cap the plan states no count before the cap.
    assert plan["alerts_total"] is None
    assert (plan["writes_so"], plan["can_undo"]) == (True, False)
    # Only Acknowledge applies to a group.
    assert [p["verb"] for p in answer["plans"]] == ["acknowledge"]


def test_a_group_with_no_open_alert_is_skipped_in_the_plan(client: TestClient) -> None:
    grid = Grid({RULE_A: 3, RULE_B: 0})
    plan = _plan(_preview(client, grid, _flt(RULE_A, RULE_B)), "acknowledge")
    assert plan["applies"] == 1
    assert plan["skips"] == [{"reason": "no_open_alerts", "count": 1}]


def test_the_press_stops_at_2000_alerts_and_states_what_remains(client: TestClient) -> None:
    assert bulk_writes.ACK_ALERT_CAP == 2000
    grid = Grid({RULE_A: 2300, RULE_B: 50})
    answer = _preview(client, grid, _flt(RULE_A, RULE_B))
    assert _plan(answer, "acknowledge")["alerts"] == 2000
    # The plan states the open alerts before the cap (decision 30).
    assert _plan(answer, "acknowledge")["alerts_total"] == 2350
    calls: list[str] = []
    press = _press(client, grid, answer, _tool(None, calls))
    assert len(calls) == 2000
    assert press["alerts"] == 2000
    items = {i["id"]: i for i in _results(client, press["press_id"])}
    cut = items[f"suricata|{RULE_A}"]
    assert (cut["status"], cut["reason"], cut["alerts"]) == ("done", "alert_cap", 2000)
    assert "300 alerts of the group remain" in cut["hint"]
    left = items[f"suricata|{RULE_B}"]
    assert (left["status"], left["reason"]) == ("skipped", "alert_cap")
    assert "Press again" in left["hint"]


def test_the_press_names_the_person_on_an_alert_with_no_investigation(client: TestClient) -> None:
    """The group gives the rule of its alerts, and the grid gives their time (F6)."""
    grid = Grid({RULE_A: 1})
    _press(client, grid, _preview(client, grid, _flt(RULE_A)), _tool(None, []))

    async def marks() -> list[tuple[str, str, str]]:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            rows = await db.scalars(select(RuleMark))
            return [(m.alert_id, m.rule_name, m.marked_by) for m in rows]

    assert asyncio.run(marks()) == [(f"{RULE_A[:6]}-0", RULE_A, "anonymous")]


def test_a_grid_outage_makes_at_most_ack_concurrency_writes(client: TestClient) -> None:
    grid = Grid({RULE_A: 60, RULE_B: 40})
    answer = _preview(client, grid, _flt(RULE_A, RULE_B))
    calls: list[str] = []
    press = _press(
        client, grid, answer, _tool(SoApiError("SOC answered 503", status_code=503), calls)
    )
    assert 1 <= len(calls) <= bulk_writes.ACK_CONCURRENCY
    assert press["alerts"] == 0
    assert press["state"] == "failed"
    items = {i["id"]: i for i in _results(client, press["press_id"])}
    assert items[f"suricata|{RULE_A}"]["status"] == "failed"
    assert items[f"suricata|{RULE_A}"]["reason"] == "grid"
    assert (items[f"suricata|{RULE_B}"]["status"], items[f"suricata|{RULE_B}"]["reason"]) == (
        "held_back",
        "grid",
    )
    # The press states the cause (dogfood 2026-12-16).
    assert press["cause"] == "grid"
    # A 503 is an answer, so the toast states "did not accept the write".
    assert press["cause_answered"] is True
    # The control: a grid that answers takes each write of both groups.
    calls_ok: list[str] = []
    answer = _preview(client, grid, _flt(RULE_A, RULE_B))
    press = _press(client, grid, answer, _tool(None, calls_ok))
    assert len(calls_ok) == 100
    assert (press["state"], press["alerts"]) == ("done", 100)


def test_a_press_with_no_answer_of_the_grid_states_no_answer(client: TestClient) -> None:
    grid = Grid({RULE_A: 3})
    answer = _preview(client, grid, _flt(RULE_A))
    press = _press(client, grid, answer, _tool(httpx.ConnectError("refused"), []))
    assert (press["cause"], press["cause_answered"]) == ("grid", False)


def test_the_frozen_filter_reaches_the_read_of_the_group(client: TestClient) -> None:
    grid = Grid({RULE_A: 5})
    flt = _flt(RULE_A, q="source.ip:192.0.2.1", severity=["high"])
    answer = _preview(client, grid, flt)
    grid.reads.clear()
    press = _press(client, grid, answer, _tool(None, []))
    assert press["alerts"] == 5
    read = grid.reads[0]
    assert read["rule_name"] == RULE_A
    assert read["oql"] == "source.ip:192.0.2.1"
    assert read["severity"] == "high"
    # The span of the page became absolute bounds at the preview.
    assert read["abs_from"].endswith("Z") and read["abs_to"].endswith("Z")
    assert read["abs_from"] < read["abs_to"]


def test_a_filter_of_two_severities_selects_no_group(client: TestClient) -> None:
    """The group acknowledge takes one severity. Two would widen the write, so none."""
    grid = Grid({RULE_A: 5})
    answer = _preview(client, grid, _flt(RULE_A, severity=["high", "low"]))
    assert answer["count"] == 0


def test_a_bad_group_id_is_no_target(client: TestClient) -> None:
    grid = Grid({RULE_A: 5})
    flt = {"types": ["alert_group"], "rules": ["no-type-here", f"suricata|{RULE_A}"]}
    answer = _preview(client, grid, flt)
    assert answer["count"] == 1


# ── Review of lane C, 2026-12-15 ─────────────────────────────────────────────


def _event_at(es_id: str, at: datetime, *, acknowledged: bool = False) -> AlertEvent:
    return AlertEvent(
        es_id=es_id,
        timestamp=at.isoformat().replace("+00:00", "Z"),
        src="192.0.2.1",
        dst="192.0.2.2",
        severity="low",
        host="wks-1",
        acknowledged=acknowledged,
    )


def _moment(bound: str) -> datetime:
    return datetime.fromisoformat(bound.replace("Z", "+00:00"))


class WindowGrid:
    """A grid that honours the bounds of a read. It hides an acknowledged alert, or not."""

    def __init__(self, *, hides_acked: bool = True) -> None:
        self.events: dict[str, list[AlertEvent]] = {}
        self.acked: set[str] = set()
        self.hides_acked = hides_acked
        self.reads: list[dict[str, Any]] = []

    def _open(self, kw: dict[str, Any]) -> list[AlertEvent]:
        out = []
        for ev in self.events.get(kw["rule_name"], []):
            if self.hides_acked and (ev.es_id in self.acked or ev.acknowledged):
                continue
            at = _moment(ev.timestamp)
            if kw.get("abs_to") and at > _moment(kw["abs_to"]):
                continue
            if kw.get("abs_from") and at < _moment(kw["abs_from"]):
                continue
            out.append(ev)
        return out

    async def fetch(self, *_args: Any, **kw: Any) -> list[AlertEvent]:
        self.reads.append(kw)
        offset = int(kw.get("offset") or 0)
        return self._open(kw)[offset : offset + int(kw.get("size") or 200)]

    async def count(self, *_args: Any, **kw: Any) -> int:
        self.reads.append(kw)
        return len(self._open(kw))

    def tool(self, calls: list[str]) -> Any:
        from soc_ai.tools._registry import ToolSpec

        async def fn(alert_id: str, *, auth: Any, settings: Any = None) -> dict[str, Any]:
            calls.append(alert_id)
            self.acked.add(alert_id)
            return {"ok": True}

        return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


def _preview_body(client: TestClient, grid: Any, body: dict[str, Any]) -> Any:
    with (
        patch("soc_ai.webui.alerts_query.fetch_group_events", grid.fetch),
        patch("soc_ai.webui.alerts_query.count_group_events", grid.count),
    ):
        return client.post("/api/v1/bulk/preview", json=body, headers=ORIGIN)


@pytest.mark.parametrize(
    "body",
    [
        {"scope": "alerts", "ids": [{"type": "alert_group", "id": f"suricata|{RULE_A}"}]},
        {
            "scope": "alerts",
            "ids": [
                {"type": "alert_group", "id": f"suricata|{RULE_A}", "seen": "2999-01-01T00:00:00"}
            ],
        },
        {"scope": "alerts", "filter": {"types": ["alert_group"], "rules": [f"suricata|{RULE_A}"]}},
        {"scope": "alerts", "filter": _flt(RULE_A)},
    ],
    ids=["ids", "ids-with-a-late-seen", "filter-no-window", "filter-24h"],
)
def test_an_alert_that_arrives_after_the_preview_gets_no_acknowledge(
    client: TestClient, body: dict[str, Any]
) -> None:
    grid = WindowGrid()
    now = datetime.now(UTC).replace(microsecond=0)
    grid.events[RULE_A] = [_event_at(f"old-{i}", now - timedelta(minutes=5)) for i in range(5)]
    res = _preview_body(client, grid, body)
    assert res.status_code == 200, res.text
    answer = res.json()
    assert _plan(answer, "acknowledge")["alerts"] == 5
    # An alert of the rule arrives after the preview. No analyst saw it.
    grid.events[RULE_A].append(_event_at("new", datetime.now(UTC) + timedelta(seconds=2)))
    calls: list[str] = []
    _press(client, grid, answer, grid.tool(calls))
    assert sorted(calls) == sorted(f"old-{i}" for i in range(5))


def test_the_remaining_count_of_a_cut_group_is_read_before_the_writes(client: TestClient) -> None:
    """A grid that hides an acknowledged alert: the count after the writes left them out."""
    grid = WindowGrid()
    now = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=5)
    grid.events[RULE_A] = [_event_at(f"a-{i}", now) for i in range(2300)]
    answer = _preview(client, grid, _flt(RULE_A))
    calls: list[str] = []
    press = _press(client, grid, answer, grid.tool(calls))
    assert len(calls) == 2000
    item = {i["id"]: i for i in _results(client, press["press_id"])}[f"suricata|{RULE_A}"]
    assert "300 alerts of the group remain" in item["hint"]


def test_a_scan_bound_on_handled_alerts_is_no_all_clear(client: TestClient) -> None:
    """A grid that cannot hide an acknowledged alert: 2,000 handled alerts, then 5 open ones."""
    grid = WindowGrid(hides_acked=False)
    now = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=5)
    grid.events[RULE_A] = [
        *(_event_at(f"done-{i}", now, acknowledged=True) for i in range(2000)),
        *(_event_at(f"open-{i}", now) for i in range(5)),
    ]
    answer = _preview(client, grid, _flt(RULE_A))
    calls: list[str] = []
    press = _press(client, grid, answer, grid.tool(calls))
    item = {i["id"]: i for i in _results(client, press["press_id"])}[f"suricata|{RULE_A}"]
    assert (item["status"], item["reason"]) == ("skipped", "scan_bound")
    assert "Open alerts can remain" in item["hint"]
    assert "holds no open alert" not in item["hint"]


def test_a_filter_with_no_rules_and_no_type_takes_no_group(client: TestClient) -> None:
    """Needs you sends no type for "Select all": the groups of the Alerts page are no item there."""
    from soc_ai.webui import alerts_query as aq

    grid = WindowGrid()

    class Group:
        def __init__(self, rule: str) -> None:
            self.kind = "suricata"
            self.rule_name = rule
            self.latest_ts = "2026-12-15T08:00:00Z"

    async def groups(*_args: Any, **_kw: Any) -> Any:
        return SimpleNamespace(groups=[Group(RULE_A), Group(RULE_B)])

    with patch.object(aq, "fetch_groups", groups):
        res = _preview_body(client, grid, {"scope": "needs_you", "filter": {}})
        assert res.status_code == 200, res.text
        assert res.json()["by_type"].get("alert_group", 0) == 0
        # The control: a filter that names the type takes the groups of the page.
        res = _preview_body(client, grid, {"scope": "alerts", "filter": {"types": ["alert_group"]}})
        assert res.status_code == 200, res.text
        assert res.json()["by_type"] == {"alert_group": 2}


def test_a_bad_severity_refuses_the_preview(client: TestClient) -> None:
    grid = WindowGrid()
    res = _preview_body(
        client,
        grid,
        {"scope": "alerts", "filter": {"rules": [f"suricata|{RULE_A}"], "severity": ["bogus"]}},
    )
    assert res.status_code == 422, res.text
    assert res.json()["detail"]["reason"] == "bad_severity"


def test_the_card_sample_leaves_out_a_group_with_no_open_alert(client: TestClient) -> None:
    """Final review F8, walker D6. The chat card of an Acknowledge listed first a
    group whose alerts Security Onion held acknowledged, and the press then left
    it. The sample of a plan for one verb lists the groups with open alerts first,
    and leaves out each group with no open alert."""
    from soc_ai.webui import bulk_verbs

    grid = Grid({RULE_B: 0, RULE_A: 3})
    flt = bulk_verbs.BulkFilter(**_flt(RULE_B, RULE_A))

    def freeze(verb: Any) -> Any:
        with (
            patch("soc_ai.webui.alerts_query.fetch_group_events", grid.fetch),
            patch("soc_ai.webui.alerts_query.count_group_events", grid.count),
        ):
            return asyncio.run(
                bulk_verbs.freeze(
                    client.app.state,  # type: ignore[attr-defined]
                    scope="alerts",
                    flt=flt,
                    ids=None,
                    by="casey",
                    source="chat",
                    verb=verb,
                )
            )

    frozen = freeze("acknowledge")
    assert [row["id"] for row in frozen.sample] == [f"suricata|{RULE_A}"]
    # The scope keeps both groups: the press still reads each one again.
    assert frozen.count == 2
    # NEGATIVE CONTROL: a preview of each verb keeps the sample of the targets.
    every = freeze(None)
    assert [row["id"] for row in every.sample] == [f"suricata|{RULE_B}", f"suricata|{RULE_A}"]
