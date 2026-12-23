"""The bulk verbs of campaigns against the real routes (review of lane C, 2026-12-15).

* A grid outage in the acknowledge of one campaign holds back the next
  campaigns, and a campaign where most writes failed does not read done.
* One Acknowledge press holds one budget of ``ACK_ALERT_CAP`` alerts across
  the campaigns, in the plan and in the work.
* The undo of a Dismiss opens a campaign again only while it holds the close
  of the press. A later close with the same reason stays.

The data is synthetic: documentation addresses and placeholder rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.errors import SoApiError
from soc_ai.main import create_app
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store.models import BulkPress, Campaign
from soc_ai.webui import bulk_writes

from tests.test_campaign_facts import ACTOR_2, RULE, TARGET_2, seed_hosts, seed_run

ORIGIN = {"Origin": "http://testserver"}


class _Audit:
    async def log_kind(self, *_a: Any, **_k: Any) -> None:
        return None


class _Grid:
    """A grid that answers each search with the same hits, or refuses the connection."""

    def __init__(self, hits: list[dict[str, Any]] | None = None) -> None:
        self.hits = hits

    async def search(self, index: str, query: dict[str, Any], **kwargs: Any) -> EsSearchResult:
        if self.hits is None:
            raise ConnectionError("the grid refused the connection")
        return EsSearchResult(total=len(self.hits), took_ms=2, hits=self.hits)


def _hits(n: int) -> list[dict[str, Any]]:
    return [
        {"_id": f"evt-{i}", "_index": "logs-suricata", "_source": {"rule": {"name": RULE}}}
        for i in range(n)
    ]


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            app.state.audit = _Audit()
            app.state.elastic = _Grid()
            yield c


def _do(client: TestClient, work: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await work(db)

    return asyncio.run(go())


def _seed(client: TestClient, *, two: bool) -> list[int]:
    async def work(db: Any) -> None:
        await seed_hosts(db)
        for n in (1, 2, 3):
            await seed_run(db, f"alert-000{n}", event_hours_ago=4 - n, created_minutes_ago=40 - n)
        if two:
            for n in (1, 2, 3):
                await seed_run(
                    db,
                    f"alert-b00{n}",
                    src=ACTOR_2,
                    dst=TARGET_2,
                    rule="ET OTHER second rule",
                    event_hours_ago=4 - n,
                    created_minutes_ago=40 - n,
                )

    _do(client, work)
    rows = client.get("/api/v1/campaigns").json()["rows"]
    return [int(r["id"]) for r in rows]


def _close(client: TestClient, ids: list[int]) -> None:
    for cid in ids:
        res = client.post(f"/api/v1/campaigns/{cid}/close", json={"reason": "test_over"})
        assert res.status_code == 200, res.text


def _row(client: TestClient, cid: int) -> Campaign:
    async def work(db: Any) -> Campaign:
        row = await db.get(Campaign, cid)
        assert row is not None
        return row

    found: Campaign = _do(client, work)
    return found


def _tool(calls: list[str], *, ok_first: int | None = None) -> Any:
    """The ack tool. The writes after the first ``ok_first`` answer 502."""
    from soc_ai.tools._registry import ToolSpec

    async def fn(alert_id: str, *, auth: Any, settings: Any = None) -> dict[str, Any]:
        calls.append(alert_id)
        n = len(calls)
        await asyncio.sleep(0.01)
        if ok_first is not None and n > ok_first:
            raise SoApiError("SOC answered 502", status_code=502)
        return {"ok": True}

    return ToolSpec(name="ack_alert", read_only=False, description="", func=fn)


def _preview(client: TestClient, ids: list[int]) -> dict[str, Any]:
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "campaigns", "ids": [{"type": "campaign", "id": str(i)} for i in ids]},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def _plan(answer: dict[str, Any], verb: str) -> dict[str, Any]:
    found: dict[str, Any] = next(p for p in answer["plans"] if p["verb"] == verb)
    return found


def _press(client: TestClient, answer: dict[str, Any], verb: str, **extra: Any) -> dict[str, Any]:
    body = {"token": answer["token"], "verb": verb, "expected": _plan(answer, verb)["applies"]}
    body.update(extra)
    res = client.post("/api/v1/bulk/execute", json=body, headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    press: dict[str, Any] = res.json()
    for _ in range(400):
        if press["state"] != "running":
            return press
        asyncio.run(asyncio.sleep(0.05))
        press = client.get(f"/api/v1/bulk/presses/{press['press_id']}").json()
    raise AssertionError("the press did not end")


def _items(client: TestClient, press_id: int) -> list[dict[str, Any]]:
    async def work(db: Any) -> list[dict[str, Any]]:
        row = await db.get(BulkPress, press_id)
        return list((row.results or {}).get("items") or [])

    found: list[dict[str, Any]] = _do(client, work)
    return found


def test_a_grid_outage_holds_back_the_next_campaigns(client: TestClient) -> None:
    ids = _seed(client, two=True)
    assert len(ids) == 2, ids
    _close(client, ids)
    client.app.state.elastic = _Grid(_hits(20))  # type: ignore[attr-defined]
    calls: list[str] = []
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_tool(calls, ok_first=0)):
        answer = _preview(client, ids)
        press = _press(client, answer, "acknowledge")
    assert len(calls) <= bulk_writes.ACK_CONCURRENCY
    assert press["held_back"] == 1
    assert [f["reason"] for f in press["failed"]] == ["grid"]
    assert press["state"] == "failed"
    # The press states the cause (dogfood 2026-12-16).
    assert press["cause"] == "grid"


def test_a_grid_that_does_not_answer_the_read_states_the_cause(client: TestClient) -> None:
    """Dogfood 2026-12-16: one campaign, a failed read, and a press with no cause."""
    (cid,) = _seed(client, two=False)
    _close(client, [cid])
    client.app.state.elastic = _Grid(_hits(20))  # type: ignore[attr-defined]
    answer = _preview(client, [cid])
    client.app.state.elastic = _Grid(None)  # type: ignore[attr-defined]
    calls: list[str] = []
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_tool(calls)):
        press = _press(client, answer, "acknowledge")
    assert calls == []
    assert [f["reason"] for f in press["failed"]] == ["grid_read"]
    assert press["cause"] == "grid"


def test_a_campaign_with_failed_writes_does_not_read_done(client: TestClient) -> None:
    (cid,) = _seed(client, two=False)
    _close(client, [cid])
    client.app.state.elastic = _Grid(_hits(20))  # type: ignore[attr-defined]
    calls: list[str] = []
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_tool(calls, ok_first=3)):
        press = _press(client, _preview(client, [cid]), "acknowledge")
    (item,) = _items(client, press["press_id"])
    assert item["status"] == "failed"
    assert item["reason"] == "grid"
    assert item["alerts"] == 3
    assert press["state"] != "done"


def test_one_press_holds_one_alert_budget_across_the_campaigns(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bulk_writes, "ACK_ALERT_CAP", 25)
    ids = _seed(client, two=True)
    _close(client, ids)
    client.app.state.elastic = _Grid(_hits(20))  # type: ignore[attr-defined]
    calls: list[str] = []
    with patch("soc_ai.tools.write_exec.get_tool", return_value=_tool(calls)):
        answer = _preview(client, ids)
        plan = _plan(answer, "acknowledge")
        assert (plan["applies"], plan["alerts"]) == (1, 20)
        assert plan["skips"] == [{"reason": "alert_cap", "count": 1}]
        press = _press(client, answer, "acknowledge")
    assert len(calls) == 20
    assert press["alerts"] == 20
    assert [s["reason"] for s in press["skipped"]] == ["alert_cap"]


def test_the_undo_of_a_dismiss_keeps_a_later_close_with_the_same_reason(
    client: TestClient,
) -> None:
    (cid,) = _seed(client, two=False)
    press = _press(client, _preview(client, [cid]), "dismiss", reason="accepted_risk")
    assert press["done"] == 1, press
    first = _row(client, cid)
    assert (first.decision, first.close_reason) == ("closed", "accepted_risk")
    # Another analyst opens the campaign again and closes it with a decision of her own.
    res = client.post(f"/api/v1/campaigns/{cid}/reopen", json={"note": "Look again."})
    assert res.status_code == 200, res.text
    res = client.post(
        f"/api/v1/campaigns/{cid}/close",
        json={"reason": "accepted_risk", "note": "My own decision, after a second look."},
    )
    assert res.status_code == 200, res.text
    assert _row(client, cid).decided_at != first.decided_at
    res = client.post(f"/api/v1/bulk/presses/{press['press_id']}/undo", headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    assert res.json()["done"] == 0
    after = _row(client, cid)
    assert (after.decision, after.decision_note) == (
        "closed",
        "My own decision, after a second look.",
    )


def test_the_undo_of_a_dismiss_opens_the_close_of_the_press(client: TestClient) -> None:
    (cid,) = _seed(client, two=False)
    press = _press(client, _preview(client, [cid]), "dismiss", reason="accepted_risk")
    assert press["done"] == 1, press
    res = client.post(f"/api/v1/bulk/presses/{press['press_id']}/undo", headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    assert res.json()["done"] == 1
    assert _row(client, cid).decision is None


# ── the reason of the campaigns in a mixed press (integration 2026-12-15) ─────


def test_the_dismiss_plan_names_the_campaign_reasons_under_its_own_key(
    client: TestClient,
) -> None:
    (cid,) = _seed(client, two=False)
    plan = _plan(_preview(client, [cid]), "dismiss")
    values = [r["value"] for r in plan["options"]["campaign_reasons"]]
    assert values == [r["value"] for r in plan["options"]["reasons"]]


def test_the_campaign_reason_option_goes_before_the_reason_of_the_press(
    client: TestClient,
) -> None:
    (cid,) = _seed(client, two=False)
    press = _press(
        client,
        _preview(client, [cid]),
        "dismiss",
        reason="duplicate",
        options={"campaign_reason": "accepted_risk"},
    )
    assert press["done"] == 1, press
    assert _row(client, cid).close_reason == "accepted_risk"


def test_control_with_no_campaign_reason_the_press_reason_closes(client: TestClient) -> None:
    (cid,) = _seed(client, two=False)
    press = _press(client, _preview(client, [cid]), "dismiss", reason="accepted_risk")
    assert press["done"] == 1, press
    assert _row(client, cid).close_reason == "accepted_risk"


def test_the_card_sample_leaves_out_a_campaign_with_no_open_alert(client: TestClient) -> None:
    """Final review F8. The sample of a chat card left out a group with no open alert
    and still listed a campaign with none. The scope of the press keeps it."""
    from soc_ai.webui import bulk_verbs
    from soc_ai.webui.bulk_handlers import campaign as handler

    ids = _seed(client, two=True)
    assert len(ids) == 2
    _close(client, ids)
    handled = str(ids[0])

    async def count(_state: Any, campaign_id: int) -> int:
        return 0 if str(campaign_id) == handled else 3

    def freeze(verb: Any) -> Any:
        with patch.object(handler, "_scope_count", count):
            return asyncio.run(
                bulk_verbs.freeze(
                    client.app.state,  # type: ignore[attr-defined]
                    scope="campaigns",
                    flt=None,
                    ids=[{"type": "campaign", "id": str(i)} for i in ids],
                    by="casey",
                    source="chat",
                    verb=verb,
                )
            )

    frozen = freeze("acknowledge")
    assert [row["id"] for row in frozen.sample] == [str(ids[1])]
    assert frozen.count == 2
    # NEGATIVE CONTROL: a preview of each verb keeps the sample of the targets.
    assert [row["id"] for row in freeze(None).sample] == [str(i) for i in ids]


def test_an_empty_campaign_hides_no_target_of_another_type_with_the_same_id() -> None:
    """The ids of the campaigns and of the leads are numbers of two tables."""
    from soc_ai.webui import bulk_verbs

    class _Handler:
        def __init__(self, empty: list[str]) -> None:
            self.empty = empty

        async def plan(self, *_a: Any) -> Any:
            return bulk_verbs.Plan(verb="acknowledge", applies=1, empty_ids=self.empty)

    handlers = {"campaign": _Handler(["7"]), "lead": _Handler([])}
    groups: Any = {t: [bulk_verbs.Target(t, "7", "", t, None)] for t in handlers}  # type: ignore[arg-type]
    with patch.object(bulk_verbs, "handler_for", handlers.get):
        _plans, empty, _counted = asyncio.run(
            bulk_verbs._plans(None, groups, "acknowledge", bulk_verbs.BulkFilter())
        )
    assert empty == {("campaign", "7")}
