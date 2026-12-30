"""A press that a restart cuts short keeps its results (integrated review 2026-12-15).

A press saved its progress only at each 100th result, and the start of the
process did not end a ``running`` press. A Dismiss of 30 investigations that
a restart cut after 20 clears then read done 0 with no undo, while 20
investigations had left Needs you. Until one read of that press, the list
stated ``running``, the undo answered ``press_running`` and Stop answered
``press_not_running``.

The negative controls: a cancel of the task as asyncio does at the end of the
loop, a hard stop of the process that runs no handler, and a row that a
restart left ``running``. The data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import _reap_orphans_at_startup, create_app
from soc_ai.store import action_proposals
from soc_ai.store.models import ActionProposal, BulkPress
from soc_ai.webui import bulk_verbs, bulk_writes, needs_you_clear
from soc_ai.webui.inproc import Caller
from sqlalchemy import select

from tests.test_campaign_facts import OUTSIDE, seed_run
from tests.test_investigation_bulk_handler import _preview, _seed_ack

ORIGIN = {"Origin": "http://testserver"}


class _Die(BaseException):
    """A hard stop of the process inside a clear: no handler of the press runs."""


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


def _do(client: TestClient, work: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await work(db)

    return client.portal.call(go)  # type: ignore[union-attr]


def _preview_dismiss(client: TestClient, n: int) -> dict[str, Any]:
    async def seed(db: Any) -> list[str]:
        return [
            await seed_run(
                db,
                f"alert-r{i}",
                src=OUTSIDE,
                dst=OUTSIDE,
                verdict="needs_more_info",
                event_hours_ago=1 + i,
                rule=f"ET RESTART {i}",
            )
            for i in range(n)
        ]

    ids = _do(client, seed)
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "investigations", "ids": [{"type": "investigation", "id": i} for i in ids]},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    assert next(p for p in found["plans"] if p["verb"] == "dismiss")["applies"] == n
    return found


def _owner(client: TestClient) -> str:
    async def work(db: Any) -> str:
        row = (await db.scalars(select(ActionProposal).order_by(ActionProposal.id.desc()))).first()
        return str(row.created_by)

    found: str = _do(client, work)
    return found


def _waiting(client: TestClient) -> int:
    page = client.get("/api/v1/investigations", params={"needs_you": "true", "limit": 1}).json()
    return int(page["total"])


def test_a_cancelled_press_keeps_its_results(client: TestClient) -> None:
    found = _preview_dismiss(client, 30)
    by = _owner(client)
    real = needs_you_clear.clear_items
    calls = {"n": 0}

    async def go() -> int:
        reached = asyncio.Event()
        hold = asyncio.Event()

        async def slow(*a: Any, **k: Any) -> Any:
            calls["n"] += 1
            if calls["n"] > 20:
                reached.set()
                await hold.wait()
            return await real(*a, **k)

        with (
            patch.object(needs_you_clear, "clear_items", slow),
            patch.object(bulk_writes, "SYNC_CAP", 5),
        ):
            status, press = await bulk_verbs.execute(
                client.app,  # type: ignore[arg-type]
                Caller(username=by, role="anonymous"),
                token=found["token"],
                verb="dismiss",
                expected=30,
            )
            assert status == 202
            await reached.wait()
            task = bulk_verbs._running(client.app.state)[press["press_id"]][0]  # type: ignore[attr-defined]
            assert task is not None
            # What asyncio does to each task at the end of the loop.
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        return int(press["press_id"])

    press_id = client.portal.call(go)  # type: ignore[union-attr]
    assert _waiting(client) == 10
    rows = client.get("/api/v1/bulk/presses").json()["rows"]
    row = next(r for r in rows if r["press_id"] == press_id)
    assert (row["state"], row["cause"], row["done"], row["held_back"]) == (
        "stopped",
        "restart",
        20,
        10,
    )
    assert row["can_undo"] is True
    res = client.post(f"/api/v1/bulk/presses/{press_id}/undo", headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    assert _waiting(client) == 30


def test_a_hard_stop_keeps_the_results_of_the_last_second(client: TestClient) -> None:
    found = _preview_dismiss(client, 30)
    by = _owner(client)
    real = needs_you_clear.clear_items
    calls = {"n": 0}

    async def dying(*a: Any, **k: Any) -> Any:
        calls["n"] += 1
        if calls["n"] > 20:
            raise _Die
        return await real(*a, **k)

    async def go() -> None:
        with (
            patch.object(needs_you_clear, "clear_items", dying),
            # Each result is past the time step of the save.
            patch.object(bulk_verbs, "_PROGRESS_SECONDS", 0.0),
            pytest.raises(_Die),
        ):
            await bulk_verbs.execute(
                client.app,  # type: ignore[arg-type]
                Caller(username=by, role="anonymous"),
                token=found["token"],
                verb="dismiss",
                expected=30,
            )

    client.portal.call(go)  # type: ignore[union-attr]
    # The new process: no press of this process works.
    client.app.state._bulk_presses_running = {}  # type: ignore[attr-defined]
    rows = client.get("/api/v1/bulk/presses").json()["rows"]
    press_id = rows[0]["press_id"]
    assert (rows[0]["state"], rows[0]["cause"], rows[0]["done"]) == ("stopped", "restart", 20)
    assert rows[0]["can_undo"] is True
    res = client.post(f"/api/v1/bulk/presses/{press_id}/undo", headers=ORIGIN)
    assert res.status_code in (200, 202), res.text
    assert _waiting(client) == 30


@pytest.mark.parametrize("hard", [True, False], ids=["hard stop", "cancelled task"])
def test_the_acknowledge_that_a_restart_cut_is_not_confirmed(
    client: TestClient, hard: bool
) -> None:
    """The write of the second investigation can have landed, and the third got none (P-13).

    The press read "2 alerts got no write", and Security Onion can hold one of them.
    """
    found = _preview(client, ids=_seed_ack(client, 3))
    by = _owner(client)
    calls: list[str] = []
    reached, hold = asyncio.Event(), asyncio.Event()

    async def call(self: Any, method: str, path: str, **_kw: Any) -> tuple[int, Any]:
        calls.append(path)
        if len(calls) == 2:
            reached.set()
            await hold.wait()
            raise _Die
        return 200, {"status": "executed", "count": 1}

    async def go() -> None:
        work = bulk_verbs.execute(
            client.app,
            Caller(username=by, role="anonymous"),
            token=found["token"],
            verb="acknowledge",
            expected=3,
        )
        with patch.object(bulk_verbs.PressCtx, "call", call):
            _status, press = await work
            await reached.wait()
            task = bulk_verbs._running(client.app.state)[press["press_id"]][0]  # type: ignore[attr-defined]
            assert task is not None
            if hard:
                hold.set()
            else:
                task.cancel()
            with pytest.raises(_Die if hard else asyncio.CancelledError):
                await task

    client.portal.call(go)  # type: ignore[union-attr]
    client.app.state._bulk_presses_running = {}  # type: ignore[attr-defined]
    row = client.get("/api/v1/bulk/presses").json()["rows"][0]
    assert len(calls) == 2
    assert (row["state"], row["cause"]) == ("stopped", "restart")
    assert (row["done"], row["unconfirmed"], row["held_back"]) == (1, 1, 1)
    parts = ("alerts", "alerts_failed", "alerts_unconfirmed", "alerts_no_write")
    assert [row[key] for key in parts] == [1, 0, 1, 1]


def test_control_a_press_that_stopped_on_the_grid_has_no_cut_target() -> None:
    """The handler held back the rest already, so no write was open at the restart."""
    held = [{"type": "alert_group", "id": "a", "status": "held_back", "reason": "grid"}]
    left: list[Any] = [("alert_group", "b"), ("alert_group", "c")]
    assert [i["status"] for i in bulk_verbs._cut_targets("acknowledge", held, left)] == [
        "held_back",
        "held_back",
    ]
    assert [i["status"] for i in bulk_verbs._cut_targets("acknowledge", [], left)] == [
        "unconfirmed",
        "held_back",
    ]
    # A Dismiss writes to the store of soc-ai only.
    assert [i["status"] for i in bulk_verbs._cut_targets("dismiss", [], left)] == [
        "held_back",
        "held_back",
    ]


def test_the_cut_target_of_a_press_with_mixed_types_follows_the_order_of_the_work(
    client: TestClient,
) -> None:
    """The work takes the types in the order of ITEM_TYPES. The proposal keeps the pressed order."""
    pressed = [("alert_group", "g"), ("campaign", "c"), ("investigation", "i")]
    proposal = SimpleNamespace(targets=[{"type": t, "id": i} for t, i in pressed])
    row: Any = SimpleNamespace(undo_of=None, proposal_id=1, results={"count": 3})

    async def go() -> Any:
        with patch.object(action_proposals, "get", AsyncMock(return_value=proposal)):
            return await bulk_verbs._unreached(client.app.state, row, [])  # type: ignore[attr-defined]

    left = client.portal.call(go)  # type: ignore[union-attr]
    assert [t for t, _id in left] == ["investigation", "campaign", "alert_group"]
    cut = bulk_verbs._cut_targets("acknowledge", [], left)
    assert [(i["type"], i["status"]) for i in cut] == [
        ("investigation", "unconfirmed"),
        ("campaign", "held_back"),
        ("alert_group", "held_back"),
    ]


def _orphan(client: TestClient, *, done: int) -> int:
    """A press row that a restart left ``running``, with ``done`` results saved."""

    async def work(db: Any) -> int:
        row = BulkPress(
            proposal_id=None,
            verb="archive",
            by="admin",
            at=bulk_verbs._utcnow(),
            reason="",
            note="",
            options={},
            state="running",
            results={
                "items": [
                    {"type": "investigation", "id": f"inv-{i}", "status": "done"}
                    for i in range(done)
                ],
                "count": done + 2,
                "total": done + 2,
                "alerts_planned": None,
                "can_undo": True,
                "cause": None,
            },
        )
        db.add(row)
        await db.commit()
        return int(row.id)

    found: int = _do(client, work)
    return found


def test_the_list_the_undo_and_stop_apply_the_restart_rule(client: TestClient) -> None:
    first = _orphan(client, done=3)
    rows = client.get("/api/v1/bulk/presses").json()["rows"]
    row = next(r for r in rows if r["press_id"] == first)
    assert (row["state"], row["cause"]) == ("stopped", "restart")

    second = _orphan(client, done=0)
    res = client.post(f"/api/v1/bulk/presses/{second}/undo", headers=ORIGIN)
    assert res.status_code == 409, res.text
    # The undo reads the restart first: the press changed nothing.
    assert res.json()["detail"]["reason"] == "nothing_to_undo"

    third = _orphan(client, done=1)
    res = client.post(f"/api/v1/bulk/presses/{third}/stop", headers=ORIGIN)
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["reason"] == "press_not_running"
    assert client.get(f"/api/v1/bulk/presses/{third}").json()["state"] == "stopped"


def test_the_start_of_the_process_ends_a_running_press(client: TestClient) -> None:
    press_id = _orphan(client, done=2)
    asyncio.run(_reap_orphans_at_startup(client.app.state.db_sessionmaker))  # type: ignore[attr-defined]

    async def work(db: Any) -> Any:
        return await db.get(BulkPress, press_id, populate_existing=True)

    row = _do(client, work)
    assert row.state == "stopped"
    assert row.results["cause"] == "restart"


async def test_the_start_names_the_presses_that_the_restart_interrupted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The two log lines of the start use the same words."""
    from contextlib import asynccontextmanager
    from unittest.mock import AsyncMock

    from soc_ai import main
    from soc_ai.store import escalations
    from soc_ai.webui import bulk_verbs

    @asynccontextmanager
    async def _session():
        yield None

    monkeypatch.setattr(bulk_verbs, "end_orphans", AsyncMock(return_value=2))
    monkeypatch.setattr(escalations, "end_presses_at_start", AsyncMock(return_value=3))
    with caplog.at_level("INFO", logger=main.__name__):
        await main._end_bulk_presses(_session)
        await main._end_escalate_presses(_session)
    assert [r.getMessage() for r in caplog.records if r.name == main.__name__] == [
        "soc-ai ended the bulk presses that the restart interrupted. Count: 2.",
        "soc-ai ended the escalate presses that the restart interrupted. Count: 3.",
    ]
