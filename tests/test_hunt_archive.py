"""The archive of hunts through the bulk press (decision 19 of the bulk plan).

Archive is the only bulk verb of a hunt. It takes the hunt out of
``GET /hunts`` and keeps the record. A hunt that still runs is skipped. The
Archived view (``archived=only``) shows the archived hunts with their state,
and Restore and the Undo of the press put them back.

The negative controls: a running hunt stays live, a hunt that changed after
the page loaded is skipped, and the Undo of a press does not restore a hunt
that a later press archived again.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store.models import Hunt
from sqlalchemy import func, select

from tests.test_bulk_press import ORIGIN, Audit


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            app.state.audit = Audit()
            yield test_client


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def seed_hunt(
    client: TestClient, *, status: str = "complete", hours_ago: float = 1.0, objective: str = ""
) -> str:
    """One hunt row, created ``hours_ago`` before now."""

    async def go() -> str:
        hunt_id = f"hunt-{uuid.uuid4().hex[:12]}"
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            db.add(
                Hunt(
                    id=hunt_id,
                    objective=objective or f"Look for beacons {hunt_id}",
                    objective_hash=hunt_id,
                    started_by="analyst",
                    kind="chat",
                    starter="analyst",
                    status=status,
                    created_at=_now() - timedelta(hours=hours_ago),
                )
            )
            await db.commit()
        return hunt_id

    return asyncio.run(go())


def preview(client: TestClient, body: dict[str, Any]) -> dict[str, Any]:
    res = client.post("/api/v1/bulk/preview", json={"scope": "hunts", **body}, headers=ORIGIN)
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def plan_of(answer: dict[str, Any], verb: str) -> dict[str, Any]:
    return next(p for p in answer["plans"] if p["verb"] == verb)


def press(client: TestClient, answer: dict[str, Any], verb: str) -> dict[str, Any]:
    res = client.post(
        "/api/v1/bulk/execute",
        json={
            "token": answer["token"],
            "verb": verb,
            "expected": plan_of(answer, verb)["applies"],
            "reason": "old_no_action",
        },
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def listed(client: TestClient, **params: Any) -> list[str]:
    res = client.get("/api/v1/hunts", params=params)
    assert res.status_code == 200, res.text
    return [row["id"] for row in res.json()]


def test_archive_takes_the_hunt_out_of_the_list_and_skips_a_running_hunt(
    client: TestClient,
) -> None:
    done = seed_hunt(client)
    running = seed_hunt(client, status="running")
    other = seed_hunt(client)
    answer = preview(
        client, {"ids": [{"type": "hunt", "id": done}, {"type": "hunt", "id": running}]}
    )
    assert answer["by_type"] == {"hunt": 2}
    plan = plan_of(answer, "archive")
    assert plan["applies"] == 1
    assert plan["skips"] == [{"reason": "running", "count": 1}]
    assert plan["writes_so"] is False
    assert plan["can_undo"] is True
    # A hunt offers Archive only: no Acknowledge and no Dismiss.
    assert {p["verb"] for p in answer["plans"]} == {"archive", "restore"}

    out = press(client, answer, "archive")
    assert out["state"] == "done"
    assert out["done"] == 1
    assert [s["reason"] for s in out["skipped"]] == ["running"]

    live = listed(client)
    assert done not in live
    assert running in live
    assert other in live
    rows = client.get("/api/v1/hunts", params={"archived": "only"}).json()
    assert [r["id"] for r in rows] == [done]
    assert rows[0]["archived"]["by"] == "anonymous"
    assert rows[0]["archived"]["reason"] == "old_no_action"
    assert rows[0]["archived"]["at"]
    # The page of the hunt states the archive too.
    assert client.get(f"/api/v1/hunts/{done}").json()["archived"]["reason"] == "old_no_action"
    assert client.get(f"/api/v1/hunts/{other}").json()["archived"] is None
    assert set(listed(client, archived="include")) >= {done, running, other}
    # The intent record names the hunt before the write.
    kinds = client.app.state.audit.kinds()  # type: ignore[attr-defined]
    assert kinds.index("bulk_press_made") < kinds.index("bulk_press_result")


def test_the_undo_of_the_press_and_restore_bring_the_hunt_back(client: TestClient) -> None:
    first = seed_hunt(client)
    second = seed_hunt(client)
    out = press(
        client,
        preview(client, {"ids": [{"type": "hunt", "id": first}, {"type": "hunt", "id": second}]}),
        "archive",
    )
    assert out["done"] == 2
    undo = client.post(f"/api/v1/bulk/presses/{out['press_id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert undo.json()["done"] == 2
    assert {first, second} <= set(listed(client))

    # Archive again, then Restore from the Archived view of the list.
    press(client, preview(client, {"ids": [{"type": "hunt", "id": first}]}), "archive")
    answer = preview(client, {"filter": {"archived": True}})
    assert answer["count"] == 1
    assert plan_of(answer, "restore")["applies"] == 1
    assert press(client, answer, "restore")["done"] == 1
    assert first in listed(client)
    assert listed(client, archived="only") == []


def test_a_hunt_that_changed_after_the_page_loaded_is_skipped(client: TestClient) -> None:
    hunt_id = seed_hunt(client)
    answer = preview(client, {"ids": [{"type": "hunt", "id": hunt_id, "seen": "running"}]})
    out = press(client, answer, "archive")
    assert out["done"] == 0
    assert [s["reason"] for s in out["skipped"]] == ["changed"]
    assert hunt_id in listed(client)


def test_the_filter_of_a_preview_counts_the_hunts_of_the_window(client: TestClient) -> None:
    new = [seed_hunt(client, hours_ago=h) for h in (1, 5, 20)]
    old = [seed_hunt(client, hours_ago=h) for h in (30, 80)]
    seed_hunt(client, status="running", hours_ago=2)
    since = datetime.now(UTC) - timedelta(hours=24)

    async def store_count() -> int:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            found = await db.scalar(
                select(func.count(Hunt.id)).where(
                    Hunt.created_at >= since.replace(tzinfo=None), Hunt.archived_at.is_(None)
                )
            )
            return int(found or 0)

    answer = preview(client, {"filter": {"newer_than_minutes": 24 * 60}})
    assert answer["count"] == asyncio.run(store_count()) == 4
    assert plan_of(answer, "archive")["applies"] == 3
    out = press(client, answer, "archive")
    assert out["done"] == 3
    live = listed(client)
    assert not set(new) & set(live)
    assert set(old) <= set(live)
    # The window of the list reads the same clock.
    windowed = listed(client, since=since.isoformat(), archived="only")
    assert sorted(windowed) == sorted(new)


def test_the_list_refuses_an_unknown_archived_mode(client: TestClient) -> None:
    res = client.get("/api/v1/hunts", params={"archived": "everything"})
    assert res.status_code == 422


def test_the_totals_of_the_window_leave_out_an_archived_hunt(client: TestClient) -> None:
    """The header and the type chips of the Hunts page count the rows of the list.

    ``GET /hunts/totals`` counted an archived hunt, so the header read 3 over
    a list of 2 after an Archive press (review of lane D, finding 7).
    """
    first = seed_hunt(client)
    seed_hunt(client)
    seed_hunt(client)
    out = press(client, preview(client, {"ids": [{"type": "hunt", "id": first}]}), "archive")
    assert out["done"] == 1
    live = listed(client)
    assert first not in live
    totals = client.get("/api/v1/hunts/totals").json()
    assert totals["hunts"] == len(live)
    assert totals["by_kind"]["chat"]["hunts"] == len(live)
