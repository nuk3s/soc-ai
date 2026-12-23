"""The end of the window and the archive of the bell apply in SQL (integration 2026-12-15).

``GET /notifications`` reads each source with a cap. The end of the window
(``until``) and the archive filter applied after the cap before, so newer
rows filled the cap of a window that ends in the past, archived rows filled
the cap of the bell, and the fold of the false positive closures counted the
archived closures and the closures after ``until``. Each test fails on that
code. The negative controls read the same sources with no window. The data
is synthetic.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.store import archive as archive_store
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Hunt, Investigation
from sqlalchemy import update

from tests.test_needs_you_window import _bell, _closed_false_positive, _fold, run
from tests.test_rule_decision_api import _client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


def _finished(client: TestClient, alert_id: str, *, days_ago: float) -> str:
    """One complete investigation that needs more info, finished ``days_ago`` back."""

    async def work(maker: Any) -> str:
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=alert_id, started_by="seed", rule_name=f"ET BELL {alert_id}"
            )
            at = utcnow() - timedelta(days=days_ago)
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(status="complete", verdict="needs_more_info", finished_at=at, event_at=at)
            )
            await db.commit()
            return str(inv.id)

    found: str = run(client, work)
    return found


def _archive(client: TestClient, model: Any, ids: list[str]) -> None:
    async def work(maker: Any) -> None:
        async with maker() as db:
            await archive_store.archive(db, model, ids, by="t", reason="t", press_id=7)

    run(client, work)


def _hunt(client: TestClient, *, hours_ago: float) -> str:
    """One complete hunt that finished ``hours_ago`` back."""

    async def work(maker: Any) -> str:
        hunt_id = f"hunt-{uuid.uuid4().hex[:12]}"
        at = utcnow() - timedelta(hours=hours_ago)
        async with maker() as db:
            db.add(
                Hunt(
                    id=hunt_id,
                    objective=f"Look for beacons {hunt_id}",
                    objective_hash=hunt_id,
                    started_by="analyst",
                    kind="chat",
                    starter="analyst",
                    status="complete",
                    created_at=at,
                    finished_at=at,
                )
            )
            await db.commit()
        return hunt_id

    found: str = run(client, work)
    return found


def _iso(days_ago: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days_ago)).isoformat()


def test_newer_rows_do_not_fill_the_cap_of_a_window_in_the_past(client: TestClient) -> None:
    old = _finished(client, "old-1", days_ago=3)
    for n in range(25):
        _finished(client, f"new-{n}", days_ago=0.01)
    ids = [r["id"] for r in _bell(client, since=_iso(5), until=_iso(2), events_only="true")]
    assert f"inv-done:{old}" in ids
    # No row of the window is after its end.
    assert not [i for i in ids if i.startswith("inv-done:") and i != f"inv-done:{old}"]


def test_control_with_no_end_the_newer_rows_lead(client: TestClient) -> None:
    _finished(client, "old-1", days_ago=3)
    for n in range(3):
        _finished(client, f"new-{n}", days_ago=0.01)
    ids = [r["id"] for r in _bell(client, since=_iso(5), events_only="true")]
    assert len([i for i in ids if i.startswith("inv-done:")]) == 4


def test_archived_rows_do_not_fill_the_cap_of_the_bell(client: TestClient) -> None:
    live = _finished(client, "live-1", days_ago=0.5)
    gone = [_finished(client, f"gone-{n}", days_ago=0.01) for n in range(25)]
    _archive(client, Investigation, gone)
    ids = [r["id"] for r in _bell(client, events_only="true")]
    assert f"inv-done:{live}" in ids
    assert not set(ids) & {f"inv-done:{g}" for g in gone}


def test_archived_hunts_do_not_fill_the_cap_of_the_bell(client: TestClient) -> None:
    live = _hunt(client, hours_ago=12)
    gone = [_hunt(client, hours_ago=0.1) for _ in range(25)]
    _archive(client, Hunt, gone)
    ids = [r["id"] for r in _bell(client, events_only="true")]
    assert f"hunt-done:{live}" in ids
    assert not set(ids) & {f"hunt-done:{g}" for g in gone}


def test_the_fold_counts_no_archived_closure(client: TestClient) -> None:
    ids = [_closed_false_positive(client, f"fp-{i}", days_ago=0.01) for i in range(4)]
    _archive(client, Investigation, ids[:1])
    (row,) = _fold(_bell(client))
    assert row["title"] == "3 false positives closed in the last 24 hours"


def test_the_fold_counts_no_closure_after_the_end_of_the_window(client: TestClient) -> None:
    for i in range(3):
        _closed_false_positive(client, f"old-{i}", days_ago=3)
    for i in range(2):
        _closed_false_positive(client, f"new-{i}", days_ago=0.01)
    (row,) = _fold(_bell(client, since=_iso(5), until=_iso(2)))
    assert row["title"].startswith("3 false positives closed")
    # The control: with no end the fold holds all five.
    (every,) = _fold(_bell(client, since=_iso(5)))
    assert every["title"].startswith("5 false positives closed")
