"""The bulk verbs of leads: Dismiss and Archive (decision 19 of the bulk plan).

Dismiss replays the bulk dismiss route of the leads, so each lead gets the
history row of a single dismissal, and the Undo replays the bulk reopen.
Archive takes a lead out of ``GET /leads``, its counts and Needs you. An
archived lead returns when an observation of the lead fires again.

The negative controls: a closed lead, a shadow lead and a lead that changed
after the page loaded are skipped, and a press with no reason dismisses
nothing. A repeat over the same documents keeps the lead archived.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
from soc_ai.hunting.weight import Kind
from soc_ai.main import create_app
from soc_ai.store import leads as leads_store
from soc_ai.store.models import EntityObservation, Hunt, Lead
from sqlalchemy import func, select

from tests.test_bulk_press import ORIGIN, Audit

HOST = ("host", "198.51.100.77")


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        # With the loop off, a new lead waits on the analyst: Needs you holds it.
        patch(
            "soc_ai.main.get_settings",
            return_value=settings_kratos.model_copy(update={"lead_auto_hunt": False}),
        ),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            app.state.audit = Audit()
            yield test_client


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _do(client: TestClient, work: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await work(db)

    return asyncio.run(go())


def seed_lead(
    client: TestClient,
    *,
    status: str = "open",
    hours_ago: float = 1.0,
    shadow: bool = False,
    host: str = "192.0.2.10",
) -> int:
    """One lead row with one observation, formed ``hours_ago`` before now."""

    async def work(db: Any) -> int:
        at = _now() - timedelta(hours=hours_ago)
        lead = Lead(
            status=status,
            formed_at=at,
            updated_at=at,
            entities_json=[["host", host]],
            kinds_json=["novel_destination"],
            shadow=shadow,
            dismissed_reason="duplicate" if status == "dismissed" else None,
            dismissed_by="casey" if status == "dismissed" else None,
            dismissed_at=at if status == "dismissed" else None,
        )
        db.add(lead)
        await db.flush()
        db.add(
            EntityObservation(
                entity_kind="host",
                entity_key=host,
                kind="novel_destination",
                spec_id="s",
                fingerprint=f"fp-{lead.id}",
                summary="new outbound peer",
                born_at=at,
                first_seen_at=at,
                observed_at=at,
                lead_id=lead.id,
            )
        )
        await db.commit()
        return int(lead.id)

    found: int = _do(client, work)
    return found


def preview(client: TestClient, body: dict[str, Any], scope: str = "leads") -> dict[str, Any]:
    res = client.post("/api/v1/bulk/preview", json={"scope": scope, **body}, headers=ORIGIN)
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def plan_of(answer: dict[str, Any], verb: str) -> dict[str, Any]:
    return next(p for p in answer["plans"] if p["verb"] == verb)


def press(client: TestClient, answer: dict[str, Any], verb: str, reason: str) -> dict[str, Any]:
    res = client.post(
        "/api/v1/bulk/execute",
        json={
            "token": answer["token"],
            "verb": verb,
            "expected": plan_of(answer, verb)["applies"],
            "reason": reason,
        },
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def ids_of(*lead_ids: int, seen: dict[int, str] | None = None) -> dict[str, Any]:
    out = []
    for lead_id in lead_ids:
        item: dict[str, Any] = {"type": "lead", "id": str(lead_id)}
        if seen and lead_id in seen:
            item["seen"] = seen[lead_id]
        out.append(item)
    return {"ids": out}


def listed(client: TestClient, **params: Any) -> list[int]:
    res = client.get("/api/v1/leads", params={"status": "all", **params})
    assert res.status_code == 200, res.text
    return [int(row["id"]) for row in res.json()]


def lead_row(client: TestClient, lead_id: int) -> Lead:
    async def work(db: Any) -> Lead:
        row = await db.get(Lead, lead_id)
        assert row is not None
        return row

    found: Lead = _do(client, work)
    return found


# ── Archive ──────────────────────────────────────────────────────────────────


def test_archive_takes_the_lead_out_of_the_list_the_counts_and_needs_you(
    client: TestClient,
) -> None:
    gone = seed_lead(client)
    kept = seed_lead(client, host="192.0.2.11")
    before = client.get("/api/v1/needs-you").json()
    answer = preview(client, ids_of(gone))
    assert plan_of(answer, "archive")["applies"] == 1
    # A lead holds no alert: no Acknowledge.
    assert "acknowledge" not in {p["verb"] for p in answer["plans"]}
    out = press(client, answer, "archive", "duplicate")
    assert out["done"] == 1

    assert listed(client) == [kept]
    rows = client.get("/api/v1/leads", params={"status": "all", "archived": "only"}).json()
    assert [r["id"] for r in rows] == [gone]
    assert rows[0]["archived"]["reason"] == "duplicate"
    assert client.get(f"/api/v1/hunts/leads/{gone}").json()["archived"]["by"] == "anonymous"
    assert client.get(f"/api/v1/hunts/leads/{kept}").json()["archived"] is None
    assert sorted(listed(client, archived="include")) == sorted([gone, kept])
    # The counts and the entity filter read the same rule.
    assert client.get("/api/v1/leads/count", params={"status": "all"}).json()["total"] == 1
    assert (
        client.get("/api/v1/leads/count", params={"status": "all", "archived": "only"}).json()[
            "total"
        ]
        == 1
    )
    counts = client.get("/api/v1/leads/counts").json()["counts"]
    assert counts["all"]["total"] == 1
    assert (
        client.get("/api/v1/leads", params={"entity": "192.0.2.10", "status": "all"}).json() == []
    )
    named = client.get(
        "/api/v1/leads", params={"entity": "192.0.2.10", "status": "all", "archived": "only"}
    ).json()
    assert [r["id"] for r in named] == [gone]
    after = client.get("/api/v1/needs-you").json()
    assert after["leads_needing_decision"] == before["leads_needing_decision"] - 1

    undo = client.post(f"/api/v1/bulk/presses/{out['press_id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert sorted(listed(client)) == sorted([gone, kept])


def test_an_archived_lead_returns_on_a_fresh_sighting(client: TestClient) -> None:
    base = datetime.now(UTC) - timedelta(days=2)

    async def sight(db: Any, kind: Kind, fingerprint: str, docs: list[str], at: datetime) -> Any:
        row = await record_observation(
            db,
            entity_kind=HOST[0],
            entity_key=HOST[1],
            kind=kind,
            spec_id="s" if kind == Kind.NOVEL_DESTINATION else "p",
            fingerprint=fingerprint,
            summary=f"observation {fingerprint}",
            evidence={"sample_ids": docs},
            now=at,
        )
        await form_leads(db, entity_keys=[HOST], now=at, threshold=0.7)
        return row

    peer = content_fingerprint("peers_out", "203.0.113.90")

    async def form(db: Any) -> int:
        await sight(db, Kind.NOVEL_DESTINATION, peer, ["d1"], base)
        await sight(db, Kind.OFF_HOURS, content_fingerprint("active_hours", "3"), [], base)
        lead_id = await db.scalar(select(func.max(Lead.id)))
        return int(lead_id)

    lead_id = _do(client, form)
    assert lead_id in listed(client)
    press(client, preview(client, ids_of(lead_id)), "archive", "old_no_action")
    assert lead_id not in listed(client)

    # The control: a repeat over the same documents is no new sighting.
    _do(
        client,
        lambda db: sight(db, Kind.NOVEL_DESTINATION, peer, ["d1"], base + timedelta(hours=1)),
    )
    assert lead_id not in listed(client)
    assert lead_id in listed(client, archived="only")
    # A new document is a fresh sighting: the lead is on the list again.
    _do(
        client,
        lambda db: sight(db, Kind.NOVEL_DESTINATION, peer, ["d2"], base + timedelta(hours=6)),
    )
    assert lead_id in listed(client)
    assert listed(client, archived="only") == []
    row = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert row["archived"] is None


# ── Dismiss ──────────────────────────────────────────────────────────────────


def test_dismiss_replays_the_bulk_dismiss_and_the_undo_reopens(client: TestClient) -> None:
    first = seed_lead(client)
    second = seed_lead(client, host="192.0.2.12")
    closed = seed_lead(client, status="dismissed", host="192.0.2.13")
    shadow = seed_lead(client, shadow=True, host="192.0.2.14")
    answer = preview(client, ids_of(first, second, closed, shadow))
    plan = plan_of(answer, "dismiss")
    assert plan["applies"] == 2
    assert plan["skips"] == [
        {"reason": "already_closed", "count": 1},
        {"reason": "shadow", "count": 1},
    ]
    assert plan["can_undo"] is True
    reasons = [r["value"] for r in plan["options"]["reasons"]]
    assert reasons == list(leads_store.DISMISS_REASONS)

    out = press(client, answer, "dismiss", "benign_repeat")
    assert out["state"] == "done"
    assert out["done"] == 2
    assert sorted(s["reason"] for s in out["skipped"]) == ["already_closed", "shadow"]
    for lead_id in (first, second):
        row = lead_row(client, lead_id)
        assert row.status == "dismissed"
        assert row.dismissed_reason == "benign_repeat"
        assert row.dismissed_by == "anonymous"
        # The history holds the row of a single dismissal.
        assert leads_store.decisions_of(row)[-1]["action"] == "dismissed"
    assert lead_row(client, closed).dismissed_reason == "duplicate"
    # The press replayed the route: its record names the press.
    records = client.app.state.audit.records  # type: ignore[attr-defined]
    assert any(k == "leads_bulk_decision" for k, _p, _m in records)

    undo = client.post(f"/api/v1/bulk/presses/{out['press_id']}/undo", headers=ORIGIN)
    assert undo.status_code == 200, undo.text
    assert undo.json()["done"] == 2
    for lead_id in (first, second):
        assert lead_row(client, lead_id).status == "open"


def test_a_dismiss_with_no_reason_writes_nothing(client: TestClient) -> None:
    lead_id = seed_lead(client)
    answer = preview(client, ids_of(lead_id))
    res = client.post(
        "/api/v1/bulk/execute",
        json={"token": answer["token"], "verb": "dismiss", "expected": 1, "reason": ""},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    assert res.json()["state"] == "failed"
    assert res.json()["failed"][0]["reason"] == "no_reason"
    assert lead_row(client, lead_id).status == "open"


def test_a_lead_that_changed_after_the_page_loaded_is_skipped(client: TestClient) -> None:
    lead_id = seed_lead(client)
    page = {int(r["id"]): r["updated_at"] for r in client.get("/api/v1/leads?status=all").json()}
    stale = {lead_id: "2020-01-01T00:00:00Z"}
    out = press(client, preview(client, ids_of(lead_id, seen=stale)), "dismiss", "duplicate")
    assert out["done"] == 0
    assert [s["reason"] for s in out["skipped"]] == ["changed"]
    assert lead_row(client, lead_id).status == "open"
    # The control: the token of the page passes.
    fresh = {lead_id: page[lead_id]}
    out = press(client, preview(client, ids_of(lead_id, seen=fresh)), "dismiss", "duplicate")
    assert out["done"] == 1


# ── The filter ───────────────────────────────────────────────────────────────


def test_the_filter_selects_the_waiting_leads_of_the_window(client: TestClient) -> None:
    recent = [
        seed_lead(client, hours_ago=h, host=f"192.0.2.{20 + n}") for n, h in enumerate((2, 6))
    ]
    seed_lead(client, hours_ago=60, host="192.0.2.30")
    seed_lead(client, status="dismissed", hours_ago=3, host="192.0.2.31")
    since = _now() - timedelta(hours=24)

    async def store_count(db: Any) -> int:
        newest = (
            select(func.max(EntityObservation.born_at))
            .where(EntityObservation.lead_id == Lead.id)
            .correlate(Lead)
            .scalar_subquery()
        )
        found = await db.scalar(
            select(func.count(Lead.id))
            .outerjoin(Hunt, Hunt.id == Lead.hunt_id)
            .where(leads_store.needs_decision_clause(auto_hunt=False), newest >= since)
        )
        return int(found or 0)

    answer = preview(client, {"filter": {"types": ["lead"], "since": since.isoformat() + "Z"}})
    assert answer["count"] == _do(client, store_count) == 2
    assert sorted(int(s["id"]) for s in answer["sample"]) == sorted(recent)
    # The same window on the list of the leads that wait.
    waiting = client.get(
        "/api/v1/leads", params={"status": "needs_decision", "since": since.isoformat() + "Z"}
    ).json()
    assert sorted(int(r["id"]) for r in waiting) == sorted(recent)
    # Needs you holds the leads as one of its types.
    assert preview(client, {"filter": {"types": ["lead"]}}, scope="needs_you")["count"] == 3
