"""The page window on the list routes of lane C (plan decision 45, section 4 item 7).

Each count under a window equals a store query:

* ``GET /escalations/stranded?since&until`` bounds the claim time.
* ``GET /campaigns?since&until`` bounds ``last_event``, and ``archived``
  gives the Archived view with the archive state of each row.
* ``GET /authorized-activity?since&until`` lists each record in force at
  some time of the window, and the counts of a row take the runs whose event
  time is in the window.

A window that ends before it starts answers 422 ``bad_window``. The data is
synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import archive as archive_store
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import AlertEscalation, AuthorizedActivity, Campaign, Investigation
from sqlalchemy import func, select, update

from tests.test_campaign_facts import ACTOR, ACTOR_2, TARGET, TARGET_2, seed_hosts, seed_run
from tests.test_campaign_needs_you import _escalate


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

    return asyncio.run(go())


def _iso(at: datetime) -> str:
    return at.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z")


# ── Stranded escalations ─────────────────────────────────────────────────────


def test_the_stranded_claims_obey_the_window(client: TestClient) -> None:
    now = utcnow()

    async def seed(db: Any) -> None:
        for n, hours in enumerate((72, 48, 1)):
            db.add(
                AlertEscalation(
                    alert_id=f"alert-s{n}",
                    escalated_by="casey",
                    created_at=now - timedelta(hours=hours),
                )
            )
        # A claim with its case settled, and a claim inside the settle time.
        db.add(
            AlertEscalation(
                alert_id="alert-done", case_id="case-1", created_at=now - timedelta(hours=60)
            )
        )
        db.add(AlertEscalation(alert_id="alert-new", created_at=now - timedelta(minutes=2)))
        await db.commit()

    _do(client, seed)

    async def count(db: Any, since: datetime | None, until: datetime | None) -> int:
        where = [
            AlertEscalation.case_id.is_(None),
            AlertEscalation.created_at <= now - timedelta(minutes=15),
        ]
        if since is not None:
            where.append(AlertEscalation.created_at >= since)
        if until is not None:
            where.append(AlertEscalation.created_at <= until)
        found = await db.scalar(select(func.count()).select_from(AlertEscalation).where(*where))
        return int(found or 0)

    whole = client.get("/api/v1/escalations/stranded").json()
    assert whole["total"] == 3
    since = now - timedelta(hours=60)
    body = client.get("/api/v1/escalations/stranded", params={"since": _iso(since)}).json()
    assert [c["alert_id"] for c in body["claims"]] == ["alert-s1", "alert-s2"]
    assert body["total"] == _do(client, lambda db: count(db, since, None)) == 2
    until = now - timedelta(hours=24)
    body = client.get(
        "/api/v1/escalations/stranded", params={"since": _iso(since), "until": _iso(until)}
    ).json()
    assert [c["alert_id"] for c in body["claims"]] == ["alert-s1"]
    assert body["total"] == _do(client, lambda db: count(db, since, until)) == 1
    bad = client.get(
        "/api/v1/escalations/stranded", params={"since": _iso(until), "until": _iso(since)}
    )
    assert bad.status_code == 422
    assert bad.json()["detail"]["reason"] == "bad_window"


def test_a_lost_escalate_is_listed_at_once_and_names_its_case(client: TestClient) -> None:
    """Panel of 1.6.2, F10: Status said "Nothing is waiting." 2 minutes after the escalate."""
    now = utcnow()

    async def seed(db: Any) -> None:
        for alert_id, title, case_id in (
            ("alert-create", "ET SCAN example", None),
            ("alert-attach", "ET SCAN example", "case-9"),
            ("alert-plain", None, None),
        ):
            db.add(
                AlertEscalation(
                    alert_id=alert_id,
                    escalated_by="casey",
                    created_at=now - timedelta(minutes=2 if title else 60),
                    press_ended_at=now - timedelta(minutes=1),
                    no_answer_title=title,
                    no_answer_case_id=case_id,
                )
            )
        await db.commit()

    _do(client, seed)
    for params in ({}, {"since": _iso(now - timedelta(hours=2))}):
        body = client.get("/api/v1/escalations/stranded", params=params).json()
        assert body["total"] == 3
        notes = {c["alert_id"]: c["note"] for c in body["claims"]}
        # The row opens with "Escalation sent 2 minutes ago.", so the note
        # speaks of that one escalate and names no earlier one.
        assert notes["alert-attach"].startswith(
            "Security Onion opened the case case-9, and the attach of the alert got no answer. "
        )
        assert notes["alert-create"].startswith(
            "Security Onion did not answer it. A case can exist. "
        )
        assert 'for the title "ET SCAN example"' in notes["alert-create"]
        # The control: a claim with no lost answer has no note.
        assert notes["alert-plain"] is None


# ── Campaigns ────────────────────────────────────────────────────────────────


def _two_campaigns(client: TestClient) -> dict[str, int]:
    """An old campaign (events two days ago) and a new one (events in the last hours)."""

    async def work(db: Any) -> dict[str, int]:
        await seed_hosts(db)
        for n, hours in enumerate((50, 49)):
            await seed_run(
                db,
                f"alert-o{n}",
                src=ACTOR,
                dst=TARGET,
                event_hours_ago=hours,
                report=_escalate(f"alert-o{n}"),
            )
        for n, hours in enumerate((3, 2)):
            await seed_run(
                db,
                f"alert-n{n}",
                src=ACTOR_2,
                dst=TARGET_2,
                event_hours_ago=hours,
                report=_escalate(f"alert-n{n}"),
            )
        await campaign_svc.rebuild(db)
        rows = await campaign_svc.list_campaigns(db)
        assert len(rows) == 2
        old = min(rows, key=lambda r: r.last_event)
        new = max(rows, key=lambda r: r.last_event)
        return {"old": int(old.id), "new": int(new.id)}

    found: dict[str, int] = _do(client, work)
    return found


def test_the_campaigns_obey_the_window_on_last_event(client: TestClient) -> None:
    ids = _two_campaigns(client)
    whole = client.get("/api/v1/campaigns").json()
    assert {r["id"] for r in whole["rows"]} == {ids["old"], ids["new"]}
    since = utcnow() - timedelta(hours=24)

    async def count(db: Any) -> int:
        found = await db.scalar(
            select(func.count())
            .select_from(Campaign)
            .where(Campaign.status == "active", Campaign.last_event >= since)
        )
        return int(found or 0)

    body = client.get("/api/v1/campaigns", params={"since": _iso(since)}).json()
    assert [r["id"] for r in body["rows"]] == [ids["new"]]
    assert body["total"] == _do(client, count) == 1
    body = client.get("/api/v1/campaigns", params={"until": _iso(since)}).json()
    assert [r["id"] for r in body["rows"]] == [ids["old"]]
    assert (
        client.get(
            "/api/v1/campaigns",
            params={"since": _iso(since), "until": _iso(since - timedelta(hours=1))},
        ).status_code
        == 422
    )


def test_the_archived_view_of_the_campaigns(client: TestClient) -> None:
    ids = _two_campaigns(client)

    async def archive(db: Any) -> None:
        await archive_store.archive(
            db, Campaign, [ids["old"]], by="casey", reason="duplicate", press_id=4
        )

    _do(client, archive)
    live = client.get("/api/v1/campaigns").json()
    assert [r["id"] for r in live["rows"]] == [ids["new"]]
    assert live["rows"][0]["archived"] is None
    gone = client.get("/api/v1/campaigns", params={"archived": "only"}).json()
    assert [r["id"] for r in gone["rows"]] == [ids["old"]]
    state = gone["rows"][0]["archived"]
    assert (state["by"], state["reason"]) == ("casey", "duplicate")
    # The campaign page states the archive too.
    detail = client.get(f"/api/v1/campaigns/{ids['old']}").json()
    assert detail["archived"]["reason"] == "duplicate"
    assert client.get(f"/api/v1/campaigns/{ids['new']}").json()["archived"] is None


# ── Authorized activity ──────────────────────────────────────────────────────


def _record(label: str, starts: datetime, expires: datetime) -> AuthorizedActivity:
    return AuthorizedActivity(
        label=label,
        sources=[{"address": "192.0.2.10", "machine_key": None, "name": None}],
        target_address="198.51.100.20",
        rule_names=["ET POLICY Test Rule"],
        rule_class="policy",
        starts_at=starts,
        expires_at=expires,
        created_by="casey",
        created_at=starts,
    )


def test_the_authorized_activity_obeys_the_window(client: TestClient) -> None:
    now = utcnow()

    async def seed(db: Any) -> dict[str, int]:
        active = _record("Backup scan", now - timedelta(days=10), now + timedelta(days=5))
        old = _record("Old pen test", now - timedelta(days=40), now - timedelta(days=30))
        db.add_all([active, old])
        await db.commit()
        # Three runs of the active record: two events in the last day, one older.
        for n, hours in enumerate((2, 5, 24 * 6)):
            inv = await inv_svc.create(
                db, alert_es_id=f"alert-aa{n}", started_by="seed", rule_name="ET POLICY Test Rule"
            )
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(authorization_id=active.id, event_at=now - timedelta(hours=hours))
            )
        await db.commit()
        return {"active": int(active.id), "old": int(old.id)}

    ids: dict[str, int] = _do(client, seed)
    whole = client.get("/api/v1/authorized-activity").json()
    assert [r["id"] for r in whole["rows"]] == [ids["active"]]
    assert whole["rows"][0]["runs_total"] == 3

    since = now - timedelta(hours=24)
    body = client.get("/api/v1/authorized-activity", params={"since": _iso(since)}).json()
    assert [r["id"] for r in body["rows"]] == [ids["active"]]

    async def count(db: Any) -> int:
        found = await db.scalar(
            select(func.count())
            .select_from(Investigation)
            .where(Investigation.authorization_id == ids["active"], Investigation.event_at >= since)
        )
        return int(found or 0)

    assert body["rows"][0]["runs_total"] == _do(client, count) == 2
    # A window in the past holds the record that was in force then.
    past = client.get(
        "/api/v1/authorized-activity",
        params={"since": _iso(now - timedelta(days=45)), "until": _iso(now - timedelta(days=35))},
    ).json()
    assert [r["id"] for r in past["rows"]] == [ids["old"]]
    assert past["rows"][0]["state"] == "expired"
    assert past["rows"][0]["runs_total"] == 0
    # The active records only.
    active = client.get(
        "/api/v1/authorized-activity",
        params={"ended": "false", "since": _iso(now - timedelta(days=45))},
    ).json()
    assert [r["id"] for r in active["rows"]] == [ids["active"]]


def test_the_card_count_leaves_out_an_archived_investigation(client: TestClient) -> None:
    """The count of a card equals the list that its link opens, with and with no window."""
    now = utcnow()

    async def seed(db: Any) -> tuple[int, list[str]]:
        rec = _record("Backup scan", now - timedelta(days=10), now + timedelta(days=5))
        db.add(rec)
        await db.commit()
        ids = []
        for n in range(3):
            inv = await inv_svc.create(
                db, alert_es_id=f"alert-ar{n}", started_by="seed", rule_name="ET POLICY Test Rule"
            )
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(authorization_id=rec.id, event_at=now - timedelta(hours=2 + n))
            )
            ids.append(str(inv.id))
        await db.commit()
        await archive_store.archive(
            db, Investigation, ids[:1], by="casey", reason="old_no_action", press_id=1
        )
        return int(rec.id), ids

    rec_id, _ids = _do(client, seed)
    since = _iso(now - timedelta(hours=24))
    for params in ({}, {"since": since}):
        cards = client.get("/api/v1/authorized-activity", params=params).json()
        listed = client.get(
            "/api/v1/investigations", params={"authorization": rec_id, "since": since}
        ).json()
        assert cards["rows"][0]["runs_total"] == listed["total"] == 2, params
