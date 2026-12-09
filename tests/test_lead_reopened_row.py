"""A lead that soc-ai reopened keeps the record of its earlier hunt (LE3).

Study 2026-11-22, D7: lead 12 read "Hunt result: not hunted" and "New" on the
list, while its page said "The newest lead hunt ran 49 days ago and found no
threat." The automatic reopen clears ``hunt_id``, and the list read the hunt
from ``hunt_id`` only. The list row now carries the newest hunt of the lead
and the flag ``reopened``. The reopen rule does not change: these tests drive
the real rule and read what it leaves.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui.routes_hunts import lead_reopened
from soc_ai.config import Settings
from soc_ai.hunting.leads import form_leads
from soc_ai.hunting.weight import Kind
from soc_ai.main import create_app
from soc_ai.store import leads as leads_store
from soc_ai.store.models import Hunt, Lead

from tests.test_leads import _HOST, _clean_hunt_closed, _observe


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            yield test_client


def _closed_by_a_clean_hunt(client: TestClient, *, reopen: bool) -> tuple[int, str]:
    """A lead that a clean hunt closed. ``reopen`` adds a new observation type,
    and the reopen rule of soc-ai opens the lead again."""
    now = datetime.now(UTC)
    formed_at = now - timedelta(hours=3)

    async def go() -> tuple[int, str]:
        async with client.app.state.db_sessionmaker() as db:
            await _observe(db, Kind.NOVEL_DESTINATION, "203.0.113.10", now=formed_at)
            await _observe(db, Kind.RARE_FOR_PEERS, "psexec.exe", now=formed_at)
            await _observe(db, Kind.OFF_HOURS, "03:14", now=formed_at)
            first = await form_leads(db, entity_keys=[_HOST], now=formed_at)
            lead_id = first.formed[0]
            await _clean_hunt_closed(db, lead_id, at=now - timedelta(hours=2))
            hunt = await db.get(Hunt, "01HUNTCLEAN")
            assert hunt is not None
            # The hunt ran 3 days ago. Relative to now, so the age holds.
            hunt.created_at = (now - timedelta(days=3)).replace(tzinfo=None)
            await db.commit()
            if reopen:
                await _observe(db, Kind.NOVEL_PROCESS, "rundll32.exe", now=now - timedelta(hours=1))
                await form_leads(db, entity_keys=[_HOST], now=now - timedelta(hours=1))
            lead = await db.get(Lead, lead_id)
            assert lead is not None
            return int(lead.id), str(lead.status)

    return asyncio.run(go())


def _row(client: TestClient, lead_id: int) -> dict[str, Any]:
    rows = client.get("/api/v1/leads?status=all").json()
    return next(r for r in rows if r["id"] == lead_id)


def test_the_row_of_a_reopened_lead_carries_its_earlier_hunt(client: TestClient) -> None:
    lead_id, status = _closed_by_a_clean_hunt(client, reopen=True)
    # The rule of soc-ai is unchanged: the lead is open and holds no hunt.
    assert status == "open"
    row = _row(client, lead_id)
    assert row["hunt_id"] is None and row["hunt_status"] is None
    assert row["reopened"] is True
    newest = row["newest_hunt"]
    assert newest["id"] == "01HUNTCLEAN"
    assert (newest["status"], newest["outcome"]) == ("complete", "clean")
    assert newest["outcome_label"] == "No threat found"
    started = datetime.fromisoformat(newest["started_at"].replace("Z", "+00:00"))
    assert timedelta(days=2, hours=23) < datetime.now(UTC) - started < timedelta(days=3, hours=1)
    assert row["hunt_count"] == 1
    # The lead page reads the same hunt and the same flag.
    page = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert page["reopened"] is True
    assert page["newest_hunt"]["id"] == page["hunts"][0]["id"] == "01HUNTCLEAN"


def test_a_closed_lead_and_a_hunted_lead_are_not_reopened(client: TestClient) -> None:
    """Negative controls: the close itself, and a lead whose new hunt attached."""
    lead_id, status = _closed_by_a_clean_hunt(client, reopen=False)
    assert status == "dismissed"
    row = _row(client, lead_id)
    assert row["reopened"] is False
    assert row["newest_hunt"]["id"] == "01HUNTCLEAN"

    async def hunt_again() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await leads_store.reopen(db, lead_id, "alice")
            lead = await db.get(Lead, lead_id)
            assert lead is not None
            # An analyst reopen keeps the hunt: the lead reads that hunt.
            assert lead.hunt_id == "01HUNTCLEAN"
            assert lead_reopened(lead) is False

    asyncio.run(hunt_again())
    assert _row(client, lead_id)["reopened"] is False


def test_a_lead_with_no_hunt_has_no_newest_hunt(client: TestClient) -> None:
    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            lead = Lead(
                status="open",
                entities_json=[["host", "10.20.30.7"]],
                kinds_json=["catalog_match"],
                shadow=False,
            )
            db.add(lead)
            await db.commit()
            return int(lead.id)

    row = _row(client, asyncio.run(go()))
    assert row["newest_hunt"] is None
    assert row["reopened"] is False
