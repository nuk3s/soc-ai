"""Each reader of a stored observation names its source (HHC-15).

Two readers of one stored observation used two words for its count: a reader
that names no source cannot tell a catalog row from the title of a finding.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import leads as leads_store
from soc_ai.store.models import EntityObservation, Lead

from tests.test_analytics_store import SPEC_TEXT

_USER = "svc-replicator"
_LOCAL = "local-svc-ticket-from-workstation"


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


def _write(client: TestClient, work: Callable[[Any], Awaitable[Any]]) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:
            out = await work(db)
            await db.commit()
            return out

    return asyncio.run(go())


def _ago(hours: float) -> datetime:
    return (datetime.now(UTC) - timedelta(hours=hours)).replace(tzinfo=None)


_GROUP = "A group gains a user: Domain Admins (4 documents)"
_GROUP_READ = "A group gains a user: Domain Admins (4 events)"
_TITLE = "Exfil: archive.zip (3 documents)"


def _observation(source: str, summary: str, **fields: Any) -> EntityObservation:
    at = _ago(1)
    values = {
        "entity_kind": "user",
        "entity_key": _USER,
        "kind": "hunt_finding" if source == "hunt" else "catalog_match",
        "spec_id": _LOCAL if source == "catalog" else "hunt",
        "fingerprint": f"{source}-{summary}",
        "birth_weight": 0.7,
        "born_at": at,
        "first_seen_at": at,
        "occurrences": 1,
        "shadow": False,
        **fields,
    }
    return EntityObservation(source=source, summary=summary, **values)


def _seed_lead(client: TestClient) -> int:
    async def work(db: Any) -> int:
        lead = Lead(
            status="open", entities_json=[["user", _USER]], kinds_json=["catalog_match", "hunt"]
        )
        db.add(lead)
        await db.flush()
        db.add(_observation("catalog", _GROUP, lead_id=lead.id))
        db.add(_observation("hunt", _TITLE, lead_id=lead.id))
        return int(lead.id)

    return int(_write(client, work))


def test_the_observations_of_an_entity_name_their_source(client: TestClient) -> None:
    _seed_lead(client)
    rows = client.get("/api/v1/hunts/observations", params={"entity": _USER}).json()
    said = {o["source"]: o["summary"] for o in rows["observations"]}
    assert said == {"hunt": _TITLE, "catalog": _GROUP_READ}


@pytest.mark.parametrize(
    ("source", "stored", "read"),
    [("catalog", _GROUP, _GROUP_READ), ("hunt", _TITLE, _TITLE)],
)
def test_the_newest_observation_of_an_entity_names_its_source(
    client: TestClient, source: str, stored: str, read: str
) -> None:
    async def work(db: Any) -> None:
        db.add(_observation(source, stored))

    _write(client, work)
    page = client.get(f"/api/v1/entity/{_USER}", params={"type": "user"}).json()
    assert page["summary"]["newestObservation"]["summary"] == read


def test_the_hits_of_an_analytic_name_their_source(client: TestClient) -> None:
    client.post("/api/v1/analytics", json={"spec_text": SPEC_TEXT})
    client.post(f"/api/v1/analytics/{_LOCAL}/status", json={"to": "shadow", "why": "seed"})

    async def work(db: Any) -> None:
        db.add(_observation("catalog", _GROUP, shadow=True))

    _write(client, work)
    for path in ("/api/v1/hunts/hits", "/api/v1/hunts/shadow-hits"):
        (hit,) = client.get(path).json()["hits"]
        assert hit["summary"] == _GROUP_READ, path


def test_the_hits_of_a_grid_gap_name_their_source(client: TestClient) -> None:
    # The gap lists the hits of the baseline and of the catalog that count
    # events. The scope with a space keeps "documents" where no source is named.
    start, end = _ago(96).replace(microsecond=0), _ago(3).replace(microsecond=0)
    stamps = {"started_at": f"{start.isoformat()}Z", "ended_at": f"{end.isoformat()}Z"}
    gap = client.post(
        "/api/v1/grid/gaps",
        json={**stamps, "detail": "The sensor VM was down."},
        headers={"Origin": "http://testserver"},
    ).json()

    async def work(db: Any) -> None:
        evidence = {
            "window": {"start": f"{_ago(30).isoformat()}Z", "end": f"{_ago(6).isoformat()}Z"}
        }
        db.add(
            _observation(
                "catalog", _GROUP, kind="above_baseline", born_at=_ago(6), evidence_json=evidence
            )
        )

    _write(client, work)
    (hit,) = client.get(f"/api/v1/grid/gaps/{gap['id']}/hits").json()["hits"]
    assert hit["summary"] == _GROUP_READ


def test_the_texts_of_a_lead_hunt_name_the_source(client: TestClient) -> None:
    """The Hunts list shows the objective, and the model reads the evidence block."""
    lead_id = _seed_lead(client)

    async def work(db: Any) -> tuple[str, str]:
        lead = await db.get(Lead, lead_id)
        rows = await leads_store.timeline(db, lead_id)
        return leads_store.objective_for(lead, rows), leads_store.evidence_block_for(rows)

    for text in _write(client, work):
        assert f"- {_GROUP_READ}" in text
        assert f"- {_TITLE}" in text


def test_the_lead_chat_names_the_source(client: TestClient) -> None:
    from soc_ai.webui.lead_chat_manager import lead_seed_context

    lead_id = _seed_lead(client)

    async def work(db: Any) -> str:
        lead = await db.get(Lead, lead_id)
        # The evidence block has its own test.
        with patch.object(leads_store, "evidence_block_for", return_value=""):
            return await lead_seed_context(db, lead, ctx=SimpleNamespace())  # type: ignore[arg-type]

    text = _write(client, work)
    assert _GROUP_READ in text
    assert _TITLE in text


def test_the_subject_of_a_hunt_investigation_names_the_source(
    client: TestClient, settings_kratos: Settings
) -> None:
    from soc_ai.agent.context import build_hunt_subject

    lead_id = _seed_lead(client)

    async def work(db: Any) -> Any:
        hunt = await hunt_svc.create(db, objective="Hunt the lead", started_by="t")
        return await build_hunt_subject(
            db, elastic=AsyncMock(), settings=settings_kratos, hunt_id=hunt.id, lead_id=lead_id
        )

    subject = _write(client, work)
    assert {o.summary for o in subject.observations} == {_GROUP_READ, _TITLE}
