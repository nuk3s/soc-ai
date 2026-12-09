"""The windows of the four counts of the entity page (walk of production 2026-11-23, P8).

The facts line read "4 investigations · 0 hunt findings · 0 leads · 0
observations" under a page set to 7 days. The investigation count is of all
time, and the observation count is of 30 days. The console now states the
window of each count beside the count (frontend/src/lib/entityIdentity.ts,
countWindowWords). These tests hold the words to the route: the numbers of
the console are the bounds of soc_ai/api/webui/routes_entity.py, and the
route counts an old investigation and leaves out an old observation.

The data is synthetic: documentation addresses and invented names.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import routes_entity
from soc_ai.config import Settings
from soc_ai.hunting.leads import content_fingerprint, record_observation
from soc_ai.hunting.weight import Kind
from soc_ai.main import create_app
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation

_ADDRESS = "203.0.113.50"
_WORDS = Path(__file__).resolve().parents[1] / "frontend" / "src" / "lib" / "entityIdentity.ts"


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


def _console_number(name: str) -> int:
    found = re.search(rf"export const {name} = (\d+);", _WORDS.read_text(encoding="utf-8"))
    assert found is not None, f"{name} is not in {_WORDS.name}"
    return int(found.group(1))


def test_the_console_states_the_bounds_of_the_route() -> None:
    assert _console_number("ENTITY_HUNT_SCAN") == routes_entity._HUNT_SCAN_LIMIT
    assert _console_number("ENTITY_LEAD_SCAN") == routes_entity._LEAD_SCAN_LIMIT
    assert _console_number("ENTITY_OBSERVATION_DAYS") == routes_entity._OBSERVATION_DAYS


def test_the_investigation_count_is_of_all_time_and_the_observations_of_30_days(
    client: TestClient,
) -> None:
    now = datetime.now(UTC)

    async def seed() -> None:
        async with client.app.state.db_sessionmaker() as db:
            inv = await inv_svc.create(
                db, alert_es_id="ev-old", started_by="t", src_ip="192.0.2.15", dest_ip=_ADDRESS
            )
            await inv_svc.finalize(db, inv.id, status="complete", verdict="false_positive")
            row = await db.get(Investigation, inv.id)
            assert row is not None
            old = (now - timedelta(days=39)).replace(tzinfo=None)
            row.created_at, row.event_at = old, old
            await db.commit()
            for days, member in ((31, "old"), (2, "new")):
                await record_observation(
                    db,
                    entity_kind="ip",
                    entity_key=_ADDRESS,
                    kind=Kind.NOVEL_DESTINATION,
                    spec_id="s",
                    fingerprint=content_fingerprint("dim", member),
                    summary=f"novel destination: {member}",
                    now=now - timedelta(days=days),
                )

    asyncio.run(seed())
    summary = client.get(f"/api/v1/entity/{_ADDRESS}").json()["summary"]
    # The investigation of 39 days ago counts: the count is of all time.
    assert summary["investigationCount"] == 1
    # NEGATIVE CONTROL: the observation of 31 days ago is outside the window.
    assert summary["observationCount"] == 1


def test_the_summary_counts_the_investigations_that_wait_by_the_rule_of_needs_you(
    client: TestClient,
) -> None:
    """Walk 2026-12-06, objects-w6: the brief could not say whether anything waits.

    A true positive that names the address was an item of Needs you, and the
    entity page had no count of it.
    """

    async def seed() -> list[str]:
        ids: list[str] = []
        async with client.app.state.db_sessionmaker() as db:
            for n, (src, dst) in enumerate(
                ((_ADDRESS, "192.0.2.15"), ("192.0.2.16", _ADDRESS), ("192.0.2.17", "192.0.2.18"))
            ):
                inv = await inv_svc.create(
                    db, alert_es_id=f"ev-wait-{n}", started_by="t", src_ip=src, dest_ip=dst
                )
                await inv_svc.finalize(
                    db, inv.id, status="complete", verdict="true_positive", confidence=0.9
                )
                ids.append(str(inv.id))
        return ids

    ids = asyncio.run(seed())
    # The first two name the address and wait. The third waits and names
    # another machine: the NEGATIVE CONTROL of the match.
    waits = {ids[0]: 1, ids[1]: 1, ids[2]: 1}
    with patch(
        "soc_ai.api.webui.routes_meta.request_needs_you_runs", AsyncMock(return_value=waits)
    ):
        summary = client.get(f"/api/v1/entity/{_ADDRESS}").json()["summary"]
    assert summary["waitingCount"] == 2
    assert summary["truePositiveCount"] == 2

    # NEGATIVE CONTROL of the rule: a decided true positive does not wait.
    with patch("soc_ai.api.webui.routes_meta.request_needs_you_runs", AsyncMock(return_value={})):
        assert client.get(f"/api/v1/entity/{_ADDRESS}").json()["summary"]["waitingCount"] == 0

    # A failed read is no count: the page cannot say that nothing waits.
    with patch(
        "soc_ai.api.webui.routes_meta.request_needs_you_runs",
        AsyncMock(side_effect=RuntimeError("scan failed")),
    ):
        assert client.get(f"/api/v1/entity/{_ADDRESS}").json()["summary"]["waitingCount"] is None


def test_a_failed_scan_does_not_touch_the_session_of_the_page(client: TestClient) -> None:
    """Skeptic round 4, objects-w6: the scan shared the session of the page.

    On PostgreSQL a SQL error inside the scan aborts the transaction of its
    session. The next read of the page then failed with
    InFailedSqlTransaction, and GET /entity answered 500. The scan now reads
    in a session of its own, so its failure leaves the page session clean.
    SQLite does not abort a transaction on an error, so the test checks the
    session that each read receives.
    """
    seen: dict[str, object] = {}

    async def failing_scan(_request: object, db: object, **_kw: object) -> dict[str, int]:
        seen["scan"] = db
        raise RuntimeError("canceling statement due to statement timeout")

    real_leads = routes_entity._leads_naming

    async def leads_naming(db: object, *args: object, **kw: object) -> object:
        seen["page"] = db
        return await real_leads(db, *args, **kw)  # type: ignore[arg-type]

    with (
        patch("soc_ai.api.webui.routes_meta.request_needs_you_runs", failing_scan),
        patch.object(routes_entity, "_leads_naming", leads_naming),
    ):
        res = client.get(f"/api/v1/entity/{_ADDRESS}")
    assert res.status_code == 200, res.text
    assert res.json()["summary"]["waitingCount"] is None
    assert seen["scan"] is not seen["page"]
