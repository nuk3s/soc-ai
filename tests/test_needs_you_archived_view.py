"""The Archived view and the lead window of Needs you (integration 2026-12-15).

* ``GET /needs-you/items?archived=only`` lists an archived investigation
  that needs more info, and an archived lead that waits on a decision. The
  store rules take the archive mode (``waits_unsettled_sql`` and
  ``needs_decision_clause``).
* The lead items under a window read the window rule of ``GET /leads``, the
  rule of the bulk handler of the leads. The count of the page then equals
  the count of a press with the filter of the page.

The negative controls: the default view leaves the archived records out, and
a lead outside the window is in no count. The data is synthetic.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import archive as archive_store
from soc_ai.store.models import EntityObservation, Investigation, Lead

from tests.test_bulk_press import ORIGIN, Audit
from tests.test_lead_archive import _do, _now, seed_lead
from tests.test_needs_you_window import seed_waiting


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    """The app with the loop of the leads off: a new lead waits on the analyst."""
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch(
            "soc_ai.main.get_settings",
            return_value=settings_kratos.model_copy(update={"lead_auto_hunt": False}),
        ),
    ):
        app = create_app()
        with TestClient(app) as test_client:
            app.state.audit = Audit()
            yield test_client


def _items(client: TestClient, **params: Any) -> dict[str, Any]:
    res = client.get("/api/v1/needs-you/items", params=params)
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def _ids(answer: dict[str, Any], item_type: str) -> set[str]:
    return {str(i["id"]) for i in answer["items"] if i["type"] == item_type}


def _archive(client: TestClient, model: Any, ids: list[Any]) -> None:
    async def work(db: Any) -> None:
        await archive_store.archive(db, model, ids, by="t", reason="t", press_id=7)

    _do(client, work)


def test_the_archived_view_lists_an_archived_investigation_that_needs_more_info(
    client: TestClient,
) -> None:
    gone = seed_waiting(client, "gone-1", days_ago=3)
    live = seed_waiting(client, "live-1", days_ago=3)
    _archive(client, Investigation, [gone])
    assert _ids(_items(client, archived="only"), "investigation") == {gone}
    # NEGATIVE CONTROL: the default view keeps the live one only.
    assert _ids(_items(client), "investigation") == {live}


def test_the_archived_view_lists_an_archived_lead_that_waits(client: TestClient) -> None:
    gone = seed_lead(client, hours_ago=2)
    live = seed_lead(client, hours_ago=2, host="192.0.2.11")
    _archive(client, Lead, [gone])
    assert _ids(_items(client, archived="only"), "lead") == {str(gone)}
    # NEGATIVE CONTROL: the default view keeps the live one only.
    assert _ids(_items(client), "lead") == {str(live)}


def _lead_seen_late(client: TestClient, *, observed_days_ago: float, born_days_ago: float) -> int:
    """A lead whose document is old and whose sighting soc-ai recorded later."""

    async def work(db: Any) -> int:
        now = _now()
        born = now - timedelta(days=born_days_ago)
        lead = Lead(
            status="open",
            formed_at=born,
            updated_at=born,
            entities_json=[["host", "192.0.2.40"]],
            kinds_json=["novel_destination"],
        )
        db.add(lead)
        await db.flush()
        db.add(
            EntityObservation(
                entity_kind="host",
                entity_key="192.0.2.40",
                kind="novel_destination",
                spec_id="s",
                fingerprint=f"fp-late-{lead.id}",
                summary="new outbound peer",
                born_at=born,
                first_seen_at=born,
                observed_at=now - timedelta(days=observed_days_ago),
                lead_id=lead.id,
            )
        )
        await db.commit()
        return int(lead.id)

    found: int = _do(client, work)
    return found


def test_the_lead_count_of_a_window_equals_the_count_of_a_press(client: TestClient) -> None:
    late = _lead_seen_late(client, observed_days_ago=40, born_days_ago=1)
    seed_lead(client, hours_ago=24 * 20, host="192.0.2.12")  # Out of the window.
    since = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    page = _items(client, since=since, type="lead")
    assert _ids(page, "lead") == {str(late)}
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "needs_you", "filter": {"types": ["lead"], "since": since}},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    assert res.json()["by_type"].get("lead", 0) == page["counts_by_type"]["lead"] == 1


def _preview_count(client: TestClient, scope: str, flt: dict[str, Any]) -> int:
    res = client.post("/api/v1/bulk/preview", json={"scope": scope, "filter": flt}, headers=ORIGIN)
    assert res.status_code == 200, res.text
    count: int = res.json()["by_type"].get("lead", 0)
    return count


def test_a_needs_you_press_of_archived_leads_takes_the_leads_that_the_view_lists(
    client: TestClient,
) -> None:
    """The Archived view of Needs you lists the archived leads that would wait.

    The lead handler took each archived lead for a filter with ``archived``
    true, so "Select all that match" in that view took more leads than the
    view stated (integration, merge 1). The scope of the preview now decides.
    """
    waits = seed_lead(client, hours_ago=2)
    closed = seed_lead(client, hours_ago=2, status="dismissed", host="192.0.2.11")
    _archive(client, Lead, [waits, closed])
    view = _items(client, archived="only", type="lead")
    assert _ids(view, "lead") == {str(waits)}
    flt = {"types": ["lead"], "archived": True}
    assert _preview_count(client, "needs_you", flt) == view["counts_by_type"]["lead"] == 1
    # The Archived view of the leads lists each archived lead, a closed one too.
    listed = client.get("/api/v1/leads", params={"archived": "only", "status": "all"}).json()
    assert {lead["id"] for lead in listed} == {waits, closed}
    assert _preview_count(client, "leads", {"archived": True}) == 2
