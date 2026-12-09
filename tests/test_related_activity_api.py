"""The related objects on the API (lab round 2026-11-22, AC2).

``GET /investigations/{id}`` and ``GET /hunts/{id}`` send ``related``, and
``GET /hunts/leads/{id}`` sends ``related_activity``: the lead detail already
holds ``related`` for the related leads. Each investigation item of
``GET /needs-you/items`` carries ``relatedCount``, ``verdictsDiffer``,
``differingVerdicts`` and ``relatedGroupId``. The order of the queue does not
change.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app

from tests.test_needs_you_items_facts import _items
from tests.test_related_activity import RULE_B, _inv, _machines, _now, _seed_example

RELATED_KEYS = {"items", "more", "verdicts", "worstVerdict", "verdictsDiffer"}
ITEM_KEYS = {
    "type",
    "id",
    "href",
    "title",
    "verdict",
    "confidence",
    "outcome",
    "eventAt",
    "relation",
    "sentence",
    "superseded",
}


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


def _seed(client: TestClient) -> dict[str, Any]:
    seeded: dict[str, Any] = asyncio.run(_seed_example(client.app.state.db_sessionmaker))
    return seeded


def test_the_investigation_page_sends_the_related_objects(client: TestClient) -> None:
    _seed(client)
    res = client.get("/api/v1/investigations/inv-a")
    assert res.status_code == 200, res.text
    related = res.json()["related"]
    assert set(related) == RELATED_KEYS
    assert related["verdictsDiffer"] is True
    assert related["worstVerdict"] == "true_positive"
    assert related["verdicts"] == ["true_positive", "needs_more_info", "false_positive"]
    assert len(related["items"]) == 9
    for item in related["items"]:
        assert set(item) == ITEM_KEYS
    (pair,) = [i for i in related["items"] if i["relation"] == "same_detection"]
    assert pair["id"] == "inv-b"
    assert pair["href"] == "/investigation/inv-b"


def test_a_read_failure_costs_the_block_and_not_the_page(client: TestClient) -> None:
    _seed(client)
    with patch(
        "soc_ai.webui.related.related_for_runs", AsyncMock(side_effect=RuntimeError("boom"))
    ):
        res = client.get("/api/v1/investigations/inv-a")
    assert res.status_code == 200, res.text
    assert res.json()["related"] is None


def test_the_hunt_and_the_lead_send_the_related_objects(client: TestClient) -> None:
    seeded = _seed(client)
    hunt = client.get("/api/v1/hunts/hunt-sched")
    assert hunt.status_code == 200, hunt.text
    ids = {(i["id"], i["relation"]) for i in hunt.json()["related"]["items"]}
    assert ids == {("inv-a", "cited_alert"), ("inv-c", "cited_alert")}
    lead = client.get(f"/api/v1/hunts/leads/{seeded['lead_res']}")
    assert lead.status_code == 200, lead.text
    body = lead.json()
    # The related leads keep their own field.
    assert isinstance(body["related"], list)
    assert {i["id"] for i in body["related_activity"]["items"]} == {
        "hunt-res",
        "f-res-new",
        "inv-a",
    }


def _seed_queue(client: TestClient) -> None:
    """Two waiting verdicts of one detection, and one waiting verdict alone."""

    async def work() -> None:
        t = _now() - timedelta(hours=2)
        async with client.app.state.db_sessionmaker() as db:
            await _machines(db)
            db.add_all(
                [
                    _inv("q-1", alert="alert-q1", verdict="needs_more_info", confidence=0.5, at=t),
                    _inv(
                        "q-2",
                        alert="alert-q2",
                        verdict="needs_more_info",
                        confidence=0.55,
                        at=t + timedelta(seconds=10),
                    ),
                    _inv(
                        "q-3",
                        alert="alert-q3",
                        rule=RULE_B,
                        verdict="false_positive",
                        confidence=0.6,
                        at=t + timedelta(seconds=20),
                    ),
                    _inv(
                        "q-4",
                        alert="alert-q4",
                        rule=RULE_B,
                        verdict="needs_more_info",
                        confidence=0.6,
                        at=t + timedelta(seconds=30),
                    ),
                    _inv(
                        "q-5",
                        alert="alert-q5",
                        rule="ET POLICY Example Lone Rule",
                        verdict="needs_more_info",
                        confidence=0.5,
                        at=t,
                    ),
                ]
            )
            await db.commit()

    asyncio.run(work())


def test_each_queue_item_carries_its_related_facts(client: TestClient) -> None:
    _seed_queue(client)
    before = [i["id"] for i in _items(client)["items"]]
    body = _items(client)
    items = {i["id"]: i for i in body["items"] if i["type"] == "investigation"}
    assert {"q-1", "q-2", "q-4", "q-5"} <= set(items)
    one, two, four, five = items["q-1"], items["q-2"], items["q-4"], items["q-5"]
    assert one["relatedCount"] == two["relatedCount"] == 1
    assert one["verdictsDiffer"] is False and one["differingVerdicts"] == 0
    assert one["relatedGroupId"] == two["relatedGroupId"]
    # The waiting verdict beside a false positive of its detection states it.
    assert four["relatedCount"] == 1
    assert four["verdictsDiffer"] is True and four["differingVerdicts"] == 1
    assert four["relatedGroupId"] != one["relatedGroupId"]
    # NEGATIVE CONTROL: a verdict alone relates to nothing.
    assert five["relatedCount"] == 0 and five["verdictsDiffer"] is False
    assert five["relatedGroupId"] == "q-5"
    # The order of the queue does not change.
    assert [i["id"] for i in body["items"]] == before


def test_a_queue_read_failure_leaves_the_queue_and_nulls_the_facts(client: TestClient) -> None:
    _seed_queue(client)
    with patch("soc_ai.webui.related._Walk.run", AsyncMock(side_effect=RuntimeError("boom"))):
        body = _items(client)
    items = [i for i in body["items"] if i["type"] == "investigation"]
    assert {i["id"] for i in items} >= {"q-1", "q-2", "q-4", "q-5"}
    assert body["unknown"] == []
    for item in items:
        assert item["relatedCount"] is None
        assert item["verdictsDiffer"] is None
        assert item["relatedGroupId"] is None


def _seed_lead_queue(client: TestClient) -> None:
    """Two waiting verdicts of two activities, and three reopened leads that wait.

    Lead 501 holds an observation of the alert of q-1. Lead 502 holds an
    observation of an alert with no investigation. Lead 503 holds the
    observations of the alerts of q-1 and of q-2.
    """
    from tests.test_related_activity import OTHER, _alert_obs, _lead

    async def work() -> None:
        t = _now() - timedelta(hours=2)
        async with client.app.state.db_sessionmaker() as db:
            await _machines(db)
            db.add_all(
                [
                    _inv("q-1", alert="alert-q1", verdict="needs_more_info", at=t),
                    _inv(
                        "q-2",
                        alert="alert-q2",
                        rule=RULE_B,
                        verdict="needs_more_info",
                        at=t - timedelta(hours=5),
                    ),
                    _lead(501, status="open", reopened_at=_now()),
                    _lead(502, status="open", reopened_at=_now()),
                    _lead(503, OTHER, status="open", reopened_at=_now()),
                ]
            )
            await db.flush()
            db.add_all(
                [
                    _alert_obs(501, "alert-q1"),
                    _alert_obs(502, "alert-none"),
                    _alert_obs(503, "alert-q1", OTHER),
                    _alert_obs(503, "alert-q2", OTHER),
                ]
            )
            await db.commit()

    asyncio.run(work())


def test_a_lead_item_links_to_the_investigation_item_of_its_activity(client: TestClient) -> None:
    """Browser walk 2026-11-23, Q5: the lead row and the investigation row had no link."""
    _seed_lead_queue(client)
    body = _items(client)
    runs = {i["id"]: i for i in body["items"] if i["type"] == "investigation"}
    leads = {i["id"]: i for i in body["items"] if i["type"] == "lead"}
    assert {"q-1", "q-2"} <= set(runs) and {"501", "502", "503"} <= set(leads)
    group = runs["q-1"]["relatedGroupId"]
    assert leads["501"]["relatedGroupId"] == group
    # The read states the group of a lead and no count.
    assert leads["501"]["relatedCount"] is None
    assert leads["501"]["verdictsDiffer"] is None
    # NEGATIVE CONTROL: a lead of no item of the list joins no group.
    assert leads["502"]["relatedGroupId"] not in {group, runs["q-2"]["relatedGroupId"]}
    # NEGATIVE CONTROL: a lead of two alerts does not join the two alerts.
    assert leads["503"]["relatedGroupId"] == group
    assert runs["q-2"]["relatedGroupId"] == "q-2"
