"""A chat Dismiss of leads and campaigns takes one reason for each type.

The card offered one select with the reasons of the campaigns, and its press
sent no reason for the leads. Each lead of the card then failed with
``no_reason`` (integrated review 2026-12-15). The bulk bar sends
``lead_reason`` and ``campaign_reason`` for such a press; the card now does
the same: ``leadReasons`` on the card and ``lead_reason`` on the confirm.

The grid is a fake, and the data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.so_client.elastic import EsSearchResult
from soc_ai.store.leads import DISMISS_REASONS
from soc_ai.webui.bulk_handlers.campaign import CLOSE_REASONS

from tests.chat_action_helpers import app_client, bulk_call, confirm, turn
from tests.test_campaign_facts import seed_hosts, seed_run
from tests.test_lead_archive import seed_lead

QUESTION = "Dismiss all the leads and all the campaigns in Needs you"


class _Grid:
    async def search(self, index: str, query: dict[str, Any], **kwargs: Any) -> EsSearchResult:
        return EsSearchResult(total=0, took_ms=1, hits=[])


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with app_client(settings_kratos.model_copy(update={"lead_auto_hunt": False})) as test_client:
        test_client.app.state.elastic = _Grid()  # type: ignore[attr-defined]
        yield test_client


def _seed(client: TestClient) -> int:
    async def work() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            await seed_hosts(db)
            for n in (1, 2, 3):
                await seed_run(db, f"alert-000{n}", event_hours_ago=4 - n)

    asyncio.run(work())
    assert client.get("/api/v1/campaigns").json()["rows"]
    return seed_lead(client)


def _card(client: TestClient) -> tuple[dict[str, Any], dict[str, Any]]:
    answer = turn(client, QUESTION, [bulk_call(verb="dismiss", item_types=["lead", "campaign"])])
    assert answer["refs"], answer
    ref: dict[str, Any] = answer["refs"][0]
    shown: dict[str, Any] = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
    return ref, shown


def _settled(client: TestClient, ref: dict[str, Any]) -> dict[str, Any]:
    shown: dict[str, Any] = {}
    for _ in range(200):
        shown = client.get(f"/api/v1/chat/actions/{ref['id']}").json()
        if shown["state"] not in ("claimed", "running"):
            break
        client.portal.call(asyncio.sleep, 0.02)  # type: ignore[union-attr]
    return shown


def test_the_card_offers_a_reason_for_the_leads_and_one_for_the_campaigns(
    client: TestClient,
) -> None:
    _seed(client)
    _ref, shown = _card(client)
    assert shown["needsReason"] is True
    assert [r["value"] for r in shown["reasons"]] == [v for v, _label in CLOSE_REASONS]
    assert [r["value"] for r in shown["leadReasons"]] == list(DISMISS_REASONS)


def test_a_press_with_both_reasons_dismisses_the_lead_and_closes_the_campaign(
    client: TestClient,
) -> None:
    lead = _seed(client)
    ref, shown = _card(client)
    res = confirm(client, ref, shown["count"], reason="handled_outside", lead_reason="duplicate")
    assert res.status_code in (200, 202), res.text
    shown = _settled(client, ref)
    assert shown["state"] == "done", shown.get("result")
    found = client.get(f"/api/v1/hunts/leads/{lead}").json()
    assert (found["status"], found["dismissed_reason"]) == ("dismissed", "duplicate")
    (campaign,) = client.get("/api/v1/campaigns").json()["rows"]
    assert campaign["decision"] == "closed"


def test_control_a_card_of_one_type_offers_no_reason_for_the_leads(client: TestClient) -> None:
    _seed(client)
    answer = turn(
        client,
        "Dismiss all the leads in Needs you",
        [bulk_call(verb="dismiss", item_types=["lead"])],
    )
    shown = client.get(f"/api/v1/chat/actions/{answer['refs'][0]['id']}").json()
    assert shown["leadReasons"] == []
    assert [r["value"] for r in shown["reasons"]] == list(DISMISS_REASONS)
