"""The stored includes and the reasons on a campaign page (lane campaign-rows).

Dogfood of 1.6.3. CI-08: the row of an included investigation read as a connection of the
campaign when the engine also proved a link. CI-21: the Changes fold held no reason of an
include and of an exclude. The data is synthetic.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi.testclient import TestClient
from soc_ai.store.models import CampaignRunOverride
from sqlalchemy import update

from tests.test_campaign_authorize_api import _changes, _do, client, seed_campaign
from tests.test_campaign_facts import seed_run

__all__ = ["client"]


def _two_loose(client: TestClient) -> tuple[str, list[str]]:
    """A campaign, and two investigations between its machines that need more info."""
    campaign_id, _web_1, _web_2 = seed_campaign(client)

    async def work(db: Any) -> list[str]:
        return [
            await seed_run(
                db,
                f"alert-004{n}",
                verdict="needs_more_info",
                event_hours_ago=2,
                created_minutes_ago=15 - n,
                community_id=f"1:loose-{n}=",
            )
            for n in (1, 2)
        ]

    return f"/api/v1/campaigns/{campaign_id}", _do(client, work)


def _member(page: dict[str, Any], run_id: str) -> dict[str, Any]:
    return next(m for m in page["members"] if m["runId"] == run_id)


def test_an_include_shows_as_included_when_another_link_holds(client: TestClient) -> None:
    url, (first, second) = _two_loose(client)
    res = client.post(f"{url}/include", json={"runId": first, "reason": "One scanner."})
    assert res.status_code == 200, res.text
    assert _member(res.json(), first)["link"] == "included"

    # A true positive on the connection of the investigation comes later.
    async def later(db: Any) -> str:
        return await seed_run(
            db, "alert-0050", event_hours_ago=2, created_minutes_ago=5, community_id="1:loose-1="
        )

    proof = _do(client, later)
    page = client.get(url).json()
    member = _member(page, first)
    # The engine reads the proven link first, and that link stays.
    assert (member["link"], member["verdictDiffers"]) == ("session", True)
    assert member["evidence"]["memberRunId"] == proof
    assert member["included"] is True
    # NEGATIVE CONTROL: no other investigation has a stored include.
    assert [m["runId"] for m in page["members"] if m["included"]] == [first]
    others = [m for m in page["members"] if m["runId"] != first]
    assert others
    assert {(m["includedBy"], m["includedAt"]) for m in others} == {(None, None)}
    assert second not in {m["runId"] for m in page["members"]}
    # The Undo clears the include. The proven link keeps the investigation.
    undone = client.post(f"{url}/overrides/{first}/undo")
    assert undone.status_code == 200, undone.text
    member = _member(undone.json(), first)
    assert (member["link"], member["included"]) == ("session", False)


def test_the_undo_of_an_include_follows_the_investigation_to_its_campaign(
    client: TestClient,
) -> None:
    """A merge moves the investigation, and the include keeps the id of the earlier campaign."""
    url, (first, second) = _two_loose(client)
    assert client.post(f"{url}/include", json={"runId": first, "reason": "One."}).is_success

    async def earlier(db: Any) -> None:
        await db.execute(update(CampaignRunOverride).values(campaign_id=9999))
        await db.commit()

    _do(client, earlier)
    member = _member(client.get(url).json(), first)
    assert member["included"] is True
    # The person and the time come from the include, and not from the changes
    # of one campaign.
    assert member["includedBy"] == "anonymous"
    assert datetime.fromisoformat(member["includedAt"]).tzinfo is not None
    # NEGATIVE CONTROL: no include of this investigation exists.
    stranger = client.post(f"{url}/overrides/{second}/undo")
    assert (stranger.status_code, stranger.json()["detail"]["reason"]) == (404, "no_override")
    undone = client.post(f"{url}/overrides/{first}/undo")
    assert undone.status_code == 200, undone.text
    assert first not in {m["runId"] for m in undone.json()["members"]}


def test_the_undo_of_an_exclude_stays_with_its_campaign(client: TestClient) -> None:
    # NEGATIVE CONTROL: an excluded investigation is in no campaign, so only
    # the campaign of the exclude can undo it.
    campaign_id, web_1, _web_2 = seed_campaign(client)
    url = f"/api/v1/campaigns/{campaign_id}"
    assert client.post(f"{url}/exclude", json={"runId": web_1[2], "reason": "Other."}).is_success

    async def earlier(db: Any) -> None:
        await db.execute(update(CampaignRunOverride).values(campaign_id=9999))
        await db.commit()

    _do(client, earlier)
    refused = client.post(f"{url}/overrides/{web_1[2]}/undo")
    assert (refused.status_code, refused.json()["detail"]["reason"]) == (404, "no_override")


def test_the_changes_hold_the_reason_of_an_include_and_of_an_exclude(client: TestClient) -> None:
    url, (first, _second) = _two_loose(client)
    campaign_id = int(url.rsplit("/", 1)[1])
    seed = client.get(url).json()["members"][0]["runId"]
    client.post(f"{url}/include", json={"runId": first, "reason": "  The same\n scanner. "})
    assert _changes(client, campaign_id)[-1] == (
        "included",
        {"runId": first, "by": "anonymous", "reason": "The same scanner."},
    )
    client.post(f"{url}/exclude", json={"runId": seed, "reason": "A backup job."})
    held = [d for t, d in _changes(client, campaign_id) if t == "excluded"]
    assert held == [{"runId": seed, "by": "anonymous", "reason": "A backup job."}]
