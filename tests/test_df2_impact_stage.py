"""The campaign link of an investigation states the stage of that investigation (dogfood 2).

CI2-11 and P-10: the link held the stage of the campaign only. A scan that got
answers, in a campaign at the stage Access, read "Attack succeeded" on its own
page and "The scan got answers" on the campaign page. ``investigationStage`` is
the stage that the campaign page states for the investigation.

The data is synthetic: placeholder addresses, names and rule names. No test
calls a real grid.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from soc_ai.campaigns import service as campaign_svc
from soc_ai.store.models import Campaign
from sqlalchemy import select

from tests.test_campaign_facts import RULE_B, seed_hosts, seed_run
from tests.test_campaign_links import _FLOW, _do, client  # noqa: F401


def _seed(client: TestClient) -> dict[str, Any]:  # noqa: F811
    """One campaign at Access: a scan with answers, an attack that worked, and a verdict that
    differs."""

    async def work(db: Any) -> dict[str, Any]:
        await seed_hosts(db)
        won = {"impact": "succeeded"}
        ids = {
            "scan": await seed_run(
                db, "alert-scan", rule=RULE_B, classtype="attempted-recon", report=won
            ),
            "attack": await seed_run(
                db, "alert-attack", event_hours_ago=1.0, community_id=_FLOW, report=won
            ),
            "differs": await seed_run(
                db,
                "alert-differs",
                event_hours_ago=1.0,
                community_id=_FLOW,
                verdict="false_positive",
            ),
        }
        await campaign_svc.rebuild(db)
        row = (await db.scalars(select(Campaign))).one()
        links = await campaign_svc.links_of(db, ids.values())
        by_id = await campaign_svc.links_by_id(db, [row.id])
        return {**ids, "campaign": int(row.id), "links": links, "by_id": by_id[int(row.id)]}

    out: dict[str, Any] = _do(client, work)
    return out


def test_a_scan_in_a_campaign_at_access_keeps_the_stage_reconnaissance(
    client: TestClient,  # noqa: F811
) -> None:
    seed = _seed(client)
    scan, attack = seed["links"][seed["scan"]], seed["links"][seed["attack"]]
    assert (scan.stage, scan.investigation_stage) == ("access", "reconnaissance")
    # A negative control: the attack that worked proves the stage Access.
    assert (attack.stage, attack.investigation_stage) == ("access", "access")


def test_a_link_with_no_stage_of_an_investigation_states_none(
    client: TestClient,  # noqa: F811
) -> None:
    seed = _seed(client)
    # A verdict that differs proves no stage. The campaign of a lead or a
    # hunt names no investigation.
    assert seed["links"][seed["differs"]].investigation_stage is None
    assert (seed["by_id"].stage, seed["by_id"].investigation_stage) == ("access", None)


def test_the_list_and_the_page_send_the_stage_of_the_campaign_page(
    client: TestClient,  # noqa: F811
) -> None:
    seed = _seed(client)
    rows = {r["id"]: r for r in client.get("/api/v1/investigations").json()["rows"]}
    detail = client.get(f"/api/v1/campaigns/{seed['campaign']}").json()
    of_campaign_page = {m["runId"]: m["stage"] for m in detail["members"]}
    for name, stage in (("scan", "reconnaissance"), ("attack", "access"), ("differs", None)):
        run_id = seed[name]
        page = client.get(f"/api/v1/investigations/{run_id}").json()["campaign"]
        assert of_campaign_page[run_id] == stage
        for link in (rows[run_id]["campaign"], page):
            assert (link["stage"], link["investigationStage"]) == ("access", stage)
