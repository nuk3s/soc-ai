"""A filter press of Needs you takes the items of the Needs you list (integrated review 2026-12-15).

"Select all that match the filter" of Needs you, and a chat proposal with no
item type, send the scope ``needs_you`` with the window of the page and no
reason. Each handler of the scope must then resolve the items that
``GET /needs-you/items`` lists: the investigations that wait, the rules with
open false positives, the leads that wait and the campaigns with no
decision. The investigation handler and the campaign handler resolved the
whole list of their own pages, so the press took settled investigations,
the false positives of a rule past its weak guard, and a closed campaign.

The negative controls sit on those paths: settled investigations, weak false
positives with the option off, a closed campaign, and a cap that settled
investigations could fill. The data is synthetic.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient
from soc_ai.webui import bulk_writes

from tests.test_campaign_bulk_handler import _close, _seed
from tests.test_campaign_bulk_handler import client as campaign_client  # noqa: F401
from tests.test_campaign_facts import OUTSIDE, seed_run
from tests.test_rule_bulk_handler import (  # noqa: F401
    WRITE_PATH,
    client,
    plan_of,
    preview,
    run,
    seed,
    wait,
    writer,
)

ORIGIN = {"Origin": "http://testserver"}
RULE = "ET PROBE weak rule"


def _seed_runs(client: TestClient, *, waiting: int, settled: int) -> None:  # noqa: F811
    """``waiting`` investigations that need more info and ``settled`` benign ones."""

    async def work(maker: Any) -> None:
        async with maker() as db:
            for n in range(waiting):
                await seed_run(
                    db,
                    f"alert-nmi-{n}",
                    src=OUTSIDE,
                    dst=OUTSIDE,
                    verdict="needs_more_info",
                    event_hours_ago=2 + n,
                    rule=f"ET NMI {n}",
                )
            for n in range(settled):
                await seed_run(
                    db,
                    f"alert-ben-{n}",
                    src=OUTSIDE,
                    dst=OUTSIDE,
                    verdict="benign",
                    event_hours_ago=2 + n,
                    rule=f"ET BENIGN {n}",
                )

    run(client, work)


def _page_counts(client: TestClient, **query: Any) -> dict[str, int]:  # noqa: F811
    page = client.get("/api/v1/needs-you/items", params=query).json()
    counts: dict[str, int] = dict(page["counts_by_type"])
    # The filter press of the page takes no alert group (NeedsYou.tsx matchFilter).
    return {t: n for t, n in counts.items() if n and t != "alert_group"}


def test_filter_press_takes_the_items_of_the_page(client: TestClient) -> None:  # noqa: F811
    seed(client, "conf-1", RULE, reason="high_stakes")
    seed(client, "weak-1", RULE, reason="below_threshold", confidence=0.4)
    seed(client, "weak-2", RULE, reason="uncited")
    _seed_runs(client, waiting=2, settled=4)
    counts = _page_counts(client)
    assert counts == {"investigation": 2, "rule": 1}

    found = preview(client, filter={})
    assert found["by_type"] == counts
    assert found["count"] == 3
    # The archive of the press takes the two waiting investigations and the
    # one rule. A settled investigation is no target.
    assert plan_of(found, "archive")["applies"] == 3

    # The type chip of the page states the same count as the press.
    only = preview(client, filter={"types": ["investigation"]})
    assert only["by_type"] == {"investigation": 2}


def test_acknowledge_keeps_the_weak_guard(client: TestClient) -> None:  # noqa: F811
    seed(client, "conf-1", RULE, reason="high_stakes")
    seed(client, "weak-1", RULE, reason="below_threshold", confidence=0.4)
    seed(client, "weak-2", RULE, reason="uncited")
    found = preview(client, filter={})
    assert found["by_type"] == {"rule": 1}
    ack = plan_of(found, "acknowledge")
    assert (ack["applies"], ack["alerts"]) == (1, 1)
    mock = writer(client)
    with patch(WRITE_PATH, mock), patch("soc_ai.api.webui.routes_actions.execute_write_tool", mock):
        res = client.post(
            "/api/v1/bulk/execute",
            json={"token": found["token"], "verb": "acknowledge", "expected": 1, "options": {}},
            headers=ORIGIN,
        )
        assert res.status_code == 202, res.text
        press = wait(client, res.json()["press_id"])
    assert press["state"] == "done"
    # The option include_weak is off, so only the confident false positive
    # gets the acknowledge.
    assert sorted(mock.calls) == ["conf-1"]  # type: ignore[attr-defined]


def test_settled_investigations_do_not_fill_the_cap(client: TestClient) -> None:  # noqa: F811
    seed(client, "conf-1", RULE, reason="high_stakes")
    _seed_runs(client, waiting=1, settled=6)
    with patch.object(bulk_writes, "STORE_CAP", 4):
        found = preview(client, filter={})
    assert found["by_type"] == {"investigation": 1, "rule": 1}
    assert found["total"] == 2


def test_filter_press_takes_the_waiting_campaigns(campaign_client: TestClient) -> None:  # noqa: F811
    ids = _seed(campaign_client, two=True)
    assert len(ids) == 2
    _close(campaign_client, [ids[0]])
    counts = _page_counts(campaign_client)
    assert counts.get("campaign") == 1

    res = campaign_client.post(
        "/api/v1/bulk/preview",
        json={"scope": "needs_you", "filter": {"types": ["campaign"]}},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found = res.json()
    assert found["by_type"] == {"campaign": 1}
    assert [s["id"] for s in found["sample"]] == [str(ids[1])]

    res = campaign_client.post(
        "/api/v1/bulk/preview", json={"scope": "needs_you", "filter": {}}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    assert res.json()["by_type"] == counts


def test_campaigns_page_keeps_each_active_campaign(campaign_client: TestClient) -> None:  # noqa: F811
    """The scope of the Campaigns page still takes each active campaign of the window."""
    ids = _seed(campaign_client, two=True)
    _close(campaign_client, [ids[0]])
    res = campaign_client.post(
        "/api/v1/bulk/preview",
        json={"scope": "campaigns", "filter": {"types": ["campaign"]}},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    assert res.json()["by_type"] == {"campaign": 2}


def test_archived_view_with_the_needs_you_chip(client: TestClient) -> None:  # noqa: F811
    """The Archived view of the Investigations list with the Needs you chip offers Restore."""

    async def work(maker: Any) -> list[str]:
        async with maker() as db:
            return [
                await seed_run(
                    db,
                    f"alert-arc-{n}",
                    src=OUTSIDE,
                    dst=OUTSIDE,
                    verdict="needs_more_info",
                    event_hours_ago=2 + n,
                    rule=f"ET ARC {n}",
                )
                for n in range(3)
            ]

    ids: list[str] = run(client, work)
    res = client.post(
        "/api/v1/bulk/preview",
        json={"scope": "investigations", "ids": [{"type": "investigation", "id": i} for i in ids]},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    found = res.json()
    res = client.post(
        "/api/v1/bulk/execute",
        json={"token": found["token"], "verb": "archive", "expected": 3},
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    listed = client.get(
        "/api/v1/investigations", params={"needs_you": "true", "archived": "only"}
    ).json()
    assert listed["total"] == 3
    # The body of investigationMatchFilter for the Archived view with the chip.
    res = client.post(
        "/api/v1/bulk/preview",
        json={
            "scope": "investigations",
            "filter": {"types": ["investigation"], "reasons": ["needs_you"], "archived": True},
        },
        headers=ORIGIN,
    )
    assert res.status_code == 200, res.text
    again = res.json()
    assert again["count"] == 3
    assert plan_of(again, "restore")["applies"] == 3
