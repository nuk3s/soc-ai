"""A filter press of Needs you takes the items that the Needs you list holds.

"Select all N that match the filter" on Needs you sends the scope
``needs_you`` and the page window. The investigation handler took every
investigation of the window and the campaign handler took every active
campaign, decided or not (integrated review 2026-12-15). One Acknowledge then
wrote to Security Onion for a closed campaign that the list does not hold,
and one Archive took false positives and finished investigations.

Each test compares ``counts_by_type`` of ``GET /needs-you/items`` with
``by_type`` of the preview. The store holds the records that the list leaves
out: a closed campaign, the true positives that a campaign holds, finished
investigations and the false positives of a rule. A campaign is in a window
by its last activity, the later of its last event and its last alert, on the
list and in the press. The grid and the Security Onion write are fakes, and
the data is synthetic.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Campaign, Investigation
from sqlalchemy import select, update

from tests.test_campaign_facts import ACTOR_2, TARGET_2, seed_hosts, seed_run
from tests.test_needs_you_window import seed_waiting
from tests.test_rule_bulk_handler import ORIGIN, archived, client, execute, plan_of, run, wait
from tests.test_rule_bulk_handler import seed as seed_fp

__all__ = ["client"]

TYPES = ("investigation", "rule", "lead", "campaign")


def seed_settled(client: TestClient, alert_id: str, *, days_ago: float = 2) -> str:
    """One finished benign investigation: no item of Needs you."""

    async def work(maker: Any) -> str:
        async with maker() as db:
            inv = await inv_svc.create(
                db, alert_es_id=alert_id, started_by="seed", rule_name=f"ET DONE {alert_id}"
            )
            await db.execute(
                update(Investigation)
                .where(Investigation.id == inv.id)
                .values(
                    status="complete",
                    verdict="benign",
                    event_at=utcnow() - timedelta(days=days_ago),
                    finished_at=utcnow(),
                )
            )
            await db.commit()
            return str(inv.id)

    found: str = run(client, work)
    return found


def seed_campaigns(client: TestClient, *, hours_ago: float = 3) -> list[int]:
    """Two campaigns of three true positives each, the oldest first."""

    async def work(maker: Any) -> None:
        async with maker() as db:
            await seed_hosts(db)
            for n in (1, 2, 3):
                await seed_run(db, f"alert-a{n}", event_hours_ago=hours_ago + n)
            for n in (1, 2, 3):
                await seed_run(
                    db,
                    f"alert-b{n}",
                    src=ACTOR_2,
                    dst=TARGET_2,
                    rule="ET OTHER second rule",
                    event_hours_ago=hours_ago + n,
                )

    run(client, work)
    rows = client.get("/api/v1/campaigns").json()["rows"]
    return sorted(int(r["id"]) for r in rows)


def needs_you(client: TestClient, **params: Any) -> dict[str, Any]:
    res = client.get("/api/v1/needs-you/items", params=params)
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def preview(client: TestClient, flt: dict[str, Any]) -> dict[str, Any]:
    res = client.post(
        "/api/v1/bulk/preview", json={"scope": "needs_you", "filter": flt}, headers=ORIGIN
    )
    assert res.status_code == 200, res.text
    found: dict[str, Any] = res.json()
    return found


def listed(answer: dict[str, Any]) -> dict[str, int]:
    """The counts of the types that a filter press can take."""
    counts = answer["counts_by_type"]
    return {t: int(counts.get(t, 0)) for t in TYPES if counts.get(t, 0)}


def taken(answer: dict[str, Any]) -> dict[str, int]:
    return {t: int(n) for t, n in answer["by_type"].items() if n}


def iso(at: datetime) -> str:
    return at.replace(tzinfo=UTC).isoformat()


def test_a_filter_press_takes_the_items_of_the_list(client: TestClient) -> None:
    campaigns = seed_campaigns(client)
    assert len(campaigns) == 2
    # The analyst closed the first campaign earlier: it waits on nobody.
    closed = client.post(
        f"/api/v1/campaigns/{campaigns[0]}/close", json={"reason": "test_over"}, headers=ORIGIN
    )
    assert closed.status_code == 200, closed.text
    waiting = {seed_waiting(client, f"w-{n}", days_ago=3) for n in range(2)}
    settled = {seed_settled(client, f"b-{n}") for n in range(3)}
    false_positives = {seed_fp(client, f"fp-{n}", "ET BULK rule-a", days_ago=2) for n in range(2)}

    items = needs_you(client)
    # POSITIVE CONTROL: the list holds the waiting campaign, the two waiting
    # investigations and the rule, and no other record.
    assert listed(items) == {"investigation": 2, "rule": 1, "campaign": 1}
    assert {i["id"] for i in items["items"] if i["type"] == "campaign"} == {str(campaigns[1])}

    answer = preview(client, {})
    assert taken(answer) == listed(items)
    assert answer["count"] == sum(listed(items).values())
    # The closed campaign is no target, so the Acknowledge of the campaigns
    # writes nothing to Security Onion. The rule acknowledges its own 2.
    assert plan_of(answer, "acknowledge")["alerts"] == 2
    assert plan_of(preview(client, {"types": ["campaign"]}), "acknowledge")["applies"] == 0
    for item_type, count in listed(items).items():
        assert taken(preview(client, {"types": [item_type]})) == {item_type: count}

    # The Archive of "all that match" archives the two waiting
    # investigations, and no false positive and no finished investigation.
    press = execute(client, preview(client, {"types": ["investigation"]}), "archive")
    assert press.status_code in (200, 202), press.text
    if press.json()["state"] == "running":
        wait(client, press.json()["press_id"])
    gone = archived(client)
    assert waiting <= gone
    assert not gone & (settled | false_positives)


def test_a_window_press_takes_the_items_of_the_window(client: TestClient) -> None:
    seed_campaigns(client, hours_ago=40 * 24)
    seed_waiting(client, "w-old", days_ago=40)
    seed_waiting(client, "w-new", days_ago=3)
    seed_settled(client, "b-old", days_ago=40)
    seed_fp(client, "fp-old", "ET BULK rule-a", days_ago=40)
    cut = utcnow() - timedelta(days=30)

    items = needs_you(client, until=iso(cut))
    # POSITIVE CONTROL: the window holds the old waiting investigation, the
    # rule and the two old campaigns.
    assert listed(items) == {"investigation": 1, "rule": 1, "campaign": 2}
    assert taken(preview(client, {"older_than_days": 30})) == listed(items)


def test_a_campaign_is_in_a_window_by_its_last_activity(client: TestClient) -> None:
    (campaign_id, *_rest) = seed_campaigns(client, hours_ago=10 * 24)

    async def later_alert(maker: Any) -> None:
        async with maker() as db:
            for row in (await db.scalars(select(Campaign))).all():
                row.last_alert_at = utcnow() - timedelta(days=1)
            await db.commit()

    run(client, later_alert)
    week = needs_you(client, since=iso(utcnow() - timedelta(days=7)))
    # POSITIVE CONTROL: the list states both campaigns in the last 7 days.
    assert listed(week).get("campaign") == 2
    assert taken(preview(client, {"newer_than_minutes": 7 * 1440})).get("campaign") == 2
    # NEGATIVE CONTROL: no campaign is older than 5 days by its last activity,
    # so the press takes none.
    old = needs_you(client, until=iso(utcnow() - timedelta(days=5)))
    assert listed(old).get("campaign") is None
    assert taken(preview(client, {"types": ["campaign"], "older_than_days": 5})) == {}
    assert campaign_id > 0


def test_a_filter_press_archives_the_campaigns_of_the_list(client: TestClient) -> None:
    """The stored row of a Needs you campaign gives its seen state.

    The list row holds the status of the API. A target with that state read
    ``changed`` at the press, and each campaign of the press skipped
    (integrated review 2026-12-15).
    """
    campaigns = seed_campaigns(client)
    assert len(campaigns) == 2
    answer = preview(client, {"types": ["campaign"]})
    assert taken(answer) == {"campaign": 2}
    assert plan_of(answer, "archive")["applies"] == 2
    press = execute(client, answer, "archive", reason="old_no_action")
    assert press.status_code in (200, 202), press.text
    found = press.json()
    if found["state"] == "running":
        found = wait(client, found["press_id"])
    assert found["done"] == 2, found
    assert found["skipped"] == []

    async def archived_campaigns(maker: Any) -> set[int]:
        async with maker() as db:
            rows = await db.scalars(select(Campaign.id).where(Campaign.archived_at.is_not(None)))
            return set(rows.all())

    gone: set[int] = run(client, archived_campaigns)
    assert gone == set(campaigns)
