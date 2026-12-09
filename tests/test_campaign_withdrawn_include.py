"""The route refuses the Include of an excluded investigation on a withdrawn campaign (Y1).

An exclusion of each investigation of a campaign withdraws the campaign. The
first fix round of the lab round brought the campaign back by a seed write:
the undo made the investigation the seed of the withdrawn campaign. A press
on one campaign could then bring back another withdrawn campaign that held
the same seed, with its authorization and the marks of its record.

The undo of an exclusion on a withdrawn campaign now answers 409
``campaign_withdrawn``. No override changes, no seed changes, and no audit
record is written. The page keeps the exclusions as a record. The undo of an
exclusion on an active campaign works as on main.

The real engine decides here: no test patches the rebuild. The data is
synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from soc_ai.store.models import Campaign, CampaignRunOverride, Investigation
from sqlalchemy import select

from tests.test_campaign_authorize_api import _authorize, _do, _records, client
from tests.test_campaign_facts import seed_hosts, seed_run

__all__ = ["client"]

_HINT = (
    "The campaign is withdrawn. soc-ai handles the investigation as an investigation of its own."
)


def _seed(client: TestClient, alerts: int) -> tuple[int, list[str]]:
    """True positives of actor-a on web-1, the oldest event first: one campaign."""

    async def work(db: Any) -> list[str]:
        await seed_hosts(db)
        return [
            await seed_run(db, f"alert-000{n}", event_hours_ago=6 - n, created_minutes_ago=50 - n)
            for n in range(1, alerts + 1)
        ]

    run_ids: list[str] = _do(client, work)
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    return int(row["id"]), run_ids


def _rows(client: TestClient) -> list[tuple[int, str, str | None, str | None]]:
    """Each campaign of the store: the id, the status, the seed and the decision."""

    async def work(db: Any) -> list[tuple[int, str, str | None, str | None]]:
        rows = (await db.scalars(select(Campaign).order_by(Campaign.id))).all()
        return [(r.id, r.status, r.seed_run_id, r.decision) for r in rows]

    out: list[tuple[int, str, str | None, str | None]] = _do(client, work)
    return out


def _state(client: TestClient) -> dict[str, Any]:
    """Every row that an Include can change, and the audit records."""

    async def work(db: Any) -> dict[str, Any]:
        overrides = (
            await db.scalars(select(CampaignRunOverride).order_by(CampaignRunOverride.run_id))
        ).all()
        runs = (await db.scalars(select(Investigation).order_by(Investigation.id))).all()
        return {
            "overrides": [(o.run_id, o.type, o.campaign_id, o.by, o.reason) for o in overrides],
            "marks": [(inv.id, inv.authorization_id) for inv in runs],
        }

    out: dict[str, Any] = _do(client, work)
    out["campaigns"] = _rows(client)
    out["records"] = [(r.id, r.campaign_id, r.revoked_at) for r in _records(client)]
    out["audit"] = [kind for kind, _payload, _mutating in client.app.state.audit.records]
    return out


def _exclude(client: TestClient, campaign_id: int, run_id: str) -> dict[str, Any]:
    res = client.post(
        f"/api/v1/campaigns/{campaign_id}/exclude",
        json={"runId": run_id, "reason": "A test of the owner."},
    )
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _include(client: TestClient, campaign_id: int, run_id: str) -> Any:
    return client.post(f"/api/v1/campaigns/{campaign_id}/overrides/{run_id}/undo")


def _assert_refused(client: TestClient, campaign_id: int, run_id: str) -> None:
    res = _include(client, campaign_id, run_id)
    assert res.status_code == 409, res.text
    assert res.json()["detail"] == {"reason": "campaign_withdrawn", "hint": _HINT}


def _withdraw_two(client: TestClient) -> tuple[int, list[str], int]:
    """A campaign of two investigations with an authorization, withdrawn by two exclusions.

    The seed is excluded first, so the second exclusion leaves the other
    investigation as the seed. Returns the campaign id, the two ids with the
    seed first, and the id of the record.
    """
    campaign_id, run_ids = _seed(client, 2)
    assert _authorize(client, campaign_id).status_code == 200
    (record,) = _records(client)
    seed, other = run_ids
    assert _exclude(client, campaign_id, seed)["status"] == "open"
    body = _exclude(client, campaign_id, other)
    assert (body["status"], body["members"]) == ("withdrawn", [])
    assert _rows(client) == [(campaign_id, "withdrawn", other, "authorized")]
    return campaign_id, run_ids, int(record.id)


def test_the_include_on_a_withdrawn_campaign_of_one_investigation_is_refused(
    client: TestClient,
) -> None:
    campaign_id, (run_id,) = _seed(client, 1)
    assert _authorize(client, campaign_id).status_code == 200
    assert _exclude(client, campaign_id, run_id)["status"] == "withdrawn"
    before = _state(client)

    _assert_refused(client, campaign_id, run_id)
    assert _state(client) == before
    page = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    assert (page["status"], [e["runId"] for e in page["excluded"]]) == ("withdrawn", [run_id])
    assert client.get("/api/v1/campaigns").json()["rows"] == []
    assert _rows(client) == before["campaigns"]


def test_the_include_on_a_withdrawn_campaign_of_two_investigations_is_refused(
    client: TestClient,
) -> None:
    """The first round wrote the seed here. The refused press writes nothing."""
    campaign_id, run_ids, record_id = _withdraw_two(client)
    seed, other = run_ids
    before = _state(client)

    for run_id in (seed, other):
        _assert_refused(client, campaign_id, run_id)
        assert _state(client) == before, run_id
    page = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    assert (page["status"], [e["runId"] for e in page["excluded"]]) == (
        "withdrawn",
        [other, seed],
    )
    # No second campaign, and the seed stays.
    assert client.get("/api/v1/campaigns").json()["rows"] == []
    assert _rows(client) == [(campaign_id, "withdrawn", other, "authorized")]
    (record,) = _records(client)
    assert (record.id, record.campaign_id, record.revoked_at) == (record_id, campaign_id, None)


def test_a_refused_include_brings_back_no_other_campaign(client: TestClient) -> None:
    """The scenario of the second reviewer: two withdrawn campaigns and one investigation.

    Campaign 1 holds an authorization. A later true positive forms campaign
    2. The first round wrote the seed of campaign 1 on an Include that did
    not bring it back. An Include on campaign 2 then brought campaign 1 back,
    and its record marked the investigation.
    """
    first, run_ids, record_id = _withdraw_two(client)
    seed, other = run_ids

    async def later(db: Any) -> str:
        return await seed_run(db, "alert-0003", event_hours_ago=1, created_minutes_ago=5)

    third: str = _do(client, later)
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    second = int(row["id"])
    _assert_refused(client, first, seed)
    assert _rows(client) == [
        (first, "withdrawn", other, "authorized"),
        (second, "active", third, None),
    ]
    page = client.get(f"/api/v1/campaigns/{second}").json()
    assert {m["runId"] for m in page["members"]} == {third}

    body = _exclude(client, second, third)
    assert (body["status"], [e["runId"] for e in body["excluded"]]) == ("withdrawn", [third])
    _assert_refused(client, second, third)
    assert _rows(client) == [
        (first, "withdrawn", other, "authorized"),
        (second, "withdrawn", third, None),
    ]
    (record,) = _records(client)
    assert (record.id, record.campaign_id) == (record_id, first)
    assert dict(_state(client)["marks"]) == {seed: None, other: None, third: None}


def test_the_page_of_a_withdrawn_campaign_keeps_the_record_of_each_exclusion(
    client: TestClient,
) -> None:
    campaign_id, run_ids, _record_id = _withdraw_two(client)
    page = client.get(f"/api/v1/campaigns/{campaign_id}").json()
    assert page["decision"]["type"] == "authorized"
    rows = {e["runId"]: e for e in page["excluded"]}
    assert set(rows) == set(run_ids)
    for e in rows.values():
        assert (e["by"], e["reason"]) == ("anonymous", "A test of the owner.")
        assert e["at"] and e["label"]
    assert [c["type"] for c in page["changes"]].count("excluded") == 2


def test_the_exclude_scope_states_the_decision_of_the_campaign(client: TestClient) -> None:
    """The confirm of an exclude that withdraws a decided campaign states the decision."""
    campaign_id, (run_id,) = _seed(client, 1)
    url = f"/api/v1/campaigns/{campaign_id}/exclude-scope"
    assert client.get(url, params={"runId": run_id}).json() == {
        "withdraws": True,
        "only": True,
        "decided": False,
    }
    assert _authorize(client, campaign_id).status_code == 200
    assert client.get(url, params={"runId": run_id}).json() == {
        "withdraws": True,
        "only": True,
        "decided": True,
    }


def test_the_include_on_an_active_campaign_works_as_on_main(client: TestClient) -> None:
    # NEGATIVE CONTROL: the refusal holds for a withdrawn campaign only. On
    # an active campaign the undo deletes the exclusion, writes the audit
    # record and the investigation joins the campaign again. The seed stays.
    campaign_id, run_ids = _seed(client, 3)
    seed, _second, third = run_ids
    assert _authorize(client, campaign_id).status_code == 200
    (record,) = _records(client)
    assert _exclude(client, campaign_id, third)["status"] == "open"

    res = _include(client, campaign_id, third)
    assert res.status_code == 200, res.text
    body = res.json()
    assert (body["id"], body["status"], body["state"], body["excluded"]) == (
        campaign_id,
        "open",
        "authorized",
        [],
    )
    assert {m["runId"] for m in body["members"]} == set(run_ids)
    after = _state(client)
    assert after["overrides"] == []
    assert after["audit"].count("campaign_override_undone") == 1
    assert after["campaigns"] == [(campaign_id, "active", seed, "authorized")]
    assert after["records"] == [(record.id, campaign_id, None)]


def test_a_withdrawn_campaign_with_no_exclusion_of_the_investigation_answers_404(
    client: TestClient,
) -> None:
    # NEGATIVE CONTROL: the refusal reads a held exclusion. With none, the
    # route answers no_override as on main.
    campaign_id, (run_id,) = _seed(client, 1)
    assert _exclude(client, campaign_id, run_id)["status"] == "withdrawn"
    res = _include(client, campaign_id, "01JNOSUCHRUN000000000000AA")
    assert (res.status_code, res.json()["detail"]["reason"]) == (404, "no_override")
