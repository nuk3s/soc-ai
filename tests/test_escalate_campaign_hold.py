"""A group escalate opens no case for an alert that a campaign holds (panel of 1.6.2, M8).

The campaign opens the one case, and the action card of the investigation
refuses the escalate for that reason. The key e on Alerts read no campaign, so
it opened a case for each alert of the campaign.

The data is synthetic: placeholder ids, addresses and rule names.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.store import escalations as esc_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import (
    AlertEscalation,
    Campaign,
    CampaignMember,
    CampaignRunOverride,
)
from soc_ai.webui.alerts_query import AlertEvent
from soc_ai.webui.case_links import MAX_LOOKUP_IDS
from soc_ai.webui.chat_actions.escalate_result import escalate_result
from soc_ai.webui.no_answer import LostCase
from sqlalchemy import select

from tests.test_escalate_dedup import _RULE, _event, _Grid, client
from tests.test_escalate_reservation import _hold_the_first_read

__all__ = ["client"]

_TITLE = "devbox against mainsrv"
_WAITS = f"Part of the campaign {_TITLE}. Decide on the campaign."


def _do(client: TestClient, work: Any) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            return await work(db)

    return asyncio.run(go())


def _hold(
    client: TestClient,
    alert_ids: list[str],
    *,
    differs: bool = False,
    decision: str | None = None,
    status: str = "active",
    subject: bool = False,
) -> tuple[int, list[str]]:
    """A campaign that holds one investigation of each alert."""

    async def work(db: Any) -> tuple[int, list[str]]:
        runs = []
        for alert_id in alert_ids:
            inv = await inv_svc.create(db, alert_es_id=alert_id, started_by="t", rule_name=_RULE)
            inv.status, inv.verdict = "complete", "true_positive"
            if subject:
                inv.subject_json = {"type": inv_svc.HUNT_SUBJECT_TYPE}
            runs.append(str(inv.id))
        now = utcnow()
        campaign = Campaign(
            status=status,
            seed_run_id=runs[0],
            title=_TITLE,
            bottom_line="The source host sent exploit requests to the web server.",
            stage="access",
            first_event=now - timedelta(hours=2),
            last_event=now - timedelta(hours=1),
            member_count=len(runs),
            detail={},
            built_at=now,
            decision=decision,
            decided_at=now if decision else None,
            decided_by="analyst-2" if decision else None,
        )
        db.add(campaign)
        await db.flush()
        for run in runs:
            db.add(
                CampaignMember(
                    campaign_id=campaign.id,
                    run_id=run,
                    link="seed",
                    evidence={},
                    direction="forward",
                    verdict_differs=differs,
                )
            )
        await db.commit()
        return int(campaign.id), runs

    held: tuple[int, list[str]] = _do(client, work)
    return held


def test_the_press_leaves_the_alerts_of_a_campaign(client: TestClient) -> None:
    campaign_id, _ = _hold(client, ["ev-0", "ev-1"])
    grid = _Grid([_event(i) for i in range(4)])
    body = grid.press(client).json()
    assert grid.escalated == ["ev-2", "ev-3"]
    assert (body["escalated"], body["failed"], body["already_escalated"]) == (2, 0, 0)
    assert body["campaign_held"] == 2
    assert body["campaigns"] == [{"id": campaign_id, "title": _TITLE, "note": _WAITS}]


def test_a_group_that_the_campaign_holds_opens_no_case(client: TestClient) -> None:
    _hold(client, ["ev-0"], decision="case")
    grid = _Grid([_event(0)])
    body = grid.press(client).json()
    assert grid.escalated == []
    assert (body["escalated"], body["campaign_held"], body["remaining"]) == (0, 1, 0)
    # The campaign has its case, so the note asks for nothing.
    note = body["campaigns"][0]["note"]
    assert "analyst-2 opened a case for the campaign" in note
    assert "No action waits." in note

    # No claim on the ledger, so the campaign can still take the alert.
    assert _claims(client) == {}


@pytest.mark.parametrize("why", ["differs", "withdrawn", "subject", "excluded", "authorized"])
def test_control_an_alert_that_no_campaign_holds_takes_its_case(
    client: TestClient, why: str
) -> None:
    """No campaign decides on these investigations, so they keep their own escalate."""
    _, runs = _hold(
        client,
        ["ev-0"],
        differs=why == "differs",
        status="withdrawn" if why == "withdrawn" else "active",
        subject=why == "subject",
        # The authorization does not cover the investigation: it is beyond.
        decision="authorized" if why == "authorized" else None,
    )
    if why == "excluded":

        async def exclude(db: Any) -> None:
            db.add(_exclusion(runs[0]))
            await db.commit()

        _do(client, exclude)
    grid = _Grid([_event(0)])
    body = grid.press(client).json()
    assert grid.escalated == ["ev-0"]
    assert (body["escalated"], body["campaign_held"], body["campaigns"]) == (1, 0, [])


def _exclusion(run_id: str) -> CampaignRunOverride:
    return CampaignRunOverride(
        run_id=run_id, type="excluded", campaign_id=1, by="t", reason="r", created_at=utcnow()
    )


def test_an_alert_of_a_campaign_on_a_case_counts_as_on_a_case(client: TestClient) -> None:
    _hold(client, ["ev-0", "ev-1"])

    async def ledger(db: Any) -> None:
        db.add(AlertEscalation(alert_id="ev-0", case_id="case-7", escalated_by="t"))
        await db.commit()

    _do(client, ledger)
    grid = _Grid([_event(0), _event(1)])
    body = grid.press(client).json()
    assert grid.escalated == []
    assert (body["already_escalated"], body["campaign_held"]) == (1, 1)
    assert [c["id"] for c in body["existing_cases"]] == ["case-7"]


def _claim(client: TestClient, alert_id: str, *, age: timedelta = timedelta(), **row: Any) -> None:
    """A ledger claim with no case id, ``age`` old."""

    async def add(db: Any) -> None:
        db.add(
            AlertEscalation(alert_id=alert_id, escalated_by="t", created_at=utcnow() - age, **row)
        )
        await db.commit()

    _do(client, add)


def _claims(client: TestClient) -> dict[str, str | None]:
    async def read(db: Any) -> dict[str, str | None]:
        return {r.alert_id: r.case_id for r in (await db.scalars(select(AlertEscalation))).all()}

    out: dict[str, str | None] = _do(client, read)
    return out


def test_an_alert_of_a_campaign_on_a_case_of_security_onion_names_that_case(
    client: TestClient,
) -> None:
    """The ledger holds no row for the case. The answer said that the alert is on no case."""
    _hold(client, ["ev-0", "ev-1"])
    grid = _Grid([_event(0), _event(1)])
    grid.case_links["ev-0"] = ["case-from-elsewhere"]
    body = grid.press(client).json()
    assert grid.escalated == []
    assert (body["already_escalated"], body["campaign_held"]) == (1, 1)
    assert [c["id"] for c in body["existing_cases"]] == ["case-from-elsewhere"]
    # The press takes no claim for an alert of the campaign.
    assert _claims(client) == {}


def test_a_case_that_only_security_onion_holds_is_no_case_of_the_soc_ai_record(
    client: TestClient,
) -> None:
    """Two alerts on one case, and an empty ledger. The card said that the record names the case."""
    _hold(client, ["ev-0", "ev-1"])
    grid = _Grid([_event(0), _event(1)])
    grid.case_links |= {"ev-0": ["case-so"], "ev-1": ["case-so"]}
    body = grid.press(client).json()
    assert _claims(client) == {}
    assert escalate_result(body) == (
        "unchanged",
        "2 alerts are already on a case. soc-ai found case case-so. soc-ai opened no case.",
    )


def test_a_lost_escalate_of_an_alert_of_a_campaign_keeps_its_warning(client: TestClient) -> None:
    """An escalate with no answer can have opened a case, also when a campaign holds the alert."""
    _hold(client, ["ev-0"])
    _claim(client, "ev-0", no_answer_title=_RULE, press_ended_at=utcnow())
    grid = _Grid([_event(0)])
    body = grid.press(client).json()
    assert grid.escalated == []
    assert (body["unresolved"], body["held"], body["campaign_held"]) == (1, 1, 0)
    assert (body["held_titles"], body["campaigns"]) == ([_RULE], [])


@pytest.mark.parametrize("read", ["found", "none", "failed"])
def test_an_old_lost_escalate_of_an_alert_of_a_campaign_gets_a_look_for_its_case(
    client: TestClient, read: str
) -> None:
    _hold(client, ["ev-0"])
    old = timedelta(minutes=20)
    _claim(client, "ev-0", age=old, no_answer_title=_RULE, press_ended_at=utcnow() - old)
    look = {
        "found": AsyncMock(
            side_effect=lambda *a: dict.fromkeys(a[-1], LostCase("case-9", by_title=True))
        ),
        "none": AsyncMock(return_value={}),
        "failed": AsyncMock(side_effect=RuntimeError("grid")),
    }[read]
    grid = _Grid([_event(0)])
    with patch("soc_ai.api.webui.routes_alert_actions.lost_cases", look):
        body = grid.press(client).json()
    assert grid.escalated == []
    counts = (body["unresolved"], body["held"], body["campaign_held"], body["found_cases"])
    assert (
        counts
        == {
            "found": (1, 1, 0, ["case-9"]),
            "none": (0, 0, 1, []),
            "failed": (1, 0, 0, []),
        }[read]
    )
    # The claim stays as it was: the press writes nothing for the alert.
    assert _claims(client) == {"ev-0": None}


def test_a_case_link_that_soc_ai_cannot_read_leaves_the_claim_unresolved(
    client: TestClient,
) -> None:
    _hold(client, ["ev-0", "ev-1"])
    _claim(client, "ev-0", press_ended_at=utcnow())
    grid = _Grid([_event(0), _event(1)])
    with patch.object(grid, "links", AsyncMock(side_effect=RuntimeError("grid"))):
        body = grid.press(client).json()
    assert grid.escalated == []
    assert (body["unresolved"], body["campaign_held"]) == (1, 1)


@pytest.mark.parametrize("end", ["case", "freed", "none"])
def test_an_escalate_in_flight_on_an_alert_of_a_campaign_gets_a_wait(
    client: TestClient, end: str
) -> None:
    """Another press works on the alert. A freed claim leaves the alert to the campaign."""
    _hold(client, ["ev-0"])
    _claim(client, "ev-0")

    async def settle(_s: float) -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            if end == "case":
                await esc_svc.record_case(db, "ev-0", "case-3")
            elif end == "freed":
                await esc_svc.release(db, ["ev-0"])

    module = "soc_ai.api.webui.routes_alert_actions"
    grid = _Grid([_event(0)])
    with (
        patch(f"{module}._IN_FLIGHT_WAIT_S", 0.0 if end == "none" else 5.0),
        patch(f"{module}.asyncio.sleep", settle),
    ):
        body = grid.press(client).json()
    assert grid.escalated == []
    counts = (body["already_escalated"], body["unresolved"], body["campaign_held"])
    assert counts == {"case": (1, 0, 0), "freed": (0, 0, 1), "none": (0, 1, 0)}[end]
    # A new press opens no case for the alert, so the answer asks for none.
    assert body["retry_now"] == 0
    assert [c["id"] for c in body["existing_cases"]] == (["case-3"] if end == "case" else [])


def test_a_case_that_lands_beside_the_read_of_an_alert_of_a_campaign_is_named(
    client: TestClient,
) -> None:
    """The case id of another press lands right after this press read the ledger.
    The press takes no claim on the alert, so no lost claim shows the case later.
    The answer said that the alert has no case and waits for the campaign."""
    _hold(client, ["ev-0"])
    _claim(client, "ev-0")

    async def case_lands() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            await esc_svc.record_case(db, "ev-0", "case-3")

    grid = _Grid([_event(0)])
    with _hold_the_first_read("_read_known", case_lands):
        body = grid.press(client).json()
    assert grid.escalated == []
    assert (body["already_escalated"], body["campaign_held"]) == (1, 0)
    assert [c["id"] for c in body["existing_cases"]] == ["case-3"]


def test_the_look_for_a_case_covers_each_alert_of_a_large_campaign(client: TestClient) -> None:
    """One read of the case links takes 200 alerts."""
    count = MAX_LOOKUP_IDS + 1
    _hold(client, [f"ev-{i}" for i in range(count)])
    grid = _Grid([_event(i) for i in range(count)])
    grid.case_links[f"ev-{count - 1}"] = ["case-last"]
    real = grid.links

    async def bounded(es: Any, settings: Any, ids: list[str]) -> dict[str, str]:
        return await real(es, settings, ids[:MAX_LOOKUP_IDS])

    with patch.object(grid, "links", bounded):
        body = grid.press(client).json()
    assert (body["already_escalated"], body["campaign_held"]) == (1, count - 1)
    assert [c["id"] for c in body["existing_cases"]] == ["case-last"]


def test_the_alerts_of_a_campaign_take_no_place_of_the_cap(client: TestClient) -> None:
    """The newest 25 alerts are in a campaign. The press still reaches the others."""
    _hold(client, [f"ev-{i}" for i in range(25)])
    events: list[AlertEvent] = [_event(i) for i in range(27)]
    grid = _Grid(events)
    body = grid.press(client).json()
    assert grid.escalated == ["ev-25", "ev-26"]
    assert (body["capped"], body["remaining"], body["campaign_held"]) == (False, 0, 25)


def test_remaining_leaves_out_the_alerts_of_a_campaign(client: TestClient) -> None:
    _hold(client, ["ev-0", "ev-1"])
    grid = _Grid([_event(i) for i in range(30)])
    body = grid.press(client).json()
    # 30 alerts: 2 in the campaign, 25 in this press, 3 for the next press.
    assert (body["escalated"], body["campaign_held"], body["remaining"]) == (25, 2, 3)


def test_a_store_that_does_not_answer_opens_no_case(client: TestClient) -> None:
    grid = _Grid([_event(0)])
    failed = patch("soc_ai.campaigns.service.links_of", side_effect=RuntimeError("store"))
    with failed, pytest.raises(RuntimeError):
        grid.press(client)
    assert grid.escalated == []


def test_a_ledger_that_does_not_answer_for_the_campaign_opens_no_case(client: TestClient) -> None:
    """The state of the alerts of the campaign is read before the first case write."""
    _hold(client, ["ev-0"])
    grid = _Grid([_event(0), _event(1)])
    real = esc_svc.read_claims

    async def fails(db: Any, ids: list[str], **kwargs: Any) -> Any:
        if "ev-0" in ids:
            raise RuntimeError("store")
        return await real(db, ids, **kwargs)

    with patch.object(esc_svc, "read_claims", fails), pytest.raises(RuntimeError):
        grid.press(client)
    assert grid.escalated == []
    assert _claims(client) == {}
