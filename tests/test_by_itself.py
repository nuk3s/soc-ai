"""``GET /by-itself``: the work that soc-ai did in a time range with no person.

Each time is relative to now. The data is synthetic: placeholder names and
documentation addresses.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import datetime, timedelta
from itertools import count
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import by_itself
from soc_ai.store import leads as leads_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import (
    Campaign,
    CampaignChange,
    EntityObservation,
    Hunt,
    HuntSchedule,
    Investigation,
    InvestigationEvent,
    Lead,
)

from tests.test_campaign_facts import seed_hosts, seed_run

SCHEDULER = "auto-triage:scheduler"
PATH = "/api/v1/by-itself"
_ids = count(1)


def _app_client(settings: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
        TestClient(create_app()) as client,
    ):
        yield client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _app_client(settings_kratos)


def _ago(hours: float) -> datetime:
    return utcnow() - timedelta(hours=hours)


def _add(client: TestClient, *rows: Any) -> None:
    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            for row in rows:
                db.add(row)
                await db.flush()
            await db.commit()

    asyncio.run(go())


def _inv(by: str = SCHEDULER, hours: float = 2, rule: str = "Rule A", **over: Any) -> Investigation:
    n = next(_ids)
    values: dict[str, Any] = {
        "id": f"INV{n:05d}",
        "alert_es_id": f"alert-{n}",
        "started_by": by,
        "rule_name": rule,
        "status": "complete",
        "verdict": "false_positive",
        "created_at": _ago(hours),
        "finished_at": _ago(hours) + timedelta(minutes=5),
    }
    return Investigation(**{**values, **over})


def _ack(inv: Investigation, *, success: bool = True, kind: str = "auto_ack") -> InvestigationEvent:
    return InvestigationEvent(
        investigation_id=inv.id,
        sequence=1,
        kind=kind,
        payload={"es_id": inv.alert_es_id, "success": success},
    )


def _hunt(starter: str, by: str, hours: float = 2, **over: Any) -> Hunt:
    n = next(_ids)
    values: dict[str, Any] = {
        "id": f"HUNT{n:05d}",
        "objective": f"Look for beacons {n}",
        "status": "error",
        "starter": starter,
        "started_by": by,
        "created_at": _ago(hours),
    }
    return Hunt(**{**values, **over})


def _lead(formed: float, **over: Any) -> Lead:
    values: dict[str, Any] = {
        "formed_at": _ago(formed),
        "updated_at": _ago(formed),
        "entities_json": [["host", "192.0.2.10"]],
    }
    return Lead(**{**values, **over})


def _closed(hours: float, action: str, by: str) -> dict[str, Any]:
    at = _ago(hours)
    # A dismissal has its time in a column, and a promotion has it in the history only.
    dismissal = {} if action == "promoted" else {"dismissed_at": at, "dismissed_by": by}
    return {
        "status": "promoted" if action == "promoted" else "dismissed",
        "updated_at": at,
        **dismissal,
        "decisions_json": [{"action": action, "at": at.isoformat(), "by": by}],
    }


def _campaign(title: str, formed: float, *, status: str = "active") -> tuple[Any, Any]:
    n = next(_ids)
    row = Campaign(
        id=n,
        status=status,
        seed_run_id=f"INV{n:05d}",
        title=title,
        bottom_line="One actor against one machine.",
        first_event=_ago(formed),
        last_event=_ago(formed),
        member_count=2,
        detail={},
        built_at=_ago(formed),
    )
    change = CampaignChange(campaign_id=n, type="formed", detail={}, created_at=_ago(formed))
    return row, change


def _get(client: TestClient, **params: str) -> dict[str, Any]:
    res = client.get(PATH, params=params)
    assert res.status_code == 200, res.text
    body: dict[str, Any] = res.json()
    return body


def _day(client: TestClient) -> dict[str, Any]:
    return _get(client, since=f"{_ago(24).isoformat()}Z")


def _rows(body: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["type"]: row for row in body["rows"]}


def _counts(body: dict[str, Any]) -> dict[str, int]:
    return {k: v for k, v in body.items() if isinstance(v, int)}


NOTHING = {
    "investigated": 0,
    "closed": 0,
    "campaigns": 0,
    "hunts": 0,
    "leadsOpened": 0,
    "leadsClosed": 0,
}


def test_an_empty_store_gives_zeros_and_names_what_it_cannot_know(client: TestClient) -> None:
    body = _day(client)
    assert _counts(body) == NOTHING
    assert body["rows"] == []
    assert body["unknown"] == [
        "alerts_checked",
        "superseded_verdicts",
        "inherited_acknowledge_times",
        "acknowledges_in_person_investigations",
        "catalog_hunts",
        "hunt_opened_investigations",
    ]


def test_each_type_has_its_count_its_last_time_and_its_page(client: TestClient) -> None:
    acked, newer = _inv(hours=3), _inv(hours=1, rule="Rule B", verdict="true_positive")
    _add(
        client,
        acked,
        newer,
        _ack(acked),
        *_campaign("actor-a against web-1", 4),
        _hunt("schedule", "scheduler", 5),
        _hunt("lead", "auto-hunt", 6, kind="lead"),
        _hunt("campaign", "campaign-hunt", 7, kind="campaign"),
        _lead(8),
        _lead(48, **_closed(9, "closed_by_hunt", "auto-hunt")),
        _lead(12, **_closed(10, "promoted", "system:hunt")),
    )
    body = _day(client)
    assert _counts(body) == {
        "investigated": 2,
        "closed": 1,
        "campaigns": 1,
        "hunts": 3,
        "leadsOpened": 2,
        "leadsClosed": 2,
    }
    rows = _rows(body)
    # The newest work comes first.
    assert [r["type"] for r in body["rows"]] == [
        "investigation",
        "acknowledge",
        "campaign",
        "hunt_schedule",
        "hunt_lead",
        "hunt_campaign",
        "lead_opened",
        "lead_closed",
    ]
    assert datetime.fromisoformat(rows["investigation"]["at"]).replace(tzinfo=None) == (
        newer.created_at
    )
    assert datetime.fromisoformat(rows["acknowledge"]["at"]).replace(tzinfo=None) == (
        acked.finished_at
    )
    assert rows["investigation"]["subjects"] == ["Rule B", "Rule A"]
    assert rows["acknowledge"]["subjects"] == ["Rule A"]
    assert rows["campaign"]["subjects"] == ["actor-a against web-1"]
    assert rows["lead_opened"]["subjects"][0].endswith("on 192.0.2.10")
    assert {t: r["href"].removesuffix("&range=24h") for t, r in rows.items()} == {
        "investigation": "/investigations?clock=investigated",
        "acknowledge": "/investigations?verdict=false_positive&clock=investigated",
        "campaign": "/campaigns?range=24h",
        "hunt_schedule": "/hunts?tab=hunts&kind=scheduled",
        "hunt_lead": "/hunts?tab=hunts&kind=lead",
        "hunt_campaign": "/hunts?tab=hunts&kind=campaign",
        "lead_opened": "/hunts?tab=leads&leads=all",
        "lead_closed": "/hunts?tab=leads&leads=closed",
    }


def test_the_work_of_a_person_and_a_measurement_stay_out(client: TestClient) -> None:
    others = [
        _inv(by="auto-triage:analyst1"),
        _inv(by="analyst1"),
        _inv(by="backtest"),
        _inv(by="journey-eval"),
        _inv(is_synth_eval=True),
    ]
    _add(
        client,
        *others,
        *(_ack(inv) for inv in others),
        _hunt("analyst", "analyst1"),
        _hunt("lead", "analyst1"),
        _hunt("campaign", "analyst1"),
        _hunt("schedule", "scheduler", is_synth_eval=True),
        _lead(48, **_closed(2, "dismissed", "analyst1")),
        # The analyst closed the campaign, and its lead closed with it.
        _lead(48, **_closed(2, "dismissed", leads_svc.CAMPAIGN_ACTOR)),
        _lead(2, decisions_json=[{"action": leads_svc.BACKTEST_DECISION, "by": "soc-ai"}]),
        _lead(2, status="fleet_condition"),
        *_campaign("merged away", 2, status="merged"),
    )
    body = _day(client)
    assert _counts(body) == NOTHING
    assert body["rows"] == []


def test_the_work_that_the_answer_names_as_left_out_is_not_in_a_count(client: TestClient) -> None:
    person, by_hunt = _inv(by="analyst1"), _inv(by=leads_svc.SYSTEM_HUNT_ACTOR)
    _add(
        client,
        person,
        _ack(person),
        by_hunt,
        _ack(by_hunt),
        _hunt("catalog", "scheduler", kind="triggered"),
    )
    body = _day(client)
    assert _counts(body) == NOTHING
    assert set(body["unknown"]) >= {
        "acknowledges_in_person_investigations",
        "catalog_hunts",
        "hunt_opened_investigations",
    }


def test_the_oracle_retry_is_work_of_soc_ai(client: TestClient) -> None:
    _add(client, _inv(by="auto-triage:oracle-retry"))
    assert _day(client)["investigated"] == 1


def test_only_an_acknowledge_that_succeeded_closes_an_alert(client: TestClient) -> None:
    failed, held, none = _inv(), _inv(), _inv()
    _add(
        client,
        failed,
        held,
        none,
        _ack(failed, success=False),
        InvestigationEvent(
            investigation_id=held.id, sequence=1, kind="auto_ack_skipped", payload={"reason": "x"}
        ),
        # The flag of another event type may be no boolean.
        InvestigationEvent(
            investigation_id=none.id, sequence=1, kind="note", payload={"success": "maybe"}
        ),
    )
    body = _day(client)
    assert body["investigated"] == 3
    assert body["closed"] == 0
    assert "acknowledge" not in _rows(body)


def test_a_lead_that_an_analyst_opened_again_still_counts_as_closed_once(
    client: TestClient,
) -> None:
    closed = _closed(3, "closed_by_hunt", "auto-hunt")
    closed["decisions_json"].append(
        {"action": "reopened", "at": _ago(1).isoformat(), "by": "analyst1"}
    )
    _add(client, _lead(48, **{**closed, "status": "open", "updated_at": _ago(1)}))
    assert _day(client)["leadsClosed"] == 1


def _one_of_each(at: datetime) -> list[Any]:
    inv = _inv(created_at=at, finished_at=at)
    campaign, change = _campaign("actor-a against web-1", 1)
    change.created_at = at
    return [
        inv,
        _ack(inv),
        campaign,
        change,
        _hunt("schedule", "scheduler", created_at=at),
        _lead(1, formed_at=at, updated_at=at),
        _lead(
            90,
            status="dismissed",
            updated_at=at,
            decisions_json=[{"action": "closed_by_hunt", "at": at.isoformat(), "by": "auto-hunt"}],
        ),
    ]


def test_both_ends_of_the_range_are_in_it_for_each_type(client: TestClient) -> None:
    at = _ago(3).replace(microsecond=500_000)
    _add(client, *_one_of_each(at))
    step = timedelta(microseconds=1)

    def read(since: datetime | None, until: datetime | None) -> dict[str, int]:
        bounds = {"since": since, "until": until}
        return _counts(
            _get(client, **{k: f"{v.isoformat()}Z" for k, v in bounds.items() if v is not None})
        )

    one = dict.fromkeys(NOTHING, 1)
    assert read(at, at) == one
    assert read(None, None) == {**one, "leadsOpened": 2}  # the closed lead formed earlier
    assert read(at + step, None) == NOTHING
    assert read(None, at - step) == {**NOTHING, "leadsOpened": 1}


def test_an_investigation_that_started_before_the_range_can_close_in_it(
    client: TestClient,
) -> None:
    inv = _inv(created_at=_ago(25), finished_at=_ago(23))
    _add(client, inv, _ack(inv))
    body = _day(client)
    assert (body["investigated"], body["closed"]) == (0, 1)


def test_a_row_names_five_subjects_one_time_each_and_counts_the_rest(client: TestClient) -> None:
    _add(client, *(_inv(hours=n + 1, rule=f"Rule {n % 7}") for n in range(14)))
    row = _rows(_day(client))["investigation"]
    assert row["count"] == 14
    assert row["subjects"] == [f"Rule {n}" for n in range(5)]
    assert row["subjectsTotal"] == 7


def test_the_hunts_state_how_they_ended(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean = {"narrative": "The hunt found no threat.", "findings": [], "assessment": "clean"}
    threat = {
        "narrative": "A machine beacons.",
        "findings": [{"title": "Beacon", "category": "threat", "severity": "high"}],
    }
    _add(
        client,
        HuntSchedule(objective="Look for beacons"),
        _hunt("schedule", "scheduler", 1, status="running", objective="Look for beacons"),
        _hunt("schedule", "scheduler", 2, status="complete", report=clean),
        _hunt("schedule", "scheduler", 3, status="complete", report=threat),
        _hunt("schedule", "scheduler", 4, status="error", objective="Look for beacons"),
    )
    listed = client.get("/api/v1/hunts").json()
    hunts = listed["hunts"] if isinstance(listed, dict) else listed
    row = _rows(_day(client))["hunt_schedule"]
    assert row["count"] == 4
    assert row["subjectsTotal"] == 3
    # The words of the Hunts page, for the same four hunts.
    expected: dict[str, int] = {}
    for hunt in hunts:
        expected[hunt["outcome"]] = expected.get(hunt["outcome"], 0) + 1
    assert row["endings"] == expected
    assert expected == {"running": 1, "no_threat": 1, "threat_found": 1, "could_not_run": 1}
    # Past the cap the row says so, and the sum stays the count.
    monkeypatch.setattr(by_itself, "ENDINGS_MAX", 1)
    assert _rows(_day(client))["hunt_schedule"]["endings"] == {"running": 1, "not_read": 3}


def test_the_link_keeps_the_range_of_the_page(client: TestClient) -> None:
    _add(client, _inv(hours=2))

    def query(**params: str) -> dict[str, list[str]]:
        href = _rows(_get(client, **params))["investigation"]["href"]
        return parse_qs(urlsplit(href).query)

    assert query(since=f"{_ago(7 * 24).isoformat()}Z")["range"] == ["7d"]
    since, until = _ago(5), _ago(1)
    custom = query(since=f"{since.isoformat()}Z", until=f"{until.isoformat()}Z")
    assert custom["range"] == ["custom"]
    assert custom["from"] == [f"{since.isoformat()}Z"]
    assert custom["to"] == [f"{until.isoformat()}Z"]
    # With no bound the range starts at the earliest time and ends now.
    whole = query()
    assert whole["range"] == ["custom"]
    assert whole["from"] == ["1970-01-01T00:00:00Z"]


def _open_page(client: TestClient, href: str) -> set[str]:
    """The ids that the page of a link lists: the reads that the console sends for it."""
    parts = urlsplit(href)
    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
    window = query.pop("range")
    params: dict[str, Any] = {}
    if window == "custom":
        params |= {"since": query.pop("from"), "until": query.pop("to")}
    else:
        hours = {"24h": 24, "7d": 7 * 24, "30d": 30 * 24}[window]
        params["since"] = f"{_ago(hours).isoformat()}Z"
    tab = query.pop("tab", None)
    path = parts.path
    if tab == "leads":
        # The Archived view of the leads reads each status.
        path, status = "/leads", query.pop("leads")
        archived = query.pop("leads_archived", "exclude")
        params |= {"status": "all" if archived == "only" else status, "archived": archived}
    params |= query
    res = client.get(f"/api/v1{path}", params=params)
    assert res.status_code == 200, res.text
    body = res.json()
    return {str(row["id"]) for row in (body if isinstance(body, list) else body["rows"])}


def _listed(client: TestClient, type_: str, body: dict[str, Any] | None = None) -> set[str]:
    return _open_page(client, _rows(body or _day(client))[type_]["href"])


def test_each_link_opens_a_page_that_lists_the_work(client: TestClient) -> None:
    acked = _inv(hours=3)
    hunts = [
        _hunt("schedule", "scheduler", 5, kind="scheduled"),
        _hunt("lead", "auto-hunt", 6, kind="lead"),
        _hunt("campaign", "campaign-hunt", 7, kind="campaign"),
    ]
    closed = _lead(48, **_closed(9, "closed_by_hunt", "auto-hunt"))
    opened = _lead(8)
    _add(client, acked, _ack(acked), *hunts, opened, closed)
    ids = [str(row.id) for row in (acked, acked, *hunts, opened, closed)]
    body = _day(client)
    types = ("investigation", "acknowledge", "hunt_schedule", "hunt_lead", "hunt_campaign")
    for type_, wanted in zip((*types, "lead_opened", "lead_closed"), ids, strict=True):
        assert wanted in _listed(client, type_, body), type_
        assert _rows(body)[type_]["href"].endswith("&range=24h"), type_


def test_the_link_of_a_promoted_lead_reaches_its_newest_observation(client: TestClient) -> None:
    lead = _lead(30, **_closed(1, "promoted", "system:hunt"))
    _add(client, lead)
    assert _day(client)["leadsClosed"] == 1
    assert _listed(client, "lead_closed") == {str(lead.id)}


@pytest.mark.parametrize("seen", [30, 1])
def test_the_link_of_an_opened_lead_follows_its_newest_observation(
    client: TestClient, seen: float
) -> None:
    """The observation is older than the range, or newer than it."""
    lead = _lead(5)
    _add(client, lead)
    _add(
        client,
        EntityObservation(
            entity_kind="host",
            entity_key="192.0.2.10",
            kind="alert",
            spec_id="alert",
            fingerprint="alert-1",
            born_at=_ago(seen),
            lead_id=lead.id,
        ),
    )
    body = _get(client, since=f"{_ago(24).isoformat()}Z", until=f"{_ago(3).isoformat()}Z")
    assert body["leadsOpened"] == 1
    assert _listed(client, "lead_opened", body) == {str(lead.id)}


def test_the_link_of_an_acknowledge_reaches_the_start_of_the_investigation(
    client: TestClient,
) -> None:
    inv = _inv(created_at=_ago(25), finished_at=_ago(23))
    _add(client, inv, _ack(inv))
    assert _listed(client, "acknowledge") == {inv.id}


def test_the_link_of_a_campaign_reaches_its_last_event(client: TestClient) -> None:
    async def seed() -> None:
        async with client.app.state.db_sessionmaker() as db:  # type: ignore[attr-defined]
            await seed_hosts(db)
            for n in (1, 2):
                await seed_run(db, f"alert-000{n}", event_hours_ago=32 - n)

    asyncio.run(seed())
    # The read of the page forms the campaign now, from the events of yesterday.
    (campaign,) = client.get("/api/v1/campaigns").json()["rows"]
    body = _day(client)
    assert body["campaigns"] == 1
    assert _listed(client, "campaign", body) == {str(campaign["id"])}


def test_the_link_drops_a_filter_that_the_work_no_longer_matches(client: TestClient) -> None:
    changed = _inv(verdict="true_positive")
    reopened = _lead(48, **{**_closed(3, "promoted", "system:hunt"), "status": "open"})
    _add(client, changed, _ack(changed), reopened)
    body = _day(client)
    assert _listed(client, "acknowledge", body) == {changed.id}
    assert _listed(client, "lead_closed", body) == {str(reopened.id)}


def test_the_link_to_archived_work_opens_the_archived_view(client: TestClient) -> None:
    gone = {"archived_at": _ago(1)}
    inv, hunt = _inv(**gone), _hunt("schedule", "scheduler", kind="scheduled", **gone)
    lead = _lead(2, **gone)
    _add(client, inv, _ack(inv), hunt, lead)
    body = _day(client)
    assert _listed(client, "investigation", body) == {inv.id}
    assert _listed(client, "acknowledge", body) == {inv.id}
    assert _listed(client, "hunt_schedule", body) == {hunt.id}
    assert _listed(client, "lead_opened", body) == {str(lead.id)}
    assert {t: r["archived"] for t, r in _rows(body).items()} == {
        "investigation": 1,
        "acknowledge": 1,
        "hunt_schedule": 1,
        "lead_opened": 1,
    }


def test_a_row_states_the_part_that_its_link_leaves_out(client: TestClient) -> None:
    """The link opens the live list, and the archived part has its count in the row."""
    gone = {"archived_at": _ago(1)}
    invs = [_inv(), _inv(rule="Rule B"), _inv(**gone), _inv(rule="Rule B", **gone), _inv(**gone)]
    hunts = [
        _hunt("schedule", "scheduler", kind="scheduled"),
        _hunt("schedule", "scheduler", kind="scheduled", **gone),
    ]
    closed = _closed(3, "closed_by_hunt", "auto-hunt")
    leads = [_lead(2), _lead(48, **closed), _lead(48, **closed, **gone)]
    live, change = _campaign("actor-a against web-1", 2)
    old, old_change = _campaign("actor-b against web-2", 2)
    old.archived_at = _ago(1)
    _add(client, *invs, *(_ack(inv) for inv in invs), *hunts, *leads, live, change, old, old_change)
    body = _day(client)
    rows = _rows(body)
    assert {t: (r["count"], r["archived"]) for t, r in rows.items()} == {
        "investigation": (5, 3),
        "acknowledge": (5, 3),
        "campaign": (2, 1),
        "hunt_schedule": (2, 1),
        "lead_opened": (1, 0),
        "lead_closed": (2, 1),
    }
    for type_, row in rows.items():
        assert "archived=" not in row["href"], type_
        # The read of Campaigns withdraws a campaign with no stored investigation,
        # and the leads that opened list the closed ones beside them.
        if type_ not in ("campaign", "lead_opened"):
            listed = _listed(client, type_, body)
            assert len(listed) == row["count"] - row["archived"], type_


def test_a_range_that_ends_before_it_starts_is_refused(client: TestClient) -> None:
    res = client.get(PATH, params={"since": f"{_ago(1)}Z", "until": f"{_ago(2)}Z"})
    assert res.status_code == 422
    assert res.json()["detail"]["reason"] == "bad_window"


def test_the_access_rule_is_the_rule_of_the_needs_you_items(settings_kratos: Settings) -> None:
    settings = settings_kratos.model_copy(update={"api_auth_required": True})
    for guarded in _app_client(settings):
        mine, neighbor = guarded.get(PATH), guarded.get("/api/v1/needs-you/items")
        assert mine.status_code == neighbor.status_code == 401
        assert mine.json() == neighbor.json()


def test_the_read_sends_nothing_to_the_grid(client: TestClient) -> None:
    acked = _inv()
    _add(client, acked, _ack(acked), _lead(2), _hunt("lead", "auto-hunt", kind="lead"))
    grid = AsyncMock()
    with patch.object(client.app.state, "elastic", grid):  # type: ignore[attr-defined]
        assert _day(client)["closed"] == 1
    assert grid.mock_calls == []
