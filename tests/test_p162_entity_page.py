"""The page of an address, a user and a domain (console dogfood 2026-12-25).

HHC-11: the page of an external address counted no hunt finding whose title
names the address. HHC-45: the page said that nothing waits, and Needs you
held an investigation that needs more info on the address. HHC-20: the
summary holds the newest observation and the newest lead, so the page states
them first.

The data is synthetic: documentation addresses and invented names.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.hunting.leads import content_fingerprint, record_observation
from soc_ai.hunting.weight import Kind
from soc_ai.main import create_app
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import EntityObservation, Investigation, Lead
from sqlalchemy import select

_ADDRESS = "198.51.100.249"
_SHORTER = "198.51.100.24"
_INTERNAL = "10.20.50.41"
_V6 = "2001:db8::1"
_USER = "svc-replicator"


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


def _write(client: TestClient, work: Callable[[Any], Awaitable[Any]]) -> Any:
    async def go() -> Any:
        async with client.app.state.db_sessionmaker() as db:
            out = await work(db)
            await db.commit()
            return out

    return asyncio.run(go())


def _entity(client: TestClient, value: str, **params: str) -> dict[str, Any]:
    res = client.get(f"/api/v1/entity/{value}", params=params)
    assert res.status_code == 200, res.text
    return res.json()  # type: ignore[no-any-return]


# --- HHC-11: a finding that names the address in its title -------------------


def _seed_finding(client: TestClient, title: str, objective: str = "Hunt lead 1") -> str:
    async def work(db: Any) -> str:
        hunt = await hunt_svc.create(db, objective=objective, started_by="t")
        finding = {
            "title": title,
            "detail": "5 records.",
            "severity": "medium",
            "category": "threat",
            "hosts": [_INTERNAL],
        }
        await hunt_svc.finalize(db, hunt.id, status="complete", report={"findings": [finding]})
        return str(hunt.id)

    return str(_write(client, work))


def test_a_finding_that_names_an_external_address_in_its_title_is_on_its_page(
    client: TestClient,
) -> None:
    title = f"Partial evidence: {_INTERNAL} to {_ADDRESS}"
    hunt_id = _seed_finding(client, title)
    body = _entity(client, _ADDRESS)
    assert body["type"] == "external_address"
    assert body["summary"]["huntFindingCount"] == 1
    assert [(i["title"], i["link"]) for i in body["timeline"]] == [(title, f"/app/hunts/{hunt_id}")]
    # NEGATIVE CONTROL: a longer address does not name a shorter one.
    assert _entity(client, _SHORTER)["summary"]["huntFindingCount"] == 0


def test_an_internal_address_that_only_a_title_names_stays_out(client: TestClient) -> None:
    # NEGATIVE CONTROL: the prompt asks for the internal hosts, so the host
    # list of the finding is the record of an internal address.
    _seed_finding(client, "Traffic between 10.20.50.77 and a new peer")
    body = _entity(client, "10.20.50.77")
    assert body["type"] == "address"
    assert body["summary"]["huntFindingCount"] == 0


@pytest.mark.parametrize(
    ("title", "named"),
    [
        (f"Traffic to {_ADDRESS}", True),
        (f"Traffic to {_ADDRESS}.", True),
        (f"Traffic to {_ADDRESS}:4443", True),
        (f"({_ADDRESS}) beacons", True),
        # The forms that the first repair missed (review 1).
        (f"{_ADDRESS}->{_INTERNAL} beacon", True),
        (f"{_INTERNAL}->{_ADDRESS}:4443 beacon", True),
        (f"{_ADDRESS}:4443->{_INTERNAL}", True),
        (f"{_INTERNAL}<-{_ADDRESS}", True),
        (f"{_INTERNAL}-->{_ADDRESS}", True),
        (f"Beacon to dst:{_ADDRESS}", True),
        (f"Beacon to tcp:{_ADDRESS}:4443", True),
        (f"Beacon to dst={_ADDRESS}/32", True),
        ("Beacon to 198[.]51[.]100[.]249", True),
        ("Beacon to dst:198.51.100.24", False),
        ("Beacon to dst:host-198.51.100.249", False),
        ("Traffic from host-198.51.100.249->10.20.50.41", False),
        # Another address that holds the four numbers in an IPv6 form.
        ("Traffic to 64:ff9b::198.51.100.249", False),
        ("Traffic to 198.51.100.249.7", False),
        ("Traffic to 1198.51.100.249", False),
        ("Traffic to host-198.51.100.249", False),
        ("Traffic to 198.51.100.249x", False),
        ("Traffic to 198.51.100.24", False),
        ("Traffic to another address", False),
    ],
)
def test_the_title_names_a_whole_address(title: str, named: bool) -> None:
    assert hunt_svc._title_names(title, _ADDRESS) is named


@pytest.mark.parametrize(
    ("title", "named"),
    [
        ("Traffic to 2001:db8::1", True),
        ("Traffic to 2001:DB8:0::1: 4 records", True),
        ("Traffic 2001:db8::1->2001:db8::2", True),
        ("Traffic to dst:2001:db8::1", True),
        ("Traffic to [2001:db8::1]:443", True),
        ("Traffic to 2001:db8::1:5", False),
        ("Traffic to 2001:db8::12", False),
    ],
)
def test_the_title_names_a_whole_ipv6_address(title: str, named: bool) -> None:
    assert hunt_svc._title_names(title, _V6) is named


@pytest.mark.parametrize(
    ("title", "named"),
    [
        ("Replication by svc-replicator->SITE75-DC01", True),
        ("Replication by svc-replicator", True),
        ("Replication by svc-replicator-2", False),
        ("Replication by old-svc-replicator", False),
    ],
)
def test_the_title_names_a_whole_account(title: str, named: bool) -> None:
    assert hunt_svc._title_names(title, _USER) is named


_DOMAIN = "evil.example.net"


@pytest.mark.parametrize(
    ("title", "named"),
    [
        ("DNS tunnel to evil.example.net", True),
        ("DNS tunnel to EVIL.example.net.", True),
        ("Beacon to https://evil.example.net/path", True),
        ("Beacon to evil.example.net:443", True),
        ("Beacon to dst:evil.example.net", True),
        ("evil.example.net->10.20.50.41", True),
        ("DNS tunnel to evil[.]example[.]net", True),
        ("DNS tunnel to a.evil.example.net", False),
        ("DNS tunnel to not-evil.example.net", False),
        ("DNS tunnel to evil.example.net.test", False),
        ("DNS tunnel to evil.example.net-old.test", False),
        ("DNS tunnel to evil.example.network", False),
    ],
)
def test_the_title_names_a_whole_domain(title: str, named: bool) -> None:
    assert hunt_svc._title_names(title, _DOMAIN, domain=True) is named


def test_a_domain_of_one_label_reads_no_title() -> None:
    # The word can be a plain word of the sentence.
    assert hunt_svc._title_names("Traffic in the lab", "lab", domain=True) is False


@pytest.mark.parametrize("params", [{"type": "domain"}, {}])
def test_a_finding_that_names_a_domain_in_its_title_is_on_its_page(
    client: TestClient, params: dict[str, str]
) -> None:
    _seed_finding(client, f"DNS tunnel to {_DOMAIN}")
    assert _entity(client, _DOMAIN, **params)["summary"]["huntFindingCount"] == 1
    # NEGATIVE CONTROL: the parent domain is another domain.
    assert _entity(client, "example.net", **params)["summary"]["huntFindingCount"] == 0


# --- HHC-45: the count of what waits is the count of Needs you ---------------


def _seed_run(client: TestClient, alert: str, verdict: str, **fields: Any) -> str:
    async def work(db: Any) -> str:
        inv = await inv_svc.create(
            db,
            alert_es_id=alert,
            started_by="t",
            src_ip=_INTERNAL,
            dest_ip=fields.pop("dest_ip", _ADDRESS),
        )
        await inv_svc.finalize(db, inv.id, status="complete", verdict=verdict, confidence=0.4)
        row = await db.get(Investigation, inv.id)
        assert row is not None
        for name, value in fields.items():
            setattr(row, name, value)
        return str(inv.id)

    return str(_write(client, work))


def _waiting(client: TestClient, value: str = _ADDRESS, scan: dict[str, int] | None = None) -> Any:
    with patch(
        "soc_ai.api.webui.routes_meta.request_needs_you_runs", AsyncMock(return_value=scan or {})
    ):
        return _entity(client, value)["summary"]["waitingCount"]


def test_an_investigation_that_needs_more_info_waits_on_the_page(client: TestClient) -> None:
    inv = _seed_run(client, "ev-1", "needs_more_info")
    assert _waiting(client) == 1
    # The list that the link opens holds the same investigation.
    rows = client.get(
        "/api/v1/investigations", params={"entity": _ADDRESS, "needs_you": "true"}
    ).json()["rows"]
    assert [r["id"] for r in rows] == [inv]
    # NEGATIVE CONTROL: another address.
    assert _waiting(client, "198.51.100.77") == 0


def test_both_types_of_wait_count_one_time_each(client: TestClient) -> None:
    unsettled = _seed_run(client, "ev-1", "needs_more_info")
    threat = _seed_run(client, "ev-2", "true_positive")
    assert _waiting(client, scan={threat: 0}) == 2
    # The scan can name an investigation that the other rule holds too.
    assert _waiting(client, scan={threat: 0, unsettled: 0}) == 2


def test_a_settled_an_archived_and_a_replaced_investigation_do_not_wait(
    client: TestClient,
) -> None:
    now = datetime.now(UTC).replace(tzinfo=None)
    _seed_run(client, "ev-1", "needs_more_info", archived_at=now)
    cleared = _seed_run(client, "ev-2", "needs_more_info")
    _seed_run(client, "ev-3", "needs_more_info", created_at=now - timedelta(hours=2))
    _seed_run(client, "ev-3", "false_positive")
    assert _waiting(client) == 1

    async def clear(db: Any) -> None:
        row = await db.get(Investigation, cleared)
        assert row is not None
        row.report = {**(row.report or {}), inv_svc.NEEDS_YOU_CLEARED_KEY: {"at": now.isoformat()}}

    _write(client, clear)
    assert _waiting(client) == 0


def _wait_summary(client: TestClient, value: str, **params: str) -> dict[str, Any]:
    with patch("soc_ai.api.webui.routes_meta.request_needs_you_runs", AsyncMock(return_value={})):
        return _entity(client, value, **params)["summary"]  # type: ignore[no-any-return]


def _set_run(client: TestClient, inv_id: str, **fields: Any) -> None:
    async def work(db: Any) -> None:
        row = await db.get(Investigation, inv_id)
        for name, value in fields.items():
            setattr(row, name, value)

    _write(client, work)


@pytest.mark.parametrize("by", ["lead", "subject"])
def test_the_investigation_of_a_lead_that_names_the_value_waits_on_the_page(
    client: TestClient, by: str
) -> None:
    # Review 1: Needs you held the investigation of a closed lead on the
    # account, and the page of the account said that nothing waits. The alert
    # of the investigation does not name the account.
    inv = _seed_run(client, "ev-1", "needs_more_info", rule_name="Suspect activity: DC01")
    linked = {"investigation_id": inv} if by == "lead" else {}
    lead = _seed_lead(client, hours=300, status="promoted", **linked)
    if by == "subject":
        _set_run(client, inv, subject_json={"type": "hunt", "hunt_id": "h", "lead_id": lead})
    got = _wait_summary(client, _USER, type="user")
    assert got["waitingCount"] == 1
    # The entity filter of the Investigations list does not hold it, so the
    # page gets the id for a direct link.
    assert got["waitingDirect"] == [{"id": inv, "title": "Suspect activity: DC01"}]
    # NEGATIVE CONTROL: another account.
    other = _wait_summary(client, "svc-other", type="user")
    assert (other["waitingCount"], other["waitingDirect"]) == (0, [])


def test_an_investigation_that_the_alert_and_a_lead_name_counts_one_time(
    client: TestClient,
) -> None:
    inv = _seed_run(client, "ev-1", "needs_more_info", host_name=_USER)
    _seed_lead(client, hours=2, status="promoted", investigation_id=inv)
    got = _wait_summary(client, _USER, type="user")
    # The list of the link holds it, so it needs no direct link.
    assert (got["waitingCount"], got["waitingDirect"]) == (1, [])


def test_a_settled_investigation_of_a_lead_does_not_wait(client: TestClient) -> None:
    # NEGATIVE CONTROL.
    inv = _seed_run(client, "ev-1", "false_positive")
    _seed_lead(client, hours=2, status="promoted", investigation_id=inv)
    assert _wait_summary(client, _USER, type="user")["waitingCount"] == 0


def test_the_investigation_of_a_finding_that_names_the_value_waits_on_the_page(
    client: TestClient,
) -> None:
    hunt_id = _seed_finding(client, f"Beacon to {_ADDRESS}")
    inv = _seed_run(client, "ev-1", "needs_more_info", dest_ip="10.20.50.9")
    _set_run(client, inv, kind="hunt_finding", hunt_id=hunt_id, finding_ordinal=0)
    # The window holds no finding, and the wait reads every age.
    until = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    for params in ({}, {"until": until}):
        got = _wait_summary(client, _ADDRESS, **params)
        assert got["waitingCount"] == 1
        assert [w["id"] for w in got["waitingDirect"]] == [inv]


def test_a_hunt_finding_holds_the_verdict_of_its_investigation(client: TestClient) -> None:
    hunt_id = _seed_finding(client, f"Beacon to {_ADDRESS}")
    assert _entity(client, _ADDRESS)["timeline"][0]["finding_verdict"] is None
    inv = _seed_run(client, "ev-1", "false_positive", dest_ip="10.20.50.9")
    _set_run(client, inv, kind="hunt_finding", hunt_id=hunt_id, finding_ordinal=0)
    assert _entity(client, _ADDRESS)["timeline"][0]["finding_verdict"] == "false_positive"


def _seed_finding_run(client: TestClient, hunt_id: str, verdict: str, *, hours: float) -> str:
    """One investigation of the first finding of the hunt. Its alert names other addresses."""
    inv = _seed_run(client, f"ev-{hours}", verdict, dest_ip="10.20.50.9")
    at = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=hours)
    subject = {"type": "hunt", "hunt_id": hunt_id, "finding_ordinal": 0}
    _set_run(
        client,
        inv,
        kind="hunt",
        hunt_id=hunt_id,
        finding_ordinal=0,
        subject_json=subject,
        created_at=at,
    )
    return inv


def _needs_you_ids(client: TestClient) -> list[str]:
    rows = client.get("/api/v1/investigations", params={"needs_you": "true"}).json()["rows"]
    return [r["id"] for r in rows]


@pytest.mark.parametrize(
    ("status", "waits"),
    [("error", 1), ("cancelled", 1), ("interrupted", 1), ("running", 0), ("complete", 0)],
)
def test_a_new_investigation_of_a_finding_replaces_the_older_one_as_needs_you_does(
    client: TestClient, status: str, waits: int
) -> None:
    # Review 2: the new investigation of a finding failed. Needs you held the
    # older one, and the page said that nothing waits.
    hunt_id = _seed_finding(client, f"Beacon to {_ADDRESS}")
    older = _seed_finding_run(client, hunt_id, "needs_more_info", hours=3)
    newer = _seed_finding_run(client, hunt_id, "false_positive", hours=1)
    if status != "complete":
        _set_run(client, newer, status=status, verdict=None)
    held = [older] if waits else []
    assert _needs_you_ids(client) == held
    page = _entity(client, _ADDRESS)
    assert page["summary"]["waitingCount"] == waits
    assert [w["id"] for w in page["summary"]["waitingDirect"]] == held
    # The page states the verdict of the investigation that stands. One in
    # progress has no verdict.
    stands = {"running": None, "complete": "false_positive"}.get(status, "needs_more_info")
    assert page["timeline"][0]["finding_verdict"] == stands


def test_a_failed_investigation_with_a_verdict_states_it_on_the_finding(
    client: TestClient,
) -> None:
    # The hunt page shows the verdict that an analyst set on a failed
    # investigation, and this page has to state the same one.
    hunt_id = _seed_finding(client, f"Beacon to {_ADDRESS}")
    _seed_finding_run(client, hunt_id, "needs_more_info", hours=3)
    newer = _seed_finding_run(client, hunt_id, "true_positive", hours=1)
    _set_run(client, newer, status="error")
    assert _entity(client, _ADDRESS)["timeline"][0]["finding_verdict"] == "true_positive"


def test_a_pipeline_error_leaves_a_finding_with_no_verdict(client: TestClient) -> None:
    # The rule of Needs you: a pipeline error is complete, so it replaces the
    # older investigation, and its verdict is no verdict.
    hunt_id = _seed_finding(client, f"Beacon to {_ADDRESS}")
    _seed_finding_run(client, hunt_id, "needs_more_info", hours=3)
    newer = _seed_finding_run(client, hunt_id, "needs_more_info", hours=1)
    _set_run(client, newer, is_fallback=True)
    assert _needs_you_ids(client) == []
    page = _entity(client, _ADDRESS)
    assert page["summary"]["waitingCount"] == 0
    assert page["timeline"][0]["finding_verdict"] is None


def test_the_investigation_of_a_finding_past_the_newest_hunts_waits_on_the_page(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The timeline reads the newest hunts only, and the wait reads every age.
    monkeypatch.setattr("soc_ai.api.webui.routes_entity._HUNT_SCAN_LIMIT", 1)
    hunt_id = _seed_finding(client, f"Beacon to {_ADDRESS}")
    inv = _seed_finding_run(client, hunt_id, "needs_more_info", hours=1)
    _seed_finding(client, "Beacon to 198.51.100.77")
    page = _entity(client, _ADDRESS)
    assert page["summary"]["huntFindingCount"] == 0
    assert [w["id"] for w in page["summary"]["waitingDirect"]] == [inv]
    assert page["summary"]["waitingCount"] == 1
    # NEGATIVE CONTROL: the finding of the other hunt has no investigation.
    assert _entity(client, "198.51.100.77")["summary"]["waitingCount"] == 0


def test_a_lead_that_names_a_replaced_investigation_holds_the_one_that_waits(
    client: TestClient,
) -> None:
    # The lead closed on the first investigation of the finding. A later one
    # took its place, and its subject names no lead.
    hunt_id = _seed_finding(client, "Suspect activity")
    older = _seed_finding_run(client, hunt_id, "false_positive", hours=3)
    _seed_lead(client, hours=5, status="promoted", investigation_id=older)
    newer = _seed_finding_run(client, hunt_id, "needs_more_info", hours=1)
    assert _needs_you_ids(client) == [newer]
    got = _entity(client, _USER, type="user")["summary"]
    assert (got["waitingCount"], [w["id"] for w in got["waitingDirect"]]) == (1, [newer])
    # NEGATIVE CONTROL: another finding of the same hunt.
    _set_run(client, newer, finding_ordinal=1)
    assert _entity(client, _USER, type="user")["summary"]["waitingCount"] == 0


# --- HHC-20: the newest observation and the newest lead ----------------------


def _seed_observation(client: TestClient, summary: str, *, hours: float, **fields: Any) -> None:
    async def work(db: Any) -> None:
        await record_observation(
            db,
            entity_kind="user",
            entity_key=fields.get("entity", _USER),
            kind=Kind.CATALOG_MATCH,
            spec_id="s",
            fingerprint=content_fingerprint("d", summary),
            summary=summary,
            now=datetime.now(UTC) - timedelta(hours=hours),
            source="catalog",
            shadow=fields.get("shadow", False),
        )

    _write(client, work)


def _seed_lead(client: TestClient, *, hours: float, **fields: Any) -> int:
    at = (datetime.now(UTC) - timedelta(hours=hours)).replace(tzinfo=None)

    async def work(db: Any) -> int:
        lead = Lead(
            entities_json=[["user", _USER]],
            kinds_json=["catalog_match"],
            formed_at=at,
            shadow=False,
            **fields,
        )
        db.add(lead)
        await db.flush()
        return int(lead.id)

    return int(_write(client, work))


def test_the_summary_holds_the_newest_observation(client: TestClient) -> None:
    _seed_observation(client, "the newest", hours=1, shadow=True)
    _seed_observation(client, "an older one", hours=5)
    _seed_observation(client, "of another user", hours=0.5, entity="svc-other")
    newest = _entity(client, _USER, type="user")["summary"]["newestObservation"]
    assert newest["summary"] == "the newest"
    assert newest["shadow"] is True
    assert newest["at"]


def _mark_benign(client: TestClient, summary: str, reason: str = "benign_repeat") -> None:
    async def work(db: Any) -> None:
        row = await db.scalar(select(EntityObservation).where(EntityObservation.summary == summary))
        row.dismissed_at = datetime.now(UTC).replace(tzinfo=None)
        row.dismissed_reason = reason

    _write(client, work)


def test_an_observation_that_is_marked_benign_does_not_lead_the_page(client: TestClient) -> None:
    _seed_observation(client, "the newest", hours=1)
    _seed_observation(client, "an older one", hours=5)
    _mark_benign(client, "the newest")
    newest = _entity(client, _USER, type="user")["summary"]["newestObservation"]
    assert newest["summary"] == "an older one"
    assert newest["dismissed_reason"] is None
    # The page has to say that a newer one holds the mark.
    assert newest["newer_dismissed"] is True
    # With no other observation, the page gets the mark.
    _mark_benign(client, "an older one", reason="known_change")
    newest = _entity(client, _USER, type="user")["summary"]["newestObservation"]
    assert newest["summary"] == "the newest"
    assert newest["dismissed_reason"] == "benign_repeat"
    assert newest["newer_dismissed"] is False


def test_an_older_observation_with_the_mark_changes_nothing(client: TestClient) -> None:
    # NEGATIVE CONTROL.
    _seed_observation(client, "the newest", hours=1)
    _seed_observation(client, "an older one", hours=5)
    _mark_benign(client, "an older one")
    newest = _entity(client, _USER, type="user")["summary"]["newestObservation"]
    assert (newest["summary"], newest["newer_dismissed"]) == ("the newest", False)


def test_the_newest_observation_reads_the_window_of_the_page(client: TestClient) -> None:
    _seed_observation(client, "the newest", hours=1)
    _seed_observation(client, "an older one", hours=30)
    until = (datetime.now(UTC) - timedelta(hours=12)).isoformat()
    since = (datetime.now(UTC) - timedelta(hours=48)).isoformat()
    summary = _entity(client, _USER, type="user", since=since, until=until)["summary"]
    assert summary["observationCount"] == 1
    assert summary["newestObservation"]["summary"] == "an older one"


def test_the_summary_holds_the_newest_lead_with_its_state_and_its_result(
    client: TestClient,
) -> None:
    async def hunt(db: Any) -> str:
        row = await hunt_svc.create(db, objective="Hunt the lead", started_by="t")
        report = {"findings": [], "narrative": "The activity is benign.", "assessment": "benign"}
        await hunt_svc.finalize(db, row.id, status="complete", report=report)
        return str(row.id)

    hunt_id = str(_write(client, hunt))
    _seed_lead(client, hours=8, status="open")
    newest = _seed_lead(
        client, hours=1, status="dismissed", dismissed_reason="hunt_clean", hunt_id=hunt_id
    )
    got = _entity(client, _USER, type="user")["summary"]["newestLead"]
    listed = client.get("/api/v1/leads", params={"status": "all", "entity": _USER}).json()[0]
    assert got["id"] == newest == listed["id"]
    assert got["status"] == "dismissed"
    assert got["dismissed_reason"] == "hunt_clean"
    assert got["hunt_outcome"]
    # The row of the Leads list states the same state and the same result.
    for name in ("hunt_status", "hunt_outcome", "closed_by_hunt_verdicts"):
        assert got[name] == listed[name]
    assert got["campaign_id"] is None


def _seed_judged_lead(client: TestClient, verdict: str) -> tuple[str, str]:
    """A closed lead, its hunt with one threat finding, and the investigation of the finding."""

    async def hunt(db: Any) -> str:
        row = await hunt_svc.create(db, objective="Hunt the lead", started_by="t")
        finding = {"title": "Suspect activity", "detail": "5 records.", "severity": "medium"}
        finding |= {"category": "threat", "hosts": [_INTERNAL]}
        plan = {"0": {"state": hunt_svc.LINK_QUEUED}}
        report = {"findings": [finding], "narrative": "Suspect activity."}
        await hunt_svc.finalize(db, row.id, status="complete", report=report, finding_plan=plan)
        return str(row.id)

    hunt_id = str(_write(client, hunt))
    _seed_lead(client, hours=5, status="promoted", hunt_id=hunt_id)
    older = _seed_finding_run(client, hunt_id, verdict, hours=3)
    _link(client, hunt_id, older, hunt_svc.LINK_ENDED)
    return hunt_id, older


def _link(client: TestClient, hunt_id: str, inv_id: str, state: str) -> None:
    async def work(db: Any) -> None:
        await hunt_svc.set_finding_link(db, hunt_id, 0, state, investigation_id=inv_id)

    _write(client, work)


def _newest_lead(client: TestClient) -> dict[str, Any]:
    return _entity(client, _USER, type="user")["summary"]["newestLead"]  # type: ignore[no-any-return]


@pytest.mark.parametrize("status", ["error", "cancelled", "interrupted"])
@pytest.mark.parametrize(
    ("verdict", "outcome"),
    [
        ("needs_more_info", "not_confirmed"),
        ("false_positive", "no_threat_confirmed"),
        ("true_positive", "threats_confirmed"),
    ],
)
def test_a_failed_new_investigation_keeps_the_result_of_the_lead_hunt(
    client: TestClient, status: str, verdict: str, outcome: str
) -> None:
    # Review 3: the line changed from "did not confirm a threat" to "found a
    # threat", and the older investigation still stood.
    hunt_id, _older = _seed_judged_lead(client, verdict)
    before = _newest_lead(client)
    assert before["hunt_outcome"] == outcome
    newer = _seed_finding_run(client, hunt_id, verdict, hours=1)
    _set_run(client, newer, status=status, verdict=None)
    _link(client, hunt_id, newer, hunt_svc.LINK_INVESTIGATING)
    assert _newest_lead(client) == before
    # The Leads list and the hunt page read the same result.
    listed = client.get("/api/v1/leads", params={"status": "all", "entity": _USER}).json()[0]
    assert listed["hunt_outcome_label"] == before["hunt_outcome_label"]
    hunt = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert hunt["outcome_label"] == before["hunt_outcome_label"]


@pytest.mark.parametrize(
    "fields",
    [{"status": "running", "verdict": None}, {"is_fallback": True}],
    ids=["in progress", "pipeline error"],
)
def test_a_lead_hunt_whose_finding_lost_its_verdict_states_the_count(
    client: TestClient, fields: dict[str, Any]
) -> None:
    # Needs you lets both replace the older investigation, so the finding has
    # no verdict, and the page has to say so beside the claim of the hunt.
    hunt_id, _older = _seed_judged_lead(client, "needs_more_info")
    assert _newest_lead(client)["findings_without_verdict"] == 0
    newer = _seed_finding_run(client, hunt_id, "needs_more_info", hours=1)
    _set_run(client, newer, **fields)
    _link(client, hunt_id, newer, hunt_svc.LINK_INVESTIGATING)
    got = _newest_lead(client)
    assert (got["hunt_outcome"], got["findings_without_verdict"]) == ("threats", 1)


def test_a_failed_investigation_of_another_finding_takes_no_verdict(client: TestClient) -> None:
    # NEGATIVE CONTROL: the older investigation is of another finding.
    hunt_id, older = _seed_judged_lead(client, "needs_more_info")
    _set_run(client, older, finding_ordinal=1)
    newer = _seed_finding_run(client, hunt_id, "needs_more_info", hours=1)
    _set_run(client, newer, status="error", verdict=None)
    _link(client, hunt_id, newer, hunt_svc.LINK_INVESTIGATING)
    got = _newest_lead(client)
    assert (got["hunt_outcome"], got["findings_without_verdict"]) == ("threats", 1)


def test_a_value_with_no_record_has_no_newest_record(client: TestClient) -> None:
    # NEGATIVE CONTROL of the two fields.
    summary = _entity(client, "svc-nobody", type="user")["summary"]
    assert summary["newestObservation"] is None
    assert summary["newestLead"] is None


# --- T-55: the words of an interrupted hunt ----------------------------------


def test_an_interrupted_hunt_names_the_button(client: TestClient) -> None:
    async def work(db: Any) -> str:
        hunt = await hunt_svc.create(db, objective="o", started_by="t")
        await hunt_svc.reap_stale_running(db, older_than_minutes=None, status="interrupted")
        await db.refresh(hunt)
        return str(hunt.narrative)

    assert _write(client, work) == (
        "A service restart interrupted the hunt before it finished. Hunt again."
    )
