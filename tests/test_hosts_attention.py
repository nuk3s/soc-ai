"""The Hosts list sorts on the value that the cell shows, and has an attention order.

Lab round 2026-11-22, WI3. The server sorted on the stored last seen of the
sweep, and the cell printed the newer of a grid read and the stored value, so
"16h ago" stood above "now" (study 2026-11-22, C14). The last seen sort now
reads the newest grid event of each machine, and the row states the source of
the value. The ``attention`` sort orders the true positives that wait, the open
leads, the campaigns that wait, the departures of 7 days and the other
campaigns. The Findings cell mixed a count of 7 days with a count at any age
(C15), and the row now sends each count with its window.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings

from tests.test_hosts_api import _NOW, _client, _keys, _list, _seed, _seed_findings, _seen_at


@pytest.fixture
def estate(settings_kratos: Settings) -> Iterator[TestClient]:
    """The estate of the hosts API tests."""
    for client in _client(settings_kratos):
        _seed(client)
        yield client


_PROXY_IPS = ("10.40.0.119", "10.41.99.1", "10.42.1.5")


def _grid(newest: dict[str, datetime]) -> Any:
    """The answer of the grid read: the newest connection record of each address."""
    from soc_ai.so_client.elastic import EsSearchResult

    return EsSearchResult(
        total=0,
        took_ms=1,
        aggregations={
            "by_ip": {
                "buckets": {
                    ip: {"newest": {"value": 1.0, "value_as_string": at.isoformat() + "Z"}}
                    for ip, at in newest.items()
                }
            }
        },
    )


def _stale_proxy(client: TestClient) -> None:
    """The last sweep saw the proxy two days back, and the other machines an hour back."""
    for ip in _PROXY_IPS:
        _seen_at(client, ip, _NOW - timedelta(days=2))


# ---------------------------------------------------------------------------
# The last seen sort
# ---------------------------------------------------------------------------


def test_the_last_seen_sort_reads_the_value_that_the_cell_shows(estate: TestClient) -> None:
    _stale_proxy(estate)
    live = _NOW - timedelta(minutes=2)
    with patch(
        "soc_ai.so_client.elastic.ElasticClient.search",
        AsyncMock(return_value=_grid({"10.42.1.5": live})),
    ) as search:
        body = _list(estate, activity="all")
    assert body["last_seen_source"] == "grid"
    assert search.await_count == 1
    # The proxy talked 2 minutes back. The sweep saw it 2 days back.
    assert _keys(body)[0] == "agent:a-proxy"
    proxy = body["rows"][0]
    assert proxy["last_seen_from"] == "grid"
    sent = datetime.fromisoformat(proxy["last_seen"].replace("Z", "+00:00")).replace(tzinfo=None)
    assert abs(sent - live) < timedelta(seconds=1)
    others = [row for row in body["rows"] if row["key"] != "agent:a-proxy"]
    assert {row["last_seen_from"] for row in others} == {"sweep"}


def test_the_sort_reads_the_sweep_when_the_grid_is_down(estate: TestClient) -> None:
    """NEGATIVE CONTROL. The list answers from the store, and says so."""
    from elastic_transport import ConnectionError as TransportConnectionError

    _stale_proxy(estate)
    with patch(
        "soc_ai.so_client.elastic.ElasticClient.search",
        AsyncMock(side_effect=TransportConnectionError("down")),
    ):
        body = _list(estate, activity="all")
    assert body["last_seen_source"] == "sweep"
    # The sweep saw the proxy last, so the proxy is not first.
    assert _keys(body).index("agent:a-proxy") > 0
    assert {row["last_seen_from"] for row in body["rows"]} == {"sweep"}


def test_a_network_larger_than_the_read_sorts_on_the_sweep(estate: TestClient) -> None:
    with (
        patch("soc_ai.api.webui.routes_hosts._LIVE_SORT_MAX", 2),
        patch("soc_ai.so_client.elastic.ElasticClient.search", AsyncMock()) as search,
    ):
        body = _list(estate, activity="all")
    assert body["last_seen_source"] == "sweep"
    assert search.await_count == 0


def test_another_sort_reads_no_grid(estate: TestClient) -> None:
    """NEGATIVE CONTROL. Only the last seen sort pays for the grid read."""
    with patch("soc_ai.so_client.elastic.ElasticClient.search", AsyncMock()) as search:
        body = _list(estate, activity="all", sort="name")
    assert body["last_seen_source"] is None
    assert search.await_count == 0


def test_a_second_list_read_inside_a_minute_reads_no_grid(estate: TestClient) -> None:
    """The grid read took 3 s for 128 machines on production, on each load of the list."""
    _stale_proxy(estate)
    live = _NOW - timedelta(minutes=2)
    with patch(
        "soc_ai.so_client.elastic.ElasticClient.search",
        AsyncMock(return_value=_grid({"10.42.1.5": live})),
    ) as search:
        first = _list(estate, activity="all")
        second = _list(estate, activity="all")
    assert search.await_count == 1
    assert second["last_seen_source"] == "grid"
    assert _keys(second) == _keys(first)
    assert second["rows"][0]["key"] == "agent:a-proxy"
    assert second["rows"][0]["last_seen_from"] == "grid"


def test_the_kept_grid_read_ends_after_its_term(estate: TestClient) -> None:
    """NEGATIVE CONTROL. An answer past its term is not served."""
    live = _NOW - timedelta(minutes=2)
    with patch(
        "soc_ai.so_client.elastic.ElasticClient.search",
        AsyncMock(return_value=_grid({"10.42.1.5": live})),
    ) as search:
        _list(estate, activity="all")
        with patch("soc_ai.api.webui.routes_hosts._LIVE_SORT_TTL_S", -1.0):
            _list(estate, activity="all")
    assert search.await_count == 2


def test_a_failed_grid_read_keeps_nothing(estate: TestClient) -> None:
    """NEGATIVE CONTROL. After a grid error the next read asks the grid again."""
    from elastic_transport import ConnectionError as TransportConnectionError

    _stale_proxy(estate)
    with patch(
        "soc_ai.so_client.elastic.ElasticClient.search",
        AsyncMock(side_effect=TransportConnectionError("down")),
    ):
        down = _list(estate, activity="all")
    assert down["last_seen_source"] == "sweep"
    live = _NOW - timedelta(minutes=2)
    with patch(
        "soc_ai.so_client.elastic.ElasticClient.search",
        AsyncMock(return_value=_grid({"10.42.1.5": live})),
    ) as search:
        up = _list(estate, activity="all")
    assert up["last_seen_source"] == "grid"
    assert search.await_count == 1
    assert up["rows"][0]["key"] == "agent:a-proxy"


# ---------------------------------------------------------------------------
# The attention order and the counts with their windows
# ---------------------------------------------------------------------------


def _seed_attention(client: TestClient) -> None:
    """A departure on 10.60.0.9, an active campaign on 10.60.0.10, and the findings seed."""
    from soc_ai.store.models import Campaign, CampaignParty, EntityObservation

    _seed_findings(client)

    async def _run() -> None:
        maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
        async with maker() as db:
            now = datetime.now(UTC).replace(tzinfo=None)
            for ip, shadow, age in (
                ("10.60.0.9", False, timedelta(hours=3)),
                # Negative controls: a shadow departure and an old one do not count.
                ("10.50.1.135", True, timedelta(hours=3)),
                ("10.50.1.135", False, timedelta(days=12)),
            ):
                db.add(
                    EntityObservation(
                        entity_kind="host",
                        entity_key=ip,
                        kind="novel_destination",
                        spec_id="prior-novel-destination",
                        fingerprint=f"dep-{ip}-{shadow}-{age}",
                        birth_weight=0.5,
                        born_at=now - age,
                        first_seen_at=now - age,
                        source="profile",
                        shadow=shadow,
                    )
                )
            row = Campaign(
                status="active",
                seed_run_id="seed-run",
                title="Authorized test from mainsrv",
                bottom_line="An actor sent exploit requests.",
                stage="access",
                first_event=now - timedelta(hours=5),
                last_event=now - timedelta(hours=2),
                member_count=1,
                detail={},
                built_at=now,
                events={"source": "grid"},
            )
            db.add(row)
            await db.flush()
            db.add(
                CampaignParty(
                    campaign_id=row.id,
                    machine_key="ip:10.60.0.10",
                    role="target",
                    addresses=[],
                    member_runs=1,
                    beyond=False,
                )
            )
            await db.commit()

    asyncio.run(_run())


def _rows(client: TestClient, **params: Any) -> dict[str, dict[str, Any]]:
    return {row["key"]: row for row in _list(client, activity="all", **params)["rows"]}


def test_each_count_of_the_row_states_its_window(estate: TestClient) -> None:
    _seed_attention(estate)
    rows = _rows(estate, sort="name")
    proxy, nexus = rows["agent:a-proxy"], rows["agent:a-nexus"]
    assert proxy["true_positives"] == {"count": 2, "days": 7}
    assert nexus["open_leads"] == {"count": 2, "days": None}
    assert proxy["waiting"]["days"] is None
    assert rows["ip:10.60.0.9"]["departures"] == {"count": 1, "days": 7}
    assert rows["mac:02:00:5e:10:00:27"]["departures"] == {"count": 0, "days": 7}
    campaign = rows["ip:10.60.0.10"]["campaign"]
    assert campaign["title"] == "Authorized test from mainsrv"
    assert campaign["href"] == f"/campaigns/{campaign['id']}"
    # The party role of the machine, as the campaign page reads it (objects-10).
    assert campaign["role"] == "target"
    assert rows["agent:a-proxy"]["campaign"] is None
    # The old field keeps its shape for an older console.
    assert proxy["findings"] == {"confirmed": 2, "open_leads": 0, "days": 7}


def test_the_attention_order(estate: TestClient) -> None:
    _seed_attention(estate)
    body = _list(estate, activity="all", sort="attention")
    assert (body["sort"], body["dir"]) == ("attention", "desc")
    keys = _keys(body)
    rows = {row["key"]: row for row in body["rows"]}
    # The true positives that wait come first, then the open leads, then the
    # campaign that waits, then the departure (E-25). The machine with none of
    # them is last.
    assert rows["agent:a-proxy"]["waiting"]["count"] > 0
    assert keys == [
        "agent:a-proxy",
        "agent:a-nexus",
        "ip:10.60.0.10",
        "ip:10.60.0.9",
        "mac:02:00:5e:10:00:27",
    ]


def test_a_decided_true_positive_does_not_wait(estate: TestClient) -> None:
    """NEGATIVE CONTROL. The waiting count reads the rule of Needs you."""
    with patch("soc_ai.api.webui.routes_meta.request_needs_you_runs", AsyncMock(return_value={})):
        _seed_attention(estate)
        rows = _rows(estate, sort="attention")
    assert rows["agent:a-proxy"]["waiting"]["count"] == 0
    assert rows["agent:a-proxy"]["true_positives"]["count"] == 2


# ---------------------------------------------------------------------------
# The quiet filter keeps a machine with work
# ---------------------------------------------------------------------------

_QUIET_KEY = "ip:10.60.0.9"


def _work_on_quiet(client: TestClient, work: str) -> None:
    """One piece of work on the quiet machine 10.60.0.9, which has no events."""
    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.models import Campaign, CampaignParty, Lead
    from sqlalchemy import delete

    async def _run() -> None:
        maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
        async with maker() as db:
            now = datetime.now(UTC).replace(tzinfo=None)
            if work in ("open_lead", "hunting_lead", "dismissed_lead"):
                status = {"open_lead": "open", "hunting_lead": "hunting"}.get(work, "dismissed")
                db.add(Lead(status=status, entities_json=[["host", "10.60.0.9"]]))
            elif work == "waiting":
                inv = await inv_svc.create(
                    db,
                    alert_es_id="doc-quiet-tp",
                    started_by="system",
                    src_ip="203.0.113.9",
                    dest_ip="10.60.0.9",
                )
                await inv_svc.finalize(
                    db, inv.id, status="complete", verdict="true_positive", confidence=0.9
                )
                # The verdict forms a lead on the machine. The test deletes
                # it, so the true positive that waits holds the machine alone.
                await db.execute(delete(Lead))
            else:
                row = Campaign(
                    status="active" if work == "campaign" else "withdrawn",
                    seed_run_id="seed-quiet",
                    title="Exploit requests to the quiet machine",
                    bottom_line="An actor sent exploit requests.",
                    stage="access",
                    first_event=now - timedelta(hours=5),
                    last_event=now - timedelta(hours=2),
                    member_count=1,
                    detail={},
                    built_at=now,
                    events={"source": "grid"},
                )
                db.add(row)
                await db.flush()
                db.add(
                    CampaignParty(
                        campaign_id=row.id,
                        machine_key=_QUIET_KEY,
                        role="target",
                        addresses=[],
                        member_runs=1,
                        beyond=False,
                    )
                )
            await db.commit()

    asyncio.run(_run())


@pytest.mark.parametrize("work", ["waiting", "open_lead", "hunting_lead", "campaign"])
def test_the_quiet_filter_keeps_a_machine_with_work(estate: TestClient, work: str) -> None:
    """Walk 2026-11-23, O2: the default list hid a machine with an open lead.

    The machine also held a campaign and a true positive that waits. It ranked
    fourth in the attention order of all machines, and the default list
    called it quiet.
    """
    assert _QUIET_KEY not in _keys(_list(estate))
    _work_on_quiet(estate, work)

    body = _list(estate, sort="attention")
    assert _QUIET_KEY in _keys(body)
    row = next(r for r in body["rows"] if r["key"] == _QUIET_KEY)
    assert row["events"] == 0
    held = row["waiting"]["count"] + row["open_leads"]["count"] + int(row["campaign"] is not None)
    assert held == 1
    # The header menus count under the activity of the list, so they count
    # the machine too.
    summary = estate.get("/api/v1/hosts/summary", params={"activity": "active"}).json()
    assert summary["machines"] == body["total"] == 5


@pytest.mark.parametrize(
    "work", ["dismissed_lead", "withdrawn_campaign", "departure", "decided_true_positive"]
)
def test_a_quiet_machine_with_no_open_work_stays_hidden(estate: TestClient, work: str) -> None:
    """NEGATIVE CONTROL: a closed lead, a withdrawn campaign, a departure and a
    true positive with a decision are no work."""
    decided = patch(
        "soc_ai.api.webui.routes_meta.request_needs_you_runs", AsyncMock(return_value={})
    )
    with decided if work == "decided_true_positive" else contextlib.nullcontext():
        if work == "departure":
            _seed_attention(estate)
            assert _rows(estate)[_QUIET_KEY]["departures"]["count"] == 1
        elif work == "decided_true_positive":
            _work_on_quiet(estate, "waiting")
            assert _rows(estate)[_QUIET_KEY]["true_positives"]["count"] == 1
        else:
            _work_on_quiet(estate, work)

        body = _list(estate, sort="attention")
        assert _QUIET_KEY not in _keys(body)
        summary = estate.get("/api/v1/hosts/summary", params={"activity": "active"}).json()
        assert summary["machines"] == body["total"] == 4
    # The full list still holds the machine.
    assert _QUIET_KEY in _keys(_list(estate, activity="all"))


# ---------------------------------------------------------------------------
# The leads that wait on a decision (walk 2026-12-06, objects-w1)
# ---------------------------------------------------------------------------


def _leads_on_quiet(client: TestClient, *, auto_hunt: bool) -> None:
    """Four open leads on 10.60.0.9, and one of them waits on a decision."""
    from soc_ai.store.models import Hunt, Lead

    app = client.app
    app.state.settings = app.state.settings.model_copy(  # type: ignore[attr-defined]
        update={"lead_auto_hunt": auto_hunt}
    )

    async def _run() -> None:
        maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
        async with maker() as db:
            entities = [["host", "10.60.0.9"]]
            done = Lead(status="hunting", entities_json=entities)
            running = Lead(status="hunting", entities_json=entities)
            db.add_all([done, running])
            await db.flush()
            finished = Hunt(
                id="h-done", objective="o", kind="triggered", status="complete", lead_id=done.id
            )
            busy = Hunt(
                id="h-busy", objective="o", kind="triggered", status="running", lead_id=running.id
            )
            db.add_all([finished, busy])
            await db.flush()
            done.hunt_id, running.hunt_id = finished.id, busy.id
            # A new lead with no hunt waits on the loop while auto-hunt is on.
            # A shadow lead is left to the analyst, so this lead is live.
            db.add(Lead(status="open", entities_json=entities, shadow=False))
            # NEGATIVE CONTROL: a closed lead is no open lead and does not wait.
            db.add(Lead(status="dismissed", entities_json=entities))
            await db.commit()

    asyncio.run(_run())


def test_the_row_counts_the_leads_that_wait_by_the_rule_of_needs_you(estate: TestClient) -> None:
    _leads_on_quiet(estate, auto_hunt=True)
    row = _rows(estate)[_QUIET_KEY]
    # The finished hunt waits. The running hunt and the new lead wait on soc-ai.
    assert row["open_leads"]["count"] == 3
    assert row["leads_waiting"] == {"count": 1, "days": None}
    assert _rows(estate)["agent:a-proxy"]["leads_waiting"]["count"] == 0


def test_with_auto_hunt_off_a_new_lead_waits_too(estate: TestClient) -> None:
    """NEGATIVE CONTROL of the setting: the count reads the live setting, as Needs you does."""
    _leads_on_quiet(estate, auto_hunt=False)
    row = _rows(estate)[_QUIET_KEY]
    assert row["open_leads"]["count"] == 3
    assert row["leads_waiting"]["count"] == 2


def _campaign_lead_on_quiet(client: TestClient, *, in_campaign: bool) -> None:
    """One lead on 10.60.0.9 whose hunt ended, held by an active campaign or not."""
    from soc_ai.store.models import Campaign, Hunt, Lead

    async def _run() -> None:
        maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
        async with maker() as db:
            now = datetime.now(UTC).replace(tzinfo=None)
            campaign = Campaign(
                status="active",
                seed_run_id="seed-held",
                title="Campaign that holds the lead",
                bottom_line="An actor sent exploit requests.",
                stage="access",
                first_event=now - timedelta(hours=2),
                last_event=now - timedelta(hours=1),
                member_count=1,
                detail={},
                built_at=now,
                events={"source": "grid"},
            )
            db.add(campaign)
            await db.flush()
            lead = Lead(
                status="hunting",
                entities_json=[["host", "10.60.0.9"]],
                campaign_id=campaign.id if in_campaign else None,
            )
            db.add(lead)
            await db.flush()
            hunt = Hunt(
                id="h-held", objective="o", kind="triggered", status="complete", lead_id=lead.id
            )
            db.add(hunt)
            await db.flush()
            lead.hunt_id = hunt.id
            await db.commit()

    asyncio.run(_run())


def test_a_lead_of_a_campaign_is_open_and_does_not_wait(estate: TestClient) -> None:
    """Skeptic round 4, objects-w1: no test held the campaign exclusion.

    A lead of a campaign waits on its campaign. Needs you lists the campaign
    and not the lead, so the row counts the lead as open and not as waiting.
    """
    _campaign_lead_on_quiet(estate, in_campaign=True)
    row = _rows(estate)[_QUIET_KEY]
    assert row["open_leads"]["count"] == 1
    assert row["leads_waiting"]["count"] == 0


def test_the_same_lead_with_no_campaign_waits(estate: TestClient) -> None:
    """NEGATIVE CONTROL: the same lead outside a campaign waits on a decision."""
    _campaign_lead_on_quiet(estate, in_campaign=False)
    row = _rows(estate)[_QUIET_KEY]
    assert row["open_leads"]["count"] == 1
    assert row["leads_waiting"]["count"] == 1


# ---------------------------------------------------------------------------
# A campaign that waits comes before a newer decided one (objects-r2)
# ---------------------------------------------------------------------------


def test_a_campaign_that_waits_comes_before_a_newer_decided_one(estate: TestClient) -> None:
    from soc_ai.store.models import Campaign, CampaignParty

    async def _run() -> None:
        maker = estate.app.state.db_sessionmaker  # type: ignore[attr-defined]
        async with maker() as db:
            now = datetime.now(UTC).replace(tzinfo=None)
            for title, decision, age in (
                # NEGATIVE CONTROL of the tie-breaker: an older one that waits
                # too. It goes in first, so a key with no last event, which
                # keeps the first party row, picks it (skeptic round 4,
                # objects-r2).
                ("Oldest campaign that waits", None, timedelta(hours=20)),
                ("Older campaign that waits", None, timedelta(hours=9)),
                ("Newer campaign with a decision", "authorized", timedelta(hours=1)),
            ):
                row = Campaign(
                    status="active",
                    seed_run_id=f"seed-{title}",
                    title=title,
                    bottom_line="An actor sent exploit requests.",
                    stage="access",
                    first_event=now - age - timedelta(hours=1),
                    last_event=now - age,
                    member_count=1,
                    detail={},
                    built_at=now,
                    events={"source": "grid"},
                    decision=decision,
                )
                db.add(row)
                await db.flush()
                db.add(
                    CampaignParty(
                        campaign_id=row.id,
                        machine_key=_QUIET_KEY,
                        role="target",
                        addresses=[],
                        member_runs=1,
                        beyond=False,
                    )
                )
            await db.commit()

    asyncio.run(_run())
    campaign = _rows(estate)[_QUIET_KEY]["campaign"]
    assert campaign["title"] == "Older campaign that waits"
    assert campaign["decision"] is None


# ---------------------------------------------------------------------------
# A campaign that waits on a true positive that names a machine with no party
# row (walk 3, objects-x3)
# ---------------------------------------------------------------------------


def _named_by_campaign(
    client: TestClient, *, decision: str | None, differs: bool, dest_ip: str = "10.60.0.9"
) -> str:
    """A true positive on 10.60.0.9 in a campaign where 10.60.0.9 is no party.

    Returns the id of the true positive.
    """
    from soc_ai.store import investigations as inv_svc
    from soc_ai.store.models import Campaign, CampaignMember, CampaignParty, Lead
    from sqlalchemy import delete

    async def _run() -> None:
        maker = client.app.state.db_sessionmaker  # type: ignore[attr-defined]
        async with maker() as db:
            now = datetime.now(UTC).replace(tzinfo=None)
            inv = await inv_svc.create(
                db,
                alert_es_id=f"doc-named-tp-{dest_ip}",
                started_by="system",
                src_ip="203.0.113.9",
                dest_ip=dest_ip,
            )
            await inv_svc.finalize(
                db, inv.id, status="complete", verdict="true_positive", confidence=0.9
            )
            await db.execute(delete(Lead))
            row = Campaign(
                status="active",
                seed_run_id=f"seed-named-{dest_ip}",
                title="Exploit requests to another machine",
                bottom_line="An actor sent exploit requests.",
                stage="access",
                first_event=now - timedelta(hours=5),
                last_event=now - timedelta(hours=2),
                member_count=1,
                detail={},
                built_at=now,
                events={"source": "grid"},
                decision=decision,
            )
            db.add(row)
            await db.flush()
            db.add(
                CampaignParty(
                    campaign_id=row.id,
                    machine_key="ip:10.60.0.10",
                    role="target",
                    addresses=[],
                    member_runs=1,
                    beyond=False,
                )
            )
            db.add(
                CampaignMember(
                    campaign_id=row.id,
                    run_id=inv.id,
                    link="pair",
                    evidence={},
                    direction="forward",
                    verdict_differs=differs,
                )
            )
            await db.commit()
            return str(inv.id)

    return asyncio.run(_run())


def test_a_machine_named_by_a_campaign_that_waits_shows_the_campaign(estate: TestClient) -> None:
    """The host page said that the campaign waits, and the Hosts row named no campaign."""
    _named_by_campaign(estate, decision=None, differs=False)
    rows = _rows(estate)
    campaign = rows[_QUIET_KEY]["campaign"]
    assert campaign is not None
    assert campaign["title"] == "Exploit requests to another machine"
    assert campaign["role"] == "named"
    assert campaign["decision"] is None
    # The party keeps its party role.
    assert rows["ip:10.60.0.10"]["campaign"]["role"] == "target"
    # The campaign holds the true positive, so the row does not count it as
    # a true positive that waits on its own: the rule of Needs you.
    assert rows[_QUIET_KEY]["waiting"]["count"] == 0


@pytest.mark.parametrize(("decision", "differs"), [("closed", False), (None, True)])
def test_a_decided_campaign_or_a_differing_verdict_names_no_campaign(
    estate: TestClient, decision: str | None, differs: bool
) -> None:
    """NEGATIVE CONTROL: a campaign with a decision in force, and a member whose
    verdict differs, hold nothing that waits on the campaign."""
    _named_by_campaign(estate, decision=decision, differs=differs)
    assert _rows(estate)[_QUIET_KEY]["campaign"] is None


def _count_splits(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Record the run ids of each call of threat_parts.split."""
    from soc_ai.campaigns import threat_parts

    calls: list[list[str]] = []
    real = threat_parts.split

    async def counted(db: Any, run_ids: Any, *, state: Any = None) -> Any:
        ids = [str(i) for i in run_ids]
        calls.append(ids)
        return await real(db, ids, state=state)

    monkeypatch.setattr(threat_parts, "split", counted)
    return calls


def test_a_campaign_that_names_no_listed_machine_makes_no_split(
    estate: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The split loaded every member of every campaign that waits on each list
    read, also when no member named a machine on screen (pre-deploy review
    2026-12-06, named-read-cost)."""
    run_id = _named_by_campaign(estate, decision=None, differs=False, dest_ip="198.51.100.77")
    calls = _count_splits(monkeypatch)
    rows = _rows(estate)
    assert "ip:198.51.100.77" not in rows
    assert [ids for ids in calls if run_id in ids] == []
    assert calls == []
    assert rows[_QUIET_KEY]["campaign"] is None


def test_a_campaign_that_names_a_listed_machine_splits_only_that_run(
    estate: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """NEGATIVE CONTROL: a member that names a listed machine goes to the split,
    alone, and the row names the campaign."""
    _named_by_campaign(estate, decision=None, differs=False, dest_ip="198.51.100.77")
    run_id = _named_by_campaign(estate, decision=None, differs=False)
    calls = _count_splits(monkeypatch)
    rows = _rows(estate)
    assert calls == [[run_id]]
    assert rows[_QUIET_KEY]["campaign"]["role"] == "named"
