"""The hunt facts that the console prints, and the words of an observation.

Findings HHC-09, HHC-10, HHC-15, HHC-18, HHC-27, HHC-32, HHC-34, HHC-52 and
NY-28 of the visual dogfood of 1.6.2.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.agent.hunt import HuntReport
from soc_ai.api import hunt_runner
from soc_ai.api.webui import routes_hunts
from soc_ai.config import Settings
from soc_ai.hunting.wording import reword_legacy_summary, statistic_sentence
from soc_ai.main import create_app
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import EntityObservation, HuntEvent, Lead

from tests.test_p162_chat_panel import GRID_DOWN, _log, _Run, _turn

_ANALYTIC = "prior-server-internet-nonweb-novel-port"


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


def _threat(title: str, hosts: list[str], **more: Any) -> dict[str, Any]:
    return {
        "title": title,
        "detail": "The host connects to a rare address.",
        "severity": "high",
        "category": "threat",
        "hosts": hosts,
        "citations": [],
        **more,
    }


def _gap(title: str, hosts: list[str]) -> dict[str, Any]:
    return _threat(title, hosts, category="visibility_gap")


async def _hunt(db: Any, *, report: dict[str, Any] | None = None, **more: Any) -> str:
    lead_id = more.pop("lead_id", None)
    hunt = await hunt_svc.create(db, objective="hunt for beacons", started_by="admin")
    hunt.lead_id = lead_id
    await hunt_svc.finalize(
        db,
        hunt.id,
        status=more.pop("status", "complete"),
        narrative=more.pop("narrative", "The hunt read the data."),
        report=report,
    )
    return str(hunt.id)


# ── HHC-15: the words of an observation ─────────────────────────────────────


@pytest.mark.parametrize(
    ("stored", "read"),
    [
        (
            "new outbound port for this host: 4443. 48 documents in the last 24 h. "
            "None of the 107 profiled hosts holds it. The baseline holds 2 values over 21 days.",
            "New outbound port for this host: 4443. 48 events in the last 24 h. "
            "None of the 107 profiled hosts holds it. The baseline holds 2 values over 21 days.",
        ),
        (
            "new DNS name for this host: a.example.test. 1 document in the last 6 h.",
            "New DNS name for this host: a.example.test. 1 event in the last 6 h.",
        ),
        (
            "The endpoint log of HOST-A fell to 1 document in 3 hours. The baseline expects 412 "
            "in those hours. The network log of HOST-A held 90 documents against an expected 88.",
            "The endpoint log of HOST-A fell to 1 event in 3 hours. The baseline expects 412 "
            "in those hours. The network log of HOST-A held 90 events against an expected 88.",
        ),
        # A catalog row, with the count at its end, and with quoted fields after it.
        (
            "A ticket request names an account: AS-REP roasting: svc.example (1 document)",
            "A ticket request names an account: AS-REP roasting: svc.example (1 event)",
        ),
        ("Beacon: host-a.example.test (1 documents)", "Beacon: host-a.example.test (1 event)"),
        (
            "A group gains a user: Print Admins (4 documents). group: Admins (2 documents); by: a.",
            "A group gains a user: Print Admins (4 events). group: Admins (2 documents); by: a.",
        ),
        (
            "A DNS query names a tunnel: 2001:db8::7 (12 documents).",
            "A DNS query names a tunnel: 2001:db8::7 (12 events).",
        ),
    ],
)
def test_a_stored_summary_counts_events(stored: str, read: str) -> None:
    assert reword_legacy_summary(stored, source="catalog") == read
    # A second read changes nothing.
    assert reword_legacy_summary(read) == read


@pytest.mark.parametrize(
    "text",
    [
        "The user opened 3 documents on the file share.",
        "The user opened a file share (3 documents)",
        "Large copy (3 documents): true positive at 0.92",
        # A title with a colon before the count. The count can be of files.
        "Exfil: a large copy (3 documents)",
        "Exfil: a large copy (3 documents). It left the network.",
        "The user opened 3 documents in the last 24 h.",
    ],
)
def test_a_text_of_another_writer_keeps_its_word(text: str) -> None:
    """Negative control: only the count sentences of the sweeps are mapped."""
    assert reword_legacy_summary(text) == text
    assert reword_legacy_summary(text, source="hunt") == text


@pytest.mark.parametrize("source", ["hunt", "alert"])
def test_a_title_in_the_form_of_a_catalog_row_keeps_its_word(source: str) -> None:
    """The source tells the writer where the text alone does not."""
    title = "Exfil: archive.zip (3 documents)"
    assert reword_legacy_summary(title, source=source) == title
    assert reword_legacy_summary(title, source="catalog") == "Exfil: archive.zip (3 events)"


def test_a_catalog_row_with_no_source_counts_events() -> None:
    """The objective of a lead hunt names no source, and the scope is one word."""
    stored = "Directory replication: DCSync: svc.example (4 documents)"
    assert reword_legacy_summary(stored) == stored.replace("documents", "events")


@pytest.mark.parametrize(
    ("stored", "read"),
    [
        # The scope holds a space, so the count word stays with no source.
        (
            "A group gains a user: Domain Admins (1 documents)",
            "A group gains a user: Domain Admins (1 document)",
        ),
        (
            "A group gains a user: Domain Admins (1 documents). by: a.",
            "A group gains a user: Domain Admins (1 document). by: a.",
        ),
        ("Beacon: host-a.example.test (1 documents)", "Beacon: host-a.example.test (1 event)"),
        # Negative control: the other counts are plural already.
        (
            "A group gains a user: Domain Admins (11 documents)",
            "A group gains a user: Domain Admins (11 documents)",
        ),
    ],
)
def test_a_count_of_one_is_singular_with_no_source(stored: str, read: str) -> None:
    """An older catalog build wrote "(1 documents)"."""
    assert reword_legacy_summary(stored) == read
    assert reword_legacy_summary(read) == read


@pytest.mark.parametrize("source", ["hunt", "alert"])
def test_a_title_of_another_writer_keeps_its_count_of_one(source: str) -> None:
    """Negative control: a finding title and a rule name keep each letter."""
    title = "Exfil: a large copy (1 documents)"
    assert reword_legacy_summary(title, source=source) == title


def test_the_lead_routes_keep_the_title_of_a_hunt_finding(client: TestClient) -> None:
    """Both lead reads name the source, so a finding title keeps its words."""
    title = "Exfil: archive.zip (3 documents)"

    async def seed() -> int:
        now = datetime.now(UTC).replace(tzinfo=None)
        async with client.app.state.db_sessionmaker() as db:
            lead = Lead(status="open", entities_json=[["host", "192.0.2.41"]], kinds_json=["hunt"])
            db.add(lead)
            await db.flush()
            for source, spec in (("hunt", "hunt"), ("catalog", "a-spec")):
                db.add(
                    EntityObservation(
                        entity_kind="host",
                        entity_key="192.0.2.41",
                        kind="hunt_finding" if source == "hunt" else "catalog_match",
                        spec_id=spec,
                        fingerprint=source,
                        summary=title,
                        source=source,
                        birth_weight=0.7,
                        born_at=now,
                        lead_id=lead.id,
                    )
                )
            await db.commit()
            return int(lead.id)

    lead_id = asyncio.run(seed())
    listed = next(r for r in client.get("/api/v1/leads?status=all").json() if r["id"] == lead_id)
    for lead in (client.get(f"/api/v1/hunts/leads/{lead_id}").json(), listed):
        said = {o["source"]: o["summary"] for o in lead["observations"]}
        assert said == {"hunt": title, "catalog": "Exfil: archive.zip (3 events)"}


@pytest.mark.parametrize(
    "statistic",
    [
        "documents",
        "hour_documents",
        "estate_hosts",
        "peer_share",
        "hosts_departing",
        "plane_documents",
    ],
)
def test_a_statistic_names_no_member_and_no_document(statistic: str) -> None:
    said = statistic_sentence(statistic, 3, 2)
    assert said
    assert "member" not in said
    assert "document" not in said


def test_a_lead_observation_carries_the_title_of_its_analytic(client: TestClient) -> None:
    async def seed() -> int:
        async with client.app.state.db_sessionmaker() as db:
            lead = Lead(
                status="open",
                entities_json=[["host", "192.0.2.41"]],
                kinds_json=["novel_port"],
                shadow=False,
            )
            db.add(lead)
            await db.flush()
            born = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=1)
            for spec_id, source in ((_ANALYTIC, "profile"), ("alert", "alert")):
                db.add(
                    EntityObservation(
                        entity_kind="host",
                        entity_key="192.0.2.41",
                        kind="novel_port",
                        spec_id=spec_id,
                        fingerprint=f"fp-{spec_id}",
                        birth_weight=0.7,
                        born_at=born,
                        first_seen_at=born,
                        occurrences=1,
                        source=source,
                        lead_id=lead.id,
                    )
                )
            await db.commit()
            return int(lead.id)

    lead_id = asyncio.run(seed())
    page = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    by_spec = {o["spec_id"]: o for o in page["observations"]}
    title = by_spec[_ANALYTIC]["analytic_title"]
    assert title and title != _ANALYTIC
    # Negative control: an alert has no analytic, so it has no title.
    assert by_spec["alert"]["analytic_title"] is None


# ── HHC-32 and HHC-34: the texts of a hunt that read nothing ────────────────


def _report() -> HuntReport:
    return HuntReport(narrative="The network is quiet.", findings=[], confidence=0.8)


@pytest.mark.parametrize(
    ("n", "banner", "card"),
    [
        (
            1,
            "The one grid query failed.",
            "The one Security Onion query of this hunt failed.",
        ),
        (2, "Both grid queries failed.", "Both Security Onion queries of this hunt failed."),
        (3, "All 3 grid queries failed.", "All 3 Security Onion queries of this hunt failed."),
    ],
)
def test_an_outage_counts_its_queries_in_words(n: int, banner: str, card: str) -> None:
    out = hunt_runner._mark_grid_outage(_report(), n)
    assert f"** {banner} Nothing below rules anything out." in out.narrative
    assert out.findings[0].detail == (
        f"{card} The hunt did not confirm the objective and did not rule it out."
    )


@pytest.mark.parametrize(
    ("n", "banner", "card"),
    [
        (
            1,
            "The grid rejected the one query as invalid.",
            "The grid rejected the one Security Onion query of this hunt as invalid. "
            "The grid was reachable. The query or its arguments were bad.",
        ),
        (
            2,
            "The grid rejected both queries as invalid.",
            "The grid rejected both Security Onion queries of this hunt as invalid. "
            "The grid was reachable. The queries or their arguments were bad.",
        ),
        (
            3,
            "The grid rejected all 3 queries as invalid.",
            "The grid rejected all 3 Security Onion queries of this hunt as invalid. "
            "The grid was reachable. The queries or their arguments were bad.",
        ),
    ],
)
def test_a_rejection_counts_its_queries_in_words(n: int, banner: str, card: str) -> None:
    out = hunt_runner._mark_queries_rejected(_report(), n)
    assert f"** {banner} Nothing below rules anything out." in out.narrative
    assert out.findings[0].detail.startswith(card)


@pytest.mark.parametrize(
    "marked",
    [
        # The outage card names no press: the next step of the page names it
        # (HHC2-16). The exact text is in the test of the outage above.
        lambda: hunt_runner._mark_queries_rejected(_report(), 2),
        lambda: hunt_runner._mark_no_grid_reads(_report()),
    ],
)
def test_the_card_names_the_button_hunt_again(marked: Any) -> None:
    detail = marked().findings[0].detail
    assert "Select Hunt again" in detail
    assert "Run the hunt again" not in detail
    # The card still states that the hunt settled nothing.
    assert "did not rule it out" in detail


# ── HHC-10: the hosts of a hunt row ─────────────────────────────────────────


def test_a_hunt_row_counts_the_hosts_that_the_page_names(client: TestClient) -> None:
    async def seed() -> tuple[str, str, str]:
        async with client.app.state.db_sessionmaker() as db:
            named = await _hunt(
                db,
                report={"findings": [_gap("No proxy log", ["HOST-A"])], "affected_hosts": []},
            )
            union = await _hunt(
                db,
                report={
                    "findings": [
                        _threat("Beacon", ["HOST-A", "HOST-B"]),
                        _threat("Second beacon", ["HOST-B"]),
                        # The page charts no failed query.
                        _gap("dns-rare: could not run", ["HOST-Z"]),
                    ],
                    "affected_hosts": ["HOST-B", "HOST-C"],
                },
            )
            none = await _hunt(db, report={"findings": [], "affected_hosts": []})
            return named, union, none

    named, union, none = asyncio.run(seed())
    rows = {r["id"]: r for r in client.get("/api/v1/hunts").json()}
    assert (rows[named]["affectedHosts"], rows[named]["hostsNamed"]) == (0, 1)
    # The count of the affected hosts keeps its meaning.
    assert (rows[union]["affectedHosts"], rows[union]["hostsNamed"]) == (2, 3)
    assert rows[none]["hostsNamed"] == 0


# ── HHC-09: the person who set the verdict of a finding ─────────────────────


def test_a_finding_names_the_person_who_set_its_verdict(client: TestClient) -> None:
    async def seed() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt_id = await _hunt(
                db,
                report={"findings": [_threat("Beacon", ["HOST-A"]), _threat("Scan", ["HOST-B"])]},
            )
            for ordinal in (0, 1):
                inv = await inv_svc.create(
                    db,
                    alert_es_id=f"tel-doc-{ordinal:08d}",
                    started_by="system:hunt",
                    kind="hunt",
                    hunt_id=hunt_id,
                    finding_ordinal=ordinal,
                )
                await inv_svc.finalize(
                    db,
                    inv.id,
                    status="complete",
                    verdict="needs_more_info",
                    confidence=0.4,
                    report={"summary": "seeded"},
                )
                if ordinal == 0:
                    await inv_svc.resolve(
                        db,
                        inv.id,
                        verdict="true_positive",
                        confidence=1.0,
                        rationale="The analyst read the events.",
                        recommended_actions=None,
                        resolved_by="alice",
                        resolved_via="manual",
                    )
            return hunt_id

    page = client.get(f"/api/v1/hunts/{asyncio.run(seed())}").json()
    first, second = page["findings"]
    assert (first["verdict"], first["verdictBy"]) == ("true_positive", "alice")
    at = datetime.fromisoformat(first["verdictAt"])
    # The time states its zone, or a browser reads it as local time.
    assert at.utcoffset() == timedelta(0)
    assert abs(datetime.now(UTC) - at) < timedelta(minutes=5)
    # Negative control: a verdict of soc-ai names no person.
    assert second["verdict"] == "needs_more_info"
    assert (second["verdictBy"], second["verdictAt"]) == (None, None)


# ── HHC-18: the newest hunt of a lead ───────────────────────────────────────


@pytest.mark.parametrize(
    ("status", "narrative", "mark", "cause"),
    [
        ("error", None, hunt_runner._mark_grid_outage, "The hunt could not read the grid."),
        (
            "error",
            None,
            hunt_runner._mark_queries_rejected,
            "The grid rejected every query of the hunt.",
        ),
        ("error", "The data source did not answer in time.", None, None),
        ("error", None, None, "The hunt ended in an error."),
        ("cancelled", None, None, "A cancel request stopped this hunt before it finished."),
        ("interrupted", None, None, "A service restart stopped this hunt before it finished."),
        # Negative control: a hunt that finished states no cause of a stop.
        ("complete", "The network is quiet.", None, ""),
    ],
)
def test_the_newest_hunt_of_a_lead_states_why_it_stopped(
    client: TestClient, status: str, narrative: str | None, mark: Any, cause: str | None
) -> None:
    report = mark(_report(), 2) if mark is not None else None
    said = report.narrative if report is not None else narrative

    async def seed() -> int:
        async with client.app.state.db_sessionmaker() as db:
            lead = Lead(
                status="open",
                entities_json=[["host", "192.0.2.41"]],
                kinds_json=["novel_port"],
                shadow=False,
            )
            db.add(lead)
            await db.commit()
            hunt_id = await _hunt(
                db,
                lead_id=lead.id,
                status=status,
                narrative=said,
                report=report.model_dump() if report is not None else None,
            )
            await hunt_svc.append_events(
                db,
                hunt_id,
                [{"sequence": 1, "kind": "hunt_started", "payload": {"objective": "o"}}],
            )
            return int(lead.id)

    lead_id = asyncio.run(seed())
    row = next(r for r in client.get("/api/v1/leads?status=all").json() if r["id"] == lead_id)
    page = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    for newest in (row["newest_hunt"], page["newest_hunt"]):
        assert (newest["status"], newest["steps"]) == (status, 1)
        assert newest["cause"] == (cause if cause is not None else narrative)


# ── HHC-27: the failed tools of a chat answer ───────────────────────────────


@pytest.mark.parametrize(
    ("meta", "failed"),
    [
        ({"tools": ["t_query_events_oql"], "failed_tools": ["t_query_events_oql"]}, 1),
        ({"tools": ["t_query_events_oql"], "failed_tools": []}, 0),
        ({"tools": ["t_query_events_oql"]}, 0),
        ({"failed_tools": "t_query_events_oql"}, 0),
        (None, 0),
    ],
)
def test_a_chat_answer_names_its_failed_tools(meta: Any, failed: int) -> None:
    event = HuntEvent(
        hunt_id="h", sequence=1, kind="chat_assistant", payload={"content": "a", "meta": meta}
    )
    out = routes_hunts._hunt_chat_msg_out(event)
    assert out.failedTools == (["t_query_events_oql"] if failed else None)


@pytest.mark.parametrize(
    ("result", "failed"),
    [(GRID_DOWN, ["t_query_events_oql"]), ({"events": [], "total": 0}, None)],
    ids=["the grid did not answer", "the grid answered"],
)
def test_the_hunt_chat_sends_the_reads_that_failed(
    client: TestClient, result: dict[str, Any], failed: list[str] | None
) -> None:
    # The meta that the engine of the chat writes, not a value of this test.
    meta = asyncio.run(_turn(_Run("No record.", _log(("t_query_events_oql", {"q": "a"}, result)))))

    async def seed() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt_id = await _hunt(db)
            pending = await hunt_svc.create_pending_chat_assistant(db, hunt_id)
            await hunt_svc.finish_chat_assistant(
                db, pending.id, content="No record.", status="done", meta=meta
            )
            return hunt_id

    hunt_id = asyncio.run(seed())
    (message,) = client.get(f"/api/v1/hunts/{hunt_id}/chat").json()["messages"]
    assert message["tools"] == "t_query_events_oql"
    assert message["failedTools"] == failed


# ── HHC-52: the title of the first step ─────────────────────────────────────


@pytest.mark.parametrize(
    ("objective", "title"),
    [
        (
            "Does HOST-A (192.0.2.11) send data to a rare address? Read the last 7 days.",
            "Does HOST-A (192.0.2.11) send data to a rare address?",
        ),
        ("[lead 9] Investigate 192.0.2.20. The lead formed today.", "Lead 9 hunt: 192.0.2.20"),
        # Negative control: a step with no objective keeps the plain word.
        ("", "Objective"),
    ],
)
def test_the_first_step_states_the_objective(objective: str, title: str) -> None:
    (step,) = routes_hunts._build_hunt_timeline(
        [HuntEvent(hunt_id="h", sequence=1, kind="hunt_started", payload={"objective": objective})],
        "complete",
    )
    assert (step.group, step.title, step.detail) == ("Objective", title, objective)


def test_the_first_step_names_the_host_as_the_page_title_does() -> None:
    objective = "[lead 9] Investigate 192.0.2.20. The lead formed today."
    (step,) = routes_hunts._build_hunt_timeline(
        [HuntEvent(hunt_id="h", sequence=1, kind="hunt_started", payload={"objective": objective})],
        "complete",
        {"192.0.2.20": "HOST-A"},
    )
    assert (
        step.title
        == routes_hunts.objective_headline(objective, {"192.0.2.20": "HOST-A"})
        == ("Lead 9 hunt: HOST-A")
    )


# ── NY-28: the close rule ───────────────────────────────────────────────────


def test_the_close_rule_names_the_subjects_of_a_finding() -> None:
    assert routes_hunts.closed_on_verdicts_label(None) == (
        "Closed. Every threat finding of the hunt that names a machine, an address, a user or "
        "a domain has a verdict."
    )
