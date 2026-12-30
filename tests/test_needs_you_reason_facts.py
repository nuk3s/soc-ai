"""The reason of a campaign and of a lead on Needs you (decision P-08).

The row of a campaign read "2026-12-28 15:23 UTC: Action on the target, from
jump01 to fs01." The row of a lead read "No hunt read the lead, and the lead has
no decision." The testers asked for the concrete reason: what the machines did,
and what soc-ai observed. The data is synthetic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui.reason_short import MAX_CHARS, reason_short
from soc_ai.campaigns import service as campaign_svc
from soc_ai.campaigns.story import proof_machines, stage_fact
from soc_ai.demo.fixtures import load_fixtures
from soc_ai.store.auth import utcnow
from soc_ai.store.first_line import finding_ends
from soc_ai.store.models import EntityObservation, HostDossier, HostMachine, Investigation, Lead
from sqlalchemy import select

from tests.test_campaign_facts import ACTOR, TARGET, seed_hosts, seed_hunt, seed_run
from tests.test_needs_you_items_facts import _context, _do, _items, client

__all__ = ["client"]


# ── A campaign ───────────────────────────────────────────────────────────────


def _view(stage: str | None, source: str | None = "m-jump", target: str | None = "m-fs") -> Any:
    def party(key: str, name: str, role: str) -> Any:
        return SimpleNamespace(machine_key=key, name=name, addresses=(), role=role, beyond=False)

    return SimpleNamespace(
        stage=stage,
        ladder=[SimpleNamespace(stage=stage, proof_run_id="r1")] if stage else [],
        members=[
            SimpleNamespace(
                run_id="r1",
                source_key=source,
                target_key=target,
                source_address=None,
                target_address=None,
            )
        ],
        parties=[party("m-jump", "jump01", "actor"), party("m-fs", "fs01", "target")],
    )


@pytest.mark.parametrize(
    ("stage", "fact"),
    [
        ("reconnaissance", "jump01 probed fs01."),
        ("attempt", "jump01 attacked fs01, and no record shows that the attack worked."),
        ("access", "jump01 got access to fs01."),
        ("action", "jump01 ran a command, or read or wrote a file, on fs01."),
        ("movement", "jump01, a target of the attack, acted against fs01."),
        # With no stage, the most severe investigation says it (campaign_fact).
        (None, None),
    ],
)
def test_the_stage_states_what_the_machines_did(stage: str | None, fact: str | None) -> None:
    assert stage_fact(_view(stage), MAX_CHARS) == fact


def test_an_unknown_end_of_the_proof_is_the_party_of_the_campaign() -> None:
    assert stage_fact(_view("access", source=None), MAX_CHARS) == "jump01 got access to fs01."
    assert proof_machines(_view("access", source=None)) == ("fs01",)
    # NEGATIVE CONTROL: no proof names no machine.
    assert proof_machines(_view(None)) == ()


_LONG_SOURCE = "finance-app-server-01.emea.production.corp.example.com"
_LONG_TARGET = "finance-web-server-01.emea.production.corp.example.com"


def _long_view(stage: str, addresses: tuple[str, str] | None, *, proof: bool = True) -> Any:
    """A campaign between two machines whose full names pass the limit together."""
    view = _view(stage)
    for party, name, address in zip(
        view.parties, (_LONG_SOURCE * 2, _LONG_TARGET * 2), addresses or (None, None), strict=True
    ):
        party.name, party.addresses = name, (address,) if address else ()
        if address is None:
            party.machine_key = name
    (member,) = view.members
    member.source_key, member.target_key = (p.machine_key for p in view.parties)
    member.source_address, member.target_address = addresses or (None, None)
    if not proof:
        view.members = []
    return view


@pytest.mark.parametrize("proof", [True, False])
@pytest.mark.parametrize("stage", ["reconnaissance", "attempt", "access", "action", "movement"])
def test_a_stage_with_long_names_states_the_addresses(stage: str, proof: bool) -> None:
    said = stage_fact(_long_view(stage, ("192.0.2.10", "10.0.0.5"), proof=proof), MAX_CHARS)
    assert said is not None and len(said) <= 160
    assert said.startswith("192.0.2.10") and "10.0.0.5" in said and "finance" not in said


def test_a_stage_with_long_names_and_no_address_names_no_machine() -> None:
    said = stage_fact(_long_view("access", None), MAX_CHARS)
    assert said == "The source got access to the target."


def test_the_limit_of_a_stage_is_exact() -> None:
    view = _long_view("access", ("192.0.2.10", "10.0.0.5"))
    whole = f"{_LONG_SOURCE * 2} got access to {_LONG_TARGET * 2}."
    assert stage_fact(view, len(whole)) == whole
    assert stage_fact(view, len(whole) - 1) == "192.0.2.10 got access to 10.0.0.5."


def test_the_row_of_a_campaign_with_long_names_has_at_most_160_characters(
    client: TestClient,
) -> None:
    """The names are full host names of 54 characters, and the sentence had 163."""

    async def work(db: Any) -> int:
        await seed_hosts(db)
        for key, name in (("agent:a1", _LONG_SOURCE), ("ip:t1", _LONG_TARGET)):
            machine = await db.scalar(select(HostMachine).where(HostMachine.machine_key == key))
            machine.agent_name = machine.name = name
        await seed_run(
            db,
            "alert-h1",
            context=_context("alert-h1", ACTOR, TARGET, "High"),
            report={"impact": "attempted", "summary": "A periodic beacon is an active infection."},
        )
        return 0

    _do(client, work)
    # The read of the list builds the campaign.
    assert len(client.get("/api/v1/campaigns").json()["rows"]) == 1
    (item,) = [i for i in _items(client)["items"] if i["type"] == "campaign"]
    assert _LONG_SOURCE in item["title"] and _LONG_TARGET in item["title"]
    assert item["reasonShort"] == (
        f"{ACTOR} attacked {TARGET}, and no record shows that the attack worked."
    )


def _campaign(client: TestClient, summary: str, **more: Any) -> Any:
    """The campaign item of one investigation with that summary, with its new reason."""

    async def work(db: Any) -> int:
        await seed_hosts(db)
        await seed_run(
            db,
            "alert-h1",
            context=_context("alert-h1", "192.0.2.10", TARGET, "High"),
            report={"impact": "attempted", "summary": summary, **more},
        )
        return 0

    _do(client, work)
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    item = SimpleNamespace(
        type="campaign", id=str(row["id"]), reasonShort="old", reasonShortLabel="open"
    )
    asyncio.run(ny_facts.state_facts(client.app.state.db_sessionmaker, [item]))  # type: ignore[attr-defined]
    return item


def test_a_campaign_states_the_reason_of_the_investigation_that_proves_its_stage(
    client: TestClient,
) -> None:
    item = _campaign(client, "actor-a sent an exploit to web-1. The server answered 500.")
    assert (item.reasonShort, item.reasonShortLabel) == ("actor-a sent an exploit to web-1.", "why")


@pytest.mark.parametrize(
    ("summary", "more"),
    [
        # The sentence names no machine of the campaign.
        ("A periodic beacon is an active infection.", {}),
        ("actor-ab sent an exploit to web-10.", {}),
        # A person set the verdict, and the text is a note of that person.
        ("actor-a sent an exploit to web-1.", {"resolution": {"resolved_via": "manual"}}),
    ],
)
def test_control_another_sentence_gives_way_to_the_stage(
    client: TestClient, summary: str, more: dict[str, Any]
) -> None:
    assert _campaign(client, summary, **more).reasonShort == (
        "actor-a attacked web-1, and no record shows that the attack worked."
    )


_HUNT = "01JZHUNTAAAAAAAAAAAAAAAAAA"


@pytest.mark.parametrize("named", ["10.20.0.50", "10.20.0.20"])
def test_the_title_and_the_reason_of_a_campaign_agree_on_the_direction(
    client: TestClient, named: str
) -> None:
    """A hunt finding names one end of the attack of 10.20.0.50 on 10.20.0.20 (port 445).

    The title reads the parties, and the reason reads the investigation of the stage. Both
    come from the ends that the investigation of the finding stores.
    """
    attacker, victim = "10.20.0.50", "10.20.0.20"
    source, target = finding_ends(attacker, victim, [named], port=445, source_port=50321)

    async def work(db: Any) -> int:
        for address, name in ((attacker, "jump01"), (victim, "fs01")):
            machine = HostMachine(
                machine_key=f"agent:{name}", agent_name=name, primary_ip=address, address_count=1
            )
            db.add(machine)
            await db.flush()
            db.add(
                HostDossier(
                    host_key=address, ip=address, machine_id=machine.id, address_kind="agent"
                )
            )
        await seed_hunt(
            db,
            _HUNT,
            report={"findings": [{"title": "F", "category": "threat", "affected_hosts": [named]}]},
        )
        await seed_run(
            db,
            "alert-d1",
            src=attacker,
            dst=victim,
            finding=(_HUNT, 0),
            subject_ids=["alert-d1"],
            context=_context("alert-d1", attacker, victim, "High"),
            report={
                "impact": "attempted",
                "summary": "A remote service started.",
                "ends": {"source": source, "target": target},
            },
        )
        return 0

    _do(client, work)
    assert len(client.get("/api/v1/campaigns").json()["rows"]) == 1
    (item,) = [i for i in _items(client)["items"] if i["type"] == "campaign"]
    assert item["title"] == "jump01 against fs01"
    assert item["reasonShort"] == (
        "jump01 attacked fs01, and no record shows that the attack worked."
    )


def _campaign_with_no_stage(client: TestClient, *runs: dict[str, Any]) -> str:
    """The reason of a campaign that proves no stage, from its investigations in one session."""

    async def work(db: Any) -> int:
        await seed_hosts(db)
        # An investigation of a hunt finding with the impact "unknown" proves no stage.
        await seed_hunt(db, _HUNT, report={"findings": [{"title": "F", "category": "threat"}] * 3})
        for n, run in enumerate(runs):
            await seed_run(
                db,
                f"alert-n{n}",
                finding=(_HUNT, n),
                subject_ids=[f"alert-n{n}"],
                context=_context(f"alert-n{n}", "192.0.2.10", TARGET, run.get("severity", "High")),
                report={"impact": "unknown", **run["report"]},
            )
        return 0

    _do(client, work)
    (row,) = client.get("/api/v1/campaigns").json()["rows"]
    assert row["stage"] is None
    item = SimpleNamespace(
        type="campaign", id=str(row["id"]), reasonShort="old", reasonShortLabel="open"
    )
    asyncio.run(ny_facts.state_facts(client.app.state.db_sessionmaker, [item]))  # type: ignore[attr-defined]
    return str(item.reasonShort)


def test_a_campaign_with_no_stage_states_its_most_severe_true_positive(client: TestClient) -> None:
    said = _campaign_with_no_stage(
        client,
        {"severity": "Medium", "report": {"summary": "actor-a read a page of web-1. It is odd."}},
        {"severity": "High", "report": {"summary": "web-1 asked actor-a for a file. It is odd."}},
    )
    # The sentence of the investigation holds the direction, not the roles of the store.
    assert said == "web-1 asked actor-a for a file."


@pytest.mark.parametrize(
    "summary",
    [
        # No machine, a time stamp first, and a sentence that is too long for a row.
        "A periodic beacon is an active infection.",
        "2026-12-28 17:49 UTC: actor-a read a page of web-1.",
        f"actor-a read a page of web-1 {'and more ' * 20}today.",
    ],
)
def test_a_campaign_with_no_stage_and_no_usable_sentence_names_the_alert(
    client: TestClient, summary: str
) -> None:
    said = _campaign_with_no_stage(client, {"report": {"summary": summary}})
    assert said == f"The hunt found activity from 192.0.2.10 to {TARGET}."


def test_a_reason_of_a_campaign_never_starts_with_a_time(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(*_a: Any, **_k: Any) -> None:
        raise RuntimeError("store")

    monkeypatch.setattr(campaign_svc, "get_campaign", broken)
    old = "2026-12-28 17:49 UTC: Action on the target, from jump01 to fs01."
    item = SimpleNamespace(type="campaign", id="1", reasonShort=old, reasonShortLabel="why")
    asyncio.run(ny_facts.state_facts(client.app.state.db_sessionmaker, [item]))  # type: ignore[attr-defined]
    assert item.reasonShort == "Action on the target, from jump01 to fs01."


@pytest.mark.parametrize("item_type", ["campaign", "lead", "rule"])
def test_a_sentence_of_code_that_is_too_long_gives_way_to_the_detail(item_type: str) -> None:
    """The limit holds for each text that code builds. A sentence of a report has none."""
    from soc_ai.api.webui.routes_meta import _state_reason

    detail = ny_facts.LEAD_HUNTED_WHY if item_type == "lead" else "4 alerts are in it."
    item = SimpleNamespace(
        type=item_type,
        why=f"Action on the target {'a' * 160}.",
        detail=detail,
        action=ny_facts.LEAD_DECIDE_ACTION,
    )
    _state_reason(item)  # type: ignore[arg-type]
    assert len(item.reasonShort) <= 160
    assert detail.startswith(item.reasonShort)


# ── The open questions ──────────────────────────────────────────────────────


@pytest.mark.parametrize("asked", [[], ["Did the login succeed?"]])
def test_the_gate_events_of_an_older_release_mark_the_missing_evidence(
    client: TestClient, asked: list[str]
) -> None:
    """The report of that release holds no change, so only the events name the evidence."""
    gate = {
        "kind": "evidence_gate_downgrade",
        "payload": {"original_verdict": "true_positive", "capped_verdict": "needs_more_info"},
    }

    async def work(db: Any) -> tuple[str, str]:
        run_id = await seed_run(
            db,
            "alert-g1",
            verdict="needs_more_info",
            events=[gate],
            report={"open_questions": asked, "summary": "web-1 asked actor-a for a file."},
        )
        run = await db.get(Investigation, run_id)
        questions = (await ny_facts.open_questions_by_run(db, [run]))[run_id]
        # The open row keeps the missing evidence first.
        assert questions[0].startswith("A tool result that confirms") and questions[1:] == asked
        short = reason_short(
            "web-1 asked actor-a for a file.",
            verdict=run.verdict,
            report=run.report,
            questions=questions,
        )
        return short.label, short.text

    said = _do(client, work)
    assert said == (("open", asked[0]) if asked else ("why", "web-1 asked actor-a for a file."))


# ── A lead ───────────────────────────────────────────────────────────────────


def _lead(client: TestClient, observations: Sequence[dict[str, Any]]) -> str | None:
    async def work(db: Any) -> dict[int, str]:
        lead = Lead(
            status="open", entities_json=[["host", "10.1.2.3"]], kinds_json=[], formed_at=utcnow()
        )
        db.add(lead)
        await db.flush()
        for n, more in enumerate(observations):
            columns = {
                "entity_kind": "host",
                "entity_key": "10.1.2.3",
                "kind": "novel_process",
                "spec_id": f"spec-{n}",
                "fingerprint": f"print-{n}",
                "birth_weight": 0.5,
                "born_at": utcnow() - timedelta(minutes=n),
                "source": "profile",
                "lead_id": lead.id,
            }
            db.add(EntityObservation(**(columns | more)))
        await db.commit()
        return {0: (await ny_facts.lead_facts(db, [lead.id])).get(int(lead.id), "")}

    return _do(client, work)[0] or None


_ALERT = {
    "source": "alert",
    "birth_weight": 1.0,
    "summary": "ET Example: true positive at 0.92",
    "evidence_json": {"rule_name": "ET Example", "verdict": "true_positive"},
}


def test_a_lead_states_its_strongest_observation(client: TestClient) -> None:
    said = _lead(
        client,
        [
            _ALERT,
            {"summary": "ws-1 made 96 connections to 192.0.2.4 in an hour.", "birth_weight": 0.3},
            {"summary": "ws-1 ran a remote tool for the first time. It is new."},
            {
                "summary": "ws-1 took a dismissed step.",
                "birth_weight": 0.9,
                "dismissed_at": utcnow(),
            },
        ],
    )
    assert said == "ws-1 ran a remote tool for the first time. It is new."


def test_a_lead_of_an_alert_alone_states_the_alert_and_its_verdict(client: TestClient) -> None:
    assert _lead(client, [_ALERT]) == "The alert ET Example is a true positive."


def _observed(**more: Any) -> SimpleNamespace:
    columns = {"source": "profile", "kind": "off_hours", "observed_at": None, "entity_key": "ws-1"}
    empty = dict.fromkeys(("evidence_json", "statistic", "statistic_value", "baseline_value"))
    return SimpleNamespace(**(empty | columns | more))


@pytest.mark.parametrize("zone", ["UTC", "EST", "+07", "CEST", "-0330"])
def test_the_reason_of_a_lead_is_the_same_for_each_zone(zone: str) -> None:
    """The stop after "EST" read as an abbreviation, and after "+07" as the end."""
    # An older off-hours row says UTC, so the reader checks that hour against the event time.
    eight = utcnow().replace(hour=8, minute=30)
    hour = _observed(
        observed_at=eight,
        summary=f"active around 08:00 {zone}. This host is not normally active then. "
        "The sweep counted 14 events. The baseline holds 9 values over 21 days.",
    )
    assert ny_facts.observation_fact(hour) == (
        f"Active around 08:00 {zone}. This host is not normally active then."
    )
    rate = _observed(
        kind="above_baseline",
        summary=f"The connection rate on Tuesday 10:00 {zone} is 19 per hour. The baseline "
        "expects 2.5 per hour at that hour of the week. That is 7.6 times the expected rate.",
    )
    assert ny_facts.observation_fact(rate) == (
        f"The connection rate on Tuesday 10:00 {zone} is 19 per hour. "
        "The baseline expects 2.5 per hour at that hour of the week."
    )


def _novel(member: str, **more: Any) -> SimpleNamespace:
    columns = {
        "kind": "novel_consumed_port",
        "evidence_json": {"baseline": {"dimension": "consumed_ports", "member": member}},
        "statistic": "estate_hosts",
        "statistic_value": 0.0,
        "baseline_value": 107.0,
        "summary": "text that the fields replace.",
    }
    return _observed(**(columns | more))


def test_a_new_value_of_a_lead_comes_from_the_stored_fields() -> None:
    assert ny_facts.observation_fact(_novel("4443")) == (
        "New outbound port for this host: 4443. None of the 107 profiled hosts holds it."
    )
    peers = _novel("4443", kind="rare_for_peers", statistic="peer_share", statistic_value=1.0)
    assert ny_facts.observation_fact(peers) == (
        "New outbound port for this host: 4443. 1 of the 107 peers holds it."
    )
    counted = _novel("4443", statistic="documents")
    assert ny_facts.observation_fact(counted) == "New outbound port for this host: 4443."
    # The limit of 160 characters: first the count of hosts goes, then the value.
    assert ny_facts.observation_fact(_novel("p" * 120)) == (
        f"New outbound port for this host: {'p' * 120}."
    )
    assert ny_facts.observation_fact(_novel("p" * 160)) == "New outbound port for this host."


def test_the_two_sentences_of_a_lead_have_at_most_160_characters() -> None:
    first = f"ws-1 made {'a' * 88}."
    assert len(first) == 99
    fits = f"It is {'b' * 53}."
    assert len(f"{first} {fits}") == 160
    assert ny_facts.observation_fact(_observed(summary=f"{first} {fits}")) == f"{first} {fits}"
    assert ny_facts.observation_fact(_observed(summary=f"{first} It is b{fits[6:]}")) == first
    # NEGATIVE CONTROL: the quoted fields of a catalog row are no sentence.
    quoted = "A tool ran: ws-1 (2 events). threat: Trojan:Win64/Example; action: Quarantine."
    assert ny_facts.observation_fact(_observed(source="catalog", summary=quoted)) == (
        "A tool ran: ws-1 (2 events)."
    )


def test_a_lead_whose_sentences_are_too_long_states_the_next_one_or_the_type(
    client: TestClient,
) -> None:
    long = {"summary": f"ws-1 made {'a' * 200}.", "birth_weight": 0.9}
    assert _lead(client, [long, {"summary": "ws-1 ran a tool."}]) == "ws-1 ran a tool."


def test_the_type_stands_when_no_sentence_of_a_lead_fits(client: TestClient) -> None:
    long = {"summary": f"ws-1 made {'a' * 200}."}
    assert _lead(client, [long]) == "soc-ai observed this on 10.1.2.3: new process."


@pytest.mark.parametrize(
    ("key", "kind", "text"),
    [
        ("h" * 200, "novel_process", "soc-ai observed this: new process."),
        ("ws-1", "x" * 200, "soc-ai observed unusual activity."),
    ],
)
def test_the_type_of_an_observation_has_at_most_160_characters(
    key: str, kind: str, text: str
) -> None:
    observation = SimpleNamespace(entity_key=key, kind=kind)
    assert ny_facts._observation_type_fact(observation) == text


def test_control_a_lead_with_no_observation_states_none(client: TestClient) -> None:
    assert _lead(client, []) is None


def test_each_observation_of_the_demo_is_a_whole_sentence() -> None:
    rows = load_fixtures()["tables"]["entity_observations"]
    assert rows
    for row in rows:
        fact = ny_facts.observation_fact(SimpleNamespace(**({"observed_at": None} | row)))
        assert fact is not None and fact.endswith("."), row
        assert "hunt of the lead" not in fact and "decision" not in fact


def test_a_failed_read_keeps_the_reason(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(*_a: Any, **_k: Any) -> None:
        raise RuntimeError("store")

    monkeypatch.setattr(campaign_svc, "get_campaign", broken)
    item = SimpleNamespace(type="campaign", id="1", reasonShort="old", reasonShortLabel="why")
    asyncio.run(ny_facts.state_facts(client.app.state.db_sessionmaker, [item]))  # type: ignore[attr-defined]
    assert item.reasonShort == "old"
