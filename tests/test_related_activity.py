"""The related objects of one activity: the read model (lab round 2026-11-22, AC1).

One DNS event from one workstation gave production an alert investigation
with a true positive, a second alert investigation of the same rule and the
same second to a second resolver with a false positive, two leads, two lead
hunts and a finding of a scheduled hunt that needed more info. No page linked
them. :mod:`soc_ai.webui.related` names each related object with an exact,
named relation.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

import ast
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.hunting import sources
from soc_ai.hunting.leads import content_fingerprint
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import (
    EntityObservation,
    HostDossier,
    HostMachine,
    Hunt,
    Investigation,
    Lead,
)
from soc_ai.webui import related
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

MAC = "10.20.30.5"  # the workstation, an agent machine with a second address
MAC_2 = "10.20.30.6"  # the second address of the workstation
OTHER = "10.20.30.9"  # another workstation
RESOLVER_1 = "10.40.50.7"
RESOLVER_2 = "10.40.50.8"
RULE = "ET INFO Example DNS Query to a Public Bucket Domain"
RULE_B = "ET POLICY Example Remote Shell"


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    try:
        yield make_sessionmaker(engine)
    finally:
        await engine.dispose()


async def _machines(db: AsyncSession) -> None:
    """The workstation with two addresses, another workstation and two resolvers."""
    mac = HostMachine(machine_key="agent:m1", agent_id="m1", name="mac-1", address_count=2)
    other = HostMachine(machine_key="agent:m2", agent_id="m2", name="mac-2", address_count=1)
    res_1 = HostMachine(machine_key="ip:r1", name="dns-1", primary_ip=RESOLVER_1, address_count=1)
    res_2 = HostMachine(machine_key="ip:r2", name="dns-2", primary_ip=RESOLVER_2, address_count=1)
    db.add_all([mac, other, res_1, res_2])
    await db.flush()
    for address, machine, kind in (
        (MAC, mac, "agent"),
        (MAC_2, mac, "agent"),
        (OTHER, other, "agent"),
        (RESOLVER_1, res_1, "network"),
        (RESOLVER_2, res_2, "network"),
    ):
        db.add(HostDossier(host_key=address, ip=address, machine_id=machine.id, address_kind=kind))
    await db.commit()


def _inv(
    run_id: str,
    *,
    alert: str = "",
    rule: str = RULE,
    src: str | None = MAC,
    dst: str | None = RESOLVER_1,
    verdict: str | None = "true_positive",
    confidence: float | None = 0.68,
    at: datetime | None = None,
    created: datetime | None = None,
    kind: str = "suricata",
    started_by: str = "auto-triage:scheduler",
    finding: tuple[str, int] | None = None,
    lead_id: int | None = None,
    synthetic: bool = False,
    status: str = "complete",
) -> Investigation:
    """One stored run. ``finding`` makes the run of a hunt finding."""
    event_at = at or _now() - timedelta(hours=2)
    subject: dict[str, Any] | None = None
    hunt_id: str | None = None
    ordinal: int | None = None
    if finding is not None:
        kind, hunt_id, ordinal = "hunt", finding[0], finding[1]
        subject = {"type": "hunt", "judges": "finding", "hunt_id": finding[0]}
        if lead_id is not None:
            subject["lead_id"] = lead_id
    return Investigation(
        id=run_id,
        alert_es_id=alert,
        kind=kind,
        rule_name=rule,
        verdict=verdict,
        confidence=confidence,
        src_ip=src,
        dest_ip=dst,
        status=status,
        started_by=started_by,
        created_at=created or event_at + timedelta(minutes=7),
        finished_at=(created or event_at + timedelta(minutes=7)) + timedelta(minutes=1),
        event_at=event_at,
        hunt_id=hunt_id,
        finding_ordinal=ordinal,
        subject_json=subject,
        is_synth_eval=synthetic,
        is_fallback=False,
    )


def _finding(title: str, citations: list[str], *, category: str = "threat") -> dict[str, Any]:
    return {
        "title": title,
        "detail": "The host fetched a file.",
        "severity": "medium",
        "category": category,
        "hosts": [MAC],
        "citations": citations,
    }


def _hunt(
    hunt_id: str,
    findings: list[dict[str, Any]],
    *,
    lead_id: int | None = None,
    links: dict[int, str] | None = None,
    kind: str = "lead",
    synthetic: bool = False,
) -> Hunt:
    return Hunt(
        id=hunt_id,
        objective=f"Lead {lead_id} hunt: {MAC}" if lead_id is not None else "Scheduled bucket hunt",
        kind=kind,
        status="complete",
        report={"findings": findings, "narrative": "The hunt ran.", "confidence": 0.6},
        findings_count=len(findings),
        lead_id=lead_id,
        is_synth_eval=synthetic,
        created_at=_now() - timedelta(hours=1),
        finished_at=_now() - timedelta(minutes=50),
        finding_investigations={
            str(k): {"investigation_id": v, "state": "ended", "origin": "opened"}
            for k, v in (links or {}).items()
        },
    )


def _lead(lead_id: int, entity: str = MAC, **extra: Any) -> Lead:
    return Lead(
        id=lead_id,
        status=extra.pop("status", "promoted"),
        entities_json=[["host", entity]],
        kinds_json=["alert"],
        shadow=False,
        **extra,
    )


def _alert_obs(lead_id: int, alert: str, entity: str = MAC) -> EntityObservation:
    return EntityObservation(
        entity_kind="host",
        entity_key=entity,
        kind="alert",
        spec_id=sources.ALERT_SPEC_ID,
        fingerprint=alert,
        source="alert",
        evidence_json={"alert_id": alert},
        lead_id=lead_id,
    )


async def _seed_example(maker: async_sessionmaker[AsyncSession]) -> dict[str, Any]:
    """The production example of 2026-11-20 in placeholder data.

    A: the true positive to the first resolver. B: the false positive of the
    same rule 145 ms later to the second resolver. The alert observation of A
    forms one lead on each internal end (the writer of production). Each lead
    has a lead hunt. The hunt of the first lead found a false positive. The
    hunt of the second lead found a finding that needs more info, with an
    older run that a newer run replaced. A scheduled hunt cites the alert
    document of A in its first finding, and an unrelated alert in its second.
    """
    t = _now() - timedelta(hours=3)
    async with maker() as db:
        await _machines(db)
        db.add_all(
            [
                _inv("inv-a", alert="alert-a", at=t),
                _inv(
                    "inv-b",
                    alert="alert-b",
                    dst=RESOLVER_2,
                    verdict="false_positive",
                    confidence=0.65,
                    at=t + timedelta(milliseconds=145),
                ),
                _inv("inv-c", alert="alert-c", rule=RULE_B, src=OTHER, dst=RESOLVER_1, at=t),
            ]
        )
        await db.commit()
        await sources.observe_alert_verdict(
            db,
            alert_id="alert-a",
            rule_name=RULE,
            verdict="true_positive",
            confidence=0.68,
            hosts=[MAC, RESOLVER_1, None],
            now=datetime.now(UTC),
        )
    async with maker() as db:
        rows = (
            await db.execute(
                select(EntityObservation.entity_key, EntityObservation.lead_id).where(
                    EntityObservation.fingerprint == "alert-a"
                )
            )
        ).all()
        leads = {key: int(lead_id) for key, lead_id in rows if lead_id is not None}
        assert set(leads) == {MAC, RESOLVER_1}, rows
        lead_mac, lead_res = leads[MAC], leads[RESOLVER_1]
        db.add_all(
            [
                _hunt(
                    "hunt-mac",
                    [_finding("One-time fetch", ["doc-1"])],
                    lead_id=lead_mac,
                    links={0: "f-mac"},
                ),
                _hunt(
                    "hunt-res",
                    [_finding("First-seen download", ["doc-2"])],
                    lead_id=lead_res,
                    links={0: "f-res-new"},
                ),
                _hunt(
                    "hunt-sched",
                    [
                        _finding("First-seen bucket query", ["alert-a", "t_prevalence:x"]),
                        _finding("Remote shell from another host", ["alert-c"]),
                    ],
                    kind="scheduled",
                    links={0: "f-sched-new", 1: "f-sched-c"},
                ),
                _inv(
                    "f-mac",
                    alert="doc-1",
                    rule="One-time fetch",
                    verdict="false_positive",
                    confidence=0.62,
                    finding=("hunt-mac", 0),
                    lead_id=lead_mac,
                    at=t,
                ),
                _inv(
                    "f-res-old",
                    alert="doc-2",
                    rule="First-seen download",
                    verdict="needs_more_info",
                    confidence=0.5,
                    finding=("hunt-res", 0),
                    lead_id=lead_res,
                    at=t,
                    created=t + timedelta(minutes=12),
                ),
                _inv(
                    "f-res-new",
                    alert="doc-2",
                    rule="First-seen download",
                    verdict="needs_more_info",
                    confidence=0.6,
                    finding=("hunt-res", 0),
                    lead_id=lead_res,
                    at=t,
                    created=t + timedelta(minutes=17),
                ),
                _inv(
                    "f-sched-old",
                    alert="alert-a",
                    rule="First-seen bucket query",
                    verdict="needs_more_info",
                    confidence=0.5,
                    finding=("hunt-sched", 0),
                    at=t,
                    created=t + timedelta(hours=1),
                ),
                _inv(
                    "f-sched-new",
                    alert="alert-a",
                    rule="First-seen bucket query",
                    verdict="needs_more_info",
                    confidence=0.6,
                    finding=("hunt-sched", 0),
                    at=t,
                    created=t + timedelta(hours=1, minutes=10),
                ),
                _inv(
                    "f-sched-c",
                    alert="alert-c",
                    rule="Remote shell from another host",
                    verdict="false_positive",
                    confidence=0.7,
                    finding=("hunt-sched", 1),
                    at=t,
                ),
            ]
        )
        for lead_id, hunt_id, run_id in (
            (lead_mac, "hunt-mac", "f-mac"),
            (lead_res, "hunt-res", "f-res-old"),
        ):
            lead = await db.get(Lead, lead_id)
            assert lead is not None
            lead.hunt_id = hunt_id
            lead.status = "promoted"
            lead.investigation_id = run_id
        await db.commit()
    return {"lead_mac": lead_mac, "lead_res": lead_res, "t": t}


async def _related(maker: async_sessionmaker[AsyncSession], run_id: str) -> related.RelatedOut:
    async with maker() as db:
        return (await related.related_for_runs(db, [run_id]))[run_id]


def _by_key(out: related.RelatedOut) -> dict[tuple[str, str], related.RelatedObjectOut]:
    return {(item.type, item.id): item for item in out.items}


# ── The production example ────────────────────────────────────────────────


async def test_the_true_positive_names_every_other_verdict_on_its_activity(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    seeded = await _seed_example(maker)
    lead_mac, lead_res = seeded["lead_mac"], seeded["lead_res"]
    out = await _related(maker, "inv-a")
    got = {key: (item.relation, item.sentence) for key, item in _by_key(out).items()}
    assert got == {
        ("investigation", "inv-b"): (
            "same_detection",
            "The same rule on the same machine, 0 seconds apart, to a second destination.",
        ),
        ("lead", str(lead_mac)): ("lead_of", "The lead holds an observation of this alert."),
        ("lead", str(lead_res)): ("lead_of", "The lead holds an observation of this alert."),
        ("hunt", "hunt-mac"): ("hunt_of_lead", f"A hunt of lead {lead_mac}."),
        ("hunt", "hunt-res"): ("hunt_of_lead", f"A hunt of lead {lead_res}."),
        ("investigation", "f-mac"): ("finding_of_hunt", f"A finding of a hunt of lead {lead_mac}."),
        # The older run of the finding reads as the run that replaced it.
        ("investigation", "f-res-new"): (
            "finding_of_hunt",
            f"A finding of a hunt of lead {lead_res}.",
        ),
        ("hunt", "hunt-sched"): ("cites_alert", "Finding F1 of the hunt cites this alert."),
        ("investigation", "f-sched-new"): ("cites_alert", "The finding cites this alert."),
    }
    assert out.verdicts == ["true_positive", "needs_more_info", "false_positive"]
    assert out.worstVerdict == "true_positive"
    assert out.verdictsDiffer is True
    assert out.more == 0
    # The worst verdict leads, then the leads and the hunts.
    assert [item.type for item in out.items][:4] == ["investigation"] * 4
    assert out.items[0].verdict == "needs_more_info"
    items = _by_key(out)
    assert items[("investigation", "inv-b")].href == "/investigation/inv-b"
    assert items[("lead", str(lead_mac))].href == f"/leads/{lead_mac}"
    assert items[("lead", str(lead_mac))].title == f"Lead {lead_mac} on mac-1 at {MAC}"
    assert items[("hunt", "hunt-sched")].href == "/hunts/hunt-sched"
    assert items[("hunt", "hunt-sched")].title == "Scheduled bucket hunt"
    # A hunt and a lead carry an outcome label, an investigation a verdict.
    assert items[("hunt", "hunt-mac")].outcome
    assert items[("lead", str(lead_mac))].outcome
    assert items[("investigation", "inv-b")].verdict == "false_positive"
    assert items[("investigation", "inv-b")].confidence == pytest.approx(0.65)
    assert items[("investigation", "inv-b")].eventAt is not None


async def test_the_scheduled_finding_names_the_alert_and_not_the_other_findings(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    await _seed_example(maker)
    out = await _related(maker, "f-sched-new")
    got = {key: item.relation for key, item in _by_key(out).items()}
    assert got == {
        ("investigation", "inv-a"): "cited_alert",
        ("hunt", "hunt-sched"): "hunt_of_finding",
        ("investigation", "f-sched-old"): "same_alert",
    }
    older = _by_key(out)[("investigation", "f-sched-old")]
    assert older.superseded is True
    assert older.sentence == "An earlier investigation of the same hunt finding."
    # The replaced run is no disagreement: needs more info and true positive.
    assert out.verdicts == ["true_positive", "needs_more_info"]


async def test_a_lead_hunt_finding_names_its_lead_and_the_alert_of_the_lead(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    seeded = await _seed_example(maker)
    lead_mac = seeded["lead_mac"]
    out = await _related(maker, "f-mac")
    got = {key: (item.relation, item.sentence) for key, item in _by_key(out).items()}
    assert got == {
        ("lead", str(lead_mac)): (
            "lead_of_hunt",
            "The hunt of this finding is a hunt of the lead.",
        ),
        ("hunt", "hunt-mac"): ("hunt_of_finding", "The hunt of this finding."),
        ("investigation", "inv-a"): (
            "observation_of_lead",
            f"Lead {lead_mac} holds an observation of the alert.",
        ),
    }


async def test_a_lead_and_a_hunt_name_their_objects(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    seeded = await _seed_example(maker)
    lead_res = seeded["lead_res"]
    async with maker() as db:
        lead = await related.related_for_lead(db, lead_res)
        hunt = await related.related_for_hunt(db, "hunt-res")
        sched = await related.related_for_hunt(db, "hunt-sched")
    assert {(i.type, i.id, i.relation) for i in lead.items} == {
        ("hunt", "hunt-res", "hunt_of_lead"),
        ("investigation", "f-res-new", "finding_of_hunt"),
        ("investigation", "inv-a", "observation_of_lead"),
    }
    assert {(i.type, i.id, i.relation) for i in hunt.items} == {
        ("lead", str(lead_res), "lead_of_hunt"),
        ("investigation", "f-res-new", "finding_of_hunt"),
        ("investigation", "inv-a", "observation_of_lead"),
    }
    assert lead.verdicts == ["true_positive", "needs_more_info"]
    # A hunt with no lead covers separate activities. Its own findings do
    # not relate, and each finding names the alert it cites.
    assert {(i.id, i.relation, i.sentence) for i in sched.items} == {
        ("inv-a", "cited_alert", "Finding F1 of this hunt cites the alert."),
        ("inv-c", "cited_alert", "Finding F2 of this hunt cites the alert."),
    }


# ── Each relation alone ───────────────────────────────────────────────────


async def test_same_alert_names_the_earlier_and_the_later_run(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    t = _now() - timedelta(hours=2)
    async with maker() as db:
        db.add_all(
            [
                _inv("run-1", alert="alert-x", verdict="false_positive", at=t, created=t),
                _inv("run-2", alert="alert-x", at=t, created=t + timedelta(minutes=5)),
            ]
        )
        await db.commit()
    newer = await _related(maker, "run-2")
    older = await _related(maker, "run-1")
    (item,) = newer.items
    assert (item.id, item.relation, item.superseded) == ("run-1", "same_alert", True)
    assert item.sentence == "An earlier investigation of the same alert."
    # The replaced false positive is no disagreement.
    assert newer.verdictsDiffer is False
    assert newer.verdicts == ["true_positive"]
    (item,) = older.items
    assert (item.id, item.sentence) == ("run-2", "A later investigation of the same alert.")


async def test_same_detection_joins_two_addresses_of_one_machine(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    t = _now() - timedelta(hours=2)
    async with maker() as db:
        await _machines(db)
        db.add_all(
            [
                _inv("d-1", alert="alert-1", at=t),
                _inv("d-2", alert="alert-2", src=MAC_2, at=t + timedelta(minutes=59)),
            ]
        )
        await db.commit()
    (item,) = (await _related(maker, "d-1")).items
    assert item.relation == "same_detection"
    assert item.sentence == (
        "The same rule on the same machine from a second address, 59 minutes apart, "
        "to the same destination."
    )


async def test_same_detection_uses_the_address_when_soc_ai_holds_no_machine(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    t = _now() - timedelta(hours=2)
    async with maker() as db:
        db.add_all(
            [
                _inv("e-1", alert="alert-1", src="10.60.70.80", dst=None, at=t),
                _inv(
                    "e-2",
                    alert="alert-2",
                    src="10.60.70.80",
                    dst=None,
                    at=t + timedelta(seconds=42),
                ),
                _inv("e-3", alert="alert-3", src="10.60.70.81", dst=None, at=t),
            ]
        )
        await db.commit()
    out = await _related(maker, "e-1")
    assert [(i.id, i.sentence) for i in out.items] == [
        ("e-2", "The same rule from the same address, 42 seconds apart.")
    ]


async def test_lead_of_reads_the_observation_of_a_promoted_hunt_finding(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    async with maker() as db:
        db.add_all(
            [
                _hunt("hunt-p", [_finding("Beacon to a new host", ["doc-9"])], kind="chat"),
                _inv("p-1", alert="doc-9", rule="Beacon to a new host", finding=("hunt-p", 0)),
                _lead(70, status="open"),
            ]
        )
        await db.commit()
        # The writer of a promoted finding, then its lead.
        await sources.observe_hunt_finding(
            db,
            hunt_id="hunt-p",
            ordinal=0,
            finding=_finding("Beacon", ["doc-9"]),
            now=datetime.now(UTC),
        )
        obs = await db.scalar(
            select(EntityObservation).where(EntityObservation.spec_id == sources.HUNT_SPEC_ID)
        )
        assert obs is not None
        assert obs.fingerprint == content_fingerprint("hunt-p", 0)
        obs.lead_id = 70
        await db.commit()
    got = {(i.type, i.id): (i.relation, i.sentence) for i in (await _related(maker, "p-1")).items}
    assert got[("lead", "70")] == ("lead_of", "The lead holds an observation of this hunt finding.")
    assert got[("hunt", "hunt-p")] == ("hunt_of_finding", "The hunt of this finding.")
    # A lead that the writer formed itself holds the same observation.
    assert set(got) - {("lead", "70"), ("hunt", "hunt-p")} == set()


async def test_a_lead_promotion_names_its_lead_and_the_lead_names_it(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    async with maker() as db:
        db.add_all(
            [
                _lead(71, investigation_id="lp-1"),
                _inv("lp-1", alert="doc-3", rule=f"Lead 71 on {MAC}", kind="lead", lead_id=71),
            ]
        )
        await db.commit()
        row = await db.get(Investigation, "lp-1")
        assert row is not None
        row.subject_json = {"type": "hunt", "judges": "lead", "lead_id": 71}
        await db.commit()
    (item,) = (await _related(maker, "lp-1")).items
    assert (item.type, item.id, item.relation) == ("lead", "71", "lead_of_investigation")
    assert item.sentence == "This investigation judges the lead."
    async with maker() as db:
        lead = await related.related_for_lead(db, 71)
    assert [(i.id, i.relation, i.sentence) for i in lead.items] == [
        ("lp-1", "investigation_of_lead", "The investigation of this lead.")
    ]


# ── The limits ────────────────────────────────────────────────────────────


async def test_one_object_names_at_most_25_and_counts_the_rest(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    t = _now() - timedelta(hours=2)
    async with maker() as db:
        db.add(_inv("cap-0", alert="alert-cap-0", at=t))
        for n in range(1, 31):
            verdict = "false_positive" if n == 30 else "true_positive"
            db.add(
                _inv(
                    f"cap-{n}", alert=f"alert-cap-{n}", verdict=verdict, at=t + timedelta(seconds=n)
                )
            )
        await db.commit()
    out = await _related(maker, "cap-0")
    assert len(out.items) == related.MAX_RELATED
    assert out.more == 5
    # The summary reads the whole set, the rows past the cap included.
    assert out.verdictsDiffer is True


async def test_the_chain_stops_at_the_finding_investigation(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    """A finding of the lead hunt that a later lead holds is not followed further."""
    seeded = await _seed_example(maker)
    async with maker() as db:
        # The finding of the first lead hunt is an observation of a third lead,
        # and that lead has its own hunt and finding.
        db.add(_lead(90, status="promoted", hunt_id="hunt-far"))
        await db.flush()
        db.add_all(
            [
                _hunt(
                    "hunt-far",
                    [_finding("Far finding", ["doc-far"])],
                    lead_id=90,
                    links={0: "far-1"},
                ),
                _inv(
                    "far-1",
                    alert="doc-far",
                    rule="Far finding",
                    finding=("hunt-far", 0),
                    lead_id=90,
                ),
                EntityObservation(
                    entity_kind="host",
                    entity_key=MAC,
                    kind="hunt_finding",
                    spec_id=sources.HUNT_SPEC_ID,
                    fingerprint=content_fingerprint("hunt-mac", 0),
                    evidence_json={"hunt_id": "hunt-mac", "ordinal": 0},
                    source="hunt",
                    lead_id=90,
                ),
            ]
        )
        await db.commit()
    ids = {(i.type, i.id) for i in (await _related(maker, "inv-a")).items}
    assert ("investigation", "f-mac") in ids
    assert ("lead", "90") not in ids
    assert ("investigation", "far-1") not in ids
    # From the finding itself, the third lead is one step away.
    near = {(i.type, i.id) for i in (await _related(maker, "f-mac")).items}
    assert {("lead", "90"), ("hunt", "hunt-far"), ("investigation", "far-1")} <= near
    assert seeded["lead_mac"]


# ── Negative controls ─────────────────────────────────────────────────────


async def test_two_source_machines_do_not_relate(maker: async_sessionmaker[AsyncSession]) -> None:
    t = _now() - timedelta(hours=2)
    async with maker() as db:
        await _machines(db)
        db.add_all(
            [_inv("n-1", alert="alert-1", at=t), _inv("n-2", alert="alert-2", src=OTHER, at=t)]
        )
        await db.commit()
    assert (await _related(maker, "n-1")).items == []


async def test_the_same_rule_and_source_two_hours_apart_do_not_relate(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    t = _now() - timedelta(hours=4)
    async with maker() as db:
        await _machines(db)
        db.add_all(
            [
                _inv("h-1", alert="alert-1", at=t),
                _inv("h-2", alert="alert-2", at=t + timedelta(hours=2)),
                _inv("h-3", alert="alert-3", rule=RULE_B, at=t + timedelta(seconds=1)),
            ]
        )
        await db.commit()
    assert (await _related(maker, "h-1")).items == []


async def test_two_alerts_that_share_only_a_lead_do_not_relate(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    t = _now() - timedelta(hours=2)
    async with maker() as db:
        db.add(_lead(80, status="open"))
        await db.flush()
        db.add_all(
            [
                _inv("s-1", alert="alert-1", at=t),
                _inv("s-2", alert="alert-2", rule=RULE_B, at=t + timedelta(hours=5)),
                _alert_obs(80, "alert-1"),
                _alert_obs(80, "alert-2"),
            ]
        )
        await db.commit()
    for run_id in ("s-1", "s-2"):
        out = await _related(maker, run_id)
        assert [(i.type, i.id) for i in out.items] == [("lead", "80")]
    # A hunt of the lead joins each alert to its finding, never to the other alert.
    async with maker() as db:
        db.add_all(
            [
                _hunt(
                    "hunt-s", [_finding("Lead finding", ["doc-s"])], lead_id=80, links={0: "s-f"}
                ),
                _inv(
                    "s-f",
                    alert="doc-s",
                    rule="Lead finding",
                    verdict="false_positive",
                    finding=("hunt-s", 0),
                    lead_id=80,
                ),
            ]
        )
        lead = await db.get(Lead, 80)
        assert lead is not None
        lead.hunt_id = "hunt-s"
        await db.commit()
    for run_id, other in (("s-1", "s-2"), ("s-2", "s-1")):
        ids = {i.id for i in (await _related(maker, run_id)).items}
        assert ids == {"80", "hunt-s", "s-f"}
        assert other not in ids


async def test_a_backtest_replay_and_a_synthetic_run_do_not_relate(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    t = _now() - timedelta(hours=2)
    async with maker() as db:
        db.add_all(
            [
                _inv("live-1", alert="alert-1", at=t),
                _inv(
                    "replay-1",
                    alert="alert-1",
                    started_by="backtest",
                    verdict="false_positive",
                    at=t,
                ),
                _inv(
                    "replay-2", alert="alert-2", started_by="backtest", at=t + timedelta(seconds=1)
                ),
                _inv("synth-1", alert="alert-3", synthetic=True, at=t + timedelta(seconds=2)),
                _hunt(
                    "hunt-synth", [_finding("Synthetic", ["alert-1"])], kind="chat", synthetic=True
                ),
            ]
        )
        await db.commit()
    assert (await _related(maker, "live-1")).items == []
    assert (await _related(maker, "replay-1")).items == []
    assert (await _related(maker, "synth-1")).items == []


# ── Needs you ─────────────────────────────────────────────────────────────


async def test_queue_facts_group_the_example_and_count_the_other_verdicts(
    maker: async_sessionmaker[AsyncSession],
) -> None:
    await _seed_example(maker)
    facts = await related.queue_facts(maker, ["inv-a", "f-res-new", "f-sched-new", "inv-c"])
    assert facts is not None
    assert facts["inv-a"].related_count == 9
    assert facts["inv-a"].verdicts_differ is True
    # inv-b and f-mac are false positives, f-res-new and f-sched-new need more info.
    assert facts["inv-a"].differing == 4
    assert facts["f-res-new"].group_id == facts["inv-a"].group_id == "inv-a"
    assert facts["f-sched-new"].group_id == "inv-a"
    assert facts["inv-c"].group_id != "inv-a"


async def test_queue_facts_join_a_lead_item_to_the_investigation_of_its_observation(
    maker: async_sessionmaker[AsyncSession], settings_kratos: Settings
) -> None:
    """Browser walk 2026-11-23, Q5: a lead row and an investigation row of one activity.

    The investigation page listed "The lead holds an observation of this
    alert." The Needs you rows of the two had no link, because the related
    facts read the investigation items alone.
    """
    seeded = await _seed_example(maker)
    lead_mac, lead_res = seeded["lead_mac"], seeded["lead_res"]
    runs = ["inv-a", "inv-c"]
    facts = await related.queue_facts(maker, runs, [lead_mac, lead_res, 999])
    assert facts is not None
    # Each lead holds an observation of the alert of inv-a, and joins its group.
    assert facts[related.lead_key(lead_mac)].group_id == facts["inv-a"].group_id == "inv-a"
    assert facts[related.lead_key(lead_res)].group_id == "inv-a"
    # The walk reads no lead in full, so a lead item states its group alone.
    assert facts[related.lead_key(lead_mac)].related_count is None
    # NEGATIVE CONTROL: a lead that no item reaches is a group of its own, and
    # the investigation items keep their facts and their groups.
    assert facts[related.lead_key(999)].group_id == related.lead_key(999)
    assert facts["inv-c"].group_id == "inv-c"
    assert facts["inv-a"].related_count == 9
    # The lead items cost no read: the walk of the investigations holds the links.
    engine = make_engine(settings_kratos)
    counts: list[int] = []
    try:
        for leads in ([], [lead_mac, lead_res, 999]):
            seen: list[str] = []

            def count(*args: Any, sink: list[str] = seen) -> None:
                sink.append(str(args[2]))

            event.listen(engine.sync_engine, "before_cursor_execute", count)
            await related.queue_facts(make_sessionmaker(engine), runs, leads)
            event.remove(engine.sync_engine, "before_cursor_execute", count)
            counts.append(len(seen))
    finally:
        await engine.dispose()
    assert counts[0] == counts[1], counts


def test_a_lead_never_joins_two_alerts_that_do_not_relate() -> None:
    """NEGATIVE CONTROL: a lead with the observations of two alerts joins the first alone."""
    lead = related.lead_key(7)
    related_sets = {"a-1": {lead}, "a-2": {lead}}
    groups = related.queue_groups(["a-1", "a-2", lead], related_sets, {"a-1", "a-2"})
    assert groups["a-1"] == groups[lead] == "a-1"
    assert groups["a-2"] == "a-2"


def test_a_queue_group_never_holds_two_alerts_that_do_not_relate() -> None:
    # Two alerts that relate to one finding, and not to each other.
    related_sets = {"a-1": {"f-1"}, "a-2": {"f-1"}, "f-1": {"a-1", "a-2"}}
    groups = related.queue_groups(["a-1", "a-2", "f-1"], related_sets, {"a-1", "a-2"})
    assert groups["a-1"] == groups["f-1"] == "a-1"
    assert groups["a-2"] == "a-2"
    # A chain of detections one hour apart each: the ends do not relate.
    chain = {"d-1": {"d-2"}, "d-2": {"d-1", "d-3"}, "d-3": {"d-2"}}
    groups = related.queue_groups(["d-1", "d-2", "d-3"], chain, {"d-1", "d-2", "d-3"})
    assert groups == {"d-1": "d-1", "d-2": "d-1", "d-3": "d-3"}


async def test_the_queue_read_costs_the_same_queries_for_5_and_for_60_items(
    maker: async_sessionmaker[AsyncSession], settings_kratos: Settings
) -> None:
    t = _now() - timedelta(hours=30)
    async with maker() as db:
        await _machines(db)
        for n in range(60):
            db.add(
                _inv(
                    f"q-{n}",
                    alert=f"alert-q-{n}",
                    rule=f"Rule {n % 7}",
                    at=t + timedelta(minutes=17 * n),
                )
            )
            db.add(_lead(100 + n, status="open"))
        await db.flush()
        db.add_all([_alert_obs(100 + n, f"alert-q-{n}") for n in range(60)])
        await db.commit()
    engine = make_engine(settings_kratos)
    counts: list[int] = []
    try:
        for size in (5, 60):
            seen: list[str] = []

            def count(*args: Any, sink: list[str] = seen) -> None:
                sink.append(str(args[2]))

            event.listen(engine.sync_engine, "before_cursor_execute", count)
            facts = await related.queue_facts(
                make_sessionmaker(engine), [f"q-{n}" for n in range(size)]
            )
            event.remove(engine.sync_engine, "before_cursor_execute", count)
            assert facts is not None and len(facts) == size
            counts.append(len([s for s in seen if s.lstrip().upper().startswith("SELECT")]))
    finally:
        await engine.dispose()
    # A fixed count of reads for the batch, never one for each item.
    assert counts[0] == counts[1] <= 30, counts


# ── The read model writes nothing ─────────────────────────────────────────


async def _snapshot(db: AsyncSession) -> dict[str, int]:
    out: dict[str, int] = {}
    for model in (Investigation, Lead, Hunt, EntityObservation, HostMachine, HostDossier):
        out[model.__tablename__] = int(
            await db.scalar(select(func.count()).select_from(model)) or 0
        )
    leads = (await db.execute(select(Lead.id, Lead.status, Lead.hunt_id, Lead.updated_at))).all()
    runs = (
        await db.execute(select(Investigation.id, Investigation.verdict, Investigation.report))
    ).all()
    out["state"] = hash((tuple(map(tuple, leads)), tuple((r[0], r[1], str(r[2])) for r in runs)))
    return out


async def test_the_read_model_writes_nothing(maker: async_sessionmaker[AsyncSession]) -> None:
    seeded = await _seed_example(maker)
    async with maker() as db:
        before = await _snapshot(db)
    async with maker() as db:
        await related.related_for_runs(db, ["inv-a", "inv-b", "f-mac", "f-sched-new"])
        await related.related_for_lead(db, seeded["lead_mac"])
        await related.related_for_hunt(db, "hunt-sched")
        await related.leads_of_alerts(db, ["es-a", "es-b"])
        assert not db.new and not db.dirty and not db.deleted
    await related.queue_facts(maker, ["inv-a", "f-res-new"])
    async with maker() as db:
        assert await _snapshot(db) == before


_MODULE = Path(related.__file__)
# The read routes that serve the related objects. No other module imports it.
_READERS = {
    "soc_ai/api/webui/routes_alerts.py",
    "soc_ai/api/webui/routes_investigations.py",
    "soc_ai/api/webui/routes_hunts.py",
    "soc_ai/api/webui/routes_meta.py",
    "soc_ai/api/webui/_timeline.py",
}


def test_the_module_holds_no_write_and_no_writer_imports_it() -> None:
    tree = ast.parse(_MODULE.read_text())

    def on_session(node: ast.expr) -> bool:
        return (isinstance(node, ast.Name) and node.id == "db") or (
            isinstance(node, ast.Attribute) and node.attr == "db"
        )

    session_calls = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and on_session(node.func.value)
    }
    # The session only reads.
    assert session_calls <= {"execute", "scalars", "scalar", "get"}, session_calls
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "sqlalchemy"
        for alias in node.names
    }
    assert not imported & {"insert", "update", "delete"}
    root = _MODULE.parents[2]
    importers = set()
    for path in (root / "soc_ai").rglob("*.py"):
        if path == _MODULE:
            continue
        text = path.read_text()
        if "soc_ai.webui.related" in text or "from soc_ai.webui import related" in text:
            importers.add(str(path.relative_to(root)))
    assert importers <= _READERS, importers


def test_the_copied_constants_match_their_sources() -> None:
    from soc_ai.campaigns.facts import PARTY_JOINS

    assert related.ALERT_SPEC_ID == sources.ALERT_SPEC_ID
    assert related.HUNT_SPEC_ID == sources.HUNT_SPEC_ID
    assert related.PARTY_JOINS == PARTY_JOINS


# ── A clean hunt of a lead beside a true positive ───────────────────────────


@pytest.mark.parametrize(
    ("verdict", "outcome", "note"),
    [
        (
            "true_positive",
            "Hunt found no threat",
            " It answers the question of the lead. The alert keeps its own verdict.",
        ),
        # The control: no true positive stands beside the hunt.
        ("false_positive", "No threat found", ""),
    ],
)
async def test_a_clean_hunt_of_a_lead_states_what_it_answers(
    maker: async_sessionmaker[AsyncSession], verdict: str, outcome: str, note: str
) -> None:
    """The row read "No threat found" beside a true positive of the same activity."""
    async with maker() as db:
        await _machines(db)
        db.add(_inv("inv-1", alert="alert-1", verdict=verdict))
        db.add(_lead(81, hunt_id="hunt-1"))
        db.add(_hunt("hunt-1", [], lead_id=81))
        await db.flush()
        db.add(_alert_obs(81, "alert-1"))
        await db.commit()
        lead = await related.related_for_lead(db, 81)
    of_run = _by_key(await _related(maker, "inv-1"))[("hunt", "hunt-1")]
    assert (of_run.outcome, of_run.sentence) == (outcome, f"A hunt of lead 81.{note}")
    of_lead = _by_key(lead)[("hunt", "hunt-1")]
    assert (of_lead.outcome, of_lead.sentence) == (outcome, f"A hunt of this lead.{note}")
