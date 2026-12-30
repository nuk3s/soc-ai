"""The states of the usability study of 2026-11-22, as stored rows of the demo story.

The design refresh after the lab round works from the demo alone: it has no
grid, no model and no production. So the story holds each state that the
study found hard to read. ``build_story.build`` calls :func:`build_states` and
merges what it returns into the fixture file.

Each state is a set of stored rows. The product computes the state from them
by its own rules, at seed time or at request time: no row holds a field that
a product rule computes. The result of an analyst write (an authorization, a
close, a rule left open, a mute, an approval) is stored as the rows that the
write route stores, because the demo blocks every write.

``docs/dev/dogfood-2026-11-22/demo-states.md`` lists each state and the page
that shows it. ``tests/test_demo_story.py`` reads each state from the built
fixtures, and ``tests/browser/test_demo_content.py`` checks it on its page.

The states, by the item of the contract (DM1):

1. One activity with three verdicts. The URLhaus true positive on ws-sales-02
   waits. A second alert of the rule from the same machine 20 minutes later
   reads as a false positive. An analyst hunt cites the first alert, and its
   finding investigation needs more information.
2. Needs you with both parts and both age groups: a needs-more-info item 34
   days old, a rule item 10 days old, a rule that the analyst left open and a
   muted rule.
3. Three lead hunts: one that did not confirm a threat, one before a reopen by
   soc-ai, and one whose threat findings are all false positives.
4. An authorized campaign, ws-ops-01 against app01. One investigation names
   dc02, a machine that the authorization does not list. An earlier
   authorization of the same name expired.
5. A campaign that an analyst closed as a false positive, vpn01 against web01.
6. On the jump01 campaign, a hunt finding proves an action on fs01 six
   minutes before the first proof of access, so access gets an inferred time.
7. An analytic that soc-ai moved to shadow after an approval with a daily
   limit, and its count above that limit. The decoy analytic of the catalog
   trail is live and blind on its last sweep.
8. Two failed investigations: one whose alert inherits a later verdict by its
   rule and its two machines, and one with no verdict at all.
9. Two hunt lines on the jump01 campaign: one finding is a false positive, one
   is a true positive that waits.
"""

from __future__ import annotations

import base64
import copy
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from scripts.demo import build_story as bs
from scripts.demo import story as st
from scripts.demo.frames import flow_id, transport_of
from soc_ai.agent.context import HuntSubject, _id_shaped, _subject_findings
from soc_ai.so_client.models import SoAlert

ago, iso, at_iso = st.ago, st.iso, bs.at_iso
demo_id, es_id = bs.demo_id, bs.es_id


@dataclass
class States:
    """The rows of every state: sections of the fixture file and store tables."""

    investigations: list[dict[str, Any]] = field(default_factory=list)
    hunts: list[dict[str, Any]] = field(default_factory=list)
    documents: list[dict[str, Any]] = field(default_factory=list)
    tables: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def add(self, table: str, rows: list[dict[str, Any]]) -> None:
        self.tables.setdefault(table, []).extend(rows)


def rule_key(rule: str) -> str:
    """The key of a rule in ``/rule-decisions/{key}`` (soc_ai.webui.rule_decisions.rule_key)."""
    return base64.urlsafe_b64encode(rule.encode()).decode().rstrip("=")


def _z(dt: datetime) -> str:
    return at_iso(dt).replace("+00:00", "Z")


def _doc(
    doc_id: str,
    at: datetime,
    dataset: str,
    src: str,
    dst: str,
    port: int,
    zeek: dict[str, Any],
    *,
    sport: int = 49731,
) -> dict[str, Any]:
    """One telemetry document of the mock grid. A hunt finding cites it."""
    return {
        "_index": f"logs-{dataset}-default",
        "_id": doc_id,
        "_source": {
            "@timestamp": st.es_time(at),
            "event": {"dataset": dataset, "module": "zeek", "category": "network"},
            "source": {"ip": src, "port": sport},
            "destination": {"ip": dst, "port": port},
            "network": {"community_id": flow_id(src, sport, dst, port, transport_of(sport, port))},
            "host": {"name": st.SENSOR},
            "zeek": zeek,
        },
    }


def _anchor(
    doc_id: str,
    at: datetime,
    title: str,
    src: str,
    dst: str,
    port: int,
    dataset: str,
    *,
    sport: int = 49731,
) -> dict[str, Any]:
    """The flat record of the document that a finding investigation anchors on."""
    return bs._flat_alert(
        doc_id,
        at,
        title,
        src,
        dst,
        port,
        sport=sport,
        dataset=dataset,
    )


def _with_questions(run: dict[str, Any], questions: list[str]) -> dict[str, Any]:
    """Put the open questions of a needs-more-info verdict on its transcript."""
    for ev in run["events"]:
        if ev["kind"] == "investigation_transcript":
            ev["payload"]["open_questions"] = list(questions)
    return run


def _hunt_subject(hunt: dict[str, Any], ordinal: int) -> dict[str, Any]:
    """The ``subject_json`` of a finding run, as the store writes it.

    The record comes from ``HuntSubject.as_record()``, the one writer of the
    column, so the demo row holds each key that a live row holds. The demo
    left out ``finding_ordinals`` and ``document_ids``, and the page of each
    hunt investigation crashed on the missing list (outside review 2, A1).

    ``document_ids`` are the cited ids of the promoted finding, then those of
    the other findings, as ``build_hunt_subject`` orders them. Each one is a
    document of the mock grid. ``observation_ids`` stays empty here:
    ``_lead_observations`` fills it when the lead rows exist.
    """
    findings = _subject_findings(hunt["report"], ordinal)
    record = HuntSubject(
        hunt_id=hunt["id"],
        objective=hunt["objective"],
        findings=findings,
        lead_id=hunt.get("lead_id"),
    ).as_record()
    first = [c for f in findings if f.promoted for c in f.citations]
    rest = [c for f in findings if not f.promoted for c in f.citations]
    record["document_ids"] = _id_shaped(first + rest)
    return record


def _lead_observations(runs: list[dict[str, Any]], observations: list[dict[str, Any]]) -> None:
    """Give each hunt subject of a lead the ids of the lead's observations."""
    by_lead: dict[int, list[int]] = {}
    for row in observations:
        if row.get("lead_id") is not None:
            by_lead.setdefault(int(row["lead_id"]), []).append(int(row["id"]))
    for run in runs:
        subject = run.get("subject_json") or {}
        if subject.get("type") == "hunt" and subject.get("lead_id") is not None:
            subject["observation_ids"] = sorted(by_lead.get(int(subject["lead_id"]), []))


def finding_run(
    *,
    inv_id: str,
    hunt: dict[str, Any],
    ordinal: int,
    anchor: dict[str, Any],
    started: datetime,
    verdict: str,
    confidence: float,
    summary: str,
    opening: str,
    citations: list[str],
    evidence: list[str],
    steps: list[tuple[str, dict[str, Any], dict[str, Any]]] | None = None,
    actions: list[dict[str, Any]] | None = None,
    report_extra: dict[str, Any] | None = None,
    questions: list[str] | None = None,
) -> dict[str, Any]:
    """The investigation of one hunt finding, in the shape of ``open_for_finding``.

    The row is ``kind="hunt"`` with the hunt id and the ordinal of the finding.
    Its subject is the hunt, and it anchors on a document that the finding
    cites. It has no session: the store keeps ``community_id`` empty on a
    promoted finding.

    A settled verdict needs ``steps``: the evidence gate of a live deployment
    settles no verdict when no tool call returned data.
    """
    finding = hunt["report"]["findings"][ordinal]
    run = bs.authored_run(
        inv_id=inv_id,
        alert=anchor,
        started=started,
        minutes=2.5,
        verdict=verdict,
        confidence=confidence,
        summary=summary,
        opening=opening,
        steps=steps or [],
        evidence=evidence,
        citations=citations,
        actions=actions or [],
        started_by="system:hunt",
        report_extra=report_extra,
    )
    run.update(
        kind="hunt",
        hunt_id=hunt["id"],
        finding_ordinal=ordinal,
        rule_name=finding["title"],
        community_id=None,
        subject_json=_hunt_subject(hunt, ordinal),
    )
    if questions:
        _with_questions(run, questions)
    return run


def _search(oql: str, total: int, summary: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """One read of the grid. ``total`` is the count of the sample data, and a test holds it."""
    return ("t_query_events_oql", {"oql": oql}, {"total": total, "summary": summary})


def _plan(*pairs: tuple[int, str]) -> dict[str, Any]:
    """The ``finding_investigations`` of a hunt: each ordinal ended on its run."""
    return {
        str(n): {"state": "ended", "investigation_id": run_id, "origin": "opened"}
        for n, run_id in pairs
    }


def _fp_run(
    *,
    seed: str,
    rule: str,
    src: str,
    dst: str,
    port: int,
    started: datetime,
    confidence: float,
    summary: str,
    why: str,
    seen: int | None = None,
    classtype: str | None = None,
) -> dict[str, Any]:
    """One alert investigation with a false positive verdict and an open acknowledge.

    ``seen`` is the number of records of the pair before the investigation. None means a
    pair of the ordinary traffic.
    """
    search = {"query": f"source.ip:{src} AND destination.ip:{dst}", "time_range_minutes": 10080}
    step, cited = (
        ("t_prevalence", {"ip": src, "peer_ip": dst}, bs.COMMON_PAIR),
        "tool t_prevalence:rarity=common",
    )
    if seen is not None:
        summary_of_step = f"{seen} records of this pair"
        step = ("t_query_events_oql", search, {"total": seen, "summary": summary_of_step})
        cited = f"tool t_query_events_oql returned {seen} hits"
    alert_id = es_id(seed)
    alert = bs._flat_alert(
        alert_id,
        started - timedelta(minutes=4),
        rule,
        src,
        dst,
        port,
        sport=50100 + sum(seed.encode()) % 800,
        severity=2,
        classtype=classtype,
    )
    return bs.authored_run(
        inv_id=demo_id(seed),
        alert=alert,
        started=started,
        minutes=1.9,
        verdict="false_positive",
        confidence=confidence,
        summary=summary,
        opening="I check whether the flow matches a known task.",
        steps=[step],
        evidence=[f"{why} (tool {step[0]})"],
        citations=[cited],
        actions=[
            {
                "tool_name": "ack_alert",
                "tool_args": {"alert_id": alert_id},
                "rationale": f"{why}.",
            }
        ],
    )


# ---------------------------------------------------------------------------
# DM1.1: one activity with three verdicts
# ---------------------------------------------------------------------------

URLHAUS_RULE = "ET DROP urlhaus.abuse.ch malware distribution URL"
ACT_FP_INV = demo_id("activity-urlhaus-favicon")
ACT_FP_ALERT = es_id("activity-urlhaus-favicon")
ACT_HUNT = demo_id("activity-hunt-disguised-downloads")
ACT_FIND_INV = demo_id("activity-hunt-finding-ws-sales-02")
ACT_FILE_DOC = es_id("activity-zeek-files-ws-sales-02")


def activity(out: States, by_id: dict[str, dict[str, Any]]) -> None:
    tp = by_id[bs.URLHAUS_INV]
    tp_alert = bs._alert_of(tp) or {}
    tp_at = bs._parse(str(tp_alert["timestamp"]))
    sales02 = st.ip_of("ws-sales-02")

    # The second alert of the rule from the same machine, 20 minutes later.
    fp_at = tp_at + timedelta(minutes=20)
    alert = bs._flat_alert(
        ACT_FP_ALERT,
        fp_at,
        URLHAUS_RULE,
        sales02,
        st.DROPPER_HOST,
        80,
        sport=50877,
    )
    out.investigations.append(
        bs.authored_run(
            inv_id=ACT_FP_INV,
            alert=alert,
            started=fp_at + timedelta(minutes=6),
            minutes=2.4,
            verdict="false_positive",
            confidence=0.64,
            summary=(
                f"ws-sales-02 ({sales02}) opened one more connection to {st.DROPPER_HOST}. The "
                "grid holds no HTTP record and no file record of it, so this connection shows "
                "no download. The rule fires on the address alone."
            ),
            opening="I check whether this connection brought a file.",
            steps=[
                (
                    "t_query_zeek_logs",
                    {"src_ip": sales02, "src_port": 50877, "log_types": ["http", "files"]},
                    {"total": 0, "summary": "no HTTP record and no file record"},
                )
            ],
            evidence=[
                "No HTTP record and no file record names the connection (tool t_query_zeek_logs)"
            ],
            citations=["tool t_query_zeek_logs returned 0 hits"],
            actions=[
                {
                    "tool_name": "ack_alert",
                    "tool_args": {"alert_id": ACT_FP_ALERT},
                    "rationale": (
                        f"ws-sales-02 ({sales02}) opened a connection to {st.DROPPER_HOST}, "
                        "and no record shows a file."
                    ),
                }
            ],
        )
    )

    # An analyst hunt cites the true positive alert. Its finding investigation
    # cannot tell whether the file ran.
    objective = (
        "Find executables that internal hosts downloaded under an image name in the last 2 days."
    )
    created = tp_at + timedelta(hours=2)
    hunt = bs._hunt(
        ACT_HUNT,
        objective=objective,
        kind="chat",
        starter="analyst",
        started_by=st.ANALYSTS[0],
        created=created,
        minutes=12,
        steps=[
            (
                "t_query_zeek_logs",
                {"log_types": ["files"], "mime_type": "application/x-dosexec"},
                {"total": 1, "summary": "one executable under an image name, on ws-sales-02"},
            )
        ],
        report=bs._report(
            "One host downloaded an executable under an image name: ws-sales-02, from a "
            "DROP-listed address. The grid holds no record of a start of the file.",
            [
                bs._finding(
                    "ws-sales-02 downloaded an executable named preview.png",
                    f"ws-sales-02 fetched /img/preview.png from {st.DROPPER_HOST}. The file is a "
                    "Windows executable of 3 MB. The grid holds no process record of the file.",
                    category="threat",
                    severity="high",
                    hosts=["ws-sales-02"],
                    citations=[str(tp_alert["id"]), ACT_FILE_DOC],
                    mitre=["T1105"],
                ),
                bs._finding(
                    "No other host fetched an executable under an image name",
                    "Each file record of an executable names ws-sales-02.",
                    category="observation",
                    severity="info",
                    hosts=[],
                    citations=["zeek.files"],
                ),
            ],
            mitre=["T1105"],
            confidence=0.7,
            assessment="suspicious",
        ),
        findings_total=1,
        findings_investigated=1,
        finding_investigations=_plan((0, ACT_FIND_INV)),
    )
    out.hunts.append(hunt)
    file_at = tp_at + timedelta(seconds=4)
    out.documents.append(
        _doc(
            ACT_FILE_DOC,
            file_at,
            "zeek.files",
            st.DROPPER_HOST,
            sales02,
            int(tp_alert["source_port"]),
            {"files": {"mime_type": "application/x-dosexec", "filename": "preview.png"}},
            # The server sends the file, so the record has the ends of the request reversed.
            sport=80,
        )
    )
    out.investigations.append(
        finding_run(
            inv_id=ACT_FIND_INV,
            hunt=hunt,
            ordinal=0,
            anchor=_anchor(
                ACT_FILE_DOC,
                file_at,
                "ws-sales-02 downloaded an executable named preview.png",
                st.DROPPER_HOST,
                sales02,
                int(tp_alert["source_port"]),
                "zeek.files",
                sport=80,
            ),
            started=created + timedelta(minutes=7),
            verdict="needs_more_info",
            confidence=0.5,
            summary=(
                "The file reached ws-sales-02. The grid holds no endpoint record of a start of "
                "the file. soc-ai cannot tell whether the download ran."
            ),
            opening="I look for a start of preview.png on ws-sales-02.",
            citations=[ACT_FILE_DOC],
            evidence=["The file is a Windows executable (path alert.event_dataset)"],
            questions=["Did preview.png start on ws-sales-02?"],
        )
    )


# ---------------------------------------------------------------------------
# DM1.2: Needs you with both parts and both age groups
# ---------------------------------------------------------------------------

OLD_NMI_RULE = "ET INFO DYNAMIC_DNS Query to a *.duckdns .org Domain"
OLD_NMI_INV = demo_id("queue-old-nmi-ws-hr-01")
OLD_NMI_DAYS = 34
OLD_RULE = "ET POLICY curl User-Agent Outbound"
OLD_RULE_INV = demo_id("queue-old-rule-bkp01")
OLD_RULE_DAYS = 10
LEFT_OPEN_RULE = "ET INFO Packed Executable Download"
LEFT_OPEN_INV = demo_id("queue-left-open-build01")
LEFT_OPEN_ID = 2
MUTED_RULE = "ET SCAN Nmap Scripting Engine User-Agent Detected (Nmap Scripting Engine)"
MUTED_INV = demo_id("queue-muted-scan01")
MUTE_ID = 1


def queue(out: States) -> None:
    hr01, dc01 = st.ip_of("ws-hr-01"), st.ip_of("dc01")
    started = ago(days=OLD_NMI_DAYS)
    alert_id = es_id("queue-old-nmi-ws-hr-01")
    alert = bs._flat_alert(
        alert_id,
        started - timedelta(minutes=10),
        OLD_NMI_RULE,
        hr01,
        dc01,
        53,
        sport=53122,
        severity=2,
        dataset="suricata.alert",
    )
    run = bs.authored_run(
        inv_id=OLD_NMI_INV,
        alert=alert,
        started=started,
        minutes=3.1,
        verdict="needs_more_info",
        confidence=0.5,
        summary=(
            f"ws-hr-01 ({hr01}) resolved a name of a dynamic DNS service through dc01. The "
            "grid holds no other record of ws-hr-01 for that day. The lookup alone does not "
            "show who asked for the name."
        ),
        opening="I look for connections of ws-hr-01 on the day of the lookup.",
        steps=[
            (
                "t_query_events_oql",
                {
                    "query": f"source.ip:{hr01} AND event.dataset:zeek.conn",
                    "time_range_minutes": 1440,
                },
                {"total": 0, "summary": "no connection of ws-hr-01"},
            )
        ],
        evidence=[
            "The grid holds no other record of ws-hr-01 for that day (tool t_query_events_oql)"
        ],
        citations=["tool t_query_events_oql returned 0 hits"],
        actions=[],
    )
    out.investigations.append(
        _with_questions(
            run,
            [
                "Which program on ws-hr-01 asked for the name?",
                "Does the HR team use a file share at home?",
            ],
        )
    )
    out.investigations.append(
        _fp_run(
            seed="queue-old-rule-bkp01",
            rule=OLD_RULE,
            src=st.ip_of("bkp01"),
            dst=st.BACKUP_PROVIDER,
            port=80,
            started=ago(days=OLD_RULE_DAYS),
            confidence=0.9,
            summary=(
                "The backup server bkp01 read a page of its backup provider with curl. The "
                "nightly backup of bkp01 goes to the same address."
            ),
            why=f"bkp01 ({st.ip_of('bkp01')}) read a page of its backup provider with curl",
        )
    )
    out.investigations.append(
        _fp_run(
            seed="queue-left-open-build01",
            rule=LEFT_OPEN_RULE,
            src=st.ip_of("build01"),
            dst=st.PYPI_MIRROR,
            port=80,
            started=ago(hours=20),
            confidence=0.8,
            summary="build01 downloads packed release tools from its package mirror.",
            why=f"build01 ({st.ip_of('build01')}) downloaded its release tools from its package mirror",
            # The connections of the spike, the first one of the pair, and the alert.
            seen=bs.SPIKES[10].count + 2,
        )
    )
    out.investigations.append(
        _fp_run(
            seed="queue-muted-scan01",
            rule=MUTED_RULE,
            src=st.ip_of("scan01"),
            dst=st.ip_of("web01"),
            port=80,
            started=ago(hours=4),
            confidence=0.93,
            summary=(
                "scan01 is the vulnerability scanner of the IT team. Its scan of web01 sends "
                "the Nmap user agent."
            ),
            why=f"scan01 ({st.ip_of('scan01')}), the scanner of the IT team, scanned web01 ({st.ip_of('web01')})",
            classtype="Attempted Information Leak",
        )
    )
    decided = ago(hours=10)
    out.add(
        "rule_decisions",
        [
            {
                # The row of POST /rule-decisions/{key} with decision leave_open.
                "id": LEFT_OPEN_ID,
                "rule_name": LEFT_OPEN_RULE,
                "decision": "leave_open",
                "include_weak": False,
                "note": "The build server downloads packed tools. Keep the alerts for the audit.",
                "decided_by": st.ANALYSTS[1],
                "decided_at": iso(decided),
                "state": "done",
                "alerts": 0,
                "failed": 0,
                "investigations": 0,
                "acknowledged": 0,
                "finished_at": iso(decided),
                "ends_at": iso(decided + timedelta(days=30)),
                "ended_at": None,
                "end_cause": None,
                "ended_by": None,
                "detail": None,
            }
        ],
    )
    # The analyst who left the rule open closed the triage of its group. No
    # investigation of the rule waits, so "Done" on the Alerts row states no
    # wait that Needs you still lists (outside review 1, F2).
    out.add(
        "alert_assignments",
        [
            {
                "id": 4,
                "rule_name": LEFT_OPEN_RULE,
                "owner": st.ANALYSTS[1],
                "state": "done",
                "assigned_at": iso(decided),
            }
        ],
    )
    out.add(
        "detection_override",
        [
            {
                "id": MUTE_ID,
                "rule_name": MUTED_RULE,
                "action": "mute",
                "reason": "The vulnerability scanner of the IT team.",
                "created_by": st.ANALYSTS[0],
                "created_at": iso(ago(hours=3)),
                "active": True,
            }
        ],
    )


# ---------------------------------------------------------------------------
# DM1.3: lead hunts that ended on needs more info, before a reopen, on false positives
# ---------------------------------------------------------------------------

L_NOT_CONFIRMED, L_REOPENED, L_ALL_FP = 7, 8, 9
H_NOT_CONFIRMED = demo_id("lead-hunt-ws-fin-02")
H_REOPENED = demo_id("lead-hunt-mac-design-01")
H_ALL_FP = demo_id("lead-hunt-ws-mkt-01")
NC_INV = demo_id("lead-finding-ws-fin-02")
FP_INVS = (demo_id("lead-finding-ws-mkt-01-0"), demo_id("lead-finding-ws-mkt-01-1"))
NC_DOC = es_id("lead-doc-ws-fin-02")
FP_DOCS = (es_id("lead-doc-ws-mkt-01-0"), es_id("lead-doc-ws-mkt-01-1"))
# The first observation id of this section. The ids below it belong to the
# story and to the analytic of DM1.7.
_LEAD_OBS = 32


def _lead_row(
    lid: int,
    *,
    status: str,
    formed: datetime,
    updated: datetime,
    host: str,
    kinds: list[str],
    weight: float,
    hunt: str | None,
    decisions: list[dict[str, Any]],
    **extra: Any,
) -> dict[str, Any]:
    return {
        "id": lid,
        "status": status,
        "formed_at": iso(formed),
        "updated_at": iso(updated),
        "entities_json": [["host", st.ip_of(host)]],
        "kinds_json": sorted(kinds),
        "weight_at_formation": weight,
        "scope_count": 1,
        "hunt_id": hunt,
        "shadow": False,
        "single_signal": False,
        "decisions_json": decisions,
        **extra,
    }


def _promoted(hunt: dict[str, Any], runs: list[dict[str, Any]]) -> dict[str, Any]:
    """The decision of the settle rule (``mark_promoted``) when every subject has a verdict."""
    return {
        "action": "promoted",
        "at": at_iso(bs._parse(hunt["finished_at"])),
        "by": "system:hunt",
        "investigation_id": next(
            (r["id"] for r in runs if r["verdict"] == "true_positive"), runs[0]["id"]
        ),
        "reason": "finding_verdict",
        "verdicts": [
            {
                "ordinal": r["finding_ordinal"],
                "investigation_id": r["id"],
                "verdict": r["verdict"],
                "confidence": r["confidence"],
            }
            for r in runs
        ],
        "hunt_id": hunt["id"],
    }


def leads(out: States, observations: list[dict[str, Any]]) -> None:
    ip = st.ip_of
    obs: list[dict[str, Any]] = []
    oid = iter(range(_LEAD_OBS, _LEAD_OBS + 20))

    # Lead 7: ws-fin-02 runs certutil with a URL. The hunt finds the download,
    # and its finding investigation needs more information.
    fin = "ws-fin-02"
    obs += [
        bs._obs(
            next(oid),
            entity=("host", ip(fin)),
            kind="novel_process",
            spec="prior-workstation-remote-execution-tooling",
            source="profile",
            born=ago(hours=9, minutes=40),
            summary="ws-fin-02 ran certutil.exe with a URL argument for the first time.",
            weight=0.6,
            lead=L_NOT_CONFIRMED,
        ),
        bs._obs(
            next(oid),
            entity=("host", ip(fin)),
            kind="novel_consumed_port",
            spec="prior-workstation-to-network-device-novel-port",
            source="profile",
            born=ago(hours=9, minutes=30),
            summary="ws-fin-02 reached cam-lobby on tcp/8000, a port cam-lobby has never served.",
            weight=0.5,
            lead=L_NOT_CONFIRMED,
        ),
    ]
    # Lead 8: mac-design-01. Its hunt found no threat three days ago, and
    # soc-ai closed it. A new type of observation reopened it nine hours ago.
    mac = "mac-design-01"
    obs += [
        bs._obs(
            next(oid),
            entity=("host", ip(mac)),
            kind="novel_process",
            spec="prior-workstation-remote-execution-tooling",
            source="profile",
            born=ago(days=3, hours=3, minutes=20),
            summary="mac-design-01 ran rclone, a file transfer tool, for the first time.",
            weight=0.8,
            lead=L_REOPENED,
        ),
        bs._obs(
            next(oid),
            entity=("host", ip(mac)),
            kind="novel_served_port",
            spec="prior-workstation-to-network-device-novel-port",
            source="profile",
            born=ago(days=3, hours=3, minutes=10),
            summary="mac-design-01 reached prn-02 on tcp/8611, a port prn-02 has never served.",
            weight=0.8,
            lead=L_REOPENED,
        ),
        bs._obs(
            next(oid),
            entity=("host", ip(mac)),
            kind="novel_consumed_port",
            spec="prior-server-internet-nonweb-novel-port",
            source="profile",
            born=ago(hours=9),
            summary=f"mac-design-01 connected to {st.CLOUD_SYNC} on tcp/2022, a port it has never used.",
            weight=0.5,
            lead=L_REOPENED,
        ),
    ]
    # Lead 9: ws-mkt-01 runs a remote support tool. Both threat findings of the
    # hunt are false positives.
    mkt = "ws-mkt-01"
    obs += [
        bs._obs(
            next(oid),
            entity=("host", ip(mkt)),
            kind="novel_process",
            spec="prior-workstation-remote-execution-tooling",
            source="profile",
            born=ago(hours=6, minutes=50),
            summary="ws-mkt-01 ran TeamViewer.exe, a remote administration tool, for the first time.",
            weight=0.6,
            lead=L_ALL_FP,
        ),
        bs._obs(
            next(oid),
            entity=("host", ip(mkt)),
            kind="novel_consumed_port",
            spec="prior-workstation-to-network-device-novel-port",
            source="profile",
            born=ago(hours=6, minutes=40),
            summary="ws-mkt-01 reached prn-02 on tcp/515, a port prn-02 has never served.",
            weight=0.5,
            lead=L_ALL_FP,
        ),
    ]
    observations_all = observations + obs

    def lead_objective(row: dict[str, Any], before: datetime | None = None) -> str:
        # The objective a lead hunt starts with names the observations that
        # the lead held at that time.
        held = [o for o in observations_all if before is None or bs._parse(o["born_at"]) < before]
        return bs._lead_objective(row, held)

    # Lead 7 and its hunt.
    row7 = _lead_row(
        L_NOT_CONFIRMED,
        status="promoted",
        formed=ago(hours=9, minutes=25),
        updated=ago(hours=8, minutes=56),
        host=fin,
        kinds=["novel_process", "novel_consumed_port"],
        weight=1.1,
        hunt=H_NOT_CONFIRMED,
        decisions=[],
        investigation_id=NC_INV,
    )
    h7 = bs._hunt(
        H_NOT_CONFIRMED,
        objective=lead_objective(row7),
        kind="lead",
        starter="lead",
        started_by="auto-hunt",
        created=ago(hours=9, minutes=10),
        minutes=14,
        lead_id=L_NOT_CONFIRMED,
        steps=[
            (
                "t_query_events_oql",
                {"oql": f"source.ip:{ip(fin)} AND event.dataset:zeek.http"},
                {"total": 1, "summary": f"certutil fetched a file from {st.DOWNLOAD_HOST}"},
            )
        ],
        report=bs._report(
            f"certutil on ws-fin-02 downloaded a file of 410 KB from {st.DOWNLOAD_HOST}. "
            "The grid holds no record of what ran after the download.",
            [
                bs._finding(
                    "certutil on ws-fin-02 downloaded a file from an outside address",
                    f"ws-fin-02 ran certutil.exe -urlcache against {st.DOWNLOAD_HOST} and "
                    "saved a file of 410 KB.",
                    category="threat",
                    severity="medium",
                    hosts=[fin],
                    citations=[NC_DOC],
                    mitre=["T1105"],
                ),
                bs._finding(
                    "The camera port is the new lobby monitor",
                    "ws-fin-02 opened the stream page of cam-lobby once.",
                    category="observation",
                    severity="info",
                    hosts=[],
                    citations=["zeek.conn"],
                ),
            ],
            mitre=["T1105"],
            confidence=0.6,
        ),
        findings_total=1,
        findings_investigated=1,
        finding_investigations=_plan((0, NC_INV)),
    )
    # One minute after the start of certutil (build_story.departure_documents).
    doc_at = ago(hours=9, minutes=41)
    out.documents.append(
        _doc(
            NC_DOC,
            doc_at,
            "zeek.http",
            ip(fin),
            st.DOWNLOAD_HOST,
            80,
            {"http": {"uri": "/u/tool.bin", "user_agent": "CertUtil URL Agent"}},
        )
    )
    nc = finding_run(
        inv_id=NC_INV,
        hunt=h7,
        ordinal=0,
        anchor=_anchor(
            NC_DOC,
            doc_at,
            h7["report"]["findings"][0]["title"],
            ip(fin),
            st.DOWNLOAD_HOST,
            80,
            "zeek.http",
        ),
        started=bs._parse(h7["created_at"]) + timedelta(minutes=9),
        verdict="needs_more_info",
        confidence=0.45,
        summary=(
            "certutil fetched a file of 410 KB to ws-fin-02. No other host has "
            "traffic to the address. The grid holds no process record of the file, so soc-ai "
            "cannot tell whether the file ran."
        ),
        opening="I look for a process start after the download.",
        citations=[NC_DOC],
        evidence=["certutil fetched a file from an outside address (path alert.event_dataset)"],
        questions=["Did the file from the download run on ws-fin-02?"],
    )
    row7["decisions_json"] = [_promoted(h7, [nc])]
    row7["updated_at"] = h7["finished_at"]

    # Lead 8, its earlier hunt and the reopen.
    h8_created = ago(days=3, hours=2)
    row8 = _lead_row(
        L_REOPENED,
        status="open",
        formed=ago(days=3, hours=3),
        updated=ago(hours=9),
        host=mac,
        kinds=["novel_process", "novel_served_port", "novel_consumed_port"],
        weight=1.6,
        hunt=None,
        decisions=[],
    )
    old8 = dict(row8, kinds_json=["novel_process", "novel_served_port"])
    h8 = bs._hunt(
        H_REOPENED,
        objective=lead_objective(old8, before=h8_created),
        kind="lead",
        starter="lead",
        started_by="auto-hunt",
        created=h8_created,
        minutes=9,
        lead_id=L_REOPENED,
        steps=[
            (
                "t_query_events_oql",
                {"oql": f"source.ip:{ip(mac)} AND event.dataset:zeek.conn"},
                {"summary": "mac-design-01 uses the file shares of fs01 on many days"},
            )
        ],
        report=bs._report(
            "rclone on mac-design-01 copies the design files to fs01. The Mac uses the file "
            "shares of fs01 on many days. The new port on prn-02 is the scan service of the new printer. No threat found.",
            [
                bs._finding(
                    "rclone copies design files to fs01",
                    "The copies go to the share of the design team. The Mac connected to fs01 on "
                    "many days before rclone started.",
                    category="observation",
                    severity="info",
                    hosts=[mac],
                    citations=["zeek.conn"],
                )
            ],
            confidence=0.8,
        ),
        findings_total=0,
        findings_investigated=0,
    )
    closed = at_iso(bs._parse(h8["finished_at"]))
    row8["decisions_json"] = [
        {
            "action": "closed_by_hunt",
            "at": closed,
            "by": "auto-hunt",
            "reason": "hunt_clean",
            "hunt_id": H_REOPENED,
        },
        {"action": "reopened", "at": at_iso(ago(hours=9)), "by": "auto-hunt", "reason": "new_type"},
    ]

    # Lead 9 and its hunt: two threat findings, each a false positive.
    row9 = _lead_row(
        L_ALL_FP,
        status="promoted",
        formed=ago(hours=6, minutes=35),
        updated=ago(hours=5, minutes=50),
        host=mkt,
        kinds=["novel_process", "novel_consumed_port"],
        weight=1.1,
        hunt=H_ALL_FP,
        decisions=[],
        investigation_id=FP_INVS[0],
    )
    h9 = bs._hunt(
        H_ALL_FP,
        objective=lead_objective(row9),
        kind="lead",
        starter="lead",
        started_by="auto-hunt",
        created=ago(hours=6, minutes=20),
        minutes=16,
        lead_id=L_ALL_FP,
        steps=[
            (
                "t_query_events_oql",
                {"oql": f"source.ip:{ip(mkt)} AND destination.port:5938"},
                {"total": 1, "summary": f"one session to {st.REMOTE_TOOL_HOST}:5938"},
            )
        ],
        report=bs._report(
            "ws-mkt-01 ran a TeamViewer session to an outside address and sent print jobs "
            "to prn-02 on a new port. Each finding has a false positive verdict.",
            [
                bs._finding(
                    "TeamViewer session from ws-mkt-01 to an outside address",
                    f"ws-mkt-01 held a TeamViewer session of 38 minutes with {st.REMOTE_TOOL_HOST}.",
                    category="threat",
                    severity="medium",
                    hosts=[mkt],
                    citations=[FP_DOCS[0]],
                    mitre=["T1219"],
                ),
                bs._finding(
                    "Print jobs from ws-mkt-01 to prn-02 on a new port",
                    "ws-mkt-01 made 2 connections to prn-02 on tcp/515, and none before.",
                    category="threat",
                    severity="low",
                    hosts=[mkt, "prn-02"],
                    citations=[FP_DOCS[1]],
                ),
            ],
            mitre=["T1219"],
            confidence=0.7,
        ),
        findings_total=2,
        findings_investigated=2,
        finding_investigations=_plan((0, FP_INVS[0]), (1, FP_INVS[1])),
    )
    fp_texts = (
        (
            st.REMOTE_TOOL_HOST,
            5938,
            "zeek.conn",
            0.9,
            "The help desk opened ticket 4471 for ws-mkt-01 and started the TeamViewer session "
            "from its own account. The session ended when the ticket closed.",
            1,
            "one session of 38 minutes",
        ),
        (
            st.ip_of("prn-02"),
            515,
            "zeek.conn",
            0.85,
            "The print jobs are the poster files of the marketing team. The new print "
            "program of the team sends its jobs to tcp/515.",
            84,
            "the connections of ws-mkt-01 to prn-02, 2 of them on tcp/515",
        ),
    )
    fp_runs = []
    for n, (dst, port, dataset, conf, summary, total, found) in enumerate(fp_texts):
        at = ago(hours=6, minutes=55 - 5 * n)
        out.documents.append(
            _doc(FP_DOCS[n], at, dataset, ip(mkt), dst, port, {"conn": {"duration": 2280.0}})
        )
        fp_runs.append(
            finding_run(
                inv_id=FP_INVS[n],
                hunt=h9,
                ordinal=n,
                anchor=_anchor(
                    FP_DOCS[n],
                    at,
                    h9["report"]["findings"][n]["title"],
                    ip(mkt),
                    dst,
                    port,
                    dataset,
                ),
                started=bs._parse(h9["created_at"]) + timedelta(minutes=8 + 3 * n),
                verdict="false_positive",
                confidence=conf,
                summary=summary,
                opening="I check the help desk record and the print queue.",
                citations=[FP_DOCS[n]],
                steps=[
                    _search(
                        f"source.ip:{ip(mkt)} AND destination.ip:{dst} AND event.dataset:zeek.conn",
                        total,
                        found,
                    )
                ],
                evidence=["The flow matches a known task (path alert.event_dataset)"],
            )
        )
    row9["decisions_json"] = [_promoted(h9, fp_runs)]
    row9["updated_at"] = h9["finished_at"]

    out.add("leads", [row7, row8, row9])
    out.add("entity_observations", obs)
    out.hunts += [h7, h8, h9]
    out.investigations += [nc, *fp_runs]


# ---------------------------------------------------------------------------
# DM1.4, DM1.5: an authorized campaign beyond its authorization, and a closed one
# ---------------------------------------------------------------------------

AUTH_LABEL = "Penetration test of app01"
AUTH_EARLIER_ID, AUTH_ID = 1, 2
CAMPAIGN_JUMP, CAMPAIGN_AUTHORIZED, CAMPAIGN_CLOSED = 1, 2, 3
B_RUNS = {
    "b1": demo_id("campaign-app01-tomcat-login"),
    "b1b": demo_id("campaign-app01-sqli"),
    "b2": demo_id("campaign-app01-war-upload"),
    "b3": demo_id("campaign-app01-webshell"),
}
C_RUN = demo_id("campaign-web01-struts")


def _attack_run(
    seed: str,
    *,
    src: str,
    dst: str,
    port: int,
    at: datetime,
    rule: str,
    impact: str,
    confidence: float,
    summary: str,
    opening: str,
    actions: list[dict[str, Any]] | None = None,
    rows: list[dict[str, Any]] | None = None,
    extra_step: tuple[str, dict[str, Any], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """A true positive between two machines of the Hosts data: the engine reads it as an attack.

    ``rows`` are the Zeek rows of the step. The open step of the page shows them
    (wave 2b detail lane, F1). A run with no rows found no HTTP record. The
    report cites each row by its id: the impact gate of a live deployment keeps
    ``succeeded`` on such a citation alone. ``extra_step`` is a second read, and
    the report cites its rows too.
    """
    alert = bs._flat_alert(
        es_id(seed),
        at,
        rule,
        src,
        dst,
        port,
        sport=51000 + sum(seed.encode()) % 900,
        classtype="Web Application Attack",
    )
    result: dict[str, Any] = {"total": 0, "summary": "no HTTP record of the request"}
    if rows:
        summary_of_rows = "the requests of the alert and their answers"
        result = {"total": len(rows), "summary": summary_of_rows, "hits": rows}
    steps = [("t_query_zeek_logs", {"src_ip": src, "log_types": ["http"]}, result)]
    if extra_step:
        steps.append(extra_step)
    ids = [str(row["_id"]) for _tool, _args, got in steps for row in got.get("hits") or []]
    return bs.authored_run(
        inv_id=demo_id(seed),
        alert=alert,
        started=at + timedelta(minutes=5),
        minutes=3.0,
        verdict="true_positive",
        confidence=confidence,
        summary=summary,
        opening=opening,
        steps=steps,
        evidence=[
            "The request and the answer of the server (tool t_query_zeek_logs)"
            if rows
            else "No HTTP record shows the request or an answer (tool t_query_zeek_logs)"
        ],
        citations=[*(ids or ["tool t_query_zeek_logs returned 0 hits"]), "path alert.rule_name"],
        actions=actions or [],
        report_extra={"impact": impact},
    )


def _zeek_row(
    doc_id: str,
    at: datetime,
    dataset: str,
    source: tuple[str, int],
    destination: tuple[str, int],
    fields: dict[str, Any],
) -> dict[str, Any]:
    """One row of a Zeek read, with the id and the index of its document."""
    return {
        "_id": doc_id,
        "_index": f"logs-{dataset}-default",
        "@timestamp": iso(at),
        "event": {"dataset": dataset, "module": "zeek"},
        "source": {"ip": source[0], "port": source[1]},
        "destination": {"ip": destination[0], "port": destination[1]},
        **fields,
    }


def _http_rows(
    seed: str,
    src: str,
    dst: str,
    at: datetime,
    requests: tuple[tuple[str, str, int, int, int], ...],
    agent: str,
) -> list[dict[str, Any]]:
    """The Zeek HTTP rows of an attack step: the requests and their answers.

    A request is its method, its URI, the status of the answer, and the number
    of body bytes sent and received.
    """
    sport = 51000 + sum(seed.encode()) % 900
    return [
        _zeek_row(
            es_id(f"{seed}-http-{i}"),
            at + timedelta(seconds=20 * i),
            "zeek.http",
            (src, sport + i),
            (dst, 8080),
            {
                "http": {
                    "method": method,
                    "uri": uri,
                    "status_code": status,
                    "request_body_length": sent,
                    "response_body_length": got,
                },
                "user_agent": {"original": agent},
            },
        )
        for i, (method, uri, status, sent, got) in enumerate(requests)
    ]


# The console answers 401 with no account, and 200 with the default one.
_LOGIN_REQUESTS = (
    ("GET", "/manager/html", 401, 0, 2499),
    ("GET", "/manager/html", 200, 0, 18210),
    ("GET", "/manager/text/list", 200, 0, 164),
)
# The upload, the list that holds the new application, and its first page.
_UPLOAD_REQUESTS = (
    ("PUT", "/manager/text/deploy?path=/console", 200, 1204, 57),
    ("GET", "/manager/text/list", 200, 0, 201),
    ("GET", "/console/", 200, 0, 88),
)
_WEB_SHELL_REQUESTS = tuple(
    ("POST", "/console/cmd.jsp", 200, sent, got) for sent, got in ((58, 96), (61, 212), (74, 1840))
)


def _group_query_step(
    seed: str, src: str, dst: str, at: datetime
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """The read that shows the group query of the web shell host to a domain controller."""
    row = _zeek_row(
        es_id(f"{seed}-group-query"),
        at,
        "zeek.dce_rpc",
        (src, 50122),
        (dst, 445),
        {"dce_rpc": {"endpoint": "samr", "operation": "SamrGetMembersInGroup"}},
    )
    return (
        "t_query_zeek_logs",
        {"src_ip": src, "log_types": ["dce_rpc"]},
        {"total": 1, "summary": "the group query of app01 to dc02", "hits": [row]},
    )


def _row_documents(run: dict[str, Any]) -> list[dict[str, Any]]:
    """The documents of the rows that the steps of a run read, for the mock grid."""
    docs = []
    for event in run["events"]:
        if event["kind"] != "tool_result":
            continue
        for row in event["payload"]["result"].get("hits") or []:
            source = {k: v for k, v in row.items() if k not in ("_id", "_index", "@timestamp")}
            ends = (*row["source"].values(), *row["destination"].values())
            docs.append(
                {
                    "_index": row["_index"],
                    "_id": row["_id"],
                    "_source": {
                        "@timestamp": st.es_time(bs._parse(row["@timestamp"])),
                        **source,
                        "network": {"community_id": flow_id(*ends, "tcp")},
                        "host": {"name": st.SENSOR},
                    },
                }
            )
    return docs


def _hold_rows(run: dict[str, Any]) -> list[dict[str, Any]]:
    """Put the records of the steps in the alert context, and return their grid documents.

    The prefetch of an investigation reads the records of the flow and of the hosts of the
    alert. The page joins each cited id to a record of that context, so a cited row that no
    list holds shows its bare id.
    """
    docs = _row_documents(run)
    [context] = [e["payload"] for e in run["events"] if e["kind"] == "enriched_alert_context"]
    flow = context["alert"]["network_community_id"]
    for doc in docs:
        record = SoAlert.from_es_hit(doc).model_dump(mode="json", exclude_none=True)
        same_flow = record["network_community_id"] == flow
        context["community_id_events" if same_flow else "host_events"].append(record)
    return docs


def _machine_keys(tables: dict[str, list[dict[str, Any]]]) -> dict[str, str]:
    return {str(m["name"]): str(m["machine_key"]) for m in tables["host_machine"] if m.get("name")}


# When each stored campaign formed, in hours before the story ends. The row and
# its ``formed`` change state one time: the wait of the campaign starts there.
FORMED_HOURS = {CAMPAIGN_JUMP: 13, CAMPAIGN_AUTHORIZED: 43, CAMPAIGN_CLOSED: 6}


def _placeholder_campaign(cid: int, seed_run: str, title: str, stage: str) -> dict[str, Any]:
    """A withdrawn campaign row that the first rebuild revives with this id.

    ``plan_ids`` revives a withdrawn row whose seed run is a run of the draft,
    so the ids stay 1, 2 and 3 and the decision columns stay as stored. The
    rebuild writes every other column again except ``created_at``. Only the columns that may not be
    null hold a value here.
    """
    return {
        "id": cid,
        "status": "withdrawn",
        "seed_run_id": seed_run,
        "title": title,
        "bottom_line": "",
        "stage": stage,
        "first_event": iso(ago(hours=48)),
        "last_event": iso(ago(hours=48)),
        "member_count": 1,
        "detail": {},
        "built_at": iso(ago(hours=48)),
        "created_at": iso(ago(hours=FORMED_HOURS[cid])),
    }


def campaigns(out: States, tables: dict[str, list[dict[str, Any]]]) -> None:
    keys = _machine_keys(tables)
    ops, app, vpn, web = (st.ip_of(n) for n in ("ws-ops-01", "app01", "vpn01", "web01"))
    # The red team on ws-ops-01 against app01. Only B3 names a third machine.
    b1 = _attack_run(
        "campaign-app01-tomcat-login",
        src=ops,
        dst=app,
        port=8080,
        at=ago(hours=44),
        rule="ET EXPLOIT Apache Tomcat Manager Default Credentials Login",
        impact="succeeded",
        confidence=0.9,
        summary=(
            f"ws-ops-01 ({ops}) logged on to the Tomcat manager of app01 ({app}) with the "
            "default account. The server answered 200 and opened a session."
        ),
        opening="The request carries the default account. I check the answer.",
        rows=_http_rows(
            "campaign-app01-tomcat-login", ops, app, ago(hours=44), _LOGIN_REQUESTS, "curl/8.5.0"
        ),
    )
    b1b = _attack_run(
        "campaign-app01-sqli",
        src=ops,
        dst=app,
        port=8080,
        at=ago(hours=38),
        rule="ET WEB_SERVER SQL Injection Attempt",
        impact="attempted",
        confidence=0.84,
        summary="ws-ops-01 sent a SQL injection string to app01. No HTTP record shows an answer.",
        opening="I check whether app01 answered the request.",
        extra_step=_search(
            f"source.ip:{ops} AND destination.ip:{app} AND event.dataset:zeek.http",
            3,
            "the earlier requests of ws-ops-01 to the Tomcat manager of app01",
        ),
    )
    b2 = _attack_run(
        "campaign-app01-war-upload",
        src=ops,
        dst=app,
        port=8080,
        at=ago(hours=20),
        rule="ET WEB_SERVER Tomcat Manager WAR Upload",
        impact="succeeded",
        confidence=0.88,
        summary="ws-ops-01 uploaded a WAR file to the Tomcat manager of app01, and app01 deployed it.",
        opening="I check whether app01 deployed the file.",
        rows=_http_rows(
            "campaign-app01-war-upload", ops, app, ago(hours=20), _UPLOAD_REQUESTS, "curl/8.5.0"
        ),
    )
    b3_alert = es_id("campaign-app01-webshell")
    b3 = _attack_run(
        "campaign-app01-webshell",
        src=ops,
        dst=app,
        port=8080,
        at=ago(hours=5),
        rule="ET WEB_SERVER JSP Webshell Command Execution",
        impact="succeeded",
        confidence=0.91,
        summary=(
            "ws-ops-01 ran commands through a JSP web shell on app01. One command asked dc02 "
            "for the members of a group of the domain."
        ),
        opening="The request runs a command. I read what the command did.",
        rows=_http_rows(
            "campaign-app01-webshell",
            ops,
            app,
            ago(hours=5),
            _WEB_SHELL_REQUESTS,
            "python-requests/2.31",
        ),
        extra_step=_group_query_step(
            "campaign-app01-webshell",
            app,
            st.ip_of("dc02"),
            ago(hours=5) + timedelta(seconds=41),
        ),
        actions=[
            {
                "tool_name": "escalate_to_case",
                "tool_args": {
                    "alert_id": b3_alert,
                    "case_title": "Web shell on app01 queries the domain",
                    "case_description": (
                        "A web shell on app01 ran a group query against the domain. Confirm "
                        "with the red team that the query is part of the test."
                    ),
                },
                "rationale": "The web shell reached past the target of the test.",
            }
        ],
    )
    # The earlier authorization, a record of a rule list, marked B1 and B1b
    # when they finished. It expired 32 hours ago.
    expired = ago(hours=32)
    for run in (b1, b1b):
        run["authorization_id"] = AUTH_EARLIER_ID
        run["report"]["authorized_activity"] = {
            "state": "matched",
            "id": AUTH_EARLIER_ID,
            "label": AUTH_LABEL,
            "by": st.ANALYSTS[1],
            "expires_at": iso(expired) + "Z",
            "matched_at": run["finished_at"],
        }
    # The struts probe from vpn01. The analyst closed its campaign as a false
    # positive: the VPN appliance runs a health check.
    c1 = _attack_run(
        "campaign-web01-struts",
        src=vpn,
        dst=web,
        port=8080,
        at=ago(hours=7),
        rule="ET EXPLOIT Apache Struts OGNL Injection Attempt",
        impact="attempted",
        confidence=0.8,
        summary=(
            f"vpn01 ({vpn}) sent an OGNL expression to web01 ({web}) on port 8080. No HTTP "
            "record shows an answer."
        ),
        opening="The request holds an OGNL expression. I check the answer of web01.",
    )
    out.investigations += [b1, b1b, b2, b3, c1]
    out.documents += [doc for run in (b1, b2, b3) for doc in _hold_rows(run)]

    parties = [
        {
            "machine_key": keys["ws-ops-01"],
            "role": "actor",
            "name": "ws-ops-01",
            "addresses": [ops],
        },
        {"machine_key": keys["app01"], "role": "target", "name": "app01", "addresses": [app]},
    ]
    out.add(
        "authorized_activity",
        [
            {
                "id": AUTH_EARLIER_ID,
                "label": AUTH_LABEL,
                "note": None,
                "sources": [
                    {"address": ops, "machine_key": keys["ws-ops-01"], "name": "ws-ops-01"}
                ],
                "target_address": app,
                "target_machine_key": keys["app01"],
                "target_name": "app01",
                "rule_names": [b1["rule_name"], b1b["rule_name"]],
                "rule_class": "exploit_attempt",
                "source_investigation_id": b1["id"],
                "starts_at": iso(ago(hours=45)),
                "expires_at": iso(expired),
                "created_by": st.ANALYSTS[1],
                "created_at": iso(ago(hours=43)),
                "campaign_id": None,
                "parties": None,
            },
            {
                # The record of POST /campaigns/{id}/authorize.
                "id": AUTH_ID,
                "label": AUTH_LABEL,
                "note": "The red team retests app01 this week.",
                "sources": [],
                "target_address": "",
                "target_machine_key": None,
                "target_name": None,
                "rule_names": [],
                "rule_class": "",
                "source_investigation_id": None,
                "starts_at": iso(ago(hours=44)),
                "expires_at": iso(ago(hours=-96)),
                "created_by": st.ANALYSTS[1],
                "created_at": iso(ago(hours=9)),
                "campaign_id": CAMPAIGN_AUTHORIZED,
                "parties": parties,
            },
        ],
    )
    jump = _placeholder_campaign(CAMPAIGN_JUMP, bs.BZAR_INV, "jump01 against fs01", "action")
    authorized = _placeholder_campaign(
        CAMPAIGN_AUTHORIZED, b1["id"], "ws-ops-01 against app01", "access"
    )
    authorized.update(
        decision="authorized",
        decided_at=iso(ago(hours=9)),
        decided_by=st.ANALYSTS[1],
        decision_basis={
            "last_event": iso(ago(hours=20)),
            "stage": "access",
            "parties": sorted([keys["ws-ops-01"], keys["app01"]]),
        },
        authorization_id=AUTH_ID,
    )
    closed = _placeholder_campaign(CAMPAIGN_CLOSED, c1["id"], "vpn01 against web01", "attempt")
    closed.update(
        decision="closed",
        close_reason="false_positive",
        decided_by=st.ANALYSTS[0],
        decided_at=iso(ago(hours=3)),
        decision_note="The VPN appliance runs a health check against web01.",
        decision_basis={
            # Later than the event, so the first rebuild does not reopen it.
            "last_event": iso(ago(hours=3)),
            "stage": "attempt",
            "parties": sorted([keys["vpn01"], keys["web01"]]),
        },
    )
    out.add("campaigns", [jump, authorized, closed])
    out.add(
        "campaign_changes",
        [
            {
                "id": 1,
                "campaign_id": CAMPAIGN_JUMP,
                "type": "formed",
                "detail": {},
                "created_at": iso(ago(hours=FORMED_HOURS[CAMPAIGN_JUMP])),
            },
            {
                "id": 2,
                "campaign_id": CAMPAIGN_AUTHORIZED,
                "type": "formed",
                "detail": {},
                "created_at": iso(ago(hours=FORMED_HOURS[CAMPAIGN_AUTHORIZED])),
            },
            {
                "id": 3,
                "campaign_id": CAMPAIGN_AUTHORIZED,
                "type": "decided",
                "detail": {
                    "decision": "authorized",
                    "authorizationId": AUTH_ID,
                    "label": AUTH_LABEL,
                    "by": st.ANALYSTS[1],
                },
                "created_at": iso(ago(hours=9)),
            },
            {
                "id": 4,
                "campaign_id": CAMPAIGN_CLOSED,
                "type": "formed",
                "detail": {},
                "created_at": iso(ago(hours=FORMED_HOURS[CAMPAIGN_CLOSED])),
            },
            {
                "id": 5,
                "campaign_id": CAMPAIGN_CLOSED,
                "type": "decided",
                "detail": {
                    "decision": "closed",
                    "reason": "false_positive",
                    "by": st.ANALYSTS[0],
                    "acknowledge": False,
                },
                "created_at": iso(ago(hours=3)),
            },
        ],
    )


# ---------------------------------------------------------------------------
# DM1.6, DM1.9: the inferred stage and the hunt lines of the jump01 campaign
# ---------------------------------------------------------------------------

H_CAMPAIGN_TP = demo_id("campaign-hunt-jump01-wmi")
H_CAMPAIGN_FP = demo_id("campaign-hunt-fs01-copy")
X_TP = demo_id("campaign-finding-jump01-wmi")
X_FP = demo_id("campaign-finding-fs01-copy")
X_TP_DOC = es_id("campaign-doc-jump01-wmi")
X_FP_DOC = es_id("campaign-doc-fs01-copy")
# The action of the WMI command, minutes before the PsExec alert.
ACTION_LEAD = timedelta(minutes=6)


def campaign_hunts(out: States, by_id: dict[str, dict[str, Any]]) -> None:
    jump, fs, bkp = (st.ip_of(n) for n in ("jump01", "fs01", "bkp01"))
    psexec_at = bs._parse(str((bs._alert_of(by_id[bs.BZAR_INV]) or {})["timestamp"]))
    action_at = psexec_at - ACTION_LEAD

    # The older hunt: an analyst reads the campaign. Its finding is the backup
    # copy of fs01, a false positive.
    fp_hunt = bs._hunt(
        H_CAMPAIGN_FP,
        objective=(
            "Read the campaign jump01 against fs01. Look for data that fs01 sent to other "
            "internal machines after the PsExec service."
        ),
        kind="chat",
        starter="analyst",
        started_by=st.ANALYSTS[0],
        created=ago(hours=12),
        minutes=14,
        steps=[
            (
                "t_query_events_oql",
                {"oql": f"source.ip:{fs} AND destination.port:445"},
                {"total": 1, "summary": "one large transfer to bkp01"},
            )
        ],
        report=bs._report(
            "fs01 sent 3.1 GB over SMB to bkp01 after the PsExec service started.",
            [
                bs._finding(
                    "fs01 sent 3.1 GB over SMB to bkp01",
                    "fs01 wrote 3.1 GB to a share of bkp01 in one transfer.",
                    category="threat",
                    severity="medium",
                    hosts=["fs01", "bkp01"],
                    citations=[X_FP_DOC],
                    mitre=["T1074"],
                )
            ],
            confidence=0.6,
        ),
        findings_total=1,
        findings_investigated=1,
        finding_investigations=_plan((0, X_FP)),
    )
    # The newer hunt: the campaign hunt loop reads the campaign. Its finding is
    # a WMI command from jump01 on fs01, before the PsExec service.
    tp_hunt = bs._hunt(
        H_CAMPAIGN_TP,
        objective="Read the campaign jump01 against fs01 for new activity between its machines.",
        kind="campaign",
        starter="campaign",
        started_by="campaign-hunt",
        created=ago(hours=9),
        minutes=12,
        steps=[
            (
                "t_query_zeek_logs",
                {"src_ip": jump, "log_types": ["dce_rpc"]},
                {"total": 3, "summary": "a WMI method call on fs01, then the PsExec service"},
            )
        ],
        report=bs._report(
            "jump01 ran a remote command on fs01 through WMI six minutes before the PsExec "
            "service. Both go from jump01 to fs01.",
            [
                bs._finding(
                    "jump01 ran a remote command on fs01",
                    "jump01 called ExecMethod of IWbemServices on fs01. This WMI call runs a "
                    "method on another machine.",
                    category="threat",
                    severity="high",
                    hosts=["jump01", "fs01"],
                    citations=[X_TP_DOC],
                    mitre=["T1047"],
                )
            ],
            mitre=["T1047"],
            confidence=0.85,
            assessment="suspicious",
        ),
        findings_total=1,
        findings_investigated=1,
        finding_investigations=_plan((0, X_TP)),
    )
    for hunt in (fp_hunt, tp_hunt):
        hunt["events"][0]["payload"]["campaign_ids"] = [CAMPAIGN_JUMP]
    out.hunts += [fp_hunt, tp_hunt]

    copy_at = ago(hours=12, minutes=40)
    out.documents += [
        _doc(
            X_TP_DOC,
            action_at,
            "zeek.dce_rpc",
            jump,
            fs,
            135,
            {"dce_rpc": {"endpoint": "IWbemServices", "operation": "ExecMethod"}},
        ),
        _doc(
            X_FP_DOC,
            copy_at,
            "zeek.smb_files",
            fs,
            bkp,
            445,
            {"smb_files": {"size": 3_100_000_000}},
        ),
    ]
    out.investigations.append(
        finding_run(
            inv_id=X_FP,
            hunt=fp_hunt,
            ordinal=0,
            anchor=_anchor(
                X_FP_DOC,
                copy_at,
                fp_hunt["report"]["findings"][0]["title"],
                fs,
                bkp,
                445,
                "zeek.smb_files",
            ),
            started=ago(hours=11, minutes=50),
            verdict="false_positive",
            confidence=0.62,
            summary=(
                "The transfer is a copy of the file shares of fs01 to bkp01. The backup job of "
                "bkp01 reads the same shares each night."
            ),
            opening="I compare the transfer with the backup schedule.",
            citations=[X_FP_DOC],
            steps=[
                _search(
                    f"source.ip:{bkp} AND destination.ip:{fs} AND event.dataset:zeek.conn",
                    81,
                    "the reads of the backup job of bkp01, on each night",
                )
            ],
            evidence=["The copy goes to the backup server (path alert.event_dataset)"],
            report_extra={"ends": {"source": fs, "target": bkp}},
        )
    )
    tp = finding_run(
        inv_id=X_TP,
        hunt=tp_hunt,
        ordinal=0,
        anchor=_anchor(
            X_TP_DOC,
            action_at,
            tp_hunt["report"]["findings"][0]["title"],
            jump,
            fs,
            135,
            "zeek.dce_rpc",
        ),
        started=ago(hours=8, minutes=52),
        verdict="true_positive",
        confidence=0.88,
        summary=(
            "jump01 ran a remote command on fs01 through WMI six minutes before the PsExec "
            "service. The PsExec service then started on the same machine."
        ),
        opening="I read the WMI call and the calls after it.",
        citations=[X_TP_DOC],
        steps=[
            _search(
                f"source.ip:{jump} AND destination.ip:{fs} AND event.dataset:zeek.dce_rpc",
                4,
                "the WMI call, and the calls that create and start the PsExec service",
            )
        ],
        evidence=["The WMI record holds the call ExecMethod to fs01 (path alert.event_dataset)"],
        report_extra={
            "impact": "succeeded",
            "stage": "action",
            "event_time": at_iso(action_at),
            "ends": {"source": jump, "target": fs},
        },
    )
    out.investigations.append(tp)
    out.add(
        "hunt_answers",
        [
            {
                "id": n,
                "hunt_id": hunt["id"],
                "subject_type": "campaign",
                "subject_id": CAMPAIGN_JUMP,
                "outcome": "new_activity",
                "finding_ordinal": 0,
                "answered_at": hunt["finished_at"],
            }
            for n, hunt in enumerate((fp_hunt, tp_hunt), start=1)
        ],
    )


# ---------------------------------------------------------------------------
# DM1.7: an approval that soc-ai undid, with the count above the daily limit
# ---------------------------------------------------------------------------

LIMIT_ANALYTIC = bs.SPIKE_ANALYTIC
ANALYST_LIMIT = 4
BLIND_ANALYTIC = "decoy-opencanary-interaction"


def daily_limit(out: States, facts: dict[str, Any]) -> None:
    from soc_ai.hunting.spec import CATALOG_DIR

    spec_text = (CATALOG_DIR / f"{LIMIT_ANALYTIC}.yaml").read_text()
    approver = st.ANALYSTS[1]
    held_at = ago(minutes=30)
    why = f"The analytic wrote 5 hits in 24 hours. Its daily hit limit is {ANALYST_LIMIT}."
    out.add(
        "analytic_state",
        [
            {
                "analytic_id": LIMIT_ANALYTIC,
                "tier": "shipped",
                "status": "shadow",
                "spec_text": None,
                "created_by": approver,
                "created_at": iso(ago(days=10)),
                "updated_at": iso(held_at),
                "reason": why,
            }
        ],
    )
    out.add(
        "analytic_versions",
        [
            {
                "id": 1002,
                "analytic_id": LIMIT_ANALYTIC,
                "from_status": "live",
                "to_status": "retired",
                "who": approver,
                "at": iso(ago(days=10)),
                "why": "The analytic fires on each patch day of the operations team.",
                "spec_before": spec_text,
                "spec_after": spec_text,
                "receipts_json": None,
            },
            {
                "id": 1003,
                "analytic_id": LIMIT_ANALYTIC,
                "from_status": "retired",
                "to_status": "shadow",
                "who": approver,
                "at": iso(ago(days=9)),
                "why": "Measure the analytic in shadow after the change of the patch plan.",
                "spec_before": None,
                "spec_after": None,
                "receipts_json": None,
            },
            {
                # The approval with a daily limit above the limit of the file.
                "id": 1004,
                "analytic_id": LIMIT_ANALYTIC,
                "from_status": "shadow",
                "to_status": "live",
                "who": approver,
                "at": iso(ago(hours=42)),
                "why": "The shadow week holds 2 or 3 hits a day.",
                "spec_before": None,
                "spec_after": None,
                "receipts_json": {
                    "receipts": [],
                    "daily_limit": {"value": ANALYST_LIMIT, "by": approver},
                },
            },
            {
                # The hold that run_self_heal writes on a breach of that limit.
                "id": 1005,
                "analytic_id": LIMIT_ANALYTIC,
                "from_status": "live",
                "to_status": "shadow",
                "who": "system:self-heal",
                "at": iso(held_at),
                "why": why,
                "spec_before": None,
                "spec_after": None,
                "receipts_json": {
                    "evidence": {
                        "breaches": [
                            {
                                "rule": "fire_budget",
                                "hits": 5,
                                "budget": ANALYST_LIMIT,
                                "window_hours": 24,
                                "window_start": _z(held_at - timedelta(hours=24)),
                                "window_end": _z(held_at),
                            }
                        ]
                    }
                },
            },
        ],
    )
    # The hits of the analytic. With observations 6, 12, 15, and 21 of the story, five live
    # hits fall in the 24 hours before the hold. The two after the hold are shadow hits, and
    # so are the two of the shadow week, which an analyst read before the approval.
    read = ago(hours=43)
    out.add(
        "entity_observations",
        [
            bs._spike(27, facts),
            bs._spike(28, facts, shadow=True),
            bs._spike(29, facts, shadow=True),
            bs._spike(30, facts, shadow=True, read_at=read),
            bs._spike(31, facts, shadow=True, read_at=read),
        ],
    )


# ---------------------------------------------------------------------------
# DM1.8: a failed investigation with a later verdict, and one with none
# ---------------------------------------------------------------------------

COBALT_RULE = "ET MALWARE Possible Cobalt Strike Beacon (GET)"
LATER_INV = demo_id("failed-later-verdict-ws-eng-05")
NO_VERDICT_INV = demo_id("failed-no-verdict-ws-mkt-01")
NO_VERDICT_RULE = "ET INFO Observed DNS Query to .cloud TLD"


def failed(out: States) -> None:
    eng05, team = st.ip_of("ws-eng-05"), st.TEAM_SERVER
    beacon = bs.BEACONS["cobalt"]
    started = ago(hours=1)
    alert_id = es_id("failed-later-verdict-ws-eng-05")
    alert = bs._flat_alert(
        alert_id,
        started - timedelta(minutes=8),
        COBALT_RULE,
        eng05,
        team,
        80,
        sport=50991,
    )
    later = bs.authored_run(
        inv_id=LATER_INV,
        alert=alert,
        started=started,
        minutes=4.0,
        verdict="true_positive",
        confidence=0.9,
        summary=(
            f"ws-eng-05 ({eng05}) sends GET requests to {team} every {beacon.period_s} seconds "
            "with the URI and the headers of a Cobalt Strike profile. The address answers each one."
        ),
        opening="The pattern matches a Cobalt Strike profile. I check the cadence.",
        steps=[
            (
                "t_beacon_profile",
                {"src_ip": eng05, "dst_ip": team},
                {
                    "connections": beacon.count,
                    "median_interval_s": beacon.period_s,
                    "jitter_ratio": 0.0,
                },
            )
        ],
        evidence=[
            f"{beacon.count} requests at a {beacon.period_s} s interval "
            f"(tool t_beacon_profile:median_interval_s={beacon.period_s})"
        ],
        citations=[f"tool t_beacon_profile:median_interval_s={beacon.period_s}"],
        actions=[
            {
                "tool_name": "escalate_to_case",
                "tool_args": {
                    "alert_id": alert_id,
                    "case_title": "Cobalt Strike beacon from ws-eng-05",
                    "case_description": "Isolate ws-eng-05. It beacons to a Cobalt Strike team server.",
                },
                "rationale": "A periodic beacon to a team server is an active infection.",
            }
        ],
    )
    # The analyst opened the case, so the true positive waits on nobody.
    events = later["events"]
    events.insert(
        len(events) - 1,
        {
            "kind": "action_executed",
            "sequence": 0,
            "payload": {
                "index": 0,
                "tool_name": "escalate_to_case",
                "title": "Escalate to case",
                "success": True,
                "by": st.ANALYSTS[1],
                "case_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "demo-case:cobalt-ws-eng-05")),
                "at": at_iso(started + timedelta(minutes=9)),
            },
        },
    )
    for n, ev in enumerate(events, start=1):
        ev["sequence"] = n
    out.investigations.append(later)

    # A run that stopped on a gateway timeout. No investigation of its rule
    # and its two machines reached a verdict.
    mkt, dc02 = st.ip_of("ws-mkt-01"), st.ip_of("dc02")
    started = ago(hours=5)
    alert_id = es_id("failed-no-verdict-ws-mkt-01")
    flat = bs._flat_alert(
        alert_id,
        started - timedelta(minutes=3),
        NO_VERDICT_RULE,
        mkt,
        dc02,
        53,
        sport=55210,
        severity=1,
    )
    run = bs.authored_run(
        inv_id=NO_VERDICT_INV,
        alert=flat,
        started=started,
        minutes=2.0,
        verdict="needs_more_info",
        confidence=0.0,
        summary="",
        opening="I read the DNS answers of the query.",
        steps=[],
        evidence=[],
        citations=[],
        actions=[],
    )
    head = [ev for ev in run["events"] if ev["kind"] in ("session_start", "enriched_alert_context")]
    head.append(
        {
            "kind": "error",
            "sequence": 0,
            "payload": {
                "message": "ReadTimeout: the model gateway did not answer in 120 seconds",
                "type": "ReadTimeout",
                "phase": "synthesizer",
            },
        }
    )
    for n, ev in enumerate(head, start=1):
        ev["sequence"] = n
    run.update(
        events=head,
        status="error",
        verdict=None,
        confidence=None,
        summary=None,
        report=None,
    )
    out.investigations.append(run)


# ---------------------------------------------------------------------------
# All of them
# ---------------------------------------------------------------------------


# A hunt that states a suspicion and holds no threat finding (design
# 2026-11-24). The hunt page reads "Suspicious".
H_SUSPICIOUS = demo_id("activity-hunt-svc-backup-logon")


def suspicious(out: States) -> None:
    out.hunts.append(
        bs._hunt(
            H_SUSPICIOUS,
            objective=(
                f"Find logons of {st.BACKUP_ACCOUNT} outside its backup window in the last 2 days."
            ),
            kind="chat",
            starter="analyst",
            started_by=st.ANALYSTS[1],
            created=ago(hours=3, minutes=20),
            minutes=7,
            steps=[
                (
                    "t_query_events_oql",
                    {"oql": f"user.name:{st.BACKUP_ACCOUNT} AND event.code:4624"},
                    {
                        "summary": f"the nightly logons of {st.BACKUP_ACCOUNT} on fs01, and one "
                        "more",
                    },
                )
            ],
            report=bs._report(
                f"Suspicious. {st.BACKUP_ACCOUNT} logged on to fs01 one time more than its "
                "nightly backup needs. No record names the process that used the logon.",
                [
                    bs._finding(
                        # True at each start hour. The extra logon can fall into the backup
                        # hour, so no text states a time of day.
                        f"{st.BACKUP_ACCOUNT} logged on to fs01 one time more than its backup "
                        "needs",
                        "The nightly backup makes one logon on fs01 each night. The grid holds "
                        "one more, from bkp01. The account read no file after that logon.",
                        category="observation",
                        severity="low",
                        hosts=["fs01", "bkp01"],
                        citations=["windows.security"],
                    )
                ],
                confidence=0.55,
                assessment="suspicious",
            ),
            findings_total=0,
            findings_investigated=0,
        )
    )


def build_states(
    *,
    by_id: dict[str, dict[str, Any]],
    tables: dict[str, list[dict[str, Any]]],
    observations: list[dict[str, Any]],
    facts: dict[str, Any],
) -> States:
    """Every state of DM1. ``by_id`` holds the placed recorded runs.

    ``facts`` holds the baselines of the history (build_history.py).
    """
    out = States()
    activity(out, by_id)
    queue(out)
    daily_limit(out, facts)
    leads(out, observations + out.tables.get("entity_observations", []))
    campaigns(out, tables)
    campaign_hunts(out, by_id)
    failed(out)
    suspicious(out)
    _lead_observations(out.investigations, observations + out.tables.get("entity_observations", []))
    return copy.deepcopy(out)
