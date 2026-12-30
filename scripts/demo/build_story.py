#!/usr/bin/env python3
"""Build ``soc_ai/demo/fixtures.json`` (version 2) from the recorded runs and the story.

Usage::

    .venv/bin/python scripts/demo/build_story.py           # write the fixture file
    .venv/bin/python scripts/demo/build_story.py --check   # exit 1 when the file is stale

Inputs:

* ``scripts/demo/recorded_runs.json``: the version 1 set that
  ``build_fixtures.py`` and ``enrich_demo_fixtures.py`` wrote. It holds the
  investigations soc-ai ran on a test grid, sanitized at capture, plus the
  replays, the two recorded hunts, the backtest and the canned chats.
* ``scripts/demo/story.py``: the estate, the label map and the timeline.
* ``scripts/demo/history_facts.json``: the baselines that soc-ai computed from the
  history (``build_history.py --facts``), and the counts of the host page.

* ``scripts/demo/corrections.py``: the recorded sentences that the sample data contradicts.

The build gives every sanitized label a machine of the estate, in the text and
in the captured frames (``scripts/demo/frames.py``). It places each
recorded run on the timeline, and adds what the recorded runs never held:
the host estate (written through the store's own sweep functions), profiles,
observations, leads in every state, a closed grid gap with its review hits, a
held analytic, lead hunts, the alert and telemetry documents of the mock
grid, and the host traffic the host page draws.

Every timestamp is written against ``story.ANCHOR``. The app and the mock
move the anchor to the seed instant at startup (``soc_ai/demo/fixtures.py``).

The output passes three gates before it is written: the mirror patterns of
``scripts/build-public-mirror.sh``, on the text and on each decoded base64 or hex
value (``scripts/encoded_leaks.py``), and the residue sweep of
``soc_ai.oracle.sanitize.unsafe_residue``, with the story's own synthetic
addresses and names allowed. The third one is the rule that each community id is the id
of a flow of the data (``frames.flow_problems``). A hit writes nothing and exits non-zero.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import hashlib
import json
import random
import re
import sys
import tempfile
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.demo import build_history as hist  # noqa: E402
from scripts.demo import corrections  # noqa: E402
from scripts.demo import story as st  # noqa: E402
from scripts.demo.build_fixtures import (  # noqa: E402
    _raw_strings,
    leak_patterns,
    scan_for_leaks,
)
from scripts.demo.frames import (  # noqa: E402
    alert_frame,
    flow_id,
    flow_problems,
    story_frames,
    transport_of,
)
from scripts.encoded_leaks import parse_frame, question_name  # noqa: E402
from soc_ai.demo.fixtures import FIXTURES_VERSION, SEEDED_TABLES, shift_tree  # noqa: E402
from soc_ai.hunting.leads import MAX_DOCUMENT_IDS  # noqa: E402
from soc_ai.so_client.fields import detection_kind_of_alert_payload  # noqa: E402
from soc_ai.store.by_itself import SCHEDULER_ACTOR  # noqa: E402

RECORDED = REPO / "scripts" / "demo" / "recorded_runs.json"
OUT = REPO / "soc_ai" / "demo" / "fixtures.json"

# Crockford base32, the ULID alphabet: deterministic row ids.
_ULID = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def demo_id(seed: str) -> str:
    """A stable 26-character ULID-shaped id ("01DEMO" + 20 hash characters)."""
    digest = hashlib.sha256(f"demo-story:{seed}".encode()).digest()
    return "01DEMO" + "".join(_ULID[b % 32] for b in digest[:20])


def es_id(seed: str) -> str:
    """A stable 20-character Elasticsearch-style document id."""
    digest = hashlib.sha256(f"demo-doc:{seed}".encode()).digest()
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(alphabet[b % 62] for b in digest[:20])


def _parse(value: str) -> datetime:
    """An ISO-8601 string as a naive-UTC datetime."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


ago = st.ago
iso = st.iso


# ---------------------------------------------------------------------------
# The recorded runs
# ---------------------------------------------------------------------------

_LABEL = re.compile(r"\b(?:IP|HOST)_\d+\b")


def relabel(doc: dict[str, Any]) -> dict[str, Any]:
    """Give every sanitized label its machine: keys, values and captured frames."""
    text = json.dumps(doc, ensure_ascii=False)
    text = re.sub(st.HOST_FLAG_PATTERN, st.HOST_FLAG_TEXT, text)

    def _sub(match: re.Match[str]) -> str:
        label = match.group(0)
        table = st.IP_LABELS if label.startswith("IP_") else st.HOST_LABELS
        if label not in table:
            sys.exit(f"story.py gives no value to the label {label}")
        return table[label]

    text = _LABEL.sub(_sub, text)
    macs = {m.ip: mac for m in st.MACHINES if (mac := st.mac_of(m))}
    text = story_frames(text, st.IP_LABELS, st.HOST_LABELS, macs)
    out: dict[str, Any] = json.loads(text)
    left = _LABEL.findall(json.dumps(out))
    if left:
        sys.exit(f"labels left after the relabel: {sorted(set(left))}")
    return out


# ---------------------------------------------------------------------------
# The detector of a recorded alert
# ---------------------------------------------------------------------------

# The test grid fed its synthetic alerts through one pipeline, so each recorded
# alert names Suricata: a BZAR alert and a Sigma alert too. BZAR is a Zeek
# package, and a real grid holds its alert as a Zeek notice. The name of the
# rule names the detector here.
NOTICE_DATASET = "zeek.notice"
_NOTICE_NOTE = "ATTACK::"
_SIGMA_RULE = "SIGMA "
# The recorded name put the package in front of the note. ``notice.note`` holds
# the note alone, and the Alerts page reads the notes that start with ATTACK.
_PACKAGE_AND_NOTE = f"BZAR {_NOTICE_NOTE}"


def rule_dataset(rule: str) -> str | None:
    """The dataset of an alert of *rule*, or None when the name states no detector."""
    if rule.startswith(_NOTICE_NOTE):
        return NOTICE_DATASET
    return "sigma.alert" if rule.startswith(_SIGMA_RULE) else None


def type_recorded_alerts(node: Any) -> Any:
    """Return *node* with each alert record under the detector of its rule.

    A record is the flat alert of the prefetch (``rule_name``) or the raw
    document of a tool result (``rule.name``).
    """
    if isinstance(node, str):
        return node.replace(_PACKAGE_AND_NOTE, _NOTICE_NOTE)
    if isinstance(node, list):
        return [type_recorded_alerts(v) for v in node]
    if not isinstance(node, dict):
        return node
    # The keys too: the alert profile of a host counts by rule name.
    out = {type_recorded_alerts(k): type_recorded_alerts(v) for k, v in node.items()}
    for name, dataset, module in (
        ("rule_name", "event_dataset", "event_module"),
        ("rule.name", "event.dataset", "event.module"),
    ):
        named = rule_dataset(str(out.get(name) or ""))
        if named and out.get(dataset):
            out[dataset], out[module] = named, named.split(".", maxsplit=1)[0]
    return out


def _state_kinds(records: list[dict[str, Any]]) -> None:
    """Give each investigation the type of its alert, as the recorder does.

    The column takes "suricata" when a row states no type. The server corrects
    it when a page reads the row, but the pages that read the column first
    would show the wrong type.
    """
    for record in records:
        alert = _alert_of(record)
        kind = detection_kind_of_alert_payload(alert) if alert else None
        if record.get("kind") is None and kind not in (None, "suricata"):
            record["kind"] = kind


# Hours before the anchor at which each recorded investigation started. The
# record moves as one piece, so its alert and its tool results keep their
# distance from the run.
INVESTIGATION_AGO: dict[str, float] = {
    "01DEMOP3XD42HDDHRAK52AD0PH": 29.0,  # ws-sales-02 downloads an executable
    "01DEMOPGZVMA2X3SZFE25S10GS": 19.0,  # ws-sales-04 Emotet check-in
    "01DEMOMN84EQQ566EMY50AFMFS": 13.5,  # jump01 PsExec to fs01
    "01DEMO8GD7CWRX6QSRMFWGQX8S": 10.5,  # bkp01 upload to cloud storage
    "01DEMOJPTBNRKE8YPZR83GJQ1R": 7.5,  # ws-fin-02 certificate list download
    "01DEMOW495Q7GD3D8WTEJ934AY": 5.5,  # ws-mkt-01 IP lookup
    "01DEMOQ4AEYPXS2WFB1DGEAD7G": 4.5,  # scan01 probes web01
    "01DEMOP0S0DBWC0EW342F59G08": 2.5,  # mac-design-01 Bonjour query
    "01DEMOFA11BACKSYNTHERR0000": 1.75,  # ws-eng-05 Cobalt Strike, pipeline error
}

LONG_LABEL_ALERT = "8N6cTp8BwxVkvmc70vrZ"

# Hours before the anchor of the alert behind each recorded replay.
REPLAY_ALERT_AGO: dict[str, float] = {
    "9N6cTp8BwxVkvmc70vrs": 0.9,  # Quasar RAT on ws-eng-03
    LONG_LABEL_ALERT: 0.6,  # TXT lookup of a long random label from ws-hr-01
    "9F4kTp8BwxVkvmc70zZ9": 2.0,  # Cobalt Strike beacon from ws-eng-05
}

# Who started each recorded run. The test grid recorded "demo". This is the actor that the
# automatic triage of a deployment stores, so Needs you lists the work as done by itself.
_AUTO = SCHEDULER_ACTOR

EMOTET_INV = "01DEMOPGZVMA2X3SZFE25S10GS"
BZAR_INV = "01DEMOMN84EQQ566EMY50AFMFS"
NMI_INV = "01DEMO8GD7CWRX6QSRMFWGQX8S"
URLHAUS_INV = "01DEMOP3XD42HDDHRAK52AD0PH"
CTL_INV = "01DEMOJPTBNRKE8YPZR83GJQ1R"
BONJOUR_INV = "01DEMOP0S0DBWC0EW342F59G08"
FALLBACK_INV = "01DEMOFA11BACKSYNTHERR0000"


def _alert_of(record: dict[str, Any]) -> dict[str, Any] | None:
    for ev in record.get("events") or []:
        if ev.get("kind") == "enriched_alert_context":
            alert = (ev.get("payload") or {}).get("alert")
            return alert if isinstance(alert, dict) else None
    return None


# The upload of bkp01, in its order: the logon, the start, the end after 9 hours, the alert,
# and a second logon. The sensor is back at the start, and the alert comes after the end.
UPLOAD_S = 9 * 3600
UPLOAD_AT = ago(hours=21, minutes=40)
UPLOAD_LOGONS = (UPLOAD_AT - timedelta(minutes=10), ago(hours=12))


def _date_upload(run: dict[str, Any]) -> None:
    """Give the session records in the context of the alert the start of the upload.

    Zeek dates a connection by its start. The test grid gave each record the minute before
    the alert, and a session of 9 hours cannot start there.
    """
    for event in run["events"]:
        if event["kind"] == "enriched_alert_context":
            for record in event["payload"]["community_id_events"]:
                record["timestamp"] = st.es_time(UPLOAD_AT)


def place_investigation(inv: dict[str, Any]) -> dict[str, Any]:
    target = ago(hours=INVESTIGATION_AGO[inv["id"]])
    delta = target - _parse(inv["created_at"])
    out: dict[str, Any] = shift_tree(inv, delta)
    out["created_at"] = iso(target)
    out["finished_at"] = iso(_parse(inv["finished_at"]) + delta)
    if inv["id"] == NMI_INV:
        _date_upload(out)
    alert = _alert_of(out)
    out["community_id"] = (alert or {}).get("network_community_id")
    out["started_by"] = _AUTO
    out["is_fallback"] = inv["id"] == FALLBACK_INV
    return out


def place_replay(replay: dict[str, Any]) -> dict[str, Any]:
    alert = _alert_of(replay)
    target = ago(hours=REPLAY_ALERT_AGO[replay["alert_es_id"]])
    if alert is None or not alert.get("timestamp"):
        anchor_ts = None
        for ev in replay.get("events") or []:
            ts = (ev.get("payload") or {}).get("timestamp")
            if isinstance(ts, str):
                anchor_ts = ts
                break
        delta = target - _parse(anchor_ts) if anchor_ts else timedelta(0)
    else:
        delta = target - _parse(alert["timestamp"])
    out: dict[str, Any] = shift_tree(replay, delta)
    return out


# ---------------------------------------------------------------------------
# Authored investigations
# ---------------------------------------------------------------------------


def _flat_alert(
    alert_id: str,
    at: datetime,
    rule: str,
    src: str,
    dst: str,
    dport: int,
    *,
    sport: int,
    severity: int = 3,
    dataset: str = "suricata.alert",
    **extra: Any,
) -> dict[str, Any]:
    """The flat alert record the pipeline's prefetch writes (SoAlert fields)."""
    base: dict[str, Any] = {
        "id": alert_id,
        "timestamp": st.es_time(at),
        "rule_name": rule,
        "rule_uuid": None,
        "severity_label": {1: "low", 2: "medium", 3: "high"}.get(severity, "high"),
        "severity_score": severity,
        "network_community_id": flow_id(src, sport, dst, dport, transport_of(sport, dport)),
        "source_ip": src,
        "source_port": sport,
        "destination_ip": dst,
        "destination_port": dport,
        "host_name": st.SENSOR,
        "host_ip": [],
        "user_name": None,
        "message": None,
        "tags": [],
        "event_action": None,
        "alert_action": "allowed",
        "classtype": None,
        "event_module": dataset.split(".", maxsplit=1)[0],
        "event_dataset": dataset,
        "event_category": "network",
    }
    base.update(extra)
    return base


def _alert_context(
    alert: dict[str, Any], community_events: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """The payload of the event that the prefetch writes, with no lookup result."""
    return {
        "alert": alert,
        "community_id_events": community_events or [],
        "host_events": [],
        "user_events": [],
        "process_events": [],
        "file_events": [],
        "pivot_summary": None,
        "host_alert_profile": None,
        "prefetch_gaps": [],
        "typed_zeek": None,
        "enrichments": {},
    }


def _flat_of(doc: dict[str, Any]) -> dict[str, Any]:
    """The flat alert record of an alert document of the grid."""
    source = doc["_source"]
    return _flat_alert(
        doc["_id"],
        _parse(source["@timestamp"]),
        source["rule"]["name"],
        source["source"]["ip"],
        source["destination"]["ip"],
        source["destination"]["port"],
        sport=source["source"]["port"],
        severity=source["event"]["severity"],
        dataset=source["event"]["dataset"],
        network_community_id=source["network"]["community_id"],
        rule_uuid=source["rule"].get("uuid"),
        classtype=source["rule"].get("category"),
    )


def give_fallback_context(run: dict[str, Any], alerts: list[dict[str, Any]]) -> None:
    """Give the investigation that failed in the synthesizer the context of its alert.

    The prefetch runs before the synthesizer, so a real investigation holds this event.
    Without it, the page asks whether an address is public. A documentation address is
    not, and the outbound flow of this alert then read "lateral". The alert document
    comes from a replay, so this step runs after ``alert_documents``.
    """
    alert = _flat_of(next(d for d in alerts if d["_id"] == run["alert_es_id"]))
    run["events"].insert(1, {"kind": "enriched_alert_context", "payload": _alert_context(alert)})
    for number, event in enumerate(run["events"], 1):
        event["sequence"] = number
    _flag_ends([run])


def authored_run(
    *,
    inv_id: str,
    alert: dict[str, Any],
    started: datetime,
    minutes: float,
    verdict: str,
    confidence: float,
    summary: str,
    opening: str,
    steps: list[tuple[str, dict[str, Any], dict[str, Any]]],
    evidence: list[str],
    citations: list[str],
    actions: list[dict[str, Any]],
    started_by: str = _AUTO,
    community_events: list[dict[str, Any]] | None = None,
    extra_events: list[dict[str, Any]] | None = None,
    report_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """One investigation row with the event stream a run of the pipeline writes."""
    events: list[dict[str, Any]] = []

    def add(kind: str, payload: dict[str, Any]) -> None:
        events.append({"kind": kind, "sequence": len(events) + 1, "payload": payload})

    add("session_start", {"alert_id": alert["id"], "pipeline": "synth_first"})
    add("enriched_alert_context", _alert_context(alert, community_events))
    add("decision_template_match", {"matched": False, "template_id": None, "verdict": None})
    add("synth_round1_skipped", {"reason": "definitely_investigate"})
    add(
        "investigation_loop_entered",
        {"reason": "definitely_investigate", "round1_verdict": None, "round1_confidence": None},
    )
    add("model_response", {"content": opening, "reasoning_trace": ""})
    for n, (tool, args, result) in enumerate(steps, start=1):
        call_id = f"call-{inv_id[-6:].lower()}-{n}"
        add(
            "tool_call",
            {
                "tool_name": tool,
                "args": json.dumps(args),
                "tool_call_id": call_id,
                "phase": "investigation_loop",
                "round": 1,
            },
        )
        add(
            "tool_result",
            {
                "tool_name": tool,
                "result": result,
                "tool_call_id": call_id,
                "phase": "investigation_loop",
                "round": 1,
            },
        )
    add(
        "investigation_transcript",
        {
            "round": 1,
            "phase": "investigation_loop",
            "evidence": evidence,
            "tentative_verdict": verdict,
            "tentative_summary": summary,
        },
    )
    add(
        "citation_validation",
        {
            "round": 1,
            "counts": {"valid": len(citations), "strict": len(citations), "semantic": 0},
            "total": len(citations),
            "invalid_examples": [],
            "valid_citations": citations,
            "coverage_ratio": 1.0,
            "invalid_ratio": 0.0,
            "per_citation": [
                {
                    "citation": c,
                    "kind": "tool"
                    if c.startswith("tool ")
                    else "path"
                    if c.startswith("path ")
                    else "id",
                    "resolved": True,
                    "resolution_kind": "strict_tool"
                    if c.startswith("tool ")
                    else "strict_path"
                    if c.startswith("path ")
                    else "strict_id",
                }
                for c in citations
            ],
        },
    )
    report: dict[str, Any] = {
        "verdict": verdict,
        "confidence": confidence,
        "summary": summary,
        "citations": citations,
        "recommended_actions": actions,
        "field_reconciliation": None,
        "validator_note": None,
        "local_verdict": None,
    }
    report.update(report_extra or {})
    add("triage_report", dict(report))
    for ev in extra_events or []:
        add(ev["kind"], ev["payload"])
    add("done", {"recommended_count": len(actions)})
    return {
        "id": inv_id,
        "alert_es_id": alert["id"],
        "rule_name": alert["rule_name"],
        "verdict": verdict,
        "confidence": confidence,
        "rationale": None,
        "summary": summary,
        "report": report,
        "src_ip": alert["source_ip"],
        "dest_ip": alert["destination_ip"],
        "community_id": alert["network_community_id"],
        "status": "complete",
        "started_by": started_by,
        "is_fallback": False,
        "created_at": iso(started),
        "finished_at": iso(started + timedelta(minutes=minutes)),
        "events": events,
    }


# The beacon on ws-sales-04: the same rule as the certificate download on
# ws-fin-02, the opposite verdict. The Alerts page shows the mix.
BEACON_INV = demo_id("beacon-ws-sales-04")
BEACON_ALERT = es_id("beacon-ws-sales-04")
BEACON_RULE = "ET HUNTING Periodic Outbound HTTPS Connection Possible Beacon"

# The SMB transfer on the PsExec flow: soc-ai reads it as an admin push. The
# PsExec alert on the same flow is a true positive.
SMB_INV = demo_id("smb-exe-jump01")
SMB_ALERT = es_id("smb-exe-jump01")
SMB_RULE = "ET POLICY SMB2 NT Create AndX Request For an Executable File"

# The follow-up run on the bkp01 upload, after the analyst answered.
FOLLOWUP_INV = demo_id("followup-bkp01")


def _change_verdict(
    run: dict[str, Any], *, by: str, at: datetime, verdict: str, reason: str
) -> None:
    """Change the verdict of a run as the verdict control of the page does.

    The record has the form of ``store.investigations.resolve``. The steps of the run keep
    the verdict of soc-ai.
    """
    from soc_ai.api.webui.routes_actions import _override_actions, _override_headline

    headline = _override_headline(by, reason)
    run["report"] = {
        **run["report"],
        "recommended_actions": _override_actions(
            verdict, user=by, rule_name=run["rule_name"], headline=headline
        ),
        "resolution": {
            "original_verdict": run["verdict"],
            "resolved_via": "manual",
            "resolved_by": by,
            "resolved_at": at_iso(at),
        },
    }
    run.update(verdict=verdict, confidence=1.0, rationale=headline)


def authored_investigations(recorded: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    sales04, c2 = st.ip_of("ws-sales-04"), st.EMOTET_C2
    beacon = BEACONS["emotet"]
    started = ago(hours=18, minutes=10)
    alert = _flat_alert(
        BEACON_ALERT,
        started - timedelta(minutes=6),
        BEACON_RULE,
        sales04,
        c2,
        443,
        sport=50644,
        severity=2,
        zeek_ssl_server_name="cdn-fronted-host.example.com",
        zeek_conn_duration=0.6,
    )
    out.append(
        authored_run(
            inv_id=BEACON_INV,
            alert=alert,
            started=started,
            minutes=3.4,
            verdict="true_positive",
            confidence=0.86,
            summary=(
                f"ws-sales-04 ({sales04}) connects to {c2}:443 every {beacon.period_s} "
                "seconds. The same address is the Emotet command server of the alert two "
                f"hours earlier on this host. The cadence holds for {beacon.count} "
                "connections, each under 2 KB. This is the Emotet beacon."
            ),
            opening="The destination is the Emotet server of the earlier alert. I check the cadence.",
            steps=[
                (
                    "t_prevalence",
                    {"ip": sales04, "peer_ip": c2},
                    {
                        "observed": True,
                        "total_events": beacon.count,
                        "distinct_days": 1,
                        "rarity": "first-seen",
                        "summary": f"{sales04} and {c2}: {beacon.count} connections, "
                        "first seen today.",
                    },
                ),
                (
                    "t_beacon_profile",
                    {"src_ip": sales04, "dst_ip": c2},
                    {
                        "connections": beacon.count,
                        "median_interval_s": beacon.period_s,
                        "jitter_ratio": 0.0,
                        "median_bytes_out": beacon.sent,
                        "verdict_hint": "periodic",
                    },
                ),
                (
                    "t_enrich_ip",
                    {"ip": c2},
                    {
                        "indicator": c2,
                        "indicator_type": "ip",
                        "internal": False,
                        "blocklist_hits": [{"source": "feodo", "label": "Emotet C2"}],
                        "misp_hits": [],
                        "errors": [],
                    },
                ),
            ],
            evidence=[
                f"{beacon.count} connections from {sales04} to {c2} at a {beacon.period_s} s "
                f"interval (tool t_beacon_profile:median_interval_s={beacon.period_s})",
                f"{c2} is on the Feodo list as an Emotet C2 (tool t_enrich_ip:blocklist_hits)",
            ],
            citations=[
                f"tool t_beacon_profile:median_interval_s={beacon.period_s}",
                "tool t_enrich_ip:result.blocklist_hits=[feodo]",
                "tool t_prevalence:rarity=first-seen",
            ],
            actions=[
                {
                    "tool_name": "escalate_to_case",
                    "tool_args": {
                        "alert_id": BEACON_ALERT,
                        "case_title": "Emotet beacon from ws-sales-04",
                        "case_description": (
                            f"ws-sales-04 beacons to the Emotet C2 {c2} every "
                            f"{beacon.period_s} seconds. "
                            "Isolate the host and reset the credentials of its user."
                        ),
                    },
                    "rationale": f"{st.ip_of('ws-sales-04')} contacts a known Emotet command server every "
                    "120 seconds.",
                }
            ],
        )
    )

    # The SMB transfer. It has the flow of the PsExec alert, minutes apart.
    bzar = recorded[BZAR_INV]
    bzar_alert = _alert_of(bzar) or {}
    jump, fs = st.ip_of("jump01"), st.ip_of("fs01")
    bzar_ts = _parse(bzar_alert["timestamp"])
    started = _parse(bzar["created_at"]) + timedelta(minutes=4)
    alert = _flat_alert(
        SMB_ALERT,
        bzar_ts - timedelta(seconds=40),
        SMB_RULE,
        jump,
        fs,
        445,
        sport=int(bzar_alert.get("source_port") or 50321),
        severity=1,
        zeek_smb_name="PSEXESVC.exe",
        zeek_smb_action="SMB::FILE_WRITE",
    )
    out.append(
        authored_run(
            inv_id=SMB_INV,
            alert=alert,
            started=started,
            minutes=2.1,
            verdict="false_positive",
            confidence=0.62,
            summary=(
                f"jump01 ({jump}) wrote PSEXESVC.exe to the ADMIN$ share of fs01 ({fs}). "
                "jump01 is the jump host of the IT team, and the IT team pushes tools with "
                "PsExec. The write alone matches an administrator task."
            ),
            opening="jump01 is the jump host. I check whether IT pushes tools from it.",
            steps=[
                (
                    "t_host_summary",
                    {"ip": jump},
                    {
                        "ip": jump,
                        "hostname": "jump01",
                        "role_guess": "server",
                        "summary": "jump01 serves RDP to the IT team and opens SMB to servers.",
                    },
                ),
                (
                    "t_lookup_runbook",
                    {"query": "PsExec from the jump host"},
                    {"matches": [{"title": "Lateral movement with PsExec", "score": 0.71}]},
                ),
            ],
            evidence=[
                "jump01 is the administration host of the IT team (tool t_host_summary)",
                "PSEXESVC.exe on an ADMIN$ share is the PsExec service binary",
            ],
            citations=["tool t_host_summary:role_guess=server", "path alert.zeek_smb_name"],
            actions=[
                {
                    "tool_name": "ack_alert",
                    "tool_args": {
                        "alert_id": SMB_ALERT,
                        "comment": "PsExec service write from the IT jump host.",
                    },
                    "rationale": f"jump01 ({jump}) pushed a tool to fs01 ({fs}) with PsExec, as the IT team does.",
                }
            ],
        )
    )

    # The follow-up on the bkp01 upload. Same alert, newer run, after the
    # analyst's answer.
    nmi = recorded[NMI_INV]
    nmi_alert = copy.deepcopy(_alert_of(nmi) or {})
    bkp = st.ip_of("bkp01")
    started = ago(hours=9, minutes=40)
    run = authored_run(
        inv_id=FOLLOWUP_INV,
        alert=nmi_alert,
        started=started,
        minutes=4.2,
        verdict="needs_more_info",
        confidence=0.6,
        summary=(
            f"bkp01 ({bkp}) uploaded 4.2 GB to {st.R2_STORAGE} over 9 hours. The backup job "
            "of bkp01 writes to a different provider on a nightly schedule, and this upload "
            f"ran outside it. {st.ADMIN_ACCOUNT} logged on to bkp01 over SSH 10 minutes before "
            "the upload started, and that account runs no backup job. The grid holds no record "
            "of the reason, so soc-ai cannot tell whether a person planned the upload."
        ),
        opening="The first investigation left two questions open. I read the backup job and the logons.",
        steps=[
            (
                "t_query_events_oql",
                {
                    "query": f"source.ip:{bkp} AND destination.ip:{st.R2_STORAGE}",
                    "time_range_minutes": 1440,
                },
                {"total": 1, "summary": "one 9-hour session, 4.2 GB out, 4.1 MB in"},
            ),
            (
                "t_query_events_oql",
                {
                    "query": f"host.ip:{bkp} AND event.dataset:system.auth AND "
                    f"user.name:{st.ADMIN_ACCOUNT}",
                    "time_range_minutes": 1440,
                },
                {
                    "total": 2,
                    "summary": f"{st.ADMIN_ACCOUNT} logged on to bkp01 over SSH before the "
                    "upload started, and again after it ended",
                },
            ),
        ],
        evidence=[
            "The backup job of bkp01 writes to another provider at night (tool t_query_events_oql)",
            f"{st.ADMIN_ACCOUNT} logged on to bkp01 10 minutes before the upload started "
            "(tool t_query_events_oql)",
        ],
        citations=[
            "tool t_query_events_oql returned 1 hits",
            f"tool t_query_events_oql:user.name={st.ADMIN_ACCOUNT}",
        ],
        actions=[],
        started_by="r.patel",
    )
    # The grid does not say whether a person planned the upload, and an analyst asked. The
    # change is on Needs you until a person escalates.
    _change_verdict(
        run,
        by=st.ANALYSTS[1],
        at=ago(hours=9, minutes=20),
        verdict="true_positive",
        reason=f"The owner of {st.ADMIN_ACCOUNT} planned no upload",
    )
    out.append(run)
    out += rule_decision_runs()
    return out


# The open false positives of one rule (round 3, the rule decision). soc-ai
# reads three backup clients as false positives, and the automatic acknowledge
# holds each one. Two are confident and one has weak evidence, so the page of
# the rule shows both groups. The beacon rule above holds the other case: an
# open false positive (CTL_INV) beside a true positive (BEACON_INV).
DROPBOX_RULE = "ET POLICY Dropbox.com Offsite File Backup in Use"
# (machine, confidence, hold reason or None, hours before the anchor)
_DROPBOX_RUNS: tuple[tuple[str, float, str | None, float], ...] = (
    ("ws-mkt-01", 0.86, "high_stakes", 7.0),
    ("ws-hr-01", 0.83, None, 31.0),
    ("ws-eng-03", 0.55, "below_threshold", 52.0),
)
# The rule of the standing decision of the demo: the IP lookups of ws-mkt-01.
IPIFY_RULE = "ET INFO External IP Lookup Domain (ipify .org) in DNS Lookup"


# What t_prevalence says of a pair of the ordinary traffic. It names no count, because the
# history moves by whole weeks.
COMMON_PAIR = {
    "observed": True,
    "is_novel": False,
    "rarity": "common",
    "summary": "The grid holds traffic of this pair on many days.",
}


def rule_decision_runs() -> list[dict[str, Any]]:
    """The three false positives of :data:`DROPBOX_RULE`, each with its hold."""
    out: list[dict[str, Any]] = []
    for n, (name, confidence, reason, hours) in enumerate(_DROPBOX_RUNS, start=1):
        src = st.ip_of(name)
        alert_id = es_id(f"dropbox-{name}")
        started = ago(hours=hours)
        alert = _flat_alert(
            alert_id,
            started - timedelta(minutes=3),
            DROPBOX_RULE,
            src,
            st.CLOUD_SYNC,
            443,
            sport=51000 + n,
            severity=3,
            classtype="Potential Corporate Privacy Violation",
        )
        held = (
            []
            if reason is None
            else [
                {
                    "kind": "auto_ack_skipped",
                    "payload": {
                        "es_id": alert_id,
                        "reason": reason,
                        "confidence": confidence,
                        "threshold": 0.7,
                    },
                }
            ]
        )
        out.append(
            authored_run(
                inv_id=demo_id(f"dropbox-{name}"),
                alert=alert,
                started=started,
                minutes=1.8,
                verdict="false_positive",
                confidence=confidence,
                summary=(
                    f"{name} ({src}) synced files to the backup service at {st.CLOUD_SYNC}. "
                    "The client of the service runs on the workstations of the team, and the "
                    "grid holds traffic of this pair on many days."
                ),
                opening=f"I check whether {name} syncs to this service on other days.",
                steps=[
                    (
                        "t_prevalence",
                        {"ip": src, "peer_ip": st.CLOUD_SYNC},
                        COMMON_PAIR,
                    )
                ],
                evidence=[
                    f"{name} syncs to {st.CLOUD_SYNC} on many days (tool t_prevalence)",
                ],
                citations=["tool t_prevalence:rarity=common"],
                actions=[
                    {
                        "tool_name": "ack_alert",
                        "tool_args": {"alert_id": alert_id},
                        "rationale": (
                            f"{name} ({src}) synced files to {st.CLOUD_SYNC} with the backup "
                            "client of the workstations."
                        ),
                    }
                ],
                extra_events=held,
            )
        )
    return out


# The analyst decided on the IP lookup rule at this time.
IPIFY_DECIDED = ago(days=6)


def rule_decision_rows(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One standing decision in force: the fold "Standing rule decisions" shows it.

    The decision acknowledged each alert of the rule that was there, and soc-ai acknowledged
    each later one under it. ``alert_documents`` sets the state on the same alerts.
    """
    decided = IPIFY_DECIDED
    times = [
        _parse(a["_source"]["@timestamp"])
        for a in alerts
        if a["_source"].get("rule", {}).get("name") == IPIFY_RULE
        and a["_source"]["event"]["acknowledged"]
    ]
    before = sum(at < decided for at in times)
    return [
        {
            "id": 1,
            "rule_name": IPIFY_RULE,
            "decision": "standing",
            "include_weak": False,
            "note": "The IP lookups of the marketing tools. Known.",
            "decided_by": st.ANALYSTS[0],
            "decided_at": iso(decided),
            "state": "done",
            "alerts": before,
            "failed": 0,
            "investigations": 1,
            "acknowledged": len(times) - before,
            "finished_at": iso(decided + timedelta(minutes=1)),
            "ends_at": iso(decided + timedelta(days=30)),
            "detail": {"selected": 1, "held": 0, "cluster": before - 1, "already": 0},
        }
    ]


# ---------------------------------------------------------------------------
# The mock grid: alert documents
# ---------------------------------------------------------------------------

# Severity label per rule, where the recorded alert carried none.
_SEVERITY: dict[str, str] = {
    "ETPRO TROJAN Win32/Emotet CnC Activity (POST)": "high",
    "ET DROP urlhaus.abuse.ch malware distribution URL": "high",
    "ATTACK::Execution_Service_Creation": "high",
    "ET MALWARE Quasar RAT CnC Checkin": "high",
    "ET MALWARE Possible Cobalt Strike Beacon (GET)": "high",
    "SOC-AI ANALYTIC Long Connection Asymmetric Bytes First-Seen FQDN": "medium",
    "ET WEB_SPECIFIC_APPS Possible SQL Injection UNION SELECT": "medium",
    "ET MALWARE Potential DNS Command and Control via TXT queries": "high",
    "SIGMA Kerberos Network Traffic RC4 Ticket Encryption": "high",
    SMB_RULE: "low",
}


_SEVERITY_SCORE = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _fill_severity(records: list[dict[str, Any]]) -> None:
    """Give each recorded alert with no label the label of its mock grid document.

    The Alerts row read the label of the mock document, and the investigation
    page read the context alert: "High" in the list and "Alert severity
    Unknown" on the page (cloud review D1). The score follows the label, as in
    ``alert_doc``.
    """
    for record in records:
        alert = _alert_of(record)
        if alert is None or alert.get("severity_label"):
            continue
        label = _SEVERITY.get(str(alert.get("rule_name") or ""), "low")
        alert["severity_label"] = label
        alert["severity_score"] = _SEVERITY_SCORE[label]


# The model quoted the signature_severity of the rule metadata as "severity
# Major", next to an alert severity of High (cloud review D1). The demo text
# names the field, so a reader does not see a third severity.
_BARE_MAJOR = re.compile(r"(?<!signature )(?<!signature_)\bseverity ('?)Major")


def _name_signature_severity(node: Any) -> Any:
    """Return *node* with each bare "severity Major" named as the signature severity."""
    if isinstance(node, str):
        return _BARE_MAJOR.sub(r"signature severity \1Major", node)
    if isinstance(node, dict):
        return {k: _name_signature_severity(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_name_signature_severity(v) for v in node]
    return node


def _flag_ends(records: list[dict[str, Any]]) -> None:
    """State for each end of an authored alert whether it is internal.

    The page reads that flag from the enrichment. With no flag it asks whether the address
    is public, and a documentation address is not. An outbound flow of the story then read
    "lateral". The entry holds no lookup result, because no lookup stands behind it.
    """
    for record in records:
        for event in record.get("events") or []:
            payload = event.get("payload") or {}
            if event.get("kind") != "enriched_alert_context" or payload.get("enrichments"):
                continue
            alert = payload.get("alert") or {}
            ends = [alert.get("source_ip"), alert.get("destination_ip")]
            payload["enrichments"] = {
                ip: {"indicator": ip, "indicator_type": "ip", "internal": ip in st.BY_IP}
                for ip in ends
                if ip
            }


def _as_grid_alert(source: dict[str, Any]) -> dict[str, Any]:
    """Return the document as the grid holds an alert of its dataset.

    A Zeek notice has its name in ``notice.note``. Security Onion gives it no
    ``rule`` block, no ``alert`` tag and no ``event.kind``, so the Alerts page
    reads it by its dataset (``alerts_query.NOTICE_SOURCE_OQL``). A document
    with both forms would count two times.
    """
    if source["event"]["dataset"] != NOTICE_DATASET:
        return source
    out = {k: v for k, v in source.items() if k not in ("rule", "tags")}
    out["event"] = {k: v for k, v in source["event"].items() if k != "kind"}
    out["notice"] = {"note": source["rule"]["name"]}
    return out


# The times of the test grid inside a raw message. The demo moves ``@timestamp`` at its
# start, and it cannot move a time inside a text. The record holds the time once.
_MESSAGE_TIMES = ("timestamp", "ts", "capture_file")


def _raw_message(text: str, **ends: Any) -> str:
    """The raw message of a record, with the values of *ends* and with no time of its own."""
    try:
        raw = json.loads(text)
    except ValueError:
        return text
    if not isinstance(raw, dict):
        return text
    kept = {key: value for key, value in raw.items() if key not in _MESSAGE_TIMES}
    return json.dumps({**kept, **ends}, separators=(",", ":"), ensure_ascii=False)


def _repeat_message(text: str, src: str, sport: int, flow: str) -> str:
    """The raw message of a repeat of an alert. *flow* is the community id of the repeat.

    Each repeat took the message of the alert that soc-ai investigated, with the source
    address, the source port and the captured frame of that alert.
    """
    raw = json.loads(text)
    ends: dict[str, Any] = {"src_ip": src, "src_port": sport}
    if packet := raw.get("packet"):
        macs = {m.ip: mac for m in st.MACHINES if (mac := st.mac_of(m))}
        frame = alert_frame(packet, src, sport, macs)
        ends["packet"] = base64.b64encode(frame).decode()
    number = int.from_bytes(hashlib.sha256(flow.encode()).digest()[:6], "big")
    return _raw_message(text, **ends, community_id=flow, flow_id=number)


def alert_doc(
    flat: dict[str, Any],
    *,
    at: datetime | None = None,
    doc_id: str | None = None,
    src: str | None = None,
    sport: int | None = None,
    acked: bool = False,
    escalated: bool = False,
) -> dict[str, Any]:
    """One alert document of the mock grid, from a flat alert record."""
    rule = str(flat.get("rule_name") or "")
    dataset = str(flat.get("event_dataset") or "suricata.alert")
    when = at or _parse(str(flat["timestamp"]))
    label = flat.get("severity_label") or _SEVERITY.get(rule, "low")
    source_ip, source_port = src or flat["source_ip"], sport or flat["source_port"]
    dest_ip, dest_port = flat["destination_ip"], flat["destination_port"]
    transport = transport_of(source_port, dest_port)
    # The recorded alert of the investigation that failed holds no id.
    known = flat.get("network_community_id") is not None
    flow = flow_id(source_ip, source_port, dest_ip, dest_port, transport) if known else None
    message = flat.get("message")
    if message and flow and (src or sport):
        message = _repeat_message(message, source_ip, source_port, flow)
    source: dict[str, Any] = {
        "@timestamp": st.es_time(when),
        "event": {
            "kind": "alert",
            "dataset": dataset,
            "module": dataset.split(".", maxsplit=1)[0],
            "category": "network",
            "severity": _SEVERITY_SCORE.get(str(label), 1),
            "severity_label": label,
            "acknowledged": acked,
            "escalated": escalated,
        },
        "tags": ["alert"],
        "rule": {"name": rule, "uuid": flat.get("rule_uuid"), "category": flat.get("classtype")},
        "source": {"ip": source_ip, "port": source_port},
        "destination": {"ip": dest_ip, "port": dest_port},
        "network": {"community_id": flow, "transport": transport},
        "host": {"name": st.SENSOR},
        "observer": {"name": st.SENSOR},
    }
    if message:
        source["message"] = _raw_message(message)
    return {
        "_index": f"logs-{dataset}-default",
        "_id": doc_id or str(flat["id"]),
        "_source": _as_grid_alert(source),
    }


# Repeat firings of a rule on the grid, beside the alert a run investigated:
# (investigation id, how many more, spread in hours, newest hours before the
# investigated alert or None for after it, extra sources).
_REPEATS: tuple[tuple[str, int, float, tuple[str, ...]], ...] = (
    # The IP lookup fires all week, from the marketing host and two others.
    ("01DEMOW495Q7GD3D8WTEJ934AY", 17, 160.0, ("ws-mkt-01", "ws-ops-01", "ws-hr-01")),
    # The certificate download fires on every Windows host once a day or so.
    ("01DEMOJPTBNRKE8YPZR83GJQ1R", 11, 150.0, ("ws-fin-02", "ws-mkt-01", "ws-it-02")),
    # The scanner sweeps web01 for half an hour.
    ("01DEMOQ4AEYPXS2WFB1DGEAD7G", 24, 0.5, ("scan01",)),
    # Bonjour discovery from the design Mac, 22 times in the week.
    ("01DEMOP0S0DBWC0EW342F59G08", 21, 150.0, ("mac-design-01",)),
    # The Emotet POST check-in repeats a few times.
    (EMOTET_INV, 3, 1.5, ("ws-sales-04",)),
)


def alert_documents(
    investigations: list[dict[str, Any]], replays: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    by_id = {inv["id"]: inv for inv in investigations}
    escalated_alerts = {str((_alert_of(by_id[BZAR_INV]) or {}).get("id"))}
    for inv in investigations:
        # A hunt finding investigation anchors on a telemetry document, not on
        # an alert (story_states.py writes that document).
        if inv.get("started_by") == "backtest" or inv.get("kind") == "hunt":
            continue
        flat = _alert_of(inv)
        if flat is None:
            continue
        if any(d["_id"] == flat["id"] for d in docs):
            continue  # the follow-up run shares its alert with the first run
        docs.append(
            alert_doc(
                flat,
                acked=flat["rule_name"] == IPIFY_RULE,  # The standing decision covers it.
                escalated=str(flat["id"]) in escalated_alerts,
            )
        )
    for replay in replays:
        flat = _alert_of(replay)
        if flat is not None:
            docs.append(alert_doc(flat))
    # The pipeline-error run has no prefetch context: its alert is the Cobalt
    # Strike replay's alert, already in the list above.
    for inv_id, count, spread, hosts in _REPEATS:
        flat = _alert_of(by_id[inv_id])
        assert flat is not None
        first = _parse(str(flat["timestamp"]))
        for n in range(1, count + 1):
            host = hosts[n % len(hosts)]
            when = first - timedelta(hours=spread * n / (count + 1))
            if inv_id == "01DEMOQ4AEYPXS2WFB1DGEAD7G":
                when = first - timedelta(minutes=75 * n / count)
            docs.append(
                alert_doc(
                    flat,
                    at=when,
                    doc_id=es_id(f"{inv_id}:{n}"),
                    src=st.ip_of(host),
                    sport=40000 + n * 37,
                    acked=flat["rule_name"] == IPIFY_RULE,
                )
            )
    # The Quasar check-in repeats while it waits for a verdict.
    quasar = next(r for r in replays if r["alert_es_id"] == "9N6cTp8BwxVkvmc70vrs")
    flat = _alert_of(quasar)
    assert flat is not None
    for n in range(1, 4):
        docs.append(
            alert_doc(
                flat,
                at=_parse(str(flat["timestamp"])) - timedelta(minutes=12 * n),
                doc_id=es_id(f"quasar:{n}"),
                sport=51000 + n,
            )
        )
    # Alerts the story names that no run investigated.
    jump, dc01 = st.ip_of("jump01"), st.ip_of("dc01")
    bzar_flat = _alert_of(by_id[BZAR_INV]) or {}
    bzar_ts = _parse(str(bzar_flat["timestamp"]))
    kerberoast = _flat_alert(
        "3N6cTp8BwxVkvmc70vqd",
        bzar_ts - timedelta(minutes=35),
        "SIGMA Kerberos Network Traffic RC4 Ticket Encryption",
        jump,
        dc01,
        88,
        sport=50290,
        dataset="sigma.alert",
    )
    docs.append(alert_doc(kerberoast, acked=True, escalated=True))
    # The same rule six hours earlier: ws-it-02 started a service on app01. No
    # run investigated it, and it is not on the case, so the group stays in the
    # queue with one escalated alert of two.
    older = _flat_alert(
        "yd6cTp8BwxVkvmc70vpY",
        ago(hours=20, minutes=30),
        "ATTACK::Execution_Service_Creation",
        st.ip_of("ws-it-02"),
        st.ip_of("app01"),
        445,
        sport=49882,
        dataset=NOTICE_DATASET,
    )
    docs.append(alert_doc(older))
    # The SMB write on the PsExec flow, with its own run (see SMB_INV).
    tor = _flat_alert(
        "2d6cTp8BwxVkvmc70vqR",
        ago(hours=16),
        "ET TOR Known Tor Exit Node Traffic group 1",
        st.TOR_EXIT,
        st.ip_of("vpn01"),
        22,
        sport=41022,
        severity=1,
    )
    for n in range(4):
        docs.append(
            alert_doc(
                tor,
                at=ago(hours=16 + 9 * n),
                doc_id="2d6cTp8BwxVkvmc70vqR" if n == 0 else es_id(f"tor:{n}"),
                acked=True,
            )
        )
    whitespace = _flat_alert(
        "7N6cTp8BwxVkvmc70vrO",
        ago(hours=40),
        "ET HUNTING Possible Cobalt Strike Extra Whitespace HTTP Response",
        st.WEB_FRONT,
        st.ip_of("ws-ops-01"),
        51200,
        sport=443,
        severity=1,
    )
    docs.append(alert_doc(whitespace, acked=True))
    return docs


def smb_alert_document(smb_run: dict[str, Any]) -> dict[str, Any]:
    flat = _alert_of(smb_run)
    assert flat is not None
    return alert_doc(flat)


# ---------------------------------------------------------------------------
# The mock grid: telemetry documents
# ---------------------------------------------------------------------------


def _lookup_fields(
    name: str, qtype: str, rcode: str, *, addresses: tuple[str, ...] = (), answer: str = ""
) -> dict[str, Any]:
    """The fields of a DNS question and its answer, as Security Onion names them."""
    dns: dict[str, Any] = {
        "query": {"name": name, "type_name": qtype},
        "response": {"code_name": rcode},
    }
    if addresses:
        dns["resolved_ip"] = list(addresses)
    if answer:
        dns["answers"] = {"name": [answer]}
    return {"dns": dns}


# What the DNS server said to the question of an alert, by the type of the question. The
# recorded investigations of the two rules show both answers.
_ANSWER_OF = {1: ("A", "NOERROR", st.IP_ECHO), 16: ("TXT", "NXDOMAIN", ())}


def lookup_documents(
    alerts: list[dict[str, Any]], replays: list[dict[str, Any]], known: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The Zeek record of the DNS question behind each alert that shows the question.

    The captured frame of an alert names the question. The replay of the lookup with the
    long label names its question in the context. The other alerts of a DNS rule name
    none, so the grid holds no record of them.
    """
    flows = {
        d["_source"]["network"]["community_id"]
        for d in known
        if d["_source"]["event"]["dataset"] == "zeek.dns"
    }

    def record(alert: dict[str, Any], doc_id: str, fields: dict[str, Any]) -> dict[str, Any]:
        source = alert["_source"]
        return {
            "_index": "logs-zeek.dns-default",
            "_id": doc_id,
            "_source": {
                "@timestamp": source["@timestamp"],
                "event": {"dataset": "zeek.dns", "module": "zeek", "category": "network"},
                "source": source["source"],
                "destination": source["destination"],
                "network": {**source["network"], "protocol": "dns"},
                "host": {"name": st.SENSOR},
                "observer": {"name": st.SENSOR},
                **fields,
            },
        }

    out = []
    for alert in alerts:
        packet = json.loads(alert["_source"].get("message") or "{}").get("packet")
        if not packet or alert["_source"]["network"]["community_id"] in flows:
            continue
        data = base64.b64decode(packet)
        frame = parse_frame(data)
        name = question_name(data, frame) if frame else None
        assert name is not None
        qtype, rcode, addresses = _ANSWER_OF[int.from_bytes(data[-4:-2], "big")]
        fields = _lookup_fields(name, qtype, rcode, addresses=addresses)
        out.append(record(alert, es_id(f"lookup:{alert['_id']}"), fields))
    [replay] = [r for r in replays if r["alert_es_id"] == LONG_LABEL_ALERT]
    [context] = [e["payload"] for e in replay["events"] if e["kind"] == "enriched_alert_context"]
    [flat] = context["community_id_events"]
    [answer] = [
        found[0]
        for e in replay["events"]
        if e["kind"] == "tool_result"
        and isinstance(result := e["payload"].get("result"), dict)
        and (found := result.get("zeek.dns.answers"))
    ]
    [alert] = [a for a in alerts if a["_id"] == LONG_LABEL_ALERT]
    fields = _lookup_fields(
        flat["zeek_dns_query"], flat["zeek_dns_qtype"], flat["zeek_dns_rcode_name"], answer=answer
    )
    return [*out, record(alert, flat["id"], fields)]


def _flat_to_doc(flat: dict[str, Any]) -> dict[str, Any]:
    """A prefetched event record (flat SoAlert fields) as the grid document it came from."""
    dataset = str(flat.get("event_dataset") or "zeek.conn")
    source: dict[str, Any] = {
        "@timestamp": flat.get("timestamp"),
        "event": {
            "dataset": dataset,
            "module": flat.get("event_module") or dataset.split(".", maxsplit=1)[0],
            "category": flat.get("event_category") or "network",
            "action": flat.get("event_action"),
        },
        "source": {"ip": flat.get("source_ip"), "port": flat.get("source_port")},
        "destination": {"ip": flat.get("destination_ip"), "port": flat.get("destination_port")},
        "network": {"community_id": flat.get("network_community_id")},
        "host": {"name": flat.get("host_name") or st.SENSOR},
        "observer": {"name": st.SENSOR},
    }
    if flat.get("rule_name"):
        source["rule"] = {"name": flat["rule_name"]}
        source["event"]["kind"] = "alert"
        source["tags"] = ["alert"]
        source = _as_grid_alert(source)
    if flat.get("user_name"):
        source["user"] = {"name": flat["user_name"]}
    zeek: dict[str, Any] = {}
    for key, value in flat.items():
        # A lookup takes the fields that a grid gives it (_lookup_fields).
        if key.startswith("zeek_dns_") and dataset == "zeek.dns":
            continue
        if key.startswith("zeek_") and value not in (None, [], ""):
            zeek[key[len("zeek_") :]] = value
    if zeek:
        source["zeek"] = zeek
    if dataset == "zeek.dns":
        source |= _lookup_fields(
            flat["zeek_dns_query"], flat["zeek_dns_qtype"], flat["zeek_dns_rcode_name"]
        )
    if flat.get("message"):
        source["message"] = _raw_message(flat["message"])
    return {"_index": f"logs-{dataset}-default", "_id": str(flat["id"]), "_source": source}


def cited_documents(investigations: list[dict[str, Any]], known: set[str]) -> list[dict[str, Any]]:
    """The grid documents the recorded runs cite by id, rebuilt from their prefetch."""
    out: list[dict[str, Any]] = []
    for inv in investigations:
        cites = {
            str(c)
            for c in ((inv.get("report") or {}).get("citations") or [])
            if re.fullmatch(r"[A-Za-z0-9_-]{18,24}", str(c))
        }
        if not cites:
            continue
        for ev in inv.get("events") or []:
            payload = ev.get("payload") or {}
            if ev.get("kind") != "enriched_alert_context":
                continue
            for group in ("community_id_events", "host_events"):
                for flat in payload.get(group) or []:
                    fid = str(flat.get("id") or "")
                    if fid in cites and fid not in known:
                        known.add(fid)
                        out.append(_flat_to_doc(flat))
    return out


# The two DCSync documents the catalog trail's hunt cites
# (soc_ai/demo/catalog_trail.py, _FIRED_SAMPLE_IDS). The trail fires about two
# days back.
_DCSYNC_IDS = ("demo-4662-000001", "demo-4662-000002")


def windows_documents() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    fired = ago(hours=48, minutes=61)
    for n, doc_id in enumerate(_DCSYNC_IDS):
        out.append(
            {
                "_index": "logs-windows.forwarded-default",
                "_id": doc_id,
                "_source": {
                    "@timestamp": st.es_time(fired + timedelta(minutes=3 * n)),
                    "event": {
                        "dataset": "windows.security",
                        "module": "windows",
                        "code": "4662",
                        "action": "directory-service-object-access",
                        "category": "iam",
                    },
                    "host": {"name": f"dc01.{st.ORG_DOMAIN}", "ip": [st.ip_of("dc01")]},
                    "user": {"name": st.ADMIN_ACCOUNT, "domain": "DEMO"},
                    "source": {"ip": st.ip_of("ws-it-02")},
                    "winlog": {
                        "event_id": "4662",
                        "channel": "Security",
                        "event_data": {
                            "SubjectUserName": st.ADMIN_ACCOUNT,
                            "AccessMask": "0x100",
                            "Properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
                            "ObjectType": "domainDNS",
                        },
                    },
                    "message": (
                        "An operation was performed on an object. Replicating Directory "
                        "Changes, requested by a user account."
                    ),
                },
            }
        )
    # Logons the host pages and the hunts name.
    logons = (
        (
            st.ip_of("bkp01"),
            "bkp01",
            st.ADMIN_ACCOUNT,
            UPLOAD_LOGONS[0],
            "system.auth",
            "ws-it-02",
        ),
        (
            st.ip_of("jump01"),
            "jump01",
            st.KERBEROAST_ACCOUNT,
            ago(hours=14, minutes=45),
            "windows.security",
            "ws-it-02",
        ),
        (
            st.ip_of("fs01"),
            "fs01",
            st.KERBEROAST_ACCOUNT,
            ago(hours=14, minutes=31),
            "windows.security",
            "ws-it-02",
        ),
        # The logon that the hunt for svc-backup finds. The nightly backup makes the others.
        (
            st.ip_of("fs01"),
            "fs01",
            st.BACKUP_ACCOUNT,
            ago(hours=5),
            "windows.security",
            "bkp01",
        ),
        (
            st.ip_of("bkp01"),
            "bkp01",
            st.ADMIN_ACCOUNT,
            UPLOAD_LOGONS[1],
            "system.auth",
            "ws-it-02",
        ),
    )
    for n, (ip, host, user, when, dataset, src) in enumerate(logons):
        out.append(
            {
                "_index": f"logs-{dataset}-default",
                "_id": es_id(f"logon:{n}"),
                "_source": {
                    "@timestamp": st.es_time(when),
                    "event": {
                        "dataset": dataset,
                        "category": "authentication",
                        "outcome": "success",
                        "code": "4624" if dataset == "windows.security" else None,
                    },
                    "host": {"name": host, "ip": [ip]},
                    "user": {"name": user},
                    "source": {"ip": st.ip_of(src)},
                },
            }
        )
    return out


# The upload of bkp01, with the numbers that its recorded investigation states.
_UPLOAD = {
    "state": "SF",
    "duration": float(UPLOAD_S),
    "orig_bytes": 4_200_000_000,
    "resp_bytes": 4_100_000,
}


# The rounds of a row of the slice, when a report states how often it occurred.
_ROUNDS: dict[tuple[str, str], tuple[int, ...]] = {
    # One session of 9 hours carried the upload.
    ("zeek.conn", "bkp01"): (2,),
    # story_documents writes these two.
    ("zeek.dns", "prn-02"): (),
    ("zeek.kerberos", "jump01"): (),
    # No sign of PsExec and no SSH session of ws-it-02 on bkp01 comes before the first one.
    ("zeek.smb_mapping", "jump01"): (0, 1),
    ("zeek.dce_rpc", "jump01"): (0,),
    ("zeek.ssh", "ws-it-02"): (0,),
}


def network_documents() -> list[dict[str, Any]]:
    """A thin slice of Zeek telemetry, so the dataset inventory reads like a grid.

    The host page draws its traffic from ``traffic`` (an aggregate the mock
    answers), so these documents only need to exist per dataset.
    """
    out: list[dict[str, Any]] = []
    samples = (
        ("zeek.conn", "ws-mkt-01", "dc01", 53, {"conn": {"state": "SF", "duration": 0.01}}),
        ("zeek.conn", "ws-sales-04", st.EMOTET_C2, 443, {"conn": {"state": "SF", "duration": 0.6}}),
        ("zeek.conn", "bkp01", st.R2_STORAGE, 443, {"conn": _UPLOAD}),
        ("zeek.dns", "ws-hr-01", "dc02", 53, {"dns": {"query": f"intranet.{st.ORG_DOMAIN}"}}),
        ("zeek.dns", "prn-02", "dc01", 53, {"dns": {"query": "updates.example.com"}}),
        (
            "zeek.ssl",
            "ws-fin-02",
            st.UPDATE_CDN,
            443,
            {"ssl": {"server_name": "ctldl.windowsupdate.com"}},
        ),
        ("zeek.http", "ws-sales-02", st.DROPPER_HOST, 80, {"http": {"uri": "/img/preview.png"}}),
        ("zeek.smb_mapping", "jump01", "fs01", 445, {"smb_mapping": {"path": "\\\\fs01\\ADMIN$"}}),
        ("zeek.dce_rpc", "jump01", "fs01", 445, {"dce_rpc": {"operation": "CreateServiceWOW64W"}}),
        ("zeek.kerberos", "jump01", "dc01", 88, {"kerberos": {"cipher": "rc4-hmac"}}),
        ("zeek.ssh", "ws-it-02", "bkp01", 22, {"ssh": {"auth_success": True}}),
        (
            "zeek.files",
            "ws-sales-02",
            st.DROPPER_HOST,
            80,
            {"files": {"mime_type": "application/x-dosexec"}},
        ),
    )
    for n, (dataset, src, dst, port, zeek) in enumerate(samples):
        src_ip = st.ip_of(src) if src in st.BY_NAME else src
        dst_ip = st.ip_of(dst) if dst in st.BY_NAME else dst
        for k in _ROUNDS.get((dataset, src), (0, 1, 2)):
            when = UPLOAD_AT if zeek == {"conn": _UPLOAD} else ago(hours=1 + 7 * k + n)
            if st.GAP_START <= when < st.GAP_END:
                continue  # the sensor was down
            # No port of a recorded alert: the same ends and ports are the same flow.
            sport = 49200 + n * 11 + k
            flow = flow_id(src_ip, sport, dst_ip, port, transport_of(sport, port))
            out.append(
                {
                    "_index": f"logs-{dataset}-default",
                    "_id": es_id(f"net:{n}:{k}"),
                    "_source": {
                        "@timestamp": st.es_time(when),
                        "event": {"dataset": dataset, "module": "zeek", "category": "network"},
                        "source": {"ip": src_ip, "port": sport},
                        "destination": {"ip": dst_ip, "port": port},
                        "network": {"community_id": flow},
                        "host": {"name": st.SENSOR},
                        "zeek": zeek,
                    },
                }
            )
    return out


# The update poll of the printer that the DNS hunt describes. It starts when the sensor is
# back, so the hunt sees the hours after the gap.
POLL_NAME, POLL_PERIOD_S = "updates.example.com", 300


def story_documents() -> list[dict[str, Any]]:
    """The records that a hunt or an observation of the story states."""
    writer = hist.Writer(hist.START, hist.END, random.Random("story"))
    prn, dc01 = st.ip_of("prn-02"), st.ip_of("dc01")
    at = st.GAP_END.replace(tzinfo=UTC)
    while at < hist.END:
        writer.dns(at, prn, dc01, POLL_NAME, st.FIRMWARE_CDN)
        at += timedelta(seconds=POLL_PERIOD_S)

    def kerberos(when: datetime, src: str, user: str, service: str, **fields: Any) -> None:
        writer.add(
            when.replace(tzinfo=UTC),
            "zeek.kerberos",
            {
                "source.ip": st.ip_of(src),
                "destination.ip": dc01,
                "destination.port": 88,
                "zeek.kerberos.client": f"{user}/{hist.REALM}",
                "zeek.kerberos.service": service,
                **fields,
            },
        )

    # The one ticket that the Sigma alert reports.
    kerberos(
        ago(hours=15, minutes=41, seconds=3),
        "jump01",
        st.KERBEROAST_ACCOUNT,
        "MSSQLSvc/app01",
        **{"zeek.kerberos.cipher": "rc4-hmac", "user.name": st.KERBEROAST_ACCOUNT},
    )
    # One wrong password of each of four people on the VPN.
    for hours, name in (
        (11.5, "ws-mkt-01"),
        (10, "ws-hr-01"),
        (8.5, "ws-eng-05"),
        (6.5, "ws-fin-02"),
    ):
        kerberos(
            ago(hours=hours),
            "vpn01",
            str(st.BY_NAME[name].owner),
            f"krbtgt/{hist.REALM}",
            **{"zeek.kerberos.error_msg": "KDC_ERR_PREAUTH_FAILED"},
        )
    # The session on ws-it-02 before its first logon to bkp01.
    writer.flow(
        (UPLOAD_LOGONS[0] - timedelta(minutes=6)).replace(tzinfo=UTC),
        st.ip_of("vpn01"),
        st.ip_of("ws-it-02"),
        3389,
        service="rdp",
    )
    return hist.finish(writer, "story")


# ---------------------------------------------------------------------------
# The mock grid: host traffic for the host page
# ---------------------------------------------------------------------------


def _peer(ip: str, direction: str, port: int, per_day: float) -> dict[str, Any]:
    return {"ip": ip, "direction": direction, "port": port, "per_day": per_day}


# The logons that the story adds, by host: (account, logons of the week).
_STORY_USERS: dict[str, tuple[tuple[str, int], ...]] = {
    "dc01": ((st.KERBEROAST_ACCOUNT, 2),),
    "fs01": ((st.KERBEROAST_ACCOUNT, 1),),
    "jump01": ((st.KERBEROAST_ACCOUNT, 1),),
    "bkp01": ((st.ADMIN_ACCOUNT, len(UPLOAD_LOGONS)),),
}


def _story_peers(
    documents: list[dict[str, Any]], ordinary: dict[str, set[tuple[str, str, int]]]
) -> dict[str, list[dict[str, Any]]]:
    """The connections of the story as peers of their two ends, counted from the records.

    A peer has the times of its first and its last record, and the rate that gives the count of
    the records in that span. So the host page and a search of the grid state one number. The
    ordinary traffic keeps its own rate, so a pair that it holds gets no second peer. The
    sensor gap splits a peer, because the page counts nothing inside the gap.
    """
    times: dict[tuple[str, str, int, bool], list[datetime]] = {}
    for doc in documents:
        source = doc["_source"]
        if source["event"]["dataset"] == "zeek.conn":
            at = _parse(source["@timestamp"])
            src, dst, port = (
                source["source"]["ip"],
                source["destination"]["ip"],
                source["destination"]["port"],
            )
            times.setdefault((src, dst, port, at < st.GAP_END), []).append(at)
    out: dict[str, list[dict[str, Any]]] = {}
    for (src, dst, port, _before), found in times.items():
        first, until = min(found), max(found) + timedelta(seconds=1)
        per_day = len(found) * timedelta(days=1) / (until - first)
        for host, peer, way in ((src, dst, "out"), (dst, src, "in")):
            if (peer, way, port) not in ordinary.get(host, set()):
                span = {"since": st.es_time(first), "until": st.es_time(until)}
                out.setdefault(host, []).append(_peer(peer, way, port, per_day) | span)
    return out


def traffic(facts: dict[str, Any], documents: list[dict[str, Any]]) -> dict[str, Any]:
    """The traffic model of the host page: the counts of the history, plus the story.

    ``hours`` gives the connections of each hour of the day, for a weekday and for a day of
    the weekend. ``pattern`` is the rough shape for a grid that does not read ``hours``. A
    peer with ``since`` belongs to the story, so its rate holds in each hour of the day.
    """
    ordinary = {
        ip: {(p["ip"], p["direction"], p["port"]) for p in found["peers"]}
        for ip, found in facts["hosts"].items()
    }
    of_story = _story_peers(documents, ordinary)
    hosts: dict[str, Any] = {}
    for m in st.MACHINES:
        found = facts["hosts"].get(m.ip)
        if found is None:  # the new address: its records are in the documents
            continue
        name = m.name or ""
        peers = [_peer(p["ip"], p["direction"], p["port"], p["per_day"]) for p in found["peers"]]
        peers += of_story.get(m.ip, [])
        hosts[m.ip] = {"pattern": m.pattern, "hours": found["hours"], "peers": peers}
        if m.agent:
            users = [*found["users"], *(list(row) for row in _STORY_USERS.get(name, ()))]
            hosts[m.ip] |= {"agent": m.name, "users": users}
    return {
        "silent": [{"start": st.es_time(st.GAP_START), "end": st.es_time(st.GAP_END)}],
        "hosts": hosts,
    }


# ---------------------------------------------------------------------------
# The host estate, written through the sweep's own store functions
# ---------------------------------------------------------------------------


def _mac(m: st.Machine) -> str | None:
    return st.mac_of(m)


def _agent_id(m: st.Machine) -> str | None:
    return st.agent_id_of(m)


def _facts(m: st.Machine, observed: datetime, counts: dict[str, Any]) -> list[Any]:
    from soc_ai.dossier.types import STRENGTH_CONFIDENCE, Fact

    def fact(name: str, value: str, source: str, evidence: str, strength: str = "strong") -> Fact:
        return Fact(
            field=name,
            value=value,
            confidence=STRENGTH_CONFIDENCE[strength],  # type: ignore[index]
            strength=strength,  # type: ignore[arg-type]
            source=source,  # type: ignore[arg-type]
            evidence=[evidence],
            observed_at=observed,
        )

    out: list[Fact] = []
    if m.name and m.agent:
        out.append(fact("hostname", m.name, "hostlog", f"{m.name} (from hostlog)"))
    elif m.name and m.dhcp:
        out.append(fact("hostname", m.name, "banner", f"{m.name} (from dhcp)"))
    elif m.dns_only:
        name = f"hv01.{st.ORG_DOMAIN}"
        out.append(fact("hostname", name, "telemetry", f"{name} (from dns, 188 answers agree)"))
    else:
        out.append(Fact(field="hostname", evidence=["no hostname signal in window"]))
    if m.os_family:
        source = "hostlog" if m.agent else "banner"
        out.append(fact("os_family", m.os_family, source, f"{m.os_family} (from {source})"))
    if m.os_detail:
        source = "hostlog" if m.agent else "banner"
        out.append(fact("os_detail", m.os_detail, source, f"{m.os_detail} (from {source})"))
    if m.role:
        source = "hostlog" if m.kind == "workstation" else "behaviour"
        out.append(fact("role", m.role, source, m.role_evidence or m.role, m.role_strength))
    mac = _mac(m)
    if mac:
        source = "hostlog" if m.agent else "banner"
        label = "hostlog" if m.agent else "dhcp"
        out.append(fact("mac", mac, source, f"{mac} (from {label})"))
    if m.services:
        answered = {(proto, port): n for proto, port, n in counts.get("services", ())}
        out.append(
            Fact(
                field="services_offered",
                value=", ".join(f"{proto}/{port}" for proto, port in m.services),
                value_json=[
                    {
                        "port": port,
                        "proto": proto,
                        "count": answered.get((proto, port), 0),
                        "service": None,
                    }
                    for proto, port in m.services
                ],
                confidence=STRENGTH_CONFIDENCE["strong"],
                strength="strong",
                source="behaviour",
                evidence=[m.role_evidence or "answered ports"],
                observed_at=observed,
            )
        )
    if m.agent and m.os_family == "windows":
        out.append(
            fact(
                "domain_membership",
                st.ORG_DOMAIN,
                "hostlog",
                f"{st.ORG_DOMAIN} (from hostlog: the agent reports the domain)",
            )
        )
    return out


# Table rows the estate writes, dumped from the scratch store in this order.
_ESTATE_TABLES = ("host_machine", "host_dossier", "host_dossier_field", "dossier_run")


async def _build_estate(data_dir: Path, counts: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """The host tables, from the store. ``counts`` holds the ``hosts`` of the facts."""
    from soc_ai.config import Settings
    from soc_ai.dossier.types import DhcpLease
    from soc_ai.store import host_dossier as dossier_store
    from soc_ai.store import host_machines
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
    from soc_ai.store.models import Base, DossierRun
    from sqlalchemy import select

    settings = Settings(
        so_host="https://so.example.com",
        so_username="demo",
        so_password="demo-placeholder-unused",
        es_hosts=["http://127.0.0.1:9200"],
        litellm_base_url="http://127.0.0.1:9200",
        soc_ai_data_dir=data_dir,
        _env_file=None,  # type: ignore[call-arg]
    )
    engine = make_engine(settings)
    await run_migrations(engine)
    sm = make_sessionmaker(engine)
    now = st.ANCHOR
    built = now - timedelta(minutes=38)
    agents: list[Any] = []
    leases: list[Any] = []
    dns_names: dict[str, str] = {}
    written = 0
    async with sm() as db:
        for m in st.MACHINES:
            found = counts.get(m.ip) or {}
            last = now - timedelta(minutes=m.last_minutes)
            host = await dossier_store.upsert_host(
                db,
                m.ip,
                first_seen=now - timedelta(days=m.first_days),
                last_seen=last,
                last_observed_at=last,
                event_count=found.get("events") or len(hist.newcomer_documents()),
                last_built_at=built,
                build_error=None,
                now=built,
            )
            if m.dns_only:
                dns_names[m.ip] = f"hv01.{st.ORG_DOMAIN}"
            for fact in _facts(m, last, found):
                await dossier_store.upsert_inferred(db, host, fact, now=built)
                written += 1
            agent_id, mac = _agent_id(m), _mac(m)
            if agent_id and m.name:
                agents.append(
                    host_machines.AgentClaim(
                        agent_id=agent_id,
                        name=m.name,
                        os=m.os_detail,
                        macs=(mac,) if mac else (),
                        addresses=(m.ip,),
                        last_report=last,
                        docs=found.get("agent_events", 0),
                    )
                )
            if m.dhcp and mac:
                leases.append(
                    DhcpLease(
                        ip=m.ip,
                        mac=mac,
                        hostname=m.name,
                        first_seen=now - timedelta(days=m.first_days),
                        last_seen=last,
                    )
                )
        db.add(
            DossierRun(
                started_at=built - timedelta(minutes=3),
                finished_at=built,
                trigger="schedule",
                hosts_seen=len(st.MACHINES),
                hosts_built=len(st.MACHINES),
                fields_written=written,
            )
        )
        await db.commit()
    async with sm() as db:
        for m in st.MACHINES:
            for name, value in m.declared.items():
                await dossier_store.set_override(
                    db,
                    m.ip,
                    name,
                    value,
                    actor=st.ANALYSTS[1],
                    note="Declared at onboarding.",
                    now=built - timedelta(days=20),
                )
    async with sm() as db:
        facts = await host_machines.load_address_facts(
            db,
            dns_names=dns_names,
            now=now,
            min_confidence=dossier_store.DEFAULT_MIN_CONFIDENCE,
            staleness_hours=dossier_store.DEFAULT_STALENESS_HOURS,
        )
    clustering = host_machines.cluster_machines(facts, agents=agents, leases=leases)
    async with sm() as db:
        await host_machines.persist_clustering(db, clustering, facts, now=built)

    out: dict[str, list[dict[str, Any]]] = {}
    tables = {t.name: t for t in Base.metadata.sorted_tables}
    async with sm() as db:
        for name in _ESTATE_TABLES:
            table = tables[name]
            rows = (await db.execute(select(table).order_by(*table.primary_key.columns))).all()
            out[name] = [dict(row._mapping) for row in rows]
    await engine.dispose()
    return out


def _clamp(value: Any) -> Any:
    """A row value as fixture JSON. A datetime past the anchor is a server
    default the scratch store stamped at build time; it becomes the anchor."""
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(UTC).replace(tzinfo=None)
        return iso(min(value, st.ANCHOR))
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}.*", value):
        try:
            parsed = _parse(value)
        except ValueError:
            return value
        return iso(min(parsed, st.ANCHOR)) if parsed > st.ANCHOR else value
    if isinstance(value, dict):
        return {k: _clamp(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clamp(v) for v in value]
    return value


def estate_tables(facts: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    with tempfile.TemporaryDirectory(prefix="soc-ai-story-") as tmp:
        raw = asyncio.run(_build_estate(Path(tmp), facts["hosts"]))
    tables = {name: [_clamp(row) for row in rows] for name, rows in raw.items()}
    _shape_estate(tables)
    return tables


def _shape_estate(tables: dict[str, list[dict[str, Any]]]) -> None:
    """Give the estate the states a real sweep shows over time.

    One role guess the sweep has not confirmed for five days (stale), one
    address the sweep failed to build, one declaration the evidence keeps
    disagreeing with (a conflict that prompts the operator), and one machine
    the sweep last built four days ago.
    """
    dossiers = {row["ip"]: row for row in tables["host_dossier"]}
    by_dossier: dict[int, dict[str, dict[str, Any]]] = {}
    for row in tables["host_dossier_field"]:
        by_dossier.setdefault(row["dossier_id"], {})[row["field"]] = row
    # build01: the role guess is five days old.
    build01 = dossiers[st.ip_of("build01")]
    role = by_dossier[build01["id"]]["role"]
    role["inferred_last_run_at"] = iso(ago(days=5))
    role["inferred_last_seen"] = iso(ago(days=5))
    # cam-lobby: the last build failed.
    cam = dossiers[st.ip_of("cam-lobby")]
    cam["build_error"] = "The grid timed out on the services pass for this address."
    # vpn01: the last clean build is four days old.
    vpn = dossiers[st.ip_of("vpn01")]
    vpn["last_built_at"] = iso(ago(days=4, hours=2))
    # scan01: declared a security appliance. Every build reads a server, so
    # the console asks the operator to confirm the declaration.
    scan = dossiers[st.ip_of("scan01")]
    role = by_dossier[scan["id"]]["role"]
    role["conflict_kind"] = "mismatch"
    role["conflict_first_seen_at"] = iso(ago(days=3))
    role["conflict_observations"] = 3
    role["conflict_last_prompted_at"] = iso(ago(hours=5))
    role["conflict_prompt_count"] = 1


# ---------------------------------------------------------------------------
# Profiles: what is normal for each host
# ---------------------------------------------------------------------------


def at_iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat() + "+00:00"


def profile_rows(facts: dict[str, Any]) -> list[dict[str, Any]]:
    """The baselines that soc-ai computed from the history, as store rows."""
    built = iso(ago(minutes=50))
    return [{"id": n, **row, "built_at": built} for n, row in enumerate(facts["profiles"], 1)]


def weekly_profile_ids(rows: list[dict[str, Any]]) -> list[int]:
    """The rows that move with the history, by whole weeks (soc_ai/demo/fixtures.py).

    The new address is not in the history. Its records and its rows move by the exact
    time of the start.
    """
    new = {m.ip for m in st.MACHINES if m.first_days < hist.DAYS}
    return [row["id"] for row in rows if row["entity_key"] not in new]


def work_rate(facts: dict[str, Any], name: str) -> float:
    """The connections of an ordinary working hour of a host, from its baseline."""
    ip = st.ip_of(name)
    (row,) = (
        r
        for r in facts["profiles"]
        if r["entity_key"] == ip and r["dimension"] == "connection_rate"
    )
    return float(row["vector_json"]["work"]["median"])


# ---------------------------------------------------------------------------
# Observations, leads, the grid gap and the held analytic
# ---------------------------------------------------------------------------

GAP_ID = 1
HELD_ANALYTIC = "profile-connection-rate-collapsed"
SPIKE_ANALYTIC = "profile-connection-rate-spiked"

# Lead ids, in the order the leads formed.
L_BUILD, L_PRINTER, L_BEACON, L_JUMP, L_IT, L_ENG = 1, 2, 3, 4, 5, 6

H_JUMP = demo_id("lead-hunt-jump01")
H_BEACON = demo_id("lead-hunt-ws-sales-04")
H_ENG = demo_id("lead-hunt-ws-eng-03")
H_BUILD = demo_id("lead-hunt-build01")


def _fp(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]


def _obs(
    oid: int,
    *,
    entity: tuple[str, str],
    kind: str,
    spec: str,
    source: str,
    born: datetime,
    summary: str,
    weight: float,
    shadow: bool = False,
    lead: int | None = None,
    observed: datetime | None = None,
    read_at: datetime | None = None,
    evidence: dict[str, Any] | None = None,
    statistic: tuple[str, float, float] | None = None,
    document_ids: list[str] | None = None,
    occurrences: int = 1,
    dismissed: tuple[str, str, str, datetime] | None = None,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": oid,
        "entity_kind": entity[0],
        "entity_key": entity[1],
        "kind": kind,
        "spec_id": spec,
        "fingerprint": _fp(spec, entity[1], summary),
        "birth_weight": weight,
        "born_at": iso(born),
        "first_seen_at": iso(born),
        "observed_at": iso(observed or born),
        "occurrences": occurrences,
        "summary": summary,
        "evidence_json": evidence,
        "source": source,
        "shadow": shadow,
        "read_at": iso(read_at) if read_at else None,
        "lead_id": lead,
        "document_ids": document_ids,
    }
    if statistic:
        row["statistic"], row["statistic_value"], row["baseline_value"] = statistic
    if dismissed:
        reason, note, by, at = dismissed
        row.update(
            dismissed_reason=reason, dismissed_note=note, dismissed_by=by, dismissed_at=iso(at)
        )
    return row


def _receipts(ids: list[str], fields: list[str], fires: int, entities: list[str]) -> dict[str, Any]:
    return {
        "receipts": {
            "matched_ids": ids,
            "matched_fields": fields,
            "dry_run": {"window_days": 30, "fires": fires, "entities": entities},
            "overlap": [],
            "baseline": None,
            "complete": True,
            "missing": [],
        },
        "sample_ids": ids,
    }


@dataclass(frozen=True)
class Beacon:
    """The connections of a host that calls one server at a fixed period.

    The grid holds each connection (:func:`beacon_documents`). The investigation, the hunt
    and the lead take their numbers from here, so all of them state what the grid holds.
    """

    host: str
    peer: str
    port: int
    count: int
    period_s: int
    last: datetime
    # The bytes of each connection, out and in.
    sent: int
    received: int
    service: str
    # The request of each connection, for a beacon over HTTP.
    http: dict[str, Any] | None = None

    def at(self, n: int) -> datetime:
        """The time of connection ``n``. The first one is 0."""
        return self.last - timedelta(seconds=self.period_s * (self.count - 1 - n))


BEACONS: dict[str, Beacon] = {
    # The sensor was down until 22 h before the anchor, and the lead counts 30 connections
    # in one hour. So the period is two minutes.
    "emotet": Beacon(
        "ws-sales-04",
        st.EMOTET_C2,
        443,
        count=61,
        period_s=120,
        last=ago(hours=18, minutes=41),
        sent=1480,
        received=390,
        service="ssl",
    ),
    # The last request comes at the time of the second alert of the rule.
    "cobalt": Beacon(
        "ws-eng-05",
        st.TEAM_SERVER,
        80,
        count=52,
        period_s=60,
        last=ago(hours=1, minutes=8),
        sent=412,
        received=236,
        service="http",
        http={
            "http": {"method": "GET", "uri": "/submit.php?id=1289471632", "status_code": 200},
            "user_agent": {"original": "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)"},
        },
    ),
}


def beacon_documents() -> dict[str, list[dict[str, Any]]]:
    """The connection records of each beacon in time order, and its HTTP records."""
    out: dict[str, list[dict[str, Any]]] = {}
    for name, beacon in BEACONS.items():
        writer = hist.Writer(hist.START, hist.END, random.Random(f"beacon:{name}"))
        for n in range(beacon.count):
            at = beacon.at(n).replace(tzinfo=UTC)
            flow = writer.flow(
                at,
                st.ip_of(beacon.host),
                beacon.peer,
                beacon.port,
                service=beacon.service,
                sent=beacon.sent,
            )
            for record in flow:
                record.fields |= {
                    "network.bytes": beacon.sent + beacon.received,
                    "server.bytes": beacon.received,
                    "server.packets": 4,
                    "event.duration": 0.6,
                }
                if beacon.http:
                    ends = {
                        key: value
                        for key, value in record.fields.items()
                        if key.startswith(("source.", "destination.", "network.community_id"))
                    }
                    writer.add(at, "zeek.http", {**ends, **beacon.http})
        out[name] = hist.finish(writer, f"beacon:{name}")
    return out


def _spike_records(records: list[dict[str, Any]]) -> list[str]:
    """The ids of the connections in the hour of the spike."""
    hour = st.es_time(SPIKES[BEACON_SPIKE].born - timedelta(hours=1))
    return [doc["_id"] for doc in records if doc["_source"]["@timestamp"] >= hour]


@dataclass(frozen=True)
class Spike:
    """One hour in which a host made many connections to one peer.

    The story writes each connection (departure_documents), and the ordinary traffic of
    the host goes on beside them. So the peer and the port are a pair that the history
    does not hold, and the summary names both. A search for the pair then gives the count
    at each start time of the demo. A departure from the active hours of a host has no such
    form: the story moves by the exact time of the start, and the baseline by whole weeks.
    """

    host: str
    peer: str
    port: int
    count: int
    born: datetime
    # Minutes before the observation, for the first and the last connection.
    first: float = 24.0
    last: float = 1.0
    # The connections of this hour that a recorded investigation already brings.
    recorded: int = 0

    @property
    def peer_ip(self) -> str:
        return st.ip_of(self.peer) if self.peer in st.BY_NAME else self.peer

    def summary(self, baseline: float) -> str:
        return (
            f"{self.host} made {self.count} connections to {self.peer} on tcp/{self.port} "
            f"in an hour. Its baseline is {baseline:g}."
        )


@dataclass(frozen=True)
class Silence:
    """Some hours in which an agent sent no self-log, while the sensor saw its machine.

    The history holds no self-log, so the ordinary records of a working hour cannot fill
    the silence. The story writes the self-logs of the two machines on each side of it.
    """

    host: str
    end: datetime
    hours: int
    words: str

    @property
    def start(self) -> datetime:
        return self.end - timedelta(hours=self.hours)

    @property
    def summary(self) -> str:
        return (
            f"The agent self-logs of {self.host} fell to 0 documents in {self.hours} hours. "
            f"{self.words}"
        )


# The SSH connections of ws-it-02 to bkp01 in the silent hours of its agent. The history
# holds none.
IT_TO_BKP = 9
# The silences of the story, by observation id.
SILENCES: dict[int, Silence] = {
    18: Silence(
        "ws-it-02",
        ago(hours=2, minutes=40),
        3,
        f"The sensor saw {IT_TO_BKP} connections from ws-it-02 to bkp01 on tcp/22 in the "
        "same hours.",
    ),
    19: Silence(
        "bkp01",
        ago(hours=13),
        2,
        "bkp01 sent the upload in the same hours, and the sensor kept seeing its traffic.",
    ),
}
# An agent writes one self-log in each span of this length.
SELF_LOG_STEP = timedelta(minutes=12)


# The spikes of the story, by observation id.
# The hour of the Emotet beacon in which it is a spike too. The beacon writes its records.
BEACON_SPIKE = 12
SPIKES: dict[int, Spike] = {
    6: Spike("dc01", "dc02", 88, 84, st.GAP_END + timedelta(minutes=25)),
    8: Spike("prn-02", st.FIRMWARE_CDN, 443, 28, ago(hours=31)),
    10: Spike("build01", st.PYPI_MIRROR, 3141, 36, ago(hours=40)),
    BEACON_SPIKE: Spike("ws-sales-04", st.EMOTET_C2, 443, 30, ago(hours=18, minutes=40)),
    15: Spike("jump01", "fs01", 445, 33, ago(hours=14, minutes=25), recorded=1),
    21: Spike("ws-eng-03", st.QUASAR_C2, 4782, 96, ago(minutes=38), first=31.0),
    # The hits that bring the analytic above its daily limit (story_states.daily_limit).
    27: Spike("ws-ops-01", "scan01", 8834, 32, ago(hours=6, minutes=30)),
    28: Spike("scan01", "10.20.0.5", 902, 36, ago(minutes=20)),
    29: Spike("ws-hr-01", "prn-02", 9100, 28, ago(minutes=8)),
    30: Spike("ws-mkt-01", "app01", 1433, 30, ago(hours=50)),
    31: Spike("ws-eng-05", "build01", 8080, 34, ago(hours=45)),
}


# The spikes whose records the departures write.
_OWN_SPIKES = {oid: spike for oid, spike in SPIKES.items() if oid != BEACON_SPIKE}


def _spike(oid: int, facts: dict[str, Any], **kw: Any) -> dict[str, Any]:
    """The observation of one spike, with the baseline of its host."""
    spike = SPIKES[oid]
    baseline = work_rate(facts, spike.host)
    return _obs(
        oid,
        entity=("host", st.ip_of(spike.host)),
        kind="above_baseline",
        spec=SPIKE_ANALYTIC,
        source="profile",
        born=spike.born,
        summary=spike.summary(baseline),
        weight=0.35,
        statistic=("connections_per_hour", float(spike.count), baseline),
        evidence={
            "window": {"start": at_iso(spike.born - timedelta(hours=1)), "end": at_iso(spike.born)},
            "baseline": {"median": baseline, "cell": "work"},
        },
        **kw,
    )


def observation_rows(alert_ids: dict[str, str], facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Every observation of the story. ``alert_ids`` maps a run id to its alert id."""
    ip = st.ip_of

    def rate(name: str) -> float:
        return work_rate(facts, name)

    rows: list[dict[str, Any]] = []
    # The grid gap: the profile analytic reads a quiet sensor as quiet hosts.
    gap_hosts = ("fs01", "web01", "app01", "dc02", "jump01")
    for n, name in enumerate(gap_hosts):
        born = st.GAP_START + timedelta(hours=1, minutes=20 * n)
        window = {
            "start": at_iso(st.GAP_START + timedelta(minutes=10 * n)),
            "end": at_iso(born),
        }
        baseline = rate(name)
        dismissed = None
        lead = None
        if name == "jump01":
            lead = L_JUMP
            dismissed = (
                "grid_gap",
                "The grid held no data in this window. The sensor was down for 6 hours",
                st.ANALYSTS[0],
                ago(hours=13, minutes=20),
            )
        rows.append(
            _obs(
                1 + n,
                entity=("host", ip(name)),
                kind="below_baseline",
                spec=HELD_ANALYTIC,
                source="profile",
                born=born,
                observed=born,
                summary=f"{name} made 0 connections in an hour. Its baseline is {baseline:g}.",
                weight=0.35,
                lead=lead,
                statistic=("connections_per_hour", 0.0, baseline),
                evidence={"window": window, "baseline": {"median": baseline, "cell": "work"}},
                dismissed=dismissed,
            )
        )
    # The sensor's backlog after the restart reads as a spike on dc01.
    rows.append(_spike(6, facts))
    # Lead: the printer's firmware update. An analyst closed it.
    rows += [
        _obs(
            7,
            entity=("host", ip("prn-02")),
            kind="novel_served_port",
            spec="prior-workstation-to-network-device-novel-port",
            source="profile",
            born=ago(hours=31, minutes=20),
            summary="ws-fin-02 reached prn-02 on tcp/8443, a port prn-02 has never served.",
            weight=0.5,
            lead=L_PRINTER,
        ),
        _spike(8, facts, lead=L_PRINTER),
    ]
    # Lead: the build server. Its hunt found nothing, and soc-ai closed it.
    rows += [
        _obs(
            9,
            entity=("host", ip("build01")),
            kind="novel_consumed_port",
            spec="prior-server-internet-nonweb-novel-port",
            source="profile",
            born=ago(hours=41, minutes=15),
            summary=f"build01 connected to {st.PYPI_MIRROR} on tcp/3141, a port it has never used.",
            weight=0.5,
            lead=L_BUILD,
        ),
        _spike(10, facts, lead=L_BUILD),
    ]
    # Lead: ws-sales-04 and the Emotet beacon. Its hunt confirmed it, and
    # soc-ai closed it on the verdicts.
    rows += [
        _obs(
            11,
            entity=("host", ip("ws-sales-04")),
            kind="alert",
            spec="alert",
            source="alert",
            born=ago(hours=19),
            summary="ETPRO TROJAN Win32/Emotet CnC Activity (POST): true positive at 0.75",
            weight=1.0,
            lead=L_BEACON,
            evidence={
                "alert_id": alert_ids[EMOTET_INV],
                "verdict": "true_positive",
                "confidence": 0.75,
                "rule_name": "ETPRO TROJAN Win32/Emotet CnC Activity (POST)",
            },
            document_ids=[alert_ids[EMOTET_INV]],
        ),
        _spike(12, facts, lead=L_BEACON),
        _obs(
            13,
            entity=("host", ip("ws-sales-04")),
            kind="alert",
            spec="alert",
            source="alert",
            born=ago(hours=18, minutes=5),
            summary=f"{BEACON_RULE}: true positive at 0.86",
            weight=1.0,
            lead=L_BEACON,
            evidence={
                "alert_id": BEACON_ALERT,
                "verdict": "true_positive",
                "confidence": 0.86,
                "rule_name": BEACON_RULE,
            },
            document_ids=[BEACON_ALERT],
        ),
    ]
    # Lead: jump01. Its hunt found a threat, and the lead waits for a decision.
    rows += [
        _obs(
            14,
            entity=("user", st.KERBEROAST_ACCOUNT),
            kind="catalog_match",
            spec="identity-4769-rc4-service-ticket",
            source="catalog",
            born=ago(hours=14, minutes=50),
            summary=(
                f"{st.KERBEROAST_ACCOUNT} requested an RC4 service ticket for "
                "MSSQLSvc/app01 from jump01."
            ),
            weight=0.7,
            lead=L_JUMP,
            evidence={"sample_ids": ["3N6cTp8BwxVkvmc70vqd"]},
            document_ids=["3N6cTp8BwxVkvmc70vqd"],
        ),
        _spike(15, facts, lead=L_JUMP),
        _obs(
            16,
            entity=("host", ip("jump01")),
            kind="logon_chain",
            spec="model-logon-chain",
            source="model",
            born=ago(hours=14, minutes=20),
            summary="jump01 took an RDP session from ws-it-02, then logged on to fs01 for the first time.",
            weight=0.7,
            shadow=True,
            evidence=_receipts(
                ["4d6cTp8BwxVkvmc70vqw", "4t6cTp8BwxVkvmc70vqy"],
                ["source.ip", "destination.ip", "zeek.smb_mapping.path"],
                2,
                ["jump01"],
            ),
        ),
    ]
    # Lead: ws-it-02, from two shadow analytics. New, and it waits for a decision.
    rows += [
        _obs(
            17,
            entity=("host", ip("ws-it-02")),
            kind="logon_chain",
            spec="model-logon-chain",
            source="model",
            born=ago(hours=2, minutes=50),
            summary="ws-it-02 took an RDP session from vpn01, then made its first SSH logon to bkp01.",
            weight=0.7,
            shadow=True,
            lead=L_IT,
            evidence=_receipts(
                [es_id("logon:0")], ["source.ip", "host.ip", "user.name"], 1, ["ws-it-02"]
            ),
        ),
        _obs(
            18,
            entity=("host", ip("ws-it-02")),
            kind="telemetry_silence",
            spec="model-cross-plane-silence",
            source="model",
            born=SILENCES[18].end,
            summary=SILENCES[18].summary,
            weight=0.45,
            shadow=True,
            lead=L_IT,
            evidence=_receipts([], ["agent.id", "source.ip"], 1, ["ws-it-02"]),
        ),
        # A shadow hit an analyst already read.
        _obs(
            19,
            entity=("host", ip("bkp01")),
            kind="telemetry_silence",
            spec="model-cross-plane-silence",
            source="model",
            born=SILENCES[19].end,
            summary=SILENCES[19].summary,
            weight=0.45,
            shadow=True,
            read_at=ago(hours=9, minutes=30),
            evidence=_receipts([], ["agent.id", "source.ip"], 1, ["bkp01"]),
        ),
    ]
    # Lead: ws-eng-03 and the Quasar client. Its hunt is in progress.
    rows += [
        _obs(
            20,
            entity=("host", ip("ws-eng-03")),
            kind="novel_process",
            spec="prior-workstation-remote-execution-tooling",
            source="profile",
            born=ago(minutes=52),
            summary="ws-eng-03 ran Client.exe, a remote administration tool, for the first time.",
            weight=0.5,
            lead=L_ENG,
        ),
        _spike(21, facts, lead=L_ENG),
    ]
    # The DCSync analytic on the admin account, two days back.
    rows.append(
        _obs(
            22,
            entity=("user", st.ADMIN_ACCOUNT),
            kind="prior_no_baseline",
            spec="identity-4662-dcsync-nonmachine",
            source="catalog",
            born=ago(hours=48, minutes=21),
            summary=(
                f"{st.ADMIN_ACCOUNT} requested directory replication from dc01. "
                "A user account does not replicate a directory."
            ),
            weight=1.0,
            evidence={"sample_ids": list(_DCSYNC_IDS)},
            document_ids=list(_DCSYNC_IDS),
        )
    )
    # Triaged alerts on their internal hosts (the host page's alert card).
    alert_rows = (
        (
            23,
            URLHAUS_INV,
            "ws-sales-02",
            "ET DROP urlhaus.abuse.ch malware distribution URL",
            0.85,
            29.0,
        ),
        (24, BZAR_INV, "jump01", "ATTACK::Execution_Service_Creation", 0.92, 13.5),
        (25, BZAR_INV, "fs01", "ATTACK::Execution_Service_Creation", 0.92, 13.5),
        (
            26,
            FOLLOWUP_INV,
            "bkp01",
            "SOC-AI ANALYTIC Long Connection Asymmetric Bytes First-Seen FQDN",
            # The verdict that r.patel set, and its time.
            1.0,
            9.33,
        ),
    )
    for oid, inv_id, host, rule, conf, hours in alert_rows:
        rows.append(
            _obs(
                oid,
                entity=("host", ip(host)),
                kind="alert",
                spec="alert",
                source="alert",
                born=ago(hours=hours),
                summary=f"{rule}: true positive at {conf:.2f}",
                weight=1.0,
                lead=L_JUMP if host == "jump01" else None,
                evidence={
                    "alert_id": alert_ids[inv_id],
                    "verdict": "true_positive",
                    "confidence": conf,
                    "rule_name": rule,
                },
                document_ids=[alert_ids[inv_id]],
            )
        )
    return rows


def departure_documents(
    observations: list[dict[str, Any]], beacons: dict[str, list[dict[str, Any]]]
) -> list[dict[str, Any]]:
    """The records behind each departure, so that a reader can open what it states.

    The history holds the ordinary days only. An observation that names no document gets
    the ids of the records that this function writes for it. The five gap observations stay
    with no document: they state that no record exists. The silence of an agent names the
    newest record before it.
    """
    writer = hist.Writer(hist.START, hist.END, random.Random("departures"))
    by_ip = {h.ip: h for h in hist.hosts()}
    rows = {row["id"]: row for row in observations}
    written: dict[int, list[Any]] = {}

    def flow(oid: int, dst: str, port: int, *, minutes: float = 2.0, **kw: Any) -> None:
        row = rows[oid]
        src = kw.pop("src", row["entity_key"])
        at = _parse(row["born_at"]).replace(tzinfo=UTC) - timedelta(minutes=minutes)
        written.setdefault(oid, []).extend(writer.flow(at, src, dst, port, **kw))

    def process(oid: int, name: str, parent: str) -> None:
        row = rows[oid]
        host = by_ip[row["entity_key"]]
        at = _parse(row["born_at"]).replace(tzinfo=UTC) - timedelta(minutes=2)
        written.setdefault(oid, []).extend(writer.process(at, host, name, parent, host.user))

    for oid, silence in SILENCES.items():
        host = by_ip[st.ip_of(silence.host)]
        at = st.GAP_END + SELF_LOG_STEP / 2
        before: list[Any] = []
        while at < st.ANCHOR:
            if not silence.start <= at < silence.end:
                logs = writer.host_record(
                    at.replace(tzinfo=UTC),
                    host,
                    "elastic_agent",
                    {"log.level": "info", "message": "The agent is healthy."},
                )
                before = logs if at < silence.start else before
            at += SELF_LOG_STEP
        # The detector cites the newest document of the silent plane.
        written[oid] = before
    bkp01, hours = st.ip_of("bkp01"), SILENCES[18].hours
    for n in range(IT_TO_BKP):
        flow(18, bkp01, 22, minutes=(n + 0.5) * hours * 60 / IT_TO_BKP, service="ssh")

    fin02, printer = st.ip_of("ws-fin-02"), st.ip_of("prn-02")
    for oid, spike in _OWN_SPIKES.items():
        count = spike.count - spike.recorded
        step = (spike.first - spike.last) / count
        for n in range(count):
            flow(oid, spike.peer_ip, spike.port, minutes=spike.first - n * step)
    flow(7, printer, 8443, src=fin02)
    flow(9, st.PYPI_MIRROR, 3141)
    process(20, "Client.exe", "explorer.exe")
    process(32, "certutil.exe", "cmd.exe")
    flow(33, st.ip_of("cam-lobby"), 8000)
    process(34, "rclone", "zsh")
    flow(35, printer, 8611)
    flow(36, st.CLOUD_SYNC, 2022)
    process(37, "TeamViewer.exe", "explorer.exe")
    flow(38, printer, 515)

    documents = hist.finish(writer, "departures")
    found = {oid: [record.id for record in records] for oid, records in written.items()} | {
        BEACON_SPIKE: _spike_records(beacons["emotet"])
    }
    for oid, every in found.items():
        assert rows[oid]["document_ids"] is None, oid
        ids = every[:MAX_DOCUMENT_IDS]
        rows[oid]["document_ids"] = ids
        evidence = rows[oid]["evidence_json"] or {}
        if evidence.get("receipts", {}).get("matched_ids") == []:
            evidence["receipts"]["matched_ids"] = evidence["sample_ids"] = ids
    return documents


def lead_rows(emotet_alert: str) -> list[dict[str, Any]]:
    ip = st.ip_of

    def lead(
        lid: int,
        *,
        status: str,
        formed: datetime,
        entities: list[list[str]],
        kinds: list[str],
        weight: float,
        hunt: str | None = None,
        shadow: bool = False,
        decisions: list[dict[str, Any]] | None = None,
        updated: datetime | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        return {
            "id": lid,
            "status": status,
            "formed_at": iso(formed),
            "updated_at": iso(updated or formed),
            "entities_json": entities,
            "kinds_json": kinds,
            "weight_at_formation": weight,
            "scope_count": len(entities),
            "hunt_id": hunt,
            "shadow": shadow,
            "single_signal": False,
            "decisions_json": decisions or [],
            **extra,
        }

    return [
        lead(
            L_PRINTER,
            status="dismissed",
            formed=ago(hours=31),
            entities=[["host", ip("prn-02")]],
            kinds=["novel_served_port", "above_baseline"],
            weight=0.85,
            updated=ago(hours=29, minutes=10),
            dismissed_reason="known_change",
            dismissed_note=("The vendor pushed a firmware update. Facilities scheduled it."),
            dismissed_by=st.ANALYSTS[1],
            dismissed_at=iso(ago(hours=29, minutes=10)),
            decisions=[
                {
                    "action": "dismissed",
                    "at": at_iso(ago(hours=29, minutes=10)),
                    "by": st.ANALYSTS[1],
                    "reason": "known_change",
                    "note": "The vendor pushed a firmware update. Facilities scheduled it.",
                }
            ],
        ),
        lead(
            L_BUILD,
            status="dismissed",
            formed=ago(hours=40),
            entities=[["host", ip("build01")]],
            kinds=["novel_consumed_port", "above_baseline"],
            weight=0.85,
            hunt=H_BUILD,
            updated=ago(hours=39, minutes=30),
            dismissed_reason="hunt_clean",
            dismissed_by="auto-hunt",
            dismissed_at=iso(ago(hours=39, minutes=30)),
            decisions=[
                {
                    "action": "closed_by_hunt",
                    "at": at_iso(ago(hours=39, minutes=30)),
                    "by": "auto-hunt",
                    "reason": "hunt_clean",
                    "hunt_id": H_BUILD,
                }
            ],
        ),
        lead(
            L_BEACON,
            status="promoted",
            formed=ago(hours=18, minutes=40),
            entities=[["host", ip("ws-sales-04")]],
            kinds=["alert", "above_baseline"],
            weight=1.35,
            hunt=H_BEACON,
            updated=ago(hours=17, minutes=50),
            investigation_id=EMOTET_INV,
            decisions=[
                {
                    "action": "promoted",
                    "at": at_iso(ago(hours=17, minutes=50)),
                    "by": "system:hunt",
                    "reason": "finding_verdict",
                    "investigation_id": EMOTET_INV,
                    "hunt_id": H_BEACON,
                }
            ],
        ),
        lead(
            L_JUMP,
            status="hunting",
            formed=ago(hours=14, minutes=15),
            entities=[["host", ip("jump01")], ["user", st.KERBEROAST_ACCOUNT]],
            kinds=["catalog_match", "above_baseline", "alert"],
            weight=2.05,
            hunt=H_JUMP,
            updated=ago(hours=13, minutes=20),
        ),
        lead(
            L_IT,
            status="open",
            formed=ago(hours=2, minutes=40),
            entities=[["host", ip("ws-it-02")], ["user", st.ADMIN_ACCOUNT]],
            kinds=["logon_chain", "telemetry_silence"],
            weight=1.15,
            shadow=True,
        ),
        lead(
            L_ENG,
            status="hunting",
            formed=ago(minutes=30),
            entities=[["host", ip("ws-eng-03")]],
            kinds=["novel_process", "above_baseline"],
            weight=0.85,
            hunt=H_ENG,
            updated=ago(minutes=6),
        ),
    ]


def gap_rows() -> list[dict[str, Any]]:
    return [
        {
            "id": GAP_ID,
            "source": "sweep",
            "plane": "connection_rate",
            "started_at": iso(st.GAP_START),
            "ended_at": iso(st.GAP_END),
            "detail": "The sensor stopped. Most hosts sent no network flow documents for 6 hours.",
            "created_at": iso(st.GAP_START + timedelta(minutes=10)),
        }
    ]


def analytic_rows() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The held analytic: soc-ai moved it to shadow after the gap's false hits."""
    held_at = st.GAP_END - timedelta(minutes=50)
    start = held_at - timedelta(hours=24)
    why = "The analytic wrote 5 hits in 24 hours. Its daily hit limit is 3."
    spec_text = (REPO / "soc_ai" / "hunting" / "catalog" / f"{HELD_ANALYTIC}.yaml").read_text()
    state = [
        {
            "analytic_id": HELD_ANALYTIC,
            "tier": "shipped",
            "status": "shadow",
            "spec_text": None,
            "created_by": "system:self-heal",
            "created_at": iso(held_at),
            "updated_at": iso(held_at),
            "reason": why,
        }
    ]
    versions = [
        {
            # A high id: the startup seeds version rows for the analytics that
            # ship in shadow before the demo seed runs, from id 1 up.
            "id": 1001,
            "analytic_id": HELD_ANALYTIC,
            "from_status": "live",
            "to_status": "shadow",
            "who": "system:self-heal",
            "at": iso(held_at),
            "why": why,
            "spec_before": spec_text,
            "spec_after": spec_text,
            "receipts_json": {
                "evidence": {
                    "breaches": [
                        {
                            "rule": "fire_budget",
                            "hits": 5,
                            "budget": 3,
                            "window_hours": 24,
                            "window_start": at_iso(start).replace("+00:00", "Z"),
                            "window_end": at_iso(held_at).replace("+00:00", "Z"),
                        }
                    ]
                }
            },
        }
    ]
    return state, versions


def failed_sweep_rows() -> list[dict[str, Any]]:
    """One catalog sweep the grid refused, nine hours back: every match analytic failed.

    Explicit low ids, so the catalog trail seeded after it keeps each
    analytic's newest row clean.
    """
    from soc_ai.hunting.spec import CATALOG_DIR, load_catalog

    at = iso(ago(hours=9, minutes=5))
    rows = []
    match_specs = [
        spec_id
        for spec_id, spec in load_catalog(CATALOG_DIR).items()
        if getattr(spec, "evaluator", None) in (None, "query", "match")
        and not getattr(spec, "runs_in_prior_sweep", False)
    ]
    for n, spec_id in enumerate(sorted(match_specs), start=1):
        rows.append(
            {
                "id": n,
                "created_at": at,
                "spec_id": spec_id,
                "shadow": False,
                "blind": False,
                "error": "detection: ConnectionTimeout: Connection timed out",
                "window_since": "now-1440m",
                "window_until": "now",
                "duration_ms": 30_000,
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Hunts
# ---------------------------------------------------------------------------


def _hunt(
    hid: str,
    *,
    objective: str,
    kind: str,
    starter: str,
    started_by: str,
    created: datetime,
    minutes: float | None,
    report: dict[str, Any] | None,
    steps: list[tuple[str, dict[str, Any], dict[str, Any] | None]],
    lead_id: int | None = None,
    **extra: Any,
) -> dict[str, Any]:
    from soc_ai.store.hunts import _objective_hash

    events: list[dict[str, Any]] = []

    def add(kind_: str, payload: dict[str, Any]) -> None:
        events.append({"kind": kind_, "sequence": len(events) + 1, "payload": payload})

    add("hunt_started", {"objective": objective})
    for n, (tool, args, result) in enumerate(steps, start=1):
        call_id = f"call-{hid[-6:].lower()}-{n}"
        add("tool_call", {"tool_name": tool, "tool_call_id": call_id, "args": args})
        if result is not None:
            add("tool_result", {"tool_call_id": call_id, "result": result})
    findings = (report or {}).get("findings") or []
    threats = sum(1 for f in findings if f.get("category") == "threat")
    if report is not None:
        add("hunt_report", dict(report))
        add("done", {"finding_count": len(findings)})
    row: dict[str, Any] = {
        "id": hid,
        "objective": objective,
        "objective_hash": _objective_hash(objective),
        "kind": kind,
        "status": "complete" if report is not None else "running",
        "narrative": (report or {}).get("narrative"),
        "report": report,
        "findings_count": len(findings) if report is not None else None,
        "threat_findings_count": threats if report is not None else None,
        "started_by": started_by,
        "starter": starter,
        "lead_id": lead_id,
        "created_at": iso(created),
        "finished_at": iso(created + timedelta(minutes=minutes)) if minutes is not None else None,
        "events": events,
    }
    row.update(extra)
    return row


def _report(
    narrative: str,
    findings: list[dict[str, Any]],
    *,
    mitre: list[str] | None = None,
    confidence: float = 0.8,
    actions: list[dict[str, str]] | None = None,
    assessment: str | None = None,
) -> dict[str, Any]:
    hosts: list[str] = []
    for f in findings:
        for h in f.get("hosts") or []:
            if h not in hosts:
                hosts.append(h)
    report: dict[str, Any] = {
        "findings": findings,
        "narrative": narrative,
        "affected_hosts": hosts,
        "mitre_techniques": mitre or [],
        "recommended_actions": actions or [],
        "confidence": confidence,
        "charts": [],
    }
    # The answer of the model to the objective (soc_ai.hunting.assessment).
    # A report from before the field holds no key.
    if assessment is not None:
        report["assessment"] = assessment
    return report


def _finding(
    title: str,
    detail: str,
    *,
    category: str,
    severity: str,
    hosts: list[str],
    citations: list[str],
    mitre: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "title": title,
        "detail": detail,
        "severity": severity,
        "category": category,
        "hosts": hosts,
        "citations": citations,
        "mitre_techniques": mitre or [],
    }


def _lead_objective(lead: dict[str, Any], observations: list[dict[str, Any]]) -> str:
    """The objective the lead hunt starts with, written by the product's own function."""
    from soc_ai.store.leads import evidence_block_for, objective_for
    from soc_ai.store.models import EntityObservation, Lead

    model = Lead(id=lead["id"], entities_json=lead["entities_json"], kinds_json=lead["kinds_json"])
    rows = [
        EntityObservation(
            kind=o["kind"],
            spec_id=o["spec_id"],
            summary=o["summary"],
            document_ids=o.get("document_ids"),
            evidence_json=o.get("evidence_json"),
            statistic=o.get("statistic"),
            statistic_value=o.get("statistic_value"),
            baseline_value=o.get("baseline_value"),
            observed_at=_parse(o["observed_at"]),
            born_at=_parse(o["born_at"]),
        )
        for o in observations
        if o.get("lead_id") == lead["id"] and not o.get("dismissed_at")
    ]
    return objective_for(model, rows) + "\n\n" + evidence_block_for(rows, now=st.ANCHOR)


def hunt_rows(
    leads: list[dict[str, Any]],
    observations: list[dict[str, Any]],
    alert_ids: dict[str, str],
    schedules: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_lead = {lead["id"]: lead for lead in leads}
    jump, fs = "jump01", "fs01"
    out: list[dict[str, Any]] = []
    out.append(
        _hunt(
            H_BUILD,
            objective=_lead_objective(by_lead[L_BUILD], observations),
            kind="lead",
            starter="lead",
            started_by="auto-hunt",
            created=ago(hours=39, minutes=58),
            minutes=8,
            lead_id=L_BUILD,
            steps=[
                (
                    "t_query_events_oql",
                    {"oql": f"source.ip:{st.ip_of('build01')} AND destination.port:3141"},
                    {
                        # The connections of the spike, and the first one of the pair.
                        "total": SPIKES[10].count + 1,
                        "summary": "build01 connects to the new mirror",
                    },
                ),
                (
                    "t_lookup_runbook",
                    {"query": "package mirror"},
                    {"matches": [], "summary": "no runbook names the mirror"},
                ),
            ],
            report=_report(
                f"build01 made its first connections to {st.PYPI_MIRROR} on tcp/3141, the usual "
                "port of a mirror for Python packages. No other host talks to it. No threat found.",
                [
                    _finding(
                        "build01 uses a new package mirror",
                        f"build01 made {SPIKES[10].count + 1} connections to "
                        f"{st.PYPI_MIRROR}:3141 within two hours, and none before.",
                        category="observation",
                        severity="info",
                        hosts=["build01"],
                        citations=["zeek.conn"],
                    )
                ],
                confidence=0.82,
            ),
            findings_total=0,
            findings_investigated=0,
        )
    )
    emotet_alert = alert_ids[EMOTET_INV]
    beacon = BEACONS["emotet"]
    out.append(
        _hunt(
            H_BEACON,
            objective=_lead_objective(by_lead[L_BEACON], observations),
            kind="lead",
            starter="lead",
            started_by="auto-hunt",
            created=ago(hours=18, minutes=35),
            minutes=11,
            lead_id=L_BEACON,
            steps=[
                (
                    "t_beacon_profile",
                    {"src_ip": st.ip_of("ws-sales-04"), "dst_ip": st.EMOTET_C2},
                    {
                        "connections": beacon.count,
                        "median_interval_s": beacon.period_s,
                        "jitter_ratio": 0.0,
                    },
                ),
                (
                    "t_query_events_oql",
                    {"oql": f"destination.ip:{st.EMOTET_C2}"},
                    {
                        # The connections, and the four Emotet alerts.
                        "total": beacon.count + 4,
                        "summary": "only ws-sales-04 talks to the address",
                    },
                ),
            ],
            report=_report(
                f"ws-sales-04 beacons to {st.EMOTET_C2} every {beacon.period_s} seconds and "
                "sends Emotet check-ins to the same address. No other internal host talks to it.",
                [
                    _finding(
                        f"Beacon to the Emotet server every {beacon.period_s} s",
                        f"ws-sales-04 opens a TLS session to {st.EMOTET_C2}:443 every "
                        f"{beacon.period_s} seconds, {beacon.count} times in a row, each under "
                        "2 KB.",
                        category="threat",
                        severity="high",
                        hosts=["ws-sales-04"],
                        citations=[BEACON_ALERT, "zeek.conn"],
                        mitre=["T1071.001"],
                    ),
                    _finding(
                        "Emotet check-ins from ws-sales-04",
                        "The Emotet POST rule fired on the same address. The POST bodies "
                        "carry encrypted payloads of 12 KB.",
                        category="threat",
                        severity="high",
                        hosts=["ws-sales-04"],
                        citations=[emotet_alert],
                        mitre=["T1071.001"],
                    ),
                    _finding(
                        "No other host talks to the address",
                        f"No other internal host opened a connection to {st.EMOTET_C2} "
                        "in the last 7 days.",
                        category="observation",
                        severity="info",
                        hosts=[],
                        citations=["zeek.conn"],
                    ),
                ],
                mitre=["T1071.001"],
                confidence=0.88,
            ),
            findings_total=2,
            findings_investigated=2,
            finding_investigations={
                "0": {"state": "ended", "investigation_id": EMOTET_INV, "origin": "reused"},
                "1": {"state": "ended", "investigation_id": EMOTET_INV, "origin": "reused"},
            },
        )
    )
    bzar_cites = ["4N6cTp8BwxVkvmc70vqu", "496cTp8BwxVkvmc70vq0", "5N6cTp8BwxVkvmc70vq1"]
    out.append(
        _hunt(
            H_JUMP,
            objective=_lead_objective(by_lead[L_JUMP], observations),
            kind="lead",
            starter="lead",
            started_by="auto-hunt",
            created=ago(hours=13, minutes=55),
            minutes=14,
            lead_id=L_JUMP,
            steps=[
                (
                    "t_query_zeek_logs",
                    {
                        "src_ip": st.ip_of(jump),
                        "log_types": ["smb_mapping", "dce_rpc", "smb_files"],
                    },
                    {
                        "total": 6,
                        "summary": "ADMIN$ mapped, PSEXESVC.exe written, a service created",
                    },
                ),
                (
                    "t_query_events_oql",
                    {"oql": f"user.name:{st.KERBEROAST_ACCOUNT} AND event.dataset:zeek.kerberos"},
                    {"total": 1, "summary": "one RC4 service ticket for MSSQLSvc/app01"},
                ),
            ],
            report=_report(
                f"jump01 ran PsExec against fs01 as {st.KERBEROAST_ACCOUNT} after "
                "an RC4 service ticket request for the same account. jump01 has not run "
                "PsExec in 30 days. No other host received the service.",
                [
                    _finding(
                        "PsExec service on fs01 from jump01",
                        "jump01 mapped ADMIN$ on fs01, wrote PSEXESVC.exe and started it as a "
                        "service.",
                        category="threat",
                        severity="high",
                        hosts=[jump, fs],
                        citations=bzar_cites,
                        mitre=["T1021.002", "T1569.002"],
                    ),
                    _finding(
                        f"RC4 ticket request for {st.KERBEROAST_ACCOUNT}",
                        f"{st.KERBEROAST_ACCOUNT} asked dc01 for an RC4 service ticket from "
                        "jump01 35 minutes before the PsExec service started.",
                        category="threat",
                        severity="high",
                        hosts=[jump],
                        citations=["3N6cTp8BwxVkvmc70vqd"],
                        mitre=["T1558.003"],
                    ),
                    _finding(
                        "No other host received the service",
                        "PSEXESVC.exe reached fs01 only.",
                        category="observation",
                        severity="info",
                        hosts=[],
                        citations=["zeek.smb_files"],
                    ),
                ],
                mitre=["T1021.002", "T1569.002", "T1558.003"],
                confidence=0.86,
                actions=[
                    {
                        "title": "Reset the jdoe credentials",
                        "rationale": "The RC4 request suggests a cracked service ticket.",
                    }
                ],
            ),
            findings_total=0,
            findings_investigated=0,
        )
    )
    out.append(
        _hunt(
            H_ENG,
            objective=_lead_objective(by_lead[L_ENG], observations),
            kind="lead",
            starter="lead",
            started_by="auto-hunt",
            created=ago(minutes=6),
            minutes=None,
            lead_id=L_ENG,
            steps=[
                (
                    "t_query_events_oql",
                    {"oql": f"source.ip:{st.ip_of('ws-eng-03')} AND destination.port:4782"},
                    {
                        "total": 96,
                        "summary": f"96 connections to {st.QUASAR_C2}:4782 in the last hour",
                    },
                ),
                ("t_host_summary", {"ip": st.ip_of("ws-eng-03")}, None),
            ],
            report=None,
        )
    )
    # Two schedule runs. Neither found a threat.
    sched = {s["id"]: s for s in schedules}
    out.append(
        _hunt(
            demo_id("schedule-run-beacons"),
            objective=sched[9003]["objective"],
            kind="scheduled",
            starter="schedule",
            started_by="scheduler",
            created=ago(hours=22, minutes=30),
            minutes=9,
            steps=[
                (
                    "t_query_events_oql",
                    {"oql": "event.dataset:zeek.conn AND network.direction:outbound"},
                    {"summary": "two bursts to new external addresses, and no regular cadence"},
                )
            ],
            report=_report(
                "No internal host beacons to a rare external address in the last 24 hours. "
                "Two hosts made one burst each to a new address, and neither burst came back.",
                [
                    _finding(
                        "Two bursts to new addresses",
                        f"build01 made {SPIKES[10].count} connections to {st.PYPI_MIRROR} in one "
                        f"hour. prn-02 made {SPIKES[8].count} connections to {st.FIRMWARE_CDN} in "
                        "one hour. Neither host connected to its address again.",
                        category="observation",
                        severity="info",
                        hosts=["build01", "prn-02"],
                        citations=["zeek.conn"],
                    )
                ],
                confidence=0.78,
            ),
            findings_total=0,
            findings_investigated=0,
        )
    )
    out.append(
        _hunt(
            demo_id("schedule-run-kerberos"),
            objective=sched[9001]["objective"],
            kind="scheduled",
            starter="schedule",
            started_by="scheduler",
            created=ago(hours=6, minutes=2),
            minutes=6,
            steps=[
                (
                    "t_query_events_oql",
                    {"oql": "event.dataset:zeek.kerberos AND zeek.kerberos.error_msg:*PREAUTH*"},
                    {"total": 4, "summary": "4 pre-authentication failures, one user each"},
                )
            ],
            report=_report(
                "The VPN pool shows 4 Kerberos pre-authentication failures in 6 hours, one per "
                "user. No user repeats one. No threat found.",
                [
                    _finding(
                        "Four single failures",
                        "Four users mistyped a password once each. No user repeats a failure.",
                        category="observation",
                        severity="info",
                        hosts=["vpn01"],
                        citations=["zeek.kerberos"],
                    )
                ],
                confidence=0.8,
            ),
            findings_total=0,
            findings_investigated=0,
        )
    )
    return out


# Recorded chat hunts: who asked, and when.
RECORDED_HUNTS: dict[str, tuple[float, str]] = {
    # Before the first SSH logon of ws-it-02 to bkp01, so no pair of its window is new.
    "01DEMOHUNT000000000000SSH1": (29.0, st.ANALYSTS[0]),
    "01DEMOHUNT000000000000DNS2": (4.0, st.ANALYSTS[1]),
}


def place_hunt(hunt: dict[str, Any]) -> dict[str, Any]:
    from soc_ai.store.hunts import _objective_hash

    hours, who = RECORDED_HUNTS[hunt["id"]]
    target = ago(hours=hours)
    delta = target - _parse(hunt["created_at"])
    out: dict[str, Any] = shift_tree(hunt, delta)
    out["created_at"] = iso(target)
    out["finished_at"] = iso(_parse(hunt["finished_at"]) + delta)
    findings = (out.get("report") or {}).get("findings") or []
    out["findings_count"] = len(findings)
    out["threat_findings_count"] = sum(1 for f in findings if f.get("category") == "threat")
    out["objective_hash"] = _objective_hash(out["objective"])
    out["started_by"] = who
    out["starter"] = "analyst"
    out["findings_total"] = 0
    out["findings_investigated"] = 0
    return out


def schedule_rows() -> list[dict[str, Any]]:
    return [
        {
            "id": 9001,
            "objective": (
                "Sweep for repeated Kerberos pre-authentication failures across the "
                "remote-access VPN pool"
            ),
            "interval_minutes": 360,
            "enabled": True,
            "last_run_at": iso(ago(hours=6, minutes=2)),
            "created_by": st.ANALYSTS[1],
            "created_at": iso(ago(days=16)),
        },
        {
            "id": 9002,
            "objective": "Review outbound TLS to newly registered domains from the finance network",
            "interval_minutes": 1440,
            "enabled": False,
            "last_run_at": None,
            "created_by": st.ANALYSTS[0],
            "created_at": iso(ago(days=13)),
        },
        {
            "id": 9003,
            "objective": (
                "Hunt for internal hosts that beacon to rare external addresses in the last "
                "24 hours: a regular cadence, a low data volume, a new destination"
            ),
            "interval_minutes": 720,
            "enabled": True,
            "last_run_at": iso(ago(hours=22, minutes=30)),
            "created_by": st.ANALYSTS[0],
            "created_at": iso(ago(days=12)),
        },
    ]


# ---------------------------------------------------------------------------
# Backtests
# ---------------------------------------------------------------------------

# One alert of each rule, as the sampler of the product takes them. Each row replays the
# oldest alert of its rule on the grid, so the page of a replay can start a new
# investigation of it. The first three rows are older than the cancelled backtest.
_BACKTEST_ROWS: tuple[tuple[str, str, str, float, str], ...] = (
    # rule, analyst disposition, soc-ai verdict, confidence, the summary of the replay
    (
        IPIFY_RULE,
        "false_positive",
        "false_positive",
        0.9,
        "ws-hr-01 asked for its public address. The lookup service is legitimate.",
    ),
    (
        "ET MALWARE Potential DNS Command and Control via TXT queries",
        "false_positive",
        "false_positive",
        0.93,
        "mac-design-01 sent a Bonjour discovery query. The TXT record is a local service lookup.",
    ),
    (
        BEACON_RULE,
        "false_positive",
        "false_positive",
        0.91,
        "ws-it-02 downloaded the certificate trust list of Windows. This is a normal update.",
    ),
    (
        DROPBOX_RULE,
        "false_positive",
        "false_positive",
        0.85,
        "ws-eng-03 synced files to a cloud storage service. The rule reports no attack.",
    ),
    (
        "ET WEB_SPECIFIC_APPS Possible SQL Injection UNION SELECT",
        "false_positive",
        "false_positive",
        0.88,
        "The scanner scan01 of the IT team sent a test string to web01.",
    ),
    (
        "ET INFO Packed Executable Download",
        "false_positive",
        "false_positive",
        0.84,
        "The build server build01 downloaded a packed tool from its package mirror.",
    ),
    (
        "ET TOR Known Tor Exit Node Traffic group 1",
        "false_positive",
        "false_positive",
        0.8,
        "A Tor exit node sent traffic to port 22 of vpn01. The grid holds no logon from it.",
    ),
    (
        "ETPRO TROJAN Win32/Emotet CnC Activity (POST)",
        "true_positive",
        "true_positive",
        0.83,
        f"ws-sales-04 sent Emotet check-ins to {st.EMOTET_C2}.",
    ),
    (
        "ET DROP urlhaus.abuse.ch malware distribution URL",
        "true_positive",
        "true_positive",
        0.86,
        "ws-sales-02 downloaded an executable with the name of an image from a listed host.",
    ),
    (
        "SIGMA Kerberos Network Traffic RC4 Ticket Encryption",
        "true_positive",
        "needs_more_info",
        0.5,
        # The address and not the name: no record of this alert holds the name jump01, and the
        # check of the machine names then drops the sentence on the test bench.
        f"{st.ip_of('jump01')} asked for one service ticket with a weak cipher. One request does "
        "not show an attack.",
    ),
)

# The end of the reason of a replay, by its verdict. The reason starts with the
# summary, because a row states its first sentence: what the machine did.
_REPLAY_END = {
    "false_positive": "The evidence of the replay is benign.",
    "true_positive": "The replay found the threat again.",
    "needs_more_info": "An analyst found a threat in this alert before.",
}
BACKTEST_NEW = demo_id("backtest-newest")
BACKTEST_CANCELLED = demo_id("backtest-cancelled")
_CANCELLED_AFTER = 3


def backtest_rows(
    recorded: list[dict[str, Any]], alerts: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The newest run with its replays, a cancelled run, and the recorded run a week back."""
    import soc_ai.api.webui  # noqa: F401 - the backtest module needs the API package first
    from soc_ai.webui.backtest import CAVEAT, _completion, score

    started = ago(hours=3, minutes=20)
    rows: list[dict[str, Any]] = []
    replays: list[dict[str, Any]] = []
    for n, (rule, human, verdict, conf, summary) in enumerate(_BACKTEST_ROWS):
        inv_id = demo_id(f"backtest-replay-{n}")
        at = started + timedelta(minutes=2 * n)
        fired = [
            alert
            for alert in sorted(alerts, key=lambda a: str(a["_source"]["@timestamp"]))
            if alert["_source"].get("rule", {}).get("name") == rule
            and at - timedelta(days=30) <= _parse(alert["_source"]["@timestamp"]) <= at
        ]
        flat = _flat_of(fired[0])
        alert_id = flat["id"]
        action = (
            {
                "tool_name": "ack_alert",
                "tool_args": {"alert_id": alert_id, "comment": summary},
                "rationale": f"{summary} {_REPLAY_END[verdict]}",
            }
            if verdict == "false_positive"
            else {
                "tool_name": "escalate_to_case",
                "tool_args": {"alert_id": alert_id, "case_title": rule},
                "rationale": f"{summary} {_REPLAY_END[verdict]}",
            }
        )
        run = authored_run(
            inv_id=inv_id,
            alert=flat,
            started=at,
            minutes=1.8,
            verdict=verdict,
            confidence=conf,
            summary=summary,
            opening="A backtest replay of an alert an analyst already closed.",
            steps=[
                (
                    "t_rule_prevalence",
                    {"rule_name": rule},
                    {"rule_name": rule, "lookback_days": 30, "total_fires": len(fired)},
                )
            ],
            evidence=[summary],
            citations=["tool t_rule_prevalence:result.total_fires"],
            actions=[action],
            started_by="backtest",
        )
        replays.append(run)
        rows.append(
            {
                "alert_id": alert_id,
                "rule_name": rule,
                "human_disposition": human,
                "soc_ai_verdict": verdict,
                "match": verdict == human,
                "investigation_id": inv_id,
            }
        )

    def results(rows_: list[dict[str, Any]]) -> dict[str, Any]:
        metrics = score(rows_)
        return {
            "metrics": {
                key: metrics[key]
                for key in (
                    "agreement_rate",
                    "completion_rate",
                    "fp_agreement_rate",
                    "fp_reduction",
                    "missed_tp",
                    "n_needs_more_info",
                    "n_no_verdict",
                    "counts",
                )
            },
            "completion": _completion(metrics),
            "confusion": metrics["confusion"],
            "missed_tp_rows": metrics["missed_tp_rows"],
            "rows": rows_,
            "alert_ids": [r["alert_id"] for r in rows_],
            "caveat": CAVEAT,
        }

    newest = {
        "id": BACKTEST_NEW,
        "params": {
            "window_days": 14,
            "sample_size": 10,
            "requested_sample_size": 10,
            "min_severity": None,
        },
        "status": "complete",
        "sampled": len(rows),
        "results": results(rows),
        "started_by": st.ANALYSTS[1],
        "created_at": iso(started),
        "finished_at": iso(started + timedelta(minutes=22)),
    }
    cancelled_rows = [dict(r, investigation_id=None) for r in rows[:_CANCELLED_AFTER]]
    cancelled_results = results(cancelled_rows)
    cancelled_results["cancel"] = {"after": _CANCELLED_AFTER, "of": 20, "by": st.ANALYSTS[0]}
    cancelled = {
        "id": BACKTEST_CANCELLED,
        "params": {
            "window_days": 30,
            "sample_size": 20,
            "requested_sample_size": 20,
            "min_severity": None,
        },
        "status": "cancelled",
        "sampled": _CANCELLED_AFTER,
        "results": cancelled_results,
        "started_by": st.ANALYSTS[0],
        "created_at": iso(ago(days=4, hours=2)),
        "finished_at": iso(ago(days=4, hours=1, minutes=48)),
    }
    out = [newest, cancelled]
    for bt in recorded:
        delta = ago(days=6, hours=3) - _parse(bt["created_at"])
        moved: dict[str, Any] = shift_tree(bt, delta)
        moved["created_at"] = iso(ago(days=6, hours=3))
        moved["finished_at"] = iso(_parse(bt["finished_at"]) + delta)
        moved["started_by"] = st.ANALYSTS[1]
        out.append(moved)
    return out, replays


# ---------------------------------------------------------------------------
# Escalations, owners, runbooks, chats
# ---------------------------------------------------------------------------

CASE_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "demo-case:psexec-jump01"))


def escalation_rows(alert_ids: dict[str, str]) -> list[dict[str, Any]]:
    """The PsExec alert and the RC4 alert went to one case. The download's
    escalate got no answer from Security Onion: the Status page lists it."""
    return [
        {
            "id": 1,
            "alert_id": alert_ids[URLHAUS_INV],
            "case_id": None,
            "escalated_by": st.ANALYSTS[0],
            "created_at": iso(ago(hours=28, minutes=40)),
        },
        {
            "id": 2,
            "alert_id": alert_ids[BZAR_INV],
            "case_id": CASE_ID,
            "escalated_by": st.ANALYSTS[1],
            "created_at": iso(ago(hours=13, minutes=2)),
        },
        {
            "id": 3,
            "alert_id": "3N6cTp8BwxVkvmc70vqd",
            "case_id": CASE_ID,
            "escalated_by": st.ANALYSTS[1],
            "created_at": iso(ago(hours=13)),
        },
    ]


def assignment_rows() -> list[dict[str, Any]]:
    return [
        {
            "id": 1,
            "rule_name": "ATTACK::Execution_Service_Creation",
            "owner": st.ANALYSTS[1],
            "state": "in_review",
            "assigned_at": iso(ago(hours=13, minutes=10)),
        },
        {
            "id": 2,
            "rule_name": "ETPRO TROJAN Win32/Emotet CnC Activity (POST)",
            "owner": st.ANALYSTS[0],
            # The Escalate of the Emotet investigation waits in Needs you, so
            # its group is in review. "Done" stood on the Alerts row over that
            # wait (outside review 1, F2). The state "done" is on the rule
            # that an analyst left open (story_states.LEFT_OPEN_RULE).
            "state": "in_review",
            "assigned_at": iso(ago(hours=18)),
        },
        {
            "id": 3,
            "rule_name": "ET MALWARE Quasar RAT CnC Checkin",
            "owner": st.ANALYSTS[0],
            "state": "owned",
            "assigned_at": iso(ago(minutes=40)),
        },
    ]


def runbook_rows() -> list[dict[str, Any]]:
    books = (
        (
            "Lateral movement with PsExec",
            ["lateral-movement", "smb", "windows"],
            ["ATTACK::Execution_Service_Creation", SMB_RULE],
            False,
            "## When it fires\n\nA host maps ADMIN$ on another host, writes PSEXESVC.exe and "
            "starts it as a service.\n\n## What is normal here\n\nThe IT team runs PsExec from "
            "jump01 inside the change window, Tuesday 18:00 to 20:00 UTC. Every run has a "
            "change ticket.\n\n## Steps\n\n1. Find the account in the Windows logon records of "
            "the target.\n2. Look for the change ticket. No ticket means no approval.\n3. With "
            "no ticket, escalate the alert to a case and isolate the source host.",
        ),
        (
            "Vulnerability scanner noise",
            ["scanner", "false-positive"],
            ["ET WEB_SPECIFIC_APPS Possible SQL Injection UNION SELECT"],
            False,
            "## Scope\n\nscan01 (10.20.0.40) runs the authorized scan of the servers each day."
            "\n\n## Steps\n\n1. Confirm the source is scan01.\n2. Confirm the target is an "
            "internal machine.\n3. Acknowledge the alert as a false positive. Any other "
            "source is a real probe: investigate it.",
        ),
        (
            "Emotet on a workstation",
            ["malware", "emotet", "workstation"],
            ["ETPRO TROJAN Win32/Emotet CnC Activity (POST)"],
            False,
            "## Steps\n\n1. Isolate the host from the network.\n2. Reset the password of the "
            "user who logs on to it.\n3. Search the mail gateway for the message that carried "
            "the document.\n4. Look for the same C2 address on every other host.",
        ),
        (
            "Data leaving through cloud storage",
            ["exfiltration", "cloud"],
            ["SOC-AI ANALYTIC Long Connection Asymmetric Bytes First-Seen FQDN"],
            False,
            "## What is normal here\n\nbkp01 starts the nightly backup at 01:00 UTC. It sends "
            "the backup to the contracted provider only.\n\n## Steps\n\n1. Compare the destination with the "
            "contracted provider.\n2. Compare the start time with the backup schedule.\n3. Find "
            "the account that logged on before the upload.",
        ),
        (
            "Apple Bonjour discovery",
            ["dns", "false-positive", "macos"],
            ["ET MALWARE Potential DNS Command and Control via TXT queries"],
            False,
            "## When it fires\n\nmacOS hosts ask for _dns-sd._udp TXT records to find local "
            "services. The rule matches the query shape.\n\n## Steps\n\n1. Confirm the source "
            "is a Mac.\n2. Confirm the query name ends in _dns-sd._udp.\n3. Acknowledge it as a "
            "false positive.",
        ),
        (
            "IP lookup services",
            ["dns", "draft"],
            ["ET INFO External IP Lookup Domain (ipify .org) in DNS Lookup"],
            True,
            "Draft from history. The 2 investigations of this rule have the verdict false "
            "positive. "
            "Applications ask an IP lookup service for the public address of the office. "
            "Approve this draft before the model cites it.",
        ),
    )
    out = []
    for n, (title, tags, rules, draft, content) in enumerate(books, start=1):
        out.append(
            {
                "id": n,
                "title": title,
                "content": content,
                "tags": tags,
                "linked_rules": rules,
                "draft": draft,
                "created_by": "soc-ai" if draft else st.ANALYSTS[n % 2],
                "created_at": iso(ago(days=30 - n)),
                "updated_at": iso(ago(days=10 - n)),
            }
        )
    return out


_OLD_LEAD = "Recorded demo answer. "


def _sample_labels(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Start each scripted answer with the label of a recorded sample (cloud review 1, D3)."""
    from scripts.demo.demo_answers import SAMPLE_LEAD

    for entry in entries:
        for msg in entry.get("messages") or []:
            if msg.get("role") != "assistant":
                continue
            text = str(msg.get("content") or "").removeprefix(_OLD_LEAD)
            if not text.startswith(SAMPLE_LEAD):
                msg["content"] = f"{SAMPLE_LEAD} {text}"
    return entries


def chat_entries(recorded_chats: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = list(recorded_chats)
    out += [
        {
            "target": "investigation",
            "id": BZAR_INV,
            "messages": [
                {"role": "user", "content": "Did the attacker reach any other server?"},
                {
                    "role": "assistant",
                    "content": (
                        "Recorded demo answer. The recorded run found PSEXESVC.exe on fs01 only. "
                        "jump01 opened SMB to no other server in the window. The same hour, "
                        "jdoe asked dc01 for an RC4 service ticket, so reset that account."
                    ),
                },
            ],
        },
        {
            "target": "investigation",
            "id": FOLLOWUP_INV,
            "messages": [
                {"role": "user", "content": "Which account started the upload?"},
                {
                    "role": "assistant",
                    "content": (
                        f"Recorded demo answer. {st.ADMIN_ACCOUNT} logged on to bkp01 over SSH "
                        "around the time of the upload. The same account ran DCSync "
                        "two days ago."
                    ),
                },
            ],
        },
        {
            "target": "hunt",
            "id": H_JUMP,
            "messages": [
                {"role": "user", "content": "Is this the same attacker as the upload from bkp01?"},
                {
                    "role": "assistant",
                    "content": (
                        "Recorded demo answer. Probably yes. Both chains start from ws-it-02 "
                        f"and both use accounts of the IT team: {st.KERBEROAST_ACCOUNT} here, "
                        f"{st.ADMIN_ACCOUNT} on bkp01. Open the lead on ws-it-02 to see the "
                        "link."
                    ),
                },
            ],
        },
    ]
    return out


def quality_rows(recorded: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The nightly quality series, one row a night up to this morning."""
    out = []
    ordered = sorted(recorded, key=lambda r: r["created_at"])
    for n, row in enumerate(ordered):
        days_back = len(ordered) - 1 - n
        moved = dict(row)
        moved["created_at"] = iso(ago(days=days_back, hours=8))
        out.append(moved)
    return out


def autotriage_batch() -> dict[str, Any]:
    return {
        "total": 9,
        "hunted": 7,
        "skipped": 2,
        "failed": 0,
        "finished_at": at_iso(ago(hours=1, minutes=40)),
        "tool_calls": 118,
        "skipped_reasons": {"already_triaged": 1, "inherited": 1},
        "inherited_acked_total": 14,
    }


# ---------------------------------------------------------------------------
# Assembly, gates, output
# ---------------------------------------------------------------------------


def _executed_escalate(inv: dict[str, Any]) -> None:
    """Mark the PsExec run's escalate as executed: it opened the case."""
    events = inv["events"]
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
                "case_id": CASE_ID,
                "at": at_iso(ago(hours=13, minutes=2)),
            },
        },
    )
    for n, ev in enumerate(events, start=1):
        ev["sequence"] = n


def _analyst_note(inv: dict[str, Any]) -> None:
    """An analyst confirmed the Bonjour verdict by hand, with a note."""
    report = dict(inv["report"])
    report["resolution"] = {
        "original_verdict": inv["verdict"],
        "resolved_via": "manual",
        "resolved_by": st.ANALYSTS[0],
        "resolved_at": at_iso(ago(hours=2, minutes=5)),
    }
    inv["report"] = report
    inv["rationale"] = (
        f"Verdict set by {st.ANALYSTS[0]}: Bonjour discovery from the design Macs. "
        "IT confirmed the new Apple cache server."
    )


# The row headline of each recorded run that stored no rationale. With no
# rationale, the headline was the first sentence of the summary: long model
# prose with addresses, a port and the rule metadata, next to the short
# headlines of the authored rows (cloud review D4). The recorded action
# rationales hold field paths, so they cannot stand in.
_HEADLINES = {
    "01DEMOW495Q7GD3D8WTEJ934AY": (
        "ws-mkt-01 asked a public lookup service for its own public address, as many apps do."
    ),
    CTL_INV: "ws-fin-02 downloaded the certificate trust list of Microsoft, a normal Windows update.",
    "01DEMOQ4AEYPXS2WFB1DGEAD7G": "The scanner scan01 sent an SQL injection probe to web01 in a scan.",
    EMOTET_INV: "ws-sales-04 sent Emotet check-ins to an external command server.",
    URLHAUS_INV: "ws-sales-02 downloaded a Windows program with an image name from a listed address.",
    BZAR_INV: "jump01 ran PsExec on fs01 over SMB and started a service there.",
    NMI_INV: "bkp01 sent 4.2 GB to an external cloud storage bucket in one connection of 9 hours.",
}


def _headline_rationales(by_id: dict[str, dict[str, Any]]) -> None:
    """Give each recorded run in _HEADLINES its one sentence."""
    for inv_id, sentence in _HEADLINES.items():
        inv = by_id[inv_id]
        if inv.get("rationale"):
            sys.exit(f"{inv_id}: the recorded run has a rationale; drop its headline")
        inv["rationale"] = sentence


# What the hostile action of each true positive of the story did. The
# Confirmed threats panel orders its rows by this impact, so the demo shows a
# row for a threat that worked and a row for one that was only sent. A true
# positive with no entry states no impact, like a run of an older release.
_IMPACTS = {
    EMOTET_INV: "succeeded",
    BZAR_INV: "succeeded",
    URLHAUS_INV: "attempted",
}


def _state_impacts(by_id: dict[str, dict[str, Any]]) -> None:
    """Put the impact on the report of each true positive that has one."""
    for inv_id, impact in _IMPACTS.items():
        inv = by_id[inv_id]
        if inv.get("verdict") != "true_positive":
            sys.exit(f"{inv_id}: an impact needs a true positive verdict")
        inv["report"] = {**inv["report"], "impact": impact}


# The rows of recorded_runs.json that a person wrote. enrich_demo_fixtures.py added the
# failed investigation, and its replay followed on 2026-07-30. demo_hunts.json holds the
# two hunts. No investigation of soc-ai stands behind any of them.
_AUTHORED_IN_RECORDED = frozenset(
    {
        FALLBACK_INV,
        "9F4kTp8BwxVkvmc70zZ9",
        "01DEMOHUNT000000000000SSH1",
        "01DEMOHUNT000000000000DNS2",
    }
)


def mark_origins(fixtures: dict[str, Any], recorded: dict[str, Any]) -> None:
    """State on each record of the named sections where it comes from.

    "recorded" is a recording of soc-ai on a test grid. Its addresses and its host names
    are replaced, and its times move. A sentence of its summary or its report that the
    sample data contradicts is corrected (``corrections.py``). Its steps stay. "sample" is
    a record that a script or a person wrote. The rows of ``tables`` carry no mark: each one is a sample
    (``soc_ai.demo.fixtures.record_origin``).
    """
    for section, key in (
        ("investigations", "id"),
        ("hunts", "id"),
        ("backtests", "id"),
        ("replays", "alert_es_id"),
    ):
        real = {row[key] for row in recorded.get(section) or []} - _AUTHORED_IN_RECORDED
        for row in fixtures[section]:
            row["origin"] = "recorded" if row[key] in real else "sample"
    for row in fixtures["quality_snapshots"] + fixtures["hunt_schedules"]:
        row["origin"] = "sample"


def build(recorded_path: Path = RECORDED) -> dict[str, Any]:  # noqa: PLR0915 - one list of steps
    raw = json.loads(recorded_path.read_text())
    if raw.get("version") != 1:
        sys.exit(f"{recorded_path}: expected the version 1 recorded set")
    rec = type_recorded_alerts(relabel(raw))
    corrections.correct(rec["investigations"], rec["chats"])
    corrections.correct_replays(rec["replays"])
    corrections.correct_hunts(rec["hunts"], rec["chats"])

    investigations = [place_investigation(inv) for inv in rec["investigations"]]
    by_id = {inv["id"]: inv for inv in investigations}
    authored = authored_investigations(by_id)
    by_id[NMI_INV]["report"] = {
        **by_id[NMI_INV]["report"],
        "follow_up": {
            "id": FOLLOWUP_INV,
            "requested_by": "r.patel",
            "requested_at": at_iso(ago(hours=9, minutes=41)),
        },
    }
    _executed_escalate(by_id[BZAR_INV])
    _analyst_note(by_id[BONJOUR_INV])
    _state_impacts(by_id)
    _headline_rationales(by_id)
    replays = [place_replay(r) for r in rec["replays"]]
    all_runs = investigations + authored
    alert_ids = {inv["id"]: str(inv["alert_es_id"]) for inv in all_runs if inv.get("alert_es_id")}

    facts = hist.load_facts()
    tables: dict[str, list[dict[str, Any]]] = estate_tables(facts)
    observations = observation_rows(alert_ids, facts)
    # The states of the usability study of 2026-11-22 (story_states.py).
    from scripts.demo import story_states

    states = story_states.build_states(
        by_id=by_id, tables=tables, observations=observations, facts=facts
    )
    all_runs += states.investigations

    _fill_severity(all_runs + replays)
    all_runs = _name_signature_severity(all_runs)
    replays = _name_signature_severity(replays)
    alerts = alert_documents(all_runs, replays)
    # A replay reads an alert of the grid, so it needs the alert documents.
    backtests, bt_replays = backtest_rows(rec.get("backtests") or [], alerts)
    _state_kinds(all_runs + bt_replays)
    _flag_ends(all_runs + bt_replays)
    give_fallback_context(next(r for r in all_runs if r["id"] == FALLBACK_INV), alerts)
    # The states bring the documents of their own rows.
    known = {d["_id"] for d in [*alerts, *states.documents]}
    documents = cited_documents(all_runs, known) + windows_documents() + network_documents()
    documents += story_documents()
    documents += lookup_documents(alerts, replays, documents)
    documents += [*states.documents, *hist.newcomer_documents()]

    tables["entity_profiles"] = profile_rows(facts)
    leads = lead_rows(alert_ids[EMOTET_INV])
    tables["leads"] = leads
    tables["entity_observations"] = observations
    tables["grid_gaps"] = gap_rows()
    tables["analytic_state"], tables["analytic_versions"] = analytic_rows()
    tables["hunt_spec_sweeps"] = failed_sweep_rows()
    tables["alert_escalations"] = escalation_rows(alert_ids)
    tables["alert_assignments"] = assignment_rows()
    tables["runbook"] = runbook_rows()
    tables["rule_decisions"] = rule_decision_rows(alerts)
    for name, rows in states.tables.items():
        tables[name] = tables.get(name, []) + rows
    beacons = beacon_documents()
    documents += departure_documents(tables["entity_observations"], beacons)
    documents += [doc for docs in beacons.values() for doc in docs]
    flows = traffic(facts, documents)

    schedules = schedule_rows()
    hunts = [place_hunt(h) for h in rec.get("hunts") or []]
    hunts += hunt_rows(leads, observations, alert_ids, schedules)
    hunts += states.hunts

    fixtures: dict[str, Any] = {
        "version": FIXTURES_VERSION,
        "anchor": at_iso(st.ANCHOR),
        "investigations": all_runs + bt_replays,
        "hunts": hunts,
        "backtests": backtests,
        "hunt_schedules": schedules,
        "quality_snapshots": quality_rows(rec.get("quality_snapshots") or []),
        "tables": {name: tables[name] for name in SEEDED_TABLES if name in tables},
        "weekly_profiles": weekly_profile_ids(tables["entity_profiles"]),
        "autotriage": autotriage_batch(),
        "alerts": alerts,
        "documents": documents,
        "traffic": flows,
        "replays": replays,
        "chats": _sample_labels(chat_entries(rec.get("chats") or [])),
    }
    # One recorded sample answer for each suggested question of each page
    # (cloud review 1, D3). The answers read the records above.
    from scripts.demo.demo_answers import starter_chats

    fixtures["chats"] += starter_chats(fixtures, st.ANCHOR)
    mark_origins(fixtures, rec)
    return fixtures


def gate(fixtures: dict[str, Any], blob: str) -> list[str]:
    """Both leak arms. The story's own synthetic values are allowed by name."""
    from soc_ai.oracle.sanitize import unsafe_residue

    if not leak_patterns():
        return ["cannot parse the leak patterns of scripts/build-public-mirror.sh"]
    problems = [f"mirror pattern {p!r}" for p in scan_for_leaks(blob)]
    parts: list[str] = []
    _raw_strings(fixtures, parts)
    problems += flow_problems(fixtures)
    allow = st.story_addresses() | st.story_names()
    problems += [f"residue: {r}" for r in unsafe_residue("\n".join(parts), allowlist=allow)]
    return problems


def render(fixtures: dict[str, Any]) -> str:
    return json.dumps(fixtures, indent=1, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--recorded", type=Path, default=RECORDED)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument(
        "--check",
        action="store_true",
        help="build in memory and exit 1 when the output file differs",
    )
    args = parser.parse_args(argv)
    fixtures = build(args.recorded)
    blob = render(fixtures)
    problems = gate(fixtures, blob)
    if problems:
        for p in problems:
            print(f"LEAK GATE: {p}", file=sys.stderr)
        return 1
    if args.check:
        current = args.out.read_text() if args.out.exists() else ""
        if current != blob:
            print(f"{args.out} is stale. Run scripts/demo/build_story.py.", file=sys.stderr)
            return 1
        print(f"{args.out} is current.")
        return 0
    args.out.write_text(blob, encoding="utf-8")
    counts = {k: len(v) for k, v in fixtures.items() if isinstance(v, list)}
    tables = {k: len(v) for k, v in fixtures["tables"].items()}
    print(f"wrote {args.out} ({len(blob) / 1024:.0f} KB): {counts} tables={tables}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
