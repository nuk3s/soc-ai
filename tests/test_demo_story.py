"""The demo story (scripts/demo/build_story.py) and the fixture file it writes.

These keep the public demo from going stale or leaking. The committed
``soc_ai/demo/fixtures.json`` must be exactly what the builder writes from
``scripts/demo/recorded_runs.json`` and ``scripts/demo/story.py``, every
internal address in it must be a machine of the story's estate, no sanitized
label may survive, and the time windows the console opens on must hold data
on any day the demo boots.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from scripts.demo import build_story, data_gate, demo_answers
from scripts.demo import story as st
from scripts.demo import story_states as ss
from scripts.demo.frames import community_id
from scripts.encoded_leaks import DEMO_VLANS, parse_frame
from soc_ai.demo.chat import _recorded
from soc_ai.demo.fixtures import DEFAULT_FIXTURES, load_fixtures, rebase_document

from tests.frame_builder import sum16

REPO = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(
    not (REPO / "scripts/build-public-mirror.sh").exists(),
    reason="mirror build script not in this tree (public clone): no leak-pattern source",
)


@pytest.fixture(scope="module")
def committed() -> str:
    return DEFAULT_FIXTURES.read_text()


@pytest.fixture(scope="module")
def built() -> str:
    return build_story.render(build_story.build())


def _strings(node: Any) -> list[str]:
    out: list[str] = []
    build_story._raw_strings(node, out)
    return out


def test_the_committed_file_is_what_the_builder_writes(committed: str, built: str) -> None:
    """A change to the story or to the recorded runs needs a rebuild. Run
    ``scripts/demo/build_story.py`` and commit the file it writes."""
    assert committed == built


def test_the_builder_leak_gate_is_clean(committed: str) -> None:
    assert build_story.gate(json.loads(committed), committed) == []


def test_each_hunt_subject_holds_every_key_of_a_stored_subject(committed: str) -> None:
    """The page reads ``finding_ordinals`` and ``document_ids`` of a hunt
    subject. Six demo rows lacked both, and their pages crashed (outside
    review 2, A1). A demo row holds each key that the store writes."""
    from soc_ai.agent.context import HuntSubject

    keys = set(HuntSubject(hunt_id="h", objective="o").as_record())
    doc = json.loads(committed)
    grid = {d["_id"] for d in doc["alerts"]} | {d["_id"] for d in doc["documents"]}
    subjects = [
        (inv["id"], inv["subject_json"])
        for inv in doc["investigations"]
        if (inv.get("subject_json") or {}).get("type") == "hunt"
    ]
    assert subjects
    for inv_id, subject in subjects:
        assert keys <= set(subject), (inv_id, sorted(keys - set(subject)))
        assert subject["finding_ordinals"], inv_id
        assert len(subject["finding_titles"]) == len(subject["finding_ordinals"]), inv_id
        assert set(subject["document_ids"]) <= grid, inv_id


def test_no_sanitized_label_survives(committed: str) -> None:
    assert re.findall(r"\b(?:IP|HOST)_\d+\b", committed) == []


def test_every_internal_address_is_a_machine_of_the_estate(committed: str) -> None:
    estate = {m.ip for m in st.MACHINES} | {"10.20.0.0"}
    found: set[str] = set()
    for text in _strings(json.loads(committed)):
        for raw in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
            try:
                addr = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if addr.is_private and not any(
                addr in ipaddress.ip_network(n)
                for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
            ):
                found.add(raw)
    assert found <= estate, sorted(found - estate)


@pytest.mark.parametrize(
    "parts",
    [
        # Assembled from fragments, so this file passes the mirror scan itself.
        ("10", "9", "8", ""),
        ("10", "1", ""),
        ("10", "99", "0", ""),
        ("192", "168", "1", ""),
    ],
)
def test_no_lab_network_appears(committed: str, parts: tuple[str, ...]) -> None:
    assert ".".join(parts) not in committed


@pytest.mark.parametrize(("source", "count"), [("recorded", 3), ("fixtures", 43)])
def test_each_frame_agrees_with_the_readable_fields_of_its_alert(source: str, count: int) -> None:
    """The alerts kept the captured frames in base64, beside the replaced fields.

    The addresses, the ports, the VLAN, the DNS text and the community id of an
    alert must be the ones of its frame, with correct lengths and checksums.
    """
    path = build_story.RECORDED if source == "recorded" else DEFAULT_FIXTURES
    macs = {m.ip: st.mac_of(m) for m in st.MACHINES}
    alerts = [
        json.loads(text) for text in _strings(json.loads(path.read_text())) if '"packet"' in text
    ]
    assert len(alerts) == count
    for alert in alerts:
        data = base64.b64decode(alert["packet"], validate=True)
        frame = parse_frame(data)
        assert frame is not None and frame.l4 is not None
        ends = [alert["src_ip"], alert["dest_ip"]]
        if source == "recorded":
            ends = [f"192.0.2.{int(end.removeprefix('IP_'))}" for end in ends]
        assert [str(a) for a in frame.addresses] == ends
        assert frame.vlans == alert["vlan"]
        ports = struct.unpack_from("!HH", data, frame.l4)
        assert ports == (alert["src_port"], alert["dest_port"])
        if source == "fixtures":
            named = {":".join(f"{b:02x}" for b in mac) for mac in frame.macs}
            assert named & {macs[end] for end in ends}
        payload = data[frame.l4 + 8 :]
        shown = "".join(chr(b) if 32 <= b < 127 else "." for b in payload)
        assert shown == alert["payload_printable"]
        assert community_id(data) == alert["community_id"]
        # The lengths and the checksums. A correct sum is 0xFFFF.
        header, datagram = data[frame.l3 : frame.l4], data[frame.l4 :]
        assert struct.unpack_from("!H", header, 2)[0] == len(header) + len(datagram)
        assert struct.unpack_from("!H", datagram, 4)[0] == len(datagram)
        assert sum16(header) == 0xFFFF
        pseudo = header[12:20] + struct.pack("!HH", 17, len(datagram))
        assert sum16(pseudo + datagram) == 0xFFFF


def test_each_raw_message_agrees_with_its_alert(committed: str) -> None:
    """Each repeat of an alert kept the raw message of the first one: 12 named another host."""
    alerts = [a["_source"] for a in json.loads(committed)["alerts"]]
    raw = [(a, json.loads(a["message"])) for a in alerts if "message" in a]
    assert len(raw) == 40
    for alert, message in raw:
        assert (message["src_ip"], message["src_port"]) == tuple(alert["source"].values())
        assert (message["dest_ip"], message["dest_port"]) == tuple(alert["destination"].values())
        assert message["community_id"] == alert["network"]["community_id"]
        assert message["alert"]["signature"] == alert["rule"]["name"]
        # The start of the demo cannot move a time inside a text.
        assert not {"timestamp", "ts", "capture_file"} & set(message)
    flows = [m["flow_id"] for _, m in raw]
    assert len(set(flows)) == len(flows)


def test_the_grid_holds_the_question_of_each_alert_that_shows_one(committed: str) -> None:
    doc = json.loads(committed)
    asked = {
        d["_source"]["network"]["community_id"]: d["_source"]
        for d in doc["documents"]
        if "query" in d["_source"].get("dns", {})
    }
    shown = 0
    for alert in doc["alerts"]:
        source = alert["_source"]
        if "message" not in source and alert["_id"] != build_story.LONG_LABEL_ALERT:
            continue
        shown += 1
        record = asked[source["network"]["community_id"]]
        assert record["source"] == source["source"]
        if "message" in source:
            text = json.loads(source["message"])["payload_printable"]
            assert record["dns"]["query"]["name"] in text
    assert shown == 41


def _vlan_values(node: Any) -> list[Any]:
    """Each value of a VLAN field, also in the JSON text of a string."""
    if isinstance(node, str):
        try:
            inner = json.loads(node)
        except ValueError:
            return []
        return [] if isinstance(inner, str) else _vlan_values(inner)
    if isinstance(node, list):
        return [value for item in node for value in _vlan_values(item)]
    if not isinstance(node, dict):
        return []
    found = [value for item in node.values() for value in _vlan_values(item)]
    for key, value in node.items():
        if "vlan" in key.lower():
            found += value if isinstance(value, list) else [value]
    return found


def test_the_vlan_reader_reads_each_form() -> None:
    """Negative control: the reader must find a number that the demo does not hold."""
    inner = json.dumps({"a": [{"vlan": [1234]}, {"network.vlan.id": 1235}]})
    assert _vlan_values({"message": inner, "vlan": 20, "port": 7}) == [1234, 1235, 20]


@pytest.mark.parametrize(("source", "count"), [("recorded", 5), ("fixtures", 45)])
def test_each_readable_vlan_number_is_a_demo_number(source: str, count: int) -> None:
    text = (build_story.RECORDED if source == "recorded" else DEFAULT_FIXTURES).read_text()
    values = _vlan_values(json.loads(text))
    # The reader finds each key of the file text that names a VLAN.
    keys = re.findall(r'vlan[\w.]*\\*"\s*:', text, re.IGNORECASE)
    assert len(values) == len(keys) == count
    assert set(values) <= set(DEMO_VLANS)


def test_no_lab_host_name_appears(committed: str) -> None:
    for name in ("sr-" + "dc01", "range" + ".lab", "home" + ".lan"):
        assert name not in committed


def test_the_file_stays_inside_the_render_budget(committed: str) -> None:
    """The hosted demo runs on 512 MB. The fixture file stays well under 3 MB."""
    assert len(committed.encode()) < 3 * 1024 * 1024


@pytest.mark.parametrize("boot", ["2026-11-03T08:00:00", "2031-02-17T23:30:00"])
def test_the_console_windows_hold_data_on_any_boot_day(boot: str) -> None:
    """The anchor moves to the seed instant, so the last day and the last
    week hold the story whatever day the demo starts."""
    now = datetime.fromisoformat(boot)
    doc = rebase_document(load_fixtures(), now)

    def age(value: str) -> timedelta:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(UTC).replace(tzinfo=None)
        return now - parsed

    runs = [i for i in doc["investigations"] if i.get("started_by") != "backtest"]
    assert sum(age(i["created_at"]) <= timedelta(hours=24) for i in runs) >= 8
    assert all(age(i["created_at"]) >= timedelta(0) for i in runs)
    alerts = [a["_source"]["@timestamp"] for a in doc["alerts"]]
    assert sum(age(t) <= timedelta(hours=24) for t in alerts) >= 20
    assert sum(age(t) <= timedelta(days=7) for t in alerts) >= 60
    gap = doc["tables"]["grid_gaps"][0]
    assert timedelta(0) < age(gap["ended_at"]) < timedelta(hours=24)
    hits = doc["tables"]["entity_observations"]
    assert sum(age(o["born_at"]) <= timedelta(days=7) for o in hits) == len(hits)


def test_leads_cover_every_state_and_their_hunts_agree() -> None:
    doc = load_fixtures()
    leads = {lead["id"]: lead for lead in doc["tables"]["leads"]}
    hunts = {h["id"]: h for h in doc["hunts"]}
    statuses = {lead["status"] for lead in leads.values()}
    assert statuses == {"open", "hunting", "promoted", "dismissed"}
    reasons = {lead.get("dismissed_reason") for lead in leads.values()}
    assert {"known_change", "hunt_clean"} <= reasons
    hunt_states = {hunts[lead["hunt_id"]]["status"] for lead in leads.values() if lead["hunt_id"]}
    assert {"running", "complete"} <= hunt_states
    for lead in leads.values():
        hunt = hunts.get(lead["hunt_id"] or "")
        if hunt is None:
            continue
        assert hunt["lead_id"] == lead["id"]
        assert hunt["kind"] == "lead"
        threats = hunt.get("threat_findings_count")
        if lead["status"] == "promoted":
            assert threats and hunt["findings_total"] == hunt["findings_investigated"] > 0
        if lead.get("dismissed_reason") == "hunt_clean":
            assert threats == 0


def test_observations_point_at_leads_that_exist() -> None:
    doc = load_fixtures()
    leads = {lead["id"] for lead in doc["tables"]["leads"]}
    for obs in doc["tables"]["entity_observations"]:
        assert obs["lead_id"] is None or obs["lead_id"] in leads


# --- The states of the usability study (lab round 2026-11-22, DM1) --------------
#
# scripts/demo/story_states.py seeds each state as stored rows. These tests read
# the built fixtures and check that the rows meet the rule that the product
# applies to them. tests/browser/test_demo_content.py reads each state on its
# page in the demo stack.


@pytest.fixture(scope="module")
def doc() -> dict[str, Any]:
    return load_fixtures()


def _runs(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {i["id"]: i for i in doc["investigations"]}


def _hunts(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {h["id"]: h for h in doc["hunts"]}


def _alert_at(run: dict[str, Any]) -> datetime:
    alert = build_story._alert_of(run) or {}
    return build_story._parse(str(alert["timestamp"]))


def _at(value: str) -> datetime:
    return build_story._parse(value)


def test_state_one_activity_holds_three_verdicts(doc: dict[str, Any]) -> None:
    """DM1.1: the rule of the related objects (soc_ai/webui/related.py)."""
    runs, hunts = _runs(doc), _hunts(doc)
    tp, fp = runs[build_story.URLHAUS_INV], runs[ss.ACT_FP_INV]
    # same_detection: the same rule from the same machine within 1 hour.
    assert (tp["verdict"], fp["verdict"]) == ("true_positive", "false_positive")
    assert tp["rule_name"] == fp["rule_name"] and tp["src_ip"] == fp["src_ip"]
    assert timedelta(0) < _alert_at(fp) - _alert_at(tp) <= timedelta(hours=1)
    # Two alerts: one alert would relate as same_alert.
    assert tp["alert_es_id"] != fp["alert_es_id"]
    # cites_alert: the hunt cites the alert of the true positive, and its
    # finding investigation needs more information.
    hunt = hunts[ss.ACT_HUNT]
    assert tp["alert_es_id"] in hunt["report"]["findings"][0]["citations"]
    assert _at(hunt["created_at"]) >= _alert_at(tp) - timedelta(days=1)
    finding = runs[ss.ACT_FIND_INV]
    assert finding["kind"] == "hunt" and finding["hunt_id"] == hunt["id"]
    assert finding["finding_ordinal"] == 0
    assert finding["subject_json"]["type"] == "hunt"
    assert finding["verdict"] == "needs_more_info"
    assert hunt["finding_investigations"]["0"]["investigation_id"] == finding["id"]
    # The finding anchors on a document of its own. On the alert of the true
    # positive, the promoted finding would end the wait of the true positive.
    assert finding["alert_es_id"] != tp["alert_es_id"]
    assert finding["alert_es_id"] in {d["_id"] for d in doc["documents"]}
    # The true positive waits: an action it can run, and no receipt.
    assert tp["report"]["recommended_actions"]
    assert not [e for e in tp["events"] if e["kind"] == "action_executed"]


def test_state_needs_you_holds_both_parts_and_both_age_groups(doc: dict[str, Any]) -> None:
    """DM1.2: an item older than 30 days, an old rule item, a rule left open and a mute."""
    runs = _runs(doc)
    anchor = _at(doc["anchor"])
    old = runs[ss.OLD_NMI_INV]
    assert old["verdict"] == "needs_more_info" and not old["is_fallback"]
    assert anchor - _at(old["created_at"]) > timedelta(days=30)
    # No other run holds its alert, so no later run supersedes it.
    assert [i["id"] for i in runs.values() if i["alert_es_id"] == old["alert_es_id"]] == [old["id"]]
    rule_item = runs[ss.OLD_RULE_INV]
    assert rule_item["verdict"] == "false_positive"
    assert anchor - _at(rule_item["created_at"]) > timedelta(days=7)
    assert len([i for i in runs.values() if i["rule_name"] == ss.OLD_RULE]) == 1
    # The rule left open: a decision in force, after an open false positive of
    # the rule, and no true positive of the rule that would end it.
    (left,) = [r for r in doc["tables"]["rule_decisions"] if r["decision"] == "leave_open"]
    assert left["rule_name"] == ss.LEFT_OPEN_RULE and left["state"] == "done"
    assert _at(left["ends_at"]) > anchor and left["ended_at"] is None
    of_rule = [i for i in runs.values() if i["rule_name"] == ss.LEFT_OPEN_RULE]
    assert {i["verdict"] for i in of_rule} == {"false_positive"}
    assert min(_at(i["finished_at"]) for i in of_rule) < _at(left["decided_at"])
    # The mute: active, on a rule with an open false positive that the mute
    # takes out of Needs you.
    (mute,) = doc["tables"]["detection_override"]
    assert (mute["rule_name"], mute["action"], mute["active"]) == (ss.MUTED_RULE, "mute", True)
    muted = [i for i in runs.values() if i["rule_name"] == ss.MUTED_RULE]
    assert muted and all(i["report"]["recommended_actions"] for i in muted)
    # Negative control: the existing rule items keep their open false positives.
    assert any(i["rule_name"] == build_story.DROPBOX_RULE for i in runs.values())


def test_state_lead_hunts_end_on_each_outcome(doc: dict[str, Any]) -> None:
    """DM1.3: not_confirmed, a reopen after a clean hunt, and every finding a false positive."""
    runs, hunts = _runs(doc), _hunts(doc)
    leads = {lead["id"]: lead for lead in doc["tables"]["leads"]}

    def verdicts(hunt_id: str) -> list[str]:
        plan = hunts[hunt_id]["finding_investigations"]
        return [runs[p["investigation_id"]]["verdict"] for p in plan.values()]

    def threats(hunt_id: str) -> list[dict[str, Any]]:
        return [f for f in hunts[hunt_id]["report"]["findings"] if f["category"] == "threat"]

    # Lead 7: no true positive, one finding needs more info.
    nc = leads[ss.L_NOT_CONFIRMED]
    assert verdicts(ss.H_NOT_CONFIRMED) == ["needs_more_info"]
    assert all(f["hosts"] for f in threats(ss.H_NOT_CONFIRMED))
    assert nc["status"] == "promoted" and nc["decisions_json"][-1]["reason"] == "finding_verdict"
    # Lead 9: each threat finding has a false positive verdict.
    assert verdicts(ss.H_ALL_FP) == ["false_positive", "false_positive"]
    assert len(threats(ss.H_ALL_FP)) == hunts[ss.H_ALL_FP]["findings_total"] == 2
    # Lead 8: soc-ai closed it on a clean hunt, then reopened it on a new type.
    reopened = leads[ss.L_REOPENED]
    assert (reopened["status"], reopened["hunt_id"]) == ("open", None)
    # soc-ai reopened it: an analyst reopen would set reopened_at.
    assert reopened.get("reopened_at") is None
    assert [d["action"] for d in reopened["decisions_json"]] == ["closed_by_hunt", "reopened"]
    assert all(d["by"] == "auto-hunt" for d in reopened["decisions_json"])
    earlier = hunts[ss.H_REOPENED]
    assert earlier["lead_id"] == ss.L_REOPENED and earlier["threat_findings_count"] == 0
    obs = [o for o in doc["tables"]["entity_observations"] if o["lead_id"] == ss.L_REOPENED]
    new = [o for o in obs if _at(o["born_at"]) > _at(earlier["finished_at"])]
    old_kinds = {o["kind"] for o in obs if o not in new}
    assert new and all(o["kind"] not in old_kinds for o in new)
    # Every lead observation of the hunted leads is older than its hunt: a
    # newer one would hold the lead open.
    for lid, hid in ((ss.L_NOT_CONFIRMED, ss.H_NOT_CONFIRMED), (ss.L_ALL_FP, ss.H_ALL_FP)):
        obs = doc["tables"]["entity_observations"]
        born = [_at(o["born_at"]) for o in obs if o["lead_id"] == lid]
        assert born and max(born) < _at(hunts[hid]["created_at"])


def test_state_authorized_campaign_has_an_investigation_beyond_it(doc: dict[str, Any]) -> None:
    """DM1.4: the reason names a machine of the Hosts data that the record does not list."""
    runs = _runs(doc)
    tables = doc["tables"]
    names = {m["name"]: m for m in tables["host_machine"] if m.get("name")}
    camp = {c["id"]: c for c in tables["campaigns"]}[ss.CAMPAIGN_AUTHORIZED]
    records = {a["id"]: a for a in tables["authorized_activity"]}
    record = records[camp["authorization_id"]]
    assert camp["decision"] == "authorized" and camp["status"] == "withdrawn"
    assert record["campaign_id"] == ss.CAMPAIGN_AUTHORIZED
    anchor = _at(doc["anchor"])
    assert _at(record["expires_at"]) > anchor
    listed = {p["name"] for p in record["parties"]}
    assert listed == {"ws-ops-01", "app01"}
    # The beyond run names dc02 by its name in the text of its report, and no
    # other run of the campaign names a third machine.
    beyond = runs[ss.B_RUNS["b3"]]
    assert "dc02" in beyond["summary"] and names["dc02"]["primary_ip"] not in beyond["summary"]
    for key in ("b1", "b1b", "b2"):
        text = runs[ss.B_RUNS[key]]["summary"]
        assert not {n for n in names if re.search(rf"\b{re.escape(n)}\b", text)} - listed, key
    # The earlier record expired, and two investigations keep its mark.
    earlier = records[ss.AUTH_EARLIER_ID]
    assert _at(earlier["expires_at"]) < anchor and earlier["label"] == record["label"]
    marked = [i for i in runs.values() if i.get("authorization_id") == earlier["id"]]
    assert len(marked) == 2


def test_state_campaign_closed_as_a_false_positive(doc: dict[str, Any]) -> None:
    """DM1.5: the close keeps when the rebuild reads it (decisions.reopen_cause)."""
    runs = _runs(doc)
    camp = {c["id"]: c for c in doc["tables"]["campaigns"]}[ss.CAMPAIGN_CLOSED]
    assert (camp["decision"], camp["close_reason"]) == ("closed", "false_positive")
    basis = camp["decision_basis"]
    # A basis earlier than the last event, or a lower stage, reopens it.
    assert _at(basis["last_event"]) > _alert_at(runs[ss.C_RUN])
    assert basis["stage"] == camp["stage"] == "attempt"


def test_state_campaign_stage_has_an_inferred_time(doc: dict[str, Any]) -> None:
    """DM1.6: an action proven before the first proof of access (campaigns/ladder.py)."""
    runs = _runs(doc)
    action = runs[ss.X_TP]
    report = action["report"]
    assert (action["verdict"], report["stage"], report["impact"]) == (
        "true_positive",
        "action",
        "succeeded",
    )
    psexec = _alert_at(runs[build_story.BZAR_INV])
    lead = psexec - _at(report["event_time"])
    # Earlier than access, and inside the padding of the timeline.
    assert timedelta(0) < lead <= timedelta(minutes=10)
    assert {report["ends"]["source"], report["ends"]["target"]} == {
        st.ip_of("jump01"),
        st.ip_of("fs01"),
    }
    assert _at(action["created_at"]) > _at(report["event_time"])


def test_state_approval_undone_above_the_daily_limit(doc: dict[str, Any]) -> None:
    """DM1.7: the versions of an approval and of the hold, and the hits that broke the limit."""
    tables = doc["tables"]
    versions = [v for v in tables["analytic_versions"] if v["analytic_id"] == ss.LIMIT_ANALYTIC]
    assert [v["id"] for v in versions] == sorted(v["id"] for v in versions)
    assert [(v["from_status"], v["to_status"]) for v in versions][-2:] == [
        ("shadow", "live"),
        ("live", "shadow"),
    ]
    approval, hold = versions[-2], versions[-1]
    limit = approval["receipts_json"]["daily_limit"]["value"]
    assert hold["who"].startswith("system:") and not approval["who"].startswith("system:")
    spec = (REPO / "soc_ai/hunting/catalog" / f"{ss.LIMIT_ANALYTIC}.yaml").read_text()
    file_limit = int(re.search(r"fire_budget_per_day:\s*(\d+)", spec).group(1))  # type: ignore[union-attr]
    assert limit > file_limit
    # The live hits in the 24 hours before the hold break the analyst limit.
    held_at = _at(hold["at"])
    live = [
        o
        for o in tables["entity_observations"]
        if o["spec_id"] == ss.LIMIT_ANALYTIC
        and not o["shadow"]
        and held_at - timedelta(hours=24) <= _at(o["born_at"]) <= held_at
    ]
    breach = hold["receipts_json"]["evidence"]["breaches"][0]
    assert len(live) == breach["hits"] > limit == breach["budget"]
    # The decoy analytic is live and blind on every sweep of the catalog trail.
    from soc_ai.demo.catalog_trail import BLIND_SPEC

    assert ss.BLIND_ANALYTIC == BLIND_SPEC
    assert ss.BLIND_ANALYTIC not in {s["analytic_id"] for s in tables["analytic_state"]}


async def test_state_the_blind_analytic_warns_in_setup_health(settings_kratos: Any) -> None:
    """DM1.7: the store of the demo makes the check "blind analytics" warn.

    The console of a demo hides Setup health, so this check reads the store
    that the demo seeds.
    """
    from soc_ai.demo.catalog_trail import seed_catalog_trail
    from soc_ai.demo.fixtures import seed_fixtures
    from soc_ai.doctor import check_blind_analytics
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    await seed_fixtures(maker, load_fixtures())
    await seed_catalog_trail(maker)
    await engine.dispose()
    (row,) = await check_blind_analytics(settings_kratos)
    assert row.status == "WARN"
    assert "1 live analytic was blind on its last sweep" in row.detail


def test_state_failed_investigations_with_and_without_a_later_verdict(doc: dict[str, Any]) -> None:
    """DM1.8: the pair rule of a later verdict (soc_ai/api/webui/failed_facts.py)."""
    runs = _runs(doc)
    failed = runs[build_story.FALLBACK_INV]
    later = runs[ss.LATER_INV]
    pair = ("rule_name", "src_ip", "dest_ip")
    assert [failed[k] for k in pair] == [later[k] for k in pair]
    assert later["alert_es_id"] != failed["alert_es_id"]
    assert _at(later["created_at"]) > _at(failed["created_at"])
    assert later["status"] == "complete" and later["verdict"] == "true_positive"
    none = runs[ss.NO_VERDICT_INV]
    assert (none["status"], none["verdict"], none["report"]) == ("error", None, None)
    assert [e["kind"] for e in none["events"]][-1] == "error"
    # Negative control: no run of the same pair gives it a verdict.
    same = [i for i in runs.values() if [i[k] for k in pair] == [none[k] for k in pair]]
    assert [i["id"] for i in same] == [none["id"]]


def test_state_hunt_lines_on_a_campaign(doc: dict[str, Any]) -> None:
    """DM1.9: two answers on the jump01 campaign. One finding is a false positive.

    The other is a true positive that waits.
    """
    runs, hunts = _runs(doc), _hunts(doc)
    answers = {a["hunt_id"]: a for a in doc["tables"]["hunt_answers"]}
    assert set(answers) == {ss.H_CAMPAIGN_FP, ss.H_CAMPAIGN_TP}
    expected = ((ss.H_CAMPAIGN_FP, "false_positive"), (ss.H_CAMPAIGN_TP, "true_positive"))
    for hunt_id, verdict in expected:
        answer, hunt = answers[hunt_id], hunts[hunt_id]
        assert (answer["subject_type"], answer["subject_id"]) == ("campaign", ss.CAMPAIGN_JUMP)
        assert answer["outcome"] == "new_activity" and answer["finding_ordinal"] == 0
        assert hunt["events"][0]["payload"]["campaign_ids"] == [ss.CAMPAIGN_JUMP]
        plan = hunt["finding_investigations"]["0"]
        assert plan["state"] == "ended"
        assert runs[plan["investigation_id"]]["verdict"] == verdict
    # The true positive waits: the campaign holds no decision, and no action
    # of the finding ran.
    camp = {c["id"]: c for c in doc["tables"]["campaigns"]}[ss.CAMPAIGN_JUMP]
    assert camp.get("decision") is None
    tp = runs[ss.X_TP]
    assert not [e for e in tp["events"] if e["kind"] == "action_executed"]


@pytest.mark.parametrize("boot", ["2026-11-03T08:00:00", "2031-02-17T23:30:00"])
def test_the_age_groups_of_the_states_hold_on_any_boot_day(boot: str) -> None:
    """The anchor moves to the seed instant. "This week" and "Older" stay apart on any day."""
    now = datetime.fromisoformat(boot)
    runs = {i["id"]: i for i in rebase_document(load_fixtures(), now)["investigations"]}

    def age(run_id: str) -> timedelta:
        return now - build_story._parse(runs[run_id]["created_at"])

    assert age(ss.OLD_NMI_INV) > timedelta(days=30)
    assert timedelta(days=7) < age(ss.OLD_RULE_INV) < timedelta(days=30)
    for week in (build_story.URLHAUS_INV, ss.ACT_FIND_INV, ss.NC_INV, ss.LEFT_OPEN_INV):
        assert timedelta(0) < age(week) < timedelta(days=7), week


def test_each_alert_context_holds_the_severity_of_its_mock_alert() -> None:
    """The Quasar replay showed "Alert severity Unknown" while its Alerts row showed High.

    The recorded alert carried no severity label. The build gave the label to
    the mock grid document only, so the page read None from the context alert.
    """
    doc = load_fixtures()
    labels = {a["_id"]: a["_source"]["event"]["severity_label"] for a in doc["alerts"]}
    scores = {a["_id"]: a["_source"]["event"]["severity"] for a in doc["alerts"]}
    matched = 0
    for record in doc["investigations"] + doc["replays"]:
        alert = build_story._alert_of(record)
        if alert is None:
            continue
        name = record.get("id") or record.get("alert_es_id")
        assert alert.get("severity_label") in {"low", "medium", "high", "critical"}, name
        if str(alert.get("id")) in labels:
            assert alert["severity_label"] == labels[str(alert["id"])], name
            assert alert["severity_score"] == scores[str(alert["id"])], name
            matched += 1
    assert matched >= 10
    quasar = next(r for r in doc["replays"] if r["alert_es_id"] == "9N6cTp8BwxVkvmc70vrs")
    assert (build_story._alert_of(quasar) or {})["severity_label"] == "high"


def test_model_text_names_the_rule_metadata_as_the_signature_severity() -> None:
    """The Quasar summary said "severity Major" beside an alert severity of High.

    "Major" is the signature_severity of the rule metadata. The demo text names
    it so, and a reader does not take it for a third alert severity.
    """
    bare = re.compile(r"(?<!signature )(?<!signature_)\bseverity '?Major")
    doc = load_fixtures()
    for record in doc["investigations"] + doc["replays"]:
        name = record.get("id") or record.get("alert_es_id")
        assert not bare.search(json.dumps(record, ensure_ascii=False)), name


def _first_sentence(text: str) -> str:
    match = re.search(r"[.!?](\s|$)", text)
    return text[: match.start() + 1] if match else text


def test_each_seeded_investigation_has_a_short_headline() -> None:
    """Needs you showed the Emotet and urlhaus headlines as long model sentences.

    The recorded runs held no rationale, so the headline was the first sentence
    of the summary, with addresses, a port and the rule metadata (cloud review
    D4). The authored rows were short, so the list read unevenly.
    """
    from soc_ai.agent.gates import run_text

    recorded = {r["id"] for r in json.loads(build_story.RECORDED.read_text())["investigations"]}
    for inv in load_fixtures()["investigations"]:
        text = run_text(
            inv.get("report"), rationale=inv.get("rationale"), summary=inv.get("summary")
        )
        first = _first_sentence(text.headline)
        assert len(first) <= 140, inv["id"]
        # The fallback run and the Bonjour run carry a rationale of their own.
        if inv["id"] in recorded - {build_story.FALLBACK_INV, build_story.BONJOUR_INV}:
            assert first == inv["rationale"], inv["id"]
            assert len(first) <= 100, inv["id"]
            assert not re.search(r"\d+\.\d+\.\d+\.\d+|\w\.\w+_", first), inv["id"]


def _within(name: str, suffix: str) -> bool:
    return name == suffix or name.endswith(f".{suffix}")


def test_each_dns_name_of_the_fixtures_is_invented_or_a_public_service() -> None:
    """Investigation 0 held the DNS names of consumer devices from a recorded network.

    Review 3, T2: together, the names described the devices of a household. The
    seed now holds invented names under reserved domains. Any other name must
    be a public service that a story needs (``data_gate.SERVICE_NAMES``).
    """
    for path in (DEFAULT_FIXTURES, build_story.RECORDED):
        assert data_gate.name_problems(path.read_text()) == []
    run = {i["id"]: i for i in load_fixtures()["investigations"]}["01DEMOW495Q7GD3D8WTEJ934AY"]
    lists = [
        result["top_dns"]
        for e in run["events"]
        if isinstance(result := (e.get("payload") or {}).get("result"), dict)
        and len(result.get("top_dns") or []) == 10
    ]
    assert lists
    for row in lists[0]:
        name = row["value"].lower()
        assert any(_within(name, s) for s in data_gate.RESERVED_NAMES), name


def _ts_strings(source: str, name: str) -> list[str]:
    block = re.search(rf"{name} = \[(.*?)\];", source, re.S)
    assert block, name
    return re.findall(r"'([^']+)'", block.group(1))


def test_the_sample_questions_are_the_suggested_questions_of_the_console() -> None:
    """The demo answers the suggested questions of AskPanel. A drift leaves a chip unanswered."""
    from scripts.demo import demo_answers as da

    panel = (REPO / "frontend/src/components/AskPanel.tsx").read_text()
    assert _ts_strings(panel, "GENERAL_STARTERS") == list(da.GENERAL_STARTERS)
    assert _ts_strings(panel, "HOST_STARTERS") == list(da.HOST_STARTERS)
    assert _ts_strings(panel, "LEAD_STARTERS") == list(da.LEAD_STARTERS)
    assert _ts_strings(panel, "HUNT_STARTERS") == list(da.HUNT_STARTERS)
    for verdict, first in da.INVESTIGATION_FIRST.items():
        assert f"verdict === '{verdict}'" in panel and f"? '{first}'" in panel
    assert f": '{da.INVESTIGATION_FIRST_OTHER}'" in panel
    assert "[first, " + ", ".join(f"'{q}'" for q in da.INVESTIGATION_REST) + "]" in panel


_MONTH_AND_YEAR = re.compile(
    r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?"
    r"|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?"
    r" (?:\d{1,2},? )?(?:19|20)\d{2}\b"
)


def test_no_recorded_answer_holds_a_fixed_date_or_a_raw_role() -> None:
    """The demo clock moves the dates of a page, and it cannot move a date in a sentence.

    Each host answer stated the first-seen date of the seed, months away from
    the date on the page. Three answers read "is a iot at".
    """
    answers = [
        msg["content"]
        for chat in load_fixtures()["chats"]
        for msg in chat["messages"]
        if msg["role"] == "assistant"
    ]
    assert len(answers) > 100
    assert [a for a in answers if re.search(r"\b\d{4}-\d{2}-\d{2}\b", a)] == []
    # "since April 2026" is a fixed date too. "May 2026" needs its year to be one.
    assert [a for a in answers if _MONTH_AND_YEAR.search(a)] == []
    assert [
        a for a in answers if re.search(r"\ba iot\b|\bis an? [a-z]+_[a-z_]+ at ", a, re.I)
    ] == []


def test_the_answer_about_a_host_states_the_role_of_its_page() -> None:
    from scripts.demo import demo_answers as da

    labels = (REPO / "frontend/src/lib/hostDossier.ts").read_text()
    block = re.search(r"const ROLE_LABELS[^{]*\{(.*?)\};", labels, re.S)
    assert block
    assert dict(re.findall(r"(\w+): '([^']+)'", block.group(1))) == da.ROLE_LABELS

    chats = {c["id"]: c["messages"][1]["content"] for c in load_fixtures()["chats"]}
    lead = da.SAMPLE_LEAD + " "
    assert chats["10.20.30.20"] == (
        f"{lead}cam-lobby is a machine at 10.20.30.20. soc-ai knows no role for it."
    )
    assert chats["10.20.30.77"] == (
        f"{lead}10.20.30.77 is a machine with no known name. soc-ai knows no role for it."
    )
    # The page states the weak guess and says that the evidence is weak.
    assert chats["10.20.30.12"] == (
        f"{lead}prn-02 is an IoT device at 10.20.30.12. This role comes from weak evidence."
    )
    # The operator declared the role of scan01. The declared role wins on the page.
    assert "scan01 is a security appliance at" in chats["10.20.0.40"]


def test_each_page_has_a_recorded_sample_answer_for_each_suggested_question() -> None:
    """The demo chat gave one fixed text for any question (cloud review 1, D3).

    Each page of the demo now answers each of its suggested questions with a
    recorded sample, and each scripted answer says that it is one.
    """
    from scripts.demo import demo_answers as da
    from soc_ai.demo.chat import SUGGESTED_NOTE, canned_reply

    doc = load_fixtures()
    pages: list[tuple[str, str, tuple[str, ...]]] = [("general", "general", da.GENERAL_STARTERS)]
    pages += [
        ("investigation", i["id"], da.investigation_starters(i.get("verdict")))
        for i in doc["investigations"]
    ]
    pages += [("hunt", h["id"], da.HUNT_STARTERS) for h in doc["hunts"]]
    pages += [
        ("host", m["primary_ip"], da.HOST_STARTERS)
        for m in doc["tables"]["host_machine"]
        if m.get("primary_ip")
    ]
    pages += [("lead", str(lead["id"]), da.LEAD_STARTERS) for lead in doc["tables"]["leads"]]
    assert len(pages) > 80
    for target, target_id, questions in pages:
        answers = [canned_reply(doc, target, target_id, q) for q in questions]
        for answer in answers:
            assert answer.startswith(da.SAMPLE_LEAD), (target, target_id)
            assert SUGGESTED_NOTE not in answer, (target, target_id)
        assert len(set(answers)) == len(answers), (target, target_id)
    for entry in doc["chats"]:
        for msg in entry["messages"]:
            if msg["role"] == "assistant":
                assert msg["content"].startswith(da.SAMPLE_LEAD), entry["id"]
    # Any other question gets the fallback, with the note on the suggested questions.
    other = canned_reply(doc, "investigation", build_story.EMOTET_INV, "Who wrote this malware?")
    assert other.endswith(SUGGESTED_NOTE)


def test_the_investigation_and_hunt_chats_pass_the_question_to_the_lookup() -> None:
    from types import SimpleNamespace

    from scripts.demo import demo_answers as da
    from soc_ai.webui import chat_manager, hunt_console_manager

    state = SimpleNamespace(demo_fixtures=load_fixtures())
    inv = chat_manager.demo_reply(state, build_story.EMOTET_INV, "What should I check next?")
    assert inv.startswith(da.SAMPLE_LEAD) and "Escalate to case" in inv
    hunt_id = next(h["id"] for h in state.demo_fixtures["hunts"] if h.get("report"))
    hunt = hunt_console_manager.demo_chat_reply(state, hunt_id, "Which host was worst?")
    assert hunt.startswith(da.SAMPLE_LEAD)


def test_the_demo_text_holds_no_foreign_token_and_no_question_on_the_reserved_domains() -> None:
    """The Emotet page asked if the SNI was a placeholder, and one question held a CJK token.

    Review 2, B2: the demo plants reserved names, and the recorded model asked
    whether the reserved SNI showed anonymized data. A real grid does not show
    that question. Another open question held the token "a" plus two CJK
    characters. The demo text now holds neither.
    """
    text = DEFAULT_FIXTURES.read_text(encoding="utf-8")
    assert not re.search(r"[　-鿿가-힯]", text)
    inv = {i["id"]: i for i in load_fixtures()["investigations"]}[build_story.EMOTET_INV]
    shown = [
        q for e in inv["events"] for q in (e.get("payload") or {}).get("open_questions") or []
    ] + [str(inv["report"].get("field_reconciliation") or "")]
    assert shown
    for line in shown:
        assert not re.search(r"anonymi|sanitized placeholder|sanitized/", line), line


def test_resolve_in_chat_has_an_answer_on_each_page_that_shows_it(doc: dict[str, Any]) -> None:
    """The button asks its question at once, so a page with no answer is a dead end."""
    page = (REPO / "frontend/src/screens/Investigation.tsx").read_text(encoding="utf-8")
    [question] = re.findall(r"RESOLVE_PROMPT = '([^']+)'", page)
    assert question == demo_answers.RESOLVE_QUESTION
    # The rule of the console that shows the button.
    assert "!isFallback &&" in page and "(recordedQuestions || unsettledVerdict) ? (" in page
    words = {"true_positive": "true positive", "false_positive": "false positive"}
    shown = [i for i in doc["investigations"] if demo_answers.shows_resolve_in_chat(i)]
    assert {i["id"] for i in shown} == set(demo_answers.RESOLVE_ANSWERS)
    assert len(shown) == 12
    for inv in shown:
        answer = _recorded(doc, "investigation", inv["id"], question)
        assert answer is not None, inv["id"]
        verdict = words.get(inv["verdict"], "needs more info")
        assert f" The verdict is {verdict}" in answer, inv["id"]
        assert re.search("confirm|settle", answer), inv["id"]
        assert re.search("speak against|false positive", answer), inv["id"]
        for sentence in re.split(r"(?<=[.])\s+", answer):
            assert len(sentence.split()) <= 25, sentence
    others = [i for i in doc["investigations"] if i not in shown]
    assert not [i["id"] for i in others if _recorded(doc, "investigation", i["id"], question)]
