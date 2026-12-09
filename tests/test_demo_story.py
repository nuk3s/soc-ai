"""The demo story (scripts/demo/build_story.py) and the fixture file it writes.

These keep the public demo from going stale or leaking. The committed
``soc_ai/demo/fixtures.json`` must be exactly what the builder writes from
``scripts/demo/recorded_runs.json`` and ``scripts/demo/story.py``, every
internal address in it must be a machine of the story's estate, no sanitized
label may survive, and the time windows the console opens on must hold data
on any day the demo boots.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from scripts.demo import build_story
from scripts.demo import story as st
from scripts.demo import story_states as ss
from soc_ai.demo.fixtures import DEFAULT_FIXTURES, load_fixtures, rebase_document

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
