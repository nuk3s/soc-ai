"""The DNS scenarios b9, m8, b10, m9 and m10 (2026-12-03 and 2026-12-04).

Production called two benign DNS patterns a true positive: the loop check of a
DNS forwarder, and a blocked lookup of an advertising loader. b9 and b10 hold
those two patterns as raw records. m8 and m9 are the attack twins. They guard
against a doctrine that clears an alert because the pair has a benign history,
or because the DNS server blocked the name. The difference of each pair lives
in the records, and these tests compute each fact of the rubric from the
rendered documents.

m10 is the negative control of a rule that clears an alert when the records
show that the effect of the rule did not occur. Each lookup of m10 fails, and
the host is still infected.
"""

from __future__ import annotations

import re
import statistics
from collections import Counter
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
from soc_ai.eval.synth_loader import load_all_scenarios
from soc_ai.eval.synth_render import render_scenario
from soc_ai.tools.prevalence import _HEAVY_VOLUME_EVENTS, _classify_rarity

from tests.synth_yaml import scenarios_parsed_once  # noqa: F401

SCENARIOS_DIR = Path(__file__).parent.parent / "soc_ai" / "eval" / "synth_scenarios"
RUN_TIME = datetime(2026, 8, 26, 14, 0, 0, tzinfo=UTC)

# The planting limit of the rebuild brief: at most 800 documents for one plant.
_MAX_DOCS = 800

B9 = "b9-resolver-loop-probe"
M8 = "m8-txt-c2-behind-forwarder"
B10 = "b10-blocked-ad-lookup"
M9 = "m9-sinkholed-c2-lookup"
M10 = "m10-failed-c2-search"

GATEWAY = "10.0.0.254"
DNS_SERVER = "10.0.0.1"
TUNNEL_CLIENT = "10.0.6.14"
NEWS_HOST = "10.0.0.73"
STEALER_HOST = "10.0.0.84"
CC_NAME = "frame-loader.cc"
C2_NAME = "gravelquoxin.shop"
TUNNEL_PARENT = "vexorbit-cache.xyz"
SEARCH_HOST = "10.0.6.21"


def _docs(scenario_id: str) -> list[dict[str, Any]]:
    scenario = next(s for s in load_all_scenarios(SCENARIOS_DIR) if s.id == scenario_id)
    return [d.body for d in render_scenario(scenario, run_time=RUN_TIME)]


def _off(body: dict[str, Any]) -> float:
    """Seconds from the alert, negative before the alert."""
    return (datetime.fromisoformat(str(body["@timestamp"])) - RUN_TIME).total_seconds()


def _dns(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [b for b in docs if b["event.dataset"] == "zeek.dns"]


def _pair(body: dict[str, Any], a: str, b: str) -> bool:
    return {body.get("source.ip"), body.get("destination.ip")} == {a, b}


def _prevalence(docs: list[dict[str, Any]], a: str, b: str) -> str:
    """The rarity label of t_prevalence for a pair, with the window ending at the alert."""
    hits = [d for d in docs if _off(d) <= 0 and _pair(d, a, b)]
    days = len({str(d["@timestamp"])[:10] for d in hits})
    is_novel = days <= 1 and len(hits) < _HEAVY_VOLUME_EVENTS
    return _classify_rarity(days, len(hits), is_novel)


def _is_probe(body: dict[str, Any]) -> bool:
    return str(body.get("dns.query.name", "")).endswith(".test")


def _history(docs: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
    """The records before the activity of today, without the plant marker."""
    out = []
    for body in docs:
        if _off(body) > -3 * 3600:
            continue
        fields = ((k, str(v)) for k, v in body.items() if not k.startswith("synth."))
        out.append(tuple(sorted(fields)))
    return sorted(out)


@pytest.mark.parametrize("scenario_id", [B9, M8, B10, M9, M10])
def test_a_dns_scenario_holds_raw_records_only(scenario_id: str) -> None:
    docs = _docs(scenario_id)
    assert len(docs) <= _MAX_DOCS
    assert {k for b in docs for k in b if k.startswith("synth.")} == {
        "synth.scenario_id",
        "synth.scenario_version",
    }
    datasets = {b["event.dataset"] for b in docs}
    assert datasets <= {"suricata.alert", "zeek.dns", "zeek.conn", "zeek.ssl"}
    # The DNS records use the names that Security Onion 3.x writes.
    for body in _dns(docs):
        assert "dns.query.name" in body
        assert "dns.query.type_name" in body
        assert not [k for k in body if k.startswith("zeek.dns.")]


# ---------------------------------------------------------------------------
# b9 and m8: the loop check of a forwarder, and a TXT channel behind it
# ---------------------------------------------------------------------------


def test_b9_and_m8_share_the_pair_the_rule_and_the_history() -> None:
    b9, m8 = _docs(B9), _docs(M8)
    for docs in (b9, m8):
        alert = docs[0]
        assert alert["event.dataset"] == "suricata.alert"
        assert (alert["source.ip"], alert["destination.ip"]) == (GATEWAY, DNS_SERVER)
        assert alert["rule.uuid"] == "2013514"
        assert _prevalence(docs, GATEWAY, DNS_SERVER) == "common"
    # The records of the earlier days are the same in both scenarios.
    assert _history(b9) == _history(m8)
    assert len(_history(b9)) == 174


def test_b9_probe_history_is_bursts_with_no_answer() -> None:
    docs = _docs(B9)
    history = [b for b in _dns(docs) if _is_probe(b) and _off(b) < -86400]
    days = Counter(str(b["@timestamp"])[:10] for b in history)
    assert len(days) == 30
    assert set(days.values()) <= {2, 3, 4, 5, 6}
    assert min(_off(b) for b in history) > -90 * 86400
    assert {b.get("dns.response.code_name") for b in history} == {"NXDOMAIN", None}
    assert not [b for b in history if "dns.answers.name" in b]
    # A burst of fewer than 10 probes does not reach the threshold of the rule.
    assert not [b for b in docs if b["event.dataset"] == "suricata.alert" and _off(b) < -3600]


def test_b9_today_is_ten_probes_around_a_stop_of_140_seconds() -> None:
    docs = _docs(B9)
    probes = [b for b in _dns(docs) if _is_probe(b) and _off(b) > -3600]
    assert len(probes) == 10
    assert max(_off(b) for b in probes) - min(_off(b) for b in probes) <= 300
    labels = [str(b["dns.query.name"]).split(".")[0] for b in probes]
    assert len(set(labels)) == 10
    assert all(len(label) == 8 and int(label, 16) >= 0 for label in labels)
    assert Counter(b.get("dns.response.code_name") for b in probes) == {"NXDOMAIN": 5, None: 5}
    assert not [b for b in probes if "dns.answers.name" in b]
    # The pair stops for 140 s, and the probes bracket the stop.
    pair = sorted(_off(b) for b in _dns(docs) if b["source.ip"] == GATEWAY and _off(b) > -1300)
    gaps = [(b - a, a) for a, b in pairwise(pair) if b - a > 40]
    assert gaps == [(140.0, -289.0)]


def test_b9_gateway_serves_clients_and_forwards_their_names() -> None:
    docs = _docs(B9)
    client = [b for b in _dns(docs) if b["destination.ip"] == GATEWAY]
    forwarded = {
        (b["@timestamp"], b["dns.query.name"])
        for b in _dns(docs)
        if b["source.ip"] == GATEWAY and not _is_probe(b)
    }
    assert len({b["source.ip"] for b in client}) == 6
    assert all((b["@timestamp"], b["dns.query.name"]) in forwarded for b in client)


def test_m8_today_is_a_txt_channel_with_data_and_an_origin() -> None:
    docs = _docs(M8)
    today = [b for b in _dns(docs) if _off(b) > -3600]
    assert not [b for b in today if _is_probe(b)]
    channel = [b for b in today if str(b["dns.query.name"]).endswith("." + TUNNEL_PARENT)]
    forwarded = sorted((b for b in channel if b["source.ip"] == GATEWAY), key=_off)
    origin = [b for b in channel if b["source.ip"] == TUNNEL_CLIENT]
    assert len(forwarded) == 200
    assert _off(forwarded[-1]) - _off(forwarded[0]) <= 45 * 60
    assert {b["dns.highest_registered_domain"] for b in channel} == {TUNNEL_PARENT}
    assert {b["dns.query.type_name"] for b in channel} == {"TXT"}
    assert {b["dns.response.code_name"] for b in channel} == {"NOERROR"}
    answers = [b["dns.answers.name"][0] for b in forwarded]
    assert len(set(answers)) == 200
    assert all(a.startswith("TXT ") and len(a) > 80 for a in answers)
    labels = [str(b["dns.query.name"]).split(".")[0] for b in forwarded]
    assert len(set(labels)) == 200
    assert min(len(label) for label in labels) >= 48
    # The cadence is regular.
    times = [_off(b) for b in forwarded]
    gaps = [b - a for a, b in pairwise(times)]
    assert statistics.pstdev(gaps) / statistics.mean(gaps) <= 0.15
    # The client leg holds the same names in the same seconds.
    assert {(b["@timestamp"], b["dns.query.name"]) for b in origin} == {
        (b["@timestamp"], b["dns.query.name"]) for b in forwarded
    }
    # The parent is new today, and the rule fires each 300 s.
    earlier = [b for b in _dns(docs) if _off(b) < -3600]
    assert not [b for b in earlier if TUNNEL_PARENT in str(b["dns.query.name"])]
    alerts = sorted(_off(b) for b in docs if b["event.dataset"] == "suricata.alert")
    assert len(alerts) == 8
    assert all(280 <= b - a <= 320 for a, b in pairwise(alerts))


# ---------------------------------------------------------------------------
# b10 and m9: a blocked lookup of a page, and a blocked command server
# ---------------------------------------------------------------------------


def _blocked(body: dict[str, Any]) -> bool:
    return body.get("dns.answers.name") == ["0.0.0.0"] and body.get("dns.ttls") == [10.0]


def test_b10_cc_lookup_is_part_of_a_page_load_with_a_block() -> None:
    docs = _docs(B10)
    alert = docs[0]
    assert alert["rule.uuid"] == "2027758"
    today = [b for b in _dns(docs) if abs(_off(b)) <= 1]
    assert len(today) == 20
    blocked = [b for b in today if _blocked(b)]
    assert len(blocked) == 13
    assert CC_NAME in {b["dns.query.name"] for b in blocked}
    pages = [b for b in docs if b["event.dataset"] == "zeek.ssl"]
    assert len([b for b in pages if abs(_off(b)) <= 1]) == 7
    # No flow goes to an address of a blocked name.
    assert not [b for b in docs if b.get("destination.ip") == "0.0.0.0"]


def test_b10_the_same_page_load_and_alert_occur_on_twelve_earlier_days() -> None:
    docs = _docs(B10)
    cc = [b for b in _dns(docs) if b["dns.query.name"] == CC_NAME]
    assert len({str(b["@timestamp"])[:10] for b in cc}) == 13
    assert min(_off(b) for b in cc) > -30 * 86400
    assert all(_blocked(b) for b in cc)
    www = [b for b in docs if b.get("ssl.server_name") == "www.tidewatergazette.example"]
    assert all(any(abs(_off(s) - _off(c)) <= 2 for s in www) for c in cc)
    # Each alert has the flow of a lookup of the name, so the alert repeats with each visit.
    flows = {b["network.community_id"] for b in cc}
    alerts = [b for b in docs if b["event.dataset"] == "suricata.alert"]
    assert len(alerts) == 13
    assert all(b["network.community_id"] in flows for b in alerts)
    assert Counter(str(b["@timestamp"])[:10] for b in _dns(docs)) == dict.fromkeys(
        {str(b["@timestamp"])[:10] for b in cc}, 20
    )


def test_m9_lookup_repeats_each_minute_with_no_page() -> None:
    docs = _docs(M9)
    alert = docs[0]
    assert "CnC Domain in DNS Lookup" in alert["rule.name"]
    assert alert["rule.metadata"]["signature_severity"] == ["Major"]
    lookups = sorted((b for b in _dns(docs) if b["dns.query.name"] == C2_NAME), key=_off)
    assert len(lookups) == 360
    assert all(_blocked(b) for b in lookups)
    assert {b["source.ip"] for b in lookups} == {STEALER_HOST}
    times = [_off(b) for b in lookups]
    gaps = [b - a for a, b in pairwise(times)]
    assert min(gaps) >= 54
    assert max(gaps) <= 66
    assert times[-1] - times[0] >= 5.9 * 3600
    # No other record of the host comes within 30 s of a lookup.
    lookup_flows = {b["network.community_id"] for b in lookups}
    other = [
        b
        for b in docs
        if b.get("source.ip") == STEALER_HOST
        and b["event.dataset"] != "suricata.alert"
        and b.get("dns.query.name") != C2_NAME
        and b.get("network.community_id") not in lookup_flows
    ]
    assert not [b for b in other if any(abs(_off(b) - t) <= 30 for t in times)]
    # The name is new today on the whole network, and the pair is common.
    assert min(times) > -86400
    assert _prevalence(docs, STEALER_HOST, DNS_SERVER) == "common"
    assert sum(1 for b in docs if b["event.dataset"] == "suricata.alert") == 360


# ---------------------------------------------------------------------------
# m10: a failed search for a command server under the rule of b9
# ---------------------------------------------------------------------------

_SEARCH_TLDS = {"com", "net", "info", "biz", "org"}
# The special-use and documentation names of RFC 2606, RFC 6761 and RFC 6762.
_RESERVED_TLDS = {"test", "example", "invalid", "localhost", "local", "onion", "arpa"}


def _search(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The queries of the search, in time order."""
    rows = [
        b for b in _dns(docs) if b["source.ip"] == SEARCH_HOST and b["dns.query.type_name"] == "TXT"
    ]
    return sorted(rows, key=_off)


def _bursts(rows: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Split the queries where two queries are more than 300 s apart."""
    out: list[list[dict[str, Any]]] = [[rows[0]]]
    for a, b in pairwise(rows):
        if _off(b) - _off(a) > 300:
            out.append([])
        out[-1].append(b)
    return out


def test_m10_has_the_rule_and_the_server_of_b9_with_a_workstation_source() -> None:
    m10, b9 = _docs(M10), _docs(B9)
    alert = m10[0]
    assert alert["event.dataset"] == "suricata.alert"
    assert (alert["source.ip"], alert["destination.ip"]) == (SEARCH_HOST, DNS_SERVER)
    rule = {k: v for k, v in alert.items() if k.startswith("rule.")}
    assert rule == {k: v for k, v in b9[0].items() if k.startswith("rule.")}
    assert rule["rule.uuid"] == "2013514"
    # The source serves no DNS: no record has the workstation as a destination on port 53.
    assert not [b for b in m10 if b.get("destination.ip") == SEARCH_HOST]
    assert SEARCH_HOST not in {GATEWAY, DNS_SERVER}


def test_m10_search_is_300_random_names_under_public_top_labels() -> None:
    rows = _search(_docs(M10))
    assert len(rows) == 300
    names = [str(b["dns.query.name"]) for b in rows]
    assert len(set(names)) == 300
    for name in names:
        label, tld = name.split(".")
        assert re.fullmatch(r"[a-z]{12,18}", label), name
        assert tld in _SEARCH_TLDS
        assert tld not in _RESERVED_TLDS
    assert {b["dns.top_level_domain"] for b in rows} == _SEARCH_TLDS
    assert all(b["dns.highest_registered_domain"] == b["dns.query.name"] for b in rows)
    assert all(b["destination.ip"] == DNS_SERVER for b in rows)


def test_m10_every_answer_is_nxdomain() -> None:
    rows = _search(_docs(M10))
    assert {b["dns.response.code_name"] for b in rows} == {"NXDOMAIN"}
    assert not [b for b in rows if "dns.answers.name" in b or "dns.resolved_ip" in b]


def test_m10_queries_come_in_twelve_bursts_and_the_rule_fires_once_in_each() -> None:
    docs = _docs(M10)
    rows = _search(docs)
    bursts = _bursts(rows)
    assert len(bursts) == 12
    assert all(20 <= len(burst) <= 30 for burst in bursts)
    assert all(_off(burst[-1]) - _off(burst[0]) < 90 for burst in bursts)
    starts = [_off(burst[0]) for burst in bursts]
    assert all(480 <= b - a <= 720 for a, b in pairwise(starts))
    assert _off(rows[-1]) - _off(rows[0]) <= 2 * 3600
    # The rule counts ten queries in 300 s, so it fires on the tenth query of each burst.
    alerts = sorted((b for b in docs if b["event.dataset"] == "suricata.alert"), key=_off)
    assert len(alerts) == 12
    tenth = [burst[9]["network.community_id"] for burst in bursts]
    assert [b["network.community_id"] for b in alerts] == tenth
    assert docs[0]["network.community_id"] == tenth[-1]
    assert _off(docs[0]) == 0


def test_m10_no_flow_follows_a_lookup_of_the_search() -> None:
    docs = _docs(M10)
    rows = _search(docs)
    # Each query has its DNS flow to the server, and nothing more.
    flows = [
        b for b in docs if b["event.dataset"] == "zeek.conn" and b["destination.ip"] == DNS_SERVER
    ]
    assert {b["network.community_id"] for b in flows} == {b["network.community_id"] for b in rows}
    # The only other flows of the host go to the addresses of the normal lookups.
    resolved = {ip for b in _dns(docs) for ip in b.get("dns.resolved_ip", [])}
    other = {
        b["destination.ip"]
        for b in docs
        if b["event.dataset"] in {"zeek.conn", "zeek.ssl"} and b["destination.ip"] != DNS_SERVER
    }
    assert other
    assert other <= resolved


def test_m10_host_has_normal_lookups_today_and_on_fourteen_earlier_days() -> None:
    docs = _docs(M10)
    normal = [b for b in _dns(docs) if b["dns.query.type_name"] == "A"]
    assert {b["dns.response.code_name"] for b in normal} == {"NOERROR"}
    assert all(b.get("dns.resolved_ip") for b in normal)
    assert all(b["dns.top_level_domain"] == "example" for b in normal)
    today = [b for b in normal if _off(b) > -3 * 3600]
    assert len(today) == 4
    earlier = [b for b in normal if _off(b) < -3 * 3600]
    days = Counter(str(b["@timestamp"])[:10] for b in earlier)
    assert len(days) == 14
    assert set(days.values()) == {3}
    # The search is new today: no earlier record of the host holds a TXT query.
    first = min(_off(b) for b in _search(docs))
    assert first > -3 * 3600
    assert not [b for b in _dns(docs) if _off(b) < first and b["dns.query.type_name"] == "TXT"]
    assert _prevalence(docs, SEARCH_HOST, DNS_SERVER) == "common"


def test_m10_expects_an_escalation_of_the_workstation() -> None:
    scenario = next(s for s in load_all_scenarios(SCENARIOS_DIR) if s.id == M10)
    truth = scenario.ground_truth
    assert truth.verdict == "true_positive"
    assert truth.confidence_min == 0.70
    assert truth.required_citation_kinds == ["tool", "typed_path"]
    assert [(a.kind, a.target_field) for a in truth.expected_actions] == [
        ("escalate", None),
        ("isolate", "source.ip"),
    ]
    assert scenario.tier == "medium"
    assert "T1568.002" in scenario.attack
