"""The varied answers of the scripted model (``mock_llm.py --answers varied``).

The first half checks the answers over HTTP. The second half runs the real app,
so the real evidence gates of soc-ai judge the answers.
"""

from __future__ import annotations

import asyncio
import io
import itertools
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from scripts.demo import mock_es
from scripts.testbed import mock_llm
from soc_ai.agent.context import HuntSubject, SubjectFinding
from soc_ai.agent.gates import _NOT_SUPPORTED
from soc_ai.agent.prompts import _format_investigator_prompt
from soc_ai.api.recorder import _first_rationale
from soc_ai.api.webui._timeline import list_headline
from soc_ai.api.webui.reason_short import ReasonShort, reason_short
from soc_ai.api.webui.routes_alerts import _short_reasons
from soc_ai.config import Settings
from soc_ai.enrichment.blocklists import BlocklistHit
from soc_ai.hunting.outcome import public_outcome
from soc_ai.so_client.models import SoAlert
from soc_ai.so_client.oql import parse_oql, validate_oql
from soc_ai.store.leads import RelatedLead, evidence_block_for, objective_for
from soc_ai.store.models import EntityObservation, Lead
from soc_ai.triage_models import TriageReport

from tests.test_testbed_model import (
    ALERT,
    GUIDE,
    HUNT_TOOL,
    READS,
    RECORDED,
    _ask,
    _converse,
    _http,
    _investigate,
    _recorded_alerts,
    _serving,
    _url,
    app_client,
    model,
)

__all__ = ["app_client", "model"]  # the two fixtures

MODEL_FILE = mock_llm.__file__
RULES = (
    "ET INFO Observed DNS Query to .cloud TLD",
    "ET POLICY Dropbox.com Offsite File Backup in Use",
    "ET MALWARE Quasar RAT CnC Checkin",
)
# Fourteen alerts with their own id, rule and addresses.
ALERTS = [
    {
        "id": f"VariedAlert{n:09d}",
        "rule_name": RULES[n % len(RULES)],
        "source_ip": f"10.20.10.{20 + n}",
        "destination_ip": f"198.51.100.{40 + n}",
        "destination_port": 443,
    }
    for n in range(14)
]


def _varied(seed: int = 7, **more: Any) -> mock_llm.ScriptedModel:
    return mock_llm.ScriptedModel(0, answers="varied", seed=seed, **more)


def _prompt(alert: dict[str, Any]) -> str:
    context = json.dumps({"alert": alert, "community_id_events": []})
    return f"Triage alert {alert['id']}.\n\n```json\n{context}\n```"


def _hits(source: str, destination: str, count: int = 5) -> dict[str, Any]:
    rows = [
        {
            "_id": f"ConnRecord{n:010d}",
            "_source": {
                "event": {"dataset": "zeek.conn" if n % 2 else "zeek.dns"},
                "source": {"ip": source},
                "destination": {"ip": destination},
            },
        }
        for n in range(count)
    ]
    return {"total": 40 + count, "hits": rows}


def _results(alert: dict[str, Any]) -> Any:
    def result(name: str) -> dict[str, Any]:
        if name == "t_query_events_oql":
            return _hits(alert["source_ip"], alert["destination_ip"])
        if name == "t_host_summary":
            peers = [{"value": alert["destination_ip"], "count": 31}]
            return {"ip": alert["source_ip"], "event_count": 45, "top_peers": peers}
        return {"_id": alert["id"], "rule": {"name": alert["rule_name"]}}

    return result


def _report(server: mock_llm.ScriptedModel, alert: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
    calls, report = _converse(server, _prompt(alert), _results(alert))
    TriageReport.model_validate(report)
    return calls, report


def _hunt(
    server: mock_llm.ScriptedModel, objective: str, hits: dict[str, Any] | None = None
) -> tuple[str, dict[str, Any]]:
    # The records of the address that the question names, as the grid gives them.
    asked = re.search(r"\d+(?:\.\d+){3}", objective)
    found = _hits(asked[0] if asked else "", "198.51.100.44") if hits is None else hits
    _, report = _converse(server, objective, lambda _: found, [*READS, HUNT_TOOL])
    outcome = public_outcome(
        "complete", report["findings"], report["narrative"], None, report["assessment"]
    )
    return outcome, report


# --- the investigations -----------------------------------------------------


def test_the_answers_differ_from_alert_to_alert() -> None:
    with _serving(_varied()) as server:
        reports = [_report(server, alert)[1] for alert in ALERTS]
    assert {r["verdict"] for r in reports} == set(mock_llm.VERDICTS)
    assert len({r["summary"] for r in reports}) == len(ALERTS)
    # The first sentence is the headline of the row. It differs in more than the names.
    shapes = set()
    for alert, report in zip(ALERTS, reports, strict=True):
        text = report["summary"].split(". ")[0]
        for key in ("rule_name", "source_ip", "destination_ip"):
            text = text.replace(alert[key], key)
        shapes.add(text)
    assert len(shapes) >= 6


def test_a_sentence_names_only_what_the_alert_and_the_results_hold() -> None:
    with _serving(_varied()) as server:
        for alert in ALERTS:
            calls, report = _report(server, alert)
            text = report["summary"]
            assert alert["rule_name"] in text
            assert set(re.findall(r"\d+\.\d+\.\d+\.\d+", text)) <= {
                alert["source_ip"],
                alert["destination_ip"],
            }
            bare = re.sub(r"\d+\.\d+\.\d+\.\d+", "", text.replace(alert["rule_name"], ""))
            # 45 events, 5 records read, 3 and 2 by dataset, 31 with the peer, port 443.
            allowed = {"45", "5", "3", "2", "31", "443"}
            assert set(re.findall(r"\d+", bare)) <= allowed, text
            if not calls:
                assert "record" not in text or "no record" in text.lower()


def test_the_same_seed_gives_the_same_answers_and_another_seed_does_not() -> None:
    def all_reports(seed: int) -> list[Any]:
        with _serving(_varied(seed)) as server:
            return [_report(server, alert) for alert in ALERTS]

    first = all_reports(7)
    assert all_reports(7) == first
    assert all_reports(8) != first


def test_the_order_of_the_alerts_does_not_change_an_answer() -> None:
    with _serving(_varied()) as one, _serving(_varied()) as other:
        forward = {a["id"]: _report(one, a) for a in ALERTS}
        backward = {a["id"]: _report(other, a) for a in reversed(ALERTS)}
    assert forward == backward


def test_a_second_investigation_gives_another_answer() -> None:
    with _serving(_varied()) as server:
        for alert in ALERTS:
            _, first = _report(server, alert)
            _, second = _report(server, alert)
            assert first["verdict"] != second["verdict"]
            assert first["summary"] != second["summary"]


def test_a_supplied_reply_does_not_change_the_answer() -> None:
    call = {"function": {"name": "t_host_summary", "arguments": {"ip": "10.20.10.20"}}}
    with _serving(_varied()) as plain, _serving(_varied()) as server:
        for alert in ALERTS:
            _, want = _report(plain, alert)
            server.supply(mock_llm.read_supplied({"tool_calls": [call]}))
            assert _report(server, alert)[1]["verdict"] == want["verdict"]


def test_a_script_entry_and_a_recording_win_over_a_varied_answer() -> None:
    script = {ALERTS[0]["id"]: {"verdict": "true_positive", "summary": "Recorded."}}
    recordings = mock_llm.load_recordings(mock_llm.RECORDINGS)
    recorded = {**ALERTS[1], "id": RECORDED[2]}
    with _serving(_varied(script=script, recordings=recordings)) as server:
        assert _report(server, ALERTS[0])[1]["summary"] == "Recorded."
        _, report = _converse(server, _prompt(recorded), _results(recorded))
    assert report["summary"] == recordings[RECORDED[2]].report["summary"]


def _ruled(rule: str, severity: str, count: int = 40) -> list[dict[str, Any]]:
    return [
        {**ALERTS[n % 14], "id": f"RuledAlert{n:010d}", "rule_name": rule}
        | {"severity_label": severity}
        for n in range(count)
    ]


def test_the_verdict_fits_the_severity_and_the_class_of_the_rule() -> None:
    def first_verdicts(rule: str, severity: str) -> Counter[str]:
        with _serving(_varied()) as server:
            return Counter(_report(server, a)[1]["verdict"] for a in _ruled(rule, severity))

    quiet = first_verdicts("ET INFO Observed DNS Query to .cloud TLD", "low")
    watch = first_verdicts("ET SCAN Potential SSH Scan OUTBOUND", "medium")
    threat = first_verdicts("ET MALWARE Quasar RAT CnC Checkin", "high")
    assert quiet["true_positive"] == 0
    assert quiet["false_positive"] > 20
    assert 0 < watch["true_positive"] < 20
    assert threat["true_positive"] > 20
    assert threat["false_positive"] < 10


@pytest.mark.parametrize(
    ("rule", "severity"),
    [
        ("ET INFO Observed DNS Query to .cloud TLD", "low"),
        ("ET INFO Possible Phishing Landing Page", "low"),
        ("ET INFO Exploit Kit Test", "medium"),
    ],
)
def test_an_info_rule_gets_no_true_positive_at_a_later_investigation(
    rule: str, severity: str
) -> None:
    with _serving(_varied()) as server:
        for alert in _ruled(rule, severity, 4):
            verdicts = [_report(server, alert)[1]["verdict"] for _ in range(6)]
            assert "true_positive" not in verdicts
            assert all(a != b for a, b in itertools.pairwise(verdicts))


@pytest.mark.parametrize(
    ("rule", "classtype", "severity", "weight"),
    [
        ("ET INFO Packed Executable Download", None, "medium", "quiet"),
        ("ET INFO Example", None, "high", "watch"),
        ("ET INFO Possible Phishing Landing Page", None, "low", "quiet"),
        ("ET INFO Suspected C2 Domain in DNS Lookup", "misc-activity", "low", "quiet"),
        ("ET INFO Observed DNS Query", "trojan-activity", "low", "quiet"),
        ("ET INFO Exploit Kit Test", None, "medium", "quiet"),
        ("ETPRO INFO Observed DNS Query", "trojan-activity", "medium", "quiet"),
        ("ET INFO Exploit Kit Test", None, "high", "threat"),
        ("ET MALWARE Example", "misc-activity", "medium", "threat"),
        ("ET TOR Known Tor Exit Node Traffic group 1", None, "low", "quiet"),
        ("ET POLICY Dropbox.com Offsite File Backup in Use", None, "high", "watch"),
        ("ET MALWARE Example", None, "low", "watch"),
        ("ET WEB_SPECIFIC_APPS Possible SQL Injection UNION SELECT", None, "medium", "threat"),
        ("A local rule", "trojan-activity", "high", "threat"),
        ("A local rule", None, None, "watch"),
    ],
)
def test_the_weight_of_a_rule(
    rule: str, classtype: str | None, severity: str | None, weight: str
) -> None:
    alert = {**ALERTS[0], "rule_name": rule, "classtype": classtype, "severity_label": severity}
    body = {"messages": [{"role": "user", "content": _prompt(alert)}]}
    assert mock_llm.weight_of(mock_llm.read_request(body)) == weight


def test_no_two_neighbours_of_a_plan_share_a_verdict() -> None:
    for plans, starts in mock_llm.RULE_PLANS.values():
        verdicts = [verdict for verdict, _ in plans]
        assert all(a != b for a, b in zip(verdicts, [*verdicts[1:], verdicts[0]], strict=True))
        assert set(starts) <= set(range(len(plans)))


@pytest.mark.parametrize(
    ("dataset", "fields", "reason"),
    [
        ("zeek.http", {"http": {"uri": "/pixel.gif?a=1"}}, "asked {dst} for /pixel.gif over HTTP"),
        ("zeek.http", {"http": {"uri": "/<b>"}}, "sent an HTTP request to {dst}"),
        (
            "zeek.ssl",
            {"ssl": {"server_name": "status.example.org"}},
            "opened a TLS session with {dst} for status.example.org",
        ),
        (
            "zeek.dns",
            {"dns": {"query": {"name": "a.example.org"}}},
            "sent {dst} a DNS query for a.example.org",
        ),
        ("zeek.conn", {}, "sent traffic to port 443 of {dst}"),
        ("zeek.conn", {"client": {"bytes": 4096}}, "sent 4,096 bytes to port 443 of {dst}"),
    ],
)
def test_a_true_positive_starts_with_a_fact_of_a_cited_record(
    dataset: str,
    fields: dict[str, Any],
    reason: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(mock_llm.RULE_PLANS, "threat", ((("true_positive", None),), (0,)))
    [alert] = _ruled("ET MALWARE Quasar RAT CnC Checkin", "high", 1)
    alert["network_community_id"] = "1:session"
    src, dst = alert["source_ip"], alert["destination_ip"]

    def row(n: int, destination: str, community: str, more: dict[str, Any]) -> dict[str, Any]:
        source = {
            "event": {"dataset": dataset},
            "source": {"ip": src},
            "destination": {"ip": destination, "port": 443},
            "network": {"community_id": community},
        }
        return {"_id": f"Record{n:014d}", "_source": source | more}

    # Eight records of another machine come first. They are not the reason.
    rows = [row(n, "198.51.100.99", "1:other", {}) for n in range(8)]
    rows.append(row(8, dst, "1:session", fields))
    with _serving(_varied()) as server:
        _, report = _converse(server, _prompt(alert), lambda _: {"total": 9, "hits": rows})
    want = f"{src} {reason.format(dst=dst)}."
    assert report["summary"].startswith(f"{want} ")
    assert alert["rule_name"] in report["summary"]
    assert "Record00000000000008" in report["citations"]
    [action] = report["recommended_actions"]
    assert action["rationale"] == want
    for old in ("is hostile", "A person must examine"):
        assert old not in json.dumps(report)


def test_each_reason_of_the_test_bench_states_a_fact_of_the_activity() -> None:
    """The reason of the row names a machine of the alert, for each verdict (P-08)."""
    with _serving(_varied()) as server:
        reports = [_report(server, alert)[1] for alert in ALERTS]
    assert {r["verdict"] for r in reports} == set(mock_llm.VERDICTS)
    for alert, report in zip(ALERTS, reports, strict=True):
        headline = list_headline(
            report, rationale=_first_rationale(report), summary=report["summary"], mark=None
        )
        text = reason_short(headline, verdict=report["verdict"], report=report).text
        assert text.endswith("."), text
        assert text.rstrip(".") in " ".join([headline, report["summary"]]), text
        assert alert["source_ip"] in text or alert["destination_ip"] in text, text
        assert " cites " not in text and "no more work" not in text, text
        if report["verdict"] == "needs_more_info":
            # What the machine did comes first, and then what is open.
            assert re.match(rf"{re.escape(alert['source_ip'])} sent .+, but ", text), text


def test_a_name_of_another_dns_session_is_not_the_reason() -> None:
    alert = mock_llm.Alert(
        *("a rule", "10.20.10.21", "10.20.0.10", "10.20.10.21", "10.20.0.10", "53", "1:session")
    )
    row = {
        "event": {"dataset": "zeek.dns"},
        "source": {"ip": "10.20.10.21"},
        "destination": {"ip": "10.20.0.10", "port": 53},
        "dns": {"query": {"name": "other.example.org"}},
    }
    reason = mock_llm._reason(alert, {"DnsRecord": row})
    assert reason == ("10.20.10.21 sent traffic to port 53 of 10.20.0.10", "DnsRecord")
    assert mock_llm._reason(alert, {}) == (reason[0], None)


# --- the hunts --------------------------------------------------------------

QUESTIONS = [f"Hunt for new peers of 10.20.10.{n}." for n in range(20, 32)]
ENDINGS = {"threat_found", "no_threat", "no_answer"}


def test_the_hunts_of_a_copy_end_in_all_three_ways() -> None:
    with _serving(_varied()) as server:
        first = [_hunt(server, q) for q in QUESTIONS]
        again = [_hunt(server, q) for q in QUESTIONS]
        third = [_hunt(server, q) for q in QUESTIONS]
    with _serving(_varied()) as server:
        assert [_hunt(server, q) for q in QUESTIONS] == first
    assert {outcome for outcome, _ in first} == ENDINGS
    for runs in zip(first, again, third, strict=True):
        assert {outcome for outcome, _ in runs} == ENDINGS


def test_a_hunt_with_no_record_has_no_answer() -> None:
    with _serving(_varied()) as server:
        for question in QUESTIONS[:3]:
            outcome, report = _hunt(server, question, {"total": 0, "hits": []})
            assert (outcome, report["findings"]) == ("no_answer", [])


def test_a_changed_block_after_the_question_keeps_the_ending() -> None:
    """soc-ai adds blocks with times to the brief of a scheduled hunt."""
    with _serving(_varied()) as one, _serving(_varied()) as other:
        for question in QUESTIONS:
            assert _hunt(one, question)[0] == _hunt(other, f"{question}\n\nA block of 10:41.")[0]


def _asked(
    objective: str, block: str = "", hits: Any = None, *, seed: int = 7
) -> list[tuple[list[Any], str, dict[str, Any]]]:
    """Three hunts of one question, in the form of soc-ai: the system prompt has no block."""
    out = []
    with _serving(_varied(seed)) as server:
        for _ in range(3):
            messages: list[dict[str, Any]] = [
                {"role": "system", "content": f"## The objective\n{objective}\n\n## How to hunt"},
                {"role": "user", "content": "\n\n".join(p for p in (objective, block) if p)},
            ]
            calls = []
            while True:
                message = _ask(server, [*READS, HUNT_TOOL], messages)
                [call] = message["tool_calls"]
                args = json.loads(call["function"]["arguments"])
                if call["function"]["name"] == "final_result":
                    break
                calls.append(args)
                found = json.dumps(hits(args["query"]))
                messages += [
                    message,
                    {"role": "tool", "tool_call_id": call["id"], "content": found},
                ]
            outcome = public_outcome(
                "complete", args["findings"], args["narrative"], None, args["assessment"]
            )
            out.append((calls, outcome, args))
    return out


def _ends(address: str) -> str:
    """The query of a hunt for one address, at each end of the traffic."""
    return f"(source.ip:{address} OR destination.ip:{address})"


CAMPAIGN_BLOCK = """Campaign of soc-ai. The lines between the two markers are its stored facts:
- Machine: actor, addresses "10.73.26.242"
- Machine: target, addresses "10.73.26.192\""""


def test_a_hunt_answers_about_the_machine_of_its_question_only() -> None:
    def hits(query: str) -> dict[str, Any]:
        if "10.73.26.242" in query:
            return _hits("10.73.26.242", "10.73.26.192")
        return {"total": 0, "hits": []}

    for block in ("", CAMPAIGN_BLOCK):
        for calls, outcome, report in _asked("Hunt for new peers of 10.99.99.99.", block, hits):
            assert [c["query"] for c in calls] == [_ends("10.99.99.99")]
            assert (outcome, report["findings"]) == ("no_answer", [])
    # A record of another pair does not become the answer.
    for _, outcome, report in _asked(
        "Hunt for new peers of 10.99.99.99.", hits=lambda _: _hits("10.20.10.21", "198.51.100.44")
    ):
        assert (outcome, report["findings"]) == ("no_answer", [])


def _range_grid(query: str) -> dict[str, Any]:
    """A grid with two machines of 10.20.10.0/24 and other machines, with its real matcher."""
    validate_oql(parse_oql(query))
    ends = [
        *[("10.20.10.21", "198.51.100.44")] * 3,
        ("198.51.100.45", "10.20.10.22"),
        ("10.20.99.7", "10.20.10.21"),
        *[("10.20.99.7", "198.51.100.99")] * 5,
    ]
    terms = re.findall(r"(source|destination)\.ip:([\d.]+(?:/\d+)?)", query)
    rows = [
        {
            "_id": f"RangeRecord{n:09d}",
            "_source": {
                "event": {"dataset": "zeek.conn"},
                "source": {"ip": source},
                "destination": {"ip": destination},
            },
        }
        for n, (source, destination) in enumerate(ends)
        if query == "tags:alert"
        or any(
            mock_es._equals({"source": source, "destination": destination}[end], value)
            for end, value in terms
        )
    ]
    return {"total": len(rows), "hits": rows}


def _addresses_of(report: dict[str, Any]) -> set[str]:
    text = re.sub(r"[\d.]+/\d+", "", json.dumps(report))  # the name of a range
    return set(re.findall(r"\d+(?:\.\d+){3}", text))


INSIDE = {"10.20.10.21", "10.20.10.22"}


@pytest.mark.parametrize(
    "question",
    [
        "Hunt for new peers in 10.20.10.0/24.",
        "Hunt for new peers in 10.20.10.7/24",  # a range with the address of a machine
        "Hunt in (10.20.10.0/24) for traffic to 198.51.100.99 and 10.20.99.7.",
        "Hunt in 10.20.10.0/24 and 10.99.0.0/16, also on srv-web-01.",
    ],
)
def test_a_hunt_on_a_range_answers_about_the_machines_inside_it(question: str) -> None:
    runs = _asked(question, CAMPAIGN_BLOCK, _range_grid)
    assert {outcome for _, outcome, _ in runs} == ENDINGS
    for calls, outcome, report in runs:
        assert len(calls) == 1
        assert _addresses_of(report) <= INSIDE
        [finding] = report["findings"]
        assert set(finding["hosts"]) <= INSIDE
        assert finding["hosts"]
        cited = {f"RangeRecord{n:09d}" for n in range(5)}
        assert set(finding["citations"]) <= cited
        assert finding["citations"]
        if outcome == "threat_found":
            assert report["affected_hosts"] == finding["hosts"]


def test_a_machine_inside_a_named_range_stays_the_subject() -> None:
    for _, outcome, report in _asked("Hunt on 10.20.10.22 in 10.20.10.0/24.", hits=_range_grid):
        assert outcome in ENDINGS
        assert _addresses_of(report) == {"10.20.10.22"}


@pytest.mark.parametrize("name", ["10.99.0.0/16", "192.0.2.0/24", "10.99.1.1/32", "2001:db8::/32"])
def test_a_hunt_on_a_range_with_no_record_finds_nothing(name: str) -> None:
    for calls, outcome, report in _asked(f"Hunt for new peers in {name}.", hits=_range_grid):
        assert name in calls[0]["query"]
        assert (outcome, report["findings"]) == ("no_threat", [])
        assert report["assessment"] == "no_malicious_indication"
        assert (name if ":" in name else name.removesuffix("/32")) in report["narrative"]


def test_a_failed_read_of_a_range_is_no_empty_range() -> None:
    for _, outcome, report in _asked(
        "Hunt for new peers in 10.99.0.0/16.", hits=lambda _: {"error": "the grid is down"}
    ):
        assert (outcome, report["findings"]) == ("no_answer", [])


def test_a_question_of_two_paragraphs_keeps_the_machine_of_the_second_one() -> None:
    question = "Hunt for new peers.\n\nStart with 10.20.10.21."
    runs = _asked(question, CAMPAIGN_BLOCK, lambda _: _hits("10.20.10.21", "198.51.100.44"))
    assert {outcome for _, outcome, _ in runs} == ENDINGS
    assert {c["query"] for calls, _, _ in runs for c in calls} == {_ends("10.20.10.21")}


def test_a_hunt_on_a_destination_address_shows_the_three_endings() -> None:
    def hits(query: str) -> dict[str, Any]:
        validate_oql(parse_oql(query))
        if "destination.ip:198.51.100.44" in query:
            return _hits("10.20.10.21", "198.51.100.44")
        return {"total": 0, "hits": []}

    runs = _asked("Hunt for connections to 198.51.100.44.", hits=hits)
    assert {outcome for _, outcome, _ in runs} == ENDINGS


@pytest.mark.parametrize(
    "word", ["APT-29", "COVID-19", "TLS-13", "top-10", "port-443", "FIN-7", "AES-256"]
)
def test_a_technical_word_is_not_a_host_name(word: str) -> None:
    question = f"Hunt for {word} techniques."
    assert mock_llm.names_in(question) == []
    assert mock_llm.names_in(f"{question} Start with SITE77-DC01 and srv-web-01.") == [
        "SITE77-DC01",
        "srv-web-01",
    ]
    # A real host can start with the same letters.
    assert mock_llm.names_in("Hunt on top-web-01 and port-srv-02.") == ["top-web-01", "port-srv-02"]
    runs = _asked(question, hits=lambda _: _hits("10.20.10.21", "198.51.100.44"))
    assert {outcome for _, outcome, _ in runs} == ENDINGS
    assert {c["query"] for calls, _, _ in runs for c in calls} == {"tags:alert"}


def _lead_text(
    lead_id: int, summaries: list[str], related: int, reason: str = "the same analytic"
) -> str:
    """The objective of a lead hunt, from the writers of soc-ai."""
    lead = Lead(
        id=lead_id,
        entities_json=[["host", "10.73.26.242"], ["host", "10.73.26.192"]],
        kinds_json=["novel_consumed_port"],
    )
    rows = [
        EntityObservation(
            entity_kind="host",
            entity_key="10.73.26.242",
            kind="novel_consumed_port",
            summary=summary,
            document_ids=[f"LeadRecord{n:06d}"],
        )
        for n, summary in enumerate(summaries)
    ]
    other = RelatedLead(related, [["host", "10.20.42.21"]], reason, None, "open")
    others = [other] if related else []
    return objective_for(lead, rows, others) + "\n\n" + evidence_block_for(rows)


def test_the_hunts_of_one_lead_share_a_key_when_the_text_of_the_lead_changes() -> None:
    texts = [
        _lead_text(9, ["Thursday 19:00 UTC is 18 per hour"], 10),
        _lead_text(4, ["Thursday 18:00 UTC is 17 per hour", "a triaged alert at 0.8"], 3, "a rule"),
        _lead_text(9, ["Friday 01:00 UTC is 2 per hour"], 0),
    ]
    hits = _hits("10.73.26.242", "10.73.26.192")
    for seed in range(8):
        # Two copies agree on the first hunt, and three hunts end in three ways.
        assert len({_asked(t, "", lambda _: hits, seed=seed)[0][1] for t in texts}) == 1
        with _serving(_varied(seed)) as server:
            assert {_hunt(server, t, hits)[0] for t in texts} == ENDINGS
    [call] = _asked(texts[0], CAMPAIGN_BLOCK, lambda _: hits)[0][0]
    assert call["query"] == '_id:"LeadRecord000000"'


def _judged_lead(*verdicts: str) -> str:
    """A lead with one alert for each verdict, in the words of soc-ai."""
    return _lead_text(9, [f"ET MALWARE Example: {v}" for v in verdicts], 0)


@pytest.mark.parametrize(
    ("verdicts", "endings"),
    [
        (("true positive at 0.85",), ["threat_found", "threat_found", "no_threat"]),
        (
            ("needs more info at 0.40", "true positive"),
            ["threat_found", "threat_found", "no_threat"],
        ),
        (("needs more info at 0.40",), ["no_answer"] * 3),
        (("false positive at 0.90",), ["no_threat"] * 3),
    ],
)
def test_the_hunt_of_a_lead_fits_the_verdicts_of_its_alerts(
    verdicts: tuple[str, ...], endings: list[str]
) -> None:
    hits = _hits("10.73.26.242", "10.73.26.192")
    for seed in range(4):
        runs = _asked(_judged_lead(*verdicts), "", lambda _: hits, seed=seed)
        assert [outcome for _, outcome, _ in runs] == endings
        # The third hunt differs on purpose, and its text states the difference.
        stated = ["has the verdict true positive" in report["narrative"] for *_, report in runs]
        assert stated == [False, False, "threat_found" in endings]


def test_the_finding_of_a_lead_with_a_true_positive_starts_as_a_true_positive() -> None:
    objective = _judged_lead("true positive at 0.85")
    with _serving(_varied()) as server:
        for n in range(12):
            src, dst = f"10.20.10.{20 + n}", f"198.51.100.{40 + n}"
            alert = {"id": "x", "rule_name": "x", "source_ip": src, "destination_ip": dst}
            prompt = _finding_prompt(src, dst, objective=objective)
            verdicts = [_converse(server, prompt, _results(alert))[1]["verdict"] for _ in range(2)]
            assert verdicts == ["true_positive", "needs_more_info"]


def test_a_lead_with_old_documents_reads_the_events_of_its_machines() -> None:
    def hits(query: str) -> dict[str, Any]:
        if "_id:" in query or "10.73.26.242" not in query:
            return {"total": 0, "hits": []}
        return _hits("10.73.26.242", "10.73.26.192")

    runs = _asked(_lead_text(9, ["a new port"], 0), hits=hits)
    assert {outcome for _, outcome, _ in runs} == ENDINGS
    for calls, _, _ in runs:
        assert [c["query"] for c in calls] == ['_id:"LeadRecord000000"', _ends("10.73.26.242")]


def test_the_hunts_of_one_campaign_share_a_key_when_its_times_change() -> None:
    def text(number: int, at: str) -> str:
        return (
            f"[campaign {number}] Hunt for new activity of campaign {number}.\n"
            f"- Period: first event {at}, last event {at}\n"
            '- Machine: actor, addresses "10.73.26.242"\n'
            '- Machine: target, addresses "10.73.26.192"\n\n'
            f"Answer each question.\n4. Is there activity after {at}?"
        )

    hits = _hits("10.73.26.242", "10.73.26.192")
    for seed in range(8):
        with _serving(_varied(seed)) as server:
            texts = [text(3, "2026-01-01 10:00 UTC"), text(5, "2026-01-02 11:00 UTC"), text(3, "x")]
            assert {_hunt(server, t, hits)[0] for t in texts} == ENDINGS


def test_a_hunt_on_windows_records_names_the_host_of_the_records() -> None:
    names = [
        {"host": {"hostname": "SITE77-DC01"}},
        {"winlog": {"computer_name": "SITE77-DC01.site77.test"}},
        {"host": {"name": "SITE77-DC01"}},
    ]
    for name in names:
        source = {"event": {"dataset": "windows.security"}, **name}
        rows = [{"_id": "WindowsRecord01", "_source": source}]
        [host] = [v for part in name.values() for v in part.values()]
        runs = _asked("Hunt on SITE77-DC01.", "", lambda _, rows=rows: {"total": 1, "hits": rows})
        assert {outcome for _, outcome, _ in runs} == ENDINGS
        for calls, outcome, report in runs:
            assert calls[0]["query"] == "(host.name:SITE77-DC01 OR host.hostname:SITE77-DC01)"
            validate_oql(parse_oql(calls[0]["query"]))
            [finding] = report["findings"]
            assert finding["title"].endswith(f": {host}")
            assert "traffic" not in json.dumps(report).lower()
            assert finding["hosts"] == [host]
            if outcome == "threat_found":
                assert report["affected_hosts"] == [host]


# --- the investigations of a hunt finding -----------------------------------


def _finding_prompt(
    source: str,
    destination: str,
    *,
    windows: bool = False,
    objective: str = "Hunt for new peers.",
) -> str:
    """The prompt of soc-ai for the finding of a hunt."""
    ends = {} if windows else {"source_ip": source, "destination_ip": destination}
    subject = HuntSubject(
        hunt_id="hunt-1",
        objective=objective,
        findings=[
            SubjectFinding(
                ordinal=0,
                title=f"Unexplained traffic: {source} to {destination}",
                severity="high",
                hosts=[source],
                citations=["FindingRecord01"],
                promoted=True,
                category="threat",
            )
        ],
        documents=[
            SoAlert(id="FindingRecord01", host_name=source if windows else None, **ends),
            SoAlert(id="OtherRecord0001", source_ip="10.20.42.21", destination_ip="10.20.42.22"),
        ],
    )
    return _format_investigator_prompt(
        "FindingRecord01", "{}", subject_block=subject.render_block(), subject_finding=True
    )


def test_an_investigation_of_a_finding_has_its_own_varied_answer() -> None:
    verdicts, texts = set(), set()
    with _serving(_varied()) as server:
        for n in range(12):
            src, dst = f"10.20.10.{20 + n}", f"198.51.100.{40 + n}"
            prompt = _finding_prompt(src, dst)
            alert = {"id": "x", "rule_name": "x", "source_ip": src, "destination_ip": dst}
            _, first = _converse(server, prompt, _results(alert))
            _, second = _converse(server, prompt, _results(alert))
            for report in (first, second):
                TriageReport.model_validate(report)
                text = report["summary"]
                assert src in text
                assert set(re.findall(r"\d+\.\d+\.\d+\.\d+", text)) <= {src, dst}
                assert "alert" not in text
                assert report["recommended_actions"] == []
                if report["confidence"] != 0.5:
                    assert report["citations"][0] == "FindingRecord01"
            assert first["verdict"] != second["verdict"]
            verdicts.add(first["verdict"])
            texts |= {first["summary"], second["summary"]}
    assert verdicts == set(mock_llm.VERDICTS)
    assert len(texts) == 24


def test_a_finding_with_no_address_reads_the_events_of_its_host() -> None:
    prompt = _finding_prompt("dc01.demo.example.com", "none", windows=True)
    with _serving(_varied()) as server:
        runs = [_converse(server, prompt, lambda _: _hits("", "")) for _ in mock_llm.PLANS]
    queries = {args["query"] for calls, _ in runs for _, args in calls}
    assert len(queries) == 1
    for query in queries:
        validate_oql(parse_oql(query))
        assert "host.name:dc01.demo.example.com" in query
    assert all("dc01.demo.example.com" in r["summary"] for _, r in runs)


def test_the_impact_agrees_with_the_records() -> None:
    def results(alert: dict[str, Any], dataset: str) -> Any:
        rows = [{"_id": "ContentRecord1", "_source": {"event": {"dataset": dataset}}}]
        return lambda _: {"total": 1, "hits": rows}

    seen: dict[str, set[Any]] = {"zeek.conn": set(), "zeek.http": set()}
    for dataset, impacts in seen.items():
        with _serving(_varied()) as server:
            for alert in ALERTS * 4:
                _, report = _converse(server, _prompt(alert), results(alert, dataset))
                if report["verdict"] == "true_positive":
                    impacts.add(report["impact"])
    assert "succeeded" not in seen["zeek.conn"]
    assert "succeeded" in seen["zeek.http"]
    assert "none" not in seen["zeek.conn"] | seen["zeek.http"]


# --- the switch and its limits ----------------------------------------------


def test_the_varied_answers_are_off_by_default(model: mock_llm.ScriptedModel) -> None:
    assert _http(f"{_url(model)}/__answers") == (200, {"answers": "fixed"})
    _, report = _report(model, ALERTS[0])
    assert (report["verdict"], report["confidence"]) == ("needs_more_info", 0.3)


def test_the_switch_changes_a_model_that_is_up(model: mock_llm.ScriptedModel) -> None:
    at = f"{_url(model)}/__answers"
    # The answer holds no seed, because the seed of a copy can give its answer key.
    assert _http(f"{at}/varied?seed=7", post=True) == (200, {"answers": "varied"})
    switched = [_report(model, a) for a in ALERTS]
    with _serving(_varied(7)) as server:
        assert [_report(server, a) for a in ALERTS] == switched
    # A new switch starts the count of the investigations again.
    _http(f"{at}/varied?seed=7", post=True)
    assert [_report(model, a) for a in ALERTS] == switched
    assert _http(f"{at}/fixed", post=True) == (200, {"answers": "fixed"})
    assert _report(model, ALERTS[0])[1]["confidence"] == 0.3
    for bad in ("other", "varied?seed=x", "varied?seed=-1"):
        assert _http(f"{at}/{bad}", post=True)[0] == 400


@pytest.mark.parametrize("word", ["1", "true", "t", "yes", "y", "on", "Y", "T"])
def test_the_public_demo_refuses_the_varied_answers(
    word: str, model: mock_llm.ScriptedModel, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = subprocess.run(
        [sys.executable, MODEL_FILE, "--port", "0", "--answers", "varied"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
        env={**os.environ, "SOC_AI_DEMO": word},
    )
    assert done.returncode == 2
    assert "SOC_AI_DEMO is on" in done.stderr
    monkeypatch.setenv("SOC_AI_DEMO", word)
    assert _http(f"{_url(model)}/__answers/varied", post=True)[0] == 400
    assert _http(f"{_url(model)}/__answers")[1] == {"answers": "fixed"}


@pytest.mark.parametrize("given", ["", "\n", "x\n", "7 --mode garbage\n", "7\n8\n", "-5\n"])
def test_a_bad_number_on_the_standard_input_is_refused(
    given: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    reads: list[str] = []

    class Input(io.StringIO):
        def read(self, size: int | None = -1) -> str:
            reads.append(super().read(size))
            return reads[-1]

    monkeypatch.setattr(sys, "stdin", Input(given))
    assert mock_llm.main(["--port", "0", "--answers", "varied", "--seed", "-"]) == 2
    assert "the seed must be a whole number from 0" in capsys.readouterr().err
    # A model that takes "-" as the number itself gives the same message.
    assert "".join(reads) == given
    assert reads


def test_the_varied_answers_bind_to_the_loopback_address_only(
    capsys: pytest.CaptureFixture[str],
) -> None:
    line = ["--port", "0", "--answers", "varied", "--host", "0.0.0.0"]
    assert mock_llm.main(line) == 2
    assert "binds to 127.0.0.1 only" in capsys.readouterr().err


def test_the_guide_names_the_option_and_the_switch() -> None:
    text = GUIDE.read_text("utf-8")
    assert "--answers varied" in text
    assert "/__answers/varied" in text


# --- the real app and its gates ---------------------------------------------


def _unrecorded(per_rule: int) -> list[str]:
    """Alerts of the sample data with no recording: the first ones of each rule."""
    recorded = set(_recorded_alerts())
    by_rule: dict[str, list[str]] = {}
    for doc in json.loads(mock_llm.RECORDINGS.read_text())["alerts"]:
        if doc["_id"] not in recorded:
            rule = doc["_source"].get("rule", {}).get("name") or ""
            by_rule.setdefault(rule, []).append(doc["_id"])
    return [alert_id for ids in by_rule.values() for alert_id in ids[:per_rule]]


def _row_reason(client: TestClient, inv: Any) -> ReasonShort:
    """The reason of the row of ``inv`` in the list of Alerts, from the code of the route."""
    request: Any = SimpleNamespace(app=client.app)
    return asyncio.run(_short_reasons(request, [inv], {}))[inv.id]


def test_the_real_gates_keep_some_answers_and_lower_others(
    app_client: tuple[TestClient, Settings], model: mock_llm.ScriptedModel
) -> None:
    model.set_answers("varied", 1)
    kept, lowered, summaries, stored = Counter[str](), Counter[str](), set(), Counter[str]()
    by_code = 0
    for alert_id in _unrecorded(3):
        inv, events = _investigate(*app_client, alert_id)
        assert inv.status == "complete", alert_id
        assert "error" not in [e.kind for e in events]
        # A gate that changes the verdict moves the text of the model out of the summary (D-38).
        summaries.add((inv.report or {}).get("model_summary") or inv.summary)
        stored[inv.verdict] += 1
        # The reason that GET /alerts sends for the row names a machine of the alert (P-08).
        short = _row_reason(app_client[0], inv)
        if short.label == "why":
            assert any(m and m in short.text for m in (inv.src_ip, inv.dest_ip, inv.host_name)), (
                short
            )
            assert short.text != _NOT_SUPPORTED
            by_code += "does not settle the verdict" in short.text
        change = (inv.report or {}).get("verdict_change")
        if change:
            assert inv.verdict == "needs_more_info"
            lowered[change["from_verdict"]] += 1
        elif inv.verdict != "needs_more_info":
            kept[inv.verdict] += 1
    assert model.stats()["refused"] == {}
    assert by_code > 0  # a gate lowered a verdict, and the row names the activity
    assert len(summaries) >= 16
    assert set(stored) == set(mock_llm.VERDICTS), stored
    assert set(kept) == {"true_positive", "false_positive"}, (kept, lowered)
    assert set(lowered) == {"true_positive", "false_positive"}, (kept, lowered)


def test_a_blocklist_hit_keeps_a_true_positive_with_a_defect(
    app_client: tuple[TestClient, Settings],
    model: mock_llm.ScriptedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The false citations lower the confidence, and the hit on the blocklist raises it."""
    defect = ((("true_positive", "false_citation"),), (0,))
    monkeypatch.setattr(mock_llm, "RULE_PLANS", dict.fromkeys(mock_llm.RULE_PLANS, defect))
    model.set_answers("varied", 7)
    client, settings = app_client
    [alert] = [
        doc["_source"]
        for doc in json.loads(mock_llm.RECORDINGS.read_text())["alerts"]
        if doc["_id"] == ALERT
    ]
    lowered, _ = _investigate(client, settings, ALERT)
    assert (lowered.verdict, lowered.confidence) == ("needs_more_info", 0.4)

    hit = BlocklistHit(alert["destination"]["ip"], "ip", "Feodo Tracker", ("test",))
    monkeypatch.setitem(client.app.state.enrichment.blocklist.ips, hit.indicator, [hit])  # type: ignore[attr-defined]
    kept, events = _investigate(client, settings, ALERT)
    assert (kept.verdict, kept.confidence) == ("true_positive", 0.7)
    grounds = [e.payload.get("grounded_by") for e in events if "grounded_by" in e.payload]
    assert grounds == ["ioc_hit"]

    [row] = [r for r in GUIDE.read_text().splitlines() if r.startswith("| True positive with a")]
    assert "blocklist" in row
    assert "0.70" in row


def test_investigate_again_stores_another_answer(
    app_client: tuple[TestClient, Settings], model: mock_llm.ScriptedModel
) -> None:
    model.set_answers("varied", 7)
    first, _ = _investigate(*app_client, ALERT)
    second, _ = _investigate(*app_client, ALERT)
    assert first.summary != second.summary


def test_the_real_hunts_end_in_all_three_ways(
    app_client: tuple[TestClient, Settings],
    model: mock_llm.ScriptedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mock_es, "MEMORY", object())  # the testbed mode is on
    model.set_answers("varied", 7)
    client, _ = app_client
    outcomes = []
    for _ in range(3):
        started = client.post(
            "/api/v1/hunts/chat", json={"objective": "Hunt for new peers of 10.20.10.21."}
        )
        page = f"/api/v1/hunts/{started.json()['hunt_id']}"
        deadline = time.monotonic() + 30
        while (hunt := client.get(page).json())["status"] in ("queued", "running"):
            assert time.monotonic() < deadline, "the hunt did not end"
            time.sleep(0.05)
        assert hunt["status"] in ("complete", "investigating")
        outcomes.append(hunt)
        for finding in hunt["findings"]:
            assert finding["citations"]
            assert finding["validatorNote"] is None
    # A threat finding opens an investigation, so its outcome can move on from "found".
    found = [any(f["category"] == "threat" for f in h["findings"]) for h in outcomes]
    assert sorted(found) == [False, False, True]
    calm = {h["outcome"] for h, threat in zip(outcomes, found, strict=True) if not threat}
    assert calm == {"no_threat", "no_answer"}


def _finished_hunt(client: TestClient, objective: str) -> dict[str, Any]:
    started = client.post("/api/v1/hunts/chat", json={"objective": objective})
    page = f"/api/v1/hunts/{started.json()['hunt_id']}"
    deadline = time.monotonic() + 60
    while (hunt := client.get(page).json())["status"] != "complete":
        assert time.monotonic() < deadline, "the hunt did not end"
        time.sleep(0.05)
    return dict(hunt)


def test_the_real_hunt_of_a_lead_confirms_its_true_positive(
    app_client: tuple[TestClient, Settings],
    model: mock_llm.ScriptedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mock_es, "MEMORY", object())  # the testbed mode is on
    model.set_answers("varied", 7)
    client, _ = app_client
    objective = _judged_lead("true positive at 0.85").replace("10.73.26.242", "10.20.10.35")
    hunt = _finished_hunt(client, objective)
    assert hunt["outcome"] == "threats_confirmed"
    [finding] = hunt["findings"]
    done = client.get(f"/api/v1/investigations/{finding['investigationId']}").json()
    assert done["verdict"] == "true_positive"
    # The first sentence is a fact from a record of the grid.
    assert "10.20.10.35 asked 203.0.113.144 for /submit.php over HTTP." in json.dumps(done)


def test_the_real_hunts_on_a_range_stay_inside_it(
    app_client: tuple[TestClient, Settings],
    model: mock_llm.ScriptedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mock_es, "MEMORY", object())  # the testbed mode is on
    model.set_answers("varied", 7)
    client, _ = app_client
    for _ in range(3):
        hunt = _finished_hunt(client, "Hunt for new peers in 10.20.10.0/24.")
        [finding] = hunt["findings"]
        assert finding["citations"]
        assert finding["validatorNote"] is None
        assert all(host.startswith("10.20.10.") for host in finding["hosts"])
        named = _addresses_of({"title": finding["title"], "detail": finding["detail"]})
        assert named
        assert all(address.startswith("10.20.10.") for address in named)
    for _ in range(3):
        hunt = _finished_hunt(client, "Hunt for new peers in 10.99.0.0/16.")
        assert (hunt["outcome"], hunt["findings"]) == ("no_threat", [])
    assert model.stats()["refused"] == {}


def _old_record(days: int) -> dict[str, Any]:
    """A connection of the grid. Its destination is never a source."""
    at = datetime.now(UTC) - timedelta(days=days)
    return {
        "_id": "LeadRecord000000",
        "_index": "logs-zeek-so",
        "_source": {
            "@timestamp": at.isoformat(),
            "event": {"dataset": "zeek.conn"},
            "source": {"ip": "10.20.10.21"},
            "destination": {"ip": "198.51.100.44"},
        },
    }


@pytest.mark.parametrize(
    "objective",
    ["lead", "Hunt for connections to 198.51.100.44.", "Hunt for new peers of 10.20.10.21."],
)
def test_the_real_hunts_read_the_first_days_of_the_history(
    objective: str,
    app_client: tuple[TestClient, Settings],
    model: mock_llm.ScriptedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The history of a copy has 21 days.
    docs = [_old_record(20)]
    monkeypatch.setattr(mock_es, "FIXTURE", mock_es.FixtureGrid(docs, version=2, shifted=True))
    monkeypatch.setattr(mock_es, "MEMORY", object())  # the testbed mode is on
    model.set_answers("varied", 7)
    client, _ = app_client
    if objective == "lead":
        objective = _lead_text(9, ["a new port"], 0)
    titles = []
    for _ in range(3):
        started = client.post("/api/v1/hunts/chat", json={"objective": objective})
        page = f"/api/v1/hunts/{started.json()['hunt_id']}"
        deadline = time.monotonic() + 60
        while (hunt := client.get(page).json())["status"] != "complete":
            assert time.monotonic() < deadline, "the hunt did not end"
            time.sleep(0.05)
        [finding] = hunt["findings"]
        assert finding["citations"]
        titles.append(finding["title"].split(" ")[0])  # Ordinary, Partial, or a threat
    assert model.stats()["refused"] == {}
    assert len(set(titles)) == 3


def test_the_investigation_of_a_real_finding_decides_the_hunt(
    app_client: tuple[TestClient, Settings],
    model: mock_llm.ScriptedModel,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The finding of a hunt opens an investigation, and its verdict is the result."""
    monkeypatch.setattr(mock_es, "MEMORY", object())  # the testbed mode is on
    model.set_answers("varied", 7)
    client, _ = app_client
    outcomes, texts, verdicts = Counter[str](), set(), Counter[str]()
    for last in ("22", "26", "17", "35", "21", "24"):
        for _ in range(3):
            objective = f"Hunt for new peers of 10.20.10.{last}."
            started = client.post("/api/v1/hunts/chat", json={"objective": objective})
            page = f"/api/v1/hunts/{started.json()['hunt_id']}"
            deadline = time.monotonic() + 60
            while (hunt := client.get(page).json())["status"] != "complete":
                assert time.monotonic() < deadline, "the hunt did not end"
                time.sleep(0.05)
            for finding in hunt["findings"]:
                if finding["category"] != "threat":
                    continue
                outcomes[hunt["outcome"]] += 1
                done = client.get(f"/api/v1/investigations/{finding['investigationId']}").json()
                assert "scripted model" not in json.dumps(done["summary"])
                texts.add(json.dumps(done["summary"]))
                verdicts[done["verdict"]] += 1
    assert model.stats()["refused"] == {}
    assert len(texts) == sum(verdicts.values())
    assert set(outcomes) == {"threats_confirmed", "no_threat_confirmed", "not_confirmed"}
