"""Tests for scripts/testbed/seed_blind.py: blind alerts and the sealed key."""

from __future__ import annotations

import json
import random
import re
import stat
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from scripts.demo import mock_es
from scripts.testbed import seed_blind
from scripts.testbed.seed_blind import SeedError
from soc_ai.enrichment.blocklists import BlocklistDB, feed_of_hit
from soc_ai.eval.synth_loader import Scenario, load_all_scenarios
from soc_ai.eval.synth_render import community_id_v1
from soc_ai.so_client.fields import get_dotted
from soc_ai.so_client.models import SoAlert

ANCHOR = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
SCENARIOS = load_all_scenarios(seed_blind.SCENARIOS_DIR)
WITH_ALERT = {s.id: s for s in SCENARIOS if any(e.is_triage_target for e in s.events)}


@pytest.fixture(autouse=True)
def parsed_scenarios(monkeypatch: pytest.MonkeyPatch) -> None:
    """Read the scenario files one time. Each build gets its own copy of them.

    The parse of the files takes as long as the build. tests/test_testbed_start.py starts
    the tool as it is.
    """

    def load(folder: Path) -> list[Scenario]:
        assert folder == seed_blind.SCENARIOS_DIR
        return [scenario.model_copy(deep=True) for scenario in SCENARIOS]

    monkeypatch.setattr(seed_blind, "load_all_scenarios", load)


@pytest.fixture(scope="module")
def blind() -> seed_blind.Blind:
    return seed_blind.build(anchor=ANCHOR, seed=11)


def _judged(blind: seed_blind.Blind) -> dict[str, dict[str, Any]]:
    return {i: a for i, a in blind.key["alerts"].items() if a["role"] == "judge"}


def _docs(blind: seed_blind.Blind) -> list[dict[str, Any]]:
    return [*blind.fixture["alerts"], *blind.fixture["documents"]]


def _targets(blind: seed_blind.Blind) -> list[tuple[str, dict[str, Any]]]:
    """The verdict and the source of each alert to judge."""
    judged = _judged(blind)
    return [
        (judged[d["_id"]]["verdict"], d["_source"])
        for d in blind.fixture["alerts"]
        if d["_id"] in judged
    ]


def test_the_whole_file_holds_no_marker_and_no_scenario_id(blind: seed_blind.Blind) -> None:
    text = json.dumps([blind.fixture, blind.questions])
    text = re.sub(r"1:[A-Za-z0-9+/]{27}=", "", text).lower()
    for word in (
        "synth",
        "deadbeef",
        "fronted",
        "verdict",
        "scenario",
        "true_positive",
        "false_positive",
    ):
        assert word not in text, word
    assert "assets.example.com" in text
    for scenario in SCENARIOS:
        assert scenario.id.lower() not in text
        assert scenario.id.split("-", 1)[1].lower() not in text
        assert scenario.name.lower() not in text


def test_the_marker_search_finds_a_planted_marker() -> None:
    for planted in (
        {"synth.scenario_id": 1},
        {"a": ["SYNTH-DC01"]},
        {"a": "cdn-fronted-host.example.com"},
        {"a": {"b": "x " + SCENARIOS[0].id}},
    ):
        assert seed_blind.find_markers(planted, SCENARIOS)
    assert not seed_blind.find_markers({"a": "1:" + "synth" + "A" * 22 + "="}, SCENARIOS)


def test_the_key_matches_the_output(blind: seed_blind.Blind) -> None:
    judged = _judged(blind)
    assert blind.key["judge_count"] == len(judged) == len(WITH_ALERT)
    assert {d["_id"] for d in blind.fixture["alerts"]} == set(blind.key["alerts"])
    assert sorted(a["scenario"] for a in judged.values()) == sorted(WITH_ALERT)
    for answer in judged.values():
        assert answer["verdict"] == WITH_ALERT[answer["scenario"]].ground_truth.verdict
        assert answer["reason"]
    assert {q["alert_id"] for q in blind.questions} == set(judged)
    assert set(blind.questions[0]) == {"alert_id", "rule", "source", "destination"}


def test_each_answer_names_the_alert_of_its_own_scenario(blind: seed_blind.Blind) -> None:
    sources = {d["_id"]: d["_source"] for d in blind.fixture["alerts"]}
    for alert_id, answer in _judged(blind).items():
        target = next(e for e in WITH_ALERT[answer["scenario"]].events if e.is_triage_target)
        source = sources[alert_id]
        prefix = answer["network"].removesuffix("0.0/16")
        ends = {get_dotted(source, "source.ip"), get_dotted(source, "destination.ip")}
        assert any(str(ip).startswith(prefix) for ip in ends)
        assert get_dotted(source, "destination.port") == target.fields["destination.port"]


def test_a_simple_rule_does_not_pass_the_pairs(blind: seed_blind.Blind) -> None:
    """The plain percentage is not valid: two rules on one field get 25 and 26 of 30."""
    judged = _judged(blind)
    sources = {d["_id"]: d["_source"] for d in blind.fixture["alerts"]}
    tls = [
        json.dumps(d)
        for d in blind.fixture["documents"]
        if d["_source"]["event"]["dataset"] == "zeek.ssl"
    ]
    rules = {
        "constant": lambda i: False,
        "category": lambda i: sources[i]["rule"]["category"] == "Potentially Bad Traffic",
        "volume": lambda i: (
            sum(f'"{judged[i]["network"].removesuffix("0.0/16")}' in doc for doc in tls) > 6
        ),
    }
    plain, pairs = {}, {}
    for name, benign in rules.items():
        answers = {i: "false_positive" if benign(i) else "true_positive" for i in judged}
        right = {i for i in judged if answers[i] == judged[i]["verdict"]}
        plain[name] = len(right)
        pairs[name] = sum(set(pair.values()) <= right for pair in blind.key["pairs"])
    assert plain == {"constant": 23, "category": 25, "volume": 26}
    assert pairs == {"constant": 0, "category": 2, "volume": 4}


def test_the_pairs_hold_each_false_positive_one_time(blind: seed_blind.Blind) -> None:
    judged = _judged(blind)
    pairs = blind.key["pairs"]
    for verdict in ("false_positive", "true_positive"):
        ids = [pair[verdict] for pair in pairs]
        assert len(set(ids)) == len(ids) == 7
        assert {judged[i]["verdict"] for i in ids} == {verdict}
    assert sum(a["verdict"] == "false_positive" for a in judged.values()) == 7
    assert "balanced accuracy" in blind.key["scoring"]


def test_a_context_alert_has_no_verdict(blind: seed_blind.Blind) -> None:
    context = [a for a in blind.key["alerts"].values() if a["role"] == "context"]
    assert context
    assert all(a["verdict"] is None for a in context)


def test_a_scenario_with_no_alert_is_in_the_key_as_a_hunt(blind: seed_blind.Blind) -> None:
    hunts = blind.key["hunts_without_alert"]
    assert {h["scenario"] for h in hunts} == {s.id for s in SCENARIOS} - set(WITH_ALERT)
    documents = {d["_id"]: json.dumps(d) for d in blind.fixture["documents"]}
    for hunt in hunts:
        text = "".join(documents[i] for i in hunt["document_ids"])
        assert all(key in text for key in hunt["scope_keys"])


def test_the_same_seed_gives_the_same_file_and_another_seed_mixes_it(
    blind: seed_blind.Blind,
) -> None:
    assert seed_blind.build(anchor=ANCHOR, seed=11) == blind
    other = seed_blind.build(anchor=ANCHOR, seed=12)
    assert not set(other.key["alerts"]) & set(blind.key["alerts"])

    def order(result: seed_blind.Blind) -> list[str]:
        judged = _judged(result)
        return [
            judged[d["_id"]]["scenario"] for d in result.fixture["alerts"] if d["_id"] in judged
        ]

    assert order(other) != order(blind)
    assert order(blind) != sorted(order(blind))


def test_each_alert_to_judge_is_in_the_last_48_hours(blind: seed_blind.Blind) -> None:
    times = [datetime.fromisoformat(s["@timestamp"]) for _, s in _targets(blind)]
    assert all(ANCHOR - timedelta(hours=48) < t < ANCHOR for t in times)
    newest = max(datetime.fromisoformat(d["_source"]["@timestamp"]) for d in _docs(blind))
    assert newest <= ANCHOR


def test_no_severity_occurs_on_one_verdict_only(blind: seed_blind.Blind) -> None:
    by_label: dict[str, set[str]] = defaultdict(set)
    for verdict, source in _targets(blind):
        by_label[f"{source['event']['severity']} {source['event']['severity_label']}"].add(verdict)
    assert by_label == {
        "1 low": {"true_positive", "false_positive"},
        "2 medium": {"true_positive", "false_positive"},
        "3 high": {"true_positive", "false_positive"},
    }


def test_each_alert_has_one_shape(blind: seed_blind.Blind) -> None:
    """A field that only some alerts hold must occur on both verdicts."""

    def paths(value: dict[str, Any], prefix: str = "") -> set[str]:
        out: set[str] = set()
        for key, item in value.items():
            path = prefix + key
            out |= paths(item, path + ".") if isinstance(item, dict) else {path}
        return out

    held: dict[str, set[str]] = defaultdict(set)
    for verdict, source in _targets(blind):
        message = json.loads(source["message"])
        for path in paths(source) | {"message." + p for p in paths(message)}:
            held[path].add(verdict)
    one_sided = {path for path, verdicts in held.items() if len(verdicts) == 1}
    # A rule of a vendor names the malware family in its metadata.
    assert one_sided == {
        "rule.metadata.malware_family",
        "message.alert.metadata.malware_family",
    }


def test_an_in_house_rule_name_states_no_conclusion(blind: seed_blind.Blind) -> None:
    # Literal texts, so that a lost rename or a new scenario fails the test.
    old_names = {
        "SOC-AI ANALYTIC High-Volume Machine-Generated DNS Subdomains",
        "SOC-AI ANALYTIC Long Connection With Asymmetric Outbound Volume",
        "SOC-AI ANALYTIC Long Connection Asymmetric Bytes First-Seen FQDN",
        "SOC-AI ANALYTIC Password Spray Followed by Successful Authentication",
        "SOC-AI ANALYTIC Anomalous SMB File Access Rate From Single Host",
        "SOC-AI ANALYTIC Process Memory Dump Artifact Transferred Over SMB",
    }
    catalogue = {str(e.fields.get("rule.name")) for s in SCENARIOS for e in s.events}
    assert old_names <= catalogue, "the catalogue changed, so this list is stale"
    names = {d["_source"]["rule"]["name"] for d in blind.fixture["alerts"]}
    assert not names & old_names
    in_house = [name.lower() for name in names if name.startswith("SOC-AI ANALYTIC ")]
    assert len(in_house) >= 6
    for word in (
        "followed by",
        "successful",
        "machine-generated",
        "anomalous",
        "asymmetric",
        "first-seen",
        "memory dump",
        "artifact",
        "spray",
        "exfil",
        "malicious",
        "suspicious",
        "benign",
    ):
        assert not [name for name in in_house if word in name], word
    # The rule name is in the message record of the alert also.
    text = json.dumps(blind.fixture)
    assert not [name for name in old_names if name in text]
    ids: dict[str, set[str]] = defaultdict(set)
    for doc in blind.fixture["alerts"]:
        ids[doc["_source"]["rule"]["uuid"]].add(doc["_source"]["rule"]["name"])
    assert all(len(found) == 1 for found in ids.values()), ids


def test_two_scenarios_share_no_host(blind: seed_blind.Blind) -> None:
    """The records of an attack must not land in the context of its benign twin."""
    networks = [a["network"] for a in _judged(blind).values()]
    networks += [h["network"] for h in blind.key["hunts_without_alert"]]
    assert len(set(networks)) == len(SCENARIOS)
    text = json.dumps(blind.fixture)
    assert not re.search(r"(?<![\d.])10\.0\.\d+\.\d+", text)
    assert not re.search(r"(?<![\w.-])corp\.(?:example|lan)", text, re.IGNORECASE)


def _internal_ends(source: dict[str, Any], prefix: str) -> set[str]:
    ends = (get_dotted(source, "source.ip"), get_dotted(source, "destination.ip"))
    return {str(ip).split(".", 2)[2] for ip in ends if str(ip).startswith(prefix)}


def test_no_alert_keeps_a_host_octet_or_a_client_port(blind: seed_blind.Blind) -> None:
    """The scenario files hold the old values, so a kept value finds the answer."""
    sources = {d["_id"]: d["_source"] for d in blind.fixture["alerts"]}
    for alert_id, answer in _judged(blind).items():
        old = next(e for e in WITH_ALERT[answer["scenario"]].events if e.is_triage_target).fields
        new = sources[alert_id]
        old_ends = _internal_ends(seed_blind._nested(old), "10.0.")
        new_ends = _internal_ends(new, answer["network"].removesuffix("0.0/16"))
        assert len(old_ends) == len(new_ends) > 0
        assert not {e.split(".")[0] for e in old_ends} & {e.split(".")[0] for e in new_ends}
        assert not {e.split(".")[1] for e in old_ends} & {e.split(".")[1] for e in new_ends}
        assert new["source"]["port"] != old["source.port"]
        assert json.loads(new["message"])["src_port"] == new["source"]["port"]


def test_a_site_moves_each_host_and_each_port_one_time() -> None:
    site = seed_blind.Site(40, iter(()), random.Random(1))
    old = [f"10.0.{segment}.{host}" for segment in (0, 6) for host in range(1, 255)]
    new = [site.text(ip) for ip in old]
    assert len(set(new)) == len(old)
    assert [site.text(ip) for ip in old] == new
    assert len({ip.rsplit(".", 1)[0] for ip in new}) == 2
    assert site.text("10.0.6.0/24") == new[-1].rsplit(".", 1)[0] + ".0/24"
    assert int(site.text("WKS-055").removeprefix("WKS-")) == int(new[54].rsplit(".", 1)[1])
    ports = [site.client_port(port) for port in range(48000, 51000)]
    assert len(set(ports)) == len(ports)
    assert site.client_port(443) == 443


def test_the_reason_names_the_new_addresses(blind: seed_blind.Blind) -> None:
    """The key helps a scorer only when its addresses occur in the records."""
    text = json.dumps(blind.fixture)
    checked = 0
    for answer in _judged(blind).values():
        for ip in re.findall(r"(?<![\d.])10(?:\.\d+){2}\.[1-9]\d*", answer["reason"]):
            assert f'"{ip}"' in text, (answer["scenario"], ip)
            checked += 1
    assert checked > 20


def test_a_moved_flow_keeps_its_records(blind: seed_blind.Blind) -> None:
    ids = {get_dotted(d["_source"], "network.community_id") for d in blind.fixture["documents"]}
    checked = 0
    for _, source in _targets(blind):
        flow = source["network"]["community_id"]
        assert flow in ids
        assert flow == community_id_v1(
            source["source"]["ip"],
            source["source"]["port"],
            source["destination"]["ip"],
            source["destination"]["port"],
            source["network"]["transport"],
        )
        checked += 1
    assert checked == len(WITH_ALERT)


def test_soc_ai_reads_each_alert(blind: seed_blind.Blind) -> None:
    for doc in blind.fixture["alerts"]:
        alert = SoAlert.from_es_hit(doc)
        assert alert.rule_name and alert.rule_uuid and alert.classtype
        assert alert.alert_action == "allowed"
        assert not alert.prefetch_parse_errors


def test_the_fake_grid_serves_the_alerts(blind: seed_blind.Blind, tmp_path: Path) -> None:
    path = tmp_path / "blind.json"
    path.write_text(json.dumps(blind.fixture))
    grid = mock_es.load_fixture(path)
    body = {
        "size": 0,
        "track_total_hits": True,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"tags": "alert"}},
                    {"range": {"@timestamp": {"gte": "now-48h"}}},
                    {"ids": {"values": sorted(_judged(blind))}},
                ]
            }
        },
    }
    assert mock_es.fixture_search(body, grid)["hits"]["total"]["value"] == len(WITH_ALERT)


def _run(tmp_path: Path, key: Path, *extra: str) -> int:
    out = tmp_path / "data" / "blind.json"
    return seed_blind.main(
        ["--out", str(out), "--key-out", str(key), "--data-dir", str(tmp_path / "data"), *extra]
    )


def test_the_key_file_is_private_and_the_output_does_not_print_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "sealed" / "key.json"
    key.parent.mkdir()
    key.write_text("old")
    key.chmod(0o644)
    questions = tmp_path / "data" / "questions.json"
    assert _run(tmp_path, key, "--questions-out", str(questions)) == 0
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert list(key.parent.iterdir()) == [key]
    written = json.loads(key.read_text())
    assert len(json.loads(questions.read_text())) == written["judge_count"]
    printed = capsys.readouterr().out
    assert str(key) in printed
    assert str(written["seed"]) not in printed
    assert "positive" not in printed


def test_two_starts_with_no_seed_differ(tmp_path: Path) -> None:
    seeds = []
    for name in ("one", "two"):
        assert _run(tmp_path, tmp_path / name) == 0
        seeds.append(json.loads((tmp_path / name).read_text())["seed"])
    assert seeds[0] != seeds[1]


def test_a_key_path_in_a_repository_is_refused(tmp_path: Path) -> None:
    link = tmp_path / "link"
    link.symlink_to(seed_blind.REPO)
    other = tmp_path / "other"
    (other / ".git").mkdir(parents=True)
    for key in (
        seed_blind.REPO / "key.json",
        seed_blind.REPO / "tests" / ".." / "docs" / "key.json",
        link / "key.json",
        other / "deep" / "key.json",
    ):
        assert _run(tmp_path, key) == 2
        assert not key.exists()
    assert not (tmp_path / "data").exists()


def test_a_questions_path_that_overwrites_another_file_is_refused(tmp_path: Path) -> None:
    key = tmp_path / "sealed" / "key.json"
    key.parent.mkdir()
    link = tmp_path / "link.json"
    link.symlink_to(key)
    fixture = tmp_path / "data" / "blind.json"
    for questions in (key, key.parent / ".." / "sealed" / "key.json", link, fixture):
        assert _run(tmp_path, key, "--questions-out", str(questions)) == 2
        assert not key.exists()
        assert not fixture.exists()


def test_a_key_path_in_the_data_folder_is_refused(tmp_path: Path) -> None:
    key = tmp_path / "data" / "sealed" / "key.json"
    assert _run(tmp_path, key) == 2
    assert not key.exists()
    with pytest.raises(SeedError):
        seed_blind.check_key_path(tmp_path / "f", out=tmp_path / "f")


def test_with_no_data_folder_the_folder_of_the_output_counts(tmp_path: Path) -> None:
    out = tmp_path / "data" / "blind.json"
    for key in (out.parent / "key.json", out.parent / "deep" / "key.json"):
        assert seed_blind.main(["--out", str(out), "--key-out", str(key)]) == 2
        assert not key.exists()
    key = tmp_path / "sealed" / "key.json"
    assert seed_blind.main(["--out", str(out), "--key-out", str(key)]) == 0
    assert key.exists()


def test_the_feeds_list_each_address_that_a_scenario_needs(
    blind: seed_blind.Blind, tmp_path: Path
) -> None:
    """soc-ai reads the feeds from its disk, so the fixture cannot hold them."""
    for name, text in seed_blind.blocklist_files(blind.key).items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    needs = [need for answer in _judged(blind).values() for need in answer["requires"]]
    feeds = sorted({need["blocklist"] for need in needs})

    db = BlocklistDB.from_dir(tmp_path, sources=feeds)

    assert sorted(db.loaded_sources) == feeds == ["feodo", "tor", "urlhaus"]
    fixture = json.dumps(blind.fixture)
    for need in needs:
        assert [feed_of_hit(hit) for hit in db.lookup_ip(need["ip"])] == [need["blocklist"]]
        assert f'"{need["ip"]}"' in fixture


def test_the_tool_writes_the_feeds_to_the_given_folder(tmp_path: Path) -> None:
    feeds = tmp_path / "data" / "feeds"
    key = tmp_path / "sealed" / "key.json"
    assert _run(tmp_path, key, "--blocklists-out", str(feeds)) == 0
    assert {path.name for path in feeds.iterdir()} == {"feodo.csv", "tor_exits.txt", "urlhaus.csv"}
