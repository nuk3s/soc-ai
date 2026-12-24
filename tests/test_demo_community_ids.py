"""Each community id of the demo data is the id of a flow that the same data states.

A community id is a hash of the addresses, the protocol and the ports of a flow. The space
of private addresses is small, so a person can find the addresses of a recorded flow from
its id. The recorded set held 12 ids that no flow of the file explained. They came from the
invented flows of the test scenarios in ``soc_ai/eval/synth_scenarios``, but a reader could
not know that. ``scripts/demo/frames.py`` now calculates each id again.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from scripts.demo import build_history, build_story, data_gate, frames
from soc_ai.demo.fixtures import DEFAULT_FIXTURES

FILES = {"recorded": build_story.RECORDED, "fixtures": DEFAULT_FIXTURES}
# A flow that no file states.
OTHER = frames.flow_id("10.20.10.99", 50001, "10.20.0.10", 443, "tcp")
_MIRROR = Path(__file__).parents[1] / "scripts" / "build-public-mirror.sh"
needs_the_leak_patterns = pytest.mark.skipif(
    not _MIRROR.exists(), reason="the public tree does not hold the source of the leak patterns"
)


@pytest.fixture(scope="module")
def history() -> list[dict[str, Any]]:
    return build_history.documents()


# The first five are examples of the specification. The reference implementation (the package
# communityid 1.4) gave the last four: a message with no answer keeps its direction.
@pytest.mark.parametrize(
    ("source", "sport", "destination", "dport", "transport", "want"),
    [
        ("128.232.110.120", 34855, "66.35.250.204", 80, "tcp", "1:LQU9qZlK+B5F3KDmev6m5PMibrg="),
        ("192.168.1.52", 54585, "8.8.8.8", 53, "udp", "1:d/FP5EW3wiY1vCndhwleRRKHowQ="),
        ("192.168.170.8", 7, "192.168.170.56", 80, "sctp", "1:jQgCxbku+pNGw8WPbEc/TS/uTpQ="),
        ("192.168.0.89", 8, "192.168.0.1", 0, "icmp", "1:X0snYXpgwiv9TZtqg64sgzUn6Dk="),
        (
            "fe80::200:86ff:fe05:80da",
            135,
            "fe80::260:97ff:fe07:69ea",
            0,
            "ipv6-icmp",
            "1:dGHyGvjMfljg6Bppwm3bg0LO8TY=",
        ),
        ("192.168.0.1", 0, "192.168.0.89", 0, "icmp", "1:X0snYXpgwiv9TZtqg64sgzUn6Dk="),
        ("192.168.0.89", 20, "192.168.0.1", 0, "icmp", "1:3o2RFccXzUgjl7zDpqmY7yJi8rI="),
        ("10.20.0.9", 3, "10.20.0.8", 1, "icmp", "1:pMXY4kqMMNGZuC9EVSIWvY5C+Ew="),
        ("2001:db8::2", 50000, "2001:db8::1", 443, "tcp", "1:UFel+zfGDXB/GhABjlRQUzVNUI8="),
    ],
)
def test_the_id_agrees_with_the_reference(
    source: str, sport: int, destination: str, dport: int, transport: str, want: str
) -> None:
    assert frames.flow_id(source, sport, destination, dport, transport) == want
    if transport in ("tcp", "udp", "sctp"):
        assert frames.flow_id(destination, dport, source, sport, transport) == want


@pytest.mark.parametrize(("name", "distinct"), [("recorded", 14), ("fixtures", 900)])
def test_each_id_of_a_data_file_is_the_id_of_a_flow_of_the_file(name: str, distinct: int) -> None:
    text = FILES[name].read_text(encoding="utf-8")
    node = json.loads(text)
    assert frames.flow_problems(node) == []
    # The reader finds each id that a search of the plain text finds.
    found = {place.id for place in frames.stated_flows(node)}
    assert found == set(frames.COMMUNITY_ID.findall(text))
    assert len(found) >= distinct


def test_each_id_of_the_history_is_the_id_of_its_own_record(history: list[dict[str, Any]]) -> None:
    sources = [doc["_source"] for doc in history]
    assert frames.flow_problems(sources) == []
    places = list(frames.stated_flows(sources))
    assert len(places) > 10_000
    assert all(place.id in place.ids() for place in places)


def test_the_two_files_share_no_id_of_a_placeholder() -> None:
    """The fixture file has the machines of the story, so an id of the recorded set is stale."""
    recorded, fixtures = (
        {place.id for place in frames.stated_flows(json.loads(path.read_text(encoding="utf-8")))}
        for path in FILES.values()
    )
    assert recorded.isdisjoint(fixtures)


# --- the rule finds a planted id ----------------------------------------------------


def _record(**changes: Any) -> dict[str, Any]:
    ends = ("10.20.10.21", 50000, "10.20.0.10", 443)
    record = {
        "source": {"ip": ends[0], "port": ends[1]},
        "destination": {"ip": ends[2], "port": ends[3]},
        "network": {"community_id": frames.flow_id(*ends, "tcp"), "transport": "tcp"},
    }
    return record | changes


def _planted(place: str) -> list[Any]:
    good = _record()
    held = good["network"]["community_id"]
    return {
        "own record": [good, _record(network={"community_id": OTHER, "transport": "tcp"})],
        "other port": [good, _record(source={"ip": "10.20.10.21", "port": 50001})],
        "other protocol": [good, _record(network={"community_id": held, "transport": "udp"})],
        "no ports": [good, {"source_ip": "10.20.10.22", "network_community_id": held}],
        "report": [good, {"report": f"The flow {OTHER} is clean."}],
        "search": [good, {"args": json.dumps({"query": f'network.community_id:"{OTHER}"'})}],
        "nested text": [good, {"message": json.dumps({"inner": json.dumps({"note": OTHER})})}],
        "key": [good, {OTHER: 3}],
        "flat alert": [
            good,
            {
                "network_community_id": OTHER,
                "source_ip": "10.20.10.21",
                "source_port": 50000,
                "destination_ip": "10.20.0.10",
                "destination_port": 443,
            },
        ],
    }[place]


@needs_the_leak_patterns
@pytest.mark.parametrize(
    "place",
    [
        "own record",
        "other port",
        "other protocol",
        "no ports",
        "report",
        "search",
        "nested text",
        "key",
        "flat alert",
    ],
)
def test_the_gate_refuses_a_planted_id(tmp_path: Path, place: str) -> None:
    path = tmp_path / "data.json"
    path.write_text(json.dumps([_record(), {"text": _record()["network"]["community_id"]}]))
    assert data_gate.problems(path) == []
    path.write_text(json.dumps(_planted(place)))
    found = data_gate.problems(path)
    assert len(found) == 1 and "community id" in found[0]
    assert OTHER not in found[0]


@pytest.mark.parametrize("name", FILES)
def test_the_rule_refuses_a_change_of_one_record_of_a_file(name: str) -> None:
    node = json.loads(FILES[name].read_text(encoding="utf-8"))
    changed = copy.deepcopy(node)
    changed["investigations"][0]["summary"] += f" See {OTHER}."
    assert len(frames.flow_problems(changed)) == 1
    changed = copy.deepcopy(node)
    changed["alerts"].append(_record(source={"ip": "10.20.10.21", "port": 50001}))
    assert len(frames.flow_problems(changed)) == 1


@needs_the_leak_patterns
def test_the_gate_reads_the_history_file(tmp_path: Path, history: list[dict[str, Any]]) -> None:
    path = tmp_path / "history.sqlite"
    good = [doc for doc in history if "community_id" in doc["_source"].get("network", {})][:20]
    build_history.write_history(path, good)
    assert not [p for p in data_gate.problems(path) if "community id" in p]
    bad = copy.deepcopy(good)
    bad[3]["_source"]["network"]["community_id"] = OTHER
    build_history.write_history(path, bad)
    assert len([p for p in data_gate.problems(path) if "community id" in p]) == 1


@needs_the_leak_patterns
def test_a_program_of_the_demo_holds_no_id(tmp_path: Path) -> None:
    path = tmp_path / "builder.py"
    path.write_text(f'FLOW = "{OTHER}"\n')
    assert [p for p in data_gate.program_problems(path, tmp_path) if "community id" in p]


# --- the builders calculate the id --------------------------------------------------


@pytest.mark.parametrize("path", ["/data/cap.1", r"\/data\/cap.1", ""])
@pytest.mark.parametrize("key", ["capture_file", "suricata.capture_file"])
def test_the_capture_file_of_the_sensor_leaves_each_record(key: str, path: str) -> None:
    """Three raw messages named the capture file of the recording sensor (re-check, N2)."""
    field = f'"{key}": "{path}"'
    records = [
        "{" + ", ".join(parts) + "}"
        for parts in ([field], [field, '"b": 2'], ['"a": 1', field], ['"a": 1', field, '"b": 2'])
    ]
    texts = [json.dumps([json.loads(r) for r in records]), json.dumps(records)]
    texts.append(json.dumps([json.dumps(r) for r in records]))
    want = [{}, {"b": 2}, {"a": 1}, {"a": 1, "b": 2}]
    for depth, text in enumerate(texts):
        found = json.loads(frames.placeholder_frames(text, {}, str))
        for _ in range(depth):
            found = [json.loads(r) for r in found]
        assert found == want


def test_each_place_of_one_flow_gets_the_same_new_id() -> None:
    """The alert, the search of the model, its result and the report keep their link."""
    labels = {"IP_07": "10.20.10.21", "IP_02": "10.20.0.10"}
    ends = {"source_ip": "IP_07", "source_port": 50000, "destination_ip": "IP_02"}
    recorded = {
        "alert": {**ends, "destination_port": 8088, "network_community_id": OTHER},
        "args": json.dumps({"community_id": OTHER}),
        "result": [
            {"source.ip": "IP_07", "destination.ip": "IP_02", "network.community_id": OTHER}
        ],
        "conn": json.dumps({"community_id": OTHER, "probe_mac_oui": "Maker", "x": 1}),
        "report": f"The flow {OTHER} is clean.",
    }
    text = frames.placeholder_frames(json.dumps(recorded), {}, str)
    want = frames.flow_id("192.0.2.7", 50000, "192.0.2.2", 8088, "tcp")
    assert OTHER not in text and text.count(want) == 5
    assert json.loads(json.loads(text)["conn"])["probe_mac_oui"] == "unknown"
    for label, address in labels.items():
        text = text.replace(label, address)
    text = frames.story_frames(text, labels, {}, {})
    assert text.count(frames.flow_id("10.20.10.21", 50000, "10.20.0.10", 8088, "tcp")) == 5
    assert frames.flow_problems(json.loads(text)) == []


@pytest.mark.parametrize("ports", [[], [50000, 50001]], ids=["no-flow", "two-flows"])
def test_the_builder_refuses_an_id_with_no_single_flow(ports: list[int]) -> None:
    records = [_record(source={"ip": "10.20.10.21", "port": port}) for port in ports]
    with pytest.raises(ValueError, match=f"names {len(ports)} flows"):
        frames.restate_flows(json.dumps([*records, _record()["network"]["community_id"]]))


def test_a_same_flow_search_finds_the_records_of_the_alert() -> None:
    """The records of an attack hold the ports of its alert, so they are one flow."""
    doc = json.loads(DEFAULT_FIXTURES.read_text(encoding="utf-8"))
    records: dict[str, set[str]] = {}
    for held in doc["documents"]:
        source = held["_source"]
        if flow := source.get("network", {}).get("community_id"):
            records.setdefault(flow, set()).add(source["event"]["dataset"])
    alerts = [a["_source"] for a in doc["alerts"]]
    shell = [a for a in alerts if a["destination"]["port"] == 8080]
    linked = [a for a in shell if records.get(a["network"]["community_id"]) == {"zeek.http"}]
    assert len(linked) == 3
    [smb] = {
        a["network"]["community_id"]
        for a in alerts
        if a["destination"]["port"] == 445 and a["source"]["ip"] == build_story.st.ip_of("jump01")
    }
    assert {"zeek.dce_rpc", "zeek.smb_mapping"} <= records[smb]
