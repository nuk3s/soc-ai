"""The seeded history of the testbed: ``scripts/testbed/seed_history.py``."""

from __future__ import annotations

import functools
import gc
import ipaddress
import json
import re
import stat
from collections import Counter, defaultdict
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from scripts.demo import mock_es
from scripts.demo.build_fixtures import _MIRROR, _raw_strings, scan_for_leaks
from scripts.testbed import seed_blind, seed_history
from soc_ai.so_client.models import SoAlert

ANCHOR = datetime(2026, 3, 18, 14, 25, 10, tzinfo=UTC)  # a Wednesday
_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.20.0.0/16", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
_ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_NAME = re.compile(
    r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|lan|local|home|internal)\b", re.I
)


@pytest.fixture(autouse=True)
def no_collector() -> Iterator[None]:
    """A history is one large tree with no cycle, so the collector only reads it again.

    Its reads take a third of the time of each build.
    """
    gc.disable()
    yield
    gc.enable()


@pytest.fixture(scope="module")
def built() -> seed_history.History:
    return seed_history.build(anchor=ANCHOR)


@pytest.fixture(scope="module")
def sources(built: seed_history.History) -> list[dict[str, Any]]:
    return [d["_source"] for d in built.fixture["documents"]]


@functools.cache
def _cast(seed: int) -> tuple[list[seed_history.Departure], list[dict[str, Any]]]:
    """The departures of one seed over 17 days, and the sources of their records."""
    history = seed_history.build(days=17, anchor=ANCHOR, seed=seed)
    ids = {i for d in history.departures for i in d.as_dict()["document_ids"]}
    planted = [d["_source"] for d in history.fixture["documents"] if d["_id"] in ids]
    return history.departures, planted


def _at(source: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(source["@timestamp"])


def test_the_file_is_a_version_2_fixture_that_the_fake_grid_loads(tmp_path: Path) -> None:
    out = tmp_path / "history.json"
    assert seed_history.main(["--out", str(out), "--anchor", ANCHOR.isoformat()]) == 0
    assert out.stat().st_size < 60_000_000

    data = json.loads(out.read_text())
    assert data["version"] == 2
    assert set(data) == {"version", "anchor", "alerts", "documents", "traffic"}
    ids = [d["_id"] for d in [*data["alerts"], *data["documents"]]]
    assert len(ids) == len(set(ids)) > 20_000
    assert all(set(d) == {"_index", "_id", "_source"} for d in data["documents"])

    now = datetime(2026, 5, 1, 9, 0, tzinfo=UTC)
    grid = mock_es.load_fixture(out, now=now)
    assert grid.shifted
    assert len(grid.docs) == len(ids)
    newest = max(_at(d["_source"]) for d in grid.docs)
    assert timedelta(0) <= now - newest < timedelta(hours=1)


def test_the_records_cover_21_days_and_stop_at_the_call(sources: list[dict[str, Any]]) -> None:
    times = [_at(s) for s in sources]
    assert times == sorted(times)
    assert max(times) <= ANCHOR
    assert min(times) >= ANCHOR - timedelta(days=21)
    hours = {int((ANCHOR - at) / timedelta(hours=1)) for at in times}
    assert hours == set(range(21 * 24))


def test_every_machine_has_the_days_a_baseline_needs(sources: list[dict[str, Any]]) -> None:
    """The baseline stops 24 hours before now. The logon paths need 14 days."""
    days: dict[str, set[Any]] = defaultdict(set)
    for source in sources:
        if _at(source) < ANCHOR - timedelta(hours=24):
            for end in ("source", "destination"):
                days[source.get(end, {}).get("ip", "")].add(_at(source).date())
    machines = seed_history.network()
    assert 20 <= len(machines) <= 30
    assert {m.name for m in machines if len(days[m.ip]) < 14} == set()


def test_the_records_hold_each_kind(sources: list[dict[str, Any]]) -> None:
    datasets = {s["event"]["dataset"] for s in sources}
    assert {"zeek.conn", "zeek.dns", "zeek.ssl", "zeek.http"} <= datasets
    assert {"system.security", "system.auth"} <= datasets
    assert {"windows.sysmon_operational", "endpoint.events.process"} <= datasets


def test_the_ordinary_alerts_belong_to_ordinary_flows_and_are_in_the_key(
    built: seed_history.History, tmp_path: Path
) -> None:
    alerts = built.fixture["alerts"]
    recent = [a for a in alerts if _at(a["_source"]) >= ANCHOR - timedelta(days=2)]
    assert len(alerts) == 80
    assert len(recent) == 20
    assert {a["_source"]["event"]["severity_label"] for a in recent} == {"low", "medium"}
    flows = {s["_source"]["network"]["community_id"] for s in _flows(built)}
    planted = {
        r.fields.get("network.community_id") for d in built.departures for r in d.records
    } - {None}
    held = {a["_source"]["network"]["community_id"] for a in alerts}
    assert held <= flows
    assert not held & planted
    machines = {m.ip for m in seed_history.network()}
    assert {a["_source"]["source"]["ip"] for a in alerts} <= machines

    out, key = tmp_path / "h.json", tmp_path / "h.key"
    seed_history.main(["--out", str(out), "--key-out", str(key), "--anchor", ANCHOR.isoformat()])
    ids = {a["_id"] for a in json.loads(out.read_text())["alerts"]}
    listed = json.loads(key.read_text())["alerts"]
    assert set(listed) == ids
    assert {(a["role"], a["verdict"]) for a in listed.values()} == {("context", None)}


def _flows(history: seed_history.History) -> list[dict[str, Any]]:
    docs = history.fixture["documents"]
    return [d for d in docs if d["_source"]["event"]["dataset"] == "zeek.conn"]


def test_an_ordinary_alert_has_the_shape_of_a_blind_alert(built: seed_history.History) -> None:
    """A seat must not tell the two sources apart by a field."""
    blind = seed_blind.build(anchor=ANCHOR, seed=1).fixture["alerts"]
    rules = {(a["_source"]["rule"]["name"], a["_source"]["rule"]["uuid"]) for a in blind}
    # A Suricata alert of the scenarios is the model. A scenario can add fields.
    paths = [_paths(a["_source"]) for a in blind]
    common, known = set.intersection(*paths), set.union(*paths)
    for alert in built.fixture["alerts"]:
        source = alert["_source"]
        assert common <= _paths(source)
        assert _paths(source) <= known
        assert source["rule"]["name"] not in {name for name, _ in rules}
        assert source["rule"]["uuid"] not in {uuid for _, uuid in rules}
        assert SoAlert.from_es_hit(alert).rule_name == source["rule"]["name"]


def _paths(value: dict[str, Any], prefix: str = "") -> set[str]:
    out: set[str] = set()
    for key, item in value.items():
        out |= _paths(item, f"{prefix}{key}.") if isinstance(item, dict) else {prefix + key}
    return out


def test_the_key_lists_the_observations_that_follow_from_a_departure() -> None:
    """The remote execution tool starts at 21:35 UTC here, after the working day."""
    anchor = ANCHOR.replace(hour=0) + timedelta(days=1)
    history = seed_history.build(days=17, anchor=anchor)
    listed = {(s["host"], s["observation"]) for s in history.secondary}
    odd, night = history.departures[2].host, history.departures[1].host
    assert (odd, "off_hours") in listed
    assert (night, "off_hours") not in listed
    roles = {m.name for m in seed_history.network() if m.role != "workstation"}
    assert {host for host, kind in listed if kind == "estate_outlier"} == roles
    noon = seed_history.build(days=17, anchor=ANCHOR)
    assert not [s for s in noon.secondary if s["observation"] == "off_hours"]


def test_the_process_starts_of_a_server_vary_and_its_jobs_do_not(
    sources: list[dict[str, Any]],
) -> None:
    starts: dict[str, Counter[int]] = defaultdict(Counter)
    jobs: dict[str, set[tuple[int, int]]] = defaultdict(set)
    for source in sources:
        name = source.get("host", {}).get("name", "")
        if "process" in source and not name.startswith("ws-"):
            starts[name][int((ANCHOR - _at(source)) / timedelta(hours=1))] += 1
            if source["process"]["name"] == "logrotate":
                jobs[name].add((_at(source).hour, _at(source).minute))
    assert len(starts) == 9
    for name, hours in starts.items():
        # 21 days hold 504 hours. One server is quiet in one hour of four.
        assert 330 < len(hours) < 430, name
        assert len(set(hours.values())) >= 3, name
    assert len(jobs) == 7
    assert all(times == {(3, 10)} for times in jobs.values())


@pytest.mark.parametrize("later", [0, 12, 60])
def test_a_file_of_any_start_follows_the_working_day(later: int) -> None:
    """The working day comes from the clock, so each start needs its own file."""
    anchor = ANCHOR + timedelta(hours=later)
    history = seed_history.build(anchor=anchor)
    fixture = history.fixture
    sources = [d["_source"] for d in fixture["documents"]]
    stations = {m.ip for m in seed_history.network() if m.role == "workstation"}
    ordinary = [s for s in sources if _at(s) < anchor - timedelta(days=2)]
    flows = [
        _at(s)
        for s in ordinary
        if s["event"]["dataset"] == "zeek.conn" and s["source"]["ip"] in stations
    ]
    assert {at.weekday() for at in flows} == {0, 1, 2, 3, 4}
    assert {at.hour for at in flows} == set(range(7, 18))


def test_the_same_seed_writes_the_same_bytes(built: seed_history.History) -> None:
    text = seed_history.render(built.fixture)
    assert seed_history.render(seed_history.build(anchor=ANCHOR).fixture) == text
    assert seed_history.render(seed_history.build(anchor=ANCHOR, seed=1).fixture) != text


def test_no_value_looks_like_a_real_network(built: seed_history.History) -> None:
    text = seed_history.render(built.fixture)
    for address in set(_ADDRESS.findall(text)):
        assert any(ipaddress.ip_address(address) in net for net in _NETS), address
    values: list[str] = []
    _raw_strings([d["_source"] for d in built.fixture["documents"]], values)
    names = {n.lower() for v in set(values) for n in _NAME.findall(v)}
    assert names
    assert {n for n in names if not re.search(r"(^|\.)example\.(com|net|org)$", n)} == set()


@pytest.mark.skipif(not _MIRROR.exists(), reason="the leak patterns are not in this tree")
def test_the_file_passes_the_leak_patterns(
    built: seed_history.History,
) -> None:
    assert scan_for_leaks(seed_history.render(built.fixture)) == []
    assert scan_for_leaks(json.dumps([d.as_dict() for d in built.departures])) == []
    # Another seed takes other words from these lists.
    words = (seed_history._SITE_WORDS, seed_history._LABEL_WORDS, seed_history._NEW_ACCOUNTS)
    assert scan_for_leaks(" ".join(word for group in words for word in group)) == []


@pytest.mark.parametrize("hour", range(24))
def test_the_departures_sit_in_the_last_two_days_at_every_hour(hour: int) -> None:
    anchor = ANCHOR.replace(hour=hour)
    history = seed_history.build(days=17, anchor=anchor)
    fixture, departures = history.fixture, history.departures
    held = {d["_id"]: d["_source"] for d in fixture["documents"]}
    assert len(departures) == 6
    for departure in departures:
        ids = departure.as_dict()["document_ids"]
        assert ids
        times = [_at(held[i]) for i in ids]
        assert min(times) > anchor - timedelta(days=2)
        if departure.expected == ("estate_outlier",):
            # The network model reads the profiles, and they stop 24 hours before now.
            assert max(times) < anchor - timedelta(hours=24)
        else:
            # The sweep reads the last 24 hours.
            assert max(times) > anchor - timedelta(hours=22)
    night = departures[1].as_dict()["document_ids"]
    assert {_at(held[i]).hour for i in night} <= set(range(5))


def test_the_early_flows_of_the_copy_are_on_one_day_at_every_start_hour() -> None:
    """A port of two calendar days is known, and the lead of the copy then never comes.

    start.sh --seed moves the history by whole hours. Two flows on the two sides of a full
    hour are on two days when that hour becomes midnight.
    """
    history = seed_history.build(anchor=ANCHOR.replace(minute=0, second=0, microsecond=0))
    held = {d["_id"]: d["_source"] for d in history.fixture["documents"]}
    copy = history.departures[0]
    assert copy.expected == ("novel_consumed_port", "above_baseline")
    times = [_at(held[i]) for i in copy.as_dict()["document_ids"]]
    early = [at for at in times if at < max(times) - timedelta(hours=20)]
    assert early
    for hours in range(24):
        assert len({(at + timedelta(hours=hours)).date() for at in early}) == 1, hours


@pytest.mark.parametrize("seed", range(6))
def test_a_departure_is_new_to_its_machine(seed: int) -> None:
    history = seed_history.build(anchor=ANCHOR, seed=seed)
    fixture, departures = history.fixture, history.departures
    held = {d["_id"]: d["_source"] for d in fixture["documents"]}
    before = [s for s in held.values() if _at(s) < ANCHOR - timedelta(days=2)]
    flows = {
        (s["source"]["ip"], s["destination"]["ip"])
        for s in before
        if s["event"]["dataset"] == "zeek.conn"
    }
    sessions = {
        (s["source"]["ip"], s["host"]["name"])
        for s in before
        if s["event"].get("category") == "authentication" and "source" in s
    }
    planted = [[held[i] for i in d.as_dict()["document_ids"]] for d in departures]
    copy, night, odd, sites, chain, account = planted
    for records in (copy, night, odd, sites):
        pairs = {
            (s["source"]["ip"], s["destination"]["ip"])
            for s in records
            if s["event"]["dataset"] == "zeek.conn"
        }
        assert pairs
        assert not pairs & flows
    tools = {s["process"]["name"] for s in odd if "process" in s}
    assert len(tools) == 1
    assert not tools & {s.get("process", {}).get("name") for s in before}
    users = {s["user"]["name"] for s in account}
    assert len(users) == 1
    assert not users & {s.get("user", {}).get("name") for s in before}
    hops = sorted((_at(s), s["source"]["ip"], s["host"]["name"]) for s in chain if "host" in s)
    (_, opener, middle), (_, middle_ip, last) = hops
    assert departures[4].host == middle
    assert departures[4].address == middle_ip
    assert (opener, middle) in sessions
    assert (middle_ip, last) not in sessions


def test_the_seed_chooses_the_hosts_and_the_values_of_the_departures() -> None:
    """A tester who reads the source must not know the answers."""
    casts = [_cast(seed)[0] for seed in range(8)]
    for n in range(6):
        assert len({(cast[n].address, cast[n].what) for cast in casts}) >= 4
    later = seed_history.build(days=21, anchor=ANCHOR + timedelta(hours=31), seed=0).departures
    assert [(d.address, d.what) for d in later] == [(d.address, d.what) for d in casts[0]]
    for cast in casts:
        # The odd group member has two departures.
        assert cast[2].address == cast[3].address
        assert len({d.address for d in cast}) == 5


def test_the_default_seed_is_random_and_only_the_key_holds_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = []
    for n in range(2):
        out, key = tmp_path / f"{n}.json", tmp_path / f"{n}.key"
        anchor = ANCHOR.isoformat()
        seed_history.main(["--out", str(out), "--key-out", str(key), "--anchor", anchor])
        files.append(out.read_text())
        sealed = json.loads(key.read_text())
        assert str(sealed["seed"]) not in capsys.readouterr().out
        assert str(sealed["seed"]) not in files[n]
        assert all(d["expected"] for d in sealed["departures"])
        history = seed_history.build(anchor=ANCHOR, seed=sealed["seed"])
        again = history.fixture
        assert seed_history.render(again) == files[n]
    assert files[0] != files[1]


def test_the_file_does_not_mark_the_departures(built: seed_history.History, tmp_path: Path) -> None:
    fixture, departures = built.fixture, built.departures
    text = seed_history.render(fixture).lower()
    assert not re.search(r"synth|departure|planted|testbed", text)
    assert departures[0].what.lower() not in text

    key = tmp_path / "key.json"
    out = tmp_path / "history.json"
    seed_history.main(
        ["--days", "17", "--out", str(out), "--key-out", str(key), "--anchor", ANCHOR.isoformat()]
    )
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    ids = {d["_id"] for d in json.loads(out.read_text())["documents"]}
    for departure in json.loads(key.read_text())["departures"]:
        assert set(departure["document_ids"]) <= ids


def test_the_tool_asks_for_a_new_file_at_each_start(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seed_history.main(["--out", str(tmp_path / "x.json"), "--anchor", ANCHOR.isoformat()])
    assert "Write a new file for each later start." in capsys.readouterr().out


def test_a_history_that_is_too_short_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        seed_history.main(["--days", "16", "--out", str(tmp_path / "x.json")])
    with pytest.raises(ValueError, match="17 days"):
        seed_history.build(days=16)


def test_the_times_and_the_sizes_do_not_mark_the_departures() -> None:
    """The fake grid moves times by full seconds, so an exact second stays visible."""
    exact = total = rounded = 0
    for seed in range(6):
        for source in _cast(seed)[1]:
            total += 1
            exact += source["@timestamp"].endswith(".000Z")
            rounded += source.get("client", {}).get("bytes", 1) % 1000 == 0
    assert total > 600
    # One time in a thousand is an exact second by chance.
    assert exact < total * 0.01
    assert rounded < total * 0.01


@pytest.mark.parametrize("weekday", range(7))
def test_the_shortest_history_gives_each_workstation_a_baseline(weekday: int) -> None:
    """Seven days with records before the last 24 hours, and 14 days of logon paths."""
    anchor = ANCHOR + timedelta(days=weekday)
    history = seed_history.build(days=seed_history.MIN_DAYS, anchor=anchor)
    fixture = history.fixture
    sources = [d["_source"] for d in fixture["documents"]]
    days: dict[str, set[Any]] = defaultdict(set)
    logons: dict[str, datetime] = {}
    for source in sources:
        at = _at(source)
        if source["event"]["dataset"] == "zeek.conn" and at < anchor - timedelta(hours=24):
            days[source["source"]["ip"]].add(at.date())
        if source["event"].get("category") == "authentication" and "source" in source:
            logons.setdefault(source["host"]["name"], at)
    for machine in seed_history.network():
        if machine.role == "workstation":
            assert len(days[machine.ip]) >= 7, machine.name
        if machine.role in ("server", "domain_controller"):
            assert anchor - logons[machine.name] >= timedelta(days=14), machine.name


@pytest.mark.parametrize("seed", range(4))
def test_the_odd_group_member_differs_in_the_days_that_a_profile_reads(seed: int) -> None:
    """The sets of the profile must hold the difference, so 24 hours of it are too new."""
    history = seed_history.build(days=17, anchor=ANCHOR, seed=seed)
    fixture, departures = history.fixture, history.departures
    odd = next(d for d in departures if d.expected == ("estate_outlier",))
    peers: dict[str, set[str]] = defaultdict(set)
    names: dict[str, set[str]] = defaultdict(set)
    for document in fixture["documents"]:
        source = document["_source"]
        if _at(source) >= ANCHOR - timedelta(hours=24):
            continue
        if source["event"]["dataset"] == "zeek.conn":
            peers[source["source"]["ip"]].add(source["destination"]["ip"])
        elif source["event"]["dataset"] == "zeek.dns":
            names[source["source"]["ip"]].add(source["dns"]["query"]["name"])
    others = [
        m.ip
        for m in seed_history.network()
        if m.role == "workstation" and m.ip != odd.address and m.group != "operations"
    ]
    for held in (peers, names):
        assert len(held[odd.address]) > 3 * max(len(held[ip]) for ip in others)
