"""Leak gate for the demo fixture builder (scripts/demo/build_fixtures.py).

The builder parses its leak patterns at run time out of the mirror build
script — the publish gate's single source of truth — so the two scans can
never drift, and neither the builder nor this file has to spell a lab
identifier out (both ship in the public tree; the mirror script does not).
On a public clone the mirror script is absent, so the whole module skips.
"""

from __future__ import annotations

import base64
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]

# scripts/build-public-mirror.sh is excluded from the public mirror (the leak
# scanners necessarily spell out the very patterns they scrub) — on a public
# clone there is no pattern source, so the gate tests cannot run there.
pytestmark = pytest.mark.skipif(
    not (REPO / "scripts/build-public-mirror.sh").exists(),
    reason="mirror build script not in this tree (public clone) — no leak-pattern source",
)

from scripts.demo import data_gate  # noqa: E402
from scripts.demo.build_fixtures import (  # noqa: E402
    build,
    leak_patterns,
    residue_scan,
    scan_for_leaks,
)
from scripts.encoded_leaks import parse_frame  # noqa: E402

from tests.frame_builder import b64, udp_frame  # noqa: E402


def test_patterns_match_mirror_script():
    """The builder's patterns come FROM scripts/build-public-mirror.sh — never drift."""
    mirror = (REPO / "scripts/build-public-mirror.sh").read_text()
    for pat in leak_patterns():
        assert pat in mirror, f"pattern {pat!r} not in build-public-mirror.sh"
    assert len(leak_patterns()) >= 8


def test_scan_catches_lab_identifier():
    # assemble the needle from fragments so this test file itself passes the mirror scan
    needle = ".".join(["10", "9", "8", "253"])
    assert scan_for_leaks(json.dumps({"ip": needle}))


def test_scan_passes_clean_payload():
    assert not scan_for_leaks(json.dumps({"ip": "SRC_IP_01", "host": "HOST_02"}))


def test_the_gate_finds_the_demo_data_files_by_a_rule(tmp_path: Path):
    """A new data file is in the gate on the day it lands. A program is not data."""
    found = {str(p.relative_to(REPO)) for p in data_gate.data_files()}
    assert {"soc_ai/demo/fixtures.json", "scripts/demo/recorded_runs.json"} <= found
    assert not [name for name in found if name.endswith((".py", ".mjs", ".sh"))]

    folder = tmp_path / "soc_ai/demo/later"
    folder.mkdir(parents=True)
    (folder / "model_script.json").write_text("{}")
    (folder / "history.db").write_bytes(b"")
    (folder / "model.py").write_text("")
    names = [p.name for p in data_gate.data_files(tmp_path)]
    assert names == ["history.db", "model_script.json"]


@pytest.mark.parametrize(
    "path", data_gate.data_files(), ids=lambda p: str(p.relative_to(REPO)).replace("/", ".")
)
def test_each_demo_data_file_passes_the_leak_gate(path: Path):
    assert data_gate.problems(path) == []


@pytest.mark.parametrize(
    ("value", "why"),
    [
        # Assembled from fragments, so this file holds no public address itself.
        (".".join(["8", "8", "4", "4"]), "public address"),
        (".".join(["10", "20", "99", "7"]), "address of no machine of the story"),
        ("".join(["daed", "elus"]), "mirror pattern"),
        (":".join(["2600", "1700", "abcd", "", "1"]), "public address"),
        (".".join(["update-cdn", "click"]), "name of another party"),
        ('{"capture_file":"/data/1"}', "capture file of a sensor"),
        ("/data/" + ".".join(["so-pcap", "1700000000"]), "capture file of a sensor"),
        (b64(".".join(["10", "20", "99", "7"]).encode()), "encoded value: address of no machine"),
        (b64(b"see " + b".".join([b"tracker", b"io"]) + b" now"), "encoded value: name of another"),
        (b64(udp_frame(src=".".join(["10", "20", "99", "7"]))), "encoded value: address of no"),
        (b64(udp_frame(name=".".join(["update-cdn", "click"]))), "encoded value: name of another"),
    ],
)
def test_the_gate_refuses_a_planted_value_in_each_form_of_file(
    tmp_path: Path, value: str, why: str
):
    """The control of the gate: a text file and a SQLite file with one bad value."""
    text = tmp_path / "chat.json"
    text.write_text(json.dumps({"answer": f"The host talked to {value}."}))
    assert [p for p in data_gate.problems(text) if p.startswith(why)]

    store = tmp_path / "history.db"
    db = sqlite3.connect(store)
    db.execute("CREATE TABLE doc (body TEXT)")
    db.execute("INSERT INTO doc VALUES (?)", (json.dumps({"ip": value}),))
    db.commit()
    db.close()
    assert [p for p in data_gate.problems(store) if p.startswith(why)]

    unreadable = tmp_path / "history.bin"
    unreadable.write_bytes(b"\xff\xfe\x00\x81")
    assert data_gate.problems(unreadable)


def test_a_documentation_address_and_a_machine_of_the_story_pass():
    assert data_gate.text_problems("10.20.10.24 made a flow to 203.0.113.246:443, rev 1.2.3") == []


@pytest.mark.parametrize(
    "text",
    [
        "2001:db8::5 fe80::1%eth0 fd00::1/64 [::1]:9200 ff02::fb ::",
        "at 12:30:45 the MAC 00:00:5e:00:53:01 raised ATTACK::Execution and SMB::FILE_WRITE",
        "cdn.example.net, a.b.example, api64.ipify.org and ctldl.windowsupdate.com",
        r"Read \nzeek.dns.query of logs-zeek.dns-default, PSEXESVC.exe, j.chen, 10.0.0.x, e.g. it",
        "The grid holds {flows.total:connection|connections} to {files.zeek.files.filename}.",
    ],
)
def test_the_gate_passes_local_addresses_and_words_that_are_no_host(text: str):
    assert data_gate.text_problems(text) == []


@pytest.mark.parametrize(
    "form",
    # The owner name in the middle keeps this file free of a name of another party.
    [
        "host.com",
        "zeek.io",
        "network.{}.tv",
        "rule.{}.tv",
        "http.{}.me",
        "source.{}.shop",
        "user@{}.tv",
        "x@{}.com",
        "logs-{}.tv-default",
        "{{{}.tv}}",
        "{{flows.{}.tv}}",
        "mail.example.com.{}.top",
        "*.{}.tv",
        "_{}.tv",
        "{}.xn--p1ai",
        "{}[.]top",
        r"Read \n{}.tv",
    ],
)
def test_a_name_in_the_form_of_a_field_does_not_pass(form: str):
    assert data_gate.name_problems(form.format("ac" + "me"))


_PAIRS = ("a4", "b1", "c2", "d3", "e4", "f5")


@pytest.mark.parametrize("form", ["{}", "host.mac:{}", '"mac": "{}"', r"Read \n{}", "({})"])
@pytest.mark.parametrize("mark", [":", "-"])
def test_a_plain_mac_address_outside_the_documentation_range_fails(form: str, mark: str):
    text = form.format(mark.join(_PAIRS))
    assert data_gate.text_problems(text) == [f"MAC address {':'.join(_PAIRS)}"]
    assert data_gate.text_problems(text.upper().replace("\\N", "\\n"))
    # The controls: the documentation range, a time, and the fingerprint of a certificate.
    own = mark.join(["00", "00", "5e", "00", "53", "07"])
    assert data_gate.text_problems(form.format(own)) == []
    assert data_gate.mac_problems("12:30:45 " + ":".join([*_PAIRS] * 3)) == []
    # The sample data holds addresses that the rule reads.
    planted = "Read 00:00:5e:00:54:07"
    assert data_gate.mac_problems(planted) == ["MAC address 00:00:5e:00:54:07"]


@pytest.mark.parametrize("form", ["{}.{}.4.x", "{}.{}.x.x", "from {}.{}.4.X, twice"])
def test_a_public_range_with_a_letter_fails(form: str):
    assert data_gate.text_problems(form.format(8, 8))[0].startswith("public range 8.8.")
    # The controls: an internal range and the version of a release.
    assert data_gate.address_problems(form.format(10, 20)) == []
    assert data_gate.address_problems("203.0.113.x 1.2.x") == []


@pytest.mark.parametrize("dot", [r"\u002e", r"\u002E", r"\\u002e", "%2e", "%2E"])
def test_a_name_with_an_escaped_dot_fails(dot: str):
    name = f"{'ac' + 'me'}{dot}top"
    assert data_gate.text_problems(name) == [f"name of another party {'ac' + 'me'}.top"]
    assert data_gate.text_problems(dot.join(["8", "8", "4", "4"]))
    # The control: a reserved name and an internal machine in the same form.
    assert data_gate.text_problems(dot.join(["www", "example", "com"])) == []
    assert data_gate.text_problems(dot.join(["10", "20", "0", "10"])) == []


@pytest.mark.parametrize(
    "text",
    [
        "network.protocol, rule.name and http.host",
        "user@mail.example.com",
        "logs-zeek.smb_mapping-default",
        "{flows.zeek.conn.duration:second|seconds}",
        "update-cdn[.]example",
    ],
)
def test_a_field_an_index_and_a_reserved_name_pass(text: str):
    """The control of the test above."""
    assert data_gate.name_problems(text) == []


@pytest.mark.parametrize(
    "path", data_gate.program_files(), ids=lambda p: str(p.relative_to(REPO)).replace("/", ".")
)
def test_each_demo_program_passes_the_leak_gate(path: Path):
    assert data_gate.program_problems(path) == []


def test_the_gate_reads_the_sample_values_of_a_program(tmp_path: Path):
    folder = tmp_path / "scripts/demo"
    folder.mkdir(parents=True)
    name, address = ".".join(["update-cdn", "click"]), ".".join(["8", "8", "4", "4"])
    seed = folder / "seed.py"
    seed.write_text(
        f'"""The docstring names main.py."""\nHOST = f"{{x}}.{name}"\nIP = b"{address}"\n'
        'HERE = "http://127.0.0.1:9200"\nFROM = "soc_ai.demo.model"\nx = HERE.lower()\n'
    )
    assert data_gate.program_files(tmp_path) == [seed]
    assert data_gate.program_problems(seed, tmp_path) == [
        f"public address {address}",
        f"name of another party {name}",
    ]
    # The other rules read a program that the name rule does not read.
    grid = folder / "mock_es.py"
    grid.write_text(seed.read_text())
    assert data_gate.program_problems(grid, tmp_path) == [f"public address {address}"]


def test_each_program_with_no_name_rule_is_there_and_has_a_reason():
    programs = {str(path.relative_to(REPO)) for path in data_gate.program_files()}
    assert set(data_gate.NO_NAME_RULE) <= programs
    assert all(data_gate.NO_NAME_RULE.values())


# Assembled from fragments, so this file holds no public address itself.
_PUBLIC_V6 = ":".join(["2600", "1700", "abcd", "", "1"])


@pytest.mark.parametrize(
    "form",
    [
        "source.ip:{}",
        "source:{}",
        "peer:{}",
        "src_{}",
        "v{}",
        "a{}",
        "{}:",
        "{}:443",
        "[{}]:443",
        "{}/64",
        r"Read \n{}",
    ],
)
def test_a_public_ipv6_address_fails_after_each_character(form: str):
    """A search writes a field and a colon directly before an address."""
    for address in (_PUBLIC_V6, _PUBLIC_V6.upper()):
        assert data_gate.ipv6_problems(form.format(address)), form
    assert data_gate.ipv6_problems(form.format("2001:db8:2600::1")) == [], form


@pytest.mark.parametrize("form", ["source.ip:{}", "source:{}", "src_{}", "[{}]:443", "{}/64"])
def test_a_local_ipv6_address_passes_after_a_field(form: str):
    for local in ("fd00:2600:1700::1", "fe80::1", "ff02::fb", "::1"):
        assert data_gate.ipv6_problems(form.format(local)) == [], form


@pytest.mark.parametrize("address", ["fec0::1", "ff05::2", "2001:db7::1"])
def test_another_ipv6_address_fails_as_a_word_and_after_a_field(address: str):
    for form in ("peer {} ends", "ip:{}", "source:{}"):
        assert data_gate.ipv6_problems(form.format(address)), form


@pytest.mark.parametrize(
    "text",
    [
        "ATTACK::Execution SMB::FILE_WRITE KRB::AB::FACE",
        ":".join(["2f"] * 20),
        ":".join(["ab"] * 32),
        "2026-10-22T12:30:45Z 00:00:5e:00:53:01",
    ],
)
def test_a_word_a_hash_and_a_time_are_no_ipv6_address(text: str):
    assert data_gate.ipv6_problems(text) == []


def test_each_reviewed_name_has_a_reason_and_a_use():
    held = "".join(path.read_text(encoding="utf-8") for path in data_gate.data_files()).lower()
    for name, reason in data_gate.SERVICE_NAMES.items():
        assert reason and name in held, name


@pytest.mark.parametrize(
    "planted",
    [
        {"src": ".".join(["10", "9", "8", "7"])},
        {"src_mac": "3c:22:fb:01:02:03"},
        {"name": ".".join(["nas", "la" + "n"])},
        {"vlan": 1234},
    ],
    ids=["lab-address", "mac-address", "private-name", "vlan-number"],
)
def test_scan_catches_a_planted_frame(planted: dict[str, Any]):
    """The frame of an alert is base64 inside a JSON string, as in the fixture file."""

    def alert(**parts: Any) -> str:
        return json.dumps({"message": json.dumps({"packet": b64(udp_frame(**parts))})})

    assert scan_for_leaks(alert(**planted))
    assert not scan_for_leaks(alert())


@pytest.mark.parametrize("source", ["scripts/demo/recorded_runs.json", "soc_ai/demo/fixtures.json"])
def test_committed_fixtures_are_clean(source: str):
    assert not scan_for_leaks((REPO / source).read_text())


# The recorded host profile of the Bonjour investigation held the peers and the
# DNS names of one real device: vendor hosts, a storage partition, and the
# addresses of the vendor network and of its CDN. The seed holds invented ones.
_RECORDED_DEVICE = re.compile(
    r"\b(?:apple|icloud)\.com\b|\bresolver\.arpa\b|\b17\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
    r"|\b151\.101\.3\.6\b",
    re.IGNORECASE,
)


@pytest.mark.parametrize("source", ["scripts/demo/recorded_runs.json", "soc_ai/demo/fixtures.json"])
def test_the_demo_holds_no_name_or_address_of_the_recorded_device(source: str):
    assert sorted(set(_RECORDED_DEVICE.findall((REPO / source).read_text()))) == []


def test_residue_gate_ignores_real_newlines_in_values():
    """A newline after a word is content, not a DOMAIN\\logon shape.

    (json.dumps would escape it to backslash + ``n``, which the credential
    residue net used to flag as ``residual credential username: n`` — the
    residue arm therefore scans raw values, never the serialized blob.)
    """
    record = {"summary": "beacon cadence held.\nNo other internal host contacted it."}
    assert not residue_scan(record)


@pytest.mark.parametrize("user", ["jdoe", "nancy", "frank", "bob", "tom", "rick"])
def test_residue_gate_still_catches_domain_logon_forms(user):
    """A genuine DOMAIN\\user credential form in a RAW value must trip the gate.

    ``residue_scan`` scans un-serialized values (default RAW mode), where a real
    down-level logon carries a SINGLE backslash.  The usernames beginning with a
    JSON escape letter (nancy, frank, bob, tom, rick) are the regression an
    escape-letter lookahead silently dropped — a real internal credential could
    then ship to the public demo/GitHub.  All must be caught.
    """
    record = {"summary": f"logon as CORP\\{user} failed twice"}
    findings = residue_scan(record)
    assert findings, user
    assert any(user in f for f in findings), user


def _write_bundle(d: Path, alert_label: str, summary: str, *, with_alert: bool = False) -> Path:
    """A minimal, complete eval bundle (meta.json + events.jsonl) for build().

    ``with_alert`` adds an ``enriched_alert_context`` event (TEST-NET values),
    which is what makes the builder emit an alerts[] queue doc for the bundle.
    """
    d.mkdir()
    (d / "meta.json").write_text(
        json.dumps(
            {
                "alert_id": alert_label,
                "alert_id_label": alert_label,
                "timestamp_utc": "2026-07-03T21:26:23+00:00",
                "verdict": "false_positive",
                "confidence": 0.5,
                "investigation_elapsed_ms": 30000,
            }
        )
    )
    events: list[dict] = [{"kind": "session_start", "sequence": 1, "payload": {}}]
    if with_alert:
        events.append(
            {
                "kind": "enriched_alert_context",
                "sequence": 2,
                "payload": {
                    "alert": {
                        "rule_name": "ET SCAN Test Rule",
                        "source_ip": "203.0.113.7",
                        "destination_ip": "198.51.100.2",
                        "event_dataset": "suricata.alert",
                    }
                },
            }
        )
    events.append(
        {
            "kind": "triage_report",
            "sequence": len(events) + 1,
            "payload": {"verdict": "false_positive", "confidence": 0.5, "summary": summary},
        }
    )
    (d / "events.jsonl").write_text("\n".join(json.dumps(r) for r in events))
    return d


def test_duplicate_alert_bundles_fail_loudly(tmp_path: Path):
    """Two bundles recording the same alert would collide on the derived row id
    (and the idempotent seeder would silently drop one) — the build must exit
    naming both bundles instead."""
    bundles = [
        _write_bundle(tmp_path / name, "same-alert-1", "clean") for name in ("bundle-a", "bundle-b")
    ]
    with pytest.raises(SystemExit, match=r"duplicate investigation id.*bundle-a.*bundle-b"):
        build(bundles, None, tmp_path / "out.json")
    assert not (tmp_path / "out.json").exists()


def test_poisoned_build_fails_and_names_the_record(tmp_path: Path):
    """End-to-end: content carrying a mirror-pattern needle aborts the build,
    names the offending record for the operator, and writes nothing."""
    needle = "".join(["daed", "elus"])  # fragment-assembled lab hostname
    bundle = _write_bundle(
        tmp_path / "poisoned", "poisoned-alert-1", f"host talked to {needle} overnight"
    )
    out = tmp_path / "out.json"
    with pytest.raises(SystemExit, match=r"LEAK GATE FAILED.*investigations\[0\] \(id=01DEMO"):
        build([bundle], None, out)
    assert not out.exists()


def test_the_frame_of_a_captured_alert_gets_the_labels_of_the_record(tmp_path: Path):
    """The sanitizer reads text, so a captured frame kept its addresses in base64."""
    source, resolver = ".".join(["10", "9", "8", "7"]), ".".join(["10", "9", "8", "9"])
    bundle = _write_bundle(tmp_path / "bundle", "alert-frame-1", "clean", with_alert=True)
    rows = [json.loads(line) for line in (bundle / "events.jsonl").read_text().splitlines()]
    frame = udp_frame(source, resolver, src_mac="3c:22:fb:01:02:03", vlan=1234)
    message = {"src_ip": source, "dest_ip": resolver, "vlan": [1234], "packet": b64(frame)}
    rows[1]["payload"]["alert"]["message"] = json.dumps(message)
    (bundle / "events.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    out = tmp_path / "out.json"
    build([bundle], None, out)
    alert = json.loads(out.read_text())["investigations"][0]["events"][1]["payload"]["alert"]
    built = json.loads(alert["message"])
    parsed = parse_frame(base64.b64decode(built["packet"]))
    assert parsed is not None
    want = [f"192.0.2.{int(built[k].removeprefix('IP_'))}" for k in ("src_ip", "dest_ip")]
    assert [str(a) for a in parsed.addresses] == want
    assert parsed.vlans == built["vlan"] == [20]


def test_replay_bundle_lands_in_replays_not_investigations(tmp_path: Path):
    """--replay emits {alert_es_id, investigation, events} into replays[] (the
    exact shape soc_ai.demo.replay.find_replay consumes, triage_report included
    so the recorder lands the verdict) plus the alert doc into alerts[] — and
    keeps the bundle OUT of investigations[] so the queue shows the alert as
    not-yet-investigated for the click."""
    inv = _write_bundle(tmp_path / "inv-bundle", "alert-inv-1", "clean", with_alert=True)
    rep = _write_bundle(tmp_path / "replay-bundle", "alert-replay-1", "clean", with_alert=True)
    out = tmp_path / "out.json"
    build([inv], None, out, replay_dirs=[rep])
    data = json.loads(out.read_text())

    assert [r["alert_es_id"] for r in data["replays"]] == ["alert-replay-1"]
    replay = data["replays"][0]
    assert replay["investigation"]["verdict"] == "false_positive"
    assert "events" not in replay["investigation"]  # events live at the top level
    assert "triage_report" in [e["kind"] for e in replay["events"]]

    assert [r["alert_es_id"] for r in data["investigations"]] == ["alert-inv-1"]
    # Both alerts sit in the queue; the replay one has no investigation row.
    assert sorted(a["_id"] for a in data["alerts"]) == ["alert-inv-1", "alert-replay-1"]


def test_replay_bundle_without_alert_context_fails_loudly(tmp_path: Path):
    """A replay nobody can click (no alert doc for the queue) is a curation
    error — the build must refuse and name the bundle."""
    rep = _write_bundle(tmp_path / "replay-bundle", "alert-replay-2", "clean")
    with pytest.raises(SystemExit, match=r"replay-bundle.*no enriched alert context"):
        build([], None, tmp_path / "out.json", replay_dirs=[rep])
    assert not (tmp_path / "out.json").exists()


def test_duplicate_id_check_spans_bundles_and_replays(tmp_path: Path):
    """The same alert passed via --bundles AND --replay would seed a completed
    investigation for an alert the queue also offers as click-to-investigate —
    the build must exit naming both bundles."""
    inv = _write_bundle(tmp_path / "inv-bundle", "same-alert-2", "clean", with_alert=True)
    rep = _write_bundle(tmp_path / "replay-bundle", "same-alert-2", "clean", with_alert=True)
    with pytest.raises(SystemExit, match=r"duplicate investigation id.*inv-bundle.*replay-bundle"):
        build([inv], None, tmp_path / "out.json", replay_dirs=[rep])
    assert not (tmp_path / "out.json").exists()


def test_poisoned_replay_build_fails_and_names_the_record(tmp_path: Path):
    """The leak gates cover replays[] content exactly like investigations[]:
    a mirror-pattern needle inside a replay bundle aborts the build, names the
    replay record, and writes nothing."""
    needle = "".join(["daed", "elus"])  # fragment-assembled lab hostname
    rep = _write_bundle(
        tmp_path / "poisoned-replay",
        "poisoned-replay-1",
        f"host talked to {needle} overnight",
        with_alert=True,
    )
    out = tmp_path / "out.json"
    with pytest.raises(
        SystemExit, match=r"LEAK GATE FAILED.*replays\[0\] \(id=poisoned-replay-1\)"
    ):
        build([], None, out, replay_dirs=[rep])
    assert not out.exists()


def test_hunts_and_chats_files_flow_into_fixtures(tmp_path: Path):
    """--hunts-file rows land in fixtures['hunts'] and --chats-file threads in
    fixtures['chats'], driven through the real argparse/main path (a build with
    no bundles/replay/db is valid when authored files are supplied)."""
    import subprocess
    import sys

    hunts = [
        {
            "id": "01DEMOHUNT000000000000TST1",
            "objective": "o",
            "kind": "chat",
            "status": "complete",
            "narrative": "HOST_02 clean",
            "report": {"findings": [], "narrative": "HOST_02 clean", "confidence": 0.8},
            "started_by": "demo",
            "created_at": "2026-07-01T00:00:00Z",
            "finished_at": "2026-07-01T00:05:00Z",
            "events": [{"kind": "hunt_started", "sequence": 0, "payload": {}}],
        }
    ]
    chats = [
        {
            "target": "investigation",
            "id": "inv-x",
            "messages": [
                {"role": "user", "content": "q"},
                {"role": "assistant", "content": "recorded demo answer"},
            ],
        }
    ]
    hf = tmp_path / "h.json"
    hf.write_text(json.dumps(hunts))
    cf = tmp_path / "c.json"
    cf.write_text(json.dumps(chats))
    out = tmp_path / "fx.json"
    r = subprocess.run(
        [
            sys.executable,
            str(REPO / "scripts/demo/build_fixtures.py"),
            "--hunts-file",
            str(hf),
            "--chats-file",
            str(cf),
            "--out",
            str(out),
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    data = json.loads(out.read_text())
    assert any(h["id"] == "01DEMOHUNT000000000000TST1" for h in data["hunts"])
    assert any(c["id"] == "inv-x" for c in data["chats"])


def test_authored_hunt_leaks_are_caught(tmp_path: Path):
    """The leak gates cover the hunts[] section: a lab identifier inside an
    authored hunt aborts the build (via build() directly, so the SystemExit is
    observable) and names the hunts record."""
    needle = "".join(["daed", "elus"])  # fragment-assembled lab hostname
    hunts = [
        {
            "id": "01DEMOHUNT00000000000LEAK1",
            "objective": "o",
            "kind": "chat",
            "status": "complete",
            "narrative": f"host talked to {needle} overnight",
            "report": {"findings": [], "narrative": "x", "confidence": 0.5},
            "started_by": "demo",
            "created_at": "2026-07-01T00:00:00Z",
            "finished_at": "2026-07-01T00:05:00Z",
            "events": [{"kind": "hunt_started", "sequence": 0, "payload": {}}],
        }
    ]
    hf = tmp_path / "h.json"
    hf.write_text(json.dumps(hunts))
    out = tmp_path / "out.json"
    with pytest.raises(
        SystemExit, match=r"LEAK GATE FAILED.*hunts\[0\] \(id=01DEMOHUNT00000000000LEAK1\)"
    ):
        build([], None, out, hunts_file=hf)
    assert not out.exists()


def test_malformed_bundle_failure_names_the_bundle(tmp_path: Path):
    """A broken bundle in a multi-bundle run must be attributed to its path."""
    good = _write_bundle(tmp_path / "good-bundle", "alert-ok-1", "clean")
    bad = tmp_path / "bad-bundle"
    bad.mkdir()
    (bad / "meta.json").write_text("{not json")
    (bad / "events.jsonl").write_text("")
    with pytest.raises(SystemExit, match=r"bad-bundle.*JSONDecodeError"):
        build([good, bad], None, tmp_path / "out.json")
    assert not (tmp_path / "out.json").exists()


def _gate(*args: str) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "scripts/demo/data_gate.py", *args]
    return subprocess.run(command, cwd=REPO, capture_output=True, text=True, check=False)


def test_the_command_of_the_gate_reads_each_file_and_finds_no_problem():
    """A direct call of the gate read no file and gave exit 0."""
    done = _gate()
    data, programs = len(data_gate.data_files()), len(data_gate.program_files())
    assert data > 4 and programs > 20
    assert done.stdout == f"{data} data files, {programs} programs, 0 problems\n", done.stderr
    assert done.returncode == 0


@pytest.mark.parametrize("name", ["planted.json", "planted.py"])
def test_the_command_of_the_gate_gives_exit_1_for_a_planted_value(tmp_path: Path, name: str):
    folder = tmp_path / "soc_ai/demo"
    folder.mkdir(parents=True)
    (folder / "clean.json").write_text('{"ip": "203.0.113.7"}')
    (folder / "clean.py").write_text('IP = "203.0.113.7"\n')
    clean = _gate("--root", str(tmp_path))
    assert (clean.returncode, clean.stdout) == (0, "1 data files, 1 programs, 0 problems\n")

    # Assembled from fragments, so this file holds no public address itself.
    (folder / name).write_text(f'IP = "{".".join(["8", "8", "4", "4"])}"\n')
    planted = _gate("--root", str(tmp_path))
    assert planted.returncode == 1
    assert "1 problems" in planted.stdout
    assert f"soc_ai/demo/{name}: public address" in planted.stderr


def test_the_command_of_the_gate_gives_exit_1_for_a_tree_with_no_file(tmp_path: Path):
    assert _gate("--root", str(tmp_path)).returncode == 1
