"""The decoder of the leak gates reads the values that base64 or hex hides.

The recorded alerts of the demo held captured frames as base64. The gates read
plain text only, so the addresses, the MAC addresses and a DNS name inside the
frames passed. ``scripts/encoded_leaks.py`` decodes each base64 value now.

This module ships, so its pattern is an invented one. The tests with the real
patterns are in ``test_publish_leak_gate.py`` and ``test_demo_leak_gate.py``.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import struct
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from scripts.demo import frames
from scripts.encoded_leaks import parse_frame, question_name, scan_text

from tests.frame_builder import DOC_MAC_A, b64, dns_query, sum16, udp_frame

REPO = Path(__file__).resolve().parents[1]
# An invented hard-fail pattern, and an address that it matches.
PATTERN = r"10\.77\.77\."
BAD_ADDRESS = "10.77.77.5"
MARKER = "MARKER-7F3A"
# An invented VLAN number that is no number of the demo data.
FOREIGN_VLAN = 1234
PRIVATE_NAME = ".".join(["nas", "la" + "n"])


def _scan(value: bytes | str) -> list[str]:
    encoded = value if isinstance(value, str) else b64(value)
    return scan_text(json.dumps({"packet": encoded}), [PATTERN, MARKER])


@pytest.mark.parametrize("vlan", [None, 20])
def test_a_clean_frame_passes(vlan: int | None) -> None:
    assert _scan(udp_frame(vlan=vlan)) == []


@pytest.mark.parametrize("vlan", [None, 20])
@pytest.mark.parametrize("end", ["src", "dst"])
def test_an_address_of_a_hard_fail_pattern_in_a_frame_fails(vlan: int | None, end: str) -> None:
    found = _scan(udp_frame(**{end: BAD_ADDRESS}, vlan=vlan))
    assert any("a header address matches" in f for f in found)


@pytest.mark.parametrize("address", ["10.1.2.3", "192.168.7.7", "9.9.9.9"])
def test_an_address_outside_the_demo_ranges_in_a_frame_fails(address: str) -> None:
    assert any("outside the ranges" in f for f in _scan(udp_frame(dst=address)))


@pytest.mark.parametrize("end", ["src_mac", "dst_mac"])
def test_a_mac_address_outside_the_documentation_range_fails(end: str) -> None:
    found = _scan(udp_frame(**{end: "3c:22:fb:01:02:03"}))
    assert found == ["line 1: base64 value, frame: a MAC address outside the documentation range"]


def test_a_vlan_number_outside_the_demo_numbers_fails() -> None:
    wanted = ["line 1: base64 value, frame: a VLAN number outside the numbers of the demo data"]
    assert _scan(udp_frame(vlan=FOREIGN_VLAN)) == wanted
    # The priority bits of a tag are no part of the number.
    assert _scan(udp_frame(vlan=0xE000 | FOREIGN_VLAN)) == wanted
    assert _scan(udp_frame(vlan=0xE000 | 10)) == []


def test_a_foreign_vlan_number_in_the_inner_tag_fails() -> None:
    for inner, count in ((FOREIGN_VLAN, 1), (10, 0)):
        frame = udp_frame()
        frame = frame[:16] + struct.pack("!HH", 0x8100, inner) + frame[16:]
        assert len(_scan(frame)) == count


def test_a_dns_name_of_a_private_domain_in_a_frame_fails() -> None:
    assert any("private domain" in f for f in _scan(udp_frame(name=PRIVATE_NAME)))


def test_a_dns_name_with_one_label_fails_and_a_sample_label_passes() -> None:
    assert any("one label" in f for f in _scan(udp_frame(name="fileserver")))
    assert _scan(udp_frame(name="HOST_03")) == []


def test_an_http_host_of_a_private_domain_in_a_frame_fails() -> None:
    request = f"GET / HTTP/1.1\r\nHost: {PRIVATE_NAME}\r\n\r\n".encode()
    assert any("private domain" in f for f in _scan(udp_frame(payload=request, dport=80)))


def test_a_dns_message_with_no_frame_fails_on_its_name_and_on_its_answer() -> None:
    """The field ``payload`` of Suricata holds the datagram content alone."""
    assert any("private domain" in f for f in _scan(dns_query("printer." + PRIVATE_NAME)))
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + ipaddress.ip_address(BAD_ADDRESS).packed
    found = _scan(dns_query("www.example.com") + answer)
    assert any("a header address matches" in f for f in found)


def test_an_ip_header_with_no_ethernet_header_fails() -> None:
    raw = udp_frame(src=BAD_ADDRESS, vlan=None)[14:]
    assert any("a header address matches" in f for f in _scan(raw))


def test_an_ipv6_header_fails_on_a_mapped_address_and_on_an_undocumented_one() -> None:
    macs = bytes.fromhex("00005e00530a00005e00530b")
    head = macs + b"\x86\xdd" + struct.pack("!IHBB", 0x60000000, 0, 59, 64)
    good = ipaddress.ip_address("2001:db8::1").packed
    mapped = ipaddress.ip_address(f"::ffff:{BAD_ADDRESS}").packed
    assert _scan(head + good + good) == []
    assert any("a header address matches" in f for f in _scan(head + mapped + good))
    other = ipaddress.ip_address("fd00::1").packed
    assert any("outside the ranges" in f for f in _scan(head + other + good))


def test_an_arp_frame_fails_on_the_address_and_the_mac_address_inside() -> None:
    doc = bytes.fromhex(DOC_MAC_A.replace(":", ""))
    other = bytes.fromhex("3c22fb010203")
    good = ipaddress.ip_address("10.20.0.10").packed
    bad = ipaddress.ip_address(BAD_ADDRESS).packed
    head = doc + doc + b"\x08\x06" + b"\x00\x01\x08\x00\x06\x04\x00\x01"
    assert _scan(head + doc + good + doc + good) == []
    found = _scan(head + other + bad + doc + good)
    assert any("MAC address" in f for f in found)
    assert any("outside the ranges" in f for f in found)


@pytest.mark.parametrize(
    "value",
    [
        b64(f"a note with {MARKER} in it".encode()),
        b64(f"a note with {MARKER} in it".encode("utf-16-le")),
        b64(b64(f"a note with {MARKER} in it".encode()).encode()),
        "data/" + b64(f"a note with {MARKER} in it".encode()),
        base64.urlsafe_b64encode(f"??>>~~ {MARKER} ~~~~~~~~".encode()).decode(),
    ],
    ids=["text", "utf-16", "two-times", "after-a-path", "url-safe"],
)
def test_a_pattern_in_decoded_text_fails(value: str) -> None:
    assert any("the decoded text matches" in f for f in _scan(value))


@pytest.mark.parametrize("joint", ["\n", '"\n    "', "\\n"], ids=["wrapped", "literals", "escaped"])
def test_a_value_on_more_than_one_line_is_one_value(joint: str) -> None:
    value = b64(udp_frame(src=BAD_ADDRESS))
    text = joint.join(value[i : i + 28] for i in range(0, len(value), 28))
    assert any("a header address matches" in f for f in scan_text(text, [PATTERN]))


def _array(parts: list[str]) -> str:
    return json.dumps({"packet": parts}, indent=2)


def _keys(parts: list[str]) -> str:
    return json.dumps({f"packet_{i}": part for i, part in enumerate(parts)})


def _keys_and_numbers(parts: list[str]) -> str:
    return json.dumps([{"part": i, "size": None, "data": p} for i, p in enumerate(parts)])


def _json_in_json(parts: list[str]) -> str:
    return json.dumps({"message": json.dumps({"message": _keys(parts)})})


def _python(parts: list[str]) -> str:
    return "FRAME = " + " + ".join(f"b'{part}'" for part in parts)


def _yaml(parts: list[str]) -> str:
    return "packet:\n" + "".join(f"  - {part}\n" for part in parts)


SPLIT_FORMS = [_array, _keys, _keys_and_numbers, _json_in_json, _python]


@pytest.mark.parametrize("write", SPLIT_FORMS)
@pytest.mark.parametrize("encode", [b64, bytes.hex], ids=["base64", "hex"])
def test_a_frame_in_two_values_fails_at_each_split_point(
    write: Callable[[list[str]], str], encode: Callable[[bytes], str]
) -> None:
    bad, good = encode(udp_frame(src=BAD_ADDRESS)), encode(udp_frame())
    for i in range(1, len(bad)):
        found = scan_text(write([bad[:i], bad[i:]]), [PATTERN])
        assert any("a header address matches" in f for f in found), f"split at {i}"
    assert scan_text(write([good[:38], good[38:]]), [PATTERN]) == []


@pytest.mark.parametrize("write", [*SPLIT_FORMS, _yaml])
def test_a_frame_in_many_short_values_fails(write: Callable[[list[str]], str]) -> None:
    for frame, wanted in ((udp_frame(src=BAD_ADDRESS), True), (udp_frame(), False)):
        value = b64(frame)
        parts = [value[i : i + 12] for i in range(0, len(value), 12)]
        found = scan_text(write(parts), [PATTERN])
        assert any("a header address matches" in f for f in found) is wanted
        assert bool(found) is wanted


def _hex_dump(data: bytes, offset: str = "{:04x}  ", group: int = 1) -> str:
    """The lines of a hex dump with the readable column."""
    lines = []
    for i in range(0, len(data), 16):
        row = data[i : i + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(offset.format(i) + row.hex(" ", group).ljust(48) + "  " + text)
    return "\n".join(lines)


HEX_FORMS: dict[str, Callable[[bytes], str]] = {
    "plain": bytes.hex,
    "upper": lambda d: d.hex().upper(),
    "prefix": lambda d: "0x" + d.hex(),
    "after-a-hex-digit": lambda d: "a" + d.hex(),
    "colons": lambda d: d.hex(":"),
    "spaces": lambda d: d.hex(" "),
    "groups": lambda d: d.hex(" ", 2),
    "wrapped": lambda d: "\n".join(d.hex()[i : i + 60] for i in range(0, len(d) * 2, 60)),
    "c-array": lambda d: ", ".join(f"0x{b:02x}" for b in d),
    "string-escapes": lambda d: "".join(f"\\x{b:02x}" for b in d),
    "dump": _hex_dump,
    "xxd": lambda d: _hex_dump(d, "{:08x}: ", 2),
    "tcpdump": lambda d: _hex_dump(d, "\t0x{:04x}:  ", 2),
}


@pytest.mark.parametrize("write", HEX_FORMS.values(), ids=HEX_FORMS)
def test_a_frame_in_hex_fails(write: Callable[[bytes], str]) -> None:
    """The tool decode_payload accepts hex, so a recorded run can hold hex."""
    found = scan_text(write(udp_frame(src=BAD_ADDRESS)), [PATTERN])
    assert any(": hex value, a header address matches" in f for f in found)
    found = scan_text(write(udp_frame(src_mac="3c:22:fb:01:02:03")), [PATTERN])
    assert any("MAC address outside" in f for f in found)
    found = scan_text(write(udp_frame(name=PRIVATE_NAME)), [PATTERN])
    assert any("private domain" in f for f in found)
    assert scan_text(write(udp_frame()), [PATTERN]) == []


def test_a_hex_value_in_base64_fails() -> None:
    assert _scan(b64(udp_frame(src=BAD_ADDRESS).hex().encode()))
    assert _scan(b64(udp_frame().hex().encode())) == []


@pytest.mark.parametrize("text", ["zebra", "10.77.77.5", "db.zebra.io"])
@pytest.mark.parametrize("encode", [b64, bytes.hex], ids=["base64", "hex"])
def test_a_short_value_fails(text: str, encode: Callable[[bytes], str]) -> None:
    """The shortest text of a hard-fail pattern has 5 characters."""
    for value in (encode(text.encode()), encode(text.encode()).rstrip("=")):
        found = scan_text(json.dumps({"payload": value}), [PATTERN, "zebra"])
        assert any("the decoded text matches" in f for f in found)
    clean = json.dumps({"payload": encode(b"db.example.com")})
    assert scan_text(clean, [PATTERN, "zebra"]) == []


def test_a_value_with_escaped_slashes_is_one_value() -> None:
    value = b64(udp_frame(src=BAD_ADDRESS, name="a.example.com") + b"\xff\xff\xff" * 4)
    assert "/" in value
    found = _scan(value.replace("/", "\\/"))
    assert any("matches" in f for f in found)


def test_a_finding_names_each_line_and_does_not_print_the_value() -> None:
    value = b64(udp_frame(src=BAD_ADDRESS))
    found = scan_text(f"clean\n{value}\nclean\n{value}\n", [r"77\.77"])
    assert {f.split(":")[0] for f in found} == {"line 2", "line 4"}
    assert not any(BAD_ADDRESS in f or value in f for f in found)


def _command(*paths: Path, script: Path) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(REPO / "scripts/encoded_leaks.py")]
    command += ["--patterns-from", str(script), *map(str, paths)]
    return subprocess.run(command, capture_output=True, text=True, check=False)


def test_the_command_fails_on_a_planted_frame_and_passes_a_clean_tree(tmp_path: Path) -> None:
    script = tmp_path / "patterns.sh"
    script.write_text(f"grep -e '{PATTERN}'\n")
    tree = tmp_path / "tree"
    (tree / "sub").mkdir(parents=True)
    page = tree / "sub" / "alert.json"
    page.write_text(b64(udp_frame()))
    assert _command(tree, script=script).returncode == 0
    page.write_text(b64(udp_frame(src=BAD_ADDRESS)))
    result = _command(tree, script=script)
    assert result.returncode == 1
    assert "alert.json: line 1" in result.stdout


def test_the_command_fails_when_it_can_check_nothing(tmp_path: Path) -> None:
    """A scan with no pattern, no file or a wrong path must not read as clean."""
    script = tmp_path / "patterns.sh"
    script.write_text(f"grep -e '{PATTERN}'\n")
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _command(empty, script=script).returncode == 2
    assert _command(tmp_path / "absent", script=script).returncode == 2
    script.write_text("echo no pattern\n")
    assert _command(script, script=script).returncode == 2


# --- the rewrite of a captured frame (scripts/demo/frames.py) -----------------


def _alert(frame: bytes) -> str:
    message = {"community_id": frames.community_id(frame), "packet": b64(frame)}
    return json.dumps({"message": json.dumps(message)})


def _captured(ttl: int) -> bytes:
    return udp_frame(
        BAD_ADDRESS,
        "10.77.77.9",
        src_mac="3c:22:fb:01:02:03",
        dst_mac="3c:22:fb:04:05:06",
        name=PRIVATE_NAME,
        vlan=FOREIGN_VLAN,
        ttl=ttl,
    )


@pytest.mark.parametrize(("ttl", "from_router"), [(64, False), (63, True)])
def test_the_rewrite_replaces_each_value_that_names_a_machine(ttl: int, from_router: bool) -> None:
    labels = {BAD_ADDRESS: "IP_07", "10.77.77.9": "IP_02"}
    text = frames.placeholder_frames(_alert(_captured(ttl)), labels, lambda _: "HOST_03")
    assert scan_text(text, [PATTERN]) == []
    text = frames.story_frames(
        text,
        {"IP_07": "10.20.10.21", "IP_02": "10.20.0.10"},
        {"HOST_03": "lb.demo.example.com"},
        {"10.20.10.21": "00:00:5e:00:53:91", "10.20.0.10": "00:00:5e:00:53:10"},
    )
    message = json.loads(json.loads(text)["message"])
    data = base64.b64decode(message["packet"])
    frame = parse_frame(data)
    assert frame is not None and frame.l4 is not None
    assert [str(a) for a in frame.addresses] == ["10.20.10.21", "10.20.0.10"]
    assert question_name(data, frame) == "lb.demo.example.com"
    assert frame.vlans == [20]
    assert [m[-1] for m in frame.macs] == ([0x10, 0xFE] if from_router else [0xFE, 0x91])
    # An independent build of the same query gives the same network bytes.
    want = udp_frame("10.20.10.21", "10.20.0.10", name="lb.demo.example.com", ttl=ttl)
    assert data[12:] == want[12:]
    assert sum16(data[frame.l3 : frame.l4]) == 0xFFFF
    assert message["community_id"] == frames.community_id(want)


def test_the_capture_gives_each_vlan_number_a_demo_number() -> None:
    """The frame and each readable form of the field get the same number."""
    labels = {"10.20.10.21": "IP_07", "10.20.0.10": "IP_02"}

    def _record(high: int, low: int) -> dict[str, object]:
        return {
            "message": json.dumps({"vlan": [high], "packet": b64(udp_frame(vlan=high))}),
            "inner": json.dumps({"message": json.dumps({"vlan": low, "vlan_note": "none"})}),
            "network": {"vlan": {"name": "x", "id": str(low)}},
            "network.vlan.id": [str(high), low],
            "port": high,
        }

    text = frames.placeholder_frames(json.dumps(_record(FOREIGN_VLAN, 1233)), labels, str)
    out = json.loads(text)
    message = json.loads(out["message"])
    frame = parse_frame(base64.b64decode(message.pop("packet")))
    assert frame is not None and frame.vlans == [20]
    assert message == {"vlan": [20]}
    want = _record(20, 10) | {"port": FOREIGN_VLAN}
    assert {k: v for k, v in out.items() if k != "message"} == {
        k: v for k, v in want.items() if k != "message"
    }


def test_the_capture_reads_a_vlan_number_that_only_a_frame_holds() -> None:
    labels = {"10.20.10.21": "IP_07", "10.20.0.10": "IP_02"}
    text = json.dumps({"packet": b64(udp_frame(vlan=0xE000 | FOREIGN_VLAN))})
    data = base64.b64decode(json.loads(frames.placeholder_frames(text, labels, str))["packet"])
    assert data[12:16] == struct.pack("!HH", 0x8100, 0xE000 | 20)


@pytest.mark.parametrize(
    "frame",
    [
        udp_frame(payload=dns_query("www.example.com", flags=0x8180)),
        udp_frame(payload=dns_query("www.example.com") + b"extra"),
        udp_frame(payload=b"GET / HTTP/1.1\r\n\r\n", dport=80),
        udp_frame(src="10.77.77.200"),
        b"no frame at all, but some bytes",
    ],
    ids=["response", "more-bytes", "no-dns", "no-label", "no-frame"],
)
def test_a_frame_that_the_rewrite_cannot_read_loses_its_value(frame: bytes) -> None:
    labels = {"10.20.10.21": "IP_07", "10.20.0.10": "IP_02"}
    text = json.dumps({"packet": b64(frame), "packet_info": {"linktype": 1}})
    out = frames.placeholder_frames(text, labels, lambda name: name)
    assert json.loads(out) == {"packet": "", "packet_info": {"linktype": 1}}


def test_the_bytes_after_the_datagram_do_not_stay() -> None:
    """A short frame has padding, and the padding of an old driver holds memory."""
    labels = {"10.20.10.21": "IP_07", "10.20.0.10": "IP_02"}
    text = json.dumps({"packet": b64(udp_frame() + MARKER.encode())})
    out = json.loads(frames.placeholder_frames(text, labels, lambda name: name))
    assert MARKER.encode() not in base64.b64decode(out["packet"])


def test_the_community_id_agrees_with_the_published_example() -> None:
    """The UDP example of the community id specification."""
    head = struct.pack("!HHHH", 54585, 53, 8, 0)
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 28, 0, 0, 64, 17, 0)
    ends = b"".join(ipaddress.ip_address(a).packed for a in ("192.168.1.52", "8.8.8.8"))
    frame = bytes(12) + b"\x08\x00" + ip + ends + head
    assert frames.community_id(frame) == "1:d/FP5EW3wiY1vCndhwleRRKHowQ="
