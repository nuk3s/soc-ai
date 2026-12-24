#!/usr/bin/env python3
"""Find lab data that a base64 value or a hex value hides from the plain-text leak gates.

A Suricata alert holds the matched packet as base64. The recorded demo alerts
kept such frames, and the leak gates read plain text only, so the addresses
inside the frames passed. This module is the one decoder of the gates. The
mirror build script and the publish script run it as a command. The demo
builders and the tests import it.

It decodes each base64 run of 7 characters or more, and each hex run of 5 bytes
or more. Five bytes is the length of the shortest text that a pattern matches.
A hex run can have separators, ``0x`` or ``\\x`` before each byte, or the offsets
of a hex dump. One value can also stand in more than one part: on lines that
follow each other, in the items of a list, or under keys that follow each
other. A number or a key between two parts does not hide the value. A string
that is not base64 between two parts ends the value.

To each decoded value it applies:

* the hard-fail patterns to the decoded bytes as text. A byte that is not
  printable reads as a dot, so a DNS name in wire format reads as a name.
* the hard-fail patterns to the addresses of each IPv4 header, IPv6 header and
  DNS address answer in the decoded bytes.
* a refusal of each wire-format DNS name below a private domain.
* for an Ethernet frame: a refusal of each address outside ``DEMO_NETWORKS``,
  of each MAC address outside the documentation range of RFC 7042, of each VLAN
  number outside ``DEMO_VLANS``, and of each private or single-label DNS name.

The hard-fail patterns come from ``scripts/build-public-mirror.sh``. No lab
value stands in this file, because this file ships in the public tree.

A finding names the line and the type of the value, and it does not print the
value. The module uses the standard library alone, because the shell scripts
run it with the system Python.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import os
import re
import struct
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

# The addresses that a frame of the demo data may hold: the network of the demo
# story, and the documentation ranges of RFC 5737 and RFC 3849.
DEMO_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.20.0.0/16",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "2001:db8::/32",
    )
)
# 00:00:5E:00:53:00 to 00:00:5E:00:53:FF, the documentation range of RFC 7042.
DOC_MAC_PREFIX = bytes.fromhex("00005e0053")
# The VLAN numbers of the demo data. Both are invented.
DEMO_VLANS = (10, 20)

# The top-level names that only a private network resolves.
_PRIVATE_TLDS = r"(?:lan|local|localdomain|home|internal|intranet|corp|private|home\.arpa)"
_PRIVATE_NAME = re.compile(rf"\.{_PRIVATE_TLDS}$", re.IGNORECASE)
_PRIVATE_NAME_IN_TEXT = re.compile(rf"[\w-]+\.{_PRIVATE_TLDS}(?![\w.-]*\w)", re.IGNORECASE)
# The label that the recorded runs hold in the place of a host name.
_SAMPLE_LABEL = re.compile(r"HOST_\d+")

# 5 bytes in base64 without the padding. The shortest text of a hard-fail
# pattern has 5 characters.
MIN_BYTES = 5
MIN_RUN = 7
_RUN = re.compile(rf"[A-Za-z0-9+/_-]{{{MIN_RUN},}}")
# One value on more than one line: wrapped base64, a list with one item on each
# line, or adjacent string literals.
_JOINT = r"[\"']?[ \t]*(?:\r?\n|\\n)[ \t]*(?:- +)?(?:[bru]*[\"'])?"
# The lookbehind keeps the time linear for a long value on one line.
_WRAPPED = re.compile(
    rf"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{{4,}}(?:{_JOINT}[A-Za-z0-9+/_-]{{4,}})+"
)
_WRAP_JOINT = re.compile(_JOINT)
_NOT_BASE64 = re.compile(r"[^A-Za-z0-9+/]+")
# A string literal of base64 characters alone. JSON inside a JSON string has a
# backslash before each quote. The last group marks a key.
_PART = re.compile(r"([\"'])([A-Za-z0-9+/_-]+)=*\\*\1(\s*:)?")

_HEX = re.compile(rf"[0-9a-fA-F]{{{2 * MIN_BYTES},}}")
_HEX_BYTE = r"(?:0x|\\+x)?[0-9a-fA-F]{2}"
_HEX_BYTES = re.compile(
    rf"{_HEX_BYTE}(?:(?:[\s,:|\"'-]|\\+[nrt]){{0,16}}{_HEX_BYTE}){{{MIN_BYTES - 1},}}"
)
_HEX_JOINT = re.compile(r"0x|[^0-9a-fA-F]")
# Lines of a hex dump: an offset, up to 16 bytes, and the readable column.
_DUMP_LINE = r"^[ \t]*(?:0x)?[0-9a-fA-F]{4,8}:?[ \t]+((?:[0-9a-fA-F]{2}[ \t]{0,2}){1,16})"
_DUMP = re.compile(rf"(?:{_DUMP_LINE}.*\n?)+", re.MULTILINE)
_DUMP_BYTES = re.compile(_DUMP_LINE, re.MULTILINE)
_MAX_NESTING = 2

_VLAN_TYPES = (0x8100, 0x88A8, 0x9100)
_IPV4, _ARP, _IPV6 = 0x0800, 0x0806, 0x86DD
_DNS_PORTS = frozenset({53, 5353, 5355})
# A DNS answer of type A or AAAA: type, class IN (with or without cache-flush),
# time to live, length, address.
_DNS_A = re.compile(rb"(?=\x00\x01[\x00\x80]\x01.{4}\x00\x04(.{4}))", re.DOTALL)
_DNS_AAAA = re.compile(rb"(?=\x00\x1c[\x00\x80]\x01.{4}\x00\x10(.{16}))", re.DOTALL)

Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def parse_patterns(script: str) -> list[str]:
    """The ``grep -e '...'`` patterns of the mirror build script."""
    return re.findall(r"-e '([^']+)'", script)


@dataclass
class Frame:
    """The parts of an Ethernet frame that name a machine."""

    macs: list[bytes]
    vlans: list[int]
    ethertype: int
    l3: int  # the offset of the network header
    addresses: list[Address] = field(default_factory=list)
    protocol: int | None = None
    l4: int | None = None  # the offset of the transport header


def parse_frame(data: bytes) -> Frame | None:
    """The Ethernet frame in *data*, or None when *data* is no IPv4, IPv6 or ARP frame."""
    if len(data) < 14:
        return None
    offset, vlans = 12, []
    ethertype = struct.unpack_from("!H", data, offset)[0]
    while ethertype in _VLAN_TYPES and len(data) >= offset + 6:
        tag, ethertype = struct.unpack_from("!HH", data, offset + 2)
        vlans.append(tag & 0x0FFF)
        offset += 4
    l3 = offset + 2
    frame = Frame([data[0:6], data[6:12]], vlans, ethertype, l3)
    body = data[l3:]
    if ethertype == _IPV4 and len(body) >= 20 and body[0] >> 4 == 4 and body[0] & 0x0F >= 5:
        frame.addresses = [ipaddress.ip_address(body[12:16]), ipaddress.ip_address(body[16:20])]
        frame.protocol, frame.l4 = body[9], l3 + (body[0] & 0x0F) * 4
        return frame
    if ethertype == _IPV6 and len(body) >= 40 and body[0] >> 4 == 6:
        frame.addresses = [ipaddress.ip_address(body[8:24]), ipaddress.ip_address(body[24:40])]
        frame.protocol, frame.l4 = body[6], l3 + 40
        return frame
    if ethertype == _ARP and len(body) >= 28 and body[:6] == b"\x00\x01\x08\x00\x06\x04":
        frame.macs += [body[8:14], body[18:24]]
        frame.addresses = [ipaddress.ip_address(body[14:18]), ipaddress.ip_address(body[24:28])]
        return frame
    return None


def _header_addresses(data: bytes) -> Iterator[Address]:
    """The addresses of each byte position that can hold an IPv4 or an IPv6 header."""
    for i in range(len(data) - 19):
        version = data[i] >> 4
        if version == 4 and data[i] & 0x0F >= 5:
            total = struct.unpack_from("!H", data, i + 2)[0]
            if total >= (data[i] & 0x0F) * 4:
                yield ipaddress.ip_address(data[i + 12 : i + 16])
                yield ipaddress.ip_address(data[i + 16 : i + 20])
        elif version == 6 and len(data) >= i + 40:
            yield ipaddress.ip_address(data[i + 8 : i + 24])
            yield ipaddress.ip_address(data[i + 24 : i + 40])


def _answer_addresses(data: bytes) -> list[Address]:
    found = [m.group(1) for rx in (_DNS_A, _DNS_AAAA) for m in rx.finditer(data)]
    return [ipaddress.ip_address(raw) for raw in found]


def _address_text(address: Address) -> str:
    """The address, and the IPv4 address that an IPv6 address can carry in its last bytes."""
    if isinstance(address, ipaddress.IPv6Address):
        return f"{address}\n{ipaddress.IPv4Address(address.packed[-4:])}"
    return str(address)


def _name_at(data: bytes, offset: int) -> str | None:
    """The wire-format DNS name at *offset*, or None. A compression pointer ends it."""
    labels: list[str] = []
    while offset < len(data):
        length = data[offset]
        if length == 0 or length >= 0xC0:
            return ".".join(labels) if labels else None
        raw = data[offset + 1 : offset + 1 + length]
        if length > 63 or len(raw) < length or not re.fullmatch(rb"[\w-]+", raw):
            return None
        labels.append(raw.decode("ascii"))
        offset += 1 + length
    return None


def question_name(data: bytes, frame: Frame) -> str | None:
    """The first question of a DNS message over UDP, or None."""
    if frame.protocol != 17 or frame.l4 is None or len(data) < frame.l4 + 20:
        return None
    if not _DNS_PORTS & set(struct.unpack_from("!HH", data, frame.l4)):
        return None
    return _name_at(data, frame.l4 + 20)


def _texts(data: bytes) -> list[str]:
    """The readable forms of *data*. The second form reads UTF-16 text."""
    forms = [data]
    if b"\x00" in data:
        forms.append(data.replace(b"\x00", b""))
    return ["".join(chr(b) if 32 <= b < 127 or b == 10 else "." for b in form) for form in forms]


def check_frame(data: bytes, frame: Frame) -> list[str]:
    """The values of a frame that the demo data must not hold."""
    problems = []
    if any(mac[:5] != DOC_MAC_PREFIX for mac in frame.macs):
        problems.append("frame: a MAC address outside the documentation range")
    if any(vlan not in DEMO_VLANS for vlan in frame.vlans):
        problems.append("frame: a VLAN number outside the numbers of the demo data")
    if any(
        not any(address in network for network in DEMO_NETWORKS)
        for address in [*frame.addresses, *_answer_addresses(data)]
    ):
        problems.append("frame: an address outside the ranges of the demo data")
    name = question_name(data, frame)
    if name is not None and "." not in name and not _SAMPLE_LABEL.fullmatch(name):
        problems.append("frame: a DNS name with one label")
    if any(_PRIVATE_NAME_IN_TEXT.search(text) for text in _texts(data)):
        problems.append("frame: a name of a private domain")
    return problems


def check_bytes(data: bytes, patterns: Iterable[re.Pattern[str]], nesting: int = 0) -> list[str]:
    """Each problem of one decoded value. Empty means clean."""
    problems: list[str] = []
    texts = _texts(data)
    addresses = [_address_text(a) for a in [*_header_addresses(data), *_answer_addresses(data)]]
    for pattern in patterns:
        if any(pattern.search(text) for text in texts):
            problems.append(f"the decoded text matches /{pattern.pattern}/")
        if any(pattern.search(address) for address in addresses):
            problems.append(f"a header address matches /{pattern.pattern}/")
    if any((name := _name_at(data, i)) and _PRIVATE_NAME.search(name) for i in range(len(data))):
        problems.append("a DNS name of a private domain")
    frame = parse_frame(data)
    if frame is not None:
        problems += check_frame(data, frame)
    if nesting < _MAX_NESTING:
        for text in texts:
            for *_, encoding, raw in encoded_runs(text):
                problems += _check_run(encoding, raw, patterns, nesting + 1)
    return list(dict.fromkeys(problems))


def _split_values(text: str) -> Iterator[tuple[int, int, str]]:
    """(start, end, value) of the string literals that follow each other, as one value.

    A key does not count. A string that is not base64 ends the value.
    """
    start, end, parts = 0, 0, []
    for match in _PART.finditer(text):
        if re.search("[\"']", text[end : match.start()]):
            if len(parts) > 1:
                yield start, end, "".join(parts)
            parts = []
        end = match.end()
        if match.group(3) is None:
            start = start if parts else match.start(2)
            parts.append(match.group(2))
    if len(parts) > 1:
        yield start, end, "".join(parts)


def _base64_bytes(raw: str) -> Iterator[bytes]:
    """The bytes of a base64 run at each of the 4 alignments.

    A run can start with characters that are not a part of the value, for
    example a path. The value then starts at another alignment.
    """
    # Each spelling of the alphabet, because "-" and "_" can also end a value.
    for run in {raw.replace("-", "+").replace("_", "/"), *_NOT_BASE64.split(raw)}:
        for shift in range(4):
            part = run[shift:]
            part = part[:-1] if len(part) % 4 == 1 else part
            if len(part) >= MIN_RUN:
                yield base64.b64decode(part + "=" * (-len(part) % 4))


def _hex_bytes(raw: str) -> Iterator[bytes]:
    """The bytes of a hex run at each of the 2 alignments."""
    for shift in range(2):
        part = raw[shift:]
        yield bytes.fromhex(part[: len(part) // 2 * 2])


def encoded_runs(text: str) -> Iterator[tuple[int, int, str, str]]:
    """(start, end, encoding, characters) of each value of *text* that can hide bytes.

    The values of one part come first. A joined value can start at a word before
    the encoded part, so its start is less exact.
    """
    for m in _RUN.finditer(text):
        yield *m.span(), "base64", m.group(0)
    for rx in (_HEX, _HEX_BYTES):
        for m in rx.finditer(text):
            yield *m.span(), "hex", _HEX_JOINT.sub("", m.group(0))
    for m in _DUMP.finditer(text):
        lines = _DUMP_BYTES.findall(m.group(0))
        yield *m.span(), "hex", re.sub(r"\s", "", "".join(lines))
    for m in _WRAPPED.finditer(text):
        yield *m.span(), "base64", _WRAP_JOINT.sub("", m.group(0))
    for start, end, value in _split_values(text):
        yield start, end, "base64", value
        if _HEX.fullmatch(value):
            yield start, end, "hex", value


def decoded_values(text: str) -> Iterator[bytes]:
    """Each value that an encoded run of *text* can hold, for the other rules of a gate."""
    seen = set()
    for *_, encoding, raw in encoded_runs(text.replace("\\/", "/")):
        if (encoding, raw) not in seen:
            seen.add((encoding, raw))
            yield from _hex_bytes(raw) if encoding == "hex" else _base64_bytes(raw)


def _check_run(
    encoding: str, raw: str, patterns: Iterable[re.Pattern[str]], nesting: int = 0
) -> list[str]:
    decode = _hex_bytes if encoding == "hex" else _base64_bytes
    found = [p for data in decode(raw) for p in check_bytes(data, patterns, nesting)]
    return list(dict.fromkeys(found))


def scan_text(text: str, patterns: Iterable[str]) -> list[str]:
    """Each encoded problem of *text*, as ``line N: problem``. Empty means clean."""
    # JSON of some writers escapes the slash, which splits a run.
    text = text.replace("\\/", "/")
    compiled = [re.compile(p, re.MULTILINE) for p in patterns]
    found: list[str] = []
    places: set[int] = set()
    checked: dict[tuple[str, str], list[str]] = {}  # a value can stand in a file many times
    for start, end, encoding, raw in encoded_runs(text):
        key = (encoding, raw)
        if key not in checked:
            checked[key] = _check_run(encoding, raw, compiled)
        # A joined value adds nothing when one of its parts is a finding on its own.
        if checked[key] and not any(start < place < end for place in places):
            places.add(start)
            line = text.count("\n", 0, start) + 1
            found += [f"line {line}: {encoding} value, {problem}" for problem in checked[key]]
    return list(dict.fromkeys(found))


def scan_file(path: Path, patterns: Iterable[str]) -> list[str]:
    """``scan_text`` of one file. A binary file gives no finding, as in ``grep -I``."""
    raw = path.read_bytes()
    return [] if b"\x00" in raw else scan_text(raw.decode("utf-8", "replace"), patterns)


def _files(paths: Iterable[Path]) -> Iterator[Path]:
    for path in paths:
        if path.is_symlink() or path.is_file():
            if path.is_file() and not path.is_symlink():
                yield path
            continue
        for root, dirs, names in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d != ".git")
            for name in sorted(names):
                file = Path(root) / name
                if file.is_file() and not file.is_symlink():
                    yield file


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument(
        "--patterns-from", type=Path, required=True, help="the script that holds the leak patterns"
    )
    parser.add_argument("paths", nargs="+", type=Path, help="files or directories")
    args = parser.parse_args(argv)
    patterns = parse_patterns(args.patterns_from.read_text(encoding="utf-8"))
    missing = [str(p) for p in args.paths if not p.exists()]
    if not patterns or missing:
        print("ERROR: no leak pattern, or a path does not exist.", *missing, file=sys.stderr)
        return 2
    count = hits = 0
    for file in _files(args.paths):
        count += 1
        for problem in scan_file(file, patterns):
            hits += 1
            print(f"{file}: {problem}")
    if count == 0:
        print("ERROR: the scan read no file.", file=sys.stderr)
        return 2
    print(f"Read {count} files. Found {hits} encoded values to correct.", file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
