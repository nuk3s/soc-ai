"""Rewrite the captured frames of the demo alerts, so that each one agrees with its alert.

A Suricata alert holds its packet as base64 in the field ``packet``. The label
replacement of the demo builders reads text, so it does not reach the addresses
inside that value. This module does the same replacement on the frame:

* ``placeholder_frames`` runs at capture (``build_fixtures.py``). The machine
  of the label ``IP_07`` becomes ``192.0.2.7`` with the MAC address
  ``00:00:5e:00:53:07``, and a DNS name becomes its label, for example
  ``HOST_03``. Each VLAN number becomes a number of ``DEMO_VLANS``, in the frame
  and in the readable fields. ``recorded_runs.json`` holds this form.
* ``story_frames`` runs in ``build_story.py``. It gives each placeholder the
  machine that the story gives to its label. The VLAN number stays.

Both functions calculate the lengths and the checksums again.

The community id of a flow is a hash of its addresses, its protocol and its ports. A
person can try each address of a network, so the id of a recorded flow gives the real
addresses back. ``restate_flows`` gives each id of the text the value that the record
states after the replacement, and both functions call it. ``flow_problems`` is the check:
each id must be the id of a flow that the same data states.

A frame is a DNS query with one question over UDP and IPv4. ``rewrite`` returns
None for any other frame, because its content can name a machine in a place that
this module does not read. The value of ``packet`` is then empty.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import struct
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from scripts.encoded_leaks import DEMO_VLANS, DOC_MAC_PREFIX, parse_frame, question_name

# The router between a workstation and the DNS server. The story gives it no
# machine, so it keeps this address in both forms.
ROUTER_MAC = DOC_MAC_PREFIX + b"\xfe"
_PLACEHOLDER_NETWORK = "192.0.2."

# The start times to live of the common systems. A frame with one of them comes
# from its source machine. A lower value shows that a router sent the frame.
_FIRST_TTLS = frozenset({64, 128, 255})

# A `packet` field at any depth of JSON escaping.
_PACKET = re.compile(r'(\\*"packet\\*"\s*:\s*\\*")([A-Za-z0-9+/]+={0,2})(?=\\*")')
_LABEL = re.compile(r"(?:IP|HOST)_\d+")
# The number of a readable VLAN field at any depth of JSON escaping. The value is
# a number, a string, a list, or an object with the number in ``id``.
_VLAN = re.compile(
    r'(\\*"[\w.]*vlan[\w.]*\\*"\s*:\s*(?:\{[^{}]*?\\*"id\\*"\s*:\s*)?)'
    r'(\[[^\[\]{}]*\]|\\*"\d+\\*"|\d+)',
    re.IGNORECASE,
)

# The maker of a network card, at any depth of JSON escaping. It describes a real machine.
_MAKER = re.compile(r'(\\*"\w+_mac_oui\\*"\s*:\s*\\*")[^"\\]*')
_NO_MAKER = "unknown"
# The capture file of a record, with the comma before it or after it. Its name holds the
# path on the sensor and the start time of the capture. No page and no tool reads it.
_CAPTURE = r'\\*"[\w.]*capture_file\\*"\s*:\s*\\*"(?:[^"\\]|\\+/)*\\*"'
_CAPTURE_FILE = re.compile(rf"\s*,\s*{_CAPTURE}|{_CAPTURE}(?:\s*,\s*)?")

COMMUNITY_ID = re.compile(r"(?<![A-Za-z0-9+/])1:[A-Za-z0-9+/]{27}=")

_UDP = 17
_MORE_FRAGMENTS_AND_OFFSET = 0x3FFF


def checksum(data: bytes) -> int:
    """The internet checksum of RFC 1071."""
    data += b"\x00" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def wire_name(name: str) -> bytes:
    """A DNS name in wire format."""
    labels = [label.encode("ascii") for label in name.split(".")]
    if any(not 1 <= len(label) <= 63 for label in labels):
        raise ValueError("a DNS label has 1 to 63 characters")
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


_PROTOCOLS = {"icmp": 1, "tcp": 6, "udp": 17, "ipv6-icmp": 58, "icmp6": 58, "sctp": 132}
# The type of an ICMP message and the type of its answer. The hash takes them as the two
# ports. A message with no answer takes its type and its code, and it has one direction.
_ICMP_ANSWERS = {8: 0, 0: 8, 13: 14, 14: 13, 15: 16, 16: 15, 10: 9, 9: 10, 17: 18, 18: 17}
_ICMP6_ANSWERS = {128: 129, 129: 128, 133: 134, 134: 133, 135: 136, 136: 135}
_ICMP6_ANSWERS |= {130: 131, 131: 130, 139: 140, 140: 139, 144: 145, 145: 144}
# The services that a record with no protocol uses over UDP.
_UDP_PORTS = frozenset({53, 67, 68, 123, 137, 138, 5353, 5355})


def flow_id(source: str, sport: int, destination: str, dport: int, transport: str) -> str:
    """The community id (version 1, seed 0) of a flow. ICMP takes its type and its code."""
    protocol = _PROTOCOLS[transport.lower()]
    first = (ipaddress.ip_address(source).packed, sport)
    second = (ipaddress.ip_address(destination).packed, dport)
    swap = second < first
    if protocol in (1, 58):
        answer = (_ICMP_ANSWERS if protocol == 1 else _ICMP6_ANSWERS).get(sport)
        second = (second[0], dport if answer is None else answer)
        swap = answer is not None and second < first
    low, high = (second, first) if swap else (first, second)
    digest = hashlib.sha1(
        b"\x00\x00" + low[0] + high[0] + bytes([protocol, 0]) + struct.pack("!HH", low[1], high[1])
    ).digest()
    return "1:" + base64.b64encode(digest).decode()


def transport_of(*ports: int) -> str:
    """The protocol of a record that names none, from the ports of its flow."""
    return "udp" if _UDP_PORTS.intersection(ports) else "tcp"


def community_id(frame: bytes) -> str:
    """The community id of a UDP frame."""
    parsed = parse_frame(frame)
    if parsed is None or parsed.l4 is None or parsed.protocol != _UDP:
        raise ValueError("the frame holds no UDP datagram")
    sport, dport = struct.unpack_from("!HH", frame, parsed.l4)
    source, destination = (str(address) for address in parsed.addresses)
    return flow_id(source, sport, destination, dport, "udp")


@dataclass(frozen=True)
class Stated:
    """One place of a community id, and the flow that its record states there."""

    path: str
    id: str
    source: str | None = None
    sport: int | None = None
    destination: str | None = None
    dport: int | None = None
    transport: str | None = None

    @property
    def ends(self) -> frozenset[str]:
        return frozenset(end for end in (self.source, self.destination) if end)

    @property
    def flow(self) -> tuple[str, int, str, int] | None:
        """The ends with their ports. None when the record does not state the whole flow."""
        if not self.source or not self.destination or self.sport is None or self.dport is None:
            return None
        return self.source, self.sport, self.destination, self.dport

    def ids(self) -> set[str]:
        """The ids that the record allows: one for each protocol, when it names none."""
        if self.flow is None:
            return set()
        found = [self.transport] if self.transport else ["tcp", "udp"]
        return {flow_id(*self.flow, transport) for transport in found}


# The names of one value in a grid document, a flat alert, a Suricata message and a Zeek line.
_ID_KEYS = ("network.community_id", "network_community_id", "community_id")
_SOURCE_KEYS = ("source.ip", "source_ip", "src_ip", "id.orig_h")
_SPORT_KEYS = ("source.port", "source_port", "src_port", "id.orig_p")
_DESTINATION_KEYS = ("destination.ip", "destination_ip", "dest_ip", "id.resp_h")
_DPORT_KEYS = ("destination.port", "destination_port", "dest_port", "id.resp_p")
_TRANSPORT_KEYS = ("network.transport", "network_transport", "proto")


def _value(record: Mapping[str, Any], names: tuple[str, ...]) -> Any:
    """The first value of *names*. A dotted name is one key, or a key of an object."""
    for name in names:
        value = record.get(name)
        if value is None and "." in name:
            outer, _, inner = name.partition(".")
            child = record.get(outer)
            value = child.get(inner) if isinstance(child, Mapping) else None
        if value is not None:
            return value
    return None


def _address_of(value: Any) -> str | None:
    """An address, or the placeholder of its label."""
    if label := re.fullmatch(r"IP_(\d+)", str(value)):
        return f"{_PLACEHOLDER_NETWORK}{int(label[1])}"
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def _stated(path: str, found: str, record: Mapping[str, Any]) -> Stated:
    """The flow of a record. A record with a captured frame alone states the flow of the frame."""
    source, destination = _value(record, _SOURCE_KEYS), _value(record, _DESTINATION_KEYS)
    sport, dport = _value(record, _SPORT_KEYS), _value(record, _DPORT_KEYS)
    transport = _value(record, _TRANSPORT_KEYS)
    if source is None and destination is None and record.get("packet"):
        data = base64.b64decode(record["packet"])
        frame = parse_frame(data)
        if frame is not None and frame.l4 is not None and frame.protocol == _UDP:
            source, destination = frame.addresses
            sport, dport = struct.unpack_from("!HH", data, frame.l4)
            transport = "udp"
    named = str(transport).lower() if transport is not None else None
    return Stated(
        path,
        found,
        _address_of(source),
        None if sport is None else int(sport),
        _address_of(destination),
        None if dport is None else int(dport),
        named if named in _PROTOCOLS else None,
    )


def stated_flows(node: Any, path: str = "", held: str = "") -> Iterator[Stated]:
    """Each community id of *node*, with the flow of its record.

    The reader opens the JSON text of a string. An id in another text, such as a report or
    a search, has no flow of its own. *held* is the id of the record around *node*, so the
    parts of one record count once.
    """
    if isinstance(node, Mapping):
        record_id = _value(node, _ID_KEYS)
        if isinstance(record_id, str) and COMMUNITY_ID.fullmatch(record_id):
            place = _stated(path, record_id, node)
            if place.ends or record_id != held:
                yield place
            held = record_id
        for key, value in node.items():
            yield from stated_flows(key, path)
            yield from stated_flows(value, f"{path}/{COMMUNITY_ID.sub('id', str(key))}", held)
    elif isinstance(node, list):
        for number, value in enumerate(node):
            yield from stated_flows(value, f"{path}/{number}", held)
    elif isinstance(node, str) and "1:" in node:
        try:
            inner = json.loads(node)
        except ValueError:
            inner = None
        if isinstance(inner, dict | list):
            yield from stated_flows(inner, path, held)
        else:
            for found in COMMUNITY_ID.findall(node):
                if found != held:
                    yield Stated(path, found)


def flow_problems(node: Any) -> list[str]:
    """Each community id of *node* that is not the id of a flow of the same data.

    A problem names the place, and it does not print the id.
    """
    places = list(stated_flows(node))
    explained = {place.id: place.ends for place in places if place.id in place.ids()}
    out = []
    for place in places:
        if place.ids() and place.id not in place.ids():
            out.append(f"community id of another flow at {place.path}")
        elif place.id not in explained:
            out.append(f"community id of no flow of the data at {place.path}")
        elif not place.ends <= explained[place.id]:
            out.append(f"community id of a flow between other machines at {place.path}")
    return out


def restate_flows(text: str) -> str:
    """Give each community id of a JSON text the value of the flow that its records state.

    Each place of one id gets the same new id: the alert, its connection records, the
    search of a tool call and the texts. An id that no record explains, or that names two
    flows, raises ``ValueError``, because no value is then correct.
    """
    named: dict[str, set[str]] = {}
    flows: dict[str, set[tuple[str, int, str, int]]] = {}
    for place in stated_flows(json.loads(text)):
        known = flows.setdefault(place.id, set())
        if place.flow is not None:
            known.add(place.flow)
            if place.transport:
                named.setdefault(place.id, set()).add(place.transport)
    new: dict[str, str] = {}
    for old, known in flows.items():
        allowed = {
            flow_id(*flow, transport)
            for flow in known
            for transport in named.get(old) or {transport_of(flow[1], flow[3])}
        }
        if len(allowed) != 1:
            raise ValueError(f"a community id names {len(allowed)} flows of the data")
        new[old] = allowed.pop()
    return COMMUNITY_ID.sub(lambda match: new[match[0]], text)


def rewrite(
    data: bytes,
    *,
    address: Callable[[str], str | None],
    mac: Callable[[str], bytes],
    name: Callable[[str], str],
    source_port: int | None = None,
    vlan: Callable[[int], int] = lambda number: number,
) -> bytes | None:
    """The frame with new addresses, MAC addresses, VLAN numbers and DNS name, or None.

    *mac* takes the new address of a machine. *source_port* takes the place of the
    source port. The other port, the time to live and the DNS message id stay. The
    VLAN number stays when *vlan* is absent.
    """
    frame = parse_frame(data)
    query = question_name(data, frame) if frame else None
    if frame is None or query is None or frame.l4 is None or frame.l4 - frame.l3 != 20:
        return None
    header, l4 = bytearray(data[frame.l3 : frame.l4]), frame.l4
    counts = struct.unpack_from("!HHHH", data, l4 + 12)
    is_response = data[l4 + 10] & 0x80
    tail = l4 + 20 + len(wire_name(query))
    end = frame.l3 + struct.unpack_from("!H", header, 2)[0]
    if (
        is_response
        or counts != (1, 0, 0, 0)
        or struct.unpack_from("!H", header, 6)[0] & _MORE_FRAGMENTS_AND_OFFSET
        or not tail + 4 == end <= len(data)
    ):
        return None
    source, destination = (address(str(a)) for a in frame.addresses)
    if source is None or destination is None:
        return None

    payload = data[l4 + 8 : l4 + 20] + wire_name(name(query)) + data[tail:end]
    udp_length = 8 + len(payload)
    ends = ipaddress.IPv4Address(source).packed + ipaddress.IPv4Address(destination).packed
    port = data[l4 : l4 + 2] if source_port is None else struct.pack("!H", source_port)
    udp = port + data[l4 + 2 : l4 + 4] + struct.pack("!H", udp_length)
    pseudo = ends + struct.pack("!BBH", 0, _UDP, udp_length)
    # A calculated 0 goes on the wire as 0xFFFF. A 0 means "no checksum".
    udp += struct.pack("!H", checksum(pseudo + udp + b"\x00\x00" + payload) or 0xFFFF)

    struct.pack_into("!H", header, 2, 20 + udp_length)
    struct.pack_into("!H", header, 10, 0)
    header[12:20] = ends
    struct.pack_into("!H", header, 10, checksum(bytes(header)))

    direct = header[8] in _FIRST_TTLS
    macs = (ROUTER_MAC, mac(source)) if direct else (mac(destination), ROUTER_MAC)
    link = bytearray(data[12 : frame.l3])
    for i, number in enumerate(frame.vlans):
        # The upper 4 bits of a tag hold the priority.
        priority = struct.unpack_from("!H", link, 2 + 4 * i)[0] & 0xF000
        struct.pack_into("!H", link, 2 + 4 * i, priority | vlan(number))
    return b"".join([*macs, bytes(link), bytes(header), udp, payload])


def alert_frame(packet: str, source: str, source_port: int, macs: Mapping[str, str]) -> bytes:
    """The frame of a repeat of an alert: another machine or another port asks the question.

    *macs* maps an address to the MAC address of its machine.
    """
    data = base64.b64decode(packet, validate=True)
    parsed = parse_frame(data)
    first = str(parsed.addresses[0]) if parsed else ""
    out = rewrite(
        data,
        address=lambda found: source if found == first else found,
        mac=lambda address: bytes.fromhex(macs[address].replace(":", "")),
        name=str,
        source_port=source_port,
    )
    if out is None:
        raise ValueError("the frame of the alert is no DNS question")
    return out


def replace_frames(text: str, new_frame: Callable[[bytes], bytes | None]) -> str:
    """Replace each ``packet`` value of a JSON text."""

    def _sub(match: re.Match[str]) -> str:
        try:
            old = base64.b64decode(match.group(2), validate=True)
        except binascii.Error:
            return match.group(1)
        new = new_frame(old)
        if new is None:
            return match.group(1)
        return match.group(1) + base64.b64encode(new).decode()

    return _PACKET.sub(_sub, text)


def _placeholder_mac(address: str) -> bytes:
    return DOC_MAC_PREFIX + bytes([int(address.rsplit(".", 1)[1])])


def _demo_vlans(text: str) -> dict[int, int]:
    """A demo VLAN number for each VLAN number of a JSON text.

    The highest captured number becomes the highest demo number. Each other
    number becomes the lowest one, so a frame and its fields always agree.
    """
    found = {int(n) for m in _VLAN.finditer(text) for n in re.findall(r"\d+", m.group(2))}
    for match in _PACKET.finditer(text):
        try:
            frame = parse_frame(base64.b64decode(match.group(2), validate=True))
        except binascii.Error:
            continue
        found.update(frame.vlans if frame else [])
    return {n: max(DEMO_VLANS) if n == max(found) else min(DEMO_VLANS) for n in found}


def placeholder_frames(text: str, labels: Mapping[str, str], name: Callable[[str], str]) -> str:
    """Put the placeholder of each label into the frames of a sanitized JSON text.

    *labels* maps a captured value to its label. *name* sanitizes a DNS name.
    Each VLAN number becomes a demo number, in the frames and in the fields. Each
    community id becomes the id of the placeholders. The maker of a network card and the
    capture file of the sensor go.
    """
    vlans = _demo_vlans(text)

    def _field(match: re.Match[str]) -> str:
        return match.group(1) + re.sub(r"\d+", lambda n: str(vlans[int(n[0])]), match.group(2))

    text = _VLAN.sub(_field, text)

    def _address(captured: str) -> str | None:
        label = re.fullmatch(r"IP_(\d+)", labels.get(captured, ""))
        # .254 has the MAC address of the router, and .255 is the broadcast address.
        if label is None or not 1 <= int(label.group(1)) <= 253:
            return None
        return f"{_PLACEHOLDER_NETWORK}{int(label.group(1))}"

    text = replace_frames(
        text,
        lambda frame: rewrite(
            frame, address=_address, mac=_placeholder_mac, name=name, vlan=vlans.__getitem__
        ),
    )
    return placeholder_records(text)


def placeholder_records(text: str) -> str:
    """Remove from the records what still describes a recorded machine or a recorded flow."""
    text = _CAPTURE_FILE.sub("", text)
    return restate_flows(_MAKER.sub(lambda match: match[1] + _NO_MAKER, text))


def story_frames(
    text: str, ips: Mapping[str, str], hosts: Mapping[str, str], macs: Mapping[str, str]
) -> str:
    """Give each placeholder of the frames the machine of its label, and restate the flows.

    *ips* and *hosts* are the label maps of the story. *macs* maps an address to
    the MAC address of its machine. An unknown label raises ``KeyError``.
    """

    def _address(placeholder: str) -> str:
        network, _, number = placeholder.rpartition(".")
        if f"{network}." != _PLACEHOLDER_NETWORK:
            raise KeyError("a recorded frame holds an address that is no placeholder")
        return ips[f"IP_{int(number):02d}"]

    def _mac(address: str) -> bytes:
        return bytes.fromhex(macs[address].replace(":", ""))

    def _name(query: str) -> str:
        return _LABEL.sub(lambda m: hosts[m.group(0)], query)

    text = replace_frames(
        text, lambda frame: rewrite(frame, address=_address, mac=_mac, name=_name)
    )
    return restate_flows(text)
