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

Both functions calculate the lengths and the checksums again. The community id
of a flow is a hash of its addresses and ports, so both replace it too.

A frame is a DNS query with one question over UDP and IPv4. ``rewrite`` returns
None for any other frame, because its content can name a machine in a place that
this module does not read. The value of ``packet`` is then empty.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
import struct
from collections.abc import Callable, Mapping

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


def community_id(frame: bytes) -> str:
    """The community id (version 1, seed 0) of a UDP frame over IPv4."""
    parsed = parse_frame(frame)
    if parsed is None or parsed.l4 is None or parsed.protocol != _UDP:
        raise ValueError("the frame holds no UDP datagram")
    sport, dport = struct.unpack_from("!HH", frame, parsed.l4)
    source, destination = (address.packed for address in parsed.addresses)
    low, high = sorted([(source, sport), (destination, dport)])
    digest = hashlib.sha1(
        b"\x00\x00" + low[0] + high[0] + bytes([_UDP, 0]) + struct.pack("!HH", low[1], high[1])
    ).digest()
    return "1:" + base64.b64encode(digest).decode()


def rewrite(
    data: bytes,
    *,
    address: Callable[[str], str | None],
    mac: Callable[[str], bytes],
    name: Callable[[str], str],
    vlan: Callable[[int], int] = lambda number: number,
) -> bytes | None:
    """The frame with new addresses, MAC addresses, VLAN numbers and DNS name, or None.

    *mac* takes the new address of a machine. The ports, the time to live and
    the DNS message id stay. The VLAN number stays when *vlan* is absent.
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
    udp = data[l4 : l4 + 4] + struct.pack("!H", udp_length)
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


def replace_frames(text: str, new_frame: Callable[[bytes], bytes | None]) -> str:
    """Replace each ``packet`` value of a JSON text, and the community id of its flow."""
    flows: dict[str, str] = {}

    def _sub(match: re.Match[str]) -> str:
        try:
            old = base64.b64decode(match.group(2), validate=True)
        except binascii.Error:
            return match.group(1)
        new = new_frame(old)
        if new is None:
            return match.group(1)
        flows[community_id(old)] = community_id(new)
        return match.group(1) + base64.b64encode(new).decode()

    text = _PACKET.sub(_sub, text)
    for old_id, new_id in flows.items():
        text = text.replace(old_id, new_id)
    return text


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
    Each VLAN number becomes a demo number, in the frames and in the fields.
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

    return replace_frames(
        text,
        lambda frame: rewrite(
            frame, address=_address, mac=_placeholder_mac, name=name, vlan=vlans.__getitem__
        ),
    )


def story_frames(
    text: str, ips: Mapping[str, str], hosts: Mapping[str, str], macs: Mapping[str, str]
) -> str:
    """Give each placeholder of the frames the machine of its label.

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

    return replace_frames(
        text, lambda frame: rewrite(frame, address=_address, mac=_mac, name=_name)
    )
