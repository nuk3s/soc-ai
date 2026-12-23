"""Build an Ethernet frame with a DNS query from its parts, for the leak gate tests.

A test file must not hold a frame of a real network, plain or encoded. Each
test therefore builds its frame here from separate values.
"""

from __future__ import annotations

import base64
import ipaddress
import struct

DOC_MAC_A = "00:00:5e:00:53:0a"
DOC_MAC_B = "00:00:5e:00:53:0b"


def sum16(data: bytes) -> int:
    """The ones' complement sum of RFC 1071. A correct header or datagram gives 0xFFFF."""
    data += b"\x00" * (len(data) % 2)
    total = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def dns_query(name: str, *, flags: int = 0x0100) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!6H", 0x1234, flags, 1, 0, 0, 0) + labels + b"\x00\x00\x01\x00\x01"


def udp_frame(
    src: str = "10.20.10.21",
    dst: str = "10.20.0.10",
    *,
    src_mac: str = DOC_MAC_A,
    dst_mac: str = DOC_MAC_B,
    name: str = "www.example.com",
    vlan: int | None = 20,
    ttl: int = 64,
    payload: bytes | None = None,
    dport: int = 53,
) -> bytes:
    body = dns_query(name) if payload is None else payload
    ends = ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
    size = 8 + len(body)
    datagram = struct.pack("!HHHH", 49153, dport, size, 0) + body
    check = 0xFFFF - sum16(ends + struct.pack("!HH", 17, size) + datagram) or 0xFFFF
    datagram = datagram[:6] + struct.pack("!H", check) + body
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + size, 7, 0, ttl, 17, 0) + ends
    head = head[:10] + struct.pack("!H", 0xFFFF - sum16(head)) + head[12:]
    macs = bytes.fromhex((dst_mac + src_mac).replace(":", ""))
    tag = b"" if vlan is None else struct.pack("!HH", 0x8100, vlan)
    return macs + tag + b"\x08\x00" + head + datagram


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
