"""The relay rule: a destination that carries the activity of a client on.

A name lookup goes from a client to a DNS server. The far end of the lookup
is the queried name, and the DNS server only relays it. Production built two
campaigns "<client> against <DNS server>" from such lookups: the code took
the destination address of each flow as the target of the activity. So the
DNS server got a lead, a hunt and a place in a campaign, and one finding
stored it as the attacker of the client.

:func:`is_relay` is the one decision. The ends of a run
(:mod:`soc_ai.store.first_line`), the facts of a campaign
(:mod:`soc_ai.campaigns.facts`), the authorization reads and the leads all
read it. A relay is never a target and never an attacker of the activity
that it relays.

A detection of the attack classes "recon" and "exploit_attempt" names the
service itself as the object: a probe of a zone transfer, an exploit of the
DNS server. The server then stays the target.

The rule holds no address, host name, rule name or domain of any one
network. A second relay type, for example an HTTP proxy, is one more entry in
:data:`RELAY_SERVICES`.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

# The documentation and benchmark ranges. Python reports them as private, but
# no deployment numbers its hosts from them. Fixtures and tests use them.
_NOT_INTERNAL = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("2001:db8::/32"),
)


def is_documentation(value: Any) -> bool:
    """True for an address of a documentation or benchmark range."""
    try:
        addr = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return False
    return any(addr in net for net in _NOT_INTERNAL if addr.version == net.version)


def is_internal(value: Any) -> bool:
    """True for a private unicast address that is no documentation address.

    The test of :func:`soc_ai.hunting.sources.internal_hosts`. It needs no
    settings, so the store and the campaign facts can call it.
    """
    text = str(value or "").strip()
    if not text:
        return False
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    if is_documentation(text):
        return False
    return bool(
        addr.is_private
        and not (addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_unspecified)
    )


@dataclass(frozen=True)
class RelayService:
    """One type of relay: the service ports and the classes that attack the service."""

    name: str
    ports: frozenset[int]
    # The attack classes of a detection that names the service itself as the
    # object. With one of them the destination stays the target.
    object_classes: frozenset[str]


DNS = RelayService(
    name="dns",
    ports=frozenset({53}),
    object_classes=frozenset({"recon", "exploit_attempt"}),
)
# Each relay type that the rule knows. The transport does not count: a lookup
# goes over UDP and over TCP on the same port.
RELAY_SERVICES: tuple[RelayService, ...] = (DNS,)


def _port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def relay_service(port: Any, address: Any, attack_class: str | None = "") -> RelayService | None:
    """The relay type of the destination of a flow, or None.

    ``port`` and ``address`` are the destination of the flow. ``attack_class``
    is the class of the detection: a class of the classifier, "finding" for a
    finding or a lead, or empty.
    """
    number = _port(port)
    if number is None or not is_internal(address):
        return None
    cls = str(attack_class or "")
    for service in RELAY_SERVICES:
        if number in service.ports and cls not in service.object_classes:
            return service
    return None


def is_relay(port: Any, address: Any, attack_class: str | None = "") -> bool:
    """True when the destination of the flow is a relay for the activity.

    All three hold: the port is the port of a relay service, the address is
    internal, and the class of the detection does not name the service as the
    object.
    """
    return relay_service(port, address, attack_class) is not None


# One label of a host name. An underscore occurs in service names.
_LABEL = re.compile(r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)$")
_MAX_NAME = 253
_MIN_LABELS = 2


def host_name(value: Any) -> str | None:
    """``value`` as a host name of two labels or more, or None.

    A sensor can store the content match of a rule in a name field, for
    example ".cc" or bytes of a header. Such a value is no host name.
    """
    if not isinstance(value, str):
        return None
    text = value.strip().rstrip(".").lower()
    if not text or len(text) > _MAX_NAME:
        return None
    labels = text.split(".")
    if len(labels) < _MIN_LABELS or not all(_LABEL.match(label) for label in labels):
        return None
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return text
    return None


def first_host_name(values: Iterable[Any]) -> str | None:
    """The first value that is a host name, or None."""
    for value in values:
        name = host_name(value)
        if name is not None:
            return name
    return None


__all__ = [
    "DNS",
    "RELAY_SERVICES",
    "RelayService",
    "first_host_name",
    "host_name",
    "is_internal",
    "is_relay",
    "relay_service",
]
