"""ECS-first Zeek/ECS field-resolution layer.

Modern Security Onion (Elastic-Agent 9.x) populates ECS field names —
``dns.query.name``, ``client.bytes``, ``hash.ja3s``, ``http.virtual_host`` —
while the ``zeek.*`` fields are *mapped but empty* (confirmed against the live
grid by doc-count: ``zeek.dns.query`` = 9 docs vs ``dns.query.name`` = 11.9M).
The synth eval fixtures, however, write the legacy ``zeek.*`` names. This module
gives every logical field an **ordered** candidate list (ECS first, ``zeek.*``
last) plus two coalescing readers so callers resolve the same logical value
regardless of which schema a given document/deployment uses:

- :func:`first_present` — per-document read: walk the candidates and return the
  first non-empty value (a ``0`` byte-count *is* a value; only ``None`` / ``""``
  / ``[]`` count as absent).
- :func:`resolve_agg_field` — per-deployment, cached: probe the cluster and
  return the first candidate that actually has data, for use as an aggregation
  / sort field name. Falls back to ``candidates[0]`` (the ECS default) on any
  error or all-zero so it can never crash a query path; ``on_probe_error``
  lets a caller observe the swallowed failure (a blind field CHOICE must not
  read as a grounded one to callers that gate irreversible writes on it).

``get_dotted`` lives here (not in :mod:`soc_ai.so_client.models`) so this module
is import-cycle-free: ``models.py`` imports *from* ``fields.py``, never the
reverse. The dotted-getter is the single canonical implementation; ``models.py``
re-exports it for backward compatibility.
"""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from soc_ai.so_client.elastic import ElasticClient


def get_dotted(d: Mapping[str, Any], path: str) -> Any:
    """Navigate a dotted ECS path through nested or flat-dotted dicts.

    Returns ``None`` when any segment is missing or a non-dict is encountered
    mid-path. Tries the flat-dotted form first (``d["rule.name"]``) before
    descending into nested dicts (``d["rule"]["name"]``).
    """
    if path in d:
        return d[path]
    value: Any = d
    for segment in path.split("."):
        if not isinstance(value, Mapping):
            return None
        value = value.get(segment)
        if value is None:
            return None
    return value


# ---------------------------------------------------------------------------
# Candidate tables — logical field -> ORDERED ES field names (ECS first).
#
# Coalesce/resolve MUST try in this order. ECS names reflect what modern SO /
# Elastic-Agent 9.x populates (confirmed live by counts+samples); the trailing
# ``zeek.*`` names are the fallback for older SO and for synth eval fixtures.
# ---------------------------------------------------------------------------

# --- DNS ---
DNS_QUERY: tuple[str, ...] = ("dns.query.name", "dns.question.name", "zeek.dns.query")
DNS_RESOLVED_IP: tuple[str, ...] = ("dns.resolved_ip", "zeek.dns.answers")
# Each name that can hold an answer of a DNS record: the addresses, and the
# address or alias text. Read them all, because they do not hold one set.
DNS_ANSWERS: tuple[str, ...] = ("dns.resolved_ip", "dns.answers.name", "zeek.dns.answers")
# The names with an ip mapping. Elasticsearch refuses a host name or a wildcard
# on such a field, and it fails the whole search on each shard. A filter is
# widened to one of these names only for an address value.
IP_TYPED_NAMES: frozenset[str] = frozenset({"dns.resolved_ip"})
# SO-computed registrable domain; PREFER this for suffix derivation when present.
DNS_REGISTERED_DOMAIN: tuple[str, ...] = ("dns.highest_registered_domain",)
DNS_TOP_LEVEL_DOMAIN: tuple[str, ...] = ("dns.top_level_domain",)
DNS_RCODE: tuple[str, ...] = ("dns.response.code_name", "zeek.dns.rcode_name")
DNS_QTYPE: tuple[str, ...] = ("dns.query.type_name", "zeek.dns.qtype_name")

# --- conn ---
CONN_ORIG_BYTES: tuple[str, ...] = ("client.bytes", "source.bytes", "zeek.conn.orig_bytes")
CONN_RESP_BYTES: tuple[str, ...] = ("server.bytes", "destination.bytes", "zeek.conn.resp_bytes")
CONN_TOTAL_BYTES: tuple[str, ...] = ("network.bytes",)
# Packets that the RESPONDER sent. A flow record with zero here and zero in
# CONN_RESP_BYTES is a connection attempt that nothing answered.
CONN_RESP_PACKETS: tuple[str, ...] = (
    "server.packets",
    "destination.packets",
    "zeek.conn.resp_pkts",
)
# NOTE: on Security Onion, event.duration carries Zeek's native SECONDS (verified
# against a live grid: avg ~40, max ~1.12e6 = ~13d). Do NOT add a nanosecond
# normalization — raw Elastic Zeek integrations may write ns, but SO does not.
CONN_DURATION: tuple[str, ...] = ("event.duration", "zeek.conn.duration")
CONN_STATE: tuple[str, ...] = ("connection.state", "zeek.conn.conn_state", "zeek.conn.state")
CONN_HISTORY: tuple[str, ...] = ("connection.history", "zeek.conn.history")
CONN_SERVICE: tuple[str, ...] = ("network.protocol", "zeek.conn.service")
CONN_TRANSPORT: tuple[str, ...] = ("network.transport", "zeek.conn.proto")
CONN_LOCAL_ORIG: tuple[str, ...] = ("connection.local.originator", "zeek.conn.local_orig")
CONN_LOCAL_RESP: tuple[str, ...] = ("connection.local.responder", "zeek.conn.local_resp")

# --- ssl / tls ---
SSL_JA3: tuple[str, ...] = ("hash.ja3", "tls.client.ja3", "zeek.ssl.ja3")
SSL_JA3S: tuple[str, ...] = ("hash.ja3s", "tls.server.ja3s", "zeek.ssl.ja3s")
SSL_SNI: tuple[str, ...] = ("ssl.server_name", "tls.client.server_name", "zeek.ssl.server_name")
SSL_VERSION: tuple[str, ...] = ("ssl.version", "tls.version", "zeek.ssl.version")
SSL_ESTABLISHED: tuple[str, ...] = ("ssl.established", "zeek.ssl.established")

# --- http ---
HTTP_HOST: tuple[str, ...] = ("http.virtual_host", "url.domain", "zeek.http.host", "http.host")
HTTP_METHOD: tuple[str, ...] = ("http.method", "http.request.method", "zeek.http.method")
HTTP_URI: tuple[str, ...] = ("http.uri", "url.path", "zeek.http.uri")
HTTP_STATUS: tuple[str, ...] = (
    "http.status_code",
    "http.response.status_code",
    "zeek.http.status_code",
)
# Security Onion 3.x writes the User-Agent of a zeek.http document in
# ``http.useragent``. No stored document of a production grid holds one of the
# other three names (census of 2026-11-13).
HTTP_USER_AGENT: tuple[str, ...] = (
    "user_agent.original",
    "http.useragent",
    "http.user_agent",
    "zeek.http.user_agent",
)

# --- files ---
# Security Onion 3.x names the dataset ``zeek.file``, and older grids and the
# synth fixtures name it ``zeek.files``. Its documents hold the hash in
# ``hash.md5`` and ``hash.sha1`` and the size in ``file.bytes.total``. The
# stored documents hold no SHA-256, so FILE_SHA256 has no grid name to add:
# ``hash.sha256`` on a zeek.ssl document is a certificate hash.
ZEEK_FILE_DATASETS: tuple[str, ...] = ("zeek.file", "zeek.files")
FILE_MIME: tuple[str, ...] = ("file.mime_type", "zeek.files.mime_type")
FILE_MD5: tuple[str, ...] = ("file.hash.md5", "hash.md5", "zeek.files.md5")
# Read it on a file record only: on a zeek.ssl document ``hash.sha1`` is the
# hash of a certificate.
FILE_SHA1: tuple[str, ...] = ("file.hash.sha1", "hash.sha1", "zeek.files.sha1")
FILE_SHA256: tuple[str, ...] = ("file.hash.sha256", "zeek.files.sha256")
FILE_SIZE: tuple[str, ...] = ("file.size", "file.bytes.total", "zeek.files.total_bytes")
FILE_NAME: tuple[str, ...] = ("file.name", "zeek.files.filename")

# --- kerberos (credential-access: Kerberoasting / AS-REP roasting) ---
# The DECISIVE Kerberoasting signal is the ticket cipher — RC4-HMAC (etype 23,
# often rendered "rc4-hmac" / "0x17") requested for a service principal. No stable
# ECS mapping on SO, so read zeek.kerberos.* directly (ECS `kerberos.*` first in
# case a future integration populates it).
# Security Onion 3.x writes the cipher in ``kerberos.ticket.cipher``. The other
# kerberos fields below hold their first name on the grid.
KERBEROS_CIPHER: tuple[str, ...] = (
    "kerberos.ticket.cipher",
    "kerberos.cipher",
    "zeek.kerberos.cipher",
)
KERBEROS_SERVICE: tuple[str, ...] = ("kerberos.service", "zeek.kerberos.service")
KERBEROS_CLIENT: tuple[str, ...] = ("kerberos.client", "zeek.kerberos.client")
KERBEROS_REQUEST_TYPE: tuple[str, ...] = ("kerberos.request_type", "zeek.kerberos.request_type")
KERBEROS_SUCCESS: tuple[str, ...] = ("kerberos.success", "zeek.kerberos.success")
# Domain membership: the realm a host authenticates INTO. SO populates
# ``client_realm``; the bare ``realm`` is a last-resort variant seen on raw
# Zeek integrations, so it trails.
KERBEROS_REALM: tuple[str, ...] = (
    "kerberos.realm",
    "zeek.kerberos.client_realm",
    "zeek.kerberos.realm",
)

# --- smb / dce-rpc (lateral movement: PsExec-style service creation) ---
# smb_files.name=PSEXESVC.exe + action=SMB::FILE_WRITE onto smb_mapping.service
# ADMIN$, then dce_rpc svcctl / CreateServiceW — the PsExec execution chain.
SMB_FILE_ACTION: tuple[str, ...] = ("smb.file.action", "zeek.smb_files.action")
SMB_FILE_NAME: tuple[str, ...] = ("smb.file.name", "zeek.smb_files.name")
SMB_FILE_PATH: tuple[str, ...] = ("smb.file.path", "zeek.smb_files.path")
SMB_MAPPING_SERVICE: tuple[str, ...] = ("smb.mapping.service", "zeek.smb_mapping.service")
# A stored zeek.smb_mapping document holds ``smb.path`` and ``smb.share_type``.
SMB_MAPPING_SHARE_TYPE: tuple[str, ...] = (
    "smb.share_type",
    "smb.mapping.share_type",
    "zeek.smb_mapping.share_type",
)
SMB_MAPPING_PATH: tuple[str, ...] = ("smb.path", "zeek.smb_mapping.path")
DCE_RPC_ENDPOINT: tuple[str, ...] = ("dce_rpc.endpoint", "zeek.dce_rpc.endpoint")
DCE_RPC_OPERATION: tuple[str, ...] = ("dce_rpc.operation", "zeek.dce_rpc.operation")
# The NetBIOS name a host announces over SMB — an identity signal, not a
# lateral-movement one. ``zeek.dce_rpc.named_pipe`` is DELIBERATELY EXCLUDED:
# it carries ``srvsvc`` / ``svcctl`` / ``lsarpc``, which are endpoint names, so
# reading it as a hostname (as ``host_summary._SMB_HOSTNAME`` does, first in its
# list) reports the pipe as the machine's name.
SMB_HOST_NAME: tuple[str, ...] = ("smb.host_name", "zeek.smb.host_name")

# --- ssh (interactive lateral movement; a completed auth from a bad-reputation
# source is a confirmed intrusion) ---
# Security Onion 3.x writes the login result in ``ssh.authentication.success``
# and the count in ``ssh.authentication.attempts``. The two older names were the
# only names here until 2026-11-13, and no stored document of a production grid
# holds them: 10 of 12 scheduled hunts filtered on ``zeek.ssh.auth_success`` and
# reported "no successful SSH login" while the grid held successful logins.
SSH_AUTH_SUCCESS: tuple[str, ...] = (
    "ssh.authentication.success",
    "ssh.auth_success",
    "zeek.ssh.auth_success",
)
SSH_AUTH_ATTEMPTS: tuple[str, ...] = (
    "ssh.authentication.attempts",
    "ssh.auth_attempts",
    "zeek.ssh.auth_attempts",
)
SSH_CLIENT: tuple[str, ...] = ("ssh.client", "zeek.ssh.client")
SSH_SERVER: tuple[str, ...] = ("ssh.server", "zeek.ssh.server")
# The SSH banner is the strongest OS signal a headless Linux box emits:
# ``OpenSSH_9.6p1 Debian-3`` names the distribution outright, on a host that has
# no User-Agent and no vendor DNS telemetry to hint from. ``version`` is the
# protocol version and ``direction`` says which side of the handshake this
# record describes (a client banner identifies the ORIGINATOR, a server banner
# the RESPONDER) — reading the banner without the direction attributes the
# wrong OS to the wrong host.
SSH_VERSION: tuple[str, ...] = ("ssh.version", "zeek.ssh.version")
SSH_DIRECTION: tuple[str, ...] = ("ssh.direction", "zeek.ssh.direction")

# --- dhcp (lease-derived identity: the first-party name a host announces) ---
# A DHCP lease is the only signal that positively proves an address is
# dynamically assigned; its ABSENCE proves nothing unless the grid carries
# ``zeek.dhcp`` at all. ECS-first matters more here than anywhere else: on a
# modern SO grid the ``zeek.dhcp.*`` fields are mapped but empty, so a
# zeek-first read (``host_summary._DHCP_HOSTNAME``) sees no lease on a host
# that renews hourly.
#
# Security Onion 3.x writes neither of the older shapes. Its zeek.dhcp document
# carries the lease in ``client.address`` and ``dhcp.assigned_ip``, the client's
# name in ``host.hostname`` and its hardware address in ``host.mac``. It has no
# ``source.ip`` and no ``destination.ip``. The older names come first: a document
# of the older shape that also carries ``host.*`` carries the shipper there.
DHCP_HOSTNAME: tuple[str, ...] = (
    "dhcp.hostname",
    "zeek.dhcp.host_name",
    "dhcp.host_name",
    "host.hostname",
)
DHCP_CLIENT_FQDN: tuple[str, ...] = ("dhcp.client_fqdn", "zeek.dhcp.client_fqdn")
DHCP_DOMAIN: tuple[str, ...] = ("dhcp.domain", "zeek.dhcp.domain", "host.domain")
DHCP_MAC: tuple[str, ...] = ("dhcp.client.mac", "zeek.dhcp.mac", "host.mac")
# The address the server gave, and the address the client sent from. Either one
# names the lease holder on an SO 3.x grid. The older shape names it by
# direction: the originator (``source.ip``) is the client.
DHCP_ASSIGNED_IP: tuple[str, ...] = ("dhcp.assigned_ip", "zeek.dhcp.assigned_addr")
DHCP_CLIENT_ADDRESS: tuple[str, ...] = ("client.address", "zeek.dhcp.client_addr")
# The hardware address, wherever the document happens to carry it. No zeek.*
# fallback exists: Zeek's conn log has no MAC, so the endpoint fields are the
# fallback rather than a legacy schema.
HOST_MAC: tuple[str, ...] = ("host.mac", "source.mac", "destination.mac")

# --- ntlm (Windows identity: the machine's own announcement of itself) ---
# NTLM negotiation carries the client's hostname, its domain, and the server's
# NetBIOS computer name — first-party identity claims that survive on a
# network-only grid where no host logs are shipped.
NTLM_HOSTNAME: tuple[str, ...] = ("ntlm.hostname", "zeek.ntlm.hostname")
NTLM_DOMAIN: tuple[str, ...] = ("ntlm.domainname", "zeek.ntlm.domainname")
NTLM_SERVER_NB: tuple[str, ...] = (
    "ntlm.server_nb_computer_name",
    "zeek.ntlm.server_nb_computer_name",
)

# --- software (Zeek's passive version detection) ---
# ``unparsed_version`` is the full banner ("Apache/2.4.58 (Debian)"); ``name``
# and ``software_type`` are Zeek's parse of it. All three are read because the
# banner often names the OS the parsed fields drop.
SOFTWARE_NAME: tuple[str, ...] = ("software.name", "zeek.software.name")
# Security Onion 3.x writes the banner in ``software.version.unparsed`` and the
# type in ``software.type``.
SOFTWARE_VERSION: tuple[str, ...] = (
    "software.version.unparsed",
    "software.unparsed_version",
    "zeek.software.unparsed_version",
)
SOFTWARE_TYPE: tuple[str, ...] = (
    "software.type",
    "software.software_type",
    "zeek.software.software_type",
)

# --- behavioral-summary pivots (derived/aggregated docs) ---
# Some deployments surface a per-(host,dest) BEHAVIORAL SUMMARY document rather
# than only raw per-connection rows: RITA-style beacon scoring (interval + data-
# size consistency over a window) and DNS-tunnel aggregation (query volume +
# subdomain entropy + qtype mix). These are the decisive signals for C2 beacons
# and DNS covert channels — a single ET HUNTING/Informational alert plus one of
# these profiles is a confirmed detection. We read the whole profile OBJECT (a
# nested dict) via the candidate path; realistic integration names first, the
# eval fixture name last. Absent on ordinary docs (returns None).
BEACON_PROFILE: tuple[str, ...] = (
    "rita.beacon",
    "beacon.profile",
    "network.beacon_profile",
    "synth.beacon_profile",
)
DNS_TUNNEL_PROFILE: tuple[str, ...] = (
    "dns.tunnel_profile",
    "dns.summary",
    "network.dns_profile",
    "synth.dns_profile",
)


# ---------------------------------------------------------------------------
# Responder evidence
#
# A flow record is written for a connection ATTEMPT. A SYN to an address with
# no machine, and a SYN to a closed port, each leave a record that names the
# address as the responder. Two rules read the same evidence, and they must
# agree on what it is, so the clauses live here:
#
# * the census asks whether a MACHINE is at an address. Any packet from the
#   address answers yes, a refusal included: one RST proves a machine.
# * the served-port reads ask whether the machine SERVES a port. A refusal
#   answers no: a closed port sends one RST to a SYN.
#
# The counters are the packets and the payload bytes that the responder sent.
# Security Onion 3.x writes ``server.packets`` on each Zeek conn record, and it
# leaves ``server.bytes`` off a record with no payload. So the packet counter is
# the one that measures an unanswered SYN.
# ---------------------------------------------------------------------------

RESPONDER_COUNTERS: tuple[str, ...] = (*CONN_RESP_PACKETS, *CONN_RESP_BYTES)
# Zeek's state for "connection attempt rejected": a SYN, then a RST from the
# responder. The responder sent a packet, and the port is closed.
CONN_REFUSED_STATES: tuple[str, ...] = ("REJ",)
_TCP = "tcp"


def _any_of(clauses: Sequence[dict[str, Any]]) -> dict[str, Any]:
    return {"bool": {"should": list(clauses), "minimum_should_match": 1}}


def responder_measured_clause() -> dict[str, Any]:
    """The record carries a responder counter, so its answer can be measured."""
    return _any_of([{"exists": {"field": name}} for name in RESPONDER_COUNTERS])


def responder_answered_clause() -> dict[str, Any]:
    """A responder counter is above zero: the responder sent a packet or a byte."""
    return _any_of([{"range": {name: {"gt": 0}}} for name in RESPONDER_COUNTERS])


def served_evidence_clause() -> dict[str, Any]:
    """The responder answered, and the answer was not a refusal.

    One SYN-ACK is evidence: it is a responder packet with no payload, and its
    connection state is not a refusal.
    """
    refused = _any_of(
        [{"terms": {name: list(CONN_REFUSED_STATES)}} for name in CONN_STATE],
    )
    return {"bool": {"filter": [responder_answered_clause()], "must_not": [refused]}}


def tcp_record_clause() -> dict[str, Any]:
    """The record names TCP as its transport, under any name of the field."""
    return _any_of([{"term": {name: _TCP}} for name in CONN_TRANSPORT])


def judged_record_clause() -> dict[str, Any]:
    """A record that the probe rule can judge: TCP, with a responder counter.

    The rule is exact for TCP only. A TCP service cannot serve a connection
    with no packet of its own. A UDP service can: a log sink answers nothing
    and is a real service. A record with no transport field, or with no
    responder counter, is not judged, and it counts as it did before.
    """
    return {"bool": {"filter": [tcp_record_clause(), responder_measured_clause()]}}


def probe_record_clause() -> dict[str, Any]:
    """A flow record that only shows a probe: judged, and with no served evidence.

    A SYN that nothing answered, and a SYN that a closed port refused. A read
    of served ports leaves these records out.
    """
    return {
        "bool": {
            "filter": [judged_record_clause()],
            "must_not": [served_evidence_clause()],
        }
    }


# ---------------------------------------------------------------------------
# One logical field, every name
#
# The tables above let a READER find a value under each name a grid can give
# it. A FILTER had no such help: the model wrote one name, and a grid that
# holds the value under a different name answered zero. The tables below are
# the ones whose names all carry the same value, so a filter on one name can
# match a document that holds a different name of the same table.
#
# The DHCP tables, HOST_MAC and the profile tables are absent on purpose. They
# hold ``host.hostname``, ``host.mac`` and ``client.address``, and those names
# mean a different thing on a document of a different dataset.
# ---------------------------------------------------------------------------

LOGICAL_FIELDS: tuple[tuple[str, ...], ...] = (
    DNS_QUERY,
    DNS_RESOLVED_IP,
    DNS_RCODE,
    DNS_QTYPE,
    CONN_ORIG_BYTES,
    CONN_RESP_BYTES,
    CONN_DURATION,
    CONN_STATE,
    CONN_HISTORY,
    CONN_SERVICE,
    CONN_TRANSPORT,
    CONN_LOCAL_ORIG,
    CONN_LOCAL_RESP,
    SSL_JA3,
    SSL_JA3S,
    SSL_SNI,
    SSL_VERSION,
    SSL_ESTABLISHED,
    HTTP_HOST,
    HTTP_METHOD,
    HTTP_URI,
    HTTP_STATUS,
    HTTP_USER_AGENT,
    FILE_MIME,
    FILE_MD5,
    FILE_SHA256,
    FILE_SIZE,
    FILE_NAME,
    KERBEROS_CIPHER,
    KERBEROS_SERVICE,
    KERBEROS_CLIENT,
    KERBEROS_REQUEST_TYPE,
    KERBEROS_SUCCESS,
    SMB_FILE_ACTION,
    SMB_FILE_NAME,
    SMB_FILE_PATH,
    SMB_MAPPING_SERVICE,
    SMB_MAPPING_SHARE_TYPE,
    SMB_MAPPING_PATH,
    DCE_RPC_ENDPOINT,
    DCE_RPC_OPERATION,
    SSH_AUTH_SUCCESS,
    SSH_AUTH_ATTEMPTS,
    SSH_CLIENT,
    SSH_SERVER,
    SSH_VERSION,
    SSH_DIRECTION,
    NTLM_HOSTNAME,
    NTLM_DOMAIN,
    NTLM_SERVER_NB,
    SOFTWARE_NAME,
    SOFTWARE_VERSION,
    SOFTWARE_TYPE,
)

_SAME_VALUE_NAMES: dict[str, tuple[str, ...]] = {
    name: table for table in LOGICAL_FIELDS for name in table
}

# The dataset names that mean the same dataset. A dataset filter on one name
# also selects the other.
_SAME_DATASET_NAMES: dict[str, tuple[str, ...]] = {
    name: ZEEK_FILE_DATASETS for name in ZEEK_FILE_DATASETS
}


def same_value_names(field: str) -> tuple[str, ...]:
    """Every name that carries the value of ``field``, the grid name first.

    A field outside :data:`LOGICAL_FIELDS` gives only itself.
    """
    return _SAME_VALUE_NAMES.get(field, (field,))


def same_dataset_names(dataset: str) -> tuple[str, ...]:
    """Every name of ``dataset``. A dataset with one name gives only itself."""
    return _SAME_DATASET_NAMES.get(dataset, (dataset,))


def _is_absent(value: Any) -> bool:
    """A value is *absent* iff it's ``None``, an empty string, or an empty list.

    A ``0`` byte-count, ``False``, and ``0.0`` are all REAL values — only
    ``None`` / ``""`` / ``[]`` (and other empty sequences) count as missing.
    """
    if value is None:
        return True
    if isinstance(value, str):
        return value == ""
    if isinstance(value, (list, tuple)):
        return len(value) == 0
    return False


def first_present(source: Mapping[str, Any], candidates: Sequence[str]) -> Any:
    """Return the first non-empty value among ``candidates`` read from ``source``.

    Each candidate is a dotted ECS path resolved via :func:`get_dotted` (handles
    both nested and flat-dotted document layouts). Empty values
    (``None`` / ``""`` / ``[]``) are skipped; a ``0`` byte-count is returned as a
    real value. Returns ``None`` when no candidate yields a value.
    """
    for candidate in candidates:
        value = get_dotted(source, candidate)
        if not _is_absent(value):
            return value
    return None


# ---------------------------------------------------------------------------
# The `event_data` envelope
#
# Security Onion's Sigma pipeline does not merge the document a rule matched
# into the alert it writes. The alert carries the DETECTION's identity at the
# top level (``rule.*``, ``event.module``, ``event.dataset``, ``event.severity``,
# ``@timestamp``) and nests the WHOLE originating document under ``event_data``.
#
# Measured on 55 ``sigma.alert`` documents from a live grid: zero carried a
# top-level ``source.ip``, ``destination.ip``, ``host.name``, ``host.ip``,
# ``user.name``, ``process.entity_id``, ``file.hash.sha256``,
# ``network.community_id``, ``event.action``, ``event.category`` or ``message``,
# while 48 carried a nested ``source.ip`` and 53 a nested ``host.name``.
#
# PRECEDENCE IS TOP-LEVEL-WINS, and the evidence for it is the three fields that
# are present at BOTH levels on those documents: ``event.module``,
# ``event.dataset`` and ``tags`` disagree on every single one, because the top
# level describes the Sigma detection (``sigma`` / ``sigma.alert`` / ``alert``)
# and the envelope describes the log it fired on (``system`` / ``system.auth``).
# Letting the envelope win there would relabel every Sigma alert as the dataset
# it matched. So the envelope is consulted only as a FALLBACK, and only for the
# fields that describe what happened; the fields that name the detection are not
# unwrapped at all (see ``SoAlert.from_es_hit``).
# ---------------------------------------------------------------------------

ENVELOPE_FIELD = "event_data"


def envelope(source: Mapping[str, Any]) -> Mapping[str, Any]:
    """The originating document nested under ``event_data``, or an empty map.

    Handles both document layouts, exactly as :func:`get_dotted` does: a nested
    ``{"event_data": {...}}`` object is returned as-is, and a flat-dotted
    ``{"event_data.source.ip": ...}`` layout is re-keyed with the prefix
    stripped so the result reads like any other ``_source``.

    Returned once per document and passed around rather than recomputed, because
    the flat branch walks every key.
    """
    nested = source.get(ENVELOPE_FIELD)
    if isinstance(nested, Mapping):
        return nested
    prefix = f"{ENVELOPE_FIELD}."
    return {key[len(prefix) :]: value for key, value in source.items() if key.startswith(prefix)}


def unwrapped(source: Mapping[str, Any], env: Mapping[str, Any], path: str) -> Any:
    """Read ``path`` from the document, falling back to its envelope.

    Absence is :func:`_is_absent`'s definition, not falsiness: a ``0`` port or a
    ``False`` flag at the top level is a real reading and must not fall through
    to the envelope.
    """
    value = get_dotted(source, path)
    if not _is_absent(value):
        return value
    return get_dotted(env, path)


def unwrapped_first_present(
    source: Mapping[str, Any], env: Mapping[str, Any], candidates: Sequence[str]
) -> Any:
    """:func:`first_present` over the document, then over its envelope.

    The whole candidate list is tried at the top level before the envelope is
    consulted, so an ECS-vs-``zeek.*`` fallback never outranks a top-level
    reading of the same logical field.
    """
    value = first_present(source, candidates)
    if value is not None:
        return value
    return first_present(env, candidates)


# ---------------------------------------------------------------------------
# Dataset identity
#
# A document's telemetry plane, ECS-first with a fallback that is not optional.
# Elastic Agent integrations that ship through a data stream may carry the plane
# ONLY in ``data_stream.dataset``: on the development grid, 632,523 documents
# have no ``event.dataset`` at all, and every single one of them has
# ``data_stream.dataset``. Eight planes were affected, including the flow, DNS,
# TLS and HTTP telemetry from the only sensor watching the live range VLANs.
#
# The consequence of reading only ``event.dataset`` was not a missing label. The
# dataset census aggregates on it, so those planes were absent from the "data
# available on this grid" block the agent is handed — it was told they do not
# exist while being perfectly able to query them — and the hunt corroboration
# gate drops a hit with no dataset as "cannot positively identify", so evidence
# found there could not support a finding.
#
# ``event.module`` is last and coarser (``network_traffic`` rather than
# ``network_traffic.dns``). It is included because 134 documents on that grid
# carry a module and no data stream, and a coarse plane beats none.
# ---------------------------------------------------------------------------

DATASET_IDENTITY: tuple[str, ...] = (
    "event.dataset",
    "data_stream.dataset",
    "event.module",
)

# The two fields that carry a DATASET NAME, in census order. ``event.module``
# is deliberately absent: it is a coarser value from the same family
# (``network_traffic`` where the dataset is ``network_traffic.dns``), so a term
# match on it selects a superset of the plane that was asked for.
DATASET_NAME_FIELDS: tuple[str, ...] = ("event.dataset", "data_stream.dataset")


def dataset_name_filter(dataset: str) -> dict[str, Any]:
    """An ES filter clause selecting ``dataset`` under either name field.

    A tool that takes a dataset name is handed one by the model, and the model
    gets its names from the ambient inventory, which lists planes found under
    both fields. Scoping such a tool to ``event.dataset`` alone answers "no
    documents" for a plane that is only ever named by ``data_stream.dataset``,
    which is indistinguishable from the plane not existing.

    A dataset with two names is matched under both. Security Onion 3.x names
    the file log ``zeek.file`` and an older grid names it ``zeek.files``.
    """
    return {
        "bool": {
            "should": [
                {"term": {f: name}}
                for name in same_dataset_names(dataset)
                for f in DATASET_NAME_FIELDS
            ],
            "minimum_should_match": 1,
        }
    }


# The datasets that carry CONNECTION records — one row per flow, with the
# responder's port in ``destination.port``.
#
# This exists because "ports this host serves" has to exclude alert documents,
# which also carry ``destination.port`` and would fill the answer with
# IDS-targeted ports the host never served. The first cut expressed that as
# ``event.dataset: zeek.conn``, which excludes alerts correctly and also
# excludes every other flow sensor.
#
# The cost of that was not theoretical. Role inference is driven entirely by
# served ports, so on a Security Onion running Elastic Agent without Zeek NO
# HOST CAN EVER BE CLASSIFIED — and every role-scoped prior on such a grid is
# permanently blind. On the measured range it was worse than that: Zeek was
# present, shipping, and emitting 885,000 documents that carried no
# ``destination.port`` at all, so the aggregation was scoped to a plane that
# could not answer while three others could.
FLOW_DATASETS: tuple[str, ...] = (
    "zeek.conn",
    "network_traffic.flow",
    "endpoint.events.network",
)


# The IANA dynamic/private range. A port at or above this is the far end of a
# dynamically negotiated channel -- RPC, NFS, passive FTP -- assigned fresh per
# connection. It is novel by construction and says nothing about what a host
# does. The DC's "services offered" listed 20 ports of which 13 were these; the
# profile builder had already learned the same lesson the hard way (its first
# four findings were all ephemeral ports).
EPHEMERAL_PORT_FLOOR = 49152


def is_peer_address(value: str) -> bool:
    """Whether an address can be another machine at all.

    Multicast, link-local, loopback, unspecified and the limited broadcast are
    the host addressing the segment or itself, not a peer. mDNS to 224.0.0.251
    and LLMNR to 224.0.0.252 appeared as the DC's top "external peers" on the
    host page, and as members of every host's peer profile — left in, a
    novel-destination prior fires on the first one a host ever sends.

    A subnet's directed broadcast (10.1.10.255) is deliberately KEPT: it is a
    real destination the host chose, and dropping it needs a guess at the mask.
    A value that is not an address at all (a hostname) is not this test's
    business and passes.
    """
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return True
    if addr.is_multicast or addr.is_link_local or addr.is_loopback or addr.is_unspecified:
        return False
    return str(addr) != "255.255.255.255"


def flow_dataset_filter() -> dict[str, Any]:
    """An ES clause selecting connection records from any flow sensor.

    Matched under BOTH dataset name fields: ``network_traffic.*`` carries no
    ``event.dataset`` at all on a stock Security Onion, so a single-field term
    silently excludes the largest flow plane on the grid.
    """
    return {
        "bool": {
            "should": [
                {"term": {name_field: dataset}}
                for dataset in FLOW_DATASETS
                for name_field in DATASET_NAME_FIELDS
            ],
            "minimum_should_match": 1,
        }
    }


def dataset_of(source: Mapping[str, Any]) -> str | None:
    """The document's telemetry plane, or None if it genuinely has no identity.

    Returns None rather than a placeholder: a caller that needs to distinguish
    "this is zeek.conn" from "this document identifies itself as nothing" is
    making a real decision, and a synthesised value would remove it.
    """
    value = first_present(source, DATASET_IDENTITY)
    if isinstance(value, list):
        value = value[0] if value else None
    return value if isinstance(value, str) and value else None


# ---------------------------------------------------------------------------
# Sensor-shipped identity
#
# A network-sensor document describes a FLOW between two endpoints; it is not
# ABOUT either of them. Where a top-level ``host.name`` / ``host.hostname``
# survives on one (a stock Filebeat / Elastic Agent pipeline — Security Onion
# strips it), that field names the box that SHIPPED the document, so reading it
# as the endpoint's identity hands every host on the segment its sensor's name.
#
# Found live on the attack range 2026-09-04: two agentless targets were both
# reported as "SR-router", the Debian router that doubles as the Zeek/Suricata
# sensor. Agentless hosts are the worst case — every document mentioning them
# is shipped by something else, so there is no correct name to fall back to.
# ---------------------------------------------------------------------------

NETWORK_SENSOR_DATASET_PREFIXES: tuple[str, ...] = ("suricata.", "zeek.", "network_traffic.")
NETWORK_SENSOR_MODULES: frozenset[str] = frozenset({"suricata", "zeek", "network_traffic"})
HOST_OWN_ADDRESSES: tuple[str, ...] = ("host.ip",)


# ---------------------------------------------------------------------------
# Endpoint-authored flows
#
# An endpoint agent writes one document for each connection and for each DNS
# lookup. It stamps its own host.name on the document and writes no host.ip. The
# document has two ends, and the name belongs to one of them: the local end. On
# a production grid, an agentless server took the name of an agent that
# connected to it, and a resolver took the name of its clients.
#
# ECS ingress and egress are host-based: egress puts the host at the source,
# ingress puts it at the destination. The perimeter values (inbound, outbound,
# internal, external) say nothing about the host, so they place no end. In a
# lookup document the resolver on port 53 can be in source.ip, so the end that
# is not on port 53 is the local end there.
# ---------------------------------------------------------------------------

# The fields that place the local end. A projection that feeds
# names_the_shipper must carry them.
LOCAL_END_FIELDS: tuple[str, ...] = (
    "network.direction",
    "event.action",
    "source.port",
    "destination.port",
)
_FLOW_ENDS: tuple[tuple[str, str], ...] = (
    ("source.ip", "source.port"),
    ("destination.ip", "destination.port"),
)
_LOCAL_END_BY_DIRECTION: dict[str, str] = {"egress": "source.ip", "ingress": "destination.ip"}
_DNS_LOOKUP_ACTIONS: frozenset[str] = frozenset({"lookup_requested", "lookup_result"})
_DNS_PORT = 53


def _strings(value: Any) -> list[str]:
    """The str members of a scalar or a list."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [item for item in value if isinstance(item, str)]
    return []


def _port(source: Mapping[str, Any], path: str) -> int | None:
    """The port at ``path`` as an int. A list gives its first member."""
    value = get_dotted(source, path)
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def canonical_ip(value: str) -> str:
    """One spelling for one address. Raises ValueError for a value that is not an address.

    An IPv4-mapped IPv6 address (``::ffff:a.b.c.d``) gives the IPv4 address.
    Elasticsearch stores the two forms as one ip value, so a term query for
    one form also selects a document that spells the other.
    """
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped.compressed
    return address.compressed


def _canonical(value: str) -> str:
    """:func:`canonical_ip` of the value. A value that is not an address is unchanged."""
    try:
        return canonical_ip(value.strip())
    except ValueError:
        return value


def _addresses_at(source: Mapping[str, Any], path: str) -> set[str]:
    """The canonical addresses at ``path``."""
    return {_canonical(value) for value in _strings(get_dotted(source, path))}


def local_end(source: Mapping[str, Any]) -> str | None:
    """The ECS field of the end that wrote the document: ``source.ip`` or ``destination.ip``.

    ``network.direction`` gives one pick: egress is the source and ingress is
    the destination. A value outside those two is ignored. Values that pick
    both ends give None. A DNS lookup action with exactly one end on port 53
    gives a second pick: the other end. Two picks that differ give None. None
    also means that no rule applies.
    """
    by_direction = {
        end
        for value in _strings(get_dotted(source, "network.direction"))
        if (end := _LOCAL_END_BY_DIRECTION.get(value.casefold())) is not None
    }
    if len(by_direction) > 1:
        return None
    direction_pick = next(iter(by_direction), None)
    port_pick: str | None = None
    actions = {value.casefold() for value in _strings(get_dotted(source, "event.action"))}
    if actions & _DNS_LOOKUP_ACTIONS:
        on_53 = [end for end, port in _FLOW_ENDS if _port(source, port) == _DNS_PORT]
        if len(on_53) == 1:
            port_pick = next(end for end, _port_path in _FLOW_ENDS if end != on_53[0])
    if direction_pick is not None and port_pick is not None and direction_pick != port_pick:
        return None
    return direction_pick or port_pick


def names_the_shipper(source: Mapping[str, Any], name: str, ip: str) -> bool:
    """True when ``name`` identifies the box that shipped ``source``, not ``ip``.

    Four tests in strict precedence:

    1. ``host.ip``: the shipping host's own address list. When it is present,
       it decides alone. The name belongs to the owner of those addresses, so
       the answer is whether ``ip`` is one of them. Addresses compare in
       canonical form.
    2. A network-sensor dataset or module. A top-level host name on such a
       document names the sensor and neither flow end.
    3. ``observer.name`` equal to the name. An observer watches something
       other than itself.
    4. ``ip`` at a flow end. An endpoint agent writes one document for each
       connection and each lookup, with its own name and no ``host.ip``. The
       name belongs to the local end only (:func:`local_end`). When the
       document does not tell the local end, the name belongs to no end.

    ``agent.name`` is deliberately NOT a test. On an endpoint's own EDR document
    the agent runs on the host, so ``agent.name == host.name`` is the *normal*
    shape; treating that as sensor evidence rejects exactly the documents this
    lane exists to read.

    The function fails open only for a document that does not put ``ip`` at a
    flow end. Such a document with no ``host.ip``, an unenumerated dataset and
    no ``observer.name`` is read as endpoint-authored. That leaves a real hole — a
    sensor shipping under a dataset nobody listed — which is why ``host.ip``
    leads: it is the one test that needs no list kept current.
    """
    owned = {_canonical(value) for value in _strings(first_present(source, HOST_OWN_ADDRESSES))}
    if owned:
        return _canonical(ip) not in owned
    dataset = get_dotted(source, "event.dataset")
    if isinstance(dataset, str) and dataset.startswith(NETWORK_SENSOR_DATASET_PREFIXES):
        return True
    module = get_dotted(source, "event.module")
    if isinstance(module, str) and module in NETWORK_SENSOR_MODULES:
        return True
    observer = get_dotted(source, "observer.name")
    if isinstance(observer, str) and observer == name:
        return True
    want = _canonical(ip)
    if not any(want in _addresses_at(source, end) for end, _port_path in _FLOW_ENDS):
        return False
    end = local_end(source)
    return end is None or want not in _addresses_at(source, end)


# Per-(index, candidates) cache of the resolved aggregation field. Once a
# candidate is confirmed to carry data on this deployment, repeated calls are
# free until the TTL lapses. Keyed on (index, tuple(candidates)) so distinct
# logical fields and index patterns never collide. Same TTL pattern as
# inventory.py's dataset-discovery cache, so a live schema migration (e.g. an
# Elastic-Agent upgrade moving data onto a different field) self-heals within
# minutes instead of requiring a process restart.
_AGG_FIELD_CACHE_TTL_SECONDS = 300.0
_AGG_FIELD_CACHE: dict[tuple[str, tuple[str, ...]], tuple[float, str]] = {}


async def _candidate_has_data(es_client: ElasticClient, index: str, field: str) -> bool:
    """True iff at least one doc in ``index`` has a value for ``field``.

    Cheapest correct probe: a ``size=0`` search with an ``exists`` filter,
    reading ``total``. Reuses :meth:`ElasticClient.search` (the only query
    method this client exposes) rather than a dedicated ``_count`` endpoint.
    """
    result = await es_client.search(
        index,
        {"exists": {"field": field}},
        size=0,
        track_total_hits=True,
    )
    return result.total > 0


async def resolve_agg_field(
    es_client: ElasticClient,
    index: str,
    candidates: Sequence[str],
    *,
    ttl_seconds: float = _AGG_FIELD_CACHE_TTL_SECONDS,
    on_probe_error: Callable[[Exception], None] | None = None,
) -> str:
    """Return the first candidate that actually has data on this deployment.

    Probes each candidate in order with the cheapest correct ``exists`` count
    and stops at the first with ``count > 0``, caching the result per
    ``(index, tuple(candidates))`` for ``ttl_seconds`` so repeated calls are
    free until the deployment's schema might plausibly have changed. On any
    error, or when no candidate has data, returns ``candidates[0]`` — the
    ECS-first default — so a query path can proceed (it never raises).

    ``on_probe_error`` makes the swallowed failure OBSERVABLE without changing
    the never-raise contract: when a probe raises, the exception is passed to
    the callback (once — the first failure aborts the walk) before the default
    is returned. A caller whose correctness depends on the field CHOICE being
    grounded — discovery's retirement gate must not treat "aggregated the
    ECS default because the probe blew up" as having read the estate — hooks
    this to count the resolution as a failed read. The all-zero fallback does
    NOT fire it: probes that ran and found no data are an observation of the
    grid, not a blind read. The callback must not raise.
    """
    cand_tuple = tuple(candidates)
    default = cand_tuple[0]
    cache_key = (index, cand_tuple)
    now = time.monotonic()
    cached = _AGG_FIELD_CACHE.get(cache_key)
    if cached is not None and now < cached[0]:
        return cached[1]

    resolved = default
    try:
        for field in cand_tuple:
            if await _candidate_has_data(es_client, index, field):
                resolved = field
                break
    except Exception as exc:
        # Never let field probing crash a query path — fall back to the
        # ECS-first default. (BLE001 is project-wide ignored; bare-broad is the
        # right call for a best-effort resolver.)
        if on_probe_error is not None:
            on_probe_error(exc)
        return default

    _AGG_FIELD_CACHE[cache_key] = (now + ttl_seconds, resolved)
    return resolved


def _clear_agg_field_cache() -> None:
    """Reset the resolver cache (test hook only)."""
    _AGG_FIELD_CACHE.clear()


# ── Detection type ────────────────────────────────────────────────────────────
#
# Which detector raised an alert. ONE derivation for every surface: the Alerts
# grid badges a group with it, and the investigation row stores it. The two
# used to disagree: the row took a "suricata" default, so the investigations
# list called a Sigma detection a Suricata one (dogfood 2026-10-01 RL5).

# The dataset of a Zeek notice. It is also the name of an operational notice.
NOTICE_DATASET = "zeek.notice"
# The Alerts page groups the notices with this prefix by their note
# (soc_ai.webui.alerts_query.NOTICE_SOURCE_OQL).
ATTACK_NOTE_PREFIX = "ATTACK"

_KIND_BY_DATASET: dict[str, str] = {
    "suricata.alert": "suricata",
    "sigma.alert": "sigma",
    NOTICE_DATASET: "notice",
}
_KIND_BY_MODULE: dict[str, str] = {
    "suricata": "suricata",
    "sigma": "sigma",
}
# The detector types an investigation row can carry. "alert" is the generic
# answer for a document that names no detector.
DETECTION_KINDS: frozenset[str] = frozenset({"suricata", "sigma", "notice", "alert"})


def detection_kind(
    dataset: Any,
    module: Any = None,
    *,
    sigma_marker: bool = False,
) -> str:
    """The detector type of an alert document: suricata, sigma, notice or alert.

    ``event.dataset`` decides first (``sigma.alert``, ``suricata.alert``,
    ``zeek.notice``). ``event.module`` decides next. ``sigma_marker`` is the
    Sigma pipeline's own field (``sigma_level``) on a document that carries
    neither. A document with none of these is a generic "alert", never a
    named detector: naming a detector is a claim about where it came from.
    """
    ds = str(dataset or "").strip().lower()
    if ds in _KIND_BY_DATASET:
        return _KIND_BY_DATASET[ds]
    mod = str(module or "").strip().lower()
    if mod in _KIND_BY_MODULE:
        return _KIND_BY_MODULE[mod]
    if sigma_marker:
        return "sigma"
    return "alert"


def detection_kind_of_source(source: Mapping[str, Any]) -> str:
    """:func:`detection_kind` for a raw ``_source`` document."""

    def _scalar(path: str) -> Any:
        v = get_dotted(source, path)
        if isinstance(v, list):
            return v[0] if v else None
        return v

    return detection_kind(
        _scalar("event.dataset"),
        _scalar("event.module"),
        sigma_marker=get_dotted(source, "sigma_level") is not None,
    )


def detection_name_of_source(
    source: Mapping[str, Any], *, notices_by_note: bool = True
) -> str | None:
    """The name of a detection: the name of its row on the Alerts page.

    The Alerts page reads the verdicts of a row by its name, so an
    investigation carries the same name. ``rule.name`` decides first. A Zeek
    notice has no rule: the page groups an ``ATTACK`` notice by
    ``notice.note``, and an operational notice stays in the row of its
    dataset. ``event.dataset`` and then ``event.category`` name any other
    document.

    ``notices_by_note`` is the setting ``webui_extra_detections``. With it
    off, the page has no row for a note.
    """

    def _first(path: str) -> str | None:
        v = get_dotted(source, path)
        if isinstance(v, (list, tuple)):
            v = v[0] if v else None
        return str(v) if v else None

    rule = _first("rule.name")
    if rule:
        return rule
    dataset = _first("event.dataset")
    if notices_by_note and dataset == NOTICE_DATASET:
        note = _first("notice.note")
        if note and note.startswith(ATTACK_NOTE_PREFIX):
            return note
    return dataset or _first("event.category")


def is_notice_name(name: str | None) -> bool:
    """Whether :func:`detection_name_of_source` gives this name to a Zeek notice alone.

    A note has the form ``Module::Name``. A Suricata rule can start with the
    word ``ATTACK`` too, so the two colons count.
    """
    return name is not None and (
        name == NOTICE_DATASET or name.startswith(f"{ATTACK_NOTE_PREFIX}::")
    )


def detection_kind_of_alert_payload(alert: Mapping[str, Any]) -> str | None:
    """:func:`detection_kind` for a stored ``SoAlert`` dump.

    None when the dump names no dataset, no module and no Sigma marker. The
    caller then keeps what it has: a dump that says nothing is not evidence.
    """
    raw = alert.get("raw")
    raw_map: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}
    dataset = alert.get("event_dataset")
    module = alert.get("event_module")
    marker = get_dotted(raw_map, "sigma_level") is not None
    if not dataset and not module and not marker:
        return None
    return detection_kind(dataset, module, sigma_marker=marker)
