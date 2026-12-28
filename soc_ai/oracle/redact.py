"""Field-aware, learning redacter for structured SO/ECS case payloads.

:func:`sanitize_case` is the high-level entry point that replaces the plain
:func:`~soc_ai.oracle.sanitize.sanitize` call in :mod:`soc_ai.oracle.client`.
It performs a **two-pass** sweep over the structured dict:

**Pass 1 — field-aware harvest:**
Walk the dict path-aware.  For every ECS/SO field whose *role* is known
(HOST / USER / IP / DOMAIN), tokenize its value directly via
:meth:`~soc_ai.oracle.sanitize.Mapping.label_for`.  This *learns* the real
value into the mapping even when it has no detectable shape (bare hostnames
like ``FINANCE-PC``, bare usernames like ``jsmith``).

**Pass 2 — global scan:**
Walk every string in the dict.  For each one:
  (a) Replace any value learned in Pass 1 (from ``mapping.forward``) that
      appears as a word-boundary match — so a bare hostname learned from
      ``host.name`` is also redacted inside ``message`` / ``payload_printable``.
      Short learned values (≤3 chars) are NOT propagated globally to avoid
      corrupting public IOCs (e.g. a learned ``dc`` would corrupt
      ``dc.evil.com``).  They are still tokenised in their own structured field
      via Pass 1.
  (b) Apply the existing shape-based rules via the internal
      :func:`~soc_ai.oracle.sanitize._sanitize_str` logic (private IPs, MACs,
      suffix-FQDNs, internal emails, /home users).

Order matters: Pass 1 (learn) MUST complete before Pass 2 (replace) so
learned names propagate to free-text fields.

**Field policy:**

HOST (tokenised unconditionally):
  ``host.name``, ``hostname``, ``host_name``, ``agent.name``, ``agent_name``,
  ``observer.name``, ``observer_name``, ``beat.hostname``,
  ``related.hosts`` (list — each element),
  bare ``name`` leaf ONLY when its direct parent key is ``host``, ``agent``, or
  ``observer``.

USER (tokenised unconditionally):
  ``user.name``, ``user_name``, ``username``, ``related.user``,
  ``source.user.name``, ``destination.user.name``,
  bare ``name`` leaf ONLY when parent is ``user``.

IP (tokenised only when RFC-1918 / CGNAT / link-local / loopback — public passes):
  ``source.ip``, ``source_ip``, ``src_ip``,
  ``destination.ip``, ``destination_ip``, ``dest_ip``, ``dst_ip``,
  ``ip``, ``related.ip``, ``id.orig_h``, ``id.resp_h``.
  (``community_id`` / ``network.community_id`` is NOT an IP — left alone.)

DOMAIN (tokenised only when ending in an internal suffix — public passes):
  ``dns.question.name``, ``domain``, ``host.domain``.

DOMAIN_LIKE — Zeek protocol-identity fields (SNI / HTTP Host / DNS query):
  ``zeek_ssl_server_name``, ``zeek_http_host``, ``zeek_dns_query``,
  ``dns_query``, ``alert.zeek_ssl_server_name``, ``alert.zeek_http_host``,
  ``alert.dns_query``.
  These legitimately carry *public* values (external SNIs, public Host headers,
  public DNS queries) so they are NOT blanket-tokenised.  Instead, per-value
  gating applies:

  - Single-label value (no dot, e.g. ``PRINTSRV``, ``INTRANET``) → **tokenise**
    as HOST.  Public hostnames are FQDNs; a single-label SNI/Host/DNS query is
    internal (mDNS / LLMNR / NetBIOS).
  - Ends in a configured internal suffix (e.g. ``.lan``, ``.local``) →
    **tokenise** as HOST.
  - Dotted public FQDN (e.g. ``mail.google.com``, ``cdc.gov``) → **PASS**
    (Oracle needs it to reason about real threats).

  List-valued companions (``typed_zeek.sni_servers``, ``typed_zeek.http_hosts``,
  ``typed_zeek.dns_queries``) apply the same per-element gating.

Flat-dotted keys (``"source.ip"``) and nested dicts (``{"source": {"ip": ...}}``)
are handled identically — :func:`_harvest_pass` normalises both via a
path-aware walker.

**The flat SoAlert fields from** :class:`~soc_ai.so_client.models.SoAlert`
(``source_ip``, ``destination_ip``, ``host_name``, ``user_name``) use
underscore aliases that are included in the policy map and matched before any
nested walk, so the compact :func:`model_dump` representation used in the case
dict is fully covered.
"""

from __future__ import annotations

import functools
import ipaddress
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from soc_ai.oracle._cred_data import (
    COMMON_ENGLISH_WORDS,
    CRED_KEYS,
    CRED_VALUE_STOPSET,
    plausible_credential_value,
    plausible_learned_host,
    plausible_netbios_domain,
)
from soc_ai.oracle._evidence_words import is_evidence_word
from soc_ai.oracle.credentials import mask_credentials
from soc_ai.oracle.sanitize import (
    _DEFANG_DOT_RE,
    _DEFANG_HXXP_RE,
    Mapping,
    _is_private_ipv4,
    _is_private_ipv6,
    _reserve_planted_labels,
    _resolve_suffixes,
    _sanitize_str,
    alias_first_label,
    keep_each_key,
    label_path_users,
    labels_before_suffix,
)

# ---------------------------------------------------------------------------
# Field policy  (category → set of dotted-path field names)
# ---------------------------------------------------------------------------

# HOST fields: tokenised unconditionally (bare names have no detectable shape).
_HOST_FIELDS: frozenset[str] = frozenset(
    {
        "host.name",
        "host.hostname",
        "host_hostname",
        "hostname",
        "host_name",
        "agent.name",
        "agent_name",
        "observer.name",
        "observer_name",
        "beat.hostname",
        # The agent that wrote a host's documents, as the host coverage of an
        # enriched alert names it (``host_coverage[].coverage.agents[].name``).
        # soc-ai resolves it for a network alert that holds no ``host.name``,
        # so nothing else taught the guard the name (finding D3).
        "agents.name",
        # Suricata EVE NTLMSSP inside an SMB event: the client host.
        "ntlmssp.host",
        # The name the RDP client sends, and the FQDN of a DHCP client or of
        # an NTLM server: each names an internal machine (finding N5 of the
        # recheck). A dotted value also teaches its short name.
        "rdp.client_name",
        "dhcp.client_fqdn",
        "ntlm.server_dns_computer_name",
    }
)

# USER fields: tokenised unconditionally.
_USER_FIELDS: frozenset[str] = frozenset(
    {
        "user.name",
        "user_name",
        "username",
        "related.user",
        "source.user.name",
        "destination.user.name",
        # The other ECS user leaves the OQL whitelist lets the model query
        # (finding D5 of the review of item 3). ``user.name`` alone was known,
        # so the target of a privilege change or a ``runas`` went out in clear.
        "user.target.name",
        "user.effective.name",
        "user.changes.name",
        "user.full_name",
        # Zeek RDP: the user name the client sent in the connection cookie.
        "rdp.cookie",
        # osquery result rows that name the account in a ``user`` column.
        "osquery.user",
        # Suricata EVE NTLMSSP inside an SMB event: the account.
        "ntlmssp.user",
        # The account of a log in, in the fields of the SSH, FTP and system
        # modules, and the client of a Suricata EVE Kerberos record (finding N5
        # of the recheck).
        "ssh.user",
        "ftp.user",
        "system.auth.user",
        "system.auth.ssh.user",
        "krb5.cname",
    }
)

# The email address of an internal account (finding N5 of the recheck). The
# whole address gets an EMAIL label, and its local part a USER label, so the
# account name in free text is replaced too.
_USER_EMAIL_FIELDS: frozenset[str] = frozenset({"user.email"})

# USER fields whose value is an account id: a SID or a uid number. The value
# gets its label where the whole field equals it, and it is never written into
# free text: a uid of ``1000`` would otherwise replace every 1000 in a message.
_USER_ID_FIELDS: frozenset[str] = frozenset({"user.id", "user.target.id", "user.effective.id"})

# The account ids every host has (LocalSystem, LocalService, NetworkService,
# the builtin groups, a low uid). The analyst path leaves them readable, the
# same rule as the credential stopset for a name.
_BUILTIN_USER_ID_RE = re.compile(r"^(?:\d{1,3}|S-1-5-(?:18|19|20|32-\d+))$", re.IGNORECASE)

# Winlog leaves whose value is an LDAP distinguished name of an account
# (``CN=jdoe,OU=Staff,DC=corp,DC=example``). The whole DN and its first CN are
# USER values, matched case-insensitively on the last path segment.
_WINLOG_DN_USER_LEAF_KEYS: frozenset[str] = frozenset({"membername", "objectdn"})

# The same rule on a full path: the object of an LDAP operation (finding N5 of
# the recheck).
_DN_USER_FIELDS: frozenset[str] = frozenset({"ldap.object"})

# Fields whose value is the subject of a certificate, ``CN=filesrv,O=Example``.
# The common name takes the DOMAIN_LIKE rule: a single-label name or one on an
# internal suffix gets a host label, and a public name passes (finding N5 of
# the recheck).
_CERT_SUBJECT_FIELDS: frozenset[str] = frozenset(
    {"ssl.subject", "tls.subject", "x509.certificate.subject", "x509.subject.common_name"}
)
_DN_CN_RE = re.compile(r"^\s*CN=((?:[^,\\]|\\.)+)", re.IGNORECASE)

# USER fields that go through the credential-stopset gate instead of the
# unconditional route above.  Zeek's ``kerberos.client`` carries a ``user/REALM``
# principal — an account name and the AD realm in one string, sitting in no ECS
# user field and with no regex shape the wire gate catches, so it egressed raw.
# It cannot join ``_USER_FIELDS``: Zeek logs ``-`` for an absent client on a large
# share of ``kerberos.log`` records, and an unconditional USER label for ``-``
# would propagate into every hyphen of free text (``logon type 3 - see details``).
# Matched as a dotted-path suffix, so ``zeek.kerberos.client`` is covered too.
# ``kerberos.service`` joins it: its value is a service principal such as
# ``cifs/filesrv``, which names an internal host and the account of a service.
_GATED_USER_FIELDS: frozenset[str] = frozenset(
    {"kerberos.client", "kerberos.service", "krb5.sname"}
)

# The gated fields whose value is a service principal: ``cifs/filesrv``. The
# host part also takes the DOMAIN_LIKE rule, so a single-label host or one on
# an internal suffix gets a host label of its own.
_SPN_FIELDS: frozenset[str] = frozenset({"kerberos.service", "krb5.sname"})

# Winlog/EVTX credential LEAF keys — matched case-insensitively against the last
# path segment, wherever they nest (``winlog.event_data.TargetUserName``). These
# carry the account name verbatim and are not in ``_USER_FIELDS``. The credential
# stopset still applies, so a universal built-in (``SYSTEM`` / ``-`` / ``ANONYMOUS
# LOGON``) is not tokenised — matching the free-text credential rule's discipline.
_WINLOG_USER_LEAF_KEYS: frozenset[str] = frozenset(
    # ``servicename`` joins the account leaves because on 4768/4769 its value is
    # a service-principal name, which IS an account (``svc_sql``, ``MSSQLSvc/...``).
    # Left unclassified it reached the backstop and came back an opaque mask, which
    # is safe but loses Kerberoast attribution entirely; harvested as USER it
    # tokenises, correlates with the same account elsewhere, and desanitises back.
    {
        "targetusername",
        "subjectusername",
        "samaccountname",
        "accountname",
        "servicename",
        # The account of an outbound logon (event 4648): finding N5 of the recheck.
        "targetoutboundusername",
    }
)

# Winlog leaves whose value is a user principal name, ``jdoe@corp.example``.
# The whole value and the account part are USER values.
_WINLOG_UPN_LEAF_KEYS: frozenset[str] = frozenset({"userprincipalname"})

# Winlog/EVTX HOST LEAF keys — the parallel of ``_WINLOG_USER_LEAF_KEYS`` for
# hostnames.  Matched case-insensitively against the last path segment, wherever
# they nest (``winlog.event_data.TargetServerName``, a raw ``t_get_event_raw``
# ``_source``, or an OQL hit).  Their VALUE is a bare internal hostname that sits
# in no ECS host field, so the field-aware harvest never classified it and a
# single-label NetBIOS name (``FILESRV`` / ``PDC01``) has no regex shape the wire
# gate could catch — it egressed raw.  Route them onto HOST unconditionally, the
# same policy as ``host.name`` (NOT the credential-stopset gate the USER leaf
# uses: an internal host is legitimately named ``MAIL`` / ``PROXY`` / ``BACKUP``,
# all of which live in the username stopset, so gating on it would re-open the
# leak).  Only keys whose value is a hostname belong here — a domain/FQDN-only or
# non-host key would over-redact.
_WINLOG_HOST_LEAF_KEYS: frozenset[str] = frozenset(
    {
        "targetservername",
        "workstation",
        "workstationname",
        "sourceworkstation",
        "machinename",
        "computer",
        "computername",
        "targetcomputer",
        "hostname",
        # Remaining unambiguous internal host-bearing leaves.  ``callercomputername``
        # (a ``\\``-prefixed NetBIOS name), ``clientname`` / ``remotehost`` /
        # ``remotemachine`` (RDP/TS session endpoints), ``dnshostname`` (the AD
        # computer's own DNS name — always internal), ``targethostname``.  Excluded:
        # ``ServerName`` (can legitimately be an EXTERNAL host), and any domain/FQDN
        # or path leaf (would over-redact).
        "callercomputername",
        "clientname",
        "dnshostname",
        "targethostname",
        "remotehost",
        "remotemachine",
        # The ECS-flattened spellings the OQL whitelist exposes to the local loop:
        # winlogbeat's own ``winlog.computer_name`` (top-level, not under
        # ``event_data``) and Zeek NTLM's ``ntlm.server_nb_computer_name`` (the
        # server's bare NetBIOS name).  Their FQDN-valued siblings
        # (``server_dns_computer_name``, ``dhcp.client_fqdn``) stay with the
        # suffix rule, per the domain/FQDN exclusion above.
        "computer_name",
        "server_nb_computer_name",
    }
)

# Winlog leaves whose value names a host that can be internal or external:
# the Sysmon network event names the other end, and ``ServerName`` can be a
# public server. They take the DOMAIN_LIKE rule: a single-label name or one on
# an internal suffix gets a host label, and a public FQDN passes (finding N5
# of the recheck).
_WINLOG_DOMAIN_LIKE_LEAF_KEYS: frozenset[str] = frozenset(
    {"destinationhostname", "sourcehostname", "servername"}
)

# IP fields: tokenised only when the value is a private/internal address.
_IP_FIELDS: frozenset[str] = frozenset(
    {
        "source.ip",
        "source_ip",
        "src_ip",
        "destination.ip",
        "destination_ip",
        "dest_ip",
        "dst_ip",
        "ip",
        "id.orig_h",
        "id.resp_h",
    }
)

# DOMAIN fields: tokenised only when the value ends in an internal suffix.
# ``dns.query.name`` sits beside ``dns.question.name`` because THIS grid populates
# the ``query`` spelling on raw ES docs / OQL hits — a case where the two ECS
# aliases for the same value are not interchangeable, and covering only one let an
# internal-suffix DNS name egress under the other (finding oracle-tool-result-leak).
_DOMAIN_FIELDS: frozenset[str] = frozenset(
    {
        "dns.question.name",
        "dns.query.name",
        # Suricata EVE: the query name of a DNS record, at the top of the
        # record and in each query (finding N5 of the recheck).
        "dns.rrname",
        "query.rrname",
        "domain",
        "host.domain",
    }
)

# The DNS spellings of ``_DOMAIN_FIELDS``. A single-label value there is a host
# (an LLMNR or a NetBIOS query for ``filesrv``), the same rule as DOMAIN_LIKE,
# so it gets a HOST label that also replaces it in free text (finding D5). A
# single-label value of the other DOMAIN fields is a realm (``CORP``) and gets
# the realm rule: a label in its field, no propagation.
_DNS_DOMAIN_FIELDS: frozenset[str] = frozenset(
    {"dns.question.name", "dns.query.name", "dns.rrname", "query.rrname"}
)

# Winlog/EVTX DOMAIN LEAF keys. Matched case-insensitively against the last path
# segment, the same shape as the USER and HOST leaf sets above. Their value is
# the AD domain or NetBIOS realm (``RANGE.LAB`` / ``RANGE``), which names the
# organisation as plainly as a hostname does. These became reachable when the
# OQL whitelist gained the Windows Security leaves the identity detections turn
# on, so they are classified here in the same change rather than left to the
# allow-known-safe backstop: the backstop would mask them, which is safe but
# costs the Oracle the ability to tell two realms apart.
_WINLOG_DOMAIN_LEAF_KEYS: frozenset[str] = frozenset(
    {"subjectdomainname", "targetdomainname", "domainname", "dnsdomainname"}
)

# List-valued HOST fields: every element of the list is tokenised.
# ``coverage.names`` and ``searched.names`` are the names a host coverage read
# searched for: the enriched alert's ``host_coverage[].coverage.names`` and the
# ``coverage.searched.names`` of a ``t_host_dossier`` result (finding D3).
_HOST_LIST_FIELDS: frozenset[str] = frozenset({"related.hosts", "coverage.names", "searched.names"})

# List-valued IP fields: every element of the list is tokenised (if private).
_IP_LIST_FIELDS: frozenset[str] = frozenset({"related.ip", "host.ip"})

# The hosts of the finding a hunt-finding run judges (change E). The hunt
# writes each element as an address, a bare name, or ``name (role, ip)`` as
# HOST_NAMING_RULE asks. The default single-shot path runs no backstop, so an
# element the harvest did not learn reached the Oracle raw, in the list and in
# the title beside it. See :func:`_harvest_claim_host`.
_CLAIM_HOST_LIST_FIELDS: frozenset[str] = frozenset({"subject_claim.hosts"})

# ``name (role, ip)``: the leading token, then an optional parenthesised tail.
_CLAIM_HOST_RE = re.compile(r"^\s*([^\s(),]+)\s*(?:\(([^()]*)\))?\s*$")

# DOMAIN_LIKE fields — Zeek protocol-identity fields (SNI / HTTP Host / DNS query).
# Gated per value: single-label → tokenise; internal suffix → tokenise; public FQDN → PASS.
# Covers both the flat SoAlert field names (from model_dump) and full nested paths.
_DOMAIN_LIKE_FIELDS: frozenset[str] = frozenset(
    {
        # Flat SoAlert field names (as produced by model_dump)
        "zeek_ssl_server_name",
        "zeek_http_host",
        "zeek_dns_query",
        "dns_query",
        # Nested alert.* paths (e.g. when the alert dict is wrapped under "alert")
        "alert.zeek_ssl_server_name",
        "alert.zeek_http_host",
        "alert.zeek_dns_query",
        "alert.dns_query",
        # t_decode_payload's L7-sniff leaves — its OWN spellings, distinct from
        # the zeek_* ones above (``http_host`` ≠ ``zeek_http_host``); an SNI /
        # Host / DNS name recovered from decoded bytes is gated identically
        # (finding oracle-tool-result-leak).
        "dns_qname",
        "http_host",
        "tls_sni",
        # t_host_summary's top-DNS leaf: ``top_dns: [{value, count_in_sample}]``.
        # A single-label / internal-suffix query name the host reached for is an
        # internal identifier under a generic ``value`` key the harvest could not
        # otherwise classify.
        "top_dns.value",
        # The ECS and protocol spellings the OQL whitelist exposes (finding D5):
        # the TLS SNI, the HTTP Host of a virtual host, and the destination or
        # server name of a connection. A single-label value or one on an
        # internal suffix is a host. A public FQDN passes.
        "ssl.server_name",
        "tls.client.server_name",
        "tls.server_name",
        "http.virtual_host",
        "destination.domain",
        "source.domain",
        "server.domain",
        "client.domain",
        "url.domain",
        # ``*.address`` holds an IP literal or a name. An IP literal takes the
        # IP rule, see :func:`_try_harvest_scalar`.
        "destination.address",
        "source.address",
        "server.address",
        "client.address",
        # Suricata EVE: the SNI of a TLS record (finding N5 of the recheck).
        "tls.sni",
        # The name and the data of a DNS answer. The data can be an address,
        # and an address takes the IP rule.
        "dns.answers.name",
        "dns.answers.data",
        "x509.san.dns",
    }
)

# DOMAIN_LIKE fields whose value is a URL. The host of the URL takes the
# DOMAIN_LIKE rule, and an address host the IP rule (finding N5 of the
# recheck: ``http://hrdb/portal`` in a referrer went out in clear).
_URL_FIELDS: frozenset[str] = frozenset(
    {
        "url.full",
        "url.original",
        "http.request.referrer",
        "http.http_refer",
        "http.referrer",
    }
)

# DOMAIN_LIKE fields whose value can also be an IP literal.
_ADDRESS_FIELDS: frozenset[str] = frozenset(
    {
        "destination.address",
        "source.address",
        "server.address",
        "client.address",
        "dns.answers.data",
    }
)

# Suricata EVE NTLMSSP domain: a realm, so the realm rule of the winlog domain
# leaves applies (a label in its field, no propagation).
_REALM_FIELDS: frozenset[str] = frozenset({"ntlmssp.domain", "krb5.realm"})

# List-valued DOMAIN_LIKE fields — typed_zeek collections; each element is gated.
_DOMAIN_LIKE_LIST_FIELDS: frozenset[str] = frozenset(
    {
        "typed_zeek.sni_servers",
        "typed_zeek.http_hosts",
        "typed_zeek.dns_queries",
        "sni_servers",
        "http_hosts",
        "dns_queries",
    }
)

# Parent keys that promote a bare "name" leaf into HOST/USER category.
_HOST_PARENT_KEYS: frozenset[str] = frozenset({"host", "agent", "observer"})
_USER_PARENT_KEYS: frozenset[str] = frozenset({"user"})


# ---------------------------------------------------------------------------
# Pattern-based bare-hostname detection (secondary; for free-text / message
# fields where no field role disambiguates the value).
# ---------------------------------------------------------------------------
#
# THE GAP this closes: a NetBIOS / Windows-style bare hostname (``DESKTOP-AB12``,
# ``WIN-7G3K9J2``, ``FINANCE-PC``) that appears ONLY inside a free-text field
# (``message``, ``payload_printable``, an alert title) and NOT in any structured
# host field is never learned by Pass 1, so it would egress verbatim.
#
# CONSERVATISM (privacy-vs-utility tradeoff — see module docstring + return):
# We deliberately match ONLY values that carry a *structural* Windows/NetBIOS
# computer-name signal, never an arbitrary uppercase token.  A value qualifies
# when its single label (no dot) is uppercase-alphanumeric-with-hyphens AND it
# bears one of the well-known auto-generated computer-name affixes:
#   prefix:  DESKTOP- / LAPTOP- / WIN- / WORKSTATION- / PC- / WKS- / SRV- / DC-
#   suffix:  -PC / -LAPTOP / -DESKTOP / -WKS / -WS / -WORKSTATION / -SRV / -PStn
# This keeps false positives near-zero: it will NOT fire on dictionary words,
# rule/signature names ("ET MALWARE …", "GPL ATTACK_RESPONSE"), product strings
# ("Windows", "PowerShell"), or public domains (which always contain a dot and
# never have a bare structural affix at a word boundary).
#
# A dot anywhere in the candidate disqualifies it (public FQDNs have dots; a
# real NetBIOS name never does), so ``DESKTOP-AB12.example.com`` is left wholly
# untouched here — its suffix-FQDN-ness is the suffix rules' job, not ours.  The
# full stop that ends a sentence is no such dot: ``box DESKTOP-AB12. Next`` holds
# a bare name (finding F7).

# Prefix form: AFFIX- then >=1 alnum char.  e.g. DESKTOP-AB12, WIN-7G3K9J2, PC-01.
_NETBIOS_PREFIX_RE = re.compile(
    r"(?<![\w.-])"
    r"(?:DESKTOP|LAPTOP|WIN|WORKSTATION|PC|WKS|SRV|DC)-[A-Z0-9-]*[A-Z0-9]"
    r"(?![\w-]|\.[\w-])",
    re.IGNORECASE,
)

# Suffix form: BODY then -AFFIX.  e.g. FINANCE-PC, RECEPTION-LAPTOP, BUILD-SRV.
_NETBIOS_SUFFIX_RE = re.compile(
    r"(?<![\w.-])"
    r"[A-Z0-9][A-Z0-9-]*-(?:PC|LAPTOP|DESKTOP|WKS|WS|WORKSTATION|SRV)"
    r"(?![\w-]|\.[\w-])",
    re.IGNORECASE,
)

# A handful of multi-word public/product strings that happen to contain a
# qualifying affix as a substring are NOT a concern: both patterns are anchored
# at non-word boundaries and require the affix to be hyphen-joined, so e.g.
# "ATTACK_RESPONSE" (underscore, not hyphen) and "Endpoint-Protection" (affix
# not in our allow-set) never match.


def _redact_netbios_hostnames(text: str, mapping: Mapping) -> str:
    """Tokenise NetBIOS/Windows-style bare hostnames found in free text.

    Each distinct match is registered via :meth:`Mapping.label_for` as a HOST,
    so it round-trips on :func:`desanitize` and becomes a known value for the
    residue gate.  Matching is case-insensitive but the original surface form is
    learned so rehydration restores the exact bytes.
    """

    def _sub(m: re.Match[str]) -> str:
        return mapping.label_for(m.group(0), "HOST", text_rule="NetBIOS name")

    text = _NETBIOS_PREFIX_RE.sub(_sub, text)
    text = _NETBIOS_SUFFIX_RE.sub(_sub, text)
    return text


# ---------------------------------------------------------------------------
# Credential-context username detection (free-text fields)
# ---------------------------------------------------------------------------
#
# THE GAP this closes: a bare username that appears ONLY inside a free-text
# field in an unambiguous credential context — ``user=jdoe``, ``username: svc-bak``,
# ``ACMECORP\jdoe`` — and NEVER in a structured user field.  Pass 1 never learns
# it (no field role) and the shape rules (private-IP / MAC / suffix-FQDN) never
# fire on it, so it would egress verbatim to the cloud Oracle.
#
# CONSERVATISM: we anchor on the credential KEY (``user=`` / ``username:`` / …)
# or the NetBIOS ``DOMAIN\`` separator, so we never tokenise an arbitrary word —
# only the token a log line explicitly labels as an account.  Universal built-in
# accounts (``root``, ``SYSTEM``, ``Administrator``, ``guest`` …) and non-username
# tokens (booleans, status words, pure numbers) are left untouched: they carry no
# internal-identifying signal and the Oracle benefits from seeing them.  Public
# emails (``user=alice@gmail.com``) are left to the email rule via a trailing
# ``(?![\w@-])`` guard that refuses to match when an ``@`` follows the value.

# Credential keys — SHARED with the residue net via :mod:`soc_ai.oracle._cred_data`
# so the two independent regex engines cannot silently diverge (finding
# oracle-cred-twin-nets).  ``(?<![\w.])`` (applied where this alternation is
# embedded below) rejects the ``user`` inside ``superuser`` / ``a.user``.
_CRED_KEYS = CRED_KEYS

# A username value: starts and ends alphanumeric, inner ``. _ -`` allowed.  The
# trailing ``(?![\w@-])`` forces a maximal match AND rejects the whole match when
# an ``@`` follows (i.e. it's the local-part of an email — the email rule's job).
_CRED_VALUE = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?"

# ``sep`` tolerates a closing quote BETWEEN key and the ``:``/``=`` separator, so
# the JSON rendering ``"TargetUserName": "<val>"`` is covered (the quote that
# closes the key previously defeated the match) as well as the ordinary
# ``key="value"`` opening-quote form.
_CRED_KV_RE = re.compile(
    r"(?P<key>(?<![\w.])(?:" + _CRED_KEYS + r"))"
    r"(?P<sep>\s*\"?\s*[:=]\s*\"?)"
    r"(?P<val>" + _CRED_VALUE + r")"
    r"(?![\w@/-])",
    re.IGNORECASE,
)

# The literal 4624/4625 message rendering: ``Account Name:  <user>`` (the label is
# two space-joined words, matching no key alternation) and its domain sibling
# ``Account Domain:  <DOMAIN>``.  The value runs after the ``:`` + whitespace.
_CRED_ACCOUNT_NAME_RE = re.compile(
    r"(?P<key>Account Name\s*:\s+)(?P<val>" + _CRED_VALUE + r")(?![\w@/-])",
    re.IGNORECASE,
)
_CRED_ACCOUNT_DOMAIN_RE = re.compile(
    r"(?P<key>Account Domain\s*:\s+)(?P<val>" + _CRED_VALUE + r")(?![\w@/-])",
    re.IGNORECASE,
)

# NetBIOS / down-level logon name: ``DOMAIN\user``.  The leading ``(?<![\w.\\])``
# rejects a preceding backslash so Windows paths (``C:\Users\jdoe``, UNC
# ``\\srv\share``) are not mis-read as a NetBIOS domain.  ``dom`` requires ≥2 chars
# (``[A-Za-z0-9]`` + ``{1,62}``) so a single drive letter (``C\…``) is not taken as
# a domain; it accepts ``_``/``.`` so an already-tokenised ``HOST_01\jdoe`` still
# has its user component redacted.  The separator is ``\\{1,2}`` (captured and
# reproduced verbatim) because a winlog / nested-JSON message field carries the
# down-level name with TWO literal backslashes (``DOMAIN\\jdoe``); the single form
# is the common case.
_CRED_NETBIOS_RE = re.compile(
    r"(?<![\w.\\])(?P<dom>[A-Za-z0-9][A-Za-z0-9._-]{1,62})(?P<sep>\\{1,2})"
    r"(?P<usr>" + _CRED_VALUE + r")(?![\w\\@-]|\.[\w-])"
)

# Tokens that are NOT internal-identifying usernames — never tokenise these.
# SHARED with the residue net via :mod:`soc_ai.oracle._cred_data` so a stopword
# added here cannot diverge from the net that would still flag it (finding
# oracle-cred-twin-nets).
_CRED_VALUE_STOPSET: frozenset[str] = CRED_VALUE_STOPSET

# NetBIOS authorities that are universal, not internal-identifying domains.  The
# bare ``nt`` covers the ``Account Domain:  NT AUTHORITY`` / ``NT SERVICE`` message
# rendering, where the value capture stops at the first space and yields only
# ``NT`` — the phrase forms never match a single captured token.
_NT_DOMAIN_STOPSET: frozenset[str] = frozenset(
    {"nt", "nt authority", "authority", "builtin", "nt service"}
)

# Registry hives (and the like) that a ``HIVE\Subkey`` path shares the
# ``TOKEN\TOKEN`` shape of a down-level logon name.  A path is NOT a credential;
# reject the NetBIOS match when the left token is one of these technical prefixes
# so ``HKLM\Software`` is left verbatim (multi-segment paths are already rejected
# by the trailing ``(?![\w\\@-]|\.[\w-])`` — this covers the single-separator 2-segment
# case a structural constraint cannot distinguish from ``DOMAIN\user``).
_NONDOMAIN_PREFIXES: frozenset[str] = frozenset({"hklm", "hkcu", "hkcr", "hku", "hkcc"})

_OPAQUE_LABEL_FULL_RE = re.compile(r"(?:USER|HOST|IP|MAC|EMAIL)_\d+\Z")


def _is_nondomain_prefix(tok: str) -> bool:
    """True iff *tok* is a registry hive / non-domain technical prefix, so a
    ``tok\\segment`` match is a filesystem/registry PATH, not a NetBIOS logon."""
    low = tok.lower()
    return low in _NONDOMAIN_PREFIXES or low.startswith("hkey")


def _is_nonusername_token(val: str) -> bool:
    """True iff *val* must NOT be tokenised as a username.

    Skips opaque labels (already redacted), universal built-in accounts,
    booleans / status words, pure-numeric ids, and anything with no letter.
    """
    if _OPAQUE_LABEL_FULL_RE.match(val):
        return True
    if val.lower() in _CRED_VALUE_STOPSET:
        return True
    if val.isdigit():
        return True
    if not plausible_credential_value(val):
        return True
    return not any(c.isalpha() for c in val)


def _redact_credentials(text: str, mapping: Mapping) -> str:
    """Tokenise usernames that appear in an explicit credential context.

    Handles ``key=value`` / ``key: value`` forms (``user``, ``username``,
    ``account``, ``logon``, ``samaccountname`` …) and NetBIOS ``DOMAIN\\user``
    logon names.  Each redacted value is learned via :meth:`Mapping.label_for`
    so it round-trips on :func:`desanitize` and is covered by the residue gate.

    Redaction is IN-PLACE only: unlike a structured host/user field, a value
    matched here is NOT globally propagated to other fields via ``_replace_learned``
    (we deliberately do not learn it in Pass 1).  A free-text ``user=<x>`` match is
    lower-confidence than a typed field, so propagating it could corrupt a public
    IOC that happens to follow ``user=`` (e.g. ``user=mimikatz`` → every
    ``mimikatz`` in the payload).  If the same internal username also appears bare
    elsewhere, the independent residue gate fails closed on it (safe) rather than
    risk corrupting the Oracle's view of public threat infrastructure.
    """

    def _kv_sub(m: re.Match[str]) -> str:
        val = m.group("val")
        if _is_nonusername_token(val):
            return m.group(0)
        return f"{m.group('key')}{m.group('sep')}{mapping.label_for(val, 'USER')}"

    text = _CRED_KV_RE.sub(_kv_sub, text)

    # 4624/4625 ``Account Name:`` (a USER) and ``Account Domain:`` (a HOST/NetBIOS
    # domain).  Both preserve the ``key`` prefix (label + separator) verbatim; the
    # ``key`` group already carries the ``:`` and trailing whitespace, so there is
    # no separate ``sep`` group here.
    def _acct_name_sub(m: re.Match[str]) -> str:
        val = m.group("val")
        if _is_nonusername_token(val):
            return m.group(0)
        return f"{m.group('key')}{mapping.label_for(val, 'USER')}"

    text = _CRED_ACCOUNT_NAME_RE.sub(_acct_name_sub, text)

    def _acct_domain_sub(m: re.Match[str]) -> str:
        val = m.group("val")
        if val.lower() in _NT_DOMAIN_STOPSET or _OPAQUE_LABEL_FULL_RE.match(val):
            return m.group(0)
        return f"{m.group('key')}{mapping.label_for(val, 'HOST', text_rule='account domain')}"

    text = _CRED_ACCOUNT_DOMAIN_RE.sub(_acct_domain_sub, text)

    def _nb_sub(m: re.Match[str]) -> str:
        dom, usr = m.group("dom"), m.group("usr")
        # A registry-hive / drive-shaped left token means this is a PATH
        # (``HKLM\Software``), not a logon name — leave it wholly untouched.
        if _is_nondomain_prefix(dom):
            return m.group(0)
        # A logon name has a name on BOTH sides of the backslash. A dump of
        # shellcode has a backslash too, and its left half was learned as a
        # host and then refused as residue. If either side fails the shape
        # rule, this is not a logon and nothing here is learned.
        if not plausible_netbios_domain(dom) or not plausible_credential_value(usr):
            return m.group(0)
        out_dom = dom
        if dom.lower() not in _NT_DOMAIN_STOPSET and not _OPAQUE_LABEL_FULL_RE.match(dom):
            out_dom = mapping.label_for(dom, "HOST", text_rule="logon domain")
        out_usr = usr if _is_nonusername_token(usr) else mapping.label_for(usr, "USER")
        # Reproduce the ORIGINAL separator (one or two backslashes) so a doubled
        # winlog/nested-JSON down-level name round-trips byte-for-byte.
        return f"{out_dom}{m.group('sep')}{out_usr}"

    return _CRED_NETBIOS_RE.sub(_nb_sub, text)


# ---------------------------------------------------------------------------
# Domain-like gating logic (SNI / HTTP Host / DNS query fields)
# ---------------------------------------------------------------------------


def _is_internal_domain_like(value: str, suffixes: tuple[str, ...]) -> bool:
    """Return True iff *value* should be tokenised from a DOMAIN_LIKE field.

    A value is internal (and must be tokenised) when:
    - It has no dot (single-label: ``PRINTSRV``, ``INTRANET``, ``FILESERVER``).
      Public hostnames are always FQDNs; a single-label SNI/Host/DNS query is
      an internal NetBIOS/mDNS/LLMNR name.
    - It ends in a configured internal suffix (e.g. ``dc01.lan``, ``srv.local``).

    A dotted FQDN that does NOT end in an internal suffix is treated as public
    and passes through verbatim (the Oracle needs it).

    A trailing DNS root-zone dot (``PRINTSRV.``, ``dc01.lan.``) is stripped
    before the dot-membership test so the RFC-absolute-name form (also a known
    Host-header domain-filter evasion) cannot bypass the single-label branch.
    """
    v = value.strip().lower().rstrip(".")
    if not v:
        return False
    # Single-label (no dot) → internal by definition.
    if "." not in v:
        return True
    # Internal suffix match — compare against the FULL dotted suffix so the label
    # boundary is enforced (``.lan`` must not match ``…milan``).  ``_resolve_suffixes``
    # supplies each configured suffix with its leading dot.
    return any(v.endswith(s) for s in suffixes)


# ---------------------------------------------------------------------------
# Pass 1 — field-aware harvest
# ---------------------------------------------------------------------------


def _is_internal_ip(value: str) -> bool:
    """Return True iff *value* is a private/internal IPv4 or IPv6 address."""
    return _is_private_ipv4(value) or _is_private_ipv6(value)


def _harvest_pass(
    obj: Any,
    mapping: Mapping,
    *,
    suffixes: tuple[str, ...],
    no_propagate: set[str],
    analyst: bool = False,
    _path: str = "",
    _parent_key: str = "",
) -> None:
    """Walk *obj* path-aware, tokenising values whose field role is known.

    *_path* is the dotted ECS path built as we descend into nested dicts
    (e.g. ``"alert_summary.source.ip"``).  *_parent_key* is the immediate
    parent key, used to promote a bare ``"name"`` leaf.

    *no_propagate* is a mutable set.  Values learned from DOMAIN_LIKE fields
    that are ≤3 chars are added here so ``sanitize_case`` can exclude them
    from the global-replace regex (Pass 2) to prevent short host tokens from
    corrupting public FQDNs containing the same substring.

    *analyst* selects the field rules of the analyst egress guard: a built-in
    account in a user field stays readable, and a field value with the shape of
    a common word is labelled in its field only (finding D11).

    This function ONLY learns values into *mapping* — it does not modify *obj*.
    """
    if isinstance(obj, dict):
        for k, v in obj.items():
            # Build the path for this key; the leaf suffix is just k for
            # top-level, or _path + "." + k for nested.
            leaf_path = f"{_path}.{k}" if _path else k
            # Also track the suffix (last two segments) for dotted-path lookup.
            # E.g. "alert_summary.source.ip" → suffix "source.ip".
            # We try both the full path AND the last-N-segment suffixes so that
            # nested dicts work regardless of the top-level wrapper key names.
            _harvest_pass(
                v,
                mapping,
                suffixes=suffixes,
                no_propagate=no_propagate,
                analyst=analyst,
                _path=leaf_path,
                _parent_key=k,
            )
    elif isinstance(obj, (list, tuple)):
        # A tuple walks as a list: a tuple payload skipped the harvest, so
        # ``({"user.name": "jdoe"},)`` went out in clear (finding D13).
        # When the parent key is a known list field, iterate and harvest each.
        # Otherwise recurse into each element with the same parent context.
        if _path in _HOST_LIST_FIELDS or _path.endswith(tuple(f".{f}" for f in _HOST_LIST_FIELDS)):
            for item in obj:
                if isinstance(item, str) and item:
                    _label_field_host(
                        item,
                        mapping,
                        no_propagate,
                        analyst=analyst,
                        suffixes=suffixes,
                        machine=_names_a_machine(_path),
                    )
        elif _path in _IP_LIST_FIELDS or _path.endswith(tuple(f".{f}" for f in _IP_LIST_FIELDS)):
            for item in obj:
                if isinstance(item, str) and item and _is_internal_ip(item):
                    mapping.label_for(item, "IP")
        elif _path in _CLAIM_HOST_LIST_FIELDS:
            for item in obj:
                if isinstance(item, str) and item:
                    _harvest_claim_host(item, mapping, no_propagate, suffixes)
        elif _path in _DOMAIN_LIKE_LIST_FIELDS or _path.endswith(
            tuple(f".{f}" for f in _DOMAIN_LIKE_LIST_FIELDS)
        ):
            for item in obj:
                if isinstance(item, str) and item and _is_internal_domain_like(item, suffixes):
                    label = mapping.label_for(item, "HOST")
                    alias_first_label(item, label, mapping, suffixes)
                    if len(item) <= 3:
                        no_propagate.add(item)
                        no_propagate.add(item.lower())
        else:
            for item in obj:
                _harvest_pass(
                    item,
                    mapping,
                    suffixes=suffixes,
                    no_propagate=no_propagate,
                    analyst=analyst,
                    _path=_path,
                    _parent_key=_parent_key,
                )
    elif isinstance(obj, str) and obj:
        # Check if ANY suffix of the current path matches a known field.
        # E.g. full path "alert_summary.source.ip" → suffixes we test:
        #   "source.ip", "ip", "alert_summary.source.ip"
        _try_harvest_scalar(
            _path,
            _parent_key,
            obj,
            mapping,
            suffixes=suffixes,
            no_propagate=no_propagate,
            analyst=analyst,
        )
    # Non-string scalars (int, float, bool, None): skip.


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _harvest_claim_host(
    value: str, mapping: Mapping, no_propagate: set[str], suffixes: tuple[str, ...]
) -> None:
    """Learn one element of ``subject_claim.hosts``.

    An address takes the IP rule: a private one gets a label and a public one
    passes. In ``name (role, ip)`` the leading name is a HOST and each address
    inside the parentheses takes the IP rule. The role stays. Any other element
    is a HOST whole. A learned value is replaced in every string of the case,
    so the title and the prose that name the host get the same label. A value
    with no letter or digit is no name, so it is left as it is. A name of 3
    characters or fewer gets its label in the list only, the DOMAIN_LIKE rule:
    a global replace of ``dc`` would turn ``dc.evil.com`` into an internal name.
    """
    match = _CLAIM_HOST_RE.match(value)
    if match is None:
        if any(c.isalnum() for c in value):
            _learn_claim_name(value.strip(), mapping, no_propagate, suffixes)
        return
    name, tail = match.group(1), match.group(2)
    if _is_ip_literal(name):
        if _is_internal_ip(name):
            mapping.label_for(name, "IP")
    elif any(c.isalnum() for c in name):
        _learn_claim_name(name, mapping, no_propagate, suffixes)
    for raw in (tail or "").split(","):
        part = raw.strip()
        if part and _is_ip_literal(part) and _is_internal_ip(part):
            mapping.label_for(part, "IP")


def _learn_claim_name(
    name: str, mapping: Mapping, no_propagate: set[str], suffixes: tuple[str, ...]
) -> None:
    alias_first_label(name, mapping.label_for(name, "HOST"), mapping, suffixes)
    if len(name) <= 3:
        no_propagate.add(name)
        no_propagate.add(name.lower())


def _path_suffixes(path: str) -> list[str]:
    """Return all suffix sub-paths of *path* (longest first).

    E.g. ``"a.b.c.d"`` → ``["a.b.c.d", "b.c.d", "c.d", "d"]``.
    """
    parts = path.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def _hold_in_field(value: str, no_propagate: set[str]) -> None:
    """Label *value* where its whole field equals it, and nowhere else."""
    no_propagate.add(value)
    no_propagate.add(value.lower())


# The labels that make a public domain of the labels before an internal suffix:
# ``github.com`` of ``github.com.corp.example``. A label that is also a common
# name of a site or a department (``site``, ``dev``, ``de``) is not in it, so
# ``filesrv.site.corp.example`` teaches ``filesrv``.
_PUBLIC_LABELS: frozenset[str] = frozenset(
    {
        "com", "net", "org", "edu", "gov", "mil", "info", "biz", "io", "co", "ru", "cn", "xyz",
        "top", "online", "club", "icu",
    }
)  # fmt: skip


def _label_field_host(
    value: str,
    mapping: Mapping,
    no_propagate: set[str],
    *,
    analyst: bool,
    suffixes: tuple[str, ...],
    machine: bool = False,
) -> None:
    """Label a host name read from a host field.

    A dotted name also teaches its first label: ``filesrv`` of
    ``filesrv.corp.example`` gets the label of the FQDN, so free text that
    names the short form is replaced too (finding D8). The first label must
    be longer than 3 characters and pass :func:`plausible_learned_host`, so
    ``www`` of ``www.example.com`` is not learned. On the analyst path a value
    that fails the same rule (a common word such as ``after``, a two-letter
    token) is labelled in its field only, so it does not rewrite the prompt
    text (finding D11).

    Outside a field that names a *machine* of the network the value can be
    ``github.com.corp.example``, the name that a DNS search suffix makes. Its
    first label is public, so such a name teaches nothing when the labels
    before the suffix form a public domain (finding F7). ``filesrv`` of
    ``filesrv.site.corp.example`` is a machine. The sender of the traffic
    chooses the value of the other fields, so a word of the evidence
    (``mimikatz``, ``severity``) teaches nothing there.
    """
    label = mapping.label_for(value, "HOST")
    if analyst and not plausible_learned_host(value):
        _hold_in_field(value, no_propagate)
    if "." in value and not _is_ip_literal(value):
        short = value.split(".", 1)[0]
        # More than 3 characters, the DOMAIN_LIKE rule: a global replace of
        # ``www`` or ``dc`` would rewrite public names.
        head = labels_before_suffix(value, suffixes) or []
        if (
            (machine or _PUBLIC_LABELS.isdisjoint(part.lower() for part in head[1:]))
            and len(short) > 3
            and not short.startswith("_")
            and plausible_learned_host(short)
            and (machine or not is_evidence_word(short))
        ):
            mapping.alias(short, label)


def _label_field_user(
    value: str, mapping: Mapping, no_propagate: set[str], *, analyst: bool
) -> None:
    """Label a user name read from a user field.

    A value with no letter or digit is no name, and is left as it is. On the
    analyst path a built-in account of the credential stopset (``SYSTEM``,
    ``root``) stays readable, so the model can see that a process ran as
    SYSTEM. A value with the shape of a common word is labelled in its field
    only (finding D11).
    """
    if not any(c.isalnum() for c in value):
        return
    if analyst and value.strip().lower() in CRED_VALUE_STOPSET:
        return
    mapping.label_for(value, "USER")
    if analyst and (len(value) < 3 or value.strip().lower() in COMMON_ENGLISH_WORDS):
        _hold_in_field(value, no_propagate)


def _label_domain_like_host(
    value: str,
    mapping: Mapping,
    no_propagate: set[str],
    *,
    analyst: bool,
    suffixes: tuple[str, ...],
) -> None:
    """Label an internal value of a DOMAIN_LIKE field as a HOST.

    A value of 3 characters or fewer is labelled in its field only: a global
    replace of ``dc`` would turn ``dc.evil.com`` into an internal name.
    """
    _label_field_host(value, mapping, no_propagate, analyst=analyst, suffixes=suffixes)
    if len(value) <= 3:
        _hold_in_field(value, no_propagate)


def _harvest_url_host(
    value: str,
    mapping: Mapping,
    *,
    suffixes: tuple[str, ...],
    no_propagate: set[str],
    analyst: bool,
) -> None:
    """Label the host of a URL when it is internal. A public host passes."""
    try:
        host = urlsplit(value.strip()).hostname or ""
    except ValueError:
        return
    if not host:
        return
    if _is_ip_literal(host):
        if _is_internal_ip(host):
            mapping.label_for(host, "IP")
        return
    if _is_internal_domain_like(host, suffixes):
        _label_domain_like_host(host, mapping, no_propagate, analyst=analyst, suffixes=suffixes)


def _try_harvest_scalar(  # noqa: PLR0912, PLR0915 - one ordered list of field rules
    path: str,
    parent_key: str,
    value: str,
    mapping: Mapping,
    *,
    suffixes: tuple[str, ...],
    no_propagate: set[str],
    analyst: bool = False,
) -> None:
    """Decide which category (HOST/USER/IP/DOMAIN) a scalar string falls into
    based on its field path and parent key, then register it with *mapping*.

    For DOMAIN_LIKE fields, values that are ≤3 chars are also added to
    *no_propagate* to prevent them from corrupting public FQDNs in Pass 2.
    """
    suffixes_of_path = _path_suffixes(path)
    leaf_lower = path.rsplit(".", maxsplit=1)[-1].lower()

    # HOST fields — unconditional.
    if any(s in _HOST_FIELDS for s in suffixes_of_path):
        _label_field_host(
            value,
            mapping,
            no_propagate,
            analyst=analyst,
            suffixes=suffixes,
            machine=_names_a_machine(path),
        )
        return

    # USER fields — unconditional on the Oracle path. A value with no letter
    # or digit (``-`` for an absent account) is no name: its label would
    # replace every hyphen of free text.
    if any(s in _USER_FIELDS for s in suffixes_of_path):
        _label_field_user(value, mapping, no_propagate, analyst=analyst)
        return

    # The email address of an internal account: the whole address, then the
    # account name.
    if any(s in _USER_EMAIL_FIELDS for s in suffixes_of_path):
        if "@" in value:
            mapping.label_for(value, "EMAIL")
            local = value.split("@", 1)[0].strip()
            if local and not _is_nonusername_token(local):
                _label_field_user(local, mapping, no_propagate, analyst=analyst)
        else:
            _label_field_user(value, mapping, no_propagate, analyst=analyst)
        return

    # Account ids: labelled where the whole field equals them, never
    # propagated. The analyst path leaves a built-in id readable.
    if any(s in _USER_ID_FIELDS for s in suffixes_of_path):
        if any(c.isalnum() for c in value) and not (
            analyst and _BUILTIN_USER_ID_RE.match(value.strip())
        ):
            mapping.label_for(value, "USER")
            no_propagate.add(value)
            no_propagate.add(value.lower())
        return

    # An LDAP distinguished name of an account (``MemberName``): the whole DN
    # and its first CN are USER values.
    # The common name of a certificate subject: the DOMAIN_LIKE rule.
    if any(s in _CERT_SUBJECT_FIELDS for s in suffixes_of_path):
        cn = _DN_CN_RE.match(value)
        name = (cn.group(1) if cn is not None else value).replace("\\,", ",").strip()
        if name and "=" not in name and _is_internal_domain_like(name, suffixes):
            _label_domain_like_host(name, mapping, no_propagate, analyst=analyst, suffixes=suffixes)
        return

    if leaf_lower in _WINLOG_DN_USER_LEAF_KEYS or any(
        s in _DN_USER_FIELDS for s in suffixes_of_path
    ):
        if any(c.isalnum() for c in value):
            mapping.label_for(value, "USER")
            cn = _DN_CN_RE.match(value)
            if cn is not None:
                name = cn.group(1).replace("\\,", ",").strip()
                if name and not _is_nonusername_token(name):
                    _label_field_user(name, mapping, no_propagate, analyst=analyst)
        return

    # A realm outside winlog (Suricata NTLMSSP): the realm rule below.
    if any(s in _REALM_FIELDS for s in suffixes_of_path):
        if any(c.isalnum() for c in value):
            mapping.label_for(value, "HOST")
            mapping.realms.add(value)
            no_propagate.add(value)
            no_propagate.add(value.lower())
        return

    # Gated USER fields (``kerberos.client``) — honour the credential stopset so
    # Zeek's ``-`` placeholder is left verbatim rather than learned as a label.
    if any(s in _GATED_USER_FIELDS for s in suffixes_of_path):
        if not _is_nonusername_token(value):
            mapping.label_for(value, "USER")
        if any(s in _SPN_FIELDS for s in suffixes_of_path) and "/" in value:
            # ``cifs/filesrv``, ``HTTP/web01.corp.lan:443@CORP``: the host part.
            spn_host = value.split("/", 1)[1].split("@", 1)[0].rsplit(":", 1)[0].strip()
            if spn_host and _is_internal_domain_like(spn_host, suffixes):
                _label_domain_like_host(
                    spn_host, mapping, no_propagate, analyst=analyst, suffixes=suffixes
                )
        return

    # Winlog/EVTX credential leaf keys (TargetUserName / SubjectUserName /
    # SamAccountName / AccountName) — case-insensitive LEAF match, wherever they
    # nest.  Honour the credential stopset so a built-in (SYSTEM / "-") is left
    # verbatim rather than over-redacted.
    if leaf_lower in _WINLOG_USER_LEAF_KEYS:
        if not _is_nonusername_token(value):
            mapping.label_for(value, "USER")
        return

    # A user principal name: the whole value, then the account part.
    if leaf_lower in _WINLOG_UPN_LEAF_KEYS:
        if any(c.isalnum() for c in value):
            mapping.label_for(value, "USER")
            account = value.split("@", 1)[0].strip()
            if account and account != value and not _is_nonusername_token(account):
                _label_field_user(account, mapping, no_propagate, analyst=analyst)
        return

    # A host leaf that can name an external host: the DOMAIN_LIKE rule.
    if leaf_lower in _WINLOG_DOMAIN_LIKE_LEAF_KEYS:
        host_val = value.lstrip("\\").strip()
        if _is_ip_literal(host_val):
            if _is_internal_ip(host_val):
                mapping.label_for(host_val, "IP")
        elif any(c.isalnum() for c in host_val) and _is_internal_domain_like(host_val, suffixes):
            _label_domain_like_host(
                host_val, mapping, no_propagate, analyst=analyst, suffixes=suffixes
            )
        return

    # Winlog/EVTX HOST leaf keys (TargetServerName / Workstation / WorkstationName
    # / MachineName / ComputerName / CallerComputerName …) — case-insensitive LEAF
    # match, wherever they nest.  Unconditional HOST harvest, exactly as
    # ``host.name``: a bare internal hostname here has no shape the wire gate can
    # catch, and internal hosts named ``MAIL`` / ``PROXY`` (in the username stopset)
    # mean a credential-style gate would re-open the leak.
    if leaf_lower in _WINLOG_HOST_LEAF_KEYS:
        # ``CallerComputerName`` often carries a leading ``\\`` (``\\WIN-DC01``); a
        # hostname never contains a backslash, so strip the down-level prefix and
        # learn the BARE name.  Otherwise the mapping keys the ``\\``-prefixed form
        # and the same host appearing bare in another field would not round-trip.
        # This is LOCAL to the winlog-host route — UNC-path handling elsewhere (the
        # free-text credential/NetBIOS rules) is untouched.
        host_val = value.lstrip("\\")
        # Degenerate-value guard (winlog-host route ONLY): a value with NO
        # alphanumeric character (``-`` for an absent WorkstationName, ``""``,
        # ``—``, whitespace, a bare ``\\``) cannot be a real hostname.  Because the
        # route is unconditional, tokenising ``-`` to a HOST label would propagate
        # it globally and corrupt free text (``logon type 3 - see details``).  Only
        # the no-alphanumeric case is skipped — a real host like ``MAIL`` / ``PROXY``
        # still has an alnum char and is routed, so the prior fix's leak stays shut.
        if any(c.isalnum() for c in host_val):
            _label_field_host(
                host_val,
                mapping,
                no_propagate,
                analyst=analyst,
                suffixes=suffixes,
                machine=_names_a_machine(path),
            )
        return

    # Winlog/EVTX DOMAIN leaf keys (SubjectDomainName / TargetDomainName / …) —
    # case-insensitive LEAF match, the parallel of the two routes above. Their
    # value is the AD realm or its NetBIOS short form (``RANGE.LAB`` / ``RANGE``),
    # which names the organisation as plainly as a hostname does. Unconditional
    # like the HOST route and unlike the USER one: a realm is legitimately a
    # dictionary word (``CORP``, ``LAB``, ``HOME``), so a credential-style stopset
    # gate would re-open exactly the leak the HOST comment above describes.
    #
    # Reachable since the OQL whitelist gained the Windows Security leaves the
    # identity detections turn on. Classified here in the same change rather than
    # left to the allow-known-safe backstop: the backstop WOULD mask these, which
    # is safe, but it costs the Oracle the ability to correlate a realm across
    # fields or to match a realm-qualified account against its bare form.
    #
    # Deliberately harvested as HOST, not as a DOMAIN label. ``DOMAIN`` is a dead
    # label kind: nothing in the sanitiser has ever minted one, and BOTH the
    # backstop's ``_LABEL_ANY_RE`` and this module's ``_OPAQUE_LABEL_FULL_RE``
    # enumerate only USER/HOST/IP/MAC/EMAIL. A ``DOMAIN_01`` token would be masked
    # by the backstop on the way out and would not desanitise on the way back, so
    # minting one costs the round-trip and buys only a nicer label. Reviving the
    # kind is a three-regex change and its own decision.
    if leaf_lower in _WINLOG_DOMAIN_LEAF_KEYS:
        # Same degenerate-value guard as the HOST route, for the same reason: an
        # absent domain is logged as ``-``, and tokenising that would propagate a
        # label into every hyphen in free text.
        if any(c.isalnum() for c in value):
            mapping.label_for(value, "HOST")
            mapping.realms.add(value)
            # ALWAYS no-propagate, at any length, unlike the ≤3-char carve-out
            # the DOMAIN_LIKE route uses. An AD realm is a dictionary word by
            # nature — CORP, RANGE, LAB, HOME — and Pass 2's alternation
            # boundary ``(?<!\w)…(?!\w)`` does not reject a leading ``.`` or
            # ``-``. Without this, a realm of ``CORP`` rewrote the attacker's own
            # ``corp-cdn.evil.com`` to ``HOST_01-cdn.evil.com`` and
            # ``corp.evil.com`` to ``HOST_01.evil.com``, presenting a public C2
            # domain to the Oracle as an internal asset — consistently across
            # narrative and evidence, so the Oracle had no way to notice, and
            # desanitize restored it on the way back so neither did the operator.
            #
            # Leaving the leaf unclassified was strictly SAFER than classifying
            # it wrong: the backstop would simply have masked it in place. The
            # value still round-trips, because ``direct_replace`` substitutes it
            # wherever the whole string equals the realm.
            no_propagate.add(value)
            no_propagate.add(value.lower())
        return

    # IP fields — private only.
    if any(s in _IP_FIELDS for s in suffixes_of_path):
        if _is_internal_ip(value):
            mapping.label_for(value, "IP")
        return

    # A URL: its host takes the DOMAIN_LIKE rule, an address host the IP rule.
    if any(s in _URL_FIELDS for s in suffixes_of_path):
        _harvest_url_host(
            value, mapping, suffixes=suffixes, no_propagate=no_propagate, analyst=analyst
        )
        return

    # DOMAIN_LIKE fields (SNI / HTTP Host / DNS query) — per-value gating:
    # single-label or internal suffix → tokenise; public FQDN → PASS. Checked
    # before the DOMAIN fields: ``destination.domain`` is DOMAIN_LIKE, and its
    # last segment ``domain`` alone is a DOMAIN field.
    if any(s in _DOMAIN_LIKE_FIELDS for s in suffixes_of_path):
        if any(s in _ADDRESS_FIELDS for s in suffixes_of_path) and _is_ip_literal(value):
            if _is_internal_ip(value):
                mapping.label_for(value, "IP")
            return
        if _is_internal_domain_like(value, suffixes):
            _label_domain_like_host(
                value, mapping, no_propagate, analyst=analyst, suffixes=suffixes
            )
        return

    # DOMAIN fields — internal suffix only.  Match the FULL dotted suffix so the
    # label boundary is enforced (``.lan`` must not match ``…milan``). A
    # single-label DNS name is a host; another single-label value is a realm.
    if any(s in _DOMAIN_FIELDS for s in suffixes_of_path):
        v_lower = value.lower().rstrip(".")
        if any(v_lower.endswith(s) for s in suffixes):
            # The sender of a query chooses the name, so its first label is a
            # strict alias (finding F7).
            label = mapping.label_for(value, "HOST")
            if any(s in _DNS_DOMAIN_FIELDS for s in suffixes_of_path):
                alias_first_label(value, label, mapping, suffixes)
        elif v_lower and "." not in v_lower and any(c.isalnum() for c in v_lower):
            if any(s in _DNS_DOMAIN_FIELDS for s in suffixes_of_path):
                _label_domain_like_host(
                    value, mapping, no_propagate, analyst=analyst, suffixes=suffixes
                )
            else:
                mapping.label_for(value, "HOST")
                mapping.realms.add(value)
                no_propagate.add(value)
                no_propagate.add(value.lower())
        return

    # Bare "name" leaf: category depends on parent key.
    leaf = path.rsplit(".", maxsplit=1)[-1]
    if leaf == "name":
        if parent_key in _HOST_PARENT_KEYS:
            _label_field_host(
                value,
                mapping,
                no_propagate,
                analyst=analyst,
                suffixes=suffixes,
                machine=_names_a_machine(path),
            )
            return
        if parent_key in _USER_PARENT_KEYS:
            _label_field_user(value, mapping, no_propagate, analyst=analyst)
            return

    # Unrecognised field — do not harvest (let Pass 2 shape-based rules handle).


# ---------------------------------------------------------------------------
# Pass 2 — learned-value global replace + shape-based rules
# ---------------------------------------------------------------------------


def _build_learned_re(
    mapping: Mapping,
    *,
    no_propagate: frozenset[str] = frozenset(),
) -> re.Pattern[str] | None:
    """Compile a single alternation pattern for all learned real values.

    Matches only at word boundaries so ``jsmith`` does not match inside
    ``jsmith_backup``.  Returns ``None`` when the mapping is empty.

    Values in *no_propagate* are intentionally excluded from the global-replace
    pattern.  These are short (≤3 char) DOMAIN_LIKE values (e.g. ``dc``, ``ns``,
    ``ns1``) that were learned from protocol-identity fields but must NOT be
    propagated to free-text because they would corrupt public FQDNs containing
    the same substring (``dc.evil.com`` → ``HOST_01.evil.com``).  Such values
    are still tokenised in their own structured field via Pass 1 — they simply do
    not get a global-replace entry.
    """
    if not mapping.forward:
        return None
    # Filter out values that should not be globally propagated (short domain-like),
    # and the host names a free-text rule labelled in place only: they failed
    # the learned-host shape rule (soc_ai.oracle._cred_data.plausible_learned_host),
    # so a later scan must not rewrite them everywhere either.
    propagatable = [
        real
        for real in mapping.forward
        if real not in no_propagate and real not in mapping.in_place_only
    ]
    if not propagatable:
        return None
    # Sort longest first to prevent a shorter value from consuming a prefix of a
    # longer one when they share a substring.
    # A strict alias keeps the border of the re-sweep, so ``intranet`` does not
    # rewrite ``intranet-cdn.evil.com`` in a later payload.
    escaped = [
        rf"(?<![.-]){re.escape(real)}(?!-|\.[\w-])"
        if real in mapping.strict_aliases
        else re.escape(real)
        for real in sorted(propagatable, key=len, reverse=True)
    ]
    return re.compile(r"(?<!\w)(?:" + "|".join(escaped) + r")(?!\w)", re.IGNORECASE)


def _replace_learned(text: str, mapping: Mapping, learned_re: re.Pattern[str] | None) -> str:
    """Substitute learned real values in *text* with their opaque labels.

    Case-insensitive: ``learned_re`` matches occurrences regardless of casing,
    and the label is resolved via a case-folded index of ``mapping.forward``.
    This covers GENUINELY mixed-case originals (e.g. a ``WebSrv-Prod`` learned
    from ``host.name`` still redacts a ``websrv-prod`` / ``WEBSRV-PROD``
    occurrence in free text) — not only all-upper / all-lower forms.  An exact
    match is preferred first so byte-for-byte rehydration is unchanged when the
    original casing is present verbatim.
    """
    if learned_re is None or not mapping.forward:
        return text

    # Build the case-folded index once (earliest-learned label wins on a
    # case-collision, so the lowest-numbered label is preferred deterministically).
    folded: dict[str, str] = {}
    for real, label in mapping.forward.items():
        folded.setdefault(real.lower(), label)

    def _sub(m: re.Match[str]) -> str:
        matched = m.group(0)
        # Exact match first (preserves current byte-for-byte behaviour), then
        # fall back to the case-folded lookup for differently-cased occurrences.
        label = mapping.forward.get(matched)
        if label is None:
            label = folded.get(matched.lower())
        return label if label is not None else matched

    return learned_re.sub(_sub, text)


def _build_resweep_re(values: Iterable[str]) -> re.Pattern[str] | None:
    """Compile an alternation over *values* for the Pass-2 propagation re-sweep.

    Unlike :func:`_build_learned_re`, the boundaries reject a leading ``.`` or
    ``-``, a trailing ``-``, and a dot that joins a further label. The full stop
    of a sentence ends the value.  A value learned during Pass 2 (from a
    free-text credential / NetBIOS context) is lower-confidence than a typed
    field, so it is propagated ONLY to standalone whole-word occurrences — never
    spliced into a compound token (a filename ``mimikatz.exe``, an FQDN
    ``FINANCE-PC.example.com``) where the same substring might be a public IOC.
    Values are sorted longest-first so a shorter value cannot consume a prefix of
    a longer one.  Returns ``None`` when *values* is empty.
    """
    vals = sorted({v for v in values if v}, key=len, reverse=True)
    if not vals:
        return None
    escaped = [re.escape(v) for v in vals]
    return re.compile(r"(?<![\w.-])(?:" + "|".join(escaped) + r")(?![\w-]|\.[\w-])", re.IGNORECASE)


def _resweep_learned(obj: Any, mapping: Mapping, resweep_re: re.Pattern[str] | None) -> Any:
    """Walk *obj* replacing re-sweep matches with their opaque labels only.

    A learned-value replacement pass with no credential re-detection and no
    shape rules, so it is bounded: it cannot learn new values or touch
    already-labelled text (opaque labels never match ``resweep_re``).
    """
    if resweep_re is None:
        return obj
    if isinstance(obj, str):
        return _replace_learned(obj, mapping, resweep_re)
    if isinstance(obj, dict):
        return keep_each_key(
            (_resweep_learned(k, mapping, resweep_re), _resweep_learned(v, mapping, resweep_re))
            for k, v in obj.items()
        )
    if isinstance(obj, list):
        return [_resweep_learned(item, mapping, resweep_re) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_resweep_learned(item, mapping, resweep_re) for item in obj)
    return obj


def _lift_names_of_text(
    text: str,
    mapping: Mapping,
    *,
    suffixes: tuple[str, ...],
    extra_hosts: tuple[str, ...],
    orig_to_ph: dict[str, str],
) -> None:
    """Lift each strict alias that a text rule finds as a user or a machine.

    The learned replace writes ``user=HOST_01`` before the credential rule
    reads ``user=wilson``, so that rule never taught the user. A later command
    line with the word then dropped the alias, and the user left in clear
    (review 4 of F7). The text rules read the raw *text* here with a map of
    their own, so each rule teaches what it teaches without the alias.
    """
    low = text.casefold()
    if not any(fold in low for fold in mapping.strict_folds):
        return
    own = Mapping(scan_field=mapping.scan_field, evidence_words=mapping.evidence_words)
    raw = label_path_users(text, own, orig_to_ph)
    raw = _label_http_host_header(raw, own, suffixes)
    raw = _redact_netbios_hostnames(raw, own)
    raw = _redact_credentials(raw, own)
    _sanitize_str(raw, own, suffixes=suffixes, extra_hosts=extra_hosts, orig_to_ph=orig_to_ph)
    for value in own.forward:
        if value not in own.strict_aliases and value not in own.in_place_only:
            mapping.lift(value)


def _global_scan_pass(
    obj: Any,
    mapping: Mapping,
    *,
    suffixes: tuple[str, ...],
    extra_hosts: tuple[str, ...],
    orig_to_ph: dict[str, str],
    learned_re: re.Pattern[str] | None,
    direct_replace: frozenset[str] = frozenset(),
    _path: str = "",
) -> Any:
    """Walk *obj* and apply both learned-value replacement and shape rules.

    *direct_replace* is a frozenset of real values that must be replaced as
    whole-string exact matches (not globally via regex).  These are short (≤3
    char) DOMAIN_LIKE values that were tokenised in Pass 1 but excluded from
    the global regex to prevent them corrupting public FQDNs.  When the entire
    string value equals a *direct_replace* entry, we substitute it directly via
    the mapping.
    """
    if isinstance(obj, str):
        # The field this string sits on: a host name a free-text rule learns
        # here is marked with it, so a refusal can name the source.
        mapping.scan_field = _path
        # (a.0) Re-fang first. A learned host written ``dc01[.]corp[.]local``
        # in a runbook must match the learned regex below; re-fanging only in
        # the shape pass (b) left it in clear for the residue gate to refuse.
        obj = _DEFANG_HXXP_RE.sub(r"http\1", _DEFANG_DOT_RE.sub(".", obj))
        # (a.1) Direct replacement for short DOMAIN_LIKE values: whole-string match.
        if direct_replace and obj in direct_replace:
            label = mapping.forward.get(obj) or mapping.forward.get(obj.lower())
            if label:
                return label
        _lift_names_of_text(
            obj, mapping, suffixes=suffixes, extra_hosts=extra_hosts, orig_to_ph=orig_to_ph
        )
        # (a.2) The user of a home or a profile path, before a learned name can
        # take a part of a dotted user (``/home/USER_01.doe``, finding F7).
        text = label_path_users(obj, mapping, orig_to_ph)
        # (a.3) Replace learned real values (word-boundary, case-insensitive).
        text = _replace_learned(text, mapping, learned_re)
        text = _drop_internal_domain_after_label(text, suffixes)
        text = _replace_realm_after_word(text, mapping)
        text = _label_http_host_header(text, mapping, suffixes)
        # (a.4) Pattern-based NetBIOS/Windows bare-hostname catch — conservative;
        # only fires on structurally-shaped computer names in free text (a name
        # that appears here but in no structured host field would otherwise leak).
        text = _redact_netbios_hostnames(text, mapping)
        # (a.5) Credential-context usernames in free text (user=jdoe, DOMAIN\jdoe)
        # — anchored on the credential key, so only an explicitly-labelled account
        # token is tokenised, never an arbitrary word.  Redacted IN-PLACE only (not
        # learned in Pass 1 / not globally propagated) so a free-text match cannot
        # corrupt a public IOC; a bare re-occurrence fails closed at the residue gate.
        text = _redact_credentials(text, mapping)
        # (b) Shape-based rules (private IPs, MACs, suffix-FQDNs, emails, /home).
        text = _sanitize_str(
            text,
            mapping,
            suffixes=suffixes,
            extra_hosts=extra_hosts,
            orig_to_ph=orig_to_ph,
        )
        return text
    if isinstance(obj, dict):
        # A key takes no whole-value replace: a user named ``user`` or a realm
        # named ``winlog`` turned the key itself into a label, so the field
        # lost its role for the model (finding N9 of the recheck). The rule
        # exists for a value that equals a name held in its field.
        # A key that is a segment of a field rule (``user``, ``host``,
        # ``event_data``) is structure, and stays as it is.
        return keep_each_key(
            (
                (
                    k
                    if isinstance(k, str) and k.lower() in _structural_keys()
                    else _global_scan_pass(
                        k,
                        mapping,
                        suffixes=suffixes,
                        extra_hosts=extra_hosts,
                        orig_to_ph=orig_to_ph,
                        learned_re=learned_re,
                        direct_replace=frozenset(),
                        _path=_path,
                    )
                ),
                _global_scan_pass(
                    v,
                    mapping,
                    suffixes=suffixes,
                    extra_hosts=extra_hosts,
                    orig_to_ph=orig_to_ph,
                    learned_re=learned_re,
                    direct_replace=direct_replace,
                    _path=f"{_path}.{k}" if _path else str(k),
                ),
            )
            for k, v in obj.items()
        )
    if isinstance(obj, list):
        return [
            _global_scan_pass(
                item,
                mapping,
                suffixes=suffixes,
                extra_hosts=extra_hosts,
                orig_to_ph=orig_to_ph,
                learned_re=learned_re,
                direct_replace=direct_replace,
                _path=_path,
            )
            for item in obj
        ]
    if isinstance(obj, tuple):
        return tuple(
            _global_scan_pass(
                item,
                mapping,
                suffixes=suffixes,
                extra_hosts=extra_hosts,
                orig_to_ph=orig_to_ph,
                learned_re=learned_re,
                direct_replace=direct_replace,
                _path=_path,
            )
            for item in obj
        )
    return obj


# The fields that name a machine of the network, matched on the end of the
# dotted path without case. Only these teach a DNS domain (finding N6 of the
# recheck). ``http.hostname``, a URL host, a TLS server name and a DNS query
# name the far end of a connection, which is often a public site, so they never
# teach one (review of N6, R4): one event to ``www.google.com`` made
# ``.google.com`` internal for the life of the guard.
_MACHINE_NAME_PATHS: tuple[str, ...] = (
    "host.name",
    "host.hostname",
    "host_hostname",
    "host_name",
    "agent.name",
    "agent.hostname",
    "agent_name",
    "agents.name",
    "observer.name",
    "observer.hostname",
    "observer_name",
    "beat.hostname",
    "winlog.computer_name",
    "rdp.client_name",
    "dhcp.client_fqdn",
    "ntlm.server_dns_computer_name",
    "ntlmssp.host",
    "coverage.names",
)


def _is_machine_path(low: str) -> bool:
    """True if the lower-case field path *low* names a machine of the network."""
    parts = low.split(".")
    return any(low == p or low.endswith("." + p) for p in _MACHINE_NAME_PATHS) or (
        parts[-1] in _WINLOG_HOST_LEAF_KEYS and ("event_data" in parts or "winlog" in parts)
    )


# The parents under which ``hostname`` names an end of a connection.
_FAR_END_PARENTS: frozenset[str] = frozenset(
    {"http", "url", "tls", "ssl", "dns", "source", "destination", "client", "server"}
)


def _names_a_machine(path: str) -> bool:
    """:func:`_is_machine_path`, a plain ``hostname``, and the searched names.

    ``hostname`` teaches its first label like ``host.name``, and it teaches no
    DNS domain: that rule stays with :func:`_is_machine_path`.
    """
    low = path.lower()
    parts = low.split(".")
    return (
        _is_machine_path(low)
        or low == "searched.names"
        or low.endswith(".searched.names")
        or (parts[-1] == "hostname" and _FAR_END_PARENTS.isdisjoint(parts[-2:-1]))
    )


# The fields whose value is evidence: what ran, and which rule matched. The
# last names of the path, without case.
_EVIDENCE_PATHS: tuple[str, ...] = (
    "process.name",
    "process.title",
    "process.args",
    "parent.name",
    "parent.title",
    "parent.args",
    "process.pe.original_file_name",
    "file.name",
    "file.path",
    "file.target_path",
    "file.directory",
    "dll.name",
    "dll.path",
    "user_agent.original",
    "user_agent.name",
    "rule.name",
    "rule.category",
    "rule.description",
    "alert.category",
    # The whole rule text, as Suricata writes it into the EVE record.
    "alert.rule",
    "rule.rule",
    "notice.note",
    "threat.name",
    "threat.software.name",
    "threat.technique.name",
)
_EVIDENCE_LEAVES: frozenset[str] = frozenset(
    {
        *("command_line", "commandline", "parentcommandline", "executable", "process_name"),
        *("image", "parentimage", "originalfilename", "newprocessname", "parentprocessname"),
        *("processname", "scriptblocktext", "script_block_text", "signature", "rule_name"),
        *("rule_title", "detection_name", "classtype", "file_path", "targetfilename"),
        *("working_directory", "currentdirectory", "user_agent", "zeek_http_user_agent"),
    }
)
# The keys of a detection that hold rule text, and the keys that only a
# detection has. ``t_get_rule_content`` and ``t_query_detections`` return them at
# the top of the object, where ``title`` alone says nothing about its role.
_DETECTION_TEXT_KEYS: frozenset[str] = frozenset({"title", "description", "content"})
_DETECTION_MARKS: frozenset[str] = frozenset({"public_id", "publicid", "ruleset", "is_enabled"})
_DETECTION_PARENTS: frozenset[str] = frozenset({"so_detection", "detection", "detections"})
# A word of an evidence field. A label before a dot is a part of a name such as
# ``filesrv.corp.example``, so it is no word here.
_EVIDENCE_WORD_RE = re.compile(r"(?<![\w.-])[^\W_][\w-]{3,62}(?![\w-]|\.[\w-])")
# The name of a program file, in any text.
_PROGRAM_FILE_RE = re.compile(
    r"(?<![\w.-])([^\W_][\w-]{3,62})\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|hta|msi|py)(?![\w-])",
    re.IGNORECASE,
)
# The text before a word that is the host or the user of a command. Two slashes
# or two backslashes name a host at the start of a token only. Inside a path
# they are one doubled separator (``C:\\tools\\kvtool``, ``/opt//kvtool``).
_AT_WORD_START = r"(?:^|[\s\"'=,;<>|(\[]|(?<![A-Za-z0-9])[/-][A-Za-z]{1,16}:)"
_HOST_POSITION_RE = re.compile(
    r"(?:" + _AT_WORD_START + r"(?:\\{2,8}|//)|[A-Za-z][A-Za-z0-9+.-]+://|\\UNC\\{1,4}|@"
    r"|(?:/home/|[/\\]Users[/\\]+|[/\\]Documents and Settings[/\\]+)"
    r"|(?:^|[\s\"',])[/-]{1,2}(?:node|server|computer|computername|cn|host|hostname|h|v(?=:)|dc|target"
    r"|remotehost|user|username|u)[:=\s]\s*[\"']?"
    r"|\b(?:ping|ssh|sftp|telnet|tracert|traceroute|nslookup|dig|mstsc|winrs|nmap|query)"
    r"(?:\.exe)?[\"']?\s+)\Z",
    re.IGNORECASE,
)


def _is_evidence_path(path: str) -> bool:
    low = path.lower()
    return low.rsplit(".", 1)[-1] in _EVIDENCE_LEAVES or any(
        low == p or low.endswith("." + p) for p in _EVIDENCE_PATHS
    )


def _is_detection(obj: dict[Any, Any], path: str) -> bool:
    """True if *obj* is a detection rule, by its parent key or by its own keys."""
    return path.rsplit(".", 1)[-1].lower() in _DETECTION_PARENTS or any(
        isinstance(key, str) and key.lower() in _DETECTION_MARKS for key in obj
    )


def _evidence_words_of(obj: Any, path: str = "") -> set[str]:
    """The words that the evidence fields of *obj* use, and each program file name.

    A word in the place of a host (``ssh filesrv``, ``\\\\filesrv\\share``) is
    left out, so a command line does not free the name of a machine.
    """
    out: set[str] = set()
    if isinstance(obj, dict):
        detection = _is_detection(obj, path)
        for key, value in obj.items():
            name = str(key)
            if detection and name.lower() in _DETECTION_TEXT_KEYS:
                name = "rule.name"
            out |= _evidence_words_of(value, f"{path}.{name}" if path else name)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out |= _evidence_words_of(item, path)
    elif isinstance(obj, str) and obj:
        found = [(m.group(1), m.start()) for m in _PROGRAM_FILE_RE.finditer(obj)]
        if _is_evidence_path(path):
            found.extend((m.group(0), m.start()) for m in _EVIDENCE_WORD_RE.finditer(obj))
        out.update(
            word.casefold()
            for word, at in found
            if not _HOST_POSITION_RE.search(obj[max(0, at - 40) : at])
        )
    return out


def _machine_names(obj: Any, path: str = "") -> list[str]:
    """Each string of *obj* in a field that names a machine of the network."""
    out: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            out.extend(_machine_names(value, f"{path}.{key}".lower() if path else str(key).lower()))
        return out
    if isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_machine_names(item, path))
        return out
    if not isinstance(obj, str) or not path:
        return out
    if _is_machine_path(path):
        out.append(obj)
    return out


def _learned_domains(case: Any, mapping: Mapping, realms: set[str]) -> set[str]:
    """The DNS domains that the machine names of *case* and the realms name.

    A field that names a machine of the network (``host.name``,
    ``winlog.computer_name``, the dossier) holds an internal name. For a
    dotted value the parent domain is internal too: ``corp.example.com`` of
    ``filesrv.corp.example.com``. A dotted realm (``corp.example.com`` in
    ``TargetDomainName``) gives itself and its parent. A domain of one label
    (``com``, ``corp``) is never learned: it would cover every public name of
    that top-level domain.
    """
    out: set[str] = set()

    def _add(value: str, *, realm: bool) -> None:
        name = value.strip().lower().rstrip(".")
        if "." not in name or _is_ip_literal(name) or not _DNS_NAME_RE.fullmatch(name):
            return
        candidates = [name.split(".", 1)[1]]
        if realm:
            candidates.append(name)
        out.update("." + c for c in candidates if "." in c)

    for value in _machine_names(case):
        _add(value, realm=False)
    for label, value in mapping.reverse.items():
        if label.startswith("HOST_") and (value in realms or value.lower() in realms):
            _add(value, realm=True)
    return out


# A DNS name: labels of letters, digits, ``-`` and ``_``, joined by dots.
_DNS_NAME_RE = re.compile(
    r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+"
)


# The words that name a realm in prose: ``domain: CORP``, ``realm CORP``,
# ``workgroup=CORP``. The dossier block writes ``domain: CORP [kerberos]``.
_REALM_WORDS = r"(?:domain(?:[ \t]+membership)?|realm|workgroup|nt[ \t]+domain)"


def _replace_realm_after_word(text: str, mapping: Mapping) -> str:
    """Replace a learned realm where a realm word names it.

    A realm is a word by nature (``CORP``, ``LAB``), so it never takes the
    global replace: ``corp.example.com`` must stay public. After a realm word
    the token is the realm, so it gets its label there (finding N10 of the
    recheck).
    """
    if not mapping.realms or not text:
        return text
    names = sorted({r for r in mapping.realms if r}, key=len, reverse=True)
    pattern = re.compile(
        r"(?P<word>(?<![\w-])" + _REALM_WORDS + r"[ \t]*[:=]?[ \t]*)"
        r"(?P<realm>" + "|".join(re.escape(n) for n in names) + r")(?![\w-]|\.[\w-])",
        re.IGNORECASE,
    )

    def _sub(m: re.Match[str]) -> str:
        found = m.group("realm")
        label = mapping.forward.get(found) or next(
            (mapping.forward[r] for r in names if r.lower() == found.lower()), None
        )
        return m.group("word") + label if label else m.group(0)

    return pattern.sub(_sub, text)


# The Host header of a raw HTTP request, at the start of a line.
_HTTP_HOST_RE = re.compile(
    r"(?:^|(?<=[\r\n]))(?P<key>Host[ \t]*:[ \t]*)(?P<host>[A-Za-z0-9_][A-Za-z0-9._-]{0,252})"
    r"(?=[:\s]|$)",
    re.IGNORECASE,
)


def _label_http_host_header(text: str, mapping: Mapping, suffixes: tuple[str, ...]) -> str:
    """Label the Host header of a raw request when it names an internal host.

    A Suricata ``payload_printable`` holds the raw request, and its
    ``Host: filesrv`` named the internal server in clear: the field rule of
    ``http.hostname`` reads a field, never this text. The SNI rule applies: a
    name of one label or on an internal suffix gets a host label, and a public
    name passes. A common word stays, because a line such as ``Host: the
    server`` is prose.
    """
    if "ost" not in text:
        return text

    def _sub(m: re.Match[str]) -> str:
        host = m.group("host").rstrip(".")
        if (
            _OPAQUE_LABEL_FULL_RE.match(host)
            or _is_ip_literal(host)
            or host.lower() in COMMON_ENGLISH_WORDS
            or not _is_internal_domain_like(host, suffixes)
        ):
            return m.group(0)
        label = mapping.label_for(host, "HOST", text_rule="HTTP Host header")
        alias_first_label(host, label, mapping, suffixes)
        return m.group("key") + label

    return _HTTP_HOST_RE.sub(_sub, text)


@functools.cache
def _structural_keys() -> frozenset[str]:
    """Each key segment of the field rules of this module, lower case."""
    keys: set[str] = {"result", "hits", "alert", "message"}
    for name, value in globals().items():
        if isinstance(value, frozenset) and (name.endswith("_FIELDS") or name.endswith("_KEYS")):
            for path in value:
                if isinstance(path, str):
                    keys.update(seg.lower() for seg in path.split(".") if seg)
    return frozenset(keys)


@functools.lru_cache(maxsize=64)
def _label_domain_re(suffixes: tuple[str, ...]) -> re.Pattern[str] | None:
    """A label followed by an internal domain: ``HOST_01.corp.example.com``."""
    domains = sorted({s.lstrip(".") for s in suffixes if s.strip(".")}, key=len, reverse=True)
    if not domains:
        return None
    return re.compile(
        r"\b((?:HOST|USER)_\d+)(?:\.[A-Za-z0-9_-]+)*\.(?:"
        + "|".join(re.escape(d) for d in domains)
        + r")(?![\w-]|\.[\w-])",
        re.IGNORECASE,
    )


def _drop_internal_domain_after_label(text: str, suffixes: tuple[str, ...]) -> str:
    """``HOST_01.corp.example.com`` becomes ``HOST_01``, for each internal suffix.

    The learned replace turns ``filesrv`` of ``filesrv.corp.example.com`` into
    ``HOST_01.corp.example.com`` before the suffix rule reads the name. The
    domain then stayed in clear, or the suffix rule gave the whole text a
    second label (finding N6 of the recheck). The domain goes, and the label of
    the host stays.
    """
    if "_" not in text:
        return text
    pattern = _label_domain_re(suffixes)
    return pattern.sub(r"\1", text) if pattern is not None else text


def _reserve_case_labels(obj: Any, mapping: Mapping) -> None:
    """Reserve each label-shaped token in *obj* that *mapping* did not allocate.

    Scan-only (see :func:`~soc_ai.oracle.sanitize._reserve_planted_labels`):
    walks str keys and values of dicts, lists and tuples, and never modifies
    *obj*.
    """
    if isinstance(obj, str):
        _reserve_planted_labels(obj, mapping)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _reserve_case_labels(k, mapping)
            _reserve_case_labels(v, mapping)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _reserve_case_labels(item, mapping)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

# Re-export Mapping so callers only need to import from this module.
__all__ = ["Mapping", "sanitize_case"]


def sanitize_case(
    case: dict[str, Any],
    mapping: Mapping,
    *,
    allowlist: Iterable[str] = (),
    extra_hosts: Iterable[str] = (),
    extra_suffixes: Iterable[str] = (),
    no_propagate_out: set[str] | None = None,
    no_propagate_in: Iterable[str] = (),
    analyst: bool = False,
    learned_suffixes_out: set[str] | None = None,
) -> dict[str, Any]:
    """Field-aware, learning redacter for a structured SO/ECS case dict.

    Performs two passes:

    1. **Harvest pass** — walks the dict path-aware; for every ECS/SO field
       with a known role, tokenises its value into *mapping* (even bare names
       with no IP/suffix shape).
    2. **Global scan pass** — walks every string; replaces learned real values
       by word-boundary match AND applies shape-based rules
       (:func:`~soc_ai.oracle.sanitize._sanitize_str`).

    Args:
        case: The structured case payload dict (e.g. from
            :func:`~soc_ai.oracle.client._assemble_case_dict`).
        mapping: Per-case :class:`Mapping` instance — reuse the same instance
            across the adjudication cycle so labels stay consistent.
        allowlist: Tokens that MUST pass through verbatim.
        extra_hosts: Additional bare hostnames to redact (beyond suffix-detected
            ones and the policy-field-learned ones).
        extra_suffixes: Additional internal DNS suffixes beyond the settings
            default.
        no_propagate_out: Optional mutable set.  When provided, it is populated
            with the short (≤3 char) DOMAIN_LIKE values the harvest pass declined
            to propagate globally (to protect public FQDNs).  The caller (client)
            excludes these from ``known_values`` when running the residue gate —
            otherwise the gate flags the same substring inside a legitimate public
            FQDN and refuses by construction (finding oracle-refuse-by-design).
        no_propagate_in: Values an EARLIER call on the same *mapping* declined
            to propagate (the ``no_propagate_out`` of that call).  A caller that
            reuses one mapping across many payloads (the analyst
            :class:`~soc_ai.agent.egress_guard.EgressGuard`) passes them back,
            so a realm or a short name learned in one payload is not propagated
            into the free text of a later one either.
        analyst: The field rules of the analyst egress guard. A built-in
            account in a user field (``SYSTEM``, ``root``) stays readable, and
            a field value with the shape of a common word is labelled in its
            field only. The Oracle path keeps the default, so its harvest does
            not change.
        learned_suffixes_out: Optional mutable set. It gets the DNS domains
            that this call learned from the labelled host names, each with a
            leading dot (see :func:`_learned_domains`). A caller that reuses
            one mapping passes them back in ``extra_suffixes``.

    Returns:
        A sanitized copy of *case* with the same structure.
    """
    suffixes: tuple[str, ...] = _resolve_suffixes(extra_suffixes)
    hosts: tuple[str, ...] = tuple(extra_hosts)

    # ----- Credentials of captured traffic -----
    # A cookie, an Authorization value, a password in a URL or a form body and
    # an API key leave as a marker that keeps the length (finding P16b of
    # review 3). First, so no pass below learns a password as a name.
    case = mask_credentials(case)

    # Build allowlist placeholder map (same mechanics as sanitize()).
    _ALLOW_PH = "\x00ALLOW{}\x00"
    allow_tokens = tuple(t for t in allowlist if t)
    orig_to_ph: dict[str, str] = {tok: _ALLOW_PH.format(i) for i, tok in enumerate(allow_tokens)}

    # ----- Pass 0: reserve the labels already in the case -----
    # A case can carry labels another mapping allocated: the Oracle case holds
    # the analyst loop's tool results and transcript, which are in the analyst
    # guard's label space when the cloud analyst redaction is on. Pass 2
    # reserves such a label in each string it scans, but Pass 1 allocates
    # first, so the harvest could mint the same ``IP_01`` for a different
    # value and one label then meant two machines (finding P16c of review 3).
    # Reserve every label-shaped token of the whole case before the harvest.
    _reserve_case_labels(case, mapping)

    # ----- Pass 1: field-aware harvest -----
    # ``no_propagate`` collects short (≤3 char) DOMAIN_LIKE values that must
    # NOT be globally propagated in Pass 2 — they're tokenised in their own
    # structured field but would corrupt public FQDNs if globally replaced.
    no_propagate: set[str] = set(no_propagate_in)
    # The words of the evidence come first: a name of the traffic takes none.
    mapping.protect(_evidence_words_of(case))
    _harvest_pass(case, mapping, suffixes=suffixes, no_propagate=no_propagate, analyst=analyst)

    # ----- Pass 1b: the domains of the labelled host names -----
    # A host field that holds ``filesrv.corp.example.com`` names the internal
    # domain. On a network whose domain is not on a configured suffix, every
    # other FQDN, email and UPN of that domain left in clear (finding N6 of
    # the recheck). The parent domain of each labelled host name joins the
    # suffixes of Pass 2.
    learned = _learned_domains(case, mapping, no_propagate)
    if learned:
        suffixes = _resolve_suffixes((*suffixes, *learned))
    if learned_suffixes_out is not None:
        learned_suffixes_out.update(learned)

    # ----- Pass 2: global scan + shape rules -----
    _np = frozenset(no_propagate)
    learned_re = _build_learned_re(mapping, no_propagate=_np)
    # Snapshot the values known BEFORE Pass 2 so we can tell which were learned
    # DURING it (credential-context / NetBIOS free-text values, redacted in place
    # only — they are not in ``learned_re``, which was compiled just above).
    # A value that a web path labelled in its place counts as new when a host
    # path of this case teaches it.
    pre_pass2_values = set(mapping.forward) - mapping.in_place_only
    # _global_scan_pass is typed Any→Any for generality; since we passed a
    # dict[str, Any] in, the return value is guaranteed to be dict[str, Any].
    result: dict[str, Any] = _global_scan_pass(
        case,
        mapping,
        suffixes=suffixes,
        extra_hosts=hosts,
        orig_to_ph=orig_to_ph,
        learned_re=learned_re,
        direct_replace=_np,
    )

    # ----- Pass 2b: propagate values learned DURING Pass 2 -----
    # A credential/NetBIOS value learned in place during Pass 2 that also appears
    # bare in ANOTHER field would survive to the wire and trip the independent
    # residue gate by construction (finding oracle-refuse-by-design). Rebuild a
    # learned regex from ONLY the newly-learned values — length ≥ 4 (short tokens
    # stay unpropagated, per the no_propagate rationale), still honouring
    # no_propagate and _is_nonusername_token — and sweep once more with a strict
    # boundary that will not corrupt a public IOC embedding the value.
    newly_learned = {
        real
        for real in mapping.forward
        if real not in pre_pass2_values
        and len(real) >= 4
        and real not in _np
        and real not in mapping.in_place_only
        and not _is_nonusername_token(real)
    }
    resweep_re = _build_resweep_re(newly_learned)
    if resweep_re is not None:
        result = _resweep_learned(result, mapping, resweep_re)
    mapping.scan_field = ""

    if no_propagate_out is not None:
        no_propagate_out.update(no_propagate)

    return result
