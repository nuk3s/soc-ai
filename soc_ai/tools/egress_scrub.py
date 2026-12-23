"""Remove internal names and addresses from what a web search or a page fetch sends.

The web search sends its query to public search engines, and the page fetch
sends its URL to a remote server and the DNS name of the URL to a resolver.
The model writes both, and an alert field can steer it. Finding P7 of review 3
showed a user name, a MAC address, an unlisted internal host and a reverse DNS
name of an internal address in a query that the check let pass.

The owner decided (2026-12-21): neither tool may carry internal data out, with
the redaction on or off, and no allowlist of sites applies.

* :func:`scrub_query` removes each internal token from a search query: a
  private, loopback or link-local address in any common form, a MAC address,
  a name on an internal suffix, a listed or learned host name, a learned user
  name and a redaction label. A punctuation mark next to a name or an address
  does not hide it. When it removed a token and no external indicator is
  left, the search is refused. The identifier check of the base then reads the
  cleaned query, and a hit refuses the search.
* :func:`url_host_refusal` refuses a URL host that is internal before any DNS
  query: an address in any form that a resolver reads, an address inside a
  label, a name of one label, a name with an internal or a special-use suffix,
  a learned name in any of its labels, and a label.
* :func:`scrub_query_string` removes each query parameter of a URL that holds
  an internal token.

``known`` is the set of names that the egress guard of the run learned (or the
learning ledger when the redaction is off), each with its category. A name
counts as internal for these tools by the rule of a TLS server name: a name of
one label, or a name on an internal or a learned suffix. A dotted public name
of an alert, such as the ``http.hostname`` of an outbound request, is the
external indicator that the search is for, so it is not removed.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterable
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from soc_ai.oracle._cred_data import plausible_learned_host
from soc_ai.tools.online import (
    _IDENTIFIER_TOKEN_RE,
    _refang,
    first_internal_identifier,
    is_internal_ip,
)

# A redaction label of the egress guard.
_LABEL_RE = re.compile(r"\b(?:USER|HOST|IP|MAC|EMAIL)_\d+\b", re.IGNORECASE)

# A MAC address in the colon, hyphen or dot form.
_MAC_RE = re.compile(
    r"(?<![\w:.-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])"
    r"|(?<![\w.])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![\w.])"
)

# A token of a query: a run of the characters of a name, an address or a path.
_TOKEN_RE = re.compile(r"[^\s\"'()<>,;]+")

# The parts of a token that can hold a name: a punctuation mark such as ``?``,
# ``*``, ``=`` or ``+`` next to a name never hides it (review of P7, R1).
_NAME_PART_RE = re.compile(r"[\w.$-]+")
# The finest parts of a token: letters and digits only. ``jdoe_laptop`` and
# ``jdoe-laptop`` hold ``jdoe``. Only a plausible learned name is read here.
_WORD_PART_RE = re.compile(r"[A-Za-z0-9]+")
# The parts of a token that can hold an IPv4 address: ``source.ip:10.0.0.5``
# and ``10.0.0.5-10.0.0.9`` hold an address next to a colon or a hyphen.
_ADDRESS_PART_RE = re.compile(r"[0-9A-Za-z.]+")

# A reverse DNS name: the address in reverse order, then ``in-addr.arpa``, or
# the nibbles of an IPv6 address, then ``ip6.arpa``.
_IN_ADDR_RE = re.compile(r"^((?:\d{1,3}\.){0,3}\d{1,3})\.in-addr\.arpa\.?$", re.IGNORECASE)
_IP6_ARPA_RE = re.compile(r"^((?:[0-9a-f]\.){1,32})ip6\.arpa\.?$", re.IGNORECASE)

# An IPv4 address in the dashed form of a label: ``ip-10-0-0-5``.
# The lookahead finds each start, so ``ec2-10-1-2-3`` gives ``10-1-2-3`` too.
_DASHED_IPV4_RE = re.compile(r"(?<![0-9])(?=(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})(?![0-9]))")

# A token that is an external indicator: a public address, a dotted name, a
# URL, a hash of 32 hex characters or more, or a CVE id.
_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_DOTTED_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+$")

# The networks that an ENCODED address must fall in to count as internal in a
# query or a path: private, loopback, link-local and CGNAT. A status code such
# as ``0xC000006D`` decodes to 192.0.0.109 and a short code such as ``0x17``
# to 0.0.0.23. Neither is in these networks, so neither is removed (review of
# P7, R3). A dotted address and the host of a URL keep the wide rule: each
# address that is not globally routable is internal.
_ENCODED_INTERNAL_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
    )
)

# The DNS suffixes that never name a public machine: RFC 6761, RFC 6762, RFC
# 8375 and the ICANN reservation of ``.internal``. A query for such a name
# goes to a resolver that cannot answer it, and carries the name out.
_SPECIAL_USE_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")

# The labels of many public names. A machine of the network can carry one of
# these names (``www``, ``mail``), but the label in a public host or path
# tells nothing of the network. These names are removed as a whole word of a
# query only, never as a label of a host or a segment of a path (review of
# P7, R2). The list leaves out the name of the lab code host, because the
# leak gate of the public mirror refuses that word in a published file.
_COMMON_PUBLIC_LABELS: frozenset[str] = frozenset(
    {
        "www",
        "www1",
        "www2",
        "www3",
        "m",
        "mobile",
        "mail",
        "webmail",
        "smtp",
        "imap",
        "pop",
        "pop3",
        "mx",
        "ns",
        "ns1",
        "ns2",
        "ns3",
        "dns",
        "api",
        "apis",
        "docs",
        "doc",
        "cdn",
        "static",
        "assets",
        "img",
        "images",
        "media",
        "app",
        "apps",
        "web",
        "login",
        "auth",
        "sso",
        "id",
        "account",
        "accounts",
        "portal",
        "github",
        "git",
        "blog",
        "news",
        "help",
        "support",
        "status",
        "secure",
        "shop",
        "store",
        "dev",
        "test",
        "stage",
        "staging",
        "beta",
        "admin",
        "vpn",
        "ftp",
        "files",
        "download",
        "downloads",
        "update",
        "updates",
        "learn",
        "en",
        "us",
        "gui",
        "search",
        "home",
        "wiki",
        "forum",
        "forums",
        "community",
        "security",
        "cloud",
        "data",
        "server",
        "host",
        "proxy",
        "gateway",
        "intranet",
        "office",
        "windows",
        "linux",
    }
)

REFUSAL = (
    "refused: the query held only internal names or addresses. soc-ai removed "
    "them, and no external indicator was left to search. Search a public "
    "domain, a public address, a URL or a file hash."
)

REFUSAL_IDENTIFIER = (
    "refused: the query still holds an internal name or address after the "
    "removal. web_search is for EXTERNAL indicators only."
)


def reverse_zone_address(name: str) -> str | None:
    """The address that a reverse DNS name names, or the network of a zone.

    ``5.0.0.10.in-addr.arpa`` gives ``10.0.0.5``. A zone of fewer octets
    (``168.192.in-addr.arpa``) gives the first address of its network
    (``192.168.0.0``). The nibble form gives the IPv6 address, padded the
    same way.
    """
    m = _IN_ADDR_RE.match(name.strip())
    if m is not None:
        octets = list(reversed(m.group(1).split(".")))
        if any(int(o) > 255 for o in octets):
            return None
        return ".".join(octets + ["0"] * (4 - len(octets)))
    m = _IP6_ARPA_RE.match(name.strip())
    if m is not None:
        nibbles = "".join(reversed(m.group(1).replace(".", ""))).ljust(32, "0")
        try:
            return str(ipaddress.IPv6Address(int(nibbles, 16)))
        except ValueError:
            return None
    return None


def _decoded_ipv4(token: str, *, wide: bool) -> str | None:
    """An IPv4 address that *token* writes in an integer, hex or octal form.

    The narrow form (a query or a path) reads ``0x`` with 7 or 8 hex digits,
    8 hex digits with a letter, an integer of 9 or 10 digits and the dotted
    octal form. The wide form (the host of a URL) reads each form that a
    resolver reads, through ``inet_aton``: ``0x7f.1``, ``127.1`` and
    ``017700000001`` too.
    """
    t = token.strip().lower()
    if not t:
        return None
    if wide:
        if not re.fullmatch(r"[0-9a-fx.]+", t) or t.startswith(".") or t.endswith(".."):
            return None
        try:
            return socket.inet_ntoa(socket.inet_aton(t.rstrip(".")))
        except (OSError, ValueError):
            return None
    try:
        if re.fullmatch(r"0x[0-9a-f]{7,8}", t) or (
            re.fullmatch(r"[0-9a-f]{8}", t) and re.search(r"[a-f]", t)
        ):
            value = int(t, 16)
        elif re.fullmatch(r"\d{9,10}", t):
            value = int(t)
        elif re.fullmatch(r"(?:0[0-7]*|[1-9]\d*)(?:\.(?:0[0-7]*|[1-9]\d*)){3}", t):
            parts = [int(p, 8) if p.startswith("0") and p != "0" else int(p) for p in t.split(".")]
            if any(p > 255 for p in parts):
                return None
            return ".".join(str(p) for p in parts)
        else:
            return None
    except ValueError:
        return None
    if not 0 <= value <= 0xFFFFFFFF:
        return None
    return str(ipaddress.IPv4Address(value))


def _embedded_ipv4(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """The IPv4 address inside an IPv4-compatible or a NAT64 IPv6 address."""
    if addr.version != 6:
        return None
    value = int(addr)
    if 0xFFFF < value < 2**32 or addr in ipaddress.ip_network("64:ff9b::/96"):
        return str(ipaddress.IPv4Address(value & 0xFFFFFFFF))
    return None


def _inner_dotted_ipv4_is_internal(name: str, settings: Any) -> bool:
    """True when four labels in a row of *name* write an internal address.

    ``10.0.0.5.nip.io`` resolves to 10.0.0.5, and the DNS query alone carries
    the address out.
    """
    labels = name.lower().split(".")
    for i in range(len(labels) - 3):
        window = ".".join(labels[i : i + 4])
        try:
            ipaddress.IPv4Address(window)
        except ValueError:
            continue
        if len(labels) > 4 and is_internal_ip(window, settings):
            return True
    return False


def _candidates(token: str) -> list[str]:
    """The forms of *token* to check: as written, and without a port or punctuation."""
    out: list[str] = []
    for form in (token, token.rsplit(":", 1)[0], token.split(":", 1)[0]):
        cand = form.strip(".-_[]{}$")
        if cand and cand not in out:
            out.append(cand)
    return out


def _address_parts(token: str) -> list[str]:
    """Each part of *token* that can be an address, in the order found."""
    out = _candidates(token)
    for part in (*_IDENTIFIER_TOKEN_RE.findall(token), *_ADDRESS_PART_RE.findall(token)):
        for cand in _candidates(part):
            if cand not in out:
                out.append(cand)
    return out


class InternalTokens:
    """The rules of one check: the settings, the suffixes, the listed and learned names."""

    def __init__(
        self,
        settings: Any,
        *,
        suffixes: Iterable[str] | None = None,
        extra_hosts: Iterable[str] | None = None,
        known: Iterable[tuple[str, str]] = (),
    ) -> None:
        self.settings = settings
        if suffixes is None:
            suffixes = tuple(getattr(settings, "oracle_internal_suffixes", ()) or ())
        if extra_hosts is None:
            extra_hosts = tuple(getattr(settings, "oracle_extra_hosts", ()) or ())
        known = tuple(known)
        learned_suffixes = [v for c, v in known if c == "SUFFIX"]
        self.suffixes = tuple(
            dict.fromkeys(
                "." + s.strip().lower().lstrip(".")
                for s in (*suffixes, *learned_suffixes)
                if s and s.strip(".")
            )
        )
        self.hosts = {str(h).strip().lower() for h in extra_hosts if str(h).strip()}
        # ``names``: a whole word of a query. ``label_names``: also a label of
        # a host, a part of a word and a segment of a path.
        self.names: set[str] = set()
        self.label_names: set[str] = set()
        for category, value in known:
            low = str(value).strip().lower()
            if not low or category in ("IP", "MAC", "SUFFIX"):
                continue  # the address, MAC and suffix rules catch these
            if category == "EMAIL":
                continue  # the suffix rule catches an internal mail domain
            if category == "HOST" and "." in low:
                # A dotted name is internal only on an internal or a learned
                # suffix, and the suffix rule catches it there. A dotted public
                # name is the indicator of the alert (review of P7, R2).
                continue
            parts = [low]
            if category == "USER" and "\\" in low:
                parts.append(low.rsplit("\\", 1)[1])
            if category == "USER" and "@" in low:
                parts.append(low.split("@", 1)[0])
            for part in parts:
                if not plausible_learned_host(part):
                    continue  # ``al``, ``db``, ``test``: the guard leaves them in prose
                self.names.add(part)
                if part not in _COMMON_PUBLIC_LABELS:
                    self.label_names.add(part)

    def _is_suffixed(self, low: str) -> bool:
        return any(low.endswith(s) or low == s.lstrip(".") for s in self.suffixes)

    def is_internal_name(self, name: str) -> bool:
        """True for a name on an internal suffix, a listed or learned name, a label."""
        low = name.strip().lower().rstrip(".")
        if not low:
            return False
        if _LABEL_RE.fullmatch(low):
            return True
        if low in self.hosts or low in self.names:
            return True
        if self._is_suffixed(low):
            return True
        # A learned name as one label of a dotted name: ``filesrv.attacker.example``.
        labels = low.split(".")
        return len(labels) > 1 and any(
            lab in self.hosts or lab in self.label_names for lab in labels
        )

    def _encoded_is_internal(self, addr: str) -> bool:
        ip = ipaddress.ip_address(addr)
        if any(ip in net for net in _ENCODED_INTERNAL_NETS):
            return True
        for net in getattr(self.settings, "internal_cidrs", []) or []:
            try:
                if ip in net:
                    return True
            except TypeError:
                continue
        return False

    def is_internal_address(self, token: str, *, wide: bool = False) -> bool:
        """True for an address that is not globally routable, in any common form.

        A dotted or an IPv6 address and a reverse DNS name are internal when
        they are not globally routable. An encoded address (integer, hex or
        octal) counts only in a private, loopback, link-local or CGNAT
        network, unless *wide* is set for the host of a URL.
        """
        for cand in _address_parts(token):
            for form in (cand, reverse_zone_address(cand)):
                if form is None:
                    continue
                try:
                    ip = ipaddress.ip_address(form)
                except ValueError:
                    continue
                if is_internal_ip(form, self.settings):
                    return True
                inner = _embedded_ipv4(ip)
                if inner is not None and is_internal_ip(inner, self.settings):
                    return True
            if _inner_dotted_ipv4_is_internal(cand, self.settings):
                return True
            decoded = _decoded_ipv4(cand, wide=False)
            if decoded is not None and self._encoded_is_internal(decoded):
                return True
        if wide:
            # The host of a URL, read whole as a resolver reads it.
            for cand in _candidates(token):
                decoded = _decoded_ipv4(cand, wide=True)
                if decoded is not None and is_internal_ip(decoded, self.settings):
                    return True
        return False

    def _name_parts(self, token: str) -> tuple[list[str], list[str]]:
        """(the parts to read against each name, the finer parts for label names)."""
        coarse: list[str] = []
        for part in (token, *re.split(r"[\\@/]+", token), *_NAME_PART_RE.findall(token)):
            for cand in _candidates(part):
                if cand not in coarse:
                    coarse.append(cand)
        fine = [w for w in _WORD_PART_RE.findall(token) if w not in coarse]
        return coarse, fine

    def is_internal_token(self, raw: str, *, wide: bool = False) -> bool:
        """True when *raw* holds an internal name or address anywhere in it."""
        token = unquote(unquote(raw))
        if _MAC_RE.search(token) or _LABEL_RE.search(token):
            return True
        if self.is_internal_address(token, wide=wide):
            return True
        coarse, fine = self._name_parts(token)
        if any(self.is_internal_name(p) for p in coarse):
            return True
        return any(w.lower() in self.label_names or w.lower() in self.hosts for w in fine)

    def is_internal_segment(self, raw: str) -> bool:
        """True when a segment of a URL path holds an internal name or address.

        A segment reads the address rules and the label names only: a common
        public word such as ``admin`` or ``docs`` in a path tells nothing of
        the network.
        """
        token = unquote(unquote(raw))
        if _MAC_RE.search(token) or _LABEL_RE.search(token):
            return True
        if self.is_internal_address(token):
            return True
        coarse, fine = self._name_parts(token)
        for part in coarse:
            low = part.lower().rstrip(".")
            if low in self.hosts or low in self.label_names or self._is_suffixed(low):
                return True
            labels = low.split(".")
            if len(labels) > 1 and any(
                lab in self.hosts or lab in self.label_names for lab in labels
            ):
                return True
        return any(w.lower() in self.label_names or w.lower() in self.hosts for w in fine)


def _is_indicator(token: str, rules: InternalTokens) -> bool:
    if "://" in token:
        return True
    for part in (token, *_IDENTIFIER_TOKEN_RE.findall(token)):
        t = part.strip(".,;:()[]{}\"'?!*`")
        if not t:
            continue
        if _HASH_RE.match(t) or _CVE_RE.match(t):
            return True
        try:
            ipaddress.ip_address(t)
        except ValueError:
            if _DOTTED_NAME_RE.match(t) and not rules.is_internal_name(t):
                return True
            continue
        if not rules.is_internal_address(t):
            return True
    return False


def scrub_query(query: str, rules: InternalTokens) -> tuple[str | None, int]:
    """(the query to send, the count of removed tokens). None: refuse the search.

    The query is re-fanged and percent-decoded first, so ``10[.]0[.]0[.]5``
    and ``10%2e0%2e0%2e5`` meet the same rules. A MAC address and a label are
    removed wherever they stand, also inside a longer token. A token that
    holds an internal part anywhere goes whole. Last, the identifier check of
    :func:`soc_ai.tools.online.first_internal_identifier` reads the cleaned
    query with the same suffixes and hosts, and a hit refuses the search.
    """
    text = unquote(unquote(_refang(query or "")))
    removed = 0

    def _drop(m: re.Match[str]) -> str:
        nonlocal removed
        removed += 1
        return " "

    text = _MAC_RE.sub(_drop, text)
    text = _LABEL_RE.sub(_drop, text)
    kept: list[str] = []
    for token in _TOKEN_RE.findall(text):
        if rules.is_internal_token(token):
            removed += 1
            continue
        kept.append(token)
    clean = " ".join(kept).strip()
    if removed and not any(_is_indicator(t, rules) for t in kept):
        return None, removed
    if not clean:
        return None, removed
    if (
        first_internal_identifier(
            clean, rules.settings, suffixes=rules.suffixes, extra_hosts=tuple(rules.hosts)
        )
        is not None
    ):
        return None, removed
    return clean, removed


def url_host_refusal(host: str, rules: InternalTokens) -> str | None:
    """A reason when the host of a URL is internal, else None. No DNS query.

    The host is checked whole and label by label, before any name lookup: a
    DNS query for ``jdoe.filesrv.attacker.example`` alone carries the names to
    the resolver of the attacker. An address inside the name, such as
    ``10.0.0.5.nip.io`` or ``ip-10-0-0-5.example.net``, is refused for the
    same reason.
    """
    h = host.strip().lower().rstrip(".")
    if not h:
        return "no host in URL"
    if _LABEL_RE.search(h):
        return "a redaction label in the host"
    if rules.is_internal_address(h, wide=True):
        return f"internal IP {h}"
    if "." not in h:
        return f"bare hostname {h!r} (likely internal)"
    for suffix in _SPECIAL_USE_SUFFIXES:
        if h.endswith(suffix):
            return f"special-use suffix {suffix} in the host"
    for suffix in rules.suffixes:
        if h.endswith(suffix):
            return f"internal suffix {suffix} in the host"
        # ``dc01.corp.local.evil.com``: an internal name in front of a public
        # zone. The DNS query carries ``dc01.corp.local`` to the resolver.
        if f"{suffix}." in f".{h}.":
            return f"internal suffix {suffix} in the host"
    if _inner_dotted_ipv4_is_internal(h, rules.settings):
        return "an internal address in the host"
    for label in h.split("."):
        if label in rules.hosts or label in rules.label_names:
            return "an internal name in the host"
        if _MAC_RE.fullmatch(label.replace("-", ":")):
            return "a MAC address in the host"
        if rules.is_internal_address(label, wide=False):
            return "an internal address in the host"
        for m in _DASHED_IPV4_RE.finditer(label):
            dotted = ".".join(m.groups())
            try:
                ipaddress.IPv4Address(dotted)
            except ValueError:
                continue
            if is_internal_ip(dotted, rules.settings):
                return "an internal address in the host"
    return None


def scrub_query_string(url: str, rules: InternalTokens) -> tuple[str, int]:
    """(*url* without each query parameter that holds an internal token, the count).

    Each key and each value is read part by part, so ``q=jdoe laptop`` loses
    its parameter as ``q=jdoe`` does. The fragment never reaches the server,
    so it goes too.
    """
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    kept = [
        (k, v)
        for k, v in pairs
        if not (
            rules.is_internal_token(k)
            or any(rules.is_internal_token(t) for t in _TOKEN_RE.findall(v))
            or _MAC_RE.search(v)
            or _LABEL_RE.search(v)
        )
    ]
    removed = len(pairs) - len(kept)
    query = urlencode(kept) if removed else parts.query
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, "")), removed
