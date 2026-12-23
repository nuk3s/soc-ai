"""Shared helpers for the opt-in ONLINE enrichment tools (GreyNoise, Shodan
InternetDB, …).

Unlike the rest of soc-ai's enrichment — which is strictly local-mirror with no
runtime egress (see :mod:`soc_ai.enrichment`) — these tools reach OUT to
third-party APIs. They are therefore OFF by default (``allow_online_enrichment``)
and each returns a clean, NON-RAISING result dict whether or not it is
configured, so the agent reads the dict and moves on (same contract as the other
read tools).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import httpx

from soc_ai.config import Settings
from soc_ai.demo.guard import assert_egress_allowed
from soc_ai.oracle.sanitize import reverse_dns_address

# Host/IP-ish tokens in a free-text query (FQDNs, bare hostnames, IPv4, IPv6).
# Leading ':' is allowed so IPv6 literals written with a leading '::' (e.g. ``::1``)
# are captured, not just those starting with a hextet.
_IDENTIFIER_TOKEN_RE = re.compile(r"[A-Za-z0-9:][A-Za-z0-9_.:-]*")

# Common IOC "defanging" notation analysts (and LLMs) use so identifiers aren't
# clickable: a bracket/paren/brace-wrapped dot or "dot" word (``10[.]9[.]8[.]8``,
# ``a(dot)b``, ``dc01{.}corp{.}local``) and the ``hxxp`` scheme. The token regex
# stops at the first ``[``/``(``, so a defanged internal IP/hostname would
# otherwise tokenize into harmless fragments and slip past the leak guard — we
# RE-fang the text first so the real identifier is scanned.
_DEFANG_DOT_RE = re.compile(r"[\[({]\s*(?:\.|dot)\s*[\])}]", re.IGNORECASE)
_DEFANG_HXXP_RE = re.compile(r"hxxp(s?)", re.IGNORECASE)


def _refang(text: str) -> str:
    """Undo common IOC defanging so leak detection sees the real identifier."""
    text = _DEFANG_DOT_RE.sub(".", text)
    return _DEFANG_HXXP_RE.sub(r"http\1", text)


def online_unavailable(
    settings: Settings, *, requires_key: str | None = None
) -> dict[str, Any] | None:
    """Return a clean result dict if online enrichment can't run, else ``None``.

    Two gates: the master ``allow_online_enrichment`` flag (off by default), and
    an optional per-provider key. Returning a dict (rather than raising) lets the
    tool short-circuit with something the model can read and reason around.
    """
    if not settings.allow_online_enrichment:
        return {
            "available": False,
            "reason": "online_enrichment_disabled",
            "hint": (
                "Online enrichment is off. This keeps the default of zero egress. "
                "Set ALLOW_ONLINE_ENRICHMENT=true to enable these tools."
            ),
        }
    if requires_key is not None:
        val: Any = getattr(settings, requires_key, None)
        # Unwrap a SecretStr; treat None / blank as not-configured.
        secret = val.get_secret_value() if hasattr(val, "get_secret_value") else val
        if not secret:
            return {
                "available": False,
                "reason": "not_configured",
                "hint": f"set {requires_key.upper()} in .env to enable this provider",
            }
    return None


def is_internal_ip(ip: str, settings: Any) -> bool:
    """True iff *ip* must NOT be sent to a third party (skip the online lookup).

    Anything that is not GLOBALLY ROUTABLE is treated as internal: RFC1918
    private space, loopback, link-local, CGNAT (``100.64.0.0/10``), benchmarking
    (``198.18.0.0/15``), TEST-NET / documentation, multicast, reserved and
    unspecified. ``ipaddress.is_global`` captures all of those in one check —
    notably the per-flag approach misses CGNAT and benchmarking (neither is
    ``is_private``), which would leak ISP/topology addresses off-box. Also
    rejects any operator-configured ``internal_cidrs`` network (an internal-but-
    globally-routable host). An unparseable value is treated as internal too: we
    never send garbage (or a hostname that could leak) to a third party.
    """
    try:
        addr = ipaddress.ip_address(ip.strip())
    except (ValueError, AttributeError):
        return True
    if not addr.is_global:
        return True
    for net in getattr(settings, "internal_cidrs", []) or []:
        try:
            if addr in net:
                return True
        except TypeError:
            continue
    return False


def first_internal_identifier(
    text: str,
    settings: Any,
    *,
    suffixes: tuple[str, ...] | None = None,
    extra_hosts: tuple[str, ...] | None = None,
) -> str | None:
    """Return the first token in *text* that is an INTERNAL identifier (and so must
    NOT be sent to a third party), else ``None``.

    Catches three leak classes that an IPv4-only, ``internal_cidrs``-membership
    guard misses:

    * internal IPs — via :func:`is_internal_ip`, which treats anything not
      globally routable as internal (RFC1918, loopback, link-local, CGNAT,
      benchmarking) and understands IPv6, plus operator ``internal_cidrs``;
    * FQDNs on a configured internal DNS suffix (``oracle_internal_suffixes``,
      e.g. ``dc01.corp.local``);
    * a bare/known internal hostname configured in ``oracle_extra_hosts``.

    Bare single-label tokens are refused ONLY when they exactly match a configured
    internal host, so ordinary English/query words are never over-refused.

    ``suffixes`` / ``extra_hosts`` let the caller pass the *effective* identifier
    sets (env-config unioned with active DB rows, minus muted) that only the
    EgressGuard / Oracle sanitizer used to see; a deployment that configured its
    internal names through discovery with an empty ``.env`` otherwise has empty
    env sets here and leaks a discovered FQDN/host to public search. ``None`` (the
    default) falls back to the raw ``settings`` tuples, so a db-less caller is
    unchanged.
    """
    if suffixes is None:
        suffixes = tuple(getattr(settings, "oracle_internal_suffixes", ()) or ())
    if extra_hosts is None:
        extra_hosts = tuple(getattr(settings, "oracle_extra_hosts", ()) or ())
    suffix_set = tuple(s.lower() for s in suffixes)
    host_set = {str(h).lower() for h in extra_hosts}
    for raw in _IDENTIFIER_TOKEN_RE.findall(_refang(text or "")):
        # Strip only dot/hyphen punctuation from the ends — NOT colons, which are
        # part of an IPv6 literal (``::1``) or an IPv4 ``host:port``.
        tok = str(raw).strip(".-")
        if not tok:
            continue
        # The forms the identifier may take inside one token: the token itself
        # (an IPv6 literal must stay whole so ``fd00::1`` still parses), the part
        # before the last colon (``dc01.corp.local:443``), and the part before the
        # first colon (``10.0.0.5:80:1``). A trailing underscore is punctuation
        # glued on by the writer, not part of a name — but only a TRAILING one:
        # ``_ldap._tcp.corp.local`` is a legitimate SRV name. Every form goes
        # through both the IP check and the suffix/known-host check, so a port
        # never hides an internal FQDN or hostname.
        candidates: list[str] = []
        for form in (tok, tok.rsplit(":", 1)[0], tok.split(":", 1)[0]):
            cand = form.rstrip("_")
            if cand and cand not in candidates:
                candidates.append(cand)
        # A reverse DNS name names an address in reverse order (finding P16d
        # of review 3): ``5.0.0.10.in-addr.arpa`` is 10.0.0.5.
        for cand in list(candidates):
            addr = reverse_dns_address(cand)
            if addr is not None and is_internal_ip(addr, settings):
                return tok
        is_ip = False
        for cand in candidates:
            try:
                ipaddress.ip_address(cand)
            except ValueError:
                continue
            is_ip = True
            if is_internal_ip(cand, settings):  # not globally routable / in internal_cidrs
                return tok
        if is_ip:
            continue  # an external IP literal — not a leak
        for cand in candidates:
            low = cand.lower()
            if any(low.endswith(sfx) for sfx in suffix_set) or low in host_set:
                return tok
    return None


def online_client(settings: Settings) -> httpx.AsyncClient:
    """An ``httpx.AsyncClient`` with the shared online-enrichment timeout + TLS policy."""
    assert_egress_allowed(settings, "online enrichment")
    return httpx.AsyncClient(
        timeout=settings.online_enrichment_timeout_s,
        verify=settings.online_enrichment_verify_ssl,
        headers={"User-Agent": "soc-ai (+https://github.com/nuk3s/soc-ai)"},
    )
