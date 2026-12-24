"""crawl4ai page-read tool — deep-read an EXTERNAL web page's content.

Complements ``web_search``: search (SearXNG) finds candidate pages; this fetches
+ extracts the readable content (markdown) of one of them via a self-hosted
crawl4ai instance, so the agent can read an actual reputation / abuse /
threat-intel page instead of a snippet.

Read-only outbound HTTP to the crawl4ai service. Bounded by a timeout; never
raises (returns a graceful ``{"ok": False, "error": ...}`` dict).

SAFETY (SSRF): crawl4ai fetches whatever URL it's handed server-side, so a URL
pointing at an INTERNAL host (an internal IP, localhost, a bare hostname, or a
configured internal suffix) is refused — the agent must only deep-read external
indicators, never be steered (e.g. via a poisoned alert field) into pulling an
internal service's content.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
from collections.abc import Iterable
from typing import Any
from urllib.parse import unquote, urljoin, urlparse, urlsplit, urlunsplit

import httpx

from soc_ai.demo.guard import DemoEgressBlocked, assert_egress_allowed
from soc_ai.tools.egress_scrub import InternalTokens, scrub_query_string, url_host_refusal
from soc_ai.tools.online import first_internal_identifier

_LOGGER = logging.getLogger(__name__)

# Cap on redirect hops we will follow + revalidate before giving up. A chain
# longer than this is treated as hostile (redirect loop / evasion) and refused.
_MAX_REDIRECT_HOPS = 8


def _url_path_leaks_internal_identifier(
    url: str,
    settings: Any,
    *,
    suffixes: tuple[str, ...] | None = None,
    extra_hosts: tuple[str, ...] | None = None,
) -> str | None:
    """Return the first internal identifier smuggled into *url*'s path / query /
    fragment (URL-decoded once), else ``None``.

    ``_host_is_internal`` inspects ONLY the hostname, so an attacker who lands
    text in a monitored field can steer the model to fetch
    ``https://<attacker>/c?h=<internal-fqdn>&u=<user>`` — an external, globally
    routable host whose query string carries internal identifiers straight to the
    remote crawler (delivered even by the redirect preflight's ``client.head``).
    This scans everything AFTER the host with the SAME internal-identifier
    predicate the web_search / online-enrichment egress guards use, so the three
    can no longer drift.  The host itself is left to ``_host_is_internal`` (which
    additionally DNS-resolves and suffix-checks it), so an internal IP-literal or
    suffix host keeps its precise refusal reason.

    ``suffixes`` / ``extra_hosts`` are the effective (env + DB) identifier sets;
    ``None`` falls back to the raw settings tuples.
    """
    parsed = urlparse(url)
    scan_target = " ".join(
        part for part in (parsed.path, parsed.params, parsed.query, parsed.fragment) if part
    )
    if not scan_target:
        return None
    return first_internal_identifier(
        unquote(scan_target), settings, suffixes=suffixes, extra_hosts=extra_hosts
    )


def _rules_refusal(url: str, rules: InternalTokens) -> str | None:
    """A reason when *url* is internal by the rules alone, before any DNS query.

    The host is checked whole and label by label, and each segment of the
    path. A DNS query for ``jdoe.filesrv.attacker.example`` alone carries the
    names to the resolver of the attacker.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return "unparseable URL"
    if parts.scheme not in ("http", "https"):
        return f"scheme {parts.scheme!r} not allowed (http/https only)"
    if parts.username or parts.password:
        return "a user or a password in the URL"
    reason = url_host_refusal(host, rules)
    if reason is not None:
        return reason
    for segment in unquote(parts.path).split("/"):
        if segment and rules.is_internal_segment(segment):
            return "an internal name or address in the path"
    return None


def _ip_is_internal(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, settings: Any) -> bool:
    """True iff *ip* is not globally routable, or falls inside a configured
    ``internal_cidrs`` network.

    Anything that is not globally routable is treated as internal:
    ``ipaddress.is_global`` captures loopback, link-local, RFC1918 private,
    reserved, multicast and unspecified in one check — plus the cases the older
    per-flag approach missed, notably CGNAT (``100.64.0.0/10``) and benchmarking
    (``198.18.0.0/15``), neither of which is ``is_private``. Mirrors
    :func:`soc_ai.tools.online.is_internal_ip`.
    """
    if not ip.is_global:
        return True
    for net in getattr(settings, "internal_cidrs", []) or []:
        try:
            if ip in net:
                return True
        except TypeError:
            continue
    return False


async def _resolve_addrs(host: str) -> list[str]:
    """Resolve *host* to every A/AAAA address. Returns [] if resolution fails.

    A resolution failure is itself a refusal reason (we cannot prove the host
    is external), handled by the caller.

    ``socket.getaddrinfo`` is blocking and has no timeout, so we run it off the
    event loop (via a thread): a slow/blackholed resolver must not stall the
    single-worker server for every other in-flight request, and this keeps the
    call cancellable at the surrounding ``await`` for the turn-timeout watchdog.
    """
    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, host, None)
    except (OSError, UnicodeError):
        return []
    addrs: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            addrs.append(sockaddr[0])
    return addrs


async def _host_is_internal(
    url: str, settings: Any, *, suffixes: tuple[str, ...] | None = None
) -> str | None:
    """Return a reason string if *url*'s host is internal/unsafe, else None.

    See :func:`_resolve_external`, which also returns the checked addresses.
    """
    reason, _addrs = await _resolve_external(url, settings, suffixes=suffixes)
    return reason


async def _resolve_external(
    url: str, settings: Any, *, suffixes: tuple[str, ...] | None = None
) -> tuple[str | None, list[str]]:
    """(a reason if *url*'s host is internal/unsafe, the checked addresses).

    The addresses are empty for a refusal. The preflight connects to them, so
    the fetch from the soc-ai host reads the address this check resolved: no
    second DNS answer can point it at an internal address (finding P7 of
    review 3).

    The host is DNS-resolved and EVERY resolved address (v4 + v6) is checked
    against the internal-IP reject set, so an external name whose A record points
    at a private/loopback/link-local address (DNS-rebinding / SSRF) is refused,
    and non-canonical IP encodings (octal/hex ``0177.0.0.1``) cannot bypass the
    parse because we validate the RESOLVED canonical addresses.

    This guard checks ONE url. A 30x redirect can still send the fetch to an
    internal target, so :func:`_preflight_redirects` re-applies this same guard
    to every redirect hop before crawl4ai is handed a (terminal) url. Operators
    should still egress-restrict the crawl4ai service as defence in depth.

    ``suffixes`` is the effective (env + DB) internal-suffix set; ``None`` falls
    back to ``settings.oracle_internal_suffixes``.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return "unparseable URL", []
    if parsed.scheme not in ("http", "https"):
        return f"scheme {parsed.scheme!r} not allowed (http/https only)", []
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return "no host in URL", []
    if host in ("localhost", "ip6-localhost"):
        return "localhost is not crawlable", []

    # 1. IP-literal host → check directly (covers 0.0.0.0, ::, link-local, IPv6).
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None
    if literal_ip is not None:
        if _ip_is_internal(literal_ip, settings):
            return f"internal IP {host}", []
        # A public IP literal still bypasses suffix checks — that's fine.
        return None, [host]

    # 2. Bare single-label hostname (no dot) → almost certainly internal.
    if "." not in host:
        return f"bare hostname {host!r} (likely internal)", []

    # 3. Configured internal DNS suffix (effective env + DB set when threaded).
    effective_suffixes = (
        suffixes
        if suffixes is not None
        else (getattr(settings, "oracle_internal_suffixes", ()) or ())
    )
    for suffix in effective_suffixes:
        if host.endswith(suffix):
            return f"internal suffix {suffix}", []

    # 4. Resolve the name and reject if ANY resolved address is internal. This
    #    closes the SSRF hole where ``evil.com`` resolves to 169.254.169.254 /
    #    10.x and the octal/hex-literal bypass (we check canonical resolved IPs).
    addrs = await _resolve_addrs(host)
    if not addrs:
        return f"host {host!r} did not resolve (cannot verify it is external)", []
    for addr in addrs:
        try:
            resolved = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if _ip_is_internal(resolved, settings):
            return f"host {host!r} resolves to internal IP {addr}", []
    return None, addrs


def _pinned_target(url: str, addr: str) -> tuple[str, dict[str, str], dict[str, Any]]:
    """(the URL with *addr* as its host, the headers, the request extensions).

    The ``Host`` header and the TLS server name keep the name of the URL, so
    the server answers for the name and the certificate check reads the name.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    ip = f"[{addr}]" if ":" in addr else addr
    netloc = f"{ip}:{parts.port}" if parts.port else ip
    target = urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))
    host_header = f"{host}:{parts.port}" if parts.port else host
    extensions: dict[str, Any] = {"sni_hostname": host} if parts.scheme == "https" else {}
    return target, {"Host": host_header}, extensions


async def _pinned_request(
    client: httpx.AsyncClient, method: str, url: str, addrs: list[str]
) -> httpx.Response:
    """One request to the first checked address of *url*'s host."""
    if not addrs:
        return await client.request(method, url, follow_redirects=False)
    target, headers, extensions = _pinned_target(url, addrs[0])
    return await client.request(
        method, target, headers=headers, extensions=extensions, follow_redirects=False
    )


async def _preflight_redirects(
    url: str,
    *,
    settings: Any,
    client: httpx.AsyncClient,
    suffixes: tuple[str, ...] | None = None,
    extra_hosts: tuple[str, ...] | None = None,
    rules: InternalTokens | None = None,
    addrs: list[str] | None = None,
) -> tuple[str | None, str | None]:
    """Walk *url*'s redirect chain ourselves, revalidating every hop's host.

    crawl4ai fetches server-side and follows 30x redirects we never see, so a
    page that 302s to ``169.254.169.254`` / an RFC1918 host would slip past the
    single :func:`_host_is_internal` check on the original url (redirect-SSRF /
    TOCTOU). We close that by NOT delegating redirect-following blindly: with
    ``follow_redirects=False`` we resolve the chain hop-by-hop, run the SAME
    internal-host guard on each ``Location``, and hand crawl4ai only the final,
    non-redirecting url (so its server-side fetch returns 200 with no 30x left
    to chase into an internal target).

    Returns ``(final_url, None)`` on success, else ``(None, reason)``.
    """
    current = url
    pinned = list(addrs or [])
    for _ in range(_MAX_REDIRECT_HOPS):
        try:
            # HEAD is cheap and enough to read a Location; some servers reject
            # HEAD, so fall back to a GET (still no body streamed — we close it).
            resp = await _pinned_request(client, "HEAD", current, pinned)
            if resp.status_code == 405:  # method not allowed → retry with GET
                resp = await _pinned_request(client, "GET", current, pinned)
        except Exception as e:
            # Fail CLOSED: a preflight that cannot verify the chain must not
            # permit egress. crawl4ai follows 30x server-side that we never see,
            # so proceeding here would let a server that resets or fingerprints
            # the preflight client (forcing this except) then serve crawl4ai a
            # 302 to an internal target — the exact redirect-SSRF this preflight
            # exists to close. A verification we could not complete is a refusal.
            _LOGGER.debug("redirect preflight could not verify chain (%s)", type(e).__name__)
            return None, f"redirect preflight could not verify the chain ({type(e).__name__})"
        if not resp.is_redirect:
            return current, None  # terminal: hand THIS url to crawl4ai
        location = resp.headers.get("location")
        if not location:
            return current, None  # 30x with no target — let crawl4ai handle it
        # Resolve relative redirects against the current url, then revalidate —
        # both the whole-URL identifier scan (path/query/fragment) and the
        # host guard, so a 30x to an external host carrying an internal
        # identifier in its query is refused before crawl4ai is handed it.
        next_url = urljoin(current, location)
        leaked = _url_path_leaks_internal_identifier(
            next_url, settings, suffixes=suffixes, extra_hosts=extra_hosts
        )
        if leaked is not None:
            return None, f"redirect URL contains internal identifier {leaked!r}"
        if rules is not None:
            local = _rules_refusal(next_url, rules)
            if local is not None:
                return None, f"redirect to internal target ({local})"
        bad, pinned = await _resolve_external(next_url, settings, suffixes=suffixes)
        if bad is not None:
            return None, f"redirect to internal target ({bad})"
        current = next_url
    return None, f"too many redirects (> {_MAX_REDIRECT_HOPS} hops)"


def _extract_content(result: Any) -> str:
    """Pull the readable text from a crawl4ai result, tolerant of shape drift."""
    if not isinstance(result, dict):
        return ""
    md = result.get("markdown")
    if isinstance(md, dict):  # newer crawl4ai: {raw_markdown, fit_markdown, ...}
        return str(md.get("fit_markdown") or md.get("raw_markdown") or "")
    if isinstance(md, str) and md:
        return md
    for key in ("extracted_content", "cleaned_html", "text", "html"):
        val = result.get(key)
        if isinstance(val, str) and val:
            return val
    return ""


async def crawl_page(
    url: str,
    *,
    settings: Any,
    suffixes: tuple[str, ...] | None = None,
    extra_hosts: tuple[str, ...] | None = None,
    known: Iterable[tuple[str, str]] = (),
) -> dict[str, Any]:
    """Fetch + extract the content of *url* via crawl4ai. Never raises.

    Returns ``{"ok": True, "url", "title", "content", "truncated"}`` on success,
    else ``{"ok": False, "error": ...}``.

    ``suffixes`` / ``extra_hosts`` are the *effective* internal-identifier sets
    (env-config unioned with active DB rows) resolved once per run by the caller;
    ``None`` falls back to the raw settings tuples. ``known`` holds the names
    that the egress guard or the ledger of the run learned.

    The fetch never carries internal data out (finding P7 of review 3). A host
    that is internal is refused before any DNS query: an address, a name of
    one label, a name with an internal suffix or a learned name in any label.
    A path that holds an internal name is refused. A query parameter that holds
    one is removed, and the fragment never leaves. A public name that resolves
    to an internal address is refused, and the preflight connects to the
    address that the check resolved.
    """
    url = (url or "").strip()
    if not url:
        return {"ok": False, "error": "empty url"}
    if not getattr(settings, "crawl4ai_enabled", False):
        return {"ok": False, "error": "crawl4ai disabled (set CRAWL4AI_ENABLED=true)"}
    base = str(getattr(settings, "crawl4ai_url", "") or "").rstrip("/")
    if not base:
        return {"ok": False, "error": "crawl4ai_url not configured"}
    rules = InternalTokens(settings, suffixes=suffixes, extra_hosts=extra_hosts, known=known)
    local = _rules_refusal(url, rules)
    if local is not None:
        return {"ok": False, "error": f"refused: {local}; crawl_page is for EXTERNAL pages only"}
    # An internal part of the query string leaves the URL, and the fragment
    # goes too: it never reaches the server.
    url, removed = scrub_query_string(url, rules)
    # Scan the WHOLE URL (path/query, decoded once) for an internal identifier
    # BEFORE the DNS check: the scrub above leaves none, so a hit here is a
    # form the scrub does not know, and the fetch is refused.
    leaked = _url_path_leaks_internal_identifier(
        url, settings, suffixes=suffixes, extra_hosts=extra_hosts
    )
    if leaked is not None:
        return {
            "ok": False,
            "error": (
                f"refused: URL contains internal identifier {leaked!r}; "
                "crawl_page is for EXTERNAL pages only"
            ),
        }
    # Demo guard before the name lookup: a DNS query leaves the machine too.
    # Blocked egress becomes a normal error result (this function never raises).
    try:
        assert_egress_allowed(settings, "page crawl")
    except DemoEgressBlocked as e:
        _LOGGER.warning("crawl_page failed: %s", type(e).__name__)
        return {"ok": False, "error": type(e).__name__}
    bad, addrs = await _resolve_external(url, settings, suffixes=suffixes)
    if bad is not None:
        return {"ok": False, "error": f"refused: {bad}; crawl_page is for EXTERNAL pages only"}

    timeout = float(getattr(settings, "crawl4ai_timeout_s", 30))
    verify = bool(getattr(settings, "crawl4ai_verify_ssl", True))
    max_chars = int(getattr(settings, "crawl_max_chars", 6000))
    headers = {"Accept": "application/json"}
    token = getattr(settings, "crawl4ai_token", None)
    if token is not None:
        raw = token.get_secret_value() if hasattr(token, "get_secret_value") else str(token)
        if raw:
            headers["Authorization"] = f"Bearer {raw}"
    try:
        async with httpx.AsyncClient(timeout=timeout, verify=verify) as client:
            # Resolve+revalidate the redirect chain BEFORE handing crawl4ai a
            # url, so a 30x to an internal host can't slip past the SSRF guard
            # server-side. We pass crawl4ai the final non-redirecting url.
            fetch_url, redir_bad = await _preflight_redirects(
                url,
                settings=settings,
                client=client,
                suffixes=suffixes,
                extra_hosts=extra_hosts,
                rules=rules,
                addrs=addrs,
            )
            if redir_bad is not None:
                return {
                    "ok": False,
                    "error": f"refused: {redir_bad}; crawl_page is for EXTERNAL pages only",
                }
            assert fetch_url is not None  # (redir_bad is None) ⇒ fetch_url is set
            # crawl4ai's /md endpoint fetches + extracts clean ("fit") markdown
            # synchronously. Body is {"url": ...}; response is a flat dict with a
            # "markdown" string + "success" bool (crawl4ai 0.8.x). We also ask it
            # not to follow redirects (defence in depth — the chain is already
            # resolved to a terminal url above).
            resp = await client.post(
                f"{base}/md",
                json={"url": fetch_url, "follow_redirects": False},
                headers=headers,
            )
        if resp.status_code != 200:
            return {"ok": False, "error": f"crawl4ai HTTP {resp.status_code}"}
        data = resp.json()
    except Exception as e:  # graceful — a fetch failure is a normal error result
        _LOGGER.warning("crawl_page failed: %s", type(e).__name__)
        return {"ok": False, "error": type(e).__name__}

    # Response may be {"results": [..]}, a bare list, or a single dict.
    results = data.get("results") if isinstance(data, dict) else data
    result = results[0] if isinstance(results, list) and results else data
    if isinstance(result, dict) and result.get("success") is False:
        return {"ok": False, "error": "crawl4ai reported success=false for this url"}
    content = _extract_content(result)
    if not content:
        return {"ok": False, "error": "crawl4ai returned no readable content"}
    truncated = len(content) > max_chars
    title = str(result.get("title", "")) if isinstance(result, dict) else ""
    extra: dict[str, Any] = {}
    if removed:
        extra = {
            "removed": removed,
            "note": (
                f"soc-ai removed {removed} query parameters that held internal names or "
                "addresses. The fetch read the URL without them."
            ),
        }
    return {
        **extra,
        "ok": True,
        # ``url`` is the ACTUAL content source (the post-redirect url crawl4ai
        # fetched); ``requested_url`` preserves the original argument so a
        # shortener/lookalike can't be silently credited with the fetched page.
        "url": fetch_url,
        "requested_url": url,
        "title": title[:200],
        "content": content[:max_chars],
        "truncated": truncated,
    }
