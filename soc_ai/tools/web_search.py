"""SearXNG web-search tool — research EXTERNAL indicators (domains, IPs, hashes).

Read-only outbound HTTP to a self-hosted SearXNG instance so the agent can
research an external indicator: domain reputation, what a host/service is, known
abuse. Bounded by a timeout; never raises (returns a graceful ``{"ok": False,
"error": ...}`` dict).

PRIVACY: SearXNG fans the query out to public search engines, so a query MUST
contain only EXTERNAL indicators. soc-ai removes each internal part of the
query before it goes out: an address that is not globally routable in any
common form (dotted, integer, hex, percent-encoded, reverse DNS), a MAC
address, a name on an internal suffix, a listed or learned host name, a
learned user name and a redaction label. When it removed a part and no
external indicator is left, the search is refused (finding P7 of review 3).
This holds with the cloud redaction on or off.

Note: requires the SearXNG instance to expose the JSON API
(``search.formats: [json]`` in its settings.yml). If it doesn't, the probe
returns a graceful ``HTTP 403`` error.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from typing import Any

import httpx

from soc_ai.demo.guard import assert_egress_allowed
from soc_ai.tools.egress_scrub import REFUSAL, InternalTokens, scrub_query

_LOGGER = logging.getLogger(__name__)


async def web_search(
    query: str,
    *,
    settings: Any,
    suffixes: tuple[str, ...] | None = None,
    extra_hosts: tuple[str, ...] | None = None,
    known: Iterable[tuple[str, str]] = (),
) -> dict[str, Any]:
    """Search the configured SearXNG instance for *query*. Never raises.

    Returns ``{"ok": True, "query", "result_count", "results": [{title, url,
    content, engine}], "answers": [...]}`` on success, else
    ``{"ok": False, "error": ...}``.

    ``suffixes`` / ``extra_hosts`` are the *effective* internal-identifier sets
    (env-config unioned with active DB rows) resolved once per run by the caller.
    ``None`` falls back to the raw settings tuples. ``known`` holds the names
    that the egress guard or the ledger of the run learned, with their
    categories.

    Each internal name and address leaves the query before it goes out
    (:func:`soc_ai.tools.egress_scrub.scrub_query`). The search is refused
    when soc-ai removed a part and no external indicator is left.
    """
    query = (query or "").strip()
    if not query:
        return {"ok": False, "error": "empty query"}
    if not getattr(settings, "web_search_enabled", False):
        return {"ok": False, "error": "web search disabled (set WEB_SEARCH_ENABLED=true)"}
    base = str(getattr(settings, "searxng_url", "") or "").rstrip("/")
    if not base:
        return {"ok": False, "error": "searxng_url not configured"}
    # PRIVACY GUARD: never leak an internal identifier to public search engines.
    # Covers internal IPs (RFC1918/CGNAT/benchmark/loopback/link-local + IPv6),
    # internal FQDNs on a configured suffix, and known internal hostnames — the
    # same predicate the crawl_page + online-enrichment egress paths use, so the
    # three can't drift.  The effective (env + DB) sets are threaded in so a
    # DB-discovered internal name on an empty .env is caught too.
    rules = InternalTokens(settings, suffixes=suffixes, extra_hosts=extra_hosts, known=known)
    clean, removed = scrub_query(query, rules)
    if clean is None:
        return {"ok": False, "error": REFUSAL, "removed": removed}
    query = clean
    timeout = float(getattr(settings, "searxng_timeout_s", 10))
    max_results = int(getattr(settings, "web_search_max_results", 5))
    verify = bool(getattr(settings, "searxng_verify_ssl", True))
    try:
        # Demo guard inside the try: blocked egress becomes a normal error
        # result (this function never raises), before any client exists.
        assert_egress_allowed(settings, "web search")
        async with httpx.AsyncClient(timeout=timeout, verify=verify) as client:
            resp = await client.get(
                f"{base}/search",
                params={"q": query, "format": "json"},
                headers={"Accept": "application/json"},
            )
        if resp.status_code != 200:
            return {"ok": False, "error": f"searxng HTTP {resp.status_code}"}
        data = resp.json()
    except Exception as e:  # graceful — a probe failure is a normal error result
        _LOGGER.warning("web_search failed: %s", type(e).__name__)
        return {"ok": False, "error": type(e).__name__}

    results = [
        {
            "title": str(r.get("title", ""))[:200],
            "url": str(r.get("url", ""))[:300],
            "content": str(r.get("content", ""))[:400],
            "engine": str(r.get("engine", ""))[:40],
        }
        for r in (data.get("results") or [])[:max_results]
    ]
    answers = [str(a)[:300] for a in (data.get("answers") or [])][:3]
    out: dict[str, Any] = {
        "ok": True,
        "query": query,
        "result_count": len(results),
        "results": results,
        "answers": answers,
    }
    if removed:
        out["removed"] = removed
        out["note"] = (
            f"soc-ai removed {removed} internal names or addresses from the query. "
            "The search ran with the query above."
        )
    return out
