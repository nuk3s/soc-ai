"""Tests for the SearXNG web_search tool + its investigator wiring."""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from soc_ai.tools.web_search import web_search

_REAL = httpx.AsyncClient


def _settings(**over: Any) -> Any:
    base: dict[str, Any] = dict(
        web_search_enabled=True,
        searxng_url="https://search.lan",
        searxng_verify_ssl=False,
        searxng_timeout_s=5,
        web_search_max_results=5,
        internal_cidrs=[ipaddress.ip_network("10.0.0.0/8")],
        oracle_internal_suffixes=(".lan", ".local", ".internal", ".corp"),
        oracle_extra_hosts=["finance-pc"],
    )
    base.update(over)
    return SimpleNamespace(**base)


def _patch_httpx(handler: Any) -> Any:
    transport = httpx.MockTransport(handler)

    def _factory(*a: Any, **k: Any) -> httpx.AsyncClient:
        k["transport"] = transport
        return _REAL(*a, **k)

    return patch("soc_ai.tools.web_search.httpx.AsyncClient", _factory)


@pytest.mark.asyncio
async def test_disabled_returns_error_no_io() -> None:
    calls = {"n": 0}

    def h(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={})

    with _patch_httpx(h):
        r = await web_search("anything", settings=_settings(web_search_enabled=False))
    assert r["ok"] is False
    assert "disabled" in r["error"]
    assert calls["n"] == 0


@pytest.mark.asyncio
async def test_no_url_errors() -> None:
    r = await web_search("x", settings=_settings(searxng_url=""))
    assert r["ok"] is False
    assert "searxng_url" in r["error"]


@pytest.mark.asyncio
async def test_empty_query_errors() -> None:
    r = await web_search("   ", settings=_settings())
    assert r["ok"] is False


@pytest.mark.asyncio
async def test_privacy_guard_refuses_internal_ip() -> None:
    calls = {"n": 0}

    def h(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={})

    with _patch_httpx(h):
        r = await web_search("what is 10.4.4.4 doing", settings=_settings())
    assert r["ok"] is False
    assert "internal" in r["error"].lower()
    # soc-ai removed the address; no external indicator was left (finding P7
    # of review 3). The refusal does not repeat the address.
    assert r["removed"] == 1
    assert "10.4.4.4" not in r["error"]
    assert calls["n"] == 0  # never reached the network


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "query",
    [
        "research dc01.corp.local",  # internal FQDN on a configured suffix
        "look up FINANCE-PC in AD",  # known internal host (oracle_extra_hosts)
        "scanner behind 100.64.0.1",  # CGNAT — not is_global, not in internal_cidrs
        "traffic to 127.0.0.1 loopback",  # loopback
        "link-local 169.254.1.1",  # link-local
        "benchmark 198.18.0.1 route",  # benchmarking range
        "internal v6 fd00::1 host",  # IPv6 ULA
        "who is ::1",  # IPv6 loopback
        "research dc01.corp.local:443",  # internal FQDN written as host:port
        "smb on finance-pc:445",  # known internal host written as host:port
        "host 10.0.0.5_ seen",  # internal IPv4 with a trailing underscore
        "flow 10.0.0.5:80:1",  # internal IPv4 with more than one colon after it
    ],
)
async def test_privacy_guard_refuses_internal_identifiers(query: str) -> None:
    """The name/IP egress guard blocks internal FQDNs, known internal hosts, and
    every non-globally-routable IP class (incl. IPv6) — not just RFC1918 v4."""
    calls = {"n": 0}

    def h(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={})

    with _patch_httpx(h):
        r = await web_search(query, settings=_settings())
    assert r["ok"] is False
    assert "internal" in r["error"].lower()
    assert calls["n"] == 0  # never reached the network


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "query",
    [
        "what is 10[.]9[.]8[.]8 doing",  # bracket-defanged internal IPv4
        "look up 10(.)4(.)4(.)4",  # paren-defanged internal IPv4
        "host 10[dot]4[dot]4[dot]4 detail",  # [dot]-defanged internal IPv4
        "route 127{.}0{.}0{.}1 loopback",  # brace-defanged loopback
        "research vpn[.]internal[.]corp reputation",  # defanged internal FQDN suffix
        "fetch hxxp://dc01[.]corp[.]local/x",  # hxxp + defanged internal FQDN
    ],
)
async def test_privacy_guard_refuses_defanged_internal_identifiers(query: str) -> None:
    """Defanged IOC notation (``10[.]9[.]8[.]8``, ``a(dot)b``, ``hxxp``) must NOT
    let an internal IP/hostname slip past the egress guard to public search."""
    calls = {"n": 0}

    def h(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={})

    with _patch_httpx(h):
        r = await web_search(query, settings=_settings())
    assert r["ok"] is False
    assert "internal" in r["error"].lower()
    assert calls["n"] == 0  # never reached the network


@pytest.mark.asyncio
async def test_privacy_guard_allows_external_domain_query() -> None:
    """A normal external-indicator query (public domain, no internal tokens) is
    NOT over-refused and reaches the search backend."""
    calls = {"n": 0}

    def h(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={"results": [], "answers": []})

    with _patch_httpx(h):
        r = await web_search("emotet c2 domains 2024 8.8.8.8 reputation", settings=_settings())
    assert r["ok"] is True
    assert calls["n"] == 1


@pytest.mark.asyncio
async def test_external_ip_allowed_and_results_parsed() -> None:
    payload = {
        "results": [
            {
                "title": "PushPlanet abuse report",
                "url": "https://x/y",
                "content": "flagged",
                "engine": "ddg",
            },
            {"title": "two", "url": "https://a/b", "content": "c", "engine": "bing"},
        ],
        "answers": ["parked domain"],
    }

    def h(req: httpx.Request) -> httpx.Response:
        assert req.url.path.endswith("/search")
        assert req.url.params.get("format") == "json"
        return httpx.Response(200, json=payload)

    with _patch_httpx(h):
        r = await web_search("pushplanet.azurewebsites.net", settings=_settings())
    assert r["ok"] is True
    assert r["result_count"] == 2
    assert r["results"][0]["title"].startswith("PushPlanet")
    assert r["answers"] == ["parked domain"]


@pytest.mark.asyncio
async def test_non_200_graceful() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="json format disabled")

    with _patch_httpx(h):
        r = await web_search("example.com", settings=_settings())
    assert r["ok"] is False
    assert "403" in r["error"]


@pytest.mark.asyncio
async def test_connect_error_graceful() -> None:
    def h(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=req)

    with _patch_httpx(h):
        r = await web_search("example.com", settings=_settings())
    assert r["ok"] is False


@pytest.mark.asyncio
async def test_db_discovered_suffix_caught_when_env_empty() -> None:
    """A deployment whose internal suffix came from the DB / identifiers UI with an
    empty .env: the tool guard must use the threaded EFFECTIVE set, not env-only
    settings, or a discovered internal FQDN fans out to public search."""
    calls = {"n": 0}

    def h(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={"results": [], "answers": []})

    s = _settings(oracle_internal_suffixes=(), oracle_extra_hosts=[])
    with _patch_httpx(h):
        # env-only guard (no threaded set) MISSES it — the reported bug …
        env_only = await web_search("lookup host.acme-corp.example", settings=s)
        # … but the threaded effective suffix set catches it.
        threaded = await web_search(
            "lookup host.acme-corp.example",
            settings=s,
            suffixes=(".acme-corp.example",),
            extra_hosts=(),
        )
    assert env_only["ok"] is True  # regression witness
    assert threaded["ok"] is False
    assert "internal" in threaded["error"].lower()
    assert calls["n"] == 1  # only the env-only path reached the network


@pytest.mark.asyncio
async def test_db_discovered_bare_host_caught_when_env_empty() -> None:
    """A DB-discovered bare hostname (not on any suffix) is caught via the threaded
    effective host set."""
    calls = {"n": 0}

    def h(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json={})

    s = _settings(oracle_internal_suffixes=(), oracle_extra_hosts=[])
    with _patch_httpx(h):
        r = await web_search(
            "who is jumpbox today", settings=s, suffixes=(), extra_hosts=("jumpbox",)
        )
    assert r["ok"] is False
    assert "internal" in r["error"].lower()
    assert calls["n"] == 0


@pytest.mark.asyncio
async def test_falls_back_to_settings_when_effective_none() -> None:
    """When no effective set is threaded (None ⇒ no DB), the guard falls back to the
    raw settings tuples — behaviour unchanged."""
    r = await web_search("research dc01.corp.local", settings=_settings())
    assert r["ok"] is False
    assert "internal" in r["error"].lower()


def test_wiring_dispatch_and_literal() -> None:
    # dispatch table includes t_web_search → web_search
    from soc_ai.agent import targeted_investigator as ti

    assert ti._dispatch_table()["t_web_search"] is web_search
    # TargetedGap.tool_name Literal includes it
    from soc_ai.agent.triage import TargetedGap

    schema = TargetedGap.model_json_schema()
    # the Literal surfaces as an enum on tool_name
    tool_field = schema["properties"]["tool_name"]
    enum_vals = tool_field.get("enum") or []
    assert "t_web_search" in enum_vals
