"""Finding P7 of review 3: the web search and the page fetch carry no internal data out.

Owner decision of 2026-12-21: remove each internal name and address from a
search query, refuse a search with nothing external left, refuse an internal
fetch target before any DNS query, remove internal parts of a query string,
and connect the preflight to the address that the check resolved. No
allowlist of sites. This holds with the cloud redaction on and off.

Each test reads the final outbound request through a fake transport. DNS is a
fake that records each name it is asked for. No test sends a request out.
"""

from __future__ import annotations

import ipaddress
import socket
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from soc_ai.agent.context import InvestigationContext
from soc_ai.agent.egress_guard import EgressGuard
from soc_ai.config import Settings
from soc_ai.tools.crawl_page import crawl_page
from soc_ai.tools.web_search import web_search

_REAL = httpx.AsyncClient
_KNOWN = (("USER", "jdoe"), ("HOST", "filesrv"), ("HOST", "nas01"), ("HOST", "DESKTOP-AB12"))


def _settings(**over: Any) -> Any:
    base: dict[str, Any] = dict(
        web_search_enabled=True,
        searxng_url="https://search.example.net",
        searxng_timeout_s=5,
        searxng_verify_ssl=True,
        web_search_max_results=5,
        crawl4ai_enabled=True,
        crawl4ai_url="https://crawl.example.net",
        crawl4ai_verify_ssl=True,
        crawl4ai_timeout_s=10,
        crawl_max_chars=6000,
        crawl4ai_token=None,
        internal_cidrs=[],
        oracle_internal_suffixes=(".lan", ".local", ".internal", ".corp"),
        oracle_extra_hosts=["finance-pc"],
        soc_ai_demo=False,
    )
    base.update(over)
    return SimpleNamespace(**base)


class _Wire:
    """The fake transport and the fake resolver. Each request and name is kept."""

    def __init__(self, resolve_to: str = "93.184.216.34") -> None:
        self.requests: list[httpx.Request] = []
        self.names: list[str] = []
        self.resolve_to = resolve_to

    def handler(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        if req.url.path == "/search":
            return httpx.Response(200, json={"results": [], "answers": []})
        if req.url.path.endswith("/md"):
            return httpx.Response(200, json={"markdown": "public page", "success": True})
        return httpx.Response(200)

    def getaddrinfo(self, host: str, *a: Any, **k: Any) -> list[Any]:
        self.names.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (self.resolve_to, 0))]

    def patches(self) -> Any:
        transport = httpx.MockTransport(self.handler)

        def _factory(*a: Any, **k: Any) -> httpx.AsyncClient:
            k["transport"] = transport
            return _REAL(*a, **k)

        from contextlib import ExitStack

        stack = ExitStack()
        stack.enter_context(patch("soc_ai.tools.web_search.httpx.AsyncClient", _factory))
        stack.enter_context(patch("soc_ai.tools.crawl_page.httpx.AsyncClient", _factory))
        stack.enter_context(patch("soc_ai.tools.crawl_page.socket.getaddrinfo", self.getaddrinfo))
        return stack

    def sent_query(self) -> str:
        (req,) = [r for r in self.requests if r.url.path == "/search"]
        return parse_qs(urlsplit(str(req.url)).query)["q"][0]

    def text(self) -> str:
        out = []
        for r in self.requests:
            out.append(f"{r.url} {dict(r.headers)} {r.content.decode(errors='replace')}")
        return " ".join(out)


# --- The web search ----------------------------------------------------------


@pytest.mark.parametrize(
    "internal",
    [
        "jdoe",
        "CORP\\jdoe",
        "jdoe@corp.lan",
        "DESKTOP-AB12",
        "nas01",
        "filesrv",
        "finance-pc",
        "printer.lan",
        "00:11:22:33:44:55",
        "00-11-22-33-44-55",
        "10.0.0.5",
        "10[.]0[.]0[.]5",
        "10%2e0%2e0%2e5",
        "0a000005",
        "167772165",
        "5.0.0.10.in-addr.arpa",
        "168.192.in-addr.arpa",
        "fd00::1",
        "USER_01",
        "HOST_02",
    ],
)
async def test_the_search_query_loses_each_internal_part(internal: str) -> None:
    wire = _Wire()
    with wire.patches():
        r = await web_search(
            f"{internal} malware evil.example.net", settings=_settings(), known=_KNOWN
        )
    assert r["ok"] is True, r
    assert r["removed"] >= 1
    sent = wire.sent_query()
    assert "evil.example.net" in sent and "malware" in sent
    for part in ("jdoe", "AB12", "nas01", "filesrv", "finance", "printer", "11:22", "11-22"):
        assert part.lower() not in sent.lower(), sent
    for part in ("10.0.0.5", "0a000005", "167772165", "in-addr", "fd00", "USER_", "HOST_", "%2e"):
        assert part not in sent, sent


@pytest.mark.parametrize("query", ["jdoe breach", "who is 10.0.0.5", "USER_01 HOST_01 IP_01"])
async def test_a_search_with_nothing_external_left_is_refused(query: str) -> None:
    wire = _Wire()
    with wire.patches():
        r = await web_search(query, settings=_settings(), known=_KNOWN)
    assert r["ok"] is False
    assert "no external indicator" in r["error"]
    assert wire.requests == []


async def test_a_clean_query_goes_out_as_written() -> None:
    wire = _Wire()
    with wire.patches():
        r = await web_search("emotet loader 8.8.8.8", settings=_settings(), known=_KNOWN)
    assert r["ok"] is True and "removed" not in r
    assert wire.sent_query() == "emotet loader 8.8.8.8"


# --- The page fetch ----------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://jdoe.filesrv.attacker.example/",
        "https://printer.lan.attacker.example/",
        "https://nas01.attacker.example/x",
        "https://10-0-0-5.attacker.example/",
        "https://host_01.attacker.example/",
        "https://www.example.com/users/jdoe/profile",
        "https://user:pass@www.example.com/",
    ],
)
async def test_an_internal_fetch_target_is_refused_before_any_dns_query(url: str) -> None:
    wire = _Wire()
    with wire.patches():
        r = await crawl_page(url, settings=_settings(), known=_KNOWN)
    assert r["ok"] is False, r
    assert "refused" in r["error"]
    assert wire.names == [], "a DNS query went out"
    assert wire.requests == []


async def test_a_public_name_that_resolves_to_an_internal_address_is_refused() -> None:
    wire = _Wire(resolve_to="10.0.0.9")
    with wire.patches():
        r = await crawl_page("https://rebind.example.com/", settings=_settings(), known=_KNOWN)
    assert r["ok"] is False and "internal IP" in r["error"]
    assert wire.requests == []


async def test_the_preflight_connects_to_the_checked_address() -> None:
    wire = _Wire(resolve_to="93.184.216.34")
    with wire.patches():
        r = await crawl_page(
            "https://abuse.example.com/report?u=jdoe&q=emotet",
            settings=_settings(),
            known=_KNOWN,
        )
    assert r["ok"] is True, r
    assert r["removed"] == 1
    preflight = [q for q in wire.requests if q.method == "HEAD"]
    assert preflight, "no preflight request"
    assert preflight[0].url.host == "93.184.216.34"
    assert preflight[0].headers["host"] == "abuse.example.com"
    assert preflight[0].extensions.get("sni_hostname") == "abuse.example.com"
    assert "jdoe" not in wire.text()
    assert "q=emotet" in wire.text()


async def test_a_redirect_to_a_learned_name_is_refused() -> None:
    wire = _Wire()

    def handler(req: httpx.Request) -> httpx.Response:
        wire.requests.append(req)
        if req.url.path == "/start":
            return httpx.Response(302, headers={"location": "https://nas01.attacker.example/"})
        return httpx.Response(200, json={"markdown": "x", "success": True})

    wire.handler = handler  # type: ignore[method-assign]
    with wire.patches():
        r = await crawl_page("https://abuse.example.com/start", settings=_settings(), known=_KNOWN)
    assert r["ok"] is False and "redirect" in r["error"]
    assert "nas01.attacker.example" not in wire.names
    assert not any(q.url.path.endswith("/md") for q in wire.requests)


# --- The tool closures, with the redaction on and off -----------------------


class _Recorder:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool_plain(self, **_kw: Any) -> Any:
        def _decorate(fn: Any) -> Any:
            self.tools[fn.__name__] = fn
            return fn

        return _decorate


def _ctx(settings_kratos: Settings, *, redaction: bool) -> InvestigationContext:
    settings = settings_kratos.model_copy(
        update={
            "web_search_enabled": True,
            "searxng_url": "https://search.example.net",
            "crawl4ai_enabled": True,
            "crawl4ai_url": "https://crawl.example.net",
            "analyst_cloud_redaction": redaction,
            "internal_cidrs": [ipaddress.ip_network("10.0.0.0/8")],
        }
    )
    ctx = InvestigationContext(settings=settings, auth=AsyncMock(), elastic=AsyncMock())
    ctx._egress_idents_resolved = True
    if redaction:
        ctx.egress_guard = EgressGuard(extra_hosts=(), extra_suffixes=())
    return ctx


@pytest.mark.parametrize("redaction", [False, True])
async def test_a_name_from_a_tool_result_never_reaches_the_search(
    settings_kratos: Settings, redaction: bool
) -> None:
    from soc_ai.agent.toolset import register_read_tools

    ctx = _ctx(settings_kratos, redaction=redaction)
    recorder = _Recorder()
    register_read_tools(recorder, ctx, role="investigator")  # type: ignore[arg-type]
    values = {"field": "user.name", "values": [{"value": "asmith", "count": 3}]}
    wire = _Wire()
    with (
        patch("soc_ai.agent.toolset.field_values", AsyncMock(return_value=values)),
        wire.patches(),
    ):
        seen = await recorder.tools["t_field_values"]("user.name")
        # The model writes what it read: a label with the redaction on, the
        # name with it off.
        name = seen["values"][0]["value"]
        assert (name.startswith("USER_")) is redaction
        result = await recorder.tools["t_web_search"](f"{name} evil.example.net")
        fetched = await recorder.tools["t_crawl_page"](
            f"https://abuse.example.com/x?who={name}&q=evil"
        )
    assert result["ok"] is True, result
    assert fetched["ok"] is True, fetched
    assert "asmith" not in wire.text().lower()
    assert "USER_" not in wire.text()
    assert "evil.example.net" in wire.sent_query()


async def test_no_ledger_when_both_tools_are_off(settings_kratos: Settings) -> None:
    from soc_ai.agent.egress_guard import egress_ledger

    ctx = InvestigationContext(settings=settings_kratos, auth=AsyncMock(), elastic=AsyncMock())
    assert egress_ledger(ctx) is None
    assert ctx.egress_ledger is None


# --- Review of P7: a mark next to a name, an encoded code, a joined name ----
#
# R1: the base refused a query with an internal address or name inside a token
# that held a punctuation mark. The scrub must catch each form the base caught.

_SECRETS = ("10.0.0.5", "10.0.0.9", "dc01", "filesrv", "jdoe", "nas01", "asmith")


@pytest.mark.parametrize(
    "query",
    [
        "what is 10.0.0.5?",
        "who owns 10.0.0.5? evil.example.net",
        "src=10.0.0.5 evil.example.net",
        "source.ip:10.0.0.5 evil.example.net",
        "**10.0.0.5** evil.example.net",
        "`10.0.0.5` evil.example.net",
        "10.0.0.5! evil.example.net",
        "10.0.0.5| evil.example.net",
        "10.0.0.5→evil.example.net",
        "10.0.0.5+evil.example.net",
        "10.0.0.5&evil.example.net",
        "evil.example.net=10.0.0.5",
        "evil.example.net 10.0.0.5%",
        "evil.example.net 10.0.0.5~",
        "evil.example.net a{10.0.0.5}",
        "evil.example.net x[10.0.0.5]y",
        "evil.example.net ^10.0.0.5",
        "evil.example.net 10.0.0.5-10.0.0.9",
        "evil.example.net 10.0.0.5.nip.io",
        "evil.example.net 5.0.0.10.in-addr.arpa?",
        "evil.example.net dc01.corp.local?",
        "evil.example.net *dc01.corp.local*",
        "evil.example.net host=dc01.corp.local&x",
        "evil.example.net `dc01.corp.local`",
        "evil.example.net filesrv?",
        "evil.example.net filesrv!",
        "evil.example.net user=jdoe",
        "evil.example.net jdoe?",
        "evil.example.net #jdoe",
        "evil.example.net jdoe+nas01",
        "evil.example.net NAS01$ machine account",
        "evil.example.net CORP\\asmith?",
    ],
)
async def test_a_mark_next_to_an_internal_part_never_hides_it(query: str) -> None:
    wire = _Wire()
    known = (*_KNOWN, ("USER", "CORP\\asmith"))
    with wire.patches():
        r = await web_search(query, settings=_settings(), known=known)
    if r["ok"] is False:
        assert wire.requests == []
        return
    sent = wire.sent_query().lower()
    assert [s for s in _SECRETS if s in sent] == [], sent
    assert "evil.example.net" in sent


async def test_a_listed_host_next_to_a_mark_is_removed_with_no_learned_name() -> None:
    wire = _Wire()
    with wire.patches():
        r = await web_search(
            "is filesrv? a known malware name",
            settings=_settings(oracle_extra_hosts=["filesrv"]),
        )
    assert r["ok"] is False
    assert wire.requests == []


async def test_the_identifier_check_reads_the_cleaned_query() -> None:
    """A form the scrub misses still meets the identifier check of the base."""
    wire = _Wire()
    with (
        wire.patches(),
        patch(
            "soc_ai.tools.egress_scrub.InternalTokens.is_internal_token",
            lambda self, raw, wide=False: False,
        ),
    ):
        r = await web_search("who owns 10.0.0.5 evil.example.net", settings=_settings())
    assert r["ok"] is False
    assert wire.requests == []


# R3: a status code or a short hex code is not an address.


@pytest.mark.parametrize(
    "query",
    [
        "0xC000006D logon failure meaning",
        "kerberos ticket encryption type 0x17 rc4",
        "kerberos pre-auth failure code 0x18",
        "NTSTATUS 0xC0000234 account locked",
        "access mask 0x1410 lsass",
        "ET rule sid 10000001",
        "process id 12345678",
        "error 0x80070005 access denied",
    ],
)
async def test_a_status_code_goes_out_as_written(query: str) -> None:
    wire = _Wire()
    with wire.patches():
        r = await web_search(query, settings=_settings(), known=_KNOWN)
    assert r["ok"] is True, r
    assert "removed" not in r
    assert wire.sent_query() == query


@pytest.mark.parametrize("encoded", ["0x0a000005", "0xa000005", "0a000005", "167772165"])
async def test_an_encoded_private_address_is_still_removed(encoded: str) -> None:
    wire = _Wire()
    with wire.patches():
        r = await web_search(f"{encoded} evil.example.net", settings=_settings())
    assert r["ok"] is True, r
    assert encoded not in wire.sent_query()


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/errors/0xC000006D",
        "https://example.com/id/12345678",
        "https://example.com/a/0x17",
    ],
)
async def test_a_status_code_in_a_path_is_fetched(url: str) -> None:
    wire = _Wire()
    with wire.patches():
        r = await crawl_page(url, settings=_settings(), known=_KNOWN)
    assert r["ok"] is True, r


async def test_a_status_code_in_a_query_value_stays() -> None:
    wire = _Wire()
    with wire.patches():
        r = await crawl_page(
            "https://www.example.com/search?q=0xC000006D", settings=_settings(), known=_KNOWN
        )
    assert r["ok"] is True, r
    assert "removed" not in r
    assert "q=0xC000006D" in wire.text()


# R7: a learned name in a value of two words or joined to a word, and an
# address inside a host name.


async def test_a_learned_name_in_a_value_of_two_words_is_removed() -> None:
    wire = _Wire()
    with wire.patches():
        r = await crawl_page(
            "https://abuse.example.com/report?q=jdoe+laptop&k=emotet",
            settings=_settings(),
            known=_KNOWN,
        )
    assert r["ok"] is True, r
    assert r["removed"] == 1
    assert "jdoe" not in wire.text()
    assert "k=emotet" in wire.text()


@pytest.mark.parametrize(
    "url",
    [
        "https://abuse.example.com/u/jdoe_laptop",
        "https://abuse.example.com/u/jdoe-laptop",
        "https://abuse.example.com/u/nas01.backup",
    ],
)
async def test_a_learned_name_joined_to_a_word_in_a_path_is_refused(url: str) -> None:
    wire = _Wire()
    with wire.patches():
        r = await crawl_page(url, settings=_settings(), known=_KNOWN)
    assert r["ok"] is False, r
    assert wire.names == [] and wire.requests == []


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.5.nip.io/",
        "https://ip-10-0-0-5.example.net/",
        "https://ec2-10-1-2-3.compute.example.net/",
        "https://0a000005.nip.io/",
        "http://127.1/",
        "http://0x7f.1/",
        "http://017700000001/",
        "http://[::10.0.0.5]/",
        "http://[64:ff9b::a00:5]/",
        "https://foo.localhost/",
        "https://a.b.internal/",
        "https://printer.home.arpa/",
    ],
)
async def test_an_address_inside_a_host_is_refused_before_any_dns_query(url: str) -> None:
    wire = _Wire()
    with wire.patches():
        r = await crawl_page(url, settings=_settings(oracle_internal_suffixes=()), known=())
    assert r["ok"] is False, r
    assert wire.names == [], "a DNS query went out"
    assert wire.requests == []


async def test_a_public_address_inside_a_host_is_fetched() -> None:
    wire = _Wire()
    with wire.patches():
        r = await crawl_page(
            "https://ec2-54-1-2-3.compute.example.net/", settings=_settings(), known=()
        )
    assert r["ok"] is True, r


# R2: a public dotted name of an alert is the indicator, not an internal name.


@pytest.mark.parametrize("redaction", [False, True])
async def test_the_public_host_of_an_alert_reaches_the_search(
    settings_kratos: Settings, redaction: bool
) -> None:
    from soc_ai.agent.toolset import register_read_tools

    ctx = _ctx(settings_kratos, redaction=redaction)
    recorder = _Recorder()
    register_read_tools(recorder, ctx, role="investigator")  # type: ignore[arg-type]
    values = {
        "field": "http.hostname",
        "values": [{"value": "evil-c2.example.net", "count": 3}],
    }
    wire = _Wire()
    with (
        patch("soc_ai.agent.toolset.field_values", AsyncMock(return_value=values)),
        wire.patches(),
    ):
        seen = await recorder.tools["t_field_values"]("http.hostname")
        name = seen["values"][0]["value"]
        assert (name.startswith("HOST_")) is redaction
        result = await recorder.tools["t_web_search"](f"{name} reputation")
        fetched = await recorder.tools["t_crawl_page"](
            f"https://www.virustotal.com/gui/domain/{name}"
        )
    assert result["ok"] is True, result
    assert fetched["ok"] is True, fetched
    assert wire.sent_query() == "evil-c2.example.net reputation"
    assert "HOST_" not in wire.text()


async def test_the_label_of_an_internal_name_is_never_restored(
    settings_kratos: Settings,
) -> None:
    from soc_ai.agent.toolset import register_read_tools

    ctx = _ctx(settings_kratos, redaction=True)
    recorder = _Recorder()
    register_read_tools(recorder, ctx, role="investigator")  # type: ignore[arg-type]
    values = {"field": "host.name", "values": [{"value": "filesrv.corp.example.com", "count": 3}]}
    wire = _Wire()
    with (
        patch("soc_ai.agent.toolset.field_values", AsyncMock(return_value=values)),
        wire.patches(),
    ):
        seen = await recorder.tools["t_field_values"]("host.name")
        label = seen["values"][0]["value"]
        assert label.startswith("HOST_")
        result = await recorder.tools["t_web_search"](
            f"{label} dc9.corp.example.com evil.example.net"
        )
    assert result["ok"] is True, result
    sent = wire.sent_query()
    assert sent == "evil.example.net", sent


@pytest.mark.parametrize("name", ["www", "docs", "api", "mail"])
async def test_a_machine_with_a_common_name_does_not_block_public_sites(name: str) -> None:
    guard = EgressGuard(extra_hosts=(), extra_suffixes=())
    guard.learn({"host": {"name": name}})
    wire = _Wire()
    with wire.patches():
        r = await crawl_page(
            f"https://{name}.example.org/guide", settings=_settings(), known=guard.known_names()
        )
    assert r["ok"] is True, r


@pytest.mark.parametrize("user", ["test", "support"])
async def test_a_user_with_a_common_word_keeps_the_word_in_a_query(user: str) -> None:
    guard = EgressGuard(extra_hosts=(), extra_suffixes=())
    guard.learn({"user": {"name": user}})
    wire = _Wire()
    query = f"{user} page phishing evil.example.net"
    with wire.patches():
        r = await web_search(query, settings=_settings(), known=guard.known_names())
    assert r["ok"] is True, r
    assert wire.sent_query() == query
