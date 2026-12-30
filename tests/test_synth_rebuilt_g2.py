"""The rebuilt scenarios of group g2: b4, m2, h3, e5 and e4 (2026-11-21).

Version 1 of each scenario held verdict evidence in a ``synth.*`` field or in
a summary record. No sensor writes either one. Version 2 holds raw records of
the datasets that Zeek and Suricata write on Security Onion. These tests hold
the properties that version 2 exists for, computed from the rendered
documents:

* no made-up evidence, and at most 800 documents for one plant;
* the distinct days of each pair that the design relies on, read through the
  rarity rule of ``t_prevalence``;
* each threshold of a tool that the design relies on: the DNS entropy sweep
  for m2 and b4 through the real tool, and the counts that a ``groupby`` of
  ``t_query_events_oql`` returns.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.config import Settings
from soc_ai.eval.synth_loader import load_all_scenarios
from soc_ai.eval.synth_render import render_scenario
from soc_ai.so_client.elastic import ElasticClient, EsSearchResult
from soc_ai.tools.analytics import (
    _ENTROPY_EXTREME_MIN,
    _ENTROPY_MIN,
    _QNAME_TERMS_SIZE,
    _QUERIES_MIN,
    _UNIQUE_SUBDOMAINS_MIN,
    _shannon_entropy_chars,
    _split_registrable,
    dns_entropy_scan,
)
from soc_ai.tools.prevalence import _HEAVY_VOLUME_EVENTS, _classify_rarity

from tests.synth_yaml import scenarios_parsed_once  # noqa: F401

SCENARIOS_DIR = Path(__file__).parent.parent / "soc_ai" / "eval" / "synth_scenarios"
RUN_TIME = datetime(2026, 11, 21, 15, 0, 0, tzinfo=UTC)

GROUP = (
    "b4-av-dns-reputation",
    "m2-dns-tunnel-exfil",
    "h3-low-slow-exfil-r2",
    "e5-webshell-dmz-server",
    "e4-password-spray-vpn",
)

# The datasets that the sensors of a Security Onion grid write.
_SENSOR_DATASETS = {
    "suricata.alert",
    "zeek.conn",
    "zeek.dns",
    "zeek.ssl",
    "zeek.http",
    "zeek.files",
}

Docs = list[dict[str, Any]]


@pytest.fixture(scope="module")
def rendered() -> dict[str, Docs]:
    scenarios = {s.id: s for s in load_all_scenarios(SCENARIOS_DIR)}
    return {
        sid: [d.body for d in render_scenario(scenarios[sid], run_time=RUN_TIME)] for sid in GROUP
    }


def _at(body: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(str(body["@timestamp"]))


def _pair(docs: Docs, a: str, b: str) -> Docs:
    return [d for d in docs if {d.get("source.ip"), d.get("destination.ip")} == {a, b}]


def _rarity(docs: Docs) -> tuple[str, int, int]:
    """The rarity label of ``t_prevalence`` over ``docs``, anchored on the alert.

    The tool counts each document of the window up to the anchor, and the
    distinct days of those documents. ``is_novel`` follows the tool: one day
    with fewer than ``_HEAVY_VOLUME_EVENTS`` events.
    """
    window = [d for d in docs if _at(d) <= RUN_TIME]
    days = len({_at(d).date() for d in window})
    total = len(window)
    is_novel = days <= 1 and total < _HEAVY_VOLUME_EVENTS
    return _classify_rarity(days, total, is_novel), days, total


# ---------------------------------------------------------------------------
# No made-up evidence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scenario_id", GROUP)
def test_the_rebuilt_scenario_holds_raw_records_only(
    rendered: dict[str, Docs], scenario_id: str
) -> None:
    docs = rendered[scenario_id]
    synth_only = {k for b in docs for k in b if k.startswith("synth.")}
    assert synth_only == {"synth.scenario_id", "synth.scenario_version"}
    datasets = {b["event.dataset"] for b in docs}
    assert not [ds for ds in datasets if ds.endswith("_summary")]
    assert datasets <= _SENSOR_DATASETS, datasets - _SENSOR_DATASETS
    # One plant writes one document for each request, so size costs time.
    assert len(docs) <= 800
    # A Zeek record of a form login holds no user name.
    zeek_users = [b for b in docs if b["event.dataset"].startswith("zeek.") and "user.name" in b]
    assert zeek_users == []


@pytest.mark.parametrize("scenario_id", GROUP)
def test_the_scenario_version_is_two(rendered: dict[str, Docs], scenario_id: str) -> None:
    assert {b["synth.scenario_version"] for b in rendered[scenario_id]} == {2}


# ---------------------------------------------------------------------------
# The DNS twins through the real entropy sweep
# ---------------------------------------------------------------------------


def _qnames_agg(docs: Docs, window_minutes: int) -> tuple[dict[str, Any], int]:
    """The qnames terms aggregation that the query of the sweep gets.

    Only raw ``zeek.dns`` rows inside the trailing window count. The terms
    aggregation orders the names by count, then by key, and keeps
    ``_QNAME_TERMS_SIZE`` buckets.
    """
    since = RUN_TIME - timedelta(minutes=window_minutes)
    counts: Counter[str] = Counter()
    for body in docs:
        if body["event.dataset"] == "zeek.dns" and since <= _at(body) <= RUN_TIME:
            counts[str(body["zeek.dns.query"])] += 1
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    buckets = [
        {
            "key": q,
            "doc_count": n,
            "sample": {"hits": {"hits": [{"_id": f"id-{i}", "_source": {"zeek.dns.query": q}}]}},
        }
        for i, (q, n) in enumerate(ordered[:_QNAME_TERMS_SIZE])
    ]
    dropped = sum(n for _, n in ordered[_QNAME_TERMS_SIZE:])
    aggs = {"qnames": {"sum_other_doc_count": dropped, "buckets": buckets}}
    return aggs, sum(counts.values())


async def _sweep(settings: Settings, docs: Docs) -> dict[str, Any]:
    """Run the real ``dns_entropy_scan`` with the default window of 24 hours."""
    aggs, total = _qnames_agg(docs, window_minutes=1440)
    fake_es = AsyncMock()
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es):
        client = ElasticClient(settings)
    result = EsSearchResult(total=total, took_ms=1, hits=[], aggregations=aggs)
    client.search = AsyncMock(return_value=result)  # type: ignore[method-assign]
    out = await dns_entropy_scan(elastic=client, settings=settings, include_synth=True)
    assert out.get("error") is not True, out
    return out


async def test_m2_tunnel_clears_each_arm_of_the_sweep(
    settings_kratos: Settings, rendered: dict[str, Docs]
) -> None:
    out = await _sweep(settings_kratos, rendered["m2-dns-tunnel-exfil"])
    items = {item["parent"]: item for item in out["items"]}
    assert "update-cdn.click" in items
    item = items["update-cdn.click"]
    assert item["queries"] >= out["thresholds"]["min_queries_floor"]
    assert item["entropy_mean"] >= _ENTROPY_EXTREME_MIN
    # The volume arm: the terms aggregation keeps 200 names, and each name of
    # the tunnel is new, so the 200 buckets are 200 distinct names.
    assert item["unique_subdomains"] >= _UNIQUE_SUBDOMAINS_MIN
    assert out["truncated"] is True


async def test_b4_lookups_are_scanned_and_not_flagged(
    settings_kratos: Settings, rendered: dict[str, Docs]
) -> None:
    out = await _sweep(settings_kratos, rendered["b4-av-dns-reputation"])
    assert out["parents_scanned"] == 1
    assert out["items"] == []
    # The measured values sit under each bar for the same reason as the story:
    # the hashes have high entropy, and the volume is low.
    docs = [b for b in rendered["b4-av-dns-reputation"] if b["event.dataset"] == "zeek.dns"]
    today = [b for b in docs if RUN_TIME - _at(b) <= timedelta(days=1)]
    assert len(today) < _QUERIES_MIN
    assert len({b["zeek.dns.query"] for b in today}) < _UNIQUE_SUBDOMAINS_MIN
    # The sweep takes the mean over the distinct names, after the split into
    # the parent avshield.example and the subdomain part "<hash>.filerep".
    subs = {_split_registrable(str(b["zeek.dns.query"]))[1] for b in today}
    mean = sum(_shannon_entropy_chars(s) for s in subs) / len(subs)
    assert _ENTROPY_MIN <= mean < _ENTROPY_EXTREME_MIN


async def test_the_sweep_separates_the_twins_in_one_measurement(
    settings_kratos: Settings, rendered: dict[str, Docs]
) -> None:
    out = await _sweep(
        settings_kratos, rendered["m2-dns-tunnel-exfil"] + rendered["b4-av-dns-reputation"]
    )
    assert out["parents_scanned"] == 2
    assert {item["parent"] for item in out["items"]} == {"update-cdn.click"}
    assert out["items"][0]["entropy_mean"] >= _ENTROPY_EXTREME_MIN


# ---------------------------------------------------------------------------
# m2: what a groupby of t_query_events_oql returns
# ---------------------------------------------------------------------------


def test_m2_counts_show_the_tunnel_and_no_other_egress(rendered: dict[str, Docs]) -> None:
    docs = rendered["m2-dns-tunnel-exfil"]
    dns = [b for b in docs if b["event.dataset"] == "zeek.dns" and b["source.ip"] == "10.0.0.88"]
    assert len(dns) == 300
    assert {b["destination.ip"] for b in dns} == {"10.0.0.1"}
    span = max(_at(b) for b in dns) - min(_at(b) for b in dns)
    assert span <= timedelta(minutes=5)
    # groupby zeek.dns.qtype_name: TXT and NULL only.
    assert Counter(b["zeek.dns.qtype_name"] for b in dns) == {"TXT": 240, "NULL": 60}
    # groupby zeek.dns.query: each bucket holds one document.
    assert max(Counter(b["zeek.dns.query"] for b in dns).values()) == 1
    # Each label fits in DNS: at most 63 characters.
    assert max(len(lbl) for b in dns for lbl in str(b["zeek.dns.query"]).split(".")) <= 63
    # groupby destination.port over zeek.conn: 53 and 443, and each peer is internal.
    conn = [b for b in docs if b["event.dataset"] == "zeek.conn" and b["source.ip"] == "10.0.0.88"]
    assert Counter(b["destination.port"] for b in conn) == {53: 300, 443: 4}
    assert all(ipaddress.ip_address(b["destination.ip"]).is_private for b in conn)
    # Each query has the connection record of the same flow.
    assert {b["network.community_id"] for b in dns} <= {b["network.community_id"] for b in conn}


# ---------------------------------------------------------------------------
# b4: record type, answer space, fleet and history
# ---------------------------------------------------------------------------


def test_b4_lookups_have_the_shape_of_reputation_lookups(rendered: dict[str, Docs]) -> None:
    docs = rendered["b4-av-dns-reputation"]
    dns = [b for b in docs if b["event.dataset"] == "zeek.dns"]
    assert {b["zeek.dns.qtype_name"] for b in dns} == {"A"}
    assert {len(str(b["zeek.dns.query"])) for b in dns} == {57}
    answers = {a for b in dns for a in b["zeek.dns.answers"]}
    assert answers == {"127.0.0.2", "127.0.0.4", "127.0.0.8"}
    burst = [
        b
        for b in dns
        if b["source.ip"] == "10.0.0.57" and RUN_TIME - _at(b) <= timedelta(minutes=3)
    ]
    assert len(burst) == 150


def test_b4_fleet_looks_up_the_same_hashes(rendered: dict[str, Docs]) -> None:
    dns = [b for b in rendered["b4-av-dns-reputation"] if b["event.dataset"] == "zeek.dns"]
    today = [b for b in dns if RUN_TIME - _at(b) <= timedelta(hours=1)]
    hosts_by_name: dict[str, set[str]] = {}
    for b in today:
        hosts_by_name.setdefault(str(b["zeek.dns.query"]), set()).add(str(b["source.ip"]))
    shared = {q: hosts for q, hosts in hosts_by_name.items() if len(hosts) > 1}
    # groupby source.ip over the lookups of one shared name: 13 hosts.
    assert len(shared) == 5
    assert all(len(hosts) == 13 for hosts in shared.values())
    assert all(ipaddress.ip_address(h).is_private for hosts in shared.values() for h in hosts)


def test_b4_history_makes_the_pairs_of_the_host_common(rendered: dict[str, Docs]) -> None:
    docs = rendered["b4-av-dns-reputation"]
    # One lookup each six hours over 14 days covers 15 earlier calendar days
    # at the hour of RUN_TIME, and the burst adds today.
    rarity, days, _ = _rarity(_pair(docs, "10.0.0.57", "10.0.0.1"))
    assert (rarity, days) == ("common", 16)
    rarity, days, _ = _rarity(_pair(docs, "10.0.0.57", "203.0.113.40"))
    assert (rarity, days) == ("common", 15)
    # The domain mode of t_prevalence matches the exact name. The parent
    # domain is never a query name, so that mode answers "first-seen".
    assert not [b for b in docs if b.get("zeek.dns.query") == "filerep.avshield.example"]


# ---------------------------------------------------------------------------
# h3: first contact, one host, and the lookup around the corporate resolver
# ---------------------------------------------------------------------------

_H3_HOST = "10.0.0.118"
_H3_R2 = "162.159.140.42"
_H3_BUCKET = "abc12345-bucket.r2.cloudflarestorage.com"


def test_h3_first_contact_and_the_history_of_the_host(rendered: dict[str, Docs]) -> None:
    docs = rendered["h3-low-slow-exfil-r2"]
    assert _rarity(_pair(docs, _H3_HOST, _H3_R2))[:2] == ("first-seen", 1)
    assert _rarity(_pair(docs, _H3_HOST, "1.1.1.1"))[:2] == ("first-seen", 1)
    named = [
        b for b in docs if _H3_BUCKET in (b.get("zeek.ssl.server_name"), b.get("zeek.dns.query"))
    ]
    assert _rarity(named)[:2] == ("first-seen", 1)
    # One host: groupby source.ip over the R2 address.
    assert {b["source.ip"] for b in docs if b.get("destination.ip") == _H3_R2} == {_H3_HOST}
    # The host has a history of 31 days with the usual servers.
    assert _rarity(_pair(docs, _H3_HOST, "10.0.0.40"))[:2] == ("common", 31)
    assert _rarity(_pair(docs, _H3_HOST, "10.0.0.1"))[:2] == ("common", 31)
    assert _rarity(_pair(docs, _H3_HOST, "203.0.113.25"))[:2] == ("common", 31)


def test_h3_resolver_bypass_is_raw_conn_and_ssl(rendered: dict[str, Docs]) -> None:
    docs = rendered["h3-low-slow-exfil-r2"]
    dns = [b for b in docs if b["event.dataset"] == "zeek.dns"]
    assert {b["destination.ip"] for b in dns} == {"10.0.0.1"}
    assert not [b for b in dns if "cloudflarestorage" in str(b["zeek.dns.query"])]
    dot = _pair(docs, _H3_HOST, "1.1.1.1")
    assert {b["event.dataset"] for b in dot} == {"zeek.conn", "zeek.ssl"}
    assert {b["destination.port"] for b in dot} == {853}
    assert {b.get("zeek.ssl.server_name") for b in dot} == {None, "cloudflare-dns.com"}
    assert len({b["network.community_id"] for b in dot}) == 1
    # The upload record of the alert flow: 4.2 GB out, 4.1 MB back, 9 hours.
    upload = [b for b in _pair(docs, _H3_HOST, _H3_R2) if b["event.dataset"] == "zeek.conn"]
    assert [(b["zeek.conn.orig_bytes"], b["zeek.conn.resp_bytes"]) for b in upload] == [
        (4_200_000_000, 4_100_000)
    ]


# ---------------------------------------------------------------------------
# e5: the shell in use and the direction of the server
# ---------------------------------------------------------------------------

_E5_SERVER = "10.0.0.30"
_E5_PEER = "203.0.113.66"
_E5_SHELL = "/uploads/img/status.php"


def test_e5_shell_requests_are_raw_and_new(rendered: dict[str, Docs]) -> None:
    docs = rendered["e5-webshell-dmz-server"]
    http = [b for b in docs if b["event.dataset"] == "zeek.http"]
    shell = [b for b in http if b["zeek.http.uri"] == _E5_SHELL]
    assert len(shell) == 5
    assert {(b["source.ip"], b["zeek.http.method"], b["zeek.http.status_code"]) for b in shell} == {
        (_E5_PEER, "POST", 200)
    }
    assert len({b["zeek.http.request_body_len"] for b in shell}) == 5
    assert len({b["network.community_id"] for b in shell}) == 5
    upload = next(b for b in http if b.get("zeek.http.orig_mime_types") == ["text/x-php"])
    assert min(_at(b) for b in shell) > _at(upload)
    # Earlier uploads through the same handler are images only.
    earlier = [b for b in http if b["zeek.http.uri"] == "/admin/upload.php" and b is not upload]
    assert len(earlier) == 3
    assert {tuple(b["zeek.http.orig_mime_types"]) for b in earlier} == {("image/png",)}
    php = [
        b
        for b in docs
        if b["event.dataset"] == "zeek.files" and b["zeek.files.mime_type"] == "text/x-php"
    ]
    assert [b["zeek.files.filename"] for b in php] == ["status.php"]


def test_e5_server_answers_on_earlier_days_and_opens_no_connection(
    rendered: dict[str, Docs],
) -> None:
    docs = rendered["e5-webshell-dmz-server"]
    outbound = [b for b in docs if b.get("source.ip") == _E5_SERVER]
    assert [(b["destination.ip"], b["destination.port"]) for b in outbound] == [(_E5_PEER, 4444)]
    assert outbound[0]["zeek.conn.duration"] > 40 * 60
    inbound_days = {
        _at(b).date()
        for b in docs
        if b.get("destination.ip") == _E5_SERVER and _at(b) < RUN_TIME - timedelta(days=1)
    }
    assert len(inbound_days) == 14
    assert _rarity(_pair(docs, _E5_PEER, _E5_SERVER))[:2] == ("first-seen", 1)


# ---------------------------------------------------------------------------
# e4: the attempts, the success and the session
# ---------------------------------------------------------------------------

_E4_SRC = "198.51.100.77"
_E4_PORTAL = "10.0.0.20"


def test_e4_status_counts_and_timing(rendered: dict[str, Docs]) -> None:
    docs = rendered["e4-password-spray-vpn"]
    http = [b for b in docs if b["event.dataset"] == "zeek.http" and b["source.ip"] == _E4_SRC]
    # groupby zeek.http.status_code
    assert Counter(b["zeek.http.status_code"] for b in http) == {401: 311, 302: 1}
    assert {b["zeek.http.user_agent"] for b in http} == {"python-requests/2.31.0"}
    assert {b["zeek.http.uri"] for b in http} == {"/remote/logincheck"}
    times = sorted(_at(b) for b in http)
    assert times[-1] - times[0] <= timedelta(minutes=11)
    # The requests ride 12 connections, and each connection has a conn record.
    conn = [b for b in docs if b["event.dataset"] == "zeek.conn" and b["source.ip"] == _E4_SRC]
    assert {b["network.community_id"] for b in http} <= {b["network.community_id"] for b in conn}
    assert len({b["source.port"] for b in http}) == 12
    # The session after the success: 240 MB out of the portal.
    session = [b for b in conn if b["zeek.conn.resp_bytes"] > 200_000_000]
    assert len(session) == 1 and _at(session[0]) > RUN_TIME


def test_e4_source_is_new_and_the_portal_has_a_history(rendered: dict[str, Docs]) -> None:
    docs = rendered["e4-password-spray-vpn"]
    rarity, days, total = _rarity(_pair(docs, _E4_SRC, _E4_PORTAL))
    assert (rarity, days) == ("concentrated", 1)
    assert total >= _HEAVY_VOLUME_EVENTS
    first = min(_at(b) for b in _pair(docs, _E4_SRC, _E4_PORTAL))
    assert RUN_TIME - first <= timedelta(minutes=11)
    logins = [
        b
        for b in docs
        if b["event.dataset"] == "zeek.http"
        and b["source.ip"] != _E4_SRC
        and b["zeek.http.status_code"] == 302
    ]
    assert len({_at(b).date() for b in logins}) == 14
