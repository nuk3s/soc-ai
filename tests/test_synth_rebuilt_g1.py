"""The rebuilt scenarios of group g1: b1, m1, m3, m5, m6 and b7 (2026-11-21).

Version 1 of each scenario held verdict evidence in a `synth.beacon_profile`
or a `synth.resolver_profile` field on a `*_summary` record. No sensor writes
such a record. Version 2 holds each fact as raw Zeek records. These tests
compute, from the rendered documents, each tool threshold that the design of
version 2 relies on.

Each threshold comes from the tool code, never from a copy of the number:
`t_beacon_profile` (soc_ai/tools/analytics.py) and `t_prevalence`
(soc_ai/tools/prevalence.py).
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from soc_ai.eval.synth_loader import load_all_scenarios
from soc_ai.eval.synth_render import render_scenario
from soc_ai.tools.analytics import _CV_MAX, _CV_PERIODIC, _MIN_EVENTS_DEFAULT
from soc_ai.tools.pcap_decode import _compute_inter_arrival
from soc_ai.tools.prevalence import _HEAVY_VOLUME_EVENTS, _RARE_MAX_DISTINCT_DAYS

from tests.synth_yaml import scenarios_parsed_once  # noqa: F401

SCENARIOS_DIR = Path(__file__).parent.parent / "soc_ai" / "eval" / "synth_scenarios"
RUN_TIME = datetime(2026, 5, 13, 22, 30, 0, tzinfo=UTC)

# The default window of t_beacon_profile: 1440 minutes back from now. The
# eval plants with the run time at about now.
_BEACON_WINDOW_S = 1440 * 60
# The alert window of t_query_events_oql in the investigator role: 60
# minutes, centred on the alert ("around"), so 30 minutes on each side.
_ALERT_HALF_WINDOW_S = 30 * 60
# A t_query_events_oql page holds at most 25 hits (toolset.py clamps
# max_results to 25).
_OQL_PAGE = 25

_GROUP = (
    "b1-cdn-update-beacon",
    "m1-cobalt-strike-beacon",
    "m3-quasar-rat-self-signed",
    "m5-cryptomining-stratum-pool",
    "m6-doh-c2-channel",
    "b7-browser-doh",
)

_DOCS: dict[str, list[dict[str, Any]]] = {}


def _docs(scenario_id: str) -> list[dict[str, Any]]:
    if scenario_id not in _DOCS:
        scenario = next(s for s in load_all_scenarios(SCENARIOS_DIR) if s.id == scenario_id)
        _DOCS[scenario_id] = [d.body for d in render_scenario(scenario, run_time=RUN_TIME)]
    return _DOCS[scenario_id]


def _offset(body: dict[str, Any]) -> float:
    """Seconds from the alert to the record. Negative is before the alert."""
    return datetime.fromisoformat(body["@timestamp"]).timestamp() - RUN_TIME.timestamp()


def _conn_rows(scenario_id: str, src: str, dst: str) -> list[dict[str, Any]]:
    return [
        b
        for b in _docs(scenario_id)
        if b["event.dataset"] == "zeek.conn"
        and b.get("source.ip") == src
        and b.get("destination.ip") == dst
    ]


def _pair_records(scenario_id: str, ip: str, peer: str) -> list[dict[str, Any]]:
    """The records that t_prevalence counts for a pair: either direction, any dataset."""
    return [
        b for b in _docs(scenario_id) if {b.get("source.ip"), b.get("destination.ip")} == {ip, peer}
    ]


def _dns_rows(scenario_id: str, src: str) -> list[dict[str, Any]]:
    return [
        b
        for b in _docs(scenario_id)
        if b["event.dataset"] == "zeek.dns"
        and b.get("source.ip") == src
        and b.get("destination.ip") == "10.0.0.1"
    ]


# ---------------------------------------------------------------------------
# No made-up evidence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scenario_id", _GROUP)
def test_a_rebuilt_g1_scenario_holds_no_made_up_evidence(scenario_id: str) -> None:
    scenario = next(s for s in load_all_scenarios(SCENARIOS_DIR) if s.id == scenario_id)
    docs = _docs(scenario_id)

    assert scenario.version == 2
    # The two marker fields of the plant are the only `synth.*` fields.
    assert {k for b in docs for k in b if k.startswith("synth.")} == {
        "synth.scenario_id",
        "synth.scenario_version",
    }
    # Each dataset is one that a sensor writes.
    assert not [b["event.dataset"] for b in docs if b["event.dataset"].endswith("_summary")]
    assert {b["event.dataset"] for b in docs} <= {
        "suricata.alert",
        "zeek.conn",
        "zeek.dns",
        "zeek.ssl",
        "zeek.x509",
    }
    # One plant writes one document for each request.
    assert len(docs) <= 800
    # The evidence that the summary carried now comes from a tool result.
    assert "tool" in scenario.ground_truth.required_citation_kinds


# ---------------------------------------------------------------------------
# Cadence: t_beacon_profile, and the rows that t_query_events_oql returns
# ---------------------------------------------------------------------------

_PERIODIC = (
    # scenario, source, destination, rows in the 24 h window, mean gap (s)
    ("m1-cobalt-strike-beacon", "10.0.0.115", "104.18.42.69", 31, 60.3),
    ("m3-quasar-rat-self-signed", "10.0.0.49", "185.45.43.21", 31, 30.0),
    ("m5-cryptomining-stratum-pool", "10.0.0.88", "45.9.148.99", 25, 124.0),
    ("m6-doh-c2-channel", "10.0.0.92", "91.121.211.44", 11, 302.0),
    ("b1-cdn-update-beacon", "10.0.0.61", "151.101.65.67", 13, 300.0),
)


@pytest.mark.parametrize(("scenario_id", "src", "dst", "rows", "mean"), _PERIODIC)
def test_the_pair_measures_as_periodic_for_the_beacon_tool(
    scenario_id: str, src: str, dst: str, rows: int, mean: float
) -> None:
    # The sweep drops a destination that is not globally routable.
    assert ipaddress.ip_address(dst).is_global
    stamps = sorted(
        RUN_TIME.timestamp() + _offset(b)
        for b in _conn_rows(scenario_id, src, dst)
        if -_BEACON_WINDOW_S < _offset(b) <= 0
    )
    assert len(stamps) == rows
    assert len(stamps) >= _MIN_EVENTS_DEFAULT
    inter_arrival = _compute_inter_arrival(stamps)
    assert inter_arrival is not None
    assert inter_arrival.mean_s == pytest.approx(mean, abs=1.0)
    assert inter_arrival.cv is not None
    assert inter_arrival.cv <= _CV_PERIODIC


@pytest.mark.parametrize(("scenario_id", "src", "dst", "rows", "mean"), _PERIODIC)
def test_one_oql_page_over_two_hours_shows_the_cadence(
    scenario_id: str, src: str, dst: str, rows: int, mean: float
) -> None:
    """The standard investigation loop has no cadence tool: t_beacon_profile
    is HUNT_ONLY. The model reads the gaps from one t_query_events_oql page."""
    in_window = [b for b in _conn_rows(scenario_id, src, dst) if -7200 <= _offset(b) <= 0]
    assert min(len(in_window), _OQL_PAGE) >= _MIN_EVENTS_DEFAULT


def test_b1_earlier_cycles_stay_outside_the_beacon_window() -> None:
    """The sweep measures the cycle of today only. An earlier cycle inside the
    24 h window would add a gap of a day and break the cadence."""
    rows = _conn_rows("b1-cdn-update-beacon", "10.0.0.61", "151.101.65.67")
    earlier = [_offset(b) for b in rows if _offset(b) < -3700]
    assert len(earlier) == 7 * 13
    assert max(earlier) < -_BEACON_WINDOW_S - 300


def test_b7_doh_cadence_stays_above_the_candidacy_bar() -> None:
    stamps = sorted(
        RUN_TIME.timestamp() + _offset(b)
        for b in _conn_rows("b7-browser-doh", "10.0.0.94", "1.1.1.1")
        if -_BEACON_WINDOW_S < _offset(b) <= 0
    )
    assert len(stamps) == 12
    assert len(stamps) >= _MIN_EVENTS_DEFAULT
    inter_arrival = _compute_inter_arrival(stamps)
    assert inter_arrival is not None and inter_arrival.cv is not None
    assert inter_arrival.cv > _CV_MAX


# ---------------------------------------------------------------------------
# History: t_prevalence
# ---------------------------------------------------------------------------

_PAIRS = (
    # scenario, ip, peer, distinct days, expected rarity of t_prevalence
    ("b1-cdn-update-beacon", "10.0.0.61", "151.101.65.67", 8, "common"),
    ("b7-browser-doh", "10.0.0.94", "1.1.1.1", 7, "common"),
    ("b7-browser-doh", "10.0.0.94", "10.0.0.1", 7, "common"),
    ("m6-doh-c2-channel", "10.0.0.92", "10.0.0.1", 7, "common"),
    ("m1-cobalt-strike-beacon", "10.0.0.115", "104.18.42.69", 1, "first-seen"),
    ("m3-quasar-rat-self-signed", "10.0.0.49", "185.45.43.21", 1, "first-seen"),
    ("m5-cryptomining-stratum-pool", "10.0.0.88", "45.9.148.99", 1, "first-seen"),
    ("m6-doh-c2-channel", "10.0.0.92", "91.121.211.44", 1, "first-seen"),
)


@pytest.mark.parametrize(("scenario_id", "ip", "peer", "days", "rarity"), _PAIRS)
def test_the_pair_has_the_distinct_days_of_the_story(
    scenario_id: str, ip: str, peer: str, days: int, rarity: str
) -> None:
    records = _pair_records(scenario_id, ip, peer)
    pair_days = {b["@timestamp"][:10] for b in records}
    assert len(pair_days) == days
    if rarity == "common":
        # t_prevalence answers "common" above 3 distinct days.
        assert len(pair_days) > _RARE_MAX_DISTINCT_DAYS
    else:
        # One day and a low volume: t_prevalence answers "first-seen".
        assert len(records) < _HEAVY_VOLUME_EVENTS


# ---------------------------------------------------------------------------
# The resolver: plaintext DNS stops on m6 and continues on b7
# ---------------------------------------------------------------------------


def test_plaintext_dns_of_m6_stops_before_the_first_doh_connection() -> None:
    dns = sorted(_offset(b) for b in _dns_rows("m6-doh-c2-channel", "10.0.0.92"))
    doh = sorted(_offset(b) for b in _conn_rows("m6-doh-c2-channel", "10.0.0.92", "91.121.211.44"))
    # Rows before the switch today, and none after.
    assert len([t for t in dns if -7300 <= t < doh[0]]) >= 20
    assert max(dns) < doh[0]
    # The last query is 51 minutes or more before the alert, so the alert
    # window of t_query_events_oql holds no row, and t_prevalence gives that
    # last_seen.
    assert max(dns) <= -51 * 60
    assert not [t for t in dns if -_ALERT_HALF_WINDOW_S <= t <= _ALERT_HALF_WINDOW_S]


def test_plaintext_dns_of_b7_continues_up_to_the_alert() -> None:
    dns = sorted(_offset(b) for b in _dns_rows("b7-browser-doh", "10.0.0.94"))
    doh = sorted(_offset(b) for b in _conn_rows("b7-browser-doh", "10.0.0.94", "1.1.1.1"))
    first_doh_today = min(t for t in doh if t > -86400)
    assert len([t for t in dns if t > first_doh_today]) >= _MIN_EVENTS_DEFAULT
    in_window = [t for t in dns if -_ALERT_HALF_WINDOW_S <= t <= _ALERT_HALF_WINDOW_S]
    assert len(in_window) >= _MIN_EVENTS_DEFAULT
    assert -60 <= max(dns) <= 0


def test_the_resolver_twins_hold_the_same_session_on_earlier_days() -> None:
    """Twins hold the same record types. Only the record of today differs."""
    for scenario_id, src in (("m6-doh-c2-channel", "10.0.0.92"), ("b7-browser-doh", "10.0.0.94")):
        earlier = [_offset(b) for b in _dns_rows(scenario_id, src) if _offset(b) < -86400]
        assert len(earlier) == 6 * 40, scenario_id


# ---------------------------------------------------------------------------
# The fleet and the browsing: zeek.ssl records
# ---------------------------------------------------------------------------


def _ssl(scenario_id: str) -> list[dict[str, Any]]:
    return [b for b in _docs(scenario_id) if b["event.dataset"] == "zeek.ssl"]


def test_the_b1_fleet_holds_the_same_client_and_sni() -> None:
    sources = {
        b["source.ip"]
        for b in _ssl("b1-cdn-update-beacon")
        if b["zeek.ssl.server_name"] == "ctldl.windowsupdate.com"
        and b["zeek.ssl.ja3"] == "e7d705a3286e19ea42f587b344ee6865"
        and abs(_offset(b)) <= _ALERT_HALF_WINDOW_S
    }
    assert len(sources - {"10.0.0.61"}) == 12


def test_no_other_host_talks_to_the_m1_destination() -> None:
    assert {b["source.ip"] for b in _docs("m1-cobalt-strike-beacon") if "source.ip" in b} == {
        "10.0.0.115"
    }


def test_the_b7_fleet_and_the_browsing_hold_the_chrome_client() -> None:
    chrome = "cd08e31494f9531f560d64c695473da9"
    ssl = _ssl("b7-browser-doh")
    fleet = {
        b["source.ip"]
        for b in ssl
        if b["zeek.ssl.server_name"] == "cloudflare-dns.com"
        and b["zeek.ssl.ja3"] == chrome
        and abs(_offset(b)) <= _ALERT_HALF_WINDOW_S
    }
    assert len(fleet - {"10.0.0.94"}) == 20
    browsing = {
        b["destination.ip"]
        for b in ssl
        if b["source.ip"] == "10.0.0.94"
        and b["zeek.ssl.ja3"] == chrome
        and -2715 <= _offset(b) <= 0
        and b["destination.ip"] != "1.1.1.1"
    }
    assert len(browsing) == 37


def test_the_m6_host_has_no_tls_record_beside_the_doh_flow() -> None:
    ssl = [b for b in _ssl("m6-doh-c2-channel") if b["source.ip"] == "10.0.0.92"]
    assert [b["zeek.ssl.server_name"] for b in ssl] == ["doh.privacyrelay.example"]
    external = {
        b["destination.ip"]
        for b in _docs("m6-doh-c2-channel")
        if b.get("source.ip") == "10.0.0.92" and ipaddress.ip_address(b["destination.ip"]).is_global
    }
    assert external == {"91.121.211.44"}
