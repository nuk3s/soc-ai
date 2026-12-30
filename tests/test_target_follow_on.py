"""The target follow-on pivot of the prefetch (2026-11-21).

Evaluation scenario h6: host A calls WMI ExecMethod on host B, and two seconds
later B fetches a script from a new external address. In 5 of 5
investigations the model never read what B did after the call. Every other
pivot reads the alert flow or the time before the alert.

The follow-on pivot makes three reads. Read 1 counts the records from the
target to each external address in the window after the alert. Read 2 counts
the earlier days of each address. Read 3 gets the records to the addresses
with no earlier day. The history decides which records come back, so the
routine egress of a busy target does not push the new record out of the cap.

A small query evaluator answers the three reads from flat documents, the
shape that ``render_scenario`` gives. The same evaluator answers the reads of
h6 and of the twin h8 from the rendered scenarios.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.agent.context_budget import trim_enriched_for_budget
from soc_ai.agent.gates import _resolve_citations, _retrieved_evidence_tokens
from soc_ai.agent.orchestrator import _is_evidence_backed, _pivot_event_ids
from soc_ai.api.webui._timeline import _cited_field
from soc_ai.config import Settings
from soc_ai.eval.synth_loader import load_all_scenarios
from soc_ai.eval.synth_render import render_scenario
from soc_ai.event_time import context_documents
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.so_client.models import SoAlert
from soc_ai.tools import get_alert_context as gac
from soc_ai.tools._provenance import LIVE, provenance_must_not
from soc_ai.tools._synth_scope import synth_scope_must_not
from soc_ai.tools.get_alert_context import (
    TARGET_FOLLOW_ON_GAP_KEY,
    AlertContext,
    EnrichedAlertContext,
    FollowOnDestination,
    TargetFollowOn,
    get_alert_context,
    get_enriched_alert_context,
)

from tests.synth_yaml import scenarios_parsed_once  # noqa: F401

SCENARIOS_DIR = Path(__file__).parent.parent / "soc_ai" / "eval" / "synth_scenarios"
ALERT_TS = datetime(2026, 5, 13, 22, 30, 0, tzinfo=UTC)
SOURCE = "10.0.0.63"
TARGET = "10.0.0.145"
NEW_ADDRESS = "198.51.100.23"
ROUTINE_ADDRESS = "203.0.113.40"

_EMPTY_HITS = {"took": 1, "hits": {"total": {"value": 0}, "hits": []}}

Grid = Callable[[dict[str, Any]], dict[str, Any]]
Responder = dict[str, Any] | Exception | Grid


# =====================================================================
# Documents
# =====================================================================


def _alert_doc(
    *,
    source: str = SOURCE,
    destination: str = TARGET,
    timestamp: str | None = "2026-05-13T22:30:00Z",
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "event": {"dataset": "suricata.alert", "module": "suricata", "kind": "alert"},
        "source": {"ip": source, "port": 51930},
        "destination": {"ip": destination, "port": 135},
        "rule": {"name": "SOC-AI ANALYTIC WMI Remote Method Invocation Observed"},
        "network": {"community_id": "1:wmi-flow=="},
    }
    if timestamp is not None:
        body["@timestamp"] = timestamp
    return {"_id": "alert-wmi-0001", "_source": body}


def _flow(
    doc_id: str,
    offset_s: float,
    destination: str,
    *,
    dataset: str = "zeek.conn",
    **extra: Any,
) -> dict[str, Any]:
    """A flat sensor record from the target, ``offset_s`` seconds after the alert."""
    return {
        "_id": doc_id,
        "@timestamp": (ALERT_TS + timedelta(seconds=offset_s)).isoformat(),
        "event.dataset": dataset,
        "event.module": dataset.split(".", 1)[0],
        "event.kind": "event",
        "source.ip": TARGET,
        "source.port": 49811,
        "destination.ip": destination,
        "destination.port": 443,
        **extra,
    }


def _history(destination: str, days: int, tag: str = "h") -> list[dict[str, Any]]:
    """One record from the target to ``destination`` on each of ``days`` earlier days."""
    return [
        _flow(f"hist-{tag}-{destination}-{i:03d}", -3600 - 86400 * i, destination)
        for i in range(days)
    ]


def _soalert(flow: dict[str, Any]) -> SoAlert:
    return SoAlert.from_es_hit(
        {"_id": flow["_id"], "_source": {k: v for k, v in flow.items() if k != "_id"}}
    )


# =====================================================================
# The query evaluator
# =====================================================================


def _ts(value: Any) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _matches(doc: dict[str, Any], clause: dict[str, Any]) -> bool:
    """The query clauses that the follow-on reads use, over a flat document."""
    if "bool" in clause:
        b = clause["bool"]
        positive = [*b.get("must", []), *b.get("filter", [])]
        if not all(_matches(doc, c) for c in positive):
            return False
        if any(_matches(doc, c) for c in b.get("must_not", [])):
            return False
        should = b.get("should", [])
        need = b.get("minimum_should_match", 0 if positive else 1)
        return sum(_matches(doc, c) for c in should) >= need if should else True
    if "ids" in clause:
        return doc.get("_id") in clause["ids"]["values"]
    if "exists" in clause:
        return doc.get(clause["exists"]["field"]) not in (None, [], "")
    if "term" in clause:
        ((field, value),) = clause["term"].items()
        have = doc.get(field)
        return value in have if isinstance(have, list) else have == value
    if "prefix" in clause:
        ((field, value),) = clause["prefix"].items()
        return str(doc.get(field) or "").startswith(value)
    if "terms" in clause:
        ((field, values),) = clause["terms"].items()
        have = doc.get(field)
        if have is None:
            return False
        for value in values:
            if "/" in str(value):
                if ipaddress.ip_address(have) in ipaddress.ip_network(value):
                    return True
            elif have == value:
                return True
        return False
    if "range" in clause:
        ((field, bounds),) = clause["range"].items()
        if field not in doc:
            return False
        t = _ts(doc[field])
        checks = {
            "gte": lambda b: t >= b,
            "gt": lambda b: t > b,
            "lte": lambda b: t <= b,
            "lt": lambda b: t < b,
        }
        return all(checks[op](_ts(v)) for op, v in bounds.items())
    raise AssertionError(f"clause not mirrored: {clause}")


def _aggregate(found: list[dict[str, Any]], aggs: dict[str, Any]) -> dict[str, Any]:
    """The aggregations that the follow-on reads use."""
    out: dict[str, Any] = {}
    for name, spec in aggs.items():
        if "terms" in spec:
            terms = spec["terms"]
            groups: dict[str, list[dict[str, Any]]] = {}
            for d in found:
                if d.get(terms["field"]) is not None:
                    groups.setdefault(d[terms["field"]], []).append(d)
            buckets = [
                {"key": key, "doc_count": len(docs), **_aggregate(docs, spec.get("aggs", {}))}
                for key, docs in groups.items()
            ]
            ((order_key, direction),) = (terms.get("order") or {"_count": "desc"}).items()
            buckets.sort(
                key=lambda b: b["doc_count"] if order_key == "_count" else b[order_key]["value"],
                reverse=direction == "desc",
            )
            out[name] = {"buckets": buckets[: terms["size"]]}
        elif "min" in spec:
            first = min(_ts(d[spec["min"]["field"]]) for d in found)
            out[name] = {"value": first.timestamp() * 1000, "value_as_string": first.isoformat()}
        elif "cardinality" in spec:
            field = spec["cardinality"]["field"]
            out[name] = {"value": len({d[field] for d in found if d.get(field) is not None})}
        elif "filters" in spec:
            named = spec["filters"]["filters"]
            out[name] = {
                "buckets": {
                    key: {
                        "doc_count": len(docs := [d for d in found if _matches(d, clause)]),
                        **_aggregate(docs, spec.get("aggs", {})),
                    }
                    for key, clause in named.items()
                }
            }
        elif "date_histogram" in spec:
            field = spec["date_histogram"]["field"]
            days: dict[str, int] = {}
            for d in found:
                day = str(_ts(d[field]).date())
                days[day] = days.get(day, 0) + 1
            out[name] = {
                "buckets": [{"key_as_string": k, "doc_count": n} for k, n in sorted(days.items())]
            }
        else:
            raise AssertionError(f"aggregation not mirrored: {spec}")
    return out


def _grid(docs: Sequence[dict[str, Any]]) -> Grid:
    """Answer a follow-on read from flat documents. A document without an
    ``_id`` gets one from its position."""
    indexed = [{"_id": f"doc-{i:05d}", **body} for i, body in enumerate(docs)]

    def answer(body: dict[str, Any]) -> dict[str, Any]:
        found = sorted(
            (d for d in indexed if _matches(d, body["query"])),
            key=lambda d: _ts(d["@timestamp"]),
        )
        hits = [
            {"_id": d["_id"], "_source": {k: v for k, v in d.items() if k != "_id"}}
            for d in found[: body["size"]]
        ]
        response: dict[str, Any] = {
            "took": 1,
            "hits": {"total": {"value": len(found)}, "hits": hits},
        }
        if body.get("aggs"):
            response["aggregations"] = _aggregate(found, body["aggs"])
        return response

    return answer


# =====================================================================
# The fake grid. Same pattern as tests/test_get_alert_context.py: patch
# AsyncElasticsearch, so every read runs through the real ElasticClient.
# =====================================================================


def _is_lookup(body: dict[str, Any]) -> bool:
    return "ids" in (body.get("query") or {})


def _is_read1(body: dict[str, Any]) -> bool:
    return "follow_on_destinations" in (body.get("aggs") or {})


def _is_read2(body: dict[str, Any]) -> bool:
    return "follow_on_history" in (body.get("aggs") or {})


def _is_read3(body: dict[str, Any]) -> bool:
    """Read 3 has the internal-destination exclusion and no aggregation."""
    if body.get("aggs"):
        return False
    must_not = ((body.get("query") or {}).get("bool") or {}).get("must_not") or []
    return any(isinstance(c, dict) and "destination.ip" in (c.get("terms") or {}) for c in must_not)


def _answer(responder: Responder, body: dict[str, Any]) -> dict[str, Any]:
    if isinstance(responder, Exception):
        raise responder
    if callable(responder):
        return responder(body)
    return responder


def _make_elastic(
    settings: Settings,
    alert_doc: dict[str, Any],
    docs: Sequence[dict[str, Any]] = (),
    *,
    read1: Responder | None = None,
    read2: Responder | None = None,
    read3: Responder | None = None,
) -> tuple[ElasticClient, list[dict[str, Any]]]:
    """A fake grid. The three follow-on reads evaluate ``docs`` unless a test
    overrides one of them. Every other fan-out finds nothing."""
    grid = _grid(docs)
    bodies: list[dict[str, Any]] = []

    def _search(*args: Any, **kwargs: Any) -> dict[str, Any]:
        body = kwargs.get("body") or (args[1] if len(args) > 1 else {})
        bodies.append(body)
        if _is_lookup(body):
            return {"took": 1, "hits": {"total": {"value": 1}, "hits": [alert_doc]}}
        for is_read, responder in ((_is_read1, read1), (_is_read2, read2), (_is_read3, read3)):
            if is_read(body):
                return _answer(responder if responder is not None else grid, body)
        return _EMPTY_HITS

    fake_es = AsyncMock()
    fake_es.search.side_effect = _search
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es):
        return ElasticClient(settings), bodies


def _reads(bodies: list[dict[str, Any]], is_read: Callable[[dict[str, Any]], bool]) -> list:
    return [b for b in bodies if is_read(b)]


def _window_of(body: dict[str, Any]) -> dict[str, Any]:
    (window,) = [c["range"]["@timestamp"] for c in body["query"]["bool"]["filter"] if "range" in c]
    return window


async def _prefetch(
    settings: Settings, docs: Sequence[dict[str, Any]], **kwargs: Any
) -> tuple[AlertContext, list[dict[str, Any]]]:
    reads = {k: kwargs.pop(k) for k in ("read1", "read2", "read3") if k in kwargs}
    elastic, bodies = _make_elastic(settings, _alert_doc(), docs, **reads)
    ctx = await get_alert_context("alert-wmi-0001", elastic=elastic, settings=settings, **kwargs)
    return ctx, bodies


@pytest.fixture(autouse=True)
def _now_after_the_window(monkeypatch: pytest.MonkeyPatch) -> None:
    """The prefetch reads one day after the alert, so the window has ended."""
    monkeypatch.setattr(gac, "_utcnow", lambda: ALERT_TS + timedelta(days=1))


# =====================================================================
# Trigger conditions
# =====================================================================


@pytest.mark.asyncio
async def test_two_internal_ends_run_the_pivot(settings_kratos: Settings) -> None:
    ctx, bodies = await _prefetch(settings_kratos, [])

    assert len(_reads(bodies, _is_read1)) == 1
    assert ctx.target_follow_on is not None
    assert ctx.target_follow_on.target_ip == TARGET


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("doc", "cidrs"),
    [
        pytest.param(_alert_doc(destination="203.0.113.10"), None, id="external-destination"),
        pytest.param(_alert_doc(source="198.51.100.9"), None, id="external-source"),
        pytest.param(_alert_doc(destination=SOURCE), None, id="same-address"),
        pytest.param(_alert_doc(timestamp=None), None, id="no-timestamp"),
        # The internal_cidrs argument decides, not the settings default.
        pytest.param(_alert_doc(), ["10.0.0.0/26"], id="destination-outside-the-cidrs"),
    ],
)
async def test_the_pivot_does_not_apply(
    settings_kratos: Settings, doc: dict[str, Any], cidrs: list[str] | None
) -> None:
    """No follow-on read, the field is None and the summary has no key."""
    elastic, bodies = _make_elastic(settings_kratos, doc, [_flow("fo-new-0000001", 2, NEW_ADDRESS)])
    ctx = await get_alert_context(
        "alert-wmi-0001", elastic=elastic, settings=settings_kratos, internal_cidrs=cidrs
    )

    for is_read in (_is_read1, _is_read2, _is_read3):
        assert _reads(bodies, is_read) == []
    assert ctx.target_follow_on is None
    assert "target_follow_on" not in ctx.pivot_summary
    assert TARGET_FOLLOW_ON_GAP_KEY not in ctx.prefetch_gaps


# =====================================================================
# The three reads
# =====================================================================


def _assert_window_filter(body: dict[str, Any], *, cidrs: set[str]) -> None:
    """The filter of read 1 and read 3: the target to external, in the window."""
    query = body["query"]
    filters = query["bool"]["filter"]
    assert {"term": {"source.ip": TARGET}} in filters
    assert {"exists": {"field": "destination.ip"}} in filters
    window = _window_of(body)
    assert datetime.fromisoformat(window["gte"]) == ALERT_TS
    assert datetime.fromisoformat(window["lte"]) == ALERT_TS + timedelta(seconds=300)
    (sensor,) = [c for c in filters if "bool" in c]
    assert {"prefix": {"event.dataset": "zeek."}} in sensor["bool"]["should"]
    assert {"prefix": {"event.dataset": "suricata."}} in sensor["bool"]["should"]
    must_not = query["bool"]["must_not"]
    (exclusion,) = [c for c in must_not if "terms" in c]
    assert cidrs <= set(exclusion["terms"]["destination.ip"])
    assert {"term": {"event.dataset": "suricata.alert"}} in must_not
    assert {"term": {"event.kind": "alert"}} in must_not
    assert {"ids": {"values": ["alert-wmi-0001"]}} in must_not
    assert {"exists": {"field": "synth.scenario_id"}} in must_not


@pytest.mark.asyncio
async def test_read1_counts_the_addresses_in_one_request(settings_kratos: Settings) -> None:
    _, bodies = await _prefetch(
        settings_kratos,
        [_flow("fo-new-0000001", 2, NEW_ADDRESS)],
        internal_cidrs=["10.0.0.0/8", "100.100.0.0/16"],
    )
    (body,) = _reads(bodies, _is_read1)

    assert body["size"] == 0
    # The effective internal set of the caller and the non-global ranges.
    _assert_window_filter(
        body, cidrs={"10.0.0.0/8", "100.100.0.0/16", "224.0.0.0/4", "169.254.0.0/16"}
    )
    terms = body["aggs"]["follow_on_destinations"]
    assert terms["terms"]["field"] == "destination.ip"
    assert terms["terms"]["size"] == 50
    assert terms["terms"]["order"] == {"first_seen": "asc"}
    assert terms["aggs"] == {"first_seen": {"min": {"field": "@timestamp"}}}
    assert body["aggs"]["follow_on_destination_count"] == {
        "cardinality": {"field": "destination.ip"}
    }


@pytest.mark.asyncio
async def test_read2_counts_earlier_days_in_one_request(settings_kratos: Settings) -> None:
    docs = [
        _flow("fo-new-0000001", 2, NEW_ADDRESS),
        _flow("fo-routine-001", 9, ROUTINE_ADDRESS),
        *_history(ROUTINE_ADDRESS, 5),
    ]
    ctx, bodies = await _prefetch(settings_kratos, docs)
    (body,) = _reads(bodies, _is_read2)

    assert body["size"] == 0
    filters = body["query"]["bool"]["filter"]
    assert {"term": {"source.ip": TARGET}} in filters
    (dests,) = [c["terms"]["destination.ip"] for c in filters if "terms" in c]
    assert sorted(dests) == sorted([NEW_ADDRESS, ROUTINE_ADDRESS])
    window = _window_of(body)
    # The look-back ends at the alert and excludes the alert time.
    assert datetime.fromisoformat(window["lt"]) == ALERT_TS
    assert datetime.fromisoformat(window["gte"]) == ALERT_TS - timedelta(days=30)
    # Imported and replayed records are no history, the same as t_prevalence.
    for clause in provenance_must_not(LIVE):
        assert clause in body["query"]["bool"]["must_not"]
    agg = body["aggs"]["follow_on_history"]
    assert set(agg["filters"]["filters"]) == {NEW_ADDRESS, ROUTINE_ADDRESS}
    assert agg["aggs"]["days"]["date_histogram"]["calendar_interval"] == "day"

    assert ctx.target_follow_on is not None
    prior = {d.ip: d.prior_days for d in ctx.target_follow_on.destinations}
    assert prior == {NEW_ADDRESS: 0, ROUTINE_ADDRESS: 5}


@pytest.mark.asyncio
async def test_an_imported_record_is_no_history(settings_kratos: Settings) -> None:
    docs = [
        _flow("fo-new-0000001", 2, NEW_ADDRESS),
        _flow("hist-imported-01", -86400, NEW_ADDRESS, **{"import.id": "pcap-0001"}),
    ]
    ctx, _ = await _prefetch(settings_kratos, docs)
    assert ctx.target_follow_on is not None
    assert ctx.target_follow_on.destinations[0].prior_days == 0


@pytest.mark.asyncio
async def test_read3_reads_only_the_first_seen_addresses(settings_kratos: Settings) -> None:
    docs = [
        _flow("fo-routine-001", 1, ROUTINE_ADDRESS),
        _flow("fo-new-0000001", 2, NEW_ADDRESS),
        *_history(ROUTINE_ADDRESS, 3),
    ]
    _, bodies = await _prefetch(settings_kratos, docs)
    (body,) = _reads(bodies, _is_read3)

    _assert_window_filter(body, cidrs={"10.0.0.0/8"})
    assert {"terms": {"destination.ip": [NEW_ADDRESS]}} in body["query"]["bool"]["filter"]
    assert body["sort"] == [{"@timestamp": {"order": "asc"}}]
    assert body["size"] == 10


@pytest.mark.asyncio
async def test_every_read_carries_the_scenario_scope(settings_kratos: Settings) -> None:
    scope = "h6-wmi-remote-exec-cradle"
    _, bodies = await _prefetch(
        settings_kratos, [_flow("fo-new-0000001", 2, NEW_ADDRESS)], include_synth=scope
    )
    for is_read in (_is_read1, _is_read2, _is_read3):
        (body,) = _reads(bodies, is_read)
        must_not = body["query"]["bool"]["must_not"]
        for clause in synth_scope_must_not(scope):
            assert clause in must_not
        assert {"exists": {"field": "synth.scenario_id"}} not in must_not


@pytest.mark.asyncio
async def test_a_read_before_the_window_ends_still_queries_the_full_window(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sensor clock can run ahead of soc-ai, and the evaluation plants a record
    2 s after the alert. The read queries the full window, and window_seconds
    states the seconds that had passed."""
    monkeypatch.setattr(gac, "_utcnow", lambda: ALERT_TS + timedelta(seconds=1.4))
    ctx, bodies = await _prefetch(settings_kratos, [_flow("fo-new-0000001", 2, NEW_ADDRESS)])

    assert ctx.target_follow_on is not None
    assert ctx.target_follow_on.window_seconds == 1
    assert [e.id for e in ctx.target_follow_on.events] == ["fo-new-0000001"]
    for is_read in (_is_read1, _is_read3):
        (body,) = _reads(bodies, is_read)
        lte = datetime.fromisoformat(_window_of(body)["lte"])
        assert lte == ALERT_TS + timedelta(seconds=300)


# =====================================================================
# A busy target
# =====================================================================


@pytest.mark.asyncio
async def test_a_busy_target_returns_the_new_record_and_no_routine_record(
    settings_kratos: Settings,
) -> None:
    """30 routine records come before the one record to a new address. A read
    capped by time returns 10 routine records. The history decides here."""
    routine = [f"203.0.113.{50 + n}" for n in range(3)]
    window = [
        _flow(f"fo-routine-{i:03d}", 1 + i, routine[i % 3], dataset="zeek.ssl") for i in range(30)
    ]
    new = _flow("fo-new-0000001", 40, NEW_ADDRESS, dataset="zeek.http", **{"zeek.http.uri": "/a"})
    docs = [*window, new, *(h for ip in routine for h in _history(ip, 6, tag=ip))]
    # The flaw of a read capped by time: the first 10 records hold no new record.
    first_ten = sorted([*window, new], key=lambda d: _ts(d["@timestamp"]))[:10]
    assert NEW_ADDRESS not in {d["destination.ip"] for d in first_ten}

    ctx, _ = await _prefetch(settings_kratos, docs)

    follow_on = ctx.target_follow_on
    assert follow_on is not None
    assert [e.id for e in follow_on.events] == ["fo-new-0000001"]
    assert follow_on.events[0].zeek_http_uri == "/a"
    assert [(d.ip, d.records, d.prior_days) for d in follow_on.destinations] == [
        (NEW_ADDRESS, 1, 0),
        (routine[0], 10, 6),
        (routine[1], 10, 6),
        (routine[2], 10, 6),
    ]
    assert follow_on.destinations_total == 4
    assert ctx.pivot_summary["target_follow_on"] == 1


@pytest.mark.asyncio
async def test_the_destination_list_is_capped_and_states_the_total(
    settings_kratos: Settings,
) -> None:
    routine = [f"203.0.113.{100 + n}" for n in range(15)]
    docs = [
        *(_flow(f"fo-routine-{n:03d}", 1 + n, ip) for n, ip in enumerate(routine)),
        _flow("fo-new-0000001", 60, NEW_ADDRESS),
        *(h for ip in routine for h in _history(ip, 2, tag=ip)),
    ]
    ctx, _ = await _prefetch(settings_kratos, docs)

    follow_on = ctx.target_follow_on
    assert follow_on is not None
    assert follow_on.destinations_total == 16
    assert len(follow_on.destinations) == 10
    # prior_days 0 first, then by the first offset.
    assert [d.ip for d in follow_on.destinations] == [NEW_ADDRESS, *routine[:9]]
    assert [e.id for e in follow_on.events] == ["fo-new-0000001"]


# =====================================================================
# The states
# =====================================================================


@pytest.mark.asyncio
async def test_a_read_that_finds_nothing_is_present_and_empty(settings_kratos: Settings) -> None:
    ctx, bodies = await _prefetch(settings_kratos, [])

    assert ctx.target_follow_on is not None
    assert ctx.target_follow_on.events == []
    assert ctx.target_follow_on.destinations == []
    assert ctx.target_follow_on.destinations_total == 0
    assert ctx.target_follow_on.window_seconds == 300
    assert ctx.pivot_summary["target_follow_on"] == 0
    assert TARGET_FOLLOW_ON_GAP_KEY not in ctx.prefetch_gaps
    # No address, so no history read and no record read.
    assert _reads(bodies, _is_read2) == []
    assert _reads(bodies, _is_read3) == []


@pytest.mark.asyncio
async def test_routine_destinations_only_give_no_record(settings_kratos: Settings) -> None:
    docs = [_flow("fo-routine-001", 5, ROUTINE_ADDRESS), *_history(ROUTINE_ADDRESS, 8)]
    ctx, bodies = await _prefetch(settings_kratos, docs)

    assert ctx.target_follow_on is not None
    assert ctx.target_follow_on.events == []
    assert [(d.ip, d.prior_days) for d in ctx.target_follow_on.destinations] == [
        (ROUTINE_ADDRESS, 8)
    ]
    assert ctx.pivot_summary["target_follow_on"] == 0
    assert _reads(bodies, _is_read3) == []


@pytest.mark.asyncio
async def test_a_failed_address_read_records_a_gap(settings_kratos: Settings) -> None:
    ctx, _ = await _prefetch(settings_kratos, [], read1=ConnectionError("down"))

    assert ctx.target_follow_on is None
    assert "target_follow_on" not in ctx.pivot_summary
    assert ctx.prefetch_gaps[TARGET_FOLLOW_ON_GAP_KEY] == "ConnectionError"
    # The other pivots survive.
    assert "community_id" in ctx.pivot_summary


@pytest.mark.asyncio
async def test_a_failed_history_read_reads_the_records_of_all_addresses(
    settings_kratos: Settings,
) -> None:
    docs = [
        _flow("fo-routine-001", 1, ROUTINE_ADDRESS),
        _flow("fo-new-0000001", 2, NEW_ADDRESS),
        *_history(ROUTINE_ADDRESS, 8),
    ]
    ctx, bodies = await _prefetch(settings_kratos, docs, read2=TimeoutError("slow"))

    follow_on = ctx.target_follow_on
    assert follow_on is not None
    assert [d.prior_days for d in follow_on.destinations] == [None, None]
    (body,) = _reads(bodies, _is_read3)
    (dests,) = [
        c["terms"]["destination.ip"] for c in body["query"]["bool"]["filter"] if "terms" in c
    ]
    assert sorted(dests) == sorted([ROUTINE_ADDRESS, NEW_ADDRESS])
    assert [e.id for e in follow_on.events] == ["fo-routine-001", "fo-new-0000001"]
    assert ctx.pivot_summary["target_follow_on"] == 2
    assert ctx.prefetch_gaps[TARGET_FOLLOW_ON_GAP_KEY] == "TimeoutError"


@pytest.mark.asyncio
async def test_a_failed_record_read_keeps_the_destinations(settings_kratos: Settings) -> None:
    ctx, _ = await _prefetch(
        settings_kratos, [_flow("fo-new-0000001", 2, NEW_ADDRESS)], read3=OSError("reset")
    )

    follow_on = ctx.target_follow_on
    assert follow_on is not None
    assert follow_on.events == []
    assert [(d.ip, d.prior_days) for d in follow_on.destinations] == [(NEW_ADDRESS, 0)]
    assert ctx.pivot_summary["target_follow_on"] == 0
    assert ctx.prefetch_gaps[TARGET_FOLLOW_ON_GAP_KEY] == "OSError"


@pytest.mark.asyncio
async def test_an_address_with_no_bucket_reads_unknown(settings_kratos: Settings) -> None:
    """A malformed aggregation never claims a first-seen address, and the
    record read still reads the address."""
    ctx, bodies = await _prefetch(
        settings_kratos, [_flow("fo-new-0000001", 2, NEW_ADDRESS)], read2=_EMPTY_HITS
    )
    assert ctx.target_follow_on is not None
    assert ctx.target_follow_on.destinations[0].prior_days is None
    assert [e.id for e in ctx.target_follow_on.events] == ["fo-new-0000001"]
    assert len(_reads(bodies, _is_read3)) == 1


# =====================================================================
# The field goes where the other pivots go
# =====================================================================


@pytest.mark.asyncio
async def test_the_enriched_context_carries_the_field(settings_kratos: Settings) -> None:
    from soc_ai.enrichment.blocklists import BlocklistDB
    from soc_ai.enrichment.cloud_tags import CloudPrefixDB
    from soc_ai.enrichment.maxmind import MaxmindReader
    from soc_ai.tools.enrichment import EnrichmentContext

    elastic, _ = _make_elastic(
        settings_kratos, _alert_doc(), [_flow("fo-new-0000001", 2, NEW_ADDRESS)]
    )
    ctx = await get_enriched_alert_context(
        "alert-wmi-0001",
        elastic=elastic,
        settings=settings_kratos,
        enrichment=EnrichmentContext(
            blocklist=BlocklistDB(), maxmind=MaxmindReader(), cloud=CloudPrefixDB()
        ),
    )
    assert isinstance(ctx, EnrichedAlertContext)
    assert ctx.target_follow_on is not None
    assert [e.id for e in ctx.target_follow_on.events] == ["fo-new-0000001"]
    assert ctx.target_follow_on.destinations[0].prior_days == 0
    # The stored dump holds the field.
    dump = ctx.model_dump(mode="json")
    assert dump["target_follow_on"]["events"][0]["id"] == "fo-new-0000001"
    assert dump["target_follow_on"]["destinations_total"] == 1


def _context_with_follow_on() -> EnrichedAlertContext:
    alert = SoAlert.from_es_hit(_alert_doc())
    session = SoAlert.from_es_hit(
        {
            "_id": "cid-http-session01",
            "_source": {
                "@timestamp": ALERT_TS.isoformat(),
                "event": {"dataset": "zeek.http", "module": "zeek"},
                "source": {"ip": SOURCE},
                "destination": {"ip": TARGET},
                "zeek": {"http": {"uri": "/session"}},
            },
        }
    )
    fetch = _soalert(
        _flow("fo-http-new-000001", 2, NEW_ADDRESS, dataset="zeek.http", **{"zeek.http.uri": "/a"})
    )
    return EnrichedAlertContext(
        alert=alert,
        community_id_events=[session],
        target_follow_on=TargetFollowOn(
            target_ip=TARGET,
            window_seconds=300,
            events=[fetch],
            destinations=[
                FollowOnDestination(
                    ip=NEW_ADDRESS,
                    records=1,
                    first_offset_seconds=2.0,
                    prior_days=0,
                    lookback_days=30,
                )
            ],
            destinations_total=1,
        ),
    )


def _kinds(result: dict[str, Any]) -> dict[str, str]:
    return {p["citation"]: p["resolution_kind"] for p in result["per_citation"]}


def test_a_follow_on_citation_resolves_like_a_session_citation() -> None:
    ctx = _context_with_follow_on()
    result = _resolve_citations(
        [
            "community_id_events.0.zeek_http_uri",
            "target_follow_on.events.0.zeek_http_uri",
            "cid-http-session01",
            "fo-http-new-000001",
        ],
        ctx,
        [],
        messages=[],
    )
    kinds = _kinds(result)
    assert kinds["target_follow_on.events.0.zeek_http_uri"] == "strict_path"
    assert kinds["community_id_events.0.zeek_http_uri"] == "strict_path"
    assert kinds["fo-http-new-000001"] == "strict_id"
    assert kinds["cid-http-session01"] == "strict_id"
    assert result["coverage_ratio"] == 1.0
    assert "fo-http-new-000001" in _retrieved_evidence_tokens(ctx, None)


def test_a_destination_citation_resolves_as_a_path() -> None:
    """A citation of prior_days resolves as an existing path, so the validator
    reports no unresolved citation. The evidence gate does not count the path,
    because the path names no document."""
    ctx = _context_with_follow_on()
    cited = [
        "target_follow_on.destinations.0.prior_days",
        "target_follow_on.destinations.0.ip",
        "target_follow_on.destinations_total",
    ]
    result = _resolve_citations(cited, ctx, [], messages=[])
    assert _kinds(result) == dict.fromkeys(cited, "strict_path")
    assert result["counts"]["unresolved"] == 0
    for citation in cited:
        assert _is_evidence_backed(SimpleNamespace(citations=[citation]), ctx, messages=[]) is False
    dump = ctx.model_dump(mode="json")
    assert _cited_field(dump, "target_follow_on.destinations.0.prior_days") == (None, "0")


def test_a_follow_on_citation_is_gathered_evidence() -> None:
    """The evidence gate of the orchestrator accepts a follow-on record like a
    session record: by path and by id, once the loop ran."""
    ctx = _context_with_follow_on()
    assert "fo-http-new-000001" in _pivot_event_ids(ctx)
    for citation in ("target_follow_on.events.0.zeek_http_uri", "fo-http-new-000001"):
        report = SimpleNamespace(citations=[citation])
        assert _is_evidence_backed(report, ctx, messages=[]) is True
        # Round 1 has no loop, and a prefetched record proves no investigation.
        assert _is_evidence_backed(report, ctx, messages=None) is False


def test_the_investigation_page_opens_the_cited_follow_on_record() -> None:
    dump = _context_with_follow_on().model_dump(mode="json")
    assert _cited_field(dump, "target_follow_on.events.0.zeek_http_uri") == (
        "fo-http-new-000001",
        "/a",
    )
    assert _cited_field(dump, "community_id_events.0.zeek_http_uri") == (
        "cid-http-session01",
        "/session",
    )
    assert [d["id"] for d in context_documents(dump, "target_follow_on.events")] == [
        "fo-http-new-000001"
    ]


def test_the_budget_trim_trims_the_follow_on_records() -> None:
    ctx = _context_with_follow_on()
    assert ctx.target_follow_on is not None
    ctx.target_follow_on.events = [
        _soalert(_flow(f"fo-conn-{i:011d}", i, NEW_ADDRESS)) for i in range(10)
    ]
    full = ctx.model_dump_json()
    js, note = trim_enriched_for_budget(ctx, budget_tokens=len(full) // 4 // 3)

    assert note is not None
    assert note["dropped_events"]["target_follow_on.events"] == 8
    trimmed = json.loads(js)
    # The first records after the alert stay.
    assert [e["id"] for e in trimmed["target_follow_on"]["events"]] == [
        "fo-conn-00000000000",
        "fo-conn-00000000001",
    ]
    # The trim works on a copy.
    assert len(ctx.target_follow_on.events) == 10


def test_an_old_dump_without_the_field_loads() -> None:
    dump = _context_with_follow_on().model_dump(mode="json")
    dump.pop("target_follow_on")
    old = EnrichedAlertContext.model_validate(dump)
    assert old.target_follow_on is None
    base = AlertContext.model_validate({"alert": {"id": "alert-old-0001"}})
    assert base.target_follow_on is None


# =====================================================================
# The real scenario: h6 and the twin h8 (b5 before 2026-11-21)
# =====================================================================


def _rendered(scenario_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The rendered documents of a scenario, and the alert under triage."""
    scenario = next(s for s in load_all_scenarios(SCENARIOS_DIR) if s.id == scenario_id)
    docs = render_scenario(scenario, run_time=ALERT_TS)
    (alert,) = [d.body for d in docs if d.is_triage_target]
    return [d.body for d in docs], alert


async def _prefetch_scenario(settings: Settings, scenario_id: str) -> tuple[AlertContext, Grid]:
    docs, alert_body = _rendered(scenario_id)
    elastic, _ = _make_elastic(settings, {"_id": "alert-under-triage", "_source": alert_body}, docs)
    ctx = await get_alert_context(
        "alert-under-triage", elastic=elastic, settings=settings, include_synth=scenario_id
    )
    return ctx, _grid(docs)


@pytest.mark.asyncio
async def test_h6_the_pivot_gets_the_fetch_from_the_new_address(
    settings_kratos: Settings,
) -> None:
    ctx, grid = await _prefetch_scenario(settings_kratos, "h6-wmi-remote-exec-cradle")

    assert (ctx.alert.source_ip, ctx.alert.destination_ip) == (SOURCE, TARGET)
    follow_on = ctx.target_follow_on
    assert follow_on is not None
    # The conn record and the HTTP record of the fetch, 2 seconds after the call.
    assert [(e.event_dataset, e.destination_ip) for e in follow_on.events] == [
        ("zeek.conn", NEW_ADDRESS),
        ("zeek.http", NEW_ADDRESS),
    ]
    http = follow_on.events[1]
    assert http.zeek_http_uri == "/a.ps1"
    assert "WindowsPowerShell" in (http.zeek_http_user_agent or "")
    assert [d.model_dump() for d in follow_on.destinations] == [
        {
            "ip": NEW_ADDRESS,
            "records": 2,
            "first_offset_seconds": 2.0,
            "prior_days": 0,
            "lookback_days": 30,
        }
    ]
    assert follow_on.destinations_total == 1
    assert ctx.pivot_summary["target_follow_on"] == 2

    # The routine egress of the target has earlier days: this morning and the
    # 7 earlier days. Read 2 over the same documents says so.
    elastic, _ = _make_elastic(settings_kratos, _alert_doc(), read2=grid)
    prior = await gac._follow_on_prior_days(
        ALERT_TS,
        TARGET,
        [NEW_ADDRESS, ROUTINE_ADDRESS, "203.0.113.41"],
        elastic,
        settings_kratos,
        "h6-wmi-remote-exec-cradle",
    )
    assert prior == {NEW_ADDRESS: 0, ROUTINE_ADDRESS: 8, "203.0.113.41": 8}


@pytest.mark.asyncio
async def test_h8_the_twin_gives_no_first_seen_destination(settings_kratos: Settings) -> None:
    """After the inventory call the workstation talks only to the internal
    management server, so the pivot runs and finds no external record."""
    ctx, _ = await _prefetch_scenario(settings_kratos, "h8-wmi-inventory-no-authorization")

    assert ctx.alert.destination_ip == "10.0.0.147"
    follow_on = ctx.target_follow_on
    assert follow_on is not None
    assert follow_on.events == []
    assert [d for d in follow_on.destinations if d.prior_days == 0] == []
    assert follow_on.destinations_total == 0
    assert ctx.pivot_summary["target_follow_on"] == 0
