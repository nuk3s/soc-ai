"""Tests for the remaining read tools: cases, detections, zeek, playbooks, runbook."""

from __future__ import annotations

import copy
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient, EsSearchResult
from soc_ai.tools._synth_scope import synth_scope_must_not
from soc_ai.tools.get_playbooks import get_playbooks
from soc_ai.tools.lookup_runbook import lookup_runbook
from soc_ai.tools.query_cases import query_cases
from soc_ai.tools.query_detections import query_detections
from soc_ai.tools.query_zeek import DEFAULT_LOG_TYPES, query_zeek_logs


def _hits(docs: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "took": 1,
        "hits": {"total": {"value": len(docs)}, "hits": docs},
    }


def _doc(source: dict[str, Any], doc_id: str = "x") -> dict[str, Any]:
    return {"_id": doc_id, "_source": source}


def _make_elastic(
    settings: Settings, responses: list[dict[str, Any]]
) -> tuple[ElasticClient, AsyncMock]:
    fake_es = AsyncMock()
    fake_es.search.side_effect = responses
    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es):
        return ElasticClient(settings), fake_es


# =====================================================================
# query_cases
# =====================================================================


@pytest.mark.asyncio
async def test_query_cases_full_text(
    settings_kratos: Settings, sample_case: dict[str, Any]
) -> None:
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([_doc(sample_case)])])

    cases = await query_cases("malware", elastic=elastic, settings=settings_kratos)

    assert len(cases) == 1
    assert cases[0].title == "Investigate suspicious outbound traffic"
    body = fake_es.search.call_args.kwargs["body"]
    assert body["query"]["bool"]["must"][0]["multi_match"]["query"] == "malware"
    assert fake_es.search.call_args.kwargs["index"] == settings_kratos.cases_index_pattern


@pytest.mark.asyncio
async def test_query_cases_with_status_filter(
    settings_kratos: Settings, sample_case: dict[str, Any]
) -> None:
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([_doc(sample_case)])])

    await query_cases("malware", elastic=elastic, settings=settings_kratos, status="closed")

    body = fake_es.search.call_args.kwargs["body"]
    status_clauses = [
        c["bool"]["should"]
        for c in body["query"]["bool"]["filter"]
        if {"term": {"status": "closed"}} in c["bool"]["should"]
    ]
    # The flat field and the ``so_case.*`` nesting, one of the two.
    assert status_clauses == [
        [{"term": {"status": "closed"}}, {"term": {"so_case.status": "closed"}}]
    ]


@pytest.mark.asyncio
async def test_query_cases_match_all_when_query_is_star(
    settings_kratos: Settings,
) -> None:
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])

    await query_cases("*", elastic=elastic, settings=settings_kratos)

    body = fake_es.search.call_args.kwargs["body"]
    # No text clause. The one filter keeps the case documents.
    assert body["query"]["bool"]["must"] == []
    assert body["query"]["bool"]["filter"] == [
        {
            "bool": {
                "should": [
                    {"term": {"so_kind": "case"}},
                    {"bool": {"must_not": {"exists": {"field": "so_kind"}}}},
                ],
                "minimum_should_match": 1,
            }
        }
    ]


@pytest.mark.asyncio
async def test_query_cases_max_results_validation(settings_kratos: Settings) -> None:
    elastic, _ = _make_elastic(settings_kratos, [])
    with pytest.raises(ValueError, match="max_results"):
        await query_cases("x", elastic=elastic, settings=settings_kratos, max_results=0)


# =====================================================================
# query_detections
# =====================================================================


@pytest.mark.asyncio
async def test_query_detections_full_text(
    settings_kratos: Settings, sample_detection: dict[str, Any]
) -> None:
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([_doc(sample_detection)])])

    detections = await query_detections("ET MALWARE", elastic=elastic, settings=settings_kratos)

    assert len(detections) == 1
    assert detections[0].title == "ET MALWARE Suspicious User-Agent"
    assert fake_es.search.call_args.kwargs["index"] == settings_kratos.detections_index_pattern
    should = fake_es.search.call_args.kwargs["body"]["query"]["bool"]["should"]
    # Flat/legacy docs + the text-mapped SO 3.x rule body get full-text search…
    mm = next(c["multi_match"] for c in should if "multi_match" in c)
    assert mm["query"] == "ET MALWARE"
    assert "so_detection.content" in mm["fields"]
    # …while the keyword-mapped SO 3.x metadata needs case-insensitive wildcards
    # (a multi_match on a keyword field only hits on the EXACT full value).
    wc = next(
        c["wildcard"] for c in should if "wildcard" in c and "so_detection.title" in c["wildcard"]
    )
    assert wc["so_detection.title"]["case_insensitive"] is True
    assert "ET MALWARE" in wc["so_detection.title"]["value"]


@pytest.mark.asyncio
async def test_query_detections_match_all(settings_kratos: Settings) -> None:
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])
    await query_detections("*", elastic=elastic, settings=settings_kratos)
    body = fake_es.search.call_args.kwargs["body"]
    assert body["query"] == {"match_all": {}}


@pytest.mark.asyncio
async def test_query_detections_nested_so3_doc(settings_kratos: Settings) -> None:
    """Live SO 3.x nests the detection under ``so_detection.*`` — both the
    search fields and the doc parser must handle that shape (the flat fixture
    shape hid a live-grid zero-results bug)."""
    nested = {
        "so_kind": "detection",
        "so_detection": {
            "id": "uuid-1",
            "publicId": "2054989",
            "title": "ET MALWARE Possible BPFDoor ICMP Activity",
            "severity": "high",
            "engine": "suricata",
            "isEnabled": True,
            "author": "Emerging Threats",
            "tags": ["malware"],
        },
    }
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([_doc(nested)])])

    detections = await query_detections("BPFDoor", elastic=elastic, settings=settings_kratos)

    assert len(detections) == 1
    assert detections[0].title == "ET MALWARE Possible BPFDoor ICMP Activity"
    assert detections[0].id == "uuid-1"
    assert detections[0].publicId == "2054989"
    # Both shapes searched: flat fields full-text + nested keyword wildcards.
    body = str(fake_es.search.call_args.kwargs["body"])
    assert "so_detection.title" in body
    assert "'title'" in body


# =====================================================================
# query_zeek_logs
# =====================================================================


@pytest.mark.asyncio
async def test_query_zeek_basic(settings_kratos: Settings) -> None:
    zeek_doc = {
        "@timestamp": "2026-05-07T10:30:00Z",
        "event": {"module": "zeek", "dataset": "zeek.conn"},
        "network": {"community_id": "1:abc=="},
    }
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([_doc(zeek_doc)])])

    rows = await query_zeek_logs("1:abc==", elastic=elastic, settings=settings_kratos)

    assert len(rows) == 1
    assert rows[0]["network"]["community_id"] == "1:abc=="
    body = fake_es.search.call_args.kwargs["body"]
    must = body["query"]["bool"]["must"]
    assert {"term": {"network.community_id": "1:abc=="}} in must
    assert {"term": {"event.module": "zeek"}} in must


@pytest.mark.asyncio
async def test_query_zeek_default_log_types(settings_kratos: Settings) -> None:
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])

    await query_zeek_logs("1:abc==", elastic=elastic, settings=settings_kratos)

    body = fake_es.search.call_args.kwargs["body"]
    terms_clause = next(c for c in body["query"]["bool"]["must"] if "terms" in c)
    asked = terms_clause["terms"]["event.dataset"]
    assert {f"zeek.{t}" for t in DEFAULT_LOG_TYPES} <= set(asked)
    # Security Onion 3.x names the file log zeek.file. The pivot asks for both names.
    assert set(asked) - {f"zeek.{t}" for t in DEFAULT_LOG_TYPES} == {"zeek.file"}


@pytest.mark.asyncio
async def test_query_zeek_custom_log_types(settings_kratos: Settings) -> None:
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])

    await query_zeek_logs(
        "1:abc==",
        elastic=elastic,
        settings=settings_kratos,
        log_types=["dns", "http"],
    )

    body = fake_es.search.call_args.kwargs["body"]
    terms_clause = next(c for c in body["query"]["bool"]["must"] if "terms" in c)
    assert terms_clause["terms"]["event.dataset"] == ["zeek.dns", "zeek.http"]


@pytest.mark.asyncio
async def test_query_zeek_validation(settings_kratos: Settings) -> None:
    elastic, _ = _make_elastic(settings_kratos, [])
    with pytest.raises(ValueError, match="community_id"):
        await query_zeek_logs("", elastic=elastic, settings=settings_kratos)
    with pytest.raises(ValueError, match="time_range_minutes"):
        await query_zeek_logs("x", elastic=elastic, settings=settings_kratos, time_range_minutes=-1)


@pytest.mark.asyncio
async def test_query_zeek_anchored_window(settings_kratos: Settings) -> None:
    """Issue #12: when ``time_anchor`` is set, the @timestamp filter is
    centered on the anchor. The orchestrator passes alert.timestamp here
    so Zeek pivots on batch-eval alerts actually find the right window."""
    from datetime import UTC, datetime

    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])
    anchor = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)
    await query_zeek_logs(
        "1:abc==",
        elastic=elastic,
        settings=settings_kratos,
        time_range_minutes=60,
        time_anchor=anchor,
    )
    body = fake_es.search.call_args.kwargs["body"]
    rng = body["query"]["bool"]["filter"][0]["range"]["@timestamp"]
    assert rng["gte"] == "2026-05-01T11:30:00+00:00"
    assert rng["lte"] == "2026-05-01T12:30:00+00:00"


@pytest.mark.asyncio
async def test_query_zeek_no_anchor_uses_now_relative(
    settings_kratos: Settings,
) -> None:
    """Direct callers (CLI / WebUI / tests) leave time_anchor=None and
    keep the now-relative semantics for live monitoring."""
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])
    await query_zeek_logs(
        "1:abc==",
        elastic=elastic,
        settings=settings_kratos,
        time_range_minutes=60,
    )
    body = fake_es.search.call_args.kwargs["body"]
    rng = body["query"]["bool"]["filter"][0]["range"]["@timestamp"]
    assert rng["gte"] == "now-60m"
    assert rng["lte"] == "now"


# ---------------------------------------------------------------------------
# query_zeek_logs synth scope (SynthScope threading)
#
# query_zeek_logs was the one ES read path with no synth handling at all: it
# pivots on network.community_id over events_index_pattern, which matches
# logs-synth-*. Inert only while no two scenarios share a 5-tuple (community_id
# is 5-tuple-derived) — these tests pin the same SynthScope contract every
# other read path already carries.
# ---------------------------------------------------------------------------


def _clause_matches(clause: dict[str, Any], doc: dict[str, Any]) -> bool:
    """Evaluate one must_not clause shape the synth scope emits against a flat
    doc — ``exists``, ``term`` (including the ``.keyword`` twin), and the
    nested ``bool(must, must_not)`` — so the tests assert VISIBILITY semantics
    (which documents the pivot can return), not clause spelling."""
    if "exists" in clause:
        return clause["exists"]["field"] in doc
    if "term" in clause:
        ((field, value),) = clause["term"].items()
        return doc.get(field.removesuffix(".keyword")) == value
    if "bool" in clause:
        inner = clause["bool"]
        must_ok = all(_clause_matches(m, doc) for m in inner.get("must", []))
        must_not_ok = not any(_clause_matches(m, doc) for m in inner.get("must_not", []))
        return must_ok and must_not_ok
    return False


def _excluded_by(must_not: list[dict[str, Any]], doc: dict[str, Any]) -> bool:
    return any(_clause_matches(c, doc) for c in must_not)


_OWN = {"synth.scenario_id": "s1-own-scenario"}
_SIBLING = {"synth.scenario_id": "s2-sibling-scenario"}
_REAL = {"event.dataset": "zeek.conn"}


@pytest.mark.asyncio
async def test_query_zeek_prod_default_excludes_all_synth(settings_kratos: Settings) -> None:
    """The prod default (include_synth=False): every planted doc is excluded,
    so a synthetic flow that mirrors a real 5-tuple can never surface in a
    production community_id pivot."""
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])

    await query_zeek_logs("1:abc==", elastic=elastic, settings=settings_kratos)

    must_not = fake_es.search.call_args.kwargs["body"]["query"]["bool"].get("must_not", [])
    assert {"exists": {"field": "synth.scenario_id"}} in must_not
    assert _excluded_by(must_not, _OWN) and _excluded_by(must_not, _SIBLING)
    assert not _excluded_by(must_not, _REAL)


@pytest.mark.asyncio
async def test_query_zeek_scenario_scope_sees_own_not_sibling(settings_kratos: Settings) -> None:
    """A scenario-scoped pivot sees its own plants and real telemetry, never a
    sibling scenario's plants — one copy-pasted 5-tuple in a future scenario
    must not make the sibling's Zeek docs visible to a scoped run."""
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])

    await query_zeek_logs(
        "1:abc==",
        elastic=elastic,
        settings=settings_kratos,
        include_synth="s1-own-scenario",
    )

    must_not = fake_es.search.call_args.kwargs["body"]["query"]["bool"].get("must_not", [])
    assert not _excluded_by(must_not, _OWN), "a scoped pivot must see its own plants"
    assert _excluded_by(must_not, _SIBLING), "a scoped pivot must NOT see a sibling's plants"
    assert not _excluded_by(must_not, _REAL), "real telemetry stays visible"
    for clause in synth_scope_must_not("s1-own-scenario"):
        assert clause in must_not


@pytest.mark.asyncio
async def test_query_zeek_true_scope_sees_all_synth(settings_kratos: Settings) -> None:
    """include_synth=True (the hunt-journey eval): no synth exclusion at all."""
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])

    await query_zeek_logs(
        "1:abc==",
        elastic=elastic,
        settings=settings_kratos,
        include_synth=True,
    )

    must_not = fake_es.search.call_args.kwargs["body"]["query"]["bool"].get("must_not", [])
    assert not _excluded_by(must_not, _OWN)
    assert not _excluded_by(must_not, _SIBLING)


@pytest.mark.asyncio
async def test_toolset_threads_scenario_scope_into_zeek_pivot(settings_kratos: Settings) -> None:
    """t_query_zeek_logs passes ctx.include_synth through UNCHANGED.

    A scenario id coerced to True (`bool(ctx.include_synth)`) was a real
    historical bug on the analytics sweeps: it made every scenario's run see
    every sibling's plants. Pin the verbatim pass-through here too.
    """
    from pydantic_ai import Agent
    from pydantic_ai.models.test import TestModel
    from soc_ai.agent.orchestrator import InvestigationContext
    from soc_ai.agent.toolset import register_read_tools

    for scope in ("s1-own-scenario", True, False):
        agent: Agent = Agent(TestModel(call_tools=[]), output_type=str, system_prompt="x")
        ctx = InvestigationContext(
            settings=settings_kratos,
            auth=AsyncMock(),
            elastic=AsyncMock(),
            include_synth=scope,
        )
        register_read_tools(agent, ctx, role="hunt")
        impl = AsyncMock(return_value=[])
        with patch("soc_ai.agent.toolset.query_zeek_logs", impl):
            fn = agent._function_toolset.tools["t_query_zeek_logs"].function
            await fn(community_id="1:abc==")
        assert impl.await_count == 1, scope
        passed = impl.await_args.kwargs["include_synth"]
        assert passed == scope and type(passed) is type(scope), (scope, passed)


# =====================================================================
# get_playbooks
# =====================================================================


@pytest.mark.asyncio
async def test_get_playbooks_no_alert_returns_all(
    settings_kratos: Settings, sample_playbook: dict[str, Any]
) -> None:
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([_doc(sample_playbook)])])

    pbs = await get_playbooks(elastic=elastic, settings=settings_kratos)

    assert len(pbs) == 1
    body = fake_es.search.call_args.kwargs["body"]
    assert body["query"] == {"match_all": {}}
    assert fake_es.search.call_args.kwargs["index"] == settings_kratos.playbooks_index_pattern


@pytest.mark.asyncio
async def test_get_playbooks_alert_id_filters_by_rule_uuid(
    settings_kratos: Settings,
    sample_alert: dict[str, Any],
    sample_playbook: dict[str, Any],
) -> None:
    elastic, fake_es = _make_elastic(
        settings_kratos,
        [
            _hits([sample_alert]),  # alert lookup
            _hits([_doc(sample_playbook)]),  # playbook search
        ],
    )

    pbs = await get_playbooks(elastic=elastic, settings=settings_kratos, alert_id="alert-001")

    assert len(pbs) == 1
    # The second call queries playbooks by linkedRules == alert's rule.uuid
    pb_call = fake_es.search.call_args_list[1]
    assert pb_call.kwargs["body"]["query"] == {"term": {"linkedRules": "rule-abc-123"}}


@pytest.mark.asyncio
async def test_get_playbooks_alert_not_found_returns_empty(
    settings_kratos: Settings,
) -> None:
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([])])

    pbs = await get_playbooks(elastic=elastic, settings=settings_kratos, alert_id="nope")

    assert pbs == []
    assert fake_es.search.call_count == 1  # only the alert lookup


@pytest.mark.asyncio
async def test_get_playbooks_alert_without_rule_uuid_returns_empty(
    settings_kratos: Settings, sample_alert: dict[str, Any]
) -> None:
    """An alert that exists but has no rule.uuid means no linkable playbooks."""
    alert_doc = copy.deepcopy(sample_alert)
    del alert_doc["_source"]["rule"]["uuid"]

    elastic, fake_es = _make_elastic(settings_kratos, [_hits([alert_doc])])

    pbs = await get_playbooks(elastic=elastic, settings=settings_kratos, alert_id="alert-001")

    assert pbs == []
    assert fake_es.search.call_count == 1


# =====================================================================
# lookup_runbook (DB-backed; full CRUD/search coverage in test_runbooks.py)
# =====================================================================


@pytest.mark.asyncio
async def test_lookup_runbook_no_db_returns_empty() -> None:
    # Without an injected sessionmaker (CLI / eval / no DB), the tool returns [].
    result = await lookup_runbook("how do I triage a beaconing alert")
    assert result == []


@pytest.mark.asyncio
async def test_lookup_runbook_invalid_k_rejected() -> None:
    with pytest.raises(ValueError, match="k must be positive"):
        await lookup_runbook("anything", k=0)


# ---------------------------------------------------------------------------
# t_field_values honours the same field policy as the query language
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_field_values_refuses_a_field_the_query_language_forbids(
    settings_kratos: Settings,
) -> None:
    """One field policy, not two that disagree.

    This tool exists to "learn what actually populates a field BEFORE querying
    on it", so enumerating the values of a field that can never be queried is a
    disclosure with no legitimate follow-up. It also made the two surfaces
    contradict each other: OQL refused `winlog.event_data.Foo` while this
    returned its top values.
    """
    from unittest.mock import AsyncMock, patch

    from soc_ai.so_client.elastic import ElasticClient
    from soc_ai.tools.discover import field_values

    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()):
        client = ElasticClient(settings_kratos)
    client.search = AsyncMock()  # type: ignore[method-assign]

    out = await field_values(
        "winlog.event_data.NobodyClassifiedThis",
        elastic=client,
        settings=settings_kratos,
    )

    assert out["error"] is True
    assert "not queryable" in out["reason"]
    client.search.assert_not_awaited(), "a refused field must cost no ES round-trip"


@pytest.mark.asyncio
async def test_field_values_still_serves_a_whitelisted_field(
    settings_kratos: Settings,
) -> None:
    """The guard must not cost the case the tool exists for."""
    from unittest.mock import AsyncMock, patch

    from soc_ai.so_client.elastic import ElasticClient, EsSearchResult
    from soc_ai.tools.discover import field_values

    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()):
        client = ElasticClient(settings_kratos)
    client.search = AsyncMock(  # type: ignore[method-assign]
        return_value=EsSearchResult(
            total=2,
            took_ms=1,
            aggregations={"vals": {"buckets": [{"key": "zeek.conn", "doc_count": 2}]}},
        )
    )

    out = await field_values("event.dataset", elastic=client, settings=settings_kratos)

    assert "error" not in out
    assert out["values"][0]["value"] == "zeek.conn"


@pytest.mark.asyncio
async def test_the_refusal_names_a_nearby_field_so_the_agent_can_self_correct(
    settings_kratos: Settings,
) -> None:
    """Reuses OQL's did-you-mean tail; a reject is the agent's only correction channel."""
    from unittest.mock import AsyncMock, patch

    from soc_ai.so_client.elastic import ElasticClient
    from soc_ai.tools.discover import field_values

    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()):
        client = ElasticClient(settings_kratos)
    client.search = AsyncMock()  # type: ignore[method-assign]

    # NOT `source.iip`: `source` is a whitelisted PREFIX, so a typo inside it
    # is allowed and never reaches the refusal. Only a field outside every
    # prefix gets here, which is itself worth knowing about the policy.
    out = await field_values("winlog.channell", elastic=client, settings=settings_kratos)
    assert "did you mean: winlog.channel" in out["reason"]


@pytest.mark.asyncio
async def test_the_marker_namespace_guard_still_answers_silently(
    settings_kratos: Settings,
) -> None:
    """That one must NOT become a named refusal: the refusal itself would be a tell.

    Enumerating `synth.scenario_id` would list every planted scenario, so it
    answers exactly as a nonexistent field does. The whitelist refusal above is
    different — the whitelist is static and public, so there is no oracle to
    protect.
    """
    from unittest.mock import AsyncMock, patch

    from soc_ai.so_client.elastic import ElasticClient
    from soc_ai.tools.discover import field_values

    with patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()):
        client = ElasticClient(settings_kratos)
    client.search = AsyncMock()  # type: ignore[method-assign]

    out = await field_values("synth.scenario_id", elastic=client, settings=settings_kratos)
    # Compared against a REAL answer rather than a literal dict. "Answers
    # exactly as a nonexistent field does" is a claim about two shapes matching,
    # and a hardcoded expectation only tests one of them: the day the answered
    # path gained a key, the literal would have gone on passing while the two
    # diverged, and the divergence is the tell this test exists to prevent.
    client.search = AsyncMock(  # type: ignore[method-assign]
        return_value=EsSearchResult(total=0, took_ms=1, hits=[], aggregations={"vals": {}})
    )
    nonexistent = await field_values("host.name", elastic=client, settings=settings_kratos)

    assert out.keys() == nonexistent.keys()
    assert out["field"] == "synth.scenario_id"
    assert out["dataset"] is None
    assert out["values"] == nonexistent["values"] == []
    assert "error" not in out
