"""Unit tests for soc_ai.tools.get_event_raw."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.tools.get_event_raw import get_event_raw

# ---------------------------------------------------------------------------
# Helpers (mirrors the pattern in test_tools_misc.py)
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_event_raw_returns_source(settings_kratos: Settings) -> None:
    """When the event exists, get_event_raw returns its _source dict."""
    source = {
        "@timestamp": "2026-06-22T10:00:00.000Z",
        "event.dataset": "zeek.conn",
        "source.ip": "10.20.30.204",
        "destination.ip": "10.20.30.1",
        "host.name": "lab-gateway",
        "network.bytes": 512,
    }
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([_doc(source, doc_id="ev1")])])

    result = await get_event_raw("ev1", elastic=elastic, settings=settings_kratos)

    assert result == source
    # Confirm the query used the ids DSL (now nested under bool.must so the synth
    # scope can ride alongside it) and the correct index.
    body = fake_es.search.call_args.kwargs["body"]
    assert {"ids": {"values": ["ev1"]}} in body["query"]["bool"]["must"]
    assert fake_es.search.call_args.kwargs["index"] == settings_kratos.events_index_pattern


@pytest.mark.asyncio
async def test_get_event_raw_excludes_synth_docs_in_prod(settings_kratos: Settings) -> None:
    """F4 (RED before the fix): with the prod default (include_synth=False), the
    fetch must carry the synth kill-switch, so a bare ids query against
    ``logs-*`` ⊇ ``logs-synth-*`` can no longer pull a PLANTED doc in production."""
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([_doc({"a": 1}, doc_id="ev1")])])

    await get_event_raw("ev1", elastic=elastic, settings=settings_kratos)

    body = fake_es.search.call_args.kwargs["body"]
    assert {"exists": {"field": "synth.scenario_id"}} in body["query"]["bool"]["must_not"]


@pytest.mark.asyncio
async def test_get_event_raw_scenario_scope_is_not_a_blanket_exclude(
    settings_kratos: Settings,
) -> None:
    """A batch-eval scope (a scenario id) sees THAT scenario's plants and excludes
    siblings' — a scenario-scoped bool, not the prod blanket exists-exclude."""
    elastic, fake_es = _make_elastic(settings_kratos, [_hits([_doc({"a": 1}, doc_id="ev1")])])

    await get_event_raw(
        "ev1", elastic=elastic, settings=settings_kratos, include_synth="scenario-x"
    )

    must_not = fake_es.search.call_args.kwargs["body"]["query"]["bool"]["must_not"]
    assert {"exists": {"field": "synth.scenario_id"}} not in must_not
    scoped = [c for c in must_not if isinstance(c, dict) and "bool" in c]
    assert scoped, must_not
    inner = scoped[0]["bool"]["must_not"]
    assert {"term": {"synth.scenario_id": "scenario-x"}} in inner


@pytest.mark.asyncio
async def test_get_event_raw_not_found(settings_kratos: Settings) -> None:
    """When no document matches, get_event_raw returns the standard error dict."""
    elastic, _ = _make_elastic(settings_kratos, [_hits([])])

    result = await get_event_raw("missing-id", elastic=elastic, settings=settings_kratos)

    assert result == {"error": "event not found", "event_id": "missing-id"}


@pytest.mark.asyncio
async def test_get_event_raw_empty_source(settings_kratos: Settings) -> None:
    """A hit with an empty _source returns an empty dict (not an error)."""
    elastic, _ = _make_elastic(settings_kratos, [_hits([_doc({}, doc_id="ev2")])])

    result = await get_event_raw("ev2", elastic=elastic, settings=settings_kratos)

    assert result == {}


async def _tool_answer(
    settings: Settings, event_id: str, docs: list[dict[str, Any]]
) -> dict[str, Any]:
    """What the agent tool ``t_get_event_raw`` gives the model of a hunt."""
    from pydantic_ai import Agent
    from pydantic_ai.models.test import TestModel
    from soc_ai.agent.context import InvestigationContext
    from soc_ai.agent.toolset import register_read_tools

    elastic, fake_es = _make_elastic(settings, [])
    fake_es.search.side_effect = None
    fake_es.search.return_value = _hits(docs)
    ctx = InvestigationContext(settings=settings, auth=AsyncMock(), elastic=elastic)
    agent = Agent(TestModel())
    register_read_tools(agent, ctx, role="hunt")
    tool = agent._function_toolset.tools["t_get_event_raw"]
    answer: dict[str, Any] = await tool.function(event_id=event_id)  # type: ignore[call-arg, misc]
    return answer


@pytest.mark.asyncio
async def test_a_citation_of_a_raw_document_resolves(settings_kratos: Settings) -> None:
    """P8: the objective of a lead hunt names the document and the model read it."""
    from soc_ai.agent.hunt_gates import (
        _citation_resolves,
        _corroborating_results,
        _gathered_evidence_tokens,
    )

    event_id = "Yz0123456789abcdefgh"
    other = "Qq9876543210zyxwvuts"
    # A field of the document with the same name never replaces the id.
    source = {"event": {"dataset": "zeek.dns"}, "_id": other, "source": {"ip": "192.0.2.10"}}
    answer = await _tool_answer(settings_kratos, event_id, [_doc(source, doc_id=event_id)])
    results = [{"tool_name": "t_get_event_raw", "result": answer}]
    ids = _gathered_evidence_tokens(results)
    assert _citation_resolves(f"(id {event_id})", "", ids)
    assert not _citation_resolves(f"(id {other})", "", ids)
    # Telemetry corroborates, as the same document from a search does.
    assert _corroborating_results(results) == [answer]


@pytest.mark.asyncio
async def test_control_an_id_that_no_document_has_resolves_nothing(
    settings_kratos: Settings,
) -> None:
    from soc_ai.agent.hunt_gates import _citation_resolves, _gathered_evidence_tokens

    event_id = "Yz0123456789abcdefgh"
    answer = await _tool_answer(settings_kratos, event_id, [])
    assert answer["error"] == "event not found"
    ids = _gathered_evidence_tokens([{"tool_name": "t_get_event_raw", "result": answer}])
    assert not _citation_resolves(f"(id {event_id})", "", ids)


@pytest.mark.asyncio
async def test_control_the_raw_form_of_a_detector_alert_corroborates_nothing(
    settings_kratos: Settings,
) -> None:
    from soc_ai.agent.hunt_gates import _corroborating_results

    event_id = "Yz0123456789abcdefgh"
    source = {"event": {"dataset": "suricata.alert", "kind": "alert"}}
    answer = await _tool_answer(settings_kratos, event_id, [_doc(source, doc_id=event_id)])
    assert _corroborating_results([{"tool_name": "t_get_event_raw", "result": answer}]) == []
