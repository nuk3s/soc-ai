"""Tests for the Hunt Console API + the hunt agent/runner wiring.

- HuntReport pydantic schema (shape + defaults).
- build_hunt_agent produces a HuntReport (TestModel, no live LLM — mirrors
  test_agent.py's TestModel(custom_output_args=...) pattern).
- run_hunt streams hunt_started → hunt_report → done StepEvents.
- hunt_recorded_run + the HuntConsoleManager persist a complete hunt end to end.
- GET /api/v1/hunts (list) and GET /api/v1/hunts/{id} (detail) map the stored
  row + report into the frontend shape; a missing id 404s.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic_ai.models.test import TestModel
from soc_ai.agent.chat_agent import HUNT_CHAT_SYSTEM_PROMPT
from soc_ai.agent.hunt import (
    HUNT_SYSTEM_PROMPT,
    HuntFinding,
    HuntReport,
    build_hunt_agent,
    build_hunt_prompt,
)
from soc_ai.agent.orchestrator import InvestigationContext
from soc_ai.api.hunt_runner import hunt_recorded_run, run_hunt
from soc_ai.config import Settings
from soc_ai.main import create_app
from soc_ai.store import hunts as hunt_svc
from soc_ai.store.models import Hunt
from soc_ai.webui import hunt_console_manager as hcm

from tests.loop_clock import pass_time

# A valid HuntReport the TestModel emits as the agent's structured output.
FAKE_REPORT = HuntReport(
    findings=[
        HuntFinding(
            title="Beaconing to rare external IP",
            detail="10.0.0.5 → 203.0.113.9 on a fixed 60s cadence.",
            severity="high",
            hosts=["10.0.0.5"],
            citations=["es-abc"],
        )
    ],
    narrative="One host is beaconing to a rare external IP.",
    affected_hosts=["10.0.0.5"],
    mitre_techniques=["T1071.001"],
    confidence=0.7,
)


# ── Schema ───────────────────────────────────────────────────────────────────


def test_hunt_report_defaults() -> None:
    r = HuntReport(narrative="nothing notable")
    assert r.findings == []
    assert r.affected_hosts == []
    assert r.mitre_techniques == []
    assert r.recommended_actions == []
    assert r.confidence == 0.5  # sensible mid default


def test_hunt_report_confidence_bounds() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        HuntReport(narrative="x", confidence=1.5)


def test_build_hunt_prompt_followup() -> None:
    assert build_hunt_prompt("go") == "go"
    followup = build_hunt_prompt("refine", prior="prior narrative here")
    assert "Prior hunt so far" in followup
    assert "prior narrative here" in followup
    assert "refine" in followup


def test_hunt_prompt_is_inventory_first_and_teaches_correlation() -> None:
    """The hunt prompt must steer inventory-first hunting + correlation patterns."""
    p = HUNT_SYSTEM_PROMPT
    # Inventory-first: read the auto-discovered inventory before planning/querying.
    assert "READ THE INVENTORY FIRST" in p
    assert "Data available on this grid" in p
    # Absent-dataset handling: report the visibility gap instead of guessing —
    # and tag it as coverage, never as observed malicious activity.
    assert "A visibility gap is a real result" in p
    assert 'category: "visibility_gap"' in p
    assert "Absence of telemetry is NOT evidence of malicious activity." in p
    # The three correlation patterns (kill-chain, fan-out, decisive beacon/DNS C2).
    assert "Correlation patterns" in p
    assert "Kill-chain over time" in p
    assert "Fan-out around one indicator" in p
    assert "decisive C2" in p


# ── Agent wiring ─────────────────────────────────────────────────────────────


def _ctx(settings: Settings) -> InvestigationContext:
    return InvestigationContext(settings=settings, auth=AsyncMock(), elastic=AsyncMock())


def test_build_hunt_agent_emits_hunt_report(settings_kratos: Settings) -> None:
    agent = build_hunt_agent(
        TestModel(call_tools=[], custom_output_args=FAKE_REPORT),
        _ctx(settings_kratos),
        system_prompt=HUNT_SYSTEM_PROMPT.format(objective="hunt for beaconing"),
    )
    assert agent.output_type is HuntReport
    result = asyncio.run(agent.run("hunt for beaconing"))
    assert isinstance(result.output, HuntReport)
    assert result.output.findings[0].title == "Beaconing to rare external IP"


def test_hunt_online_tools_gated_by_master_toggle(settings_kratos: Settings) -> None:
    """U4: t_greynoise/t_shodan_*/t_cve_lookup are only registered on the hunt
    agent when allow_online_enrichment is on — an OFF toggle must not leave
    tools that answer 'skipped (online enrichment off)' for the model to
    waste budget on."""
    online = {"t_greynoise", "t_shodan_internetdb", "t_shodan_host", "t_cve_lookup"}
    prompt = HUNT_SYSTEM_PROMPT.format(objective="hunt for beaconing")

    assert settings_kratos.allow_online_enrichment is False  # fixture default
    agent_off = build_hunt_agent(
        TestModel(call_tools=[], custom_output_args=FAKE_REPORT),
        _ctx(settings_kratos),
        system_prompt=prompt,
    )
    names_off = set(agent_off._function_toolset.tools.keys())  # type: ignore[attr-defined]
    assert not (online & names_off), sorted(online & names_off)
    assert "t_query_events_oql" in names_off  # core read surface unaffected

    settings_on = settings_kratos.model_copy(update={"allow_online_enrichment": True})
    agent_on = build_hunt_agent(
        TestModel(call_tools=[], custom_output_args=FAKE_REPORT),
        _ctx(settings_on),
        system_prompt=prompt,
    )
    names_on = set(agent_on._function_toolset.tools.keys())  # type: ignore[attr-defined]
    assert online <= names_on, sorted(online - names_on)


def test_run_hunt_streams_report(settings_kratos: Settings) -> None:
    """The stream contract, on a hunt that made one successful grid read — the
    evidence-count gate requires >=1 for a clean report, so the stub model runs
    one real (patched-ES) OQL query before emitting its report."""
    from soc_ai.so_client.elastic import EsSearchResult

    async def _go() -> list[Any]:
        events = []
        # Patch the model builder the runner uses so no live gateway is touched.
        with (
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=TestModel(
                    call_tools=["t_query_events_oql"], custom_output_args=FAKE_REPORT
                ),
            ),
            patch(
                "soc_ai.agent.toolset.query_events_oql",
                AsyncMock(return_value=EsSearchResult(total=0, took_ms=1)),
            ),
        ):
            async for ev in run_hunt(_ctx(settings_kratos), objective="hunt for beaconing"):
                events.append(ev)
        return events

    events = asyncio.run(_go())
    kinds = [e.kind for e in events]
    assert kinds[0] == "hunt_started"
    assert "tool_result" in kinds  # the grid read really streamed
    assert "hunt_report" in kinds
    assert kinds[-1] == "done"
    report_ev = next(e for e in events if e.kind == "hunt_report")
    assert report_ev.payload["narrative"] == "One host is beaconing to a rare external IP."
    assert report_ev.payload["mitre_techniques"] == ["T1071.001"]
    done_ev = next(e for e in events if e.kind == "done")
    assert done_ev.payload["finding_count"] == 1


def _dangling_batch_response() -> Any:
    """A ModelResponse ending in an UNEXECUTED tool-call batch — the exact tail a
    budget-exhausted hunt leaves behind (pydantic-ai raises UsageLimitExceeded
    after the response lands in history but before its calls execute; prod
    batches ran ~3 calls)."""
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart

    return ModelResponse(
        parts=[
            TextPart(content="Pivoting: querying three hosts for beacon cadence."),
            ToolCallPart(tool_name="t_query_events_oql", args={"q": "a"}, tool_call_id="c1"),
            ToolCallPart(tool_name="t_query_events_oql", args={"q": "b"}, tool_call_id="c2"),
            ToolCallPart(tool_name="t_query_events_oql", args={"q": "c"}, tool_call_id="c3"),
        ]
    )


def _capturing_synth_model(narrative: str, seen: list[Any]) -> Any:
    """A FunctionModel synthesizer that records the messages it was shown and
    returns a valid HuntReport via the output tool."""
    from pydantic_ai.messages import ModelResponse, ToolCallPart
    from pydantic_ai.models.function import AgentInfo, FunctionModel

    def _fn(messages: list[Any], info: AgentInfo) -> Any:
        seen.append(list(messages))
        return ModelResponse(
            parts=[
                ToolCallPart(
                    tool_name=info.output_tools[0].name,
                    args={"narrative": narrative, "findings": [], "confidence": 0.2},
                )
            ]
        )

    return FunctionModel(_fn)


def test_run_hunt_budget_exhaustion_synthesizes_partial_report(settings_kratos: Settings) -> None:
    """When a hunt exhausts its budget mid-run, the runner synthesizes a PARTIAL
    report from what it gathered instead of erroring with nothing — running the
    REAL ``_synthesize_partial_hunt`` (no mock) against a transcript that ends in
    dangling tool calls, exactly as pydantic-ai leaves it (UsageLimitExceeded is
    raised AFTER the tool-call ModelResponse lands in history but BEFORE the
    calls execute). Pre-fix, the replay died with UserError "Cannot provide a new
    user prompt when the message history contains unprocessed tool calls" and the
    hunt errored — 4/4 prod hunts on 2026-07-08."""
    from types import SimpleNamespace

    from pydantic_ai.exceptions import UsageLimitExceeded
    from pydantic_ai.messages import (
        ModelRequest,
        ModelResponse,
        ToolCallPart,
        ToolReturnPart,
        UserPromptPart,
    )

    class _BudgetRun:
        result = None

        def __init__(self) -> None:
            self._nodes = iter(
                [
                    SimpleNamespace(
                        model_response=None,
                        request=ModelRequest(parts=[UserPromptPart(content="hunt for beaconing")]),
                    ),
                    # One EXECUTED grid read before the budget ran out — a real
                    # budget-exhausted hunt burned its budget on queries, and the
                    # evidence-count gate requires >=1 successful read for the
                    # partial report to stand clean (a zero-read partial is a
                    # blind hunt and is that gate's subject, not this test's).
                    SimpleNamespace(
                        model_response=ModelResponse(
                            parts=[
                                ToolCallPart(
                                    tool_name="t_query_events_oql",
                                    args={"q": "wide"},
                                    tool_call_id="c0",
                                )
                            ]
                        ),
                        request=None,
                    ),
                    SimpleNamespace(
                        model_response=None,
                        request=ModelRequest(
                            parts=[
                                ToolReturnPart(
                                    tool_name="t_query_events_oql",
                                    content={"total": 0, "hits": []},
                                    tool_call_id="c0",
                                )
                            ]
                        ),
                    ),
                    SimpleNamespace(model_response=_dangling_batch_response(), request=None),
                ]
            )

        async def __aenter__(self) -> _BudgetRun:
            return self

        async def __aexit__(self, *a: Any) -> bool:
            return False

        def __aiter__(self) -> _BudgetRun:
            return self

        async def __anext__(self) -> Any:
            try:
                return next(self._nodes)
            except StopIteration:
                # the batch above was never executed — the budget ran out first
                raise UsageLimitExceeded("tool_calls_limit exceeded") from None

    class _BudgetAgent:
        def iter(self, *a: Any, **k: Any) -> _BudgetRun:
            return _BudgetRun()

    seen: list[Any] = []

    async def _go() -> list[Any]:
        events = []
        with (
            patch("soc_ai.api.hunt_runner.build_hunt_agent", return_value=_BudgetAgent()),
            # The REAL _synthesize_partial_hunt runs; only the model is a double.
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=_capturing_synth_model("partial — hunt was cut short", seen),
            ),
        ):
            async for ev in run_hunt(_ctx(settings_kratos), objective="hunt for beaconing"):
                events.append(ev)
        return events

    events = asyncio.run(_go())
    kinds = [e.kind for e in events]
    # A report was produced (from real partial synthesis), NOT a bare error.
    assert "hunt_report" in kinds
    assert kinds[-1] == "done"
    assert "error" not in kinds
    report_ev = next(e for e in events if e.kind == "hunt_report")
    assert report_ev.payload["narrative"] == "partial — hunt was cut short"
    # the operator-visible note about the partial synthesis was emitted
    assert any("partial report" in str(e.payload) for e in events)
    # The synthesizer model saw the REPAIRED transcript: one synthetic
    # ToolReturnPart per dangling call, plus the model's final reasoning intact.
    assert len(seen) == 1
    flat_parts = [p for msg in seen[0] for p in msg.parts]
    synthetic = [
        p
        for p in flat_parts
        if isinstance(p, ToolReturnPart) and p.content == "not executed — hunt budget exhausted"
    ]
    assert {p.tool_call_id for p in synthetic} == {"c1", "c2", "c3"}
    assert any(
        getattr(p, "content", None) == "Pivoting: querying three hosts for beacon cadence."
        for p in flat_parts
    )


def test_synthesize_partial_hunt_trims_malformed_tail(settings_kratos: Settings) -> None:
    """Defensive path: a trailing ModelResponse the repair can't read (simulating
    message-class drift after a pydantic-ai bump) is TRIMMED off rather than
    crashing — the synthesizer still lands a partial report from the rest."""
    from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, UserPromptPart
    from soc_ai.api.hunt_runner import _synthesize_partial_hunt

    # An UN-initialized ModelResponse: isinstance passes but .parts raises.
    malformed = ModelResponse.__new__(ModelResponse)
    gathered: list[Any] = [
        ModelRequest(parts=[UserPromptPart(content="hunt for beaconing")]),
        ModelResponse(parts=[TextPart(content="queried host inventory")]),
        malformed,
    ]

    seen: list[Any] = []
    with patch(
        "soc_ai.api.hunt_runner.build_investigator_model",
        return_value=_capturing_synth_model("partial — tail trimmed", seen),
    ):
        result = asyncio.run(
            _synthesize_partial_hunt(
                _ctx(settings_kratos), objective="hunt for beaconing", gathered=gathered
            )
        )

    assert result.output.narrative == "partial — tail trimmed"
    # The malformed tail was dropped from what the model replayed; the good
    # transcript (and the caller's gathered list) survived intact.
    assert len(seen) == 1
    # identity check — dataclass __eq__ on the un-initialized instance raises
    assert all(m is not malformed for m in seen[0])
    assert gathered[-1] is malformed  # never mutated in place
    flat = [getattr(p, "content", None) for msg in seen[0] for p in msg.parts]
    assert "queried host inventory" in flat


def test_dangling_history_replay_raises_without_repair(settings_kratos: Settings) -> None:
    """Regression anchor for the pre-fix failure mode: replaying a transcript
    that ends in unprocessed tool calls DIRECTLY (no tail repair) is rejected by
    pydantic-ai with UserError — proving ``_repair_dangling_tool_calls`` is what
    saves the partial-report path, not a behavior change in the library."""
    from pydantic_ai.exceptions import UserError
    from pydantic_ai.messages import ModelRequest, UserPromptPart
    from pydantic_ai.usage import UsageLimits
    from soc_ai.agent.hunt import build_hunt_synthesizer

    synth = build_hunt_synthesizer(
        _capturing_synth_model("never reached", []), objective="hunt for beaconing"
    )
    dangling_history: list[Any] = [
        ModelRequest(parts=[UserPromptPart(content="hunt for beaconing")]),
        _dangling_batch_response(),
    ]
    with pytest.raises(UserError, match="unprocessed tool calls"):
        asyncio.run(
            synth.run(
                "Write the HuntReport now from the evidence already gathered above.",
                message_history=dangling_history,
                usage_limits=UsageLimits(request_limit=3, tool_calls_limit=0),
            )
        )


def test_run_hunt_wall_clock_timeout_synthesizes_partial_report(
    settings_kratos: Settings,
) -> None:
    """A HUNG exploration stream is bounded by ``hunt_run_timeout_s``: on the
    wall-clock backstop the runner falls through to the SAME partial-report path
    as budget exhaustion (a grounded PARTIAL report, not an empty error)."""
    from types import SimpleNamespace

    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart

    limit_s = 1234
    settings = settings_kratos.model_copy(update={"hunt_run_timeout_s": limit_s})

    class _HangingRun:
        result = None

        def __init__(self) -> None:
            # A few live steps — including one SUCCESSFUL grid read, so the
            # partial report stands clean under the evidence-count gate (the
            # "ran some queries, then the LLM hung" failure mode really did run
            # a query) — then the stream wedges.
            self._nodes = iter(
                [
                    SimpleNamespace(
                        model_response=ModelResponse(
                            parts=[
                                TextPart(content="ran a query"),
                                ToolCallPart(
                                    tool_name="t_query_events_oql",
                                    args={"q": "wide"},
                                    tool_call_id="c1",
                                ),
                            ]
                        ),
                        request=None,
                    ),
                    SimpleNamespace(
                        model_response=None,
                        request=SimpleNamespace(
                            parts=[
                                ToolReturnPart(
                                    tool_name="t_query_events_oql",
                                    content={"total": 0, "hits": []},
                                    tool_call_id="c1",
                                )
                            ]
                        ),
                    ),
                ]
            )

        async def __aenter__(self) -> _HangingRun:
            return self

        async def __aexit__(self, *a: Any) -> bool:
            return False

        def __aiter__(self) -> _HangingRun:
            return self

        async def __anext__(self) -> Any:
            try:
                return next(self._nodes)
            except StopIteration:
                pass
            pass_time(limit_s)  # the limit passes here
            # A hunt that does not obey the setting ends here, and the test fails.
            await asyncio.sleep(30)
            raise AssertionError("unreachable")  # pragma: no cover

    class _HangingAgent:
        def iter(self, *a: Any, **k: Any) -> _HangingRun:
            return _HangingRun()

    partial = HuntReport(narrative="partial — hunt timed out", findings=[], confidence=0.2)

    # The two live nodes stream first, and then the stream wedges and moves the clock
    # of the loop past the limit. A short real limit fired before the first node on a
    # busy machine. The limit is shorter than the default, so it proves the setting.

    async def _go() -> list[Any]:
        events = []
        with (
            patch("soc_ai.api.hunt_runner.build_hunt_agent", return_value=_HangingAgent()),
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=TestModel(call_tools=[]),
            ),
            patch(
                "soc_ai.api.hunt_runner._synthesize_partial_hunt",
                AsyncMock(return_value=SimpleNamespace(output=partial)),
            ),
        ):
            async for ev in run_hunt(_ctx(settings), objective="hunt for beaconing"):
                events.append(ev)
        return events

    events = asyncio.run(_go())
    kinds = [e.kind for e in events]
    # The timeout routed to partial synthesis, NOT a bare error event.
    assert "hunt_report" in kinds
    assert kinds[-1] == "done"
    assert "error" not in kinds
    report_ev = next(e for e in events if e.kind == "hunt_report")
    assert report_ev.payload["narrative"] == "partial — hunt timed out"
    assert any("partial report" in str(e.payload) for e in events)


def test_a_time_limit_at_the_end_of_a_tool_still_gives_a_partial_report(
    settings_kratos: Settings,
) -> None:
    """The limit fires while the agent graph hands over the result of a tool.

    The graph then raises ``anyio.ClosedResourceError`` and no ``TimeoutError``. The
    hunt ended with that error and lost the query that it had finished."""
    from types import SimpleNamespace

    from pydantic_ai import Agent
    from pydantic_ai.messages import ModelResponse, ToolCallPart
    from pydantic_ai.models.function import AgentInfo, FunctionModel

    calls: list[str] = []

    async def _explore(_messages: list[Any], _info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[ToolCallPart(tool_name="t_query_events_oql", args={"query": "wide"})]
        )

    agent: Any = Agent(FunctionModel(_explore), output_type=str)

    @agent.tool_plain
    async def t_query_events_oql(query: str) -> dict[str, Any]:
        calls.append(query)
        if len(calls) == 2:
            pass_time(settings_kratos.hunt_run_timeout_s)
        # A hunt with no limit ends here, so the test fails and does not hang.
        assert len(calls) < 5
        return {"total": 0, "hits": []}

    partial = HuntReport(narrative="partial report text", findings=[], confidence=0.2)

    async def _go() -> list[Any]:
        with (
            patch("soc_ai.api.hunt_runner.build_hunt_agent", return_value=agent),
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=TestModel(call_tools=[]),
            ),
            patch(
                "soc_ai.api.hunt_runner._synthesize_partial_hunt",
                AsyncMock(return_value=SimpleNamespace(output=partial)),
            ),
        ):
            return [
                ev async for ev in run_hunt(_ctx(settings_kratos), objective="hunt for beaconing")
            ]

    events = asyncio.run(_go())
    assert [e.payload for e in events if e.kind == "error"] == []
    report_ev = next(e for e in events if e.kind == "hunt_report")
    assert report_ev.payload["narrative"] == "partial report text"
    assert events[-1].payload["partial"] is True
    assert len(calls) == 2


# ── Endpoints ────────────────────────────────────────────────────────────────


def _client(settings: Settings) -> Iterator[TestClient]:
    fake_es = AsyncMock()
    fake_auth = AsyncMock()
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=fake_es),
        patch("soc_ai.main.make_auth", return_value=fake_auth),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app) as client:
            yield client


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    yield from _client(settings_kratos)


def _seed_complete_hunt(client: TestClient, *, kind: str = "chat") -> str:
    """Insert a completed hunt (with events + a report) into the client's DB."""

    async def _go() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await hunt_svc.create(
                db, objective="hunt for beaconing", started_by="admin", kind=kind
            )
            await hunt_svc.append_events(
                db,
                hunt.id,
                [
                    {"sequence": 1, "kind": "hunt_started", "payload": {"objective": "x"}},
                    {
                        "sequence": 2,
                        "kind": "tool_call",
                        "payload": {
                            "tool_name": "t_query_events_oql",
                            "args": {"query": "event.dataset:zeek.conn"},
                            "tool_call_id": "c1",
                        },
                    },
                    {
                        "sequence": 3,
                        "kind": "tool_result",
                        "payload": {
                            "tool_name": "t_query_events_oql",
                            "result": {"total": 3},
                            "tool_call_id": "c1",
                        },
                    },
                    {
                        "sequence": 4,
                        "kind": "hunt_report",
                        "payload": FAKE_REPORT.model_dump(mode="json"),
                    },
                ],
            )
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                narrative=FAKE_REPORT.narrative,
                report=FAKE_REPORT.model_dump(mode="json"),
            )
            return hunt.id

    return asyncio.run(_go())


def test_list_hunts_empty(client: TestClient) -> None:
    resp = client.get("/api/v1/hunts")
    assert resp.status_code == 200
    assert resp.json() == []


def test_finding_category_legacy_inference() -> None:
    """Reports that predate the `category` field: a coverage/visibility finding
    must never surface as a threat (it produced the dishonest "Malicious
    activity found" headline over a telemetry gap)."""
    from soc_ai.api.webui.routes_hunts import _finding_category

    # Explicit categories pass through.
    assert _finding_category({"category": "observation"}) == "observation"
    assert _finding_category({"category": "VISIBILITY_GAP"}) == "visibility_gap"
    # Unknown/missing category: gap-shaped titles infer visibility_gap …
    assert (
        _finding_category(
            {"title": "Critical Visibility Gap: No SMB, RDP, SSH, or Kerberos Telemetry"}
        )
        == "visibility_gap"
    )
    assert (
        _finding_category({"title": "No host process logging on the network"}) == "visibility_gap"
    )
    # … everything else stays a threat finding (old behavior).
    assert _finding_category({"title": "Beaconing to rare external IP"}) == "threat"


def test_list_and_get_hunt(client: TestClient) -> None:
    hunt_id = _seed_complete_hunt(client)

    resp = client.get("/api/v1/hunts")
    assert resp.status_code == 200
    rows = resp.json()
    assert len(rows) == 1
    row = rows[0]
    assert row["id"] == hunt_id
    assert row["objective"] == "hunt for beaconing"
    assert row["status"] == "complete"
    assert row["findingCount"] == 1
    assert row["affectedHosts"] == 1

    detail = client.get(f"/api/v1/hunts/{hunt_id}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["objective"] == "hunt for beaconing"
    assert body["narrative"] == FAKE_REPORT.narrative
    assert body["confidence"] == 0.7
    assert body["mitreTechniques"] == ["T1071.001"]
    assert body["affectedHosts"] == ["10.0.0.5"]
    assert body["findings"][0]["title"] == "Beaconing to rare external IP"
    assert body["findings"][0]["severity"] == "high"
    # the trace timeline is built from events (tool_call surfaces; tool_result is
    # merged into it and not a standalone row)
    groups = [s["group"] for s in body["timeline"]]
    titles = [s["title"] for s in body["timeline"]]
    assert "Tool calls" in groups  # the tool_call row
    assert "Objective" in groups  # the hunt_started row
    assert "Findings" in groups  # the hunt_report row
    # the tool_result merged into its tool_call: the row shows the outcome.
    # W10: the search names what it looked for and what it found.
    assert "Searched for zeek.conn events: 3 events" in titles
    # tool_result is not a standalone timeline row
    assert all(s["id"] != "h3" for s in body["timeline"])


def _seed_hunt_with_tool(client: TestClient, tool_name: str, result: dict[str, Any]) -> str:
    """Insert a complete hunt whose one step is ``tool_name`` returning ``result``."""

    async def _go() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective="run an analytic", started_by="admin")
            await hunt_svc.append_events(
                db,
                hunt.id,
                [
                    {
                        "sequence": 1,
                        "kind": "tool_call",
                        "payload": {
                            "tool_name": tool_name,
                            "args": {"analytic_id": "model-logon-chain", "window_days": 30},
                            "tool_call_id": "c1",
                        },
                    },
                    {
                        "sequence": 2,
                        "kind": "tool_result",
                        "payload": {"tool_name": tool_name, "result": result, "tool_call_id": "c1"},
                    },
                ],
            )
            await hunt_svc.finalize(db, hunt.id, status="complete", narrative="seeded")
            return hunt.id

    return asyncio.run(_go())


def _tool_row(client: TestClient, hunt_id: str) -> dict[str, Any]:
    body = client.get(f"/api/v1/hunts/{hunt_id}").json()
    rows = [s for s in body["timeline"] if s["group"] == "Tool calls"]
    assert len(rows) == 1
    return rows[0]


def test_a_failed_analytic_run_shows_its_reason_on_the_step(client: TestClient) -> None:
    """The analytic tool answers could_not_run with the analytic's own status
    beside the error. The expanded step read "result: live", so the operator
    never saw why the call failed. The reason now leads the detail."""
    reason = (
        "spec 'model-logon-chain' uses the 'model' evaluator; it is run by "
        "`soc-ai priors`, not by a catalog sweep"
    )
    hunt_id = _seed_hunt_with_tool(
        client,
        "t_run_analytic",
        {
            "analytic": "model-logon-chain",
            "status": "live",
            "error": "could_not_run",
            "detail": reason,
            "provenance": "live",
        },
    )
    row = _tool_row(client, hunt_id)
    lines = row["detail"].splitlines()
    assert lines[0] == "failed: could_not_run"
    assert lines[1] == f"reason: {reason}"
    assert "result: live" not in row["detail"]
    assert "could_not_run" in row["title"]


def test_an_unknown_analytic_shows_the_hint_as_its_reason(client: TestClient) -> None:
    hunt_id = _seed_hunt_with_tool(
        client,
        "t_run_analytic",
        {
            "error": "unknown_analytic",
            "hint": "This analytic is not live or in shadow. Choose one from the list.",
            "available": ["a: A"],
        },
    )
    detail = _tool_row(client, hunt_id)["detail"]
    assert detail.splitlines()[:2] == [
        "failed: unknown_analytic",
        "reason: This analytic is not live or in shadow. Choose one from the list.",
    ]
    # The hint is the reason, so it is not said a second time below the query.
    assert detail.count("Choose one from the list") == 1


def test_a_successful_analytic_run_keeps_its_result_line(client: TestClient) -> None:
    """Negative control: a call with no error keeps the result headline."""
    hunt_id = _seed_hunt_with_tool(
        client,
        "t_run_analytic",
        {"analytic": "a", "status": "live", "matched_docs": 0, "candidates": []},
    )
    detail = _tool_row(client, hunt_id)["detail"]
    assert detail.splitlines()[0] == "result: live"
    assert "failed" not in detail
    assert "reason:" not in detail


def _seed_hunt_with_report(client: TestClient, report: dict[str, Any], **create: Any) -> str:
    """Insert a complete hunt carrying exactly ``report``, as stored."""

    async def _go() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await hunt_svc.create(
                db, objective=create.pop("objective", "hunt for beaconing"), **create
            )
            await hunt_svc.finalize(
                db, hunt.id, status="complete", narrative="seeded", report=report
            )
            return hunt.id

    return asyncio.run(_go())


def test_the_bell_names_the_threat_findings_it_counts(client: TestClient) -> None:
    """The bell read "Hunt finished, 3 findings" for a hunt whose page read "4
    findings": 3 threat findings and 1 observation. The notice now says what it
    counts."""
    hunt_id = _seed_hunt_with_report(
        client,
        {
            "findings": [
                {"title": "beacon one", "category": "threat"},
                {"title": "beacon two", "category": "threat"},
                {"title": "beacon three", "category": "threat"},
                {"title": "a new admin tool on one host", "category": "observation"},
            ]
        },
        objective="sweep for beacons",
        started_by="admin",
    )
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    title = notices[f"hunt-done:{hunt_id}"]["title"]
    assert title == "Hunt finished, 3 threat findings: sweep for beacons"
    page = client.get(f"/api/v1/hunts/{hunt_id}").json()
    # The page counts every finding. The notice names the threat ones.
    assert len(page["findings"]) == 4
    assert sum(1 for f in page["findings"] if f["category"] == "threat") == 3


def test_a_notice_from_before_the_threat_count_says_findings(client: TestClient) -> None:
    """Negative control: a row with no threat count names all its findings."""
    hunt_id = _seed_hunt_with_report(
        client,
        {"findings": [{"title": "a", "category": "threat"}, {"title": "b", "category": "threat"}]},
        objective="old sweep",
        started_by="admin",
    )

    async def _clear() -> None:
        async with client.app.state.db_sessionmaker() as db:
            row = await db.get(Hunt, hunt_id)
            assert row is not None
            row.threat_findings_count = None
            await db.commit()

    asyncio.run(_clear())
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    assert notices[f"hunt-done:{hunt_id}"]["title"] == "Hunt finished, 2 findings: old sweep"


# A 180 character objective on one line. The bell cut the objective at 80
# characters in the middle of a word, with no mark of the cut.
_OBJECTIVE_180 = (
    "Hunt for internal hosts that beacon to rare external addresses on a fixed "
    "cadence, name each destination, and state the interval and the jitter of "
    "every beacon in this hunt window."
)


def test_the_bell_names_the_hunt_by_its_whole_objective(client: TestClient) -> None:
    assert len(_OBJECTIVE_180) == 180
    hunt_id = _seed_hunt_with_report(
        client,
        {"findings": [{"title": "beacon one", "category": "threat"}]},
        objective=_OBJECTIVE_180,
        started_by="admin",
    )
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    title = notices[f"hunt-done:{hunt_id}"]["title"]
    assert title == f"Hunt finished, 1 threat finding: {_OBJECTIVE_180}"
    assert not title.endswith("…")


def test_the_bell_names_a_lead_hunt_by_its_head_sentence(client: TestClient) -> None:
    """A lead objective is a head sentence over a list. The notice takes the
    head sentence whole and leaves the list on the hunt page."""
    head = (
        "[lead 7] Investigate 192.0.2.10. The lead formed from a new destination "
        "and off hours and a collapsed rate."
    )
    objective = head + "\nObservations:\n- first connection to 198.51.100.4\n- active at 03:00"
    hunt_id = _seed_hunt_with_report(
        client,
        {"findings": [{"title": "a gap", "category": "visibility_gap"}]},
        objective=objective,
        started_by="admin",
    )
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    title = notices[f"hunt-done:{hunt_id}"]["title"]
    # The head sentence reads as a plain title (operator 3.1, K3). The list
    # under it stays on the hunt page.
    assert title == "Hunt finished: no answer. Lead 7 hunt: 192.0.2.10"
    assert "Observations" not in title
    assert "[lead" not in title


def test_the_objective_headline_never_cuts_a_line() -> None:
    """The owner banned the ellipsis cut on 2026-10-07. A long line stays whole."""
    from soc_ai.api.webui.routes_hunts import objective_headline

    assert objective_headline("sweep for beacons") == "sweep for beacons"
    assert objective_headline(_OBJECTIVE_180) == _OBJECTIVE_180
    long_line = " ".join([_OBJECTIVE_180] * 4)
    assert len(long_line) > 500
    assert objective_headline(long_line) == long_line
    # Negative control: the head line still ends at the first line break.
    assert objective_headline(f"{long_line}\nsecond line") == long_line


def test_the_objective_step_holds_the_whole_objective(client: TestClient) -> None:
    """The Objective step cut a lead objective at 400 characters."""
    objective = "\n".join(
        [
            "[lead 9] Investigate 192.0.2.20. The lead formed from a collapsed rate.",
            "Observations:",
            *[f"- the rate on day {i} is 0 per hour, the median is 85" for i in range(12)],
            "Decide whether these observations together describe malicious activity.",
        ]
    )
    assert len(objective) > 400

    async def _go() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(db, objective=objective, started_by="admin")
            await hunt_svc.append_events(
                db,
                hunt.id,
                [{"sequence": 1, "kind": "hunt_started", "payload": {"objective": objective}}],
            )
            await hunt_svc.finalize(db, hunt.id, status="complete", narrative="seeded")
            return hunt.id

    hunt_id = asyncio.run(_go())
    steps = client.get(f"/api/v1/hunts/{hunt_id}").json()["timeline"]
    (step,) = [s for s in steps if s["group"] == "Objective"]
    assert step["title"] == "Lead 9 hunt: 192.0.2.20"
    assert step["detail"] == objective


def test_a_report_with_no_confidence_reads_null_on_the_detail_as_on_the_list(
    client: TestClient,
) -> None:
    """``spec_report`` omits ``confidence`` on purpose: a predicate matched or
    it did not, and a number there would be invented. The list preserved that
    absence and the detail coerced it to 0.0, so the page had to infer "no
    model ran" from the actor instead of reading it off the field."""
    hunt_id = _seed_hunt_with_report(
        client,
        {"narrative": "seeded", "findings": [], "affected_hosts": []},
        started_by="hunt-catalog",
        kind="triggered",
    )
    assert client.get(f"/api/v1/hunts/{hunt_id}").json()["confidence"] is None
    # A catalog run is off the default list, so the list read names its kind.
    rows = client.get("/api/v1/hunts", params={"kind": "triggered"}).json()
    assert rows[0]["confidence"] is None


def test_a_model_verdict_of_zero_confidence_is_still_zero_not_null(client: TestClient) -> None:
    """The negative control: 0.0 is a measurement. A hunt the model scored at
    zero must keep its number on both surfaces, or hiding the dial on null
    would swallow exactly the run that earned one."""
    hunt_id = _seed_hunt_with_report(
        client,
        {"narrative": "seeded", "findings": [], "affected_hosts": [], "confidence": 0.0},
        started_by="admin",
    )
    assert client.get(f"/api/v1/hunts/{hunt_id}").json()["confidence"] == 0.0
    assert client.get("/api/v1/hunts").json()[0]["confidence"] == 0.0


def test_get_hunt_not_found(client: TestClient) -> None:
    resp = client.get("/api/v1/hunts/does-not-exist")
    assert resp.status_code == 404


def _set_created_at(client: TestClient, hunt_id: str, when: datetime) -> None:
    """Pin a seeded hunt's created_at (server_default=now() at insert)."""

    async def _go() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            row = await db.get(Hunt, hunt_id)
            assert row is not None
            row.created_at = when
            await db.commit()

    asyncio.run(_go())


def test_list_hunts_since_until_filters(client: TestClient) -> None:
    """``since``/``until`` bound created_at inclusively on both ends; a tz-aware
    bound is normalized to the store's naive UTC; no params = original behavior."""
    early = _seed_complete_hunt(client)
    late = _seed_complete_hunt(client)
    _set_created_at(client, early, datetime(2026, 7, 1, 10, 0, 0))
    _set_created_at(client, late, datetime(2026, 7, 3, 10, 0, 0))

    # no params → default behavior unchanged (both rows, newest first)
    rows = client.get("/api/v1/hunts").json()
    assert [r["id"] for r in rows] == [late, early]

    # since alone (inclusive lower bound)
    rows = client.get("/api/v1/hunts", params={"since": "2026-07-02T00:00:00"}).json()
    assert [r["id"] for r in rows] == [late]

    # until alone (inclusive upper bound)
    rows = client.get("/api/v1/hunts", params={"until": "2026-07-02T00:00:00"}).json()
    assert [r["id"] for r in rows] == [early]

    # both bounds — window around the early row only
    rows = client.get(
        "/api/v1/hunts",
        params={"since": "2026-07-01T00:00:00", "until": "2026-07-02T00:00:00"},
    ).json()
    assert [r["id"] for r in rows] == [early]

    # edges landing exactly ON a row keep it — both ends inclusive
    rows = client.get(
        "/api/v1/hunts",
        params={"since": "2026-07-01T10:00:00", "until": "2026-07-01T10:00:00"},
    ).json()
    assert [r["id"] for r in rows] == [early]

    # tz-aware bounds are converted to naive UTC before comparing: 12:00+03:00
    # is 09:00 UTC, so the late row (10:00 UTC that day) is included …
    rows = client.get("/api/v1/hunts", params={"since": "2026-07-03T12:00:00+03:00"}).json()
    assert [r["id"] for r in rows] == [late]
    # … and a Z-suffixed bound works too
    rows = client.get("/api/v1/hunts", params={"since": "2026-07-02T00:00:00Z"}).json()
    assert [r["id"] for r in rows] == [late]


def test_list_hunts_kind_filter(client: TestClient) -> None:
    """``kind`` narrows to chat | scheduled | triggered. An unknown value is
    ignored (no filter), the same treatment an unknown ``status`` gets.

    No param lists every run, catalog runs included (W13): the bell was the
    only path to a catalog run before."""
    chat = _seed_complete_hunt(client)
    triggered = _seed_complete_hunt(client, kind="triggered")
    scheduled = _seed_complete_hunt(client, kind="scheduled")

    # no param → every run
    rows = client.get("/api/v1/hunts").json()
    assert {r["id"] for r in rows} == {chat, scheduled, triggered}
    # "catalog" is the type the filter names. It reaches the triggered rows.
    rows = client.get("/api/v1/hunts", params={"kind": "catalog"}).json()
    assert [r["id"] for r in rows] == [triggered]
    assert rows[0]["starter"] == "catalog"

    rows = client.get("/api/v1/hunts", params={"kind": "triggered"}).json()
    assert [r["id"] for r in rows] == [triggered]
    assert rows[0]["kind"] == "triggered"
    rows = client.get("/api/v1/hunts", params={"kind": "scheduled"}).json()
    assert [r["id"] for r in rows] == [scheduled]
    rows = client.get("/api/v1/hunts", params={"kind": "chat"}).json()
    assert [r["id"] for r in rows] == [chat]

    # unknown kind → no kind filter, exactly as an unknown status is treated.
    rows = client.get("/api/v1/hunts", params={"kind": "bogus"}).json()
    assert {r["id"] for r in rows} == {chat, scheduled, triggered}
    rows = client.get("/api/v1/hunts", params={"kind": "bogus", "status": "nonsense"}).json()
    assert {r["id"] for r in rows} == {chat, scheduled, triggered}

    # kind combines with status
    rows = client.get("/api/v1/hunts", params={"kind": "triggered", "status": "complete"}).json()
    assert [r["id"] for r in rows] == [triggered]
    rows = client.get("/api/v1/hunts", params={"kind": "triggered", "status": "running"}).json()
    assert rows == []


def test_a_catalog_run_is_in_the_list_and_out_of_the_counts(client: TestClient) -> None:
    """W13: the list holds every run, with the catalog type on the row. The
    subtitle counts agent runs, so a catalog gap does not count as a finding.
    """
    chat = _seed_complete_hunt(client)
    triggered = _seed_complete_hunt(client, kind="triggered")

    rows = {r["id"]: r for r in client.get("/api/v1/hunts").json()}
    assert set(rows) == {chat, triggered}
    assert rows[triggered]["starter"] == "catalog"
    # Negative control: an agent run keeps its own starter.
    assert rows[chat]["starter"] == "analyst"

    labels = {s["label"]: s["value"] for s in client.get("/api/v1/hunts/stats").json()}
    assert labels["Hunts"] == "1"
    assert labels["Findings"] == "1"


def test_list_hunts_invalid_datetime_is_422(client: TestClient) -> None:
    assert client.get("/api/v1/hunts", params={"since": "not-a-datetime"}).status_code == 422
    assert client.get("/api/v1/hunts", params={"until": "yesterday-ish"}).status_code == 422


def test_hunt_stats(client: TestClient) -> None:
    _seed_complete_hunt(client)
    resp = client.get("/api/v1/hunts/stats")
    assert resp.status_code == 200
    stats = resp.json()
    labels = {s["label"]: s["value"] for s in stats}
    assert labels["Hunts"] == "1"
    assert labels["Findings"] == "1"
    assert labels["In progress"] == "0"


def _read_hunt(settings: Settings, hunt_id: str) -> dict[str, Any] | None:
    """Read a hunt via an independent engine on the same DB file (sync helper).

    Mirrors test_investigate_tee._read_investigation — the background drainer runs
    on the TestClient's own event loop, so we can't await it from here; instead we
    open a second engine against the same sqlite file and read the persisted row.
    """
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

    async def _go() -> dict[str, Any] | None:
        engine = make_engine(settings)
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            got = await hunt_svc.get_with_events(db, hunt_id)
        await engine.dispose()
        if got is None:
            return None
        row, events = got
        return {
            "status": row.status,
            "narrative": row.narrative,
            "report": row.report,
            "kinds": [e.kind for e in events],
        }

    return asyncio.run(_go())


def test_start_hunt_chat_persists_via_manager(
    client: TestClient, settings_kratos: Settings
) -> None:
    """POST /hunts/chat starts a background hunt that lands a complete row.

    Patches the model builder the hunt runner uses (and the ES call under the
    query tool — a COMPLETE hunt requires at least one successful grid read
    under the evidence-count gate) so the whole background flow runs offline;
    then polls the persisted row (via an independent engine) until the
    background drainer finalizes it.
    """
    import time

    from soc_ai.so_client.elastic import EsSearchResult

    with (
        patch(
            "soc_ai.api.hunt_runner.build_investigator_model",
            return_value=TestModel(
                call_tools=["t_query_events_oql"], custom_output_args=FAKE_REPORT
            ),
        ),
        patch(
            "soc_ai.agent.toolset.query_events_oql",
            AsyncMock(return_value=EsSearchResult(total=0, took_ms=1)),
        ),
    ):
        resp = client.post("/api/v1/hunts/chat", json={"objective": "hunt for beaconing"})
        assert resp.status_code == 200
        hunt_id = resp.json()["hunt_id"]

        out: dict[str, Any] | None = None
        for _ in range(300):  # up to ~30s on a loaded runner
            out = _read_hunt(settings_kratos, hunt_id)
            if out is not None and out["status"] in ("complete", "error"):
                break
            time.sleep(0.1)

    assert out is not None
    assert out["status"] == "complete"
    assert out["narrative"] == FAKE_REPORT.narrative
    assert out["report"]["confidence"] == 0.7
    assert "hunt_report" in out["kinds"]
    assert "hunt_started" in out["kinds"]


def test_start_hunt_chat_rejects_empty_objective(client: TestClient) -> None:
    resp = client.post("/api/v1/hunts/chat", json={"objective": ""})
    assert resp.status_code == 422  # min_length=1 validation


def test_hunt_console_manager_caps_concurrent_hunts() -> None:
    """HuntConsoleManager.start() returns None once its shared concurrency ceiling
    is reached, so a rapid-fire burst of POST /hunts/chat (or a large bulk re-hunt
    / schedule storm) can't put unbounded simultaneous hunts on the single model
    route — the documented 7-concurrent-hunts incident. Slots free up as hunts
    finish, and every start()-driven path (ad-hoc, bulk, scheduled) shares it."""
    from unittest.mock import MagicMock

    from soc_ai.webui import hunt_console_manager as hcm

    async def _go() -> None:
        # An asyncio.Event held OPEN keeps each background drain task in flight so
        # the manager's in-flight count stays at the ceiling for the test.
        block = asyncio.Event()
        counter = {"n": 0}

        def _fake_run(_state: Any, **_kw: Any) -> Any:
            counter["n"] += 1
            hid = f"h{counter['n']}"

            async def _gen() -> Any:
                yield "hunt_created", {"hunt_id": hid}
                await block.wait()  # hold the drain open until released

            return _gen()

        mgr = hcm.HuntConsoleManager()
        with (
            patch.object(hcm, "hunt_recorded_run", _fake_run),
            patch.object(hcm, "ctx_from_state", lambda _s: MagicMock()),
        ):
            n_attempts = 12  # more than any sane ceiling
            results = [
                await mgr.start(MagicMock(), objective="o", started_by="t")
                for _ in range(n_attempts)
            ]
            started = [r for r in results if r is not None]
            # An unguarded manager starts ALL of them; the guard must bound it.
            assert 0 < len(started) < n_attempts
            # ...and the bound is exactly the shared ceiling.
            assert len(started) == hcm._MAX_CONCURRENT_HUNTS
            # Rejections come AFTER the ceiling (deferral, not a random scramble).
            assert results[: len(started)] == started
            assert all(r is None for r in results[len(started) :])

            # Release the in-flight hunts; their tasks finish and free their slots.
            block.set()
            await asyncio.gather(*list(mgr._tasks.values()))
            for _ in range(5):
                await asyncio.sleep(0)  # flush done-callbacks (slot cleanup)
            assert not mgr._tasks
            # A slot is available again → a fresh start succeeds.
            assert await mgr.start(MagicMock(), objective="o", started_by="t") is not None
            await asyncio.gather(*list(mgr._tasks.values()))

    asyncio.run(_go())


def test_stream_hunt_chat_refuses_at_concurrency_ceiling(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POST /hunts/chat/stream counts against the SAME ceiling as every other
    start path. It used to drive hunt_recorded_run directly, so N concurrent
    streams put N hunts on the model route no matter how full the manager was —
    the incident the ceiling exists for, reachable from the API/CLI surface."""

    async def _no_events(*_a: Any, **_kw: Any) -> Any:
        return
        yield  # pragma: no cover - makes this an async generator

    monkeypatch.setattr(hcm, "_MAX_CONCURRENT_HUNTS", 0)
    with patch("soc_ai.api.hunt_runner.run_hunt", _no_events):
        resp = client.post("/api/v1/hunts/chat/stream", json={"objective": "hunt for beaconing"})
    assert resp.status_code == 503
    assert resp.json()["detail"]["reason"] == "could_not_start"


def test_stream_hunt_chat_is_cancellable_from_the_console() -> None:
    """A streamed hunt is registered with the HuntConsoleManager like a polled
    one, so POST /hunts/{id}/cancel finds it (instead of 404 no_live_hunt), the
    run is told it was an operator cancel, and the live stream ends."""
    from types import SimpleNamespace

    from soc_ai.api.webui import routes_hunts

    async def _go() -> None:
        block = asyncio.Event()
        seen: dict[str, Any] = {}

        def _fake_run(_state: Any, **kw: Any) -> Any:
            seen.update(kw)

            async def _gen() -> Any:
                yield "hunt_created", {"hunt_id": "h1"}
                yield "hunt_started", {"sequence": 1}
                await block.wait()  # hold the run open until cancelled

            return _gen()

        state = SimpleNamespace()
        request = SimpleNamespace(app=SimpleNamespace(state=state), headers={})
        with (
            patch.object(hcm, "hunt_recorded_run", _fake_run),
            patch.object(hcm, "ctx_from_state", lambda _s: MagicMock()),
            patch.object(routes_hunts, "identify_caller", AsyncMock(return_value="tester")),
        ):
            resp = await routes_hunts.stream_hunt_chat(
                request, routes_hunts.HuntChatIn(objective="hunt for beaconing")
            )
            events = resp.body_iterator
            first = await anext(events)
            assert first["event"] == "hunt_created"
            assert '"h1"' in first["data"]
            second = await anext(events)
            assert second["event"] == "hunt_started"

            mgr = hcm.get_manager(state)
            assert mgr.cancel("h1") is True
            # The run learns it was an EXPLICIT cancel (recorded as 'cancelled',
            # not 'error'), and the live stream closes instead of hanging.
            assert seen["cancel_token"].requested is True
            with pytest.raises(StopAsyncIteration):
                await anext(events)
            for _ in range(5):
                await asyncio.sleep(0)  # flush done-callbacks (slot cleanup)
            assert "h1" not in mgr._tasks
            assert mgr.cancel("h1") is False

    asyncio.run(_go())


def test_run_hunt_chat_turn_error_content_is_scrubbed_before_persisting() -> None:
    """F75: identical to the investigation-chat catch-all (chat_manager.py) —
    the raised exception's message is stringified straight into the persisted
    error content. A verbose provider/gateway error body echoing a credential
    must be scrubbed, not stored/rendered verbatim."""
    from unittest.mock import MagicMock

    from soc_ai.webui import hunt_console_manager as hcm

    hunt = MagicMock()
    hunt.id = "hunt-secret"
    hunt.objective = "hunt for beaconing"
    hunt.narrative = "nothing yet"
    hunt.report = {}

    finish_mock = AsyncMock()

    db = AsyncMock()
    db_cm = MagicMock()
    db_cm.__aenter__ = AsyncMock(return_value=db)
    db_cm.__aexit__ = AsyncMock(return_value=False)

    settings = MagicMock()
    settings.soc_ai_demo = False
    settings.analyst_cloud_redaction = False
    settings.hunt_chat_turn_timeout_s = 180

    state = MagicMock()
    state.settings = settings
    state.db_sessionmaker = MagicMock(return_value=db_cm)

    _get_with_events = AsyncMock(return_value=(hunt, []))
    _history = AsyncMock(return_value=[("user", "which host?")])

    secret_token = "sk-live-abc123SECRET"  # pragma: allowlist secret

    with (
        patch.object(hcm.hunt_svc, "get_with_events", _get_with_events),
        patch.object(hcm.hunt_svc, "chat_history_for_agent", _history),
        patch.object(hcm.hunt_svc, "finish_chat_assistant", finish_mock),
        # The turn now runs through the shared engine, so the agent/model builders
        # live in chat_turn — patch them there, not on the (un-forked) manager.
        patch("soc_ai.webui.chat_turn.build_chat_agent") as mock_build,
        patch("soc_ai.webui.chat_turn.build_investigator_model", MagicMock()),
        patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
    ):
        agent_mock = MagicMock()
        agent_mock.run = AsyncMock(
            side_effect=RuntimeError(f"gateway 401: Authorization: Bearer {secret_token}")
        )
        mock_build.return_value = agent_mock

        asyncio.run(hcm._run_turn(state, "hunt-secret", 42))

    finish_mock.assert_called_once()
    content = finish_mock.call_args.kwargs.get("content", "")
    assert secret_token not in content
    assert finish_mock.call_args.kwargs.get("status") == "error"


def test_delete_hunt_removes_row_and_events(client: TestClient, settings_kratos: Settings) -> None:
    """DELETE /hunts/{id} removes a completed hunt and its events; a re-list is empty."""
    hunt_id = _seed_complete_hunt(client)
    # sanity: it's listed
    assert any(r["id"] == hunt_id for r in client.get("/api/v1/hunts").json())

    resp = client.delete(f"/api/v1/hunts/{hunt_id}")
    assert resp.status_code == 200
    assert resp.json() == {"deleted": True}

    # gone from the list AND the detail 404s
    assert all(r["id"] != hunt_id for r in client.get("/api/v1/hunts").json())
    assert client.get(f"/api/v1/hunts/{hunt_id}").status_code == 404


def test_delete_hunt_not_found(client: TestClient) -> None:
    assert client.delete("/api/v1/hunts/does-not-exist").status_code == 404


def test_delete_running_hunt_conflicts(client: TestClient) -> None:
    """A still-running hunt refuses to delete (409) — cancel it first."""

    async def _seed_running() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective="live hunt", started_by="admin")
            return hunt.id  # status defaults to "running", never finalized

    hunt_id = asyncio.run(_seed_running())
    resp = client.delete(f"/api/v1/hunts/{hunt_id}")
    assert resp.status_code == 409
    # still present (not deleted)
    assert client.get(f"/api/v1/hunts/{hunt_id}").status_code == 200


# ── Chat about this hunt (read-only follow-up) ───────────────────────────────


def test_hunt_chat_thread_empty_and_404(client: TestClient) -> None:
    hunt_id = _seed_complete_hunt(client)
    # a completed hunt with no chat yet → empty, not pending, no live progress
    body = client.get(f"/api/v1/hunts/{hunt_id}/chat").json()
    assert body == {"messages": [], "pending": False, "progress_tools": []}
    # unknown hunt → 404
    assert client.get("/api/v1/hunts/nope/chat").status_code == 404


def test_hunt_chat_rejects_running_hunt(client: TestClient) -> None:
    async def _seed_running() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective="live", started_by="admin")
            return hunt.id

    hunt_id = asyncio.run(_seed_running())
    resp = client.post(f"/api/v1/hunts/{hunt_id}/chat", json={"message": "what did you find?"})
    assert resp.status_code == 409


def test_hunt_chat_rejects_second_turn_while_pending(client: TestClient) -> None:
    """A 2nd POST while a prior turn's assistant is still pending → 409 chat_busy,
    so we never orphan a duplicate pending assistant row."""
    hunt_id = _seed_complete_hunt(client)

    async def _seed_pending() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            await hunt_svc.add_chat_user_message(db, hunt_id, "first question")
            await hunt_svc.create_pending_chat_assistant(db, hunt_id)

    asyncio.run(_seed_pending())
    resp = client.post(f"/api/v1/hunts/{hunt_id}/chat", json={"message": "second"})
    assert resp.status_code == 409
    assert resp.json()["detail"]["reason"] == "chat_busy"


def test_hunt_chat_rejects_empty_message(client: TestClient) -> None:
    hunt_id = _seed_complete_hunt(client)
    # min_length=1 → 422 pydantic validation
    assert client.post(f"/api/v1/hunts/{hunt_id}/chat", json={"message": ""}).status_code == 422


def _read_hunt_chat(settings: Settings, hunt_id: str) -> list[dict[str, Any]]:
    """Read the persisted hunt chat thread via an independent engine on the same DB."""
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

    async def _go() -> list[dict[str, Any]]:
        engine = make_engine(settings)
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        async with maker() as db:
            msgs = await hunt_svc.list_chat_messages(db, hunt_id)
        await engine.dispose()
        return [{"kind": m.kind, "payload": dict(m.payload or {})} for m in msgs]

    return asyncio.run(_go())


def test_hunt_chat_message_runs_a_turn_and_round_trips(
    client: TestClient, settings_kratos: Settings
) -> None:
    """POST a follow-up on a completed hunt → the background turn lands a done
    assistant answer (mocked model, no live gateway); GET returns the thread."""
    import time

    hunt_id = _seed_complete_hunt(client)

    with patch(
        # The turn runs through the shared engine now — the model builder lives
        # in chat_turn. The answer's IP (203.0.113.9) is in the seeded report, so
        # the newly-inherited grounding check leaves it uncaveated.
        "soc_ai.webui.chat_turn.build_investigator_model",
        return_value=TestModel(
            call_tools=[], custom_output_text="The rare beacon was to 203.0.113.9."
        ),
    ):
        resp = client.post(
            f"/api/v1/hunts/{hunt_id}/chat",
            json={"message": "which host was beaconing?"},
        )
        assert resp.status_code == 200
        thread = resp.json()
        # the user turn is present immediately; the assistant turn is pending
        assert thread["messages"][0] == {
            "role": "user",
            "text": "which host was beaconing?",
            "tools": None,
            "actions": None,
            # A user turn holds no read link (dogfood 2026-12-15, 49007bce).
            "consoleHref": None,
            "failedTools": None,
            "rejectedTools": None,
        }
        assert thread["pending"] is True

        # poll the persisted thread until the assistant row flips to done
        done: dict[str, Any] | None = None
        for _ in range(300):  # up to ~30s on a loaded runner
            rows = _read_hunt_chat(settings_kratos, hunt_id)
            assistant = [r for r in rows if r["kind"] == "chat_assistant"]
            if assistant and assistant[-1]["payload"].get("status") == "done":
                done = assistant[-1]
                break
            time.sleep(0.1)

    assert done is not None
    assert done["payload"]["content"] == "The rare beacon was to 203.0.113.9."

    # GET now returns both turns, not pending
    final = client.get(f"/api/v1/hunts/{hunt_id}/chat").json()
    assert final["pending"] is False
    roles = [m["role"] for m in final["messages"]]
    assert roles == ["user", "assistant"]
    assert final["messages"][1]["text"] == "The rare beacon was to 203.0.113.9."
    # the chat thread must NOT leak into the hunt's execution timeline
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert all("chat" not in (s.get("group", "").lower()) for s in detail["timeline"])
    tl_titles = " ".join(s["title"] for s in detail["timeline"])
    assert "which host was beaconing" not in tl_titles


# ── the hunt follow-up chat runs on the SHARED turn engine (un-fork) ─────────
#
# hunt-chat-fork-persists: the hunt chat used to COPY the turn body out of
# chat_manager, so it silently missed the live tool progress, grounding check,
# regrounding loop and fabricated-citation gate the other chats got. It is now a
# client of soc_ai.webui.chat_turn like every other chat shape. These pin that.


def test_hunt_chat_spec_builds_the_hunt_shape(client: TestClient) -> None:
    """The manager's whole job: a ``ChatTurnSpec`` the shared engine can run —
    the hunt-shaped half and nothing more. If this ever needs turn logic copied
    back in, the engine is missing a seam and the fork is creeping back."""
    from tests.test_general_chat_api import _state

    hunt_id = _seed_complete_hunt(client)
    state = _state(client)

    async def _go() -> Any:
        async with state.db_sessionmaker() as db:
            await hunt_svc.add_chat_user_message(db, hunt_id, "older question")
            older = await hunt_svc.create_pending_chat_assistant(db, hunt_id)
            await hunt_svc.finish_chat_assistant(db, older.id, content="older answer")
            await hunt_svc.add_chat_user_message(db, hunt_id, "which host was worst?")
            row = await hunt_svc.create_pending_chat_assistant(db, hunt_id)
        spec = hcm._hunt_chat_spec(state, hunt_id, row.id)
        return spec, await spec.prepare()

    spec, inputs = asyncio.run(_go())
    assert spec.label == f"hunt={hunt_id}"
    # A hunt follow-up gets its OWN (minutes-long) budget, not the chat's seconds.
    assert spec.timeout_s == state.settings.hunt_chat_turn_timeout_s
    assert spec.set_progress is not None  # live tool progress is wired
    assert inputs is not None
    # Its own prompt: the investigation prompt named ONE alert and a
    # propose_verdict tool that this chat never had.
    assert inputs.system_prompt is HUNT_CHAT_SYSTEM_PROMPT
    # A hunt follow-up slices telemetry, it does not pivot from an alert.
    assert inputs.oql_flavor == "hunt"
    assert inputs.question == "which host was worst?"
    assert inputs.prior == [("user", "older question"), ("assistant", "older answer")]
    # There is no verdict and no hunt proposal on a hunt follow-up: the
    # engine's default chat agent is right. A turn with no caller has no chat
    # action either; with a caller the engine adds them (ChatActions).
    assert inputs.build_agent is None
    assert inputs.finalize_meta is None
    assert inputs.actions is None
    # The seed anchors on what the hunt concluded.
    assert "hunt for beaconing" in inputs.seed_context


def test_hunt_chat_ungrounded_answer_now_gets_redacted(
    client: TestClient, settings_kratos: Settings
) -> None:
    """The payoff of the un-fork: an answer asserting a host/domain absent from
    the hunt's evidence comes back with that specific mechanically redacted —
    the guardrail the fork lacked, now inherited from the shared engine
    (matches test_chat_turn's cross-shape grounding test). Ground-or-strip
    (2026-08-20): no caveat banner, the artifact itself is gone from the text."""
    import time

    hunt_id = _seed_complete_hunt(client)

    with patch(
        "soc_ai.webui.chat_turn.build_investigator_model",
        return_value=TestModel(
            call_tools=[],
            custom_output_text="The host resolved evil.example.com repeatedly.",
        ),
    ):
        resp = client.post(f"/api/v1/hunts/{hunt_id}/chat", json={"message": "any bad DNS?"})
        assert resp.status_code == 200

        done: dict[str, Any] | None = None
        for _ in range(300):  # up to ~30s on a loaded runner
            rows = _read_hunt_chat(settings_kratos, hunt_id)
            assistant = [r for r in rows if r["kind"] == "chat_assistant"]
            if assistant and assistant[-1]["payload"].get("status") == "done":
                done = assistant[-1]
                break
            time.sleep(0.1)

    assert done is not None
    assert "evil.example.com" not in done["payload"]["content"]
    # The claim leaves with its sentence. No placeholder, no line about it.
    assert "(unverified)" not in done["payload"]["content"]
    assert "unverifiable" not in done["payload"]["content"].lower()
    assert "⚠" not in done["payload"]["content"]
    grounding = done["payload"]["meta"]["narrative_grounding"]
    assert grounding["grounded"] is False
    assert "evil.example.com" in grounding["ungrounded"]
    assert grounding["stripped"] == ["evil.example.com"]


def test_hunt_chat_thread_surfaces_live_tool_progress(client: TestClient) -> None:
    """``set_progress`` writes the tools a pending turn has run into the assistant
    row's meta; the thread route surfaces them as ``progress_tools`` so the
    panel's footer populates during a long follow-up (the wire half of the
    un-fork). Empty before any turn is pending."""
    hunt_id = _seed_complete_hunt(client)

    async def _seed_pending() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await hunt_svc.add_chat_user_message(db, hunt_id, "which host?")
            row = await hunt_svc.create_pending_chat_assistant(db, hunt_id)
            await hunt_svc.set_progress(db, row.id, ["t_query_events_oql", "t_host_dossier"])

    asyncio.run(_seed_pending())
    body = client.get(f"/api/v1/hunts/{hunt_id}/chat").json()
    assert body["pending"] is True
    assert body["progress_tools"] == ["t_query_events_oql", "t_host_dossier"]


def test_hunt_chat_delegates_to_the_shared_engine_not_a_fork() -> None:
    """The un-fork, pinned in source: the manager is a CLIENT of chat_turn, and
    the byte-identical helpers the fork carried are gone. A re-derived turn body
    here is exactly the drift the extraction exists to stop."""
    import inspect

    src = inspect.getsource(hcm)
    assert "run_chat_turn" in src
    # The turn body — wall clock and grounding gate — lives in the engine now.
    assert "asyncio.timeout" not in src
    assert "check_narrative_grounding" not in src
    # The three duplicated helpers plus the system-prompt fork are deleted.
    for gone in (
        "_hunt_chat_build_prompt",
        "_hunt_chat_extract_tools",
        "_hunt_chat_system_prompt",
        "_MAX_HISTORY",
    ):
        assert not hasattr(hcm, gone), f"{gone} survived the un-fork"
        assert gone not in src, f"{gone} still spelled in the module"


# ── E1.3: post-hunt citation gate ────────────────────────────────────────────


def _tool_result(result: Any) -> dict[str, Any]:
    """A canned tool_result event payload's ``result`` value (the shape the hunt
    citation gate consumes — the JSON the hunt actually pulled)."""
    return result


def test_validate_hunt_findings_strips_fabricated_citation() -> None:
    """A finding citing an id that appears in NO gathered tool result → the
    non-resolving citations are stripped, severity capped to low, note set."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="Beaconing to rare external IP",
            detail="A host beacons on a 60s cadence.",
            severity="high",
            hosts=["10.0.0.5"],
            citations=["sFABRICATED_ID_9xQ"],  # never pulled
        )
    ]
    # The hunt pulled a zeek hit with a totally different id.
    tool_results = [
        _tool_result({"total": 1, "hits": [{"_id": "sREAL_PULLED_ID_42", "dataset": "zeek.conn"}]})
    ]

    validated, counts = _validate_hunt_findings(findings, tool_results)

    assert len(validated) == 1
    f = validated[0]
    assert f.citations == []  # fabricated citation stripped
    assert f.severity == "low"  # capped down from high
    assert f.validator_note is not None
    assert "not in the evidence" in f.validator_note.lower()
    assert counts["findings_capped"] == 1
    assert counts["citations_stripped"] == 1


def test_validate_hunt_findings_keeps_resolving_citation() -> None:
    """A finding citing a real gathered id → unchanged (severity, citations, no note)."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="Beaconing to rare external IP",
            detail="A host beacons on a 60s cadence.",
            severity="high",
            hosts=["10.0.0.5"],
            citations=["sREAL_PULLED_ID_42"],
        )
    ]
    tool_results = [
        _tool_result({"total": 1, "hits": [{"_id": "sREAL_PULLED_ID_42", "dataset": "zeek.conn"}]})
    ]

    validated, counts = _validate_hunt_findings(findings, tool_results)

    f = validated[0]
    assert f.citations == ["sREAL_PULLED_ID_42"]  # unchanged
    assert f.severity == "high"  # NOT capped
    assert f.validator_note is None
    assert counts["findings_capped"] == 0
    assert counts["citations_stripped"] == 0


def test_validate_hunt_findings_high_sev_no_citations_capped() -> None:
    """A high-severity finding with an EMPTY citations list → capped to medium + noted
    (an empty-citation observation is otherwise left alone)."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="Suspicious lateral movement",
            detail="Cross-host SMB writes observed.",
            severity="critical",
            hosts=["10.0.0.9"],
            citations=[],
        ),
        HuntFinding(
            title="Benign context",
            detail="An informational observation.",
            severity="info",
            citations=[],
        ),
    ]
    validated, counts = _validate_hunt_findings(findings, [])

    high = validated[0]
    assert high.severity == "medium"  # critical capped to medium
    assert high.validator_note is not None
    assert "has no citations" in high.validator_note.lower()
    # the info observation with no citations is untouched
    low = validated[1]
    assert low.severity == "info"
    assert low.validator_note is None
    assert counts["findings_capped"] == 1


# ── One answer about a severity the ladder does not hold ─────────────────────
#
# The module resolved an unrecognised severity two opposite ways. _cap_severity
# ranked it `critical`, so the cap applied and landed on the ceiling; the two
# reads that decide WHETHER to cap ranked it 0 — `info` — so it never reached
# the high/critical branch and the conservative default never got the chance.
# `severity` on HuntFinding is a free-form str with the ladder in its
# description, which is a request to the model rather than a constraint on it.


@pytest.mark.parametrize("spelling", ["sev:high", "urgent", "HIGH!", "severe"])
def test_a_severity_the_ladder_does_not_hold_is_still_capped(spelling: str) -> None:
    """The defect. An uncited claim carrying an unrecognised severity walked
    past the gate that exists to cap uncited claims."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="Lateral movement across the estate",
            detail="Cross-host SMB writes observed.",
            severity=spelling,
            citations=[],
        )
    ]
    validated, counts = _validate_hunt_findings(findings, [])

    assert validated[0].severity == "medium"
    assert validated[0].validator_note is not None
    assert counts["findings_capped"] == 1


def test_an_unrecognised_severity_faces_the_corroboration_cap_too() -> None:
    """The second read, on the arm that matters more: a threat asserted purely
    from the detector alert that raised it. The finding is fully grounded — its
    citation resolves — so only the severity rank stands between it and an
    uncorroborated high-severity claim."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="Host compromised",
            detail="The signature fired.",
            severity="sev:critical",
            category="threat",
            citations=["sALERT_DOC_ID_77"],
        )
    ]
    # The only thing gathered is the detector's own alert query, so nothing
    # corroborates beyond the alert.
    tool_results = [
        {
            "tool_name": "t_query_detections",
            "result": {"total": 1, "hits": [{"_id": "sALERT_DOC_ID_77"}]},
        }
    ]

    validated, counts = _validate_hunt_findings(findings, tool_results)

    assert validated[0].severity == "medium"
    assert counts["findings_capped"] == 1


def test_a_recognised_low_severity_is_still_left_alone() -> None:
    """NEGATIVE CONTROL. Ranking the unknown as loudest must not drag the rest
    of the ladder up with it: a genuine low/info finding is not a high claim and
    is not capped."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="Benign context",
            detail="An informational observation.",
            severity="low",
            citations=[],
        )
    ]
    validated, counts = _validate_hunt_findings(findings, [])

    assert validated[0].severity == "low"
    assert validated[0].validator_note is None
    assert counts["findings_capped"] == 0


def test_the_partial_hunt_clamp_ranks_an_unknown_severity_the_same_way() -> None:
    """The third read of the ladder lives outside the module and imported its
    own default. Two answers in two files is the same defect one file down."""
    from soc_ai.api.hunt_runner import _apply_partial_humility

    report = HuntReport(
        narrative="A hunt the clock cut short.",
        confidence=0.9,
        findings=[
            HuntFinding(
                title="Host compromised",
                detail="The signature fired.",
                severity="sev:critical",
                category="threat",
                citations=["x"],
            )
        ],
    )
    clamped = _apply_partial_humility(report)

    assert clamped.findings[0].severity == "medium"
    assert clamped.confidence <= 0.5


# A sentence-length title, 200 characters. The clamp was 90 characters, and a
# title like this one was stored cut with an ellipsis, so no surface could
# show the rest of it.
_TITLE_200 = (
    "Sustained periodic beaconing from an internal workstation to a rare external "
    "IP with low data volume and a highly regular sixty-second cadence over the "
    "whole lookback window of the hunt, seen at night"
)


def test_validate_hunt_findings_keeps_a_200_character_title_whole() -> None:
    """A 200 character title is stored whole. The console wraps it."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    assert len(_TITLE_200) == 200
    findings = [
        HuntFinding(title=_TITLE_200, detail="A host beacons on a 60s cadence."),
        HuntFinding(title="Beaconing to rare external IP", detail="Compliant title."),
    ]
    validated, _ = _validate_hunt_findings(findings, [])

    assert validated[0].title == _TITLE_200
    assert not validated[0].title.endswith("…")
    # Negative control: a short title passes through unchanged.
    assert validated[1].title == "Beaconing to rare external IP"


def test_validate_hunt_findings_keeps_a_very_long_title_whole() -> None:
    """No title is cut. The owner banned the ellipsis cut on 2026-10-07."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    long_title = " ".join([_TITLE_200] * 4)
    assert len(long_title) > 500
    validated, _ = _validate_hunt_findings([HuntFinding(title=long_title, detail="d")], [])

    assert validated[0].title == long_title
    assert "…" not in validated[0].title


def test_validate_hunt_findings_keeps_an_unbroken_title_whole() -> None:
    """A single long token is whole too. Only the surrounding whitespace goes."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(title="x" * 600, detail="d"),
        HuntFinding(title="  " + "y" * 200 + " ", detail="d"),
    ]
    validated, _ = _validate_hunt_findings(findings, [])
    assert validated[0].title == "x" * 600
    assert validated[1].title == "y" * 200


def test_run_hunt_gate_strips_fabricated_citation_end_to_end(settings_kratos: Settings) -> None:
    """Drive run_hunt with a report citing an id NOT in the streamed tool_result:
    the emitted hunt_report has the citation stripped + severity capped, and a
    citation_validation event is emitted before it."""
    from types import SimpleNamespace

    from pydantic_ai.messages import ModelResponse, ToolCallPart, ToolReturnPart

    # One tool_result the hunt actually pulled (a real id), then a report that
    # cites a DIFFERENT (fabricated) id.
    real_id = "sREAL_PULLED_ID_42"
    report = HuntReport(
        findings=[
            HuntFinding(
                title="Beaconing to rare external IP",
                detail="A host beacons on a 60s cadence.",
                severity="high",
                hosts=["10.0.0.5"],
                citations=["sFABRICATED_9xQ"],  # never pulled
            )
        ],
        narrative="One host is beaconing.",
        affected_hosts=["10.0.0.5"],
        confidence=0.7,
    )

    class _Run:
        def __init__(self) -> None:
            self._nodes = iter(
                [
                    # a tool_call node then a tool_result node carrying the real id
                    SimpleNamespace(
                        model_response=ModelResponse(
                            parts=[
                                ToolCallPart(
                                    tool_name="t_query_events_oql", args={}, tool_call_id="c1"
                                )
                            ]
                        ),
                        request=None,
                    ),
                    SimpleNamespace(
                        model_response=None,
                        request=SimpleNamespace(
                            parts=[
                                ToolReturnPart(
                                    tool_name="t_query_events_oql",
                                    content={"total": 1, "hits": [{"_id": real_id}]},
                                    tool_call_id="c1",
                                )
                            ]
                        ),
                    ),
                ]
            )
            self.result = SimpleNamespace(output=report)

        async def __aenter__(self) -> _Run:
            return self

        async def __aexit__(self, *a: Any) -> bool:
            return False

        def __aiter__(self) -> _Run:
            return self

        async def __anext__(self) -> Any:
            try:
                return next(self._nodes)
            except StopIteration:
                raise StopAsyncIteration from None

    class _Agent:
        def iter(self, *a: Any, **k: Any) -> _Run:
            return _Run()

    async def _go() -> list[Any]:
        events = []
        with (
            patch("soc_ai.api.hunt_runner.build_hunt_agent", return_value=_Agent()),
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=TestModel(call_tools=[]),
            ),
        ):
            async for ev in run_hunt(_ctx(settings_kratos), objective="hunt for beaconing"):
                events.append(ev)
        return events

    events = asyncio.run(_go())
    kinds = [e.kind for e in events]
    # the gate emitted its per-hunt count, before the report
    assert "citation_validation" in kinds
    assert kinds.index("citation_validation") < kinds.index("hunt_report")
    cv = next(e for e in events if e.kind == "citation_validation")
    assert cv.payload["findings_capped"] == 1
    assert cv.payload["citations_stripped"] == 1
    # the report finding was stripped + capped
    report_ev = next(e for e in events if e.kind == "hunt_report")
    f = report_ev.payload["findings"][0]
    assert f["citations"] == []
    assert f["severity"] == "low"
    assert "not in the evidence" in (f["validator_note"] or "").lower()


def test_hunt_detail_serializes_validator_note(client: TestClient) -> None:
    """A stored finding carrying validator_note surfaces as validatorNote on the
    hunt detail response (the FE reads it to render the post-validator note)."""

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        report = HuntReport(
            findings=[
                HuntFinding(
                    title="Beaconing to rare external IP",
                    detail="A host beacons on a 60s cadence.",
                    severity="low",
                    hosts=["10.0.0.5"],
                    citations=[],
                    validator_note="Citations did not resolve to gathered evidence; "
                    "severity capped to low.",
                )
            ],
            narrative="One host beaconed; the citation did not resolve.",
            affected_hosts=["10.0.0.5"],
            confidence=0.4,
        )
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective="hunt for beaconing", started_by="admin")
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                narrative=report.narrative,
                report=report.model_dump(mode="json"),
            )
            return hunt.id

    hunt_id = asyncio.run(_seed())
    body = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert body["findings"][0]["severity"] == "low"
    assert body["findings"][0]["validatorNote"]
    # The page reads the note in one fact per sentence (R3 STE 25).
    assert body["findings"][0]["validatorNote"] == (
        "The citations are not in the evidence of this hunt. soc-ai lowered the severity to low."
    )


def test_hunt_detail_serializes_a_catalog_findings_two_halves(client: TestClient) -> None:
    """A catalog finding's detail is the spec's authoring-time prose followed by
    this run's result. The page sets the two apart so the author's measurements
    are never read as fresh ones, and it did that by matching the sentence a
    candidate finding ends with, which no visibility-gap finding contains. The
    seam is carried on the wire instead: the composer already knows where it is.
    """
    from pathlib import Path

    from soc_ai.hunting.execute import SpecRun
    from soc_ai.hunting.findings import spec_report
    from soc_ai.hunting.spec import load_catalog

    catalog = load_catalog(Path(__file__).resolve().parents[1] / "soc_ai/hunting/catalog")
    spec = catalog["identity-4662-dcsync-nonmachine"]
    report = spec_report(
        spec,
        SpecRun(
            spec_id=spec.id,
            since="2026-09-05T00:00:00Z",
            until="2026-09-06T00:00:00Z",
            blind=True,
            precondition_docs=0,
            matched_docs=0,
        ),
    )

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await hunt_svc.create(
                db, objective=f"[catalog] {spec.id}", started_by="hunt-catalog"
            )
            await hunt_svc.finalize(
                db, hunt.id, status="complete", narrative=report["narrative"], report=report
            )
            return hunt.id

    hunt_id = asyncio.run(_seed())
    finding = client.get(f"/api/v1/hunts/{hunt_id}").json()["findings"][0]
    assert finding["category"] == "visibility_gap"
    # The spec's description as the composer writes it: collapsed to one line.
    assert finding["specRationale"] == " ".join(spec.description.split())
    assert finding["detail"].startswith(finding["specRationale"])
    # The gap finding counted no candidate documents, so there is no number to
    # report and the card must not invent one.
    assert finding["matchedDocs"] is None


def test_hunt_detail_leaves_a_model_finding_without_the_catalog_fields(
    client: TestClient,
) -> None:
    """The negative control: a model's detail has no authored half, so nothing
    on the wire may invite the page to carve one out of it."""

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective="hunt for beaconing", started_by="admin")
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                narrative=FAKE_REPORT.narrative,
                report=FAKE_REPORT.model_dump(mode="json"),
            )
            return hunt.id

    hunt_id = asyncio.run(_seed())
    finding = client.get(f"/api/v1/hunts/{hunt_id}").json()["findings"][0]
    assert finding["specRationale"] is None
    assert finding["matchedDocs"] is None


# ── E3.3: agent-authored charts (post-hunt chart gate) ───────────────────────


def _chart(**kw: Any) -> Any:
    from soc_ai.agent.hunt import HuntChart, HuntChartPoint

    kw.setdefault("kind", "bar")
    kw.setdefault("title", "Beacon interval histogram")
    series = kw.pop("series", [("60s", 12.0), ("120s", 3.0)])
    return HuntChart(series=[HuntChartPoint(x=x, y=y) for x, y in series], **kw)


def test_hunt_report_charts_round_trip() -> None:
    """HuntReport with charts serializes + re-validates through the schema."""
    from soc_ai.agent.hunt import HuntChart, HuntChartPoint

    report = HuntReport(
        narrative="one beaconing host",
        charts=[
            HuntChart(
                kind="bar",
                title="Beacon interval histogram",
                x_label="interval",
                y_label="count",
                series=[HuntChartPoint(x="60s", y=12.0), HuntChartPoint(x="120s", y=3.0)],
                source_citations=["sREAL_PULLED_ID_42"],
            )
        ],
    )
    dumped = report.model_dump(mode="json")
    assert dumped["charts"][0]["kind"] == "bar"
    assert dumped["charts"][0]["series"][0] == {"x": "60s", "y": 12.0}
    # round-trips back into the model unchanged
    again = HuntReport.model_validate(dumped)
    assert again.charts[0].source_citations == ["sREAL_PULLED_ID_42"]
    # defaults: no charts on a bare report
    assert HuntReport(narrative="x").charts == []


def test_hunt_report_assessment_round_trip() -> None:
    """The assessment serializes and validates again, and a report with no field loads."""
    report = HuntReport(narrative="Suspicious: one host beacons.", assessment="suspicious")
    dumped = report.model_dump(mode="json")
    assert dumped["assessment"] == "suspicious"
    assert HuntReport.model_validate(dumped).assessment == "suspicious"

    bare = HuntReport(narrative="x")
    assert bare.assessment is None
    assert bare.model_dump(mode="json")["assessment"] is None
    assert HuntReport.model_validate(bare.model_dump(mode="json")).assessment is None

    # The stored shape from before the field loads with None.
    old = {"narrative": "n", "findings": [{"title": "t", "detail": "d"}], "confidence": 0.4}
    assert HuntReport.model_validate(old).assessment is None
    # A stored value is folded again on load. A word off the four reads None.
    folded = HuntReport.model_validate({"narrative": "n", "assessment": "Cannot determine."})
    assert folded.assessment == "cannot_determine"
    assert HuntReport.model_validate({"narrative": "n", "assessment": "benign"}).assessment is None


def test_the_hunt_outcome_reads_the_assessment(client: TestClient) -> None:
    """The outcome reads the field of the report (design 2026-11-24, C4).

    The first stage pinned that no reader decided on it. The same three
    reports now read three outcomes. A report with no field keeps its outcome.
    """
    report = HuntReport(
        narrative="No malicious indication. The host talks to its update server.",
        findings=[
            HuntFinding(
                title="Routine update traffic",
                detail="The flows go to the update server.",
                severity="info",
                category="observation",
            )
        ],
    )

    async def _seed(assessment: str | None) -> str:
        maker = client.app.state.db_sessionmaker
        stored = report.model_copy(update={"assessment": assessment})
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective="hunt for beaconing", started_by="admin")
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                narrative=stored.narrative,
                report=stored.model_dump(mode="json"),
            )
            return hunt.id

    outcomes = {
        value: client.get(f"/api/v1/hunts/{asyncio.run(_seed(value))}").json()["outcome"]
        for value in (None, "cannot_determine", "suspicious")
    }
    assert outcomes == {
        None: "no_threat",
        "cannot_determine": "no_answer",
        "suspicious": "suspicious",
    }


def test_validate_hunt_charts_keeps_resolving_chart() -> None:
    """A chart whose source_citations resolve to a gathered tool result SURVIVES."""
    from soc_ai.agent.hunt_gates import _validate_hunt_charts

    charts = [_chart(source_citations=["sREAL_PULLED_ID_42"])]
    tool_results = [
        _tool_result({"total": 1, "hits": [{"_id": "sREAL_PULLED_ID_42", "dataset": "zeek.conn"}]})
    ]
    kept, counts = _validate_hunt_charts(charts, tool_results)
    assert len(kept) == 1
    assert counts["charts"] == 1
    assert counts["charts_dropped"] == 0


def test_validate_hunt_charts_drops_fabricated_chart() -> None:
    """A chart citing an id that appears in NO gathered tool result is DROPPED."""
    from soc_ai.agent.hunt_gates import _validate_hunt_charts

    charts = [_chart(source_citations=["sFABRICATED_ID_9xQ"])]
    tool_results = [
        _tool_result({"total": 1, "hits": [{"_id": "sREAL_PULLED_ID_42", "dataset": "zeek.conn"}]})
    ]
    kept, counts = _validate_hunt_charts(charts, tool_results)
    assert kept == []
    assert counts["charts_dropped"] == 1


def test_validate_hunt_charts_drops_empty_or_uncited() -> None:
    """A chart with no source_citations, or no series, is DROPPED (can't be traced)."""
    from soc_ai.agent.hunt_gates import _validate_hunt_charts

    tool_results = [_tool_result({"hits": [{"_id": "sREAL_PULLED_ID_42"}]})]
    # no citations at all
    kept, counts = _validate_hunt_charts([_chart(source_citations=[])], tool_results)
    assert kept == []
    assert counts["charts_dropped"] == 1
    # empty series (nothing to plot), even with a resolving citation
    kept2, counts2 = _validate_hunt_charts(
        [_chart(series=[], source_citations=["sREAL_PULLED_ID_42"])], tool_results
    )
    assert kept2 == []
    assert counts2["charts_dropped"] == 1


def test_validate_hunt_charts_caps_at_four() -> None:
    """Beyond four charts, extras are dropped even when they'd otherwise resolve."""
    from soc_ai.agent.hunt_gates import _validate_hunt_charts

    tool_results = [_tool_result({"hits": [{"_id": "sREAL_PULLED_ID_42"}]})]
    charts = [_chart(title=f"c{i}", source_citations=["sREAL_PULLED_ID_42"]) for i in range(6)]
    kept, counts = _validate_hunt_charts(charts, tool_results)
    assert len(kept) == 4
    assert counts["charts_dropped"] == 2


def test_validate_hunt_charts_keeps_a_very_long_title_whole() -> None:
    """A kept chart's title is never cut, the same as a finding's. A 200
    character chart title is kept whole too."""
    from soc_ai.agent.hunt_gates import _validate_hunt_charts

    sentence = (
        "Distribution of beacon intervals observed between the internal workstation "
        "and the rare external destination over the whole lookback window"
    )
    long_title = " ".join([sentence] * 5)
    assert len(long_title) > 500
    tool_results = [_tool_result({"hits": [{"_id": "sREAL_PULLED_ID_42"}]})]
    charts = [
        _chart(title=long_title, source_citations=["sREAL_PULLED_ID_42"]),
        _chart(title=_TITLE_200, source_citations=["sREAL_PULLED_ID_42"]),
    ]
    kept, _ = _validate_hunt_charts(charts, tool_results)
    assert len(kept) == 2
    assert kept[0].title == long_title
    assert "…" not in kept[0].title
    assert kept[1].title == _TITLE_200


def test_run_hunt_chart_gate_end_to_end(settings_kratos: Settings) -> None:
    """Drive run_hunt with a report carrying ONE resolving chart + ONE fabricated
    chart: the emitted hunt_report keeps only the resolving one, and the
    citation_validation event carries the charts/charts_dropped counts."""
    from types import SimpleNamespace

    from pydantic_ai.messages import ModelResponse, ToolCallPart, ToolReturnPart
    from soc_ai.agent.hunt import HuntChart, HuntChartPoint

    real_id = "sREAL_PULLED_ID_42"
    report = HuntReport(
        findings=[],
        narrative="one beaconing host",
        affected_hosts=["10.0.0.5"],
        confidence=0.6,
        charts=[
            HuntChart(
                kind="bar",
                title="Beacon interval histogram",
                series=[HuntChartPoint(x="60s", y=12.0)],
                source_citations=[real_id],  # resolves
            ),
            HuntChart(
                kind="line",
                title="Invented bytes-over-time",
                series=[HuntChartPoint(x="t0", y=1.0)],
                source_citations=["sFABRICATED_9xQ"],  # never pulled → dropped
            ),
        ],
    )

    class _Run:
        def __init__(self) -> None:
            self._nodes = iter(
                [
                    SimpleNamespace(
                        model_response=ModelResponse(
                            parts=[
                                ToolCallPart(
                                    tool_name="t_query_events_oql", args={}, tool_call_id="c1"
                                )
                            ]
                        ),
                        request=None,
                    ),
                    SimpleNamespace(
                        model_response=None,
                        request=SimpleNamespace(
                            parts=[
                                ToolReturnPart(
                                    tool_name="t_query_events_oql",
                                    content={"total": 1, "hits": [{"_id": real_id}]},
                                    tool_call_id="c1",
                                )
                            ]
                        ),
                    ),
                ]
            )
            self.result = SimpleNamespace(output=report)

        async def __aenter__(self) -> _Run:
            return self

        async def __aexit__(self, *a: Any) -> bool:
            return False

        def __aiter__(self) -> _Run:
            return self

        async def __anext__(self) -> Any:
            try:
                return next(self._nodes)
            except StopIteration:
                raise StopAsyncIteration from None

    class _Agent:
        def iter(self, *a: Any, **k: Any) -> _Run:
            return _Run()

    async def _go() -> list[Any]:
        events = []
        with (
            patch("soc_ai.api.hunt_runner.build_hunt_agent", return_value=_Agent()),
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=TestModel(call_tools=[]),
            ),
        ):
            async for ev in run_hunt(_ctx(settings_kratos), objective="hunt for beaconing"):
                events.append(ev)
        return events

    events = asyncio.run(_go())
    cv = next(e for e in events if e.kind == "citation_validation")
    assert cv.payload["charts"] == 2
    assert cv.payload["charts_dropped"] == 1
    report_ev = next(e for e in events if e.kind == "hunt_report")
    charts = report_ev.payload["charts"]
    assert len(charts) == 1  # only the resolving chart survived
    assert charts[0]["title"] == "Beacon interval histogram"
    assert charts[0]["source_citations"] == [real_id]


def test_hunt_detail_serializes_accepted_charts(client: TestClient) -> None:
    """A stored report's charts surface (camelCased) on the hunt detail response;
    a malformed/empty-series chart is dropped by the serializer."""

    async def _seed() -> str:
        maker = client.app.state.db_sessionmaker
        report = HuntReport(
            findings=[],
            narrative="one beaconing host",
            affected_hosts=["10.0.0.5"],
            confidence=0.6,
        )
        payload = report.model_dump(mode="json")
        # a good chart + a junk one the serializer should drop (empty series)
        payload["charts"] = [
            {
                "kind": "bar",
                "title": "Beacon interval histogram",
                "x_label": "interval",
                "y_label": "count",
                "series": [{"x": "60s", "y": 12.0}, {"x": "120s", "y": 3.0}],
                "source_citations": ["sREAL_PULLED_ID_42"],
            },
            {"kind": "line", "title": "empty", "series": [], "source_citations": ["x"]},
        ]
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective="hunt for beaconing", started_by="admin")
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                narrative=report.narrative,
                report=payload,
            )
            return hunt.id

    hunt_id = asyncio.run(_seed())
    body = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert len(body["charts"]) == 1  # the empty-series chart was dropped
    chart = body["charts"][0]
    assert chart["kind"] == "bar"
    assert chart["title"] == "Beacon interval histogram"
    assert chart["xLabel"] == "interval"
    assert chart["yLabel"] == "count"
    assert chart["series"][0] == {"x": "60s", "y": 12.0}
    assert chart["sourceCitations"] == ["sREAL_PULLED_ID_42"]


# ── E3.4: hunt diffing (objective_hash + previous_completed_run + GET diff) ───


def test_objective_hash_stable_and_normalized() -> None:
    """_objective_hash is stable + case/whitespace-insensitive so re-runs link."""
    from soc_ai.store.hunts import _objective_hash

    base = _objective_hash("Hunt for beaconing")
    # identical input → identical hash (stable)
    assert base == _objective_hash("Hunt for beaconing")
    # case-insensitive
    assert base == _objective_hash("hunt for beaconing")
    # whitespace-collapsed + trimmed (leading/trailing/internal runs, newlines/tabs)
    assert base == _objective_hash("  hunt   for\tbeaconing\n")
    # a genuinely different objective does NOT collide
    assert base != _objective_hash("hunt for lateral movement")
    # fits the indexed String(64) column
    assert len(base) <= 64


def _seed_hunt_at(
    client: TestClient,
    *,
    objective: str,
    status: str,
    findings: list[HuntFinding],
    created_at: datetime,
) -> str:
    """Insert a hunt with an explicit created_at + a report of the given findings."""
    from soc_ai.store.models import Hunt

    report = HuntReport(
        findings=findings,
        narrative="seeded",
        affected_hosts=sorted({h for f in findings for h in f.hosts}),
        confidence=0.5,
    )

    async def _go() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective=objective, started_by="admin")
            # Pin created_at for deterministic ordering + finalize the report.
            row = await db.get(Hunt, hunt.id)
            assert row is not None
            row.created_at = created_at
            await db.commit()
            if status == "complete":
                await hunt_svc.finalize(
                    db,
                    hunt.id,
                    status="complete",
                    narrative=report.narrative,
                    report=report.model_dump(mode="json"),
                )
            return hunt.id

    return asyncio.run(_go())


def _finding(title: str, host: str, severity: str = "medium") -> HuntFinding:
    return HuntFinding(title=title, detail="d", severity=severity, hosts=[host], citations=[])


def test_previous_completed_run_finds_prior_same_objective(
    client: TestClient, settings_kratos: Settings
) -> None:
    """previous_completed_run returns the prior COMPLETE run with the same hash;
    NOT a different-objective run, NOT the current hunt, NOT a running run."""
    from datetime import timedelta

    from soc_ai.store.models import Hunt

    t0 = datetime(2026, 7, 7, 12, 0, 0)
    prior = _seed_hunt_at(
        client,
        objective="hunt for beaconing",
        status="complete",
        findings=[_finding("A", "10.0.0.1")],
        created_at=t0,
    )
    # a DIFFERENT objective (different hash) — must be ignored
    _seed_hunt_at(
        client,
        objective="hunt for lateral movement",
        status="complete",
        findings=[_finding("X", "10.0.0.9")],
        created_at=t0 + timedelta(minutes=1),
    )
    # a RUNNING run of the same objective — must be ignored (not complete)
    _seed_hunt_at(
        client,
        objective="Hunt for Beaconing",  # same normalized hash
        status="running",
        findings=[],
        created_at=t0 + timedelta(minutes=2),
    )
    current = _seed_hunt_at(
        client,
        objective="hunt for beaconing",
        status="complete",
        findings=[_finding("A", "10.0.0.1")],
        created_at=t0 + timedelta(minutes=5),
    )

    async def _go() -> str | None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            cur = await db.get(Hunt, current)
            assert cur is not None
            prev = await hunt_svc.previous_completed_run(
                db,
                objective_hash=cur.objective_hash,
                before_created_at=cur.created_at,
                exclude_id=cur.id,
            )
            return prev.id if prev is not None else None

    assert asyncio.run(_go()) == prior


def test_previous_completed_run_none_when_first_run(
    client: TestClient, settings_kratos: Settings
) -> None:
    """The first run of an objective has no prior COMPLETE run → None."""
    from soc_ai.store.models import Hunt

    only = _seed_hunt_at(
        client,
        objective="hunt for beaconing",
        status="complete",
        findings=[_finding("A", "10.0.0.1")],
        created_at=datetime(2026, 7, 7, 12, 0, 0),
    )

    async def _go() -> str | None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            cur = await db.get(Hunt, only)
            assert cur is not None
            prev = await hunt_svc.previous_completed_run(
                db,
                objective_hash=cur.objective_hash,
                before_created_at=cur.created_at,
                exclude_id=cur.id,
            )
            return prev.id if prev is not None else None

    assert asyncio.run(_go()) is None


def test_get_hunt_diff_new_persisting_not_reported(
    client: TestClient, settings_kratos: Settings
) -> None:
    """End-to-end via GET /hunts/{id}: seed a prior complete hunt (findings A,B,C)
    + a later complete hunt same objective (findings A,B,D) → diff = 1 new (D) ·
    2 persisting (A,B) · 1 not reported this run (C)."""
    from datetime import timedelta

    t0 = datetime(2026, 7, 7, 12, 0, 0)
    _seed_hunt_at(
        client,
        objective="hunt for beaconing",
        status="complete",
        findings=[
            _finding("Finding A", "10.0.0.1"),
            _finding("Finding B", "10.0.0.2"),
            _finding("Finding C", "10.0.0.3"),
        ],
        created_at=t0,
    )
    current = _seed_hunt_at(
        client,
        objective="hunt for beaconing",
        status="complete",
        findings=[
            _finding("Finding A", "10.0.0.1"),  # persisting
            _finding("Finding B", "10.0.0.2"),  # persisting
            _finding("Finding D", "10.0.0.4"),  # new
        ],
        created_at=t0 + timedelta(minutes=5),
    )

    body = client.get(f"/api/v1/hunts/{current}").json()
    diff = body["diff"]
    assert diff is not None
    assert sorted(e["title"] for e in diff["new"]) == ["Finding D"]
    assert sorted(e["title"] for e in diff["persisting"]) == ["Finding A", "Finding B"]
    assert sorted(e["title"] for e in diff["notReported"]) == ["Finding C"]
    # the baseline run is referenced (for the "vs run from {ago}" label)
    assert diff["previousHuntId"]
    assert diff["previousTs"]


def test_get_hunt_diff_counts_no_failed_query_record(
    client: TestClient, settings_kratos: Settings
) -> None:
    """R3-D15: "VS LAST RUN · 1 persisting" counted the could-not-run record
    of two failed catalog runs. A run that did not run persists nothing."""
    from datetime import timedelta

    failed = HuntFinding(
        title="DCSync by a non-machine: could not run",
        detail="The grid did not accept a connection.",
        severity="medium",
        category="visibility_gap",
        hosts=[],
        citations=[],
    )
    now = datetime.now(UTC).replace(tzinfo=None)
    _seed_hunt_at(
        client,
        objective="[catalog] dcsync",
        status="complete",
        findings=[failed],
        created_at=now - timedelta(hours=2),
    )
    current = _seed_hunt_at(
        client,
        objective="[catalog] dcsync",
        status="complete",
        findings=[failed],
        created_at=now - timedelta(hours=1),
    )
    assert client.get(f"/api/v1/hunts/{current}").json()["diff"] is None
    # Control: a run that ran after a failed one has no run to compare with.
    ran = _seed_hunt_at(
        client,
        objective="[catalog] dcsync",
        status="complete",
        findings=[_finding("Finding A", "10.0.0.1")],
        created_at=now - timedelta(minutes=30),
    )
    assert client.get(f"/api/v1/hunts/{ran}").json()["diff"] is None


def test_get_hunt_diff_absent_on_first_run(client: TestClient, settings_kratos: Settings) -> None:
    """A hunt with no prior completed run of its objective has diff == None."""
    only = _seed_hunt_at(
        client,
        objective="hunt for beaconing",
        status="complete",
        findings=[_finding("Finding A", "10.0.0.1")],
        created_at=datetime(2026, 7, 7, 12, 0, 0),
    )
    body = client.get(f"/api/v1/hunts/{only}").json()
    assert body["diff"] is None


def test_get_hunt_diff_fuzzy_title_and_hosts_identity(
    client: TestClient, settings_kratos: Settings
) -> None:
    """Finding identity is fuzzy on (normalized title + hosts set): case/
    punctuation/whitespace + host order don't matter, but distinct hosts do."""
    from datetime import timedelta

    t0 = datetime(2026, 7, 7, 12, 0, 0)
    _seed_hunt_at(
        client,
        objective="hunt for beaconing",
        status="complete",
        findings=[
            HuntFinding(
                title="Beaconing to rare external IP",
                detail="d",
                severity="high",
                hosts=["10.0.0.1", "10.0.0.2"],
                citations=[],
            ),
        ],
        created_at=t0,
    )
    current = _seed_hunt_at(
        client,
        objective="hunt for beaconing",
        status="complete",
        findings=[
            # same finding, re-worded punctuation/case + reversed host order → persisting
            HuntFinding(
                title="beaconing to rare, external IP.",
                detail="d",
                severity="high",
                hosts=["10.0.0.2", "10.0.0.1"],
                citations=[],
            ),
        ],
        created_at=t0 + timedelta(minutes=5),
    )
    diff = client.get(f"/api/v1/hunts/{current}").json()["diff"]
    assert len(diff["persisting"]) == 1
    assert diff["new"] == []
    assert diff["notReported"] == []


def test_hunt_recorded_run_leads_with_hunt_created(settings_kratos: Settings) -> None:
    """The recorded run emits hunt_created (with the row id) first, then tees the
    agent stream, and finalizes a complete row. The stub model makes one real
    (patched-ES) grid read — a COMPLETE row requires >=1 successful read under
    the evidence-count gate."""
    engine = None

    async def _go() -> tuple[list[str], str]:
        nonlocal engine
        from soc_ai.so_client.elastic import EsSearchResult
        from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

        engine = make_engine(settings_kratos)
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        state = type("S", (), {"db_sessionmaker": maker})()
        names: list[str] = []
        hunt_id = ""
        with (
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=TestModel(
                    call_tools=["t_query_events_oql"], custom_output_args=FAKE_REPORT
                ),
            ),
            patch(
                "soc_ai.agent.toolset.query_events_oql",
                AsyncMock(return_value=EsSearchResult(total=0, took_ms=1)),
            ),
        ):
            async for name, data in hunt_recorded_run(
                state, ctx=_ctx(settings_kratos), objective="beaconing", started_by="admin"
            ):
                names.append(name)
                if name == "hunt_created":
                    hunt_id = data["hunt_id"]
        # verify the row finalized complete
        async with maker() as db:
            got = await hunt_svc.get_with_events(db, hunt_id)
        assert got is not None
        assert got[0].status == "complete"
        return names, hunt_id

    names, hunt_id = asyncio.run(_go())
    assert names[0] == "hunt_created"
    assert hunt_id
    assert "hunt_report" in names
    asyncio.run(engine.dispose())  # type: ignore[union-attr]


def test_every_outcome_carries_one_label_the_screen_can_print(client: TestClient) -> None:
    """The list had its own words for an outcome. The backend names it once."""
    import asyncio as _asyncio

    async def seed() -> dict[str, str]:
        reports = {
            "threats": {"findings": [{"title": "beacon to 1.2.3.4", "category": "threat"}]},
            "clean": {"findings": []},
            "gap": {
                "findings": [{"title": "no DNS logs for the window", "category": "visibility_gap"}]
            },
            "failed": {
                "findings": [
                    {"title": "Kerberoasting: could not run", "category": "visibility_gap"}
                ]
            },
        }
        ids: dict[str, str] = {}
        async with client.app.state.db_sessionmaker() as db:
            for name, report in reports.items():
                hunt = await hunt_svc.create(db, objective=f"hunt {name}", started_by="t")
                await hunt_svc.finalize(db, hunt.id, status="complete", report=report)
                ids[name] = hunt.id
            errored = await hunt_svc.create(db, objective="hunt that broke", started_by="t")
            await hunt_svc.finalize(db, errored.id, status="error", narrative="The hunt failed.")
            ids["error"] = errored.id
        return ids

    ids = _asyncio.run(seed())
    rows = {h["id"]: h for h in client.get("/api/v1/hunts").json()}
    # One field, five values (S1). The label is the same word on every surface.
    assert rows[ids["threats"]]["outcome"] == "threat_found"
    assert rows[ids["threats"]]["outcome_label"] == "Threat found"
    assert rows[ids["clean"]]["outcome"] == "no_threat"
    assert rows[ids["clean"]]["outcome_label"] == "No threat found"
    # A hunt that saw only blindness did not test its objective.
    assert rows[ids["gap"]]["outcome"] == "no_answer"
    assert rows[ids["gap"]]["outcome_label"] == "No answer"
    assert rows[ids["failed"]]["outcome"] == "could_not_run"
    assert rows[ids["failed"]]["outcome_label"] == "Could not run"
    # A stopped hunt could not run either. The row says so.
    assert rows[ids["error"]]["outcome"] == "could_not_run"
    assert rows[ids["error"]]["outcome_label"] == "Could not run"
    assert rows[ids["error"]]["outcome_headline"] == "The hunt failed."


def test_an_errored_hunt_stores_why_it_failed(settings_kratos: Settings) -> None:
    """An errored hunt read "error" and nothing else. Store the sentence."""
    engine = None

    async def _go() -> tuple[str, str, str]:
        nonlocal engine
        from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

        engine = make_engine(settings_kratos)
        await run_migrations(engine)
        maker = make_sessionmaker(engine)
        state = type("S", (), {"db_sessionmaker": maker})()
        hunt_id = ""
        with patch(
            "soc_ai.api.hunt_runner.build_investigator_model",
            side_effect=RuntimeError("the model gateway refused the connection"),
        ):
            async for name, data in hunt_recorded_run(
                state, ctx=_ctx(settings_kratos), objective="beaconing", started_by="admin"
            ):
                if name == "hunt_created":
                    hunt_id = data["hunt_id"]
        async with maker() as db:
            got = await hunt_svc.get_with_events(db, hunt_id)
        assert got is not None
        return hunt_id, got[0].status, got[0].narrative or ""

    _hunt_id, status, narrative = asyncio.run(_go())
    assert status == "error"
    # A known shape reads as the plain sentence. This one is not known, so the
    # narrative says so in plain words. The raw error stays in the error event
    # of the hunt (tests/test_hunt_degraded_run.py), behind a toggle on the page.
    assert narrative == (
        "The hunt stopped on an error. The technical detail holds the text of the error."
    )
    assert "RuntimeError" not in narrative
    asyncio.run(engine.dispose())  # type: ignore[union-attr]


def test_an_errored_hunt_shows_its_reason_and_could_not_run(client: TestClient) -> None:
    """The detail page reads the narrative. The list row says the hunt could not run."""

    async def seed() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(db, objective="beaconing", started_by="admin")
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="error",
                narrative="The data source did not answer in time during the precondition query.",
            )
            return hunt.id

    import asyncio as _asyncio

    hunt_id = _asyncio.run(seed())
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert detail["status"] == "error"
    assert detail["narrative"].startswith("The data source did not answer in time")
    assert detail["outcome"] == "could_not_run"
    row = next(h for h in client.get("/api/v1/hunts").json() if h["id"] == hunt_id)
    assert row["outcome"] == "could_not_run"
    assert row["outcome_headline"] == detail["outcome_headline"]


# ── Corroboration gate: a high threat citing ONLY detector alerts is capped ──


def _labeled(tool_name: str, result: Any) -> dict[str, Any]:
    """A labeled gathered-evidence item, the shape hunt_runner now collects
    ({tool_name, result}) so the corroboration gate can classify a citation's
    source tool."""
    return {"tool_name": tool_name, "result": result}


def test_validate_hunt_findings_caps_high_threat_citing_only_alerts() -> None:
    """The core trust-erosion fix: a high-severity THREAT finding whose only
    resolving citation lands in an alert-query result (t_query_events_oql on the
    suricata.alert doc that IS the claim) is capped to medium with the
    corroborate-first note — even though the cited id genuinely exists."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="BPFDoor backdoor on 192.0.2.15",
            detail="An ICMP heartbeat alert matched the BPFDoor signature.",
            severity="high",
            category="threat",
            hosts=["192.0.2.15"],
            citations=["sALERT_DOC_7Zk"],  # the alert that IS the claim
        )
    ]
    # The ONLY gathered evidence is the alert document itself (an alert-query tool).
    tool_results = [
        _labeled(
            "t_query_events_oql",
            {
                "total": 1,
                "hits": [
                    {"_id": "sALERT_DOC_7Zk", "rule.name": "ET MALWARE BPFDoor ICMP heartbeat"}
                ],
            },
        )
    ]

    validated, counts = _validate_hunt_findings(findings, tool_results)

    f = validated[0]
    assert f.severity == "medium"  # capped from high — cited only the alert
    assert f.citations == ["sALERT_DOC_7Zk"]  # citation still resolves (it exists)
    assert f.validator_note is not None
    assert "cites alerts only" in f.validator_note.lower()
    assert counts["findings_capped"] == 1
    # the citation resolved, so nothing was stripped
    assert counts["citations_stripped"] == 0


def test_validate_hunt_findings_high_threat_with_corroboration_stays_high() -> None:
    """The SAME finding, but also citing a t_get_pcap (corroborating) result →
    stays HIGH. Corroboration beyond the detector alert is exactly what unlocks
    the severity."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="Confirmed C2 beacon on 10.0.0.5",
            detail="Alert plus a measured 60s beacon cadence in the pcap.",
            severity="high",
            category="threat",
            hosts=["10.0.0.5"],
            # An id citation naming the retrieved alert doc, plus a VALUE-shaped
            # citation into the pcap facts. (M2, 2026-08-25 audit: an id-shaped
            # citation resolves only as a retrieved DOCUMENT id — the old
            # fixture's "sPCAP_EVIDENCE_9Qm" marker resolved by substring into
            # arbitrary result content, the exact forgeable behavior removed.)
            citations=["sALERT_DOC_7Zk", "pcap beacon interval_s=60 jitter 0.02"],
        )
    ]
    tool_results = [
        _labeled(
            "t_query_events_oql",
            {"total": 1, "hits": [{"_id": "sALERT_DOC_7Zk", "rule.name": "ET HUNTING beacon"}]},
        ),
        _labeled(
            "t_get_pcap",
            {"beacon": {"interval_s": 60, "jitter": 0.02}},
        ),
    ]

    validated, counts = _validate_hunt_findings(findings, tool_results)

    f = validated[0]
    assert f.severity == "high"  # NOT capped — corroborated by the pcap
    assert f.validator_note is None
    assert counts["findings_capped"] == 0


def test_validate_hunt_findings_corroboration_only_applies_to_high_threat() -> None:
    """A MEDIUM threat, and a HIGH non-threat (observation), citing only an alert
    result are BOTH left alone — the corroboration cap targets only the loud
    high/critical threat write-up."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="Rule fired on internal ICMP",
            detail="A heartbeat rule fired; noted for context.",
            severity="medium",
            category="threat",
            citations=["sALERT_DOC_7Zk"],
        ),
        HuntFinding(
            title="High-volume informational alerting",
            detail="This grid alerts heavily on informational ICMP.",
            severity="high",
            category="observation",
            citations=["sALERT_DOC_7Zk"],
        ),
    ]
    tool_results = [
        _labeled("t_query_events_oql", {"hits": [{"_id": "sALERT_DOC_7Zk"}]}),
    ]

    validated, counts = _validate_hunt_findings(findings, tool_results)

    assert validated[0].severity == "medium"  # medium threat untouched
    assert validated[0].validator_note is None
    assert validated[1].severity == "high"  # high OBSERVATION untouched
    assert validated[1].validator_note is None
    assert counts["findings_capped"] == 0


def test_validate_hunt_findings_get_event_raw_refetching_alert_is_not_corroboration() -> None:
    """F19: t_get_event_raw refetching the raw form of the SAME detector alert
    (event.dataset=suricata.alert) is the alert re-stated, not corroboration — a
    high threat citing only that raw alert doc is still capped to medium. Before
    the fix, t_get_event_raw was not doc-partitioned, so the refetched alert
    counted as corroboration and the finding stayed high."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    raw_alert_source = {
        "event": {"dataset": "suricata.alert", "kind": "alert"},
        "rule": {"name": "ET MALWARE BPFDoor ICMP Heartbeat"},
        "log": {"id": {"uid": "sRAWALERTUID42Qx"}},
    }
    findings = [
        HuntFinding(
            title="BPFDoor backdoor on 192.0.2.15",
            detail="Refetched the raw form of the ICMP heartbeat alert.",
            severity="high",
            category="threat",
            hosts=["192.0.2.15"],
            citations=["sRAWALERTUID42Qx"],  # the alert doc's own uid, refetched
        )
    ]
    tool_results = [_labeled("t_get_event_raw", raw_alert_source)]

    validated, counts = _validate_hunt_findings(findings, tool_results)

    f = validated[0]
    assert f.severity == "medium"  # capped — a refetched alert doc is not corroboration
    assert "cites alerts only" in (f.validator_note or "").lower()
    assert counts["findings_capped"] == 1


def test_validate_hunt_findings_get_event_raw_telemetry_doc_corroborates() -> None:
    """F19 companion: t_get_event_raw fetching a NON-alert telemetry doc
    (event.dataset=zeek.conn) IS real corroboration — it looked past the alert
    title — so a high threat citing it stays high. Guards against over-broadly
    denylisting the tool (which would drop this legitimate corroboration)."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    raw_zeek_source = {
        "event": {"dataset": "zeek.conn", "kind": "event"},
        "network": {"community_id": "1:zeekconncorrob"},
        "log": {"id": {"uid": "sRAWZEEKUID88Zt"}},
    }
    findings = [
        HuntFinding(
            title="Confirmed exfil on 10.0.0.5",
            detail="Zeek conn shows a large outbound-dominant transfer.",
            severity="high",
            category="threat",
            hosts=["10.0.0.5"],
            citations=["sRAWZEEKUID88Zt"],
        )
    ]
    tool_results = [_labeled("t_get_event_raw", raw_zeek_source)]

    validated, counts = _validate_hunt_findings(findings, tool_results)

    f = validated[0]
    assert f.severity == "high"  # NOT capped — a fetched telemetry doc corroborates
    assert f.validator_note is None
    assert counts["findings_capped"] == 0


def test_validate_hunt_findings_rule_content_is_not_corroboration() -> None:
    """t_get_rule_content is an alert-query tool (the signature is the detector's
    OWN claim), so a high threat citing only the alert + the rule text is STILL
    capped — reading the rule you're accused-by is not independent corroboration."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="BPFDoor implant confirmed",
            detail="Alert fired and the rule content mentions BPFDoor.",
            severity="critical",
            category="threat",
            citations=["sALERT_DOC_7Zk", "sRULE_TEXT_3Xp"],
        )
    ]
    tool_results = [
        _labeled("t_query_events_oql", {"hits": [{"_id": "sALERT_DOC_7Zk"}]}),
        _labeled("t_get_rule_content", {"sid": "sRULE_TEXT_3Xp", "content": "BPFDoor magic"}),
    ]

    validated, counts = _validate_hunt_findings(findings, tool_results)

    f = validated[0]
    assert f.severity == "medium"  # critical → medium: no non-alert corroboration
    assert "cites alerts only" in (f.validator_note or "").lower()
    assert counts["findings_capped"] == 1


def test_validate_hunt_findings_labeled_evidence_resolution_unaffected() -> None:
    """The hunt_runner labeled-evidence change ({tool_name, result}) must NOT
    break the existing distinctive-token citation resolver — a fabricated id is
    still stripped, a real id still resolves, exactly as with the bare-result
    shape."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    tool_results = [
        _labeled("t_get_pcap", {"total": 1, "hits": [{"_id": "sREAL_PULLED_ID_42"}]}),
    ]
    # fabricated → stripped + capped
    fabricated = [
        HuntFinding(
            title="x", detail="d", severity="high", category="threat", citations=["sBOGUS_ID_9x"]
        )
    ]
    v1, c1 = _validate_hunt_findings(fabricated, tool_results)
    assert v1[0].citations == []
    assert v1[0].severity == "low"
    assert c1["citations_stripped"] == 1
    # real id → resolves AND corroborates (t_get_pcap is non-alert) → stays high
    real = [
        HuntFinding(
            title="x",
            detail="d",
            severity="high",
            category="threat",
            citations=["sREAL_PULLED_ID_42"],
        )
    ]
    v2, c2 = _validate_hunt_findings(real, tool_results)
    assert v2[0].citations == ["sREAL_PULLED_ID_42"]
    assert v2[0].severity == "high"
    assert c2["findings_capped"] == 0


def test_run_hunt_gathers_labeled_evidence_and_caps_alert_only_threat(
    settings_kratos: Settings,
) -> None:
    """End-to-end: run_hunt collects labeled {tool_name, result} evidence, and a
    high threat citing ONLY the streamed alert-query result is capped to medium
    with the corroborate-first note in the emitted hunt_report."""
    from types import SimpleNamespace

    from pydantic_ai.messages import ModelResponse, ToolCallPart, ToolReturnPart

    alert_id = "sALERT_DOC_7Zk"
    report = HuntReport(
        findings=[
            HuntFinding(
                title="BPFDoor backdoor on 192.0.2.15",
                detail="ICMP heartbeat alert matched BPFDoor.",
                severity="high",
                category="threat",
                hosts=["192.0.2.15"],
                citations=[alert_id],
            )
        ],
        narrative="An ICMP heartbeat alert fired.",
        affected_hosts=["192.0.2.15"],
        confidence=0.7,
    )

    class _Run:
        def __init__(self) -> None:
            self._nodes = iter(
                [
                    SimpleNamespace(
                        model_response=ModelResponse(
                            parts=[
                                ToolCallPart(
                                    tool_name="t_query_events_oql", args={}, tool_call_id="c1"
                                )
                            ]
                        ),
                        request=None,
                    ),
                    SimpleNamespace(
                        model_response=None,
                        request=SimpleNamespace(
                            parts=[
                                ToolReturnPart(
                                    tool_name="t_query_events_oql",
                                    content={"total": 1, "hits": [{"_id": alert_id}]},
                                    tool_call_id="c1",
                                )
                            ]
                        ),
                    ),
                ]
            )
            self.result = SimpleNamespace(output=report)

        async def __aenter__(self) -> _Run:
            return self

        async def __aexit__(self, *a: Any) -> bool:
            return False

        def __aiter__(self) -> _Run:
            return self

        async def __anext__(self) -> Any:
            try:
                return next(self._nodes)
            except StopIteration:
                raise StopAsyncIteration from None

    class _Agent:
        def iter(self, *a: Any, **k: Any) -> _Run:
            return _Run()

    async def _go() -> list[Any]:
        events = []
        with (
            patch("soc_ai.api.hunt_runner.build_hunt_agent", return_value=_Agent()),
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=TestModel(call_tools=[]),
            ),
        ):
            async for ev in run_hunt(_ctx(settings_kratos), objective="hunt BPFDoor"):
                events.append(ev)
        return events

    events = asyncio.run(_go())
    report_ev = next(e for e in events if e.kind == "hunt_report")
    f = report_ev.payload["findings"][0]
    assert f["severity"] == "medium"  # capped: cited only the detector alert
    assert "cites alerts only" in (f["validator_note"] or "").lower()


# ── Layer 3: deterministic partial-report humility ───────────────────────────


def test_apply_partial_humility_clamps_confidence_and_threat_severity() -> None:
    """A budget/timeout-partial report with conf 0.75 + a high threat finding →
    confidence clamped to <= 0.5, the threat capped to medium with the partial
    note; a non-threat finding and the narrative are untouched."""
    from soc_ai.api.hunt_runner import _apply_partial_humility

    report = HuntReport(
        findings=[
            HuntFinding(
                title="BPFDoor backdoor on 192.0.2.15",
                detail="Loud alert title.",
                severity="high",
                category="threat",
                citations=["sALERT_DOC_7Zk"],
            ),
            HuntFinding(
                title="No SSH telemetry on this grid",
                detail="Coverage gap.",
                severity="high",
                category="visibility_gap",
            ),
        ],
        narrative="Partial hunt — budget hit.",
        confidence=0.75,
    )

    clamped = _apply_partial_humility(report)

    assert clamped.confidence == 0.5  # clamped down from 0.75
    threat = clamped.findings[0]
    assert threat.severity == "medium"  # high threat capped
    assert threat.validator_note is not None
    assert "partial report" in threat.validator_note.lower()
    # the visibility_gap finding keeps its severity (only threats are capped)
    assert clamped.findings[1].severity == "high"
    assert clamped.findings[1].validator_note is None


def test_apply_partial_humility_leaves_low_confidence_untouched() -> None:
    """A partial report already below 0.5 keeps its confidence (clamp is a
    ceiling, never a floor)."""
    from soc_ai.api.hunt_runner import _apply_partial_humility

    report = HuntReport(narrative="clean partial", findings=[], confidence=0.2)
    assert _apply_partial_humility(report).confidence == 0.2


def test_run_hunt_partial_path_applies_humility(settings_kratos: Settings) -> None:
    """A budget-exhausted hunt whose synthesizer returns an over-confident report
    (conf 0.78, a high threat) has the humility clamp applied on the partial path:
    the emitted hunt_report is <= 0.5 conf with the threat capped to medium. A
    NON-partial run (separately covered) is never clamped."""
    from types import SimpleNamespace

    from pydantic_ai.exceptions import UsageLimitExceeded
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart

    over_confident = HuntReport(
        findings=[
            HuntFinding(
                title="BPFDoor backdoor on 192.0.2.15",
                detail="Asserted from a loud alert title.",
                severity="high",
                category="threat",
                citations=[],
            )
        ],
        narrative="Partial — budget hit mid-hunt.",
        confidence=0.78,
    )

    class _BudgetRun:
        result = None

        def __init__(self) -> None:
            # "Ran one query" for real: one successful grid read, so the partial
            # report stands under the evidence-count gate and what this test
            # observes is the HUMILITY clamp, not the blind-hunt marker.
            self._nodes = iter(
                [
                    SimpleNamespace(
                        model_response=ModelResponse(
                            parts=[
                                TextPart(content="ran one query"),
                                ToolCallPart(
                                    tool_name="t_query_events_oql",
                                    args={"q": "wide"},
                                    tool_call_id="c1",
                                ),
                            ]
                        ),
                        request=None,
                    ),
                    SimpleNamespace(
                        model_response=None,
                        request=SimpleNamespace(
                            parts=[
                                ToolReturnPart(
                                    tool_name="t_query_events_oql",
                                    content={"total": 2, "hits": [{"_id": "e1"}]},
                                    tool_call_id="c1",
                                )
                            ]
                        ),
                    ),
                ]
            )

        async def __aenter__(self) -> _BudgetRun:
            return self

        async def __aexit__(self, *a: Any) -> bool:
            return False

        def __aiter__(self) -> _BudgetRun:
            return self

        async def __anext__(self) -> Any:
            try:
                return next(self._nodes)
            except StopIteration:
                raise UsageLimitExceeded("tool_calls_limit exceeded") from None

    class _BudgetAgent:
        def iter(self, *a: Any, **k: Any) -> _BudgetRun:
            return _BudgetRun()

    async def _go() -> list[Any]:
        events = []
        with (
            patch("soc_ai.api.hunt_runner.build_hunt_agent", return_value=_BudgetAgent()),
            patch(
                "soc_ai.api.hunt_runner._synthesize_partial_hunt",
                AsyncMock(return_value=SimpleNamespace(output=over_confident)),
            ),
        ):
            async for ev in run_hunt(_ctx(settings_kratos), objective="hunt BPFDoor"):
                events.append(ev)
        return events

    events = asyncio.run(_go())
    report_ev = next(e for e in events if e.kind == "hunt_report")
    assert report_ev.payload["confidence"] <= 0.5  # humility clamp applied
    f = report_ev.payload["findings"][0]
    assert f["severity"] == "medium"  # high threat capped on the partial path
    assert "partial report" in (f["validator_note"] or "").lower()


def test_run_hunt_full_run_report_not_clamped(settings_kratos: Settings) -> None:
    """A NORMAL (non-partial) hunt that legitimately reports conf 0.7 + a
    corroborated high threat is NOT touched by the partial-humility clamp — the
    clamp is gated strictly to the budget/timeout synthesis path."""
    from types import SimpleNamespace

    from pydantic_ai.messages import ModelResponse, ToolCallPart, ToolReturnPart

    # A VALUE-shaped citation into the streamed pcap facts (M2, 2026-08-25
    # audit: an id-shaped citation resolves only as a retrieved DOCUMENT id, so
    # the old fixture's bare "sPCAP_EVIDENCE_9Qm" marker token no longer
    # resolves — the corroboration this test needs is the measured value).
    report = HuntReport(
        findings=[
            HuntFinding(
                title="Confirmed C2 beacon",
                detail="Measured 60s cadence in the pcap.",
                severity="high",
                category="threat",
                citations=["pcap beacon interval_s=60"],
            )
        ],
        narrative="A confirmed beacon.",
        confidence=0.7,
    )

    class _Run:
        def __init__(self) -> None:
            self._nodes = iter(
                [
                    SimpleNamespace(
                        model_response=ModelResponse(
                            parts=[ToolCallPart(tool_name="t_get_pcap", args={}, tool_call_id="c1")]
                        ),
                        request=None,
                    ),
                    SimpleNamespace(
                        model_response=None,
                        request=SimpleNamespace(
                            parts=[
                                ToolReturnPart(
                                    tool_name="t_get_pcap",
                                    content={"beacon": {"interval_s": 60}},
                                    tool_call_id="c1",
                                )
                            ]
                        ),
                    ),
                ]
            )
            self.result = SimpleNamespace(output=report)

        async def __aenter__(self) -> _Run:
            return self

        async def __aexit__(self, *a: Any) -> bool:
            return False

        def __aiter__(self) -> _Run:
            return self

        async def __anext__(self) -> Any:
            try:
                return next(self._nodes)
            except StopIteration:
                raise StopAsyncIteration from None

    class _Agent:
        def iter(self, *a: Any, **k: Any) -> _Run:
            return _Run()

    async def _go() -> list[Any]:
        events = []
        with (
            patch("soc_ai.api.hunt_runner.build_hunt_agent", return_value=_Agent()),
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=TestModel(call_tools=[]),
            ),
        ):
            async for ev in run_hunt(_ctx(settings_kratos), objective="hunt beacon"):
                events.append(ev)
        return events

    events = asyncio.run(_go())
    report_ev = next(e for e in events if e.kind == "hunt_report")
    assert report_ev.payload["confidence"] == 0.7  # full-run confidence untouched
    f = report_ev.payload["findings"][0]
    assert f["severity"] == "high"  # corroborated threat kept high, not clamped
    assert f["validator_note"] is None


def test_replay_reasoning_context_lifts_thinking_into_synth_input(
    settings_kratos: Settings,
) -> None:
    """The reasoning-trace replay finding: the exploration model's ThinkingParts
    (where an FP was debunked) are lifted out of the gathered transcript and
    prepended to the synthesizer's user message, since pydantic-ai does NOT feed a
    prior turn's thinking into replayed history."""
    from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, UserPromptPart

    try:
        from pydantic_ai.messages import ThinkingPart
    except ImportError:  # pragma: no cover - pydantic-ai always ships ThinkingPart
        pytest.skip("ThinkingPart unavailable")

    from soc_ai.api.hunt_runner import _replay_reasoning_context, _synthesize_partial_hunt

    debunk = "192.0.2.15 shows Apple service discovery, not C2 — this is a false positive."
    gathered: list[Any] = [
        ModelRequest(parts=[UserPromptPart(content="hunt BPFDoor")]),
        ModelResponse(parts=[ThinkingPart(content=debunk), TextPart(content="Writing up.")]),
    ]

    # unit: the block carries the debunk verbatim
    block = _replay_reasoning_context(gathered)
    assert debunk in block
    assert "do NOT ignore it" in block

    # integration: the synthesizer's user message begins with the reasoning block
    seen: list[Any] = []
    with patch(
        "soc_ai.api.hunt_runner.build_investigator_model",
        return_value=_capturing_synth_model("partial writeup", seen),
    ):
        asyncio.run(
            _synthesize_partial_hunt(
                _ctx(settings_kratos), objective="hunt BPFDoor", gathered=gathered
            )
        )
    # the FunctionModel saw the reasoning block in the replayed user prompt
    flat = [getattr(p, "content", "") for msg in seen[0] for p in msg.parts]
    assert any(debunk in str(c) for c in flat)


def test_replay_reasoning_context_empty_when_no_thinking() -> None:
    """No ThinkingParts in the transcript → an empty reasoning block (the caller
    then omits it), so a non-reasoning model's synthesis is unchanged."""
    from pydantic_ai.messages import ModelRequest, ModelResponse, TextPart, UserPromptPart
    from soc_ai.api.hunt_runner import _replay_reasoning_context

    gathered: list[Any] = [
        ModelRequest(parts=[UserPromptPart(content="hunt")]),
        ModelResponse(parts=[TextPart(content="no thinking here")]),
    ]
    assert _replay_reasoning_context(gathered) == ""


# ── Layer 1: hunt-prompt skepticism language ─────────────────────────────────


def test_hunt_prompts_carry_detector_claim_skepticism() -> None:
    """Both hunt prompts must teach: a rule name is a claim, corroborate beyond the
    alert, run the OS-consistency check, and treat a solicited ICMP echo reply
    matching a heartbeat sig as an uncorroborated FP (the ported triage lesson)."""
    from soc_ai.agent.hunt import HUNT_SYNTH_PROMPT, HUNT_SYSTEM_PROMPT

    for p in (HUNT_SYSTEM_PROMPT, HUNT_SYNTH_PROMPT):
        low = p.lower()
        # a rule name is the detector's CLAIM, not an observation
        assert "detector's claim" in low or "detector claim" in low
        # corroborate beyond the alert document
        assert "corroborat" in low
        # OS-consistency: Apple telemetry ⇒ macOS/iOS, not a Linux backdoor
        assert "apple" in low
        assert "linux backdoor" in low
        # the specific solicited ICMP echo-reply / BPFDoor FP lesson
        assert "echo reply" in low
        assert "bpfdoor" in low


def test_hunt_system_prompt_softens_title_upgrade_pressure() -> None:
    """The old 'decisive C2 … do not discount because low-sev' pressure that
    pushed title-upgrading is reframed so decisiveness requires CORROBORATION, not
    the title (the measured pattern, not the alert name)."""
    from soc_ai.agent.hunt import HUNT_SYSTEM_PROMPT

    p = HUNT_SYSTEM_PROMPT
    assert "decisive C2" in p  # phrase kept (existing snapshot assertion)
    assert "ONCE CORROBORATED" in p
    # the reframed guidance ties decisiveness to the measured pattern, not the title
    low = p.lower()
    assert "do not take it from the alert title" in low


# ── Bulk hunt actions: re-hunt (clean re-run) + bulk delete ──────────────────


class _RecordingManager:
    """A stand-in for HuntConsoleManager that records every ``start`` call and
    hands back a synthetic new hunt id, so the bulk-rehunt endpoint's
    orchestration (dedup / skip reasons / concurrency cap / NO prior seeding) is
    tested deterministically without a live model or the background drainer.

    ``fail_ids`` lets a test simulate a start that returns None (could_not_start).
    """

    def __init__(self, fail_objectives: set[str] | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self._fail = fail_objectives or set()
        self._n = 0

    async def start(self, _state: Any, **kwargs: Any) -> str | None:
        self.calls.append(kwargs)
        if kwargs.get("objective") in self._fail:
            return None
        self._n += 1
        return f"new-hunt-{self._n}"


def _seed_hunt(client: TestClient, *, objective: str, status: str) -> str:
    """Insert a hunt with a given status; returns its id."""

    async def _go() -> str:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await hunt_svc.create(db, objective=objective, started_by="admin")
            if status != "running":
                await hunt_svc.finalize(db, hunt.id, status=status, narrative="n")
            return hunt.id

    return asyncio.run(_go())


def test_bulk_rehunt_starts_fresh_hunts_without_prior_seeding(client: TestClient) -> None:
    """POST /hunts/rehunt starts a CLEAN fresh hunt per eligible id — same
    objective, and CRUCIALLY no ``prior`` (a re-hunt must not seed the old
    narrative). The response maps old→new ids + objective."""
    h1 = _seed_hunt(client, objective="hunt for beaconing", status="error")
    h2 = _seed_hunt(client, objective="hunt for lateral movement", status="complete")

    mgr = _RecordingManager()
    with patch("soc_ai.api.webui.routes_hunts.hunt_console_manager.get_manager", return_value=mgr):
        resp = client.post("/api/v1/hunts/rehunt", json={"hunt_ids": [h1, h2]})
    assert resp.status_code == 200
    body = resp.json()

    # both started, each mapped old→new with its objective
    started = {s["old_id"]: s for s in body["started"]}
    assert set(started) == {h1, h2}
    assert started[h1]["objective"] == "hunt for beaconing"
    assert started[h2]["new_id"].startswith("new-hunt-")
    assert body["skipped"] == []

    # NO prior seeding: every start passed the objective but never a `prior`.
    assert len(mgr.calls) == 2
    for call in mgr.calls:
        assert "prior" not in call or call["prior"] is None
    assert {c["objective"] for c in mgr.calls} == {
        "hunt for beaconing",
        "hunt for lateral movement",
    }


def test_bulk_rehunt_skips_running_and_not_found(client: TestClient) -> None:
    """A running hunt is skipped ('running' — nothing to re-run yet); an unknown
    id is skipped ('not_found'). Neither reaches the manager."""
    running = _seed_hunt(client, objective="live hunt", status="running")
    done = _seed_hunt(client, objective="done hunt", status="complete")

    mgr = _RecordingManager()
    with patch("soc_ai.api.webui.routes_hunts.hunt_console_manager.get_manager", return_value=mgr):
        resp = client.post(
            "/api/v1/hunts/rehunt", json={"hunt_ids": [running, done, "does-not-exist"]}
        )
    assert resp.status_code == 200
    body = resp.json()

    assert [s["old_id"] for s in body["started"]] == [done]
    reasons = {s["id"]: s["reason"] for s in body["skipped"]}
    assert reasons == {running: "running", "does-not-exist": "not_found"}
    # only the eligible one was actually started
    assert [c["objective"] for c in mgr.calls] == ["done hunt"]


def test_bulk_rehunt_dedups_input(client: TestClient) -> None:
    """A duplicated id is re-hunted ONCE (input deduped, order-preserving)."""
    h1 = _seed_hunt(client, objective="hunt A", status="complete")

    mgr = _RecordingManager()
    with patch("soc_ai.api.webui.routes_hunts.hunt_console_manager.get_manager", return_value=mgr):
        resp = client.post("/api/v1/hunts/rehunt", json={"hunt_ids": [h1, h1, h1]})
    assert resp.status_code == 200
    body = resp.json()
    assert [s["old_id"] for s in body["started"]] == [h1]
    assert len(mgr.calls) == 1


def test_bulk_rehunt_respects_concurrency_cap(client: TestClient) -> None:
    """Eligible ids beyond _REHUNT_START_CAP are skipped 'queued' — the endpoint
    starts at most K hunts so it never fires N concurrent hunts at the one model
    route (the 7-concurrent-hunts garbage incident)."""
    from soc_ai.api.webui.routes_hunts import _REHUNT_START_CAP

    n = _REHUNT_START_CAP + 2
    ids = [_seed_hunt(client, objective=f"hunt {i}", status="complete") for i in range(n)]

    mgr = _RecordingManager()
    with patch("soc_ai.api.webui.routes_hunts.hunt_console_manager.get_manager", return_value=mgr):
        resp = client.post("/api/v1/hunts/rehunt", json={"hunt_ids": ids})
    assert resp.status_code == 200
    body = resp.json()

    # exactly K started; the rest 'queued'
    assert len(body["started"]) == _REHUNT_START_CAP
    assert len(mgr.calls) == _REHUNT_START_CAP
    queued = [s for s in body["skipped"] if s["reason"] == "queued"]
    assert len(queued) == n - _REHUNT_START_CAP
    # the started ones are the FIRST K in input order (deferral, not drop)
    assert [s["old_id"] for s in body["started"]] == ids[:_REHUNT_START_CAP]


def test_bulk_rehunt_reports_could_not_start(client: TestClient) -> None:
    """A start that returns None (manager couldn't launch) is skipped
    'could_not_start' — surfaced, not silently dropped."""
    h1 = _seed_hunt(client, objective="doomed", status="error")

    mgr = _RecordingManager(fail_objectives={"doomed"})
    with patch("soc_ai.api.webui.routes_hunts.hunt_console_manager.get_manager", return_value=mgr):
        resp = client.post("/api/v1/hunts/rehunt", json={"hunt_ids": [h1]})
    assert resp.status_code == 200
    body = resp.json()
    assert body["started"] == []
    assert body["skipped"] == [{"id": h1, "reason": "could_not_start"}]


def test_bulk_rehunt_input_cap_is_422(client: TestClient) -> None:
    """An oversized hunt_ids list is rejected by request validation before the
    handler runs (mirrors the investigations rehunt input cap)."""
    from soc_ai.api.webui.routes_hunts import _REHUNT_CAP

    too_many = [f"id-{i}" for i in range(_REHUNT_CAP + 1)]
    resp = client.post("/api/v1/hunts/rehunt", json={"hunt_ids": too_many})
    assert resp.status_code == 422


def test_bulk_delete_removes_rows_and_reports_not_found(client: TestClient) -> None:
    """POST /hunts/bulk-delete removes each existing terminal hunt and reports an
    unknown id in not_found; the rows are gone from the list afterwards."""
    h1 = _seed_complete_hunt(client)
    h2 = _seed_hunt(client, objective="second hunt", status="complete")

    resp = client.post("/api/v1/hunts/bulk-delete", json={"hunt_ids": [h1, h2, "ghost", h1]})
    assert resp.status_code == 200
    body = resp.json()
    assert set(body["deleted"]) == {h1, h2}
    assert body["not_found"] == ["ghost"]

    remaining = {r["id"] for r in client.get("/api/v1/hunts").json()}
    assert h1 not in remaining and h2 not in remaining
    assert client.get(f"/api/v1/hunts/{h1}").status_code == 404


def test_bulk_delete_leaves_running_hunt(client: TestClient) -> None:
    """A still-running hunt is NOT deleted (its drainer could write back) — it's
    reported in not_found and remains listed."""
    running = _seed_hunt(client, objective="live hunt", status="running")
    done = _seed_hunt(client, objective="done hunt", status="complete")

    resp = client.post("/api/v1/hunts/bulk-delete", json={"hunt_ids": [running, done]})
    assert resp.status_code == 200
    body = resp.json()
    assert body["deleted"] == [done]
    assert body["not_found"] == [running]
    # the running hunt is still there
    assert client.get(f"/api/v1/hunts/{running}").status_code == 200


def _oql_hit(doc_id: str, dataset: str | None, kind: str | None = None) -> dict[str, Any]:
    """A minimal ES hit doc in the EsSearchResult.model_dump() shape the
    t_query_events_oql tool emits ({hits: [{_id, _source: {...}}]})."""
    src: dict[str, Any] = {}
    event: dict[str, Any] = {}
    if dataset is not None:
        event["dataset"] = dataset
    if kind is not None:
        event["kind"] = kind
    if event:
        src["event"] = event
    return {"_id": doc_id, "_index": "logs-x", "_source": src}


def test_oql_telemetry_docs_partitions_by_dataset() -> None:
    """Only docs POSITIVELY identified as non-alert telemetry survive the
    partition: zeek docs yes; suricata.alert docs no; docs with no
    event.dataset no; fields-form docs (list values) yes; non-dict results
    never raise."""
    from soc_ai.agent.hunt_gates import _oql_telemetry_docs

    result = {
        "total": 4,
        "hits": [
            _oql_hit("zeekDOC00", "zeek.conn"),
            _oql_hit("alrtDOC00", "suricata.alert", kind="alert"),
            _oql_hit("bareDOC00", None),  # no dataset — cannot be identified
            {  # fields-form doc (ES fields option returns list values)
                "_id": "fldsDOC00",
                "fields": {"event.dataset": ["zeek.dns"], "event.kind": ["event"]},
            },
        ],
    }
    kept = _oql_telemetry_docs(result)
    kept_ids = [d.get("_id") for d in kept]
    assert kept_ids == ["zeekDOC00", "fldsDOC00"]
    # Defensive shapes: never raise, never corroborate.
    assert _oql_telemetry_docs(None) == []
    assert _oql_telemetry_docs("boom") == []
    assert _oql_telemetry_docs({"aggregations": {"a": 1}}) == []


def test_validate_hunt_findings_oql_zeek_doc_now_corroborates() -> None:
    """THE fix the 2026-07-20 telemetry-latitude design exists for: a high
    THREAT finding whose citation resolves into a ZEEK doc fetched via
    t_query_events_oql keeps its severity. Before the doc-level partition,
    OQL was blanket non-corroborating and this capped to medium."""
    from soc_ai.agent.hunt_gates import _validate_hunt_findings

    findings = [
        HuntFinding(
            title="Beacon from 10.0.0.5 to 203.0.113.7",
            detail="Regular 60s cadence, low jitter, measured over 4h of conn records.",
            severity="high",
            category="threat",
            hosts=["10.0.0.5"],
            citations=["zeekCONN77abc"],
        )
    ]
    tool_results = [
        _labeled(
            "t_query_events_oql",
            {
                "total": 2,
                "hits": [
                    _oql_hit("zeekCONN77abc", "zeek.conn"),
                    _oql_hit("alrtNOISE99x", "suricata.alert", kind="alert"),
                ],
            },
        )
    ]
    validated, _stats = _validate_hunt_findings(findings, tool_results)
    assert validated[0].severity == "high"  # NOT capped — zeek doc corroborates


def test_validate_hunt_findings_oql_alert_doc_still_capped() -> None:
    """The trust floor holds: the SAME shape, but the citation resolves only
    into the suricata.alert doc inside the OQL result → still capped to
    medium with the corroborate-first note."""
    from soc_ai.agent.hunt_gates import _ALERT_ONLY_NOTE, _validate_hunt_findings

    findings = [
        HuntFinding(
            title="BPFDoor on 192.0.2.15",
            detail="The alert fired.",
            severity="high",
            category="threat",
            hosts=["192.0.2.15"],
            citations=["alrtDOC55zzz"],
        )
    ]
    tool_results = [
        _labeled(
            "t_query_events_oql",
            {
                "total": 2,
                "hits": [
                    _oql_hit("alrtDOC55zzz", "suricata.alert", kind="alert"),
                    _oql_hit("zeekOTHER11m", "zeek.conn"),  # present but NOT cited
                ],
            },
        )
    ]
    validated, _stats = _validate_hunt_findings(findings, tool_results)
    assert validated[0].severity == "medium"
    assert _ALERT_ONLY_NOTE in (validated[0].validator_note or "")


# ── Host dossier: identity in the planner prompt and the console seed ────────
#
# A hunt objective names hosts the same way an alert does — "did anything probe
# 192.168.10.202?" — and until now the hunt agent learned only what those
# addresses DID. The block that fixes that for investigations is the same block
# here: one renderer, composed BEFORE the egress sweep, bounded at
# MAX_PROMPT_HOSTS.

DOSSIER_HOST = "192.168.10.202"


async def _ctx_with_dossier(settings: Settings, ip: str = DOSSIER_HOST) -> tuple[Any, Any]:
    """(engine, ctx) on a scratch DB holding one built host — the hypervisor case."""
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

    from tests.test_dossier_orchestrator import _seed_dossier

    engine = make_engine(settings)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    await _seed_dossier(maker, ip)
    ctx = InvestigationContext(
        settings=settings,
        auth=AsyncMock(),
        elastic=AsyncMock(),
        db_sessionmaker=maker,
    )
    return engine, ctx


async def _planner_system_prompt(ctx: Any, objective: str) -> str:
    """The system prompt ``_build_hunt_run`` actually hands the hunt agent."""
    from soc_ai.api import hunt_runner

    seen: list[str] = []

    def _capture(_model: Any, _ctx: Any, *, system_prompt: str) -> Any:
        seen.append(system_prompt)
        return MagicMock()

    with (
        patch.object(hunt_runner, "build_investigator_model", MagicMock()),
        patch.object(hunt_runner, "build_hunt_agent", _capture),
    ):
        await hunt_runner._build_hunt_run(ctx, objective=objective, prior=None)
    return seen[0]


def test_hunt_planner_prompt_carries_the_objectives_host_identity(
    settings_kratos: Settings,
) -> None:
    """The hunt is told what the host IS before it plans what to look for."""
    from soc_ai.dossier.prompt import HEADING

    async def _go() -> str:
        engine, ctx = await _ctx_with_dossier(settings_kratos)
        try:
            return await _planner_system_prompt(ctx, f"did anything probe {DOSSIER_HOST}?")
        finally:
            await engine.dispose()

    prompt = asyncio.run(_go())
    assert HEADING in prompt
    assert "role: hypervisor" in prompt
    assert "no interactive SSH" in prompt


def test_hunt_planner_prompt_has_no_block_when_the_context_switch_is_off(
    settings_kratos: Settings,
) -> None:
    """``dossier_context_enabled`` is a live toggle; the hunt must obey it too."""
    from soc_ai.dossier.prompt import HEADING

    settings_kratos.dossier_context_enabled = False

    async def _go() -> str:
        engine, ctx = await _ctx_with_dossier(settings_kratos)
        try:
            return await _planner_system_prompt(ctx, f"did anything probe {DOSSIER_HOST}?")
        finally:
            await engine.dispose()

    assert HEADING not in asyncio.run(_go())


def test_hunt_planner_block_is_composed_before_the_egress_sanitize(
    settings_kratos: Settings,
) -> None:
    """Patch the guard and read what it was HANDED.

    Appending the dossier after the sweep leaks internal hostnames and addresses
    to a cloud analyst model; the only correct position is before it.
    """
    from soc_ai.agent.egress_guard import EgressGuard
    from soc_ai.dossier.prompt import HEADING

    settings_kratos.analyst_cloud_redaction = True
    handed: list[str] = []
    real_sanitize = EgressGuard.sanitize_text

    def _spy(self: Any, text: str) -> str:
        handed.append(text)
        return real_sanitize(self, text)  # type: ignore[arg-type]

    async def _go() -> str:
        engine, ctx = await _ctx_with_dossier(settings_kratos)
        try:
            with patch.object(EgressGuard, "sanitize_text", _spy):
                return await _planner_system_prompt(ctx, f"did anything probe {DOSSIER_HOST}?")
        finally:
            await engine.dispose()

    prompt = asyncio.run(_go())
    assert any(HEADING in text and DOSSIER_HOST in text for text in handed), (
        "the dossier block never reached sanitize_text — it is being composed "
        "after the egress sweep"
    )
    # …and what would egress carries the block's prose but not the address.
    assert HEADING in prompt
    assert "role: hypervisor" in prompt
    assert DOSSIER_HOST not in prompt


def test_hunt_chat_seed_carries_the_reports_host_identity(settings_kratos: Settings) -> None:
    """The follow-up chat on a finished hunt seeds the identity of the hosts the
    report named, so "was that host allowed to do that?" is answerable without
    re-deriving what the host is."""
    from soc_ai.dossier.prompt import HEADING
    from soc_ai.webui import hunt_console_manager as hcm

    hunt = MagicMock()
    hunt.id = "hunt-1"
    hunt.objective = "sweep for interactive SSH"
    hunt.narrative = "one host answered"
    hunt.report = {"affected_hosts": [DOSSIER_HOST], "findings": []}

    async def _go() -> str:
        engine, ctx = await _ctx_with_dossier(settings_kratos)
        try:
            return await hcm._hunt_chat_seed_block(ctx, hunt)
        finally:
            await engine.dispose()

    seed = asyncio.run(_go())
    assert HEADING in seed
    assert "role: hypervisor" in seed


def test_hunt_chat_seed_block_is_composed_before_the_egress_sanitize(
    settings_kratos: Settings,
) -> None:
    """The hunt chat now runs on the shared engine, which composes the seed +
    dossier into the system prompt and sanitizes the WHOLE string at the egress
    boundary. This proves the seed's addresses reach that sweep — sanitizing the
    seed and THEN appending the dossier would leak the block in the clear while
    every assertion about the seed helper's own output still passed.

    It drives ``_run_turn`` (the manager's entry to ``run_chat_turn``) and reads
    the system prompt the agent was actually constructed with.
    """
    from soc_ai.agent.egress_guard import EgressGuard
    from soc_ai.dossier.prompt import HEADING
    from soc_ai.webui import hunt_console_manager as hcm

    settings_kratos.analyst_cloud_redaction = True
    settings_kratos.hunt_chat_turn_timeout_s = 180

    hunt = MagicMock()
    hunt.id = "hunt-1"
    hunt.objective = f"did {DOSSIER_HOST} answer SSH?"
    hunt.narrative = "one host answered"
    hunt.report = {"findings": []}

    handed: list[str] = []
    real_sanitize = EgressGuard.sanitize_text

    def _spy(self: Any, text: str) -> str:
        handed.append(text)
        return real_sanitize(self, text)  # type: ignore[arg-type]

    async def _go() -> str:
        engine, ctx = await _ctx_with_dossier(settings_kratos)
        try:
            state = MagicMock()
            state.settings = settings_kratos
            state.db_sessionmaker = ctx.db_sessionmaker
            agent_mock = MagicMock()
            agent_mock.run = AsyncMock(return_value=MagicMock(output="ok", all_messages=list))
            with (
                patch.object(hcm, "ctx_from_state", lambda _s: ctx),
                patch.object(hcm.hunt_svc, "get_with_events", AsyncMock(return_value=(hunt, []))),
                patch.object(
                    hcm.hunt_svc,
                    "chat_history_for_agent",
                    AsyncMock(return_value=[("user", "was it allowed to?")]),
                ),
                patch.object(hcm.hunt_svc, "finish_chat_assistant", AsyncMock()),
                # The turn body lives in the shared engine now — patch the model
                # and agent builders there. Inventory stubbed so the composition
                # under test is just seed + dossier + primer.
                patch("soc_ai.webui.chat_turn.build_investigator_model", MagicMock()),
                patch("soc_ai.webui.chat_turn.inventory_prompt_block", AsyncMock(return_value="")),
                patch("soc_ai.webui.chat_turn.build_chat_agent") as mock_build,
                patch.object(EgressGuard, "sanitize_text", _spy),
            ):
                mock_build.return_value = agent_mock
                await hcm._run_turn(state, "hunt-1", 7)
            return str(mock_build.call_args.kwargs["system_prompt"])
        finally:
            await engine.dispose()

    built_with = asyncio.run(_go())

    assert any(HEADING in text and DOSSIER_HOST in text for text in handed), (
        "the dossier block never reached sanitize_text — it is being composed "
        "after the egress sweep"
    )
    # What the agent was actually built with carries the block's prose, labelled.
    assert HEADING in built_with
    assert "role: hypervisor" in built_with
    assert DOSSIER_HOST not in built_with


def test_oql_telemetry_docs_accepts_a_data_stream_only_document() -> None:
    """A plane that lives only in `data_stream.dataset` is positively identified.

    Reading `event.dataset` alone dropped 632,523 documents on the development
    grid as "cannot positively identify" — every network_traffic plane, from the
    one sensor watching the live VLANs — so a hunt that found real traffic there
    had its evidence discarded by the corroboration gate and its severity capped.
    """
    from soc_ai.agent.hunt_gates import _oql_telemetry_docs

    hits = [
        {"_id": "streamDOC", "_source": {"data_stream": {"dataset": "network_traffic.dns"}}},
        {"_id": "moduleDOC", "_source": {"event": {"module": "network_traffic"}}},
        {"_id": "bareDOC", "_source": {}},
    ]
    kept = [h["_id"] for h in _oql_telemetry_docs({"hits": hits})]

    assert "streamDOC" in kept
    assert "moduleDOC" in kept
    assert "bareDOC" not in kept, "a document with no identity at all is still not corroborating"


def test_the_alert_exclusion_survives_the_dataset_fallback() -> None:
    """Widening identification must not let a detector corroborate itself."""
    from soc_ai.agent.hunt_gates import _oql_telemetry_docs

    hits = [
        {"_id": "alertDOC", "_source": {"data_stream": {"dataset": "suricata.alert"}}},
        {
            "_id": "kindDOC",
            "_source": {"data_stream": {"dataset": "x.y"}, "event": {"kind": "alert"}},
        },
    ]
    assert _oql_telemetry_docs({"hits": hits}) == []


def test_leads_are_listed_with_the_observations_that_formed_them(client) -> None:
    """A lead is several observations that together are worth looking at, so
    the strip has to show WHICH ones. Two kinds on one entity is the whole
    point of the design and belongs on the chip, not behind a click."""
    import asyncio
    from datetime import UTC, datetime, timedelta

    from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
    from soc_ai.hunting.weight import Kind

    now = datetime(2026, 9, 16, 12, tzinfo=UTC)
    host = ("host", "10.1.10.21")

    async def _seed() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await record_observation(
                db,
                entity_kind=host[0],
                entity_key=host[1],
                kind=Kind.NOVEL_DESTINATION,
                spec_id="p1",
                fingerprint=content_fingerprint("peers_out", "140.82.121.4"),
                summary="first connection to 140.82.121.4",
                now=now - timedelta(hours=20),
            )
            await record_observation(
                db,
                entity_kind=host[0],
                entity_key=host[1],
                kind=Kind.OFF_HOURS,
                spec_id="p2",
                fingerprint=content_fingerprint("hour", "19"),
                summary="active at 19:00",
                now=now - timedelta(hours=20),
            )
            await record_observation(
                db,
                entity_kind=host[0],
                entity_key=host[1],
                kind=Kind.NOVEL_CONSUMED_PORT,
                spec_id="p3",
                fingerprint=content_fingerprint("consumed_ports", "1234"),
                summary="first outbound on tcp/1234",
                now=now,
            )
            await form_leads(db, entity_keys=[host], now=now)

    asyncio.run(_seed())
    leads = client.get("/api/v1/leads").json()
    assert len(leads) == 1
    lead = leads[0]
    assert lead["status"] == "open" and lead["shadow"] is False
    assert lead["entities"] == [["host", "10.1.10.21"]]
    assert set(lead["kinds"]) == {"novel_destination", "off_hours", "novel_consumed_port"}
    assert lead["weight_at_formation"] > 0.85
    assert {o["kind"] for o in lead["observations"]} == set(lead["kinds"])
    assert any("tcp/1234" in (o["summary"] or "") for o in lead["observations"])

    assert client.get("/api/v1/leads?status=dismissed").json() == []


def test_promoting_a_finding_records_an_observation_on_its_hosts(client: TestClient) -> None:
    """An analyst's promotion counts toward leads on the hosts it names.

    The analyst read the finding and acted on it. That judgement is worth as
    much as a catalog hit, so it joins the same observations table.
    """
    from soc_ai.so_client.elastic import ElasticClient, EsSearchResult
    from soc_ai.store.models import EntityObservation
    from sqlalchemy import select

    finding = {
        "title": "RC4 ticket for svc_sql",
        "detail": "One host requested an RC4 service ticket.",
        "severity": "high",
        "hosts": ["10.1.2.3"],
        "citations": ["tel-doc-000001"],
    }

    async def _seed() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(db, objective="hunt for kerberoasting", started_by="admin")
            await hunt_svc.finalize(db, hunt.id, status="complete", report={"findings": [finding]})
            return hunt.id

    hunt_id = asyncio.run(_seed())

    fake_mgr = AsyncMock()
    fake_mgr.start = AsyncMock(return_value="01INVESTIGATION00000000000")
    hit = {"_id": "tel-doc-000001", "_source": {"event": {"dataset": "zeek.conn"}}}
    with (
        patch("soc_ai.api.webui.routes_hunts.hunt_manager.get_manager", return_value=fake_mgr),
        patch.object(
            ElasticClient,
            "search",
            AsyncMock(return_value=EsSearchResult(total=1, took_ms=1, hits=[hit])),
        ),
    ):
        resp = client.post(f"/api/v1/hunts/{hunt_id}/findings/0/investigate")
    assert resp.status_code == 200

    async def _read() -> list[Any]:
        async with client.app.state.db_sessionmaker() as db:
            return list((await db.execute(select(EntityObservation))).scalars())

    rows = asyncio.run(_read())
    assert [r.entity_key for r in rows] == ["10.1.2.3"]
    assert rows[0].kind == "hunt_finding"
    assert rows[0].source == "hunt"


def _seed_lead(client: TestClient) -> int:
    """One lead on one host, from a new destination and off-hours activity.

    A new destination is worth 0.5 and off-hours activity is worth 0.3. The
    pair is worth 0.8, below the 0.85 default. The seed names its own
    threshold so the two kinds form one lead.
    """
    import asyncio
    from datetime import UTC, datetime

    from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
    from soc_ai.hunting.weight import Kind

    async def go() -> int:
        # Born one hour ago, not at a fixed date: the weight floors to zero a
        # few days after any fixed date, and the test then fails by the calendar.
        now = datetime.now(UTC) - timedelta(hours=1)
        async with client.app.state.db_sessionmaker() as db:
            await record_observation(
                db,
                entity_kind="host",
                entity_key="10.1.2.3",
                kind=Kind.NOVEL_DESTINATION,
                spec_id="s",
                fingerprint=content_fingerprint("peers_out", "203.0.113.9"),
                summary="new outbound peer for this host: 203.0.113.9 (seen once)",
                evidence={"sample_ids": ["tel-doc-000003"]},
                now=now,
            )
            await record_observation(
                db,
                entity_kind="host",
                entity_key="10.1.2.3",
                kind=Kind.OFF_HOURS,
                spec_id="p",
                fingerprint=content_fingerprint("active_hours", "3"),
                summary="active around 03:00 UTC, outside the hours this host is normally active",
                now=now,
            )
            outcome = await form_leads(
                db, entity_keys=[("host", "10.1.2.3")], now=now, threshold=0.7
            )
            return outcome.formed[0]

    return asyncio.run(go())


def test_the_lead_page_shows_and_decays_from_the_event_time(client: TestClient) -> None:
    """An observation written now for an event twenty hours old. The page reads
    the event time beside the record time, and its live weight is the weight of
    a twenty-hour-old event. It read as new on the sweep that found it."""
    import asyncio
    from datetime import UTC, datetime

    from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
    from soc_ai.hunting.weight import DEFAULT_HALF_LIFE_HOURS, Kind, birth_weight

    now = datetime.now(UTC)
    event = now - timedelta(hours=20)

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            await record_observation(
                db,
                entity_kind="host",
                entity_key="192.0.2.44",
                kind=Kind.NOVEL_SERVED_PORT,
                spec_id="s",
                fingerprint=content_fingerprint("served_ports", "4444"),
                summary="port 4444 is new on this host",
                now=now,
                observed_at=event,
            )
            await record_observation(
                db,
                entity_kind="host",
                entity_key="192.0.2.44",
                kind=Kind.NOVEL_DESTINATION,
                spec_id="p",
                fingerprint=content_fingerprint("peers_out", "203.0.113.9"),
                summary="new outbound peer 203.0.113.9",
                now=now,
            )
            outcome = await form_leads(db, entity_keys=[("host", "192.0.2.44")], now=now)
            return outcome.formed[0]

    lead_id = asyncio.run(go())
    body = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    by_kind = {o["kind"]: o for o in body["observations"]}
    port = by_kind["novel_served_port"]
    assert port["observed_at"] is not None
    assert datetime.fromisoformat(port["observed_at"]) == event
    assert datetime.fromisoformat(port["born_at"]) == now
    expected = birth_weight(Kind.NOVEL_SERVED_PORT) * 0.5 ** (20 / DEFAULT_HALF_LIFE_HOURS)
    assert port["weight_now"] == pytest.approx(expected, abs=0.01)
    # The observation with no event time keeps the record time as its clock.
    assert by_kind["novel_destination"]["observed_at"] is None
    assert by_kind["novel_destination"]["weight_now"] == pytest.approx(0.5, abs=0.01)
    # The page lists the newest EVENT first.
    assert [o["kind"] for o in body["observations"]] == ["novel_destination", "novel_served_port"]

    strip = client.get("/api/v1/leads?status=all").json()
    assert isinstance(strip, list), strip
    listed = next(lead for lead in strip if lead["id"] == lead_id)
    assert {o["kind"]: o["observed_at"] is not None for o in listed["observations"]} == {
        "novel_served_port": True,
        "novel_destination": False,
    }


def test_the_lead_page_and_the_host_page_carry_the_statistic_and_the_query(
    client: TestClient,
) -> None:
    """The observation carries its evidence in columns. The lead page reads the
    statistic, the documents and the query. The host page reads the statistic."""
    import asyncio
    from datetime import UTC, datetime

    from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
    from soc_ai.hunting.weight import Kind

    now = datetime.now(UTC)
    query = 'destination.ip:"192.0.2.45" AND destination.port:4444 | groupby source.ip'

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            await record_observation(
                db,
                entity_kind="host",
                entity_key="192.0.2.45",
                kind=Kind.NOVEL_SERVED_PORT,
                spec_id="s",
                fingerprint=content_fingerprint("served_ports", "4444"),
                summary="port 4444 is new on this host",
                evidence={"sample_ids": ["doc-1", "doc-2"]},
                now=now,
                statistic="documents",
                statistic_value=6.0,
                baseline_value=2.0,
                rerun_query=query,
            )
            await record_observation(
                db,
                entity_kind="host",
                entity_key="192.0.2.45",
                kind=Kind.NOVEL_DESTINATION,
                spec_id="p",
                fingerprint=content_fingerprint("peers_out", "203.0.113.9"),
                summary="new outbound peer 203.0.113.9",
                now=now,
            )
            outcome = await form_leads(db, entity_keys=[("host", "192.0.2.45")], now=now)
            return outcome.formed[0]

    lead_id = asyncio.run(go())
    body = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    by_kind = {o["kind"]: o for o in body["observations"]}
    port = by_kind["novel_served_port"]
    assert port["statistic"] == "documents"
    assert port["statistic_value"] == 6.0
    assert port["baseline_value"] == 2.0
    assert port["document_ids"] == ["doc-1", "doc-2"]
    assert port["rerun_query"] == query
    # Negative control: a row with no statistic carries none.
    peer = by_kind["novel_destination"]
    assert peer["statistic"] is None and peer["rerun_query"] is None
    assert peer["document_ids"] == []

    host = client.get("/api/v1/hunts/observations?entity=192.0.2.45").json()
    rows = {o["kind"]: o for o in host["observations"]}
    assert rows["novel_served_port"]["statistic"] == "documents"
    assert rows["novel_served_port"]["statistic_value"] == 6.0
    assert rows["novel_served_port"]["baseline_value"] == 2.0
    assert rows["novel_destination"]["statistic"] is None


def test_lead_detail_carries_the_timeline_and_the_live_weight(client: TestClient) -> None:
    lead_id = _seed_lead(client)
    res = client.get(f"/api/v1/hunts/leads/{lead_id}")
    assert res.status_code == 200
    body = res.json()
    assert body["id"] == lead_id and body["status"] == "open"
    assert {o["kind"] for o in body["observations"]} == {"novel_destination", "off_hours"}
    assert (
        body["observations"][0]["evidence"] is not None
        or body["observations"][1]["evidence"] is not None
    )
    assert 0 < body["weight_now"] <= body["weight_at_formation"] + 1e-9
    assert body["dismiss_reasons"] == [
        "expected_for_role",
        "known_change",
        "benign_repeat",
        "bad_baseline",
        "authorized_test",
        "duplicate",
        "bad_analytic_logic",
        "lab_host",
        "other",
    ]
    assert client.get("/api/v1/hunts/leads/999999").status_code == 404


def test_dismissing_a_lead_needs_a_reason(client: TestClient) -> None:
    lead_id = _seed_lead(client)
    bad = client.post(f"/api/v1/hunts/leads/{lead_id}/dismiss", json={"reason": "meh"})
    assert bad.status_code == 422
    res = client.post(
        f"/api/v1/hunts/leads/{lead_id}/dismiss",
        json={"reason": "known_change", "note": "patch window"},
    )
    assert res.status_code == 200
    assert res.json()["status"] == "dismissed"
    assert res.json()["dismissed_reason"] == "known_change"


@pytest.mark.parametrize(
    "reason", ["authorized_test", "duplicate", "bad_analytic_logic", "lab_host"]
)
def test_the_four_analyst_reasons_dismiss_a_lead(client: TestClient, reason: str) -> None:
    # C9: the reasons an analyst uses besides the baseline ones. Each fits the
    # 32-character column and reaches the record as given.
    lead_id = _seed_lead(client)
    res = client.post(f"/api/v1/hunts/leads/{lead_id}/dismiss", json={"reason": reason})
    assert res.status_code == 200
    assert res.json()["dismissed_reason"] == reason
    assert res.json()["decisions"][-1]["reason"] == reason


def test_a_reason_close_to_a_real_one_is_still_refused(client: TestClient) -> None:
    # Negative control for the list above: the route checks the exact word.
    lead_id = _seed_lead(client)
    res = client.post(f"/api/v1/hunts/leads/{lead_id}/dismiss", json={"reason": "lab host"})
    assert res.status_code == 422
    assert "lab_host" in res.json()["detail"]["hint"]


def test_hunting_a_lead_starts_a_lead_hunt_and_marks_the_lead(
    client: TestClient, settings_kratos: Settings
) -> None:
    import time

    from soc_ai.so_client.elastic import EsSearchResult

    lead_id = _seed_lead(client)
    with (
        patch(
            "soc_ai.api.hunt_runner.build_investigator_model",
            return_value=TestModel(
                call_tools=["t_query_events_oql"], custom_output_args=FAKE_REPORT
            ),
        ),
        patch(
            "soc_ai.agent.toolset.query_events_oql",
            AsyncMock(return_value=EsSearchResult(total=0, took_ms=1)),
        ),
    ):
        res = client.post(f"/api/v1/hunts/leads/{lead_id}/hunt")
        assert res.status_code == 200
        hunt_id = res.json()["hunt_id"]
        out = None
        for _ in range(300):  # up to ~30s on a loaded runner
            out = _read_hunt(settings_kratos, hunt_id)
            if out is not None and out["status"] in ("complete", "error"):
                break
            time.sleep(0.1)
    assert out is not None and out["status"] == "complete"
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["status"] == "hunting" and detail["hunt_id"] == hunt_id
    # The detail page reads Hunted from the same fields as the list.
    assert detail["hunt_status"] == "complete"
    assert detail["hunt_outcome_label"]
    listed = next(
        lead for lead in client.get("/api/v1/leads?status=hunting").json() if lead["id"] == lead_id
    )
    assert listed["hunt_status"] == "complete"
    assert listed["hunt_outcome_label"] == detail["hunt_outcome_label"]
    row = next(h for h in client.get("/api/v1/hunts?kind=lead").json() if h["id"] == hunt_id)
    assert row["starter"] == "lead" and row["leadId"] == lead_id
    assert row["objective"].startswith(f"[lead {lead_id}] ")


def test_hunt_again_on_a_hunted_lead_starts_a_second_hunt(
    client: TestClient, settings_kratos: Settings
) -> None:
    """A finished hunt does not block the next. The lead names the newest one."""
    import asyncio
    import time

    from soc_ai.so_client.elastic import EsSearchResult

    lead_id = _seed_lead(client)

    async def attach_finished() -> None:
        from soc_ai.store import leads as leads_store
        from soc_ai.store.models import Hunt

        async with client.app.state.db_sessionmaker() as db:
            db.add(
                Hunt(
                    id="01HUNTDONE",
                    objective="o",
                    objective_hash="x",
                    started_by="auto-hunt",
                    kind="lead",
                    starter="lead",
                    status="complete",
                    lead_id=lead_id,
                    report={
                        "findings": [{"title": "Beaconing to a rare external address"}],
                        "narrative": "n",
                    },
                )
            )
            await db.commit()
            await leads_store.mark_hunting(db, lead_id, hunt_id="01HUNTDONE")

    asyncio.run(attach_finished())
    with (
        patch(
            "soc_ai.api.hunt_runner.build_investigator_model",
            return_value=TestModel(
                call_tools=["t_query_events_oql"], custom_output_args=FAKE_REPORT
            ),
        ),
        patch(
            "soc_ai.agent.toolset.query_events_oql",
            AsyncMock(return_value=EsSearchResult(total=0, took_ms=1)),
        ),
    ):
        res = client.post(f"/api/v1/hunts/leads/{lead_id}/hunt")
        assert res.status_code == 200
        body = res.json()
        assert body["hunt_id"] != "01HUNTDONE" and "existing" not in body
        out = None
        for _ in range(300):  # up to ~30s on a loaded runner
            out = _read_hunt(settings_kratos, body["hunt_id"])
            if out is not None and out["status"] in ("complete", "error"):
                break
            time.sleep(0.1)
    assert out is not None and out["status"] == "complete"
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["hunt_id"] == body["hunt_id"] and detail["status"] == "hunting"
    on_lead = {
        h["id"] for h in client.get("/api/v1/hunts?kind=lead").json() if h["leadId"] == lead_id
    }
    assert on_lead == {"01HUNTDONE", body["hunt_id"]}


def test_a_lead_hunt_that_finds_no_threat_closes_the_lead(
    client: TestClient, settings_kratos: Settings
) -> None:
    """The route path end to end: the hunt lands clean, the lead reads Closed."""
    import time

    from soc_ai.so_client.elastic import EsSearchResult

    lead_id = _seed_lead(client)
    clean = HuntReport(narrative="Nothing notable on this host.")
    with (
        patch(
            "soc_ai.api.hunt_runner.build_investigator_model",
            return_value=TestModel(call_tools=["t_query_events_oql"], custom_output_args=clean),
        ),
        patch(
            "soc_ai.agent.toolset.query_events_oql",
            AsyncMock(return_value=EsSearchResult(total=0, took_ms=1)),
        ),
    ):
        res = client.post(f"/api/v1/hunts/leads/{lead_id}/hunt")
        assert res.status_code == 200
        hunt_id = res.json()["hunt_id"]
        detail = None
        for _ in range(300):  # up to ~30s on a loaded runner
            detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
            if detail["status"] == "dismissed":
                break
            time.sleep(0.1)
    assert detail is not None and detail["status"] == "dismissed"
    assert detail["dismissed_reason"] == "hunt_clean" and detail["dismissed_by"] == "auto-hunt"
    assert detail["hunt_id"] == hunt_id and detail["hunt_status"] == "complete"
    assert detail["hunt_outcome_label"] == "No threat found"
    assert lead_id in _lead_set(client, "closed")
    assert lead_id not in _lead_set(client, "needs_decision")
    # What a second click does depends on whether the hunt has finished:
    # test_hunting_a_lead_whose_hunt_still_runs_returns_it and
    # test_hunting_a_lead_whose_hunt_finished_starts_a_new_one pin both.


def test_every_kind_has_analyst_words() -> None:
    """A column name is not a label. Every kind the app records has one."""
    from soc_ai.api.webui.kind_labels import KIND_LABEL, kind_label
    from soc_ai.hunting.weight import Kind

    assert kind_label("novel_served_port") == "new served port"
    assert kind_label("novel_binding") == "first logon here"
    for kind in Kind:
        assert str(kind.value) in KIND_LABEL, kind
    # A kind with no entry still reads. The gap shows in the product.
    assert kind_label("some_new_kind") == "some new kind"
    assert kind_label(None) == ""


def test_a_lead_carries_the_analyst_words_for_its_kinds(client: TestClient) -> None:
    lead_id = _seed_lead(client)
    row = next(lead for lead in client.get("/api/v1/leads").json() if lead["id"] == lead_id)
    assert set(row["kinds"]) == {"novel_destination", "off_hours"}
    assert set(row["kind_labels"]) == {"new destination", "off hours"}
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert set(detail["kind_labels"]) == {"new destination", "off hours"}
    assert {o["kind_label"] for o in detail["observations"]} == {"new destination", "off hours"}


def _seed_profile_lead(client: TestClient) -> int:
    """A lead of profile departures. They carry no document ids."""
    import asyncio
    from datetime import UTC, datetime

    from soc_ai.hunting.leads import content_fingerprint, form_leads, record_observation
    from soc_ai.hunting.weight import Kind

    async def go() -> int:
        # Born one hour ago, not at a fixed date: the weight floors to zero a
        # few days after any fixed date, and the test then fails by the calendar.
        now = datetime.now(UTC) - timedelta(hours=1)
        async with client.app.state.db_sessionmaker() as db:
            await record_observation(
                db,
                entity_kind="host",
                entity_key="10.9.9.9",
                kind=Kind.NOVEL_PROCESS,
                spec_id="s",
                fingerprint=content_fingerprint("process", "rundll32.exe"),
                summary="a process this host has not run before: rundll32.exe",
                now=now,
            )
            await record_observation(
                db,
                entity_kind="host",
                entity_key="10.9.9.9",
                kind=Kind.OFF_HOURS,
                spec_id="p",
                fingerprint=content_fingerprint("active_hours", "3"),
                summary="active around 03:00 UTC, outside the hours this host is normally active",
                now=now,
            )
            outcome = await form_leads(
                db, entity_keys=[("host", "10.9.9.9")], now=now, threshold=0.7
            )
            return outcome.formed[0]

    return asyncio.run(go())


def _attach_complete_hunt(
    client: TestClient,
    lead_id: int,
    *,
    objective: str = "read 10.1.2.3 after a new peer and off-hours work",
    narrative: str = "The host reached a new peer outside the hours it works.",
    findings: list[dict[str, Any]] | None = None,
) -> str:
    """Give the lead a finished hunt, the way the auto-hunt loop does."""

    async def go() -> str:
        from soc_ai.store import leads as leads_store

        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(
                db, objective=objective, started_by="loop", kind="lead", starter="lead"
            )
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                narrative=narrative,
                report={"findings": list(findings or [])},
            )
            await leads_store.mark_hunting(db, lead_id, hunt_id=hunt.id)
            return hunt.id

    return asyncio.run(go())


def test_promoting_a_lead_with_no_finished_hunt_is_refused(client: TestClient) -> None:
    """The investigation reads the hunt's findings. With no hunt there are none.

    The auto-hunt loop starts a hunt as a lead forms, so this is the rare path:
    the loop is off, or behind.
    """
    lead_id = _seed_lead(client)
    start = AsyncMock(return_value="01INVNEVER")
    with patch("soc_ai.api.webui.routes_hunts._start_promotion", start):
        res = client.post(f"/api/v1/hunts/leads/{lead_id}/promote")
    assert res.status_code == 409, res.text
    detail = res.json()["detail"]
    assert detail["reason"] == "lead_not_hunted"
    assert detail["hint"] == ("Hunt this lead first. The investigation reads the hunt's findings.")
    start.assert_not_awaited()
    assert client.get(f"/api/v1/hunts/leads/{lead_id}").json()["status"] == "open"


def test_promoting_a_lead_whose_hunt_still_runs_says_so(client: TestClient) -> None:
    """A running hunt has no report yet. The refusal names the running hunt."""
    lead_id = _seed_lead(client)

    async def go() -> None:
        from soc_ai.store import leads as leads_store

        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(
                db, objective="still going", started_by="loop", kind="lead", starter="lead"
            )
            await leads_store.mark_hunting(db, lead_id, hunt_id=hunt.id)

    asyncio.run(go())
    res = client.post(f"/api/v1/hunts/leads/{lead_id}/promote")
    assert res.status_code == 409, res.text
    detail = res.json()["detail"]
    assert detail["reason"] == "lead_not_hunted"
    assert "still running" in detail["hint"]


def test_promoting_a_lead_with_no_cited_documents_is_refused_before_the_grid(
    client: TestClient,
) -> None:
    """An investigation of nothing burns a model call and lands an empty verdict."""
    lead_id = _seed_profile_lead(client)
    _attach_complete_hunt(client, lead_id, findings=[])
    start = AsyncMock(return_value="01INVNEVER")
    with patch("soc_ai.api.webui.routes_hunts._start_promotion", start):
        res = client.post(f"/api/v1/hunts/leads/{lead_id}/promote")
    assert res.status_code == 422, res.text
    detail = res.json()["detail"]
    assert detail["reason"] == "no_citations"
    assert "no documents" in detail["hint"]
    start.assert_not_awaited()
    assert client.get(f"/api/v1/hunts/leads/{lead_id}").json()["status"] == "hunting"


def test_a_closed_lead_refuses_a_hunt_and_a_promotion(client: TestClient) -> None:
    """A dismissed lead starts nothing. The refusal names the dismissal."""
    lead_id = _seed_lead(client)
    client.post(
        f"/api/v1/hunts/leads/{lead_id}/dismiss",
        json={"reason": "known_change", "note": "patch window"},
    )
    for route in ("hunt", "promote"):
        res = client.post(f"/api/v1/hunts/leads/{lead_id}/{route}")
        assert res.status_code == 409, (route, res.text)
        detail = res.json()["detail"]
        assert detail["reason"] == "lead_is_closed"
        assert f"dismissed lead {lead_id} on " in detail["hint"]
        # The console prints the hint: the reason in words, and no stored code.
        assert "Reason: A known change. Reopen" in detail["hint"]
        assert "known_change" not in detail["hint"]


def test_a_second_dismissal_answers_200_and_changes_nothing(client: TestClient) -> None:
    lead_id = _seed_lead(client)
    first = client.post(
        f"/api/v1/hunts/leads/{lead_id}/dismiss",
        json={"reason": "known_change", "note": "patch window"},
    ).json()
    second = client.post(
        f"/api/v1/hunts/leads/{lead_id}/dismiss",
        json={"reason": "bad_baseline", "note": "changed my mind"},
    )
    assert second.status_code == 200
    body = second.json()
    assert body["dismissed_reason"] == first["dismissed_reason"] == "known_change"
    assert body["dismissed_note"] == "patch window"
    assert body["dismissed_at"] == first["dismissed_at"]


def test_reopening_a_lead_keeps_the_dismissal_as_history(client: TestClient) -> None:
    """RH2/RA21: the dismissal is history in `decisions`, never the current state.

    A reopened lead carried benign_repeat in dismissed_reason, so the header
    read the old dismissal as current. A dismiss after the reopen wrote over
    the first one (RH3). A promotion was in no timeline at all.
    """
    lead_id = _seed_lead(client)
    client.post(
        f"/api/v1/hunts/leads/{lead_id}/dismiss",
        json={"reason": "benign_repeat", "note": "seen before"},
    )
    res = client.post(f"/api/v1/hunts/leads/{lead_id}/reopen")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "open"
    assert body["dismissed_reason"] is None and body["dismissed_at"] is None
    assert [d["action"] for d in body["decisions"]] == ["dismissed", "reopened"]
    assert body["decisions"][0]["reason"] == "benign_repeat"
    assert body["decisions"][0]["note"] == "seen before"
    assert body["decisions"][0]["at"].endswith("Z")
    client.post(f"/api/v1/hunts/leads/{lead_id}/dismiss", json={"reason": "known_change"})
    body = client.post(f"/api/v1/hunts/leads/{lead_id}/reopen").json()
    assert [d["action"] for d in body["decisions"]] == [
        "dismissed",
        "reopened",
        "dismissed",
        "reopened",
    ]
    listed = client.get("/api/v1/leads?status=all").json()
    row = next(r for r in listed if r["id"] == lead_id)
    assert row["dismissed_reason"] is None and row["dismissed_at"] is None
    assert client.post("/api/v1/hunts/leads/999999/reopen").status_code == 404


def test_hunting_a_lead_that_is_already_hunting_says_the_hunt_exists(client: TestClient) -> None:
    """The second click while the hunt runs must not start a second hunt, and must say so."""
    import asyncio

    lead_id = _seed_lead(client)

    async def attach() -> None:
        from soc_ai.store import leads as leads_store
        from soc_ai.store.models import Hunt

        async with client.app.state.db_sessionmaker() as db:
            db.add(
                Hunt(
                    id="01HUNTEXISTING",
                    objective="o",
                    objective_hash="x",
                    started_by="admin",
                    kind="lead",
                    starter="lead",
                    status="running",
                    lead_id=lead_id,
                )
            )
            await db.commit()
            await leads_store.mark_hunting(db, lead_id, hunt_id="01HUNTEXISTING")

    asyncio.run(attach())
    res = client.post(f"/api/v1/hunts/leads/{lead_id}/hunt")
    assert res.status_code == 200
    assert res.json() == {"hunt_id": "01HUNTEXISTING", "existing": "true"}


def test_hunting_a_lead_whose_hunt_still_runs_returns_it(client: TestClient) -> None:
    """A running hunt is the hunt. The click lands on it rather than beside it."""
    lead_id = _seed_lead_row(client, status="hunting", hunt_status="running")
    res = client.post(f"/api/v1/hunts/leads/{lead_id}/hunt")
    assert res.status_code == 200
    assert res.json() == {"hunt_id": "lead-hunt-hunting-running", "existing": "true"}


def test_hunting_a_lead_whose_hunt_finished_starts_a_new_one(
    client: TestClient, settings_kratos: Settings
) -> None:
    """Hunt again on a finished hunt starts another one.

    The page offers Start another hunt on a lead whose hunt has landed, and a
    second hunt is a real thing to want after a visibility gap or a failed
    run. The route used to answer with the old hunt, so the control never did
    what it said.
    """
    import time

    from soc_ai.so_client.elastic import EsSearchResult

    lead_id = _seed_lead(client)
    old_hunt_id = _attach_complete_hunt(client, lead_id)
    with (
        patch(
            "soc_ai.api.hunt_runner.build_investigator_model",
            return_value=TestModel(
                call_tools=["t_query_events_oql"], custom_output_args=FAKE_REPORT
            ),
        ),
        patch(
            "soc_ai.agent.toolset.query_events_oql",
            AsyncMock(return_value=EsSearchResult(total=0, took_ms=1)),
        ),
    ):
        res = client.post(f"/api/v1/hunts/leads/{lead_id}/hunt")
        assert res.status_code == 200, res.text
        assert "existing" not in res.json()
        new_hunt_id = res.json()["hunt_id"]
        assert new_hunt_id != old_hunt_id
        out = None
        for _ in range(300):  # up to ~30s on a loaded runner
            out = _read_hunt(settings_kratos, new_hunt_id)
            if out is not None and out["status"] in ("complete", "error"):
                break
            time.sleep(0.1)
    assert out is not None and out["status"] == "complete"
    assert client.get(f"/api/v1/hunts/{new_hunt_id}").status_code == 200
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["status"] == "hunting" and detail["hunt_id"] == new_hunt_id
    # The first hunt is history, not gone.
    assert client.get(f"/api/v1/hunts/{old_hunt_id}").status_code == 200


def test_deleting_a_hunt_clears_the_lead_that_started_it(
    client: TestClient, settings_kratos: Settings
) -> None:
    """A lead whose hunt was deleted is open again, and can take another hunt.

    ``Lead.hunt_id`` carries no foreign key. The lead used to keep the dead
    id under a ``hunting`` status: Hunt answered with an id that 404s,
    Promote refused it, the loop skipped it, and Needs decision listed it
    with nothing to decide.
    """
    from soc_ai.so_client.elastic import EsSearchResult

    lead_id = _seed_lead_row(client, status="hunting", hunt_status="complete")
    resp = client.delete("/api/v1/hunts/lead-hunt-hunting-complete")
    assert resp.status_code == 200

    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["status"] == "open" and detail["hunt_id"] is None

    with (
        patch(
            "soc_ai.api.hunt_runner.build_investigator_model",
            return_value=TestModel(
                call_tools=["t_query_events_oql"], custom_output_args=FAKE_REPORT
            ),
        ),
        patch(
            "soc_ai.agent.toolset.query_events_oql",
            AsyncMock(return_value=EsSearchResult(total=0, took_ms=1)),
        ),
    ):
        res = client.post(f"/api/v1/hunts/leads/{lead_id}/hunt")
    assert res.status_code == 200, res.text
    assert "existing" not in res.json()
    assert res.json()["hunt_id"] != "lead-hunt-hunting-complete"


def test_promoting_a_lead_investigates_its_hunt(client: TestClient) -> None:
    """The subject is the hunt, not the one document the lead cited hardest."""
    from types import SimpleNamespace

    from soc_ai.so_client.elastic import ElasticClient, EsSearchResult

    lead_id = _seed_lead(client)
    hunt_id = _attach_complete_hunt(
        client,
        lead_id,
        objective="read 10.1.2.3 after a new peer and off-hours work",
        findings=[
            {
                "title": "Outbound to a host this one has never reached",
                "detail": "One long connection to 203.0.113.9.",
                "hosts": ["10.1.2.3"],
                "citations": ["tel-doc-000002"],
            }
        ],
    )
    hits = [
        {"_id": "tel-doc-000002", "_source": {"event": {"dataset": "zeek.conn"}}},
        {"_id": "tel-doc-000003", "_source": {"event": {"dataset": "zeek.conn"}}},
    ]
    start = AsyncMock(return_value="01INVLEAD")
    with (
        patch.object(
            ElasticClient,
            "search",
            AsyncMock(return_value=EsSearchResult(total=2, took_ms=1, hits=hits)),
        ),
        patch(
            "soc_ai.api.webui.routes_hunts.hunt_manager.get_manager",
            return_value=SimpleNamespace(start=start),
        ),
    ):
        res = client.post(f"/api/v1/hunts/leads/{lead_id}/promote")
    assert res.status_code == 200, res.text
    assert res.json()["investigation_id"] == "01INVLEAD"
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["status"] == "promoted" and detail["investigation_id"] == "01INVLEAD"

    subject = start.await_args.kwargs["subject"]
    assert subject is not None
    assert subject.hunt_id == hunt_id
    assert subject.lead_id == lead_id
    assert subject.objective.startswith("read 10.1.2.3")
    # The hunt's finding leads the document order, and the lead's own cited
    # document is in the subject too.
    assert subject.document_ids[0] == "tel-doc-000002"
    assert "tel-doc-000003" in subject.document_ids
    assert {o.kind for o in subject.observations} == {"novel_destination", "off_hours"}
    record = subject.as_record()
    assert record["type"] == "hunt" and record["hunt_id"] == hunt_id
    assert record["lead_id"] == lead_id
    assert record["finding_ordinals"] == [0]


def test_promoting_a_lead_twice_returns_the_same_investigation(client: TestClient) -> None:
    """The second click must not start a second investigation."""
    from types import SimpleNamespace

    from soc_ai.so_client.elastic import ElasticClient, EsSearchResult

    lead_id = _seed_lead(client)
    _attach_complete_hunt(
        client,
        lead_id,
        findings=[{"title": "A new peer", "citations": ["tel-doc-000002"]}],
    )
    hits = [{"_id": "tel-doc-000002", "_source": {"event": {"dataset": "zeek.conn"}}}]
    start = AsyncMock(return_value="01INVLEAD")
    with (
        patch.object(
            ElasticClient,
            "search",
            AsyncMock(return_value=EsSearchResult(total=1, took_ms=1, hits=hits)),
        ),
        patch(
            "soc_ai.api.webui.routes_hunts.hunt_manager.get_manager",
            return_value=SimpleNamespace(start=start),
        ),
    ):
        first = client.post(f"/api/v1/hunts/leads/{lead_id}/promote")
        second = client.post(f"/api/v1/hunts/leads/{lead_id}/promote")
    assert first.status_code == 200 and second.status_code == 200
    assert second.json() == {"investigation_id": "01INVLEAD", "existing": "true"}
    assert start.await_count == 1


def test_promoting_a_reopened_lead_starts_a_new_investigation(client: TestClient) -> None:
    """A reopened lead is open to decide again, and Promote is one of the decisions.

    The reopen keeps the old investigation id as history. The route used to
    read the id alone and answer with it, so a reopened lead could never be
    promoted again, and a lead whose investigation had been deleted reported
    a promotion that linked to nothing.
    """
    from types import SimpleNamespace

    from soc_ai.so_client.elastic import ElasticClient, EsSearchResult
    from soc_ai.store import leads as leads_store

    lead_id = _seed_lead(client)
    _attach_complete_hunt(
        client,
        lead_id,
        findings=[{"title": "A new peer", "citations": ["tel-doc-000002"]}],
    )

    async def promote_then_lose_the_record() -> None:
        async with client.app.state.db_sessionmaker() as db:
            await leads_store.mark_promoted(db, lead_id, investigation_id="01INVGONE")

    asyncio.run(promote_then_lose_the_record())
    reopened = client.post(f"/api/v1/hunts/leads/{lead_id}/reopen")
    assert reopened.status_code == 200 and reopened.json()["status"] == "open"

    hits = [{"_id": "tel-doc-000002", "_source": {"event": {"dataset": "zeek.conn"}}}]
    start = AsyncMock(return_value="01INVNEW")
    with (
        patch.object(
            ElasticClient,
            "search",
            AsyncMock(return_value=EsSearchResult(total=1, took_ms=1, hits=hits)),
        ),
        patch(
            "soc_ai.api.webui.routes_hunts.hunt_manager.get_manager",
            return_value=SimpleNamespace(start=start),
        ),
    ):
        first = client.post(f"/api/v1/hunts/leads/{lead_id}/promote")
        second = client.post(f"/api/v1/hunts/leads/{lead_id}/promote")
    assert first.status_code == 200, first.text
    assert first.json() == {"investigation_id": "01INVNEW"}
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["status"] == "promoted" and detail["investigation_id"] == "01INVNEW"
    # Promoted again, the second click lands on the new investigation.
    assert second.json() == {"investigation_id": "01INVNEW", "existing": "true"}
    assert start.await_count == 1


def test_promoting_a_finding_investigates_the_whole_hunt(client: TestClient) -> None:
    """The finding is the subject. The hunt is context.

    The promoted finding's documents come first, the other findings' documents
    follow, and the record the row stores names all of them.
    """
    from types import SimpleNamespace

    from soc_ai.so_client.elastic import ElasticClient, EsSearchResult

    findings = [
        {
            "title": "RC4 ticket for svc_sql",
            "detail": "One host requested an RC4 service ticket.",
            "severity": "high",
            "hosts": ["10.1.2.3"],
            "citations": ["tel-doc-000001"],
        },
        {
            "title": "The same host read the SYSVOL share",
            "hosts": ["10.1.2.3"],
            "citations": ["tel-doc-000002", "not an id"],
        },
    ]

    async def _seed() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(db, objective="hunt for kerberoasting", started_by="admin")
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                narrative="One host asked for an RC4 ticket and then read SYSVOL.",
                report={"findings": findings},
            )
            return hunt.id

    hunt_id = asyncio.run(_seed())
    hits = [
        {"_id": "tel-doc-000002", "_source": {"event": {"dataset": "zeek.files"}}},
        {"_id": "tel-doc-000001", "_source": {"event": {"dataset": "zeek.kerberos"}}},
    ]
    start = AsyncMock(return_value="01INVHUNT")
    with (
        patch.object(
            ElasticClient,
            "search",
            AsyncMock(return_value=EsSearchResult(total=2, took_ms=1, hits=hits)),
        ),
        patch(
            "soc_ai.api.webui.routes_hunts.hunt_manager.get_manager",
            return_value=SimpleNamespace(start=start),
        ),
    ):
        res = client.post(f"/api/v1/hunts/{hunt_id}/findings/1/investigate")
    assert res.status_code == 200, res.text
    assert res.json() == {"investigation_id": "01INVHUNT"}

    kwargs = start.await_args.kwargs
    subject = kwargs["subject"]
    assert subject.hunt_id == hunt_id
    assert subject.objective == "hunt for kerberoasting"
    assert subject.narrative is not None
    assert subject.lead_id is None
    assert subject.finding_ordinals == [0, 1]
    # Finding 1 was promoted, so its document is read first.
    assert subject.document_ids == ["tel-doc-000002", "tel-doc-000001"]
    assert [f.promoted for f in subject.findings] == [False, True]
    # The anchor comes from the subject's own documents. No second grid read.
    assert kwargs["alert_id"] == "tel-doc-000002"
    record = subject.as_record()
    assert record["finding_titles"] == [f["title"] for f in findings]
    assert record["document_ids"] == ["tel-doc-000002", "tel-doc-000001"]
    # Change E. The record states that the run judged one finding.
    assert record["judges"] == "finding"


def test_promoting_the_same_finding_twice_returns_the_first_investigation(
    client: TestClient,
) -> None:
    from types import SimpleNamespace

    from soc_ai.so_client.elastic import ElasticClient, EsSearchResult

    async def _seed() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(db, objective="hunt for beacons", started_by="admin")
            await hunt_svc.finalize(
                db,
                hunt.id,
                status="complete",
                report={"findings": [{"title": "A beacon", "citations": ["tel-doc-000001"]}]},
            )
            return hunt.id

    hunt_id = asyncio.run(_seed())

    async def _record_the_row() -> str:
        """The manager is mocked here, so write the row it would have written."""
        from soc_ai.store import investigations as inv_svc

        async with client.app.state.db_sessionmaker() as db:
            inv = await inv_svc.create(
                db,
                alert_es_id="tel-doc-000001",
                started_by="admin",
                kind="hunt",
                hunt_id=hunt_id,
                finding_ordinal=0,
                subject={"type": "hunt", "hunt_id": hunt_id},
            )
            return inv.id

    hits = [{"_id": "tel-doc-000001", "_source": {"event": {"dataset": "zeek.conn"}}}]
    start = AsyncMock(return_value="01INVHUNT")
    with (
        patch.object(
            ElasticClient,
            "search",
            AsyncMock(return_value=EsSearchResult(total=1, took_ms=1, hits=hits)),
        ),
        patch(
            "soc_ai.api.webui.routes_hunts.hunt_manager.get_manager",
            return_value=SimpleNamespace(start=start),
        ),
    ):
        first = client.post(f"/api/v1/hunts/{hunt_id}/findings/0/investigate")
        row_id = asyncio.run(_record_the_row())
        second = client.post(f"/api/v1/hunts/{hunt_id}/findings/0/investigate")
    assert first.json() == {"investigation_id": "01INVHUNT"}
    assert second.status_code == 200
    assert second.json() == {"investigation_id": row_id, "existing": True}
    assert start.await_count == 1, "a second promotion must reuse the first investigation"


# ---------------------------------------------------------------------------
# Merge 5: a starter names the analytics to run first
# ---------------------------------------------------------------------------


def test_a_template_with_analytics_renders_them_into_the_objective(client: TestClient) -> None:
    from soc_ai.so_client.inventory import GridInventory

    with patch(
        "soc_ai.api.webui.routes_hunts.discover_datasets",
        AsyncMock(return_value=GridInventory(datasets=(), window_minutes=1440, live_events=0)),
    ):
        res = client.post(
            "/api/v1/hunt-templates",
            json={
                "name": "Kerberos sweep",
                "objective_template": "Hunt for service ticket abuse.",
                "analytics": [
                    "identity-4769-rc4-service-ticket",
                    "identity-4768-preauth-disabled",
                ],
            },
        )
    assert res.status_code == 200, res.text
    tpl = res.json()
    assert tpl["analytics"] == [
        "identity-4769-rc4-service-ticket",
        "identity-4768-preauth-disabled",
    ]

    with patch("soc_ai.webui.hunt_console_manager.get_manager") as gm:
        gm.return_value.start = AsyncMock(return_value="01HUNT")
        res = client.post(
            "/api/v1/hunts/chat",
            json={"objective": tpl["objectiveTemplate"], "template_id": tpl["id"]},
        )
        assert res.status_code == 200, res.text
        objective = gm.return_value.start.call_args.kwargs["objective"]
    assert objective.startswith(
        "First run these analytics with t_run_analytic over the last 7 days: "
        "identity-4769-rc4-service-ticket, identity-4768-preauth-disabled."
    )
    assert "Hunt for service ticket abuse." in objective


def test_a_template_without_analytics_leaves_the_objective_alone(client: TestClient) -> None:
    """The prefix appears only if the starter names an analytic."""
    from soc_ai.so_client.inventory import GridInventory

    with patch(
        "soc_ai.api.webui.routes_hunts.discover_datasets",
        AsyncMock(return_value=GridInventory(datasets=(), window_minutes=1440, live_events=0)),
    ):
        tpl = client.post(
            "/api/v1/hunt-templates",
            json={"name": "Plain sweep", "objective_template": "Hunt for lateral movement."},
        ).json()
    assert tpl["analytics"] == []
    with patch("soc_ai.webui.hunt_console_manager.get_manager") as gm:
        gm.return_value.start = AsyncMock(return_value="01HUNT2")
        res = client.post(
            "/api/v1/hunts/chat",
            json={"objective": "Hunt for lateral movement.", "template_id": tpl["id"]},
        )
        assert res.status_code == 200, res.text
        objective = gm.return_value.start.call_args.kwargs["objective"]
    assert objective == "Hunt for lateral movement."


# ---------------------------------------------------------------------------
# Merge 5: draft an analytic from a threat finding
# ---------------------------------------------------------------------------


def test_draft_analytic_from_a_threat_finding_writes_a_candidate(client: TestClient) -> None:
    from soc_ai.detection.analytic_drafter import DraftResult
    from soc_ai.detection.analytic_models import AnalyticDraft
    from soc_ai.hunting.execute import SpecRun
    from soc_ai.hunting.spec import parse_spec

    from tests.test_analytic_drafter import GOOD_YAML

    hunt_id = _seed_complete_hunt(client)
    with (
        patch(
            "soc_ai.api.webui.routes_detection.draft_analytic",
            AsyncMock(
                return_value=DraftResult(
                    AnalyticDraft(spec_yaml=GOOD_YAML, rationale="r"),
                    parse_spec(GOOD_YAML),
                )
            ),
        ),
        patch(
            "soc_ai.api.webui.routes_detection.run_spec",
            AsyncMock(
                return_value=SpecRun(
                    spec_id="local-rc4-ticket-from-workstation",
                    since="now-30d",
                    until="now",
                    blind=False,
                    precondition_docs=1,
                    matched_docs=3,
                    candidates=[],
                )
            ),
        ),
    ):
        res = client.post(f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["analytic_id"] == "local-rc4-ticket-from-workstation"
    assert body["status"] == "candidate"
    assert body["dry_run"]["hit_count"] == 3
    listed = client.get("/api/v1/analytics").json()["analytics"]
    assert any(a["id"] == body["analytic_id"] and a["status"] == "candidate" for a in listed)


def _timeline_events(stamp: str | None) -> list[Any]:
    from soc_ai.store.models import HuntEvent

    def ev(seq: int, kind: str, payload: dict[str, Any]) -> HuntEvent:
        if stamp is not None:
            payload = {**payload, "_at": stamp}
        return HuntEvent(hunt_id="h", sequence=seq, kind=kind, payload=payload)

    return [
        ev(1, "hunt_started", {"objective": "o"}),
        ev(2, "tool_call", {"tool_name": "t_host_summary", "args": {}, "tool_call_id": "a"}),
        ev(3, "tool_call", {"tool_name": "final_result", "args": {}, "tool_call_id": "b"}),
    ]


@pytest.mark.parametrize(
    ("status", "synth"),
    [
        ("complete", "Findings synthesis: done"),
        ("investigating", "Findings synthesis: done"),
        ("cancelled", "Findings synthesis: stopped by a cancel request"),
        ("interrupted", "Findings synthesis: stopped by a service restart"),
        ("error", "Findings synthesis: did not finish"),
        ("running", "Findings synthesis: running"),
    ],
)
def test_the_synthesis_step_settles_with_the_hunt(status: str, synth: str) -> None:
    """F3/RH6: a stored row from a hunt two days old read "Verdict synthesis: running…".

    The rule reads the hunt's status, so an old row with no time stamp reads
    right with no backfill. A hunt ends in findings, so the step says so.
    """
    from soc_ai.api.webui.routes_hunts import _build_hunt_timeline

    steps = _build_hunt_timeline(_timeline_events(None), status)
    titles = [s.title for s in steps]
    assert titles[-1] == synth
    assert not any("Verdict" in t for t in titles)
    if status != "running":
        assert not any(t.endswith(": running") for t in titles), titles
        assert titles[1].endswith("no result recorded")
    assert all(s.time == "" for s in steps)


def test_the_timeline_shows_the_time_the_recorder_stamped() -> None:
    from soc_ai.api.webui.routes_hunts import _build_hunt_timeline

    steps = _build_hunt_timeline(_timeline_events("2026-10-01T09:08:07+00:00"), "complete")
    assert [s.time for s in steps] == ["09:08:07"] * 3
    # The stamp is bookkeeping. It never shows in a step's detail.
    assert all("_at" not in s.detail for s in steps)


async def test_the_recorder_stamps_each_event_and_keeps_the_report_clean(
    settings_kratos: Settings,
) -> None:
    from soc_ai.api.hunt_recorder import HuntRecorder
    from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations

    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    recorder = HuntRecorder(maker, objective="o", started_by="admin")
    hunt_id = await recorder.start()
    assert hunt_id
    await recorder.record("hunt_started", 1, {"objective": "o"})
    await recorder.record("hunt_report", 2, {"findings": [], "narrative": "n"})
    await recorder.finish("complete")
    async with maker() as db:
        got = await hunt_svc.get_with_events(db, hunt_id)
    assert got is not None
    hunt, events = got
    assert all(isinstance(e.payload.get("_at"), str) for e in events)
    assert "_at" not in (hunt.report or {})
    await engine.dispose()


def _draft_patches(
    *,
    cited: Any = None,
    dry: Any = None,
    spec_yaml: str | None = None,
    generalization: dict[str, Any] | None = None,
    real_dry_run: bool = False,
) -> Any:
    """Patch the model call, and optionally the two grid reads, of the draft route.

    ``real_dry_run`` leaves ``run_spec`` unpatched, so the dry run reads the
    app's grid client and a test fakes the grid's answers.
    """
    from contextlib import ExitStack

    from soc_ai.detection.analytic_drafter import DraftResult
    from soc_ai.detection.analytic_models import AnalyticDraft
    from soc_ai.hunting.execute import SpecRun
    from soc_ai.hunting.spec import parse_spec

    from tests.test_analytic_drafter import GOOD_YAML

    text = spec_yaml or GOOD_YAML
    stack = ExitStack()
    model = stack.enter_context(
        patch(
            "soc_ai.api.webui.routes_detection.draft_analytic",
            AsyncMock(
                return_value=DraftResult(
                    AnalyticDraft(spec_yaml=text, rationale="r"),
                    parse_spec(text),
                    generalization,
                )
            ),
        )
    )
    if not real_dry_run:
        stack.enter_context(
            patch(
                "soc_ai.api.webui.routes_detection.run_spec",
                dry
                or AsyncMock(
                    return_value=SpecRun(
                        spec_id="local-rc4-ticket-from-workstation",
                        since="now-30d",
                        until="now",
                        blind=False,
                        precondition_docs=1,
                        matched_docs=2,
                        candidates=[],
                    )
                ),
            )
        )
    stack.enter_context(
        patch(
            "soc_ai.api.webui.routes_detection._resolve_cited_docs",
            cited or AsyncMock(return_value=[]),
        )
    )
    return stack, model


def test_draft_analytic_preview_stores_nothing_and_the_confirm_stores_it(
    client: TestClient,
) -> None:
    """F1: the click drafts and the confirm writes. A retry cannot write twice.

    The console wrote a candidate on one click, aborted at 20 s while the
    server committed, and a retry wrote a second one. Now the preview names
    the id, the confirm stores it with no second model call, and a second
    draft of the same finding answers 409 with the first id.
    """
    hunt_id = _seed_complete_hunt(client)
    stack, model = _draft_patches()
    with stack:
        res = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic", json={"preview": True}
        )
        assert res.status_code == 200, res.text
        preview = res.json()
        assert preview["status"] == "preview"
        assert preview["analytic_id"] == "local-rc4-ticket-from-workstation"
        assert client.get("/api/v1/analytics").json()["counts"].get("candidate", 0) == 0

        res = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic",
            json={"spec_yaml": preview["spec_yaml"]},
        )
        assert res.status_code == 200, res.text
        assert res.json()["analytic_id"] == "local-rc4-ticket-from-workstation"
        assert res.json()["status"] == "candidate"
        assert model.await_count == 1

        again = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic", json={"preview": True}
        )
    assert again.status_code == 409, again.text
    detail = again.json()["detail"]
    assert detail["reason"] == "analytic_exists_for_finding"
    assert detail["analytic_id"] == "local-rc4-ticket-from-workstation"
    assert model.await_count == 1
    finding = client.get(f"/api/v1/hunts/{hunt_id}").json()["findings"][0]
    assert finding["analyticId"] == "local-rc4-ticket-from-workstation"


def test_draft_analytic_works_from_the_stored_finding_when_the_grid_is_slow(
    client: TestClient,
) -> None:
    """RH5: the range answered 503 at 12 s on five of five drafts. The draft degrades."""
    hunt_id = _seed_complete_hunt(client)
    stack, _model = _draft_patches(
        cited=AsyncMock(side_effect=TimeoutError()), dry=AsyncMock(side_effect=TimeoutError())
    )
    with stack:
        res = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic", json={"preview": True}
        )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["notes"] and "stored finding" in body["notes"][0]
    # A dry run that did not run never reads as zero matches.
    assert body["dry_run"]["ran"] is False
    assert "did not run" in body["dry_run"]["error"]


def test_draft_analytic_refuses_a_visibility_gap(client: TestClient) -> None:
    """Only a threat finding can become an analytic."""
    hunt_id = _seed_complete_hunt(client)

    async def _mark_gap() -> None:
        maker = client.app.state.db_sessionmaker
        async with maker() as db:
            hunt = await db.get(Hunt, hunt_id)
            report = dict(hunt.report or {})
            findings = [dict(f) for f in report.get("findings") or []]
            findings[0]["category"] = "visibility_gap"
            report["findings"] = findings
            hunt.report = report
            await db.commit()

    asyncio.run(_mark_gap())
    res = client.post(f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic")
    assert res.status_code == 409, res.text
    assert res.json()["detail"]["reason"] == "not_a_threat_finding"


def test_draft_analytic_is_refused_when_the_setting_is_off(settings_kratos: Settings) -> None:
    off = settings_kratos.model_copy(update={"analytic_drafting_enabled": False})
    for c in _client(off):
        hunt_id = _seed_complete_hunt(c)
        res = c.post(f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic")
        assert res.status_code == 403, res.text
        assert res.json()["detail"]["reason"] == "analytic_drafting_disabled"


def test_draft_analytic_reports_a_bad_draft_as_422(client: TestClient) -> None:
    """A draft the catalog schema refuses never reaches the store."""
    hunt_id = _seed_complete_hunt(client)
    with patch(
        "soc_ai.api.webui.routes_detection.draft_analytic",
        AsyncMock(side_effect=ValueError("a drafted analytic id must start with local-")),
    ):
        res = client.post(f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic")
    assert res.status_code == 422, res.text
    assert res.json()["detail"]["reason"] == "bad_draft"
    assert client.get("/api/v1/analytics").json()["counts"].get("candidate", 0) == 0


def test_a_pinned_draft_warns_in_the_preview_and_marks_the_candidate(
    client: TestClient,
) -> None:
    """The owner's case: a draft that names one host and two domains.

    The preview carries the pins. The confirm computes them again from the
    text it stores, so a console that drops them cannot store a clean mark.
    The list marks the candidate and the drawer lists the pins.
    """
    from tests.test_analytic_drafter import PINNED_YAML

    hunt_id = _seed_complete_hunt(client)
    pins = ["The clause on dns.query.name pins the analytic to a fixed list of domain values."]
    stack, _model = _draft_patches(
        spec_yaml=PINNED_YAML, generalization={"pinned": pins, "retried": True}
    )
    with stack:
        preview = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic", json={"preview": True}
        ).json()
        assert preview["generalization"] == {"pinned": pins, "retried": True}
        # The confirm body carries no pins. The server finds them itself.
        res = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic",
            json={"spec_yaml": preview["spec_yaml"], "retried": True},
        )
    assert res.status_code == 200, res.text
    stored = res.json()["generalization"]
    assert stored["retried"] is True
    assert (
        "The clause on source.ip pins the analytic to one address. Describe the behaviour."
        in stored["pinned"]
    )
    rows = {a["id"]: a for a in client.get("/api/v1/analytics").json()["analytics"]}
    assert rows["local-dead-domain-dns-polling"]["pinned"] == stored["pinned"]
    # A shipped analytic carries no mark.
    assert rows["identity-4662-dcsync-nonmachine"]["pinned"] == []
    detail = client.get("/api/v1/analytics/local-dead-domain-dns-polling").json()
    assert detail["pinned"] == stored["pinned"]
    # The pins ride on the first version row. They are no approval receipts.
    assert detail["versions"][0]["has_receipts"] is False


def test_a_clean_draft_stores_no_mark(client: TestClient) -> None:
    """The negative control: a draft that describes a behaviour is not marked."""
    from tests.test_analytic_drafter import BEHAVIOUR_YAML

    hunt_id = _seed_complete_hunt(client)
    stack, _model = _draft_patches(spec_yaml=BEHAVIOUR_YAML)
    with stack:
        res = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic",
            json={"spec_yaml": BEHAVIOUR_YAML},
        )
    assert res.status_code == 200, res.text
    assert res.json()["generalization"] is None
    rows = {a["id"]: a for a in client.get("/api/v1/analytics").json()["analytics"]}
    assert rows["local-dns-query-nxdomain"]["pinned"] == []


def test_a_feed_indicator_on_a_cited_event_excuses_the_pin(client: TestClient) -> None:
    """A known-bad domain from a feed is the point of the finding, so it may stay."""
    spec_yaml = """
id: local-query-to-feed-domain
title: A host queries a domain a threat feed lists
level: high
scope_field: source.ip
scope_kind: ip
precondition:
  all:
    - field: event.dataset
      value: zeek.dns
detection:
  all:
    - field: event.dataset
      value: zeek.dns
    - field: dns.question.name
      value: bad.example.test
"""
    hunt_id = _seed_complete_hunt(client)
    doc = {
        "_id": "es-abc",
        "_source": {
            "threat": {"enrichments": [{"indicator": {"url": {"domain": "bad.example.test"}}}]}
        },
    }
    stack, _model = _draft_patches(spec_yaml=spec_yaml, cited=AsyncMock(return_value=[doc]))
    with stack:
        res = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic", json={"spec_yaml": spec_yaml}
        )
    assert res.status_code == 200, res.text
    assert res.json()["generalization"] is None


def test_the_dry_run_counts_the_entities_it_matched(client: TestClient) -> None:
    """A generalized clause that matched one host in 30 days is the analyst's cue.

    The dry run reads a fake grid. The detection groups by the scope field, so
    the count is the number of scope buckets the grid returned.
    """
    from soc_ai.so_client.elastic import EsSearchResult

    from tests.test_analytic_drafter import BEHAVIOUR_YAML

    def bucket(key: str, count: int) -> dict[str, Any]:
        return {
            "key": key,
            "doc_count": count,
            "samples": {"hits": {"hits": [{"_id": f"id-{key}", "_index": "logs-x"}]}},
        }

    def grid(buckets: list[dict[str, Any]], other: int = 0) -> list[EsSearchResult]:
        total = sum(b["doc_count"] for b in buckets) + other
        return [
            EsSearchResult(total=40, took_ms=1, hits=[]),
            EsSearchResult(
                total=total,
                took_ms=1,
                hits=[],
                aggregations={"scopes": {"buckets": buckets, "sum_other_doc_count": other}},
            ),
        ]

    hunt_id = _seed_complete_hunt(client)
    elastic = client.app.state.elastic
    stack, _model = _draft_patches(spec_yaml=BEHAVIOUR_YAML, real_dry_run=True)
    with (
        stack,
        patch.object(elastic, "search", AsyncMock(side_effect=grid([bucket("198.51.100.7", 12)]))),
    ):
        one = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic", json={"preview": True}
        ).json()["dry_run"]
    assert one["ran"] is True and one["hit_count"] == 12
    assert one["entity_count"] == 1
    assert one["entity_count_is_lower_bound"] is False
    assert one["scope_kind"] == "ip"

    many = grid([bucket("198.51.100.7", 3), bucket("198.51.100.8", 2)], other=9)
    stack, _model = _draft_patches(spec_yaml=BEHAVIOUR_YAML, real_dry_run=True)
    with stack, patch.object(elastic, "search", AsyncMock(side_effect=many)):
        two = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic", json={"preview": True}
        ).json()["dry_run"]
    assert two["entity_count"] == 2
    # Buckets past the ceiling hold more entities, so the count is a floor.
    assert two["entity_count_is_lower_bound"] is True

    # A dry run that did not run counts no entities. It never reads as zero.
    stack, _model = _draft_patches(spec_yaml=BEHAVIOUR_YAML, real_dry_run=True)
    with stack, patch.object(elastic, "search", AsyncMock(side_effect=TimeoutError())):
        off = client.post(
            f"/api/v1/hunts/{hunt_id}/findings/0/draft-analytic", json={"preview": True}
        ).json()["dry_run"]
    assert off["ran"] is False
    assert off["entity_count"] is None


def test_observations_for_an_entity_list_every_source(client: TestClient) -> None:
    """The host page reads one list of observations from every source.

    A repeated single signal is visible here before it forms a lead. The
    profile layer, the catalog and the alert layer each wrote to their own
    table before this, so one host had three partial stories and no list.
    """
    lead_id = _seed_lead(client)
    res = client.get("/api/v1/hunts/observations", params={"entity": "10.1.2.3", "days": 7})
    assert res.status_code == 200
    body = res.json()
    assert body["entity"] == "10.1.2.3" and body["days"] == 7
    assert len(body["observations"]) == 2
    observation = body["observations"][0]
    assert {
        "id",
        "kind",
        "spec_id",
        "source",
        "shadow",
        "summary",
        "weight_now",
        "lead_id",
        "born_at",
        "occurrences",
        "read",
    } <= set(observation)
    assert all(o["lead_id"] == lead_id for o in body["observations"])
    assert all(o["source"] == "profile" for o in body["observations"])
    assert all(o["weight_now"] > 0 for o in body["observations"])


def test_observations_for_an_entity_leave_out_another_host(client: TestClient) -> None:
    """A negative control on the path a filter would miss.

    The route keys on the entity. A route that read every recent observation
    would pass the test above and report a second host's activity on this
    host's page.
    """
    import asyncio
    from datetime import UTC, datetime

    from soc_ai.hunting.leads import content_fingerprint, record_observation
    from soc_ai.hunting.weight import Kind

    _seed_lead(client)

    async def other() -> None:
        # Born one hour ago, not at a fixed date: the weight floors to zero a
        # few days after any fixed date, and the test then fails by the calendar.
        now = datetime.now(UTC) - timedelta(hours=1)
        async with client.app.state.db_sessionmaker() as db:
            await record_observation(
                db,
                entity_kind="host",
                entity_key="10.1.2.9",
                kind=Kind.CATALOG_MATCH,
                spec_id="s",
                fingerprint=content_fingerprint("s", "10.1.2.9"),
                summary="a match on another host",
                source="catalog",
                now=now,
            )

    asyncio.run(other())
    body = client.get("/api/v1/hunts/observations", params={"entity": "10.1.2.3"}).json()
    assert len(body["observations"]) == 2
    assert all("10.1.2.9" not in (o["summary"] or "") for o in body["observations"])


# ---------------------------------------------------------------------------
# GET /leads: the tabs are named by what the analyst must do
# ---------------------------------------------------------------------------


def _seed_lead_row(
    client: TestClient,
    *,
    status: str,
    hunt_status: str | None = None,
    investigation_id: str | None = None,
    reopened: bool = False,
    shadow: bool = False,
) -> int:
    """One lead row, with a hunt attached when ``hunt_status`` names one.

    Written at the row level. These tests pin how the route SELECTS a lead,
    and the formation rules have their own tests.

    ``reopened`` leaves the dismissal on an open lead, which is what a reopen
    does: the reason, the note and the hand stay as history.
    """
    import asyncio

    from soc_ai.store.models import Hunt, Lead

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            hunt_id = None
            if hunt_status is not None:
                hunt = Hunt(
                    id=f"lead-hunt-{status}-{hunt_status}",
                    objective="look at this lead",
                    objective_hash="x",
                    started_by="admin",
                    kind="lead",
                    status=hunt_status,
                )
                db.add(hunt)
                await db.flush()
                hunt_id = hunt.id
            lead = Lead(
                status=status,
                entities_json=[["host", "10.1.2.3"]],
                kinds_json=["catalog_match"],
                hunt_id=hunt_id,
                investigation_id=investigation_id,
                shadow=shadow,
                dismissed_reason="benign_repeat" if reopened else None,
                dismissed_at=datetime(2026, 9, 20, 9, 0) if reopened else None,
            )
            db.add(lead)
            await db.commit()
            return int(lead.id)

    return asyncio.run(go())


def _auto_hunt_off(client: TestClient) -> None:
    """Turn the loop off, live, as the Config console does."""
    client.app.state.settings = client.app.state.settings.model_copy(
        update={"lead_auto_hunt": False}
    )


def _seed_investigation(client: TestClient, investigation_id: str) -> None:
    """One investigation row, so a promoted lead can point at a record that exists."""
    import asyncio

    from soc_ai.store.models import Investigation

    async def go() -> None:
        async with client.app.state.db_sessionmaker() as db:
            db.add(Investigation(id=investigation_id, alert_es_id="es-1", kind="lead"))
            await db.commit()

    asyncio.run(go())


def test_a_promoted_lead_says_whether_its_investigation_is_there(client: TestClient) -> None:
    """The column carries no foreign key on purpose, so the id can dangle.

    A harness deleted the investigations by alert and left the lead pointing at
    a record that is gone. The lead offered Open investigation and the link
    answered 404. The surfaces need the fact, so they can say the record is
    missing instead of promising it.

    The lead keeps its status. An analyst promoted it, and that decision holds
    whatever happened to the record it made.
    """
    _seed_investigation(client, "01M2SBGNMS0ZFY3HRE6693DZP5")
    kept = _seed_lead_row(client, status="promoted", investigation_id="01M2SBGNMS0ZFY3HRE6693DZP5")
    dangling = _seed_lead_row(
        client, status="promoted", investigation_id="01GONE0000000000000000000"
    )
    open_lead = _seed_lead_row(client, status="open")

    rows = {int(lead["id"]): lead for lead in client.get("/api/v1/leads?status=all").json()}
    assert rows[kept]["investigation_exists"] is True
    assert rows[dangling]["investigation_exists"] is False
    assert rows[dangling]["status"] == "promoted"
    # A lead that was never promoted names no investigation, so there is none
    # to be missing.
    assert rows[open_lead]["investigation_exists"] is False

    detail = client.get(f"/api/v1/hunts/leads/{dangling}").json()
    assert detail["investigation_id"] == "01GONE0000000000000000000"
    assert detail["investigation_exists"] is False
    assert client.get(f"/api/v1/hunts/leads/{kept}").json()["investigation_exists"] is True


def test_a_lead_observation_says_whether_its_analytic_can_be_opened(
    client: TestClient,
) -> None:
    """The timeline links each observation to its analytic. Two sources have none.

    An alert verdict and a promoted hunt finding are recorded under a spec id
    that names the adapter. Six of thirteen leads on the range linked to
    ``?open=alert``, which opened a drawer that read "Could not read the
    analytic."
    """
    import asyncio

    from soc_ai.store.models import EntityObservation

    lead_id = _seed_lead_row(client, status="open")

    async def attach() -> None:
        async with client.app.state.db_sessionmaker() as db:
            for spec_id, source, fingerprint in (
                ("identity-4662-dcsync-nonmachine", "catalog", "fp-analytic"),
                ("alert", "alert", "fp-alert"),
            ):
                db.add(
                    EntityObservation(
                        entity_kind="host",
                        entity_key="10.1.2.3",
                        kind="catalog_match",
                        spec_id=spec_id,
                        fingerprint=fingerprint,
                        birth_weight=0.7,
                        born_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=1),
                        first_seen_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=1),
                        occurrences=1,
                        source=source,
                        lead_id=lead_id,
                    )
                )
            await db.commit()

    asyncio.run(attach())
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    by_spec = {o["spec_id"]: o for o in detail["observations"]}
    assert by_spec["identity-4662-dcsync-nonmachine"]["analytic_exists"] is True
    assert by_spec["alert"]["analytic_exists"] is False


def _lead_set(client: TestClient, status: str) -> set[int]:
    return {int(lead["id"]) for lead in client.get(f"/api/v1/leads?status={status}").json()}


def test_needs_decision_lists_the_leads_that_wait_on_the_analyst(client: TestClient) -> None:
    """A lead waits when its hunt finished, or when the loop will not hunt it.

    With the loop on, a new lead waits on soc-ai and not on the analyst: its
    hunt is queued. A reopened lead is the exception, because the loop leaves
    a reopened lead to the analyst who reopened it.
    """
    untouched = _seed_lead_row(client, status="open")
    reopened = _seed_lead_row(client, status="open", reopened=True)
    hunted = _seed_lead_row(client, status="hunting", hunt_status="complete")
    failed = _seed_lead_row(client, status="hunting", hunt_status="error")
    running = _seed_lead_row(client, status="hunting", hunt_status="running")
    dismissed = _seed_lead_row(client, status="dismissed")
    promoted = _seed_lead_row(client, status="promoted")

    waiting = _lead_set(client, "needs_decision")
    assert waiting == {reopened, hunted, failed}
    assert untouched not in waiting
    assert running not in waiting
    assert dismissed not in waiting and promoted not in waiting


def test_with_the_loop_off_a_new_lead_waits_on_the_analyst(client: TestClient) -> None:
    """The older rule, restored by the setting. Nobody will start the hunt."""
    untouched = _seed_lead_row(client, status="open")
    reopened = _seed_lead_row(client, status="open", reopened=True)
    hunted = _seed_lead_row(client, status="hunting", hunt_status="complete")
    _seed_lead_row(client, status="hunting", hunt_status="running")

    _auto_hunt_off(client)
    assert _lead_set(client, "needs_decision") == {untouched, reopened, hunted}


def test_a_shadow_lead_waits_on_the_analyst_even_with_the_loop_on(client: TestClient) -> None:
    """Shadow records and never acts. The loop leaves a shadow lead alone.

    So the lead carries no queue flag, and it waits on the analyst like a
    reopened one: read the hit, judge the analytic, then hunt by hand.
    """
    shadow = _seed_lead_row(client, status="open", shadow=True)
    plain = _seed_lead_row(client, status="open")

    rows = {int(lead["id"]): lead for lead in client.get("/api/v1/leads?status=all").json()}
    assert rows[shadow]["hunt_queued"] is False
    assert rows[plain]["hunt_queued"] is True
    waiting = _lead_set(client, "needs_decision")
    assert shadow in waiting and plain not in waiting


def test_a_new_lead_says_its_hunt_is_queued(client: TestClient) -> None:
    """The pill on the row reads "New · hunt queued" from this field.

    A lead whose hunt the loop will not start must not carry it. The analyst
    would read a queue that holds nothing.
    """
    untouched = _seed_lead_row(client, status="open")
    reopened = _seed_lead_row(client, status="open", reopened=True)
    hunting = _seed_lead_row(client, status="hunting", hunt_status="running")
    dismissed = _seed_lead_row(client, status="dismissed")

    rows = {int(lead["id"]): lead for lead in client.get("/api/v1/leads?status=all").json()}
    assert rows[untouched]["hunt_queued"] is True
    assert rows[reopened]["hunt_queued"] is False
    assert rows[hunting]["hunt_queued"] is False
    assert rows[dismissed]["hunt_queued"] is False
    assert client.get(f"/api/v1/hunts/leads/{untouched}").json()["hunt_queued"] is True
    assert client.get(f"/api/v1/hunts/leads/{reopened}").json()["hunt_queued"] is False


def test_with_the_loop_off_no_lead_says_its_hunt_is_queued(client: TestClient) -> None:
    """NEGATIVE CONTROL. Off, nothing is queued, so the pill must not claim it."""
    untouched = _seed_lead_row(client, status="open")
    _auto_hunt_off(client)

    rows = {int(lead["id"]): lead for lead in client.get("/api/v1/leads?status=all").json()}
    assert rows[untouched]["hunt_queued"] is False
    assert client.get(f"/api/v1/hunts/leads/{untouched}").json()["hunt_queued"] is False


def test_a_reopened_lead_that_kept_its_hunt_waits_under_both_settings(
    client: TestClient,
) -> None:
    """A reopen keeps the hunt. The lead is open again with a finished hunt.

    That lead matched no tab: it is not new, because it has a hunt, and it is
    not hunting, because the analyst reopened it. On the range lead 9 read
    "Hunted . Threat findings", the loop left it alone and no count held it.
    """
    reopened = _seed_lead_row(client, status="open", hunt_status="complete", reopened=True)

    assert reopened in _lead_set(client, "needs_decision")
    rows = {int(lead["id"]): lead for lead in client.get("/api/v1/leads?status=all").json()}
    assert rows[reopened]["hunt_queued"] is False
    assert rows[reopened]["hunt_status"] == "complete"

    _auto_hunt_off(client)
    assert reopened in _lead_set(client, "needs_decision")


def test_an_open_lead_whose_hunt_runs_is_in_progress_not_waiting(
    client: TestClient,
) -> None:
    """The other half of a reopen: Hunt again on a reopened lead.

    The lead is open and its hunt runs. Nothing waits on the analyst while a
    hunt runs, on any status.
    """
    running = _seed_lead_row(client, status="open", hunt_status="running")

    assert running in _lead_set(client, "in_progress")
    assert running not in _lead_set(client, "needs_decision")


def test_in_progress_lists_only_the_leads_with_a_hunt_running(client: TestClient) -> None:
    _seed_lead_row(client, status="open")
    _seed_lead_row(client, status="hunting", hunt_status="complete")
    running = _seed_lead_row(client, status="hunting", hunt_status="running")
    assert _lead_set(client, "in_progress") == {running}


def test_the_lead_aliases_that_already_shipped_still_answer(client: TestClient) -> None:
    """The four older values keep their meaning. A tab a bookmark names still works."""
    untouched = _seed_lead_row(client, status="open")
    hunting = _seed_lead_row(client, status="hunting", hunt_status="running")
    dismissed = _seed_lead_row(client, status="dismissed")
    promoted = _seed_lead_row(client, status="promoted")

    assert _lead_set(client, "open") == {untouched}
    assert _lead_set(client, "new") == {untouched}
    assert _lead_set(client, "hunting") == {hunting}
    assert _lead_set(client, "closed") == {dismissed, promoted}
    assert _lead_set(client, "all") == {untouched, hunting, dismissed, promoted}


def test_a_lead_hunt_that_was_cancelled_still_waits_on_a_decision(client: TestClient) -> None:
    """The negative control for the two tabs: a terminal hunt is not a running one.

    A cancelled hunt and an interrupted hunt are finished. Read as running,
    the lead behind one would sit in In progress for ever and appear on no
    tab the analyst reads.
    """
    cancelled = _seed_lead_row(client, status="hunting", hunt_status="cancelled")
    interrupted = _seed_lead_row(client, status="hunting", hunt_status="interrupted")
    assert _lead_set(client, "needs_decision") == {cancelled, interrupted}
    assert _lead_set(client, "in_progress") == set()


def test_a_lead_the_hunt_closed_is_on_the_closed_tab_with_its_reason(client: TestClient) -> None:
    """The store closed it. Every tab, count and page reads that close."""
    import asyncio

    lead_id = _seed_lead(client)

    async def close() -> None:
        from soc_ai.store import leads as leads_store
        from soc_ai.store.models import Hunt

        async with client.app.state.db_sessionmaker() as db:
            db.add(
                Hunt(
                    id="01HUNTCLEAN",
                    objective="o",
                    objective_hash="x",
                    started_by="auto-hunt",
                    kind="lead",
                    starter="lead",
                    status="complete",
                    lead_id=lead_id,
                    report={"findings": [], "narrative": "n"},
                )
            )
            await db.commit()
            await leads_store.mark_hunting(db, lead_id, hunt_id="01HUNTCLEAN")
            hunt = await db.get(Hunt, "01HUNTCLEAN")
            assert await leads_store.settle_after_hunt(db, hunt) == "closed"

    asyncio.run(close())
    assert lead_id in _lead_set(client, "closed")
    assert lead_id not in _lead_set(client, "needs_decision")
    assert lead_id not in _lead_set(client, "in_progress")
    closed = client.get("/api/v1/leads?status=closed").json()
    row = next(lead for lead in closed if lead["id"] == lead_id)
    assert row["status"] == "dismissed" and row["dismissed_reason"] == "hunt_clean"
    assert row["hunt_status"] == "complete" and row["hunt_outcome_label"] == "No threat found"
    detail = client.get(f"/api/v1/hunts/leads/{lead_id}").json()
    assert detail["dismissed_by"] == "auto-hunt"
    # The analyst's list does not grow. The closure is the rule's word, not a choice.
    assert detail["dismiss_reasons"] == [
        "expected_for_role",
        "known_change",
        "benign_repeat",
        "bad_baseline",
        "authorized_test",
        "duplicate",
        "bad_analytic_logic",
        "lab_host",
        "other",
    ]
    assert client.get("/api/v1/hunts/needs-you").json()["leads_needing_decision"] == 0


# ---------------------------------------------------------------------------
# Related leads on the API, and the lead quality block
# ---------------------------------------------------------------------------


def _seed_related_lead(
    client: TestClient,
    *,
    host: str,
    spec_id: str,
    born_at: datetime,
    evidence: dict[str, Any] | None = None,
    hunt_status: str | None = None,
    hunt_findings: list[dict[str, Any]] | None = None,
) -> int:
    """One open lead on one host, with one observation under one analytic.

    ``hunt_status`` attaches a hunt, so the row can read Hunted.
    """
    import asyncio

    from soc_ai.store.models import EntityObservation, Hunt, Lead

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            hunt_id = None
            if hunt_status is not None:
                hunt = Hunt(
                    id=f"related-hunt-{host}",
                    objective="look at this lead",
                    objective_hash="x",
                    started_by="auto-hunt",
                    kind="lead",
                    status=hunt_status,
                    report={"findings": hunt_findings or []},
                )
                db.add(hunt)
                await db.flush()
                hunt_id = hunt.id
            lead = Lead(
                status="open",
                entities_json=[["host", host]],
                kinds_json=["catalog_match"],
                hunt_id=hunt_id,
                shadow=False,
            )
            db.add(lead)
            await db.flush()
            db.add(
                EntityObservation(
                    entity_kind="host",
                    entity_key=host,
                    kind="catalog_match",
                    spec_id=spec_id,
                    fingerprint=f"{spec_id}:{host}",
                    birth_weight=0.6,
                    born_at=born_at,
                    first_seen_at=born_at,
                    summary=f"{spec_id} on {host}",
                    evidence_json=evidence,
                    source="catalog",
                    lead_id=lead.id,
                )
            )
            await db.commit()
            return int(lead.id)

    return asyncio.run(go())


def test_the_lead_page_names_the_leads_it_relates_to(client: TestClient) -> None:
    """A lead spans the entities one hit names. The page names the rest of the story."""
    born = datetime.now(UTC).replace(tzinfo=None)
    first = _seed_related_lead(client, host="10.1.1.5", spec_id="s", born_at=born)
    second = _seed_related_lead(
        client, host="10.1.1.6", spec_id="s", born_at=born - timedelta(hours=6)
    )

    detail = client.get(f"/api/v1/hunts/leads/{first}").json()
    assert [r["lead_id"] for r in detail["related"]] == [second]
    assert detail["related"][0]["reason"] == "same analytic within 24 h"
    assert detail["related"][0]["entities"] == [["host", "10.1.1.6"]]
    assert detail["related"][0]["status"] == "open"
    assert detail["related"][0]["formed_at"] is not None
    assert detail["related_count"] == 1

    rows = {int(lead["id"]): lead for lead in client.get("/api/v1/leads?status=all").json()}
    assert rows[first]["related_count"] == 1
    assert rows[second]["related_count"] == 1


def test_a_related_row_carries_the_state_of_its_own_hunt(client: TestClient) -> None:
    """The panel reads the same state as the strip, the lead page and the host page.

    The row carried the stored status alone. A lead whose hunt finished is
    still ``hunting`` in the table, so lead 11 read "In progress" in the panel
    and "Hunted . Threat findings" everywhere else.
    """
    born = datetime.now(UTC).replace(tzinfo=None)
    mine = _seed_related_lead(client, host="10.1.1.5", spec_id="s", born_at=born)
    hunted = _seed_related_lead(
        client,
        host="10.1.1.6",
        spec_id="s",
        born_at=born - timedelta(hours=6),
        hunt_status="complete",
        hunt_findings=[{"title": "root id to a Tor exit", "category": "threat"}],
    )

    row = client.get(f"/api/v1/hunts/leads/{mine}").json()["related"][0]
    assert row["lead_id"] == hunted
    assert row["hunt_status"] == "complete"
    assert row["hunt_outcome_label"] == "Threat found"

    # The other side of the pair has no hunt, so it claims none.
    back = client.get(f"/api/v1/hunts/leads/{hunted}").json()["related"][0]
    assert back["lead_id"] == mine
    assert back["hunt_status"] is None
    assert back["hunt_outcome_label"] is None


def test_an_unrelated_lead_carries_an_empty_list_and_a_zero_count(client: TestClient) -> None:
    born = datetime.now(UTC).replace(tzinfo=None)
    alone = _seed_related_lead(client, host="10.1.1.5", spec_id="s", born_at=born)
    _seed_related_lead(client, host="10.1.1.6", spec_id="q", born_at=born)
    detail = client.get(f"/api/v1/hunts/leads/{alone}").json()
    assert detail["related"] == []
    assert detail["related_count"] == 0


def test_the_lead_page_relates_by_an_external_address_and_by_a_technique(
    client: TestClient,
) -> None:
    """The other two reasons, each on its own pair, in the analyst's words."""
    born = datetime.now(UTC).replace(tzinfo=None)
    address = _seed_related_lead(
        client,
        host="10.2.2.5",
        spec_id="s",
        born_at=born,
        evidence={"baseline": {"member": "203.0.113.9"}},
    )
    _seed_related_lead(
        client,
        host="10.2.2.6",
        spec_id="p",
        born_at=born,
        evidence={"baseline": {"member": "203.0.113.44"}},
    )
    reasons = {r["reason"] for r in client.get(f"/api/v1/hunts/leads/{address}").json()["related"]}
    assert reasons == {"same external address 203.0.113.0/24"}

    technique = _seed_related_lead(
        client,
        host="10.3.3.5",
        spec_id="prior-workstation-account-first-logon-to-dc",
        born_at=born - timedelta(days=2),
    )
    _seed_related_lead(
        client,
        host="10.3.3.6",
        spec_id="identity-privileged-group-change",
        born_at=born - timedelta(days=4),
    )
    detail = client.get(f"/api/v1/hunts/leads/{technique}").json()
    assert "same technique T1078.002" in {r["reason"] for r in detail["related"]}


def _seed_quality_lead(
    client: TestClient,
    *,
    formed_at: datetime,
    kinds: list[str],
    status: str = "open",
    dismissed_reason: str | None = None,
    dismissed_by: str | None = None,
    hunt_id: str | None = None,
    threat: bool = False,
) -> int:
    """One lead row in one week, with the hunt that decides its outcome."""
    import asyncio

    from soc_ai.store.models import Hunt, Lead

    async def go() -> int:
        async with client.app.state.db_sessionmaker() as db:
            if hunt_id is not None:
                findings = (
                    [
                        {
                            "title": "Beaconing to a rare external address",
                            "severity": "high",
                            "hosts": ["10.1.2.3"],
                            "citations": ["es-1"],
                        }
                    ]
                    if threat
                    else []
                )
                db.add(
                    Hunt(
                        id=hunt_id,
                        objective="look at this lead",
                        objective_hash="x",
                        started_by="admin",
                        kind="lead",
                        status="complete",
                        report={"findings": findings, "narrative": "n"},
                    )
                )
                await db.flush()
            lead = Lead(
                status=status,
                entities_json=[["host", "10.1.2.3"]],
                kinds_json=kinds,
                formed_at=formed_at,
                updated_at=formed_at,
                hunt_id=hunt_id,
                dismissed_reason=dismissed_reason,
                dismissed_by=dismissed_by,
                dismissed_at=formed_at if status == "dismissed" else None,
                shadow=False,
            )
            db.add(lead)
            await db.commit()
            return int(lead.id)

    return asyncio.run(go())


def test_the_lead_quality_block_counts_two_weeks_and_two_type_pairs(
    client: TestClient,
) -> None:
    """The numbers, against seeded rows, per ISO week and per type pair.

    A threat is the hunt outcome the Hunts page paints as "Threat findings",
    so a hunt that completed with nothing in it counts as hunted and not as a
    threat.
    """
    now = datetime.now(UTC).replace(tzinfo=None)
    this_week = now - timedelta(hours=1)
    last_week = now - timedelta(days=7, hours=1)

    def label(at: datetime) -> str:
        year, week, _day = at.isocalendar()
        return f"{year}-W{week:02d}"

    _seed_quality_lead(
        client,
        formed_at=this_week,
        kinds=["catalog_match", "off_hours"],
        hunt_id="01HUNTTHREAT",
        threat=True,
    )
    _seed_quality_lead(
        client,
        formed_at=this_week,
        kinds=["off_hours", "catalog_match"],
        status="dismissed",
        dismissed_reason="expected_for_role",
        hunt_id="01HUNTCLEAN",
    )
    _seed_quality_lead(
        client,
        formed_at=last_week,
        kinds=["novel_destination"],
        status="promoted",
    )
    _seed_quality_lead(
        client,
        formed_at=last_week,
        kinds=["novel_destination"],
        status="dismissed",
        dismissed_reason="known_change",
    )

    body = client.get("/api/v1/leads/quality?weeks=4").json()
    weeks = {w["week"]: w for w in body["weeks"]}
    assert len(body["weeks"]) == 4
    assert weeks[label(this_week)] == {
        "week": label(this_week),
        "formed": 2,
        "hunted": 2,
        "threat": 1,
        "promoted": 0,
        "closed_by_hunt": 0,
        "dismissed": {"expected_for_role": 1},
    }
    assert weeks[label(last_week)] == {
        "week": label(last_week),
        "formed": 2,
        "hunted": 0,
        "threat": 0,
        "promoted": 1,
        "closed_by_hunt": 0,
        "dismissed": {"known_change": 1},
    }
    # The two leads written with the same two types in a different order are
    # one pair, because the label is sorted.
    assert body["by_types"] == [
        {
            "types": "catalog_match+off_hours",
            "formed": 2,
            "dismissed": 1,
            "closed_by_hunt": 0,
            "threat": 1,
        },
        {
            "types": "novel_destination",
            "formed": 2,
            "dismissed": 1,
            "closed_by_hunt": 0,
            "threat": 0,
        },
    ]
    # R3 STE 24: one case per sentence.
    assert body["rule"] == (
        "A lead forms in three cases. Two or more types reach a weight of 0.85. One "
        "finding has no benign baseline. One type repeats to a weight of 1.5."
    )
    assert body["note"] == "A threshold moves only on a week of data."


def test_the_lead_quality_block_reads_a_quiet_week_as_a_measurement(
    client: TestClient,
) -> None:
    """An empty week is a row. Dropped, a quiet week reads as a week never swept."""
    body = client.get("/api/v1/leads/quality?weeks=2").json()
    assert [w["formed"] for w in body["weeks"]] == [0, 0]
    assert body["by_types"] == []
    # Newest first, so the current week is the first row.
    year, week, _day = datetime.now(UTC).isocalendar()
    assert body["weeks"][0]["week"] == f"{year}-W{week:02d}"


def test_the_lead_quality_block_splits_hunt_closures_from_dismissals(
    client: TestClient,
) -> None:
    """A closure in the rule's hand is not an analyst's lesson. The two are counted apart."""
    now = datetime.now(UTC).replace(tzinfo=None)
    # Stay inside the current ISO week. An hour before now falls into the
    # previous week during the first hour of a Monday, and the block for one
    # week then reads a week with nothing in it.
    week_start = (now - timedelta(days=now.weekday())).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    this_week = max(now - timedelta(hours=1), week_start + timedelta(minutes=1))
    year, week, _day = this_week.isocalendar()
    _seed_quality_lead(
        client,
        formed_at=this_week,
        kinds=["novel_served_port"],
        status="dismissed",
        dismissed_reason="hunt_clean",
        dismissed_by="auto-hunt",
        hunt_id="01HUNTAUTO",
    )
    _seed_quality_lead(
        client,
        formed_at=this_week,
        kinds=["novel_served_port"],
        status="dismissed",
        dismissed_reason="benign_repeat",
        dismissed_by="ann",
        hunt_id="01HUNTANN",
    )

    body = client.get("/api/v1/leads/quality?weeks=1").json()
    assert body["weeks"] == [
        {
            "week": f"{year}-W{week:02d}",
            "formed": 2,
            "hunted": 2,
            "threat": 0,
            "promoted": 0,
            "closed_by_hunt": 1,
            "dismissed": {"benign_repeat": 1},
        }
    ]
    assert body["by_types"] == [
        {
            "types": "novel_served_port",
            "formed": 2,
            "dismissed": 1,
            "closed_by_hunt": 1,
            "threat": 0,
        }
    ]


def test_a_lead_whose_hunt_did_not_run_reads_could_not_run(client: TestClient) -> None:
    """The lead is open with the hunt it names. The row says why it waits."""
    errored = _seed_lead_row(client, status="open", hunt_status="error")
    interrupted = _seed_lead_row(client, status="open", hunt_status="interrupted")
    rows = {int(lead["id"]): lead for lead in client.get("/api/v1/leads?status=all").json()}
    assert rows[errored]["hunt_status"] == "error"
    assert rows[errored]["hunt_outcome_label"] == "Could not run"
    assert rows[interrupted]["hunt_outcome_label"] == "Could not run"
    assert {errored, interrupted} <= _lead_set(client, "needs_decision")
    detail = client.get(f"/api/v1/hunts/leads/{errored}").json()
    assert detail["hunt_outcome_label"] == "Could not run"


# ── Earlier conclusions (soc_ai.hunting.earlier) ─────────────────────────────


def test_build_hunt_prompt_puts_the_earlier_conclusions_after_the_objective() -> None:
    assert build_hunt_prompt("go", earlier="E") == "go\n\nE"
    assert build_hunt_prompt("go") == "go"
    assert build_hunt_prompt("go", earlier=None) == "go"


def _hunt_started_payload(settings: Settings, **kwargs: Any) -> dict[str, Any]:
    from soc_ai.so_client.elastic import EsSearchResult

    async def _go() -> dict[str, Any]:
        with (
            patch(
                "soc_ai.api.hunt_runner.build_investigator_model",
                return_value=TestModel(
                    call_tools=["t_query_events_oql"], custom_output_args=FAKE_REPORT
                ),
            ),
            patch(
                "soc_ai.agent.toolset.query_events_oql",
                AsyncMock(return_value=EsSearchResult(total=0, took_ms=1)),
            ),
        ):
            async for ev in run_hunt(_ctx(settings), objective="hunt for beaconing", **kwargs):
                assert ev.kind == "hunt_started"
                return dict(ev.payload)
        raise AssertionError("no event")

    return asyncio.run(_go())


def test_run_hunt_records_the_earlier_conclusions_on_hunt_started(
    settings_kratos: Settings,
) -> None:
    from soc_ai.hunting.earlier import EarlierConclusions

    block = EarlierConclusions(text="E", refs={"hunts": ["H1"]})
    assert _hunt_started_payload(settings_kratos, earlier=block) == {
        "objective": "hunt for beaconing",
        "earlier": "E",
        "earlier_refs": {"hunts": ["H1"]},
    }
    assert _hunt_started_payload(settings_kratos) == {"objective": "hunt for beaconing"}


def test_build_hunt_run_sends_the_block_and_labels_its_hosts(settings_kratos: Settings) -> None:
    """The block reaches the user message. The hosts it names reach the dossier
    with their own label, after the hosts the objective names."""
    import re as _re

    from soc_ai.api import hunt_runner

    block = (
        "Earlier conclusions about this objective. They come from the last complete runs "
        "of the same objective:\n"
        "- The run of 2026-10-27 01:00 UTC listed these findings:\n"
        '  - observation: "Connect-back listener harness on host harness-01". Hosts: 192.0.2.70. '
        "Documents: docDDDDDDDDDDDDDDDDD."
    )
    seen: dict[str, Any] = {}

    async def _dossier(mapping: dict[str, str], **_kw: Any) -> str:
        seen["mapping"] = dict(mapping)
        return ""

    def _ips(text: str, _settings: Any) -> list[str]:
        return list(dict.fromkeys(_re.findall(r"192\.0\.2\.\d+", text)))

    async def _go() -> str:
        with (
            patch.object(hunt_runner, "build_investigator_model", MagicMock()),
            patch.object(hunt_runner, "build_hunt_agent", MagicMock()),
            patch.object(hunt_runner, "internal_ips_in_text", _ips),
            patch.object(hunt_runner, "host_dossier_prompt_block", _dossier),
            patch.object(hunt_runner, "inventory_prompt_block", AsyncMock(return_value="")),
            patch.object(hunt_runner.grid_gaps, "recent_fact_lines", AsyncMock(return_value=[])),
        ):
            _guard, _agent, user_msg = await hunt_runner._build_hunt_run(
                _ctx(settings_kratos), objective="check 192.0.2.60", prior=None, earlier=block
            )
        return user_msg

    user_msg = asyncio.run(_go())
    assert user_msg == f"check 192.0.2.60\n\n{block}"
    mapping = seen["mapping"]
    assert next(iter(mapping)) == "192.0.2.60"
    assert mapping["192.0.2.60"] == "named in the objective"
    assert mapping["192.0.2.70"] == "named in an earlier conclusion"


def test_the_objective_step_shows_the_earlier_conclusions_and_their_records() -> None:
    from soc_ai.api.webui.routes_hunts import _build_hunt_timeline
    from soc_ai.hunting import earlier
    from soc_ai.store.models import HuntEvent

    step = _build_hunt_timeline(
        [
            HuntEvent(
                hunt_id="h",
                sequence=1,
                kind="hunt_started",
                payload={"objective": "o", "earlier": "E", "earlier_refs": {"leads": ["46"]}},
            )
        ],
        "complete",
    )[0]
    assert (step.group, step.title) == ("Objective", "o")
    assert step.detail.startswith("o\n\nE\n\n")
    assert "lead 46" in step.detail

    dropped = _build_hunt_timeline(
        [
            HuntEvent(
                hunt_id="h",
                sequence=1,
                kind="hunt_started",
                payload={
                    "objective": "o",
                    "earlier_refs": {"hunts": ["H1"]},
                    "earlier_dropped": "residue",
                },
            )
        ],
        "complete",
    )[0]
    assert earlier.DROPPED_SENTENCE in dropped.detail
    assert "\n\nE" not in dropped.detail
    # A row recorded before the change shows the objective alone.
    plain = _build_hunt_timeline(
        [HuntEvent(hunt_id="h", sequence=1, kind="hunt_started", payload={"objective": "o"})],
        "complete",
    )[0]
    assert plain.detail == "o"


def test_hunting_a_lead_by_hand_passes_the_earlier_conclusions(client: TestClient) -> None:
    """The analyst's Hunt again runs the same body as the loop, so it carries the block."""
    from tests.test_hunt_earlier import _investigation, _lead, _now, _promote

    maker = client.app.state.db_sessionmaker

    async def seed() -> tuple[int, int]:
        old = await _lead(maker, "192.0.2.10")
        await _promote(maker, old, [await _investigation(maker)], at=_now() - timedelta(hours=3))
        return old, await _lead(maker, "192.0.2.10")

    old, new = asyncio.run(seed())
    start = AsyncMock(return_value="fake-hunt")
    with patch.object(hcm.HuntConsoleManager, "start", start):
        res = client.post(f"/api/v1/hunts/leads/{new}/hunt")
    assert res.status_code == 200
    block = start.await_args.kwargs["earlier"]
    assert block is not None
    assert block.refs["leads"] == [str(old)]
    assert "closed as promoted at " in block.text
