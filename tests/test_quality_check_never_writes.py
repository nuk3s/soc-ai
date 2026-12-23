"""The quality check never writes to Security Onion, on each of its three routes.

The scheduled check, the "Run now" button and ``soc-ai eval-nightly`` all end in
:func:`soc_ai.eval.harness.run`, which investigates real alerts with the real
Security Onion auth and no audit logger. With ``auto_ack_fp_enabled`` on, a
confident false positive could acknowledge a real alert with no audit record.

Each route test starts at the route's own entry point with the setting ON. Only
the edges are doubles: the sampler's query, the prefetch, the model agents, the
Elasticsearch client and the Security Onion client. The run settles a false
positive at 0.9 that passes every guard of the automatic acknowledge. The
control test proves that: the same run in an ordinary context sends the write.

``soc-ai validate`` and ``soc-ai validate-batch`` investigate real alerts through
the same harness, so they have the same tests.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from argparse import Namespace
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from pydantic_ai.models.test import TestModel
from soc_ai import cli
from soc_ai import main as main_mod
from soc_ai.agent import orchestrator
from soc_ai.agent.context import InvestigationContext
from soc_ai.config import Settings
from soc_ai.errors import SoWriteRefusedError
from soc_ai.eval import harness, journey_runner
from soc_ai.eval.oracle_client import OracleResponse
from soc_ai.so_client.auth import ReadOnlyAuth
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.tools import write_exec
from soc_ai.tools.ack_alert import ack_alert
from soc_ai.triage_models import TriageReport
from soc_ai.webui import backtest

from tests.test_agent import (
    _fake_loop_investigator_with_zeek_call,
    _non_malware_benign_enriched,
)
from tests.test_quality_api import _client, _wait_for_eval_to_land

ALERT = "benign-001"


class _RecordingAuth:
    """A Security Onion client that accepts each request and records it."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []

    async def request(self, method: str, url: str, **_kw: Any) -> httpx.Response:
        self.requests.append((method, url))
        return httpx.Response(200, json={"updatedCount": 1})

    async def aclose(self) -> None:
        return None


@pytest.fixture
def live(settings_kratos: Settings, tmp_path: Path) -> Settings:
    """The operator's settings: the automatic acknowledge ON, no plant, no Oracle."""
    data_dir = tmp_path / "root" / "data"
    data_dir.mkdir(parents=True)
    return settings_kratos.model_copy(
        update={
            "auto_ack_fp_enabled": True,
            "auto_ack_fp_threshold": 0.7,
            "investigate_when_unsure": True,
            "eval_nightly_enabled": True,
            "eval_nightly_hour_utc": 0,
            "quality_nightly_n": 1,
            "quality_nightly_synth_n": 0,
            "oracle_enabled": False,
            "litellm_api_key": SecretStr("test-key"),
            "soc_ai_data_dir": data_dir,
        }
    )


@pytest.fixture
def grid(live: Settings) -> Iterator[SimpleNamespace]:
    """The doubles at the edges, and the two recorders the assertions read."""
    settled = TriageReport(
        verdict="false_positive",
        confidence=0.9,
        summary="Zeek shows the SNI belongs to the vendor's update service.",
        citations=["(tool t_query_zeek_logs)"],
    )
    synth_result = MagicMock()
    synth_result.output = settled
    synth_result.usage = MagicMock(side_effect=RuntimeError("no usage in stub"))
    synth = MagicMock()
    synth.run = AsyncMock(return_value=synth_result)

    async def _enriched(alert_id: str, **_kw: Any) -> Any:
        return _non_malware_benign_enriched(alert_id)

    async def _sampled(*_a: Any, **_kw: Any) -> Any:
        source = {"rule.name": "ET INFO Observed DNS Query", "host.name": "host-a"}
        return SimpleNamespace(hits=[{"_id": ALERT, "_source": source}], total=1)

    auth = _RecordingAuth()
    write = AsyncMock(wraps=write_exec.execute_write_tool)
    with (
        patch("soc_ai.eval.sampler.query_events_oql", side_effect=_sampled),
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.eval.harness.make_auth", return_value=auth),
        patch("soc_ai.tools.get_alert_context.get_enriched_alert_context", side_effect=_enriched),
        patch(
            "soc_ai.agent.orchestrator.build_synthesizer_model",
            return_value=TestModel(call_tools=[]),
        ),
        patch(
            "soc_ai.agent.orchestrator.build_investigator",
            side_effect=lambda *_a, **_kw: _fake_loop_investigator_with_zeek_call(),
        ),
        patch("soc_ai.agent.orchestrator.build_synthesizer", return_value=synth),
        patch("soc_ai.agent.decision_templates.match_decision_template", return_value=None),
        patch("soc_ai.agent.orchestrator.execute_write_tool", write),
    ):
        yield SimpleNamespace(auth=auth, write=write)


def _assert_measured_and_wrote_nothing(live: Settings, grid: SimpleNamespace) -> None:
    """The check reached the false positive, and nothing went to Security Onion.

    The verdict comes from the batch index, so a check that never ran cannot
    pass this test.
    """
    indexes = list((live.soc_ai_data_dir.parent / "evals").glob("batch-*/index.jsonl"))
    assert len(indexes) == 1
    rows = [json.loads(line) for line in indexes[0].read_text().splitlines()]
    assert [(r["alert_id"], r["verdict"], r["confidence"]) for r in rows] == [
        (ALERT, "false_positive", 0.9)
    ], rows
    grid.write.assert_not_awaited()
    assert grid.auth.requests == []
    # The check works on a copy. The operator's choice stays.
    assert live.auto_ack_fp_enabled is True


async def test_control_the_same_run_in_an_ordinary_context_acknowledges(
    live: Settings, grid: SimpleNamespace
) -> None:
    """Without this, each test below could pass on a verdict that no guard lets through."""
    ctx = orchestrator.InvestigationContext(
        settings=live, auth=grid.auth, elastic=ElasticClient(live)
    )
    events = [ev async for ev in orchestrator.investigate(ALERT, ctx=ctx)]
    assert next(e for e in events if e.kind == "auto_ack").payload["success"] is True
    grid.write.assert_awaited_once()
    assert ("POST", "/api/events/ack") in grid.auth.requests


async def test_the_scheduled_check_writes_nothing(
    live: Settings, grid: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = make_engine(live)
    await run_migrations(engine)
    state = SimpleNamespace(settings=live, db_sessionmaker=make_sessionmaker(engine), audit=None)
    real_sleep = asyncio.sleep
    wakes = 0

    async def _one_wake(seconds: float) -> None:
        nonlocal wakes
        if seconds != 300:  # only the wake of the loop, no sleep of the run
            await real_sleep(seconds)
            return
        wakes += 1
        if wakes > 1:
            raise asyncio.CancelledError

    monkeypatch.setattr(main_mod.asyncio, "sleep", _one_wake)
    try:
        with contextlib.suppress(asyncio.CancelledError):
            await main_mod._eval_nightly_loop(SimpleNamespace(state=state), live)
        await state._quality_eval_status._task
    finally:
        await engine.dispose()
    assert state._quality_eval_status.last_exit_code == 0
    _assert_measured_and_wrote_nothing(live, grid)


def test_run_now_writes_nothing(live: Settings, grid: SimpleNamespace) -> None:
    # The schedule is off, so the button alone starts the check.
    manual = live.model_copy(update={"eval_nightly_enabled": False})
    for client in _client(manual):
        assert isinstance(client, TestClient)
        assert client.post("/api/v1/quality/eval/run").json()["running"] is True
        assert _wait_for_eval_to_land(client)["last_exit_code"] == 0
        _assert_measured_and_wrote_nothing(manual, grid)


def test_the_eval_nightly_command_writes_nothing(
    live: Settings, grid: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "get_settings", lambda: live)
    args = Namespace(oql=None, graded=False, local=False, out_dir=None, per_run_timeout_s=60)
    assert cli._eval_nightly(args) == 0
    _assert_measured_and_wrote_nothing(live, grid)


def test_the_validate_command_writes_nothing(
    live: Settings, grid: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(harness, "get_settings", lambda: live)
    # The grade is the last step. Only this request to the gateway is a double.
    graded = OracleResponse(text="agreement: yes", model="grader", usage={}, elapsed_ms=1)
    grade = MagicMock(return_value=graded)
    monkeypatch.setitem(harness.run.__kwdefaults__, "oracle_caller", grade)
    assert cli._validate(Namespace(alert_id=ALERT, out_dir=str(tmp_path / "out"))) == 0
    grade.assert_called_once()
    events = [
        json.loads(line)
        for path in (tmp_path / "out").glob("*/events.jsonl")
        for line in path.read_text().splitlines()
    ]
    reports = [e["payload"] for e in events if e["kind"] == "triage_report"]
    assert [(r["verdict"], r["confidence"]) for r in reports] == [("false_positive", 0.9)]
    grid.write.assert_not_awaited()
    assert grid.auth.requests == []


def test_the_validate_batch_command_writes_nothing(
    live: Settings, grid: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "get_settings", lambda: live)
    args = Namespace(
        oql="event.dataset:suricata.alert",
        n=1,
        concurrency=1,
        diversity_keys="rule.name",
        time_range_minutes=60,
        out_dir=str(live.soc_ai_data_dir.parent / "evals"),
        resume=False,
        per_run_timeout_s=60,
        max_consecutive_failures=3,
        local=True,
        no_aggregate=True,
    )
    assert cli._validate_batch(args) == 0
    _assert_measured_and_wrote_nothing(live, grid)


# ── The second hold: the eval context refuses each write tool ────────────────


def _journey_context(live: Settings, auth: Any) -> Any:
    return journey_runner._eval_context(
        live, auth=auth, elastic=ElasticClient(live), db_sessionmaker=None
    )


@pytest.mark.parametrize("which", ["harness", "journey"])
@pytest.mark.parametrize("tool", sorted(write_exec._EXECUTABLE_TOOLS))
async def test_an_eval_context_refuses_each_write_tool(
    live: Settings, grid: SimpleNamespace, which: str, tool: str
) -> None:
    ctx = harness._build_context(live) if which == "harness" else _journey_context(live, grid.auth)
    result, error = await write_exec.execute_write_tool(
        tool, {"alert_id": ALERT}, auth=ctx.auth, settings=live, audit=ctx.audit
    )
    assert result is None
    assert error == write_exec.READ_ONLY_CONTEXT
    assert grid.auth.requests == []


@pytest.mark.parametrize("which", ["harness", "journey"])
async def test_a_write_tool_called_directly_in_an_eval_context_sends_nothing(
    live: Settings, grid: SimpleNamespace, which: str
) -> None:
    ctx = harness._build_context(live) if which == "harness" else _journey_context(live, grid.auth)
    with pytest.raises(SoWriteRefusedError):
        await ack_alert(ALERT, auth=ctx.auth, settings=live)
    assert grid.auth.requests == []


async def test_a_setting_turned_on_again_in_an_eval_context_still_writes_nothing(
    live: Settings, grid: SimpleNamespace
) -> None:
    """The first hold is gone, and the investigation reaches the write tool."""
    ctx = harness._build_context(live)
    ctx.settings = live
    events = [ev async for ev in orchestrator.investigate(ALERT, ctx=ctx)]
    assert next(e for e in events if e.kind == "auto_ack").payload["success"] is False
    grid.write.assert_awaited_once()
    assert grid.auth.requests == []


@pytest.mark.parametrize("method", ["GET", "head"])
async def test_the_read_only_client_passes_a_read(method: str) -> None:
    inner = _RecordingAuth()
    await ReadOnlyAuth(inner).request(method, "/api/info")
    assert inner.requests == [(method, "/api/info")]


@pytest.mark.parametrize("automatic", [True, False])
@pytest.mark.parametrize("tool", sorted(write_exec._EXECUTABLE_TOOLS))
async def test_the_backtest_context_refuses_each_write_tool(
    live: Settings, tool: str, automatic: bool
) -> None:
    """The setting holds the automatic acknowledge only. The client holds each tool."""
    auth = _RecordingAuth()
    settings = live.model_copy(update={"auto_ack_fp_enabled": automatic})
    ctx = InvestigationContext(settings=settings, auth=auth, elastic=AsyncMock())  # type: ignore[arg-type]
    replay = backtest.replay_context(ctx)
    result, error = await write_exec.execute_write_tool(
        tool, {"alert_id": ALERT}, auth=replay.auth, settings=replay.settings, audit=replay.audit
    )
    assert (result, error) == (None, write_exec.READ_ONLY_CONTEXT)
    with pytest.raises(SoWriteRefusedError):
        await replay.auth.request("POST", "/api/events/ack")
    assert auth.requests == []
    # Control: the live context keeps its own client.
    assert ctx.auth is auth
