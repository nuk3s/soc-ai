"""The hunt report carries the assessment (design 2026-11-24, C3).

The HuntReport field ``assessment`` states the answer of the hunt to its
objective as one of four values. A value outside the four folds to None and
costs no retry. A report with no field lands. The runner stores the value the
model wrote, logs when the reading differs from it, and puts two monitoring
keys on the ``done`` event. No reader decides on the field in this stage.
"""

from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel
from soc_ai.agent.hunt import HuntFinding, HuntReport, build_hunt_agent, build_hunt_synthesizer
from soc_ai.config import Settings

from tests.test_hunt_degraded_run import _DOC, _Agent, _ctx, _events, _gathered, _store

_REPORT: dict[str, Any] = {
    "narrative": "No malicious indication. The host talks to its update server.",
    "confidence": 0.6,
    "findings": [
        {
            "title": "Routine update traffic",
            "detail": "The flows go to the update server.",
            "severity": "info",
            "category": "observation",
        }
    ],
}


def _model(seen: list[Any], **fields: Any) -> FunctionModel:
    """A report writer that writes ``_REPORT`` with ``fields`` over it."""

    def _fn(messages: list[Any], info: AgentInfo) -> ModelResponse:
        seen.append(messages)
        return ModelResponse(
            parts=[ToolCallPart(tool_name=info.output_tools[0].name, args={**_REPORT, **fields})]
        )

    return FunctionModel(_fn)


def _writers(model: FunctionModel, settings: Settings) -> list[Any]:
    return [
        build_hunt_agent(model, _ctx(settings), system_prompt="Hunt."),
        build_hunt_synthesizer(model, objective="Hunt."),
    ]


@pytest.mark.parametrize("writer", [0, 1], ids=["hunt agent", "partial writer"])
def test_a_value_off_the_four_lands_a_report_with_none_and_no_retry(
    settings_kratos: Settings, writer: int
) -> None:
    seen: list[Any] = []
    agent = _writers(_model(seen, assessment="benign"), settings_kratos)[writer]

    result = asyncio.run(agent.run("Write the report."))

    assert result.output.assessment is None
    assert result.output.narrative == _REPORT["narrative"]
    assert result.usage.requests == 1
    assert len(seen) == 1


@pytest.mark.parametrize("writer", [0, 1], ids=["hunt agent", "partial writer"])
def test_a_report_with_no_field_lands(settings_kratos: Settings, writer: int) -> None:
    seen: list[Any] = []
    agent = _writers(_model(seen), settings_kratos)[writer]

    result = asyncio.run(agent.run("Write the report."))

    assert result.output.assessment is None
    assert result.usage.requests == 1


def test_a_valid_value_lands_folded(settings_kratos: Settings) -> None:
    agent = _writers(_model([], assessment="Cannot determine."), settings_kratos)[0]

    result = asyncio.run(agent.run("Write the report."))

    assert result.output.assessment == "cannot_determine"


def test_a_field_that_fails_its_rule_still_costs_a_retry(settings_kratos: Settings) -> None:
    """Negative control: the request count catches a retry. A confidence above 1 is one."""
    calls = 0

    def _fn(messages: list[Any], info: AgentInfo) -> ModelResponse:
        nonlocal calls
        calls += 1
        confidence = 7.0 if calls == 1 else 0.6
        args = {**_REPORT, "confidence": confidence, "assessment": "suspicious"}
        return ModelResponse(parts=[ToolCallPart(tool_name=info.output_tools[0].name, args=args)])

    agent = build_hunt_synthesizer(FunctionModel(_fn), objective="Hunt.")

    result = asyncio.run(agent.run("Write the report."))

    assert result.usage.requests == 2
    assert result.output.assessment == "suspicious"


# ── the runner: the stored value, the log line and the done keys ────────────


def _report(assessment: str | None, narrative: str, category: str) -> HuntReport:
    return HuntReport(
        narrative=narrative,
        assessment=assessment,
        confidence=0.6,
        findings=[
            HuntFinding(
                title="Host talks to a listed address",
                detail="The flows repeat.",
                severity="medium",
                category=category,
                hosts=["192.0.2.10"],
                citations=[_DOC],
            )
        ],
    )


def _run(settings: Settings, report: HuntReport) -> tuple[dict[str, Any], dict[str, Any]]:
    async def _go() -> list[Any]:
        engine, maker = await _store(settings)
        agent = _Agent(_gathered(thinking=True)[:3], result=SimpleNamespace(output=report))
        try:
            return await _events(_ctx(settings, maker), agent, object())
        finally:
            await engine.dispose()

    events = asyncio.run(_go())
    stored = next(e for e in events if e.kind == "hunt_report").payload
    return stored, events[-1].payload


def test_the_runner_stores_the_value_of_the_model_and_logs_a_reading_that_differs(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    report = _report("no_malicious_indication", "No malicious indication.", "threat")

    with caplog.at_level(logging.WARNING, logger="soc_ai.api.hunt_runner"):
        stored, done = _run(settings_kratos, report)

    # The runner changes nothing. A reader decides on the value later.
    assert stored["assessment"] == "no_malicious_indication"
    assert done["assessment"] == "no_malicious_indication"
    assert done["assessment_text_undecided"] is False
    [line] = [r.getMessage() for r in caplog.records if "assessment" in r.getMessage()]
    assert "no_malicious_indication" in line
    assert "suspicious" in line
    assert "threat_finding" in line


def test_the_done_event_states_the_undecided_text_beside_a_missing_field(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    report = _report(None, "I cannot determine whether hosts beacon.", "observation")

    with caplog.at_level(logging.WARNING, logger="soc_ai.api.hunt_runner"):
        stored, done = _run(settings_kratos, report)

    assert stored["assessment"] is None
    assert done["assessment"] is None
    assert done["assessment_text_undecided"] is True
    assert not [r for r in caplog.records if "assessment" in r.getMessage()]


def test_a_reading_that_agrees_writes_no_log_line(
    settings_kratos: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    """Negative control: suspicious beside a threat finding is the reading itself."""
    report = _report("suspicious", "Suspicious: one host talks to a listed address.", "threat")

    with caplog.at_level(logging.WARNING, logger="soc_ai.api.hunt_runner"):
        _stored, done = _run(settings_kratos, report)

    assert done["assessment"] == "suspicious"
    assert not [r for r in caplog.records if "assessment" in r.getMessage()]
