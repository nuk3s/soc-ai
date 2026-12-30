"""Lane server-guards of the second repair wave: the text of the model (CI2-08)."""

from __future__ import annotations

from typing import Any

import pytest
from soc_ai.agent.budget import SOC_AI_REASONS
from soc_ai.agent.chat_agent import build_chat_context_block
from soc_ai.agent.gates import run_text
from soc_ai.agent.model_answer import action_reason, lowered_answer
from soc_ai.agent.narrative_grounding import NO_REASON_LEFT
from soc_ai.api.webui._timeline import open_question_gap

from tests.test_p162_verdict_text_readers import (
    ESCALATE,
    GENERAL,
    REASON,
    TEXT,
    _inv,
    _mark,
    _page_texts,
    _reason,
    _report,
)

# ── CI2-08: the reason of the first action is the text of the model ───────────


@pytest.mark.parametrize("old", [False, True])
def test_the_reason_stands_in_the_verdict_block_and_not_on_the_card(old: bool) -> None:
    """The page of the JSP webshell had no line "The model wrote" in the verdict block."""
    report = _report(NO_REASON_LEFT, old=old)
    text = run_text(report, rationale=GENERAL, summary=report["summary"])
    # The page prints the reason of the gate from the summary, beside a text of the model.
    assert text.headline == GENERAL
    assert text.summary == f"{GENERAL}. {report['verdict_change']['reason']}"
    assert text.model_text == REASON
    assert _reason(report) == ""


@pytest.mark.parametrize("reason", ["", None, NO_REASON_LEFT, *sorted(SOC_AI_REASONS)])
def test_a_reason_that_the_model_did_not_write_is_no_text_of_the_model(reason: Any) -> None:
    """NEGATIVE CONTROLS."""
    report = _report(NO_REASON_LEFT, recommended_actions=[{**ESCALATE, "rationale": reason}])
    assert run_text(report, rationale=GENERAL, summary=None).model_text is None


@pytest.mark.parametrize("actions", [[], None, "x", [None]])
def test_a_report_with_no_action_has_no_text_of_the_model(actions: Any) -> None:
    """NEGATIVE CONTROLS."""
    report = _report(NO_REASON_LEFT, recommended_actions=actions)
    assert run_text(report, rationale=GENERAL, summary=None).model_text is None


def test_a_summary_of_the_model_stays_its_text() -> None:
    """NEGATIVE CONTROL: the reason of the action does not replace the summary."""
    assert run_text(_report(), rationale=GENERAL, summary=None).model_text == TEXT


def test_only_the_card_of_another_reason_keeps_its_label() -> None:
    second = {**ESCALATE, "rationale": "The upload folder holds a new file."}
    report = _report(NO_REASON_LEFT, recommended_actions=[ESCALATE, second])
    assert action_reason(report, REASON) == ""
    assert action_reason(report, second["rationale"]) == f"The model wrote: {second['rationale']}"


def test_a_reader_that_is_a_model_gets_the_reason_one_time() -> None:
    report = _report(NO_REASON_LEFT)
    answer = lowered_answer(report, rationale=GENERAL, summary=report["summary"])
    assert answer is not None
    assert answer.summary == REASON
    block = build_chat_context_block(
        alert_summary="A",
        verdict="needs_more_info",
        confidence=0.4,
        rationale=GENERAL,
        summary=report["summary"],
        lowered=answer,
    )
    assert f"The model wrote: {REASON}" in block
    assert block.count(REASON) == 1


@pytest.mark.parametrize("via", ["manual", "chat"])
def test_an_analyst_verdict_replaces_the_actions_of_the_model(via: str) -> None:
    """NEGATIVE CONTROL: the reason of the first action can then be of another author."""
    report = _report(NO_REASON_LEFT, resolution={"resolved_via": via, "resolved_by": "ana"})
    assert run_text(report, rationale="Verdict set by ana.", summary=None).model_text is None


def test_a_gap_in_the_reason_of_the_model_shows_as_its_gap() -> None:
    gap = "It is unknown whether the server ran the command."
    report = _report(NO_REASON_LEFT, recommended_actions=[{**ESCALATE, "rationale": gap}])
    assert open_question_gap(report, _inv(report, None), []) == gap


def test_the_text_of_the_model_drops_a_denial_under_a_mark() -> None:
    action = {**ESCALATE, "rationale": f"No record shows that the scan was authorized. {REASON}"}
    report = _report(NO_REASON_LEFT, recommended_actions=[action])
    summary, model, reason = _page_texts(report, _mark())
    assert summary.startswith(f"{GENERAL}. ")
    assert (model, reason) == (REASON, "")
