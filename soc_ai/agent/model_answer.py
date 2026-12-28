"""The answer of the model on a run whose verdict a gate changed.

A gate that changes the verdict stores a sentence of soc-ai as the summary
(:func:`soc_ai.agent.gates.report_text`). This module gives the text of the
model back, with its author, to each reader that needs it: a reader that is a
model, and the card of a recommended action.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from soc_ai.agent.budget import SOC_AI_REASONS
from soc_ai.agent.gates import gate_summary, is_refutation, run_text, verdict_change_line
from soc_ai.agent.narrative_grounding import is_no_reason_left

# The label of a text of the model beside a text of soc-ai.
MODEL_WROTE = "The model wrote:"


@dataclass(frozen=True)
class ModelAnswer:
    """The answer of the model on a run whose verdict a gate lowered."""

    # The summary that the model wrote. Empty when the name check left none.
    summary: str
    # The reason of its first action, the stored headline before D-38. Empty
    # when an analyst verdict replaced the actions.
    reason: str
    # The verdict change of the gates, with its reason (:func:`verdict_change_line`).
    # It says so when an analyst set the verdict after that.
    change: str
    # True when an analyst set the verdict that stands now.
    analyst: bool


def _analyst_set(stored: dict[str, Any]) -> bool:
    from soc_ai.store.investigations import ANALYST_RESOLUTIONS  # noqa: PLC0415 - cycle

    resolution = stored.get("resolution")
    return isinstance(resolution, dict) and resolution.get("resolved_via") in ANALYST_RESOLUTIONS


def lowered_answer(
    report: Any, *, rationale: str | None, summary: str | None
) -> ModelAnswer | None:
    """The text of the model on a lowered run, for a reader that is a model, else None.

    The chat of the investigation, the later investigations, the hunts and the
    runbook draft read an earlier run as context. The stored summary of a
    lowered run is a sentence of soc-ai with no fact of the alert, so they
    read the text of the model, its author and the verdict change. A refuted
    run gives None: its summary is the reason of the gate, and these readers
    read that reason.
    """
    stored = report if isinstance(report, dict) else {}
    change = stored.get("verdict_change")
    if not isinstance(change, dict) or gate_summary(change) is None or is_refutation(change):
        return None
    analyst = _analyst_set(stored)
    actions = stored.get("recommended_actions")
    first = actions[0] if isinstance(actions, list) and actions else None
    reason = str(first.get("rationale") or "").strip() if isinstance(first, dict) else ""
    return ModelAnswer(
        summary=run_text(stored, rationale=rationale, summary=summary).model_text or "",
        reason="" if analyst or is_no_reason_left(reason) else reason,
        change=verdict_change_line(change)
        + (" An analyst set the verdict after that." if analyst else ""),
        analyst=analyst,
    )


def action_reason(report: Any, reason: Any) -> str:
    """The reason of a recommended action, with its author when a gate refused the answer.

    The model wrote the reason for its own verdict. Under the verdict of the
    gate the sentence read as a fact of soc-ai: "The web shell reached past
    the target of the test" stood under "Needs more info". Empty when the page
    already prints the sentence in the text of the model.
    """
    text = str(reason or "")
    stored = report if isinstance(report, dict) else {}
    if gate_summary(stored.get("verdict_change")) is None or _analyst_set(stored):
        return text
    said = text.strip()
    if not said or is_no_reason_left(said):
        return ""
    if said in SOC_AI_REASONS:
        return text
    if said.rstrip(".") in (run_text(stored, rationale=None, summary=None).model_text or ""):
        return ""
    return f"{MODEL_WROTE} {said}"
