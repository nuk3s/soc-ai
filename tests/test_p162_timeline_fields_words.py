"""The words of a live step (dogfood of the 1.6.2 panel, CI-16).

The live card read "Now the agent runs suggest rule tuning." and printed the
instruction that a repeated call gives to the model. soc-ai is now the subject
of each step, and a tool has the label of the console.
"""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.agent.evidence import READ_TOOL_NAMES
from soc_ai.agent.toolset import _DUPLICATE_HINT
from soc_ai.api.webui import _timeline
from soc_ai.api.webui.routes_hunts import _build_hunt_timeline
from soc_ai.hunting import step_words
from soc_ai.hunting.step_words import current_activity, translate_tool_error

_LABELS_TS = Path(__file__).resolve().parents[1] / "frontend/src/lib/toolLabels.ts"
_REPEATED = {
    "duplicate_call": True,
    "tool_name": "t_query_zeek_logs",
    "args": {"community_id": "1:abc"},
    "hint": _DUPLICATE_HINT,
}


def _console_labels() -> dict[str, str]:
    source = _LABELS_TS.read_text(encoding="utf-8")
    block = source.split("export const TOOL_LABELS", 1)[1].split("};", 1)[0]
    return dict(re.findall(r"^\s+([a-z_]+): '([^']+)',$", block, re.MULTILINE))


def _now(tool: str) -> str | None:
    call = SimpleNamespace(kind="tool_call", payload={"tool_name": tool, "tool_call_id": "c"})
    return current_activity([call])


@pytest.mark.parametrize("tool", sorted({*READ_TOOL_NAMES, "search_tools"}))
def test_each_tool_gives_a_sentence_with_soc_ai_as_the_subject(tool: str) -> None:
    now = _now(tool)
    assert now is not None and now.startswith("soc-ai ")
    assert "_" not in now and "agent" not in now
    # A tool with no sentence of its own has the label of the console.
    if now.startswith("soc-ai uses a tool: "):
        label = now.removeprefix("soc-ai uses a tool: ")
        assert label == _console_labels()[tool.removeprefix("t_")]


@pytest.mark.parametrize(
    ("tool", "words"),
    [
        ("t_query_events_oql", "soc-ai searches the events"),
        ("t_get_event_raw", "soc-ai reads a document"),
        ("search_tools", "soc-ai selects a tool"),
        ("t_suggest_rule_tuning", "soc-ai reads the tuning options of the rule"),
        ("t_rule_prevalence", "soc-ai uses a tool: Rule history"),
        ("t_new_tool", "soc-ai uses a tool: New tool"),
        # The verdict and the text are the work of the model.
        ("final_result", "the model writes the report"),
    ],
)
def test_the_sentence_of_a_live_step(tool: str, words: str) -> None:
    assert _now(tool) == words


def test_a_second_try_names_soc_ai() -> None:
    message = "time_range_minutes must be <= 43200, got 100000"
    text = translate_tool_error(message, retried=True)
    assert text is not None and text.endswith(" soc-ai tried again.")


def test_the_server_has_the_tool_labels_of_the_console() -> None:
    console = _console_labels()
    assert len(console) > 30
    for tool, label in console.items():
        assert step_words.tool_label(tool) == label, tool
        assert step_words.tool_label(f"t_{tool}") == label, tool


@pytest.mark.parametrize("tool", sorted(READ_TOOL_NAMES))
def test_a_step_title_has_the_tool_label_of_the_console(tool: str) -> None:
    title, _detail = _timeline._tool_step(tool, {}, None)
    assert title == f"{_console_labels()[tool.removeprefix('t_')]}: running"


def test_the_step_of_a_tool_search_has_a_label() -> None:
    assert _timeline._tool_step("search_tools", {}, None)[0] == "Tool search: running"


def _events() -> list[Any]:
    args = {"community_id": "1:abc"}
    payloads = [
        ("tool_call", {"tool_name": "t_query_zeek_logs", "args": args, "tool_call_id": "c"}),
        ("tool_result", {"tool_call_id": "c", "result": _REPEATED}),
    ]
    return [
        SimpleNamespace(kind=k, payload=p, sequence=n, created_at=None)
        for n, (k, p) in enumerate(payloads, start=1)
    ]


def test_a_repeated_call_shows_no_text_for_the_model() -> None:
    (step,), _calls, _pivots, _oracle = _timeline._build_timeline(_events())
    assert step.title == "Zeek logs: repeated call"
    assert step.detail.startswith(
        "result: soc-ai already made this call in this investigation. The result is the same."
    )
    assert "budget" not in f"{step.title} {step.detail}"
    assert "Same args" not in f"{step.title} {step.detail}"


def test_a_repeated_call_of_a_hunt_names_no_investigation() -> None:
    (step,) = _build_hunt_timeline(_events(), "running")
    assert "result: soc-ai already made this call. The result is the same." in step.detail
    assert "budget" not in f"{step.title} {step.detail}"
    assert "investigation" not in f"{step.title} {step.detail}"


def test_control_the_first_call_keeps_its_result() -> None:
    title, detail = _timeline._tool_step("t_query_zeek_logs", {"community_id": "1:abc"}, [])
    assert title == "Zeek logs: no results"
    assert "already made this call" not in detail
