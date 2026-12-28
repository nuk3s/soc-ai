"""Review 1, D5: one summary line for the evidence checks of a verdict.

A check writes an event only when it fires. The page then had a gate line only
for a change, and stated nothing about the checks that a verdict passed. The
summary names the checks that the verdict passed, with their basis, and the
checks that held it.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.agent import decision_templates
from soc_ai.api.webui import _timeline
from soc_ai.api.webui._timeline import _citation_detail, _gate_summary_out, _grid_note_out
from soc_ai.webui import timeline_labels


def _ev(kind: str, payload: dict[str, Any] | None = None) -> Any:
    return SimpleNamespace(kind=kind, sequence=1, payload=payload or {})


def _tool(result: Any, name: str = "t_query_zeek_logs") -> Any:
    return _ev("tool_result", {"tool_name": name, "result": result, "tool_call_id": "c"})


CITES = _ev("citation_validation", {"counts": {"valid": 2, "unresolved": 0}, "total": 2})


def test_a_true_positive_states_the_basis_of_each_check_it_passed() -> None:
    events = [_tool({"total": 3, "hits": [{"a": 1}]}), CITES]
    assert _gate_summary_out({}, events, "true_positive") == (
        "The verdict passed the evidence check: 1 tool call returned data. "
        "It passed the citation check: 2 of 2 citations are in the evidence. "
        "No check changed the verdict or the confidence."
    )


def test_a_failed_or_empty_tool_call_is_no_data() -> None:
    events = [
        _tool({"error": "timeout"}),
        _tool([]),
        _tool({"prefetch_already_has_this": True}),
        _tool({"verdict": "x"}, name="final_result"),
        _tool([{"a": 1}]),
        _tool({"summary": "clean"}),
    ]
    summary = _gate_summary_out({}, events, "false_positive") or ""
    assert summary.startswith("The verdict passed the evidence check: 2 tool calls returned data.")


def test_a_check_that_fired_is_named_and_its_pass_is_not_claimed() -> None:
    events = [
        _tool([{"a": 1}]),
        CITES,
        _ev("evidence_gate_downgrade", {"capped_verdict": "needs_more_info"}),
        _ev("coverage_cap", {"original_confidence": 0.9, "capped_confidence": 0.7}),
    ]
    summary = _gate_summary_out({}, events, "needs_more_info") or ""
    assert "passed the evidence check" not in summary
    assert "The evidence check lowered the verdict." in summary
    assert "The coverage check lowered the confidence." in summary
    assert "No check changed" not in summary


def test_the_citation_floor_takes_back_the_pass_of_the_citation_check() -> None:
    events = [CITES, _ev("verdict_floor_rewrite", {"capped_verdict": "needs_more_info"})]
    summary = _gate_summary_out({}, events, "needs_more_info") or ""
    assert "passed the citation check" not in summary
    assert "The citation check lowered the verdict." in summary


def test_no_summary_where_no_check_of_the_model_stands() -> None:
    # Negative controls: no verdict, an analyst verdict, a pipeline error, and
    # a run with no check event and no verdict that the evidence check reads.
    events = [_tool([{"a": 1}]), CITES]
    assert _gate_summary_out({}, events, None) is None
    manual = {"resolution": {"resolved_via": "manual"}}
    assert _gate_summary_out(manual, events, "true_positive") is None
    fallback = {"resolution": {"provenance": "pipeline_fallback"}}
    assert _gate_summary_out(fallback, events, "needs_more_info") is None
    assert _gate_summary_out({}, [_tool([{"a": 1}])], "needs_more_info") is None


def test_a_verdict_with_no_evidence_check_opens_on_the_citation_check() -> None:
    summary = _gate_summary_out({}, [CITES], "needs_more_info")
    assert summary == (
        "The verdict passed the citation check: 2 of 2 citations are in the evidence. "
        "No check changed the verdict or the confidence."
    )


def test_the_citation_check_counts_each_distinct_citation_as_the_page_lists_it() -> None:
    """Final review F9, walker D2: the report cited one tool fact twice. The
    validator counted 11 citations with 2 unresolved, and the summary said "9 of
    11 citations resolved". The cited evidence of the same page lists 10
    citations: "9 valid, 1 not resolved." The summary now counts the list."""
    dup = "tool t_enrich_ip:internal=true"
    ids = [f"doc{i}" for i in range(9)]
    report = {"citations": [*ids, dup, dup]}
    per = [{"citation": c, "resolved": True} for c in ids] + [
        {"citation": dup, "resolved": False},
        {"citation": dup, "resolved": False},
    ]
    validation = _ev(
        "citation_validation",
        {"counts": {"valid": 9, "unresolved": 2}, "total": 11, "per_citation": per},
    )
    summary = _gate_summary_out(report, [_tool([{"a": 1}]), validation], "true_positive") or ""
    assert "9 of 10 citations are in the evidence." in summary
    # One citation did not resolve, so the summary claims no pass (F3).
    assert "passed the citation check" not in summary


def test_negative_control_a_report_with_no_citation_list_keeps_the_counts_of_the_check() -> None:
    summary = _gate_summary_out({}, [_tool([{"a": 1}]), CITES], "true_positive") or ""
    assert "2 of 2 citations are in the evidence" in summary


def _step_of(per: list[dict[str, Any]], valid: int, unresolved: int) -> tuple[str, str]:
    payload = {
        "counts": {"valid": valid, "strict": valid, "semantic": 0, "unresolved": unresolved},
        "total": valid + unresolved,
        "coverage_ratio": valid / (valid + unresolved),
        "per_citation": per,
    }
    return timeline_labels.title_for("citation_validation", payload), _citation_detail(payload)


def test_the_citation_step_counts_a_repeated_citation_once() -> None:
    """The timeline step kept the raw count: "9 valid, 2 not resolved" and "9/11
    citations valid", with the same unresolved line twice."""
    per = [{"citation": f"doc{i}", "resolved": True} for i in range(9)]
    per += [{"citation": "tool t_enrich_ip:internal=true", "resolved": False}] * 2
    title, body = _step_of(per, 9, 2)
    assert title == "Validated evidence citations: 9 in the evidence, 1 not found"
    assert body.startswith("9 of 10 citations are in the evidence. Coverage is 90%.")
    assert body.count("not found: ") == 1


def test_negative_control_a_check_with_no_repeat_keeps_its_counts() -> None:
    per = [{"citation": f"doc{i}", "resolved": True} for i in range(9)]
    per += [{"citation": f"alert.field{i}", "resolved": False} for i in range(2)]
    title, body = _step_of(per, 9, 2)
    assert title == "Validated evidence citations: 9 in the evidence, 2 not found"
    assert body.startswith("9 of 11 citations are in the evidence. Coverage is 82%.")
    assert body.count("not found: ") == 2


# ── F2 of the 1.6.2 panel: a verdict with no data ──────────────────────────

_NO_DATA = [
    _tool("Final result processed.", name="final_result"),
    _tool("Tool not executed - a final result was already processed."),
    _tool({"total": 0, "hits": []}),
    _tool({"error": "refused", "refused": True, "reason": "bad_arguments", "message": "x"}),
]


def _template(tid: str | None, verdict: str = "false_positive") -> Any:
    return _ev("decision_template_match", {"template_id": tid, "verdict": verdict})


def _context(**hit: Any) -> Any:
    return _ev("enriched_alert_context", {"enrichments": {"203.0.113.9": hit}})


_NONE = "No tool call returned data for this verdict."


@pytest.mark.parametrize(
    ("verdict", "extra", "line"),
    [
        ("false_positive", [], _NONE),
        (
            "false_positive",
            [_ev("oracle_adjudication", {"oracle_tool_calls": 2})],
            "The verdict passed the evidence check: the Oracle made 2 tool calls that "
            "returned data.",
        ),
        (
            "false_positive",
            [_ev("evidence_gate_pivot_exemption")],
            "No tool call returned data. The verdict cites records that soc-ai gathered "
            "before the model started.",
        ),
        (
            "true_positive",
            [_context(blocklist_hits=[{"source": "feodo"}])],
            "No tool call returned data. The threat intel of soc-ai lists 203.0.113.9.",
        ),
        (
            "false_positive",
            [_template("stun_quic_keepalive"), CITES],
            "No tool call returned data. The pattern stun quic keepalive settles this alert.",
        ),
        (
            "false_positive",
            [_ev("icmp_solicited_downgrade")],
            "No tool call returned data. The verdict rests on records that soc-ai gathered "
            "before the model started.",
        ),
        # Negative controls. A match grounds no false positive, an indicator with
        # no match grounds nothing, a provisional pattern settles nothing, and a
        # pattern settles no verdict that disagrees with it or cites nothing. An
        # Oracle that made no call, or whose verdict soc-ai withheld, grounds
        # nothing.
        ("false_positive", [_context(blocklist_hits=[{"source": "feodo"}])], _NONE),
        ("true_positive", [_context(blocklist_hits=[])], _NONE),
        ("false_positive", [_template("clean_internal_traffic"), CITES], _NONE),
        ("true_positive", [_template("stun_quic_keepalive"), CITES], _NONE),
        ("false_positive", [_template("stun_quic_keepalive")], _NONE),
        ("false_positive", [_ev("oracle_adjudication", {"oracle_tool_calls": 0})], _NONE),
        (
            "false_positive",
            [_ev("oracle_adjudication", {"oracle_tool_calls": 2, "override_withheld": True})],
            _NONE,
        ),
    ],
)
def test_a_verdict_with_no_data_states_its_basis_and_claims_no_pass(
    verdict: str, extra: list[Any], line: str
) -> None:
    summary = _gate_summary_out({}, [*_NO_DATA, *extra], verdict) or ""
    assert summary.startswith(line)
    if "oracle_adjudication" not in {e.kind for e in extra} or line == _NONE:
        assert "passed the evidence check" not in summary


def test_the_citation_sentence_names_its_subject_after_a_line_with_no_data() -> None:
    summary = _gate_summary_out({}, [*_NO_DATA, CITES], "false_positive")
    assert summary == (
        "No tool call returned data for this verdict. "
        "The verdict passed the citation check: 2 of 2 citations are in the evidence. "
        "No check changed the verdict or the confidence."
    )


def test_the_patterns_of_the_summary_are_the_dispositive_templates() -> None:
    """The event stores no authority, so the summary holds the ids itself."""
    source = Path(decision_templates.__file__).read_text(encoding="utf-8")
    calls = [
        {k.arg: getattr(k.value, "value", None) for k in node.keywords}
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "CandidateVerdict"
    ]
    dispositive = {c["template_id"] for c in calls if c.get("authority") == "dispositive"}
    assert dispositive == _timeline._DISPOSITIVE_TEMPLATES


# -- reads of the grid that failed (panel 1.6.2, F4) ---------------------------

_DOWN = {"error": True, "type": "ConnectionTimeout", "reason": "grid_unavailable"}
_SKIPPED = "1 of 2 clusters did not answer in full (sensor-b skipped)"


def _stalled() -> list[Any]:
    """The stalled grid of the report: four tool calls with data and twelve with none."""
    return [*[_tool({"total": 3, "hits": [{"a": 1}]})] * 4, *[_tool(_DOWN)] * 12]


def test_a_verdict_after_a_stall_names_the_reads_that_failed() -> None:
    events = _stalled()
    summary = _gate_summary_out({}, events, "true_positive") or ""
    assert summary.startswith(
        "The verdict passed the evidence check: 4 of 16 tool calls returned data."
    )
    assert _grid_note_out({}, events, "true_positive") == (
        "12 reads of the grid failed. The verdict rests on an incomplete read."
    )


def test_a_needs_more_info_verdict_states_the_failed_reads_too() -> None:
    """The evidence check states nothing on this verdict, and the case of the report had it."""
    events = [_tool(_DOWN)]
    assert _gate_summary_out({}, events, "needs_more_info") is None
    assert _grid_note_out({}, events, "needs_more_info") == (
        "1 read of the grid failed. The verdict rests on an incomplete read."
    )


def test_a_failed_pivot_of_the_prefetch_counts() -> None:
    gaps = {"network.community_id": "ConnectionTimeout", "host.name": "skipped_field_absent"}
    events = [_ev("enriched_alert_context", {"prefetch_gaps": gaps})]
    assert (_grid_note_out({}, events, "needs_more_info") or "").startswith("1 read of the grid")


def test_a_skipped_cluster_is_named() -> None:
    report = {"grid_reads": {"failed": 0, "partial": [_SKIPPED]}}
    assert _grid_note_out(report, [], "false_positive") == (
        f"The grid answered in part: {_SKIPPED}. The verdict rests on an incomplete read."
    )
    both = _grid_note_out(report, [_tool(_DOWN)], "false_positive")
    assert both == (
        f"1 read of the grid failed. The grid answered in part: {_SKIPPED}. "
        "The verdict rests on an incomplete read."
    )


@pytest.mark.parametrize(
    ("report", "events", "verdict"),
    [
        ({}, [_tool({"total": 0, "hits": []}), CITES], "false_positive"),
        # The model wrote a bad query. The grid was up.
        ({}, [_tool({"error": True, "message": "unknown field"})], "needs_more_info"),
        ({}, [_tool(_DOWN)], None),
        # A person set this verdict, so no read of the model stands behind it.
        ({"resolution": {"resolved_via": "manual"}}, [_tool(_DOWN)], "true_positive"),
        ({"grid_reads": "odd"}, [], "false_positive"),
    ],
    ids=["healthy", "bad_query", "no_verdict", "analyst", "odd_record"],
)
def test_no_note_where_the_grid_answered_or_no_verdict_of_the_model_stands(
    report: dict[str, Any], events: list[Any], verdict: str | None
) -> None:
    assert _grid_note_out(report, events, verdict) is None
