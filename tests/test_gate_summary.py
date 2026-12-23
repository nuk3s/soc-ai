"""Review 1, D5: one summary line for the evidence checks of a verdict.

A check writes an event only when it fires. The page then had a gate line only
for a change, and stated nothing about the checks that a verdict passed. The
summary names the checks that the verdict passed, with their basis, and the
checks that held it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from soc_ai.api.webui._timeline import _citation_detail, _gate_summary_out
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
        "It passed the citation check: 2 of 2 citations resolved. "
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
        "The verdict passed the citation check: 2 of 2 citations resolved. "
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
    assert "It passed the citation check: 9 of 10 citations resolved." in summary


def test_negative_control_a_report_with_no_citation_list_keeps_the_counts_of_the_check() -> None:
    summary = _gate_summary_out({}, [_tool([{"a": 1}]), CITES], "true_positive") or ""
    assert "2 of 2 citations resolved" in summary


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
    assert title == "Validated evidence citations: 9 valid, 1 not resolved"
    assert body.startswith("9/10 citations valid. Coverage is 90%.")
    assert body.count("not resolved: ") == 1


def test_negative_control_a_check_with_no_repeat_keeps_its_counts() -> None:
    per = [{"citation": f"doc{i}", "resolved": True} for i in range(9)]
    per += [{"citation": f"alert.field{i}", "resolved": False} for i in range(2)]
    title, body = _step_of(per, 9, 2)
    assert title == "Validated evidence citations: 9 valid, 2 not resolved"
    assert body.startswith("9/11 citations valid. Coverage is 82%.")
    assert body.count("not resolved: ") == 2
