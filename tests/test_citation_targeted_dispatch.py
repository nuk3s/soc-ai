"""An id that a targeted dispatch returned resolves its citation (pilot item 7).

With no investigation loop there is no message history. The resolver read the
messages alone, so a document that a follow-up check returned was "not in the
evidence", and the citation cap lowered a correct confidence. The rule stays
structural: the id must be under an evidence key of a result.

The data is synthetic.
"""

from __future__ import annotations

from typing import Any

from soc_ai.agent.gates import _resolve_citations, _synth_first_post_validate
from soc_ai.triage_models import TriageReport

from tests.test_citation_path_resolution import _enriched_ctx

DOC = "Zx9kQ2mBwtLp84RvTn0a"


def _resolved(result: Any, citation: str = f"(id {DOC})") -> bool:
    out = _resolve_citations([citation], _enriched_ctx(), [], tool_results=[result])
    return bool(out["per_citation"][0]["resolved"])


def test_a_document_of_a_dispatch_resolves() -> None:
    assert _resolved({"hits": [{"_id": DOC, "message": "x"}]})
    # Control: with no result the id is not retrieved.
    out = _resolve_citations([f"(id {DOC})"], _enriched_ctx(), [])
    assert out["coverage_ratio"] == 0.0


def test_an_id_inside_text_or_in_an_error_does_not_resolve() -> None:
    """NEGATIVE CONTROLS: the sender of the traffic can write text."""
    assert not _resolved({"hits": [{"_id": "another", "dns": {"query": {"name": DOC}}}]})
    assert not _resolved({"hits": [{"_id": "another", "message": f'{{"_id": "{DOC}"}}'}]})
    assert not _resolved(f"targeted dispatch error: no document {DOC}")
    assert not _resolved({"error": "event not found", "event_id": DOC})


def test_a_verdict_on_a_dispatched_document_keeps_its_confidence() -> None:
    report = TriageReport(
        verdict="false_positive",
        confidence=0.85,
        summary="The flow is a known update check.",
        citations=[f"(id {DOC})", "alert.rule_name"],
        recommended_actions=[],
    )

    def validate(results: list[Any]) -> tuple[Any, dict[str, Any]]:
        return _synth_first_post_validate(
            report,
            _enriched_ctx(),
            None,
            targeted_tool_called="t_query_events_oql",
            targeted_tool_results=results,
        )

    kept, audit = validate([{"total": 1, "hits": [{"_id": DOC, "a": 1}]}])
    assert audit["citation_validation"]["coverage_ratio"] == 1.0
    assert "citation_cap" not in audit
    assert kept.confidence == 0.85
    # Control: a dispatch that returned another document lowers it.
    lowered, audit = validate([{"total": 1, "hits": [{"_id": "another", "a": 1}]}])
    assert audit["citation_cap"]["original_confidence"] == 0.85
    assert lowered.confidence < 0.85
