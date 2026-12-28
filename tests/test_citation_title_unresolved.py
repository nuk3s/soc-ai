"""Review 2, B1: the citation step names the citations that did not resolve.

The title read "Validated evidence citations: 15 valid" when 2 of 17 citations
did not resolve. The count was only in the open detail of the step.
"""

from __future__ import annotations

from soc_ai.webui import timeline_labels


def _title(counts: dict[str, int], total: int) -> str:
    return timeline_labels.title_for("citation_validation", {"counts": counts, "total": total})


def test_the_title_states_the_unresolved_count() -> None:
    title = _title({"valid": 15, "strict": 15, "semantic": 0, "unresolved": 2}, 17)
    assert title == "Validated evidence citations: 15 in the evidence, 2 not found"


def test_no_unresolved_citation_keeps_the_short_title() -> None:
    # Negative control: no second count when each citation resolved.
    title = _title({"valid": 4, "strict": 4, "semantic": 0, "unresolved": 0}, 4)
    assert title == "Validated evidence citations: 4 in the evidence"


def test_an_older_payload_with_no_unresolved_key_reads_as_before() -> None:
    assert _title({"valid": 3}, 3) == "Validated evidence citations: 3 in the evidence"
