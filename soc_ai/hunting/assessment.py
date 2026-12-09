"""The assessment of a hunt: one of four answers to its objective.

The hunt prompt asks the model to open its narrative with one of four
assessments of the objective: no malicious indication, suspicious, malicious
and cannot determine (soc_ai.agent.hunt). The first sentence is text, and the
text rule of :mod:`soc_ai.hunting.outcome` reads it with a pattern. The pattern
reads a fixed set of phrases. A sentence that states "cannot determine" in
other words reads as an answer.

The HuntReport field ``assessment`` (design 2026-11-24) states the same answer
as a value. This module holds the four values, the plain word of each, the
fold of a model value, and the reading of a value against the findings.

The fold follows the stage policy of :func:`soc_ai.triage_models._normalize_stage`:
a value outside the four folds to None, and None means "no field". A wrong
value then costs no retry. A retry on the partial writer costs one of its 3
requests, and a lost report costs the whole hunt.

The reading runs on read, after every gate of the hunt runner, in the pattern
of :func:`soc_ai.triage_models.settled_stage`. It counts every threat
finding, a finding that a campaign holds too, because the model filed it.

This module imports only the standard library and
:mod:`soc_ai.hunting.findings`, so :mod:`soc_ai.agent.hunt` imports it with no
cycle.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, Literal, get_args

from soc_ai.hunting.findings import finding_category, is_run_failure_finding

__all__ = [
    "ASSESSMENTS",
    "ASSESSMENT_WORDS",
    "FAILED_QUERY",
    "NO_THREAT_FINDING",
    "ONLY_GAPS",
    "THREAT_FINDING",
    "Assessment",
    "normalize_assessment",
    "read_assessment",
]

Assessment = Literal["no_malicious_indication", "suspicious", "malicious", "cannot_determine"]
ASSESSMENTS: tuple[Assessment, ...] = get_args(Assessment)

# The plain word of each value. Every surface that prints an assessment
# prints this word.
ASSESSMENT_WORDS: dict[str, str] = {
    "no_malicious_indication": "no malicious indication",
    "suspicious": "suspicious",
    "malicious": "malicious",
    "cannot_determine": "cannot determine",
}

# Why the reading differs from the value of the model.
THREAT_FINDING = "threat_finding"
NO_THREAT_FINDING = "no_threat_finding"
ONLY_GAPS = "only_gaps"
FAILED_QUERY = "failed_query"

_NULL_WORDS = frozenset({"", "none", "null"})
# Spellings of a value that differ in format only. A synonym such as "benign"
# or "clean" is meaning, so it is not here.
_SPELLINGS: dict[str, Assessment] = {
    "can't_determine": "cannot_determine",
    "can_not_determine": "cannot_determine",
    "no_malicious_indications": "no_malicious_indication",
}
_SEPARATORS = re.compile(r"[\s\-_]+")


def normalize_assessment(value: Any) -> Assessment | None:
    """The value of the model as one of the four, or None.

    The fold covers case, spaces, hyphens, a final full stop, the null words
    "None" and "null", "can't" with a straight or a curly apostrophe, "can not
    determine", and "no malicious indications". Any other value folds to None.
    """
    if not isinstance(value, str):
        return None
    text = value.strip().lower().replace("\u2019", "'")
    text = text.removesuffix(".").strip()
    if text in _NULL_WORDS:
        return None
    key = _SEPARATORS.sub("_", text)
    for candidate in ASSESSMENTS:
        if key == candidate:
            return candidate
    return _SPELLINGS.get(key)


def _rows(findings: Any) -> list[Mapping[str, Any]]:
    """The findings as mappings. A report finding gives its dump."""
    if not isinstance(findings, Sequence) or isinstance(findings, (str, bytes)):
        return []
    rows: list[Mapping[str, Any]] = []
    for finding in findings:
        if isinstance(finding, Mapping):
            rows.append(finding)
        elif callable(dump := getattr(finding, "model_dump", None)):
            data = dump(mode="json")
            if isinstance(data, Mapping):
                rows.append(data)
    return rows


def read_assessment(stated: Any, findings: Any) -> tuple[Assessment | None, str | None]:
    """(reading, reason) of the value of the model against the findings.

    The reason is None when the reading is the value of the model.

    * No valid value gives no reading.
    * No malicious indication or cannot determine beside a threat finding
      reads suspicious (``threat_finding``).
    * Malicious with no threat finding reads suspicious (``no_threat_finding``).
    * No malicious indication beside the record of a failed query reads
      cannot determine (``failed_query``).
    * No malicious indication where every finding is a visibility gap reads
      cannot determine (``only_gaps``). A gap beside an observation is a
      caveat of an answer, so the value stands.
    """
    value = normalize_assessment(stated)
    if value is None:
        return None, None
    rows = _rows(findings)
    threats = sum(1 for f in rows if finding_category(f) == "threat")
    if threats and value in ("no_malicious_indication", "cannot_determine"):
        return "suspicious", THREAT_FINDING
    if not threats and value == "malicious":
        return "suspicious", NO_THREAT_FINDING
    if value == "no_malicious_indication" and rows:
        if any(is_run_failure_finding(f) for f in rows):
            return "cannot_determine", FAILED_QUERY
        if all(finding_category(f) == "visibility_gap" for f in rows):
            return "cannot_determine", ONLY_GAPS
    return value, None
