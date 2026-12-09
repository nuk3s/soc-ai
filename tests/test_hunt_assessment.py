"""The assessment of a hunt: the four values, the fold and the reading.

Design 2026-11-24, section 1. The model states its assessment of the
objective in the HuntReport field ``assessment``. A value outside the four
folds to None and costs no retry, the policy of ``_normalize_stage``. The
reading checks the value against the findings, after every gate, on read.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, get_args

import pytest
from soc_ai.agent.hunt import HuntFinding
from soc_ai.hunting import assessment
from soc_ai.hunting.assessment import (
    ASSESSMENT_WORDS,
    ASSESSMENTS,
    Assessment,
    normalize_assessment,
    read_assessment,
)

_THREAT = {"title": "Host beacons to a rare address", "category": "threat", "severity": "high"}
_OBSERVATION = {"title": "Routine SMB exchange", "category": "observation", "severity": "info"}
_GAP = {"title": "No process telemetry on mainsrv", "category": "visibility_gap"}
_FAILED = {"title": "DCSync rights: could not run", "category": "visibility_gap"}


def test_the_four_values_are_the_literal() -> None:
    assert get_args(Assessment) == ASSESSMENTS
    assert ASSESSMENTS == (
        "no_malicious_indication",
        "suspicious",
        "malicious",
        "cannot_determine",
    )


def test_each_value_has_one_plain_word() -> None:
    assert tuple(ASSESSMENT_WORDS) == ASSESSMENTS
    assert ASSESSMENT_WORDS["cannot_determine"] == "cannot determine"
    assert ASSESSMENT_WORDS["no_malicious_indication"] == "no malicious indication"
    for word in ASSESSMENT_WORDS.values():
        assert "_" not in word
        assert "'" not in word


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("no_malicious_indication", "no_malicious_indication"),
        ("suspicious", "suspicious"),
        ("malicious", "malicious"),
        ("cannot_determine", "cannot_determine"),
        # Case, spaces, hyphens and a final full stop are format.
        (" MALICIOUS ", "malicious"),
        ("Suspicious.", "suspicious"),
        ("cannot determine", "cannot_determine"),
        ("Cannot-Determine.", "cannot_determine"),
        ("No Malicious Indication", "no_malicious_indication"),
        ("no-malicious-indication", "no_malicious_indication"),
        ("no malicious indications", "no_malicious_indication"),
        ("can't determine", "cannot_determine"),
        ("Can\u2019t determine.", "cannot_determine"),
        ("can not determine", "cannot_determine"),
        # The null words are no value.
        (None, None),
        ("None", None),
        ("null", None),
        ("", None),
        ("   ", None),
        # A synonym is meaning, not format. It folds to None.
        ("benign", None),
        ("clean", None),
        ("unknown", None),
        ("likely malicious", None),
        ("threat", None),
        # A value of another type folds to None.
        (3, None),
        (["malicious"], None),
        ({"value": "malicious"}, None),
    ],
)
def test_the_fold(raw: Any, expected: str | None) -> None:
    assert normalize_assessment(raw) == expected


@pytest.mark.parametrize(
    ("stated", "findings", "expected"),
    [
        # No value: no reading. Today's rules apply.
        (None, [_THREAT], (None, None)),
        ("benign", [_OBSERVATION], (None, None)),
        # A threat finding outranks no malicious indication and cannot determine.
        ("no_malicious_indication", [_THREAT], ("suspicious", "threat_finding")),
        ("cannot_determine", [_THREAT, _GAP], ("suspicious", "threat_finding")),
        # Malicious needs a threat finding.
        ("malicious", [], ("suspicious", "no_threat_finding")),
        ("malicious", [_OBSERVATION], ("suspicious", "no_threat_finding")),
        ("malicious", [_GAP], ("suspicious", "no_threat_finding")),
        # No malicious indication over blindness did not test the objective.
        ("no_malicious_indication", [_GAP, _GAP], ("cannot_determine", "only_gaps")),
        ("no_malicious_indication", [_FAILED], ("cannot_determine", "failed_query")),
        ("no_malicious_indication", [_OBSERVATION, _FAILED], ("cannot_determine", "failed_query")),
        # The fold runs before the reading.
        ("No Malicious Indication.", [_GAP], ("cannot_determine", "only_gaps")),
        # The negative controls: the value stands.
        ("malicious", [_THREAT], ("malicious", None)),
        ("suspicious", [_THREAT], ("suspicious", None)),
        ("suspicious", [], ("suspicious", None)),
        ("suspicious", [_OBSERVATION], ("suspicious", None)),
        ("no_malicious_indication", [], ("no_malicious_indication", None)),
        ("no_malicious_indication", [_OBSERVATION], ("no_malicious_indication", None)),
        # A gap beside an observation is a caveat of an answer.
        ("no_malicious_indication", [_OBSERVATION, _GAP], ("no_malicious_indication", None)),
        ("cannot_determine", [_OBSERVATION], ("cannot_determine", None)),
        ("cannot_determine", [_GAP], ("cannot_determine", None)),
        ("cannot_determine", [], ("cannot_determine", None)),
        # The category of a finding comes from the one classifier. A finding
        # with no category is a threat unless its title names a gap.
        (
            "no_malicious_indication",
            [{"title": "Beacon to a rare host"}],
            ("suspicious", "threat_finding"),
        ),
        (
            "no_malicious_indication",
            [{"title": "Coverage gap on the DMZ"}],
            ("cannot_determine", "only_gaps"),
        ),
    ],
)
def test_the_reading(stated: Any, findings: list[Any], expected: tuple[Any, Any]) -> None:
    assert read_assessment(stated, findings) == expected


def test_the_reading_reads_report_findings() -> None:
    threat = HuntFinding(title="Host beacons", detail="It repeats.", category="threat")
    gap = HuntFinding(title="No flow data", detail="None.", category="visibility_gap")

    assert read_assessment("no_malicious_indication", [threat]) == ("suspicious", "threat_finding")
    assert read_assessment("no_malicious_indication", [gap]) == ("cannot_determine", "only_gaps")


def test_the_reading_of_a_shape_with_no_findings_list() -> None:
    assert read_assessment("malicious", None) == ("suspicious", "no_threat_finding")
    assert read_assessment("no_malicious_indication", "text") == ("no_malicious_indication", None)


def test_the_module_imports_only_the_standard_library_and_the_findings() -> None:
    """soc_ai.agent.hunt imports this module, so it must not import the agent."""
    tree = ast.parse(Path(assessment.__file__).read_text(encoding="utf-8"))
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
        elif isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
    ours = {m for m in modules if m.split(".")[0] == "soc_ai"}
    assert ours == {"soc_ai.hunting.findings"}
    assert all(
        m.split(".")[0] in {"__future__", "collections", "re", "typing", "soc_ai"} for m in modules
    )
