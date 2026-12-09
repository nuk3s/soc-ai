"""The outcome of a hunt reads the assessment of the model (design 2026-11-24, C4).

The HuntReport field ``assessment`` states the answer of the hunt to its
objective as one of four values. The outcome reads it on read, after every
gate, through :func:`soc_ai.hunting.assessment.read_assessment`. A hunt with no
valid field keeps the rules of 2026-11-23, the text rule included.

Owner decision 2026-11-24: a hunt with no threat finding gives no clean answer
when the reading is ``suspicious`` or ``cannot_determine``, or when the text
rule says so. A wrong match keeps a lead open and closes none.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from soc_ai.config import Settings
from soc_ai.hunting.findings import finding_category, hunt_outcome
from soc_ai.hunting.outcome import (
    OPEN_THREAT_OUTCOMES,
    OUTCOME_LABEL,
    OUTCOMES,
    FindingVerdicts,
    answer_withheld,
    is_run_failure,
    outcome_headline,
    public_outcome,
    states_no_answer,
)
from soc_ai.main import create_app
from soc_ai.notify import HUNT_OUTCOME_TONE, hunt_outcome_tone
from soc_ai.store import hunts as hunt_svc

_REPO = Path(__file__).resolve().parents[1]

_THREAT: dict[str, Any] = {
    "title": "jump01 ran PsExec against fs01",
    "category": "threat",
    "severity": "high",
    "hosts": ["10.20.30.5"],
}
_OBSERVATION: dict[str, Any] = {
    "title": "fs01 talks to its backup server",
    "category": "observation",
    "severity": "info",
}
_GAP: dict[str, Any] = {"title": "No process telemetry on fs01", "category": "visibility_gap"}
_FAILED: dict[str, Any] = {"title": "DCSync rights: could not run", "category": "visibility_gap"}

_CLEAN = "No malicious indication. fs01 talks to its backup server."
_UNDECIDED = "I cannot determine whether fs01 sent data out, because the grid holds no flows."
_SUSPICIOUS = "Suspicious. fs01 sent 3 GB to an address that its profile does not hold."
_HELD = FindingVerdicts(held=1)

NMI = "no_malicious_indication"
SUS = "suspicious"
MAL = "malicious"
CND = "cannot_determine"


def _today(status: str, findings: Any, narrative: str | None, verdicts: Any = None) -> str:
    """The outcome rule of 2026-11-23, word for word. The pin reads it."""
    if status == "investigating":
        return "investigating"
    if status in ("running", "queued"):
        return "running"
    if status in ("error", "cancelled", "interrupted") or status != "complete":
        return "could_not_run"
    if verdicts is not None and verdicts.decided:
        if verdicts.threats:
            return "threats_confirmed"
        return "not_confirmed" if verdicts.not_judged else "no_threat_confirmed"
    rows = [f for f in findings if isinstance(f, dict)] if isinstance(findings, list) else []
    threats, internal = hunt_outcome(status, list(rows))
    if threats - (verdicts.held if verdicts is not None else 0) > 0:
        return "threat_found"
    if rows and all(is_run_failure(f) for f in rows):
        return "could_not_run"
    if internal in ("gap", "failed"):
        return "no_answer"
    if states_no_answer(rows, narrative):
        return "no_answer"
    return "no_threat"


# ── The code ─────────────────────────────────────────────────────────────


def test_the_code_set_names_suspicious_with_one_label_and_the_warn_tone() -> None:
    assert "suspicious" in OUTCOMES
    assert OUTCOME_LABEL["suspicious"] == "Suspicious"
    # A suspicious hunt holds no open threat finding.
    assert "suspicious" not in OPEN_THREAT_OUTCOMES
    assert HUNT_OUTCOME_TONE["suspicious"] == "warn"
    assert hunt_outcome_tone("suspicious") == "warn"
    # One label for one code: no two codes share a label.
    assert len(set(OUTCOME_LABEL.values())) == len(OUTCOME_LABEL)


# ── The decision table: complete, no verdict decided ───────────────────────
#
# (findings, narrative, verdicts, assessment) -> (outcome, clean answer withheld)

_TABLE: list[tuple[str, list[dict[str, Any]], str, Any, str | None, str, bool]] = [
    # A new threat finding: the finding decides, for every value.
    ("threat, none", [_THREAT, _OBSERVATION], _CLEAN, None, None, "threat_found", False),
    ("threat, nmi", [_THREAT, _OBSERVATION], _CLEAN, None, NMI, "threat_found", False),
    ("threat, sus", [_THREAT, _OBSERVATION], _SUSPICIOUS, None, SUS, "threat_found", False),
    ("threat, mal", [_THREAT, _OBSERVATION], _SUSPICIOUS, None, MAL, "threat_found", False),
    ("threat, cnd", [_THREAT, _OBSERVATION], _UNDECIDED, None, CND, "threat_found", False),
    # Only threat findings that a campaign holds: a held finding is a threat
    # finding, so the hunt answers for the campaign.
    ("held, none", [_THREAT], _CLEAN, _HELD, None, "no_threat", False),
    ("held, none, text", [_THREAT], _UNDECIDED, _HELD, None, "no_answer", False),
    ("held, nmi", [_THREAT], _CLEAN, _HELD, NMI, "no_threat", False),
    ("held, sus", [_THREAT], _SUSPICIOUS, _HELD, SUS, "no_threat", False),
    ("held, mal", [_THREAT], _SUSPICIOUS, _HELD, MAL, "no_threat", False),
    ("held, cnd", [_THREAT], _UNDECIDED, _HELD, CND, "no_answer", False),
    ("held, nmi, text", [_THREAT], _UNDECIDED, _HELD, NMI, "no_answer", False),
    # Only gaps.
    ("gaps, none", [_GAP], _CLEAN, None, None, "no_answer", False),
    ("gaps, nmi", [_GAP], _CLEAN, None, NMI, "no_answer", True),
    ("gaps, sus", [_GAP], _SUSPICIOUS, None, SUS, "suspicious", True),
    ("gaps, mal", [_GAP], _SUSPICIOUS, None, MAL, "suspicious", True),
    ("gaps, cnd", [_GAP], _UNDECIDED, None, CND, "no_answer", True),
    # Observations and no threat.
    ("obs, none", [_OBSERVATION, _GAP], _CLEAN, None, None, "no_threat", False),
    ("obs, none, text", [_OBSERVATION, _GAP], _UNDECIDED, None, None, "no_answer", True),
    ("obs, nmi", [_OBSERVATION, _GAP], _CLEAN, None, NMI, "no_threat", False),
    # Owner decision 2026-11-24: the field and the first sentence disagree.
    # The text rule still holds the lead.
    ("obs, nmi, text", [_OBSERVATION, _GAP], _UNDECIDED, None, NMI, "no_answer", True),
    ("obs, sus", [_OBSERVATION], _SUSPICIOUS, None, SUS, "suspicious", True),
    ("obs, sus, clean text", [_OBSERVATION], _CLEAN, None, SUS, "suspicious", True),
    ("obs, mal", [_OBSERVATION], _SUSPICIOUS, None, MAL, "suspicious", True),
    ("obs, cnd", [_OBSERVATION], _CLEAN, None, CND, "no_answer", True),
    ("obs, cnd, text", [_OBSERVATION], _UNDECIDED, None, CND, "no_answer", True),
    # A failed query beside another finding.
    ("failed, none", [_FAILED, _OBSERVATION], _CLEAN, None, None, "no_answer", False),
    ("failed, nmi", [_FAILED, _OBSERVATION], _CLEAN, None, NMI, "no_answer", True),
    ("failed, sus", [_FAILED, _OBSERVATION], _SUSPICIOUS, None, SUS, "suspicious", True),
    ("failed, mal", [_FAILED, _OBSERVATION], _SUSPICIOUS, None, MAL, "suspicious", True),
    ("failed, cnd", [_FAILED, _OBSERVATION], _UNDECIDED, None, CND, "no_answer", True),
    # Every finding a failed query: the hunt could not run, for every value.
    ("all failed, nmi", [_FAILED], _CLEAN, None, NMI, "could_not_run", True),
    ("all failed, sus", [_FAILED], _SUSPICIOUS, None, SUS, "could_not_run", True),
    # No finding.
    ("none, none", [], _CLEAN, None, None, "no_threat", False),
    ("none, nmi", [], _CLEAN, None, NMI, "no_threat", False),
    ("none, sus", [], _SUSPICIOUS, None, SUS, "suspicious", True),
    ("none, mal", [], _SUSPICIOUS, None, MAL, "suspicious", True),
    ("none, cnd", [], _CLEAN, None, CND, "no_answer", True),
    # A value outside the four folds to None: the rules of today.
    ("obs, benign", [_OBSERVATION], _CLEAN, None, "benign", "no_threat", False),
    ("obs, benign, text", [_OBSERVATION], _UNDECIDED, None, "benign", "no_answer", True),
]


@pytest.mark.parametrize(
    ("case", "findings", "narrative", "verdicts", "assessment", "outcome", "withheld"),
    _TABLE,
    ids=[row[0] for row in _TABLE],
)
def test_the_decision_table(
    case: str,
    findings: list[dict[str, Any]],
    narrative: str,
    verdicts: FindingVerdicts | None,
    assessment: str | None,
    outcome: str,
    withheld: bool,
) -> None:
    assert public_outcome("complete", findings, narrative, verdicts, assessment) == outcome, case
    assert answer_withheld(findings, narrative, assessment) is withheld, case


def test_the_field_and_the_first_sentence_disagree_and_the_lead_stays_open() -> None:
    """Owner decision 2026-11-24, with its negative control on the same findings."""
    findings = [_OBSERVATION]
    undecided = "I cannot determine whether fs01 sent data out. The flows end on 2026-11-20."
    assert public_outcome("complete", findings, undecided, None, NMI) == "no_answer"
    assert answer_withheld(findings, undecided, NMI)
    # Negative control: the same field with an answer in the first sentence.
    answered = "No malicious indication. The flows end on 2026-11-20."
    assert public_outcome("complete", findings, answered, None, NMI) == "no_threat"
    assert not answer_withheld(findings, answered, NMI)


def test_the_verdicts_decide_the_code_for_every_assessment() -> None:
    confirmed = FindingVerdicts(total=1, investigated=1, decided=1, threats=1, threat_findings=1)
    refuted = FindingVerdicts(
        total=1, investigated=1, decided=1, false_positives=1, threat_findings=1
    )
    open_one = FindingVerdicts(total=1, investigated=1, decided=1, threat_findings=1)
    for value in (None, NMI, SUS, MAL, CND):
        assert public_outcome("complete", [_THREAT], _CLEAN, confirmed, value) == (
            "threats_confirmed"
        )
        assert public_outcome("complete", [_THREAT], _CLEAN, refuted, value) == (
            "no_threat_confirmed"
        )
        assert public_outcome("complete", [_THREAT], _CLEAN, open_one, value) == "not_confirmed"
        for status, code in (
            ("running", "running"),
            ("investigating", "investigating"),
            ("error", "could_not_run"),
            ("cancelled", "could_not_run"),
        ):
            assert public_outcome(status, [_OBSERVATION], _CLEAN, None, value) == code


# ── The pin: a hunt with no field keeps the rules of today ──────────────────


def _fixture_hunts() -> list[dict[str, Any]]:
    doc = json.loads((_REPO / "soc_ai/demo/fixtures.json").read_text())
    return [h for h in doc["hunts"] if isinstance(h.get("report"), dict)]


@pytest.mark.parametrize("hunt", _fixture_hunts(), ids=lambda h: str(h["id"]))
def test_a_demo_hunt_with_no_field_reads_the_outcome_of_today(hunt: dict[str, Any]) -> None:
    report = hunt["report"]
    findings = report.get("findings") or []
    narrative = hunt.get("narrative") or str(report.get("narrative") or "")
    status = str(hunt["status"])
    expected = _today(status, findings, narrative)
    assert public_outcome(status, findings, narrative, None, None) == expected
    assert public_outcome(status, findings, narrative) == expected
    assert answer_withheld(findings, narrative, None) == (
        not any(finding_category(f) == "threat" for f in findings)
        and states_no_answer(findings, narrative)
    )


_PIN_VERDICTS = [
    None,
    FindingVerdicts(held=1),
    FindingVerdicts(total=2, investigated=2, decided=1, threats=1, threat_findings=2),
    FindingVerdicts(total=1, investigated=1, decided=1, false_positives=1, threat_findings=1),
    FindingVerdicts(total=1, investigated=1, decided=1, threat_findings=1),
]
_PIN_FINDINGS = [
    [],
    [_THREAT],
    [_THREAT, _OBSERVATION],
    [_OBSERVATION],
    [_OBSERVATION, _GAP],
    [_GAP],
    [_GAP, _GAP],
    [_FAILED],
    [_FAILED, _OBSERVATION],
    [_FAILED, _GAP],
]
_PIN_TEXTS = [
    "",
    _CLEAN,
    _UNDECIDED,
    _SUSPICIOUS,
    "The answer cannot be confirmed or ruled out because the data is 34 days old.",
    "Can't determine - the sensor is down.",
]


@pytest.mark.parametrize("verdicts", _PIN_VERDICTS)
@pytest.mark.parametrize("status", ["complete", "running", "investigating", "error"])
def test_a_table_hunt_with_no_field_reads_the_outcome_of_today(
    verdicts: FindingVerdicts | None, status: str
) -> None:
    for findings in _PIN_FINDINGS:
        for narrative in _PIN_TEXTS:
            expected = _today(status, findings, narrative, verdicts)
            assert public_outcome(status, findings, narrative, verdicts, None) == expected
            # The headline of a hunt with no field is the headline of today.
            assert outcome_headline(expected, status, findings, narrative, None) == (
                outcome_headline(expected, status, findings, narrative)
            )


# ── The second fact: the sentence of the assessment ─────────────────────────

_CONFIRMED = FindingVerdicts(total=1, investigated=1, decided=1, threats=1, threat_findings=1)


def test_the_owner_example_confirmed_finding_and_a_suspicious_hunt() -> None:
    """One threat finding that an investigation confirmed, and the field suspicious."""
    outcome = public_outcome("complete", [_THREAT], _SUSPICIOUS, _CONFIRMED, SUS)
    assert outcome == "threats_confirmed"
    assert outcome_headline(outcome, "complete", [_THREAT], _SUSPICIOUS, SUS) == (
        "The hunt states that the activity is suspicious. The verdicts of the investigations "
        "decide the outcome."
    )
    # Negative controls: the field malicious, and no field, give no sentence.
    for value in (MAL, None):
        assert outcome_headline(outcome, "complete", [_THREAT], _SUSPICIOUS, value) is (None)


@pytest.mark.parametrize(
    ("findings", "narrative", "verdicts", "assessment", "sentence"),
    [
        (
            [_THREAT, _OBSERVATION],
            _CLEAN,
            None,
            NMI,
            "The hunt states no malicious indication. A threat finding of the hunt decides "
            "the outcome.",
        ),
        (
            [_THREAT, _THREAT],
            _SUSPICIOUS,
            None,
            SUS,
            "The hunt states that the activity is suspicious. A threat finding of the hunt "
            "decides the outcome.",
        ),
        (
            [_THREAT],
            _UNDECIDED,
            None,
            CND,
            "The hunt states that it cannot determine an answer. A threat finding of the hunt "
            "decides the outcome.",
        ),
        (
            [_THREAT],
            _SUSPICIOUS,
            _HELD,
            SUS,
            "The hunt states that the activity is suspicious. A campaign holds each threat "
            "finding.",
        ),
        (
            [_OBSERVATION],
            _SUSPICIOUS,
            None,
            MAL,
            "The hunt states that the activity is malicious. The findings of the hunt decide the "
            "outcome.",
        ),
        (
            [_OBSERVATION],
            _UNDECIDED,
            None,
            NMI,
            "The hunt states no malicious indication. The first sentence of the narrative "
            "decides the outcome.",
        ),
        (
            [_OBSERVATION],
            _CLEAN,
            None,
            CND,
            "The hunt states that it cannot determine an answer.",
        ),
        (
            [_THREAT],
            _CLEAN,
            FindingVerdicts(total=1, investigated=1, decided=1, threat_findings=1),
            NMI,
            "The hunt states no malicious indication. The verdicts of the investigations decide "
            "the outcome.",
        ),
    ],
)
def test_the_sentence_names_the_assessment_when_the_chip_claims_another(
    findings: list[dict[str, Any]],
    narrative: str,
    verdicts: FindingVerdicts | None,
    assessment: str,
    sentence: str,
) -> None:
    outcome = public_outcome("complete", findings, narrative, verdicts, assessment)
    assert outcome_headline(outcome, "complete", findings, narrative, assessment) == (sentence)


def test_the_gap_sentence_of_no_answer_comes_first() -> None:
    outcome = public_outcome("complete", [_GAP], _CLEAN, None, NMI)
    assert outcome == "no_answer"
    assert outcome_headline(outcome, "complete", [_GAP], _CLEAN, NMI) == (
        "The hunt could not see all of the data it needs. Gap: No process telemetry on fs01. "
        "The hunt states no malicious indication. The findings of the hunt decide the outcome."
    )


@pytest.mark.parametrize(
    ("findings", "narrative", "verdicts", "assessment"),
    [
        # The chip claims what the hunt states: no sentence.
        ([_THREAT], _SUSPICIOUS, None, MAL),
        ([_OBSERVATION], _CLEAN, None, NMI),
        ([_OBSERVATION], _SUSPICIOUS, None, SUS),
        ([], _SUSPICIOUS, None, SUS),
        ([_THREAT], _CLEAN, _HELD, NMI),
        ([_THREAT], _SUSPICIOUS, FindingVerdicts(total=1, decided=1, threat_findings=1), SUS),
        (
            [_THREAT],
            _CLEAN,
            FindingVerdicts(total=1, decided=1, false_positives=1, threat_findings=1),
            NMI,
        ),
        # The first sentence already states that the hunt cannot determine.
        ([_OBSERVATION], _UNDECIDED, None, CND),
        # The outcomes that claim no answer of their own.
        ([_FAILED], _CLEAN, None, NMI),
    ],
)
def test_no_sentence_when_the_chip_claims_the_assessment(
    findings: list[dict[str, Any]],
    narrative: str,
    verdicts: FindingVerdicts | None,
    assessment: str,
) -> None:
    outcome = public_outcome("complete", findings, narrative, verdicts, assessment)
    headline = outcome_headline(outcome, "complete", findings, narrative, assessment)
    if outcome == "could_not_run":
        assert headline == outcome_headline(outcome, "complete", findings, narrative)
    else:
        assert headline is None
    for status in ("running", "investigating"):
        assert outcome_headline(status, status, findings, narrative, assessment) is None


# ── Every surface ─────────────────────────────────────────────────────────


@pytest.fixture
def client(settings_kratos: Settings) -> Iterator[TestClient]:
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=AsyncMock()),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings_kratos),
    ):
        app = create_app()
        with TestClient(app) as c:
            yield c


def _seed(
    client: TestClient,
    *,
    objective: str,
    findings: list[dict[str, Any]],
    narrative: str,
    assessment: str | None,
) -> str:
    async def go() -> str:
        async with client.app.state.db_sessionmaker() as db:
            hunt = await hunt_svc.create(db, objective=objective, started_by="admin")
            report: dict[str, Any] = {"findings": findings, "narrative": narrative}
            if assessment is not None:
                report["assessment"] = assessment
            await hunt_svc.finalize(
                db, hunt.id, status="complete", narrative=narrative, report=report
            )
            return hunt.id

    return asyncio.run(go())


def test_a_suspicious_hunt_reads_suspicious_on_every_surface(client: TestClient) -> None:
    """The page, the list, the totals and the bell read one outcome."""
    hunt_id = _seed(
        client,
        objective="Data sent out of fs01 this week",
        findings=[_OBSERVATION, _GAP],
        narrative=_SUSPICIOUS,
        assessment="Suspicious",
    )
    # Negative control: the same findings with the field no malicious indication.
    clean = _seed(
        client,
        objective="Beacons this week",
        findings=[_OBSERVATION, _GAP],
        narrative=_CLEAN,
        assessment=NMI,
    )
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert (detail["outcome"], detail["outcome_label"]) == ("suspicious", "Suspicious")
    # The API sends the folded value of the model.
    assert detail["assessment"] == "suspicious"
    # The chip claims what the hunt states, so no sentence.
    assert detail["outcome_headline"] == ""
    rows = {r["id"]: r for r in client.get("/api/v1/hunts").json()}
    assert (rows[hunt_id]["outcome"], rows[hunt_id]["outcome_label"]) == (
        "suspicious",
        "Suspicious",
    )
    assert rows[hunt_id]["assessment"] == "suspicious"
    assert rows[clean]["outcome"] == "no_threat"
    assert rows[clean]["assessment"] == NMI
    # A suspicious hunt states its findings: the header counts both hunts.
    assert client.get("/api/v1/hunts/totals").json()["findings"] == 4
    notices = {n["id"]: n for n in client.get("/api/v1/notifications").json()}
    notice = notices[f"hunt-done:{hunt_id}"]
    assert notice["title"] == "Hunt finished: suspicious. Data sent out of fs01 this week"
    assert (notice["tone"], notice["outcome"]) == ("warn", "suspicious")
    assert notices[f"hunt-done:{clean}"]["title"] == (
        "Hunt finished: no threat found. Beacons this week"
    )
    assert notices[f"hunt-done:{clean}"]["tone"] == "accent"


def test_a_hunt_with_no_field_sends_a_null_assessment(client: TestClient) -> None:
    hunt_id = _seed(
        client,
        objective="Beacons last week",
        findings=[_OBSERVATION],
        narrative=_CLEAN,
        assessment=None,
    )
    detail = client.get(f"/api/v1/hunts/{hunt_id}").json()
    assert (detail["outcome"], detail["assessment"]) == ("no_threat", None)
    # A value outside the four folds to None on read too.
    odd = _seed(
        client,
        objective="Beacons this month",
        findings=[_OBSERVATION],
        narrative=_CLEAN,
        assessment="benign",
    )
    assert client.get(f"/api/v1/hunts/{odd}").json()["assessment"] is None


# --- The bell and the page state one outcome (review 2026-11-25) --------------


def test_the_bell_reads_the_report_of_a_hunt_whose_threat_findings_a_campaign_holds() -> None:
    """The threat count holds the held findings too. The bell skipped the
    report of such a hunt and said "no threat found", while the page read "No
    answer" from the assessment."""
    from types import SimpleNamespace

    from soc_ai.api.webui.routes_meta import _hunt_needs_inputs, _hunt_outcome_of
    from soc_ai.store.hunts import OutcomeInputs

    hunt = SimpleNamespace(id="H1", status="complete", threat_findings_count=1)
    assert _hunt_needs_inputs(hunt, _HELD) is True
    inputs = {"H1": OutcomeInputs([_THREAT], _CLEAN, CND)}
    assert _hunt_outcome_of(hunt, inputs, _HELD)[0] == "no_answer"
    # NEGATIVE CONTROL: a new threat finding needs no report, and reads the threat.
    assert _hunt_needs_inputs(hunt, FindingVerdicts()) is False
    assert _hunt_needs_inputs(hunt, None) is False
    assert _hunt_outcome_of(hunt, {}, None)[0] == "threat_found"
    # A hunt with no threat finding reads its report, as before.
    assert _hunt_needs_inputs(SimpleNamespace(threat_findings_count=0), None) is True
