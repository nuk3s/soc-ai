"""Lane verdict-text of panel 1.6.2: each headline and step text of an investigation is true.

CI-01 comes first. Decision D-38 reverses the rule "A gate LOWERS the claim": a gate
that changes the verdict stores a sentence of soc-ai as the summary, and
``model_summary`` keeps the text of the model.
"""

from __future__ import annotations

import re
from ipaddress import ip_network
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.agent.gates import (
    VERDICT_CHANGE_GATES,
    report_text,
    run_text,
    verdict_change_from_audit,
)
from soc_ai.agent.narrative_grounding import NO_REASON_LEFT, ground_machine_names
from soc_ai.agent.rule_prior import _PRIOR_NOTE
from soc_ai.api.recorder import _first_rationale
from soc_ai.api.webui._timeline import (
    _FAILURE_HINTS,
    _build_timeline,
    _detail_for,
    _gate_summary_out,
    _loop_reason,
    _run_text,
    list_headline,
    open_question_gap,
)
from soc_ai.config import Settings
from soc_ai.webui import finding_promotion
from soc_ai.webui.timeline_labels import title_for

NOT_SUPPORTED = "The evidence does not support the answer of the model"


def _change(gate: str, before: str = "true_positive", **entry: Any) -> dict[str, Any]:
    """The record of a gate that lowered ``before`` to needs more info."""
    field = dict(VERDICT_CHANGE_GATES)[gate]
    change = verdict_change_from_audit(
        {gate: {"original_verdict": before, field: "needs_more_info", **entry}}
    )
    assert change is not None
    return change


def _stored(gate: str, text: str, before: str = "true_positive", **over: Any) -> dict[str, Any]:
    """The report of a new investigation that ``gate`` lowered, as the pipeline stores it."""
    change = _change(gate, before)
    return {
        "verdict": "needs_more_info",
        "recommended_actions": [],
        "verdict_change": change,
        **report_text(text, change),
        **over,
    }


def _rows(report: dict[str, Any], rationale: str | None) -> tuple[str, str, str, str | None]:
    """(list headline, page headline, page summary, model text) of one stored row."""
    summary = report["summary"]
    listed = list_headline(report, rationale=rationale, summary=summary, mark=None)
    inv: Any = SimpleNamespace(rationale=rationale, summary=summary)
    body, headline, model = _run_text(report, inv)
    return listed, headline, body, model


# ── CI-01: the headline of a lowered verdict ──────────────────────────────────

JSP = "The web shell reached past the target of the test."
JSP_TEXT = f"{JSP} The upload gave code execution on the server."
PHPMYADMIN_TEXT = "The request matched ordinary traffic. The page is a setup script."


@pytest.mark.parametrize(
    ("gate", "before", "text"),
    [
        ("malware_rule_name_ungrounded_downgrade", "true_positive", JSP_TEXT),
        ("verdict_floor_rewrite", "false_positive", PHPMYADMIN_TEXT),
        ("evidence_gate_downgrade", "true_positive", JSP_TEXT),
        ("unsupported_decisive_value_downgrade", "true_positive", JSP_TEXT),
        ("ungrounded_host_anchored_tp_downgrade", "true_positive", JSP_TEXT),
    ],
)
def test_a_lowered_verdict_leads_with_a_sentence_of_soc_ai(
    gate: str, before: str, text: str
) -> None:
    """The JSP page and the phpMyAdmin page of the dogfood, and each like gate."""
    report = _stored(gate, text, before)
    reason = report["verdict_change"]["reason"]
    assert report["summary"] == f"{NOT_SUPPORTED}. {reason}"
    assert report["model_summary"] == text
    assert _first_rationale(report) == NOT_SUPPORTED
    listed, headline, body, model = _rows(report, _first_rationale(report))
    # The row ends the sentence, and the page ends it in its own text (AL2-06).
    assert (listed, headline) == (f"{NOT_SUPPORTED}.", NOT_SUPPORTED)
    assert body == report["summary"]
    assert model == text


@pytest.mark.parametrize(
    ("gate", "start"),
    [
        ("session_verdict_conflict", "Investigation unknown reached a true positive"),
        ("decoy_benign_verdict_refused", "The alert comes from a decoy"),
        ("no_baseline_verdict_refused", "The catalog spec"),
    ],
)
def test_a_gate_with_an_exact_reason_leads_with_that_reason(gate: str, start: str) -> None:
    """These gates do not read the evidence, so the general sentence is not exact."""
    report = _stored(gate, PHPMYADMIN_TEXT, "false_positive")
    assert report["summary"] == report["verdict_change"]["reason"]
    assert (_first_rationale(report) or "").startswith(start)
    assert report["model_summary"] == PHPMYADMIN_TEXT


def test_the_action_of_the_model_is_no_headline_of_a_lowered_verdict() -> None:
    """The headline of picture 19 was the reason of the optional escalate.

    The name check removed the summary, so that reason is the text of the model (CI2-08).
    """
    action = {"tool_name": "escalate_to_case", "rationale": JSP}
    gate = "malware_rule_name_ungrounded_downgrade"
    report = _stored(gate, NO_REASON_LEFT, recommended_actions=[action])
    # The name check removed the summary of the model, so the store has no second text.
    assert "model_summary" not in report
    assert _first_rationale(report) == NOT_SUPPORTED
    assert _rows(report, _first_rationale(report)) == (
        f"{NOT_SUPPORTED}.",
        NOT_SUPPORTED,
        f"{NOT_SUPPORTED}. {report['verdict_change']['reason']}",
        JSP,
    )
    # The page prints the reason of the gate from the summary of the page.
    assert report["verdict_change"]["reason"] not in report["summary"]


def test_a_row_of_an_older_release_changes_at_read_time() -> None:
    change = _change("malware_rule_name_ungrounded_downgrade")
    old = {"verdict": "needs_more_info", "summary": JSP_TEXT, "verdict_change": change}
    text = run_text(old, rationale=JSP, summary=JSP_TEXT)
    assert text.headline == NOT_SUPPORTED
    assert text.summary == f"{NOT_SUPPORTED}. {change['reason']}"
    assert text.model_text == JSP_TEXT
    # The name check left no text of the model on this one.
    bare = run_text({**old, "summary": NO_REASON_LEFT}, rationale=JSP, summary=None)
    assert (bare.headline, bare.summary, bare.model_text) == (
        NOT_SUPPORTED,
        f"{NOT_SUPPORTED}.",
        None,
    )


def test_the_reason_of_an_analyst_stays_the_headline_of_an_older_lowered_row() -> None:
    change = _change("malware_rule_name_ungrounded_downgrade")
    report = {
        "summary": JSP_TEXT,
        "verdict_change": change,
        "resolution": {"resolved_via": "manual", "resolved_by": "ana"},
    }
    line = "Verdict set by ana: a test of the owner."
    assert _rows(report, line)[:2] == (line, line)


def test_the_last_step_decides_when_the_verdict_came_back_to_its_start() -> None:
    """The vote made a true positive of needs more info, and a gate lowered it again."""
    change = verdict_change_from_audit(
        {
            "self_consistency_vote": {
                "original_verdict": "needs_more_info",
                "voted_verdict": "true_positive",
            },
            "evidence_gate_downgrade": {
                "original_verdict": "true_positive",
                "capped_verdict": "needs_more_info",
            },
        }
    )
    assert report_text(JSP_TEXT, change)["model_summary"] == JSP_TEXT


def test_a_report_that_no_gate_changed_keeps_the_text_of_the_model() -> None:
    """NEGATIVE CONTROLS: no change, and a vote, whose report agrees with the verdict."""
    vote = verdict_change_from_audit(
        {
            "self_consistency_vote": {
                "original_verdict": "true_positive",
                "voted_verdict": "false_positive",
            }
        }
    )
    for change in (None, vote):
        fields = report_text(PHPMYADMIN_TEXT, change)
        assert fields == {"summary": PHPMYADMIN_TEXT}
        report = {**fields, "verdict_change": change}
        text = run_text(report, rationale="Matched traffic", summary=PHPMYADMIN_TEXT)
        assert (text.headline, text.model_text) == ("Matched traffic", None)


def test_the_gap_of_a_lowered_verdict_comes_from_the_text_of_the_model() -> None:
    """The page labels the gap as the reasoning of the model, so no text of soc-ai is one."""
    text = "The scan got answers. A capture would settle the question."
    gap = "A capture would settle the question."
    new = _stored("verdict_floor_rewrite", text)
    old = {**new, "summary": text}
    del old["model_summary"]
    for report in (new, old):
        inv: Any = SimpleNamespace(verdict="needs_more_info", rationale=None, summary=None)
        assert open_question_gap(report, inv, []) == gap
    # NEGATIVE CONTROL: the name check left no text of the model.
    bare = _stored("verdict_floor_rewrite", NO_REASON_LEFT)
    assert open_question_gap(bare, inv, []) is None


# ── NY-01 and AL-02: no placeholder on a list row ─────────────────────────────

NO_SENTENCE_LEFT = "No sentence of the reason is left"


@pytest.mark.parametrize("rationale", [NO_SENTENCE_LEFT, NO_REASON_LEFT, None])
def test_a_list_row_with_no_reason_left_has_no_headline(rationale: str | None) -> None:
    report = _stored("machine_name_downgrade", NO_REASON_LEFT)
    assert report["summary"] == NO_REASON_LEFT
    assert "model_summary" not in report
    listed, headline, body, _model = _rows(report, rationale)
    assert listed == ""
    # The page keeps the full sentence.
    assert headline.startswith(NO_SENTENCE_LEFT)
    assert body == NO_REASON_LEFT


def test_an_action_with_no_reason_left_gives_way_to_the_summary() -> None:
    """The check can remove the reason of an action and keep the summary."""
    report = {
        "summary": PHPMYADMIN_TEXT,
        "recommended_actions": [{"tool_name": "ack_alert", "rationale": NO_REASON_LEFT}],
    }
    first = "The request matched ordinary traffic"
    assert _first_rationale(report) == first
    # A stored row of 1.6.3 holds the placeholder as its headline.
    assert _rows(report, NO_REASON_LEFT)[:2] == (f"{first}.", first)


def test_an_override_with_no_reason_and_no_text_names_the_analyst_only() -> None:
    line = "analyst2 set the verdict and gave no reason."
    for stored in ({}, _stored("machine_name_downgrade", NO_REASON_LEFT)):
        report = {**stored, "resolution": {"resolved_via": "manual"}}
        said = list_headline(
            report, rationale="Verdict set by analyst2.", summary=NO_REASON_LEFT, mark=None
        )
        assert said == line


def test_an_override_of_a_real_sentence_keeps_its_form() -> None:
    """NEGATIVE CONTROL."""
    said = list_headline({}, rationale="Verdict set by ana.", summary=JSP_TEXT, mark=None)
    assert said == f"Before ana set the verdict, soc-ai wrote: {JSP}"


# ── AL-12: the detail of the name check ───────────────────────────────────────


@pytest.mark.parametrize(
    ("names", "detail"),
    [
        (
            [{"name": "ws-sales-04", "address": "10.20.10.24"}],
            "No record holds the machine name ws-sales-04. "
            "soc-ai wrote the address 10.20.10.24 in its place.",
        ),
        (
            [{"name": "scan01", "address": None}],
            "No record holds the machine name scan01. soc-ai knows no address for it.",
        ),
        (
            [{"name": "ws-sales-04", "address": "10.20.10.24"}, {"name": "scan01"}],
            "No record holds the machine name ws-sales-04. "
            "soc-ai wrote the address 10.20.10.24 in its place.\n"
            "No record holds the machine name scan01. soc-ai knows no address for it.",
        ),
        ([], ""),
        (None, ""),
    ],
)
def test_the_detail_of_the_name_check_is_in_words(names: Any, detail: str) -> None:
    assert _detail_for("machine_name_grounding", {"names": names}) == detail


# ── obs-18: the impact check in the summary of the checks ─────────────────────


def _event(kind: str, payload: dict[str, Any] | None = None) -> Any:
    return SimpleNamespace(kind=kind, sequence=1, payload=payload or {})


def test_the_summary_of_the_checks_names_the_impact_check() -> None:
    events = [_event("impact_evidence_downgrade", {"settled_impact": "attempted"})]
    summary = _gate_summary_out({}, events, "true_positive") or ""
    assert "The impact check lowered the impact." in summary
    assert "No check changed" not in summary


def test_a_verdict_with_no_impact_names_no_impact_check() -> None:
    """NEGATIVE CONTROL: a later check lowered the true positive, and the impact went."""
    events = [
        _event("impact_evidence_downgrade"),
        _event("evidence_gate_downgrade", {"capped_verdict": "needs_more_info"}),
    ]
    assert _gate_summary_out({}, events, "needs_more_info") == (
        "The evidence check lowered the verdict."
    )


# ── CI-02, CI-38 and CI-15: the words of the gates ────────────────────────────

_RUN_NOUN = re.compile(r"\b(?:the|this|a|each) run\b", re.IGNORECASE)
_OLD_LINK = re.compile(r"\b(?:network )?session\b|\bflow\b", re.IGNORECASE)


@pytest.mark.parametrize("gate", [key for key, _field in VERDICT_CHANGE_GATES])
def test_a_text_of_a_verdict_change_says_investigation_and_connection(gate: str) -> None:
    for entry in ({}, {"unsupported_values": ["192.0.2.7"]}, {"on_finding": True}):
        change = _change(gate, "false_positive", **entry)
        for text in [change["reason"], *change["missing"]]:
            assert not _RUN_NOUN.search(text), text
            assert not _OLD_LINK.search(text), text


def test_the_rule_name_check_names_malware_or_an_attack() -> None:
    """The name test takes an exploit rule too, for example the Struts rule."""
    change = _change("malware_rule_name_ungrounded_downgrade")
    assert change["reason"] == (
        "The rule name signals malware or an attack, and the investigation has no evidence "
        "beyond the rule name."
    )
    assert change["missing"][-1] == (
        "A tool result that confirms the malware or the attack. "
        "This investigation made no successful tool call."
    )


def test_the_session_check_names_one_connection() -> None:
    change = _change("session_verdict_conflict", "false_positive", prior_investigation_id="01X")
    assert change["reason"] == (
        "Investigation 01X reached a true positive on the same connection. "
        "One connection cannot hold both verdicts."
    )


def test_the_steps_of_one_community_id_say_connection() -> None:
    item = {"id": "01X", "verdict": "true_positive"}
    assert title_for("session_prior", {}) == "Another alert on this connection has a verdict"
    texts = [
        title_for("session_prior", {"items": [item]}),
        title_for("session_verdict_conflict", {"prior_investigation_id": "01X"}),
        title_for("session_verdict_conflict", {}),
        _detail_for("session_prior", {"items": [item]}),
        _detail_for("session_verdict_conflict", {"prior_investigation_id": "01X"}),
        _loop_reason("session_true_positive_stands"),
    ]
    for text in texts:
        assert "connection" in text, text
        assert not _OLD_LINK.search(text), text
        assert not re.search(r"\brun\b|needs_more_info", text), text


# ── CI-03: the start of a new investigation has one name ──────────────────────


def test_each_server_sentence_says_investigate_again() -> None:
    texts = [
        _FAILURE_HINTS["run_cancelled"],
        finding_promotion.FINDING_RERUN_HINT,
        finding_promotion.COULD_NOT_START_HINT,
        _PRIOR_NOTE,
        _change("self_consistency_vote")["missing"][0],
    ]
    for text in texts:
        assert not re.search(r"\bre-?run|\bthe run\b|\brun the\b", text, re.IGNORECASE), text
    assert "Investigate again to get a verdict." in texts[0]
    assert texts[1] == 'Use "Investigate again" on the investigation of the finding.'
    assert "Investigate again to have the model read this alert." in texts[3]


# ── AL-11, CI-17 and CI-36: the titles of the steps ───────────────────────────


def _step(kind: str, payload: dict[str, Any]) -> Any:
    timeline, *_rest = _build_timeline([_event(kind, payload)])
    return timeline[0]


def test_the_step_of_an_unmatched_pattern_is_true_during_the_investigation() -> None:
    step = _step("decision_template_match", {"matched": False})
    assert step.title == "No pattern matched. A full investigation follows."
    assert step.group == "Routing"
    assert "ran" not in f"{step.title} {step.detail}".split()


@pytest.mark.parametrize(
    ("message", "title"),
    [
        (
            "Exceeded maximum output retries (10)",
            "Exceeded maximum output retries (10)",
        ),
        ("the model gateway answered 502", "The model gateway answered 502"),
        # A name of a program keeps its letters.
        ("httpx.ReadTimeout: no answer", "httpx.ReadTimeout: no answer"),
        ("", "soc-ai recorded no cause"),
        # The stored text of a cancel before 2026-10-19 names the mechanism. The
        # console matched it with the prefix that this change removes.
        (
            "investigation cancelled before reaching a verdict (client disconnect, shutdown, "
            "or an outer wall-clock cap)",
            "The investigation stopped before it reached a verdict. A client disconnect, a "
            "shutdown or an outer time limit stopped it.",
        ),
    ],
)
def test_the_title_of_an_error_step_has_no_prefix(message: str, title: str) -> None:
    assert title_for("error", {"message": message}) == title


@pytest.mark.parametrize(
    ("tool", "label"),
    [
        ("t_enrich_ip", "Address look-up"),
        ("t_prevalence", "Prevalence check"),
        ("t_suggest_rule_tuning", "Rule tuning check"),
    ],
)
def test_a_tool_has_the_label_of_the_console(tool: str, label: str) -> None:
    """T-20. The labels are those of frontend/src/lib/toolLabels.ts."""
    call = {"tool_name": tool, "args": {"ip": "192.0.2.7"}}
    assert title_for("tool_call", call) == f"{label} (192.0.2.7)"
    done = {"tool_name": tool, "result": {"count": 2}}
    assert title_for("tool_result", done) == f"{label} · 2 results"
    assert title_for("tool_result", {"tool_name": tool, "result": {"error": "no answer"}}) == (
        f"{label} failed: no answer"
    )


# ── L-09: an address of INTERNAL_CIDRS is internal ────────────────────────────


def _grounded(internal_cidrs: tuple[Any, ...]) -> str:
    """A name that nothing proves, beside a public address that the site can own."""
    report = SimpleNamespace(
        summary="crm-7x2 (198.51.100.20) sent the request.",
        field_reconciliation=None,
        recommended_actions=[],
        verdict="true_positive",
        confidence=0.8,
        resolution=None,
    )
    report.model_copy = lambda update: SimpleNamespace(**{**vars(report), **update})
    out, _check = ground_machine_names(report, "198.51.100.20", internal_cidrs=internal_cidrs)
    return str(out.summary)


def test_an_address_of_the_settings_counts_as_internal() -> None:
    site = (ip_network("198.51.100.0/24"),)
    assert _grounded(site) == "198.51.100.20 sent the request."
    # NEGATIVE CONTROLS: no setting, a setting for another network, another version.
    other = (ip_network("203.0.113.0/24"), ip_network("2001:db8::/32"))
    for nets in ((), other):
        assert _grounded(nets) == "crm-7x2 (198.51.100.20) sent the request."


async def test_the_pipeline_gives_the_settings_to_the_name_check(
    settings_kratos: Settings,
) -> None:
    from tests import test_machine_name_check as checks

    def _enriched(alert_id: str) -> Any:
        enriched = checks._stub_enriched_alert_context(alert_id)
        enriched.alert = checks.SoAlert(
            id=alert_id, severity_label="low", raw={"related": {"ip": ["198.51.100.20"]}}
        )
        return enriched

    text = "crm-7x2 (198.51.100.20) sent the request."
    for nets, summary in (
        ([ip_network("198.51.100.0/24")], "198.51.100.20 sent the request."),
        ([ip_network("10.0.0.0/8")], text),
    ):
        settings_kratos.internal_cidrs = nets
        events = await checks._final(settings_kratos, checks._report(text), _enriched)
        assert checks._payload(events, "triage_report")["summary"] == summary
