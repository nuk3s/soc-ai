"""The words of the settings and of the tuning reasons (lane settings-panels)."""

from __future__ import annotations

import re

import pytest
from soc_ai.store.config_overrides import WHITELIST, WHITELIST_BY_KEY
from soc_ai.tools.tuning_heuristic import assess


def _spec(key: str) -> tuple[str, str]:
    spec = WHITELIST_BY_KEY[key]
    return spec.label, spec.help or ""


# SS-13: one pass of Auto-Investigate is a sweep, on Settings and on Status.
def test_no_setting_calls_a_sweep_of_auto_investigate_a_run() -> None:
    old = re.compile(
        r"Auto-Investigate runs?\b|\bEach run covers\b|\bA run also covers\b|the runs\b"
    )
    hits = [s.key for s in WHITELIST if old.search(f"{s.label} {s.help or ''}")]
    assert hits == []


def test_no_setting_names_the_switch_auto_acknowledge() -> None:
    hits = [s.key for s in WHITELIST if "Auto-acknowledge" in f"{s.label} {s.help or ''}"]
    assert hits == []


@pytest.mark.parametrize(
    ("key", "label", "sentence"),
    [
        (
            "auto_triage_max_targets",
            "Maximum alerts per sweep of Auto-Investigate",
            "This setting caps the alerts that one sweep investigates. "
            "The schedule or a person starts a sweep.",
        ),
        (
            "auto_ack_fp_enabled",
            "Automatic acknowledge of false positives",
            "A sweep of Auto-Investigate also acknowledges an alert that inherits such a "
            "verdict inside the inherit window.",
        ),
        (
            "auto_ack_fp_threshold",
            "Confidence threshold of the automatic acknowledge",
            "This setting is the minimum confidence",
        ),
        (
            "auto_triage_min_severity",
            "Auto-Investigate minimum severity",
            "A sweep also covers an alert with no severity, because the floor needs a value "
            "to compare. Turn on the schedule below to start the sweeps automatically.",
        ),
        (
            "auto_triage_schedule_enabled",
            "Continuous Auto-Investigate",
            "Each sweep covers every alert at or above the minimum severity above.",
        ),
        (
            "auto_triage_schedule_interval_minutes",
            "Continuous Auto-Investigate interval (minutes)",
            "This setting is the minimum number of minutes between scheduled sweeps.",
        ),
    ],
)
def test_the_triage_automation_texts_use_the_word_sweep(
    key: str, label: str, sentence: str
) -> None:
    assert _spec(key)[0] == label
    assert sentence in _spec(key)[1]


# SS-33: the note under the row gives the advice about a backlog.
def test_the_automatic_acknowledge_help_leaves_the_backlog_to_the_note() -> None:
    text = _spec("auto_ack_fp_enabled")[1]
    assert "backlog" not in text
    # The line under the row states the default (SS-33).
    assert "The default is off." not in text
    # Control: the standing rule decision stays (F13 of the 1.6.2 panel).
    assert "A standing rule decision lifts this hold for one rule." in text


# WK-34: the verdict has no hyphen before a noun.
def test_no_setting_writes_true_positive_with_a_hyphen() -> None:
    hits = [s.key for s in WHITELIST if re.search(r"true-positive", f"{s.label} {s.help}", re.I)]
    assert hits == []


# CLAUDE.md: a text for a person names one investigation "investigation".
def test_no_setting_calls_an_investigation_a_run() -> None:
    old = re.compile(
        r"\bmodel run\b|\bsampled run\b|\bA run fails\b|\bfailed run\b|\bstart a run\b"
        r"|\bThe run then\b"
    )
    hits = [s.key for s in WHITELIST if old.search(f"{s.label} {s.help or ''}")]
    assert hits == []


@pytest.mark.parametrize(
    ("key", "sentence"),
    [
        (
            "rule_prior_mode",
            "The rule prior gives a scheduled alert the verdict of the latest investigation "
            "of its rule by the model.",
        ),
        (
            "rule_prior_sample_rate",
            "A sampled investigation that disagrees with the prior suspends it for the rule.",
        ),
        (
            "auto_triage_retry_limit",
            "An investigation fails when it ends with an error and no verdict of the model.",
        ),
        (
            "synthesizer_max_response_tokens",
            "The investigation then falls back to Needs more info.",
        ),
    ],
)
def test_the_help_names_the_investigation(key: str, sentence: str) -> None:
    assert sentence in _spec(key)[1]


# SS-40: the counts of a reason have the order and the words of the table column.
@pytest.mark.parametrize(
    ("args", "counts"),
    [
        ((360, 1, 0, 0), "1 false positive, 0 true positive, 0 needs more info"),
        ((60, 1, 0, 2, 3), "1 false positive, 0 true positive, 2 needs more info"),
        ((412, 8, 0, 1), "8 false positive, 0 true positive, 1 needs more info"),
        ((40, 8, 0, 1), "8 false positive, 0 true positive, 1 needs more info"),
        ((40, 8, 0, 1, 3), "8 false positive, 0 true positive, 1 needs more info"),
    ],
)
def test_a_tuning_reason_counts_in_the_order_of_the_column(
    args: tuple[int, ...], counts: str
) -> None:
    reason = assess(*args)[2]
    assert counts in reason
    assert not re.search(r"\bNMI\b|\d FP\b|\d TP\b", reason)
    assert reason.count("0 true positive") == 1


# SS-40: "all false positive" is false when a verdict is needs more info.
@pytest.mark.parametrize(("alerts", "overrides"), [(412, 0), (40, 3), (40, 0)])
@pytest.mark.parametrize(("nmi", "words"), [(0, "all false positive"), (1, "no true positive")])
def test_a_tuning_reason_says_all_false_positive_for_no_other_verdict(
    alerts: int, overrides: int, nmi: int, words: str
) -> None:
    nominated, action, reason = assess(alerts, 8, 0, nmi, overrides)
    assert f"triaged; {words} (8 false positive, 0 true positive, {nmi} needs" in reason
    # The words change and the decision stays.
    assert (nominated, action) == assess(alerts, 8, 0, 0, overrides)[:2]
