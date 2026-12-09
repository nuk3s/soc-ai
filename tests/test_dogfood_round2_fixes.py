"""Fixes from the second UI dogfood (2026-09-17), pinned.

Each of these was a screen reading wrong while the data behind it was right.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from soc_ai.api.webui.routes_hunts import _hunt_outcome
from soc_ai.api.webui.routes_investigations import _note_or_none
from soc_ai.hunting.findings import plain_error
from soc_ai.hunting.prior_sweep import _phrase
from soc_ai.hunting.weight import Kind

_GAP_FAILED = {"title": "DCSync: could not run", "category": "visibility_gap", "severity": "medium"}
_GAP_BLIND = {"title": "DCSync: no telemetry", "category": "visibility_gap", "severity": "medium"}
_THREAT = {"title": "DCSync from a workstation", "category": "threat", "severity": "high"}


# --- Hunts list: a hunt that never ran is not "Complete · 1 finding" ----------


def test_a_failed_run_is_not_a_complete_hunt_with_a_finding() -> None:
    assert _hunt_outcome("complete", [_GAP_FAILED]) == (0, "failed")


def test_no_telemetry_is_a_gap_not_a_clean_result() -> None:
    assert _hunt_outcome("complete", [_GAP_BLIND]) == (0, "gap")


def test_threat_findings_are_counted_and_gaps_are_not() -> None:
    assert _hunt_outcome("complete", [_THREAT, _GAP_FAILED]) == (1, "threats")


def test_an_empty_complete_hunt_is_clean() -> None:
    assert _hunt_outcome("complete", []) == (0, "clean")


def test_outcome_is_blank_until_the_hunt_completes() -> None:
    assert _hunt_outcome("running", [_THREAT]) == (1, "")
    assert _hunt_outcome("error", [_GAP_FAILED]) == (0, "")


def test_non_dict_findings_do_not_crash_the_row() -> None:
    assert _hunt_outcome("complete", ["garbage", None, _THREAT]) == (1, "threats")


# --- The exception text is not the sentence an analyst should read -----------


def test_a_timeout_reads_as_a_sentence_with_its_stage() -> None:
    raw = "precondition: ConnectionTimeout caused by TimeoutError(...)"
    assert (
        plain_error(raw) == "The data source did not answer in time during the precondition query."
    )


def test_an_unknown_error_passes_through_unchanged() -> None:
    assert plain_error("detection: KeyError('nope')") == "detection: KeyError('nope')"
    assert plain_error(None) == ""


# --- "Post-validator override — null" ------------------------------------------


def test_the_string_null_is_not_a_validator_note() -> None:
    assert _note_or_none("null") is None
    assert _note_or_none(" None ") is None
    assert _note_or_none("") is None
    assert _note_or_none(None) is None
    assert _note_or_none("verdict lowered: the pivot cited no document") == (
        "verdict lowered: the pivot cited no document"
    )


# --- Headlines in the analyst's words, not the data model's ---------------------


def _dep(dimension: str, member: object, count: int) -> SimpleNamespace:
    return SimpleNamespace(dimension=dimension, member=member, observed_count=count)


def _rate_dep(dimension: str, member: str, *, value: float, median: float) -> SimpleNamespace:
    return SimpleNamespace(
        dimension=dimension,
        member=member,
        observed_count=int(value),
        observed_value=value,
        baseline_median=median,
        ratio=value / median,
    )


def test_novelty_names_the_noun_and_counts_in_words() -> None:
    text = _phrase(Kind.NOVEL_DESTINATION, _dep("peers_out", "10.0.0.5", 3))
    assert text == "new outbound peer for this host: 10.0.0.5. 3 documents in the last 24 h"
    assert "x3" not in text and "peers_out" not in text


def test_off_hours_names_the_hour_not_the_cell() -> None:
    text = _phrase(Kind.OFF_HOURS, _dep("active_hours", 3, 12))
    # The hour is local. A departure with no zone label claims no zone.
    assert "03:00 in the local time of the analytic" in text and "cell" not in text
    assert "UTC" not in text


def test_rate_departures_state_the_numbers_instead_of_far_above() -> None:
    """ "Far above" described a 13 % move, over a median nobody could see.

    The observation said one median and the profile panel said another for the
    same cell. The sentence now carries the rate, the median and the multiple,
    so the reader can judge the distance instead of taking the word for it.
    """
    up = _rate_dep("connection_rate", "work", value=2446.0, median=2216.0)
    down = _rate_dep("connection_rate", "off", value=12.0, median=240.0)
    assert _phrase(Kind.ABOVE_BASELINE, up) == (
        "The connection rate during working hours is 2446 per hour. "
        "The median is 2216 per hour. That is 1.1 times the median"
    )
    assert _phrase(Kind.BELOW_BASELINE, down) == (
        "The connection rate during off-hours is 12 per hour. "
        "The median is 240 per hour. That is 0.1 times the median"
    )
    assert "far above" not in _phrase(Kind.ABOVE_BASELINE, up)
    assert "cell" not in _phrase(Kind.BELOW_BASELINE, down)


# --- Rows written by an older build read in today's words -----------------------


def test_legacy_summaries_are_reworded_on_the_way_out() -> None:
    from soc_ai.hunting.wording import reword_legacy_summary

    hour = (
        "active at hour 23 — outside this entity's measured hours (7 events)"
        " — against a baseline of 15 over 8d"
    )
    # The hour is a local hour of the analytic, and the old row names no zone.
    assert reword_legacy_summary(hour) == (
        "Active around 23:00 in the local time of the analytic. "
        "This host is not normally active then (7 events)."
        " The baseline holds 15 values over 8 days."
    )
    above = "connection_rate in the off cell is far ABOVE its own median (129/h)"
    assert reword_legacy_summary(above) == (
        "Connection rate during off-hours is far above this host's own median (129/h)"
    )
    cell = "connection rate around off has collapsed against this host's own median (2/h)"
    assert reword_legacy_summary(cell) == (
        "Connection rate during off-hours has collapsed against this host's own median (2/h)"
    )
    assert reword_legacy_summary("novel peers_out: 10.0.0.5 x3") == (
        "New outbound peer for this host: 10.0.0.5. The sweep saw it 3 times"
    )
    assert reword_legacy_summary(None) is None
    today = "New DNS name for this host: a.example. The sweep saw it once"
    assert reword_legacy_summary(today) == today
    # A row stored before the capital: the sentence on the card starts with one.
    assert reword_legacy_summary(today[0].lower() + today[1:]) == today


def test_a_summary_reads_as_a_sentence_and_keeps_entity_names() -> None:
    """The lead page read "active around 22:00 UTC" and "(1 documents)"."""
    from soc_ai.hunting.wording import reword_legacy_summary

    assert reword_legacy_summary("Beacon: host-a.example.test (1 documents)") == (
        "Beacon: host-a.example.test (1 document)"
    )
    # An entity name at the start stays as the grid holds it.
    assert reword_legacy_summary("host-a.example.test (3 documents)") == (
        "host-a.example.test (3 documents)"
    )
    assert reword_legacy_summary("new.example.test (2 documents)") == (
        "new.example.test (2 documents)"
    )


def test_the_colon_free_legacy_headline_reads_as_a_sentence() -> None:
    """The host page showed "novel connection_rate off x2782".

    An earlier build wrote the headline with no colon, so the rewording missed
    it entirely and the data model was on the screen. The rate is not a novel
    member either: 2782 is the rate itself.
    """
    from soc_ai.hunting.wording import reword_legacy_summary

    assert reword_legacy_summary(
        "novel connection_rate off x2782 — against a baseline of 3 over 13d"
    ) == (
        "The connection rate during off-hours is 2782 per hour. "
        "The baseline holds 3 values over 13 days."
    )
    assert reword_legacy_summary("novel served_ports 445 x9") == (
        "New served port for this host: 445. The sweep saw it 9 times"
    )


def test_the_legacy_seen_and_baseline_tails_become_sentences() -> None:
    from soc_ai.hunting.wording import reword_legacy_summary

    row = (
        "new outbound peer for this host: 10.0.0.5 (seen 3 times)"
        " — against a baseline of 15 over 8d"
    )
    assert reword_legacy_summary(row) == (
        "New outbound peer for this host: 10.0.0.5. The sweep saw it 3 times. "
        "The baseline holds 15 values over 8 days."
    )
    assert reword_legacy_summary("a thing (seen once) — against a baseline of 1 over 1d") == (
        "a thing. The sweep saw it once. The baseline holds 1 value over 1 day."
    )


def test_a_silent_host_says_it_was_not_seen() -> None:
    """A collapse scored from absence names the absence.

    The silent-host path scores a host the recent read did not see as zero in
    every covered cell. That sentence was identical to a measured zero, and an
    analyst could not tell a stopped shipper from a quiet host.
    """
    silent = _rate_dep("connection_rate", "work", value=0.0, median=85.0)
    silent.observed = {"value": 0.0, "sample_ids": [], "silent": True}
    measured = _rate_dep("connection_rate", "work", value=0.0, median=85.0)
    measured.observed = {"value": 0.0, "sample_ids": []}
    assert _phrase(Kind.BELOW_BASELINE, silent).endswith(
        "That is 0.0 times the median. The sweep did not see the host in the window"
    )
    assert _phrase(Kind.BELOW_BASELINE, measured).endswith("That is 0.0 times the median")


# --- R3-D13 and the STE list: the partial-results error in plain words -------

_PARTIAL = (
    "precondition: partial search results from .ds-logs-*-so-*,logs-synth-*: 244 of 289 "
    "shards failed (no_shard_available_action_exception). The returned hits are incomplete. "
    "An empty or short answer here means unknown."
)


def test_a_partial_read_names_the_shards_that_answered() -> None:
    assert plain_error(_PARTIAL) == (
        "The grid answered from 45 of 289 shards during the precondition query. The answer "
        "is incomplete. An empty answer means that the result is unknown."
    )
    # A partial read that timed out with no shard count is a timeout.
    timed = "detection: partial search results from logs-*: the search timed out"
    assert plain_error(timed) == (
        "The data source did not answer in time during the detection query."
    )


def test_a_failed_run_names_the_analytic_and_the_grid() -> None:
    from soc_ai.hunting.execute import SpecRun
    from soc_ai.hunting.findings import candidate_findings
    from soc_ai.hunting.outcome import grid_reason
    from soc_ai.hunting.spec import load_catalog

    catalog = load_catalog(Path(__file__).resolve().parents[1] / "soc_ai/hunting/catalog")
    spec = catalog["identity-4662-dcsync-nonmachine"]
    run = SpecRun(
        spec_id=spec.id,
        since="now-1440m",
        until="now",
        blind=False,
        precondition_docs=0,
        matched_docs=0,
        candidates=[],
        error=_PARTIAL,
    )
    (finding,) = candidate_findings(spec, run)
    assert finding["detail"].startswith(
        "The analytic identity-4662-dcsync-nonmachine could not run on the grid. The result "
        "is unknown. The grid answered from 45 of 289 shards"
    )
    assert "*" not in finding["detail"]
    assert grid_reason(finding["detail"]) == "The grid answered from part of its shards."
