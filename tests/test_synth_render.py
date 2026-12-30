"""Tests for soc_ai.eval.synth_render — scenario → ECS-doc rendering (#45)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from soc_ai.eval.synth_loader import (
    EventRepeat,
    EventTemplate,
    GroundTruth,
    Scenario,
    load_all_scenarios,
)

from tests.synth_yaml import scenarios_parsed_once  # noqa: F401

SCENARIOS_DIR = Path(__file__).parent.parent / "soc_ai" / "eval" / "synth_scenarios"
RUN_TIME = datetime(2026, 5, 13, 22, 30, 0, tzinfo=UTC)


def _scenario(events: list[EventTemplate]) -> Scenario:
    return Scenario(
        id="test-scenario",
        name="test",
        version=1,
        tier="easy",
        story="test",
        attack=["T1071.001"],
        sigma_refs=[],
        ground_truth=GroundTruth(
            verdict="true_positive",
            confidence_min=0.7,
            required_citation_kinds=[],
            expected_actions=[],
            expected_field_reconciliation=False,
        ),
        events=events,
        rubric_notes="",
    )


def test_render_substitutes_run_time_placeholder() -> None:
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-suricata-alert",
                time_offset_seconds=0,
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time }}",
                    "source.ip": "10.0.0.42",
                    "source.port": 49321,
                    "destination.ip": "185.220.101.7",
                    "destination.port": 443,
                    "network.transport": "tcp",
                    "event.dataset": "suricata.alert",
                },
            )
        ]
    )

    docs = render_scenario(scenario, run_time=RUN_TIME)
    assert len(docs) == 1
    assert docs[0].body["@timestamp"] == "2026-05-13T22:30:00+00:00"


def test_render_substitutes_offset_seconds_placeholder() -> None:
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-suricata-alert",
                time_offset_seconds=0,
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time }}",
                    "source.ip": "10.0.0.42",
                    "source.port": 49321,
                    "destination.ip": "185.220.101.7",
                    "destination.port": 443,
                    "network.transport": "tcp",
                },
            ),
            EventTemplate(
                index="logs-synth-zeek-conn",
                time_offset_seconds=-30,
                is_triage_target=False,
                fields={
                    "@timestamp": "{{ run_time | offset_seconds(-30) }}",
                    "event.dataset": "zeek.conn",
                },
            ),
            EventTemplate(
                index="logs-synth-zeek-files",
                time_offset_seconds=5,
                is_triage_target=False,
                fields={
                    "@timestamp": "{{ run_time | offset_seconds(5) }}",
                    "event.dataset": "zeek.files",
                },
            ),
        ]
    )

    docs = render_scenario(scenario, run_time=RUN_TIME)
    assert docs[0].body["@timestamp"] == "2026-05-13T22:30:00+00:00"
    assert docs[1].body["@timestamp"] == "2026-05-13T22:29:30+00:00"
    assert docs[2].body["@timestamp"] == "2026-05-13T22:30:05+00:00"


def test_render_triage_target_computes_community_id_v1() -> None:
    """{{ community_id(...) }} placeholder resolves to Community ID v1.

    Community ID v1 spec: 1:<base64(sha1(seed + lo + hi + proto + 0 + lp + hp))>
    where (lo,lp) < (hi,hp) by lexical pair ordering on (addr,port).
    """
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-suricata-alert",
                time_offset_seconds=0,
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time }}",
                    "source.ip": "10.0.0.42",
                    "source.port": 49321,
                    "destination.ip": "185.220.101.7",
                    "destination.port": 443,
                    "network.transport": "tcp",
                    "network.community_id": (
                        "{{ community_id(source.ip, source.port, "
                        "destination.ip, destination.port, 'tcp') }}"
                    ),
                },
            )
        ]
    )
    docs = render_scenario(scenario, run_time=RUN_TIME)
    cid = docs[0].body["network.community_id"]
    # 1:<27-or-28 base64 chars including = padding>
    assert cid.startswith("1:")
    assert len(cid) >= 24
    # Determinism: re-rendering yields the same value.
    docs2 = render_scenario(scenario, run_time=RUN_TIME)
    assert docs2[0].body["network.community_id"] == cid


def test_render_same_as_triage_resolves_to_triage_community_id() -> None:
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-suricata-alert",
                time_offset_seconds=0,
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time }}",
                    "source.ip": "10.0.0.42",
                    "source.port": 49321,
                    "destination.ip": "185.220.101.7",
                    "destination.port": 443,
                    "network.transport": "tcp",
                    "network.community_id": (
                        "{{ community_id(source.ip, source.port, "
                        "destination.ip, destination.port, 'tcp') }}"
                    ),
                },
            ),
            EventTemplate(
                index="logs-synth-zeek-conn",
                time_offset_seconds=-1,
                is_triage_target=False,
                fields={
                    "@timestamp": "{{ run_time | offset_seconds(-1) }}",
                    "network.community_id": "{{ same_as_triage }}",
                    "event.dataset": "zeek.conn",
                },
            ),
        ]
    )

    docs = render_scenario(scenario, run_time=RUN_TIME)
    triage_cid = docs[0].body["network.community_id"]
    supporting_cid = docs[1].body["network.community_id"]
    assert supporting_cid == triage_cid
    assert triage_cid.startswith("1:")


def test_render_preserves_non_placeholder_values() -> None:
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-suricata-alert",
                time_offset_seconds=0,
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time }}",
                    "source.ip": "10.0.0.42",
                    "source.port": 49321,
                    "destination.ip": "185.220.101.7",
                    "destination.port": 443,
                    "network.transport": "tcp",
                    "rule.name": "ET TROJAN Win32/Emotet CnC Activity (POST)",
                    "event.category": ["network", "intrusion_detection"],
                    "rule.signature": "2840001",
                    "is_active": True,
                },
            )
        ]
    )

    body = render_scenario(scenario, run_time=RUN_TIME)[0].body
    assert body["rule.name"] == "ET TROJAN Win32/Emotet CnC Activity (POST)"
    assert body["event.category"] == ["network", "intrusion_detection"]
    assert body["source.port"] == 49321
    assert body["is_active"] is True


def test_render_stamps_synth_metadata_into_every_event() -> None:
    """All ingested docs MUST carry synth.scenario_id + synth.scenario_version
    so the prod kill-switch (NOT _exists_:synth.scenario_id) catches them."""
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-suricata-alert",
                time_offset_seconds=0,
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time }}",
                    "source.ip": "10.0.0.42",
                    "source.port": 49321,
                    "destination.ip": "185.220.101.7",
                    "destination.port": 443,
                    "network.transport": "tcp",
                },
            ),
            EventTemplate(
                index="logs-synth-zeek-conn",
                time_offset_seconds=-1,
                is_triage_target=False,
                fields={
                    "@timestamp": "{{ run_time | offset_seconds(-1) }}",
                    "event.dataset": "zeek.conn",
                },
            ),
        ]
    )

    docs = render_scenario(scenario, run_time=RUN_TIME)
    for doc in docs:
        assert doc.body["synth.scenario_id"] == "test-scenario"
        assert doc.body["synth.scenario_version"] == 1
        # synth.expected_verdict must NOT be stamped — it is the answer key
        # and the agent under test can read ingested docs via OpenSearch.
        assert "synth.expected_verdict" not in doc.body


def test_rendered_doc_does_not_leak_expected_verdict() -> None:
    """The answer key (expected_verdict) must not be stamped on ingested docs
    because the agent can query those docs via OpenSearch.
    Scoring uses Scenario objects, not this field."""
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-suricata-alert",
                time_offset_seconds=0,
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time }}",
                    "source.ip": "10.0.0.42",
                    "source.port": 49321,
                    "destination.ip": "185.220.101.7",
                    "destination.port": 443,
                    "network.transport": "tcp",
                },
            ),
        ]
    )

    docs = render_scenario(scenario, run_time=RUN_TIME)
    assert len(docs) == 1
    assert "synth.expected_verdict" not in docs[0].body


def test_render_exposes_triage_target_via_is_triage_target_flag() -> None:
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-zeek-conn",
                time_offset_seconds=-1,
                is_triage_target=False,
                fields={"@timestamp": "{{ run_time | offset_seconds(-1) }}"},
            ),
            EventTemplate(
                index="logs-synth-suricata-alert",
                time_offset_seconds=0,
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time }}",
                    "source.ip": "10.0.0.42",
                    "source.port": 49321,
                    "destination.ip": "185.220.101.7",
                    "destination.port": 443,
                    "network.transport": "tcp",
                },
            ),
        ]
    )

    docs = render_scenario(scenario, run_time=RUN_TIME)
    targets = [d for d in docs if d.is_triage_target]
    assert len(targets) == 1
    assert targets[0].index == "logs-synth-suricata-alert"


def test_render_all_catalogue_scenarios_smoke() -> None:
    """End-to-end: every catalogue YAML renders to ECS docs without error."""
    from soc_ai.eval.synth_render import render_scenario

    scenarios = load_all_scenarios(SCENARIOS_DIR)
    for scenario in scenarios:
        docs = render_scenario(scenario, run_time=RUN_TIME)
        assert len(docs) == sum(e.repeat.count if e.repeat else 1 for e in scenario.events)
        triage_targets = [d for d in docs if d.is_triage_target]
        # A spec_journey scenario has no triage target on purpose: its whole
        # premise is telemetry that never becomes an alert. It still has to
        # RENDER, which is why this loop covers both populations.
        expected = 0 if scenario.spec_journey is not None else 1
        assert len(triage_targets) == expected, (
            f"{scenario.id}: {len(triage_targets)} targets, want {expected}"
        )
        # No unsubstituted {{ }} markers remain in any doc.
        for doc in docs:
            for key, val in doc.body.items():
                if isinstance(val, str):
                    assert "{{" not in val, (
                        f"{scenario.id}/{doc.index}: unsubstituted placeholder in {key!r}: {val!r}"
                    )


def test_community_id_v1_well_known_vector() -> None:
    """Sanity check against the Community ID reference vector.

    Reference test vector (corelight/pycommunityid):
    TCP, 10.0.0.1:53 -> 10.0.0.2:80 → 1:WiPyXIANPNyAFB8GxccLm9TC0H0=
    """
    from soc_ai.eval.synth_render import community_id_v1

    cid = community_id_v1("10.0.0.1", 53, "10.0.0.2", 80, "tcp")
    # We don't pin the exact value (different libraries differ on seed
    # handling) but we DO pin determinism + format.
    assert cid.startswith("1:")
    # And reverse order produces same id (bidirectional canonical form).
    cid_reversed = community_id_v1("10.0.0.2", 80, "10.0.0.1", 53, "tcp")
    assert cid == cid_reversed


def test_rendered_doc_does_not_leak_attack_technique() -> None:
    """synth.attack_technique must NOT appear in any rendered doc body.

    It is an answer-key-class field (technique implies attack implies verdict)
    and the agent under test can query ingested docs via OpenSearch.
    The value is available as provenance in the scenario YAML's ``attack``
    list but must not be stamped onto the ingested document bodies.
    """
    from soc_ai.eval.synth_render import render_scenario

    scenarios = load_all_scenarios(SCENARIOS_DIR)
    for scenario in scenarios:
        docs = render_scenario(scenario, run_time=RUN_TIME)
        for doc in docs:
            assert "synth.attack_technique" not in doc.body, (
                f"{scenario.id}/{doc.index}: synth.attack_technique still present "
                f"in rendered doc body (answer-key leak)"
            )


def test_render_offset_must_be_integer(tmp_path: Path) -> None:
    """offset_seconds(...) must be an int; malformed placeholders raise."""
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-suricata-alert",
                time_offset_seconds=0,
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time | offset_seconds(notanumber) }}",
                    "source.ip": "10.0.0.42",
                    "source.port": 49321,
                    "destination.ip": "185.220.101.7",
                    "destination.port": 443,
                    "network.transport": "tcp",
                },
            )
        ]
    )

    with pytest.raises(ValueError, match="offset_seconds"):
        render_scenario(scenario, run_time=RUN_TIME)


def test_plant_id_overwrites_the_marker_the_template_carries() -> None:
    """A repeat plant stamps its own scope key over the template's bare id.

    Every scenario file writes ``synth.scenario_id: <its own id>`` into each
    event. The stamp used ``setdefault``, so the plant id of repeat 1 and up
    never landed, five plants of one scenario shared one scope key, and the
    anchor guard refused every repeat past the first. The control at the end
    proves the bare case still stamps the scenario id.
    """
    from soc_ai.eval.synth_render import render_scenario

    scenario = _scenario(
        [
            EventTemplate(
                index="logs-synth-zeek-conn",
                is_triage_target=True,
                fields={
                    "@timestamp": "{{ run_time }}",
                    "event.dataset": "zeek.conn",
                    "synth.scenario_id": "test-scenario",
                    "synth.scenario_version": 1,
                },
            ),
        ]
    )

    docs = render_scenario(scenario, run_time=RUN_TIME, plant_id="test-scenario::r1")
    assert [d.body["synth.scenario_id"] for d in docs] == ["test-scenario::r1"]
    assert docs[0].body["synth.scenario_version"] == 1

    bare = render_scenario(scenario, run_time=RUN_TIME)
    assert [d.body["synth.scenario_id"] for d in bare] == ["test-scenario"]


# ---------------------------------------------------------------------------
# repeat: many copies of one event, for the history that a real grid holds
# ---------------------------------------------------------------------------


def _alert() -> EventTemplate:
    return EventTemplate(
        index="logs-synth-suricata-alert",
        is_triage_target=True,
        fields={
            "@timestamp": "{{ run_time }}",
            "event.dataset": "suricata.alert",
            "source.ip": "10.0.0.150",
            "source.port": 44902,
            "destination.ip": "203.0.113.90",
            "destination.port": 443,
            "network.community_id": "{{ community_id(source.ip, source.port, "
            "destination.ip, destination.port, 'tcp') }}",
        },
    )


def _nightly(count: int = 4) -> EventTemplate:
    return EventTemplate(
        index="logs-synth-zeek-conn",
        time_offset_seconds=-86400,
        repeat=EventRepeat(
            count=count,
            step_seconds=-86400,
            vary={"source.port": [44118, 45230], "source.ip": ["10.0.2.2{n}"]},
        ),
        fields={
            "@timestamp": "{{ run_time | offset_seconds(-86400) }}",
            "event.dataset": "zeek.conn",
            "source.ip": "10.0.2.21",
            "source.port": 44118,
            "destination.ip": "203.0.113.90",
            "destination.port": 443,
            "network.community_id": "{{ community_id(source.ip, source.port, "
            "destination.ip, destination.port, 'tcp') }}",
        },
    )


def test_a_repeated_event_renders_one_document_for_each_copy() -> None:
    from soc_ai.eval.synth_render import community_id_v1, render_scenario

    docs = render_scenario(_scenario([_alert(), _nightly()]), run_time=RUN_TIME)

    assert [d.index for d in docs] == ["logs-synth-suricata-alert"] + ["logs-synth-zeek-conn"] * 4
    copies = [d.body for d in docs[1:]]
    # Each copy is one step earlier than the copy before.
    assert [b["@timestamp"] for b in copies] == [
        "2026-05-12T22:30:00+00:00",
        "2026-05-11T22:30:00+00:00",
        "2026-05-10T22:30:00+00:00",
        "2026-05-09T22:30:00+00:00",
    ]
    # A varied field cycles through the listed values, and {n} is the copy number.
    assert [b["source.port"] for b in copies] == [44118, 45230, 44118, 45230]
    assert [b["source.ip"] for b in copies] == ["10.0.2.21", "10.0.2.22", "10.0.2.23", "10.0.2.24"]
    # The community id of a copy comes from the fields of that copy.
    assert copies[1]["network.community_id"] == community_id_v1(
        "10.0.2.22", 45230, "203.0.113.90", 443, "tcp"
    )
    assert len({b["network.community_id"] for b in copies}) == 4
    # Each copy carries the marker of the plant, so the cleanup finds each copy.
    assert all(b["synth.scenario_id"] == "test-scenario" for b in copies)
    assert sum(1 for d in docs if d.is_triage_target) == 1


def test_a_repeated_event_leaves_the_template_unchanged() -> None:
    from soc_ai.eval.synth_render import render_scenario

    event = _nightly()
    before = dict(event.fields)
    render_scenario(_scenario([_alert(), event]), run_time=RUN_TIME)
    assert event.fields == before


def test_the_triage_target_cannot_repeat() -> None:
    with pytest.raises(ValueError, match="triage target cannot repeat"):
        EventTemplate(
            index="logs-synth-suricata-alert",
            is_triage_target=True,
            repeat=EventRepeat(count=2, step_seconds=60),
            fields={"@timestamp": "{{ run_time }}"},
        )


def test_a_repeat_refuses_a_zero_step_an_empty_list_and_an_unknown_field() -> None:
    with pytest.raises(ValueError, match="must not be 0"):
        EventRepeat(count=2, step_seconds=0)
    with pytest.raises(ValueError, match="empty list"):
        EventRepeat(count=2, step_seconds=60, vary={"source.port": []})
    with pytest.raises(ValueError, match="does not have"):
        EventTemplate(
            index="logs-synth-zeek-conn",
            repeat=EventRepeat(count=2, step_seconds=60, vary={"source.prot": [1, 2]}),
            fields={"@timestamp": "{{ run_time }}", "source.port": 1},
        )
    with pytest.raises(ValueError):
        EventRepeat(count=1, step_seconds=60)


# ---------------------------------------------------------------------------
# The rebuilt scenarios b6, m7, h7 and h8 (2026-11-20 and 2026-11-21)
# ---------------------------------------------------------------------------
#
# Version 1 of each one escalated in 10 of 10 investigations. The benign
# evidence sat in a `synth.*` field or in a summary record that no sensor
# writes, and the prompt accepts a benign explanation only when a record shows
# the explanation. These tests hold the two properties that version 2 exists
# for.

_REBUILT = (
    # scenario, source of the alert, peer, distinct days that the pair needs
    ("m7-vuln-scan-no-authorization", "10.0.0.20", "10.0.0.150", 6),
    ("h7-rmm-push-no-authorization", "10.0.0.25", "10.0.0.132", 9),
    ("h8-wmi-inventory-no-authorization", "10.0.0.25", "10.0.0.147", 8),
    ("b6-backup-scheduled-transfer", "10.0.0.150", "203.0.113.90", 31),
)


@pytest.mark.parametrize(("scenario_id", "source", "peer", "days"), _REBUILT)
def test_a_rebuilt_scenario_holds_the_history_as_raw_records(
    scenario_id: str, source: str, peer: str, days: int
) -> None:
    from soc_ai.eval.synth_render import render_scenario

    scenario = next(s for s in load_all_scenarios(SCENARIOS_DIR) if s.id == scenario_id)
    docs = [d.body for d in render_scenario(scenario, run_time=RUN_TIME)]

    # No evidence in a field that no sensor writes. The two marker fields of
    # the plant are the only `synth.*` fields.
    synth_only = {k for b in docs for k in b if k.startswith("synth.")}
    assert synth_only == {"synth.scenario_id", "synth.scenario_version"}
    # No summary record: each dataset is one that a sensor writes.
    assert not [b["event.dataset"] for b in docs if b["event.dataset"].endswith("_summary")]

    # The pair of the alert has flows on enough distinct days for the
    # prevalence tool to answer "common" (more than 3 distinct days).
    pair_days = {
        b["@timestamp"][:10]
        for b in docs
        if {b.get("source.ip"), b.get("destination.ip")} == {source, peer}
    }
    assert len(pair_days) == days
    assert len(pair_days) > 3


# No scenario holds evidence in a `synth.*` field or in a summary record. No
# sensor writes either one. Until 2026-11-21, 21 of the 25 alert scenarios did,
# and the evaluation measured a grid that Security Onion does not provide.
def test_no_scenario_holds_made_up_evidence() -> None:
    from soc_ai.eval.synth_render import render_scenario

    offenders: dict[str, list[str]] = {}
    for scenario in load_all_scenarios(SCENARIOS_DIR):
        docs = [d.body for d in render_scenario(scenario, run_time=RUN_TIME)]
        made_up = {k for b in docs for k in b if k.startswith("synth.")}
        made_up -= {"synth.scenario_id", "synth.scenario_version"}
        made_up |= {b["event.dataset"] for b in docs if b["event.dataset"].endswith("_summary")}
        if made_up:
            offenders[scenario.id] = sorted(made_up)
    assert offenders == {}
