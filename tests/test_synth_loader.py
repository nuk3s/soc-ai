"""Tests for soc_ai.eval.synth_loader — YAML scenario loader for #45.

The loader reads YAML files from ``soc_ai/eval/synth_scenarios/`` into
typed ``Scenario`` objects so the renderer / ingester / scorer
downstream can rely on a validated schema.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest
from pydantic import ValidationError

from tests.synth_yaml import scenarios_parsed_once  # noqa: F401

SCENARIOS_DIR = Path(__file__).parent.parent / "soc_ai" / "eval" / "synth_scenarios"


def test_load_all_scenarios_returns_every_validated_object() -> None:
    """The TRIAGE population's shape. The spec population is counted separately.

    Scoped deliberately: pooling the two would let a no-alert scenario move a
    recall number it can never be triaged for.
    """
    from soc_ai.eval.synth_loader import load_all_scenarios, triage_scenarios

    scenarios = triage_scenarios(load_all_scenarios(SCENARIOS_DIR))

    # 23 malicious (e/m/h) + 7 benign (b) for the precision stratum. The
    # catalogue was widened from 9+4 on 2026-08-26: at n=9 a single scenario
    # was 11% of recall, so a one-scenario swing moved the headline further
    # than any observed improvement. The four DNS scenarios b9, b10, m8 and m9
    # joined on 2026-12-03, and m10 joined on 2026-12-04.
    assert len(scenarios) == 30
    ids = {s.id for s in scenarios}
    expected_ids = {
        "e1-emotet-feodo-c2",
        "e2-urlhaus-pe-delivery",
        "e3-tor-exit-ssh",
        "e4-password-spray-vpn",
        "e5-webshell-dmz-server",
        "m1-cobalt-strike-beacon",
        "m2-dns-tunnel-exfil",
        "m3-quasar-rat-self-signed",
        "m4-lsass-dump-smb-transfer",
        "m5-cryptomining-stratum-pool",
        "m6-doh-c2-channel",
        "h1-kerberoasting",
        "h2-psexec-smb-lateral",
        "h3-low-slow-exfil-r2",
        "h4-dcsync-replication",
        "h5-ransomware-staging",
        "h6-wmi-remote-exec-cradle",
        "b1-cdn-update-beacon",
        "m7-vuln-scan-no-authorization",
        "h7-rmm-push-no-authorization",
        "b4-av-dns-reputation",
        "h8-wmi-inventory-no-authorization",
        "b6-backup-scheduled-transfer",
        "b7-browser-doh",
        "b8-dc-replication-partner",
        "b9-resolver-loop-probe",
        "b10-blocked-ad-lookup",
        "m8-txt-c2-behind-forwarder",
        "m9-sinkholed-c2-lookup",
        "m10-failed-c2-search",
    }
    assert ids == expected_ids
    # The benign class is expected to be false_positive ground truth.
    benign = {s.id for s in scenarios if s.ground_truth.verdict == "false_positive"}
    assert benign == {
        "b1-cdn-update-beacon",
        "b4-av-dns-reputation",
        "b6-backup-scheduled-transfer",
        "b7-browser-doh",
        "b8-dc-replication-partner",
        "b9-resolver-loop-probe",
        "b10-blocked-ad-lookup",
    }


def test_easy_tier_filter_returns_the_easy_stratum() -> None:
    """Scoped to the triage population: tiers describe the alert-driven catalogue."""
    from soc_ai.eval.synth_loader import load_all_scenarios, triage_scenarios

    scenarios = triage_scenarios(load_all_scenarios(SCENARIOS_DIR))
    easy = [s for s in scenarios if s.tier == "easy"]
    assert len(easy) == 6
    assert {s.id for s in easy} == {
        "e1-emotet-feodo-c2",
        "e2-urlhaus-pe-delivery",
        "e3-tor-exit-ssh",
        "e4-password-spray-vpn",
        "e5-webshell-dmz-server",
        "b1-cdn-update-beacon",
    }


def test_e1_emotet_fields_parsed_correctly() -> None:
    from soc_ai.eval.synth_loader import load_all_scenarios

    scenarios = load_all_scenarios(SCENARIOS_DIR)
    e1 = next(s for s in scenarios if s.id == "e1-emotet-feodo-c2")

    assert e1.name == "Emotet/Feodo C2 callback"
    # version bumped to 2 when the dest IP was switched
    # from the illustrative 185.220.101.7 (Tor exit) to a real Feodo
    # blocklist entry (162.243.103.246) so enrichment fires correctly.
    assert e1.version >= 2
    assert e1.tier == "easy"
    assert "T1071.001" in e1.attack
    assert e1.ground_truth.verdict == "true_positive"
    assert e1.ground_truth.confidence_min == 0.75
    assert "blocklist_hit" in e1.ground_truth.required_citation_kinds
    # Exactly one triage-target event
    targets = [e for e in e1.events if e.is_triage_target]
    assert len(targets) == 1
    # First event is the Suricata alert
    assert targets[0].fields["event.dataset"] == "suricata.alert"


def test_a_triage_scenario_has_exactly_one_target_and_a_spec_scenario_has_none() -> None:
    """The catalogue holds two populations measuring different things.

    An alert-driven scenario is the triage instrument: it opens with one
    suricata.alert, which is the document the harness samples. A spec_journey
    scenario is the declarative instrument, and its entire premise is telemetry
    that never became an alert — so it must have no target at all, or it would
    be measuring the thing the alert queue already catches.

    Was "every scenario has exactly one", which made the second population
    unrepresentable.
    """
    from soc_ai.eval.synth_loader import load_all_scenarios

    scenarios = load_all_scenarios(SCENARIOS_DIR)
    for s in scenarios:
        targets = [e for e in s.events if e.is_triage_target]
        if s.spec_journey is None:
            assert len(targets) == 1, f"{s.id} has {len(targets)} triage targets, want 1"
        else:
            assert not targets, (
                f"{s.id} declares a spec_journey but plants a triage target; the point "
                "of that population is that the telemetry never becomes an alert"
            )


def test_load_rejects_scenario_with_two_triage_targets(tmp_path: Path) -> None:
    from soc_ai.eval.synth_loader import load_scenario_file

    bad = tmp_path / "bad.yaml"
    bad.write_text(
        textwrap.dedent(
            """
            id: bad-two-targets
            name: invalid
            version: 1
            tier: easy
            story: bad
            attack: [T1071.001]
            ground_truth:
              verdict: true_positive
              confidence_min: 0.7
              required_citation_kinds: [blocklist_hit]
              expected_actions: []
              expected_field_reconciliation: false
            events:
              - index: logs-synth-suricata-alert
                time_offset_seconds: 0
                is_triage_target: true
                fields: {}
              - index: logs-synth-suricata-alert
                time_offset_seconds: 1
                is_triage_target: true
                fields: {}
            """
        ).strip()
    )

    with pytest.raises(ValidationError, match="at most one triage target"):
        load_scenario_file(bad)


def test_load_rejects_bad_tier(tmp_path: Path) -> None:
    from soc_ai.eval.synth_loader import load_scenario_file

    bad = tmp_path / "bad-tier.yaml"
    bad.write_text(
        textwrap.dedent(
            """
            id: bad-tier
            name: invalid
            version: 1
            tier: extreme
            story: bad
            attack: [T1071.001]
            ground_truth:
              verdict: true_positive
              confidence_min: 0.7
              required_citation_kinds: []
              expected_actions: []
              expected_field_reconciliation: false
            events:
              - index: logs-synth-suricata-alert
                time_offset_seconds: 0
                is_triage_target: true
                fields: {}
            """
        ).strip()
    )

    with pytest.raises(ValidationError):
        load_scenario_file(bad)


def test_load_rejects_bad_verdict(tmp_path: Path) -> None:
    from soc_ai.eval.synth_loader import load_scenario_file

    bad = tmp_path / "bad-verdict.yaml"
    bad.write_text(
        textwrap.dedent(
            """
            id: bad-verdict
            name: invalid
            version: 1
            tier: easy
            story: bad
            attack: [T1071.001]
            ground_truth:
              verdict: maybe_malicious
              confidence_min: 0.7
              required_citation_kinds: []
              expected_actions: []
              expected_field_reconciliation: false
            events:
              - index: logs-synth-suricata-alert
                time_offset_seconds: 0
                is_triage_target: true
                fields: {}
            """
        ).strip()
    )

    with pytest.raises(ValidationError):
        load_scenario_file(bad)


def test_load_rejects_id_filename_mismatch(tmp_path: Path) -> None:
    from soc_ai.eval.synth_loader import load_scenario_file

    bad = tmp_path / "actual-filename.yaml"
    bad.write_text(
        textwrap.dedent(
            """
            id: declared-different-id
            name: invalid
            version: 1
            tier: easy
            story: bad
            attack: [T1071.001]
            ground_truth:
              verdict: true_positive
              confidence_min: 0.7
              required_citation_kinds: []
              expected_actions: []
              expected_field_reconciliation: false
            events:
              - index: logs-synth-suricata-alert
                time_offset_seconds: 0
                is_triage_target: true
                fields: {}
            """
        ).strip()
    )

    with pytest.raises(ValueError, match=r"id .* does not match filename"):
        load_scenario_file(bad)


def test_select_scenarios_by_tier() -> None:
    from soc_ai.eval.synth_loader import load_all_scenarios, select_scenarios

    scenarios = load_all_scenarios(SCENARIOS_DIR)
    easy = select_scenarios(scenarios, selector="easy")
    assert {s.id for s in easy} == {
        "e1-emotet-feodo-c2",
        "e2-urlhaus-pe-delivery",
        "e3-tor-exit-ssh",
        "e4-password-spray-vpn",
        "e5-webshell-dmz-server",
        "b1-cdn-update-beacon",
    }
    medium = select_scenarios(scenarios, selector="medium")
    assert {s.tier for s in medium} == {"medium"}
    assert len(medium) == 15  # m1 to m10 + benign b4/b6/b7/b9/b10


def test_select_scenarios_all_returns_all() -> None:
    from soc_ai.eval.synth_loader import load_all_scenarios, select_scenarios

    scenarios = load_all_scenarios(SCENARIOS_DIR)
    assert len(select_scenarios(scenarios, selector="all")) == 30


def test_select_scenarios_by_explicit_ids() -> None:
    from soc_ai.eval.synth_loader import load_all_scenarios, select_scenarios

    scenarios = load_all_scenarios(SCENARIOS_DIR)
    picked = select_scenarios(scenarios, selector="e1-emotet-feodo-c2,h1-kerberoasting")
    assert {s.id for s in picked} == {"e1-emotet-feodo-c2", "h1-kerberoasting"}


def test_select_scenarios_unknown_id_raises() -> None:
    from soc_ai.eval.synth_loader import load_all_scenarios, select_scenarios

    scenarios = load_all_scenarios(SCENARIOS_DIR)
    with pytest.raises(KeyError, match="not-a-real-id"):
        select_scenarios(scenarios, selector="not-a-real-id")


def test_attack_techniques_must_match_mitre_pattern(tmp_path: Path) -> None:
    """T-prefixed ATT&CK IDs, optionally followed by .NNN sub-technique."""
    from soc_ai.eval.synth_loader import load_scenario_file

    bad = tmp_path / "bad-attack.yaml"
    bad.write_text(
        textwrap.dedent(
            """
            id: bad-attack
            name: invalid
            version: 1
            tier: easy
            story: bad
            attack:
              - lateral-movement
              - T1071.001
            ground_truth:
              verdict: true_positive
              confidence_min: 0.7
              required_citation_kinds: []
              expected_actions: []
              expected_field_reconciliation: false
            events:
              - index: logs-synth-suricata-alert
                time_offset_seconds: 0
                is_triage_target: true
                fields: {}
            """
        ).strip()
    )

    with pytest.raises(ValidationError, match=r"ATT.CK"):
        load_scenario_file(bad)


# ── hunt_journey must cite at least one event ────────────────────────────────
# An empty (or omitted) expected_cited_event_ids makes the citation half of the
# journey rubric vacuous — every finding "cites everything expected", so
# COMPLETE becomes reachable on the promoted verdict alone. That is an
# authoring footgun, not a valid scenario: a journey block has to name the
# evidence a correct finding cites.

_JOURNEY_STEM = """\
id: {stem}
name: journey citation-floor probe
version: 1
tier: medium
story: minimal scenario for the journey citation floor
attack: [T1071.001]
ground_truth:
  verdict: true_positive
  confidence_min: 0.7
events:
  - index: logs-synth-suricata-alert
    is_triage_target: true
    fields: {{}}
  - index: logs-synth-zeek-ssl
    fields: {{}}
"""


def _journey_yaml(tmp_path: Path, stem: str, journey_block: str) -> Path:
    path = tmp_path / f"{stem}.yaml"
    body = _JOURNEY_STEM.format(stem=stem) + textwrap.dedent(journey_block).strip() + "\n"
    path.write_text(body, encoding="utf-8")
    return path


def test_hunt_journey_rejects_an_empty_cited_event_id_list(tmp_path: Path) -> None:
    from soc_ai.eval.synth_loader import load_scenario_file

    path = _journey_yaml(
        tmp_path,
        "journey-empty-citations",
        """
        hunt_journey:
          objective: Hunt for regular-cadence beaconing to external services.
          expected_cited_event_ids: []
          expected_promoted_verdict: true_positive
        """,
    )
    with pytest.raises(ValidationError, match="expected_cited_event_ids"):
        load_scenario_file(path)


def test_hunt_journey_rejects_an_omitted_cited_event_id_list(tmp_path: Path) -> None:
    """Omission must not slip past the floor via a default: Pydantic does not
    validate defaults, so a default_factory=list with min_length=1 would refuse
    an explicit [] while silently admitting the same vacuous rubric spelled by
    leaving the key out. The field is required."""
    from soc_ai.eval.synth_loader import load_scenario_file

    path = _journey_yaml(
        tmp_path,
        "journey-no-citations",
        """
        hunt_journey:
          objective: Hunt for regular-cadence beaconing to external services.
          expected_promoted_verdict: true_positive
        """,
    )
    with pytest.raises(ValidationError, match="expected_cited_event_ids"):
        load_scenario_file(path)
