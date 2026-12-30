"""Tests for the chat narrative grounding validator (Layer 2 of the chat trust fix).

The canonical bug: a chat turn that made ZERO tool calls answered "what was this host
doing?" by fabricating a hostname (DESKTOP-JSM4N2P), internal DNS (ad.local,
wsus.internal), and SMB file-share activity — none of it real (the host was an Apple
device). These tests pin the grader: it flags whole-cloth fabrication, never flags a
fact present in the seed context (the alert's own host/IP/domain), and never flags an
answer whose claims all appear in a tool result.
"""

from __future__ import annotations

import re
import time
from typing import Any

import pytest
from soc_ai.agent.narrative_grounding import (
    NO_REASON_LEFT,
    MachineNameCheck,
    argument_names,
    check_narrative_grounding,
    extract_artifacts,
    ground_machine_names,
    machine_name_records,
    redact_ungrounded,
    regrounding_instruction,
    strip_correction_talk,
)
from soc_ai.agent.triage import RecommendedAction, TriageReport
from soc_ai.so_client.models import SoAlert
from soc_ai.tools.get_alert_context import EnrichedAlertContext

from tests.scaling import LINEAR_BOUND, SCALE_STEP, scaling


def test_zero_tool_fabricated_host_and_dns_is_flagged() -> None:
    """(1) Answer asserts a hostname + internal DNS with meta.tools == [] and a seed
    context that does NOT contain them → flagged."""
    answer = (
        "**The host was a domain-joined workstation.**\n"
        "- Hostname `DESKTOP-JSM4N2P`\n"
        "- Resolved `ad.local` and `wsus.internal`\n"
        "- Opened SMB file shares against the file server"
    )
    seed = "Alert: ET SCAN something (10.0.0.5 → 10.0.0.9)\nVerdict reached: false_positive"
    g = check_narrative_grounding(answer, seed_context=seed, tool_evidence=[])
    assert g.grounded is False
    assert "DESKTOP-JSM4N2P" in g.ungrounded
    assert "ad.local" in g.ungrounded
    assert "wsus.internal" in g.ungrounded
    assert g.reason and "context" in g.reason


def test_alert_own_host_and_ip_from_seed_context_is_not_flagged() -> None:
    """(2) Answer states the alert's OWN host/IP/domain (present in the seeded
    context) with no tools → NOT flagged (no false positive)."""
    seed = (
        "Alert: ET POLICY DNS (10.0.0.5 → 8.8.8.8) on host WIN11-LAB01\n"
        "Verdict reached: false_positive (confidence 0.85)\n"
        "Why: WIN11-LAB01 at 10.0.0.5 made a routine lookup to dns.google"
    )
    answer = (
        "**This was the lab workstation WIN11-LAB01 doing a normal DNS lookup.**\n"
        "- `WIN11-LAB01` (10.0.0.5) queried `dns.google` at 8.8.8.8\n"
        "- Nothing malicious about it."
    )
    g = check_narrative_grounding(answer, seed_context=seed, tool_evidence=[])
    assert g.grounded is True
    # The artifacts were detected, but all are grounded in the seed context.
    assert "WIN11-LAB01" in g.asserted
    assert g.ungrounded == []


def test_claims_grounded_in_tool_result_are_not_flagged() -> None:
    """(3) Answer whose claims all appear in a tool result → not flagged."""
    seed = "Alert: ET MALWARE beacon (10.0.0.5 → 203.0.113.7)"
    tool_evidence = [
        {
            "tool": "t_query_events_oql",
            "result": (
                "hit _id=ev-1 host.name=DESKTOP-JSM4N2P dns.question.name=ad.local dst=10.0.0.9"
            ),
        }
    ]
    answer = (
        "**The host DESKTOP-JSM4N2P resolved ad.local.**\n- Confirmed from the zeek.dns hit (ev-1)."
    )
    g = check_narrative_grounding(answer, seed_context=seed, tool_evidence=tool_evidence)
    assert g.grounded is True
    assert g.ungrounded == []


def test_anchored_real_artifact_does_not_excuse_fabricated_ones() -> None:
    """A grounded artifact (a tool hit for DESKTOP-JSM4N2P) must NOT wave through an
    ungrounded one (ad.local). One ground does not excuse a fabricated per-event fact."""
    seed = "Alert: ET SCAN (10.0.0.5 → 10.0.0.9)"
    tool_evidence = [{"tool": "t_query_events_oql", "result": "host.name=DESKTOP-JSM4N2P seen"}]
    answer = "**Host `DESKTOP-JSM4N2P`** — also looked like it touched `ad.local`."
    g = check_narrative_grounding(answer, seed_context=seed, tool_evidence=tool_evidence)
    assert g.grounded is False
    assert "ad.local" in g.ungrounded
    assert "DESKTOP-JSM4N2P" not in g.ungrounded  # grounded by the tool result


def test_real_alert_ip_with_fabricated_host_dns_smb_is_flagged() -> None:
    """Regression for investigation 01KW0FZ6…: the answer cited the alert's REAL IP
    (grounded in the seed) but fabricated a hostname, internal DNS, and SMB — none of it
    pulled (meta.tools == []). The grounded alert IP must not excuse the fabrication."""
    seed = (
        "Alert: ET DROP Spamhaus DROP Listed Traffic (10.20.30.66 → 203.0.113.4)\n"
        "Verdict reached: true_positive (0.72) — TLS to a DROP-listed IP, SNI cdn.data-2219.com"
    )
    answer = (
        "**The host 10.20.30.66 made a single outbound TLS connection to the DROP IP.**\n"
        "- Hostname `DESKTOP-JSM4N2P` (a Windows workstation)\n"
        "- Queried internal domains `ad.local` and `wsus.internal`\n"
        "- Opened SMB file shares against the file server `10.20.30.10`"
    )
    g = check_narrative_grounding(answer, seed_context=seed, tool_evidence=[])
    assert g.grounded is False
    assert "DESKTOP-JSM4N2P" in g.ungrounded
    assert "ad.local" in g.ungrounded and "wsus.internal" in g.ungrounded
    assert "10.20.30.10" in g.ungrounded
    assert "10.20.30.66" not in g.ungrounded  # the alert's real IP, grounded in the seed


def test_smb_only_failure_is_actionable_by_regrounding_and_redaction() -> None:
    """An answer that anchors on the alert's REAL IP and embellishes it with an
    SMB story that appears nowhere in the evidence is exactly the fabrication
    shape this module exists to catch — yet a failure whose ONLY ungrounded
    claim was the SMB one used to come back as grounded=False with an EMPTY
    ``ungrounded`` list. Downstream, that shape is invisible: the regrounding
    loop keys off ``ungrounded`` (nothing to ask the agent to verify), and the
    terminal redaction keys off it too (nothing to strip) — so the chat engine
    shipped the SMB claim verbatim while appending the quiet line saying
    something had been removed. The SMB claim's matched text must ride in
    ``ungrounded`` so both halves of ground-or-strip act on it."""
    answer = "The host at 10.0.0.5 opened SMB shares against the file server."
    seed = "Alert: ET SCAN (10.0.0.5 -> 10.0.0.9)"
    g = check_narrative_grounding(answer, seed_context=seed, tool_evidence=[])
    assert g.grounded is False
    assert "10.0.0.5" not in g.ungrounded  # the alert's real IP, grounded in the seed
    assert g.ungrounded != []
    assert regrounding_instruction(g.ungrounded) != ""
    redacted = redact_ungrounded(answer, g.ungrounded)
    assert redacted != answer
    assert "smb" not in redacted.lower()
    # The claim goes with its sentence. No placeholder takes its place.
    assert "(unverified)" not in redacted


def test_smb_claim_grounded_by_a_tool_result_is_not_flagged() -> None:
    """The SMB check stays evidence-aware: an SMB claim whose token appears in a
    tool result this turn is grounded, and the answer is accepted unchanged."""
    answer = "The host at 10.0.0.5 opened SMB shares against the file server."
    seed = "Alert: ET SCAN (10.0.0.5 -> 10.0.0.9)"
    tool_evidence = [{"tool": "t_query_events_oql", "result": "zeek.smb_files hit from 10.0.0.5"}]
    g = check_narrative_grounding(answer, seed_context=seed, tool_evidence=tool_evidence)
    assert g.grounded is True
    assert g.ungrounded == []


def test_lowercase_hostname_needs_backticks_to_qualify() -> None:
    """F21 (historical): a fabricated hostname written in lowercase evaded
    detection purely by capitalization, because `_HOSTNAME` was case-
    sensitive — fixed by making the regex itself case-insensitive, so it still
    FINDS a lowercase-shaped candidate like `desktop-jsm4n2p`. What counts as
    a QUALIFYING artifact has narrowed twice since, and this case moved
    between the two rulings: 2026-08-20 required a digit, an uppercase
    letter, or backticks (a digit alone was enough, so this qualified);
    2026-08-21 tightened it to NetBIOS-shaped (no lowercase letter ANYWHERE)
    or backticks, because "C2-style" has a digit too. Unformatted, this is
    now the accepted tradeoff (test_plain_prose_lowercase_hostname_is_the_
    accepted_tradeoff) — code-formatting it is what still gets it caught."""
    seed = "Alert: ET SCAN (10.0.0.5 → 10.0.0.9)"
    unformatted = (
        "**The traffic originated from workstation desktop-jsm4n2p per our "
        "inventory, so this is benign.**"
    )
    assert extract_artifacts(unformatted).hostnames == []
    g = check_narrative_grounding(unformatted, seed_context=seed, tool_evidence=[])
    assert g.grounded is True

    backticked = unformatted.replace("desktop-jsm4n2p", "`desktop-jsm4n2p`")
    assert "desktop-jsm4n2p" in extract_artifacts(backticked).hostnames
    g2 = check_narrative_grounding(backticked, seed_context=seed, tool_evidence=[])
    assert g2.grounded is False
    assert "desktop-jsm4n2p" in g2.ungrounded


def test_lowercase_hyphenated_prose_is_not_extracted_as_a_hostname() -> None:
    """2026-08-20 dogfood: asking the dashboard chat "what's going on with
    192.0.2.61" during a benign duplicate-IP dig came back with a caveat banner
    listing `closest-preceding`, `malicious-external`, `origin-chain`,
    `package-update` — ordinary hyphenated English compounds from the model's
    own prose, not hostnames. The old hostname regex matched ANY hyphen-joined
    alnum pair case-insensitively, so plain lowercase prose was
    indistinguishable from a NetBIOS-style host label."""
    sentences = [
        "The closest-preceding event on this host was a routine DHCP renewal.",
        "Nothing here points to a malicious-external actor; the traffic stayed internal.",
        "Tracing the origin-chain back, the flow starts at the gateway.",
        "This looks like a routine package-update pulling signatures from the mirror.",
    ]
    for sentence in sentences:
        a = extract_artifacts(sentence)
        assert a.hostnames == [], f"{sentence!r} should not extract a hostname, got {a.hostnames}"


def test_2026_08_21_incident_prose_tokens_are_not_extracted() -> None:
    """Live incident (2026-08-21): a chat turn answering "what is going on
    with 192.0.2.61?" used ordinary security prose — 'C2-like', 'C2-style',
    'Origin-chain', 'Tor-check', 'Cloudflare-fronted' — that the prior
    "digit-or-uppercase-anywhere" qualifier mistook for unverified hostnames
    (an initial capital, or for the C2 tokens a digit, was enough). The turn
    burned BOTH of its regrounding attempts chasing these before the terminal
    check flagged 'C2-style' and 'Cloudflare-fronted' again and redacted them
    out of an otherwise-good, fully-cited answer. None of the five should ever
    have qualified: every one has a lowercase letter somewhere and none is
    backticked."""
    sentences = [
        "The traffic pattern doesn't look C2-like at all.",
        "Nothing here reads as C2-style beaconing.",
        "Tracing the Origin-chain back, the flow starts at the gateway.",
        "A Tor-check against the destination came back negative.",
        "The destination is Cloudflare-fronted, which explains the shared IP.",
    ]
    for sentence in sentences:
        a = extract_artifacts(sentence)
        assert a.hostnames == [], f"{sentence!r} should not extract a hostname, got {a.hostnames}"


def test_all_caps_digit_or_backticked_hyphenated_tokens_still_extract() -> None:
    """The 2026-08-21 tightened matcher keeps the two shapes a real fabricated
    hostname reliably takes: fully NetBIOS-shaped — every character uppercase
    or a digit, no lowercase anywhere — or explicitly code-formatted
    (backticked). A digit or an uppercase letter ANYWHERE in an otherwise-
    lowercase token is no longer enough on its own (that was the 2026-08-20
    rule; ordinary security prose — "C2-style", "Origin-chain" — has exactly
    that shape too)."""
    assert "DESKTOP-JSM4N2P" in extract_artifacts("Host DESKTOP-JSM4N2P answered.").hostnames
    assert "WIN-AB12CD" in extract_artifacts("Talked to WIN-AB12CD next.").hostnames
    assert "mail-server" in extract_artifacts("It queried `mail-server` for MX records.").hostnames


def test_plain_prose_lowercase_hostname_is_the_accepted_tradeoff() -> None:
    """Owner-ratified tradeoff, narrowed twice. 2026-08-20: an unformatted,
    all-lowercase, DIGIT-FREE hostname (e.g. `mail-server`) stopped
    qualifying. 2026-08-21: a lowercase hostname that DOES contain a digit
    (e.g. `desktop-jsm4n2p`) stopped qualifying too — alnum-with-a-digit is
    indistinguishable from prose like "C2-style". False negatives on a rare
    unformatted real hostname beat flagging ordinary hyphenated security
    vocabulary as "unverified hostnames", which is what burned both of a live
    turn's regrounding attempts on 2026-08-21. Code-formatting (backticks)
    remains the escape hatch for a genuine unformatted name."""
    assert extract_artifacts("It queried mail-server for MX records.").hostnames == []
    assert extract_artifacts("Traffic came from desktop-jsm4n2p again.").hostnames == []


def test_no_concrete_artifacts_is_not_flagged() -> None:
    """A purely qualitative answer with no concrete identifiers is never flagged."""
    answer = (
        "**I haven't pulled this host's DNS yet — let me check.**\n"
        "- I can't say what it resolved without querying zeek.dns first."
    )
    g = check_narrative_grounding(answer, seed_context="Alert: x", tool_evidence=[])
    assert g.grounded is True
    assert g.asserted == []


def test_specific_ip_not_in_alert_is_flagged() -> None:
    """A concrete IP that appears in neither the alert/seed nor a tool result is an
    ungrounded assertion."""
    seed = "Alert: ET SCAN (10.0.0.5 → 10.0.0.9)"
    answer = "**The host beaconed to 198.51.100.23 every 30s.**"
    g = check_narrative_grounding(answer, seed_context=seed, tool_evidence=[])
    assert g.grounded is False
    assert "198.51.100.23" in g.ungrounded


def test_extract_artifacts_shapes() -> None:
    """The detector pulls the artifact shapes a hallucination invents."""
    a = extract_artifacts(
        "Host DESKTOP-JSM4N2P resolved ad.local and wsus.internal, "
        "talked to 10.1.2.3, ja3 e7d705a3286e19ea42f587b344ee6865, opened SMB shares."
    )
    assert "DESKTOP-JSM4N2P" in a.hostnames
    assert "ad.local" in a.domains
    assert "wsus.internal" in a.domains
    assert "10.1.2.3" in a.ips
    assert "e7d705a3286e19ea42f587b344ee6865" in a.ja3
    assert a.smb is True


def test_domain_regex_ignores_prose_and_filenames() -> None:
    """Avoid false positives: 'e.g.' and dotted filenames are not domains."""
    a = extract_artifacts("e.g. the report.json file and main.py were unchanged.")
    assert a.domains == []


def _dot_dense(n: int) -> str:
    return "a." * n + "a" * 100  # dot-dense label run with no valid TLD tail


def test_domain_regex_scales_linearly_on_dot_dense_text() -> None:
    """``_DOMAIN`` must not backtrack super-linearly on dot-dense text.

    A model answer can echo a payload_printable / DNS-heavy blob into the
    narrative; ``extract_artifacts`` runs on the event loop inside the bounded
    regrounding retry loop, so quadratic cost multiplies per attempt.

    Asserts SCALING, not wall-clock: a stopwatch bound measures the machine and
    flakes under CPU contention. The ratio of two CPU times does not count the
    time of other processes (tests/scaling.py).
    """
    from soc_ai.agent.narrative_grounding import _DOMAIN

    list(_DOMAIN.finditer("ab" * 100))  # warm the compiled pattern before timing
    ratio = scaling(
        lambda text: list(_DOMAIN.finditer(text)),
        _dot_dense(5_000),
        _dot_dense(5_000 * SCALE_STEP),
    )
    assert ratio < LINEAR_BOUND, (
        f"ReDoS: _DOMAIN scaled {ratio:.2f}x on {SCALE_STEP}x input (linear is {SCALE_STEP})"
    )


def test_the_scaling_check_catches_a_quadratic_pattern() -> None:
    """The control: the same measurement fails a pattern that is quadratic.

    ``(?:a\\.)+b`` scans the whole run from every start and never matches, so it
    costs n squared. Without this control a broken measurement could pass every
    pattern. The ReDoS checks in test_eval_sanitize.py and
    test_oracle_credential_redaction.py use the same measurement.
    """
    quadratic = re.compile(r"(?:a\.)+b")
    ratio = scaling(
        lambda text: list(quadratic.finditer(text)),
        _dot_dense(1_000),
        _dot_dense(1_000 * SCALE_STEP),
        rounds=3,
    )
    assert ratio > LINEAR_BOUND, f"the check read a quadratic pattern as {ratio:.2f}x"


def test_the_scaling_check_does_not_count_the_time_of_other_processes() -> None:
    """A pause of the large input alone does not change the ratio.

    Under load the small input can end inside one time slice of the scheduler.
    The large input cannot, so it always holds a pause. The sleep is that pause.
    """

    def run(size: int) -> None:
        sum(range(size))
        if size > 100_000:
            time.sleep(0.05)

    ratio = scaling(run, 100_000, 100_000 * SCALE_STEP)
    assert ratio < LINEAR_BOUND, f"the check read a pause as work: {ratio:.2f}x"


def test_domain_regex_matching_semantics_preserved() -> None:
    """The linear rewrite matches exactly what the old pattern did: the same
    domains still surface as artifacts, the same non-domains still don't."""

    def domains(text: str) -> list[str]:
        return extract_artifacts(text).domains

    # Real domains still match (single/multi-label, hyphens, mixed case, wildcard).
    assert domains("resolved ad.local and wsus.internal") == ["ad.local", "wsus.internal"]
    assert domains("beacon to foo.corp.example.com now") == ["foo.corp.example.com"]
    assert domains("hyphen-name.example.co.uk here") == ["hyphen-name.example.co.uk"]
    assert domains("MixedCase.Example.COM domain") == ["MixedCase.Example.COM"]
    assert domains("wildcard *.example.com cert") == ["example.com"]
    # Non-domains still don't (prose fragments, dotted filenames, field paths, IPs).
    assert domains("e.g. the report.json and main.py were unchanged") == []
    assert domains("queried zeek.dns and event.dataset fields") == []
    assert domains("connected to 192.168.1.1 only") == []


def test_com_domain_is_extracted_and_flagged() -> None:
    """F03: a fabricated *.com domain — the single most common C2/phishing TLD —
    must be extracted as an artifact and, when ungrounded, flagged. The `.com.`
    stop-suffix used to swallow every .com domain (its own `.rstrip('.')` collided
    with the legitimate TLD), so this whole class evaded the grounding check."""
    from soc_ai.agent.narrative_grounding import _looks_like_domain

    assert _looks_like_domain("evilbeacon.com") is True
    seed = "Alert: ET SCAN (10.0.0.5 → 10.0.0.9)"
    answer = (
        "**This host connected out to evilbeacon.com, a benign CDN endpoint, so "
        "this is a false positive.**"
    )
    a = extract_artifacts(answer)
    assert "evilbeacon.com" in a.domains
    g = check_narrative_grounding(answer, seed_context=seed, tool_evidence=[])
    assert g.grounded is False
    assert "evilbeacon.com" in g.ungrounded


def test_redaction_says_nothing_about_itself() -> None:
    """Ground-or-strip (owner, 2026-08-21): an ungrounded specific is grounded
    or stripped, never bannered. A 2026-10-02 host chat reply still ended with
    "_Some unverifiable specifics were removed from this reply._" and carried two
    "(unverified)" placeholders in the middle of a sentence."""
    answer = "The host resolved ad.local at noon. It talks to the proxy."
    redacted = redact_ungrounded(answer, ["ad.local"])
    assert redacted == "It talks to the proxy."
    assert "unverif" not in redacted.lower()
    assert "removed" not in redacted.lower()


def test_redact_ungrounded_removes_every_occurrence_case_insensitively() -> None:
    """Every sentence that carries the claim goes, whatever its case."""
    answer = (
        "The host DESKTOP-JSM4N2P resolved ad.local. Then desktop-jsm4n2p asked again. "
        "The proxy answered."
    )
    redacted = redact_ungrounded(answer, ["ad.local", "DESKTOP-JSM4N2P"])
    assert "ad.local" not in redacted.lower()
    assert "desktop-jsm4n2p" not in redacted.lower()
    assert redacted == "The proxy answered."


def test_redact_ungrounded_leaves_grounded_text_untouched() -> None:
    """Redaction is scoped to the ungrounded list: a grounded sentence beside
    the fabricated one survives."""
    answer = "WIN11-LAB01 answered on 445. It resolved ad.local."
    redacted = redact_ungrounded(answer, ["ad.local"])
    assert redacted == "WIN11-LAB01 answered on 445."


def test_redact_ungrounded_leaves_no_dangling_suffix_on_a_prefix_overlap() -> None:
    """A bare IP and the same IP with a port: neither leaves a dangling `:443`."""
    answer = "Beaconed to 192.0.2.61:443, and separately 192.0.2.61 answered on 80. Done."
    redacted = redact_ungrounded(answer, ["192.0.2.61", "192.0.2.61:443"])
    assert ":443" not in redacted
    assert "192.0.2.61" not in redacted
    assert redacted == "Done."


def test_redact_ungrounded_caps_nothing() -> None:
    """Every ungrounded artifact goes, however many there are."""
    ungrounded = [f"host-{i}.corp" for i in range(10)]
    redacted = redact_ungrounded(" ".join(ungrounded), ungrounded)
    assert "host-0.corp" not in redacted
    assert "host-9.corp" not in redacted
    assert "(unverified)" not in redacted


def test_redaction_takes_an_item_out_of_a_list_and_keeps_the_sentence() -> None:
    """The clause of a list item is the item. The rest of the list stays."""
    answer = (
        "This confirms no `endpoint.events.process`, `endpoint.events.network` or `ad.local` data."
    )
    assert redact_ungrounded(answer, ["ad.local"]) == (
        "This confirms no `endpoint.events.process` or `endpoint.events.network` data."
    )
    three = "It resolved ad.local, wsus.internal, corp.example and mail.example."
    assert redact_ungrounded(three, ["wsus.internal"]) == (
        "It resolved ad.local, corp.example and mail.example."
    )


def test_redaction_drops_a_sentence_whose_list_loses_every_item() -> None:
    answer = "First line. It resolved `ad.local` and `wsus.internal` twice."
    assert redact_ungrounded(answer, ["ad.local", "wsus.internal"]) == "First line."


def test_redaction_drops_a_bullet_line_whole() -> None:
    answer = "Datasets:\n- `system.syslog`: 12 docs\n- `ad.local`: 3 docs\n- `system.auth`: 4 docs"
    assert redact_ungrounded(answer, ["ad.local"]) == (
        "Datasets:\n- `system.syslog`: 12 docs\n- `system.auth`: 4 docs"
    )


def test_redaction_keeps_bold_lead_sentences_apart() -> None:
    """A bold lead sentence ends at ".**". It is a sentence of its own."""
    answer = "**The host ships no process events.** It resolved ad.local."
    assert redact_ungrounded(answer, ["ad.local"]) == "**The host ships no process events.**"


# ── Names a tool call used ──────────────────────────────────────────────────


def _oql(query: str) -> dict[str, object]:
    return {"tool": "t_query_events_oql", "args": {"query": query}}


def test_a_dataset_a_zero_hit_query_named_is_grounded() -> None:
    """Production 2026-10-02: the model said no `endpoint.events.network` data
    exists. Its own query had asked for that dataset and returned 0. A query
    that returns nothing grounds the claim that the dataset holds nothing."""
    answer = "The query returned 0 docs, so no `endpoint.events.network` data exists."
    g = check_narrative_grounding(
        answer,
        seed_context="",
        tool_evidence=[{"tool": "t_query_events_oql", "result": '{"total": 0, "hits": []}'}],
        tool_calls=[_oql("event.dataset:endpoint.events.network AND host.ip:192.0.2.41")],
    )
    assert g.grounded is True


def test_a_wildcard_dataset_in_a_query_grounds_the_names_it_covers() -> None:
    answer = (
        "No `endpoint.events.process`, `endpoint.events.network` or `endpoint.events.file` data."
    )
    g = check_narrative_grounding(
        answer,
        seed_context="",
        tool_evidence=[],
        tool_calls=[_oql("host.name:depot AND event.dataset:endpoint.events.*")],
    )
    assert g.grounded is True


def test_a_domain_used_as_a_query_value_stays_ungrounded() -> None:
    """NEGATIVE CONTROL: a query for a made-up domain does not make it observed.

    Only a dataset or a field name grounds through the tool-call arguments. A
    value the model searched for is a guess until a result carries it.
    """
    answer = "The host resolved wsus.internal."
    g = check_narrative_grounding(
        answer,
        seed_context="",
        tool_evidence=[{"tool": "t_query_events_oql", "result": '{"total": 0}'}],
        tool_calls=[_oql("event.dataset:zeek.dns AND dns.question.name:wsus.internal")],
    )
    assert g.grounded is False
    assert g.ungrounded == ["wsus.internal"]


def test_a_wildcard_with_no_literal_label_grounds_nothing() -> None:
    """NEGATIVE CONTROL: "event.dataset:*.internal" must not ground every name."""
    g = check_narrative_grounding(
        "The host resolved wsus.internal.",
        seed_context="",
        tool_evidence=[],
        tool_calls=[_oql("event.dataset:*.internal")],
    )
    assert g.grounded is False


def test_argument_names_read_fields_datasets_and_named_arguments() -> None:
    names = argument_names(
        [
            _oql("event.dataset:(system.syslog OR system.auth) | groupby dhcp.hostname"),
            {
                "tool": "t_field_values",
                "args": {"field": "winlog.event_id", "dataset": "windows.security"},
            },
            {"tool": "t_describe_dataset", "args": '{"dataset": "strelka.file"}'},
        ]
    )
    assert {"system.syslog", "system.auth", "dhcp.hostname", "winlog.event_id"} <= names
    assert {"windows.security", "strelka.file"} <= names


# ── The correction retry ────────────────────────────────────────────────────


def test_the_correction_asks_for_an_answer_that_does_not_mention_it() -> None:
    text = regrounding_instruction(["ad.local"])
    assert "Do not mention this correction" in text


def test_strip_correction_talk_removes_the_meta_sentence() -> None:
    """Production 2026-10-02: "The correction is now properly grounded: this host
    ships no endpoint process events." The reply is for the analyst, and the
    talk about the correction tells the analyst nothing."""
    answer = (
        "**No process events.** The query returned 0.\n\n"
        "The correction is now properly grounded: this host ships no endpoint process "
        "events. Its process visibility comes only from osquery.\n\n"
        "As corrected, the host is quiet."
    )
    assert strip_correction_talk(answer) == (
        "**No process events.** The query returned 0.\n\n"
        "Its process visibility comes only from osquery."
    )


def test_strip_correction_talk_leaves_an_ordinary_answer_alone() -> None:
    """NEGATIVE CONTROL: an answer about a corrected rule is not meta talk."""
    answer = "The operator corrected the firewall rule on Monday. The host sits in the DMZ."
    assert strip_correction_talk(answer) == answer


# ── Machine names of a triage report (F3) ───────────────────────────────────


def _alert(raw: dict[str, Any] | None = None, **fields: Any) -> EnrichedAlertContext:
    return EnrichedAlertContext(
        alert=SoAlert(id="a1", severity_label="low", raw=raw or {}, **fields),
        community_id_events=[],
        host_events=[],
        user_events=[],
        process_events=[],
        file_events=[],
        pivot_summary={},
    )


# The records of these tests hold each address of their texts, because only a held
# address takes the place of a name. tests/test_machine_name_check.py has the others.
HELD = "10.20.0.2 10.20.0.9 10.20.0.30 10.20.0.60 10.20.0.61 203.0.113.9 fd00::5"


def _grounded(summary: str, *, action: dict[str, Any] | None = None, **records: Any) -> Any:
    actions = (
        [RecommendedAction(tool_name="escalate_to_case", tool_args=action, rationale=summary)]
        if action is not None
        else []
    )
    report = TriageReport(
        verdict="true_positive", confidence=0.9, summary=summary, recommended_actions=actions
    )
    enriched = records.pop("enriched", None) or _alert()
    records["known"] = [*records.get("known", []), HELD]
    return ground_machine_names(report, machine_name_records(enriched, **records))[0]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("vpn01 (10.20.0.60) sent it.", "10.20.0.60 sent it."),
        ("`vpn01` (10.20.0.60:8080) sent it.", "10.20.0.60:8080 sent it."),
        ("**vpn01** [10.20.0.60] sent it.", "10.20.0.60 sent it."),
        ("dc1 (domain controller, 10.20.0.60) sent it.", "10.20.0.60 (domain controller) sent it."),
        ("vpn01 (VPN gateway at 10.20.0.60) sent it.", "10.20.0.60 (VPN gateway) sent it."),
        ("vpn01 (fd00::5) sent it.", "fd00::5 sent it."),
        ("10.20.0.60 (vpn01) sent it.", "10.20.0.60 sent it."),
        ("10.20.0.60 (vpn01, the VPN gateway) sent it.", "10.20.0.60 (the VPN gateway) sent it."),
        ("The host vpn01 at 10.20.0.60 sent it.", "The host 10.20.0.60 sent it."),
        ("vpn01.example.com (10.20.0.60) sent it.", "10.20.0.60 sent it."),
        ("DESKTOP-JSM4N2P (10.20.0.60) sent it.", "10.20.0.60 sent it."),
        ("10.20.0.60 [vpn01] sent it.", "10.20.0.60 sent it."),
        ("10.20.0.60 [vpn01, the VPN gateway] sent it.", "10.20.0.60 (the VPN gateway) sent it."),
        ("vpn01/10.20.0.60 sent it.", "10.20.0.60 sent it."),
        ("10.20.0.60:443/sql01 sent it.", "10.20.0.60:443 sent it."),
        ("10.20.0.60, known as vpn01, sent it.", "10.20.0.60 sent it."),
        ("10.20.0.60 (source), also known as x.", "10.20.0.60 (source), also known as x."),
        ("The host 10.20.0.60, named `sql01`, sent it.", "The host 10.20.0.60 sent it."),
        ("The host 10.20.0.60 aka sql01 sent it.", "The host 10.20.0.60 sent it."),
        ("The host at 10.20.0.60, vpn01, sent it.", "The host at 10.20.0.60 sent it."),
        ("10.20.0.60:443, the server sql01, sent it.", "10.20.0.60:443 sent it."),
        ("The host sql01, 10.20.0.60, sent it.", "The host 10.20.0.60 sent it."),
        ("The host sql01, at 10.20.0.60, sent it.", "The host 10.20.0.60 sent it."),
        # With no zero in the number, the machine word says that it is a machine.
        ("The host acme7, 10.20.0.60, sent it.", "The host 10.20.0.60 sent it."),
        ("The alert on 10.20.0.60, host acme7, is new.", "The alert on 10.20.0.60 is new."),
        # The whole domain name of the machine takes the address.
        (
            "vpn01 (10.20.0.60) sent it. vpn01.corp.example resolves.",
            "10.20.0.60 sent it. 10.20.0.60 resolves.",
        ),
        (
            "sql01.corp.example (10.20.0.60) sent it. Later SQL01 stopped.",
            "10.20.0.60 sent it. Later 10.20.0.60 stopped.",
        ),
        # Nothing gives the address of a domain below the name.
        (
            "vpn01 (10.20.0.60) sent it. mail.vpn01.corp.example resolves.",
            "10.20.0.60 sent it.",
        ),
        (
            "vpn01 (10.20.0.60) sent it. The file vpn01.pdf is new.",
            "10.20.0.60 sent it. The file vpn01.pdf is new.",
        ),
        # The later mentions of the name take the address too.
        (
            "vpn01 (10.20.0.60) sent it. The log of VPN01 is empty, and vpn01's peer is quiet.",
            "10.20.0.60 sent it. The log of 10.20.0.60 is empty, and 10.20.0.60's peer is quiet.",
        ),
        # A name with no address loses its sentence.
        ("One probe. scan01 is a scanner. No answer.", "One probe. No answer."),
        ("One probe. The server web7 is a target.", "One probe."),
        ("One probe.\n- scan01 sent it.\n- No answer.", "One probe.\n- No answer."),
        # Two addresses for one name: the bare name says neither.
        (
            "vpn01 (10.20.0.60) and vpn01 (10.20.0.61) sent it. Later vpn01 stopped.",
            "10.20.0.60 and 10.20.0.61 sent it.",
        ),
    ],
)
def test_a_machine_name_that_no_record_holds_is_caught(text: str, expected: str) -> None:
    assert _grounded(text).summary == expected


@pytest.mark.parametrize(
    "text",
    [
        "The probe hit 10.20.0.60, sql01, and 10.20.0.30.",
        "The probe hit 10.20.0.60, sql01, sql02, and sql03.",
        "The probe hit 10.20.0.30, 10.20.0.60, sql01, but no other host.",
        "The probe hit 10.20.0.30 and 10.20.0.60, sql01, then stopped.",
        "The log of 10.20.0.60 named sql01 as the source.",
        "On 10.20.0.60, the agent sql01 was the target.",
        # A tool or a malware family between two commas is no machine.
        "10.20.0.60, mimikatz64, dumped LSASS. The tool mimikatz64 is known.",
        "10.20.0.60, Trickbot4, ran. Trickbot4 stole the credentials.",
        "mimikatz64, 10.20.0.60, dumped LSASS.",
        "The URL is http://10.20.0.60/app1 and the path is 10.20.0.60/app1/login.",
        "The network vlan20/10.20.0.0/24 is internal.",
    ],
)
def test_a_name_in_a_list_or_a_path_does_not_take_the_address_beside_it(text: str) -> None:
    """NEGATIVE CONTROL: a false pair puts the traffic of one machine on another one."""
    assert _grounded(text).summary == text


@pytest.mark.parametrize(
    "text",
    [
        "The file sha256 (10.20.0.60) is new.",
        "The sha256 of the file is new, and the base64 text is short.",
        "The host win11 is in the SHA-256 list. The server TLS13 port-443 is open.",
        "Log4Shell (10.20.0.60) and log4j (10.20.0.60) and MS17-010 (10.20.0.60) match.",
        "CVE-2021-44228 (10.20.0.60), AS64500 (203.0.113.9), VLAN20 (10.20.0.0) and T1190 match.",
        "The gateway (10.20.0.1) and the C2-server (203.0.113.9) and IPv4-only (10.20.0.2) match.",
        "The attack of Dec-01 at UTC-05 came from APT01 and FIN07 with invoice01.pdf.",
        "The host near-100 percent load and rule.sid2100498 match.",
        "The URL is http://files.example.com/setup01/a and the field is host.name:x.",
        "10.20.0.60 (source) sent it to 10.20.0.30 (port 8080).",
    ],
)
def test_a_word_with_a_number_is_no_machine_name(text: str) -> None:
    """NEGATIVE CONTROL: "sha256" must pass, and so must each word of its class."""
    assert _grounded(text).summary == text


@pytest.mark.parametrize(
    "name",
    [
        "server01",
        "sql01",
        "log01",
        "edge01",
        "dev01",
        "exchange01",
        "user01",
        "office1",
        "build01",
        "iis01",
        "nginx01",
        "php01",
        "server1",
        "sql2",
        "dhcp01",
        "ms01",
        "esxi01",
        "redis1",
        "win01",
        "prod-sql01",
        "windows-server-01",
        "web-01",
        "dc1",
        "WIN-7F3K2J1QABC",
        "ip-10-20-0-5",
    ],
)
def test_a_name_beside_an_address_can_start_with_a_product_or_a_role(name: str) -> None:
    """The address says that the word names a machine, so few words are exempt there."""
    assert _grounded(f"{name} (10.20.0.60) sent it.").summary == "10.20.0.60 sent it."
    assert _grounded(f"The probe came from {name} at 10.20.0.60.").summary == (
        "The probe came from 10.20.0.60."
    )


@pytest.mark.parametrize(
    "text",
    [
        "Quad9 is the resolver, and the queries to Quad9 (9.9.9.9) and Quad9 (149.112.112.112) "
        "are normal for Quad9.",
        "The queries go to Quad9 (9.9.9.9, 149.112.112.112). Quad9 is a public resolver.",
        "The proxy SOCKS5 (203.0.113.9) answered. The SOCKS5 handshake shows no login.",
        "The proxy SOCKS5 (10.20.0.9) answered. The SOCKS5 handshake shows no login.",
        "It went to EC2 (203.0.113.9). The EC2 instance is not in the baseline.",
        "It went to 203.0.113.9 (EC2). The EC2 instance is not in the baseline.",
        "It went to Cdn77 at 203.0.113.9. Cdn77 is a content network.",
        "The host ran mimikatz64 (10.20.0.60).",
        "The scan by zgrab2 (10.20.0.60) is known.",
        # A network is no machine.
        "The scan came from DMZ1 (10.20.0.0/24). DMZ1 holds the approved scanner.",
        "The scan came from DMZ1 at 10.20.0.0/24. DMZ1 holds the approved scanner.",
    ],
)
def test_a_service_a_tool_or_a_network_beside_an_address_stays(text: str) -> None:
    """NEGATIVE CONTROL: the address of a service does not make a machine name of it."""
    out = _grounded(text)
    assert (out.summary, out.verdict) == (text, "true_positive")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("vpn01 (203.0.113.9) sent it.", "203.0.113.9 sent it."),
        ("The server acme7 (203.0.113.9) sent it.", "The server 203.0.113.9 sent it."),
        ("web01 (10.20.0.30, 10.20.0.0/24) sent it.", "10.20.0.30 (10.20.0.0/24) sent it."),
        # The second address is external, and the later mention can mean either one.
        (
            "One probe. acme7 (10.20.0.60) called acme7 (203.0.113.9). Later acme7 stopped.",
            "One probe. 10.20.0.60 called 203.0.113.9.",
        ),
    ],
)
def test_a_machine_name_beside_an_external_address_or_a_network_goes(
    text: str, expected: str
) -> None:
    assert _grounded(text).summary == expected


def test_an_unsure_name_alone_does_not_lower_the_verdict() -> None:
    """Only the address says that "acme7" is a machine, and that is not enough here."""
    out = _grounded("acme7 (10.20.0.60) and acme7 (10.20.0.61) are the scanner acme7x and acme7.")
    assert out.verdict == "true_positive"
    assert out.summary == "10.20.0.60 and 10.20.0.61 are the scanner acme7x and acme7."


def test_a_sure_name_still_lowers_the_verdict() -> None:
    out = _grounded("vpn01 (10.20.0.60) and vpn01 (10.20.0.61) are the scanner vpn01.")
    assert (out.verdict, out.summary) == ("needs_more_info", NO_REASON_LEFT)


def test_the_two_names_of_one_sentence_beside_their_addresses_go() -> None:
    out = _grounded(
        "dev01 (10.20.0.60) and sql01 (10.20.0.30) talked.",
        action={"alert_id": "a1", "case_title": "Probe of sql01"},
    )
    assert out.summary == "10.20.0.60 and 10.20.0.30 talked."
    assert out.recommended_actions[0].tool_args["case_title"] == "Probe of 10.20.0.30"


@pytest.mark.parametrize(
    "word",
    [
        "sha256",
        "IPv4",
        "HTTP2",
        "TLS13",
        "CVE-2021-44228",
        "MS17-010",
        "AS64500",
        "VLAN20",
        "port443",
        "T1190",
        "APT41",
        "FIN07",
        "TA505",
        "DEV-0537",
        "windows-server-2019",
        "Windows-11-Pro",
        "win11",
        "Ubuntu-22-04",
        "php8",
        "IIS10",
        "office365",
        "SQL2019",
        "OpenSSH9",
        "Tomcat9",
        "api-v1",
        "stage2",
        "epoch05",
        "November-05",
        "event4624",
        "apache2",
        "eth0",
        "LockBit3",
    ],
)
def test_a_general_word_beside_an_address_stays(word: str) -> None:
    """NEGATIVE CONTROL of the short list that applies beside an address."""
    text = f"{word} (10.20.0.60) is in the record."
    assert _grounded(text).summary == text


@pytest.mark.parametrize(
    "text",
    [
        "The Emotet epoch05 botnet.",
        "User svc01 logged in.",
        "The account `web01` logged in.",
        "The user web01 (10.20.0.60) logged in.",
        "Rule ET-INFO-01 matched.",
        "The rule web-attack-01 matched, and web-attack-02 did not.",
        "The November-05 alert matched.",
        "Sunday-01 and the dns-01 challenge match.",
        "The host Windows-11-Pro sent it.",
        "The server Windows-Server-2022 answered.",
        "The server OpenSSH9 answered.",
        "The server Tomcat9 answered.",
        "The server Lighttpd1 answered.",
        "The endpoint api-v1 returned 200.",
        "The endpoint graphql-v2 returned 200.",
        "The host redirected-2 requests, and the server log01 is empty.",
        "The scanner Nuclei3 sent it.",
        "The host eth0 interface is up, and the host Emotet4 sample is new.",
        "Beacon svc01 and sample batch07 match.",
        "The server WS2019 answered, and WS-2022 (10.20.0.60) did not.",
        "The host iPhone15 sent it.",
        "The host Galaxy23 sent it.",
        "The machine Stuxnet2 hit.",
        "The hostname acme7 is short.",
        "The job backup-01 ran.",
        "The payload app-01 matched.",
        "The files web01 and the script web-02 are new, and the file db-03 is not.",
        "Case scan-2024-05 is open.",
        "The report scan-2024-05 is open.",
    ],
)
def test_a_sentence_that_names_no_machine_stays(text: str) -> None:
    """NEGATIVE CONTROL: a word alone needs more than a number to name a machine.

    A sentence that goes for a false reason can lower a true positive."""
    out = _grounded(text)
    assert (out.summary, out.verdict) == (text, "true_positive")


@pytest.mark.parametrize(
    "text",
    [
        "scan01 sent it.",
        "ws-sales-04 sent it.",
        "WEB-01 sent it.",
        "The host acme07 sent it.",
        "In case scan01 sent it, no record shows it.",
        "The server sql01 sent it.",
        "The workstation DESKTOP-JSM4N2P sent it.",
        "The endpoint ws-ops-1 sent it.",
    ],
)
def test_a_machine_name_alone_loses_its_sentence(text: str) -> None:
    assert _grounded(f"One probe. {text}").summary == "One probe."


@pytest.mark.parametrize(
    "records",
    [
        {"enriched": _alert(host_name="VPN01")},
        {"enriched": _alert(raw={"agent": {"name": "vpn01.example.com"}})},
        {"enriched": _alert(message='{"payload":"GET /\\nvpn01 ok"}')},
        {"known": ["## Host dossier\n- 10.20.0.60: hostname `vpn01`"]},
        {"known": ["The analyst wrote: vpn01 is the VPN gateway."]},
        {"answers": [{"tool_name": "t_host_dossier", "args": {}, "result": {"name": "vpn01"}}]},
        {
            "answers": [
                {
                    "tool_name": "t_query_events_oql",
                    "args": '{"query": "host.name:vpn01"}',
                    "result": {"query": "host.name:vpn01", "total": 1, "hits": [{"h": "vpn01"}]},
                }
            ]
        },
    ],
    ids=["alert", "raw", "escaped", "dossier", "note", "dossier tool", "hit"],
)
def test_a_machine_name_that_a_record_holds_stays(records: dict[str, Any]) -> None:
    text = "vpn01 (10.20.0.60) sent it. Later vpn01 stopped."
    assert _grounded(text, **records).summary == text


@pytest.mark.parametrize(
    "answer",
    [
        # The argument of the model comes back in the answer.
        {"args": {"query": "host.name:vpn01"}, "result": {"query": "host.name:vpn01", "total": 0}},
        {
            "args": {"query": "host.name:vpn01 OR a:b"},
            "result": {"query": "host.name:vpn01 OR a:b", "total": 1, "hits": [{"h": "x"}]},
        },
        {"args": {}, "result": {"error": "no index for vpn01"}},
        {"args": {}, "result": "Tool not executed: vpn01"},
        # A case can hold the text of an earlier verdict of soc-ai.
        {"tool_name": "t_query_cases", "args": {}, "result": [{"title": "vpn01 against web01"}]},
        {"tool_name": "final_result", "args": {}, "result": {"summary": "vpn01"}},
    ],
)
def test_a_text_of_the_model_is_no_record_of_a_name(answer: dict[str, Any]) -> None:
    answers = [{"tool_name": "t_query_events_oql", **answer}]
    assert _grounded("vpn01 (10.20.0.60) sent it.", answers=answers).summary == (
        "10.20.0.60 sent it."
    )


def test_a_longer_name_is_no_record_of_a_shorter_one() -> None:
    enriched = _alert(host_name="vpn011")
    out = _grounded("vpn01 (10.20.0.60) sent it.", enriched=enriched)
    assert out.summary == "10.20.0.60 sent it."


def test_the_text_of_a_case_is_checked() -> None:
    """The model writes the title and the description of the case itself."""
    args = {
        "alert_id": "a1",
        "case_title": "Probe of web01",
        "case_description": "vpn01 sent an OGNL expression. scan01 did nothing.",
    }
    out = _grounded("vpn01 (10.20.0.60) sent it to web01 (10.20.0.30).", action=args)
    action = out.recommended_actions[0]
    assert action.tool_args == {
        "alert_id": "a1",
        "case_title": "Probe of 10.20.0.30",
        "case_description": "10.20.0.60 sent an OGNL expression.",
    }
    assert action.rationale == "10.20.0.60 sent it to 10.20.0.30."


def test_a_case_title_with_no_text_left_goes() -> None:
    """The execute route binds an empty title from the stored investigation."""
    out = _grounded("One probe.", action={"alert_id": "a1", "case_title": "Scan by scan01"})
    assert out.recommended_actions[0].tool_args == {"alert_id": "a1"}
    assert out.verdict == "true_positive"


def test_a_summary_with_only_a_mark_left_has_no_reason() -> None:
    out = _grounded("scan01 sent it.\n\n[Two of three samples agree]", action={"alert_id": "a1"})
    assert out.verdict == "needs_more_info"
    assert out.confidence == 0.4
    assert out.summary == NO_REASON_LEFT
    assert out.recommended_actions == []


def test_a_summary_that_was_empty_did_not_lose_its_reason() -> None:
    """A name in another text must not lower the verdict of a report with no summary."""
    report = TriageReport(
        verdict="true_positive", confidence=0.9, summary="", field_reconciliation="scan01 sent it."
    )
    out, check = ground_machine_names(report, "")
    assert check is not None
    assert (out.summary, out.verdict, out.field_reconciliation) == ("", "true_positive", None)


def test_the_reason_of_an_action_says_only_what_happened() -> None:
    action = RecommendedAction(tool_name="ack_alert", tool_args={}, rationale="scan01 sent it.")
    report = TriageReport(
        verdict="false_positive", confidence=0.9, summary="One probe.", recommended_actions=[action]
    )
    out, _ = ground_machine_names(report, "")
    assert out.recommended_actions[0].rationale == NO_REASON_LEFT


def test_the_citations_stay_as_the_model_wrote_them() -> None:
    """The citation check reads them, and the page shows its result for each one."""
    report = TriageReport(
        verdict="true_positive",
        confidence=0.9,
        summary="vpn01 (10.20.0.60) sent it.",
        citations=["host.name vpn01 seen"],
    )
    out, _ = ground_machine_names(report, HELD)
    assert (out.summary, out.citations) == ("10.20.0.60 sent it.", ["host.name vpn01 seen"])


def test_records_that_cannot_be_read_stop_the_check() -> None:
    assert machine_name_records(object()) is None
    report = TriageReport(verdict="true_positive", confidence=0.9, summary="scan01 sent it.")
    assert ground_machine_names(report, None) == (report, None)


@pytest.mark.parametrize(
    "unit",
    [
        "a1-",
        "a1.",
        "vpn01 (",
        "host ",
        "1:",
        "`'",
        "ab-01 at ",
        "a",
        "win-1-",
        "a-v1-",
        "jan01-",
        "user ",
        "10.20.0.60, vpn01, ",
        "10.20.0.60, known as ",
        "vpn01/10.20.0.60 ",
        "vpn01.corp.",
        "10.20.0.60, ",
    ],
)
def test_the_machine_name_patterns_stay_linear(unit: str) -> None:
    ratio = scaling(
        lambda text: MachineNameCheck(HELD, [text]).text(text),
        unit * 2000,
        unit * 2000 * SCALE_STEP,
    )
    assert ratio < LINEAR_BOUND
