"""The sentences of the recorded investigations that the sample data contradicts.

soc-ai recorded these investigations on a test grid. That grid held almost no history, so
the recordings call each host new. The generated history of the demo
(``scripts/demo/build_history.py``) holds four weeks of each host, and the alert documents
hold more alerts of a rule. A visitor can read both.

The build corrects what an investigation states: its summary, its report, its open
questions and its evidence list. A verdict and a confidence never change. The build does not
change the steps: a tool result and a thought of the model stay as the test grid gave them.

The build also replaces each em dash of a summary, a report and an open question, because the
console text has none (``tests/test_demo_prose.py``). The evidence lines keep theirs.

Each entry has three parts:

* ``text``: pairs of the recorded text and its correction, for each text of the record;
* ``drop``: the start of each open question or evidence line that leaves the record;
* ``citations``: each citation of a tool result that the sample data contradicts.

A part that matches nothing stops the build, so no entry goes stale.
``tests/test_demo_history.py`` holds each stated text against the records.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Correction:
    text: tuple[tuple[str, str], ...]
    drop: tuple[str, ...] = ()
    citations: tuple[str, ...] = ()


CORRECTIONS: dict[str, Correction] = {
    # The lookup of ws-mkt-01. The rule fired for three workstations in the same week. A
    # rule decision of an analyst acknowledged its alerts, so no count of the recording fits.
    "01DEMOW495Q7GD3D8WTEJ934AY": Correction(
        text=(
            (
                "This host has been querying this domain on 28 days (822 events) and "
                "communicating with the resolved IPs for months — all classified as common, "
                "long-standing behavior.",
                "The same rule fired for two other workstations in the same week, so the lookup "
                "is common on this network.",
            ),
            (
                "This host has been querying this domain on 28 days (822 events) and "
                "communicating with the resolved IPs for months — all classified as common "
                "behavior.",
                "The same rule fired for two other workstations in the same week, so the lookup "
                "is common on this network.",
            ),
            (
                "the action was allowed, and all 14 prior instances of this rule have been "
                "acknowledged as benign with zero escalations.",
                "the action was allowed, and no earlier alert of this rule was escalated.",
            ),
            (
                "the action was allowed, and all prior instances of this rule have been "
                "acknowledged as benign with zero escalations.",
                "the action was allowed, and no earlier alert of this rule was escalated.",
            ),
            (
                "Long-standing common behavior from workstation 10.20.10.21, no blocklist/MISP "
                "hits, informational rule, all prior instances acked-benign.",
                "Common behavior of the workstations, no blocklist/MISP hits, informational "
                "rule, no earlier alert of the rule escalated.",
            ),
            (" (No endpoint/process data available on this grid)", ""),
            (
                "tool t_prevalence:ip=10.20.10.21,domain=api64.ipify.org, tool t_enrich_ip",
                "tool t_enrich_ip",
            ),
            (
                "api64.ipify.org \u2014 legitimate public IP address lookup service.",
                "api64.ipify.org, a legitimate public IP address lookup service.",
            ),
        ),
        drop=(
            "Host 10.20.10.21 has been querying api64.ipify.org on 28",
            "Host 10.20.10.21 ↔ 192.0.2.77",
            "Host 10.20.10.21 ↔ 192.0.2.213",
            "Rule fired 185",
            "Tuning recommendation: none",
        ),
        citations=(
            "tool t_prevalence:ip=10.20.10.21,domain=api64.ipify.org",
            "tool t_prevalence:ip=10.20.10.21,peer_ip=192.0.2.77",
            "tool t_prevalence:ip=10.20.10.21,peer_ip=192.0.2.213",
            "tool t_rule_prevalence:rule_name='ET INFO External IP Lookup Domain (ipify .org) "
            "in DNS Lookup'",
            "tool t_suggest_rule_tuning:rule_name='ET INFO External IP Lookup Domain (ipify "
            ".org) in DNS Lookup'",
        ),
    ),
    # The certificate download of ws-fin-02. The pair has traffic on most working days, and
    # the rule fired before.
    "01DEMOJPTBNRKE8YPZR83GJQ1R": Correction(
        text=(
            ("made a single outbound HTTPS connection", "made an outbound HTTPS connection"),
            (
                "The ET HUNTING rule fired because this is the first time this signature has "
                "been seen in the 30-day window, but the destination, SNI, connection profile, "
                "and absence of any surrounding suspicious activity all confirm",
                "The ET HUNTING rule matches the period of the connections alone. The "
                "destination, SNI, connection profile, and absence of any surrounding "
                "suspicious activity all confirm",
            ),
            (
                "short single connection, no blocklist hits, no other host alerts.",
                "short connection, no blocklist hits, no other alert of the host in 6 hours.",
            ),
            (
                "and lack of any other alerts on this host all point",
                "and lack of any other alerts on this host in 6 hours all point",
            ),
            (
                "enrichment, lack of other alerts) confirms",
                "enrichment, no other alert in 6 hours) confirms",
            ),
            (
                "with SNI ctldl.windowsupdate.com \u2014 Microsoft's",
                "with SNI ctldl.windowsupdate.com, Microsoft's",
            ),
            (
                "CTL update traffic \u2014 a benign false positive.",
                "CTL update traffic, a benign false positive.",
            ),
            (
                "to ctldl.windowsupdate.com \u2014 short connection,",
                "to ctldl.windowsupdate.com: short connection,",
            ),
            ("in the 6-hour window \u2014 the host", "in the 6-hour window. The host"),
        ),
        drop=("Rule is first-seen in 30d", "No prior baseline exists for 10.20.10.22"),
        citations=("tool t_rule_prevalence:result.total_fires=0",),
    ),
    # The probe of scan01 against web01. The pair has traffic each day, and the same rule
    # fired many times in the hour before.
    "01DEMOQ4AEYPXS2WFB1DGEAD7G": Correction(
        text=(
            (
                "with no external indicators of compromise, and no other alerts or prior "
                "activity were observed from this host pair.",
                "with no external indicators of compromise. The grid holds earlier traffic and "
                "earlier alerts of the same rule for this host pair.",
            ),
            (
                "HTTP 404 response, no prior activity or related alerts.",
                "HTTP 404 response, earlier alerts of the same rule from the same scanner.",
            ),
            (
                "the server returned 404 (page not found), and no other suspicious activity was "
                "observed — confidently benign.",
                "and the server returned 404 (page not found). The alert is benign.",
            ),
            (
                " This is the first observed interaction between these two hosts and the first "
                "firing of this rule in 30 days.",
                "",
            ),
            (
                "The 404 suggests it does not, but a broader scan pattern was not observed in "
                "the available window.",
                "The 404 suggests it does not.",
            ),
            ("scanner traffic \u2014 Nessus/OpenVAS", "scanner traffic: Nessus/OpenVAS"),
        ),
        drop=(
            "Rule has never fired in the last 30 days",
            "No other alerts from 10.20.0.40",
            "Host pair 10.20.0.40 ↔ 10.20.0.30 has no prior events",
            "Is 10.20.0.40 an authorized vulnerability scanning host",
            "What other endpoints did 10.20.0.40 probe",
        ),
        citations=("tool t_rule_prevalence:total_fires=0", "tool t_query_events_oql:total=0"),
    ),
    # The Bonjour query of mac-design-01. The Mac sent the same query on many days, and
    # nobody acknowledged an alert of the rule. The grid names no vendor service.
    "01DEMOP0S0DBWC0EW342F59G08": Correction(
        text=(
            (
                "the rule has 0 escalations out of 22 recent firings with 14 explicitly acked "
                "as benign. The source host's DNS history shows connections to legitimate Apple "
                "services (account.apple-services.example.com, "
                "setup.apple-services.example.com, push.apple-services.example.com), "
                "consistent with a normal macOS device.",
                "the rule has 0 escalations out of 22 recent firings. The source host runs "
                "macOS, and it sent the same query before.",
            ),
            (
                "The rule has 0 escalations out of 22 recent firings, with 14 explicitly acked "
                "as benign.",
                "The rule has 0 escalations out of 22 recent firings.",
            ),
            (
                "Rule has 0 escalations and 14 acked-benign in the last 7 days.",
                "Rule has 0 escalations in the last 7 days.",
            ),
            ("(10.20.0.10) \u2014 this is standard", "(10.20.0.10). This is standard"),
            ("No open questions \u2014 the evidence", "No open questions. The evidence"),
        ),
        drop=(
            "Rule prevalence: 31 fires",
            "Rule tuning: 22 fires",
            "Host 10.20.10.40 is a workstation that connects to Apple",
            "The domain lb._dns-sd._udp.demo.example.com is first-seen",
        ),
        citations=(
            "tool t_rule_prevalence: noisiness=occasional",
            "tool t_suggest_rule_tuning: fp=14, tp=0",
            "tool t_host_summary: top_dns includes Apple domains",
            "tool t_prevalence: rarity=first-seen",
        ),
    ),
    # The Emotet check-in of ws-sales-04. The destination is new. The host is not, and three
    # alerts of the rule came in the 90 minutes before.
    "01DEMOPGZVMA2X3SZFE25S10GS": Correction(
        text=(
            (
                "the rule has never fired in the prior 30 days, the host has no baseline in the "
                "environment, and the destination pair is first-seen in 90 days",
                "the rule fired for the first time in 30 days less than two hours before this "
                "alert, and the destination pair is first-seen in 90 days",
            ),
            (
                "The rule is first-seen in 30 days, the host has no baseline, and the "
                "destination pair is novel in 90 days.",
                "The rule fired for the first time in 30 days less than two hours before this "
                "alert, and the destination pair is novel in 90 days.",
            ),
            (
                "The rule is first-seen in 30 days, the host has no prior baseline, and the "
                "destination pair is novel in 90 days.",
                "The rule fired for the first time in 30 days less than two hours before this "
                "alert, and the destination pair is novel in 90 days.",
            ),
            (
                "activity is first-seen across all dimensions (tool t_rule_prevalence, tool "
                "t_host_summary, tool t_prevalence)",
                "the destination pair is first-seen in 90 days (tool t_prevalence)",
            ),
            (
                "first-seen in 90 days \u2014 all hallmarks of a new infection.",
                "first-seen in 90 days. These are hallmarks of a new infection.",
            ),
            (
                "Emotet C2 Infection \u2014 Host 10.20.10.24",
                "Emotet C2 Infection: Host 10.20.10.24",
            ),
            ("Traffic was allowed \u2014 host requires", "Traffic was allowed. The host requires"),
            (
                "verdict is true_positive \u2014 the firewall",
                "verdict is true_positive: the firewall",
            ),
            (
                "no ASN/GeoIP data \u2014 cannot confirm whether",
                "no ASN/GeoIP data, so it cannot confirm whether",
            ),
        ),
        drop=(
            "Rule 'ETPRO TROJAN Win32/Emotet CnC Activity (POST)' has never fired",
            "Host 10.20.10.24 has no baseline",
            "What is the actual host at 10.20.10.24?",
        ),
        citations=(
            "tool t_rule_prevalence: total_fires=0",
            "tool t_host_summary: observations=false",
        ),
    ),
    # The download of ws-sales-02. The host has four weeks of records. The destination is new,
    # and the agent of the host sends process records.
    "01DEMOP3XD42HDDHRAK52AD0PH": Correction(
        text=(
            (
                "Internal host 10.20.10.26 (first-seen in 90d) connected",
                "Internal host 10.20.10.26 connected",
            ),
            (
                "no endpoint logs are available to confirm execution",
                "no process record confirms execution",
            ),
            (
                "a disguised executable payload, raw-IP access, and a first-seen host with no "
                "prior baseline constitutes",
                "a disguised executable payload, and raw-IP access constitutes",
            ),
            ("to first-seen host 10.20.10.26", "to host 10.20.10.26"),
            (
                "Host 10.20.10.26 (first-seen, no prior observations) downloaded",
                "Host 10.20.10.26 downloaded",
            ),
            ("to a first-seen internal host", "to an internal host"),
            (
                "Internal host 10.20.10.26 (first-seen in 90d, no prior observations) made",
                "Internal host 10.20.10.26 made",
            ),
            (
                "No endpoint/host logs are available to confirm execution.",
                "No process record confirms execution.",
            ),
            (
                "No DNS resolution was observed \u2014 raw IP access.",
                "No DNS resolution was observed: raw IP access.",
            ),
            ("The file hash (SHA256 deadbeef[...]) has", "The file hash has"),
        ),
        drop=(
            "Source 10.20.10.26 (internal) has no prior observations",
            "Is 10.20.10.26 a user workstation or server?",
        ),
        citations=("tool t_prevalence:rarity",),
    ),
    # PsExec from jump01 to fs01. The first traffic of the pair came in the hours before. The
    # rule fired once before, for ws-it-02.
    "01DEMOMN84EQQ566EMY50AFMFS": Correction(
        text=(
            (
                "This is a first-seen alert in 30d and a first-seen host pair in 90d, "
                "indicating novel activity.",
                "This is the first alert of this rule for 10.20.0.50 in 30d, and the first "
                "traffic of the host pair in 90d came less than one day before, indicating "
                "novel activity.",
            ),
            (
                "Both the rule and host-pair are first-seen.",
                "The first traffic of the host pair came less than one day before.",
            ),
            (
                "Both the lateral movement rule and the host-pair are first-seen in their "
                "respective lookback windows, making this",
                "The first traffic of the host pair came less than one day before, making this",
            ),
            (
                "(no process-level telemetry available on this grid)",
                "(no process record names the service)",
            ),
            (
                "from the same source host \u2014 warrants incident response escalation",
                "from the same source host. This warrants incident response escalation",
            ),
        ),
        drop=(
            "ATTACK::Execution_Service_Creation rule has never fired",
            "Is 10.20.0.50 a known workstation or server?",
        ),
        citations=("tool t_rule_prevalence:noisiness=first-seen",),
    ),
    # The upload of bkp01. The destination is new, and the rule did not fire before. The host
    # has four weeks of records, with a backup to another provider each night.
    "01DEMO8GD7CWRX6QSRMFWGQX8S": Correction(
        text=(
            (
                "to determine what was uploaded, and no other alerts or historical activity "
                "exist for this source IP to provide behavioral context. Without knowing the "
                "host's role or the content of the 4.2 GB upload,",
                "to determine what was uploaded. The host sends a backup to another provider "
                "each night, and the grid holds no older traffic to this destination. Without "
                "knowing the content of the 4.2 GB upload,",
            ),
            (
                "The host, the destination IP pair, and the bucket domain are all first-seen",
                "The destination IP pair and the bucket domain are first-seen",
            ),
            (
                "found for the bucket domain, and no other alerts or historical activity exist "
                "for this source IP.",
                "found for the bucket domain.",
            ),
            (
                "No baseline exists to compare.",
                "The nightly backup goes to another provider.",
            ),
            (
                "only 4.1 MB \u2014 a highly asymmetric upload pattern",
                "only 4.1 MB, a highly asymmetric upload pattern",
            ),
            (
                "Additional investigation \u2014 such as host-based forensics or consultation with "
                "the asset owner \u2014 is needed",
                "Additional investigation, such as host-based forensics or consultation with the "
                "asset owner, is needed",
            ),
            ("for this community_id \u2014 the 4.2 GB", "for this community_id, so the 4.2 GB"),
        ),
        drop=("What is the role/function of host 10.20.0.25?",),
    ),
}

# The recordings that the replay demo plays for a new investigation, by the id of the alert.
REPLAY_CORRECTIONS: dict[str, Correction] = {
    # The Quasar check-in of ws-eng-03. The host has four weeks of records, the rule fired
    # three times in the hour before, and the first traffic of the pair came in that hour.
    "9N6cTp8BwxVkvmc70vrs": Correction(
        text=(
            (" \u2014 a known indicator of Quasar", ", a known indicator of Quasar"),
            (
                "fired on this traffic, and this is a first-seen firing with no prior baseline "
                "for the host or the host-pair (tool t_rule_prevalence, tool t_prevalence). Host "
                "10.20.10.33 has no other observable activity on the grid, and the destination "
                "IP has no DNS resolution or blocklist hits, which is consistent with a targeted "
                "or newly deployed C2 channel (tool t_enrich_ip, tool t_host_summary).",
                "fired on this traffic. The first traffic of the host-pair in 90 days came less "
                "than one day before (tool t_prevalence). The destination IP has no DNS "
                "resolution or blocklist hits, which is consistent with a targeted or newly "
                "deployed C2 channel (tool t_enrich_ip).",
            ),
            (
                "fired on this first-seen connection. The host has no prior observable activity "
                "and the destination IP has no reputation data.",
                "fired on this connection. The first traffic of the host-pair in 90 days came "
                "less than one day before, and the destination IP has no reputation data.",
            ),
            (" \u2014 explicitly identifying the server", ", explicitly identifying the server"),
            (
                "The host 10.20.10.33 has no prior observable activity on the grid, the "
                "destination IP has no DNS resolution or blocklist hits, and this specific "
                "host-pair is first-seen in 90 days.",
                "The destination IP has no DNS resolution or blocklist hits, and the first "
                "traffic of this host-pair in 90 days came less than one day before.",
            ),
            (
                "; tool t_query_events_oql: 0 hits for destination.ip:203.0.113.21 in 24h)",
                ")",
            ),
            (
                "The 10.20.10.33 \u2194 203.0.113.21 pair is first-seen in 90 days \u2014 no prior "
                "baseline exists (tool t_prevalence: observed=false, rarity=first-seen)",
                "The first traffic of 10.20.10.33 and 203.0.113.21 in 90 days came less than one "
                "day before (tool t_prevalence: rarity=first-seen)",
            ),
            (
                "No endpoint/host logs are available for this host.",
                "No process record names the connection.",
            ),
        ),
        drop=(
            "Rule has not fired in the last 30 days",
            "Host 10.20.10.33 has no prior observations",
            "What is the identity/role of host 10.20.10.33?",
            "Is 10.20.10.33 still beaconing",
            "Could the Quasar RAT have been installed",
        ),
        citations=("tool t_rule_prevalence", "tool t_host_summary"),
    ),
    # The TXT lookup of ws-hr-01. The host has four weeks of records.
    "8N6cTp8BwxVkvmc70vrZ": Correction(
        text=(
            ("Host 10.20.10.31 (first-seen, no prior activity) sent", "Host 10.20.10.31 sent"),
            (
                "'Decoded_pipeline_session_id=9240' \u2014 a test/session identifier.",
                "'Decoded_pipeline_session_id=9240', a test/session identifier.",
            ),
            (
                "scenario event \u2014 simulated DNS tunnel exfiltration, not a real compromise.",
                "scenario event. It is a simulated DNS tunnel exfiltration, not a real compromise.",
            ),
            (
                "in the surrounding window. This",
                "in the 3 hours around it. This",
            ),
            (
                "Purple Team validation \u2014 no runbook or playbook was linked to this alert",
                "Purple Team validation. No runbook or playbook was linked to this alert.",
            ),
        ),
        drop=(
            "Host 10.20.10.31 has no prior events",
            "Whether 10.20.10.31 is a dedicated test/exercise host",
        ),
        citations=("tool t_prevalence",),
    ),
    # The Cobalt Strike beacon of ws-eng-05. A person wrote this record, so the correction
    # reaches its steps too. The numbers are the ones of ``build_story.BEACONS``.
    "9F4kTp8BwxVkvmc70zZ9": Correction(
        text=(
            (
                "Workstation 10.20.10.35 issued a periodic HTTP GET beacon to external host "
                "203.0.113.144:80 with URI /submit.php?id=... and a hardcoded Mozilla/4.0 "
                "user-agent \u2014 the default Cobalt Strike malleable-C2 GET profile. The "
                "connections repeat on a fixed ~60s cadence with near-identical request sizes "
                "(tool t_prevalence: 214 events across 3h, jitter<5%), and the destination IP is "
                "on the Feodo Tracker C2 blocklist with no DNS resolution behind it (tool "
                "t_enrich_ip: blocklist_hits=[feodo]). No business application on 10.20.10.35 has "
                "ever contacted this host before today (tool t_host_summary: first-seen peer). "
                "This is an active Cobalt Strike beacon check-in from a compromised workstation "
                "and warrants immediate containment.",
                "The workstation 10.20.10.35 sends HTTP GET requests to 203.0.113.144:80 with the "
                "URI /submit.php and a Mozilla/4.0 user agent. This is the default GET profile of "
                "Cobalt Strike. The grid holds 52 requests at a 60 s interval (tool "
                "t_prevalence). The address is on the Feodo list of command servers (tool "
                "t_enrich_ip). The first traffic of this pair came less than one day before. This "
                "is an active Cobalt Strike beacon. Isolate the workstation now.",
            ),
            (
                "Workstation 10.20.10.35 is beaconing to Cobalt Strike C2 at 203.0.113.144 over "
                "HTTP GET (/submit.php, default malleable-C2 profile, ~60s cadence). The "
                "destination is on the Feodo Tracker C2 blocklist and is a first-seen peer for "
                "this host. Isolate 10.20.10.35 and begin host-forensics to identify the initial "
                "access vector and scope of compromise.",
                "The workstation 10.20.10.35 sends a Cobalt Strike beacon to 203.0.113.144 at a "
                "60 s interval. The address is on the Feodo list of command servers. Isolate "
                "10.20.10.35. Then find the first access and the scope of the compromise.",
            ),
            (
                "The GET profile matches Cobalt Strike's default malleable-C2 template, the "
                "cadence is machine-regular, and the C2 IP is blocklisted (tool "
                "t_enrich_ip:ip=203.0.113.144) \u2014 a confirmed beacon requiring incident "
                "response.",
                "The requests match the default profile of Cobalt Strike, their period is "
                "constant, and the address is on a list of command servers.",
            ),
            (
                "214 events across 3h, first-seen peer, fixed ~60s cadence (jitter<5%).",
                "52 requests at a 60 s interval, first-seen peer.",
            ),
        ),
        citations=("tool t_host_summary:ip=10.20.10.35",),
    ),
}
# The replays that a person wrote. A correction reaches their steps too.
WRITTEN_REPLAYS = frozenset({"9F4kTp8BwxVkvmc70zZ9"})

# The recorded chat answers, by the id of the investigation.
CHAT_CORRECTIONS: dict[str, tuple[tuple[str, str], ...]] = {
    "01DEMOP3XD42HDDHRAK52AD0PH": (
        (
            "that no current browser sends, and the host was first-seen in the last 90 days. "
            "Together that reads as a compromised or newly-provisioned host reaching "
            "known-malicious infrastructure.",
            "that no current browser sends. Together that reads as a compromised host reaching "
            "known-malicious infrastructure.",
        ),
    ),
}

# The two chat hunts. A person wrote them, and the first form of the demo had no history. Each
# text has its new form here, because the hunt states it in its report and in its steps.
_SSH_HUNT = (
    "This hunt read the SSH logons on web01, bkp01, and build01. Each logon used a known service "
    "account. No host pair was new. No failed logon came before a successful one. The hunt found "
    "no lateral movement."
)
_SSH_ACCOUNTS = (
    "Each SSH logon used a service account already established on these hosts. No host pair was "
    "new."
)
_SSH_FAILED = "A search for failed SSH logons before a successful one returned no match."
_SSH_ROUTINE = "The SSH logons match the routine work of the service accounts."
_DNS_HUNT = (
    "This hunt grouped the DNS queries by client. prn-02 queried updates.example.com every 300 "
    "seconds. This matches a known update program. The records show no command server. The hunt "
    "found no algorithmically generated domain name."
)
_DNS_POLL = (
    "prn-02 queried updates.example.com every 300 seconds. The fixed period and the name match an "
    "update program."
)
_DNS_LABELS = "A search for random labels in the DNS queries returned no match."
_DNS_BASELINE = (
    "Add updates.example.com to the baseline of periodic DNS, so later hunts leave it out."
)
HUNT_CORRECTIONS: dict[str, tuple[tuple[str, str], ...]] = {
    "01DEMOHUNT000000000000SSH1": (
        (
            "Reviewed 41 SSH sessions across web01, bkp01, and build01 in the window. Every "
            "session authenticated to a known service account, no host pair was seen for the "
            "first time, and there were no failed-then-success bursts that would signal "
            "credential spraying. No lateral movement was found.",
            _SSH_HUNT,
        ),
        (
            "Reviewed 41 SSH sessions across web01, bkp01, and build01 in the window. No "
            "first-seen host pairs and no failed-then-success bursts. No lateral movement was "
            "found.",
            _SSH_HUNT,
        ),
        (
            "All 41 Zeek SSH sessions authenticated to service accounts already established on "
            "these hosts. No first-seen host-to-host pair appeared, so there is no evidence of an "
            "operator pivoting between machines over SSH.",
            _SSH_ACCOUNTS,
        ),
        (
            "All 41 Zeek SSH sessions authenticated to service accounts already established on "
            "these hosts.",
            _SSH_ACCOUNTS,
        ),
        (
            "No failed-then-success authentication bursts",
            "No failed SSH logon before a successful one",
        ),
        (
            "no failed-then-success authentication bursts",
            "no failed SSH logon before a successful one",
        ),
        (
            "A search for failed SSH authentications immediately preceding a success (the "
            "signature of credential spraying or brute force) returned zero matches across the "
            "window.",
            _SSH_FAILED,
        ),
        (
            "A search for failed SSH authentications immediately preceding a success returned "
            "zero matches.",
            _SSH_FAILED,
        ),
        (
            "SSH activity in this window is consistent with routine service-account operations; "
            "continue baseline monitoring.",
            _SSH_ROUTINE,
        ),
        (
            "SSH activity is consistent with routine service-account operations.",
            _SSH_ROUTINE,
        ),
        ("41 SSH sessions across web01, bkp01, and build01", "the SSH logons of three servers"),
    ),
    "01DEMOHUNT000000000000DNS2": (
        (
            "Aggregated outbound DNS by client. prn-02 showed periodic queries to "
            "updates.example.com at a fixed 300-second cadence, which matched a known "
            "software-update poller rather than command-and-control. No high-entropy or "
            "algorithmically-generated domain names were observed anywhere in the window.",
            _DNS_HUNT,
        ),
        (
            "prn-02 showed periodic queries to updates.example.com at a fixed 300-second cadence, "
            "matching a known update poller rather than C2. No DGA names observed.",
            _DNS_HUNT,
        ),
        (
            "Periodic DNS from prn-02 is a known update poller",
            "Periodic DNS from prn-02 comes from a known update program",
        ),
        (
            "prn-02 queried updates.example.com every 300 seconds. The fixed cadence and the "
            "well-known vendor update endpoint match a software-update client, not beaconing to "
            "C2. The destination resolves to a public CDN and carries no blocklist hits.",
            _DNS_POLL,
        ),
        (
            "prn-02 queried updates.example.com every 300 seconds; the fixed cadence and "
            "well-known endpoint match a software-update client, not C2.",
            _DNS_POLL,
        ),
        (
            "No algorithmically-generated domains observed",
            "No algorithmically generated domain name",
        ),
        (
            "Screening outbound DNS for high-entropy labels (the signature of DGA malware) "
            "returned no candidates across the window.",
            _DNS_LABELS,
        ),
        (
            "Screening outbound DNS for high-entropy labels returned no DGA candidates.",
            _DNS_LABELS,
        ),
        ("Baseline the update poller", "Add the update program to the baseline"),
        (
            "Add updates.example.com to the known-good periodic-DNS baseline so future runs "
            "suppress it automatically.",
            _DNS_BASELINE,
        ),
        (
            "Add updates.example.com to the known-good periodic-DNS baseline.",
            _DNS_BASELINE,
        ),
        (
            "aggregated outbound DNS by client; one periodic pattern stood out",
            "DNS queries by client, with one periodic pattern",
        ),
        (
            "prn-02 queried updates.example.com on a fixed 300s cadence \u2014 a known update "
            "poller",
            "prn-02 queried updates.example.com every 300 seconds. This is a known update program.",
        ),
    ),
}
# The totals of the steps of these hunts: the number of the grid, or None for a number that
# changes with the day of the start.
HUNT_TOTALS: dict[str, dict[int, int | None]] = {
    "01DEMOHUNT000000000000SSH1": {41: None},
    # The poll of 18 hours, and the DNS records of all clients.
    "01DEMOHUNT000000000000DNS2": {288: 216, 5120: None},
}
HUNT_CHAT_CORRECTIONS: dict[str, tuple[tuple[str, str], ...]] = {
    "01DEMOHUNT000000000000SSH1": (
        (
            "the hunt reviewed 41 SSH sessions across web01, bkp01, and build01 and found",
            "the hunt reviewed the SSH logons on web01, bkp01, and build01 and found",
        ),
        (
            "Every session authenticated to a service account that already existed on that host,",
            "Each logon used a service account that already existed on that host,",
        ),
    ),
}

# What an investigation states. The other events are its steps.
_STATED = frozenset({"triage_report", "investigation_transcript"})


def _each_text(node: Any, change: Callable[[str], str]) -> Any:
    if isinstance(node, str):
        return change(node)
    if isinstance(node, list):
        return [_each_text(value, change) for value in node]
    if isinstance(node, dict):
        return {key: _each_text(value, change) for key, value in node.items()}
    return node


class _Change:
    """The change of one record. It counts what each part of the entry matched."""

    def __init__(self, entry: Correction) -> None:
        self.entry = entry
        self.unused = {old for old, _ in entry.text} | {*entry.drop, *entry.citations}

    def text(self, value: str) -> str:
        for old, new in self.entry.text:
            if old in value:
                self.unused.discard(old)
                value = value.replace(old, new)
        return value

    def _stays(self, value: Any) -> bool:
        if isinstance(value, dict):
            value = value.get("citation")
        if value in self.entry.citations:
            self.unused.discard(value)
            return False
        for start in self.entry.drop:
            if isinstance(value, str) and value.startswith(start):
                self.unused.discard(start)
                return False
        return True

    def lists(self, node: Any) -> Any:
        if isinstance(node, list):
            return [self.lists(value) for value in node if self._stays(value)]
        if isinstance(node, dict):
            return {key: self.lists(value) for key, value in node.items()}
        return node

    def stated(self, node: Any) -> Any:
        return _each_text(self.lists(node), self.text)

    def check(self, payload: dict[str, Any]) -> dict[str, Any]:
        """The citation check of the report, with the counts of what is left."""
        gone = [row for row in payload["per_citation"] if row["citation"] in self.entry.citations]
        out: dict[str, Any] = self.lists(payload)
        counts = dict(out["counts"])
        for row in gone:
            if row["resolved"]:
                counts["valid"] -= 1
                counts[row["resolution_kind"].partition("_")[0]] -= 1
            else:
                counts["unresolved"] -= 1
        out["counts"], out["total"] = counts, out["total"] - len(gone)
        out["coverage_ratio"] = counts["valid"] / out["total"]
        out["invalid_ratio"] = 1 - out["coverage_ratio"]
        return out


def correct(investigations: list[dict[str, Any]], chats: list[dict[str, Any]]) -> None:
    """Correct the recorded investigations and chat answers in place."""
    by_id = {inv["id"]: inv for inv in investigations}
    for inv_id, entry in CORRECTIONS.items():
        change, inv = _Change(entry), by_id[inv_id]
        for key in ("summary", "report"):
            inv[key] = change.stated(inv[key])
        for event in inv["events"]:
            if event["kind"] in _STATED:
                event["payload"] = change.stated(event["payload"])
            elif event["kind"] == "citation_validation":
                event["payload"] = change.check(event["payload"])
        if change.unused:
            sys.exit(f"{inv_id}: no text matches the correction {sorted(change.unused)}")
    _correct_chats(chats, CHAT_CORRECTIONS)


def correct_replays(replays: list[dict[str, Any]]) -> None:
    """Correct the recordings of the replay demo in place."""
    by_id = {replay["alert_es_id"]: replay for replay in replays}
    for alert_id, entry in REPLAY_CORRECTIONS.items():
        change, replay = _Change(entry), by_id[alert_id]
        run = replay["investigation"]
        for key in ("summary", "report"):
            run[key] = change.stated(run[key])
        for event in replay["events"]:
            if event["kind"] in _STATED or alert_id in WRITTEN_REPLAYS:
                event["payload"] = change.stated(event["payload"])
            elif event["kind"] == "citation_validation":
                event["payload"] = change.check(event["payload"])
        if change.unused:
            sys.exit(f"{alert_id}: no text matches the correction {sorted(change.unused)}")


def correct_hunts(hunts: list[dict[str, Any]], chats: list[dict[str, Any]]) -> None:
    """Correct the recorded chat hunts and their chat answers in place."""
    for hunt in hunts:
        change = _Change(Correction(text=HUNT_CORRECTIONS[hunt["id"]]))
        hunt.update(_each_text(hunt, change.text))
        totals = dict(HUNT_TOTALS[hunt["id"]])
        for event in hunt["events"]:
            result = event["payload"].get("result")
            if isinstance(result, dict) and result.get("total") in totals:
                new = totals.pop(result.pop("total"))
                if new is not None:
                    result["total"] = new
        if change.unused or totals:
            sys.exit(f"{hunt['id']}: no text matches {sorted(change.unused)} {totals}")
    _correct_chats(chats, HUNT_CHAT_CORRECTIONS)


def _correct_chats(
    chats: list[dict[str, Any]], corrections: dict[str, tuple[tuple[str, str], ...]]
) -> None:
    for inv_id, pairs in corrections.items():
        for old, new in pairs:
            hits = 0
            for chat in chats:
                if chat["id"] != inv_id:
                    continue
                for message in chat["messages"]:
                    hits += old in message["content"]
                    message["content"] = message["content"].replace(old, new)
            if not hits:
                sys.exit(f"{inv_id}: no chat answer matches the correction {old!r}")
