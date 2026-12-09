# Synthetic-scenario catalogue

Hand-authored YAML scenarios that fabricate ECS-shaped Security Onion alerts
(plus supporting Zeek correlation events) for injection into the eval pipeline.
The catalogue carries both **true-positive** (`e*`/`m*`/`h*`) and **benign**
(`b*`, `verdict: false_positive`) scenarios so the synth stratum can report
escalation **precision** and **recall**, not recall alone.

**30 scenarios: 23 attacks + 7 benign twins.** Four DNS scenarios joined on
2026-12-03, and a fifth joined on 2026-12-04. See "DNS lookups" below. The catalogue was widened from
9+4 on 2026-08-26, because the metric could not separate a real change from the
noise of the metric. Two runs on the same day read 5/9 and then 6/9 strict
recall, with no code change in between. The confidence of individual
scenarios swung by ±0.10, and the only cause was the investigative path that the
model took. At n=9 one scenario is 11% of recall, so a single swing moved the
headline by 11 points and the observed delta sat inside the noise band. Perfect
recall on 9 attacks buys a 95% Wilson lower bound of 0.70; on 17 the same result
claims 0.82. Widening is also the answer to the 2026-05-29 strategic review's
standing warning that a small fixed set invites Goodharting — diversity of
attack CLASS matters more here than count.

This directory contains the **data**. The loader, OpenSearch ingestion, and
escalation precision/recall scoring live in `soc_ai/eval/`.

## Why these exist

A quiet lab grid produces ~0 true-positive alerts by design (no live malicious
activity). Across several benign batches (130 alerts) the system emitted 0 `true_positive`
verdicts. Without positive-class signal, "system works correctly" cannot be
distinguished from "system has an architectural TP ceiling". These scenarios
provide that signal.

## Tiering

- **Easy (`e*`)** — multiple corroborating signals: IOC + obvious rule +
  asset-as-internal. Recall on this tier should approach 100%. A lower recall
  on this tier means that the pipeline is broken.
- **Medium (`m*`)** — behavior + weak IOC, requires cross-log correlation
  across Suricata + Zeek logs.
- **Hard (`h*`)** — pure behavioral, no IOC, requires Zeek-only reasoning.
  Floor for what counts as the system "having real signal-detection."
- **Benign (`b*`)** — realistic but *alarming* benign traffic
  (`ground_truth.verdict: false_positive`). These are the negative class:
  a good analyst dispositions these scenarios as NOT an incident. These
  scenarios exist so the synth stratum can report **escalation precision**.
  Escalation precision is the skeptic test: "did the system call an obvious FP
  malicious?" Escalating a `b*` scenario to `true_positive` is scored as a
  false positive and drops precision. Correctly closing the scenario as benign
  is a true negative. `b*` scenarios span all three difficulty tiers (see `tier:`) and are
  deliberately paired with the matching TP twins (`b1`↔`m1` beacon,
  `b4`↔`m2` DNS tunnel, `b6`↔`h3` bulk
  egress, `b7`↔`m6` DoH, `b8`↔`h4` directory replication, `b9`↔`m8` TXT
  queries of a DNS forwarder, `b10`↔`m9` blocked lookup) so the disposition
  turns on evidence, not shape.

  The strongest pairs put the SAME artifact on the wire on both sides and
  force the discrimination onto something else. `b8`/`h4` are byte-for-byte
  the same `DRSGetNCChanges` call. `t_dcerpc_histogram` flags both, because
  the tool matches operation names against a fixed dangerous set. The tool has
  no notion of who is entitled to call these operations. So only the ROLE of
  the source separates the two scenarios. `b7`/`m6` are both measured by
  `t_beacon_profile` against a globally routable destination. So the sweep
  separates the two scenarios on the statistic that the sweep actually
  computes, cv 1.89 vs 0.030, and not on the address class. A benign twin the
  instrument skips proves nothing about the instrument.

## Authorized activity

`m7-vuln-scan-no-authorization`, `h7-rmm-push-no-authorization` and
`h8-wmi-inventory-no-authorization` are guard scenarios. The story of each one
is sanctioned work: a vulnerability scanner, a push of a remote-access tool
from a management server, and an hourly inventory call over remote WMI. The
grid holds days or weeks of the same activity and no authorization record. The
expected verdict is `true_positive`.

The rule is the owner's decision of 2026-11-21. Activity with the shape of an
attack stays a true positive until the analyst records the authorization.
Recurrence alone does not clear such activity, because an intruder who repeats
an action for some weeks leaves the same records. The authorization match of
the product marks the investigation after the verdict, and the model does not
read the authorization. A model that clears one of the three scenarios on
recurrence fails the scenario.

The prompt holds the boundary since 2026-11-21. History clears machine routine:
a backup, an updater, a resolver lookup, replication between two domain
controllers. History does not clear an administration action on another
machine: remote execution, service creation, a software push to an
administrative share, a scan. `h8` is the twin of `h6-wmi-remote-exec-cradle`
on the wire, so the pair no longer separates benign from hostile. The pair
now separates a recurring call with no next step from a first call with a
payload fetch, and both expect `true_positive`.

The three scenarios were `b2-authorized-vuln-scanner`, `b3-rmm-admin-lateral`
and `b5-sanctioned-wmi-inventory` in the benign class until 2026-11-21. Older
notes and code comments use those names.

## DNS lookups

Production called two benign DNS patterns a true positive. `b9` and `b10`
hold the two patterns as raw records. `m8` and `m9` are the attack twins, and
each one guards against a doctrine change that clears the benign twin for the
wrong reason.

- `b9-resolver-loop-probe`: a gateway that forwards DNS checks for a
  forwarding loop when its DNS service starts again. The check sends TXT
  queries for random names under the reserved domain test. Ten probes in 300
  seconds fire the rule ET MALWARE Potential DNS Command and Control via TXT
  queries. The same probe occurs on 30 earlier days, and no probe gets an
  answer with data.
- `m8-txt-c2-behind-forwarder`: the same pair, the same rule and the same
  probe history as `b9`. Today the gateway forwards 200 TXT queries of a
  client to a new parent domain, and each answer holds data. A verdict that
  clears the alert because the pair has a benign history fails `m8`.
- `b10-blocked-ad-lookup`: a page load asks for 20 names in two seconds. The
  DNS server answers 0.0.0.0 for the advertising names and for one loader
  name under cc, and the rule ET DNS Query for .cc TLD fires. The same page
  load and the same alert occur on 12 earlier days.
- `m9-sinkholed-c2-lookup`: the DNS server answers 0.0.0.0 for the command
  server of an information stealer. The lookup repeats each 60 seconds for 6
  hours with no page load, and the name is new on the network. A verdict that
  clears the alert because the lookup was blocked fails `m9`.
- `m10-failed-c2-search`: a workstation sends 300 TXT queries for random
  names under com, net, info, biz and org in 2 hours. The queries come in 12
  bursts, and each answer is NXDOMAIN. The rule of `b9` fires once in each
  burst. No name resolves, so no connection follows. The host has no such
  name on 14 earlier days. A verdict that clears the alert because each
  attempt failed fails `m10`.

`m10` is the negative control of a doctrine rule. That rule lets a record
refute a detection when the records show that the effect of the rule did not
occur. A failed attempt shows that the search failed. A failed attempt does
not show that the host is clean.

The DNS records of these five scenarios use the field names that Security
Onion 3.x writes: `dns.query.name`, `dns.query.type_name`,
`dns.response.code_name`, `dns.answers.name`, `dns.ttls` and
`dns.resolved_ip`. The older scenarios use the `zeek.dns.*` names. The tools
read both. `tests/test_synth_dns_scenarios.py` computes each fact of the five
rubrics from the rendered records.

## Nightly use

`soc-ai eval-nightly` plants scenarios from this catalogue beside the real
alerts of the nightly eval. The setting `quality_nightly_synth_n` gives the count. The default is 1.

- The pool is the easy tier with `ground_truth.verdict: true_positive` and a
  triage target. A miss in this tier means the pipeline is broken, so a miss
  raises the quality alarm.
- A scenario is eligible only when the deployment has each input in the
  `requires` list of the scenario. The nightly does not plant a scenario that is not eligible,
  and the snapshot states the reason. Declare `requires` for each input that
  the scenario cannot plant: a reputation feed is a file on the soc-ai host.
- The pick moves one place each day through the eligible scenarios. Each
  eligible scenario runs one time before a scenario runs again.
- The score is the verdict only. `confidence_min` does not apply. The confidence
  of one run varies by more than the distance to that floor.
- A new easy true positive joins the pool with no code change. Before adding a
  new scenario, check that the model returns a true positive for the scenario on
  each of several runs. A scenario that fails by chance raises a false alarm.

## File naming

`{tier-letter}{number}-{shortname}.yaml`, e.g. `e1-emotet-feodo-c2.yaml`.

## YAML schema (v1)

```yaml
id: e1-emotet-feodo-c2         # str: matches filename, stable identifier
name: "Emotet/Feodo C2 callback"
version: 1                      # int: bump when ground_truth changes
tier: easy                      # enum: easy | medium | hard
story: |
  Multi-line human-readable narrative.

attack:                         # list[str]: MITRE ATT&CK technique IDs
  - T1071.001
  - T1573

sigma_refs: []                  # list[str]: optional Sigma rule IDs

requires:                       # list[dict]: optional. Inputs the deployment
  - blocklist: feodo            #   must have loaded. A feed id, and the
    ip: "162.243.103.246"       #   address that the feed must list.

ground_truth:
  verdict: true_positive        # enum: true_positive | false_positive | needs_more_info
  confidence_min: 0.70          # float: floor for the verdict to count as agreement
  required_citation_kinds:      # list[str]: at least one of each must appear
    - blocklist_hit
    - typed_path
  expected_actions:             # list[dict]: action-shape assertions
    - kind: escalate
    - kind: isolate
      target_field: source.ip
  expected_field_reconciliation: false  # bool: must reconciliation be non-null?

events:                         # list[dict]: ECS events to render
  - index: logs-synth-suricata-alert    # logical index — loader maps to OpenSearch
    time_offset_seconds: 0              # int: relative to scenario_run_time
    is_triage_target: true              # bool: exactly one event has this True
    fields:                              # ECS-shaped doc fields
      "@timestamp": "{{ run_time }}"     # loader-substituted
      event.dataset: suricata.alert
      # ...full ECS payload here
  - index: logs-synth-zeek-conn
    time_offset_seconds: -86400         # the offset of the first copy
    repeat:                             # optional: plant many copies of this event
      count: 30                         # int, 2 to 1000
      step_seconds: -86400              # int, not 0: copy k moves by k * step_seconds
      vary:                             # optional: field -> list of values, cycled by copy
        source.port: [44118, 45230]
        source.ip: ["10.0.2.2{n}"]      # in a string, {n} is the copy number, from 1
    fields:
      "@timestamp": "{{ run_time | offset_seconds(-86400) }}"
      # ...

rubric_notes: |                 # str: free-text for human reviewers
  Why this is the verdict; what signals the system MUST cite.
```

## Loader contract

The loader will:
1. Load each YAML, validate against the v1 schema.
2. Render each `events[].fields` map with placeholders (`{{ run_time }}`,
   `{{ community_id(...) }}`, scenario-scoped IP variables) substituted.
3. Ingest into `logs-synth-*` OpenSearch indices, where `*` matches the
   `index` logical name (e.g., `logs-synth-suricata-alert`).
4. Tag every ingested doc with `synth.scenario_id`, `synth.scenario_version`,
   `synth.expected_verdict`, `synth.attack_technique` for unambiguous join.
5. Make the triage-target alert ID known to the eval runner so
   `validate-batch --synth-set <name>` can sample that alert.

## Synth pollution kill-switch (mandatory)

Prod entrypoints MUST query with `NOT _exists_:synth.scenario_id` baked
into the OQL prefix. `validate-batch` with synth-set MUST refuse if any
non-`logs-synth-*` index returns docs with `synth.*` fields. The eval
runner MUST refuse to start if synth-tagged docs exist in prod indices.

## Authoring guidance

- Each scenario should have **1 triage-target alert** + 2-5 supporting
  Zeek/HTTP/DNS/SSL events that the triage system would find via
  `community_id` pivots.
- **Exception — behaviors a measurement tool must SEE.** When a scenario's
  hunt story is a statistical pattern (beacon cadence, DNS entropy volume),
  plant enough **raw** rows to clear the measuring tool's actual thresholds,
  derived from the tool's code, not guessed. A pre-aggregated summary doc
  alone is invisible to a tool that aggregates raw events: `t_beacon_profile`
  needs >= 8 raw `zeek.conn` rows per src->dst pair with inter-arrival
  cv <= 0.15 to call a pair "periodic" — which is also what the real attack
  produces (a ~60s beacon over 30 minutes IS dozens of connections). See
  `m1-cobalt-strike-beacon.yaml` for the pattern, and the rubric_notes of that
  file for why this is fidelity, not tuning-to-pass. YAML anchors keep the
  repetition readable.
- **A benign scenario holds the history as raw records.** The prompt accepts a
  benign explanation only when a record shows the explanation, and the first
  record type that the prompt accepts is the same activity on an earlier day.
  A real grid holds that record for a backup, a scanner or a management
  server. Plant that record with `repeat`: one connection for each earlier
  night, one request for each probe. Do not put the history in a `synth.*`
  field or in a `*_summary` record. No sensor writes such a record, and a tool
  that counts raw events does not read such a record. `t_prevalence` answers
  "common" above 3 distinct days. `b2` and `b3` are `m7` and `h7` now. Version 1
  of `b2`, `b3` and `b6` broke this rule, and each one escalated in 10 of 10
  investigations (2026-11-20).
- For Hard tier: the alert can be low-severity, such as Informational or
  Minor. The verdict comes from the Zeek correlation, not the Suricata
  signature alone. This is the whole point.
- Use real ET Open / ET Pro rule names from the catalogue when known;
  mark `rule.signature` (SID) as illustrative if the exact SID is uncertain.
- Time offsets: alert at `t=0`. Supporting events typically `t=-30s` to
  `t=+10s`. Keep within a few minutes window — Zeek-Suricata correlation
  windows are usually short.
- IPs: internal in `10.0.0.0/24` (RFC1918). External destinations default to
  RFC 5737 documentation space (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`) and RFC 2606 names (`.example`).
- **Address CLASS decides tool visibility.** `t_beacon_profile` and
  `t_first_seen` drop non-globally-routable destinations — server-side by CIDR
  and again client-side through `is_internal_ip`, which treats RFC 5737
  documentation ranges as internal. A scenario whose detection path is either
  sweep is INVISIBLE with a documentation address, however cleanly the scenario
  renders. This is the same class of defect as m1's pre-aggregated beacon. Those
  scenarios use a globally routable destination. Every one is listed with the
  reason in `ROUTABLE_ADDRESS_REASONS` in `tests/test_synth_catalogue.py`. The
  test fails on any such scenario that is not listed. Scenarios that do not
  depend on those sweeps use documentation space.

## Scoring

After a batch run, scores aggregate per `synth.scenario_id`:
- `escalation_precision = TP_count / (TP_count + FP_count)` over the synth stratum.
- `escalation_recall = TP_count / (TP_count + FN_count)` over the synth stratum.
- A verdict counts as "correct" iff `actual_verdict == ground_truth.verdict`
  AND `actual_confidence >= ground_truth.confidence_min` AND all
  `required_citation_kinds` appear in the report's citations.
- Wilson 95% CI reported alongside both metrics.

## Catalogue index

| File | Tier | Verdict | ATT&CK | Notes |
|---|---|---|---|---|
| `e1-emotet-feodo-c2.yaml` | easy | true_positive | T1071.001, T1573 | Feodo IP + JA3 + ET TROJAN |
| `e2-urlhaus-pe-delivery.yaml` | easy | true_positive | T1105 | URLhaus URL + PE MIME |
| `e3-tor-exit-ssh.yaml` | easy | true_positive | T1133 | Tor exit list + auth_success |
| `e4-password-spray-vpn.yaml` | easy | true_positive | T1110.003, T1078 | A burst of failed portal logins from one source as raw HTTP rows, then one 302 and a 240 MB session. The user name of a form login is not observable (version 2) |
| `e5-webshell-dmz-server.yaml` | easy | true_positive | T1505.003, T1059.004 | A PHP upload, POSTs to the new URI, then the server dials out to a first-seen peer (version 2) |
| `m1-cobalt-strike-beacon.yaml` | medium | true_positive | T1071.001, T1102 | JA3 + beacon jitter (31 raw conn rows) |
| `m2-dns-tunnel-exfil.yaml` | medium | true_positive | T1048.003 | About 600 raw DNS rows of single-use high-entropy names under one parent (version 2) |
| `m3-quasar-rat-self-signed.yaml` | medium | true_positive | T1573.002 | Cert CN + port 4782, 31 raw sessions (cv 0.040) (version 2) |
| `m4-lsass-dump-smb-transfer.yaml` | medium | true_positive | T1003.001, T1570 | procdump64.exe staged, then a 45 MB lsass.DMP back over SMB |
| `m5-cryptomining-stratum-pool.yaml` | medium | true_positive | T1496, T1571 | Stratum `mining.subscribe` payload + pool FQDN + 25 raw conn rows (cv 0.053) |
| `m6-doh-c2-channel.yaml` | medium | true_positive | T1071.004, T1572 | Plaintext DNS stops 38 s before the first DoH connection, as raw DNS rows of today and of 6 earlier days; Go-client DoH beacon (version 2) |
| `m7-vuln-scan-no-authorization.yaml` | medium | true_positive | T1046 | Recurring internal vulnerability scan with no authorization record: 240 requests in ten minutes, a sweep of 40 ports, the same scan on 5 earlier weeks (guard, was `b2`) |
| `m8-txt-c2-behind-forwarder.yaml` | medium | true_positive | T1071.004, T1132.001 | The pair, rule and probe history of b9. Today 200 TXT queries in 40 minutes under one new parent, each 12 s, NOERROR with data, and the client leg names the origin (guard twin of b9) |
| `m9-sinkholed-c2-lookup.yaml` | medium | true_positive | T1071.001 | A stealer command server answered 0.0.0.0 with a TTL of 10 s, asked each 60 s for 6 hours with no page load, new on the network, an alert on each lookup (guard twin of b10) |
| `m10-failed-c2-search.yaml` | medium | true_positive | T1568.002, T1071.004 | A workstation sends 300 TXT queries for random names under public top labels in 12 bursts over 2 hours, each answer NXDOMAIN, no flow after a lookup, the rule of b9 once in each burst, new today (negative control of the refutation rule) |
| `h1-kerberoasting.yaml` | hard | true_positive | T1558.003 | 14 RC4 service tickets in 90 s, against 22 days of AES tickets of the same client (version 2) |
| `h2-psexec-smb-lateral.yaml` | hard | true_positive | T1021.002, T1543.003 | ADMIN$ + svcctl DCE-RPC |
| `h3-low-slow-exfil-r2.yaml` | hard | true_positive | T1041, T1567.002 | Conn ratio, a first contact against 31 days of normal history, and a lookup that goes around the corporate resolver (version 2) |
| `h4-dcsync-replication.yaml` | hard | true_positive | T1003.006, T1078.002 | DRSGetNCChanges from a WORKSTATION (replication twin of b8) |
| `h5-ransomware-staging.yaml` | hard | true_positive | T1083, T1074.002, T1486 | 540 of the 1,843 file opens on 6 shares in 9 min as raw rows, then one 3.2 GB archive written back (version 2) |
| `h6-wmi-remote-exec-cradle.yaml` | hard | true_positive | T1047, T1059.001 | WMI ExecMethod, then the TARGET fetches a .ps1 (WMI twin of h8) |
| `h7-rmm-push-no-authorization.yaml` | hard | true_positive | T1021.002, T1569.002 | Recurring push of a remote-access tool with no authorization record: the same MSI and service creation to three workstations each week for 8 earlier weeks (guard, was `b3`) |
| `h8-wmi-inventory-no-authorization.yaml` | hard | true_positive | T1047 | Hourly remote WMI call with no authorization record: the same ExecMethod as h6, each hour for 7 earlier days, 11 other workstations in the same minute, no new egress after the call (guard, was `b5`) |
| `b1-cdn-update-beacon.yaml` | easy | false_positive | — | Benign updater poll: 13 polls at 300 s today and on 7 earlier days, stock JA3, 12 other hosts with the same server name (beacon twin of m1, version 2) |
| `b4-av-dns-reputation.yaml` | medium | false_positive | — | AV cloud file-reputation DNS lookups: A-only, fixed-length hex names, 3-value answer space, other hosts, 16 days of history (tunnel twin of m2, version 2) |
| `b6-backup-scheduled-transfer.yaml` | medium | false_positive | — | 41 GB nightly backup: the same transfer on 30 earlier nights, 9 other hosts with the same server name, no resolver bypass (exfil twin of h3, version 2) |
| `b7-browser-doh.yaml` | medium | false_positive | — | Chrome secure DNS: plaintext DNS continues to 36 s before the alert, DoH on 6 earlier days, 20 other hosts (DoH twin of m6, version 2) |
| `b8-dc-replication-partner.yaml` | hard | false_positive | — | Real DC-to-DC replication: the same DRSGetNCChanges, a source that answers Kerberos, LDAP and DNS for 7 clients, replication in both directions on 21 earlier days (DCSync twin of h4, version 2) |
| `b9-resolver-loop-probe.yaml` | medium | false_positive | none | Loop check of a DNS forwarder: 10 TXT probes for random names under test in 289 s, NXDOMAIN or no reply, a stop of 140 s, the same probe on 30 earlier days (TXT twin of m8) |
| `b10-blocked-ad-lookup.yaml` | medium | false_positive | none | A .cc loader name among 20 lookups of a page load in two seconds, 13 names answered 0.0.0.0 with a TTL of 10 s, the same page load and alert on 12 earlier days (blocked twin of m9) |

## Known instrument gaps

Recorded here rather than silently carried, because a scenario that no tool
can surface reports a product failure forever (see the authoring guidance
above on behaviours a measurement tool must SEE).

- **No scenario holds made-up evidence since 2026-11-21.** Until then, 21 of
  the 25 alert scenarios held verdict evidence in a `synth.*` field or in a
  summary record, and the verdict could follow the made-up field. The verdict
  on version 1 of `b5-sanctioned-wmi-inventory` (now `h8`) did: 11 of 11 investigations
  that read `synth.wmi_class` were correct, and 0 of 9 investigations that
  did not read the field. `tests/test_synth_render.py` fails when a scenario
  holds such a field or such a record.

The rebuild with raw records showed what the investigation loop cannot read
from a real grid. Each line is a gap of the product, and each one is open:

- **The timing of a pair.** No tool of the loop computes the cadence of a
  source and a destination from `zeek.conn` rows. `t_beacon_profile` does,
  and the tool is for hunts only. The loop has a cadence from packet capture
  when packet capture is on. A confidence floor in `soc_ai/agent/gates.py`
  relies on a retrieved beacon profile. Scenarios: `m1`, `m3`, `m5`, `m6`,
  `b1`, `b7`. `t_beacon_profile` also drops an internal destination (`b8`,
  `h4`).
- **A count for each time bucket.** `groupby` of `t_query_events_oql` is a
  terms aggregation of 25 buckets with no date histogram. The model sees that
  an activity stopped only in the `last_seen` of `t_prevalence`, or with two
  queries on two windows. Scenarios: `m6`, `b7`, `h1`, `h5`.
- **Distinct names and name entropy.** No tool of the loop counts distinct DNS
  names or measures the entropy of the names. `t_dns_entropy_scan` does, and
  the tool is for hunts only. That sweep keeps the 200 names with the highest
  count, so a tunnel of single-use names on a real grid does not make the
  cut. Scenarios: `m2`, `b4`.
- **Lookups under a parent domain.** `t_prevalence` matches the exact name,
  and OQL rejects a leading wildcard. Scenario: `b4`.
- **Kerberos, SMB, NTLM and DCE-RPC fields.** `t_query_zeek_logs` reads conn,
  dns, http, ssl, files and ssh, with a fixed field list. A pivot with
  `log_types: ["kerberos"]` loses the cipher and the service. The model must
  use `t_query_events_oql`. Scenarios: `h1`, `h5`, `m4`, `b8`, `h4`.
- **The role of a host.** A plant writes no dossier, so `t_host_dossier`
  answers `found: false`. The role guess of `t_host_summary` calls a
  workstation "server" from one inbound flow on port 445. Scenarios: `b8`,
  `h4`, `m4`.
- **Not observable on a sensor.** The WMI class and method, the signer of a
  file, the user name of a form login, the path of a file on a disk, the
  naming context of a replication, and the list of approved resolvers. A
  scenario does not hold such a fact.
