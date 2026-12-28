# Architecture

This page describes how soc-ai is built. The page goes deeper than the overview
diagram. The page describes `main` as of the 1.5 line.

## Process model

- soc-ai runs as a single FastAPI process, async end to end. The entry point is
  `soc_ai/main.py`.
- The lifespan manager `lifespan()` in `main.py` builds every long-lived client
  once and stores each client on `app.state`. The clients are the SO auth client, the
  Elasticsearch client, the optional MISP client, the audit logger, and the
  local-enrichment context. The local-enrichment context holds the blocklists,
  MaxMind and the cloud-prefix databases. soc-ai closes all these clients at shutdown.
- A request handler reads these clients off `app.state` through the providers in
  `soc_ai/api/deps.py`. `get_investigation_ctx` assembles a fresh
  `InvestigationContext` for each request. That context shares the app-scoped
  clients.
- Application state persists in a local SQLite database under `soc_ai/store/`,
  with Alembic migrations. The database holds the users, sessions, API tokens,
  investigations, hunts, backtests, chat threads, config overrides, discovered
  internal identifiers, detection overrides, and operator runbooks.
- The local database does not hold the audit trail. soc-ai writes the
  tamper-evident audit trail to Elasticsearch. A hash chain makes an edit visible.
  The audit writer uses the ES credential of soc-ai, so that credential can edit
  the index. Read *Audit pipeline* below.

## Request surface (`soc_ai/api/routes.py`)

| Route | Purpose |
|---|---|
| `POST /investigate` | Streams a triage as Server-Sent Events. Each message holds `event: {kind}` and a JSON `StepEvent` payload. |
| `POST /find-alert` | Resolves an ES `_id` from row-level context that a cross-origin API client supplies. SO 3.0 does not embed an `_id` in the DOM. |
| `GET /healthz` | Liveness only. The route says that this process answered. The route probes no dependency, so the route stays green through a grid outage or a gateway outage. The container healthcheck polls this route, so `docker ps` reporting `healthy` says nothing about the product. The response carries a minimal config snapshot for a bug report: the auth mode, and whether MISP is configured. For the health verdict use `GET /api/v1/health` or `soc-ai doctor`. |
| `GET /metrics` | Prometheus 0.0.4 plain-text exposition. The code is `soc_ai/metrics.py`. |

The write actions are not on this surface. A write action acknowledges an alert,
escalates the alert to a case, or comments on the alert. The pipeline recommends
the write actions in the report. The analyst executes the write actions through
the actions API at
`POST /api/v1/investigations/{id}/actions/{index}/execute`. That route lives in
`soc_ai/api/webui/routes_actions.py`, and that route is the single analyst write path.

> **Security posture:** the JSON API requires authentication if
> `API_AUTH_REQUIRED=true`. The JSON API accepts a session cookie from the web login, or a
> bearer API token as `Authorization: Bearer scai_<token>`. `require_api_auth` in
> `soc_ai/api/security.py` enforces this. An admin-only route sits behind a
> separate admin gate.
>
> soc-ai scopes CORS to `CORS_ALLOW_ORIGINS`, and soc-ai falls back to the configured
> `SO_HOST`. `"*"` is a last-resort fallback only, and `soc_ai/main.py` logs a
> warning for that fallback. Deploy soc-ai behind TLS on a trusted interface. Read
> `docs/SAFETY_MODEL.md` and `SECURITY.md`.

## The triage funnel

Every triage runs through one entry point, `investigate()` in
`soc_ai/agent/orchestrator.py`. That function delegates to
`_run_synth_first_pipeline()`. There is one pipeline with staged escalation. Each
stage handles what the previous stage could not, at about 10 times the cost.

```mermaid
flowchart TD
    A[Alert] --> B[Prefetch + local enrichment<br/><i>deterministic, no LLM</i>]
    B --> C[Phase B: decision template<br/><i>→ optional candidate anchor</i>]
    C --> DI{"skip round 1?<br/><i>definitely-investigate: malware/exploit signal,<br/>threat-context flag, provisional template<br/>· cannot-settle: no dispositive FP template</i>"}
    DI -- yes → synth_round1_skipped --> G[Investigation loop<br/><i>LLM agent, full read-tool surface</i>]
    DI -- no --> D[Synthesis round 1<br/><i>LLM, <b>no tools</b>, the verdict writer</i>]
    D -- confident --> R2[TriageReport]
    D -- names ONE gap --> E[Phase D: targeted dispatch<br/><i>deterministic: runs exactly the tool+args the synth named</i>]
    E --> F[Synthesis round 2] --> R3[TriageReport]
    D -- investigate_when_unsure trigger --> G
    G --> H[Synthesizer over transcript] --> R4[TriageReport]
    R2 & R3 & R4 --> I[Deterministic gates<br/>citation validation · evidence gate ·<br/>malware-label payload gate · downgrades]
    I --> J{Oracle escalation?<br/><i>opt-in 2nd opinion, raw HTTP</i>}
    J --> K[Final report + recommended actions<br/><i>analyst executes write tools on demand</i>]
```

### Role glossary

The name in the code, and the real role:

| Code name | Actual role |
|---|---|
| `build_synth_first_agent` ("synthesizer") | The primary verdict writer on the settle path. The synthesizer has no tools by design. The loop path uses the sibling `build_synthesizer` over the transcript. A failure path emits a deterministic fallback. |
| `targeted_investigator` / Phase D | A deterministic dispatcher. The dispatcher is no agent and no LLM. The dispatcher runs the one tool that the synthesizer named. The code is `soc_ai/agent/targeted_investigator.py`. |
| `build_investigator` | The investigation loop. The loop is a full tool-equipped agent. The pipeline enters the loop on a definitely-investigate decision, on an `investigate_when_unsure` trigger, or on `fast_triage_enabled=false`. That setting forces the loop for every alert. |
| Chat / Hunt agents | The chat agents and the hunt agent share the read-tool surface from `soc_ai/agent/toolset.py`. Every chat agent also has the rule tuning tool. The investigation chat adds `propose_verdict`. The general chat, the host chat and the lead chat add `propose_hunt`. Hunt uses wider windows and writes a `HuntReport`. |
| Oracle | An opt-in second opinion over a raw HTTP completion. The Oracle is not a pydantic-ai agent. |

### Synth-first stage detail

- **Phase A, rich precompute:** `get_enriched_alert_context()` pivots the alert
  across the host, the user and the community ID. The function runs local
  enrichment and produces an `EnrichedAlertContext`.
- **Phase B, decision template:** `match_decision_template()` in
  `soc_ai/agent/decision_templates.py` runs ordered pure-function templates over
  the enriched context. The function can hand the synthesizer a *candidate verdict*.
  That candidate is an anchor. The synthesizer can keep, refine or override the candidate.
- **The definitely-investigate check, before Phase C:** `_definitely_investigate()`
  tests 3 triggers: a malware or exploit signal on the rule, a concurrent host
  threat-context flag, or a provisional benign decision-template match. This
  pre-check runs only if `investigate_when_unsure` is enabled. If the check is
  true, soc-ai emits a `synth_round1_skipped` event and routes straight to the
  investigation loop. Phase C never runs.
- **The cannot-settle check, beside the definitely-investigate check:**
  `_round1_can_settle()` asks whether a round-1 verdict could end the run at all. Only a dispositive false-positive
  template allows that outcome. Round 1 has no tools and no message
  history, so `_is_evidence_backed()` rejects every round-1 report. On every other
  alert the loop runs and overwrites the round-1 verdict. soc-ai therefore skips the
  call. soc-ai emits `synth_round1_skipped` with reason `cannot_settle`, and soc-ai
  enters the loop with `loop_reason="round1_cannot_settle"`. The same function decides
  whether `_should_investigate()` accepts a round-1 verdict, so the two cannot
  disagree. The check does not skip round 1 if nothing else would produce a verdict.
  That is the `investigate_when_unsure=false` case with no forced loop. The
  `synth_round1_always` setting restores the call on every alert.
- **Template authority:** a candidate verdict is `dispositive` or `provisional`.
  A dispositive template reads what the rule detected, such as STUN and QUIC
  keepalives, DNSSEC record queries and NTP. A dispositive template can settle an
  alert with no tool call, and that fast path is the reason decision templates
  exist. A provisional template reads a property of the endpoints, or the absence
  of a reputation hit. `clean_internal_traffic` and the two external-reputation
  templates are provisional. A provisional template proposes a verdict, steers the
  routing, and reaches the synthesizer as a prior. A provisional template cannot
  close a case. The default is `provisional`.
- **Phase C, synthesis round 1:** the model reads the materialized evidence and
  the candidate. Then the model emits a `TriageReport`. The model has no tools in
  Phase C. The report can include a `gap_for_investigator` that names one tool and
  the exact arguments of that tool.
- **Phase D, targeted dispatch, optional:** Phase D runs if the report named a
  gap and the pipeline did not enter the loop. `soc_ai/agent/targeted_investigator.py`
  then dispatches that single tool deterministically, with no model call.
  Synthesis round 2 then reads the combined evidence. Phase D runs at most
  `phase_d_max_rounds` rounds of gap, dispatch and re-synthesize. The default is
  1. On a round that is not the last one, the synthesizer can chain one more gap, for
  example `t_get_event_raw` and then `t_decode_payload`.
- **The investigation loop, optional:** the loop is a full tool-equipped agent.
  Any of 4 conditions enters the loop. `_definitely_investigate` returned true, and the pipeline
  skipped round 1. `_round1_can_settle` returned false, and the pipeline again
  skipped round 1. `_should_investigate` triggers on an evidence gap with the
  `investigate_when_unsure` setting on. `fast_triage_enabled=false` forces
  the loop for every alert, whatever the round-1 confidence, with loop_reason
  `"fast_triage_disabled"`. The synthesizer then runs over the full transcript.

Every report passes through the post-synth validators before soc-ai emits the
final report. Read the section below.

## Budget classes and the ladder

A triage run has a budget class. The class says how much the run may spend. The
console shows the class as a chip on the Investigations list, the drawer and the page.
The chip reads "Depth: quick" for `cheap`, "Depth: standard", "Depth: deep",
and "rule history" for `rule_prior`. The list shows the chip on every row or on
none. The run row stores the class in `run_class`.

| Class | What the run does | Who gets the class |
|---|---|---|
| `rule_prior` | No model call. The alert takes the verdict of the latest model run of the alert's rule. | The scheduler, when the rule prior covers the alert in live mode. |
| `cheap` | One synthesis request over the enriched alert context. No tool loop. No Oracle. | The scheduler, when a dispositive template cleared the alert. |
| `standard` | The tool loop at the standard budget. The prompt and the tool schemas fit the alert. | An analyst's Investigate, Investigate again, a bulk selection, a promotion, a hunt. The scheduler for every other alert. |
| `deep` | The tool loop with the whole prompt and every tool schema. | The analyst's "Investigate again with the read tools". |

The rungs of the ladder run in order. Each rung is cheaper than the next. A
rung runs only if a cheaper rung did not decide the alert.

1. **Inheritance:** a model verdict on the same rule, source, destination and
   host in the last 7 days covers the alert. A pipeline fallback and a
   rule-prior run never lend a verdict.
2. **Rule prior:** read the next section.
3. **Decision template:** a dispositive template plans the cheap class.
4. **Cheap:** round 1 writes the verdict. A verdict that is not a false
   positive escalates the run to standard. The same escalation follows a verdict
   that a verdict gate would change, before the gate runs.
5. **Standard:** the loop runs.
6. **Deep:** the loop runs with every section and every tool.

The class the row stores is the class that ran. A planned cheap run that
entered the loop is standard. The report carries the reason in
`run_class_reason`.

### The rule prior

The rule prior covers a scheduled alert with the verdict of the latest model run
of the alert's rule. The rule prior is the one rung that can hide a new case, so
six safeguards limit the rule prior. The code is `soc_ai/agent/rule_prior.py`.

1. Both addresses are internal, or the external address is known. Two or more
   model false positives of the rule in the last 7 days must have the same
   internal address. The external address of these false positives must match
   the external address of the alert. A match is the same address, the same IPv4 /24 or IPv6 /64
   network, or the same name of the external end. The reason of such a cover
   is `covered_known_external`. A new external address holds the alert with
   `external_endpoint_new`. An alert with two external addresses or with no
   flow always gets the model.
2. The rule has `rule_prior_min_runs` model false positives in the last 7 days.
   The minimum is 5. No other model verdict of the rule falls in that window.
   One run is less than 24 hours old, so every rule gets one real run a day.
3. Neither host carries an open lead or an observation newer than 24 hours.
4. The alert is not critical and carries a severity label. Detection tuning
   nominates the rule. No analyst ever overrode a verdict of the rule.
5. A rule-prior run records no recommended action and never acknowledges in
   Security Onion.
6. A random share of covered alerts still gets a real run. The share is
   `rule_prior_sample_rate`, 0.02 by default. A real run that disagrees with the
   prior suspends the prior for the rule. An analyst clears the suspension on the
   Detection tuning panel.

An alert with an address of a party of an open campaign always gets the model.
The reason is `campaign_machine`. A campaign that an analyst closed holds no machine. The check
reads the stored campaign rows.

`rule_prior_mode` is `off`, `shadow` or `live`. A change applies with no restart.
`shadow` is the default. In `shadow`, the model runs as before. The `rule_prior_decisions` table records
what the prior would decide, why the prior did or did not apply, and the real verdict.
In shadow every covered alert gets a real run, so every disagreement suspends
the rule. In `live` a covered alert that the sample did not pick gets a
rule-prior run and no model call. The Detection tuning panel shows the covered
alerts, the agreements, the disagreements and the suspension per rule. The panel
splits the covered alerts and the disagreements into two internal addresses and a known
external address.

### The standard loop

The pipeline runs the web search that the loop used to spend a turn on. If an
external indicator has no enrichment answer, the pipeline searches the indicator
before the loop. The pipeline puts the result in the loop's message. The loop does not repeat
the search. A failed search leaves the condition in place, and the loop can still search.

The standard class sends the prompt sections and the tool schemas that the
alert's planes make useful. A plane is a fact about the enriched alert context. The planes are
a flow, an external endpoint, an internal pair, host logs or an attack-class rule,
a payload, a file hash, ICMP and a decoy. A flow to the internet gets no Kerberos
rule and no PsExec example. The other investigator tools stay registered with
deferred loading. The loop's message names these tools. One `search_tools` call loads
a tool for the next turn. The deep class keeps the whole prompt and every
schema.

### The Oracle

The setting `oracle_rule_mode` selects the rule that sends a verdict to the
Oracle. The default is `shadow`.

- `classic` is the verdict-class rule from before stage 1. The classic rule sends a
  needs_more_info verdict, a verdict other than true_positive on a malware or
  attack rule, and a confidence below 0.6. The reasons of the classic rule are
  `needs_more_info`, `malware_non_tp` and `below_confidence`.
- `uncertainty` sends an uncertain verdict. The uncertainty rule never sends a
  verdict because of the verdict class alone.
- `shadow` lets the classic rule decide. The run also records an
  `oracle_shadow` event with the reason that the uncertainty rule would give.
  No Oracle call comes from that event. Detection tuning shows the tally of the
  last 7 days.

Three reasons send a verdict under the uncertainty rule:

- `confidence_in_band`: the confidence is in the gate band, from 0.4 to below
  0.7. A coercing gate sets a verdict that the gate could not ground to a confidence of 0.4. The gates let
  a verdict at 0.7 stand as confident.
- `template_split`: the decision template and the model disagree.
- `deep_needs_more_info`: a deep run ended with needs_more_info.

A verdict that the template and the model agree on at 0.7 or above never goes
to the Oracle. A cheap run and a rule-prior run never go to the Oracle under either rule. The opt-ins
`oracle_escalate_needs_more_info`, `oracle_escalate_malware_non_tp`,
`oracle_skip_after_confident_loop` and `oracle_escalate_below_confidence` narrow
both rules. These opt-ins never add an escalation. The `oracle_escalation` audit row names
the reason and the rule mode.

One reason holds in each rule mode: `fallback_route`. Each run records what
served the calls, in the `served_model` field of the report: the gateway model
groups, the models that the calls asked for and a fallback mark. Only the gateway says
what a fallback is. A call is a fallback when the fallback count of the gateway
is above zero, or when the model group that served the call is not the model
that the call asked for. The setting `analyst_model` is no test, because two
configured names can share one backend. A run with a fallback call carries the
mark, and the report page shows the mark. A run with no attribution reads "not
recorded" and has no mark. A true positive from a marked run goes to the
Oracle. A verdict from a marked run that changes an earlier verdict of the same
alert or network session also goes to the Oracle. A cheap run and a rule-prior
run stay local.

An Oracle verdict that changes the local verdict needs evidence. The Oracle
must cite an id that resolves to evidence that the local run retrieved beyond
the alert. That evidence is an event in the enriched alert context or a document in the
tool results of the loop. With the
tool loop on, a successful tool call of the Oracle also counts. Without evidence,
the `oracle_adjudication` row records the answer as an opinion with
`override_withheld`. The local verdict stands, and the automatic acknowledge never
fires on that investigation. A citation resolves only by membership in the retrieved ids.
A substring of the payload text does not count.

The host history gate does not run on an Oracle verdict. That gate changes a
local true positive that rests only on the alert history of the host. An Oracle
true positive that changes the local verdict must cite evidence beyond the
alert, as the rule above says. When the gate changed the local verdict, the
local summary that the Oracle reads starts with that change.

A gate that changes a verdict keeps the text of the model. The report
carries the change in the `verdict_change` field: the gate, the verdict before
and after, the reason and the missing evidence. The report page prints the
change as one labeled line under the headline. Open questions lists the
missing evidence.

The headline never contradicts the final verdict. A gate that changes the
verdict takes the headline from the model. The stored summary is then a sentence
of soc-ai and the reason of the gate. The first sentence is "The evidence does not
support the answer of the model." The text of the model moves to the
`model_summary` field of the report. The report page prints that text under the
label "The model wrote". Each list reads the stored summary and the stored
headline.

Some gates have a more exact first sentence. A gate that sets a settled verdict,
for example a false positive, leads with its reason. The decoy gate, the baseline
gate and the session gate also lead with their reason. The machine name check
writes its own summary.

A reader that is a model needs the facts of the alert, and the sentence of
soc-ai holds none. So the chat of the investigation, a later investigation, a
hunt and a runbook draft read the text of the model. The label "The model wrote"
and the verdict change stand beside that text. The reason of a recommended action
has the same label on the page. After an analyst verdict, the text before that
verdict holds the sentence of soc-ai and the text of the model.

This rule reverses an earlier rule. Until release 1.6.3, a gate that lowered a
claim to needs more info left the sentence of the model as the headline. That
sentence can state a threat that the final verdict does not hold. soc-ai applies
the new rule to an older report when it reads the report.

A failed adjudication writes an `oracle_adjudication_failed` row with the HTTP
status, the error class and the gateway's message. The message is
secret-scrubbed. The classes are `quota`, `5xx`, `4xx`, `timeout`, `transport`,
`refused`, `unparseable`, `serialization`, `blocked` and `paused`. The reason
`no_parseable_verdict` means that the last attempt got a 200 with no verdict in
the body.

The Oracle route pauses if the gateway answers with a usage limit, or with
three server errors in a row. A route is the gateway URL and the Oracle model.
The pause lasts until the reset time that the message, the `retry_after` field
of the JSON body of the answer or the `Retry-After` header names. The field holds
seconds or an ISO time. A safety bound cuts the wait to 7 days. With no reset
time, the pause lasts one hour. During the pause soc-ai makes no Oracle call.
soc-ai writes an `oracle_skipped` row for each escalation, with the reset time, and
the local verdict stands. A run whose Oracle call failed, or whose escalation
the pause skipped, is in the Oracle retry queue. When the pause is over, the
auto-triage sweep starts a new run of the same alert or finding, and that run
escalates again. The cap is a count for all time: one alert or finding gets two
new runs after a quota, server, timeout or transport failure, and one new run
after a refusal. A skipped escalation is no failed call and does not use the
cap. A subject that cannot run leaves the queue, and the run records the
reason in an `oracle_retry_dropped` row: the hunt of a finding is gone, the
grid no longer holds the alert, or the alert is acknowledged or escalated. The
queue also skips a subject with an analyst verdict or an analyst action. The
doctor and the preflight show an "oracle route"
row. The bell gets one row for each pause, and the webhook gets one message.
`notify_on_oracle_failure` turns both off.

### Run counters

Every triage run, hunt and lead hunt stores a record of the cost. The record holds the
model requests, the input and output tokens, the tool calls, the Elasticsearch
searches, the wall time and the class. `soc-ai usage --days N` prints the table per entry
point. An older run reads the tokens and the tool calls from the stored events.
A number the store does not hold prints as a dash.

## Models & routing

- soc-ai reaches a model through a LiteLLM gateway over an OpenAI-compatible
  surface. The code is `_build_provider` and `build_*_model` in
  `soc_ai/agent/models.py`. A Nemotron-specific model profile,
  `_nemotron_profile`, adjusts the tool-call behavior for the served models.
- A single analyst model feeds the investigator, the synthesizer, the hunt agent
  and the chat agent. `ANALYST_MODEL` names the analyst model, and `HEAVY_MODEL` is the
  legacy alias. The code reads `settings.analyst_model` in
  `soc_ai/agent/models.py`. The pre-1.0 split into a fast model and a heavy model
  is gone. The opt-in Oracle is the only second model. soc-ai reaches the Oracle
  over raw HTTP, outside the pydantic-ai path.

## Tools & the read/write split

soc-ai registers every tool function in a global registry,
`soc_ai/tools/_registry.py`, with a `read_only` flag. `soc_ai/agent/toolset.py`
owns the read-tool surface alone. The module owns the wrapping, the dedup, the
result clamping and the per-role registration. The module defines every `t_*`
tool once and exposes the tools per role through
`register_read_tools(agent, ctx, role)`. Closures over the runtime
`InvestigationContext` keep the model-facing signatures semantic, so no `auth` or
`elastic` parameter reaches the schema.

- **Read tools** auto-execute. The read tools include `t_query_events_oql`,
  `t_query_cases`, `t_query_detections`, `t_query_zeek_logs`, `t_get_playbooks`,
  `t_get_event_raw`, the `t_enrich_*` family, `t_lookup_runbook`, and more.
- **Write tools** are `ack_alert`, `escalate_to_case` and `add_case_comment`.
  soc-ai never exposes the write tools to the model for execution. The report
  *recommends* the write tools. The write tools run only through the audited
  `execute_write_tool` in `soc_ai/tools/write_exec.py`, on an explicit analyst action.

A tool wrapper clamps the result size and `max_results` to protect the context
window of the model. The wrapper dedupes an identical call inside one run. The
wrapper translates an exception into a structured error payload and keeps the
stream alive. The dispatchable surface of Phase D is the `PHASE_D_TOOLS` tuple that `toolset.py`
exports.

## OQL trust boundary (`soc_ai/so_client/oql.py`)

This module is the boundary between a model-generated query string and
Elasticsearch. Raw OQL never reaches ES. The pipeline is:

1. `parse_oql` splits the query on the top-level `|`. The function parses the
   boolean filter into a typed AST with a Lark grammar. The function parses the
   pipe stages with a regex.
2. `validate_oql` walks the AST. The function rejects any field that the whitelist
   `oql_fields.json` does not hold. The function rejects a repeated or unsafe pipe
   stage. The function caps `head` at a hard ceiling of 10,000 rows.
3. `query_events_oql` reads the field types of the grid with `_field_caps`
   for the fields that a correction needs. `soc_ai/so_client/query_forms.py`
   then writes a wildcard of whole octets on an IP field as the CIDR. The module
   writes a time with a space on a date field as ISO 8601 in UTC. Any other
   wildcard on an IP field is a query error with a CIDR hint. The tool result
   states each rewrite. With no answer from the grid, the query goes as written.
4. `ast_to_es_dsl` translates the validated AST into an ES search body. A sort
   gets the `unmapped_type` of the field type of the grid.

`query_events_oql` also excludes synthetic-eval documents by default. The tool
matches these documents on `synth.scenario_id`, so no fixture leaks into a real response.

A query that the grid rejects for the type of a field raises
`GridQueryRejectedError`. The tool boundary in `soc_ai/agent/toolset.py` returns
the reason `query_rejected` with the reason text of Elasticsearch. A known reason
also gets a hint. A hunt does not count a rejected query as a grid failure. A
console route that runs an analyst query answers 400 `query_rejected`.

## Write-action flow (`soc_ai/tools/write_exec.py` → `execute_write_tool`)

1. The pipeline executes no recommended write. The pipeline lists the write tools
   in `TriageReport.recommended_actions`, and that list is advisory. The
   automatic acknowledge of step 2 is the one write that the pipeline executes.
2. The analyst executes a recommendation from the report through the actions API
   at `POST /api/v1/investigations/{id}/actions/{index}/execute`. The group
   acknowledge, the group escalate and the automatic acknowledge use the same
   path. The automatic acknowledge is off by default. The automatic acknowledge
   gates on the confidence, the citations and whether the investigation retrieved
   anything.
   The automatic acknowledge also holds a high-stakes alert: a critical or high alert,
   an alert with an exploit, attack or malware signal, and a decoy alert. A high
   Suricata alert of the classification policy violation or inappropriate
   content, with each signature severity Informational, is not high-stakes for
   the severity alone. A standing rule decision lifts that one hold for one
   rule. The term is `rule_decision_days`, and the default is 30 days. The
   decision ends after the term or when the analyst ends the decision. A true
   positive verdict on an investigation of the rule ends the decision at once.
   Every other guard stays. Set `auto_ack_fp_enabled=true` to turn on the
   automatic acknowledge.
3. Every execution runs through `execute_write_tool`. The function accepts the 3
   write tools, `open_finding_case` for the escalate of a promoted finding, and
   `open_campaign_case` for the one case of a campaign. The escalate of a group
   on Alerts uses `open_group_case` for each rule and machine pair. A later
   escalate uses `attach_to_case` while that case is open. The press of an
   escalate card uses `attach_to_case` for the other alerts of its pair. No
   report can name one of these four tools. The route builds the arguments from the store and
   from the alerts on the grid. The function audits fail-closed, so soc-ai writes the audit *intent*
   record before soc-ai touches Security Onion. The function is idempotent for an
   action that already ran. A persisted `action_executed` event, or an
   already-acked alert, returns ok-with-note, and soc-ai does not write twice.

[SAFETY_MODEL.md](SAFETY_MODEL.md) holds the full specification.

## Post-synth validators

The pipeline runs a model-agnostic validator chain on the final report before the
pipeline emits the report. The chain is `_synth_first_post_validate` in
`soc_ai/agent/gates.py`. The chain runs citation validation and capping. The chain
runs a verdict floor rewrite, so a sub-floor confidence becomes `needs_more_info`.
The chain runs targeted downgrades, for example on a solicited internal ICMP echo
reply. The chain runs the malware-label payload gate, GATE A. The chain runs the
hard evidence gate. A verdict with no tool call, no dispositive template that
cites the grounds of the template, and no IOC or pivot hit becomes `needs_more_info`.

These validators are graders. The validators reshape the report
deterministically, and the validators never retry the model.

The chain deliberately treats 2 things as no evidence at all. Coverage over an
empty citation set reads `0.0` with a `vacuous` marker. A report that cites
nothing therefore meets no coverage threshold. The confidence cap skips the
vacuous case. The evidence gate handles a report that cited nothing. A template
that settles an alert must also have the grounds of the template on the record. A
dispositive template therefore lends the `cited_evidence` of the template to a
report that cited nothing, and the marker is `template_grounds_adopted`.

## Reasoning-trace handling (`soc_ai/agent/reasoning.py`)

A served reasoning model emits `<think>…</think>` blocks. The reasoning module
strips these blocks from the user-facing content and routes the blocks to the
audit trail. With `AUDIT_REDACT` on, the blocks pass through the redactor first. The panel summary never
shows a trace.

## Audit pipeline (`soc_ai/audit/`)

`AuditLogger` mirrors every `StepEvent` to a monthly Elasticsearch index,
`{AUDIT_INDEX_ALIAS}-YYYY.MM`. When the cluster has no free shard for a new monthly index,
`AuditLogger` writes the record to the newest audit index that exists. The hash chain
continues there. A failed audit write for a read, a triage or
an enrichment fails open, and the in-flight investigation continues. soc-ai
logs the write error and keeps the record in the table `audit_outbox` of the
store. The watcher of the audit writes sends the waiting records in order, each
30 seconds. [AUDIT-CHAIN.md](AUDIT-CHAIN.md) describes the marks of a late record.

A failed audit write for an action that changes SO state fails closed by
default. Those actions are acknowledge, escalate, comment and automatic
acknowledge. `AuditLogger` raises `AuditWriteError`, and the action aborts. Set
`AUDIT_FAIL_CLOSED=false` to make these writes fail open too.

The console writes one record for each account action and each setting change.
These records fail open, also with `AUDIT_FAIL_CLOSED=true`. The operator must
be able to repair the audit trail from the console while the trail is down.
[SAFETY_MODEL.md](SAFETY_MODEL.md) lists the record types and the fields.

The redaction in `audit/redact.py` runs before each write. `AUDIT_REDACT` is on by default.
[SAFETY_MODEL.md](SAFETY_MODEL.md) holds the schema and the redaction policy.

## MCP server (`soc_ai/mcp_server/`)

A FastMCP server exposes the read-only tool subset to an MCP client. Start the
server with `python -m soc_ai.mcp_server`. The server never registers the 3 write
tools. The server reuses the same tool functions as the FastAPI path.

## Local enrichment (`soc_ai/enrichment/`)

Local enrichment makes no call at runtime. soc-ai loads the blocklists, the
MaxMind GeoLite2 databases and the vendored cloud-provider prefix lists from
disk. The blocklists are URLhaus, ThreatFox, Feodo, the Tor exit list and the
operator seed. MaxMind GeoLite2 supplies the ASN database and the City database.
The operator downloads those two files by hand.

The `soc-ai blocklists refresh` CLI subcommand refreshes the blocklists and the
cloud prefixes.

soc-ai wraps every enrichment source, so a missing or stale source degrades triage

and never blocks triage. MISP is the one optional network lookup, if the operator
configures MISP.

## Offline eval harness (`soc_ai/eval/`)

The harness sits outside the request path. The harness samples real alerts and
can inject synthetic true-positive scenarios into a lab index. Then the harness
runs the triage pipeline, sanitizes the output, and grades the output against
the Oracle. The Oracle call goes through the same LiteLLM gateway. That call is opt-in, and soc-ai sanitizes and refuse-gates the data
before the data leaves.

The request path can also call a third-party model, in 2 cases. The first case is the opt-in Oracle second
opinion, which has a separate sanitizer and refuse gate. The second case is an
analyst model that the operator points at a cloud provider. `ANALYST_CLOUD_REDACTION`
applies to that second case. The setting is off by default. With it on, some data still
leaves in clear, and [SAFETY_MODEL.md](SAFETY_MODEL.md#cloud-route-of-the-installer) lists
that data.

[`soc_ai/eval/synth_scenarios/README.md`](https://github.com/nuk3s/soc-ai/blob/main/soc_ai/eval/synth_scenarios/README.md)
documents the synthetic-scenario catalogue that the harness can inject.
