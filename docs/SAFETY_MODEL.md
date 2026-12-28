# Safety model

> Status: shipped. The analyst-executed write actions, the audit logger and the
> reasoning-trace feature are all live. The triage pipeline shows reasoning
> only if the analyst model emits a `reasoning_content` field, and that depends
> on the gateway config. The blocklist licenses are below.

## Tool classification

- A read tool auto-executes. soc-ai registers a read tool with `@tool(read_only=True)`.
- soc-ai registers a write tool with `@tool(read_only=False)`. The agent never
  executes one. The report *recommends* a write tool, and the analyst executes each
  one explicitly through the actions API at
  `POST /api/v1/investigations/{id}/actions/{index}/execute`.
- Each write to Security Onion goes through the audited `execute_write_tool` in
  `soc_ai/tools/write_exec.py`. The actions route, the bulk presses, the group
  acknowledge, the case presses and the unattended writes below all call it.
- The press of a write button is the explicit act. An acknowledge has two
  buttons on the investigation page, on Needs you and on Investigations. Each
  writes on one press with no confirm. On Alerts, an acknowledge asks first for a
  true positive and for more than 20 groups. The
  label states the scope and the count of the write: "Acknowledge this alert"
  sends the scope `alert`, and "Acknowledge rule · 34 alerts" sends the scope
  `group`. The count comes from `GET
  /api/v1/investigations/{id}/actions/{index}/scope`. When that read fails, the
  label states that the count is not known. The press of the rule button sends
  the count of its label as `expected`. The server plans the group again at the
  press. A plan with another count writes nothing, and the route answers 409
  with the reason `ack_count_changed`. The console then reads the count again
  and states the new count on the button. The card "No automatic action" reads
  its count from `GET /api/v1/alerts/ack-group/scope`. Its press sends that
  count as `expected` to `POST /api/v1/alerts/ack-group`, with the same 409.
  soc-ai holds one lock for each alert during an acknowledge. A second press in
  the same process sends no second write. Escalate to case and Add comment open
  a confirm before the write.
- The escalate of a group sends the alerts of one rule and machine pair as one
  audited write. The audit record names each alert that is on the case, and
  each alert that is not.

## Unattended writes and egress

The table lists each write to Security Onion that runs with no press of the
analyst. It also lists each path on which data can leave the network. The Egress
policy panel of the Settings page lists nine of these paths. They are the
analyst model, the Oracle, the webhook, the reputation lookups and the web
search. They are also the page read, the runbook retrieval, MISP and the release
check. The panel has no row for the quality eval, the eval commands, the MCP
client, the public certificate order and the feed refresh. A setting in capitals
is an `.env` name. A setting in lower case is the field name of the same
setting.

| Path | Destination | What it writes or sends | When it runs with no press | Setting and default |
|---|---|---|---|---|
| Automatic acknowledge | Security Onion | `ack_alert` on the alert of the investigation | When an investigation ends with a false positive verdict that passes the guards of [Auto-acknowledge](#auto-acknowledge) | `auto_ack_fp_enabled`, off |
| Inherited acknowledge | Security Onion | `ack_alert` on each alert that inherits a false positive verdict and passes the checks of [Inherited acknowledge](#inherited-acknowledge) | On each sweep of auto-triage | `auto_ack_fp_enabled`, off. `auto_triage_inheritance_enabled`, on. A scheduled sweep also needs `auto_triage_schedule_enabled`, off. The day-1 question of `setup.sh` turns the schedule on by default. |
| Case comment of a campaign | Security Onion | One comment on the case for each higher stage and each new party | After an analyst opened the case. It runs on each wake of the campaign refresh loop. It also runs on each read or change of a campaign that rebuilds the campaigns. | No setting. The comments start after the case press of an analyst. |
| Audit records | The Elasticsearch of the grid, `soc-ai-audit-*` | The records of [Audit log hardening](#audit-log-hardening), the index template `soc-ai-audit-template` and the monthly index | The records: always. The template: at the first audit write after a start. The index: before the first record of a month. | No setting. `AUDIT_REDACT`, on, replaces the credentials that it knows and email addresses only. |
| Analyst model | The gateway at `LITELLM_BASE_URL` | The alert context, the prompts and the tool results of each investigation, hunt and chat | Auto-triage sweeps, lead hunts, campaign hunts, the investigations of hunt findings and scheduled hunts | Data leaves the network when the gateway routes the model to a cloud provider. `setup.sh` offers no cloud route in this release. See [Cloud route of the installer](#cloud-route-of-the-installer). `ANALYST_CLOUD_REDACTION`, off. `ANALYST_REDACTION_FAIL_CLOSED`, off. `auto_triage_schedule_enabled`, off. `lead_auto_hunt`, on. `hunt_findings_investigate`, on. `hunt_schedules_enabled`, off. |
| Oracle | The gateway, model `ORACLE_MODEL` | The redacted case of one verdict. With `ORACLE_TOOLS_ENABLED` on, also the redacted result of each read tool that the Oracle calls. A credential of captured traffic leaves as a marker. | When an investigation ends with a verdict that the escalation rule picks. The Oracle retry queue also starts an investigation again after its Oracle call failed or was skipped. Each scheduled sweep of auto-triage reads the queue. | `ORACLE_ENABLED`, off. `ORACLE_TOOLS_ENABLED`, off. The retry queue also needs `auto_triage_schedule_enabled`, off. A residue check blocks a payload in which it finds an internal identifier. |
| Quality eval | The gateway, the Elasticsearch of the grid | The analyst model triages a sample of 5 real alerts and one synthetic alert. With `ORACLE_ENABLED` on, the redacted events and report of each real alert go to the model `CLAUDE_ORACLE_MODEL` for a grade. The eval also writes the documents of the synthetic alert to `logs-synth-*` and deletes them after. [Writes of the quality eval](#writes-of-the-quality-eval) lists each write. | Once a day at `eval_nightly_hour_utc` | `eval_nightly_enabled`, off. `ORACLE_ENABLED`, off. `CLAUDE_ORACLE_MODEL`. `quality_nightly_n`, 5. `quality_nightly_synth_n`, 1. |
| Eval commands | The gateway: the analyst model and the model `CLAUDE_ORACLE_MODEL`. The Elasticsearch of the grid. | The analyst model triages each alert. `soc-ai validate`, `soc-ai validate-batch` and `soc-ai eval-nightly --graded` send the redacted events and report of each real alert to `CLAUDE_ORACLE_MODEL` for a grade. `soc-ai validate-batch` also sends each synthetic alert. Its report step and `soc-ai eval-report` send the alert ids, the verdicts and the critiques of the batch. [Writes of the quality eval](#writes-of-the-quality-eval) lists the writes. | Never. An operator types the command. | No setting. The commands send this data with `ORACLE_ENABLED` off too. `--local` of `validate-batch` skips the grade and the data of the report step. `--no-meta` skips only the data of the report step. A residue check blocks a payload in which it finds an internal identifier. |
| Webhook | `NOTIFY_WEBHOOK_URL` | A title, a body and a link. A true positive notice holds the summary of the investigation. A hunt notice holds the title of a threat finding. soc-ai does not redact the body. | On a true positive at or above `notify_tp_confidence_threshold`, a hunt threat and a fault of soc-ai | `NOTIFY_ENABLED`, off, and a webhook URL. Each trigger has a `notify_on_*` setting, and each one is on. |
| Reputation lookups | Shodan (`internetdb.shodan.io`, `api.shodan.io`, `cvedb.shodan.io`) and GreyNoise (`api.greynoise.io`) | One public IP address or one CVE id. GreyNoise and Shodan host also get their API key. | When the model calls the tool | `ALLOW_ONLINE_ENRICHMENT`, off |
| Web search | SearXNG at `SEARXNG_URL`, then public search engines | The query that the model writes, with each internal part removed. soc-ai refuses a query with nothing external left. | When the model calls the tool | `WEB_SEARCH_ENABLED`, off |
| Page read | crawl4ai at `CRAWL4AI_URL`, and the host of the URL | The URL that the model writes, with each internal query parameter removed. soc-ai refuses an internal host before any DNS query. The soc-ai host also sends a DNS query and a first request to the checked address. | When the model calls the tool | `CRAWL4AI_ENABLED`, off |
| Runbook retrieval | The gateway | Runbook text and search queries. `ANALYST_CLOUD_REDACTION` redacts them. | On each runbook search of the model. A runbook save also sends the runbook. | `RAG_EMBED_MODEL` and `RAG_RERANK_MODEL`, empty |
| MISP | `MISP_URL` | Each indicator of an enrichment, except an internal IP address, and the MISP API key | On each enrichment, also the enrichment at the start of each investigation | `MISP_URL`, empty. Data leaves the network only when the MISP host is outside it. |
| Release check | `api.github.com` | Nothing about the deployment. soc-ai fetches the latest release tag. | Never. An admin presses Check for updates. | `UPDATE_CHECK_ENABLED`, off |
| MCP client | The MCP client that starts `python -m soc_ai.mcp_server`, and the model of that client | The result of each read tool that the client calls: alerts, events, cases, detections, playbooks, runbooks and enrichment. soc-ai does not redact it. | On each tool call of the client | No setting. The server is off until an operator or a client starts it. Data leaves the network when the client sends it to a cloud model. |
| Public certificate order | Let's Encrypt, a public certificate authority | The domain name of `SOC_AI_DOMAIN`. The authority also writes the name of each certificate to public logs. | When Caddy starts with no valid certificate, and at each renewal | `SOC_AI_DOMAIN`, empty. With a domain, an empty `SOC_AI_CADDY_TLS` orders a public certificate. `scripts/tls-proxy.sh enable <domain>` writes both settings. Its source `auto` leaves `SOC_AI_CADDY_TLS` empty, and `auto` is its default. `HTTPS_DOMAIN` and `HTTPS_CA` are keys of `setup.conf`. `setup.sh` gives them to the script, and the default of `HTTPS_CA` is `internal`. |
| Feed refresh | abuse.ch, the Tor Project, AWS, Google Cloud, Microsoft and Cloudflare | The abuse.ch key. Nothing about the network. | Once during the install, and from the cron file of `scripts/cron.d/` after the operator installs it | The operator runs `soc-ai blocklists refresh`. `setup.sh` asks before the first refresh. The default answer runs the refresh, and `./setup.sh --auto` runs it with no question. |

## Auto-acknowledge

Three writes to Security Onion run with no press of the analyst at the time of
the write. [Unattended writes and egress](#unattended-writes-and-egress) lists
each one with its setting.

- The automatic acknowledge of a false positive. `auto_ack_fp_enabled` turns it
  on, and the default is off. It runs when an investigation ends. This includes
  an investigation that an analyst started.
- The inherited acknowledge. A sweep of auto-triage acknowledges the alerts that
  inherit a false positive verdict from an earlier investigation. It needs
  `auto_ack_fp_enabled` and `auto_triage_inheritance_enabled`. The second
  setting is on by default.
- The comment on the case of a campaign. After an analyst opens a case for a
  campaign, soc-ai adds comments to the case. It adds one comment for each
  higher stage and one for each new party of the campaign. No setting turns off
  this comment.

soc-ai also writes its audit records to the Elasticsearch of the grid. No
setting turns off these writes.

The automatic acknowledge writes `ack_alert` for a confident false positive
through `execute_write_tool`.

The write needs a false positive verdict with a confidence at or above
`auto_ack_fp_threshold`. The investigation must have retrieved evidence, and the
report must cite evidence that resolves. An analyst verdict other than false
positive holds the write. An earlier true positive investigation of the alert
and an Oracle dissent also hold the write. A blocklist hit or a MISP hit on an
indicator of the alert holds the write with the reason `ioc_hit`. When soc-ai
cannot read the blocklist and MISP results, it holds the write with the reason
`ioc_unread`. The causes are:

- A blocklist or MISP lookup failed.
- An address of the alert has no enrichment record.
- The enrichment of an indicator stopped with an error.
- The grid query for the records of the connection failed. soc-ai then reads no name and
  no file hash of the connection.

For a failed grid query, the event names the cause `flow_unread`. The
investigation card then tells the analyst to investigate the alert again.

The event `auto_ack_skipped` of a hold `ioc_hit` names each indicator with a hit in
`indicators`. The field `indicator_feeds` names each feed that lists it, and MISP is
one of the names. The event of a hold `ioc_unread` names each indicator with no result in
`indicators`. For an alert that inherits a verdict, the record on the source
investigation names the indicators and the feeds. The service log names the feeds of
its own hits.

A threat feed holds the write only when soc-ai loaded it and it lists an indicator:

- A feed that is not loaded holds nothing. With no loaded feed and no MISP, soc-ai
  acknowledges with no reputation check. One exception exists. When an entry of a feed
  file stops the load, soc-ai keeps the entries before it. A hit on one of these entries
  holds the write.
- A miss on a stale feed holds nothing. A hit on a stale feed holds the write.

While MISP does not answer, a write that needs a new MISP result waits for a person.
In two cases soc-ai still writes:

- The alert has no external address, no domain name and no file hash. The Zeek records
  of its connection also have none. soc-ai then sends nothing to MISP. An example is a Sigma
  alert that names only a host.
- The alerts inherit from an investigation that read each indicator before the
  failure. The inherited acknowledge uses that stored result.

The hold can last longer than the failure of MISP. The failed lookup stays in the
record of the investigation. Each alert that inherits from it stays open, also after
MISP answers again. soc-ai does not investigate the group again while that
investigation is inside the window `webui_inherit_window_days`. An analyst can end the
hold earlier. The analyst investigates one alert of the group again, or acknowledges
the alerts.

The refresh downloads URLhaus, ThreatFox and Feodo only with `ABUSE_CH_AUTH_KEY`.
Without the key, it downloads the Tor exit list only, and that list holds addresses
only. The seed list of the operator needs no key. It can match an address, a name
and a SHA-256 file hash. The `blocklists` row of the doctor names each feed that is
absent, stale, or not loaded. The same rules apply to the inherited acknowledge.

These indicators can hold the write:

- The source address, the destination address, the TLS server name and the HTTP
  host of the alert document. The DNS name and the DNS answers of the alert
  document are also such indicators. So are its MD5, SHA-1 and SHA-256 hashes of
  a file and of a process. When a field holds a list of addresses, each address
  counts. For a Sigma alert, soc-ai also reads these values
  from the document that the rule matched. soc-ai does not read the `dns` block
  of a Suricata alert, because Suricata writes the text of the rule there.
- The names, the DNS answers and the file hashes in the Zeek records of the same
  connection. The names are the DNS names, the TLS server names and the HTTP hosts. The
  hashes are MD5, SHA-1 and SHA-256. An alert with no community ID has no such
  records.

soc-ai does not read the names that only the `message` or the packet payload of a
Suricata alert holds. An example is a TLS server name in the EVE JSON text of the
`message` field. The automatic acknowledge finds such a name when a Zeek record of the
connection holds it. The inherited acknowledge reads no record of the connection, so it
does not find the name.

soc-ai reads the ten oldest documents of the connection. The time window starts 5 minutes
before the alert and ends 5 minutes after it. Another alert of the connection counts as
one of the ten documents. soc-ai does not record that the connection has more documents
than this limit. An
indicator that only such a document names does not hold the write. A Zeek record
that the grid indexes after the investigation also does not hold the write.

A record of another connection of the host does not hold the write. The one
exception is a Zeek behavior summary of the source or destination address, such
as a DNS tunnel profile. soc-ai reads it with the records of the connection. When the
connection has ten documents, each summary takes the place of one of the oldest ones.

The automatic acknowledge also holds a high-stakes alert. An alert is high-stakes when
one of these facts is true:

- The severity is critical or high.
- The classification names an exploit, an attack, malware or command and control.
- The rule name or a rule tag signals malware or an exploit.
- A deception sensor raised the alert.

A high severity alone does not make one alert high-stakes: a Suricata alert of the
classification policy violation or inappropriate content, with each signature
severity Informational.

An analyst can lift the hold for a high-stakes alert for one rule with a standing
rule decision. soc-ai then acknowledges a later false positive of that rule with no
person, also for a critical, malware or exploit alert. The term is
`rule_decision_days`, and the default is 30 days. The decision ends after the term or when the analyst ends the decision. A true positive
verdict on an investigation of the rule ends the decision at once. Every other guard
stays. In a later sweep, the decision does not lift the holds `ioc_hit` and
`ioc_unread`. The press that makes a decision also acknowledges no alert with a
known blocklist or MISP hit.
[Rule decision and a feed hit](#rule-decision-and-a-feed-hit) states that rule. soc-ai
refuses a standing decision for a rule that holds a true positive verdict. soc-ai
also refuses a standing decision while `auto_ack_fp_enabled` is off. The rule
decision "Leave open" writes nothing to Security Onion and lifts no hold.

### Rule decision and a feed hit

An analyst can acknowledge the open false positives of a rule with one decision.
The decision acknowledges once, or it is a standing decision. Neither type
acknowledges an alert with a known blocklist or MISP hit. The option for weak
evidence does not change this rule.

soc-ai leaves these alerts open:

- The alert of an investigation with the hold `ioc_hit`, or with a blocklist or
  MISP hit in its stored enrichment.
- The alert of an investigation when the blocklist that soc-ai holds now lists an
  indicator that the investigation looked up. The two addresses of the
  investigation count too.
- An alert that inherits the verdict of such an investigation.
- An alert with the same rule and the same two machines as such an investigation.
  This applies also when the investigation is not an open false positive now. An
  archive and a
  later attempt on its alert do not take back the hit. The newest complete
  investigation of each alert decides. A pipeline fallback is no such
  investigation.
- An open alert of the rule whose document names an indicator on the blocklist
  that soc-ai holds now. The scan of the grid reads the last 30 days and at most
  2,000 alerts. The scan does not read an alert with no address and no host. For
  such an alert, only the indicators that its investigation stored count.

This check sends no request to MISP. It uses the MISP results that each
investigation stored. An inheriting alert can name an indicator that no
investigation looked up in MISP. The press of a decision can acknowledge such an
alert, and no count states it. With MISP on, a sweep holds the same alert with the
reason `ioc_unread`.

An investigation of an operational Zeek notice has the rule name `zeek.notice`. An
investigation of an ATTACK notice from release 1.6.3 or earlier, or one whose name
soc-ai could not read, can have it too. The name covers each type of notice, so a
decision on it acknowledges only the notices that have an investigation. The count
of the feed hits also holds the other notices that a sweep recorded as `ioc_hit`. A
notice with no hit and no investigation also stays open, and no count states it.

The true positive checks of a decision on `zeek.notice` also count a true positive
of each ATTACK notice, under the name of its notice. A decision on the name of an
ATTACK notice does not count an earlier true positive with the name `zeek.notice`.

The page of the rule gets the count of these alerts and the reason in the plan of
each choice. The record of the decision and its audit record hold the count too.
To acknowledge one of these alerts, select it on the Alerts page and press
Acknowledge.

An investigation can have the hold `ioc_unread` and no known hit. A decision
acknowledges its alert only when the analyst also selects the weak evidence.

### Inherited acknowledge

Auto-triage also acknowledges the alerts that inherit a false positive verdict
from an earlier investigation. An alert inherits the verdict of an investigation
of the same rule and the same source and destination addresses. An alert with no
address inherits from an investigation of the same rule and the same host. The
investigation must be inside the window `webui_inherit_window_days`, and the
default window is 7 days. soc-ai does not investigate the alerts that inherit
the verdict. A sweep runs on the schedule when `auto_triage_schedule_enabled` is
on. That setting is off by default, but the day-1 question of `setup.sh` turns it
on when the operator keeps the default answer. A sweep also runs when an analyst
presses Auto-Investigate. No setting caps the count of alerts that one sweep
acknowledges by inheritance. `auto_triage_max_targets` caps the investigations
of a sweep only.

The inherited acknowledge checks these conditions:

- The source investigation has a false positive verdict with a confidence at
  or above `auto_ack_fp_threshold`.
- The source investigation retrieved evidence. When the store does not answer,
  the sweep acknowledges no alert.
- The report of the source investigation cites evidence that resolves. The
  automatic acknowledge uses the same function.
- The Oracle did not dispute the source verdict. A stored Oracle answer of
  another verdict that the override gate did not withhold also holds the write.
  The reason is `oracle_other_verdict`.
- The source investigation recorded its blocklist and MISP results, and they
  hold no hit. A hit holds each alert of the group with the reason `ioc_hit`. No
  recorded result holds each alert with the reason `ioc_unread`. A blocklist or
  MISP lookup of the source that failed holds each alert with the same reason.
  A failed grid query for the records of the connection of the source alert also holds
  each alert with this reason.
- soc-ai can read the source investigation. When it cannot, it holds each alert
  of the group with the reason `source_unread`.
- The alert is not acknowledged yet.
- No analyst set a verdict other than false positive on the alert.
- No earlier investigation of the alert leaned true positive. This check does
  not read the source investigation.
- No complete investigation of the alert itself gave a true positive or needs
  more info. An older one holds the alert too, also when a newer one gave a
  false positive. The reason of this hold is `own_verdict`. When the store does not
  answer, the reason is `own_verdict_unread`. A pipeline fallback of the alert
  holds nothing, because a fallback is a failure.
- The automatic acknowledge did not hold the false positive of the alert
  itself. Such an alert has an `auto_ack_skipped` event on its own newest
  complete investigation and no acknowledge that Security Onion accepted. A later
  investigation
  that failed, still runs or was cancelled does not end this hold. The reason
  of this hold is `own_hold`. A hold for a high-stakes alert is not such a hold,
  because the sweep does that check again with the standing rule decisions.
- No indicator of the alert itself is on the local blocklist. The check reads
  the same values of the alert document as the automatic acknowledge. It uses the
  blocklist that soc-ai holds at the time of the sweep, also for an indicator
  that the source investigation read. A hit holds the alert with the reason
  `ioc_hit`. When MISP is on, an indicator that the source investigation did not
  read holds the alert with the reason `ioc_unread`.
- A Zeek notice has the same note as the alert of the source investigation. This check
  applies when the alert query puts the notices of each note in one group with the name
  `zeek.notice`. When soc-ai cannot read the alert of the source investigation, it holds
  the notice. The reason of this hold is `other_notice`. The service log names it, and
  the source investigation gets no record.
- The alert is not high-stakes. A standing rule decision lifts this hold, as for
  the automatic acknowledge.

soc-ai records each alert that it leaves open with the reason `ioc_hit` or
`ioc_unread`. The fact can be a fact of the alert itself or of the source
investigation. The same applies when the source investigation recorded no blocklist
and MISP results. The record is one `inherited_ack_hold` event on the source
investigation for each reason. It names at most 200 alerts. Each alert has one entry
with its indicators in `indicators` and the feeds of each hit in `indicator_feeds`.
The own alert of the source investigation has no entry, because its `auto_ack_skipped`
event states the hold. A sweep that finds the same alerts and feeds writes nothing. The record goes to the soc-ai store and
writes nothing to Security Onion. The Alerts page, Needs you and the page of the
rule show each such alert until one of these facts is true:

- Security Onion shows the alert as acknowledged, or no longer holds it. soc-ai stores
  the result of its own acknowledge at once. It reads the state of each other alert
  again after 5 minutes.
- An investigation of the alert itself is complete.
- The source investigation is older than `webui_inherit_window_days`, is archived,
  or is no false positive any more.
- A newer investigation of the same rule and pair gave another verdict. The alert
  then inherits that verdict.

Needs you does not show the alerts of a rule that an analyst muted or left open.
A hold with the reason `source_unread` or `own_verdict_unread` gets no record,
because the store did not answer. The service log names it.

The inherited acknowledge does not check these conditions:

- The names, the DNS answers and the file hashes in the Zeek records of the connection
  of each alert. The names are the DNS names, the TLS server names and the HTTP
  hosts. A hit on such an indicator holds the alert in two cases only. The alert
  document also names the indicator, or the source investigation recorded the hit.
  The enrichment of an
  investigation reads these records. The inherited acknowledge does not, because
  that is one grid query for each alert.
- A MISP event that came after the source investigation, for an indicator that
  the source investigation read. The check uses the MISP result that the source
  investigation recorded.

When the audit trail refuses one of these writes, soc-ai pauses the automatic
acknowledge at once. Security Onion does not accept a write when it refuses the
login, answers with a server error, or does not answer. After such a failure,
soc-ai writes the next alert. The pause starts only when the write of the next
alert fails too. This rule exists because one alert can get such an answer while
Security Onion accepts the other alerts. An answer to the write of the next
alert lets the sweep go on. When no other alert waits, one failure starts no
pause, and the next sweep writes the alert again. After the pause starts, the
sweep writes no other alert. After one minute, soc-ai tests one acknowledge. A
test that passes ends the pause, and the sweep acknowledges the other alerts.
When Security Onion fails the test, soc-ai writes the next alert, and an answer
to that write ends the pause. When that write fails too, or no other alert
waits, the wait doubles. A test that the audit trail refuses also doubles the
wait. The longest wait is 30 minutes. A scheduled sweep after the wait that
finds no alert to acknowledge also ends the pause. A sweep that an analyst
starts does not end it, because its filter can leave out the alerts that wait. A
failure of one alert, such as a 404, does not pause the acknowledge. The
Automatic acknowledge row and the Auto-Investigate panel of the Status page show
the pause, the cause, the count of alerts that wait and the time of the next
test. With automatic acknowledge off, they show no pause. The Alerts page shows
the same line while the pause is open. The log gets one warning when the pause
starts and one line when the pause ends.

### Writes of the quality eval

The quality eval starts in three ways: on the schedule of `eval_nightly_enabled`,
from the Run now button, and from the command `soc-ai eval-nightly`. Each way
investigates real alerts with the same rules.

The quality eval never acknowledges an alert, opens no case and adds no comment.
Two controls hold this. The eval turns `auto_ack_fp_enabled` off in its own copy
of the settings. The Security Onion client of the eval also refuses each write
before soc-ai sends a request. No setting removes the second control.

The commands `soc-ai validate` and `soc-ai validate-batch` also investigate real
alerts. The same two controls hold for them. These commands do not read
`ORACLE_ENABLED`. `soc-ai validate`, and `soc-ai validate-batch` without
`--local`, send the redacted case of each alert to the model
`CLAUDE_ORACLE_MODEL`. With `--synth-set`, the command
`soc-ai validate-batch` also writes synthetic alert documents to `logs-synth-*`.
It does not delete them. To remove them, run `soc-ai synth-clean`.

An investigation of the eval writes no audit records. Its events go to the batch
directory on the soc-ai host.

The eval makes these writes:

| Write | Destination | When | Setting and default |
|---|---|---|---|
| Synthetic alert documents | `logs-synth-*` on the grid | In each eval that finds a real alert and has an eligible scenario. soc-ai deletes each document by its id when the batch ends. After a failed delete, the first eval that starts 12 hours or more after the write tries again. To remove the documents earlier, run `soc-ai synth-clean`. | `quality_nightly_synth_n`, 1. The maximum is 3. The value 0 writes no document. |
| Audit record `quality_regression` | `soc-ai-audit-*` on the grid | When the result shows a new regression | No setting |
| Notice of the regression | `NOTIFY_WEBHOOK_URL`, and one audit record of the send | When the result shows a new regression | `NOTIFY_ENABLED`, off. `notify_on_quality_regression`, on. |
| Notice of an Oracle pause | `NOTIFY_WEBHOOK_URL`, with no audit record of the send | When an Oracle call of an eval investigation opens the pause of the Oracle route | `ORACLE_ENABLED`, off. `NOTIFY_ENABLED`, off. `notify_on_oracle_failure`, on. |
| Snapshot of the result | The table `quality_snapshots` of the soc-ai store. soc-ai first brings an older store to the current schema. | When a batch with at least one alert ends, also when its investigations fail | No setting |
| Record of the attempt | The table `quality_eval_attempts` of the soc-ai store | At the end of each eval from the schedule or the Run now button, also when the eval finds no alert or fails. The command `soc-ai eval-nightly` writes no such record. | No setting |
| Batch files | The batch directory on the soc-ai host | In each eval that starts a batch, also when the batch finds no alert | No setting |

### Acknowledge writes

Each acknowledge sends a date range to Security Onion, and Security Onion
searches that range for the alert before it writes. A caller that knows the
time of the alert sends one day on each side of it. The automatic acknowledge,
the inherited acknowledge, the bulk presses, the group acknowledge and the
acknowledge of an investigation know it. The Ack of an event row and the
Acknowledge of selected events send the time of each row. The time of the store
comes first. Security Onion reads the range in its
time zone, so soc-ai writes each bound as a clock time of that zone. A search
over 365 days took 67 seconds or timed out on a loaded grid. A search over two
days took 2 seconds or less. When the narrow search finds no open alert, the write
goes again once with 365 days. So an acknowledge never matches nothing with no
sign. The second write takes no retry, so it goes once on the wire. When it
lands, soc-ai logs a warning and counts it in `socai_ack_narrow_misses_total`.
A count that climbs shows a narrow range that misses on the grid. A write with
no known time sends 365 days. A narrow write that gets no
answer, or an answer that each next write gets too, takes no second write. The
time of the alert comes from the grid or the store, never from the model. It
only narrows the search, because the id of the alert picks the document.

The acknowledges of the console write one alert at a time. These are a bulk
press, a group acknowledge, a rule decision and the acknowledge of a campaign or
an investigation. They stop at the first failure that each next write meets too,
and at the first write that gets no answer. They also stop when the read after
that write finds the alert acknowledged. After a write with no answer, soc-ai
reads `event.acknowledged` of the alert in the grid, in two days around the time
of the alert. The write counts as landed when that read finds the alert
acknowledged. In each other case the write counts as not confirmed. Security
Onion can end the update after the read, so a read that finds the alert open
proves nothing. Only an answer of Security Onion makes a write failed. A 502 or
a 504 of a proxy to an acknowledge is no such answer. The next read of the grid
state settles a write that is not confirmed.

soc-ai also keeps a record of each write that Security Onion did not accept or
did not answer, with a cause that each next write meets too. Each write notes
its result there: the writes of the analyst, of a campaign, of a rule decision
and of auto-triage. The next write that Security Onion takes closes the record.
The record counts a write that can have landed as not confirmed. A read that
finds the result of such a write removes that write from the record. A restart
closes it too. While the record is open, the Security Onion row of the Status
page and the health status are degraded. The row states the type and the time of
the write. The API can answer the health check while Security Onion refuses the
writes, so the probe alone cannot show the fault. A pause for a Security Onion
failure also makes the row degraded, while Continuous Auto-Investigate and
automatic acknowledge are on. With one of them off, no scheduled sweep ends the
pause, so the row does not read it.

## Audit log hardening

soc-ai writes audit records to a monthly ES audit index, `soc-ai-audit-YYYY.MM`.
The index holds these records:

- The events of each investigation. These include each tool call and each tool
  result of the investigation. They also include the enriched context of the
  alert, the citation check, the transcript and the report.
- Each tool call of an MCP client through `python -m soc_ai.mcp_server`. soc-ai
  records each call as a `tool_call` / `tool_result` pair under a `mcp-*`
  session id with `user=mcp`.
- Each write to Security Onion, with its result.
- The records of the account actions, the setting changes, the chat actions,
  the bulk presses, the Oracle escalations and the notifications.

The index does not hold these items:

- The prompts that soc-ai sends to the model. The record types `llm_request`
  and `llm_response` exist, but no code writes them.
- The model calls and the tool calls of a hunt. The store keeps the events of a
  hunt.
- The model calls and the tool calls of a chat. The store keeps the messages of
  a chat.

**Where to read the records.** The console shows no audit record. Read the
records in the index `soc-ai-audit-*` with an Elasticsearch account that can
read it. The index holds the evidence of each investigation, so limit that
access.

**The name in a record.** The field `user` of an investigation record holds the
name that started the investigation. That is the username of the analyst, or a
name such as `auto-triage:scheduler` for a sweep. The records of an automatic
acknowledge hold `auto-ack`, because no person made it.

**Credentials in a record.** `AUDIT_REDACT` is on by default. soc-ai then
removes each credential of captured traffic before the write, in the forms that
[Egress redaction for a cloud model](#egress-redaction-for-a-cloud-model)
lists. The rule also covers the names of the fields in a payload. A marker such
as `[credential removed, 24 characters]` or `[REDACTED:secret]` takes the place
of the value. soc-ai also opens a base64 text, a URL-safe base64 text, and a hex
text. It removes the credentials and encodes the text again. The bytes of such a
payload then differ from the bytes on the wire. The original event on the grid
does not change.

These values stay in a record:

- A credential in a form that the list does not name.
- A credential in another encoding, such as UTF-16, or in compressed data.
- A credential in a base64 text that a second encoding changed. An example is
  `%2B` for a plus sign.
- A credential below five layers of base64 or hex.
- A number under the key `pass` or `secret`, because it can be a count. A number
  under a key such as `password`, `newPassword`, `pw`, or `api_key` leaves the
  record.
- A value that holds the mark of an exploit, because it is the evidence of the
  alert.

The records from before the release with this rule keep their text and the user
`unknown`. soc-ai does not change them, because a change breaks the hash chain.

These hardening properties apply:

- **Tamper-evidence through a hash chain.** Each record carries a monotonic
  `seq`, a `prev_hash` and a `hash`. The `hash` is a SHA-256 over the
  canonicalised record content and the hash of the previous record. Any edit,
  reorder, insertion or deletion of a record breaks the recomputed linkage.
  `soc_ai.audit.verify_chain(records)` recomputes the chain and reports the first
  broken `seq`. `soc_ai.audit.verify_chain_detail` also reports the TYPE of the
  break. A position that two writers claimed reads differently from a record
  whose content no longer matches the record's own hash. Read
  [Audit chain breaks](AUDIT-CHAIN.md).

    The hash chain shows that a record changed. The hash chain cannot stop the
    change. A privileged ES user can still alter records, and the change can be
    detected.
- **Atomic position claims.** soc-ai writes each
  record with `op_type=create` at a deterministic `_id` that soc-ai derives from the
  `seq`. The first writer to reach a position takes that position. Any other writer gets a
  version conflict and moves to the next position. Allocation and persistence are
  one atomic operation. That makes the chain safe in three cases. The first is a
  second process, such as a `soc-ai` command that cron runs beside the server.
  The second is a second logger in the same process. The third is a write whose
  acknowledgement never arrived. The in-memory head stays as a cache. soc-ai
  recovers the head from the most recent record on startup, so the chain continues
  across restarts.
- **Scheduled verification.** soc-ai re-runs the chain check on a schedule,
  daily over the last 7 days. `AUDIT_VERIFY_SCHEDULE_ENABLED` controls the
  scheduled check, and the scheduled check is on by default. The scheduled check
  reports a break to a human in 3 ways: an audit record, the notification
  webhook, and a standing entry on the in-app bell. soc-ai logs a verification
  that could not run, and soc-ai raises no alarm for that verification.
- **Audit write health.** The health status, the doctor and the
  scheduled check report failed audit writes. A series of failed writes raises one
  error line in the log, one notification and one entry on the bell. See
  docs/SECURITY-ONION-SETUP.md, section Audit write health.
- **Epoch-aware verification.** A restart is a legitimate reason why the chain
  cannot link all the way back. The `prev_hash` of a genesis record, at `seq=0`, is
  the all-zero hash by construction, so a genesis record never links to the
  previous epoch. From 2026-06-24 to 2026-08-16, a bug in chain-head recovery reset the
  head on every restart. The bug made that rare case happen 134 times. The fix
  landed on 2026-08-17.

    `soc-ai audit verify` and the Diagnostics "Verify audit chain" control check
    each restart boundary as a separate epoch. These checks do not report every
    boundary after the first as tamper. An all-clear that spans more than one epoch shows
    as a distinct state, amber and with no checkmark. Nobody can prove cross-epoch
    linkage, so soc-ai does not show such a result as one unbroken chain.
- **Fail-closed for mutating writes.** `AUDIT_FAIL_CLOSED=true` is the default.
  With this setting, soc-ai aborts an action that changes SO state if soc-ai
  cannot write the audit record for that action. Those actions are ack,
  escalate, comment and automatic acknowledge. Every acknowledgement and every
  escalation has an audit trail. The audit writes for a read, a triage and an enrichment
  stay fail-open. A record that fails open waits in the store of soc-ai. soc-ai
  writes it when the grid takes an audit write. The store holds at most 20,000
  waiting records, and soc-ai loses each record after that.
  [AUDIT-CHAIN.md](AUDIT-CHAIN.md) describes the marks of a late record. The
  records of account actions and setting changes also stay fail-open. *Account
  actions and setting changes* below states the reason.

**Credential of the audit index.** The audit writer uses the ES credential of
soc-ai. soc-ai has no setting for a separate audit credential. The audit index
is on a cluster that soc-ai can write to and delete from. A compromised soc-ai
or a compromised credential can therefore rewrite the audit records. The hash
chain shows such a change. The hash chain cannot stop the change.

### Account actions and setting changes

soc-ai writes one audit record for each account action and each setting change.
The record comes after the store write. The audit session is `accounts` or
`settings`.

| Action | Record type |
|--------|-------------|
| Create a user | `user_created` |
| Change the role of a user | `user_role_changed` |
| Disable or enable a user | `user_disabled`, `user_enabled` |
| Reset the password of a user | `user_password_reset` |
| Change the password of the signed-in account | `user_password_changed` |
| Create or revoke an API token | `api_token_created`, `api_token_revoked` |
| Save a setting, a connection setting, an API key or the webhook URL | `setting_changed` |
| Remove the override of a setting, or clear an API key or the webhook URL | `setting_cleared` |
| Lock a username or an address on the sign-in page | `sign_in_locked` |
| Lock the password change form of an account | `password_change_locked` |

Each record names the actor by username and role. A sign-in lock names the
actor `anonymous`, because the caller has no session. Each record also names
the target: a user id and a username, a token id and a token name, or a setting
key. A record for a setting that is not secret holds the old value and the new
value. The record writes each value as text, for example `true`, `12` or a URL.
Text gives the field one type in the audit index, also when soc-ai cannot
install the index template.

A text that starts like a date, for example `2026-12-13`, goes into the record
in quotes as JSON text: `"2026-12-13"`. A text that starts with a quote goes in
the same way, so a reader can tell the two apart. This applies to each text
field of these records, also to a username. The reason is date detection in
Elasticsearch. On an index with dynamic mapping, the first value of a new field
sets its type. A first value in date form sets the date type, and the grid then
refuses each later record with a name in that field until the next index starts.
soc-ai writes one audit index for each UTC month.

A username can have the form of an email address. While `AUDIT_REDACT` is on,
the redactor replaces each email address in the payload of a record, so such a
username shows as `[REDACTED:email]`. `AUDIT_REDACT` is on by default, because
the audit index is shared and an email address is personal data. The record of
an account still names the account by `user_id`. The `user` field of the record
is outside the payload, so it keeps the actor. A sign-in lock record has no
`user_id`, so it names only the address. Set `AUDIT_REDACT=false` to keep
these usernames in the records.

A record holds at most 2000 characters of one text value. soc-ai cuts a longer
value to 2000 characters and writes the full length in a second field, for
example `new_length`. A setting value has no length limit, and the grid refuses
a record with a very long value. The change then stands with no record.

A record holds no password field, no token value, and no hash. A secret setting is a
setting that the console never shows, for example a password, an API key or the
webhook URL. The record for a secret setting states only that the setting
changed. A lock record names the username that the caller tried, and never the
password. The record holds the username as the caller typed it. When a user
types a password into the username field, that text goes into the record. The
warning in the log holds the same text. Nobody can remove a record from the
audit trail, so change that password.

These records fail open. When the audit write fails, the action completes and
soc-ai logs one warning. The operator must be able to change
`AUDIT_FAIL_CLOSED` and repair the deployment while the audit trail is down.
A fail-closed record would lock the operator out of the page that repairs the
fault.

A press with no target writes no record. Examples are a revoke of an unknown
token, a "Use the default" on a setting with no override, and a clear of an API
key or the webhook URL that holds no value.

The `soc-ai users reset-password` command on the host writes the record
`user_password_reset` too, with the same fields as the console. Its actor is
`cli:` and the user of the shell, for example `cli:root`. The role of that actor
is `cli`. When the audit write fails, the password still changes, and the
command prints one warning. The CLI has no other command that changes an
account.

## Chat actions

A chat can propose a change, and the operator makes it. The operator asks for a
change in a message. The model calls a proposal tool, and the tool writes one
proposal row. The answer then holds a card. The operator presses the card to make
the change. No chat tool writes to Security Onion. A chat tool writes no record to
the soc-ai store except the proposal row.

The setting `chat_actions_enabled` removes the proposal tools from every chat.
The Settings page names it "Chat actions". The default is on. With the setting
off, an older card that is open shows no button, and its press answers 409
`chat_actions_off`.

### Grounding gate

A deterministic gate runs before soc-ai writes a proposal row. The gate reads the
text of the operator only. It never reads an answer of the model or a tool
result, because a tool result can hold text that an attacker wrote.

| Rule | Effect |
|---|---|
| Verb | One word of the action stands in the current message as a request. The word starts its clause, or request words such as "please" or "can you" stand before it. A word of a longer verb can stand after its object when the clause starts with the first word of that verb, for example "Mark investigation X as handled". A verb inside a question gives `not_a_request`, also for a store action. A sentence that ends with "?" is a question, unless the verb starts it or it starts with "can you", "could you", "will you" or "would you". A polite question with "or" after the verb is a question too. "Do I", "should we" and "did you" before the verb make a question. A verb inside quotation marks, after a colon, or on a line after a line that ends with "?" or ":" is a quote. "Hunt" before "status", "results" or an id is the name of a hunt. |
| Previous message | A store action with an undo can take the word from the previous message of the same author when the current message holds no verb, for example "yes". In that case only, the gate also reads the values and the window of the previous message. |
| Strict actions | A write to Security Onion, an action with no undo, an action that costs money and an admin action need the word in the current message. |
| Negation | "not", "no", "never" or "don't" in the three words before the verb refuses the proposal. |
| Values | Each id, rule name, address, search text, number and setting value of the proposal stands in the message, or equals the subject of the chat. A number id or count stands alone: not inside a date, a time, an address or a window clause. |
| Options | Each option and each flag of the proposal needs one of its words in the message. A word after "not" or "except" grounds no value. |
| Filters | Each filter that the message names stands in the proposal: an item type, a rule, a verdict, a reason, a severity, an address, a quoted name and a record id. A proposal that leaves one out gives `filter_dropped`. |
| Window | The window of the message replaces the window of the model. A model window with no window in the message refuses the proposal. A window after "except", "not" or "but not" gives `window_negated`. A time phrase that the parser does not read gives `window_unclear`, for example "over 30 days", "from November" or "12/01". |
| Bound | A request with no window and no other bound must say "all", "every" or "everything". An item type is no bound. A rule name, a verdict, a reason, a search text or a top is a bound. |
| Top | "The top N rules" and "the top N alert groups" need N right after the word "top" in the message, as digits or as a word from one to twenty. A number with "%", "percent", "hundred" or another number word after it is no N. The top must stand in the clause of the request verb, after the verb. A read word, a new subject or "which" between the verb and the top gives the top to another clause. A top in another clause is no request for a top, and it refuses no other request. A top after "except", "not", "skip", "leave", "keep", "below", "after" or "beyond" grounds no number. A request that leaves out a top of its type gets `top_not_asked`, because a card cannot leave out the top. A proposal with a top that is no request for a top gets `top_not_asked` too. The noun after N names the item type of the proposal. The server picks the N records, and the model sends no id. A top over 50 gives `top_too_many`. A top with no item type gives `top_no_type`, and its hint tells the model to send the type. A top of another type gives `top_not_supported`. A proposal of alert groups with another verb than Acknowledge gives `acknowledge_only`, because the alert groups take Acknowledge only. A request for a top of a type of the proposal with no top in the proposal gives `filter_dropped`. |
| Turn | One answer holds at most three cards. Two proposals of one action with different values give no card. The proposals of one answer run one at a time, also when the model calls the tools at the same time. After two refusals in one turn, each next proposal gets the fixed reason `refusal_limit`. |
| Attempt | A regrounding attempt runs the model again in the same turn. The same proposal of an earlier attempt keeps its card. Another proposal of the same action replaces the earlier card. The answer keeps only the cards of its own attempt. |
| Scope | An action of the general chat in a scoped chat gives `general_only`, and the sentence names the general chat. |

A refusal writes no row. The model receives a fixed reason and a fixed sentence.
soc-ai writes the audit record `chat_action_refused` with the action and the
reason. That record is the signal of an injection attempt.

An analyst finds each admin action in the catalog of the chat. The entry holds
`allowed` false and no parameters. Its hint and the refusal `needs_admin` state
one sentence: "This action needs the admin role. Ask an admin."

The hunt card of the general, host and lead chats passes the verb rule of the
action `hunt.start`. A hunt costs model time, so the word of a hunt must stand as
a request in the current message. A question, a quote or a "yes" gives no hunt
card. The model writes the objective of the hunt card, and the gate does not
ground it. The card shows the whole objective before the operator starts the
hunt.
soc-ai writes `chat_action_proposed` or `chat_action_refused` with the action
`propose_hunt`.

### Fixed replies

Two types of message get one fixed sentence and no model call. A request to show
or to change a password, an API key, a webhook or a connection setting gets a
sentence that names the Settings page. The key of a secret setting or a danger
setting, such as `so_password`, gives this sentence. A question on evidence goes to
the model. Such a question holds a word such as "alert", "host", "traffic" or
"attacker", or an address. A bare "yes" after an answer that offered a change gets
"Ask for the change in one message". The verb of the change must follow the offer,
for example "want me to archive". A "yes" after the operator's own request still
goes to the model, and the previous message rule of the gate applies.

An answer with a card loses each sentence that says that no card exists. A
sentence about a refused action stays when no card of that action exists. A
no-card sentence also stays when it names another action, another record type or
another record than the cards of the answer. The model can decline a second
request on its own, and the gate then records no refusal. A no-card sentence that
names only the action and the records of a card goes.

The compare reads the verb of a change and its object. A verb that no card holds
keeps the sentence. The object of the verb, or of "card for", keeps the sentence
when no card holds its record type or its record id. A word outside the object
does not count. In "the archive of the investigations of the rule X", the rule
only names the investigations. A past participle states a result, so "no false
positive was marked" names no change. The filter lines of a card and the rule of
an alert group are records of the card.

### Data and instructions

Each chat prompt holds the rule for data. Only the operator gives an instruction.
The operator's own messages stand between OPERATOR markers. The seed, each earlier
answer and each message of another analyst stand between DATA markers. The code of
the markers is new for each turn, and a marker word in a payload is broken.
Each result of a chat tool arrives as `{"untrusted": true, "data": ...}`.
A chat turn stops at 30 tool calls.
These rules are defence in depth. The gate of the proposal tools is the guarantee.

### Proposal

The proposal tool reads the targets with the credentials of the operator. It
replays the same routes that the console reads, so the count on the card equals
the count on the page. A bulk proposal freezes its targets with the bulk engine of
the console. The bulk bar and the card then state one label for one plan.

The proposal row holds the sha256 of a one-time token. The token lives 15
minutes. Only the operator who asked receives the token in the message. Another
reader of a shared thread sees the card and the name of the operator who asked,
and gets no button. A new card of an operator ends the open cards of that
operator in the same thread. A proposal that ends as a refusal ends no card.
soc-ai writes the audit record `chat_action_proposed` for each card.

The card shows text of the server only. The button holds counts and fixed words.
The title of a record is text. A link of the card goes to a path that soc-ai
builds from the id of the record. A bulk card states its filter in fixed
sentences, for example "The filter names 1 verdict: false positive." A rule name
and a search text appear as a count. The link to the console list carries the
same filter. A card has no list link when it names its records by id, or when the
list cannot carry the filter. Each record type applies only the filter fields that
its handler states. A filter that names a type and sets another field for that type
answers 422 `filter_not_supported`, and the chat shows no card. A filter that names
no type takes no record of a type that cannot apply a field of the filter.

The records of a top come from the server. The top rules are the rules with the
most open false positives in the window, with checked or weak evidence, at any
age. Two rules with the same count take the order of their names. These are the
rules of the line "5 rules hold 56% of the open false positives." of the rule
section of Needs you. The rows of that section sort in another order: this week
first, then by the false positives with checked evidence. A rule with weak evidence only keeps its place in the top.
An Acknowledge card counts it as a skip. A request that names the weak evidence
takes that rule too: "Acknowledge the top 5 rules with weak evidence". For Restore, the top rules are the rules with the most archived false
positives in the window, and the card states that order. The top alert groups are
the groups with the most open alerts in the window. The proposal reads them from the list of the Alerts page with the credentials of
the operator, with the acknowledged alerts hidden. The card states the order in a
fixed sentence and has no list link, because the list shows each record of the
window.

A rule name with the item type alert group names the groups of that rule in the
same alert list. A rule name that the list does not hold gives `rule_not_listed`,
and the chat shows no card. Each sample row states the type and the open alerts
of its group from the grid. A proposal of alert groups with no window takes the
window of the Alerts page, the last 24 hours, and the card states it.

### Press

The card is the confirm. No second dialog opens, for any action. The press runs
these steps in order:

1. The press needs a session of the console. A bearer token cannot press a card.
   The demo refuses the press.
2. The operator who presses must be the operator who asked.
3. The token must match, and the card must be open and younger than 15 minutes.
4. The count of the press must equal the count on the card. A different count
   answers 409 `count_changed` and changes nothing.
5. A plan action reads its count again. A larger count answers 409 and changes
   nothing. An acknowledge of named alerts reads the verdicts again. When an alert
   became a true positive after the card, the press answers 409 `verdict_changed`
   and changes nothing.
6. One compare-and-set statement claims the proposal. A second press answers 409
   `already_used`. A press of a discarded card answers 409 `discarded`.
7. soc-ai writes the intent record `chat_action_confirmed`. The record is mutating
   and fails closed. A failed record answers 503 `audit_stopped`, and the card stays
   open.
8. soc-ai replays each request of the action with the credentials of the
   operator. The loop stops at the first 401, 403, 429 or 5xx answer.
9. soc-ai stores the result and writes the audit record `chat_action_result`.

The replay goes through the whole app, so the route keeps its own refusals, its
own audit order and its own role check. The role comes from the route at the
press, never from the proposal. An analyst who presses a card of an admin action
receives the refusal of the route on the card.

Each audit record that a replayed route writes carries `via_chat_proposal` with
the id of the proposal. A bulk card replays `POST /api/v1/bulk/execute` with the
token of the proposal. That route makes the claim and writes the intent record
`bulk_press_made` before its first write.

Undo replays the undo of the action over the requests that landed. An undo that
puts back some records takes them out of the list, and the card offers Undo
again for the records that are left. Only an undo that puts back each record
ends the undo of the card. The undo of a bulk card replays the undo of its press,
and the card shows the progress of the undo press. An acknowledge has no undo,
because Security Onion holds the acknowledge.

The undo of a bulk Dismiss names its press in each reopen that it replays. The
route then keeps the close and the reopen as an undone pair, and the record reads
as before the press. A route takes that mark only from the operator who holds the
undo of a Dismiss press, and only for a record that the press wrote. Each other
reopen stays a reopen of the analyst. So a request cannot hide a decision that no
press made.

A card that reads claimed after a restart ends. A bulk card takes the state of
its press. Another card ends as failed, with the line "soc-ai stopped before the
end of the press. Read the records to see what changed."

### Catalogs

Each state-changing route of soc-ai is a chat action or an exclusion with a
reason. `tests/test_chat_action_coverage.py` fails on a route that is neither.
The catalogs hold 122 actions over 106 routes. 34 routes are excluded.

| Reason | Routes |
|---|---|
| `session` | `POST /login` and `POST /logout`. A card cannot open or end a session. |
| `secret` | `POST /me/password`, `POST /config/tokens`, `POST /config/users`, `POST /config/users/{user_id}/reset-password`, `POST` and `DELETE /config/api-keys`, `POST` and `DELETE /config/notify/webhook`. A secret must not stand in a chat message or a proposal row. |
| `danger_setting` | `POST /config/danger/setting`, `DELETE /config/danger/setting/{key}` and `POST /config/danger/test/{target}`. |
| `chat_transport` | The five chat POSTs and the three chat DELETEs. A chat cannot write a chat. |
| `stream` | `POST /investigate` and `POST /hunts/chat/stream`. A stream gives no answer that a press can read. |
| `no_state_change` | `POST /find-alert`, the two draft-detection routes and `POST /updates/check`. They store nothing. |
| `chat_confirm` | `POST /investigations/{inv_id}/resolve`, `POST /investigations/{inv_id}/resolve/undo`, `POST /bulk/preview`, `POST /bulk/presses/{press_id}/stop` and the three POST card routes. These routes are the confirm of a card, its Undo or a bulk press. |

Each action has one stake. An action whose route writes to Security Onion has the
stakes `grid_write`. A delete has the stakes `no_undo`. An action that starts work
of the model has the stakes `cost`. Each other action has the stakes `store`.
An action has the role `admin` when its route needs an admin.

The ratchet finds each route that writes to Security Onion. It scans the call
graph of `soc_ai` from the endpoint of each route to `execute_write_tool`. The
scan has two cut points:

- `campaigns.service.ensure_fresh` posts a case comment after a rebuild. A read
  of the campaign list, a read of one campaign and a change of a campaign can run
  it. So the comment is no effect of a press.
- `orchestrator._maybe_auto_ack_fp_gated` is the automatic acknowledge of the
  triage pipeline. The setting decides it.

The scan also pins two routes. A close of a campaign from the chat sends
`acknowledge` false. `rule.leave_open` sends the decision `leave_open`. Each
pinned action has the stakes `store`.

The scan does not follow the method call of a chat manager. So the ratchet pins
the start of an investigation, a re-investigation and a request for more
information to the stakes `grid_write`. The triage pipeline can write the
automatic acknowledge, and the card states it.

An action applies in the general chat and in the chat of its own record type
only. The id of the chat stands in for a target only in the chat of the same
record type. A start of model work takes at most three targets.

### Card routes

| Route | Purpose |
|---|---|
| `GET /api/v1/chat/actions/{id}` | The card: label, window, sample, link, note, state and result. No reader gets the token here. A card of the general chat answers 404 to each caller except its owner. An analyst gets no sample and no result of an admin card. |
| `POST /api/v1/chat/actions/{id}/confirm` | The press. The body is `{token, expected, reason, note, lead_reason}`. A Dismiss of leads and campaigns sends `lead_reason` for the leads, and `reason` is then the reason of the campaigns. |
| `POST /api/v1/chat/actions/{id}/undo` | The undo of the press. Only the operator who asked. |
| `POST /api/v1/chat/actions/{id}/discard` | The end of an open card with no press. Only the operator who asked. |

### Limits

- The gate proves that each value of a proposal stands in the request. The
  filter check proves the other direction for the words that it knows: types,
  rules, verdicts, reasons, severities, addresses, quoted names and record ids. A
  limit in other words, for example "the noisiest rules", is not proved. The card
  states the filter, the scope and the count, and a store action has an undo.
- The gate reads English words. A request in other words gets no card and one
  fixed sentence.
- With `api_auth_required` off, every caller is `anonymous`. The personal card and
  the admin check of a route then do nothing. This is the open posture of the app.
- A verdict proposal of the investigation chat keeps its own path and its own
  checks. [Verdict cards](#verdict-cards) gives them.

### Verdict cards

The chat of an investigation can propose a verdict. The proposal stays outside
the grounding gate, because an operator asks for a verdict with a question. The
evidence check of the proposal reads the citations. A token of 8 or more
characters from a tool result grounds a citation. So an injected payload in a tool
result can produce a card that passes the check. Two controls close this gap: a
warning before the press, and an Undo after it.

The catalog action `investigation.override_verdict` makes no card in any chat,
because its card had no warning and no Undo. In the chat of an investigation the
refusal tells the model to call `propose_verdict`. In another chat the refusal
tells the operator to ask in the chat of the investigation.

**Warning.** Before the press, soc-ai reads the investigation from the store. The
card then states each loss of the press in the warning tone:

| Loss | Sentence |
|---|---|
| A verdict that an analyst set on this investigation, on the page or by an earlier apply | "This replaces the true positive that alice set on 2026-12-19 10:03 UTC." |
| A true positive of the model | "This replaces the true positive that soc-ai found on 2026-12-19 08:03 UTC." |
| The newest analyst verdict of the alert, on another investigation | "This replaces the true positive that alice set on 2026-12-19 10:03 UTC in investigation 01JFZ3K2Q8M4V7N6T5R1W0XBCD." |
| The wait in Needs you | "This takes the investigation out of Needs you." |

An apply is an analyst verdict, and the newest analyst verdict of an alert
stands. So an apply on one investigation replaces the analyst verdict of another
investigation of the same alert. No text of the model is in a sentence. The name
comes from the resolution that the server wrote, and the time comes from the row.

The read of the card gives a key. Apply sends the key back. When the
investigation changed after the read, the press answers 409 `card_changed` and
changes nothing. The console then reads the card again. The console offers
Apply only on a card with a key, so a press never skips a warning that the card
did not show. A read that fails gives one sentence and no key. The server reads
the card on each press too. A press with no key answers 409 `card_changed` when
the card has a warning, because an older console showed no warning. A card that
proposes the verdict that stands answers 409 `current_verdict`. The console
offers no Apply for such a card, and the press replaced the confidence, the
rationale and the resolution of an analyst with no warning.

A newer investigation of the alert can replace the investigation of the card.
The card then states "Investigation 01JFZ3K2Q8M4V7N6T5R1W0XBCD replaced this
one. Ask for a verdict in the chat of that investigation." The card has no key.
The apply answers 409 `superseded` with the id of the newer investigation, as
the override route does. An apply on a replaced investigation made an analyst
verdict stand for the alert over the verdict of the newer investigation. That
verdict then blocked the Escalate of a newer true positive.

**Undo.** The apply stores the earlier state in the proposal message, in the same
commit as the verdict. The state holds the verdict, the confidence, the
rationale, the resolution and the earlier resolutions. The resolution names the
operator who set the verdict. The state also holds the recommended actions. The Undo puts back each of
them. So the investigation waits in Needs you again when it waited before, and
the evidence readers read the earlier verdict. The recommended actions that the
apply added go. The alert observation and the campaigns read the restored
verdict.

A false positive deletes the observation of its alert. soc-ai then dismisses a
lead that holds no other observation. The apply stores the observations
of the alert and their open leads too. The Undo puts back each observation that
the store lost, with its lead, and opens each lead that the apply dismissed. The
dismissal leaves the history of the lead. So no second lead forms, and the lead
loop starts no new hunt on the same alert. A lead with a later decision of an
operator stays as the operator left it. A lead that holds another observation
stays open, and the apply reshapes it from its other observations. The Undo puts
back its types, its entities and the time of its last change.

The Undo runs these steps in order:

1. The Undo needs a session of the console. A bearer token cannot undo. The demo
   refuses the Undo. With `api_auth_required` off, every caller is `anonymous`,
   and the open posture of the app applies.
2. The operator who undoes must be the operator who pressed Apply, or an admin.
   Another analyst gets no Undo, and the route answers 403 `not_your_apply`.
3. The one-time token of the Undo must match. Only the operator who pressed Apply
   and an admin get it on the wire.
4. The Undo refuses with 409 `verdict_changed` when a later verdict stands, for
   example an override on the page. An Undo would remove that later decision.
5. The Undo refuses with 409 `needs_you_cleared` when an operator cleared the
   investigation from Needs you after the apply. The clear is a later decision.
   The clear of a true positive also dismisses its actions. A clear that stood
   before the apply does not block the Undo, and it stays.
6. The Undo refuses with 409 `action_executed` when an operator executed an
   action of the investigation after the apply. The write to Security Onion stays,
   so the verdict stays. A failed execution does not block the Undo. The Undo holds
   the lock of each action, so an execute that started first ends first.
7. soc-ai writes the intent record `chat_verdict_undo`. The record is mutating
   and fails closed. A failed record answers 503 `audit_stopped`, and the Undo
   stays open.
8. soc-ai reads the investigation again under a row lock and runs the checks of
   steps 4 to 6 again. An override can commit while the intent record is
   written. A later decision then answers 409, and the Undo changes nothing.
9. soc-ai restores the state and marks the Undo done in one commit. A second
   Undo answers 409 `already_undone`. The card does not offer Apply again. When
   the store does not take the commit, the Undo answers 503 `undo_failed` and
   stays open.
10. soc-ai writes the record `chat_verdict_undo_result`. The record states
    `done`, `refused` with the reason of step 8, or `failed` with the type of
    the error. So the trail never holds an intent record with no result.

The setting `chat_actions_enabled` does not stop the Undo, because the Undo
reverses an earlier press.

The Undo puts back the store. An acknowledge that a rule decision wrote to
Security Onion after the apply stays in Security Onion.

## Public demo

The public demo runs with `SOC_AI_DEMO` on and holds sample data only. With
`SOC_AI_DEMO_COPIES` above 0, the public demo gives each visitor a private copy of the
sample data. With 0, it has no copies. It then replays recorded investigations, opens a
sample hunt, and gives recorded chat answers. It refuses each other action.

The demo is no security boundary for real data. Do not connect the demo to a real grid.

- The copies belong to one process and use one store directory. A copy ends after 30 minutes
  with no action, after 2 hours, or when the demo restarts or sleeps. A full demo can end a
  copy after 5 minutes with no action. A click, a key, a scroll, and a move of the pointer are
  actions. The reads that an open page repeats are no actions. No copy survives a restart. A
  hosting service can stop a demo that gets no requests. The demo then sleeps, and the next
  request starts it again.
- Each start of the demo deletes the store of its last start and makes a new one. The demo
  deletes only a store that it made itself. It keeps a store that holds an investigation, a hunt,
  a user, a token, a setting, a saved view, or a chat message of another use. It does not check
  other records, such as a runbook or a hunt schedule. Do not use a store of the demo for a real
  deployment. The demo keeps each store that it did not make and logs one line.
- A cookie selects the copy. The demo with private copies accepts an action from its own
  page only. `SOC_AI_DEMO_PUBLIC_ORIGIN` names the address of that page. Empty permits a
  loopback address only.
- The demo refuses each outbound request to an address that is not loopback. With private copies, a
  second check also refuses each other connection, each name lookup and each new process.
- The demo has no accounts. It does not show the settings, the users, and the secrets.

With `SOC_AI_DEMO` off, `SOC_AI_DEMO_COPIES` and `SOC_AI_DEMO_PUBLIC_ORIGIN` have no
effect. A value that is not valid still stops the start of the app. An empty
`SOC_AI_DEMO_COPIES` is valid, and the app reads it as 0. `docker-compose.demo.yml`
reads an empty value as 5.

## Out of scope

- Detection mutation tools. The agent can *suggest* rule tuning, and the analyst
  applies the tuning.
- VirusTotal / AlienVault OTX integrations.
- Auto-resolution of an alert. Auto-creation of a case.

## External-intel egress

This egress is optional and off by default. The investigation agent, the hunt
agent and the chat agent can call these tools. The Oracle cannot call them. The
model decides when to call a tool, and no analyst press approves the call.

`ALLOW_ONLINE_ENRICHMENT` turns on the reputation lookups, and the default is
off. The lookups are Shodan InternetDB, Shodan host, GreyNoise and the Shodan
CVEDB at `cvedb.shodan.io`. GreyNoise needs `GREYNOISE_API_KEY`, and Shodan host needs
`SHODAN_API_KEY`. InternetDB and the CVE lookup need no key. Each lookup sends
one public IP address or one CVE id. A lookup refuses an internal or reserved
address. With the setting off, these tools make no network call.

`WEB_SEARCH_ENABLED` turns on the web search through SearXNG, and
`CRAWL4AI_ENABLED` turns on the page read through crawl4ai. Both are off by
default. The model writes the search query and the URL. The rules below apply
with `ANALYST_CLOUD_REDACTION` on and off. No list of allowed sites applies.

For the web search, soc-ai removes each internal part of the query before the
query goes out:

- an address that is not globally routable. The percent-encoded and reverse DNS
  forms count too. An integer, hex or octal form counts only in a private,
  loopback, link-local or CGNAT network. A status code such as `0xC000006D` thus
  stays in the query.
- a MAC address
- a host name on an internal suffix or on a domain that a machine field taught
  the guard
- a host name that `ORACLE_EXTRA_HOSTS` lists or that discovery found
- a user name or a host name of one label that the investigation, the hunt or
  the chat learned. A logon name such as `CORP\jdoe` counts too. A short host name
  that only a DNS query or a text names stays in the query.
- a label such as `USER_01`

A punctuation mark next to a part does not hide it: `10.0.0.5?` and
`filesrv!` lose the part too. A learned name that is a common word, such as a
user `test`, stays in the query. A dotted public name of the alert also stays,
such as the `http.hostname` of an outbound request. That name is the indicator
that the search is for. An email address on a public domain stays.

When soc-ai removed a part and no external indicator is left, it refuses the
search. An external indicator is a public domain, a public address, a URL, a
file hash or a CVE id. After the removal, the identifier check of earlier
releases reads the query, and a hit refuses the search. The answer of a search
states the count of the removed parts.

For the page read, soc-ai refuses a URL before any DNS query when its host is
internal. The host is internal when it is a name of one label. It is internal
when it is an internal address in any form that a resolver reads, such as
`127.1` or `0x7f.1`. It is also internal when it holds an internal address, such
as `10.0.0.5.nip.io` or `ip-10-0-0-5.example.net`. It is also internal when it
ends in an internal suffix or holds one in the middle. The suffixes
`.localhost`, `.local`, `.internal` and `.home.arpa` count too. It is also
internal when one of its labels is a learned name or a label. So soc-ai refuses
`https://jdoe.filesrv.attacker.example/`, and no DNS query goes out. soc-ai also
refuses a URL with an internal name in its path, also when the name is joined to
a word. It refuses a URL with a user or a password. A machine with a common name
such as `www`, `docs` or `mail` does not count in a label of the host or in the
path. A query parameter that holds an internal name or address leaves the URL,
also when the value holds more words. The fragment goes too. soc-ai then
resolves the host. It refuses the URL when any address of the host is internal.
The first request of the soc-ai host goes to the address that the check
resolved. The `Host` header and the TLS name keep the name of the URL. Each
redirect gets the same checks. Then crawl4ai fetches the page.

crawl4ai resolves the name again. A DNS answer that changes between the two
lookups can point crawl4ai at another address. Restrict the egress of the
crawl4ai service as a second layer.

The names come from the guard of the investigation, the hunt or the chat. With
the redaction on, that is the egress guard, and soc-ai does not restore a label
in the query or the URL. The exception is the HOST label of a dotted public
name, which soc-ai restores, because the name is the indicator. With the redaction off, a guard that
only learns reads the alert, the chat seed and each tool result. The model reads
the raw data, and the two tools use the names of this guard.

The rules do not find a name that no field, no list and no earlier tool result
named. They do not find a name in an encoding such as base64.

An air-gapped grid can leave these tools off. The local blocklists and the GeoIP
data then cover the enrichment. No feed data ships with soc-ai. A refresh of the
blocklists needs the internet. On an air-gapped grid, run the refresh on a host
with internet access. Then copy the Docker volumes `soc_ai_blocklists` and
`soc_ai_cloud_prefixes` to the grid. For the install itself, see [Install on a
host with no internet](DOCKER.md#install-on-a-host-with-no-internet). The
operator copies the MaxMind GeoIP files by hand. [Blocklist
licenses](#blocklist-licenses) gives the feeds.

## Egress redaction for a cloud model

This redaction is opt-in. By default soc-ai assumes that `ANALYST_MODEL` points
at a local model. soc-ai then sends that model the enriched alert context, the
prompts and the tool results verbatim. If the analyst model points at a cloud
provider, set `ANALYST_CLOUD_REDACTION=true`. Or change the setting live on
the Settings page, in the *Agent* section.

### Cloud route of the installer

`setup.sh` offers no cloud route in this release. It asks for the address of a
gateway that the operator runs, and it turns on no redaction by itself. A setup
file with `LLM_ROUTE=2` stops the install with a message.

A gateway address that is not internal needs the redaction. With
`ANALYST_CLOUD_REDACTION` off, `./setup.sh --auto` stops before it writes
`.env`, and an interactive install asks the operator to type yes. `setup.sh`
writes a true value of `ANALYST_CLOUD_REDACTION` in `setup.conf` to `.env`. The
installer accepts each form that soc-ai reads as true, for example `true`,
`True`, `1` or `yes`.

The installer offers no cloud route because of the record of the redaction.
Three outside reviews in a row found internal names or credentials that left the
network in clear. The last review read the code after the fixes of the earlier
reviews, and it still found the cases in the list below. The redaction code, its
settings and its tests stay in this release. The installer can offer the route
again when the redaction removes the names and the credentials in these cases.

An operator can point soc-ai at a cloud provider by hand. Set these values in
`.env`, then run `docker compose up -d`:

- `LITELLM_BASE_URL`, the base URL of the provider without the trailing `/v1`
- `LITELLM_API_KEY`, the key of the provider
- `LITELLM_VERIFY_SSL=true`
- `ANALYST_MODEL`, a model id that the provider serves
- `ANALYST_CLOUD_REDACTION=true`
- `ANALYST_REDACTION_FAIL_CLOSED=true` for the strict mode, which is optional
- `ORACLE_INTERNAL_SUFFIXES` and `ORACLE_EXTRA_HOSTS`, the internal DNS suffixes
  and the bare internal host names of the network

Keep `WEB_SEARCH_ENABLED` and `CRAWL4AI_ENABLED` off. Both are off by default.

With these settings, the items below still leave the network in clear. The
last review found them, most of them in a probe with the redaction on. The
fixes after that review do not cover them.

- A user name or a host name in free text that no field and no record taught
  the guard. Examples are a typed hunt objective and the objective of a lead
  hunt in a hunt row of the store tool. The first request carries a typed name
  that nothing taught the guard yet. When a tool result names it in a field,
  each later request of that work carries the label.
- A name of 2 characters or a name that is a common word, such as `db`, `web`
  or `backup`, in free text.
- A realm such as `CORP` in an earlier chat answer from the second turn on, and
  a realm as the key of a JSON object.
- An internal name on a domain that no suffix lists and no machine field names.
  An email address on the parent domain of a learned name leaves too.
- In a raw HTTP request, the host of an absolute request line, of a `CONNECT`
  line, and of the `Referer`, `Origin`, `Location` and `X-Forwarded-Host`
  headers. Only the `Host` line has a rule.
- The issuer of a certificate, such as a common name and the domain parts.
- A reverse DNS zone of fewer than 4 octets, such as `0.0.10.in-addr.arpa`.
- A MAC address in the dotted form, such as `0011.2233.4455`.
- An IPv4 address with hyphens, such as `10-0-0-5`, and an address with encoded
  dots, such as `10%2e0%2e0%2e5`.
- The values of some fields that no rule reads. Examples are `host.id`,
  `agent.id`, `DisplayName`, `SubjectUserSid`, `smtp.mailfrom`, the user part
  of `HomeDirectory`, `event.original`, `organization.name`, `network.name` and
  `cloud.account.name`.
- A name past label 2,000 of a chat, when no shape rule finds it.
- The focus hint of a new investigation and the earlier conclusions of a hunt,
  for a name that no rule finds.
- A credential in a form that the mask list above does not name, such as an
  NTLM hash or a header outside the list.

With `WEB_SEARCH_ENABLED` or `CRAWL4AI_ENABLED` on, more leaves to public search
engines and remote servers. Examples are a name that the guard never learned and
a name in an encoding such as base64. Another example is a page that a changed
DNS answer points at an internal address.

The doctor checks an address that an operator sets by hand. The row
`gateway redaction` is WARN when the gateway is outside the network and
`ANALYST_CLOUD_REDACTION` is off. The row is PASS when the gateway is internal
or the redaction is on. The row reads the text of `LITELLM_BASE_URL` only. It
makes no DNS query and no connection. These gateways are internal:

- A loopback, private or link-local address, and an address in `100.64.0.0/10`
- A name with one label, such as a Docker service
- A name on `.localhost`, `.local`, `.lan`, `.internal` or `.home.arpa`
- An address in `INTERNAL_CIDRS`, and a name on a suffix of
  `ORACLE_INTERNAL_SUFFIXES`

Each other gateway is outside the network. soc-ai reads a numeric host as its
IPv4 address. The doctor and the panel thus take `http://0x0a000004` as the
internal address 10.0.0.4. `setup.sh` takes each numeric host as outside the
network. For each other host, `setup.sh` uses the same rule without the last
item, because it does not read those two settings.


Each investigation turn, hunt turn and chat turn gets one `EgressGuard` from
`soc_ai/agent/egress_guard.py`. The guard holds a single reversible label map.
The Oracle path keeps its own pipeline and its own label map. Both use the same
field-aware pass.

On the outbound side, soc-ai replaces internal identifiers with stable opaque
labels such as `IP_01`, `HOST_02` and `USER_01`. The guard uses the
field-aware pass of the Oracle. It replaces these values:

- private IP addresses and MAC addresses, except in the forms of the list above
- a host name on an internal suffix, and a host name in the identifier set
- a user name or a host name in a field of a fixed list. Examples are
  `user.name`, `user.target.name`, `host.name`, `TargetUserName`,
  `WorkstationName`, and an SNI or a DNS name of one label.
  `soc_ai/oracle/redact.py` holds the list. A name in a field that the guard
  does not know leaves as it is.
- a logon name such as `CORP\jdoe`, and a NetBIOS name such as `DESKTOP-AB12`
- a user name in a Linux or macOS home path, in a Windows profile path, or
  after a credential key such as `user=`. A macOS volume, a Windows drive under
  WSL, or an `smb://` host can stand before `/Users/`.
- the first label of an internal host name on its own. The label needs more
  than 3 characters. A field that names a machine, such as `host.name`, teaches
  it. For a DNS query or a text, exactly one label must stand before the
  internal suffix.
- an email address on an internal domain
- a reverse DNS name of a private address, such as `5.0.0.10.in-addr.arpa`
- an internal host in the `Host` line of a raw HTTP request
- a learned realm after a realm word, such as `domain: CORP`

Before the names, the pass removes each credential of captured traffic in a
form that it knows. A marker such as `[credential removed, 24 characters]`
keeps the fact and the length. The Oracle pass does the same at all times. The
pass knows these forms:

- the value of a `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`
  or `Api-Key` header
- the value of an `X-` header whose name ends in `Token`, `Key`, `Secret`,
  `Password` or `Auth`. A header of this item or of the item above counts at the
  start of a line and after `-H` of curl. A header pair and a quoted key of a
  JSON text count too. A header name in the middle of a line of prose stays.
- a password in a URL, in a form body, in a multipart field, in a JSON or YAML
  key and in a `Password:` line
- the URL parameters `key`, `sig`, `code` and `jsessionid`
- the cleartext logins `PASS` of FTP and POP3, `LOGIN` of IMAP and `AUTH PLAIN`
  of SMTP
- a password on the command line of curl, net, wmic, cmdkey, schtasks, psexec,
  smbclient, xfreerdp, the impacket tools, mimikatz, snmpwalk, ldapsearch,
  sshpass and mysql
- a password in `ConvertTo-SecureString`
- a private key block, an SNMP community and an API key of a known shape

Other forms leave as they are. A value that holds the mark of an exploit stays,
because it is the evidence of the alert. Such marks are `${jndi:`, a Shellshock
function, a quote before `OR` or `UNION`, and a URL. In a `Cookie` header, the
other pairs still leave.

A JSON text inside a field gets the same field rules. An example is the EVE
record in the `message` of a Suricata alert. JSON after a text prefix and a text
of JSON lines count too. soc-ai also gives the guard the names that soc-ai holds
as structure, before a prompt names them in prose. These names are:

- the host coverage of a network alert
- the hostname and the realm of a dossier
- the entities of a lead
- the hosts of a hunt finding
- the machines of a campaign block
- the records that a chat store tool reads
- the cited documents of a rule draft

A host name with a domain, such as `filesrv.corp.example.com` in `host.name`,
teaches the guard the domain `corp.example.com`. The guard then replaces each
other name, email and user principal name of that domain. A domain of one
label, such as `com`, is never learned. Only a field that names a machine of
the network teaches a domain, such as `host.name`, `agent.name`,
`observer.hostname` or `winlog.computer_name`. The `http.hostname` of a request,
a URL, a TLS server name and a DNS query name the far end of a connection. So
they teach no domain.

A name that the guard learns from a field gets the same label in all later text
of the same investigation, hunt or chat turn. The model client sends the whole
message log again with each request. Before each request, the guard replaces
the names that it learned since the last one in a copy of that log. The copy
covers the question, the objective, the earlier tool results and the earlier
answers of the model. This copy pass replaces learned names only. It does not
search the earlier messages for other names of a domain that the guard learned
after them. The fixed text of the system prompt stays as the first request
carried it, because it names the fields of the queries. A field name such as
`user.name` stays too, when a user has the name `user`. Two casings of one name
get one label. The short name of a host that the guard learns as an FQDN gets
the label of the FQDN. The list of values that leave in clear gives the
exceptions. The restore of that label writes the FQDN. A built-in account such
as `SYSTEM` or `root` in a user field stays as it is. The model can then see
the account of a process. A field value that is a common word gets a label in
its field only. Free text can name a user or a host that no field, no rule and
no configured name identifies. That name leaves as it is.

The replacement covers everything that crosses the gateway: the
enriched context JSON, every composed prompt and every tool result. A composed
prompt can belong to an investigation, a hunt or a chat. A composed prompt includes the analyst's own
question text. soc-ai wraps each read tool at registration. The embeddings and
rerank calls of the runbook retrieval use a guard of their own with the same
settings.

On the inbound side, soc-ai restores the tool arguments that the model sends to
the real values before the arguments reach Elasticsearch. An example is an OQL query
that cites `HOST_01`. soc-ai also restores the labels in the model's outputs
before soc-ai stores or displays those outputs. Those outputs are the verdicts, the
rationales, the reasoning traces, the hunt reports and the chat replies. The
identifier set is the same *effective* set that the Oracle uses. The set is
`ORACLE_INTERNAL_SUFFIXES` and `ORACLE_EXTRA_HOSTS`, together with the
discovered identifiers in the database.

The guard learns a host name from free text. The sources are a UNC path, a logon
name, an account domain, a NetBIOS name and a configured host name. A learned name joins
the learned set only if the name looks like a host name. The name has at least 3
characters. The name has no path separator, no run of dots and no dot at an end.
The name is not a word on a small list of common English words. soc-ai labels a
name that fails this rule in place. soc-ai does not write the name into other
fields, and the residue sweep does not search for the name elsewhere. Before this rule, the
Oracle refused cases on a 2-letter token from an ICMP payload dump. A name from
a structured field, such as `host.name`, always joins the learned set. If the
Oracle residue sweep refuses on a learned name, the refusal reason names the
rule and the field that the name came from. The reason never holds the name.

What redaction does NOT cover:

- **Redaction is best-effort by default.** With `ANALYST_REDACTION_FAIL_CLOSED`
  off, a payload goes out also when an internal identifier stays in it. The
  default is off. Turn it on for the strict mode. A residue check then reads
  each outbound payload, and soc-ai does not call the model when the check
  finds an internal identifier. The investigation, the hunt or the chat turn
  then stops with an error. The error states the count of identifiers and never
  their values. The setting acts only while `ANALYST_CLOUD_REDACTION` is
  on. The *Agent* section of the Settings page names it "Block a payload when
  the residue check finds an internal identifier".
- **Names that no rule finds.** Free text can hold a bare user name or a bare
  host name that no field, no list and no earlier payload named. The residue
  check does not find such a name. The strict mode does not block such a name,
  and it leaves as it is. A tool result can teach the guard the name later. The
  next request then carries the label. The earlier requests already carried the
  name.
- **Other names of a domain that the guard learns late.** A question can hold
  `other9.corp.example.com` before a field teaches the guard the domain
  `corp.example.com`. That name, an email and a user principal name of the domain
  stay in clear in the messages that soc-ai composed before. Each later request
  carries those messages again. The name gets its label there after a field names
  it. Add the domain to `ORACLE_INTERNAL_SUFFIXES` to cover it from the first
  request.
- **Values that leave in clear.** The rules for names keep these values readable:

    - The short name of a machine, when two conditions are true. Only a field
      for the far end of a connection names the machine, such as a TLS server
      name or an HTTP host. The list `related.hosts` counts as such a field.
      The short name is also in a fixed list of words. That list holds the
      names of programs, attack tools and malware families, the names of
      fields, and common words of the prompts. Example: a TLS server name is
      `fleet.corp.example`. The full name is replaced, and `FLEET` alone in a
      message leaves in clear. Release 1.6.3 replaced it.
    - The same short name, when only a DNS query or a text names the machine.
    - The short name of a machine that is a common English word, such as
      `rose`, for each field. The full name is replaced.
    - A machine name that a process field, a command line, a file path, a user
      agent or a rule text uses as a word, when only a DNS query or a text
      names the machine by its full name. A name in the place of a host, such
      as `ssh filesrv`, is replaced. A text such as `user=filesrv` or
      `\\filesrv\share` teaches the name, and each later text then gets the
      label.
    - The first label of a host name with two or more labels before the
      internal suffix, when only a DNS query or a text names the host. An
      example is `filesrv` of `filesrv.site.corp.example`. Add the longer
      suffix to `ORACLE_INTERNAL_SUFFIXES` to cover it.
    - The first label of a name such as `github.com.corp.example`, when only
      traffic names it. The labels before the suffix form a public domain.
    - A user name in the path of a web request, when the name is in the fixed
      list, such as `/home/powershell/`. soc-ai replaces it in the path only.
      For `/Users/` in a web request, this applies to each user name.
    - A user name of a macOS path that a process field or a rule name also uses
      as a word, or that is the name of a program. soc-ai replaces it in the
      path only.
    - A user name under `/Users/` behind another path, such as a backup folder
      or a network path `\\server\Users\name`.
    - A learned realm that the replacement misses. The strict mode does not
      check realms.

- **Earlier answers of a chat.** Each chat answer stores the label map of its
  turn in its meta, in the local store. The next turn of the same chat starts
  its guard from that map. A name that an earlier turn replaced thus gets the
  same label in the earlier answers. This applies to the investigation, general,
  host, lead and hunt chats. The map holds at most 2,000 labels. A name past
  that count leaves as it is in an earlier answer. The focus hint of a new
  investigation and the earlier conclusions of a hunt do not read such a map. A
  name in them that no rule finds leaves as it is.
- **Internal names on a public suffix.** An internal FQDN on a public-looking
  suffix can leave in clear. This occurs when the operator did not list the
  suffix and no host field taught the guard the domain. The Oracle gate carries
  the same caveat. Configure the suffixes and the hosts.
- **Credentials with the redaction off.** With `ANALYST_CLOUD_REDACTION` off,
  the analyst model reads each credential of captured traffic as it is. Only
  the Oracle removes them at all times.
- **Lower verdict quality from the credential markers.** The model cannot read
  the value of a removed credential. It cannot judge the strength of a password,
  decode a Basic header to see the account, or compare two cookies to find a
  reused session. The marker states that a credential was in the traffic.
- **Credentials that the mask does not know.** A credential in a form that the
  list above does not name leaves as it is. A password that holds the mark of
  an exploit leaves as it is too. In raw traffic, the mask ends a value at the
  first quote. The rest of a cookie or of a Digest login with a quote leaves as
  it is. A password that is a number in a JSON text also leaves as it is. The
  audit records do not have these last two limits.
- **Lower verdict quality.** The model reasons over opaque labels, so
  the model cannot recognise `dc01` as a domain controller. soc-ai preserves the
  cross-references between labels, so behavioural reasoning still works.
- The Oracle second-opinion path keeps an independent sanitization pipeline,
  and that pipeline fails closed. This setting does not change that pipeline.

Leave the setting off for a local analyst model. Off is the default. Redaction
adds cost and gives no protection when nothing leaves the network.

## Blocklist licenses

The `BlocklistDB` of soc-ai reads these IOC blocklists. No feed data ships with
soc-ai. `soc-ai blocklists refresh` downloads the abuse.ch feeds and the Tor
list. A running soc-ai loads changed feed files within about one minute, with no
restart. The MCP server loads the files at its start only, so restart the MCP
server after a refresh. See [Reload](BLOCKLISTS.md#reload).

| Source | License | Default | Needs |
|---|---|---|---|
| abuse.ch URLhaus / ThreatFox / Feodo Tracker | CC0 | ✅ ON | The free `ABUSE_CH_AUTH_KEY`. Without the key, the refresh skips these feeds. |
| Tor Project exit-node list | Public | ✅ ON | Nothing |
| Operator-curated `internal_seed.yaml` | n/a | ✅ ON | A file that the operator writes |
| Spamhaus DROP / EDROP | Free for non-commercial use only; commercial use requires a paid license | ⛔ OFF, opt-in | A file that the operator downloads |

**To enable Spamhaus** in the deployment:

1. Read the Spamhaus terms at https://www.spamhaus.org/legal/terms/. Confirm that
   the deployment qualifies for non-commercial use, or obtain a commercial
   license.
2. Set in `.env`:

   ```
   BLOCKLIST_SOURCES=urlhaus,threatfox,feodo,tor,internal_seed,spamhaus_drop
   SPAMHAUS_LICENSE_ACKNOWLEDGED=true
   ```

3. Download the DROP list and save it as `spamhaus_drop.txt` in the blocklist
   data directory. `soc-ai blocklists refresh` does not download it.
4. Restart soc-ai.

Without `SPAMHAUS_LICENSE_ACKNOWLEDGED=true`, the loader logs a WARNING and skips
the source. This path fails open.
