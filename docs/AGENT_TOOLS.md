# Agent tools

This page states the complete capability of the triage agent. The page names the tools the
agent can call, the enrichments that run on every alert before the agent runs, and the
guardrails. SO means Security Onion.

> **Trust boundary:** every read tool is read-only. A write tool changes Security Onion
> state. The model recommends a write. The model never executes a write tool. An analyst
> executes the write from the report's recommended actions in the console. Three writes run
> with no press. The automatic acknowledge and the inherited acknowledge are off by default.
> After the analyst opens the case of a campaign, soc-ai adds a comment to that case for a
> higher stage or a new machine. [Unattended writes and egress](SAFETY_MODEL.md#unattended-writes-and-egress)
> lists each one.
>
> The third class is the proposal tool. A proposal tool changes nothing. A proposal tool puts
> a control on the screen for the analyst to press. See `docs/SAFETY_MODEL.md`.
>
> The chat also has store tools. A store tool reads the records of soc-ai, or proposes a
> change to them as a card. No store tool changes a record. See *Chat store tools* below.

## Read tools

A read tool runs without human approval.

| Tool | What the tool does | Backing system |
|------|--------------|----------------|
| `query_events` | Run a validated OQL query against the SO events index. The fields are whitelisted. The tool supports pipes and aggregations. This is the general-purpose pivot. Before the search, the tool reads the field types of the grid. The tool writes a wildcard of whole octets on an IP field as a CIDR, and a time with a space on a date field as ISO 8601 in UTC. The result states each rewrite. A query that the grid rejects for the type of a field returns an error with the reason `query_rejected` and the reason text of Elasticsearch. A known reason also gets a hint with the correct form. That result is unknown, and the model corrects the query. A grid that does not answer gives the reason `grid_unavailable`. | Elasticsearch events index |
| `query_zeek_logs` | Pivot into the Zeek connection logs by `network.community_id`. The result shows the flow duration, the bytes and the conn state. | Elasticsearch (Zeek datasets) |
| `run_analytic` | Run one catalog analytic over a window. The result lists the entities that matched and the document ids the agent can cite. Hunt role only. | Elasticsearch events index |
| `query_cases` | Search the existing SOC cases with a free-text query. Use the tool to find out if someone saw or escalated this before. | SO cases index |
| `query_detections` | Search the SOC detection rules with a free-text query. The result shows what a rule looks for. | SO detections index |
| `get_rule_content` / `t_get_rule_content` | Fetch the full text of a detection rule by SID, by `publicId` or by exact title. The text states what the signature matches: content strings, ports, dsize and PCRE. A verdict then rests on the rule body. | SO detections index |
| `decode_payload` / `t_decode_payload` | Decode the payload bytes that are already in the evidence. The input is a Suricata base64 `payload`, hex, or `payload_printable` text. The output is printable strings, embedded domains, URLs and IPs, Shannon entropy, and DNS, HTTP and TLS protocol hints. The decode runs locally, and there is no egress. The tool works after the PCAP ring rotates. | In-process (dpkt decode helpers) |
| `get_playbooks` | Pull the response playbooks. The result can be scoped to one alert. | SO playbooks index |
| `lookup_runbook` | Search the runbooks that the operator wrote. A runbook records a procedure and the normal behaviour of this network, so a verdict can cite the guidance of the operator's own organization. The default ranking is local BM25 with a rule-link boost, a tag boost and a keyword boost, in that order of weight. `RAG_EMBED_MODEL` adds an optional semantic tier through the gateway. With that tier on, soc-ai sends the runbook text and each search query to the gateway. There is no external index. | Local store (`soc_ai/store/runbooks`) |
| `enrich_ip` | Enrich an IP address locally. The result gives the vendored blocklist hits, the MaxMind GeoIP and ASN data, a cloud-prefix tag, and an internal or external classification from `INTERNAL_CIDRS`. MISP is optional. An internal IP address skips the external-only lookups. | Vendored blocklists / MaxMind / MISP |
| `enrich_domain` | Enrich a domain with a local blocklist lookup. MISP is optional. | Vendored blocklists / MISP |
| `enrich_hash` | Enrich a file hash with a local blocklist lookup. MISP is optional. | Vendored blocklists / MISP |
| `get_event_raw` / `t_get_event_raw` | Fetch the full raw JSON of one event by id. Use the tool if the summarized context is not enough. | Elasticsearch events index |
| `t_describe_dataset` / `t_field_values` | Discover the telemetry on demand. One tool describes the shape of a dataset. The other lists the observed values of a field. The agent learns the data that *this* grid holds. The agent assumes no fixed schema. | Elasticsearch (terms aggregations) |
| `t_host_summary` | Summarize the recent activity of a host on the internal side of a flow. The summary names the datasets seen, the top peers and the notable events. The hostname comes from a DHCP lease, an SMB announcement, a document that the host wrote, or a PTR answer. The tool does not use a `host.name` value that the store gives to a different machine. | Elasticsearch + local store |
| `t_origin_chain` | Find the session that controlled this host. The tool lists the inbound remote-access sessions over SSH, RDP, WinRM and SMB to an internal host in the window before the activity. The list is time-ordered, and the list flags the closest preceding session as the likely origin. Call this tool before attributing hostile behaviour to an internal host. A host with an inbound session is an intermediate hop, so attribute the behaviour upstream. An empty result is also decisive, because the host acted by itself. | Elasticsearch |
| `t_host_dossier` | Read what this host is and what is normal for this host. The dossier is the durable asset record that the dossier sweep keeps for an internal IP address. The dossier holds the hostname, the OS, the inferred role, the services the host offers, the behavioural baseline, the operator-set criticality and the site policy. The inferred role is hypervisor, domain controller, security appliance, server, workstation, network device or IoT. Every field carries the provenance, the evidence and the date of the last confirmation of that field. An operator value outranks an inferred value. `t_host_summary` returns a fresh 24 h snapshot, and the dossier is the stored record that the sweep builds over a much wider window. A field with no value states why: `no_signal`, `low_confidence` or `stale`. A missing dossier means the sweep has no record of the address. A missing dossier is no evidence that the address is benign. | Local store (built from Elasticsearch by the dossier sweep) |
| `t_prevalence` / `t_rule_prevalence` | Measure how common one indicator or one rule is across the grid and the window. A rare indicator and a noisy indicator lead to different false-positive calls. Both tools separate a spread-out baseline from a single burst, and neither averages one into the other. | Elasticsearch (aggregations) |
| `t_suggest_rule_tuning` | Suggest a tuning for a noisy detection. The analyst applies the tuning in Detection Tuning. The agent never changes a rule. | Local store + Elasticsearch |
| `t_shodan_internetdb` / `t_shodan_host` / `t_greynoise` / `t_cve_lookup` | Look up the external reputation of one indicator. The sources are Shodan InternetDB, the Shodan host API, GreyNoise and the Shodan CVEDB. Shodan InternetDB is free, and the Shodan host API needs a paid key. These tools send traffic out of the network. The investigation agent, the hunt agent and the chat agent use these tools. Only the indicator leaves the network, and an alert payload never does. See `docs/SAFETY_MODEL.md` → external-intel egress. | Public Shodan / GreyNoise / Shodan CVEDB APIs |
| `get_pcap` / `t_get_pcap` | Fetch and decode the raw packets of a bidirectional flow. The result gives the five-tuples, the SNI, the DNS qnames, the HTTP hosts and the inter-arrival beacon statistics. The tool connects over SSH to the Suricata pcap-log ring on the SO sensor and runs a BPF-filtered tcpdump. This costs more than an Elasticsearch query. Use the tool only if packet or protocol confirmation is the deciding evidence, such as a C2 beacon, exfiltration, kerberoasting, or an ET MALWARE or ET EXPLOIT rule. The tool is disabled by default with `PCAP_ENABLED=false`, and the tool needs the sensor SSH key. | SSH + Suricata `/nsm/suripcap` |
| `web_search` / `t_web_search` | Search a self-hosted SearXNG instance to research an external indicator: domain reputation, the identity of a host or a service, and known-abuse reports. A verdict then rests on outside evidence. The query reaches public engines through SearXNG, so the query must hold external indicators only. soc-ai removes each internal part of the query before it goes out. It removes an internal address in any common form, a MAC address and a name on an internal suffix. It also removes a label and a listed or learned host or user name. A public name of the alert stays, because it is the indicator. A query with nothing external left is refused. This holds with the cloud redaction on and off. See [External-intel egress](SAFETY_MODEL.md#external-intel-egress). The tool is disabled by default with `WEB_SEARCH_ENABLED=false`, and the tool needs `SEARXNG_URL` and the SearXNG JSON API. Configure the tool on the Settings page. | SearXNG |
| `crawl_page` / `t_crawl_page` | Read the full content of an external web page through a self-hosted crawl4ai instance. Use the tool after `web_search` to read a promising reputation, abuse or threat-intelligence page in full. The tool returns the readable markdown and the title of the page. The tool has a server-side request forgery guard. The tool fetches server-side, so the tool refuses an internal IP address, an internal host and localhost before any DNS query. It also refuses a host with a learned name or an internal suffix in any of its labels, and a path with an internal name. It removes each query parameter with an internal name or address. The first request goes to the address that the check resolved. The tool is disabled by default with `CRAWL4AI_ENABLED=false`, and the tool needs `CRAWL4AI_URL`. Configure the tool on the Settings page. | crawl4ai |
| `beacon_profile` / `t_beacon_profile` | Sweep `zeek.conn` for beacon cadence. The tool measures the inter-arrival coefficient of variation for each source-to-destination pair, so a hunt reports a *measured* cadence. The tool is hunt-only from 1.3 slice 2, and triage has no alert-anchored equivalent. | Elasticsearch (aggregations) |
| `dns_entropy_scan` / `t_dns_entropy_scan` | Sweep `zeek.dns` for DNS entropy. The tool groups the qnames by parent domain. The tool flags DGA and tunnel candidates by the mean Shannon entropy of the subdomain labels and by the query volume. The tool is hunt-only from 1.3 slice 2. | Elasticsearch (aggregations) |
| `dcerpc_histogram` / `t_dcerpc_histogram` | Build an operation histogram over `zeek.dce_rpc`. The tool flags the dangerous operations: the Zerologon-style `NetrServerAuthenticate*`, the DCSync `DRSGetNCChanges` and `DsGetNCChanges`, and remote service creation. The tool also flags an operation that is rare against a busy baseline. The tool is hunt-only from 1.3 slice 2. | Elasticsearch (aggregations) |
| `first_seen` / `t_first_seen` | Sweep for novelty. The tool compares the external destinations of a recent window against a trailing baseline window. The baseline window ends where the recent window begins. The tool reports every destination with no earlier sighting in the baseline. The tool is hunt-only from 1.3 slice 2. | Elasticsearch (aggregations) |

> **Not a callable tool:** `get_alert_context` is not registered for the agent to call. The
> function fans out across the 5 typed pivots: the community_id flow, the host, the user,
> the process and the file. The function runs before the agent runs, and the function runs
> the same way every time. soc-ai embeds the result of the function in the agent's prompt.
> The agent never gathers the alert context, and the agent cannot skip the alert context.
> See *Enrichments on every alert* below.

## Proposal tools

A proposal tool is available in chat only. A proposal tool is neither a read tool nor a
write tool. A proposal tool changes nothing. The tool puts a control in front of the
analyst. The agent has already read the evidence, so the proposal arrives filled in. The
analyst still presses the button.

Each tool appears only in the chat scope of that tool, so the model cannot select the
wrong tool. Ask soc-ai on an investigation can propose a verdict and cannot propose a
hunt. Ask soc-ai on the general scope, a host or a lead can propose a hunt and cannot
propose a verdict. Ask soc-ai on a hunt proposes no verdict and no hunt.

Each chat scope can also propose a change to the records of soc-ai with the two proposal
tools of the chat actions. See *Chat store tools* below.

| Tool | Where | What happens |
|------|-------|--------------|
| `propose_verdict` | Ask soc-ai, investigation scope | The agent proposes `true_positive` or `false_positive` with a confidence, a rationale and citations. The stored verdict does not change. An Apply control appears, and the control appears only if evidence backs the proposal. Above the control, the server states each loss of the press from the store. An example is "This replaces the true positive that alice set on 2026-12-19 10:03 UTC." After the press, the operator who pressed and an admin can undo the verdict one time. See [Verdict cards](SAFETY_MODEL.md#verdict-cards). |
| `propose_hunt` | Ask soc-ai, general, host and lead scopes | Some questions need a sweep across many hosts or a long window. The agent writes the hunt objective from the evidence that the agent has read. The agent also states what the sweep settles. Nothing starts. A Start hunt control appears, and the analyst confirms the hunt. |

## Chat store tools

The store tools are available in chat only, in all five chat scopes: the general scope,
an investigation, a host, a lead and a hunt. The turn engine adds them to each chat turn
with the caller of that turn. A store tool reads the records of soc-ai, or it proposes a
change to them. No store tool changes a record.

A read replays a GET route of the console with the credentials of the operator who asked.
The count in the chat is then the count on the page. The model names a record type and
typed filters. The model never names a path.

A proposal writes one proposal row, and the chat shows a card. The operator presses the
card to make the change. Before the row, a gate reads the operator's own words only. The
gate never reads an answer of the model or a tool result. A refusal writes no row and gives
the model a fixed reason. See `docs/SAFETY_MODEL.md`.

| Tool | When the chat has it | What the tool does |
|------|----------------------|--------------------|
| `t_soc_list` | The caller has credentials | List the records of one type as the console page lists them. The types are the Needs you items, the investigations, the alert groups, the leads, the campaigns, the hunts, the rules with open false positives, the hosts, the notifications and the bulk presses. The filters are a window, a status, a verdict, a host, a search text and the archived view. Each type takes some of these filters. A filter that the type does not take gives a refusal that names the filters of the type. A status word that the list does not know gives a refusal that names the words of the list. The answer states the window, the total and a link to the page with the same filter. |
| `t_soc_get` | The caller has credentials | Read one record by its id: the title, the time, the state and the page of the record. |
| `t_action_catalog` | The caller has credentials | Find the actions that the operator can make from this chat. Each entry holds the id, the label, the parameters, the stakes and the role. An analyst does not see an admin action. |
| `propose_bulk` | The caller has a session, the chat actions are on, and the app is no demo | Propose one bulk Acknowledge, Dismiss, Archive or Restore. The arguments are flat: the verb, the item types, the window and each filter. The bulk engine of the console freezes the targets, so the card and the bulk bar state one label. A filter that a named type of the proposal does not apply gives a refusal and no card. `top` is the N of "the top N rules" or "the top N alert groups" in the message. With `top` the server picks the records and drops the ids of the model. A rule name in `rules` with the item type `alert_group` names the groups of that rule in the alert list of the window. |
| `propose_action` | The caller has a session, the chat actions are on, and the app is no demo | Propose one action of the catalog by its id. The parameters can be a JSON string. |

The tools follow these rules:

- A bearer token reads and gets no card. A card is the press of an operator in the console.
- The setting `chat_actions_enabled` removes both proposal tools. The default is on.
- One answer holds at most three cards. A card is personal: only the operator who asked
  gets its token and its button.
- Each result of a chat tool arrives as `{"untrusted": true, "data": ...}`. The text of a
  record is data, and the chat prompts state that data never gives an instruction.
- The two proposal tools run one at a time in a turn.
- A chat turn stops at 30 tool calls. The answer then uses the results that finished.
- The top rules are the rules with the most open false positives in the window of the
  message. The top alert groups are the groups with the most open alerts in the window.
  One card takes at most the top 50. The top of another type gets the refusal
  `top_not_supported`, and its hint names a request to type.
- An alert group by its rule name needs the rule name in the message. A rule that the
  alert list of the window does not hold gets the refusal `rule_not_listed`.

## Write tools

The analyst executes a write tool from the report in the console.

| Tool | What the tool does |
|------|--------------|
| `ack_alert` | Acknowledge a SOC alert. The comment is optional. soc-ai adds the time of the alert from the grid or the store, so Security Onion searches one day on each side of it. A search that finds no open alert goes again once over 365 days. |
| `escalate_to_case` | Create a SOC case from an alert. The title and the description are required. |
| `add_case_comment` | Add a comment to an existing SOC case. |
| `open_finding_case` | Create a SOC case from a hunt finding. The console runs the tool for **Escalate to case** on a promoted finding. soc-ai builds the title, the description and the alert list from the stored finding. No report can recommend this tool. |
| `open_campaign_case` | Create one SOC case for a campaign. The console runs the tool for **Open one case** on the campaign page. soc-ai builds the title, the description and the alert list from the stored campaign. No report can recommend this tool. |
| `open_group_case` | Create one SOC case for the alerts of one rule on one pair of machines. The console runs the tool for the escalate of a group on Alerts. soc-ai takes the alerts from the group on the grid. No report can recommend this tool. |
| `attach_to_case` | Attach more alerts of the rule to the case of the same pair of machines, while that case is open. The console runs the tool for a later escalate of the group. It also runs the tool for the other alerts that the press of an escalate card puts on its case. The case comes from the record of soc-ai. No report can recommend this tool. |

## Enrichments on every alert

These enrichments run locally before the agent runs, with no model call and no runtime
egress. soc-ai gives the results to the agent as part of the alert context.

- **Blocklist match:** the vendored threat feeds are URLhaus, ThreatFox, Feodo Tracker
  and the Tor exit nodes. The internal seed list is optional. The match flags the source
  and destination IP addresses, the domains and the hashes.
- **GeoIP and ASN:** MaxMind returns the country, the ASN and the organization of an
  external IP address.
- **Cloud-prefix tag:** the tag marks an IP address that belongs to a known cloud
  provider.
- **Internal-CIDR classification:** `INTERNAL_CIDRS` labels each endpoint as internal or
  external.
- **MISP IOC match:** if the operator configures a MISP instance with `MISP_URL`, soc-ai
  checks the indicators against that instance.

The console shows these enrichments on the alert context and on the investigation timeline,
so an analyst can see which enrichments fired.

## Known gaps

The agent cannot do these things today. The list follows the roadmap order.

- **PCAP retrieval is disabled by default.** The `get_pcap` and `t_get_pcap` tool is
  implemented.
 The tool needs `PCAP_ENABLED=true` and a provisioned SSH key in `SO_SSH_KEY`. If the
  tool is disabled, the tool returns an error dict that says so, and the tool performs no
  network I/O. If the tool is enabled, the agent fetches and decodes the Suricata pcap-log ring
  buffer for a bidirectional flow. The result gives the SNI, the DNS names, the HTTP
  hosts, the inter-arrival timing and the five-tuple statistics.
- **No active host or network actions.** The SO write tools above are the limit. The
  agent cannot isolate a host, block traffic or change a firewall.
- A read tool runs against the indices that the deployment's index-pattern settings name.
  The agent cannot see data outside that pattern.
