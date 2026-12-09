# soc-ai

<p align="center">
  <img src="img/banner.png" alt="soc-ai: self-hosted LLM triage for Security Onion" width="820">
</p>

soc-ai reads the alerts on a
[Security Onion](https://securityonionsolutions.com/) grid. soc-ai triages the
alerts with a large language model that the operator hosts. For each alert,
soc-ai pulls the related events and checks what else the host has done. soc-ai
runs the indicators against local threat intel. soc-ai decodes the packets from
the sensor if the payload matters. Then soc-ai gives the analyst a verdict, a
confidence number, and the reasoning behind both. Onion AI needs a Security
Onion Pro license. soc-ai is an open alternative to Onion AI.

The model runs on the hardware of the operator, behind a [LiteLLM](https://docs.litellm.ai/)
gateway. No data about the network goes out of the network. The agent recommends each
write-back, and the analyst executes each write-back. One exception exists. soc-ai can
auto-acknowledge a high-confidence, investigated false positive, and soc-ai audits that
write. A high-stakes alert waits for the analyst, unless a standing rule decision covers
the rule of the alert. The exception is off by default.

An optional cloud Oracle gives a second opinion on a hard alert. The Oracle is
off until the operator turns the Oracle on. soc-ai sanitizes the input of the
Oracle first.

!!! note
    Security Onion Solutions, LLC has no affiliation with soc-ai and does not
    endorse the project. soc-ai is a separate service. The service reads a grid
    that the operator already runs.

<p align="center">
  <img src="img/screenshot-investigation.png" alt="An investigation: the verdict, the confidence, the reasoning and the actions that wait on the analyst" width="900">
</p>

---

## The console

<div class="grid cards" markdown>

-   :material-monitor-dashboard: **The console**

    ---

    The console at `/app` opens on Needs you, the list of each decision that
    waits on the analyst. The Alerts page shows the alert queue grouped by
    rule. Each row carries the verdict and the confidence. Press Investigate
    on an alert to investigate the alert. Use auto-triage to sweep the whole
    untriaged queue. Every
    investigation has a permalink that the analyst can share.

    The top bar opens an assistant that answers questions about the grid in
    one turn. The assistant uses the same read-only tools. Ask the assistant
    which datasets the grid has, or which rule was noisiest overnight. If a
    question needs a sweep, the assistant writes the hunt objective and waits
    for the analyst to confirm the objective.

    [:octicons-arrow-right-24: Console guide](WEBUI_GUIDE.md)

</div>

soc-ai runs a read-only agent. For one alert, the agent takes these steps:

1. The agent reads the alert context, the related events and the recent alert
   history of the host. The agent queries the events with [OQL](OQL_PRIMER.md).
2. The agent enriches the indicators against on-disk threat intel: blocklists,
   GeoIP and ASN data, and cloud-prefix tagging.
3. The agent pulls and decodes raw PCAP from the sensor if the payload matters.
4. The agent weighs the evidence and writes a verdict with a confidence and a
   rationale.
5. The agent recommends the write actions for the analyst to run with one
   click: acknowledge, escalate to a case, and comment.

The agent grounds each verdict in the runbooks of the SOC team. A runbook
records what is normal on the network, which hosts are known-benign, and how
the team triages each class of alert. The [console guide](WEBUI_GUIDE.md#runbooks)
covers the Runbooks screen and the starter pack.

See [what the agent can do](AGENT_TOOLS.md) for the full tool surface and the guardrails.

---

## Hunts

Some questions cover more than one detection. *"Is anything beaconing to a rare
external IP?"* *"Are the domain controllers seeing credential-abuse lockouts?"*
*"APT-X uses technique Y. Does technique Y appear here?"* A hunt takes an
objective in plain English. The hunt runs the same read-only agent across many
hosts and a time window. The hunt returns findings and a narrative mapped to
MITRE ATT&CK. Start a hunt
from the Hunts page, from an alert group, or on a schedule.

<p align="center">
  <img src="img/hunt-console.svg" alt="A hunt: a plain-English objective drives a read-only agent loop across hosts and time, and the loop writes findings, a narrative, MITRE ATT&CK techniques, and advisory recommended actions" width="900">
</p>

A hunt follows the same safety model as an investigation. A hunt is read-only.
The agent queries and correlates. The agent never acknowledges an alert,
escalates an alert, or edits a case. The hunt runs on a bounded budget and
reports what the agent found. If the budget stops the hunt early, the hunt
still writes a grounded partial report.

soc-ai also hunts when nobody asks. An analytic runs over the grid and writes a
hit. Hits on one entity form a lead. The lead starts a lead hunt. The hunt
investigates each threat finding that names an entity, unless a campaign holds
the finding. Each investigation ends in a verdict. A confirmed attack starts or
joins a campaign. The analyst decides once on the campaign in Needs you.

<p align="center">
  <img src="img/hunting-flow.svg" alt="How this flows: an analytic finds a hit, hits on one entity form a lead, soc-ai hunts the lead and investigates the alerts and the threat findings, and a confirmed attack starts or joins a campaign that waits in Needs you" width="900">
</p>

[:octicons-arrow-right-24: The hunting guide](HUNTING.md)

---

## Safety

The analyst stays in control of every action that changes state.

- **Reads run freely.** The agent pulls events, context, enrichment and packets
  without asking. A read changes nothing.
- **Writes wait for a human.** A write acknowledges an alert, opens a case or
  adds a comment. The agent recommends the write, and the analyst executes the
  write with a click. One exception is off by default. Set
  `auto_ack_fp_enabled=true` under Settings → Triage automation. The exception
  auto-acknowledges a confident false positive. The write needs high
  confidence, and the investigation must have retrieved something first.
  soc-ai holds the write on a high-stakes alert. A high-stakes alert is
  critical or high, has an exploit, attack or malware signal, or comes from a
  decoy. A high-severity alert is not high-stakes only if each of these
  conditions is true. The alert is a Suricata alert. The classification is
  policy violation or inappropriate content. Each signature severity of the
  rule is Informational. An analyst can lift the hold for one rule with a
  standing rule decision. The term is `rule_decision_days`, and the default
  is 30 days. The decision ends after the term or when the analyst ends the
  decision. A true positive verdict on an investigation of the rule ends the
  decision at once. Every other guard stays. soc-ai audits every unattended
  write.
- **No data leaves the network without the consent of the operator.** The
  reasoning runs on the model and the hardware of the operator. The Oracle is an
  optional cloud second opinion. The Oracle is off by default. When the operator
  turns the Oracle on, soc-ai redacts internal hostnames, usernames and IP
  addresses before soc-ai sends anything. With the Oracle off, the whole
  pipeline stays on the network.

[:octicons-arrow-right-24: The full safety model](SAFETY_MODEL.md)

---

## Self-hosting

Alert triage is the task a security operations centre most wants to give to an
LLM. Alert triage is also the task where a security operations centre least
wants to send internal hostnames, usernames and IP addresses to another
company's cloud. soc-ai does the triage on the operator's own hardware:

- **No cost meter:** soc-ai has no per-seat meter, no per-alert meter and no
  per-investigation meter. No license needs a call home. soc-ai runs on the
  operator's own host.
- **Local or air-gapped:** the reasoning runs on a model that the operator hosts. The
  Oracle is off by default, so the whole pipeline works with no internet
  connection.
- **Readable reasoning:** every verdict cites the events that the verdict rests on. A
  true-positive or false-positive verdict needs one of four grounds. The
  grounds are a successful tool call, a rule-grounded benign template, a
  concrete indicator-of-compromise hit and a cited correlated-pivot record.
  soc-ai rewrites any weaker verdict to `needs_more_info`. The logic is open, so the
  operator can read how soc-ai reached a verdict and then change the logic.
- **The analyst approves every change.** The agent recommends a write, and the
  analyst executes the write. The false-positive auto-acknowledge is the one
  unattended write. The auto-acknowledge is off by default, bounded and audited.
  The auto-acknowledge never fires if the investigation retrieved nothing.

---

## Architecture

<p align="center">
  <img src="img/architecture.png" alt="Architecture: the analyst drives soc-ai, which reads Security Onion and local intel, reasons with a local model, and writes only what the analyst allows" width="900">
</p>

`ANALYST_MODEL` names the one model that the agent triages with. That model is
whatever model the gateway serves. Model IDs drift, so probe `/v1/models` again
to confirm the ID. The reasoning runs on the host of the operator. The Oracle
path is the only path that reaches a cloud API. The operator opts in to the
Oracle. The Oracle reads sanitized input only.

[:octicons-arrow-right-24: Architecture in depth](ARCHITECTURE.md)

---

## Installation

<div class="grid cards" markdown>

-   :material-rocket-launch: **Quickstart**

    ---

    Clone the repo, run `./setup.sh`, and work the first alert in the browser.

    [:octicons-arrow-right-24: Quickstart](quickstart.md)

-   :material-shield-check: **Security Onion setup**

    ---

    The Security Onion account, role and firewall prerequisites. These steps cause the most install problems.

    [:octicons-arrow-right-24: SO setup](SECURITY-ONION-SETUP.md)

-   :material-docker: **Docker deployment**

    ---

    The required mounts, SELinux relabeling, upstream TLS trust, and the port 8443 conflict.

    [:octicons-arrow-right-24: Docker](DOCKER.md)

</div>

---

soc-ai is open source under the [Apache-2.0 license](https://github.com/nuk3s/soc-ai/blob/main/LICENSE).
On a network that already runs Security Onion, soc-ai runs a local model over
the alert queue. The [roadmap](ROADMAP.md) records what shipped, what comes next,
and what ships off by default. The notes of each release are under Project.
