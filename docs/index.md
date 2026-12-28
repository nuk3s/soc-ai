---
template: home.html
description: "AI triage and threat hunting for Security Onion. soc-ai investigates your alerts and hunts for attacks that raised no alert. With one setting on, it learns what is normal for each machine. You choose the model."
hide:
  - navigation
  - toc
  - path
---

# soc-ai: AI triage and threat hunting for Security Onion { .sa-hidden }

## Four jobs, one queue

<div class="sa-feature" markdown>
<div markdown>

### Triage each alert

soc-ai pulls the related events, checks the indicators against local threat intel and reads the history of the host. You get a verdict, a confidence number and the reasoning.

[Read about investigations](WEBUI_GUIDE.md)

</div>

![An investigation with a true positive verdict and the reasoning behind it](img/brand/feature-triage.png)

</div>

<div class="sa-feature" markdown>
<div markdown>

### Learn what is normal

soc-ai builds a baseline for each machine: ports, peers, DNS names, processes, users, hours and connection rate. A departure from the baseline becomes a signal. This part is off until you set `entity_profiles_enabled`. The picture shows demo data.

[Read about baselines](HUNTING.md#the-baseline-behind-a-profile-departure)

</div>

![The behavior profile of a machine, with eight measured rows and 30 days of history](img/brand/feature-learn.png)

</div>

<div class="sa-feature" markdown>
<div markdown>

### Hunt what stayed quiet

Signals that collect on one machine form a lead, and the lead starts a hunt. You can also type an objective in plain English and pick the time range.

[Read about hunts](HUNTING.md)

</div>

![A hunt that soc-ai started on its own after several signals collected on one machine](img/brand/feature-hunt.png)

</div>

<div class="sa-feature" markdown>
<div markdown>

### Connect one attack

Proven links join the investigations of one attack into a campaign. You decide once: open one case, record authorized activity, or close the campaign with a reason.

[Read about campaigns](HUNTING.md#campaigns)

</div>

![The timeline and the attack graph of a campaign](img/brand/feature-campaigns.png)

</div>

## How it works

<div class="sa-diagram" markdown>

![soc-ai reads the grid. Alerts go to triage. Quiet activity goes through learn, hunt and investigate. Plain code checks the evidence, and then the analyst decides.](img/brand/how-it-works-dark.png#only-dark)
![soc-ai reads the grid. Alerts go to triage. Quiet activity goes through learn, hunt and investigate. Plain code checks the evidence, and then the analyst decides.](img/brand/how-it-works-light.png#only-light)

</div>

Plain code checks each true positive and false positive verdict. A verdict with no retrieved evidence becomes `needs_more_info`, unless a fixed rule marks the alert as routine traffic. The model cannot skip that check. [Architecture](ARCHITECTURE.md) has the full design.

## You stay in charge

<div class="grid cards sa-two" markdown>

-   :material-eye-outline: **The model has read-only tools**

    ---

    None of them writes to Security Onion. The model recommends an action, and you press the button.

-   :material-server-outline: **The model runs where you choose**

    ---

    On your own hardware and with the default settings, the alert data stays on your network. A gateway that sends the model calls to a cloud provider sends the alert data to that provider. The installer offers no cloud route in this release, and it turns on no redaction. The [safety model](SAFETY_MODEL.md#egress-redaction-for-a-cloud-model) states why.

-   :material-link-variant: **Writes are audited**

    ---

    Each write to an alert or a case goes into the audit log. The log is a hash chain, so a changed record shows.

-   :material-hand-back-right-outline: **Three writes can happen without a click**

    ---

    soc-ai comments on a campaign case that you opened, when that campaign grows. If you turn on automatic acknowledge, it also acknowledges a confident false positive, and the similar alerts that share its verdict.

</div>

soc-ai also writes its own audit records to the grid. The nightly quality check, off by default, writes a few test documents there and removes them. [Read the safety model](SAFETY_MODEL.md) before you connect a production grid.

## What is ready, and what is early

soc-ai is in beta.

<div class="sa-wide" markdown>

| Part | State | Default |
| --- | --- | --- |
| Triage, when you press **Investigate** | Ready. The most tested part | On |
| Scheduled triage of new alerts, high severity and up | Ready | The installer asks, and suggests yes. Off in a manual install |
| Baselines for each machine | Early. Needs about 7 days of history | Off. Set `entity_profiles_enabled` |
| Hunts that start from a lead | Early. Not yet proven for a week on a production grid | On |
| Written detections, such as Kerberoasting | Early. Run them in shadow for a week first | Off. Set `hunt_spec_sweeps_enabled` |
| Campaigns | Early. New in 1.6.1 | On |
| Packet fetch and decode | Ready. Needs [sensor setup](SENSOR_PCAP_SETUP.md) | Off |

</div>

The [hunting guide](HUNTING.md#settings) lists the settings of hunts, baselines and detections. The [roadmap](ROADMAP.md) says what comes next.

## Start here

<div class="grid cards" markdown>

-   :material-play-circle-outline: **Look around**

    ---

    The live demo needs no install and no login. Its data comes from a test grid and a script.

    [Open the live demo](https://soc-ai-demo.onrender.com/)

-   :material-download-outline: **Install it**

    ---

    Clone the repo, run `./setup.sh` and work your first alert. Allow about 30 minutes.

    [Quickstart](quickstart.md)

-   :material-shield-key-outline: **Prepare Security Onion**

    ---

    The account, the role, the firewall rule and the audit grant. Most failed installs miss one of these.

    [Security Onion setup](SECURITY-ONION-SETUP.md)

</div>

## Common questions

??? question "Do I need Security Onion Pro?"

    No. If you have Pro, try its built-in Onion AI first. It triages alerts and can use a local model too. soc-ai adds baselines, hunts and campaigns that you can inspect and change.

??? question "Which model do I need?"

    soc-ai works with any OpenAI-compatible endpoint, such as LiteLLM, vLLM or Ollama, if the model can call tools. A stronger model gives better verdicts. [Lesser models](LESSER_MODELS.md) shows how to test a model before you rely on it.

??? question "What if a verdict is wrong?"

    You can override each verdict. You can also replay old alerts that you already decided, and compare. Do that on your own grid before you turn on a schedule.

??? question "Is soc-ai part of Security Onion?"

    No. soc-ai is an independent project. Security Onion Solutions, LLC has no affiliation with soc-ai and does not endorse it. soc-ai is a separate service that reads a grid you already run.
