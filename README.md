<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/brand/banner-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/img/brand/banner-light.png">
  <img src="docs/img/brand/banner-dark.png" alt="soc-ai: AI triage and threat hunting for Security Onion. Works the alerts that fire. Hunts for the attacks that raise none." width="100%">
</picture>

<p>
  <a href="https://soc-ai-demo.onrender.com/"><img src="https://img.shields.io/badge/live%20demo-open-4b8bf5?style=flat-square&labelColor=0e1117" alt="Live demo"></a>
  <a href="docs/releases/1.6.3.md"><img src="https://img.shields.io/badge/status-1.6.3-3fb950?style=flat-square&labelColor=0e1117" alt="Current release 1.6.3"></a>
  <a href="docs/SECURITY-ONION-SETUP.md"><img src="https://img.shields.io/badge/Security%20Onion-3-3fb950?style=flat-square&labelColor=0e1117" alt="Works with Security Onion 3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-8792a3?style=flat-square&labelColor=0e1117" alt="License: Apache 2.0"></a>
</p>

**[Live demo](https://soc-ai-demo.onrender.com/)** &nbsp;·&nbsp; **[Quickstart](docs/quickstart.md)** &nbsp;·&nbsp; **[Docs](https://nuk3s.github.io/soc-ai/)** &nbsp;·&nbsp; **[Safety model](docs/SAFETY_MODEL.md)** &nbsp;·&nbsp; **[Roadmap](docs/ROADMAP.md)**

</div>

soc-ai is a self-hosted analyst for your [Security Onion](https://securityonionsolutions.com/) grid. It investigates your alerts and tells you what it found. With one setting on, it learns what is normal for each machine, and it hunts when something departs from that. It joins the investigations of one attack into one campaign, so you decide once.

The model runs where you choose. Its tools can only read.

<div align="center">
  <img src="docs/img/brand/product.png" alt="A campaign in the soc-ai console: jump01 acted against fs01. The page shows the timeline, the attack graph and the decision that waits on the analyst." width="920">
  <br><sub>A campaign in the <a href="https://soc-ai-demo.onrender.com/">live demo</a>. The demo data comes from a test grid and a script.</sub>
</div>

## What it does

<table>
<tr>
<td width="50%" valign="top">
<img src="docs/img/brand/feature-triage.png" alt="An investigation with a true positive verdict and the reasoning behind it">
<h3>Triage</h3>
soc-ai pulls the related events and checks the indicators against local threat intel. You get a verdict, a confidence number and the reasoning.
</td>
<td width="50%" valign="top">
<img src="docs/img/brand/feature-learn.png" alt="The behavior profile of a machine: ports, peers, names, processes, users, hours and connection rate">
<h3>Learn</h3>
soc-ai builds a baseline for each machine: ports, peers, DNS names, processes, users, hours and connection rate. A departure from the baseline becomes a signal. This part is off until you turn it on.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/img/brand/feature-hunt.png" alt="A hunt that soc-ai started on its own after several signals collected on one machine">
<h3>Hunt</h3>
Signals that collect on one machine form a lead, and the lead starts a hunt. You can also type an objective in plain English.
</td>
<td width="50%" valign="top">
<img src="docs/img/brand/feature-campaigns.png" alt="The timeline and the attack graph of a campaign">
<h3>Connect</h3>
Proven links join the investigations of one attack into a campaign. You open one case, record authorized activity, or close the campaign with a reason.
</td>
</tr>
</table>

## How it works

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/brand/how-it-works-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/img/brand/how-it-works-light.png">
  <img src="docs/img/brand/how-it-works-dark.png" alt="soc-ai reads the grid. Alerts go to triage. Quiet activity goes through learn, hunt and investigate. Plain code checks the evidence, and then the analyst decides." width="920">
</picture>
</div>

Plain code checks each true positive and false positive verdict. A verdict with no retrieved evidence becomes `needs_more_info`, unless a fixed rule marks the alert as routine traffic. The model cannot skip that check. [Architecture](docs/ARCHITECTURE.md) has the full design.

## Quick start

**Look first.** The [live demo](https://soc-ai-demo.onrender.com/) needs no install and no login. It sleeps when nobody uses it, so the first page can take a minute.

**Run the demo on your own machine.** It needs no grid and no model. This command starts it with private copies: you can investigate an alert and act on it, and your changes stay in your own copy.

```bash
git clone https://github.com/nuk3s/soc-ai.git && cd soc-ai
docker compose -f docker-compose.demo.yml up --build   # then open http://127.0.0.1:8080
```

**Connect your grid.** You need a Linux host, network reach to Security Onion, and a model.

```bash
./setup.sh
```

The installer checks each connection, asks which model to use and starts the stack. Then it prints the address and the admin password. Read the [Security Onion prerequisites](docs/SECURITY-ONION-SETUP.md) first, because most failed installs miss the firewall rule or the audit grant.

> [!IMPORTANT]
> With a local model and the default settings, the alert data stays on your network. A gateway that sends the model calls to a cloud provider sends the alert data to that provider. `setup.sh` offers no cloud route in this release, and it turns on no redaction. The [safety model](docs/SAFETY_MODEL.md#egress-redaction-for-a-cloud-model) states why, and what still leaves in clear with the redaction on. Test the redaction on your own data before you rely on it.

## What is ready, and what is early

soc-ai is in beta.

| Part | State | Default |
| --- | --- | --- |
| Triage, when you press **Investigate** | Ready. The most tested part | On |
| Scheduled triage of new alerts, high severity and up | Ready | The installer asks, and suggests yes. Off in a manual install |
| Baselines for each machine | Early. Needs about 7 days of history | Off. Set `entity_profiles_enabled` |
| Hunts that start from a lead | Early. Not yet proven for a week on a production grid | On |
| Written detections, such as Kerberoasting | Early. Run them in shadow for a week first | Off. Set `hunt_spec_sweeps_enabled` |
| Campaigns | Early. New in 1.6.1 | On |
| Packet fetch and decode | Ready. Needs [sensor setup](docs/SENSOR_PCAP_SETUP.md) | Off |

The [hunting guide](docs/HUNTING.md#settings) lists the settings of hunts, baselines and detections. The [roadmap](docs/ROADMAP.md) says what comes next.

## You stay in charge

- **The model has read-only tools.** None of them writes to Security Onion. The model recommends an action, and you press the button.
- **Three writes to an alert or a case can happen without a click.** soc-ai comments on a campaign case that you opened, when that campaign grows. If you turn on automatic acknowledge, soc-ai also acknowledges a confident false positive, and the similar alerts that share its verdict. Automatic acknowledge is off by default.
- **soc-ai also keeps its own records in the grid.** It writes its audit log there. The nightly quality check writes a few test documents and removes them, and it is off by default.
- **Each write to an alert or a case is audited.** The audit log is a hash chain, so a changed record shows.
- **The rules are open.** You can read the code that overrules the model.

Read the [safety model](docs/SAFETY_MODEL.md) before you connect a production grid.

## Do you have Security Onion Pro?

Try its built-in Onion AI first. It triages alerts and can use a local model too. soc-ai needs no Pro license, and it adds baselines, hunts and campaigns that you can inspect and change.

## Documentation

| Install | Use | Understand |
| --- | --- | --- |
| [Quickstart](docs/quickstart.md) and [update](docs/quickstart.md#7-update) | [Console guide](docs/WEBUI_GUIDE.md) | [Architecture](docs/ARCHITECTURE.md) |
| [Security Onion setup](docs/SECURITY-ONION-SETUP.md) | [Hunting](docs/HUNTING.md) | [Safety model](docs/SAFETY_MODEL.md) |
| [Docker](docs/DOCKER.md) and [bare metal](docs/DEPLOYMENT.md) | [Agent tools](docs/AGENT_TOOLS.md) | [Audit chain](docs/AUDIT-CHAIN.md) |
| [Blocklists](docs/BLOCKLISTS.md) | [OQL primer](docs/OQL_PRIMER.md) and [examples](docs/OQL_HUNT_EXAMPLES.md) | [Small and slow models](docs/LESSER_MODELS.md) |

The [docs site](https://nuk3s.github.io/soc-ai/) holds the same pages with search.

## Contribute

Found a wrong verdict or a noisy hunt? [Open an issue](https://github.com/nuk3s/soc-ai/issues), and leave out real hostnames and addresses. [CONTRIBUTING.md](CONTRIBUTING.md) covers the dev setup, the checks and the writing style. Report a vulnerability through the [security policy](.github/SECURITY.md).

## License

[Apache 2.0](LICENSE).

<sub>soc-ai is an independent project. Security Onion Solutions, LLC has no affiliation with soc-ai and does not endorse it. Security Onion is a trademark of Security Onion Solutions, LLC.</sub>
