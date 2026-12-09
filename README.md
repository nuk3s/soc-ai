<div align="center">

<img src="docs/img/banner.png" alt="soc-ai: self-hosted LLM triage for Security Onion" width="820">

<p>
  <img src="https://img.shields.io/badge/license-Apache%202.0-4b8bf5" alt="Apache 2.0">
  <img src="https://img.shields.io/badge/python-3.12-4b8bf5" alt="Python 3.12">
  <img src="https://img.shields.io/badge/Security%20Onion-3.0-3fb950" alt="Security Onion 3.0">
  <img src="https://img.shields.io/badge/status-1.6.1-3fb950" alt="1.6.1">
  <a href="https://soc-ai-demo.onrender.com/"><img src="https://img.shields.io/badge/live%20demo-online-3fb950" alt="Live demo"></a>
</p>

[Live demo](https://soc-ai-demo.onrender.com/) · [Docs site](https://nuk3s.github.io/soc-ai/) · [Quickstart](docs/quickstart.md) · [Roadmap](docs/ROADMAP.md)

</div>

soc-ai triages the alerts on a [Security Onion](https://securityonionsolutions.com/) grid with a large language model that the operator hosts. For each alert, soc-ai pulls the related events, checks the indicators against local threat intel and decodes the packets if the payload matters. Then soc-ai gives the analyst a verdict, a confidence number and the reasoning behind both.

<div align="center">
  <img src="docs/img/screenshot-investigation.png" alt="An investigation: the verdict, the confidence, the reasoning and the actions that wait on the analyst" width="900">
</div>

> Security Onion Solutions, LLC has no affiliation with soc-ai and does not endorse the project. soc-ai is a separate service. The service reads a grid that the operator already runs.

## Quick start

Try the [live demo](https://soc-ai-demo.onrender.com/) first. The live demo needs no install and no login. The same demo runs on a local host in 5 minutes. The local demo needs no Security Onion grid and no model.

```bash
docker compose -f docker-compose.demo.yml up --build   # then open http://127.0.0.1:8080
```

A full install needs a Linux host with `git` and `curl`, network reach to the grid, and a model. The model is a local OpenAI-compatible endpoint or a cloud API key with redacted egress.

```bash
git clone https://github.com/nuk3s/soc-ai.git && cd soc-ai
./setup.sh
```

`setup.sh` checks the connection settings, asks which model to use, builds the image and starts the stack. Then the script runs the doctor and prints the URL and the admin password. Open `https://<host>:8443/app` and sign in as `admin`. Then open **Alerts** and press **Investigate** on a detection.

Read the [Security Onion prerequisites](docs/SECURITY-ONION-SETUP.md) before the first install. People skip two steps there: the firewall pinhole and the audit-log role grant. [docs/quickstart.md](docs/quickstart.md) has the full path from the clone to the first verdict.

## Capabilities

- Triage: the agent reads an alert and the related events, enriches the indicators and decodes the PCAP. The agent writes a verdict with citations.
- Hunts: the analyst types an objective in plain English, and the read-only agent runs the hunt across many hosts and a time window.
- Analytics and leads: analytics run over the grid on a schedule. Hits on one entity form a lead, and the lead starts a dedicated hunt.
- Campaigns: proven links join the investigations of one attack into one campaign. The analyst decides once on the campaign: one case, a close with a reason, or an authorization.
- Needs you: one list holds each decision that waits on the analyst, the most important first.
- Rule decisions: the analyst acknowledges the open false positives of one rule with one press. A standing decision lets soc-ai acknowledge the later false positives of the rule for 30 days by default.
- Runbooks: the agent cites the procedures of the SOC team. The repo ships a starter pack of 10 runbooks.
- Evidence gates: a true-positive or false-positive verdict needs evidence that the run retrieved. A weaker verdict becomes `needs_more_info`.
- Write-backs: the agent recommends an acknowledge, an escalation or a comment. The analyst runs the action with one click, and soc-ai audits the action.
- Privacy: the model runs on the hardware of the operator. The optional cloud Oracle is off by default. The Oracle reads redacted input only.
- Operations: `soc-ai doctor` checks every dependency and names the fix. `soc-ai backup` writes the store into one file.

## Documentation

The [docs site](https://nuk3s.github.io/soc-ai/) holds the same pages, with search.

- Installation: [Quickstart](docs/quickstart.md) · [Security Onion setup](docs/SECURITY-ONION-SETUP.md) · [Docker deployment](docs/DOCKER.md) · [Bare-metal deployment](docs/DEPLOYMENT.md) · [Blocklists](docs/BLOCKLISTS.md) · [Sensor PCAP setup](docs/SENSOR_PCAP_SETUP.md)
- Operation: [Console guide](docs/WEBUI_GUIDE.md) · [Hunting](docs/HUNTING.md) · [Agent tools](docs/AGENT_TOOLS.md) · [OQL primer](docs/OQL_PRIMER.md) · [OQL hunting examples](docs/OQL_HUNT_EXAMPLES.md) · [Test PCAPs](docs/TEST_PCAPS.md)
- Design: [Architecture](docs/ARCHITECTURE.md) · [Safety model](docs/SAFETY_MODEL.md) · [Audit chain breaks](docs/AUDIT-CHAIN.md) · [Lesser models](docs/LESSER_MODELS.md)
- Project: [Roadmap](docs/ROADMAP.md) · Release notes [1.6.1](docs/releases/1.6.1.md), [1.6.0](docs/releases/1.6.0.md), [1.5.3](docs/releases/1.5.3.md), [1.5.2](docs/releases/1.5.2.md), [1.5.1](docs/releases/1.5.1.md) and [1.5.0](docs/releases/1.5.0.md) · [Changelog](CHANGELOG.md) · [Security policy](.github/SECURITY.md)
- Blog: [soc-ai hunts on its own now](docs/blog/2026-10-soc-ai-hunts-on-its-own-now.md) · [Getting an LLM to show its work](docs/blog/2026-07-getting-an-llm-to-show-its-work.md)

## Roadmap

<div align="center">
  <img src="docs/img/roadmap.svg" alt="The soc-ai roadmap. Releases 1.0 to 1.6 shipped: triage engine, measurement, operations, hunting, trust, proactive hunting and operator workflow. 1.6 is the current release. 1.7 measures the lead thresholds and runs the hunting layer on a production deployment." width="900">
</div>

Release 1.6 is the current release. soc-ai records each span of time when grid data is missing. soc-ai shows that grid gap to the operator. The sweeps do not score the hours of a gap. The operator can act on waiting actions from one list and on many leads with one press. Release 1.6.1 joins the investigations of one activity into a campaign and gives the console one design system. Release 1.7 validates the lead thresholds on a production deployment. [docs/ROADMAP.md](docs/ROADMAP.md) has the full plan, and [CHANGELOG.md](CHANGELOG.md) has every version.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). The guide covers the dev setup, the checks that CI runs and the writing style.

## License

Apache 2.0. See [LICENSE](LICENSE).
