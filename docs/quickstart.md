# Quickstart

This page goes from `git clone` to a verdict on a real alert of the grid in about
30 minutes. The one-time Security Onion prerequisites take most of that time.
Try the demo first, because the demo takes 5 minutes.

## 0. Demo

The demo takes 5 minutes. The demo needs no Security Onion grid and no model.
The demo needs Docker with the compose plugin. `setup.sh` installs Docker only in
step 4, so install Docker first for the demo.

```bash
git clone https://github.com/nuk3s/soc-ai.git && cd soc-ai
docker compose -f docker-compose.demo.yml up --build
# → http://127.0.0.1:8080/app/
```

The terminal shows the address `0.0.0.0:8080`, which is the address inside the container. Open
`http://127.0.0.1:8080/app/` in the browser. If another program uses port 8080, set another port:

```bash
SOC_AI_DEMO_PORT=8090 docker compose -f docker-compose.demo.yml up --build
# → http://127.0.0.1:8090/app/
```

To stop the demo, press Ctrl+C in the terminal. Then remove the container:

```bash
docker compose -f docker-compose.demo.yml down
```

`docker compose -f docker-compose.demo.yml down --rmi all` also removes the image of the
demo. Each start of the demo has fresh sample data, also after Ctrl+C or a restart of the
computer. The demo keeps no change of an earlier start.

The demo holds one story on a small network of 24 machines. Some investigations
are recordings of soc-ai on a test grid, with corrections that make them agree
with the sample data. A person or a script wrote the hosts, the leads, the analytics
and the rest. Every page of the console shows data, except Settings. The demo
runs the same console that later connects to the grid. No data leaves the
host. The hosted copy is
[the live demo](https://soc-ai-demo.onrender.com/). The live demo needs no install
and no login.

The compose file starts the demo with private copies. The setting
`SOC_AI_DEMO_COPIES` selects what a visitor can do:

- **Above 0, the demo with private copies.** Your first action makes a private copy
  of the sample data. Your actions change only your own copy. A new investigation
  uses a scripted model. The searches and the evidence checks run on the sample
  data. The copy ends after 30 minutes with no action, after 2 hours, or when the
  demo restarts or sleeps. A full demo can end a copy after 5 minutes with no action.
  A page that stays open does not keep the copy.
  A hosting service can stop a demo that gets no requests. The demo then sleeps.
  "Reset my copy" ends it at once.
- **With 0, the replay demo.** The demo replays recorded investigations, opens a
  sample hunt, and gives recorded chat answers. It refuses each other action.

Neither form starts a new hunt. In the demo with private copies, "New hunt" lists
questions, and each question opens its sample hunt. In the replay demo, "Start hunt"
opens a sample hunt.

`GET /api/v1/demo-status` holds `"interactive": true` in a demo with private copies.
The demo does not show the quality or the speed of a real model in either form. Do not
type private data into the demo.

| Variable | Default of the compose file | Meaning |
|---|---|---|
| `SOC_AI_DEMO_COPIES` | 5 | The number of visitors who can hold a private copy at one time, from 0 to 100. The app itself defaults to 0. |
| `SOC_AI_DEMO_PUBLIC_ORIGIN` | empty | The address of the demo in the browser, for example `http://192.0.2.10:8080`. The demo with private copies accepts an action from this address only. Empty permits a loopback address only. |
| `SOC_AI_DEMO_BIND` | `127.0.0.1` | The address on which Docker publishes the demo. The demo has no login. With another value, set `SOC_AI_DEMO_PUBLIC_ORIGIN` too. |
| `SOC_AI_DEMO_PORT` | 8080 | The port on which Docker publishes the demo. |
| `PROXY_TRUSTED_IPS` | empty | The addresses or the ranges of the reverse proxies in front of the demo, with commas between them. With a proxy and no value, all visitors share the limits for one address. |

With `SOC_AI_DEMO` off, the first two variables have no effect. A value that is not
valid still stops the start of the app. The
[safety model](SAFETY_MODEL.md#public-demo) states the limits of the demo.

## 1. Requirements

- A **Linux host** with `git` and `curl`. `setup.sh` installs Docker if the host
  needs Docker. The script does so on RHEL, Rocky and Alma 10 too.
- **Network reach** to the Security Onion grid. The host needs the Security
  Onion web UI and Elasticsearch on TCP 9200. Open a pinhole for the IP address
  of this host through the Security Onion firewall. See
  [SO prerequisites](SECURITY-ONION-SETUP.md).
- **A model behind a gateway that the operator runs.** Any OpenAI-compatible
  endpoint works: a LiteLLM gateway, vLLM or Ollama. With no backend, the
  bundled profile starts one. See [Standing one up](LESSER_MODELS.md#standing-one-up).
  The day-1 cost is the model download and the hardware.
  The installer offers no cloud route in this release.
  [Egress redaction for a cloud model](SAFETY_MODEL.md#egress-redaction-for-a-cloud-model)
  states why, and what still leaves in clear with the redaction on.

```bash
# minimal images lack git and curl:
sudo dnf install -y git curl    # RHEL / Rocky / Alma / Fedora
sudo apt install -y git curl    # Debian / Ubuntu
```

## 2. Source

Clone the repository on the soc-ai host. The audit grant and the installer run
from this directory. If the demo ran on this host, use the clone of the demo.

```bash
git clone https://github.com/nuk3s/soc-ai.git && cd soc-ai
```

## 3. Audit grant

The tamper-evident audit log needs an Elasticsearch write grant. The stock
`analyst` role does not have that grant. The audit log **fails closed**. Without
the grant, soc-ai stops every acknowledge, escalate and comment. The console
shows the reason: "soc-ai could not write the audit record of this action, so it
stopped the action." Run one command against the Security Onion manager:

```bash
ssh <admin>@<so-manager> 'sudo bash -s' < scripts/setup-audit-index.sh
```

The command can run before the installer or after the installer. The doctor
below reports a missing grant. For the detail, see [SO prerequisites](SECURITY-ONION-SETUP.md).

## 4. Install

```bash
./setup.sh
```

The installer asks about 20 questions. Have these values ready: the Security Onion URL, an
analyst user name with its password, the gateway URL and the gateway API key. Most other
questions show a default, and Enter accepts it.

The installer does the following:

1. The installer validates the Security Onion and Elasticsearch credentials
   before the build. The build takes about 3 minutes.
2. The installer asks for the address of the gateway. It warns when the
   address is `localhost`. For a host outside the network with
   `ANALYST_CLOUD_REDACTION` off, `./setup.sh --auto` stops. An interactive
   install asks the operator to type yes, and each other answer stops it.
3. The installer lets the operator pick the model from the live list of the
   gateway.
4. The installer offers day-1 auto-triage. Auto-triage runs every 5 min and is
   capped at 25 targets a sweep. Auto-triage acts on high-severity alerts and above.
   It also acts on each alert that carries no severity label.
5. The installer offers the 10-runbook starter pack.
6. The installer generates the secrets and a TLS certificate.
7. The installer starts the stack.
8. The installer runs the **doctor**.
9. The installer prints the URL and the admin password.

![soc-ai install: the clone, the guided setup, the build and the doctor. Then the URL with the admin password, the health check, the sign-in and the first triage. The last frame shows the triage report.](img/install-walkthrough.gif)

`setup.sh` builds the image from the Dockerfile in place. To skip the build, run
`./setup.sh --prebuilt`. That command pulls the image from
[GHCR](https://github.com/nuk3s/soc-ai/pkgs/container/soc-ai), pinned to the
release version. Set `SOC_AI_IMAGE_TAG=<x.y.z>` to pin another version. The
versions are on [the releases page](https://github.com/nuk3s/soc-ai/releases).
If the registry refuses the pull, `setup.sh` says so. Then the installer offers to
build from source in the same run. Enter answers no. With `--auto`, it builds with no question.

For a host that cannot reach the internet, see
[Install on a host with no internet](DOCKER.md#install-on-a-host-with-no-internet).

The doctor prints a pass and fail table over every dependency. The doctor checks
the config, the local store and the store migrations, and connectivity at the DNS,
TCP and TLS layers. The doctor checks Security Onion, the gateway, and the
Elasticsearch privileges *including the audit grant*. The doctor checks the
index-pattern coverage and the measured fitness of the model against the triage
contract. The row `gateway redaction` is WARN when the gateway is outside the
network and `ANALYST_CLOUD_REDACTION` is off. Every failing line names the fix.

Run the doctor again at any time with
`docker exec soc-ai python -m soc_ai doctor`. From a source checkout, run
`uv run soc-ai doctor`.

!!! tip "Unattended installs"
    Fill in `setup.conf` once. Then run `./setup.sh --auto` on the next host.

## 5. First alert

1. Open `https://<host>:8443/app`.
2. Accept the self-signed certificate.
3. Sign in as `admin` with the printed password.
4. The console opens on Needs you. Open **Alerts** in the sidebar.
5. Pick a detection and press **Investigate**.

The console then shows the agent at work. The agent pulls the alert with the Zeek
context of the alert, and enriches the indicators. It also reads packets when packet
fetch is on. Packet fetch is off by default. The agent then writes a
verdict and shows what the agent looked at. The model has read-only tools. Each
acknowledge, escalate and comment that the agent recommends waits for a press.
[Unattended writes and egress](SAFETY_MODEL.md#unattended-writes-and-egress)
lists the writes that run with no press. If auto-triage is on, auto-triage works
through the backlog. Look again after 5 minutes.

![The soc-ai console: an investigation with the verdict, the confidence, the reasoning and the actions that wait on the analyst](img/screenshot-investigation.png)

The picture shows an example detection on synthetic data. The real alerts on
the grid look the same.

## 6. Backup

`soc-ai backup` writes the live store into a portable tar.gz file. The store
holds the investigations, the runbooks and the settings saved in the console.
The archive does not hold `.env`. Keep a copy of `.env` too. The backup is safe
while the app runs. `soc-ai restore` puts the data back. See
[Backup and restore](DOCKER.md#backup-and-restore).

## 7. Update

Make a backup before each update. Read the section "Upgrade" of the
[release note](https://github.com/nuk3s/soc-ai/releases) too. Then do the steps for the type
of the install:

- **Image built by `./setup.sh`:** [Update](DOCKER.md#update).
- **Image pulled by `./setup.sh --prebuilt`:**
  [Update of a prebuilt install](DOCKER.md#update-of-a-prebuilt-install). The line
  `SOC_AI_IMAGE_TAG` in `.env` pins the release. A pull with the old pin gets the old release.
- **Systemd install:** [Update](DEPLOYMENT.md#11-update).

## Next steps

- [Console guide](WEBUI_GUIDE.md): triage, auto-triage, investigations and config
- [Lesser models](LESSER_MODELS.md): how to start a backend, and how to qualify a small or slow model
- [Agent tools](AGENT_TOOLS.md) · [Safety model](SAFETY_MODEL.md)
- [Docker deployment](DOCKER.md): the required mounts, SELinux relabeling, upstream TLS trust through `*_VERIFY_SSL`, the port 8443 conflict with the Security Onion nginx, and the manual, rsync and systemd paths
- [Security Onion setup](SECURITY-ONION-SETUP.md): the Security Onion account, the role and the firewall
