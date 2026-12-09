# Security Onion account requirements

soc-ai connects to a Security Onion 3.0 grid on 3 paths. Each path needs a different
privilege. SO means Security Onion in this document. A wrong privilege is the most common
install problem. This document states what the account behind each path needs.

| Path | Purpose | Authentication | Privilege needed |
|------|--------------|----------------------|------------------|
| **Read / triage** | Pulls alerts, events, cases, detections and playbooks | Elasticsearch basic auth with `ES_USERNAME` and `ES_PASSWORD` | `read` and `view_index_metadata` on the events indices and the SO indices. The stock `analyst` role covers this. |
| **Write-back** | ack / escalate-to-case / add-comment | SO web API with the SO login. The login uses a Kratos session cookie. | A valid SO analyst login. The path needs no ES write privilege. |
| **Audit log** | Tamper-evident forensic record of every action | Elasticsearch basic auth. This is the same identity as Read. | `write` and index-create on `soc-ai-audit-*`. This is NOT in the stock `analyst` role. |
| **PCAP (optional)** | Pulls full packet captures from a sensor | SSH to the sensor with a de-privileged key | A sensor SSH key. The key is not an SO role and not an ES role. |

The rest of this document explains each row. The network comes first.

---

## 0. Firewall pinhole for the soc-ai host

soc-ai's host must *reach* the grid before any credential matters. Security Onion
firewalls all services of the grid by default. A host outside the allow-list cannot open a
socket to Elasticsearch or to the web API. A blocked connection looks like a wrong
password or an unreliable network. Most operators meet this problem first.

Add soc-ai's source IP to SO's firewall, so that the soc-ai host can reach:

- **Elasticsearch REST, TCP 9200.** This port carries the read and triage path and the
  audit write. This port is the important one, because ES 9200 is not open to analyst
  workstations by default.
- **The web API, TCP 443.** This port carries ack, escalate-to-case and comment.
- **A sensor over SSH, TCP 22**, only if PCAP fetch is enabled.

**Allow-list the host IP under Docker.** The default Docker bridge network NATs the
traffic of the container out of the address of the Docker host. SO then sees the IP of the
Docker host. Allow-list that address. An internal `172.x` container address does not work. A
host-networked deployment uses the host IP anyway. This rule holds for both methods
below.

**Recommended: use the SOC web UI.** On the SO manager, open Administration →
Configuration → Firewall. Pick a host group that may reach Elasticsearch REST and the
analyst and web ports, or add one. On a stock SO 3.0 grid the `analyst` host group
covers the web UI. A normal analyst workstation has no access to Elasticsearch on
`:9200`. soc-ai needs that access. Confirm that the group opens `9200`. Add soc-ai's
source IP to that group and apply the change. This path is
supported, and the change survives an upgrade.

An equivalent CLI exists. The host-group semantics changed across SO versions. The
exact group name is therefore grid-specific. Prefer the UI above unless the host groups of the
grid are already known.

```bash
# <hostgroup> is grid-specific. List yours first, then add the IP to one that
# opens Elasticsearch REST (9200) and the analyst/web ports:
sudo so-firewall list-hostgroups       # inspect the available groups (newer SO builds)
sudo so-firewall includehost <hostgroup> <soc-ai-host-ip>
sudo so-firewall apply
```

`list-hostgroups` is missing on SO 3.0.x. `so-firewall help` there lists only
`help|apply|includehost|removehost|addhostgroup`. Use the web UI above, or read the group
names from `/opt/so/saltstack/local/pillar/firewall/soc_firewall.sls` and
`minions/*.sls`.

**Symptom if this step is skipped:** the first hunt stops and then fails with a connection
*timeout* or "connection refused" against `…:9200`. The startup ES health check fails the
same way. The credentials are correct in this case. Wrong credentials give a fast 401.
A *timeout* points at the firewall.

---

## 1. Read access through Elasticsearch basic auth

soc-ai reads alerts and enrichment context from Elasticsearch with the `ES_USERNAME` and
`ES_PASSWORD` basic-auth credentials in `.env`. These credentials are normally an SO
analyst login. The account needs:

- `read` + `view_index_metadata` on the events pattern. SO 3.x stores the Suricata and
  Zeek events and alerts in `logs-*` data streams. The pattern is
  `EVENTS_INDEX_PATTERN=logs-*` on a single-node grid. On a multi-node or distributed
  deployment the pattern is `*:logs-*` for cross-cluster search. Set the pattern in
  `.env`. `setup.sh` detects the cluster prefix and writes the concrete value. The old
  `*:so-*` form is wrong. The old form matches the old-style `so-*` admin indices. The old
  form misses the `logs-*` data streams, so the alert queue in the console is empty.

  **Leave the pattern as `logs-*`.** The grant must cover every data stream that soc-ai
  reads, and the pattern must cover those data streams too. Some of those data streams do
  not belong to Security Onion. Read the namespace note under Troubleshooting before the
  pattern is narrowed.
- `read` + `view_index_metadata` on the cases, detections and playbooks patterns. On a
  single-node grid these are `so-case*`, `so-detection*` and `so-playbook*`. On a
  multi-node grid, prefix each one with `*:`, for example `*:so-case*`.

The stock SO `analyst` role already grants all of these reads. A normal analyst account
triages with no extra grant.

---

## 2. Write-back through the SO web API

An acknowledge, an escalate to a case and a case comment do not write to Elasticsearch
directly. These actions go through Security Onion's own web API, for example
`POST /api/events/ack`. A click on the bell icon in the SO web UI calls that same
endpoint. The SO login authenticates the call through a Kratos session cookie.

Two consequences:

- Ack, escalate and comment need no Elasticsearch *write* privilege. A
  read-capable analyst login is enough. SO enforces the write authorization on the SO
  side.
- A valid SO analyst login is necessary. The correct Kratos auth prefix is also
  necessary. SO 3.0 mounts Kratos under `/auth/...`, so leave the default:

  ```ini
  SO_KRATOS_PATH_PREFIX=/auth
  ```

  Older SO releases used `/self-service/...`. The `/auth` default matches SO 3.0.

This path replaces the older, paywalled SO Connect API. The web path is always available
on an OSS grid.

### Browser login flow for Security Onion 3.3

Kratos offers two login flows. The API flow returns a session token. The caller sends
the token in an `X-Session-Token` header. The browser flow returns a login page document
with a CSRF token. The browser flow also sets an `ory_kratos_session` cookie, and the
caller sends that cookie on every later request.

Security Onion 3.3 stopped accepting the API-flow session token. The login still
succeeds, so nothing looks wrong until the first write. Then SOC refuses the session on
every call with HTTP 401. The reason reads "Missing or invalid authorization header for
bearer token". Acknowledge, escalate, case creation and case comments all fail that way.
Reads keep working, because the reads go to Elasticsearch with the `ES_USERNAME`
credential.

soc-ai now logs in the way the Security Onion web UI does. soc-ai reads the login flow
document and submits the credentials with the flow's CSRF token. The soc-ai cookie jar
carries the session cookie. The srv-token handling and `SO_KRATOS_PATH_PREFIX` are
unchanged.

One build works on every Security Onion release. The `so_login_flow` setting takes three
values. The console label of the setting is Security Onion login flow.

| Value | Effect |
|---|---|
| `auto` | The default. Run the browser flow. Fall back to the API flow if the browser flow cannot complete. |
| `browser` | Force the browser flow, with no fallback. SO 3.3 and later need the browser flow. |
| `api` | Force the API flow, with no fallback. SO 2.4 and SO 3.0 to 3.2 accept the API flow. |

```ini
SO_LOGIN_FLOW=auto
```

`auto` falls back to the API flow in four cases:

- The browser endpoint is absent.
- The flow document holds no CSRF token.
- The login answers a 4xx that is not a credential rejection.
- SOC refuses the cookie session on `/api/info` and accepts the API-flow session of the
  same account.

A wrong password never causes the fallback, because the same password fails on both
flows. soc-ai keeps the flow that worked for the life of the process. A fallback therefore
costs one extra login. The setting applies at the next restart. One log line names the
flow at the first login that Security Onion accepts.

`soc-ai doctor` names the flow in use on the `security onion` PASS line. The header status
indicator in the console says the same.

---

## 3. Elasticsearch write grant for the audit log

This requirement costs the most install time.

soc-ai keeps a tamper-evident audit log. The log is a hash-chained record of every
action that soc-ai takes. soc-ai writes the log directly to Elasticsearch, into daily indices
named `soc-ai-audit-YYYY.MM.DD`. The stock SO `analyst` role does not grant create or
write on that index pattern. The first audit write then fails with a 403:

```
action [indices:admin/auto_create] is unauthorized for user [...] with roles [analyst]
on indices [soc-ai-audit-2026.06.25], this action is granted by the index privileges
[auto_configure,create_index,manage,all]
```

The audit write authenticates as the Elasticsearch basic-auth identity in `ES_USERNAME`.
The audit write does not use the Kratos web login. Grant the `soc-ai-audit-*` privilege
to that ES account.

### Effect on ack and escalate

soc-ai ships with `AUDIT_FAIL_CLOSED=true`. That is the 1.x default. Under fail-closed,
soc-ai writes the audit record for a *mutating* action before the action proceeds. If the
audit write returns a 403, soc-ai aborts the mutating action. Ack, escalate-to-case and
add-comment then fail, and these actions appear to do nothing. The action and the
forensic record of the action are both lost.

Read-only triage still works. By design, an audit failure on a read does not stop the
read. An investigation still completes. The audit entries of that investigation are lost.

### Two fixes

**Recommended: least privilege.** Run the bundled grant script on the SO manager node.
The script adds the `soc-ai-audit-*` index privileges to the `analyst` role. Those
privileges are `auto_configure`, `create_index`, `index`, `read`, `view_index_metadata`
and `write`. The script also creates today's audit index.

```bash
# Run from the soc-ai repo root, so that the relative script path resolves. This
# pipes the script over SSH to the SO manager:
ssh <admin>@<so-manager> 'sudo bash -s' < scripts/setup-audit-index.sh

# Or run it on the SO box itself. Copy the script over first, for example with
# `scp scripts/setup-audit-index.sh <admin>@<so-manager>:`. On a Docker deploy, use
# `docker compose cp soc-ai:/opt/soc-ai/scripts/setup-audit-index.sh .`:
sudo bash setup-audit-index.sh
```

The script uses `so-elasticsearch-query`. That command authenticates against the local ES
through the root-only `curl.config`. Run the script on the manager as root or under
sudo. After the script runs, test an ack or an escalate again. The 403 disappears
immediately, and the action goes through.

**Not recommended: the Superuser toggle.** SO does not expose Elasticsearch role editing in
the SO web UI. Operators then use the only control that SO exposes. That control sets the
SO user to Superuser in SOC → Administration → Users. This works, because superuser implies the
`all` index privilege. The toggle is also a large over-grant on a shared cluster, because
that account can then read and write *everything* in Elasticsearch. Prefer the
least-privilege script.

With the toggle, allow for the ~15-minute Salt propagation lag. Salt pushes the
role change. The change therefore does not apply at the moment of the toggle. Set the
toggle, then wait ~15 minutes before the next test. An immediate retry looks like a
toggle that did nothing. This retry is the most common cause of a false "still broken" report.

---

## 4. SSH access for PCAP fetch

PCAP fetch is optional, and the fetch uses no ES role and no SO role.
`PCAP_ENABLED=true` turns on full packet-capture retrieval. soc-ai then connects to a sensor over SSH and pulls
Suricata's ring-buffer PCAP. The fetch uses a separate, de-privileged sensor SSH key in
`SO_SSH_KEY`, pointed at `SO_SSH_HOST`. That key is not an SO web login and not an
Elasticsearch role. PCAP is off by default. See [DOCKER.md](DOCKER.md) for the key
mount.

---

## Two deployment shapes

### Minimal read-only deploy

This deploy triages only. This deploy has no ack, no escalate and no audit log. The stock
`analyst` account is enough. This deploy needs no grant script and no superuser toggle.

- `ES_USERNAME` and `ES_PASSWORD` hold an SO analyst login.
- Nothing else is required. The analyst gets full investigations and recommendations.
  The console shows the recommended write actions. The analyst applies those actions by
  hand in SO.
- `AUDIT_FAIL_CLOSED=false` removes the audit 403 noise from the logs. The setting grants no
  privilege. Under that setting a failed audit write no longer blocks a write. Use that
  setting only on a read-only deploy.

### Full deploy with write-back and audit

To let soc-ai ack, escalate and comment, and to keep a forensic trail:

1. Put a valid SO analyst login in `.env` under `SO_USERNAME` and `SO_PASSWORD`. Set
   `SO_KRATOS_PATH_PREFIX=/auth`.
2. Put the same account in `ES_USERNAME` and `ES_PASSWORD` for the reads and the audit
   writes.
3. Run `scripts/setup-audit-index.sh` on the SO manager to grant the
   `soc-ai-audit-*` write privilege. Run the script even though `analyst` covers the reads,
   because the audit index is the one grant that `analyst` lacks.

---

## Troubleshooting

> **soc-ai cannot see logs that exist in SO.** The symptoms are an auth or syslog "not
> found", and a hunt that contradicts an investigation.
>
> Check `EVENTS_INDEX_PATTERN`. A pattern that names `.ds-` backing indices is probably too
> narrow.
>
> SO 3.x keeps events in Elasticsearch data streams. The documents live in hidden backing
> indices named `.ds-<stream>-<date>-<generation>`. One example is
> `.ds-logs-system.auth-default-2026.07.17-000004`. A search pattern never has to name
> those indices. `logs-*` matches the *data-stream* name, and Elasticsearch expands that
> name to every backing index under that stream.
>
> The leading dot matters. A dot-prefixed index is hidden, so a plain `logs-*` never
> matches a `.ds-…` name directly. The data-stream match is enough.
>
> A pattern against the backing indices must name the Elastic Agent namespace segment
> explicitly:
>
> | fragment | covers |
> |---|---|
> | `.ds-logs-*-so-*` | Security Onion's own integrations: suricata, zeek, soc, kratos, strelka, import |
> | `.ds-logs-*-default-*` | Elastic's stock integrations: system.auth, system.syslog, endpoint, winlog |
> | `logs-synth-*` | soc-ai's synthetic and eval data |
>
> soc-ai cannot see the data of a fragment that the pattern leaves off. No error reports
> the gap. On 2026-08-05 a
> production install ran `.ds-logs-*-so-*,logs-synth-*`. That install had no access to ~117K
> `system.auth` records and ~48M `system.syslog` records. Every query succeeded. The
> pattern still matched 139M documents, so `soc-ai doctor` passed at the time. An
> investigation reached the wrong conclusion, because the login evidence was absent.
>
> The doctor's index pattern coverage check now catches this exact shape by name. The check
> reports alerts present and zero auth or syslog records under the same pattern. The count
> below is still the fastest hand check.
>
> On an upgrade from a narrowed value, widen the value now. Set
> `EVENTS_INDEX_PATTERN=logs-*` in `.env` and restart. The field Settings → Queries →
> Events index pattern also sets the value live. The live change applies to the next query.
> Confirm the result with a count that includes the `default` namespace:
>
> ```bash
> curl -sk -u "$ES_USERNAME:$ES_PASSWORD" -XPOST \
>   "$ES_HOSTS/logs-*/_search?ignore_unavailable=true" \
>   -H 'Content-Type: application/json' \
>   -d '{"size":0,"track_total_hits":true,"query":{"term":{"event.dataset":"system.auth"}}}'
> ```
>
> A non-zero `hits.total.value` means that the auth stream is in scope. A zero on a grid
> that ships auth logs means that the stream is out of scope.
>
> Pin the namespaces only when there is a reason to exclude data. When the namespaces are
> pinned, keep `.ds-logs-*-default-*` in the list.

> **`action [indices:admin/auto_create] is unauthorized for user [...] with roles [analyst] on indices [soc-ai-audit-…]`**
>
> Elasticsearch rejects the audit-log write. `AUDIT_FAIL_CLOSED=true`, so this also aborts
> ack, escalate and comment. Those actions appear to do nothing.
>
> **Fix A, recommended:** run `scripts/setup-audit-index.sh` on the SO manager. The script
> grants the `soc-ai-audit-*` privileges to the `analyst` role. The grant is effective
> immediately.
>
> **Fix B, an over-grant:** set the SO user to Superuser in SOC → Administration → Users.
> This works, and the toggle grants far more than soc-ai needs. The toggle also has a
> ~15-minute Salt propagation lag. Wait ~15 min before the next test, or the change looks
> ineffective.
>
> In both fixes, grant the privilege to the `ES_USERNAME` account. The audit write
> uses the Elasticsearch basic-auth identity. The audit write does not use the Kratos web
> login.

> **Every write fails after an SO upgrade, and the doctor says `GET /api/info` answered
> HTTP 401.** Reads still work.
>
> Security Onion 3.3 stopped accepting the Kratos API-flow session token. The login
> succeeds and SOC then refuses the session that Security Onion issued, so acknowledge,
> escalate, case creation and case comments all fail. The role grants are not the cause.
>
> soc-ai 1.5.0 and later log in with the Kratos browser flow and send the session cookie.
> `SO_LOGIN_FLOW=auto` is the default. With the default, soc-ai runs the browser flow
> first and needs no change. Set `SO_LOGIN_FLOW=browser` to force the browser flow, and
> restart. Section 2 covers the three values.
>
> Confirm the fix with `soc-ai doctor`. The `security onion` PASS line of the doctor names
> the flow in use, for example "Kratos session (browser flow)".

> **The log fills with `Kratos login flow init failed: Expecting value: line 1 column 1`.**
>
> Security Onion answers repeated logins with a redirect to the Security Onion login page.
> Older soc-ai builds read that page as JSON and reported a login that never started. That
> report hid the real cause. The message now says that SO throttled the login and gives
> the status code.
>
> A refused session now backs off. The hold starts at 30 seconds and doubles up to ten
> minutes. The next accepted call clears the hold. Fix the login flow above. Then wait one
> hold period. The log lines then stop.

> **ack/escalate "succeeds" in the console, and the alert is unchanged in SO**
>
> If the audit write fails under `AUDIT_FAIL_CLOSED=true`, soc-ai aborts the action
> before the action reaches SO. See the entry above. Fix the audit grant first.

> **The first hunt times out against `…:9200` with correct credentials.** The startup
> health check times out the same way.
>
> Security Onion's firewall does not allow soc-ai's host through. A *timeout* or a
> "connection refused" means that the socket never opened. A fast 401 means something
> else. Allow-list soc-ai's IP in SO's firewall. Section 0 covers this step. Under Docker
> bridge networking, allow-list the Docker host's IP. The container's `172.x` address
> does not work.
