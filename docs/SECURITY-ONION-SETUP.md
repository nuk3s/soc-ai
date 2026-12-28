# Security Onion account requirements

soc-ai connects to a Security Onion 3.0 grid on 3 paths. Each path needs a different
privilege. SO means Security Onion in this document. A wrong privilege is the most common
install problem. This document states what the account behind each path needs.

| Path | Purpose | Authentication | Privilege needed |
|------|--------------|----------------------|------------------|
| **Read / triage** | Pulls alerts, events, cases, detections and playbooks | Elasticsearch basic auth with `ES_USERNAME` and `ES_PASSWORD` | `read` and `view_index_metadata` on the events indices and the SO indices. The stock `analyst` role covers this. |
| **Write-back** | ack / escalate-to-case / add-comment | SO web API with the SO login. The login uses a Kratos session cookie. | A valid SO analyst login. The path needs no ES write privilege. |
| **Audit log** | Tamper-evident record of each investigation, each write-back, each account action and each setting change | Elasticsearch basic auth. This is the same identity as Read. | `write` and index-create on `soc-ai-audit-*`. This is NOT in the stock `analyst` role. |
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
costs one extra login. A change of `SO_LOGIN_FLOW` in `.env` applies when soc-ai reads `.env`
again. On Docker, run `docker compose up -d`, because `docker compose restart` does not read `.env`
again. On systemd, run `sudo systemctl restart soc-ai`. One log line names the flow at the first
login that Security Onion accepts.

`soc-ai doctor` names the flow in use on the `security onion` PASS line. The header status
indicator in the console says the same.

---

## 3. Elasticsearch write grant for the audit log

This requirement costs the most install time.

soc-ai keeps a tamper-evident audit log. The log is a hash-chained record of every
action that soc-ai takes. soc-ai writes the log directly to Elasticsearch, into one index
for each UTC month, named `soc-ai-audit-YYYY.MM`. The stock SO `analyst` role does not grant
create or write on that index pattern. The first audit write then fails with a 403:

```
action [indices:admin/auto_create] is unauthorized for user [...] with roles [analyst]
on indices [soc-ai-audit-2026.06], this action is granted by the index privileges
[auto_configure,create_index,manage,all]
```

The audit write authenticates as the Elasticsearch basic-auth identity in `ES_USERNAME`.
The audit write does not use the Kratos web login. Grant the `soc-ai-audit-*` privilege
to that ES account.

### Effect on ack and escalate

soc-ai ships with `AUDIT_FAIL_CLOSED=true`. That is the 1.x default. Under fail-closed,
soc-ai writes the audit record for a *mutating* action before the action proceeds. If the
audit write returns a 403, soc-ai stops the mutating action. This applies to ack,
escalate-to-case and add-comment. The console shows the reason: "soc-ai could not write the
audit record of this action, so it stopped the action." Nothing changes in Security Onion,
and the audit index gets no record of the action.

Read-only triage still works. By design, an audit failure on a read does not stop the
read. An investigation still completes. The audit records of that investigation wait in
soc-ai, and soc-ai writes them when the grid takes an audit write. soc-ai keeps up to 20,000
records, so fix the grant soon.

### Two fixes

**Recommended: least privilege.** Run the bundled grant script on the SO manager node.
The script adds the `soc-ai-audit-*` index privileges to the `analyst` role. Those
privileges are `auto_configure`, `create_index`, `index`, `read`, `view_index_metadata`
and `write`. The script also creates the audit index of the current month.

soc-ai also sends the index template `soc-ai-audit-template` at the first audit write after
each start. This request needs the cluster privilege `manage_index_templates`. The script does
not grant it, and soc-ai does not need it. Without it, soc-ai writes one warning to the log
at each start and creates each monthly index with the same mapping.

soc-ai creates each monthly audit index before the first record of the month. The
index maps `payload` as `flattened` and `timestamp` as a date, and date detection is
off. The `create_index` privilege allows this request. Thus the first record of a month
cannot set a field type that makes the grid refuse a later record. The index also maps
the fields of the hash chain, such as `seq`, with the types that the older indices
have. soc-ai reads the head of the chain before it creates the index. A text value in
the payload that is longer than 8191 characters stays in the record, but the grid does
not index it for search. The script creates the index of the current month with the
same mapping.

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

### Index names

soc-ai writes the audit log to one index for each UTC month, for example
`soc-ai-audit-2026.12`. Each index holds one shard and no replica. A year of audit records
therefore uses twelve shards.

soc-ai 1.6.1 and earlier wrote one index for each UTC day, named `soc-ai-audit-YYYY.MM.DD`.
Each of those indices also holds a shard. Every reader in soc-ai reads the pattern
`soc-ai-audit-*`. The daily indices and the monthly indices therefore form one audit log, and
`soc-ai audit verify` checks the hash chain across both.

### Shard limit

Elasticsearch refuses a new index when the cluster holds `cluster.max_shards_per_node` shards
for each node. The default limit is 1000. The refusal reads:

```
Validation Failed: 1: this action would add [1] shards, but this cluster currently has
[1000]/[1000] maximum normal shards open
```

The audit identity cannot delete an index or change a cluster setting. soc-ai therefore
cannot free a shard. When Elasticsearch refuses the monthly index for the shard limit, soc-ai
writes the audit record to the newest audit index that exists. The record keeps its position
in the hash chain, so no audit record is lost. soc-ai logs one warning that names the two
indices. The warning repeats each hour while the limit holds. soc-ai asks for the monthly
index again each minute. When a shard is free, soc-ai creates the monthly index and writes to
it again.

This fallback needs the `view_index_metadata` privilege, because soc-ai lists the audit
indices to find the newest one. The grant script gives that privilege. When no audit index
exists, soc-ai has no index to write to. Under `AUDIT_FAIL_CLOSED=true`, a mutating action then
aborts.

Free shards on the grid to end the fallback or the failed writes. Run each command on the SO
manager as root. First read the shard count:

```bash
sudo so-elasticsearch-query _health_report/shards_capacity
```

Then take one or more of these steps:

1. When daily audit indices exist (`soc-ai-audit-YYYY.MM.DD`), merge them into monthly
   indices with `scripts/consolidate-audit-indices.sh`. Each merged day frees one shard. See
   [Upgrade](#upgrade). With no daily audit index, the script frees no shard.
2. Delete the indices that you no longer need. A delete cannot be undone. Read the name twice:

   ```bash
   sudo so-elasticsearch-query <index> -X DELETE
   ```

3. Close the indices that you must keep but do not read. A closed index holds no open shard,
   and a search does not read it:

   ```bash
   sudo so-elasticsearch-query <index>/_close -X POST
   ```

4. Raise the limit. Each shard costs memory on the node, so add a margin of some tens of
   shards, not hundreds:

   ```bash
   sudo so-elasticsearch-query _cluster/settings -X PUT \
     -d '{"persistent":{"cluster.max_shards_per_node":1100}}'
   ```

Do not delete or close an audit index (`soc-ai-audit-*`). The audit chain check reads each
audit index, and a missing index breaks the chain.

### Audit write health

soc-ai reports the state of its audit writes in four places.

- The header status and the Dependencies panel of the Status page show an **Audit trail**
  row. The row reads the record that the server keeps of its own audit writes. The row is
  down when the latest audit write failed. The row is degraded while soc-ai writes to an
  older index, and for one hour after a failed audit write. `GET /api/v1/health` carries
  the same state in the `audit` field. Before the first audit write after a start, the row
  reads the facts of the doctor row `audit writes` one time, with no write. The row is down
  when no index can take the next record, and degraded when an older index takes it. When
  soc-ai cannot read these facts, the row is unknown and says that soc-ai does not know yet.
  An unknown row is grey, and the header status names it. With the grant script and no audit
  index of this month, the row is unknown until the first audit write, because the grant
  gives no right to read the shard count.
- `soc-ai doctor` has an `audit writes` row. The row writes no record, because a test record
  would enter the hash chain. The row reads whether the audit index of this month exists.
  When that index does not exist, the row reads the shard count of the cluster. When the
  cluster has no free shard and an older audit index exists, the row is WARN. soc-ai then
  writes to the older index. When no audit index exists, the row is FAIL, because no index
  can take the next record.
- The audit logger reads the chain head before its first record after a start. The
  `audit chain head` row of the doctor sends the same read. A failed read stops each acknowledge,
  escalation and comment while the audit is fail-closed. The row is FAIL on a 403 answer. The row
  is also FAIL when the read finds no record and the ES identity has no read privilege on
  `soc-ai-audit-*`. The fix is the grant script of this section. The row is PASS on a found head
  and on a 404, because a 404 means that no audit index exists yet.
- The `audit chain` row of the doctor reads the last 24 hours. When they hold no audit record,
  the row is FAIL on the evidence of a failed write. Either the record of the server shows a
  failed write, or the store holds an action that soc-ai stopped for a failed audit record.
  The row is WARN when the store holds investigations of the same 24 hours and no failed write
  shows. Each investigation writes audit records, so check the audit writes row and the log. A
  restored store, or a store older than the audit index, also gives this state. The row is
  INFO when the store holds no investigation of the same 24 hours.
- The Setup health card on the Status page runs the doctor checks in the server. There, the
  `audit writes` row also reads the record of the server. The row is FAIL when the latest
  audit write failed. The row is WARN while soc-ai writes to an older index, with the words of
  the Audit trail row. The privileges of the ES identity do not change this. The card keeps its
  result for 10 minutes. The next read of the card runs the checks again after a change of the
  state of the Audit trail row, after the first audit write since the start, and after a new
  cause of a failed audit write.

The doctor reads the shard count from the `shards_capacity` indicator of the cluster health
report. The health report needs the `monitor` cluster privilege. The grant script does not
give that privilege. Without it, the `audit writes` row is WARN and gives the reason. Read the
count on the SO manager:

```bash
sudo so-elasticsearch-query _health_report/shards_capacity
```

A series of failed audit writes raises one alarm. The alarm starts when 2 or more audit writes
in a row failed and the first failure is 1 minute old. soc-ai checks for the alarm each 30
seconds, so the alarm comes about 90 seconds after the first failure. soc-ai then logs one error
line that starts with `AUDIT WRITES FAILING`. soc-ai also shows one entry on the bell and sends
one notification. The setting `notify_on_audit_chain_break` controls the notification. The bell
entry leaves when the first audit write lands. A new series of failures raises a new alarm.
soc-ai sends at most one such notification in each hour.

The scheduled audit chain check never reports a window with no audit record as intact. It
reports `writes_failing` when the audit writes failed in the window, or when the Audit trail
row is down. Else it reports `empty`, and the Status page shows that the audit index holds no
record for the window. After such a check, the check runs again within 5 minutes of the next
audit write that lands.

### Upgrade

A deployment that ran soc-ai 1.6.1 or earlier holds one audit index for each day. Merge these
daily indices into monthly indices with the bundled script. Run the script on the SO manager
as root. The script uses `so-elasticsearch-query`, the same as the grant script.

1. Print the plan. The script changes nothing in this mode:

   ```bash
   ssh <admin>@<so-manager> 'sudo bash -s' < scripts/consolidate-audit-indices.sh
   ```

   The first lines give the work: the daily indices, the records and the read pages. They also
   give the count of requests and the time of one request, and from these an estimate of the
   time of the run. The plan reads each index once. Add `-- --help` after `bash -s` for the
   options.

2. Do the merge:

   ```bash
   ssh <admin>@<so-manager> 'sudo bash -s -- --apply' < scripts/consolidate-audit-indices.sh
   ```

For each daily index, the script copies the records into the index of the month. Each record
keeps its document id. The script then compares every record by id and by content. It deletes
the daily index only after every record matches. The script never deletes a monthly index or
an index with another name. The script is safe to stop and to run again at any time.

Two hash chains in one month can use the same document ids. This occurs after a restart that
started a new chain. Before each copy, the script looks up the ids of the daily index in the
monthly index. When the monthly index holds one of these ids with other content, the script
keeps the daily index and copies nothing from it. The plan names each daily index that the
merge keeps for this reason, with some of the ids.

While the script merges a daily index, its records are in the daily index and in the monthly
index. A chain check that runs at that time can report duplicated positions. Run
`soc-ai audit verify` again after the merge.

The script needs one free shard to create the first monthly index. On a full cluster, the
script stops and prints the command that raises the limit. The `--raise-limit` option raises
the limit for the merge. The script restores the earlier value when it exits:

```bash
ssh <admin>@<so-manager> 'sudo bash -s -- --apply --raise-limit 1050' < scripts/consolidate-audit-indices.sh
```

Other index creations of Security Onion use the raised limit too, and they can take the free
shards first. Give a margin of some tens of shards above the current count.

The script leaves a daily index alone when that index took a record in the last 15 minutes.
soc-ai can write to that index while the cluster has no free shard. Run the script again
after soc-ai writes to the monthly index. The output gives the reason for each index that the
script keeps. The script exits with status 1 when it keeps an index because a record does not
match.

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
> `EVENTS_INDEX_PATTERN=logs-*` in `.env`. Then run `docker compose up -d` on Docker, or
> `sudo systemctl restart soc-ai` on systemd. A `docker compose restart` does not read `.env`
> again. The field Settings → Queries → Events index pattern also sets the value live. The live change applies to the next query.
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
> Elasticsearch rejects the audit-log write. `AUDIT_FAIL_CLOSED=true`, so soc-ai also
> stops ack, escalate and comment. The console shows the reason: "soc-ai could not write
> the audit record of this action, so it stopped the action."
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
> first and needs no change. Set `SO_LOGIN_FLOW=browser` in `.env` to force the browser flow.
> Then run `docker compose up -d` on Docker, or `sudo systemctl restart soc-ai` on systemd.
> Section 2 covers the three values.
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
