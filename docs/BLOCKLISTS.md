# Blocklist refresh

soc-ai enriches alerts against public IOC blocklists that soc-ai vendors locally. The feeds
are the abuse.ch URLhaus, ThreatFox and Feodo Tracker lists, the Tor exit list, and a
seed list that the operator curates. **There is no runtime egress to these feeds.** A
lookup is an in-memory probe against a file on disk. The `soc-ai blocklists refresh` job
keeps the files fresh out of band.

This document covers the refresh job, the abuse.ch Auth-Key requirement, the systemd
timer, the cron alternative and the synth-eval snapshot pinning.

## Feeds

| Source      | Upstream URL                                                   | On-disk filename   | Loader            | Auth-Key |
|-------------|----------------------------------------------------------------|--------------------|-------------------|----------|
| `urlhaus`   | https://urlhaus.abuse.ch/downloads/csv_recent/                 | `urlhaus.csv`      | `_load_urlhaus`   | required |
| `threatfox` | https://threatfox.abuse.ch/export/json/recent/                 | `threatfox.json`   | `_load_threatfox` | required |
| `feodo`     | https://feodotracker.abuse.ch/downloads/ipblocklist.csv        | `feodo.csv`        | `_load_feodo`     | required |
| `tor`       | https://check.torproject.org/torbulkexitlist                   | `tor_exits.txt`    | `_load_tor`       | none     |

The job writes each feed under the exact filename that the matching loader in
`soc_ai/enrichment/blocklists.py` reads from `blocklist_data_dir`. The job writes the
format that the loader parses. The job writes the download atomically. The job writes a
temporary file in the same directory and then calls `os.replace`. An interrupted write can
never leave a half-written feed file in the live dir.

An HTTP 200 alone does not replace a feed. Before the swap, the job runs the download
through the same loader that triage uses. The job discards a body that parses to no
indicator. Examples: an empty body, a sign-in or WAF challenge page served as HTML, a
JSON error document, or a download that ended early. The previous file stays in place.
The job reports the feed as `FAIL` and exits non-zero. The timer log shows the failure.
The cloud-prefix refresh applies the same rule. The Cloudflare list must contain at
least one CIDR line. The AWS, GCP and Azure documents must carry the top-level
prefix list of each provider.

This job never fetches 2 configured sources over the network:

- `internal_seed` in `internal_seed.yaml`. The operator curates that list by hand in the
  deployment repo. [Operator seed list](#operator-seed-list) gives the format.
- `spamhaus_drop` in `spamhaus_drop.txt`. That list is license-gated and OFF by default.
  Acknowledge the Spamhaus terms first, then fetch the list out of band.

## Reputation result

Each lookup of an address, a domain or a file hash returns seven reputation fields. The
model, the timeline and the evidence lines read the same fields.

| Field | Content |
|---|---|
| `reputation_status` | `listed`, `not_listed` or `not_checked`. |
| `not_checked_reason` | `no_feed`, `stale_feed`, `lookup_failed` or `internal_address`. |
| `feeds_matched` | The feeds that list the indicator. |
| `feeds_checked` | The loaded, fresh feeds that index this indicator type. Each one was checked. |
| `feeds_stale` | The loaded feeds of this type whose file is older than `blocklist_stale_threshold_days`. |
| `feeds_not_loaded` | The configured feeds that are not loaded. |
| `reputation_note` | One plain statement of what the result supports. |

The status follows three rules:

- `listed`: a feed lists the indicator. `blocklist_hits` holds the entries.
- `not_listed`: a fresh malware feed that indexes this indicator type is loaded, and no
  checked feed lists the indicator. The miss is evidence for the feeds in `feeds_checked`
  only.
- `not_checked`: the miss is not evidence. The model must not call the indicator clean.
  Four causes give this status. No fresh malware feed that indexes this indicator type is
  loaded. The file of the feed is stale. The address is internal, and the feeds list
  public infrastructure. The lookup failed.

A feed is checked only for an indicator type that the loader of the feed indexes. Each hash
algorithm is one type.

| Source | Addresses | Domains | MD5 | SHA-1 | SHA-256 | Malware feed |
|---|---|---|---|---|---|---|
| `urlhaus` | yes | yes | no | no | no | yes |
| `threatfox` | yes | yes | yes | yes | yes | yes |
| `feodo` | yes | no | no | no | no | yes |
| `spamhaus_drop` | yes | no | no | no | no | yes |
| `tor` | yes | no | no | no | no | no |
| `internal_seed` | yes | yes | no | no | yes | no |

A Zeek file record holds an MD5 and a SHA-1. ThreatFox is the one feed that can answer
for those hashes. soc-ai looks up the two hashes of each file in the connection of an alert, and
a hit holds the automatic acknowledge.

The Tor exit list is an anonymity list. A miss on the Tor exit list says only that the
address is not a Tor exit. The operator seed list holds only the entries that the operator
wrote. A host that loads only these two feeds returns `not_checked` for each miss.

To get `not_listed` for a miss, load a malware feed. Set `ABUSE_CH_AUTH_KEY` and run the
refresh command.

## Words of a match

The console states what the feed knows about a match.

- A match on a malware feed or on the seed list reads "malicious" on the investigation page. A MISP
  match reads the same.
- A match on the Tor exit list alone reads "The Tor exit list names 1 of them". The graph draws that
  address as a normal host with the words "Tor exit". The hold of the automatic acknowledge stays.
- For a match from a stale file, the note of the graph names the feed and each address that the file
  lists. It then adds "The listing can be out of date." The age of `internal_seed.yaml` adds no
  words, because the operator edits that file by hand.

The page of an external address or a domain names each loaded feed that lists the value now. For a
stale file, the page also states the age of the file. The page adds no line for a value that no feed
lists. The lookup reads the loaded feeds only, and sends no request.

## Older records

An older stored record holds `blocklist_sources` and `blocklist_checked`. The console
still renders such a record. `blocklist_sources` named the loaded feeds. That field
never named a match.

## Hold of the automatic acknowledge

The loaded feeds decide which alerts soc-ai acknowledges with no person. A feed that lists an
indicator of an alert holds the automatic acknowledge and the inherited acknowledge. A lookup that
failed also holds them. A feed that is not loaded holds nothing, and a miss on a stale feed holds
nothing. When an entry of a feed file stops the load, a hit on an earlier entry of that file still
holds the acknowledge. So a change of the feeds changes the alerts that wait for a person. The section
[Auto-acknowledge](SAFETY_MODEL.md#auto-acknowledge) of the safety page states each rule.

A rule decision also leaves such an alert open. The decision uses the stored
results of each investigation and the blocklist that soc-ai holds now. A later attempt or
an archive does not take back a stored hit. A feed that lists
an address today therefore holds an alert of last week. The event of a hold names the
feed of each hit in `indicator_feeds`. See
[Rule decision and a feed hit](SAFETY_MODEL.md#rule-decision-and-a-feed-hit).

## abuse.ch Auth-Key

URLhaus, ThreatFox and Feodo need this key.

Since 2024, abuse.ch requires a free Auth-Key for the abuse.ch CSV and JSON data exports. The
client sends the key in the `Auth-Key` HTTP header. To get a key:

1. Sign in at <https://auth.abuse.ch/> with an X, LinkedIn, Google or GitHub login.
2. Connect at least one additional auth provider and select Save profile.
   abuse.ch recommends this, because the account keeps access if one provider fails.
3. Generate the personal Auth-Key in the Optional section.

Put the key in `.env`:

```ini
ABUSE_CH_AUTH_KEY=your-personal-auth-key
```

Behaviour:

- The refresh job sends the key only to the abuse.ch feeds. No other job sends the key,
  and triage never sends the key. soc-ai never logs the key.
- If `ABUSE_CH_AUTH_KEY` is unset, the job skips the abuse.ch feeds and prints a
  message. The job does not fail. The Tor exit list needs no key, so the Tor exit list
  still refreshes, and the job still exits 0.

The free community API is fair-use. Commercial use can need a paid abuse.ch subscription.

## Refresh command

Refresh every enabled feed and the cloud-provider prefix lists:

```bash
soc-ai blocklists refresh
```

Refresh a single feed. This mode skips the cloud-prefix refresh:

```bash
soc-ai blocklists refresh --source tor
soc-ai blocklists refresh --source urlhaus
```

The output reports `ok`, `FAIL` or `skip` for each feed. The exit code is non-zero only
if a feed failed. A feed fails on an HTTP error, on a write error, or on a body that the
loader cannot turn into at least one indicator. A skipped abuse.ch feed means that no
Auth-Key is set. That state is expected, and the exit code stays 0.

The job writes only to the configured `blocklist_data_dir` and `cloud_prefix_data_dir`.
`BLOCKLIST_DATA_DIR` sets the first one, and the default is `/var/lib/soc-ai/blocklists`.

## Reload

A running soc-ai uses new feed files with no restart. Once a minute, soc-ai compares the time and
the size of each feed file with the values of the last load. A change of a feed setting in `.env`
needs a restart, because a running soc-ai does not read `.env` again. The same check covers the
cloud prefix files, because the refresh job writes them too. After a change, soc-ai builds the new
set beside the current set and then uses the new set. An investigation that started before the
change keeps the set that it started with.

A reload reads the files on disk only. It downloads nothing, and a feed that `blocklist_sources`
does not name stays off.

When a new feed file is empty or absent, the new set does not hold that feed. A restart gives the
same set. An empty `internal_seed.yaml` is a legal state, so it does not stop the reload of the
other feeds. An empty file of another feed gives a warning in the `blocklists` row.

When the new file of a feed of the current set does not parse, soc-ai keeps the current set. The
log then holds one line that starts with `threat feeds: the reload failed`. Correct the file. For a
downloaded feed, run the refresh again. soc-ai tries again at the next change of a file. A restart
loads each feed that parses. After the restart, the `blocklists` row names each feed that did not
load.

When soc-ai cannot read a feed file, soc-ai also keeps the current set. The same applies when the
load fails for a cause outside the files. soc-ai then tries the same files again after 10 minutes.

A new feed can list an indicator of an alert that inherits a false positive. The next sweep then
leaves the alert open and records it with the reason `ioc_hit`. The Alerts page, Needs you and the
page of the rule show the alert and the indicator. Examine the hit before you acknowledge the alert.

A cloud prefix file follows another rule. When such a file does not parse, soc-ai uses the new set
with no tag of that provider. The log then holds one warning that starts with
`cloud-prefix loader for`. The `blocklists` row does not show this failure. Run the refresh again.

The MCP server is a separate process. It loads the feeds and the cloud prefixes at its start, and it
does not load them again. Start the MCP server again after a refresh to use the new files.

The `blocklists` row of `soc-ai doctor` states when soc-ai last loaded the feeds. The row also
gives the number of entries of each feed. The diagnostics of the console show the same row. After
a failed reload, the row is a warning and states the reason. The hint of the row states when soc-ai
tries again. The CLI reads these facts from the
file `feeds_loaded.json` in the data directory of soc-ai, because the CLI runs in another process.

The row is also a warning when a feed has a file and soc-ai did not load it. The row names the feed
and the cause. It does not count that feed as fresh. The causes are:

- The file does not parse.
- soc-ai cannot read the file.
- The file holds no entry that soc-ai can use.
- The last load did not read the file. A running soc-ai loads a new file within about one minute.
- An earlier reload failed, so soc-ai did not load the file. soc-ai loads the file at the next
  reload that succeeds.
- The feed is `spamhaus_drop`, and `SPAMHAUS_LICENSE_ACKNOWLEDGED` is not true.

The row also states the number of entries that soc-ai cannot use, for each feed file. Examples are a
range in the Tor list and a line with no address. A comment, a blank line and an offline URLhaus URL
do not count. A ThreatFox type that soc-ai does not index, such as `url`, does not count.

Such an entry in a downloaded feed causes no warning. Such an entry in `internal_seed.yaml` is a
warning, because the operator can correct that file. The log names each entry that soc-ai skipped in
that file.

The Blocklists row of **Settings > Data sources** reads the same facts. A feed that did not load
gives the status Partial. When no feed has a loaded file, the status is Missing. After a failed
reload, the status is Stale, because soc-ai uses the feeds of the earlier load. **Settings** does
not show the number of entries that soc-ai cannot use.

## Host with no internet access

A host with no internet access can use the feeds. soc-ai reads the feed files from disk, so a copied
file works the same as a downloaded file. These steps cover the threat feeds. For the cloud prefix
files, run the refresh on a connected soc-ai host. Then copy all files of its
`cloud_prefix_data_dir` to the same directory of the closed host.

1. Download the files on a connected machine. Set `KEY` to the abuse.ch Auth-Key. The Tor list needs
   no key:

    ```bash
    curl -fL -H "Auth-Key: $KEY" -o urlhaus.csv https://urlhaus.abuse.ch/downloads/csv_recent/
    curl -fL -H "Auth-Key: $KEY" -o threatfox.json https://threatfox.abuse.ch/export/json/recent/
    curl -fL -H "Auth-Key: $KEY" -o feodo.csv https://feodotracker.abuse.ch/downloads/ipblocklist.csv
    curl -fL -o tor_exits.txt https://check.torproject.org/torbulkexitlist
    ```

2. Copy the files to the closed host. Do not change the file names.
3. Make the files readable for the user that soc-ai runs as. In the container, that user is uid 1000.
   Then copy the files into `blocklist_data_dir`:

    ```bash
    chmod 644 urlhaus.csv threatfox.json feodo.csv tor_exits.txt
    docker cp urlhaus.csv soc-ai:/var/lib/soc-ai/blocklists/
    docker cp threatfox.json soc-ai:/var/lib/soc-ai/blocklists/
    docker cp feodo.csv soc-ai:/var/lib/soc-ai/blocklists/
    docker cp tor_exits.txt soc-ai:/var/lib/soc-ai/blocklists/
    ```

4. Wait for one minute. A running soc-ai loads the files with no restart.
5. Run `docker exec soc-ai python -m soc_ai doctor`. The `blocklists` row states the entries of each
   feed.

Do the steps again at least once each week. soc-ai counts the age of a feed from the modification
time of the file, and `docker cp` keeps that time. A file that is older than
`blocklist_stale_threshold_days` is stale, and a miss on a stale feed is not evidence.

A hand-written Tor file has one address on each line, with no range.

## Operator seed list

`internal_seed.yaml` in `blocklist_data_dir` holds the indicators that the operator adds. An example:

```yaml
ips:
  - indicator: 198.51.100.123
    tags: [past_incident]
domains:
  - indicator: known-bad.example.org
hashes: []
```

- The file has three keys: `ips`, `domains` and `hashes`. Each key holds a list, and each key is
  optional. soc-ai cannot use a value under another key. Write a note as a comment.
- Each entry needs `indicator`. `tags` is optional. soc-ai ignores all other fields of an entry.
- An entry of `ips` is one address, with no range. Write one entry for each address.
- An entry of `domains` is one name, with no URL, no port and no wildcard. An address goes in `ips`.
- An entry of `hashes` is an MD5, a SHA-1, a SHA-256 or a SHA-512. A match of each one counts.
  soc-ai lists the seed file as checked for a SHA-256 only.
- A bare line such as `- 198.51.100.123` is not an entry. Write `- indicator: 198.51.100.123`.

A running soc-ai loads a change of the file within about one minute. The `blocklists` row of the
doctor is a warning when the file holds an entry that soc-ai cannot use.

## Systemd timer cadence

Two units live under `scripts/systemd/`:

- `soc-ai-blocklists.service` is a `oneshot` unit. The unit runs `soc-ai blocklists refresh`.
- `soc-ai-blocklists.timer` fires daily at 03:30 local time, with up to 15 min of jitter.
  The timer sets `Persistent=true`, so a host that was powered down runs the job at the next
  boot.

Install:

```bash
sudo cp scripts/systemd/soc-ai-blocklists.service /etc/systemd/system/
sudo cp scripts/systemd/soc-ai-blocklists.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now soc-ai-blocklists.timer

# Verify + trigger an immediate run:
systemctl list-timers soc-ai-blocklists.timer
sudo systemctl start soc-ai-blocklists.service
journalctl -u soc-ai-blocklists.service -n 50
```

The service runs as `User=soc-ai` from `/opt/soc-ai`. The service reads
`EnvironmentFile=/opt/soc-ai/.env`, so the service picks up `ABUSE_CH_AUTH_KEY` and the
data-dir paths. The hardening of the service matches `soc-ai.service`.
`ReadWritePaths=/var/lib/soc-ai` grants write access to the data dirs inside the
`ProtectSystem=full` sandbox. Change that setting if the data dirs point elsewhere.

`blocklist_stale_threshold_days` sets the age at which a stale feed file produces a
warning. The default is 7. The daily timer keeps every file inside that window.

### Cron alternative for the host-venv deploy

The host-venv deploy uses rsync and systemd. On a host-venv deploy without the timer, a
daily cron entry works as well. The block below sources the host venv at
`/opt/soc-ai/.venv`. That block is not valid on the Docker deploy.

```cron
# /etc/cron.d/soc-ai-blocklists: runs daily at 03:30 as the soc-ai user.
30 3 * * * soc-ai cd /opt/soc-ai && set -a && . ./.env && set +a && /opt/soc-ai/.venv/bin/soc-ai blocklists refresh >> /var/log/soc-ai-blocklists.log 2>&1
```

Keep the entry on one line. cron has no line continuation, so a backslash at the end of a line
makes the file invalid, and the refresh never runs.

The entry sources `.env` first, so `ABUSE_CH_AUTH_KEY` and the data-dir paths reach the
process. cron does not read `.env` automatically.

**Docker deploy:** this deploy has no host venv to source. Run the refresh inside the
container with `python -m soc_ai blocklists refresh`. See the
[`docker compose exec` cron example in DOCKER.md](DOCKER.md#blocklist-refresh-schedule).

## Synth-eval reproducibility

The synthetic-eval set uses a pinned blocklist snapshot. A refresh of the live
`blocklist_data_dir` must NOT change synth-eval results from run to run.

The refresh job writes only to the configured live `blocklist_data_dir`. **Point the eval
harness at a dedicated pinned snapshot dir.** Keep that dir separate from the live dir. For an
eval run, set the data dir to a pinned copy:

```bash
BLOCKLIST_DATA_DIR=/var/lib/soc-ai/blocklists-synth-snapshot \
    soc-ai validate-batch --synth-set all ...
```

`soc-ai blocklists refresh` never touches that snapshot dir. The command reads
`BLOCKLIST_DATA_DIR` from the production `.env`. That value names the live dir. The
synthetic-eval set stays reproducible. The live dir refreshes daily for triage.

> Do not run `soc-ai blocklists refresh` against the synth snapshot dir. To re-pin the
> snapshot, copy the live dir by hand with
> `cp -a /var/lib/soc-ai/blocklists /var/lib/soc-ai/blocklists-synth-snapshot`. Record
> the date.

## MaxMind GeoIP

`soc-ai blocklists refresh` does not read or write the GeoIP data. No other command in
soc-ai downloads the GeoIP data. The MaxMind GeoLite2 databases need a MaxMind account,
and the databases arrive as a tarball. Download the two files by hand:


1. Create a free MaxMind account and generate a license key at
   <https://www.maxmind.com/en/geolite2/signup>. Put the key in `.env` as
   `MAXMIND_LICENSE_KEY=`. soc-ai does not use the key. The Data sources page in
   Settings only shows whether a key is on file.
2. Download the **GeoLite2 City** and **GeoLite2 ASN** databases in `.mmdb` format
   from the GeoLite2 download page of the MaxMind account. MaxMind's `geoipupdate` tool
   with the same key also downloads the databases. Each tarball unpacks to a dated
   directory that holds the `.mmdb` file.
3. Place `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` in `maxmind_data_dir`. The
   default is `/var/lib/soc-ai/maxmind`. `MAXMIND_DATA_DIR` in `.env` overrides the default.
   The user that soc-ai runs as must be able to read the files. In the container that
   user is uid 1000.
4. Restart soc-ai. soc-ai opens the two files at startup. The MaxMind row on the Data
   sources page then shows the files as present.

In the Docker stack, `maxmind_data_dir` is the `soc_ai_maxmind` volume. The last two
steps are:

```bash
docker cp GeoLite2-City.mmdb soc-ai:/var/lib/soc-ai/maxmind/
docker cp GeoLite2-ASN.mmdb soc-ai:/var/lib/soc-ai/maxmind/
docker compose restart soc-ai
```

Without the files, GeoIP and ASN enrichment return nothing. Everything else still
works. Repeat the download for newer data. The refresh job does not download
the files.
