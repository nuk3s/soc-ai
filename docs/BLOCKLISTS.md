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
  deployment repo.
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
for those hashes.

The Tor exit list is an anonymity list. A miss on the Tor exit list says only that the
address is not a Tor exit. The operator seed list holds only the entries that the operator
wrote. A host that loads only these two feeds returns `not_checked` for each miss.

To get `not_listed` for a miss, load a malware feed. Set `ABUSE_CH_AUTH_KEY` and run the
refresh command.

An older stored record holds `blocklist_sources` and `blocklist_checked`. The console
still renders such a record. `blocklist_sources` named the loaded feeds. That field
never named a match.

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
30 3 * * * soc-ai cd /opt/soc-ai && set -a && . ./.env && set +a && \
    /opt/soc-ai/.venv/bin/soc-ai blocklists refresh >> /var/log/soc-ai-blocklists.log 2>&1
```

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
