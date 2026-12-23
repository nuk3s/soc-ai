# Sizing

This page gives the numbers that size a soc-ai host. Each number names the file of the repository
that holds it. soc-ai states no minimum host and no minimum model.
The load depends on the alert volume of the grid and on the speed of the model.

## soc-ai host

soc-ai is one process. It spends most of its time on Elasticsearch queries and model calls, so the
CPU is seldom the limit. The model runs on the gateway, and a model on the same host needs its own
hardware.

| Item | Value | Source |
| --- | --- | --- |
| Memory limit of the container | 3 GB | `docker-compose.yml`, `deploy.resources.limits.memory` |
| Memory reservation of the container | 256 MB | `docker-compose.yml`, `deploy.resources.reservations.memory` |
| CPU limit of the container | None | `docker-compose.yml` sets no CPU limit |
| Memory and CPU limit of the systemd unit | None | `scripts/systemd/soc-ai.service` sets no limit |
| Log files of the `soc-ai` container | 5 files of 50 MB, so 250 MB at most | `docker-compose.yml`, `logging` |
| Log files of the `caddy` and `postgres` containers | 3 files of 20 MB each, so 60 MB at most for each container | `docker-compose.yml`, `logging` |
| The first lab VM | 4 vCPU, 8 GB of memory and 20 GB of disk | [Bare-metal deployment](DEPLOYMENT.md), section 1 |

The memory limit of the container was 1 GB before. A production container reached that limit
6,631 times in nine days, and kept 341 MB of the process in swap. The limit of 3 GB holds the
process with the store, a hunt and the nightly sweep in memory. The comment above the limit in
`docker-compose.yml` records these figures.
[Memory limit of 3 GB](DOCKER.md#memory-limit-of-3-gb) says what happens at the limit.

## Disk

The disk of the host holds the image, the named volumes and the log files. The table above gives
the cap of the log files. These volumes grow:

- `soc_ai_data` holds the store, the sessions and the signing key. No setting caps the count of
  investigations and hunts in the store, so the store grows with each one.
- `soc_ai_evals` holds the artifacts of the nightly quality eval, when the eval is on.
- `soc_ai_postgres` holds the PostgreSQL store, when the `postgres` profile is on.

The enrichment volumes `soc_ai_blocklists`, `soc_ai_cloud_prefixes` and `soc_ai_maxmind` hold
caches. A refresh writes them again. [Backup and restore](DOCKER.md#backup-and-restore) says that
the caches are much larger than the store.

The doctor row `disk space` reads the volume of the data directory. The row is WARN when less than
15% or less than 2 GiB of that volume is free. `soc_ai/doctor.py` sets the two limits.
[Free space on the data volume](DOCKER.md#free-space-on-the-data-volume) gives the fix.

## Store

The store is SQLite by default. SQLite has one writer at a time. At corporate scale, the scheduler,
the sweeps and the console contend for that writer. PostgreSQL removes that limit, and its pool
keeps 10 connections by default. `SOC_AI_DATABASE_POOL_SIZE` sets the pool. See
[PostgreSQL](DEPLOYMENT.md#13-postgresql).

## Load on the grid and the model

These defaults set how much work soc-ai starts with no press of the analyst. Each value is in
`soc_ai/config.py`.

| Setting | Default | Effect |
| --- | --- | --- |
| `auto_triage_schedule_enabled` | Off | The scheduled sweep of auto-triage. The day-1 question of `setup.sh` turns it on by default. |
| `auto_triage_schedule_interval_minutes` | 5 | The time between two scheduled sweeps |
| `auto_triage_max_targets` | 25 | The cap on the targets of one sweep. The targets run one after the other. |
| `lead_auto_hunt_concurrency` | 2 | The count of lead hunts that the loop runs at once |
| `agent_tool_calls_limit` | 25 | The cap on the tool calls of one investigation |
| `agent_request_limit` | 18 | The cap on the model requests of one investigation |

Each sweep target is one investigation, and each investigation sends Elasticsearch queries and
model requests. A slow model therefore limits the count of targets that a sweep finishes before
the next sweep.

## Security Onion

soc-ai writes one audit index for each UTC month on the Elasticsearch of the grid. Each audit
index has one shard and no replica. `soc_ai/audit/logger.py` sets these values.

## Model

soc-ai states no minimum model size and no minimum context window. The model probe and the doctor
measure whether a model meets the triage contract. [Lesser models](LESSER_MODELS.md) gives the
probe and the time budget of a slow model.

- `MODEL_CONTEXT_WINDOW_TOKENS` is 0 by default. With 0, soc-ai reads the input window from the
  `/model/info` route of the gateway. When soc-ai knows the window, it trims an oversized alert
  context before the first model call.
- The bundled backend of [Lesser models](LESSER_MODELS.md#standing-one-up) pulls `qwen3:14b`. On a
  CPU, one verdict takes minutes.
- Section 10 of [Bare-metal deployment](DEPLOYMENT.md#10-common-errors-and-fixes) gives the error
  of an investigation that overflowed a window of 64K tokens, and the fix.
