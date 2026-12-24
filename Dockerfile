# syntax=docker/dockerfile:1
# ─────────────────────────────────────────────────────────────────────────────
# soc-ai — multi-stage build
#
# Stage 1 (builder):  installs uv, creates a venv, and syncs production deps.
# Stage 2 (frontend): builds the React SPA bundle (frontend/dist).
# Stage 3 (history):  writes the history file of the public demo from its seed.
# Stage 4 (runtime):  copies the venv + source + SPA into a slim Python 3.12
#                     image and runs as a non-root user.
#
# Nothing secret (no .env, no certs, no data) is baked into the image.
# All mutable state is injected at runtime via bind-mounts and volumes:
#   - /opt/soc-ai/.env          (read-only bind from the host)
#   - /etc/soc-ai/cert.pem      (read-only bind)
#   - /etc/soc-ai/key.pem       (read-only bind)
#   - /var/lib/soc-ai/data      (named volume — SQLite DB lives here)
#   - /var/lib/soc-ai/blocklists  (named volume — optional, survives restarts)
#   - /var/lib/soc-ai/maxmind     (named volume — optional GeoIP .mmdb files)
#   - /var/lib/soc-ai/cloud_prefixes (named volume — optional cloud prefix JSON)
#   - /var/lib/soc-ai/evals     (named volume — nightly quality-eval artifacts)
# The /var/lib/soc-ai/* directories are created HERE, owned by uid 1000, so a
# named volume mounted over one inherits that ownership; a volume mounted at a
# path the image never created would be root-owned and unwritable.
# ─────────────────────────────────────────────────────────────────────────────

# ── Stage 1: dependency build ─────────────────────────────────────────────────
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim@sha256:e5b65587bce7de595f299855d7385fe7fca39b8a74baa261ba1b7147afa78e58 AS builder
# ^ pinned by digest (supply-chain hardening, mirrors the SHA-pinned GitHub
#   Actions in release.yml); tag above is for humans only — bump both
#   together when refreshing. Resolve a new digest with:
#     docker buildx imagetools inspect ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /build

# Copy only the files uv needs to resolve and lock deps.
# uv sync --no-install-project means it installs deps but not the project
# package itself; we copy the full source in the runtime stage.
COPY pyproject.toml uv.lock ./

# Sync production deps (no dev extras) into /build/.venv.
# --frozen: honour the lock file exactly (no re-resolution).
# --no-install-project: don't attempt to install the not-yet-copied source.
# --no-dev: skip [dependency-groups.dev].
# --extra postgres: asyncpg, for a store in PostgreSQL (SOC_AI_DATABASE_URL and
# the compose "postgres" profile). SQLite stays the default and needs nothing.
# --extra ml: scikit-learn and numpy, for the tier 3 estate model
# (estate_model_enabled, off by default). About 220 MB of site-packages on
# 2026-10-04. The app imports them only when the estate model runs.
RUN uv sync --frozen --no-install-project --no-dev --extra postgres --extra ml


# ── Stage 2: frontend build (React SPA → /fe/dist) ────────────────────────────
# Built here and copied into the runtime image at /opt/soc-ai/frontend/dist —
# where main.py's FRONTEND_DIST resolves, so FastAPI serves the SPA at /app.
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS frontend
# ^ digest-pinned (see the builder stage's FROM comment above); tag: 22-bookworm-slim.

WORKDIR /fe

# Install against the lockfile first (cached unless package*.json changes).
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

# Build the production bundle (tsc -b && vite build → /fe/dist).
COPY frontend/ ./
RUN npm run build


# ── Stage 3: history of the public demo (→ /demo/history.db) ──────────────────
# 28 days of generated records for the fake grid of the interactive demo
# (SOC_AI_DEMO_COPIES above 0). The seed is fixed, so the same source gives the
# same records, and the repository holds no 49 MB file. Both commands need the
# standard library only. The generator uses one file of the test harness,
# seed_history.py. The generator refuses a community id that no flow explains:
# frames.py holds that check, and it imports encoded_leaks.py. Each file has its
# name here, and none of these generator files goes further than this stage.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS history
# ^ digest-pinned (see the builder stage's FROM comment above); tag: 3.12-slim.

WORKDIR /demo
COPY scripts/demo/build_history.py scripts/demo/history_file.py scripts/demo/story.py \
     scripts/demo/demo_grid.py scripts/demo/mock_es.py scripts/demo/demo_dataset.py \
     scripts/demo/frames.py scripts/demo/
COPY scripts/encoded_leaks.py scripts/
COPY scripts/testbed/seed_history.py scripts/testbed/
COPY scripts/scale/estate.py scripts/scale/
COPY soc_ai/__init__.py soc_ai/
COPY soc_ai/demo/__init__.py soc_ai/demo/limits.py soc_ai/demo/
RUN python scripts/demo/build_history.py --out history.db \
    && python scripts/demo/demo_grid.py --index-history history.db \
    && chmod 0444 history.db


# ── Stage 4: runtime ─────────────────────────────────────────────────────────
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS runtime
# ^ digest-pinned (see the builder stage's FROM comment above); tag: 3.12-slim.

# ── OS-level deps ─────────────────────────────────────────────────────────────
# curl: HEALTHCHECK; ca-certificates: trust chain for outbound HTTPS;
# openssh-client: the PCAP tool (soc_ai/tools/get_pcap.py) shells out to `ssh` to
# run tcpdump on the Security Onion sensor — without it, t_get_pcap fails with
# "ssh: not found" (the host having ssh masked this on non-container installs).
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/*

# ── Non-root user ─────────────────────────────────────────────────────────────
RUN groupadd --gid 1000 soc-ai \
    && useradd --uid 1000 --gid soc-ai --no-create-home --shell /sbin/nologin soc-ai

# ── Directory layout ──────────────────────────────────────────────────────────
# /opt/soc-ai          — application source
# /var/lib/soc-ai/...  — runtime-writable data (mounted as volumes)
# /etc/soc-ai          — TLS cert + key (mounted read-only by the host)
RUN mkdir -p \
        /opt/soc-ai \
        /var/lib/soc-ai/data \
        /var/lib/soc-ai/blocklists \
        /var/lib/soc-ai/maxmind \
        /var/lib/soc-ai/cloud_prefixes \
        /var/lib/soc-ai/evals \
        /etc/soc-ai \
    && chown -R soc-ai:soc-ai \
        /opt/soc-ai \
        /var/lib/soc-ai \
        /etc/soc-ai

# ── Copy venv from builder ─────────────────────────────────────────────────────
COPY --from=builder --chown=soc-ai:soc-ai /build/.venv /opt/soc-ai/.venv

# ── Copy application source ────────────────────────────────────────────────────
# soc_ai/ package (contains migrations in soc_ai/store/migrations/ and the
# CLI-only soc_ai/store/alembic.ini — the app runs migrations programmatically
# from Path(__file__), so the ini is only for the `alembic` CLI:
#   alembic -c soc_ai/store/alembic.ini upgrade head
# pyproject.toml: read by some tooling; harmless to include.
COPY --chown=soc-ai:soc-ai soc_ai/       /opt/soc-ai/soc_ai/
COPY --chown=soc-ai:soc-ai pyproject.toml /opt/soc-ai/pyproject.toml

# runbooks/: the shipped starter-pack markdown (runbooks/starter-pack/*.md).
# POST /runbooks/starter-pack resolves it as parent-of-package (soc_ai/store/
# runbook_pack.py:STARTER_PACK_DIR → /opt/soc-ai/runbooks) — same layout trick
# as the frontend bundle below. Without this COPY the endpoint 404s honestly.
COPY --chown=soc-ai:soc-ai runbooks/     /opt/soc-ai/runbooks/

# docs/: not documentation for the operator, prompt input. The agent's system
# prompts are assembled from docs/OQL_PRIMER.md and docs/OQL_HUNT_EXAMPLES.md,
# resolved as parent-of-package (soc_ai/agent/prompts.py:PROMPT_ASSETS →
# /opt/soc-ai/docs), the same layout trick as runbooks/ above. Without this COPY
# the container starts and answers, but every investigator, hunt and chat prompt
# carries a stub saying the query language is unavailable, which is what shipped
# until 2026-09-07. Copied WHOLESALE, like soc_ai/ and runbooks/: naming the two
# files individually is exactly the mistake that produced the defect, because the
# next asset added under docs/ would silently not ship. The heavy published-only
# subtrees (docs/img, docs/superpowers) are excluded in .dockerignore, and
# tests/test_image_layout.py fails if any declared asset stops resolving here.
COPY --chown=soc-ai:soc-ai docs/         /opt/soc-ai/docs/

# Demo packaging (inert in normal deployments — the default CMD below never
# touches it). mock_es.py + its demo_dataset import are the bundled loopback
# Elasticsearch/LLM stand-in that docker/demo-entrypoint.sh starts on
# 127.0.0.1:9200. demo_grid.py takes its place when SOC_AI_DEMO_COPIES is above
# 0, and it alone reads history.db. ONLY these four files of scripts/ ship in the
# image. The entrypoint itself is selected explicitly by
# docker-compose.demo.yml / render.yaml.
COPY --chown=soc-ai:soc-ai scripts/demo/mock_es.py scripts/demo/demo_dataset.py \
     scripts/demo/demo_grid.py /opt/soc-ai/scripts/demo/
COPY --from=history /demo/history.db /opt/soc-ai/scripts/demo/history.db
COPY --chmod=0755 --chown=soc-ai:soc-ai docker/demo-entrypoint.sh \
     /opt/soc-ai/docker/demo-entrypoint.sh

# ── Copy the built React SPA ───────────────────────────────────────────────────
# FastAPI serves this at /app (mounted only when the dir exists). Without it the
# app still boots and the JSON API works, but /app 404s.
COPY --from=frontend --chown=soc-ai:soc-ai /fe/dist /opt/soc-ai/frontend/dist

WORKDIR /opt/soc-ai

# ── Build stamp ───────────────────────────────────────────────────────────────
# The commit this image was built from, baked in so the running process can name
# it. It cannot work this out for itself: .dockerignore excludes .git, and every
# build of one release carries the same version string while the deployments run
# the image as :latest — so without this, "quality dropped after Tuesday" has
# nothing to attribute itself to. Empty when the builder did not pass one, which
# soc_ai/__init__.py reads back as None rather than as a guess.
ARG SOC_AI_COMMIT=""

# ── Environment ───────────────────────────────────────────────────────────────
# PATH: venv bin dir takes precedence over system Python.
# PYTHONPATH: makes soc_ai importable without an editable install — hatchling
#   (the build backend) is not a runtime dep, so we skip pip install entirely.
# pydantic-settings reads .env relative to cwd (/opt/soc-ai) — WORKDIR above.
# TLS + data-dir defaults match the compose volume mount paths; all can be
# overridden in .env without rebuilding the image.
ENV SOC_AI_COMMIT="${SOC_AI_COMMIT}" \
    PATH="/opt/soc-ai/.venv/bin:$PATH" \
    PYTHONPATH="/opt/soc-ai" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SOC_AI_HOST="0.0.0.0" \
    SOC_AI_PORT="8443" \
    SOC_AI_TLS_CERT="/etc/soc-ai/cert.pem" \
    SOC_AI_TLS_KEY="/etc/soc-ai/key.pem" \
    SOC_AI_DATA_DIR="/var/lib/soc-ai/data" \
    BLOCKLIST_DATA_DIR="/var/lib/soc-ai/blocklists" \
    MAXMIND_DATA_DIR="/var/lib/soc-ai/maxmind" \
    CLOUD_PREFIX_DATA_DIR="/var/lib/soc-ai/cloud_prefixes" \
    HOME="/var/lib/soc-ai"

# Console entry point. Stage 1's `uv sync --no-install-project` installs deps but
# NOT the project, so pyproject's [project.scripts] `soc-ai` is never generated in
# the venv — yet the docs and operator muscle-memory expect `soc-ai <cmd>` (backup,
# restore, blocklists refresh, audit verify, doctor) to work in-container (e.g.
# `docker exec soc-ai soc-ai backup`). Ship a tiny wrapper on PATH that runs the
# CLI through the venv python; PYTHONPATH (set above) makes soc_ai importable.
RUN printf '#!/opt/soc-ai/.venv/bin/python\nimport sys\nfrom soc_ai.cli import main\nsys.exit(main())\n' \
      > /usr/local/bin/soc-ai \
    && chmod 0755 /usr/local/bin/soc-ai

# ── Bytecode ──────────────────────────────────────────────────────────────────
# PYTHONDONTWRITEBYTECODE above keeps each start from a write of the bytecode, and
# neither the base image nor `uv sync` brings any. Without these two steps, each start
# compiles about 2,800 files again. At 10 percent of one CPU that took 50 of 150 s.
# Python compares the time of each source file, so a changed file still counts.
# The files of the app belong to its user, so that user writes their bytecode. A file
# that does not compile stops nothing: a start compiles it, as before. The libraries of
# the tier 3 model and all test files stay out, because a start loads none of them.
RUN python -m compileall -q -j 0 /usr/local/lib/python3.12 || true

USER soc-ai

RUN python -m compileall -q -j 0 -x '/(tests?|testing|sklearn|scipy|numpy)/' \
        /opt/soc-ai/.venv/lib /opt/soc-ai/soc_ai /opt/soc-ai/scripts || true

EXPOSE 8443

# ── Liveness check ────────────────────────────────────────────────────────────
# This is a LIVENESS probe, and the word `healthy` that `docker ps` prints from
# it means only that this process answered. /healthz probes no dependency: it
# stays green with an unreachable grid, a dead model gateway and no analyst
# model at all, and it has to, because a probe that failed on a dependency
# outage would have Docker restart a container whose dependencies are merely
# down. The health verdict is `GET /api/v1/health` (live per-dependency probes)
# or `docker compose exec soc-ai python -m soc_ai doctor`; the response body
# says so too, so it reads correctly in `docker inspect`'s health log.
#
# /healthz answers over HTTPS on the direct path and over HTTP on the proxy
# path. SOC_AI_TLS_CERT is set on the direct path and blank on the proxy path,
# so the check asks in the scheme of the server first. -k skips verify. An
# HTTPS-first check on the proxy path made the server log "Invalid HTTP request
# received" each 30 s. The other scheme stays as the second try.
# Interval is generous (30s) so a slow cold-start (DB migration + bootstrap)
# doesn't flip the container unhealthy before the server is ready.
#
# docker/demo-entrypoint.sh listens on ${PORT:-8080} with plain HTTP. Only a container
# with SOC_AI_DEMO on asks there, after the two tries on 8443. So the check of a real
# deployment does not change.
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD if [ -n "${SOC_AI_TLS_CERT}" ]; then \
          curl -fsk https://127.0.0.1:8443/healthz || curl -fs http://127.0.0.1:8443/healthz; \
        else \
          curl -fs http://127.0.0.1:8443/healthz || curl -fsk https://127.0.0.1:8443/healthz; \
        fi || case "${SOC_AI_DEMO}" in \
          1|true|TRUE|True|yes|on) curl -fs "http://127.0.0.1:${PORT:-8080}/healthz" ;; \
          *) false ;; \
        esac || exit 1

# ── Default command ───────────────────────────────────────────────────────────
# Invoked as `python -m uvicorn`, NOT the `uvicorn` console script: the venv is
# built at /build/.venv (Stage 1) and copied to /opt/soc-ai/.venv, so the
# script's baked-in shebang (#!/build/.venv/bin/python) is dead — but the venv
# python + the uvicorn module are both fine. Cert/key paths come from ENV above.
# soc-ai applies its own forwarded-header trust rule (PROXY_TRUSTED_IPS).
CMD ["sh", "-c", \
     "exec python -m uvicorn soc_ai.main:app \
        --host 0.0.0.0 \
        --port 8443 \
        --no-proxy-headers \
        --ssl-certfile \"${SOC_AI_TLS_CERT}\" \
        --ssl-keyfile \"${SOC_AI_TLS_KEY}\" \
        --ssl-ciphers 'ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM'"]
