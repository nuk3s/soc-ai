#!/bin/sh
# docker/demo-entrypoint.sh — PUBLIC DEMO CONTAINER ONLY (SOC_AI_DEMO=true).
#
# Single container, two processes:
#   1. the bundled mock Elasticsearch/LiteLLM endpoint on 127.0.0.1:9200 —
#      loopback only, never published; the ONE ES path the demo egress guard
#      (soc_ai/demo/guard.py) sanctions. It serves the sanitized alerts[]
#      documents from the packaged soc_ai/demo/fixtures.json (fail-soft: a
#      missing fixture file serves an empty grid, and the app boots anyway).
#   2. the real app, in read-only demo mode.
#
# TLS: none here, deliberately. The hosted demo sits behind the platform edge
# (Render/Fly terminate TLS and forward plain HTTP), so uvicorn starts WITHOUT
# the --ssl-* flags the image's default CMD uses. The listen port comes from
# $PORT (set by the platform; Render defaults to 10000) or falls back to 8080
# for docker-compose.demo.yml.
#
# Ordering: the mock binds its socket in milliseconds while the app spends
# seconds on DB migrations first — and the elasticsearch client connects
# lazily with retries, so even a lost race only delays the first alerts
# query; it never fails startup.
set -eu

# Refuse to run outside demo mode: this entrypoint pairs with the read-only
# middleware + egress guard. Without the flag it would start a NORMAL app
# with whatever (placeholder) env it was given.
case "${SOC_AI_DEMO:-}" in
  1 | true | TRUE | True | yes | on) ;;
  *)
    echo "demo-entrypoint: SOC_AI_DEMO=true is required (this entrypoint only serves the read-only demo)" >&2
    exit 1
    ;;
esac

# Supervise the mock. /healthz is pure app liveness — it never probes ES — so a
# mock that dies after startup would leave the app reporting healthy while
# silently serving empty grids. The mock runs inside a subshell that is its
# parent and waits for it, so the exit is seen the moment it happens. Polling
# `kill -0` from a bystander does not work here: once this script has exec'd
# into uvicorn, an orphaned mock is reparented to PID 1, which never reaps it,
# and `kill -0` keeps succeeding on the zombie. When the mock exits, stop the
# app (PID 1 after the exec below) so the platform restarts the whole container
# instead of showing a broken demo. `set +e` because the script runs under
# `set -e` and a non-zero mock exit must still reach the kill. Backgrounded so
# it can't block the exec.
( set +e
  python /opt/soc-ai/scripts/demo/mock_es.py --port 9200 \
    --fixtures /opt/soc-ai/soc_ai/demo/fixtures.json
  rc=$?
  echo "demo-entrypoint: mock ES exited with rc $rc, stopping the app" >&2
  kill 1 2>/dev/null ) &

# --no-proxy-headers, as in the Dockerfile CMD: soc-ai applies its own trust rule
# (PROXY_TRUSTED_IPS). Without the flag, a FORWARDED_ALLOW_IPS variable in the
# environment of the host makes uvicorn replace the socket peer with a value from
# X-Forwarded-For, before the rate limit and the "demo peer check" line read it.
#
# exec so uvicorn is PID 1 and receives the platform's SIGTERM directly for a
# clean shutdown. "$@" is a passthrough for ad-hoc uvicorn flags; it is empty
# under docker-compose.demo.yml and render.yaml (neither passes extra args).
exec python -m uvicorn soc_ai.main:app --host 0.0.0.0 --port "${PORT:-8080}" \
  --no-proxy-headers "$@"
