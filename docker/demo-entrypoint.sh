#!/bin/sh
# docker/demo-entrypoint.sh — PUBLIC DEMO CONTAINER ONLY (SOC_AI_DEMO=true).
#
# Single container, two processes:
#   1. the fake grid on 127.0.0.1:9200. It listens on loopback only and no port
#      publishes it. It is the ONE ES path that the demo egress guard
#      (soc_ai/demo/guard.py) permits.
#   2. the real app, in demo mode.
#
# SOC_AI_DEMO_COPIES selects the demo:
#   0, empty, or not set
#                 the replay demo. The app replays recorded investigations, opens a
#                 sample hunt, and gives recorded chat answers. It refuses each
#                 other action.
#                 The grid is scripts/demo/mock_es.py, which serves the alerts of
#                 soc_ai/demo/fixtures.json. A missing file serves an empty grid.
#   above 0       the interactive demo. The demo keeps the changes of each visitor
#                 in a private copy. No copy survives a restart. The grid is
#                 scripts/demo/demo_grid.py, which holds one view for each copy and
#                 also serves the history file of the image. The app does not start
#                 when a setting or the grid does not fit.
#
# TLS: none here, deliberately. The hosted demo sits behind the platform edge
# (Render/Fly terminate TLS and forward plain HTTP), so uvicorn starts WITHOUT
# the --ssl-* flags the image's default CMD uses. The listen port comes from
# $PORT (set by the platform; Render defaults to 10000) or falls back to 8080
# for docker-compose.demo.yml.
#
# Ordering: mock_es.py binds its socket in milliseconds while the app spends
# seconds on DB migrations first — and the elasticsearch client connects
# lazily with retries, so even a lost race only delays the first alerts
# query; it never fails startup. demo_grid.py takes longer, and the app with
# copies waits up to 60 seconds for it.
set -eu

# Refuse to run outside demo mode: this entrypoint pairs with the write refusal
# and the egress guard of the demo. Without the flag it would start a NORMAL app
# with whatever (placeholder) env it was given.
case "${SOC_AI_DEMO:-}" in
  1 | true | TRUE | True | yes | on) ;;
  *)
    echo "demo-entrypoint: SOC_AI_DEMO=true is required (this entrypoint only serves the public demo)" >&2
    exit 1
    ;;
esac

# A value with a digit above 0 permits copies. The app checks the value itself and
# does not start with a bad one.
case "${SOC_AI_DEMO_COPIES:-0}" in
  *[1-9]*)
    copies=on
    # The audit hook that refuses each outbound connection does not see uvloop. A flag
    # of the caller comes later on the line, so it wins, and the app then refuses uvloop.
    #
    # DemoProtocol is the h11 parser of uvicorn with a bound on each wait of a
    # connection and on the number of open connections. Its values are in the last part
    # of soc_ai/demo/limits.py. uvicorn has no option for a client that sends no
    # request, or that takes no answer.
    #
    # --limit-concurrency is the last barrier. It holds when a caller names another
    # parser. The app holds at most 1,428 requests, so the value refuses no request that the
    # app permits. The parts are 256 requests at work, 72 files, 900 files that wait, 8 pages,
    # 92 pages that wait, and 100 requests that wait for a body.
    # --timeout-graceful-shutdown ends the requests that are open at a stop.
    #
    # --backlog bounds the connections that wait in the system before the app accepts
    # them. The limits of DemoProtocol do not count them. It is also the number that the
    # app accepts in one step of its loop. With 2048, the value of uvicorn, an attack at 10
    # percent of one CPU got 7,773 connections and held the loop for 39 s. A connection
    # above the number gets no refusal. The system of the client tries again, after 1 s for
    # a small burst. In a burst of 1,200 connections at 10 percent of one CPU, some clients
    # waited more than 100 s (docs/dev/demo-load.md).
    set -- --loop asyncio --http soc_ai.demo.edge:DemoProtocol \
      --limit-concurrency 1500 --timeout-graceful-shutdown 10 --backlog 128 "$@"
    # Each thread of glibc can keep its own memory pool. Two pools hold the app
    # below 512 MB.
    export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"
    # One process holds the copies. uvicorn reads this variable as its number of
    # workers, and a host can set it.
    export WEB_CONCURRENCY=1
    ;;
  *) copies=off ;;
esac

start_grid() {
  if [ "$copies" = on ]; then
    python /opt/soc-ai/scripts/demo/demo_grid.py --port 9200 \
      --fixtures /opt/soc-ai/soc_ai/demo/fixtures.json \
      --history /opt/soc-ai/scripts/demo/history.db
  else
    python /opt/soc-ai/scripts/demo/mock_es.py --port 9200 \
      --fixtures /opt/soc-ai/soc_ai/demo/fixtures.json
  fi
}

# Supervise the grid. /healthz is pure app liveness — it never probes ES — so a
# grid that dies after startup would leave the app reporting healthy while
# silently serving empty grids. The grid runs inside a subshell that is its
# parent and waits for it, so the exit is seen the moment it happens. Polling
# `kill -0` from a bystander does not work here: once this script has exec'd
# into uvicorn, an orphaned grid is reparented to PID 1, which never reaps it,
# and `kill -0` keeps succeeding on the zombie. When the grid exits, stop the
# app (PID 1 after the exec below) so the platform restarts the whole container
# instead of showing a broken demo. `set +e` because the script runs under
# `set -e` and a non-zero grid exit must still reach the kill. Backgrounded so
# it can't block the exec.
( set +e
  start_grid
  rc=$?
  echo "demo-entrypoint: the demo grid exited with rc $rc, stopping the app" >&2
  kill 1 2>/dev/null ) &

# --no-proxy-headers, as in the Dockerfile CMD: soc-ai applies its own trust rule
# (PROXY_TRUSTED_IPS). Without the flag, a FORWARDED_ALLOW_IPS variable in the
# environment of the host makes uvicorn replace the socket peer with a value from
# X-Forwarded-For, before the rate limit and the "demo peer check" line read it.
#
# exec so uvicorn is PID 1 and receives the platform's SIGTERM directly for a
# clean shutdown. "$@" holds the flags of the demo with copies, then ad-hoc
# uvicorn flags. docker-compose.demo.yml and render.yaml pass no flag.
exec python -m uvicorn soc_ai.main:app --host 0.0.0.0 --port "${PORT:-8080}" \
  --no-proxy-headers "$@"
