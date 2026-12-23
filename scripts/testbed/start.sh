#!/usr/bin/env bash
# Start, stop and state one throwaway soc-ai copy for testers.
#
# The copy has three processes, all on 127.0.0.1:
#   1. scripts/demo/mock_es.py --testbed   the fake grid, port N+1
#   2. scripts/testbed/mock_llm.py         the scripted model, port N+2
#   3. scripts/testbed/local_app.py        the real app, port N
#
# The app starts with a scrubbed environment and a work folder outside the
# repository (the pattern of scripts/dogfood_degraded.sh), so it can never read
# the .env of a developer. Sign-in is on. Each outbound feature is off. A guard
# in local_app.py refuses each connection to another machine, also when an admin
# seat saves the address of one. It writes each attempt to outbound.log. The
# option --no-offline makes the guard only write.
#
# For testing only. The public demo image does not hold this folder.
# The guide is README.md in this folder.
set -euo pipefail
umask 077

HERE="${BASH_SOURCE[0]}"
[[ "$HERE" == */* ]] || HERE="./$HERE"
REPO="$(cd "${HERE%/*}/../.." && pwd)"
PY="$REPO/.venv/bin/python"
TESTBED="$REPO/scripts/testbed"
HELPER="$TESTBED/start_helper.py"
GRID_TOOL="$REPO/scripts/demo/mock_es.py"
MODEL_TOOL="$TESTBED/mock_llm.py"
APP_TOOL="$TESTBED/local_app.py"
HISTORY_TOOL="$TESTBED/seed_history.py"
BLIND_TOOL="$TESTBED/seed_blind.py"
JOIN_TOOL="$TESTBED/build_fixtures.py"
WARM_TOOL="$TESTBED/warm_profiles.py"
# The alerts of the public demo. The scripted model replays their recordings.
RECORDED="$REPO/soc_ai/demo/fixtures.json"
# Outside the data folder, because a tester can read the data folder.
KEY_ROOT="${XDG_STATE_HOME:-$HOME/.local/state}/soc-ai-testbed"
HISTORY_DAYS=21
# The fake grid moves an old file to now, and the working day moves with it.
HISTORY_MAX_AGE_S=3600
# The machine can be busy, and the first start makes the whole store.
START_WAIT_S=180
STOP_WAIT_S=20
# Each outside program of this script. A small image can lack one. git is not
# here, because a copy without it only lacks its commit id.
PROGRAMS=(awk cat chmod date env head ls mkdir mktemp realpath rm sed setsid sleep stat wc)

usage() {
  cat <<'USAGE'
Usage:
  scripts/testbed/start.sh start [options]
  scripts/testbed/start.sh stop --data-dir DIR
  scripts/testbed/start.sh status --data-dir DIR

The guide is scripts/testbed/README.md.

Options of start:
  --port-base N      The app uses N, the fake grid N+1, the scripted model N+2.
                     The default is 30200.
  --data-dir DIR     The data folder. The default is a new folder under /tmp.
  --model-mode M     normal, garbage or slow. The default is normal.
  --model-script FILE
                     Recorded answers for the scripted model. The sample is
                     scripts/testbed/fixtures/case_script.json. Its answer for the
                     alert "ET MALWARE Quasar RAT CnC Checkin" asks for a
                     case and a case comment.
  --no-history       Do not load the three weeks of history.
  --no-blind         Do not load the blind scenarios.
  --no-recorded      Do not load the alerts of the public demo. The model replays a
                     recorded investigation for 27 of them. The public demo shows
                     their verdicts, so leave them out of a blind test.
  --reuse            Start again on a data folder of an earlier start. The store,
                     the accounts and the alerts stay. The fake grid forgets its writes.
                     The history choice and the blind choice of the first start stay,
                     so this option does not go with --no-history or --no-blind.
                     The choice of --no-recorded stays too.
                     A copy with history starts again only in its first hour.
  --offline          Refuse each connection and each name lookup of the app that
                     leaves this machine. This is the default.
  --no-offline       Let the app try. The settings of the copy then decide, and an
                     admin seat can switch an outside feature on.
                     With both options, the app writes one line for each attempt to
                     outbound.log in the data folder. The option does not stay for
                     --reuse, so give it again.
  --grid-url URL     Use a fake grid that is already up on this machine.
  --model-url URL    Use a scripted model that is already up on this machine.

The baselines:
  With the history, start builds the baseline of each host before the app opens.
  This takes about one minute. A comparison of a host with its group needs one
  more package. To install it, run: uv sync --extra ml

The switches of a copy that is up, with the ports of --port-base N:
  GET  N+1/__writes                    each write that soc-ai sent
  POST N+1/__writes/reset              forget the writes and restore the alerts
  POST N+1/__degrade/STATE             healthy, down, half-read, saturated, stalled,
                                       remote-skipped or write-lost
  POST N+2/__mode/MODE                 normal, garbage or slow
  POST N+2/__mode/slow?seconds=60      the delay of each answer. The default is 120.
                                       With ORACLE_ENABLED=true, use less than 120.
                                       Keep ORACLE_TOOLS_ENABLED off, because soc-ai
                                       refuses its own prompt there.
  POST N+2/__mode/garbage?form=wrong_schema
                                       one broken form for each answer
  POST N+2/__next                      supply the next reply of the model, as JSON
  GET  N+2/__next                      the count of the supplied replies that wait
  DELETE N+2/__next                    forget the supplied replies
  GET  N+2/__stats                     the count of the answers, of the tool calls and of
                                       the calls that soc-ai refused

The answer keys:
  answer-key.json holds the answers of the blind alerts. history-key.json holds
  the departures of the history. questions.json lists the alerts to judge, with
  no answer. Give it to a blind seat.
  A blind seat gets the console or the API only. It must not read a checkout of
  this repository, the data folder or the key folder, because each one tells
  answers.
  Only file modes protect the keys, and the output of start names their paths.
  A test agent with the same Unix user can read the keys, and so can an agent
  that reads this output. For a blind test, do one of these two steps:
  - Start the test agents as another Unix user, and do not show them this output.
  - Move the keys off this machine before the agents start.

Exit codes: 0 success, 1 a failure or a part that is down, 2 a refusal,
3 a missing part.
USAGE
}

refuse() { echo "REFUSED: $*" >&2; exit 2; }
fail() { echo "ERROR: $*" >&2; exit 1; }

# Without this check, a missing program looks like a part that does not answer,
# or like a process that is gone.
check_programs() {
  local program
  local -a missing=()
  for program in "${PROGRAMS[@]}"; do
    type -P "$program" >/dev/null || missing+=("$program")
  done
  ((${#missing[@]} == 0)) || refuse "these programs are not on PATH: ${missing[*]}. Install them first."
}

# ---------------------------------------------------------------------------
# The pid file. One line for each process: name, pid, start time.
# The start time comes from /proc. It tells our process from a later process
# that got the same pid, so stop never ends a process of somebody else.
# ---------------------------------------------------------------------------

proc_start_time() {
  local stat fields
  stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
  # The command name can hold spaces. The fields after its last ")" cannot.
  read -r -a fields <<<"${stat##*) }"
  [[ "${fields[0]}" != Z ]] || return 1 # a zombie is gone
  echo "${fields[19]}"
}

is_ours() { # pid, start time
  [[ "$1" =~ ^[1-9][0-9]*$ && -n "$2" && "$(proc_start_time "$1")" == "$2" ]]
}

any_up() { # pid file
  local name pid started
  [[ -f "$1" ]] || return 1
  while read -r name pid started; do
    if is_ours "$pid" "$started"; then return 0; fi
  done <"$1"
  return 1
}

launch() { # name, then the command. The caller sets LAUNCH_DIR.
  local name="$1" pid
  shift
  (cd "$LAUNCH_DIR" && exec setsid "$@") </dev/null >"$DATA/logs/$name.log" 2>&1 &
  pid=$!
  echo "$name $pid $(proc_start_time "$pid" || echo 0)" >>"$PIDS"
}

stop_all() { # pid file
  local name pid started left deadline
  [[ -f "$1" ]] || return 0
  while read -r name pid started; do
    if is_ours "$pid" "$started"; then kill -TERM "$pid" 2>/dev/null || true; fi
  done <"$1"
  deadline=$((SECONDS + STOP_WAIT_S))
  while any_up "$1" && ((SECONDS < deadline)); do sleep 0.2; done
  while read -r name pid started; do
    if is_ours "$pid" "$started"; then kill -KILL "$pid" 2>/dev/null || true; fi
  done <"$1"
  deadline=$((SECONDS + 5))
  while any_up "$1" && ((SECONDS < deadline)); do sleep 0.2; done
  left=0
  while read -r name pid started; do
    if is_ours "$pid" "$started"; then
      echo "ERROR: $name (pid $pid) is still up." >&2
      left=1
    fi
  done <"$1"
  if ((left == 0)); then rm -f "$1"; fi
  return "$left"
}

answers() { # url. Only a 200 counts.
  "$PY" "$HELPER" answers "$1" 2>/dev/null
}

wait_for() { # name, url
  local pid started deadline=$((SECONDS + START_WAIT_S))
  read -r pid started < <(awk -v n="$1" '$1 == n { print $2, $3 }' "$PIDS")
  while ((SECONDS < deadline)); do
    is_ours "$pid" "$started" || fail "$1 stopped at start. Read $DATA/logs/$1.log."
    if answers "$2"; then return 0; fi
    sleep 0.3
  done
  fail "$1 did not answer in ${START_WAIT_S} seconds. Read $DATA/logs/$1.log."
}

state_value() { sed -n "s/^$1=//p" "$DATA/testbed.state" | head -n 1; }

outbound_count() {
  if [[ -f "$DATA/outbound.log" ]]; then wc -l <"$DATA/outbound.log"; else echo 0; fi
}

need_data_dir() {
  [[ -n "$DATA" ]] || refuse "$COMMAND needs --data-dir. The start command prints the folder."
  [[ -f "$DATA/testbed.state" ]] || refuse "$DATA is not a data folder of this script."
}

# ---------------------------------------------------------------------------

cmd_stop() {
  need_data_dir
  if [[ ! -f "$DATA/testbed.pids" ]]; then
    echo "No process is up for $DATA."
    return 0
  fi
  stop_all "$DATA/testbed.pids" || fail "stop did not end each process."
  echo "Each process of $DATA is stopped. The data folder stays."
}

cmd_status() {
  need_data_dir
  [[ -x "$PY" ]] || fail "$PY is missing. Run: uv sync"
  local name url line pid started word down=0
  for name in app grid model; do
    url="$(state_value "$name")"
    line="$(awk -v n="$name" '$1 == n { print $2, $3 }' "$DATA/testbed.pids" 2>/dev/null || true)"
    read -r pid started <<<"$line" || true
    if [[ "$(state_value "own_$name")" == no ]]; then
      if answers "$url"; then word="up, not started by this script"; else word=down; fi
    elif ! is_ours "${pid:-0}" "${started:-}"; then
      word=down
    elif answers "$url$([[ "$name" == app ]] && echo /healthz)"; then
      word="up, pid $pid"
    else
      word="no answer, pid $pid"
    fi
    [[ "$word" == up* ]] || down=1
    printf '%-6s %-28s %s\n' "$name" "${url%/v1/models}" "$word"
  done
  echo "Outside attempts: $(outbound_count) lines in $DATA/outbound.log"
  return "$down"
}

check_parts() {
  local -a missing=()
  local help
  [[ -x "$PY" ]] || fail "$PY is missing. Run: uv sync"
  [[ -f "$REPO/frontend/dist/index.html" ]] ||
    fail "frontend/dist is missing. Run: npm --prefix frontend ci && npm --prefix frontend run build"
  if [[ -z "$GRID_URL" ]]; then
    help="$("$PY" "$GRID_TOOL" --help 2>/dev/null || true)"
    [[ "$help" == *--testbed* ]] || missing+=("the --testbed flag of scripts/demo/mock_es.py")
    [[ -f "$RECORDED" ]] || missing+=("soc_ai/demo/fixtures.json")
    if ((HISTORY)) && [[ ! -f "$HISTORY_TOOL" || ! -f "$WARM_TOOL" ]]; then
      missing+=("seed_history.py and warm_profiles.py of scripts/testbed (or give --no-history)")
    fi
    if ((BLIND)) && [[ ! -f "$BLIND_TOOL" ]]; then
      missing+=("scripts/testbed/seed_blind.py (or give --no-blind)")
    fi
  fi
  if [[ -z "$MODEL_URL" && ! -f "$MODEL_TOOL" ]]; then
    missing+=("scripts/testbed/mock_llm.py")
  fi
  if ((${#missing[@]})); then
    echo "ERROR: these parts of the testbed are missing:" >&2
    printf '  %s\n' "${missing[@]}" >&2
    exit 3
  fi
}

prepare_data_dir() {
  if [[ -z "$DATA" ]]; then
    ((!REUSE)) || refuse "--reuse needs --data-dir."
    DATA="$(mktemp -d /tmp/soc-ai-testbed.XXXXXX)"
  elif [[ -e "$DATA" && ! -d "$DATA" ]]; then
    refuse "$DATA is not a folder."
  elif [[ -d "$DATA" && -n "$(ls -A "$DATA")" ]]; then
    ((REUSE)) || refuse "$DATA is not empty. Give an empty folder, or give --reuse."
    # Never open the store of a real install as a test store.
    [[ -f "$DATA/testbed.state" ]] || refuse "$DATA is not a data folder of this script."
    if any_up "$DATA/testbed.pids"; then refuse "a copy is already up on $DATA. Stop it first."; fi
    "$PY" "$HELPER" check-store --store "$DATA/store/soc-ai.db" || exit 2
    if ((HISTORY)) && [[ -f "$DATA/fixtures/history.json" ]] &&
      (($(date +%s) - $(stat -c %Y "$DATA/fixtures/history.json") > HISTORY_MAX_AGE_S)); then
      refuse "the history of $DATA is more than one hour old, so its working day is wrong now. Start a new copy."
    fi
  fi
  mkdir -p "$DATA"
  DATA="$(cd "$DATA" && pwd)"
  chmod 700 "$DATA"
  mkdir -p "$DATA"/{store,work,logs,fixtures,enrichment}
  PIDS="$DATA/testbed.pids"
}

# The alerts and the settings of a copy agree only when each start of its folder
# uses the choices of the first start.
read_choices() {
  [[ -n "$DATA" && -f "$DATA/testbed.state" ]] || return 0
  COPY_ID="$(state_value copy)"
  if [[ "$(state_value history)" == no ]]; then HISTORY=0; fi
  if [[ "$(state_value blind)" == no ]]; then BLIND=0; fi
  if [[ "$(state_value recorded)" == no ]]; then DEMO=0; fi
}

# The data folder holds only the id of the copy. The path of the key stays out of it.
find_key() {
  local id_file newest=""
  for id_file in "$KEY_ROOT"/key.*/copy-id; do
    [[ -f "$id_file" && "$(<"$id_file")" == "$COPY_ID" ]] || continue
    if [[ -z "$newest" || "$id_file" -nt "$newest" ]]; then newest="$id_file"; fi
  done
  KEY_LINE="$(key_line "$BLIND" "${newest%/copy-id}/answer-key.json")"
  HISTORY_KEY_LINE="$(key_line "$HISTORY" "${newest%/copy-id}/history-key.json")"
}

key_line() { # wanted, path
  if ((!$1)); then
    echo none
  elif [[ -f "$2" ]]; then
    echo "$2"
  else
    echo "not in $KEY_ROOT. Somebody moved it or deleted it."
  fi
}

build_alerts() {
  local -a parts=()
  if ((DEMO)); then parts+=("$RECORDED"); fi
  if [[ -f "$DATA/fixtures/joined.json" ]]; then
    if ((BLIND || HISTORY)); then find_key; fi
    return 0
  fi
  if ((BLIND || HISTORY)); then
    mkdir -p "$KEY_ROOT"
    chmod 700 "$KEY_ROOT"
    KEY_DIR="$(mktemp -d "$KEY_ROOT/key.XXXXXX")"
    echo "$COPY_ID" >"$KEY_DIR/copy-id"
  fi
  if ((HISTORY)); then
    echo "Writing $HISTORY_DAYS days of history."
    # The log names the path of the key, so it stays beside the key.
    "$PY" "$HISTORY_TOOL" --days "$HISTORY_DAYS" --out "$DATA/fixtures/history.json" \
      --key-out "$KEY_DIR/history-key.json" \
      >"$KEY_DIR/seed-history.log" 2>&1 ||
      fail "seed_history.py failed. Read $KEY_DIR/seed-history.log."
    HISTORY_KEY_LINE="$KEY_DIR/history-key.json"
    parts+=("$DATA/fixtures/history.json")
  fi
  if ((BLIND)); then
    echo "Writing the blind scenarios."
    # The log of this tool stays beside the key, because it can name an answer.
    "$PY" "$BLIND_TOOL" --out "$DATA/fixtures/blind.json" --key-out "$KEY_DIR/answer-key.json" \
      --data-dir "$DATA" --questions-out "$DATA/questions.json" \
      --blocklists-out "$DATA/enrichment/blocklists" \
      >"$KEY_DIR/seed-blind.log" 2>&1 ||
      fail "seed_blind.py failed. Read $KEY_DIR/seed-blind.log."
    [[ -s "$KEY_DIR/answer-key.json" ]] || fail "seed_blind.py wrote no answer key."
    chmod 600 "$KEY_DIR/answer-key.json"
    KEY_LINE="$KEY_DIR/answer-key.json"
    parts+=("$DATA/fixtures/blind.json")
  fi
  "$PY" "$JOIN_TOOL" --out "$DATA/fixtures/joined.json" "${parts[@]}" ||
    fail "build_fixtures.py failed."
}

# The app and the profile tool read the same settings.
set_app_env() {
  local commit
  commit="$(git -C "$REPO" rev-parse HEAD 2>/dev/null || true)"
  # No password goes in here. The app makes its own first admin password in
  # the store folder, and start_helper.py replaces it through the API.
  APP_ENV=(
    PATH="/usr/bin:/bin"
    HOME="$DATA/work"
    PYTHONPATH="$REPO"
    PYTHONDONTWRITEBYTECODE=1
    SOC_AI_DATA_DIR="$DATA/store"
    SOC_AI_COMMIT="$commit"
    SO_HOST="$GRID_URL"
    SO_USERNAME="testbed"
    SO_PASSWORD="changeme"
    ES_HOSTS="$GRID_URL"
    LITELLM_BASE_URL="$MODEL_URL"
    API_AUTH_REQUIRED=true
    # seed_history.py writes the working day in UTC. The default zone of soc-ai
    # is New York, and the workstations then seem to work at night.
    SO_TIMEZONE=UTC
    BLOCKLIST_DATA_DIR="$DATA/enrichment/blocklists"
    MAXMIND_DATA_DIR="$DATA/enrichment/maxmind"
    CLOUD_PREFIX_DATA_DIR="$DATA/enrichment/cloud_prefixes"
    ALLOW_ONLINE_ENRICHMENT=false
    WEB_SEARCH_ENABLED=false
    UPDATE_CHECK_ENABLED=false
    ORACLE_ENABLED=false
    NOTIFY_ENABLED=false
    PCAP_ENABLED=false
    EVAL_NIGHTLY_ENABLED=false
  )
  if ((HISTORY)); then
    # These local jobs read the history. Each one is off in the product.
    APP_ENV+=(DOSSIER_SCHEDULE_ENABLED=true ENTITY_PROFILES_ENABLED=true HUNT_SPEC_SWEEPS_ENABLED=true)
    if "$PY" -c 'import numpy, sklearn' 2>/dev/null; then
      APP_ENV+=(ESTATE_MODEL_ENABLED=true)
      GROUP_LINE="on"
    else
      GROUP_LINE="off. To install its package, run: uv sync --extra ml"
    fi
  fi
}

# A fresh store has no baseline, and the schedules of the app need hours. The
# tool runs before the app, so that the two never write the store together.
build_baselines() {
  local log="$DATA/logs/warm-profiles.log"
  # This tool has no guard, so a dead proxy holds its HTTP clients on this machine.
  # The app gets no proxy: the guard then sees the address that a client wants.
  local -a no_way_out=(HTTP_PROXY="http://127.0.0.1:9" HTTPS_PROXY="http://127.0.0.1:9"
    ALL_PROXY="http://127.0.0.1:9" NO_PROXY="127.0.0.1,localhost")
  [[ ! -f "$DATA/baselines.done" ]] || return 0
  echo "Building the baseline of each host. This takes about one minute."
  if (cd "$DATA/work" && exec env -i "${APP_ENV[@]}" "${no_way_out[@]}" "$PY" "$WARM_TOOL") >"$log" 2>&1; then
    : >"$DATA/baselines.done"
  elif [[ "$1" == yes ]]; then
    fail "warm_profiles.py failed. Read $log."
  else
    echo "WARNING: the given grid has no usable history. Read $log." >&2
  fi
}

start_app() {
  LAUNCH_DIR="$DATA/work" launch app env -i "${APP_ENV[@]}" "$PY" "$APP_TOOL" \
    --port "$PORT_BASE" --outbound-log "$DATA/outbound.log" "$OFFLINE"
}

on_exit() {
  local code=$?
  if ((!READY)) && [[ -n "$PIDS" ]]; then
    stop_all "$PIDS" || true
    echo "The start failed, and its processes are stopped. The logs are in $DATA/logs." >&2
  fi
  exit "$code"
}

cmd_start() {
  local own_grid=yes own_model=yes
  local -a ports=()
  case "$MODEL_MODE" in
    normal | garbage | slow) ;;
    *) refuse "the model mode $MODEL_MODE is unknown. Use normal, garbage or slow." ;;
  esac
  if [[ ! "$PORT_BASE" =~ ^[1-9][0-9]{3,4}$ ]] || ((PORT_BASE < 1024 || PORT_BASE > 65533)); then
    refuse "--port-base must be a number from 1024 to 65533."
  fi
  [[ -x "$PY" ]] || fail "$PY is missing. Run: uv sync"
  "$PY" "$HELPER" check-addresses "$GRID_URL" "$MODEL_URL" || exit 2
  if [[ -n "$MODEL_SCRIPT" ]]; then
    [[ -z "$MODEL_URL" ]] || refuse "--model-script does not go with --model-url. Give the file to that model."
    [[ -f "$MODEL_SCRIPT" && -r "$MODEL_SCRIPT" ]] || refuse "$MODEL_SCRIPT is not a file that this user can read."
    MODEL_SCRIPT="$(realpath "$MODEL_SCRIPT")" # the model starts in another folder
  fi
  # A loopback port can be a tunnel to a real grid. Only the fakes give these answers.
  if [[ -n "$GRID_URL" ]]; then
    own_grid=no
    GRID_URL="${GRID_URL%/}"
    "$PY" "$HELPER" check-fake grid "$GRID_URL" || exit 2
  fi
  if [[ -n "$MODEL_URL" ]]; then
    own_model=no
    MODEL_URL="${MODEL_URL%/}"
    "$PY" "$HELPER" check-fake model "$MODEL_URL" || exit 2
  fi
  if ((REUSE)); then
    ((HISTORY && BLIND && DEMO)) ||
      refuse "--reuse keeps the choices of the first start. Do not give --no-history, --no-blind or --no-recorded."
    read_choices
  fi
  ((HISTORY || BLIND || DEMO)) || refuse "these options leave out each alert, so the copy tests nothing."
  check_parts
  ports=("$PORT_BASE")
  [[ $own_grid == no ]] || ports+=("$((PORT_BASE + 1))")
  [[ $own_model == no ]] || ports+=("$((PORT_BASE + 2))")
  "$PY" "$HELPER" check-ports "${ports[@]}" || exit 2
  prepare_data_dir
  trap on_exit EXIT
  trap 'exit 130' INT TERM

  local app_url="http://127.0.0.1:$PORT_BASE"
  [[ $own_grid == no ]] || GRID_URL="http://127.0.0.1:$((PORT_BASE + 1))"
  [[ $own_model == no ]] || MODEL_URL="http://127.0.0.1:$((PORT_BASE + 2))"
  : >"$PIDS"
  [[ -n "$COPY_ID" ]] || COPY_ID="$(</proc/sys/kernel/random/uuid)"
  printf '%s\n' "app=$app_url" "grid=$GRID_URL" "model=$MODEL_URL/v1/models" \
    "own_grid=$own_grid" "own_model=$own_model" "copy=$COPY_ID" \
    "history=$( ((HISTORY)) && echo yes || echo no)" \
    "blind=$( ((BLIND)) && echo yes || echo no)" \
    "recorded=$( ((DEMO)) && echo yes || echo no)" >"$DATA/testbed.state"
  "$PY" "$HELPER" credentials --file "$DATA/credentials.txt" --url "$app_url/app/login"

  if [[ $own_grid == yes ]]; then
    build_alerts
    LAUNCH_DIR="$DATA/work" launch grid env -i PATH="/usr/bin:/bin" PYTHONUNBUFFERED=1 \
      "$PY" "$GRID_TOOL" --port "$((PORT_BASE + 1))" --testbed --degraded-control \
      --fixtures "$DATA/fixtures/joined.json"
    wait_for grid "$GRID_URL/"
    "$PY" "$HELPER" check-fake grid "$GRID_URL" || fail "the fake grid does not list its writes."
    # A loader that fails serves an empty grid and still answers.
    "$PY" "$HELPER" check-alerts --url "$GRID_URL" --fixtures "$DATA/fixtures/joined.json" ||
      fail "the fake grid does not hold the joined alerts. Read $DATA/logs/grid.log."
  fi
  if [[ $own_model == yes ]]; then
    LAUNCH_DIR="$DATA/work" launch model env -i PATH="/usr/bin:/bin" PYTHONUNBUFFERED=1 \
      "$PY" "$MODEL_TOOL" --port "$((PORT_BASE + 2))" --mode "$MODEL_MODE" \
      ${MODEL_SCRIPT:+--script "$MODEL_SCRIPT"}
    wait_for model "$MODEL_URL/v1/models"
  fi
  set_app_env
  if ((HISTORY)); then build_baselines "$own_grid"; fi
  echo "Starting soc-ai."
  start_app
  wait_for app "$app_url/healthz"
  "$PY" "$HELPER" accounts --file "$DATA/credentials.txt" --base "$app_url" \
    --store-dir "$DATA/store" || {
    ((REUSE)) || fail "the accounts are not complete."
    echo "WARNING: a password in credentials.txt no longer signs in." >&2
  }
  READY=1

  local mode_text="$MODEL_MODE" questions=none
  [[ ! -f "$DATA/questions.json" ]] || questions="$DATA/questions.json"
  [[ $own_model == yes ]] || mode_text="set by the model at $MODEL_URL"
  cat <<SUMMARY

soc-ai testbed is up.
  URL          $app_url/app/
  Accounts     $DATA/credentials.txt
  Answer key   ${KEY_LINE:-none}
  History key  ${HISTORY_KEY_LINE:-none}
  Questions    $questions
  Group model  $GROUP_LINE
  App          127.0.0.1:$PORT_BASE
  Fake grid    ${GRID_URL#http://}
  Model        ${MODEL_URL#http://}
  Model mode   $mode_text
  Outside      $([[ $OFFLINE == --offline ]] && echo refused || echo "decided by the settings"), each attempt in $DATA/outbound.log
  Data folder  $DATA
Status:  scripts/testbed/start.sh status --data-dir $DATA
Stop:    scripts/testbed/start.sh stop --data-dir $DATA
SUMMARY
  if ((BLIND)) && [[ $own_grid == yes ]]; then
    echo "Before a blind test, hide the answer keys. See: scripts/testbed/start.sh --help"
  fi
}

# ---------------------------------------------------------------------------

COMMAND="${1:-}"
[[ $# -eq 0 ]] || shift
DATA="" PORT_BASE=30200 MODEL_MODE=normal HISTORY=1 BLIND=1 DEMO=1 REUSE=0
GRID_URL="" MODEL_URL="" MODEL_SCRIPT="" COPY_ID="" PIDS="" KEY_LINE="" HISTORY_KEY_LINE="" READY=0
GROUP_LINE="off, because the copy has no history" APP_ENV=() OFFLINE=--offline

case "$COMMAND" in
  start | stop | status) ;;
  -h | --help | help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

while (($#)); do
  case "$1" in
    --data-dir | --port-base | --model-mode | --model-script | --grid-url | --model-url)
      [[ -n "${2:-}" ]] || refuse "$1 needs a value."
      [[ "$1" == --data-dir || "$COMMAND" == start ]] || refuse "$COMMAND takes no $1."
      case "$1" in
        --data-dir) DATA="$2" ;;
        --port-base) PORT_BASE="$2" ;;
        --model-mode) MODEL_MODE="$2" ;;
        --model-script) MODEL_SCRIPT="$2" ;;
        --grid-url) GRID_URL="$2" ;;
        --model-url) MODEL_URL="$2" ;;
      esac
      shift 2
      ;;
    --no-history | --no-blind | --no-recorded | --reuse | --offline | --no-offline)
      [[ "$COMMAND" == start ]] || refuse "$COMMAND takes no $1."
      case "$1" in
        --no-history) HISTORY=0 ;;
        --no-blind) BLIND=0 ;;
        --no-recorded) DEMO=0 ;;
        --reuse) REUSE=1 ;;
        --offline | --no-offline) OFFLINE="$1" ;;
      esac
      shift
      ;;
    -h | --help) usage; exit 0 ;;
    *) refuse "the option $1 is unknown." ;;
  esac
done

check_programs
"cmd_$COMMAND"
