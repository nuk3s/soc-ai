#!/usr/bin/env bash
# Load check of the backend suite. It uses all the CPUs of the machine.
#
# The script splits the test files into shards and runs all shards at one time.
# Each shard has two CPUs with one busy process, a burner, on each of them. Each
# shard also has its own network namespace, so two shards can use the same port
# and no test reaches a network. The check repeats the whole suite, 3 times by
# default. It finds the tests that pass on an idle machine only.
#
# Usage: scripts/loaded-gate.sh [options] [test files or folders]
#   --repeats N      number of repeats                      (default: 3)
#   --cpus LIST      CPUs to use, such as 0-7 or 2,3,6,7    (default: all)
#   --shards N       number of shards                       (default: one for 2 CPUs)
#   --times FILE     table with the columns "seconds" and "file", to balance the
#                    shards of the first repeat. The check writes such a table
#                    for each repeat and balances the next repeat with it.
#   --shard-limit S  seconds before the check stops a shard (default: 14400)
#   --out DIR        new folder for the logs and results    (default: a new one in /tmp)
#
# Without a file or a folder, the check runs the whole backend suite.
# Exit code: 0 only when no test failed and each collected test has a result.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPEATS=3
CPUS=""
SHARDS=""
TIMES=""
SHARD_LIMIT=14400
OUT=""
TARGETS=()

die() { echo "error: $*" >&2; exit 2; }
usage() { sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"; }

while (($#)); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --repeats|--cpus|--shards|--times|--shard-limit|--out)
      (($# >= 2)) || die "$1 needs a value"
      case "$1" in
        --repeats) REPEATS="$2" ;;
        --cpus) CPUS="$2" ;;
        --shards) SHARDS="$2" ;;
        --times) TIMES="$(realpath -e -- "$2")" ;;
        --shard-limit) SHARD_LIMIT="$2" ;;
        --out) OUT="$2" ;;
      esac
      shift 2 ;;
    -*) die "unknown option $1" ;;
    *) TARGETS+=("$(realpath -e -- "$1")"); shift ;;
  esac
done
for number in "$REPEATS" "$SHARD_LIMIT" "${SHARDS:-1}"; do
  [[ "$number" =~ ^[1-9][0-9]*$ ]] || die "'$number' is not a positive number"
done
((${#TARGETS[@]})) || TARGETS=("$ROOT/tests")
cd "$ROOT"

# One CPU for each line, from the list or from the CPUs that this shell may use.
[[ -n "$CPUS" ]] || CPUS="$(taskset -cp $$ | sed 's/.*: //')"
CPU_LIST=()
IFS=, read -ra parts <<<"$CPUS"
for part in "${parts[@]}"; do
  [[ "$part" =~ ^[0-9]+(-[0-9]+)?$ ]] || die "cannot read the CPU list '$CPUS'"
  for ((cpu = ${part%-*}; cpu <= ${part#*-}; cpu++)); do CPU_LIST+=("$cpu"); done
done
PAIRS=$((${#CPU_LIST[@]} / 2))
((PAIRS >= 1)) || die "the check needs at least 2 CPUs"
SHARDS="${SHARDS:-$PAIRS}"
taskset -c "$CPUS" true || die "cannot use the CPUs $CPUS"
unshare -rn sh -c 'ip link set lo up' ||
  die "cannot make a network namespace; the check needs unprivileged user namespaces"

if [[ -n "$OUT" ]]; then
  mkdir -p -- "$OUT"
  OUT="$(realpath -- "$OUT")"
  [[ -z "$(ls -A -- "$OUT")" ]] || die "the folder $OUT is not empty"
else
  OUT="$(mktemp -d /tmp/loaded-gate.XXXXXX)"
fi

# ---------------------------------------------------------------------------
# Cleanup: stop each burner and each child on every exit path.
# ---------------------------------------------------------------------------
BURNERS=()
declare -A CHILDREN=() # pid of a shard -> its folder

# Stop each process that is still in the network namespace of a shard. A test
# can start a process that leaves the process group of the shard.
sweep() {
  local ns proc
  [[ -s "$1/netns" ]] || return 0
  ns="$(<"$1/netns")"
  for proc in /proc/[0-9]*; do
    if [[ "$(readlink "$proc/ns/net" 2>/dev/null)" == "$ns" ]]; then
      kill -KILL "${proc#/proc/}" 2>/dev/null || true
    fi
  done
  rm -f -- "$1/netns"
}
remove_tmp() {
  chmod -R u+rwX -- "$@" 2>/dev/null || true
  rm -rf -- "$@" || true
}
cleanup() {
  local code=$? pid
  trap - EXIT
  trap '' INT TERM HUP
  for pid in "${BURNERS[@]}"; do kill -KILL "$pid" 2>/dev/null || true; done
  for pid in "${!CHILDREN[@]}"; do
    kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
    sweep "${CHILDREN[$pid]}"
  done
  wait 2>/dev/null || true
  remove_tmp "$OUT"/t[0-9]*
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# Start one command in its own network namespace and process group. The caller
# finds its pid in $!. A background job of a script ignores SIGINT, so `env`
# sets the default again. `setpriv` stops the job when this script dies.
#   launch FOLDER CPUS SECONDS COMMAND...
launch() {
  local folder="$1" cpus="$2" limit="$3"
  shift 3
  # shellcheck disable=SC2016  # the inner shell expands these
  setpriv --pdeathsig TERM taskset -c "$cpus" env --default-signal=INT,QUIT \
    UV_OFFLINE=1 TMPDIR="$TMP" \
    timeout --signal=INT --kill-after=60 "$limit" \
    unshare -rn sh -c 'readlink /proc/self/ns/net >"$0" && ip link set lo up && exec "$@"' \
    "$folder/netns" "$@" </dev/null >"$folder/log" 2>&1 &
}

# The coverage gate applies to a whole suite in one session, so it is off here.
PYTEST_ARGS=(-c "$ROOT/pyproject.toml" "--rootdir=$ROOT" -p no:cacheprovider --no-cov)

# ---------------------------------------------------------------------------
# 1. Collect. This count is what the shards must reach together.
# ---------------------------------------------------------------------------
echo "Results: $OUT"
mkdir -p "$OUT/collect" "$OUT/t0"
TMP="$OUT/t0"
echo "Collect the tests ..."
launch "$OUT/collect" "$CPUS" "$SHARD_LIMIT" uv run --no-sync python scripts/loaded_gate.py \
  collect "$OUT/collected.json" "${PYTEST_ARGS[@]}" "${TARGETS[@]}"
CHILDREN[$!]="$OUT/collect"
collector=$!
code=0
wait "$collector" || code=$?
sweep "$OUT/collect"
unset "CHILDREN[$collector]"
if ((code != 0)); then
  tail -30 "$OUT/collect/log" >&2
  die "the collection failed with exit code $code"
fi

for cpu in "${CPU_LIST[@]:0:PAIRS*2}"; do
  setpriv --pdeathsig KILL taskset -c "$cpu" sh -c 'while :; do :; done' </dev/null >/dev/null 2>&1 &
  BURNERS+=("$!")
done

# ---------------------------------------------------------------------------
# 2. Run all shards of a repeat at one time, then the next repeat.
# ---------------------------------------------------------------------------
for ((repeat = 1; repeat <= REPEATS; repeat++)); do
  base="$OUT/repeat-$repeat"
  mkdir -p "$base"
  uv run --no-sync python scripts/loaded_gate.py plan "$OUT/collected.json" "$base" \
    "$SHARDS" ${TIMES:+"$TIMES"}
  lists=("$base"/files-*.txt)
  echo "Repeat $repeat of $REPEATS: ${#lists[@]} shards on the CPUs $CPUS ..."
  slot=0
  for list in "${lists[@]}"; do
    name="${list##*/files-}"
    folder="$base/shard-${name%.txt}"
    TMP="$OUT/t$repeat-${name%.txt}"
    mkdir -p "$folder" "$TMP"
    pair=$((slot % PAIRS * 2))
    launch "$folder" "${CPU_LIST[pair]},${CPU_LIST[pair + 1]}" "$SHARD_LIMIT" \
      uv run --no-sync pytest "${PYTEST_ARGS[@]}" --basetemp="$TMP/b" \
      --junitxml="$folder/junit.xml" -v -n 2 --dist loadfile "@$list"
    CHILDREN[$!]="$folder"
    slot=$((slot + 1))
  done
  start=$SECONDS
  while ((${#CHILDREN[@]})); do
    code=0
    wait -n -p pid "${!CHILDREN[@]}" || code=$?
    [[ -n "${pid:-}" ]] || continue
    folder="${CHILDREN[$pid]}"
    sweep "$folder"
    unset "CHILDREN[$pid]"
    echo "$code" >"$folder/exit"
    echo "$((SECONDS - start))" >"$folder/seconds"
    echo "  ${folder##*/}: exit code $code after $((SECONDS - start)) s"
  done
  remove_tmp "$OUT"/t[0-9]*
  uv run --no-sync python scripts/loaded_gate.py times "$OUT/collected.json" "$base"
  TIMES="$base/times.tsv"
done

# ---------------------------------------------------------------------------
# 3. Summary. Its exit code is the exit code of the check.
# ---------------------------------------------------------------------------
code=0
uv run --no-sync python scripts/loaded_gate.py summary "$OUT" "$REPEATS" || code=$?
exit "$code"
