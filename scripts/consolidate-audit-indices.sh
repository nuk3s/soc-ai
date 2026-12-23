#!/usr/bin/env bash
# consolidate-audit-indices.sh: merge soc-ai's daily audit indices into
# monthly ones, so that the audit trail stops using one grid shard per day.
#
# The usage text is in usage() below. It is a here-document, so --help prints
# it also when the script runs through standard input ('bash -s'), where "$0"
# is "bash" and names no file.

set -euo pipefail

ES_QUERY="${ES_QUERY:-so-elasticsearch-query}"
ALIAS="${AUDIT_INDEX_ALIAS:-soc-ai-audit}"
RECENT_MINUTES="${RECENT_MINUTES:-15}"
PAGE_SIZE="${PAGE_SIZE:-1000}"
READ_SIZE="${READ_SIZE:-10000}"
APPLY=0
RAISE_LIMIT=""

usage() {
    cat <<'USAGE'
consolidate-audit-indices.sh: merge soc-ai's daily audit indices into
monthly ones, so that the audit trail stops using one grid shard per day.

soc-ai before 2026-12 wrote one audit index for each UTC day
(soc-ai-audit-YYYY.MM.DD), and nothing removed them. Each index holds a
shard. A one-node grid refuses every new index at cluster.max_shards_per_node
(1000 by default). soc-ai now writes one index for each UTC month
(soc-ai-audit-YYYY.MM). This script moves the records of each daily index
into the index of its month, and deletes the daily index after it proves
the copy.

For each daily index, oldest first:
  1. Create the monthly index when it does not exist, with 1 shard, 0
     replicas and the mapping that soc-ai sends when it creates the index.
  2. Look up each id of the daily index in the monthly index. When the
     monthly index holds one of the ids with other content, keep the daily
     index and copy nothing from it. Two chain epochs in one month share
     ids, and a partial copy would put records twice in the trail.
  3. Copy the daily index into it with _reindex and op_type create. Every
     record keeps its document id. A record that is already there stays as
     it is.
  4. Refresh the monthly index.
  5. Compare each record. The monthly index must hold every id of the daily
     index, with the same hash, seq, timestamp, type and session.
  6. Delete the daily index only when every record matches and the count of
     the daily index did not change during the merge.

The dry run makes the same checks, and names each daily index that the
merge keeps for a clash of ids. It reads each index of a month once and
compares the ids in memory.

Each run first states the work: the daily indices, the records and the
read pages. It also states the count of requests and the time that one
request took, so the operator can estimate the time of the run.

The script never deletes a monthly index, and never deletes an index whose
name is not exactly <alias>-YYYY.MM.DD. It leaves a daily index alone when
that index took a record in the last RECENT_MINUTES minutes, because soc-ai
can write to the newest audit index when the grid has no free shard.

The default is a dry run that prints the plan. --apply does the work. The
script is safe to stop and to run again.

Run on the Security Onion manager node as root. The script uses
so-elasticsearch-query, which authenticates against the local Elasticsearch
with /opt/so/conf/elasticsearch/curl.config (root-only).

Usage:
  ssh <admin>@<so-manager> 'sudo bash -s' < scripts/consolidate-audit-indices.sh
  ssh <admin>@<so-manager> 'sudo bash -s -- --apply' < scripts/consolidate-audit-indices.sh
  sudo bash consolidate-audit-indices.sh --apply --raise-limit 1050

Options:
  --apply            Do the work. Without it, the script prints the plan only.
  --raise-limit N    Set cluster.max_shards_per_node to N for the merge. The
                     script restores the earlier value when it exits.
  --alias NAME       The audit index alias. The default is soc-ai-audit.
  -h, --help         Print this text.

Environment:
  ES_QUERY           The command that sends one request to Elasticsearch.
                     The default is so-elasticsearch-query.
  RECENT_MINUTES     The age in minutes of a record that keeps its daily
                     index for a later run. The default is 15.
  PAGE_SIZE          The ids in one lookup of the comparison. The ids go in
                     the request text, so keep it small. The default is 1000.
  READ_SIZE          The records in one page of a read of an index. The
                     default is 10000, the most that Elasticsearch gives.
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply) APPLY=1 ;;
        --raise-limit)
            [[ $# -ge 2 ]] || { echo "ERROR: --raise-limit needs a number." >&2; exit 2; }
            RAISE_LIMIT="$2"
            shift ;;
        --alias)
            [[ $# -ge 2 ]] || { echo "ERROR: --alias needs a name." >&2; exit 2; }
            ALIAS="$2"
            shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

if [[ ! "$ALIAS" =~ ^[a-z0-9][a-z0-9._-]*$ ]]; then
    echo "ERROR: the alias '$ALIAS' is not a valid index name." >&2
    exit 2
fi
if [[ ! "$RECENT_MINUTES" =~ ^[0-9]+$ || ! "$PAGE_SIZE" =~ ^[1-9][0-9]*$ ]]; then
    echo "ERROR: RECENT_MINUTES and PAGE_SIZE must be whole numbers." >&2
    exit 2
fi
if [[ ! "$READ_SIZE" =~ ^[1-9][0-9]*$ ]] || (( READ_SIZE > 10000 )); then
    echo "ERROR: READ_SIZE must be a whole number from 1 to 10000." >&2
    exit 2
fi
if [[ -n "$RAISE_LIMIT" ]]; then
    if [[ ! "$RAISE_LIMIT" =~ ^[1-9][0-9]*$ ]]; then
        echo "ERROR: --raise-limit needs a whole number, for example 1050." >&2
        exit 2
    fi
    if [[ "$APPLY" -ne 1 ]]; then
        echo "ERROR: --raise-limit changes the cluster. Use it with --apply." >&2
        exit 2
    fi
fi

if ! command -v "$ES_QUERY" >/dev/null 2>&1; then
    echo "ERROR: $ES_QUERY is not on PATH. Run the script on the SO manager node." >&2
    exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is not on PATH." >&2
    exit 2
fi
if [[ "$ES_QUERY" == "so-elasticsearch-query" && "$EUID" -ne 0 ]]; then
    echo "ERROR: run as root. so-elasticsearch-query needs the root-only curl.config." >&2
    exit 2
fi

# One request from bash. Standard input is closed: under 'bash -s' it holds
# the rest of this script.
es() {
    "$ES_QUERY" "$@" </dev/null
}

# True when the answer in $1 is a JSON object with "acknowledged": true.
acknowledged() {
    ANSWER="$1" python3 -c '
import json, os, sys
try:
    answer = json.loads(os.environ["ANSWER"])
except ValueError:
    sys.exit(1)
sys.exit(0 if isinstance(answer, dict) and answer.get("acknowledged") is True else 1)
'
}

LIMIT_SCOPE=""
LIMIT_EARLIER=""

# The EXIT trap calls this after --raise-limit changed the cluster.
# shellcheck disable=SC2329
restore_limit() {
    [[ -n "$LIMIT_SCOPE" ]] || return 0
    local body resp
    body="{\"${LIMIT_SCOPE}\":{\"cluster.max_shards_per_node\":${LIMIT_EARLIER}}}"
    LIMIT_SCOPE=""
    resp=$(es _cluster/settings -X PUT -d "$body" 2>&1 || true)
    if acknowledged "$resp"; then
        if [[ "$LIMIT_EARLIER" == "null" ]]; then
            echo "Restored cluster.max_shards_per_node to the default value."
        else
            echo "Restored cluster.max_shards_per_node to ${LIMIT_EARLIER}."
        fi
    else
        echo "ERROR: the script could not restore cluster.max_shards_per_node." >&2
        echo "Response: $resp" >&2
        echo "Run this command to restore it:" >&2
        echo "  sudo so-elasticsearch-query _cluster/settings -X PUT -d '$body'" >&2
    fi
}

if [[ -n "$RAISE_LIMIT" ]]; then
    SETTINGS=$(es "_cluster/settings?include_defaults=true&flat_settings=true")
    # Prints the scope to change, the earlier value as JSON, and the limit in force.
    read -r LIMIT_SCOPE_FOUND LIMIT_EARLIER_FOUND LIMIT_NOW < <(
        SETTINGS="$SETTINGS" python3 -c '
import json, os
key = "cluster.max_shards_per_node"
s = json.loads(os.environ["SETTINGS"])
for scope in ("transient", "persistent"):
    if key in (s.get(scope) or {}):
        value = s[scope][key]
        print(scope, json.dumps(value), value)
        break
else:
    print("persistent", "null", (s.get("defaults") or {}).get(key, "1000"))
'
    ) || true
    if [[ -z "${LIMIT_SCOPE_FOUND:-}" || ! "${LIMIT_NOW:-}" =~ ^[0-9]+$ ]]; then
        echo "ERROR: the script cannot read cluster.max_shards_per_node from the grid." >&2
        exit 1
    fi
    if [[ "$RAISE_LIMIT" -le "$LIMIT_NOW" ]]; then
        echo "ERROR: the limit is ${LIMIT_NOW} now. --raise-limit must be higher." >&2
        exit 2
    fi
    LIMIT_SCOPE="$LIMIT_SCOPE_FOUND"
    LIMIT_EARLIER="$LIMIT_EARLIER_FOUND"
    trap restore_limit EXIT
    trap 'exit 130' INT TERM
    RESP=$(es _cluster/settings -X PUT \
        -d "{\"${LIMIT_SCOPE}\":{\"cluster.max_shards_per_node\":${RAISE_LIMIT}}}" || true)
    if ! acknowledged "$RESP"; then
        LIMIT_SCOPE=""
        echo "ERROR: the grid did not accept the new limit. Response: $RESP" >&2
        exit 1
    fi
    echo "Raised cluster.max_shards_per_node from ${LIMIT_NOW} to ${RAISE_LIMIT} for the merge."
fi

STATUS=0
ES_QUERY="$ES_QUERY" ALIAS="$ALIAS" APPLY="$APPLY" RAISED="$RAISE_LIMIT" \
RECENT_MINUTES="$RECENT_MINUTES" PAGE_SIZE="$PAGE_SIZE" READ_SIZE="$READ_SIZE" \
python3 - <<'PY' || STATUS=$?
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import time
from datetime import date

ES_QUERY = os.environ["ES_QUERY"]
ALIAS = os.environ["ALIAS"]
APPLY = os.environ["APPLY"] == "1"
RAISED = os.environ["RAISED"]
RECENT_MINUTES = int(os.environ["RECENT_MINUTES"])
PAGE_SIZE = int(os.environ["PAGE_SIZE"])
READ_SIZE = int(os.environ["READ_SIZE"])

DAILY = re.compile(re.escape(ALIAS) + r"-(\d{4})\.(\d{2})\.(\d{2})")
MONTHLY = re.compile(re.escape(ALIAS) + r"-(\d{4})\.(\d{2})")
SHARD_LIMIT = re.compile(
    r"would add \[\d+\] (?:total )?shards, but this cluster currently has "
    r"\[\d+\]/\[\d+\] maximum (?:[a-z]+ )?shards open",
    re.IGNORECASE,
)
# The fields that identify a record. The hash covers the whole record, and a
# record from before the hash chain still has its time, type and session.
FIELDS = ["hash", "prev_hash", "seq", "timestamp", "kind", "session_id"]
# The settings and the mapping of the monthly index that soc-ai creates
# (soc_ai/audit/logger.py, _AUDIT_INDEX_SETTINGS and _AUDIT_INDEX_MAPPINGS).
# soc-ai uses an index that exists as it is, so an index that this script
# creates must have the same mapping. The test of this script fails when the
# two differ.
TEXT = {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}
MONTHLY_BODY = {
    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
    "mappings": {
        "date_detection": False,
        "properties": {
            "timestamp": {"type": "date"},
            "seq": {"type": "long"},
            "hash": TEXT,
            "prev_hash": TEXT,
            "kind": TEXT,
            "session_id": TEXT,
            "payload": {"type": "flattened", "ignore_above": 8191},
        },
    },
}


class EsError(Exception):
    def __init__(self, method, path, answer):
        self.answer = answer
        super().__init__(f"{method} {path}: {json.dumps(answer)[:600]}")


def es(path, method="GET", body=None):
    cmd = [ES_QUERY, path]
    if method != "GET":
        cmd += ["-X", method]
    if body is not None:
        cmd += ["-d", json.dumps(body, separators=(",", ":"))]
    proc = subprocess.run(
        cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise EsError(method, path, {"exit": proc.returncode, "stderr": proc.stderr.strip()})
    try:
        answer = json.loads(proc.stdout)
    except ValueError:
        raise EsError(method, path, {"not_json": proc.stdout.strip()[:300]}) from None
    if isinstance(answer, dict) and "error" in answer:
        raise EsError(method, path, answer)
    return answer


def valid_day(match, with_day):
    try:
        year, month = int(match.group(1)), int(match.group(2))
        date(year, month, int(match.group(3)) if with_day else 1)
    except ValueError:
        return False
    return True


def count(index, query=None):
    body = {"query": query} if query is not None else None
    answer = es(f"{index}/_count", "POST" if body else "GET", body)
    return int(answer["count"])


def recent(index):
    query = {"range": {"timestamp": {"gte": f"now-{RECENT_MINUTES}m"}}}
    return RECENT_MINUTES > 0 and count(index, query) > 0


def project(source):
    return {field: source.get(field) for field in FIELDS}


def pages(index):
    """The records of an index, one read page of hits at a time.

    The request text of a read holds no id, so a page can hold READ_SIZE
    records. A lookup by id puts the ids in the request text, so the callers
    split a page into lookups of PAGE_SIZE ids (see lookups).
    """
    answer = es(
        f"{index}/_search?scroll=5m",
        "POST",
        {"size": READ_SIZE, "sort": ["_doc"], "_source": FIELDS, "query": {"match_all": {}}},
    )
    scroll_id = answer.get("_scroll_id")
    try:
        while True:
            hits = answer.get("hits", {}).get("hits", [])
            if not hits:
                break
            yield hits
            if not scroll_id:
                break
            answer = es("_search/scroll", "POST", {"scroll": "5m", "scroll_id": scroll_id})
            scroll_id = answer.get("_scroll_id", scroll_id)
    finally:
        if scroll_id:
            try:
                es("_search/scroll", "DELETE", {"scroll_id": scroll_id})
            except EsError:
                pass


def lookups(index):
    """The records of an index, in groups of at most PAGE_SIZE hits."""
    for page in pages(index):
        for start in range(0, len(page), PAGE_SIZE):
            yield page[start : start + PAGE_SIZE]


def digest(source):
    """A short fingerprint of the fields that identify a record."""
    text = json.dumps(project(source), sort_keys=True, separators=(",", ":"))
    return hashlib.blake2b(text.encode("utf-8"), digest_size=16).digest()


def fingerprints(index):
    """Each id of an index, with the fingerprint of its record: one read of the index."""
    held = {}
    for page in pages(index):
        for hit in page:
            held[hit["_id"]] = digest(hit.get("_source") or {})
    return held


def compare(daily, monthly):
    """Every record of the daily index, looked up in the monthly index by id."""
    scanned = matched = 0
    missing, differ = [], []
    for hits in lookups(daily):
        ids = [hit["_id"] for hit in hits]
        found = es(
            f"{monthly}/_mget?_source_includes=" + ",".join(FIELDS),
            "POST",
            {"ids": ids},
        )
        by_id = {doc["_id"]: doc for doc in found.get("docs", [])}
        for hit in hits:
            scanned += 1
            doc = by_id.get(hit["_id"])
            if not doc or not doc.get("found"):
                missing.append(hit["_id"])
            elif project(doc.get("_source") or {}) != project(hit.get("_source") or {}):
                differ.append(hit["_id"])
            else:
                matched += 1
    return scanned, matched, missing, differ


class Unproven(Exception):
    """One answer could not carry every match of a page, so no clash check holds."""


def clashes(daily, targets):
    """The ids of the daily index that a target index holds with other content.

    Two chain epochs in one month share ids, because the id is seq-N. A copy
    with op_type create keeps the record that is there first, so a daily index
    with such an id can never merge. The check runs BEFORE the copy, because a
    copy of the other records of that index would then exist twice under
    <alias>-*, and the chain check reads each copy. A record with the same id
    and the same fields is a copy from an earlier run, and no clash.
    """
    found = []
    if not targets:
        return found
    for hits in lookups(daily):
        mine = {hit["_id"]: project(hit.get("_source") or {}) for hit in hits}
        size = min(10000, len(mine) * len(targets))
        answer = es(
            ",".join(targets) + "/_search",
            "POST",
            {
                "size": size,
                "track_total_hits": True,
                "_source": FIELDS,
                "query": {"ids": {"values": sorted(mine)}},
            },
        )
        block = answer.get("hits", {})
        hits_found = block.get("hits", [])
        total = block.get("total", {})
        total = total.get("value", 0) if isinstance(total, dict) else int(total or 0)
        if total > len(hits_found):
            raise Unproven(daily)
        for hit in hits_found:
            if project(hit.get("_source") or {}) != mine.get(hit["_id"]):
                found.append(hit["_id"])
    return sorted(set(found))


def limit_advice():
    try:
        settings = es("_cluster/settings?include_defaults=true&flat_settings=true")
    except EsError:
        settings = {}
    key = "cluster.max_shards_per_node"
    scope, earlier, now = "persistent", "null", "1000"
    for name in ("transient", "persistent"):
        if key in (settings.get(name) or {}):
            scope, earlier, now = name, json.dumps(settings[name][key]), settings[name][key]
            break
    else:
        now = (settings.get("defaults") or {}).get(key, "1000")
    # Other index creations of the grid use the raised limit too, and they
    # can take the free shards first, so the advice leaves a margin.
    try:
        higher = int(now) + 50
    except ValueError:
        higher = 1050
    print(f"The cluster limit {key} is {now} now.")
    print("Raise the limit for the merge with this command:")
    print(f"  sudo so-elasticsearch-query _cluster/settings -X PUT -d "
          f"'{{\"{scope}\":{{\"{key}\":{higher}}}}}'")
    print("Run the merge again. Then restore the limit with this command:")
    print(f"  sudo so-elasticsearch-query _cluster/settings -X PUT -d "
          f"'{{\"{scope}\":{{\"{key}\":{earlier}}}}}'")
    print(f"Or run this script with --apply --raise-limit {higher}. "
          "The script then restores the limit when it exits.")


def read_pages(docs):
    """The read pages of an index with *docs* records."""
    return max(1, math.ceil(docs / READ_SIZE))


def read_requests(docs):
    """The requests of one read: its pages, the empty page at the end, the clear."""
    return read_pages(docs) + 2


def duration(requests, took, bound):
    """The time of *requests* requests of *took* seconds each, after *bound*."""
    seconds = requests * took
    if seconds < 60:
        return "less than a minute"
    minutes = math.ceil(seconds / 60)
    return f"{bound} {minutes} minute" if minutes == 1 else f"{bound} {minutes} minutes"


def estimate(dailies, monthlies, monthly_docs, took):
    """State the work and the time of the run before it starts.

    Production, 2026-12-12: 184 daily indices and 2.6 million records. The
    time of one request is the time of the listing, the first request.
    """
    days = [docs for month in dailies.values() for _name, docs in month]
    print(
        f"The work: {len(days)} daily indices in {len(dailies)} months, "
        f"with {sum(days)} records."
    )
    print(
        f"One read of each daily index takes {sum(read_pages(d) for d in days)} pages "
        f"of {READ_SIZE} records."
    )
    if APPLY:
        # For each day: the recent check of the plan, two refreshes and two
        # counts before the copy, the clash check, the copy, a refresh, the
        # comparison, a refresh, a count and the delete. The clash check and
        # the comparison each read the day once and send one lookup for each
        # PAGE_SIZE records.
        requests = sum(
            10 + 2 * read_requests(d) + 2 * math.ceil(d / PAGE_SIZE) for d in days
        ) + sum(1 for month in dailies if month not in monthlies)
        print(
            f"One request took {took:.1f} s. The merge sends at least {requests} requests, "
            f"so it takes {duration(requests, took, 'at least')}. Each copy adds time for "
            "its records."
        )
        return
    # For each day: the recent check and one read. For each month with an
    # open monthly index: one read of that index.
    requests = sum(1 + read_requests(d) for d in days) + sum(
        read_requests(monthly_docs.get(month, 0))
        for month in dailies
        if monthlies.get(month) == "open"
    )
    print(
        f"One request took {took:.1f} s. The dry run sends about {requests} requests, "
        f"so it takes {duration(requests, took, 'about')}."
    )


def main():
    started = time.monotonic()
    listing = es(f"_cat/indices/{ALIAS}-*?format=json&h=index,status,docs.count&expand_wildcards=all")
    took = time.monotonic() - started
    dailies, monthlies, closed, monthly_docs = {}, {}, [], {}
    for row in listing if isinstance(listing, list) else []:
        name = row.get("index", "")
        status = row.get("status", "open")
        match = DAILY.fullmatch(name)
        if match and valid_day(match, True):
            if status != "open":
                closed.append(name)
                continue
            month = f"{ALIAS}-{match.group(1)}.{match.group(2)}"
            dailies.setdefault(month, []).append((name, int(row.get("docs.count") or 0)))
            continue
        match = MONTHLY.fullmatch(name)
        if match and valid_day(match, False):
            monthlies[name] = status
            monthly_docs[name] = int(row.get("docs.count") or 0)

    total = sum(len(v) for v in dailies.values())
    print(f"Audit indices of {ALIAS}: {total} daily, {len(monthlies)} monthly.")
    for name in closed:
        print(f"Skipped: {name} is closed. Open it to merge it.")
    if not dailies:
        print("There is no daily audit index to merge.")
        return 0

    to_create = [m for m in dailies if m not in monthlies]
    print(f"The merge frees {total - len(to_create)} shards.")
    estimate(dailies, monthlies, monthly_docs, took)
    for month in sorted(dailies):
        state = (
            "The monthly index exists."
            if month in monthlies
            else "The script creates the monthly index."
        )
        print(f"Month {month}: daily indices {len(dailies[month])}. {state}")
        # The records that the monthly index holds when the merge reaches the
        # next day: the records of the monthly index, and of each earlier
        # day that merges. One read of each index gives each id with a
        # fingerprint of its record, and the ids are compared in memory. The
        # dry run searched every earlier day again for each day, so its calls
        # grew with the square of the days of a month (range, 2026-12-12).
        # The plan then names the clashes that --apply meets. Under --apply
        # the merge makes this check itself, before each copy.
        held = {}
        if not APPLY and monthlies.get(month) == "open":
            held = fingerprints(month)
        for name, docs in sorted(dailies[month]):
            note, ids = "", []
            if recent(name):
                note = (
                    f" It took a record in the last {RECENT_MINUTES} minutes,"
                    " so the merge leaves it for a later run."
                )
            elif not APPLY:
                mine = fingerprints(name)
                ids = sorted(i for i, mark in mine.items() if held.get(i, mark) != mark)
                if ids:
                    note = (
                        f" The month holds {len(ids)} of its ids with other content,"
                        " so the merge keeps it."
                    )
                else:
                    held.update(mine)
            print(f"  {name}  {docs} records.{note}")
            for doc_id in ids[:5]:
                print(f"    Look at the record with the id {doc_id}.")

    if not APPLY:
        print("This is a dry run. Nothing changed. Run the script again with --apply to merge.")
        return 0

    deleted = kept = later = 0
    for month in sorted(dailies):
        if monthlies.get(month, "open") != "open":
            print(f"Skipped: the monthly index {month} is closed. Open it to merge into it.")
            kept += len(dailies[month])
            continue
        if month not in monthlies:
            try:
                es(month, "PUT", MONTHLY_BODY)
            except EsError as exc:
                if "resource_already_exists_exception" in str(exc):
                    pass  # soc-ai created it since the listing
                elif SHARD_LIMIT.search(str(exc)):
                    print(f"STOP: the grid has no free shard to create the index {month}.")
                    if RAISED:
                        print(f"The raised limit of {RAISED} is full too. Use a higher number.")
                    else:
                        limit_advice()
                    print(f"Indices deleted before the stop: {deleted}.")
                    return 3
                else:
                    raise
            else:
                print(f"Created the index {month}.")
            monthlies[month] = "open"
        for name, _docs in sorted(dailies[month]):
            if not DAILY.fullmatch(name):
                raise SystemExit(f"refusing to touch {name}")
            # A search sees a record after the next refresh. soc-ai can
            # write to the newest daily index in the shard-limit fallback,
            # so each read of the daily index follows a refresh of it.
            es(f"{name}/_refresh", "POST")
            if recent(name):
                print(
                    f"Kept: {name} took a record in the last {RECENT_MINUTES} minutes. "
                    "soc-ai can still write to it. Run the script again later."
                )
                later += 1
                continue
            before = count(name)
            es(f"{month}/_refresh", "POST")
            try:
                ids = clashes(name, [month])
            except Unproven:
                print(f"Kept: the script cannot compare the ids of {name} with {month}.")
                kept += 1
                continue
            if ids:
                print(
                    f"Kept: {name}. The index {month} holds {len(ids)} of its ids "
                    "with other content. The script copies nothing from it."
                )
                for doc_id in ids[:5]:
                    print(f"  Look at the record with the id {doc_id}.")
                kept += 1
                continue
            result = es(
                "_reindex?wait_for_completion=true",
                "POST",
                {
                    "conflicts": "proceed",
                    "source": {"index": name},
                    "dest": {"index": month, "op_type": "create"},
                },
            )
            failures = result.get("failures") or []
            if failures or result.get("timed_out"):
                print(
                    f"Kept: the copy of {name} into {month} failed. "
                    f"First failure: {json.dumps(failures[:1])[:400]}"
                )
                kept += 1
                continue
            es(f"{month}/_refresh", "POST")
            scanned, matched, missing, differ = compare(name, month)
            es(f"{name}/_refresh", "POST")
            after = count(name)
            if missing or differ or not (matched == scanned == before == after):
                print(
                    f"Kept: {name} holds {before} records, and {matched} of them match "
                    f"in {month}. Missing: {len(missing)}. Different: {len(differ)}. "
                    f"Count after the copy: {after}."
                )
                for doc_id in (missing + differ)[:5]:
                    print(f"  Look at the record with the id {doc_id}.")
                kept += 1
                continue
            answer = es(name, "DELETE")
            if not answer.get("acknowledged"):
                print(f"Kept: the grid did not acknowledge the delete of {name}.")
                kept += 1
                continue
            deleted += 1
            print(
                f"Merged {name} into {month}: {before} records. "
                f"New copies: {result.get('created', 0)}. "
                f"Copies already there: {result.get('version_conflicts', 0)}."
            )

    print(f"Done. Deleted {deleted} daily indices. Kept {kept}. Left for a later run: {later}.")
    return 1 if kept else 0


try:
    sys.exit(main())
except EsError as exc:
    print(f"ERROR: the grid refused a request. {exc}", file=sys.stderr)
    sys.exit(1)
PY

exit "$STATUS"
