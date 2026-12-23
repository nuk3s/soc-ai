"""A stand-in for Security Onion's ``so-elasticsearch-query``, for script tests.

``so-elasticsearch-query PATH [curl args]`` sends one request to the local
Elasticsearch and prints the answer body. This fake answers from a JSON state
file (``FAKE_ES_STATE``) instead, changes that file the way the grid would,
and appends each request to ``FAKE_ES_LOG`` as one JSON line. Like curl with
``-s``, it exits 0 and prints an error body on an Elasticsearch error.

It covers the requests ``scripts/consolidate-audit-indices.sh`` sends: the
index listing, cluster settings, index create and delete, ``_reindex`` with
``op_type=create``, ``_refresh``, ``_count``, a scrolled ``_search``, a
``_search`` by id across several indices, and ``_mget``. A one-node shard
limit applies to every index create: an index holds one shard, and an open
index counts against ``cluster.max_shards_per_node``.

Faults, in the state under ``faults``:

- ``reindex_drop_last``: index names whose last record the copy loses.
- ``write_during_merge``: index names that take one more record during the copy.
"""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatch
from typing import Any

_LIMIT_KEY = "cluster.max_shards_per_node"


def _error(kind: str, reason: str, status: int) -> dict[str, Any]:
    return {
        "error": {"root_cause": [{"type": kind, "reason": reason}], "type": kind, "reason": reason},
        "status": status,
    }


def _limit(state: dict[str, Any]) -> int:
    settings = state["settings"]
    for scope in ("transient", "persistent"):
        if _LIMIT_KEY in settings.get(scope, {}):
            return int(settings[scope][_LIMIT_KEY])
    return int(settings.get("defaults", {}).get(_LIMIT_KEY, "1000"))


def _create(state: dict[str, Any], name: str, body: Any) -> dict[str, Any] | None:
    """Create an index, or answer the error the grid sends. None on success."""
    indices = state["indices"]
    if name in indices:
        return _error("resource_already_exists_exception", f"index [{name}] already exists", 400)
    used = sum(1 for index in indices.values() if index.get("status", "open") == "open")
    limit = _limit(state)
    if used + 1 > limit:
        reason = (
            "Validation Failed: 1: this action would add [1] shards, but this cluster "
            f"currently has [{used}]/[{limit}] maximum normal shards open;"
        )
        return _error("validation_exception", reason, 400)
    indices[name] = {"status": "open", "docs": {}, "created_with": body}
    return None


def _when(value: str) -> datetime:
    match = re.fullmatch(r"now-(\d+)m", value)
    if match:
        return datetime.now(UTC) - timedelta(minutes=int(match.group(1)))
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _matches(source: dict[str, Any], query: Any) -> bool:
    if not isinstance(query, dict) or "range" not in query:
        return True
    ((field, bounds),) = query["range"].items()
    have = source.get(field)
    if not isinstance(have, str):
        return False
    at = _when(have)
    return all(op != "gte" or at >= _when(bound) for op, bound in bounds.items())


def _listing(state: dict[str, Any], pattern: str) -> list[dict[str, Any]]:
    return [
        {
            "index": name,
            "status": "open" if index.get("status", "open") == "open" else "close",
            "docs.count": str(len(index["docs"])) if index.get("status") != "close" else None,
        }
        for name, index in sorted(state["indices"].items())
        if fnmatch(name, pattern)
    ]


def _cluster_settings(
    state: dict[str, Any], method: str, params: dict[str, str], body: Any
) -> dict[str, Any]:
    settings = state["settings"]
    if method == "PUT":
        for scope in ("persistent", "transient"):
            for key, value in (body or {}).get(scope, {}).items():
                if value is None:
                    settings.setdefault(scope, {}).pop(key, None)
                else:
                    settings.setdefault(scope, {})[key] = str(value)
    answer = {
        "persistent": settings.get("persistent", {}),
        "transient": settings.get("transient", {}),
    }
    if method == "PUT":
        answer["acknowledged"] = True
    elif params.get("include_defaults") == "true":
        answer["defaults"] = settings.get("defaults", {})
    return answer


def _reindex(state: dict[str, Any], body: Any) -> dict[str, Any]:
    indices: dict[str, Any] = state["indices"]
    faults: dict[str, list[str]] = state.get("faults", {})
    source = body["source"]["index"]
    dest = body["dest"]["index"]
    if source not in indices:
        return _error("index_not_found_exception", f"no such index [{source}]", 404)
    if dest not in indices:
        refused = _create(state, dest, None)
        if refused is not None:
            return refused
    ids = sorted(indices[source]["docs"])
    if source in faults.get("reindex_drop_last", []):
        ids = ids[:-1]
    created = conflicts = 0
    for doc_id in ids:
        if doc_id in indices[dest]["docs"]:
            conflicts += 1
            continue
        indices[dest]["docs"][doc_id] = dict(indices[source]["docs"][doc_id])
        created += 1
    if source in faults.get("write_during_merge", []):
        indices[source]["docs"]["late-write"] = {
            "kind": "tool_call",
            "timestamp": "2026-05-30T23:59:59+00:00",
        }
    return {
        "took": 1,
        "timed_out": False,
        "total": len(indices[source]["docs"]),
        "created": created,
        "version_conflicts": conflicts,
        "failures": [],
    }


def _scroll(state: dict[str, Any], method: str, body: Any) -> dict[str, Any]:
    scroll_id = body.get("scroll_id")
    if method == "DELETE":
        state["scrolls"].pop(scroll_id, None)
        return {"succeeded": True, "num_freed": 1}
    scroll = state["scrolls"].get(scroll_id)
    if scroll is None:
        return _error("search_context_missing_exception", "no context", 404)
    return _page(state, scroll_id, scroll)


def _mget(name: str, docs: dict[str, Any], params: dict[str, str], body: Any) -> dict[str, Any]:
    fields = params.get("_source_includes", "").split(",")
    return {
        "docs": [
            {
                "_index": name,
                "_id": doc_id,
                "found": True,
                "_source": {f: docs[doc_id][f] for f in fields if f in docs[doc_id]},
            }
            if doc_id in docs
            else {"_index": name, "_id": doc_id, "found": False}
            for doc_id in body["ids"]
        ]
    }


def _open_scroll(state: dict[str, Any], name: str, body: Any) -> dict[str, Any]:
    state["next_scroll"] = state.get("next_scroll", 0) + 1
    scroll_id = f"scroll-{state['next_scroll']}"
    scroll = {
        "index": name,
        "ids": sorted(state["indices"][name]["docs"]),
        "pos": 0,
        "size": int(body.get("size", 10)),
        "fields": body.get("_source", []),
    }
    state["scrolls"][scroll_id] = scroll
    return _page(state, scroll_id, scroll)


def _search_ids(state: dict[str, Any], names: str, body: Any) -> dict[str, Any]:
    """A search by id across the comma-separated indices of the path."""
    query = (body or {}).get("query") or {}
    wanted = set(query.get("ids", {}).get("values", []))
    fields = body.get("_source", [])
    hits: list[dict[str, Any]] = []
    for name in names.split(","):
        if name not in state["indices"]:
            return _error("index_not_found_exception", f"no such index [{name}]", 404)
        docs = state["indices"][name]["docs"]
        hits.extend(
            {
                "_index": name,
                "_id": doc_id,
                "_source": {f: docs[doc_id][f] for f in fields if f in docs[doc_id]},
            }
            for doc_id in sorted(docs)
            if doc_id in wanted
        )
    size = int(body.get("size", 10))
    return {"hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits[:size]}}


def _on_index(
    state: dict[str, Any], method: str, route: str, params: dict[str, str], body: Any
) -> Any:
    indices: dict[str, Any] = state["indices"]
    name, _, action = route.partition("/")
    if action == "_search" and "scroll" not in params:
        return _search_ids(state, name, body)
    if action == "" and method == "PUT":
        return _create(state, name, body) or {
            "acknowledged": True,
            "shards_acknowledged": True,
            "index": name,
        }
    if name not in indices:
        return _error("index_not_found_exception", f"no such index [{name}]", 404)
    docs: dict[str, Any] = indices[name]["docs"]
    if action == "" and method == "DELETE":
        del indices[name]
        return {"acknowledged": True}
    if action == "_count":
        query = (body or {}).get("query")
        return {"count": sum(1 for d in docs.values() if _matches(d, query))}
    if action == "_refresh":
        return {"_shards": {"total": 1, "successful": 1, "failed": 0}}
    if action == "_mget":
        return _mget(name, docs, params, body)
    if action == "_search" and "scroll" in params:
        return _open_scroll(state, name, body)
    return _error("fake_unsupported", f"{method} {route}", 400)


def _answer(state: dict[str, Any], method: str, path: str, body: Any) -> Any:
    route, _, query_string = path.partition("?")
    params = dict(p.split("=", 1) for p in query_string.split("&") if "=" in p)
    if route.startswith("_cat/indices/"):
        return _listing(state, route.removeprefix("_cat/indices/"))
    if route == "_cluster/settings":
        return _cluster_settings(state, method, params, body)
    if route == "_reindex":
        return _reindex(state, body)
    if route == "_search/scroll":
        return _scroll(state, method, body)
    return _on_index(state, method, route, params, body)


def _page(state: dict[str, Any], scroll_id: str, scroll: dict[str, Any]) -> dict[str, Any]:
    docs = state["indices"][scroll["index"]]["docs"]
    chunk = scroll["ids"][scroll["pos"] : scroll["pos"] + scroll["size"]]
    scroll["pos"] += len(chunk)
    hits = [
        {
            "_index": scroll["index"],
            "_id": doc_id,
            "_source": {f: docs[doc_id][f] for f in scroll["fields"] if f in docs[doc_id]},
        }
        for doc_id in chunk
        if doc_id in docs
    ]
    return {"_scroll_id": scroll_id, "hits": {"total": {"value": len(docs)}, "hits": hits}}


def main(argv: list[str]) -> int:
    path = argv[1]
    method = "GET"
    body: Any = None
    rest = argv[2:]
    while rest:
        flag = rest.pop(0)
        if flag == "-X":
            method = rest.pop(0)
        elif flag == "-d":
            body = json.loads(rest.pop(0))
    state_path = os.environ["FAKE_ES_STATE"]
    with open(state_path, encoding="utf-8") as handle:
        state = json.load(handle)
    state.setdefault("scrolls", {})
    answer = _answer(state, method, path, body)
    with open(state_path, "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    with open(os.environ["FAKE_ES_LOG"], "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"method": method, "path": path, "body": body}) + "\n")
    print(json.dumps(answer))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
