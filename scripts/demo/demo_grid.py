"""The fake grid of the interactive public demo.

This program serves the sample data of the public demo on 127.0.0.1. It answers
the Elasticsearch API and the Security Onion API that soc-ai uses. Each private
copy of a visitor has its own view of the grid. The app names the view with the
header ``X-Demo-View`` on each request::

    python scripts/demo/demo_grid.py --port 9200 \\
        --fixtures soc_ai/demo/fixtures.json --history /path/to/history.db

The program needs ``SOC_AI_DEMO``. It has no option for a listen address and no
test control. ``mock_es.py --testbed`` is the grid of a tester, and this program
serves nothing of it: each path that starts with ``/__`` gives 404.

Views
-----
``PUT /demo-view/<token>`` makes a view: 201 for a new one, 409 for a known
token, 400 for a malformed token, 503 at the maximum number of views.
``DELETE /demo-view/<token>`` drops a view: 204, or 410 for an unknown token.
Another method on the path gives 404. No answer lists the views or the writes.

A request with an unknown, dropped, malformed, or repeated header gives 410, and
it makes no view. A late request of an ended copy thus finds nothing.

A request with no header is a request of the reader. It reads the sample data.
The Security Onion API refuses each write of the reader with 403. A write of the
reader to Elasticsearch gets the normal answer, and the grid stores nothing.

A view holds the changed documents, the cases, the audit records and the index
names of its copy. The sample data itself never changes. A write above a limit
of the view gives 429 and stores nothing.

History file
------------
``--history`` names the SQLite file that ``build_history.py`` writes. It holds the
ordinary records of four weeks, which are too many to keep in memory. The grid opens
the file read-only. The file needs the search index of this program. This command adds
it, and a start without it stops with an error::

    python scripts/demo/demo_grid.py --index-history /path/to/history.db

The grid moves the records by whole weeks, so office hours and weekends stay in place
for each start time. It hides each record that is later than now, and each record in a
span in which the sensor of the sample data was silent. New records then appear while
the demo runs. The move is fixed at the start.

The file has these tables. The program writes the last two:

    meta(key, value)                 ``form`` and ``anchor_ms``, among others
    doc(ts, idx, id, body)           one record in each row, in time order
    grid_shape(id, idx, fields, fixed)
                                     the index and the names of the fields of a kind of
                                     record, and the values that all of its records share
    grid_doc(row, ts, shape, src, dst, host)
                                     the row of each record, for the selection

A search first drops each shape that no record can match, so a search for alerts reads
no flow. It then selects the time window and the addresses with SQL. The query engine
of ``mock_es.py`` still decides on each record that stays.

One search at a time reads a large part of the file. Another such search waits, and after
20 seconds it gives 429. The CPU and the memory of the demo thus have a bound.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import sqlite3
import sys
import threading
import urllib.parse
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.demo import mock_es as m  # noqa: E402
from soc_ai.demo import limits  # noqa: E402

HISTORY_FORM = "1"
_DAY_MS = 86_400_000
_WEEK_MS = 7 * _DAY_MS
# The records that the demo still has to show when it starts.
_RUNWAY_MS = 2 * _DAY_MS
# A shape holds the value of each of these fields, so a clause on one of them
# needs no record. Each one has few values.
_FIXED_FIELDS = (
    "tags",
    "event.kind",
    "event.category",
    "event.module",
    "event.dataset",
    "rule.name",
)
_MAX_SHAPES = 2_000  # more shapes than this means that a fixed field has many values
# The columns that hold the value of a field. "*" means that the value of the
# record is no plain text, so each search must read the record.
_COLUMNS = {"source.ip": "g.src", "destination.ip": "g.dst", "host.name": "g.host"}
_LIST = "*"

# A search that reads more history records than this waits for the other such search.
# Two of them never fill the memory together. Each row releases the interpreter lock, so
# eight searches of 0.4 s at the same time took 40 s without the wait.
_FREE_ROWS = 500
# Less than the request timeout of soc-ai (30 s), so no search starts for a client that left.
_WAIT_S = 20.0
_MAX_LIST = 5_000  # the longest list of values in one SQL statement
_MAX_HITS = 10_000  # the default result window of Elasticsearch
_MAX_BODY = 1024 * 1024
# The JSON text of all documents of one view. The limit on their number alone
# permits 32 MB for each view.
VIEW_BYTES = 2 * 1024 * 1024
# The limits of Elasticsearch for the names in a path. VIEW_BYTES does not count them.
_NAME_BYTES = {"index name": 255, "document id": 512}

_VIEW_HEADER = limits.GRID_VIEW_HEADER
_VIEW_PREFIX = limits.GRID_VIEW_PATH.removesuffix("{token}")
_TOKEN = re.compile(limits.GRID_VIEW_TOKEN_PATTERN)


# ---------------------------------------------------------------------------
# The history file
# ---------------------------------------------------------------------------


def _paths(source: dict, prefix: str = "") -> Iterator[str]:
    """Each path at which a query can find something in ``source``."""
    for key, value in source.items():
        yield prefix + key
        if isinstance(value, dict):
            yield from _paths(value, f"{prefix}{key}.")


def _column(source: dict, field: str) -> str | None:
    value = m._get_field(source, field)
    if value is None:
        return None
    return value if isinstance(value, str) else _LIST


def week_shift_ms(anchor_ms: int, now_ms: int) -> int:
    """The move of the records in whole weeks, for a process that starts at ``now_ms``.

    ``anchor_ms`` is the end of the records. The end comes 2 days or more after now.
    """
    return -((anchor_ms - now_ms - _RUNWAY_MS) // _WEEK_MS) * _WEEK_MS


def index_history(path: Path) -> int:
    """Add the search index to a history file. Return the number of records.

    The same file gives the same bytes. A second call replaces the index.
    """
    shapes: dict[tuple[str, str, str], int] = {}
    with contextlib.closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=rw", uri=True)) as db:
        db.executescript(
            """
            BEGIN;
            DROP TABLE IF EXISTS grid_shape;
            DROP TABLE IF EXISTS grid_doc;
            CREATE TABLE grid_shape(id INTEGER PRIMARY KEY, idx TEXT, fields TEXT, fixed TEXT);
            CREATE TABLE grid_doc(row INTEGER PRIMARY KEY, ts INTEGER, shape INTEGER,
                                  src TEXT, dst TEXT, host TEXT);
            """
        )
        for row, ts, idx, body in db.execute("SELECT rowid, ts, idx, body FROM doc ORDER BY rowid"):
            source = json.loads(body)
            fixed = {
                name: value
                for name in _FIXED_FIELDS
                if (value := m._get_field(source, name)) is not None
            }
            fields = json.dumps(sorted(set(_paths(source))))
            shape = (idx, fields, json.dumps(fixed, sort_keys=True))
            number = shapes.setdefault(shape, len(shapes))
            if len(shapes) > _MAX_SHAPES:
                raise ValueError(f"the records have more than {_MAX_SHAPES} shapes")
            columns = [_column(source, field) for field in _COLUMNS]
            db.execute("INSERT INTO grid_doc VALUES(?, ?, ?, ?, ?, ?)", (row, ts, number, *columns))
        db.executemany(
            "INSERT INTO grid_shape VALUES(?, ?, ?, ?)",
            ((number, *shape) for shape, number in shapes.items()),
        )
        db.execute("CREATE INDEX grid_doc_ts ON grid_doc(ts)")
        count: int = db.execute("SELECT count(*) FROM grid_doc").fetchone()[0]
        db.commit()
    return count


class _Shape:
    """The index and the fields of a kind of record, and the values that they share."""

    def __init__(self, idx: str, fields: str, fixed: str) -> None:
        self.idx = idx
        self.fields = frozenset(json.loads(fields))
        # The names here are whole paths, which the query engine finds first.
        self.fixed: dict[str, Any] = json.loads(fixed)
        self._probe = {"_source": self.fixed}
        self._indexed = {"@timestamp", *self.fixed, *_COLUMNS}

    def holds(self, words: set[str]) -> bool:
        """True when the index holds each of these fields, so no body is necessary."""
        return self.fields & words <= self._indexed

    def says(self, clause: Any, now: datetime) -> bool | None:
        """True or False when the clause has this answer for each record, else None."""
        if not isinstance(clause, dict) or not clause:
            return True
        if len(clause) != 1:
            return None
        ((kind, spec),) = clause.items()
        if kind == "bool":
            return self._says_bool(spec, now)
        if kind == "constant_score" and isinstance(spec, dict):
            return self.says(spec.get("filter"), now)
        if kind == "exists":
            field = spec.get("field") if isinstance(spec, dict) else None
        elif kind in ("term", "terms", "match", "match_phrase", "wildcard", "prefix"):
            field = m._field_spec(spec)[0]
        else:
            return None
        if not isinstance(field, str) or field.startswith("_"):
            return None
        if field in self.fields and field not in self.fixed:
            return None
        return m._matches(clause, self._probe, now)

    def _says_bool(self, spec: Any, now: datetime) -> bool | None:
        if not isinstance(spec, dict):
            return True
        must = m._listed(spec.get("must")) + m._listed(spec.get("filter"))
        answers = [self.says(c, now) for c in must]
        for clause in m._listed(spec.get("must_not")):
            answer = self.says(clause, now)
            answers.append(None if answer is None else not answer)
        should = m._listed(spec.get("should"))
        if should:
            need = m._min_should(spec.get("minimum_should_match"), len(should), 0 if must else 1)
            found = [self.says(c, now) for c in should]
            if found.count(True) >= need:
                answers.append(True)
            else:
                answers.append(None if len(found) - found.count(False) >= need else False)
        if False in answers:
            return False
        return None if None in answers else True


def _words(node: Any) -> Iterator[str]:
    """Each word of a request that can name a field."""
    if isinstance(node, str):
        yield node.split("^", 1)[0].removesuffix(".text")
    elif isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _words(value)
    elif isinstance(node, list):
        for value in node:
            yield from _words(value)


class History:
    """The records of the history file, moved by whole weeks."""

    def __init__(self, path: Path, *, silent: Any = None, now: datetime | None = None) -> None:
        self._uri = f"{path.resolve().as_uri()}?mode=ro&immutable=1"
        with contextlib.closing(self._open()) as db:
            meta = dict(db.execute("SELECT key, value FROM meta"))
            if meta.get("form") != HISTORY_FORM:
                raise ValueError(f"its form is {meta.get('form')!r}")
            rows = db.execute("SELECT id, idx, fields, fixed FROM grid_shape")
            self._shapes = {n: _Shape(*row) for n, *row in rows}
            self.count: int = db.execute("SELECT count(*) FROM grid_doc").fetchone()[0]
        self.fields = frozenset().union(*(s.fields for s in self._shapes.values()))
        now_ms = m._dt_ms(now or datetime.now(UTC))
        self.shift_ms = week_shift_ms(int(meta["anchor_ms"]), now_ms)
        # The spans in which the sensor recorded nothing, in the time of the file.
        self._silent = [
            (low - self.shift_ms, high - self.shift_ms) for low, high in m._spans(silent)
        ]
        self._big = threading.Lock()

    def _open(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._uri, uri=True)
        db.execute("PRAGMA query_only = 1")
        db.execute("PRAGMA cache_size = -1000")
        return db

    # -- one record --------------------------------------------------------------

    def _source(self, ts: int, body: str) -> dict:
        source: dict = json.loads(body)
        source["@timestamp"] = m._ms_text(ts + self.shift_ms)
        return source

    def _read_row(self, row: int) -> dict:
        with contextlib.closing(self._open()) as db:
            found = db.execute("SELECT ts, body FROM doc WHERE rowid = ?", (row,)).fetchone()
        return self._source(*found)

    # -- a search ------------------------------------------------------------------

    @contextlib.contextmanager
    def _turn(self) -> Iterator[Callable[[], None]]:
        """The turn of a large search. The call takes it, and the end of the block frees it."""
        held = False

        def take() -> None:
            nonlocal held
            held = self._big.acquire(timeout=_WAIT_S)
            if not held:
                raise m._es_error(
                    429, "demo_grid_busy", "The demo grid is busy with another search. Try again."
                )

        try:
            yield take
        finally:
            if held:
                self._big.release()

    def _where(self, expression: str, query: Any, now: datetime) -> tuple[str, list] | None:
        """The SQL that leaves out records that cannot match. None: no record can match."""
        shapes = [
            n
            for n, shape in self._shapes.items()
            if m._index_hit(expression, shape.idx) and shape.says(query, now) is not False
        ]
        if not shapes:
            return None
        parts = [("g.ts <= ?", [m._dt_ms(now) - self.shift_ms])]
        parts.append((f"g.shape IN ({_marks(shapes)})", shapes))
        parts += [("NOT (g.ts >= ? AND g.ts < ?)", [*span]) for span in self._silent]
        narrow = self._narrow(query, now)
        return _join(" AND ", parts if narrow is None else [*parts, narrow])

    def _narrow(self, clause: Any, now: datetime) -> tuple[str, list] | None:
        """The SQL form of a clause, or None. It can keep too much and never too little."""
        if not isinstance(clause, dict) or len(clause) != 1:
            return None
        ((kind, spec),) = clause.items()
        if not isinstance(spec, dict):
            return None
        if kind == "bool":
            must = m._listed(spec.get("must")) + m._listed(spec.get("filter"))
            parts = [part for c in must if (part := self._narrow(c, now)) is not None]
            should = m._listed(spec.get("should"))
            if should and m._min_should(
                spec.get("minimum_should_match"), len(should), 0 if must else 1
            ):
                either = [self._narrow(c, now) for c in should]
                known = [part for part in either if part is not None]
                if len(known) == len(either):
                    parts.append(_join(" OR ", known))
            return _join(" AND ", parts) if parts else None
        if kind == "ids":
            return _one_of("d.id", spec.get("values"), str)
        if kind == "range":
            return self._narrow_time(spec, now)
        if kind not in ("term", "terms"):
            return None
        field, wanted = m._field_spec(spec)
        if isinstance(wanted, dict):
            if wanted.get("case_insensitive"):
                return None
            wanted = wanted.get("value")
        wanted = wanted if kind == "terms" else [wanted]
        if field == "_id":
            return _one_of("d.id", wanted, str)
        column = _COLUMNS.get(field or "")
        if column is None or not isinstance(wanted, list):
            return None
        if any("/" in m._norm(value) for value in wanted):  # a network
            return None
        return _one_of(column, [*wanted, _LIST], m._norm)

    def _narrow_time(self, spec: dict, now: datetime) -> tuple[str, list] | None:
        field, bounds = m._field_spec(spec)
        if field != "@timestamp" or not isinstance(bounds, dict):
            return None
        zone = m._zone(bounds.get("time_zone"))
        parts = []
        for op, bound in m._range_ops(bounds):
            if isinstance(bound, (dict, list, bool)):
                continue
            limit = m._bound_ms(bound, m._dt_ms(now), op in ("gt", "lte"), zone)
            if limit is not None:
                sign = ">=" if op in ("gt", "gte") else "<="
                parts.append((f"g.ts {sign} ?", [int(limit) - self.shift_ms]))
        return _join(" AND ", parts) if parts else None

    def _rows(
        self,
        expression: str,
        query: Any,
        now: datetime,
        take_turn: Callable[[], None],
        needed: set[str] | None = None,
    ) -> Iterator[tuple[int, dict]]:
        """The row number and the hit of each record that matches the query.

        With ``needed``, a record whose needed fields are all in the index comes from
        the index, with no parse of its body. Without it, each record is whole.
        """
        where = self._where(expression, query, now)
        if where is None:
            return
        light: list[int] = []
        if needed is not None:
            words = {*needed, *_words(query)}
            light = [n for n, shape in self._shapes.items() if shape.holds(words)]
        columns = list(_COLUMNS.values())
        plain = " AND ".join(f"{column} IS NOT '{_LIST}'" for column in columns)
        body_sql = f"CASE WHEN g.shape IN ({_marks(light)}) AND {plain} THEN NULL ELSE d.body END"
        with contextlib.closing(self._open()) as db:
            sql = (
                f"SELECT g.row, g.ts, g.shape, d.id, {body_sql}, {', '.join(columns)} "
                "FROM grid_doc g JOIN doc d ON d.rowid = g.row "
                f"WHERE {where[0]} ORDER BY g.ts, g.row"
            )
            rows = db.execute(sql, [*light, *where[1]])
            for read, (row, ts, number, doc_id, body, *values) in enumerate(rows):
                if read == _FREE_ROWS:
                    take_turn()
                shape = self._shapes[number]
                if body is None:
                    source = {**shape.fixed, "@timestamp": m._ms_text(ts + self.shift_ms)}
                    source |= {f: v for f, v in zip(_COLUMNS, values, strict=True) if v is not None}
                else:
                    source = self._source(ts, body)
                hit = {"_index": shape.idx, "_id": doc_id, "_source": source}
                if m._matches(query, hit, now):
                    yield row, hit

    def whole(self, expression: str, query: Any, now: datetime) -> Iterator[dict]:
        """The whole records that match the query."""
        with self._turn() as take_turn:
            for _, hit in self._rows(expression, query, now, take_turn):
                yield hit

    @contextlib.contextmanager
    def search(
        self, expression: str, body: dict, left_out: frozenset[tuple[str, str]]
    ) -> Iterator[Iterable[dict]]:
        """The records that match a search. Read them inside the ``with`` block.

        A record holds only the fields that the search can need, because a window
        of three weeks holds more records than the memory of the demo permits.
        """
        now = datetime.now(UTC)
        needed = {"@timestamp", "event.acknowledged", "event.escalated"}
        for part in ("aggs", "aggregations", "sort"):
            needed.update(_words(body.get(part)))
        needed &= self.fields
        same: dict[Any, Any] = {}  # one object for each equal text

        def lean(take_turn: Callable[[], None]) -> Iterator[dict]:
            for row, hit in self._rows(expression, body.get("query"), now, take_turn, needed):
                if m._doc_key(hit) in left_out:
                    continue
                source = {}
                for field in needed:
                    value = m._get_field(hit["_source"], field)
                    if value is not None:
                        source[field] = (
                            same.setdefault(value, value) if isinstance(value, str) else value
                        )
                hit["_source"] = source
                hit["_row"] = row
                hit["_read"] = self._read_row
                yield hit

        # The turn ends with the block, because the caller holds the records until then.
        with self._turn() as take_turn, contextlib.closing(lean(take_turn)) as records:
            yield records


def _marks(values: list) -> str:
    return ",".join("?" * len(values))


def _join(word: str, parts: list[tuple[str, list]]) -> tuple[str, list]:
    return f"({word.join(sql for sql, _ in parts)})", [v for _, values in parts for v in values]


def _one_of(column: str, wanted: Any, text: Any) -> tuple[str, list] | None:
    """``column IN (...)``, or None when the list is no list or is too long for SQLite."""
    if not isinstance(wanted, list) or len(wanted) > _MAX_LIST:
        return None
    return f"{column} IN ({_marks(wanted)})", [text(value) for value in wanted]


# ---------------------------------------------------------------------------
# The views
# ---------------------------------------------------------------------------


class Sample:
    """The sample data that all views share. No request changes it."""

    def __init__(self, grid: m.FixtureGrid, history: Path | None = None) -> None:
        self.grid = m.testbed_grid(grid)
        self.terms = m.TermIndex(self.grid.docs)
        self.keys = frozenset(m._doc_key(doc) for doc in self.grid.docs)
        self.history = (
            None if history is None else History(history, silent=self.grid.traffic.get("silent"))
        )


class SampleMemory(m.GridMemory):
    """A grid memory that also reads the history file."""

    def __init__(self, sample: Sample) -> None:
        super().__init__(sample.grid, sample.terms)
        self._sample = sample

    def _changed_history(self) -> dict[tuple[str, str], dict]:
        """The records of the history file that a write of this view changed."""
        with self._lock:
            return {k: doc for k, doc in self._changed.items() if k not in self._sample.keys}

    def docs_of(self, expression: str, query: Any = None) -> list[dict]:
        docs = super().docs_of(expression, query)
        if m._is_memory_only(expression):
            return docs
        changed = self._changed_history()
        return docs + [doc for (idx, _), doc in changed.items() if m._index_hit(expression, idx)]

    def _more(
        self, expression: str, body: dict
    ) -> contextlib.AbstractContextManager[Iterable[dict]]:
        history = self._sample.history
        if history is None or m._is_memory_only(expression):
            return contextlib.nullcontext(())
        return history.search(expression, body, frozenset(self._changed_history()))

    def _by_id(self, index: str, doc_id: str) -> list[dict]:
        query = {"term": {"_id": doc_id}}
        found = self.docs_of(index, query)
        if not found and self._sample.history is not None:
            found = list(self._sample.history.whole(index, query, datetime.now(UTC)))
        return found

    def _events(self, window: tuple[int, int], fields: dict[str, Any]) -> Iterable[dict]:
        yield from super()._events(window, fields)
        changed = self._changed_history()
        yield from changed.values()
        if self._sample.history is None:
            return
        span = {"gte": window[0], "lte": window[1]}
        clauses: list[dict] = [{"range": {"@timestamp": span}}]
        for name, value in fields.items():
            clauses.append({"term": {"_id" if name == "soc_id" else name: value}})
        query = {"bool": {"filter": clauses}}
        for doc in self._sample.history.whole("", query, datetime.now(UTC)):
            if m._doc_key(doc) not in changed:
                yield doc

    def search(self, expression: str, body: dict) -> dict:
        size = min(m._int(body.get("size"), 10), _MAX_HITS)
        return super().search(expression, {**body, "size": size})


def _at_limit(what: str) -> m.Refused:
    return m._es_error(429, "demo_view_limit", f"The copy of the demo is at its limit of {what}.")


def _check_name(what: str, name: str) -> None:
    limit = _NAME_BYTES[what]
    if len(name.encode()) > limit:
        reason = f"The {what} is longer than {limit} bytes."
        raise m._es_error(400, "illegal_argument_exception", reason)


class View(SampleMemory):
    """The grid as one private copy sees it, with the limits of a copy."""

    def __init__(self, sample: Sample) -> None:
        super().__init__(sample)
        self._sizes: dict[tuple[str, str], int] = {}
        self._bytes = 0

    def _soc_matches(self, body: dict, fields: Any) -> list[dict]:
        """The events of a query. A query that names more than a view can hold is refused."""
        found = []
        for doc in self._matching(body, fields):
            found.append(doc)
            if len(found) > limits.GRID_VIEW_DOCUMENTS:
                raise _at_limit(f"{limits.GRID_VIEW_DOCUMENTS:,} documents")
        return found

    def _admit(self, sizes: dict[tuple[str, str], int], indices: int = 0) -> None:
        """Count the documents and the new index names of a write, or refuse it whole."""
        if any(size > limits.GRID_VIEW_DOCUMENT_BYTES for size in sizes.values()):
            raise _at_limit(f"{limits.GRID_VIEW_DOCUMENT_BYTES // 1024} KB for one document")
        self._reserve(indices + sum(key not in self._sizes for key in sizes))
        total = self._bytes + sum(size - self._sizes.get(key, 0) for key, size in sizes.items())
        if total > VIEW_BYTES:
            raise _at_limit(f"{VIEW_BYTES // 1024} KB")
        self._sizes.update(sizes)
        self._bytes = total

    def _forget(self, key: tuple[str, str]) -> None:
        self._bytes -= self._sizes.pop(key, 0)

    def _reserve(self, documents: int) -> None:
        held = len(self._sizes) + len(self._indices)
        if held + documents > limits.GRID_VIEW_DOCUMENTS:
            raise _at_limit(f"{limits.GRID_VIEW_DOCUMENTS:,} documents")

    def _change(self, docs: list[dict]) -> None:
        self._admit({m._doc_key(doc): _size(doc["_source"]) for doc in docs})
        super()._change(docs)

    def _store(self, index: str, sources: dict[str, dict]) -> None:
        _check_name("index name", index)
        for doc_id in sources:
            _check_name("document id", doc_id)
        sizes = {(index, doc_id): _size(source) for doc_id, source in sources.items()}
        self._admit(sizes, indices=index not in self._indices)
        super()._store(index, sources)

    def create_case(self, route: str, body: dict) -> dict:
        with self._lock:
            cases = sum(
                name == m.CASE_INDEX and doc["_source"]["so_kind"] == "case"
                for (name, _), doc in self._docs.items()
            )
            if cases >= limits.GRID_VIEW_CASES:
                raise _at_limit(f"{limits.GRID_VIEW_CASES} cases")
            return super().create_case(route, body)

    def create_index(self, route: str, index: str, body: dict) -> dict:
        _check_name("index name", index)
        with self._lock:
            self._reserve(index not in self._indices)
            return super().create_index(route, index, body)

    def delete(self, route: str, index: str, doc_id: str) -> dict:
        with self._lock:
            answer = super().delete(route, index, doc_id)
            self._forget((index, doc_id))
        return answer

    def delete_by_query(self, route: str, expression: str, body: dict) -> dict:
        with self._lock:
            answer = super().delete_by_query(route, expression, body)
            for key in [k for k in self._sizes if k not in self._docs and k not in self._changed]:
                self._forget(key)
        return answer


class Reader(SampleMemory):
    """The grid of each visitor with no copy. It stores nothing."""

    def create_index(self, route: str, index: str, body: dict) -> dict:
        return {"acknowledged": True, "shards_acknowledged": True, "index": index}

    def index_doc(
        self, route: str, index: str, doc_id: str | None, source: dict, *, create: bool
    ) -> dict:
        return m._doc_answer(index, doc_id or m._new_id(), "created")

    def delete(self, route: str, index: str, doc_id: str) -> dict:
        return m._doc_answer(index, doc_id, "deleted")

    def delete_by_query(self, route: str, expression: str, body: dict) -> dict:
        return {"took": 1, "timed_out": False, "deleted": 0, "failures": []}


def _size(source: Any) -> int:
    return len(json.dumps(source).encode())


# ---------------------------------------------------------------------------
# The server
# ---------------------------------------------------------------------------


class DemoGrid(ThreadingHTTPServer):
    """The grid with its reader and its views. It listens on 127.0.0.1 only."""

    daemon_threads = True

    def __init__(self, port: int, sample: Sample) -> None:
        super().__init__((m.LOOPBACK, port), DemoHandler)
        self.sample = sample
        self.reader = Reader(sample)
        self.views: dict[str, View] = {}
        self.lock = threading.Lock()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A client went away. The log of the demo holds no text of a request."""


class DemoHandler(m.MemoryHandler):
    """The handler of the demo grid. It has no control route."""

    server_version = "DemoGrid/1.0"
    timeout = 60
    server: DemoGrid

    def _degrade(self, path: str) -> bool:
        return False

    def _read_body(self) -> dict:
        """The body. Each request reads it first, or the close resets the connection."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= _MAX_BODY:
            self.close_connection = True
            raise m.Refused(413, "The request body is too large.")
        return super()._body()

    def _body(self) -> dict:
        return self._request_body

    def _memory(self) -> SampleMemory:
        """The view that the header names, or the reader when there is no header."""
        named = self.headers.get_all(_VIEW_HEADER)
        if named is None:
            return self.server.reader
        with self.server.lock:
            view = self.server.views.get(named[0]) if len(named) == 1 else None
        if view is None:
            raise m.Refused(410, "The view does not exist.")
        return view

    def _route(self) -> None:
        raw, _, query = self.path.partition("?")
        path = "/" + urllib.parse.unquote(raw).lstrip("/")
        try:
            self._request_body = self._read_body()
            if path.startswith("/__"):
                raise m.Refused(404, "Not found.")
            memory = self._memory()
            if path.startswith(_VIEW_PREFIX):
                self._view_route(path.removeprefix(_VIEW_PREFIX))
            elif self.command not in ("GET", "HEAD", "POST", "PUT", "DELETE"):
                raise m.Refused(404, "Not found.")
            elif self.command == "HEAD":
                self._send_head(200 if self._has_index(memory, path) else 404)
            elif path == "/v1/models":
                self._send(m.MODELS)
            else:
                self._answer(memory, path, query)
        except m.Refused as refused:
            self._send_refused(refused)
        except (OSError, TimeoutError):
            self.close_connection = True
        except Exception:
            # A malformed query. The answer and the log hold no part of it.
            error = m._es_error(500, "demo_grid_error", "The demo grid cannot answer this request.")
            self._send_refused(error)

    def _send_refused(self, refused: m.Refused) -> None:
        if self.command == "HEAD":
            self._send_head(refused.status)
        else:
            super()._send_refused(refused)

    def _view_route(self, token: str) -> None:
        views, lock = self.server.views, self.server.lock
        if self.command == "PUT":
            if _TOKEN.fullmatch(token) is None:
                raise m.Refused(400, "The name of the view is malformed.")
            with lock:
                if token in views:
                    raise m.Refused(409, "The view exists.")
                if len(views) >= limits.MAX_COPIES:
                    raise m.Refused(503, "The grid has no free view.")
                views[token] = View(self.server.sample)
            self._send_raw(b"", "text/plain", 201)
        elif self.command == "DELETE":
            with lock:
                gone = views.pop(token, None)
            if gone is None:
                raise m.Refused(410, "The view does not exist.")
            self._send_head(204)
        else:
            raise m.Refused(404, "Not found.")

    def _soc_api(self, memory: m.GridMemory, path: str, params: dict, body: dict) -> None:
        if self.command != "GET" and isinstance(memory, Reader):
            raise m.Refused(403, "The grid accepts no write without a view.")
        super()._soc_api(memory, path, params, body)

    do_HEAD = do_PATCH = do_OPTIONS = m.Handler.do_GET


def main() -> None:
    parser = argparse.ArgumentParser(
        description="The fake grid of the interactive public demo. It needs SOC_AI_DEMO.",
        allow_abbrev=False,
    )
    parser.add_argument("--port", type=int, default=9200, help="listen port (default 9200)")
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=None,
        metavar="FILE",
        help="the sample data. The demo passes soc_ai/demo/fixtures.json.",
    )
    parser.add_argument(
        "--history",
        type=Path,
        default=None,
        metavar="FILE",
        help="the history file. A file that this program cannot read stops the start.",
    )
    parser.add_argument(
        "--index-history",
        type=Path,
        default=None,
        metavar="FILE",
        help="add the search index to a new history file, and exit.",
    )
    args = parser.parse_args()
    if args.index_history is not None:
        print(f"demo grid: indexed {index_history(args.index_history)} record(s).")
        return
    if not m.demo_flag_on():
        parser.error("this grid serves the public demo only, and SOC_AI_DEMO is off.")
    if args.fixtures is None:
        parser.error("--fixtures is necessary.")
    m.REMEMBERS = True
    try:
        sample = Sample(m.load_fixture(args.fixtures), args.history)
    except (sqlite3.Error, KeyError, ValueError) as error:
        parser.error(f"the history file {args.history} is not usable: {error}")
    server = DemoGrid(args.port, sample)
    records = sample.history.count if sample.history else 0
    print(
        f"demo grid: {len(sample.grid.docs)} document(s) of the sample data and "
        f"{records} record(s) of the history file, "
        f"on http://{m.LOOPBACK}:{server.server_address[1]}",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
