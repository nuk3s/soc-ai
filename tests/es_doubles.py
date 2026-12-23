"""Shared Elasticsearch behaviour for the test doubles.

:func:`composite_page` answers one page of a composite aggregation, for every
double that answers an estate-wide read.

The audit logger claims each seq by creating a document at a deterministic
``_id`` (``soc_ai.audit.logger._doc_id``) with ``op_type=create``, and reads
back the run of ids around a refused claim with a realtime multi-get. A double
that ignores either one is not modelling the grid the code is written against
— it would accept a duplicate the real cluster refuses — so the pieces live
here once and every double composes them.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Mapping, Sequence
from fnmatch import fnmatch
from typing import Any

from elastic_transport import ApiResponseMeta, HttpHeaders
from elasticsearch import AuthorizationException, BadRequestError, ConflictError


def _meta(status: int) -> ApiResponseMeta:
    return ApiResponseMeta(
        status=status,
        http_version="1.1",
        headers=HttpHeaders({}),
        duration=0.0,
        node=None,  # type: ignore[arg-type]
    )


def conflict_error() -> ConflictError:
    """The exception elasticsearch-py raises for a create on an existing ``_id``.

    The real class, not a stand-in: recognising the grid's version conflict is
    the mechanism under test, and a bespoke exception would let that
    recognition rot the moment the client changes shape.
    """
    return ConflictError(
        "version_conflict_engine_exception",
        meta=_meta(409),
        body={"error": {"type": "version_conflict_engine_exception"}},
    )


# The refusal a one-node grid at its shard limit sends when a write would
# auto-create a new index. Copied from production, 2026-12-12: the grid held
# 1000 of 1000 shards and every new daily audit index was refused with it.
SHARD_LIMIT_REASON = (
    "Validation Failed: 1: this action would add [1] shards, but this cluster currently "
    "has [1000]/[1000] maximum normal shards open; for more information, see "
    "https://www.elastic.co/guide/en/elasticsearch/reference/8.18/size-your-shards.html"
    "#troubleshooting-max-shards-open;"
)


def shard_limit_error(reason: str = SHARD_LIMIT_REASON) -> BadRequestError:
    """The exception elasticsearch-py raises when the grid has no shard for a new index."""
    return BadRequestError(
        "validation_exception",
        meta=_meta(400),
        body={
            "error": {
                "root_cause": [{"type": "validation_exception", "reason": reason}],
                "type": "validation_exception",
                "reason": reason,
            },
            "status": 400,
        },
    )


class CreateSemantics:
    """Per-(index, ``_id``) store with create-refusal and realtime multi-get."""

    def __init__(self) -> None:
        self.by_id: dict[tuple[str, str], dict[str, Any]] = {}

    def claim(
        self,
        index: str,
        doc_id: str | None,
        op_type: str | None,
        body: dict[str, Any],
    ) -> None:
        """Record the document, refusing a create at an id that already exists."""
        if doc_id is None:
            return
        key = (index, doc_id)
        if op_type == "create" and key in self.by_id:
            raise conflict_error()
        self.by_id[key] = dict(body)

    def mget(self, index: str, ids: list[str]) -> dict[str, Any]:
        """A realtime multi-get response over this store."""
        docs: list[dict[str, Any]] = []
        for doc_id in ids:
            key = (index, doc_id)
            if key in self.by_id:
                docs.append({"_id": doc_id, "found": True, "_source": dict(self.by_id[key])})
            else:
                docs.append({"_id": doc_id, "found": False})
        return {"docs": docs}


# The default ``dynamic_date_formats`` of Elasticsearch 8 are
# ``strict_date_optional_time`` and ``yyyy/MM/dd HH:mm:ss Z||yyyy/MM/dd Z``.
# These patterns follow what a real 8.17.4 grid detected (2026-12-12): a year
# of 4 digits with an optional minus, then an optional valid month and day,
# then an optional ``T`` and time; or ``yyyy/MM/dd``.
_ES_OPTIONAL_TIME = re.compile(
    r"-?\d{4}(?:-(?:0[1-9]|1[0-2])(?:-\d{2})?)?"
    r"(?:T(?:\d{2}(?::\d{2}(?::\d{2}(?:[.,]\d{1,9})?)?)?(?:Z|[+-]\d{2}(?::?\d{2})?)?)?)?"
)
_ES_SLASH_DATE = re.compile(r"\d{4}/\d{2}/\d{2}")
_ES_NUMBER = re.compile(r"[+-]?\d+")

# Measured on a real Elasticsearch 8.17.4 grid, 2026-12-12: the first value of
# a new field, and the type that dynamic mapping gave the field.
ES_DETECTED_AS_DATE = (
    "2026-12-13",
    "2026-12",
    "-2026-12-13",
    "2026T10:00:00",
    "2026T10",
    "2026-12-13T",
    "2026-12-13T10:00:00Z",
    "2026/12/13",
    "0001-01",
)
ES_NOT_DETECTED = (
    "4096",
    "2026",
    "-4096",
    "20261213",
    "+2026-12-13",
    "12026-12-13",
    " 2026-12-13",
    '"2026-12-13"',
    "2026-13",
    "2026-12-1",
    "2026-12-13 10:00",
    "2026-12-13x",
    "2026-12-13t10:00:00",
    "2026/12/13 Z",
    "2001:db8::1",
    "backdoor",
)


# The longest term Lucene indexes, in bytes.
_LUCENE_MAX_TERM_BYTES = 32766


def es_detects_date(text: str) -> bool:
    """True when Elasticsearch dynamic mapping maps a new string field as ``date``.

    A bare number such as ``4096`` is never detected. The model agrees with
    each value of :data:`ES_DETECTED_AS_DATE` and :data:`ES_NOT_DETECTED`,
    which a real grid answered.
    """
    if _ES_NUMBER.fullmatch(text):
        return False
    return bool(_ES_OPTIONAL_TIME.fullmatch(text) or _ES_SLASH_DATE.fullmatch(text))


def _bad_request(error_type: str, reason: str) -> BadRequestError:
    return BadRequestError(
        error_type,
        meta=_meta(400),
        body={"error": {"type": error_type, "reason": reason}},
    )


class _MappingIndices:
    """The ``indices`` namespace of :class:`DynamicMappingES`."""

    def __init__(self, grid: DynamicMappingES) -> None:
        self._grid = grid
        self.resolve_calls = 0

    async def put_index_template(
        self, *, name: str, index_patterns: list[str], template: dict[str, Any]
    ) -> None:
        if not self._grid.template_allowed:
            # The documented audit grant holds no template privilege.
            raise AuthorizationException(
                "security_exception",
                meta=_meta(403),
                body={"error": {"type": "security_exception"}},
            )
        self._grid.templates[name] = (list(index_patterns), dict(template))

    async def create(
        self,
        *,
        index: str,
        mappings: dict[str, Any] | None = None,
        settings: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        grid = self._grid
        grid.create_calls.append(index)
        if grid.outage is not None:
            raise grid.outage
        if grid.create_failure is not None:
            raise grid.create_failure
        # The grid checks the name before the shard limit, as Elasticsearch does.
        if index in grid.store:
            raise _bad_request(
                "resource_already_exists_exception", f"index [{index}] already exists"
            )
        grid.take_shard()
        grid.make_index(index, mappings, settings)
        return {"acknowledged": True, "index": index}

    async def resolve_index(self, *, name: str, **_kw: Any) -> dict[str, Any]:
        self.resolve_calls += 1
        grid = self._grid
        if grid.outage is not None:
            raise grid.outage
        entries = [
            {"name": index, "attributes": ["closed" if index in grid.closed else "open"]}
            for index in sorted(grid.store)
            if fnmatch(index, name)
        ]
        return {"indices": entries, "aliases": [], "data_streams": []}


class DynamicMappingES:
    """An audit grid double that maps fields and counts shards the way Elasticsearch 8 does.

    Mapping: a write to an index that does not exist creates it from the
    matching template, else with dynamic mapping. Dynamic mapping fixes the
    type of a new field from its first value, with date detection on unless
    the index mapping turns it off. A later value that does not fit the type
    makes the write fail with ``document_parsing_exception``, as on the grid.
    A field mapped ``flattened`` takes any object.

    Shards: with ``free_shards`` set, each new index takes one shard, by an
    explicit create or by the first write. With none free, the grid refuses
    the new index with the production shard-limit refusal. ``None`` means no
    limit.

    Chain: ``store`` holds each index as ``{_id: document}``. ``index``
    honours ``op_type=create`` at the deterministic ``_id``, and ``mget`` is
    the realtime multi-get, so the audit logger runs its real chain code.
    ``search`` serves the chain-head read. It models the can-match phase of
    Elasticsearch 8.17 for a primary field sort: with two or more shards, a
    shard whose ``exists`` query cannot match (the field is not mapped there)
    is skipped, and one shard is still queried when all of them are skipped.
    A queried shard that sorts on a field it does not map fails with "No
    mapping found", unless the sort names an ``unmapped_type``. One failed
    shard of several is a partial answer (HTTP 200, ``_shards.failed``), and
    a read where no shard answered raises, as on the grid.

    Test hooks: ``closed`` indices list as closed in ``resolve_index`` (the
    search still reads them, as the double of the audit lane did),
    ``hidden_from_search`` ids model the refresh window (``mget`` still sees
    them), ``failed_shards`` fail every search, ``hang_writes_to`` makes the
    next write to that index land with no answer, and ``outage`` makes every
    request raise.
    """

    def __init__(self, *, template_allowed: bool = False, free_shards: int | None = None) -> None:
        self.template_allowed = template_allowed
        self.templates: dict[str, tuple[list[str], dict[str, Any]]] = {}
        self.store: dict[str, dict[str, dict[str, Any]]] = {}
        # index -> {"date_detection": bool, "fields": {path: type}}
        self.mappings: dict[str, dict[str, Any]] = {}
        self.index_settings: dict[str, dict[str, Any]] = {}
        self.docs: list[dict[str, Any]] = []
        self.refused: list[str] = []
        self.create_calls: list[str] = []
        self.index_calls: list[str] = []
        self.searches: list[dict[str, Any]] = []
        self.create_failure: BaseException | None = None
        # Raised by every request while set: a grid that does not answer.
        self.outage: BaseException | None = None
        self.free_shards = free_shards
        self.closed: set[str] = set()
        self.hidden_from_search: set[tuple[str, str]] = set()
        self.failed_shards: set[str] = set()
        self.hang_writes_to: str | None = None
        self.indices = _MappingIndices(self)

    def take_shard(self) -> None:
        """Take the shard of a new index, or refuse it at the shard limit."""
        if self.free_shards is None:
            return
        if self.free_shards <= 0:
            raise shard_limit_error()
        self.free_shards -= 1

    def make_index(
        self,
        index: str,
        mappings: Mapping[str, Any] | None = None,
        settings: Mapping[str, Any] | None = None,
    ) -> None:
        """Create *index*: the matching template first, then the request on top.

        This takes no shard, so a test can seed a full grid with it.
        """
        merged: dict[str, Any] = {"date_detection": True, "fields": {}, "ignore_above": {}}
        merged_settings: dict[str, Any] = {}
        layers: list[tuple[Mapping[str, Any] | None, Mapping[str, Any] | None]] = []
        for patterns, template in self.templates.values():
            if any(fnmatch(index, p) for p in patterns):
                layers.append((template.get("mappings"), template.get("settings")))
        layers.append((mappings, settings))
        for layer_mappings, layer_settings in layers:
            if layer_mappings:
                if "date_detection" in layer_mappings:
                    merged["date_detection"] = bool(layer_mappings["date_detection"])
                for name, spec in (layer_mappings.get("properties") or {}).items():
                    merged["fields"][name] = spec["type"]
                    if "ignore_above" in spec:
                        merged["ignore_above"][name] = int(spec["ignore_above"])
            if layer_settings:
                merged_settings.update(layer_settings)
        self.mappings[index] = merged
        self.index_settings[index] = merged_settings
        self.store.setdefault(index, {})

    def seed(self, index: str, records: list[dict[str, Any]]) -> None:
        """Put *records* in *index* at their ``seq-<n>`` ids, as earlier writes left them.

        The records go through the mapping like any write, so a seeded index
        maps ``seq`` as an earlier dynamic write did.
        """
        if index not in self.store:
            self.make_index(index)
        for record in records:
            self._check(index, "", record)
            self.store[index][f"seq-{record['seq']}"] = dict(record)

    def _mapping(self, index: str) -> dict[str, Any]:
        # A test can put an index straight into ``store``: it has the mapping
        # of an index that no write has touched.
        return self.mappings.setdefault(
            index, {"date_detection": True, "fields": {}, "ignore_above": {}}
        )

    def maps(self, index: str, field: str) -> bool:
        """True when *index* has a mapping for *field*."""
        return field in self._mapping(index)["fields"]

    @staticmethod
    def _check_flattened(field: str, path: str, value: Any, ignore_above: int | None) -> None:
        """A ``flattened`` field indexes each leaf as one keyword term.

        Lucene refuses a term above 32766 bytes, so the grid refuses the whole
        document. A dynamic string field does not hit this, because its
        ``keyword`` sub-field has ``ignore_above: 256``. A leaf longer than the
        ``ignore_above`` of the field, counted in characters, is not indexed,
        and the document lands whole. Measured on Elasticsearch 8.17.4,
        2026-12-12: a leaf of 40000 bytes was refused with
        ``document_parsing_exception``, and landed under ``ignore_above: 8191``.
        """
        if isinstance(value, Mapping):
            for key, inner in value.items():
                DynamicMappingES._check_flattened(field, f"{path}.{key}", inner, ignore_above)
        elif isinstance(value, list):
            for inner in value:
                DynamicMappingES._check_flattened(field, path, inner, ignore_above)
        elif isinstance(value, str):
            if ignore_above is not None and len(value) > ignore_above:
                return
            if len(value.encode()) > _LUCENE_MAX_TERM_BYTES:
                raise _bad_request(
                    "document_parsing_exception",
                    f"failed to parse field [{field}] of type [flattened]: "
                    f'Document contains at least one immense term in field="{path}"',
                )

    def _check(self, index: str, prefix: str, obj: Mapping[str, Any]) -> None:
        mapping = self._mapping(index)
        fields: dict[str, str] = mapping["fields"]
        for key, value in obj.items():
            path = f"{prefix}{key}"
            declared = fields.get(path)
            if declared == "flattened":
                limit = mapping["ignore_above"].get(path)
                self._check_flattened(path, path, value, limit)
                continue
            if value is None:
                continue
            if isinstance(value, Mapping):
                if declared not in (None, "object"):
                    raise _bad_request(
                        "document_parsing_exception",
                        f"object mapping for [{path}] tried to parse a field as object, "
                        f"but found a concrete value of type [{declared}]",
                    )
                fields[path] = "object"
                self._check(index, f"{path}.", value)
                continue
            if declared is None:
                fields[path] = self._dynamic_type(value, date_detection=mapping["date_detection"])
            elif not self._fits(declared, value):
                raise _bad_request(
                    "document_parsing_exception",
                    f"failed to parse field [{path}] of type [{declared}]. "
                    f"Preview of field's value: '{value}'",
                )

    @staticmethod
    def _dynamic_type(value: Any, *, date_detection: bool) -> str:
        if isinstance(value, bool):
            return "boolean"
        if isinstance(value, int):
            return "long"
        if isinstance(value, float):
            return "float"
        if isinstance(value, list):
            return "keyword"
        if date_detection and isinstance(value, str) and es_detects_date(value):
            return "date"
        return "keyword"

    @staticmethod
    def _fits(declared: str, value: Any) -> bool:
        if declared == "object":
            return False
        if declared == "date":
            return isinstance(value, int) or (
                isinstance(value, str)
                and (value.isdigit() or bool(_ES_OPTIONAL_TIME.fullmatch(value)))
            )
        if declared == "boolean":
            return isinstance(value, bool) or value in ("true", "false")
        if declared == "long":
            return (isinstance(value, int) and not isinstance(value, bool)) or (
                isinstance(value, str) and value.lstrip("-").isdigit()
            )
        if declared == "float":
            if isinstance(value, bool):
                return False
            if isinstance(value, int | float):
                return True
            try:
                float(value)
            except (TypeError, ValueError):
                return False
            return True
        return True  # keyword and text take any scalar as text

    async def index(
        self,
        *,
        index: str,
        body: dict[str, Any],
        id: str | None = None,
        op_type: str | None = None,
    ) -> dict[str, Any]:
        await asyncio.sleep(0)
        self.index_calls.append(index)
        if self.outage is not None:
            raise self.outage
        if index not in self.store:
            self.take_shard()
            self.make_index(index)
        try:
            self._check(index, "", body)
        except BadRequestError as exc:
            self.refused.append(str(exc))
            raise
        docs = self.store[index]
        if id is not None:
            if op_type == "create" and id in docs:
                raise conflict_error()
            docs[id] = dict(body)
        self.docs.append(dict(body))
        if self.hang_writes_to == index:
            # The grid performed the write. The answer never arrives.
            self.hang_writes_to = None
            await asyncio.sleep(3600)
        return {"result": "created"}

    async def mget(self, *, index: str, ids: list[str]) -> dict[str, Any]:
        if self.outage is not None:
            raise self.outage
        docs = self.store.get(index, {})
        return {
            "docs": [
                {"_id": i, "found": True, "_source": dict(docs[i])}
                if i in docs
                else {"_id": i, "found": False}
                for i in ids
            ]
        }

    def _sort_failure(self, index: str, sort: list[tuple[str, Mapping[str, Any]]]) -> str | None:
        if index in self.failed_shards:
            return "the shard is not available"
        for field, spec in sort:
            if not self.maps(index, field) and "unmapped_type" not in spec:
                return f"No mapping found for [{field}] in order to sort on"
        return None

    async def search(self, *, index: str, body: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        if self.outage is not None:
            raise self.outage
        self.searches.append(body)
        names = [n for n in sorted(self.store) if fnmatch(n, index)]
        sort = [
            (field, spec if isinstance(spec, Mapping) else {})
            for clause in body.get("sort") or []
            for field, spec in clause.items()
        ]
        exists = ((body.get("query") or {}).get("exists") or {}).get("field")

        queried, skipped = list(names), []
        if len(names) > 1 and sort:
            # The can-match phase: a shard where the query rewrites to
            # match_none is skipped, and one shard is queried when all are.
            skipped = [n for n in names if exists is not None and not self.maps(n, exists)]
            queried = [n for n in names if n not in skipped]
            if not queried:
                queried, skipped = skipped[:1], skipped[1:]
        failures = [(n, reason) for n in queried if (reason := self._sort_failure(n, sort))]
        failed = {n for n, _reason in failures}
        if names and len(failed) == len(queried) and not skipped:
            raise _bad_request("search_phase_execution_exception", "all shards failed")

        hits = [
            (name, doc_id, doc)
            for name in queried
            if name not in failed
            for doc_id, doc in self.store[name].items()
            if (name, doc_id) not in self.hidden_from_search
            and (exists is None or doc.get(exists) is not None)
        ]
        if sort:
            field, spec = sort[0]
            hits.sort(key=lambda hit: hit[2][field], reverse=spec.get("order") == "desc")
        size = int(body.get("size", 10))
        return {
            "timed_out": False,
            "_shards": {
                "total": len(names),
                "successful": len(names) - len(failed),
                "skipped": len(skipped),
                "failed": len(failed),
                "failures": [
                    {
                        "index": n,
                        "shard": 0,
                        "reason": {"type": "query_shard_exception", "reason": r},
                    }
                    for n, r in failures
                ],
            },
            "hits": {
                "hits": [{"_index": n, "_id": i, "_source": dict(d)} for n, i, d in hits[:size]]
            },
        }

    def records(self, pattern: str = "*") -> list[dict[str, Any]]:
        """Every document in the indices that *pattern* matches."""
        return [
            doc
            for name, docs in self.store.items()
            if fnmatch(name, pattern)
            for doc in docs.values()
        ]

    def located(self, seq: int) -> list[str]:
        """The indices that hold the record at *seq*."""
        return [name for name, docs in self.store.items() if f"seq-{seq}" in docs]


def composite_page(body: Mapping[str, Any], buckets: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """One page of a composite aggregation, from terms-shaped buckets.

    ``body`` is the request's aggregation body, ``{"composite": {...}, "aggs": ...}``.
    ``buckets`` carry their key as a plain value, the way a terms answer does.
    The page holds the keys after ``after``, in key order, at most ``size`` of
    them, each key wrapped as ``{source: value}``. ``after_key`` is the last key
    of a page that holds any bucket, as Elasticsearch sends it. A double that
    hands every bucket back in one page would hide a reader that stops early.
    """
    spec = body["composite"]
    ((label, _source),) = spec["sources"][0].items()
    ordered = sorted(buckets, key=lambda b: str(b["key"]))
    after = (spec.get("after") or {}).get(label)
    if after is not None:
        ordered = [b for b in ordered if str(b["key"]) > str(after)]
    page = ordered[: int(spec.get("size", 10))]
    out: dict[str, Any] = {"buckets": [{**b, "key": {label: b["key"]}} for b in page]}
    if page:
        out["after_key"] = {label: page[-1]["key"]}
    return out


def terms_answer(body: Mapping[str, Any], buckets: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """A terms aggregation's answer: the ``size`` busiest keys, ties in key order.

    ``sum_other_doc_count`` counts the documents of the keys that did not fit.
    A body with no ``terms`` gets every bucket.
    """
    spec = body.get("terms")
    if not isinstance(spec, Mapping):
        return {"buckets": list(buckets)}
    ordered = sorted(buckets, key=lambda b: (-int(b.get("doc_count") or 0), str(b["key"])))
    size = int(spec.get("size", 10))
    rest = ordered[size:]
    return {
        "buckets": list(ordered[:size]),
        "sum_other_doc_count": sum(int(b.get("doc_count") or 0) for b in rest),
    }
