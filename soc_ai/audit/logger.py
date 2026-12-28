"""Audit logger - writes :class:`AuditEvent` records to Elasticsearch.

Index naming: ``{audit_index_alias}-YYYY.MM`` (e.g. ``soc-ai-audit-2026.05``),
one index per UTC month. Until 2026-12 the logger made one index per UTC DAY,
and nothing rolled or removed them: measured on production, 2026-12-12, 184
daily indices held the trail and the one-node grid stood at 1000 of 1000
shards, so the grid refused to create the next day's index and, under
fail-closed, every acknowledge, escalation and case write aborted. A month per
index costs twelve shards a year. ``scripts/consolidate-audit-indices.sh``
merges the old daily indices into monthly ones on the SO manager. Every reader
uses the pattern ``{audit_index_alias}-*``, so a mix of the two names reads as
one trail.

Shard-limit fallback: the audit identity holds no right to delete an index or
change a cluster setting, so it cannot free a shard itself. When the grid
refuses to CREATE the monthly index for the shard limit, the record goes to the
newest audit index that exists, at the same ``seq`` and with the same
``prev_hash``, and the chain continues (see :meth:`AuditLogger._enter_fallback`).
The logger asks for the monthly index again every :data:`_FALLBACK_RETRY_S`
seconds and leaves the fallback as soon as the grid creates it. With no audit
index at all there is nothing to fall back to, and the write fails as any
other failed write does.

Tamper-evidence: each record carries a ``seq``/``prev_hash``/``hash`` hash chain
(see :mod:`soc_ai.audit.chain`). The chain head (``_last_hash``/``_seq``) is held
in memory and, on the first write after startup, recovered from the most-recent
record in ES so the chain continues across restarts. The increment is guarded by
an :class:`asyncio.Lock` so concurrent events cannot race the chain.

Claiming a seq: the lock above serialises the tasks inside ONE logger, and that
is all it can do. It does not reach a second logger in the same process (the
nightly quality alarm builds one), a ``soc-ai`` CLI process running beside the
server, or the gap between reading the head and the record landing in the
index. Measured on a live deployment, 2026-09-06: 41 duplicated ``seq`` values
across 51 extra documents in seven days, the duplicates sharing a ``prev_hash``
— two writers continuing from the same head — and ``audit verify`` reporting
the current epoch tampered. Reproduced against a real grid: three processes
writing 60 records each produced 60 duplicated seqs; the same load in one
process produced none.

So the seq is not claimed in memory at all. Each record is written with
``op_type=create`` at a deterministic ``_id`` (``seq-<n>``), which makes the
grid itself the arbiter: the first writer to reach a seq gets it, and every
other writer is refused with a version conflict, re-reads the head and tries
the next one. Allocation and persistence become the same atomic operation, so
there is no window to lose a race in and no allocation that can be left
dangling as a gap when a write fails. The one thing it cannot cover is two
writers colliding while they write to different indices, because ``_id``
uniqueness is per-index: across a UTC month boundary, or while one writer is
in the shard-limit fallback and another already writes to the monthly index.
That collision is still reported by ``audit verify`` and never kept unseen.

This also settles the ambiguous write below without guessing. A record whose
acknowledgement never arrived is either in the index or not; the next claim on
its seq either conflicts (it landed — adopt its hash and move on) or succeeds
(it did not).

Fail policy: a READ/triage audit write that fails never crashes its read. The
server keeps the record in its store and sends it again later
(:mod:`soc_ai.store.audit_outbox`, :meth:`AuditLogger.send_late`). A logger with
no outbox (the CLI, the MCP server) logs the loss and drops the record. A *mutating* audit
write (an SO-state-changing ack/escalate/comment) that fails raises
:class:`AuditWriteError` when ``audit_fail_closed`` is True, so the caller aborts
the mutation rather than performing a state change with no audit record.

Every write is bounded — see :data:`_BEST_EFFORT_WRITE_BUDGET` and
:meth:`AuditLogger._write_timeout_s`. Without a bound of its own an audit write
rides the ES client's retry budget (``(1 + es_max_retries) x
es_request_timeout_s``, ~90 s at shipped defaults) on top of whatever the caller
already spent, which is how ``GET /config/model-fitness`` came to be abandoned by
the browser at 20 s instead of answered by the server. A bound makes one outcome
ambiguous — the request was on the wire when it expired — so an expired write
leaves the chain head UNKNOWN and the next write re-reads it from the index,
rather than reusing a ``seq`` that may already be taken.
"""

from __future__ import annotations

import asyncio
import logging
import random
import re
import time
from collections.abc import Callable, Coroutine, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import TYPE_CHECKING, Any, Literal

from elastic_transport import SerializationError, TransportError
from elasticsearch import ConflictError, NotFoundError

from soc_ai.audit.chain import GENESIS_PREV_HASH, GENESIS_SEQ, compute_hash
from soc_ai.audit.origin import BULK_PRESS, CHAT_ORIGIN
from soc_ai.audit.redact import redact_value
from soc_ai.audit.schemas import AuditEvent
from soc_ai.audit.verify import _raise_if_partial
from soc_ai.audit.write_health import (
    FAILURE_SENTENCE,
    AuditWriteHealth,
    FailureClass,
    classify_failure,
)
from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient, GridPartialResultsError

if TYPE_CHECKING:
    from soc_ai.store.audit_outbox import AuditOutbox

_LOGGER = logging.getLogger(__name__)

# Share of ``webui_grid_timeout_s`` a best-effort (non-mutating) audit write may
# spend. One small index call, and its documented failure policy is already "log
# locally and drop" — so waiting longer buys nothing, while holding a console
# request open costs the operator their page. A mutating write is a different
# animal and gets the whole budget (see :meth:`AuditLogger._write_timeout_s`).
# Floored at 1 s in that method so a small ``webui_grid_timeout_s`` can never
# round the bound down to an instant expiry.
_BEST_EFFORT_WRITE_BUDGET = 0.25

# How many seqs one record may try to claim before it is given up on. A claim
# fails only when another writer got there first, and each refusal moves this
# writer's head forward, so a handful of attempts covers a realistic pile-up
# (the live grid's worst observed collision was four writers on one seq)
# without letting a pathological index turn one audit write into an unbounded
# retry loop inside the caller's timeout budget.
_SEQ_CLAIM_ATTEMPTS = 8

# Backoff between refused claims: uniform random in ``[0, min(base * 2**n,
# cap)]`` seconds. A writer that has just lost a race is, by construction, a
# round trip behind the writer that won it — it has to read where the chain got
# to before it can claim again, while the winner simply writes — so without a
# pause the loser can be lapped on every attempt and spend its whole budget
# never catching up. The pause lets the burst ahead of it drain. Random,
# because two writers that back off by the same amount collide again; short,
# because it is spent inside the caller's write budget.
_CLAIM_BACKOFF_BASE_S = 0.01
_CLAIM_BACKOFF_CAP_S = 0.1

# How many consecutive ids a refused claim reads back in one multi-get to find
# where the chain actually ends (see
# :meth:`AuditLogger._resync_after_claim_conflict`). Wide enough that a writer
# which lost a whole burst catches up in a single round trip, small enough that
# the probe stays one cheap realtime read.
_CLAIM_PROBE_SPAN = 16

# How many times one record reads the chain head when the read fails with no
# head held (review 3, R16b). A grid that does not answer the first read after
# a start gets one more read inside the same write, after a short pause. The
# record is then deferred: under ``audit_fail_closed`` its action stops, and the
# next write reads the head again, so a short grid outage ends on its own.
_HEAD_READ_ATTEMPTS = 2

# How long the logger writes into the shard-limit fallback index before it
# asks the grid for the monthly index again. Each retry costs one refused
# create and one listing of the audit indices, so a minute is cheap, and the
# trail is back in the monthly index within a minute of a shard coming free.
_FALLBACK_RETRY_S = 60.0

# How often the operator WARNING repeats while the fallback lasts. The first
# one names the cause and the remedy; a line per record would bury both.
_FALLBACK_REMINDER_S = 3600.0

# The grid's refusal to create an index past cluster.max_shards_per_node.
# Elasticsearch 8 says "would add [1] shards ... maximum normal shards open";
# Elasticsearch 7 says "would add [2] total shards ... maximum shards open".
_SHARD_LIMIT_REFUSAL = re.compile(
    r"would add \[\d+\] (?:total )?shards, but this cluster currently has "
    r"\[\d+\]/\[\d+\] maximum (?:[a-z]+ )?shards open",
    re.IGNORECASE,
)


def audit_index_name(alias: str, ts: datetime) -> str:
    """The index a record stamped at *ts* is written to: one per UTC month."""
    if ts.tzinfo is not None:
        ts = ts.astimezone(UTC)
    return f"{alias}-{ts:%Y.%m}"


def _audit_index_key(alias: str, name: str) -> tuple[int, int, int] | None:
    """Recency key of an index this trail wrote, or None for any other name.

    Two names belong to the trail: the daily ``{alias}-YYYY.MM.DD`` of the
    logger before 2026-12 and the monthly ``{alias}-YYYY.MM`` after it.
    Anything else the pattern ``{alias}-*`` happens to match (another
    deployment's ``{alias}-vm-...`` trail, an operator's restore copy) is not
    this trail's index and never receives a record. A monthly index sorts after
    every day of its month: once it exists, every writer uses it.
    """
    match = re.fullmatch(rf"{re.escape(alias)}-(\d{{4}})\.(\d{{2}})(?:\.(\d{{2}}))?", name)
    if match is None:
        return None
    year, month = int(match.group(1)), int(match.group(2))
    day = int(match.group(3)) if match.group(3) is not None else None
    try:
        date(year, month, day or 1)
    except ValueError:
        return None
    return (year, month, 32 if day is None else day)


def _newest_audit_index(alias: str, entries: list[Any]) -> str | None:
    """The newest open audit index of this trail in a resolve-index answer."""
    best: tuple[tuple[int, int, int], str] | None = None
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        attributes = entry.get("attributes")
        if not isinstance(name, str) or not isinstance(attributes, list):
            continue
        if "open" not in attributes:
            continue  # a closed index takes no write
        key = _audit_index_key(alias, name)
        if key is not None and (best is None or key > best[0]):
            best = (key, name)
    return best[1] if best is not None else None


def _resolved_indices(resp: Any) -> list[Any]:
    """The ``indices`` list of a resolve-index answer (``[]`` if absent)."""
    if not isinstance(resp, dict):
        resp = getattr(resp, "body", None)
    if not isinstance(resp, dict):
        return []
    indices = resp.get("indices")
    return indices if isinstance(indices, list) else []


def _shard_limit_refused(exc: BaseException) -> bool:
    """True iff *exc* is the grid refusing a new index for the cluster shard limit.

    Reads the reason text, because the status alone (400,
    ``validation_exception``) also covers a malformed request, which no other
    index would cure. The text is in ``str(exc)`` for elasticsearch-py 8; the
    body is read too, for a transport wrapper or a client that keeps it there.
    """
    texts = [str(exc)]
    body = getattr(exc, "body", None)
    error = body.get("error") if isinstance(body, dict) else None
    if isinstance(error, dict):
        texts.append(str(error.get("reason", "")))
        causes = error.get("root_cause")
        if isinstance(causes, list):
            texts.extend(str(c.get("reason", "")) for c in causes if isinstance(c, dict))
    elif isinstance(error, str):
        texts.append(error)
    return any(_SHARD_LIMIT_REFUSAL.search(text) for text in texts)


# The mapping and the settings of every monthly audit index. The template and
# the explicit create in AuditLogger._ensure_index both send these, so an index
# gets the same mapping on either path.
#
# ``payload`` is ``flattened``: its sub-fields never get a type of their own, so
# no record can fix a type that a later record then fails. ``date_detection`` is
# off for the same reason at the top level: a free-text field such as ``user``
# whose first value in the index looks like a date (``2026-12-13``) would map as
# ``date`` and make the grid refuse every later record with a name in it. With
# date detection off, ``timestamp`` needs its ``date`` type stated, because the
# verifier sorts and filters on it.
#
# The fields of the chain-head read and of the verifier (``seq``, ``hash``,
# ``prev_hash``, ``kind`` and ``session_id``) are stated too, with the types
# that dynamic mapping gave them in every older index (measured on
# Elasticsearch 8.17.4, 2026-12-12): an integer as ``long``, a string as
# ``text`` with a ``keyword`` sub-field. A sort on ``seq`` across old and new
# indices then sorts one type, and ``kind.keyword`` (soc_ai/audit/counts.py)
# exists in each index. An empty index made by this create maps ``seq``, so it
# can never fail the head read (see AuditLogger._ensure_chain_head).
#
# ``number_of_replicas`` is 0 because the target is a single-node Security
# Onion ES, and ``number_of_shards`` is 1 so the trail costs one shard a
# month: see AuditLogger._ensure_template.
# ``ignore_above`` on ``payload``: a flattened field indexes each leaf as one
# term, and Lucene refuses a term above 32766 bytes, so the grid refused the
# whole record. A ``model_response`` payload holds the reasoning trace of the
# model with no cap (review of 2026-12-12). A leaf above this many characters
# stays in ``_source`` and in the hash, and the grid does not index it for
# search. A character takes at most 4 bytes, so 8191 characters fit in the
# term limit. Measured on Elasticsearch 8.17.4: a leaf of 40000 bytes was
# refused without it and landed with it.
_PAYLOAD_IGNORE_ABOVE = 8191
_DYNAMIC_TEXT: dict[str, Any] = {
    "type": "text",
    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
}
_AUDIT_INDEX_MAPPINGS: dict[str, Any] = {
    "date_detection": False,
    "properties": {
        "timestamp": {"type": "date"},
        "seq": {"type": "long"},
        "hash": _DYNAMIC_TEXT,
        "prev_hash": _DYNAMIC_TEXT,
        "kind": _DYNAMIC_TEXT,
        "session_id": _DYNAMIC_TEXT,
        "payload": {"type": "flattened", "ignore_above": _PAYLOAD_IGNORE_ABOVE},
    },
}
_AUDIT_INDEX_SETTINGS: dict[str, Any] = {"index": {"number_of_shards": 1, "number_of_replicas": 0}}


# Answers of a grid that is busy or still starting. The same index create can
# work a moment later, so AuditLogger._ensure_index asks again at the next
# write and does not mark the index as created.
_CREATE_RETRY_STATUSES = frozenset({408, 429, 500, 502, 503, 504})


def _create_retry_later(exc: BaseException) -> bool:
    """True iff an index create that raised *exc* can work at a later write.

    No answer at all (a transport error or a timeout) is one case. An answer
    of a busy or starting grid (429, 503 and the like) is the other.
    """
    if isinstance(exc, TransportError | TimeoutError):
        return True
    return _status_of(exc) in _CREATE_RETRY_STATUSES


def _index_already_exists(exc: BaseException) -> bool:
    """True iff *exc* is the grid refusing an index create because the index exists."""
    body = getattr(exc, "body", None)
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict) and error.get("type") == "resource_already_exists_exception":
            return True
    return "resource_already_exists_exception" in str(getattr(exc, "message", ""))


def _doc_id(seq: int) -> str:
    """The ``_id`` a record at *seq* is written under.

    Deterministic, because that is the whole mechanism: two writers that both
    believe they are at *seq* address the same document, and ``op_type=create``
    lets exactly one of them create it. Prefixed rather than a bare number so
    it is obvious in an ES console that the id is deliberate, and so it can
    never be confused with the auto-generated ids on pre-2026-09 records.
    """
    return f"seq-{seq}"


@dataclass
class _WriteAttempt:
    """Per-call scratch space shared between :meth:`AuditLogger.log` and ``_write``.

    Carries one fact: whether an index request was on the wire when the call
    was abandoned. It has to be per-call rather than per-logger because a task
    can be cancelled while merely QUEUED behind another task's write, and that
    task learned nothing about the head — marking the head unknown on its
    behalf costs a re-read per write exactly when the grid is already too slow
    to answer one.

    ``index`` names the index of the latest request, so a refused claim is
    resolved in the index that refused it: the monthly index, or the fallback
    index when the grid had no shard for the monthly one.

    ``tries`` names each request of this record that got no answer, with its
    index, seq and hash. Such a request can have landed. ``late`` is True for a
    record of the outbox, whose earlier tries are in the list from the start.
    """

    request_in_flight: bool = False
    index: str = ""
    tries: list[dict[str, Any]] = field(default_factory=list)
    late: bool = False


class _NotLandedError(Exception):
    """One record did not land, as far as soc-ai knows.

    ``stopped`` and ``dropped`` are the log lines of the two fail policies, as
    the arguments of the log call. ``permanent`` is True when the grid refuses
    this record each time, so a later try is of no use.
    """

    def __init__(
        self,
        failure: FailureClass,
        cause: BaseException | None,
        *,
        stopped: tuple[Any, ...],
        dropped: tuple[Any, ...],
        permanent: bool = False,
    ) -> None:
        super().__init__(failure)
        self.failure: FailureClass = failure
        self.cause = cause
        self.stopped = stopped
        self.dropped = dropped
        self.permanent = permanent


# How a try of a waiting record ended: it is in the index, the grid refuses it
# each time, or it still waits.
LateOutcome = Literal["landed", "refused", "waits"]

# The most unanswered tries that one record remembers. The watcher makes one
# each 30 s, so an older one is hours old and cannot land any more.
_MAX_TRIES = 200


def _status_of(exc: BaseException) -> int | None:
    status = getattr(exc, "status_code", None)
    if status is None:
        status = getattr(exc, "status", None)
    return status if isinstance(status, int) else None


def _answered(exc: BaseException) -> bool:
    """True iff *exc* is an answer that proves the request did not land."""
    status = _status_of(exc)
    return status is not None and status < 500


def _refused_for_good(exc: BaseException) -> bool:
    """True iff the grid refuses this one record each time.

    A 400 of the shard limit is a state of the grid and not of the record
    (:func:`_shard_limit_refused`). So are a 403, a 429 and each 5xx.
    """
    if _shard_limit_refused(exc):
        return False
    return isinstance(exc, SerializationError) or _status_of(exc) in (400, 413)


def _saved_event(event: AuditEvent) -> dict[str, Any]:
    """The record as the outbox keeps it: no time and no place in the chain."""
    return event.model_dump(mode="json", exclude={"timestamp", "seq", "prev_hash", "hash"})


def _seq_already_claimed(exc: BaseException) -> bool:
    """True iff *exc* is the grid refusing a create because the ``_id`` exists.

    Matches the client's own :class:`~elasticsearch.ConflictError` first, and
    falls back to the HTTP status so a transport wrapper, a different client
    major, or a test double that answers 409 without the class is still
    understood. A conflict is not a failure — it is the answer to "is this seq
    taken", and mistaking it for one would drop the record instead of moving it
    to the next seq.
    """
    if isinstance(exc, ConflictError):
        return True
    return _status_of(exc) == 409


def _mget_docs(resp: Any) -> list[Any]:
    """The ``docs`` list from an ES multi-get response (``[]`` if absent).

    Same ``ObjectApiResponse`` unwrapping as :func:`_top_source`.
    """
    if not isinstance(resp, dict):
        resp = getattr(resp, "body", None)
    if not isinstance(resp, dict):
        return []
    docs = resp.get("docs")
    return docs if isinstance(docs, list) else []


def _doc_source(resp: Any) -> dict[str, Any]:
    """Extract ``_source`` from an ES GET response as a dict (``{}`` if absent).

    Same ``ObjectApiResponse`` unwrapping as :func:`_top_source` — see there for
    why ``isinstance(resp, dict)`` alone is not enough against the real client.
    """
    if not isinstance(resp, dict):
        resp = getattr(resp, "body", None)
    if not isinstance(resp, dict):
        return {}
    src = resp.get("_source")
    return src if isinstance(src, dict) else {}


def _top_source(resp: Any) -> dict[str, Any]:
    """Extract ``hits.hits[0]._source`` from an ES search response as a dict.

    Returns ``{}`` for any non-conforming response (no hits, or — under a test
    double — a non-mapping object), so the caller falls back to genesis.

    elasticsearch-py 8.x answers :class:`elastic_transport.ObjectApiResponse`,
    which is neither a ``dict`` nor a ``Mapping`` — it has to be unwrapped via
    ``.body`` or the REAL client's response reads as non-conforming and every
    process restart "recovers" an empty head and renumbers the chain from
    genesis. A Mock double's ``.body`` is another Mock, not a dict, so the
    tolerance for test doubles is unchanged.
    """
    if not isinstance(resp, dict):
        resp = getattr(resp, "body", None)
    if not isinstance(resp, dict):
        return {}
    hits_outer = resp.get("hits")
    if not isinstance(hits_outer, dict):
        return {}
    hits = hits_outer.get("hits")
    if not isinstance(hits, list) or not hits:
        return {}
    first = hits[0]
    if not isinstance(first, dict):
        return {}
    src = first.get("_source")
    return src if isinstance(src, dict) else {}


class AuditWriteError(RuntimeError):
    """Raised when a *mutating* audit write fails and fail-closed is enabled.

    The caller (a write-tool / auto-ack path) must treat this as a
    hard abort of the SO state change — no acknowledged/escalated alert without
    an audit record.

    ``failure`` is the failure class of :mod:`soc_ai.audit.write_health`. The
    text is the sentence of that class, so it never carries an exception text
    (a transport error can name a URL with credentials). The analyst reads it
    inside the text of :func:`soc_ai.tools.write_exec.audit_stopped_text`.
    """

    def __init__(self, message: str = "", *, failure: FailureClass = "error") -> None:
        self.failure: FailureClass = failure
        super().__init__(message or FAILURE_SENTENCE[failure])


class _HeadUnreadable(Exception):
    """The first read of the chain head failed, and the failure is no missing index.

    With no head held, a start at genesis would begin a new epoch on top of the
    records of an earlier month, with no link to them. So
    :meth:`AuditLogger._head_for_write` defers the record, the same as for a
    partial read. ``failure`` is the failure class of the read error.
    """

    def __init__(self, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.cause = cause
        self.failure: FailureClass = classify_failure(cause)


async def read_chain_head(client: Any, alias: str) -> dict[str, Any]:
    """Read the newest chained audit record of ``alias``, the head of the chain.

    The one search of :meth:`AuditLogger._ensure_chain_head`. ``soc-ai doctor``
    makes the same call (``check_audit_chain_head``), so the row of the doctor
    meets the error that the logger meets: a 403 for an identity with no read
    right on the audit index stops each action under fail-closed (review 3,
    R16b). Answers the source of the top hit, or an empty dict when no record
    carries a ``seq``. Raises :class:`GridPartialResultsError` on a partial
    read, and the error of the grid as it is.
    """
    resp = await client.search(
        index=f"{alias}-*",
        body={
            "size": 1,
            # ``unmapped_type``: an audit index that maps no ``seq``
            # (an empty index of the setup script of 1.6.1 and earlier)
            # answers with no hit. Without it, two such indices give one
            # failed shard of two, and the guard below refuses every
            # head read. A shard that fails for any other reason still
            # fails, so the guard still sees it.
            "sort": [{"seq": {"order": "desc", "unmapped_type": "long"}}],
            # Only records that actually carry a seq (skip legacy docs).
            "query": {"exists": {"field": "seq"}},
        },
    )
    # Raw _client handle: the partial-read guard of the wrapper never runs
    # here, so carry it explicitly (see _ensure_chain_head for what a
    # half-read head costs).
    _raise_if_partial(
        f"{alias}-*",
        resp,
        consequence="the chain head cannot be recovered from a partial read",
    )
    return _top_source(resp)


def _no_audit_index(exc: BaseException) -> bool:
    """True when the head read failed because no audit index exists yet.

    A pattern search with no matching index answers 200 with no hit, and the
    caller reads that as an empty log. A 404 from the grid means the same. Any
    other error (a timeout, a 503, a 403, a connection error) is no fact about
    the log.
    """
    return isinstance(exc, NotFoundError)


def _stamp_origin(event: AuditEvent) -> None:
    """Name the chat proposal and the bulk press that caused the record.

    The confirm route of a chat card sets ``CHAT_ORIGIN``, and the bulk
    engine sets ``BULK_PRESS`` (soc_ai.audit.origin). An inner route that a
    press replays runs in a copy of the context, so each record it writes
    carries ``via_chat_proposal`` and ``via_bulk_press``. The stamp comes
    before the hash of the chain, so the hash covers it. A key that the
    payload holds already stays.
    """
    chat = CHAT_ORIGIN.get()
    press = BULK_PRESS.get()
    if chat is None and press is None:
        return
    payload = dict(event.payload or {})
    if chat is not None:
        payload.setdefault("via_chat_proposal", chat)
    if press is not None:
        payload.setdefault("via_bulk_press", press)
    event.payload = payload


class AuditLogger:
    """Indexes :class:`AuditEvent` records into the SO ES cluster."""

    def __init__(
        self, settings: Settings, elastic: ElasticClient, *, outbox: AuditOutbox | None = None
    ) -> None:
        self._settings = settings
        self._elastic = elastic
        # Where a record waits when the grid does not take it. The server sets
        # it. With None a record that fails is lost, as in the CLI.
        self.outbox = outbox
        # The saves that a cancelled task started. The set holds each task
        # until it ends, because the event loop keeps no strong reference.
        self._saves: set[asyncio.Task[None]] = set()
        self._template_ensured = False
        # The monthly index this process has created or found, so the create
        # request goes out once for each UTC month. See _ensure_index.
        self._index_ensured: str | None = None
        # Hash-chain head. ``_seq`` is the seq of the LAST written record (so the
        # next record is ``_seq + 1``); -1 means "not yet initialised". Recovered
        # from ES on first write via _ensure_chain_head(), then maintained
        # in-memory. Guarded by ``_chain_lock`` so concurrent log() calls can't
        # race the increment / linkage.
        self._last_hash = GENESIS_PREV_HASH
        self._seq = -1
        # Set when a write's outcome could not be classified (its bound expired
        # with the index request already on the wire). The head then has to be
        # re-read from ES before the next record is stamped — see
        # _ensure_chain_head() and log()'s TimeoutError arm.
        self._head_uncertain = False
        # Set when a refused claim found every id of its probe span taken: the
        # index holds a head far past the one held here (a start at genesis
        # after a failed head read, in a month whose index already holds an
        # epoch). The next attempt re-reads the head with one search. See
        # _resync_after_claim_conflict().
        self._head_behind = False
        self._chain_lock = asyncio.Lock()
        # Shard-limit fallback (see _enter_fallback). ``_fallback_index`` is the
        # existing index records go to while the grid refuses to create the
        # monthly one; None when the logger writes to the monthly index. The
        # times are on ``_clock``, a monotonic clock a test can replace.
        self._fallback_index: str | None = None
        self._fallback_retry_at = 0.0
        self._fallback_warned_at = 0.0
        # When the last WARNING about a failed listing of the audit indices
        # went out; None after a listing that worked.
        self._listing_warned_at: float | None = None
        self._clock: Callable[[], float] = time.monotonic
        # What this logger knows about its own writes: the health route, the
        # in-app doctor and the scheduled chain check read it. Every exit of
        # log() notes its outcome here; see soc_ai.audit.write_health.
        self.write_health = AuditWriteHealth()

    def _index_for(self, ts: datetime) -> str:
        return audit_index_name(self._settings.audit_index_alias, ts)

    async def _ensure_template(self) -> None:
        """Install (once) a composable index template mapping ``payload`` as
        ``flattened`` for the date-stamped audit indices.

        The audit ``payload`` is free-form per event kind: ``payload.result`` is
        an object for some tool results and a scalar (string/number) for others.
        Under ES dynamic mapping the first shape wins and every later doc with a
        different shape is rejected with ``document_parsing_exception`` — i.e.
        every hunt was silently dropping audit events. ``flattened`` stores the
        whole object as keyword key/value pairs, so it never conflicts on a
        sub-field's type while staying queryable.

        ``number_of_replicas`` is pinned to 0 because the target is a
        single-node Security Onion ES. Left unset, ES applies its default of 1,
        the replica is unassignable on a one-node cluster (``same_shard``
        decider), and each audit index pins the cluster yellow, which trips
        ``soup``'s green-cluster precondition and blocks SO upgrades. This call
        replaces the whole template, so the setting has to be re-stated here;
        fixing it only in ES is undone by the next process start.
        ``number_of_shards`` is pinned to 1 for the same accounting reason: the
        trail costs exactly one shard per month, whatever default the grid has.

        Best-effort + once per process: a failure (e.g. no template privilege)
        is logged and we fall back to dynamic mapping exactly as before. NOTE:
        templates only apply to NEWLY created indices: an already-broken
        date-stamped index must be deleted to recover (it is then recreated
        clean on the next write); it otherwise rolls over at the next UTC month.
        """
        if self._template_ensured:
            return
        self._template_ensured = True  # attempt exactly once (set before await)
        alias = self._settings.audit_index_alias
        try:
            await self._elastic._client.indices.put_index_template(
                name=f"{alias}-template",
                index_patterns=[f"{alias}-*"],
                template={
                    "settings": _AUDIT_INDEX_SETTINGS,
                    "mappings": _AUDIT_INDEX_MAPPINGS,
                },
            )
        except Exception as e:
            _LOGGER.warning("audit index template install failed (continuing): %s", e)

    async def _ensure_index(self, index_name: str) -> None:
        """Create the monthly index with the audit mapping before its first record.

        The documented audit grant (``scripts/setup-audit-index.sh``) holds
        ``create_index`` but no template privilege, so on such a grid the
        template above never installs. The first write of each new index then
        created it with dynamic mapping, and the first value of a new field
        fixed its type for the whole index. Review of 2026-12-12, measured on
        Elasticsearch 8.17.4: five wrong sign-ins with the username
        ``2026-12-13`` mapped ``payload.username`` as ``date``, and the grid
        refused every later account record in that index. An explicit create
        with the mapping closes that, because ``create_index`` allows a create
        request with mappings and settings.

        One request for each UTC month. An index that exists already (the setup
        script, another process or an earlier start made it) is used as it is,
        with no warning. A request with no answer (the grid is down), and an
        answer of a busy or starting grid (429, 503 and the like, see
        :data:`_CREATE_RETRY_STATUSES`), is tried again at the next write, so a
        grid that comes back later in the month still gets the mapping. Any
        other answer of the grid, a 403 for example, is logged once and not
        asked again for that index, and the write then creates the index as
        before.

        A refusal for the cluster shard limit is raised, with no log line and
        with the index not marked as created. It is the same condition as a
        write that the grid refuses for the shard limit, so
        :meth:`_create_record` enters the fallback for it, and the fallback
        logs once. The fallback asks for the monthly index again after
        :data:`_FALLBACK_RETRY_S`, and this create runs again then. Production,
        2026-12-12: 1000 of 1000 shards, so this is the first write after the
        deploy.
        """
        if self._index_ensured == index_name:
            return
        try:
            await self._elastic._client.indices.create(
                index=index_name,
                settings=_AUDIT_INDEX_SETTINGS,
                mappings=_AUDIT_INDEX_MAPPINGS,
            )
        except Exception as e:
            if _shard_limit_refused(e):
                raise
            if _create_retry_later(e):
                # DEBUG: the record write that follows meets the same outage
                # and logs its own WARNING, so one outage gives one warning
                # per record.
                _LOGGER.debug(
                    "The audit index %s could not be created now (%s). "
                    "The next audit write tries again.",
                    index_name,
                    e,
                )
                return
            if not _index_already_exists(e):
                _LOGGER.warning(
                    "The audit index %s could not be created with the audit mapping (%s). "
                    "The first record creates the index with dynamic mapping.",
                    index_name,
                    e,
                )
        self._index_ensured = index_name

    async def _ensure_chain_head(self) -> None:
        """Recover the hash-chain head from ES when it is unknown.

        Reads the most-recent audit record (highest ``seq``) across all
        date-stamped indices and continues the chain from it, so the linkage
        survives a restart. With no head to hold on to and no chained record to
        find (fresh deployment, or an ES read error on the first write), the
        chain starts from genesis. Called under ``_chain_lock``, so it settles
        the head before any increment and never races one.

        Two things make the head unknown: process start (``_seq == -1``), and a
        write whose outcome nobody can classify (``_head_uncertain`` — see
        :meth:`log`). The second is why this is not a once-per-process recovery:
        a record that landed after its bound expired is IN the index, and reading
        the head back is the only way to continue after it rather than on top of
        it. One search, on the next write's own budget.

        Recovery is attempted once per uncertainty, not once per write: a healthy
        grid must not pay a round trip per audit event to guard against an
        outcome that did not happen. If the re-read fails and a head is already
        held, that head is kept — the same guess the logger made before this
        recovery existed, so a failed recovery is never worse than no recovery.

        The head only ever moves FORWARD. ES search is near-real-time: a record
        written a moment ago is not searchable until the next refresh, so this
        read can legitimately answer with a seq lower than the one already
        held, and adopting it would hand the next record a seq the index
        already has. A read that is not ahead of what we hold is therefore
        ignored rather than applied — the same stance as a failed read, for the
        same reason.

        A HALF-read is neither a found head nor a failure, and it must not be
        allowed to masquerade as either: ES answers 200 off the surviving shards,
        so without the :func:`~soc_ai.audit.verify._raise_if_partial` check below
        a stale top hit resumes the chain from an old seq (reusing seqs still
        live on the dead shards) and an empty page restarts it at genesis on top
        of the existing records — both of which every later verify reports as
        TAMPER, permanently, for a grid that was merely degraded. So a partial
        read keeps a held head (like any failed re-read) and, with no head to
        hold, raises :class:`GridPartialResultsError` so :meth:`_write` defers
        the record instead of stamping it with a guessed seq.

        An index that maps no ``seq`` is not a half-read. Review of 2026-12-12:
        two empty audit indices with no ``seq`` mapping made the grid skip one
        shard and fail the other ("No mapping found for [seq]"), so every read
        was partial and no record could ever land. The sort names
        ``unmapped_type``, so such a shard answers with no hit. This read also
        runs before :meth:`_ensure_index` creates the monthly index, and that
        create maps ``seq``, so the logger never adds an empty index without it.

        A third thing makes the held head stale: a refused claim whose probe
        found its whole span taken (``_head_behind``). With one index per
        month, a start at genesis after a failed first read claims seq 0 in an
        index that already holds an epoch, and the probe alone walks forward
        one span per attempt. One search finds the real head. A failed re-read
        here keeps the held head too, without the warning about an
        unacknowledged write, because no write was unacknowledged.

        A read that FAILS with no head held is no empty log either (review 3,
        R16b). Only a 404 means that no audit index exists, so only a 404
        starts at genesis. Any other error raises :class:`_HeadUnreadable`, and
        :meth:`_head_for_write` reads once more and then defers the record.
        """
        if self._seq != -1 and not self._head_uncertain and not self._head_behind:
            return
        uncertain = self._head_uncertain
        behind = self._head_behind and not uncertain
        self._head_uncertain = False
        self._head_behind = False
        alias = self._settings.audit_index_alias
        try:
            src = await read_chain_head(self._elastic._client, alias)
            last_seq = src.get("seq")
            last_hash = src.get("hash")
            if isinstance(last_seq, int) and isinstance(last_hash, str):
                if last_seq > self._seq:
                    self._seq = last_seq
                    self._last_hash = last_hash
                elif self._seq >= GENESIS_SEQ:
                    _LOGGER.debug(
                        "The audit chain head read is behind the held head. The index "
                        "says seq %s, and soc-ai holds seq %s. soc-ai keeps the held head.",
                        last_seq,
                        self._seq,
                    )
                return
        except GridPartialResultsError as e:
            if uncertain and self._seq != -1:
                # Same stance as a failed re-read below: keep the last known
                # head rather than adopt whatever the surviving shards showed.
                _LOGGER.warning(
                    "soc-ai cannot read the audit chain head again after an "
                    "unacknowledged write. Reason: %s. soc-ai continues from the last "
                    "known head at seq %s. If that write landed, the next record uses "
                    "its seq again, and soc-ai audit verify reports a break there.",
                    e,
                    self._seq,
                )
                return
            if behind and self._seq != -1:
                _LOGGER.debug(
                    "The audit chain head read was partial (%s). soc-ai keeps the held "
                    "head at seq %s and claims the next free position.",
                    e,
                    self._seq,
                )
                return
            _LOGGER.warning(
                "The read of the audit chain head got only part of the audit index. "
                "Reason: %s. soc-ai does not continue from an old head, and it does not "
                "start the chain again at genesis. It writes no audit record until the "
                "grid reads the whole audit index.",
                e,
            )
            raise
        except Exception as e:
            if behind and self._seq != -1:
                # The held head came from a realtime probe of taken ids, so it
                # is a real position in the chain. Keep it and claim onward.
                _LOGGER.debug(
                    "The audit chain head read failed (%s). soc-ai keeps the held head "
                    "at seq %s and claims the next free position.",
                    e,
                    self._seq,
                )
                return
            if self._seq == -1 and not _no_audit_index(e):
                # Review 3, R16b: a timeout or a 503 on the first read after a
                # start read as "no index yet". In a month with no record yet,
                # the logger then began a new epoch at genesis with no link to
                # the tail of the month before, so a deleted tail went unseen.
                # Hold no head, and let _head_for_write defer the record.
                _LOGGER.warning(
                    "soc-ai cannot read the audit chain head. Reason: %s. soc-ai does not "
                    "start the chain again at genesis. It writes no audit record until the "
                    "grid answers the read.",
                    e,
                )
                raise _HeadUnreadable(e) from e
            # No audit index exists yet: start from genesis.
            _LOGGER.info("audit chain head not recovered (starting from genesis): %s", e)
        if behind and self._seq != -1:
            # The read answered with no head ahead of the held one. Keep it.
            return
        if uncertain and self._seq != -1:
            # A re-read that found nothing must not restart a chain that already
            # exists at genesis: that renumbers every future record from 0 and
            # breaks the trail far worse than the one seq this is recovering
            # from. Keep the last known head and carry on.
            _LOGGER.warning(
                "soc-ai cannot read the audit chain head again after an unacknowledged "
                "write. soc-ai continues from the last known head at seq %s. If that "
                "write landed, the next record uses its seq again, and soc-ai audit "
                "verify reports a break there.",
                self._seq,
            )
            return
        self._seq = GENESIS_SEQ - 1
        self._last_hash = GENESIS_PREV_HASH

    def _write_timeout_s(self, *, mutating: bool) -> float:
        """Wall-clock bound for one audit write, derived from the console budget.

        A mutating write gets the FULL ``webui_grid_timeout_s`` — four times the
        best-effort slice — because it GATES a state change: under fail-closed,
        giving up on it aborts an ack the analyst asked for. Trading a real action
        away to save a caller a few seconds is the wrong side of that bargain, so
        it waits as long as an interactive grid read is allowed to. A best-effort
        write buys nothing by waiting, so it gets a slice.
        """
        budget = float(self._settings.webui_grid_timeout_s)
        return budget if mutating else max(1.0, budget * _BEST_EFFORT_WRITE_BUDGET)

    async def log(self, event: AuditEvent, *, mutating: bool = False) -> None:
        """Index ``event`` into the audit index of its month, under a bound.

        Applies redaction in-place if ``AUDIT_REDACT=true``, stamps the
        tamper-evident hash chain (``seq``/``prev_hash``/``hash``), then writes.

        Fail policy depends on ``mutating``:
        - ``mutating=False`` (read/triage/enrichment): swallow ES errors — audit
          must never crash a read-only investigation.
        - ``mutating=True`` (an SO-state-changing write): if the ES write fails
          AND ``audit_fail_closed`` is True, raise :class:`AuditWriteError` so
          the caller aborts the state change. If ``audit_fail_closed`` is False,
          behave fail-open like a read.

        A record that fails open goes to the outbox, and
        :meth:`send_late` sends it later. A task that is cancelled inside the
        write keeps its record too (panel of 1.6.2, F5). A mutating record that
        stopped its action is not kept, because the action did not run. When its
        write got no answer, the intent can be in the index, so the outbox keeps
        a result for it (:meth:`_close_intent`).

        A write that never comes back is a THIRD outcome and gets the same policy
        as a failure, deliberately: bounding a write must not quietly turn
        fail-closed into fail-open, so a mutating write that expires still aborts
        its caller's state change. What differs is what is said about it. A failed
        write is known not to have landed; an expired one is UNKNOWN — the request
        went out and was never acknowledged — so the log says so instead of
        asserting a drop.

        That unknown reaches the hash chain, and it is not allowed to be guessed
        there. A stalled grid answers late; it does not refuse. So the record
        whose acknowledgement never arrived is quite likely IN the index, while
        the in-memory head still points at its predecessor — and simply carrying
        on would stamp the next record with the same ``seq``, which
        :func:`~soc_ai.audit.chain.verify_chain` reports as an inserted or edited
        record, permanently, for a grid that was merely slow. Neither guess is
        safe (skipping a seq leaves a gap, which reads the same way), so the head
        is marked UNKNOWN and re-read from the index before the next record is
        stamped. The re-read is now an optimisation rather than the guard: the
        deterministic ``_id`` means the next record's claim conflicts if the
        ambiguous write landed and succeeds if it did not, so the chain comes
        out right even when the re-read is served a stale head.

        Only a call that actually had an index request on the wire marks the
        head unknown. A task cancelled while QUEUED behind another task's write
        never touched the head, and saying otherwise buys a wasted head re-read
        on the next write — a second round trip to a grid that just proved it
        cannot answer the first one in time.
        """
        _stamp_origin(event)
        self._redact(event)
        attempt = _WriteAttempt()
        try:
            failed = await self._bounded(event, attempt, mutating=mutating)
        except asyncio.CancelledError:
            await self._shielded(self._keep_cancelled(event, attempt, mutating=mutating))
            raise
        if failed is None:
            return
        if mutating and self._settings.audit_fail_closed:
            self.write_health.note_failure(failed.failure, aborted=True)
            _LOGGER.error(*failed.stopped)
            await self._close_intent(event, attempt)
            raise AuditWriteError(failure=failed.failure) from failed.cause
        kept = not failed.permanent and await self._keep(event, attempt)
        self.write_health.note_failure(failed.failure, aborted=False, lost=not kept)
        if not kept:
            _LOGGER.warning(*failed.dropped)
            return
        # docs/DEPLOYMENT.md section 10 quotes the first sentence.
        _LOGGER.warning(
            "An audit write failed, so soc-ai keeps the record and writes it later. The "
            "event type is %s. %s Reason: %s",
            event.kind,
            FAILURE_SENTENCE[failed.failure],
            str(failed.cause or "") or failed.failure,
        )

    async def send_late(
        self, saved: dict[str, Any], first_at: datetime, tries: Sequence[dict[str, Any]]
    ) -> tuple[LateOutcome, list[dict[str, Any]]]:
        """Send one record of the outbox. How the try ended, and the unanswered tries.

        The record gets the time of now, because the verifier splits the
        epochs of the chain by the time. Its payload names the time of the
        action. An earlier try with no answer can have landed, so a read of its
        id comes first, and each refused claim compares the hash too. A failed
        try is no new loss, and this method keeps nothing by itself.
        """
        event = AuditEvent(**{**saved, "timestamp": datetime.now(UTC)})
        event.payload = {
            **event.payload,
            "late": True,
            "first_tried_at": first_at.replace(tzinfo=UTC).isoformat(),
        }
        attempt = _WriteAttempt(tries=list(tries), late=True)
        failed = await self._bounded(event, attempt, mutating=False)
        if failed is None:
            self.write_health.late += 1
            return "landed", []
        self.write_health.note_failure(
            failed.failure, aborted=False, lost=failed.permanent, retry=True
        )
        if failed.permanent:
            _LOGGER.warning(*failed.dropped)
            return "refused", []
        return "waits", attempt.tries[-_MAX_TRIES:]

    async def tries_landed(self, tries: list[dict[str, Any]]) -> bool | None:
        """Whether one of *tries* is in the index. None while one can still land.

        False when another record holds the position of each try: the grid then
        refuses a late request for it. Removes such a try from the list. Raises
        the error of a failed read.
        """
        for index in {str(t["index"]) for t in tries}:
            here = [t for t in tries if t["index"] == index]
            ids = [_doc_id(int(t["seq"])) for t in here]
            resp = await self._elastic._client.mget(index=index, ids=ids)
            found = {
                src.get("seq"): src.get("hash") for d in _mget_docs(resp) if (src := _doc_source(d))
            }
            if any(found.get(t["seq"]) == t["hash"] for t in here):
                return True
            for t in here:
                if t["seq"] in found:
                    tries.remove(t)
        return None if tries else False

    async def holds_outbox_id(self, outbox_id: str) -> bool:
        """Whether the audit indices hold the record of one outbox row. Raises on a failed read."""
        pattern = f"{self._settings.audit_index_alias}-*"
        resp = await self._elastic._client.search(
            index=pattern, body={"size": 1, "query": {"term": {"payload.outbox_id": outbox_id}}}
        )
        _raise_if_partial(pattern, resp, consequence="soc-ai cannot tell if a record landed")
        return bool(_top_source(resp))

    async def _keep(self, event: AuditEvent, attempt: _WriteAttempt) -> bool:
        """Keep a record that did not land in the outbox. False when it is lost."""
        if self.outbox is None:
            return False
        kept = await self.outbox.keep(_saved_event(event), event.timestamp, tries=attempt.tries)
        if kept is None:
            return False
        self.write_health.waiting += 1
        return True

    async def _close_intent(self, event: AuditEvent, attempt: _WriteAttempt) -> None:
        """Keep a result for an intent that stopped its action and that can have landed.

        The audit trail otherwise holds an intent of an action that never ran.
        """
        payload = event.payload
        intent = event.kind == "tool_call" and payload.get("phase") == "intent"
        if self.outbox is None or not intent or not attempt.tries:
            return
        result = {
            **payload,
            "phase": "result",
            "ok": False,
            "sent": False,
            "error": "The audit write of the intent got no answer, so soc-ai stopped the action.",
        }
        saved = {**_saved_event(event), "kind": "tool_result", "payload": result}
        await self.outbox.keep(saved, event.timestamp, tries=attempt.tries, if_landed=True)

    async def _keep_cancelled(
        self, event: AuditEvent, attempt: _WriteAttempt, *, mutating: bool
    ) -> None:
        """The record of a task that was cancelled inside its audit write.

        The caller of a mutating record never reached its action.
        """
        if mutating:
            await self._close_intent(event, attempt)
        elif not await self._keep(event, attempt):
            self.write_health.dropped += 1

    async def _shielded(self, work: Coroutine[Any, Any, None]) -> None:
        """Do *work* to its end, also when a second cancel stops the wait for it."""
        task = asyncio.create_task(work)
        self._saves.add(task)
        task.add_done_callback(self._saves.discard)
        await asyncio.shield(task)

    def _redact(self, event: AuditEvent) -> None:
        """Apply ``AUDIT_REDACT`` in place. It comes before the save in the outbox."""
        if not self._settings.audit_redact:
            return
        event.payload, was_redacted = redact_value(event.payload)
        if event.reasoning_trace is not None:
            event.reasoning_trace, trace_redacted = redact_value(event.reasoning_trace)
            was_redacted = was_redacted or trace_redacted
        event.redacted = was_redacted

    async def _bounded(
        self, event: AuditEvent, attempt: _WriteAttempt, *, mutating: bool
    ) -> _NotLandedError | None:
        """One bounded write. None when the record landed, else why it did not."""
        budget = self._write_timeout_s(mutating=mutating)
        try:
            async with asyncio.timeout(budget):
                await self._write(event, attempt)
        except _NotLandedError as failed:
            return failed
        except TimeoutError as exc:
            if attempt.request_in_flight:
                # A record may have landed under a seq this logger does not know
                # it used; re-read the head before stamping the next one.
                self._head_uncertain = True
            return _NotLandedError(
                "timeout",
                exc,
                stopped=(
                    "The audit write for a mutating action did not answer in %.1f s. "
                    "Fail-closed is on, so soc-ai stops the action. The event type is %s, "
                    "and the seq is %s. soc-ai does not know whether the record landed.",
                    budget,
                    event.kind,
                    event.seq,
                ),
                dropped=(
                    "An audit write did not answer in %.1f s, so soc-ai drops the record. The "
                    "event type is %s, and the seq is %s. soc-ai does not know whether the "
                    "record landed in the index.",
                    budget,
                    event.kind,
                    event.seq,
                ),
            )
        self.write_health.note_ok()
        return None

    async def _head_for_write(self) -> None:
        """Read the chain head for one record. Raises when the record is deferred.

        A deferred record follows the fail policy of :meth:`log`. The head
        stays unknown, so the next write reads it again. A failed read with no
        head held gets :data:`_HEAD_READ_ATTEMPTS` reads, with a short pause
        between them.
        """
        for read in range(_HEAD_READ_ATTEMPTS):
            try:
                await self._ensure_chain_head()
                return
            except _HeadUnreadable as e:
                if read + 1 < _HEAD_READ_ATTEMPTS:
                    await self._claim_backoff(read)
                    continue
                raise _NotLandedError(
                    e.failure,
                    e.cause,
                    stopped=(
                        "soc-ai cannot read the audit chain head, so it cannot place the "
                        "audit record. Fail-closed is on, so soc-ai stops the action. The "
                        "next write reads the head again. Reason: %s",
                        e.cause,
                    ),
                    dropped=(
                        "soc-ai drops an audit record, because it cannot read the audit "
                        "chain head. The next write reads the head again. Reason: %s",
                        e.cause,
                    ),
                ) from e
            except GridPartialResultsError as e:
                # A half-read audit index with no head to fall back on: there is
                # no trustworthy seq to stamp, and a guessed one manufactures a
                # permanent false TAMPER (see _ensure_chain_head).
                raise _NotLandedError(
                    "partial_read",
                    e,
                    stopped=(
                        "soc-ai cannot recover the audit chain head, because the grid "
                        "read only part of the audit index. Fail-closed is on, so "
                        "soc-ai stops the action. Reason: %s",
                        e,
                    ),
                    dropped=(
                        "soc-ai drops an audit record, because it cannot read the audit "
                        "chain head. The grid read only part of the audit index, and "
                        "soc-ai does not guess a seq. Reason: %s",
                        e,
                    ),
                ) from e

    @staticmethod
    def _write_failed(event: AuditEvent, exc: BaseException) -> _NotLandedError:
        """A write that the grid refused or did not answer."""
        return _NotLandedError(
            classify_failure(exc, shard_limit=_shard_limit_refused(exc)),
            exc,
            stopped=(
                "The audit write for a mutating action failed. Fail-closed "
                "is on, so soc-ai stops the action. Reason: %s",
                exc,
            ),
            # The event type names the action that lost its record.
            dropped=(
                "An audit write failed, so soc-ai drops the record. The event type "
                "is %s, and the seq is %s. Reason: %s",
                event.kind,
                event.seq,
                exc,
            ),
            permanent=_refused_for_good(exc),
        )

    async def _write(self, event: AuditEvent, attempt: _WriteAttempt) -> None:
        """Chain-stamp and index one event. Bounded by :meth:`_bounded`.

        Returns when the record is in the index. Raises
        :class:`_NotLandedError` for each other end.
        """
        monthly = self._index_for(event.timestamp)

        if attempt.tries:
            try:
                if await self.tries_landed(attempt.tries):
                    self._head_uncertain = True
                    return
            except Exception as e:
                raise self._write_failed(event, e) from e

        # Stamp the hash chain under the lock so the seq/prev_hash/hash are
        # assigned atomically and the in-memory head advances exactly once per
        # successfully-built record. The ES write happens inside the lock too so
        # the head only advances for a record we actually attempt to persist in
        # chain order (concurrency is low — one investigation at a time).
        async with self._chain_lock:
            # Inside the lock, not before it. The template install is a
            # once-per-process await that only the FIRST writer pays for, and
            # outside the lock it lets every later writer overtake that one:
            # the record with the earliest timestamp then carries a higher seq
            # than records written after it. The verifier fetches
            # timestamp-ascending and starts a new epoch at every seq 0
            # (soc_ai.audit.verify._partition_epochs), so that inversion cuts
            # one healthy chain into two and reports a break that never
            # happened. Measured on a test grid: twelve concurrent first
            # writes, 180 records, zero duplicate seqs, and "TAMPER, 2 epochs,
            # both broken" purely from this ordering.
            await self._ensure_template()
            for claim_attempt in range(_SEQ_CLAIM_ATTEMPTS):
                await self._head_for_write()
                seq = self._seq + 1
                prev_hash = self._last_hash
                event.seq = seq
                event.prev_hash = prev_hash

                body: dict[str, Any] = event.model_dump(mode="json")
                content = {k: v for k, v in body.items() if k != "hash"}
                digest = compute_hash(content, prev_hash)
                event.hash = digest
                body["hash"] = digest

                try:
                    await self._create_record(monthly, seq, body, attempt)
                except Exception as e:
                    attempt.request_in_flight = False
                    if _seq_already_claimed(e):
                        # Another writer holds this seq. Not a failure: find out
                        # where the chain actually is and claim the next one. In
                        # the index that refused the claim, which in the
                        # shard-limit fallback is not the monthly one.
                        held = await self._resync_after_claim_conflict(attempt.index, seq)
                        if held & {digest, *(t["hash"] for t in attempt.tries)}:
                            # An earlier request for this record got no answer,
                            # and the record is there.
                            return
                        if attempt.late and not held:
                            # soc-ai cannot see who holds the seq. It can be
                            # this record, so a next claim could write it twice.
                            raise self._write_failed(event, e) from e
                        if held:
                            # Another record holds the seq, so no try landed there.
                            place = (attempt.index, seq)
                            attempt.tries[:] = [
                                t for t in attempt.tries if (t["index"], t["seq"]) != place
                            ]
                        await self._claim_backoff(claim_attempt)
                        continue
                    # Do NOT advance the chain head: this record was not
                    # persisted, so the next record links from the same prev.
                    raise self._write_failed(event, e) from e

                # Persisted — advance the in-memory head.
                attempt.request_in_flight = False
                self._seq = seq
                self._last_hash = digest
                return

            # Every seq this record reached for was already taken. Forcing it
            # in at a seq someone else holds is what "tamper detected" is made
            # of, so the chain wins.
            raise _NotLandedError(
                "claim_exhausted",
                None,
                stopped=(
                    "The audit write for a mutating action found no free chain position "
                    "in %d attempts. Fail-closed is on, so soc-ai stops the action. "
                    "The event type is %s.",
                    _SEQ_CLAIM_ATTEMPTS,
                    event.kind,
                ),
                dropped=(
                    "soc-ai drops an audit record, because it found no free chain position "
                    "in %d attempts. The event type is %s. Another writer takes the chain "
                    "positions of this audit index faster than soc-ai.",
                    _SEQ_CLAIM_ATTEMPTS,
                    event.kind,
                ),
            )

    async def _create_record(
        self, monthly: str, seq: int, body: dict[str, Any], attempt: _WriteAttempt
    ) -> None:
        """Create the record at *seq* in the index the trail writes to now.

        That is *monthly*, or the fallback index while the grid has no shard to
        create *monthly* (see :meth:`_enter_fallback`). A refusal for the shard
        limit means the monthly index does not exist and the record did not
        land, so the SAME record, at the same seq and with the same prev_hash,
        goes to the fallback index: the body names no index, so its hash holds
        there too. A refused claim in the fallback index raises the conflict
        like any other, with ``attempt.index`` naming where it happened.

        The same refusal on the fallback index means that index is gone (an
        operator merged or deleted it) and the grid cannot create it again, so
        the listing runs again and the record goes to the newest index left.

        Before the first record goes to *monthly*, :meth:`_ensure_index`
        creates it with the audit mapping. That happens here, after
        :meth:`_ensure_chain_head` has read the head, so the head read never
        meets an index that this logger created empty a moment before. A
        refusal of that create for the shard limit enters the fallback like a
        refused write, and no write to *monthly* is sent.
        """
        target = self._write_target(monthly)
        try:
            if target == monthly:
                await self._ensure_index(monthly)
            await self._send_record(target, seq, body, attempt)
        except Exception as exc:
            if not _shard_limit_refused(exc):
                raise
            fallback = await self._enter_fallback(monthly)
            if fallback is None:
                raise
            await self._send_record(fallback, seq, body, attempt)
            return
        if target == monthly and self._fallback_index is not None:
            _LOGGER.info(
                "The audit records go to the index %s again. The grid created it, so "
                "soc-ai no longer writes to the index %s.",
                monthly,
                self._fallback_index,
            )
            self._fallback_index = None
            self._fallback_retry_at = 0.0
            self.write_health.note_fallback(None)

    async def _send_record(
        self, index: str, seq: int, body: dict[str, Any], attempt: _WriteAttempt
    ) -> None:
        """One ``op_type=create`` request for the record at *seq* into *index*.

        ``request_in_flight`` clears on an answer, success or refusal, and NOT
        on cancellation: a request the bound cut off may have landed, and
        :meth:`log` marks the head unknown for exactly that case. A refused
        monthly create clears it before the fallback lookup, so a bound that
        expires during the lookup does not mark a head unknown for a write
        the grid refused.
        """
        attempt.index = index
        attempt.request_in_flight = True
        # An unanswered request stays in ``tries``: it can have landed.
        sent = {"index": index, "seq": seq, "hash": body["hash"]}
        attempt.tries.append(sent)
        try:
            await self._elastic._client.index(
                index=index,
                id=_doc_id(seq),
                op_type="create",
                body=body,
            )
        except Exception as exc:
            attempt.request_in_flight = False
            # A refused claim proves nothing by itself: the grid client repeats a
            # request with no answer, so the holder of the seq can be this record.
            if _answered(exc) and not _seq_already_claimed(exc):
                attempt.tries.remove(sent)
            raise
        attempt.request_in_flight = False

    def _write_target(self, monthly: str) -> str:
        """The fallback index until its retry time, then the monthly index."""
        if self._fallback_index is not None and self._clock() < self._fallback_retry_at:
            return self._fallback_index
        return monthly

    async def _enter_fallback(self, monthly: str) -> str | None:
        """The index to write to while the grid has no shard for *monthly*.

        Called after the grid refused to create *monthly* for the cluster shard
        limit. The audit identity cannot delete an index or raise the limit, so
        it cannot free a shard; what it can do is keep the trail in an index
        that already exists. It lists ``{alias}-*`` and takes the newest index
        of this trail (see :func:`_audit_index_key`). The hash chain needs
        nothing more: the head is in memory or re-read across ``{alias}-*``,
        the seq claim is the ``_id`` create in whichever index the record goes
        to, and :func:`~soc_ai.audit.verify.verify_audit_chain` reads every
        index of the pattern, so a record in an older index links like any other.

        Returns None when no audit index exists, or the listing fails. The
        caller then raises the refusal, and the usual fail policy applies:
        under fail-closed a mutating write aborts, as before this fallback.

        One WARNING when the fallback starts, a reminder every
        :data:`_FALLBACK_REMINDER_S`, and DEBUG for each retry between: the
        operator learns the cause and the remedy once, not once per record.
        """
        alias = self._settings.audit_index_alias
        try:
            resp = await self._elastic._client.indices.resolve_index(name=f"{alias}-*")
        except Exception as e:
            return self._listing_failed(monthly, e)
        self._listing_warned_at = None
        fallback = _newest_audit_index(alias, _resolved_indices(resp))
        if fallback is None or fallback == monthly:
            # No audit index, or the monthly one came into existence since the
            # refusal: either way there is no fallback to enter.
            return fallback
        now = self._clock()
        self._fallback_retry_at = now + _FALLBACK_RETRY_S
        if fallback != self._fallback_index:
            self._fallback_index = fallback
            self._fallback_warned_at = now
            self.write_health.note_fallback(fallback, monthly)
            _LOGGER.warning(
                "The grid refused to create the audit index %s, because the cluster has "
                "no free shard. soc-ai writes the audit records to the index %s until a "
                "shard is free. %s",
                monthly,
                fallback,
                self._shard_fix(fallback),
            )
        elif now - self._fallback_warned_at >= _FALLBACK_REMINDER_S:
            self._fallback_warned_at = now
            _LOGGER.warning(
                "The audit records still go to the index %s. The grid has no free shard "
                "for the audit index %s. %s",
                fallback,
                monthly,
                self._shard_fix(fallback),
            )
        else:
            _LOGGER.debug(
                "audit index %s still refused for the shard limit; writing to %s",
                monthly,
                fallback,
            )
        return fallback

    def _shard_fix(self, fallback: str) -> str:
        """The fix of the fallback for the operator, by the name of the fallback index.

        The merge script merges daily audit indices. A daily fallback index
        says that some exist. A monthly fallback index says nothing of them,
        and the merge then can free no shard (review 2026-12-12).
        """
        key = _audit_index_key(self._settings.audit_index_alias, fallback)
        if key is not None and key[2] != 32:
            return (
                "Run scripts/consolidate-audit-indices.sh on the SO manager to merge the "
                "daily audit indices and free shards."
            )
        return "Free shards on the grid. See docs/SECURITY-ONION-SETUP.md, section Shard limit."

    def _listing_failed(self, monthly: str, exc: BaseException) -> str | None:
        """The index to write to when the listing of the audit indices failed.

        A fallback index this logger already writes to is still the best
        target: the retry of the monthly index was refused, and one failed
        listing must not stop the action that index would have taken. With no
        known index there is nothing to write to, and the caller raises.

        One WARNING for each series of failed listings, then one an hour:
        each failed write already logs its own line.
        """
        now = self._clock()
        warn = (
            self._listing_warned_at is None or now - self._listing_warned_at >= _FALLBACK_REMINDER_S
        )
        if warn:
            self._listing_warned_at = now
        known = self._fallback_index
        if known is not None:
            self._fallback_retry_at = now + _FALLBACK_RETRY_S
            if warn:
                _LOGGER.warning(
                    "The grid has no free shard for the audit index %s. soc-ai cannot list "
                    "the audit indices, so it writes to the index %s again. Reason: %s",
                    monthly,
                    known,
                    exc,
                )
            return known
        if warn:
            _LOGGER.warning(
                "The grid has no free shard for the audit index %s. soc-ai cannot list "
                "the audit indices, so it has no index to write to. Reason: %s",
                monthly,
                exc,
            )
        else:
            _LOGGER.debug("audit index listing failed again: %s", exc)
        return None

    async def _claim_backoff(self, attempt: int) -> None:
        """Pause before re-claiming, so the writer ahead can finish its burst.

        See :data:`_CLAIM_BACKOFF_BASE_S` for why a refused claim needs a pause
        at all. Bounded and randomised; the whole thing is spent inside the
        caller's write budget, so it stays in the tens of milliseconds.
        """
        ceiling = min(_CLAIM_BACKOFF_BASE_S * (2**attempt), _CLAIM_BACKOFF_CAP_S)
        await asyncio.sleep(random.uniform(0.0, ceiling))  # noqa: S311 - not a secret

    async def _resync_after_claim_conflict(self, index_name: str, seq: int) -> set[str]:
        """Catch up to whichever writer won the race for *seq*. The hashes that it read.

        Reads the run of records starting at *seq* by ``_id`` in one multi-get.
        Two properties of that call are the point of it. It is REALTIME in
        Elasticsearch (a get reads the translog), so it can see records the
        near-real-time search in :meth:`_ensure_chain_head` cannot yet — a
        writer whose search keeps landing in the refresh window would otherwise
        re-claim the same taken seq on every attempt and stand still. And it
        reads a SPAN rather than one document, so a writer that lost a race to
        a burst catches up in one round trip instead of crawling forward one
        seq per attempt while the winner keeps writing. Crawling is how a loser
        exhausts its retry budget and gets its record dropped.

        Only a CONTIGUOUS run is adopted. A gap in the ids means some seq
        between here and there was never written, and jumping over it would
        leave the chain missing a link, which
        :func:`~soc_ai.audit.chain.verify_chain` reports exactly as loudly as a
        duplicate. Better to re-claim the gap.

        Best-effort: a probe that fails or answers nothing usable leaves the
        head marked unknown, so the next attempt falls back to a search. It
        never moves the head backwards.
        """
        ids = [_doc_id(seq + offset) for offset in range(_CLAIM_PROBE_SPAN)]
        try:
            resp = await self._elastic._client.mget(index=index_name, ids=ids)
        except Exception as e:
            _LOGGER.debug(
                "The audit seq %s is taken, and soc-ai cannot read the records at it. "
                "Reason: %s. soc-ai reads the chain head again.",
                seq,
                e,
            )
            self._head_uncertain = True
            return set()
        advanced = False
        run = 0
        hashes: set[str] = set()
        for doc in _mget_docs(resp):
            src = _doc_source(doc)
            found_seq = src.get("seq")
            found_hash = src.get("hash")
            if not isinstance(found_seq, int) or not isinstance(found_hash, str):
                break  # gap in the run — stop here and re-claim it
            run += 1
            hashes.add(found_hash)
            if found_seq > self._seq:
                self._seq = found_seq
                self._last_hash = found_hash
                advanced = True
        if not advanced:
            # The seq is taken but nothing readable sits at or past our head:
            # fall back to a full head re-read on the next attempt.
            self._head_uncertain = True
        elif run >= _CLAIM_PROBE_SPAN:
            # Every id of the span is taken, so the chain may run on far past
            # it. Walking one span per attempt costs a write per 128 records
            # (a genesis start in a month that holds an epoch), so the next
            # attempt asks the search for the head. The head only moves
            # forward, so a stale answer costs nothing.
            self._head_behind = True
        return hashes

    async def log_kind(
        self,
        session_id: str,
        kind: str,
        payload: dict[str, Any],
        *,
        user: str = "unknown",
        approved_by: str | None = None,
        reasoning_trace: str | None = None,
        model_alias: str | None = None,
        reasoning_mode: str | None = None,
        mutating: bool = False,
    ) -> None:
        """Convenience wrapper - construct and index a single :class:`AuditEvent`.

        Pass ``mutating=True`` for an SO-state-changing write (ack/escalate/
        comment/auto-ack) so the fail-closed policy applies; leave it False for
        read/triage/enrichment events. ``approved_by`` records the resolved
        approver identity on a write-tool execution (None elsewhere).
        """
        event = AuditEvent(
            session_id=session_id,
            user=user,
            approved_by=approved_by,
            timestamp=datetime.now(UTC),
            kind=kind,  # type: ignore[arg-type]
            payload=payload,
            reasoning_trace=reasoning_trace,
            model_alias=model_alias,
            reasoning_mode=reasoning_mode,
        )
        await self.log(event, mutating=mutating)
