"""``query_events_oql`` tool: validated OQL search against the SO events index.

This is the lowest-friction way for the agent to read events. It parses the OQL
string, validates against the field whitelist, translates to Elasticsearch DSL,
wraps with the requested time-range filter, and dispatches via
:class:`ElasticClient`.

The tool decorator + registration happen in step 5 of the v1 roadmap; this
module exposes a plain ``async def`` so step 5 can wrap it without restructuring.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, get_args

from soc_ai.config import Settings
from soc_ai.so_client import fields, query_forms
from soc_ai.so_client.elastic import ElasticClient, EsSearchResult
from soc_ai.so_client.oql import (
    And,
    BareValue,
    Count,
    FilterNode,
    GroupBy,
    Head,
    OqlAst,
    Or,
    QuotedValue,
    Term,
    _safe_agg_name,
    ast_to_es_dsl,
    filter_to_dsl,
    parse_oql,
    validate_oql,
)
from soc_ai.so_client.widen import Widening, widen_filter
from soc_ai.tools._field_check import CheckedField, absent_field_note
from soc_ai.tools._registry import tool
from soc_ai.tools._synth_scope import SynthScope, synth_scope_must_not

_LOGGER = logging.getLogger(__name__)

# Hard ceiling on the requested window. This is an LLM-callable read tool —
# alert-embedded text is in-scope prompt-injection surface, so an unbounded
# time_range_minutes lets the agent turn a scoped query into a full-history ES
# scan against the same cluster the live SO grid depends on. 43_200m (30 days)
# comfortably covers the widest legitimate window (the eval sampler's default
# is 10_080m = 7 days) while bounding worst-case query cost.
_MAX_TIME_RANGE_MINUTES = 43_200

# Same 2048-char ceiling the HTTP q params enforce. parse_oql is a synchronous
# lark parse; an agent steered into emitting a 30k-term OQL would otherwise burn
# ~1s of event loop here. Bound it before the parse, agent trust boundary or not.
_MAX_OQL_LEN = 2048

# Reserved aggregation names carrying the count's own composition. Prefixed and
# suffixed so no OQL `groupby` can collide: the compiler names its aggs
# `by_<field>` and the field whitelist admits no underscores at the front.
_COMPOSITION_AGG = "__soc_ai_counted_by_dataset__"
_COMPOSITION_FALLBACK_AGG = "__soc_ai_counted_by_event_dataset__"

# The bucket label for documents the chosen field does not name. On a grid
# without data streams `data_stream.dataset` is unmapped and EVERY document
# lands here, which is what makes the fallback necessary rather than optional.
_UNLABELLED = "(no dataset field)"

_COUNTED_NOTE = (
    "total and every bucket doc_count above count DOCUMENTS, not sessions, "
    "connections or hosts. The events index is a superset of every sensor: one "
    "session emits many documents, because a flow record is re-emitted per "
    "interval, so a document count is not a session count. Read by_dataset "
    "before describing this number, and count distinct source.port or "
    "network.community_id if you need sessions."
)


def _composition_aggs() -> dict[str, Any]:
    """Two cheap terms aggs so the count can name the sensors that produced it.

    Both run because neither field is universal. Data-stream deployments
    populate ``data_stream.dataset`` on everything and ``event.dataset`` on only
    some (packetbeat's flow records carry no ``event.dataset`` at all — 348 of
    the 353 documents in the measured defect). Classic-index deployments are the
    other way round. ``_counted_descriptor`` picks whichever named more of them.
    """
    return {
        _COMPOSITION_AGG: {
            "terms": {"field": "data_stream.dataset", "size": 10, "missing": _UNLABELLED}
        },
        _COMPOSITION_FALLBACK_AGG: {
            "terms": {"field": "event.dataset", "size": 10, "missing": _UNLABELLED}
        },
    }


def _pairs(agg: Any) -> list[dict[str, Any]]:
    if not isinstance(agg, dict):
        return []
    buckets = agg.get("buckets")
    if not isinstance(buckets, list):
        return []
    return [
        {"dataset": str(b["key"]), "documents": int(b["doc_count"])}
        for b in buckets
        if isinstance(b, dict) and "key" in b and "doc_count" in b
    ]


def _named(pairs: list[dict[str, Any]]) -> int:
    """Documents this field actually put a name to."""
    return sum(p["documents"] for p in pairs if p["dataset"] != _UNLABELLED)


def _counted_descriptor(
    aggregations: dict[str, Any] | None, index_pattern: str
) -> dict[str, Any] | None:
    """Build the ``counted`` payload and strip the reserved aggs in place.

    Returns ``None`` only when neither reserved agg came back, which means the
    caller did not ask for them or ES declined — the descriptor never guesses.
    """
    if not aggregations:
        return None
    primary = _pairs(aggregations.pop(_COMPOSITION_AGG, None))
    fallback = _pairs(aggregations.pop(_COMPOSITION_FALLBACK_AGG, None))
    if not primary and not fallback:
        return None
    chosen = primary if _named(primary) >= _named(fallback) else fallback
    return {
        "unit": "documents",
        "index_pattern": index_pattern,
        "by_dataset": chosen,
        "note": _COUNTED_NOTE,
    }


# The OQL grammar has no time bucket: a `groupby` builds `terms` aggregations
# only (soc_ai.so_client.oql._build_terms_aggs), so the note names no per-day
# or per-hour form.
_SAMPLE_NOTE = (
    "These {returned} hits are a sample of {total} records. A statement about all "
    "records needs an aggregation. Add `| groupby <field>` to count a property over "
    "all records."
)


def _sample_descriptor(returned: int, total: int, lower_bound: bool) -> dict[str, Any] | None:
    """The ``sample`` payload of a plain query that returned fewer hits than its total.

    None when the hits are every record. The model read 30 hits of 103
    records on production and stated two facts about all 103 that were false.
    """
    if returned >= total:
        return None
    counted = f"at least {total}" if lower_bound else str(total)
    return {
        "returned": returned,
        "total": total,
        "note": _SAMPLE_NOTE.format(returned=returned, total=counted),
    }


# The fields that say WHICH documents a query reads. A term on one of them is
# the dataset of the query, so the field check counts inside it.
_SCOPE_FIELDS: frozenset[str] = frozenset({*fields.DATASET_NAME_FIELDS, "event.module"})
# Fields that every document holds. A zero on one of them is a zero on the value.
_NEVER_CHECKED: frozenset[str] = frozenset({"@timestamp", "_id", "_score"})


def _is_scope_term(node: FilterNode) -> bool:
    return isinstance(node, Term) and node.field in _SCOPE_FIELDS


def _scope_nodes(node: FilterNode) -> list[FilterNode]:
    """The dataset terms that every match of the filter must satisfy.

    A term on a dataset field at the top level of the filter, or under a
    top-level AND. An OR counts only when each of its branches is a dataset
    term. A dataset term under a NOT or beside a different branch of an OR
    does not bound the query, so it is not part of the scope.
    """
    if _is_scope_term(node):
        return [node]
    if isinstance(node, And):
        return [found for child in node.children for found in _scope_nodes(child)]
    if isinstance(node, Or) and node.children and all(_is_scope_term(c) for c in node.children):
        return [node]
    return []


def _scope_labels(nodes: list[FilterNode]) -> list[str]:
    """The dataset values of the scope, for the text of the note."""
    labels: dict[str, None] = {}
    stack: list[FilterNode] = list(nodes)
    while stack:
        node = stack.pop(0)
        if isinstance(node, Or):
            stack.extend(node.children)
        elif isinstance(node, Term) and isinstance(node.value, BareValue | QuotedValue):
            labels.setdefault(node.value.text, None)
    return list(labels)


def _positive_fields(node: FilterNode) -> set[str]:
    """The fields that the filter requires a value of.

    A field under a NOT is absent from the answer. A NOT on a field that no
    document holds matches every document, so that field cannot cause a zero.
    """
    if isinstance(node, Term):
        return {node.field}
    if isinstance(node, And | Or):
        return {name for child in node.children for name in _positive_fields(child)}
    return set()


def _empty_groupby_fields(aggregations: dict[str, Any] | None, groupby: GroupBy) -> tuple[str, ...]:
    """The groupby fields from the first level that returned no bucket."""
    level: list[dict[str, Any]] = [aggregations or {}]
    for depth, name in enumerate(groupby.fields):
        key = "by_" + _safe_agg_name(name)
        buckets = [
            bucket
            for holder in level
            for bucket in ((holder.get(key) or {}).get("buckets") or [])
            if isinstance(bucket, dict)
        ]
        if not buckets:
            return groupby.fields[depth:]
        level = buckets
    return ()


def _fields_to_check(ast: OqlAst, result: EsSearchResult, widening: Widening) -> list[CheckedField]:
    """The named fields of a zero-hit result, or an empty list.

    A filter field is checked when the query matched no document. A groupby
    field is checked when its level returned no bucket, which also occurs when
    the filter matched documents.

    A filter field is checked under the names that the query tested
    (``widening.names``). ``event.kind:alert`` runs as both alert labels, so a
    dataset that holds ``tags`` and no ``event.kind`` did get a real test, and
    its zero is a zero on the value.
    """
    checked: dict[CheckedField, None] = {}
    if result.total == 0:
        for name in sorted(_positive_fields(ast.filter_) - _SCOPE_FIELDS - _NEVER_CHECKED):
            tested = widening.names.get(name, (name,))
            checked.setdefault(CheckedField(name=name, names=tested, widened=True), None)
    groupby = next((stage for stage in ast.pipes if isinstance(stage, GroupBy)), None)
    if groupby is not None:
        for name in _empty_groupby_fields(result.aggregations, groupby):
            if name not in _SCOPE_FIELDS and name not in _NEVER_CHECKED:
                checked.setdefault(
                    CheckedField(name=name, names=fields.same_value_names(name), widened=False),
                    None,
                )
    return list(checked)


WindowMode = Literal["around", "before"]

_AROUND_NOTE = (
    "This window is CENTRED on the alert: half of it is BEFORE the alert and "
    "half AFTER. It is not 'the last {minutes} minutes'. It reaches back only "
    "{half} minutes. For a how-often / how-many-in-the-last-N question, ask "
    "again with window_mode='before', which puts the whole span behind the "
    "alert."
)
_BEFORE_NOTE = (
    "The whole {minutes}-minute span sits BEHIND the alert, ending at its "
    "`@timestamp`. Nothing after the alert is counted."
)
_NOW_NOTE = (
    "Counted back from the query clock, not from an alert. The whole "
    "{minutes}-minute span ends now."
)


def _build_time_filter(
    time_range_minutes: int,
    time_anchor: datetime | None,
    window_mode: WindowMode = "around",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build an ES range filter on @timestamp, and a description of it.

    Three shapes, two of them anchored:

    - **around** (the default, and what an alert-anchored caller usually
      wants): ``[anchor - half, anchor + half]`` where ``half`` is half of
      ``time_range_minutes``. This answers "what happened around this alert" —
      the minutes before it are the setup, the minutes after it are what
      followed. Most batch-eval alerts are minutes-to-days old, so a
      now-relative window would return empty and burn retask rounds.
    - **before**: ``[anchor - time_range_minutes, anchor]``. This answers "how
      often does this happen", which is a different question. Under the centred
      window it was silently answered over half the requested span, and for a
      live alert the forward half is empty, so a day's prevalence came back as
      half a day's.
    - **now-relative**: with no anchor there is nothing to centre on, so both
      modes fall back to ``[now - time_range_minutes, now]``. Live-monitoring
      callers (CLI / WebUI) take this path; the orchestrator's tool wrappers
      anchor on the alert.

    The second element is the window descriptor handed back to the caller. A
    count is only meaningful next to the span it was counted over, and the
    reader here has already been observed reporting a half-window figure as a
    full day's.
    """
    if window_mode not in get_args(WindowMode):
        raise ValueError(
            f"window_mode must be one of {sorted(get_args(WindowMode))}, got {window_mode!r}"
        )
    before: int | float
    after: int | float
    bounds: dict[str, str] = {}
    if time_anchor is None:
        gte, lte = f"now-{time_range_minutes}m", "now"
        before, after = time_range_minutes, 0
        note = _NOW_NOTE.format(minutes=time_range_minutes)
        mode = "now_relative"
        # The two UTC bounds at query time, so a count from this window can
        # name its window (change D). The filter stays relative.
        end = datetime.now(UTC).replace(microsecond=0)
        bounds = {
            "start_utc": _utc_z(end - timedelta(minutes=time_range_minutes)),
            "end_utc": _utc_z(end),
        }
    elif window_mode == "before":
        gte = (time_anchor - timedelta(minutes=time_range_minutes)).isoformat()
        lte = time_anchor.isoformat()
        before, after = time_range_minutes, 0
        note = _BEFORE_NOTE.format(minutes=time_range_minutes)
        mode = "before"
    else:
        half = timedelta(minutes=time_range_minutes / 2)
        gte = (time_anchor - half).isoformat()
        lte = (time_anchor + half).isoformat()
        halved = time_range_minutes / 2
        # An odd request splits into a half-minute; report it as it was applied
        # rather than rounding the descriptor away from the filter.
        before = after = int(halved) if halved.is_integer() else halved
        note = _AROUND_NOTE.format(minutes=time_range_minutes, half=before)
        mode = "around"
    descriptor = {
        "mode": mode,
        "gte": gte,
        "lte": lte,
        "requested_minutes": time_range_minutes,
        "minutes_before_anchor": before,
        "minutes_after_anchor": after,
        "note": note,
        **bounds,
    }
    return {"range": {"@timestamp": {"gte": gte, "lte": lte}}}, descriptor


async def _field_types(
    elastic: ElasticClient, index: str, names: set[str]
) -> query_forms.FieldTypes | None:
    """The field types of ``names`` over ``index``, or ``None`` with no answer.

    No answer covers a grid that refuses the read and a client double that has
    no ``field_types``: the query then goes as written.
    """
    if not names:
        return None
    try:
        types = await elastic.field_types(index, names)
    except Exception as exc:
        _LOGGER.info("field types of %s not read (the query goes as written): %r", index, exc)
        return None
    return types if isinstance(types, dict) else None


def _utc_z(at: datetime) -> str:
    """An aware time as ISO UTC with a ``Z`` suffix."""
    return at.astimezone(UTC).isoformat().replace("+00:00", "Z")


@tool(
    read_only=True,
    description="Run a validated OQL query against the SO events index.",
)
async def query_events_oql(
    query: str,
    *,
    elastic: ElasticClient,
    settings: Settings,
    time_range_minutes: int = 1440,
    max_results: int = 100,
    time_anchor: datetime | None = None,
    window_mode: WindowMode = "around",
    include_synth: SynthScope = False,
    widen_names: bool = True,
    rewrite_forms: bool = True,
) -> EsSearchResult:
    """Run a validated OQL query against ``settings.events_index_pattern``.

    Args:
        query: The OQL query string. May include pipe stages (``groupby``,
            ``sortby``, ``head``, ``count``).
        elastic: An :class:`ElasticClient` for dispatching to the SO ES cluster.
        settings: The application :class:`Settings` (used for the index pattern).
        time_range_minutes: Window size in minutes. Default 1440 = 24h, capped
            at ``_MAX_TIME_RANGE_MINUTES`` (43_200 = 30 days).
        max_results: Hard cap on returned hits (or ``head N`` limit). The
            validator rejects ``head`` stages that exceed this value.
        time_anchor: When set, anchor the window on this timestamp instead of
            the now-relative default. The orchestrator passes
            ``alert.timestamp`` here so batch-eval queries actually find
            evidence; CLI/WebUI callers usually leave it ``None`` for live
            monitoring.
        window_mode: How the window sits on the anchor. ``"around"`` (default)
            centres it, ``[anchor - rng/2, anchor + rng/2]``, which answers
            "what happened around this alert". ``"before"`` puts the whole
            span behind the anchor, ``[anchor - rng, anchor]``, which is what
            "how often in the last N" means. Ignored with no anchor, where the
            window is ``[now - rng, now]`` either way.
        widen_names: When true, a filter term reads every name of its field,
            both dataset name fields and both alert labels
            (:func:`soc_ai.so_client.widen.widen_filter`). The Sigma dry run
            passes false, because it must test the rule as written.
        rewrite_forms: When true, a wildcard of whole octets on an ``ip``
            field becomes the CIDR and a time with a space on a ``date`` field
            becomes ISO 8601 (:func:`soc_ai.so_client.query_forms.rewrite`).
            :attr:`EsSearchResult.rewrites` states each one. The Sigma dry run
            passes false for the reason of ``widen_names``.

    Returns:
        An :class:`EsSearchResult`. For ``groupby`` queries the response holds
        the bucketed aggregation under :attr:`EsSearchResult.aggregations` and
        :attr:`hits` is empty; for plain queries, ``hits`` carries the
        documents and ``aggregations`` is ``None``. :attr:`window` always names
        the span the totals were counted over. :attr:`field_note` is set on
        a zero-hit result when no document in the dataset and the window holds
        a field that the query names.
    """
    # Before the cheap-to-fail range checks so a bad mode is reported as a bad
    # mode rather than being masked by whichever other argument is also wrong.
    if window_mode not in get_args(WindowMode):
        raise ValueError(
            f"window_mode must be one of {sorted(get_args(WindowMode))}, got {window_mode!r}"
        )
    if time_range_minutes <= 0:
        raise ValueError(f"time_range_minutes must be positive, got {time_range_minutes}")
    if time_range_minutes > _MAX_TIME_RANGE_MINUTES:
        raise ValueError(
            f"time_range_minutes must be <= {_MAX_TIME_RANGE_MINUTES}, got {time_range_minutes}"
        )

    if len(query) > _MAX_OQL_LEN:
        raise ValueError(f"query must be <= {_MAX_OQL_LEN} chars, got {len(query)}")
    ast = parse_oql(query)
    validate_oql(ast, max_results=max_results)
    # One value has several field names, so a filter on one name reads each
    # name (soc_ai.so_client.widen). The Sigma dry run turns this off: Security
    # Onion matches the name that a rule holds.
    index = settings.events_index_pattern
    # The field types of the grid decide the forms that the grid takes
    # (soc_ai.so_client.query_forms). One cached field-caps read, only for a
    # query that has such a form.
    types = await _field_types(
        elastic, index, query_forms.fields_to_type(ast, rewrite=rewrite_forms)
    )
    rewrites: tuple[str, ...] = ()
    if rewrite_forms:
        rewritten = query_forms.rewrite(ast, types)
        ast, rewrites = rewritten.ast, rewritten.notes
    unmapped_type = query_forms.sort_unmapped_type(ast, types, index=index)
    widening = widen_filter(ast.filter_) if widen_names else Widening(filter_=ast.filter_)
    body = ast_to_es_dsl(
        replace(ast, filter_=widening.filter_),
        default_size=max_results,
        sort_unmapped_type=unmapped_type,
    )

    time_filter, window = _build_time_filter(time_range_minutes, time_anchor, window_mode)
    wrapped_bool: dict[str, Any] = {
        "must": [body["query"]],
        "filter": [time_filter],
    }
    # Synthetic-eval kill-switch: by default, every OQL query excludes docs
    # tagged with synth.scenario_id, so synth-TP fixtures cannot leak
    # into prod responses or the eval sampler's view of "real" alerts.
    # A batch-eval caller passes its scenario id so only that scenario's
    # own plants join the results; the hunt-journey eval passes True.
    synth_must_not = synth_scope_must_not(include_synth)
    if synth_must_not:
        wrapped_bool["must_not"] = synth_must_not
    wrapped_query = {"bool": wrapped_bool}

    # Groupby/Count queries set size=0; preserve that.
    has_aggregating_stage = any(isinstance(s, GroupBy | Count) for s in ast.pipes)
    has_head = any(isinstance(s, Head) for s in ast.pipes)
    effective_size = body.get("size", max_results)
    if not has_aggregating_stage and not has_head:
        effective_size = min(effective_size, max_results)

    # Ask for the composition alongside whatever the model asked for, then hand
    # it back under its own key. The model sees one groupby because it wrote
    # one; the reserved aggs never reach `result.aggregations`.
    aggs: dict[str, Any] = {**(body.get("aggs") or {}), **_composition_aggs()}

    result = await elastic.search(
        settings.events_index_pattern,
        wrapped_query,
        size=effective_size,
        sort=body.get("sort"),
        aggs=aggs,
        track_total_hits=body.get("track_total_hits"),
    )
    result.counted = _counted_descriptor(result.aggregations, settings.events_index_pattern)
    result.window = window
    if not has_aggregating_stage:
        result.sample = _sample_descriptor(
            len(result.hits), result.total, result.total_is_lower_bound
        )
    # The model sees the form that the grid took, so its next query is right.
    result.rewrites = list(rewrites) or None
    # A query with no aggregating stage documents `aggregations is None`; the
    # reserved keys must not be what makes it a dict.
    if not result.aggregations:
        result.aggregations = None
    # A zero from a field that no document holds is not a zero from a value
    # that no document has. One count, only after a zero, tells them apart.
    if checked := _fields_to_check(ast, result, widening):
        scope = _scope_nodes(ast.filter_)
        result.field_note = await absent_field_note(
            elastic,
            settings.events_index_pattern,
            scope_filters=[
                time_filter,
                *(
                    filter_to_dsl(widen_filter(node).filter_ if widen_names else node)
                    for node in scope
                ),
            ],
            must_not=synth_must_not,
            checked=checked,
            datasets=_scope_labels(scope),
        )
    return result
