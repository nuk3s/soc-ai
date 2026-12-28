"""``prevalence`` tool — local first-seen / novelty oracle (READ-ONLY, ZERO-EGRESS).

Answers the analyst's core triage question — *"has THIS host ever talked to THIS
destination / domain before, and how rare is it?"* — purely from the events index.
No external calls, no API keys, no egress: the verdict is learned entirely from
what Security Onion has already observed on this network.

Three query modes, selected by which optional arg is passed:

- ``peer_ip``  — count flows between ``ip`` and ``peer_ip`` in either direction
  (``{source.ip==ip, destination.ip==peer_ip}`` OR the reverse).
- ``domain``   — count this host's resolutions / SNI / HTTP-Host matches for the
  domain (``dns.query`` / ``ssl.server_name`` / ``http.host``, ECS-first).
- neither      — summarize the host's overall activity over the window.

The return shape is stable across modes::

    {observed, first_seen, last_seen, total_events, distinct_days,
     is_novel, rarity, summary, evidence}

``rarity`` is a coarse human label:

- ``"first-seen"``   — the pairing/domain/host first appears inside the lookback
  window (``is_novel`` is True): no prior baseline, treat as new.
- ``"rare"``         — a genuine handful of events over only a few distinct days.
- ``"concentrated"`` — many events packed into only a few distinct days: a recent
  burst / heavy short-span talker (NOT sparse — do not read as "rare").
- ``"common"``       — seen on many distinct days (an established baseline).

Field resolution is ECS-first (``soc_ai.so_client.fields``) so the same logical
question resolves on a modern Elastic-Agent 9.x grid and on the legacy ``zeek.*``
synth fixtures. The tool NEVER raises: empty data returns a clean
``{observed: False, ...}`` dict; an ES / query error returns
``{error: True, message: ...}``.

**The baseline is this network's, not an import's** (see
:mod:`soc_ai.tools._provenance`). Every number here is a population statistic —
``first_seen`` is a novelty test, ``rarity`` is a rarity test, ``distinct_days``
is the denominator both rest on — so the query counts live telemetry only and
``provenance`` says so in the result. On a grid holding a replayed corpus the
unfiltered version answered about the corpus: an ``is_novel: False, rarity:
"common"`` verdict earned entirely on days a capture file happened to span is a
baseline of somebody else's network, and it reads identically to a real one.
A caller retro-hunting a freshly published indicator across full retention
passes ``provenance="any"`` and gets the old behaviour, deliberately.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from soc_ai.config import Settings
from soc_ai.so_client import fields
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.tools._provenance import (
    LIVE,
    Provenance,
    count_imports,
    denominator_note,
    imports_note,
    provenance_must_not,
)
from soc_ai.tools._registry import tool
from soc_ai.tools._synth_scope import SynthScope, synth_scope_must_not

_LOGGER = logging.getLogger(__name__)

# Distinct-day thresholds for the coarse rarity label. A host/pairing seen on
# only a couple of distinct days is "rare"; one seen on a week-plus of distinct
# days has an established baseline and is "common". These are deliberately
# coarse — the label is a triage hint, not a statistic.
_RARE_MAX_DISTINCT_DAYS = 3

# Event volume above which a short-span pairing is an established/heavy talker,
# not a sparse novelty. "rare" must mean a genuine handful of events — tens or
# thousands crammed into a few days is "concentrated" activity (a recent burst /
# heavy baseline), and labelling that "rare" misleads the model.
_HEAVY_VOLUME_EVENTS = 50

# Cap on the number of distinct-day buckets we materialize. A 90-day window can
# only ever have 90 day-buckets, but pin a hard ceiling so a misconfigured
# lookback can't ask ES for an unbounded histogram.
_MAX_DAY_BUCKETS = 400

# Hard ceiling on the requested window. This is an LLM-callable read tool —
# alert-embedded text is in-scope prompt-injection surface, so an unbounded
# lookback_days lets the agent turn a rarity check into a full-history ES
# scan against the same cluster the live SO grid depends on. 365d comfortably
# covers the widest legitimate baseline (default is 90d) while bounding
# worst-case query cost.
_MAX_LOOKBACK_DAYS = 365

# Domain-match candidate fields, ECS-first. A host "talks to" a domain when it
# resolves it (dns.query), negotiates TLS to it (ssl.server_name / SNI), or
# sends an HTTP request to it (http.host / virtual_host). We OR across all
# candidate field names so the match lands regardless of SO schema version.
_DOMAIN_FIELDS: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            *fields.DNS_QUERY,
            *fields.SSL_SNI,
            *fields.HTTP_HOST,
        )
    )
)


def _peer_query(ip: str, peer_ip: str) -> dict[str, Any]:
    """Match flows between ``ip`` and ``peer_ip`` in either direction."""
    return {
        "bool": {
            "should": [
                {
                    "bool": {
                        "must": [
                            {"term": {"source.ip": ip}},
                            {"term": {"destination.ip": peer_ip}},
                        ]
                    }
                },
                {
                    "bool": {
                        "must": [
                            {"term": {"source.ip": peer_ip}},
                            {"term": {"destination.ip": ip}},
                        ]
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }


def _domain_query(ip: str, domain: str) -> dict[str, Any]:
    """Match this host's events that reference ``domain`` (DNS/SNI/HTTP-Host)."""
    return {
        "bool": {
            "must": [
                {
                    "bool": {
                        "should": [
                            {"term": {"source.ip": ip}},
                            {"term": {"destination.ip": ip}},
                        ],
                        "minimum_should_match": 1,
                    }
                },
                {
                    "bool": {
                        "should": [{"term": {f: domain}} for f in _DOMAIN_FIELDS],
                        "minimum_should_match": 1,
                    }
                },
            ]
        }
    }


def _host_query(ip: str) -> dict[str, Any]:
    """Match every event touching ``ip`` as source or destination."""
    return {
        "bool": {
            "should": [
                {"term": {"source.ip": ip}},
                {"term": {"destination.ip": ip}},
            ],
            "minimum_should_match": 1,
        }
    }


def _lookback_filter(lookback_days: int, anchor: datetime | None) -> dict[str, Any]:
    """Range filter on ``@timestamp`` over the lookback window.

    When ``anchor`` is given (the alert's @timestamp), the window is
    ``[anchor - lookback, anchor]`` so the baseline reflects what was known
    *before and up to* the alert. Without an anchor, fall back to
    ``[now - lookback, now]`` for live-monitoring callers.
    """
    if anchor is not None:
        from datetime import timedelta  # noqa: PLC0415

        gte = (anchor - timedelta(days=lookback_days)).isoformat()
        lte = anchor.isoformat()
        return {"range": {"@timestamp": {"gte": gte, "lte": lte}}}
    return {"range": {"@timestamp": {"gte": f"now-{lookback_days}d", "lte": "now"}}}


def _classify_rarity(distinct_days: int, total_events: int, is_novel: bool) -> str:
    """Coarse human rarity label from day-spread + volume + novelty.

    Two axes kept from contradicting each other: day-SPREAD and event-VOLUME. A
    handful of events over a few days is "rare"; a heavy burst over the SAME few
    days is "concentrated" (recent/heavy, not sparse) — never "rare". Many distinct
    days is "common" (an established baseline) regardless of volume.
    """
    if is_novel:
        return "first-seen"
    if distinct_days <= _RARE_MAX_DISTINCT_DAYS:
        return "concentrated" if total_events >= _HEAVY_VOLUME_EVENTS else "rare"
    return "common"


def _empty_result(summary: str, evidence: dict[str, Any], provenance: Provenance) -> dict[str, Any]:
    """Clean not-observed result (never an error)."""
    return {
        "observed": False,
        "first_seen": None,
        "last_seen": None,
        "total_events": 0,
        "distinct_days": 0,
        "is_novel": False,
        "rarity": "first-seen",
        "provenance": provenance,
        "summary": summary,
        "evidence": evidence,
    }


@tool(
    read_only=True,
    description=(
        "Local first-seen / prevalence oracle: has this host talked to this "
        "dest/domain before, and how rare is it? Learned from the events index "
        "only (no external calls), over this grid's own live telemetry. "
        "Imported captures and replayed corpora are not part of the baseline."
    ),
)
async def prevalence(
    ip: str,
    *,
    elastic: ElasticClient,
    settings: Settings,
    peer_ip: str | None = None,
    domain: str | None = None,
    lookback_days: int = 90,
    time_anchor: datetime | None = None,
    include_synth: SynthScope = False,
    provenance: Provenance = LIVE,
) -> dict[str, Any]:
    """Answer "has THIS host seen THIS dest/domain before, and how rare is it?".

    Queries ``settings.events_index_pattern`` over the last ``lookback_days``
    days and returns a prevalence/novelty summary. The mode is chosen by which
    optional arg is set:

    - ``peer_ip`` given: count flows between ``ip`` and ``peer_ip`` (either
      direction).
    - ``domain`` given: count this host's DNS-query / SSL-SNI / HTTP-Host
      matches for ``domain`` (ECS-first field resolution).
    - neither given: summarize the host's overall activity in the window.

    Args:
        ip: the host under investigation (matched on source.ip / destination.ip).
        elastic: client for the SO ES cluster.
        settings: app settings (uses ``events_index_pattern``).
        peer_ip: when set, scope to flows between ``ip`` and this peer.
        domain: when set, scope to this host's references to this domain.
        lookback_days: window size in days. Default 90, capped at
            ``_MAX_LOOKBACK_DAYS`` (365).
        time_anchor: when set, anchor the window's upper bound on this timestamp
            (``[anchor - lookback, anchor]``) instead of "now". The orchestrator
            passes ``alert.timestamp`` so the baseline reflects what was known up
            to the alert; CLI/live callers leave it ``None``.
        include_synth: synth-doc visibility (``SynthScope``). False (prod):
            planted docs never enter the baseline. A scenario id (batch eval):
            that scenario's plants do, siblings' do not.
        provenance: which population the baseline is drawn from
            (:mod:`soc_ai.tools._provenance`). ``"live"`` (the default) counts
            only what this grid's own sensors observed — the right denominator
            for a novelty or rarity question, since an imported capture's days
            and flows are not this network's history. ``"any"`` counts backfill
            too, for a caller retro-hunting a newly published indicator across
            everything on disk.

    Returns:
        On success::

            {observed: bool, first_seen, last_seen, total_events, distinct_days,
             is_novel, rarity, summary, evidence}

        - ``observed`` — whether any matching event exists in the window.
        - ``first_seen`` / ``last_seen`` — ISO timestamps (None when unobserved).
        - ``distinct_days`` — number of distinct calendar days with ≥1 match.
        - ``is_novel`` — True when there is no prior baseline (unobserved) or the
          first match falls inside the lookback window with no earlier sighting
          available — treat the pairing/domain/host as new.
        - ``rarity`` — ``"first-seen"`` | ``"rare"`` | ``"common"``.
        - ``provenance`` — the population every count above was drawn from, so a
          reader can tell a live baseline from a full-retention one without
          having to know which caller asked.
        - ``evidence`` — the resolved mode, the indicators, and the raw counts,
          so the agent can cite what was actually queried.

        On empty data: a clean ``{observed: False, ...}`` summary (never raises).
        On an ES / query error: ``{error: True, message: ...}`` (never raises).
    """
    mode = "host"
    if peer_ip:
        mode = "peer"
        query = _peer_query(ip, peer_ip)
        subject = f"{ip} ↔ {peer_ip}"
    elif domain:
        mode = "domain"
        query = _domain_query(ip, domain)
        subject = f"{ip} → {domain}"
    else:
        query = _host_query(ip)
        subject = ip

    if lookback_days <= 0:
        # Don't raise — return a clean error the agent can read and correct.
        return {
            "error": True,
            "message": f"lookback_days must be positive, got {lookback_days}",
        }

    if lookback_days > _MAX_LOOKBACK_DAYS:
        return {
            "error": True,
            "message": f"lookback_days must be <= {_MAX_LOOKBACK_DAYS}, got {lookback_days}",
        }

    evidence: dict[str, Any] = {
        "mode": mode,
        "ip": ip,
        "peer_ip": peer_ip,
        "domain": domain,
        "lookback_days": lookback_days,
        "index_pattern": settings.events_index_pattern,
        # Named in the evidence block as well as the summary because this is the
        # block a citation is built from: the agent quotes these keys back, and a
        # count quoted without the population it came from is the defect this
        # tool's own history is made of.
        "provenance": provenance,
    }
    if mode == "domain":
        evidence["domain_fields"] = list(_DOMAIN_FIELDS)

    # Kept separate from the wrapped form below so the import-volume probe on the
    # empty branch has something to ask the un-narrowed question with. Handing it
    # the filtered query would ask "which imports are not imports", which answers
    # zero on every grid and would report every absence as genuine.
    base: dict[str, Any] = {
        "bool": {
            "must": [query],
            "filter": [_lookback_filter(lookback_days, time_anchor)],
            # Synth scope, threaded: prod excludes every planted doc from the
            # baseline; a batch eval scopes to its own scenario so a run can build
            # a baseline over the plants it is graded on (not a blanket exclude).
            "must_not": synth_scope_must_not(include_synth),
        }
    }
    wrapped: dict[str, Any] = {
        "bool": {
            **base["bool"],
            # Provenance scope, threaded the same way and for a stronger reason:
            # every field this tool returns is a population statistic, and an
            # imported capture contributes days and flows that this host never
            # had. Without it a pairing seen only inside a replayed corpus came
            # back "common — an established baseline".
            "must_not": [
                *base["bool"]["must_not"],
                *provenance_must_not(provenance),
            ],
        }
    }

    aggs: dict[str, Any] = {
        "first_seen": {"min": {"field": "@timestamp"}},
        "last_seen": {"max": {"field": "@timestamp"}},
        "by_day": {
            "date_histogram": {
                "field": "@timestamp",
                "calendar_interval": "day",
                "min_doc_count": 1,
            }
        },
    }

    try:
        result = await elastic.search(
            settings.events_index_pattern,
            wrapped,
            size=0,
            aggs=aggs,
            track_total_hits=True,
        )
    except Exception as e:
        # Never let a query/transport error crash the agent loop — surface it
        # as a structured result the model (and audit) can read.
        _LOGGER.warning("prevalence query failed (%s): %s", subject, e)
        return {"error": True, "type": type(e).__name__, "message": str(e)}

    total = result.total
    if total <= 0:
        # The one branch where the narrowed denominator can invent a finding.
        # "No prior events, treat as novel" is the sentence a filtered-away
        # import turns into a lie, so measure the backfill before saying it.
        imported = await count_imports(elastic, settings.events_index_pattern, base)
        evidence["imported_matches"] = imported
        summary = (
            f"No prior events for {subject} in the last {lookback_days}d "
            f"({denominator_note(provenance)}). First-seen, with no baseline. "
            f"This pairing/host appears novel." + imports_note(imported)
        )
        return _empty_result(summary, evidence, provenance)

    aggregations = result.aggregations or {}
    first_seen = _agg_value_as_string(aggregations.get("first_seen"))
    last_seen = _agg_value_as_string(aggregations.get("last_seen"))
    buckets = (aggregations.get("by_day") or {}).get("buckets") or []
    distinct_days = min(len(buckets), _MAX_DAY_BUCKETS)

    # Novelty: with the window anchored on (or ending at) the alert, a pairing
    # whose first sighting is the FIRST distinct day of an otherwise short
    # history has no established baseline. We treat "seen on a single distinct
    # day" as novel (it only happened the once, around the alert) and otherwise
    # rely on the distinct-day spread for rarity.
    # A single distinct day of LOW volume around the alert has no baseline (novel).
    # A single day of HEAVY volume is a burst, not a novelty — let it fall through
    # to "concentrated" so the model isn't told "no baseline" about thousands of events.
    is_novel = distinct_days <= 1 and total < _HEAVY_VOLUME_EVENTS

    rarity = _classify_rarity(distinct_days, total, is_novel)
    evidence["total_events"] = total
    evidence["total_is_lower_bound"] = result.total_is_lower_bound

    count_str = result.total_display  # "≥N" when ES capped the count
    # Every sentence below quotes a count and a day-spread, and both are only
    # meaningful next to the population they were measured over. Carried in the
    # prose rather than left to the field, because the summary is what gets
    # quoted into a rationale.
    scope = denominator_note(provenance)
    if is_novel:
        summary = (
            f"{subject}: seen on a single day only "
            f"({count_str} event(s), first/last {first_seen}, {scope}). It is novel and "
            "has no baseline."
        )
    elif rarity == "concentrated":
        summary = (
            f"{subject}: concentrated. {count_str} event(s) packed into only "
            f"{distinct_days} distinct day(s) (first {first_seen}, last {last_seen}) "
            f"in the last {lookback_days}d, {scope}. Heavy short-span activity, not a "
            f"long-running baseline."
        )
    else:
        summary = (
            f"{subject}: {rarity}. {count_str} event(s) across {distinct_days} "
            f"distinct day(s) (first {first_seen}, last {last_seen}) in the last "
            f"{lookback_days}d, {scope}."
        )

    return {
        "observed": True,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "total_events": total,
        "distinct_days": distinct_days,
        "is_novel": is_novel,
        "rarity": rarity,
        "provenance": provenance,
        "summary": summary,
        "evidence": evidence,
    }


def _agg_value_as_string(agg: Any) -> str | None:
    """Extract a date min/max aggregation value as an ISO string.

    ES date min/max aggs return ``{"value": <epoch_millis>, "value_as_string":
    <iso>}``. Prefer ``value_as_string``; fall back to the numeric ``value``
    rendered as a string. Returns None when the agg is absent or has no value
    (e.g. no matching docs).
    """
    if not isinstance(agg, dict):
        return None
    as_string = agg.get("value_as_string")
    if isinstance(as_string, str) and as_string:
        return as_string
    value = agg.get("value")
    if value is None:
        return None
    return str(value)
