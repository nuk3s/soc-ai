"""``get_alert_context`` - the highest-value triage tool.

Given a Security Onion alert ID, fetch the alert document and fan out to
related events along five typed pivot axes:

- ``network.community_id`` (the canonical SO pivot - hashes the network 5-tuple
  so it correlates alerts with Zeek conn/dns/http/ssl/files records)
- ``host.name`` (events on the same host, useful for non-network alerts)
- ``user.name`` (events for the same identity)
- ``process.entity_id`` (Sysmon-style process-tree correlation)
- ``file.hash.sha256`` (file-touching events)

Each pivot is bounded by ``±window_seconds`` around the alert's ``@timestamp``,
sorted chronologically, capped at ``max_per_pivot`` rows. Pivots whose source
field is absent from the alert resolve to an empty list. All five pivot
queries dispatch via :func:`asyncio.gather` for end-to-end latency.

The ``host.name`` pivot carries a structural guard: on a network-sensor
document (``suricata.*`` / ``zeek.*``), or whenever ``host.name`` equals the
sensor identity (``observer.name`` / ``agent.name``), the top-level
``host.name`` names the SENSOR BOX, not a flow endpoint — Security Onion
strips it entirely from network-sensor docs, but a stock Filebeat/Elastic
Agent Suricata pipeline ships it through, and pivoting on it there returns
"everything that sensor observed". The guard skips the pivot and records why
in :attr:`AlertContext.prefetch_gaps` (``skipped_*`` reasons), so an empty
host pivot is distinguishable from a pivot that ran and found nothing.

An **endpoint-coverage check** rides the same fan-out: one bounded ``size=0``
lookup (:func:`_endpoint_coverage`) that decides whether the alert's hosts
ship endpoint/host-agent telemetry at all, recording
``endpoint.coverage: no_endpoint_documents_for_host`` /
``no_endpoint_dataset_on_grid`` in ``prefetch_gaps`` when they do not — so
the agent can stop distinguishing "no data yet" from "no coverage" by
burning its tool budget on guaranteed-empty ``endpoint.events.*`` probes.

A **target follow-on** pivot rides the fan-out too (:func:`_target_follow_on`).
When both ends of the alert are different internal hosts, the pivot counts the
records from the destination of the alert to each external address in the
window after the alert. A second read counts the earlier days of each such
address, and a third read gets the records to the addresses with no earlier
day. Every other pivot reads the alert flow or the time before the alert.

The ``community_id`` pivot is the one exception to strict chronological order:
rare behavioral-summary docs (beacon / DNS-tunnel profiles) are prepended at its
head so their decisive bullet surfaces first, so it reads decisive-first, not
time-ordered. It is still capped at ``max_per_pivot`` (the oldest correlated
events are dropped to make room for the prepended summaries).

**Resilience.** Transient ``ConnectionTimeout`` / 5xx from a contended ES
cluster are retried at the transport layer by elasticsearch-py
(see :class:`ElasticClient`'s ``max_retries`` + ``retry_on_timeout`` +
``retry_on_status`` config). On top of that, this function uses
``asyncio.gather(..., return_exceptions=True)`` so a single pivot failing
after retries doesn't poison the others — the surviving pivots still land
in the AlertContext, and failed pivots surface in
:attr:`AlertContext.prefetch_gaps` as ``{field_name: exception_class}``.
The alert lookup itself is the only required call; if it fails after
retries, raise (no alert means nothing to investigate against).

Output is :class:`AlertContext` - a Pydantic model the agent can serialize
into its own context as JSON.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field

from soc_ai.config import Settings
from soc_ai.dossier.coverage import HostCoverage, coverage_window, host_coverage
from soc_ai.enrichment.blocklists import host_indicator
from soc_ai.enrichment.zeek_parser import TypedZeekFields, parse_typed_zeek_fields
from soc_ai.errors import SoNotFoundError, SyntheticAnchorError
from soc_ai.run_meter import INCOMPLETE_READ
from soc_ai.so_client import fields, id_lookup
from soc_ai.so_client.elastic import ElasticClient, GridPartialResultsError
from soc_ai.so_client.models import SoAlert
from soc_ai.tools._provenance import LIVE, provenance_must_not
from soc_ai.tools._registry import tool
from soc_ai.tools._synth_scope import SynthScope, scope_hidden_scenario, synth_scope_must_not
from soc_ai.tools.analytics import _internal_dest_exclusion
from soc_ai.tools.enrichment import (
    NOT_CHECKED,
    EnrichmentContext,
    IndicatorEnrichment,
    enrich_domain,
    enrich_hash,
    enrich_ip,
)

_LOGGER = logging.getLogger(__name__)


class HostAlertProfile(BaseModel):
    """The recent alert histogram of ONE end of the focus alert, split by side.

    ``host_alert_profile`` pools both ends of the alert, so a panel or a model
    that reads it as "the alerts of host A" also sees host B's alerts (dogfood
    2026-10-01 RL3: the model said it was "ambiguous which IP"). This record
    names the host, names which end of the focus alert it is, and keeps the
    alerts where it was the source apart from the alerts where it was the
    destination.
    """

    ip: str
    # Which end of the FOCUS alert this host is: "source" or "destination".
    end: str
    # rule_name -> count of in-window alerts where this host was source.ip.
    as_source: dict[str, int] = Field(default_factory=dict)
    # rule_name -> count of in-window alerts where this host was destination.ip.
    as_destination: dict[str, int] = Field(default_factory=dict)


class EndpointCoverage(BaseModel):
    """The host coverage of ONE internal end of the focus alert.

    The prefetch reads it for each internal endpoint, both the source and the
    destination, so the model sees which planes a host ships before it reads a
    zero from a plane the host never shipped.
    """

    ip: str
    # Which end of the FOCUS alert this host is: "source" or "destination".
    end: str
    coverage: HostCoverage


class FollowOnDestination(BaseModel):
    """One external address that the target contacted after the alert.

    The target is the internal destination of an alert between two internal
    hosts. ``prior_days`` is the count of distinct days in the look-back with a
    record from the target to this address. The look-back ends at the alert
    timestamp. 0 means that the target has no earlier record of the address.
    None means that the history read failed, so the count is unknown.
    """

    ip: str
    # The records from the target to this address in the window after the
    # alert. The count covers every record, also the records that
    # ``TargetFollowOn.events`` does not hold.
    records: int
    # The seconds from the alert to the first record to this address.
    first_offset_seconds: float | None = None
    prior_days: int | None = None
    lookback_days: int


class TargetFollowOn(BaseModel):
    """What the target of an internal alert did right after the alert.

    The prefetch counts the records from the target to each external address
    in the window after the alert. Then the prefetch reads the history of each
    address. ``events`` holds only the records to the addresses with no
    earlier record, so routine egress of a busy target does not push the
    record of a new address out of the list. Every other pivot reads the alert
    flow or the time before the alert. A remote execution call has its effect
    on the target, and the effect is often a fetch from an external address
    (evaluation scenario h6, 2026-11-21).
    """

    target_ip: str
    # The seconds after the alert that had passed when the prefetch read. The
    # read always queries the full window, because a sensor clock can run
    # ahead of the clock of soc-ai. A value below the window means that a
    # record can still arrive.
    window_seconds: int
    # The records to the addresses with ``prior_days`` 0, oldest first, at
    # most ``max_per_pivot``. When the history read failed, the records to all
    # addresses. Routine destinations add no record here.
    events: list[SoAlert] = Field(default_factory=list)
    # At most ten external addresses. The entries with ``prior_days`` 0 come
    # first, then the entries by first offset.
    destinations: list[FollowOnDestination] = Field(default_factory=list)
    # The count of distinct external addresses in the window. A value above
    # the length of ``destinations`` means that the list is partial.
    destinations_total: int = 0


class AlertContext(BaseModel):
    """Triage context: the alert plus parallel pivots into related events."""

    alert: SoAlert
    community_id_events: list[SoAlert] = Field(default_factory=list)
    host_events: list[SoAlert] = Field(default_factory=list)
    user_events: list[SoAlert] = Field(default_factory=list)
    process_events: list[SoAlert] = Field(default_factory=list)
    file_events: list[SoAlert] = Field(default_factory=list)
    # The documents a HUNT SUBJECT cites (D2). Empty on every alert run, and
    # on a hunt run it holds the documents the hunt's findings cite, fetched by
    # id before the loop starts. They sit here, beside the pivots, because they
    # are the same thing: evidence the orchestrator gathered on the agent's
    # behalf. Every id-citation resolver reads this list with the pivots, so a
    # verdict that cites one of these documents resolves.
    subject_documents: list[SoAlert] = Field(default_factory=list)
    # The ids of the subject documents that the promoted finding cites (D2,
    # change A). Empty on every alert run and on a lead promotion. exclude=True
    # keeps the list out of model_dump, so the stored enriched_alert_context
    # event, the budget trim and the Oracle case payload do not change. Only
    # the host history gate reads it. The budget trim returns JSON and does not
    # rebuild the model, so the object the gates receive keeps the field.
    subject_focus_document_ids: list[str] = Field(default_factory=list, exclude=True)
    # The hosts that the promoted finding names. Empty on every alert run and
    # on a lead promotion, and out of every dump like the list above. The host
    # history gate reads it when the finding cites no document that the grid
    # holds. The anchor is then a record of another finding, so the hosts of
    # the anchor do not stand for the finding.
    subject_focus_hosts: list[str] = Field(default_factory=list, exclude=True)
    pivot_summary: dict[str, int] = Field(default_factory=dict)
    # Histogram of rule_name → count of alerts that fired on this IP recently
    # (wide ±host_risk_window_hours window). DATA ONLY, not a verdict — each
    # listed rule is an independent alert and its presence is NOT confirmation
    # that THIS alert is malicious. Unlike the 5 tight pivots (community_id/
    # host.name/user.name, ±5 min), this is keyed on the endpoint IPs that
    # network-sensor alerts always carry and spans a wide window so concurrent
    # activity hours away is visible. Empty when the host has no other alerts
    # in-window or the lookup failed.
    host_alert_profile: dict[str, int] = Field(default_factory=dict)
    # The window of ``host_alert_profile``, in hours. It runs that many hours
    # before and after the alert (``host_risk_window_hours``), so the model can
    # give the count its window (change D). None on a dump stored before the
    # field existed.
    host_alert_window_hours: int | None = None
    # The same window, per end of the alert: one entry per endpoint IP, each
    # named and split by side. Read this one to say WHICH host an alert in the
    # histogram belongs to; ``host_alert_profile`` pools both ends.
    host_alert_profiles: list[HostAlertProfile] = Field(default_factory=list)
    # Pivots that did NOT contribute evidence, with why. Three value shapes:
    # an exception class name for a pivot that failed AFTER retries and was
    # swallowed so the agent could still get partial context (e.g.
    # ``"network.community_id": "ConnectionTimeout"``); a ``skipped_*``
    # reason for the host pivot's structural guard —
    # ``skipped_field_absent`` (no ``host.name`` on the alert, the normal
    # Security Onion network-alert shape), ``skipped_sensor_identity``
    # (``host.name`` equals ``observer.name``/``agent.name``), or
    # ``skipped_network_sensor_dataset`` (a ``suricata.*``/``zeek.*`` doc,
    # where top-level ``host.name`` can only name the sensor); or the
    # endpoint-coverage verdict under ``"endpoint.coverage"`` —
    # ``no_endpoint_documents_for_host`` (the grid ships endpoint telemetry
    # but NONE of it comes from this alert's hosts, so endpoint queries
    # scoped to them cannot match) or ``no_endpoint_dataset_on_grid`` (the
    # grid holds no endpoint telemetry at all in the surrounding window).
    # No ``endpoint.coverage`` entry means covered-or-unknown: an empty
    # endpoint query then means only "this particular query matched none".
    # ``"host.alerts"`` holds the exception class of a failed read of
    # ``host_alert_profile``, or ``incomplete_read`` when a cluster did not
    # answer. The profile is then a minimum. ``"behavioral.summary"``,
    # ``"endpoint.coverage_read"`` and ``"host.coverage.<end>"`` say the same
    # for these reads. They make no claim about the coverage.
    # The OTHER pivots still return [] silently when their alert field is
    # absent.
    prefetch_gaps: dict[str, str] = Field(default_factory=dict)
    # The planes each internal endpoint ships in the window around the alert.
    # Empty when the alert has no internal endpoint or no timestamp. An entry
    # with ``coverage.read_ok`` False is UNKNOWN, never absent.
    host_coverage: list[EndpointCoverage] = Field(default_factory=list)
    # One sentence on the host pivot: what it ran on, or why it did not run.
    # ``pivot_summary`` carries a ``host`` count only when a host pivot ran, so
    # a zero there is a pivot that ran and found nothing.
    host_pivot_note: str | None = None
    # What the target did right after the alert. None when the pivot does not
    # apply: the alert has no timestamp, or the two ends are not two different
    # internal hosts. None also when the address read failed, and then
    # ``prefetch_gaps["target.follow_on"]`` holds the exception class. A dump
    # stored before the field existed also reads None. ``pivot_summary``
    # carries the count of ``target_follow_on.events`` only when the pivot
    # ran. A zero there means no record to an address with no earlier day.
    target_follow_on: TargetFollowOn | None = None


class EnrichedAlertContext(AlertContext):
    """Fattened prefetch consumed by the synth-first pipeline.

    Extends AlertContext with: typed Zeek fields parsed from the pivot
    message JSONs, and per-indicator enrichments (BlocklistDB hits +
    MaxMind ASN/GeoIP + cloud-provider tag + optional MISP).

    Spec note: playbook / runbook / related_cases / rule_history fields
    are stubbed for v1. They'll be wired up in a follow-up after Task 17's
    v8 measurement validates the redesign.
    """

    typed_zeek: TypedZeekFields = Field(default_factory=TypedZeekFields)
    enrichments: dict[str, IndicatorEnrichment] = Field(default_factory=dict)
    # The file hashes that the prefetch looked up with no hit and no failure.
    # They get no enrichment record (:func:`_hash_record_counts`). The stored
    # event names them, so the inherited acknowledge knows that the source
    # read their MISP result. The field stays out of every dump.
    hashes_checked: list[str] = Field(default_factory=list, exclude=True)


@tool(
    read_only=True,
    description="Fetch a SOC alert and fan out to related events via 5 typed pivots.",
)
async def get_alert_context(
    alert_id: str,
    *,
    elastic: ElasticClient,
    settings: Settings,
    window_seconds: int = 300,
    max_per_pivot: int = 10,
    include_synth: SynthScope = False,
    internal_cidrs: Sequence[Any] | None = None,
    at: datetime | None = None,
) -> AlertContext:
    """Fetch ``alert_id`` and fan out to five related-event pivots.

    Args:
        alert_id: ES document ID of the alert.
        elastic: client for the SO ES cluster.
        settings: app settings (used for the events index pattern).
        window_seconds: ±N-second window centered on the alert's ``@timestamp``
            for every pivot. Default 300s = 5min.
        max_per_pivot: hard cap on rows returned per pivot. Default 10.
        include_synth: synth-doc visibility. False (the prod default): pivots
            exclude all synthetic-eval docs (``synth.scenario_id``) so
            fixtures can't leak into a real investigation. A scenario id
            (str): the batch eval's scope — only THAT scenario's own
            supporting docs are visible, so concurrently-planted sibling
            scenarios can't contaminate each other's pivots. True: every
            synth doc visible (hunt-journey eval only).
        internal_cidrs: the ranges that make an endpoint internal. Each
            internal endpoint gets a host coverage read. ``None`` reads
            ``settings.internal_cidrs``.
        at: the known event time of the alert, from an earlier run. The
            lookup searches a window around it
            (:mod:`soc_ai.so_client.id_lookup`). ``None`` searches every shard.

    Raises:
        SoNotFoundError: if no document with ``alert_id`` exists.
        SyntheticAnchorError: if the alert is a planted evaluation fixture that
            ``include_synth`` hides, so every pivot below would be empty by
            construction and none of those empties would mean anything.
        ValueError: on non-positive ``window_seconds`` or ``max_per_pivot``.
    """
    if window_seconds <= 0:
        raise ValueError(f"window_seconds must be positive, got {window_seconds}")
    if max_per_pivot <= 0:
        raise ValueError(f"max_per_pivot must be positive, got {max_per_pivot}")

    lookup = await id_lookup.find_ids(elastic, settings.events_index_pattern, [alert_id], times=at)
    if not lookup.hits:
        raise SoNotFoundError(f"alert not found: {alert_id}")
    alert = SoAlert.from_es_hit(lookup.hits[0])

    # The anchor is fetched by document id, so it is the one read in the whole
    # run that does not pass the scope's exclusion clauses. When the scope would
    # have hidden it, every pivot below is guaranteed to come back empty and
    # none of those empties mean anything about the network. Refuse here rather
    # than hand the loop a subject it cannot corroborate: an absence the guard
    # manufactured reads exactly like an absence the network did, and the run
    # that could not tell them apart returned false positive at 0.60.
    if scenario_id := scope_hidden_scenario(include_synth, alert.raw):
        raise SyntheticAnchorError(
            f"alert {alert_id} is a planted evaluation fixture "
            f"(scenario {scenario_id}) that this run is not scoped to read; "
            "refusing to investigate rather than reporting the guard's own "
            "exclusions as an absence of evidence",
            alert_id=alert_id,
            scenario_id=scenario_id,
        )

    # The host pivot's structural guard: pivot on host.name only when it can
    # plausibly name an ENDPOINT. Skipping resolves the pivot to [] without
    # an ES call; the reason lands in prefetch_gaps below so the skip is
    # visible downstream (an honest gap, not a silent empty).
    host_skip_reason = _host_pivot_skip_reason(alert)

    # Each pivot is paired with a stable ``key`` so we can map an
    # exception back to a slot in the result. asyncio.gather with
    # ``return_exceptions=True`` lets one failed pivot not poison the
    # rest — they get swallowed into ``prefetch_gaps``.
    pivot_specs: tuple[tuple[str, str | None, str], ...] = (
        ("community_id", alert.network_community_id, "network.community_id"),
        ("host", None if host_skip_reason else alert.host_name, "host.name"),
        ("user", alert.user_name, "user.name"),
        ("process", alert.process_entity_id, "process.entity_id"),
        ("file", alert.file_hash_sha256, "file.hash.sha256"),
    )
    pivot_calls = tuple(
        _pivot(
            value,
            field,
            alert,
            elastic,
            settings,
            window_seconds,
            max_per_pivot,
            include_synth=include_synth,
        )
        for _, value, field in pivot_specs
    )
    # The wide host-risk aggregation runs alongside the 5 tight pivots — it keys
    # on the endpoint IPs (which network alerts always carry) over a much wider
    # window, so it catches a compromised host the narrow pivots miss. Gathered
    # in a separate inner call so the pivots keep return_exceptions semantics
    # while host-risk (which swallows its own failures) keeps its dict type.
    cidrs = internal_cidrs if internal_cidrs is not None else settings.internal_cidrs
    internal_ends = _internal_endpoints(alert, cidrs)
    (
        raw_results,
        (host_alert_profile, host_alert_profiles, host_alerts_gap),
        (behavioral_summaries, behavioral_gap),
        (endpoint_coverage_gap, endpoint_coverage_read_gap),
        endpoint_coverages,
        (target_follow_on, target_follow_on_gap),
    ) = await asyncio.gather(
        asyncio.gather(*pivot_calls, return_exceptions=True),
        _host_risk(
            alert,
            elastic,
            settings,
            settings.host_risk_window_hours,
            include_synth=include_synth,
        ),
        _behavioral_summary_pivot(
            alert,
            elastic,
            settings,
            window_seconds,
            max_per_pivot,
            include_synth=include_synth,
        ),
        _endpoint_coverage(
            alert,
            elastic,
            settings,
            include_synth=include_synth,
        ),
        _endpoint_host_coverage(
            alert,
            internal_ends,
            elastic,
            settings,
            include_synth=include_synth,
        ),
        _target_follow_on(
            alert,
            internal_ends,
            cidrs,
            elastic,
            settings,
            window_seconds,
            max_per_pivot,
            include_synth=include_synth,
        ),
    )

    events_by_key: dict[str, list[SoAlert]] = {}
    found_gaps = {
        "host.name": host_skip_reason,
        ENDPOINT_COVERAGE_GAP_KEY: endpoint_coverage_gap,
        ENDPOINT_COVERAGE_READ_GAP_KEY: endpoint_coverage_read_gap,
        BEHAVIORAL_SUMMARY_GAP_KEY: behavioral_gap,
        TARGET_FOLLOW_ON_GAP_KEY: target_follow_on_gap,
        HOST_ALERTS_GAP_KEY: host_alerts_gap,
    }
    gaps: dict[str, str] = {k: why for k, why in found_gaps.items() if why is not None}
    for entry in endpoint_coverages:
        if not entry.coverage.read_ok:
            gaps[f"{HOST_COVERAGE_GAP_KEY}.{entry.end}"] = _coverage_gap(entry.coverage.reason)
    for (key, _value, field_name), result in zip(pivot_specs, raw_results, strict=True):
        if isinstance(result, BaseException):
            gaps[field_name] = type(result).__name__
            events_by_key[key] = []
            _LOGGER.warning(
                "prefetch pivot %s for alert %s gave up after retries: %s",
                field_name,
                alert_id,
                type(result).__name__,
            )
        else:
            events_by_key[key] = result

    # The host pivot. The host.name pivot above ran only when the alert names
    # an endpoint. A network alert names none, so before this the pivot was
    # skipped for every network alert and ``host: 0`` read as "no host-level
    # events" on a host that shipped thousands. When an internal endpoint
    # ships host telemetry, pivot on its address and its agent instead.
    host_pivot_ran = (
        host_skip_reason is None
        and alert.timestamp is not None
        and not isinstance(raw_results[1], BaseException)
    )
    if host_pivot_ran:
        host_pivot_note = (
            f"The host pivot ran on host.name {alert.host_name} over the alert window. "
            f"It found {len(events_by_key['host'])} host document(s)."
        )
    else:
        address_events, host_pivot_note, address_gap = await _address_host_pivot(
            alert,
            endpoint_coverages,
            elastic,
            settings,
            window_seconds,
            max_per_pivot,
            include_synth=include_synth,
        )
        if address_events is not None:
            events_by_key["host"] = address_events
            host_pivot_ran = True
        if address_gap is not None:
            gaps["host.ip"] = address_gap

    # Prepend behavioral-summary docs (beacon / DNS-tunnel profiles) to the
    # community-id pivot list so the materializer surfaces their decisive bullet.
    # They are high-signal and rare, so they win the front slots; dedupe by id
    # against whatever the community_id pivot already returned.
    if behavioral_summaries:
        existing = events_by_key.get("community_id", [])
        seen_ids = {e.id for e in existing}
        fresh = [e for e in behavioral_summaries if e.id not in seen_ids]
        # Re-cap the merged list to max_per_pivot so the documented "at most
        # max_per_pivot rows" contract still holds after the prepend (otherwise
        # the list could reach max_per_pivot + 8 and, in the fail-open path where
        # context-budget window discovery fails, reach the prompt untrimmed).
        # The behavioral docs keep the head slots; trim the OLDEST community_id
        # events (they are sorted ascending) to make room.
        keep = max(max_per_pivot - len(fresh), 0)
        events_by_key["community_id"] = (
            fresh[:max_per_pivot] + existing[max(len(existing) - keep, 0) :]
        )

    # ``host`` only when a host pivot ran. A zero for a pivot that never
    # ran is the false absence this field must not carry. The same holds for
    # ``target_follow_on``.
    pivot_summary = {
        k: len(events_by_key[k])
        for k in ("community_id", "host", "user", "process", "file")
        if k != "host" or host_pivot_ran
    }
    if target_follow_on is not None:
        pivot_summary["target_follow_on"] = len(target_follow_on.events)

    return AlertContext(
        alert=alert,
        community_id_events=events_by_key["community_id"],
        host_events=events_by_key["host"],
        user_events=events_by_key["user"],
        process_events=events_by_key["process"],
        file_events=events_by_key["file"],
        pivot_summary=pivot_summary,
        host_alert_profile=host_alert_profile,
        host_alert_window_hours=settings.host_risk_window_hours,
        host_alert_profiles=host_alert_profiles,
        prefetch_gaps=gaps,
        host_coverage=endpoint_coverages,
        host_pivot_note=host_pivot_note,
        target_follow_on=target_follow_on,
    )


def alert_document_indicators(alert: SoAlert) -> dict[str, str]:
    """The indicators that one alert document names, with the type of each.

    The two addresses, the DNS names and answers, the TLS name, the HTTP host,
    and the file and process hashes. The enrichment of an investigation and
    the inherited acknowledge both read this set
    (:mod:`soc_ai.webui.autotriage`). The names come from the ECS fields of
    any dataset, because an endpoint or a proxy document has no typed
    ``zeek_*`` field. A Sigma alert nests the document that its rule matched,
    so both levels are read. The dataset of each level decides on its ``dns``
    block: Suricata writes the rule content there (issue #20).

    The names in the ``message`` of a Suricata alert are not read.
    ``docs/SAFETY_MODEL.md`` states that limit.
    """
    out: dict[str, str] = {}
    for ip in (alert.source_ip, alert.destination_ip):
        if ip:
            out.setdefault(str(ip), "ip")
    names: list[Any] = [alert.dns_query, alert.zeek_ssl_server_name, alert.zeek_http_host]
    hashes: list[tuple[Any, str]] = [(alert.file_hash_sha256, "sha256")]
    raw = alert.raw or {}
    for source in (raw, fields.envelope(raw)):
        # Each value: the scalar fields above hold the first one only, because
        # the pair key of the alert needs one address for each end.
        for end in ("source.ip", "destination.ip"):
            for ip in _values(fields.get_dotted(source, end)):
                if isinstance(ip, str) and ip:
                    out.setdefault(ip, "ip")
        for candidates in (fields.SSL_SNI, fields.HTTP_HOST):
            names.extend(_values(fields.first_present(source, candidates)))
        if not _is_suricata(source):
            for name in (*fields.DNS_QUERY, *fields.DNS_ANSWERS):
                names.extend(_values(fields.get_dotted(source, name)))
        on_file = _datasets(source) & set(fields.ZEEK_FILE_DATASETS)
        for name, algo in (*_DOCUMENT_HASHES, *(_FILE_RECORD_HASHES if on_file else ())):
            hashes.extend((v, algo) for v in _values(fields.get_dotted(source, name)))
    for name in names:
        if isinstance(name, str) and name:
            out.setdefault(*host_indicator(name))
    for value, algo in hashes:
        if isinstance(value, str) and value:
            out.setdefault(value, algo)
    return out


_HASH_ALGOS = frozenset({"md5", "sha1", "sha256"})
# The hashes of an alert document, by exact name. ``hash.md5`` and ``hash.sha1``
# are not here: on a TLS record they are the hashes of a certificate.
_DOCUMENT_HASHES: tuple[tuple[str, str], ...] = (
    ("file.hash.sha256", "sha256"),
    ("file.hash.sha1", "sha1"),
    ("file.hash.md5", "md5"),
    ("process.hash.sha256", "sha256"),
    ("process.hash.sha1", "sha1"),
    ("process.hash.md5", "md5"),
)
# The names of a Zeek file record, where ``hash.*`` is the hash of the file.
_FILE_RECORD_HASHES: tuple[tuple[str, str], ...] = (
    *((name, "sha1") for name in fields.FILE_SHA1),
    *((name, "md5") for name in fields.FILE_MD5),
)


def _values(value: Any) -> list[Any]:
    """The values of a document field, which can hold one value or a list."""
    return value if isinstance(value, list) else [value]


def _datasets(source: Mapping[str, Any]) -> set[str]:
    """The dataset names and the module of one level of an alert document."""
    return {
        v
        for name in fields.DATASET_IDENTITY
        for v in _values(fields.get_dotted(source, name))
        if isinstance(v, str)
    }


def _is_suricata(source: Mapping[str, Any]) -> bool:
    """Whether one level of an alert document is a Suricata record."""
    return any(d == "suricata" or d.startswith("suricata.") for d in _datasets(source))


def _hash_record_counts(record: IndicatorEnrichment) -> bool:
    """Whether the record of a quiet hash goes into the enrichment map.

    A quiet hash is each hash other than the ``file.hash.sha256`` that the
    alert is about: a file of the flow, a process, or an MD5. The answer is
    yes for a blocklist or MISP hit, and for a lookup that failed. The
    unattended acknowledge holds on both. A hash with no hit adds no record:
    most feeds hold no MD5, and a ``not_checked`` record would stop a benign
    decision template and start a web search for each such hash.
    """
    return bool(
        record.blocklist_hits
        or record.misp_hits
        or record.not_checked_reason == "lookup_failed"
        or any(e.startswith("misp lookup failed") for e in record.errors)
    )


async def get_enriched_alert_context(
    alert_id: str,
    *,
    elastic: ElasticClient,
    settings: Settings,
    enrichment: EnrichmentContext,
    misp: Any = None,  # MispClient | None — typed as Any to dodge circular import
    window_seconds: int = 300,
    max_per_pivot: int = 10,
    include_synth: SynthScope = False,
    internal_cidrs: Sequence[Any] | None = None,
    at: datetime | None = None,
) -> EnrichedAlertContext:
    """Fattened prefetch: AlertContext + typed Zeek + per-indicator enrichments.

    Built on top of `get_alert_context` so the existing 5-pivot logic
    is reused as-is. Then runs typed-Zeek parsing + per-indicator
    enrichments in parallel via `asyncio.gather`.

    The returned `EnrichedAlertContext` is what the synth-first pipeline
    (Task 15) feeds to the synth — the synth gets all evidence pre-computed
    and only needs to write the verdict + summary.

    ``internal_cidrs`` is forwarded to :func:`enrich_ip` so each IP's
    ``internal`` flag is computed against the orchestrator's *effective* CIDR
    set (``settings.internal_cidrs`` union active ``cidr`` rows minus muted) rather than
    ``settings.internal_cidrs`` alone. ``None`` ⇒ enrich_ip reads
    ``settings.internal_cidrs`` (behavior unchanged). DB access stays in the
    orchestrator; this function only threads the already-resolved set down.
    """
    # 1. Reuse the existing 5-pivot prefetch.
    base = await get_alert_context(
        alert_id,
        elastic=elastic,
        settings=settings,
        window_seconds=window_seconds,
        max_per_pivot=max_per_pivot,
        include_synth=include_synth,
        internal_cidrs=internal_cidrs,
        at=at,
    )

    # 2. Parse typed Zeek fields from the community_id pivot.
    typed_zeek = parse_typed_zeek_fields(base.community_id_events)

    # 3. Collect every indicator we might want enriched.
    indicators_to_enrich: dict[str, str] = {}  # indicator → indicator_type
    if base.alert.source_ip:
        indicators_to_enrich.setdefault(base.alert.source_ip, "ip")
    if base.alert.destination_ip:
        indicators_to_enrich.setdefault(base.alert.destination_ip, "ip")
    for d in typed_zeek.dns_queries + typed_zeek.sni_servers + typed_zeek.http_hosts:
        indicators_to_enrich.setdefault(*host_indicator(d))
    for d in typed_zeek.dns_answers:
        # Answers can be IPs (A/AAAA) or domain names (CNAME) — cheap heuristic.
        try:
            ipaddress.ip_address(d)
            indicators_to_enrich.setdefault(d, "ip")
        except ValueError:
            indicators_to_enrich.setdefault(*host_indicator(d))
    # The names and the hash of the alert document. The flow can hold no Zeek
    # record, and the document is then the only place that names the server.
    for ind, ind_type in alert_document_indicators(base.alert).items():
        indicators_to_enrich.setdefault(ind, ind_type)
    # The hash of a file that the flow carried. A network alert names no file,
    # so the Zeek file record of its flow holds the only hash. Security Onion
    # stores the MD5 and the SHA-1 there and no SHA-256 (soc_ai.so_client.fields).
    # A process hash and an MD5 of the alert document are as quiet.
    quiet_hashes: dict[str, str] = {
        ind: ind_type
        for ind, ind_type in indicators_to_enrich.items()
        if ind_type in _HASH_ALGOS and ind != base.alert.file_hash_sha256
    }
    for algo, values in (
        ("sha256", typed_zeek.file_sha256s),
        ("sha1", typed_zeek.file_sha1s),
        ("md5", typed_zeek.file_md5s),
    ):
        for value in values:
            if value not in indicators_to_enrich:
                quiet_hashes.setdefault(value, algo)
    indicators_to_enrich.update(quiet_hashes)

    # 4. Enrich each indicator in parallel.
    async def _do_enrich(ind: str, ind_type: str) -> tuple[str, IndicatorEnrichment]:
        if ind_type == "ip":
            r = await enrich_ip(
                ind,
                settings=settings,
                misp=misp,
                blocklist=enrichment.blocklist,
                maxmind=enrichment.maxmind,
                cloud=enrichment.cloud,
                internal_cidrs=internal_cidrs,
            )
        elif ind_type == "domain":
            r = await enrich_domain(
                ind,
                settings=settings,
                misp=misp,
                blocklist=enrichment.blocklist,
            )
        else:  # sha256 or md5
            r = await enrich_hash(
                ind,
                algo=ind_type,
                settings=settings,
                misp=misp,
                blocklist=enrichment.blocklist,
            )
        return ind, r

    hashes_checked: list[str] = []
    if indicators_to_enrich:
        tasks = [_do_enrich(ind, t) for ind, t in indicators_to_enrich.items()]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        enrichments: dict[str, IndicatorEnrichment] = {}
        for (raised, ind_type), r in zip(indicators_to_enrich.items(), results, strict=True):
            if isinstance(r, BaseException):
                _LOGGER.warning("enrichment task raised: %s", r)
                # The record says that the lookup failed. An indicator with no
                # record read as no hit, and the unattended acknowledge wrote
                # over it.
                enrichments[raised] = IndicatorEnrichment(
                    indicator=raised,
                    indicator_type=ind_type,
                    internal=ind_type == "ip"
                    and _is_internal(
                        raised,
                        settings.internal_cidrs if internal_cidrs is None else internal_cidrs,
                    ),
                    reputation_status=NOT_CHECKED,
                    not_checked_reason="lookup_failed",
                    errors=[f"blocklist lookup failed: {type(r).__name__}"],
                )
                continue
            ind, enrich = r
            if ind in quiet_hashes and not _hash_record_counts(enrich):
                hashes_checked.append(ind)
                continue
            enrichments[ind] = enrich
    else:
        enrichments = {}

    return EnrichedAlertContext(
        alert=base.alert,
        community_id_events=base.community_id_events,
        host_events=base.host_events,
        user_events=base.user_events,
        process_events=base.process_events,
        file_events=base.file_events,
        pivot_summary=base.pivot_summary,
        host_alert_profile=base.host_alert_profile,
        host_alert_window_hours=base.host_alert_window_hours,
        host_alert_profiles=base.host_alert_profiles,
        prefetch_gaps=base.prefetch_gaps,
        host_coverage=base.host_coverage,
        host_pivot_note=base.host_pivot_note,
        target_follow_on=base.target_follow_on,
        typed_zeek=typed_zeek,
        enrichments=enrichments,
        hashes_checked=hashes_checked,
    )


# Datasets written by a network sensor. Their originating document describes
# a FLOW; where a top-level host.name exists on one at all (a stock Filebeat /
# Elastic Agent pipeline — Security Onion strips it), it names the shipper.
_NETWORK_SENSOR_DATASET_PREFIXES: tuple[str, ...] = ("suricata.", "zeek.")
_NETWORK_SENSOR_MODULES: frozenset[str] = frozenset({"suricata", "zeek"})


def _host_pivot_skip_reason(alert: SoAlert) -> str | None:
    """Why the host pivot must not run for ``alert``, or None to run it.

    The pivot is a strict term query on top-level ``host.name``; it is only
    meaningful when that field names an ENDPOINT. Three shapes where it does
    not (each returns the ``skipped_*`` token recorded in prefetch_gaps):

    - ``skipped_field_absent`` — no ``host.name`` at all. The normal SO
      network-alert shape; recorded so an empty host pivot is
      distinguishable from one that ran and found nothing.
    - ``skipped_sensor_identity`` — ``host.name`` equals ``observer.name``
      or ``agent.name``: the shipper stamped its own identity, so a pivot
      would fan out to everything that sensor observed.
    - ``skipped_network_sensor_dataset`` — a ``suricata.*``/``zeek.*``
      document. Whatever a surviving top-level ``host.name`` says there, it
      is the sensor box, never a flow endpoint.
    """
    if not alert.host_name:
        return "skipped_field_absent"
    raw = alert.raw or {}
    sensor_names = {
        name
        for field in ("observer.name", "agent.name")
        if isinstance(name := fields.get_dotted(raw, field), str) and name
    }
    if alert.host_name in sensor_names:
        return "skipped_sensor_identity"
    dataset = alert.event_dataset or ""
    if dataset.startswith(_NETWORK_SENSOR_DATASET_PREFIXES):
        return "skipped_network_sensor_dataset"
    if (alert.event_module or "") in _NETWORK_SENSOR_MODULES:
        return "skipped_network_sensor_dataset"
    return None


# ---------------------------------------------------------------------------
# Endpoint coverage: "this host has no data" vs "this host has no coverage".
#
# The 2026-08-27 eval batch had 6 runs exhaust their 25-call tool budget
# probing ``endpoint.events.*`` for hosts that ship NO endpoint telemetry:
# the dataset inventory truthfully reports that endpoint data exists on the
# grid, so the model — reasoning correctly from what it was told — retried
# the probe across field spellings and widening windows, unable to tell
# "I haven't found it yet" from "it cannot exist". On a real grid every
# EDR-uncovered host (servers outside the agent rollout, contractor laptops,
# appliances, IoT) drains an investigation the same way.
#
# The prefetch therefore answers the coverage question ONCE, with one bounded
# ``size=0`` lookup dispatched alongside the other fan-outs, and records the
# answer in ``prefetch_gaps`` — the channel the host-pivot guard already uses
# for honest gaps. The dataset-name classes below say which datasets COUNT AS
# endpoint/host-agent telemetry (mirroring the inventory docstring's
# host-logging examples); whether any of them exist on THIS grid, and whether
# any of their documents come from THIS alert's hosts, is answered by the
# query, never by this list.
_ENDPOINT_DATASET_EXACT: tuple[str, ...] = ("endpoint", "sysmon", "osquery", "elastic_agent")
_ENDPOINT_DATASET_PREFIXES: tuple[str, ...] = (
    "endpoint.",
    "windows.",
    "sysmon.",
    "osquery.",
    "system.",
    # Elastic Agent's osquery integration and the agent's own logs. A Linux
    # agent with no Elastic Defend ships these and the system.* host logs.
    "osquery_manager.",
    "elastic_agent.",
)
_ENDPOINT_MODULES: frozenset[str] = frozenset(
    {"endpoint", "sysmon", "osquery", "windows", "system", "osquery_manager", "elastic_agent"}
)

# The prefetch_gaps key + reason tokens. CONSTANTS on purpose: the tokens (and
# the prompt blocks keyed on them in soc_ai.agent.prompts) carry no grid
# counts, dataset lists, index names or host identifiers, so the signal reads
# byte-identically for a real uncovered host and a planted one — no
# evaluation tell.
ENDPOINT_COVERAGE_GAP_KEY = "endpoint.coverage"
# A failed read of the coverage has a key of its own. The prompt block and the
# evidence line read ``endpoint.coverage`` only, so a failed read claims nothing.
ENDPOINT_COVERAGE_READ_GAP_KEY = "endpoint.coverage_read"
# One key for each end of the alert: ``host.coverage.source``.
HOST_COVERAGE_GAP_KEY = "host.coverage"
BEHAVIORAL_SUMMARY_GAP_KEY = "behavioral.summary"
ENDPOINT_COVERAGE_HOST_UNCOVERED = "no_endpoint_documents_for_host"
ENDPOINT_COVERAGE_DATASET_ABSENT = "no_endpoint_dataset_on_grid"

# Total window (minutes) centered on the alert. 1440 (±12 h) is the widest
# window the budget-exhausted runs probed, and matches the inventory's default
# discovery window: an endpoint agent that covered this host would have
# shipped SOMETHING within half a day of the alert.
ENDPOINT_COVERAGE_WINDOW_MINUTES = 1440


def _read_gap(exc: Exception) -> str:
    """The gap of a read that raised: ``INCOMPLETE_READ`` when a part of the grid answered."""
    return INCOMPLETE_READ if isinstance(exc, GridPartialResultsError) else type(exc).__name__


def _coverage_gap(reason: str | None) -> str:
    """The same split for a host coverage read, which keeps the class in its reason only."""
    partial = GridPartialResultsError.__name__ in (reason or "")
    return INCOMPLETE_READ if partial else "coverage_read_failed"


def _alert_is_endpoint_document(alert: SoAlert) -> bool:
    """The alert itself IS endpoint telemetry — its host is trivially covered."""
    dataset = alert.event_dataset or ""
    if dataset in _ENDPOINT_DATASET_EXACT or dataset.startswith(_ENDPOINT_DATASET_PREFIXES):
        return True
    return (alert.event_module or "") in _ENDPOINT_MODULES


async def _endpoint_coverage(
    alert: SoAlert,
    elastic: ElasticClient,
    settings: Settings,
    *,
    include_synth: SynthScope = False,
) -> tuple[str | None, str | None]:
    """Does the alert's host ship endpoint telemetry at all? One bounded lookup.

    Returns ``(token, read_gap)``. ``read_gap`` names why the read failed, or is
    ``None``. ``token`` is a ``prefetch_gaps`` reason token, or ``None`` for
    covered/unknown:

    - :data:`ENDPOINT_COVERAGE_HOST_UNCOVERED` — the grid holds endpoint
      documents in the window, but none matching ANY of this alert's host
      identifiers (``host.ip`` / ``source.ip`` / ``destination.ip`` against
      both alert IPs, plus ``host.name`` when it names a genuine endpoint).
      Every endpoint probe keyed on those identifiers is then guaranteed
      empty — the wild-goose-chase case.
    - :data:`ENDPOINT_COVERAGE_DATASET_ABSENT` — zero endpoint documents on
      the whole grid in the window: a network-only deployment (around this
      alert's time, which is what matters for triaging it).
    - ``None`` — covered, or undeterminable (no timestamp / no identifiers /
      the read failed or was partial). A failed read must NEVER claim "no
      coverage": that claim stops the agent from probing, so it is only made
      from a COMPLETE successful read (``require_complete=True`` — a
      partial-shard zero is "could not see", not "not there").

    Cost: one ``size=0`` search (no documents fetched) bounded by the
    ±``ENDPOINT_COVERAGE_WINDOW_MINUTES``/2 range filter and the endpoint
    dataset filter, carrying a single ``filter`` sub-aggregation for the
    host-scoped count — the same order of cost as the existing host-risk
    aggregation it runs beside. Zero queries when the alert is itself an
    endpoint document. It runs once per prefetch, never per tool call, and
    spends nothing from the investigation's tool budget.
    """
    if alert.timestamp is None:
        return None, None
    if _alert_is_endpoint_document(alert):
        return None, None

    ips = [ip for ip in (alert.source_ip, alert.destination_ip) if ip]
    host_clauses: list[dict[str, Any]] = [
        {"terms": {field: ips}} for field in ("host.ip", "source.ip", "destination.ip") if ips
    ]
    if alert.host_name and _host_pivot_skip_reason(alert) is None:
        host_clauses.append({"term": {"host.name": alert.host_name}})
    if not host_clauses:
        return None, None

    delta = timedelta(minutes=ENDPOINT_COVERAGE_WINDOW_MINUTES / 2)
    gte = (alert.timestamp - delta).isoformat()
    lte = (alert.timestamp + delta).isoformat()

    dataset_clause: dict[str, Any] = {
        "bool": {
            "should": [
                *({"term": {"event.dataset": d}} for d in _ENDPOINT_DATASET_EXACT),
                *({"prefix": {"event.dataset": p}} for p in _ENDPOINT_DATASET_PREFIXES),
            ],
            "minimum_should_match": 1,
        }
    }
    query: dict[str, Any] = {
        "bool": {
            "filter": [
                {"range": {"@timestamp": {"gte": gte, "lte": lte}}},
                dataset_clause,
            ],
            # Same exclusions as every other fan-out: the alert's own doc
            # (harmless here — the endpoint-document short-circuit above
            # already returned — but uniform), and the run's synth scope, so
            # a scenario-scoped eval sees exactly its own plants and prod
            # sees none.
            "must_not": [
                {"ids": {"values": [alert.id]}},
                *synth_scope_must_not(include_synth),
            ],
        }
    }
    aggs: dict[str, Any] = {
        "host_docs": {"filter": {"bool": {"should": host_clauses, "minimum_should_match": 1}}}
    }

    try:
        result = await elastic.search(
            settings.events_index_pattern,
            query,
            size=0,
            aggs=aggs,
            require_complete=True,
        )
    except Exception as exc:  # best-effort: unknown coverage, never a false claim
        _LOGGER.warning(
            "endpoint-coverage check for alert %s failed (coverage unknown): %s",
            alert.id,
            type(exc).__name__,
        )
        return None, _read_gap(exc)

    if result.total == 0:
        return ENDPOINT_COVERAGE_DATASET_ABSENT, None
    host_docs = (result.aggregations or {}).get("host_docs") or {}
    count = host_docs.get("doc_count")
    if isinstance(count, int) and count == 0:
        return ENDPOINT_COVERAGE_HOST_UNCOVERED, None
    # Covered — or a malformed agg response, which reads as unknown, not as a claim.
    return None, None


def _is_internal(ip: str, cidrs: Sequence[Any]) -> bool:
    """Whether ``ip`` is an address inside ``cidrs``. An unreadable range matches nothing."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for raw in cidrs or ():
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        if addr.version == net.version and addr in net:
            return True
    return False


def _internal_endpoints(alert: SoAlert, cidrs: Sequence[Any]) -> list[tuple[str, str]]:
    """``[(ip, end)]`` for each end of the alert inside ``cidrs``. Source first."""
    out: list[tuple[str, str]] = []
    for ip, end in ((alert.source_ip, "source"), (alert.destination_ip, "destination")):
        if ip and all(ip != seen for seen, _ in out) and _is_internal(ip, cidrs):
            out.append((ip, end))
    return out


async def _endpoint_host_coverage(
    alert: SoAlert,
    internal_ends: list[tuple[str, str]],
    elastic: ElasticClient,
    settings: Settings,
    *,
    include_synth: SynthScope = False,
) -> list[EndpointCoverage]:
    """One host coverage read per internal endpoint, over the day around the alert.

    The read keys on the address. ``host.ip`` carries the address on the
    documents an agent ships, so the address finds the agent's planes without
    a name. Never raises: a failed read is an entry with ``read_ok`` False.
    """
    if alert.timestamp is None or not internal_ends:
        return []
    since, until = coverage_window(alert.timestamp, now=alert.timestamp + timedelta(days=1))
    reads = await asyncio.gather(
        *(
            host_coverage(
                elastic,
                settings,
                addresses=[ip],
                since=since,
                until=until,
                include_synth=include_synth,
                exclude_ids=[alert.id],
            )
            for ip, _end in internal_ends
        )
    )
    return [
        EndpointCoverage(ip=ip, end=end, coverage=cov)
        for (ip, end), cov in zip(internal_ends, reads, strict=True)
    ]


async def _address_host_pivot(
    alert: SoAlert,
    coverages: list[EndpointCoverage],
    elastic: ElasticClient,
    settings: Settings,
    window_seconds: int,
    max_results: int,
    *,
    include_synth: SynthScope = False,
) -> tuple[list[SoAlert] | None, str, str | None]:
    """The host pivot by address and agent, for the internal hosts that ship host telemetry.

    Returns ``(events, note, gap)``. ``events`` is None when the pivot did not
    run. ``note`` is one sentence that says what the pivot ran on, or why it
    did not run. ``gap`` is the exception class of a failed pivot.

    The pivot reads host-side documents only. Network-sensor documents are
    the community_id pivot's work, and a sensor document that carries a
    ``host.ip`` names the sensor box.
    """
    if alert.timestamp is None:
        return None, "The host pivot did not run. The alert has no timestamp.", None
    if not coverages:
        return None, "The host pivot did not run. The alert has no internal endpoint.", None
    covered = [c for c in coverages if c.coverage.covered]
    if not covered:
        unread = [c.ip for c in coverages if not c.coverage.read_ok]
        if unread:
            return (
                None,
                "The host pivot did not run. soc-ai could not read the coverage of "
                f"{', '.join(unread)}.",
                None,
            )
        return (
            None,
            "The host pivot did not run. No internal endpoint of this alert ships host "
            "telemetry in the window.",
            None,
        )

    ips = [c.ip for c in covered]
    agent_ids = sorted({a.id for c in covered for a in c.coverage.agents if a.id})
    agent_names = sorted({a.name for c in covered for a in c.coverage.agents if a.name})
    should: list[dict[str, Any]] = [{"terms": {"host.ip": ips}}]
    if agent_ids:
        should.append({"terms": {"agent.id": agent_ids}})
    if agent_names:
        should.append({"terms": {"host.name": agent_names}})

    delta = timedelta(seconds=window_seconds)
    gte = (alert.timestamp - delta).isoformat()
    lte = (alert.timestamp + delta).isoformat()
    query: dict[str, Any] = {
        "bool": {
            "filter": [
                {"range": {"@timestamp": {"gte": gte, "lte": lte}}},
                {"bool": {"should": should, "minimum_should_match": 1}},
            ],
            "must_not": [
                {"ids": {"values": [alert.id]}},
                *synth_scope_must_not(include_synth),
                *({"prefix": {"event.dataset": p}} for p in _NETWORK_SENSOR_DATASET_PREFIXES),
                {"terms": {"event.module": sorted(_NETWORK_SENSOR_MODULES)}},
            ],
        }
    }
    on = f"host.ip {', '.join(ips)}"
    if agent_names:
        on += f" and host.name {', '.join(agent_names)}"
    try:
        result = await elastic.search(
            settings.events_index_pattern,
            query,
            size=max_results,
            sort=[{"@timestamp": {"order": "asc"}}],
        )
    except Exception as exc:  # the other pivots survive one failed pivot
        _LOGGER.warning(
            "prefetch address host pivot for alert %s failed: %s", alert.id, type(exc).__name__
        )
        return (
            None,
            f"The host pivot on {on} failed ({type(exc).__name__}). The result is unknown.",
            type(exc).__name__,
        )
    events = [SoAlert.from_es_hit(h) for h in result.hits]
    return (
        events,
        f"The host pivot ran on {on} over the alert window. "
        f"It found {len(events)} host document(s).",
        None,
    )


async def _pivot(
    field_value: str | None,
    field_name: str,
    alert: SoAlert,
    elastic: ElasticClient,
    settings: Settings,
    window_seconds: int,
    max_results: int,
    *,
    include_synth: SynthScope = False,
) -> list[SoAlert]:
    """Run one pivot query, or return ``[]`` if the alert lacks the pivot value."""
    if not field_value or alert.timestamp is None:
        return []

    delta = timedelta(seconds=window_seconds)
    gte = (alert.timestamp - delta).isoformat()
    lte = (alert.timestamp + delta).isoformat()

    # Always exclude the alert under triage from its own fan-out, plus
    # whatever the synth-visibility scope excludes: the prefetch is the
    # synth-first pipeline's PRIMARY evidence path, so in prod (scope False)
    # a real alert sharing a community_id / host.name / user.name with
    # lingering synth fixtures must not pull fabricated evidence in, and in
    # the batch eval (scope = a scenario id) a synth alert must not pull in
    # its SIBLING scenarios' plants either.
    must_not: list[dict[str, Any]] = [
        {"ids": {"values": [alert.id]}},
        *synth_scope_must_not(include_synth),
    ]

    query: dict[str, Any] = {
        "bool": {
            "must": [{"term": {field_name: field_value}}],
            "filter": [{"range": {"@timestamp": {"gte": gte, "lte": lte}}}],
            "must_not": must_not,
        }
    }

    result = await elastic.search(
        settings.events_index_pattern,
        query,
        size=max_results,
        sort=[{"@timestamp": {"order": "asc"}}],
    )
    return [SoAlert.from_es_hit(h) for h in result.hits]


_BEHAVIORAL_PROFILE_FIELDS: tuple[str, ...] = fields.BEACON_PROFILE + fields.DNS_TUNNEL_PROFILE


async def _behavioral_summary_pivot(
    alert: SoAlert,
    elastic: ElasticClient,
    settings: Settings,
    window_seconds: int,
    max_results: int,
    *,
    include_synth: SynthScope = False,
) -> tuple[list[SoAlert], str | None]:
    """Fetch derived BEHAVIORAL-SUMMARY docs for the alert's endpoint IPs.

    The five tight pivots key on ``community_id`` / ``host.name`` / ``user.name``;
    a RITA-style beacon summary or a DNS-tunnel aggregate carries neither (it is a
    per-host rollup written with only ``source.ip`` and a behavioral-profile
    object). So the decisive beacon / DNS-tunnel signal was invisible to the
    prefetch even though the detection logic downstream knows how to read it.

    This pivot closes that gap: match any doc in the window whose source OR
    destination IP is an alert endpoint AND that carries one of the behavioral-
    profile objects (``exists`` on the candidate paths). The profile object is
    rare — only summary docs have it — so this stays naturally low-volume without
    a dataset-name whitelist. Best-effort: any failure returns ``[]`` rather than
    poisoning the prefetch.

    Returns ``(events, gap)``. ``gap`` names why the read failed. A document that
    does not parse is no failed read, because the grid answered."""
    ips = [ip for ip in (alert.source_ip, alert.destination_ip) if ip]
    if not ips or alert.timestamp is None:
        return [], None

    delta = timedelta(seconds=window_seconds)
    gte = (alert.timestamp - delta).isoformat()
    lte = (alert.timestamp + delta).isoformat()

    must_not: list[dict[str, Any]] = [
        {"ids": {"values": [alert.id]}},
        *synth_scope_must_not(include_synth),
    ]

    query: dict[str, Any] = {
        "bool": {
            "must": [
                {
                    "bool": {
                        "should": [
                            {"terms": {"source.ip": ips}},
                            {"terms": {"destination.ip": ips}},
                        ],
                        "minimum_should_match": 1,
                    }
                },
                {
                    "bool": {
                        "should": [{"exists": {"field": f}} for f in _BEHAVIORAL_PROFILE_FIELDS],
                        "minimum_should_match": 1,
                    }
                },
            ],
            "filter": [{"range": {"@timestamp": {"gte": gte, "lte": lte}}}],
            "must_not": must_not,
        }
    }

    try:
        result = await elastic.search(
            settings.events_index_pattern,
            query,
            size=min(max_results, 8),
            sort=[{"@timestamp": {"order": "asc"}}],
        )
    except Exception as exc:  # best-effort: never poison the prefetch (BLE001 ok)
        _LOGGER.warning(
            "behavioral-summary pivot for alert %s failed: %s", alert.id, type(exc).__name__
        )
        return [], _read_gap(exc)
    try:
        # Materialize inside the try: a single schema-drifted summary doc (a
        # list/dict where SoAlert expects a scalar) would otherwise raise
        # pydantic.ValidationError here and, because the outer gather is NOT
        # return_exceptions=True, abort the ENTIRE prefetch. Best-effort means
        # a bad hit costs this pivot's evidence, not the whole investigation.
        return [SoAlert.from_es_hit(h) for h in result.hits], None
    except Exception as exc:  # best-effort: never poison the prefetch (BLE001 ok)
        _LOGGER.warning(
            "behavioral-summary pivot for alert %s failed: %s", alert.id, type(exc).__name__
        )
        return [], None


# ---------------------------------------------------------------------------
# Target follow-on: what the target of an internal alert did after the alert.
#
# Evaluation scenario h6 (2026-11-21): host A calls WMI ExecMethod on host B,
# and two seconds later B fetches a script from a new external address. In 5
# of 5 investigations the model never read what B did after the call, because
# every pivot above reads the alert flow or the time before the alert. This
# pivot reads forward from the target. The trigger is the shape of the data:
# two different internal ends and a timestamp. A rule name never decides.
TARGET_FOLLOW_ON_GAP_KEY = "target.follow_on"
# The look-back of the history read, in days. The look-back ends at the alert.
TARGET_FOLLOW_ON_LOOKBACK_DAYS = 30
# Alert documents of other rules are no follow-on record of the target.
_ALERT_DOCUMENT_MUST_NOT: tuple[dict[str, Any], ...] = (
    {"term": {"event.dataset": "suricata.alert"}},
    {"term": {"event.kind": "alert"}},
)


def _utcnow() -> datetime:
    """The current time. Tests replace this function."""
    return datetime.now(UTC)


def _follow_on_applies(alert: SoAlert, internal_ends: list[tuple[str, str]]) -> bool:
    """Whether the alert has a timestamp and two different internal ends.

    ``_internal_endpoints`` lists an address one time, so an alert with the
    same address at both ends gives one entry and the pivot does not apply.
    """
    if alert.timestamp is None:
        return False
    return [end for _ip, end in internal_ends] == ["source", "destination"]


# The most external addresses that the window read counts. The buckets come
# in the order of the first record, so the addresses that the target contacted
# first after the alert stay inside the cap.
_FOLLOW_ON_ADDRESS_BUCKETS = 50
# The most entries in ``TargetFollowOn.destinations``.
_FOLLOW_ON_MAX_DESTINATIONS = 10


def _follow_on_window_query(
    alert: SoAlert,
    target: str,
    start: datetime,
    window_seconds: int,
    internal_cidrs: Sequence[Any],
    settings: Settings,
    include_synth: SynthScope,
    *,
    addresses: Sequence[str] | None = None,
) -> dict[str, Any]:
    """The filter of read 1 and read 3: the target to external, in the window.

    The range is closed and always spans the full window. ``addresses``
    narrows read 3 to the addresses that read 2 did not clear.
    """
    filters: list[dict[str, Any]] = [
        {"term": {"source.ip": target}},
        {"exists": {"field": "destination.ip"}},
        {
            "range": {
                "@timestamp": {
                    "gte": start.isoformat(),
                    "lte": (start + timedelta(seconds=window_seconds)).isoformat(),
                }
            }
        },
        {
            "bool": {
                "should": [
                    *({"prefix": {"event.dataset": p}} for p in _NETWORK_SENSOR_DATASET_PREFIXES),
                    {"terms": {"event.module": sorted(_NETWORK_SENSOR_MODULES)}},
                ],
                "minimum_should_match": 1,
            }
        },
    ]
    if addresses is not None:
        filters.append({"terms": {"destination.ip": list(addresses)}})
    return {
        "bool": {
            "filter": filters,
            "must_not": [
                {"ids": {"values": [alert.id]}},
                *synth_scope_must_not(include_synth),
                _internal_dest_exclusion(settings, internal_cidrs),
                *_ALERT_DOCUMENT_MUST_NOT,
            ],
        }
    }


async def _target_follow_on(
    alert: SoAlert,
    internal_ends: list[tuple[str, str]],
    internal_cidrs: Sequence[Any],
    elastic: ElasticClient,
    settings: Settings,
    window_seconds: int,
    max_results: int,
    *,
    include_synth: SynthScope = False,
) -> tuple[TargetFollowOn | None, str | None]:
    """Read what the target did right after the alert. Returns ``(record, gap)``.

    Three reads. Read 1 counts the network sensor records from the target to
    each external address in the window after the alert, with the first
    record of each address. Read 2 counts, for each address of read 1, the
    distinct earlier days with a record from the target to the address. Read 3
    gets the records to the addresses with no earlier record. The history
    decides which records come back, so routine egress of a busy target does
    not push the record of a new address out of the cap.

    The record is None when the pivot does not apply or read 1 fails. ``gap``
    is the exception class of the first failed read. When read 2 fails, each
    ``prior_days`` stays None and read 3 gets the records to all addresses.
    When read 3 fails, the destinations stay and ``events`` is empty. Never
    raises.
    """
    start = alert.timestamp
    target = alert.destination_ip
    if start is None or not target or not _follow_on_applies(alert, internal_ends):
        return None, None
    elapsed = (_utcnow() - start).total_seconds()
    covered = max(0, min(window_seconds, int(elapsed)))

    def window_query(addresses: Sequence[str] | None = None) -> dict[str, Any]:
        return _follow_on_window_query(
            alert,
            target,
            start,
            window_seconds,
            internal_cidrs,
            settings,
            include_synth,
            addresses=addresses,
        )

    def failed(read: str, exc: BaseException) -> str:
        _LOGGER.warning(
            "prefetch target follow-on %s for alert %s failed: %s",
            read,
            alert.id,
            type(exc).__name__,
        )
        return type(exc).__name__

    try:
        destinations, total = await _follow_on_address_counts(
            start, window_query(), elastic, settings
        )
    except Exception as exc:  # the other pivots survive one failed pivot
        return None, failed("address read", exc)

    gap: str | None = None
    if destinations:
        try:
            prior = await _follow_on_prior_days(
                start, target, [d.ip for d in destinations], elastic, settings, include_synth
            )
        except Exception as exc:  # the counts stay; the history is unknown
            gap = failed("history read", exc)
        else:
            for d in destinations:
                d.prior_days = prior.get(d.ip)

    # The addresses with no earlier record, and the addresses whose history is
    # unknown. A routine destination has prior_days above 0 and adds no record.
    unknown = [d.ip for d in destinations if d.prior_days is None or d.prior_days == 0]
    events: list[SoAlert] = []
    if unknown:
        try:
            result = await elastic.search(
                settings.events_index_pattern,
                window_query(unknown),
                size=max_results,
                sort=[{"@timestamp": {"order": "asc"}}],
            )
            events = [SoAlert.from_es_hit(h) for h in result.hits]
        except Exception as exc:  # the destinations stay; the records are unknown
            gap = gap or failed("record read", exc)

    destinations.sort(
        key=lambda d: (
            d.prior_days != 0,
            d.first_offset_seconds if d.first_offset_seconds is not None else float("inf"),
        )
    )
    return (
        TargetFollowOn(
            target_ip=target,
            window_seconds=covered,
            events=events,
            destinations=destinations[:_FOLLOW_ON_MAX_DESTINATIONS],
            destinations_total=total,
        ),
        gap,
    )


async def _follow_on_address_counts(
    start: datetime,
    query: dict[str, Any],
    elastic: ElasticClient,
    settings: Settings,
) -> tuple[list[FollowOnDestination], int]:
    """Read 1: one entry for each external address, and the count of addresses.

    One ``size=0`` request. A ``terms`` aggregation on ``destination.ip``
    gives the record count of each address, and a ``min`` of ``@timestamp``
    in each bucket gives the first record. The buckets come in the order of
    the first record. A ``cardinality`` aggregation counts the addresses
    past the bucket cap. Raises on a failed read.
    """
    aggs: dict[str, Any] = {
        "follow_on_destinations": {
            "terms": {
                "field": "destination.ip",
                "size": _FOLLOW_ON_ADDRESS_BUCKETS,
                "order": {"first_seen": "asc"},
            },
            "aggs": {"first_seen": {"min": {"field": "@timestamp"}}},
        },
        "follow_on_destination_count": {"cardinality": {"field": "destination.ip"}},
    }
    result = await elastic.search(settings.events_index_pattern, query, size=0, aggs=aggs)
    aggregations = result.aggregations or {}
    raw = (aggregations.get("follow_on_destinations") or {}).get("buckets") or []
    destinations: list[FollowOnDestination] = []
    for bucket in raw if isinstance(raw, list) else []:
        if not isinstance(bucket, dict) or not bucket.get("key"):
            continue
        destinations.append(
            FollowOnDestination(
                ip=str(bucket["key"]),
                records=int(bucket.get("doc_count") or 0),
                first_offset_seconds=_offset_seconds(start, bucket.get("first_seen")),
                lookback_days=TARGET_FOLLOW_ON_LOOKBACK_DAYS,
            )
        )
    count = (aggregations.get("follow_on_destination_count") or {}).get("value")
    # The cardinality is an estimate. It never reads below the buckets in hand.
    total = max(int(count) if isinstance(count, int | float) else 0, len(destinations))
    return destinations, total


def _offset_seconds(start: datetime, agg: Any) -> float | None:
    """Seconds from ``start`` to the value of a ``min`` aggregation on a date."""
    if not isinstance(agg, dict):
        return None
    value = agg.get("value")
    if isinstance(value, int | float):
        return round(value / 1000 - start.timestamp(), 3)
    text = agg.get("value_as_string")
    if isinstance(text, str) and text:
        try:
            when = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return round((when - start).total_seconds(), 3)
    return None


async def _follow_on_prior_days(
    end: datetime,
    target: str,
    ips: list[str],
    elastic: ElasticClient,
    settings: Settings,
    include_synth: SynthScope,
) -> dict[str, int]:
    """``{ip: distinct days}`` with a record from ``target`` to ``ip`` before the alert.

    Read 2. One ``size=0`` request. A ``filters`` aggregation names one bucket
    for each address, and a day histogram inside each bucket counts the days.
    The look-back is :data:`TARGET_FOLLOW_ON_LOOKBACK_DAYS` and ends at the
    alert timestamp, which the range excludes. Imported and replayed records
    are no history of the network, so the read leaves them out, the same as
    ``t_prevalence``. An address with no bucket in the response is absent from
    the result, so the caller reads its count as unknown. Raises on a failed
    read.
    """
    since = end - timedelta(days=TARGET_FOLLOW_ON_LOOKBACK_DAYS)
    query: dict[str, Any] = {
        "bool": {
            "filter": [
                {"term": {"source.ip": target}},
                {"terms": {"destination.ip": ips}},
                {"range": {"@timestamp": {"gte": since.isoformat(), "lt": end.isoformat()}}},
            ],
            "must_not": [*synth_scope_must_not(include_synth), *provenance_must_not(LIVE)],
        }
    }
    aggs: dict[str, Any] = {
        "follow_on_history": {
            "filters": {"filters": {ip: {"term": {"destination.ip": ip}} for ip in ips}},
            "aggs": {
                "days": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "calendar_interval": "day",
                        "min_doc_count": 1,
                    }
                }
            },
        }
    }
    result = await elastic.search(settings.events_index_pattern, query, size=0, aggs=aggs)
    raw = ((result.aggregations or {}).get("follow_on_history") or {}).get("buckets") or {}
    buckets: dict[str, Any] = raw if isinstance(raw, dict) else {}
    out: dict[str, int] = {}
    for ip in ips:
        bucket = buckets.get(ip)
        if not isinstance(bucket, dict):
            continue
        days = (bucket.get("days") or {}).get("buckets") or []
        out[ip] = sum(1 for b in days if isinstance(b, dict) and int(b.get("doc_count") or 0) > 0)
    return out


# The ``prefetch_gaps`` key of the alerts of the hosts (:func:`_host_risk`). The
# value is an exception class, or ``INCOMPLETE_READ`` when a cluster did not answer.
HOST_ALERTS_GAP_KEY = "host.alerts"


def _end_key(side: str, ip: str) -> str:
    return f"{side}|{ip}"


async def _host_risk(
    alert: SoAlert,
    elastic: ElasticClient,
    settings: Settings,
    window_hours: int,
    *,
    include_synth: SynthScope = False,
) -> tuple[dict[str, int], list[HostAlertProfile], str | None]:
    """Aggregate the recent alert histogram for the alert's endpoint IPs.

    Returns ``({rule_name: count}, per_end, gap)``. The first value pools every
    Suricata alert touching the alert's source OR destination IP within
    ±``window_hours`` (the focus alert and, by default, synthetic-eval docs
    excluded). This is the wide host-risk signal the 5 tight pivots miss: they
    key on community_id/host.name/user.name (absent on so-import-pcap /
    network-sensor alerts) and span only ±5 min, so a compromised host's RAT/C2
    check-ins fired hours away are invisible to them. Keyed on the IPs a
    network alert always carries instead.

    ``per_end`` is the same window split per endpoint IP and per side, one
    :class:`HostAlertProfile` for each end of the alert that names an IP. A
    reader that names one host reads its entry, never the pooled histogram
    (dogfood 2026-10-01 RL3).

    Best-effort: a failure (field-mapping, timeout) never stops the prefetch,
    because this is additive context and no hard gate. ``gap`` then holds the
    exception class, or ``INCOMPLETE_READ`` when a cluster did not answer. The
    page said "No other alerts on this host in the window." for the second and
    showed no panel for the first (panel 1.6.2, F4).
    """
    ends: list[tuple[str, str]] = []
    if alert.source_ip:
        ends.append(("source", alert.source_ip))
    if alert.destination_ip and alert.destination_ip != alert.source_ip:
        ends.append(("destination", alert.destination_ip))
    ips = [ip for _end, ip in ends]
    if not ips or alert.timestamp is None or window_hours <= 0:
        return {}, [], None

    delta = timedelta(hours=window_hours)
    gte = (alert.timestamp - delta).isoformat()
    lte = (alert.timestamp + delta).isoformat()

    must_not: list[dict[str, Any]] = [
        {"ids": {"values": [alert.id]}},
        *synth_scope_must_not(include_synth),
    ]

    query: dict[str, Any] = {
        "bool": {
            "should": [
                {"terms": {"source.ip": ips}},
                {"terms": {"destination.ip": ips}},
            ],
            "minimum_should_match": 1,
            "filter": [
                {"term": {"event.dataset": "suricata.alert"}},
                {"range": {"@timestamp": {"gte": gte, "lte": lte}}},
            ],
            "must_not": must_not,
        }
    }
    side_filters: dict[str, Any] = {}
    for ip in ips:
        side_filters[_end_key("source", ip)] = {"term": {"source.ip": ip}}
        side_filters[_end_key("destination", ip)] = {"term": {"destination.ip": ip}}
    aggs = {
        "rules": {"terms": {"field": "rule.name", "size": 50}},
        "ends": {
            "filters": {"filters": side_filters},
            "aggs": {"rules": {"terms": {"field": "rule.name", "size": 50}}},
        },
    }

    try:
        result = await elastic.search(
            settings.events_index_pattern,
            query,
            size=0,
            aggs=aggs,
        )
    except Exception as exc:
        _LOGGER.warning("host-risk aggregation failed for alert %s: %s", alert.id, exc)
        return {}, [], type(exc).__name__

    aggregations = result.aggregations or {}
    profile = _rule_buckets(aggregations.get("rules"))
    end_buckets_raw = (aggregations.get("ends") or {}).get("buckets") or {}
    end_buckets: dict[str, Any] = end_buckets_raw if isinstance(end_buckets_raw, dict) else {}
    per_end = [
        HostAlertProfile(
            ip=ip,
            end=end,
            as_source=_rule_buckets((end_buckets.get(_end_key("source", ip)) or {}).get("rules")),
            as_destination=_rule_buckets(
                (end_buckets.get(_end_key("destination", ip)) or {}).get("rules")
            ),
        )
        for end, ip in ends
    ]
    return profile, per_end, INCOMPLETE_READ if result.incomplete else None


def _rule_buckets(agg: Any) -> dict[str, int]:
    """``{rule_name: doc_count}`` from a terms aggregation result."""
    buckets = (agg.get("buckets") or []) if isinstance(agg, dict) else []
    profile: dict[str, int] = {}
    for b in buckets:
        if not isinstance(b, dict):
            continue
        key = b.get("key")
        count = b.get("doc_count")
        if key and isinstance(count, int):
            profile[str(key)] = count
    return profile


__all__ = [
    "ENDPOINT_COVERAGE_DATASET_ABSENT",
    "ENDPOINT_COVERAGE_GAP_KEY",
    "ENDPOINT_COVERAGE_HOST_UNCOVERED",
    "ENDPOINT_COVERAGE_WINDOW_MINUTES",
    "HOST_ALERTS_GAP_KEY",
    "TARGET_FOLLOW_ON_GAP_KEY",
    "TARGET_FOLLOW_ON_LOOKBACK_DAYS",
    "AlertContext",
    "EnrichedAlertContext",
    "FollowOnDestination",
    "HostAlertProfile",
    "TargetFollowOn",
    "get_alert_context",
    "get_enriched_alert_context",
]
