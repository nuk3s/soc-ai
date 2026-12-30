"""Auto-triage: hunt alerts above a configurable severity floor, deduped by similarity.

One Target per uncovered cluster among groups at or above the configured
severity floor is queued for a sequential investigation run. A cluster is a
rule plus the subject it fired about: the two flow endpoints, or the machine
when there was no flow (see :func:`soc_ai.store.investigations.pair_key`).
Endpoint-shaped detections cluster rather than being dropped. Progress is
tracked in ``AutoTriageStatus`` on ``app.state``.

The severity floor is read from ``settings.auto_triage_min_severity`` (default
"high") and derived into a band by the API layer before being passed in.
"""

from __future__ import annotations

import asyncio
import logging
import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from elasticsearch import ApiError

from soc_ai.agent import rule_prior
from soc_ai.agent._gateway_retry import GATEWAY_USER_AGENT
from soc_ai.api.deps import ctx_from_state
from soc_ai.api.runner import run_recorded
from soc_ai.errors import OqlValidationError
from soc_ai.oracle import retry as oracle_retry
from soc_ai.so_client import id_lookup
from soc_ai.so_client.elastic import GridQueryRejectedError
from soc_ai.so_client.fields import detection_name_of_source, get_dotted
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_prior as rule_prior_store
from soc_ai.triage_models import is_pipeline_fallback
from soc_ai.webui import alerts_query as aq
from soc_ai.webui import autotriage_health, feed_hold, rule_decisions
from soc_ai.webui.autotriage_health import TriageHealth, WritePause

_LOGGER = logging.getLogger(__name__)

# Fallback band used only when no severity band is passed explicitly (e.g. in
# tests that construct AutoTriageStatus directly without going through the API
# layer, which normally derives the band from settings.auto_triage_min_severity).
# Carries the unlabelled selector for the reason config_severity_band does.
_DEFAULT_SEVERITIES: tuple[str, ...] = ("critical", "high", aq.UNKNOWN_SEVERITY)

_STATE_ATTR = "_autotriage_status"


@dataclass
class Target:
    """One investigation target: the newest event in an uncovered cluster."""

    alert_es_id: str
    rule_name: str
    src_ip: str
    dst_ip: str
    # The event's severity label and machine name, for the rule prior's
    # safeguards. Empty when the planner did not read them (an explicit
    # selection): the prior then holds, because it cannot rule out critical.
    severity: str = ""
    host_name: str = ""
    # The names of the external end that the alert document carries (TLS
    # server name, HTTP host, DNS query), for safeguard 1 of the rule prior.
    external_names: tuple[str, ...] = ()
    # The run whose Oracle escalation failed, when the Oracle retry queue
    # planned this target (soc_ai.oracle.retry). The new run exists to reach
    # the Oracle, so the rule prior does not cover it, and its actor names
    # the queue. Empty on every other target.
    oracle_retry_of: str = ""
    # The @timestamp of the alert, from the grid read that planned the sweep.
    # The prefetch of the run looks the alert up in a window around it
    # (InvestigationContext.alert_time_hint). None: the run asks the store.
    event_time: str | None = None


@dataclass
class InheritedAck:
    """An alert skipped by verdict inheritance whose inherited verdict qualifies
    for auto-ack.

    Inheritance used to be display-only: the sweep skipped the cluster and the
    UI showed the inherited FP verdict, but nothing ever acknowledged the alert
    in Security Onion — inherited FPs lingered unacked forever. When
    ``auto_ack_fp_enabled`` is on, the worker acks these (same confidence
    threshold + high-stakes guard as a direct auto-ack)."""

    alert_es_id: str
    rule_name: str
    inherited_from: str  # investigation id the verdict was inherited from
    confidence: float
    # The @timestamp of the alert, from the grid read that planned the sweep.
    # The lookup of the worker searches a window around it. None: no window.
    event_time: str | None = None


@dataclass
class AutoTriageStatus:
    active: bool = False
    total: int = 0
    hunted: int = 0
    skipped: int = 0
    failed: int = 0
    finished_at: str | None = None
    # The batch that the counts and ``finished_at`` belong to. reset() sets a new
    # id, and claim() keeps the old one, because the counts stay until the plan
    # is ready. The console compares it, so the counts of a later batch are never
    # the result of the batch that an analyst started (panel 1.6.2, M3). It is
    # random, because a number would start again with the process.
    batch_id: str | None = None
    # The finish of the batch before this one. reset() moves ``finished_at``
    # here before it clears it, so a batch in progress still states when the
    # last batch finished. Status read "running · never" during each batch
    # (usability study 2026-11-22, E3).
    previous_finished_at: str | None = None
    # severities this run operates on (shown in the status chip)
    severities: tuple[str, ...] = _DEFAULT_SEVERITIES
    # live progress: rule name (or alert id) currently being investigated
    current: str | None = None
    # cumulative tool calls fired across the run so far
    tool_calls: int = 0
    # inherited-verdict FP alerts this run acknowledged in SO (auto_ack_fp_enabled)
    inherited_acked: int = 0
    # Every inherited-verdict ack ever written, read back from the store at the
    # end of the pass. The per-run counter above dies with the sweep, which is
    # how this path reached 110,693 writes to the analyst's grid without any
    # surface in the product being able to say so.
    inherited_acked_total: int = 0
    # Why inherited acks were held back this run (reason code -> count):
    # ``no_investigation`` (the source verdict retrieved nothing),
    # ``high_stakes``, ``analyst_verdict``, ``earlier_true_positive`` (an
    # earlier run of the alert leaned true positive), ``earlier_runs_unread``,
    # ``ack_paused`` (the write pause is open, see ``write_pause``).
    # Reset per run alongside ``inherited_acked``.
    inherited_refused: dict[str, int] = field(default_factory=dict)
    # per-reason breakdown of ``skipped`` for this run (reason code -> count).
    # Written by the planner (plan_targets / plan_targets_for_ids) so the polling
    # status can explain WHICH class of skip happened, not just a bare count.
    # The values always sum to ``skipped``. reset() leaves this alone — the
    # planner is its sole writer and runs before every reset in production.
    skipped_reasons: dict[str, int] = field(default_factory=dict)
    # What this run could NOT read off the grid — one short label per failed
    # query ("severity critical", "rule ET SCAN thing"). Written by the planner
    # on the same contract as ``skipped_reasons`` (sole writer, survives
    # reset()). Labels name the QUERY, never the exception text: a raw
    # elastic_transport error carries the grid's host:port and this field is
    # rendered in the console.
    #
    # A sweep that could not look must not report a drained queue: while this is
    # non-empty the dashboard tile says "degraded", not "0 investigated".
    grid_errors: list[str] = field(default_factory=list)
    # What the plan of this run left out (review 3, Q11). ``events_not_read``:
    # the alerts of the planned rules past the newest
    # :data:`EVENTS_PER_RULE` of each rule, from the count of each group of the
    # band. The plan saw none of them. ``pairs_over_cap``: the pairs that the
    # plan found and ``auto_triage_max_targets`` cut. The next sweep can take
    # them. Written by the planner on the contract of ``skipped_reasons``.
    events_not_read: int = 0
    pairs_over_cap: int = 0
    # Targets the rule prior covered this run with no model call (live mode).
    # Kept apart from ``hunted``: no model investigated them.
    prior_covered: int = 0
    # set by the stop endpoint; the worker checks it between targets and aborts.
    cancelled: bool = False
    # The retry alarm, the pause and the heals (soc_ai.webui.autotriage_health).
    # They span runs, so reset() does not touch them.
    health: TriageHealth = field(default_factory=TriageHealth, repr=False, compare=False)
    # The pause of the unattended acknowledges (autotriage_health.WritePause).
    # It spans runs, so reset() does not touch it.
    write_pause: WritePause = field(default_factory=WritePause, repr=False, compare=False)
    # internal: keep a reference to the running task to prevent GC
    _task: asyncio.Task[None] | None = field(default=None, repr=False, compare=False)

    @property
    def degraded(self) -> bool:
        """True when part (or all) of this run's planning could not read the grid.

        The counters alone cannot express this: a sweep that read nothing and a
        sweep that found nothing both land total=0, failed=0.
        """
        return bool(self.grid_errors)

    def reset(
        self,
        *,
        active: bool,
        total: int,
        skipped: int,
        severities: tuple[str, ...] = _DEFAULT_SEVERITIES,
    ) -> None:
        self.batch_id = uuid.uuid4().hex
        self.active = active
        self.total = total
        self.hunted = 0
        self.skipped = skipped
        self.failed = 0
        if self.finished_at is not None:
            self.previous_finished_at = self.finished_at
        self.finished_at = None
        self.severities = severities
        self.current = None
        self.tool_calls = 0
        self.inherited_acked = 0
        self.inherited_refused = {}
        self.prior_covered = 0
        self.cancelled = False

    def claim(self) -> None:
        """Take the single-flight slot before the planning reads.

        A Stop from this point on stands. :meth:`stopped_in_planning` reads it
        after the plan, because :meth:`reset` clears ``cancelled``. A Stop of
        an earlier sweep does not carry into this one.
        """
        self.active = True
        self.cancelled = False

    def stopped_in_planning(self, *, skipped: int, severities: tuple[str, ...]) -> bool:
        """True when a Stop came while the sweep planned. The sweep then ends with no target.

        Review 3, Q16d: :meth:`reset` cleared the Stop of the planning window,
        and the whole batch ran. The sweep now lands as finished and stopped,
        with no investigation and no inherited acknowledge.
        """
        if not self.cancelled:
            return False
        self.reset(active=False, total=0, skipped=skipped, severities=severities)
        self.cancelled = True
        self.finished_at = datetime.now(UTC).isoformat()
        return True


def request_stop(state: Any) -> bool:
    """Signal an in-flight auto-triage run to stop after the current target.

    Returns True if a run was active (so the caller can report it). The worker
    loop checks ``status.cancelled`` between targets; the task reference is left
    to finish its current investigation cleanly rather than hard-cancelled.
    """
    status = get_status(state)
    if not status.active:
        return False
    status.cancelled = True
    return True


def get_status(state: Any) -> AutoTriageStatus:
    """Lazily attach an :class:`AutoTriageStatus` to *app.state* and return it."""
    if not hasattr(state, _STATE_ATTR):
        setattr(state, _STATE_ATTR, AutoTriageStatus())
    return getattr(state, _STATE_ATTR)  # type: ignore[no-any-return]


# The newest alerts of one rule that the plan of a sweep reads. The plan counts
# the rest in ``events_not_read`` (review 3, Q11).
EVENTS_PER_RULE = 20


def _stash_skipped_reasons(state: Any, reasons: dict[str, int]) -> None:
    """Record the planner's per-reason skip breakdown on the run's status.

    Written by the planner before it returns (and before the caller's
    ``status.reset(...)``, which deliberately leaves this field alone). The
    planner is the sole writer, so it always overwrites any prior run's tally —
    a fresh run with no skips lands an empty dict, never stale reasons.
    """
    get_status(state).skipped_reasons = dict(reasons)


def _stash_left_out(state: Any, *, events_not_read: int, pairs_over_cap: int) -> None:
    """Record what the plan left out (same contract as :func:`_stash_skipped_reasons`)."""
    status = get_status(state)
    status.events_not_read = max(int(events_not_read), 0)
    status.pairs_over_cap = max(int(pairs_over_cap), 0)


def _stash_grid_errors(state: Any, labels: list[str]) -> None:
    """Record which grid queries this run could not read (same contract as
    :func:`_stash_skipped_reasons`: the planner is the sole writer, so a run that
    read the grid overwrites a previous run's marks with an empty list).

    One asymmetry with ``skipped_reasons``, and it is the whole point of this
    field: an empty list is a CLAIM about the grid, not a bookkeeping default.
    Only a planner that got an answer out of the grid may make it —
    :func:`plan_targets_for_ids` calls this with ``[]`` only when its one lookup
    came back, because a path that asked nothing has learned nothing.
    """
    get_status(state).grid_errors = list(labels)


def _bump(counts: dict[str, int], reason: str) -> None:
    """Increment a per-reason skip tally in place."""
    counts[reason] = counts.get(reason, 0) + 1


def _event_key(rule_name: str, ev: aq.AlertEvent) -> inv_svc.PairKey:
    """The store's inheritance key for one alert-queue event."""
    return inv_svc.pair_key(rule_name, ev.src_ip, ev.dst_ip, ev.subject_host)


def _cluster_events(
    rule_events: dict[str, list[aq.AlertEvent]],
) -> dict[inv_svc.PairKey, aq.AlertEvent]:
    """Cluster events by :func:`inv_svc.pair_key`, keeping the newest per cluster.

    A missing endpoint DEGRADES the key to ``""`` rather than dropping the
    event. Dropping is what this used to do — tallying the event under a
    ``"no_ip"`` skip — and it made the scheduled sweep network-flow-only: every
    endpoint/process-shaped detection (Sigma host rules carry no ``source.*`` /
    ``destination.*`` at all) was seen and discarded on every 5-minute sweep,
    forever. Prod bore that out — every no-IP investigation on record was
    started by a human, none by the scheduler.

    Degrading rather than abandoning the key preserves the dedupe the clustering
    exists for: all events of ONE rule on ONE subject collapse into ONE cluster,
    so a chatty host rule yields one investigation per sweep, not one per event.
    A per-event fallback key would have destroyed exactly that.

    The host is in the key only when both endpoints are empty, and the reason is
    in :func:`inv_svc.pair_key`: a flow seen by two sensors carries two
    ``host.name`` values and must not split, while a detection with no flow has
    no other subject at all. Until it did, two machines tripping one Sigma rule
    were one cluster and one verdict.

    The key shape is load-bearing beyond this dict: the keys are handed straight
    to the store's lookups (:func:`inv_svc.running_for_pairs`,
    :func:`inv_svc.latest_for_pairs`), which re-derive the same key from DB rows.
    """
    clusters: dict[inv_svc.PairKey, aq.AlertEvent] = {}
    for rule_name, events in rule_events.items():
        for ev in events:
            key = _event_key(rule_name, ev)
            if key not in clusters:
                # events are newest-first from fetch_group_events
                clusters[key] = ev
    return clusters


class _BlindSweep(Exception):
    """Internal: planning read NOTHING off the grid.

    Carries the real ES exception so the caller can re-raise it (the route needs
    it to tell a transport failure from an ES 4xx) plus the per-query labels for
    the degraded marker.
    """

    def __init__(self, cause: Exception, labels: list[str]) -> None:
        super().__init__("auto-triage planning could not read the grid")
        self.cause = cause
        self.labels = labels


def _is_query_class(exc: BaseException) -> bool:
    """True when the failure is about the QUERY, not about the grid's health.

    A filter the OQL parser refuses never reaches the grid, and one the grid
    itself answers 4xx to (a parsing_exception, a mapping conflict) was read and
    rejected — the grid is up either way. Both are deterministic: they fail
    identically for every severity and retrying will not help. Neither may be
    labelled into ``grid_errors``, or a bad filter on a perfectly healthy grid
    leaves the dashboard claiming an outage until the next sweep. A degraded
    mark that fires on operator error is a mark analysts learn to ignore — the
    same defect as the false all-clear, aimed the other way. These are re-raised
    unlabelled for the route to map to a 400.

    429 is the one 4xx that fails both halves of that test, and it is carved out
    here for the same reason ``routes_alerts._es_api_error_http`` carves it out:
    a saturated grid — search queue full, or an aggregation tripping the parent
    circuit breaker — answers 429 to a query that is perfectly well formed and
    that succeeds unchanged once the cluster recovers. Nothing about it is the
    operator's doing, so filing it by HTTP number accuses the analyst of a typo
    and, worse here than on the routes, keeps it out of ``grid_errors``: the
    sweep never ran, yet the tile records a finished batch that found nothing.

    Nor is it deterministic-and-unretryable the way its 4xx siblings are.
    ``ElasticClient`` sets ``retry_on_status=(429, 502, 503, 504)``, so a 429
    that reaches application code has ALREADY been retried ``es_max_retries``
    times and lost every time. That is sustained saturation rather than a blip,
    and it is what makes "the grid is degraded" the honest reading of this
    status rather than a guess.

    408 is carved out beside it, and more plainly still: a request-timeout status
    is a statement about the GRID, never about the query text. Nothing an analyst
    can type makes a search finish inside a proxy's patience, and RFC 9110 says
    outright that the client may repeat the request — the definition of
    retryable, and the opposite of the deterministic 4xx this function exists to
    let through. In practice it is a load balancer in front of Elasticsearch
    giving up under load: 429's story with a different number on it, and the harm
    of misfiling it is 429's harm too — the sweep read nothing, and the tile
    records a finished batch that found nothing.
    """
    if isinstance(exc, OqlValidationError):
        return True
    if isinstance(exc, ApiError):
        status = getattr(getattr(exc, "meta", None), "status", None)
        return status is not None and 400 <= status < 500 and status not in (408, 429)
    return False


def _is_rejected_filter(exc: BaseException, oql: str | None) -> bool:
    """True when the grid rejected a read that carries the analyst's filter.

    The grid answered and the query was wrong for a field
    (:class:`GridQueryRejectedError`). With an analyst filter that is the
    analyst's to correct, and the route answers 400 ``query_rejected``. With
    no filter the read is soc-ai's own and keeps the degraded mark of today.
    """
    return isinstance(exc, GridQueryRejectedError) and bool((oql or "").strip())


async def _read_backlog(
    state: Any,
    *,
    time_range: str,
    oql: str | None,
    severities: tuple[str, ...],
) -> tuple[dict[str, list[aq.AlertEvent]], list[str], int]:
    """Read the alert backlog: groups per severity, then events per group.

    Returns ``(rule_name -> events, labels of the queries that failed, the
    alerts not read)``. The last value is the count of the groups of each
    rule that was read, less the events read for it: the plan reads the newest
    :data:`EVENTS_PER_RULE` alerts of a rule (review 3, Q11). A
    partial failure is survivable and returns what WAS readable; a total failure
    raises :class:`_BlindSweep`, because "we read nothing" and "there is nothing"
    are the same empty dict and must not be the same answer.
    """
    settings = state.settings
    elastic = state.elastic
    # Labels for the queries this run could not read (see AutoTriageStatus.grid_errors).
    grid_errors: list[str] = []
    last_error: Exception | None = None

    all_groups: list[aq.AlertGroup] = []
    severities_read = 0
    for severity in severities:
        try:
            page = await aq.fetch_groups(
                elastic, settings, time_range=time_range, severity=severity, oql=oql
            )
            all_groups.extend(page.groups)
            severities_read += 1
        except Exception as exc:
            if _is_query_class(exc) or _is_rejected_filter(exc, oql):
                raise
            _LOGGER.exception("auto-triage: fetch_groups failed for severity=%s", severity)
            # These labels are shown to the operator, so the unlabelled read
            # names what it was reading. "severity unknown" would read as not
            # knowing which query failed.
            grid_errors.append(
                "alerts with no severity"
                if severity == aq.UNKNOWN_SEVERITY
                else f"severity {severity}"
            )
            last_error = exc

    if severities and severities_read == 0 and last_error is not None:
        raise _BlindSweep(last_error, grid_errors)
    if not all_groups:
        return {}, grid_errors, 0

    # For each group, fetch up to EVENTS_PER_RULE recent events.
    rule_events: dict[str, list[aq.AlertEvent]] = {}
    for group in all_groups:
        try:
            rule_events[group.rule_name] = await aq.fetch_group_events(
                elastic,
                settings,
                rule_name=group.rule_name,
                # A Zeek notice's name lives in notice.note, not rule.name; without
                # the group's own kind this defaults to "suricata" and a notice
                # group fetches ZERO events, so it is never queued nor counted as
                # skipped — it silently vanishes from the sweep.
                kind=group.kind,
                time_range=time_range,
                oql=oql,
                size=EVENTS_PER_RULE,
            )
        except Exception as exc:
            if _is_query_class(exc) or _is_rejected_filter(exc, oql):
                raise
            _LOGGER.exception("auto-triage: fetch_group_events failed for rule=%s", group.rule_name)
            grid_errors.append(f"rule {group.rule_name}")
            last_error = exc

    # Groups read fine but not one of their event fetches did: the cluster map
    # would come out empty and the sweep would report a clean zero for a backlog
    # it never saw. Same rule as the all-severities case above.
    if not rule_events and last_error is not None:
        raise _BlindSweep(last_error, grid_errors)
    # The alerts of each rule in the band, by the counts of its groups. A rule
    # can have a group in more than one severity.
    in_band: dict[str, int] = {}
    for group in all_groups:
        in_band[group.rule_name] = in_band.get(group.rule_name, 0) + int(group.count or 0)
    not_read = sum(
        max(in_band.get(rule, 0) - len(events), 0) for rule, events in rule_events.items()
    )
    return rule_events, grid_errors, not_read


async def plan_targets(
    state: Any,
    *,
    time_range: str,
    oql: str | None,
    severities: tuple[str, ...] = _DEFAULT_SEVERITIES,
) -> tuple[list[Target], int, list[InheritedAck]]:
    """Plan investigation targets for the auto-triage run.

    For each severity in *severities*, fetch the grouped-by-rule view,
    then flat-fetch up to 20 recent events per group.  Cluster events by
    (src_ip, dst_ip); a missing endpoint degrades to ``""`` so endpoint-shaped
    detections are triageable at all (see :func:`_cluster_events`).

    Drop clusters whose (rule, src_ip, dst_ip) already has:
    - a direct verdict on any clustered event id (latest_for_alerts) — this
      check is status-agnostic (any verdict, including running);
    - an IN-FLIGHT run on the pair (running_for_pairs) — without this, a
      newer event id in the cluster launched a duplicate investigation of a
      pair whose first run was still executing (same alert triaged twice
      minutes apart);
    - a pair verdict within the inherit-window (latest_for_pairs) — the
      inheritance skip. When the inherited verdict is a qualifying FP and
      ``auto_ack_fp_enabled`` is on, the cluster's events are emitted as
      :class:`InheritedAck` candidates for the worker to acknowledge in SO
      (inheritance used to leave them unacked forever).

    A failed alert then waits before its next automatic run. The first retry
    waits 15 minutes and each next retry twice as long (``retry_wait``). Past
    ``auto_triage_retry_limit`` the alert runs once each 6 hours
    (``retry_limit``). A held alert takes no slot under the cap. While an
    alarm is open, one held alert of its error runs each hour as the probe,
    first in the list. A fresh alert runs before a retry.

    Returns (targets, skipped_count, inherited_acks). A per-reason breakdown of
    the skip count (``already_triaged``, ``running``, ``inherited``,
    ``retry_wait``, ``retry_limit``) is additionally stashed on the run's
    :class:`AutoTriageStatus` so the polling status can explain the skips
    without widening this tuple's signature.

    RAISES when NOTHING could be read — every severity's group query failed, or
    every group's event query did. A sweep that could not look must not return
    the empty tuple a genuinely quiet backlog returns: that is how a blind
    sensor was reported to the analyst as a drained queue, run after run, for
    the whole outage. A PARTIAL failure is different and does not raise: the
    readable severities are swept and the failures are stashed as
    ``status.grid_errors`` so the surface can say "degraded" while still doing
    the work a flaky grid still allows.
    """
    settings = state.settings

    try:
        rule_events, grid_errors, not_read = await _read_backlog(
            state, time_range=time_range, oql=oql, severities=severities
        )
    except _BlindSweep as blind:
        # Nothing readable at all. Stash the marks, then re-raise the REAL
        # exception so the route can tell a transport failure (503) from an ES
        # 4xx (400) — and so the scheduler's own catch lands a degraded status.
        _stash_skipped_reasons(state, {})
        _stash_grid_errors(state, blind.labels)
        _stash_left_out(state, events_not_read=0, pairs_over_cap=0)
        raise blind.cause from None

    # Per-reason tally of ``skipped`` — surfaced on the status so the completion
    # note can say WHICH class of skip happened, not just a bare count.
    # Clustering itself no longer skips anything: every fetched event lands in a
    # cluster, so only the coverage checks below can add to this.
    skipped_reasons: dict[str, int] = {}
    clusters = _cluster_events(rule_events)

    if not clusters:
        _stash_skipped_reasons(state, skipped_reasons)
        _stash_grid_errors(state, grid_errors)
        _stash_left_out(state, events_not_read=not_read, pairs_over_cap=0)
        return [], 0, []

    direct_hits, running_pairs, pair_hits, failed_runs = await _coverage_maps(state, clusters)

    budget = _RetryBudget(state, failed_runs, skipped_reasons)
    inherited_acks: list[InheritedAck] = []
    for key, ev in clusters.items():
        rule_name, src_ip, dst_ip = key[0], key[1], key[2]
        # Skip only if this event's investigation is in-flight or settled; an
        # errored/cancelled run stays re-huntable (see blocks_rehunt).
        direct = direct_hits.get(ev.es_id)
        if direct is not None and inv_svc.blocks_rehunt(direct):
            _bump(skipped_reasons, "already_triaged")
            continue
        # Skip if the cluster is being investigated RIGHT NOW — the running
        # run's verdict will cover it via inheritance when it completes.
        if key in running_pairs:
            _bump(skipped_reasons, "running")
            continue
        # Skip if the cluster has a verdict in the window. A qualifying
        # inherited FP additionally queues the cluster's events for
        # acknowledgement — the verdict alone never reached SO. A key that
        # names no subject never appears here: the store refuses to hand a
        # verdict along it (see inv_svc.latest_for_pairs).
        inherited = pair_hits.get(key)
        if inherited is not None:
            _bump(skipped_reasons, "inherited")
            inherited_acks.extend(
                _inherited_ack_candidates(settings, inherited, rule_events.get(rule_name, []), key)
            )
            continue
        target = Target(
            alert_es_id=ev.es_id,
            rule_name=rule_name,
            src_ip=src_ip,
            dst_ip=dst_ip,
            severity=ev.severity or "",
            host_name=ev.subject_host or "",
            external_names=ev.external_names,
            event_time=ev.timestamp or None,
        )
        # The retry budget comes after the coverage checks, so a sibling's
        # verdict still covers a failed alert and queues its acks.
        budget.admit(target)
    targets = budget.ordered()

    # Safety cap: bound a single run so one click can't spawn dozens of hunts.
    # Overflow targets have no verdict yet, so the next run picks them up.
    max_targets = getattr(settings, "auto_triage_max_targets", 0)
    over_cap = 0
    if max_targets and len(targets) > max_targets:
        over_cap = len(targets) - max_targets
        _LOGGER.info(
            "auto-triage: capping %d planned targets to %d (auto_triage_max_targets)",
            len(targets),
            max_targets,
        )
        targets = targets[:max_targets]

    _stash_skipped_reasons(state, skipped_reasons)
    _stash_grid_errors(state, grid_errors)
    _stash_left_out(state, events_not_read=not_read, pairs_over_cap=over_cap)
    return targets, sum(skipped_reasons.values()), inherited_acks


def _end_idle_write_pause(
    state: Any, inherited_acks: list[InheritedAck], grid_errors: list[str]
) -> None:
    """End an open write pause whose wait is over when the sweep plans no inherited acknowledge.

    The sweep read the grid and planned no inherited acknowledge: the backlog
    is empty, or auto_ack_fp_enabled is off. No alert waits, so the pause
    ends. A read that failed for a severity says nothing of its alerts.

    Only the scheduled sweep calls this (:func:`start_config_sweep`), because
    only its plan sees the whole backlog. POST /auto-triage plans with the
    filter, the range and the severities of the analyst. Its empty plan says
    nothing of the alerts that wait (review 2026-12-12).
    """
    if not inherited_acks and not grid_errors:
        get_status(state).write_pause.record_idle()


class _RetryBudget:
    """The retry budget of one planning pass (soc_ai.webui.autotriage_health).

    A held alert is tallied as ``retry_wait`` or ``retry_limit`` and takes no
    slot. While an alarm is open, the first held alert of its error that
    take_probe admits runs as the probe.
    """

    def __init__(
        self,
        state: Any,
        failed_runs: dict[str, inv_svc.FailedRuns],
        skipped_reasons: dict[str, int],
    ) -> None:
        self._health = get_status(state).health
        self._limit = int(getattr(state.settings, "auto_triage_retry_limit", 2))
        self._now = autotriage_health._now()
        self._failed_runs = failed_runs
        self._skipped_reasons = skipped_reasons
        self._probe: list[Target] = []
        self._fresh: list[Target] = []
        self._retries: list[Target] = []

    def admit(self, target: Target) -> None:
        failed = self._failed_runs.get(target.alert_es_id)
        hold = autotriage_health.retry_hold(self._limit, failed, now=self._now.replace(tzinfo=None))
        if hold and not self._probe and self._health.take_probe(target.alert_es_id, at=self._now):
            self._probe.append(target)
        elif hold:
            _bump(self._skipped_reasons, hold)
        elif failed is not None:
            self._retries.append(target)
        else:
            self._fresh.append(target)

    def ordered(self) -> list[Target]:
        """The probe first, so the cap never drops it. Then the alerts with no
        failure, so a retry never takes the slot of a new alert."""
        return self._probe + self._fresh + self._retries


async def _coverage_maps(
    state: Any,
    clusters: dict[inv_svc.PairKey, aq.AlertEvent],
) -> tuple[
    dict[str, Any],
    set[inv_svc.PairKey],
    dict[inv_svc.PairKey, Any],
    dict[str, inv_svc.FailedRuns],
]:
    """The existing-coverage lookups for the planned clusters.

    - direct verdicts on the clustered event ids (status-agnostic);
    - pairs with an IN-FLIGHT run (unconditional — duplicate concurrent work
      is waste regardless of the inheritance setting);
    - pair verdicts within the inherit-window. Inheritance keeps a continuous
      sweep tenable: a covered cluster inherits its sibling's verdict instead
      of being re-triaged. Toggleable — with inheritance off the map is empty
      and every cluster is investigated;
    - the failed runs of each event id since its last verdict, for the retry
      budget. An alert whose error class healed in this process counts only
      its failures after the heal.
    """
    settings = state.settings
    all_event_ids = [ev.es_id for ev in clusters.values()]
    all_pairs = list(clusters.keys())
    inherit_on = getattr(settings, "auto_triage_inheritance_enabled", True)
    health = get_status(state).health
    healed: dict[str, datetime] = {}
    for aid in all_event_ids:
        at = health.heal_since(aid)
        if at is not None:
            healed[aid] = at.astimezone(UTC).replace(tzinfo=None)
    async with state.db_sessionmaker() as db:
        direct_hits = await inv_svc.latest_for_alerts(db, all_event_ids)
        running_pairs = await inv_svc.running_for_pairs(db, all_pairs)
        pair_hits = (
            await inv_svc.latest_for_pairs(
                db, all_pairs, window_days=settings.webui_inherit_window_days
            )
            if inherit_on
            else {}
        )
        failed_runs = await inv_svc.failed_runs_for_alerts(db, all_event_ids, failed_since=healed)
    return direct_hits, running_pairs, pair_hits, failed_runs


def _qualifies_for_inherited_ack(settings: Any, inv: Any) -> bool:
    """Same bar as a direct auto-ack (minus the high-stakes gate, which needs
    the alert doc and is applied by the worker per event).

    Only a complete run lends the write. The verdict that a person set on a
    failed run travels along the pair (:func:`inv_svc.latest_for_pairs`), and
    such a run can hold its evidence: it can fail after its report. Its direct
    auto-ack never came, so the sweep makes none for the other alerts. A
    person decides them."""
    return bool(
        getattr(settings, "auto_ack_fp_enabled", False)
        and inv.status == "complete"
        and inv.verdict == "false_positive"
        and (inv.confidence or 0.0) >= getattr(settings, "auto_ack_fp_threshold", 0.7)
    )


def _inherited_ack_candidates(
    settings: Any,
    inherited: Any,
    events: list[aq.AlertEvent],
    key: inv_svc.PairKey,
) -> list[InheritedAck]:
    """The cluster's events as ack candidates, when the inherited verdict
    qualifies (empty list otherwise).

    Membership is re-derived through :func:`_event_key` rather than compared
    field by field, so an event joins the ack fan-out on exactly the terms that
    put it in the cluster. Spelling the comparison out separately is how the
    host dimension would go missing here and acks would spill onto the machines
    the verdict was never about.
    """
    if not _qualifies_for_inherited_ack(settings, inherited):
        return []
    rule_name = key[0]
    return [
        InheritedAck(
            alert_es_id=e.es_id,
            rule_name=inherited.rule_name or "",
            inherited_from=inherited.id,
            confidence=inherited.confidence or 0.0,
            event_time=e.timestamp or None,
        )
        for e in events
        if _event_key(rule_name, e) == key
    ]


async def plan_targets_for_ids(
    state: Any,
    *,
    alert_ids: list[str],
) -> tuple[list[Target], int]:
    """Plan targets from an explicit operator selection of alert ES ids.

    Unlike :func:`plan_targets`, this does no severity/range planning and
    applies no max-targets cap — the operator picked these alerts on purpose.
    Ids that already carry a verdict (complete *or* running) are skipped so a
    click never re-runs work that is already done or in-flight.  Order is
    preserved and duplicates collapse.  Returns ``(targets, skipped_count)``; a
    per-reason breakdown (``{"already_triaged": n}``) is stashed on the run's
    :class:`AutoTriageStatus` (see :func:`plan_targets`).
    """
    # De-dupe while preserving the operator's order; drop blanks.
    seen: set[str] = set()
    ids: list[str] = []
    for aid in alert_ids:
        if aid and aid not in seen:
            seen.add(aid)
            ids.append(aid)
    if not ids:
        # No query goes out, so this run learned nothing about the grid. See the
        # _stash_grid_errors call at the end for why silence is not written down
        # as health.
        _stash_skipped_reasons(state, {})
        return [], 0

    async with state.db_sessionmaker() as db:
        direct_hits = await inv_svc.latest_for_alerts(db, ids)

    # Resolve rule names for the whole selection in ONE ES lookup so each row is
    # named at creation — a selected-id run that dies before its first
    # alert_context event must not leave a nameless "Alert <id>…" row. Best-effort:
    # an ES failure here just leaves names blank and the recorder backfills from
    # the stream (the prior behaviour). It is also the only thing this path asks
    # the grid, hence the second return value — see below.
    id_to_rule, grid_answered = await _resolve_rule_names(state, ids)

    targets: list[Target] = []
    skipped = 0
    skipped_reasons: dict[str, int] = {}
    for aid in ids:
        # Skip only settled/in-flight runs; errored/cancelled stay re-huntable.
        direct = direct_hits.get(aid)
        if direct is not None and inv_svc.blocks_rehunt(direct):
            skipped += 1
            _bump(skipped_reasons, "already_triaged")
            continue
        # src/dst are only used by plan_targets() clustering; the worker resolves
        # those from alert_es_id. rule_name is seeded so the row is named at birth.
        targets.append(
            Target(alert_es_id=aid, rule_name=id_to_rule.get(aid, ""), src_ip="", dst_ip="")
        )
    # An explicit selection reads no group/event queries, so it can never be
    # blind in the plan_targets sense. That is NOT a reason to clear a standing
    # mark: an empty grid_errors does not say "this run was not blind", it says
    # "the grid is readable", and clearing it unconditionally asserted that on a
    # path that never asked. Mid-outage the two clicks are adjacent — a refused
    # sweep lands the mark, the analyst ticks rows on the (stale) alerts list and
    # hits Bulk Investigate, and the tile drops the degraded note and reports a
    # tidy "Last batch · N investigated" while every search is still answering
    # 429. Same false all-clear as D4, laundered through a second click.
    #
    # The rule-name lookup above is the one real question this path puts to the
    # grid, so it is the only thing that can answer it. A reply clears the mark
    # (recovery must be able to clear it, or a note nothing retires is a note
    # analysts stop reading); a refusal or an unasked question leaves the last
    # run's finding standing, because neither is evidence of health.
    _stash_skipped_reasons(state, skipped_reasons)
    # A selection reads each alert it names: the plan leaves no alert out.
    _stash_left_out(state, events_not_read=0, pairs_over_cap=0)
    if grid_answered:
        _stash_grid_errors(state, [])
    return targets, skipped


async def _resolve_rule_names(state: Any, ids: list[str]) -> tuple[dict[str, str], bool]:
    """Batch-resolve ``alert_es_id -> name`` for a selection in one ES query.

    The name is the name of the row on the Alerts page
    (:func:`soc_ai.so_client.fields.detection_name_of_source`): the rule, the
    note of a Zeek ATTACK notice, else the dataset. Never raises — on any ES error returns an empty
    map so callers degrade to stream-backfill rather than failing the sweep.

    Returns ``(names, the grid answered)``. The flag is not about the names: an
    empty map is the same value whether the grid replied with no matching docs or
    refused the query outright, and :func:`plan_targets_for_ids` has to tell those
    apart to know whether it may retire a standing degraded mark.
    """
    if not ids:
        return {}, False
    # An alert that an earlier run judged has a time in the store, and the
    # lookup searches a window around it. A new alert has none.
    times = await inv_svc.lookup_times(getattr(state, "db_sessionmaker", None), ids)
    try:
        lookup = await id_lookup.find_ids(
            state.elastic, state.settings.events_index_pattern, ids, times=times
        )
    except Exception:
        _LOGGER.exception("auto-triage: rule-name resolution lookup failed")
        return {}, False
    resolved: dict[str, str] = {}
    for hit in lookup.hits:
        aid = hit.get("_id", "")
        name = detection_name_of_source(
            hit.get("_source", {}),
            notices_by_note=getattr(state.settings, "webui_extra_detections", True),
        )
        if aid and name:
            resolved[aid] = name
    return resolved, True


async def _grounded_inheritance_sources(state: Any, source_ids: list[str]) -> set[str]:
    """Which of *source_ids* reached their verdict by retrieving something.

    Same bar the direct auto-ack applies to its own run — a successful tool
    call, a Phase-D targeted dispatch that returned discriminating data, or a
    tool call in the Oracle's own loop — asked of the recorded events instead of
    a live message history (see
    :func:`soc_ai.agent.evidence.recorded_run_retrieved_evidence`).

    FAILS CLOSED. On a store error this returns the empty set, so every
    candidate is refused: "the database did not answer" is not permission to
    write to the analyst's grid, and the alerts stay in the queue for the next
    sweep or a human.
    """
    from soc_ai.agent.evidence import recorded_run_retrieved_evidence  # noqa: PLC0415

    if not source_ids:
        return set()
    try:
        async with state.db_sessionmaker() as db:
            by_source = await inv_svc.retrieval_events_for(db, source_ids)
    except Exception:
        _LOGGER.exception(
            "auto-triage: soc-ai cannot read the evidence of %d source investigations. "
            "This sweep makes no inherited acknowledge.",
            len(source_ids),
        )
        return set()
    return {sid for sid in source_ids if recorded_run_retrieved_evidence(by_source.get(sid, []))}


async def _analyst_held_alerts(state: Any, alert_ids: list[str]) -> set[str] | None:
    """Which of *alert_ids* carry an analyst verdict other than false positive.

    An inherited false positive fans out over every event of the cluster, and
    one of those events can carry its own analyst verdict. The planner checks
    only the cluster's representative event, so the fan-out is the path that
    acknowledges an alert the analyst called a true positive (dogfood
    2026-10-19, R2-D1).

    FAILS CLOSED. None means the store did not answer, and the caller refuses
    every candidate.
    """
    if not alert_ids:
        return set()
    try:
        async with state.db_sessionmaker() as db:
            found = await inv_svc.analyst_verdicts_for_alerts(db, alert_ids)
    except Exception:
        _LOGGER.exception(
            "auto-triage: could not read the analyst verdicts. Refusing %d inherited acks",
            len(alert_ids),
        )
        return None
    return {aid for aid, v in found.items() if v.verdict != "false_positive"}


async def _earlier_true_positive_alerts(
    state: Any, alert_ids: list[str], exclude_ids: list[str]
) -> dict[str, str] | None:
    """Which of *alert_ids* have an earlier run that leaned true positive.

    The same rule as the direct auto-ack (production, 2026-11-13): an alert
    that an earlier run called a true positive is never acknowledged with no
    person, and a sibling's inherited false positive does not change that.
    One store read covers the batch.

    FAILS CLOSED. None means the store did not answer, and the caller refuses
    every candidate.
    """
    if not alert_ids:
        return {}
    try:
        async with state.db_sessionmaker() as db:
            return await inv_svc.earlier_true_positive_runs(db, alert_ids, exclude_ids=exclude_ids)
    except Exception:
        _LOGGER.exception(
            "auto-triage: could not read the earlier runs. Refusing %d inherited acks",
            len(alert_ids),
        )
        return None


# The ``inherited_refused`` reason of a candidate whose source recorded no
# indicator enrichment: soc-ai cannot say that no indicator matched.
IOC_UNREAD = "ioc_unread"

# The ``inherited_refused`` reason of a candidate whose source soc-ai cannot
# read: the store did not answer, or the source has no row.
SOURCE_UNREAD = "source_unread"

# The ``inherited_refused`` reason of a Zeek notice whose note is not the note
# of the alert of its source (sem-hold-5).
OTHER_NOTICE = "other_notice"

# The hold of a source whose stored Oracle answer is not a false positive and
# stood. ``oracle_dissent`` names a withheld answer only (review 2026-12-21).
ORACLE_OTHER_VERDICT = "oracle_other_verdict"

# The verdicts of an alert's own complete investigation that an inherited
# acknowledge does not close. The group acknowledge of the action card and the
# rule decision hold the same set (review 2026-12-21, Q4).
_OWN_HELD_VERDICTS = frozenset({"true_positive", "needs_more_info"})
# The ``inherited_refused`` reasons of a candidate with a held verdict of its
# own, and of a candidate whose own verdict the store did not give.
OWN_VERDICT = "own_verdict"
OWN_VERDICT_UNREAD = "own_verdict_unread"
# The ``inherited_refused`` reason of a candidate whose own false positive the
# direct path held for a guard (review 2026-12-22, AA-2).
OWN_HOLD = "own_hold"
# The ``inherited_refused`` reason of a candidate whose earlier acknowledge has no
# known result after a restart (P-13).
WRITE_NOT_KNOWN = "write_not_known"
# The log sentence of each own hold.
_OWN_HOLD_WORDS = {
    OWN_VERDICT: "Its own investigation gave a true positive or needs more info.",
    OWN_HOLD: "A guard held the acknowledge of its own investigation, so a person decides.",
    OWN_VERDICT_UNREAD: "soc-ai cannot read the investigations of the alert.",
}


async def _own_held_alerts(state: Any, alert_ids: list[str]) -> dict[str, str] | None:
    """The alerts of *alert_ids* that their own investigation holds, with the reason.

    An alert of the group can have an investigation of its own. The fan-out
    lent the source verdict over it, while the group acknowledge and the rule
    decision both hold such an alert open. Two holds come from the alert's
    own investigations that ended. A later investigation that failed, runs or
    was cancelled hides neither one:

    * ``own_verdict``: one of them gave a true positive or needs more info.
    * ``own_hold``: the newest one gave a false positive, and a guard of the
      direct path held its acknowledge (:func:`inv_svc.held_own_acks`). The
      card of the alert leaves the acknowledge to a person. The check
      of the candidate reads the alert document only, so it cannot see a
      hit in the Zeek records of the flow (review 2026-12-22, AA-2).

    A pipeline fallback is no verdict of its own. It is a failure with a
    ``complete`` status and a placeholder ``needs_more_info`` that the model
    never reasoned to (:func:`inv_svc.blocks_rehunt`). The planner lets a
    sibling verdict cover a failed alert, so a fallback holds nothing here.

    FAILS CLOSED. None means the store did not answer, and the caller refuses
    every candidate.
    """
    if not alert_ids:
        return {}
    try:
        async with state.db_sessionmaker() as db:
            own = await inv_svc.complete_verdicts_for_alerts(db, alert_ids)
            # The newest complete one holds the record of its guard. A verdict of
            # a person on a later failed one takes back no hold.
            newest = {aid: run for aid, r in own.items() if (run := inv_svc.newest_complete(r))}
            acks_held = await inv_svc.held_own_acks(db, list(newest.values()))
    except Exception:
        _LOGGER.exception(
            "auto-triage: could not read the own verdicts. Refusing %d inherited acks",
            len(alert_ids),
        )
        return None
    held: dict[str, str] = {}
    for aid, runs in own.items():
        if any(run.verdict in _OWN_HELD_VERDICTS for run in runs):
            held[aid] = OWN_VERDICT
        elif newest.get(aid) in acks_held:
            held[aid] = OWN_HOLD
    return held


def _candidate_ioc_hold(
    alert: Any,
    source_enrichments: dict[str, Any],
    *,
    blocklist: Any,
    misp_on: bool,
) -> tuple[str, list[str]] | None:
    """The blocklist and MISP hold of one candidate's own indicators, or None.

    A hit or a failed lookup in the source enrichment holds the whole group
    before this check. Each indicator of the candidate gets the lookup on the
    blocklist that is loaded now, also an indicator that the source read: a
    feed can list it after the source investigation, and the source can be 7
    days old. The lookup is local, so it adds no egress and no grid query.
    With MISP on, soc-ai cannot say that MISP has no event for an indicator
    that the source did not read, so the candidate is held as ``ioc_unread``.
    A lookup that raises holds it the same way.

    The Zeek records of the flow of the candidate are not read here: that is
    a grid query for each alert.

    Returns (``ioc_hit``, indicators) or (``ioc_unread``, indicators).
    """
    from soc_ai.tools.get_alert_context import alert_document_indicators  # noqa: PLC0415

    read = {str(k).lower() for k in source_enrichments}
    indicators = alert_document_indicators(alert)
    found = feed_hold.lookup(blocklist, indicators)
    unread = list(found.failed)
    if misp_on:
        unread += [
            i
            for i in indicators
            if i not in found.hits and i not in found.failed and i.lower() not in read
        ]
    if found.hits:
        return "ioc_hit", sorted(found.hits)
    if unread:
        return IOC_UNREAD, sorted(unread)
    return None


def _feeds_now(alert: Any, blocklist: Any) -> list[dict[str, Any]]:
    """The feeds that list each indicator of the alert now, for the record of its hold."""
    from soc_ai.tools.get_alert_context import alert_document_indicators  # noqa: PLC0415

    return feed_hold.lookup(blocklist, alert_document_indicators(alert)).feeds()


def _with_feeds(indicators: list[str], found: list[dict[str, Any]]) -> list[str]:
    """Each indicator with the feeds that list it, for the log line of a hold."""
    feeds = {row["indicator"]: ", ".join(row["feeds"]) for row in found}
    return [f"{i} (feed {feeds[i]})" if i in feeds else i for i in indicators]


async def _inheritance_source_facts(
    state: Any, source_ids: list[str]
) -> dict[str, inv_svc.AckSourceFacts] | None:
    """The stored facts of each source verdict, by id (review 2026-12-21, Q4).

    FAILS CLOSED. None means the store did not answer, and the caller refuses
    every candidate.
    """
    if not source_ids:
        return {}
    try:
        async with state.db_sessionmaker() as db:
            return await inv_svc.ack_source_facts(db, source_ids)
    except Exception:
        _LOGGER.exception(
            "auto-triage: soc-ai cannot read the verdicts of %d source investigations. "
            "This sweep makes no inherited acknowledge.",
            len(source_ids),
        )
        return None


async def _record_inherited_holds(
    state: Any,
    held: dict[str, str],
    facts: dict[str, inv_svc.AckSourceFacts] | None,
) -> None:
    """Record each held source as an ``auto_ack_skipped`` event, one time.

    The reason is the reason of the direct path, so the investigation card of
    the source states why soc-ai does not lend its verdict. A source with an
    auto-ack record of its own keeps that record. Best-effort: a lost record
    holds no write back, so it never raises.
    """
    from soc_ai.agent.gates import (  # noqa: PLC0415
        flow_unread,
        ioc_hit_feeds,
        ioc_hit_indicators,
        ioc_unread_indicators,
    )

    threshold = getattr(state.settings, "auto_ack_fp_threshold", 0.7)
    todo = {
        sid: reason
        for sid, reason in held.items()
        if (f := (facts or {}).get(sid)) is not None and not f.ack_recorded
    }
    if not todo:
        return
    try:
        async with state.db_sessionmaker() as db:
            for sid, reason in todo.items():
                f = (facts or {})[sid]
                payload: dict[str, Any] = {
                    "es_id": f.alert_es_id,
                    "reason": reason,
                    "confidence": f.confidence,
                    "threshold": threshold,
                    "inherited": True,
                }
                if reason == "uncited":
                    payload["citations"] = f.citations
                    payload["coverage_ratio"] = f.coverage
                if reason == "ioc_hit":
                    payload["indicators"] = ioc_hit_indicators({"enrichments": f.enrichments})
                if reason == IOC_UNREAD:
                    payload["indicators"] = ioc_unread_indicators({"enrichments": f.enrichments})
                    if flow_unread({"prefetch_gaps": f.prefetch_gaps}):
                        payload["cause"] = inv_svc.FLOW_UNREAD
                if reason in ("ioc_hit", IOC_UNREAD) and (
                    feeds := ioc_hit_feeds({"enrichments": f.enrichments})
                ):
                    payload["indicator_feeds"] = feeds
                await inv_svc.record_inherited_ack_hold(db, sid, payload)
            await db.commit()
    except Exception:
        _LOGGER.exception("auto-triage: could not record the holds of the inherited acknowledges")


def _alert_of(hit: dict[str, Any]) -> Any:
    """The alert of a grid document, or None when soc-ai cannot read it."""
    from soc_ai.so_client.models import SoAlert  # noqa: PLC0415

    try:
        return SoAlert.from_es_hit(hit)
    except Exception:
        return None


def _held_alert(
    cand: InheritedAck,
    alert: Any,
    reason: str,
    indicators: list[str],
    *,
    cause: str | None = None,
    feeds: list[dict[str, Any]] | None = None,
) -> inv_svc.HeldInheritedAlert:
    """One held candidate, as the record on its source investigation names it."""
    at = getattr(alert, "timestamp", None)
    return inv_svc.HeldInheritedAlert(
        alert_es_id=cand.alert_es_id,
        reason=reason,
        indicators=tuple(indicators),
        cause=cause,
        feeds=tuple(feeds or ()),
        source_id=cand.inherited_from,
        event_at=at.astimezone(UTC).replace(tzinfo=None) if at is not None and at.tzinfo else at,
        src_ip=getattr(alert, "source_ip", None),
        dest_ip=getattr(alert, "destination_ip", None),
        host_name=getattr(alert, "host_name", None),
        severity=str(getattr(alert, "severity_label", None) or "").lower() or None,
    )


def _held_by_source(
    cand: InheritedAck, alert: Any, reason: str, source: inv_svc.AckSourceFacts
) -> inv_svc.HeldInheritedAlert:
    """One candidate that the blocklist or MISP result of its source holds.

    Before, only a fact of the alert itself gave a record. With a hit in the
    source, the pages stated 1 held alert for a rule with 6 open alerts
    (verify of 2026-12-22, rv-flows-1).
    """
    from soc_ai.agent.gates import (  # noqa: PLC0415
        flow_unread,
        ioc_hit_feeds,
        ioc_hit_indicators,
        ioc_unread_indicators,
    )

    dump = {"enrichments": source.enrichments}
    if reason == "ioc_hit":
        return _held_alert(cand, alert, reason, ioc_hit_indicators(dump), feeds=ioc_hit_feeds(dump))
    unread = flow_unread({"prefetch_gaps": source.prefetch_gaps})
    return _held_alert(
        cand,
        alert,
        reason,
        ioc_unread_indicators(dump),
        cause=inv_svc.SOURCE_FLOW_UNREAD if unread else None,
    )


async def _record_held_alerts(state: Any, held: list[inv_svc.HeldInheritedAlert]) -> None:
    """Record the alerts of the sweep that a blocklist or MISP fact holds, on their sources.

    A counter and a log line named them before, so no page did. One event for
    one source and one reason (:func:`inv_svc.record_inherited_alert_holds`).
    Best-effort: a lost record holds no write back, so it never raises.
    """
    groups: dict[tuple[str, str], list[inv_svc.HeldInheritedAlert]] = {}
    for alert in held:
        groups.setdefault((alert.source_id, alert.reason), []).append(alert)
    if not groups:
        return
    try:
        async with state.db_sessionmaker() as db:
            wrote = False
            for (source_id, reason), alerts in groups.items():
                wrote |= await inv_svc.record_inherited_alert_holds(db, source_id, reason, alerts)
            await db.commit()
        if wrote:
            rule_decisions.invalidate(state)
    except Exception:
        _LOGGER.exception("auto-triage: could not record the alerts that a hold keeps open")


# The ``inherited_refused`` reason of a candidate that waits while the write
# pause is open (autotriage_health.WritePause).
ACK_PAUSED = "ack_paused"


def _earlier_runs_refusal(earlier_tp: dict[str, str] | None, alert_id: str) -> str | None:
    """The refusal reason from the earlier runs of *alert_id*, or None."""
    if earlier_tp is None:
        return "earlier_runs_unread"
    return "earlier_true_positive" if alert_id in earlier_tp else None


# The alert groups whose refused acknowledgement this process logged. An alert
# group is one rule and the investigation its alerts inherit from: the refusal
# reads the source verdict only, so it is one decision for the whole group.
# Prod logged the same decision on every sweep: 74,560 lines for 1,238 alerts
# in 13 days, up to 474 for one alert (review 2026-11-12). The counter
# ``inherited_refused`` still counts each refused alert on each sweep.
_NOT_ACKED_LOGGED: set[tuple[str, str]] = set()
_NOT_ACKED_LOGGED_MAX = 20_000


def _log_not_acked_once(cand: InheritedAck) -> None:
    """Log a refused inherited acknowledgement one time for each alert group."""
    key = (cand.rule_name, cand.inherited_from)
    if key in _NOT_ACKED_LOGGED:
        return
    if len(_NOT_ACKED_LOGGED) >= _NOT_ACKED_LOGGED_MAX:
        # A bound on the memory of a long process run. A group can log again.
        _NOT_ACKED_LOGGED.clear()
    _NOT_ACKED_LOGGED.add(key)
    _LOGGER.info(
        "auto-triage: not acking the alerts of rule %s, first alert %s. The verdict "
        "that they inherit from %s had no successful tool call, targeted dispatch or "
        "Oracle retrieval. This line prints one time for this alert group.",
        cand.rule_name or "unknown",
        cand.alert_es_id,
        cand.inherited_from,
    )


# The holds of the inherited acknowledge that this process logged, as (reason,
# id). A hold that writes no event on the source still leaves one log line for
# each source or alert, and not one line on each sweep (review 2026-12-21).
_HOLD_LOGGED: set[tuple[str, str]] = set()


def _log_hold_once(reason: str, key: str, message: str) -> None:
    """Log one hold of an inherited acknowledge one time for each reason and id."""
    if (reason, key) in _HOLD_LOGGED:
        return
    if len(_HOLD_LOGGED) >= _NOT_ACKED_LOGGED_MAX:
        # A bound on the memory of a long process run. A hold can log again.
        _HOLD_LOGGED.clear()
    _HOLD_LOGGED.add((reason, key))
    _LOGGER.info(
        "auto-triage: %s Reason %s. This line prints one time for this hold.", message, reason
    )


async def _inherited_ack_hits(state: Any, acks: list[InheritedAck]) -> dict[str, dict[str, Any]]:
    """The grid document of each candidate, by id. A grid error propagates.

    The lookup searches a window around the ``@timestamp`` that the planning
    read gave each candidate (:mod:`soc_ai.so_client.id_lookup`).
    """
    lookup = await id_lookup.find_ids(
        state.elastic,
        state.settings.events_index_pattern,
        [a.alert_es_id for a in acks],
        times={a.alert_es_id: a.event_time for a in acks},
    )
    return {str(h.get("_id")): h for h in lookup.hits}


def _note_of(hit: dict[str, Any] | None) -> str | None:
    """The note of a Zeek notice document, or None for each other document."""
    doc = (hit or {}).get("_source") or {}
    note = get_dotted(doc, "notice.note")
    if isinstance(note, list):
        note = note[0] if note else None
    return str(note) if note else None


async def _source_notes(
    state: Any,
    acks: list[InheritedAck],
    hits_by_id: dict[str, dict[str, Any]],
    facts: dict[str, inv_svc.AckSourceFacts] | None,
) -> dict[str, str | None]:
    """The note of the alert of each source that lends a verdict to a Zeek notice, by source id.

    An alert query that takes Zeek notices puts each note in one group with
    the name of the dataset. A false positive on an operational notice then
    closed an ATTACK notice of the same pair (sem-hold-5). A candidate whose
    rule name is its note needs no read: its group holds that note only. A
    source that the grid did not give has no entry, and the caller holds its
    notices.
    """
    wanted = {
        a.inherited_from: facts[a.inherited_from].alert_es_id
        for a in acks
        if facts is not None
        and a.inherited_from in facts
        and (note := _note_of(hits_by_id.get(a.alert_es_id))) is not None
        and note != a.rule_name
    }
    if not wanted:
        return {}
    ids = sorted({i for i in wanted.values() if i})
    try:
        times = await inv_svc.lookup_times(state.db_sessionmaker, ids)
        found = await id_lookup.find_ids(
            state.elastic, state.settings.events_index_pattern, ids, times=times
        )
    except Exception:
        _LOGGER.warning(
            "auto-triage: soc-ai cannot read the alerts of %d source investigations. "
            "This sweep acknowledges no Zeek notice that inherits from them.",
            len(wanted),
            exc_info=True,
        )
        return {}
    by_id = {str(h.get("_id")): h for h in found.hits}
    return {sid: _note_of(by_id[aid]) for sid, aid in wanted.items() if aid in by_id}


async def _ack_inherited_fps(  # noqa: PLR0912, PLR0915 - one ordered chain of guards for each candidate
    state: Any,
    ctx: Any,
    acks: list[InheritedAck],
    status: AutoTriageStatus,
    *,
    ends_write_pause: bool = False,
) -> None:
    """Acknowledge inherited-FP alerts in SO. Best-effort; never raises.

    One batched ES lookup fetches every candidate's doc; each is then gated:
    already-acked events are skipped (idempotent across sweeps — the feed the
    planner reads does not hide acked events), and the same high-stakes guard
    as a direct auto-ack applies per event (a critical/high or malware/exploit
    class alert is never auto-acked, even off an inherited verdict, unless a
    standing rule decision is in force for the rule). The write goes through
    :func:`execute_write_tool` so it is audited like every other unattended ack.

    The evidence bar the direct path got on 2026-09-05 applies here too, and
    this is where it matters most. Measured on the deployed instance: 110,693
    grid writes came out of this function against 2,768 from the direct path,
    and 16 percent of them inherited a verdict from an investigation that had
    made no successful tool call, no targeted dispatch and no Oracle retrieval.
    One uninvestigated false positive fans out to a mean of 145 acknowledgements
    on the analyst's own grid, and the largest single one reached 790. A verdict
    nothing was retrieved for is not a verdict to lend.

    Two records come out of every write. ``auto_ack_inherited`` in the audit
    trail carries ``inherited_from``, so an ack can be walked back to the
    reasoning that authorized it (``execute_write_tool``'s own records name the
    alert and the user, and nothing else). An ``inherited_ack`` event on the
    SOURCE investigation carries the running total, because a counter on the
    sweep's status object dies with the sweep and this fan-out does not.

    A failure that every next write meets too stops the pass: the audit
    trail refused the intent record (fail-closed), or the grid did not
    answer. An audit abort stops it at once. A grid failure stops it only
    when the write of the next candidate fails too, because one alert can
    answer 502 or time out while the grid answers the others (review
    2026-12-12). A write that gets an answer makes the earlier grid failure a
    failure of one alert, and the pass goes on. With no next write, the
    failure opens no pause, but a failed test write keeps an open pause.
    The stop opens the write pause (``status.write_pause``), and no
    provenance record follows an intent record that did not land. The rest of
    the pass runs the guards with no write, and ``ack_paused`` counts the
    alerts that pass them. While the pause waits, a pass makes no write and
    no grid read, and it reports that count. When the wait is over, the first
    candidate that passes the guards is the test write. A pass of the
    scheduled sweep (``ends_write_pause``) after the wait that makes no write
    ends the pause, because no alert waits, and so does a scheduled sweep that
    plans no candidate (:func:`start_config_sweep`). Only the scheduled sweep
    sees the whole backlog. A press with a filter sees a part of it, so its
    pass does not end the pause. A 404 for one alert
    is a failure of that alert, and the pass goes on. Production, 27 hours to
    2026-12-12: with no stop, the same alerts were tried about 270 times each,
    125,843 aborted writes against a grid at its shard limit.
    """
    # Heavy import at call time, mirroring the runner's own orchestrator import.
    from soc_ai.agent.gates import (  # noqa: PLC0415
        flow_unread,
        ioc_hit_indicators,
        ioc_unread_indicators,
    )
    from soc_ai.agent.orchestrator import (  # noqa: PLC0415
        _is_high_stakes_alert,
        auto_ack_verdict_hold,
    )
    from soc_ai.so_client.models import SoAlert  # noqa: PLC0415
    from soc_ai.tools._so_api import alert_time_text  # noqa: PLC0415
    from soc_ai.tools.write_exec import (  # noqa: PLC0415
        execute_write_tool,
        grid_write_record,
        held_after_stop,
        systemic_failure,
    )

    pause = status.write_pause
    if not pause.allows():
        # The pause waits. The pass reads nothing and writes nothing, so it
        # reports the count of the last pass that tried.
        if acks and pause.waiting:
            status.inherited_refused[ACK_PAUSED] = pause.waiting
        return
    if not acks:
        # An explicit selection plans no inherited acknowledge, so an empty
        # list says nothing of the alerts that wait. The scheduled sweep ends
        # the pause when it plans none (start_config_sweep).
        return
    under: dict[int, int] = {}
    try:
        hits_by_id = await _inherited_ack_hits(state, acks)
    except Exception:
        _LOGGER.exception(
            "auto-triage: the grid lookup of the inherited acknowledges failed. "
            "This sweep acknowledges no inherited alert."
        )
        return
    # The planner feed does not hide acknowledged alerts, so a steady sweep
    # plans mostly alerts that the grid holds as acknowledged. The store reads
    # below name only the open candidates (review 2026-12-22, AA-4). The loop
    # skips the other candidates before any guard, so no decision changes.
    acks = [
        a
        for a in acks
        if (h := hits_by_id.get(a.alert_es_id)) is not None
        and not get_dotted(h.get("_source", {}), "event.acknowledged")
    ]
    # No return on an empty list: the end of the pass still ends an open
    # pause after its wait, because no alert waits.
    grounded = await _grounded_inheritance_sources(
        state, list(dict.fromkeys(a.inherited_from for a in acks))
    )
    source_facts = await _inheritance_source_facts(
        state, list(dict.fromkeys(a.inherited_from for a in acks))
    )
    source_notes = await _source_notes(state, acks, hits_by_id, source_facts)
    # The sources that a verdict hold refuses, with the reason, for the
    # record on each source after the pass.
    held_sources: dict[str, str] = {}
    # The alerts that a blocklist or MISP fact holds: a fact of the alert
    # itself, or of its source.
    held_alerts: list[inv_svc.HeldInheritedAlert] = []
    analyst_held = await _analyst_held_alerts(state, [a.alert_es_id for a in acks])
    own_held = await _own_held_alerts(state, list(dict.fromkeys(a.alert_es_id for a in acks)))
    earlier_tp = await _earlier_true_positive_alerts(
        state,
        list(dict.fromkeys(a.alert_es_id for a in acks)),
        list(dict.fromkeys(a.inherited_from for a in acks)),
    )
    # The standing rule decisions in force (round 3, RS5). Each lifts the hold
    # high_stakes for its rule and no other guard. An unreadable store lifts
    # nothing.
    standing = await rule_decisions.standing_for_rules(
        state.db_sessionmaker, {a.rule_name for a in acks}
    )
    written: dict[str, list[str]] = {}
    rule_of: dict[str, str] = {}
    wrote = False
    # The cause of a write that every next write meets too. From then on the
    # pass writes nothing, and each candidate that passes the guards waits.
    stopped: str | None = None
    waiting: set[str] = set()
    # A write that failed with a grid cause, and its error, until the next
    # write tells one alert from the grid. One alert can answer 502 or time
    # out while the grid answers the others (review 2026-12-12).
    suspect: tuple[InheritedAck, str, str] | None = None
    for cand in acks:
        if status.cancelled:
            break
        hit = hits_by_id.get(cand.alert_es_id)
        if hit is None:
            continue
        if get_dotted(hit.get("_source", {}), "event.acknowledged"):
            continue  # already acked (a human, or a previous sweep)
        if analyst_held is None or cand.alert_es_id in analyst_held:
            # An analyst set this alert's verdict, and not to false positive.
            # A sibling's inherited verdict never overrules a person.
            _bump(status.inherited_refused, "analyst_verdict")
            continue
        if cand.inherited_from not in grounded:
            # The verdict is not being overturned — it still reads as a
            # confident false positive on the console. It just stops
            # authorizing writes to Security Onion that nobody looked at.
            _bump(status.inherited_refused, "no_investigation")
            _log_not_acked_once(cand)
            continue
        source = (source_facts or {}).get(cand.inherited_from)
        if source is None:
            # The store did not answer, or the source has no row. soc-ai
            # cannot say that the verdict passes the bar of the direct path.
            _bump(status.inherited_refused, SOURCE_UNREAD)
            _log_hold_once(
                SOURCE_UNREAD,
                cand.inherited_from,
                f"not acking the alerts that inherit from {cand.inherited_from}. "
                "soc-ai cannot read the verdict of that investigation.",
            )
            continue
        if source.enrichments is None:
            # The source recorded no indicator enrichment, so soc-ai cannot
            # say that no indicator of the alert matched a blocklist or MISP.
            _bump(status.inherited_refused, IOC_UNREAD)
            _log_hold_once(
                IOC_UNREAD,
                cand.inherited_from,
                f"not acking the alerts that inherit from {cand.inherited_from}. "
                "That investigation recorded no blocklist and MISP results.",
            )
            held_alerts.append(
                _held_alert(cand, _alert_of(hit), IOC_UNREAD, [], cause=inv_svc.SOURCE_NO_RESULTS)
            )
            continue
        verdict_hold = auto_ack_verdict_hold(
            confidence=source.confidence,
            threshold=getattr(ctx.settings, "auto_ack_fp_threshold", 0.7),
            investigated=cand.inherited_from in grounded,
            citations=source.citations,
            coverage=source.coverage,
            oracle_dissent=source.oracle_dissent,
            ioc_hit=bool(ioc_hit_indicators({"enrichments": source.enrichments})),
            # A blocklist or MISP lookup of the source that failed read as no
            # hit, and the candidate check asks no MISP result for an
            # indicator that the source read (review 2026-12-22, AA-1). The
            # same holds for the records of the flow of the source that the
            # grid did not give.
            ioc_unread=bool(ioc_unread_indicators({"enrichments": source.enrichments}))
            or flow_unread({"prefetch_gaps": source.prefetch_gaps}),
        )
        if verdict_hold is None and source.oracle_other_verdict:
            # The Oracle gave another verdict and the gate did not withhold
            # it. The false positive that the group inherits is the verdict
            # of a person over the Oracle, so a person decides the write.
            verdict_hold = ORACLE_OTHER_VERDICT
        if verdict_hold is not None:
            # The direct path holds the acknowledge of the source's own alert
            # for this reason, so the verdict closes no alert of its group.
            _bump(status.inherited_refused, verdict_hold)
            held_sources.setdefault(cand.inherited_from, verdict_hold)
            if verdict_hold in ("ioc_hit", IOC_UNREAD) and cand.alert_es_id != source.alert_es_id:
                # The own alert of the source has the record of the source.
                held_alerts.append(_held_by_source(cand, _alert_of(hit), verdict_hold, source))
            continue
        try:
            alert = SoAlert.from_es_hit(hit)
        except Exception:
            _LOGGER.warning(
                "auto-triage: soc-ai cannot read the alert %s. It does not acknowledge the alert.",
                cand.alert_es_id,
            )
            continue
        own_ioc = _candidate_ioc_hold(
            alert,
            {**dict.fromkeys(source.hashes_checked), **source.enrichments},
            blocklist=getattr(ctx, "blocklist", None),
            misp_on=getattr(ctx, "misp", None) is not None,
        )
        if own_ioc is not None:
            # An indicator of this alert is on the blocklist that is loaded
            # now, or the source did not read its MISP result. The pair key
            # shares the addresses only, so the DNS name, the SNI, the HTTP
            # host and the file hash of each alert can differ from the source.
            ioc_reason, indicators = own_ioc
            own_feeds = _feeds_now(alert, getattr(ctx, "blocklist", None))
            _bump(status.inherited_refused, ioc_reason)
            named = _with_feeds(indicators, own_feeds)
            held_alerts.append(_held_alert(cand, alert, ioc_reason, indicators, feeds=own_feeds))
            _log_hold_once(
                ioc_reason,
                cand.alert_es_id,
                f"not acking the alert {cand.alert_es_id} of rule {cand.rule_name or 'unknown'}. "
                + (
                    "An indicator of the alert is on a blocklist: "
                    if ioc_reason == "ioc_hit"
                    else "soc-ai has no blocklist or MISP result for an indicator of the alert: "
                )
                + ", ".join(named)
                + ".",
            )
            continue
        note = _note_of(hit)
        if (
            note is not None
            and note != cand.rule_name
            and note != source_notes.get(cand.inherited_from)
        ):
            # The verdict is on another type of notice of the same pair.
            _bump(status.inherited_refused, OTHER_NOTICE)
            _log_hold_once(
                OTHER_NOTICE,
                cand.alert_es_id,
                f"not acking the Zeek notice {cand.alert_es_id} with the note {note}. "
                "The verdict that it inherits is not on a notice with this note.",
            )
            continue
        decision: int | None = None
        if _is_high_stakes_alert(alert):
            decision = (standing or {}).get(cand.rule_name)
            if decision is None:
                _bump(status.inherited_refused, "high_stakes")
                continue
        if (refused := _earlier_runs_refusal(earlier_tp, cand.alert_es_id)) is not None:
            # An earlier run of this alert leaned true positive, or the store
            # did not answer. A sibling's false positive does not close it
            # with no person.
            _bump(status.inherited_refused, refused)
            continue
        if own_held is None or cand.alert_es_id in own_held:
            # The alert has its own complete true positive or needs more
            # info, the direct path held the acknowledge of its own false
            # positive, or the store did not answer. The source verdict does
            # not close it with no person.
            own_reason = own_held[cand.alert_es_id] if own_held is not None else OWN_VERDICT_UNREAD
            _bump(status.inherited_refused, own_reason)
            _log_hold_once(
                own_reason,
                cand.alert_es_id,
                f"not acking the alert {cand.alert_es_id} of rule {cand.rule_name or 'unknown'}. "
                + _OWN_HOLD_WORDS[own_reason],
            )
            continue
        if held_after_stop(ctx.audit, "ack_alert", {"alert_id": cand.alert_es_id}):
            _bump(status.inherited_refused, WRITE_NOT_KNOWN)
            _log_hold_once(
                WRITE_NOT_KNOWN,
                cand.alert_es_id,
                f"not acking the alert {cand.alert_es_id}. The result of an earlier "
                "acknowledge of it is not known.",
            )
            continue
        if stopped is not None:
            waiting.add(cand.alert_es_id)
            continue
        wrote = True
        # The time of the alert narrows the search of the write.
        ack_args: dict[str, Any] = {"alert_id": cand.alert_es_id}
        alert_time = alert_time_text(alert.timestamp)
        if alert_time is not None:
            ack_args["alert_time"] = alert_time
        _result, error = await execute_write_tool(
            "ack_alert",
            ack_args,
            auth=ctx.auth,
            settings=ctx.settings,
            audit=ctx.audit,
            session_id=f"auto-ack-inherited:{cand.alert_es_id}",
            user="auto-ack:inherited",
            grid_record=grid_write_record(state),
        )
        cause = systemic_failure(error)
        if cause == autotriage_health.WRITE_CAUSE_GRID and suspect is None:
            # The grid failed this write. The next write tells whether the
            # grid fails each write or only this alert.
            suspect = (cand, cause, str(error))
            await _record_inherited_ack_provenance(ctx, cand, ok=False, rule_decision=decision)
            continue
        if cause is not None:
            # Every next candidate meets the same failure: the audit trail
            # refused the intent record (no request reached Security Onion),
            # or a second alert confirms the grid cause. Stop the writes,
            # and let the pause decide when one write tests the path again.
            # The pause logs the one warning, so no line for each candidate.
            # The loop goes on through the guards with no write and no grid
            # read, so the count of waiting alerts leaves out the alerts that
            # are acknowledged already or that a guard holds back.
            pause.record_failure(cause)
            stopped = cause
            waiting.add(cand.alert_es_id)
            if suspect is not None:
                waiting.add(suspect[0].alert_es_id)
                suspect = None
            if cause != autotriage_health.WRITE_CAUSE_AUDIT:
                # The audit trail took the intent record, so it takes the
                # provenance of the failed acknowledge too. After an audit
                # abort a second record would fail the same way.
                await _record_inherited_ack_provenance(ctx, cand, ok=False, rule_decision=decision)
            continue
        # The audit trail took the intent record, and the grid answered. So
        # an earlier grid failure of this pass was a failure of one alert.
        if suspect is not None:
            _log_failed_inherited_ack(suspect[0], suspect[2])
            suspect = None
        pause.record_answer()
        if error:
            _log_failed_inherited_ack(cand, error)
        else:
            status.inherited_acked += 1
            if decision is not None:
                under[decision] = under.get(decision, 0) + 1
            written.setdefault(cand.inherited_from, []).append(cand.alert_es_id)
            rule_of.setdefault(cand.inherited_from, cand.rule_name)
            _LOGGER.info(
                "auto-triage: acked inherited FP %s (rule=%s, conf=%.2f, from %s)",
                cand.alert_es_id,
                cand.rule_name,
                cand.confidence,
                cand.inherited_from,
            )
        await _record_inherited_ack_provenance(ctx, cand, ok=not error, rule_decision=decision)
    if suspect is not None:
        # No later write of the pass told one alert from the grid.
        failed, cause, text = suspect
        if pause.pause_since is not None:
            # The test write of an open pause failed, and no write got an
            # answer: the pause holds, and its wait doubles.
            pause.record_failure(cause)
            stopped = cause
            waiting.add(failed.alert_es_id)
        else:
            # One failure with nothing to confirm it opens no pause. The
            # next sweep writes this alert again, one time.
            _log_failed_inherited_ack(failed, text)
    if stopped is not None:
        pause.waiting = len(waiting)
        status.inherited_refused[ACK_PAUSED] = len(waiting)
    elif ends_write_pause and not wrote and not status.cancelled:
        # The wait is over, and no candidate of the whole backlog reached a
        # write: no alert waits.
        pause.record_idle()
    await _record_inherited_holds(state, held_sources, source_facts)
    await _record_held_alerts(state, held_alerts)
    # An alert that an earlier sweep held and that this sweep acknowledged.
    await rule_decisions.note_acknowledged(
        state, [a for ids in written.values() for a in ids], held_only=True
    )
    await _persist_inherited_acks(state, status, written, rule_of)
    await rule_decisions.count_under(state.db_sessionmaker, under)


def _log_failed_inherited_ack(cand: InheritedAck, error: str) -> None:
    """One warning for an inherited acknowledge that failed for its own alert."""
    _LOGGER.warning(
        "auto-triage: inherited-FP ack failed for %s (verdict from %s): %s",
        cand.alert_es_id,
        cand.inherited_from,
        error,
    )


async def _record_inherited_ack_provenance(
    ctx: Any, cand: InheritedAck, *, ok: bool, rule_decision: int | None = None
) -> None:
    """Audit the ack with the investigation whose verdict authorized it.

    Best-effort and never raises: ``execute_write_tool`` has already written the
    fail-closed intent record, so a lost provenance line must not turn a
    completed SO write into an exception that aborts the rest of the sweep.
    ``rule_decision`` names the standing rule decision that lifted the hold
    ``high_stakes`` for this ack, when one did.
    """
    audit = getattr(ctx, "audit", None)
    if audit is None:
        return
    payload: dict[str, Any] = {
        "alert_id": cand.alert_es_id,
        "inherited_from": cand.inherited_from,
        "rule_name": cand.rule_name,
        "confidence": cand.confidence,
        "ok": ok,
    }
    if rule_decision is not None:
        payload["rule_decision"] = rule_decision
    try:
        await audit.log_kind(
            f"auto-ack-inherited:{cand.alert_es_id}",
            "auto_ack_inherited",
            payload,
            user="auto-ack:inherited",
            approved_by="auto-ack:inherited",
        )
    except Exception:
        _LOGGER.warning(
            "auto-triage: inherited-ack provenance record failed for %s", cand.alert_es_id
        )


async def _persist_inherited_acks(
    state: Any,
    status: AutoTriageStatus,
    written: dict[str, list[str]],
    rule_of: dict[str, str],
) -> None:
    """Land this sweep's fan-out on the source investigations and refresh the total."""
    if not written:
        return
    try:
        async with state.db_sessionmaker() as db:
            for source_id, alert_ids in written.items():
                await inv_svc.record_inherited_acks(
                    db, source_id=source_id, alert_ids=alert_ids, rule_name=rule_of.get(source_id)
                )
            status.inherited_acked_total = await inv_svc.inherited_ack_total(db)
    except Exception:
        _LOGGER.exception("auto-triage: could not record the inherited-ack fan-out")


def _prior_rng() -> random.Random:
    """The sampling draw of the rule prior. A seam for the tests."""
    return random.Random()  # noqa: S311 - a sampling draw, not a secret


def _prior_target(target: Target) -> rule_prior.PriorTarget:
    return rule_prior.PriorTarget(
        rule_name=target.rule_name,
        alert_es_id=target.alert_es_id,
        src_ip=target.src_ip,
        dst_ip=target.dst_ip,
        severity=target.severity,
        host_name=target.host_name,
        external_names=target.external_names,
    )


class _RulePriorSweep:
    """The rule prior's inputs for one scheduled sweep, read once.

    The mode, the internal address space and the detection tuning
    nominations are read at the first target and held for the sweep, so a
    sweep of 25 targets asks the grid for the nominations once. A failure to
    read either one fails closed: the prior then holds for every target.
    """

    def __init__(self, state: Any, mode: str) -> None:
        self._state = state
        self.mode = mode
        self._rng = _prior_rng()
        self._cidrs: list[Any] | None = None
        self._nominated: frozenset[str] | None = None
        self._nominated_read = False

    async def _estate(self) -> list[Any]:
        settings = self._state.settings
        if self._cidrs is None:
            try:
                from soc_ai.oracle.identifiers import (  # noqa: PLC0415 - heavy
                    effective_internal_identifiers,
                )

                async with self._state.db_sessionmaker() as db:
                    self._cidrs = list((await effective_internal_identifiers(db, settings)).cidrs)
            except Exception:
                _LOGGER.warning("rule prior: the internal CIDRs are unreadable; using settings")
                self._cidrs = list(getattr(settings, "internal_cidrs", []) or [])
        return self._cidrs

    async def _nominations(self) -> frozenset[str] | None:
        if not self._nominated_read:
            self._nominated_read = True
            try:
                from soc_ai.webui import detection_tuning as dt  # noqa: PLC0415

                self._nominated = frozenset(
                    str(n["rule_name"]) for n in await dt.nominate(self._state)
                )
            except Exception:
                # The grid could not say which rules it nominates. The prior
                # holds for every target ("nomination_unavailable").
                _LOGGER.warning("rule prior: nominations unreadable; the prior holds")
                self._nominated = None
        return self._nominated

    async def evaluate(self, target: Target) -> rule_prior.PriorDecision:
        prior_target = _prior_target(target)
        cidrs = await self._estate()
        # The checks that need no grid first: a target the prior can never
        # cover costs no read of the nominations.
        held = rule_prior.precheck(prior_target, cidrs)
        if held is not None:
            return held
        nominated = await self._nominations()
        async with self._state.db_sessionmaker() as db:
            return await rule_prior.evaluate(
                db,
                prior_target,
                settings=self._state.settings,
                cidrs=cidrs,
                nominated=nominated,
                now=datetime.now(UTC).replace(tzinfo=None),
                rng=self._rng,
            )

    async def record(
        self,
        target: Target,
        decision: rule_prior.PriorDecision,
        *,
        investigation_id: str | None = None,
    ) -> int | None:
        """Record the decision. Never raises: a lost row must not stop the sweep."""
        try:
            async with self._state.db_sessionmaker() as db:
                row = await rule_prior_store.record_decision(
                    db,
                    rule_name=target.rule_name[:512],
                    alert_es_id=target.alert_es_id[:128],
                    mode=self.mode,
                    applies=decision.applies,
                    reason=decision.reason[:64],
                    sampled=decision.sampled,
                    source_investigation_id=decision.source_id,
                    would_verdict=decision.would_verdict,
                    would_confidence=decision.would_confidence,
                    investigation_id=investigation_id,
                )
                return row.id
        except Exception:
            _LOGGER.exception("rule prior: could not record the decision for %s", target.rule_name)
            return None

    async def settle(
        self, decision_id: int | None, *, investigation_id: str | None, real_verdict: str | None
    ) -> None:
        if decision_id is None:
            return
        try:
            async with self._state.db_sessionmaker() as db:
                await rule_prior_store.settle_decision(
                    db, decision_id, investigation_id=investigation_id, real_verdict=real_verdict
                )
        except Exception:
            _LOGGER.exception("rule prior: could not settle decision %s", decision_id)

    async def gate(
        self, target: Target, started_by: str, status: AutoTriageStatus
    ) -> tuple[bool, int | None]:
        """Run the rung on one target. Returns (covered with no model call, decision id).

        A covered run in live mode that could not land falls back to the model,
        and its decision is recorded against the real verdict like any other.
        """
        decision = await self.evaluate(target)
        if decision.applies and self.mode == rule_prior.MODE_LIVE and not decision.sampled:
            covered_id = await self.cover(target, decision, started_by)
            if covered_id is not None:
                await self.record(target, decision, investigation_id=covered_id)
                status.prior_covered += 1
                return True, None
        return False, await self.record(target, decision)

    async def cover(
        self, target: Target, decision: rule_prior.PriorDecision, started_by: str
    ) -> str | None:
        """Land the rule-prior run for a covered alert. None when it could not."""
        try:
            async with self._state.db_sessionmaker() as db:
                return await rule_prior.record_prior_run(
                    db, _prior_target(target), decision, started_by=started_by
                )
        except Exception:
            _LOGGER.exception("rule prior: could not land the covered run for %s", target.rule_name)
            return None


@dataclass
class _TargetRun:
    """What the sweep reads off one target's event stream."""

    errored: bool = False
    run_id: str | None = None
    report: dict[str, Any] | None = None
    # The phase and the type of the FIRST error event, for the retry alarm.
    error_phase: str | None = None
    error_type: str | None = None
    # Its text, for the gateway pause: the text tells a gateway connection
    # error from another failure of the same type.
    error_message: str = ""

    def observe(self, name: str, data: Any, status: AutoTriageStatus) -> None:
        if name == "error":
            if not self.errored and isinstance(data, dict):
                # A stream event carries the error in its payload. A terminal
                # error of recorded_run is the flat dict itself.
                payload = data.get("payload")
                body = payload if isinstance(payload, dict) else data
                self.error_phase = str(body.get("phase") or "") or None
                self.error_type = str(body.get("type") or "") or None
                self.error_message = str(body.get("message") or "")
            self.errored = True
        elif name == "tool_call":
            status.tool_calls += 1
        elif name == "investigation_created" and isinstance(data, dict):
            self.run_id = data.get("investigation_id")
        elif name == "triage_report" and isinstance(data, dict):
            payload = data.get("payload")
            self.report = payload if isinstance(payload, dict) else None


def _real_verdict(report: dict[str, Any] | None) -> str | None:
    """The verdict a real run reached, or None when it reached none.

    A pipeline fallback is a failure wearing a needs_more_info verdict. It is
    nothing to compare the prior with.
    """
    if not isinstance(report, dict):
        return None
    if is_pipeline_fallback(report):
        return None
    verdict = report.get("verdict")
    return verdict if isinstance(verdict, str) and verdict else None


# Headroom the outer per-target cap keeps over the inner whole-run backstop, so
# the inner one always wins the race and lands a diagnosable error. Proportional
# rather than a fixed number of seconds so the invariant holds at any scale — a
# test (or a fast-model deployment) can dial BOTH bounds down together and still
# get a tight sweep, which a fixed additive floor would make impossible.
_PER_TARGET_HEADROOM_RATIO = 1.25


def _effective_per_target_timeout(settings: Any) -> float:
    """Per-target wall-clock cap, floored above the inner whole-run backstop.

    Two nested guards bound an auto-triage investigation, and they are NOT
    equivalent on expiry:

    - INNER, ``recorded_run``'s ``investigation_run_timeout_s``: finalizes the
      row *and* records an ``error`` event with type/phase/hint, so the run shows
      up in the pipeline-error drilldown with a reason.
    - OUTER, this cap: cancels the event generator from the consumer side. The
      recorder's ``CancelledError`` branch lands ``status='error'`` but the
      generator never gets to emit an error event — a silent, undiagnosable row.

    So the outer cap must only ever fire for a stream the inner backstop could
    not stop at all. Clamping here (rather than trusting the setting) keeps that
    invariant even when an operator lowers the knob or an old config_overrides
    row carries the pre-2026-08-03 default of 600, which was TIGHTER than the
    inner 900s backstop and silently ate 49 of 64 error rows in 14 days.
    """
    configured = float(getattr(settings, "auto_triage_per_target_timeout_s", 1200))
    inner = float(getattr(settings, "investigation_run_timeout_s", 900))
    return max(configured, inner * _PER_TARGET_HEADROOM_RATIO)


async def run_auto_triage(  # noqa: PLR0915 - one linear per-target flow, guards inline
    state: Any,
    *,
    targets: list[Target],
    started_by: str,
    inherited_acks: list[InheritedAck] | None = None,
    requested_class: str | None = None,
    apply_rule_prior: bool = False,
    stop_on_pause: bool = False,
    ends_write_pause: bool = False,
) -> None:
    """Sequential worker: hunt each target, update status, never raise.

    Drains ``run_recorded`` per target.  Failures are logged and counted;
    they never abort the remaining targets. The one exception is
    ``stop_on_pause``: the scheduler's run stops when the pause of
    :mod:`soc_ai.webui.autotriage_health` opens. A press runs every target.
    Each target that the model ran records a verdict or a failure on
    ``status.health``. A stray ``CancelledError`` fails its own target only.
    A cancel of this task (a shutdown) still stops the worker.

    Sets ``active=False`` and ``finished_at`` when done. Inherited-FP ack candidates (see
    :class:`InheritedAck`) are processed first — they need no LLM.

    ``requested_class`` is the budget class every target asks for
    (soc_ai.agent.budget). None lets the rungs of the ladder decide, which is
    what a sweep wants. An analyst's explicit selection passes "standard".

    ``apply_rule_prior`` runs the rule prior rung on each target
    (soc_ai.agent.rule_prior). Only the scheduler's sweep passes it. In shadow
    the model runs as before and the decision lands beside the real verdict.
    In live a covered, unsampled target lands a rule-prior run and no model
    call.

    ``ends_write_pause`` lets the inherited acknowledge pass end the write
    pause when it makes no write (:func:`_ack_inherited_fps`). Only the
    scheduler's sweep passes it, because only its plan sees the whole backlog.
    """
    status = get_status(state)
    try:
        ctx = ctx_from_state(state)
        per_target_timeout = _effective_per_target_timeout(state.settings)
        prior_mode = rule_prior.mode_of(state.settings) if apply_rule_prior else rule_prior.MODE_OFF
        prior = None if prior_mode == rule_prior.MODE_OFF else _RulePriorSweep(state, prior_mode)

        try:
            await _ack_inherited_fps(
                state, ctx, inherited_acks or [], status, ends_write_pause=ends_write_pause
            )
        except Exception:
            _LOGGER.exception("auto-triage: inherited-ack pass failed")

        for i, target in enumerate(targets):
            if status.cancelled:  # stop requested — abort before the next target
                _LOGGER.info("auto-triage: stop requested, aborting after %d targets", i)
                break
            label = target.rule_name if target.rule_name else target.alert_es_id
            status.current = label
            # ----- The rule prior rung (stage 1, soc_ai.agent.rule_prior) -----
            decision_id: int | None = None
            # A target of the Oracle retry queue runs the model: the rule
            # prior would cover it with no model call and no escalation.
            target_prior = None if target.oracle_retry_of else prior
            if target_prior is not None:
                covered, decision_id = await target_prior.gate(target, started_by, status)
                if covered:
                    status.current = None
                    continue
            # Fresh per-target context. InvestigationContext carries per-run tool
            # state (default_time_anchor, dedup, prefetched community ids) that the
            # orchestrator only resets on the investigation-loop path — a target
            # that finalizes on round 1 and takes the Phase-D path would otherwise
            # inherit the PREVIOUS target's default_time_anchor and fetch PCAP
            # centred on the wrong alert's timestamp. ctx_from_state only rebinds
            # the shared app.state clients, so this is cheap.
            ctx = ctx_from_state(state)
            ctx.requested_run_class = requested_class
            ctx.alert_time_hint = target.event_time
            run = _TargetRun()
            # (phase, type) of this target's failure, for the retry alarm.
            failure: tuple[str, str] | None = None
            try:
                # Hold the generator so we can guarantee it is closed if the
                # wall-clock backstop fires mid-stream — a hung LLM read would
                # otherwise leak the coroutine and stall the whole sweep.
                stream = run_recorded(
                    state,
                    ctx=ctx,
                    alert_id=target.alert_es_id,
                    started_by=(oracle_retry.STARTED_BY if target.oracle_retry_of else started_by),
                    # Group sweeps know the rule name up front; selected-id runs
                    # carry "" and fall back to stream-extraction.
                    rule_name=target.rule_name or None,
                )
                try:
                    async with asyncio.timeout(per_target_timeout):
                        async for name, data in stream:
                            run.observe(name, data, status)
                finally:
                    # run_recorded is an async generator at runtime; aclose()
                    # cancels a mid-stream read cleanly on timeout. It is typed
                    # as AsyncIterator (no aclose in that protocol), so reach the
                    # method defensively.
                    aclose = getattr(stream, "aclose", None)
                    if aclose is not None:
                        await aclose()
                if run.errored:
                    _LOGGER.warning("auto-triage: stream error for alert_id=%s", target.alert_es_id)
                    status.failed += 1
                    failure = (run.error_phase or "run", run.error_type or "error")
                else:
                    status.hunted += 1
            except TimeoutError:
                _LOGGER.warning(
                    "auto-triage: the investigation of the alert %s ran out of time after "
                    "%s s. The sweep goes on with the next alert.",
                    target.alert_es_id,
                    per_target_timeout,
                )
                status.failed += 1
                failure = ("per_target_cap", "TimeoutError")
            except asyncio.CancelledError:
                # A cancel of THIS task (a shutdown, or the task cancelled)
                # stops the worker. A stray cancel from inside one run, with
                # no cancel request on the task, fails that target only. On
                # 2026-10-27 one such cancel ended a batch of 6 targets after
                # the first.
                task = asyncio.current_task()
                if task is None or task.cancelling() > 0:
                    raise
                _LOGGER.warning(
                    "auto-triage: the run of alert_id=%s stopped with an unexpected cancel. "
                    "The next target runs.",
                    target.alert_es_id,
                )
                status.failed += 1
                failure = ("run_cancelled", "CancelledError")
            except Exception as exc:
                _LOGGER.exception(
                    "auto-triage: investigation failed for alert_id=%s", target.alert_es_id
                )
                status.failed += 1
                failure = ("worker", type(exc).__name__)
            finally:
                status.current = None
            if target_prior is not None:
                # The real verdict beside the decision. A disagreement on a
                # covered alert suspends the prior for its rule.
                await target_prior.settle(
                    decision_id, investigation_id=run.run_id, real_verdict=_real_verdict(run.report)
                )
            # The retry alarm and the pause read every model run, a press too.
            if _real_verdict(run.report):
                status.health.record_verdict(target.alert_es_id)
            else:
                status.health.record_failure(
                    target.alert_es_id,
                    *(failure or ("run", "NoVerdict")),
                    message=run.error_message,
                )
            # Either pause stops the scheduled run: five failed runs in a row,
            # or two gateway connection errors in sequence. The second one
            # keeps an outage from one failed run for each alert of the sweep.
            if stop_on_pause and status.health.blocks_sweep():
                _LOGGER.warning(
                    "auto-triage: the pause is open. The run stops after %d of %d targets.",
                    i + 1,
                    len(targets),
                )
                break
    finally:
        status.active = False
        status.finished_at = datetime.now(UTC).isoformat()


GATEWAY_PROBE_TIMEOUT_S = 30.0
"""The time limit of one gateway test."""


@dataclass(frozen=True)
class GatewayProbe:
    """What one gateway test gave.

    ``reachable`` is False for a connection failure only: no answer at all, or
    an answer that says that the gateway cannot reach the model engine.
    ``status`` is the HTTP status of the answer, None with no answer.
    """

    reachable: bool
    status: int | None


async def probe_gateway(settings: Any) -> GatewayProbe:
    """Test the model gateway with one small completion. Never raises.

    The gateway pause opens when the gateway cannot reach the model engine.
    A list of models does not test that path, so the test is one completion
    of the analyst model with a limit of one token.

    The test answers one question: is the gateway reachable. HTTP 200 says
    yes. So does every other answer that is no connection failure, for
    example 401 for a changed key or 404 for a renamed model: the alarm and
    the pause of five failed runs handle such an error. An answer of 502 or
    503, an answer of 500 that names a connection that did not open, and no
    answer at all say no
    (:func:`soc_ai.webui.autotriage_health.is_gateway_connection_error`).
    """
    import httpx  # noqa: PLC0415 - one call site

    from soc_ai.demo.guard import assert_egress_allowed  # noqa: PLC0415

    try:
        assert_egress_allowed(settings, "llm gateway")
        key = settings.litellm_api_key.get_secret_value() if settings.litellm_api_key else "dummy"
        async with httpx.AsyncClient(
            verify=settings.litellm_verify_ssl, timeout=GATEWAY_PROBE_TIMEOUT_S
        ) as client:
            response = await client.post(
                str(settings.litellm_base_url).rstrip("/") + "/v1/chat/completions",
                headers={"Authorization": f"Bearer {key}", "User-Agent": GATEWAY_USER_AGENT},
                json={
                    "model": settings.analyst_model,
                    "messages": [{"role": "user", "content": "ping"}],
                    "max_tokens": 1,
                },
            )
    except Exception as exc:
        _LOGGER.debug("auto-triage: the gateway test got no answer: %r", exc)
        return GatewayProbe(False, None)
    status = int(response.status_code)
    if status == 200:
        return GatewayProbe(True, status)
    # The text of a model error with this status, as a run records it.
    as_run_error = f"status_code: {status}, body: {response.text[:2000]}"
    down = autotriage_health.is_gateway_connection_error("ModelHTTPError", as_run_error)
    return GatewayProbe(not down, status)


async def _gateway_failed_alerts(state: Any) -> list[str]:
    """The alerts of the sweep window whose run failed on the gateway. Never raises.

    Reads the error runs of the last day and the text of their error events.
    The health state of the process knows the failures that it saw. The store
    also knows the failures of an earlier process, before a restart.
    """
    from sqlalchemy import select  # noqa: PLC0415

    from soc_ai.store.models import Investigation, InvestigationEvent  # noqa: PLC0415

    maker = getattr(state, "db_sessionmaker", None)
    if maker is None:
        return []
    cutoff = datetime.now(UTC).replace(tzinfo=None) - autotriage_health.MEMORY
    try:
        async with maker() as db:
            rows = (
                await db.execute(
                    select(Investigation.alert_es_id, InvestigationEvent.payload)
                    .join(
                        InvestigationEvent,
                        InvestigationEvent.investigation_id == Investigation.id,
                    )
                    .where(
                        Investigation.status == "error",
                        Investigation.created_at >= cutoff,
                        InvestigationEvent.kind == "error",
                    )
                )
            ).all()
    except Exception:
        _LOGGER.exception("auto-triage: the failed runs of the gateway outage could not be read")
        return []
    alerts: list[str] = []
    for alert_id, payload in rows:
        body = payload if isinstance(payload, dict) else {}
        if alert_id and autotriage_health.is_gateway_connection_error(
            str(body.get("type") or ""), str(body.get("message") or "")
        ):
            alerts.append(str(alert_id))
    return list(dict.fromkeys(alerts))


async def _gateway_recovered(state: Any) -> bool:
    """Test the gateway while the gateway pause is open. True when the pause closed.

    An answer that is no connection failure closes the pause: the gateway is
    reachable. The alerts that failed on the gateway get their runs back, so
    the sweep that starts now runs them again. An answer other than 200 is
    logged one time, here, because the pause is then closed.
    """
    probe = await probe_gateway(state.settings)
    if not probe.reachable:
        _LOGGER.debug("auto-triage: the model gateway does not answer. The pause holds.")
        return False
    healed = get_status(state).health.record_gateway_recovered(await _gateway_failed_alerts(state))
    if probe.status != 200:
        _LOGGER.warning(
            "auto-triage: the gateway test got HTTP %s. The gateway answers, so the "
            "gateway pause is closed. The failure rules of the runs handle this error.",
            probe.status,
        )
    _LOGGER.info(
        "auto-triage: the model gateway answers again. The gateway pause is closed. "
        "%d alerts that failed on the gateway run again.",
        len(healed),
    )
    return True


# What one try to start a run of the Oracle retry queue gave. Any other value
# is the reason why the subject leaves the queue.
_RETRY_STARTED = "started"
_RETRY_LATER = "later"


async def _start_finding_retry(state: Any, pending: oracle_retry.PendingEscalation) -> str:
    """Start a new run of a finding whose Oracle escalation failed. Never raises.

    The same steps as the Re-run of the investigation page: read the finding
    from the report of its hunt, build the hunt subject, pick the anchor,
    start the run through the investigation manager and point the hunt row at
    the new run. Returns ``started``, ``later`` for a fault that can pass (a
    hunt that still runs, a grid that does not answer, a manager that is
    full), or the reason why the finding can never run.
    """
    from soc_ai.agent.context import build_hunt_subject  # noqa: PLC0415 - heavy package
    from soc_ai.hunting.findings import (  # noqa: PLC0415
        finding_document_ids,
        subject_fingerprint,
    )
    from soc_ai.store import hunts as hunt_svc  # noqa: PLC0415
    from soc_ai.store.models import Hunt  # noqa: PLC0415
    from soc_ai.webui import finding_promotion, hunt_findings  # noqa: PLC0415 - import cycle

    settings = state.settings
    hunt_id, ordinal = pending.hunt_id, pending.finding_ordinal
    if hunt_id is None or ordinal is None:
        return "finding_not_found"
    try:
        async with state.db_sessionmaker() as db:
            hunt = await db.get(Hunt, hunt_id)
            if hunt is None:
                return "hunt_not_found"
            if hunt.status == "running":
                return _RETRY_LATER
            report = hunt.report if isinstance(hunt.report, dict) else {}
            findings = report.get("findings") or []
            if not (0 <= ordinal < len(findings)) or not isinstance(findings[ordinal], dict):
                return "finding_not_found"
            finding = findings[ordinal]
            is_synth_eval = bool(hunt.is_synth_eval)
            has_plan = ordinal in hunt_svc.finding_links(hunt)
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            async with state.db_sessionmaker() as db:
                subject = await build_hunt_subject(
                    db,
                    elastic=state.elastic,
                    settings=settings,
                    hunt_id=hunt_id,
                    finding_ordinal=ordinal,
                    lead_id=pending.lead_id,
                )
            subject = subject.model_copy(
                update={"subject_fingerprint": subject_fingerprint(finding)}
            )
            anchor_id = await finding_promotion.promotion_anchor(
                settings=settings,
                elastic=state.elastic,
                citations=finding_document_ids(finding),
                subject=subject,
            )
        async with hunt_findings.start_lock(state):
            inv_id = await finding_promotion.start_promotion(
                state,
                anchor_id=anchor_id,
                started_by=oracle_retry.STARTED_BY,
                title=str(finding.get("title") or "Hunt finding"),
                detail=str(finding.get("detail") or ""),
                hosts=[str(h) for h in (finding.get("hosts") or [])],
                kind="hunt",
                hunt_id=hunt_id,
                finding_ordinal=ordinal,
                focus_origin="hunt_finding",
                is_synth_eval=is_synth_eval,
                subject=subject,
            )
    except finding_promotion.PromotionRefused as exc:
        # No cited document resolves on the grid: the finding can never run.
        # A manager that did not start the run can start it on a later sweep.
        return _RETRY_LATER if exc.status == 503 else exc.reason
    except LookupError:
        return "hunt_not_found"
    except Exception as exc:
        _LOGGER.warning(
            "auto-triage: the new run of finding %s of hunt %s did not start: %r. "
            "The Oracle retry queue tries again on the next sweep.",
            ordinal,
            hunt_id,
            exc,
        )
        return _RETRY_LATER
    if has_plan:
        # The hunt row points at the new run. It kept the link to the run
        # that this one replaces.
        await hunt_findings.record_link(
            state,
            hunt_id,
            ordinal,
            hunt_svc.LINK_INVESTIGATING,
            investigation_id=inv_id,
            origin=hunt_svc.ORIGIN_OPENED,
        )
    return _RETRY_STARTED


async def _alert_states(state: Any, alert_ids: list[str]) -> dict[str, str] | None:
    """What the grid says of each alert: ``open``, ``closed`` or ``missing``.

    An alert is closed when the grid shows it as acknowledged or escalated:
    the analyst worked it, in the console or in Security Onion. None when the
    grid does not answer, so an unknown state is never a reason to drop.
    """
    if not alert_ids:
        return {}
    # Each alert of the queue has a run, so the store has its event time.
    times = await inv_svc.lookup_times(getattr(state, "db_sessionmaker", None), alert_ids)
    try:
        lookup = await id_lookup.find_ids(
            state.elastic, state.settings.events_index_pattern, alert_ids, times=times
        )
    except Exception:
        _LOGGER.exception("auto-triage: the alert state of the Oracle retry queue was not read")
        return None
    states = dict.fromkeys(alert_ids, "missing")
    for hit in lookup.hits:
        source = hit.get("_source", {})
        closed = get_dotted(source, "event.acknowledged") or get_dotted(source, "event.escalated")
        states[str(hit.get("_id"))] = "closed" if closed else "open"
    return states


async def plan_oracle_retries(state: Any, *, planned: set[str]) -> list[Target]:
    """The targets of the Oracle retry queue for this sweep. Never raises.

    Reads the runs whose Oracle escalation failed and whose route pause is
    over (:mod:`soc_ai.oracle.retry`). An alert becomes a target of the sweep,
    unless the sweep planned that alert already. A finding starts its own run
    through the investigation manager, because the sweep worker runs alerts.

    One sweep starts :data:`soc_ai.oracle.retry.RETRY_PER_SWEEP` runs. The
    count is of runs that start, so a subject that cannot start holds back no
    other one. A subject that can never run leaves the queue with the reason:
    the hunt of a finding is gone, the grid no longer holds the alert, or the
    grid shows the alert as acknowledged or escalated.
    """
    maker = getattr(state, "db_sessionmaker", None)
    if maker is None:
        return []  # no store, so no queue
    try:
        pending = await oracle_retry.pending_escalations(maker, state.settings)
    except Exception:
        _LOGGER.exception("auto-triage: the Oracle retry queue could not be read")
        return []
    if not pending:
        return []
    alert_states = await _alert_states(state, [p.alert_es_id for p in pending if not p.is_finding])
    targets: list[Target] = []
    started = 0
    for item in pending:
        if started >= oracle_retry.RETRY_PER_SWEEP:
            break
        if item.is_finding:
            what = f"finding {item.finding_ordinal} of hunt {item.hunt_id}"
            outcome = await _start_finding_retry(state, item)
        else:
            what = f"alert {item.alert_es_id}"
            alert_state = None if alert_states is None else alert_states.get(item.alert_es_id)
            if alert_state is None or item.alert_es_id in planned:
                outcome = _RETRY_LATER  # the grid did not answer, or the sweep runs it
            elif alert_state == "closed":
                outcome = "alert_closed"
            elif alert_state == "missing":
                outcome = "alert_not_found"
            else:
                outcome = _RETRY_STARTED
                targets.append(
                    Target(
                        alert_es_id=item.alert_es_id,
                        rule_name=item.rule_name,
                        src_ip="",
                        dst_ip="",
                        oracle_retry_of=item.investigation_id,
                    )
                )
        if outcome == _RETRY_LATER:
            continue
        if outcome != _RETRY_STARTED:
            await oracle_retry.drop_from_queue(maker, item.investigation_id, outcome)
            _LOGGER.info(
                "auto-triage: run %s leaves the Oracle retry queue. The %s cannot run "
                "again, reason %s.",
                item.investigation_id,
                what,
                outcome,
            )
            continue
        started += 1
        _LOGGER.info(
            "auto-triage: the Oracle did not answer run %s, error class %s. The pause "
            "is over, so %s runs again. This subject has %d failed Oracle calls, and "
            "the queue stops after %d.",
            item.investigation_id,
            item.error_class,
            what,
            item.failed_runs,
            oracle_retry.retry_limit(item.error_class) + 1,
        )
    return targets


def config_severity_band(settings: Any) -> tuple[str, ...]:
    """The severity band at/above ``settings.auto_triage_min_severity`` (critical
    first), plus the alerts that carry no severity label — the SCOPE of a
    config-floor sweep. Falls back to high if unset.

    The unlabelled selector rides along at EVERY floor, including "critical". A
    floor is a comparison, and there is nothing to compare an absent label
    against; the only two options are to sweep those alerts or to drop them
    without saying so, and dropping them is what made this band unreachable.
    Measured in-process on the deployed host on 2026-09-06: over 24 hours the
    critical, high, medium and low queries each returned 0 groups, and the
    documents with no label returned 3 groups over 40 events, which was the
    entire queue. They were 37 Elastic Defend endpoint alerts and 3 OpenCanary
    honeypot hits, neither of which is low-priority merely because the shipper
    omitted a field.

    Appended rather than mixed in, so the ladder part of the band is unchanged
    in both content and order and a labelled alert is planned exactly as before.
    """
    ladder = list(aq.SEVERITIES)  # ("critical", "high", "medium", "low")
    floor = getattr(settings, "auto_triage_min_severity", "high")
    idx = ladder.index(floor) if floor in ladder else ladder.index("high")
    return (*ladder[: idx + 1], aq.UNKNOWN_SEVERITY)


async def start_config_sweep(state: Any, *, started_by: str) -> int:
    """Plan + launch a config-floor auto-triage sweep (single-flight). Never raises.

    Sweeps every untriaged detection at/above ``auto_triage_min_severity`` and
    launches a background :func:`run_auto_triage`. Returns the number of targets
    launched, or 0 if a sweep is already running / there is nothing to triage.
    While the pause of :mod:`soc_ai.webui.autotriage_health` is open it plans
    nothing and returns 0. While the gateway pause is open it first tests the
    gateway: a test that fails returns 0, and a test that passes closes the
    pause. The targets of the Oracle retry queue join the planned targets
    (:func:`plan_oracle_retries`).
    Used by the continuous scheduler loop; mirrors the ⚡ endpoint's config-band
    path.
    """
    status = get_status(state)
    if status.active:
        return 0
    if status.health.gateway_paused:
        # The gateway pause holds until a test of the gateway passes. The last
        # real batch stands on the status, so nothing here resets it.
        if not await _gateway_recovered(state):
            return 0
        # Read the slot again: a press can take it while the gateway test
        # runs. A fresh read, because the type checker holds the first one.
        if get_status(state).active:
            return 0
    if status.health.is_paused():
        # The pause stops the scheduled runs only. The last real batch stands
        # on the status, so nothing here resets it.
        _LOGGER.debug(
            "auto-triage: Continuous Auto-Investigate is paused until %s. No run starts.",
            status.health.status_fields()["paused_until"],
        )
        return 0
    band = config_severity_band(state.settings)
    status.claim()  # claim the single-flight slot before any await
    try:
        targets, skipped, inherited_acks = await plan_targets(
            state, time_range=aq.DEFAULT_RANGE, oql=None, severities=band
        )
    except Exception:
        _LOGGER.exception("auto-triage: scheduled planning failed")
        # The scheduler must not die, so the exception stops here — which makes
        # the persisted status the ONLY place a blind cycle can show up.
        #
        # A failed GRID READ lands as a finished, DEGRADED run (plan_targets
        # stashed the grid_errors before raising): the tile says "could not read
        # the grid" for the whole outage instead of the previous cycle's clean
        # numbers. Any OTHER failure (an app-side crash after the backlog was
        # read, say) has no such mark, so writing a finished zero here would
        # print a brand-new, freshly-timestamped "Last batch · 0 investigated"
        # over a cycle that crashed — trading one false all-clear for another.
        # For that class, only the single-flight slot is released; the last real
        # batch stands as the last thing that actually happened. (A mark left by
        # an earlier blind cycle also lands in the first branch — erring toward
        # "degraded" is the safe direction here; erring toward "clean" is the
        # entire defect this batch exists to fix.)
        if status.grid_errors:
            status.reset(active=False, total=0, skipped=0, severities=band)
            status.finished_at = datetime.now(UTC).isoformat()
        else:
            status.active = False
        return 0
    # This plan saw the whole backlog. A press plans with a filter, so only
    # this caller may end the write pause on an empty plan.
    _end_idle_write_pause(state, inherited_acks, status.grid_errors)
    # The Oracle retry queue: runs whose escalation the Oracle did not answer,
    # now that the route pause is over. An alert joins the targets of this
    # sweep. A finding starts its own run.
    targets = targets + await plan_oracle_retries(
        state, planned={str(getattr(t, "alert_es_id", "")) for t in targets}
    )
    if not targets and not inherited_acks:
        status.reset(active=False, total=0, skipped=skipped, severities=band)
        status.finished_at = datetime.now(UTC).isoformat()
        return 0
    if status.stopped_in_planning(skipped=skipped, severities=band):
        _LOGGER.info("auto-triage: a stop came during the planning. No investigation starts.")
        return 0
    # An all-inherited sweep (0 targets, N acks) still runs the worker — the
    # ack pass is exactly how a standing FP backlog drains without LLM calls.
    status.reset(active=True, total=len(targets), skipped=skipped, severities=band)
    status._task = asyncio.create_task(
        run_auto_triage(
            state,
            targets=targets,
            started_by=started_by,
            inherited_acks=inherited_acks,
            # The scheduler's sweep is the one path the rule prior serves.
            apply_rule_prior=True,
            # Only the scheduler stops when the pause opens.
            stop_on_pause=True,
            # Only the scheduler's pass sees the whole backlog.
            ends_write_pause=True,
        )
    )
    return len(targets)
