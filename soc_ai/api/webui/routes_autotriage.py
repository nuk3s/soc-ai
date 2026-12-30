"""Auto-triage (bulk) start/status/stop endpoints."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Annotated, Any

from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import HTTPException, Request
from pydantic import BaseModel, Field

from soc_ai.api.security import identify_caller
from soc_ai.api.webui._errors import oql_refusal
from soc_ai.api.webui._shared import (
    router,
)
from soc_ai.api.webui.routes_alerts import (
    _GRID_UNAVAILABLE,
    _es_api_error_http,
    _query_rejected,
)
from soc_ai.errors import OqlValidationError
from soc_ai.so_client.elastic import GridQueryRejectedError
from soc_ai.webui import alerts_query as aq
from soc_ai.webui import autotriage as at

_LOGGER = logging.getLogger(__name__)

# Same 2048-char cap as the alert-action / GET-alert q params: bound the OQL
# body BEFORE it reaches the synchronous lark parse, so a 30k-term q can't burn
# ~1s of event loop here — this endpoint is the other door into parse_oql.
_OQL_Q = Annotated[str, Field(max_length=2048)]

# ── Auto-triage (bulk) ─────────────────────────────────────────────────────


class AutoTriageStatusOut(BaseModel):
    active: bool
    total: int
    hunted: int
    skipped: int
    failed: int
    finished_at: str | None = None
    # The batch that the counts and ``finished_at`` belong to. A batch in
    # planning keeps the id of the batch before it. None when no batch started
    # since soc-ai started.
    batch_id: str | None = None
    # The finish of the last finished batch, as ISO-8601 UTC. It stays during
    # a batch, when ``finished_at`` is None (SH3). None when no batch finished
    # since soc-ai started.
    last_finished_at: str | None = None
    severities: list[str] = []
    note: str | None = None
    current: str | None = None
    tool_calls: int = 0
    # Inherited-verdict FP alerts this run acknowledged in SO (no LLM involved).
    inherited_acked: int = 0
    # Every inherited-verdict ack on record, not just this run's. The per-run
    # number alone is why a path writing six figures of acknowledgements to the
    # analyst's grid read as a handful per sweep.
    inherited_acked_total: int = 0
    # Why inherited acks were held back this run (reason code -> count):
    # ``no_investigation`` | ``uncited`` | ``oracle_dissent`` |
    # ``oracle_other_verdict`` | ``ioc_hit`` | ``ioc_unread`` | ``source_unread`` |
    # ``high_stakes`` | ``analyst_verdict`` |
    # ``earlier_true_positive`` | ``earlier_runs_unread`` | ``ack_paused``.
    # ``ack_paused`` counts the alerts that wait while the write pause is open.
    # ``own_verdict`` counts the alerts whose own complete investigation gave
    # a true positive or needs more info, ``own_hold`` the alerts whose own
    # false positive the direct path held for a guard, and
    # ``own_verdict_unread`` the alerts whose own verdict the store did not give.
    inherited_refused: dict[str, int] = {}
    # The write pause (soc_ai.webui.autotriage_health.WritePause): an
    # acknowledge that the audit trail refused, or that Security Onion did not
    # accept, paused every automatic acknowledge. The start of the pause and
    # the time of the next test acknowledge, as ISO-8601 UTC, and the cause:
    # ``audit`` or ``grid``. All None when no pause is open.
    ack_paused_since: str | None = None
    ack_paused_until: str | None = None
    ack_pause_cause: str | None = None
    # The switch of automatic acknowledge and its lowest confidence, for the
    # Status page: GET /config is for an admin, and an analyst must see which
    # rule this deployment runs.
    auto_ack_enabled: bool | None = None
    auto_ack_threshold: float | None = None
    # The switch of continuous Auto-Investigate and its interval, for the same
    # page and the same reason (decision D-35 of the dogfood of 1.6.2). An
    # analyst read "Unknown" beside the fresh result of the last sweep.
    schedule_enabled: bool | None = None
    schedule_interval_minutes: int | None = None
    # Per-reason breakdown of ``skipped`` (reason code -> count); sums to skipped.
    # ``retry_wait`` and ``retry_limit`` count the failed alerts that wait
    # before their next automatic run (soc_ai.webui.autotriage_health).
    skipped_reasons: dict[str, int] = {}
    # What the plan left out (review 3, Q11): the alerts of the planned rules
    # past the newest 20 of each rule, and the pairs that the cap
    # ``auto_triage_max_targets`` cut.
    events_not_read: int = 0
    pairs_over_cap: int = 0
    # That cap, so the console can name it before the press. 0 is no cap. Only
    # GET /auto-triage states it.
    max_targets: int = 0
    # True when this run could not read part (or all) of the grid. Without it a
    # blind sweep is indistinguishable on the wire from a drained queue: both are
    # total=0, hunted=0, failed=0. ``grid_errors`` names the queries that failed
    # (never the exception text — that carries the grid's host:port).
    degraded: bool = False
    grid_errors: list[str] = []
    # Targets the rule prior covered with no model run this sweep (live mode).
    # They are not in ``hunted``: no model investigated them.
    prior_covered: int = 0
    # The pause of continuous Auto-Investigate, as ISO-8601 UTC. None when the
    # scheduled runs are not paused.
    paused_until: str | None = None
    # The end of the last pause, as ISO-8601 UTC, until a verdict closes the
    # pause. It stays after the end passes. The next scheduled run comes up to
    # one interval after it. None when no pause is open.
    pause_ends: str | None = None
    # Failed runs in a row while paused, else 0.
    failed_in_a_row: int = 0
    # The gateway pause: two gateway connection errors in sequence stopped the
    # scheduled runs. It has no end time, so ``paused_until`` stays None. A
    # gateway test that passes ends it.
    gateway_paused: bool = False
    # The error of the newest open alarm, or the last error while paused:
    # "ModelHTTPError in synth_first_round1". None when all is well.
    alarm_error: str | None = None
    # Failed runs of the newest open alarm, else 0.
    alarm_failures: int = 0


def _health_fields(status: Any) -> dict[str, Any]:
    """The pause and the alarm of soc_ai.webui.autotriage_health, for the wire."""
    health = getattr(status, "health", None)
    if health is None:
        return {}
    return dict(health.status_fields())


def _write_pause_fields(status: Any) -> dict[str, Any]:
    """The write pause of soc_ai.webui.autotriage_health, for the wire."""
    pause = getattr(status, "write_pause", None)
    if pause is None:
        return {}
    return dict(pause.status_fields())


def _auto_ack_fields(settings: Any) -> dict[str, Any]:
    """The switch of automatic acknowledge, from the live settings.

    The demo writes no acknowledge (soc_ai.demo.guard), so its switch reads
    off. With the switch off, a pause of an earlier write pauses nothing, and
    the answer states no pause: Status, Alerts and the Auto-Investigate panel
    each read these fields.
    """
    enabled = bool(getattr(settings, "auto_ack_fp_enabled", False)) and (
        getattr(settings, "soc_ai_demo", False) is not True
    )
    fields: dict[str, Any] = {
        "auto_ack_enabled": enabled,
        "auto_ack_threshold": getattr(settings, "auto_ack_fp_threshold", None),
    }
    if not enabled:
        fields |= {"ack_paused_since": None, "ack_paused_until": None, "ack_pause_cause": None}
    return fields


def _schedule_fields(settings: Any) -> dict[str, Any]:
    """The switch and the interval of continuous Auto-Investigate, from the live settings."""
    return {
        "schedule_enabled": bool(getattr(settings, "auto_triage_schedule_enabled", False)),
        "schedule_interval_minutes": getattr(
            settings, "auto_triage_schedule_interval_minutes", None
        ),
    }


def _at_answer(state: Any, note: str | None = None) -> AutoTriageStatusOut:
    """The answer of each route: the status, and the switches of the automatic work.

    The Alerts page builds a sentence from the answer of a start too, so each
    answer leaves out a pause while the switch is off.
    """
    status = _at_status(at.get_status(state), note)
    return status.model_copy(
        update=_auto_ack_fields(state.settings) | _schedule_fields(state.settings)
    )


def _at_status(status: Any, note: str | None = None) -> AutoTriageStatusOut:
    return AutoTriageStatusOut(
        active=status.active,
        total=status.total,
        hunted=status.hunted,
        skipped=status.skipped,
        failed=status.failed,
        finished_at=status.finished_at,
        batch_id=getattr(status, "batch_id", None),
        last_finished_at=status.finished_at or getattr(status, "previous_finished_at", None),
        severities=list(status.severities),
        note=note,
        current=status.current,
        tool_calls=status.tool_calls,
        inherited_acked=getattr(status, "inherited_acked", 0),
        inherited_acked_total=getattr(status, "inherited_acked_total", 0),
        inherited_refused=dict(getattr(status, "inherited_refused", {}) or {}),
        skipped_reasons=dict(getattr(status, "skipped_reasons", {}) or {}),
        events_not_read=int(getattr(status, "events_not_read", 0) or 0),
        pairs_over_cap=int(getattr(status, "pairs_over_cap", 0) or 0),
        degraded=bool(getattr(status, "degraded", False)),
        grid_errors=list(getattr(status, "grid_errors", []) or []),
        prior_covered=int(getattr(status, "prior_covered", 0) or 0),
        **_health_fields(status),
        **_write_pause_fields(status),
    )


def _mark_grid_outage(status: Any, severities: tuple[str, ...]) -> None:
    """Land a failed sweep as a FINISHED, degraded run.

    Releases the single-flight slot and replaces the previous run's counters, so
    the last thing the console knows about auto-triage is "this sweep could not
    read the grid" rather than a stale "0 investigated" that reads as calm. The
    planner already stashed ``grid_errors`` on the status; ``reset()`` leaves
    that field alone by design.
    """
    status.reset(active=False, total=0, skipped=0, severities=severities)
    status.finished_at = datetime.now(UTC).isoformat()


def _planning_budget_spent(status: Any, budget: int) -> HTTPException:
    """Release the slot and build the 503 for planning that outran the grid budget.

    Deliberately NOT :func:`_mark_grid_outage`. That function publishes a
    finished, degraded run off ``grid_errors``, and the planner is that field's
    sole writer — a planner cancelled mid-read wrote nothing, so what is still
    sitting there belongs to the PREVIOUS run. On a fresh process that is an
    empty list, which lands this blind, never-started sweep on the dashboard as
    ``total: 0, degraded: false``: a swept, clean backlog. The last completed
    run's status is a true statement about a run that did happen, so it is left
    alone, and this attempt is reported to the caller that made it.
    """
    status.active = False
    _LOGGER.warning("auto-triage planning exceeded the grid budget (%ss)", budget)
    return HTTPException(
        status_code=503,
        detail={
            "reason": "grid_unavailable",
            "hint": (
                f"Security Onion did not answer in {budget} s. soc-ai started no sweep. "
                "Retry, or narrow the range or the severities."
            ),
        },
    )


def _finished_empty(
    state: Any, *, selected: bool, skipped: int, severities: tuple[str, ...]
) -> AutoTriageStatusOut:
    """Land a run that planned successfully and found nothing to do."""
    status = at.get_status(state)
    status.reset(active=False, total=0, skipped=skipped, severities=severities)
    status.finished_at = datetime.now(UTC).isoformat()
    # The console prefixes a sweep note with its window: "Last 24 hours: no
    # alert to investigate". It read "nothing to hunt" for a run of
    # investigations (dogfood 2026-10-19, R1 STE 12).
    if selected:
        note = "soc-ai investigates no alert."
        if skipped:
            note += " Each selected alert is already triaged or in progress."
    else:
        reasons = getattr(status, "skipped_reasons", {}) or {}
        held = reasons.get("retry_wait", 0) + reasons.get("retry_limit", 0)
        if held == 1:
            note = "1 failed alert waits to retry"
        elif held > 1:
            note = f"{held} failed alerts wait to retry"
        else:
            note = "no alert to investigate"
    return _at_answer(state, note=note)


# The note of a sweep that a Stop ended before its first investigation. The
# console prefixes the window: "Last 24 hours: stopped before ...".
STOPPED_IN_PLANNING_NOTE = "stopped before the first investigation"


# The note of a start that did not happen, because another batch is in progress.
# The console compares it (ALREADY_RUNNING in frontend/src/screens/Alerts.tsx).
ALREADY_RUNNING_NOTE = "already running"


def _launched_note(*, selected: bool, launched: int, skipped: int) -> str | None:
    """The toast for a sweep that just started. Only an explicit SELECTION gets
    one: the analyst picked those alerts and is owed the count that survived the
    already-triaged filter. A config-band sweep's numbers are on the tile."""
    if not selected:
        return None
    note = f"soc-ai investigates {launched} selected alert{'' if launched == 1 else 's'}."
    if not skipped:
        return note
    # The plan skips a settled investigation and one in progress
    # (``inv_svc.blocks_rehunt``), so the note claims no verdict.
    left_out = "1 alert. It is" if skipped == 1 else f"{skipped} alerts. They are"
    return f"{note} soc-ai skipped {left_out} already triaged or in progress."


# The console checks the same number before the request and keeps the selection
# (SELECTION_CAP in frontend/src/screens/Alerts.tsx). Change both together.
_ALERT_IDS_CAP = 50
# plan_targets_for_ids() intentionally applies no max-targets cap to an explicit
# selection (the operator picked these on purpose) — so without an input-boundary
# cap here, an uncapped alert_ids list would hold the single-flight slot for one
# sequential LLM investigation (up to auto_triage_per_target_timeout_s each) per
# id, starving the scheduled sweep. Cap at the boundary, mirroring the
# investigations/hunts rehunt endpoints' ``_REHUNT_CAP``.


class AutoTriageIn(BaseModel):
    range: str = aq.DEFAULT_RANGE
    q: _OQL_Q | None = None
    severities: list[str] = []
    # Explicit operator selection (alert ES ids). When present, auto-triage
    # honours the selection — bypassing severity/range planning and the
    # max-targets cap — and only skips ids that already carry a verdict. Capped
    # at the input boundary so an oversized payload is rejected (422) before
    # the dedup/planning loop iterates it.
    alert_ids: list[str] = Field(default_factory=list, max_length=_ALERT_IDS_CAP)


@router.post("/auto-triage", response_model=AutoTriageStatusOut)
async def start_auto_triage(request: Request, body: AutoTriageIn) -> AutoTriageStatusOut:
    """Plan + launch a background auto-triage batch (single-flight). Poll
    GET /auto-triage for progress. With ``alert_ids`` it triages exactly that
    selection (already-verdicted ids skipped); otherwise it sweeps the
    critical+high detections in range."""
    state = request.app.state
    # Resolve the caller BEFORE the single-flight check. identify_caller does a
    # DB read, and it used to be awaited after the claim, outside the try that
    # releases it: a busy SQLite ("database is locked") or a navigate-away at
    # that one await left the claim outliving the request with no worker task
    # behind it — the same wedge the CancelledError arm below describes, until
    # a restart. It has to sit above the check, not between the check and the
    # claim: that await is a scheduling point where the scheduler's own sweep
    # (or a second POST) can take the slot, and a claim made without re-checking
    # would launch a second worker over it. Same ordering as start_backtest.
    started_by = f"auto-triage:{await identify_caller(request)}"
    status = at.get_status(state)
    if status.active:
        return _at_answer(state, note=ALREADY_RUNNING_NOTE)

    selected = [a for a in body.alert_ids if a]
    # The config-default severity band: everything at or above the floor. Shared
    # with the scheduler's config sweep so the two paths cannot drift apart.
    _config_band: tuple[str, ...] = at.config_severity_band(state.settings)
    # A selection reads no severity, so its status names none. The band of Alerts
    # tells a selection from a sweep by it (AL-11).
    chosen: tuple[str, ...] = () if selected else _config_band
    status.claim()  # claim the slot before any await
    inherited_acks: list[at.InheritedAck] = []
    budget = state.settings.webui_grid_timeout_s
    try:
        # PLANNING is bounded, the sweep is not. Everything below the planner runs
        # in a background task on its own per-target budget; what the analyst waits
        # on here is the grid reads that decide what to sweep, and those had no
        # bound at all — so against a grid that accepts the connection and never
        # answers, this POST rode the ES client's retry budget while the browser
        # gave up at 20 s. That abandoned request is what makes the bulk-investigate
        # toast unable to say whether the sweep started: the client cannot know.
        # Now the server decides, inside the console budget and well before the
        # browser has cause to abandon anything.
        #
        # KNOWN COARSE: this is one budget over a fan-out. plan_targets reads
        # groups per severity and then events per group (up to alerts_query's
        # MAX_GROUPS of them, in series), so a genuinely large backlog on a
        # working-but-busy grid can exceed the budget for a working reason and be
        # reported as an outage. The right shape is a per-read bound inside
        # ``soc_ai/webui/autotriage.py``, next to the loop that knows how many
        # reads it is making; ``webui_grid_timeout_s`` is documented as the bound
        # for ONE interactive read, and that is the knob to raise until then.
        async with asyncio.timeout(budget) as planning_budget:
            if selected:
                targets, skipped = await at.plan_targets_for_ids(state, alert_ids=selected)
            else:
                # Explicit severities from the caller take precedence over the config floor.
                # SELECTABLE, not SEVERITIES: "unknown" is the alerts that carry
                # no severity label, and filtering it out here would drop the
                # part of the band the config sweep depends on.
                chosen = (
                    tuple(s for s in body.severities if s in aq.SELECTABLE_SEVERITIES)
                    or _config_band
                )
                time_range = body.range if body.range in aq.TIME_RANGES else aq.DEFAULT_RANGE
                oql = (body.q or "").strip() or None
                targets, skipped, inherited_acks = await at.plan_targets(
                    state, time_range=time_range, oql=oql, severities=chosen
                )
    except OqlValidationError as exc:
        # The filter never reached the grid — this is operator error, matching
        # the alerts routes' arm. Release the slot and accuse nobody: planting
        # the degraded mark here would leave the dashboard reporting an outage
        # over a typo, on a grid that is perfectly healthy.
        status.active = False
        raise oql_refusal(exc) from exc
    except (TimeoutError, TransportError) as exc:
        # The budget above firing is NOT the same event as the grid raising a
        # timeout at us: the planner was cancelled mid-read and never got to stash
        # what it could and could not see. See _planning_budget_spent.
        if isinstance(exc, TimeoutError) and planning_budget.expired():
            raise _planning_budget_spent(status, budget) from exc
        if not selected and isinstance(exc, GridQueryRejectedError) and (body.q or "").strip():
            # The grid answered and rejected the analyst's filter. The grid is
            # up, so the slot is released with no degraded mark.
            status.active = False
            raise _query_rejected(exc) from exc
        # Nothing could be READ, so there is no claim to make about the backlog.
        # This used to fall through to the "nothing to hunt" 200 below: the queue
        # showed as drained for the whole blind window, which is the worst thing
        # this product can tell an analyst. Mark the run degraded and finished so
        # the dashboard tile keeps saying so after the toast is gone.
        _mark_grid_outage(status, chosen)
        raise HTTPException(status_code=503, detail=_GRID_UNAVAILABLE) from exc
    except ApiError as exc:
        # An ES ApiError is NOT a TransportError — without this arm a 4xx from
        # the grid leaks as an unhandled 500. Split it the way the alerts routes
        # do: a 4xx is the grid REJECTING a query (it answered, so it is up and
        # earns no outage mark), a 5xx is the grid failing to answer one.
        http = _es_api_error_http(exc)
        if http.status_code >= 500:
            _mark_grid_outage(status, chosen)
        else:
            status.active = False
        raise http from exc
    except asyncio.CancelledError:
        # The caller went away mid-planning: a closed tab, the SPA unmounting its
        # abort controller, or a shutdown. CancelledError is a BaseException, so
        # it sails past every arm above and used to leave the single-flight claim
        # outliving the request that made it — from then on every Bulk
        # Investigate answered "already running", the scheduler's backlog-drain
        # sweep no-opped at its own ``if status.active`` gate, and GET
        # /auto-triage reported a sweep that did not exist, until a restart. The
        # bounded planning wait above is exactly the window a navigate-away lands
        # in. Same mechanism, same arm, in soc_ai/webui/backtest.py.
        status.active = False
        raise
    except Exception:
        status.active = False
        # Log the real cause — `from None` + a bare 500 body left a planning
        # failure (bad OQL, ES down, coercion bug) completely undiagnosable.
        _LOGGER.exception("auto-triage planning failed")
        raise HTTPException(status_code=500, detail={"reason": "planning_failed"}) from None

    if not targets and not inherited_acks:
        return _finished_empty(state, selected=bool(selected), skipped=skipped, severities=chosen)

    if status.stopped_in_planning(skipped=skipped, severities=chosen):
        # Stop was pressed while the sweep planned (review 3, Q16d).
        return _at_answer(state, note=STOPPED_IN_PLANNING_NOTE)
    # 0 targets + N inherited acks still runs the worker: the ack pass is how a
    # standing inherited-FP backlog drains (no LLM calls involved).
    status.reset(active=True, total=len(targets), skipped=skipped, severities=chosen)
    status._task = asyncio.create_task(
        at.run_auto_triage(
            state,
            targets=targets,
            started_by=started_by,
            inherited_acks=inherited_acks,
            # An analyst's explicit selection is a manual Investigate of each
            # alert: the standard class. A band sweep lets the rungs decide,
            # as the scheduler does.
            requested_class="standard" if selected else None,
        )
    )
    return _at_answer(
        state,
        note=_launched_note(selected=bool(selected), launched=len(targets), skipped=skipped),
    )


@router.get("/auto-triage", response_model=AutoTriageStatusOut)
async def auto_triage_status(request: Request) -> AutoTriageStatusOut:
    """The status of Auto-Investigate, its cap, and the switch of automatic acknowledge."""
    state = request.app.state
    cap = int(getattr(state.settings, "auto_triage_max_targets", 0) or 0)
    return _at_answer(state).model_copy(update={"max_targets": max(cap, 0)})


@router.post("/auto-triage/stop", response_model=AutoTriageStatusOut)
async def stop_auto_triage(request: Request) -> AutoTriageStatusOut:
    """Request an in-flight auto-triage run to stop after its current target.

    The current investigation is allowed to finish cleanly; no further targets
    are started. Returns the (now winding-down) status; a no-op if idle.
    """
    state = request.app.state
    at.request_stop(state)
    return _at_answer(state)
