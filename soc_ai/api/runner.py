"""Shared recorded-investigation runner (SSE route + auto-triage worker).

The core primitive is ``recorded_run``: given an already-created async
iterator of StepEvents, it wraps them with the investigation recorder tee and
yields ``(event_name, data_dict)`` pairs ready for SSE encoding or draining.

``run_recorded`` is the higher-level convenience that calls ``investigate()``
itself.  Routes keep their own patchable ``investigate`` binding (needed by
existing tests); the auto-triage worker calls this module's ``investigate``
directly.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from typing import Any

from soc_ai.agent import authorized_activity
from soc_ai.agent.context import HuntSubject
from soc_ai.agent.orchestrator import (
    InvestigationContext,
    StepEvent,
    investigate,
)
from soc_ai.agent.prompts import FocusOrigin
from soc_ai.api.recorder import InvestigationRecorder
from soc_ai.run_meter import start_search_meter
from soc_ai.store import investigations as inv_svc
from soc_ai.triage_models import is_pipeline_fallback

_LOGGER = logging.getLogger(__name__)

# Fallback whole-run wall-clock backstop when the setting is absent (older config
# overlays / test doubles). Mirrors ``Settings.investigation_run_timeout_s``.
_DEFAULT_INVESTIGATION_RUN_TIMEOUT_S = 900


@dataclass
class CancelToken:
    """Marks an EXPLICIT operator cancel so a recorded run can tell it apart from
    an infrastructural cancellation.

    A bare ``asyncio.CancelledError`` reaches :func:`recorded_run` for several
    reasons that are NOT an operator cancel — the SSE client disconnects, or the
    app/container is shutting down (every deploy). Only when the operator hits
    Cancel does the hunt manager set ``requested = True`` before cancelling the
    task; everything else is an interrupted run (→ ``error``), never ``cancelled``.

    An operator cancel that comes after the final report leaves the investigation
    complete, with its verdict (panel of 1.6.2, M19).
    """

    requested: bool = False


async def recorded_run(
    state: Any,
    *,
    alert_id: str,
    started_by: str,
    event_stream: AsyncIterator[StepEvent],
    cancel_token: CancelToken | None = None,
    rule_name: str | None = None,
    kind: str = "suricata",
    hunt_id: str | None = None,
    finding_ordinal: int | None = None,
    is_synth_eval: bool = False,
    subject: dict[str, Any] | None = None,
    finding_hosts: Sequence[str] | None = None,
) -> AsyncIterator[tuple[str, dict[str, Any]]]:
    """Wrap *event_stream* with the investigation recorder tee.

    Yields ``(event_name, data_dict)`` pairs.  The leading
    ``investigation_created`` event is always first.  The caller is
    responsible for building the event stream (so the route can keep its
    own patchable ``investigate`` binding without circular imports).

    ``kind`` / ``hunt_id`` / ``finding_ordinal`` (optional): promotion
    provenance for a hunt-launched investigation — passed straight through to
    the recorder. Every existing caller omits them and gets the recorder's
    ``kind="suricata"`` default.

    ``is_synth_eval`` (optional, default False): marks a synthetic-evaluation
    run — one that could see planted synth scenarios, or was promoted from a
    marked hunt — so the row can never be read back as real activity. Only the
    promotion route (inheriting its hunt's marker) and an eval context (via
    ``run_recorded``) ever set it; it is unreachable from a request body.

    ``subject`` (optional, D2): the hunt-subject record
    (``HuntSubject.as_record()``), persisted on the row at birth. None is the
    ordinary alert subject.

    ``finding_hosts`` (optional): the hosts of the promoted finding of a
    finding run. The row stores the flow of the anchor only when it touches
    one of them. None on every other run.
    """
    recorder = InvestigationRecorder(
        state.db_sessionmaker,
        alert_id=alert_id,
        started_by=started_by,
        rule_name=rule_name,
        kind=kind,
        hunt_id=hunt_id,
        finding_ordinal=finding_ordinal,
        is_synth_eval=is_synth_eval,
        subject=subject,
        finding_hosts=finding_hosts,
    )
    inv_id = await recorder.start()

    yield "investigation_created", {"investigation_id": inv_id}

    # Meter the grid reads from HERE, in whichever task drains the rest of the
    # stream. The hunt manager reads the first event in the request task and
    # hands the generator to a background task; a meter set before the yield
    # above would sit in the request task's context, not the run's.
    recorder.attach_search_meter(start_search_meter())

    # Whole-run wall-clock backstop. The per-turn timeouts inside the orchestrator
    # bound each model turn, but a slow-but-progressing multi-turn run (or a wedged
    # stream that keeps resetting the per-turn clock) has no whole-run stop. This
    # wraps the event-stream consumption for EVERY caller — the interactive SSE
    # route consumes recorded_run directly, and the background hunt path reaches it
    # via run_recorded — so the backstop is applied in exactly one place instead of
    # per call site.
    run_timeout = getattr(
        getattr(state, "settings", None),
        "investigation_run_timeout_s",
        _DEFAULT_INVESTIGATION_RUN_TIMEOUT_S,
    )
    # Highest sequence seen, so a terminal error event appends after the run's
    # own events instead of colliding with sequence 0 in the timeline.
    last_seq = 0
    marker = authorized_activity.RunMarker(
        state,
        started_by=started_by,
        kind=kind,
        synthetic=is_synth_eval,
        subject=subject,
        investigation_id=inv_id,
    )

    async def _record_terminal_error(payload: dict[str, Any]) -> None:
        """Persist a terminal-failure event so the row is never silently 'error'.

        ``recorder.record`` is otherwise only reached from inside the streaming
        loop, so a run that dies at a TIMEOUT, a CANCEL or an escaped exception
        finalized as ``status='error'`` with NO error event at all — nothing for
        the pipeline-error drilldown to show and no hint about the cause. In the
        14 days to 2026-08-03 that produced 49 of 64 error rows, every one of them
        undiagnosable; 41 landed on a single day when the model backend was down.

        Fail-soft: a persistence problem here must not mask the original failure,
        and this runs on the cancellation unwind where the DB write may itself be
        cancelled.
        """
        nonlocal last_seq
        try:
            last_seq += 1
            await recorder.record("error", last_seq, payload)
        except Exception:
            _LOGGER.exception("failed to record terminal error event")

    try:
        async with asyncio.timeout(run_timeout):
            async for ev in event_stream:
                last_seq = max(last_seq, ev.sequence)
                # The authorized activity decision. It reads the finished
                # report, after the last gate, and adds one key to a copy.
                payload = await marker.see(ev.kind, ev.session_id, ev.payload)
                await recorder.record(ev.kind, ev.sequence, payload)
                # Frame contract (kind, {session_id, sequence, payload}) is
                # mirrored by soc_ai/demo/replay.py — change both together
                # (pinned by tests/test_demo_mode.py's frame-contract test).
                yield (
                    ev.kind,
                    {
                        "session_id": ev.session_id,
                        "sequence": ev.sequence,
                        "payload": payload,
                    },
                )
        # finish() shields its own commit. A cancel that arrives here no longer
        # drops the verdict: the cancel branch below sees ``finishing`` and
        # awaits the same commit (review 3, R16a).
        await recorder.finish("complete")
        await _after_complete(
            state, recorder, alert_id=alert_id, started_by=started_by, subject=subject
        )
    except TimeoutError:
        # Whole-run backstop tripped: land the partial run as error and tell the
        # client, rather than propagating (mirrors the generic-crash handler below).
        # asyncio.timeout converts its own expiry to TimeoutError at the `async with`
        # boundary, so an EXTERNAL cancel (operator/ shutdown) still surfaces as
        # CancelledError to the handler below — only a real deadline lands here.
        _LOGGER.warning(
            "investigation exceeded %ss wall-clock backstop for inv_id=%s alert_id=%s",
            run_timeout,
            inv_id,
            alert_id,
        )
        timeout_payload = {
            "message": f"The investigation passed its wall-clock limit of {run_timeout} s.",
            "type": "TimeoutError",
            "phase": "whole_run_backstop",
            "hint": (
                "The run was still streaming when the whole-run wall clock "
                "expired. The usual cause is a hung or very slow model backend. Check the "
                "LLM gateway and its serving engine before raising "
                "investigation_run_timeout_s."
            ),
        }
        await _record_terminal_error(timeout_payload)
        await recorder.finish("error")
        yield ("error", timeout_payload)
    except asyncio.CancelledError:
        # Land a clean terminal state, then let the cancellation propagate so the
        # task actually stops. Only an EXPLICIT operator cancel before the
        # report is 'cancelled', and one after it is 'complete';
        # any other cancellation (SSE client disconnect, app/container shutdown)
        # is an interrupted run that never reached a verdict → 'error'. finish()
        # is idempotent, so the finally below is a no-op.
        # Shield the terminal write: Starlette/sse-starlette run this generator
        # inside an anyio cancel scope that RE-DELIVERS the cancellation on every
        # await until the scope exits, so a bare ``await recorder.finish(...)`` is
        # itself cancelled mid-commit and the row is orphaned in ``running`` until
        # the reaper. asyncio.shield runs the finalize where the cancellation can't
        # reach it (same fix as soc_ai/demo/replay.py's replay_recorded_run).
        operator_cancel = cancel_token is not None and cancel_token.requested
        # A stand-in recorder of a test may lack the two attributes.
        if getattr(recorder, "finishing", None) == "complete" or (
            operator_cancel and getattr(recorder, "has_report", False)
        ):
            # The cancel came at the finish: the finalize of the verdict is
            # under way (R16a), or the recorder holds the report and only the
            # automatic acknowledge and the "done" event were left (M19). The
            # report is the last word of the pipeline, after the last gate. The
            # verdict stands, with its side effects, and no error event goes on
            # a completed run.
            await asyncio.shield(recorder.finish("complete"))
            await asyncio.shield(
                _after_complete(
                    state, recorder, alert_id=alert_id, started_by=started_by, subject=subject
                )
            )
            raise
        if not operator_cancel:
            # NOT an operator cancel, so this lands as 'error' — record why, or the
            # row is another silent failure. This is the branch the auto-triage
            # per-target cap trips (it cancels the consumer, which closes this
            # generator), so it is exactly where the prod silent rows came from.
            # Shielded like the finalize below: the cancellation is re-delivered on
            # every await during the unwind.
            await asyncio.shield(
                _record_terminal_error(
                    {
                        "message": (
                            "The investigation stopped before it reached a verdict. A "
                            "client disconnect, a shutdown or an outer time limit stopped it."
                        ),
                        "type": "CancelledError",
                        "phase": "run_cancelled",
                        "hint": (
                            "In an auto-triage sweep, the per-target cap stopped the "
                            "run. That cap is above investigation_run_timeout_s. The "
                            "whole-run limit therefore fires first and names the cause."
                        ),
                    }
                )
            )
        await asyncio.shield(recorder.finish("cancelled" if operator_cancel else "error"))
        raise
    except Exception as exc:
        _LOGGER.exception("investigation stream crashed")
        await _record_terminal_error(
            {
                "message": str(exc),
                "type": type(exc).__name__,
                "phase": "stream_crashed",
            }
        )
        await recorder.finish("error")
        yield (
            "error",
            {"message": str(exc), "type": type(exc).__name__, "phase": "stream_crashed"},
        )
    finally:
        # no-op if already finished; lands rows abandoned by client disconnect.
        # Shielded for the same reason as the cancel branch above: the finally runs
        # during the cancellation unwind, where a bare await would be cancelled
        # before the finalize commits.
        await asyncio.shield(recorder.finish("error"))


async def _after_complete(
    state: Any,
    recorder: InvestigationRecorder,
    *,
    alert_id: str,
    started_by: str,
    subject: dict[str, Any] | None,
) -> None:
    """The side effects of a completed run, once: the verdict note and the notification.

    The success path calls it after the finish, and so does the cancel branch
    when a cancel came during the finish (review 3, R16a). The flag on the
    recorder keeps the second call from a second note.
    """
    # A stand-in recorder of a test may lack the flag.
    if getattr(recorder, "effects_done", False):
        return
    recorder.effects_done = True
    _note_verdict(
        state,
        alert_id=alert_id,
        report=recorder._report,
        started_by=started_by,
        subject=subject,
    )
    # E2.4 notification trigger — a completed investigation with a
    # high-confidence true-positive verdict pings on-call. THIN + fail-soft:
    # build a NotifyEvent from the recorder's captured report and fire it
    # (notify.fire is a hard no-op unless notifications are enabled + a webhook
    # is configured, so this is zero-egress by default). Wrapped so a webhook
    # can never break the finalized investigation.
    #
    # A backtest replay sends no notification: it re-reads an alert an
    # analyst already closed, to score the model, and a page about it would
    # call a measurement a live true positive.
    if not inv_svc.is_backtest_actor(started_by):
        await _maybe_notify_investigation(state, recorder)


async def run_recorded(
    state: Any,
    *,
    ctx: InvestigationContext,
    alert_id: str,
    started_by: str,
    cancel_token: CancelToken | None = None,
    rule_name: str | None = None,
    focus_hint: str | None = None,
    deep: bool = False,
    kind: str = "suricata",
    hunt_id: str | None = None,
    finding_ordinal: int | None = None,
    allow_so_writes: bool = True,
    focus_origin: FocusOrigin = "rerun",
    is_synth_eval: bool = False,
    subject: HuntSubject | None = None,
) -> AsyncIterator[tuple[str, dict[str, Any]]]:
    """Call investigate() and tee it through the recorder.

    Used by the auto-triage worker.  The SSE route has its own ``stream()``
    that calls ``recorded_run`` directly so that unittest patches on
    ``soc_ai.api.routes.investigate`` continue to work.

    ``focus_hint`` (optional): prior open questions from a re-launched
    ``needs_more_info`` investigation ("request more info") — threaded into
    ``investigate()`` so the fresh run targets those gaps.

    ``deep`` (optional): force the full tool-driven loop for this run
    (the analyst's "deep re-run" of a heuristic verdict).

    ``kind`` / ``hunt_id`` / ``finding_ordinal`` (optional): promotion
    provenance, passed straight through to ``recorded_run``.

    ``allow_so_writes`` / ``focus_origin`` (optional, default True / "rerun"):
    threaded straight through to ``investigate()`` — see its docstring. The
    promotion route (finding-promotion, Task 6) passes
    ``allow_so_writes=False, focus_origin="hunt_finding"`` explicitly; every
    other caller gets the ordinary defaults.

    ``is_synth_eval`` (optional, default False): the synthetic-evaluation
    marker, OR-combined with ``ctx.include_synth`` below — a run recorded from
    an eval context is marked even when the caller forgets the kwarg, the same
    invariant the hunt recorder enforces.

    ``subject`` (optional, D2): a HUNT subject. It goes to ``investigate()``,
    which reads the hunt instead of the anchor alert, and its record goes to
    the row. The two travel together so a run that reads a hunt can never be
    stored as a run that read an alert.
    """
    ctx.actor = started_by
    event_gen = investigate(
        alert_id,
        ctx=ctx,
        focus_hint=focus_hint,
        deep=deep,
        allow_so_writes=allow_so_writes,
        focus_origin=focus_origin,
        subject=subject,
    )

    async for name, data in recorded_run(
        state,
        alert_id=alert_id,
        started_by=started_by,
        event_stream=event_gen,
        cancel_token=cancel_token,
        rule_name=rule_name,
        kind=kind,
        hunt_id=hunt_id,
        finding_ordinal=finding_ordinal,
        # A run whose context opted in to planted synth scenarios must persist
        # marked regardless of what its caller passed (test-double contexts may
        # lack the attribute — absent means the prod default, not opted in).
        is_synth_eval=is_synth_eval or bool(getattr(ctx, "include_synth", False)),
        subject=subject.as_record() if subject is not None else None,
        finding_hosts=(
            subject.promoted_hosts()
            if subject is not None and subject.promoted_finding is not None
            else None
        ),
    ):
        yield name, data


def _note_verdict(
    state: Any,
    *,
    alert_id: str,
    report: Any,
    started_by: str,
    subject: dict[str, Any] | None,
) -> None:
    """Tell the Auto-Investigate health state that a run reached a verdict.

    A Re-run or a chat-started run of an alert also ends the pause, and it can
    close the alarm of the error the alert failed with
    (soc_ai.webui.autotriage_health). A hunt subject, a backtest replay and a
    pipeline fallback say nothing about the alert's own triage. Fail-soft: a
    health update must never break the finalized investigation.
    """
    try:
        if subject is not None or inv_svc.is_backtest_actor(started_by):
            return
        if not isinstance(report, dict) or is_pipeline_fallback(report):
            return
        if not report.get("verdict"):
            return
        from soc_ai.webui import autotriage  # noqa: PLC0415 - the worker imports this module

        autotriage.get_status(state).health.record_verdict(alert_id)
    except Exception:
        _LOGGER.debug("auto-triage health: the verdict note failed", exc_info=True)


async def _maybe_notify_investigation(state: Any, recorder: InvestigationRecorder) -> None:
    """Fire the E2.4 TP notification for a finalized investigation (fail-soft).

    Reads the recorder's captured triage report + investigation id, builds a
    NotifyEvent iff it's a high-confidence true-positive (per settings), and fires
    it. Every failure mode is swallowed — a notification must NEVER break the
    just-finalized investigation. Zero egress unless notifications are enabled +
    a webhook is configured (enforced inside ``notify.fire``).
    """
    try:
        from soc_ai import notify  # noqa: PLC0415 - local, keeps import graph light

        inv_id = recorder.investigation_id
        report = recorder._report  # the captured triage_report payload (or None)
        if inv_id is None or not report:
            return
        event = notify.event_for_investigation(
            investigation_id=inv_id,
            report=report,
            settings=state.settings,
        )
        if event is not None:
            await notify.fire_safe(event, state.settings, getattr(state, "audit", None))
    except Exception:  # a notification trigger must never break the primary flow
        _LOGGER.warning("investigation notify trigger failed (continuing)", exc_info=True)


def sse_encode(name: str, data: dict[str, Any]) -> dict[str, Any]:
    """Encode a (name, data) pair into the SSE dict format used by EventSourceResponse."""
    return {"event": name, "data": json.dumps(data, default=str)}
