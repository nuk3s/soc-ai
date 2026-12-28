"""HuntManager — interactive investigations as decoupled background tasks.

POST /api/v1/hunt creates the investigation row via run_recorded's first
``investigation_created`` event, then drains the REST of the stream in a
background asyncio.Task that runs to completion regardless of client state.

This mirrors the auto-triage pattern in autotriage.py but for single,
on-demand hunts initiated from the React app (/app).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from weakref import WeakValueDictionary

from soc_ai.agent.context import HuntSubject, InvestigationContext
from soc_ai.agent.prompts import FocusOrigin
from soc_ai.api.deps import ctx_from_state
from soc_ai.api.runner import CancelToken, run_recorded
from soc_ai.demo.guard import interactive
from soc_ai.demo.replay import replay_recorded_run
from soc_ai.store import investigations as inv_svc

_LOGGER = logging.getLogger(__name__)

_STATE_ATTR = "_hunt_manager"

# One lock for each alert, shared by the requests that start an investigation
# of it. An entry goes away when no request holds or waits for its lock.
_START_LOCKS: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()


def start_lock(alert_id: str) -> asyncio.Lock:
    """The lock of the starts of one alert.

    A caller holds it from its read of the newest investigation until
    :meth:`HuntManager.start` returns. The row then exists, so the next caller
    reads it as running. Two calls at the same moment both passed that read
    and started two investigations (panel of 1.6.2, L13). soc-ai is one
    process, so a lock in memory is enough. The get and the create have no
    await between them, so two callers always get one lock.
    """
    lock = _START_LOCKS.get(alert_id)
    if lock is None:
        lock = asyncio.Lock()
        _START_LOCKS[alert_id] = lock
    return lock


class HuntManager:
    """Tracks in-flight background hunt tasks to prevent GC collection."""

    def __init__(self) -> None:
        self._tasks: dict[str, asyncio.Task[None]] = {}
        # Per-hunt cancel tokens — set requested=True on an EXPLICIT cancel so the
        # recorded run lands 'cancelled' (vs 'error' for a shutdown/disconnect).
        self._tokens: dict[str, CancelToken] = {}

    async def start(
        self,
        state: Any,
        *,
        alert_id: str,
        started_by: str,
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
        ctx: InvestigationContext | None = None,
    ) -> str | None:
        """Create the investigation row and spawn a background drainer task.

        Consumes ``run_recorded`` until the first ``investigation_created``
        event to capture the investigation id, then hands the remaining
        generator to a background task that runs it to completion.

        ``rule_name`` seeds the row's display name at creation so it is never
        anonymous even if the run dies before the first alert_context event.

        ``focus_hint`` (optional): prior open questions from a re-launched
        ``needs_more_info`` investigation ("request more info") — threaded into
        the run so the fresh investigation targets those gaps.

        ``deep`` (optional): force the full tool-driven loop for this run
        (the analyst's "deep re-run" of a heuristic verdict).

        ``kind`` / ``hunt_id`` / ``finding_ordinal`` (optional): promotion
        provenance for a hunt-launched investigation (finding-promotion route,
        Task 5) — threaded straight through to ``run_recorded``. Every
        existing caller omits these and gets the ordinary Suricata defaults.

        ``allow_so_writes`` / ``focus_origin`` (optional, default True /
        "rerun"): threaded straight through to ``run_recorded`` -> ``investigate()``.
        The promotion route passes ``allow_so_writes=False,
        focus_origin="hunt_finding"`` explicitly — a promoted finding's anchor
        has nothing in Security Onion to ack, and its focus text is the
        finding's framing, not a prior run's open questions.

        ``subject`` (optional, D2): a HUNT subject. The run then investigates
        the hunt as a whole and the row records what it read. Only the two
        promotion routes pass it.

        ``is_synth_eval`` (optional, default False): the synthetic-evaluation
        marker, inherited by the promotion route from a marked hunt so a
        promoted synth finding can never be read as a real one. No request
        model carries it — only the promotion route ever passes it.

        ``ctx`` (optional): the context the run uses. None builds a fresh one
        from ``state``. The hunt runner passes a copy of its own context, so
        an investigation of an evaluation hunt sees what the hunt saw.

        Returns the investigation id, or None if the generator ended or
        errored before emitting ``investigation_created``.
        """
        if kind in inv_svc.PROMOTED_KINDS:
            # Single source of truth, forced HERE rather than trusted from the
            # caller: the promotion route's explicit allow_so_writes=False stays
            # as documentation at the call site, but a FUTURE promoted-kind
            # caller that forgets the kwarg must not reopen the unattended-auto-ack
            # hole — a promoted finding's or lead's anchor never has an SO alert
            # to ack.
            allow_so_writes = False
        if ctx is None:
            ctx = ctx_from_state(state)
        # Every run started here is one an analyst asked for: Investigate, a
        # re-run, request-more-info, a promotion. That is the standard class,
        # which runs the tool loop; the "Deep re-run" is the deep class. The
        # rungs that pick the cheap class serve the scheduler only
        # (soc_ai.agent.budget).
        ctx.requested_run_class = "deep" if deep else "standard"
        token = CancelToken()
        # The interactive demo names the alert to its scripted model here, because each
        # start of an investigation comes through this method. An alert with a recording
        # replays it.
        recording: dict[str, Any] | None = None
        if interactive(getattr(state, "settings", None)):
            from soc_ai.demo import model as demo_model  # noqa: PLC0415 - the demo only

            recording = demo_model.begin(state, alert_id)
        gen = (
            replay_recorded_run(
                state,
                alert_id=alert_id,
                started_by=started_by,
                replay=recording,
                cancel_token=token,
            )
            if recording is not None
            else run_recorded(
                state,
                ctx=ctx,
                alert_id=alert_id,
                started_by=started_by,
                cancel_token=token,
                rule_name=rule_name,
                focus_hint=focus_hint,
                deep=deep,
                kind=kind,
                hunt_id=hunt_id,
                finding_ordinal=finding_ordinal,
                allow_so_writes=allow_so_writes,
                focus_origin=focus_origin,
                is_synth_eval=is_synth_eval,
                subject=subject,
            )
        )

        # Consume until the first event — must be "investigation_created".
        inv_id: str | None = None
        try:
            async for name, data in gen:
                if name == "investigation_created":
                    inv_id = data.get("investigation_id")
                    break
                # Any other event before investigation_created means something
                # unexpected; keep consuming to find it or give up.
        except Exception:
            _LOGGER.exception(
                "hunt_manager: failed to start investigation for alert_id=%s", alert_id
            )
            return None

        if inv_id is None:
            return None

        # Spawn a background task to drain the rest of the generator.
        task: asyncio.Task[None] = asyncio.create_task(
            _drain(gen, state=state, alert_id=alert_id, inv_id=inv_id)
        )
        self._tasks[inv_id] = task
        self._tokens[inv_id] = token

        def _cleanup(_t: asyncio.Task[None]) -> None:
            self._tasks.pop(inv_id, None)
            self._tokens.pop(inv_id, None)

        task.add_done_callback(_cleanup)
        return inv_id

    def cancel(self, inv_id: str) -> bool:
        """Cancel an in-flight hunt's background task — an EXPLICIT operator cancel.

        Marks the cancel token requested FIRST so ``recorded_run`` records the
        run as ``cancelled`` (an unmarked cancellation — shutdown / client
        disconnect — lands as ``error`` instead). A cancel after the final report
        leaves the investigation ``complete``. Returns True if a live task was
        found and cancelled; False if no live task is tracked (already finished,
        or never started here).
        """
        task = self._tasks.get(inv_id)
        if task is None or task.done():
            return False
        token = self._tokens.get(inv_id)
        if token is not None:
            token.requested = True
        task.cancel()
        return True

    def is_live(self, inv_id: str) -> bool:
        """Whether this manager runs the investigation now."""
        task = self._tasks.get(inv_id)
        return task is not None and not task.done()

    async def wait(self, inv_id: str) -> None:
        """Wait until the background task of ``inv_id`` ends. Returns at once if none runs.

        A cancel of the caller does not cancel the investigation, because
        ``asyncio.wait`` does not cancel what it waits on. The caller decides
        that through :meth:`cancel`, so the run lands ``cancelled`` and not
        ``error``, or ``complete`` when it has its report. A cancel of the
        investigation itself ends the wait and does not raise in the caller.
        """
        task = self._tasks.get(inv_id)
        if task is None or task.done():
            return
        await asyncio.wait({task})


async def _drain(
    gen: Any,
    *,
    state: Any,
    alert_id: str,
    inv_id: str,
) -> None:
    """Exhaust the remaining events in *gen*.

    The recorder inside run_recorded persists everything; _drain just
    exhausts the generator so the recorder can call finish().  Any
    exception is logged and swallowed so a failure never escapes the task.

    The whole-run wall-clock backstop now lives inside ``recorded_run`` (so both
    the interactive SSE route and this background path share one implementation):
    on expiry it lands the investigation ``status='error'`` and yields a terminal
    ``error`` event, which this drain simply consumes. _drain therefore no longer
    needs its own timeout — it just exhausts the stream and closes the generator.
    """
    try:
        # Hold the generator so it can be closed if consumption is interrupted
        # mid-stream — a hung read would otherwise leak the coroutine (mirrors the
        # auto-triage worker's stream handling).
        try:
            async for _name, _data in gen:
                pass
        finally:
            await gen.aclose()
    except Exception:
        _LOGGER.exception(
            "hunt_manager: background drain failed for inv_id=%s alert_id=%s",
            inv_id,
            alert_id,
        )


def get_manager(state: Any) -> HuntManager:
    """Lazily attach a :class:`HuntManager` to *app.state* and return it."""
    if not hasattr(state, _STATE_ATTR):
        setattr(state, _STATE_ATTR, HuntManager())
    return getattr(state, _STATE_ATTR)  # type: ignore[no-any-return]
