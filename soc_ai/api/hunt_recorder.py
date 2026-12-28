"""Tees a hunt's agent stream into the hunts store.

Mirrors :mod:`soc_ai.api.recorder` (the investigation tee): events are buffered
and flushed per-event so the running hunt's timeline populates LIVE, and the
final :class:`~soc_ai.agent.hunt.HuntReport` lands on ``finish``.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from soc_ai.hunting.outcome import failure_cause
from soc_ai.run_meter import RunMeter, SearchMeter
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import leads as leads_store
from soc_ai.store.models import Hunt

_LOGGER = logging.getLogger(__name__)


def error_narrative(message: str | None, exc_type: str | None) -> str:
    """The plain cause of a failed hunt, for the hunt row.

    A hunt that ended 'error' with an empty narrative was the second dogfood's
    most repeated complaint. The page said the hunt failed and no surface said
    what failed, so every one of them cost a server-log read.

    The narrative then named the exception and kept its whole message, and
    the page of a lost hunt read "UsageLimitExceeded ... tool_calls_limit of
    0" (prod, 2026-10-31). The narrative is now the plain cause
    (:func:`soc_ai.hunting.outcome.failure_cause`). The raw error stays in the
    ``error`` event of the hunt, and the page shows it behind a toggle.
    """
    return failure_cause(message, exc_type)


# Flush after every event so the running hunt's activity timeline populates LIVE
# (the detail view polls the persisted events). Hunts emit tens of events at low
# frequency, so per-event commits are cheap and the operator latency win is worth
# it — same rationale as the investigation recorder.
FLUSH_EVERY = 1


class HuntRecorder:
    """Buffers a hunt's StepEvents and lands them + the final HuntReport."""

    def __init__(
        self,
        maker: async_sessionmaker[AsyncSession],
        *,
        objective: str,
        started_by: str,
        kind: str = "chat",
        is_synth_eval: bool = False,
        starter: str = "analyst",
        lead_id: int | None = None,
    ) -> None:
        self._maker = maker
        self._objective = objective
        self._started_by = started_by
        self._kind = kind
        # The class that started the hunt, and the lead it came from. The
        # hunt row records both. started_by keeps the actor name.
        self._starter = starter
        self._lead_id = lead_id
        # Synthetic-evaluation marker: the run's context opted in to planted
        # synth scenarios, so the row must never read as real activity.
        # Derived from ctx.include_synth by hunt_recorded_run — no API caller
        # can supply it.
        self._is_synth_eval = is_synth_eval
        self._buffer: list[dict[str, Any]] = []
        self._report: dict[str, Any] | None = None
        # The last failure this run reported, from an ``error`` event or from
        # the caller's own exception handler. It becomes the narrative of a run
        # that finalizes 'error' with no report.
        self._error: dict[str, Any] | None = None
        self._finished = False
        # The highest event sequence recorded, so an event that the recorder
        # writes itself (:meth:`note_failure`) follows the stream in order.
        self._last_sequence = 0
        self.hunt_id: str | None = None
        # The status finish() landed, or None before it ran.
        self.final_status: str | None = None
        # What the run costs, read off the events this recorder persists. A
        # hunt runs the hunt budget, which is its standard class.
        self._meter = RunMeter()
        self._meter.observe("hunt_started", {"run_class": "standard"})

    def attach_search_meter(self, meter: SearchMeter) -> None:
        """Count the grid reads of the hunt this recorder tees (see run_meter)."""
        self._meter.attach_search_meter(meter)

    async def start(self) -> str | None:
        try:
            async with self._maker() as db:
                hunt = await hunt_svc.create(
                    db,
                    objective=self._objective,
                    started_by=self._started_by,
                    kind=self._kind,
                    is_synth_eval=self._is_synth_eval,
                    starter=self._starter,
                    lead_id=self._lead_id,
                )
        except Exception:
            _LOGGER.exception(
                "hunt recorder could not create row — persistence disabled for this run"
            )
            return None
        self.hunt_id = hunt.id
        return hunt.id

    async def record(self, kind: str, sequence: int, payload: dict[str, Any]) -> None:
        if self.hunt_id is None:
            return
        self._meter.observe(kind, payload)
        # The stored event carries the time it was recorded under ``_at``. The
        # table has no time column, and the timeline showed every step with an
        # empty time. A copy, so the report the row lands is the agent's own.
        stamped = {**payload, "_at": datetime.now(UTC).isoformat()}
        self._buffer.append({"kind": kind, "sequence": sequence, "payload": stamped})
        self._last_sequence = max(self._last_sequence, int(sequence))
        if kind == "hunt_report":
            self._report = payload
        if kind == "error":
            self._error = payload
        if len(self._buffer) >= FLUSH_EVERY:
            await self._flush()

    def note_failure(self, exc: BaseException) -> None:
        """Record why the run is about to be finalized as an error.

        The stream raises before it can emit an ``error`` event when the
        failure is in the runner rather than in the agent. The caller's except
        block calls this so the narrative still says what happened.

        The failure is buffered as an ``error`` event too, and the finalize
        flushes it. The narrative holds the plain cause only, so the event is
        the one record of the raw error.
        """
        self._error = {"message": str(exc), "type": type(exc).__name__}
        if self.hunt_id is None or self._finished:
            return
        self._last_sequence += 1
        self._buffer.append(
            {
                "kind": "error",
                "sequence": self._last_sequence,
                "payload": {**self._error, "_at": datetime.now(UTC).isoformat()},
            }
        )

    async def _flush(self) -> None:
        if not self._buffer or self.hunt_id is None:
            return
        batch, self._buffer = self._buffer, []
        try:
            async with self._maker() as db:
                await hunt_svc.append_events(db, self.hunt_id, batch)
        except Exception:
            _LOGGER.exception("hunt recorder flush failed")

    @property
    def report(self) -> dict[str, Any] | None:
        """The HuntReport the run landed, or None before it lands one."""
        return self._report

    async def finish(
        self, status: str, *, finding_plan: dict[str, dict[str, Any]] | None = None
    ) -> None:
        """Land the row's terminal status, the report and the counters.

        ``finding_plan`` is the per-finding plan of a hunt that investigates
        its subject findings. With it, a complete hunt lands
        ``investigating`` and :attr:`final_status` says so.
        """
        if self._finished or self.hunt_id is None:
            return
        self._finished = True
        await self._flush()
        report = self._report or {}
        # A stream that finishes without a hunt_report is an error, even if the
        # caller asks for "complete".
        final_status = status
        if status == "complete" and not report:
            final_status = "error"
        # The reads that left out a cluster are in no event, so the report
        # keeps them, as the report of an investigation does (panel 1.6.2, F4).
        if report and (grid_reads := self._meter.grid_reads()) is not None:
            report = {**report, "grid_reads": grid_reads}
        # A complete hunt with subject findings goes on to investigate them.
        # It reads "investigating" until the last investigation ends, and its
        # lead settles then (soc_ai.webui.hunt_findings).
        plan = finding_plan if final_status == "complete" and finding_plan else None
        if plan is not None:
            final_status = hunt_svc.STATUS_INVESTIGATING
        self.final_status = final_status
        narrative = report.get("narrative")
        if final_status == "error" and not narrative:
            # A hunt that says only "error" makes the analyst read the server
            # log. The failure sentence belongs on the row.
            if self._error is None:
                # No event and no exception: the client went away mid-run, or
                # the process stopped. Say that, rather than name a cause.
                narrative = "The hunt did not finish. The result is unknown."
            else:
                narrative = error_narrative(self._error.get("message"), self._error.get("type"))
        try:
            async with self._maker() as db:
                await hunt_svc.finalize(
                    db,
                    self.hunt_id,
                    status=final_status,
                    narrative=narrative,
                    report=report or None,
                    counters=self._meter.finish(),
                    finding_plan=plan,
                )
        except Exception:
            _LOGGER.exception("hunt recorder finalize failed")
            # The row did not take the plan. Nothing will investigate, so the
            # caller must not start the phase on a hunt that is not waiting.
            self.final_status = status
        # A complete hunt states what it found for each campaign and each lead
        # that it read. A hunt that investigates its findings answers when that
        # phase ends (soc_ai.webui.hunt_findings).
        if self.final_status == hunt_svc.STATUS_COMPLETE:
            from soc_ai.hunting import hunt_answers  # noqa: PLC0415 - lazy, like the store reads

            now = datetime.now(UTC).replace(tzinfo=None)
            await hunt_answers.after_end(self._maker, self.hunt_id, now=now)
        # The lead the hunt was started on settles now, in the same breath as
        # the hunt row. Its own try block: the hunt is finalized whatever
        # happens here, and a settle failure must read as a settle failure.
        # A hunt that investigates its findings settles its lead at the end
        # of that phase. settle_after_hunt reads it as still running.
        if self._lead_id is None or plan is not None:
            return
        try:
            async with self._maker() as db:
                hunt = await db.get(Hunt, self.hunt_id)
                if hunt is not None:
                    moved = await leads_store.settle_after_hunt(db, hunt)
                    _LOGGER.info("lead %s after hunt %s: %s", self._lead_id, self.hunt_id, moved)
        except Exception:
            _LOGGER.exception("lead %s did not settle after hunt %s", self._lead_id, self.hunt_id)
