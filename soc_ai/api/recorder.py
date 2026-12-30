"""Tees /investigate SSE streams into the investigations store.

Lives at the route level so EVERY caller's runs are persisted (web UI,
automation / integrations). Events are buffered and flushed in batches to
keep per-event write amplification off the SQLite WAL.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from soc_ai.run_meter import RunMeter, SearchMeter
from soc_ai.so_client.fields import detection_kind_of_alert_payload
from soc_ai.store import first_line
from soc_ai.store import investigations as inv_svc

_LOGGER = logging.getLogger(__name__)

# Flush after every event so the running investigation's activity timeline
# populates LIVE (the drawer polls the persisted events every 2s). Investigations
# emit only tens of events at low frequency, so per-event commits are cheap and
# the latency win for the operator is worth it. Was 10, which left short runs
# showing nothing until they finished.
FLUSH_EVERY = 1


def _first_rationale(report: dict[str, Any]) -> str | None:
    """The row headline: the rationale of the first action, else the first
    sentence of the summary.

    The summary of a report whose verdict a gate changed is a sentence of
    soc-ai (soc_ai.agent.gates.report_text), and its first sentence is the
    headline. The rationale of an action is a sentence of the model, and it can
    contradict the final verdict. The end of the sentence is the shared rule of
    :mod:`soc_ai.sentence_end`: a split at each full stop and space cut the
    headline after "J." of "J. Smith".
    """
    from soc_ai.agent.gates import (  # noqa: PLC0415 - heavy package
        _headline_sentence,
        gate_summary,
    )
    from soc_ai.agent.narrative_grounding import is_no_reason_left  # noqa: PLC0415

    actions = report.get("recommended_actions") or []
    changed = report.get("model_summary") or gate_summary(report.get("verdict_change"))
    reason = str(actions[0].get("rationale") or "") if actions else ""
    if reason and not changed and not is_no_reason_left(reason):
        return reason
    summary = str(report.get("summary") or "")
    if summary:
        first = _headline_sentence(summary)
        return first.rstrip(".") if changed else first
    return None


def _dig(payload: dict[str, Any], *paths: str) -> Any:
    """Return the first dotted path that resolves in payload."""
    for path in paths:
        cur: Any = payload
        ok = True
        for part in path.split("."):
            if not isinstance(cur, dict) or part not in cur:
                ok = False
                break
            cur = cur[part]
        if ok and cur is not None:
            return cur
    return None


class InvestigationRecorder:
    """Buffers StepEvents and lands them + the final verdict in the store."""

    def __init__(
        self,
        maker: async_sessionmaker[AsyncSession],
        *,
        alert_id: str,
        started_by: str,
        rule_name: str | None = None,
        kind: str = "suricata",
        hunt_id: str | None = None,
        finding_ordinal: int | None = None,
        is_synth_eval: bool = False,
        subject: dict[str, Any] | None = None,
        finding_hosts: Sequence[str] | None = None,
    ) -> None:
        self._maker = maker
        self._alert_id = alert_id
        self._started_by = started_by
        self._buffer: list[dict[str, Any]] = []
        self._report: dict[str, Any] | None = None
        # Seed from the caller when known (alert grid / re-hunt / group sweep), so
        # the row is named at creation and survives a run that dies before the
        # first alert_context event. Falls back to stream-extraction when unseeded.
        self._rule_name: str | None = rule_name or None
        self._src_ip: str | None = None
        self._dest_ip: str | None = None
        self._community_id: str | None = None
        # The machine the alert fired on. It is what the inheritance key uses in
        # place of the endpoints when a detection observed no flow, so a row
        # missing it can only ever inherit from another row missing it too.
        self._host_name: str | None = None
        # The detector type read off the alert document (dogfood 2026-10-01
        # RL5). None until an alert_context event names one.
        self._detection_kind: str | None = None
        self._finished = False
        # The finalize of the first finish(), and its status. A later finish()
        # awaits that finalize and writes no other status (review 3, R16a).
        self._finalizing: asyncio.Future[None] | None = None
        self.finishing: str | None = None
        # Set by the runner when the side effects of a completed run ran.
        self.effects_done = False
        self.investigation_id: str | None = None
        # Promotion provenance (finding-promotion slice 1): kind='hunt' plus the
        # source hunt/finding it was promoted from. Every pre-existing caller
        # (alert grid, re-hunt, auto-triage) omits these and gets today's
        # defaults — an ordinary Suricata-anchored investigation.
        self._kind = kind
        self._hunt_id = hunt_id
        self._finding_ordinal = finding_ordinal
        # Synthetic-evaluation marker: this run (or the hunt it was promoted
        # from) was allowed to see planted synth scenarios — the row must never
        # be mistaken for real activity. Threaded from recorded_run; no API
        # request body can supply it.
        self._is_synth_eval = is_synth_eval
        # What the run investigates (migration 0050). None on an alert run.
        # A hunt run carries the subject record the promotion built, written
        # at birth so the row says what it was about even if the run dies
        # before its first event.
        self._subject = subject
        # The hosts of the promoted finding, on a finding run only. The flow of
        # the anchor counts only when it touches one of them
        # (first_line.finding_pair). None on every other run.
        self._finding_hosts = list(finding_hosts) if finding_hosts is not None else None
        # What the run costs: read off the same events this recorder persists,
        # so the counters on the row and the trail cannot disagree.
        self._meter = RunMeter()

    @property
    def has_report(self) -> bool:
        """True from the moment the recorder holds the final report of the pipeline."""
        return self._report is not None

    def attach_search_meter(self, meter: SearchMeter) -> None:
        """Count the grid reads of the run this recorder tees (see run_meter)."""
        self._meter.attach_search_meter(meter)

    async def start(self) -> str | None:
        try:
            async with self._maker() as db:
                inv = await inv_svc.create(
                    db,
                    alert_es_id=self._alert_id,
                    started_by=self._started_by,
                    rule_name=self._rule_name,
                    kind=self._kind,
                    hunt_id=self._hunt_id,
                    finding_ordinal=self._finding_ordinal,
                    is_synth_eval=self._is_synth_eval,
                    subject=self._subject,
                )
        except Exception:
            _LOGGER.exception(
                "investigation recorder could not create row — persistence disabled for this run"
            )
            return None
        self.investigation_id = inv.id
        return inv.id

    async def record(self, kind: str, sequence: int, payload: dict[str, Any]) -> None:
        if self.investigation_id is None:
            return
        self._meter.observe(kind, payload)
        self._buffer.append({"kind": kind, "sequence": sequence, "payload": payload})
        if kind in ("alert_context", "enriched_alert_context"):
            if self._rule_name is None:
                # AlertContext.model_dump() shape: {"alert": {"rule_name": ...}, ...}
                # Also handle nested rule.name variants for forward-compat. When a
                # detection has no rule.name (Zeek notices, Sysmon, eval synth docs
                # — `rule.name` is Suricata-specific), fall back to the dataset /
                # category so the row still gets a meaningful label instead of NULL.
                rule = _dig(
                    payload,
                    "alert.rule_name",
                    "rule.name",
                    "alert.rule.name",
                    "alert_rule_name",
                    "alert.event_dataset",
                    "alert.event_category",
                )
                if rule:
                    self._rule_name = str(rule)
            pair = self._anchor_pair(payload)
            if self._src_ip is None:
                self._src_ip, self._dest_ip = pair
            # The machine of an anchor that gives a finding run no pair is no
            # host of the finding either, so the row does not name it.
            if self._host_name is None and (self._finding_hosts is None or any(pair)):
                self._host_name = _dig(payload, "alert.host_name")
            if self._detection_kind is None and self._kind not in inv_svc.PROMOTED_KINDS:
                # The row was born with the "suricata" default. The alert
                # document says which detector raised it, with the same
                # derivation the Alerts grid badges the group with.
                alert_obj = payload.get("alert")
                if isinstance(alert_obj, dict):
                    self._detection_kind = detection_kind_of_alert_payload(alert_obj)
            if self._community_id is None:
                # The hashed five-tuple. Stamped so a later alert from the
                # SAME session can find what this run concluded: two alerts
                # on one session that settle opposite ways are a
                # contradiction, not two opinions. Absent on anything with
                # no network session behind it, which stays NULL.
                self._community_id = _dig(payload, "alert.network_community_id")
        if kind == "triage_report":
            self._report = payload
        if len(self._buffer) >= FLUSH_EVERY:
            await self._flush()

    def _anchor_pair(self, payload: dict[str, Any]) -> tuple[Any, Any]:
        """The source and the target of the anchor that the row stores.

        A finding run keeps the flow of its anchor only when one end is a host
        of the finding. Every other run keeps the flow of its anchor.
        """
        src = _dig(payload, "alert.source_ip")
        dst = _dig(payload, "alert.destination_ip")
        if self._finding_hosts is None:
            return src, dst
        return first_line.finding_pair(src, dst, self._finding_hosts)

    async def _flush(self) -> None:
        if not self._buffer or self.investigation_id is None:
            return
        batch, self._buffer = self._buffer, []
        written = False
        try:
            async with self._maker() as db:
                await inv_svc.append_events(db, self.investigation_id, batch)
                written = True
                if (
                    self._rule_name
                    or self._src_ip
                    or self._dest_ip
                    or self._community_id
                    or self._host_name
                    or self._detection_kind
                ):
                    await inv_svc.set_alert_fields(
                        db,
                        self.investigation_id,
                        rule_name=self._rule_name,
                        src_ip=self._src_ip,
                        dest_ip=self._dest_ip,
                        community_id=self._community_id,
                        host_name=self._host_name,
                        kind=self._detection_kind,
                    )
        except Exception:
            _LOGGER.exception("investigation recorder flush failed")
        except BaseException:
            # A cancel before the events landed. They go back to the buffer, so
            # the shielded finish() writes them. A cancel during the flush of
            # the triage_report lost that event (review 3, R16a).
            if not written:
                self._buffer[:0] = batch
            raise

    async def finish(self, status: str) -> None:
        """Finalize the row once, with the status of the first call.

        The finalize runs in its own task, and each call awaits it through
        :func:`asyncio.shield`. A cancel that arrives during the finalize of a
        completed run therefore does not stop the commit, and a later call
        with another status awaits the same commit. Before, the first call set
        ``_finished`` before the commit, a cancel stopped that commit, and each
        later call returned at once: the row stayed ``running`` until the
        reaper wrote ``error`` (review 3, R16a).
        """
        if self.investigation_id is None:
            return
        if self._finalizing is None:
            self._finished = True
            self.finishing = status
            self._finalizing = asyncio.ensure_future(self._finalize(status))
        await asyncio.shield(self._finalizing)

    async def _finalize(self, status: str) -> None:
        """Write the buffer and the final row. Runs once, in the task of :meth:`finish`."""
        if self.investigation_id is None:
            return
        await self._flush()
        report = self._report or {}
        # A stream that finishes without a triage_report is always an error,
        # even if the route calls finish("complete").
        final_status = status
        if status == "complete" and not report:
            final_status = "error"
        # After the check above: the mark on an empty report made an
        # investigation with no report read as complete.
        if report and (grid_reads := self._meter.grid_reads()) is not None:
            report = {**report, "grid_reads": grid_reads}
        try:
            async with self._maker() as db:
                await inv_svc.finalize(
                    db,
                    self.investigation_id,
                    status=final_status,
                    verdict=report.get("verdict"),
                    confidence=report.get("confidence"),
                    rationale=_first_rationale(report) if report else None,
                    summary=report.get("summary"),
                    report=report or None,
                    counters=self._meter.finish(),
                )
        except Exception:
            _LOGGER.exception("investigation recorder finalize failed")
