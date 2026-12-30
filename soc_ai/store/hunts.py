"""Persistence service for threat hunts (Hunt Console).

A hunt row is created when a chat-driven hunt starts; events append as the
agent's trace streams; :func:`finalize` lands the narrative + the HuntReport.
Mirrors :mod:`soc_ai.store.investigations` — the hunt is broader (findings +
narrative across hosts/time) but the lifecycle + tee/finalize shape is the same.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import re
from collections.abc import Collection, Iterable, Iterator, Sequence
from contextvars import ContextVar
from datetime import datetime, timedelta
from typing import Any, NamedTuple

from sqlalchemy import and_, case, func, not_, or_, select
from sqlalchemy import delete as sa_delete
from sqlalchemy import update as sa_update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from ulid import ULID

from soc_ai.hunting.findings import (
    finding_is_subject,
    is_run_failure_finding,
    threat_finding_count,
)
from soc_ai.hunting.outcome import FindingVerdicts, degraded_reason, public_outcome
from soc_ai.run_meter import RunCounters, apply_counters
from soc_ai.secret_scrub import (
    MODEL_TEXT_EVENT_KINDS,
    scrub_optional,
    scrub_secrets,
    scrub_value,
)
from soc_ai.store import chat_memory, notification_states
from soc_ai.store import investigations as inv_svc
from soc_ai.store.archive import ArchivedMode, archived_cond
from soc_ai.store.auth import utcnow
from soc_ai.store.models import (
    Hunt,
    HuntAnswer,
    HuntEvent,
    HuntSpecState,
    Investigation,
    Lead,
)

STATUS_RUNNING = "running"
STATUS_COMPLETE = "complete"
# The hunt landed its report and its subject findings are under
# investigation (migration 0063). The hunt has not ended.
STATUS_INVESTIGATING = "investigating"
# The actor of the hunts that the catalog sweep records (soc_ai.hunting.sweep.SWEEP_ACTOR).
CATALOG_ACTOR = "hunt-catalog"
# The statuses of a hunt that has not ended.
OPEN_STATUSES: tuple[str, ...] = (STATUS_RUNNING, STATUS_INVESTIGATING)
# The status words of the filter of ``GET /hunts``. The route drops another
# word, and the chat list refuses it (soc_ai.webui.chat_actions.views).
LIST_STATUSES: tuple[str, ...] = (
    STATUS_RUNNING,
    STATUS_INVESTIGATING,
    STATUS_COMPLETE,
    "error",
    "cancelled",
    "interrupted",
)

# The statuses of an investigation that stands for its finding with no read of
# its report. A failed one stands too when a person set its verdict: the shared
# rule is :func:`inv_svc.stands_sql`, and :func:`takes_the_finding` follows it.
STANDING_STATUSES: tuple[str, ...] = ("running", "complete")


def holds_verdict(status: str | None, verdict: str | None, is_fallback: bool | None) -> bool:
    """Whether an investigation that ended holds a verdict on its finding.

    A failed one can hold a verdict: an analyst set it, or it failed after its
    report. The placeholder verdict of a pipeline error is no verdict.
    """
    return status != STATUS_RUNNING and is_fallback is not True and bool(verdict)


def can_stand_sql() -> Any:
    """The SQL for an investigation that can stand for its finding.

    One in progress, one that is complete, or a failed one that holds a
    verdict (:func:`holds_verdict`). The newest of them stands, but for one
    case (:func:`takes_the_finding`). A failed one with no verdict replaces no
    earlier one.
    """
    return or_(
        Investigation.status.in_(STANDING_STATUSES),
        and_(func.coalesce(Investigation.verdict, "") != "", Investigation.is_fallback.isnot(True)),
    )


def takes_the_finding(status: str | None, by_person: bool, standing_by_person: bool) -> bool:
    """Whether a newer investigation that can stand takes the place of the one before it.

    A failed one that holds a verdict of the model takes the place of an
    earlier verdict of the model (HHC-20). It never takes the place of a
    verdict that a person set: the shared rule keeps that one
    (:func:`inv_svc.superseded_sql`), and the hunt page must name the same
    investigation. ``by_person`` and ``standing_by_person`` tell whether a
    person set the verdict of the newer one and of the one before it.
    """
    return status in STANDING_STATUSES or by_person or not standing_by_person


# The state of one subject finding on the hunt (``finding_investigations``).
LINK_QUEUED = "queued"
LINK_INVESTIGATING = "investigating"
LINK_ENDED = "ended"
LINK_OVER_CAP = "over_cap"
LINK_FAILED = "failed"
LINK_CANCELLED = "cancelled"
# The finding restates a campaign that the hunt read, and it has no
# investigation of its own (soc_ai.hunting.campaign_hold). The entry names the
# campaign. It is settled: no investigation is due.
LINK_CAMPAIGN = "campaign"
# The states that count as an ended investigation. A failed one ended too.
LINK_ENDED_STATES: frozenset[str] = frozenset(
    {LINK_ENDED, LINK_FAILED, LINK_CANCELLED, LINK_CAMPAIGN}
)
# Who put the investigation on the finding: the hunt opened it, the hunt
# reused an investigation of the same subject, or an analyst opened it.
ORIGIN_OPENED = "opened"
ORIGIN_REUSED = "reused"
ORIGIN_MANUAL = "manual"

_WS_RE = re.compile(r"\s+")


async def latest_scheduled_runs(db: AsyncSession, objectives: list[str]) -> dict[str, str]:
    """The newest scheduled hunt for each objective, as objective to hunt id. One query.

    The schedule row stores when it last ran and not what it started, so the
    run is the newest ``scheduled`` hunt with the same objective hash.
    """
    hashes = {_objective_hash(o): o for o in objectives}
    if not hashes:
        return {}
    rows = await db.execute(
        select(Hunt.id, Hunt.objective_hash)
        .where(Hunt.kind == "scheduled", Hunt.objective_hash.in_(list(hashes)))
        .order_by(Hunt.created_at.desc(), Hunt.id.desc())
    )
    out: dict[str, str] = {}
    for hunt_id, digest in rows.all():
        objective = hashes.get(str(digest))
        if objective is not None and objective not in out:
            out[objective] = str(hunt_id)
    return out


def _objective_hash(objective: str) -> str:
    """Stable content hash of the NORMALIZED objective.

    Normalization = lowercase + collapse all whitespace runs to a single space +
    strip. So two re-runs whose objective text differs only in case or spacing
    ("Hunt for beaconing" vs "hunt   for  beaconing\n") share a hash and link as
    the same objective; a genuinely different objective does not. SHA-256 hex,
    truncated to 32 chars — plenty of collision resistance for one deployment's
    hunt history, and fits the indexed ``String(64)`` column.
    """
    normalized = _WS_RE.sub(" ", objective.strip().lower())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:32]


# The campaign of the hunt that the caller starts. The console manager sets
# it around the start of one hunt (soc_ai.webui.hunt_console_manager), and
# :func:`create` writes it on the row. The hunt row names its campaign from
# its first commit, so the limit of one campaign hunt in 24 hours reads it at
# once. The value lives for the start only: the task that runs the hunt does
# not see it.
_START_CAMPAIGN: ContextVar[int | None] = ContextVar("hunt_start_campaign", default=None)


@contextlib.contextmanager
def campaign_of_start(campaign_id: int | None) -> Iterator[None]:
    """The campaign that :func:`create` writes on the hunt that starts in this block."""
    token = _START_CAMPAIGN.set(campaign_id)
    try:
        yield
    finally:
        _START_CAMPAIGN.reset(token)


async def create(
    db: AsyncSession,
    *,
    objective: str,
    started_by: str,
    kind: str = "chat",
    is_synth_eval: bool = False,
    starter: str = "analyst",
    lead_id: int | None = None,
    campaign_id: int | None = None,
) -> Hunt:
    """Create the hunt row.

    ``starter`` names the class that started it: analyst, schedule, lead or
    campaign. ``lead_id`` links a lead-started hunt to its lead.
    ``campaign_id`` names the campaign that the hunt is for.

    ``is_synth_eval`` marks a synthetic-evaluation run (the hunt could see
    planted synth scenarios) — set only from an explicit eval context by the
    hunt recorder, never from a request body. Such a hunt never takes a
    campaign id: it describes nothing real."""
    if campaign_id is None:
        campaign_id = _START_CAMPAIGN.get()
    if is_synth_eval:
        campaign_id = None
    hunt = Hunt(
        id=str(ULID()),
        objective=objective,
        objective_hash=_objective_hash(objective),
        started_by=started_by,
        kind=kind[:16],
        is_synth_eval=is_synth_eval,
        starter=starter[:16],
        lead_id=lead_id,
        campaign_id=campaign_id,
    )
    db.add(hunt)
    await db.commit()
    await db.refresh(hunt)
    return hunt


async def previous_completed_run(
    db: AsyncSession,
    *,
    objective_hash: str | None,
    before_created_at: datetime,
    exclude_id: str,
) -> Hunt | None:
    """The most recent COMPLETE hunt with the same objective_hash, before this one.

    Powers the "vs last run" diff: given the current hunt's ``objective_hash`` and
    ``created_at``, find the prior COMPLETE run of the SAME objective to diff
    against. Excludes ``exclude_id`` (the current hunt) so a self-match can't
    happen, and requires ``created_at`` strictly earlier so only an EARLIER run is
    the baseline. Returns ``None`` when there is no prior run (first run of an
    objective, or a legacy row with a NULL hash — the diff is then omitted).
    """
    if not objective_hash:
        return None
    q = (
        select(Hunt)
        .where(
            Hunt.objective_hash == objective_hash,
            Hunt.status == STATUS_COMPLETE,
            Hunt.id != exclude_id,
            Hunt.created_at < before_created_at,
        )
        .order_by(Hunt.created_at.desc(), Hunt.id.desc())
        .limit(1)
    )
    return (await db.scalars(q)).first()


async def earlier_runs(
    db: AsyncSession,
    *,
    objective: str,
    before: datetime,
    window_days: int = 7,
    limit: int = 3,
) -> list[Hunt]:
    """The earlier runs of an objective that a new run reads, newest first.

    A scheduled hunt reads what its last runs concluded
    (:mod:`soc_ai.hunting.earlier`). The objective matches by its normalized
    hash. The answer is the newest eligible run of any age, so a weekly
    schedule still reads its last run, then up to ``limit - 1`` older
    eligible runs from the ``window_days`` before ``before``. ``before`` is
    strict, so a run never reads itself.

    A run is eligible when it is ``complete`` or ``investigating``. Four runs
    are not eligible, each for its reason:

    - A synth-eval run. Its tools could see planted scenarios, so it
      describes nothing real.
    - A partial or degraded run, by the ``partial`` and ``degraded`` keys of
      its ``done`` event. The owner's re-hunt rule says a partial run poisons
      a later run (``routes_hunts``, the re-hunt route). A run whose report
      carries the degraded mark is held back for the same reason: its model
      returned no reasoning trace (:func:`soc_ai.hunting.outcome.degraded_reason`).
    - A run whose findings are all failed queries. It read nothing, so it
      concluded nothing (the rule of ``routes_hunts._did_not_run``).
    - An error, cancelled or interrupted run, by the status.

    A row older than 2026-10-01 has no ``partial`` key on its ``done`` event
    and reads as a full run. :func:`previous_completed_run` and the "vs last
    run" diff do not change.
    """
    candidates = list(
        (
            await db.scalars(
                select(Hunt)
                .where(
                    Hunt.objective_hash == _objective_hash(objective),
                    Hunt.status.in_((STATUS_COMPLETE, STATUS_INVESTIGATING)),
                    Hunt.is_synth_eval.is_(False),
                    Hunt.created_at < before,
                )
                .order_by(Hunt.created_at.desc(), Hunt.id.desc())
                .limit(12)
            )
        ).all()
    )
    if not candidates:
        return []
    done = await db.execute(
        select(HuntEvent.hunt_id, HuntEvent.payload).where(
            HuntEvent.kind == "done", HuntEvent.hunt_id.in_([h.id for h in candidates])
        )
    )
    held_back = {
        str(hunt_id)
        for hunt_id, payload in done.all()
        if isinstance(payload, dict) and (payload.get("partial") or payload.get("degraded"))
    }
    eligible: list[Hunt] = []
    for hunt in candidates:
        if hunt.id in held_back:
            continue
        report = hunt.report if isinstance(hunt.report, dict) else {}
        if degraded_reason(report) is not None:
            continue
        raw = report.get("findings")
        findings = [f for f in raw if isinstance(f, dict)] if isinstance(raw, list) else []
        if findings and all(is_run_failure_finding(f) for f in findings):
            continue
        eligible.append(hunt)
    if not eligible or limit < 1:
        return []
    floor = before - timedelta(days=window_days)
    older = [h for h in eligible[1:] if h.created_at is not None and h.created_at >= floor]
    return [eligible[0], *older[: limit - 1]]


async def other_hunts_in_window(
    db: AsyncSession,
    *,
    objective: str,
    since: datetime,
    before: datetime,
    limit: int = 20,
) -> list[Hunt]:
    """The agent hunts of a window that are not runs of ``objective``, newest first.

    A scheduled hunt reads what the other hunts of its window found
    (:mod:`soc_ai.hunting.earlier`): the lead hunts, the campaign hunts and
    the analyst hunts. The runs of its own objective reach it through
    :func:`earlier_runs`. A hunt
    counts when it started in the window and it holds a report: ``complete``
    or ``investigating``. A catalog run and a run of the synthetic evaluation
    do not count. The first is one query with no model, and its matches reach
    the hunt as observations and leads. The second describes nothing real.
    """
    rows = await db.scalars(
        select(Hunt)
        .where(
            Hunt.created_at >= since,
            Hunt.created_at < before,
            Hunt.status.in_((STATUS_COMPLETE, STATUS_INVESTIGATING)),
            Hunt.is_synth_eval.is_(False),
            Hunt.kind != "triggered",
            func.coalesce(Hunt.objective_hash, "") != _objective_hash(objective),
        )
        .order_by(Hunt.created_at.desc(), Hunt.id.desc())
        .limit(max(1, limit))
    )
    return list(rows.all())


# How many of the newest agent hunts the reasoning check reads.
REASONING_LOOKBACK_HUNTS = 10


async def recent_reasoning_seen(db: AsyncSession, *, limit: int = REASONING_LOOKBACK_HUNTS) -> bool:
    """Whether one of the newest ``limit`` agent hunts carried a reasoning trace.

    The runner asks before it marks a hunt with no reasoning trace as
    degraded (:func:`soc_ai.api.hunt_runner._reasoning_expected`). A
    deployment on a model that does not reason holds no trace on any hunt, so
    the answer is no and no hunt takes the mark. A catalog run and a run of
    the synthetic evaluation are not read: the first calls no model, and the
    second is no record of this deployment's hunts.

    The hunt that asks is among the newest hunts. It holds no trace, so it
    cannot answer for itself.
    """
    recent = list(
        (
            await db.scalars(
                select(Hunt.id)
                .where(Hunt.kind != "triggered", Hunt.is_synth_eval.is_(False))
                .order_by(Hunt.created_at.desc(), Hunt.id.desc())
                .limit(max(1, limit))
            )
        ).all()
    )
    if not recent:
        return False
    found = await db.scalar(
        select(HuntEvent.id)
        .where(
            HuntEvent.hunt_id.in_(recent),
            HuntEvent.kind == "model_response",
            func.coalesce(HuntEvent.payload["reasoning_trace"].as_string(), "") != "",
        )
        .limit(1)
    )
    return found is not None


def _event_row(hunt_id: str, sequence: int, kind: str, payload: Any) -> HuntEvent:
    return HuntEvent(
        hunt_id=hunt_id,
        sequence=sequence,
        kind=kind[:40],
        payload=scrub_value(payload or {}) if kind in MODEL_TEXT_EVENT_KINDS else payload or {},
    )


async def append_events(db: AsyncSession, hunt_id: str, events: list[dict[str, Any]]) -> None:
    """Store the events of a stream at the sequences that the stream gave them. Commits.

    The stream of a hunt numbers its own events, and the recorder writes
    through here. The unique index on (hunt_id, sequence) of migration 0079
    refuses a batch when another writer took one of its numbers first. Each
    event of the batch then goes to the next free sequence through
    :func:`add_event`, in the order of the batch, so no event is lost. The
    shape of :func:`soc_ai.store.investigations.append_events`.
    """
    rows = [
        _event_row(hunt_id, int(ev.get("sequence", 0)), str(ev.get("kind", "")), ev.get("payload"))
        for ev in events
    ]
    if rows:
        # The pending writes of the caller flush outside the savepoint, so
        # an error of theirs is not read as a taken sequence.
        await db.flush()
        try:
            async with db.begin_nested():
                db.add_all(rows)
        except IntegrityError:
            for ev in events:
                await add_event(db, hunt_id, str(ev.get("kind", "")), ev.get("payload"))
    await db.commit()


# How many times :func:`add_event` tries a sequence. A writer loses at most once
# for each writer beside it on the same hunt. No path of the console runs eight
# writers on the chat of one hunt at once.
ADD_EVENT_ATTEMPTS = 8


async def _top_sequence(db: AsyncSession, hunt_id: str) -> int:
    """The highest stored sequence of the hunt, or 0 when it has no event."""
    top = await db.scalar(select(func.max(HuntEvent.sequence)).where(HuntEvent.hunt_id == hunt_id))
    return int(top or 0)


async def _sequence_taken(db: AsyncSession, hunt_id: str, sequence: int) -> bool:
    found = await db.scalar(
        select(HuntEvent.id)
        .where(HuntEvent.hunt_id == hunt_id, HuntEvent.sequence == sequence)
        .limit(1)
    )
    return found is not None


async def add_event(db: AsyncSession, hunt_id: str, kind: str, payload: Any) -> HuntEvent:
    """Store one event of a hunt at the next free sequence. Returns the stored row.

    The one owner of "the next sequence" of a hunt event with no number of its
    own: each message of the chat of a hunt comes through here. The caller
    commits. The design of :func:`soc_ai.store.investigations.add_event`
    (review 2026-12-12, finding 9).

    The read of the top sequence and the insert are two statements, so two
    writers on one hunt can read the same top. The unique index on
    (hunt_id, sequence) of migration 0079 refuses the second insert. The
    writer that lost reads the top again and takes the next sequence. The
    insert runs in a SAVEPOINT, so a refused insert takes back that insert
    alone and keeps the pending writes of the caller. The pending writes
    flush before the SAVEPOINT, so an error of theirs is not read as a taken
    sequence.

    PostgreSQL in READ COMMITTED: while the winner has not committed, the
    insert of the loser waits on the index entry of the winner. A commit of
    the winner gives the loser a unique violation. After ROLLBACK TO
    SAVEPOINT the next read is a new statement with a new snapshot, so it
    sees the event of the winner. A rollback of the winner frees the entry,
    and the insert of the loser then succeeds.

    SQLite: one connection holds the write lock at a time. The insert of the
    loser waits for the lock (busy_timeout), takes a snapshot of the latest
    commit and fails on the index. Its transaction keeps the write lock, so
    its next read is final and the retry succeeds.

    Each refused attempt means that another writer stored an event, so the
    loop makes progress, and :data:`ADD_EVENT_ATTEMPTS` bounds it. An
    integrity error with no event at the chosen sequence is no lost race,
    for example a hunt that does not exist. It is raised at once.
    """
    await db.flush()
    attempt = 1
    while True:
        sequence = await _top_sequence(db, hunt_id) + 1
        row = _event_row(hunt_id, sequence, kind, payload)
        try:
            async with db.begin_nested():
                db.add(row)
        except IntegrityError:
            if attempt >= ADD_EVENT_ATTEMPTS or not await _sequence_taken(db, hunt_id, sequence):
                raise
            attempt += 1
        else:
            return row


async def finalize(
    db: AsyncSession,
    hunt_id: str,
    *,
    status: str,
    narrative: str | None = None,
    report: dict[str, Any] | None = None,
    counters: RunCounters | None = None,
    finding_plan: dict[str, dict[str, Any]] | None = None,
) -> None:
    """Land the hunt's report and its status.

    ``finding_plan`` is the per-finding plan of a hunt that goes on to
    investigate its subject findings (status ``investigating``): one entry per
    subject, keyed by the ordinal as a string. ``findings_total`` is its size.
    """
    hunt = await db.get(Hunt, hunt_id)
    if hunt is None:
        return
    hunt.status = status
    if finding_plan is not None:
        hunt.finding_investigations = finding_plan
        hunt.findings_total = len(finding_plan)
        hunt.findings_investigated = _ended_count(finding_plan)
    # What the run cost and its budget class (migration 0058).
    apply_counters(hunt, counters)
    # Credential values never reach the store: the narrative and the findings
    # are model-written text that every console user reads.
    if narrative is not None:
        hunt.narrative = scrub_optional(narrative)
    if report is not None:
        report = scrub_value(report)
        hunt.report = report
        # Denormalize the finding count so the /notifications bell never
        # deserializes the report blob to answer "N findings" (migration 0028).
        findings = report.get("findings")
        hunt.findings_count = len(findings) if isinstance(findings, list) else 0
        hunt.threat_findings_count = threat_finding_count(findings)
    hunt.finished_at = utcnow()
    await db.commit()


# ── The investigations of the subject findings (migration 0063) ────────────


class FindingLink(NamedTuple):
    """One subject finding's entry on the hunt row.

    ``restates`` names the earlier finding this one repeats, when the hunt
    linked it to that finding's investigation and started no new one:
    ``{"hunt_id", "ordinal", "title"}``
    (:func:`soc_ai.hunting.finding_match.restates`).

    ``campaign_id`` names the campaign that holds the finding, with the state
    :data:`LINK_CAMPAIGN`.
    """

    ordinal: int
    state: str
    investigation_id: str | None = None
    origin: str | None = None
    reason: str | None = None
    restates: dict[str, Any] | None = None
    campaign_id: int | None = None

    @property
    def held(self) -> bool:
        """A campaign holds the finding, and no investigation of its own replaced the entry."""
        return self.state == LINK_CAMPAIGN and self.campaign_id is not None


def _ended_count(plan: dict[str, Any]) -> int:
    return sum(
        1
        for entry in plan.values()
        if isinstance(entry, dict) and entry.get("state") in LINK_ENDED_STATES
    )


def _link_ended(link: FindingLink, run_status: str | None) -> bool:
    """Whether the investigation of one finding has ended.

    The entry state says so, or the run the entry names says so. The analyst's
    run of a finding (the promote route) is linked as investigating, and no
    task moves that entry to ended. The run's own status is the fact, so a
    re-run that ended counts as investigated. ``run_status`` is None when the
    entry names no run, or a run the store no longer holds.
    """
    if link.state in LINK_ENDED_STATES:
        return True
    return link.state == LINK_INVESTIGATING and run_status not in (None, "running")


def finding_links(hunt: Any) -> dict[int, FindingLink]:
    """The per-finding entries of a hunt, keyed by ordinal. Empty on an older row."""
    return finding_links_from(getattr(hunt, "finding_investigations", None))


def finding_links_from(raw: Any) -> dict[int, FindingLink]:
    """The per-finding entries of a stored ``finding_investigations`` value.

    The column is stored JSON and is not schema-enforced, so an entry with a
    key that is not an ordinal, or a value that is not a dict, is dropped.
    """
    if not isinstance(raw, dict):
        return {}
    out: dict[int, FindingLink] = {}
    for key, entry in raw.items():
        try:
            ordinal = int(key)
        except (TypeError, ValueError):
            continue
        if not isinstance(entry, dict) or ordinal < 0:
            continue
        inv_id = entry.get("investigation_id")
        out[ordinal] = FindingLink(
            ordinal=ordinal,
            state=str(entry.get("state") or LINK_QUEUED),
            investigation_id=str(inv_id) if inv_id else None,
            origin=str(entry["origin"]) if entry.get("origin") else None,
            reason=str(entry["reason"]) if entry.get("reason") else None,
            restates=_restates_of(entry.get("restates")),
            campaign_id=_campaign_of(entry.get("campaign_id")),
        )
    return out


def _campaign_of(raw: Any) -> int | None:
    """The stored campaign id of one entry, or None for any other shape."""
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        return None
    return raw


def restated_group(link: FindingLink) -> tuple[str, int]:
    """The earlier finding a restating link names, as ``(hunt id, ordinal)``."""
    restates = link.restates or {}
    return str(restates.get("hunt_id") or ""), int(restates.get("ordinal") or 0)


def _restates_of(raw: Any) -> dict[str, Any] | None:
    """The stored ``restates`` value of one entry, or None for any other shape."""
    if not isinstance(raw, dict) or not raw.get("hunt_id"):
        return None
    ordinal = raw.get("ordinal")
    if isinstance(ordinal, bool) or not isinstance(ordinal, int) or ordinal < 0:
        return None
    return {
        "hunt_id": str(raw["hunt_id"]),
        "ordinal": ordinal,
        "title": str(raw.get("title") or ""),
    }


def plan_entry(
    state: str,
    *,
    investigation_id: str | None = None,
    origin: str | None = None,
    reason: str | None = None,
    restates: dict[str, Any] | None = None,
    campaign_id: int | None = None,
) -> dict[str, Any]:
    """One entry of ``finding_investigations``, as the column stores it."""
    entry: dict[str, Any] = {"state": state}
    if investigation_id:
        entry["investigation_id"] = investigation_id
    if origin:
        entry["origin"] = origin
    if reason:
        entry["reason"] = reason
    if restates:
        entry["restates"] = restates
    if campaign_id is not None:
        entry["campaign_id"] = int(campaign_id)
    return entry


async def set_finding_link(
    db: AsyncSession,
    hunt_id: str,
    ordinal: int,
    state: str,
    *,
    investigation_id: str | None = None,
    origin: str | None = None,
    reason: str | None = None,
    restates: dict[str, Any] | None = None,
    campaign_id: int | None = None,
) -> Hunt | None:
    """Write one finding's entry and recount the ended investigations.

    The dict is written back whole. The JSON column does not track an
    in-place change, and an entry the session did not see is lost.
    """
    hunt = await db.get(Hunt, hunt_id)
    if hunt is None:
        return None
    plan = dict(hunt.finding_investigations or {})
    plan[str(ordinal)] = plan_entry(
        state,
        investigation_id=investigation_id,
        origin=origin,
        reason=reason,
        restates=restates,
        campaign_id=campaign_id,
    )
    hunt.finding_investigations = plan
    hunt.findings_investigated = _ended_count(plan)
    await db.commit()
    return hunt


async def complete_investigating(db: AsyncSession, hunt_id: str) -> Hunt | None:
    """End the investigation phase: the hunt is complete.

    ``finished_at`` moves to now, because the hunt ends when its last
    investigation ends. A hunt in any other status is left alone, so a second
    call changes nothing.
    """
    hunt = await db.get(Hunt, hunt_id)
    if hunt is None or hunt.status != STATUS_INVESTIGATING:
        return hunt
    plan = dict(hunt.finding_investigations or {})
    hunt.findings_investigated = _ended_count(plan)
    hunt.status = STATUS_COMPLETE
    hunt.finished_at = utcnow()
    await db.commit()
    return hunt


async def reap_investigating(db: AsyncSession) -> int:
    """Complete every hunt a restart left ``investigating``. Returns the count.

    The process that ran the investigations is gone. Its investigations were
    reaped as ``interrupted``, so an entry that names one has ended and reads
    as failed. An entry that never started an investigation is failed too.
    The report stands, so the hunt is complete.
    """
    rows = list((await db.scalars(select(Hunt).where(Hunt.status == STATUS_INVESTIGATING))).all())
    now = utcnow()
    for hunt in rows:
        plan: dict[str, Any] = {}
        for key, stored in (hunt.finding_investigations or {}).items():
            if not isinstance(stored, dict):
                continue
            state = stored.get("state")
            if state == LINK_QUEUED:
                plan[str(key)] = {**stored, "state": LINK_FAILED, "reason": "restart"}
            elif state == LINK_INVESTIGATING:
                plan[str(key)] = {**stored, "state": LINK_ENDED}
            else:
                plan[str(key)] = stored
        hunt.finding_investigations = plan
        hunt.findings_investigated = _ended_count(plan)
        hunt.status = STATUS_COMPLETE
        hunt.finished_at = now
    if rows:
        await db.commit()
    return len(rows)


def subject_links(links: dict[int, FindingLink], findings: Any) -> dict[int, FindingLink]:
    """The entries of the findings that are subjects by the current rule.

    An older row can hold an entry on a finding the rule no longer
    investigates: the observation that reused the investigation of a threat
    on the same hosts. That entry borrows a verdict the finding never had, so
    it is dropped. With no readable report every entry stays.
    """
    if not isinstance(findings, list):
        return links
    return {
        ordinal: link
        for ordinal, link in links.items()
        if ordinal < len(findings) and finding_is_subject(findings[ordinal])
    }


def counted_findings(findings: Any) -> int:
    """The findings of a report that count as findings. A failed-query record
    is the trace of a run that did not happen, so it is not one."""
    if not isinstance(findings, list):
        return 0
    return sum(1 for f in findings if isinstance(f, dict) and not is_run_failure_finding(f))


class StandingRun(NamedTuple):
    """The investigation that stands for one finding."""

    id: str
    status: str
    verdict: str | None
    is_fallback: bool


async def standing_runs(
    db: AsyncSession, groups: Collection[tuple[str, int]]
) -> dict[tuple[str, int], StandingRun]:
    """The run that stands for each finding, by ``(hunt id, finding ordinal)``.

    The outcome of a hunt and the finding card of the hunt page both read it,
    so the two agree after a failed Re-run.

    The newest run that can stand (:func:`can_stand_sql`): a run that failed
    with no verdict replaces no earlier run, and one that holds a verdict of
    the model replaces no verdict of a person (:func:`takes_the_finding`). A
    group whose every run failed with no verdict is left out.
    """
    out: dict[tuple[str, int], StandingRun] = {}
    by_person: set[tuple[str, int]] = set()
    hunt_ids = sorted({hunt_id for hunt_id, _ordinal in groups})
    for start in range(0, len(hunt_ids), 500):
        rows = await db.execute(
            select(
                Investigation.hunt_id,
                Investigation.finding_ordinal,
                Investigation.id,
                Investigation.status,
                Investigation.verdict,
                Investigation.is_fallback,
                inv_svc.analyst_verdict_sql(),
            )
            .where(
                Investigation.hunt_id.in_(hunt_ids[start : start + 500]),
                can_stand_sql(),
                inv_svc.finding_group_sql(),
                inv_svc.not_backtest(),
            )
            .order_by(Investigation.created_at, Investigation.id)
        )
        # The oldest row comes first, so the last one that takes the place stays.
        for hunt_id, ordinal, run_id, status, verdict, fallback, person in rows.all():
            group = (str(hunt_id), int(ordinal))
            if group in groups and takes_the_finding(status, person, group in by_person):
                (by_person.add if person else by_person.discard)(group)
                out[group] = StandingRun(str(run_id), str(status), verdict, bool(fallback))
    return out


async def linked_runs(db: AsyncSession, inv_ids: Iterable[str]) -> dict[str, StandingRun]:
    """The run that answers for each investigation that a finding names, by the named id.

    A failed one gives its place to the one that stands for its finding
    (:func:`standing_runs`). An id with no row is left out. The outcome of a
    hunt and the lead of that hunt both read it, so they count one verdict.
    """
    wanted = sorted(set(inv_ids))
    runs: dict[str, StandingRun] = {}
    failed: dict[str, tuple[str, int]] = {}
    for start in range(0, len(wanted), 500):
        found = await db.execute(
            select(
                Investigation.id,
                Investigation.status,
                Investigation.verdict,
                Investigation.is_fallback,
                Investigation.hunt_id,
                Investigation.finding_ordinal,
            ).where(Investigation.id.in_(wanted[start : start + 500]))
        )
        for inv_id, status, verdict, fallback, of_hunt, ordinal in found.all():
            runs[str(inv_id)] = StandingRun(str(inv_id), str(status or ""), verdict, bool(fallback))
            if status not in STANDING_STATUSES and of_hunt and ordinal is not None:
                failed[str(inv_id)] = (str(of_hunt), int(ordinal))
    if failed:
        standing = await standing_runs(db, set(failed.values()))
        for inv_id, group in failed.items():
            if (stands := standing.get(group)) is not None:
                runs[inv_id] = stands
    return runs


async def finding_verdicts(db: AsyncSession, hunt_ids: Sequence[str]) -> dict[str, FindingVerdicts]:
    """The verdict summary of each hunt's subject findings. One query per table.

    A hunt with no subject finding is left out. The verdicts are read live from
    the investigations, so an analyst's override of a verdict moves the
    hunt's outcome with it. When the investigation that the hunt names failed,
    the one that stands answers (:func:`standing_runs`). A failed Re-run with
    no verdict then changes no outcome.

    The report is read too. An entry on a finding that is not a subject by the
    current rule is dropped (:func:`subject_links`), and ``findings`` counts
    every finding of the report. So a row an older rule wrote reads correctly
    with no migration.

    ``investigated`` is counted here too, from the entries and the runs they
    name (:func:`_link_ended`). The stored ``findings_investigated`` counts
    the entry states only, and the entry of a re-run stays investigating
    after its run ends.
    """
    wanted = [i for i in hunt_ids if i]
    if not wanted:
        return {}
    rows = (
        await db.execute(
            select(
                Hunt.id,
                Hunt.findings_total,
                Hunt.finding_investigations,
                Hunt.report,
            ).where(Hunt.id.in_(wanted), Hunt.findings_total > 0)
        )
    ).all()
    links_by_hunt: dict[str, tuple[int, dict[int, FindingLink], int]] = {}
    threat_counts: dict[str, int] = {}
    for hunt_id, stored_total, raw, report in rows:
        findings = report.get("findings") if isinstance(report, dict) else None
        threat_counts[str(hunt_id)] = threat_finding_count(findings)
        links = finding_links_from(raw)
        kept = subject_links(links, findings)
        total = int(stored_total or 0)
        if len(kept) != len(links):
            total = len(kept)
        links_by_hunt[str(hunt_id)] = (total, kept, counted_findings(findings))
    runs = await linked_runs(
        db,
        {
            link.investigation_id
            for _total, links, _every in links_by_hunt.values()
            for link in links.values()
            if link.investigation_id
        },
    )
    # A finding that restates an earlier finding reads the latest run of that
    # finding, live. Only a true positive answers for it. Any other state
    # leaves the finding with no verdict, so it counts in no outcome.
    live = await inv_svc.latest_finding_runs(
        db,
        [
            restated_group(link)
            for _total, links, _every in links_by_hunt.values()
            for link in links.values()
            if link.restates
        ],
    )
    out: dict[str, FindingVerdicts] = {}
    for hunt_id, (stored, links, every) in links_by_hunt.items():
        # A finding that a campaign holds is no new threat finding of the
        # hunt: the campaign holds its activity, and no verdict is due. It
        # counts apart, so it reads neither as investigated nor as not judged.
        held = sum(1 for link in links.values() if link.held)
        total = stored - held
        if total <= 0 and not held:
            continue
        decided = threats = false_positives = done = 0
        for link in links.values():
            if link.held:
                continue
            run = runs.get(link.investigation_id or "")
            if link.restates:
                latest = live.get(restated_group(link))
                run = (
                    StandingRun("", latest.status, latest.verdict, latest.is_fallback)
                    if latest is not None and latest.answers
                    else None
                )
            done += _link_ended(link, run.status if run is not None else None)
            if run is None:
                continue
            if holds_verdict(run.status, run.verdict, run.is_fallback):
                decided += 1
                threats += run.verdict == "true_positive"
                false_positives += run.verdict == "false_positive"
        out[hunt_id] = FindingVerdicts(
            total=max(0, total),
            investigated=done,
            decided=decided,
            threats=threats,
            findings=every,
            false_positives=false_positives,
            threat_findings=max(0, threat_counts.get(hunt_id, 0) - held),
            held=held,
        )
    return out


async def get_with_events(db: AsyncSession, hunt_id: str) -> tuple[Hunt, list[HuntEvent]] | None:
    hunt = await db.get(Hunt, hunt_id)
    if hunt is None:
        return None
    events = (
        await db.scalars(
            select(HuntEvent)
            .where(HuntEvent.hunt_id == hunt_id)
            .order_by(HuntEvent.sequence, HuntEvent.id)
        )
    ).all()
    return hunt, list(events)


async def list_recent(
    db: AsyncSession,
    *,
    status: str | None = None,
    kind: str | None = None,
    exclude_kinds: Sequence[str] = (),
    limit: int = 100,
    since: datetime | None = None,
    until: datetime | None = None,
    archived: ArchivedMode = "exclude",
) -> list[Hunt]:
    """Return hunts ordered by created_at desc, with optional status/kind filters.

    ``since``/``until`` bound ``created_at`` INCLUSIVELY on both ends
    (``since <= created_at <= until``) — matching the frontend's ``inRange``
    inclusive ``[from, to]`` (lib/timeRange.ts) and the store's inclusive
    lower-bound convention (``created_at >= cutoff``). Bounds must be naive
    UTC, like every stored timestamp (:func:`soc_ai.store.auth.utcnow`).
    Absent bounds keep the original unbounded behavior.

    ``exclude_kinds`` drops rows of those kinds. The hunt list uses it to leave
    out the catalog runs recorded before 1.5.0. It is a SQL clause rather than
    a filter over the page, because dropping rows AFTER a LIMIT is how a
    bounded query comes back short while matching rows sit past the cut.

    ``archived`` keeps the live hunts (``exclude``, the default), the
    archived hunts (``only``) or both (``include``). A SQL clause too, for the
    same reason.
    """
    q = select(Hunt).order_by(Hunt.created_at.desc(), Hunt.id.desc())
    archive_cond = archived_cond(Hunt, archived)
    if archive_cond is not None:
        q = q.where(archive_cond)
    if status is not None:
        q = q.where(Hunt.status == status)
    if kind is not None:
        q = q.where(Hunt.kind == kind)
    if exclude_kinds:
        q = q.where(Hunt.kind.not_in(tuple(exclude_kinds)))
    if since is not None:
        q = q.where(Hunt.created_at >= since)
    if until is not None:
        q = q.where(Hunt.created_at <= until)
    q = q.limit(limit)
    return list((await db.scalars(q)).all())


class WindowTotals(NamedTuple):
    """The counts of one hunt type over a window. The Hunts page header reads them."""

    hunts: int = 0
    findings: int = 0
    threat_findings: int = 0
    running: int = 0


async def window_totals(
    db: AsyncSession,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    archived: ArchivedMode = "exclude",
) -> dict[str, WindowTotals]:
    """The counts of every hunt in a window, per stored ``kind``.

    The window is the one :func:`list_recent` applies, inclusive on both ends,
    and it has no row cap. The list route caps a page at 100 rows, so a header
    that counted the page read "100 hunts" over a window of 140.

    The finding counts come from the denormalized columns, so no report blob is
    read for a stamped row with a threat finding. A row that holds a report and
    no stamped counts (a demo fixture, or a row written outside
    :func:`finalize`) is counted from its report, the way the list row counts
    it.

    ``findings`` counts what the list cells state. A hunt that could not run
    states no count in its cell, because its findings are failed-query
    records. The header read "24 findings" over 24 rows that each read "Could
    not run" (R3-D6). A hunt with no answer ran, and its cell and its page
    state its findings (review 2026-12-05, hunt-f6). So a complete row with no threat
    finding is read from its report, and its outcome decides. A hunt that
    stopped states no count either. ``running`` counts every hunt that has not
    ended, an investigating hunt included (R3-D7).

    ``archived`` reads the archive as the list does (migration 0080). The
    default leaves out an archived hunt, so the header and the type chips
    count the hunts that the list shows.
    """
    window: list[Any] = []
    cond = archived_cond(Hunt, archived)
    if cond is not None:
        window.append(cond)
    if since is not None:
        window.append(Hunt.created_at >= since)
    if until is not None:
        window.append(Hunt.created_at <= until)
    stamped = and_(Hunt.findings_count.is_not(None), Hunt.threat_findings_count.is_not(None))
    # A stamped row whose cell states its count without a report read.
    shown = and_(
        stamped,
        Hunt.threat_findings_count > 0,
        Hunt.status.in_((STATUS_COMPLETE, STATUS_INVESTIGATING)),
    )
    rows = await db.execute(
        select(
            Hunt.kind,
            func.count(Hunt.id),
            func.sum(case((shown, Hunt.findings_count), else_=0)),
            func.sum(case((stamped, Hunt.threat_findings_count), else_=0)),
            func.sum(case((Hunt.status.in_(OPEN_STATUSES), 1), else_=0)),
        )
        .where(*window)
        .group_by(Hunt.kind)
    )
    out: dict[str, WindowTotals] = {
        str(kind): WindowTotals(int(n or 0), int(f or 0), int(t or 0), int(r or 0))
        for kind, n, f, t, r in rows.all()
    }
    quiet = and_(
        stamped,
        Hunt.threat_findings_count == 0,
        Hunt.findings_count > 0,
        Hunt.status == STATUS_COMPLETE,
    )
    to_read = await db.execute(
        select(Hunt.kind, Hunt.status, Hunt.report, Hunt.narrative, stamped).where(
            *window, Hunt.report.is_not(None), or_(not_(stamped), quiet)
        )
    )
    for kind, status, report, narrative, is_stamped in to_read.all():
        findings = report.get("findings") if isinstance(report, dict) else None
        rows_in = findings if isinstance(findings, list) else []
        text = narrative or (report.get("narrative") if isinstance(report, dict) else None)
        stated = report.get("assessment") if isinstance(report, dict) else None
        outcome = public_outcome(str(status or ""), rows_in, str(text or ""), None, stated)
        counted = 0 if outcome in _NO_COUNT_OUTCOMES else len(rows_in)
        base = out.get(str(kind), WindowTotals())
        out[str(kind)] = base._replace(
            findings=base.findings + counted,
            threat_findings=base.threat_findings
            + (0 if is_stamped else threat_finding_count(findings)),
        )
    return out


# The outcomes whose list cell states no finding count (Hunts.tsx
# NO_COUNT_OUTCOMES). Their findings are failed-query records.
_NO_COUNT_OUTCOMES = frozenset({"could_not_run"})


class HuntNotifRow(NamedTuple):
    """The scalar columns the /notifications bell reads from a hunt — never the
    report blob. ``findings_count`` is the denormalized column (migration 0028),
    so the bell shows "N findings" without deserializing ``report``.
    ``is_synth_eval`` rides along because the bell DISPLAYS the row ("Hunt
    finished — N findings: <objective>") — a marked hunt's entry must carry the
    marker out to the wire like every other surface that shows the row."""

    id: str
    objective: str
    status: str
    created_at: datetime
    finished_at: datetime | None
    findings_count: int | None
    threat_findings_count: int | None
    is_synth_eval: bool
    # The storage kind and the actor. The bell names a catalog run
    # "Analytic" and folds the runs of one sweep into one line.
    kind: str = "chat"
    started_by: str = ""
    # The investigation phase counts (migration 0063), for the line of an
    # investigating hunt: "Investigating 2 of 3 findings".
    findings_total: int = 0
    findings_investigated: int = 0


async def list_recent_notifications(
    db: AsyncSession,
    *,
    status: str | None = None,
    statuses: Sequence[str] | None = None,
    limit: int = 100,
    finished_since: datetime | None = None,
    finished_until: datetime | None = None,
    archived: ArchivedMode = "include",
    finished_after: datetime | None = None,
    undismissed_for: str | None = None,
) -> list[HuntNotifRow]:
    """Lightweight hunt rows for the notifications bell — scalar columns only.

    A column-scoped SELECT (not ``list_recent``, which loads full ORM entities
    including the ``report`` JSON) so the app's hottest poll never drags a
    report blob it only wants a finding count from. ``finished_since`` bounds AND
    orders the query on ``finished_at`` — the SAME clock the bell RENDERS ("N
    ago" is finished_at) and the one window definition the investigations sibling
    uses. This half previously bounded ``created_at``, so a hunt CREATED before
    the window but FINISHED inside it (a long-queued backlog hunt) was silently
    dropped. NULL ``finished_at`` (a running row) is excluded by the ``>=`` bound,
    which is correct: this query is only ever the completed half.

    ``finished_until`` keeps the hunts that finished at or before the end of
    the window of the page, and ``archived`` reads the archive (migration
    0080). Both apply in SQL, before the limit.

    ``undismissed_for`` leaves out the hunts whose notification that operator
    dismissed, and ``finished_after`` the ones up to the last Dismiss all. Both
    keep each hunt that the bell can fold with others, because the hidden one
    decides about its fold: a catalog hunt, and for ``undismissed_for`` a hunt
    that can read "Could not run".
    """
    q = select(
        Hunt.id,
        Hunt.objective,
        Hunt.status,
        Hunt.created_at,
        Hunt.finished_at,
        Hunt.findings_count,
        Hunt.threat_findings_count,
        Hunt.is_synth_eval,
        Hunt.kind,
        Hunt.started_by,
        Hunt.findings_total,
        Hunt.findings_investigated,
    )
    if status is not None:
        q = q.where(Hunt.status == status)
    if statuses:
        q = q.where(Hunt.status.in_(tuple(statuses)))
    if finished_until is not None:
        q = q.where(Hunt.finished_at <= finished_until)
    archive_cond = archived_cond(Hunt, archived)
    if archive_cond is not None:
        q = q.where(archive_cond)
    catalog = or_(Hunt.kind == "triggered", Hunt.started_by == CATALOG_ACTOR)
    if finished_after is not None:
        q = q.where(or_(catalog, Hunt.finished_at > finished_after))
    if undismissed_for is not None and finished_since is None:
        q = q.where(~notification_states.dismissed_sql(undismissed_for, "hunt:", Hunt.id))
    elif undismissed_for is not None:
        # Only a stopped hunt, or a hunt whose findings are all failed queries,
        # reads "Could not run". A failed query is no threat finding.
        single = and_(
            ~catalog,
            Hunt.status == STATUS_COMPLETE,
            or_(
                func.coalesce(Hunt.findings_count, -1) == 0,
                func.coalesce(Hunt.threat_findings_count, 0) > 0,
            ),
        )
        gone = notification_states.dismissed_sql(undismissed_for, "hunt-done:", Hunt.id)
        q = q.where(not_(and_(single, gone)))
    if finished_since is not None:
        q = q.where(Hunt.finished_at >= finished_since).order_by(
            Hunt.finished_at.desc(), Hunt.id.desc()
        )
    else:
        q = q.order_by(Hunt.created_at.desc(), Hunt.id.desc())
    q = q.limit(limit)
    return [HuntNotifRow(*row) for row in (await db.execute(q)).all()]


async def recent_run_seconds(db: AsyncSession, *, limit: int = 20) -> list[float]:
    """The wall time of the newest finished agent hunts, in seconds.

    A running hunt page states how long hunts on this grid take. Catalog runs
    are one query each and leave the count out.
    """
    rows = (
        await db.execute(
            select(Hunt.created_at, Hunt.finished_at)
            .where(
                Hunt.status == "complete",
                Hunt.finished_at.is_not(None),
                Hunt.kind != "triggered",
            )
            .order_by(Hunt.finished_at.desc())
            .limit(limit)
        )
    ).all()
    return [
        (finished - created).total_seconds()
        for created, finished in rows
        if created is not None and finished is not None
    ]


class OutcomeInputs(NamedTuple):
    """The parts of a stored report that the outcome of a hunt reads."""

    findings: list[Any]
    narrative: str
    # The stored value of the report field ``assessment``, or None.
    assessment: Any = None


async def outcome_inputs(db: AsyncSession, ids: Sequence[str]) -> dict[str, OutcomeInputs]:
    """The findings, the narrative and the assessment of a few hunts, for the bell's outcome.

    The bell reads the scalar columns first and calls this only for the hunts
    whose outcome the threat count cannot decide: a hunt with no threat can
    be clean, unanswered, suspicious or a failed run, and only the findings,
    the narrative and the assessment tell those apart. Bounded by the bell's
    own row cap.
    """
    wanted = [i for i in ids if i]
    if not wanted:
        return {}
    rows = (
        await db.execute(select(Hunt.id, Hunt.report, Hunt.narrative).where(Hunt.id.in_(wanted)))
    ).all()
    out: dict[str, OutcomeInputs] = {}
    for hunt_id, report, narrative in rows:
        body = report if isinstance(report, dict) else {}
        findings = body.get("findings")
        out[str(hunt_id)] = OutcomeInputs(
            findings if isinstance(findings, list) else [],
            str(narrative or body.get("narrative") or ""),
            body.get("assessment"),
        )
    return out


def _names_account(text: str, account: str) -> bool:
    """True when *text* holds *account* as a whole token, in any case.

    A letter, a digit, an underscore or a hyphen on either side makes a
    longer account: "admin" is not in "netadmin".
    """
    if not account:
        return False
    pattern = rf"(?<![\w-]){re.escape(account)}(?![\w-])"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


# A chunk of a title that can hold an address: "dst:198.51.100.249:4443".
_ADDRESS_CHUNK = re.compile(r"[\w.:-]+")
# A word before an IPv6 address: "dst:2001:db8::1".
_CHUNK_LABEL = re.compile(r"^(?:[A-Za-z_][\w-]*:)+")


def _parsed_address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address that *text* states. An IPv4 address in the mapped form is that address."""
    try:
        found = ipaddress.ip_address(text)
    except ValueError:
        return None
    return (found.ipv4_mapped or found) if isinstance(found, ipaddress.IPv6Address) else found


def _chunk_addresses(chunk: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """The addresses that one chunk states.

    A chunk that is one whole address states that address only, so a part of
    an IPv6 address never reads as another one. Any other chunk can hold a
    word, an address and a port, with a colon between them.
    """
    for form in (chunk, chunk.rstrip(":")):
        if (whole := _parsed_address(form)) is not None:
            return [whole]
    parts = [_CHUNK_LABEL.sub("", chunk).rstrip(":"), *chunk.split(":")]
    return [found for part in parts if (found := _parsed_address(part)) is not None]


def _names_domain(text: str, domain: str) -> bool:
    """True when *text* holds *domain* as a whole domain name, in any case.

    A longer name does not match: "example.net" is not in "a.example.net".
    A name with no dot matches no title, because it can be a plain word.
    """
    name = domain.strip().strip(".")
    if "." not in name:
        return False
    pattern = rf"(?<![\w.-]){re.escape(name)}(?!\.?[\w-])"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def _title_names(title: str, value: str, *, domain: bool = False) -> bool:
    """True when the title of a finding names *value*: an address, an account or a domain.

    An arrow ends a name: "198.51.100.249->10.20.50.41". A title can state an
    indicator with brackets around each dot.
    """
    text = re.sub(r"<?-+>|<-+", " ", title.replace("[.]", ".").replace("[:]", ":"))
    address = _parsed_address(value)
    if address is not None:
        chunks = (c.strip("-").rstrip(".") for c in _ADDRESS_CHUNK.findall(text))
        return any(address in _chunk_addresses(chunk) for chunk in chunks)
    return _names_domain(text, value) if domain else _names_account(text, value)


async def findings_for_entity(
    db: AsyncSession,
    value: str,
    *,
    scan_limit: int = 100,
    aliases: Sequence[str] = (),
    named_in_title: bool = False,
    domain: bool = False,
    hunt_ids: Collection[str] | None = None,
) -> list[dict[str, Any]]:
    """Hunt findings that name an entity in their ``hosts[]`` — for the entity page.

    Findings live inside the ``report`` JSON (``report["findings"][].hosts[]``),
    which is NOT indexed, so this is the one potentially-costly bit of the E3.5
    read-model: it scans the last ``scan_limit`` hunts' reports in Python. BOUND it
    (default 100 hunts) so it stays cheap. A future index / denormalization of
    finding→host is Epoch territory (a `hunt_findings` projection table) — until
    then, the bound is the guardrail.

    Returns light dicts (NOT the whole finding), newest hunt first:
    ``{hunt_id, ordinal, hunt_objective, title, severity, category, ts}`` where ``ts`` is the
    hunt's ``created_at`` (findings have no own timestamp). Only COMPLETE hunts
    carry a report worth scanning; running/errored rows are skipped.

    A finding matches when its ``hosts[]`` holds *value* or one of
    *aliases*, in any case. The entity page passes every key of the
    machine, so one machine reads one set of findings from any of its keys.
    With ``named_in_title`` a finding also matches when its title names
    *value* as a whole token. A user account is in no ``hosts[]``: the model
    names the account in the title (dogfood 2026-10-19, R4-D13). An external
    address is in no ``hosts[]`` either, because the hunt prompt asks for the
    internal hosts (dogfood 2026-12-25, HHC-11). ``domain`` says that *value*
    is a domain, which has the same gap.

    ``hunt_ids`` reads these hunts, at any age, in place of the newest
    ``scan_limit`` ones. The wait of the entity page passes the hunts of the
    investigations that wait: Needs you holds them at any age, and the bound
    dropped the finding of an older hunt.

    Synth-eval hunts (migration 0032) are skipped too — same decision as
    ``investigations.for_entity``, the query that feeds the other half of the
    entity timeline: the page narrates a host's REAL history, and a planted
    scenario's findings describe nothing that happened on the box. The hunts
    stay fully visible (badged) on the Hunts list and detail surfaces.
    """
    if not value:
        return []
    wanted = {k.strip().casefold() for k in (value, *aliases) if k and k.strip()}
    # An archived hunt stays: the archive takes a hunt out of the lists, and
    # the timeline of an entity is its history.
    if hunt_ids is None:
        recent = await list_recent(db, status=STATUS_COMPLETE, limit=scan_limit, archived="include")
    else:
        recent = list((await db.scalars(select(Hunt).where(Hunt.id.in_(sorted(hunt_ids))))).all())
    out: list[dict[str, Any]] = []
    for hunt in recent:
        if hunt.is_synth_eval:
            continue
        report = hunt.report if isinstance(hunt.report, dict) else {}
        findings = report.get("findings")
        if not isinstance(findings, list):
            continue
        for ordinal, f in enumerate(findings):
            if not isinstance(f, dict):
                continue
            hosts = f.get("hosts") or []
            held = isinstance(hosts, list) and any(
                str(h).strip().casefold() in wanted for h in hosts
            )
            if not held and not (
                named_in_title
                and _title_names(str(f.get("title") or ""), value.strip(), domain=domain)
            ):
                continue
            out.append(
                {
                    "hunt_id": hunt.id,
                    "ordinal": ordinal,
                    "hunt_objective": hunt.objective,
                    "title": str(f.get("title") or ""),
                    "severity": str(f.get("severity") or "info"),
                    "category": str(f.get("category") or "threat"),
                    "ts": hunt.created_at,
                }
            )
    return out


async def reap_stale_running(
    db: AsyncSession, *, older_than_minutes: int | None, status: str = "error"
) -> int:
    """Mark orphaned ``running`` hunts terminal. Returns the count.

    ``older_than_minutes=None`` reaps EVERY running row (startup: any row still
    ``running`` was orphaned by the restart); a positive int reaps only rows
    older than that many minutes (periodic sweep). Mirrors the investigation
    reaper: startup uses ``interrupted`` (a clean restart cut the run off, not a
    failure), the periodic sweep uses ``error``.
    """
    q = select(Hunt).where(Hunt.status == STATUS_RUNNING)
    if older_than_minutes is not None:
        cutoff = utcnow() - timedelta(minutes=older_than_minutes)
        q = q.where(Hunt.created_at < cutoff)
    rows = list((await db.scalars(q)).all())
    now = utcnow()
    interrupted = status == "interrupted"
    for hunt in rows:
        hunt.status = status
        hunt.finished_at = now
        if not hunt.narrative:
            hunt.narrative = (
                "A service restart interrupted the hunt before it finished. Hunt again."
                if interrupted
                else "The hunt did not finish. A restart or a timeout stopped it."
            )
    if rows:
        await db.commit()
    return len(rows)


async def delete(db: AsyncSession, hunt_id: str) -> bool:
    """Delete a hunt and its events in one transaction.

    Returns True if the hunt existed (and was removed), False otherwise.

    Neither ``Lead.hunt_id`` nor ``HuntSpecState.hunt_id`` is a foreign key,
    so the rows that name the hunt are released here, in the same transaction.
    A lead left ``hunting`` on a hunt that is gone could never be hunted again:
    the button answered with the dead id, the loop only takes a lead with no
    id, and Promote wanted the hunt it could not find. The lead goes back to
    ``open`` with no hunt, which is where it was before the hunt started, so
    with the auto-hunt loop on, deleting a lead's hunt queues a new one. A
    reopened lead keeps its dismissal as history and only loses the id. A
    fired catalog condition pointing at the deleted hunt read as handled while
    nothing was left for an operator to read; with the id gone the gate fires
    it again on the next sweep, the way it does after a crash.
    """
    hunt = await db.get(Hunt, hunt_id)
    if hunt is None:
        return False
    now = utcnow()
    await db.execute(
        sa_update(Lead)
        .where(Lead.hunt_id == hunt_id, Lead.status == "hunting")
        .values(status="open", updated_at=now)
    )
    await db.execute(
        sa_update(Lead).where(Lead.hunt_id == hunt_id).values(hunt_id=None, updated_at=now)
    )
    await db.execute(
        sa_update(HuntSpecState).where(HuntSpecState.hunt_id == hunt_id).values(hunt_id=None)
    )
    await db.execute(sa_delete(HuntEvent).where(HuntEvent.hunt_id == hunt_id))
    # The answers of the hunt name it (migration 0074).
    await db.execute(sa_delete(HuntAnswer).where(HuntAnswer.hunt_id == hunt_id))
    # The hunt's chat thread was projected into chat_memory (dual-write below) —
    # remove it in the same transaction so a deleted hunt can't keep echoing
    # into future prompts via retrieval.
    await chat_memory.delete_thread(db, hunt_id)
    await db.delete(hunt)
    await db.commit()
    return True


# ── Follow-up "Chat about this hunt" thread ──────────────────────────────────
#
# A completed hunt gets a read-only Q&A thread, exactly like an investigation's
# follow-up chat. Rather than reuse ``chat_messages`` (whose ``investigation_id``
# is a FK into ``investigations`` — a hunt id would violate it), the thread is
# stored as ``hunt_events`` on the SAME hunt, keyed by these two kinds. They are
# hidden from the hunt's execution timeline (see ``_HUNT_TL_SKIP``) and surfaced
# only through the dedicated ``/hunts/{id}/chat`` endpoint.

CHAT_USER = "chat_user"
CHAT_ASSISTANT = "chat_assistant"


async def add_chat_user_message(
    db: AsyncSession, hunt_id: str, content: str, *, author: str | None = None
) -> HuntEvent:
    # The chat rows append after the trace, at the next free sequence of the
    # hunt (add_event). Two questions at once took one sequence before.
    payload: dict[str, Any] = {"content": content, "status": "done"}
    if author:
        # The author of the question, in the same commit as the question: a
        # hunt thread is shared, and the gate of a chat action reads the
        # earlier messages of the same author only. The form of
        # soc_ai.store.chat.author_key.
        payload["author"] = author[:64]
    ev = await add_event(db, hunt_id, CHAT_USER, payload)
    # Dual-write into the chat_memory projection (same transaction — atomic).
    # App-level rather than a SQL trigger because content/status live inside
    # the JSON payload here; see soc_ai.store.chat_memory.
    chat_memory.record_message(
        db,
        source=chat_memory.SOURCE_HUNT,
        thread_id=hunt_id,
        role="user",
        content=content,
    )
    await db.commit()
    await db.refresh(ev)
    return ev


async def create_pending_chat_assistant(db: AsyncSession, hunt_id: str) -> HuntEvent:
    ev = await add_event(db, hunt_id, CHAT_ASSISTANT, {"content": "", "status": "pending"})
    await db.commit()
    await db.refresh(ev)
    return ev


async def finish_chat_assistant(
    db: AsyncSession,
    event_id: int,
    *,
    content: str,
    status: str = "done",
    meta: dict[str, Any] | None = None,
) -> None:
    ev = await db.get(HuntEvent, event_id)
    if ev is None:
        return
    content = scrub_secrets(content)
    payload = dict(ev.payload or {})
    payload["content"] = content
    payload["status"] = status
    if meta is not None:
        payload["meta"] = meta
    ev.payload = payload
    # Project the COMPLETED assistant turn into chat_memory (mirrors
    # soc_ai.store.chat.finish_assistant — done-only, same transaction).
    if status == "done":
        chat_memory.record_message(
            db,
            source=chat_memory.SOURCE_HUNT,
            thread_id=ev.hunt_id,
            role="assistant",
            content=content,
        )
    await db.commit()


async def reap_stale_pending_chat(db: AsyncSession) -> int:
    """Mark every ``pending`` hunt-chat assistant turn ``error``. Returns the count.

    The startup twin of :func:`soc_ai.store.chat.reap_stale_pending`. The hunt
    follow-up chat keeps its turns in ``hunt_events``, so the chat reapers never
    see them, and a turn whose task died with the old process stayed pending
    for ever: the panel spun and every later question on that hunt was refused
    as busy. Startup only, because a hunt event carries no timestamp, so a
    periodic sweep could not tell an orphan from a turn still being written.
    At startup every pending row is an orphan: the task writing it is gone.
    """
    rows = list(
        (
            await db.scalars(
                select(HuntEvent).where(
                    HuntEvent.kind == CHAT_ASSISTANT,
                    HuntEvent.payload["status"].as_string() == "pending",
                )
            )
        ).all()
    )
    for ev in rows:
        payload = dict(ev.payload or {})
        payload["status"] = "error"
        if not payload.get("content"):
            payload["content"] = (
                "The assistant did not finish this turn. A restart is the likely cause. Ask again."
            )
        # Reassigned rather than mutated in place, so the JSON column is dirty.
        ev.payload = payload
    if rows:
        await db.commit()
    return len(rows)


async def set_progress(db: AsyncSession, event_id: int, tools: list[str]) -> None:
    """Record the tools a still-``pending`` hunt-chat turn has called so far.

    The hunt-events twin of :func:`soc_ai.store.general_chat.set_progress`:
    written from the shared engine's per-tool callback so the poll endpoint can
    render live progress instead of a bare typing indicator. Best-effort by
    contract — the caller swallows failures, because a progress write must never
    break the turn producing the real answer. The meta lives INSIDE the event
    payload here (``payload["meta"]["progress_tools"]``), not on a column.
    """
    ev = await db.get(HuntEvent, event_id)
    if ev is None:
        return
    payload = dict(ev.payload or {})
    if payload.get("status") != "pending":
        return  # finished (or resolved) between the tool call and this write
    meta = dict(payload.get("meta") or {})
    meta["progress_tools"] = tools[-12:]
    payload["meta"] = meta
    # One UPDATE on the condition that the event is still pending. The answer
    # of the turn can commit between the read above and this write, and a
    # plain write of the payload then put the answered event back to pending
    # with no content (review 2026-12-15). The twin of
    # soc_ai.store.general_chat.set_progress.
    await db.execute(
        sa_update(HuntEvent)
        .where(HuntEvent.id == event_id, HuntEvent.payload["status"].as_string() == "pending")
        .values(payload=payload)
    )
    await db.commit()


async def list_chat_messages(db: AsyncSession, hunt_id: str) -> list[HuntEvent]:
    """The hunt's chat thread (user + assistant rows), in order."""
    rows = (
        await db.scalars(
            select(HuntEvent)
            .where(
                HuntEvent.hunt_id == hunt_id,
                HuntEvent.kind.in_((CHAT_USER, CHAT_ASSISTANT)),
            )
            .order_by(HuntEvent.sequence, HuntEvent.id)
        )
    ).all()
    return list(rows)


async def get_chat_event(db: AsyncSession, event_id: int) -> HuntEvent | None:
    return await db.get(HuntEvent, event_id)


async def chat_counts_for(db: AsyncSession, hunt_ids: list[str]) -> dict[str, int]:
    """hunt_id -> chat-message count, one grouped COUNT query (mirrors
    ``soc_ai.store.chat.counts_for``). Hunts with no chat rows are omitted —
    callers treat missing keys as 0."""
    if not hunt_ids:
        return {}
    rows = (
        await db.execute(
            select(HuntEvent.hunt_id, func.count().label("n"))
            .where(
                HuntEvent.hunt_id.in_(hunt_ids),
                HuntEvent.kind.in_((CHAT_USER, CHAT_ASSISTANT)),
            )
            .group_by(HuntEvent.hunt_id)
        )
    ).all()
    return {row.hunt_id: row.n for row in rows}


async def chat_history_for_agent(db: AsyncSession, hunt_id: str) -> list[tuple[str, str]]:
    """Completed (role, content) chat turns to seed the follow-up agent — excludes
    the in-flight pending assistant row and any errored turns."""
    out: list[tuple[str, str]] = []
    for ev in await list_chat_messages(db, hunt_id):
        p = ev.payload or {}
        content = str(p.get("content") or "")
        if p.get("status") == "done" and content:
            role = "user" if ev.kind == CHAT_USER else "assistant"
            out.append((role, content))
    return out
