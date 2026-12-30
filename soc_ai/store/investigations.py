"""Persistence service for triage investigations (web UI phase 3).

Rows are created when an /investigate run starts; events append as the
SSE stream flows; finalize() lands the verdict. Badge queries return the
most recent investigation per rule / per alert.
"""

from __future__ import annotations

import copy
import logging
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, NamedTuple

from sqlalchemy import and_, case, func, literal, not_, or_, select, true
from sqlalchemy import delete as sa_delete
from sqlalchemy import update as sa_update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased, load_only
from sqlalchemy.orm.attributes import set_committed_value
from ulid import ULID

from soc_ai.campaigns import refresh as campaign_refresh
from soc_ai.run_meter import RunCounters, apply_counters
from soc_ai.secret_scrub import MODEL_TEXT_EVENT_KINDS, scrub_optional, scrub_value
from soc_ai.so_client.fields import (
    DETECTION_KINDS,
    detection_kind_of_alert_payload,
    is_notice_name,
)
from soc_ai.store import authorized_activity, chat_memory, first_line, notification_states
from soc_ai.store import event_at as event_at_rule
from soc_ai.store.archive import ArchivedMode, archived_cond
from soc_ai.store.auth import utcnow
from soc_ai.store.models import ChatMessage, Investigation, InvestigationEvent
from soc_ai.triage_models import IMPACT_ORDER, is_pipeline_fallback

if TYPE_CHECKING:
    from soc_ai.agent.model_answer import ModelAnswer

_LOGGER = logging.getLogger(__name__)

VERDICTS_RUNNING = "running"

# The subject type of a run whose subject is a hunt (migration 0050).
HUNT_SUBJECT_TYPE = "hunt"

# The kinds a promotion lands: a hunt finding ('hunt') or a lead ('lead').
# Both anchor on a cited telemetry document with nothing in Security Onion
# behind it, so every SO-write guard that asks "did a promotion anchor here?"
# must ask about both kinds, never 'hunt' alone.
PROMOTED_KINDS: tuple[str, ...] = ("hunt", "lead")


def is_promoted(inv: Any) -> bool:
    """Whether this row was landed by a promotion (finding or lead).

    The row-level twin of the anchor test in :func:`hunt_anchor_ids`: a
    promoted kind, or a hunt subject whatever the kind says.
    """
    return getattr(inv, "kind", None) in PROMOTED_KINDS or is_hunt_subject(inv)


def is_hunt_subject(inv: Any) -> bool:
    """Whether this run investigated a hunt rather than the alert it anchors on.

    D2. A hunt-subject run carries one of the hunt's cited documents in
    ``alert_es_id``, because the pipeline anchors every time window on one
    timestamp. The document is a time anchor, not the subject. Read as the
    alert's run, the promotion of lead 10 made the alert's own investigation
    a superseded "earlier run" and put a false positive about the HUNT's
    hypothesis on the alert. Nobody investigated that alert.

    This is the predicate every reader that groups by ``alert_es_id`` asks
    first. :func:`alert_group_id` is its answer for one row and
    :func:`not_hunt_subject` is the same rule in SQL. One rule, three shapes,
    so a hunt run cannot stand alone in the list and join the group in a
    query.
    """
    subject = getattr(inv, "subject_json", None)
    return isinstance(subject, dict) and subject.get("type") == HUNT_SUBJECT_TYPE


def alert_group_id(inv: Any) -> str | None:
    """The alert this run groups under, or None when the run stands alone.

    The row-level twin of :func:`not_hunt_subject` and :func:`not_backtest`.
    A caller that groups runs keys on this, never on ``alert_es_id`` itself.
    A backtest replay stands alone: it is a measurement of the model on an
    alert an analyst already closed, and it is not that alert's run.
    """
    if is_hunt_subject(inv) or is_backtest(inv):
        return None
    return getattr(inv, "alert_es_id", None)


def finding_group_id(inv: Any) -> tuple[str, int] | None:
    """The hunt finding this run groups under, or None.

    The twin of :func:`alert_group_id` for the run of a hunt finding. A run
    with a hunt subject stands outside every alert group, so a Re-run of the
    finding had nothing to replace its older run: the old page read as the
    current answer, and its actions stayed live. The runs of one finding of
    one hunt now form a group, and the primacy rule of an alert group applies
    to it. A sibling finding of the hunt makes another claim, and a run of
    another hunt belongs to that hunt, so neither joins the group. A run that
    groups under an alert stays there. :func:`finding_group_sql` is the same
    rule in SQL.
    """
    if alert_group_id(inv) is not None:
        return None
    hunt_id = getattr(inv, "hunt_id", None)
    ordinal = getattr(inv, "finding_ordinal", None)
    if not hunt_id or ordinal is None:
        return None
    return str(hunt_id), int(ordinal)


def finding_group_sql(model: Any = Investigation) -> Any:
    """The SQL for a run that groups under its hunt finding (:func:`finding_group_id`).

    ``model`` takes an alias of :class:`Investigation` for a correlated
    subquery.
    """
    return and_(
        model.hunt_id.is_not(None),
        model.finding_ordinal.is_not(None),
        or_(~not_hunt_subject(model), func.coalesce(model.alert_es_id, "") == ""),
    )


def not_hunt_subject(model: Any = Investigation) -> Any:
    """The SQL for a run that belongs to the alert it names.

    ``json_extract`` returns NULL for an alert run, whose ``subject_json`` is
    NULL, and the coalesce keeps that row in the set. A NULL compared to a
    string is NULL, which is not true, and the filter would have dropped every
    alert run. ``model`` takes an alias of :class:`Investigation` for a
    correlated subquery. The JSON index renders ``json_extract`` on SQLite and
    ``->>`` on PostgreSQL; both return SQL NULL for a NULL column.
    """
    return func.coalesce(model.subject_json["type"].as_string(), "") != HUNT_SUBJECT_TYPE


# The actor a backtest replay records in ``started_by``. The backtest worker
# (soc_ai.webui.backtest) writes it, and every reader below that must not
# treat a replay as live work asks :func:`is_backtest` or :func:`not_backtest`.
BACKTEST_ACTOR = "backtest"


def is_backtest(inv: Any) -> bool:
    """Whether this run is a backtest replay.

    A backtest replays the agent over alerts an analyst already closed and
    scores the verdicts. The replay is a measurement. It writes no
    observation, forms no lead, sends no notification, writes nothing to
    Security Onion and lends its verdict to no other alert. The 2026-10-06
    dogfood found 12 of 14 true positives of one week to be replays, each
    offering "Escalate to case", and a lead formed from one.
    """
    return getattr(inv, "started_by", None) == BACKTEST_ACTOR


def is_backtest_actor(started_by: str | None) -> bool:
    """:func:`is_backtest` for a caller that holds the actor and no row."""
    return started_by == BACKTEST_ACTOR


def not_backtest(model: Any = Investigation) -> Any:
    """The SQL for a run that is not a backtest replay.

    The coalesce keeps a row with a NULL actor in the set: a NULL compared to
    a string is NULL, which is not true. ``model`` takes an alias of
    :class:`Investigation` for a correlated subquery.
    """
    return func.coalesce(model.started_by, "") != BACKTEST_ACTOR


# The report key of a clear from Needs you (``soc-ai needs-you clear``). The
# operator cleared an old item that waited with no decision. The record holds
# the id of the clear, the time, the user, the reason, the verdict and the
# actions that the clear dismissed. It is no resolution: the verdict, the
# confidence and every count that reads an analyst verdict stay as they were.
NEEDS_YOU_CLEARED_KEY = "needs_you_cleared"


def needs_you_cleared_sql(model: Any = Investigation) -> Any:
    """The SQL for a run that a clear took out of Needs you.

    A verdict that needs more info waits until a person decides. The clear
    record stops that wait and changes no verdict. A NULL report holds no
    record.
    """
    return model.report[NEEDS_YOU_CLEARED_KEY]["at"].as_string().is_not(None)


def entity_match_sql(keys: Sequence[str]) -> Any:
    """The SQL for a real run that names one of *keys*.

    A key matches either end of the flow, or the reporting host in any case.
    The caller expands a machine to every key it is stored under
    (``host_machines.entity_expansion``), so one machine reads one set of
    runs from any of its keys. Synth-eval runs and backtest replays never
    match: neither is a run on the machine's own history. An empty key list
    matches nothing.
    """
    held = [k.strip() for k in keys if k and k.strip()]
    if not held:
        return literal(False)
    return and_(
        or_(
            Investigation.src_ip.in_(held),
            Investigation.dest_ip.in_(held),
            func.lower(Investigation.host_name).in_([k.lower() for k in held]),
        ),
        Investigation.is_synth_eval.is_(False),
        not_backtest(),
    )


# The stored statuses the primacy rule prefers: a run that is still going or
# that finished. Mirrors ``_primary_run_ids`` in the investigations route.
_LIVE_STATUSES = ("running", "complete")


def analyst_verdict_sql(model: Any = Investigation) -> Any:
    """The SQL for a run whose verdict a person set, whatever its status.

    The coalesce keeps the answer false for a run with no report: a caller
    can negate it, and NOT NULL is NULL in SQL.
    """
    resolved_via = model.report["resolution"]["resolved_via"].as_string()
    return func.coalesce(resolved_via, "").in_(ANALYST_RESOLUTIONS)


def failed_with_analyst_verdict_sql(model: Any = Investigation) -> Any:
    """The SQL for a run that failed and whose verdict a person set (E-26).

    Failed is each status that is not live: error, cancelled and interrupted.
    A person sets a verdict with an override or with a chat apply
    (:data:`ANALYST_RESOLUTIONS`). The verdict that a model left on a failed
    run, and the placeholder of a pipeline error, name no person.

    The status test comes first, so a live run does not pay for its report.
    """
    return and_(model.status.not_in(_LIVE_STATUSES), analyst_verdict_sql(model))


def failed_with_analyst_verdict(inv: Any) -> bool:
    """:func:`failed_with_analyst_verdict_sql` for a row in hand."""
    return inv.status not in _LIVE_STATUSES and analyst_resolution(inv) is not None


def stands_sql(model: Any = Investigation) -> Any:
    """The SQL for a run that the primacy rule prefers.

    A run that is still going, one that finished, or a failed one whose
    verdict a person set. The newest of them stands for its alert.
    """
    return or_(model.status.in_(_LIVE_STATUSES), failed_with_analyst_verdict_sql(model))


def ended_with_verdict_sql(model: Any = Investigation) -> Any:
    """The SQL for a run whose verdict can stand: complete, or failed with a person's verdict.

    A reader of the verdicts that stand adds the verdict, the fallback flag
    and :func:`superseded_sql`. With the status ``complete`` alone, a true
    positive of an analyst on a failed run replaced the older true positive
    and then counted nowhere.
    """
    return or_(model.status == "complete", failed_with_analyst_verdict_sql(model))


def superseded_sql(*, by_complete: bool = False) -> Any:
    """True for a run that is NOT its alert's primary run, as a SQL expression.

    The SQL twin of the route's ``_primary_run_ids`` rule: per alert, the
    primary run is the newest run that stands (:func:`stands_sql`), else the
    newest run of any status. So a run is superseded when another run of the
    same alert stands and (this run does not, or that run is newer), or when
    this run does not stand and another run is newer. A failed run stands only
    when a person set its verdict (decision E-26): the older verdict that
    needs more info then asked for an answer that the analyst had given. A run
    with no alert group (a blank ``alert_es_id``, a hunt-subject run) is never
    superseded by an alert run.

    The runs of one hunt finding form a group too (:func:`finding_group_sql`),
    and the same rule applies in it. A Re-run of the finding then replaces
    the older run in the needs-you count, as it does on the run's page.

    The bell's failed-triage half filters on it (dogfood 2026-10-01 D1): two
    red "Triage failed" rows stood for alerts that a later run had settled.

    ``by_complete`` is the rule of the campaign service only. A run is then
    superseded only by a newer run of its group that is complete and is no
    pipeline error, or that failed and holds the verdict of a person. A
    Re-run in progress, or one that ends in an error, keeps the older run, so
    an investigation stays in its campaign while its Re-run runs. Every other
    caller keeps the default rule.
    """
    other = aliased(Investigation)
    alert_clause = and_(
        Investigation.alert_es_id != "",
        not_hunt_subject(),
        # A backtest replay stands alone (:func:`alert_group_id`): it neither
        # supersedes a live run of its alert nor is superseded by one.
        not_backtest(),
        select(other.id)
        .where(
            other.alert_es_id == Investigation.alert_es_id,
            other.id != Investigation.id,
            not_hunt_subject(other),
            not_backtest(other),
            _replaces(other, by_complete=by_complete),
        )
        .exists(),
    )
    sibling = aliased(Investigation)
    finding_clause = and_(
        finding_group_sql(),
        select(sibling.id)
        .where(
            sibling.hunt_id == Investigation.hunt_id,
            sibling.finding_ordinal == Investigation.finding_ordinal,
            sibling.id != Investigation.id,
            finding_group_sql(sibling),
            _replaces(sibling, by_complete=by_complete),
        )
        .exists(),
    )
    return or_(alert_clause, finding_clause)


def _replaces(other: Any, *, by_complete: bool = False) -> Any:
    """The SQL for a run ``other`` of the same group that replaces this run."""
    other_newer = or_(
        other.created_at > Investigation.created_at,
        and_(other.created_at == Investigation.created_at, other.id > Investigation.id),
    )
    if by_complete:
        return and_(ended_with_verdict_sql(other), other.is_fallback.isnot(True), other_newer)
    # A plain column decides first in each branch, so most pairs read no report.
    return or_(
        and_(other_newer, or_(stands_sql(other), ~stands_sql())),
        and_(~stands_sql(), stands_sql(other)),
    )


def waits_unsettled_sql(*, cleared: bool = False, archived: ArchivedMode = "exclude") -> Any:
    """The SQL for a run that waits in Needs you with a verdict that is not settled.

    The rule of the queue, and :func:`query_page` reads it for
    ``needs_you_ids``: a real needs_more_info verdict that no later run
    replaced and that no clear took out of Needs you. It reads no status. A
    run that failed after its report keeps the verdict of the report, and it
    waits. The close with no verdict reads this rule too
    (:func:`waits_unsettled`), so the console offers the close for each run
    that the queue holds by its verdict, and for no other run.

    ``cleared`` reads the other side of the clear: a run that only a clear
    holds out of Needs you. Such a run waits again when the clear goes, and
    the put back of the console reads it.

    An archived run waits on nobody (migration 0080). Its restore puts it
    back in the queue when the rule still holds. ``archived`` ``only`` gives
    the archived runs that the rule would hold, for the Archived view of
    Needs you. :func:`query_page` passes ``only`` and no other mode, so an
    archived run waits on nobody under ``include``.
    """
    mark = needs_you_cleared_sql()
    conds: list[Any] = [
        Investigation.is_fallback.isnot(True),
        Investigation.verdict == "needs_more_info",
        ~superseded_sql(),
        mark if cleared else ~mark,
    ]
    archive_cond = archived_cond(Investigation, archived)
    if archive_cond is not None:
        conds.append(archive_cond)
    return and_(*conds)


async def could_wait_before(
    db: AsyncSession, alerts: Collection[str], cut: datetime, *, archived: ArchivedMode = "exclude"
) -> dict[str, tuple[str, str]]:
    """The run of each alert that could wait in Needs you before ``cut``, with its verdict.

    By alert id. The run that stood for the alert then decides, by the rule of
    :func:`superseded_sql`: the newest one that stands, else the newest one. A
    verdict that needs more info waits by :func:`waits_unsettled_sql`, less
    its rule of the later run: the later run is the one that the caller asks
    about. A true positive only could wait: the caller reads its campaign and
    its actions.
    """
    archive_cond = archived_cond(Investigation, archived)
    can_wait = and_(
        Investigation.is_fallback.isnot(True),
        or_(
            and_(Investigation.verdict == "needs_more_info", ~needs_you_cleared_sql()),
            and_(Investigation.verdict == "true_positive", ended_with_verdict_sql()),
        ),
        *([archive_cond] if archive_cond is not None else []),
    )
    rows = await db.execute(
        select(Investigation.alert_es_id, Investigation.id, Investigation.verdict, can_wait)
        .where(
            Investigation.alert_es_id.in_(alerts),
            Investigation.finished_at < cut,
            not_hunt_subject(),
            not_backtest(),
        )
        # The run that stands comes last, so it takes the place of the others.
        .order_by(
            ended_with_verdict_sql().asc(),
            Investigation.created_at.asc(),
            Investigation.id.asc(),
        )
    )
    standing = {alert: (run_id, verdict, can) for alert, run_id, verdict, can in rows.all()}
    return {alert: (run_id, verdict) for alert, (run_id, verdict, can) in standing.items() if can}


async def waits_unsettled(db: AsyncSession, inv_id: str, *, cleared: bool = False) -> bool:
    """Whether the run waits in Needs you with a verdict that is not settled.

    :func:`waits_unsettled_sql` for one run. Needs you holds no backtest
    replay (:func:`query_page` with its default ``include_backtest``), so a
    replay does not wait. ``cleared`` asks whether the run waits again when
    its clear goes.
    """
    found = await db.scalar(
        select(Investigation.id).where(
            Investigation.id == inv_id, waits_unsettled_sql(cleared=cleared), not_backtest()
        )
    )
    return found is not None


async def _observe_verdict(db: AsyncSession, inv: Investigation) -> None:
    """Write the alert observation for this verdict. Never fail the caller.

    The import is inside the function because :mod:`soc_ai.hunting.leads`
    imports :mod:`soc_ai.store.models`. A module-level import here would make a
    cycle.
    """
    if not inv.alert_es_id:
        return
    if is_backtest(inv):
        # A replay re-reads an alert an analyst already closed, to score the
        # model. Its verdict is a measurement. Recorded as an observation it
        # formed leads on the range: lead 18 formed 74 s after the replay of
        # the same rule (dogfood 2026-10-06). The analyst override of a
        # replay's verdict takes this path too, and writes nothing either.
        return
    if is_promoted(inv):
        # The verdict is on the hunt, not on the anchor document. The hunt's
        # findings already wrote their observations, and the lead behind the
        # hunt is the thing the analyst promoted. An alert observation here
        # would feed a second lead on the same ground.
        #
        # A promoted kind with no hunt subject is the older shape of the same
        # run. Its rule_name is the promotion title, so the range wrote "Lead
        # 12 on <ip>: true positive at 0.70" as an alert on every internal end
        # of the anchor document, and one landed on another host's lead.
        return
    if await authorized_activity.holds_run(db, inv):
        # The run is inside an authorized scope. It forms no lead and starts
        # no lead hunt. Its link to the authorization is on the row.
        return
    from soc_ai.hunting.sources import observe_alert_verdict  # noqa: PLC0415 - cycle

    # The true ends of the run, as the run stored them: the source, the target
    # and the host name. A lookup through an internal DNS server has no
    # target, and the relay gets no observation and no lead
    # (soc_ai.store.relay). A row of an older release reads its columns.
    source, target = first_line.run_ends(inv)
    via, _name = first_line.run_relay(inv)
    hosts = [host for host in (source, target, inv.host_name) if host is None or host != via]
    try:
        await observe_alert_verdict(
            db,
            alert_id=str(inv.alert_es_id),
            rule_name=inv.rule_name,
            verdict=inv.verdict,
            confidence=inv.confidence,
            hosts=hosts,
            now=datetime.now(UTC),
        )
    except Exception:
        _LOGGER.exception("alert observation failed for investigation %s", inv.id)


# The verdict strings the detection-tuning FP-trend tally buckets. Any other
# verdict value a row carries is ignored, so the three buckets always sum to
# their "total". `inconclusive` (the self-consistency split outcome) is a
# non-decision and is folded into the needs_more_info bucket at tally time.
_COUNTED_VERDICTS = ("true_positive", "false_positive", "needs_more_info")


async def create(
    db: AsyncSession,
    *,
    alert_es_id: str,
    started_by: str,
    rule_name: str | None = None,
    src_ip: str | None = None,
    dest_ip: str | None = None,
    kind: str = "suricata",
    hunt_id: str | None = None,
    finding_ordinal: int | None = None,
    is_synth_eval: bool = False,
    subject: dict[str, Any] | None = None,
) -> Investigation:
    # Seed the display name at birth when the caller already knows it (the alert
    # grid / re-hunt / group sweep all do). Otherwise it stays NULL and the
    # recorder backfills it from the first alert_context event — but a run that
    # dies before that event (e.g. a prefetch ES error) would then leave the row
    # permanently nameless. Seeding closes that window.
    seed_name = rule_name[:512] if rule_name else None
    # The recorder reads the type off the alert too. An investigation that ends
    # before that keeps the birth type, and the drawer looks for its alerts by
    # name and type. The name of a Zeek notice states its type.
    if kind == "suricata" and is_notice_name(seed_name):
        kind = "notice"
    inv = Investigation(
        id=str(ULID()),
        alert_es_id=alert_es_id,
        started_by=started_by,
        rule_name=seed_name,
        src_ip=src_ip,
        dest_ip=dest_ip,
        kind=kind,
        hunt_id=hunt_id,
        finding_ordinal=finding_ordinal,
        # Synth-eval marker: from the eval context (recorded_run) or inherited
        # from a marked hunt at promotion — never from an API request body.
        is_synth_eval=is_synth_eval,
        # What the run investigates (migration 0050). None on an alert run.
        # A hunt run passes the subject the promotion built, so the row says
        # what it was about even if the run dies before its first event.
        subject_json=subject,
    )
    db.add(inv)
    await db.commit()
    await db.refresh(inv)
    return inv


async def set_alert_fields(
    db: AsyncSession,
    inv_id: str,
    *,
    rule_name: str | None = None,
    src_ip: str | None = None,
    dest_ip: str | None = None,
    community_id: str | None = None,
    host_name: str | None = None,
    kind: str | None = None,
) -> None:
    """Set investigation fields only if currently unset (only-set-if-unset semantics).

    ``kind`` is the one exception: the row is born with the "suricata" default,
    so a detector type read off the alert document replaces it. A promoted row
    (hunt, lead) keeps its kind.
    """
    inv = await db.get(Investigation, inv_id)
    if inv is None:
        return
    changed = False
    if (
        kind is not None
        and kind in DETECTION_KINDS
        and inv.kind not in PROMOTED_KINDS
        and inv.kind != kind
    ):
        inv.kind = kind
        changed = True
    if rule_name is not None and not inv.rule_name:
        inv.rule_name = rule_name[:512]
        changed = True
    if src_ip is not None and inv.src_ip is None:
        inv.src_ip = src_ip[:64]
        changed = True
    if dest_ip is not None and inv.dest_ip is None:
        inv.dest_ip = dest_ip[:64]
        changed = True
    if community_id is not None and inv.community_id is None:
        inv.community_id = community_id[:128]
        changed = True
    if host_name is not None and inv.host_name is None:
        inv.host_name = host_name[:255]
        changed = True
    if changed:
        await db.commit()


async def set_rule_name(db: AsyncSession, inv_id: str, rule_name: str) -> None:
    """Thin wrapper around set_alert_fields for rule_name-only updates."""
    await set_alert_fields(db, inv_id, rule_name=rule_name)


def _event_row(inv_id: str, sequence: int, kind: str, payload: Any) -> InvestigationEvent:
    return InvestigationEvent(
        investigation_id=inv_id,
        sequence=sequence,
        kind=kind[:40],
        payload=_scrub_event_payload(kind, payload or {}),
    )


async def append_events(db: AsyncSession, inv_id: str, events: list[dict[str, Any]]) -> None:
    """Store the events of a stream at the sequences that the stream gave them. Commits.

    The stream of a run numbers its own events: the recorder, a rule prior
    and a demo replay write through here. The unique index on
    (investigation_id, sequence) refuses a batch when another writer took one
    of its numbers first. Each event of the batch then goes to the next free
    sequence through :func:`add_event`, in the order of the batch, so no
    event is lost. A writer with no numbers of its own calls
    :func:`append_next_events`.
    """
    rows = [
        _event_row(inv_id, int(ev.get("sequence", 0)), str(ev.get("kind", "")), ev.get("payload"))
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
                await add_event(db, inv_id, str(ev.get("kind", "")), ev.get("payload"))
    await db.commit()


# How many times :func:`add_event` tries a sequence. A writer loses at most once
# for each writer beside it on the same investigation. No path of the console
# runs eight writers on one investigation at once.
ADD_EVENT_ATTEMPTS = 8


async def _top_sequence(db: AsyncSession, inv_id: str) -> int:
    """The highest stored sequence of the investigation, or 0 when it has no event."""
    top = await db.scalar(
        select(func.max(InvestigationEvent.sequence)).where(
            InvestigationEvent.investigation_id == inv_id
        )
    )
    return int(top or 0)


async def _sequence_taken(db: AsyncSession, inv_id: str, sequence: int) -> bool:
    found = await db.scalar(
        select(InvestigationEvent.id)
        .where(
            InvestigationEvent.investigation_id == inv_id,
            InvestigationEvent.sequence == sequence,
        )
        .limit(1)
    )
    return found is not None


async def add_event(db: AsyncSession, inv_id: str, kind: str, payload: Any) -> int:
    """Store one event of an investigation at the next free sequence. Returns the sequence.

    The one owner of "the next sequence": every event that the console, a
    sweep or the Oracle queue adds to an investigation comes through here.
    The caller commits.

    The read of the top sequence and the insert are two statements, so two
    writers on one investigation can read the same top. The unique index on
    (investigation_id, sequence) of migration 0078 refuses the second insert.
    The writer that lost reads the top again and takes the next sequence. The
    insert runs in a SAVEPOINT, so a refused insert takes back that insert
    alone and keeps the pending writes of the caller.

    PostgreSQL in READ COMMITTED: while the winner has not committed, the
    insert of the loser waits on the index entry of the winner. A commit of
    the winner gives the loser a unique violation. After ROLLBACK TO
    SAVEPOINT the next read is a new statement with a new snapshot, so it
    sees the event of the winner. A rollback of the winner frees the entry,
    and the insert of the loser then succeeds.

    SQLite: one connection holds the write lock at a time. The insert of the
    loser waits for the lock (busy_timeout), takes a snapshot of the latest
    commit and fails on the index. Its transaction keeps the write lock, so
    its next read is final and the retry succeeds. The pysqlite driver emits
    no BEGIN for a SAVEPOINT. In a session with no write before it, the
    RELEASE therefore commits the event at once. Each caller commits after
    its events, so no caller depends on a later rollback of them.

    Each refused attempt means that another writer stored an event, so the
    loop makes progress, and :data:`ADD_EVENT_ATTEMPTS` bounds it. An
    integrity error with no event at the chosen sequence is no lost race,
    for example an investigation that does not exist. It is raised at once.
    """
    attempt = 1
    while True:
        sequence = await _top_sequence(db, inv_id) + 1
        try:
            async with db.begin_nested():
                db.add(_event_row(inv_id, sequence, kind, payload))
        except IntegrityError:
            if attempt >= ADD_EVENT_ATTEMPTS or not await _sequence_taken(db, inv_id, sequence):
                raise
            attempt += 1
        else:
            return sequence


async def append_next_events(
    db: AsyncSession, inv_id: str, events: Sequence[Mapping[str, Any]]
) -> list[int]:
    """Store each event at the next free sequence (:func:`add_event`), then commit.

    The events keep the order of the list. Returns the stored sequences.
    """
    sequences = [
        await add_event(db, inv_id, str(ev.get("kind", "")), ev.get("payload")) for ev in events
    ]
    await db.commit()
    return sequences


_CONTEXT_EVENT_KINDS = ("alert_context", "enriched_alert_context")


async def settle_event_at(db: AsyncSession, invs: Sequence[Investigation]) -> None:
    """Set ``event_at`` of each run by the one rule (:func:`event_at.decide`).

    The settled event time of the report, else the time of the stored alert,
    else ``created_at``. One read of the alert times for the runs whose
    report holds none. The caller commits.
    """
    need = [inv.id for inv in invs if event_at_rule.stored_event_time(inv.report) is None]
    alert_at = await alert_event_times(db, need) if need else {}
    for inv in invs:
        inv.event_at = event_at_rule.decide(
            report=inv.report,
            alert_at=alert_at.get(inv.id),
            created_at=inv.created_at or utcnow(),
        )


async def heal_detection_kinds(db: AsyncSession, invs: Sequence[Investigation]) -> None:
    """Correct a stored detector type that disagrees with the alert document.

    Rows from before the recorder read the type off the alert carry the
    "suricata" default, so the list called Sigma detections Suricata ones
    (dogfood 2026-10-01 RL5). This reads the dataset and the module from each
    row's stored alert context, derives the type the Alerts grid would show,
    and writes the correction back once. A row whose context names no
    detector keeps its value. Promoted rows (hunt, lead) are never touched.
    """
    candidates = {inv.id: inv for inv in invs if inv.kind in DETECTION_KINDS}
    if not candidates:
        return
    rows = (
        await db.execute(
            select(
                InvestigationEvent.investigation_id,
                # json_extract on SQLite, #>> on PostgreSQL. Only the presence
                # of sigma_level counts, so its text form on PostgreSQL is enough.
                InvestigationEvent.payload[("alert", "event_dataset")].as_string(),
                InvestigationEvent.payload[("alert", "event_module")].as_string(),
                InvestigationEvent.payload[("alert", "raw", "sigma_level")].as_string(),
            )
            .where(
                InvestigationEvent.investigation_id.in_(list(candidates)),
                InvestigationEvent.kind.in_(_CONTEXT_EVENT_KINDS),
            )
            .order_by(InvestigationEvent.investigation_id, InvestigationEvent.sequence)
        )
    ).all()
    derived: dict[str, str] = {}
    for inv_id, dataset, module, sigma_level in rows:
        if inv_id in derived:
            continue
        kind = detection_kind_of_alert_payload(
            {
                "event_dataset": dataset,
                "event_module": module,
                "raw": {"sigma_level": sigma_level} if sigma_level is not None else {},
            }
        )
        if kind is not None:
            derived[inv_id] = kind
    by_kind: dict[str, list[str]] = {}
    for inv_id, kind in derived.items():
        inv = candidates[inv_id]
        if inv.kind != kind:
            by_kind.setdefault(kind, []).append(inv_id)
            # The caller renders this object next; give it the corrected value.
            set_committed_value(inv, "kind", kind)
    if not by_kind:
        return
    for kind, ids in by_kind.items():
        await db.execute(
            sa_update(Investigation)
            .where(Investigation.id.in_(ids), Investigation.kind.in_(DETECTION_KINDS))
            .values(kind=kind)
            .execution_options(synchronize_session=False)
        )
    await db.commit()


def _scrub_event_payload(kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    # The model-written events (the report, the raw response) carry the same
    # text as the row's rationale and summary, so they get the same scrub.
    if kind in MODEL_TEXT_EVENT_KINDS:
        scrubbed: dict[str, Any] = scrub_value(payload)
        return scrubbed
    return payload


# How often :func:`finalize` tries to store the end of an investigation. Each
# try waits for the write lock of SQLite (busy_timeout) before it fails.
FINALIZE_ATTEMPTS = 3


async def _settled_event_at(
    db: AsyncSession, inv: Investigation, report: dict[str, Any] | None
) -> datetime | None:
    """The event time of ``inv`` with ``report``, or None when the read failed.

    :func:`finalize` reads it before it changes the row. A read flushes a
    changed row first, so a locked store at that moment lost the verdict. A
    failed read rolls the session back.
    """
    try:
        alert_at = None
        if event_at_rule.stored_event_time(report) is None:
            alert_at = (await alert_event_times(db, [inv.id])).get(inv.id)
        return event_at_rule.decide(
            report=report, alert_at=alert_at, created_at=inv.created_at or utcnow()
        )
    except Exception:
        _LOGGER.warning("event time: not settled for this run", exc_info=True)
        await db.rollback()
        return None


async def finalize(
    db: AsyncSession,
    inv_id: str,
    *,
    status: str,
    verdict: str | None = None,
    confidence: float | None = None,
    rationale: str | None = None,
    summary: str | None = None,
    report: dict[str, Any] | None = None,
    counters: RunCounters | None = None,
) -> None:
    """Store the end of an investigation, and commit.

    A store that is locked for a moment loses no verdict: the update is tried
    :data:`FINALIZE_ATTEMPTS` times, and the last error goes to the caller. A
    failed try rolls the session back, so the caller holds no other change in
    ``db``.
    """
    inv = await db.get(Investigation, inv_id)
    if inv is None:
        return
    # Credential values the model lifted from telemetry never reach the store
    # (dogfood 2026-10-01 P1): every console user reads these columns.
    if report is not None:
        report = scrub_value(report)
    # The run ends: its event time settles, from the report or the alert.
    # Never at the cost of the verdict: on a failed read the row keeps the
    # time that it has.
    event_at = await _settled_event_at(db, inv, inv.report if report is None else report)
    finished_at = utcnow()
    for attempt in range(1, FINALIZE_ATTEMPTS + 1):
        # A rollback expires the row, so each try reads it again.
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            return
        inv.status = status
        # What the run cost and its budget class (migration 0058). The recorder
        # reads them off the run's own events, so they match the trail.
        apply_counters(inv, counters)
        if verdict is not None:
            inv.verdict = verdict
        if confidence is not None:
            inv.confidence = confidence
        if rationale is not None:
            inv.rationale = scrub_optional(rationale)
        if summary is not None:
            inv.summary = scrub_optional(summary)
        if report is not None:
            inv.report = report
            # Denormalize the pipeline-fallback marker so query_page's aggregate reads
            # a column instead of json_extract'ing every row's report on each poll
            # (migration 0028). Recomputed from the report just written, so it always
            # agrees with is_pipeline_fallback(report).
            inv.is_fallback = is_pipeline_fallback(report)
            # The authorized activity this run matched, as the report states it.
            inv.authorization_id = authorized_activity.authorization_id_of(report)
        inv.finished_at = finished_at
        if event_at is not None:
            inv.event_at = event_at
        try:
            await db.commit()
            break
        except OperationalError:
            await db.rollback()
            if attempt == FINALIZE_ATTEMPTS:
                raise
            _LOGGER.warning("the store did not take the end of investigation %s, retry", inv_id)
    if verdict is not None and inv.status == "complete":
        await _observe_verdict(db, inv)
        # A verdict can change a campaign. The refresh loop rebuilds them.
        campaign_refresh.request_refresh()


async def resolve(
    db: AsyncSession,
    inv_id: str,
    *,
    verdict: str,
    confidence: float | None,
    rationale: str | None,
    recommended_actions: list[dict[str, Any]] | None,
    resolved_by: str,
    resolved_via: str = "chat",
    source_message_id: int | None = None,
) -> Investigation | None:
    """Change a completed investigation's verdict — from a chat resolution or a manual override.

    Preserves the original verdict + provenance in ``report["resolution"]`` and
    (optionally) writes the proposal's ``recommended_actions`` so the verdict's
    withheld actions surface. Returns the updated row, or ``None`` if not found.

    ``resolved_via`` is "chat" for chat-proposal applies and "manual" for analyst
    overrides from the UI.  ``source_message_id`` is only set for chat resolutions;
    it is omitted from the resolution dict when ``None``.
    """
    inv = await db.get(Investigation, inv_id)
    if inv is None:
        return None
    report = dict(inv.report or {})
    # Preserve the prior resolution in history so the full audit chain survives
    # repeated overrides.  The frontend reads report["resolution"] (singular) for
    # the current state; report["resolution_history"] is available for audit queries.
    if "resolution" in report:
        history: list[dict[str, Any]] = list(report.get("resolution_history") or [])
        history.append(report["resolution"])
        report["resolution_history"] = history
    resolution: dict[str, Any] = {
        "original_verdict": inv.verdict,
        "resolved_via": resolved_via,
        "resolved_by": resolved_by,
        "resolved_at": utcnow().isoformat(),
    }
    if source_message_id is not None:
        resolution["source_message_id"] = source_message_id
    report["resolution"] = resolution
    if recommended_actions is not None:
        report["recommended_actions"] = scrub_value(recommended_actions)
    inv.verdict = verdict
    inv.confidence = confidence
    if rationale is not None:
        inv.rationale = scrub_optional(rationale)
    inv.report = report  # reassign so the JSON column persists the mutation
    # The override replaced report["resolution"] with a manual/chat resolution
    # (no `provenance`), so the row is no longer a pipeline fallback — recompute
    # the denormalized flag from the report just written, keeping it in step with
    # is_pipeline_fallback(report) exactly as the pre-column json_extract did.
    inv.is_fallback = is_pipeline_fallback(report)
    if source_message_id:
        # Mark the source proposal applied in the SAME transaction as the verdict
        # change, so a concurrent or retried apply can't slip past the idempotency
        # check and double-resolve.
        proposal_msg = await db.get(ChatMessage, source_message_id)
        if proposal_msg is not None:
            proposal_msg.meta = {**(proposal_msg.meta or {}), "applied": True}
    await db.commit()
    await db.refresh(inv)
    await _observe_verdict(db, inv)
    campaign_refresh.request_refresh()
    return inv


# The report keys that :func:`resolve` writes. The undo of a chat apply puts
# back each one as it was, and leaves every other key of the report as it is
# now, so a write of another key after the apply stays.
RESOLVE_REPORT_KEYS = ("resolution", "resolution_history", "recommended_actions")


def verdict_snapshot(inv: Investigation) -> dict[str, Any]:
    """The state of the verdict that :func:`resolve` replaces, for the undo of a chat apply.

    The columns that :func:`resolve` writes, and each key of
    :data:`RESOLVE_REPORT_KEYS` that the report holds. A key that the report
    does not hold stays out, so the undo removes the key that the apply added.
    The value is JSON: it lives in the meta of the proposal message.
    """
    report = inv.report if isinstance(inv.report, dict) else {}
    return {
        "verdict": inv.verdict,
        "confidence": inv.confidence,
        "rationale": inv.rationale,
        "is_fallback": inv.is_fallback,
        "report_none": inv.report is None,
        "report": {key: copy.deepcopy(report[key]) for key in RESOLVE_REPORT_KEYS if key in report},
    }


async def alert_snapshot(db: AsyncSession, inv: Investigation) -> dict[str, Any] | None:
    """The observations and the open leads of the alert of ``inv``, or None with no alert.

    The undo of a chat apply puts them back (:func:`restore_verdict`). A
    false positive deletes the observation of its alert and can dismiss its
    lead (``soc_ai.hunting.sources.observe_alert_verdict``).
    """
    if not inv.alert_es_id:
        return None
    from soc_ai.hunting.sources import alert_snapshot as observations  # noqa: PLC0415 - cycle

    return await observations(db, str(inv.alert_es_id))


@dataclass(frozen=True)
class VerdictRestore:
    """What :func:`restore_verdict` put back: the row, and the leads that opened again."""

    investigation: Investigation
    leads_reopened: list[int]


async def restore_verdict(
    db: AsyncSession,
    inv: Investigation,
    snapshot: Mapping[str, Any],
    *,
    message: ChatMessage | None = None,
    meta: dict[str, Any] | None = None,
) -> VerdictRestore:
    """Put back the state of :func:`verdict_snapshot`: the undo of a chat apply.

    The verdict, the confidence, the rationale, the fallback flag and each key
    of :data:`RESOLVE_REPORT_KEYS` take their earlier values. With the key
    ``alert`` of :func:`alert_snapshot`, the observations of the alert that
    the apply deleted and the leads that it dismissed come back too
    (``soc_ai.hunting.sources.restore_alert``). ``message`` gets ``meta`` in
    the SAME transaction, so the mark of the undo and the restore commit
    together. The alert observation and the campaigns then read the restored
    verdict, as after :func:`resolve`.

    The function raises only when the commit did not land. A failure after
    the commit is logged, because the undo then stands.
    """
    earlier = snapshot.get("report")
    earlier_keys: Mapping[str, Any] = earlier if isinstance(earlier, Mapping) else {}
    report = dict(inv.report or {})
    for key in RESOLVE_REPORT_KEYS:
        if key in earlier_keys:
            report[key] = earlier_keys[key]
        else:
            report.pop(key, None)
    inv.verdict = snapshot.get("verdict")
    inv.confidence = snapshot.get("confidence")
    inv.rationale = snapshot.get("rationale")
    inv.is_fallback = snapshot.get("is_fallback")
    inv.report = None if (snapshot.get("report_none") and not report) else report
    reopened: list[int] = []
    if snapshot.get("alert") is not None:
        from soc_ai.hunting.sources import restore_alert  # noqa: PLC0415 - cycle

        reopened = await restore_alert(db, snapshot.get("alert"))
    if message is not None and meta is not None:
        message.meta = meta
    await db.commit()
    # After the commit the undo stands. A failure of a later step must not
    # read as a failed undo, so it is logged and the function returns.
    try:
        await db.refresh(inv)
        await _observe_verdict(db, inv)
    except Exception:
        _LOGGER.exception("verdict undo: a step after the commit failed for %s", inv.id)
    campaign_refresh.request_refresh()
    return VerdictRestore(investigation=inv, leads_reopened=reopened)


async def last_event_sequence(db: AsyncSession, inv_id: str) -> int:
    """The sequence of the newest event of the investigation, or 0 with none."""
    found = await db.scalar(
        select(func.max(InvestigationEvent.sequence)).where(
            InvestigationEvent.investigation_id == inv_id
        )
    )
    return int(found or 0)


async def record_follow_up(
    db: AsyncSession, inv_id: str, *, follow_up_id: str, requested_by: str
) -> None:
    """Stamp the run that answers this one's Request more info.

    The answer is a new run of the same alert, and the alert group links the
    two on its own. A backtest replay stands alone and has no group, so its
    page never named the run that answered it (dogfood 2026-10-19, R2-D12).
    The link lives on the report, so it needs no column.
    """
    inv = await db.get(Investigation, inv_id)
    if inv is None:
        return
    report = dict(inv.report or {})
    report["follow_up"] = {
        "id": follow_up_id,
        "requested_by": requested_by,
        "requested_at": utcnow().isoformat(),
    }
    inv.report = report
    await db.commit()


def follow_up_id(inv: Any) -> str | None:
    """The id of the run that answers this run's Request more info, if any."""
    report = getattr(inv, "report", None)
    link = report.get("follow_up") if isinstance(report, dict) else None
    fid = link.get("id") if isinstance(link, dict) else None
    return str(fid) if fid else None


# The length of ``Investigation.error_dismissed_by`` (migration 0077).
ERROR_DISMISSED_BY_MAX = 64


class ErrorDismissal(NamedTuple):
    """The row after a Dismiss or an Undo, and whether this call changed it."""

    row: Investigation
    wrote: bool


async def dismiss_error(db: AsyncSession, inv_id: str, *, by: str) -> ErrorDismissal | None:
    """Stamp the operator's ack of a pipeline-error run, with its actor.

    ``by`` is the caller (``identify_caller``): it lands in
    ``error_dismissed_by``, cut to the column length. Idempotent: an
    already-dismissed row keeps its ORIGINAL time and actor, so a repeat
    press moves neither. The write is one conditional UPDATE, so of two
    presses at once the first one stands and the second has ``wrote=False``.
    After :func:`undo_dismiss_error` the next Dismiss stamps a new time and
    a new actor. Returns ``None`` if not found. Whether the run actually IS
    a pipeline fallback is the caller's check — this helper only records
    the ack.
    """
    inv = await db.get(Investigation, inv_id)
    if inv is None:
        return None
    # The session can hold the row from an earlier read of this request.
    await db.refresh(inv)
    wrote = False
    if inv.error_dismissed_at is None:
        result = await db.execute(
            sa_update(Investigation)
            .where(Investigation.id == inv_id, Investigation.error_dismissed_at.is_(None))
            .values(
                error_dismissed_at=utcnow(),
                error_dismissed_by=(by or "anonymous")[:ERROR_DISMISSED_BY_MAX],
            )
            .execution_options(synchronize_session=False)
        )
        wrote = bool(getattr(result, "rowcount", 0))
        await db.commit()
        await db.refresh(inv)
    return ErrorDismissal(inv, wrote)


async def undo_dismiss_error(db: AsyncSession, inv_id: str) -> ErrorDismissal | None:
    """Take back the operator's ack of a pipeline-error run.

    Writes NULL back to ``error_dismissed_at`` and ``error_dismissed_by``,
    the state of the fields before the Dismiss, so every reader of the field
    returns to its earlier answer. Idempotent: a row with no ack changes
    nothing. Returns ``None`` if not found. The pipeline-error check is the
    caller's, as for the Dismiss.
    """
    inv = await db.get(Investigation, inv_id)
    if inv is None:
        return None
    # The session can hold the row from an earlier read of this request.
    await db.refresh(inv)
    wrote = False
    if inv.error_dismissed_at is not None:
        result = await db.execute(
            sa_update(Investigation)
            .where(Investigation.id == inv_id, Investigation.error_dismissed_at.isnot(None))
            .values(error_dismissed_at=None, error_dismissed_by=None)
            .execution_options(synchronize_session=False)
        )
        wrote = bool(getattr(result, "rowcount", 0))
        await db.commit()
        await db.refresh(inv)
    return ErrorDismissal(inv, wrote)


async def reap_stale_running(
    db: AsyncSession, *, older_than_minutes: int | None, status: str = "error"
) -> int:
    """Mark orphaned ``running`` investigations terminal. Returns the count.

    ``older_than_minutes=None`` reaps EVERY running row — used at startup, where
    any row still ``running`` was orphaned by the restart (its background task is
    gone). A positive int reaps only rows whose ``created_at`` is older than that
    many minutes — used by the periodic sweep so a legitimately in-flight hunt is
    never killed. ``created_at`` and ``utcnow()`` are both naive UTC, so the
    comparison is consistent.

    ``status`` is the terminal status to write: the periodic sweep uses ``error``
    (a hunt that ran too long is a genuine failure), while the startup reap uses
    ``interrupted`` — a clean restart cut the run off; it didn't fail, and the
    state stays re-huntable (see :func:`blocks_rehunt`).
    """
    q = select(Investigation).where(Investigation.status == VERDICTS_RUNNING)
    if older_than_minutes is not None:
        cutoff = utcnow() - timedelta(minutes=older_than_minutes)
        q = q.where(Investigation.created_at < cutoff)
    rows = list((await db.scalars(q)).all())
    now = utcnow()
    interrupted = status == "interrupted"
    for inv in rows:
        inv.status = status
        inv.finished_at = now
        if not inv.rationale:
            inv.rationale = (
                "A service restart interrupted the investigation before it finished. Run it again."
                if interrupted
                else "The investigation did not finish. A restart or a timeout stopped it."
            )
    if rows:
        # A reaped run ends too: its event time settles from its alert.
        await settle_event_at(db, rows)
        await db.commit()
    return len(rows)


async def get_with_events(
    db: AsyncSession, inv_id: str
) -> tuple[Investigation, list[InvestigationEvent]] | None:
    inv = await db.get(Investigation, inv_id)
    if inv is None:
        return None
    events = (
        await db.scalars(
            select(InvestigationEvent)
            .where(InvestigationEvent.investigation_id == inv_id)
            .order_by(InvestigationEvent.sequence, InvestigationEvent.id)
        )
    ).all()
    return inv, list(events)


async def _latest_by(
    db: AsyncSession, column: Any, keys: list[str], *, where: Any = None
) -> dict[str, Investigation]:
    """Newest row per key. ``where`` narrows the set BEFORE the ranking.

    The filter has to sit inside the subquery: applied after it, a row the
    caller does not want would still win its partition and take the key's
    answer with it.
    """
    if not keys:
        return {}
    # Newest row PER KEY via a window function. A global ORDER BY … LIMIT is
    # wrong here: one noisy key with many recent rows can push every other key's
    # newest row past the limit and drop it from the map entirely. ROW_NUMBER()
    # partitions per key so each key's newest row is selected independently.
    ranked = (
        select(
            Investigation,
            func.row_number()
            .over(
                partition_by=column,
                order_by=(Investigation.created_at.desc(), Investigation.id.desc()),
            )
            .label("rn"),
        )
        .where(column.in_(keys) if where is None else and_(column.in_(keys), where))
        .subquery()
    )
    latest = aliased(Investigation, ranked)
    rows = (await db.scalars(select(latest).where(ranked.c.rn == 1))).all()
    out: dict[str, Investigation] = {}
    for inv in rows:
        key = getattr(inv, column.key)
        if key is not None and key not in out:
            out[key] = inv
    return out


async def latest_for_rules(db: AsyncSession, rule_names: list[str]) -> dict[str, Investigation]:
    """Most recent investigation per rule name, ANY status (used to detect an
    in-flight re-hunt for the Triaging… flag — NOT for the verdict badge).

    A backtest replay is left out: a running replay is not the rule's live
    triage, and a failed one is not the rule's last attempt."""
    return await _latest_by(db, Investigation.rule_name, rule_names, where=not_backtest())


async def latest_complete_for_rules(
    db: AsyncSession, rule_names: list[str], *, window_days: int | None = None
) -> dict[str, Investigation]:
    """Most recent verdict-bearing investigation per rule name that ended.

    Complete, or failed with a verdict that a person set
    (:func:`ended_with_verdict_sql`).

    This is the rule's STANDING VERDICT. Unlike :func:`latest_for_rules`, it skips
    running, failed and verdictless rows with no verdict of a person, so a later interrupted run (a
    re-hunt cancelled by a deploy, an errored run) never erases the verdict the
    rule already earned — the source of the "group says untriaged but its events
    are investigated/inherited" mismatch.

    It is the verdict of the rule-GROUP badge. One alert inherits from its own
    pair only (:func:`latest_for_pairs`). ``window_days`` bounds the verdict's
    age. The badge omits it, to reflect the rule's last disposition regardless
    of age. ``None`` = unbounded.
    """
    if not rule_names:
        return {}
    conds = [
        Investigation.rule_name.in_(rule_names),
        ended_with_verdict_sql(),
        Investigation.verdict.is_not(None),
        # A backtest replay is a measurement. As a standing verdict it put
        # replayed true positives on the Alerts grid and in the Dashboard's
        # true-positive count, and lent them to fresh alerts of the rule.
        not_backtest(),
    ]
    if window_days is not None:
        conds.append(Investigation.created_at >= utcnow() - timedelta(days=window_days))
    # Newest complete row PER RULE via a window function (see :func:`_latest_by`):
    # a global ORDER BY … LIMIT lets one noisy rule's recent rows evict every
    # other rule's standing verdict, so partition per rule and take rn == 1.
    ranked = (
        select(
            Investigation,
            func.row_number()
            .over(
                partition_by=Investigation.rule_name,
                order_by=(Investigation.created_at.desc(), Investigation.id.desc()),
            )
            .label("rn"),
        )
        .where(*conds)
        .subquery()
    )
    latest = aliased(Investigation, ranked)
    rows = (await db.scalars(select(latest).where(ranked.c.rn == 1))).all()
    out: dict[str, Investigation] = {}
    for inv in rows:
        if inv.rule_name and inv.rule_name not in out:
            out[inv.rule_name] = inv
    return out


async def verdict_counts_by_rule(
    db: AsyncSession, rule_names: list[str]
) -> dict[str, dict[str, int]]:
    """Per-rule verdict tallies over investigations that ended (detection tuning).

    A failed investigation counts when a person set its verdict: a true
    positive of an analyst must hold back the nomination of its rule.

    For each name in ``rule_names``, count how many of its
    verdict-bearing investigations landed each verdict. The shape is::

        {rule_name: {"true_positive": int, "false_positive": int,
                     "needs_more_info": int, "total": int}}

    Only rules with ≥1 such investigation appear in the result. ``total`` is
    the sum of the three buckets (any other verdict string is ignored, so the
    buckets always sum to ``total``). This is the FP-trend signal the noisy-rule
    nominator joins against the alert volume — a rule fired a lot and investigated
    mostly false-positive with zero true-positive is a mute candidate.
    """
    out: dict[str, dict[str, int]] = {}
    if not rule_names:
        return out
    rows = await db.execute(
        select(Investigation.rule_name, Investigation.verdict, func.count())
        .where(
            Investigation.rule_name.in_(rule_names),
            ended_with_verdict_sql(),
            Investigation.verdict.is_not(None),
        )
        .group_by(Investigation.rule_name, Investigation.verdict)
    )
    for rule_name, verdict, count in rows.all():
        if rule_name is None:
            continue
        # `inconclusive` is a terminal non-decision (self-consistency split) —
        # count it with needs_more_info so the FP-trend never reads it as a
        # committed verdict and the buckets still sum to `total`.
        bucket_verdict = "needs_more_info" if verdict == "inconclusive" else verdict
        if bucket_verdict not in _COUNTED_VERDICTS:
            continue
        bucket = out.setdefault(
            rule_name,
            {"true_positive": 0, "false_positive": 0, "needs_more_info": 0, "total": 0},
        )
        # += (not =): needs_more_info can receive two group-by rows (its own
        # + folded inconclusive). Identical to `=` for un-merged verdicts.
        bucket[bucket_verdict] += count
        bucket["total"] += count
    return out


async def verdict_counts_since(db: AsyncSession, cutoff: datetime) -> dict[str, int]:
    """Verdicts landed since *cutoff*, tallied by verdict across the whole table.

    The dashboard chat's posture line. Deliberately NOT ``list_recent(limit=N)``
    plus an in-Python tally: a capped scan reports a FLOOR as a total the moment
    a backlog drain completes more investigations than the cap, and the seed
    block states this number to the model as fact — a wrong-but-confident number
    in the anchor is the failure this project keeps paying for.

    A verdict-bearing row counts when its run ended with a verdict that can
    stand (:func:`ended_with_verdict_sql`): complete, or failed with the verdict
    of a person. The verdict that a model left on a failed run decides nothing,
    and neither does a running one. Verdict strings are returned as stored (no bucketing —
    unlike :func:`verdict_counts_by_rule`, whose three buckets have to sum to a
    total), so a new verdict value shows up here rather than vanishing.
    ``cutoff`` is naive UTC, matching ``created_at`` and :func:`utcnow`.
    """
    rows = await db.execute(
        select(Investigation.verdict, func.count())
        .where(
            ended_with_verdict_sql(),
            Investigation.verdict.is_not(None),
            Investigation.created_at >= cutoff,
        )
        .group_by(Investigation.verdict)
    )
    return {str(verdict): int(count) for verdict, count in rows.all()}


async def override_counts_by_rule(
    db: AsyncSession, rule_names: list[str]
) -> dict[str, dict[str, int]]:
    """Per-rule ANALYST-override tallies over investigations that ended (detection tuning).

    Where :func:`verdict_counts_by_rule` reads the AI verdict trend, this reads the
    HUMAN feedback: how often an analyst overrode a rule's verdict (via chat or a
    manual UI override) and in which direction. That is a stronger tuning signal
    than the AI verdict alone — a rule the analyst keeps correcting TO false-positive
    is institutional memory that it is benign. The shape is::

        {rule_name: {"overridden_to_fp": int, "overridden_to_tp": int,
                     "chat_resolved": int, "manual_resolved": int}}

    An analyst override is an investigation that ended, a failed one too, whose
    ``report["resolution"]`` carries ``resolved_via`` in ``{"chat", "manual"}``
    (stamped by :func:`resolve`). This is DELIBERATELY distinct from an E1.2
    pipeline_fallback, whose ``report["resolution"]`` carries ``provenance ==
    "pipeline_fallback"`` and NO ``resolved_via`` — so a synth-failure fallback is
    never miscounted as human feedback. ``overridden_to_fp`` counts corrections TO
    false-positive (current verdict is false_positive and the original was not);
    ``overridden_to_tp`` the mirror TO true-positive. Only rules with ≥1 analyst
    override appear in the result.

    ``report`` is a portable JSON column, so this loads the rows and inspects the
    resolution in Python rather than issuing a JSON-path query — bounded like
    :func:`verdict_counts_by_rule` (a small multiple of ``len(rule_names)``).
    """
    out: dict[str, dict[str, int]] = {}
    if not rule_names:
        return out
    # Bound PER RULE, not with a global LIMIT: a window function keeps each
    # rule's 25 most-recent completions so one noisy rule can't evict another
    # rule's overrides from the scan. Analyst overrides are rare relative to raw
    # completions, so 25 recent rows per rule covers the history that drives a
    # nomination.
    ranked = (
        select(
            Investigation,
            func.row_number()
            .over(
                partition_by=Investigation.rule_name,
                order_by=(Investigation.created_at.desc(), Investigation.id.desc()),
            )
            .label("rn"),
        )
        .where(
            Investigation.rule_name.in_(rule_names),
            ended_with_verdict_sql(),
            Investigation.verdict.is_not(None),
        )
        .subquery()
    )
    recent = aliased(Investigation, ranked)
    rows = (await db.scalars(select(recent).where(ranked.c.rn <= 25))).all()
    for inv in rows:
        if inv.rule_name is None:
            continue
        resolution = (inv.report or {}).get("resolution")
        if not isinstance(resolution, dict):
            continue
        resolved_via = resolution.get("resolved_via")
        # ONLY an analyst override counts. A pipeline_fallback stamps a resolution
        # with `provenance` and no `resolved_via`, so it is skipped here.
        if resolved_via not in ("chat", "manual"):
            continue
        bucket = out.setdefault(
            inv.rule_name,
            {
                "overridden_to_fp": 0,
                "overridden_to_tp": 0,
                "chat_resolved": 0,
                "manual_resolved": 0,
            },
        )
        if resolved_via == "chat":
            bucket["chat_resolved"] += 1
        else:
            bucket["manual_resolved"] += 1
        original = resolution.get("original_verdict")
        if inv.verdict == "false_positive" and original != "false_positive":
            bucket["overridden_to_fp"] += 1
        elif inv.verdict == "true_positive" and original != "true_positive":
            bucket["overridden_to_tp"] += 1
    return out


async def latest_for_alerts(db: AsyncSession, alert_ids: list[str]) -> dict[str, Investigation]:
    """Most recent investigation per alert _id (badge on event rows).

    A hunt-subject run is left out: it anchors on a cited document and is not
    that alert's run (:func:`is_hunt_subject`). A backtest replay is left out
    for the same reason: it is a measurement, and the alert grid, the drawer
    and the auto-triage sweep read this answer as the alert's live verdict.
    """
    return await _latest_by(
        db,
        Investigation.alert_es_id,
        alert_ids,
        where=and_(not_hunt_subject(), not_backtest()),
    )


class OwnVerdict(NamedTuple):
    """One verdict of an alert's own investigation."""

    id: str
    verdict: str
    # False for a failed investigation whose verdict a person set. It can hold
    # no record of an indicator or of an acknowledge.
    complete: bool


def newest_complete(runs: Iterable[OwnVerdict]) -> str | None:
    """The id of the newest complete investigation of ``runs``, the newest first.

    A hold that an investigation stored stays with it: a later one that
    failed read no indicator, so its verdict takes back no such hold.
    """
    return next((run.id for run in runs if run.complete), None)


async def complete_verdicts_for_alerts(
    db: AsyncSession, alert_ids: Sequence[str]
) -> dict[str, list[OwnVerdict]]:
    """Each investigation of each alert that ended with a verdict, the newest first.

    A complete investigation, or a failed one whose verdict a person set
    (:func:`ended_with_verdict_sql`). The group acknowledge read the older
    verdict without the second one, and closed an alert that an analyst called
    a true positive.

    :func:`latest_for_alerts` gives the newest row of any status, so a later
    investigation that failed, runs or was cancelled hides the verdict that
    the alert already has. A pipeline fallback is left out: it is a failure
    with a ``complete`` status. An older row holds no ``is_fallback`` mark, so
    its report decides.
    """
    found: list[tuple[str, OwnVerdict]] = []
    unmarked: list[str] = []
    wanted = sorted({a for a in alert_ids if a})
    for start in range(0, len(wanted), 500):
        rows = await db.execute(
            select(
                Investigation.id,
                Investigation.alert_es_id,
                Investigation.verdict,
                Investigation.is_fallback,
                Investigation.status,
            )
            .where(
                Investigation.alert_es_id.in_(wanted[start : start + 500]),
                ended_with_verdict_sql(),
                Investigation.is_fallback.isnot(True),
                not_hunt_subject(),
                not_backtest(),
            )
            .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        )
        for inv_id, alert_id, verdict, marked, status in rows.all():
            own = OwnVerdict(str(inv_id), str(verdict or ""), status == "complete")
            found.append((str(alert_id), own))
            if marked is None:
                unmarked.append(str(inv_id))
    fallbacks: set[str] = set()
    for start in range(0, len(unmarked), 500):
        reports = await db.execute(
            select(Investigation.id, Investigation.report).where(
                Investigation.id.in_(unmarked[start : start + 500])
            )
        )
        fallbacks.update(str(i) for i, report in reports.all() if is_pipeline_fallback(report))
    out: dict[str, list[OwnVerdict]] = {}
    for alert_id, own in found:
        if own.id not in fallbacks:
            out.setdefault(alert_id, []).append(own)
    return out


@dataclass(frozen=True)
class FailedRuns:
    """The failed runs of one alert after its newest real verdict.

    ``last_at`` is naive UTC, the clock of the store.
    """

    count: int
    last_at: datetime


async def failed_runs_for_alerts(
    db: AsyncSession,
    alert_ids: list[str],
    *,
    failed_since: Mapping[str, datetime] | None = None,
) -> dict[str, FailedRuns]:
    """How often each alert failed since its newest real verdict.

    The retry budget of Auto-Investigate reads this count. A failure is an
    ``error`` run or a pipeline fallback. A cancelled, interrupted or running
    run costs no retry. A real verdict is a run that ended
    (:func:`ended_with_verdict_sql`), is not a fallback and has a verdict that
    is not blank. It resets the count. A time in
    ``failed_since`` (naive UTC) also resets the count of its alert: the error
    class of that alert healed in this process. Every starter counts: the
    scheduler, Bulk Investigate and Re-run. Hunt-subject runs and backtest
    replays are not the alert's own runs. An alert with no failure is absent.

    blocks_rehunt does not read this. A failed run stays re-huntable, and this
    count only sets how long the sweep waits before it runs the alert again.
    """
    ids = list(dict.fromkeys(a for a in alert_ids if a))
    if not ids:
        return {}
    when = func.coalesce(Investigation.finished_at, Investigation.created_at)
    own_runs = and_(Investigation.alert_es_id.in_(ids), not_hunt_subject(), not_backtest())
    verdict_rows = await db.execute(
        select(Investigation.alert_es_id, func.max(when))
        .where(
            own_runs,
            ended_with_verdict_sql(),
            Investigation.is_fallback.isnot(True),
            ~_blank_verdict_sql(),
        )
        .group_by(Investigation.alert_es_id)
    )
    newest_verdict: dict[str, datetime] = {aid: at for aid, at in verdict_rows.all() if at}
    failure_rows = await db.execute(
        select(Investigation.alert_es_id, when).where(
            own_runs,
            or_(
                Investigation.status == "error",
                and_(Investigation.status == "complete", Investigation.is_fallback.is_(True)),
            ),
        )
    )
    out: dict[str, FailedRuns] = {}
    for aid, at in failure_rows.all():
        if at is None:
            continue
        floor = newest_verdict.get(aid)
        if floor is not None and at <= floor:
            continue
        healed = (failed_since or {}).get(aid)
        if healed is not None and at <= healed:
            continue
        prior = out.get(aid)
        out[aid] = (
            FailedRuns(count=1, last_at=at)
            if prior is None
            else FailedRuns(count=prior.count + 1, last_at=max(prior.last_at, at))
        )
    return out


async def standing_for_alerts(
    db: AsyncSession, alert_ids: list[str], *, skip_fallback: bool = False
) -> dict[str, Investigation]:
    """The newest run per alert whose verdict stands: its standing verdict.

    A complete run with a verdict, or a failed one whose verdict a person set
    (:func:`ended_with_verdict_sql`).

    The per-alert twin of :func:`latest_complete_for_rules`. A rule-keyed
    reader finds the newest run OF THE RULE NAME, and a newer run of the same
    alert can carry another name: a lead promotion of the alert is named for
    the lead. The Alerts row then opened a run its own page called superseded
    (dogfood 2026-10-19, R2-D3). Same filters as :func:`latest_for_alerts`,
    plus the complete-and-verdict rule of the standing verdict.

    ``skip_fallback`` leaves pipeline fallbacks out, for a reader that ranks
    verdicts: the verdict mix of an Alerts row leaves them out, so a later
    fallback must not replace the run that the mix ranks.
    """
    where = and_(
        ended_with_verdict_sql(),
        Investigation.verdict.is_not(None),
        not_hunt_subject(),
        not_backtest(),
    )
    if skip_fallback:
        where = and_(where, Investigation.is_fallback.isnot(True))
    return await _latest_by(db, Investigation.alert_es_id, alert_ids, where=where)


# The ``resolved_via`` values :func:`resolve` stamps for a person's verdict: a
# chat proposal the analyst applied, and a manual override from the UI. A
# pipeline fallback stamps a resolution too, with no ``resolved_via``, and is
# never an analyst verdict.
ANALYST_RESOLUTIONS = ("chat", "manual")


@dataclass(frozen=True)
class AnalystVerdict:
    """The verdict a person set on an alert, and the run it was set on."""

    investigation_id: str
    alert_es_id: str
    verdict: str
    resolved_via: str
    resolved_by: str | None
    resolved_at: str | None
    rationale: str | None


def analyst_resolution(inv: Any) -> dict[str, Any] | None:
    """The run's resolution when a person set its verdict, else None."""
    report = getattr(inv, "report", None)
    resolution = report.get("resolution") if isinstance(report, dict) else None
    if not isinstance(resolution, dict):
        return None
    if resolution.get("resolved_via") not in ANALYST_RESOLUTIONS:
        return None
    return resolution


async def verdict_persons(db: AsyncSession, inv_ids: Sequence[str]) -> dict[str, str]:
    """The person who set the verdict of each investigation, by its id.

    An investigation whose verdict soc-ai set is not in the answer. The read
    takes two values of the report. A caller of :func:`latest_for_pairs` holds
    rows with no report, and asks here for the few rows that it shows.
    """
    ids = sorted({i for i in inv_ids if i})
    if not ids:
        return {}
    resolution = Investigation.report["resolution"]
    rows = await db.execute(
        select(Investigation.id, resolution["resolved_by"].as_string()).where(
            Investigation.id.in_(ids),
            resolution["resolved_via"].as_string().in_(ANALYST_RESOLUTIONS),
        )
    )
    return {inv_id: by for inv_id, by in rows if by}


async def analyst_verdicts_for_alerts(
    db: AsyncSession, alert_ids: Sequence[str]
) -> dict[str, AnalystVerdict]:
    """The standing analyst verdict per alert, over EVERY run of the alert.

    The newest analyst resolution wins, by ``resolved_at``. The answer is NOT
    the alert's latest run. A re-run lands a newer model verdict over the run
    the analyst corrected, and the dogfood of 2026-10-19 (R2-D1) shows the cost:
    the analyst set true positive, a re-run reached false positive, and the
    auto-acknowledge closed the alert in Security Onion. A reader that asks only
    the latest run cannot see the analyst at all.

    A hunt-subject run is left out. Its ``alert_es_id`` names a cited document,
    and a verdict about a hunt is not a verdict about that document. A backtest
    replay stays in: an analyst who overrides a replay states a verdict about
    the alert, and every caller of this function only ever holds a write back.
    """
    keys = sorted({a for a in alert_ids if a})
    if not keys:
        return {}
    resolved_via = Investigation.report["resolution"]["resolved_via"].as_string()
    rows = (
        await db.scalars(
            select(Investigation).where(
                Investigation.alert_es_id.in_(keys),
                resolved_via.in_(ANALYST_RESOLUTIONS),
                not_hunt_subject(),
            )
        )
    ).all()
    out: dict[str, AnalystVerdict] = {}
    ranks: dict[str, tuple[str, str, str]] = {}
    for inv in rows:
        resolution = analyst_resolution(inv)
        if resolution is None or not inv.verdict:
            continue
        resolved_at = resolution.get("resolved_at")
        rank = (
            str(resolved_at or ""),
            inv.created_at.isoformat() if inv.created_at else "",
            inv.id,
        )
        if inv.alert_es_id in ranks and ranks[inv.alert_es_id] >= rank:
            continue
        ranks[inv.alert_es_id] = rank
        out[inv.alert_es_id] = AnalystVerdict(
            investigation_id=inv.id,
            alert_es_id=inv.alert_es_id,
            verdict=inv.verdict,
            resolved_via=str(resolution.get("resolved_via")),
            resolved_by=resolution.get("resolved_by"),
            resolved_at=str(resolved_at) if resolved_at else None,
            rationale=inv.rationale,
        )
    return out


_TRUE_POSITIVE = "true_positive"


def _change_from_true_positive(change: Any) -> bool:
    """Whether a stored ``verdict_change`` starts any of its steps at true positive."""
    if not isinstance(change, dict):
        return False
    entries: list[Any] = [change]
    steps = change.get("steps")
    if isinstance(steps, list):
        entries.extend(steps)
    return any(
        isinstance(e, dict) and _TRUE_POSITIVE in (e.get("from_verdict"), e.get("fromVerdict"))
        for e in entries
    )


async def earlier_true_positive_runs(
    db: AsyncSession, alert_ids: Sequence[str], *, exclude_ids: Sequence[str] = ()
) -> dict[str, str]:
    """Per alert, the id of the newest run of it that leaned true positive.

    A run leans true positive when its final verdict is true positive, when
    its report keeps a ``local_verdict`` of true positive, when a step of its
    ``verdict_change`` starts at true positive, or when an Oracle adjudication
    of it answered true positive. The production run of 2026-11-13 is the
    shape: the model said true positive, an evidence gate lowered it to needs
    more info, and a later run of the alert reached false positive and was
    acknowledged in Security Onion with no person.

    Only a run with a verdict counts. A run that failed with no verdict leans
    neither way. The run that asks is still running and holds no verdict until
    its recorder finalizes it, so it never answers for itself. A hunt-subject
    run, a backtest replay and a synthetic-evaluation run are left out: none
    of them is a verdict about the live alert. ``exclude_ids`` leaves out more
    runs by id.

    ONE statement for the whole batch: the inheritance fan-out asks for
    hundreds of alerts at once.
    """
    keys = sorted({a for a in alert_ids if a})
    if not keys:
        return {}
    oracle_true_positive = (
        select(InvestigationEvent.id)
        .where(
            InvestigationEvent.investigation_id == Investigation.id,
            InvestigationEvent.kind == "oracle_adjudication",
            InvestigationEvent.payload["oracle_verdict"].as_string() == _TRUE_POSITIVE,
        )
        .exists()
        .label("oracle_true_positive")
    )
    conds: list[Any] = [
        Investigation.alert_es_id.in_(keys),
        Investigation.verdict.is_not(None),
        not_hunt_subject(),
        not_backtest(),
        Investigation.is_synth_eval.isnot(True),
    ]
    excluded = sorted({i for i in exclude_ids if i})
    if excluded:
        conds.append(Investigation.id.not_in(excluded))
    rows = await db.execute(
        select(
            Investigation.id,
            Investigation.alert_es_id,
            Investigation.verdict,
            Investigation.report["local_verdict"].as_string(),
            Investigation.report["verdict_change"],
            oracle_true_positive,
        )
        .where(*conds)
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
    )
    out: dict[str, str] = {}
    for inv_id, alert_id, verdict, local_verdict, change, oracle in rows.all():
        if alert_id in out:
            continue
        if (
            _TRUE_POSITIVE in (verdict, local_verdict)
            or bool(oracle)
            or _change_from_true_positive(change)
        ):
            out[str(alert_id)] = str(inv_id)
    return out


async def latest_replays_for_alerts(
    db: AsyncSession, alert_ids: list[str]
) -> dict[str, Investigation]:
    """Most recent backtest replay per alert _id.

    The backtest reads its own verdict back with this. Every other reader asks
    :func:`latest_for_alerts`, which leaves the replays out.
    """
    return await _latest_by(
        db,
        Investigation.alert_es_id,
        alert_ids,
        where=and_(not_hunt_subject(), ~not_backtest()),
    )


async def complete_for_alert(db: AsyncSession, alert_id: str) -> Investigation | None:
    """The most recent COMPLETED investigation for *alert_id*, or None.

    Distinct from :func:`latest_for_alerts`, which returns the newest row of ANY
    status. The demo replay reuse guard needs "does a completed replay row exist
    for this alert" independent of a newer non-complete row: a client that aborts
    the inline ``/investigate`` SSE mid-stream lands an ``error`` row that would
    otherwise become the latest and defeat a latest-based reuse check, so each
    abort would both add a row and force the next post to persist a fresh one.
    Querying the completed set directly closes that.
    """
    q = (
        select(Investigation)
        .where(
            Investigation.alert_es_id == alert_id,
            Investigation.status == "complete",
            # A hunt-subject run anchors on a cited document. It is not a
            # completed run OF this alert.
            not_hunt_subject(),
        )
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .limit(1)
    )
    return (await db.scalars(q)).first()


async def latest_for_finding(
    db: AsyncSession, hunt_id: str, finding_ordinal: int
) -> Investigation | None:
    """Newest investigation promoted from this exact finding — the promotion
    route's idempotency probe (re-promoting returns it instead of spawning a
    duplicate). May return rows whose hunt has since been deleted: hunt_id has
    no FK on purpose, so the provenance link can dangle."""
    # scalars().first() rather than db.scalar(): identical result, but typed
    # (db.scalar returns Any under mypy --strict) and it matches the module's
    # other single-row readers.
    rows = await db.scalars(
        select(Investigation)
        .where(
            Investigation.hunt_id == hunt_id,
            Investigation.finding_ordinal == finding_ordinal,
        )
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .limit(1)
    )
    return rows.first()


async def known_event_times(db: AsyncSession, alert_ids: Sequence[str]) -> dict[str, datetime]:
    """The time of each document that an investigation judged, as naive UTC.

    A grid lookup by id searches a window around this time
    (:mod:`soc_ai.so_client.id_lookup`). The time of a run is the first two
    sources of :func:`soc_ai.store.event_at.decide`: the settled event time
    of the report, else the time of the stored alert. ``event_at`` itself is
    not read, because its last source is the start of the run, and a window
    around the time when soc-ai investigated can miss an older document. The
    earliest time of the runs over an id wins. An id with no time has no
    entry. Two queries at most.
    """
    ids = sorted({i for i in alert_ids if i})
    if not ids:
        return {}
    rows = await db.execute(
        select(
            Investigation.id,
            Investigation.alert_es_id,
            Investigation.report[event_at_rule.EVENT_TIME_KEY].as_string(),
        ).where(Investigation.alert_es_id.in_(ids))
    )
    out: dict[str, datetime] = {}

    def keep(alert_id: str, at: datetime) -> None:
        if alert_id not in out or at < out[alert_id]:
            out[alert_id] = at

    need: dict[str, str] = {}
    for run_id, alert_id, raw in rows.all():
        at = event_at_rule.parse_time(raw)
        if at is not None:
            keep(str(alert_id), at)
        else:
            need[str(run_id)] = str(alert_id)
    for run_id, at in (await alert_event_times(db, list(need))).items():
        keep(need[run_id], at)
    return out


async def lookup_times(maker: Any, alert_ids: Iterable[str]) -> dict[str, datetime]:
    """:func:`known_event_times` in a session of its own. A store failure gives no time.

    A grid reader calls it before a lookup by id. An id with no time is
    searched with no window, as before, so a store that does not answer
    makes the lookup slower and never changes its answer.
    """
    ids = [i for i in dict.fromkeys(alert_ids) if i]
    if maker is None or not ids:
        return {}
    try:
        async with maker() as db:
            return await known_event_times(db, ids)
    except Exception:
        _LOGGER.warning(
            "The store did not give the event times of %d documents.", len(ids), exc_info=True
        )
        return {}


async def lookup_time(maker: Any, alert_id: str | None) -> datetime | None:
    """:func:`lookup_times` for one document, or None."""
    if not alert_id:
        return None
    return (await lookup_times(maker, [alert_id])).get(alert_id)


async def hunt_anchor_ids(db: AsyncSession, alert_ids: Sequence[str]) -> set[str]:
    """Subset of *alert_ids* that anchor at least one promoted investigation.

    A promoted hunt finding's ``alert_es_id`` is a cited telemetry document,
    not a Security Onion alert — there is nothing in SO to ack/escalate, ever.
    A promoted lead anchors the same way and lands ``kind='lead'`` with the
    hunt as its subject, so the test is :data:`PROMOTED_KINDS` or a hunt
    subject, never ``'hunt'`` alone. The SO-write guards key off THIS check
    (the anchor document itself) rather than a row's own ``kind``, so a fresh
    non-hunt investigation opened over the same anchor (a re-investigation via
    ``POST /investigate``) cannot launder the document past the hunt-kind
    refusal.
    """
    ids = [i for i in alert_ids if i]
    if not ids:
        return set()
    rows = await db.scalars(
        select(Investigation.alert_es_id).where(
            or_(Investigation.kind.in_(PROMOTED_KINDS), ~not_hunt_subject()),
            Investigation.alert_es_id.in_(ids),
        )
    )
    return set(rows.all())


async def hunt_anchor_kinds(db: AsyncSession, alert_ids: Sequence[str]) -> dict[str, str]:
    """The ids of :func:`hunt_anchor_ids`, each with the promotion that anchors it.

    The value is "lead" when a promoted lead anchors the id, else "finding".
    The action rule names the promotion in its sentence: the row of a real
    alert that a promoted lead anchors read "A promoted finding has no
    Security Onion alert to act on." (dogfood 2026-10-20, V3-N3).
    """
    ids = [i for i in alert_ids if i]
    if not ids:
        return {}
    rows = await db.execute(
        select(Investigation.alert_es_id, Investigation.kind).where(
            or_(Investigation.kind.in_(PROMOTED_KINDS), ~not_hunt_subject()),
            Investigation.alert_es_id.in_(ids),
        )
    )
    out: dict[str, str] = {}
    for alert_id, kind in rows.all():
        if not alert_id:
            continue
        if kind == "lead" or out.get(alert_id) == "lead":
            out[alert_id] = "lead"
        else:
            out[alert_id] = "finding"
    return out


async def latest_per_finding(db: AsyncSession, hunt_id: str) -> dict[int, Investigation]:
    """Newest investigation per promoted finding of one hunt — the hunt page's
    per-card promotion state. One indexed query; first row seen per ordinal
    wins (newest-first ordering).

    Column-scoped via ``load_only``: the caller (the hunt detail's per-finding
    card) renders id / status / verdict / confidence and nothing else, and
    GET /hunts/{id} is polled by the SPA — loading every promotion row's
    ``report``/``summary`` blob would deserialize megabytes per tick to answer
    four scalars. ``raiseload=True`` makes an accidental read of an unloaded
    column a loud error instead of a silent async lazy-load.
    """
    rows = await db.scalars(
        select(Investigation)
        .options(_finding_card_columns())
        .where(Investigation.hunt_id == hunt_id, Investigation.finding_ordinal.is_not(None))
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
    )
    out: dict[int, Investigation] = {}
    for inv in rows:
        ordinal = inv.finding_ordinal
        if ordinal is not None and ordinal not in out:
            out[ordinal] = inv
    return out


def _finding_card_columns() -> Any:
    """The columns a finding card reads. The blob columns stay unloaded."""
    return load_only(
        Investigation.id,
        Investigation.hunt_id,
        Investigation.finding_ordinal,
        Investigation.status,
        Investigation.verdict,
        Investigation.confidence,
        Investigation.is_fallback,
        # The run half of the needs-you rule reads these two scalars
        # (soc_ai.api.webui.action_rules.run_requests).
        Investigation.is_synth_eval,
        Investigation.started_by,
        Investigation.created_at,
        raiseload=True,
    )


async def finding_runs_by_id(db: AsyncSession, ids: Sequence[str]) -> dict[str, Investigation]:
    """The finding-card columns of the named runs, keyed by id.

    The hunt page reads a reused investigation through it: the run belongs to
    another hunt, so :func:`latest_per_finding` does not see it.
    """
    wanted = sorted({i for i in ids if i})
    if not wanted:
        return {}
    rows = await db.scalars(
        select(Investigation).options(_finding_card_columns()).where(Investigation.id.in_(wanted))
    )
    return {inv.id: inv for inv in rows}


def blocks_rehunt(inv: Investigation) -> bool:
    """Whether a prior investigation should suppress starting a NEW hunt for its
    alert. Only an in-flight (``running``) or genuinely finished (``complete``)
    run blocks; an ``error`` or ``cancelled`` run produced no usable verdict and
    must stay re-huntable — otherwise an errored investigation silently locks the
    alert out of triage forever (the cause of the "selected 2, only 1 ran" bug).

    A failed run whose verdict a person set blocks too (decision E-26): the alert
    has its answer, and a sweep that investigated it again would replace the
    verdict of the analyst with no press of a person.

    A pipeline fallback is that same shape wearing a ``complete`` status. It is
    written when the synth path raises — model truncation, a gateway 5xx, schema
    validation exhausted — and it stores a placeholder ``needs_more_info`` the
    pipeline never reasoned to. So it is a failure by every measure except the
    status column, and it must not block either.

    This was the "pipeline errors that never heal" report. The two halves of the
    product disagreed: the investigations list counted a fallback as needing a
    retry (:func:`_needs_retry`, ``fallback or noVerdict``), while this predicate
    counted it as finished and the sweep skipped its alert as ``already_triaged``.
    On the home deployment nine alerts sat in exactly that gap — permanently
    listed as needing attention, permanently ineligible for the only thing that
    would clear them. Both halves now read a failure the same way.
    """
    if inv.status == "running":
        return True
    if inv.status != "complete":
        return failed_with_analyst_verdict(inv)
    # Either source of truth: the column is stamped at finalize, the report is
    # the canonical predicate every other consumer derives from. A row written
    # before the column existed carries the marker only in the report.
    return not (inv.is_fallback is True or is_pipeline_fallback(inv.report))


# How far back the one-investigation-per-subject rule looks for a run to reuse.
SUBJECT_REUSE_DAYS = 7
# The key of the hunt-independent subject fingerprint in ``subject_json``
# (soc_ai.hunting.findings.subject_fingerprint). The promotion of a finding
# writes it, so a later hunt that finds the same subject can name the run.
SUBJECT_FINGERPRINT_KEY = "subject_fingerprint"


async def reusable_for_subject(
    db: AsyncSession,
    *,
    alert_id: str | None,
    fingerprint: str | None,
    is_synth_eval: bool = False,
    now: datetime | None = None,
    window_days: int = SUBJECT_REUSE_DAYS,
    exclude_hunt_id: str | None = None,
) -> Investigation | None:
    """A running or complete investigation of the same subject, or None.

    One investigation per subject. A run matches when it started in the last
    ``window_days`` days and either investigated the same alert or carries the
    same subject fingerprint. The alert test reads an alert run only: a
    hunt-subject run holds a cited document as its time anchor, and that
    document is not its subject (:func:`is_hunt_subject`).

    ``exclude_hunt_id`` keeps the runs of that hunt out of the fingerprint
    match. Two findings of one hunt make two claims, so a sibling's run never
    answers for another finding of the same hunt (change E). A run of another
    hunt still matches. The default keeps the match for every other caller.

    A run that cannot answer is never reused: a failed run with no verdict of
    a person, a pipeline fallback (:func:`blocks_rehunt`) and a backtest replay
    (:func:`not_backtest`). A synthetic-evaluation run matches only a
    synthetic-evaluation caller, and a real run only a real caller.
    """
    clauses: list[Any] = []
    if alert_id:
        clauses.append(and_(Investigation.alert_es_id == alert_id, not_hunt_subject()))
    if fingerprint:
        same_fingerprint = (
            Investigation.subject_json[SUBJECT_FINGERPRINT_KEY].as_string() == fingerprint
        )
        if exclude_hunt_id:
            same_fingerprint = and_(
                same_fingerprint,
                or_(Investigation.hunt_id.is_(None), Investigation.hunt_id != exclude_hunt_id),
            )
        clauses.append(same_fingerprint)
    if not clauses:
        return None
    cutoff = (now or utcnow()) - timedelta(days=window_days)
    rows = await db.scalars(
        select(Investigation)
        .where(
            or_(*clauses),
            Investigation.created_at >= cutoff,
            stands_sql(),
            not_backtest(),
            Investigation.is_synth_eval == bool(is_synth_eval),
        )
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .limit(20)
    )
    for inv in rows.all():
        if blocks_rehunt(inv):
            return inv
    return None


# How many runs of hunt findings the restatement rule reads, newest first.
RESTATE_CANDIDATES_MAX = 200


class FindingRunRef(NamedTuple):
    """One run of a hunt finding, by the finding it was opened for."""

    id: str
    hunt_id: str
    ordinal: int
    status: str


def is_settled_true_positive(ended: Any, verdict: Any, is_fallback: Any) -> bool:
    """Whether a run ended with the verdict true positive.

    The one test of the restatement rule. ``ended`` is the answer of
    :func:`ended_with_verdict_sql` for the run. A run that still runs, a failed
    run with no verdict of a person, a pipeline fallback and every other
    verdict fail it.
    """
    return bool(ended) and is_fallback is not True and verdict == "true_positive"


def _latest_of_each_finding(rows: Sequence[Any]) -> dict[tuple[str, int], Any]:
    """The run that answers for each finding, of ``rows`` with the newest first.

    The latest run of the group. One that failed takes no place from a verdict
    that a person set, unless a person set its own verdict too. The hunt page
    keeps that verdict (``hunts.takes_the_finding``), and a link to the finding
    must read the same one. A row holds ``person``
    (:func:`analyst_verdict_sql`). The groups keep the order of their newest run.
    """
    out: dict[tuple[str, int], Any] = {}
    closed: set[tuple[str, int]] = set()
    for row in rows:
        group = (str(row.hunt_id), int(row.finding_ordinal))
        if group in closed:
            continue
        failed = row.status not in _LIVE_STATUSES and not row.person
        if group not in out or row.person:
            out[group] = row
        if not failed:
            closed.add(group)
    return out


async def confirmed_finding_runs(
    db: AsyncSession,
    *,
    is_synth_eval: bool = False,
    exclude_hunt_id: str | None = None,
    now: datetime | None = None,
    window_days: int = SUBJECT_REUSE_DAYS,
    limit: int = RESTATE_CANDIDATES_MAX,
) -> list[FindingRunRef]:
    """The hunt findings whose latest run is a true positive, newest first.

    The promotion of a finding reads them to find the finding it restates
    (:func:`soc_ai.hunting.finding_match.restates`). The runs of one finding
    of one hunt form a group, and a Re-run adds a run to it. Only the latest
    run of a group answers, and only when it ended with the verdict true
    positive, read live from the row, so an analyst override counts, on a
    failed run too (:func:`_latest_of_each_finding`). A group whose latest run
    is a false positive, needs more info, inconclusive, running or failed with
    no verdict of a person gives no entry. A link to such a run would bury the
    claim of the later finding for the whole look-back.

    The look-back is ``window_days`` on the start of the latest run. A
    backtest replay is no run of a finding. A synthetic-evaluation run matches
    only a synthetic-evaluation caller. ``exclude_hunt_id`` keeps the findings
    of that hunt out: two findings of one hunt make two claims.
    """
    clauses: list[Any] = [
        Investigation.hunt_id.is_not(None),
        Investigation.finding_ordinal.is_not(None),
        Investigation.created_at >= (now or utcnow()) - timedelta(days=window_days),
        not_backtest(),
        Investigation.is_synth_eval == bool(is_synth_eval),
    ]
    if exclude_hunt_id:
        clauses.append(Investigation.hunt_id != exclude_hunt_id)
    rows = await db.execute(
        select(
            Investigation.id,
            Investigation.hunt_id,
            Investigation.finding_ordinal,
            Investigation.status,
            Investigation.verdict,
            Investigation.is_fallback,
            analyst_verdict_sql().label("person"),
            ended_with_verdict_sql().label("ended"),
        )
        .where(*clauses)
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .limit(max(1, limit))
    )
    return [
        FindingRunRef(str(r.id), hunt_id, ordinal, str(r.status))
        for (hunt_id, ordinal), r in _latest_of_each_finding(rows.all()).items()
        if is_settled_true_positive(r.ended, r.verdict, r.is_fallback)
    ]


class LiveRun(NamedTuple):
    """The latest run of one hunt finding, as a link to that finding reads it.

    ``ended`` is the answer of :func:`ended_with_verdict_sql`: the run is
    complete, or it failed and a person set its verdict.
    """

    id: str
    status: str
    verdict: str | None
    confidence: float | None
    is_fallback: bool
    ended: bool

    @property
    def answers(self) -> bool:
        return is_settled_true_positive(self.ended, self.verdict, self.is_fallback)


async def latest_finding_runs(
    db: AsyncSession, groups: Iterable[tuple[str, int]]
) -> dict[tuple[str, int], LiveRun]:
    """The latest run of each ``(hunt id, finding ordinal)``, read live.

    A finding that restates an earlier finding stores the run that answered
    when the hunt ran. A Re-run of the earlier finding, or an analyst
    override, changes the answer after that. Every reader of such a link asks
    here, so the link follows the earlier finding and never a replaced run
    (:func:`_latest_of_each_finding`). A backtest replay is no run of a finding.
    """
    wanted = {(str(h), int(o)) for h, o in groups if h}
    if not wanted:
        return {}
    rows = await db.execute(
        select(
            Investigation.id,
            Investigation.hunt_id,
            Investigation.finding_ordinal,
            Investigation.status,
            Investigation.verdict,
            Investigation.confidence,
            Investigation.is_fallback,
            analyst_verdict_sql().label("person"),
            ended_with_verdict_sql().label("ended"),
        )
        .where(
            Investigation.hunt_id.in_({h for h, _o in wanted}),
            Investigation.finding_ordinal.is_not(None),
            not_backtest(),
        )
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
    )
    return {
        group: LiveRun(
            str(r.id),
            str(r.status or ""),
            r.verdict,
            r.confidence,
            bool(r.is_fallback),
            bool(r.ended),
        )
        for group, r in _latest_of_each_finding(rows.all()).items()
        if group in wanted
    }


async def delete(db: AsyncSession, inv_id: str) -> bool:
    """Delete an investigation and its events + chat messages in one transaction.

    Returns True if the investigation existed (and was removed), False otherwise.
    Used by the admin "delete investigation" action to clear broken/orphaned runs.
    """
    inv = await db.get(Investigation, inv_id)
    if inv is None:
        return False
    await db.execute(
        sa_delete(InvestigationEvent).where(InvestigationEvent.investigation_id == inv_id)
    )
    await db.execute(sa_delete(ChatMessage).where(ChatMessage.investigation_id == inv_id))
    # The chat thread was projected into chat_memory (dual-write in
    # soc_ai.store.chat) — remove it in the same transaction so a deleted
    # investigation can't keep echoing into future prompts via retrieval.
    await chat_memory.delete_thread(db, inv_id)
    await db.delete(inv)
    await db.commit()
    return True


async def list_recent(
    db: AsyncSession,
    *,
    status: str | None = None,
    limit: int = 100,
    archived: ArchivedMode = "exclude",
) -> list[Investigation]:
    """Return investigations ordered by created_at desc, with optional status filter.

    ``archived`` keeps the live rows (``exclude``, the default), the archived
    rows (``only``) or both (``include``).
    """
    q = select(Investigation).order_by(Investigation.created_at.desc(), Investigation.id.desc())
    if status is not None:
        q = q.where(Investigation.status == status)
    archive_cond = archived_cond(Investigation, archived)
    if archive_cond is not None:
        q = q.where(archive_cond)
    q = q.limit(limit)
    return list((await db.scalars(q)).all())


class NotifRow(NamedTuple):
    """The scalar columns the /notifications bell reads from an investigation.

    The bell renders id / rule_name / verdict / status / the two timestamps /
    the synth-eval marker and nothing else — never the ``report`` JSON blob.
    Selecting exactly these keeps the app's hottest poll from materializing a
    report column it discards, the way :class:`RunRef` does for primacy.
    ``is_synth_eval`` rides along because the bell DISPLAYS the row ("Verdict
    true_positive: <rule>") — a marked run's entry must carry the marker out to
    the wire like every other surface that shows the row.
    """

    id: str
    rule_name: str | None
    verdict: str | None
    status: str
    created_at: datetime
    finished_at: datetime | None
    is_synth_eval: bool
    error_dismissed_at: datetime | None
    # A pipeline fallback completes with a placeholder verdict. The bell shows
    # it as a failed triage.
    is_fallback: bool | None
    # The time of the event of the run (migration 0072). A verdict row about
    # an older event states its date. LAST: NotifRow(*row) is positional.
    event_at: datetime | None = None


_NOTIF_COLUMNS = (
    Investigation.id,
    Investigation.rule_name,
    Investigation.verdict,
    Investigation.status,
    Investigation.created_at,
    Investigation.finished_at,
    Investigation.is_synth_eval,
    Investigation.error_dismissed_at,
    Investigation.is_fallback,
    Investigation.event_at,
)


def _notification_conds(
    *,
    status: str | None,
    finished_since: datetime | None,
    no_verdict: bool,
    exclude_dismissed: bool,
    exclude_dismissed_fallbacks: bool,
    primary_only: bool,
    exclude_authorized: bool,
    false_positives: bool | None,
    finished_after: datetime | None,
    finished_until: datetime | None = None,
    archived: ArchivedMode = "include",
) -> list[Any]:
    """The WHERE terms of :func:`list_recent_notifications` and its count."""
    # A backtest replay sends no notification. One backtest is up to 50
    # replays, and each one landed in the bell as a verdict to read.
    conds: list[Any] = [not_backtest()]
    if status is not None:
        conds.append(_display_status_sql() == status)
        if status != "error":
            # Redundant, and kept on purpose. 'error' is the only display status
            # a row can reach from a DIFFERENT stored value, so for every other
            # one the raw column is an exact restatement of the CASE, and a plain
            # equality is what the (status, created_at) index can serve.
            # Without it the bell's two hot queries, polled every 15s by every
            # open tab, would fall back to scanning the table.
            conds.append(Investigation.status == status)
    if no_verdict:
        conds.append(_blank_verdict_sql())
    if exclude_dismissed:
        conds.append(Investigation.error_dismissed_at.is_(None))
    if exclude_dismissed_fallbacks:
        conds.append(
            or_(
                Investigation.is_fallback.isnot(True),
                Investigation.error_dismissed_at.is_(None),
            )
        )
    if primary_only:
        # A failed run that a later run of the same alert replaced is history,
        # not a standing fault. See :func:`superseded_sql`.
        conds.append(~superseded_sql())
    if exclude_authorized:
        conds.append(~authorized_activity.holds_sql())
    if false_positives is not None:
        real_fp = and_(
            Investigation.verdict == "false_positive",
            Investigation.is_fallback.isnot(True),
        )
        conds.append(real_fp if false_positives else or_(~real_fp, Investigation.verdict.is_(None)))
    if finished_since is not None:
        conds.append(Investigation.finished_at >= finished_since)
    if finished_after is not None:
        conds.append(Investigation.finished_at > finished_after)
    if finished_until is not None:
        conds.append(Investigation.finished_at <= finished_until)
    archive_cond = archived_cond(Investigation, archived)
    if archive_cond is not None:
        conds.append(archive_cond)
    return conds


def _undismissed(q: Any, username: str, *, status: str | None, clock: Any) -> Any:
    """*q* without the runs whose notification ``username`` dismissed.

    The bell folds the same failure of one rule into one row with the id of
    the newest one (``routes_meta._fold_same_failures``), so the dismissal of
    the newest failure of a rule hides the older ones too. A pipeline fallback
    has another title than a run with no verdict, so the two do not fold.
    """
    if status == VERDICTS_RUNNING:
        return q.where(~notification_states.dismissed_sql(username, "inv:", Investigation.id))
    failed = true() if status == "error" else Investigation.is_fallback.is_(True)
    subject = func.coalesce(func.nullif(Investigation.rule_name, ""), Investigation.id)
    runs = q.add_columns(
        failed.label("failed"),
        func.first_value(Investigation.id)
        .over(
            partition_by=(failed, subject),
            order_by=(clock.desc(), Investigation.id.desc()),
        )
        .label("newest"),
    ).subquery()
    shown = or_(
        and_(
            runs.c.failed,
            ~notification_states.dismissed_sql(username, "inv-failed:", runs.c.id),
            ~notification_states.dismissed_sql(username, "inv-failed:", runs.c.newest),
        ),
        and_(
            ~runs.c.failed,
            ~notification_states.dismissed_sql(username, "inv-done:", runs.c.id),
        ),
    )
    return q.where(Investigation.id.in_(select(runs.c.id).where(shown)))


async def list_recent_notifications(
    db: AsyncSession,
    *,
    status: str | None = None,
    limit: int = 100,
    finished_since: datetime | None = None,
    no_verdict: bool = False,
    exclude_dismissed: bool = False,
    exclude_dismissed_fallbacks: bool = False,
    primary_only: bool = False,
    exclude_authorized: bool = False,
    false_positives: bool | None = None,
    finished_after: datetime | None = None,
    finished_until: datetime | None = None,
    archived: ArchivedMode = "include",
    undismissed_for: str | None = None,
) -> list[NotifRow]:
    """Lightweight investigation rows for the notifications bell — scalar columns only.

    Column-scoped (not :func:`list_recent`, which loads full ORM entities with
    the ``report`` blob). ``finished_since`` bounds AND orders the query on
    ``finished_at`` IN SQL — the completed-runs half of the bell previously took
    the newest-N page by ``created_at`` and dropped out-of-window rows in Python
    afterwards, so a run created before the window but finished inside it fell
    off the created_at page and never appeared. finished_at is the clock the
    bell renders, so it is the one window definition for both halves. NULL
    ``finished_at`` (a running row) is excluded by the ``>=`` bound, which is
    correct: the bound is only ever passed for the completed query, and the
    running query keeps its ``created_at`` order (the stamp it renders).

    ``status`` matches the DISPLAY status (:func:`_display_status_sql`), not the
    stored column, so the bell grades a row the way every other surface renders
    it. A 'complete' run with a blank verdict displays as an error, so asking
    for completions no longer hands back a run that reached no decision and
    titles it "Verdict untriaged". Asking for errors finds it instead.

    ``no_verdict`` narrows to runs that ended without one,
    ``exclude_dismissed`` drops the ones an operator has already acknowledged
    (``POST /investigations/{id}/dismiss-error``), and ``primary_only`` drops
    the runs a later run of the same alert superseded. Together they are the bell's
    failed-triage half. ``exclude_dismissed_fallbacks`` drops only the pipeline
    fallbacks an operator dismissed, and keeps every other row. The bell's
    completed half uses it. All are SQL conditions rather than a Python filter
    over the page, because dropping rows after a LIMIT is how a bounded query
    comes back empty while matching rows sit just past the cut.

    ``exclude_authorized`` drops the runs inside an authorized scope
    (:func:`authorized_activity.holds_sql`). Such a run raises no notification
    of its own, and the card of its authorization counts it. A run whose
    authorization an analyst revoked stays.

    ``false_positives`` True keeps only the real false positive verdicts, a
    run that is not a pipeline fallback. False leaves them out. None applies no
    such filter. The bell folds the false positive closures into one row with a
    count (:func:`count_recent_notifications`), so the completed half leaves
    them out, and the closures cannot fill its cap ahead of a true positive.
    ``finished_after`` keeps the runs that finished after a moment: the last
    Dismiss all of the console. ``finished_until`` keeps the runs that
    finished at or before the end of the window of the page. ``archived``
    reads the archive (migration 0080). Both apply in SQL, before the limit,
    so newer rows or archived rows cannot fill the cap of a window.
    ``undismissed_for`` leaves out the runs whose notification that operator
    dismissed (:func:`_undismissed`), in SQL too, so the dismissed ones cost
    no deeper read.
    """
    conds = _notification_conds(
        status=status,
        finished_since=finished_since,
        no_verdict=no_verdict,
        exclude_dismissed=exclude_dismissed,
        exclude_dismissed_fallbacks=exclude_dismissed_fallbacks,
        primary_only=primary_only,
        exclude_authorized=exclude_authorized,
        false_positives=false_positives,
        finished_after=finished_after,
        finished_until=finished_until,
        archived=archived,
    )
    q = select(*_NOTIF_COLUMNS).where(*conds)
    clock = Investigation.finished_at if finished_since is not None else Investigation.created_at
    if undismissed_for is not None:
        q = _undismissed(q, undismissed_for, status=status, clock=clock)
    q = q.order_by(clock.desc(), Investigation.id.desc()).limit(limit)
    return [NotifRow(*row) for row in (await db.execute(q)).all()]


async def count_recent_notifications(
    db: AsyncSession,
    *,
    status: str | None = None,
    finished_since: datetime | None = None,
    no_verdict: bool = False,
    exclude_dismissed: bool = False,
    exclude_dismissed_fallbacks: bool = False,
    primary_only: bool = False,
    exclude_authorized: bool = False,
    false_positives: bool | None = None,
    finished_after: datetime | None = None,
    finished_until: datetime | None = None,
    archived: ArchivedMode = "include",
) -> int:
    """The count of the rows :func:`list_recent_notifications` matches, uncut.

    The same terms, so a folded bell row states the count of the rows it
    stands for, and the cap of the list read cannot cut that count.
    """
    conds = _notification_conds(
        status=status,
        finished_since=finished_since,
        no_verdict=no_verdict,
        exclude_dismissed=exclude_dismissed,
        exclude_dismissed_fallbacks=exclude_dismissed_fallbacks,
        primary_only=primary_only,
        exclude_authorized=exclude_authorized,
        false_positives=false_positives,
        finished_after=finished_after,
        finished_until=finished_until,
        archived=archived,
    )
    return int(await db.scalar(select(func.count(Investigation.id)).where(*conds)) or 0)


# The stored statuses the backend actually writes (anything else renders as
# 'error'). The ONE list: the display-status CASE below, the route's filter
# validation, and the route's renderer (``_row_status``'s ``_STATUS`` is
# ``frozenset(DISPLAY_STATUSES)``) all read it, so a status added here cannot
# reach one of the three and leave the other two disagreeing about it.
DISPLAY_STATUSES = ("running", "complete", "error", "cancelled", "interrupted")

# The synthetic verdict-filter member: not a stored verdict string but "this run
# produced no usable verdict". Two shapes qualify. One is the E1.2 fallback: the
# pipeline failed, wrote a placeholder needs_more_info and marked the report. The
# other is a run that died outright: no verdict, no rationale, no report to mark
# (:func:`failed_triage_sql`). Only the first was ever in this filter, which is
# why 188 dead runs on the deployed instance were unreachable from the Dashboard
# count, its deep link, and the screen's own Verdict filter. Spelled here because
# the SQL translation of both shapes lives in this module.
PIPELINE_ERROR_VERDICT = "pipeline_error"

# Cap shared with the route (mirrors list_recent's historical clamp).
MAX_PAGE_LIMIT = 500

# The orders the list offers. ``newest`` is the default. ``verdict`` puts the
# worst verdict first, and the true positives in the order of their impact.
SORT_NEWEST = "newest"
SORT_VERDICT = "verdict"
# ``impact`` puts the true positives in the order of their impact, then the
# newest first. Every other run comes after the true positives. The true
# positive view of the console sorted each page of 50 rows by impact under a
# header that said "When" (study 2026-11-22, B17). The order now holds
# across the pages (lab round 2026-11-22, WI7).
SORT_IMPACT = "impact"
PAGE_SORTS: tuple[str, ...] = (SORT_NEWEST, SORT_VERDICT, SORT_IMPACT)

# The time that the window of the list bounds and the order of the list reads.
# ``event`` (the default) is the time of the event that a run judges
# (``event_at``): a list of what happened. ``investigated`` is the time when
# soc-ai started the run (``created_at``): a list of what soc-ai did, for
# example the pipeline errors of 30 days.
CLOCK_EVENT = "event"
CLOCK_INVESTIGATED = "investigated"
PAGE_CLOCKS: tuple[str, ...] = (CLOCK_EVENT, CLOCK_INVESTIGATED)


def impact_sql(model: Any = Investigation) -> Any:
    """The impact a run stores in its report, as a SQL expression (H2).

    NULL for a run that states none: every verdict that is no true positive,
    and a true positive that an older release stored. No column holds the
    impact, because the report already does. The JSON index renders
    ``json_extract`` on SQLite and ``->>`` on PostgreSQL.
    """
    return model.report["impact"].as_string()


def _impact_filter_sql(impacts: Sequence[str]) -> Any:
    """The SQL for a true positive whose impact is one of *impacts*.

    ``unknown`` also matches a true positive that states no impact, so the
    four values cover every true positive. The merged threat rows read a
    missing impact the same way.
    """
    stated = impact_sql()
    named = [i for i in impacts if i in IMPACT_ORDER and i != "unknown"]
    terms: list[Any] = []
    if named:
        terms.append(stated.in_(named))
    if "unknown" in impacts:
        known = [i for i in IMPACT_ORDER if i != "unknown"]
        terms.append(or_(stated.is_(None), stated.not_in(known)))
    if not terms:
        return literal(False)
    return and_(
        Investigation.is_fallback.isnot(True),
        Investigation.verdict == "true_positive",
        or_(*terms),
    )


def _verdict_order_sql() -> list[Any]:
    """ORDER BY for ``sort=verdict``: the worst verdict first, then the impact.

    A true positive, then needs more info, inconclusive and a false positive.
    A pipeline error and a run with no verdict come last. Inside the true
    positives the impact decides: succeeded, attempted, unknown, none. A true
    positive that states no impact sorts as unknown.
    """
    verdict_rank = case(
        (Investigation.is_fallback.is_(True), 4),
        (Investigation.verdict == "true_positive", 0),
        (Investigation.verdict == "needs_more_info", 1),
        (Investigation.verdict == "inconclusive", 2),
        (Investigation.verdict == "false_positive", 3),
        else_=4,
    )
    stated = impact_sql()
    unknown = IMPACT_ORDER.index("unknown")
    impact_rank = case(
        *[(stated == value, rank) for rank, value in enumerate(IMPACT_ORDER) if rank != unknown],
        else_=unknown,
    )
    return [verdict_rank, impact_rank]


def _impact_order_sql() -> list[Any]:
    """ORDER BY for ``sort=impact``: the true positives by impact, then the rest.

    The impact ranks of :data:`IMPACT_ORDER`: succeeded, attempted, unknown,
    none. A true positive that states no impact sorts as unknown. A run that
    is no true positive, or a pipeline fallback, sorts after every true
    positive, so a mixed list never reads a false positive as "unknown".
    """
    stated = impact_sql()
    unknown = IMPACT_ORDER.index("unknown")
    return [
        case(
            (Investigation.is_fallback.is_(True), len(IMPACT_ORDER)),
            (Investigation.verdict != "true_positive", len(IMPACT_ORDER)),
            *[
                (stated == value, rank)
                for rank, value in enumerate(IMPACT_ORDER)
                if rank != unknown
            ],
            else_=unknown,
        )
    ]


def _blank_verdict_sql() -> Any:
    """ "This run reached no verdict", as a SQL expression.

    The trim charset is spelled out because the renderer's blank test is
    ``str.strip()``, which strips ALL whitespace, while SQL ``trim(x)`` with no
    charset strips SPACES ONLY — a tab-only verdict rendered as 'error' and
    filtered as 'complete'. The charset is Python's ``string.whitespace``, so
    the two agree over ASCII whitespace and the differential test pins that.
    They still part company on the Unicode whitespace ``str.strip()`` strips and
    ``string.whitespace`` omits (NEL, NBSP, U+2028…); closing that would mean
    enumerating Unicode space codepoints into a SQL charset for a column the
    backend only ever writes from a fixed verdict enum, so the ASCII half is
    where this stops. The two-argument ``trim`` this emits is SQLite's spelling,
    not portable SQL.
    """
    blank = " \t\n\r\x0b\x0c"
    return or_(Investigation.verdict.is_(None), func.trim(Investigation.verdict, blank) == "")


def _display_status_sql() -> Any:
    """The status a row will RENDER with, as a SQL expression.

    Mirrors ``routes_investigations._row_status``: an unknown stored status is
    'error', and a 'complete' run with no (or blank) verdict is 'error'. The
    filter must use THIS, not the raw column — filtering on the raw column would
    let status=complete return rows the table then displays as errors, and
    status=error miss them: a filter promising a set the screen contradicts.
    """
    return case(
        (and_(Investigation.status == "complete", _blank_verdict_sql()), "error"),
        (Investigation.status.not_in(DISPLAY_STATUSES), "error"),
        else_=Investigation.status,
    )


def failed_triage_sql() -> Any:
    """ "The triage died and left no answer", as a SQL expression.

    A run that displays as an error AND carries no verdict: no disposition, no
    rationale, nothing for the queue to have learned. Distinct from an errored
    run that DID reach a verdict, which is reachable under that verdict and is
    not a hole in the coverage.

    Named, exported and shared because three surfaces have to agree on it or the
    hole opens again: the Dashboard's count, the notification bell, and the
    dismiss endpoint that clears one. The deployed instance carried 188 rows in
    this state over ten weeks: none acknowledged, none re-queued, none mentioned
    anywhere in the product.

    ``cancelled`` is deliberately outside it: an operator asked for that stop.
    So is ``interrupted``: a restart cut the run off and the row stays
    re-huntable (:func:`blocks_rehunt`), so auto-triage picks it up again.
    """
    return and_(_display_status_sql() == "error", _blank_verdict_sql())


@dataclass(frozen=True)
class InvestigationPage:
    """One SQL page of the investigations list, with counts that stay honest.

    ``total``/``running``/``true_positives`` describe the whole FILTER SET, not
    the page — a figure tallied from the rows on screen describes one page while
    reading as the query's (the phantom-untriaged defect). ``total_all`` and
    ``active`` describe the whole table: the client needs "is the store empty or
    did my filter match nothing" and "is anything running anywhere" (poll
    gating), and neither can be derived from a filtered page.
    """

    rows: list[Investigation]
    total: int
    running: int
    true_positives: int
    total_all: int
    active: bool
    # The backtest replays the other filters match. With replays left out of
    # the page (the default), this is the count the page does not show.
    backtest_replays: int = 0


async def query_page(
    db: AsyncSession,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    verdicts: Sequence[str] | None = None,
    statuses: Sequence[str] | None = None,
    q: str | None = None,
    limit: int = 100,
    offset: int = 0,
    include_backtest: bool = False,
    ids: Sequence[str] | None = None,
    entity_keys: Sequence[str] | None = None,
    needs_you_ids: Sequence[str] | None = None,
    impacts: Sequence[str] | None = None,
    sort: str = SORT_NEWEST,
    primary_only: bool = False,
    clock: str = CLOCK_EVENT,
    archived: ArchivedMode = "exclude",
) -> InvestigationPage:
    """The investigations list as a real query: filters, counts and paging in SQL.

    ``primary_only`` leaves out a run that a later run of the same alert or of
    the same hunt finding superseded (:func:`superseded_sql`). The needs-you
    count asks for it: a verdict that a later run replaced waits on nobody.

    ``ids`` limits the rows and the counts to those run ids. The route builds
    the set from a rule that SQL cannot state alone, for example the runs with
    a pending recommended action. An empty set matches no row. None applies no
    id filter.

    ``needs_you_ids`` keeps the runs that wait on the analyst: a real
    needs_more_info verdict (the member the verdict filter matches) that no
    clear took out of Needs you (:func:`needs_you_cleared_sql`), or a run id
    of the set. The route passes the runs with a waiting action. None applies
    no such filter. An empty set keeps the needs-more-info runs alone.

    ``entity_keys`` keeps the real runs that name one of the keys (see
    :func:`entity_match_sql`). The route expands one entity to every key of
    its machine, so the host page and the filtered list count the same runs.

    ``impacts`` keeps the true positives whose impact is one of the values
    (H2). ``unknown`` also matches a true positive that states no impact.

    ``sort`` is ``newest`` (the default), ``verdict`` or ``impact``.
    ``verdict``: the worst verdict first, the true positives in the order of
    their impact, then the newest first (:func:`_verdict_order_sql`).
    ``impact``: the true positives in the order of their impact, then the
    newest first, and every other run after them (:func:`_impact_order_sql`).

    ``include_backtest`` puts the backtest replays (:func:`is_backtest`) into
    the rows and the counts. Off by default: a replay is a measurement, and
    the list is the live work. ``backtest_replays`` counts the replays the
    other filters match either way, so the screen can say what it hid.

    This exists because the screen used to filter a newest-100
    :func:`list_recent` page client-side — on a deployment whose newest 100 runs
    were one saturated outcome, every older errored run was unreachable under
    ANY filter the operator could set. :func:`list_recent` is left untouched for
    its other callers (the bell's bounded running/completed lists).

    ``since``/``until`` bound the time of ``clock`` inclusively (naive UTC,
    matching the column), and the newest-first order reads the same time.
    ``clock`` is ``event`` by default: ``event_at``, the time of the event
    that the run judges. An investigation made today of an event of 10 days
    ago is no row of the last 24 hours. ``investigated`` reads ``created_at``,
    the time when soc-ai started the run. ``statuses`` filters on the DISPLAY status
    (:func:`_display_status_sql`) so the filter agrees with what the table
    renders. ``verdicts`` matches stored verdict strings, plus the synthetic
    :data:`PIPELINE_ERROR_VERDICT`: a fallback-marked row matches ONLY that
    member — its stored needs_more_info must not leak into the NMI filter — and
    a row matches a real verdict only when it is NOT fallback-marked, mirroring
    the screen's matchesVerdict semantics (the ``true_positives`` figure applies
    that same guard, so it never counts a row the verdict filter would exclude).
    A run that died without a verdict (:func:`failed_triage_sql`) matches that
    same member; it needs no exclusion from the real-verdict branch because it
    has no verdict string to match one with.
    Unknown members simply match nothing (the route drops them before calling).

    ``archived`` keeps the live runs (``exclude``, the default), the archived
    runs (``only``, the Archived view) or both (``include``). The rows and
    the counts of the filter set obey it. ``total_all`` and ``active`` read
    the whole table.

    ``q`` is the operator's free text, matched case-insensitively as a substring
    of the rule name, the source address or the destination address — the three
    things the table actually renders, so a row that matches is a row whose
    match is visible. It joins ``conds``, which means it narrows the header
    counts alongside the rows: a search that shrank the table while the counts
    described the whole store is the phantom-count defect this query exists to
    prevent. ``autoescape`` keeps a typed ``%`` a percent sign rather than
    "match everything".

    Four queries: the page, one aggregate over the filter set (total / running
    / true-positive), one count of the backtest replays the other filters
    match, one over the whole table (total_all / active). The ``event_at``
    index (migration 0072) serves the ORDER BY of the event clock, and the
    ``(status, created_at)`` index (migration 0028) the other clock.
    Fallback membership reads the persisted ``is_fallback`` column — stamped at
    finalize/resolve — rather than ``json_extract``'ing every row's report blob
    on each poll (the growth defect this query used to carry). Reordering the
    conjunction to test the cheap verdict first would NOT be sound: SQLite does
    not guarantee left-to-right evaluation of AND terms.
    """
    # ``is_fallback`` is a nullable Boolean: True only on rows finalize/resolve
    # stamped as pipeline fallbacks. ``.isnot(True)`` folds both False AND NULL
    # (legacy / not-yet-finalized rows) to not-a-fallback — the same treatment
    # the old `or_(provenance.is_(None), provenance != ...)` gave a NULL path.
    is_fallback = Investigation.is_fallback.is_(True)
    not_fallback = Investigation.is_fallback.isnot(True)

    window = Investigation.created_at if clock == CLOCK_INVESTIGATED else Investigation.event_at
    conds: list[Any] = []
    if since is not None:
        conds.append(window >= since)
    if until is not None:
        conds.append(window <= until)
    if statuses:
        conds.append(_display_status_sql().in_(list(statuses)))
    if verdicts:
        stored = [v for v in verdicts if v != PIPELINE_ERROR_VERDICT]
        terms: list[Any] = []
        if PIPELINE_ERROR_VERDICT in verdicts:
            terms.append(or_(is_fallback, failed_triage_sql()))
        if stored:
            terms.append(and_(not_fallback, Investigation.verdict.in_(stored)))
        conds.append(or_(*terms))
    if ids is not None:
        # An empty IN list matches nothing, which is the meaning: no run waits.
        conds.append(Investigation.id.in_(list(ids)))
    if needs_you_ids is not None:
        # A needs-more-info verdict that a later run replaced waits on nobody.
        # Eight of the ten such rows on production had a later run with a
        # settled verdict, and each one read as a decision (2026-11-13). A
        # verdict that a clear took out of Needs you waits on nobody too.
        # An archived run waits on nobody, also under ``include``. The
        # Archived view of Needs you (``only``) reads the archived runs that
        # the rule would hold.
        waits = waits_unsettled_sql(archived="only" if archived == "only" else "exclude")
        conds.append(or_(waits, Investigation.id.in_(list(needs_you_ids))))
    if primary_only:
        conds.append(~superseded_sql())
    if entity_keys is not None:
        conds.append(entity_match_sql(entity_keys))
    if impacts:
        conds.append(_impact_filter_sql(impacts))
    archive_cond = archived_cond(Investigation, archived)
    if archive_cond is not None:
        conds.append(archive_cond)
    needle = (q or "").strip()
    if needle:
        conds.append(
            or_(
                Investigation.rule_name.icontains(needle, autoescape=True),
                Investigation.src_ip.icontains(needle, autoescape=True),
                Investigation.dest_ip.icontains(needle, autoescape=True),
            )
        )

    # The replays the other filters match, counted before the replay filter
    # joins ``conds``: the figure says what the default page leaves out.
    backtest_replays = int(
        await db.scalar(select(func.count(Investigation.id)).where(*conds, ~not_backtest())) or 0
    )
    if not include_backtest:
        conds.append(not_backtest())

    limit = max(1, min(limit, MAX_PAGE_LIMIT))
    offset = max(0, offset)

    order: list[Any] = (
        _verdict_order_sql()
        if sort == SORT_VERDICT
        else _impact_order_sql()
        if sort == SORT_IMPACT
        else []
    )
    rows = list(
        (
            await db.scalars(
                select(Investigation)
                .where(*conds)
                .order_by(*order, window.desc(), Investigation.id.desc())
                .limit(limit)
                .offset(offset)
            )
        ).all()
    )
    total, running, true_positives = (
        await db.execute(
            select(
                func.count(Investigation.id),
                func.coalesce(
                    func.sum(case((_display_status_sql() == VERDICTS_RUNNING, 1), else_=0)), 0
                ),
                # Same not-a-fallback guard the ROW filter applies to
                # verdict=true_positive. Without it a fallback-marked row that
                # still carries a true_positive verdict counts here while
                # rendering a pipeline-error chip below — a header figure
                # describing a set its own rows are not in.
                func.coalesce(
                    func.sum(
                        case(
                            (and_(not_fallback, Investigation.verdict == "true_positive"), 1),
                            else_=0,
                        )
                    ),
                    0,
                ),
            ).where(*conds)
        )
    ).one()
    total_all, running_all = (
        await db.execute(
            select(
                func.count(Investigation.id),
                func.coalesce(
                    func.sum(case((Investigation.status == VERDICTS_RUNNING, 1), else_=0)), 0
                ),
            )
        )
    ).one()
    return InvestigationPage(
        rows=rows,
        total=int(total),
        running=int(running),
        true_positives=int(true_positives),
        total_all=int(total_all),
        active=int(running_all) > 0,
        backtest_replays=backtest_replays,
    )


# The most true positive runs that one read of the confirmed threats takes.
THREAT_SCAN_MAX = 1000


async def standing_true_positives(
    db: AsyncSession,
    *,
    since: datetime,
    until: datetime,
    limit: int = THREAT_SCAN_MAX,
) -> tuple[list[Investigation], int]:
    """The true positive verdicts that stand in a window, newest first, and their count.

    H1. The read of the confirmed threats: one run for each alert and each
    hunt finding, the run that stands. ``since`` and ``until`` bound
    ``event_at``, the time of the event that the run judges (naive UTC,
    inclusive), and the order reads the same time. A verdict of today on an
    event of 10 days ago is no threat of the last 24 hours. Needs you and
    the campaign changes still state it: they have no window.

    A run stands when it is complete, or failed with a verdict that a person
    set, its verdict is a true positive, and it is the latest run of its alert
    or of its finding (:func:`superseded_sql`). Four types of run are left out, each for the
    reason its predicate states: a pipeline error that holds a verdict, a
    backtest replay (:func:`is_backtest`), a synthetic run, and a run that a
    follow-up run answered (:func:`follow_up_id`). The needs-you count reads
    the same set (``routes_meta.pending_action_runs``), minus the synthetic
    runs.

    The count is exact also when the window holds more runs than ``limit``:
    it is counted in SQL, less the answered runs of the page. Two queries,
    and a third only when a run of the page has a follow-up.
    """
    conds = [
        *_standing_conds(),
        Investigation.event_at >= since,
        Investigation.event_at <= until,
    ]
    rows = list(
        (
            await db.scalars(
                select(Investigation)
                .where(*conds)
                .order_by(Investigation.event_at.desc(), Investigation.id.desc())
                .limit(max(1, limit))
            )
        ).all()
    )
    total = len(rows)
    if total >= limit:
        total = int(await db.scalar(select(func.count(Investigation.id)).where(*conds)) or 0)
    answered = await _answered(db, rows)
    if answered:
        rows = [inv for inv in rows if inv.id not in answered]
        total -= len(answered)
    return rows, max(total, 0)


def _standing_conds() -> list[Any]:
    """The SQL of a true positive that stands, with no window.

    :func:`standing_true_positives` and :func:`standing_split` read it. A
    run that a follow-up answered still passes it: :func:`_answered` takes
    that run out.
    """
    return [
        ended_with_verdict_sql(),
        Investigation.verdict == "true_positive",
        Investigation.is_fallback.isnot(True),
        Investigation.is_synth_eval.isnot(True),
        not_backtest(),
        not_(superseded_sql()),
    ]


async def _answered(db: AsyncSession, rows: Sequence[Investigation]) -> set[str]:
    """The ids among ``rows`` that a live follow-up run answered."""
    answers = {inv.id: fid for inv in rows if (fid := follow_up_id(inv)) and fid != inv.id}
    if not answers:
        return set()
    live = set(
        (
            await db.scalars(
                select(Investigation.id).where(
                    Investigation.id.in_(sorted(set(answers.values()))),
                    stands_sql(),
                )
            )
        ).all()
    )
    return {inv_id for inv_id, fid in answers.items() if fid in live}


async def answered_ids(db: AsyncSession, rows: Sequence[Investigation]) -> set[str]:
    """The ids among ``rows`` that a live follow-up run answered.

    The needs-you scan reads it, so a true positive that a follow-up
    answered waits on no surface (:func:`standing_true_positives`).
    """
    return await _answered(db, rows)


@dataclass(frozen=True)
class StandingSplit:
    """The true positive runs of a set, split by whether the verdict stands.

    ``standing`` holds the runs that :func:`standing_true_positives` would
    read. ``superseded`` holds the ids of the runs that a later run of the
    same alert or finding replaced, or that a follow-up answered. ``other``
    holds the rest: a run that is not complete, a synthetic run, a backtest
    replay or a pipeline fallback.
    """

    standing: list[Investigation]
    superseded: set[str]
    other: set[str]


async def standing_split(db: AsyncSession, run_ids: Iterable[str]) -> StandingSplit:
    """Split a set of true positive run ids by the rule of :func:`standing_true_positives`.

    The rule is the same, with no window. Three queries for each chunk of
    500 ids, and a fourth when a run has a follow-up.
    """
    wanted = sorted({str(i) for i in run_ids if i})
    standing: list[Investigation] = []
    superseded: set[str] = set()
    for start in range(0, len(wanted), 500):
        chunk = wanted[start : start + 500]
        found = list(
            (
                await db.scalars(
                    select(Investigation).where(Investigation.id.in_(chunk), *_standing_conds())
                )
            ).all()
        )
        replaced = await db.scalars(
            select(Investigation.id).where(Investigation.id.in_(chunk), superseded_sql())
        )
        superseded.update(str(i) for i in replaced.all())
        answered = await _answered(db, found)
        superseded.update(answered)
        standing.extend(inv for inv in found if inv.id not in answered)
    kept = {inv.id for inv in standing}
    return StandingSplit(
        standing=standing,
        superseded=superseded,
        other={i for i in wanted if i not in kept and i not in superseded},
    )


async def alert_event_times(db: AsyncSession, run_ids: Sequence[str]) -> dict[str, datetime]:
    """The time of the alert of each run, as naive UTC, from its context event.

    For a run that stores no event time in its report: a run of an older
    release. One query. Only the one field is read from each payload
    (``json_extract`` on SQLite, ``#>>`` on PostgreSQL), never the payload.
    A run with no context event, or with no time in it, has no entry.
    """
    wanted = sorted({str(i) for i in run_ids if i})
    if not wanted:
        return {}
    rows = await db.execute(
        select(
            InvestigationEvent.investigation_id,
            InvestigationEvent.payload[("alert", "timestamp")].as_string(),
        )
        .where(
            InvestigationEvent.investigation_id.in_(wanted),
            InvestigationEvent.kind.in_(_CONTEXT_EVENT_KINDS),
        )
        .order_by(InvestigationEvent.sequence, InvestigationEvent.id)
    )
    raws: dict[str, list[Any]] = {}
    for run_id, raw in rows.all():
        raws.setdefault(str(run_id), []).append(raw)
    out: dict[str, datetime] = {}
    for run_id, values in raws.items():
        at = event_at_rule.first_time(values)
        if at is not None:
            out[run_id] = at
    return out


class RunRef(NamedTuple):
    """The columns primacy is decided from — and nothing else.

    :func:`runs_for_alerts` fans out over a page's alert ids (up to the 500-row
    page cap), and each alert contributes its WHOLE retry group. Fetching full
    ORM rows there would drag every retry's ``report`` JSON blob through the
    session to answer a question that reads four scalar columns and one value
    of the report of a failed run.
    """

    id: str
    alert_es_id: str | None
    status: str
    created_at: datetime
    # A failed run whose verdict a person set (:func:`failed_with_analyst_verdict`).
    analyst_set: bool = False


async def runs_for_alerts(db: AsyncSession, alert_ids: Sequence[str]) -> list[RunRef]:
    """EVERY run for the given alerts, newest first — the primacy input.

    Every run OF the alert. A hunt-subject run names one of the hunt's
    documents and is not one of them (:func:`is_hunt_subject`).

    The canonical ("primary") run per alert is decided over the alert's WHOLE
    group. Deciding it over a filtered page instead would crown whichever
    sibling happened to match the filter — under status=error an errored retry
    would arrive labelled primary while its complete sibling (the run that
    actually holds the verdict) sat excluded.

    One indexed query (``alert_es_id`` carries an index), no LIMIT. The row
    count is the sum of the page's group sizes: deliberately unbounded PER
    ALERT, because a bound would make primacy depend on which runs fit it —
    the accident this function exists to prevent. In practice groups stay
    small (``blocks_rehunt`` refuses re-runs of running/complete alerts and
    bulk rehunt starts at most 3), and the theoretical worst case — every row
    in the table retries an alert on the page — is a scan of :class:`RunRef`
    tuples, not of report blobs.
    """
    if not alert_ids:
        return []
    rows = await db.execute(
        select(
            Investigation.id,
            Investigation.alert_es_id,
            Investigation.status,
            Investigation.created_at,
            failed_with_analyst_verdict_sql(),
        )
        .where(
            Investigation.alert_es_id.in_(list(alert_ids)),
            not_hunt_subject(),
            # A backtest replay stands alone (:func:`alert_group_id`). In the
            # group, a newer replay took primacy from the live run.
            not_backtest(),
        )
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
    )
    return [
        RunRef(inv_id, alert, status, created_at, bool(analyst_set))
        for inv_id, alert, status, created_at, analyst_set in rows.all()
    ]


def finding_group_key(group: tuple[str, int]) -> str:
    """The group key of a finding group in :class:`RunRef.alert_es_id`.

    The primacy rule keys on that field. A finding group keys on this
    string, so its runs form one group.
    """
    return f"finding:{group[0]}:{group[1]}"


async def runs_for_findings(
    db: AsyncSession, groups: Sequence[tuple[str, int]]
) -> dict[tuple[str, int], list[RunRef]]:
    """EVERY run of each hunt finding, newest first. The primacy input of a finding group.

    ``groups`` holds the pairs of :func:`finding_group_id`. The
    ``alert_es_id`` of each :class:`RunRef` holds :func:`finding_group_key`,
    so the primacy rule reads one group per finding. One query.
    """
    wanted = set(groups)
    if not wanted:
        return {}
    rows = await db.execute(
        select(
            Investigation.id,
            Investigation.hunt_id,
            Investigation.finding_ordinal,
            Investigation.status,
            Investigation.created_at,
            failed_with_analyst_verdict_sql(),
        )
        .where(
            Investigation.hunt_id.in_(sorted({hunt_id for hunt_id, _ in wanted})),
            finding_group_sql(),
        )
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
    )
    out: dict[tuple[str, int], list[RunRef]] = {}
    for inv_id, hunt_id, ordinal, status, created_at, analyst_set in rows.all():
        group = (str(hunt_id), int(ordinal))
        if group in wanted:
            out.setdefault(group, []).append(
                RunRef(inv_id, finding_group_key(group), status, created_at, bool(analyst_set))
            )
    return out


async def for_entity(db: AsyncSession, value: str, *, limit: int = 50) -> list[Investigation]:
    """Investigations touching an entity — where ``src_ip == value OR dest_ip == value``.

    Powers the entity pivot page (E3.5): every investigation whose source OR
    destination is this host/IP, newest first, bounded. ANY status (a running or
    errored run is still part of "what we know about this box"). The
    ``ix_investigations_similarity`` composite index leads with ``rule_name`` so it
    doesn't serve this OR directly, but ``src_ip``/``dest_ip`` are low-cardinality
    and the scan is ``limit``-bounded, so it stays cheap for the read-model.

    Synth-eval rows (migration 0032) are EXCLUDED, not badged. Both callers
    narrate a host's REAL history — the entity timeline and the host page's
    latest-investigation chip (``routes_dossier._investigation_lookup``,
    limit=1) — and a planted scenario describes nothing that happened on the
    box. At limit=1 a newer planted run would otherwise SHADOW the newest real
    one and become the host's "latest disposition". The runs themselves stay
    fully visible (badged) on the Investigations list and detail surfaces.
    """
    if not value:
        return []
    q = (
        select(Investigation)
        .where((Investigation.src_ip == value) | (Investigation.dest_ip == value))
        .where(Investigation.is_synth_eval.is_(False))
        # A backtest replay is not a run on the entity's own timeline.
        .where(not_backtest())
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .limit(limit)
    )
    return list((await db.scalars(q)).all())


# The key a verdict travels along: rule, then the subject it was about.
#
# ``(rule_name, src_ip, dest_ip, host_name)``, and the host component is
# CONDITIONAL — see :func:`pair_key` for why it is empty whenever a flow is
# present.
PairKey = tuple[str, str, str, str]

# The key with a rule and nothing else. It names no subject: not an address,
# not a machine, nothing but "this detection, somewhere". Verdicts do not
# travel along it (see :func:`latest_for_pairs`).
_SUBJECTLESS = ("", "", "")


def pair_key(
    rule_name: str | None,
    src_ip: str | None,
    dest_ip: str | None,
    host_name: str | None = None,
) -> PairKey:
    """The inheritance key for one alert or one investigation row.

    Every producer of a key goes through here — the sweep planner's clustering,
    the alert grid's per-event pill, and the two lookups' re-derivation from DB
    rows — because a key built two ways is a key that silently misses.

    A missing component degrades to ``""`` rather than dropping the alert: these
    detections have to be triageable at all, and dropping them is what made the
    scheduled sweep network-flow-only.

    **The host is conditional.** It joins the key only when BOTH endpoints are
    empty. On a multi-sensor grid one flow is seen by two sensors under two
    ``host.name`` values, so keying a flow on the host would split one
    investigation into two of the same thing. A detection with no flow has no
    such collision, and the host is the only subject it has: without it, every
    Sigma host rule collapsed into one cluster covering every machine on the
    estate, forever.
    """
    src = src_ip or ""
    dest = dest_ip or ""
    host = "" if (src or dest) else (host_name or "")
    return (rule_name or "", src, dest, host)


def names_a_subject(key: PairKey) -> bool:
    """Whether a key identifies WHAT a verdict would be about.

    ``(rule, "", "", "")`` does not. It says a detection fired and nothing about
    where, so a verdict reached under it is a verdict about the rule, not about
    anything that happened.
    """
    return key[1:] != _SUBJECTLESS


async def latest_for_pairs(
    db: AsyncSession,
    pairs: list[PairKey],
    *,
    window_days: int,
) -> dict[PairKey, Investigation]:
    """Most recent investigation with a verdict per :data:`PairKey`, no older than
    the window. A running row never propagates, and neither does a pipeline
    fallback: it holds a placeholder verdict the pipeline never reasoned to. A
    failed row propagates only when a person set its verdict
    (:func:`ended_with_verdict_sql`), so the pair lends no older verdict over it.
    Such a row lends its verdict and no automatic acknowledge: that writer reads
    ``status``.

    A NULL endpoint is a KEY VALUE, not a reason to skip the row: it coalesces to
    ``""``, the same degrade the sweep planner and the alert grid apply when they
    build the keys they ask about. Filtering NULLs out in SQL made every
    endpoint/process-shaped detection (Sigma host rules carry no ``source.*`` /
    ``destination.*``, so the recorder leaves both columns NULL) invisible here —
    the rows were discarded before the coalescing below could key them, so a
    no-IP cluster never inherited its own prior verdict and was re-investigated
    on every sweep that saw a newer event id. Both-endpoint rows are unaffected:
    a coalesced key always carries an empty component where the row had a NULL,
    so it can never collide with a flow's key.

    **A key that names no subject inherits nothing.** Admitting the NULL rows
    fixed the re-investigation, and left ``(rule, "", "")`` matching every
    address-free alert of that rule on every machine, indefinitely. One benign
    verdict silenced the rule estate-wide and re-armed itself on each sweep,
    because the alerts it silenced were never investigated to contradict it. The
    host now carries these clusters (see :func:`pair_key`); when even that is
    absent there is nothing left to have been right about, and the key is
    refused rather than matched. Such an alert is re-investigated, which is the
    honest outcome for a detection soc-ai cannot tell apart from any other
    firing of the same rule.

    ``kind == "hunt"`` rows are EXCLUDED at the query level: a promoted
    finding's verdict is about its cited evidence, never a license to ack a
    whole detection group. Its ``rule_name`` is the finding's title, which can
    collide with a live rule's name by coincidence — without this filter such
    a row would become an inheritance source and ``_ack_inherited_fps`` would
    write unattended acks against real SO alerts it never investigated.

    Column-scoped via ``load_only``, as :func:`latest_per_finding` is: this
    runs on every alerts-page poll and every auto-triage sweep, over every
    complete in-window row of every rule on the page, and its callers read
    the id, the status, the key columns, the verdict and confidence and when it ran.
    Loading each row's ``report``/``summary``/``rationale`` blob to answer
    that grew linearly with completed-investigation volume. ``raiseload=True``
    makes an accidental read of an unloaded column a loud error instead of a
    silent async lazy-load.
    """
    wanted = {key for key in pairs if names_a_subject(key)}
    if not wanted:
        return {}
    cutoff = utcnow() - timedelta(days=window_days)
    rules = list({key[0] for key in wanted})
    rows = (
        await db.scalars(
            select(Investigation)
            .options(
                load_only(
                    Investigation.id,
                    Investigation.status,
                    Investigation.rule_name,
                    Investigation.src_ip,
                    Investigation.dest_ip,
                    Investigation.host_name,
                    Investigation.verdict,
                    Investigation.confidence,
                    Investigation.created_at,
                    raiseload=True,
                )
            )
            .where(
                Investigation.rule_name.in_(rules),
                ended_with_verdict_sql(),
                Investigation.created_at >= cutoff,
                Investigation.kind != "hunt",
                # A pipeline fallback is a failure wearing ``complete`` (see
                # blocks_rehunt). It is never a verdict to hand along: kept here,
                # it made the planner skip its own pair as "inherited", so a
                # scheduler fallback blocked its own retry for the whole window.
                # ``.isnot(True)`` folds NULL to not-a-fallback, as query_page
                # does; migration 0028 backfilled the column from the report.
                Investigation.is_fallback.isnot(True),
                # A rule-prior run is no model's verdict (soc_ai.agent.rule_prior).
                # Lent along a pair, it would outlive the prior's 24-hour lapse by
                # the whole inherit window and authorize acknowledgements nobody
                # investigated. The prior never acknowledges, so it never lends.
                func.coalesce(Investigation.run_class, "") != "rule_prior",
                # A backtest replay is a measurement on an alert an analyst
                # already closed. Lent along a pair, a replayed false positive
                # would authorize unattended acknowledgements of live alerts.
                not_backtest(),
            )
            .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        )
    ).all()
    out: dict[PairKey, Investigation] = {}
    for inv in rows:
        key = pair_key(inv.rule_name, inv.src_ip, inv.dest_ip, inv.host_name)
        if key in wanted and key not in out:
            out[key] = inv
    return out


# Tier-rank → matched_on label for prior_outcomes(). Index == the CASE rank the
# query computes: 0 = exact triple, 1 = same rule + one shared endpoint, 2 = rule.
_PRIOR_TIER_LABELS = ("rule+src+dest", "rule+endpoint", "rule")

# Digest budget for a prior-outcome rationale. ~280 chars keeps one digest to a
# single compact prompt line; truncation lands on a word boundary (below).
_PRIOR_DIGEST_CHARS = 280


def _digest_rationale(rationale: str | None, *, max_chars: int = _PRIOR_DIGEST_CHARS) -> str | None:
    """Collapse + truncate a rationale into a compact single-line digest.

    All whitespace (including newlines) collapses to single spaces so one digest
    is one prompt line. Over-long text is cut at the last WORD BOUNDARY at or
    before ``max_chars`` and marked with ``[truncated]`` — a mid-word fragment reads
    like corruption to both analysts and models. Falls back to a hard cut only
    when the boundary would discard more than half the budget (one enormous
    unbroken token, e.g. a base64 blob). ``None``/empty stays ``None`` so the
    caller can render an explicit "(no rationale recorded)" placeholder.
    """
    if not rationale:
        return None
    text = " ".join(rationale.split())
    if len(text) <= max_chars:
        return text
    cut = text.rfind(" ", 0, max_chars + 1)
    if cut < max_chars // 2:
        cut = max_chars
    return text[:cut].rstrip() + " [truncated]"


# The parts of a report that :func:`lowered_of` reads. A query of digests adds
# them, so it loads no whole report.
LOWERED_COLUMNS = (
    Investigation.report["model_summary"].as_string().label("model_summary"),
    Investigation.report["verdict_change"].label("verdict_change"),
    Investigation.report["recommended_actions"][0]["rationale"].as_string().label("action_reason"),
    Investigation.report["resolution"]["resolved_via"].as_string().label("resolved_via"),
)


def lowered_of(row: Any) -> ModelAnswer | None:
    """The answer of the model on a row with :data:`LOWERED_COLUMNS` and its summary.

    None when no gate lowered the verdict (:func:`soc_ai.agent.model_answer.lowered_answer`).
    """
    from soc_ai.agent.model_answer import lowered_answer  # noqa: PLC0415 - heavy package

    if not isinstance(row.verdict_change, dict):
        return None
    return lowered_answer(
        {
            "model_summary": row.model_summary,
            "verdict_change": row.verdict_change,
            "recommended_actions": [{"rationale": row.action_reason}],
            "resolution": {"resolved_via": row.resolved_via},
        },
        rationale=None,
        summary=row.summary,
    )


def rationale_digest(rationale: str | None, lowered: ModelAnswer | None) -> str | None:
    """The digest of one earlier investigation in a prompt.

    A lowered one quotes the model, with its author and the verdict change.
    Its stored rationale is a sentence of soc-ai with no fact of the alert.
    The words of an analyst stay as they are.
    """
    if lowered is None or lowered.analyst:
        return _digest_rationale(rationale)
    said = _digest_rationale(lowered.reason or lowered.summary)
    return f"The model wrote: {said} {lowered.change}" if said else lowered.change


async def prior_outcomes(
    db: AsyncSession,
    *,
    rule_name: str,
    src_ip: str | None,
    dest_ip: str | None,
    exclude_id: str | None,
    window_days: int,
    limit: int,
) -> list[dict[str, Any]]:
    """The most relevant PRIOR verdicts for a (rule, src, dest) alert — E4.2 memory.

    Deterministic feature-match generalization of the exact-triple inheritance
    in :func:`latest_for_pairs`: analysts generalize ("I've seen this rule on
    this host before"), so the synth round-1 prompt can too — via plain SQL,
    never embeddings. Candidates are verdict-bearing investigations that ended
    (:func:`ended_with_verdict_sql`)
    for the same ``rule_name`` within ``window_days``, ranked into three
    similarity tiers (higher tier first):

    1. ``rule+src+dest`` — exact triple (both endpoints match).
    2. ``rule+endpoint`` — same rule plus one shared endpoint (prior ``src_ip``
       == our src OR prior ``dest_ip`` == our dest; same-position match, so a
       reversed flow ranks as rule-only — deterministic and cheap over guessing
       direction semantics).
    3. ``rule`` — same rule only.

    Within a tier: newest first (``created_at`` desc, id desc as tiebreak).
    Implemented as ONE query with a CASE ranking rather than 3 stacked queries:
    the ``rule_name`` equality prefix rides ``ix_investigations_similarity``
    either way, and a single ordered scan keeps the tier/recency ordering in
    SQL where it is trivially deterministic. A ``None`` endpoint contributes no
    tier condition (NULL == NULL is shared *absence*, not a shared endpoint).

    Pipeline-fallback rows (E1.2 failure noise, never memory) are excluded IN
    SQL via the persisted ``is_fallback`` column — the twin of
    :func:`~soc_ai.triage_models.is_pipeline_fallback` stamped at
    finalize/resolve. ``.isnot(True)`` folds NULL (legacy / not-yet-finalized
    rows) to not-a-fallback, exactly as :func:`query_page` does. That retires
    the old load-every-report Python post-filter and its 5x overscan: the query
    now selects only the digest columns and fetches exactly ``limit`` rows.

    ``kind == "hunt"`` rows are excluded for the same reason as
    :func:`latest_for_pairs`: a promoted finding's ``rule_name`` is the
    finding's TITLE, which can collide with a live rule's name by coincidence —
    without the filter a promotion's verdict would bleed into a real alert's
    prior-outcome prompt as if that rule had been triaged before.

    ``exclude_id`` drops the caller's own row. The orchestrator's in-flight row
    is still ``running`` (complete-only already excludes it) — this is for
    callers/tests that hold a concrete completed row id.

    Returns light digests (never full reports)::

        {id, created_at, verdict, confidence,
         matched_on ("rule+src+dest" | "rule+endpoint" | "rule"),
         rationale_digest (rationale collapsed + word-boundary-truncated ~280)}
    """
    if not rule_name or limit <= 0:
        return []
    cutoff = utcnow() - timedelta(days=window_days)
    whens: list[tuple[Any, int]] = []
    if src_ip is not None and dest_ip is not None:
        whens.append((and_(Investigation.src_ip == src_ip, Investigation.dest_ip == dest_ip), 0))
    endpoint_terms = []
    if src_ip is not None:
        endpoint_terms.append(Investigation.src_ip == src_ip)
    if dest_ip is not None:
        endpoint_terms.append(Investigation.dest_ip == dest_ip)
    if endpoint_terms:
        whens.append((or_(*endpoint_terms), 1))
    # No known endpoint at all ⇒ every candidate is tier 2 (rule-only).
    tier = case(*whens, else_=2) if whens else literal(2)
    q = (
        # Digest columns only — never the ORM entity, whose report/summary
        # blobs this function would deserialize just to throw away.
        select(
            Investigation.id,
            Investigation.created_at,
            Investigation.verdict,
            Investigation.confidence,
            Investigation.rationale,
            Investigation.summary,
            *LOWERED_COLUMNS,
            tier.label("tier"),
        )
        .where(
            Investigation.rule_name == rule_name,
            ended_with_verdict_sql(),
            Investigation.verdict.is_not(None),
            Investigation.created_at >= cutoff,
            # NULL-tolerant not-a-fallback, same treatment as query_page.
            Investigation.is_fallback.isnot(True),
            # A promoted hunt finding is titled, not ruled — see the docstring.
            Investigation.kind != "hunt",
        )
        .order_by(tier, Investigation.created_at.desc(), Investigation.id.desc())
        .limit(limit)
    )
    if exclude_id is not None:
        q = q.where(Investigation.id != exclude_id)
    rows = (await db.execute(q)).all()
    return [
        {
            "id": row.id,
            "created_at": row.created_at,
            "verdict": row.verdict,
            "confidence": row.confidence,
            "matched_on": _PRIOR_TIER_LABELS[int(row.tier)],
            "rationale_digest": rationale_digest(row.rationale, lowered_of(row)),
        }
        for row in rows
    ]


@dataclass(frozen=True)
class EarlierVerdict:
    """One earlier verdict of soc-ai on the same rule and pair."""

    id: str
    at: datetime | None
    verdict: str
    confidence: float | None
    summary: str | None
    # The verdict change, when a gate lowered the verdict of the model. The
    # summary is then the text of the model.
    change: str | None = None


@dataclass(frozen=True)
class EarlierVerdicts:
    """The earlier verdicts on one rule and pair: a count for each verdict and the newest."""

    counts: dict[str, int]
    newest: list[EarlierVerdict]

    @property
    def total(self) -> int:
        return sum(self.counts.values())


async def earlier_verdicts(
    db: AsyncSession,
    *,
    rule_name: str | None,
    src_ip: str | None,
    dest_ip: str | None,
    alert_es_id: str | None,
    alert_at: datetime | None,
    window_days: int,
    limit: int,
) -> EarlierVerdicts | None:
    """The verdicts that soc-ai gave earlier to this rule on this source and destination.

    Only the exact tier of :func:`prior_outcomes`: the same rule, the same
    source and the same destination, in that position. A reversed flow or one
    shared endpoint is a different pair. The window is the ``window_days``
    before the time of the alert, read on the event time of each row
    (``event_at``, or ``created_at`` on a row with none). With no alert time the
    window ends now.

    A row counts when it is an alert investigation that ended with a verdict
    (:func:`ended_with_verdict_sql`). Out:
    a promoted hunt finding or lead (its ``rule_name`` is a title), a run whose
    subject is a hunt, a pipeline fallback, a backtest replay, a run marked as
    a synthetic evaluation, and every run of the same alert, so a re-run does
    not read its own earlier verdict.

    Returns ``None`` when the alert has no rule or no full pair, or when no
    row matches. Otherwise the count for each verdict over every match and the
    newest ``limit`` rows, newest first.
    """
    if not rule_name or not src_ip or not dest_ip or limit <= 0:
        return None
    end = _naive_utc(alert_at) or utcnow()
    start = end - timedelta(days=window_days)
    at = func.coalesce(Investigation.event_at, Investigation.created_at)
    where = [
        # The equality prefix rides ix_investigations_similarity.
        Investigation.rule_name == rule_name,
        Investigation.src_ip == src_ip,
        Investigation.dest_ip == dest_ip,
        ended_with_verdict_sql(),
        Investigation.verdict.is_not(None),
        at >= start,
        at <= end,
        Investigation.is_fallback.isnot(True),
        Investigation.is_synth_eval.isnot(True),
        Investigation.kind.not_in(PROMOTED_KINDS),
        not_hunt_subject(),
        not_backtest(),
    ]
    if alert_es_id:
        where.append(Investigation.alert_es_id != alert_es_id)
    count_rows = (
        await db.execute(
            select(Investigation.verdict, func.count())
            .where(*where)
            .group_by(Investigation.verdict)
        )
    ).all()
    counts = {str(v): int(n) for v, n in count_rows if v}
    if not counts:
        return None
    rows = (
        await db.execute(
            select(
                Investigation.id,
                at.label("at"),
                Investigation.verdict,
                Investigation.confidence,
                Investigation.summary,
                *LOWERED_COLUMNS,
            )
            .where(*where)
            .order_by(at.desc(), Investigation.id.desc())
            .limit(limit)
        )
    ).all()
    return EarlierVerdicts(
        counts=counts,
        newest=[
            EarlierVerdict(
                id=str(r.id),
                at=r.at,
                verdict=str(r.verdict),
                confidence=r.confidence,
                summary=r.summary if lowered is None else lowered.summary or lowered.reason,
                change=lowered.change if lowered is not None else None,
            )
            for r, lowered in ((r, lowered_of(r)) for r in rows)
        ],
    )


def _naive_utc(value: datetime | None) -> datetime | None:
    """A time as naive UTC, the shape every stamp of the store holds."""
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


# How far back a community id still means "the same session". A community id is
# a hash of the five-tuple, and a five-tuple is reused: the same client port
# talking to the same service days later is a different conversation wearing the
# same name. A day is generous for one session and short enough that a reuse
# rarely lands inside it. The two range alerts that reached opposite verdicts
# were twenty-eight minutes apart.
SESSION_WINDOW_MINUTES = 1440


async def session_verdicts(
    db: AsyncSession,
    *,
    community_id: str,
    exclude_id: str | None = None,
    exclude_alert_es_id: str | None = None,
    window_minutes: int = SESSION_WINDOW_MINUTES,
    limit: int = 3,
) -> list[dict[str, Any]]:
    """Verdicts already reached on the SAME network session, newest first.

    The community id is the hashed five-tuple, so this is the five-tuple key the
    row could not carry before migration 0038: same source, same destination,
    same ports, same protocol. Sibling of :func:`prior_outcomes` and
    deliberately not a tier of it. A prior outcome is a resemblance and reaches
    the model as context it may weigh against the evidence in front of it; this
    is the same conversation, already read, and it reaches the model as a
    constraint. Two alerts from one session that settle opposite ways are not
    two opinions, they are one contradiction, and the range produced exactly
    that: a true positive recommending escalation and a false positive
    recommending acknowledgement, twenty-eight minutes apart on one TCP session.

    Same candidate filters as :func:`prior_outcomes` and for the same reasons:
    ended and verdict-bearing (a running row hands out nothing), inside the
    window, not a pipeline fallback, and never a promoted hunt finding. Synthetic
    evaluation rows are excluded too, which the rule-keyed sibling does not need
    to do: a synth run is allowed to see planted scenarios, so its verdict must
    never bind a real one.

    An empty ``community_id`` returns nothing rather than matching every row
    whose session is unknown. NULL is the absence of a session, never a shared
    one.

    ``exclude_alert_es_id`` leaves out every run of the alert being triaged. A
    re-run of an alert found its own earlier run here and read that verdict as
    a second alert on the same session (dogfood 2026-10-19, R2-D9). The
    constraint is about OTHER alerts of the session. An earlier run of this
    alert is the alert's own history, and an analyst verdict on it reaches the
    run on its own path.

    Returns light digests (never full reports)::

        {id, created_at, verdict, confidence, rationale_digest}
    """
    if not community_id or limit <= 0:
        return []
    cutoff = utcnow() - timedelta(minutes=window_minutes)
    q = (
        select(
            Investigation.id,
            Investigation.created_at,
            Investigation.verdict,
            Investigation.confidence,
            Investigation.rationale,
            Investigation.summary,
            *LOWERED_COLUMNS,
        )
        .where(
            Investigation.community_id == community_id,
            ended_with_verdict_sql(),
            Investigation.verdict.is_not(None),
            Investigation.created_at >= cutoff,
            Investigation.is_fallback.isnot(True),
            Investigation.kind != "hunt",
            Investigation.is_synth_eval.isnot(True),
        )
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .limit(limit)
    )
    if exclude_id is not None:
        q = q.where(Investigation.id != exclude_id)
    if exclude_alert_es_id:
        q = q.where(func.coalesce(Investigation.alert_es_id, "") != exclude_alert_es_id)
    rows = (await db.execute(q)).all()
    return [
        {
            "id": row.id,
            "created_at": row.created_at,
            "verdict": row.verdict,
            "confidence": row.confidence,
            "rationale_digest": rationale_digest(row.rationale, lowered_of(row)),
        }
        for row in rows
    ]


async def running_for_pairs(
    db: AsyncSession,
    pairs: list[PairKey],
) -> set[PairKey]:
    """The subset of :data:`PairKey` keys with an IN-FLIGHT run.

    :func:`latest_for_pairs` is complete-only by design (a running run must not
    hand out a verdict) — but a sweep planner that consults only completed runs
    will queue a SECOND investigation of a pair whose first run is still
    executing: a newer event id in the cluster defeats the direct id check, and
    the pair check can't see the running row. That is how the same flow got
    investigated twice minutes apart. The planner subtracts these pairs.
    No window: wedged ``running`` rows are reaped to ``error``, so a crashed
    run can't suppress its pair for long.

    NULL endpoints coalesce to ``""`` rather than excluding the row, exactly as
    in :func:`latest_for_pairs` — otherwise the guard covers only network flows
    and a host-shaped rule can be investigated twice concurrently (a manual run
    in flight would not block the scheduled one).

    Unlike :func:`latest_for_pairs`, a key naming no subject is NOT refused
    here. The two answer different questions. That one hands out a verdict, so
    it needs to know the verdict was about this alert; this one only stops the
    same work being started twice while it is already running, and a coarse
    stop is safe where a coarse verdict is not. Refusing it would let one sweep
    launch a run per address-free alert of a rule at once.

    ``kind == "hunt"`` rows are excluded exactly as in :func:`latest_for_pairs`:
    a promotion's ``rule_name`` is a finding title that can collide with a live
    rule's name, and an in-flight promotion must not suppress the sweep from
    investigating that rule's real alerts.

    A backtest replay is excluded too. The planner skips a running pair because
    the run's verdict covers the pair when it lands, and a replay's verdict
    covers nothing (:func:`is_backtest`).
    """
    if not pairs:
        return set()
    rules = list({key[0] for key in pairs})
    rows = (
        await db.scalars(
            select(Investigation).where(
                Investigation.rule_name.in_(rules),
                Investigation.status == "running",
                Investigation.kind != "hunt",
                not_backtest(),
            )
        )
    ).all()
    wanted = set(pairs)
    return {
        key
        for inv in rows
        if (key := pair_key(inv.rule_name, inv.src_ip, inv.dest_ip, inv.host_name)) in wanted
    }


# One recorded acknowledgement fan-out, written onto the investigation whose
# verdict was inherited, so the writes an old verdict is still producing stay
# attributable to it and outlive the sweep that made them.
INHERITED_ACK_EVENT_KIND = "inherited_ack"

# Recorded event kinds that can carry a retrieval. Mirrors
# ``soc_ai.agent.evidence.RETRIEVAL_EVENT_KINDS``, spelled here rather than
# imported because the store never imports the agent package.
_RETRIEVAL_EVENT_KINDS = ("tool_result", "targeted_tool_result", "oracle_adjudication")


async def retrieval_events_for(
    db: AsyncSession, inv_ids: Sequence[str]
) -> dict[str, list[tuple[str, Any]]]:
    """Recorded retrieval-shaped events, grouped by investigation id.

    Only :data:`_RETRIEVAL_EVENT_KINDS` are read: the rest of a run's event
    stream is prompt assembly, model text and bookkeeping, and pulling it would
    load every model response on the box to answer a yes/no question.

    Deliberately dumb — it returns rows, and the caller asks
    :func:`soc_ai.agent.evidence.recorded_run_retrieved_evidence` what they mean.
    """
    if not inv_ids:
        return {}
    rows = (
        await db.execute(
            select(
                InvestigationEvent.investigation_id,
                InvestigationEvent.kind,
                InvestigationEvent.payload,
            ).where(
                InvestigationEvent.investigation_id.in_(list(dict.fromkeys(inv_ids))),
                InvestigationEvent.kind.in_(_RETRIEVAL_EVENT_KINDS),
            )
        )
    ).all()
    out: dict[str, list[tuple[str, Any]]] = {}
    for inv_id, kind, payload in rows:
        out.setdefault(inv_id, []).append((kind, payload))
    return out


# The event kinds that hold an auto-ack record of a run, and the kinds that
# :func:`ack_source_facts` reads to judge the verdict of a run again.
_ACK_RECORD_KINDS = ("auto_ack", "auto_ack_skipped")
_ACK_SOURCE_EVENT_KINDS = (
    *_ACK_RECORD_KINDS,
    "citation_validation",
    "oracle_adjudication",
    "enriched_alert_context",
)


# The ``cause`` of an ``ioc_unread`` hold in the ``auto_ack_skipped`` event when
# the grid gave no records of the flow (:func:`soc_ai.agent.gates.flow_unread`).
# The blocklist and MISP answered, so each surface names the flow.
FLOW_UNREAD = "flow_unread"


@dataclass(frozen=True)
class AckSourceFacts:
    """What the store holds about the verdict of one inheritance source.

    These are the inputs of the direct auto-ack that read the report and not
    the alert (:func:`soc_ai.agent.orchestrator.auto_ack_verdict_hold`).

    ``citations`` is the length of the citation list of the stored report. A
    report with no list counts 0. ``coverage`` is the resolved share of those
    citations, from the ``citation_validation`` event, or None when the
    Oracle wrote the report: the direct path reads the coverage the same way.
    ``ack_recorded`` is True when the run holds an ``auto_ack`` or an
    ``auto_ack_skipped`` event of its own. ``oracle_dissent`` is True when the
    override gate withheld an Oracle verdict of another class, as on the direct
    path. ``oracle_other_verdict`` is True when a stored Oracle answer of the
    run is not a false positive and the gate did not withhold it.
    ``enrichments`` is the indicator enrichment of the newest
    ``enriched_alert_context`` event of the run, or None when the run
    recorded no such event with an enrichment map. ``prefetch_gaps`` is the
    record of the same event of the pivots that gave no evidence.
    ``hashes_checked`` names the hashes that the run looked up with no hit:
    they have no enrichment record.
    """

    alert_es_id: str
    confidence: float | None
    citations: int
    coverage: float | None
    ack_recorded: bool
    oracle_dissent: bool = False
    enrichments: dict[str, Any] | None = None
    oracle_other_verdict: bool = False
    prefetch_gaps: dict[str, Any] = field(default_factory=dict)
    hashes_checked: tuple[str, ...] = ()


@dataclass(frozen=True)
class StoredEvent:
    """The kind and the payload of one stored event of a run."""

    kind: str
    payload: Any


async def citation_events(db: AsyncSession, inv_ids: Sequence[str]) -> dict[str, list[StoredEvent]]:
    """The ``citation_validation`` events of each run, oldest first, by run id.

    One statement for the batch. A run with no such event is absent. An alert
    row counts its citations from this (panel 1.6.2, M7).
    """
    ids = list(dict.fromkeys(i for i in inv_ids if i))
    if not ids:
        return {}
    rows = await db.execute(
        select(
            InvestigationEvent.investigation_id,
            InvestigationEvent.kind,
            InvestigationEvent.payload,
        )
        .where(
            InvestigationEvent.investigation_id.in_(ids),
            InvestigationEvent.kind == "citation_validation",
        )
        .order_by(InvestigationEvent.investigation_id, InvestigationEvent.sequence)
    )
    out: dict[str, list[StoredEvent]] = {}
    for inv_id, kind, payload in rows.all():
        out.setdefault(str(inv_id), []).append(StoredEvent(str(kind), payload))
    return out


async def ack_source_facts(db: AsyncSession, inv_ids: Sequence[str]) -> dict[str, AckSourceFacts]:
    """The :class:`AckSourceFacts` of each inheritance source, by id.

    The inheritance fan-out reads this before it lends a verdict (review
    2026-12-21, Q4). Two statements cover the batch. An id with no row is
    absent from the answer.
    """
    ids = list(dict.fromkeys(i for i in inv_ids if i))
    if not ids:
        return {}
    runs = (
        await db.execute(
            select(
                Investigation.id,
                Investigation.alert_es_id,
                Investigation.confidence,
                Investigation.report,
            ).where(Investigation.id.in_(ids))
        )
    ).all()
    events = (
        await db.execute(
            select(
                InvestigationEvent.investigation_id,
                InvestigationEvent.kind,
                InvestigationEvent.payload,
            )
            .where(
                InvestigationEvent.investigation_id.in_(ids),
                InvestigationEvent.kind.in_(_ACK_SOURCE_EVENT_KINDS),
            )
            .order_by(InvestigationEvent.investigation_id, InvestigationEvent.sequence)
        )
    ).all()
    by_run: dict[str, list[tuple[str, Any]]] = {}
    for inv_id, kind, payload in events:
        by_run.setdefault(str(inv_id), []).append((str(kind), payload))
    out: dict[str, AckSourceFacts] = {}
    for inv_id, alert_es_id, confidence, report in runs:
        rep = report if isinstance(report, dict) else {}
        cited = rep.get("citations")
        run_events = by_run.get(str(inv_id), [])
        enrichments, prefetch_gaps, hashes_checked = _recorded_context(run_events)
        coverage: float | None = None
        # The direct path passes no coverage when the Oracle wrote the report,
        # because the local resolution measured other citations. The report
        # keeps a ``local_verdict`` exactly then.
        if rep.get("local_verdict") is None:
            for kind, payload in run_events:
                raw = payload.get("coverage_ratio") if isinstance(payload, dict) else None
                if kind == "citation_validation" and isinstance(raw, int | float):
                    coverage = float(raw)
        out[str(inv_id)] = AckSourceFacts(
            alert_es_id=str(alert_es_id or ""),
            confidence=confidence,
            citations=len(cited) if isinstance(cited, list) else 0,
            coverage=coverage,
            ack_recorded=any(kind in _ACK_RECORD_KINDS for kind, _ in run_events),
            oracle_dissent=any(
                kind == "oracle_adjudication" and _oracle_withheld(payload)
                for kind, payload in run_events
            ),
            enrichments=enrichments,
            prefetch_gaps=prefetch_gaps,
            hashes_checked=hashes_checked,
            oracle_other_verdict=any(
                kind == "oracle_adjudication" and _oracle_other_verdict(payload)
                for kind, payload in run_events
            ),
        )
    return out


# The ``auto_ack_skipped`` reasons that the inheritance fan-out asks again on
# its own, with the same inputs: the high-stakes guard reads the standing rule
# decisions. Such a hold of the alert's own run does not hold the alert there.
_OWN_HOLDS_ASKED_AGAIN = frozenset({"high_stakes"})


async def held_own_acks(db: AsyncSession, inv_ids: Sequence[str]) -> set[str]:
    """The ids of *inv_ids* whose own unattended acknowledge a guard held.

    Such a run holds an ``auto_ack_skipped`` event and no ``auto_ack`` event
    with ``success`` true. The card of its alert leaves the acknowledge to a
    person. The inheritance fan-out does not
    close that alert with the verdict of a sibling (review 2026-12-22,
    AA-2). A hold in :data:`_OWN_HOLDS_ASKED_AGAIN` is left out. One
    statement covers the batch.
    """
    ids = list(dict.fromkeys(i for i in inv_ids if i))
    if not ids:
        return set()
    rows = (
        await db.execute(
            select(
                InvestigationEvent.investigation_id,
                InvestigationEvent.kind,
                InvestigationEvent.payload,
            ).where(
                InvestigationEvent.investigation_id.in_(ids),
                InvestigationEvent.kind.in_(_ACK_RECORD_KINDS),
            )
        )
    ).all()
    held: set[str] = set()
    landed: set[str] = set()
    for inv_id, kind, payload in rows:
        p = payload if isinstance(payload, dict) else {}
        if kind == "auto_ack":
            if p.get("success") is True:
                landed.add(str(inv_id))
        elif p.get("reason") not in _OWN_HOLDS_ASKED_AGAIN:
            held.add(str(inv_id))
    return held - landed


def _recorded_context(
    run_events: list[tuple[str, Any]],
) -> tuple[dict[str, Any] | None, dict[str, Any], tuple[str, ...]]:
    """The facts of the newest ``enriched_alert_context``.

    The enrichment map, the prefetch gaps, and the hashes with no hit. The map
    is None when the run recorded no such event, or when its payload holds no
    enrichment map: soc-ai cannot say that no indicator matched.
    """
    newest: Any = None
    for kind, payload in run_events:
        if kind == "enriched_alert_context":
            newest = payload
    p = newest if isinstance(newest, dict) else {}
    enrichments = p.get("enrichments")
    gaps = p.get("prefetch_gaps")
    hashes = p.get("hashes_checked")
    return (
        dict(enrichments) if isinstance(enrichments, dict) else None,
        dict(gaps) if isinstance(gaps, dict) else {},
        tuple(str(h) for h in hashes) if isinstance(hashes, list) else (),
    )


def _oracle_withheld(payload: Any) -> bool:
    """Whether the override gate withheld one recorded Oracle answer.

    The direct path holds the acknowledge for this mark (``override_withheld``)
    with the reason ``oracle_dissent``.
    """
    p = payload if isinstance(payload, dict) else {}
    return bool(p.get("override_withheld"))


def _oracle_other_verdict(payload: Any) -> bool:
    """Whether one recorded Oracle answer gave another verdict and stood.

    A stored answer that is not a false positive, with no withheld mark. That
    holds a false positive that an analyst set over an Oracle true positive,
    and that is the careful side for a write with no person. The reason is
    ``oracle_other_verdict``: the Oracle cited evidence, so the words of
    ``oracle_dissent`` are false for this case (review 2026-12-21).
    """
    p = payload if isinstance(payload, dict) else {}
    if p.get("override_withheld"):
        return False
    answer = p.get("oracle_verdict")
    return answer is not None and answer != "false_positive"


async def record_inherited_ack_hold(db: AsyncSession, source_id: str, payload: Any) -> bool:
    """Record the hold of an inherited acknowledge on its source, one time.

    The event is ``auto_ack_skipped``, the event the direct path writes, so
    the investigation card and the rule decisions read the reason. A source
    that holds an auto-ack record of its own keeps that record and gets no
    second one: the direct path decided first. Returns True when it wrote.
    The caller commits.
    """
    found = (
        await db.scalars(
            select(InvestigationEvent.id)
            .where(
                InvestigationEvent.investigation_id == source_id,
                InvestigationEvent.kind.in_(_ACK_RECORD_KINDS),
            )
            .limit(1)
        )
    ).first()
    if found is not None:
        return False
    await add_event(db, source_id, "auto_ack_skipped", payload)
    return True


# The holds of alerts that inherit the verdict of an investigation, on that
# investigation. The type is not ``auto_ack_skipped``: that event says that the
# own alert of the investigation is held.
INHERITED_HOLD_EVENT_KIND = "inherited_ack_hold"

# The ``cause`` of an ``ioc_unread`` hold whose source investigation recorded
# no blocklist and MISP results.
SOURCE_NO_RESULTS = "source_no_results"
# The ``cause`` of an ``ioc_unread`` hold whose source investigation could not
# read the records of its flow. ``flow_unread`` names the flow of the alert.
SOURCE_FLOW_UNREAD = "source_flow_unread"

# The most alerts that one record names. ``more`` says that the record is full.
_INHERITED_HOLD_MAX = 200


@dataclass(frozen=True)
class HeldInheritedAlert:
    """An alert whose inherited acknowledge soc-ai holds for a blocklist or MISP fact.

    ``reason`` is ``ioc_hit`` or ``ioc_unread``, ``indicators`` the indicators
    of the alert or of its source investigation behind it, ``feeds`` the feeds
    that list each one (``{"indicator", "feeds"}``), and ``cause`` tells an ``ioc_unread`` with no
    indicator apart (:data:`SOURCE_NO_RESULTS`). ``source_id`` is the
    investigation whose false positive the alert inherits. The attributes that
    a rule item reads have the names of an open false positive.
    """

    alert_es_id: str
    reason: str
    indicators: tuple[str, ...] = ()
    cause: str | None = None
    source_id: str = ""
    rule_name: str = ""
    event_at: datetime | None = None
    created_at: datetime | None = None
    src_ip: str | None = None
    dest_ip: str | None = None
    host_name: str | None = None
    severity: str | None = None
    # When the grid last stated the alert as open. None: no read yet.
    grid_read_at: datetime | None = None
    # The record that names the alert was full: its source holds more alerts.
    more: bool = False
    feeds: tuple[dict[str, Any], ...] = ()

    def to_entry(self) -> dict[str, Any]:
        """The alert as the record stores it."""
        return {
            "alert_id": self.alert_es_id,
            "indicators": list(self.indicators),
            **({"indicator_feeds": [dict(f) for f in self.feeds]} if self.feeds else {}),
            "event_at": self.event_at.isoformat() if self.event_at else None,
            "src_ip": self.src_ip,
            "dest_ip": self.dest_ip,
            "host_name": self.host_name,
            "severity": self.severity,
        }


async def record_inherited_alert_holds(
    db: AsyncSession, source_id: str, reason: str, alerts: Sequence[HeldInheritedAlert]
) -> bool:
    """Record the held alerts on the source investigation. Returns True when it wrote.

    One event for one source and one reason, and one entry in it for one
    alert. Each sweep meets the same alerts again, so an alert that the event
    names already with the same indicators and feeds writes nothing. A full record drops
    the alerts that this sweep did not hold, the oldest entry first. When
    every entry is still held, the record keeps them and sets ``more``. The
    caller commits.
    """
    now: dict[str, dict[str, Any]] = {a.alert_es_id: a.to_entry() for a in alerts if a.alert_es_id}
    if not now:
        return False
    cause = next((a.cause for a in alerts if a.cause), None)
    rows = (
        await db.scalars(
            select(InvestigationEvent)
            .where(
                InvestigationEvent.investigation_id == source_id,
                InvestigationEvent.kind == INHERITED_HOLD_EVENT_KIND,
            )
            .order_by(InvestigationEvent.sequence)
        )
    ).all()
    existing = next(
        (r for r in rows if isinstance(r.payload, dict) and r.payload.get("reason") == reason), None
    )
    prior = dict(existing.payload) if existing is not None else {}
    entries = {
        str(e.get("alert_id")): e
        for e in (prior.get("alerts") or [])
        if isinstance(e, dict) and e.get("alert_id")
    }
    merged = {
        **entries,
        **{
            aid: entry
            for aid, entry in now.items()
            if aid not in entries
            or any(
                list(entries[aid].get(key) or []) != list(entry.get(key) or [])
                for key in ("indicators", "indicator_feeds")
            )
        },
    }
    more = bool(prior.get("more"))
    if len(merged) > _INHERITED_HOLD_MAX:
        for aid in [a for a in entries if a not in now]:
            if len(merged) <= _INHERITED_HOLD_MAX:
                break
            del merged[aid]
        more = more or len(merged) > _INHERITED_HOLD_MAX
        merged = dict(list(merged.items())[:_INHERITED_HOLD_MAX])
    if merged == entries and more == bool(prior.get("more")):
        return False
    stamp = utcnow().isoformat()
    payload = {
        "reason": reason,
        **({"cause": cause} if cause else {}),
        "alerts": list(merged.values()),
        "more": more,
        "first_at": prior.get("first_at") or stamp,
        "last_at": stamp,
    }
    if existing is not None:
        # Reassigned: the JSON column does not see an edit in place.
        existing.payload = payload
    else:
        await add_event(db, source_id, INHERITED_HOLD_EVENT_KIND, payload)
    return True


def feeds_of_entry(entry: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    """The ``indicator_feeds`` of a stored hold record. An older record holds none."""
    raw = entry.get("indicator_feeds")
    return tuple(f for f in raw if isinstance(f, dict)) if isinstance(raw, list) else ()


def _entry_time(value: Any) -> datetime | None:
    """The stored event time of an entry as naive UTC, or None."""
    try:
        at = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return at.astimezone(UTC).replace(tzinfo=None) if at.tzinfo else at


async def _inherits_other_verdict(
    db: AsyncSession, alerts: Sequence[HeldInheritedAlert], *, window_days: int
) -> set[str]:
    """The alerts whose newest inherited verdict is no false positive any more.

    The tier of the event rows of the Alerts page: the newest investigation of
    the rule and the pair. So a page of the holds and the Alerts page state one
    verdict.
    """
    keys = {a.alert_es_id: pair_key(a.rule_name, a.src_ip, a.dest_ip, a.host_name) for a in alerts}
    pairs = await latest_for_pairs(db, list(set(keys.values())), window_days=window_days)
    out: set[str] = set()
    for a in alerts:
        run = pairs.get(keys[a.alert_es_id])
        if run is not None and run.verdict != "false_positive":
            out.add(a.alert_es_id)
    return out


async def held_inherited_alerts(
    db: AsyncSession, *, window_days: int, rule_names: Sequence[str] | None = None
) -> list[HeldInheritedAlert]:
    """The alerts whose inherited acknowledge soc-ai holds now, the newest event first.

    ``window_days`` is ``webui_inherit_window_days``: a source outside it lends
    its verdict to no alert, and a later sweep investigates the alert. Left
    out: a source that is archived or is no false positive any more, an alert
    that the grid states as acknowledged or gone, and an alert with an investigation
    of its own that ended with a verdict, because that verdict decides it. Also left out:
    an alert that inherits another verdict now, from a newer investigation of
    its rule and its pair (:func:`_inherits_other_verdict`). An alert under
    two sources counts one time, for the newest source.
    """
    from soc_ai.store import rule_decisions as rd_store  # noqa: PLC0415 - lazy: it imports this

    conds: list[Any] = [
        InvestigationEvent.kind == INHERITED_HOLD_EVENT_KIND,
        ended_with_verdict_sql(),
        Investigation.verdict == "false_positive",
        Investigation.archived_at.is_(None),
        Investigation.created_at >= utcnow() - timedelta(days=window_days),
    ]
    if rule_names is not None:
        conds.append(Investigation.rule_name.in_(sorted({r for r in rule_names if r})))
    rows = (
        await db.execute(
            select(
                Investigation.id,
                Investigation.rule_name,
                Investigation.created_at,
                InvestigationEvent.payload,
            )
            .join(InvestigationEvent, InvestigationEvent.investigation_id == Investigation.id)
            .where(*conds)
            .order_by(Investigation.created_at.desc(), InvestigationEvent.sequence)
        )
    ).all()
    found: dict[str, HeldInheritedAlert] = {}
    for source_id, rule_name, created_at, payload in rows:
        p = payload if isinstance(payload, dict) else {}
        for e in p.get("alerts") or []:
            if not isinstance(e, dict) or not e.get("alert_id"):
                continue
            aid = str(e["alert_id"])
            held = found.get(aid)
            # The newest source stands. Of two reasons on one source, the hit
            # is the stronger fact.
            if held is not None and not (
                held.source_id == str(source_id)
                and held.reason != "ioc_hit"
                and p.get("reason") == "ioc_hit"
            ):
                continue
            found[aid] = HeldInheritedAlert(
                alert_es_id=aid,
                reason=str(p.get("reason") or ""),
                indicators=tuple(str(i) for i in e.get("indicators") or []),
                cause=p.get("cause"),
                source_id=str(source_id),
                rule_name=str(rule_name or ""),
                event_at=_entry_time(e.get("event_at")),
                created_at=created_at,
                src_ip=e.get("src_ip"),
                dest_ip=e.get("dest_ip"),
                host_name=e.get("host_name"),
                severity=e.get("severity"),
                more=bool(p.get("more")),
                feeds=feeds_of_entry(e),
            )
    if not found:
        return []
    own = await latest_for_alerts(db, list(found))
    states = await rd_store.states_for(db, list(found))
    other = await _inherits_other_verdict(db, list(found.values()), window_days=window_days)
    out: list[HeldInheritedAlert] = []
    for aid, alert in found.items():
        run = own.get(aid)
        if (
            run is not None
            and run.is_fallback is not True
            and (run.status == "complete" or failed_with_analyst_verdict(run))
        ):
            continue
        if aid in other:
            continue
        state = states.get(aid)
        if state is not None and state[0] in rd_store.CLOSED_STATES:
            continue
        out.append(replace(alert, grid_read_at=state[1] if state else None))
    return sorted(out, key=lambda a: (a.event_at or datetime.min, a.alert_es_id), reverse=True)


# How many acknowledged alert ids one fan-out row keeps. The audit index holds
# the complete per-alert trail (one ``auto_ack_inherited`` record each, carrying
# ``inherited_from``); this is a recent sample so the row is readable and the
# payload cannot grow to the size of the fan-out itself.
_INHERITED_ACK_SAMPLE = 50


async def record_inherited_acks(
    db: AsyncSession, *, source_id: str, alert_ids: Sequence[str], rule_name: str | None = None
) -> None:
    """Record a sweep's fan-out on the investigation the verdict came from.

    The inheritance path acknowledges alerts in Security Onion without creating
    an investigation of its own, so until now the only trace was a per-sweep
    counter on :class:`~soc_ai.webui.autotriage.AutoTriageStatus` that died when
    the sweep ended. On the deployed instance that counter had reached 110,635
    grid writes against 2,768 from the direct path, and no surface in the
    product could say so.

    Writing it onto the SOURCE investigation answers the question in the
    direction an analyst asks it: not "how many acks happened last night" but
    "what has this one false positive been acknowledging on my grid since I
    closed it".

    ONE row per source, updated in place. The sweep runs every few minutes and
    the largest single fan-out on record is 945 acknowledgements, so a row per
    sweep would bury the investigation's own timeline under its own aftermath
    and grow without limit. The count is cumulative and the id list keeps the
    most recent :data:`_INHERITED_ACK_SAMPLE`; the audit trail holds all of them.
    """
    ids = [a for a in alert_ids if a]
    if not ids:
        return
    now = utcnow().isoformat()
    existing = (
        await db.scalars(
            select(InvestigationEvent)
            .where(
                InvestigationEvent.investigation_id == source_id,
                InvestigationEvent.kind == INHERITED_ACK_EVENT_KIND,
            )
            .order_by(InvestigationEvent.sequence)
            .limit(1)
        )
    ).first()
    if existing is not None:
        prior = existing.payload if isinstance(existing.payload, dict) else {}
        prior_ids = prior.get("alert_ids")
        prior_ids = list(prior_ids) if isinstance(prior_ids, list) else []
        prior_count = prior.get("acked")
        prior_count = prior_count if isinstance(prior_count, int) else len(prior_ids)
        # Reassigned, not mutated in place: SQLAlchemy's plain JSON column does
        # not track in-place edits, so an .append() here would commit nothing.
        existing.payload = {
            "acked": prior_count + len(ids),
            "alert_ids": (prior_ids + ids)[-_INHERITED_ACK_SAMPLE:],
            "rule_name": prior.get("rule_name") or rule_name or "",
            "first_at": prior.get("first_at") or prior.get("at") or now,
            "last_at": now,
        }
        await db.commit()
        return
    await add_event(
        db,
        source_id,
        INHERITED_ACK_EVENT_KIND,
        {
            "acked": len(ids),
            "alert_ids": ids[-_INHERITED_ACK_SAMPLE:],
            "rule_name": rule_name or "",
            "first_at": now,
            "last_at": now,
        },
    )
    await db.commit()


async def acknowledged_with_no_person(db: AsyncSession, alert_ids: Sequence[str]) -> set[str]:
    """The alerts of ``alert_ids`` that the store names as acknowledged by soc-ai alone.

    An ``auto_ack`` that succeeded on an investigation of the alert, or the
    id in the record of the inherited acknowledges of a source investigation.
    That record keeps the last :data:`_INHERITED_ACK_SAMPLE` ids only, so an
    alert that is not here can still be such an alert: the audit trail holds
    each one.
    """
    wanted = {a for a in alert_ids if a}
    if not wanted:
        return set()
    found: set[str] = set()
    ordered = sorted(wanted)
    for start in range(0, len(ordered), 500):
        chunk = ordered[start : start + 500]
        rows = await db.execute(
            select(Investigation.alert_es_id, InvestigationEvent.payload)
            .join(InvestigationEvent, InvestigationEvent.investigation_id == Investigation.id)
            .where(Investigation.alert_es_id.in_(chunk), InvestigationEvent.kind == "auto_ack")
        )
        found |= {
            str(alert_id)
            for alert_id, payload in rows.all()
            if isinstance(payload, dict) and payload.get("success") is True
        }
    lent = await db.scalars(
        select(InvestigationEvent.payload["alert_ids"]).where(
            InvestigationEvent.kind == INHERITED_ACK_EVENT_KIND
        )
    )
    for ids in lent.all():
        found |= wanted.intersection(str(i) for i in ids if i) if isinstance(ids, list) else set()
    return found


async def inherited_ack_total(db: AsyncSession, *, source_id: str | None = None) -> int:
    """Alerts acknowledged by verdict inheritance — all time, or for one source.

    Summed in SQL over the recorded fan-outs (``json_extract`` on the payload,
    the expression the fallback-provenance denormalization already uses) so the
    running total costs one query rather than a scan of every payload in Python.
    ``as_integer`` is ``json_extract`` on SQLite and a cast of ``->>`` on
    PostgreSQL, which cannot sum a JSON value.
    """
    stmt = select(
        func.coalesce(func.sum(InvestigationEvent.payload["acked"].as_integer()), 0)
    ).where(InvestigationEvent.kind == INHERITED_ACK_EVENT_KIND)
    if source_id is not None:
        stmt = stmt.where(InvestigationEvent.investigation_id == source_id)
    return int(await db.scalar(stmt) or 0)
