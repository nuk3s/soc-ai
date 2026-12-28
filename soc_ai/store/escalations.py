"""Store helpers for the alert escalation ledger.

One row per alert soc-ai has escalated to a Security Onion case. The ledger is
soc-ai's own record, not a reading of the grid: Security Onion writes nothing
on the alert when soc-ai attaches it to a case, so there is no flag on the
document to trust, and its case index is a refreshed read that lags the write.

The order of operations is what makes a repeated press safe, and EVERY path
that opens a case follows it — the group escalate and the single-alert escalate
an analyst runs from an investigation alike:

1. :func:`claim` inserts a row per alert. The unique index on ``alert_id`` means
   the insert either succeeds or tells you somebody already holds the alert, in
   one round trip, with no window between the check and the write.
2. :func:`start_create` writes the title of the case on the claim, and then the
   case is opened. A press that dies after the create left soc-ai leaves a claim
   that names the case it asked for.
3. :func:`record_case` writes the case id onto the claim, or :func:`release`
   drops it when Security Onion is known to have opened nothing.
4. :func:`end_press` marks a claim that is still without a case id as ended.
   Until then, and for at most :data:`SETTLING`, the claim is in flight and no
   other press releases it (:func:`open_claims`).
5. :func:`hold_no_answer` replaces step 4 when the create or the attach got no
   answer. The case can exist, so the claim names it and holds the alert for
   :data:`SETTLING`, and no press opens a second case in that time.

``press_ended_at`` and ``no_answer_title`` together name the state of a claim
with no case id:

* no title: no create left soc-ai, or its result is known. An ended press
  leaves the claim to the next press at once.
* a title and no end: the press works on its create or its attach now.
* a title and an end: the press got no answer. The claim holds the alert.

There is deliberately no helper for recording a case that was opened WITHOUT
claiming first. One existed for the single-alert path, on the reasoning that it
had idempotency of its own and did not need to reserve anything; that
idempotency was keyed to one investigation and one action, so it could not see a
group escalate over the same alert, and the group escalate could not see it
either until the case was already open. Both presses passed their own check and
Security Onion ended with two cases on one alert. A post-hoc record is not a
guard, and leaving the helper in place is an invitation to write the next
escalate path the same way.

A claim with no case id is an escalate whose outcome nobody knows: the request
may have created a case and then failed on the attach, or failed before
anything was written. Callers reconcile those against the grid's own case links
rather than guessing, which is what :func:`unresolved` is for.

That reconciliation is lazy and press-scoped: it happens only when somebody
presses escalate on a group that happens to contain the same alert, and only
when the grid answers. So an unreconciled claim is not self-healing. It sits
there holding the unique index, refusing every future escalate of that alert,
and until :func:`stranded` there was no way to enumerate the table at all —
every reader here is keyed by an explicit list of alert ids, which is fine for
the press path and useless for the question "what is stuck".
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import ColumnElement, and_, delete, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store.dialect import is_sqlite
from soc_ai.store.models import AlertEscalation

_LOGGER = logging.getLogger(__name__)

# How long a claim is allowed to be open before it counts as stranded.
#
# Not zero, because the ledger is deliberately claim-first: every escalate
# writes a row with no case id and fills it in a moment later, so a window of
# zero would report the healthy path as broken on every press. Not hours
# either, because the failures this exists to show — a gateway timeout, a grid
# that took the create and refused the attach — resolve or do not resolve
# inside one request. Fifteen minutes is comfortably longer than any escalate
# and short enough that a stuck claim is on screen the same shift it happened.
SETTLING = timedelta(minutes=15)

# The clocks of the app and of the store can differ by this much. A takeover
# comes at least SETTLING after the claim, so the two cannot be confused.
_STORE_SKEW = timedelta(minutes=5)

# How often :func:`claim` tries to store the claims of one press, and the wait
# before each new try. SQLite takes one write at a time, and each try waits for
# its lock (busy_timeout) before it fails.
CLAIM_ATTEMPTS = 3
CLAIM_RETRY_WAIT_S = 0.2

# The person of a row when soc-ai does not know who opened its case.
UNKNOWN_ACTOR = "unknown"

# How many stranded claims one read returns. The count is reported separately
# and is NOT len(rows): a surface that showed twenty rows and called it twenty
# would under-report a ledger with two hundred stuck claims, which is the same
# silent-cap failure this list exists to expose in the first place.
STRANDED_LIMIT = 50


async def claim(
    db: AsyncSession, alert_ids: list[str], *, actor: str = UNKNOWN_ACTOR
) -> tuple[list[str], list[str]]:
    """Claim ``alert_ids`` for escalation. Returns ``(claimed, already_held)``.

    An id in ``already_held`` has a row somebody else wrote, so this call must not
    open a case for it. The insert of such an id does nothing, so one collision
    does not roll back the claims around it.

    Preserves the caller's order and ignores duplicates within one call: the
    same alert asked for twice is claimed once and reported once.

    A store that is busy with other writes gets :data:`CLAIM_ATTEMPTS` tries.
    The claims of one call commit together, so a failed try leaves none of them
    and the next try starts again. A savepoint for each insert broke that: the
    driver of SQLite starts no transaction for a savepoint, so the release of
    the first one committed its claim. The last failure goes to the caller,
    which then opens no case.

    The inserts go in the order of the ids, on every call. PostgreSQL makes the
    insert of an id wait for the end of a claim that has it and is not
    committed yet. Two calls that inserted the same alerts in different orders
    waited for each other. PostgreSQL then ended one of them as a deadlock, and
    that press answered 500.
    """
    for attempt in range(1, CLAIM_ATTEMPTS):
        try:
            return await _claim_once(db, alert_ids, actor)
        except OperationalError:
            await db.rollback()
            _LOGGER.warning("the store did not take the claims of an escalate, try %d", attempt)
            await asyncio.sleep(CLAIM_RETRY_WAIT_S)
    return await _claim_once(db, alert_ids, actor)


async def _claim_once(
    db: AsyncSession, alert_ids: list[str], actor: str
) -> tuple[list[str], list[str]]:
    """One try of :func:`claim`."""
    won: set[str] = set()
    ids = list(dict.fromkeys(i for i in alert_ids if i))
    insert = sqlite_insert if is_sqlite(db.get_bind()) else postgresql_insert
    for alert_id in sorted(ids):
        result = await db.execute(
            insert(AlertEscalation)
            .values(alert_id=alert_id, escalated_by=actor)
            .on_conflict_do_nothing(index_elements=[AlertEscalation.alert_id])
        )
        if getattr(result, "rowcount", 0) == 1:
            won.add(alert_id)
    await db.commit()
    return [i for i in ids if i in won], [i for i in ids if i not in won]


def _no_create_yet(taken_at: datetime) -> tuple[ColumnElement[bool], ...]:
    """A claim that the press of ``taken_at`` still holds, with no create behind it."""
    return (
        AlertEscalation.case_id.is_(None),
        AlertEscalation.no_answer_title.is_(None),
        AlertEscalation.press_ended_at.is_(None),
        AlertEscalation.created_at <= taken_at + _STORE_SKEW,
    )


async def start_create(
    db: AsyncSession, alert_ids: list[str], *, title: str, taken_at: datetime
) -> list[str]:
    """Write the asked title on each claim, right before its create leaves soc-ai.

    Returns the alerts whose claim still belongs to the press. The caller
    sends no create for any other alert. A press that died between the create
    and its answer left a claim with no title, and the next press then made no
    search and opened a second case (audit 2026-12-22, S-escalate-3).

    The claim time becomes now, because the hold and the search for the case
    count from the create. The creates of a group leave one after the other,
    so a create can leave long after :func:`claim`. A press that took the
    claim over in that time gave it a claim time after ``taken_at``, the naive
    UTC time when the caller got its claims, and the row no longer matches.

    The claims of one call get one claim time. One create opens one case for
    all of them, and the search for a lost case reads them as one create
    (:func:`soc_ai.webui.no_answer.lost_cases`). The time of SQLite has a
    resolution of one second, and the creates of one press start in the same
    second. So the time gets the microseconds of the app clock, and two creates
    have two claim times.
    """
    started: list[str] = []
    now = (await db.execute(select(func.now()))).scalar_one()
    if not now.microsecond:
        now = now.replace(microsecond=datetime.now(UTC).microsecond)
    for alert_id in dict.fromkeys(i for i in alert_ids if i):
        result = await db.execute(
            update(AlertEscalation)
            .where(
                AlertEscalation.alert_id == alert_id,
                AlertEscalation.case_id.is_(None),
                AlertEscalation.press_ended_at.is_(None),
                AlertEscalation.created_at <= taken_at + _STORE_SKEW,
            )
            .values(no_answer_title=title, no_answer_case_id=None, created_at=now)
            .execution_options(synchronize_session=False)
        )
        if getattr(result, "rowcount", 0) == 1:
            started.append(alert_id)
    await db.commit()
    return started


async def record_case(
    db: AsyncSession, alert_id: str, case_id: str, *, found: bool = False
) -> None:
    """Write the opened case's id onto an existing claim.

    A no-op when the claim is gone or already carries a case id: the first case
    an alert reached is the one the ledger keeps, so a later duplicate (opened
    before this table existed, or by a path that does not claim) cannot
    overwrite the answer a skip is based on.

    ``found`` says that a read of the grid gave the case, and not the create of
    the press that holds the claim. Another person can have opened that case in
    Security Onion, so the row then names nobody. The row keeps its person when
    the create of the claim returned the same case and only the attach got no
    answer.
    """
    row = await db.scalar(select(AlertEscalation).where(AlertEscalation.alert_id == alert_id))
    if row is None or row.case_id:
        return
    if found and row.no_answer_case_id != case_id:
        row.escalated_by = UNKNOWN_ACTOR
    row.case_id = case_id
    row.no_answer_title = row.no_answer_case_id = None
    await db.commit()


async def release(db: AsyncSession, alert_ids: list[str]) -> None:
    """Drop claims for ``alert_ids`` that never became a case.

    Only for ids the caller has positive evidence about, meaning the grid shows no
    link document for them. Releasing on a bare write failure would re-open the
    duplicate: a request can fail after Security Onion has already created the
    case.
    """
    ids = [i for i in dict.fromkeys(alert_ids) if i]
    if not ids:
        return
    await db.execute(delete(AlertEscalation).where(AlertEscalation.alert_id.in_(ids)))
    await db.commit()


async def release_unstarted(db: AsyncSession, alert_ids: list[str], *, taken_at: datetime) -> None:
    """Drop the claims of a press that sends no create for them.

    The DELETE repeats the test of :func:`start_create`, so a claim that
    another press took over since ``taken_at`` stays. A delete by the alert id
    dropped the claim of a press at work, and a third press then opened a
    second case.
    """
    ids = [i for i in dict.fromkeys(alert_ids) if i]
    if not ids:
        return
    await db.execute(
        delete(AlertEscalation)
        .where(AlertEscalation.alert_id.in_(ids), *_no_create_yet(taken_at))
        .execution_options(synchronize_session=False)
    )
    await db.commit()


async def release_settled(
    db: AsyncSession,
    row_id: int,
    *,
    now: datetime,
    settling: timedelta = SETTLING,
) -> bool:
    """Drop one claim that the caller read as settled. Returns False when no row matched.

    The DELETE names the row by its primary key and repeats the test of the
    read in its WHERE clause: no case id and an age past ``settling``. A
    press that took the claim over after the read gave it a new claim time
    (:func:`retake_settled`), so the row no longer matches and stays in
    flight. A delete by alert id dropped that claim, and a third press then
    opened a second case (cloud review 3, Q6). ``now`` is naive UTC.
    """
    result = await db.execute(
        delete(AlertEscalation)
        .where(
            AlertEscalation.id == row_id,
            AlertEscalation.case_id.is_(None),
            AlertEscalation.created_at <= now - settling,
        )
        .execution_options(synchronize_session=False)
    )
    await db.commit()
    return getattr(result, "rowcount", 0) == 1


async def cases_for_alerts(db: AsyncSession, alert_ids: list[str]) -> dict[str, str | None]:
    """Map claimed alerts to their case id (``None`` while the outcome is open).

    An alert absent from the mapping has never been claimed here. Present with a
    ``None`` value means claimed but unresolved: see :func:`unresolved`.
    """
    ids = [i for i in dict.fromkeys(alert_ids) if i]
    if not ids:
        return {}
    rows = (
        await db.scalars(select(AlertEscalation).where(AlertEscalation.alert_id.in_(ids)))
    ).all()
    return {row.alert_id: row.case_id for row in rows}


def unresolved(claims: dict[str, str | None]) -> list[str]:
    """The claimed alerts whose case id is still unknown."""
    return [alert_id for alert_id, case_id in claims.items() if not case_id]


@dataclass(frozen=True)
class OpenClaim:
    """One claim with no case id, as one press read it."""

    # The primary key of the row. A takeover names it (:func:`retake_settled`).
    row_id: int
    # True while the press of the claim may still be opening its case, and
    # while a claim with no answer holds its alert.
    in_flight: bool
    # The case that the press asked for (:func:`start_create`). The id is set
    # when the attach got no answer (:func:`hold_no_answer`).
    no_answer_title: str | None = None
    no_answer_case_id: str | None = None
    # When the press took the claim, naive UTC.
    claimed_at: datetime | None = None
    # Whether the press of the claim ended.
    press_ended: bool = False

    @property
    def no_answer(self) -> bool:
        """Whether the press ended or died with no answer of Security Onion to its create."""
        return self.no_answer_title is not None and (self.press_ended or not self.in_flight)


def open_claim_of(
    row: AlertEscalation, *, now: datetime, settling: timedelta = SETTLING
) -> OpenClaim:
    """The claim of ``row``, a ledger row with no case id. See :func:`open_claims`."""
    claimed_at = row.created_at.replace(tzinfo=None) if row.created_at else None
    return OpenClaim(
        row_id=row.id,
        in_flight=(row.press_ended_at is None or row.no_answer_title is not None)
        and claimed_at is not None
        and claimed_at > now - settling,
        no_answer_title=row.no_answer_title,
        no_answer_case_id=row.no_answer_case_id,
        claimed_at=claimed_at,
        press_ended=row.press_ended_at is not None,
    )


async def open_claims(
    db: AsyncSession,
    alert_ids: list[str],
    *,
    now: datetime,
    settling: timedelta = SETTLING,
) -> dict[str, OpenClaim]:
    """The claims of ``alert_ids`` with no case id, and which are in flight.

    A claim is in flight when its press has not ended and the claim is younger
    than ``settling``. Such a press may still be opening its case, and the grid
    shows no case link for it yet. A press that released it opened a second
    case for the same alert (cloud review 3, Q6), so no press releases it.

    The press that holds the claim writes the case id, frees the claim when
    Security Onion refused the create, or sets ``press_ended_at``
    (:func:`end_press`). A press that died does none of these, and its claim
    leaves the in-flight state after ``settling``, the window of
    :func:`stranded` and of the one-claim check. A claim that ended with the
    title of a case stays in flight for the same window, also across a
    restart. ``now`` is naive UTC, as in :func:`stranded`.
    """
    ids = [i for i in dict.fromkeys(alert_ids) if i]
    if not ids:
        return {}
    rows = (
        await db.scalars(
            select(AlertEscalation).where(
                AlertEscalation.alert_id.in_(ids), AlertEscalation.case_id.is_(None)
            )
        )
    ).all()
    return {row.alert_id: open_claim_of(row, now=now, settling=settling) for row in rows}


async def read_claims(
    db: AsyncSession, alert_ids: list[str], *, now: datetime
) -> tuple[dict[str, str | None], dict[str, OpenClaim]]:
    """:func:`cases_for_alerts` and :func:`open_claims` of ``alert_ids``, from one read.

    A press that needs both must use this. With two reads, a case id that lands
    between them is in neither answer: the first has no case id yet, and the
    second has no open claim any more. The press then took the claim for one
    that ended with no case, and told the analyst that no case opened.
    """
    ids = [i for i in dict.fromkeys(alert_ids) if i]
    if not ids:
        return {}, {}
    rows = (
        await db.scalars(select(AlertEscalation).where(AlertEscalation.alert_id.in_(ids)))
    ).all()
    return (
        {row.alert_id: row.case_id for row in rows},
        {row.alert_id: open_claim_of(row, now=now) for row in rows if row.case_id is None},
    )


async def titled_claims(
    db: AsyncSession, alert_ids: list[str], *, now: datetime
) -> dict[str, OpenClaim]:
    """The claims of ``alert_ids`` with no case id whose create left soc-ai.

    Each names the title of its case (:func:`start_create`), so a case can
    exist for it. A group escalate reads them for the alerts of a pair that
    its scan did not reach.
    """
    ids = [i for i in dict.fromkeys(alert_ids) if i]
    if not ids:
        return {}
    rows = await db.scalars(
        select(AlertEscalation).where(
            AlertEscalation.alert_id.in_(ids),
            AlertEscalation.case_id.is_(None),
            AlertEscalation.no_answer_title.is_not(None),
        )
    )
    return {row.alert_id: open_claim_of(row, now=now) for row in rows.all()}


async def retake_settled(
    db: AsyncSession,
    claims: dict[str, OpenClaim],
    *,
    actor: str,
    now: datetime,
    settling: timedelta = SETTLING,
) -> tuple[list[str], list[str]]:
    """Take over settled claims for a new press. Returns ``(taken, lost)``.

    The caller read each claim and found no case link for it on the grid. One
    UPDATE per claim names the row by its primary key and repeats the test of
    a settled claim in its WHERE clause: no case id, and a press that ended
    with no title of a case or an age past ``settling``. The row then belongs
    to this press, with a new claim time and no end, so it is in flight again.

    Two presses can both read the same settled claim and both find no case
    link for it. The UPDATE of the first press makes the row in flight, so
    the UPDATE of the second press matches no row, and the second press opens
    no case. A DELETE and a new INSERT could not do that. The DELETE of the
    second press dropped the new claim of the first press, because SQLite
    gives a new row the id of the deleted row, and both presses opened a case.

    The updates go in the order of the alert ids, as in :func:`claim`, because
    an UPDATE on PostgreSQL waits for the row lock of another press.
    """
    cutoff = now - settling
    won: set[str] = set()
    for alert_id, claim in sorted(claims.items(), key=lambda item: item[0]):
        result = await db.execute(
            update(AlertEscalation)
            .where(
                AlertEscalation.id == claim.row_id,
                AlertEscalation.case_id.is_(None),
                or_(
                    and_(
                        AlertEscalation.press_ended_at.is_not(None),
                        AlertEscalation.no_answer_title.is_(None),
                    ),
                    AlertEscalation.created_at <= cutoff,
                ),
            )
            .values(
                escalated_by=actor,
                created_at=func.now(),
                press_ended_at=None,
                no_answer_title=None,
                no_answer_case_id=None,
            )
            .execution_options(synchronize_session=False)
        )
        if getattr(result, "rowcount", 0) == 1:
            won.add(alert_id)
    await db.commit()
    return [a for a in claims if a in won], [a for a in claims if a not in won]


async def hold_no_answer(
    db: AsyncSession, alert_id: str, *, title: str, case_id: str | None = None
) -> None:
    """Record that the create or the attach of the press got no answer.

    The press that holds the claim calls it in place of :func:`end_press`.
    The case can exist, and no case link names the alert, so the next press
    cannot read the result from the links of the grid. The claim gets an end
    and keeps the title, so it holds the alert for :data:`SETTLING`. A claim
    with a case id keeps its values.
    """
    await db.execute(
        update(AlertEscalation)
        .where(AlertEscalation.alert_id == alert_id, AlertEscalation.case_id.is_(None))
        .values(
            no_answer_title=title,
            no_answer_case_id=case_id,
            press_ended_at=func.coalesce(AlertEscalation.press_ended_at, func.now()),
        )
        .execution_options(synchronize_session=False)
    )
    await db.commit()


async def end_hold(db: AsyncSession, *, title: str, actor: str) -> int:
    """End the hold of the create of ``title`` that ``actor`` pressed. Returns the count.

    The analyst looked in Security Onion, found no case with the title and
    pressed "Try again" on a finding or on a campaign. That word settles the
    create, so its alerts do not wait. A claim whose case is known stays held.
    """
    result = await db.execute(
        update(AlertEscalation)
        .where(
            AlertEscalation.no_answer_title == title,
            AlertEscalation.escalated_by == actor,
            AlertEscalation.no_answer_case_id.is_(None),
            AlertEscalation.press_ended_at.is_not(None),
            AlertEscalation.case_id.is_(None),
        )
        .values(no_answer_title=None)
        .execution_options(synchronize_session=False)
    )
    await db.commit()
    return int(getattr(result, "rowcount", 0) or 0)


async def known_case_ids(db: AsyncSession, case_ids: list[str]) -> set[str]:
    """The ids of ``case_ids`` that a claim names, as its case or as its unconfirmed case.

    Each such case belongs to the press of that claim, so it is not the lost
    case of another press.
    """
    ids = [i for i in dict.fromkeys(case_ids) if i]
    if not ids:
        return set()
    rows = await db.execute(
        select(AlertEscalation.case_id, AlertEscalation.no_answer_case_id).where(
            or_(AlertEscalation.case_id.in_(ids), AlertEscalation.no_answer_case_id.in_(ids))
        )
    )
    return {value for row in rows for value in row if value in ids}


async def recent_case_alerts(
    db: AsyncSession, *, since: datetime, limit: int
) -> dict[str, tuple[str, datetime]]:
    """The newest ``limit`` alerts on a case since ``since``, naive UTC.

    Maps each alert to its case and to the time of its claim.
    """
    rows = await db.scalars(
        select(AlertEscalation)
        .where(AlertEscalation.case_id.is_not(None), AlertEscalation.created_at >= since)
        .order_by(AlertEscalation.created_at.desc(), AlertEscalation.id.desc())
        .limit(limit)
    )
    return {row.alert_id: (row.case_id, row.created_at) for row in rows if row.case_id}


async def new_cases(db: AsyncSession, case_ids: list[str], *, since: datetime) -> set[str]:
    """The cases of ``case_ids`` whose first claim is not older than ``since``, naive UTC.

    The case index of Security Onion can miss such a case, because it shows a
    write only after its refresh. The claim time is the time of the create
    (:func:`start_create`), and a later claim joined a case that was there.
    """
    ids = [i for i in dict.fromkeys(case_ids) if i]
    if not ids:
        return set()
    rows = await db.scalars(
        select(AlertEscalation.case_id)
        .where(AlertEscalation.case_id.in_(ids))
        .group_by(AlertEscalation.case_id)
        .having(func.min(AlertEscalation.created_at) >= since)
    )
    return {case_id for case_id in rows if case_id}


async def end_press(db: AsyncSession, alert_ids: list[str]) -> None:
    """Mark the claims of ``alert_ids`` that still have no case id as ended.

    The press that took the claims calls it when it ends, after it wrote each
    case id it got. A claim that has its case id keeps it, and an earlier end
    keeps its time. From now on the next press compares the claim with the
    grid at once, and does not wait for the settling window. The result of the
    press is known, so the title of its case leaves the claim.
    """
    ids = [i for i in dict.fromkeys(alert_ids) if i]
    if not ids:
        return
    await db.execute(
        update(AlertEscalation)
        .where(
            AlertEscalation.alert_id.in_(ids),
            AlertEscalation.case_id.is_(None),
            AlertEscalation.press_ended_at.is_(None),
        )
        .values(press_ended_at=func.now(), no_answer_title=None, no_answer_case_id=None)
        .execution_options(synchronize_session=False)
    )
    await db.commit()


async def end_presses_at_start(db: AsyncSession) -> int:
    """End the press of each claim that has no case id and no end. Returns the count.

    A claim that names a case keeps the title (:func:`start_create`), so it
    holds the alert from now on: the create can have left soc-ai before the
    restart, and its case can exist.

    The start of the app calls it. A press lives in one request of one app
    process, so no press survives a restart. A restart after :func:`claim`
    committed and before the create left left the claim in flight with no
    owner, and each Escalate of the alert waited :data:`SETTLING` and opened
    no case (review 2026-12-22, ESC-3). Such a claim has no title. After this
    UPDATE the next press compares it with the case links of the grid at once.

    The rule needs ONE app process for each store. A second process that
    starts while the first one opens a case would end a live press, and a
    press of the second process could then open a second case for the alert.
    soc-ai runs one process (one uvicorn worker) for each store.
    """
    result = await db.execute(
        update(AlertEscalation)
        .where(
            AlertEscalation.case_id.is_(None),
            AlertEscalation.press_ended_at.is_(None),
        )
        .values(press_ended_at=func.now())
        .execution_options(synchronize_session=False)
    )
    await db.commit()
    return int(getattr(result, "rowcount", 0) or 0)


def stranded_where(now: datetime, settling: timedelta = SETTLING) -> ColumnElement[bool]:
    """The claims that wait for an answer of Security Onion, as one condition.

    A claim with no case id that is older than ``settling``, or whose press
    ended with no answer to its create or its attach (:func:`hold_no_answer`).
    The store knows the second one at once. The Status page read "Nothing is
    waiting." for 15 minutes after a lost escalate (panel of 1.6.2, F10). A
    young claim whose press still works has no end, so it stays out.
    """
    return and_(
        AlertEscalation.case_id.is_(None),
        or_(
            AlertEscalation.created_at <= now - settling,
            and_(
                AlertEscalation.press_ended_at.is_not(None),
                AlertEscalation.no_answer_title.is_not(None),
            ),
        ),
    )


async def stranded(
    db: AsyncSession,
    *,
    now: datetime,
    settling: timedelta = SETTLING,
    limit: int = STRANDED_LIMIT,
) -> tuple[list[AlertEscalation], int]:
    """The claims of :func:`stranded_where`, oldest first, and how many there are.

    The only reader in this module that is not keyed by an explicit list of
    alert ids, and it exists because every other one is. The press path knows
    which alerts it is about; nobody knew what the table was holding.

    Oldest first rather than newest: a stranded claim does not get better with
    age, and the one stuck longest is the one whose alert has been
    unescalatable longest. Newest-first would put the claims most likely to
    still resolve on their own at the top and push that one off the bottom of
    the cap.

    The count is a separate query over the whole matching set, not
    ``len(rows)``. Reporting the truncated length as the total would be the
    same under-report this surface exists to end.
    """
    where = stranded_where(now, settling)
    rows = list(
        (
            await db.scalars(
                select(AlertEscalation)
                .where(where)
                .order_by(AlertEscalation.created_at.asc(), AlertEscalation.id.asc())
                .limit(limit)
            )
        ).all()
    )
    total = int(
        await db.scalar(select(func.count()).select_from(AlertEscalation).where(where)) or 0
    )
    return rows, total


async def get_claim(db: AsyncSession, alert_id: str) -> AlertEscalation | None:
    """The ledger row of one alert, or None when nothing claimed it.

    The one-claim check on the Status page reads the age and the case id of a
    single claim before it asks Security Onion (R5-I5).
    """
    if not alert_id:
        return None
    row: AlertEscalation | None = await db.scalar(
        select(AlertEscalation).where(AlertEscalation.alert_id == alert_id)
    )
    return row
