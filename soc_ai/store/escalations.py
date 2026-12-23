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

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store.models import AlertEscalation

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

# How many stranded claims one read returns. The count is reported separately
# and is NOT len(rows): a surface that showed twenty rows and called it twenty
# would under-report a ledger with two hundred stuck claims, which is the same
# silent-cap failure this list exists to expose in the first place.
STRANDED_LIMIT = 50


async def claim(
    db: AsyncSession, alert_ids: list[str], *, actor: str = "unknown"
) -> tuple[list[str], list[str]]:
    """Claim ``alert_ids`` for escalation. Returns ``(claimed, already_held)``.

    An id in ``already_held`` has a row somebody else wrote, so this call must not
    open a case for it. Each insert runs in its own savepoint so one collision
    does not roll back the claims around it.

    Preserves the caller's order and ignores duplicates within one call: the
    same alert asked for twice is claimed once and reported once.
    """
    claimed: list[str] = []
    already: list[str] = []
    for alert_id in dict.fromkeys(i for i in alert_ids if i):
        try:
            async with db.begin_nested():
                db.add(AlertEscalation(alert_id=alert_id, escalated_by=actor))
        except IntegrityError:
            already.append(alert_id)
        else:
            claimed.append(alert_id)
    await db.commit()
    return claimed, already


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
    """
    started: list[str] = []
    for alert_id in dict.fromkeys(i for i in alert_ids if i):
        result = await db.execute(
            update(AlertEscalation)
            .where(
                AlertEscalation.alert_id == alert_id,
                AlertEscalation.case_id.is_(None),
                AlertEscalation.press_ended_at.is_(None),
                AlertEscalation.created_at <= taken_at + _STORE_SKEW,
            )
            .values(no_answer_title=title, no_answer_case_id=None, created_at=func.now())
            .execution_options(synchronize_session=False)
        )
        if getattr(result, "rowcount", 0) == 1:
            started.append(alert_id)
    await db.commit()
    return started


async def record_case(db: AsyncSession, alert_id: str, case_id: str) -> None:
    """Write the opened case's id onto an existing claim.

    A no-op when the claim is gone or already carries a case id: the first case
    an alert reached is the one the ledger keeps, so a later duplicate (opened
    before this table existed, or by a path that does not claim) cannot
    overwrite the answer a skip is based on.
    """
    row = await db.scalar(select(AlertEscalation).where(AlertEscalation.alert_id == alert_id))
    if row is None or row.case_id:
        return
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
    cutoff = now - settling
    return {
        row.alert_id: OpenClaim(
            row_id=row.id,
            in_flight=(row.press_ended_at is None or row.no_answer_title is not None)
            and row.created_at is not None
            and row.created_at.replace(tzinfo=None) > cutoff,
            no_answer_title=row.no_answer_title,
            no_answer_case_id=row.no_answer_case_id,
            claimed_at=row.created_at.replace(tzinfo=None) if row.created_at else None,
            press_ended=row.press_ended_at is not None,
        )
        for row in rows
    }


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
    """
    cutoff = now - settling
    taken: list[str] = []
    lost: list[str] = []
    for alert_id, claim in claims.items():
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
        (taken if getattr(result, "rowcount", 0) == 1 else lost).append(alert_id)
    await db.commit()
    return taken, lost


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


async def stranded(
    db: AsyncSession,
    *,
    now: datetime,
    settling: timedelta = SETTLING,
    limit: int = STRANDED_LIMIT,
) -> tuple[list[AlertEscalation], int]:
    """Open claims older than ``settling``, oldest first, and how many there are.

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
    cutoff = now - settling
    where = (AlertEscalation.case_id.is_(None)) & (AlertEscalation.created_at <= cutoff)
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
