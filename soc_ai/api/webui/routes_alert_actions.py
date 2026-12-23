"""Alert mutations: ack-group, escalate-group, ack-events, assign."""

from __future__ import annotations

import asyncio
import dataclasses
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from soc_ai.api.bounds import TIME_HINT, StoreTime, check_window, time_in_range
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.security import identify_caller
from soc_ai.api.webui import action_rules
from soc_ai.api.webui._errors import oql_refusal
from soc_ai.api.webui._shared import (
    _iso_z,
    router,
)
from soc_ai.api.webui.routes_alerts import _es_api_error_http, _grid_read_error
from soc_ai.config import Settings
from soc_ai.errors import OqlValidationError
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import assignments as assign_svc
from soc_ai.store import escalations as esc_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.tools.escalate_to_case import fit_case_title
from soc_ai.tools.write_exec import (
    SYSTEMIC_AUDIT,
    SYSTEMIC_GRID,
    execute_write_tool,
    grid_write_record,
    systemic_failure,
)
from soc_ai.webui import alerts_query as aq
from soc_ai.webui import anchor_check
from soc_ai.webui.case_links import case_ids_for_alerts, case_url
from soc_ai.webui.no_answer import HeldClaim, held_claim, lost_cases

_LOGGER = logging.getLogger(__name__)

# One BELOW ``aq.MAX_EVENTS`` so ``ack_group`` can collect ``_ACK_CAP + 1``
# unacknowledged events and actually observe the overflow: a cap EQUAL to the
# page size made ``capped`` unreachable (a >200-event group was silently
# part-acked with ``capped=false``, F21).
_ACK_CAP = 199  # maximum events acknowledged per ack-group call
_ACK_CONCURRENCY = 8  # bounded fan-out for bulk ack to keep ES/SO round-trips parallel-but-capped

# How far :func:`_scan_group` will page looking for events that still
# need the write. It only pages at all on a grid that cannot hide an
# acknowledged event from a query, where every press would otherwise re-read
# the same first page forever; each page is a size-200 search costing
# milliseconds, so the bound is about refusing to scan an unbounded backlog
# inside one HTTP request, not about cost per page. A group holding more than
# this many already-acknowledged events reports what is outstanding rather than
# a false all-clear.
_ACK_MAX_SCAN = 2000


# The cause of the failed writes of one press, as the answer names it.
WriteCause = Literal["audit", "grid"]


def _shared_cause(causes: Iterable[str | None]) -> WriteCause | None:
    """The cause that the answer names for the failed writes of one press.

    ``audit`` goes first: a failed audit write stops each write before it
    reaches the grid. ``grid`` is next. None when no failure carries a cause
    that the next write meets too, so each failure belongs to its own alert.
    """
    found = {c for c in causes if c}
    if SYSTEMIC_AUDIT in found:
        return "audit"
    if SYSTEMIC_GRID in found:
        return "grid"
    return None


@dataclass(frozen=True)
class _AckTally:
    """What one bulk acknowledge did: the counts and the cause of the failures.

    ``failed`` counts every alert that the press did not acknowledge: a write
    that failed, a write with no answer (``unconfirmed``), and an alert that
    got no write after a failure that each next write meets too
    (``held_back``). The two parts have their own counts.
    """

    acked: int
    failed: int
    cause: WriteCause | None
    held_back: int = 0
    unconfirmed: int = 0
    no_answer: bool = False
    already: int = 0
    # The part of ``failed`` that Security Onion answered with an error.
    refused: int = 0


async def _ack_tally(
    request: Request,
    alert_ids: list[str],
    *,
    session_id: str,
    caller: str,
    times: Mapping[str, Any] | None = None,
    known_acked: Iterable[str] = (),
) -> _AckTally:
    """Acknowledge ``alert_ids`` through the one bounded fan-out of the bulk verbs.

    :func:`soc_ai.webui.bulk_writes.ack_bounded` writes each alert through
    ``execute_write_tool`` with the record of refused writes, at most
    ``ACK_CONCURRENCY`` at once. It stops at the first failure that each next
    write meets too, so a grid outage costs at most that many writes, and the
    other alerts are ``held_back`` with no write (plan decision 31). A write
    that raises counts as a failure and never escapes. The cause is ``audit``
    or ``grid`` when the fan-out stopped, else the shared cause of the failed
    writes (walk 2026-12-12: the answer ``{acked: 0, failed: 5}`` gave the
    console no reason to show). ``times`` holds the ``@timestamp`` of each
    alert, so each write searches a narrow range (round 2, lane 2).
    ``known_acked`` names the alerts that the caller read as acknowledged.
    They get no write and count in ``already``, not in ``acked``.
    """
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy
    from soc_ai.webui.bulk_writes import ack_bounded  # noqa: PLC0415 - lazy, keeps the import light

    report = await ack_bounded(
        request.app.state,
        alert_ids,
        session_id=session_id,
        user=caller,
        times=times,
        known_acked=set(known_acked),
    )
    await rd.note_acknowledged(request.app.state, [*report.done, *report.already_acknowledged])
    cause: WriteCause | None = _shared_cause([report.cause])
    failed = len(report.failed) + len(report.unconfirmed) + len(report.held_back)
    return _AckTally(
        acked=len(report.done),
        failed=failed,
        cause=cause,
        held_back=len(report.held_back),
        unconfirmed=len(report.unconfirmed),
        no_answer=cause == "grid" and report.no_answer,
        already=len(report.already_acknowledged),
        refused=len(report.refused),
    )


async def _ack_many(
    request: Request,
    alert_ids: list[str],
    *,
    session_id: str,
    caller: str,
) -> tuple[int, int]:
    """:func:`_ack_tally` as ``(acked, failed)``, for a caller that names no cause."""
    tally = await _ack_tally(request, alert_ids, session_id=session_id, caller=caller)
    return tally.acked, tally.failed


# The OQL filter box parses synchronously (lark) on the event loop, and neither
# parse_oql nor validate_oql caps length or clause count — a 30k-term OR body
# (~630 KB) is ~1 s of uninterruptible CPU that the sibling asyncio.timeout
# guards cannot preempt. Cap the field so an oversized body is rejected at
# validation before the parse runs. Mirrors the sibling ``_ES_ID`` annotation.
_OQL_Q = Annotated[str, Field(max_length=2048)]


# The source scopes fetch_group_events can actually select. Anything else used
# to be silently treated as the Suricata/Sigma default — on a WRITE endpoint
# that means acking a different document set than the caller named.
# ``alert`` is the app's OWN fallback kind, not an attacker string: ``_kind_for``
# returns it for any ``tags:alert`` document without a mapped ``event.dataset``,
# ``fetch_groups`` renders it, and the SPA posts the group's kind back verbatim —
# so refusing it 422s Acknowledge/Escalate on a group the analyst can SEE.
# ``fetch_group_events`` treats every non-"notice", non-"unnamed" kind
# identically (the default rule.name-scoped source query), so accepting it is
# not a coercion: the write lands on exactly the document set the group view
# showed.
# ``unnamed`` is the group of alerts carrying no rule.name, named by their
# dataset; refusing it would 422 Acknowledge/Escalate on a group the analyst can
# see, and silently mapping it to the default would resolve a dataset name
# against rule.name and acknowledge nothing while reporting success.
_VALID_GROUP_KINDS = ("suricata", "sigma", "notice", "alert", "unnamed")


class AckGroupIn(BaseModel):
    """Filters for a group-scoped ack/escalate.

    ``kind``/``range``/``severity`` are validated STRICTLY (case-insensitively
    normalized, unrecognized values 422): these filters decide which events a
    write lands on, so a bogus value (e.g. a stale deep-link's
    ``severity=Critical`` before normalization existed) must never be silently
    dropped — that widened the ack to every severity in the group. The read
    endpoints stay lenient; a wrong read shows on screen, a wrong write acks it.
    """

    rule_name: str
    kind: str = "suricata"
    range: str = aq.DEFAULT_RANGE
    q: _OQL_Q | None = None
    severity: str | None = None
    from_: str | None = None
    to: str | None = None
    # The investigation whose card "No automatic action" made the press
    # (round "decide once" part 2, OW1). soc-ai records the acknowledge or
    # the escalate on it, so the true positive waits on no surface. The
    # Alerts console sends none.
    investigation_id: str | None = Field(default=None, max_length=64)

    model_config = {"populate_by_name": True}

    @field_validator("kind")
    @classmethod
    def _validate_kind(cls, v: str) -> str:
        low = v.strip().lower()
        if low not in _VALID_GROUP_KINDS:
            raise ValueError(f"Use one of these values: {', '.join(_VALID_GROUP_KINDS)}")
        return low

    @field_validator("range")
    @classmethod
    def _validate_range(cls, v: str) -> str:
        low = v.strip().lower()
        if low not in aq.TIME_RANGES:
            raise ValueError(f"Use one of these values: {', '.join(aq.TIME_RANGES)}")
        return low

    @field_validator("from_", "to")
    @classmethod
    def _validate_bound(cls, v: str | None) -> str | None:
        """Refuse a bound with an offset that names a time out of range.

        Such a bound names one moment, so the check needs no zone. The route
        made it UTC, and it answered 500 for a bound that passed an end of
        the calendar (review 2026-12-12, round 4). A bound without an offset
        is a time in ``so_timezone``, which the body does not know. The read
        of the group refuses it with 422 ``bad_time``. The read also refuses
        a text that is not ISO 8601.
        """
        if v is None:
            return None
        try:
            moment = datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return v
        if moment.tzinfo is not None and not time_in_range(moment):
            raise ValueError(TIME_HINT)
        return v

    @field_validator("severity")
    @classmethod
    def _validate_severity(cls, v: str | None) -> str | None:
        if v is None:
            return None
        low = v.strip().lower()
        if not low:
            return None  # empty ≡ absent — "no severity filter", not a bad value
        # SELECTABLE, not SEVERITIES: "unknown" narrows the write to the alerts
        # that carry no severity label, which the console can now filter to.
        # Rejecting it would leave the analyst looking at a filtered queue they
        # cannot acknowledge, which is the screen disagreeing with its own
        # controls one level along from the badge this batch fixed.
        if low not in aq.SELECTABLE_SEVERITIES:
            raise ValueError(f"Use one of these values: {', '.join(aq.SELECTABLE_SEVERITIES)}")
        return low


async def _count_group(
    elastic: ElasticClient,
    settings: Settings,
    body: AckGroupIn,
) -> int:
    """How many events the group holds, under the filters the write will use."""
    return await aq.count_group_events(
        elastic,
        settings,
        rule_name=body.rule_name,
        kind=body.kind,
        time_range=body.range,
        severity=body.severity,
        oql=body.q,
        abs_from=body.from_,
        abs_to=body.to,
        time_zone=settings.so_timezone,
        hide_acked=True,
    )


def _remaining(matched: int, handled: int, *, more: bool) -> int:
    """Events left in the group after this call handled ``handled`` of them.

    ``more`` is what the paging actually saw and it decides the answer. When the
    scan ran off the end of the group there is nothing left by construction, no
    matter what a count says, so no count is taken at all. When it stopped at
    the cap the count is the only way to put a number on the rest, and the
    answer can never be zero: the scan already proved otherwise.

    ``matched`` is counted under ``hide_acked``, so on a grid that hides an
    acknowledged event it excludes earlier presses and ``handled`` is just this
    call's writes. On a grid that does not, it still counts them and ``handled``
    includes the ones skipped as already done. The subtraction holds either way.
    """
    if not more:
        return 0
    return max(1, matched - handled)


async def _scan_group(
    elastic: ElasticClient,
    settings: Settings,
    body: AckGroupIn,
    *,
    cap: int,
    hide_acked: bool = True,
) -> tuple[list[Any], list[Any], bool]:
    """Page a group, splitting it into the events still worth writing to and the
    events Security Onion says it has already handled.

    Returns ``(writable, handled, more)``, capped at ``cap`` writable events.
    ``more`` says at least one further writable event was seen beyond the cap,
    or that the scan hit its bound without reaching the end of the group.

    ``handled`` is returned as the events themselves, not a count, because the
    two flags on them do not mean the same thing to every caller: acknowledged
    is a dismissal and escalated is a case, and only the escalate route has to
    tell them apart.

    The skip cannot be done in the query. ``hide_acked`` filters on
    ``event.acknowledged``, and Elastic Defend's endpoint alert index is mapped
    ``dynamic: false`` without that field, so Security Onion's own ack lands in
    ``_source`` where no query reaches it. Measured on a live SO 3.2.0 grid on
    2026-09-06: a 16-event endpoint group acknowledged cleanly, and the next
    fetch with ``hide_acked=True`` returned the same 16 ids. Reading the flag
    off the hit and paging past it is what makes a second press advance instead
    of rewriting the same events and reporting success.

    What the flags CANNOT tell anyone is whether an alert is on a case. The
    attach soc-ai performs writes a related document on the case and nothing on
    the alert, so an alert this returns as writable may already have a case.
    Deciding that is the escalate route's job, against the ledger and the grid's
    own case links.
    """
    writable: list[Any] = []
    handled: list[Any] = []
    scanned = 0
    offset = 0
    while scanned < _ACK_MAX_SCAN:
        page = await aq.fetch_group_events(
            elastic,
            settings,
            rule_name=body.rule_name,
            kind=body.kind,
            time_range=body.range,
            severity=body.severity,
            oql=body.q,
            size=aq.MAX_EVENTS,
            offset=offset,
            abs_from=body.from_,
            abs_to=body.to,
            time_zone=settings.so_timezone,
            hide_acked=hide_acked,
        )
        if not page:
            return writable, handled, False
        scanned += len(page)
        for event in page:
            if event.acknowledged or event.escalated:
                handled.append(event)
            elif len(writable) < cap:
                writable.append(event)
            else:
                return writable, handled, True
        if len(page) < aq.MAX_EVENTS:
            return writable, handled, False
        offset += len(page)
    # Stopped at the scan bound. Whether anything writable is left is unknown,
    # and claiming "nothing" would be the false all-clear this exists to avoid.
    return writable, handled, True


async def _scan_handled(
    elastic: ElasticClient,
    settings: Settings,
    body: AckGroupIn,
    *,
    cap: int,
) -> list[Any]:
    """The group's events Security Onion already handled, when the grid hides them.

    The scan above reads with ``hide_acked``. A grid that maps
    ``event.acknowledged`` hides every handled event from it, so a second press
    found nothing and reported "0 acknowledged" with a green check, and
    ``already_acked`` stayed 0 (dogfood 2026-10-19, R2-D15). Read only when the
    first scan saw nothing at all: a press that writes knows its own answer.
    """
    _writable, handled, _more = await _scan_group(
        elastic, settings, body, cap=cap, hide_acked=False
    )
    return handled


class AckGroupOut(BaseModel):
    acked: int
    failed: int
    total: int
    capped: bool = False
    # Events skipped because Security Onion already records the write. Non-zero
    # only where an acknowledged event stays visible to a query, which is the
    # difference between a button that looks inert and one that explains itself.
    already_acked: int = 0
    # Events in the group this call did not write. Counted against the same
    # filters the write used, so it is the group's own number, not an estimate.
    remaining: int = 0
    # The cause of the failed writes: "audit" when the audit trail stopped
    # them, "grid" when Security Onion refused them or did not answer. None
    # when no write failed, or when each failure belongs to its own alert. The
    # console says it in words (walk 2026-12-12).
    failed_cause: WriteCause | None = None
    # The parts of ``failed``: the alerts that got no write after a failure
    # that each next write meets too, and the writes with no answer. A write
    # with no answer can have taken effect.
    held_back: int = 0
    unconfirmed: int = 0
    # True when the write that stopped the press got no answer of Security
    # Onion. The cause is then "grid", and the console states "Security Onion
    # did not answer the acknowledge." and not "did not accept" (recheck of
    # round 2, RC-CON-05).
    failed_no_answer: bool = False


async def _record_settled(
    request: Request, body: AckGroupIn, action: str, *, alerts: int, caller: str
) -> None:
    """Record the acknowledge or the escalate of the card "No automatic action".

    The card of the run page writes through the group routes, and nothing
    in the store tied the press to the investigation: the true positive
    still waited on the tile, the panel and the host page. The record is an
    investigation event (:data:`action_rules.SETTLED_EVENT`) beside the
    receipts of the applied actions. soc-ai records it only when Security
    Onion holds one or more alerts of the group acknowledged or on a case
    after the press, and only for the investigation of the same rule. A
    failed record never fails the write: the write is done.
    """
    if not body.investigation_id or alerts <= 0:
        return
    from soc_ai.store.auth import utcnow  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    try:
        async with request.app.state.db_sessionmaker() as db:
            inv = await db.get(Investigation, body.investigation_id)
            if inv is None:
                return
            name = inv.rule_name or f"Alert {inv.alert_es_id or inv.id}"
            if name != body.rule_name:
                return
            await inv_svc.append_next_events(
                db,
                inv.id,
                [
                    {
                        "kind": action_rules.SETTLED_EVENT,
                        "payload": {
                            "action": action,
                            "by": caller,
                            "at": utcnow().isoformat(),
                            "alerts": alerts,
                        },
                    }
                ],
            )
    except Exception:  # the write is done; the record is best effort
        logging.getLogger(__name__).warning(
            "the record of a settled %s failed (continuing)", action, exc_info=True
        )


@router.post("/alerts/ack-group", response_model=AckGroupOut)
async def ack_group(
    request: Request,
    body: AckGroupIn,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> AckGroupOut:
    """Acknowledge the events of a detection group in Security Onion.

    Collects up to ``_ACK_CAP`` events the grid does not already record as
    acknowledged (see :func:`_scan_group`) and calls ``ack_alert`` for
    each via the write-tool path. Returns how many were acknowledged, how many
    were skipped as already done, and how many are left.

    ``remaining`` is what makes a second press worth making. Before this the
    route acknowledged the same first page every time and reported success every
    time, so a group larger than the cap never emptied and nothing in the answer
    said so.

    The grid read is guarded and bounded like its sibling ``GET /alerts/events``,
    and it runs BEFORE any write: a failed fetch acknowledges nothing, so the
    503 can never arrive on top of a partial ack that a retry would double.
    """
    caller = await identify_caller(request)
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            events, handled, more = await _scan_group(elastic, settings, body, cap=_ACK_CAP)
            if not events and not handled:
                handled = await _scan_handled(elastic, settings, body, cap=_ACK_CAP)
            already_acked = len(handled)
            # Only worth a query when the scan stopped short; a drained group
            # already knows its answer. Still a read, and still before the
            # first write, so a grid failure here acknowledges nothing.
            matched = await _count_group(elastic, settings, body) if more else 0
    except OqlValidationError as exc:
        raise oql_refusal(exc) from exc
    except (TimeoutError, TransportError) as exc:
        raise _grid_read_error(exc, analyst_query=body.q) from exc
    except ApiError as exc:
        # An ES ApiError is NOT a TransportError — without this arm an ES 4xx
        # still escapes the tuple above as an unhandled 500.
        raise _es_api_error_http(exc) from exc

    tally = _AckTally(acked=0, failed=0, cause=None)
    if events:
        tally = await _ack_tally(
            request,
            [ev.es_id for ev in events],
            session_id=f"ack-group:{body.rule_name}",
            caller=caller,
            times={ev.es_id: getattr(ev, "timestamp", None) for ev in events},
        )
    acked, failed = tally.acked, tally.failed

    remaining = _remaining(matched, already_acked + len(events), more=more)
    await _record_settled(request, body, "ack", alerts=acked + already_acked, caller=caller)
    if more:
        logging.getLogger(__name__).warning(
            "ack-group capped at %d events for rule %r, %d left (caller=%s)",
            _ACK_CAP,
            body.rule_name,
            remaining,
            caller,
        )

    return AckGroupOut(
        acked=acked,
        failed=failed,
        total=acked + failed,
        capped=more,
        already_acked=already_acked,
        remaining=remaining,
        failed_cause=tally.cause,
        held_back=tally.held_back,
        unconfirmed=tally.unconfirmed,
        failed_no_answer=tally.no_answer,
    )


# Escalate is capped far tighter than ack: each escalate opens a SOC case, so a
# group escalate must not spray hundreds of cases. One case per matching event
# mirrors the single-alert escalate_to_case action; the cap bounds the blast.
_ESCALATE_CAP = 25


@dataclass(frozen=True)
class _EscalatedMany:
    """The outcome of :func:`_escalate_many`."""

    escalated: int
    failed: int
    case_ids: dict[str, str]
    empty_cases: list[str]
    cause: WriteCause | None
    # Alerts whose write opened no case. Their claims are already freed, so
    # the caller does not end them: another press can hold them by now
    # (cloud review 3, Q6).
    refused: list[str]
    # Alerts whose attach got no answer, mapped to the case that Security
    # Onion created for each (cloud review 3, Q16c).
    unconfirmed: dict[str, str]
    # Alerts whose create got no answer. A case can exist for each, and soc-ai
    # knows no case id (audit 2026-12-22, sem-writes-2).
    unconfirmed_creates: list[str]
    # The title of each case that the press asked for.
    title: str


async def _escalate_many(
    request: Request,
    events: list[Any],
    *,
    rule_name: str,
    session_id: str,
    caller: str,
    taken_at: datetime,
) -> _EscalatedMany:
    """Escalate ``events`` to Security Onion cases under a bounded semaphore.

    Each event goes through the same ``execute_write_tool`` write path as the
    per-action escalate (identical auth/audit/correctness), fanning out via
    ``asyncio.gather`` capped at ``_ACK_CONCURRENCY``. The escalate tool needs a
    title + description, which the model supplies for the single-alert action;
    here we synthesize a compact, secret-free case title/description from the
    rule name and the event's endpoints.

    Returns an :class:`_EscalatedMany`. ``case_ids`` maps
    each alert to the case that was opened for it, so the caller can write the
    answer onto the ledger claim it took out before the write. An alert missing
    from it either failed or came back without an id, and its claim stays open
    rather than being resolved either way. The one exception is a write known
    to have opened no case (``_no_case_was_opened``): its claim is freed, so a
    failed create can be tried again at once. Such an alert is in ``refused``.

    A write that created a case and attached nothing to it counts as a failure,
    not an escalate: the alert is on no case. Its case id goes in
    ``empty_cases`` rather than onto the claim, because an empty case with an
    incident's title is now sitting in Security Onion's queue and only the
    operator can close or reuse it.

    ``cause`` is the cause of the failed writes, as :func:`_shared_cause`
    names it. An empty case gives no cause: the write reached the grid.

    An attach that raised can still land, so its case is not known to be
    empty (cloud review 3, Q16c). Its case goes in ``unconfirmed``, keyed by
    the alert, and the caller keeps the claim of the alert in flight. A create
    with no answer, or with an answer that names no case, goes in
    ``unconfirmed_creates``: the case can exist, and no attach went out, so
    the case links never show it.

    ``taken_at`` is the time when the caller got the claims. Each create first
    writes its title on its claim (:func:`_start_create`), and a claim that
    does not take the title gets no create.
    """
    from soc_ai.api.webui.routes_actions import _escalate_opened_nothing  # noqa: PLC0415 - cycle

    title = fit_case_title(f"{rule_name}") or "Escalated alert"

    sem = asyncio.Semaphore(_ACK_CONCURRENCY)
    # The alerts whose write is known to have opened no case. Their claims are
    # freed below, so the next press can try again at once.
    refused: list[str] = []
    unconfirmed_creates: list[str] = []
    # The alerts whose claim did not take the title, so no create left.
    not_started: list[str] = []

    # (alert_id, case_id, alert_linked, attach_unknown), or the error when the
    # write itself failed.
    async def _one(ev: Any) -> tuple[str, str | None, bool, bool] | str:
        async with sem:
            endpoints = f"{ev.src} → {ev.dst}" if getattr(ev, "src", None) else ""
            if not await _start_create(request, [ev.es_id], title=title, taken_at=taken_at):
                not_started.append(str(ev.es_id))
                return CREATE_NOT_RECORDED
            result, error = await execute_write_tool(
                "escalate_to_case",
                {
                    "alert_id": ev.es_id,
                    "case_title": title,
                    "case_description": (
                        f"Escalated from soc-ai: {rule_name}"
                        + (f" ({endpoints})" if endpoints else "")
                    ),
                },
                auth=request.app.state.auth,
                settings=request.app.state.settings,
                audit=request.app.state.audit,
                session_id=session_id,
                user=caller,
                grid_record=grid_write_record(request.app.state),
            )
            if error is not None:
                opened_none = _escalate_opened_nothing(error)
                (refused if opened_none else unconfirmed_creates).append(str(ev.es_id))
                return error
            body = result if isinstance(result, dict) else {}
            if body.get("create_unknown"):
                unconfirmed_creates.append(str(ev.es_id))
            case_id = body.get("case_id")
            return (
                str(ev.es_id),
                str(case_id) if case_id else None,
                bool(body.get("alert_linked")),
                bool(body.get("attach_unknown")),
            )

    results = await asyncio.gather(
        *(_one(ev) for ev in events),
        return_exceptions=True,
    )
    await _release_refused(request, refused)
    escalated = 0
    failed = 0
    case_ids: dict[str, str] = {}
    empty_cases: list[str] = []
    unconfirmed: dict[str, str] = {}
    causes: list[str | None] = []
    for r in results:
        if isinstance(r, tuple):
            alert_id, case_id, linked, unknown = r
            if linked:
                escalated += 1
                if case_id:
                    case_ids[alert_id] = case_id
                continue
            if unknown and case_id:
                # The attach got no answer and can still land. No order to
                # close the case, and the claim stays in flight (Q16c).
                failed += 1
                unconfirmed[alert_id] = case_id
                _LOGGER.warning(
                    "escalate attach of alert %s to case %s got no answer (session=%s)",
                    alert_id,
                    case_id,
                    session_id,
                )
                continue
            # A case with nothing on it. The claim stays open so the next press
            # can ask the grid and settle it, and the case id is handed back so
            # the operator hears about the case they now have to deal with.
            failed += 1
            if case_id:
                empty_cases.append(case_id)
            _LOGGER.warning(
                "escalate attached nothing for alert %s (case=%s, session=%s)",
                alert_id,
                case_id or "none",
                session_id,
            )
        else:
            failed += 1
            if isinstance(r, BaseException):
                _LOGGER.warning("bulk-escalate write raised (session=%s): %r", session_id, r)
            else:
                causes.append(systemic_failure(r))
    return _EscalatedMany(
        escalated=escalated,
        failed=failed,
        case_ids=case_ids,
        empty_cases=empty_cases,
        cause=_shared_cause(causes),
        refused=[*refused, *not_started],
        unconfirmed=unconfirmed,
        unconfirmed_creates=unconfirmed_creates,
        title=title,
    )


class EscalatedCase(BaseModel):
    """One Security Onion case a press opened, and where the console shows it."""

    id: str
    # The case in Security Onion's console, built from ``so_host``. ``None``
    # when the settings name no host to build it from.
    url: str | None = None


def _case_url(settings: Settings, case_id: str) -> str | None:
    """One case URL builder for the escalate answer and the Alerts rows."""
    return case_url(settings, case_id)


class EscalateGroupOut(BaseModel):
    escalated: int
    failed: int
    total: int
    capped: bool = False
    # Alerts a case was WITHHELD from because one already exists for them.
    # soc-ai's own ledger, Security Onion's case links, or the alert's own
    # ``event.escalated`` flag says so. This is the count of duplicate cases not
    # opened, and nothing else belongs in it: it used to also carry every
    # acknowledged alert in the group, which claimed duplicates were prevented
    # where no case had ever existed.
    already_escalated: int = 0
    # Alerts skipped because Security Onion already acknowledged them. A
    # dismissal, not a case, and a different sentence to the operator.
    already_acked: int = 0
    # Alerts an earlier escalate left in an unknown state: it claimed them and
    # never came back with a case id, and the grid could not be asked whether
    # one exists. Neither escalated nor safe to escalate, so they are named
    # rather than folded into a count that would be wrong either way.
    unresolved: int = 0
    # Cases Security Onion created and then attached nothing to, which happens
    # when the alert is no longer on the grid. Each one is an empty case now
    # sitting in the queue under a title that reads like an incident, and each
    # one is counted in ``failed`` rather than ``escalated``: the alert is on no
    # case. Named so the operator can close or reuse them.
    empty_cases: list[str] = []
    # Cases Security Onion created where the attach of the alert got no
    # answer (cloud review 3, Q16c). The attach can still land, so the case is
    # not called empty, and the claim of the alert stays in flight for the
    # settling window. Each alert is counted in ``failed``.
    unconfirmed_cases: list[str] = []
    # Alerts of this press whose case create got no answer. A case can exist
    # for each, with the title ``case_title``. Each alert is counted in
    # ``failed``, and its claim holds the alert for the settling window.
    unconfirmed_creates: int = 0
    case_title: str | None = None
    # Of ``unresolved``: alerts that an earlier escalate with no answer holds.
    # ``held_cases`` names each case whose attach got no answer in the settling
    # window: it can hold the alert. ``found_cases`` names each open case that
    # soc-ai found after the window: it does not hold the alert, so the
    # analyst attaches the alert to it or closes it. ``held_titles`` are the
    # titles to look for when soc-ai can name no case.
    held: int = 0
    held_cases: list[str] = []
    found_cases: list[str] = []
    held_titles: list[str] = []
    remaining: int = 0
    # The cases this press opened, one entry per distinct case id, in the order
    # the writes returned them. The operator needs the id to find the case, and
    # a toast that says "Opened 2 cases" with no id sends them searching.
    cases: list[EscalatedCase] = []
    # The cases the already-escalated alerts are on, from soc-ai's own ledger.
    # A second press said "Opened no cases" and named no case (R2-I2). At most
    # _EXISTING_CASES_SHOWN entries. A case opened outside soc-ai has no id here.
    existing_cases: list[EscalatedCase] = []
    # The cause of the failed writes, as AckGroupOut.failed_cause states it.
    failed_cause: WriteCause | None = None
    # Alerts whose claim another press held while this press waited, and
    # whose press freed the claim or ended with no case id. This press opened
    # no case for them, and a new press can (cloud review 3, Q6).
    retry_now: int = 0


_EXISTING_CASES_SHOWN = 10


async def _existing_case_links(
    elastic: ElasticClient,
    settings: Settings,
    alert_ids: list[str],
) -> dict[str, str] | None:
    """Ask Security Onion which of ``alert_ids`` are already on a case.

    ``None`` means the question could not be answered: a degraded or failing
    read, which is "could not see", never "no case exists". Best-effort by
    design: the ledger is what makes a repeated press safe, and this is the
    wider check that also covers cases opened from Security Onion's own console
    or by another instance. Letting it fail the escalate would trade a
    recoverable gap for an outage.
    """
    if not alert_ids:
        return {}
    try:
        return await case_ids_for_alerts(elastic, settings, alert_ids)
    except Exception:
        _LOGGER.warning("case-link lookup failed; falling back to the ledger", exc_info=True)
        return None


class _Reservation(BaseModel):
    """Which of a press's candidate alerts may actually be escalated."""

    claimed: list[str] = []
    # Alerts a case already exists for: ledger, grid links, or a claim another
    # request took out first.
    already_escalated: int = 0
    # Alerts an earlier escalate claimed and never resolved, that the grid could
    # not be asked about. Left alone rather than escalated or written off.
    unresolved: int = 0
    # Of ``unresolved``: alerts another press holds a claim in flight on, that
    # got no case id while this press waited for one (cloud review 3, Q6).
    in_flight: int = 0
    # Alerts whose claim this press waited on, and whose press freed the
    # claim or ended with no case id in the wait. A new press can escalate
    # them at once, so they are not in ``unresolved``.
    retry_now: int = 0
    # Alerts that another press holds a claim in flight on, when the caller
    # asked for no wait. The caller waits with :func:`_settle_waiting`.
    waiting: list[str] = []
    # Of ``unresolved``: alerts that an earlier escalate with no answer holds
    # (:mod:`soc_ai.webui.no_answer`).
    held: list[HeldClaim] = []


@dataclass(frozen=True)
class _Waited:
    """The claims of other presses that one press waited on, after the wait."""

    # The claims that got their case id.
    landed: int = 0
    # The claims still in flight at the end of the wait, or not read at all.
    in_flight: int = 0
    # The claims that their press freed or ended with no case id.
    retry_now: int = 0
    # The claims whose press got no answer from Security Onion.
    held: tuple[HeldClaim, ...] = ()


# How long a press waits for the case of another press that holds a claim in
# flight on the same alert, and how often it reads the ledger meanwhile. The
# create, the attach and the mark of one escalate are three Security Onion
# calls, so the case of an overlapping press normally lands inside the wait,
# and the second press then names that case.
_IN_FLIGHT_WAIT_S = 10.0
_IN_FLIGHT_POLL_S = 0.25


def _utcnow() -> datetime:
    """Naive UTC, the form of ``alert_escalations.created_at``."""
    return datetime.now(UTC).replace(tzinfo=None)


async def _wait_for_cases(
    request: Request, alert_ids: list[str]
) -> tuple[dict[str, str | None], set[str], list[HeldClaim]]:
    """The ledger's case id of each alert another press holds, after a bounded wait.

    Reads the ledger until no claim of ``alert_ids`` is in flight, or until
    ``_IN_FLIGHT_WAIT_S`` passes. A claim leaves the in-flight state when it
    gets its case id, when it is freed, and when its press ends. A claim whose
    press got no answer gets no result either, so the wait ends for it. No
    session stays open across the sleep. Returns the case ids, the alerts whose
    claim is still in flight, and the claims with no answer, all from the last
    read.
    """
    if not alert_ids:
        return {}, set(), []
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _IN_FLIGHT_WAIT_S
    while True:
        async with request.app.state.db_sessionmaker() as db:
            claims = await esc_svc.cases_for_alerts(db, alert_ids)
            pending = await esc_svc.open_claims(db, alert_ids, now=_utcnow())
        held = [held_claim(a, c) for a, c in pending.items() if c.in_flight and c.no_answer]
        flying = {a for a, c in pending.items() if c.in_flight and not c.no_answer}
        if not flying or loop.time() >= deadline:
            return {alert_id: claims.get(alert_id) for alert_id in alert_ids}, flying, held
        await asyncio.sleep(_IN_FLIGHT_POLL_S)


async def _settle_waiting(request: Request, alert_ids: list[str]) -> _Waited:
    """Wait for the claims that other presses hold on ``alert_ids``, and sort them.

    A claim with a case id landed. A claim still in flight after the wait
    has no result yet. A claim that its press freed or ended with no case id
    has a result, and a new press can escalate the alert at once (cloud
    review 3, Q6). A store error in the wait counts each alert as in flight:
    the press opens no case for it, and its own cases stand.
    """
    if not alert_ids:
        return _Waited()
    try:
        cases, flying, held = await _wait_for_cases(request, alert_ids)
    except Exception:
        _LOGGER.warning("escalate: the wait for the claims of other presses failed", exc_info=True)
        return _Waited(in_flight=len(alert_ids))
    landed = sum(1 for alert_id in alert_ids if cases.get(alert_id))
    in_flight = sum(1 for alert_id in alert_ids if not cases.get(alert_id) and alert_id in flying)
    return _Waited(
        landed=landed,
        in_flight=in_flight,
        retry_now=len(alert_ids) - landed - in_flight - len(held),
        held=tuple(held),
    )


async def _release_refused(request: Request, alert_ids: list[str]) -> None:
    """Free the claims of writes known to have opened no case. Best effort.

    A create that Security Onion refused with a 4xx, or a call that never
    left, opened nothing, so the next press may try again at once. Any other
    failure keeps the claim, because the case may exist, and the caller ends
    the press with :func:`_end_press`.
    """
    if not alert_ids:
        return
    try:
        async with request.app.state.db_sessionmaker() as db:
            await esc_svc.release(db, alert_ids)
    except Exception:
        _LOGGER.warning("escalate: the claims of a refused create were not freed", exc_info=True)


async def _record_cases(request: Request, case_ids: Mapping[str, str]) -> list[str]:
    """Write each case id onto its ledger claim. Returns the alerts whose write failed.

    Each write gets one more try in a new session when it fails. The case
    exists in Security Onion either way, so a failure here never fails the
    press (cloud review 3, Q16c). The group escalate answered 500, the page
    named no case, and a later press with the case index behind opened a
    second case. The answer still names the case, and the audit record of
    the write holds its id. The caller leaves the claim of a failed write in
    flight, so a later press inside the settling window opens no case.
    """
    failed: list[str] = []
    for alert_id, case_id in case_ids.items():
        for attempt in (1, 2):
            try:
                async with request.app.state.db_sessionmaker() as db:
                    await esc_svc.record_case(db, alert_id, case_id)
                break
            except Exception:
                if attempt == 2:
                    failed.append(alert_id)
                    _LOGGER.error(
                        "escalation ledger write failed for alert %s and case %s",
                        alert_id,
                        case_id,
                        exc_info=True,
                    )
    return failed


async def _end_press(request: Request, alert_ids: list[str]) -> None:
    """Mark the claims of a press that ended with no case id. Best effort.

    Call it after each case id of the press is on the ledger. The next press
    then compares those claims with the grid at once. A failure here leaves
    the claims in flight until the settling window ends, which opens no case.
    """
    if not alert_ids:
        return
    try:
        async with request.app.state.db_sessionmaker() as db:
            await esc_svc.end_press(db, alert_ids)
    except Exception:
        _LOGGER.warning("escalate: the end of the press was not recorded", exc_info=True)


# The answer of a press whose claim did not take the title of its case.
CREATE_NOT_RECORDED = "soc-ai could not record the press, so it opened no case. Try again."


async def _start_create(
    request: Request, alert_ids: list[str], *, title: str, taken_at: datetime | None = None
) -> list[str]:
    """Write the asked title on the claims, right before the create leaves soc-ai.

    Returns the alerts that the create may cover. Not best effort: the title
    is what lets a later press find the case when this press dies in the
    create (audit 2026-12-22, S-escalate-3). An alert whose claim another
    press took over is left to that press. A store error frees the claims,
    because no create leaves for them.
    """
    if not alert_ids:
        return []
    try:
        async with request.app.state.db_sessionmaker() as db:
            return await esc_svc.start_create(
                db, alert_ids, title=title, taken_at=taken_at or _utcnow()
            )
    except Exception:
        _LOGGER.warning("escalate: the title of the case was not recorded", exc_info=True)
        await _release_refused(request, alert_ids)
        return []


async def _hold_no_answer(
    request: Request, alert_ids: Iterable[str], *, title: str, case_id: str | None = None
) -> None:
    """Hold the alerts whose create or attach got no answer. Best effort.

    Call it in place of :func:`_end_press`. A failure here leaves the claim
    in flight with no case named, which opens no second case either.
    """
    for alert_id in alert_ids:
        try:
            async with request.app.state.db_sessionmaker() as db:
                await esc_svc.hold_no_answer(db, alert_id, title=title, case_id=case_id)
        except Exception:
            _LOGGER.warning(
                "escalate: the hold of alert %s was not recorded", alert_id, exc_info=True
            )


async def _end_hold(request: Request, *, title: str, actor: str) -> None:
    """End the hold of a create that the analyst looked for and did not find. Best effort.

    A failure here leaves the hold, so the new case opens without those alerts.
    """
    try:
        async with request.app.state.db_sessionmaker() as db:
            await esc_svc.end_hold(db, title=title, actor=actor)
    except Exception:
        _LOGGER.warning("escalate: the hold of a cleared press was not ended", exc_info=True)


async def _split_lost(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    stale: dict[str, esc_svc.OpenClaim],
) -> tuple[dict[str, esc_svc.OpenClaim], list[HeldClaim], int]:
    """Look for the case of each settled claim whose create or attach got no answer.

    Returns the claims that a press can take over, the claims whose case
    soc-ai found, and the count of the claims that no read settled.
    """
    try:
        found = await lost_cases(request.app.state.db_sessionmaker, elastic, settings, stale)
    except Exception:
        _LOGGER.warning("escalate: the look for an unconfirmed case failed", exc_info=True)
        blind = {a for a, c in stale.items() if c.no_answer}
        return {a: c for a, c in stale.items() if a not in blind}, [], len(blind)
    held = [
        dataclasses.replace(held_claim(a, stale[a]), found_case_id=case_id)
        for a, case_id in found.items()
    ]
    return {a: c for a, c in stale.items() if a not in found}, held, 0


async def _reserve(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    candidate_ids: list[str],
    *,
    caller: str,
    wait: bool = True,
) -> _Reservation:
    """Reserve the alerts of this press that nothing has a case for yet.

    Three sources answer "is this alert already on a case", in order of how much
    they can be trusted about a press happening right now:

    1. soc-ai's escalation ledger, claimed in the same transaction that reserves
       the alert. It cannot lag and it cannot race, so it is what makes a
       repeated press, or two operators pressing overlapping groups, safe.
    2. Security Onion's case links, which see cases this instance did not open
       but are a refreshed read and so lag by up to a second.
    3. ``event.escalated`` on the alert, handled by the caller before this runs.

    A claim in flight (:func:`esc_svc.open_claims`) belongs to an escalate that
    may still be opening its case, so it is never released (cloud review 3,
    Q6). This press waits a moment for that case and counts the alert as
    already escalated when the case lands. A claim this press loses on the
    unique index is waited for the same way. Only a claim whose press ended,
    or that is past the settling window, is compared with the grid, and the
    takeover names the row that this press read (:func:`esc_svc.retake_settled`).

    A claim whose create or attach got no answer holds its alert for the
    settling window and gets no wait, because no press works on it. The grid
    is still asked for a case link, which settles it at once. After the window
    this press looks for the case of the claim before it takes the claim over
    (:mod:`soc_ai.webui.no_answer`).

    With ``wait`` False the wait is the caller's: the alerts go back in
    ``waiting``, and the caller opens its own cases first, then calls
    :func:`_settle_waiting`. A claim in flight that belongs to a press that
    died then holds back no case of the group.

    A store error after a takeover ends the press of the claims taken over
    before the error leaves, so they do not stay in flight with no press
    behind them.
    """
    async with request.app.state.db_sessionmaker() as db:
        claims = await esc_svc.cases_for_alerts(db, candidate_ids)
        open_claims = await esc_svc.open_claims(db, esc_svc.unresolved(claims), now=_utcnow())
    young = {a for a, c in open_claims.items() if c.in_flight and not c.no_answer}
    holds = {a for a, c in open_claims.items() if c.in_flight and c.no_answer}
    # Ask the grid only about what the ledger cannot settle: alerts never
    # claimed, and settled claims whose outcome is open.
    links = await _existing_case_links(
        elastic,
        settings,
        [i for i in candidate_ids if (i not in claims or i in open_claims) and i not in young],
    )

    unresolved = 0
    already = 0
    stale: dict[str, esc_svc.OpenClaim] = {}  # claims the grid proves never became a case
    resolved: dict[str, str] = {}  # claims the grid can put a case id on
    to_claim: list[str] = []
    waiting: list[str] = []  # claims of another press that may be in flight
    held: list[HeldClaim] = []  # claims whose create or attach got no answer
    for alert_id in candidate_ids:
        if claims.get(alert_id):
            already += 1  # our own ledger already holds a case for it
        elif alert_id in young:
            waiting.append(alert_id)
        elif alert_id in open_claims:
            if links is not None and alert_id in links:
                resolved[alert_id] = links[alert_id]
                already += 1
            elif alert_id in holds:
                held.append(held_claim(alert_id, open_claims[alert_id]))
            elif links is None:
                unresolved += 1  # outcome unknown and unknowable right now
            else:
                stale[alert_id] = open_claims[alert_id]  # no case was ever opened; retake it
        elif links is not None and alert_id in links:
            # A case somebody else opened. Not written to the ledger, which
            # holds soc-ai's own escalations, and the grid answers for it on
            # every press anyway.
            already += 1
        else:
            to_claim.append(alert_id)
    stale, found, blind = await _split_lost(request, elastic, settings, stale)
    held.extend(found)
    unresolved += len(held) + blind

    # Claiming is a write, and the session must not stay open across the
    # Security Onion round-trips the caller makes next: a SQLite write lock
    # spanning network calls is how the sweep deadlocked the store.
    retaken: list[str] = []
    try:
        async with request.app.state.db_sessionmaker() as db:
            for alert_id, case_id in resolved.items():
                await esc_svc.record_case(db, alert_id, case_id)
            retaken, lost = await esc_svc.retake_settled(db, stale, actor=caller, now=_utcnow())
            claimed, already_held = await esc_svc.claim(db, to_claim, actor=caller)
    except Exception:
        # ``retake_settled`` committed, and no case opens for those claims.
        await _end_press(request, retaken)
        raise
    # Keep the order of the candidates, as ``claim`` does.
    taken = set(retaken) | set(claimed)
    claimed = [alert_id for alert_id in dict.fromkeys(candidate_ids) if alert_id in taken]
    already_held = [*lost, *already_held]
    # A claim lost on the unique index belongs to a press that got there
    # first. Its case is the answer of this press too.
    waiting.extend(already_held)
    if not wait:
        return _Reservation(
            claimed=claimed,
            already_escalated=already,
            unresolved=unresolved,
            waiting=waiting,
            held=held,
        )
    waited = await _settle_waiting(request, waiting)
    return _Reservation(
        claimed=claimed,
        already_escalated=already + waited.landed,
        unresolved=unresolved + waited.in_flight + len(waited.held),
        in_flight=waited.in_flight,
        retry_now=waited.retry_now,
        held=[*held, *waited.held],
    )


@router.post("/alerts/escalate-group", response_model=EscalateGroupOut)
async def escalate_group(
    request: Request,
    body: AckGroupIn,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> EscalateGroupOut:
    """Escalate a detection group to Security Onion cases.

    Sibling of :func:`ack_group` — same auth/CSRF/signature, the same filters,
    the same :func:`_scan_group` paging. Each matching alert opens a case via
    the ``escalate_to_case`` write tool; ``_ESCALATE_CAP`` bounds the number of
    cases so a group escalate can never spray hundreds.

    Where the ack sibling can decide everything from the alert document, this
    route cannot. Attaching an alert to a case writes a related document on the
    case and nothing on the alert, so the alert's own flags never learn about
    it, and a second press used to open a second case for every alert in the
    group. What may be escalated is decided by :func:`_reserve` against soc-ai's
    own ledger and Security Onion's case links, plus the ``event.escalated``
    flag Security Onion's console stamps when an analyst escalates there.

    Same guarded, bounded, read-before-write shape as :func:`ack_group`: a failed
    fetch opens no cases, so the 503 is never a report on a half-done escalate.
    """
    caller = await identify_caller(request)
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            events, handled, more = await _scan_group(elastic, settings, body, cap=_ESCALATE_CAP)
            if not events and not handled:
                handled = await _scan_handled(elastic, settings, body, cap=_ESCALATE_CAP)
            matched = await _count_group(elastic, settings, body) if more else 0
    except OqlValidationError as exc:
        raise oql_refusal(exc) from exc
    except (TimeoutError, TransportError) as exc:
        raise _grid_read_error(exc, analyst_query=body.q) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc

    # Security Onion's own record of the two skips, kept apart. An escalated
    # alert is on a case; an acknowledged one was dismissed.
    from_flag = sum(1 for ev in handled if ev.escalated)
    already_acked = len(handled) - from_flag

    # The press opens its own cases before it waits for the claims of other
    # presses, so a claim that a dead press left holds back no case here.
    reserved = await _reserve(
        request, elastic, settings, [ev.es_id for ev in events], caller=caller, wait=False
    )
    taken_at = _utcnow()
    writable = [ev for ev in events if ev.es_id in set(reserved.claimed)]
    escalated = 0
    failed = 0
    case_ids: dict[str, str] = {}
    empty_cases: list[str] = []
    unconfirmed: list[str] = []
    unconfirmed_creates = 0
    case_title: str | None = None
    cause: WriteCause | None = None
    if writable:
        many = await _escalate_many(
            request,
            writable,
            rule_name=body.rule_name,
            session_id=f"escalate-group:{body.rule_name}",
            caller=caller,
            taken_at=taken_at,
        )
        escalated, failed, case_ids = many.escalated, many.failed, many.case_ids
        empty_cases, cause = many.empty_cases, many.cause
        unconfirmed = list(dict.fromkeys(many.unconfirmed.values()))
        # A case id the store did not take keeps its claim in flight, so no
        # later press takes the claim over before the settling window ends.
        # An attach with no answer does the same (Q16c), and so does a create
        # with no answer (audit 2026-12-22, sem-writes-2). A refused create
        # already freed its claim, and another press can hold that alert by
        # now, so this press does not end it.
        unwritten = set(await _record_cases(request, case_ids))
        no_answer = set(many.unconfirmed) | set(many.unconfirmed_creates)
        for alert_id, case_id in many.unconfirmed.items():
            await _hold_no_answer(request, [alert_id], title=many.title, case_id=case_id)
        await _hold_no_answer(request, many.unconfirmed_creates, title=many.title)
        unconfirmed_creates = len(many.unconfirmed_creates)
        case_title = many.title if unconfirmed_creates else None
        done = unwritten | set(many.refused) | no_answer
        await _end_press(request, [ev.es_id for ev in writable if ev.es_id not in done])
    waited = await _settle_waiting(request, reserved.waiting)
    already_escalated = from_flag + reserved.already_escalated + waited.landed

    held = [*reserved.held, *waited.held]

    claimed = set(reserved.claimed)
    existing = await _existing_cases(
        request,
        [ev.es_id for ev in handled if ev.escalated]
        + [ev.es_id for ev in events if ev.es_id not in claimed],
    )

    remaining = _remaining(matched, len(handled) + len(events), more=more)
    await _record_settled(
        request, body, "escalate", alerts=escalated + already_escalated, caller=caller
    )
    if more:
        logging.getLogger(__name__).warning(
            "escalate-group capped at %d events for rule %r, %d left (caller=%s)",
            _ESCALATE_CAP,
            body.rule_name,
            remaining,
            caller,
        )

    return EscalateGroupOut(
        escalated=escalated,
        failed=failed,
        total=escalated + failed,
        capped=more,
        already_escalated=already_escalated,
        already_acked=already_acked,
        unresolved=reserved.unresolved + waited.in_flight + len(waited.held),
        empty_cases=empty_cases,
        unconfirmed_cases=unconfirmed,
        unconfirmed_creates=unconfirmed_creates,
        case_title=case_title,
        held=len(held),
        held_cases=list(
            dict.fromkeys(h.case_id for h in held if h.case_id and not h.found_case_id)
        ),
        found_cases=list(dict.fromkeys(h.found_case_id for h in held if h.found_case_id)),
        held_titles=list(
            dict.fromkeys(h.title for h in held if not (h.found_case_id or h.case_id))
        ),
        remaining=remaining,
        cases=[
            EscalatedCase(id=case_id, url=_case_url(settings, case_id))
            for case_id in dict.fromkeys(case_ids.values())
        ],
        existing_cases=[EscalatedCase(id=c, url=_case_url(settings, c)) for c in existing],
        failed_cause=cause,
        retry_now=waited.retry_now,
    )


async def _existing_cases(request: Request, alert_ids: list[str]) -> list[str]:
    """The ledger's case ids for alerts a case already exists for. Best-effort."""
    if not alert_ids:
        return []
    try:
        async with request.app.state.db_sessionmaker() as db:
            claims = await esc_svc.cases_for_alerts(db, alert_ids)
    except Exception:
        _LOGGER.warning("existing-case lookup failed", exc_info=True)
        return []
    return list(dict.fromkeys(c for c in claims.values() if c))[:_EXISTING_CASES_SHOWN]


_ES_ID = Annotated[str, Field(max_length=512)]  # ES ``_id`` values are <=512 bytes


# An ISO ``@timestamp`` as the console row holds it. 64 characters hold any
# ISO time with a fraction and an offset.
_EVENT_TIME = Annotated[str, Field(max_length=64)]


class AckEventsIn(BaseModel):
    # Cap at the input boundary (mirrors RehuntIn.inv_ids) so an oversized
    # payload is rejected by validation before the dedup/truncate logic below
    # ever parses or iterates it.
    es_ids: list[_ES_ID] = Field(max_length=_ACK_CAP)
    # The ``@timestamp`` of each event, as the row of the console holds it.
    # The time only narrows the search of the write: the ``soc_id`` pin picks
    # the document, so a wrong time costs one wide write and reaches no other
    # alert. The store time of an alert comes first (round 2, lane 2).
    times: dict[_ES_ID, _EVENT_TIME] | None = Field(default=None, max_length=_ACK_CAP)


async def _event_times(
    request: Request, ids: list[str], sent: Mapping[str, str] | None
) -> dict[str, datetime]:
    """The time of each alert of an acknowledge of events: the store first, then the console.

    The store knows the event time of each alert that an investigation judged.
    The console sends the ``@timestamp`` of each row. A raw alert row has no
    investigation, so its write searched 365 days (Fable review of round 2,
    lane 2). A time that does not parse, or that names no alert of the press,
    is dropped, and that write sends the wide range.
    """
    from soc_ai.event_time import as_utc  # noqa: PLC0415 - lazy

    times: dict[str, datetime] = dict(
        await inv_svc.lookup_times(request.app.state.db_sessionmaker, ids)
    )
    for alert_id in ids:
        if alert_id in times or not sent:
            continue
        at = as_utc(sent.get(alert_id))
        if at is not None:
            times[alert_id] = at
    return times


@router.post("/alerts/ack-events", response_model=AckGroupOut)
async def ack_events(
    request: Request,
    body: AckEventsIn,
    settings: Settings = Depends(get_settings_dep),
) -> AckGroupOut:
    """Acknowledge a specific set of events by ES id (per-event selection)."""
    caller = await identify_caller(request)
    ids = list(dict.fromkeys(body.es_ids))[:_ACK_CAP]  # dedupe, cap
    capped = len(body.es_ids) > _ACK_CAP
    if not ids:
        return AckGroupOut(acked=0, failed=0, total=0)
    # The ids are caller-supplied — unlike the group routes above, nothing ties
    # them to the alert grid. A promoted hunt finding's anchor is often cited
    # telemetry, not an SO alert, and the sibling execute-action route refuses
    # exactly that document with 400 hunt_kind_no_so_target; this route must
    # agree, or the id-supplied path acks what the guarded path refuses.
    # Ordinary alert ids (not hunt anchors) ack normally — that's the job. An
    # anchor that the alert feed holds is a real alert, and it acks too
    # (dogfood 2026-10-21).
    async with request.app.state.db_sessionmaker() as db:
        hunt_anchors = await inv_svc.hunt_anchor_kinds(db, ids)
    states = await anchor_check.alert_status(request.app.state, sorted(hunt_anchors))
    telemetry = sorted(i for i in hunt_anchors if states.get(i) == anchor_check.NOT_ALERT)
    unread = sorted(
        i for i in hunt_anchors if states.get(i, anchor_check.UNKNOWN) == anchor_check.UNKNOWN
    )
    if telemetry:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "hunt_kind_no_so_target",
                "ids": telemetry,
                # The sentence of the action rule for one document, and one
                # sentence for all of them when the press names more.
                "hint": (
                    action_rules.anchor_refusal(hunt_anchors[telemetry[0]])
                    if len(telemetry) == 1
                    else action_rules.ANCHORS_REFUSAL
                ),
            },
        )
    if unread:
        raise HTTPException(
            status_code=503,
            detail={
                "reason": action_rules.CODE_ANCHOR_UNREAD,
                "ids": unread,
                "hint": action_rules.ANCHOR_UNREAD,
            },
        )
    times = await _event_times(request, ids, body.times)
    # The state of each alert comes first, as the group acknowledge reads it.
    # An alert that the grid holds acknowledged gets no write. A read that
    # fails, or that answers in part, sends no write at all: the route then
    # cannot tell an acknowledged alert from an open one, and a blind write of
    # each alert is the cost that this read saves (real grid, 2026-12-21).
    from soc_ai.webui.bulk_writes import read_acknowledged  # noqa: PLC0415 - lazy

    try:
        known_acked = await read_acknowledged(request.app.state, ids, times)
    except (TimeoutError, TransportError) as exc:
        raise _grid_read_error(exc, analyst_query=None) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc
    tally = await _ack_tally(
        request,
        ids,
        session_id="ack-events",
        caller=caller,
        times=times,
        known_acked=known_acked,
    )
    acked, failed = tally.acked, tally.failed

    if capped:
        logging.getLogger(__name__).warning(
            "ack-events capped at %d events (caller=%s)",
            _ACK_CAP,
            caller,
        )

    return AckGroupOut(
        acked=acked,
        failed=failed,
        total=acked + failed,
        capped=capped,
        already_acked=tally.already,
        failed_cause=tally.cause,
        held_back=tally.held_back,
        unconfirmed=tally.unconfirmed,
        failed_no_answer=tally.no_answer,
    )


# ── Alert assignment ───────────────────────────────────────────────────────


class AssignIn(BaseModel):
    rule_name: str
    unassign: bool = False
    # Optional triage-state transition (E2.3). When omitted on an assign the state
    # defaults to "owned"; passing e.g. "in_review"/"done" moves an ALREADY-owned
    # rule through the triage flow without changing the owner. Ignored on unassign
    # (clearing the row drops the state with it).
    state: str | None = None


class AssignOut(BaseModel):
    rule_name: str
    owner: str | None
    state: str | None = None


async def _audit_assignment(
    request: Request,
    *,
    rule_name: str,
    action: str,
    owner: str | None,
    state: str | None,
) -> None:
    """Best-effort audit of an assignment change (assign / state / unassign).

    Mirrors E1.1's model_fitness audit: a failed audit index must never turn a
    successful assignment into a 500, so the whole thing is wrapped and logged,
    never raised. ``action`` is one of ``assign`` | ``state`` | ``unassign``.
    """
    try:
        caller = await identify_caller(request)
        audit = getattr(request.app.state, "audit", None)
        if audit is not None:
            await audit.log_kind(
                session_id=f"assignment:{rule_name}",
                kind="assignment",
                payload={
                    "rule_name": rule_name,
                    "action": action,
                    "owner": owner,
                    "state": state,
                },
                user=caller,
            )
    except Exception:  # audit is best-effort — an assignment must never 500 on it
        _LOGGER.warning("assignment audit write failed (continuing)", exc_info=True)


@router.post("/alerts/assign", response_model=AssignOut)
async def assign_alert(
    request: Request,
    body: AssignIn,
) -> AssignOut:
    """Persist (or clear) the owner + triage state for a detection rule.

    Three shapes, all through the one endpoint (an analyst action — same auth as
    the surrounding ack/escalate routes, not admin-only):

    * ``unassign=True`` — remove the row (owner + state gone; back to the
      "unassigned" no-row state).
    * ``state`` set (no unassign) — move an EXISTING assignment through the
      triage flow (``owned`` → ``in_review`` → ``done``) without changing owner.
      A 404 if the rule has no owner (state requires an owner).
    * otherwise — assign the caller as owner (resetting state to ``owned``). The
      owner value is a plain username when authenticated via session,
      ``token:<name>`` for a bearer token, or ``"anonymous"`` when auth is off.

    Every change is audited best-effort (``assignment`` kind).
    """
    async with request.app.state.db_sessionmaker() as db:
        if body.unassign:
            await assign_svc.clear_assignment(db, body.rule_name)
            await _audit_assignment(
                request, rule_name=body.rule_name, action="unassign", owner=None, state=None
            )
            return AssignOut(rule_name=body.rule_name, owner=None, state=None)

        # State-only transition on an existing assignment (owner unchanged).
        if body.state is not None:
            try:
                applied = await assign_svc.set_state(db, body.rule_name, body.state)
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail={"reason": "bad_state", "hint": str(exc)}
                ) from exc
            if not applied:
                raise HTTPException(
                    status_code=404,
                    detail={
                        "reason": "not_assigned",
                        "hint": "Assign an owner before you set a triage state.",
                    },
                )
            record = await assign_svc.assignments_for_rules(db, [body.rule_name])
            rec = record.get(body.rule_name, {})
            await _audit_assignment(
                request,
                rule_name=body.rule_name,
                action="state",
                owner=rec.get("owner"),
                state=body.state,
            )
            return AssignOut(rule_name=body.rule_name, owner=rec.get("owner"), state=body.state)

        # Plain assign: caller becomes owner, state resets to "owned".
        owner = await identify_caller(request)
        await assign_svc.set_assignment(db, body.rule_name, owner)
    await _audit_assignment(
        request, rule_name=body.rule_name, action="assign", owner=owner, state="owned"
    )
    return AssignOut(rule_name=body.rule_name, owner=owner, state="owned")


class StrandedClaimOut(BaseModel):
    """One escalate whose outcome nobody ever learned.

    The ledger claims an alert BEFORE opening the case, so the row exists for
    the moment between the claim and the answer. A row that never got its
    answer means the request either created a case and failed on the attach, or
    failed before Security Onion wrote anything — and this deployment cannot
    tell which, which is the whole point of not guessing.
    """

    alert_id: str
    # ``identify_caller`` output: a username, ``token:<name>``, or "anonymous".
    escalated_by: str
    # When the claim was taken, ISO-8601 with a Z. The age is the fact that
    # matters: a claim from four minutes ago is a request in flight, and one
    # from four days ago is an alert nobody can escalate.
    claimed_at: str
    # The rule and the host of the alert, from the newest investigation of
    # it. The panel listed raw alert ids, which name nothing an operator can
    # act on (dogfood 2026-10-06). None when no investigation names the alert.
    rule_name: str | None = None
    host: str | None = None


class StrandedClaimsOut(BaseModel):
    """What the ledger is holding that nothing will settle on its own.

    ``total`` is a COUNT over the whole matching set, not ``len(claims)``. The
    list is capped, and a surface that showed fifty rows and called it fifty
    would under-report a ledger holding two hundred — the same silent
    truncation this page exists to end.

    ``settling_minutes`` rides along because zero claims mean different things
    with different windows, and because the number is what makes the list
    defensible: without it, "nothing stranded" could be read as a claim-first
    ledger that simply has not been looked at quickly enough.
    """

    claims: list[StrandedClaimOut]
    total: int
    settling_minutes: int


async def _stranded_in_window(
    db: Any, *, now: datetime, since: datetime | None, until: datetime | None
) -> tuple[list[Any], int]:
    """:func:`esc_svc.stranded` inside a window of the claim time (naive UTC bounds).

    The same rule: an open claim older than the settle time, the oldest
    first, at most the cap, and the count over the whole matching set.
    """
    from sqlalchemy import func, select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import AlertEscalation  # noqa: PLC0415 - lazy

    where = [
        AlertEscalation.case_id.is_(None),
        AlertEscalation.created_at <= now - esc_svc.SETTLING,
    ]
    if since is not None:
        where.append(AlertEscalation.created_at >= since)
    if until is not None:
        where.append(AlertEscalation.created_at <= until)
    rows = list(
        (
            await db.scalars(
                select(AlertEscalation)
                .where(*where)
                .order_by(AlertEscalation.created_at.asc(), AlertEscalation.id.asc())
                .limit(esc_svc.STRANDED_LIMIT)
            )
        ).all()
    )
    total = int(
        await db.scalar(select(func.count()).select_from(AlertEscalation).where(*where)) or 0
    )
    return rows, total


@router.get("/escalations/stranded", response_model=StrandedClaimsOut)
async def list_stranded_escalations(
    request: Request,
    since: StoreTime | None = None,
    until: StoreTime | None = None,
) -> StrandedClaimsOut:
    """Escalate claims that never came back with a case id.

    Reads soc-ai's own ledger and nothing else — no grid call, so this answers
    on a deployment whose case index is unreadable, which is exactly the
    deployment that accumulates these.

    Analyst-readable rather than admin-gated, on the same argument as the hunt
    catalog: it names alerts the analyst already sees and the account that
    pressed escalate, and the person who needs to know an alert cannot be
    escalated is the person trying to escalate it.

    The next group escalate covering the alert settles the claim against the
    grid's own case links. POST /escalations/check (routes_escalations.py)
    settles one claim on demand by the same rule: it reads the grid's case
    links and never drops a claim on an opinion. This route only lists the
    claims.

    ``since`` and ``until`` bound the claim time: the window of the Status
    page. The list and ``total`` obey it. A window that ends before it
    starts answers 422 ``bad_window``.
    """
    start, end = check_window(since, until)
    now = datetime.now(UTC).replace(tzinfo=None)
    async with request.app.state.db_sessionmaker() as db:
        if start is None and end is None:
            rows, total = await esc_svc.stranded(db, now=now)
        else:
            rows, total = await _stranded_in_window(db, now=now, since=start, until=end)
        runs = await inv_svc.latest_for_alerts(db, [row.alert_id for row in rows])
    claims: list[StrandedClaimOut] = []
    for row in rows:
        run = runs.get(row.alert_id)
        claims.append(
            StrandedClaimOut(
                alert_id=row.alert_id,
                escalated_by=row.escalated_by,
                # Never None: the column is NOT NULL with a server default.
                claimed_at=_iso_z(row.created_at) or "",
                rule_name=(run.rule_name or None) if run is not None else None,
                # The machine the alert fired on, else the source of its flow.
                host=(run.host_name or run.src_ip or None) if run is not None else None,
            )
        )
    return StrandedClaimsOut(
        claims=claims,
        total=total,
        settling_minutes=int(esc_svc.SETTLING.total_seconds() // 60),
    )
