"""Alert mutations: ack-group, escalate-group, ack-events, assign."""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import time
from collections.abc import Callable, Collection, Coroutine, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import Depends, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from soc_ai.api.bounds import TIME_HINT, StoreInt, StoreTime, check_window, time_in_range
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.security import identify_caller
from soc_ai.api.webui import _timeline, action_rules
from soc_ai.api.webui._errors import api_error, oql_refusal
from soc_ai.api.webui._shared import (
    _iso_z,
    router,
)
from soc_ai.api.webui.routes_alerts import _es_api_error_http, _grid_read_error
from soc_ai.campaigns import service as campaign_svc
from soc_ai.campaigns.facts import chunked
from soc_ai.config import Settings
from soc_ai.errors import OqlValidationError
from soc_ai.run_meter import start_search_meter
from soc_ai.so_client import id_lookup
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.so_client.fields import get_dotted
from soc_ai.so_client.models import SoCase
from soc_ai.store import assignments as assign_svc
from soc_ai.store import escalations as esc_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.tools.escalate_to_case import fit_case_title
from soc_ai.tools.query_cases import query_cases
from soc_ai.tools.write_exec import (
    ATTACH_TOOL,
    GROUP_CASE_TOOL,
    SYSTEMIC_AUDIT,
    SYSTEMIC_GRID,
    execute_write_tool,
    grid_write_record,
    systemic_failure,
)
from soc_ai.webui import alerts_query as aq
from soc_ai.webui import anchor_check
from soc_ai.webui.case_links import MAX_LOOKUP_IDS, case_ids_for_alerts, case_url
from soc_ai.webui.no_answer import (
    HeldClaim,
    claim_note,
    group_case_text,
    held_claim,
    lost_cases,
    shown_cases,
)
from soc_ai.webui.pair_cases import PAIR_CASE_DAYS

_LOGGER = logging.getLogger(__name__)

# One BELOW ``aq.MAX_EVENTS`` so ``ack_group`` can collect ``_ACK_CAP + 1``
# unacknowledged events and actually observe the overflow: a cap EQUAL to the
# page size made ``capped`` unreachable (a >200-event group was silently
# part-acked with ``capped=false``, F21).
_ACK_CAP = 199  # maximum events acknowledged per ack-group call
# How many alerts of the ledger, newest first, one press reads for the case of a pair.
_OLDER_CASE_ALERTS = 1000
# How long Security Onion can take to show a new case in its case index. The
# index refreshes each second, and a busy grid needs longer.
_CASE_INDEX_LAG = timedelta(seconds=60)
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


# The group of a rule changed between the count on the button and the press.
# The console reads the count again and states it on the button.
ACK_COUNT_CHANGED = (
    "The alerts of this rule changed after soc-ai counted them. "
    "soc-ai acknowledged no alert. The button now states the new count."
)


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
    # The alerts that Security Onion answered as acknowledged by this press.
    written: frozenset[str] = frozenset()
    # The alerts that another press acknowledged after this one read the grid.
    # They are in ``already`` too.
    overtaken: frozenset[str] = frozenset()


async def _ack_tally(
    request: Request,
    alert_ids: list[str],
    *,
    session_id: str,
    caller: str,
    times: Mapping[str, Any] | None = None,
    known_acked: Iterable[str] = (),
    since: float | None = None,
    rules: str | Mapping[str, str] | None = None,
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
    They get no write and count in ``already``, not in ``acked``. ``since`` is
    the :func:`time.monotonic` time from before that read. An alert that
    another press wrote after it counts in ``already`` too (panel 1.6.2, L13).
    ``rules`` names the rule of the alerts, for the name on the Alerts row.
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
        since=since,
        rules=rules,
    )
    # The other press notes the alerts that it wrote. Two notes of one alert
    # at the same moment lose the whole second note on the unique index.
    overtaken = frozenset(report.overtaken)
    await rd.note_acknowledged(
        request.app.state,
        [*report.done, *(a for a in report.already_acknowledged if a not in overtaken)],
    )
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
        # A write with no answer that a read then found acknowledged is left
        # out: the read does not say who acknowledged the alert.
        written=frozenset(report.done) - frozenset(report.rechecked),
        overtaken=overtaken,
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
    # The count that the button of the card stated. The press plans the group
    # again, and a plan with another count writes nothing (409
    # ``ack_count_changed``). The Alerts console sends none, and the escalate
    # route does not read it.
    expected: int | None = Field(default=None, ge=0, le=1_000_000)
    # The most alerts that the confirm of an escalate stated. The write has no
    # undo, so the press takes no alert above it, and the answer counts the
    # others as left. Only the escalate route reads it. With no value the cap
    # of the route is the limit.
    at_most: int | None = Field(default=None, ge=0, le=1_000_000)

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


class _CampaignHold:
    """The alerts of one escalate press that a campaign holds (panel 1.6.2, M8).

    The analyst decides on the campaign, and the campaign opens the one case.
    The action card refuses the escalate of such an investigation
    (:func:`action_rules.action_block`), and the group escalate opened a case
    for its alert all the same. The rule is :func:`campaign_svc.held` over the
    investigations of the alert. An investigation that an analyst excluded
    from the campaign holds nothing, also before the rebuild.
    """

    def __init__(self, maker: Any) -> None:
        self._maker = maker
        self._links: dict[str, campaign_svc.CampaignLink] = {}
        # The alerts that the scan left out, in the order of the scan.
        self.left: dict[str, campaign_svc.CampaignLink] = {}

    async def read(self, alert_ids: list[str]) -> None:
        """Read the campaign of each alert of one page. A store error stops the press."""
        if not alert_ids:
            return
        from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

        async with self._maker() as db:
            rows = await db.execute(
                select(Investigation.id, Investigation.alert_es_id).where(
                    Investigation.alert_es_id.in_(alert_ids),
                    inv_svc.not_hunt_subject(),
                    inv_svc.not_backtest(),
                )
            )
            alert_of = {str(run): str(alert) for run, alert in rows.all()}
            links = await campaign_svc.links_of(db, alert_of)
            excluded = await campaign_svc.excluded_runs(db, links)
        for run, link in links.items():
            if campaign_svc.held(link) and run not in excluded:
                self._links[alert_of[run]] = link

    def takes(self, alert_id: str) -> bool:
        """Whether a campaign holds the alert. The alert then goes in ``left``."""
        link = self._links.get(alert_id)
        if link is None:
            return False
        self.left[alert_id] = link
        return True


async def _scan_group(
    elastic: ElasticClient,
    settings: Settings,
    body: AckGroupIn,
    *,
    cap: int,
    hide_acked: bool = True,
    hold: _CampaignHold | None = None,
    only: Callable[[Any], bool] | None = None,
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

    ``hold`` takes the alerts that a campaign holds. They are in neither list
    and use no place of the cap, so a press reaches the alerts after them.
    ``only`` leaves out each alert that it refuses, in the same way.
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
        if hold is not None:
            await hold.read([ev.es_id for ev in page if not (ev.acknowledged or ev.escalated)])
        for event in page:
            if only is not None and not only(event):
                continue
            if event.acknowledged or event.escalated:
                handled.append(event)
            elif hold is not None and hold.takes(event.es_id):
                continue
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


async def _with_gaps[T](read: Coroutine[Any, Any, T]) -> tuple[T, bool]:
    """The answer of ``read``, and whether a part of the grid did not answer it.

    A skipped remote cluster gives a short answer with no error. The client
    notes what an accepted read left out on the search meter. The read has its
    own task, so its meter does not replace a meter of the caller.
    """

    async def metered() -> tuple[T, bool]:
        meter = start_search_meter()
        answer = await read
        return answer, bool(meter.partial)

    return await asyncio.create_task(metered())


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
    # True when the press put the decision of the analyst on the
    # investigation of the body. The press of the card can write nothing to
    # Security Onion and still record the decision.
    recorded: bool = False
    # True when a part of the grid did not answer the read of the group. The
    # press wrote the alerts that it read, and others can still be open. The
    # answer read as a complete acknowledge, and the rule left the list (X-05).
    read_incomplete: bool = False


async def _record_settled(
    request: Request,
    body: AckGroupIn,
    action: str,
    *,
    alerts: int,
    written: Collection[str],
    found: Collection[str],
    caller: str,
    cases: Mapping[str, str] | None = None,
) -> bool:
    """Record the acknowledge or the escalate of the card "No automatic action".

    The card of the run page writes through the group routes, and nothing
    in the store tied the press to the investigation: the true positive
    still waited on the tile, the panel and the host page. The record is an
    investigation event (:data:`action_rules.SETTLED_EVENT`) beside the
    receipts of the applied actions. soc-ai records it only when Security
    Onion holds one or more alerts of the group acknowledged or on a case
    after the press, and only for the investigation of the same rule. A
    failed record never fails the write: the write is done. Returns whether
    the record landed.

    ``alerts`` counts the alerts that are acknowledged or on a case after the
    press. ``written`` names the alerts that the press wrote, and ``found``
    the alerts that it read as done. The record states which of the two holds
    the alert of the investigation. A count of the group cannot tell: the scan
    does not see each alert that another person handled. ``cases`` holds the
    case of each alert that an escalate wrote.
    """
    if not body.investigation_id or alerts <= 0:
        return False
    from soc_ai.store.auth import utcnow  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    try:
        async with request.app.state.db_sessionmaker() as db:
            inv = await db.get(Investigation, body.investigation_id)
            if inv is None or not _is_run_of_rule(inv, body.rule_name):
                return False
            own = inv.alert_es_id
            state = "written" if own in written else "already" if own in found else None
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
                            "alert": state,
                            "case_id": (cases or {}).get(own or ""),
                        },
                    }
                ],
            )
    except Exception:  # the write is done; the record is best effort
        logging.getLogger(__name__).warning(
            "the record of a settled %s failed (continuing)", action, exc_info=True
        )
        return False
    return True


def _is_run_of_rule(inv: Any, rule_name: str) -> bool:
    """Whether the page of ``inv`` names the group ``rule_name``."""
    return (inv.rule_name or f"Alert {inv.alert_es_id or inv.id}") == rule_name


@dataclass(frozen=True)
class _GroupAckPlan:
    """What one press of a group acknowledge writes, worked out before the write.

    The count read and the press build it from the same body, so the count on
    the button is the count of the write (panel 1.6.2, M20).
    """

    # The alerts of the write, each with its time.
    times: dict[str, Any]
    # The alerts that Security Onion already holds acknowledged or on a case.
    already: int
    # True when alerts of the group can remain after the press.
    more: bool
    # The alerts that remain, by the count of the group. 0 with no ``more``.
    remaining: int
    # True when the plan holds the alert of the investigation because the
    # window does not.
    own_outside: bool = False
    # The alerts of the scan that Security Onion holds acknowledged. An alert
    # on a case is in ``already`` too, and it can hold no acknowledge.
    acknowledged: frozenset[str] = frozenset()
    # True when a part of the grid did not answer a read of the group.
    read_incomplete: bool = False

    @property
    def at_cap(self) -> bool:
        """The cap of one press stopped the plan. The scan bound did not."""
        return self.more and len(self.times) >= _ACK_CAP


@dataclass(frozen=True)
class _OwnAlert:
    """The alert of the investigation of a press, outside the scan of the group."""

    es_id: str
    at: datetime | None
    # Security Onion holds it acknowledged or on a case, as :func:`_scan_group`
    # reads an event. It takes no write.
    handled: bool


async def _own_alert_state(
    elastic: ElasticClient, settings: Settings, es_id: str, *, at: datetime | None
) -> Literal["open", "handled", "gone"]:
    """The state of one alert by its id, in the terms of the scan of the group.

    :func:`_timeline._alert_ack_state` reads the acknowledged flag only. An
    escalated alert is handled too, and a grid that hides it from the scan
    would then get a write for it. ``gone``: the time of the alert is known,
    the answer is complete, and the grid holds no such document. A read that
    fails gives ``open``.
    """
    try:
        async with asyncio.timeout(_timeline._acked_probe_timeout_s(settings)):
            lookup = await id_lookup.find_ids(
                elastic,
                settings.events_index_pattern,
                [es_id],
                times=at,
                source=["event.acknowledged", "event.escalated"],
                require_complete=at is not None,
            )
    except Exception:
        _LOGGER.info("group ack: the state of an alert is not known", exc_info=True)
        return "open"
    if not lookup.hits:
        return "gone" if at is not None else "open"
    source = lookup.hits[0].get("_source", {})
    flags = (get_dotted(source, "event.acknowledged"), get_dotted(source, "event.escalated"))
    return "handled" if any(bool(f) for f in flags) else "open"


async def _own_alert(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    body: AckGroupIn,
    seen: set[str],
) -> _OwnAlert | None:
    """The alert of the investigation of the body, when the scan did not see it.

    The page asks to acknowledge the alert that it shows, and that alert can
    be older than the window. It joins the plan only for an investigation of
    the same rule, and only when the document is an alert: the anchor of a
    promotion can be telemetry, and a replay takes no write. An alert that the
    grid no longer holds takes no write either. A read of its state that does
    not answer keeps the alert in the plan, as the action card does: the
    acknowledge is idempotent.
    """
    if not body.investigation_id or body.q or body.severity or body.from_ or body.to:
        return None
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    maker = request.app.state.db_sessionmaker
    async with maker() as db:
        inv = await db.get(Investigation, body.investigation_id)
        if inv is None or not inv.alert_es_id or not _is_run_of_rule(inv, body.rule_name):
            return None
        own_id = str(inv.alert_es_id)
        if own_id in seen or inv_svc.is_promoted(inv) or inv_svc.is_backtest(inv):
            return None
        anchored = own_id in await inv_svc.hunt_anchor_kinds(db, [own_id])
    if anchored:
        status = await anchor_check.alert_status(request.app.state, [own_id])
        if status.get(own_id) != anchor_check.ALERT:
            return None
    at = await inv_svc.lookup_time(maker, own_id)
    state = await _own_alert_state(elastic, settings, own_id, at=at)
    if state == "gone":
        return None
    return _OwnAlert(es_id=own_id, at=at, handled=state == "handled")


_RANGE_UNITS = {"m": "minutes", "h": "hours", "d": "days"}


def _in_window(at: datetime | None, time_range: str) -> bool:
    """Whether ``at`` is inside a relative window such as ``24h``."""
    if at is None:
        return False
    moment = at if at.tzinfo is not None else at.replace(tzinfo=UTC)
    span = timedelta(**{_RANGE_UNITS[time_range[-1]]: int(time_range[:-1])})
    return moment >= datetime.now(UTC) - span


async def _plan_group_ack(
    request: Request, elastic: ElasticClient, settings: Settings, body: AckGroupIn
) -> _GroupAckPlan:
    """Plan a group acknowledge, or raise the answer of a grid that failed.

    The reads have the console time budget, and no write comes before the
    plan. A failed read then acknowledges nothing.
    """
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            (events, handled, more), gaps = await _with_gaps(
                _scan_group(elastic, settings, body, cap=_ACK_CAP)
            )
            if not events and not handled:
                handled, late = await _with_gaps(
                    _scan_handled(elastic, settings, body, cap=_ACK_CAP)
                )
                gaps = gaps or late
            own = await _own_alert(
                request, elastic, settings, body, {ev.es_id for ev in (*events, *handled)}
            )
            already = len(handled)
            counted = len(events)
            outside = False
            if own is not None and own.handled:
                # It matters only to a press with nothing to write: that
                # press records the decision.
                already += 0 if events or handled else 1
            elif own is not None:
                inside = _in_window(own.at, body.range)
                outside = not inside
                if len(events) >= _ACK_CAP:
                    # The alert of the page takes the last place of the press.
                    events, more = events[: _ACK_CAP - 1], True
                counted = len(events) + (1 if inside else 0)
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
    times: dict[str, Any] = {ev.es_id: getattr(ev, "timestamp", None) for ev in events}
    if own is not None and not own.handled:
        times[own.es_id] = own.at
    return _GroupAckPlan(
        times=times,
        already=already,
        more=more,
        remaining=_remaining(matched, len(handled) + counted, more=more),
        own_outside=outside,
        acknowledged=frozenset(ev.es_id for ev in handled if ev.acknowledged),
        read_incomplete=gaps,
    )


# The words of each window that a body can name.
_RANGE_WORDS = {
    "15m": "the last 15 minutes",
    "1h": "the last hour",
    "4h": "the last 4 hours",
    "24h": "the last 24 hours",
    "3d": "the last 3 days",
    "7d": "the last 7 days",
    "30d": "the last 30 days",
}


def _alerts_text(n: int, *, other: bool = False) -> str:
    return f"{n:,} {'other ' if other else ''}alert{'' if n == 1 else 's'}"


# The sentence of a read that a part of the grid did not answer. The console
# states the same words after a press (READ_INCOMPLETE of groupWriteMessages.ts).
_READ_INCOMPLETE = (
    "soc-ai did not read every alert of this alert group. Some alerts can still be open."
)


def _plan_sentence(plan: _GroupAckPlan, window: str, *, recorded: bool) -> str:
    """What the press writes, said before the press.

    After an incomplete read, the sentence states what soc-ai found and claims
    nothing about the rest of the group. The card said "soc-ai has no alert of
    this rule to acknowledge" while a cluster with open alerts was skipped.
    """
    n = len(plan.times)
    has = "found" if plan.read_incomplete else "has"
    none = f"soc-ai {has} no alert of this rule to acknowledge from {window}."
    if n == 0 and plan.already and not recorded:
        held = (
            "Each alert of this rule that soc-ai read is already acknowledged or on a case."
            if plan.read_incomplete
            else "Security Onion already holds the alerts of this rule as acknowledged or on a "
            "case."
        )
        head = f"{held} The press records your decision. It writes nothing to Security Onion."
    elif n == 0:
        head = none
        if recorded:
            head += " Your team already recorded a decision on this investigation."
    elif plan.own_outside and n == 1:
        head = (
            "Acknowledge the alert of this investigation. "
            f"soc-ai {has} no other alert of this rule to acknowledge from {window}."
        )
    elif plan.own_outside:
        head = (
            "Acknowledge the alert of this investigation and "
            f"{_alerts_text(n - 1, other=True)} of this rule from {window}."
        )
    else:
        head = f"Acknowledge {_alerts_text(n)} of this rule from {window}."
    if plan.at_cap:
        left = plan.remaining
        head += (
            f" One press acknowledges at most {_ACK_CAP} alerts. {left:,} more "
            f"{'alert of this rule remains' if left == 1 else 'alerts of this rule remain'}."
        )
    elif plan.more:
        # The scan stopped at its bound. It read no alert past the bound, so
        # it can state no count of the rest.
        head += (
            f" soc-ai read the newest {_ACK_MAX_SCAN:,} alerts of this rule. More alerts can wait."
        )
    if plan.read_incomplete:
        head += f" {_READ_INCOMPLETE}"
    return head


class AckGroupScopeOut(BaseModel):
    """What the group acknowledge of the card "No automatic action" writes.

    The fields that the action scope also has carry the same meaning, so the
    console draws both buttons from one shape. ``already`` is the number of
    alerts that Security Onion holds acknowledged or on a case. ``recorded``
    is true when soc-ai already holds a decision: a press of the card, or an
    escalate of the alert from another page.
    """

    tool: str = "ack_alert"
    scope: str = "group"
    count: int
    hosts: int | None = None
    held: int = 0
    rangeLabel: str
    sentence: str
    already: int = 0
    recorded: bool = False
    # True when a part of the grid did not answer the read, so ``count`` can
    # be too low. ``AckGroupOut.read_incomplete`` states it after the press.
    read_incomplete: bool = False


async def _decision_recorded(request: Request, inv_id: str | None) -> bool:
    """Whether soc-ai holds a decision on the investigation.

    A press of the card is an event of the investigation. An escalate from
    another page is in the ledger under the alert. Needs you reads both.
    """
    if not inv_id:
        return False
    from soc_ai.store.models import Investigation, InvestigationEvent  # noqa: PLC0415 - lazy

    async with request.app.state.db_sessionmaker() as db:
        found = await db.scalar(
            select(InvestigationEvent.id)
            .where(
                InvestigationEvent.investigation_id == inv_id,
                InvestigationEvent.kind == action_rules.SETTLED_EVENT,
            )
            .limit(1)
        )
        if found is not None:
            return True
        inv = await db.get(Investigation, inv_id)
        # The alert of a hunt investigation is a time anchor.
        if inv is None or not inv.alert_es_id or inv_svc.is_hunt_subject(inv):
            return False
        return inv.alert_es_id in await esc_svc.cases_for_alerts(db, [inv.alert_es_id])


@router.get("/alerts/ack-group/scope", response_model=AckGroupScopeOut)
async def ack_group_scope(
    request: Request,
    rule_name: Annotated[str, Query(max_length=1024)],
    kind: Annotated[str, Query(max_length=32)] = "suricata",
    investigation_id: Annotated[str | None, Query(max_length=64)] = None,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> AckGroupScopeOut:
    """The count of a group acknowledge, from the plan that the press then uses.

    The window is the default window of the press. The read writes nothing. The
    grid can move between the read and the press, so the press sends the count
    as ``expected``.
    """
    try:
        body = AckGroupIn(rule_name=rule_name, kind=kind, investigation_id=investigation_id)
    except ValidationError as exc:
        # The rule of the write decides which types the read takes.
        raise RequestValidationError(
            [{**e, "loc": ("query", *e["loc"])} for e in exc.errors(include_context=False)]
        ) from exc
    plan = await _plan_group_ack(request, elastic, settings, body)
    recorded = await _decision_recorded(request, investigation_id)
    window = _RANGE_WORDS[body.range]
    return AckGroupScopeOut(
        count=len(plan.times),
        rangeLabel=window,
        sentence=_plan_sentence(plan, window, recorded=recorded),
        already=plan.already,
        recorded=recorded,
        read_incomplete=plan.read_incomplete,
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
    since = time.monotonic()
    plan = await _plan_group_ack(request, elastic, settings, body)
    if body.expected is not None and len(plan.times) != body.expected:
        raise HTTPException(
            status_code=409,
            detail={
                "reason": "ack_count_changed",
                "hint": ACK_COUNT_CHANGED,
                "count": len(plan.times),
            },
        )

    tally = _AckTally(acked=0, failed=0, cause=None)
    if plan.times:
        tally = await _ack_tally(
            request,
            list(plan.times),
            session_id=f"ack-group:{body.rule_name}",
            caller=caller,
            times=plan.times,
            since=since,
            rules=body.rule_name,
        )
    acked, failed = tally.acked, tally.failed
    already = plan.already + tally.already

    recorded = await _record_settled(
        request,
        body,
        "ack",
        alerts=acked + already,
        written=tally.written,
        found=plan.acknowledged | tally.overtaken,
        caller=caller,
    )
    if plan.more:
        logging.getLogger(__name__).warning(
            "ack-group capped at %d events for rule %r, %d left (caller=%s)",
            _ACK_CAP,
            body.rule_name,
            plan.remaining,
            caller,
        )

    return AckGroupOut(
        acked=acked,
        failed=failed,
        total=acked + failed,
        capped=plan.more,
        already_acked=already,
        remaining=plan.remaining,
        failed_cause=tally.cause,
        held_back=tally.held_back,
        unconfirmed=tally.unconfirmed,
        failed_no_answer=tally.no_answer,
        recorded=recorded,
        read_incomplete=plan.read_incomplete,
    )


# Escalate is capped far tighter than ack: each alert of a press goes on a case
# and leaves the alert list, and there is no undo. The cap counts the alerts, so
# a press opens at most this many cases, and one for each pair of machines.
_ESCALATE_CAP = 25
# The other alerts that the press of an escalate card can put on its case.
PAIR_ALERTS_CAP = _ESCALATE_CAP - 1


@dataclass(eq=False)
class _PairPress:
    """One escalate at work, and the alerts that it and the others started.

    An alert is started when its press is about to write the title of a case on
    its claim. The lists hold alert ids only. The ledger says what became of
    each, so a list can name an alert whose create never left soc-ai.
    """

    presses: _PairPresses
    started: dict[inv_svc.PairKey, set[str]] = dataclasses.field(default_factory=dict)
    # The alerts that a press which overlaps this one started, by pair.
    others: dict[inv_svc.PairKey, set[str]] = dataclasses.field(default_factory=dict)

    def start(self, key: inv_svc.PairKey, alert_ids: Iterable[str]) -> None:
        """Tell each other press that this one starts ``alert_ids`` for the pair ``key``."""
        ids = set(alert_ids)
        self.started.setdefault(key, set()).update(ids)
        for press in self.presses.active:
            if press is not self:
                press.others.setdefault(key, set()).update(ids)


@dataclass(eq=False)
class _PairPresses:
    """The escalates at work in this app process: of a group and of one alert (L-11).

    The case of a finding and the case of a campaign do not enter the list. One
    such case holds the alerts of many pairs.

    A press claims its alerts, and the title of the case goes on a claim only at
    the turn of its pair. A claim with no title says nothing of a case, so two
    presses with different alerts of one pair each opened a case for it.

    ``lock`` makes the turn of a pair one step: the look at what the other
    presses started, and the title (:func:`_take_turn`). A press holds it for
    the ledger only and waits for nothing else inside it, so two presses cannot
    wait for each other. The lock and the list end with the request, so a press
    that died holds no pair. An alert of another press can be outside the grid
    read of this one, so the presses tell each other their alerts.

    The rule needs one app process for each store, as
    :func:`esc_svc.end_presses_at_start` does.
    """

    lock: asyncio.Lock = dataclasses.field(default_factory=asyncio.Lock)
    active: list[_PairPress] = dataclasses.field(default_factory=list)

    @contextmanager
    def press(self) -> Iterator[_PairPress]:
        """Enter one press. Call it before the press reads the ledger."""
        mine = _PairPress(self)
        for other in self.active:
            for key, ids in other.started.items():
                mine.others.setdefault(key, set()).update(ids)
        self.active.append(mine)
        try:
            yield mine
        finally:
            self.active.remove(mine)


def _pair_presses(state: Any) -> _PairPresses:
    """The presses of ``state``, the app.state of the server. The first call creates them."""
    presses = getattr(state, "escalate_pair_presses", None)
    if not isinstance(presses, _PairPresses):
        presses = _PairPresses()
        state.escalate_pair_presses = presses
    return presses


@dataclass(frozen=True)
class _Turn:
    """What the turn of one pair decided."""

    # The alerts that the write may cover.
    started: list[str]
    # The case that takes them. None for a new case.
    case_id: str | None = None
    # The claims of another press that can have a case with no known number.
    # Then no write leaves, and the claims of this press are free.
    waits: list[HeldClaim] = dataclasses.field(default_factory=list)


async def _started_by_others(
    request: Request, alert_ids: list[str]
) -> tuple[list[str], list[HeldClaim]]:
    """The cases that other presses got for ``alert_ids``, and their claims with no case yet."""
    async with request.app.state.db_sessionmaker() as db:
        # Before the cases, so a case that lands between the two reads is seen.
        titled = await esc_svc.titled_claims(db, alert_ids, now=_utcnow())
        cases = await esc_svc.cases_for_alerts(db, alert_ids)
    landed = [c for a in alert_ids if (c := cases.get(a))]
    named = [c.no_answer_case_id for c in titled.values() if c.no_answer_case_id]
    return list(dict.fromkeys([*landed, *named])), [
        held_claim(a, c)
        if c.press_ended
        # The press works on its create now, so the hold has no end.
        else dataclasses.replace(held_claim(a, c), held_until=None)
        for a, c in titled.items()
        if not c.no_answer_case_id and not cases.get(a)
    ]


async def _closed_cases(request: Request, case_ids: list[str]) -> set[str]:
    """The cases of ``case_ids`` that Security Onion shows as closed.

    Another press opened these cases a moment ago, so the index can miss one of
    them. A case that is not there, or that no read gave, is not known to be
    closed. It takes the alerts, because a new case can be a second one.
    """
    settings = request.app.state.settings
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            read = await query_cases(
                "*",
                elastic=request.app.state.elastic,
                settings=settings,
                require_complete=True,
                case_ids=case_ids,
            )
    except Exception:
        _LOGGER.warning("escalate: the case of another press was not read", exc_info=True)
        return set()
    return {
        case.id
        for case in read
        if isinstance(case, SoCase) and case.status.strip().lower() == "closed"
    }


async def _take_turn(
    request: Request,
    press: _PairPress | None,
    key: inv_svc.PairKey,
    alert_ids: list[str],
    *,
    title: str,
    taken_at: datetime,
    case_id: str | None,
    join: bool = True,
) -> _Turn:
    """Start the write of one pair, right before it leaves soc-ai.

    The press read the cases of its pairs before it waited for this turn.
    Another press can have started a case for the pair since then. With a case
    number, the alerts go on that case. With none, a case can exist or can
    still open, so this press opens none and frees its claims.

    The other press can have started an alert of this one: it takes over a claim
    that waited longer than the settling window. So ``alert_ids`` count too.

    A person can close the case while this press waits, and a closed case takes
    no alert. The read of the case leaves soc-ai outside the lock, so the look
    at the other presses comes again after it. A case that the press read as
    open before the wait (``case_id``) is not read again.

    With ``join`` False the caller puts no alert on the case of another press:
    the turn names that case, starts nothing and frees the claims.

    A store error is no proof that the other press opened no case, so no write
    leaves. Alerts that name no machine are no pair, and each gets its own case.
    """
    if press is None or not inv_svc.names_a_subject(key):
        started = await _start_create(request, alert_ids, title=title, taken_at=taken_at)
        return _Turn(started, case_id)
    seen: set[str] = set()
    closed: set[str] = set()
    while True:
        async with press.presses.lock:
            others = sorted(press.others.get(key, ()))
            unseen: list[str] = []
            if case_id is None and others:
                try:
                    cases, waits = await _started_by_others(request, others)
                except Exception:
                    _LOGGER.warning("escalate: the other presses were not read", exc_info=True)
                    await _free_unstarted(request, alert_ids, taken_at=taken_at)
                    return _Turn([])
                unseen = [c for c in cases if c not in seen]
                case_id = next((c for c in cases if c not in closed), None)
                if case_id is None and waits:
                    await _free_unstarted(request, alert_ids, taken_at=taken_at)
                    return _Turn([], waits=waits)
            if not unseen and case_id is not None and not join:
                await _free_unstarted(request, alert_ids, taken_at=taken_at)
                return _Turn([], case_id)
            if not unseen:
                press.start(key, alert_ids)
                started = await _start_create(request, alert_ids, title=title, taken_at=taken_at)
                return _Turn(started, case_id)
        case_id = None
        seen.update(unseen)
        closed |= await _closed_cases(request, unseen)


async def _free_unstarted(request: Request, alert_ids: list[str], *, taken_at: datetime) -> None:
    """Free the claims of a pair whose write does not leave. Best effort.

    After the settling window another press can own the claims. Such claims
    stay, and the next press can take them over. ``taken_at`` is a little later
    than the claims, so at the edge of the window the store tests each claim too.
    """
    if _utcnow() - taken_at >= esc_svc.SETTLING:
        return
    try:
        async with request.app.state.db_sessionmaker() as db:
            await esc_svc.release_unstarted(db, alert_ids, taken_at=taken_at)
    except Exception:
        _LOGGER.warning("escalate: the claims with no create were not freed", exc_info=True)


@dataclass(frozen=True)
class _EscalatedMany:
    """The outcome of :func:`_escalate_many`. ``escalated`` and ``failed`` count alerts."""

    escalated: int
    failed: int
    case_ids: dict[str, str]
    empty_cases: list[str]
    cause: WriteCause | None
    # Alerts whose write opened no case. Their claims are already freed, so
    # the caller does not end them: another press can hold them by now
    # (cloud review 3, Q6).
    refused: list[str]
    # Alerts whose attach got no answer, mapped to the case that can hold each
    # (cloud review 3, Q16c).
    unconfirmed: dict[str, str]
    # Alerts whose create got no answer. A case can exist for them, and soc-ai
    # knows no case id (audit 2026-12-22, sem-writes-2).
    unconfirmed_creates: list[str]
    # The title of each case that the press asked for.
    title: str
    # The open cases of another press that took alerts of this one.
    joined: frozenset[str] = frozenset()
    # Alerts of a pair whose case another press opens now. No write left for
    # them and their claims are free. ``pair_waits`` are the claims of that press.
    left: list[str] = dataclasses.field(default_factory=list)
    pair_waits: list[HeldClaim] = dataclasses.field(default_factory=list)


async def _escalate_many(
    request: Request,
    events: list[Any],
    *,
    rule_name: str,
    session_id: str,
    caller: str,
    taken_at: datetime,
    open_cases: Mapping[inv_svc.PairKey, str] | None = None,
    press: _PairPress | None = None,
) -> _EscalatedMany:
    """Put ``events`` on Security Onion cases, one case for each rule and machine pair.

    Each pair is one audited write through ``execute_write_tool``, at most
    ``_ACK_CONCURRENCY`` at one time. A pair with an open case in
    ``open_cases`` adds its alerts to that case (:data:`ATTACH_TOOL`). Each
    other pair opens one case and attaches its alerts (:data:`GROUP_CASE_TOOL`).
    The title is the rule name, and the description names the pair and the
    alerts.

    Returns an :class:`_EscalatedMany`. ``case_ids`` maps each alert to its
    case, so the caller can write the answer onto the ledger claim it took out
    before the write. An alert missing from it did not reach a case, and its
    claim stays open. The one exception is a write known to have put no alert
    on a case (``_escalate_opened_nothing``, and each error of an attach to an
    open case): those claims are freed, so the next press can try again at
    once. Such an alert is in ``refused``.

    A new case that holds no alert goes in ``empty_cases``, because only the
    operator can close or reuse it. An alert that did not attach counts as a
    failure, whatever the other alerts of its case did.

    ``cause`` is the cause of the failed writes, as :func:`_shared_cause`
    names it. An alert that did not attach gives no cause: the write reached
    the grid.

    An attach that raised can still land, so its case is not known to be
    empty (cloud review 3, Q16c). The alert goes in ``unconfirmed`` with the
    case, and the caller keeps the claim in flight. A create with no answer, or
    with an answer that names no case, puts each alert of the pair in
    ``unconfirmed_creates``: the case can exist, and no attach went out, so
    the case links never show it.

    ``taken_at`` is the time when the caller got the claims. Each write first
    puts its title on its claims (:func:`_start_create`), and an alert whose
    claim does not take the title is left out.

    ``press`` is the press in the list of :class:`_PairPresses`. A pair that
    another press started since the read of ``open_cases`` joins the case of that
    press, or gets no write and goes in ``left`` (:func:`_take_turn`).
    """
    title = fit_case_title(f"{rule_name}") or "Escalated alert"
    sem = asyncio.Semaphore(_ACK_CONCURRENCY)

    async def _one(key: inv_svc.PairKey, group: list[Any]) -> _PairWrite:
        async with sem:
            ids = [str(ev.es_id) for ev in group]
            turn = await _take_turn(
                request,
                press,
                key,
                ids,
                title=title,
                taken_at=taken_at,
                case_id=(open_cases or {}).get(key),
            )
            started, case_id = turn.started, turn.case_id
            if turn.waits:
                return _PairWrite(ids, not_started=[], waits=turn.waits)
            held_back = [a for a in ids if a not in started]
            if not started:
                return _PairWrite(ids, not_started=held_back)
            result, error = await execute_write_tool(
                ATTACH_TOOL if case_id else GROUP_CASE_TOOL,
                {"case_id": case_id, "alert_ids": started}
                if case_id
                else {
                    "case_title": title,
                    "case_description": _case_text(rule_name, group[0], started),
                    "alert_ids": started,
                },
                auth=request.app.state.auth,
                settings=request.app.state.settings,
                audit=request.app.state.audit,
                session_id=session_id,
                user=caller,
                grid_record=grid_write_record(request.app.state),
            )
            written = _PairWrite(
                started,
                not_started=held_back,
                result=result if isinstance(result, dict) else {},
                error=error,
                joined=case_id,
            )
            # Now, and not after the other pairs of the press: until then the
            # claim named a case, and another press opened none for the pair.
            if written.refused:
                await _release_refused(request, started)
            return written

    sets = _pair_sets(rule_name, events)
    results = await asyncio.gather(
        *(_one(key, group) for key, group in sets), return_exceptions=True
    )
    done = _EscalateTally()
    for (_key, group), written in zip(sets, results, strict=True):
        if isinstance(written, BaseException):
            done.failed += len(group)
            _LOGGER.warning("group escalate raised (session=%s): %r", session_id, written)
        else:
            done.add(written, session_id=session_id)
    return _EscalatedMany(
        escalated=len(done.case_ids),
        failed=done.failed,
        case_ids=done.case_ids,
        empty_cases=done.empty_cases,
        cause=_shared_cause(done.causes),
        refused=[*done.refused, *done.not_started],
        unconfirmed=done.unconfirmed,
        unconfirmed_creates=done.unconfirmed_creates,
        title=title,
        joined=frozenset(done.joined),
        left=done.left,
        pair_waits=done.pair_waits,
    )


async def _settle_many(request: Request, events: list[Any], many: _EscalatedMany) -> None:
    """Write the result of :func:`_escalate_many` onto the ledger claims of ``events``.

    A case id the store did not take keeps its claim in flight, so no later
    press takes the claim over before the settling window ends. An attach with
    no answer does the same (Q16c), and so does a create with no answer (audit
    2026-12-22, sem-writes-2). A refused create already freed its claim, and
    another press can hold that alert by now, so this press does not end it.
    The same holds for an alert in ``left``.
    """
    unwritten = set(await _record_cases(request, many.case_ids))
    for alert_id, case_id in many.unconfirmed.items():
        await _hold_no_answer(request, [alert_id], title=many.title, case_id=case_id)
    await _hold_no_answer(request, many.unconfirmed_creates, title=many.title)
    done = unwritten | {
        *many.refused,
        *many.left,
        *many.unconfirmed,
        *many.unconfirmed_creates,
    }
    await _end_press(request, [ev.es_id for ev in events if ev.es_id not in done])


@dataclass(frozen=True)
class _PairWrite:
    """The write of the alerts of one pair."""

    # The alerts that the write named. With ``not_started`` alone, no write left.
    alert_ids: list[str]
    not_started: list[str]
    result: dict[str, Any] = dataclasses.field(default_factory=dict)
    error: str | None = None
    # The open case that the write added to. None for a new case.
    joined: str | None = None
    # The claims of another press that opens the case of the pair. No write left.
    waits: list[HeldClaim] = dataclasses.field(default_factory=list)

    @property
    def refused(self) -> bool:
        """Whether the write is known to have put no alert on a case."""
        from soc_ai.api.webui.routes_actions import (  # noqa: PLC0415 - cycle
            _escalate_opened_nothing,
        )

        # Each error of an attach to an open case says that no alert is on it.
        return self.error is not None and (
            self.joined is not None or _escalate_opened_nothing(self.error)
        )


@dataclass
class _EscalateTally:
    """The sum of the pair writes of one press."""

    failed: int = 0
    case_ids: dict[str, str] = dataclasses.field(default_factory=dict)
    empty_cases: list[str] = dataclasses.field(default_factory=list)
    refused: list[str] = dataclasses.field(default_factory=list)
    not_started: list[str] = dataclasses.field(default_factory=list)
    unconfirmed: dict[str, str] = dataclasses.field(default_factory=dict)
    unconfirmed_creates: list[str] = dataclasses.field(default_factory=list)
    causes: list[str | None] = dataclasses.field(default_factory=list)
    joined: set[str] = dataclasses.field(default_factory=set)
    left: list[str] = dataclasses.field(default_factory=list)
    pair_waits: list[HeldClaim] = dataclasses.field(default_factory=list)

    def add(self, pair: _PairWrite, *, session_id: str) -> None:
        if pair.waits:
            self.left += pair.alert_ids
            self.pair_waits += pair.waits
            return
        self.not_started += pair.not_started
        self.failed += len(pair.not_started)
        if pair.not_started:
            self.causes.append(None)
        ids = [a for a in pair.alert_ids if a not in pair.not_started]
        if not ids:
            return
        case_id = str(pair.result.get("case_id") or "")
        if pair.error is not None:
            self.failed += len(ids)
            self.causes.append(systemic_failure(pair.error))
            (self.refused if pair.refused else self.unconfirmed_creates).extend(ids)
            return
        if not case_id:
            self.failed += len(ids)
            self.unconfirmed_creates.extend(ids)
            return
        attached = set(pair.result.get("alerts_attached") or [])
        unknown = set(pair.result.get("alerts_attach_unknown") or []) - attached
        on_case = [a for a in ids if a in attached]
        self.case_ids.update(dict.fromkeys(on_case, case_id))
        self.unconfirmed.update({a: case_id for a in ids if a in unknown})
        self.failed += len(ids) - len(on_case)
        if on_case and pair.joined:
            self.joined.add(case_id)
        if len(on_case) == len(ids):
            return
        if not on_case and not unknown and not pair.joined:
            self.empty_cases.append(case_id)
        _LOGGER.warning(
            "group escalate: %d of %d alerts are not confirmed on case %s (session=%s): %s",
            len(ids) - len(on_case),
            len(ids),
            case_id,
            session_id,
            pair.result.get("alerts_unattached"),
        )


def _pair_of(rule_name: str, event: Any) -> inv_svc.PairKey:
    """The rule and the machines of an alert: the key of the verdict inheritance."""
    return inv_svc.pair_key(
        rule_name,
        getattr(event, "src_ip", None),
        getattr(event, "dst_ip", None),
        getattr(event, "subject_host", None),
    )


def _pair_sets(rule_name: str, events: list[Any]) -> list[tuple[inv_svc.PairKey, list[Any]]]:
    """The alerts of a press in sets of one rule and machine pair, in the order of the scan.

    An alert that names no address and no machine is a set of its own, because
    nothing shows that two of them are about one machine.
    """
    sets: dict[Any, tuple[inv_svc.PairKey, list[Any]]] = {}
    for event in events:
        key = _pair_of(rule_name, event)
        slot = key if inv_svc.names_a_subject(key) else event.es_id
        sets.setdefault(slot, (key, []))[1].append(event)
    return list(sets.values())


async def _pair_of_investigation(
    maker: Any, inv_id: str, kind: str
) -> tuple[inv_svc.PairKey, str, str | None] | None:
    """The pair, the rule and the alert of ``inv_id``. None when it names no pair."""
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    async with maker() as db:
        inv = await db.get(Investigation, inv_id)
    if inv is None or not inv.rule_name or kind not in _VALID_GROUP_KINDS:
        return None
    key = inv_svc.pair_key(inv.rule_name, inv.src_ip, inv.dest_ip, inv.host_name)
    if not inv_svc.names_a_subject(key):
        return None
    return key, str(inv.rule_name), inv.alert_es_id


async def pair_alerts(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    *,
    inv_id: str,
    kind: str,
    time_range: str,
) -> tuple[inv_svc.PairKey, list[Any]]:
    """The other open alerts of the rule and the machines of investigation ``inv_id``.

    The escalate card puts them on the case of its own alert. The list leaves
    out an alert that is acknowledged, on a case, claimed by another press, or
    held by a campaign. With its own alert, one press takes ``_ESCALATE_CAP``.
    Raises when the grid or the store does not answer.
    """
    maker = request.app.state.db_sessionmaker
    subject = await _pair_of_investigation(maker, inv_id, kind)
    if subject is None:
        return ("", "", "", ""), []
    key, rule, own = subject
    body = AckGroupIn(rule_name=rule, kind=kind, range=time_range)
    async with asyncio.timeout(settings.webui_grid_timeout_s):
        events, _handled, _more = await _scan_group(
            elastic,
            settings,
            body,
            cap=PAIR_ALERTS_CAP,
            hold=_CampaignHold(maker),
            only=lambda ev: ev.es_id != own and _pair_of(rule, ev) == key,
        )
    async with maker() as db:
        claims = await esc_svc.cases_for_alerts(db, [ev.es_id for ev in events])
    return key, [ev for ev in events if ev.es_id not in claims]


async def pair_lost_claims(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    *,
    inv_id: str,
    kind: str,
    time_range: str,
) -> list[HeldClaim]:
    """The lost escalates of other alerts with the rule and the machines of ``inv_id``.

    The escalate card states them before its press. The read takes the newest
    alerts of the rule in ``time_range``, as a group escalate does. It leaves
    out a claim that the grid settled, and a claim whose hold ended and whose
    case the look did not find. Reads only. Raises when a read fails.
    """
    subject = await _pair_of_investigation(request.app.state.db_sessionmaker, inv_id, kind)
    if subject is None:
        return []
    key, rule, own = subject
    async with asyncio.timeout(settings.webui_grid_timeout_s):
        newest = await aq.fetch_group_events(
            elastic,
            settings,
            rule_name=rule,
            kind=kind,
            time_range=time_range,
            size=aq.MAX_EVENTS,
            time_zone=settings.so_timezone,
            hide_acked=False,
        )
        ids = [str(e.es_id) for e in newest if e.es_id != own and _pair_of(rule, e) == key]
        _cases, claims, _blind = await _pair_claims(request, elastic, settings, ids, settled=set())
    return list(claims.values())


async def attach_pair(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    *,
    key: inv_svc.PairKey,
    events: list[Any],
    case_id: str,
    session_id: str,
    caller: str,
) -> tuple[int, int, int]:
    """Put ``events``, the alerts of one pair, on the case ``case_id``.

    Returns how many alerts are on the case, how many are not confirmed on it,
    and how many got no write. Each alert is reserved first, as in a group
    escalate, so an alert on another case or in another escalate gets none.
    The write enters the list of :class:`_PairPresses`, so a group escalate at
    work puts its alerts of the pair on ``case_id`` too.
    """
    reserved = await _reserve(
        request, elastic, settings, [ev.es_id for ev in events], caller=caller, wait=False
    )
    taken_at = _utcnow()
    writable = [ev for ev in events if ev.es_id in set(reserved.claimed)]
    if not writable:
        return 0, 0, len(events)
    with _pair_presses(request.app.state).press() as press:
        many = await _escalate_many(
            request,
            writable,
            rule_name=key[0],
            session_id=session_id,
            caller=caller,
            taken_at=taken_at,
            open_cases={key: case_id},
            press=press,
        )
        await _settle_many(request, writable, many)
    return many.escalated, many.failed, len(events) - len(writable)


def _case_text(rule_name: str, event: Any, alert_ids: Iterable[str]) -> str:
    """The description of a new case: the rule, the machines and the alerts. It holds no secret."""
    _rule, src, dst, host = _pair_of(rule_name, event)
    where = " → ".join(end for end in (src, dst) if end) or host
    return group_case_text(rule_name + (f" ({where})" if where else ""), alert_ids)


@dataclass(frozen=True)
class _PairCases:
    """The cases that earlier escalates made for the pairs of a press."""

    # The open case of a pair.
    still_open: dict[inv_svc.PairKey, str] = dataclasses.field(default_factory=dict)
    # The pairs whose case soc-ai could not read, with the cases that the
    # ledger names. No name when the alerts of the rule were not read.
    unread: dict[inv_svc.PairKey, list[str]] = dataclasses.field(default_factory=dict)
    # The pairs whose earlier escalate has no confirmed case, with its claims. No
    # read failed, and a case can exist.
    waits: dict[inv_svc.PairKey, list[HeldClaim]] = dataclasses.field(default_factory=dict)
    # The pairs with a case that only the title of an earlier escalate matches.
    # The case can be for other machines, so it takes no alert.
    unsure: dict[inv_svc.PairKey, list[str]] = dataclasses.field(default_factory=dict)

    def left_out(self, rule_name: str, events: list[Any]) -> tuple[list[str], ...]:
        """The alerts of ``events`` in ``unread``, in ``waits`` and in ``unsure``."""
        pairs = [(_pair_of(rule_name, ev), str(ev.es_id)) for ev in events]
        return tuple(
            [a for key, a in pairs if key in part]
            for part in (self.unread, self.waits, self.unsure)
        )

    def title_matches(self, held: list[HeldClaim]) -> list[str]:
        """The cases that only a title matches, of ``unsure`` and of ``held``."""
        own = [h.found_case_id for h in held if h.found_case_id and h.found_by_title]
        return list(dict.fromkeys([*own, *(c for ids in self.unsure.values() for c in ids)]))


async def _pair_claims(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    alert_ids: list[str],
    *,
    settled: set[str],
) -> tuple[dict[str, str], dict[str, HeldClaim], list[str]]:
    """What the ledger and the grid say of a case of ``alert_ids``. Reads only.

    Returns the case of each alert on a case, the claims whose create or
    attach has no answer, and the alerts that no read settled. A claim with no
    title is left out, because no create left soc-ai for it or the result of
    the create is known. The caller knows the claims of ``settled``.
    """
    async with request.app.state.db_sessionmaker() as db:
        # Before the cases, so a case that lands between the two reads is seen.
        titled = await esc_svc.titled_claims(
            db, [a for a in alert_ids if a not in settled], now=_utcnow()
        )
        ledger = await esc_svc.cases_for_alerts(db, alert_ids)
    known = await _read_known(request, elastic, settings, list(titled))
    waits = {h.alert_id: h for h in known.held}
    # The press of these claims works on its create now, so the hold has no end.
    waits.update(
        (a, dataclasses.replace(held_claim(a, titled[a]), held_until=None)) for a in known.waiting
    )
    on_ledger = {a: case_id for a, case_id in ledger.items() if case_id}
    return {**on_ledger, **known.cases}, waits, known.blind


async def _older_pair_cases(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    body: AckGroupIn,
    *,
    known: Collection[str],
    of: Collection[inv_svc.PairKey],
) -> dict[inv_svc.PairKey, list[str]]:
    """The cases of the pairs ``of`` whose alerts are outside the read of the press.

    The ledger names the alerts that soc-ai put on a case in the last
    ``PAIR_CASE_DAYS`` days, and Security Onion gives the rule and the machines of
    each. ``known`` are the alerts that the press read already. Raises when a read
    fails.
    """
    since = _utcnow() - timedelta(days=PAIR_CASE_DAYS)
    async with request.app.state.db_sessionmaker() as db:
        ledger = await esc_svc.recent_case_alerts(db, since=since, limit=_OLDER_CASE_ALERTS)
    older = {a: case for a, case in ledger.items() if a not in known}
    if not older:
        return {}
    async with asyncio.timeout(settings.webui_grid_timeout_s):
        events = await aq.fetch_group_events_by_id(
            elastic,
            settings,
            rule_name=body.rule_name,
            kind=body.kind,
            times={a: claimed_at for a, (_case, claimed_at) in older.items()},
        )
    out: dict[inv_svc.PairKey, list[str]] = {}
    for ev in events:
        if ev.es_id in older and (key := _pair_of(body.rule_name, ev)) in of:
            out.setdefault(key, []).append(older[ev.es_id][0])
    return {key: list(dict.fromkeys(ids)) for key, ids in out.items()}


async def _read_pair_cases(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    with_case: Mapping[inv_svc.PairKey, list[str]],
) -> tuple[set[str], dict[inv_svc.PairKey, list[str]]]:
    """The open cases of ``with_case``, and the pairs with a case of no known state.

    A case that Security Onion does not show has no known state while it is
    younger than ``_CASE_INDEX_LAG``. After that it is gone.
    """
    if not with_case:
        return set(), {}
    case_ids = [c for ids in with_case.values() for c in ids]
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            shown = await shown_cases(elastic, settings, case_ids)
        hidden = [c for c in case_ids if c not in shown]
        async with request.app.state.db_sessionmaker() as db:
            new = await esc_svc.new_cases(db, hidden, since=_utcnow() - _CASE_INDEX_LAG)
    except Exception:
        _LOGGER.warning("escalate: the cases of the pairs were not read", exc_info=True)
        return set(), dict(with_case)
    return (
        {c for c, is_open in shown.items() if is_open},
        {key: ids for key, ids in with_case.items() if new.intersection(ids)},
    )


async def _open_pair_cases(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    body: AckGroupIn,
    events: list[Any],
    *,
    scanned: list[Any],
    held: list[HeldClaim],
) -> _PairCases:
    """The open case of each pair of ``events`` that an earlier escalate made.

    The cap of a press leaves alerts of a pair for the next press, and an
    attach can fail for one alert. A new case for them gives one pair two
    cases. The read takes the newest alerts of the rule in the window of the
    press and, for a pair with no known open case, the alerts that the ledger
    names (:func:`_older_pair_cases`). The ledger names the case of each, and
    Security Onion says whether the case is open. A pair whose case is closed or
    gone gets a new case. A case that Security Onion does not show is gone only
    when it is older than ``_CASE_INDEX_LAG``. A younger one can still come, so
    its pair is ``unread``.

    A read that fails is no proof that the pair has no open case, so its pair
    goes in ``unread``. The press then opens no case for it. A pair with a known
    hold and no known case stays in ``waits`` or ``unsure``.

    An earlier escalate with no answer can have a case too. While soc-ai cannot
    name that case, its pair goes in ``waits``, and the press opens no case for
    it. ``held`` gives those claims for ``scanned``, the alerts that the press
    reached. The scan stops at the cap, newest first, so the ledger gives the
    claims of the other alerts of the pair (:func:`_pair_claims`).

    A case that soc-ai found by its title alone can be for other machines. The
    attach has no undo, so the pair goes in ``unsure`` and no alert goes on it.
    """
    wanted = {k for k, _ in _pair_sets(body.rule_name, events) if inv_svc.names_a_subject(k)}
    if not wanted:
        return _PairCases()
    pairs = {str(ev.es_id): _pair_of(body.rule_name, ev) for ev in scanned}
    by_pair: dict[inv_svc.PairKey, list[str]] = {key: [] for key in wanted}
    waits: dict[inv_svc.PairKey, list[HeldClaim]] = {}
    unsure: dict[inv_svc.PairKey, list[str]] = {}

    def take(claim: HeldClaim) -> None:
        if (key := pairs[claim.alert_id]) not in wanted:
            return
        if claim.found_case_id and claim.found_by_title:
            unsure.setdefault(key, []).append(claim.found_case_id)
        elif named := claim.found_case_id or claim.case_id:
            by_pair[key].append(named)
        else:
            waits.setdefault(key, []).append(claim)

    for claim in held:
        take(claim)
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            newest = await aq.fetch_group_events(
                elastic,
                settings,
                rule_name=body.rule_name,
                kind=body.kind,
                time_range=body.range,
                size=aq.MAX_EVENTS,
                abs_from=body.from_,
                abs_to=body.to,
                time_zone=settings.so_timezone,
                hide_acked=False,
            )
            pairs.update((str(ev.es_id), _pair_of(body.rule_name, ev)) for ev in newest)
            on_case, others, blind = await _pair_claims(
                request,
                elastic,
                settings,
                [a for a, key in pairs.items() if key in wanted],
                settled={h.alert_id for h in held},
            )
    except Exception:
        _LOGGER.warning("escalate: the alerts of the pairs were not read", exc_info=True)
        no_case = {**waits, **unsure}
        unread = {key: ids for key, ids in by_pair.items() if ids or key not in no_case}
        waits = _only(waits, unread)
        return _PairCases(unread=unread, waits=waits, unsure=_only(unsure, {**unread, **waits}))
    for claim in others.values():
        take(claim)
    for alert_id, key in pairs.items():
        if alert_id in on_case:
            by_pair[key].append(on_case[alert_id])
    unread = {pairs[a]: [] for a in blind}
    with_case = {key: list(dict.fromkeys(ids)) for key, ids in by_pair.items() if ids}
    still_open, unshown = await _read_pair_cases(request, elastic, settings, with_case)
    # A pair with a known open case needs no older alert. The read costs the
    # shards of 60 days, and its failure stops each pair that waits on it.
    rest = {key for key in wanted if not still_open.intersection(by_pair[key])}
    try:
        older = (
            await _older_pair_cases(request, elastic, settings, body, known=pairs, of=rest)
            if rest
            else {}
        )
    except Exception:
        _LOGGER.warning("escalate: the older alerts of the rule were not read", exc_info=True)
        unread = {key: [] for key in rest}
        older = {}
    older_open, older_unshown = await _read_pair_cases(request, elastic, settings, older)
    still_open |= older_open
    for key, ids in older.items():
        with_case[key] = list(dict.fromkeys([*with_case.get(key, []), *ids]))
    unshown |= {key: with_case[key] for key in older_unshown}
    unread |= unshown
    found = {
        key: next(c for c in ids if c in still_open)
        for key, ids in with_case.items()
        if still_open.intersection(ids)
    }
    # A known hold states its end, and a failed read that names no case does not.
    no_case = {**waits, **unsure}
    unread = {key: ids for key, ids in _only(unread, found).items() if ids or key not in no_case}
    waits = _only(waits, {**found, **unread})
    unsure = _only(unsure, {**found, **unread, **waits})
    return _PairCases(still_open=found, unread=unread, waits=waits, unsure=unsure)


def _only[T](
    pairs: Mapping[inv_svc.PairKey, T], leave_out: Mapping[inv_svc.PairKey, Any]
) -> dict[inv_svc.PairKey, T]:
    """``pairs`` with no pair of ``leave_out``. Each pair of a press gets one result."""
    return {key: value for key, value in pairs.items() if key not in leave_out}


class EscalatedCase(BaseModel):
    """One Security Onion case a press opened, and where the console shows it."""

    id: str
    # The case in Security Onion's console, built from ``so_host``. ``None``
    # when the settings name no host to build it from.
    url: str | None = None


def _case_url(settings: Settings, case_id: str) -> str | None:
    """One case URL builder for the escalate answer and the Alerts rows."""
    return case_url(settings, case_id)


class HoldingCampaign(BaseModel):
    """One campaign that holds alerts of the group, and what the analyst does next."""

    id: int
    title: str
    # The sentence of the action card, for example "Part of the campaign X.
    # Decide on the campaign."
    note: str


class EscalateGroupOut(BaseModel):
    # The alerts that this press put on a case, and those that it could not.
    # One case holds the alerts of one rule and machine pair (panel 1.6.2, M8).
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
    # The alerts of those attaches. One case can wait for more than one alert.
    unconfirmed_attaches: int = 0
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
    # Of ``escalated``: the alerts that went on a case that was open before the
    # press, for the same rule and machines. ``joined_cases`` names each case.
    joined: int = 0
    joined_cases: list[EscalatedCase] = []
    # Alerts of a pair whose earlier case soc-ai could not read. That case can
    # be open, so the press opened no case for them and freed them. A new press
    # can go on. ``unread_cases`` names the cases that the ledger holds.
    case_unread: int = 0
    unread_cases: list[str] = []
    # Alerts of a pair whose earlier escalate has no confirmed case. A case can
    # exist, so the press opened none for them and freed them. No read failed.
    # ``case_wait_titles`` are the titles to look for, with no title of
    # ``held_titles``. ``case_wait_until`` is the first full minute after the
    # hold: a press from then on looks for the case and then goes on. None, with
    # no title, while the earlier escalate still works on its case.
    case_waits: int = 0
    case_wait_titles: list[str] = []
    case_wait_until: datetime | None = None
    # Alerts of a pair with an open case that only the title of an earlier
    # escalate matches. The case can be for other machines, so the press opened
    # no case for them, attached none and freed them. ``unsure_cases`` names each
    # such case, also a case of ``found_cases`` that soc-ai matched in that way.
    case_unsure: int = 0
    unsure_cases: list[str] = []
    # The cases this press opened, one entry per distinct case id, in the order
    # the writes returned them. The operator needs the id to find the case, and
    # a toast that says "Opened 2 cases" with no id sends them searching.
    cases: list[EscalatedCase] = []
    # The cases the already-escalated alerts are on, from soc-ai's own ledger.
    # A second press said "Opened no cases" and named no case (R2-I2). At most
    # _EXISTING_CASES_SHOWN entries. A case opened outside soc-ai has no id
    # here, except the case of an alert that a campaign holds.
    existing_cases: list[EscalatedCase] = []
    # The cause of the failed writes, as AckGroupOut.failed_cause states it.
    failed_cause: WriteCause | None = None
    # Alerts whose claim another press held while this press waited, and
    # whose press freed the claim or ended with no case id. This press opened
    # no case for them, and a new press can (cloud review 3, Q6).
    retry_now: int = 0
    # Alerts that a campaign holds, with no case and no open escalate that
    # soc-ai knows of. The campaign opens the one case, so this press opened
    # none for them (panel 1.6.2, M8). ``campaigns`` names each of those
    # campaigns. An alert of a campaign that is on a case counts in
    # ``already_escalated``, and one with an open escalate in ``unresolved``.
    campaign_held: int = 0
    campaigns: list[HoldingCampaign] = []
    # True when a part of the grid did not answer the read of the group, so
    # other alerts can wait for a case. AckGroupOut.read_incomplete states the same.
    read_incomplete: bool = False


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
    recoverable gap for an outage. One read takes ``MAX_LOOKUP_IDS`` alerts, and
    a campaign can hold more alerts of a group than that.
    """
    links: dict[str, str] = {}
    try:
        for ids in chunked(alert_ids, MAX_LOOKUP_IDS):
            links.update(await case_ids_for_alerts(elastic, settings, ids))
    except Exception:
        _LOGGER.warning("case-link lookup failed; falling back to the ledger", exc_info=True)
        return None
    return links


class _Reservation(BaseModel):
    """Which of a press's candidate alerts may actually be escalated."""

    claimed: list[str] = []
    # Alerts a case already exists for: ledger, grid links, or a claim another
    # request took out first.
    already_escalated: int = 0
    # The alerts that the ledger or the grid held on a case before the press.
    on_case: list[str] = []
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
    # The alerts whose claim their press freed or ended with no case id.
    freed: tuple[str, ...] = ()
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
            # One read: a case id that lands between two reads is in neither.
            claims, pending = await esc_svc.read_claims(db, alert_ids, now=_utcnow())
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
    # The alerts with no case id and no claim that still holds them.
    open_ids = [alert_id for alert_id in alert_ids if not cases.get(alert_id)]
    kept = flying | {h.alert_id for h in held}
    return _Waited(
        landed=len(alert_ids) - len(open_ids),
        in_flight=sum(1 for alert_id in open_ids if alert_id in flying),
        freed=tuple(alert_id for alert_id in open_ids if alert_id not in kept),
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
) -> tuple[dict[str, esc_svc.OpenClaim], list[HeldClaim], list[str]]:
    """Look for the case of each settled claim whose create or attach got no answer.

    Returns the claims that a press can take over, the claims whose case
    soc-ai found, and the alerts of the claims that no read settled.
    """
    try:
        found = await lost_cases(request.app.state.db_sessionmaker, elastic, settings, stale)
    except Exception:
        _LOGGER.warning("escalate: the look for an unconfirmed case failed", exc_info=True)
        blind = [a for a, c in stale.items() if c.no_answer]
        return {a: c for a, c in stale.items() if not c.no_answer}, [], blind
    held = [
        dataclasses.replace(
            held_claim(a, stale[a]), found_case_id=case.case_id, found_by_title=case.by_title
        )
        for a, case in found.items()
    ]
    return {a: c for a, c in stale.items() if a not in found}, held, []


def _settle_escalates(request: Request, alert_ids: Iterable[str]) -> None:
    """Take earlier escalates out of the write record, because the grid gave their result.

    The Status page then does not count them as unconfirmed.
    """
    record = grid_write_record(request.app.state)
    for alert_id in alert_ids:
        record.settle("escalate_to_case", alert_id)


@dataclass(frozen=True)
class _Known:
    """What the ledger and the grid hold on some alerts, before a press writes anything."""

    # The alerts on a case, each with its case id. ``found`` is the part whose
    # open claim the grid can put a case id on.
    cases: dict[str, str]
    found: dict[str, str]
    # The claims that the grid proves never became a case.
    stale: dict[str, esc_svc.OpenClaim]
    # The claims of another press that may be in flight.
    waiting: list[str]
    # The claims whose create or attach got no answer.
    held: list[HeldClaim]
    # The claims whose outcome nobody can know right now.
    blind: list[str]
    # The alerts with no claim and no case link.
    free: list[str]


async def _read_known(
    request: Request, elastic: ElasticClient, settings: Settings, alert_ids: list[str]
) -> _Known:
    """Sort ``alert_ids`` by what is known of a case for each. Reads only.

    :func:`_reserve` states the sources and their order. The alerts that a
    campaign holds get this read too: the press takes no claim on them, and
    the answer still states an earlier case and an earlier lost escalate.
    """
    if not alert_ids:
        return _Known({}, {}, {}, [], [], [], [])
    async with request.app.state.db_sessionmaker() as db:
        claims, open_claims = await esc_svc.read_claims(db, alert_ids, now=_utcnow())
    young = {a for a, c in open_claims.items() if c.in_flight and not c.no_answer}
    holds = {a for a, c in open_claims.items() if c.in_flight and c.no_answer}
    # Ask the grid only about what the ledger cannot settle: alerts never
    # claimed, and settled claims whose outcome is open.
    links = await _existing_case_links(
        elastic,
        settings,
        [i for i in alert_ids if (i not in claims or i in open_claims) and i not in young],
    )

    cases: dict[str, str] = {}
    found: dict[str, str] = {}
    stale: dict[str, esc_svc.OpenClaim] = {}
    waiting: list[str] = []
    held: list[HeldClaim] = []
    blind: list[str] = []
    free: list[str] = []
    for alert_id in alert_ids:
        if case_id := claims.get(alert_id):
            cases[alert_id] = case_id  # our own ledger already holds a case for it
        elif alert_id in young:
            waiting.append(alert_id)
        elif links is not None and alert_id in links:
            # With no claim, a case somebody else opened. It does not go on the
            # ledger, which holds soc-ai's own escalations, and the grid
            # answers for it on every press anyway.
            cases[alert_id] = links[alert_id]
            if alert_id in open_claims:
                found[alert_id] = links[alert_id]
        elif alert_id in holds:
            held.append(held_claim(alert_id, open_claims[alert_id]))
        elif alert_id not in open_claims:
            free.append(alert_id)
        elif links is None:
            blind.append(alert_id)  # outcome unknown and unknowable right now
        else:
            stale[alert_id] = open_claims[alert_id]  # no case was ever opened
    stale, lost, unread = await _split_lost(request, elastic, settings, stale)
    return _Known(
        cases=cases,
        found=found,
        stale=stale,
        waiting=waiting,
        held=[*held, *lost],
        blind=[*blind, *unread],
        free=free,
    )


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

    A store that stays locked answers 503 ``store_unavailable``. The press
    opened no case, so a new press is safe.
    """
    known = await _read_known(request, elastic, settings, candidate_ids)
    on_case = list(known.cases)
    unresolved = len(known.held) + len(known.blind)

    # Claiming is a write, and the session must not stay open across the
    # Security Onion round-trips the caller makes next: a SQLite write lock
    # spanning network calls is how the sweep deadlocked the store.
    retaken: list[str] = []
    try:
        async with request.app.state.db_sessionmaker() as db:
            for alert_id, case_id in known.found.items():
                await esc_svc.record_case(db, alert_id, case_id, found=True)
            retaken, lost = await esc_svc.retake_settled(
                db, known.stale, actor=caller, now=_utcnow()
            )
            claimed, already_held = await esc_svc.claim(db, known.free, actor=caller)
    except Exception as exc:
        # ``retake_settled`` committed, and no case opens for those claims.
        await _end_press(request, retaken)
        if isinstance(exc, OperationalError):
            _LOGGER.warning("escalate: the store did not take the claims", exc_info=True)
            raise api_error(503, "store_unavailable", CREATE_NOT_RECORDED) from exc
        raise
    _settle_escalates(request, [*known.found, *retaken])
    # Keep the order of the candidates, as ``claim`` does.
    taken = set(retaken) | set(claimed)
    claimed = [alert_id for alert_id in dict.fromkeys(candidate_ids) if alert_id in taken]
    # A claim lost on the unique index belongs to a press that got there
    # first. Its case is the answer of this press too.
    waiting = [*known.waiting, *lost, *already_held]
    if not wait:
        return _Reservation(
            claimed=claimed,
            already_escalated=len(on_case),
            on_case=on_case,
            unresolved=unresolved,
            waiting=waiting,
            held=known.held,
        )
    waited = await _settle_waiting(request, waiting)
    return _Reservation(
        claimed=claimed,
        already_escalated=len(on_case) + waited.landed,
        on_case=on_case,
        unresolved=unresolved + waited.in_flight + len(waited.held),
        in_flight=waited.in_flight,
        retry_now=len(waited.freed),
        held=[*known.held, *waited.held],
    )


def _escalate_cap(body: AckGroupIn) -> int:
    """How many alerts one escalate press takes."""
    return _ESCALATE_CAP if body.at_most is None else min(_ESCALATE_CAP, body.at_most)


async def _read_escalate_group(
    elastic: ElasticClient, settings: Settings, body: AckGroupIn, hold: _CampaignHold
) -> tuple[list[Any], list[Any], bool, int, bool]:
    """The scan of an escalate press and the count of its group, or the answer of a failed grid.

    The last part is true when a part of the grid did not answer a read.
    """
    cap = _escalate_cap(body)
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            (events, handled, more), gaps = await _with_gaps(
                _scan_group(elastic, settings, body, cap=cap, hold=hold)
            )
            if not events and not handled and not hold.left:
                handled, late = await _with_gaps(
                    _scan_handled(elastic, settings, body, cap=_ESCALATE_CAP)
                )
                gaps = gaps or late
            matched = await _count_group(elastic, settings, body) if more else 0
    except OqlValidationError as exc:
        raise oql_refusal(exc) from exc
    except (TimeoutError, TransportError) as exc:
        raise _grid_read_error(exc, analyst_query=body.q) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc
    return events, handled, more, matched, gaps


@router.post("/alerts/escalate-group", response_model=EscalateGroupOut)
async def escalate_group(
    request: Request,
    body: AckGroupIn,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> EscalateGroupOut:
    """Escalate a detection group to Security Onion cases.

    Sibling of :func:`ack_group` — same auth/CSRF/signature, the same filters,
    the same :func:`_scan_group` paging. The alerts of one rule and machine
    pair go on one case (:func:`_escalate_many`). ``_ESCALATE_CAP`` bounds the
    alerts of a press, so a group escalate can never spray hundreds of cases.

    Where the ack sibling can decide everything from the alert document, this
    route cannot. Attaching an alert to a case writes a related document on the
    case and nothing on the alert, so the alert's own flags never learn about
    it, and a second press used to open a second case for every alert in the
    group. What may be escalated is decided by :func:`_reserve` against soc-ai's
    own ledger and Security Onion's case links, plus the ``event.escalated``
    flag Security Onion's console stamps when an analyst escalates there.

    Same guarded, bounded, read-before-write shape as :func:`ack_group`: a failed
    fetch opens no cases, so the 503 is never a report on a half-done escalate.

    An alert that a campaign holds gets no case here (:class:`_CampaignHold`).

    Two presses at one time open one case for a pair (:class:`_PairPresses`).
    """
    with _pair_presses(request.app.state).press() as press:
        return await _escalate_group(request, body, settings, elastic, press)


async def _escalate_group(
    request: Request,
    body: AckGroupIn,
    settings: Settings,
    elastic: ElasticClient,
    press: _PairPress,
) -> EscalateGroupOut:
    """The reads, the writes and the answer of :func:`escalate_group`."""
    caller = await identify_caller(request)
    hold = _CampaignHold(request.app.state.db_sessionmaker)
    events, handled, more, matched, gaps = await _read_escalate_group(elastic, settings, body, hold)
    # Read before the first write, so a store error here opens no case. The
    # press takes no claim on these alerts and writes nothing for them.
    left = await _read_known(request, elastic, settings, list(hold.left))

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
    unconfirmed_attaches = 0
    joined: frozenset[str] = frozenset()
    pair_waits: list[HeldClaim] = []
    case_title: str | None = None
    cause: WriteCause | None = None
    earlier = await _open_pair_cases(
        request, elastic, settings, body, writable, scanned=events, held=reserved.held
    )
    unread, waits, unsure = earlier.left_out(body.rule_name, writable)
    no_write = {*unread, *waits, *unsure}
    # No write leaves for these alerts, so the next press can take them at once.
    await _release_refused(request, list(no_write))
    writable = [ev for ev in writable if ev.es_id not in no_write]
    if writable:
        many = await _escalate_many(
            request,
            writable,
            rule_name=body.rule_name,
            session_id=f"escalate-group:{body.rule_name}",
            caller=caller,
            taken_at=taken_at,
            open_cases=earlier.still_open,
            press=press,
        )
        await _settle_many(request, writable, many)
        escalated, failed, case_ids = many.escalated, many.failed, many.case_ids
        empty_cases, cause = many.empty_cases, many.cause
        unconfirmed = list(dict.fromkeys(many.unconfirmed.values()))
        unconfirmed_attaches, joined = len(many.unconfirmed), many.joined
        unconfirmed_creates = len(many.unconfirmed_creates)
        waits, pair_waits = [*waits, *many.left], many.pair_waits
        case_title = many.title if unconfirmed_creates else None
    waited = await _settle_waiting(request, [*reserved.waiting, *left.waiting])
    already_escalated = from_flag + reserved.already_escalated + waited.landed + len(left.cases)

    held = [*reserved.held, *left.held, *waited.held]
    # A claim that ended with no case leaves its alert to the campaign. A new
    # press opens no case for it, so it is not in ``retry_now``.
    no_case = {*left.free, *left.stale, *waited.freed}
    campaign_only = [a for a in hold.left if a in no_case]

    claimed = set(reserved.claimed)
    existing = await _existing_cases(
        request,
        [ev.es_id for ev in handled if ev.escalated]
        + left.waiting
        + [ev.es_id for ev in events if ev.es_id not in claimed],
        known=left.cases.values(),
    )

    held_titles = list(dict.fromkeys(h.title for h in held if not (h.found_case_id or h.case_id)))
    pair_waits = [
        h
        for h in (*(h for claims in earlier.waits.values() for h in claims), *pair_waits)
        if h.held_until
    ]

    remaining = _remaining(matched, len(handled) + len(events) + len(hold.left), more=more)
    await _record_settled(
        request,
        body,
        "escalate",
        alerts=escalated + already_escalated,
        written=case_ids.keys(),
        found={ev.es_id for ev in handled if ev.escalated}
        | set(reserved.on_case)
        | set(left.cases),
        caller=caller,
        cases=case_ids,
    )
    if more:
        logging.getLogger(__name__).warning(
            "escalate-group capped at %d events for rule %r, %d left (caller=%s)",
            _escalate_cap(body),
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
        unresolved=reserved.unresolved
        + len(left.held)
        + len(left.blind)
        + waited.in_flight
        + len(waited.held),
        empty_cases=empty_cases,
        unconfirmed_cases=unconfirmed,
        unconfirmed_attaches=unconfirmed_attaches,
        unconfirmed_creates=unconfirmed_creates,
        case_title=case_title,
        held=len(held),
        held_cases=list(
            dict.fromkeys(h.case_id for h in held if h.case_id and not h.found_case_id)
        ),
        found_cases=list(dict.fromkeys(h.found_case_id for h in held if h.found_case_id)),
        held_titles=held_titles,
        remaining=remaining,
        joined=sum(1 for case_id in case_ids.values() if case_id in joined),
        joined_cases=[
            EscalatedCase(id=case_id, url=_case_url(settings, case_id))
            for case_id in sorted(joined)
        ],
        case_unread=len(unread),
        unread_cases=list(dict.fromkeys(c for ids in earlier.unread.values() for c in ids)),
        case_waits=len(waits),
        case_wait_titles=list(
            dict.fromkeys(h.title for h in pair_waits if h.title not in held_titles)
        ),
        case_wait_until=_next_minute([h.held_until for h in pair_waits if h.held_until]),
        case_unsure=len(unsure),
        unsure_cases=earlier.title_matches(held),
        cases=[
            EscalatedCase(id=case_id, url=_case_url(settings, case_id))
            for case_id in dict.fromkeys(case_ids.values())
            if case_id not in joined
        ],
        existing_cases=[EscalatedCase(id=c, url=_case_url(settings, c)) for c in existing],
        failed_cause=cause,
        retry_now=sum(1 for a in waited.freed if a not in hold.left),
        campaign_held=len(campaign_only),
        campaigns=_holding_campaigns([hold.left[a] for a in campaign_only]),
        read_incomplete=gaps,
    )


def _next_minute(times: list[datetime]) -> datetime | None:
    """The first full minute at or after the last of ``times``. None for no time."""
    if not times:
        return None
    last = max(times)
    minute = last.replace(second=0, microsecond=0)
    return minute if minute == last else minute + timedelta(minutes=1)


def _holding_campaigns(links: Iterable[campaign_svc.CampaignLink]) -> list[HoldingCampaign]:
    """Each campaign of ``links`` once, with the sentence of the action card."""
    return [
        HoldingCampaign(
            id=link.id,
            title=link.title,
            note=action_rules.campaign_sentence(
                link.title,
                action_rules.campaign_decided_sentence(
                    link.decision, link.decided_at, link.decided_by
                ),
            ),
        )
        for link in {link.id: link for link in links}.values()
    ]


async def _existing_cases(
    request: Request, alert_ids: list[str], *, known: Iterable[str] = ()
) -> list[str]:
    """The case ids of ``known``, then the ledger's for ``alert_ids``. Best-effort."""
    claims: dict[str, str | None] = {}
    try:
        async with request.app.state.db_sessionmaker() as db:
            claims = await esc_svc.cases_for_alerts(db, alert_ids)
    except Exception:
        _LOGGER.warning("existing-case lookup failed", exc_info=True)
    return list(dict.fromkeys(c for c in [*known, *claims.values()] if c))[:_EXISTING_CASES_SHOWN]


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

    since = time.monotonic()
    rules: dict[str, str] = {}
    try:
        known_acked = await read_acknowledged(request.app.state, ids, times, rules=rules)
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
        since=since,
        rules=rules,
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
    # The owner that the caller saw when the person pressed, or null for a rule
    # that nobody owned. When the present owner is another one, the server
    # changes nothing and answers 409 ``owner_differs`` (P-09). A take or a
    # release without this field changes no mark of another person.
    expected_owner: str | None = Field(default=None, max_length=128)
    # The chat card whose take this release undoes, with ``unassign``. The
    # server reads the earlier mark from the card, never from the request, so
    # no caller can name another person as the owner.
    undo_of_card: StoreInt | None = None


class AssignOut(BaseModel):
    rule_name: str
    owner: str | None
    state: str | None = None
    # The person who set the state, as the row of the Alerts page names it.
    stateBy: str | None = None
    # When the owner took the rule, ISO UTC. None after a release.
    ownedAt: str | None = None
    # The owner before a take or a release. None when nobody owned the rule,
    # and for a change of the state.
    previousOwner: str | None = None
    # The rest of the mark before a take, for its Undo. None when nobody owned the rule.
    previousState: str | None = None
    previousStateBy: str | None = None
    previousOwnedAt: str | None = None


def _accepted_owners(body: AssignIn, caller: str) -> set[str | None] | None:
    """The present owners that a press on an owner mark accepts. None accepts each one.

    A press that names the owner accepts that owner only, also when the caller
    owns the rule already: the page then shows an old owner. A press that names
    no owner accepts a rule that nobody owns and a rule of the caller. A change
    of the state keeps the owner, so it accepts each owner when it names none.
    """
    if "expected_owner" in body.model_fields_set:
        return {body.expected_owner}
    return {None, caller} if body.unassign or body.state is None else None


def _owner_differs(
    rule_name: str, record: assign_svc.AssignmentRecord | None, *, caller: str | None = None
) -> HTTPException:
    """The 409 of a press on the mark of an owner that the caller did not name.

    ``owner`` and ``ownedAt`` state the present owner, so the page can ask
    about that person and send the press again. ``caller`` is the person of an
    Undo: when that person still owns the rule, the mark changed after the take.
    """
    if record is None:
        hint = "Nobody owns this alert group now. soc-ai changed nothing."
    elif record["owner"] == caller:
        hint = "The mark of this alert group changed after the take. soc-ai changed nothing."
    else:
        since = record["assigned_at"].strftime("%Y-%m-%d %H:%M UTC")
        hint = f"{record['owner']} owns this alert group since {since}. soc-ai changed nothing."
    return HTTPException(
        status_code=409,
        detail={
            "reason": "owner_differs",
            "hint": hint,
            "rule_name": rule_name,
            "owner": record["owner"] if record else None,
            "ownedAt": _iso_z(record["assigned_at"]) if record else None,
        },
    )


async def _undo_take(request: Request, body: AssignIn, caller: str) -> AssignOut:
    """Give the rule back to the owner before the take of the chat card ``undo_of_card``.

    Only the person of the take can undo it. A mark that a person changed
    after the take stays, and the 409 states the present mark.
    """
    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy
    from soc_ai.webui.chat_actions.owner_mark import mark_of  # noqa: PLC0415 - lazy

    rule = body.rule_name
    async with request.app.state.db_sessionmaker() as db:
        card = await action_proposals.get(db, body.undo_of_card or 0)
        mine = card is not None and card.created_by == action_proposals.owner_key(caller)
        mark = mark_of(card.result, rule) if card is not None and mine else None
        if mark is None:
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "nothing_to_undo",
                    "hint": (
                        "soc-ai does not know the owner before this take. soc-ai changed nothing."
                    ),
                },
            )
        before = mark.before
        if not await assign_svc.give_back_assignment(
            db, rule, taken_by=caller, taken_at=mark.taken_at, before=before
        ):
            present = (await assign_svc.assignments_for_rules(db, [rule])).get(rule)
            raise _owner_differs(rule, present, caller=caller)
    owner = before["owner"] if before else None
    state = before["state"] if before else None
    await _audit_assignment(
        request,
        rule_name=rule,
        action="undo_assign",
        owner=owner,
        state=state,
        previous_owner=caller,
    )
    return AssignOut(
        rule_name=rule,
        owner=owner,
        state=state,
        stateBy=before["state_by"] if before else None,
        ownedAt=_iso_z(before["assigned_at"]) if before else None,
        previousOwner=caller,
    )


async def _audit_assignment(
    request: Request,
    *,
    rule_name: str,
    action: str,
    owner: str | None,
    state: str | None,
    previous_owner: str | None = None,
) -> None:
    """Best-effort audit of an assignment change (assign / state / unassign).

    ``previous_owner`` is the owner before a take or a release. The record of a
    release held no name, so the trail did not say whose mark it was (P-09).

    Mirrors E1.1's model_fitness audit: a failed audit index must never turn a
    successful assignment into a 500, so the whole thing is wrapped and logged,
    never raised. ``action`` is one of ``assign`` | ``state`` | ``unassign`` |
    ``undo_assign``.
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
                    "previous_owner": previous_owner,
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
      A 404 if the rule has no owner (state requires an owner). The row keeps
      the caller as the person who set the state.
    * otherwise — assign the caller as owner (resetting state to ``owned``). The
      owner value is a plain username when authenticated via session,
      ``token:<name>`` for a bearer token, or ``"anonymous"`` when auth is off.

    ``expected_owner`` is the owner that the caller saw. When the present
    owner is another one, also the caller, the answer is 409
    ``owner_differs`` with the present ``owner`` and ``ownedAt``, and nothing
    changes. A take or a release
    without the field changes no mark of another person: it gets the same 409.

    ``undo_of_card`` with ``unassign`` undoes the take of one chat card: the
    earlier owner, state and time come back. When a person changed the mark
    after the take, the answer is 409 ``owner_differs`` and nothing changes.

    Every change is audited best-effort (``assignment`` kind).
    """
    caller = await identify_caller(request)
    if body.unassign and body.undo_of_card is not None:
        return await _undo_take(request, body, caller)
    owners = _accepted_owners(body, caller)
    try:
        return await _assign(request, body, caller, owners)
    except assign_svc.OwnerDiffersError as exc:
        raise _owner_differs(body.rule_name, exc.record) from exc


async def _assign(
    request: Request, body: AssignIn, caller: str, owners: set[str | None] | None
) -> AssignOut:
    """Write one change of :func:`assign_alert` and its audit record."""
    async with request.app.state.db_sessionmaker() as db:
        if body.unassign:
            before = await assign_svc.clear_assignment(db, body.rule_name, owners=owners)
            previous = before["owner"] if before else None
            await _audit_assignment(
                request,
                rule_name=body.rule_name,
                action="unassign",
                owner=None,
                state=None,
                previous_owner=previous,
            )
            return AssignOut(
                rule_name=body.rule_name, owner=None, state=None, previousOwner=previous
            )

        # State-only transition on an existing assignment (owner unchanged).
        if body.state is not None:
            try:
                applied = await assign_svc.set_state(
                    db, body.rule_name, body.state, caller, owners=owners
                )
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
            rec = record.get(body.rule_name)
            owner_now = rec["owner"] if rec else None
            await _audit_assignment(
                request,
                rule_name=body.rule_name,
                action="state",
                owner=owner_now,
                state=body.state,
            )
            return AssignOut(
                rule_name=body.rule_name,
                owner=owner_now,
                state=body.state,
                stateBy=rec["state_by"] if rec else None,
                ownedAt=_iso_z(rec["assigned_at"]) if rec else None,
            )

        # Plain assign: caller becomes owner, state resets to "owned".
        before = await assign_svc.set_assignment(db, body.rule_name, caller, owners=owners)
        rec = (await assign_svc.assignments_for_rules(db, [body.rule_name])).get(body.rule_name)
    previous = before["owner"] if before else None
    await _audit_assignment(
        request,
        rule_name=body.rule_name,
        action="assign",
        owner=caller,
        state="owned",
        previous_owner=previous,
    )
    return AssignOut(
        rule_name=body.rule_name,
        owner=caller,
        state="owned",
        ownedAt=_iso_z(rec["assigned_at"]) if rec else None,
        previousOwner=previous,
        previousState=before["state"] if before else None,
        previousStateBy=before["state_by"] if before else None,
        previousOwnedAt=_iso_z(before["assigned_at"]) if before else None,
    )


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
    # What soc-ai knows of a create or an attach that got no answer: the case
    # number or the title of the case, and the next step
    # (soc_ai.webui.no_answer.claim_note). The row of a lost attach said that
    # Security Onion has not confirmed a case, and the claim held its number
    # (panel of 1.6.2, F10). None for any other claim.
    note: str | None = None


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

    The same rule (:func:`esc_svc.stranded_where`), the oldest first, at most
    the cap, and the count over the whole matching set.
    """
    from sqlalchemy import func, select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import AlertEscalation  # noqa: PLC0415 - lazy

    where = [esc_svc.stranded_where(now)]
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
                note=claim_note(esc_svc.open_claim_of(row, now=now), ledger=True),
            )
        )
    return StrandedClaimsOut(
        claims=claims,
        total=total,
        settling_minutes=int(esc_svc.SETTLING.total_seconds() // 60),
    )
