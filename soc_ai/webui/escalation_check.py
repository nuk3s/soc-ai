"""Check Security Onion now for one stranded escalation claim (R5-I5).

The escalation ledger claims an alert before soc-ai opens its case. A claim
with no case id is an escalate whose outcome nobody knows. Only the group
escalate compared such a claim with the grid, and only for alerts still in
its group, so a claim whose alert left the queue never settled. The Status
page listed it and could do nothing about it.

:func:`check_claim` asks Security Onion about one claim and applies the rule
the group escalate already applies in ``_reserve``
(:mod:`soc_ai.api.webui.routes_alert_actions`):

* a case link on the grid settles the claim with that case
  (:func:`soc_ai.store.escalations.record_case`);
* a complete read with no link releases the claim
  (:func:`soc_ai.store.escalations.release_settled`), so the alert can be
  escalated again. The release names the row that the check read, so a
  claim that a press took over during the check stays;
* a read that fails, or a read that is not complete, changes nothing.

A claim inside the settling window can belong to an escalate still in flight,
and a release would let a second press open a second case, so neither this
check nor ``_reserve`` releases it (cloud review 3, Q6). A claim whose create
got no answer has no case link, because no attach went out. This check looks
for its case by the title, or by the case number when only the attach got no
answer. ``_reserve`` does the same, and a found case keeps the claim open
(:func:`soc_ai.webui.no_answer.lost_cases`). The look runs at once, also
inside the settling window. One more case keeps the claim open
where ``_reserve`` would release it, because this check runs with no escalate
of its own behind it. An alert that Security Onion marks escalated is on a case
that the link read does not show.

The check writes nothing to Security Onion. It reads the case index and the
alert, and it writes only to soc-ai's own ledger.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from soc_ai.config import Settings
from soc_ai.so_client import id_lookup
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.so_client.fields import get_dotted
from soc_ai.store import escalations as esc_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.webui.case_links import case_ids_for_alerts
from soc_ai.webui.no_answer import lost_cases, title_match_order

_LOGGER = logging.getLogger(__name__)

_STATE_ATTR = "_escalation_checks_running"

# The results. ``case_found`` and ``no_case`` change the ledger.
RESULT_CASE_FOUND = "case_found"
RESULT_NO_CASE = "no_case"
RESULT_WAITING = "waiting"
RESULT_ALREADY_SETTLED = "already_settled"


class ClaimNotFoundError(LookupError):
    """The ledger holds no claim for the alert."""


@dataclass(frozen=True)
class ClaimCheck:
    """The outcome of one check, with the sentence the console shows."""

    alert_id: str
    result: str
    settled: bool
    message: str
    case_id: str | None = None


def checks_running(state: Any) -> set[str]:
    """The alert ids with a check in flight, on *app.state*.

    The route refuses a second check of the same claim while one runs. A
    double press must not send two reads, and two settles of one claim must
    not race.
    """
    if not hasattr(state, _STATE_ATTR):
        setattr(state, _STATE_ATTR, set())
    return getattr(state, _STATE_ATTR)  # type: ignore[no-any-return]


async def _alert_marked_escalated(
    elastic: ElasticClient, settings: Settings, alert_id: str, *, at: datetime | None = None
) -> bool:
    """Whether the alert document carries ``event.escalated``.

    False when the alert is no longer on the grid. That alert cannot be on a
    case the link read misses, and it is the claim this check exists for.

    ``at`` is the event time that the store holds for the alert. The lookup
    searches a window around it (:mod:`soc_ai.so_client.id_lookup`).
    """
    lookup = await id_lookup.find_ids(
        elastic,
        settings.events_index_pattern,
        [alert_id],
        times=at,
        source=["event.escalated"],
    )
    if not lookup.hits:
        return False
    return bool(get_dotted(lookup.hits[0].get("_source") or {}, "event.escalated"))


async def check_claim(
    db_sessionmaker: Any,
    elastic: ElasticClient,
    settings: Settings,
    alert_id: str,
    *,
    now: datetime | None = None,
) -> ClaimCheck:
    """Compare one claim with Security Onion, and settle it on evidence.

    Raises :class:`ClaimNotFoundError` when the ledger holds no claim for the
    alert. A grid failure propagates (``TransportError``, ``ApiError``,
    ``TimeoutError``) before the ledger changes, so the caller answers 503
    and the claim stays open. ``GridPartialResultsError`` is a
    ``TransportError``: an incomplete read is never "no case".
    """
    async with db_sessionmaker() as db:
        claim = await esc_svc.get_claim(db, alert_id)
    if claim is None:
        raise ClaimNotFoundError(alert_id)
    if claim.case_id:
        return ClaimCheck(
            alert_id=alert_id,
            result=RESULT_ALREADY_SETTLED,
            settled=True,
            case_id=claim.case_id,
            message=f"The claim already has case {claim.case_id} from Security Onion.",
        )

    links = await case_ids_for_alerts(elastic, settings, [alert_id])
    case_id = links.get(alert_id)
    if case_id:
        async with db_sessionmaker() as db:
            await esc_svc.record_case(db, alert_id, case_id, found=True)
        return ClaimCheck(
            alert_id=alert_id,
            result=RESULT_CASE_FOUND,
            settled=True,
            case_id=case_id,
            message=f"soc-ai found case {case_id} for alert {alert_id}. The claim is settled.",
        )

    current = (now or datetime.now(UTC)).replace(tzinfo=None)
    held = esc_svc.open_claim_of(claim, now=current)

    def waiting(why: str) -> ClaimCheck:
        return ClaimCheck(
            alert_id=alert_id,
            result=RESULT_WAITING,
            settled=False,
            message=f"The claim stays open. {why}",
        )

    if held.no_answer:
        # The Status page lists such a claim at once, so the look for its case
        # does not wait for the settling window. Only the release waits. A
        # press that still works on its create gets no look: its case can
        # exist with no link for a moment.
        try:
            lost = await lost_cases(db_sessionmaker, elastic, settings, {alert_id: held})
        except ValueError:
            _LOGGER.warning("escalation check: a case is not readable", exc_info=True)
            return waiting("soc-ai could not read each case in Security Onion.")
        if alert_id in lost:
            found = lost[alert_id].case_id
            named = (
                f"case {found} open"
                if claim.no_answer_case_id
                else f'case {found} with the title "{claim.no_answer_title}"'
            )
            order = (
                title_match_order(found)
                if lost[alert_id].by_title
                else "Attach the alert to the case, or close the case. Then check again."
            )
            return waiting(
                f"Security Onion has {named}, and the case does not hold the alert. {order}"
            )

    if held.claimed_at is None or current - held.claimed_at < esc_svc.SETTLING:
        minutes = int(esc_svc.SETTLING.total_seconds() // 60)
        return waiting(f"The escalation is less than {minutes} minutes old.")
    known = await inv_svc.lookup_times(db_sessionmaker, [alert_id])
    if await _alert_marked_escalated(elastic, settings, alert_id, at=known.get(alert_id)):
        return waiting("Security Onion marks the alert as escalated and shows no case link.")

    # The claim was read before the grid reads. A press can take it over in
    # that time, so the delete names the row that was read and repeats the
    # age test (cloud review 3, Q6).
    async with db_sessionmaker() as db:
        released = await esc_svc.release_settled(db, claim.id, now=current)
    if not released:
        return waiting("An escalate of the alert took the claim during the check.")
    _LOGGER.info("escalation check released the claim on alert %s: no case link", alert_id)
    return ClaimCheck(
        alert_id=alert_id,
        result=RESULT_NO_CASE,
        settled=True,
        message="soc-ai released the claim. Security Onion has no case for the alert.",
    )
