"""What people did on the investigations of a campaign (panel of 1.6.2, F6).

The change log of a campaign names the analyst who decided on the campaign.
An override of the verdict of one investigation, an acknowledge, an escalate
and a comment from an investigation page left no line there. This module
reads them from the store of the investigations.

They are no :class:`~soc_ai.store.models.CampaignChange`. The wait time, the
reopen and the marks of the hunts read the changes, so the acts of a person
on one investigation stay in a list of their own.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.campaigns.facts import chunked
from soc_ai.store import escalations as esc_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation, InvestigationEvent

ACTION_VERDICT = "verdict"
ACTION_ACKNOWLEDGED = "acknowledged"
ACTION_ESCALATED = "escalated"
ACTION_COMMENTED = "commented"

# The write tools of the ``action_executed`` receipts, and the words of the
# ``analyst_settled`` record of the card "No automatic action"
# (``action_rules.SETTLED_EVENT``).
_EXECUTED = {
    "ack_alert": ACTION_ACKNOWLEDGED,
    "escalate_to_case": ACTION_ESCALATED,
    "add_case_comment": ACTION_COMMENTED,
}
_SETTLED = {"ack": ACTION_ACKNOWLEDGED, "escalate": ACTION_ESCALATED}
_KIND_EXECUTED = "action_executed"
_KIND_SETTLED = "analyst_settled"
# The notes of a press that found its work done, and wrote nothing.
_ALREADY = frozenset({"already_acknowledged", "already_escalated"})

# The keys of a receipt that covers more than the alert of the investigation.
_MANY = ("group", "rest", "rule_decision")
# The note of an acknowledge whose write got no answer and that a read after
# it found acknowledged. The execute route writes it into the receipt.
SETTLED_BY_READ = (
    "Security Onion did not answer the write. A read after it found the alert acknowledged."
)

# The most acts that one campaign lists, as the change log.
MAX_ACTIONS = 50


@dataclass(frozen=True)
class MemberAction:
    """One act of one person on one investigation. ``at`` is aware UTC.

    ``verdict`` is the verdict that an act ``verdict`` set. ``case_id`` is the
    case of an escalate or a comment, when soc-ai has it on record. On an act
    ``verdict`` it is the case that holds the alert of the investigation, so
    a reader can tell a verdict on an alert of a case from a verdict on a
    related investigation (dogfood of 1.6.2, CI-20).
    ``already`` is true for a press that found the alert acknowledged or on a
    case. It is None when the record cannot tell whether the press wrote the
    alert of the investigation.
    """

    run_id: str
    action: str
    at: datetime
    by: str | None = None
    verdict: str | None = None
    case_id: str | None = None
    already: bool | None = False


def _text(value: Any) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _time(value: Any) -> datetime | None:
    """A stored ISO time as aware UTC. The store writes some with no zone, in UTC."""
    text = _text(value)
    if text is None:
        return None
    try:
        at = datetime.fromisoformat(text)
    except ValueError:
        return None
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


def verdicts_of(inv: Investigation) -> list[MemberAction]:
    """Each verdict that a person set on ``inv``, the oldest first.

    A resolution holds the verdict that it replaced, so the verdict that it
    set is the ``original_verdict`` of the next one, and the last one set the
    verdict of the investigation.
    """
    report = inv.report if isinstance(inv.report, dict) else {}
    chain = [
        r
        for r in [*(report.get("resolution_history") or []), report.get("resolution")]
        if isinstance(r, Mapping)
    ]
    out: list[MemberAction] = []
    for n, resolution in enumerate(chain):
        at = _time(resolution.get("resolved_at"))
        if at is None or resolution.get("resolved_via") not in inv_svc.ANALYST_RESOLUTIONS:
            continue
        verdict = chain[n + 1].get("original_verdict") if n + 1 < len(chain) else inv.verdict
        out.append(
            MemberAction(
                run_id=str(inv.id),
                action=ACTION_VERDICT,
                at=at,
                by=_text(resolution.get("resolved_by")),
                verdict=_text(verdict),
            )
        )
    return out


def _already(event: InvestigationEvent, payload: Mapping[str, Any]) -> bool | None:
    """Whether a press found its work done. None: the record cannot tell.

    A press on an alert states in ``alert`` what it did to the alert of the
    investigation: "written", "already", or None. A record of an earlier
    release has no such key. It then claims a write only when it covers that
    one alert and the write got its answer: the receipt of a group, of a
    decision on a rule, and the ``analyst_settled`` record name no alert.
    """
    if "alert" in payload:
        state = payload["alert"]
        return {"written": False, "already": True}.get(state) if isinstance(state, str) else None
    if payload.get("note") in _ALREADY:
        return True
    unstated = (
        event.kind == _KIND_SETTLED
        or any(payload.get(key) for key in _MANY)
        or SETTLED_BY_READ in str(payload.get("detail") or "")
    )
    return None if unstated else False


def _of_event(event: InvestigationEvent) -> MemberAction | None:
    payload = event.payload if isinstance(event.payload, dict) else {}
    if event.kind == _KIND_EXECUTED:
        action = _EXECUTED.get(str(payload.get("tool_name"))) if payload.get("success") else None
    else:
        action = _SETTLED.get(str(payload.get("action")))
    at = _time(payload.get("at"))
    if action is None or at is None:
        return None
    return MemberAction(
        run_id=str(event.investigation_id),
        action=action,
        at=at,
        by=_text(payload.get("by")),
        case_id=_text(payload.get("case_id")) if action != ACTION_ACKNOWLEDGED else None,
        already=_already(event, payload),
    )


async def _with_cases(
    db: AsyncSession,
    acts: Sequence[MemberAction],
    alert_of: Mapping[str, str],
    *,
    replaced: Set[str] = frozenset(),
) -> list[MemberAction]:
    """The acts, each escalate and each verdict with no case with the case of the ledger.

    The record of a press on the group holds only a case that the press opened
    for the alert of the investigation. ``alert_of`` maps an investigation to
    its alert. A verdict on an investigation in ``replaced`` names no case: a
    newer investigation of the same alert holds the verdict that counts.
    """

    def reads(a: MemberAction) -> bool:
        if a.case_id is not None or a.run_id not in alert_of:
            return False
        if a.action == ACTION_VERDICT:
            return a.run_id not in replaced
        return a.action == ACTION_ESCALATED

    alerts = {alert_of[a.run_id] for a in acts if reads(a)}
    cases = await esc_svc.cases_for_alerts(db, sorted(alerts))
    return [replace(a, case_id=cases.get(alert_of[a.run_id])) if reads(a) else a for a in acts]


async def actions_of(
    db: AsyncSession, run_ids: Sequence[str], *, limit: int = MAX_ACTIONS
) -> list[MemberAction]:
    """The acts of people on these investigations, the newest first, at most ``limit``."""
    out: list[MemberAction] = []
    alert_of: dict[str, str] = {}
    replaced: set[str] = set()
    for part in chunked(sorted(set(run_ids))):
        runs = await db.scalars(select(Investigation).where(Investigation.id.in_(part)))
        for inv in runs.all():
            out.extend(verdicts_of(inv))
            # The alert of a hunt subject is only a cited document, so its
            # case is not the case of the investigation.
            if inv.alert_es_id and inv.kind != "hunt":
                alert_of[str(inv.id)] = inv.alert_es_id
        older = await db.scalars(
            select(Investigation.id).where(
                Investigation.id.in_(part), inv_svc.superseded_sql(by_complete=True)
            )
        )
        replaced.update(str(run_id) for run_id in older.all())
        events = await db.scalars(
            select(InvestigationEvent).where(
                InvestigationEvent.investigation_id.in_(part),
                InvestigationEvent.kind.in_((_KIND_EXECUTED, _KIND_SETTLED)),
            )
        )
        out.extend(act for event in events.all() if (act := _of_event(event)) is not None)
    out.sort(key=lambda a: (a.at, a.run_id, a.action), reverse=True)
    return await _with_cases(db, out[:limit], alert_of, replaced=replaced)
