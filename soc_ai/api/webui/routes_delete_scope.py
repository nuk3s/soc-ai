"""``GET /investigations/{id}/delete-scope``: what the confirm of a delete names.

A delete removes the verdict and the name of the person who set it, and the
case in Security Onion stays. The confirm states the three facts before the
press (panel of 1.6.2, F6). The read is of the store only, so the confirm
answers with the grid down. The page itself cannot answer: an override
replaces the actions of the investigation, and the card that named the case
goes with them.
"""

from __future__ import annotations

from fastapi import Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import router
from soc_ai.store import escalations as esc_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Investigation, InvestigationEvent


class DeleteScopeOut(BaseModel):
    """The verdict that a delete removes, and the cases that stay.

    ``verdict`` is null when the investigation reached none, or ended with a
    pipeline error. ``setBy`` is the person who set the verdict, and null for
    a verdict of soc-ai. ``cases`` holds the ids of the Security Onion cases
    that soc-ai has on record for the investigation and for its alert.
    """

    verdict: str | None = None
    setBy: str | None = None
    cases: list[str] = Field(default_factory=list)


@router.get("/investigations/{inv_id}/delete-scope", response_model=DeleteScopeOut)
async def delete_scope(request: Request, inv_id: str) -> DeleteScopeOut:
    """The facts for the confirm of ``DELETE /investigations/{id}``. It writes nothing.

    An unknown id gives 404 ``not_found``.
    """
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise api_error(404, "not_found", "investigation not found")
        receipts = await db.scalars(
            select(InvestigationEvent)
            .where(
                InvestigationEvent.investigation_id == inv.id,
                InvestigationEvent.kind == "action_executed",
            )
            .order_by(InvestigationEvent.sequence)
        )
        cases: dict[str, None] = {}
        for event in receipts.all():
            payload = event.payload or {}
            case = payload.get("case_id")
            if payload.get("success") and payload.get("tool_name") == "escalate_to_case" and case:
                cases[str(case)] = None
        # The ledger holds the case of a group escalate, which leaves no
        # receipt on the investigation. The alert of a hunt subject is only a
        # cited document, so its case is not the case of the investigation.
        if inv.alert_es_id and inv.kind != "hunt":
            ledger = await esc_svc.cases_for_alerts(db, [inv.alert_es_id])
            cases.update({case: None for case in ledger.values() if case})
        resolution = inv_svc.analyst_resolution(inv)
        return DeleteScopeOut(
            verdict=None if inv.is_fallback else inv.verdict,
            setBy=(str(resolution.get("resolved_by") or "") or None) if resolution else None,
            cases=list(cases),
        )
