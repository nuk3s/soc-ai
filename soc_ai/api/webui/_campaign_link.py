"""The campaign of an investigation, as the API states it on the other pages.

The Investigations list, the investigation page, the Alerts groups and the
findings of a hunt each carry ``campaign``: a :class:`CampaignLinkOut`, or
null when the investigation is in no active campaign. The rows come from
:func:`soc_ai.campaigns.service.links_of`, one read for a page.

The model lives in this leaf module, and ``routes_campaigns`` exports it:
the timeline module and the route modules import it with no import cycle.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pydantic import BaseModel, Field

from soc_ai.api.webui._shared import _iso_utc
from soc_ai.secret_scrub import scrub_secrets

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping

    from soc_ai.campaigns.service import BeyondMachine, BeyondReason, CampaignLink, HostCampaign


class CampaignLinkOut(BaseModel):
    """The campaign that an investigation is in.

    ``status`` is ``open`` or ``ended``. ``stage`` is the stage that the
    campaign reached: ``reconnaissance``, ``attempt``, ``access``, ``action``
    or ``movement``, or null. ``differs`` is true when the investigation is
    on a session of the campaign and its verdict is no true positive.
    ``decision`` is the decision of the analyst on the campaign: ``closed``,
    ``authorized``, ``case``, or null while the campaign waits. ``state`` is
    the one state that the console shows: the decision when one is in
    force, else the status (:func:`soc_ai.campaigns.service.api_state`).
    ``beyondAuthorization`` is true for an investigation of an authorized
    campaign that the authorization does not cover, with a verdict that does
    not differ. ``investigationStage`` is the stage that the investigation
    proves, one of the values of ``stage``. It is null when the investigation
    proves none, and for the campaign of a lead or a hunt.
    """

    id: int
    title: str
    status: str
    stage: str | None = None
    differs: bool = False
    decision: str | None = None
    state: str = ""
    # True for an investigation of an authorized campaign that the
    # authorization does not cover. The action rule reads it, so the card
    # and the count agree: no campaign holds such an investigation. It is no
    # field of the answer.
    beyond: bool = Field(default=False, exclude=True)
    # The same fact for the chip of a row, with a verdict that does not
    # differ: the rule of Needs you. The rows of Alerts and Investigations
    # read "Campaign 2 · Authorized" for an investigation that Needs you, the
    # bell and the campaign page called beyond the authorization (final
    # review F6).
    beyondAuthorization: bool = False
    # True while such an investigation waits on the analyst, the rule of the
    # campaign page. The chip took the coverage as a wait, and it said "It
    # waits on a decision." after the analyst escalated the investigation.
    beyondWaits: bool = False
    # The impact chip reads it. With the stage of the campaign, a scan in a
    # campaign at Access read "Attack succeeded" (CI2-11).
    investigationStage: str | None = None


class HostCampaignOut(CampaignLinkOut):
    """One active campaign of the machine of a host page.

    ``role`` is ``actor``, ``target`` or ``both``. ``differs`` is true when
    each investigation of the campaign that names the machine has a verdict
    that differs. ``firstEvent`` and ``lastEvent`` are the period of the
    campaign. ``alerts`` counts the alert events of the last grid read, and
    is null before the first read.
    """

    role: str
    firstEvent: str
    lastEvent: str
    # A campaign of a machine names no one investigation, so no chip of a row
    # reads these facts. They are no fields of the answer.
    beyondAuthorization: bool = Field(default=False, exclude=True)
    beyondWaits: bool = Field(default=False, exclude=True)
    investigationStage: str | None = Field(default=None, exclude=True)
    alerts: int | None = None
    # The time of the grid read of ``alerts``, and true when the content of
    # the campaign changed after it: the page then states the time (SD5).
    alertsReadAt: str | None = None
    alertsBehind: bool = False
    # The later of ``lastEvent`` and the last alert event of a confirmed rule
    # of the stored grid read: the end of the span that the page states.
    lastActivity: str | None = None
    # The part of ``alerts`` between the parties of the campaign, the count of
    # the list row (walk 3, objects-x4). Null before the first read.
    partyAlerts: int | None = None


def host_campaign_out(row: HostCampaign) -> HostCampaignOut:
    """The API form of one campaign of a machine."""
    return HostCampaignOut(
        id=row.id,
        title=row.title,
        status=row.status,
        stage=row.stage,
        differs=row.differs,
        decision=row.decision,
        state=row.state,
        role=row.role,
        firstEvent=_iso_utc(row.first_event),
        lastEvent=_iso_utc(row.last_event),
        alerts=row.alerts,
        alertsReadAt=_iso_utc(row.alerts_at) if row.alerts_at is not None else None,
        alertsBehind=row.alerts_behind,
        lastActivity=_iso_utc(row.last_activity),
        partyAlerts=row.party_alerts,
    )


def link_out(link: CampaignLink | None, *, waits: bool = False) -> CampaignLinkOut | None:
    """The API form of one link, or None.

    ``waits`` is true when the investigation of the link waits on the analyst
    (:func:`soc_ai.api.webui.routes_meta.beyond_waiting`).
    """
    if link is None:
        return None
    return CampaignLinkOut(
        id=link.id,
        title=link.title,
        status=link.status,
        stage=link.stage,
        differs=link.differs,
        decision=link.decision,
        state=link.state,
        beyond=link.beyond,
        beyondAuthorization=link.beyond and not link.differs,
        beyondWaits=waits and link.beyond and not link.differs,
        investigationStage=link.investigation_stage,
    )


def link_for(
    links: Mapping[str, CampaignLink],
    run_id: str | None,
    waiting: Collection[str] = (),
) -> CampaignLinkOut | None:
    """The API form of the link of one investigation id, or None.

    ``waiting`` holds the investigations beyond an authorization that wait.
    """
    return link_out(links.get(run_id), waits=run_id in waiting) if run_id else None


class BeyondMachineOut(BaseModel):
    """The machine behind the reason of an investigation beyond the authorization.

    ``place`` is where soc-ai read ``found``: ``source`` or ``target`` for an
    end of the investigation, ``finding`` for a host of the finding and
    ``report`` for the text of the report. ``found`` is the address or the
    name as read. ``key``, ``name`` and ``address`` state the one machine of
    the Hosts data that carries it today. Each is null when soc-ai does not
    know it. ``carriers`` counts the machines that carry ``found``: 0 for
    none, and above 1 for a name that more than one machine has.
    """

    place: str
    found: str
    key: str | None = None
    name: str | None = None
    address: str | None = None
    carriers: int = 0


def beyond_machine_out(machine: BeyondMachine | None) -> BeyondMachineOut | None:
    """The API form of the machine behind a reason, or None."""
    if machine is None:
        return None
    return BeyondMachineOut(
        place=machine.place,
        found=scrub_secrets(machine.found)[:255],
        key=machine.key,
        name=scrub_secrets(machine.name) if machine.name else None,
        address=machine.address,
        carriers=machine.carriers,
    )


class InvestigationCampaignOut(CampaignLinkOut):
    """The campaign of the investigation page, with the time of its decision.

    ``decidedAt`` is when the analyst made the decision in force, ISO-8601
    UTC, or null, and ``decidedBy`` is that person, or null. The card and the
    step strip state both: "{name} closed the campaign on {date}. No action
    waits." (round "decide once" part 2, OW4, and P-09).

    ``beyondAuthorization`` is true when the campaign page lists the
    investigation as activity beyond the authorization. ``beyondWhy`` is
    then the reason: ``source``, ``target``, ``machine`` or ``expired``.
    ``beyondMachine`` is the machine behind the reason, or null when the
    reason names none. The three fields are display text. The action rule
    reads ``beyond``, which stays no field of the answer.
    """

    decidedAt: str | None = None
    decidedBy: str | None = None
    beyondAuthorization: bool = False
    beyondWhy: str | None = None
    beyondMachine: BeyondMachineOut | None = None


def investigation_link_for(
    links: Mapping[str, CampaignLink],
    run_id: str | None,
    reason: BeyondReason | None = None,
    waiting: Collection[str] = (),
) -> InvestigationCampaignOut | None:
    """:func:`link_for` for the investigation page, with the decision and the reason.

    ``reason`` is the answer of
    :func:`soc_ai.campaigns.service.beyond_reason`. With None the page states
    no investigation beyond the authorization.
    """
    link = links.get(run_id) if run_id else None
    base = link_for(links, run_id, waiting)
    if link is None or base is None:
        return None
    fields = base.model_dump()
    # The page states the answer of the campaign page, from the reason.
    fields.pop("beyondAuthorization", None)
    return InvestigationCampaignOut(
        **fields,
        beyond=base.beyond,
        decidedAt=_iso_utc(link.decided_at) if link.decided_at is not None else None,
        decidedBy=link.decided_by,
        beyondAuthorization=reason is not None,
        beyondWhy=reason.why if reason is not None else None,
        beyondMachine=beyond_machine_out(reason.machine) if reason is not None else None,
    )


__all__ = [
    "BeyondMachineOut",
    "CampaignLinkOut",
    "HostCampaignOut",
    "InvestigationCampaignOut",
    "beyond_machine_out",
    "host_campaign_out",
    "investigation_link_for",
    "link_for",
    "link_out",
]
