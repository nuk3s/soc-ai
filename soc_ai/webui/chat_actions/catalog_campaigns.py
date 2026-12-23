"""The chat actions of the campaigns.

The routes of ``routes_campaigns`` and ``routes_campaign_case``. A close
from the chat never acknowledges: it sends ``acknowledge=false``, and the
acknowledge of the open alerts of a campaign is its own action with the
stakes ``grid_write``. An investigation that the operator takes out of a
campaign or joins to it is a target ``<campaign id>#<investigation id>``.

A campaign has no chat of its own, so a campaign action applies in the
general chat only, and it needs the id of the campaign in the request.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from soc_ai.webui.chat_actions.catalog_common import (
    Params,
    Text,
    act,
    echo_target,
    id_field,
    join_id,
    listed,
    needs_window,
    needs_words,
    per_target,
    split_id,
    text_field,
    titled,
    value_field,
    view_target,
    wire_time,
    words_of,
)
from soc_ai.webui.chat_actions.registry import FrozenAction

CloseReason = Literal["handled_outside", "accepted_risk", "test_over", "false_positive"]
CLOSE_WORDS: dict[str, tuple[str, ...]] = {
    "handled_outside": ("handled outside", "handled elsewhere", "outside soc-ai"),
    "accepted_risk": ("accepted risk", "accept the risk", "risk accepted", "accepted the risk"),
    "test_over": ("test over", "test is over", "test ended", "test has ended"),
    "false_positive": ("false positive", "fp"),
}
# The most campaigns that one card takes for a route of one campaign.
EACH_MAX = 10
# The press of a close from the chat never acknowledges. The coverage ratchet
# reads this pin: the route reaches the write to Security Onion only with
# ``acknowledge`` true.
CLOSE_ACKNOWLEDGE = False

_NO_SO = "Writes nothing to Security Onion."


class CampaignIds(Params):
    """The campaigns of the card. With none, the campaign of the chat."""

    campaign_ids: list[int] = id_field(default_factory=list, max_length=EACH_MAX)


class CloseParams(Params):
    """The campaigns to close and the reason of the close."""

    campaign_ids: list[int] = id_field(default_factory=list, max_length=EACH_MAX)
    reason: CloseReason = Field(json_schema_extra={"grounding": "enum"})


class RevokeParams(Params):
    """The campaign whose authorization ends, and the reason that the operator typed.

    The route needs a reason.
    """

    campaign_ids: list[int] = id_field(default_factory=list, max_length=1)
    reason: str = text_field(max_length=512)


class AuthorizeParams(Params):
    """The authorization of one campaign: its end, its label and the machines that it lists.

    The route needs a label.
    """

    campaign_ids: list[int] = id_field(default_factory=list, max_length=1)
    until: datetime | None = None
    label: str = text_field(max_length=200)
    machines: list[Text] = value_field(default_factory=list, max_length=200)


class MemberParams(Params):
    """One investigation of one campaign."""

    campaign_id: int = id_field(ge=1)
    investigation_id: str = id_field(min_length=1, max_length=32)


class MemberReasonParams(MemberParams):
    """One investigation of one campaign, and the reason that the operator typed.

    The route of an exclusion and of an inclusion needs a reason.
    """

    reason: str = text_field(max_length=2000)


def _campaign_ids(params: BaseModel) -> list[str]:
    return listed(getattr(params, "campaign_ids", None))


def _member_ids(ctx: Any, params: BaseModel) -> list[str]:
    campaign = getattr(params, "campaign_id", None)
    run = str(getattr(params, "investigation_id", "") or "")
    return [join_id(campaign, run)] if campaign and run else []


def _member_title(params: BaseModel, target: str) -> str:
    campaign, run = split_id(target, 2)
    reason = getattr(params, "reason", None)
    return titled(
        f"Investigation {run} of campaign {campaign}", f"reason {reason}" if reason else ""
    )


def _member_body(frozen: FrozenAction, target: str) -> dict[str, Any]:
    return {"runId": split_id(target, 2)[1], "reason": getattr(frozen.params, "reason", "")}


def _close_title(record: Mapping[str, Any], params: BaseModel) -> str:
    return titled(
        str(record.get("title") or ""), f"reason {words_of(getattr(params, 'reason', ''))}"
    )


def _authorize_title(record: Mapping[str, Any], params: BaseModel) -> str:
    machines = list(getattr(params, "machines", []))
    return titled(
        str(record.get("title") or ""),
        f"label {getattr(params, 'label', '')}",
        f"machines {words_of(machines)}" if machines else "",
    )


def _revoke_title(record: Mapping[str, Any], params: BaseModel) -> str:
    return titled(str(record.get("title") or ""), f"reason {getattr(params, 'reason', '')}")


def _close_body(frozen: FrozenAction, target: str) -> dict[str, Any]:
    return {
        "reason": getattr(frozen.params, "reason", None),
        "note": "",
        "acknowledge": CLOSE_ACKNOWLEDGE,
    }


def _authorize_body(frozen: FrozenAction, target: str) -> dict[str, Any]:
    params = frozen.params
    return {
        "label": getattr(params, "label", ""),
        "note": "",
        "expiresAt": wire_time(getattr(params, "until", None)),
        "machineKeys": list(getattr(params, "machines", [])),
    }


_ONE = view_target("campaign", "campaigns", max_targets=1)
_EACH = view_target("campaign", "campaigns", max_targets=EACH_MAX)
_MEMBER = echo_target("campaign", _member_ids, _member_title)
_TAKE_OUT = ("exclude", "take out", "leave out", "drop")

act(
    "campaign.close",
    "POST",
    "/api/v1/campaigns/{campaign_id}/close",
    label="Close {items}",
    note=f"Closes the campaign with the reason. The alerts stay open. {_NO_SO}",
    params=CloseParams,
    target=view_target("campaign", "campaigns", max_targets=EACH_MAX, title_of=_close_title),
    build=per_target("POST", "/api/v1/campaigns/{0}/close", body=_close_body, ids_of=_campaign_ids),
    undo="campaign.reopen",
    verbs=("close",),
    enum_words=CLOSE_WORDS,
)
act(
    "campaign.acknowledge",
    "POST",
    "/api/v1/campaigns/{campaign_id}/acknowledge",
    label="Acknowledge the open alerts of {items}",
    note="This writes the acknowledge to Security Onion for each open alert. No undo exists.",
    params=CampaignIds,
    target=_EACH,
    build=per_target("POST", "/api/v1/campaigns/{0}/acknowledge", ids_of=_campaign_ids),
    stakes="grid_write",
    verbs=("acknowledge",),
)
act(
    "campaign.reopen",
    "POST",
    "/api/v1/campaigns/{campaign_id}/reopen",
    label="Reopen {items}",
    note=f"The decided campaign is open again. {_NO_SO}",
    params=CampaignIds,
    target=_EACH,
    build=per_target(
        "POST", "/api/v1/campaigns/{0}/reopen", body=lambda f, t: {"note": ""}, ids_of=_campaign_ids
    ),
    verbs=("reopen", "open again"),
)
act(
    "campaign.authorize",
    "POST",
    "/api/v1/campaigns/{campaign_id}/authorize",
    label="Authorize the activity of {items}",
    note=(
        "Records the activity of the campaign as authorized until the end of the window. "
        "Later alerts of it get no investigation until then."
    ),
    params=AuthorizeParams,
    target=view_target("campaign", "campaigns", title_of=_authorize_title),
    build=per_target(
        "POST", "/api/v1/campaigns/{0}/authorize", body=_authorize_body, ids_of=_campaign_ids
    ),
    role="admin",
    verbs=("authorize",),
    request_check=needs_window(end=True),
)
act(
    "campaign.revoke_authorization",
    "POST",
    "/api/v1/campaigns/{campaign_id}/revoke-authorization",
    label="Revoke the authorization of {items}",
    note=f"Ends the authorization. Later alerts of the campaign get investigations again. {_NO_SO}",
    params=RevokeParams,
    target=view_target("campaign", "campaigns", title_of=_revoke_title),
    build=per_target(
        "POST",
        "/api/v1/campaigns/{0}/revoke-authorization",
        body=lambda f, t: {"reason": getattr(f.params, "reason", "")},
        ids_of=_campaign_ids,
    ),
    verbs=("revoke",),
    request_check=needs_words("authorization", "authorized", "authorised"),
)
act(
    "campaign.exclude",
    "POST",
    "/api/v1/campaigns/{campaign_id}/exclude",
    label="Take the investigation out of the campaign",
    note=f"The campaign no longer holds the investigation. {_NO_SO}",
    params=MemberReasonParams,
    target=_MEMBER,
    build=per_target("POST", "/api/v1/campaigns/{0}/exclude", body=_member_body),
    undo="campaign.undo_member",
    verbs=_TAKE_OUT,
)
act(
    "campaign.include",
    "POST",
    "/api/v1/campaigns/{campaign_id}/include",
    label="Join the investigation to the campaign",
    note=f"The campaign holds the related investigation. {_NO_SO}",
    params=MemberReasonParams,
    target=_MEMBER,
    build=per_target("POST", "/api/v1/campaigns/{0}/include", body=_member_body),
    undo="campaign.undo_member",
    verbs=("include", "join", "add"),
)
act(
    "campaign.undo_member",
    "POST",
    "/api/v1/campaigns/{campaign_id}/overrides/{run_id}/undo",
    label="Undo the change of the investigation in the campaign",
    note=f"Removes the exclusion or the inclusion of the investigation. {_NO_SO}",
    params=MemberParams,
    target=_MEMBER,
    build=per_target("POST", "/api/v1/campaigns/{0}/overrides/{1}/undo"),
    verbs=("undo",),
    request_check=needs_words("campaign"),
)
act(
    "campaign.open_case",
    "POST",
    "/api/v1/campaigns/{campaign_id}/case",
    label="Open a Security Onion case for {items}",
    note="This writes a case to Security Onion. No undo exists.",
    params=CampaignIds,
    target=_ONE,
    build=per_target(
        "POST", "/api/v1/campaigns/{0}/case", body=lambda f, t: {"note": ""}, ids_of=_campaign_ids
    ),
    stakes="grid_write",
    verbs=("open a case", "open the case", "create a case", "escalate"),
)
act(
    "campaign.retry_case",
    "POST",
    "/api/v1/campaigns/{campaign_id}/case/retry",
    label="Clear the case press of {items}",
    note=(
        "Clears the case press whose result soc-ai could not read, so the case button works "
        f"again. {_NO_SO}"
    ),
    params=CampaignIds,
    target=_ONE,
    build=per_target("POST", "/api/v1/campaigns/{0}/case/retry", ids_of=_campaign_ids),
    verbs=("retry", "clear"),
    request_check=needs_words("case"),
)


__all__ = [
    "CLOSE_ACKNOWLEDGE",
    "CLOSE_WORDS",
    "EACH_MAX",
    "AuthorizeParams",
    "CampaignIds",
    "CloseParams",
    "MemberParams",
    "MemberReasonParams",
    "RevokeParams",
]
