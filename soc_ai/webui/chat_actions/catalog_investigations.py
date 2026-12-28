"""The chat actions of the investigations.

The routes of ``routes_actions``, ``routes_investigations`` and
``routes_authorized_activity``, and the start of an investigation
(``POST /api/v1/hunt``). A waiting action of an investigation is a target
``<investigation id>#<index>``: the index is the place of the action in the
report, which the read of the investigation finds by its type.

``POST /api/v1/investigations/{inv_id}/resolve`` is no action: the verdict
card of the chat presses it (``EXCLUDED`` in the registry).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from soc_ai.webui.chat_actions.catalog_common import (
    START_MAX,
    Params,
    ReadFailed,
    Text,
    act,
    all_at_once,
    count_field,
    echo_target,
    get_json,
    id_field,
    join_id,
    listed,
    needs_words,
    per_target,
    sample_row,
    scope_or,
    seg,
    split_id,
    text_field,
    titled,
    value_field,
    view_target,
    words_of,
)
from soc_ai.webui.chat_actions.registry import (
    FrozenAction,
    InnerCall,
    Resolved,
    TargetSpec,
)

Step = Literal["acknowledge", "escalate", "comment"]
# The tag of each type of a waiting action, as GET /investigations/{id} names it.
STEP_TAGS: dict[str, str] = {"acknowledge": "ack", "escalate": "escalate", "comment": "comment"}
STEP_WORDS: dict[str, tuple[str, ...]] = {
    "acknowledge": ("acknowledge", "acknowledgement", "ack action"),
    "escalate": ("escalate", "escalation", "case"),
    "comment": ("comment",),
}
VERDICT_WORDS: dict[str, tuple[str, ...]] = {
    "true_positive": ("true positive", "tp", "malicious"),
    "false_positive": ("false positive", "fp"),
    "needs_more_info": ("needs more info", "more info", "more information"),
}
# The words that ask for the acknowledge of the one alert of an investigation.
ONE_ALERT_WORDS: tuple[str, ...] = (
    "only this alert",
    "only the alert",
    "this alert only",
    "the alert only",
    "one alert",
    "single alert",
)
# The most investigations one card takes for a route of one investigation.
EACH_MAX = 10
# The most ids of the parameters. A card with more ids than its route takes
# answers too_many_targets, which asks the operator for fewer.
IDS_MAX = 50
# The most investigations that one card starts again or asks more of. Each
# start runs the model, and POST /investigations/rehunt starts at most three.
REHUNT_MAX = START_MAX
# The reason of a close with no verdict that the Undo of a put back sends.
# The route needs a reason, and the press of the put back had none.
UNDO_CLOSE_REASON = "Undo of a put back from the chat."

_INV = "investigations"
_NO_SO = "Writes nothing to Security Onion."


class InvestigationIds(Params):
    """The investigations of the card. With none, the investigation of the chat."""

    ids: list[str] = id_field(default_factory=list, max_length=IDS_MAX)


class StepParams(Params):
    """One waiting action of one investigation, by its type."""

    inv_id: str | None = id_field(default=None, max_length=64)
    step: Step = Field(json_schema_extra={"grounding": "enum"})


class ExecuteParams(Params):
    """The investigation whose waiting action the press writes to Security Onion."""

    inv_id: str | None = id_field(default=None, max_length=64)


class CloseParams(Params):
    """The investigations to close with no verdict, and the reason that the operator typed."""

    ids: list[str] = id_field(default_factory=list, max_length=IDS_MAX)
    reason: str = text_field(max_length=2000)


class OverrideParams(Params):
    """The new verdict of one investigation, and the reason that the operator typed."""

    inv_id: str | None = id_field(default=None, max_length=64)
    verdict: Literal["true_positive", "false_positive", "needs_more_info"]
    rationale: str | None = text_field(default=None, max_length=2000)


class StartParams(Params):
    """The alert of a new investigation."""

    alert_id: str = id_field(min_length=1, max_length=512)
    deep: bool = False


class AuthorizeParams(Params):
    """The authorized activity of one true positive: the sources and the rules that it covers."""

    investigation_id: str | None = id_field(default=None, max_length=64)
    label: str = text_field(max_length=120)
    sources: list[Text] = value_field(default_factory=list, min_length=1, max_length=8)
    rule_names: list[Text] = value_field(default_factory=list, min_length=1, max_length=20)
    expires_in_days: int = count_field(default=7, ge=1, le=30)
    apply_to_earlier: bool = False


class RevokeParams(Params):
    """One authorized activity record, and the reason of the revoke."""

    authorization_id: int = id_field(ge=1)
    reason: str = text_field(max_length=512)


# ── the targets ───────────────────────────────────────────────────────────────


def _inv_ids(ctx: Any, params: BaseModel) -> list[str]:
    found = listed(getattr(params, "ids", None) or getattr(params, "inv_id", None))
    return scope_or(ctx, "investigation", found)


def _ids_of(params: BaseModel) -> list[str]:
    return listed(getattr(params, "ids", None) or getattr(params, "inv_id", None))


async def _group_scope(ctx: Any, target: str) -> tuple[int, str] | None:
    """The alerts of the rule group that the acknowledge of a waiting action writes.

    The route ``GET .../actions/{index}/scope`` states the count of the
    group ack, with the plan that the press then writes. Returns the count
    and the sentence of the route, or None when the press writes no group:
    the investigation has no rule, or each alert of the group waits on a
    person. A group that the grid did not count raises, so the proposal
    answers ``resolve_failed``: a card with no count would hide the size of
    a write with no undo.
    """
    inv_id, index = split_id(target, 2)
    status, body = await get_json(
        ctx, f"/api/v1/investigations/{seg(inv_id)}/actions/{seg(index)}/scope"
    )
    if status != 200 or not isinstance(body, Mapping):
        raise ReadFailed(f"GET the scope of the action answered {status}")
    if body.get("scope") != "group":
        return None
    count = body.get("count")
    if not isinstance(count, int):
        raise ReadFailed("the grid did not count the alerts of the group")
    if count <= 0:
        return None
    return count, str(body.get("sentence") or "")


def _step_target(
    want: Literal["pending", "dismissed"], tag_of: str | None = None, *, group: bool = False
) -> TargetSpec:
    """The waiting actions of one investigation, as ``<id>#<index>`` targets.

    ``pending`` takes an action that is not applied and not dismissed,
    ``dismissed`` an action that the operator dismissed. ``tag_of`` fixes the
    type; otherwise the parameter ``step`` names it. ``group`` reads the
    alerts of the rule group that the acknowledge writes: the count goes to
    ``alerts``, and the sentence of the route is the sample title.

    An escalate whose alert is on a case is no target. The execute route opens
    no second case, so the note of the card was false (panel 1.6.2, M8).
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved | str:
        found: list[tuple[str, str]] = []
        times: dict[str, Any] = {}
        alerts: int | None = None
        for inv_id in _inv_ids(ctx, params)[:1]:
            status, body = await get_json(ctx, f"/api/v1/investigations/{seg(inv_id)}")
            if status in (404, 422):
                continue
            if status != 200 or not isinstance(body, Mapping):
                raise ReadFailed(f"GET investigation answered {status}")
            tag = tag_of or STEP_TAGS.get(str(getattr(params, "step", "")), "")
            for row in body.get("actions") or []:
                if not isinstance(row, Mapping) or row.get("tag") != tag:
                    continue
                if row.get("applied"):
                    continue
                if bool(row.get("dismissed")) != (want == "dismissed"):
                    continue
                at = str(row.get("id") or "")
                if at.startswith("a") and at[1:].isdigit():
                    if tag_of == STEP_TAGS["escalate"] and body.get("alertCases"):
                        return "alert_on_case"
                    # The card names the investigation and the time of its
                    # event. It read "Escalate to case", the label of the
                    # step, where the title belongs (dogfood 2026-12-15).
                    title = str(body.get("title") or body.get("ruleName") or body.get("name") or "")
                    target = join_id(inv_id, int(at[1:]))
                    times[target] = body.get("eventAt") or None
                    if group:
                        scope = await _group_scope(ctx, target)
                        if scope is None:
                            break
                        alerts, title = scope
                    found.append((target, title))
                    break
        sample = tuple(
            {
                **sample_row("investigation", split_id(i, 2)[0], t.strip()),
                "event_at": times.get(i),
            }
            for i, t in found
        )
        return Resolved(
            ids=tuple(i for i, _t in found), count=len(found), sample=sample, alerts=alerts
        )

    return TargetSpec("investigation", "", "ids", 1, resolve=resolve)


# ── the builds ────────────────────────────────────────────────────────────────

_STEP_PATH = "/api/v1/investigations/{0}/actions/{1}/"


def _execute_body(scope: Literal["group", "alert"]) -> Any:
    """The body of an execute: the scope is fixed by the action, never by a word of the model."""

    def body(frozen: FrozenAction, target: str) -> dict[str, Any]:
        return {"scope": scope, "retry": False}

    return body


def _close_body(frozen: FrozenAction, target: str) -> dict[str, Any]:
    """The reason of the operator. The Undo of a put back has none, and sends a fixed reason."""
    return {"reason": str(getattr(frozen.params, "reason", "") or UNDO_CLOSE_REASON)}


def _verdict_title(record: Mapping[str, Any], params: BaseModel) -> str:
    return titled(
        str(record.get("title") or ""), f"verdict {words_of(getattr(params, 'verdict', ''))}"
    )


def _authorize_title(record: Mapping[str, Any], params: BaseModel) -> str:
    days = int(getattr(params, "expires_in_days", 7))
    return titled(
        str(record.get("title") or ""),
        f"label {getattr(params, 'label', '')}",
        f"sources {words_of(getattr(params, 'sources', []))}",
        f"rules {words_of(getattr(params, 'rule_names', []))}",
        f"for {days} day" + ("" if days == 1 else "s"),
        "earlier alerts too" if getattr(params, "apply_to_earlier", False) else "",
    )


def _override_body(frozen: FrozenAction, target: str) -> dict[str, Any]:
    params = frozen.params
    return {
        "verdict": getattr(params, "verdict", None),
        "rationale": getattr(params, "rationale", None),
    }


def _start_build(frozen: FrozenAction) -> list[InnerCall]:
    params = frozen.params
    alert = str(getattr(params, "alert_id", "") or "")
    return [
        InnerCall(
            "POST",
            "/api/v1/hunt",
            json={"alert_id": alert, "deep": bool(getattr(params, "deep", False))},
            target=alert,
        )
    ]


def _authorize_body(frozen: FrozenAction, target: str) -> dict[str, Any]:
    params = frozen.params
    return {
        "investigation_id": target,
        "label": getattr(params, "label", ""),
        "sources": list(getattr(params, "sources", [])),
        "rule_names": list(getattr(params, "rule_names", [])),
        "expires_in_days": int(getattr(params, "expires_in_days", 7)),
        "apply_to_earlier": bool(getattr(params, "apply_to_earlier", False)),
    }


# ── the actions ───────────────────────────────────────────────────────────────

_EACH = view_target("investigation", _INV, max_targets=EACH_MAX)
_START = view_target("investigation", _INV, max_targets=START_MAX)
_EXECUTE = "/api/v1/investigations/{inv_id}/actions/{index}/execute"
# The pipeline of a new investigation writes the automatic acknowledge of a
# false positive to Security Onion when the setting is on.
_AUTO_ACK = (
    "With the automatic acknowledge on, the investigation can write the acknowledge "
    "of a false positive to Security Onion."
)

act(
    "investigation.acknowledge",
    "POST",
    _EXECUTE,
    label="Acknowledge the open alerts of the rule",
    note=(
        "This writes the acknowledge to Security Onion for each open alert of the rule "
        "from the last 7 days. No undo exists."
    ),
    params=ExecuteParams,
    target=_step_target("pending", STEP_TAGS["acknowledge"], group=True),
    build=per_target("POST", _STEP_PATH + "execute", body=_execute_body("group")),
    stakes="grid_write",
    verbs=("acknowledge",),
)
act(
    "investigation.acknowledge_alert",
    "POST",
    _EXECUTE,
    label="Acknowledge only the alert of the investigation",
    note="This writes the acknowledge of the one alert to Security Onion. No undo exists.",
    params=ExecuteParams,
    target=_step_target("pending", STEP_TAGS["acknowledge"]),
    build=per_target("POST", _STEP_PATH + "execute", body=_execute_body("alert")),
    stakes="grid_write",
    verbs=("acknowledge",),
    request_check=needs_words(*ONE_ALERT_WORDS),
)
for _step, _label, _note, _verbs in (
    (
        "escalate",
        "Escalate the investigation to a case",
        "This opens or updates a case in Security Onion. No undo exists.",
        ("escalate",),
    ),
    (
        "comment",
        "Add the comment to the case",
        "This adds the comment of the report to the case in Security Onion. No undo exists.",
        ("add the comment", "add a comment", "post the comment", "comment"),
    ),
):
    act(
        f"investigation.{'add_comment' if _step == 'comment' else _step}",
        "POST",
        _EXECUTE,
        label=_label,
        note=_note,
        params=ExecuteParams,
        target=_step_target("pending", STEP_TAGS[_step]),
        build=per_target("POST", _STEP_PATH + "execute", body=_execute_body("group")),
        stakes="grid_write",
        verbs=_verbs,
    )

act(
    "investigation.dismiss_action",
    "POST",
    "/api/v1/investigations/{inv_id}/actions/{index}/dismiss",
    label="Dismiss the waiting action",
    note=f"Declines the action that the report asks for. {_NO_SO}",
    params=StepParams,
    target=_step_target("pending"),
    build=per_target("POST", _STEP_PATH + "dismiss"),
    undo="investigation.restore_action",
    verbs=("dismiss", "decline", "skip"),
    enum_words=STEP_WORDS,
)
act(
    "investigation.restore_action",
    "POST",
    "/api/v1/investigations/{inv_id}/actions/{index}/restore",
    label="Restore the dismissed action",
    note=f"The action waits for a decision again. {_NO_SO}",
    params=StepParams,
    target=_step_target("dismissed"),
    build=per_target("POST", _STEP_PATH + "restore"),
    undo="investigation.dismiss_action",
    verbs=("restore", "bring back", "put back"),
    enum_words=STEP_WORDS,
)
act(
    "investigation.override_verdict",
    "POST",
    "/api/v1/investigations/{inv_id}/override",
    label="Set the verdict of {items}",
    note=f"Replaces the verdict of the model with the verdict of the operator. {_NO_SO}",
    params=OverrideParams,
    target=view_target("investigation", _INV, title_of=_verdict_title),
    build=per_target("POST", "/api/v1/investigations/{0}/override", body=_override_body),
    verbs=("override", "change the verdict", "set the verdict", "mark"),
    enum_words=VERDICT_WORDS,
)
act(
    "investigation.cancel",
    "POST",
    "/api/v1/investigations/{inv_id}/cancel",
    label="Cancel {items}",
    note=f"Stops the investigation that works now. {_NO_SO}",
    params=InvestigationIds,
    target=_EACH,
    build=per_target("POST", "/api/v1/investigations/{0}/cancel", ids_of=_ids_of),
    verbs=("cancel", "stop", "abort"),
)
act(
    "investigation.dismiss_error",
    "POST",
    "/api/v1/investigations/{inv_id}/dismiss-error",
    label="Dismiss the error of {items}",
    note=f"The investigation with no verdict leaves the error count. {_NO_SO}",
    params=InvestigationIds,
    target=_EACH,
    build=per_target("POST", "/api/v1/investigations/{0}/dismiss-error", ids_of=_ids_of),
    undo="investigation.restore_error",
    verbs=("dismiss", "clear"),
    request_check=needs_words("error", "errors", "failed", "no verdict"),
)
act(
    "investigation.restore_error",
    "POST",
    "/api/v1/investigations/{inv_id}/dismiss-error/undo",
    label="Restore the error of {items}",
    note=f"The investigation with no verdict counts as an error again. {_NO_SO}",
    params=InvestigationIds,
    target=_EACH,
    build=per_target("POST", "/api/v1/investigations/{0}/dismiss-error/undo", ids_of=_ids_of),
    undo="investigation.dismiss_error",
    verbs=("restore", "bring back", "put back"),
    request_check=needs_words("error", "errors", "failed", "no verdict"),
)
act(
    "investigation.delete",
    "DELETE",
    "/api/v1/investigations/{inv_id}",
    label="Delete {items}",
    note="Deletes the investigation, its events and its chat. No undo exists.",
    params=InvestigationIds,
    target=_EACH,
    build=per_target("DELETE", "/api/v1/investigations/{0}", ids_of=_ids_of),
    stakes="no_undo",
    role="admin",
    verbs=("delete",),
)
act(
    "investigation.reinvestigate",
    "POST",
    "/api/v1/investigations/rehunt",
    label="Investigate {items} again",
    note=(
        "Starts a new investigation of the same alert for each one, at most three. "
        f"The model works on each. {_AUTO_ACK}"
    ),
    params=InvestigationIds,
    target=_START,
    build=all_at_once(
        "POST",
        "/api/v1/investigations/rehunt",
        body=lambda f, ids: {"inv_ids": ids},
        ids_of=_ids_of,
    ),
    stakes="grid_write",
    verbs=(
        "re investigate",
        "reinvestigate",
        "investigate again",
        "investigate this again",
        "investigate it again",
        "rerun",
        "re run",
        "redo",
    ),
)
act(
    "investigation.request_more_info",
    "POST",
    "/api/v1/investigations/{inv_id}/request-more-info",
    label="Ask for more information on {items}",
    note=(
        "Starts a focused investigation of the open questions, at most three. "
        f"The model works on each. {_AUTO_ACK}"
    ),
    params=InvestigationIds,
    target=_START,
    build=per_target("POST", "/api/v1/investigations/{0}/request-more-info", ids_of=_ids_of),
    stakes="grid_write",
    verbs=("request more info", "ask for more info", "get more info", "request more information"),
)
act(
    "investigation.close_no_verdict",
    "POST",
    "/api/v1/investigations/{inv_id}/close-no-verdict",
    label="Close {items} with no verdict",
    note=f"Takes the investigation out of Needs you, with the reason of the request. {_NO_SO}",
    params=CloseParams,
    target=view_target(
        "investigation",
        _INV,
        max_targets=EACH_MAX,
        title_of=lambda r, p: titled(
            str(r.get("title") or ""), f"reason {getattr(p, 'reason', '')}"
        ),
    ),
    build=per_target(
        "POST",
        "/api/v1/investigations/{0}/close-no-verdict",
        body=_close_body,
        ids_of=_ids_of,
    ),
    undo="investigation.reopen_no_verdict",
    verbs=("close",),
    request_check=needs_words("no verdict", "without a verdict", "without verdict"),
)
act(
    "investigation.reopen_no_verdict",
    "POST",
    "/api/v1/investigations/{inv_id}/close-no-verdict/undo",
    label="Put {items} back in Needs you",
    note=f"Removes the close with no verdict. {_NO_SO}",
    params=InvestigationIds,
    target=_EACH,
    build=per_target("POST", "/api/v1/investigations/{0}/close-no-verdict/undo", ids_of=_ids_of),
    undo="investigation.close_no_verdict",
    verbs=("put back", "reopen", "bring back"),
    request_check=needs_words("no verdict", "without a verdict", "needs you"),
)
act(
    "investigation.mark_handled",
    "POST",
    "/api/v1/investigations/{inv_id}/handled",
    label="Mark {items} as handled",
    note=f"Takes the true positive out of Needs you. {_NO_SO}",
    params=InvestigationIds,
    target=_EACH,
    build=per_target("POST", "/api/v1/investigations/{0}/handled", ids_of=_ids_of),
    undo="investigation.unmark_handled",
    verbs=("mark as handled", "mark handled", "handled"),
)
act(
    "investigation.unmark_handled",
    "POST",
    "/api/v1/investigations/{inv_id}/handled/undo",
    label="Put {items} back as not handled",
    note=f"Ends the mark of handled, and the true positive waits in Needs you again. {_NO_SO}",
    params=InvestigationIds,
    target=_EACH,
    build=per_target("POST", "/api/v1/investigations/{0}/handled/undo", ids_of=_ids_of),
    undo="investigation.mark_handled",
    verbs=("unmark", "put back"),
    request_check=needs_words("handled"),
)
act(
    "investigation.start",
    "POST",
    "/api/v1/hunt",
    label="Investigate the alert",
    note=f"Starts an investigation of the alert. The model works on it. {_AUTO_ACK}",
    params=StartParams,
    target=echo_target(
        "alert", lambda ctx, p: listed(getattr(p, "alert_id", None)), lambda p, i: i
    ),
    build=_start_build,
    stakes="grid_write",
    verbs=("investigate", "triage", "start an investigation"),
    enum_words={"deep": ("deep", "full")},
)
act(
    "investigation.authorize_activity",
    "POST",
    "/api/v1/authorized-activity",
    label="Authorize the activity of {items}",
    note=(
        "Records the sources and the rules as authorized activity. "
        "Later alerts of them get no investigation until the record ends."
    ),
    params=AuthorizeParams,
    target=view_target("investigation", _INV, title_of=_authorize_title),
    build=per_target("POST", "/api/v1/authorized-activity", body=_authorize_body),
    role="admin",
    verbs=("authorize",),
    enum_words={"apply_to_earlier": ("earlier", "older", "past", "already")},
)
act(
    "investigation.revoke_authorization",
    "POST",
    "/api/v1/authorized-activity/{authorization_id}/revoke",
    label="Revoke the authorized activity",
    note=f"Ends the authorized activity record. Later alerts get investigations again. {_NO_SO}",
    params=RevokeParams,
    target=echo_target(
        "authorization",
        lambda ctx, p: listed(getattr(p, "authorization_id", None)),
        lambda p, i: f"Authorized activity {i}",
    ),
    build=per_target(
        "POST",
        "/api/v1/authorized-activity/{0}/revoke",
        body=lambda f, t: {"reason": getattr(f.params, "reason", "")},
    ),
    verbs=("revoke",),
    request_check=needs_words("authorization", "authorized", "authorised"),
)


__all__ = [
    "EACH_MAX",
    "ONE_ALERT_WORDS",
    "REHUNT_MAX",
    "STEP_TAGS",
    "UNDO_CLOSE_REASON",
    "AuthorizeParams",
    "CloseParams",
    "ExecuteParams",
    "InvestigationIds",
    "OverrideParams",
    "RevokeParams",
    "StartParams",
    "StepParams",
]
