"""The chat actions of the leads: one lead, the lead bulk routes and an observation.

A lead is a target by its number id, read through the view ``leads``. The
lead bulk routes take the ids and ``expected``, the count that the card
states, so the build sends the count of its targets.

A dismiss of a closed lead and a reopen of an open lead answer 200 and change
nothing, and the Undo of the card would then reverse a decision of another
person. The target read keeps only the leads that the press changes: an open
lead for a dismiss, a dismissed lead for a reopen.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, Field

from soc_ai.webui.chat_actions.catalog_common import (
    START_MAX,
    Params,
    act,
    all_at_once,
    echo_target,
    id_field,
    join_id,
    listed,
    needs_words,
    per_target,
    split_id,
    titled,
    view_target,
    words_of,
)
from soc_ai.webui.chat_actions.registry import FrozenAction

DismissReason = Literal[
    "expected_for_role",
    "known_change",
    "benign_repeat",
    "bad_baseline",
    "authorized_test",
    "duplicate",
    "bad_analytic_logic",
    "lab_host",
    "other",
]
# The words of each dismissal reason (soc_ai.store.leads.DISMISS_REASONS).
REASON_WORDS: dict[str, tuple[str, ...]] = {
    "expected_for_role": ("expected for the role", "expected for its role", "expected"),
    "known_change": ("known change", "planned change"),
    "benign_repeat": ("benign repeat", "seen before", "repeat"),
    "bad_baseline": ("bad baseline", "baseline"),
    "authorized_test": ("authorized test", "authorised test", "pentest", "test"),
    "duplicate": ("duplicate",),
    "bad_analytic_logic": ("bad analytic", "analytic logic", "bad logic"),
    "lab_host": ("lab host", "lab machine", "lab"),
    "other": ("other",),
}
# The most leads of one card for a route of one lead, of a lead bulk route,
# and of a bulk hunt (soc_ai.api.webui.routes_lead_bulk). A start of a hunt
# or of an investigation runs the model, so one card starts at most three.
EACH_MAX = 10
BULK_MAX = 200
BULK_HUNT_MAX = START_MAX

_NO_SO = "Writes nothing to Security Onion."


class LeadIds(Params):
    """The leads of the card. With none, the lead of the chat."""

    lead_ids: list[int] = id_field(default_factory=list, max_length=EACH_MAX)


class LeadDismissParams(Params):
    """The leads to dismiss, and the reason from the dismissal list."""

    lead_ids: list[int] = id_field(default_factory=list, max_length=EACH_MAX)
    reason: DismissReason = Field(json_schema_extra={"grounding": "enum"})


class BulkLeadIds(Params):
    """The leads of one press of a lead bulk route."""

    lead_ids: list[int] = id_field(default_factory=list, max_length=BULK_MAX)


class BulkDismissParams(Params):
    """The leads of one bulk Dismiss, and the reason from the dismissal list."""

    lead_ids: list[int] = id_field(default_factory=list, max_length=BULK_MAX)
    reason: DismissReason = Field(json_schema_extra={"grounding": "enum"})


class BulkHuntParams(Params):
    """The leads of one bulk hunt: at most three."""

    lead_ids: list[int] = id_field(default_factory=list, max_length=BULK_HUNT_MAX)


class ObservationParams(Params):
    """One observation, and the reason from the dismissal list."""

    observation_id: int = id_field(ge=1)
    reason: DismissReason = Field(json_schema_extra={"grounding": "enum"})


class PromotedParams(Params):
    """One lead, and the investigation of its promoted hunt finding."""

    lead_id: int | None = id_field(default=None, ge=1)
    investigation_id: str = id_field(min_length=1, max_length=32)


def _lead_ids(params: BaseModel) -> list[str]:
    return listed(getattr(params, "lead_ids", None) or getattr(params, "lead_id", None))


def _promoted_ids(ctx: Any, params: BaseModel) -> list[str]:
    lead = getattr(params, "lead_id", None)
    if lead is None and getattr(ctx, "scope_kind", None) == "lead":
        lead = getattr(ctx, "scope_key", None)
    run = str(getattr(params, "investigation_id", "") or "")
    return [join_id(lead, run)] if lead and run else []


def _bulk_body(with_reason: bool) -> Any:
    def body(frozen: FrozenAction, ids: list[str]) -> dict[str, Any]:
        out: dict[str, Any] = {"ids": [int(i) for i in ids], "expected": len(ids)}
        if with_reason:
            out.update(_reason_body(frozen))
        return out

    return body


def _reason_body(frozen: FrozenAction, _target: str = "") -> dict[str, Any]:
    """The reason of the card, and the words that the operator typed at the press.

    The three cards of a reason wrote "other" with no words: the note of the
    press never reached the route (L-07).
    """
    note = frozen.note.strip()
    return {
        "reason": getattr(frozen.params, "reason", "other"),
        **({"note": note} if note else {}),
    }


# The actions whose reason comes from the parameters, not from the press.
REASON_ACTIONS: frozenset[str] = frozenset(
    {"lead.dismiss", "lead.bulk_dismiss", "lead.mark_observation_benign"}
)


def needs_note(action_id: str, params: Mapping[str, Any]) -> bool:
    """Whether the card asks for words: its frozen reason is "other"."""
    return action_id in REASON_ACTIONS and params.get("reason") == "other"


def _is_open(record: Mapping[str, Any], params: BaseModel) -> bool:
    return record.get("status") == "open"


def _is_dismissed(record: Mapping[str, Any], params: BaseModel) -> bool:
    return record.get("status") == "dismissed"


def _reason_title(record: Mapping[str, Any], params: BaseModel) -> str:
    return titled(
        str(record.get("title") or ""), f"reason {words_of(getattr(params, 'reason', ''))}"
    )


_START = view_target("lead", "leads", max_targets=START_MAX, keep=_is_open)
_DISMISS = view_target("lead", "leads", max_targets=EACH_MAX, keep=_is_open, title_of=_reason_title)
_REOPEN = view_target("lead", "leads", max_targets=EACH_MAX, keep=_is_dismissed)
_BULK_OPEN = view_target("lead", "leads", max_targets=BULK_MAX, keep=_is_open)

act(
    "lead.dismiss",
    "POST",
    "/api/v1/hunts/leads/{lead_id}/dismiss",
    label="Dismiss {items}",
    note=f"Closes the open lead with the reason. {_NO_SO}",
    params=LeadDismissParams,
    target=_DISMISS,
    build=per_target(
        "POST",
        "/api/v1/hunts/leads/{0}/dismiss",
        body=_reason_body,
        ids_of=_lead_ids,
    ),
    undo="lead.reopen",
    verbs=("dismiss", "decline", "close"),
    enum_words=REASON_WORDS,
)
act(
    "lead.reopen",
    "POST",
    "/api/v1/hunts/leads/{lead_id}/reopen",
    label="Reopen {items}",
    note=f"The dismissed lead is open again. The dismissal moves to its history. {_NO_SO}",
    params=LeadIds,
    target=_REOPEN,
    build=per_target("POST", "/api/v1/hunts/leads/{0}/reopen", ids_of=_lead_ids),
    undo="lead.dismiss_again",
    verbs=("reopen", "open again"),
)
act(
    "lead.hunt",
    "POST",
    "/api/v1/hunts/leads/{lead_id}/hunt",
    label="Hunt {items}",
    note="Starts a hunt from each open lead, at most three. The model works on each.",
    params=LeadIds,
    target=_START,
    build=per_target("POST", "/api/v1/hunts/leads/{0}/hunt", ids_of=_lead_ids),
    stakes="cost",
    verbs=("hunt", "start a hunt"),
)
act(
    "lead.promote",
    "POST",
    "/api/v1/hunts/leads/{lead_id}/promote",
    label="Investigate the hunt of {items}",
    note=(
        "Starts an investigation of the hunt of each lead, at most three. The model works on each."
    ),
    params=LeadIds,
    target=view_target("lead", "leads", max_targets=START_MAX),
    build=per_target("POST", "/api/v1/hunts/leads/{0}/promote", ids_of=_lead_ids),
    stakes="cost",
    verbs=("promote", "investigate"),
)
act(
    "lead.mark_observation_benign",
    "POST",
    "/api/v1/hunts/observations/{observation_id}/benign",
    label="Mark the observation as benign",
    note=f"Marks the observation benign with the reason. {_NO_SO}",
    params=ObservationParams,
    target=echo_target(
        "observation",
        lambda ctx, p: listed(getattr(p, "observation_id", None)),
        lambda p, i: titled(f"Observation {i}", f"reason {words_of(getattr(p, 'reason', ''))}"),
    ),
    build=per_target(
        "POST",
        "/api/v1/hunts/observations/{0}/benign",
        body=_reason_body,
    ),
    verbs=("mark",),
    enum_words=REASON_WORDS,
    request_check=needs_words("benign"),
)
for _id, _path, _label, _note, _verbs, _words in (
    (
        "lead.close_promoted",
        "/api/v1/hunts/leads/{lead_id}/close-promoted",
        "Close the lead as promoted",
        "Closes the lead on the verdict of its promoted hunt finding.",
        ("close",),
        ("promoted", "promotion"),
    ),
    (
        "lead.keep_open",
        "/api/v1/hunts/leads/{lead_id}/keep-open",
        "Keep the lead open",
        "Keeps the lead open over the verdict of its promoted hunt finding.",
        ("keep open", "keep it open", "keep"),
        ("open",),
    ),
):
    act(
        _id,
        "POST",
        _path,
        label=_label,
        note=f"{_note} {_NO_SO}",
        params=PromotedParams,
        target=echo_target("lead", _promoted_ids, lambda p, t: f"Lead {split_id(t, 2)[0]}"),
        build=per_target(
            "POST",
            _path.replace("{lead_id}", "{0}"),
            body=lambda f, t: {"investigation_id": split_id(t, 2)[1]},
        ),
        verbs=_verbs,
        request_check=needs_words(*_words),
    )

act(
    "lead.bulk_dismiss",
    "POST",
    "/api/v1/hunts/leads/bulk-dismiss",
    label="Dismiss {items}",
    note=f"Closes each open lead with the reason. {_NO_SO}",
    params=BulkDismissParams,
    target=view_target(
        "lead", "leads", max_targets=BULK_MAX, keep=_is_open, title_of=_reason_title
    ),
    build=all_at_once(
        "POST", "/api/v1/hunts/leads/bulk-dismiss", body=_bulk_body(True), ids_of=_lead_ids
    ),
    undo="lead.bulk_reopen",
    verbs=("dismiss", "decline", "close"),
    enum_words=REASON_WORDS,
)
act(
    "lead.bulk_reopen",
    "POST",
    "/api/v1/hunts/leads/bulk-reopen",
    label="Reopen {items}",
    note=f"Each dismissed lead is open again. The dismissal moves to its history. {_NO_SO}",
    params=BulkLeadIds,
    target=view_target("lead", "leads", max_targets=BULK_MAX, keep=_is_dismissed),
    build=all_at_once(
        "POST", "/api/v1/hunts/leads/bulk-reopen", body=_bulk_body(False), ids_of=_lead_ids
    ),
    undo="lead.dismiss_again",
    verbs=("reopen", "open again"),
)
act(
    "lead.dismiss_again",
    "POST",
    "/api/v1/hunts/leads/bulk-dismiss-again",
    label="Dismiss {items} again",
    note=f"Closes each open lead again with the reason of its last dismissal. {_NO_SO}",
    params=BulkLeadIds,
    target=_BULK_OPEN,
    build=all_at_once(
        "POST", "/api/v1/hunts/leads/bulk-dismiss-again", body=_bulk_body(False), ids_of=_lead_ids
    ),
    undo="lead.bulk_reopen",
    verbs=("dismiss again", "dismiss them again", "close again"),
)
act(
    "lead.bulk_hunt",
    "POST",
    "/api/v1/hunts/leads/bulk-hunt",
    label="Hunt {items}",
    note="Starts one hunt for each lead, at most three. The model works on each.",
    params=BulkHuntParams,
    target=view_target("lead", "leads", max_targets=BULK_HUNT_MAX, keep=_is_open),
    build=all_at_once(
        "POST", "/api/v1/hunts/leads/bulk-hunt", body=_bulk_body(False), ids_of=_lead_ids
    ),
    stakes="cost",
    verbs=("hunt", "start a hunt"),
)


__all__ = [
    "BULK_HUNT_MAX",
    "BULK_MAX",
    "EACH_MAX",
    "REASON_ACTIONS",
    "REASON_WORDS",
    "BulkDismissParams",
    "BulkHuntParams",
    "BulkLeadIds",
    "LeadDismissParams",
    "LeadIds",
    "ObservationParams",
    "PromotedParams",
    "needs_note",
]
