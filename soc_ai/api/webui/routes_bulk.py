"""The routes of the bulk verbs: preview, execute, and the presses.

``POST /bulk/preview`` freezes the targets of a selection or of a filter and
returns a one-time token with the plan of each verb. ``POST /bulk/execute``
takes the token and presses one verb. ``GET /bulk/presses/{id}`` gives the
progress of a press, and ``GET /bulk/presses`` lists the presses.
``POST /bulk/presses/{id}/undo`` reverses a press, and
``POST /bulk/presses/{id}/stop`` stops a press that works in the background.

The engine is :mod:`soc_ai.webui.bulk_verbs`. The handlers of the item types
live in :mod:`soc_ai.webui.bulk_handlers`, and importing this module
registers them.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

import soc_ai.webui.bulk_handlers  # noqa: F401 - each handler module registers its handler
from soc_ai.api.bounds import StoreInt, StoreTime, check_window
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import router
from soc_ai.webui import bulk_verbs
from soc_ai.webui.bulk_verbs import BulkFilter, BulkRefusal, ItemType, Scope, Verb
from soc_ai.webui.bulk_writes import STORE_CAP
from soc_ai.webui.inproc import caller_of

# The most ids one preview reads. A larger selection answers 422 over_cap.
# The bound is above the cap, so a selection of the cap plus one gets the
# refusal with the cap in its hint, and not a validation error.
PREVIEW_IDS_MAX = 10 * STORE_CAP


class BulkIdIn(BaseModel):
    """One selected record: its type, its id and the state that the page showed."""

    model_config = ConfigDict(extra="forbid")

    type: ItemType
    id: str = Field(min_length=1, max_length=512)
    seen: str | None = Field(default=None, max_length=128)


class BulkPreviewIn(BaseModel):
    """The selection of a press. Send exactly one of ``ids`` and ``filter``."""

    model_config = ConfigDict(extra="forbid")

    scope: Scope
    ids: list[BulkIdIn] | None = Field(default=None, max_length=PREVIEW_IDS_MAX)
    filter: BulkFilter | None = None


class BulkSampleOut(BaseModel):
    type: str
    id: str
    title: str
    event_at: datetime | None = None


class BulkSkipOut(BaseModel):
    reason: str
    count: int


class BulkPlanOut(BaseModel):
    """What one verb does to the frozen targets."""

    verb: Verb
    applies: int
    alerts: int | None = None
    # The alerts that matched before the alert cap, when the cap cut them.
    alerts_total: int | None = None
    # The alerts of an Acknowledge that are high or critical, or a malware or
    # exploit alert. The count is no promise when it is not known.
    high_alerts: int | None = None
    high_alerts_known: bool = True
    # The false positives with checked evidence that an Acknowledge of rules
    # leaves out: they are on the machines of a true positive that stands.
    on_true_positive: int | None = None
    # The alerts that an Acknowledge of rules leaves open: a blocklist or a
    # MISP event lists an indicator of them.
    held_feed: int | None = None
    alerts_known: bool = True
    writes_so: bool = False
    can_undo: bool = True
    skips: list[BulkSkipOut] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)
    # The targets that the verb changes, for each type. The effect line
    # states the effect of each type from it.
    by_type: dict[str, int] = Field(default_factory=dict)


class BulkPreviewOut(BaseModel):
    """The frozen scope: the token, the counts, a sample and the plan of each verb.

    ``count`` is the number of frozen targets, at most ``cap``. ``total`` is
    the number of records that matched before the cap.
    """

    proposal_id: int
    token: str
    expires_at: datetime
    count: int
    total: int
    cap: int
    by_type: dict[str, int]
    digest: str
    sample: list[BulkSampleOut]
    plans: list[BulkPlanOut]


class BulkExecuteIn(BaseModel):
    """One press. ``expected`` must equal ``applies`` of the plan of the verb."""

    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1, max_length=128)
    verb: Verb
    expected: Annotated[int, Field(ge=0, le=1_000_000)]
    reason: str = Field(default="", max_length=255)
    note: str = Field(default="", max_length=2000)
    options: dict[str, Any] = Field(default_factory=dict, max_length=20)


class BulkItemOut(BaseModel):
    """One target that the press left or that failed, with the reason and the hint."""

    type: str
    id: str
    reason: str | None = None
    hint: str | None = None


class BulkRuleAlertsOut(BaseModel):
    """The alerts of one rule that an Acknowledge press closed. ``id`` is the rule name."""

    id: str
    alerts: int


class BulkPressOut(BaseModel):
    """One press: its state, its counts and the targets that it left.

    ``done`` counts the targets that the press changed. ``held_back`` counts
    the targets that got no write after a failure that each next write meets
    too, or after Stop. ``unconfirmed`` counts the writes with no answer.
    ``remaining`` counts the frozen targets that the press did not reach yet.
    ``total`` is the number of records that matched the selection before the
    cap. ``alerts_planned`` counts the alerts of the plan of an Acknowledge.

    The alerts of an Acknowledge, in four parts: ``alerts`` that the grid
    holds acknowledged, ``alerts_failed`` whose write did not land,
    ``alerts_unconfirmed`` whose write got no answer that a read after it
    could settle, and ``alerts_no_write``. When the press ended, the four add
    up to ``alerts_planned``. A planned alert that no item counts got no
    write, or is not confirmed when its rule decision still writes. The three
    parts of trouble are null for a press that cannot state them: a press
    that the release before round 2 stored, or a press whose rest of the
    plan holds both kinds.
    """

    press_id: int
    state: str
    verb: str
    by: str
    at: datetime
    reason: str = ""
    note: str = ""
    # The reason of the leads of a Dismiss that holds leads and other items.
    # ``reason`` is then the reason of the other items.
    lead_reason: str | None = None
    done: int = 0
    skipped: list[BulkItemOut] = Field(default_factory=list)
    failed: list[BulkItemOut] = Field(default_factory=list)
    held_back: int = 0
    unconfirmed: int = 0
    cause: str | None = None
    # With the cause "grid": True when Security Onion answered the write with
    # an error, False when no answer came.
    cause_answered: bool = False
    remaining: int = 0
    count: int = 0
    total: int = 0
    alerts: int = 0
    alerts_failed: int | None = 0
    alerts_unconfirmed: int | None = 0
    alerts_no_write: int | None = 0
    alerts_planned: int | None = None
    # The part of ``alerts`` of each rule, for an Acknowledge of two or more
    # rules. Empty for each other press.
    rule_alerts: list[BulkRuleAlertsOut] = Field(default_factory=list)
    # The alerts that an Acknowledge of rules left open for a feed hit, and
    # the sentence that states them. No other count of the press holds them.
    held_feed: int = 0
    held_feed_note: str = ""
    # The open alerts that an Acknowledge of rules left open, because its plan
    # did not count them, and the sentences that state them.
    not_counted: int = 0
    not_counted_note: str = ""
    # True when a part of the grid did not answer the read of an alert group,
    # and the sentences that state it. The state of the press is then never
    # ``done``. A skipped group states the fact in its hint, not in the note.
    read_incomplete: bool = False
    read_incomplete_note: str = ""
    can_undo: bool = False
    undo_of: int | None = None
    undone_at: datetime | None = None
    undone_by: str | None = None


class BulkPressListOut(BaseModel):
    rows: list[BulkPressOut]


def _refusal(exc: BulkRefusal) -> Exception:
    return api_error(exc.status, exc.reason, exc.hint)


@router.post("/bulk/preview", response_model=BulkPreviewOut)
async def bulk_preview(request: Request, body: BulkPreviewIn) -> BulkPreviewOut:
    """Freeze the targets of a selection or of a filter, and plan each verb.

    Send exactly one of ``ids`` and ``filter``. A filter is the filter of the
    page, and its window becomes absolute bounds. The answer holds a
    one-time token that lives 15 minutes and works for the caller only, the
    counts, five sample rows and the plan of each verb that applies. The
    console calls it on each change of the selection, so each button states
    the count of the server. A selection of more than 2,000 ids answers 422
    ``over_cap``. A filter that matches more takes the first 2,000, and
    ``total`` states the whole count.
    """
    caller = await caller_of(request)
    try:
        frozen = await bulk_verbs.freeze(
            request.app.state,
            scope=body.scope,
            flt=body.filter,
            ids=[i.model_dump() for i in body.ids] if body.ids is not None else None,
            by=caller.username,
            source="console",
        )
    except BulkRefusal as exc:
        raise _refusal(exc) from None
    return BulkPreviewOut(
        proposal_id=frozen.proposal_id,
        token=frozen.token,
        expires_at=frozen.expires_at,
        count=frozen.count,
        total=frozen.total,
        cap=frozen.cap,
        by_type=frozen.by_type,
        digest=frozen.digest,
        sample=[BulkSampleOut.model_validate(s) for s in frozen.sample],
        plans=[BulkPlanOut.model_validate(p) for p in frozen.plans],
    )


@router.post("/bulk/execute", response_model=BulkPressOut)
async def bulk_execute(request: Request, body: BulkExecuteIn) -> Any:
    """Press one verb on a frozen selection.

    ``expected`` must equal ``applies`` of the plan of the verb. The order is
    the claim of the token, the intent record ``bulk_press_made``, the press
    row, the work and the record ``bulk_press_result``. A press of at most
    500 records with a store verb answers 200 with the result. An
    Acknowledge press, and a larger press, answers 202 and works in the
    background: read ``GET /bulk/presses/{press_id}`` for the progress.

    Refusals: 403 ``bad_token`` or ``not_yours``, 409 ``count_changed`` or
    ``already_used``, 410 ``expired``, 422 ``over_cap`` or
    ``verb_not_offered``, 503 ``audit_stopped`` (zero writes).
    """
    caller = await caller_of(request)
    try:
        status, press = await bulk_verbs.execute(
            request.app,
            caller,
            token=body.token,
            verb=body.verb,
            expected=body.expected,
            reason=body.reason,
            note=body.note,
            options=body.options,
        )
    except BulkRefusal as exc:
        raise _refusal(exc) from None
    out = BulkPressOut.model_validate(press)
    if status == 202:
        return JSONResponse(status_code=202, content=out.model_dump(mode="json"))
    return out


@router.get("/bulk/presses", response_model=BulkPressListOut)
async def list_bulk_presses(
    request: Request,
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    limit: Annotated[StoreInt, Query(ge=1, le=200)] = 50,
) -> BulkPressListOut:
    """The presses, newest first. ``since`` and ``until`` bound the time of the press."""
    start, end = check_window(since, until)
    caller = await caller_of(request)
    rows = await bulk_verbs.list_presses(
        request.app.state, since=start, until=end, limit=limit, viewer=caller.username
    )
    return BulkPressListOut(rows=[BulkPressOut.model_validate(r) for r in rows])


@router.get("/bulk/presses/{press_id}", response_model=BulkPressOut)
async def get_bulk_press(request: Request, press_id: StoreInt) -> BulkPressOut:
    """One press with its progress: ``done``, ``remaining`` and the targets it left."""
    caller = await caller_of(request)
    press = await bulk_verbs.read_press(request.app.state, press_id, viewer=caller.username)
    if press is None:
        raise api_error(404, "press_not_found", "soc-ai has no press with this id.")
    return BulkPressOut.model_validate(press)


@router.post("/bulk/presses/{press_id}/undo", response_model=BulkPressOut)
async def undo_bulk_press(request: Request, press_id: StoreInt) -> Any:
    """Reverse a press of Dismiss or Archive. The answer is the undo press.

    An Acknowledge press has no undo: Security Onion holds the acknowledge
    (409 ``press_not_reversible``). A restore press has no undo either. The
    undo restores only the records of this press, and it skips a record that
    changed after the press.
    """
    caller = await caller_of(request)
    try:
        status, press = await bulk_verbs.undo_press(request.app, caller, press_id)
    except BulkRefusal as exc:
        raise _refusal(exc) from None
    out = BulkPressOut.model_validate(press)
    if status == 202:
        return JSONResponse(status_code=202, content=out.model_dump(mode="json"))
    return out


@router.post("/bulk/presses/{press_id}/stop", response_model=BulkPressOut)
async def stop_bulk_press(request: Request, press_id: StoreInt) -> BulkPressOut:
    """Stop a press that works now. The work ends at its next check.

    The records that the press did not reach get no write and count as
    ``held_back``. A press that does not run answers 409 ``press_not_running``.
    """
    try:
        press = await bulk_verbs.stop_press(request.app.state, press_id)
    except BulkRefusal as exc:
        raise _refusal(exc) from None
    return BulkPressOut.model_validate(press)


__all__ = [
    "PREVIEW_IDS_MAX",
    "BulkExecuteIn",
    "BulkIdIn",
    "BulkItemOut",
    "BulkPlanOut",
    "BulkPressListOut",
    "BulkPressOut",
    "BulkPreviewIn",
    "BulkPreviewOut",
    "BulkSampleOut",
    "BulkSkipOut",
    "bulk_execute",
    "bulk_preview",
    "get_bulk_press",
    "list_bulk_presses",
    "stop_bulk_press",
    "undo_bulk_press",
]
