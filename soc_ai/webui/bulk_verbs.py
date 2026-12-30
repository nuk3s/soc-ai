"""The bulk verbs: one server path for every bulk press of the console and of the chat.

Three verbs have one meaning each, and a fourth reverses the archive:

* ``acknowledge`` writes the acknowledged flag to Security Onion. It has no
  undo.
* ``dismiss`` declines what soc-ai asks for, in the store. The record stays
  in its list.
* ``archive`` takes the record out of Needs you and out of the default
  lists, in the store.
* ``restore`` puts an archived record back.

A press has two steps. :func:`freeze` resolves a typed filter or a list of
ids to concrete targets, freezes them in one ``action_proposals`` row and
returns a one-time token with the plan of each verb (``POST /bulk/preview``).
:func:`execute` takes the token (``POST /bulk/execute``). The order there is
the claim, the intent record ``bulk_press_made``, the press row, the work,
and the record ``bulk_press_result``. A failed intent record stops the press
with zero writes.

Each item type has one :class:`Handler`, registered with :func:`register`
by its module under :mod:`soc_ai.webui.bulk_handlers`. A handler resolves
targets, plans a verb, applies it and undoes it. A handler opens its own
store session for each write and holds none across :meth:`PressCtx.call`,
because an inner route that the press replays writes to the same store.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Hashable
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, Protocol, runtime_checkable

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from soc_ai.audit.origin import BULK_PRESS
from soc_ai.audit.write_health import AUDIT_FAILING
from soc_ai.webui.bulk_writes import INNER_CALL_CAP
from soc_ai.webui.inproc import Caller

_LOGGER = logging.getLogger(__name__)

ItemType = Literal[
    "investigation", "rule", "lead", "campaign", "alert_group", "hunt", "notification"
]
Verb = Literal["acknowledge", "dismiss", "archive", "restore"]
Scope = Literal[
    "needs_you", "investigations", "alerts", "campaigns", "hunts", "leads", "notifications"
]
ItemStatus = Literal["done", "skipped", "failed", "held_back", "unconfirmed"]
PressState = Literal["running", "done", "partial", "failed", "stopped"]

ITEM_TYPES: tuple[ItemType, ...] = (
    "investigation",
    "rule",
    "lead",
    "campaign",
    "alert_group",
    "hunt",
    "notification",
)
VERBS: tuple[Verb, ...] = ("acknowledge", "dismiss", "archive", "restore")
SCOPES: tuple[Scope, ...] = (
    "needs_you",
    "investigations",
    "alerts",
    "campaigns",
    "hunts",
    "leads",
    "notifications",
)

# The item types that each scope of the console holds, in the order of the
# work of a press.
SCOPE_TYPES: dict[Scope, tuple[ItemType, ...]] = {
    "needs_you": ("investigation", "rule", "lead", "campaign", "alert_group"),
    "investigations": ("investigation",),
    "alerts": ("alert_group",),
    "campaigns": ("campaign",),
    "hunts": ("hunt",),
    "leads": ("lead",),
    "notifications": ("notification",),
}

# The audit records of a press. ``bulk_press_made`` is the intent record: it
# comes before the first write and fails closed. ``bulk_press_result`` states
# what the press did, and ``bulk_press_failed`` states a press that stopped
# on an error after its intent record.
AUDIT_KINDS = ("bulk_press_made", "bulk_press_result", "bulk_press_failed")
# The ids of one intent record. A press of 2,000 ids writes four records.
INTENT_CHUNK = 500
# The sample rows of a preview.
SAMPLE_SIZE = 5

# The operator of the preview that resolves and plans now. A handler with
# state for each operator reads it in ``resolve`` and ``plan``: the
# notification handler leaves out the earlier dismissals of the operator.
PREVIEW_BY: ContextVar[str | None] = ContextVar("soc_ai_bulk_preview_by", default=None)
# The scope of the preview that resolves and plans now. The lead handler
# reads it: the Archived view of Needs you lists the archived leads that wait
# on a decision, and the Archived view of the leads lists each archived lead.
PREVIEW_SCOPE: ContextVar[str | None] = ContextVar("soc_ai_bulk_preview_scope", default=None)
# The reads of the preview that resolves and plans now. A preview plans each
# verb on the same targets, and each plan read the same rows again: the plan
# of 106 rules read 1,993 open false positives four times (integrated review
# 2026-12-15). Only freeze sets it, so a press reads the store again.
PREVIEW_MEMO: ContextVar[dict[Hashable, Any] | None] = ContextVar(
    "soc_ai_bulk_preview_memo", default=None
)


async def preview_read[T](key: Hashable, read: Callable[[], Awaitable[T]]) -> T:
    """One read of the preview that plans now, shared by the plans of its verbs.

    Outside a preview the read goes to the store each time.
    """
    memo = PREVIEW_MEMO.get()
    if memo is None:
        return await read()
    if key not in memo:
        memo[key] = await read()
    found: T = memo[key]
    return found


@dataclass
class Budget:
    """The caps that the item types of one press share, in the order of the work.

    ``calls`` counts the replays that are left of ``INNER_CALL_CAP``, and
    ``alerts`` the alerts that are left of ``ACK_ALERT_CAP``. Each type took
    the whole of both caps before, so a press of two types wrote more alerts
    than the cap and planned replays that it then held back (integrated
    review, 2026-12-15). The plan of each type takes its part and leaves the
    rest to the next type.
    """

    calls: int
    alerts: int


# The budget of the plans of one verb in the preview that plans now. Each
# handler reads it in ``plan`` through :func:`plan_budget`.
PLAN_BUDGET: ContextVar[Budget | None] = ContextVar("soc_ai_bulk_plan_budget", default=None)


def full_budget() -> Budget:
    """Both caps of one press, read at the call: the tests patch them."""
    from soc_ai.webui import bulk_writes  # noqa: PLC0415 - the tests patch the caps

    return Budget(calls=INNER_CALL_CAP, alerts=bulk_writes.ACK_ALERT_CAP)


def plan_budget() -> Budget:
    """The budget of the plan that runs now, or a new full budget outside a preview."""
    found = PLAN_BUDGET.get()
    return found if found is not None else full_budget()


_Text = Annotated[str, Field(max_length=512)]

# The bounds of a time of a filter: the bounds of StoreTime
# (soc_ai.api.bounds). This module does not import soc_ai.api, because that
# package imports the routes, and the bulk routes import this module.
_TIME_MIN = datetime(1970, 1, 1, tzinfo=UTC)
_TIME_MAX = datetime.max.replace(tzinfo=UTC)


def _check_time(value: datetime) -> datetime:
    aware = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    if not _TIME_MIN <= aware <= _TIME_MAX:
        raise ValueError("Send a time from 1970-01-01T00:00:00Z to 9999-12-31T23:59:59Z.")
    return value


FilterTime = Annotated[datetime, AfterValidator(_check_time)]


class BulkFilter(BaseModel):
    """The typed filter of a press: the filter of the page, with absolute bounds.

    ``since`` and ``until`` bound the clock of each type: the event time of
    an investigation, the time of the false positives of a rule, the newest
    observation of a lead, ``last_event`` of a campaign, the start of a hunt,
    the time of a notification. ``older_than_days`` is the preset "older than
    N days": the preview turns it into an absolute ``until`` from the server
    clock, and the frozen filter holds that bound. ``newer_than_minutes`` is
    a span preset such as "last 24 hours" (1,440): the preview turns it into
    an absolute ``since`` from the server clock in the same way. A page that
    stays open for days then presses the window that its label states.
    ``archived`` true selects the archived records, the Archived view of a
    list.
    """

    model_config = ConfigDict(extra="forbid")

    types: list[ItemType] = Field(default_factory=list, max_length=len(ITEM_TYPES))
    since: FilterTime | None = None
    until: FilterTime | None = None
    older_than_days: int | None = Field(default=None, ge=1, le=3650)
    newer_than_minutes: int | None = Field(default=None, ge=1, le=3650 * 24 * 60)
    reasons: list[_Text] = Field(default_factory=list, max_length=20)
    verdicts: list[_Text] = Field(default_factory=list, max_length=10)
    rules: list[_Text] = Field(default_factory=list, max_length=200)
    q: str | None = Field(default=None, max_length=512)
    severity: list[_Text] = Field(default_factory=list, max_length=10)
    # One machine: an address or a name. A record matches when one of its
    # addresses or its host name is a key of the machine, as the host page
    # and the ``entity`` filter of the Investigations list match. The search
    # text ``q`` matched a part of the address, so the chat of 192.0.2.2 also
    # took 192.0.2.22 (recheck 2026-12-16, finding 2).
    host: str | None = Field(default=None, max_length=255)
    archived: bool = False

    def window(self) -> tuple[datetime | None, datetime | None]:
        """The bounds as the store keeps them: naive UTC.

        ``older_than_days`` and ``newer_than_minutes`` are read here too, from
        the server clock. Each narrows a bound that the filter states.
        """
        since = _naive_utc(self.since)
        until = _naive_utc(self.until)
        now = datetime.now(UTC).replace(tzinfo=None)
        if self.older_than_days is not None:
            cut = now - timedelta(days=self.older_than_days)
            until = cut if until is None else min(until, cut)
        if self.newer_than_minutes is not None:
            start = now - timedelta(minutes=self.newer_than_minutes)
            since = start if since is None else max(since, start)
        return since, until

    def frozen(self) -> BulkFilter:
        """The filter with absolute bounds: the form that a proposal row keeps."""
        since, until = self.window()
        return self.model_copy(
            update={
                "since": since.replace(tzinfo=UTC) if since is not None else None,
                "until": until.replace(tzinfo=UTC) if until is not None else None,
                "older_than_days": None,
                "newer_than_minutes": None,
            }
        )


def _naive_utc(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


@dataclass(frozen=True)
class Target:
    """One frozen target of a press.

    ``id`` is the id of the record as text: an investigation id, a rule
    name, a lead id, a campaign id, ``type|rule_name`` for an alert group, a
    hunt id or a notification id. ``seen`` is the state of the record that
    the page showed. The handler compares it with the store at the press,
    and a target that changed is skipped with the reason ``changed``.

    ``counted`` names the alerts that the plan of an Acknowledge counted for
    a rule: ``{"alerts": [...]}``, and ``{"with_weak": [...]}`` for a press
    with the weak evidence. The press writes no other alert of the rule. It
    is None for each other type, and when the grid did not count the alerts.
    """

    type: ItemType
    id: str
    seen: str | None
    title: str
    event_at: datetime | None
    counted: dict[str, list[str]] | None = None

    @property
    def key(self) -> str:
        return f"{self.type}|{self.id}"

    def to_json(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "id": self.id,
            "seen": self.seen,
            "title": self.title,
            "event_at": self.event_at.isoformat() if self.event_at is not None else None,
            **({"counted": self.counted} if self.counted is not None else {}),
        }

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> Target:
        at = raw.get("event_at")
        counted = raw.get("counted")
        return cls(
            type=raw["type"],
            id=str(raw["id"]),
            seen=raw.get("seen"),
            title=str(raw.get("title") or ""),
            event_at=datetime.fromisoformat(at) if isinstance(at, str) and at else None,
            counted=(
                {str(k): [str(i) for i in ids] for k, ids in counted.items()}
                if isinstance(counted, dict)
                else None
            ),
        )


@dataclass
class Plan:
    """What one verb does to the targets of one type, or of a whole preview.

    ``applies`` counts the targets that the verb changes. ``alerts`` counts
    the alerts of an Acknowledge, and ``alerts_known`` is False when the grid
    did not answer. ``skips`` holds ``{"reason", "count"}`` for the targets
    that the verb leaves. ``options`` holds the options of the verb, for
    example ``{"include_weak": {"adds_items": 14, "adds_alerts": 214}}``. An
    option that does not apply to the targets holds ``{"disabled":
    "<sentence>"}``, and the bulk bar shows it off with the sentence.
    ``alerts_total`` counts the alerts that matched before the alert cap of
    the press, when the cap cut them. ``high_alerts`` counts the alerts of an
    Acknowledge that are high or critical, or a malware or exploit alert.
    ``high_alerts_known`` is False when the plan holds such alerts and cannot
    state how many the press writes. ``on_true_positive`` counts the false
    positives with checked evidence that an Acknowledge of rules leaves out,
    because they are on the machines of a true positive that stands.
    ``held_feed`` counts the alerts that an Acknowledge of rules leaves open,
    because a blocklist or a MISP event lists an indicator of them.
    ``by_type`` counts the targets that the verb changes for each type of a
    preview, so the effect line of the console states the effect of each
    type: a Dismiss closes a campaign and takes a rule out of Needs you for a
    term (dogfood 2026-12-15).
    """

    verb: Verb
    applies: int
    alerts: int | None = None
    alerts_total: int | None = None
    high_alerts: int | None = None
    high_alerts_known: bool = True
    on_true_positive: int | None = None
    held_feed: int | None = None
    alerts_known: bool = True
    writes_so: bool = False
    can_undo: bool = True
    skips: list[dict[str, Any]] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)
    by_type: dict[str, int] = field(default_factory=dict)
    # The targets that hold nothing for the verb, for example an alert group
    # with no open alert. The sample of a card of one verb leaves them out
    # (final review F8). The plan of the API does not state them.
    empty_ids: list[str] = field(default_factory=list)
    # The alerts that the plan counted for each target, by the id of the
    # target (Target.counted). The plan of the API does not state them.
    counted: dict[str, dict[str, list[str]]] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "verb": self.verb,
            "applies": self.applies,
            "alerts": self.alerts,
            "alerts_total": self.alerts_total,
            "high_alerts": self.high_alerts,
            "high_alerts_known": self.high_alerts_known,
            "on_true_positive": self.on_true_positive,
            "held_feed": self.held_feed,
            "alerts_known": self.alerts_known,
            "writes_so": self.writes_so,
            "can_undo": self.can_undo,
            "skips": [dict(s) for s in self.skips],
            "options": dict(self.options),
            "by_type": dict(self.by_type),
        }


# The four parts of the alerts of an Acknowledge, in an item result and in a
# press: acknowledged, failed, not confirmed and no write (ItemResult).
ALERT_PARTS: tuple[str, ...] = ("alerts", "alerts_failed", "alerts_unconfirmed", "alerts_no_write")


@dataclass(frozen=True)
class ItemResult:
    """The result of one target of a press.

    ``status`` is ``done``, ``skipped``, ``failed``, ``held_back`` or
    ``unconfirmed``. ``reason`` is an identifier, for example ``changed``,
    ``archived`` or ``running``. ``hint`` is the sentence of the route that
    refused, for the console. ``undo`` holds what the undo of the target
    needs.

    The alerts of an Acknowledge, in four parts (round 2, lane 2): ``alerts``
    counts the alerts that the grid holds acknowledged after the press,
    ``alerts_failed`` the writes that did not land, ``alerts_unconfirmed``
    the writes with no answer that a read after them could not settle, and
    ``alerts_no_write`` the alerts of the target that got no write after a
    stop. One result stood for a whole group or rule, and the press counted
    items for the trouble: "the numbers do not add up" (dogfood 2026-12-16,
    F13).

    ``held_feed`` counts the alerts of a rule that the press left open,
    because a blocklist or a MISP event lists an indicator of them. They are
    no part of the plan, so they are in none of the four parts.

    ``not_counted`` counts the open alerts of a rule that the press left open,
    because the plan did not count them. They are in none of the four parts too.
    ``not_counted_capped`` is true when the scan of the rule stopped at its
    limit, so more alerts can be open. ``not_counted_standing`` is true when
    the decision on the rule is standing, so a later sweep can acknowledge them.

    ``read_incomplete`` is true when a part of the grid did not answer the read
    of the target, so alerts that the press did not see can still be open.
    """

    type: ItemType
    id: str
    status: ItemStatus
    reason: str | None = None
    hint: str | None = None
    alerts: int = 0
    undo: dict[str, Any] | None = None
    alerts_failed: int = 0
    alerts_unconfirmed: int = 0
    alerts_no_write: int = 0
    held_feed: int = 0
    not_counted: int = 0
    not_counted_capped: bool = False
    not_counted_standing: bool = False
    read_incomplete: bool = False

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type, "id": self.id, "status": self.status}
        if self.reason is not None:
            out["reason"] = self.reason
        if self.hint is not None:
            out["hint"] = self.hint
        for key in (*ALERT_PARTS, "held_feed", "not_counted"):
            value = getattr(self, key)
            if value:
                out[key] = value
        if self.not_counted and self.not_counted_capped:
            out["not_counted_capped"] = True
        if self.not_counted and self.not_counted_standing:
            out["not_counted_standing"] = True
        if self.read_incomplete:
            out["read_incomplete"] = True
        if self.undo is not None:
            out["undo"] = self.undo
        return out

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> ItemResult:
        parts = {key: int(raw.get(key) or 0) for key in ALERT_PARTS}
        return cls(
            type=raw["type"],
            id=str(raw["id"]),
            status=raw["status"],
            reason=raw.get("reason"),
            hint=raw.get("hint"),
            undo=raw.get("undo"),
            held_feed=int(raw.get("held_feed") or 0),
            not_counted=int(raw.get("not_counted") or 0),
            not_counted_capped=bool(raw.get("not_counted_capped")),
            not_counted_standing=bool(raw.get("not_counted_standing")),
            read_incomplete=bool(raw.get("read_incomplete")),
            **parts,
        )


class PressStopped(Exception):
    """The press stops: the operator pressed Stop, or the press reached a cap.

    :meth:`PressCtx.call` raises it. The engine marks each target that the
    handler did not reach as ``held_back`` with ``cause``.
    """

    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


@dataclass
class PressCtx:
    """What a handler needs at the press.

    ``app`` is the ASGI app that :meth:`call` replays a route on. ``caller``
    holds the credentials of the operator who pressed. ``stop`` is set when
    the operator presses Stop. ``calls`` counts the replays of the press, at
    most :data:`soc_ai.webui.bulk_writes.INNER_CALL_CAP`. ``alerts`` counts
    the alerts that the Acknowledge of each type handled, so the types share
    one budget of :data:`soc_ai.webui.bulk_writes.ACK_ALERT_CAP`. ``cause``
    is the systemic cause that a handler met (:meth:`halt`). ``undo_of``
    names the press that an undo press reverses, else None. A replayed
    route of an undo names it, so the route marks its write as the undo of
    that press (:mod:`soc_ai.webui.bulk_undo`).
    """

    state: Any
    app: Any
    caller: Caller
    by: str
    press_id: int
    reason: str
    note: str
    options: dict[str, Any]
    flt: BulkFilter
    stop: asyncio.Event
    calls: int = 0
    alerts: int = 0
    cause: str | None = None
    # True when Security Onion answered the write that stopped the press with
    # an error. The console then states "did not accept", and else "did not
    # answer".
    cause_answered: bool = False
    undo_of: int | None = None

    def halt(self, cause: str | None, *, answered: bool = False) -> None:
        """State the systemic cause that stops the work of a handler.

        A handler that meets a cause that each next write meets too (Security
        Onion did not answer, the audit trail refused a record) holds back
        its later targets itself and calls this. The press then ends with
        the cause, so the toast states it, and the later types are held
        back as after :class:`PressStopped`. The first cause stays, and None
        changes nothing.
        """
        if self.cause is None and cause:
            self.cause = cause
            self.cause_answered = answered

    def left(self) -> Budget:
        """The part of both caps that the press did not use yet."""
        full = full_budget()
        return Budget(calls=full.calls - self.calls, alerts=full.alerts - self.alerts)

    async def call(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        query: dict[str, Any] | None = None,
        wait_background: bool = False,
    ) -> tuple[int, Any]:
        """Replay one route as the operator. Counts to the cap of the press.

        Raises :class:`PressStopped` when the operator pressed Stop or the
        press reached :data:`INNER_CALL_CAP`.
        """
        from soc_ai.webui.inproc import call_route  # noqa: PLC0415 - lazy

        if self.stop.is_set():
            raise PressStopped("stopped")
        if self.calls >= INNER_CALL_CAP:
            raise PressStopped("inner_call_cap")
        self.calls += 1
        return await call_route(
            self.app,
            self.caller,
            method,
            path,
            json=json,
            query=query,
            wait_background=wait_background,
        )


@runtime_checkable
class Handler(Protocol):
    """The bulk verbs of one item type.

    ``resolve`` reads the targets: the records that match ``flt`` when
    ``ids`` is None, else the records of ``ids`` that exist. ``plan`` returns
    the plan of one verb on the targets, or None when the verb is not offered
    for the type. ``apply`` and ``undo`` yield one :class:`ItemResult` for each
    target. A handler holds no store session across :meth:`PressCtx.call`.

    A handler states the fields of :data:`NARROWING_FIELDS` that ``resolve``
    applies in the attribute ``filter_fields``, and the values that it knows
    for a field in ``filter_values``. :func:`freeze` refuses a filter that
    sets another field for the type (:func:`filter_gap`).
    """

    item_type: ItemType

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]: ...

    async def plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None: ...

    def apply(
        self, ctx: PressCtx, verb: Verb, targets: list[Target]
    ) -> AsyncIterator[ItemResult]: ...

    def undo(
        self, ctx: PressCtx, verb: Verb, done: list[ItemResult]
    ) -> AsyncIterator[ItemResult]: ...


_HANDLERS: dict[str, Handler] = {}

# The fields of a filter that narrow the records beside the window, the types
# and the archive flag. A handler that does not apply a set field would take
# each record of its window, and the card of the chat would state the filter
# (integrated review 2026-12-15). A filter that names its types refuses such
# a field (:func:`_check_filter`). A filter with no types takes no record of
# a type that cannot apply it: the select-all of Needs you with a reason
# takes the rules only (:func:`applies_filter`).
NARROWING_FIELDS: tuple[str, ...] = ("reasons", "verdicts", "rules", "q", "severity", "host")
_FIELD_WORDS = {
    "reasons": "reason",
    "verdicts": "verdict",
    "rules": "rule",
    "q": "search text",
    "severity": "severity",
    "host": "host",
}
_TYPE_WORDS = {"alert_group": "alert group"}


def filter_gap(handler: Any, flt: BulkFilter) -> list[str]:
    """The set fields of :data:`NARROWING_FIELDS` that the handler does not apply.

    A field is in the gap when the handler does not name it in
    ``filter_fields``, or when ``filter_values`` limits the field and the
    filter holds another value. A handler with no ``filter_fields`` states
    nothing, and the gap is empty.
    """
    reads = getattr(handler, "filter_fields", None)
    if reads is None:
        return []
    known: dict[str, frozenset[str]] = getattr(handler, "filter_values", None) or {}
    out: list[str] = []
    for name in NARROWING_FIELDS:
        value = getattr(flt, name)
        values = [value] if isinstance(value, str) else list(value or [])
        values = [v for v in values if v and v.strip()]
        if not values:
            continue
        allowed = known.get(name)
        if name not in reads or (allowed is not None and any(v not in allowed for v in values)):
            out.append(name)
    return out


def applies_filter(handler: Any, flt: BulkFilter) -> bool:
    """Whether ``handler`` applies each narrowing field that ``flt`` sets."""
    return not filter_gap(handler, flt)


def _filter_types(allowed: tuple[ItemType, ...], flt: BulkFilter) -> list[ItemType]:
    """The types of the scope that a filter press resolves.

    A filter that names its types refuses a field that one of them cannot
    apply. A filter with no types takes the types that apply each field.
    When no type applies it, the refusal names the first type.
    """
    types = [t for t in allowed if not flt.types or t in flt.types]
    if flt.types:
        _check_filter(types, flt)
        return types
    applying = [t for t in types if applies_filter(handler_for(t), flt)]
    if not applying:
        _check_filter(types, flt)
    return applying


def _words(items: list[str]) -> str:
    if len(items) <= 2:
        return " and ".join(items)
    return ", ".join(items[:-1]) + f", and {items[-1]}"


def _check_filter(types: list[ItemType], flt: BulkFilter) -> None:
    """Refuse a filter that a type of the press does not apply, before any read."""
    for item_type in types:
        gap = filter_gap(handler_for(item_type), flt)
        if not gap:
            continue
        fields = _words([_FIELD_WORDS.get(name, name) for name in gap])
        noun = _TYPE_WORDS.get(item_type, item_type)
        raise BulkRefusal(
            422,
            "filter_not_supported",
            f"soc-ai cannot filter the records of the type {noun} by {fields}. "
            "Remove that filter, or select the records on their page.",
        )


def register(handler: Handler) -> None:
    """Register the handler of one item type. A second handler of a type replaces the first."""
    if handler.item_type not in ITEM_TYPES:
        raise ValueError(f"unknown item type {handler.item_type!r}")
    _HANDLERS[handler.item_type] = handler


def handler_for(item_type: str) -> Handler | None:
    """The handler of one item type, or None when no module registered one."""
    return _HANDLERS.get(item_type)


def registered() -> dict[str, Handler]:
    """A copy of the registry, for a test and for the plan of a preview."""
    return dict(_HANDLERS)


def unregister(item_type: str) -> None:
    """Drop the handler of one item type. Tests use it."""
    _HANDLERS.pop(item_type, None)


@dataclass(frozen=True)
class Frozen:
    """The answer of :func:`freeze`: the frozen scope and its one-time token.

    ``count`` is the number of frozen targets, at most the cap. ``total`` is
    the number of records that matched before the cap.
    """

    proposal_id: int
    token: str
    expires_at: datetime
    count: int
    total: int
    by_type: dict[str, int]
    sample: list[dict[str, Any]]
    plans: list[dict[str, Any]]
    digest: str
    cap: int


class BulkRefusal(Exception):
    """A refusal of a bulk route: the status, the identifier and the sentence."""

    def __init__(self, status: int, reason: str, hint: str) -> None:
        super().__init__(hint)
        self.status = status
        self.reason = reason
        self.hint = hint


# The words of a refusal. Each route of the bulk verbs answers with them.
_HINT_SCOPE = (
    "Send one scope of the console: needs_you, investigations, alerts, campaigns, hunts, "
    "leads or notifications."
)
_HINT_SELECTION = (
    "Send the ids of the selection or the filter of the page. Send only one of the two."
)
_HINT_OVER_CAP = (
    "One press takes at most {cap:,} records. Select fewer records, or narrow the filter."
)
_HINT_BAD_TOKEN = "soc-ai does not know this selection. Select the records again."  # noqa: S105
_HINT_NOT_YOURS = "Another operator made this selection. Select the records again."
_HINT_ALREADY_USED = "This selection was pressed once. Select the records again."
_HINT_EXPIRED = "This selection is 15 minutes old. Select the records again."
_HINT_NOT_OFFERED = "This verb does not apply to the selection."
_HINT_COUNT_CHANGED = (
    "The press expected {expected:,} records, and the plan holds {applies:,}. "
    "Read the button again and press again."
)
_HINT_AUDIT = f"{AUDIT_FAILING} The press changed nothing. Press again when the audit trail works."
_HINT_NO_PRESS = "soc-ai has no press with this id."
_HINT_RUNNING = "The press still works. Wait for the end, or press Stop."
_HINT_NO_UNDO_ACK = "Security Onion holds the acknowledge. soc-ai cannot undo it."
_HINT_NO_UNDO_RESTORE = "A restore has no undo. Archive the records again."
_HINT_NOT_YOURS = (
    "This press changed the notifications of another operator. Only that operator can undo it."
)
_HINT_UNDONE = "This press is undone already."
_HINT_NOTHING = "The press changed no record, so no undo applies."
_HINT_NOT_RUNNING = "The press does not work now. Stop applies to a running press only."

# The attribute of app.state that holds the presses of this process that work
# now: press id -> (task, stop event). A press in the request is there too,
# from the commit of its row to the end of its work, so a second reader does
# not take it for a press that a restart cut short, and Stop reaches it.
_RUNNING_ATTR = "_bulk_presses_running"
# A press saves its progress after this many results, or after this many
# seconds since the last save. A handler that writes one record at a time
# took minutes for 100 results, and a restart then lost each result: the press
# read done 0 with no undo (integrated review 2026-12-15). An Acknowledge
# press saves it after each result: one result of a rule is the whole
# decision of the rule with its writes to Security Onion, and the console and
# a restart read the saved progress (integrated review, 2026-12-15).
_PROGRESS_EVERY = 100
_PROGRESS_SECONDS = 1.0
# The audit session of the presses.
_AUDIT_SESSION = "bulk-press"


def _running(state: Any) -> dict[int, tuple[asyncio.Task[Any] | None, asyncio.Event]]:
    found = getattr(state, _RUNNING_ATTR, None)
    if not isinstance(found, dict):
        found = {}
        setattr(state, _RUNNING_ATTR, found)
    return found


def _utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _merge(
    plans: list[Plan],
    verb: Verb,
    not_offered: int,
    *,
    by_type: dict[str, int] | None = None,
) -> Plan | None:
    """One plan for a preview from the plans of its types.

    ``by_type`` holds ``applies`` of the plan of each type.
    """
    if not plans:
        return None
    applies = sum(p.applies for p in plans)
    alerts_parts = [p.alerts for p in plans if p.verb == verb]
    known = [a for a in alerts_parts if a is not None]
    # The count before the cap: a type with no such count adds its alerts.
    totals = [p.alerts_total if p.alerts_total is not None else p.alerts for p in plans]
    cut = any(p.alerts_total is not None for p in plans)
    highs = [p.high_alerts for p in plans if p.high_alerts is not None]
    on_tp = [p.on_true_positive for p in plans if p.on_true_positive is not None]
    listed = [p.held_feed for p in plans if p.held_feed is not None]
    skips: dict[str, int] = {}
    for plan in plans:
        for skip in plan.skips:
            reason = str(skip.get("reason") or "other")
            skips[reason] = skips.get(reason, 0) + int(skip.get("count") or 0)
    if not_offered:
        skips["not_offered"] = skips.get("not_offered", 0) + not_offered
    options: dict[str, Any] = {}
    for plan in plans:
        options.update(plan.options)
    acting = [p for p in plans if p.applies > 0] or plans
    return Plan(
        verb=verb,
        applies=applies,
        alerts=sum(known) if known else None,
        alerts_total=sum(t for t in totals if t is not None) if cut else None,
        high_alerts=sum(highs) if highs else None,
        high_alerts_known=all(p.high_alerts_known for p in plans),
        on_true_positive=sum(on_tp) if on_tp else None,
        held_feed=sum(listed) if listed else None,
        alerts_known=all(p.alerts_known for p in plans),
        writes_so=any(p.writes_so for p in plans),
        can_undo=all(p.can_undo for p in acting),
        skips=[{"reason": r, "count": n} for r, n in sorted(skips.items())],
        options=options,
        by_type={t: n for t, n in (by_type or {}).items() if n > 0},
    )


def _by_type(targets: list[Target]) -> dict[str, list[Target]]:
    out: dict[str, list[Target]] = {}
    for target in targets:
        out.setdefault(target.type, []).append(target)
    return {t: out[t] for t in ITEM_TYPES if t in out}


async def _plans(
    state: Any, groups: dict[str, list[Target]], verb: Verb | None, flt: BulkFilter
) -> tuple[list[dict[str, Any]], set[tuple[str, str]], dict[tuple[str, str], dict[str, list[str]]]]:
    """The plan of each verb on the frozen targets, or of ``verb`` only.

    The set holds the type and the id of each target that holds nothing for
    ``verb``: a campaign and a lead can have the same id. It is empty when the
    preview plans each verb. The mapping holds the alerts that the plan of an
    Acknowledge counted for each target (``Target.counted``).
    """
    plans: list[dict[str, Any]] = []
    empty: set[tuple[str, str]] = set()
    counted: dict[tuple[str, str], dict[str, list[str]]] = {}
    for each in (verb,) if verb is not None else VERBS:
        parts: list[Plan] = []
        counts: dict[str, int] = {}
        not_offered = 0
        # One budget for the plans of one verb, in the order of the work.
        mark = PLAN_BUDGET.set(full_budget())
        try:
            for item_type, group in groups.items():
                handler = handler_for(item_type)
                plan = None if handler is None else await handler.plan(state, each, group, flt)
                if plan is None:
                    not_offered += len(group)
                else:
                    parts.append(plan)
                    counts[item_type] = counts.get(item_type, 0) + plan.applies
                    counted.update({(item_type, i): ids for i, ids in plan.counted.items()})
                    if verb is not None:
                        empty.update((item_type, i) for i in plan.empty_ids)
        finally:
            PLAN_BUDGET.reset(mark)
        merged = _merge(parts, each, not_offered, by_type=counts)
        if merged is not None:
            plans.append(merged.to_json())
    return plans, empty, counted


async def freeze(
    state: Any,
    *,
    scope: str,
    flt: BulkFilter | None,
    ids: list[dict[str, Any]] | None,
    by: str,
    source: str,
    verb: Verb | None = None,
    chat: Any = None,
    request_text: str | None = None,
) -> Frozen:
    """Resolve the targets, plan each verb and write the frozen scope.

    Exactly one of ``flt`` and ``ids`` is set. A filter becomes absolute
    bounds first (:meth:`BulkFilter.frozen`), so the scope does not move with
    the clock. Ids keep the ``seen`` of the page. Each type of the scope goes
    to its handler; a type with no handler drops out. The frozen targets hold
    at most :data:`STORE_CAP` records, and ``total`` counts the records that
    matched before the cap. A selection of ids over the cap answers 422
    ``over_cap``. ``verb`` plans one verb only, for a proposal of the chat.

    Raises :class:`BulkRefusal` with the status and the reason of a refusal.
    """
    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy
    from soc_ai.webui.bulk_writes import STORE_CAP  # noqa: PLC0415 - lazy

    if scope not in SCOPE_TYPES:
        raise BulkRefusal(422, "bad_scope", _HINT_SCOPE)
    if (flt is None) == (ids is None):
        raise BulkRefusal(422, "bad_selection", _HINT_SELECTION)
    mark = PREVIEW_BY.set(by)
    scope_mark = PREVIEW_SCOPE.set(scope)
    memo_mark = PREVIEW_MEMO.set({})
    try:
        allowed = SCOPE_TYPES[scope]
        targets: list[Target] = []
        if ids is not None:
            if len(ids) > STORE_CAP:
                raise BulkRefusal(422, "over_cap", _HINT_OVER_CAP.format(cap=STORE_CAP))
            frozen_flt = BulkFilter()
            wanted: dict[str, dict[str, str | None]] = {}
            for raw in ids:
                item_type = str(raw.get("type"))
                if item_type not in allowed:
                    raise BulkRefusal(
                        422,
                        "bad_type",
                        f"The scope {scope} holds no record of the type {item_type}. "
                        "Send the records of the page only.",
                    )
                wanted.setdefault(item_type, {})[str(raw.get("id"))] = raw.get("seen")
            for item_type in allowed:
                group = wanted.get(item_type)
                handler = handler_for(item_type)
                if not group or handler is None:
                    continue
                for target in await handler.resolve(state, frozen_flt, list(group)):
                    seen = group.get(target.id)
                    targets.append(
                        target
                        if seen is None
                        else Target(target.type, target.id, seen, target.title, target.event_at)
                    )
            total = len(targets)
        else:
            assert flt is not None
            frozen_flt = flt.frozen()
            for item_type in _filter_types(allowed, frozen_flt):
                handler = handler_for(item_type)
                if handler is not None:
                    targets.extend(await handler.resolve(state, frozen_flt, None))
            total = len(targets)
            targets = targets[:STORE_CAP]

        groups = _by_type(targets)
        plans, empty, counted = await _plans(state, groups, verb, frozen_flt)
        # An Acknowledge has no undo, so the press writes the alerts that this
        # plan counted for each rule, and no other alert (pv-backend-1).
        targets = [replace(t, counted=counted.get((t.type, t.id))) for t in targets]
    finally:
        PREVIEW_MEMO.reset(memo_mark)
        PREVIEW_SCOPE.reset(scope_mark)
        PREVIEW_BY.reset(mark)

    sample = [
        {
            "type": t.type,
            "id": t.id,
            "title": t.title,
            "event_at": t.event_at.isoformat() if t.event_at is not None else None,
        }
        for t in ([t for t in targets if (t.type, t.id) not in empty] or targets)[:SAMPLE_SIZE]
    ]
    params = {
        "scope": scope,
        "filter": frozen_flt.model_dump(mode="json") if flt is not None else None,
        "verb": verb,
        "total": total,
    }
    async with state.db_sessionmaker() as db:
        row, token = await action_proposals.create(
            db,
            source="chat" if source == "chat" else "console",
            created_by=by,
            action=f"bulk.{verb}" if verb is not None else None,
            params=params,
            targets=[t.to_json() for t in targets],
            sample=sample,
            plans=plans,
            chat=chat,
            request_text=request_text,
        )
    return Frozen(
        proposal_id=row.id,
        token=token,
        expires_at=row.expires_at.replace(tzinfo=UTC),
        count=len(targets),
        total=total,
        by_type={t: len(g) for t, g in groups.items()},
        sample=sample,
        plans=plans,
        digest=row.digest,
        cap=STORE_CAP,
    )


async def _intent(
    state: Any,
    *,
    by: str,
    verb: str,
    keys: list[str],
    head: dict[str, Any],
) -> None:
    """The intent record ``bulk_press_made``, one record for each chunk of the ids.

    The record is mutating, so a failed write raises ``AuditWriteError`` when
    ``audit_fail_closed`` is on. The press then writes nothing.
    """
    audit = getattr(state, "audit", None)
    if audit is None:
        return
    chunks = [keys[at : at + INTENT_CHUNK] for at in range(0, len(keys), INTENT_CHUNK)] or [[]]
    for n, chunk in enumerate(chunks, start=1):
        await audit.log_kind(
            _AUDIT_SESSION,
            "bulk_press_made",
            {**head, "verb": verb, "chunk": n, "chunks": len(chunks), "ids": chunk},
            user=by,
            mutating=True,
        )


async def _record(state: Any, kind: str, by: str, payload: dict[str, Any]) -> None:
    """A record after the work. It fails open: the work is done."""
    audit = getattr(state, "audit", None)
    if audit is None:
        return
    try:
        if kind == "bulk_press_failed":
            await audit.log_kind(_AUDIT_SESSION, "bulk_press_failed", payload, user=by)
        else:
            await audit.log_kind(_AUDIT_SESSION, "bulk_press_result", payload, user=by)
    except Exception as exc:  # the work is done, and the record fails open
        _LOGGER.warning("bulk press: the record %s was not written: %r", kind, exc)


def _counts(items: list[dict[str, Any]]) -> dict[str, int]:
    out = {"done": 0, "skipped": 0, "failed": 0, "held_back": 0, "unconfirmed": 0}
    out.update(dict.fromkeys(ALERT_PARTS, 0))
    for item in items:
        status = str(item.get("status"))
        if status in out:
            out[status] += 1
        for key in ALERT_PARTS:
            out[key] += int(item.get(key) or 0)
    return out


def _not_counted(items: list[dict[str, Any]]) -> int:
    """The open alerts that an Acknowledge of rules left open, because its plan did not count them.

    They are no part of the plan, so :func:`_counts` does not hold them.
    """
    return sum(int(i.get("not_counted") or 0) for i in items)


def _not_counted_note(items: list[dict[str, Any]]) -> str:
    """The sentences of :func:`_not_counted` for the result of a press.

    A press with the option ``standing`` can hold standing decisions and
    one-time ones, because a rule can refuse the first. Each type has its own
    sentences: the analyst acknowledges the alerts of the second only.
    """
    from soc_ai.webui.rule_decisions import not_counted_words  # noqa: PLC0415 - lazy

    notes: list[str] = []
    for standing in (False, True):
        mine = [i for i in items if bool(i.get("not_counted_standing")) is standing]
        capped = any(i.get("not_counted_capped") for i in mine)
        notes.append(not_counted_words(_not_counted(mine), capped=capped, standing=standing))
    return " ".join(note for note in notes if note)


def _read_incomplete_note(items: list[dict[str, Any]]) -> str:
    """The sentences of a press whose read of alert groups left out a part of the grid.

    A skipped group states the fact in its own hint, so the count leaves it out.
    """
    n = sum(1 for i in items if i.get("read_incomplete") and i.get("status") != "skipped")
    if not n:
        return ""
    groups = "alert group" if n == 1 else "alert groups"
    return f"soc-ai did not read every alert of {n:,} {groups}. Some alerts can still be open."


# The key of the results of a press that states the alert parts of its items.
# A press that the release before round 2 stored holds no parts in its items.
PARTS_KEY = "alert_parts"

# The alert parts of trouble: an item with one of them states its own share.
_TROUBLE_PARTS: tuple[str, ...] = ALERT_PARTS[1:]


def _no_parts(counts: dict[str, int]) -> dict[str, int | None]:
    """The alert parts of a press that cannot state them: ``alerts`` only."""
    return {"alerts": counts["alerts"], **dict.fromkeys(_TROUBLE_PARTS)}


def _alert_parts(
    results: dict[str, Any], items: list[dict[str, Any]], counts: dict[str, int], *, running: bool
) -> dict[str, int | None]:
    """The four parts of the alerts of a press, which add up to its plan when it ended.

    The rest of the plan is the planned alerts that no item counts. It goes
    to ``alerts_no_write`` when each item without a part of its own got no
    write: a target that the press never reached, an item held back or
    skipped, and a failure before the first write. It goes to
    ``alerts_unconfirmed`` when each such item is ``unconfirmed``: a rule
    whose decision still writes, or whose record is gone. Its writes stand.
    When the rest holds both kinds, no count tells them apart, so the press
    states no parts. A press that the release before round 2 stored states
    no parts either. Its items hold none, and its writes with no answer read
    as "got no write" (Fable review of round 2, lane 2). The console keeps
    the line of items for a press with no parts.

    A press that found more open alerts than its plan, because alerts came
    in, can sum to more than the plan.
    """
    if not results.get(PARTS_KEY):
        return _no_parts(counts)
    parts: dict[str, int | None] = {key: counts[key] for key in ALERT_PARTS}
    planned = results.get("alerts_planned")
    if running or not isinstance(planned, int) or isinstance(planned, bool):
        return parts
    rest = planned - sum(counts[key] for key in ALERT_PARTS)
    if rest <= 0:
        return parts
    bare = [i for i in items if not any(int(i.get(k) or 0) for k in _TROUBLE_PARTS)]
    writing = any(i.get("status") == "unconfirmed" for i in bare)
    unreached = int(results.get("count") or 0) > len(items)
    no_write = unreached or any(i.get("status") in ("held_back", "skipped", "failed") for i in bare)
    if writing and no_write:
        return _no_parts(counts)
    key = "alerts_unconfirmed" if writing else "alerts_no_write"
    parts[key] = counts[key] + rest
    return parts


def _rule_alerts(results: dict[str, Any], items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The acknowledged alerts of each rule of a press with two or more rules.

    A rule can hold many alerts that inherit its verdict, so one sum for the
    press said nothing about a rule: 8 rules with 9 investigations wrote 62
    alerts (panel 1.6.2, L17). A rule that the press left out has no entry. A
    press that the release before round 2 stored states none, as it states no
    parts (:func:`_alert_parts`).
    """
    if not results.get(PARTS_KEY):
        return []
    rules = [i for i in items if i.get("type") == "rule"]
    if len(rules) < 2:
        return []
    return [
        {"id": str(i.get("id")), "alerts": int(i.get("alerts") or 0)}
        for i in rules
        if i.get("status") == "done" or i.get("alerts")
    ]


def _final_state(items: list[dict[str, Any]], cause: str | None) -> str:
    counts = _counts(items)
    if cause == "stopped":
        return "stopped"
    trouble = counts["failed"] + counts["held_back"] + counts["unconfirmed"]
    if trouble == 0:
        # A press that did not read a whole group is no whole press: each row
        # of Alerts got the green "Acknowledged" (X-05).
        return "partial" if any(i.get("read_incomplete") for i in items) else "done"
    return "failed" if counts["done"] == 0 else "partial"


# The item types whose state belongs to one operator: a Dismiss of
# notifications hides them for the operator of the press only.
PERSONAL_TYPES: frozenset[str] = frozenset({"notification"})


def is_personal(row: Any) -> bool:
    """Whether a press changed the state of one operator: a press of notifications."""
    results: dict[str, Any] = row.results if isinstance(row.results, dict) else {}
    return any(
        isinstance(i, dict) and i.get("type") in PERSONAL_TYPES for i in results.get("items") or []
    )


def _lead_reason(row: Any) -> str | None:
    """The reason of the leads of a Dismiss that holds leads and other items, or None.

    ``reason`` of such a press is the reason of the other items, and the
    finished card gave no reason for the leads (HHC-25).
    """
    options = getattr(row, "options", None)
    # ``LEAD_REASON_OPTION`` of ``bulk_handlers.lead``, which imports this module.
    found = options.get("lead_reason") if isinstance(options, dict) else None
    return found if isinstance(found, str) and found else None


def press_out(row: Any, *, viewer: str | None = None) -> dict[str, Any]:
    """One press row as the routes answer it (``BulkPressOut``).

    ``viewer`` is the operator who reads it. A press of the state of one
    operator offers its undo to that operator only (:func:`is_personal`).
    The fold of Needs you offered the undo of a Dismiss of notifications to
    each operator (recheck 2026-12-16, finding 14).
    """
    results: dict[str, Any] = row.results if isinstance(row.results, dict) else {}
    items: list[dict[str, Any]] = list(results.get("items") or [])
    counts = _counts(items)
    count = int(results.get("count") or 0)
    total = int(results.get("total") or count)
    reached = len(items)
    can_undo = (
        row.verb in ("dismiss", "archive")
        and row.undo_of is None
        and row.undone_at is None
        and row.state != "running"
        and counts["done"] > 0
        and bool(results.get("can_undo", True))
        and (viewer is None or viewer == row.by or not is_personal(row))
    )

    def left(status: str) -> list[dict[str, Any]]:
        return [
            {
                "type": i.get("type"),
                "id": str(i.get("id")),
                "reason": i.get("reason"),
                "hint": i.get("hint"),
            }
            for i in items
            if i.get("status") == status
        ]

    from soc_ai.webui.rule_decisions import feed_hold_words  # noqa: PLC0415 - lazy

    held_feed = sum(int(i.get("held_feed") or 0) for i in items)
    not_counted = _not_counted(items)
    return {
        "press_id": row.id,
        "state": row.state,
        "verb": row.verb,
        "by": row.by,
        "at": row.at.replace(tzinfo=UTC),
        "reason": row.reason or "",
        "note": row.note or "",
        "lead_reason": _lead_reason(row),
        "done": counts["done"],
        "skipped": left("skipped"),
        "failed": left("failed"),
        "held_back": counts["held_back"],
        "unconfirmed": counts["unconfirmed"],
        "cause": results.get("cause"),
        "cause_answered": bool(results.get("cause_answered")),
        "remaining": max(0, count - reached) if row.state == "running" else 0,
        "count": count,
        "total": total,
        **_alert_parts(results, items, counts, running=row.state == "running"),
        "alerts_planned": results.get("alerts_planned"),
        "rule_alerts": _rule_alerts(results, items) if row.verb == "acknowledge" else [],
        "held_feed": held_feed,
        "held_feed_note": feed_hold_words(held_feed, rules=True),
        "not_counted": not_counted,
        "not_counted_note": _not_counted_note(items),
        "read_incomplete": any(i.get("read_incomplete") for i in items),
        "read_incomplete_note": _read_incomplete_note(items),
        "can_undo": can_undo,
        "undo_of": row.undo_of,
        "undone_at": row.undone_at.replace(tzinfo=UTC) if row.undone_at is not None else None,
        "undone_by": row.undone_by,
    }


async def _save(
    state: Any,
    press_id: int,
    *,
    results: dict[str, Any],
    final: str | None,
    only_running: bool = False,
) -> None:
    """Save the results of a press, and its end state when ``final`` is set.

    ``only_running`` saves only a row that still reads ``running``: the
    restart rule never overwrites an end state that the work saved.
    """
    from sqlalchemy import update  # noqa: PLC0415 - lazy

    from soc_ai.store.models import BulkPress  # noqa: PLC0415 - lazy

    values: dict[str, Any] = {"results": results}
    if final is not None:
        values["state"] = final
    stmt = update(BulkPress).where(BulkPress.id == press_id)
    if only_running:
        stmt = stmt.where(BulkPress.state == "running")
    async with state.db_sessionmaker() as db:
        await db.execute(stmt.values(**values))
        await db.commit()


async def _save_progress(state: Any, press_id: int, results: dict[str, Any]) -> None:
    """Save the progress of a press. A failed save does not end the work.

    The store holds the writes of the chunk already, so the work goes on and
    the save of the end state records each result. An error here ended the
    handler before: the press read ``held_back`` for records that the store
    had archived, and the undo left them archived.
    """
    try:
        await _save(state, press_id, results=results, final=None)
    except Exception as exc:  # the end state records the results
        _LOGGER.warning("bulk press %s: the progress was not saved: %r", press_id, exc)


def press_number(state: Any) -> int:
    """The count of the presses that ended in this process.

    A cached read notes it before the read. A different number after the read
    says that a press ended in between, so the answer can be from before the
    press and the cache does not keep it (dogfood of 1.6.3, obs-10).
    """
    return int(getattr(state, "_bulk_press_number", 0))


def _after_press(state: Any) -> None:
    """Drop the caches that a press makes stale: the rule summary and the alerts of Needs you.

    The number of :func:`press_number` goes up first, so a read of the alerts
    that works now does not store its old count.
    """
    from soc_ai.webui import rule_decisions  # noqa: PLC0415 - lazy

    state._bulk_press_number = press_number(state) + 1
    rule_decisions.invalidate(state)
    state._needs_you_alert_cache = None
    # The counts of the page windows of Needs you.
    state._needs_you_alert_window_cache = None


def _archive_models() -> tuple[tuple[Any, ItemType], ...]:
    """The models that hold the archive state, each with the item type of its rows."""
    from soc_ai.store.models import Campaign, Hunt, Investigation, Lead  # noqa: PLC0415 - lazy

    return (
        (Investigation, "investigation"),
        (Lead, "lead"),
        (Campaign, "campaign"),
        (Hunt, "hunt"),
    )


async def _left_archived(state: Any, press_id: int) -> dict[ItemType, list[str]]:
    """The rows that one press archived and that are archived still, by item type.

    The undo of an archive is the restore of these rows (decision 27). The
    results of the press can miss a row: a restart or an error between the
    commit of a chunk and the save of the results.
    """
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    out: dict[ItemType, list[str]] = {}
    async with state.db_sessionmaker() as db:
        for model, item_type in _archive_models():
            ids = (
                await db.scalars(
                    select(model.id).where(
                        model.archived_at.is_not(None), model.archive_press_id == press_id
                    )
                )
            ).all()
            if ids:
                out[item_type] = [str(i) for i in ids]
    return out


async def _sweep_unrecorded(ctx: PressCtx, undo_of: int, items: list[dict[str, Any]]) -> int:
    """Restore the rows that the undone archive press wrote and did not record.

    The sweep comes after the handlers, so it finds only the rows that no
    result of the press names. An intent record names them before the
    restore. When the audit trail refuses that record, the rows stay
    archived and count as ``held_back``, and the press offers its undo
    again. Returns the number of results that the sweep added.
    """
    from soc_ai.store import archive as archive_store  # noqa: PLC0415 - lazy

    left = await _left_archived(ctx.state, undo_of)
    if not left:
        return 0
    keys = [f"{item_type}|{i}" for item_type, ids in left.items() for i in ids]
    try:
        await _intent(
            ctx.state,
            by=ctx.by,
            verb="restore",
            keys=keys,
            head={"undo_of": undo_of, "press_id": ctx.press_id, "unrecorded": True},
        )
    except Exception:  # fail closed: the rows stay archived
        for item_type, ids in left.items():
            items.extend(
                ItemResult(item_type, i, "held_back", "audit_stopped").to_json() for i in ids
            )
        return len(keys)
    added = 0
    for model, item_type in _archive_models():
        wanted = left.get(item_type)
        if not wanted:
            continue
        async with ctx.state.db_sessionmaker() as db:
            written = await archive_store.restore(
                db, model, ids=wanted, press_id=undo_of, by=ctx.by
            )
        for row_id in written:
            items.append(ItemResult(item_type, str(row_id), "done").to_json())
            added += 1
    return added


async def _sweep(ctx: PressCtx, results: dict[str, Any]) -> str | None:
    """The sweep at the end of the undo of an archive press. Returns the cause of an error."""
    undo_of = results.get("undo_of")
    if not isinstance(undo_of, int):
        return None
    try:
        added = await _sweep_unrecorded(ctx, undo_of, results.setdefault("items", []))
    except Exception as exc:  # the press ends, and its undo stays open
        _LOGGER.exception("bulk press %s: the sweep of the undo raised", ctx.press_id)
        await _record(
            ctx.state,
            "bulk_press_failed",
            ctx.by,
            {"press_id": ctx.press_id, "type": "sweep", "error": repr(exc)[:500]},
        )
        return "error"
    results["count"] = int(results.get("count") or 0) + added
    results["total"] = int(results.get("total") or 0) + added
    return None


async def _undo_whole(state: Any, results: dict[str, Any], undo_of: int) -> bool:
    """Whether an undo press reversed all of its press.

    Each target has a result that is ``done`` or ``skipped``, and for an
    archive no row of the press is archived still.
    """
    items: list[dict[str, Any]] = list(results.get("items") or [])
    counts = _counts(items)
    if counts["failed"] + counts["held_back"] + counts["unconfirmed"] > 0:
        return False
    if len(items) < int(results.get("count") or 0):
        return False
    undone = await _press_row(state, undo_of)
    if undone is None or undone.verb != "archive":
        return True
    return not await _left_archived(state, undo_of)


async def _end_of_undo(state: Any, results: dict[str, Any]) -> None:
    """Give the undo back to its press when the undo press left records.

    The undo claims ``undone_at`` on its press at the start, so a second
    undo cannot run beside it. An undo that ends with records left (Stop, a
    failed write, an error, a restart) clears the claim: the press offers
    Undo again, and the next undo takes the records that this one left.
    """
    from sqlalchemy import update  # noqa: PLC0415 - lazy

    from soc_ai.store.models import BulkPress  # noqa: PLC0415 - lazy

    undo_of = results.get("undo_of")
    if not isinstance(undo_of, int):
        return
    if await _undo_whole(state, results, undo_of):
        return
    async with state.db_sessionmaker() as db:
        await db.execute(
            update(BulkPress).where(BulkPress.id == undo_of).values(undone_at=None, undone_by=None)
        )
        await db.commit()
    _LOGGER.info(
        "bulk press %s: the undo left records, so the press offers its undo again", undo_of
    )


def _work_groups(
    targets: list[Target], undo_items: list[ItemResult] | None
) -> dict[str, list[Any]]:
    """The work of a press by type: the targets, or the results that an undo reverts."""
    if undo_items is None:
        return dict(_by_type(targets))
    groups: dict[str, list[Any]] = {}
    for item in undo_items:
        groups.setdefault(item.type, []).append(item)
    return groups


async def _work(
    ctx: PressCtx,
    verb: Verb,
    targets: list[Target],
    *,
    undo_items: list[ItemResult] | None,
    results: dict[str, Any],
    proposal_id: int | None,
) -> dict[str, Any]:
    """The work of one press: each type to its handler, in the order of the types.

    The handler yields one result for each target. A :class:`PressStopped`
    or an error of a handler ends the work: each target that no handler
    reached is ``held_back`` with the cause. The press saves its progress
    after each :data:`_PROGRESS_EVERY` results or :data:`_PROGRESS_SECONDS`
    seconds, and an Acknowledge after each result. Then it saves its end
    state, the end of its proposal and the record ``bulk_press_result``. A
    shutdown that cancels the work saves each result and ends the press as
    ``stopped`` with the cause ``restart`` (:func:`_cancelled`).

    The undo of an archive press ends with a sweep: it restores each row of
    the press that the results of the press do not name
    (:func:`_sweep_unrecorded`). An undo press that leaves records gives the
    undo back to its press (:func:`_end_of_undo`).
    """
    token = BULK_PRESS.set(ctx.press_id)
    items: list[dict[str, Any]] = results.setdefault("items", [])
    cause: str | None = None
    every = 1 if verb == "acknowledge" and undo_items is None else _PROGRESS_EVERY
    groups = _work_groups(targets, undo_items)
    saved_at = time.monotonic()
    try:
        for item_type in ITEM_TYPES:
            group = groups.get(item_type)
            if not group:
                continue
            reached: set[str] = set()
            if cause is None:
                handler = handler_for(item_type)
                if handler is None:
                    for each in group:
                        items.append(
                            ItemResult(item_type, each.id, "skipped", "not_offered").to_json()
                        )
                    continue
                stream = (
                    handler.undo(ctx, verb, group)
                    if undo_items is not None
                    else handler.apply(ctx, verb, group)
                )
                try:
                    async for result in stream:
                        items.append(result.to_json())
                        reached.add(result.id)
                        now = time.monotonic()
                        if len(items) % every == 0 or now - saved_at >= _PROGRESS_SECONDS:
                            await _save_progress(ctx.state, ctx.press_id, results)
                            saved_at = now
                    # A handler that held back its later targets on a
                    # systemic cause states it (PressCtx.halt). The press
                    # ended with no cause before, so the toast dropped the
                    # reason of the failure (dogfood 2026-12-16).
                    if ctx.cause is not None:
                        cause = ctx.cause
                except PressStopped as stop:
                    cause = stop.cause
                except Exception as exc:  # a handler that raised ends the press
                    _LOGGER.exception(
                        "bulk press %s: the %s handler raised", ctx.press_id, item_type
                    )
                    cause = "error"
                    await _record(
                        ctx.state,
                        "bulk_press_failed",
                        ctx.by,
                        {"press_id": ctx.press_id, "type": item_type, "error": repr(exc)[:500]},
                    )
            for each in group:
                if each.id not in reached:
                    status: ItemStatus = "held_back" if cause is not None else "skipped"
                    reason = cause if cause is not None else "not_reached"
                    items.append(ItemResult(item_type, each.id, status, reason).to_json())
        if ctx.stop.is_set() and cause is None:
            cause = "stopped"
        if undo_items is not None and verb == "archive" and cause is None:
            cause = await _sweep(ctx, results)
    except asyncio.CancelledError:
        await _cancelled(ctx, verb, groups, results)
        raise
    finally:
        BULK_PRESS.reset(token)
    await _end_press(ctx, verb, results, cause=cause, proposal_id=proposal_id)
    return results


def _cut_targets(
    verb: str, items: list[dict[str, Any]], left: list[tuple[ItemType, str]]
) -> list[dict[str, Any]]:
    """The results of the targets that a restart left with no result, in the order of the work.

    An Acknowledge works on one target at a time and saves each result. So the
    first target of ``left`` is the one that the restart cut: Security Onion can
    hold its acknowledge, and it is ``unconfirmed`` (P-13). The later targets
    got no write and are ``held_back``. A press that held back a target on a
    systemic cause sent nothing after it. The other verbs write only to the
    store of soc-ai, so each target is ``held_back``.
    """
    cut = verb == "acknowledge" and not any(i.get("status") == "held_back" for i in items)
    out: list[dict[str, Any]] = []
    for n, (item_type, item_id) in enumerate(left):
        if cut and n == 0:
            # An investigation has one alert. The alerts of another type have
            # no count here: some of them can be acknowledged.
            alerts = 1 if item_type == "investigation" else 0
            result = ItemResult(
                item_type, item_id, "unconfirmed", "restart", alerts_unconfirmed=alerts
            )
        else:
            result = ItemResult(item_type, item_id, "held_back", "restart")
        out.append(result.to_json())
    return out


async def _cancelled(
    ctx: PressCtx, verb: Verb, groups: dict[str, list[Any]], results: dict[str, Any]
) -> None:
    """Save a press that a shutdown cancels: each result, and the end as a restart.

    asyncio cancels each task at the end of the loop, so a deploy restart
    ends a press here. Each target with no result gets one with the cause
    ``restart`` (:func:`_cut_targets`). An undo press gives the undo
    back to its press. A failed save leaves the row ``running``, and the
    next read or the start of the process ends it.
    """
    items: list[dict[str, Any]] = results.setdefault("items", [])
    reached = {(str(i.get("type")), str(i.get("id"))) for i in items}
    left = [
        (item_type, str(each.id))
        for item_type in ITEM_TYPES
        for each in groups.get(item_type, [])
        if (item_type, str(each.id)) not in reached
    ]
    items.extend(_cut_targets(verb, items, left))
    results["cause"] = "restart"
    try:
        await _end_of_undo(ctx.state, results)
        await _save(ctx.state, ctx.press_id, results=results, final="stopped")
    except Exception:  # the next read or the start of the process ends the row
        _LOGGER.exception(
            "bulk press %s: soc-ai did not save the results of the cancelled press", ctx.press_id
        )


async def _end_press(
    ctx: PressCtx,
    verb: Verb,
    results: dict[str, Any],
    *,
    cause: str | None,
    proposal_id: int | None,
) -> None:
    """The end of the work of a press.

    The end state, the claim of an undo that left records, the end of the
    proposal, the record ``bulk_press_result`` and the caches.
    """
    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy

    items: list[dict[str, Any]] = results.setdefault("items", [])
    results["cause"] = cause
    results["cause_answered"] = cause == "grid" and ctx.cause_answered
    final = _final_state(items, cause)
    # The undo goes back to its press before the end state. A reader that
    # sees the end of the undo then reads its press with Undo again. The
    # console reads the press at that moment, and the order the other way
    # round showed no Undo now and then (integrated review 2026-12-15).
    await _end_of_undo(ctx.state, results)
    # All writes to the grid are done. The console reads Needs you when it sees
    # the end state, so the old counts go before that state is stored. The call
    # at the end is for a cache that reads the stored end state.
    _after_press(ctx.state)
    await _save(ctx.state, ctx.press_id, results=results, final=final)
    if proposal_id is not None:
        async with ctx.state.db_sessionmaker() as db:
            await action_proposals.finish(
                db,
                proposal_id,
                state={"done": "done", "failed": "failed"}.get(final, "partial"),
                result={
                    "press_id": ctx.press_id,
                    "state": final,
                    **_counts(items),
                    "not_counted": _not_counted(items),
                    "not_counted_note": _not_counted_note(items),
                },
                press_id=ctx.press_id,
            )
    await _record(
        ctx.state,
        "bulk_press_result",
        ctx.by,
        {
            "press_id": ctx.press_id,
            # An undo works with the verb that it reverses. Its records name
            # the verb of its intent record, "restore", and the verb undone
            # (dogfood 2026-12-15: the result read "archive, done 2").
            **(
                {"verb": "restore", "undone_verb": verb}
                if results.get("undo_of") is not None
                else {"verb": verb}
            ),
            "undo_of": results.get("undo_of"),
            "state": final,
            "cause": cause,
            **_counts(items),
            "not_counted": _not_counted(items),
        },
    )
    _after_press(ctx.state)


async def _start(
    app: Any,
    ctx: PressCtx,
    verb: Verb,
    targets: list[Target],
    *,
    undo_items: list[ItemResult] | None,
    results: dict[str, Any],
    proposal_id: int | None,
    background: bool,
) -> None:
    """Run the work in the request, or in a task of this process that Stop can end.

    The press is in the registry of :func:`_running` for the whole work, in
    the request too (:func:`_new_press` put it there). A second reader then
    reads it as ``running``, its undo answers 409 ``press_running``, and Stop
    reaches it between two chunks.
    """
    registry = _running(app.state)
    work = _work(
        ctx, verb, targets, undo_items=undo_items, results=results, proposal_id=proposal_id
    )
    if not background:
        registry[ctx.press_id] = (asyncio.current_task(), ctx.stop)
        try:
            await work
        finally:
            registry.pop(ctx.press_id, None)
        return

    async def guarded() -> None:
        try:
            await work
        except Exception:  # the task has no caller to raise to
            _LOGGER.exception("bulk press %s: the background work raised", ctx.press_id)
            try:
                await _end_of_undo(app.state, results)
                await _save(app.state, ctx.press_id, results=results, final="failed")
            except Exception:  # the next read ends the press as a restart
                _LOGGER.exception("bulk press %s: the end state was not saved", ctx.press_id)
        finally:
            registry.pop(ctx.press_id, None)

    try:
        task = asyncio.create_task(guarded())
    except BaseException:
        work.close()
        registry.pop(ctx.press_id, None)
        raise
    registry[ctx.press_id] = (task, ctx.stop)


async def _new_press(app_state: Any, stop: asyncio.Event, /, **fields: Any) -> int:
    """Write the row of a press in the state ``running``. Returns its id.

    The press goes into the registry of :func:`_running` before the commit,
    so no reader sees the row as ``running`` with no work in this process.
    :func:`read_press` would end such a row as a restart. The id is never the
    id of an earlier press, also after a restore (:mod:`soc_ai.store.ids`).
    """
    from soc_ai.store.ids import add_with_next_id  # noqa: PLC0415 - lazy
    from soc_ai.store.models import BulkPress  # noqa: PLC0415 - lazy

    registry = _running(app_state)
    async with app_state.db_sessionmaker() as db:
        row = await add_with_next_id(db, BulkPress, **fields)
        press_id = int(row.id)
        registry[press_id] = (None, stop)
        try:
            await db.commit()
        except BaseException:
            registry.pop(press_id, None)
            raise
    return press_id


async def execute(
    app: Any,
    caller: Caller,
    *,
    token: str,
    verb: Verb,
    expected: int,
    reason: str = "",
    note: str = "",
    options: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Claim the frozen scope and press the verb. Returns the status and the press answer.

    The order: the checks, the claim, the intent record ``bulk_press_made``,
    the press row, the work, the record ``bulk_press_result``. ``expected``
    must equal ``applies`` of the plan of the verb. A failed intent record
    puts the proposal back to open and answers 503 ``audit_stopped`` with
    zero writes. An Acknowledge press, and a press of more than
    :data:`SYNC_CAP` records, answers 202 and works in the background.

    Raises :class:`BulkRefusal` with the status and the reason of a refusal.
    """
    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy
    from soc_ai.webui.bulk_writes import STORE_CAP, SYNC_CAP  # noqa: PLC0415 - lazy

    state = app.state
    by = caller.username
    async with state.db_sessionmaker() as db:
        row = await action_proposals.by_token(db, token)
    if row is None:
        raise BulkRefusal(403, "bad_token", _HINT_BAD_TOKEN)
    if row.created_by != action_proposals.owner_key(by):
        raise BulkRefusal(403, "not_yours", _HINT_NOT_YOURS)
    plan = next((p for p in row.plans or [] if p.get("verb") == verb), None)
    if plan is None:
        raise BulkRefusal(422, "verb_not_offered", _HINT_NOT_OFFERED)
    if expected > STORE_CAP:
        raise BulkRefusal(422, "over_cap", _HINT_OVER_CAP.format(cap=STORE_CAP))
    applies = expected_applies(plan, options)
    if expected != applies:
        raise BulkRefusal(
            409, "count_changed", _HINT_COUNT_CHANGED.format(expected=expected, applies=applies)
        )
    async with state.db_sessionmaker() as db:
        claimed = await action_proposals.claim(db, row.id, token, by=by)
    if claimed != "ok":
        refusal = {
            "bad_token": (403, _HINT_BAD_TOKEN),
            "not_yours": (403, _HINT_NOT_YOURS),
            "expired": (410, _HINT_EXPIRED),
            "already_used": (409, _HINT_ALREADY_USED),
        }[claimed]
        raise BulkRefusal(refusal[0], claimed, refusal[1])

    params = row.params if isinstance(row.params, dict) else {}
    targets = [Target.from_json(t) for t in row.targets or []]
    flt = BulkFilter.model_validate(params.get("filter") or {})
    try:
        await _intent(
            state,
            by=by,
            verb=verb,
            keys=[t.key for t in targets],
            head={
                "proposal_id": row.id,
                "source": row.source,
                "scope": params.get("scope"),
                "expected": expected,
                "reason": reason,
                "digest": row.digest,
                "filter": params.get("filter"),
            },
        )
    except Exception:  # fail closed: any failed intent record stops the press
        async with state.db_sessionmaker() as db:
            await action_proposals.reopen(db, row.id)
        raise BulkRefusal(503, "audit_stopped", _HINT_AUDIT) from None

    results: dict[str, Any] = {
        "items": [],
        "count": len(targets),
        "total": int(params.get("total") or len(targets)),
        "alerts_planned": alerts_planned(plan, options),
        "can_undo": bool(plan.get("can_undo", True)),
        "cause": None,
        PARTS_KEY: True,
    }
    stop = asyncio.Event()
    press_id = await _new_press(
        state,
        stop,
        proposal_id=row.id,
        verb=verb,
        by=by[:64],
        at=_utcnow(),
        reason=reason[:255],
        note=note,
        options=dict(options or {}),
        state="running",
        results=results,
    )
    ctx = PressCtx(
        state=state,
        app=app,
        caller=caller,
        by=by,
        press_id=press_id,
        reason=reason,
        note=note,
        options=dict(options or {}),
        flt=flt,
        stop=stop,
    )
    background = verb == "acknowledge" or applies > SYNC_CAP
    await _start(
        app,
        ctx,
        verb,
        targets,
        undo_items=None,
        results=results,
        proposal_id=row.id,
        background=background,
    )
    fresh = await read_press(state, press_id)
    assert fresh is not None
    return (202 if background else 200), fresh


def expected_applies(plan: dict[str, Any], options: dict[str, Any] | None) -> int:
    """The count that a press must send in ``expected`` for one plan and its options.

    ``applies`` of the plan, plus ``adds_items`` of each option of the plan
    that the press turns on. A handler states the effect of an option in the
    plan, for example ``{"include_weak": {"adds_items": 14, "adds_alerts": 214}}``.
    The console computes the same sum for the label of the button.
    """
    total = int(plan.get("applies") or 0)
    offered = plan.get("options") or {}
    for key, value in (options or {}).items():
        extra = offered.get(key) if isinstance(offered, dict) else None
        if value and isinstance(extra, dict):
            total += int(extra.get("adds_items") or 0)
    return total


def alerts_planned(plan: dict[str, Any], options: dict[str, Any] | None) -> int | None:
    """The alerts that a press plans for one plan and its options.

    ``alerts`` of the plan, plus ``adds_alerts`` of each option of the plan
    that the press turns on and that is not off with a sentence. The label of
    the button adds the same numbers (``planCount`` of the bulk bar). The
    progress line read "Acknowledged 3 of 1 alert." for a press with
    ``include_weak`` (integrated review 2026-12-15). None when the plan
    counts no alert.
    """
    alerts = plan.get("alerts")
    if not isinstance(alerts, int) or isinstance(alerts, bool):
        return None
    offered = plan.get("options") or {}
    for key, value in (options or {}).items():
        extra = offered.get(key) if isinstance(offered, dict) else None
        if value and isinstance(extra, dict) and not extra.get("disabled"):
            alerts += int(extra.get("adds_alerts") or 0)
    return alerts


async def _press_row(state: Any, press_id: int) -> Any:
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import BulkPress  # noqa: PLC0415 - lazy

    async with state.db_sessionmaker() as db:
        found = await db.execute(
            select(BulkPress)
            .where(BulkPress.id == press_id)
            .execution_options(populate_existing=True)
        )
        return found.scalar_one_or_none()


async def _unreached(
    state: Any, row: Any, items: list[dict[str, Any]]
) -> list[tuple[ItemType, str]]:
    """The targets of a press with no result in ``items``, in the order of the work.

    The targets of a press are the frozen targets of its proposal. The
    targets of an undo press are the records that its press changed. The
    list holds at most as many targets as the press did not reach.
    """
    from soc_ai.store import action_proposals  # noqa: PLC0415 - lazy

    targets: list[tuple[ItemType, str]] = []
    if row.undo_of is not None:
        undone = await _press_row(state, int(row.undo_of))
        done = (undone.results or {}).get("items") if undone is not None else None
        targets = [
            (i["type"], str(i["id"]))
            for i in done or []
            if isinstance(i, dict) and i.get("status") == "done"
        ]
    elif row.proposal_id is not None:
        async with state.db_sessionmaker() as db:
            proposal = await action_proposals.get(db, int(row.proposal_id))
        frozen = proposal.targets if proposal is not None else None
        targets = [
            (t["type"], str(t["id"]))
            for t in frozen or []
            if isinstance(t, dict) and t.get("type") in ITEM_TYPES
        ]
    reached = {(str(i.get("type")), str(i.get("id"))) for i in items}
    left = [t for t in targets if t not in reached]
    left.sort(key=lambda t: ITEM_TYPES.index(t[0]))  # the order of _work
    missing = max(0, int((row.results or {}).get("count") or 0) - len(items))
    return left[:missing]


async def read_press(
    state: Any, press_id: int, *, viewer: str | None = None
) -> dict[str, Any] | None:
    """One press with its progress, or None.

    A press that reads ``running`` with no work in this process lost its
    work on a restart. It becomes ``stopped`` with the cause ``restart``. An
    undo press that a restart cut short gives the undo back to its press
    (:func:`_end_of_undo`).
    """
    row = await _press_row(state, press_id)
    if row is None:
        return None
    return press_out(await _settled(state, row), viewer=viewer)


async def _settled(state: Any, row: Any) -> Any:
    """The press row after the restart rule.

    A row that reads ``running`` with no work in this process lost its work
    on a restart. It becomes ``stopped`` with the cause ``restart``, each
    target with no result gets one (:func:`_unreached`, :func:`_cut_targets`),
    and an undo press gives the undo back to its press (:func:`_end_of_undo`).
    Each route that reads a press applies the rule first, so the list, the
    undo and Stop state one fact.
    """
    if row.state != "running" or row.id in _running(state):
        return row
    # The work saves its end state, then it leaves the registry. A row that a
    # reader read before that save and checked after it reads "running" with
    # no work: the reader ended a done press as a restart and lost its
    # results (recheck 2026-12-16, finding 13). The row read after the check
    # holds the end state of such a press.
    fresh = await _press_row(state, row.id)
    if fresh is None or fresh.state != "running":
        return fresh if fresh is not None else row
    row = fresh
    results = dict(row.results or {})
    results["cause"] = results.get("cause") or "restart"
    items = list(results.get("items") or [])
    items.extend(_cut_targets(row.verb, items, await _unreached(state, row, items)))
    results["items"] = items
    if row.undo_of is not None:
        await _end_of_undo(state, {**results, "undo_of": row.undo_of})
    # The save of the restart applies to a row that still reads "running".
    await _save(state, row.id, results=results, final="stopped", only_running=True)
    return await _press_row(state, row.id)


async def end_orphans(state: Any) -> int:
    """End each press that the last process left ``running``. Returns the count.

    The start of the process calls it (``main._reap_orphans_at_startup``):
    no press of this process works yet, so each such row lost its work.
    """
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import BulkPress  # noqa: PLC0415 - lazy

    async with state.db_sessionmaker() as db:
        rows = list((await db.scalars(select(BulkPress).where(BulkPress.state == "running"))).all())
    for row in rows:
        await _settled(state, row)
    return len(rows)


async def list_presses(
    state: Any,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 50,
    viewer: str | None = None,
) -> list[dict[str, Any]]:
    """The presses, newest first, inside the window when one is given (naive UTC bounds)."""
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import BulkPress  # noqa: PLC0415 - lazy

    stmt = select(BulkPress).order_by(BulkPress.at.desc(), BulkPress.id.desc())
    if since is not None:
        stmt = stmt.where(BulkPress.at >= since)
    if until is not None:
        stmt = stmt.where(BulkPress.at <= until)
    async with state.db_sessionmaker() as db:
        rows = list((await db.scalars(stmt.limit(max(1, min(limit, 200))))).all())
    return [press_out(await _settled(state, row), viewer=viewer) for row in rows]


async def stop_press(state: Any, press_id: int) -> dict[str, Any]:
    """Stop a press that works now, in the background or in the request.

    The work ends at its next check: before the next chunk or the next
    replay of a route.
    """
    row = await _press_row(state, press_id)
    if row is None:
        raise BulkRefusal(404, "press_not_found", _HINT_NO_PRESS)
    row = await _settled(state, row)
    running = _running(state).get(press_id)
    if row.state != "running" or running is None:
        raise BulkRefusal(409, "press_not_running", _HINT_NOT_RUNNING)
    running[1].set()
    found = await read_press(state, press_id)
    assert found is not None
    return found


async def undo_press(app: Any, caller: Caller, press_id: int) -> tuple[int, dict[str, Any]]:
    """Reverse a press of a store verb. Returns the status and the answer of the undo press.

    The undo is a new press with ``undo_of`` and the verb ``restore``. Each
    handler reverses its own write and skips a record that changed after the
    press: a row that a later press archived stays archived. An Acknowledge
    press and a restore press have no undo (409 ``press_not_reversible``).
    One claim on the press row (``undone_at``) makes the undo one-time. The
    intent record comes before the first write, and a failed record answers
    503 ``audit_stopped`` with zero writes.

    An undo press that left records gave the claim back (:func:`_end_of_undo`).
    The next undo then takes only the records that no earlier undo press of
    this press restored. The undo of an archive also takes each row that the
    press archived and did not record (:func:`_sweep_unrecorded`).
    """
    from sqlalchemy import update  # noqa: PLC0415 - lazy

    from soc_ai.store.models import BulkPress  # noqa: PLC0415 - lazy
    from soc_ai.webui.bulk_writes import SYNC_CAP  # noqa: PLC0415 - lazy

    state = app.state
    row = await _press_row(state, press_id)
    if row is None:
        raise BulkRefusal(404, "press_not_found", _HINT_NO_PRESS)
    row = await _settled(state, row)
    if row.state == "running":
        raise BulkRefusal(409, "press_running", _HINT_RUNNING)
    if row.verb == "acknowledge":
        raise BulkRefusal(409, "press_not_reversible", _HINT_NO_UNDO_ACK)
    results: dict[str, Any] = row.results if isinstance(row.results, dict) else {}
    if row.verb == "restore" or row.undo_of is not None or not results.get("can_undo", True):
        raise BulkRefusal(409, "press_not_reversible", _HINT_NO_UNDO_RESTORE)
    if row.undone_at is not None:
        raise BulkRefusal(409, "already_undone", _HINT_UNDONE)
    if is_personal(row) and caller.username != row.by:
        raise BulkRefusal(403, "not_yours", _HINT_NOT_YOURS)
    restored = await _restored_by_undos(state, press_id)
    done = [
        ItemResult.from_json(i)
        for i in results.get("items") or []
        if i.get("status") == "done" and f"{i.get('type')}|{i.get('id')}" not in restored
    ]
    keys = {f"{i.type}|{i.id}" for i in done}
    unrecorded = 0
    if row.verb == "archive":
        left = await _left_archived(state, press_id)
        unrecorded = sum(1 for t, ids in left.items() for i in ids if f"{t}|{i}" not in keys)
    if not done and not unrecorded:
        raise BulkRefusal(409, "nothing_to_undo", _HINT_NOTHING)
    by = caller.username
    async with state.db_sessionmaker() as db:
        claimed = await db.execute(
            update(BulkPress)
            .where(BulkPress.id == press_id, BulkPress.undone_at.is_(None))
            .values(undone_at=_utcnow(), undone_by=by[:64])
            .execution_options(synchronize_session=False)
        )
        await db.commit()
    if getattr(claimed, "rowcount", 0) != 1:
        raise BulkRefusal(409, "already_undone", _HINT_UNDONE)
    try:
        await _intent(
            state,
            by=by,
            verb="restore",
            keys=[f"{i.type}|{i.id}" for i in done],
            head={"undo_of": press_id, "undone_verb": row.verb, "proposal_id": row.proposal_id},
        )
    except Exception:  # fail closed: any failed intent record stops the press
        async with state.db_sessionmaker() as db:
            await db.execute(
                update(BulkPress)
                .where(BulkPress.id == press_id)
                .values(undone_at=None, undone_by=None)
            )
            await db.commit()
        raise BulkRefusal(503, "audit_stopped", _HINT_AUDIT) from None
    undo_results: dict[str, Any] = {
        "items": [],
        "count": len(done),
        "total": len(done),
        "alerts_planned": None,
        "can_undo": False,
        "cause": None,
        "undo_of": press_id,
    }
    stop = asyncio.Event()
    undo_id = await _new_press(
        state,
        stop,
        proposal_id=None,
        verb="restore",
        by=by[:64],
        at=_utcnow(),
        reason=row.reason or "",
        note="",
        options={},
        state="running",
        results=undo_results,
        undo_of=press_id,
    )
    ctx = PressCtx(
        state=state,
        app=app,
        caller=caller,
        by=by,
        press_id=undo_id,
        reason=row.reason or "",
        note="",
        options={},
        flt=BulkFilter(),
        stop=stop,
        undo_of=press_id,
    )
    background = len(done) + unrecorded > SYNC_CAP
    await _start(
        app,
        ctx,
        row.verb,
        [],
        undo_items=done,
        results=undo_results,
        proposal_id=None,
        background=background,
    )
    fresh = await read_press(state, undo_id)
    assert fresh is not None
    return (202 if background else 200), fresh


async def _restored_by_undos(state: Any, press_id: int) -> set[str]:
    """The ``type|id`` keys that the earlier undo presses of one press restored."""
    from sqlalchemy import select  # noqa: PLC0415 - lazy

    from soc_ai.store.models import BulkPress  # noqa: PLC0415 - lazy

    async with state.db_sessionmaker() as db:
        rows = (
            await db.scalars(select(BulkPress.results).where(BulkPress.undo_of == press_id))
        ).all()
    out: set[str] = set()
    for results in rows:
        items = results.get("items") if isinstance(results, dict) else None
        for item in items or []:
            if item.get("status") == "done":
                out.add(f"{item.get('type')}|{item.get('id')}")
    return out


__all__ = [
    "ALERT_PARTS",
    "AUDIT_KINDS",
    "INTENT_CHUNK",
    "ITEM_TYPES",
    "NARROWING_FIELDS",
    "PARTS_KEY",
    "PLAN_BUDGET",
    "SAMPLE_SIZE",
    "SCOPES",
    "SCOPE_TYPES",
    "VERBS",
    "Budget",
    "BulkFilter",
    "BulkRefusal",
    "Frozen",
    "Handler",
    "ItemResult",
    "ItemStatus",
    "ItemType",
    "Plan",
    "PressCtx",
    "PressState",
    "PressStopped",
    "Scope",
    "Target",
    "Verb",
    "alerts_planned",
    "applies_filter",
    "end_orphans",
    "execute",
    "expected_applies",
    "filter_gap",
    "freeze",
    "full_budget",
    "handler_for",
    "list_presses",
    "plan_budget",
    "press_out",
    "preview_read",
    "read_press",
    "register",
    "registered",
    "stop_press",
    "undo_press",
    "unregister",
]
