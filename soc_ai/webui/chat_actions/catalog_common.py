"""The shared parts of the area catalogs: the parameter base, the target reads and the builds.

Each area catalog (``catalog_alerts``, ``catalog_investigations`` and the
others) registers its actions with :func:`act`. The helpers here keep one
form for every action:

* The parameters derive from :class:`Params`, which forbids an extra field.
  A field names its grounding kind with :func:`id_field`, :func:`value_field`
  or :func:`count_field`. A text that the route stores is a value: the gate
  needs it as a literal in the message of the operator.
* The target of an action is a :class:`~.registry.TargetSpec`.
  :func:`view_target` reads each record through a read view of
  :mod:`~.views`. :func:`echo_target` names the target from the parameters
  with no read. :func:`lookup_target` finds the id of a record by its name in
  a list route. :func:`get_target` reads each record from its own route. A
  target read can drop a record that the press would not change (``keep``),
  and the sample title of a card states each option of the press
  (``title_of``), so the operator can check the card.
* An action applies in the general chat and in the chat whose subject is
  the record type of its target (:func:`scopes_for`). The id of the chat
  stands in for a missing id only in the chat of the same record type.
* The build of an action is :func:`per_target`: one replay of the route for
  each frozen target. A target id with two parts is ``first#second``.
  The undo of a card replays its undo action over the targets of the calls
  that landed, so the build of an undo action reads ``frozen.ids`` first.

A target read never writes. It replays a GET route of the console with the
credentials of the operator, so the card states what the operator can see.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from pydantic_core import PydanticUndefined

from soc_ai.webui.chat_actions.grounding import ground_kind, normalize, read_window, word_hits
from soc_ai.webui.chat_actions.registry import (
    SCOPE_KINDS,
    ActionRole,
    ChatAction,
    FrozenAction,
    InnerCall,
    RequestCheck,
    Resolved,
    Stakes,
    TargetSpec,
    register,
)

# Every chat scope of the console.
ALL_SCOPES: frozenset[str] = frozenset(SCOPE_KINDS)
# The chat scope whose subject is a record of each type. The id of such a
# chat is the id of a record of that type. A campaign, a rule, a user and a
# setting have no chat of their own.
SCOPE_OF: dict[str, str] = {
    "investigation": "investigation",
    "lead": "lead",
    "hunt": "hunt",
    "host": "host",
}
# The separator of a target id with two parts: ``12#01JABC`` for a campaign
# and an investigation of it. No id of the store holds it.
SEP = "#"
# The most sample rows of a card.
SAMPLE_SIZE = 5
# The most starts of model work from one card: the bound of the bulk routes
# (``routes_lead_bulk.LEAD_BULK_HUNT_CAP`` and the start cap of the rehunt
# routes). Each start runs the model at the same time.
START_MAX = 3
# The refusal of a window that the route of the action cannot take.
WINDOW_FORM = "window_not_supported"
# The slack of a check of the longest window: the gate and the check read the
# clock at two moments.
_WINDOW_SLACK = timedelta(minutes=1)

Build = Callable[[FrozenAction], list[InnerCall]]
IdsOf = Callable[[Any], list[str]]
TitleOf = Callable[[Mapping[str, Any], BaseModel], str]

# A text of the operator: at least one character that is not a space. An
# empty text stands in each message, so the gate cannot ground it.
NON_BLANK = r"\S"
Text = Annotated[str, StringConstraints(min_length=1, pattern=NON_BLANK)]


class Params(BaseModel):
    """The base of each parameter model of a catalog: no extra field."""

    model_config = ConfigDict(extra="forbid")


class NoParams(Params):
    """An action with no parameter."""


def _field(kind: str, default: Any, kw: dict[str, Any]) -> Any:
    if "default_factory" in kw:
        return Field(json_schema_extra={"grounding": kind}, **kw)
    return Field(default, json_schema_extra={"grounding": kind}, **kw)


def id_field(default: Any = PydanticUndefined, **kw: Any) -> Any:
    """A record id. The gate needs it in the message, or it equals the subject of the chat."""
    return _field("id", default, kw)


def value_field(default: Any = PydanticUndefined, **kw: Any) -> Any:
    """A name, a text or an address. The gate needs it as a literal in the message."""
    return _field("value", default, kw)


def text_field(default: Any = PydanticUndefined, **kw: Any) -> Any:
    """A text of the operator with at least one character that is not a space.

    The gate finds an empty text in each message, so a blank value would
    pass with no word of the operator. A route that clears a value has its
    own action.
    """
    kw.setdefault("min_length", 1)
    kw.setdefault("pattern", NON_BLANK)
    return _field("value", default, kw)


def count_field(default: Any = PydanticUndefined, **kw: Any) -> Any:
    """A number. The gate needs it in the message, outside a window clause."""
    return _field("count", default, kw)


def scopes_for(target: TargetSpec | None) -> frozenset[str]:
    """The general chat, and the chat whose subject is the record type of the target."""
    kind = SCOPE_OF.get(target.record_type) if target is not None else None
    return frozenset({"general", kind} if kind else {"general"})


def act(
    action_id: str,
    method: str,
    path: str,
    *,
    label: str,
    note: str,
    params: type[BaseModel],
    build: Build,
    verbs: tuple[str, ...],
    target: TargetSpec | None = None,
    stakes: Stakes = "store",
    undo: str | None = None,
    role: ActionRole = "analyst",
    enum_words: Mapping[str, tuple[str, ...]] | None = None,
    request_check: RequestCheck | None = None,
    describe: Callable[[BaseModel], str] | None = None,
) -> ChatAction:
    """Register one action of a catalog with the defaults of the catalogs.

    The scopes come from the target (:func:`scopes_for`). In the chat of
    another record type, the id of the chat could ground an id or a value
    of this action that the operator did not type.
    """
    scopes = scopes_for(target)
    return register(
        ChatAction(
            id=action_id,
            method=method,
            path=path,
            label=label,
            note=note,
            params=params,
            target=target,
            build=build,
            stakes=stakes,
            undo=undo,
            role=role,
            scopes=scopes,
            verbs=verbs,
            enum_words=dict(enum_words or {}),
            request_check=request_check,
            describe=describe,
        )
    )


# ── ids ───────────────────────────────────────────────────────────────────────


def join_id(*parts: Any) -> str:
    """One target id from its parts: ``12#01JABC``."""
    return SEP.join(str(p) for p in parts)


def split_id(target: str, parts: int) -> list[str]:
    """The parts of a target id, padded with empty parts."""
    found = str(target).split(SEP, max(0, parts - 1))
    return [*found, *([""] * (parts - len(found)))]


def seg(part: Any) -> str:
    """One path segment, quoted."""
    return quote(str(part), safe="")


def rule_key(rule_name: str) -> str:
    """The ``ruleKey`` of the API: the rule name in base64url with no padding.

    The same form as :func:`soc_ai.webui.rule_decisions.rule_key`. A test
    pins the equality.
    """
    return base64.urlsafe_b64encode(rule_name.encode("utf-8")).decode("ascii").rstrip("=")


def listed(value: Any) -> list[str]:
    """The non-empty items of a list parameter or a single parameter, as text."""
    if value is None:
        return []
    items = value if isinstance(value, list | tuple | set | frozenset) else [value]
    return list(dict.fromkeys(str(v) for v in items if v is not None and str(v).strip()))


def words_of(value: Any) -> str:
    """An option value in words for a card: ``false_positive`` is ``false positive``."""
    if isinstance(value, list | tuple | set | frozenset):
        return ", ".join(words_of(v) for v in value)
    return str(value).replace("_", " ")


def titled(title: str, *parts: str) -> str:
    """A sample title with the values of the press: ``casey: role admin``."""
    shown = [p for p in parts if p]
    if not shown:
        return title
    return f"{title}: {', '.join(shown)}" if title else ", ".join(shown)


def param_ids(model: BaseModel) -> list[str]:
    """The values of the first id parameter that holds one, as text."""
    for name, info in type(model).model_fields.items():
        if ground_kind(name, info.annotation, info.json_schema_extra) != "id":
            continue
        found = listed(getattr(model, name))
        if found:
            return found
    return []


def scope_or(ctx: Any, kind: str, found: list[str]) -> list[str]:
    """``found``, or the subject of the chat when the chat is of ``kind`` and found is empty."""
    if found:
        return found
    if getattr(ctx, "scope_kind", None) == kind and getattr(ctx, "scope_key", None):
        return [str(ctx.scope_key)]
    return []


def wire_time(value: datetime | None) -> str | None:
    """A time as the routes take it: ISO 8601 in UTC with ``Z``."""
    if value is None:
        return None
    at = value.astimezone(UTC) if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def days_since(
    since: datetime | None, *, low: int, high: int, default: int, now: datetime | None = None
) -> int:
    """The whole days from ``since`` to now, rounded up, held inside ``low`` and ``high``.

    The gate and the target read take the clock at two moments, so the span
    loses :data:`_WINDOW_SLACK` first: "the last 1 day" stays one day.
    """
    if since is None:
        return default
    at = since.astimezone(UTC) if since.tzinfo is not None else since.replace(tzinfo=UTC)
    span = max(timedelta(0), (now if now is not None else datetime.now(UTC)) - at - _WINDOW_SLACK)
    days = span.days + (1 if span.seconds or span.microseconds else 0)
    return max(low, min(high, days))


# ── the builds ────────────────────────────────────────────────────────────────


def targets_of(frozen: FrozenAction, ids_of: IdsOf | None = None) -> list[str]:
    """The frozen targets, or the targets that the parameters name.

    An undo action reads the targets of the calls that landed. A target read
    with no read view freezes its targets too, so ``ids_of`` is the last
    source.
    """
    if frozen.ids:
        return [str(i) for i in frozen.ids if str(i)]
    return ids_of(frozen.params) if ids_of is not None else []


def per_target(
    method: str,
    template: str,
    *,
    body: Callable[[FrozenAction, str], Any] | None = None,
    ids_of: IdsOf | None = None,
    wait_background: bool = False,
) -> Build:
    """One replay for each target. ``template`` holds ``{0}`` and ``{1}`` for the parts of an id.

    A target with two parts can fill a path with one placeholder: the host of
    ``192.0.2.5#os`` fills the path, and the body reads the field.
    """
    parts = template.count("{")

    def build(frozen: FrozenAction) -> list[InnerCall]:
        calls: list[InnerCall] = []
        for target in targets_of(frozen, ids_of):
            path = (
                template.format(*[seg(p) for p in split_id(target, max(parts, 2))])
                if parts
                else template
            )
            calls.append(
                InnerCall(
                    method,
                    path,
                    json=body(frozen, target) if body is not None else None,
                    wait_background=wait_background,
                    target=target,
                )
            )
        return calls

    return build


def all_at_once(
    method: str,
    path: str,
    *,
    body: Callable[[FrozenAction, list[str]], Any],
    ids_of: IdsOf | None = None,
) -> Build:
    """One replay for all targets: a route that takes a list of ids.

    The call names its targets joined with :data:`SEP`, so the undo of a card
    reads the same ids back from the one call that landed.
    """

    def build(frozen: FrozenAction) -> list[InnerCall]:
        targets = [part for t in targets_of(frozen, ids_of) for part in t.split(SEP) if part]
        if not targets:
            return []
        return [InnerCall(method, path, json=body(frozen, targets), target=SEP.join(targets))]

    return build


def fixed_call(
    method: str, path: str, *, body: Callable[[FrozenAction], Any] | None = None
) -> Build:
    """One replay of a route with no target: a start, a stop or a setting."""

    def build(frozen: FrozenAction) -> list[InnerCall]:
        return [InnerCall(method, path, json=body(frozen) if body is not None else None)]

    return build


# ── the target reads ──────────────────────────────────────────────────────────


class ReadFailed(RuntimeError):
    """A target read that did not answer. The proposal refuses with ``resolve_failed``."""


async def get_json(ctx: Any, path: str, *, query: dict[str, Any] | None = None) -> tuple[int, Any]:
    """Replay one GET route with the credentials of the turn."""
    from soc_ai.webui.chat_actions import views  # noqa: PLC0415 - views imports propose
    from soc_ai.webui.inproc import call_route  # noqa: PLC0415 - lazy

    app = views.app_of(ctx)
    if app is None:
        raise ReadFailed("no app for the replay")
    return await call_route(app, ctx.caller, "GET", path, query=query)


# The event time of a sample row that a catalog names. The card shows no time.
NO_TIME: str | None = None


# The longest text of a sample line that a card shows from a parameter.
DESCRIBE_MAX = 200


def clip(text: Any, size: int = DESCRIBE_MAX) -> str:
    """A text parameter for one sample line: whole, or its first whole sentence when long.

    The line cut a text in the middle of a sentence, and the console never
    cuts a sentence (range test of 2026-12-21, CHAT2-15). A first sentence
    that is long stays whole too. The console wraps it.
    """
    from soc_ai.hunting.hunt_words import first_sentence  # noqa: PLC0415 - lazy

    value = str(text or "").strip()
    if len(value) <= size:
        return value
    return first_sentence(value) or value


def every_words(minutes: int) -> str:
    """An interval as words: 1440 is "Every 1 day", 120 is "Every 2 hours"."""
    for size, one, many in ((1440, "day", "days"), (60, "hour", "hours")):
        if minutes % size == 0:
            n = minutes // size
            return f"Every {n} {one if n == 1 else many}"
    return f"Every {minutes} {'minute' if minutes == 1 else 'minutes'}"


def sample_row(record_type: str, item_id: str, title: str) -> dict[str, Any]:
    """One sample row of a card: a record that the catalog names, with no event time.

    The sample of a bulk card holds the event time of each record. An action
    of a catalog names its target, and the target read holds no time.
    """
    return {"type": record_type, "id": item_id, "title": title, "event_at": NO_TIME}


def _sample(record_type: str, rows: Iterable[tuple[str, str]]) -> tuple[dict[str, Any], ...]:
    return tuple(
        sample_row(record_type, item_id, title) for item_id, title in list(rows)[:SAMPLE_SIZE]
    )


def echo_target(
    record_type: str,
    ids_of: Callable[[Any, BaseModel], list[str]],
    title_of: Callable[[BaseModel, str], str],
    *,
    max_targets: int = 1,
) -> TargetSpec:
    """A target that the parameters name, with no read. The card shows what the press changes.

    ``ids_of(ctx, params)`` gives the target ids. ``title_of`` gives the line
    of each sample row from the values of the operator.
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        ids = ids_of(ctx, params)
        return Resolved(
            ids=tuple(ids),
            count=len(ids),
            sample=_sample(record_type, ((i, title_of(params, i)) for i in ids)),
        )

    return TargetSpec(record_type, "", "ids", max_targets, resolve=resolve)


def lookup_target(
    record_type: str,
    list_path: str,
    rows_of: Callable[[Any], list[Mapping[str, Any]]],
    *,
    wanted: Callable[[BaseModel], list[str]],
    match_key: str,
    title_key: str | None = None,
    id_key: str = "id",
    keep: Callable[[Mapping[str, Any], BaseModel], bool] | None = None,
    title_of: TitleOf | None = None,
    max_targets: int = 1,
    same: Callable[[str], str] | None = None,
) -> TargetSpec:
    """A target found by its name in a list route: a user by name, a template by name.

    The read replays ``list_path`` and keeps each row whose ``match_key``
    equals a wanted name, case folded. ``keep`` drops a row that the press
    would not change, for example a user who is disabled already.
    ``title_of`` gives the sample title from the row and the parameters.
    ``same`` maps a name and a stored value to the form that the compare
    reads, for example a domain suffix with no leading dot.
    """

    def key(value: str) -> str:
        text = normalize(value).strip()
        return same(text) if same is not None else text

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        names = {key(n) for n in wanted(params) if n}
        if not names:
            return Resolved()
        status, body = await get_json(ctx, list_path)
        if status != 200:
            raise ReadFailed(f"GET {list_path} answered {status}")
        found: list[tuple[str, str]] = []
        for row in rows_of(body):
            if key(str(row.get(match_key) or "")) not in names:
                continue
            if row.get(id_key) is None or (keep is not None and not keep(row, params)):
                continue
            title = str(row.get(title_key or match_key) or "")
            found.append((str(row[id_key]), title_of(row, params) if title_of else title))
        found = list(dict.fromkeys(found))
        return Resolved(
            ids=tuple(i for i, _t in found),
            count=len(found),
            sample=_sample(record_type, found),
        )

    return TargetSpec(record_type, "", "ids", max_targets, resolve=resolve)


def get_target(
    record_type: str,
    get_path: str,
    ids_of: Callable[[Any, BaseModel], list[str]],
    *,
    title_keys: Sequence[str] = ("title", "name"),
    keep: Callable[[Mapping[str, Any], BaseModel], bool] | None = None,
    title_of: TitleOf | None = None,
    max_targets: int = 1,
) -> TargetSpec:
    """A target read from its own route. A record that answers 404 is no target.

    ``get_path`` holds ``{0}`` for the first part of the id. ``keep`` drops a
    record that the press would not change. ``title_of`` gives the sample
    title from the record and the parameters.
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        found: list[tuple[str, str]] = []
        for item in ids_of(ctx, params)[: max_targets + 1]:
            status, body = await get_json(ctx, get_path.format(seg(split_id(item, 1)[0])))
            if status in (404, 422):
                continue
            if status != 200 or not isinstance(body, Mapping):
                raise ReadFailed(f"GET {get_path} answered {status}")
            if keep is not None and not keep(body, params):
                continue
            title = next((str(body[k]) for k in title_keys if body.get(k)), "")
            found.append((item, title_of(body, params) if title_of else title))
        return Resolved(
            ids=tuple(i for i, _t in found),
            count=len(found),
            sample=_sample(record_type, found),
        )

    return TargetSpec(record_type, "", "ids", max_targets, resolve=resolve)


def view_target(
    record_type: str,
    view: str,
    *,
    max_targets: int = 1,
    keep: Callable[[Mapping[str, Any], BaseModel], bool] | None = None,
    title_of: TitleOf | None = None,
) -> TargetSpec:
    """A target by id, read through a read view of :mod:`~.views`.

    The ids come from the first id parameter. With none, the id of the chat
    stands in, but only in the chat of the same record type
    (:data:`SCOPE_OF`): the id of a lead chat is no campaign id. A record
    that does not exist is no target. ``keep`` drops a record that the
    press would not change, from the compact record of the view, for
    example a lead that is closed already. ``title_of`` gives the sample
    title from the compact record and the parameters.
    """
    kind = SCOPE_OF.get(record_type)

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        from soc_ai.webui.chat_actions import views  # noqa: PLC0415 - views imports propose

        ids = param_ids(params) or (scope_or(ctx, kind, []) if kind else [])
        if len(ids) > max_targets:
            # More ids than one press takes: the proposal refuses with too_many_targets.
            return Resolved(count=len(ids))
        found: list[tuple[str, str]] = []
        times: dict[str, Any] = {}
        for item in ids:
            record = await views.get_record(ctx, view, item)
            error = record.get("error")
            if error == "not_found" or record.get("status") in (404, 422):
                continue
            if error:
                raise ReadFailed(f"the view {view} answered {error}")
            if keep is not None and not keep(record, params):
                continue
            title = str(record.get("title") or "")
            found.append((item, title_of(record, params) if title_of else title))
            times[item] = record.get("time")
        sample = tuple(
            {"type": record_type, "id": i, "title": t, "event_at": times.get(i)}
            for i, t in found[:SAMPLE_SIZE]
        )
        return Resolved(ids=tuple(i for i, _t in found), count=len(found), sample=sample)

    return TargetSpec(record_type, view, "ids", max_targets, resolve=resolve)


# ── the request checks ────────────────────────────────────────────────────────


def needs_words(*words: str, reason: str = "enum_not_in_request") -> RequestCheck:
    """A request check: one of ``words`` stands in the request, after no exception word."""

    def check(params: BaseModel, texts: Sequence[str]) -> str | None:
        return None if word_hits(words, texts)[0] else reason

    return check


def needs_window(*, start: bool = False, end: bool = False) -> RequestCheck:
    """A request check: the message states a window with the bounds that the route needs."""

    def check(params: BaseModel, texts: Sequence[str]) -> str | None:
        for text in texts:
            window = read_window(text).window
            if window is None:
                continue
            if (start and window[0] is None) or (end and window[1] is None):
                return "window_not_in_request"
            return None
        return "window_not_in_request"

    return check


def stated_window(texts: Sequence[str]) -> tuple[datetime | None, datetime | None] | None:
    """The window of the first text that states one, as the gate takes it."""
    for text in texts:
        window = read_window(text).window
        if window is not None:
            return window
    return None


def window_takes(
    *, start: bool = True, end: bool = True, longest: timedelta | None = None
) -> RequestCheck:
    """A request check: the route of the action takes only these forms of a window.

    ``start=False`` refuses a window with a start, and ``end=False`` a window
    with an end. ``longest`` refuses a start further back than it. A route
    that takes a range back from now cannot hold "older than 3 days" or
    "between 2026-12-01 and 2026-12-03", and a card must not state a window
    that the press does not take. A message with no window passes: the route
    takes its default, and the card states it.
    """

    def check(params: BaseModel, texts: Sequence[str]) -> str | None:
        window = stated_window(texts)
        if window is None:
            return None
        since, until = window
        if (since is not None and not start) or (until is not None and not end):
            return WINDOW_FORM
        if longest is not None and since is not None:
            now = datetime.now(UTC).replace(tzinfo=None)
            if now - since > longest + _WINDOW_SLACK:
                return WINDOW_FORM
        return None

    return check


def both(*checks: RequestCheck) -> RequestCheck:
    """A request check that runs each check in order and gives the first refusal."""

    def check(params: BaseModel, texts: Sequence[str]) -> str | None:
        for each in checks:
            reason = each(params, texts)
            if reason is not None:
                return reason
        return None

    return check


__all__ = [
    "ALL_SCOPES",
    "NON_BLANK",
    "SAMPLE_SIZE",
    "SCOPE_OF",
    "SEP",
    "START_MAX",
    "WINDOW_FORM",
    "Build",
    "NoParams",
    "Params",
    "ReadFailed",
    "Text",
    "TitleOf",
    "act",
    "all_at_once",
    "both",
    "count_field",
    "days_since",
    "echo_target",
    "fixed_call",
    "get_json",
    "get_target",
    "id_field",
    "join_id",
    "listed",
    "lookup_target",
    "needs_window",
    "needs_words",
    "param_ids",
    "per_target",
    "rule_key",
    "scope_or",
    "scopes_for",
    "seg",
    "split_id",
    "stated_window",
    "targets_of",
    "text_field",
    "titled",
    "value_field",
    "view_target",
    "window_takes",
    "wire_time",
    "words_of",
]
