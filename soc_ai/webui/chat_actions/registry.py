"""The registry of the chat actions, keyed on the method and the path of a route.

Every state-changing route of the app is a registered action or an exclusion
with a reason from a closed set. The coverage ratchet
(``tests/test_chat_action_coverage.py``) compares the registry with the route
table.

An action names the route that its press replays (``method``, ``path`` as
``route.path_format``), the words of its card (``label``, ``note``), the typed
parameters that the model fills (``params``), how the server finds and freezes
its targets (``target``), and how the press turns the frozen targets into
replays (``build``). The press replays each :class:`InnerCall` with the
credentials of the operator who pressed (:mod:`soc_ai.webui.inproc`), so the
route keeps its own refusals, its own audit order and its own role check.

The ``catalog_*`` modules of this package register the actions. Importing
:mod:`soc_ai.webui.chat_actions.catalog` imports each of them.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, get_args

from pydantic import BaseModel

from soc_ai.webui.chat_actions.grounding import WINDOW_FIELDS, window_names

Stakes = Literal["store", "grid_write", "cost", "no_undo"]
ActionRole = Literal["analyst", "admin"]
FreezeMode = Literal["ids", "window", "plan", "bulk"]
ExcludeReason = Literal[
    "session",
    "secret",
    "danger_setting",
    "chat_transport",
    "stream",
    "no_state_change",
    "chat_confirm",
]

# The closed sets, for the checks of register() and of the coverage ratchet.
STAKES: tuple[str, ...] = get_args(Stakes)
ROLES: tuple[str, ...] = get_args(ActionRole)
FREEZE_MODES: tuple[str, ...] = get_args(FreezeMode)
EXCLUDE_REASONS: tuple[str, ...] = get_args(ExcludeReason)
# The five chat scopes of the console (frontend/src/lib/chatScope.tsx).
SCOPE_KINDS: tuple[str, ...] = ("general", "investigation", "host", "lead", "hunt")
# The methods that change state. A GET is never an action.
MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# The prefix of every route that an action replays.
API_PREFIX = "/api/v1/"

# The stakes that need the verb in the current message of the operator
# (plan decision 13). An admin action and an action with no undo need it too.
STRICT_STAKES: frozenset[str] = frozenset({"grid_write", "no_undo", "cost"})

# The audit records of a chat action: the proposal, the refusal of the gate,
# the intent record of a press (fail closed) and the result of a press.
AUDIT_KINDS = (
    "chat_action_proposed",
    "chat_action_refused",
    "chat_action_confirmed",
    "chat_action_result",
)
# The audit records of the two deletes that register with stakes no_undo.
# Lanes C and D write them in the delete routes, fail closed, before the store
# delete.
DELETE_AUDIT_KINDS = ("investigation_deleted", "hunt_deleted")

_ID_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


@dataclass(frozen=True)
class Resolved:
    """The targets of a proposal, as the server read them with the caller's credentials.

    ``ids`` holds the frozen target ids of the freeze mode ``ids``. A ``window``
    or a ``plan`` action freezes the window and the count only. ``sample``
    holds at most five rows ``{type, id, title, event_at}`` from the store.
    ``high_alerts`` counts the high or critical alerts of a ``grid_write``
    action, and ``true_positives`` its alerts with the verdict true positive,
    when the read knows them. ``since`` and ``until`` are naive UTC.
    ``facts`` holds plain values that the row keeps for ``TargetSpec.reread``.
    """

    ids: tuple[str, ...] = ()
    count: int = 0
    sample: tuple[dict[str, Any], ...] = ()
    total: int | None = None
    alerts: int | None = None
    high_alerts: int | None = None
    true_positives: int | None = None
    since: datetime | None = None
    until: datetime | None = None
    console_href: str | None = None
    facts: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class Reread:
    """What the store says now about the frozen targets of an open card.

    ``sample`` replaces the sample of the card, and ``true_positives`` its
    count, when the action counts them. ``new_true_positives`` counts the
    targets that became a true positive after the card. The press of a card
    with one or more is refused. ``changed`` counts the investigations of a
    bulk card that changed after it. The press leaves each of them.
    """

    sample: tuple[dict[str, Any], ...]
    true_positives: int | None = None
    new_true_positives: int = 0
    changed: int = 0


class TargetRefusal(str):
    """The reason of a refusal, with a sentence that names a record of the request.

    It is the reason itself, so each reader of a reason takes it. ``say`` is
    the sentence for the operator, from fixed words and the ids of the
    proposal. ``hint`` is the sentence for the model.
    """

    say: str
    hint: str

    def __new__(cls, reason: str, *, say: str, hint: str) -> TargetRefusal:
        found = super().__new__(cls, reason)
        found.say, found.hint = say, hint
        return found


# The reverse check of the gate: (params, texts) -> a refusal reason or None.
# ``texts`` are the texts of the operator that the gate read. The check
# refuses a proposal that drops a filter that the request names.
RequestCheck = Callable[[BaseModel, Sequence[str]], "str | None"]


# A resolver reads the targets of one action: (ctx, params, window) -> Resolved.
# ``ctx`` is a :class:`soc_ai.webui.chat_actions.propose.TurnCtx`: the state,
# the caller and the app of the replays. ``window`` is (since, until), naive UTC.
# A resolver answers the targets, or the reason of a refusal. A
# :class:`TargetRefusal` is a reason with its own sentence.
Resolver = Callable[
    [Any, BaseModel, tuple[datetime | None, datetime | None]], Awaitable["Resolved | str"]
]

# A second read of the frozen targets of an open card, from the store alone:
# (state, targets, sample, facts) -> Reread. The card and the press call it.
# ``targets`` holds the frozen targets of the row: ``{type, id}``, and ``seen``
# of a bulk card.
Rereader = Callable[
    [Any, Sequence[Mapping[str, Any]], Sequence[Mapping[str, Any]], Mapping[str, Any]],
    Awaitable[Reread],
]


@dataclass(frozen=True)
class TargetSpec:
    """The targets of an action: the record type, the read view, the freeze mode and the cap.

    ``view`` names a read view of :mod:`soc_ai.webui.chat_actions.views`.
    ``freeze`` is ``ids`` (the ids of the request or the scope id), ``window``
    (absolute bounds and the count of the view), ``plan`` (the count of the
    view; the press reads it again and refuses a larger count) or ``bulk``
    (the frozen scope of :func:`soc_ai.webui.bulk_verbs.freeze`).
    ``resolve`` replaces the generic read of the freeze mode, for a route
    whose count comes from its own preview. ``reread`` reads the verdicts of
    the frozen targets again, for a card that states them.
    """

    record_type: str
    view: str
    freeze: FreezeMode
    max_targets: int
    resolve: Resolver | None = None
    reread: Rereader | None = None


@dataclass(frozen=True)
class InnerCall:
    """One replay of a route at the press of a card.

    ``target`` names the record of the call, so the card states which record
    failed and the undo reverses only the calls that landed.
    """

    method: str
    path: str
    json: Any = None
    query: dict[str, Any] | None = None
    wait_background: bool = False
    target: str | None = None


@dataclass(frozen=True)
class FrozenAction:
    """What ``build`` reads at the press: the frozen proposal and the input of the press.

    ``params`` is the validated parameter model of the action, with the
    window of the gate. ``ids`` holds the frozen target ids (the freeze mode
    ``ids``), or the ids whose calls landed (an undo). ``token``,
    ``expected``, ``reason``, ``note`` and ``lead_reason`` come from the
    press: ``lead_reason`` names the reason of the leads of a Dismiss that
    holds leads and campaigns. ``stored``
    holds the parameters that the proposal row keeps beside ``params``, for
    example the press options of a bulk action.
    """

    proposal_id: int
    params: BaseModel
    ids: tuple[str, ...]
    count: int
    since: datetime | None
    until: datetime | None
    scope_key: str | None
    token: str = ""
    expected: int = 0
    reason: str = ""
    note: str = ""
    lead_reason: str = ""
    press_id: int | None = None
    stored: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ChatAction:
    """One action that a chat can propose. ``path`` is ``route.path_format``, the ratchet key.

    ``label`` and ``note`` are STE templates. The label holds counts and fixed
    words only: ``{count}`` (the count of the targets), ``{items}`` (the count
    with the noun of the record type), ``{total}``, ``{alerts}`` and
    ``{open_alerts}`` (the count of alerts with "open alert" or "open
    alerts"). ``verbs``
    holds the words of the operator that ask for the action. ``enum_words``
    maps a value of a parameter (or the name of a flag) to the words that
    must stand in the request for that value. ``request_check`` is the
    reverse check of the gate: each filter that the request names must stand
    in the parameters (``filter_dropped``). ``describe`` gives the sample
    line of a card with no target, from the frozen parameters.
    """

    id: str
    method: str
    path: str
    label: str
    note: str
    params: type[BaseModel]
    target: TargetSpec | None
    build: Callable[[Any], list[InnerCall]]
    stakes: Stakes
    undo: str | None
    role: ActionRole
    scopes: frozenset[str]
    verbs: tuple[str, ...]
    enum_words: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    request_check: RequestCheck | None = None
    # The sample line of a card with no target, from the frozen parameters:
    # "suffix corp.example". A card with parameters and no line made the
    # operator press with no target on screen (dogfood 2026-12-15, F6).
    describe: Callable[[BaseModel], str] | None = None

    @property
    def strict(self) -> bool:
        """Whether the verb must stand in the current message (plan decision 13).

        True for the stakes ``grid_write``, ``no_undo`` and ``cost``, for an
        admin action, and for an action with no undo.
        """
        return self.stakes in STRICT_STAKES or self.role == "admin" or self.undo is None

    @property
    def route(self) -> tuple[str, str]:
        return (self.method, self.path)


# The registered actions, by id.
REGISTRY: dict[str, ChatAction] = {}
# The state-changing routes that no action covers, with the reason.
EXCLUDED: dict[tuple[str, str], ExcludeReason] = {}


def _check(action: ChatAction) -> None:
    problems: list[str] = []
    if not _ID_RE.match(action.id):
        problems.append("the id is not of the form area.verb")
    if action.method not in MUTATING_METHODS:
        problems.append(f"the method {action.method} changes no state")
    if not action.path.startswith(API_PREFIX):
        problems.append(f"the path does not start with {API_PREFIX}")
    if action.stakes not in STAKES:
        problems.append(f"the stakes {action.stakes!r} are not in {STAKES}")
    if action.role not in ROLES:
        problems.append(f"the role {action.role!r} is not in {ROLES}")
    if not action.scopes or not action.scopes <= set(SCOPE_KINDS):
        problems.append(f"the scopes must be a non-empty subset of {SCOPE_KINDS}")
    if not action.verbs or any(v != v.strip().casefold() or not v for v in action.verbs):
        problems.append("the verbs must be lower-case words")
    if action.params.model_config.get("extra") != "forbid":
        problems.append("the params model must forbid extra fields")
    for name in window_names(action.params):
        if name not in WINDOW_FIELDS:
            problems.append(
                f"the field {name} is of the kind window, and the gate replaces only "
                f"{sorted(WINDOW_FIELDS)}"
            )
    if action.target is not None:
        if action.target.freeze not in FREEZE_MODES:
            problems.append(f"the freeze mode {action.target.freeze!r} is unknown")
        if action.target.max_targets < 1:
            problems.append("max_targets must be at least 1")
    if action.route in EXCLUDED:
        problems.append(f"the route {action.method} {action.path} is excluded")
    if problems:
        raise ValueError(f"chat action {action.id!r}: " + "; ".join(problems))


def register(action: ChatAction) -> ChatAction:
    """Register one action. Several actions can share one route.

    Raises ``ValueError`` for a second action with the same id, for a route
    that :data:`EXCLUDED` holds, and for a field outside its closed set.
    """
    _check(action)
    if action.id in REGISTRY and REGISTRY[action.id] is not action:
        raise ValueError(f"chat action {action.id!r} is registered already")
    REGISTRY[action.id] = action
    return action


def unregister(action_id: str) -> None:
    """Remove one action. For the tests."""
    REGISTRY.pop(action_id, None)


def exclude(method: str, path: str, reason: ExcludeReason) -> None:
    """Exclude one state-changing route from the chat, with a reason from the closed set."""
    if reason not in EXCLUDE_REASONS:
        raise ValueError(f"{reason!r} is no exclusion reason; use one of {EXCLUDE_REASONS}")
    if method not in MUTATING_METHODS:
        raise ValueError(f"{method} {path} changes no state; it needs no exclusion")
    if any(a.route == (method, path) for a in REGISTRY.values()):
        raise ValueError(f"{method} {path} is registered as an action; it cannot be excluded")
    EXCLUDED[(method, path)] = reason


# The state-changing routes that no chat action covers, with the reason from
# the closed set (plan decision 34). The card routes of the chat and the
# console steps of a bulk press are excluded in ``catalog_bulk`` with the
# reason ``chat_confirm``. A route that changes nothing in soc-ai, a stream
# and the chat routes themselves are no actions. A route that takes or shows
# a secret is never an action: the operator types a secret on the Settings
# page only.
EXCLUSIONS: tuple[tuple[str, str, ExcludeReason], ...] = (
    ("POST", "/api/v1/login", "session"),
    ("POST", "/api/v1/logout", "session"),
    ("POST", "/api/v1/me/password", "secret"),
    ("POST", "/api/v1/config/tokens", "secret"),
    ("POST", "/api/v1/config/users", "secret"),
    ("POST", "/api/v1/config/users/{user_id}/reset-password", "secret"),
    ("POST", "/api/v1/config/api-keys", "secret"),
    ("DELETE", "/api/v1/config/api-keys/{key}", "secret"),
    ("POST", "/api/v1/config/notify/webhook", "secret"),
    ("DELETE", "/api/v1/config/notify/webhook", "secret"),
    ("POST", "/api/v1/config/danger/setting", "danger_setting"),
    ("DELETE", "/api/v1/config/danger/setting/{key}", "danger_setting"),
    ("POST", "/api/v1/config/danger/test/{target}", "danger_setting"),
    ("POST", "/api/v1/chat", "chat_transport"),
    ("POST", "/api/v1/dossiers/{ip}/chat", "chat_transport"),
    ("POST", "/api/v1/hunts/leads/{lead_id}/chat", "chat_transport"),
    ("POST", "/api/v1/investigations/{inv_id}/chat", "chat_transport"),
    ("POST", "/api/v1/hunts/{hunt_id}/chat", "chat_transport"),
    ("DELETE", "/api/v1/chat", "chat_transport"),
    ("DELETE", "/api/v1/dossiers/{ip}/chat", "chat_transport"),
    ("DELETE", "/api/v1/hunts/leads/{lead_id}/chat", "chat_transport"),
    ("POST", "/investigate", "stream"),
    ("POST", "/api/v1/hunts/chat/stream", "stream"),
    ("POST", "/find-alert", "no_state_change"),
    ("POST", "/api/v1/hunts/{hunt_id}/findings/{ordinal}/draft-detection", "no_state_change"),
    ("POST", "/api/v1/investigations/{inv_id}/draft-detection", "no_state_change"),
    ("POST", "/api/v1/updates/check", "no_state_change"),
    ("POST", "/api/v1/investigations/{inv_id}/resolve", "chat_confirm"),
    # The Undo of an applied verdict card. It is the second press of that
    # card, with the token of the presser.
    ("POST", "/api/v1/investigations/{inv_id}/resolve/undo", "chat_confirm"),
)

# The paths of the routes that take or give a secret. No action replays one.
SECRET_PATH_RE = re.compile(
    r"/password$|/reset-password$|/api-keys|/notify/webhook$|/danger/|/config/tokens$"
    r"|/config/users$"
)


def actions_on(method: str, path: str) -> list[ChatAction]:
    """The actions that replay one route."""
    return [a for a in REGISTRY.values() if a.route == (method, path)]


def covered_routes() -> set[tuple[str, str]]:
    """Each route that at least one action replays."""
    return {a.route for a in REGISTRY.values()}


# The noun of each record type, for ``{items}`` in a label: (one, several).
NOUNS: dict[str, tuple[str, str]] = {
    "investigation": ("investigation", "investigations"),
    "investigations": ("investigation", "investigations"),
    "rule": ("rule", "rules"),
    "rules": ("rule", "rules"),
    "lead": ("lead", "leads"),
    "leads": ("lead", "leads"),
    "campaign": ("campaign", "campaigns"),
    "campaigns": ("campaign", "campaigns"),
    "alert": ("alert", "alerts"),
    "alert_group": ("group", "groups"),
    "alert_groups": ("group", "groups"),
    "hunt": ("hunt", "hunts"),
    "hunts": ("hunt", "hunts"),
    "notification": ("notification", "notifications"),
    "notifications": ("notification", "notifications"),
    "host": ("host", "hosts"),
    "hosts": ("host", "hosts"),
    "press": ("press", "presses"),
    "presses": ("press", "presses"),
    "needs_you": ("item", "items"),
}


for _method, _path, _reason in EXCLUSIONS:
    exclude(_method, _path, _reason)


def count_text(n: int) -> str:
    """A count as the console prints it: ``1,121``."""
    return f"{max(0, int(n)):,}"


def count_noun(n: int, record_type: str | None) -> str:
    """``1 investigation``, ``21 investigations``, ``3 items``."""
    one, many = NOUNS.get(record_type or "", ("item", "items"))
    return f"{count_text(n)} {one if n == 1 else many}"


def render_label(action: ChatAction, resolved: Resolved) -> str:
    """The label of the button: the template with counts and fixed words only."""
    record_type = action.target.record_type if action.target is not None else None
    return action.label.format(
        count=count_text(resolved.count),
        items=count_noun(resolved.count, record_type),
        total=count_text(resolved.total if resolved.total is not None else resolved.count),
        alerts=count_text(resolved.alerts or 0),
        open_alerts=_open_alerts(resolved.alerts or 0),
    )


def _open_alerts(n: int) -> str:
    """``1 open alert``, ``4 open alerts``."""
    return f"{count_text(n)} open {'alert' if n == 1 else 'alerts'}"


__all__ = [
    "API_PREFIX",
    "AUDIT_KINDS",
    "DELETE_AUDIT_KINDS",
    "EXCLUDED",
    "EXCLUDE_REASONS",
    "EXCLUSIONS",
    "FREEZE_MODES",
    "MUTATING_METHODS",
    "NOUNS",
    "REGISTRY",
    "ROLES",
    "SCOPE_KINDS",
    "SECRET_PATH_RE",
    "STAKES",
    "STRICT_STAKES",
    "ActionRole",
    "ChatAction",
    "ExcludeReason",
    "FreezeMode",
    "FrozenAction",
    "InnerCall",
    "RequestCheck",
    "Reread",
    "Rereader",
    "Resolved",
    "Resolver",
    "Stakes",
    "TargetRefusal",
    "TargetSpec",
    "actions_on",
    "count_noun",
    "count_text",
    "covered_routes",
    "exclude",
    "register",
    "render_label",
    "unregister",
]
