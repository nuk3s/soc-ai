"""The chat actions of an admin: users, settings, host dossiers, identifiers and runbooks.

Each action here replays a route with ``require_admin_api``, so its role is
``admin`` and the gate needs its verb in the current message. No action
here touches a secret: the routes of a password, an API token value, an API
key, the webhook address and the connection and danger settings are in
``EXCLUDED`` of the registry. ``POST /api/v1/config/setting`` refuses a secret
and a danger setting itself, and the gate refuses them before a row or an
audit record holds the value (:func:`setting_check`).

A user, an internal identifier and a rule of a list are targets by name: the
target read replays the list route and finds the id.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from soc_ai.webui.chat_actions.catalog_common import (
    NoParams,
    Params,
    Text,
    act,
    clip,
    echo_target,
    fixed_call,
    id_field,
    join_id,
    listed,
    lookup_target,
    needs_words,
    per_target,
    scope_or,
    split_id,
    text_field,
    titled,
    value_field,
    words_of,
)
from soc_ai.webui.chat_actions.registry import FrozenAction, TargetSpec

ROLE_WORDS: dict[str, tuple[str, ...]] = {
    "admin": ("admin", "administrator"),
    "analyst": ("analyst",),
}
IDENTIFIER_WORDS: dict[str, tuple[str, ...]] = {
    "suffix": ("suffix", "domain"),
    "host": ("host", "hostname"),
    "cidr": ("cidr", "subnet", "range", "network"),
}
# The most hosts of one bulk declaration (DossierBulkOverrideIn.ips).
BULK_HOSTS_MAX = 5000

_NO_SO = "Writes nothing to Security Onion."


class TokenParams(Params):
    """One API token by its id. The value of a token never comes through the chat."""

    id: int = id_field(ge=1)


class UserParams(Params):
    """One user by name."""

    user: str = text_field(max_length=64)


class RoleParams(Params):
    """One user by name and the new role."""

    user: str = text_field(max_length=64)
    role: Literal["admin", "analyst"] = Field(json_schema_extra={"grounding": "enum"})


_UNIT_TAIL_RE = re.compile(r"\s*\([^()]*\)\s*$")


def setting_short_names() -> dict[str, str]:
    """The label of each setting without its unit in parentheses, by that short name.

    "Set the memory window to 60 days." named the setting with the label
    "Memory window (days)", and the gate refused the request (range test of
    2026-12-21, CHAT2-09). A short name that two settings share, or that is
    the key or the label of another setting, names no setting.
    """
    from soc_ai.store import config_overrides as cfg_svc  # noqa: PLC0415 - lazy

    def fold(text: str) -> str:
        return " ".join(text.casefold().replace("_", " ").replace("-", " ").split())

    taken: dict[str, int] = {}
    shorts: dict[str, str] = {}
    for spec in cfg_svc.WHITELIST:
        names = {fold(spec.key)} | ({fold(spec.label)} if spec.label else set())
        for name in names:
            taken[name] = taken.get(name, 0) + 1
        if spec.label and _UNIT_TAIL_RE.search(spec.label):
            short = fold(_UNIT_TAIL_RE.sub("", spec.label))
            if short:
                shorts[short] = "" if short in shorts else spec.key
    return {k: v for k, v in shorts.items() if v and k not in taken}


def setting_key_of(value: str) -> str:
    """The key of a setting named by its key, its key with spaces or its label.

    "Scheduled hunts" is the label of ``hunt_schedules_enabled`` on the
    Settings page. The model sent the label, or found no key and sent no
    card (recheck of round 2, WALK-02). A text that names no setting stays
    as it is, and the gate answers ``unknown_setting``.
    """
    from soc_ai.store import config_overrides as cfg_svc  # noqa: PLC0415 - lazy

    text = str(value or "").strip()
    if text in cfg_svc.WHITELIST_BY_KEY:
        return text
    folded = " ".join(text.casefold().replace("_", " ").replace("-", " ").split())
    for spec in cfg_svc.WHITELIST:
        names = {spec.key.replace("_", " ")}
        if spec.label:
            names.add(" ".join(spec.label.casefold().replace("-", " ").split()))
        if folded in names:
            return spec.key
    return setting_short_names().get(folded, text)


class SettingParams(Params):
    """One setting of the Settings page and its new value, both as the operator typed them.

    The value needs a character that is not a space. ``settings.clear``
    removes the value of a setting. The setting can be its key or its label.
    """

    setting: str = text_field(max_length=128)
    value: str = text_field(max_length=2000)

    @field_validator("setting")
    @classmethod
    def _key(cls, value: str) -> str:
        return setting_key_of(value)


class SettingName(Params):
    """One setting of the Settings page, by its key or its label."""

    setting: str = text_field(max_length=128)

    @field_validator("setting")
    @classmethod
    def _key(cls, value: str) -> str:
        return setting_key_of(value)


class BatteryParams(Params):
    """The model of a fitness battery. With none, the model of the settings."""

    model: str = value_field(default="", max_length=256)


class HostFieldParams(Params):
    """One field of the dossier of one host, and the value that the operator declares."""

    ip: str | None = text_field(default=None, max_length=64)
    field: str = text_field(max_length=64)
    value: str = text_field(max_length=2000)


class HostFieldName(Params):
    """One field of the dossier of one host."""

    ip: str | None = text_field(default=None, max_length=64)
    field: str = text_field(max_length=64)


class BulkHostParams(Params):
    """One field and its value, declared for each named host."""

    ips: list[Text] = value_field(default_factory=list, min_length=1, max_length=BULK_HOSTS_MAX)
    field: str = text_field(max_length=64)
    value: str = text_field(max_length=2000)


class IdentifierParams(Params):
    """A new internal identifier: its type and its value."""

    identifier_type: Literal["suffix", "host", "cidr"] = Field(
        json_schema_extra={"grounding": "enum"}
    )
    value: str = text_field(max_length=253, pattern=r"^[\w.\-:/]+$")


class IdentifierValue(Params):
    """One internal identifier by its value."""

    value: str = text_field(max_length=253)


class RunbookParams(Params):
    """A new runbook, as the operator typed it. A runbook with no content is empty."""

    title: str = text_field(max_length=512)
    content: str = value_field(default="", max_length=65536)
    tags: list[Text] = value_field(default_factory=list, max_length=128)
    linked_rules: list[Text] = value_field(default_factory=list, max_length=128)


class RunbookIds(Params):
    """One runbook by its id."""

    runbook_id: int = id_field(ge=1)


class RunbookUpdateParams(Params):
    """One runbook by its id, and the fields that the press changes."""

    runbook_id: int = id_field(ge=1)
    title: str | None = text_field(default=None, max_length=512)
    content: str | None = text_field(default=None, max_length=65536)
    tags: list[Text] | None = value_field(default=None, min_length=1, max_length=128)
    linked_rules: list[Text] | None = value_field(default=None, min_length=1, max_length=128)


class RuleName(Params):
    """One rule by its name."""

    rule: str = text_field(max_length=512)


# ── the targets ───────────────────────────────────────────────────────────────


def _users(body: Any) -> list[Mapping[str, Any]]:
    rows = body.get("users") if isinstance(body, Mapping) else None
    return [r for r in rows or [] if isinstance(r, Mapping)]


def _identifiers(body: Any) -> list[Mapping[str, Any]]:
    groups = body.get("groups") if isinstance(body, Mapping) else None
    return [
        row
        for group in groups or []
        if isinstance(group, Mapping)
        for row in group.get("rows") or []
        if isinstance(row, Mapping)
    ]


def _user_target(keep: Any = None, title_of: Any = None) -> TargetSpec:
    return lookup_target(
        "user",
        "/api/v1/config/users",
        _users,
        wanted=lambda p: listed(getattr(p, "user", None)),
        match_key="username",
        keep=keep,
        title_of=title_of,
    )


def _role_title(row: Mapping[str, Any], params: BaseModel) -> str:
    return titled(str(row.get("username") or ""), f"role {words_of(getattr(params, 'role', ''))}")


def _setting_words() -> dict[str, tuple[str, ...]]:
    """The words that name each setting: its key, its key with spaces and its label.

    "Set the maximum follow-up rounds to 2" names the setting
    phase_d_max_rounds by the label of the Settings page. Only the key gave a
    card (dogfood 2026-12-15, F9).
    """
    from soc_ai.store import config_overrides as cfg_svc  # noqa: PLC0415 - lazy

    shorts = {key: short for short, key in setting_short_names().items()}
    out: dict[str, tuple[str, ...]] = {}
    for spec in cfg_svc.WHITELIST:
        words = [spec.key, spec.key.replace("_", " ")]
        if spec.label:
            words.append(spec.label.casefold())
        if spec.key in shorts:
            words.append(shorts[spec.key])
        out[spec.key] = tuple(dict.fromkeys(words))
    return out


SETTING_WORDS = _setting_words()
# The words of the value of an on and off setting: "Turn on the scheduled
# hunts" sets the value true. Before, the gate refused the value "true",
# because the message does not hold it (recheck of round 2, WALK-02).
SET_WORDS: dict[str, tuple[str, ...]] = {
    **SETTING_WORDS,
    "true": ("turn on", "switch on", "enable", "true"),
    "false": ("turn off", "switch off", "disable", "false"),
}


def settings_named(query: str) -> list[dict[str, str]]:
    """The settings that a catalog query names by their key or their label, at most 5.

    Only a setting that the chat can change counts: no secret, no
    connection and no danger setting. The catalog entry of a setting action
    then holds the key of each one.
    """
    from soc_ai.store import config_overrides as cfg_svc  # noqa: PLC0415 - lazy
    from soc_ai.webui.chat_actions.grounding import tokens  # noqa: PLC0415 - lazy

    words = set(tokens(query or ""))
    out: list[dict[str, str]] = []
    for spec in cfg_svc.WHITELIST:
        if spec.secret or spec.danger:
            continue
        names = [tokens(spec.key.replace("_", " "))]
        if spec.label:
            names.append(tokens(spec.label))
            names.extend(tokens(k) for k, v in setting_short_names().items() if v == spec.key)
        if spec.key in words or any(n and set(n) <= words for n in names):
            out.append({"key": spec.key, "label": spec.label or spec.key})
    return out[:5]


def setting_check(params: BaseModel, texts: Sequence[str]) -> str | None:
    """The gate refuses a setting that the Settings page alone changes, before any row holds it.

    An unknown key answers ``unknown_setting``. A secret, a connection or a
    danger setting answers ``secret_setting``: the operator types such a
    value on the Settings page only. A refusal writes no row, and its audit
    record holds no parameter.
    """
    from soc_ai.store import config_overrides as cfg_svc  # noqa: PLC0415 - lazy

    spec = cfg_svc.WHITELIST_BY_KEY.get(str(getattr(params, "setting", "") or "").strip())
    if spec is None:
        return "unknown_setting"
    if spec.secret or spec.danger:
        return "secret_setting"
    return None


def _toggle_body(disabled: bool) -> Any:
    """The state that the press wants, so the route can refuse a card that the state outran.

    ``POST .../toggle-disabled`` inverts the state and reads no body yet. A
    route that reads ``disabled`` refuses a disable of a disabled user, so a
    stale card and its Undo do not invert a newer decision. The lane note
    names the edit of the route.
    """

    def body(frozen: FrozenAction, target: str) -> dict[str, bool]:
        return {"disabled": disabled}

    return body


def _identifier_target(keep: Any) -> TargetSpec:
    # The store keeps a suffix with a leading dot: "corp.lab" is stored as
    # ".corp.lab". The chat added "corp.lab" and then found no identifier to
    # delete (dogfood 2026-12-15). The compare drops the leading dots.
    return lookup_target(
        "identifier",
        "/api/v1/internal-identifiers",
        _identifiers,
        wanted=lambda p: listed(getattr(p, "value", None)),
        match_key="value",
        keep=keep,
        same=lambda value: value.lstrip("."),
    )


def _host_ids(ctx: Any, params: BaseModel) -> list[str]:
    hosts = scope_or(ctx, "host", listed(getattr(params, "ip", None)))
    field = str(getattr(params, "field", "") or "")
    return [join_id(hosts[0], field)] if hosts and field else []


def _host_title(params: BaseModel, target: str) -> str:
    ip, field = split_id(target, 2)
    value = getattr(params, "value", None)
    return f"{ip}: {field} = {value}" if value is not None else f"{ip}: {field}"


def _host_body(frozen: FrozenAction, target: str) -> dict[str, Any]:
    return {
        "field": split_id(target, 2)[1],
        "value": getattr(frozen.params, "value", None),
    }


def _bulk_host_body(frozen: FrozenAction) -> dict[str, Any]:
    params = frozen.params
    return {
        "ips": list(getattr(params, "ips", [])),
        "field": getattr(params, "field", ""),
        "value": getattr(params, "value", None),
    }


def _bulk_host_line(params: BaseModel) -> str:
    """The sample line of a bulk host declaration: "3 hosts: role = server"."""
    ips = list(getattr(params, "ips", []))
    noun = "host" if len(ips) == 1 else "hosts"
    field = getattr(params, "field", "")
    return f"{len(ips):,} {noun}: {field} = {clip(getattr(params, 'value', ''))}"


def _runbook_body(frozen: FrozenAction) -> dict[str, Any]:
    params = frozen.params
    return {
        "title": getattr(params, "title", ""),
        "content": getattr(params, "content", ""),
        "tags": list(getattr(params, "tags", [])),
        "linked_rules": list(getattr(params, "linked_rules", [])),
    }


def _runbook_update(frozen: FrozenAction, target: str) -> dict[str, Any]:
    params = frozen.params
    out: dict[str, Any] = {}
    for name in ("title", "content", "tags", "linked_rules"):
        value = getattr(params, name, None)
        if value is not None:
            out[name] = value
    return out


def _runbooks(body: Any) -> list[Mapping[str, Any]]:
    return [r for r in body or [] if isinstance(r, Mapping)] if isinstance(body, list) else []


# A runbook by its id, read from the list of the runbooks, with its title on
# the card. A delete card read "Runbook 4" and no title (dogfood 2026-12-15).
_RUNBOOK = lookup_target(
    "runbook",
    "/api/v1/runbooks",
    _runbooks,
    wanted=lambda p: listed(getattr(p, "runbook_id", None)),
    match_key="id",
    title_of=lambda row, p: titled(f"Runbook {row.get('id')}", clip(row.get("title"))),
)
_SETTING = echo_target(
    "setting",
    lambda ctx, p: listed(getattr(p, "setting", None)),
    lambda p, i: f"{i} = {getattr(p, 'value', '')}" if hasattr(p, "value") else i,
)
_HOST_FIELD = echo_target("host", _host_ids, _host_title)

# ── the users and the tokens ──────────────────────────────────────────────────

act(
    "admin.revoke_token",
    "POST",
    "/api/v1/config/tokens/{token_id}/revoke",
    label="Revoke the API token",
    note="The API token stops working at once. No undo exists.",
    params=TokenParams,
    target=echo_target(
        "token", lambda ctx, p: listed(getattr(p, "id", None)), lambda p, i: f"API token {i}"
    ),
    build=per_target("POST", "/api/v1/config/tokens/{0}/revoke"),
    stakes="no_undo",
    role="admin",
    verbs=("revoke",),
    request_check=needs_words("token"),
)
act(
    "admin.set_role",
    "POST",
    "/api/v1/config/users/{user_id}/set-role",
    label="Change the role of the user",
    note=f"The user gets the new role at the next request. {_NO_SO}",
    params=RoleParams,
    target=_user_target(title_of=_role_title),
    build=per_target(
        "POST",
        "/api/v1/config/users/{0}/set-role",
        body=lambda f, t: {"role": getattr(f.params, "role", "analyst")},
    ),
    role="admin",
    verbs=("make", "set the role", "change the role", "promote", "demote", "give"),
    enum_words=ROLE_WORDS,
)
act(
    "admin.disable_user",
    "POST",
    "/api/v1/config/users/{user_id}/toggle-disabled",
    label="Disable the user",
    note=f"The user can no longer log in. The sessions of the user end. {_NO_SO}",
    params=UserParams,
    target=_user_target(keep=lambda row, p: not bool(row.get("disabled"))),
    build=per_target(
        "POST", "/api/v1/config/users/{0}/toggle-disabled", body=_toggle_body(disabled=True)
    ),
    undo="admin.enable_user",
    role="admin",
    verbs=("disable", "lock", "block"),
)
act(
    "admin.enable_user",
    "POST",
    "/api/v1/config/users/{user_id}/toggle-disabled",
    label="Enable the user",
    note=f"The user can log in again. {_NO_SO}",
    params=UserParams,
    target=_user_target(keep=lambda row, p: bool(row.get("disabled"))),
    build=per_target(
        "POST", "/api/v1/config/users/{0}/toggle-disabled", body=_toggle_body(disabled=False)
    ),
    undo="admin.disable_user",
    role="admin",
    verbs=("enable", "unlock", "unblock"),
)

# ── the settings ──────────────────────────────────────────────────────────────

act(
    "settings.set",
    "POST",
    "/api/v1/config/setting",
    label="Change the setting",
    note=(
        "Saves the value as the console value of the setting. A setting that applies at once "
        f"applies now. {_NO_SO}"
    ),
    params=SettingParams,
    target=_SETTING,
    build=per_target(
        "POST",
        "/api/v1/config/setting",
        body=lambda f, t: {"key": t, "value": getattr(f.params, "value", "")},
    ),
    role="admin",
    verbs=("set", "change", "turn on", "turn off", "enable", "disable"),
    enum_words=SET_WORDS,
    request_check=setting_check,
)
act(
    "settings.clear",
    "DELETE",
    "/api/v1/config/setting/{key}",
    label="Use the default value of the setting",
    note=f"Removes the console value of the setting. The default applies. {_NO_SO}",
    params=SettingName,
    target=_SETTING,
    build=per_target("DELETE", "/api/v1/config/setting/{0}"),
    role="admin",
    verbs=("reset", "clear", "use the default", "restore the default"),
    enum_words=SETTING_WORDS,
    request_check=setting_check,
)
act(
    "settings.test_notification",
    "POST",
    "/api/v1/config/notify/test",
    label="Send a test notification",
    note=f"Sends one fixed test message to the notification address of the settings. {_NO_SO}",
    params=NoParams,
    build=fixed_call("POST", "/api/v1/config/notify/test"),
    role="admin",
    verbs=("send", "test"),
    request_check=needs_words("notification", "notify", "webhook"),
)
act(
    "settings.model_battery",
    "POST",
    "/api/v1/config/model-battery",
    label="Start the fitness battery of the model",
    note=f"Sends the test prompts of the battery to the model. {_NO_SO}",
    params=BatteryParams,
    build=fixed_call(
        "POST",
        "/api/v1/config/model-battery",
        body=lambda f: {"model": getattr(f.params, "model", "")},
    ),
    stakes="cost",
    role="admin",
    verbs=("start", "test", "check", "run"),
    request_check=needs_words("battery", "fitness"),
    describe=lambda p: (
        f"Model {clip(getattr(p, 'model', ''))}"
        if getattr(p, "model", "")
        else "The model of the settings"
    ),
)
act(
    "settings.reembed_runbooks",
    "POST",
    "/api/v1/config/rag/reembed",
    label="Embed the runbooks again",
    note=(
        "Embeds each runbook whose vector is missing or old. The embed model works on each. "
        f"{_NO_SO}"
    ),
    params=NoParams,
    build=fixed_call("POST", "/api/v1/config/rag/reembed"),
    stakes="cost",
    role="admin",
    verbs=("embed", "re embed", "reembed"),
    request_check=needs_words("runbook", "runbooks"),
)
act(
    "discovery.scan",
    "POST",
    "/api/v1/discovery/scan",
    label="Start a discovery scan",
    note="Reads Security Onion for the internal domains, hosts and networks. "
    "Writes nothing to Security Onion.",
    params=NoParams,
    build=fixed_call("POST", "/api/v1/discovery/scan"),
    role="admin",
    verbs=("scan", "discover", "start"),
    request_check=needs_words("discovery", "identifier", "identifiers", "scan"),
)
act(
    "quality.start_eval",
    "POST",
    "/api/v1/quality/eval/run",
    label="Start the quality evaluation",
    note=f"Starts the quality evaluation now. The model works on each case. {_NO_SO}",
    params=NoParams,
    build=fixed_call("POST", "/api/v1/quality/eval/run"),
    stakes="cost",
    role="admin",
    verbs=("start", "run"),
    request_check=needs_words("eval", "evaluation", "quality"),
)

# ── the host dossiers ─────────────────────────────────────────────────────────

act(
    "host.refresh_dossiers",
    "POST",
    "/api/v1/dossiers/refresh",
    label="Rebuild the host dossiers",
    note=f"Reads the network again and rebuilds each host dossier. {_NO_SO}",
    params=NoParams,
    build=fixed_call("POST", "/api/v1/dossiers/refresh"),
    role="admin",
    verbs=("refresh", "rebuild", "update"),
    request_check=needs_words("dossier", "dossiers"),
)
act(
    "host.set_field",
    "POST",
    "/api/v1/dossiers/{ip}/override",
    label="Declare the value of the host field",
    note=f"The value of the operator replaces the inferred value of the field. {_NO_SO}",
    params=HostFieldParams,
    target=_HOST_FIELD,
    build=per_target("POST", "/api/v1/dossiers/{0}/override", body=_host_body),
    undo="host.clear_field",
    role="admin",
    verbs=("set", "declare", "mark"),
)
act(
    "host.set_field_bulk",
    "POST",
    "/api/v1/dossiers/bulk-override",
    label="Declare the value of the field on each host",
    note=f"The value of the operator replaces the inferred value on each named host. {_NO_SO}",
    params=BulkHostParams,
    build=fixed_call("POST", "/api/v1/dossiers/bulk-override", body=_bulk_host_body),
    role="admin",
    verbs=("set", "declare", "mark"),
    describe=_bulk_host_line,
)
act(
    "host.clear_field",
    "DELETE",
    "/api/v1/dossiers/{ip}/override/{field}",
    label="Use the inferred value of the host field",
    note=f"Removes the value of the operator. The inferred value applies. {_NO_SO}",
    params=HostFieldName,
    target=_HOST_FIELD,
    build=per_target("DELETE", "/api/v1/dossiers/{0}/override/{1}"),
    role="admin",
    verbs=("clear", "accept", "use the inferred"),
)
act(
    "host.snooze_conflict",
    "POST",
    "/api/v1/dossiers/{ip}/conflicts/{field}/snooze",
    label="Keep the value of the operator for now",
    note=f"Postpones the disagreement of the field. Each later snooze waits longer. {_NO_SO}",
    params=HostFieldName,
    target=_HOST_FIELD,
    build=per_target("POST", "/api/v1/dossiers/{0}/conflicts/{1}/snooze"),
    role="admin",
    verbs=("snooze", "keep mine", "postpone"),
)

# ── the internal identifiers ──────────────────────────────────────────────────

act(
    "identifier.add",
    "POST",
    "/api/v1/internal-identifiers",
    label="Add the internal identifier",
    note=f"soc-ai reads the value as internal from now on. {_NO_SO}",
    params=IdentifierParams,
    build=fixed_call(
        "POST",
        "/api/v1/internal-identifiers",
        body=lambda f: {
            "kind": getattr(f.params, "identifier_type", ""),
            "value": getattr(f.params, "value", ""),
        },
    ),
    role="admin",
    verbs=("add",),
    enum_words=IDENTIFIER_WORDS,
    describe=lambda p: f"{getattr(p, 'identifier_type', '')} {getattr(p, 'value', '')}",
)
act(
    "identifier.deactivate",
    "POST",
    "/api/v1/internal-identifiers/{ident_id}/deactivate",
    label="Turn off the internal identifier",
    note=f"soc-ai no longer reads the value as internal. {_NO_SO}",
    params=IdentifierValue,
    target=_identifier_target(
        lambda row, p: row.get("state") == "active" and bool(row.get("mutable"))
    ),
    build=per_target("POST", "/api/v1/internal-identifiers/{0}/deactivate"),
    undo="identifier.activate",
    role="admin",
    verbs=("deactivate", "turn off", "mute", "remove"),
)
act(
    "identifier.activate",
    "POST",
    "/api/v1/internal-identifiers/{ident_id}/activate",
    label="Turn on the internal identifier",
    note=f"soc-ai reads the value as internal again. {_NO_SO}",
    params=IdentifierValue,
    target=_identifier_target(
        lambda row, p: row.get("state") != "active" and bool(row.get("mutable"))
    ),
    build=per_target("POST", "/api/v1/internal-identifiers/{0}/activate"),
    undo="identifier.deactivate",
    role="admin",
    verbs=("activate", "turn on", "unmute"),
)
act(
    "identifier.dismiss",
    "POST",
    "/api/v1/internal-identifiers/{ident_id}/dismiss",
    label="Dismiss the detected identifier",
    note=f"The discovery scan does not offer the value again. No undo exists. {_NO_SO}",
    params=IdentifierValue,
    target=_identifier_target(lambda row, p: row.get("source") == "detected"),
    build=per_target("POST", "/api/v1/internal-identifiers/{0}/dismiss"),
    stakes="no_undo",
    role="admin",
    verbs=("dismiss",),
)
act(
    "identifier.delete",
    "DELETE",
    "/api/v1/internal-identifiers/{ident_id}",
    label="Delete the internal identifier",
    note="Deletes the identifier that an operator added. No undo exists.",
    params=IdentifierValue,
    target=_identifier_target(lambda row, p: row.get("source") == "manual"),
    build=per_target("DELETE", "/api/v1/internal-identifiers/{0}"),
    stakes="no_undo",
    role="admin",
    verbs=("delete", "remove"),
)

# ── the runbooks ──────────────────────────────────────────────────────────────

act(
    "runbook.create",
    "POST",
    "/api/v1/runbooks",
    label="Create the runbook",
    note=f"The triage agent can search and cite the new runbook. {_NO_SO}",
    params=RunbookParams,
    build=fixed_call("POST", "/api/v1/runbooks", body=_runbook_body),
    role="admin",
    verbs=("create", "add", "write"),
    request_check=needs_words("runbook"),
    describe=lambda p: clip(getattr(p, "title", "")),
)
act(
    "runbook.update",
    "PUT",
    "/api/v1/runbooks/{runbook_id}",
    label="Change the runbook",
    note=f"Changes the fields of the runbook that the request names. {_NO_SO}",
    params=RunbookUpdateParams,
    target=_RUNBOOK,
    build=per_target("PUT", "/api/v1/runbooks/{0}", body=_runbook_update),
    role="admin",
    verbs=("change", "update", "edit", "rename"),
    request_check=needs_words("runbook"),
)
act(
    "runbook.delete",
    "DELETE",
    "/api/v1/runbooks/{runbook_id}",
    label="Delete the runbook",
    note="Deletes the runbook. No undo exists.",
    params=RunbookIds,
    target=_RUNBOOK,
    build=per_target("DELETE", "/api/v1/runbooks/{0}"),
    stakes="no_undo",
    role="admin",
    verbs=("delete",),
    request_check=needs_words("runbook"),
)
act(
    "runbook.install_starter_pack",
    "POST",
    "/api/v1/runbooks/starter-pack",
    label="Load the starter runbooks",
    note=f"Loads the runbooks that ship with soc-ai. {_NO_SO}",
    params=NoParams,
    build=fixed_call("POST", "/api/v1/runbooks/starter-pack"),
    role="admin",
    verbs=("install", "load", "add"),
    request_check=needs_words("starter"),
)
act(
    "runbook.promote",
    "POST",
    "/api/v1/runbooks/promote",
    label="Draft a runbook from the rule",
    note=f"The model writes a draft runbook from the investigations of the rule. {_NO_SO}",
    params=RuleName,
    target=echo_target("rule", lambda ctx, p: listed(getattr(p, "rule", None)), lambda p, i: i),
    build=per_target("POST", "/api/v1/runbooks/promote", body=lambda f, t: {"rule_name": t}),
    stakes="cost",
    role="admin",
    verbs=("draft", "write", "promote", "create"),
    request_check=needs_words("runbook"),
)
act(
    "runbook.approve",
    "POST",
    "/api/v1/runbooks/{runbook_id}/approve",
    label="Approve the draft runbook",
    note=f"The draft becomes a runbook that the triage agent can cite. {_NO_SO}",
    params=RunbookIds,
    target=_RUNBOOK,
    build=per_target("POST", "/api/v1/runbooks/{0}/approve"),
    role="admin",
    verbs=("approve",),
    request_check=needs_words("runbook"),
)


__all__ = [
    "BULK_HOSTS_MAX",
    "IDENTIFIER_WORDS",
    "ROLE_WORDS",
    "BatteryParams",
    "BulkHostParams",
    "HostFieldName",
    "HostFieldParams",
    "IdentifierParams",
    "IdentifierValue",
    "RoleParams",
    "RuleName",
    "RunbookIds",
    "RunbookParams",
    "RunbookUpdateParams",
    "SettingName",
    "SettingParams",
    "TokenParams",
    "UserParams",
    "setting_check",
]
