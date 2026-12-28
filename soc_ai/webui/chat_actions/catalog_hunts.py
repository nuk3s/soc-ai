"""The chat actions of the hunts: a hunt, its findings, schedules, templates and analytics.

A finding is a target ``<hunt id>#<number>``. The number counts from 1, as
the operator counts the findings of the hunt page; the route takes the place
from 0. The backtest routes are here too: a backtest replays recorded alerts
through the investigation.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field

from soc_ai.webui.chat_actions.catalog_common import (
    START_MAX,
    Params,
    Text,
    act,
    all_at_once,
    both,
    clip,
    count_field,
    days_since,
    echo_target,
    every_words,
    fixed_call,
    get_target,
    id_field,
    join_id,
    listed,
    lookup_target,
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
    window_takes,
    wire_time,
    words_of,
)
from soc_ai.webui.chat_actions.grounding import intervals_in
from soc_ai.webui.chat_actions.registry import FrozenAction, InnerCall, Resolved, TargetSpec

# The most hunts of one card for a route of one hunt, and of a list route.
EACH_MAX = 10
LIST_MAX = 50
# The longest range of a new hunt (routes_hunts.HUNT_MAX_RANGE_DAYS) and of a
# backtest (BacktestIn.window_days). Each takes a range back from now.
HUNT_RANGE_MAX = 30
BACKTEST_DAYS_MAX = 365
BACKTEST_DAYS_DEFAULT = 30
STATUS_WORDS: dict[str, tuple[str, ...]] = {
    "candidate": ("candidate",),
    "shadow": ("shadow",),
    "live": ("live", "approve"),
    "retired": ("retire", "retired"),
}
SEVERITY_WORDS: dict[str, tuple[str, ...]] = {
    "critical": ("critical",),
    "high": ("high",),
    "medium": ("medium",),
    "low": ("low",),
}

_NO_SO = "Writes nothing to Security Onion."
_MODEL = "The model works on it."


class HuntIds(Params):
    """The hunts of the card. With none, the hunt of the chat."""

    hunt_ids: list[str] = id_field(default_factory=list, max_length=LIST_MAX)


class StartParams(Params):
    """The objective of a new hunt, as the operator typed it, and the window."""

    objective: str = text_field(max_length=12000)
    since: datetime | None = None


class FindingParams(Params):
    """One finding of one hunt, by its number from 1."""

    hunt_id: str | None = id_field(default=None, max_length=64)
    finding: int = count_field(default=1, ge=1, le=1000)


class ScheduleParams(Params):
    """A new recurring hunt: the objective, the interval in minutes and the paused flag."""

    objective: str = text_field(max_length=12000)
    interval_minutes: int = count_field(default=60, ge=60, le=43200)
    paused: bool = False


class ScheduleIds(Params):
    """One recurring hunt by its id."""

    schedule_id: int = id_field(ge=1)


class ScheduleUpdateParams(Params):
    """The fields of a recurring hunt that the press changes."""

    schedule_id: int = id_field(ge=1)
    objective: str | None = text_field(default=None, max_length=12000)
    interval_minutes: int | None = count_field(default=None, ge=60, le=43200)


class TemplateParams(Params):
    """A new custom hunt template."""

    name: str = text_field(max_length=256)
    objective_template: str = text_field(max_length=12000)
    required_datasets: list[Text] = value_field(default_factory=list, max_length=32)
    analytics: list[Text] = value_field(default_factory=list, max_length=8)
    default_window_minutes: int = count_field(default=1440, ge=1, le=43200)


class TemplateName(Params):
    """One custom hunt template by its name."""

    template: str = text_field(max_length=256)


class TemplateUpdateParams(Params):
    """One custom hunt template by its name, and the fields that the press changes."""

    template: str = text_field(max_length=256)
    new_name: str | None = text_field(default=None, max_length=256)
    objective_template: str | None = text_field(default=None, max_length=12000)
    default_window_minutes: int | None = count_field(default=None, ge=1, le=43200)


class AnalyticParams(Params):
    """The spec of a new local analytic, as the operator typed it."""

    spec_text: str = text_field(min_length=10, max_length=20000)


class AnalyticStatusParams(Params):
    """One analytic, its new status, the reason and the daily hit limit."""

    analytic_id: str = id_field(min_length=1, max_length=128)
    status: Literal["candidate", "shadow", "live", "retired"] = Field(
        json_schema_extra={"grounding": "enum"}
    )
    why: str | None = text_field(default=None, max_length=2000)
    daily_limit: int | None = count_field(default=None, ge=1, le=100000)


class HitParams(Params):
    """One shadow hit by its id."""

    hit_id: int = id_field(ge=1)


class HitsParams(Params):
    """The unread shadow hits up to the end of the window. With no window, up to the proposal."""

    until: datetime | None = None


class AnalyticHitsParams(Params):
    """The unread shadow hits of one analytic up to the end of the window."""

    analytic_id: str = id_field(min_length=1, max_length=128)
    until: datetime | None = None


class BacktestParams(Params):
    """A backtest: the window, the sample size and the lowest severity."""

    since: datetime | None = None
    sample_size: int | None = count_field(default=None, ge=1, le=500)
    min_severity: Literal["critical", "high", "medium", "low"] | None = None


class BacktestIds(Params):
    """One backtest by its id."""

    backtest_id: str = id_field(min_length=1, max_length=64)


def _hunt_ids(params: BaseModel) -> list[str]:
    return listed(getattr(params, "hunt_ids", None))


def _finding_ids(ctx: Any, params: BaseModel) -> list[str]:
    hunts = scope_or(ctx, "hunt", listed(getattr(params, "hunt_id", None)))
    number = int(getattr(params, "finding", 1) or 1)
    return [join_id(hunts[0], number)] if hunts else []


def _finding_path(suffix: str) -> Callable[[FrozenAction], list[InnerCall]]:
    def build(frozen: FrozenAction) -> list[InnerCall]:
        calls: list[InnerCall] = []
        for target in frozen.ids:
            hunt, number = split_id(str(target), 2)
            ordinal = max(0, int(number or 1) - 1)
            calls.append(
                InnerCall(
                    "POST",
                    f"/api/v1/hunts/{seg(hunt)}/findings/{ordinal}/{suffix}",
                    json={"rerun": False} if suffix == "investigate" else {"preview": False},
                    target=str(target),
                )
            )
        return calls

    return build


def _frozen_int(frozen: FrozenAction) -> int | None:
    """The number that the target read froze at the proposal: a count of days."""
    for item in frozen.ids:
        text = split_id(str(item), 2)[0]
        if text.isdigit() and int(text) > 0:
            return int(text)
    return None


def _days_target(record_type: str, *, high: int, default: int | None, title: str) -> TargetSpec:
    """The days of a range back from now, frozen at the proposal, as the one target of the card.

    The route takes a count of days. The read counts the days from the start
    of the window to now at the proposal, rounded up, so a press later does
    not widen the range. The sample title states the days and each option
    of the press. ``default`` is the range of the route with no window, or
    None when the route chooses.
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        since = window[0]
        days = default if since is None else days_since(since, low=1, high=high, default=1)
        span = "" if days is None else ("the last day" if days == 1 else f"the last {days} days")
        severity = getattr(params, "min_severity", None)
        size = getattr(params, "sample_size", None)
        objective = str(getattr(params, "objective", "") or "")[:200]
        sample = (
            sample_row(
                record_type,
                str(days or 0),
                titled(
                    objective or title,
                    span,
                    f"lowest severity {words_of(severity)}" if severity else "",
                    f"a sample of {size} alerts" if size else "",
                ),
            ),
        )
        return Resolved(ids=(str(days or 0),), count=1, sample=sample)

    return TargetSpec(record_type, "", "ids", 1, resolve=resolve)


def _start_body(frozen: FrozenAction) -> dict[str, Any]:
    params = frozen.params
    return {"objective": getattr(params, "objective", ""), "range_days": _frozen_int(frozen)}


def _schedule_body(frozen: FrozenAction) -> dict[str, Any]:
    params = frozen.params
    return {
        "objective": getattr(params, "objective", ""),
        "interval_minutes": int(getattr(params, "interval_minutes", 60)),
        "enabled": not bool(getattr(params, "paused", False)),
    }


def _schedule_update(frozen: FrozenAction, target: str) -> dict[str, Any]:
    params = frozen.params
    out: dict[str, Any] = {}
    for name in ("objective", "interval_minutes"):
        value = getattr(params, name, None)
        if value is not None:
            out[name] = value
    return out


def _enabled_body(on: bool) -> Callable[[FrozenAction, str], dict[str, Any]]:
    def body(frozen: FrozenAction, target: str) -> dict[str, Any]:
        return {"enabled": on}

    return body


def _template_body(frozen: FrozenAction) -> dict[str, Any]:
    params = frozen.params
    return {
        "name": getattr(params, "name", ""),
        "objective_template": getattr(params, "objective_template", ""),
        "required_datasets": list(getattr(params, "required_datasets", [])),
        "analytics": list(getattr(params, "analytics", [])),
        "default_window_minutes": int(getattr(params, "default_window_minutes", 1440)),
    }


def _template_update(frozen: FrozenAction, target: str) -> dict[str, Any]:
    params = frozen.params
    out: dict[str, Any] = {}
    if getattr(params, "new_name", None):
        out["name"] = params.new_name  # type: ignore[attr-defined]
    for name in ("objective_template", "default_window_minutes"):
        value = getattr(params, name, None)
        if value is not None:
            out[name] = value
    return out


def _status_title(record: Mapping[str, Any], params: BaseModel) -> str:
    limit = getattr(params, "daily_limit", None)
    why = getattr(params, "why", None)
    return titled(
        str(record.get("title") or record.get("name") or record.get("id") or ""),
        f"status {words_of(getattr(params, 'status', ''))}",
        f"daily hit limit {limit}" if limit is not None else "",
        f"reason {why}" if why else "",
    )


def _status_body(frozen: FrozenAction, target: str) -> dict[str, Any]:
    params = frozen.params
    return {
        "to": getattr(params, "status", None),
        "why": getattr(params, "why", None),
        "daily_limit": getattr(params, "daily_limit", None),
    }


def _before_target(record_type: str, *, analytic: bool) -> TargetSpec:
    """The end of a mark of the unread hits, frozen at the proposal.

    The end of the window, or the time of the proposal with no window: a hit
    that arrives after the card is no hit that the operator asked about. The
    target id is ``<time>``, or ``<analytic id>#<time>`` for one analytic.
    """

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved:
        before = wire_time(window[1] or datetime.now(UTC)) or ""
        name = str(getattr(params, "analytic_id", "") or "")
        if analytic and not name:
            return Resolved()
        target = join_id(name, before) if analytic else before
        words = f"up to {before.replace('T', ' ').replace('Z', ' UTC')}"
        title = titled(name, f"the unread hits {words}") if analytic else f"The unread hits {words}"
        sample = (sample_row(record_type, target, title),)
        return Resolved(ids=(target,), count=1, sample=sample)

    return TargetSpec(record_type, "", "ids", 1, resolve=resolve)


def _before(frozen: FrozenAction, target: str) -> str:
    """The frozen end of a mark: the last part of the target id."""
    return target.rsplit("#", 1)[-1] if target else wire_time(datetime.now(UTC)) or ""


def _backtest_body(frozen: FrozenAction) -> dict[str, Any]:
    params = frozen.params
    out: dict[str, Any] = {
        "window_days": _frozen_int(frozen) or BACKTEST_DAYS_DEFAULT,
        "min_severity": getattr(params, "min_severity", None),
    }
    if getattr(params, "sample_size", None) is not None:
        out["sample_size"] = params.sample_size  # type: ignore[attr-defined]
    return out


def _templates(body: Any) -> list[Mapping[str, Any]]:
    return [r for r in (body or []) if isinstance(r, Mapping)] if isinstance(body, list) else []


_EACH = view_target("hunt", "hunts", max_targets=EACH_MAX)
_LIST = view_target("hunt", "hunts", max_targets=LIST_MAX)
_START = view_target("hunt", "hunts", max_targets=START_MAX)
_FINDING = echo_target(
    "hunt",
    _finding_ids,
    lambda p, t: f"Finding {split_id(t, 2)[1]} of hunt {split_id(t, 2)[0]}",
)


def _schedules(body: Any) -> list[Mapping[str, Any]]:
    rows = body.get("schedules") if isinstance(body, Mapping) else None
    return [r for r in rows or [] if isinstance(r, Mapping)]


def _schedule_title(row: Mapping[str, Any], params: BaseModel) -> str:
    return titled(f"Schedule {row.get('id')}", clip(row.get("objective")))


def _schedule_change_title(row: Mapping[str, Any], params: BaseModel) -> str:
    """The title of a change card: the schedule, then each value that the press writes.

    Each change card read "Schedule 1: <objective>" only, so a change to 720
    minutes and a change to 1440 minutes gave the same card (range test of
    2026-12-21, CHAT2-07).
    """
    parts = [f"{_schedule_title(row, params).rstrip('.')}."]
    minutes = getattr(params, "interval_minutes", None)
    if minutes is not None:
        new = every_words(int(minutes)).lower()
        current = row.get("intervalMinutes")
        if isinstance(current, int) and current > 0:
            old = every_words(current).lower()
            same = old == new
            parts.append(
                f"The interval stays {new}."
                if same
                else f"The interval changes from {old} to {new}."
            )
        else:
            parts.append(f"The new interval is {new}.")
    objective = clip(getattr(params, "objective", None))
    if objective:
        parts.append(f"The new objective is: {objective.rstrip('.')}.")
    return " ".join(parts)


# A schedule by its id, with its objective on the card. A delete card read
# "Schedule 1" and no objective (dogfood 2026-12-15).
_SCHEDULE = lookup_target(
    "schedule",
    "/api/v1/hunt-schedules",
    _schedules,
    wanted=lambda p: listed(getattr(p, "schedule_id", None)),
    match_key="id",
    title_of=_schedule_title,
)
# The same schedule, with the values of the change on the card.
_SCHEDULE_CHANGE = lookup_target(
    "schedule",
    "/api/v1/hunt-schedules",
    _schedules,
    wanted=lambda p: listed(getattr(p, "schedule_id", None)),
    match_key="id",
    title_of=_schedule_change_title,
)


def _schedule_target(*, enabled: bool) -> TargetSpec:
    """A schedule that the press changes: an enabled one for a pause, a paused one for a resume.

    The pause of a paused schedule changes nothing, and its Undo would then
    start the hunts of the schedule. Such a schedule refuses with its own
    reason: the hint "No record matches" made the chat state that the
    schedule did not exist (range test of 2026-12-21, CHAT2-03).
    """
    spec = lookup_target(
        "schedule",
        "/api/v1/hunt-schedules",
        _schedules,
        wanted=lambda p: listed(getattr(p, "schedule_id", None)),
        match_key="id",
        keep=lambda row, p: bool(row.get("enabled")) is enabled,
        title_of=_schedule_title,
    )
    keep_resolve = spec.resolve
    assert keep_resolve is not None
    every_resolve = _SCHEDULE.resolve
    assert every_resolve is not None
    already = "schedule_running" if not enabled else "schedule_paused"

    async def resolve(
        ctx: Any, params: BaseModel, window: tuple[datetime | None, datetime | None]
    ) -> Resolved | str:
        found = await keep_resolve(ctx, params, window)
        if isinstance(found, Resolved) and found.count == 0:
            every = await every_resolve(ctx, params, window)
            if isinstance(every, Resolved) and every.count > 0:
                return already
        return found

    return replace(spec, resolve=resolve)


_SCHEDULE_WORDS = needs_words(
    "schedule", "scheduled", "every", "recurring", "daily", "hourly", "weekly"
)


def _schedule_check(params: BaseModel, texts: Sequence[str]) -> str | None:
    """The words of a schedule, and the interval of the message in the proposal.

    The interval has a default of 60 minutes, and the gate checks only a
    value that differs from its default. "Every day" with no interval in the
    proposal made an hourly schedule.
    """
    reason = _SCHEDULE_WORDS(params, texts)
    if reason is not None:
        return reason
    stated = intervals_in(texts)
    interval = getattr(params, "interval_minutes", None)
    if stated and interval is not None and int(interval) not in stated:
        return "value_not_in_request"
    return None


def _schedule_line(params: BaseModel) -> str:
    """The sample line of a new schedule: "Every 1 day: Sweep zeek.dns. Paused."."""
    line = f"{every_words(int(getattr(params, 'interval_minutes', 60)))}: "
    line += clip(getattr(params, "objective", ""))
    return f"{line.rstrip('.')}. Paused." if getattr(params, "paused", False) else line


def _template_target() -> TargetSpec:
    return lookup_target(
        "template",
        "/api/v1/hunt-templates",
        _templates,
        wanted=lambda p: listed(getattr(p, "template", None)),
        match_key="name",
        keep=lambda row, p: not bool(row.get("builtin")),
    )


act(
    "hunt.start",
    "POST",
    "/api/v1/hunts/chat",
    label="Start the hunt",
    note=f"Starts a hunt with the objective of the request. {_MODEL}",
    params=StartParams,
    target=_days_target("hunt_objective", high=HUNT_RANGE_MAX, default=None, title="Hunt"),
    build=fixed_call("POST", "/api/v1/hunts/chat", body=_start_body),
    stakes="cost",
    verbs=("hunt", "start a hunt", "look for", "search for"),
    request_check=window_takes(end=False, longest=timedelta(days=HUNT_RANGE_MAX)),
)
act(
    "hunt.cancel",
    "POST",
    "/api/v1/hunts/{hunt_id}/cancel",
    label="Cancel {items}",
    note=f"Stops the hunt that works now. {_NO_SO}",
    params=HuntIds,
    target=_EACH,
    build=per_target("POST", "/api/v1/hunts/{0}/cancel", ids_of=_hunt_ids),
    verbs=("cancel", "stop", "abort"),
)
act(
    "hunt.delete",
    "DELETE",
    "/api/v1/hunts/{hunt_id}",
    label="Delete {items}",
    note="Deletes the hunt and its events. No undo exists.",
    params=HuntIds,
    target=_EACH,
    build=per_target("DELETE", "/api/v1/hunts/{0}", ids_of=_hunt_ids),
    stakes="no_undo",
    role="admin",
    verbs=("delete",),
)
act(
    "hunt.bulk_delete",
    "POST",
    "/api/v1/hunts/bulk-delete",
    label="Delete {items}",
    note="Deletes each hunt and its events. No undo exists.",
    params=HuntIds,
    target=_LIST,
    build=all_at_once(
        "POST", "/api/v1/hunts/bulk-delete", body=lambda f, ids: {"hunt_ids": ids}, ids_of=_hunt_ids
    ),
    stakes="no_undo",
    role="admin",
    verbs=("delete",),
)
act(
    "hunt.rehunt",
    "POST",
    "/api/v1/hunts/rehunt",
    label="Start {items} again",
    note=(
        "Starts a clean new hunt of the same objective for each one, at most three. "
        "The model works on each."
    ),
    params=HuntIds,
    target=_START,
    build=all_at_once(
        "POST", "/api/v1/hunts/rehunt", body=lambda f, ids: {"hunt_ids": ids}, ids_of=_hunt_ids
    ),
    stakes="cost",
    # "Hunt this again" was refused with verb_absent (dogfood 2026-12-15).
    verbs=(
        "rehunt",
        "re hunt",
        "hunt again",
        "hunt this again",
        "hunt it again",
        "rerun",
        "re run",
        "redo",
    ),
)
act(
    "hunt.investigate_finding",
    "POST",
    "/api/v1/hunts/{hunt_id}/findings/{ordinal}/investigate",
    label="Investigate the finding of the hunt",
    note=f"Starts an investigation of the finding. {_MODEL}",
    params=FindingParams,
    target=_FINDING,
    build=_finding_path("investigate"),
    stakes="cost",
    verbs=("investigate", "promote"),
    request_check=needs_words("finding"),
)
act(
    "hunt.draft_analytic",
    "POST",
    "/api/v1/hunts/{hunt_id}/findings/{ordinal}/draft-analytic",
    label="Draft an analytic from the finding",
    note=(
        "The model drafts a local analytic from the finding, and soc-ai stores it as a candidate. "
        f"{_NO_SO}"
    ),
    params=FindingParams,
    target=_FINDING,
    build=_finding_path("draft-analytic"),
    stakes="cost",
    verbs=("draft", "write", "create"),
    request_check=needs_words("analytic"),
)
act(
    "hunt.create_schedule",
    "POST",
    "/api/v1/hunt-schedules",
    label="Create the hunt schedule",
    note=f"Starts a hunt with the objective at each interval. The model works on each. {_NO_SO}",
    params=ScheduleParams,
    build=fixed_call("POST", "/api/v1/hunt-schedules", body=_schedule_body),
    role="admin",
    verbs=("schedule", "create", "add"),
    enum_words={"paused": ("paused", "disabled", "turned off")},
    request_check=_schedule_check,
    describe=_schedule_line,
)
act(
    "hunt.update_schedule",
    "PUT",
    "/api/v1/hunt-schedules/{schedule_id}",
    label="Change the hunt schedule",
    note=f"Changes the objective or the interval of the schedule. {_NO_SO}",
    params=ScheduleUpdateParams,
    target=_SCHEDULE_CHANGE,
    build=per_target("PUT", "/api/v1/hunt-schedules/{0}", body=_schedule_update),
    role="admin",
    verbs=("change", "update", "edit", "set"),
    request_check=needs_words("schedule"),
)
for _id, _enabled, _label, _undo, _verbs in (
    (
        "hunt.pause_schedule",
        False,
        "Pause the hunt schedule",
        "hunt.resume_schedule",
        ("pause", "disable", "turn off", "switch off"),
    ),
    (
        "hunt.resume_schedule",
        True,
        "Resume the hunt schedule",
        "hunt.pause_schedule",
        ("resume", "enable", "turn on", "switch on", "unpause"),
    ),
):
    act(
        _id,
        "PUT",
        "/api/v1/hunt-schedules/{schedule_id}",
        label=_label,
        note=f"{'Starts' if _enabled else 'Stops'} the hunts of the schedule. {_NO_SO}",
        params=ScheduleIds,
        target=_schedule_target(enabled=not _enabled),
        build=per_target("PUT", "/api/v1/hunt-schedules/{0}", body=_enabled_body(_enabled)),
        undo=_undo,
        role="admin",
        verbs=_verbs,
        request_check=needs_words("schedule"),
    )
act(
    "hunt.delete_schedule",
    "DELETE",
    "/api/v1/hunt-schedules/{schedule_id}",
    label="Delete the hunt schedule",
    note="Deletes the schedule. The hunts that it started stay. No undo exists.",
    params=ScheduleIds,
    target=_SCHEDULE,
    build=per_target("DELETE", "/api/v1/hunt-schedules/{0}"),
    stakes="no_undo",
    role="admin",
    verbs=("delete",),
    request_check=needs_words("schedule"),
)
act(
    "hunt.create_template",
    "POST",
    "/api/v1/hunt-templates",
    label="Save the hunt template",
    note=f"Saves a custom hunt template. {_NO_SO}",
    params=TemplateParams,
    build=fixed_call("POST", "/api/v1/hunt-templates", body=_template_body),
    role="admin",
    verbs=("save", "create", "add"),
    request_check=needs_words("template"),
    describe=lambda p: titled(
        clip(getattr(p, "name", "")), clip(getattr(p, "objective_template", ""))
    ),
)
act(
    "hunt.update_template",
    "PUT",
    "/api/v1/hunt-templates/{template_id}",
    label="Change the hunt template",
    note=f"Changes the fields of the custom template. {_NO_SO}",
    params=TemplateUpdateParams,
    target=_template_target(),
    build=per_target("PUT", "/api/v1/hunt-templates/{0}", body=_template_update),
    role="admin",
    verbs=("change", "update", "edit", "rename"),
    request_check=needs_words("template"),
)
act(
    "hunt.delete_template",
    "DELETE",
    "/api/v1/hunt-templates/{template_id}",
    label="Delete the hunt template",
    note="Deletes the custom template. No undo exists.",
    params=TemplateName,
    target=_template_target(),
    build=per_target("DELETE", "/api/v1/hunt-templates/{0}"),
    stakes="no_undo",
    role="admin",
    verbs=("delete",),
    request_check=needs_words("template"),
)
act(
    "analytic.create",
    "POST",
    "/api/v1/analytics",
    label="Store the analytic as a candidate",
    note=(
        "Stores the local analytic as a candidate. It works only after it moves to shadow. "
        f"{_NO_SO}"
    ),
    params=AnalyticParams,
    build=fixed_call(
        "POST",
        "/api/v1/analytics",
        body=lambda f: {"spec_text": getattr(f.params, "spec_text", "")},
    ),
    verbs=("create", "add", "store", "save"),
    describe=lambda p: clip(getattr(p, "spec_text", "")),
    request_check=needs_words("analytic"),
)
act(
    "analytic.set_status",
    "POST",
    "/api/v1/analytics/{analytic_id}/status",
    label="Move the analytic to its new status",
    note=f"Moves the analytic to the status of the request. {_NO_SO}",
    params=AnalyticStatusParams,
    target=get_target(
        "analytic",
        "/api/v1/analytics/{0}",
        lambda ctx, p: listed(getattr(p, "analytic_id", None)),
        title_of=_status_title,
    ),
    build=per_target("POST", "/api/v1/analytics/{0}/status", body=_status_body),
    verbs=("move", "set", "put", "approve", "promote", "retire"),
    enum_words=STATUS_WORDS,
)
act(
    "analytic.mark_hit_read",
    "POST",
    "/api/v1/hunts/shadow-hits/{obs_id}/read",
    label="Mark the shadow hit as read",
    note=f"The hit leaves the unread count. {_NO_SO}",
    params=HitParams,
    target=echo_target(
        "hit", lambda ctx, p: listed(getattr(p, "hit_id", None)), lambda p, i: f"Shadow hit {i}"
    ),
    build=per_target("POST", "/api/v1/hunts/shadow-hits/{0}/read"),
    verbs=("mark",),
    request_check=needs_words("read"),
)
act(
    "analytic.mark_all_hits_read",
    "POST",
    "/api/v1/hunts/shadow-hits/read-all",
    label="Mark the unread shadow hits as read",
    note=f"Each unread hit up to the end of the window leaves the unread count. {_NO_SO}",
    params=HitsParams,
    target=_before_target("hit", analytic=False),
    build=per_target(
        "POST", "/api/v1/hunts/shadow-hits/read-all", body=lambda f, t: {"before": _before(f, t)}
    ),
    verbs=("mark",),
    request_check=both(needs_words("read"), window_takes(start=False)),
)
act(
    "analytic.mark_analytic_hits_read",
    "POST",
    "/api/v1/hunts/shadow-hits/read-analytic",
    label="Mark the unread hits of the analytic as read",
    note=(
        "Each unread hit of the analytic up to the end of the window leaves the unread count. "
        f"{_NO_SO}"
    ),
    params=AnalyticHitsParams,
    target=_before_target("analytic", analytic=True),
    build=per_target(
        "POST",
        "/api/v1/hunts/shadow-hits/read-analytic",
        body=lambda f, t: {"before": _before(f, t), "analytic_id": split_id(t, 2)[0]},
    ),
    verbs=("mark",),
    request_check=both(needs_words("read"), window_takes(start=False)),
)
act(
    "backtest.start",
    "POST",
    "/api/v1/backtest",
    label="Start a backtest",
    note="Replays a sample of the recorded alerts of the window through the investigation. "
    "The model works on each. With no window in the request, the press takes the last 30 days.",
    params=BacktestParams,
    target=_days_target(
        "backtest_range",
        high=BACKTEST_DAYS_MAX,
        default=BACKTEST_DAYS_DEFAULT,
        title="The recorded alerts",
    ),
    build=fixed_call("POST", "/api/v1/backtest", body=_backtest_body),
    stakes="cost",
    role="admin",
    verbs=("backtest", "start a backtest", "start the backtest"),
    enum_words=SEVERITY_WORDS,
    request_check=window_takes(end=False, longest=timedelta(days=BACKTEST_DAYS_MAX)),
)
act(
    "backtest.cancel",
    "POST",
    "/api/v1/backtest/{backtest_id}/cancel",
    label="Stop the backtest",
    note=f"The backtest stops after the alert that it replays now. {_NO_SO}",
    params=BacktestIds,
    target=echo_target(
        "backtest", lambda ctx, p: listed(getattr(p, "backtest_id", None)), lambda p, i: i
    ),
    build=per_target("POST", "/api/v1/backtest/{0}/cancel"),
    role="admin",
    verbs=("cancel", "stop", "abort"),
    request_check=needs_words("backtest"),
)


__all__ = [
    "EACH_MAX",
    "LIST_MAX",
    "STATUS_WORDS",
    "AnalyticHitsParams",
    "AnalyticParams",
    "AnalyticStatusParams",
    "BacktestIds",
    "BacktestParams",
    "FindingParams",
    "HitParams",
    "HitsParams",
    "HuntIds",
    "ScheduleIds",
    "ScheduleParams",
    "ScheduleUpdateParams",
    "StartParams",
    "TemplateName",
    "TemplateParams",
    "TemplateUpdateParams",
]
