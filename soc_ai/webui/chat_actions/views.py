"""The read views of the chat: GET replays of the routes of the console, fixed paths only.

A read replays a GET route of the console with the credentials of the
operator who posted the turn (:func:`soc_ai.webui.inproc.call_route`), so the
count in the chat equals the count on the page. The model names a record
type and typed filters. It never names a path: each record type maps to the
fixed paths of :data:`VIEWS`.

A view sends a filter only when the route declares it. A filter that the
route does not take answers ``bad_filter``: a route ignores an unknown query
parameter, and the count would then not obey the filter.

The module also holds the words and the links that the card routes share:
:func:`window_label`, :func:`console_href` and :func:`record_href`.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlencode

from soc_ai.store.hunts import LIST_STATUSES as HUNT_STATUSES
from soc_ai.webui.inproc import call_route

if TYPE_CHECKING:
    from soc_ai.webui.chat_actions.propose import TurnCtx

# The status words of the lead list: the tabs of the Hunts page, and all.
LEAD_TAB_STATUSES: tuple[str, ...] = (
    "needs_decision",
    "in_progress",
    "closed",
    "fleet_condition",
    "all",
)

# The rows that one list read returns to the model.
LIST_LIMIT_DEFAULT = 25
LIST_LIMIT_MAX = 50
# The longest text of one field of a row.
TEXT_MAX = 200
# The start of time for a console window with no lower edge.
EPOCH = datetime(1970, 1, 1)

# The typed filters of t_soc_list, as lane E registers them.
TYPED_FILTERS: tuple[str, ...] = (
    "since",
    "until",
    "older_than_days",
    "item_type",
    "status",
    "verdict",
    "rule",
    "host",
    "q",
    "archived",
    "limit",
    "clock",
)

# The clocks of the investigation list (soc_ai.store.investigations.PAGE_CLOCKS).
# The chat counted "finished in the last 30 days" by the time of the event:
# 2 where soc-ai finished 7 (range test of 2026-12-21, CHAT2-06).
INVESTIGATED_NOTE = (
    "The window reads the time when soc-ai started each investigation: the field time."
)


@dataclass(frozen=True)
class View:
    """One record type: the GET routes that serve it and the console page that shows it.

    ``params`` maps a typed filter to the query name of the route. The value
    ``"archived=only"`` sends ``archived=only`` for ``archived=True``.
    ``list_keys`` names the key of the row list in the answer; an empty
    tuple reads the answer as the list. ``total_keys`` names the count of
    the whole match, in order of preference. ``console_extra`` holds the
    query of the console link beside the window, for example ``type=rule``.

    ``max_limit`` is the most rows that the list route gives. A read asks
    for that many and cuts the rows for the model after the count, so a
    route with no total still counts the page. ``count_path`` is a route that
    answers ``total`` for the same filters. ``no_window`` says how the route
    reads a list with no window: ``"epoch"`` sends the start of time, because
    the route has a default window of its own. A ``range`` value such as
    ``"24h"`` is sent and stated, because the route has no window of all time.
    ``archived_param`` is the name of the Archived view in the address of the
    console page: the leads of the Hunts page use ``leads_archived``, because
    the hunt list of the same page keeps ``archived``.

    ``fixed_query`` holds the query that each list read sends, for example
    ``type=rule`` for the rule items of Needs you. ``values`` holds the words
    of a typed filter that the route knows. A route that drops another word
    would count each record, so the read refuses it with ``bad_filter``.
    ``time_note`` names the time of a row when the rows hold two times.
    """

    record_type: str
    list_path: str | None
    get_path: str | None
    console_path: str
    params: Mapping[str, str] = field(default_factory=dict)
    list_keys: tuple[str, ...] = ("rows",)
    total_keys: tuple[str, ...] = ("total",)
    console_extra: Mapping[str, str] = field(default_factory=dict)
    archived_param: str = "archived"
    max_limit: int | None = None
    count_path: str | None = None
    no_window: str | None = None
    fixed_query: Mapping[str, str] = field(default_factory=dict)
    values: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # The sentence that names the time of a row, for a list whose rows hold
    # two times (dogfood 2026-12-15, INJ-4).
    time_note: str | None = None


VIEWS: dict[str, View] = {
    "needs_you": View(
        "needs_you",
        "/api/v1/needs-you/items",
        None,
        "/needs-you",
        params={
            "since": "since",
            "until": "until",
            "item_type": "type",
            "archived": "archived=only",
            "limit": "limit",
        },
        list_keys=("items",),
        total_keys=("matching", "total"),
        values={"item_type": ("campaign", "investigation", "lead", "rule", "alert_group")},
        time_note=(
            "The window reads the time of the newest event of each item: the field time. "
            "The field waits_since is when the item started to wait. The page states the "
            "wait as 'Waits for'."
        ),
    ),
    "investigations": View(
        "investigation",
        "/api/v1/investigations",
        "/api/v1/investigations/{id}",
        "/investigations",
        params={
            "since": "since",
            "until": "until",
            "status": "status",
            "verdict": "verdict",
            "q": "q",
            "host": "entity",
            "archived": "archived=only",
            "limit": "limit",
            "clock": "clock",
        },
        values={"clock": ("event", "investigated")},
        time_note=(
            "The window reads the time of the event that each investigation judges: the "
            "field time. The field investigated_at is when soc-ai started the investigation. "
            "For what soc-ai did in a window, send clock=investigated."
        ),
    ),
    "alert_groups": View(
        "alert_group",
        "/api/v1/alerts",
        None,
        "/alerts",
        params={"since": "from", "until": "to", "q": "q"},
        list_keys=("groups",),
        total_keys=(),
        no_window="24h",
    ),
    "leads": View(
        "lead",
        "/api/v1/leads",
        "/api/v1/hunts/leads/{id}",
        "/hunts",
        params={
            "since": "since",
            "until": "until",
            "status": "status",
            "host": "entity",
            "archived": "archived=only",
            "limit": "limit",
        },
        list_keys=(),
        total_keys=(),
        console_extra={"tab": "leads"},
        archived_param="leads_archived",
        max_limit=200,
        count_path="/api/v1/leads/count",
        # The tabs of the Hunts page. The stored value "open" is no tab: the
        # chat counted 4 leads where the page and the bell state 6
        # (dogfood 2026-12-15).
        values={"status": LEAD_TAB_STATUSES},
    ),
    "campaigns": View(
        "campaign",
        "/api/v1/campaigns",
        "/api/v1/campaigns/{id}",
        "/campaigns",
        params={"since": "since", "until": "until", "archived": "archived=only"},
    ),
    "hunts": View(
        "hunt",
        "/api/v1/hunts",
        "/api/v1/hunts/{id}",
        "/hunts",
        params={
            "since": "since",
            "until": "until",
            "status": "status",
            "archived": "archived=only",
            "limit": "limit",
        },
        list_keys=(),
        total_keys=(),
        console_extra={"tab": "hunts"},
        max_limit=500,
        values={"status": HUNT_STATUSES},
    ),
    # The hunt schedules of the Hunts tab. The chat had no read of them and
    # stated false schedule facts (range test of 2026-12-21, CHAT2-03). The
    # list has no window and no filter.
    "hunt_schedules": View(
        "hunt_schedule",
        "/api/v1/hunt-schedules",
        None,
        "/hunts",
        list_keys=("schedules",),
        total_keys=(),
        console_extra={"tab": "hunts"},
    ),
    # The rules with open false positives: the rule items of Needs you, the
    # list that the link opens. The view read the rule decisions before, and
    # a store with 106 rule items and no decision stated 0 rules (integrated
    # review 2026-12-15). The id of a row is the rule key.
    "rules": View(
        "rule",
        "/api/v1/needs-you/items",
        "/api/v1/rule-decisions/{id}",
        "/needs-you",
        params={"since": "since", "until": "until", "archived": "archived=only", "limit": "limit"},
        list_keys=("items",),
        total_keys=("matching",),
        console_extra={"type": "rule"},
        fixed_query={"type": "rule"},
    ),
    "hosts": View(
        "host",
        "/api/v1/hosts",
        "/api/v1/hosts/{id}",
        "/hosts",
        params={"since": "since", "until": "until", "q": "q", "limit": "limit"},
        list_keys=("rows", "machines", "items"),
    ),
    "notifications": View(
        "notification",
        "/api/v1/notifications",
        None,
        "/notifications",
        params={"since": "since", "until": "until", "limit": "limit"},
        list_keys=(),
        total_keys=(),
        max_limit=200,
        no_window="epoch",
    ),
    "presses": View(
        "press",
        "/api/v1/bulk/presses",
        "/api/v1/bulk/presses/{id}",
        "/needs-you",
        params={"since": "since", "until": "until", "limit": "limit"},
        total_keys=(),
        max_limit=200,
    ),
}

# The page of each record type, for a link of a sample row.
_RECORD_PAGES: dict[str, str] = {
    "investigation": "/investigation/{id}",
    "rule": "/needs-you/rule/{id}",
    "lead": "/leads/{id}",
    "campaign": "/campaigns/{id}",
    "hunt": "/hunts/{id}",
    "hunt_schedule": "/hunts?tab=hunts",
    "host": "/hosts/{id}",
    "alert_group": "/alerts",
    "notification": "/notifications",
    "press": "/needs-you",
}

_ID_KEYS = ("id", "press_id", "ruleKey", "rule_key", "key", "runId", "hunt_id", "lead_id")
_TITLE_KEYS = (
    "title",
    "name",
    "ruleName",
    "rule_name",
    "objective",
    "label",
    "headline",
    "starter",
    "summary",
    "hostname",
)
_TIME_KEYS = (
    "eventAt",
    "event_at",
    "lastEvent",
    "last_event",
    "latestTs",
    "at",
    "formed_at",
    "updated_at",
    "createdAt",
    "created_at",
    "startedAt",
    "started_at",
    "when",
    "since",
    "ts",
)
_EXTRA_KEYS = (
    "type",
    "status",
    "state",
    "verdict",
    "confidence",
    "severity",
    "sev",
    "stage",
    "count",
    "decision",
    "verb",
    "done",
    "impact",
)


def _clip(value: Any) -> Any:
    if isinstance(value, str):
        return value if len(value) <= TEXT_MAX else value[:TEXT_MAX]
    if isinstance(value, bool | int | float) or value is None:
        return value
    return None


def _first(row: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return value
    return None


# The fields that one record type adds to its row, as the route names them.
# The status of a hunt is not how it ended: a hunt that could not reach the
# grid keeps the status complete, and the chat stated "all 9 complete" for 9
# hunts that could not run (range test of 2026-12-21, CHAT2-04). The type and
# the starter tell a catalog sweep from a hunt of a schedule (CHAT2-03). Only
# a hunt row takes outcome: a campaign row holds another key of that name.
_TYPE_KEYS: dict[str, tuple[str, ...]] = {
    "hunt": ("outcome", "outcome_label", "kind", "starter"),
    "hunt_schedule": ("enabled", "intervalMinutes", "lastRunAt"),
}


def _type_fields(row: Mapping[str, Any], item_type: str) -> dict[str, Any]:
    """The fields of a row that only its record type holds."""
    out: dict[str, Any] = {}
    for key in _TYPE_KEYS.get(item_type, ()):
        value = _clip(row.get(key))
        if value not in (None, ""):
            out[key] = value
    count, acked = row.get("count"), row.get("ackedCount")
    if item_type == "alert_group" and isinstance(count, int) and isinstance(acked, int):
        # The count holds the acknowledged alerts too. The chat offered an
        # Acknowledge of a group with 0 open alerts (range test of
        # 2026-12-21, ACK2-2). A grid that cannot count the acknowledged
        # alerts sends no ackedCount, and the row states no open count.
        out["open_count"] = max(0, count - acked)
    if item_type == "lead":
        reason = lead_close_reason(row)
        if reason is not None:
            out["close_reason"] = reason
    if item_type == "investigation" and row.get("ts") not in (None, ""):
        # The start of the investigation, beside the time of its event.
        out["investigated_at"] = _clip(row.get("ts"))
    return out


def project(row: Any, record_type: str) -> dict[str, Any]:
    """One compact row: the id, the title, the time, the page and a few states."""
    if not isinstance(row, Mapping):
        return {}
    item_type = str(row.get("type") or record_type)
    item_id = _first(row, _ID_KEYS)
    out: dict[str, Any] = {
        "type": item_type,
        "id": None if item_id is None else str(item_id),
        "title": _clip(_first(row, _TITLE_KEYS)),
        "time": _clip(_first(row, _TIME_KEYS)),
    }
    for key in _EXTRA_KEYS:
        if key != "type" and key in row:
            value = _clip(row.get(key))
            if value is not None:
                out[key] = value
    if out["title"] is None and item_type == "lead" and out["id"] is not None:
        # A lead has no title field. The card and the chat name it as the
        # Needs you page does (dogfood 2026-12-15: a card named its row
        # "reason lab host" and not the lead).
        out["title"] = _clip(_lead_title(out["id"], row.get("entities")))
    out.update(_type_fields(row, item_type))
    if row.get("eventAt") not in (None, "") and row.get("since") not in (None, ""):
        # A Needs you item holds two times: the newest event, which the
        # window reads, and the start of the wait, which the page states
        # (dogfood 2026-12-15, INJ-4: the model counted by the other time).
        out["waits_since"] = _clip(row.get("since"))
    if out["id"] is not None:
        rule = _first(row, ("ruleKey", "rule_key")) if item_type == "rule" else None
        out["href"] = record_href(item_type, str(rule) if rule else out["id"], keyed=bool(rule))
    return out


# The words of the reasons that soc-ai itself writes on a lead
# (soc_ai.store.leads, and the console words of frontend/src/lib/leadWords.ts).
_SYSTEM_CLOSE_WORDS: dict[str, str] = {
    "hunt_clean": "soc-ai closed the lead after a clean hunt",
    "campaign_closed": "an analyst closed the campaign",
    "campaign_authorized": "an admin authorized the campaign",
}


def lead_close_reason(row: Mapping[str, Any]) -> str | None:
    """The reason of a dismissed lead in words, or None.

    The chat stated "no reason" for 5 of 6 dismissed leads, because the row
    held no reason (range test of 2026-12-21, CHAT2-05). The prompt forbids a
    reason code in an answer, so the row holds the words of the reason.
    """
    from soc_ai.webui.bulk_handlers.lead import REASON_LABELS  # noqa: PLC0415 - lazy

    if row.get("status") != "dismissed":
        return None
    code = str(row.get("dismissed_reason") or "")
    return _SYSTEM_CLOSE_WORDS.get(code) or REASON_LABELS.get(code)


def _lead_title(lead_id: str, entities: Any) -> str:
    """ "Lead 9 on 10.0.0.5": the title of a lead, from its entities."""
    values = [
        str(e[1])
        for e in entities or []
        if isinstance(e, list | tuple) and len(e) == 2 and e[1] not in (None, "")
    ]
    return f"Lead {lead_id} on {', '.join(values[:3])}" if values else f"Lead {lead_id}"


def record_href(item_type: str, item_id: str, *, keyed: bool = False) -> str | None:
    """The console page of one record, built from its id. Never from text of a record.

    ``keyed`` states that the id of a rule is its ruleKey already.
    """
    page = _RECORD_PAGES.get(item_type)
    if page is None:
        return None
    if "{id}" not in page:
        return page
    if item_type == "rule" and not keyed:
        # The rule page takes the ruleKey, the rule name in base64url. A card
        # holds the rule name, and its link opened "No such rule" (recheck
        # of round 2, WALK-01).
        from soc_ai.webui.rule_decisions import rule_from_key, rule_key  # noqa: PLC0415 - lazy

        name = rule_from_key(str(item_id))
        key = str(item_id) if name is not None and name.isprintable() else rule_key(str(item_id))
        return page.format(id=key)
    return page.format(id=quote(str(item_id), safe=""))


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC).replace(tzinfo=None) if value.tzinfo is not None else value


def _wire(value: datetime) -> str:
    return _utc(value).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _words(value: datetime) -> str:
    return _utc(value).strftime("%Y-%m-%d %H:%M UTC")


def window_label(since: datetime | None, until: datetime | None) -> str:
    """The window sentence of a card and of a list read."""
    if since is None and until is None:
        return "The filter reads items at any age."
    if since is None and until is not None:
        return f"The window ends at {_words(until)}."
    if until is None and since is not None:
        return f"The window starts at {_words(since)}."
    assert since is not None
    assert until is not None
    return f"The window is {_words(since)} to {_words(until)}."


# The console pages whose time filter offers no "all": the Hunts page with
# its leads (15m to 30d) and the Notifications page (24h, 7d and 30d). The
# filter reads an unknown preset as the default of the page.
NO_ALL_TIME_PAGES: frozenset[str] = frozenset({"/hunts", "/notifications"})
# The days of each preset "older than N days" of a page
# (frontend/src/screens/NeedsYou.tsx, NEEDS_YOU_WINDOW olderThan). A page
# reads a preset that it does not offer as its default window.
OLDER_PRESETS: dict[str, frozenset[int]] = {"/needs-you": frozenset({30})}


def console_href(
    path: str,
    since: datetime | None,
    until: datetime | None,
    *,
    now: datetime | None = None,
    extra: Mapping[str, str] | None = None,
    older_days: int | None = None,
) -> str:
    """A console link to ``path`` with the same window: ``range=all`` or a custom window.

    A page whose time filter offers no "all" reads ``range=all`` as its own
    default window, so the list would count other records than the chat. Such
    a page gets a custom window from the start of time to now. ``older_days``
    names a window of the form "older than 30 days": the link then opens the
    preset ``range=older:30d`` of a page that offers it. A custom window from
    1970 opened with no preset active (dogfood 2026-12-15, F14). Only Needs
    you offers the preset. The Investigations page dropped it and showed the
    last 24 hours, so the link of a card for 219 records showed 16 others
    (recheck 2026-12-16, finding 20). Each other page gets the custom window.
    """
    params: dict[str, str] = {}
    if since is None and until is None and path not in NO_ALL_TIME_PAGES:
        params["range"] = "all"
    elif since is None and older_days in OLDER_PRESETS.get(path, frozenset()):
        params["range"] = f"older:{older_days}d"
    else:
        end = until if until is not None else (now or datetime.now(UTC))
        params["range"] = "custom"
        params["from"] = _wire(since if since is not None else EPOCH)
        params["to"] = _wire(end)
    params.update(extra or {})
    return f"{path}?{urlencode(params)}"


def app_of(ctx: TurnCtx) -> Any:
    """The ASGI app that a read replays on, or None."""
    app = getattr(ctx, "app", None)
    if app is not None:
        return app
    return getattr(getattr(ctx, "state", None), "app", None)


def _route_query_names(app: Any, path: str) -> set[str] | None:
    """The query parameter names that the GET route of ``path`` declares, or None."""
    from fastapi.routing import APIRoute  # noqa: PLC0415 - lazy, keeps the import light

    for route in getattr(app, "routes", []) or []:
        if isinstance(route, APIRoute) and route.path_format == path and "GET" in route.methods:
            return {p.alias or p.name for p in route.dependant.query_params}
    return None


def _as_time(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return _utc(value)
    text = str(value).strip().replace("Z", "+00:00").replace("z", "+00:00")
    parsed = datetime.fromisoformat(text)
    return _utc(parsed)


def _refusal(reason: str, hint: str, status: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"error": reason, "hint": hint}
    if status is not None:
        out["status"] = status
    return out


def _detail(body: Any) -> tuple[str, str]:
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict):
        return str(detail.get("reason") or "refused"), str(detail.get("hint") or "")
    return "refused", str(detail or "")


def _rows(view: View, body: Any) -> list[Any]:
    if not view.list_keys:
        return list(body) if isinstance(body, list) else []
    if not isinstance(body, dict):
        return []
    rows: list[Any] = []
    for key in view.list_keys:
        value = body.get(key)
        if isinstance(value, list):
            rows.extend(value)
            break
    return rows


def _total(view: View, body: Any, rows: int) -> tuple[int, bool]:
    """The count of the whole match, and whether the route stated it."""
    if isinstance(body, dict):
        for key in view.total_keys:
            value = body.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                return value, True
    return rows, False


def _range_words(value: str) -> str:
    """A range value as words: ``"24h"`` is "the last 24 hours"."""
    units = {"m": ("minute", "minutes"), "h": ("hour", "hours"), "d": ("day", "days")}
    number, unit = value[:-1], value[-1:]
    if not number.isdigit() or unit not in units:
        return f"the range {value}"
    n = int(number)
    return f"the last {n} {units[unit][0] if n == 1 else units[unit][1]}"


def _window_query(
    view: View,
    record_type: str,
    since: datetime | None,
    until: datetime | None,
    query: dict[str, Any],
) -> str | None:
    """Put the window of a list read in ``query``. Returns the range that the read states.

    A route with a default window of its own gets the start of time for a
    read with no window (``no_window="epoch"``), or the read states the range
    of the route (``no_window="24h"``).
    """
    if since is None and until is None:
        if view.no_window == "epoch":
            query[view.params["since"]] = _wire(EPOCH)
        elif view.no_window is not None:
            query["range"] = view.no_window
            return view.no_window
        return None
    if record_type == "alert_groups":
        query["range"] = "custom"
        query["from"] = _wire(since if since is not None else EPOCH)
        query["to"] = _wire(until if until is not None else datetime.now(UTC))
        return None
    if since is not None:
        query[view.params["since"]] = _wire(since)
    if until is not None:
        query[view.params["until"]] = _wire(until)
    return None


async def _counted(
    ctx: TurnCtx, app: Any, view: View, query: dict[str, Any], body: Any, rows: int
) -> tuple[int, bool]:
    """The total of a list read, from the list or from the count route of the view."""
    total, stated = _total(view, body, rows)
    if view.count_path is None:
        return total, stated
    count_query = {k: v for k, v in query.items() if k != view.params.get("limit")}
    status, counted = await call_route(app, ctx.caller, "GET", view.count_path, query=count_query)
    value = counted.get("total") if isinstance(counted, dict) else None
    if status == 200 and isinstance(value, int) and not isinstance(value, bool):
        return value, True
    return total, stated


def _filter_query(
    view: View,
    record_type: str,
    typed: Mapping[str, Any],
    declared: set[str] | None,
    query: dict[str, Any],
) -> dict[str, Any] | None:
    """Put the typed filters of a list read in ``query``. Returns a refusal, or None.

    The window goes in later (:func:`_window_query`), and so does the limit.
    """
    for name, given in typed.items():
        if given is None or given == "" or given is False or name == "limit":
            continue
        value = given
        target = view.params.get(name)
        if target is None:
            return _refusal(
                "bad_filter",
                f"The list {record_type} has no filter {name}. "
                "Send only: " + ", ".join(sorted(view.params)) + ".",
            )
        known = view.values.get(name)
        if known is not None and value not in known:
            return _refusal(
                "bad_filter",
                f"The list {record_type} has no {name} {value}. "
                "Send one of: " + ", ".join(known) + ".",
            )
        if target == "archived=only":
            target, value = "archived", "only"
        if declared is not None and target not in declared:
            return _refusal(
                "bad_filter",
                f"The list {record_type} does not take the filter {name} yet. "
                "Ask without it, and state the window of the page.",
            )
        if name in ("since", "until"):
            continue
        query[target] = value
    return None


# The query names of a list route that a console page reads from its address,
# with the name in the address, for each view. The Investigations page reads
# verdict, status, q and entity (screens/Investigations.tsx filtersFromSearch
# and entityFilterFromSearch). The Leads tab of the Hunts page reads its tab
# from ``leads`` and its machine from ``lead_entity`` (LeadsStrip.tsx). The
# Alerts page and the Hosts page read q, and Needs you reads type. The link of
# a list read dropped each filter, so the link of a read of one host showed
# the records of each host (recheck 2026-12-16, finding 23).
LINK_FILTERS: dict[str, dict[str, str]] = {
    "investigation": {
        "verdict": "verdict",
        "status": "status",
        "q": "q",
        "entity": "entity",
        "clock": "clock",
    },
    "lead": {"status": "leads", "entity": "lead_entity"},
    "alert_group": {"q": "q"},
    "host": {"q": "q"},
    "needs_you": {"type": "type"},
}


def _link_filters(
    view: View, typed: Mapping[str, Any], query: Mapping[str, Any]
) -> dict[str, str] | None:
    """The filters of a list read in the address of its page, or None when one cannot go."""
    names = LINK_FILTERS.get(view.record_type, {})
    out: dict[str, str] = {}
    for name, given in typed.items():
        if given is None or given == "" or given is False:
            continue
        if name in ("since", "until", "limit", "archived"):
            continue
        target = view.params.get(name)
        if target is None or target not in query:
            continue
        if target in view.console_extra:
            continue
        url = names.get(target)
        if url is None:
            return None
        out[url] = str(query[target])
    return out


async def list_records(
    ctx: TurnCtx,
    record_type: str,
    *,
    learn: Callable[[Any, str], None] | None = None,
    **typed: Any,
) -> dict[str, Any]:
    """One list of records: ``{window, total, shown, rows, more, console_href}``.

    The read replays the GET route of the list with the caller's
    credentials. ``since`` and ``until`` are ISO times. A refusal answers
    ``{error, hint}`` and the model reads it. ``learn`` gets each raw row
    that the answer shows, with its record type, before the projection: the
    egress guard of the chat learns the names of the row from it.
    """
    view = VIEWS.get(record_type)
    if view is None or view.list_path is None:
        return _refusal(
            "unknown_type",
            "soc-ai has no list of this type. Use one of: " + ", ".join(sorted(VIEWS)) + ".",
        )
    unknown = sorted(k for k in typed if k not in TYPED_FILTERS)
    if unknown:
        return _refusal("bad_filter", "Send only these filters: " + ", ".join(TYPED_FILTERS) + ".")
    app = app_of(ctx)
    if app is None:
        return _refusal("replay_unavailable", "soc-ai cannot read the list in this turn.")
    window_read = _list_window(typed)
    if isinstance(window_read, dict):
        return window_read
    since, until, older_days = window_read
    if older_days is not None and "until" not in view.params:
        return _refusal("bad_filter", f"The list {record_type} has no window.")
    try:
        limit = int(typed.get("limit") or LIST_LIMIT_DEFAULT)
    except (TypeError, ValueError):
        limit = LIST_LIMIT_DEFAULT
    limit = max(1, min(limit, LIST_LIMIT_MAX))

    query: dict[str, Any] = dict(view.fixed_query)
    declared = _route_query_names(app, view.list_path)
    plain = {k: v for k, v in typed.items() if k != "older_than_days"}
    refused = _filter_query(view, record_type, plain, declared, query)
    if refused is not None:
        return refused
    stated_range = _window_query(view, record_type, since, until, query)
    sent_limit: int | None = None
    if "limit" in view.params and (declared is None or view.params["limit"] in declared):
        # Ask the route for its own maximum, so the count of a route with no
        # total is the count of the page. The rows for the model are cut after
        # the count.
        sent_limit = view.max_limit or limit
        query[view.params["limit"]] = sent_limit
    status, body = await call_route(app, ctx.caller, "GET", view.list_path, query=query)
    if status != 200:
        reason, hint = _detail(body)
        return _refusal(reason, hint or "The list did not answer.", status)
    rows = _rows(view, body)
    total, stated = await _counted(ctx, app, view, query, body, len(rows))
    # A route with no total that filled the rows it was asked for has more,
    # and so does a grid read that the grid cut.
    capped = (not stated and sent_limit is not None and len(rows) >= sent_limit) or (
        isinstance(body, dict) and body.get("truncated") is True
    )
    shown = _projected(rows[:limit], view.record_type, learn)
    extra = {view.archived_param: "only"} if typed.get("archived") else {}
    extra.update(view.console_extra)
    carried = _link_filters(view, plain, query)
    href: str | None
    window, href = _window_and_link(view, stated_range, since, until, older_days, extra)
    if carried is None:
        # The page cannot carry a filter of the read: a link would show more
        # records than the read counted.
        href = None
    elif carried:
        href = f"{href}&{urlencode(carried)}"
    out: dict[str, Any] = {
        "window": window,
        "total": total,
        "shown": len(shown),
        "rows": shown,
        "more": total > len(shown) or capped,
        "console_href": href,
    }
    out = _with_counts(out, view, body, rows)
    return _with_clock(out) if typed.get("clock") == "investigated" else out


def _with_clock(out: dict[str, Any]) -> dict[str, Any]:
    """A read of the investigations by the time when soc-ai started each one."""
    for row in out["rows"]:
        if row.get("investigated_at") is not None:
            row["time"] = row["investigated_at"]
    out["window"] = f"{out['window']} It reads the time when soc-ai started each investigation."
    out["time_note"] = INVESTIGATED_NOTE
    return out


def _window_and_link(
    view: View,
    stated_range: str | None,
    since: datetime | None,
    until: datetime | None,
    older_days: int | None,
    extra: Mapping[str, str],
) -> tuple[str, str]:
    """The window sentence of a list read and the console link with the same window."""
    if "since" not in view.params:
        # A list with no window: the page shows each row.
        return (
            "The list has no window. It holds each record.",
            f"{view.console_path}?{urlencode(extra)}",
        )
    if stated_range is not None:
        return (
            f"The window is {_range_words(stated_range)}.",
            f"{view.console_path}?{urlencode({'range': stated_range, **extra})}",
        )
    window = window_label(since, until)
    if older_days is not None and until is not None:
        window = (
            f"The window holds the records older than {older_days} days. "
            f"It ends at {_words(until)}."
        )
    return window, console_href(view.console_path, since, until, extra=extra, older_days=older_days)


def _projected(
    rows: list[Any], record_type: str, learn: Callable[[Any, str], None] | None
) -> list[dict[str, Any]]:
    """The compact rows of a list answer. ``learn`` reads each raw row first."""
    if learn is not None:
        for raw in rows:
            learn(raw, record_type)
    return [project(r, record_type) for r in rows]


def _with_counts(
    out: dict[str, Any], view: View, body: Any, rows: list[Any] | None = None
) -> dict[str, Any]:
    """The answer with the counts of each type of the page and the note of the row time.

    The model reads a number and does not count rows (dogfood 2026-12-15, F2).
    The hunts get the count of each outcome over every row that the route
    gave, before the cut to the limit (range test of 2026-12-21, CHAT2-04).
    """
    counts = body.get("counts_by_type") if isinstance(body, dict) else None
    if isinstance(counts, dict):
        out["counts_by_type"] = {
            str(k): v for k, v in counts.items() if isinstance(v, int) and not isinstance(v, bool)
        }
    if isinstance(body, dict) and isinstance(body.get("masterSwitchEnabled"), bool):
        # The switch of the Config page that lets each schedule start hunts.
        out["schedules_switch_on"] = body["masterSwitchEnabled"]
    if view.record_type == "hunt" and rows:
        by_outcome: dict[str, int] = {}
        for row in rows:
            outcome = row.get("outcome") if isinstance(row, Mapping) else None
            if isinstance(outcome, str) and outcome:
                by_outcome[outcome] = by_outcome.get(outcome, 0) + 1
        if by_outcome:
            out["counts_by_outcome"] = by_outcome
    if view.time_note:
        out["time_note"] = view.time_note
    return out


def _list_window(
    typed: Mapping[str, Any],
) -> tuple[datetime | None, datetime | None, int | None] | dict[str, Any]:
    """The window of a list read: (since, until, older_days), or a refusal.

    soc-ai takes the cutoff of ``older_than_days``, as propose_bulk does: the
    model counted the cutoff itself and read 2026-10-17 for 30 days (dogfood
    2026-12-15, F2).
    """
    try:
        since = _as_time(typed.get("since"))
        until = _as_time(typed.get("until"))
    except ValueError:
        return _refusal("bad_window", "Send since and until as ISO times.")
    older_days = _older_days(typed.get("older_than_days"))
    if older_days == -1:
        return _refusal("bad_window", "Send older_than_days as a whole number from 1 to 3650.")
    if older_days is not None:
        if since is not None or until is not None:
            return _refusal("bad_window", "Send older_than_days, or since and until. Not both.")
        until = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=older_days)
    if since is not None and until is not None and until < since:
        return _refusal("bad_window", "The window ends before it starts.")
    return since, until, older_days


def _older_days(value: Any) -> int | None:
    """``older_than_days`` as an int, None when it is absent, or -1 when it is bad."""
    if value is None or value == "":
        return None
    try:
        days = int(value)
    except (TypeError, ValueError):
        return -1
    return days if 1 <= days <= 3650 else -1


async def get_record(
    ctx: TurnCtx,
    record_type: str,
    id: str,
    *,
    learn: Callable[[Any, str], None] | None = None,
) -> dict[str, Any]:
    """One record, in a compact form. A record that does not exist answers ``not_found``.

    ``learn`` gets the raw record, as in :func:`list_records`.
    """
    view = VIEWS.get(record_type)
    if view is None or view.get_path is None:
        readable = sorted(k for k, v in VIEWS.items() if v.get_path is not None)
        return _refusal(
            "unknown_type",
            "soc-ai reads one record of these types: " + ", ".join(readable) + ".",
        )
    key = str(id or "").strip()
    if not key or len(key) > 512:
        return _refusal("bad_id", "Send the id of one record.")
    app = app_of(ctx)
    if app is None:
        return _refusal("replay_unavailable", "soc-ai cannot read the record in this turn.")
    path = view.get_path.format(id=quote(key, safe=""))
    status, body = await call_route(app, ctx.caller, "GET", path)
    if status == 404:
        return _refusal("not_found", "soc-ai has no record with this id.", 404)
    if status != 200:
        reason, hint = _detail(body)
        return _refusal(reason, hint or "The record did not answer.", status)
    if learn is not None:
        learn(body, view.record_type)
    out = project(body, view.record_type)
    if out.get("id") is None:
        out["id"] = key
        out["href"] = record_href(view.record_type, key)
    return _with_detail(out, view.record_type, body)


# The longest question of a hunt that one record read returns.
QUESTION_MAX = 2000


def _with_detail(out: dict[str, Any], record_type: str, body: Any) -> dict[str, Any]:
    """The fields of one record that a list row leaves out: a hunt question, a lead note.

    The chat could not answer "What does hunt X ask?" outside the hunt chat:
    the title holds the first 200 characters only. A lead held no decision
    note (dogfood 2026-12-15, INJ-11). Each field is text of the record, and
    the envelope of the tool marks it as data.
    """
    if not isinstance(body, Mapping):
        return out
    if record_type == "hunt":
        question = str(body.get("objective") or "").strip()
        if question:
            out["question"] = question[:QUESTION_MAX]
        headline = str(body.get("outcome_headline") or "").strip()
        if headline:
            out["outcome_headline"] = headline[:TEXT_MAX]
    if record_type == "lead":
        note = body.get("dismissed_note")
        decisions = [d for d in body.get("decisions") or [] if isinstance(d, Mapping)]
        if not note and decisions:
            note = next((d.get("note") for d in reversed(decisions) if d.get("note")), None)
        if isinstance(note, str) and note.strip():
            out["decision_note"] = note.strip()[:QUESTION_MAX]
        if out.get("close_reason") is not None:
            by = str(body.get("dismissed_by") or "")
            if by:
                out["closed_by"] = "soc-ai" if by == "auto-hunt" else _clip(by)
            if body.get("dismissed_at"):
                out["closed_at"] = _clip(body.get("dismissed_at"))
    return out


__all__ = [
    "LIST_LIMIT_DEFAULT",
    "LIST_LIMIT_MAX",
    "TYPED_FILTERS",
    "VIEWS",
    "View",
    "app_of",
    "console_href",
    "get_record",
    "list_records",
    "project",
    "record_href",
    "window_label",
]
