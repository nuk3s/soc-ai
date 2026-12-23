"""The chat actions of the console of the operator: status, saved views, Dashboard and tours.

Each route acts on the operator who presses, so a card here changes the
console of that operator only. ``POST /api/v1/me/password`` is no action: a
password never comes through the chat (``EXCLUDED`` in the registry).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Literal, Self

from pydantic import BaseModel, Field, model_validator

from soc_ai.webui.chat_actions.catalog_common import (
    NoParams,
    Params,
    Text,
    act,
    echo_target,
    fixed_call,
    listed,
    lookup_target,
    needs_words,
    per_target,
    text_field,
    titled,
    value_field,
)
from soc_ai.webui.chat_actions.registry import FrozenAction

Screen = Literal["alerts", "investigations", "hunts", "hosts"]
SCREEN_WORDS: dict[str, tuple[str, ...]] = {
    "alerts": ("alerts", "alert"),
    "investigations": ("investigations", "investigation"),
    "hunts": ("hunts", "hunt"),
    "hosts": ("hosts", "host"),
}
# The most panels of one Dashboard layout (DashboardLayoutIn.panels).
PANELS_MAX = 64
# The filters of a saved view that hold one text, for each page. Each page
# keeps its own filter state (frontend/src/screens: the ``savedQuery`` or
# ``currentQuery`` of the page), and a list or a time window of a page is no
# filter here. A key of a filter is a closed set: the model cannot store a
# key that the page does not read.
ViewFilter = Literal[
    "view",
    "range",
    "q",
    "groupBy",
    "kind",
    "role",
    "agent",
    "activity",
    "seen",
    "declared",
    "sort",
    "dir",
]
# The word of each filter key on a card. The console names a filter by its
# control: "kind" is the type filter of the Hunts page.
FILTER_WORDS: dict[str, str] = {
    "view": "view",
    "range": "range",
    "q": "search",
    "groupBy": "grouping",
    "kind": "type",
    "role": "role",
    "agent": "agent",
    "activity": "activity",
    "seen": "seen",
    "declared": "declared",
    "sort": "sort",
    "dir": "direction",
}
SCREEN_FILTERS: dict[str, frozenset[str]] = {
    "alerts": frozenset({"view", "range"}),
    "investigations": frozenset({"range", "q", "groupBy"}),
    "hunts": frozenset({"range", "kind"}),
    "hosts": frozenset({"q", "role", "agent", "activity", "seen", "declared", "sort", "dir"}),
}

_NO_SO = "Writes nothing to Security Onion."
_OWN = "Changes the console of the operator who presses only."


class StatusParams(Params):
    """The status line of the operator, as the operator typed it. ``me.clear_status`` clears it."""

    status: str = text_field(max_length=120)


class ViewParams(Params):
    """A saved view: the page, the name and the filters, as the operator typed them.

    A filter key is one of the filters of the page, and its value needs a
    character that is not a space.
    """

    screen: Screen = Field(json_schema_extra={"grounding": "enum"})
    name: str = text_field(max_length=64)
    filters: dict[ViewFilter, Text] = value_field(default_factory=dict, max_length=20)

    @model_validator(mode="after")
    def _filters_of_the_page(self) -> Self:
        wrong = sorted(set(self.filters) - SCREEN_FILTERS.get(self.screen, frozenset()))
        if wrong:
            raise ValueError(f"the page {self.screen} has no filter {', '.join(wrong)}")
        return self


class ViewName(Params):
    """One saved view of the operator by its name."""

    name: str = text_field(max_length=64)


class LayoutParams(Params):
    """The Dashboard layout: the place and the size of each panel, as the operator typed them."""

    panels: list[dict[str, str | int]] = value_field(
        default_factory=list, min_length=1, max_length=PANELS_MAX
    )


def _layout_line(params: BaseModel) -> str:
    """The sample line of a Dashboard layout: the count of the panels."""
    count = len(list(getattr(params, "panels", [])))
    return f"{count:,} {'panel' if count == 1 else 'panels'}"


def _views(body: Any) -> list[Mapping[str, Any]]:
    rows = body.get("rows") if isinstance(body, Mapping) else None
    return [r for r in rows or [] if isinstance(r, Mapping)]


def _view_title(params: BaseModel, target: str) -> str:
    """The name of the view, its page and each filter that the press stores."""
    filters = dict(getattr(params, "filters", {}) or {})
    return titled(
        target,
        f"page {getattr(params, 'screen', '')}",
        *(f"{FILTER_WORDS.get(key, key)} {value}" for key, value in sorted(filters.items())),
    )


def _view_body(frozen: FrozenAction) -> dict[str, Any]:
    params = frozen.params
    return {
        "screen": getattr(params, "screen", ""),
        "name": getattr(params, "name", ""),
        "query": dict(getattr(params, "filters", {})),
    }


def _tours(off: bool) -> Callable[[FrozenAction], dict[str, Any]]:
    def body(frozen: FrozenAction) -> dict[str, Any]:
        return {"off": off, "seen": {}}

    return body


act(
    "me.set_status",
    "POST",
    "/api/v1/me/status",
    label="Set my status",
    note=f"Sets the status line that the other operators see beside the name. {_NO_SO}",
    params=StatusParams,
    target=echo_target(
        "status", lambda ctx, p: ["status"], lambda p, i: str(getattr(p, "status", ""))
    ),
    build=fixed_call(
        "POST", "/api/v1/me/status", body=lambda f: {"status": getattr(f.params, "status", "")}
    ),
    verbs=("set", "change", "update"),
    request_check=needs_words("status"),
)
act(
    "me.clear_status",
    "POST",
    "/api/v1/me/status",
    label="Clear my status",
    note=f"Removes the status line beside the name. {_NO_SO}",
    params=NoParams,
    build=fixed_call("POST", "/api/v1/me/status", body=lambda f: {"status": ""}),
    verbs=("clear", "remove", "delete"),
    request_check=needs_words("status"),
)
act(
    "me.save_view",
    "POST",
    "/api/v1/me/views",
    label="Save the view",
    note=f"Saves the filters under the name. A view of the same name gets the new filters. {_OWN}",
    params=ViewParams,
    target=echo_target("view", lambda ctx, p: listed(getattr(p, "name", None)), _view_title),
    build=fixed_call("POST", "/api/v1/me/views", body=_view_body),
    verbs=("save",),
    enum_words=SCREEN_WORDS,
    request_check=needs_words("view"),
)
act(
    "me.delete_view",
    "DELETE",
    "/api/v1/me/views/{view_id}",
    label="Delete the saved view",
    note=f"Deletes the saved view. No undo exists. {_OWN}",
    params=ViewName,
    target=lookup_target(
        "view",
        "/api/v1/me/views",
        _views,
        wanted=lambda p: listed(getattr(p, "name", None)),
        match_key="name",
    ),
    build=per_target("DELETE", "/api/v1/me/views/{0}"),
    stakes="no_undo",
    verbs=("delete",),
    request_check=needs_words("view"),
)
act(
    "me.set_dashboard_layout",
    "PUT",
    "/api/v1/me/dashboard-layout",
    label="Arrange my Dashboard",
    note=f"Keeps the new place and size of each panel. {_OWN}",
    params=LayoutParams,
    build=fixed_call(
        "PUT",
        "/api/v1/me/dashboard-layout",
        body=lambda f: {"panels": [dict(p) for p in getattr(f.params, "panels", [])]},
    ),
    verbs=("arrange", "move", "set", "put"),
    describe=_layout_line,
    request_check=needs_words("dashboard", "layout", "panel", "panels"),
)
act(
    "me.reset_dashboard",
    "DELETE",
    "/api/v1/me/dashboard-layout",
    label="Reset my Dashboard",
    note=f"The Dashboard gets the layout that ships with soc-ai. {_OWN}",
    params=NoParams,
    build=fixed_call("DELETE", "/api/v1/me/dashboard-layout"),
    verbs=("reset", "restore"),
    request_check=needs_words("dashboard", "layout"),
)
act(
    "me.tours_off",
    "PUT",
    "/api/v1/me/tours",
    label="Hide the first-visit card",
    note=(
        "The console does not show the first-visit card to the operator. No tour starts by "
        f"itself. The Help menu opens the tours. {_OWN}"
    ),
    params=NoParams,
    build=fixed_call("PUT", "/api/v1/me/tours", body=_tours(True)),
    verbs=("turn off", "hide", "stop", "disable"),
    request_check=needs_words("tour", "tours", "card"),
)
act(
    "me.tours_on",
    "PUT",
    "/api/v1/me/tours",
    label="Show the first-visit card again",
    note=(
        "The console shows the first-visit card on the next load of a page. The Help menu "
        f"opens the tours. {_OWN}"
    ),
    params=NoParams,
    build=fixed_call("PUT", "/api/v1/me/tours", body=_tours(False)),
    # No action opens a tour, so a request that names only a tour gets no card.
    verbs=("turn on", "show", "enable"),
    request_check=needs_words("card"),
)


__all__ = [
    "FILTER_WORDS",
    "PANELS_MAX",
    "SCREEN_FILTERS",
    "SCREEN_WORDS",
    "LayoutParams",
    "StatusParams",
    "ViewName",
    "ViewParams",
]
