"""The write routes of the interactive public demo: open or closed, with a reason.

The table names each route of the app that has a method other than GET, HEAD and
OPTIONS. ``tests/test_demo_open_routes.py`` compares it with the route table of
the app, so a new route fails the test until it has an entry here. A route with
no entry is closed.

The table serves the demo with ``SOC_AI_DEMO_COPIES`` above 0 only. The demo
without copies keeps the allow list of :mod:`soc_ai.main`.

An open route is not a permission. The route runs in the private copy of the
visitor, and each gate of the product still holds there. An admin route is
always closed: :func:`soc_ai.api.webui._shared.require_admin_api` refuses it in
the demo also when somebody opens it here by mistake.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# The methods that change no state. Each other method needs an open route.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Why a route is closed.
_SETTINGS = "One settings object serves all visitors, and some routes send a request to an address."
_ACCOUNT = "The demo has no accounts. A token goes around the cookie of the visitor."
_TEXT_OR_SCHEDULE = "It stores text with no bound on the count, or it starts work with no visitor."
_ANALYTIC = "It gives a visitor control of the load on the grid, or it needs a real model."
_LONG_WORK = "One press starts long work, and one status serves all visitors."
_ADMIN_DECISION = "It is behind the admin gate, and the demo makes no hole in that gate."
_DELETE = "A visitor loses the story of the sample data. Archive shows the same idea."
_NOT_NEEDED = "The console does not use it. A stream holds a connection open."
_RELEASE_2 = "Release 2 of the interactive demo opens it."


@dataclass(frozen=True)
class DemoRoute:
    """One write route of the app, as the interactive demo sees it."""

    method: str
    # The path template, equal to ``route.path`` of the app.
    path: str
    open: bool
    # The reason of a closed route. Empty for an open one.
    reason: str = ""
    # The route needs the private copy, and the first such request makes it.
    # False: the route stores nothing, and a reader with no copy can use it.
    needs_copy: bool = False
    # The route starts an investigation, so the investigation limits hold too.
    starts_investigation: bool = False


def _full(path: str) -> str:
    return path if path.startswith("/") else f"/api/v1/{path}"


def _open(
    method: str, path: str, *, needs_copy: bool = True, starts_investigation: bool = False
) -> DemoRoute:
    return DemoRoute(
        method,
        _full(path),
        open=True,
        needs_copy=needs_copy,
        starts_investigation=starts_investigation,
    )


def _closed(method: str, path: str, reason: str) -> DemoRoute:
    return DemoRoute(method, _full(path), open=False, reason=reason)


DEMO_ROUTES: tuple[DemoRoute, ...] = (
    # Open. The first of these requests makes the copy of the visitor.
    _open("POST", "alerts/ack-events"),
    _open("POST", "alerts/ack-group"),
    _open("POST", "alerts/assign"),
    _open("POST", "alerts/escalate-group"),
    _open("POST", "escalations/check"),
    _open("POST", "investigations/{inv_id}/actions/{index}/execute"),
    _open("POST", "investigations/{inv_id}/actions/{index}/dismiss"),
    _open("POST", "investigations/{inv_id}/actions/{index}/restore"),
    _open("POST", "investigations/{inv_id}/override"),
    _open("POST", "investigations/{inv_id}/close-no-verdict"),
    _open("POST", "investigations/{inv_id}/close-no-verdict/undo"),
    _open("POST", "investigations/{inv_id}/handled"),
    _open("POST", "investigations/{inv_id}/handled/undo"),
    _open("POST", "investigations/{inv_id}/dismiss-error"),
    _open("POST", "investigations/{inv_id}/dismiss-error/undo"),
    _open("POST", "investigations/{inv_id}/cancel"),
    _open("POST", "hunts/leads/{lead_id}/dismiss"),
    _open("POST", "hunts/leads/{lead_id}/reopen"),
    _open("POST", "hunts/leads/{lead_id}/close-promoted"),
    _open("POST", "hunts/leads/{lead_id}/keep-open"),
    _open("POST", "hunts/leads/bulk-dismiss"),
    _open("POST", "hunts/leads/bulk-reopen"),
    _open("POST", "hunts/leads/bulk-dismiss-again"),
    _open("POST", "hunts/observations/{observation_id}/benign"),
    _open("POST", "grid/gaps/{gap_id}/hits/benign"),
    _open("POST", "hunts/shadow-hits/{obs_id}/read"),
    _open("POST", "hunts/shadow-hits/read-all"),
    _open("POST", "hunts/shadow-hits/read-analytic"),
    _open("POST", "rule-decisions/{rule_key}"),
    _open("POST", "rule-decisions/{rule_key}/end"),
    _open("POST", "bulk/preview"),
    _open("POST", "bulk/execute"),
    _open("POST", "bulk/presses/{press_id}/stop"),
    _open("POST", "bulk/presses/{press_id}/undo"),
    _open("POST", "campaigns/{campaign_id}/acknowledge"),
    _open("POST", "campaigns/{campaign_id}/case"),
    _open("POST", "campaigns/{campaign_id}/case/retry"),
    _open("POST", "campaigns/{campaign_id}/close"),
    _open("POST", "campaigns/{campaign_id}/reopen"),
    _open("POST", "campaigns/{campaign_id}/exclude"),
    _open("POST", "campaigns/{campaign_id}/include"),
    _open("POST", "campaigns/{campaign_id}/overrides/{run_id}/undo"),
    _open("POST", "campaigns/{campaign_id}/revoke-authorization"),
    _open("POST", "authorized-activity/{authorization_id}/revoke"),
    # Open. Each one starts a scripted investigation in the copy.
    _open("POST", "hunt", starts_investigation=True),
    _open("POST", "investigations/rehunt", starts_investigation=True),
    _open("POST", "investigations/{inv_id}/request-more-info", starts_investigation=True),
    # Open. The recorded answer needs no copy, and the route stores nothing.
    _open("POST", "chat", needs_copy=False),
    _open("DELETE", "chat", needs_copy=False),
    _open("POST", "investigations/{inv_id}/chat", needs_copy=False),
    _open("POST", "dossiers/{ip}/chat", needs_copy=False),
    _open("DELETE", "dossiers/{ip}/chat", needs_copy=False),
    _open("POST", "hunts/leads/{lead_id}/chat", needs_copy=False),
    _open("DELETE", "hunts/leads/{lead_id}/chat", needs_copy=False),
    _open("POST", "hunts/{hunt_id}/chat", needs_copy=False),
    _open("POST", "hunts/chat", needs_copy=False),
    # Open. A route of the demo itself. The app has it only when interactive() is true.
    _open("POST", "demo/reset", needs_copy=False),
    # Closed: Settings, keys, connections and identifiers.
    _closed("POST", "config/api-keys", _SETTINGS),
    _closed("DELETE", "config/api-keys/{key}", _SETTINGS),
    _closed("POST", "config/danger/setting", _SETTINGS),
    _closed("DELETE", "config/danger/setting/{key}", _SETTINGS),
    _closed("POST", "config/danger/test/{target}", _SETTINGS),
    _closed("POST", "config/model-battery", _SETTINGS),
    _closed("POST", "config/notify/test", _SETTINGS),
    _closed("DELETE", "config/notify/webhook", _SETTINGS),
    _closed("POST", "config/notify/webhook", _SETTINGS),
    _closed("POST", "config/rag/reembed", _SETTINGS),
    _closed("POST", "config/setting", _SETTINGS),
    _closed("DELETE", "config/setting/{key}", _SETTINGS),
    _closed("POST", "internal-identifiers", _SETTINGS),
    _closed("POST", "internal-identifiers/{ident_id}/activate", _SETTINGS),
    _closed("DELETE", "internal-identifiers/{ident_id}", _SETTINGS),
    _closed("POST", "internal-identifiers/{ident_id}/deactivate", _SETTINGS),
    _closed("POST", "internal-identifiers/{ident_id}/dismiss", _SETTINGS),
    _closed("POST", "updates/check", _SETTINGS),
    # Closed: Accounts and sign-in.
    _closed("POST", "config/tokens", _ACCOUNT),
    _closed("POST", "config/tokens/{token_id}/revoke", _ACCOUNT),
    _closed("POST", "config/users", _ACCOUNT),
    _closed("POST", "config/users/{user_id}/reset-password", _ACCOUNT),
    _closed("POST", "config/users/{user_id}/set-role", _ACCOUNT),
    _closed("POST", "config/users/{user_id}/toggle-disabled", _ACCOUNT),
    _closed("POST", "login", _ACCOUNT),
    _closed("POST", "logout", _ACCOUNT),
    _closed("DELETE", "me/dashboard-layout", _ACCOUNT),
    _closed("PUT", "me/dashboard-layout", _ACCOUNT),
    _closed("POST", "me/password", _ACCOUNT),
    _closed("POST", "me/status", _ACCOUNT),
    _closed("PUT", "me/tours", _ACCOUNT),
    _closed("POST", "me/views", _ACCOUNT),
    _closed("DELETE", "me/views/{view_id}", _ACCOUNT),
    # Closed: Runbooks, templates and schedules.
    _closed("POST", "hunt-schedules", _TEXT_OR_SCHEDULE),
    _closed("DELETE", "hunt-schedules/{schedule_id}", _TEXT_OR_SCHEDULE),
    _closed("PUT", "hunt-schedules/{schedule_id}", _TEXT_OR_SCHEDULE),
    _closed("POST", "hunt-templates", _TEXT_OR_SCHEDULE),
    _closed("DELETE", "hunt-templates/{template_id}", _TEXT_OR_SCHEDULE),
    _closed("PUT", "hunt-templates/{template_id}", _TEXT_OR_SCHEDULE),
    _closed("POST", "runbooks", _TEXT_OR_SCHEDULE),
    _closed("POST", "runbooks/promote", _TEXT_OR_SCHEDULE),
    _closed("DELETE", "runbooks/{runbook_id}", _TEXT_OR_SCHEDULE),
    _closed("PUT", "runbooks/{runbook_id}", _TEXT_OR_SCHEDULE),
    _closed("POST", "runbooks/{runbook_id}/approve", _TEXT_OR_SCHEDULE),
    _closed("POST", "runbooks/starter-pack", _TEXT_OR_SCHEDULE),
    # Closed: Analytics and drafts.
    _closed("POST", "analytics", _ANALYTIC),
    _closed("POST", "analytics/{analytic_id}/status", _ANALYTIC),
    _closed("POST", "hunts/{hunt_id}/findings/{ordinal}/draft-analytic", _ANALYTIC),
    _closed("POST", "hunts/{hunt_id}/findings/{ordinal}/draft-detection", _ANALYTIC),
    _closed("POST", "investigations/{inv_id}/draft-detection", _ANALYTIC),
    # Closed: Long work.
    _closed("POST", "auto-triage", _LONG_WORK),
    _closed("POST", "auto-triage/stop", _LONG_WORK),
    _closed("POST", "quality/eval/run", _LONG_WORK),
    _closed("POST", "backtest", _LONG_WORK),
    _closed("POST", "backtest/{backtest_id}/cancel", _LONG_WORK),
    _closed("POST", "discovery/scan", _LONG_WORK),
    _closed("POST", "dossiers/refresh", _LONG_WORK),
    # Closed: Decisions behind the admin gate.
    _closed("POST", "authorized-activity", _ADMIN_DECISION),
    _closed("POST", "campaigns/{campaign_id}/authorize", _ADMIN_DECISION),
    _closed("POST", "detection-tuning/override", _ADMIN_DECISION),
    _closed("POST", "detection-tuning/override/{override_id}/remove", _ADMIN_DECISION),
    _closed("POST", "detection-tuning/rule-prior/clear", _ADMIN_DECISION),
    _closed("POST", "dossiers/bulk-override", _ADMIN_DECISION),
    _closed("POST", "dossiers/{ip}/conflicts/{field}/snooze", _ADMIN_DECISION),
    _closed("POST", "dossiers/{ip}/override", _ADMIN_DECISION),
    _closed("DELETE", "dossiers/{ip}/override/{field}", _ADMIN_DECISION),
    _closed("POST", "grid/gaps", _ADMIN_DECISION),
    # Closed: Delete.
    _closed("POST", "hunts/bulk-delete", _DELETE),
    _closed("DELETE", "hunts/{hunt_id}", _DELETE),
    _closed("DELETE", "investigations/{inv_id}", _DELETE),
    # Closed: Routes that the console does not need.
    _closed("POST", "/investigate", _NOT_NEEDED),
    _closed("POST", "/find-alert", _NOT_NEEDED),
    _closed("POST", "hunts/chat/stream", _NOT_NEEDED),
    # Closed: Release 2 of the interactive demo.
    _closed("POST", "investigations/{inv_id}/resolve", _RELEASE_2),
    _closed("POST", "investigations/{inv_id}/resolve/undo", _RELEASE_2),
    _closed("POST", "chat/actions/{proposal_id}/confirm", _RELEASE_2),
    _closed("POST", "chat/actions/{proposal_id}/undo", _RELEASE_2),
    _closed("POST", "chat/actions/{proposal_id}/discard", _RELEASE_2),
    _closed("POST", "hunts/{hunt_id}/findings/{ordinal}/investigate", _RELEASE_2),
    _closed("POST", "hunts/rehunt", _RELEASE_2),
    _closed("POST", "hunts/{hunt_id}/cancel", _RELEASE_2),
    _closed("POST", "hunts/leads/{lead_id}/hunt", _RELEASE_2),
    _closed("POST", "hunts/leads/{lead_id}/promote", _RELEASE_2),
    _closed("POST", "hunts/leads/bulk-hunt", _RELEASE_2),
)


def _pattern(path: str) -> re.Pattern[str]:
    """The template as a pattern. A parameter is one path segment, as in the router."""
    parts = re.split(r"\{[^{}]+\}", path)
    return re.compile("[^/]+".join(re.escape(part) for part in parts))


_LITERAL: dict[tuple[str, str], DemoRoute] = {
    (route.method, route.path): route for route in DEMO_ROUTES if "{" not in route.path
}
_PATTERNS: tuple[tuple[re.Pattern[str], DemoRoute], ...] = tuple(
    (_pattern(route.path), route) for route in DEMO_ROUTES if "{" in route.path
)


def find_route(method: str, path: str) -> DemoRoute | None:
    """The entry of a request. None for a path that is not in the table.

    ``path`` is ``scope["path"]``, which the router reads too. Do not pass
    ``request.url.path``: it ends at a ``?`` that the client sent as ``%3F``, so
    ``/hunts/chat%3F/cancel`` reads as the open route ``/hunts/chat``.
    """
    literal = _LITERAL.get((method, path))
    if literal is not None:
        return literal
    for pattern, route in _PATTERNS:
        if route.method == method and pattern.fullmatch(path):
            return route
    return None


def open_route(method: str, path: str) -> DemoRoute | None:
    """The entry of a write that the interactive demo permits, else None."""
    route = find_route(method, path)
    return route if route is not None and route.open else None
