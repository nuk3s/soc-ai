"""The routes of the interactive demo: the state of the copy, the reset, and the case page.

:func:`soc_ai.main.create_app` includes this router only when
:func:`soc_ai.demo.guard.interactive` is true, and before the router of
:mod:`soc_ai.api.webui.routes_meta`. ``GET /demo-status`` of this file then
answers in place of the route of the same path there. A real deployment has none
of these routes, and its OpenAPI schema does not change.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from html import escape
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from soc_ai.demo.edge import VISIT_KEY, Visit
from soc_ai.demo.guard import DemoCopyStatusOut
from soc_ai.so_client.fields import get_dotted
from soc_ai.so_client.models import SoAlert, SoCase

_LOGGER = logging.getLogger(__name__)

router = APIRouter()

# The parts of a case that the page reads. A view holds 1,000 documents at most.
_CASE_PARTS_MAX = 1_000
# The alerts that the page describes. The page counts each further one.
_CASE_ALERTS_MAX = 50


def _status(visit: Visit) -> DemoCopyStatusOut:
    state, ends = visit.registry.status(visit.visitor_id)
    return DemoCopyStatusOut(copy_state=state, ends_at=None if ends is None else _utc(ends))


def _utc(at: datetime) -> str:
    return at.isoformat(timespec="seconds").replace("+00:00", "Z")


@router.get("/demo-status", response_model=DemoCopyStatusOut)
async def demo_copy_status(request: Request) -> DemoCopyStatusOut:
    """The state of the private copy of this visitor. The edge sets the cookie here."""
    return _status(request.scope[VISIT_KEY])


@router.post("/demo/reset", response_model=DemoCopyStatusOut)
async def reset_demo_copy(request: Request) -> DemoCopyStatusOut:
    """End the private copy of this visitor. The next action makes a new one."""
    visit: Visit = request.scope[VISIT_KEY]
    await visit.registry.reset(visit.visitor_id)
    return _status(visit)


# -- the case page ---------------------------------------------------------------

_CASE_NOTE = (
    "Sample case. The demo has no Security Onion. "
    "A live deployment opens this case in Security Onion."
)
_NO_CASE = (
    "The demo does not have this case. A case is in the private copy of the visitor "
    "who opened it, and it ends with that copy."
)
# The description of a case can count an alert that the case does not hold.
_NO_CASE_ALERT = (
    "soc-ai attached no alert to this case. A case of a campaign or of a finding "
    "skips an alert that is acknowledged or already in a case."
)
_CASE_UNREAD = "The demo cannot read this case now. Load the page again."
_CASE_STYLE = (
    ":root{color-scheme:light dark}"
    "body{font:16px/1.5 system-ui,sans-serif;max-width:48rem;margin:2rem auto;padding:0 1rem}"
    "h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}"
    "h1,p,li,pre{overflow-wrap:anywhere}"
    "pre{font:inherit;white-space:pre-wrap;margin:0}"
    ".note{border:1px solid;border-radius:6px;padding:.6rem .8rem}"
    "li{margin-bottom:.5rem}"
)


@dataclass(frozen=True)
class _Case:
    """What the page shows: the case, one safe line for each alert, and the comments."""

    case: SoCase
    alerts: list[str]
    comments: list[dict[str, Any]]


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    """One page with no script. ``title`` is a text, and ``body`` is safe HTML."""
    return HTMLResponse(
        "<!doctype html>"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escape(title)}</title><style>{_CASE_STYLE}</style></head>"
        f"<body><main><h1>{escape(title)}</h1>{body}"
        '<p><a href="/app/">Open the console of the demo</a></p></main></body></html>',
        status_code=status,
        headers={"Cache-Control": "no-store"},
    )


def _when(value: Any) -> str:
    """A time of the grid as "2026-12-23 10:15 UTC", or the empty text."""
    try:
        at = datetime.fromisoformat(str(value or ""))
        # A time with no offset is UTC already.
        at = at.astimezone(UTC) if at.tzinfo else at
    except (ValueError, OverflowError):
        return ""
    return f"{at:%Y-%m-%d %H:%M} UTC"


def _list(rows: list[str]) -> str:
    return f"<ul>{''.join(f'<li>{row}</li>' for row in rows)}</ul>"


def _alert_rows(links: list[dict[str, Any]], hits: list[dict[str, Any]]) -> list[str]:
    """One line for each alert of the case: the time, the rule, and the two addresses."""
    found = {str(hit.get("_id")): SoAlert.from_es_hit(hit) for hit in hits}
    # A Zeek notice has no rule name. Its note names it, as on the Alerts page.
    notes = {
        str(hit.get("_id")): get_dotted(hit.get("_source") or {}, "notice.note") for hit in hits
    }
    rows = []
    for fields in (link.get("fields") or {} for link in links[:_CASE_ALERTS_MAX]):
        alert_id = str(fields.get("soc_id") or "")
        alert = found.get(alert_id)
        name = (alert.rule_name if alert else None) or notes.get(alert_id) or f"Alert {alert_id}"
        ends = [str(ip) for ip in (alert.source_ip, alert.destination_ip) if ip] if alert else []
        parts = (_when(fields.get("soc_timestamp")), name, " to ".join(ends))
        rows.append(escape(", ".join(str(part) for part in parts if part)))
    more = len(links) - len(rows)
    if more > 0:
        rows.append(f"The case has {more} more {'alert' if more == 1 else 'alerts'}.")
    return rows


async def _case_alerts(state: Any, links: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The alerts of these links, as the grid holds them."""
    fields = [link.get("fields") or {} for link in links[:_CASE_ALERTS_MAX]]
    times = sorted(str(f["soc_timestamp"]) for f in fields if f.get("soc_timestamp"))
    if not times:
        return []
    ids = [str(f.get("soc_id") or "") for f in fields]
    # The time range keeps the search away from the weeks of history.
    result = await state.elastic.search(
        state.settings.events_index_pattern,
        {
            "bool": {
                "filter": [
                    {"ids": {"values": ids}},
                    {"range": {"@timestamp": {"gte": times[0], "lte": times[-1]}}},
                ]
            }
        },
        size=len(ids),
    )
    return list(result.hits)


async def _grid_case(state: Any, case_id: str) -> _Case | None:
    """The case that this visitor opened, from the view of the copy."""
    result = await state.elastic.search(
        state.settings.cases_index_pattern,
        {
            "bool": {
                "should": [
                    {"ids": {"values": [case_id]}},
                    {"term": {"so_related.caseId": case_id}},
                    {"term": {"so_comment.caseId": case_id}},
                ],
                "minimum_should_match": 1,
            }
        },
        size=_CASE_PARTS_MAX,
        sort=[{"@timestamp": {"order": "asc", "unmapped_type": "date"}}],
    )
    case: SoCase | None = None
    parts: dict[str, list[dict[str, Any]]] = {"related": [], "comment": []}
    for hit in result.hits:
        source = hit.get("_source") or {}
        kind = source.get("so_kind")
        if kind == "case" and hit.get("_id") == case_id:
            case = SoCase.from_so_doc(source, doc_id=case_id)
        elif kind in parts and source[f"so_{kind}"].get("caseId") == case_id:
            parts[kind].append(source[f"so_{kind}"])
    if case is None:
        return None
    links = parts["related"]
    return _Case(case, _alert_rows(links, await _case_alerts(state, links)), parts["comment"])


def _sample_case(fixtures: dict[str, Any] | None, case_id: str) -> _Case | None:
    """A case that the sample data names. The fake grid does not hold it.

    The receipt of a stored investigation names the case, and the report of that
    investigation holds its title and its text. The data is the same for each
    visitor, and no visitor typed any of it.
    """
    data = fixtures or {}
    for inv in data.get("investigations") or []:
        events = [(event["kind"], event["payload"]) for event in inv.get("events") or []]
        receipt = next(
            (
                p
                for kind, p in events
                if kind == "action_executed"
                and p.get("tool_name") == "escalate_to_case"
                and p.get("case_id") == case_id
            ),
            None,
        )
        if receipt is None:
            continue
        actions = [
            action
            for _, p in events
            for action in p.get("recommended_actions") or []
            if action.get("tool_name") == "escalate_to_case"
        ]
        args = actions[-1]["tool_args"] if actions else {}
        on_case = {
            inv.get("alert_es_id"),
            *(
                row["alert_id"]
                for row in (data.get("tables") or {}).get("alert_escalations") or []
                if row.get("case_id") == case_id
            ),
        }
        hits = [hit for hit in data.get("alerts") or [] if hit.get("_id") in on_case]
        links = [
            {"fields": {"soc_id": hit["_id"], "soc_timestamp": hit["_source"].get("@timestamp")}}
            for hit in hits
        ]
        case = SoCase.from_so_doc(
            {
                "id": case_id,
                "title": args.get("case_title") or inv.get("rule_name"),
                "description": args.get("case_description"),
                "status": "new",
                "createTime": receipt.get("at"),
            }
        )
        return _Case(case, _alert_rows(links, hits), [])
    return None


@router.get("/demo/cases/{case_id}", response_class=HTMLResponse)
async def demo_case(request: Request, case_id: str) -> HTMLResponse:
    """The page of a case. It stands in for the case page of Security Onion.

    The grid client of the request reads the view of the copy, so the case of
    another visitor is not there. Each text of the case is escaped, because a
    visitor typed a part of it.
    """
    state = request.app.state
    try:
        shown = _sample_case(state.demo_fixtures, case_id) or await _grid_case(state, case_id)
    except Exception as exc:
        _LOGGER.warning("demo: the case page could not read the grid (%s)", type(exc).__name__)
        return _page("Sample case", f"<p>{_CASE_UNREAD}</p>", status=503)
    if shown is None:
        return _page("Sample case", f"<p>{_NO_CASE}</p>", status=404)
    case, alerts = shown.case, shown.alerts
    comments = [
        f"{escape(_when(comment.get('createTime')))}"
        f"<pre>{escape(str(comment.get('description') or ''))}</pre>"
        for comment in shown.comments
    ]
    facts = f"Status: {case.status}. Opened: {_when(case.created)}."
    return _page(
        case.title or "Sample case",
        f'<p class="note">{_CASE_NOTE}</p><p>{escape(facts)}</p>'
        f"<h2>Description</h2><pre>{escape(case.description or '')}</pre>"
        f"<h2>Alerts</h2>{_list(alerts) if alerts else f'<p>{_NO_CASE_ALERT}</p>'}"
        f"<h2>Comments</h2>{_list(comments) if comments else '<p>This case has no comment.</p>'}",
    )
