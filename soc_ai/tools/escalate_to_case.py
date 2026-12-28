"""``escalate_to_case`` write tool - create a SOC case from an alert.

Security Onion 3.x has no one-shot "escalate this alert" route. Escalation is
three writes, and this tool makes the same three the SO web UI makes:

    POST /api/case/         {"title": ..., "description": ...}      -> the case
    POST /api/case/events   {"caseId": ..., "fields": {"soc_id": ...}, ...}
    POST /api/events/ack    {"eventFilter": {"soc_id": ...}, "escalate": true, ...}

The second call is query-shaped rather than id-shaped: SO rebuilds a search from
``fields`` and attaches every match, answering 202 with ``{"count": n}`` once the
work is queued.

The third stamps ``event.escalated`` on the alert itself. soc-ai used to skip
it, and the consequence was that an alert soc-ai had put on a case still read as
untouched in Security Onion's own alert list, so an analyst working that list
escalated it a second time. It also acknowledges the alert, and that is not a
choice this tool gets to make: measured on a live SO 3.2.0 grid on 2026-09-06,
``escalate:true, acknowledge:false`` left ``event.escalated`` unset, so Security
Onion applies the ``acknowledge`` value to both flags and there is no request
shape that stamps one alone. The console behaves the same way, and taking an
alert that is now case work out of the triage queue is the right outcome.

v1 posted to ``/connect/case``. ``/connect/*`` is not a Go route at all - it is
an nginx alias for ``/api/*`` that Security Onion only renders when the grid
carries the licensed ``api`` feature, so on an unlicensed grid every case write
soc-ai made hit nginx's own 404 and the case was never created. Measured against
a live SO 3.2.0 grid on 2026-09-06: ``POST /connect/case`` -> 404 with nginx's
plain-text body, ``POST /api/case/`` -> 200 with the new case document.

``open_finding_case`` is the same three writes for a hunt finding. A finding is
no alert: its documents are Zeek and host records, and sometimes an alert. The
create call takes a title and a description and no event, so the case can
exist with no alert on it. Each alert the finding cites is then attached and
marked the way ``escalate_to_case`` does it, through the same two request
builders, so the two tools cannot send different shapes.

``open_group_case`` and ``attach_to_case`` serve the escalate of an alert group.
One case holds the alerts of one rule on one pair of machines (panel 1.6.2, M8).
The first opens that case, and the second adds alerts to it while it is open.

Approval-gated.
"""

from __future__ import annotations

import contextlib
import logging
import re
from typing import Any

import httpx

from soc_ai.config import Settings
from soc_ai.errors import SoApiError, SoAuthError
from soc_ai.so_client.auth import GENERIC_400_TEXT, SoAuthClient, is_generic_400, sent_once
from soc_ai.tools._registry import tool
from soc_ai.tools._so_api import DATE_RANGE_FORMAT, DEFAULT_TIMEZONE, wide_date_range

_LOGGER = logging.getLogger(__name__)

# ES-style document ids are URL-safe alphanumeric tokens. The alert_id is
# carried in the JSON body as the ``soc_id`` attach field; reject malformed ids
# before any HTTP call. Mirror add_case_comment's _CASE_ID_RE guard style.
_EVENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
# The id of a case that a write names, as add_case_comment checks it.
_CASE_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")

_CREATE_URL = "/api/case/"
_ATTACH_URL = "/api/case/events"
_MARK_URL = "/api/events/ack"

# Same scope filter and the same reasoning as ``ack_alert``: Security Onion ANDs
# this with the ``soc_id`` pin, and anything narrower silently excludes Elastic
# Defend endpoint alerts, which carry no ``tags:alert``.
_MARK_SCOPE_FILTER = "*"


# Security Onion's own limits on a case, read in source: securityonion-soc
# server/modules/elastic/elasticcasestore.go (branches 2.4/main and 3/main)
# validates ``Title`` with ``validateStringRequired(1, SHORT_STRING_MAX)`` and
# ``Description`` with ``validateStringRequired(1, LONG_STRING_MAX)``, where
# SHORT_STRING_MAX is 100 and LONG_STRING_MAX is 1000000. The check is Go's
# ``len(str)``, which counts BYTES. A longer title is a 400 "title is too long
# (117/100)" on every press, so the action can never run.
CASE_TITLE_MAX_BYTES = 100
CASE_DESCRIPTION_MAX_BYTES = 1_000_000


def _fit_bytes(text: str, limit: int) -> str:
    """``text`` stripped and cut to ``limit`` UTF-8 bytes, on a character boundary."""
    text = text.strip()
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    # A cut inside a multi-byte character leaves a partial sequence at the
    # end, and "ignore" drops exactly that sequence.
    return raw[:limit].decode("utf-8", errors="ignore").rstrip()


def fit_case_title(text: str) -> str:
    """A case title that Security Onion accepts: at most 100 bytes."""
    return _fit_bytes(text, CASE_TITLE_MAX_BYTES)


def fit_case_description(text: str) -> str:
    """A case description that Security Onion accepts: at most 1000000 bytes."""
    return _fit_bytes(text, CASE_DESCRIPTION_MAX_BYTES)


def _case_body(case_title: str, case_description: str) -> dict[str, str]:
    """The create request of both tools. Every path that opens a case sends this."""
    return {
        "title": fit_case_title(case_title),
        "description": fit_case_description(case_description),
    }


# The error text of a create that Security Onion answered with a client error.
# The generic 400 is left out: it names no cause, and Security Onion can store
# the case first and then fail (audit 2026-12-22, S-escalate-4).
_REFUSED_CREATE_RE = re.compile(
    r"^(?:escalate_to_case|open_(?:finding|campaign|group)_case) returned "
    rf"(?!400: {GENERIC_400_TEXT})4\d\d:"
)


def refused_before_a_case(error: str) -> bool:
    """Whether the error of a case write proves that no case exists.

    True for a create that Security Onion answered with a 4xx, and for an
    argument this module refused before any request. A 5xx, a transport fault
    or the generic 400 can follow a create that took effect, so those prove
    nothing. The
    escalate of one alert reads it too, so a refused create frees the ledger
    claim and the next press can try again (cloud review 3, Q6).
    """
    return bool(_REFUSED_CREATE_RE.match(error)) or error.startswith(
        (
            "tool invocation failed: invalid alert id",
            "tool invocation failed: invalid alert_id",
            "tool invocation failed: case_",
        )
    )


def never_sent(exc: BaseException) -> bool:
    """Whether the failure ``exc`` proves that the write never reached Security Onion.

    A login that fails sends no write after it. A connection that did not
    open carried no request. A read timeout proves nothing.
    """
    return isinstance(
        exc, SoAuthError | httpx.ConnectError | httpx.ConnectTimeout | httpx.PoolTimeout
    )


def _timezone(settings: Settings | None) -> str:
    return settings.so_timezone if settings is not None else DEFAULT_TIMEZONE


async def _post_create(auth: SoAuthClient, body: dict[str, str]) -> httpx.Response:
    """Ask Security Onion for a new case. The request leaves at most one time."""
    with sent_once():
        return await auth.request("POST", _CREATE_URL, json=body)


def _attach_unproven(attach: httpx.Response) -> bool:
    """Whether the answer of an attach leaves open if the attach landed.

    A 502 or 504 of the proxy in front of Security Onion can follow an attach
    that landed, as a raise can (review 2026-12-22, ESC-1). So can the generic
    400, which names no cause. Any other 4xx is a refused attach.
    """
    return attach.status_code >= httpx.codes.INTERNAL_SERVER_ERROR or is_generic_400(attach)


async def _post_attach(
    auth: SoAuthClient, case_id: str, alert_id: str, timezone: str
) -> httpx.Response:
    """Ask Security Onion to put the event ``alert_id`` on ``case_id``, at most one time."""
    with sent_once():
        return await auth.request(
            "POST",
            _ATTACH_URL,
            json={
                "caseId": case_id,
                "fields": {"soc_id": alert_id},
                "dateRange": wide_date_range(zone=timezone),
                "dateRangeFormat": DATE_RANGE_FORMAT,
                "timezone": timezone,
            },
        )


async def _post_mark(auth: SoAuthClient, alert_id: str, timezone: str) -> httpx.Response:
    """Ask Security Onion to stamp ``alert_id`` escalated (and acknowledged)."""
    return await auth.request(
        "POST",
        _MARK_URL,
        json={
            "searchFilter": _MARK_SCOPE_FILTER,
            "eventFilter": {"soc_id": alert_id},
            "dateRange": wide_date_range(zone=timezone),
            "dateRangeFormat": DATE_RANGE_FORMAT,
            "timezone": timezone,
            "escalate": True,
            # Not separable from the escalate: see the module docstring.
            "acknowledge": True,
        },
    )


def _note_refusal(request: str, answer: httpx.Response, *, alert_id: str, case_id: str) -> str:
    """Log a failed request of an escalate. Returns the status and the cut body.

    The raw answer goes to the log and to the audit record, and the analyst
    reads a sentence with no code and no JSON body.
    """
    raw = f"the {request} returned {answer.status_code}: {answer.text[:200]}"
    _LOGGER.warning("escalate of alert %s to case %s: %s", alert_id, case_id, raw)
    return raw


def _attached_count(attach: httpx.Response) -> int | None:
    """How many events an attach put on the case, or None when it did not say.

    The attach is a query Security Onion rebuilds from ``fields``, so a 2xx
    only says the query ran. ``count`` is the only thing that says a document
    was put on the case. An unparseable body, or one with no count in it, is
    an attach nobody observed.
    """
    attached: int | None = None
    with contextlib.suppress(ValueError, TypeError):
        count = dict(attach.json()).get("count")
        attached = None if count is None else int(count)
    return attached


@tool(
    read_only=False,
    description="Create a SOC case from an alert (title + description required).",
)
async def escalate_to_case(
    alert_id: str,
    case_title: str,
    case_description: str,
    *,
    auth: SoAuthClient,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Create a case, link ``alert_id`` to it, then mark the alert escalated.

    Returns ``case_id``, whether the case was created, whether the alert is
    attached to it, how many events SO reported attaching, and whether the alert
    now carries Security Onion's escalated flag.

    ``alert_linked`` is the count Security Onion reported, not its status code.
    The attach is query-shaped, so an alert that is no longer on the grid (rolled
    over, deleted, or never there) gets a 200 with ``{"count": 0}``: the case is
    created and empty and the alert is on no case. A 2xx whose body carries no
    ``count`` is an attach nobody observed, which is the same unproven claim, so
    both are reported as not linked with the case id named in ``link_error``.

    Only the CREATE can raise. Once SO answers 2xx the case exists, so a failed
    link, a refused one or one that raised, is reported in ``link_error`` with
    ``alert_linked: False`` rather than raised: raising would make the caller
    retry and open a DUPLICATE case. An attach that raised, answered 5xx or
    got the generic 400 also sets ``attach_unknown``: it can land after that, so
    the case is not known to be empty. A 2xx with an empty or non-JSON create body
    is the same situation with no id to link against, so the link is reported as
    not done rather than attempted against a guessed id. ``create_unknown`` then
    tells the caller to hold the claim, as for a create with no answer. The mark is reported
    the same way in ``mark_error``, and it is only attempted once the alert is
    actually attached: the flag claims the alert is on a case, and stamping it
    over a failed attach would hide a live alert behind a link that is not there.
    """
    if not _EVENT_ID_RE.match(alert_id):
        raise ValueError(
            f"invalid alert_id {alert_id!r}: expected an ES-style id matching "
            r"[A-Za-z0-9_-]{8,128}"
        )
    if not case_title.strip():
        raise ValueError("case_title must not be empty")
    if not case_description.strip():
        raise ValueError("case_description must not be empty")

    asked = _case_body(case_title, case_description)
    resp = await _post_create(auth, asked)
    if resp.status_code >= httpx.codes.BAD_REQUEST:
        raise SoApiError(
            f"escalate_to_case returned {resp.status_code}: {resp.text[:200]}",
            status_code=resp.status_code,
            url=_CREATE_URL,
        )

    case: dict[str, Any] | None
    try:
        case = dict(resp.json())
    except (ValueError, TypeError):
        case = None

    case_id = str(case.get("id") or "") if case else ""
    result: dict[str, Any] = {
        "alert_id": alert_id,
        "case_id": case_id or None,
        "case_title": asked["title"],
        "case_created": True,
        "alert_linked": False,
        "events_attached": 0,
        "marked_escalated": False,
        "case": case,
    }
    if not case_id:
        result["create_unknown"] = True
        result["link_error"] = (
            "Security Onion accepted the case but returned no case id, so the "
            "alert could not be attached to it"
        )
        return result

    timezone = _timezone(settings)
    try:
        attach = await _post_attach(auth, case_id, alert_id, timezone)
    except Exception:
        # The case exists. A raise here lost its id, and the next press opened
        # a second case (cloud review 3, Q16c). The attach can still land
        # after the raise, so its result is unknown: ``attach_unknown`` tells
        # the caller to keep the claim in flight, and not to call the case
        # empty. The class of the exception goes to the log, not to the analyst.
        _LOGGER.warning(
            "escalate: the attach of alert %s to case %s raised", alert_id, case_id, exc_info=True
        )
        result["attach_unknown"] = True
        result["link_error"] = (
            f"Security Onion opened the case {case_id}, and the attach of the alert got no answer"
        )
        return result
    if _attach_unproven(attach):
        # The result is unknown, so the caller keeps the claim in flight and
        # gives no order to close the case.
        result["attach_unknown"] = True
        result["raw_answer"] = _note_refusal("attach", attach, alert_id=alert_id, case_id=case_id)
        result["link_error"] = (
            f"Security Onion opened the case {case_id}, and the attach of the alert answered "
            f"{attach.status_code}. soc-ai cannot confirm that the alert is on the case"
        )
        return result
    if attach.status_code >= httpx.codes.BAD_REQUEST:
        # The raw answer goes to the log and the audit record. The card
        # showed its JSON body (audit 2026-12-22, walk-held-flows-13).
        result["raw_answer"] = _note_refusal("attach", attach, alert_id=alert_id, case_id=case_id)
        result["link_error"] = (
            f"Security Onion opened the case {case_id} and refused the attach of the alert"
        )
        return result

    # An attach nobody observed is treated the same as an observed zero:
    # unproven, never a link.
    attached = _attached_count(attach)
    result["events_attached"] = attached or 0
    if not attached:
        result["link_error"] = (
            f"Security Onion opened the case {case_id} but attached no event for "
            f"alert {alert_id}"
            + (
                ": the alert is not on the grid, and the case is empty"
                if attached == 0
                else " and reported no attachment count, so the alert is not "
                "confirmed to be on the case"
            )
        )
        return result
    result["alert_linked"] = True

    try:
        mark = await _post_mark(auth, alert_id, timezone)
    except Exception:
        # The alert is on the case. Only the flag is unknown (cloud review 3, Q16c).
        _LOGGER.warning(
            "escalate: the mark of alert %s on case %s raised", alert_id, case_id, exc_info=True
        )
        result["mark_error"] = (
            f"case {case_id} holds the alert but the mark of it as escalated in "
            "Security Onion got no answer"
        )
        return result
    if mark.status_code >= httpx.codes.BAD_REQUEST:
        result["raw_answer"] = _note_refusal("mark", mark, alert_id=alert_id, case_id=case_id)
        result["mark_error"] = (
            f"case {case_id} holds the alert, and Security Onion did not mark it escalated"
        )
        return result
    result["marked_escalated"] = True
    return result


@tool(
    read_only=False,
    description="Create a SOC case from a hunt finding and attach the alerts it cites.",
)
async def open_finding_case(
    case_title: str,
    case_description: str,
    alert_ids: list[str] | None = None,
    *,
    auth: SoAuthClient,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Create a case for a hunt finding, then attach and mark each alert in ``alert_ids``.

    No report may recommend this tool, and no model supplies its arguments.
    The execute route builds the title, the description and the alert list
    from the stored finding (:mod:`soc_ai.api.webui.routes_actions`).

    Returns ``case_id``, ``alerts_attached`` (the ids now on the case, each
    also marked escalated unless it is in ``alerts_unmarked``) and
    ``alerts_unattached`` (id to the reason). A case with nothing attached is
    a complete answer here, unlike ``escalate_to_case``: the finding is the
    subject of the case, and it may cite no alert at all.

    Only the CREATE can raise. Once Security Onion answers 2xx the case
    exists, so every later failure is reported in the result: raising would
    make the caller retry and open a DUPLICATE case. That holds for a
    transport fault on an attach too, which is caught and named. Such an
    attach can land after the fault, so its alert is also in
    ``alerts_attach_unknown`` (cloud review 3, Q16c). An attach that answered
    5xx is there too.
    """
    return await _open_case(
        "open_finding_case", case_title, case_description, alert_ids, auth=auth, settings=settings
    )


@tool(
    read_only=False,
    description="Create a SOC case from a campaign and attach the alerts of its investigations.",
)
async def open_campaign_case(
    case_title: str,
    case_description: str,
    alert_ids: list[str] | None = None,
    *,
    auth: SoAuthClient,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Create one case for a campaign, then attach and mark each alert in ``alert_ids``.

    The same writes as :func:`open_finding_case`. No report may recommend
    this tool, and no model supplies its arguments: the campaign route builds
    the title, the description and the alert list from the stored campaign
    (:mod:`soc_ai.api.webui.routes_campaign_case`).
    """
    return await _open_case(
        "open_campaign_case", case_title, case_description, alert_ids, auth=auth, settings=settings
    )


@tool(
    read_only=False,
    description="Create a SOC case for alerts of one rule on one pair of machines.",
)
async def open_group_case(
    case_title: str,
    case_description: str,
    alert_ids: list[str],
    *,
    auth: SoAuthClient,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Create one case for the alerts of one rule and machine pair, and attach each alert.

    The same writes as :func:`open_finding_case`. No report may recommend this
    tool, and no model supplies its arguments: the group escalate builds them
    from the alerts that it claimed
    (:mod:`soc_ai.api.webui.routes_alert_actions`). An alert with a malformed
    id goes in ``alerts_unattached``. With no other alert the tool raises
    before any request, so no empty case opens.
    """
    good = [a for a in alert_ids if isinstance(a, str) and _EVENT_ID_RE.match(a)]
    result = await _open_case(
        "open_group_case",
        case_title,
        case_description,
        good or alert_ids or [""],
        auth=auth,
        settings=settings,
    )
    bad = [str(a) for a in alert_ids if a not in good]
    result["alerts_unattached"].update(dict.fromkeys(bad, "the alert id is not valid"))
    return result


@tool(
    read_only=False,
    description="Attach alerts of one rule on one pair of machines to their open SOC case.",
)
async def attach_to_case(
    case_id: str,
    alert_ids: list[str],
    *,
    auth: SoAuthClient,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Attach and mark each alert of ``alert_ids`` on the case ``case_id``. Creates no case.

    No report may recommend this tool, and no model supplies its arguments.
    ``case_id`` comes from the escalation ledger of soc-ai. The result has the
    lists of :func:`open_finding_case`.

    It raises only when no alert is on the case and no attach can still land:
    a login that failed, or a refusal of Security Onion. The caller then frees
    the claims, and the next press can try again at once.
    """
    if not _CASE_ID_RE.match(case_id):
        raise ValueError(f"invalid case_id {case_id!r}")
    good = [a for a in alert_ids if isinstance(a, str) and _EVENT_ID_RE.match(a)]
    result: dict[str, Any] = {
        "case_id": case_id,
        "case_created": False,
        "alerts_attached": [],
        "alerts_unattached": {
            str(a): "the alert id is not valid" for a in alert_ids if a not in good
        },
        "alerts_unmarked": [],
        "alerts_attach_unknown": [],
    }
    unsent, refusal = await _attach_each(
        auth, case_id, good, _timezone(settings), result, created=False
    )
    if result["alerts_attached"] or result["alerts_attach_unknown"]:
        return result
    if unsent is not None:
        raise unsent
    if refusal is not None:
        raise SoApiError(
            f"attach_to_case returned {refusal.status_code}: {refusal.text[:200]}",
            status_code=refusal.status_code,
            url=_ATTACH_URL,
        )
    return result


async def _open_case(
    tool_name: str,
    case_title: str,
    case_description: str,
    alert_ids: list[str] | None,
    *,
    auth: SoAuthClient,
    settings: Settings | None,
) -> dict[str, Any]:
    """The create, then the attach and the mark of each alert. Only the create can raise."""
    ids = list(dict.fromkeys(alert_ids or []))
    for alert_id in ids:
        if not isinstance(alert_id, str) or not _EVENT_ID_RE.match(alert_id):
            raise ValueError(
                f"invalid alert id {alert_id!r}: expected an ES-style id matching "
                r"[A-Za-z0-9_-]{8,128}"
            )
    if not case_title.strip():
        raise ValueError("case_title must not be empty")
    if not case_description.strip():
        raise ValueError("case_description must not be empty")

    resp = await _post_create(auth, _case_body(case_title, case_description))
    if resp.status_code >= httpx.codes.BAD_REQUEST:
        raise SoApiError(
            f"{tool_name} returned {resp.status_code}: {resp.text[:200]}",
            status_code=resp.status_code,
            url=_CREATE_URL,
        )

    case: dict[str, Any] | None
    try:
        case = dict(resp.json())
    except (ValueError, TypeError):
        case = None

    case_id = str(case.get("id") or "") if case else ""
    result: dict[str, Any] = {
        "case_id": case_id or None,
        "case_created": True,
        "alerts_attached": [],
        "alerts_unattached": {},
        "alerts_unmarked": [],
        "alerts_attach_unknown": [],
        "case": case,
    }
    if not case_id:
        result["create_unknown"] = True
        result["link_error"] = (
            "Security Onion accepted the case but returned no case id, so no "
            "alert could be attached to it"
        )
        return result

    await _attach_each(auth, case_id, ids, _timezone(settings), result)
    return result


async def _attach_each(
    auth: SoAuthClient,
    case_id: str,
    ids: list[str],
    timezone: str,
    result: dict[str, Any],
    *,
    created: bool = True,
) -> tuple[Exception | None, httpx.Response | None]:
    """Attach and mark each alert of ``ids``, and fill the four lists of ``result``.

    Returns the last failure that sent nothing and the last refusal. Raises
    nothing. ``created`` False is for a case that was open before: an attach
    that never left then holds no alert. After a create, each fault holds it.
    """
    unsent: Exception | None = None
    refusal: httpx.Response | None = None
    for alert_id in ids:
        try:
            attach = await _post_attach(auth, case_id, alert_id, timezone)
        except Exception as exc:
            result["alerts_unattached"][alert_id] = (
                f"the attach did not complete ({type(exc).__name__})"
            )
            if not created and never_sent(exc):
                unsent = exc
                continue
            # The attach can land after the fault, so the caller keeps the
            # claim of the alert in flight (cloud review 3, Q16c).
            result["alerts_attach_unknown"].append(alert_id)
            continue
        if attach.status_code >= httpx.codes.BAD_REQUEST:
            result["alerts_unattached"][alert_id] = f"the attach returned {attach.status_code}"
            if _attach_unproven(attach):
                result["alerts_attach_unknown"].append(alert_id)
            else:
                refusal = attach
            continue
        count = _attached_count(attach)
        if not count:
            result["alerts_unattached"][alert_id] = (
                "the alert is not on the grid"
                if count == 0
                else "Security Onion reported no attachment count"
            )
            continue
        result["alerts_attached"].append(alert_id)
        # The flag claims the alert is on a case, so it follows a proven attach.
        try:
            mark = await _post_mark(auth, alert_id, timezone)
        except Exception:
            result["alerts_unmarked"].append(alert_id)
            continue
        if mark.status_code >= httpx.codes.BAD_REQUEST:
            result["alerts_unmarked"].append(alert_id)
    return unsent, refusal
