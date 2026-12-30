"""Data sources, workspaces, notifications, current-user (/me) and /health endpoints."""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import math
import time
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, cast, get_args
from urllib.parse import urlencode

from fastapi import Depends, HTTPException, Query, Request, Response
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StrictBool,
    StrictInt,
    model_serializer,
)
from sqlalchemy import String, and_, func, not_, select
from sqlalchemy import cast as cast_sql

from soc_ai import __commit__, __version__
from soc_ai.api.bounds import (
    TIME_HINT,
    StoreInt,
    StoreTime,
    store_int_from_text,
    time_in_range,
)
from soc_ai.api.data_sources import DataSourceOut, collect_data_sources
from soc_ai.api.deps import get_settings_dep
from soc_ai.api.webui import action_rules, routes_hunts
from soc_ai.api.webui import needs_you_facts as ny_facts
from soc_ai.api.webui._admin_audit import (
    ACCOUNTS_AUDIT_SESSION,
    actor_of,
    write_admin_record,
)
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import (
    _ago,
    _iso_utc,
    client_ip,
    open_router,
    require_admin_api,
    router,
)
from soc_ai.api.webui.kind_labels import kind_label
from soc_ai.api.webui.reason_short import MAX_CHARS as REASON_MAX_CHARS
from soc_ai.api.webui.reason_short import activity_sentence, reason_short
from soc_ai.bootstrap_credential import clear_bootstrap_credential, uses_generated_password
from soc_ai.campaigns import case as campaign_case
from soc_ai.campaigns import decisions as campaign_decisions
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import Settings
from soc_ai.demo.guard import actions_closed, interactive, is_demo
from soc_ai.doctor import CheckResult, run_doctor
from soc_ai.hunting.outcome import FindingVerdicts
from soc_ai.notify import hunt_outcome_tone
from soc_ai.store import auth as auth_svc
from soc_ai.store import authorized_activity as authorized_svc
from soc_ai.store import dashboard_layout as layout_svc
from soc_ai.store import first_line as first_line_svc
from soc_ai.store import grid_gaps as gaps_svc
from soc_ai.store import host_dossier as dossier_svc
from soc_ai.store import hunts as hunts_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store import quality as quality_svc
from soc_ai.store import saved_views as views_svc
from soc_ai.store import user_tours as tours_svc
from soc_ai.store.archive import ArchivedMode
from soc_ai.store.run_usage import SWEEP_PREFIX
from soc_ai.webui import (
    anchor_check,
    grid_gap_probe,
    probes,
)
from soc_ai.webui import related as related_svc
from soc_ai.webui import (
    updates as updates_svc,
)
from soc_ai.webui.deps import current_user

_LOGGER = logging.getLogger(__name__)


class DataSourcesOut(BaseModel):
    sources: list[DataSourceOut]


@router.get(
    "/config/data-sources",
    response_model=DataSourcesOut,
    dependencies=[Depends(require_admin_api)],
)
async def get_data_sources(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> DataSourcesOut:
    """Every data source with its freshness and its key and enable status.

    The sources are the grid, the local feeds and the opt-in online lookups.
    The config console's Data Sources panel reads them.

    The grid row reads the cached health probe, the one the status pill reads.
    A failed probe read leaves the grid row "unknown"."""
    try:
        probed: dict[str, dict[str, Any]] | None = await _cached_health_probes(
            request.app.state, settings
        )
    except Exception:
        _LOGGER.warning("data sources: the health probe read failed", exc_info=True)
        probed = None
    feed_load = getattr(getattr(request.app.state, "feed_reloader", None), "last", None)
    return DataSourcesOut(sources=collect_data_sources(settings, grid=probed, feed_load=feed_load))


# ── Demo flag (open) ────────────────────────────────────────────────────────


class DemoStatusOut(BaseModel):
    demo: bool


@open_router.get("/demo-status", response_model=DemoStatusOut)
async def demo_status(settings: Settings = Depends(get_settings_dep)) -> DemoStatusOut:
    """Whether this deployment is the public demo (``SOC_AI_DEMO``).

    Deliberately on ``open_router`` (pre-auth): the SPA's honesty banner —
    rendered by both route roots (AppShell and the login screen) — must show on
    EVERY screen under ANY auth config, including before login. Boolean only;
    no secrets, no config.
    """
    return DemoStatusOut(demo=settings.soc_ai_demo)


# ── Shell chrome: workspaces + notifications ───────────────────────────────


class WorkspaceOut(BaseModel):
    name: str
    env: str


class NotificationOut(BaseModel):
    id: str
    tone: str
    title: str
    when: str
    href: str | None = None
    # Synth-eval marker (migration 0032): the bell displays investigation and
    # hunt rows, so a run against planted scenarios must carry its marker here
    # like on every other surface — "Verdict true_positive: <planted rule>"
    # with nothing beside it reads as real activity. Defaults False for the
    # entries minted from non-run state (dep outages, dossier conflicts).
    isSynthEval: bool = False
    # Whether the client may silence this entry. Defaults True: every standing
    # bell entry is client-dismissible on a stable id, and that is the whole
    # mechanism. False is for the one finding that must not be silenceable from
    # a browser's local storage: an audit record whose content no longer
    # matches its own hash, which "Clear all" would otherwise sweep away in a
    # click (see soc_ai.audit.verify.finding_is_dismissible).
    dismissible: bool = True
    # Which section of the Notifications screen this entry belongs to. The
    # screen grouped on the title text, so a lead and a shadow hit landed in
    # different sections and a renamed title moved an entry. "hunting" is the
    # leads and the shadow hits. Everything else is "system".
    group: str = "system"
    # How a hunt ended, on a hunt row and on a folded sweep row: one of
    # soc_ai.hunting.outcome.OUTCOMES (threat_found, no_threat, no_answer,
    # suspicious, could_not_run, running, investigating, threats_confirmed,
    # no_threat_confirmed or not_confirmed). None on every other row. The words are keys of
    # frontend/src/lib/labels.ts. The console paints the row from this field
    # and never from the title text.
    outcome: str | None = None
    # The moment the row describes, as ISO-8601 UTC: the finish of a run, the
    # start of a run in flight, the birth of a shadow hit, the formation of a
    # lead, the start of an outage. None on a row that describes no moment,
    # such as the count of more leads. "Dismiss all" in the console stores a
    # moment and hides every dismissible row up to it, the rows it never
    # loaded included.
    at: str | None = None
    # The stage of the campaign on a campaign row (``campaign:<change id>``),
    # so the console paints the row in the color of the stage. None on every
    # other row.
    stage: str | None = None


@router.get("/workspaces", response_model=list[WorkspaceOut])
async def list_workspaces(settings: Settings = Depends(get_settings_dep)) -> list[WorkspaceOut]:
    host = str(settings.so_host or "Security Onion")
    name = host.replace("https://", "").replace("http://", "").rstrip("/") or "Security Onion"
    return [WorkspaceOut(name=name, env="prod")]


# How far back completed runs/hunts stay in the bell. Long enough to survive a
# shift handover, short enough that the panel is "what happened recently", not
# a history screen. Items are client-dismissible (stable ids → localStorage).
_NOTIF_WINDOW = timedelta(hours=24)

# The rows GET /notifications returns when the caller names no limit, and the
# most it returns. The default is the old fixed length, so a console that sends
# no limit sees the list it always saw. "Show more" asks for more.
NOTIF_DEFAULT_LIMIT = 12
NOTIF_MAX_LIMIT = 200
# The response header of GET /notifications that states that a cap of a
# source or the limit cut a row (R2C-01).
NOTIF_MORE_HEADER = "X-Notifications-More"
# The count of the fault rows of the window, also of the rows that the limit cut.
# "3+" is a minimum: a cap cut the source that holds the failed investigations.
NOTIF_FAULTS_HEADER = "X-Notifications-Faults"

# The most records that the read of one source takes to get past the rows that the
# operator dismissed. A hunt costs a read of its report, so its number is lower.
_PAST_DISMISSED_MAX = 2000
_PAST_DISMISSED_HUNTS_MAX = 800


class _NotifCut:
    """Cuts each capped source of GET /notifications to its cap, and keeps whether one was cut.

    Each source reads one record past its cap, so a cut shows (R2C-01).
    """

    def __init__(self) -> None:
        self.cut = False
        # A cut source that can hold a failed investigation.
        self.fault_cut = False

    async def past_dismissed(
        self,
        read: Callable[[int], Awaitable[Sequence[Any]]],
        build: Callable[[Sequence[Any]], Awaitable[list[NotificationOut]]],
        settle: Callable[[list[NotificationOut]], Awaitable[tuple[list[NotificationOut], bool]]],
        cap: int,
        *,
        most: int = _PAST_DISMISSED_MAX,
        faults: bool = False,
    ) -> list[NotificationOut]:
        """The first ``cap`` rows of one source that the operator did not dismiss.

        The caps counted records before the dismissed rows left. After a press
        on 200 of 260 rows the list could not load the other 60 (visual
        dogfood, SS-04). ``read(n)`` gives the newest n records, ``build``
        their rows, and ``settle`` the rows that stay and whether it hid one.
        While hidden rows leave places under the cap, the read goes deeper, up
        to ``most`` records. The dismissed rows stay in the read, because a
        dismissed row hides the older failures of its fold. Most readers
        leave them out in SQL with the same rule, so this is the way for the
        rows that only this module can fold, such as one sweep of the catalog.
        """
        want = cap
        while True:
            found = await read(want + 1)
            rows, hid = await settle(await build(found[:want]))
            more = len(found) > want
            if not more or not hid or len(rows) >= cap or want >= most:
                break
            want = min(want * 4, most)
        if more or len(rows) > cap:
            self.cut = True
            self.fault_cut = self.fault_cut or faults
        return rows[:cap]

    def finish(
        self, rows: list[NotificationOut], limit: int, response: Response | None
    ) -> list[NotificationOut]:
        """The first ``limit`` rows. The headers state a cut, and the faults of all rows.

        The writes with no known result keep a place (:func:`_keep_stopped_writes`).
        """
        if response is not None:
            if self.cut or len(rows) > limit:
                response.headers[NOTIF_MORE_HEADER] = "1"
            faults = sum(1 for row in rows if _is_fault(row))
            response.headers[NOTIF_FAULTS_HEADER] = f"{faults}{'+' if self.fault_cut else ''}"
        return _keep_stopped_writes(rows, limit)


# The rows that report no fault of soc-ai, by the prefix of the id. The console has
# the same rule (notificationKind and isFaultRow of frontend/src/lib/notifications.ts).
_NO_SYSTEM_PREFIXES = frozenset(
    {
        "inv",
        "inv-done",
        "inv-failed",
        "inv-fp",
        "hunt",
        "hunt-done",
        "hunt-sweep",
        "lead",
        "lead-more",
        "shadow-hit",
        "analytic-held",
        "dossier-conflict",
        "campaign",
    }
)


def _is_fault(row: NotificationOut) -> bool:
    """A red row of a fault: a dependency that is down, or an investigation that failed.

    A confirmed threat, a new campaign and a hunt are red rows too, and they
    are no fault (decision D-30 of the dogfood of 2026-12-25).
    """
    if row.tone != "danger":
        return False
    prefix = row.id.split(":", 1)[0]
    if prefix == "inv-failed":
        return True
    return row.group != "hunting" and prefix not in _NO_SYSTEM_PREFIXES


def _notif_cap(base: int, limit: int, *, share: int = 1) -> int:
    """The cap of one source for a list of ``limit`` rows.

    The default list keeps the old cap. A larger list raises the cap to
    ``limit // share``, so "Show more" can reach rows past the old cap. A
    ``share`` above 1 keeps a source that floods, such as failed triages in a
    gateway outage, from filling a long list on its own.
    """
    return max(base, limit // share)


def _at(value: datetime | str | None) -> str | None:
    """The ``at`` of a row: one moment as ISO-8601 UTC, or None.

    A stored timestamp is naive UTC. An alarm slot holds an ISO string. A
    string that does not parse gives None, so the row is never hidden by a
    moment it does not have.
    """
    if value is None or value == "":
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


# Host-dossier conflicts shown at once. A standing disagreement is a slow,
# durable thing — the whole list is on the dossier conflicts screen, and the
# default list holds 12 rows, so a network-wide re-address must not push every
# investigation and hunt off it. A longer list raises the cap to a quarter of
# its rows (see _notif_cap).
_DOSSIER_NOTIF_CAP = 3

# Failed triages shown at once. A gateway outage can fail dozens of runs in a
# window, and the default list holds 12 rows, so an outage must not be the whole
# panel. A longer list raises the cap to a quarter of its rows. The Dashboard's
# pipeline-error tile carries the full standing count and the list behind it is
# the complete set; this is the "it is happening now" signal, not the ledger.
_FAILED_NOTIF_CAP = 3

# Writes with no known result shown at once. A restart in a grid outage can leave
# many. Status names each of them.
_STOPPED_WRITE_NOTIF_CAP = 3

# What to call the trouble, per probe classification (soc_ai.webui.probes). The
# bell said "unreachable" for every one of them, including a grid answering 429
# in the same second (dogfood 2026-08-14, D9). An unclassified failure keeps
# "unreachable" — it is the honest fallback when nothing more is known.
_DEP_TROUBLE = {
    "partial": "returns partial results",
    "overloaded": "is overloaded and refuses some requests",
    "timeout": "does not answer",
    "slow": "is slow to answer",
    # Reachable but with no events index pattern configured: the connection is
    # fine and nothing can be read through it, which "unreachable" would
    # misdescribe and send the reader at the network.
    "unreadable": "is reachable. No events index pattern is configured",
}

# The one term for each dependency in operator text: the name of its row on
# Status (decision E-23 of 2026-12-27). The reader of "The grid is unreachable"
# opened Status and found no row "grid".
_DEP_LABEL = {
    "es": "Elasticsearch",
    "llm": "The model gateway",
    "so": "Security Onion",
}


def _dep_consequence(dep: str, kind: str) -> str:
    """What a down dependency stops, in one sentence.

    Every row ended "Investigations are degraded." That named no effect, and
    for Security Onion it was wrong: investigations run, and the writes
    fail (dogfood 2026-10-19, H1 STE 21).
    """
    if kind == "slow":
        if dep == "so":
            return "Writes to Security Onion can be late."
        return "Counts and investigations can be late."
    if kind == "partial":
        return "Counts and investigations can miss events."
    if kind == "unreadable":
        return "soc-ai cannot read an event until an index pattern is set."
    until = "until it recovers" if kind == "overloaded" else "until it answers"
    if dep == "so":
        return f"soc-ai cannot acknowledge, escalate or comment {until}."
    return f"soc-ai cannot run an investigation {until}."


def _conflict_line(host: Any, field: Any) -> str:
    """One line naming the disagreement, in the operator's terms."""
    if field.conflict_kind == "rebound":
        detail = "a different machine may now hold this address"
    elif field.conflict_kind == "retracted":
        detail = "the evidence behind your value is gone"
    else:
        inferred = field.inferred_value or "?"
        operator = field.operator_value or "?"
        detail = f'telemetry says "{inferred}", yours says "{operator}"'
    return f"Dossier conflict on {host.ip}, {field.field}: {detail}"


def _audit_chain_notifications(request: Request) -> list[NotificationOut]:
    """A standing bell entry while the tamper-evident audit chain is broken.

    Read straight off the scheduled verification's in-memory alarm slot (see
    :func:`soc_ai.main._audit_verify_loop`) — this endpoint is polled every 15
    seconds and must never scan the audit index itself. The notification
    webhook is off by default, so on a stock install this is the ONLY path a
    tamper finding has to a human; that is why it is here and not only there.

    The id is the identity of the FINDING (see
    :func:`~soc_ai.audit.verify.finding_key`), so a dismissal holds for that
    finding and anything that breaks afterwards arrives undismissed. It used to
    be keyed on the moment of detection, which every run moves, so the entry
    could not be cleared at all: on the deployed instance that was an
    undismissable danger notification every day until a forked stretch of
    history aged out of the seven-day window. A finding that includes a record
    whose content no longer matches its own hash is not dismissible at any
    price (``dismissible=False``). See
    :func:`~soc_ai.audit.verify.finding_is_dismissible`.

    Clearing is still automatic as well: the loop empties the slot as soon as a
    verification comes back clean.
    """
    alarm = getattr(getattr(request.app.state, "_audit_verify_status", None), "alarm", None)
    if not isinstance(alarm, dict):
        return []
    detected = str(alarm.get("detected_at") or "")
    # Fall back to the detection stamp only for an alarm raised by an older
    # process that had no finding key; the entry is still shown either way.
    key = str(alarm.get("alarm_key") or detected)
    since = str(alarm.get("alarm_since") or detected)
    kind = str(alarm.get("break_kind") or "unknown")
    detail = str(
        alarm.get("blast_radius")
        or alarm.get("break_detail")
        or "the audit hash chain does not verify"
    )
    # Say WHEN this was measured and OVER WHAT. On the range the bell read four
    # duplicated positions while `soc-ai audit verify` reported six, and neither
    # surface said why: the scheduled check scans `audit_verify_days` (7 here)
    # and the CLI defaults to the whole retained chain, so they were answering
    # different questions with the same-shaped sentence. Both numbers were right.
    #
    # Two integrity surfaces disagreeing about the size of an integrity problem
    # is its own finding. The fix is not to pick one — it is to make each say
    # what it looked at, so an operator can see they are not in conflict.
    measured = _ago(detected) if detected else ""
    window = alarm.get("window_days")
    scope = f"the last {window} days" if isinstance(window, int) and window > 0 else ""
    covered = f" The check covered {scope}." if scope else ""
    if not measured:
        ran = ""
    elif measured == "now":
        ran = " The check ran less than a minute ago."
    else:
        ran = f" The check ran {measured} ago."
    dated = f"{detail}{covered}{ran}"
    return [
        NotificationOut(
            id=f"audit-chain-break:{key}",
            tone="danger",
            title=f"Audit trail broken ({kind}): {dated}",
            when=_ago(since) if since else "just now",
            href="/config",
            dismissible=alarm.get("dismissible") is not False,
            at=_at(since),
        )
    ]


def _audit_write_notifications(request: Request) -> list[NotificationOut]:
    """One bell row while the audit writes keep failing.

    Read from the alarm slot that :func:`soc_ai.main._watch_audit_writes`
    sets, so a 15-second poll reads no index. The id carries the start of the
    series of failures: a dismissal holds for that series, and the next
    series arrives undismissed. The first write that lands clears the slot
    at once (:func:`soc_ai.main._end_write_alarm`), and the row goes with
    it. The row also reads the live write record: a slot that a landed
    write did not clear yet gives no row. No setting turns the row off,
    because the webhook is off by default and the bell is then the one path
    to a person.
    """
    from soc_ai.audit.write_health import (  # noqa: PLC0415 - lazy
        AUDIT_FAILING,
        AUDIT_LOSES,
        AUDIT_STOPS,
        AuditWriteHealth,
    )

    slot = getattr(request.app.state, "_audit_verify_status", None)
    alarm = getattr(slot, "write_alarm", None)
    if not isinstance(alarm, dict):
        return []
    record = getattr(getattr(request.app.state, "audit", None), "write_health", None)
    if isinstance(record, AuditWriteHealth) and record.consecutive_failures == 0:
        return []
    since = str(alarm.get("since") or "")
    settings = getattr(request.app.state, "settings", None)
    effect = AUDIT_STOPS if bool(getattr(settings, "audit_fail_closed", True)) else AUDIT_LOSES
    # The sentences of the strip and the Dependencies row of the console. The
    # row said "Audit writes fail." beside "soc-ai cannot write the audit
    # trail." (merge of 2026-12-12). A slot with no failure class names none.
    parts = (AUDIT_FAILING, str(alarm.get("failure") or ""), effect)
    return [
        NotificationOut(
            id=f"audit-writes-failing:{since}",
            tone="danger",
            title=" ".join(p for p in parts if p),
            when=_ago(since) if since else "just now",
            href="/operate",
            at=_at(since),
        )
    ]


async def _stopped_write_notifications(request: Request, limit: int) -> list[NotificationOut]:
    """One row for each write to Security Onion whose result is not known, the newest first.

    The writes and the words are those of the Security Onion row on Status
    (:func:`~soc_ai.tools.write_exec.stopped_text`). They are in memory, so a
    15-second poll reads no index. The id names the write, so a dismissal
    holds for that write. The row leaves with its write: a landed write, a read
    of the grid, or 24 hours after its audit record.
    """
    from soc_ai.tools.write_exec import grid_write_record, stopped_text  # noqa: PLC0415 - lazy

    writes = grid_write_record(request.app.state).stopped.shown()
    return [
        NotificationOut(
            id=f"{_STOPPED_WRITE_PREFIX}:{write.write_id}",
            tone="warn",
            title=stopped_text(write),
            when=_ago(write.at.isoformat()),
            href="/operate",
            at=_at(write.at),
        )
        for write in reversed(writes[-limit:])
    ]


def _tls_notifications(request: Request) -> list[NotificationOut]:
    """A standing bell row while the certificate is inside an expiry band.

    Read from the daily loop's in-memory slot (see
    :func:`soc_ai.main._tls_expiry_loop`), so a 15-second poll never reads the
    certificate files. The id carries the fingerprint and the band, so a
    dismissal holds for one band of one certificate and the next band arrives
    undismissed. The loop clears the slot when the certificate changes.
    """
    alarm = getattr(getattr(request.app.state, "_tls_status", None), "alarm", None)
    if not isinstance(alarm, dict):
        return []
    band = int(alarm.get("band") or 0)
    days = int(alarm.get("days_left") or 0)
    subject = str(alarm.get("subject") or "the certificate")
    since = str(alarm.get("since") or "")
    if band == 0:
        title = f"TLS certificate expired: {subject}. Install a new certificate and restart soc-ai."
        tone = "danger"
    else:
        title = (
            f"TLS certificate expires in {days} days: {subject}. "
            "Install a new certificate and restart soc-ai."
        )
        tone = "danger" if band <= 7 else "warn"
    return [
        NotificationOut(
            id=f"tls-expiry:{alarm.get('fingerprint')}:{band}",
            tone=tone,
            title=title,
            when=_ago(since) if since else "just now",
            href="/config#tls",
            at=_at(since),
        )
    ]


def _oracle_pause_notifications(request: Request) -> list[NotificationOut]:
    """One bell row while the Oracle route is paused (soc_ai.oracle.breaker).

    Read from the process breaker, so a 15-second poll never reads the store.
    The id carries the start of the pause: a dismissal holds for that pause,
    and the next pause arrives undismissed. More skipped escalations in the
    same pause add no row. ``notify_on_oracle_failure`` turns the row off; the
    doctor and the preflight still report the pause.
    """
    from soc_ai import notify  # noqa: PLC0415 - lazy
    from soc_ai.oracle import breaker  # noqa: PLC0415 - lazy

    settings = getattr(request.app.state, "settings", None)
    if settings is None or not bool(getattr(settings, "notify_on_oracle_failure", False)):
        return []
    route = breaker.route_key(settings)
    until = breaker.BREAKER.open_until(route)
    if until is None:
        return []
    state = breaker.BREAKER.state(route)
    title, _body = notify.oracle_pause_text(pause_reason=state.reason, until=breaker.iso(until))
    since = breaker.iso(state.opened_at) or ""
    return [
        NotificationOut(
            id=f"oracle-paused:{since}",
            tone="warn",
            title=f"{title}. The local verdicts stand.",
            when=_ago(since) if since else "just now",
            href="/config#oracle",
            at=_at(since),
        )
    ]


# Where the Auto-Investigate alarm row links: the live failed triages.
_AUTO_INVESTIGATE_FAILING_HREF = "/investigations?verdict=pipeline_error&errors=live"


def _auto_investigate_health_notifications(request: Request) -> list[NotificationOut]:
    """One bell row while Auto-Investigate runs keep failing or the scheduler is paused.

    Read from the process state (soc_ai.webui.autotriage_health), so a
    15-second poll never reads the store. The id carries the start of the
    outage: one id holds for one outage, and a new error class gets a new id.
    No setting turns the row off. On 2026-10-27 the gateway refused the
    triage schema for 11 hours and no surface named the fault.
    """
    from soc_ai.oracle import breaker  # noqa: PLC0415 - lazy
    from soc_ai.webui import autotriage as at  # noqa: PLC0415 - lazy

    health = getattr(at.get_status(request.app.state), "health", None)
    row = health.bell_row() if health is not None else None
    if row is None:
        return []
    row_id, title, since = row
    since_iso = breaker.iso(since) or ""
    return [
        NotificationOut(
            id=row_id,
            tone="danger",
            title=title,
            when=_ago(since_iso),
            href=_AUTO_INVESTIGATE_FAILING_HREF,
            at=_at(since_iso),
        )
    ]


async def _dossier_conflict_notifications(
    request: Request, limit: int = NOTIF_DEFAULT_LIMIT
) -> list[NotificationOut]:
    """Bell entries for host-dossier prods the sweep has actually fired.

    This is the delivery half of the conflict state machine. Firing writes
    ``conflict_last_prompted_at`` / ``conflict_prompt_count`` inside the build's
    transaction, which burns the 14-day rate limit and escalates the "keep mine"
    backoff — so a prod with no surface is worse than no prod at all: the
    operator meets the question for the first time already snoozed toward the
    90-day cap.

    Gated on ``conflict_prompt_count`` rather than on the conflict being open,
    so the bell mirrors the rate-limited machine and not every disagreement (the
    full list lives on the dossier conflicts screen). The id carries the cycle
    counter: a client-side dismissal then holds for THIS prod and does not
    swallow the next one.

    DB-only and fail-soft, like everything else on this endpoint — it is polled
    every 15s and has to keep working when a part of the system is broken.
    """
    settings = getattr(request.app.state, "settings", None)
    if settings is None or not getattr(settings, "dossier_enabled", False):
        return []
    try:
        async with request.app.state.db_sessionmaker() as db:
            rows, _total = await dossier_svc.conflicts_due(
                db,
                min_observations=int(settings.dossier_conflict_min_observations),
                # One record past the cap, so the caller can state that the
                # cap cut a row.
                limit=_notif_cap(_DOSSIER_NOTIF_CAP, limit, share=4) + 1,
            )
    except Exception:
        _LOGGER.warning("notifications: dossier conflict read failed (continuing)", exc_info=True)
        return []

    out: list[NotificationOut] = []
    for host, field in rows:
        cycle = field.conflict_prompt_count or 0
        if not cycle:
            continue  # the machine has not raised this one yet
        raised = field.conflict_last_prompted_at or field.conflict_first_seen_at
        out.append(
            NotificationOut(
                id=f"dossier-conflict:{host.ip}:{field.field}:{cycle}",
                tone="warn",
                title=_conflict_line(host, field),
                when=_ago(raised.isoformat()) if raised is not None else "",
                href=f"/entity/{host.ip}",
                at=_at(raised),
            )
        )
    return out


# The bell id prefix the Quality card ALREADY mints for its own dismiss control
# (frontend/src/components/QualityCard.tsx::DISMISS_PREFIX). Reused verbatim, and
# with the same `<alarm_key>@<alarm_since>` body, so the card and the bell are two
# views of one finding and one dismissal silences both. Two prefixes would have
# meant clearing the same alarm twice, in two places, forever.
_QUALITY_ALARM_PREFIX = "quality-alarm:"

# The one alarm code that is NOT about verdict quality: the eval errored, so
# nothing was graded. Mirrors QualityCard's CODE_ERROR_CEILING — "the grader
# could not run" and "the verdicts got worse" need different responses from an
# operator, so they must not share a headline here either.
_CODE_ERROR_CEILING = "error_ceiling"


async def _quality_alarm_notifications(request: Request) -> list[NotificationOut]:
    """A standing bell entry while the nightly quality alarm is up.

    The alarm had two channels and neither reached a human on a stock install:
    an audit record, which nobody reads unprompted, and a webhook that is off by
    default and stays off on any deployment that has not opted into egress. That
    left the Quality card on the dashboard as the only surface where a verdict
    regression could be learned about — a card you have to already suspect
    something to go and look at. Every other standing condition in this product
    (dependency down, audit chain broken, dossier conflict) has a bell entry;
    this is the same class of fact and now has one too.

    Read from the newest snapshot only, because the alarm is a statement about
    the CURRENT state of the trend and an older alarmed point is history the card
    already plots. One indexed `ORDER BY id DESC LIMIT 1` — this endpoint is
    polled every 15 seconds by every open tab and must stay DB-fast.

    **The id is the identity of the CONDITION, not the moment it was noticed.**
    ``alarm_key`` (the sorted rule codes) says which condition, ``alarm_since``
    says which instance of it, and the writer holds ``alarm_since`` steady for as
    long as the condition persists. So a dismissal lasts exactly as long as the
    operator's judgement does: it survives every re-observation of the same
    condition, and a genuinely new alarm — a different code, or the same code
    raised again after a clean night — arrives undismissed. Keying on the run
    that observed it would produce an entry that cannot be cleared, which is the
    bug the audit-chain entry had and was fixed for.

    A pre-0027 row carries no key, so there is no identity to dismiss against and
    no entry is minted: an undismissable danger notification is worse than a
    quiet one, and the card still shows it.

    Fail-soft like every other read here — a broken store must not take the whole
    bell down with it.
    """
    try:
        async with request.app.state.db_sessionmaker() as db:
            rows = await quality_svc.recent_snapshots(db, limit=1)
    except Exception:
        _LOGGER.warning("notifications: quality alarm read failed (continuing)", exc_info=True)
        return []
    if not rows:
        return []
    latest = rows[0]
    if not latest.alarmed or not latest.alarm_key:
        return []

    codes = [c for c in str(latest.alarm_key).split("+") if c]
    pipeline_only = codes == [_CODE_ERROR_CEILING]
    if pipeline_only:
        # Naming it accurately matters more than the fright: an operator who
        # reads "verdict quality regressed" when the eval simply crashed goes
        # looking for a model problem that is not there.
        title = f"Nightly quality eval failing: {latest.n_error} of "
        title += f"{latest.n_ok + latest.n_error} runs errored. Nothing was graded."
        tone = "warn"
    else:
        title = f"Verdict quality alarm ({'+'.join(codes)})"
        # The detector's own first reason, which carries the live numbers the
        # codes cannot. Absent on a row written before the reasons were stored,
        # and the codes alone are still a usable sentence, so it is appended
        # rather than depended on.
        reasons = latest.alarm_reasons or []
        if reasons:
            title += f": {reasons[0]}"
        # Danger, matching the audit-chain entry: a regression in the verdicts
        # this product exists to produce is not an operational nuisance.
        tone = "danger"

    since = _iso_utc(latest.alarm_since) if latest.alarm_since else _iso_utc(latest.created_at)
    return [
        NotificationOut(
            id=f"{_QUALITY_ALARM_PREFIX}{latest.alarm_key}@{since}",
            tone=tone,
            title=title,
            when=_ago(since),
            # The Verdict quality panel is on Status. A /dashboard link opens
            # the queue, which has no quality surface.
            href="/operate",
            at=_at(since),
        )
    ]


# Shadow hits and leads shown in the bell at once, at the default limit. These
# caps only stop one noisy night from pushing every investigation and hunt off
# the list. A larger limit raises them (see _notif_cap).
_SHADOW_HIT_NOTIF_CAP = 20
# The leads that get a bell row each at the default limit. The rest fold into
# one row with a count.
_LEAD_NOTIF_ROWS = 5
_HOLD_NOTIF_CAP = 10


def _lead_rows(limit: int) -> int:
    """The leads that get a row each in a list of ``limit`` rows.

    Five at the default limit, the old fixed number. Every row a larger limit
    adds can hold one more lead, so "Show more" unfolds the count of more leads.
    """
    return _LEAD_NOTIF_ROWS + max(0, limit - NOTIF_DEFAULT_LIMIT)


async def _shadow_hit_notifications(
    request: Request, limit: int = NOTIF_DEFAULT_LIMIT
) -> list[NotificationOut]:
    """One bell entry per unread shadow hit.

    The unread flag is the transition gate: opening the receipts on Hunts sets
    ``read_at`` and the entry goes. The entry is not client-dismissible for the
    same reason the audit-chain entry is not. A shadow analytic that found a
    true positive and was cleared from a browser is the failure this layer
    exists to prevent.

    The rows are the ones ``GET /hunts/needs-you`` counts. The clause lives in
    one place, so the bell cannot announce a hit the hits surface hides. It
    announced a hit from a retired analytic, and the analyst could neither find
    the card nor read the row away.

    DB-only and fail-soft, like everything else on this endpoint. It is polled
    every 15 s and has to keep working when a part of the system is broken.
    """
    from soc_ai.api.webui.routes_analytics import (  # noqa: PLC0415 - lazy
        unread_shadow_hits_where,
    )
    from soc_ai.hunting.catalog_tiers import effective_catalog  # noqa: PLC0415 - lazy
    from soc_ai.store.models import EntityObservation  # noqa: PLC0415 - lazy

    try:
        async with request.app.state.db_sessionmaker() as db:
            cat = await effective_catalog(db)
            rows = (
                await db.scalars(
                    select(EntityObservation)
                    .where(*unread_shadow_hits_where(cat))
                    .order_by(EntityObservation.born_at.desc())
                    .limit(_notif_cap(_SHADOW_HIT_NOTIF_CAP, limit))
                )
            ).all()
    except Exception:
        _LOGGER.warning("notifications: shadow-hit read failed (continuing)", exc_info=True)
        return []

    out: list[NotificationOut] = []
    for observation in rows:
        spec = cat.listed.get(observation.spec_id)
        title = spec.title if spec is not None else observation.spec_id
        out.append(
            NotificationOut(
                id=f"shadow-hit:{observation.id}",
                tone="warn",
                title=f"Shadow hit: {title} on {observation.entity_key}",
                when=_ago(observation.born_at.replace(tzinfo=UTC).isoformat()),
                # The filter that holds the hit, not a bare anchor. The anchor
                # scrolled the block into view on filter All, where the card
                # the bell named was one of many.
                href="/hunts?hits=unread",
                dismissible=False,
                group="hunting",
                at=_at(observation.born_at),
            )
        )
    return out


async def _analytic_hold_notifications(
    request: Request, limit: int = NOTIF_DEFAULT_LIMIT
) -> list[NotificationOut]:
    """One bell entry per analytic that the self-healing hold moved to shadow.

    A standing entry, gated on the transition: it shows while the system
    demotion is the newest status change of an analytic still in shadow. An
    approval or a retirement writes a newer row, and the entry goes. The id
    carries the version row, so a client dismissal holds for that demotion
    and a later demotion of the same analytic arrives undismissed.

    DB-only and fail-soft, like everything else on this endpoint.
    """
    from soc_ai.hunting import self_heal  # noqa: PLC0415 - lazy
    from soc_ai.hunting.catalog_tiers import effective_catalog  # noqa: PLC0415 - lazy
    from soc_ai.store import analytics as analytics_store  # noqa: PLC0415 - lazy

    try:
        async with request.app.state.db_sessionmaker() as db:
            holds = await analytics_store.system_holds(db)
            cat = await effective_catalog(db) if holds else None
    except Exception:
        _LOGGER.warning("notifications: analytic hold read failed (continuing)", exc_info=True)
        return []

    out: list[NotificationOut] = []
    newest_first = sorted(holds.items(), key=lambda item: item[1].id, reverse=True)
    for analytic_id, version in newest_first[: _notif_cap(_HOLD_NOTIF_CAP, limit)]:
        spec = cat.listed.get(analytic_id) if cat is not None else None
        title = spec.title if spec is not None else analytic_id
        out.append(
            NotificationOut(
                id=f"analytic-held:{version.id}",
                tone="warn",
                # The analytic is named as one, in quotes. "soc-ai moved A
                # host's connection rate falls far below ... to shadow" read
                # as one long sentence (dogfood 2026-10-19, R1 STE 1).
                title=(
                    f'soc-ai moved the analytic "{title}" to shadow. '
                    f"{self_heal.hold_words(version.why) or ''}"
                ).strip(),
                when=_ago(version.at.replace(tzinfo=UTC).isoformat()),
                href=f"/hunts?tab=analytics&open={analytic_id}",
                group="hunting",
                at=_at(version.at),
            )
        )
    return out


async def _lead_notifications(
    request: Request, limit: int = NOTIF_DEFAULT_LIMIT
) -> list[NotificationOut]:
    """One bell entry per open or hunting lead, whenever it formed.

    A lead of a campaign (:func:`soc_ai.store.leads.campaign_lead_clause`)
    raises no row and is not in the count: the campaign is the item.

    The id carries the lead id, so a client-side dismissal holds for that lead
    and the bell announces one lead once. Every such lead reads warn, because a
    lead waits on the analyst until somebody decides it. The feed used to read
    the last 24 h only and to mark only a shadow lead warn. The bell then said
    "None need attention" while 10 leads waited on Hunts.

    The newest :func:`_lead_rows` leads get a row each. One more row
    states how many others are open, so a busy week cannot push every hunt and
    investigation off the bell. That row has no dismiss control: its number is
    live, and the Hunts page is where the leads are decided.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.archive import not_archived  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Lead  # noqa: PLC0415 - lazy

    try:
        async with request.app.state.db_sessionmaker() as db:
            # A lead of a campaign raises no row: the campaign has its own.
            # An archived lead raises none either (migration 0080).
            open_leads = and_(
                Lead.status.in_(("open", "hunting")),
                ~leads_store.campaign_lead_clause(),
                not_archived(Lead),
            )
            rows = (
                await db.scalars(
                    select(Lead)
                    .where(open_leads)
                    .order_by(Lead.formed_at.desc(), Lead.id.desc())
                    .limit(_lead_rows(limit))
                )
            ).all()
            total = int((await db.scalar(select(func.count(Lead.id)).where(open_leads))) or 0)
            # The title names the host with its address (review 2 E3).
            label_values = [
                v for lead in rows for v in leads_store.lead_title_values(lead.entities_json)
            ]
            title_labels = (
                await first_line_svc.labels_for_settings(
                    db, label_values, request.app.state.settings
                )
                if label_values
                else {}
            )
    except Exception:
        _LOGGER.warning("notifications: lead read failed (continuing)", exc_info=True)
        return []

    out: list[NotificationOut] = []
    for lead in rows:
        kinds = ", ".join(kind_label(kind) for kind in (lead.kinds_json or []))
        named = leads_store.lead_title(
            int(lead.id), lead.entities_json, title_labels, verb="formed on"
        )
        out.append(
            NotificationOut(
                id=f"lead:{lead.id}",
                tone="warn",
                title=f"{named}: {kinds}",
                when=_ago(lead.formed_at.replace(tzinfo=UTC).isoformat()),
                href=f"/leads/{lead.id}",
                group="hunting",
                at=_at(lead.formed_at),
            )
        )
    rest = total - len(out)
    if rest > 0:
        noun = "lead is" if rest == 1 else "leads are"
        out.append(
            NotificationOut(
                id="lead-more",
                tone="warn",
                title=f"{rest} more {noun} open. Open Hunts to decide.",
                when="",
                href="/hunts#leads",
                dismissible=False,
                group="hunting",
            )
        )
    return out


# Campaign change rows shown at once. A busy rebuild can form several
# campaigns, and the default list holds 12 rows.
_CAMPAIGN_NOTIF_CAP = 5


def campaign_change_title(type_: str, title: str, detail: dict[str, Any]) -> str:
    """The bell row of one change of a campaign."""
    from soc_ai.campaigns.words import stage_words  # noqa: PLC0415 - lazy

    if type_ == "stage":
        words = stage_words(str(detail.get("to") or ""))
        if words is None:
            return f"The campaign {title} reached a higher stage."
        return f"The campaign {title} reached the stage {words}."
    if type_ == "party":
        names = [str(n) for n in detail.get("names") or [] if n]
        if len(names) == 1:
            return f"A new machine joined the campaign {title}: {names[0]}."
        return f"New machines joined the campaign {title}: {', '.join(names)}."
    if type_ == "reopened":
        cause = detail.get("cause")
        if cause == "stage":
            return f"A higher stage opened the campaign {title} again."
        if cause == "party":
            return f"A new machine opened the campaign {title} again."
        return f"New activity opened the campaign {title} again."
    if type_ == "beyond":
        return f"Activity beyond the authorization of the campaign {title}."
    return f"A new campaign formed: {title}."


async def _bell_since(db: Any, campaign_ids: Sequence[int]) -> dict[int, Any]:
    """What is new since the earlier decision of each reopened campaign of the bell (SD3).

    A failed read gives nothing: the bell row then states the reopen alone.
    """
    if not campaign_ids:
        return {}
    from soc_ai.campaigns import since_decision as since_svc  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Campaign  # noqa: PLC0415 - lazy

    try:
        found = (await db.scalars(select(Campaign).where(Campaign.id.in_(set(campaign_ids))))).all()
        return await since_svc.since_decisions(db, list(found))
    except Exception:
        _LOGGER.warning("notifications: the news of a reopened campaign failed", exc_info=True)
        return {}


async def _campaign_change_notifications(
    request: Request,
    *,
    since: datetime,
    limit: int = NOTIF_DEFAULT_LIMIT,
    until: datetime | None = None,
    operator: str | None = None,
) -> list[NotificationOut]:
    """One row for each change of an active campaign in the bell window.

    The changes ``formed``, ``stage``, ``party``, ``reopened`` and ``beyond``.
    Each is a danger row, one for each investigation beyond an authorization
    too. A ``stage`` change of a campaign with an authorization in force is a
    neutral row: the higher stage is between the listed machines. A
    decision, an acknowledgement, an open again by an analyst, a revoke, an
    exclusion and an inclusion raise no row: a person made them. The id
    carries the change id, so a dismissal holds for that change. The true
    positive rows of the investigations that a campaign holds are not sent,
    so the campaign row speaks for them. ``until`` bounds the read in SQL,
    so the newer changes cannot fill the cap of a window that ends in the
    past. The changes that ``operator`` dismissed stay out in SQL too.
    """
    from soc_ai.store import notification_states  # noqa: PLC0415 - lazy
    from soc_ai.store.archive import not_archived  # noqa: PLC0415 - lazy
    from soc_ai.store.models import (  # noqa: PLC0415 - lazy
        AuthorizedActivity,
        Campaign,
        CampaignChange,
    )

    try:
        async with request.app.state.db_sessionmaker() as db:
            rows = (
                await db.execute(
                    select(
                        CampaignChange,
                        Campaign.title,
                        Campaign.stage,
                        Campaign.decision,
                        AuthorizedActivity.expires_at,
                        AuthorizedActivity.revoked_at,
                    )
                    .join(Campaign, Campaign.id == CampaignChange.campaign_id)
                    .outerjoin(
                        AuthorizedActivity, AuthorizedActivity.id == Campaign.authorization_id
                    )
                    .where(
                        CampaignChange.created_at >= since.replace(tzinfo=None),
                        *(
                            [CampaignChange.created_at <= until.replace(tzinfo=None)]
                            if until is not None
                            else []
                        ),
                        CampaignChange.type.in_(("formed", "stage", "party", "reopened", "beyond")),
                        Campaign.status == campaign_svc.STATUS_ACTIVE,
                        # An archived campaign raises no row until new
                        # activity brings it back (migration 0080).
                        not_archived(Campaign),
                        *(
                            [
                                ~notification_states.dismissed_sql(
                                    operator, "campaign:", cast_sql(CampaignChange.id, String)
                                )
                            ]
                            if operator is not None
                            else []
                        ),
                    )
                    .order_by(CampaignChange.created_at.desc(), CampaignChange.id.desc())
                    .limit(4 * _notif_cap(_CAMPAIGN_NOTIF_CAP, limit))
                )
            ).all()
            news = await _bell_since(db, [c.campaign_id for c, *_ in rows if c.type == "reopened"])
    except Exception:
        _LOGGER.warning("notifications: the campaign changes could not be read", exc_info=True)
        return []
    out: list[NotificationOut] = []
    now = datetime.now(UTC).replace(tzinfo=None)
    for change, title, stage, decision, expires_at, revoked_at in rows:
        detail = change.detail if isinstance(change.detail, dict) else {}
        if change.type == "reopened" and detail.get("cause") in ("analyst", "revoked", "undo"):
            continue
        in_force = (
            decision == "authorized"
            and expires_at is not None
            and revoked_at is None
            and expires_at > now
        )
        line = campaign_change_title(change.type, str(title), detail)
        held = news.get(change.campaign_id) if change.type == "reopened" else None
        # The count of the new investigations with their split, on the row
        # of the newest reopen only (W3).
        if held is not None and held.reopened_at == change.created_at:
            from soc_ai.campaigns import since_decision as since_svc  # noqa: PLC0415 - lazy

            line = f"{line} {since_svc.count_split_words(held)}"
        out.append(
            NotificationOut(
                id=f"campaign:{change.id}",
                tone="accent" if change.type == "stage" and in_force else "danger",
                title=line,
                when=_ago(change.created_at.replace(tzinfo=UTC).isoformat()),
                href=f"/campaigns/{change.campaign_id}",
                at=_at(change.created_at),
                stage=stage,
            )
        )
    # One row past the cap, so the caller can state that the cap cut a row.
    return out[: _notif_cap(_CAMPAIGN_NOTIF_CAP, limit) + 1]


# A verdict row about an event older than this states the date of the event.
_OLD_EVENT = timedelta(hours=24)


def _event_note(event_at: datetime | None, now: datetime | None = None) -> str:
    """The sentence that dates an old event on a verdict row, or empty.

    The bell lists verdicts by the time of the verdict. A hunt and a Re-run
    judge events of days ago, and such a row read as news of today (owner,
    2026-11-15). The date is UTC, the clock of the store.
    """
    if event_at is None:
        return ""
    at = event_at.astimezone(UTC).replace(tzinfo=None) if event_at.tzinfo else event_at
    if (now or auth_svc.utcnow()) - at <= _OLD_EVENT:
        return ""
    return f". The event is from {at:%Y-%m-%d}."


def _verdict_rows(
    completed: Sequence[Any], *, cutoff: datetime, held: dict[str, Any]
) -> list[NotificationOut]:
    """One row for each run that ended with a verdict in the bell window.

    A true positive that a campaign holds raises no row of its own
    (:func:`soc_ai.campaigns.service.held`): the row of the campaign change
    speaks for it. ``held`` maps a run id to its campaign link.
    """
    done: list[NotificationOut] = []
    for inv in completed:
        fin = inv.finished_at
        if fin is None or fin < cutoff:
            continue
        if inv.is_fallback:
            # A pipeline fallback is a failed triage with a placeholder
            # verdict. It read as "Verdict needs_more_info" for each of the
            # 226 failed runs of 2026-10-27. The query above already left out
            # the dismissed ones.
            done.append(
                NotificationOut(
                    id=f"inv-failed:{inv.id}",
                    tone="danger",
                    title=f"Triage failed: {inv.rule_name or inv.id}",
                    when=_ago(fin.isoformat()),
                    href=f"/investigation/{inv.id}",
                    isSynthEval=bool(inv.is_synth_eval),
                    at=_at(fin),
                )
            )
            continue
        verdict = inv.verdict or "untriaged"
        if verdict == "true_positive" and campaign_svc.held(held.get(inv.id)):
            continue
        tone = (
            "danger"
            if verdict == "true_positive"
            else "warn"
            if verdict in ("needs_more_info", "inconclusive")
            else "accent"
        )
        done.append(
            NotificationOut(
                id=f"inv-done:{inv.id}",
                tone=tone,
                title=f"Verdict {verdict}: {inv.rule_name or inv.id}{_event_note(inv.event_at)}",
                when=_ago(fin.isoformat()),
                href=f"/investigation/{inv.id}",
                isSynthEval=bool(inv.is_synth_eval),
                at=_at(fin),
            )
        )
    return done


@router.get("/notifications", response_model=list[NotificationOut])
async def list_notifications(
    request: Request,
    limit: Annotated[
        int,
        Query(
            ge=1,
            le=NOTIF_MAX_LIMIT,
            description=f"The most rows to return. 1 to {NOTIF_MAX_LIMIT}. The default is 12.",
        ),
    ] = NOTIF_DEFAULT_LIMIT,
    events_only: Annotated[
        bool,
        Query(
            description="Leave out the shadow-hit rows and the lead rows. The console shows "
            "them as counts from GET /needs-you.",
        ),
    ] = False,
    after: Annotated[
        str | None,
        Query(
            description="The moment of the last Dismiss all, as ISO-8601. Leave out every "
            "dismissible row whose moment is at or before it.",
        ),
    ] = None,
    since: Annotated[
        StoreTime | None,
        Query(description="The start of the window. The default is 24 hours before now."),
    ] = None,
    until: Annotated[
        StoreTime | None,
        Query(description="The end of the window. A row whose moment is after it is left out."),
    ] = None,
    # The default serves a direct call of the builder, for example the bulk
    # preview (bulk_handlers.notification.window_rows). FastAPI injects it.
    response: Response = cast("Response", None),
) -> list[NotificationOut]:
    """The standing conditions, the runs in flight and the runs of the last 24 h.

    The sources are the standing conditions (a dependency that is down, a
    grid gap that closed in the last 24 h, a broken audit chain, an expiring
    certificate, a paused Oracle, a failing or paused Auto-Investigate, a
    quality alarm, a dossier conflict, the unread shadow hits, the analytics
    soc-ai held, the open leads and the failed triages) and the runs.
    :func:`by_urgency` orders them: confirmed threats, writes to Security
    Onion with no known result, decisions that wait, failures, notices, runs
    in flight, closures, then old notices. The limit keeps a place for such a
    write (:func:`_keep_stopped_writes`). Two or more
    false positive closures fold into one row with a count and a link, and the
    same failure on the same subject folds into one row with a count.

    The bell badge does not count this list. It states the needs-you count
    (``GET /needs-you``), and the bell panel shows each part of that count
    above these rows. ``events_only`` leaves out the shadow-hit rows and the
    lead rows, so the panel does not show one unit twice and 300 unread hits
    cannot fill the list ahead of the events.

    ``limit`` cuts the list. Each source has a cap under it, so one noisy
    source cannot fill the list. A larger limit raises the caps, so "Show
    more" reaches rows past them. The response header
    ``X-Notifications-More: 1`` states that a cap or the limit cut a row. A
    cap counts records before the fold of a sweep, and the limit counts rows
    after it. So a cut list can hold fewer rows than the limit, and the
    console read "7 notifications" over a press of 8 (range 2026-12-21,
    R2C-01).

    ``after`` is the moment of the console's last Dismiss all. The console
    hides every dismissible row up to that moment, so those rows leave the
    list before the limit cuts it. Without that, the hidden rows filled the
    list, and "Show more" offered rows the console then hid. A row the server
    marks undismissible, and a row with no moment, stay.

    ``since`` and ``until`` set the window of the page (bulk plan, decision
    45). ``since`` replaces the window of 24 hours for the runs, the gaps and
    the campaign changes. ``until`` leaves out each row whose moment is after
    it. The list leaves out each row that the caller dismissed on the server
    (``notification_states``), so a dismissal follows the operator to a
    second browser and hides the row from no other operator. The caps count
    the rows that stay, so the dismissed rows take no place under them. The
    response header ``X-Notifications-Faults`` counts the fault rows of the
    window before the limit cuts the list. ``3+`` is a minimum. An archived
    investigation, hunt, lead or campaign raises no row (migration 0080).
    Refusal: 422 ``bad_window``.
    """
    from soc_ai.api.bounds import check_window  # noqa: PLC0415 - lazy

    start, end = check_window(since, until)
    hide_upto = _after_mark(after)
    # Each capped source reads one record past its cap. A source that gives
    # it is cut, and the list states that more rows exist.
    capped = _NotifCut()
    operator = await _operator_of(request)

    async def settle(
        rows: list[NotificationOut], db: Any = None
    ) -> tuple[list[NotificationOut], bool]:
        """The rows that the operator sees, folded, and whether a row is hidden."""
        shown = [
            row
            for row in rows
            if not (hide_upto is not None and _cleared(row, hide_upto))
            and not (end is not None and _after_window(row, end))
        ]
        # The fold comes after the Dismiss all mark, so a folded row counts only
        # the rows the analyst has not dismissed. The dismissals of the caller
        # apply to the fold: a dismissed fold stays hidden until a new failure
        # of its group arrives.
        gone = await _dismissed_of(request, shown, operator, db)
        return _fold_same_failures(shown, dismissed=gone), bool(gone) or len(shown) < len(rows)

    async def as_built(rows: Sequence[Any]) -> list[NotificationOut]:
        return list(rows)

    cutoff = start if start is not None else auth_svc.utcnow() - _NOTIF_WINDOW
    out: list[NotificationOut] = []
    # Status notifications (dogfood 2026-08-05): a currently-down dependency is
    # a standing bell entry. Derived ONLY from the warm health cache + the
    # transition map _cached_health_probes maintains — this endpoint must stay
    # DB-fast and never probe ES itself (it is polled every 15s and must keep
    # working precisely when ES is down). Id is stable per outage (keyed on the
    # flip time) so a client-side dismissal holds for the outage's duration.
    down_since = getattr(request.app.state, "_dep_down_since", None) or {}
    down_kind = getattr(request.app.state, "_dep_down_kind", None) or {}
    for dep, down_at in down_since.items():
        kind = str(down_kind.get(dep) or "")
        trouble = _DEP_TROUBLE.get(kind, "is unreachable")
        out.append(
            NotificationOut(
                id=f"dep-down:{dep}:{down_at.strftime('%Y%m%d%H%M%S')}",
                tone="danger",
                title=f"{_DEP_LABEL.get(dep, dep)} {trouble}. {_dep_consequence(dep, kind)}",
                when=_ago(down_at.isoformat()),
                href=None,
                at=_at(down_at),
            )
        )
    out.extend(await _grid_gap_notifications(request, since=cutoff))
    out.extend(await _authorized_expiry_notifications(request, since=cutoff))
    # Each of the two readers gives one row past the cap that its limit makes.
    out.extend(
        await capped.past_dismissed(
            lambda n: _campaign_change_notifications(
                request, since=cutoff, limit=n - 1, until=end, operator=operator
            ),
            as_built,
            settle,
            _notif_cap(_CAMPAIGN_NOTIF_CAP, limit),
        )
    )
    out.extend(_audit_chain_notifications(request))
    out.extend(_audit_write_notifications(request))
    out.extend(
        await capped.past_dismissed(
            lambda n: _stopped_write_notifications(request, n),
            as_built,
            settle,
            _notif_cap(_STOPPED_WRITE_NOTIF_CAP, limit, share=4),
        )
    )
    out.extend(_tls_notifications(request))
    out.extend(_oracle_pause_notifications(request))
    out.extend(_auto_investigate_health_notifications(request))
    out.extend(await _quality_alarm_notifications(request))
    out.extend(
        await capped.past_dismissed(
            lambda n: _dossier_conflict_notifications(request, 4 * (n - 1)),
            as_built,
            settle,
            _notif_cap(_DOSSIER_NOTIF_CAP, limit, share=4),
        )
    )
    if not events_only:
        out.extend(await _shadow_hit_notifications(request, limit))
    out.extend(await _analytic_hold_notifications(request, limit))
    if not events_only:
        out.extend(await _lead_notifications(request, limit))
    failed, runs = await _run_notifications(
        request,
        capped,
        settle,
        limit=limit,
        window=(start, end),
        cutoff=cutoff,
        hide_upto=hide_upto,
        operator=operator,
    )
    # The order comes last. The rows of the capped sources are settled, and a
    # second pass changes nothing on them.
    rows, _hid = await settle(out + failed + runs)
    return capped.finish(by_urgency(rows), limit, response)


_Settle = Callable[..., Awaitable[tuple[list[NotificationOut], bool]]]


async def _run_notifications(
    request: Request,
    capped: _NotifCut,
    settle: _Settle,
    *,
    limit: int,
    window: tuple[datetime | None, datetime | None],
    cutoff: datetime,
    hide_upto: datetime | None,
    operator: str | None,
) -> tuple[list[NotificationOut], list[NotificationOut]]:
    """The rows of the investigations and the hunts: the failed and open ones, then the ended ones.

    ``settle`` leaves out the rows that the operator does not see and folds the rest.
    The reads leave out in SQL what they can of those rows. The bell reads this
    each 15 seconds, and after a press on 2,300 rows each read built all of them.
    """
    start, end = window
    after = hide_upto.astimezone(UTC).replace(tzinfo=None) if hide_upto else None
    out: list[NotificationOut] = []
    # Column-scoped reads (never the report JSON blob): the bell reads ~5 scalar
    # fields from investigations and a denormalized findings_count from hunts, and
    # this endpoint is polled every 15s by every open tab. Both completed-runs
    # queries share ONE window definition — `finished_since` bounds and orders on
    # finished_at, the clock the bell renders — so a run created before the window
    # but finished inside it appears for investigations AND hunts alike.
    # The end of the window and the archive apply in SQL, before each cap, so
    # newer rows or archived rows cannot fill the cap of a window that ends
    # in the past. An archived investigation or hunt raises no row
    # (migration 0080).
    async with request.app.state.db_sessionmaker() as db:

        async def settle_here(rows: list[NotificationOut]) -> tuple[list[NotificationOut], bool]:
            # The session of this block: a second one could wait for the pool.
            return await settle(rows, db)

        async def running_rows(found: Sequence[Any]) -> list[NotificationOut]:
            return [_run_in_flight(inv) for inv in found]

        async def verdict_rows(found: Sequence[Any]) -> list[NotificationOut]:
            # A true positive that a campaign holds raises no row of its own: the
            # row of the campaign change speaks for it.
            held = await campaign_svc.links_of(
                db, [inv.id for inv in found if inv.verdict == "true_positive"]
            )
            return _verdict_rows(found, cutoff=cutoff, held=held)

        async def failed_rows(found: Sequence[Any]) -> list[NotificationOut]:
            return [_failed_run(inv) for inv in found]

        async def host_names(found: Sequence[Any]) -> dict[str, str]:
            # The host names in the titles of the lead hunts, as on the hunt list.
            return await routes_hunts.host_names_for(
                db,
                [h.objective for h in found],
                min_confidence=routes_hunts.title_confidence(request.app.state.settings),
            )

        async def hunt_rows(found: Sequence[Any]) -> list[NotificationOut]:
            hunts = list(found)
            # What the investigations of the hunts' findings decided. A verdict
            # outranks the hunt's own claim on the bell, as on the hunt list.
            verdicts = await hunts_svc.finding_verdicts(db, [h.id for h in hunts])
            # The findings, the narrative and the assessment of the hunts the
            # threat count cannot settle: a hunt with no new threat is clean,
            # unanswered, suspicious or a failed run. The count holds the findings
            # that a campaign holds too, so a hunt of held findings only needs the
            # read: the bell said "no threat found" for a hunt whose page read
            # "No answer" (review 2026-11-25).
            inputs = await hunts_svc.outcome_inputs(
                db, [h.id for h in hunts if _hunt_needs_inputs(h, verdicts.get(h.id))]
            )
            return _hunt_notifications(hunts, inputs, verdicts, await host_names(hunts))

        async def open_hunt_rows(found: Sequence[Any]) -> list[NotificationOut]:
            names = await host_names(found)
            return [_hunt_in_flight(h, names) for h in found]

        running = await capped.past_dismissed(
            lambda n: inv_svc.list_recent_notifications(
                db, status="running", limit=n, archived="exclude", undismissed_for=operator
            ),
            running_rows,
            settle_here,
            _notif_cap(20, limit),
        )
        done = await capped.past_dismissed(
            lambda n: inv_svc.list_recent_notifications(
                db,
                status="complete",
                limit=n,
                finished_since=cutoff,
                finished_until=end,
                finished_after=after,
                archived="exclude",
                undismissed_for=operator,
                # A dismissed fallback leaves the bell. The filter is in SQL, so
                # the dismissed rows cannot fill the cap ahead of real verdicts.
                exclude_dismissed_fallbacks=True,
                # A run inside an authorized scope raises no row of its own.
                exclude_authorized=True,
                # The false positive closures fold into one row below. Left in,
                # 20 of them filled this cap ahead of a true positive.
                false_positives=False,
            ),
            verdict_rows,
            settle_here,
            _notif_cap(20, limit),
            # A pipeline fallback is a failed investigation.
            faults=True,
        )
        # The false positive closures fold into one row (ui-core 5).
        done.extend(
            await _false_positive_rows(db, cutoff=cutoff, start=start, end=end, hide_upto=hide_upto)
        )
        # A triage that died goes with the standing entries, not the completions:
        # it is the same class of fact as a dependency being down, and putting it
        # behind a busy hour's verdicts is how it stays unseen. Ten weeks of these
        # accumulated on the deployed instance without one surface saying so.
        out.extend(
            await capped.past_dismissed(
                lambda n: inv_svc.list_recent_notifications(
                    db,
                    status="error",
                    limit=n,
                    finished_since=cutoff,
                    finished_until=end,
                    finished_after=after,
                    archived="exclude",
                    undismissed_for=operator,
                    no_verdict=True,
                    exclude_dismissed=True,
                    # Only the alert's primary run. A failed run that a later run
                    # settled is not a standing fault (dogfood 2026-10-01 D1).
                    primary_only=True,
                ),
                failed_rows,
                settle_here,
                _notif_cap(_FAILED_NOTIF_CAP, limit, share=4),
                faults=True,
            )
        )
        out.extend(running)
        # The hunts in flight. Each gets a row in the running tone. A hunt
        # that investigates its findings is in flight too.
        done.extend(
            await capped.past_dismissed(
                lambda n: hunts_svc.list_recent_notifications(
                    db,
                    statuses=hunts_svc.OPEN_STATUSES,
                    limit=n,
                    archived="exclude",
                    undismissed_for=operator,
                ),
                open_hunt_rows,
                settle_here,
                _notif_cap(5, limit, share=4),
            )
        )
        done.extend(
            await capped.past_dismissed(
                lambda n: hunts_svc.list_recent_notifications(
                    db,
                    statuses=_HUNT_NOTIF_STATUSES,
                    limit=n,
                    finished_since=cutoff,
                    finished_until=end,
                    finished_after=after,
                    archived="exclude",
                    undismissed_for=operator,
                ),
                hunt_rows,
                settle_here,
                _notif_cap(20, limit),
                most=_PAST_DISMISSED_HUNTS_MAX,
            )
        )
    return out, done


def _run_in_flight(inv: Any) -> NotificationOut:
    """The bell row of an investigation that has not ended."""
    return NotificationOut(
        id=f"inv:{inv.id}",
        tone="accent",
        title=f"Investigating: {inv.rule_name or inv.id}",
        when=_ago(inv.created_at.isoformat()),
        href=f"/investigation/{inv.id}",
        isSynthEval=bool(inv.is_synth_eval),
        at=_at(inv.created_at),
    )


def _failed_run(inv: Any) -> NotificationOut:
    """The bell row of an investigation that ended with no verdict."""
    stamp = inv.finished_at or inv.created_at
    return NotificationOut(
        id=f"inv-failed:{inv.id}",
        tone="danger",
        title=f"Triage failed, no verdict: {inv.rule_name or inv.id}",
        when=_ago(stamp.isoformat()),
        href=f"/investigation/{inv.id}",
        isSynthEval=bool(inv.is_synth_eval),
        at=_at(stamp),
    )


def _after_window(row: NotificationOut, until: datetime) -> bool:
    """Whether the moment of a row is after the end of the window. A row with no moment stays."""
    if not row.at:
        return False
    try:
        moment = datetime.fromisoformat(row.at.replace("Z", "+00:00"))
    except ValueError:
        return False
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC).replace(tzinfo=None)
    return moment > until


# The operator that a bulk preview reads the list for (bulk_handlers.notification).
# It is a key of the ASGI scope, so no header and no query of a client sets it.
NOTIF_OPERATOR_SCOPE = "soc_ai.notifications_operator"


async def _operator_of(request: Request) -> str | None:
    """The name whose dismissals apply to the list, or None when it cannot be read."""
    from soc_ai.webui.inproc import caller_of  # noqa: PLC0415 - lazy

    try:
        named = request.scope.get(NOTIF_OPERATOR_SCOPE)
        return str(named) if named else (await caller_of(request)).username
    except Exception:
        _LOGGER.warning("notifications: the operator could not be read", exc_info=True)
        return None


async def _dismissed_of(
    request: Request, rows: list[NotificationOut], operator: str | None, db: Any = None
) -> set[str]:
    """The ids of ``rows`` that ``operator`` dismissed on the server (``notification_states``).

    Only a dismissible row counts. A failed read gives no id: a row that
    comes back once is better than a bell that hides a fault. ``db`` is the
    open session of the caller, when it has one.
    """
    from soc_ai.store import notification_states  # noqa: PLC0415 - lazy

    ids = [row.id for row in rows if row.dismissible]
    if not ids or operator is None:
        return set()
    try:
        if db is not None:
            return await notification_states.dismissed_ids(db, operator, ids)
        async with request.app.state.db_sessionmaker() as own:
            return await notification_states.dismissed_ids(own, operator, ids)
    except Exception:
        _LOGGER.warning("notifications: the dismissals could not be read", exc_info=True)
        if db is not None:
            await db.rollback()
        return set()


async def _false_positive_rows(
    db: Any,
    *,
    cutoff: datetime,
    hide_upto: datetime | None,
    start: datetime | None = None,
    end: datetime | None = None,
) -> list[NotificationOut]:
    """The bell rows of the false positive closures in the window.

    The closures the analyst has not dismissed: the newest two rows and the
    count, with the terms of the completed half (production review
    2026-11-12, ui-core 5). One closure keeps its own row, because a fold of
    one says less than the row. Two or more fold into one row with a count.
    ``start`` and ``end`` are the window of the page: the fold states its
    span, and its link opens the same window. An archived closure raises no
    row of its own.
    """
    hide_naive = hide_upto.astimezone(UTC).replace(tzinfo=None) if hide_upto else None
    terms: dict[str, Any] = {
        "status": "complete",
        "finished_since": cutoff,
        "exclude_dismissed_fallbacks": True,
        "exclude_authorized": True,
        "false_positives": True,
        "finished_after": hide_naive,
        # The end of the window and the archive apply in SQL, so the count of
        # the fold holds no archived closure and no closure after ``until``.
        "finished_until": end,
        "archived": "exclude",
    }
    rows = await inv_svc.list_recent_notifications(db, limit=2, **terms)
    if not rows:
        return []
    if len(rows) == 1:
        inv = rows[0]
        fin = inv.finished_at or inv.created_at
        return [
            NotificationOut(
                id=f"inv-done:{inv.id}",
                tone="accent",
                title=(
                    f"Verdict false_positive: {inv.rule_name or inv.id}{_event_note(inv.event_at)}"
                ),
                when=_ago(fin.isoformat()),
                href=f"/investigation/{inv.id}",
                isSynthEval=bool(inv.is_synth_eval),
                at=_at(fin),
            )
        ]
    count = await inv_svc.count_recent_notifications(db, **terms)
    after_mark = hide_naive is not None and hide_naive > cutoff
    words, href = _bell_window(start, end, auth_svc.utcnow())
    return [_false_positive_fold(rows[0], count, after_mark=after_mark, words=words, href=href)]


# The false positive closures fold into one row. The link opens them on the
# Investigations list, over the window of the bell. The bell counts what
# soc-ai closed, so the list reads the time of the investigation.
_FP_FOLD_HREF = "/investigations?range=24h&verdict=false_positive&clock=investigated"
_FP_FOLD_LIST = "/investigations?{window}&verdict=false_positive&clock=investigated"
# A window that ends now and is a whole number of days, within this margin,
# reads "in the last N days". The page computes its bounds a moment before.
_WHOLE_DAY_MARGIN = timedelta(minutes=5)
# The presets of the Investigations list in days. Another span opens there
# as a custom window with the same bounds.
_FP_LIST_PRESETS = {1: "24h", 3: "3d", 7: "7d", 30: "30d"}


def _bell_stamp(at: datetime) -> str:
    return at.strftime("%Y-%m-%d %H:%M UTC")


def _bell_window(start: datetime | None, end: datetime | None, now: datetime) -> tuple[str, str]:
    """The words and the Investigations link of the window of the bell.

    No window is the 24 hours of the bell. A window that ends now and spans a
    whole number of days reads "in the last 7 days" and links to that preset.
    Any other window states its bounds in UTC and links to the same custom
    window. Naive UTC bounds.
    """
    if start is None and end is None:
        return "in the last 24 hours", _FP_FOLD_HREF
    if start is not None and end is None:
        span = now - start
        days = round(span / timedelta(days=1))
        custom = urlencode({"range": "custom", "from": _iso_z(start), "to": _iso_z(now)})
        if days >= 1 and abs(span - timedelta(days=days)) <= _WHOLE_DAY_MARGIN:
            words = "in the last 24 hours" if days == 1 else f"in the last {days} days"
            preset = _FP_LIST_PRESETS.get(days)
            window = f"range={preset}" if preset else custom
            return words, _FP_FOLD_LIST.format(window=window)
        return f"since {_bell_stamp(start)}", _FP_FOLD_LIST.format(window=custom)
    low = start if start is not None else now - _NOTIF_WINDOW
    high = end if end is not None else now
    return f"from {_bell_stamp(low)} to {_bell_stamp(high)}", _FP_FOLD_LIST.format(
        window=urlencode({"range": "custom", "from": _iso_z(low), "to": _iso_z(high)})
    )


def _iso_z(at: datetime) -> str:
    aware = at if at.tzinfo is not None else at.replace(tzinfo=UTC)
    return aware.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _false_positive_fold(
    newest: inv_svc.NotifRow,
    count: int,
    *,
    after_mark: bool,
    words: str = "in the last 24 hours",
    href: str = _FP_FOLD_HREF,
) -> NotificationOut:
    """One row for the false positive closures of the bell window.

    The id carries the newest run, so a dismissal holds until a new closure
    arrives. ``at`` is the newest closure, so a Dismiss all hides the row
    exactly when it covers every closure the row counts. After a Dismiss all
    the row counts the closures since that moment, and it says so. ``words``
    and ``href`` state the window of the page (:func:`_bell_window`).
    """
    fin = newest.finished_at or newest.created_at
    since = "after the last Dismiss all" if after_mark else words
    return NotificationOut(
        id=f"inv-fp:{newest.id}",
        tone="accent",
        title=f"{count} false positives closed {since}",
        when=_ago(fin.isoformat()),
        href=href,
        at=_at(fin),
    )


# The rows of one failure that can repeat on one subject.
_FOLDABLE_FAILURES = ("inv-failed", "hunt-done")


def _fold_noun(key: tuple[str, str] | None) -> str:
    """The analyst word for the rows a fold counts. Never "runs" (owner 2026-11-14)."""
    return "hunts" if key is not None and key[0] == "hunt-done" else "investigations"


def _fold_same_failures(
    rows: list[NotificationOut], *, dismissed: Collection[str] = ()
) -> list[NotificationOut]:
    """Fold the same failure on the same subject into one row with a count.

    Two rows are the same failure when they have the same source and the same
    title: "Triage failed, no verdict: <rule>" twice. The newest row stays, at
    its place, and names the count. A hunt row folds only when it could not
    run. The bell listed two identical failed triages as two of its 12 rows
    (production review 2026-11-12, ui-core 5).

    ``dismissed`` holds the ids that the caller dismissed. A row with such an
    id is out. The folded row has the id of the newest failure of its group,
    so a dismissal of the fold hides the whole group until a newer failure
    arrives. The fold of N failures needed N dismissals.
    """

    def key(row: NotificationOut) -> tuple[str, str] | None:
        prefix = row.id.split(":", 1)[0]
        if prefix not in _FOLDABLE_FAILURES:
            return None
        if prefix == "hunt-done" and row.outcome != "could_not_run":
            return None
        return prefix, row.title

    def newest_of(members: list[NotificationOut]) -> NotificationOut:
        return max(members, key=lambda r: _moment(r) or datetime.min.replace(tzinfo=UTC))

    groups: dict[tuple[str, str], list[NotificationOut]] = {}
    for row in rows:
        k = key(row)
        if k is not None:
            groups.setdefault(k, []).append(row)
    # A fold hides its whole group when the caller dismissed the fold, and else
    # each member but the newest. Each group is read one time: a read of it for
    # each of its rows took 2 seconds with 1,300 failures of one rule.
    hidden = {row.id for row in rows if row.id in dismissed}
    folded: dict[str, NotificationOut] = {}
    for k, every in groups.items():
        if newest_of(every).id in dismissed:
            hidden.update(m.id for m in every)
            continue
        members = [m for m in every if m.id not in dismissed]
        if len(members) < 2:
            continue
        newest = newest_of(members)
        hidden.update(m.id for m in members if m is not newest)
        folded[newest.id] = newest.model_copy(
            update={
                "title": f"{newest.title.rstrip('.')}. {len(members)} {_fold_noun(k)} failed "
                "the same way."
            }
        )
    return [folded.get(row.id, row) for row in rows if row.id not in hidden]


# The urgency tiers of the bell, first to last.
_TIER_DEPENDENCY_DOWN = 0
_TIER_THREAT = 1
_TIER_STOPPED_WRITE = 2
_TIER_DECISION = 3
_TIER_FAILURE = 4
_TIER_NOTICE = 5
_TIER_RUNNING = 6
_TIER_CLOSURE = 7
_TIER_OLD_NOTICE = 8

# The prefix of the id of a write to Security Onion with no known result.
_STOPPED_WRITE_PREFIX = "stopped-write"

_THREAT_OUTCOMES = frozenset({"threat_found", "threats_confirmed"})
# The notices that describe a past moment. Past the bell window they sink
# below the closures: three analytic notices of 25 to 38 days led the bell.
_AGING_NOTICES = frozenset(
    {
        "analytic-held",
        "dossier-conflict",
        "grid-gap",
        "authorized-expired",
        "authorized-expired-more",
    }
)


def _moment(row: NotificationOut) -> datetime | None:
    if not row.at:
        return None
    try:
        moment = datetime.fromisoformat(row.at)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _urgency_tier(row: NotificationOut, *, stale_before: datetime) -> int:
    """The tier of one bell row. See :func:`by_urgency`."""
    parts = row.id.split(":", 2)
    prefix = parts[0]
    if prefix == "dep-down" and len(parts) > 1 and parts[1] in _DEP_LABEL:
        # Elasticsearch, the model gateway or Security Onion is down.
        # Every other row of the bell reads through it.
        return _TIER_DEPENDENCY_DOWN
    if prefix == _STOPPED_WRITE_PREFIX:
        return _TIER_STOPPED_WRITE
    if prefix == "inv-done":
        # The tone of a verdict row: danger is a true positive, warn a
        # verdict that waits on more info, accent a closure.
        if row.tone == "danger":
            return _TIER_THREAT
        return _TIER_DECISION if row.tone == "warn" else _TIER_CLOSURE
    if prefix in ("hunt-done", "hunt-sweep"):
        if row.outcome in _THREAT_OUTCOMES:
            return _TIER_THREAT
        if row.outcome in ("not_confirmed", "suspicious"):
            # A threat finding needs more info, or the hunt states a
            # suspicion: the analyst decides, as on a needs more info verdict
            # row. It is no closure.
            return _TIER_DECISION
        return _TIER_FAILURE if row.outcome == "could_not_run" else _TIER_CLOSURE
    if prefix == "campaign":
        # A campaign formed, reached a higher stage, gained a machine, opened
        # again or holds activity beyond its authorization: a confirmed
        # threat, beside the true positive rows. A higher stage between the
        # listed machines of an authorization in force is a neutral row.
        return _TIER_CLOSURE if row.tone == "accent" else _TIER_THREAT
    if prefix == "inv-fp":
        return _TIER_CLOSURE
    if prefix in ("lead", "lead-more"):
        return _TIER_DECISION
    if prefix in ("inv", "hunt"):
        return _TIER_RUNNING
    if prefix in _AGING_NOTICES:
        moment = _moment(row)
        return _TIER_OLD_NOTICE if moment is not None and moment < stale_before else _TIER_NOTICE
    if prefix == "shadow-hit":
        return _TIER_NOTICE
    # A failed triage, and every other standing condition: a broken audit
    # chain, a paused Oracle, a failing Auto-Investigate, a quality alarm, a
    # certificate that expires.
    return _TIER_FAILURE


def by_urgency(
    rows: Sequence[NotificationOut], *, now: datetime | None = None
) -> list[NotificationOut]:
    """The bell rows in the order of urgency.

    A dependency that is down first: the grid, the model gateway or the
    Security Onion API. With it down, no other row is reliable. Then the
    confirmed threats, the writes to Security Onion with no known result, the
    decisions that wait (a lead, a verdict that needs more info), the failures
    and the standing conditions, then the notices, the runs in flight and the
    closures. A notice that describes a moment older than the bell window
    sinks below the closures. Inside a tier the newest row comes first, and a
    row with no moment ends its tier.

    The bell listed 3 old analytic notices, 3 failed triages and 6 false
    positives as its first 12 rows, and the true positives were rows 35 to 37
    (production review 2026-11-12, ui-core 5).
    """
    stale_before = (now or datetime.now(UTC)) - _NOTIF_WINDOW

    def order(row: NotificationOut) -> tuple[int, bool, float]:
        moment = _moment(row)
        return (
            _urgency_tier(row, stale_before=stale_before),
            moment is None,
            -moment.timestamp() if moment is not None else 0.0,
        )

    return sorted(rows, key=order)


def _keep_stopped_writes(rows: list[NotificationOut], limit: int) -> list[NotificationOut]:
    """The first ``limit`` rows of a list in the order of urgency, with a place for each write.

    A write with no known result comes after the confirmed threats, so 12
    true positives pushed it out of the default list. The last other rows make
    room. The writes take a quarter of the list at most, the share of their
    source, so the order of the list does not change.
    """
    kept, cut = rows[:limit], rows[limit:]
    writes = [row for row in cut if row.id.startswith(f"{_STOPPED_WRITE_PREFIX}:")]
    held = sum(1 for row in kept if row.id.startswith(f"{_STOPPED_WRITE_PREFIX}:"))
    room = min(len(writes), max(0, limit // 4 - held))
    return kept[: len(kept) - room] + writes[:room] if room else kept


async def _grid_gap_notifications(request: Request, *, since: datetime) -> list[NotificationOut]:
    """One informational row per grid gap that closed in the bell window.

    The dependency-down row leaves the bell at the recovery, and it left no
    record (dogfood 2026-10-19, R1-D4). A closed gap stays for 24 hours after
    it closes. An open gap has the dependency-down row already.
    """
    try:
        async with request.app.state.db_sessionmaker() as db:
            gaps = await gaps_svc.closed_since(db, since=since)
    except Exception:
        _LOGGER.warning("notifications: the grid gaps could not be read", exc_info=True)
        return []
    out: list[NotificationOut] = []
    for gap in gaps[:_GRID_GAP_NOTIF_CAP]:
        ended = gap.ended_at
        if ended is None:
            continue
        out.append(
            NotificationOut(
                # The end is in the id: a sweep gap that grows reads as new.
                id=f"grid-gap:{gap.id}:{ended.strftime('%Y%m%d%H%M%S')}",
                tone="accent",
                title=f"{gaps_svc.describe(gap)} Counts over these hours are incomplete.",
                when=_ago(ended.isoformat()),
                href=None,
                at=_at(ended),
            )
        )
    return out


# Closed grid gaps shown at once. A flapping grid can close many short gaps in
# a day, and the default list holds 12 rows.
_GRID_GAP_NOTIF_CAP = 3
# Expired authorizations shown at once.
_AUTHORIZED_EXPIRY_NOTIF_CAP = 3


def authorized_expiry_title(label: str, runs: int) -> str:
    """The one bell row of an expired authorization."""
    matched = "1 investigation matched it" if runs == 1 else f"{runs} investigations matched it"
    return (
        f'The authorized activity "{label}" expired. {matched}. '
        "New investigations get normal handling."
    )


async def _authorized_expiry_notifications(
    request: Request, *, since: datetime
) -> list[NotificationOut]:
    """One row for each authorization that expired in the bell window.

    A run inside an authorized scope raises no row, so the expiry is the one
    moment the bell speaks about the authorization. The row states the total
    count of the runs that matched, and it is the prompt to record the
    activity again or to let it end. The first rows name one record each. One
    more row counts the rest, so no expiry is left out. A revoked
    authorization raises no row: the analyst ended it.
    """
    try:
        async with request.app.state.db_sessionmaker() as db:
            rows = await authorized_svc.recently_expired(db, since=since)
            counts = await authorized_svc.run_counts(db, [int(r.id) for r in rows])
    except Exception:
        _LOGGER.warning("notifications: the authorized activity could not be read", exc_info=True)
        return []

    def runs_of(row: Any) -> int:
        return counts.get(int(row.id), authorized_svc.RunCount()).total

    shown = rows[:_AUTHORIZED_EXPIRY_NOTIF_CAP]
    rest = rows[_AUTHORIZED_EXPIRY_NOTIF_CAP:]
    out = [
        NotificationOut(
            id=f"authorized-expired:{row.id}",
            tone="warn",
            title=authorized_expiry_title(row.label, runs_of(row)),
            when=_ago(row.expires_at.isoformat()),
            href=f"/investigations?authorization={row.id}&range=all",
            at=_at(row.expires_at),
        )
        for row in shown
    ]
    if rest:
        total = sum(runs_of(row) for row in rest)
        matched = (
            "1 investigation matched them" if total == 1 else f"{total} investigations matched them"
        )
        records = (
            "1 more authorized activity record"
            if len(rest) == 1
            else (f"{len(rest)} more authorized activity records")
        )
        out.append(
            NotificationOut(
                id=f"authorized-expired-more:{rest[0].id}:{len(rest)}",
                tone="warn",
                title=f"{records} expired. {matched}. New investigations get normal handling.",
                when=_ago(rest[0].expires_at.isoformat()),
                href=None,
                at=_at(rest[0].expires_at),
            )
        )
    return out


def _after_mark(raw: str | None) -> datetime | None:
    """The ``after`` moment as an aware UTC datetime, or None when not sent."""
    if raw is None or not raw.strip():
        return None
    try:
        mark = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        raise api_error(
            422,
            "bad_after",
            "Send 'after' as an ISO-8601 time, such as 2026-10-14T09:30:00Z. "
            "The console sends the time of its last Dismiss all.",
        ) from None
    # A time before 1970 or past the calendar in UTC overflowed when the
    # route made it UTC, and the bell answered 500 (review 2026-12-12, finding 7).
    if not time_in_range(mark):
        raise api_error(422, "bad_after", f"'after' is out of range. {TIME_HINT}")
    return mark if mark.tzinfo is not None else mark.replace(tzinfo=UTC)


def _cleared(row: NotificationOut, mark: datetime) -> bool:
    """Whether a Dismiss all at ``mark`` hides the row. The console's own rule."""
    if not row.dismissible or not row.at:
        return False
    return datetime.fromisoformat(row.at) <= mark


def _hunt_in_flight(
    h: hunts_svc.HuntNotifRow, names: dict[str, str] | None = None
) -> NotificationOut:
    """The bell line of a hunt that has not ended.

    ``names`` maps an address to its host name in the Hosts data.

    The line names the hunt: "Lead 19 hunt: 192.0.2.20", or "Hunt: <title>"
    for a hunt whose title does not say hunt. The chip beside it says
    "Running", so the line does not say it again. While the investigations of
    its findings run, a second sentence counts them: "Investigating 2 of 3
    findings." The bell read "Hunt running: Lead 19 hunt: 10.99.0.20" beside a
    Running chip (dogfood 2026-10-19, R1 STE 17).
    """
    from soc_ai.hunting.hunt_words import lead_entities  # noqa: PLC0415 - lazy
    from soc_ai.hunting.outcome import outcome_label  # noqa: PLC0415 - lazy

    title = routes_hunts.objective_headline(h.objective, names)
    subject = title if lead_entities(h.objective) is not None else f"Hunt: {title}"
    if h.status == hunts_svc.STATUS_INVESTIGATING:
        counts = FindingVerdicts(total=h.findings_total, investigated=h.findings_investigated)
        line = f"{subject.rstrip('.')}. {outcome_label('investigating', counts)}."
        outcome = "investigating"
    else:
        line = subject
        outcome = "running"
    return NotificationOut(
        id=f"hunt:{h.id}",
        tone=hunt_outcome_tone(outcome),
        title=line,
        when=_ago(h.created_at.isoformat()),
        href=f"/hunts/{h.id}",
        isSynthEval=bool(h.is_synth_eval),
        outcome=outcome,
        at=_at(h.created_at),
    )


# The hunt rows the bell reads. A cancel is the analyst's own act and needs no
# notice. An error and a restart do: the hunt could not run.
_HUNT_NOTIF_STATUSES: tuple[str, ...] = ("complete", "error", "interrupted")

# Two catalog runs one sweep recorded finish minutes apart. A gap this long
# starts a new sweep.
_SWEEP_GAP = timedelta(minutes=15)


def _is_catalog_run(h: hunts_svc.HuntNotifRow) -> bool:
    return h.kind == "triggered" or h.started_by == hunts_svc.CATALOG_ACTOR


def _one_line(text: str) -> str:
    """A reason sentence on one line, whole. The bell wraps a long line."""
    return " ".join(text.split())


def _hunt_needs_inputs(h: Any, verdicts: Any) -> bool:
    """Whether the bell reads the report of a hunt to state its outcome.

    A hunt with a new threat finding reads "Threat found" from the count. Any
    other hunt needs its findings, its narrative and its assessment. The
    count holds the findings that a campaign holds too, so the held ones do
    not count as new (:func:`_hunt_outcome_of` uses the same rule).
    """
    held = verdicts.held if verdicts is not None else 0
    return int(h.threat_findings_count or 0) - held <= 0


def _hunt_outcome_of(
    h: hunts_svc.HuntNotifRow,
    inputs: dict[str, hunts_svc.OutcomeInputs],
    verdicts: FindingVerdicts | None = None,
) -> tuple[str, str]:
    """(outcome, headline) of one bell row: the same words the hunt list prints.

    ``verdicts`` is what the investigations of the hunt's findings decided.
    A verdict outranks the hunt's own threat count.
    """
    from soc_ai.hunting import outcome as hunt_outcome  # noqa: PLC0415 - lazy

    if verdicts is not None and verdicts.decided and h.status == "complete":
        return hunt_outcome.public_outcome(h.status, [], None, verdicts), ""
    # A threat finding that a campaign holds is no new threat of the hunt.
    if int(h.threat_findings_count or 0) - (verdicts.held if verdicts is not None else 0) > 0:
        return "threat_found", ""
    read = inputs.get(h.id)
    findings: list[Any] = read.findings if read is not None else []
    narrative = read.narrative if read is not None else ""
    assessment = read.assessment if read is not None else None
    outcome = hunt_outcome.public_outcome(h.status, findings, narrative, verdicts, assessment)
    headline = (
        hunt_outcome.outcome_headline(outcome, h.status, findings, narrative, assessment) or ""
    )
    return outcome, headline


def _hunt_line(
    h: hunts_svc.HuntNotifRow,
    outcome: str,
    headline: str,
    verdicts: FindingVerdicts | None = None,
    names: dict[str, str] | None = None,
) -> str:
    """The title of one hunt in the bell.

    The hunt is named through the one title builder,
    :func:`routes_hunts.objective_headline`. The tone comes from
    :data:`soc_ai.notify.HUNT_OUTCOME_TONE`, so the bell and the webhook agree.
    A hunt whose findings an investigation confirmed reads "Hunt finished: 2
    confirmed · 1 needs more info · of 3 threat findings". A hunt that did not
    confirm a threat reads "Hunt finished: did not confirm a threat · 1
    finding needs more info".
    """
    title = routes_hunts.objective_headline(h.objective, names)
    if outcome in ("threats_confirmed", "not_confirmed"):
        from soc_ai.hunting.outcome import outcome_label  # noqa: PLC0415 - lazy

        words = outcome_label(outcome, verdicts)
        return f"Hunt finished: {words[:1].lower()}{words[1:]}. {title}"
    if outcome == "could_not_run":
        noun = "Analytic" if _is_catalog_run(h) else "Hunt"
        reason = f" {_one_line(headline)}" if headline else ""
        return f"{noun} could not run: {title.rstrip('.')}.{reason}"
    if outcome == "threat_found":
        # The notice names what it counts. It counted the threat findings and
        # called them "findings", so "3 findings" sat beside a hunt page that
        # read "4 findings". A row from before the threat count says findings.
        threats = h.threat_findings_count
        shown = threats if threats is not None else (h.findings_count or 0)
        noun = "threat finding" if threats is not None else "finding"
        return f"Hunt finished, {shown} {noun}{'' if shown == 1 else 's'}: {title}"
    # The outcome's own label (soc_ai.hunting.outcome.OUTCOME_LABEL), the word
    # the list and the hunt page print.
    from soc_ai.hunting.outcome import OUTCOME_LABEL  # noqa: PLC0415 - lazy

    word = OUTCOME_LABEL.get(outcome, OUTCOME_LABEL["no_threat"]).lower()
    return f"Hunt finished: {word}. {title}"


def _hunt_notifications(
    hunts: list[hunts_svc.HuntNotifRow],
    inputs: dict[str, hunts_svc.OutcomeInputs],
    verdicts: dict[str, FindingVerdicts] | None = None,
    names: dict[str, str] | None = None,
) -> list[NotificationOut]:
    """The bell lines for finished hunts, newest first.

    One outcome per hunt, from soc_ai.hunting.outcome, so the bell and the
    hunt list never disagree. The catalog runs of one sweep that share an
    outcome other than a threat fold into one line, at the place of the newest
    run: the bell listed eight lines that each said the same thing about eight
    analytics, and a threat or a lead fell off the twelve-line panel. A run
    with a threat keeps its own line.
    """
    decided = verdicts or {}
    rated = [(h, *_hunt_outcome_of(h, inputs, decided.get(h.id))) for h in hunts]
    # Cluster the foldable runs per outcome. The rows arrive newest first, so
    # a run joins the cluster of the newer run before it when the two finished
    # inside one sweep gap.
    cluster_of: dict[str, list[tuple[hunts_svc.HuntNotifRow, str, str]]] = {}
    open_cluster: dict[str, list[tuple[hunts_svc.HuntNotifRow, str, str]]] = {}
    from soc_ai.hunting.outcome import OPEN_THREAT_OUTCOMES  # noqa: PLC0415 - lazy

    for h, outcome, headline in rated:
        # A run that leaves a threat finding open keeps its own line: a
        # threat, a confirmed threat, or a finding that needs more info.
        if not _is_catalog_run(h) or outcome in OPEN_THREAT_OUTCOMES:
            continue
        current = open_cluster.get(outcome)
        if current is None or _stamp(current[-1][0]) - _stamp(h) > _SWEEP_GAP:
            current = []
            open_cluster[outcome] = current
        current.append((h, outcome, headline))
        cluster_of[h.id] = current

    out: list[NotificationOut] = []
    for h, outcome, headline in rated:
        members = cluster_of.get(h.id)
        if members is None or len(members) == 1:
            out.append(_hunt_notice(h, outcome, headline, decided.get(h.id), names))
        elif members[0][0].id == h.id:
            out.append(_folded_notice(members))
    return out


def _stamp(h: hunts_svc.HuntNotifRow) -> datetime:
    return h.finished_at or h.created_at


def _hunt_notice(
    h: hunts_svc.HuntNotifRow,
    outcome: str,
    headline: str,
    verdicts: FindingVerdicts | None = None,
    names: dict[str, str] | None = None,
) -> NotificationOut:
    return NotificationOut(
        id=f"hunt-done:{h.id}",
        tone=hunt_outcome_tone(outcome),
        title=_hunt_line(h, outcome, headline, verdicts, names),
        when=_ago(_stamp(h).isoformat()),
        href=f"/hunts/{h.id}",
        isSynthEval=bool(h.is_synth_eval),
        outcome=outcome,
        at=_at(_stamp(h)),
    )


def _folded_notice(group: list[tuple[hunts_svc.HuntNotifRow, str, str]]) -> NotificationOut:
    """One line for the catalog runs of one sweep that share an outcome."""
    from soc_ai.hunting.outcome import OUTCOME_LABEL  # noqa: PLC0415 - lazy

    newest, outcome, _headline = group[0]
    oldest = group[-1][0]
    n = len(group)
    if outcome == "could_not_run":
        reasons = {headline for _h, _o, headline in group}
        reason = (
            _one_line(next(iter(reasons)))
            if len(reasons) == 1 and "" not in reasons
            else ("Open the Hunts page to read why.")
        )
        title = f"{n} analytics could not run. {reason}"
    else:
        title = f"{n} catalog hunts finished: {OUTCOME_LABEL.get(outcome, outcome).lower()}"
    return NotificationOut(
        # Keyed on the first run of the sweep, so the line keeps its id while
        # the sweep adds runs, and a dismissal holds.
        id=f"hunt-sweep:{outcome}:{oldest.id}",
        tone=hunt_outcome_tone(outcome),
        title=title,
        when=_ago(_stamp(newest).isoformat()),
        at=_at(_stamp(newest)),
        href="/hunts?kind=triggered",
        isSynthEval=any(bool(h.is_synth_eval) for h, _o, _hl in group),
        outcome=outcome,
    )


# ── The needs-you count ────────────────────────────────────────────────────

# The window of the two investigation parts, in the console's range words. An
# item stays until a person decides, so the parts read every age. The window
# was 30 days, and a verdict that needed more info left Needs you on day 31
# with no decision made.
_NEEDS_YOU_VERDICT_WINDOW = "all"
# How long one grid read of the alert part serves every caller. The read is an
# aggregation, and every open tab polls this count from three surfaces.
_NEEDS_YOU_ALERT_TTL_S = 30.0
# The most true-positive runs the pending-action part reads.
_PENDING_ACTION_SCAN = 500
# The event kinds that decide whether a recommended action is still pending.
# A dismissal and its undo are events too (the action card stores them).
_ACTION_EVENT_KINDS = (
    "action_executed",
    "action_dismissed",
    "action_restored",
    "auto_ack",
    "auto_ack_skipped",
    "approval_request",
    "approval_required",
    # The acknowledge or the escalate of the card "No automatic action".
    action_rules.SETTLED_EVENT,
    # Mark as handled and its put back (owner decision 2026-11-23).
    *action_rules.HANDLED_KINDS,
)


class NeedsYouCountOut(BaseModel):
    """What waits on the analyst now: one total, and the five parts of it.

    The Dashboard tile, the sidebar badges and the bell read this one answer,
    so the three surfaces cannot state different numbers. The landing page
    said "queue clear" while 11 leads waited, because each surface counted its
    own part and the Dashboard counted none of the hunting work.

    A part is ``None`` when the server could not read it. ``unknown`` names
    those parts, and ``total`` is then the sum of the parts it could read, a
    floor. A failed read is never a zero.

    ``decisions`` and ``review`` split the count by one rule
    (:func:`routes_analytics.split_needs_you`). ``decisions`` is
    ``campaigns`` + ``investigations_waiting`` + ``leads_needing_decision`` +
    ``untriaged_groups`` + ``rules_waiting``: each decision once. An unread shadow hit is review
    work. The console states the decisions as the count, and the hits beside
    it in a neutral color. ``total`` is the sum of the two, kept for an older
    console. ``GET /needs-you/items`` lists the same decisions, and its
    ``total`` is ``decisions`` when every part was read.

    ``investigations_waiting`` counts the runs behind the two investigation
    details: the runs that need more info and the runs with a waiting action.
    It is the total of ``GET /investigations?needs_you=true`` over
    ``verdict_window``, the same query, so the Investigations badge and the
    Needs you view state one number. ``needs_more_info`` and
    ``pending_actions`` stay as detail and are no part of ``decisions``:
    ``pending_actions`` counts actions, and a run can hold two.

    ``campaigns`` counts the active campaigns with no decision, at any age.
    An investigation that a campaign holds is no item of its own: the analyst
    decides on the campaign (:func:`soc_ai.campaigns.service.held`). It
    counts in no other part.
    """

    leads_needing_decision: int | None = 0
    campaigns: int | None = 0
    unread_shadow_hits: int | None = 0
    untriaged_groups: int | None = 0
    needs_more_info: int | None = 0
    pending_actions: int | None = 0
    decisions: int = 0
    # The two parts of ``decisions`` (QU2). ``threat_decisions`` sums
    # ``campaigns``, ``investigations_waiting`` and ``leads_needing_decision``.
    # ``housekeeping_decisions`` sums ``untriaged_groups`` and
    # ``rules_waiting``. The two add up to ``decisions``.
    threat_decisions: int = 0
    housekeeping_decisions: int = 0
    # The housekeeping part under the name of the bulk plan (decision 41):
    # equal to ``housekeeping_decisions``. The console states the threat
    # decisions in the decision tone and the rules in a neutral badge.
    housekeeping: int = 0
    review: int | None = 0
    investigations_waiting: int | None = 0
    # Deprecated: decisions plus review. An older console reads it.
    total: int = 0
    unknown: list[str] = Field(default_factory=list)
    # The windows of the parts that have one, in the console's range words.
    alert_window: str = "7d"
    verdict_window: str = _NEEDS_YOU_VERDICT_WINDOW
    # True when the alert part is a floor: the grid capped the group list.
    alert_floor: bool = False
    # True when the grid left a part out of the read of the alert part, for
    # example a skipped cluster. The count is then a floor too. It stands apart
    # from ``alert_floor``, whose text names the group limit (AL-34).
    alert_incomplete: bool = False
    # True when more true positives can wait than soc-ai read, so
    # ``investigations_waiting`` and ``decisions`` are floors.
    investigations_floor: bool = False
    # The rules with one or more open false positives, each one decision
    # (round 3, RS3): soc-ai holds the acknowledge, and the analyst decides
    # once on the rule (soc_ai.api.webui.routes_rule_decisions).
    rules_waiting: int | None = 0


async def _cached_untriaged_groups(request: Request) -> ny_facts.UntriagedGroups:
    """The alert part, read from the grid at most once per TTL.

    A press during the read makes the count old, so the count is then not kept
    (:func:`soc_ai.webui.bulk_verbs.press_number`).
    """
    from soc_ai.api.webui import routes_alerts  # noqa: PLC0415 - lazy
    from soc_ai.webui.bulk_verbs import press_number  # noqa: PLC0415 - lazy

    state = request.app.state
    cached = getattr(state, "_needs_you_alert_cache", None)
    now = time.monotonic()
    if cached is not None and now - cached[0] < _NEEDS_YOU_ALERT_TTL_S:
        kept: ny_facts.UntriagedGroups = cached[1]
        return kept
    press = press_number(state)
    groups = await routes_alerts.untriaged_group_count(request)
    if press_number(state) == press:
        state._needs_you_alert_cache = (now, groups)
    return groups


# The last windows of the alert groups item, by their bounds to the minute.
_NEEDS_YOU_ALERT_WINDOWS_KEPT = 8


async def _window_untriaged_groups(
    request: Request, start: datetime, end: datetime
) -> ny_facts.UntriagedGroups:
    """The alert groups with no verdict in one capped page window, read at most once per TTL.

    A page that polls sends a preset window again with a later ``since``, so
    the key rounds the bounds to the minute. The cache keeps the last few
    windows only. It keeps no count from before a press, as
    :func:`_cached_untriaged_groups`.
    """
    from soc_ai.api.webui import routes_alerts  # noqa: PLC0415 - lazy
    from soc_ai.webui.bulk_verbs import press_number  # noqa: PLC0415 - lazy

    state = request.app.state
    cache: dict[tuple[str, str], tuple[float, ny_facts.UntriagedGroups]] | None = getattr(
        state, "_needs_you_alert_window_cache", None
    )
    if cache is None:
        cache = {}
        state._needs_you_alert_window_cache = cache
    key = (start.strftime("%Y-%m-%dT%H:%M"), end.strftime("%Y-%m-%dT%H:%M"))
    now = time.monotonic()
    hit = cache.get(key)
    if hit is not None and now - hit[0] < _NEEDS_YOU_ALERT_TTL_S:
        return hit[1]
    press = press_number(state)
    groups = await routes_alerts.untriaged_group_count(request, since=start, until=end)
    if press_number(state) != press:
        return groups
    cache[key] = (now, groups)
    while len(cache) > _NEEDS_YOU_ALERT_WINDOWS_KEPT:
        cache.pop(next(iter(cache)))
    return groups


async def _pending_action_count(request: Request, *, since: datetime | None) -> int:
    """Recommended actions that wait for a person, on the standing true positives.

    The rule is :func:`pending_action_runs`. This sums its counts.
    """
    async with request.app.state.db_sessionmaker() as db:
        by_run = await request_pending_action_runs(request, db, since=since)
    return sum(by_run.values())


async def request_pending_action_runs(
    request: Request,
    db: Any,
    *,
    since: datetime | None,
    until: datetime | None = None,
    clock: str = inv_svc.CLOCK_EVENT,
) -> dict[str, int]:
    """:func:`pending_action_runs`, read once per request for one window.

    The runs of :func:`request_needs_you_runs` that hold a waiting action.
    """
    found = await request_needs_you_runs(request, db, since=since, until=until, clock=clock)
    return {run_id: count for run_id, count in found.items() if count > 0}


async def request_needs_you_runs(
    request: Request,
    db: Any,
    *,
    since: datetime | None,
    until: datetime | None = None,
    clock: str = inv_svc.CLOCK_EVENT,
    archived: ArchivedMode = "exclude",
) -> dict[str, int]:
    """:func:`needs_you_runs`, read once per request for one window.

    ``GET /needs-you`` reads the scan for ``pending_actions`` and again
    through the Needs you query of the Investigations list. The scan reads
    every true positive run of the window and its events, so the second
    read doubled the cost of a route that each tab polls. The result stays
    on the request, keyed by the window. A failed scan stores nothing.
    """
    memo: dict[tuple[datetime | None, datetime | None, str, str], dict[str, int]] | None = getattr(
        request.state, "needs_you_runs", None
    )
    if memo is None:
        memo = {}
        request.state.needs_you_runs = memo
    key = (since, until, clock, archived)
    if key not in memo:
        memo[key] = await needs_you_runs(
            db, since=since, until=until, state=request.app.state, clock=clock, archived=archived
        )
    return memo[key]


async def needs_you_scan_cut(db: Any, *, archived: ArchivedMode = "exclude") -> bool:
    """Whether the scan of :func:`needs_you_runs` left a true positive out.

    Each count of the investigations that wait is then a floor. With 1000 true
    positives that wait the list stated a total of 500, the cap of the scan.
    """
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    beyond = (
        select(Investigation.id)
        .where(*_needs_you_sql(archived))
        .offset(_PENDING_ACTION_SCAN)
        .limit(1)
    )
    return await db.scalar(beyond) is not None


async def _scan_cut_now(state: Any) -> bool:
    """:func:`needs_you_scan_cut` in a session of its own."""
    async with state.db_sessionmaker() as db:
        return await needs_you_scan_cut(db)


async def pending_action_runs(
    db: Any,
    *,
    since: datetime | None,
    until: datetime | None = None,
    state: Any = None,
    clock: str = inv_svc.CLOCK_EVENT,
) -> dict[str, int]:
    """The runs with a pending recommended action, and the count of each one.

    The rule is the action card's own (:func:`_timeline._build_actions`): an
    action is pending when no execution receipt and no auto-ack carried it out,
    and no analyst dismissed it.
    Only the alert's primary run counts, because a later run replaced the
    others. Only a true positive counts. A false positive recommends an
    acknowledgement, and that housekeeping would drown the count. A
    needs-more-info verdict recommends nothing. A run from the old approval gate
    offers nothing to execute, so it counts nothing. A backtest replay counts
    nothing. The console offers no Execute button on a replay, and the range
    count read 28 for 16 actions that could run (dogfood 2026-10-19, R1-D1).

    An action that the console cannot execute counts nothing. The rule is
    :func:`~soc_ai.api.webui.action_rules.action_block`, the rule of the action
    card and of the execute route. On the range, 8 of the 9 counted actions
    were on promoted findings, and no person could execute one of them
    (dogfood 2026-10-20). A blocked action stays on the run page, with its
    reason and its next step.

    ``since`` and ``until`` bound the time of ``clock`` (naive UTC,
    inclusive), the window of the Investigations list: ``event_at`` by
    default, ``created_at`` for ``investigated``. The needs-you count passes
    no window: an action waits until a person decides, whatever the age of
    its event. The scan takes the newest investigations first, so a new
    verdict on an old event is never the one that the cap leaves out.

    The card also reads the live acknowledged flag of the alert from the grid.
    This rule does not, because one grid read per run is too much for a poll.
    An alert that Security Onion acknowledged outside soc-ai can still count.

    ``state`` is the app state. The anchor rule asks the grid through it
    whether the anchor of a promotion is a Security Onion alert, with one
    search for every anchor of the scan, and the answers stay in a cache
    (:mod:`soc_ai.webui.anchor_check`). Without ``state`` an anchored alert
    counts nothing.

    A run that a campaign holds counts nothing: the campaign is the item
    (:func:`soc_ai.campaigns.service.held`). The action rule says the same
    (:func:`action_rules.action_waits`), so the card and the count agree.

    This is :func:`needs_you_runs` with the runs that hold a waiting action.
    """
    found = await needs_you_runs(db, since=since, until=until, state=state, clock=clock)
    return {run_id: count for run_id, count in found.items() if count > 0}


async def needs_you_runs(
    db: Any,
    *,
    since: datetime | None,
    until: datetime | None = None,
    state: Any = None,
    clock: str = inv_svc.CLOCK_EVENT,
    archived: ArchivedMode = "exclude",
) -> dict[str, int]:
    """The true positives that wait and that no campaign holds, each with its waiting actions.

    Round "decide once" part 2 (OW2). The one rule is
    :func:`soc_ai.campaigns.threat_parts.part_of`: a standing true positive
    is ``decided``, ``authorized``, ``handled`` or ``waits``. Needs you holds
    each run that ``waits`` and that no campaign holds. The value is the count
    of its recommended actions that wait for a person, and 0 for a run with
    none: soc-ai recommends no action that the console can execute, and the
    true positive waits for a decision. Production on 2026-11-17 held two such
    true positives, and no queue asked the analyst about them.

    The SQL keeps the run half of the rule (:func:`action_rules.run_requests`
    and :func:`soc_ai.store.investigations.standing_true_positives`) and
    leaves out a run that a campaign holds, before the scan cap. A run that
    the analyst handled stays in the SQL: its record decides in Python. Python then
    takes out a run that a follow-up answered and reads the part of each
    run. ``since``, ``until``, ``clock`` and ``state`` are as in
    :func:`pending_action_runs`. ``archived`` ``only`` reads the archived
    true positives that would wait, for the Archived view of Needs you.
    """
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    conds = _needs_you_sql(archived)
    window = (
        Investigation.created_at if clock == inv_svc.CLOCK_INVESTIGATED else Investigation.event_at
    )
    if since is not None:
        conds.append(window >= since)
    if until is not None:
        conds.append(window <= until)
    scanned = (await db.scalars(_needs_you_scan(conds))).all()
    waiting = await waiting_of(db, scanned, state=state)
    return {run_id: len(actions) for run_id, actions in waiting.items()}


def _needs_you_scan(conds: Sequence[Any]) -> Any:
    """The scan of :func:`needs_you_runs`: the newest runs of ``conds``, at most the cap.

    :func:`dismiss_leaves` reads the same scan, so the confirm of a Dismiss
    states no leave for a run that the cap keeps out of Needs you (Y3).
    """
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    return (
        select(Investigation)
        .where(*conds)
        .order_by(Investigation.created_at.desc())
        .limit(_PENDING_ACTION_SCAN)
    )


def _needs_you_sql(archived: ArchivedMode = "exclude") -> list[Any]:
    """The SQL half of the rule of :func:`needs_you_runs`: the runs that Needs you can hold.

    ``archived`` ``only`` swaps the archive clause for its negation: the
    archived runs that would wait.
    """
    from soc_ai.store.archive import archived_cond  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    archive = archived_cond(Investigation, archived)
    return [
        # The run half of the rule, in SQL (:func:`action_rules.run_requests`).
        inv_svc.ended_with_verdict_sql(),
        Investigation.verdict == action_rules.WAITING_VERDICT,
        Investigation.is_fallback.isnot(True),
        Investigation.is_synth_eval.isnot(True),
        inv_svc.not_backtest(),
        not_(inv_svc.superseded_sql()),
        # A run that a campaign holds waits on the campaign. Left out before
        # the scan cap, so the held runs cannot fill the cap.
        not_(campaign_svc.held_sql()),
        # An archived run waits on nobody (migration 0080). Left out before
        # the scan cap too, so the archived runs cannot fill the cap.
        *([archive] if archive is not None else []),
    ]


async def waiting_of(db: Any, runs: Sequence[Any], *, state: Any = None) -> dict[str, list[Any]]:
    """The runs that wait on the analyst, each with its waiting actions.

    The Python half of the rule of :func:`needs_you_runs`, for the true
    positives that the caller picked: a run that a follow-up answered waits
    on nothing, and the part of each other run decides
    (:mod:`soc_ai.campaigns.threat_parts`). A run that waits with no waiting
    action holds an empty list. The campaign page reads it for the
    investigations beyond the authorization and for the finding behind the
    answer of a hunt, so the page and Needs you state one fact.
    """
    waits, reads = await _waiting_reads(db, runs, state=state)
    return {inv.id: reads.waiting.get(inv.id, []) for inv in waits}


async def beyond_waiting(
    db: Any, links: Mapping[str, campaign_svc.CampaignLink], *, state: Any
) -> frozenset[str]:
    """The investigations of ``links`` beyond an authorization that wait on the analyst.

    The rule is that of the campaign page (``routes_campaigns._beyond_waits``),
    so the chip of a row and that page state one fact. With no investigation
    beyond an authorization it reads nothing.
    """
    ids = sorted(run_id for run_id, link in links.items() if link.beyond and not link.differs)
    if not ids:
        return frozenset()
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - as the reads above

    runs = (await db.scalars(select(Investigation).where(Investigation.id.in_(ids)))).all()
    standing = [inv for inv in runs if action_rules.run_requests(inv)]
    return frozenset(await waiting_of(db, standing, state=state)) if standing else frozenset()


async def waiting_after(
    db: Any,
    runs: Sequence[Any],
    *,
    state: Any,
    analyst: Mapping[str, inv_svc.AnalystVerdict],
) -> dict[str, list[Any]]:
    """:func:`waiting_of` for a state after a chat apply. Only the verdict card reads it.

    ``runs`` holds copies of rows in the state after the apply, outside the
    session. ``analyst`` maps an alert id to the analyst verdict that the
    apply writes, over the one of the store: the apply writes the newest
    analyst verdict of the alert (:func:`soc_ai.api.webui._verdict_card._waits_after`).
    The functions of the real queue read take no such argument, so the
    what-if of the card never reaches the queue.
    """
    waits, reads = await _waiting_reads(db, runs, state=state, analyst=analyst)
    return {inv.id: reads.waiting.get(inv.id, []) for inv in waits}


async def _waiting_reads(
    db: Any,
    runs: Sequence[Any],
    *,
    state: Any = None,
    rows: bool = True,
    handled_marks: bool = True,
    analyst: Mapping[str, inv_svc.AnalystVerdict] | None = None,
    replaced: bool = False,
) -> tuple[list[Any], ActionReads]:
    """The runs of ``runs`` that wait on the analyst, and the action records of that read.

    One pass for all the runs: the follow-ups, the action records
    (:func:`action_reads`) and the parts (:mod:`soc_ai.campaigns.threat_parts`).
    :func:`waiting_of` and :func:`dismiss_leaves` read it, so the queue and
    the confirm of a Dismiss state one fact. ``rows``, ``handled_marks``,
    ``analyst`` and ``replaced`` are as in :func:`_action_reads`.
    """
    from soc_ai.campaigns import threat_parts  # noqa: PLC0415 - cycle

    answered = await inv_svc.answered_ids(db, runs)
    kept = [inv for inv in runs if inv.id not in answered]
    # The queue reads action_reads itself, and only the what-if of a verdict
    # card reads the private twin (tests/test_dismiss_leaves.py patches it).
    reads = (
        await action_reads(db, kept, state=state, rows=rows, handled_marks=handled_marks)
        if analyst is None and not replaced
        else await _action_reads(
            db,
            kept,
            demo=False,
            state=state,
            held=True,
            rows=rows,
            handled_marks=handled_marks,
            analyst=analyst,
            replaced=replaced,
        )
    )
    parts = await threat_parts.standing_parts(db, kept, state=state, handled=reads.handled)
    waits = [inv for inv in kept if parts.parts.get(inv.id) == threat_parts.PART_WAITS]
    return waits, reads


def dismiss_decides(decision: RunDecision, indexes: Collection[int]) -> bool:
    """Whether the analyst decided on the run once the actions at ``indexes`` are dismissed.

    A what-if on the facts of one read (:class:`RunDecision`). It reads no
    store and writes nothing. The rule is the rule of the read
    (:func:`action_rules.analyst_decided`), on a copy of the actions: the
    real queue read never sees an action that this function takes as
    dismissed.

    A stored dismissal names its action by identity: tool name, arguments
    and rationale (:func:`_timeline._action_identity`). So one Dismiss closes
    each open action of that identity (:func:`_timeline._build_actions`),
    and this reads the same. A report held one Escalate twice, the answer
    for each was "stays", and one Dismiss closed both (X14).
    """
    from soc_ai.api.webui._timeline import _action_identity  # noqa: PLC0415 - lazy

    named = {_action_identity(rec) for index, _action, rec in decision.actions if index in indexes}
    pairs = [
        (
            action.model_copy(update={"dismissed": True})
            if not action.applied and _action_identity(rec) in named
            else action,
            str(rec.get("tool_name") or ""),
        )
        for _index, action, rec in decision.actions
    ]
    return action_rules.analyst_decided(
        decision.run, pairs, decision.facts, settled=decision.settled
    )


async def dismiss_leaves(
    db: Any, asked: Mapping[str, Collection[int]], *, state: Any = None
) -> set[str]:
    """The runs that a Dismiss of the named actions takes out of Needs you.

    ``asked`` maps a run id to the report positions of the actions that one
    press dismisses. The rule of the queue decides, in one pass for all the
    runs and all their actions: Needs you can hold the run
    (:func:`_needs_you_sql`), the run waits now (:func:`_waiting_reads`),
    and with the named actions dismissed the analyst decided on it
    (:func:`dismiss_decides`). Of the parts of
    :func:`soc_ai.campaigns.threat_parts.part_of` only ``handled`` reads the
    actions, so a run that waits and is then decided leaves. The range walk
    of 2026-11-22 dismissed the action of a true positive, and the
    investigation left Needs you with no word on the confirm (w4).

    The confirm asks at the moment of the press. A flag on the loaded page
    was stale after the first press on that page (lab round 2026-11-22, X3).

    The read asks about each open action, a write that the console cannot
    execute included. The card offers Dismiss on such a write, and the rule
    counts its dismissal as a decision: the Dismiss of the one blocked
    Escalate of a promoted lead took the lead out of Needs you with no word
    (X4). The SQL half keeps out a run that a campaign holds. The Python
    half alone reads such a run as one that waits.

    The SQL half is the scan of the queue with its cap
    (:func:`_needs_you_scan`): a handled true positive stays in the scan, so
    newer ones can push an older run out of Needs you (Y3).
    """
    from soc_ai.campaigns.facts import chunked  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    scan = _needs_you_scan(_needs_you_sql()).with_only_columns(Investigation.id)
    runs: list[Any] = []
    for ids in chunked(sorted(asked)):
        found = await db.scalars(
            select(Investigation).where(Investigation.id.in_(scan), Investigation.id.in_(ids))
        )
        runs.extend(found.all())
    # The scope reads no list row (Y2).
    waits, reads = await _waiting_reads(db, runs, state=state, rows=False)
    return {
        inv.id
        for inv in waits
        if (decision := reads.undecided.get(inv.id)) is not None
        and dismiss_decides(decision, asked[inv.id])
    }


async def blocked_dismissals(
    db: Any, runs: Sequence[Any], *, state: Any = None
) -> dict[str, list[int]]:
    """The report positions of the open writes whose Dismiss takes each run out of Needs you.

    Only a run that waits with no waiting action and whose row step is a
    Dismiss counts (:func:`needs_you_facts.no_action_action`): a rule of a
    fact that can change blocks each of its writes. The positions are the
    open writes of its report, and their Dismiss must decide the run
    (:func:`dismiss_decides`). A run that names "Mark as handled" gets no
    entry. The bulk Dismiss and its clear read this, so the bar does the step
    that the row names. The bar skipped such a run with "The investigation
    does not wait in Needs you." (range 2026-12-21, R2C-02).
    """
    from soc_ai.tools.write_exec import WRITE_TOOLS  # noqa: PLC0415 - lazy

    kept = [
        inv
        for inv in runs
        if inv.verdict == action_rules.WAITING_VERDICT and not action_rules.no_write_step(inv)
    ]
    if not kept:
        return {}
    waits, reads = await _waiting_reads(db, kept, state=state)
    out: dict[str, list[int]] = {}
    for inv in waits:
        decision = reads.undecided.get(inv.id)
        if reads.waiting.get(inv.id) or decision is None:
            continue
        indexes = [
            index
            for index, action, rec in decision.actions
            if not action.applied
            and not action.dismissed
            and str(rec.get("tool_name") or "") in WRITE_TOOLS
        ]
        if indexes and dismiss_decides(decision, indexes):
            out[inv.id] = indexes
    return out


async def handled_controls(db: Any, inv: Any, *, state: Any = None) -> tuple[bool, bool]:
    """Whether the page offers "Mark as handled", and whether it offers the put back.

    One rule for the controls of the page and for the two routes (owner
    decision 2026-11-23). Both apply only to a run with no step that the
    console can write (:func:`action_rules.mark_handled_applies`) that the
    scan of the queue can hold (:func:`_needs_you_scan`, the scan of
    :func:`dismiss_leaves`), and that waits when no mark counts
    (:func:`_waiting_reads` with ``handled_marks`` false). Then a mark that
    stands gives the put back, and no mark gives the mark.

    A run that a resolution, an acknowledge of the card "No automatic
    action", a campaign decision or a follow-up takes out of Needs you does
    not wait with the mark gone. The put back would not bring it back, so
    the console does not offer it.
    """
    from soc_ai.store.models import Investigation, InvestigationEvent  # noqa: PLC0415 - lazy

    if not action_rules.mark_handled_applies(inv):
        return False, False
    scan = _needs_you_scan(_needs_you_sql()).with_only_columns(Investigation.id)
    found = await db.scalar(
        select(Investigation.id).where(Investigation.id.in_(scan), Investigation.id == inv.id)
    )
    if found is None:
        return False, False
    waits, _reads = await _waiting_reads(db, [inv], state=state, rows=False, handled_marks=False)
    if not waits:
        return False, False
    records = (
        await db.scalars(
            select(InvestigationEvent).where(
                InvestigationEvent.investigation_id == inv.id,
                InvestigationEvent.kind.in_(action_rules.HANDLED_KINDS),
            )
        )
    ).all()
    stands = action_rules.handled_mark_stands(records)
    return not stands, stands


async def waits_no_action_step(db: Any, inv: Any, *, state: Any = None) -> str | None:
    """The step of Needs you for a run that waits with no waiting action, or None.

    The rule of the row of Needs you (:func:`_investigation_items`): the scan
    of the queue holds the run, the run waits (:func:`_waiting_reads`), and
    no recommended action of it waits. The value is the label of the row
    step (:func:`needs_you_facts.no_action_action`). A run that offers "Mark
    as handled" gives None, because :func:`handled_controls` states that
    wait. The page of a true positive whose each write a rule of a fact that
    can change blocks read "Nothing waits on you." over Needs you, which
    listed the run with "Dismiss the recommended action" (range 2026-12-21,
    R2C-02).
    """
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    if inv.verdict != action_rules.WAITING_VERDICT or action_rules.mark_handled_applies(inv):
        return None
    scan = _needs_you_scan(_needs_you_sql()).with_only_columns(Investigation.id)
    found = await db.scalar(
        select(Investigation.id).where(Investigation.id.in_(scan), Investigation.id == inv.id)
    )
    if found is None:
        return None
    # ``rows`` stays true: the read fills ``waiting`` only with the list rows.
    waits, reads = await _waiting_reads(db, [inv], state=state)
    if not waits or reads.waiting.get(inv.id):
        return None
    return ny_facts.no_action_action(inv).label


# The most actions that one read of the Dismiss scope names. The bulk Dismiss
# of the console asks in parts of this size.
DISMISS_SCOPE_MAX = 100


class DismissScopeOut(BaseModel):
    """What a Dismiss of the named recommended actions does to Needs you."""

    # The ids of the investigations that then leave Needs you.
    leaves: list[str] = []


def _dismiss_scope_asked(actions: Sequence[str]) -> dict[str, set[int]]:
    """The ``action`` values of the scope route as the positions of each investigation."""
    if len(actions) > DISMISS_SCOPE_MAX:
        raise api_error(
            422,
            "too_many_actions",
            f"One request names at most {DISMISS_SCOPE_MAX} actions. Send the others in a "
            "second request.",
        )
    asked: dict[str, set[int]] = {}
    for raw in actions:
        inv_id, sep, index = raw.rpartition(":")
        position = store_int_from_text(index)
        if not sep or not inv_id or position is None:
            raise api_error(
                422,
                "bad_action",
                "Send each action as the investigation id, a colon and the position of the "
                "action, such as INV-1:0.",
            )
        asked.setdefault(inv_id, set()).add(position)
    return asked


@router.get("/needs-you/dismiss-scope", response_model=DismissScopeOut)
async def dismiss_scope(
    request: Request, action: list[str] = Query(default_factory=list)
) -> DismissScopeOut:
    """What one Dismiss press does to Needs you, read before the press.

    ``action`` names each recommended action that the press dismisses, as
    ``<investigation id>:<position>``. One press of the action card or of a
    list row names one action. The bulk Dismiss names each action of its
    selection. ``leaves`` holds the investigations that the press takes out
    of Needs you (:func:`dismiss_leaves`). An investigation that is not in
    Needs you, and an id that the store does not hold, are not in ``leaves``.

    The read writes nothing, and one pass over the store serves every named
    action. The confirm of the Dismiss reads it when it opens, so the
    sentence "The investigation leaves Needs you." is true at the
    moment of the press (lab round 2026-11-22, EX3a, X3).
    """
    asked = _dismiss_scope_asked(action)
    if not asked:
        return DismissScopeOut()
    state = request.app.state
    async with state.db_sessionmaker() as db:
        leaves = await dismiss_leaves(db, asked, state=state)
    return DismissScopeOut(leaves=sorted(leaves))


async def pending_actions_by_run(
    db: Any, runs: Sequence[Any], *, state: Any = None, held: bool = True
) -> dict[str, int]:
    """The pending recommended actions of each run, keyed by run id.

    The caller picks the runs. This applies the rest of the needs-you rule
    (:func:`pending_action_runs`) through :func:`waiting_actions_by_run`, so
    the count and the list rows cannot disagree. The hunt page reads it for
    the investigation of each finding. ``held`` False reads the runs as if
    no campaign held them: the draft of a campaign authorization counts the
    actions that wait on the campaign.
    """
    by_run = await _waiting_actions(db, runs, demo=False, state=state, held=held)
    return {run_id: len(actions) for run_id, actions in by_run.items()}


async def waiting_actions_by_run(
    db: Any, runs: Sequence[Any], *, demo: bool = False, state: Any = None
) -> dict[str, list[Any]]:
    """The recommended actions of each run that wait for a person, for a list row.

    The caller picks the runs. The rule is the action card's own: an action
    waits when no receipt and no auto-ack carried it out, no analyst
    dismissed it, and the console can execute it
    (:func:`~soc_ai.api.webui.action_rules.action_block`). A run that offers
    nothing is left out: a run with no recommended action, a run from the old
    approval gate, a backtest replay, and a run a newer run replaced. The
    supersede rule is the detail page's
    (:func:`routes_investigations.superseding_run_ids`). The list filter also
    drops a superseded run in SQL, but a caller that picks its own runs has no
    such filter.

    ``demo`` is the one rule that does not decide the count. The read-only
    demo plays back a deployment, and its count is the count of that
    deployment. In the demo each row action carries ``executable`` False and
    the demo note as ``reason``. Dismiss writes nothing to Security Onion, and
    the row offers it for every waiting action, like the card.
    """
    return await _waiting_actions(db, runs, demo=demo, state=state)


def _target_type(run: Any, tool_name: str) -> str:
    """What the action acts on: "case", "lead", "finding" or "alert"."""
    if tool_name == "add_case_comment":
        return "case"
    return action_rules.promoted_kind(run) or "alert"


def _campaign_case_id(link: Any, cases: Mapping[int, Any]) -> str | None:
    """The case id of the campaign of ``link`` among ``cases``, or None."""
    record = cases.get(link.id) if link is not None else None
    return str(record.case_id) if record is not None else None


@dataclasses.dataclass(frozen=True)
class RunDecision:
    """The facts that decide whether the analyst decided on one run.

    The arguments of :func:`action_rules.analyst_decided` as one read gave
    them (:func:`action_reads`). ``actions`` holds each recommended action
    with its report position and its report record.
    """

    run: Any
    actions: Sequence[tuple[int, Any, dict[str, Any]]]
    facts: action_rules.ActionFacts
    settled: bool


@dataclasses.dataclass(frozen=True)
class ActionReads:
    """What one read of the action records gives for a set of runs.

    ``waiting`` holds the recommended actions of each run that wait for a
    person, as a list row carries them. A run with none has no entry.
    ``handled`` holds the ids of the runs on which the analyst decided
    (:func:`action_rules.analyst_decided`): the part ``handled`` of
    :mod:`soc_ai.campaigns.threat_parts`.
    """

    waiting: dict[str, list[Any]]
    handled: set[str]
    # The facts of each run with a recommended action that the analyst did
    # not decide on. A what-if reads them (:func:`dismiss_decides`).
    undecided: dict[str, RunDecision] = dataclasses.field(default_factory=dict)


async def _waiting_actions(
    db: Any, runs: Sequence[Any], *, demo: bool, state: Any = None, held: bool = True
) -> dict[str, list[Any]]:
    """The waiting actions of each run, under the one action rule (:func:`action_reads`)."""
    return (await action_reads(db, runs, demo=demo, state=state, held=held)).waiting


async def action_reads(
    db: Any,
    runs: Sequence[Any],
    *,
    demo: bool = False,
    state: Any = None,
    held: bool = True,
    rows: bool = True,
    handled_marks: bool = True,
) -> ActionReads:
    """The waiting actions of each run and the runs that the analyst decided on.

    The first pass keeps the actions no receipt, auto-ack or dismissal
    closed. The rule then needs the analyst verdicts and the promoted
    anchors, two store reads, only for the runs with such an action. The
    anchors then cost one grid search through ``state``, and none when the
    cache holds them. Without ``state`` an anchor reads as unknown.

    The decision of each run (:func:`action_rules.analyst_decided`) reads
    its actions, its analyst resolution, the record of the card "No
    automatic action" (:data:`action_rules.SETTLED_EVENT`), a mark of
    "Mark as handled" that stands (:func:`action_rules.handled_mark_stands`)
    while the run has no step that the console can write
    (:func:`action_rules.no_write_step`), and the escalation ledger
    (``alert_escalations``) for its alert. With
    ``handled_marks`` false the read counts no mark: the controls of the
    mark ask whether the run waits without it (:func:`handled_controls`).

    With ``rows`` false the read builds no list row, and ``waiting`` is
    empty. The row of a finding escalate reads the one-case record of the
    finding (``finding_case_blocked``, two reads for each action). The
    Dismiss scope reads only ``handled`` and ``undecided``, so it skips that
    read (lab round, Y2).
    """
    return await _action_reads(
        db,
        runs,
        demo=demo,
        state=state,
        held=held,
        rows=rows,
        handled_marks=handled_marks,
        analyst=None,
    )


async def _action_reads(  # noqa: PLR0915 - one pass over the runs and their records
    db: Any,
    runs: Sequence[Any],
    *,
    demo: bool,
    state: Any,
    held: bool,
    rows: bool,
    handled_marks: bool,
    analyst: Mapping[str, inv_svc.AnalystVerdict] | None,
    replaced: bool = False,
) -> ActionReads:
    """:func:`action_reads`, with the what-if of a chat verdict card.

    ``analyst`` maps an alert id to an analyst verdict that stands over the
    one of the store. Only :func:`waiting_after` passes one: the warning of
    a verdict card reads the state after its apply, and the apply writes the
    newest analyst verdict of the alert.

    ``replaced`` reads the actions of a run that a newer run replaced, as
    they stood before it. Only :func:`_waited_before` passes it: such a run
    offers no action, so its decision was not known.
    """
    from soc_ai.api.webui._timeline import (  # noqa: PLC0415 - lazy
        _ACTION_TAG,
        ACTION_LABEL,
        WaitingActionOut,
        _build_actions,
    )
    from soc_ai.api.webui.routes_actions import (  # noqa: PLC0415 - cycle
        _observed_case_id,
        finding_case_blocked,
    )
    from soc_ai.api.webui.routes_investigations import (  # noqa: PLC0415 - cycle
        superseding_run_ids,
    )
    from soc_ai.campaigns.facts import chunked  # noqa: PLC0415 - lazy
    from soc_ai.secret_scrub import scrub_secrets  # noqa: PLC0415 - lazy
    from soc_ai.store import escalations as esc_svc  # noqa: PLC0415 - lazy
    from soc_ai.store.models import InvestigationEvent  # noqa: PLC0415 - lazy

    if not runs:
        return ActionReads(waiting={}, handled=set())
    by_run: dict[str, list[Any]] = {}
    for ids in chunked(sorted({str(run.id) for run in runs})):
        events = (
            await db.scalars(
                select(InvestigationEvent)
                .where(
                    InvestigationEvent.investigation_id.in_(ids),
                    InvestigationEvent.kind.in_(_ACTION_EVENT_KINDS),
                )
                .order_by(InvestigationEvent.sequence, InvestigationEvent.id)
            )
        ).all()
        for event in events:
            by_run.setdefault(event.investigation_id, []).append(event)
    with_actions = [
        run
        for run in runs
        if isinstance(run.report, dict) and run.report.get("recommended_actions")
    ]
    # A newer run replaced the run: its page locks every action, so the row
    # offers none.
    newer = await superseding_run_ids(db, with_actions) if with_actions and not replaced else {}
    # Each recommended action with its tool name. A run from the old approval
    # gate offers nothing to execute, and a replaced run offers nothing.
    built: dict[str, list[tuple[int, Any, dict[str, Any]]]] = {}
    for run in with_actions:
        run_events = by_run.get(run.id, [])
        if run.id in newer:
            continue
        if any(e.kind in ("approval_request", "approval_required") for e in run_events):
            continue
        report = run.report if isinstance(run.report, dict) else {}
        recs = report.get("recommended_actions") or []
        actions = _build_actions(run_events, report, replay=inv_svc.is_backtest(run))
        built[run.id] = [
            (index, action, rec if isinstance(rec, dict) else {})
            for index, (action, rec) in enumerate(zip(actions, recs, strict=False))
        ]
    open_actions = {
        run_id: still
        for run_id, pairs in built.items()
        if (still := [p for p in pairs if not p[1].applied and not p[1].dismissed])
    }
    candidates = [run for run in with_actions if run.id in open_actions]
    standing_of = await inv_svc.analyst_verdicts_for_alerts(
        db,
        [r.alert_es_id for r in candidates if r.alert_es_id and not inv_svc.is_hunt_subject(r)],
    )
    standing_of.update(analyst or {})
    anchors = await inv_svc.hunt_anchor_kinds(
        db, [r.alert_es_id for r in candidates if not inv_svc.is_promoted(r)]
    )
    anchor_states = (
        await anchor_check.alert_status(state, list(anchors)) if anchors and state else {}
    )
    # A run inside an authorized scope requests nothing. A revoke ends that.
    marks = await authorized_svc.marks_for(
        db, [getattr(r, "authorization_id", None) for r in candidates]
    )
    # A run that a campaign holds waits on the campaign.
    campaigns = await campaign_svc.links_of(db, [r.id for r in candidates]) if held else {}
    # The case of each campaign that holds a run with an open comment: the
    # comment may go to it, so the rule reads the fact that the card reads.
    commented = {
        run_id
        for run_id, pairs in open_actions.items()
        if any(rec.get("tool_name") == "add_case_comment" for _i, _action, rec in pairs)
    }
    campaign_cases = await campaign_case.cases_of(
        db,
        {
            link.id
            for run_id, link in campaigns.items()
            if run_id in commented and campaign_svc.held(link)
        },
    )
    # The cases of the escalation ledger: an escalate of the alert from any page
    # of soc-ai. A claim with no case id maps to None.
    ledger = await esc_svc.cases_for_alerts(
        db,
        [r.alert_es_id for r in runs if r.alert_es_id and not inv_svc.is_hunt_subject(r)],
    )
    facts_of: dict[str, action_rules.ActionFacts] = {}
    for run in candidates:
        standing = None if inv_svc.is_hunt_subject(run) else standing_of.get(run.alert_es_id)
        promoted = action_rules.promoted_kind(run)
        mark = marks.get(getattr(run, "authorization_id", None) or 0)
        facts_of[run.id] = action_rules.with_campaign(
            action_rules.ActionFacts(
                replay=inv_svc.is_backtest(run),
                promoted=promoted,
                anchor=None if promoted else anchors.get(run.alert_es_id or ""),
                anchor_status=anchor_states.get(run.alert_es_id or "", anchor_check.UNKNOWN),
                alert_id=run.alert_es_id,
                run_verdict=run.verdict,
                analyst_verdict=standing.verdict if standing is not None else None,
                analyst_by=standing.resolved_by if standing is not None else None,
                case_id=_observed_case_id(by_run.get(run.id, [])),
                alert_case_id=None if promoted else ledger.get(run.alert_es_id or ""),
                authorized=mark.label if mark is not None and mark.holds else None,
            ),
            campaigns.get(run.id),
            case_id=_campaign_case_id(campaigns.get(run.id), campaign_cases),
        )
    # The decision of the analyst on each run. An escalate of its alert is in
    # the ledger. The acknowledge or the escalate of the card "No automatic
    # action" is an event of the run.
    handled: set[str] = set()
    undecided: dict[str, RunDecision] = {}
    for run in runs:
        settled = (
            any(e.kind == action_rules.SETTLED_EVENT for e in by_run.get(run.id, []))
            or (
                bool(run.alert_es_id)
                and not inv_svc.is_hunt_subject(run)
                and run.alert_es_id in ledger
            )
            or (
                handled_marks
                and action_rules.handled_mark_stands(by_run.get(run.id, []))
                # A mark counts while each write of the run is closed for
                # good. A write that opens again waits again (range walk
                # 2026-11-23, F1).
                and action_rules.no_write_step(run)
            )
        )
        pairs = [
            (action, str(rec.get("tool_name") or "")) for _i, action, rec in built.get(run.id, [])
        ]
        run_facts = facts_of.get(run.id, action_rules.ActionFacts())
        if action_rules.analyst_decided(run, pairs, run_facts, settled=settled):
            handled.add(run.id)
        elif run.id in built:
            undecided[run.id] = RunDecision(run, built[run.id], run_facts, settled)
    out: dict[str, list[Any]] = {}
    for run in candidates if rows else ():
        facts = facts_of[run.id]
        case_id = action_rules.comment_case(facts)
        waiting: list[Any] = []
        for index, action, rec in open_actions[run.id]:
            tool_name = str(rec.get("tool_name") or "")
            # An action the console cannot execute does not wait for anyone,
            # and no action of an authorized run or of a run that a campaign
            # holds does.
            if not action_rules.action_waits(facts, tool_name):
                continue
            reason = action_rules.block_reason(dataclasses.replace(facts, demo=demo), tool_name)
            tag = _ACTION_TAG.get(tool_name, "comment")
            on_case = tool_name == "add_case_comment"
            target_type = _target_type(run, tool_name)
            # A finding escalate that waits on "Try again" offers no Escalate
            # on the row. One record read, for that action type only.
            retry = (
                tag == "escalate"
                and target_type == "finding"
                and await finding_case_blocked(db, run)
            )
            waiting.append(
                WaitingActionOut(
                    id=action.id,
                    index=index,
                    type=tag,
                    label=ACTION_LABEL[tag] if tool_name in _ACTION_TAG else action.title,
                    target=(
                        case_id
                        if on_case
                        else run.rule_name or f"Alert {run.alert_es_id or run.id}"
                    ),
                    targetType=target_type,
                    rationale=scrub_secrets(action.rationale or ""),
                    executable=reason is None,
                    reason=reason,
                    retry=retry,
                    commentText=action.commentText,
                )
            )
        if waiting:
            out[run.id] = waiting
    return ActionReads(waiting=out, handled=handled, undecided=undecided)


async def _read_rule_part(request: Request, out: NeedsYouCountOut) -> None:
    """Set ``rules_waiting``: the rules with open false positives. A failed read is None."""
    from soc_ai.api.webui import routes_rule_decisions  # noqa: PLC0415 - lazy

    try:
        out.rules_waiting = len(await routes_rule_decisions.rule_summaries(request.app.state))
    except Exception:
        _LOGGER.warning("needs-you: the rule part failed (continuing)", exc_info=True)
        out.rules_waiting = None
        out.unknown.append("rules_waiting")


@router.get("/needs-you", response_model=NeedsYouCountOut)
async def needs_you_count(request: Request) -> NeedsYouCountOut:
    """The needs-you count: every part, and the total.

    * ``leads_needing_decision`` and ``unread_shadow_hits``: the Hunts page
      count (``GET /hunts/needs-you``), read through its own route.
    * ``untriaged_groups``: alert groups with no verdict in ``alert_window``,
      acknowledged groups hidden, read through the Alerts list.
    * ``needs_more_info``: runs with that verdict in ``verdict_window`` that
      still wait. A run that a later run replaced, and a run that
      ``soc-ai needs-you clear`` took out, wait no more.
    * ``pending_actions``: recommended actions that wait on the standing true
      positives in ``verdict_window``.
    * ``decisions`` and ``review``: the split of the parts
      (:func:`routes_analytics.split_needs_you`). ``decisions`` sums
      ``campaigns``, ``investigations_waiting``, ``leads_needing_decision``,
      ``untriaged_groups`` and ``rules_waiting``. ``needs_more_info`` and ``pending_actions``
      are detail of ``investigations_waiting``.
    * ``investigations_waiting``: the runs of the Needs you view of the
      Investigations list in ``verdict_window``.
    * ``campaigns``: the active campaigns with no decision, at any age.
    * ``rules_waiting``: the rules with one or more open false positives,
      at any age. Each rule is one decision.

    The investigation parts read every age: an item stays until a person
    decides. The scan caps stay. Each part fails alone. A grid outage takes
    the alert part and leaves the database parts standing.
    """
    from soc_ai.api.webui import (  # noqa: PLC0415 - lazy
        routes_alerts,
        routes_analytics,
        routes_investigations,
    )

    out = NeedsYouCountOut(alert_window=routes_alerts.NEEDS_YOU_ALERT_RANGE)
    try:
        hunting = await routes_analytics.needs_you(request)
        out.leads_needing_decision = hunting.leads_needing_decision
        out.unread_shadow_hits = hunting.unread_shadow_hits
    except Exception:
        _LOGGER.warning("needs-you: the hunting part failed (continuing)", exc_info=True)
        out.leads_needing_decision = None
        out.unread_shadow_hits = None
        out.unknown += ["leads_needing_decision", "unread_shadow_hits"]
    try:
        groups = await _cached_untriaged_groups(request)
        out.untriaged_groups, out.alert_floor = groups.count, groups.floor
        out.alert_incomplete = groups.incomplete is not None
    except Exception:
        _LOGGER.warning("needs-you: the alert part failed (continuing)", exc_info=True)
        out.untriaged_groups = None
        out.unknown.append("untriaged_groups")
    try:
        async with request.app.state.db_sessionmaker() as db:
            out.campaigns = await campaign_svc.waiting_count(db)
    except Exception:
        _LOGGER.warning("needs-you: the campaign part failed (continuing)", exc_info=True)
        out.campaigns = None
        out.unknown.append("campaigns")
    try:
        # The Needs you rule with no action set: the verdicts that need more
        # info and still wait. A verdict that a later run replaced, and a
        # verdict that a clear took out of Needs you, wait on nobody.
        async with request.app.state.db_sessionmaker() as db:
            page = await inv_svc.query_page(db, limit=1, needs_you_ids=[])
        out.needs_more_info = page.total
    except Exception:
        _LOGGER.warning("needs-you: the needs-more-info part failed (continuing)", exc_info=True)
        out.needs_more_info = None
        out.unknown.append("needs_more_info")
    try:
        out.pending_actions = await _pending_action_count(request, since=None)
    except Exception:
        _LOGGER.warning("needs-you: the pending-action part failed (continuing)", exc_info=True)
        out.pending_actions = None
        out.unknown.append("pending_actions")
    try:
        # The list query of the Needs you view, one row, for its total.
        waiting = await routes_investigations.list_investigations(
            request,
            status=None,
            verdict=None,
            q=None,
            since=None,
            until=None,
            error_state=None,
            limit=1,
            offset=0,
            needs_you=True,
        )
        out.investigations_waiting, out.investigations_floor = (
            waiting.total,
            await _scan_cut_now(request.app.state),
        )
    except Exception:
        _LOGGER.warning("needs-you: the investigation run count failed (continuing)", exc_info=True)
        out.investigations_waiting = None
        # A part of the decisions: the count is a floor, and the console says so.
        out.unknown.append("investigations_waiting")
    await _read_rule_part(request, out)
    _sum_decisions(out)
    return out


def _sum_decisions(out: NeedsYouCountOut) -> None:
    """Set ``decisions``, ``review``, the two part counts (QU2) and ``total`` from the parts."""
    from soc_ai.api.webui import routes_analytics  # noqa: PLC0415 - lazy

    parts = {
        "campaigns": out.campaigns,
        "investigations_waiting": out.investigations_waiting,
        "leads_needing_decision": out.leads_needing_decision,
        "untriaged_groups": out.untriaged_groups,
        "unread_shadow_hits": out.unread_shadow_hits,
        "rules_waiting": out.rules_waiting,
    }
    out.decisions, out.review = routes_analytics.split_needs_you(parts)
    out.threat_decisions, out.housekeeping_decisions = ny_facts.part_counts(parts)
    out.housekeeping = out.housekeeping_decisions
    out.total = out.decisions + (out.review or 0)


# The most items GET /needs-you/items lists, the most important first.
NEEDS_YOU_ITEMS_MAX = 200


class NeedsYouAuthorizationOut(BaseModel):
    """The authorization of an investigation item (review 2 B4).

    ``beyond`` is true for an investigation of an authorized campaign that
    the authorization does not cover. ``label`` names the authorization: the
    label of the authorized activity of the investigation, or the title of
    its campaign. The row showed no tag, and only the hidden detail named
    the fact.
    """

    beyond: bool
    label: str


class NeedsYouItemOut(BaseModel):
    """One decision that waits on the analyst, prepared for the decision.

    ``type`` is ``campaign``, ``investigation``, ``lead`` or ``alerts``.
    ``since`` is when the item started to wait, as ISO-8601 UTC: the wait of
    a campaign, the finish of an investigation, the formation of a lead. It
    is null for the one item of the alert groups. ``stage`` is the stage of a
    campaign, else null.

    The facts of the row (:mod:`soc_ai.api.webui.needs_you_facts`): the
    ``verdict``, the ``confidence``, the ``impact`` and the ``severity``; at
    most three ``machines`` and the count of the rest in ``machinesMore``;
    the time of the newest event in ``eventAt``; ``why`` the item waits, in
    one sentence; and the ``action`` that waits with what it writes. A value
    that soc-ai does not hold is null, never a guess. ``detail`` stays for an
    older console.
    """

    type: str
    id: str
    title: str
    detail: str
    since: str | None = None
    href: str
    stage: str | None = None
    # The activity status of a campaign (``open`` or ``ended``), else null.
    # A campaign item has no decision in force, so the row wears the state
    # chip "Waits" of the Campaigns list with the hover of this status.
    campaignStatus: str | None = None
    verdict: str | None = None
    confidence: float | None = None
    impact: str | None = None
    severity: str | None = None
    machines: list[ny_facts.NeedsYouMachineOut] | None = None
    machinesMore: int = 0
    eventAt: str | None = None
    why: str = ""
    action: ny_facts.NeedsYouActionOut | None = None
    # The bottom line of the verdict of an investigation, as each list row
    # states it (_timeline.list_headline, QU1). Null for every other type.
    headline: str | None = None
    # Each recommended action that the row can execute, with its words, what
    # the press writes, the count of the alerts and the keys of the execute
    # route (ny_facts.NeedsYouRowActionOut, QU1). Empty for an item with none.
    actions: list[ny_facts.NeedsYouRowActionOut] = Field(default_factory=list)
    # The part of the queue (QU2): ``threat`` for a campaign, an
    # investigation and a lead, ``housekeeping`` for a rule and the alert
    # groups (ny_facts.part_of).
    part: str = ny_facts.PART_THREAT
    # ``week`` when the newest event of the item is at most 7 days old, else
    # ``older`` (ny_facts.age_group). The item of the alert groups takes the
    # age of its window. The list puts ``week`` first.
    ageGroup: str = ny_facts.AGE_OLDER
    # True when the record holds a source and a target, and ``machines``
    # names the source first and the target second (OW5). A campaign with
    # one actor and one target counts too (NY-19). The row then shows the
    # direction. False for every other item.
    machinesDirected: bool = False
    # A campaign that opened again: the new facts since the earlier
    # decision, in one line under ``why`` (SD3). Null for any other item.
    newFacts: str | None = None
    # The item of a rule with open false positives (round 3, RS3): the count
    # of the open false positives and of each group. Null on other items.
    count: int | None = None
    confident: int | None = None
    weak: int | None = None
    # The oldest event of a rule: the start of the span of its events. The
    # wait starts later, at ``since``. Null on other items.
    oldestEventAt: str | None = None
    # The item of the alert groups under a page window (lane D2): True when
    # the read of the window stopped at the group limit of the grid, so
    # ``count`` is a floor. The console marks the count of the window with
    # it. Null on every other item, and with no window.
    floor: bool | None = None
    # The alerts that the row button of a rule acknowledges in one press:
    # the count of the bulk plan of the rule. Null on other items.
    acknowledges: int | None = None
    # The false positives of a rule with checked evidence on the machines of
    # a true positive that stands. The row button leaves them out, and the
    # row states it. Null on other items.
    onTruePositive: int | None = None
    # The alerts that inherit a false positive of the rule and that soc-ai
    # leaves open for a blocklist or MISP fact of their own. ``why`` names
    # the indicators. Null on other items.
    heldAlerts: int | None = None
    # The related objects of an investigation item (soc_ai.webui.related):
    # their count, whether the verdicts of the set differ, the count of the
    # related verdicts that differ from the verdict of the item, and a group
    # id that is equal for the items of one related set. A lead item holds
    # the group id alone (Q5). Null on the other items, and when the read
    # failed.
    relatedCount: int | None = None
    verdictsDiffer: bool | None = None
    differingVerdicts: int | None = None
    relatedGroupId: str | None = None
    # True for an investigation that waits by its verdict, with no settled
    # verdict: the queue holds it by inv_svc.waits_unsettled_sql. The row
    # offers "Close with no verdict" by this field. False on every other item.
    canCloseNoVerdict: bool = False
    # True for a true positive that waits with no step that the console can
    # write (action_rules.mark_handled_applies). The row offers "Mark as
    # handled" by this field. False on every other item.
    canMarkHandled: bool = False
    # The authorization of an investigation item, for the tag of the row.
    # Null for a row with no authorization and for the other types.
    authorization: NeedsYouAuthorizationOut | None = None
    # One whole sentence, which can wrap, for the second line of the
    # row (reason_short.reason_short, decision P-08). The label is ``open``
    # when the sentence is an open question, else ``why``.
    reasonShort: str = ""
    reasonShortLabel: Literal["why", "open"] = "why"
    # The person who owns the alert group of an investigation item, and since
    # when (decision P-09). A change of the triage state keeps the time. Null on
    # the other items.
    owner: str | None = None
    ownerSince: str | None = None
    # The last change of the verdict of an investigation item by a person.
    # Null when no person changed it, and on the other items.
    verdictChange: ny_facts.NeedsYouVerdictChangeOut | None = None


class NeedsYouItemsOut(BaseModel):
    """The decisions that wait, in one list, the most important first, at most 200.

    ``total`` counts every item of the whole queue, the items past the cap
    included, and the one item of the alert groups counts its groups: the
    number of the top bar, ``decisions`` of ``GET /needs-you``. The filter of
    the page does not change it. ``matching`` counts the items under the
    filter in the same way, and ``counts_by_type`` splits it by type (the
    keys of :data:`ny_facts.COUNT_KEYS`). ``unknown`` names each type that
    soc-ai could not read. Its items are missing, and each count is then a
    floor.

    ``rule_facts`` states the section of the rules under the filter, and
    ``older`` the items older than 30 days, for the line under the header.
    ``older`` is null under a time window.

    ``window_total`` is the whole of the header under a time window: ``total``
    with the alert groups of the page window in place of the groups of the 7
    days. ``matching`` counts the groups of the window, so it is a part of
    ``window_total``, and it can be larger than ``total``. ``window_total`` is
    null at all time and when soc-ai did not read the groups of the window.

    ``sweep_added`` counts the investigations under the filter that a sweep
    finished in the last 24 hours (:func:`_sweep_added`). It counts the rows
    that the list read, so ``sweep_added_floor`` is true when more match.

    ``total_floor`` is true when more investigations can wait than soc-ai
    read, so ``total`` and ``window_total`` are floors. ``matching_floor``
    says the same of ``matching`` and of the investigations of
    ``counts_by_type``.

    ``alerts`` holds the counts line: the alert groups of the range, their
    events and their verdicts (:class:`ny_facts.NeedsYouAlertCountsOut`). It
    is null when soc-ai did not read the groups of the range.
    """

    items: list[NeedsYouItemOut] = Field(default_factory=list)
    total: int = 0
    total_floor: bool = False
    matching: int = 0
    matching_floor: bool = False
    window_total: int | None = None
    counts_by_type: dict[str, int] = Field(
        default_factory=lambda: dict.fromkeys(ny_facts.COUNT_KEYS, 0)
    )
    unknown: list[str] = Field(default_factory=list)
    rule_facts: ny_facts.NeedsYouRuleFactsOut | None = None
    older: ny_facts.NeedsYouOlderOut | None = None
    sweep_added: int = 0
    sweep_added_floor: bool = False
    alerts: ny_facts.NeedsYouAlertCountsOut | None = None


# The most items of one type that the list reads for a page. The page asks
# for at most NEEDS_YOU_ITEMS_MAX items after an offset.
NEEDS_YOU_ITEMS_SCAN = 1000


@dataclasses.dataclass
class _Part:
    """The items of one type under the filter, their count, and the count of the whole queue."""

    items: list[NeedsYouItemOut]
    matching: int
    total: int
    # The investigations of ``items`` that a sweep added.
    sweep_added: int = 0
    # Whether ``matching`` and ``total`` are floors.
    matching_floor: bool = False
    total_floor: bool = False


# The time that the count of the sweeps looks back.
_SWEEP_ADDED_WINDOW = timedelta(hours=24)


async def _sweep_added(
    db: Any, rows: Sequence[Any], *, state: Any = None, archived: ArchivedMode = "exclude"
) -> int:
    """How many of the waiting investigations ``rows`` a sweep added in the last 24 hours.

    The count of Needs you rose while a sweep worked, and the page named no
    cause (panel of 1.6.2, O5). A sweep of the scheduler and a sweep of a user
    both count. Two kinds of investigation replace an earlier item, so they
    are no new item: the repeat that asks the Oracle again, and a second
    investigation of an alert that waited before the 24 hours
    (:func:`_waited_before`).
    """
    from soc_ai.oracle.retry import STARTED_BY as ORACLE_RETRY_ACTOR  # noqa: PLC0415 - lazy

    cut = auth_svc.utcnow() - _SWEEP_ADDED_WINDOW
    added = [
        inv
        for inv in rows
        if (inv.started_by or "").startswith(SWEEP_PREFIX)
        and inv.started_by != ORACLE_RETRY_ACTOR
        and inv.finished_at is not None
        and inv.finished_at >= cut
    ]
    alerts = {inv.alert_es_id for inv in added if inv.alert_es_id}
    if not alerts:
        return len(added)
    waited = await _waited_before(db, alerts, cut, state=state, archived=archived)
    return sum(1 for inv in added if inv.alert_es_id not in waited)


async def _waited_before(
    db: Any, alerts: Collection[str], cut: datetime, *, state: Any, archived: ArchivedMode
) -> set[str]:
    """The alerts of ``alerts`` with an investigation that waited in Needs you before ``cut``.

    One investigation stands for each alert
    (:func:`inv_svc.could_wait_before`): an older verdict that it replaced
    waited on nobody. A true positive waits by the rule of
    :func:`needs_you_runs`: no campaign holds it, and the read of
    :func:`waiting_of` finds it. The clear and the decision are read as they
    are now.
    """
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    could = await inv_svc.could_wait_before(db, alerts, cut, archived=archived)
    waited = {alert for alert, (_id, verdict) in could.items() if verdict == "needs_more_info"}
    threats = [run_id for run_id, verdict in could.values() if verdict != "needs_more_info"]
    if threats:
        runs = (
            await db.scalars(
                select(Investigation).where(
                    Investigation.id.in_(threats), not_(campaign_svc.held_sql())
                )
            )
        ).all()
        waits, _reads = await _waiting_reads(db, runs, state=state, rows=False, replaced=True)
        waited |= {inv.alert_es_id for inv in waits}
    return waited


def _plural_words(n: int, one: str, many: str) -> str:
    return f"{n:,} {one if n == 1 else many}"


def _campaign_machines(
    row: Any, since: Any
) -> tuple[list[ny_facts.NeedsYouMachineOut] | None, int, bool]:
    """The machines of a campaign row, the count of the rest, and whether the row shows a direction.

    The order is the order of the title: the actors, then the targets (dogfood
    of 1.6.3, NY-19). The machines of the investigations after an earlier
    decision come before them. A row names three machines, so many actors hid
    each target. The first target then takes the last place, unless a machine
    of a new investigation holds it.

    Only a campaign with one actor and one target has a direction.
    """

    def named(parties: Sequence[Any]) -> list[ny_facts.NeedsYouMachineOut]:
        return [
            # A party of the list has ``machine_key``, and a machine of a new
            # investigation has ``key``.
            ny_facts.NeedsYouMachineOut(
                name=p.name,
                address=p.address,
                machineKey=getattr(p, "machine_key", None) or getattr(p, "key", None),
            )
            for p in parties
            if p.name or p.address
        ]

    new = named((*since.actors, *since.targets)) if since is not None else []
    targets = named(row.targets)
    order: list[ny_facts.NeedsYouMachineOut] = []
    for machine in (*new, *named(row.actors), *targets):
        if machine not in order:
            order.append(machine)
    last = ny_facts.MAX_MACHINES - 1
    if (
        targets
        and len(order) > ny_facts.MAX_MACHINES
        and order[last] not in new
        and not any(machine in targets for machine in order[: last + 1])
    ):
        order.remove(targets[0])
        order.insert(last, targets[0])
    machines, more = ny_facts.capped(order, more=row.targets_more)
    directed = (
        len(row.actors) == len(row.targets) == 1
        and not row.targets_more
        and machines is not None
        and len(machines) == 2
        and machines == named((*row.actors, *row.targets))
    )
    return machines, more, directed


def _campaign_items(
    rows: Sequence[Any],
    worst: Mapping[int, tuple[str | None, str | None]] | None = None,
    stories: Mapping[int, str] | None = None,
) -> list[NeedsYouItemOut]:
    """The campaigns that wait, with the worst impact and severity of their investigations.

    A campaign forms from true positive investigations, so its verdict is a
    true positive. It holds no confidence of its own. The machines are its
    actors, then its targets (:func:`_campaign_machines`). ``worst`` is
    :func:`ny_facts.campaign_impacts_and_severities` of the rows.

    A campaign that opened again states the reopen and the earlier decision
    in ``why`` and the new facts in ``newFacts``
    (:mod:`soc_ai.campaigns.since_decision`). The machines of the new
    investigations then come first: the dogfood of 2026-11-18 found the one
    actor that acted again behind "1 more machine".

    A campaign with no earlier decision states the short line of its story
    in ``why``, the first line of the campaign page (:mod:`soc_ai.campaigns.story`).
    ``stories`` holds that line by campaign id. A campaign with no reached
    stage keeps :data:`ny_facts.CAMPAIGN_WHY`.
    """
    from soc_ai.campaigns import since_decision as since_svc  # noqa: PLC0415 - lazy
    from soc_ai.campaigns.words import stage_sentence  # noqa: PLC0415 - lazy

    worst = worst or {}
    stories = stories or {}
    out: list[NeedsYouItemOut] = []
    for row in rows:
        parts = [stage_sentence(row.stage)]
        if row.alerts is not None:
            # A count that can be behind its campaign states its time (SD5).
            read_at = getattr(row, "alerts_at", None)
            read = (
                f", counted at {since_svc.stamp(read_at)}"
                if getattr(row, "alerts_behind", False) and read_at is not None
                else ""
            )
            # The count between the parties, as the Campaigns list states it.
            # A stored read can hold alerts on a machine that a rebuild
            # dropped: the list read "0 alerts" and this item "903
            # alerts." (skeptic round 4, objects-w3).
            party = getattr(row, "party_alerts", None)
            count, between = (
                (party, " between the parties")
                if party is not None and party != row.alerts
                else (row.alerts, "")
            )
            words = _plural_words(count, "alert", "alerts")
            parts.append(f"{words}{between}{read}.")
        impact, severity = worst.get(row.id, (None, None))
        since = getattr(row, "since_decision", None)
        machines, more, directed = _campaign_machines(row, since)
        out.append(
            NeedsYouItemOut(
                type="campaign",
                id=str(row.id),
                title=row.title,
                detail=" ".join(parts),
                since=_at(row.waits_since or row.first_event),
                href=f"/campaigns/{row.id}",
                stage=row.stage,
                campaignStatus=row.status,
                verdict="true_positive",
                impact=impact,
                severity=severity,
                machines=machines,
                machinesMore=more,
                machinesDirected=directed,
                # The last activity: a later alert of a rule of the campaign counts.
                eventAt=ny_facts.iso(getattr(row, "last_activity", row.last_event)),
                why=(
                    since_svc.why(since)
                    if since is not None
                    else stories.get(row.id) or ny_facts.CAMPAIGN_WHY
                ),
                action=ny_facts.CAMPAIGN_ACTION,
                newFacts=(
                    " ".join(
                        line
                        for line in (
                            since_svc.new_facts_sentence(since),
                            since_svc.later_sentence(since),
                        )
                        if line
                    )
                    if since is not None
                    else None
                ),
            )
        )
    return out


async def _waiting_rows(
    db: Any,
    flt: ny_facts.ItemsFilter,
    wanted: Sequence[str],
    *,
    cap: int,
    archived: ArchivedMode,
) -> tuple[inv_svc.InvestigationPage, list[Any]]:
    """The first page of the investigations that wait, and their rows up to ``cap``.

    One query gives at most :data:`inv_svc.MAX_PAGE_LIMIT` rows, fewer than the
    cap of the list. The items after them stood in ``matching`` and on no page.
    """

    async def read(limit: int, offset: int) -> inv_svc.InvestigationPage:
        return await inv_svc.query_page(
            db,
            limit=limit,
            offset=offset,
            needs_you_ids=wanted,
            sort=inv_svc.SORT_VERDICT,
            since=flt.since,
            until=flt.until,
            archived=archived,
        )

    page = await read(cap, 0)
    rows = list(page.rows)
    while flt.wants("investigation") and len(rows) < min(cap, page.total):
        more = (await read(cap - len(rows), len(rows))).rows
        if not more:
            break
        rows += more
    return page, rows


async def _scan_floors(db: Any, flt: ny_facts.ItemsFilter) -> dict[str, bool]:
    """``total_floor`` and ``matching_floor`` of the investigations (:func:`needs_you_scan_cut`)."""
    total = await needs_you_scan_cut(db)
    if not flt.wants("investigation"):
        matching = False
    elif flt.archived == "only":
        matching = await needs_you_scan_cut(db, archived="only")
    else:
        matching = total
    return {"total_floor": total, "matching_floor": matching}


async def _investigation_items(
    request: Request,
    db: Any,
    *,
    flt: ny_facts.ItemsFilter | None = None,
    cap: int = NEEDS_YOU_ITEMS_MAX,
) -> _Part:
    """The investigations that wait, by the rule of ``investigations_waiting``.

    The query of ``GET /investigations?needs_you=true``, the worst verdict
    first and the true positives by their impact, then the newest
    (:data:`inv_svc.SORT_VERDICT`). The cap keeps the most important rows.
    The list took the oldest 200, and the live lead was row 31 of 31 under 30
    investigations of 134 days (dogfood 2026-11-17).

    ``flt`` bounds the event time of each investigation, the query of
    ``GET /investigations?needs_you=true&since=&until=``. The scan of the
    true positives reads every age once, and the window applies in the
    query, so the scan cap of the window and of the whole queue is one.
    """
    from soc_ai.api.webui import _timeline, routes_investigations  # noqa: PLC0415 - cycle

    flt = flt or ny_facts.ItemsFilter()
    archived: ArchivedMode = "only" if flt.archived == "only" else "exclude"
    # The true positives that wait, 0 for one with no waiting action (OW2).
    found = await request_needs_you_runs(request, db, since=None, archived=archived)
    pending = {run_id: n for run_id, n in found.items() if n > 0}
    wanted = sorted(found)
    page, rows = await _waiting_rows(db, flt, wanted, cap=max(1, cap), archived=archived)
    matching = page.total if flt.wants("investigation") else 0
    floors = await _scan_floors(db, flt)
    total = page.total
    if flt.narrows:
        live = await request_needs_you_runs(request, db, since=None)
        total = (await inv_svc.query_page(db, limit=1, needs_you_ids=sorted(live))).total
    if not flt.wants("investigation"):
        return _Part([], 0, total, **floors)
    # An investigation beyond the authorization of its campaign says so first.
    links = await campaign_svc.links_of(db, [inv.id for inv in rows])
    # The read-only demo marks each row action not executable, with its reason.
    waiting = await waiting_actions_by_run(
        db,
        [inv for inv in rows if inv.id in pending],
        demo=actions_closed(request.app.state.settings),
        state=request.app.state,
    )
    severities = await ny_facts.run_severities(db, [inv.id for inv in rows])
    # A verdict that needs more info states what soc-ai needs (round 3 part 2, P2).
    questions = await ny_facts.open_questions_by_run(
        db, [inv for inv in rows if inv.id not in found]
    )
    # The anchor flow of each finding run, the rule of the Investigations list (QU4).
    hosts = await routes_investigations.finding_hosts_of(db, rows)
    flows = {inv.id: routes_investigations.finding_flow(inv, hosts.get(inv.id)) for inv in rows}
    labels = await ny_facts.labels_for(
        db,
        request.app.state.settings,
        [value for inv in rows for value in ny_facts.row_machine_values(inv, flows[inv.id])],
    )
    # The headline under the mark of each run, the rule of each list row (QU1).
    marks = await authorized_svc.marks_for(db, [inv.authorization_id for inv in rows])
    owners = await ny_facts.group_owners(db, rows)
    out: list[NeedsYouItemOut] = []
    for inv in rows:
        actions = pending.get(inv.id, 0)
        asked: list[str] = []
        headline = _timeline.list_headline(
            inv.report,
            rationale=inv.rationale,
            summary=inv.summary,
            mark=marks.get(inv.authorization_id or 0),
        ).strip()
        # A true positive that waits with no action that the console can
        # execute: the analyst decides on the investigation page.
        no_action = not actions and inv.id in found
        if actions:
            detail = (
                f"{_plural_words(actions, 'recommended action waits', 'recommended actions wait')}."
            )
            why = ny_facts.actions_why(actions)
            action = ny_facts.waiting_action(waiting.get(inv.id, []))
        elif no_action:
            why = ny_facts.no_action_why(inv.report)
            detail = why
            # The step that the page offers: its card of the two writes, a
            # Dismiss of each blocked write, or Mark as handled (Q2).
            action = ny_facts.no_action_action(inv)
        else:
            detail = "The verdict needs more info."
            mark = marks.get(inv.authorization_id or 0)
            asked = authorized_svc.questions_for_mark(questions.get(inv.id, []), mark)
            why = ny_facts.verdict_why(asked, _gap_beside(headline, inv, asked, mark))
            action = ny_facts.VERDICT_ACTION
        link = links.get(inv.id)
        if link is not None and link.beyond:
            detail = f"Beyond the authorization of the campaign {link.title}. {detail}"
            why = ny_facts.beyond_why(link.title, actions)
        authorization = _item_authorization(link, marks.get(inv.authorization_id or 0))
        machines, more = ny_facts.capped(
            [
                machine
                for value in ny_facts.row_machine_values(inv, flows[inv.id])
                if (machine := ny_facts.machine_of(value, labels)) is not None
            ]
        )
        out.append(
            NeedsYouItemOut(
                machinesDirected=ny_facts.row_directed(inv, machines, flows[inv.id]),
                type="investigation",
                id=str(inv.id),
                title=inv.rule_name or f"Investigation {inv.id}",
                detail=detail,
                since=_at(inv.finished_at or inv.created_at),
                href=f"/investigation/{inv.id}",
                verdict=inv.verdict,
                confidence=inv.confidence,
                impact=ny_facts.run_impact(inv),
                severity=severities.get(inv.id),
                machines=machines,
                machinesMore=more,
                eventAt=ny_facts.iso(inv.event_at),
                why=why,
                action=action,
                headline=headline or None,
                actions=ny_facts.row_actions(inv, waiting.get(inv.id, [])),
                # A row that is no true positive of ``found`` is in the page by
                # the verdict half of the queue rule.
                canCloseNoVerdict=inv.id not in found,
                canMarkHandled=no_action and action_rules.mark_handled_applies(inv),
                authorization=authorization,
                **_reason_and_persons(inv, headline, asked, owners.get(str(inv.id))),
            )
        )
    return _Part(
        out,
        matching,
        total,
        sweep_added=await _sweep_added(db, rows, state=request.app.state, archived=archived),
        **floors,
    )


def _reason_and_persons(
    inv: Any, headline: str, questions: Sequence[str], owner: tuple[str, str | None] | None
) -> dict[str, Any]:
    """The short reason of an investigation item, its owner and its verdict change."""
    short = reason_short(
        headline,
        verdict=inv.verdict,
        report=inv.report,
        questions=questions,
        fallback=activity_sentence(inv),
    )
    return {
        "reasonShort": short.text,
        "reasonShortLabel": short.label,
        "owner": owner[0] if owner else None,
        "ownerSince": owner[1] if owner else None,
        "verdictChange": ny_facts.verdict_change(inv),
    }


def _gap_beside(
    headline: str, inv: Any, questions: Sequence[str], mark: authorized_svc.Mark | None
) -> str | None:
    """The gap that the page of ``inv`` states, or None when the headline of its row does.

    The row prints the first sentence of the headline, so ``why`` states the
    same sentence no second time.
    """
    from soc_ai.api.webui import _timeline  # noqa: PLC0415 - lazy

    report = inv.report if isinstance(inv.report, dict) else {}
    gap = _timeline.open_question_gap(report, inv, questions, mark)
    return None if gap and headline.startswith(gap.rstrip(".!?")) else gap


def _item_authorization(
    link: campaign_svc.CampaignLink | None, mark: authorized_svc.Mark | None
) -> NeedsYouAuthorizationOut | None:
    """The authorization of an investigation item, or None (review 2 B4).

    An investigation beyond the authorization of its campaign comes first. An
    investigation inside an authorization names the label of its own mark
    that holds, else the title of its authorized campaign.
    """
    if link is not None and link.beyond:
        return NeedsYouAuthorizationOut(beyond=True, label=f"the campaign {link.title}")
    if mark is not None and mark.holds:
        return NeedsYouAuthorizationOut(beyond=False, label=mark.label)
    if link is not None and link.decision == campaign_decisions.DECISION_AUTHORIZED:
        return NeedsYouAuthorizationOut(beyond=False, label=f"the campaign {link.title}")
    return None


async def _related_facts(request: Request, items: Sequence[NeedsYouItemOut]) -> None:
    """Set the related facts of each investigation item and each lead item (AC2).

    One batch read for the queue. A lead item joins the group of the
    investigation items of its activity, and it states its group alone: the
    rows of a lead and of the investigation of its observation had no link
    (browser walk 2026-11-23, Q5).
    """
    runs = [item.id for item in items if item.type == "investigation"]
    leads = [int(item.id) for item in items if item.type == "lead" and item.id.isdigit()]
    facts = await related_svc.queue_facts(request.app.state.db_sessionmaker, runs, leads)
    if facts is None:
        return
    for item in items:
        key = related_svc.lead_key(item.id) if item.type == "lead" else item.id
        if item.type in ("investigation", "lead") and (fact := facts.get(key)) is not None:
            item.relatedCount, item.verdictsDiffer = fact.related_count, fact.verdicts_differ
            item.differingVerdicts, item.relatedGroupId = fact.differing, fact.group_id


async def _lead_items(
    request: Request,
    db: Any,
    *,
    flt: ny_facts.ItemsFilter | None = None,
    cap: int = NEEDS_YOU_ITEMS_MAX,
) -> _Part:
    """The leads that wait on a decision, by the rule of ``leads_needing_decision``.

    A lead holds no verdict, no confidence, no impact and no severity. Its
    machines are its host and address entities. Its event time is the newest
    document time of its observations, and None when no observation holds one.

    ``flt`` bounds the lead by the window rule of ``GET /leads``
    (``routes_hunts._where_lead_window``): the newest sighting of the lead,
    else its formation time. The bulk handler of the leads reads the same
    rule, so the count of the page equals the count of a press of the leads
    with the filter of the page.
    """
    from soc_ai.api.webui.routes_hunts import _where_lead_window  # noqa: PLC0415 - cycle
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import EntityObservation, Hunt, Lead  # noqa: PLC0415 - lazy

    flt = flt or ny_facts.ItemsFilter()
    auto_hunt = bool(getattr(request.app.state.settings, "lead_auto_hunt", False))
    live = leads_store.needs_decision_clause(auto_hunt=auto_hunt)
    total = int(
        await db.scalar(
            select(func.count(Lead.id)).outerjoin(Hunt, Hunt.id == Lead.hunt_id).where(live)
        )
        or 0
    )
    if not flt.wants("lead"):
        return _Part([], 0, total)
    waits = (
        leads_store.needs_decision_clause(auto_hunt=auto_hunt, archived="only")
        if flt.archived == "only"
        else live
    )

    def scoped(stmt: Any) -> Any:
        stmt = stmt.outerjoin(Hunt, Hunt.id == Lead.hunt_id).where(waits)
        return _where_lead_window(stmt, flt.since, flt.until)

    matching = total
    if flt.narrows:
        matching = int(await db.scalar(scoped(select(func.count(Lead.id)))) or 0)
    rows = (
        await db.scalars(
            scoped(select(Lead))
            # The newest leads first: the cap keeps them.
            .order_by(Lead.formed_at.desc(), Lead.id.desc())
            .limit(max(1, cap))
        )
    ).all()
    # The time of a lead row is the clock of the window: the newest sighting
    # of its observations (``born_at``), or its formation time. The row read
    # the newest document time (``observed_at``), so a lead that a sweep wrote
    # 1 hour ago with a document of 40 days read "Newest observation" 40 days
    # back and sat in the window of the last 24 hours (recheck 2026-12-16,
    # finding 19). A lead with no document time stated no time.
    newest: dict[int, datetime] = {int(lead.id): lead.formed_at for lead in rows}
    if rows:
        found = await db.execute(
            select(EntityObservation.lead_id, func.max(EntityObservation.born_at))
            .where(EntityObservation.lead_id.in_([lead.id for lead in rows]))
            .group_by(EntityObservation.lead_id)
        )
        newest.update({int(lead_id): at for lead_id, at in found.all() if at is not None})
    reopened = await _reopened_lead_facts(db, rows)
    labels = await ny_facts.labels_for(
        db,
        request.app.state.settings,
        [v for lead in rows for v in ny_facts.lead_machine_values(lead.entities_json)],
    )
    out: list[NeedsYouItemOut] = []
    for lead in rows:
        kinds = ", ".join(kind_label(kind) for kind in (lead.kinds_json or []))
        machines, more = ny_facts.capped(
            [
                machine
                for value in ny_facts.lead_machine_values(lead.entities_json)
                if (machine := ny_facts.machine_of(value, labels)) is not None
            ]
        )
        hunted = lead.hunt_id is not None
        why = ny_facts.LEAD_HUNTED_WHY if hunted else ny_facts.LEAD_NOT_HUNTED_WHY
        # A reopened lead waits from the reopen (walk 2026-11-23, P1), or from
        # the end of the hunt that ran after it (walk of the range, F2).
        why, since = reopened.get(
            int(lead.id), (why, ny_facts.lead_reopen_at(lead) or lead.formed_at)
        )
        out.append(
            NeedsYouItemOut(
                type="lead",
                id=str(lead.id),
                # The host name with its address after it (review 2 E3).
                title=leads_store.lead_title(int(lead.id), lead.entities_json, labels),
                detail=f"Observations: {kinds}." if kinds else "The lead waits on a decision.",
                since=_at(since),
                href=f"/leads/{lead.id}",
                machines=machines,
                machinesMore=more,
                eventAt=ny_facts.iso(newest.get(int(lead.id))),
                why=why,
                action=ny_facts.LEAD_DECIDE_ACTION if hunted else ny_facts.LEAD_HUNT_ACTION,
            )
        )
    return _Part(out, matching, total)


async def _reopened_lead_facts(
    db: Any, leads: Sequence[Any]
) -> dict[int, tuple[str, datetime | str]]:
    """Why each reopened lead with a hunt on record waits, and since when, by lead id.

    One read for the queue. A reopen by soc-ai clears ``hunt_id``, and the row
    read "No hunt read the lead" over a lead that a hunt had closed (walk
    2026-11-23, P1). The Reopen of an analyst keeps ``hunt_id``, and the row
    read the generic "The hunt of the lead ended" with no reopen and no answer
    (walk of the range 2026-11-23, F2). So the reopen comes from the decisions
    of the lead (``ny_facts.lead_reopen_at``), for both hands.
    ``routes_hunts.lead_reopened`` keeps its meaning: the pill "Reopened" of
    the Leads tab reads it. The newest hunt comes from the readers of the
    Leads tab (``LeadOut.newest_hunt``).

    A hunt that started after the reopen is the answer on record: the row
    states it with no reopen, and the wait counts from its end. A reopened
    lead that no hunt read keeps its sentence.
    """
    from soc_ai.store.models import Hunt  # noqa: PLC0415 - lazy

    reopens = {int(lead.id): at for lead in leads if (at := ny_facts.lead_reopen_at(lead))}
    wanted = [lead for lead in leads if int(lead.id) in reopens]
    if not wanted:
        return {}
    named = [str(lead.hunt_id) for lead in wanted if lead.hunt_id]
    hunts = (
        await db.scalars(
            select(Hunt).where(Hunt.lead_id.in_([lead.id for lead in wanted]) | Hunt.id.in_(named))
        )
    ).all()
    verdicts = await hunts_svc.finding_verdicts(db, [h.id for h in hunts])
    now = datetime.now(UTC)
    out: dict[int, tuple[str, datetime | str]] = {}
    for lead in wanted:
        mine = routes_hunts._hunts_of(lead, hunts)
        if not mine:
            continue
        reopen_at = reopens[int(lead.id)]
        after = ny_facts.started_after(mine[0].created_at, reopen_at)
        newest = routes_hunts._lead_hunt_out(mine[0], 0, verdicts.get(mine[0].id))
        threats = routes_hunts._hunt_tally(mine, verdicts)[1]
        why = ny_facts.lead_reopened_why(newest, threats, now=now, after_reopen=after)
        out[int(lead.id)] = (why, (mine[0].finished_at or reopen_at) if after else reopen_at)
    return out


def _window_words(window: str) -> str:
    """A range word as words: "7d" is "7 days"."""
    units = {"m": ("minute", "minutes"), "h": ("hour", "hours"), "d": ("day", "days")}
    number, unit = window[:-1], window[-1:]
    if not number.isdigit() or unit not in units:
        return window
    return _plural_words(int(number), *units[unit])


def _alert_item(groups: ny_facts.UntriagedGroups, window: str) -> NeedsYouItemOut:
    """The one item of the alert groups with no verdict.

    Its verdict is the fact that the groups have none. It names no machine and
    no event time. Its severity is the worst of the groups with Critical or
    High severity (panel 1.6.2, M2). ``count`` and ``floor`` stand on it after
    an incomplete read only: the console reads the 7 days of the badge with no
    count, and the badge knows the group limit as its only cause.
    """
    why = ny_facts.alert_group_why(groups, f"in the last {_window_words(window)}")
    return NeedsYouItemOut(
        type="alerts",
        id="alerts",
        title=ny_facts.alert_group_title(groups),
        detail=why,
        href=f"/alerts?range={window}&verdict=untriaged",
        verdict="untriaged",
        severity=ny_facts.worst_severity(sev for sev, _ in groups.severe),
        why=why,
        action=ny_facts.ALERTS_ACTION,
        count=groups.count if groups.incomplete else None,
        floor=True if groups.incomplete else None,
    )


# The presets of the Alerts list in days. Another span opens there as a
# custom window with the same bounds.
_ALERT_LIST_PRESETS = {1: "24h", 3: "3d", 7: "7d", 30: "30d"}


def _alert_window(start: datetime, end: datetime, *, ends_now: bool) -> tuple[str, str, str]:
    """The words, the range word and the Alerts link of one window of the alert groups.

    A window that ends now and spans a whole number of days reads "in the
    last 7 days" and links to that preset of the Alerts list. Any other
    window states its bounds in UTC and links to the same custom window.
    Naive UTC bounds.
    """
    span = end - start
    days = round(span / timedelta(days=1))
    if ends_now and days >= 1 and abs(span - timedelta(days=days)) <= _WHOLE_DAY_MARGIN:
        words = "in the last 24 hours" if days == 1 else f"in the last {days} days"
        preset = _ALERT_LIST_PRESETS.get(days)
        if preset:
            return words, preset, f"/alerts?range={preset}"
    else:
        words = f"from {_bell_stamp(start)} to {_bell_stamp(end)}"
    window = urlencode({"range": "custom", "from": _iso_z(start), "to": _iso_z(end)})
    return words, "custom", f"/alerts?{window}"


def _alert_window_words(start: datetime, end: datetime, *, ends_now: bool) -> tuple[str, str]:
    """The words of the window, and the link to its groups with no verdict."""
    words, _range, href = _alert_window(start, end, ends_now=ends_now)
    return words, f"{href}&verdict=untriaged"


def _alert_counts_out(
    groups: ny_facts.UntriagedGroups,
    start: datetime,
    end: datetime,
    *,
    capped: bool = False,
    ends_now: bool = True,
) -> ny_facts.NeedsYouAlertCountsOut | None:
    """The counts line of one read of the alert groups, with the range that it covers."""
    if groups.alerts is None:
        return None
    words, range_, href = _alert_window(start, end, ends_now=ends_now)
    label = words.removeprefix("in the ")
    return ny_facts.NeedsYouAlertCountsOut(
        range=range_,
        label=f"{label[0].upper()}{label[1:]}",
        since=ny_facts.iso(start) or "",
        until=ny_facts.iso(end) or "",
        href=href,
        capped=capped,
        floor=groups.floor,
        incomplete=groups.incomplete,
        groups=groups.alerts.groups,
        events=groups.alerts.events,
        verdicts=dict(groups.alerts.verdicts),
    )


# The sentence of an alert groups item whose window the cap cut.
ALERT_CAP_SENTENCE = "soc-ai counts only the last 30 days of this time range."


def _alert_window_item(
    groups: ny_facts.UntriagedGroups,
    start: datetime,
    end: datetime,
    *,
    capped: bool,
    ends_now: bool,
) -> NeedsYouItemOut:
    """The item of the alert groups under a page window, capped at 30 days.

    The detail and the reason state the window that the count read, and the
    cap when it cut the window of the page. The row of the console prints
    the reason, so the reason holds the cap too. ``count`` holds the groups,
    so the console can count the item in the window, and ``floor`` states
    whether that count is a floor.
    """
    words, href = _alert_window_words(start, end, ends_now=ends_now)
    line = ny_facts.alert_group_why(groups, words)
    detail = f"{line} {ALERT_CAP_SENTENCE}" if capped else line
    return NeedsYouItemOut(
        type="alerts",
        id="alerts",
        title=ny_facts.alert_group_title(groups),
        detail=detail,
        href=href,
        verdict="untriaged",
        severity=ny_facts.worst_severity(sev for sev, _ in groups.severe),
        why=detail,
        action=ny_facts.ALERTS_ACTION,
        count=groups.count,
        floor=groups.floor or groups.incomplete is not None,
    )


def _rule_item(rule: Any, action: Any) -> NeedsYouItemOut:
    """The item of one rule summary (:class:`routes_rule_decisions.RuleSummary`)."""
    return NeedsYouItemOut(
        type="rule",
        id=rule.key,
        title=rule.rule_name,
        detail=(
            _plural_words(len(rule.held), "held alert", "held alerts")
            if rule.count == 0
            else _plural_words(rule.count, "open false positive", "open false positives")
        )
        + ".",
        since=ny_facts.iso(rule.since),
        oldestEventAt=ny_facts.iso(rule.oldest_event),
        href=f"/needs-you/rule/{rule.key}",
        # A rule of held alerts alone holds no open verdict of its own.
        verdict="false_positive" if rule.count else None,
        confidence=rule.confidence,
        impact=None,
        severity=rule.severity,
        machines=rule.machines or None,
        machinesMore=rule.machines_more,
        eventAt=ny_facts.iso(rule.event_at),
        why=rule.why,
        action=action,
        count=rule.count,
        confident=rule.confident,
        weak=rule.weak,
        acknowledges=rule.acknowledges,
        onTruePositive=rule.on_true_positive,
        heldAlerts=len(rule.held),
    )


def _rule_action(rule: Any) -> Any:
    """The step of a rule item: the decision, or its held alerts when no false positive waits."""
    from soc_ai.api.webui import routes_rule_decisions as rules_route  # noqa: PLC0415 - lazy

    return rules_route.RULE_ACTION if rule.count else rules_route.HELD_ACTION


async def _rule_items(request: Request) -> list[NeedsYouItemOut]:
    """One item for each rule with one or more open false positives (round 3, RS3).

    The rule is the item: the analyst decides once on its open false
    positives. ``since`` is the start of the wait, ``oldestEventAt`` the oldest
    open event, and ``eventAt`` the newest.
    The confidence is the median of the group confident, else of all.
    """
    from soc_ai.api.webui import routes_rule_decisions as rules_route  # noqa: PLC0415 - lazy

    return [
        _rule_item(rule, _rule_action(rule))
        for rule in await rules_route.rule_summaries(request.app.state)
    ]


@dataclasses.dataclass
class _RulePart(_Part):
    facts: ny_facts.NeedsYouRuleFactsOut | None = None
    older_false_positives: int | None = None


async def _rule_part(request: Request, flt: ny_facts.ItemsFilter) -> _RulePart:
    """The rule items under the filter, the facts of the rule section and the old false positives.

    A rule counts only its open false positives in the window, and a rule
    with none in the window is no item (bulk plan, decision 45). The reason
    filter keeps the false positives of its reasons. The facts count the
    reasons under the window before the reason filter, so each chip states
    its own count.
    """
    from soc_ai.api.webui import routes_rule_decisions as rules_route  # noqa: PLC0415 - lazy

    state = request.app.state
    archived: ArchivedMode = "only" if flt.archived == "only" else "exclude"
    _all_rows, whole = await rules_route.rule_reads(state)
    total = len(whole)
    window_rows, _ = await rules_route.rule_reads(
        state, since=flt.since, until=flt.until, archived=archived
    )
    _rows, summaries = await rules_route.rule_reads(
        state, since=flt.since, until=flt.until, reasons=flt.reasons, archived=archived
    )
    if not flt.wants("rule"):
        summaries = []
    older = None
    if not flt.windowed and archived == "exclude":
        cut = _older_cut()
        older = len(rules_route.filter_rows(_all_rows, until=cut))
    # A rule of held alerts alone is an item, and no part of the counts of the
    # open false positives.
    facts = ny_facts.rule_facts(window_rows, [rule.count for rule in summaries])
    facts.held_alerts = sum(len(rule.held) for rule in summaries)
    # The row button and the bulk plan of a rule read the same grid state
    # (dogfood 2026-12-16: with the grid down the row still read "alerts").
    facts.alerts_known = not grid_gap_probe.grid_seen_down(state)
    return _RulePart(
        items=[_rule_item(rule, _rule_action(rule)) for rule in summaries],
        matching=len(summaries),
        total=total,
        facts=facts,
        older_false_positives=older,
    )


def _state_reason(item: NeedsYouItemOut) -> None:
    """Set the short reason of an item that is no investigation, from its ``why``.

    The first sentence of a lead that no hunt read since its reopen is the one
    word "Reopened.", so the short reason starts after it.
    """
    if item.type == "campaign":
        fallback = item.detail
    elif item.type == "lead":
        hunted = item.action == ny_facts.LEAD_DECIDE_ACTION
        fallback = ny_facts.LEAD_HUNTED_WHY if hunted else ny_facts.LEAD_NOT_HUNTED_WHY
    elif item.type == "alerts":
        fallback = f"{item.title}."
    else:
        fallback = item.detail
    short = reason_short(item.why.removeprefix("Reopened. "), fallback=fallback)
    if len(short.text) > REASON_MAX_CHARS:
        # Code wrote ``why``, so the limit holds for it (P-08).
        short = reason_short("", fallback=fallback)
    item.reasonShort, item.reasonShortLabel = short.text, short.label


def _older_cut() -> datetime:
    """The cut of the line "older than 30 days": naive UTC, from the server clock."""
    return auth_svc.utcnow() - timedelta(days=ny_facts.OLDER_DAYS)


async def needs_you_campaign_rows(db: Any, *, archived: bool) -> list[Any]:
    """The campaigns of the Needs you list, the oldest wait first.

    The active campaigns with no decision. ``archived`` reads the archived
    campaigns that would wait, for the Archived view. The bulk handler of
    the campaigns reads the same rows for the scope ``needs_you``, so a
    filter press takes the campaigns that the page counts.
    """
    from soc_ai.store.archive import is_archived  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Campaign  # noqa: PLC0415 - lazy

    if not archived:
        return list(await campaign_svc.waiting_campaigns(db))
    ids = (
        await db.scalars(
            select(Campaign.id).where(
                Campaign.status == campaign_svc.STATUS_ACTIVE,
                Campaign.decision.is_(None),
                is_archived(Campaign),
            )
        )
    ).all()
    found = await campaign_svc.list_campaigns(db, ids=ids, archived="only")
    return sorted(found, key=lambda r: (r.waits_since or r.first_event, r.id))


def campaign_clock(row: Any) -> datetime | None:
    """The time of a campaign that the window of Needs you bounds: its last activity."""
    found: datetime | None = getattr(row, "last_activity", None) or row.last_event
    return found


# The longest that a read of Needs you waits for the first alert count of its
# campaigns, and the wait before a read tries again for the same campaign.
FIRST_COUNTS_WAIT_S = 2.0
_FIRST_COUNTS_RETRY_S = 60.0


async def _read_first_counts(state: Any, rows: Sequence[Any]) -> bool:
    """Read the grid for the campaigns of ``rows`` that hold no alert count. True after a try.

    The refresh loop reads the count some time after the start of the server,
    and the campaign page reads it on a visit. So the first read of Needs you
    after a start showed campaign rows with no count. The wait has a bound,
    and one try for each campaign and minute, so a grid that does not answer
    does not hold each read of the page. The refresh loop tries again.
    """
    unread = [row.id for row in rows if row.alerts is None]
    elastic, settings = getattr(state, "elastic", None), getattr(state, "settings", None)
    if not unread or elastic is None or settings is None or grid_gap_probe.grid_seen_down(state):
        return False
    tried: dict[int, float] = getattr(state, "_first_counts_tried", None) or {}
    now = time.monotonic()
    tried = {k: at for k, at in tried.items() if now - at < _FIRST_COUNTS_RETRY_S}
    due = [i for i in unread if i not in tried][: campaign_svc.EVENTS_REFRESH_MAX]
    state._first_counts_tried = {**tried, **dict.fromkeys(due, now)}
    if not due:
        return False
    try:
        async with asyncio.timeout(FIRST_COUNTS_WAIT_S), state.db_sessionmaker() as db:
            for campaign_id in due:
                await campaign_svc.refresh_events(db, campaign_id, elastic, settings)
    except TimeoutError:
        _LOGGER.info("needs-you items: the grid gave no alert count of a campaign in time")
    return True


async def _campaign_part(request: Request, flt: ny_facts.ItemsFilter, cap: int) -> _Part:
    """The campaigns that wait under the filter, by their last activity."""
    state = request.app.state

    async def read(db: Any, live: list[Any] | None = None) -> list[Any]:
        rows = (
            await needs_you_campaign_rows(db, archived=flt.archived == "only")
            if live is None or flt.archived == "only"
            else live
        )
        return [r for r in rows if flt.holds(campaign_clock(r))]

    async with state.db_sessionmaker() as db:
        live = await campaign_svc.waiting_campaigns(db)
        total = len(live)
        if not flt.wants("campaign"):
            return _Part([], 0, total)
        rows = await read(db, live)
    # The grid read holds no session of this read.
    tried = await _read_first_counts(state, rows[: max(1, cap)])
    async with state.db_sessionmaker() as db:
        if tried:
            rows = await read(db)
        shown = rows[: max(1, cap)]
        worst = await ny_facts.campaign_impacts_and_severities(db, [row.id for row in shown])
        stories = await _campaign_stories(db, shown)
    return _Part(_campaign_items(shown, worst, stories), len(rows), total)


async def _campaign_stories(db: Any, rows: Sequence[Any]) -> dict[int, str]:
    """The short story line of each campaign with no earlier decision, by id.

    A reopened campaign states its reopen and the earlier decision in ``why``,
    so it gets no story here. The line reads the ladder, the members and the
    parties of the campaign page (:func:`campaign_svc.get_campaign`).
    """
    from soc_ai.campaigns.story import story_line  # noqa: PLC0415 - lazy

    out: dict[int, str] = {}
    for row in rows:
        if getattr(row, "since_decision", None) is not None:
            continue
        view = await campaign_svc.get_campaign(db, row.id)
        if view is None:
            continue
        line = story_line(view.ladder, view.members, view.parties)
        if line:
            out[row.id] = line
    return out


def _items_filter(
    since: datetime | None,
    until: datetime | None,
    types: Sequence[str],
    reasons: Sequence[str],
    archived: str,
) -> ny_facts.ItemsFilter:
    from soc_ai.api.bounds import check_window  # noqa: PLC0415 - lazy

    start, end = check_window(since, until)
    return ny_facts.ItemsFilter(
        since=start,
        until=end,
        types=frozenset(types),
        reasons=tuple(dict.fromkeys(reasons)),
        archived=archived,
    )


@router.get("/needs-you/items", response_model=NeedsYouItemsOut)
async def needs_you_items(  # noqa: PLR0915 - one pass over the five types
    request: Request,
    since: StoreTime | None = Query(default=None),
    until: StoreTime | None = Query(default=None),
    type: list[ny_facts.ItemTypeWord] = Query(
        default_factory=list, max_length=len(ny_facts.ITEM_TYPE_WORDS)
    ),
    reason: list[Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[a-z_]+$")]] = Query(
        default_factory=list, max_length=20
    ),
    limit: int = Query(default=NEEDS_YOU_ITEMS_MAX, ge=1, le=NEEDS_YOU_ITEMS_MAX),
    offset: int = Query(default=0, ge=0, le=NEEDS_YOU_ITEMS_SCAN),
    archived: Literal["exclude", "only"] = Query(default="exclude"),
) -> NeedsYouItemsOut:
    """The decisions that wait on the analyst, in one list, the most important first.

    One item for each active campaign with no decision, each investigation
    that waits, each lead that needs a decision, and each rule with open
    false positives. One more item states
    the alert groups with no verdict, with the count in ``detail``. The rules
    are the rules of ``GET /needs-you``: an investigation that a campaign
    holds is no item of its own, and the investigations and the leads count
    at every age. ``total`` is the number of the top bar: ``decisions`` of
    ``GET /needs-you``, with the alert groups counted one by one.

    The filter of the page (bulk plan, decisions 45 and 46): ``since`` and
    ``until`` bound the event time of each item (a rule counts only its open
    false positives in the window), ``type`` keeps the types it names,
    ``reason`` keeps the rule items with false positives of those hold
    reasons or groups, and ``archived`` ``only`` lists the archived items.
    ``matching`` and ``counts_by_type`` count the items under the filter.
    ``total`` stays the whole queue. ``limit`` and ``offset`` page the
    sorted list, at most 200 items. Each read takes each type up to
    ``NEEDS_YOU_ITEMS_SCAN`` items before the sort, so each page of the same
    filter cuts one sorted list. Each type reads in its own order, and a cut
    of each type before the sort repeated an item on two pages and put
    another on none. With no window the item of the alert groups keeps the 7 days
    of ``GET /needs-you`` and states them, so the page and the badge count
    the same groups. Under a window the item reads the window of the page,
    capped at its last 30 days, and states the window and the cap. Its
    groups then count in ``matching`` and in ``counts_by_type``, and
    ``window_total`` states the whole with those groups. ``alerts`` states
    every alert group of the same read, for the counts line of the page.

    Each type fails alone, and ``unknown`` names it.
    """
    from soc_ai.api.webui import routes_alerts  # noqa: PLC0415 - lazy

    flt = _items_filter(since, until, type, reason, archived)
    # The module value at the call: a test lowers the cap of the list.
    size = min(limit, NEEDS_YOU_ITEMS_MAX)
    # Each type reads up to the scan cap, because each type reads in its own
    # order. A cut at the size of the page before the sort lost a High
    # investigation behind 200 investigations with a worse impact (P-05).
    cap = NEEDS_YOU_ITEMS_SCAN
    out = NeedsYouItemsOut()
    items: list[NeedsYouItemOut] = []

    def add(name: str, part: _Part) -> None:
        nonlocal items
        items += part.items
        out.total += part.total
        out.matching += part.matching
        out.total_floor = out.total_floor or part.total_floor
        out.matching_floor = out.matching_floor or part.matching_floor
        out.counts_by_type[ny_facts.count_key(name)] += part.matching

    try:
        add("campaign", await _campaign_part(request, flt, cap))
    except Exception:
        _LOGGER.warning("needs-you items: the campaigns failed (continuing)", exc_info=True)
        out.unknown.append("campaign")
    older_investigations: int | None = None
    for name, read in (("investigation", _investigation_items), ("lead", _lead_items)):
        try:
            async with request.app.state.db_sessionmaker() as db:
                part = await read(request, db, flt=flt, cap=cap)
                if name == "investigation" and not flt.windowed and flt.archived == "exclude":
                    live = await request_needs_you_runs(request, db, since=None)
                    older_investigations = (
                        await inv_svc.query_page(
                            db, limit=1, needs_you_ids=sorted(live), until=_older_cut()
                        )
                    ).total
            add(name, part)
            if name == "investigation":
                out.sweep_added = part.sweep_added
                out.sweep_added_floor = part.matching > len(part.items)
        except Exception:
            _LOGGER.warning(
                "needs-you items: the %s items failed (continuing)", name, exc_info=True
            )
            out.unknown.append(name)
    older_false_positives: int | None = None
    try:
        rules = await _rule_part(request, flt)
        add("rule", rules)
        out.rule_facts = rules.facts
        older_false_positives = rules.older_false_positives
    except Exception:
        _LOGGER.warning("needs-you items: the rule items failed (continuing)", exc_info=True)
        out.unknown.append("rule")
    # The age group of the item of the alert groups: its own 7 days at all
    # time, and the end of its window under a page window.
    alert_age = ny_facts.window_age_group(routes_alerts.NEEDS_YOU_ALERT_RANGE)
    try:
        groups = await _cached_untriaged_groups(request)
        count = groups.count
        # One item for every group, and each group is one decision: the
        # total counts the groups of 7 days, so it is the number of GET
        # /needs-you.
        out.total += count
        now = auth_svc.utcnow()
        if not flt.windowed:
            if flt.archived == "exclude":
                week = ny_facts.window_span(routes_alerts.NEEDS_YOU_ALERT_RANGE)
                out.alerts = _alert_counts_out(groups, now - week, now)
            # At all time the item keeps the 7 days of the badge and states
            # them, so the page and the badge count the same groups.
            if count > 0 and flt.wants("alerts") and flt.archived == "exclude":
                items.append(_alert_item(groups, routes_alerts.NEEDS_YOU_ALERT_RANGE))
                out.matching += count
                out.counts_by_type["alert_group"] += count
        elif flt.wants("alerts") and flt.archived == "exclude":
            # Under a window the item reads the page window, capped at 30
            # days, and states the window and the cap (lane D2). Its groups
            # then count in the counts of the window.
            start, end, capped = routes_alerts.needs_you_alert_window(flt.since, flt.until, now)
            window_groups = await _window_untriaged_groups(request, start, end)
            in_window = window_groups.count
            out.alerts = _alert_counts_out(
                window_groups, start, end, capped=capped, ends_now=flt.until is None
            )
            # The whole of the header under the window holds the groups that
            # ``matching`` counts. The groups of a window that reaches past the
            # 7 days are in no badge, and "62 of 6 items" stated a part larger
            # than the whole (integrated review 2026-12-15).
            out.window_total = out.total - count + in_window
            if in_window > 0:
                items.append(
                    _alert_window_item(
                        window_groups,
                        start,
                        end,
                        capped=capped,
                        ends_now=flt.until is None,
                    )
                )
                out.matching += in_window
                out.counts_by_type["alert_group"] += in_window
                alert_age = ny_facts.age_group(ny_facts.iso(end), now)
    except Exception:
        _LOGGER.warning("needs-you items: the alert groups failed (continuing)", exc_info=True)
        out.unknown.append("alerts")
    if older_investigations is not None and older_false_positives is not None:
        out.older = ny_facts.NeedsYouOlderOut(
            until=ny_facts.iso(_older_cut()) or "",
            investigations=older_investigations,
            false_positives=older_false_positives,
        )
    # The part and the age group of each item (QU2). The item of the alert
    # groups names no event, and its window gives its age.
    read_at = datetime.now(UTC)
    for item in items:
        item.part = ny_facts.part_of(item.type)
        item.ageGroup = (
            alert_age if item.type == "alerts" else ny_facts.age_group(item.eventAt, read_at)
        )
        if not item.reasonShort:
            _state_reason(item)
    # This week first, then the threat decisions by severity, impact, verdict
    # and the newest event (:func:`ny_facts.order_key`, decision P-05). The
    # list was the oldest first, and the live lead was its last row.
    items.sort(key=ny_facts.order_key)
    out.items = items[offset : offset + size]
    # The related facts of the items of the page only: the order reads none.
    await _related_facts(request, out.items)
    # What the machines of a campaign did and what soc-ai observed for a lead.
    await ny_facts.state_facts(request.app.state.db_sessionmaker, out.items)
    return out


# ── Scheduled maintenance (backup + blocklist cron visibility) ─────────────


class BackupArchiveOut(BaseModel):
    name: str
    size_bytes: int
    modified: str  # tz-aware ISO


class MaintenanceOut(BaseModel):
    backups: list[BackupArchiveOut]
    backups_dir: str
    blocklists_dir: str
    # Newest blocklist file's mtime — when the feeds were last refreshed.
    blocklists_refreshed: str | None = None
    blocklist_files: int = 0


_BACKUP_LIST_CAP = 8


def _scan_maintenance_dirs(settings: Settings) -> MaintenanceOut:
    """Stat the backup + blocklist dirs. **Blocking** — call via ``to_thread``.

    A glob with a per-entry ``stat()`` sort key, a second ``stat()`` per listed
    archive, and an ``iterdir()`` with ``is_file()``/``stat()`` per blocklist
    file are all synchronous pathlib syscalls. On slow or contended storage, or
    once the blocklist dir has grown to thousands of feed files, running them in
    the coroutine would block the loop — so the whole scan lives here and the
    handler offloads it, matching the repo's pcap-SSH and maxmind pattern.
    Missing dirs are a normal cold state, never a 500.
    """
    from datetime import UTC, datetime  # noqa: PLC0415

    def _iso(ts: float) -> str:
        return datetime.fromtimestamp(ts, tz=UTC).isoformat()

    backups_dir = settings.soc_ai_data_dir / "backups"
    archives: list[BackupArchiveOut] = []
    try:
        candidates = sorted(
            backups_dir.glob("soc-ai-backup-*.tar.gz"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for p in candidates[:_BACKUP_LIST_CAP]:
            st = p.stat()
            archives.append(
                BackupArchiveOut(name=p.name, size_bytes=st.st_size, modified=_iso(st.st_mtime))
            )
    except OSError:
        pass  # no backups yet — cold state, not an error

    newest: float | None = None
    n_files = 0
    try:
        for p in settings.blocklist_data_dir.iterdir():
            if not p.is_file():
                continue
            n_files += 1
            mt = p.stat().st_mtime
            newest = mt if newest is None or mt > newest else newest
    except OSError:
        pass

    return MaintenanceOut(
        backups=archives,
        backups_dir=str(backups_dir),
        blocklists_dir=str(settings.blocklist_data_dir),
        blocklists_refreshed=_iso(newest) if newest is not None else None,
        blocklist_files=n_files,
    )


@router.get(
    "/maintenance",
    response_model=MaintenanceOut,
    dependencies=[Depends(require_admin_api)],
)
async def get_maintenance(settings: Settings = Depends(get_settings_dep)) -> MaintenanceOut:
    """Observed maintenance facts for the Config panel.

    The nightly backup/blocklist crons run OUTSIDE the app (host crontab), so
    the product can't promise a schedule — it reports what actually happened:
    the archives sitting in ``<data_dir>/backups`` and the blocklist feeds'
    freshness. Automation the user can't see in the UI doesn't exist (user
    requirement, 2026-07-16). The filesystem scan is blocking, so it runs in a
    worker thread (:func:`_scan_maintenance_dirs`).
    """
    return await asyncio.to_thread(_scan_maintenance_dirs, settings)


# ── Current-user endpoints ────────────────────────────────────────────────


class MeOut(BaseModel):
    username: str
    role: str
    status: str
    # Whether a real user ROW is behind this request, which is a different
    # question from "did this request get through". A bearer token is
    # authenticated and has no user row; a deployment with the gate down has
    # neither. Both are the states where per-user features (saved views,
    # ownership as a way of telling analysts apart) cannot mean what they say,
    # and the SPA had no way to find out: it rendered a Save-view control that
    # 401s, or none at all, with nothing to tell an analyst which
    # (dogfood 2026-09-07, D3).
    signed_in: bool = False
    # True while the bootstrap admin still signs in with the password soc-ai
    # generated: the sidecar value or the setup.sh BOOTSTRAP_ADMIN_PASSWORD.
    # Both sit in a plaintext file. The console showed nothing about it, only a
    # service-log line (dogfood 2026-10-19, H1-D5).
    password_is_generated: bool = False


class SetStatusIn(BaseModel):
    status: str = Field(default="", max_length=120)


# The identity an unauthenticated deployment answers with. The name is the one
# ``identify_caller`` already records on every write, and that agreement is the
# whole point: it used to say "analyst" while the store said "anonymous", so
# claiming an alert group grew an avatar and an owned chip while the Mine filter
# stayed at zero forever. Both names render "AN" as initials, so nothing on
# screen gave it away. The role stays admin because the admin surfaces genuinely
# ARE open when ``api_auth_required`` is off.
_DEV_ME = MeOut(username="anonymous", role="admin", status="", signed_in=False)
# The visitor of the public demo. The demo refuses each admin read with 403
# ``demo_mode``, and the admin role made the console send each one: about 14
# refused requests on a visit, and more at each poll of the Status page (cloud
# review 1, D2). The console sends an admin read for the role ``admin`` only.
_DEMO_ME = MeOut(username="anonymous", role="demo", status="", signed_in=False)


@router.get("/me", response_model=MeOut)
async def get_me(request: Request) -> MeOut:
    """Return the current user's username, role, status, and whether they are
    actually signed in.

    A session-cookie user reports their own identity. With no session:

    - ``api_auth_required`` False (dev / lab default): a stable fallback so the
      SPA always has a user to render, carrying the same name every write on
      this deployment is recorded under.
    - ``api_auth_required`` True: the caller reached here on a valid bearer token
      (``require_api_auth`` 401s otherwise, and it does NOT resolve a session),
      so report the TOKEN's identity — never the dev admin fallback, which would
      advertise an ``admin`` role the token cannot exercise.

    ``signed_in`` is true only in the first case. It is what lets a surface that
    needs a user row say so plainly instead of failing quietly.
    """
    user = await current_user(request)
    if user is not None:
        return MeOut(
            username=user.username,
            role=user.role,
            status=user.status,
            signed_in=True,
            password_is_generated=await uses_generated_password(
                request.app.state.settings, user.username, user.password_hash
            ),
        )
    settings = request.app.state.settings
    if not settings.api_auth_required:
        return _DEMO_ME if is_demo(settings) else _DEV_ME
    authz = request.headers.get("authorization", "")
    if authz.lower().startswith("bearer "):
        async with request.app.state.db_sessionmaker() as db:
            token = await auth_svc.check_api_token(db, authz[7:].strip())
        if token is not None:
            return MeOut(username=f"token:{token.name}", role="token", status="", signed_in=False)
    raise HTTPException(status_code=401, detail={"reason": "no_session"})


@router.post("/me/status")
async def set_my_status(request: Request, body: SetStatusIn) -> dict[str, str | bool]:
    """Update the current user's status string (trim + cap at 64 chars).

    Requires a real session user, like ``/me/password``. A caller with no
    session (auth off, or a bearer token with no user row) gets a 401
    ``no_session``. It used to get ``{"ok": true}`` with nothing stored, so the
    account menu showed the new status and a reload lost it (dogfood
    2026-10-01, RD4).
    """
    trimmed = body.status.strip()[:64]
    user = await current_user(request)
    if user is None:
        raise HTTPException(
            status_code=401,
            detail={
                "reason": "no_session",
                "hint": "A status needs a signed-in user. This session has no user account.",
            },
        )
    async with request.app.state.db_sessionmaker() as db:
        await auth_svc.set_user_status(db, user.id, trimmed)
    return {"ok": True, "status": trimmed}


class ChangePasswordIn(BaseModel):
    # Bounded like every other credential field (routes_auth.LoginIn,
    # routes_admin.CreateUserIn) so an unbounded string can't be buffered. The
    # real rules live in the handler: MIN_PASSWORD_LENGTH below, bcrypt's 72-byte
    # ceiling above (PasswordTooLongError → a clean 400), so everything inside
    # this bound gets the house error shape rather than a 422.
    #
    # Anything OUTSIDE the bound is a 422 from FastAPI's validation layer, whose
    # default body echoes the offending `input` — i.e. the plaintext password.
    # That is scrubbed app-wide in main.py's RequestValidationError handler.
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


@router.post("/me/password")
async def change_my_password(request: Request, body: ChangePasswordIn) -> dict[str, bool]:
    """Change the calling user's own password. Session auth, any role.

    Requires a real session user: this endpoint asks "prove you know the
    CURRENT password", which only means something for an account with a stored
    hash. A bearer-token caller (or the no-auth dev fallback) has no such
    account, so it gets a 401 rather than a confusing no-op. ``/me/status``
    answers those callers the same way.

    The current password is verified BEFORE the new one is validated: proving
    the credential is the authentication step, so a caller riding a borrowed
    cookie learns nothing about the password policy.

    Wrong guesses are throttled exactly as login's are. "Prove you know this
    password" is an online guessing oracle wherever it is offered, and this one
    sits behind a cookie an attacker may already have stolen — leaving it
    unthrottled would hand them the plaintext (and let them lock the analyst
    out) at thousands of attempts a minute. The lockout is checked BEFORE the
    bcrypt verify so a flood also can't pin the shared thread pool. The check
    also reserves the try in the same step, so a burst of concurrent requests
    gets at most the limit of bcrypt checks.
    """
    user = await current_user(request)
    if user is None:
        raise HTTPException(
            status_code=401,
            detail={
                "reason": "no_session",
                "hint": "A password change requires a signed-in session.",
            },
        )
    settings = request.app.state.settings
    caller_ip = client_ip(request, settings)
    throttle = auth_svc.password_change_throttle  # NOT login's — see store.auth
    try:
        # Entry checks the lock and reserves the try before the bcrypt await.
        with throttle.attempt(caller_ip, user.username) as slot:
            if not await auth_svc.verify_password(body.current_password, user.password_hash):
                if slot.failed():
                    _LOGGER.warning(
                        "password-change throttle engaged for user=%r from ip=%s",
                        user.username,
                        caller_ip,
                    )
                    # One record for the lock. The tried password never goes
                    # into it. The record fails open.
                    await write_admin_record(
                        request,
                        ACCOUNTS_AUDIT_SESSION,
                        "password_change_locked",
                        {
                            "user_id": user.id,
                            "username": user.username,
                            "address": caller_ip,
                            "cooldown_s": int(throttle.cooldown_s),
                        },
                        actor=actor_of(user),
                    )
                raise HTTPException(
                    status_code=400,
                    detail={"reason": "bad_credentials", "hint": "Current password is incorrect."},
                )
            slot.succeeded()
    except auth_svc.ThrottleRefusedError as refused:
        _LOGGER.warning(
            "password change locked out for user=%r from ip=%s (too many wrong "
            "current-password attempts)",
            user.username,
            caller_ip,
        )
        wait = max(1, math.ceil(refused.retry_after / 60))
        raise HTTPException(
            status_code=429,
            detail={
                "reason": "too_many_attempts",
                "hint": (
                    "Too many wrong current passwords. Try again in "
                    f"{wait} minute{'' if wait == 1 else 's'}."
                ),
            },
            # The same header as the sign-in 429 (routes_auth._locked_response).
            headers={"Retry-After": str(max(1, math.ceil(refused.retry_after)))},
        ) from None
    # A "change" to the same value used to succeed and retire the bootstrap
    # sidecar while the generated password stayed live (dogfood 2026-10-19,
    # H1-D4). The current password is proven above, so this reveals nothing.
    if body.new_password == body.current_password:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "password_unchanged",
                "hint": "The new password is the same as the current password. "
                "Enter a different password.",
            },
        )
    if len(body.new_password) < auth_svc.MIN_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "password_too_short",
                "hint": (
                    f"The password must be at least {auth_svc.MIN_PASSWORD_LENGTH} characters."
                ),
            },
        )
    async with request.app.state.db_sessionmaker() as db:
        try:
            await auth_svc.change_own_password(
                db,
                user.id,
                body.new_password,
                # Keep the tab the analyst is typing in signed in; drop the rest.
                keep_raw_token=request.cookies.get(auth_svc.SESSION_COOKIE),
            )
        except auth_svc.PasswordTooLongError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "reason": "password_too_long",
                    "hint": "The password is too long. Use 72 bytes or fewer.",
                },
            ) from exc
    # Only after the change actually landed: the startup log tells the operator
    # to change this password and delete the sidecar, so doing the second half
    # for them is what closes the loop. A no-op for every other account.
    clear_bootstrap_credential(settings, user.username)
    # Neither password goes into the record. The record fails open.
    await write_admin_record(
        request,
        ACCOUNTS_AUDIT_SESSION,
        "user_password_changed",
        {"user_id": user.id, "username": user.username},
        actor=actor_of(user),
    )
    return {"ok": True}


# ── Saved list views ──────────────────────────────────────────────────────────


class SavedViewOut(BaseModel):
    id: int
    screen: str
    name: str
    query: dict[str, Any]
    created_at: str | None = None


class SavedViewListOut(BaseModel):
    rows: list[SavedViewOut]


class SaveViewIn(BaseModel):
    screen: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=views_svc.NAME_MAX)
    # The screen's own filter state, opaque here on purpose — see the model.
    query: dict[str, Any] = Field(default_factory=dict)


def _view_out(row: Any) -> SavedViewOut:
    return SavedViewOut(
        id=int(row.id),
        screen=str(row.screen),
        name=str(row.name),
        query=dict(row.query_json or {}),
        created_at=row.created_at.isoformat() if row.created_at else None,
    )


async def _require_user(
    request: Request, hint: str = "Saved views belong to a signed-in user."
) -> Any:
    """The signed-in user, or a 401 in the house shape.

    A saved view belongs to a person, so there is no dev fallback here: a
    bearer-token caller and a no-auth dev session have no user row to own one.
    The Dashboard layout is the same, and passes its own ``hint``.
    """
    user = await current_user(request)
    if user is None:
        raise HTTPException(
            status_code=401,
            detail={
                "reason": "no_session",
                "hint": hint,
            },
        )
    return user


@router.get("/me/views", response_model=SavedViewListOut)
async def list_my_views(request: Request, screen: str | None = None) -> SavedViewListOut:
    """This user's saved views, oldest first, optionally for one screen."""
    user = await _require_user(request)
    async with request.app.state.db_sessionmaker() as db:
        rows = await views_svc.list_views(db, user.id, screen=screen or None)
    return SavedViewListOut(rows=[_view_out(r) for r in rows])


@router.post("/me/views", response_model=SavedViewOut)
async def save_my_view(request: Request, body: SaveViewIn) -> SavedViewOut:
    """Save the current filter set under a name. Re-saving a name replaces it."""
    user = await _require_user(request)
    if body.screen not in views_svc.SAVED_VIEW_SCREENS:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "unknown_screen",
                "hint": (
                    "screen accepts one of these values: "
                    f"{', '.join(views_svc.SAVED_VIEW_SCREENS)}."
                ),
            },
        )
    name = body.name.strip()
    if not name:
        raise HTTPException(
            status_code=400,
            detail={"reason": "empty_name", "hint": "A view needs a name."},
        )
    try:
        views_svc.validate_query(body.query)
    except views_svc.QueryTooLargeError as exc:
        raise HTTPException(
            status_code=400, detail={"reason": exc.reason, "hint": exc.hint}
        ) from exc
    async with request.app.state.db_sessionmaker() as db:
        try:
            row = await views_svc.upsert_view(
                db, user.id, screen=body.screen, name=name, query=body.query
            )
        except views_svc.TooManyViewsError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "reason": "too_many_views",
                    "hint": (
                        f"You can keep {views_svc.MAX_VIEWS_PER_USER} saved views. "
                        "Delete one first."
                    ),
                },
            ) from exc
    return _view_out(row)


@router.delete("/me/views/{view_id}")
async def delete_my_view(request: Request, view_id: StoreInt) -> dict[str, bool]:
    """Delete one of this user's views.

    Someone else's id is a 404, not a 403: the row is scoped out of existence
    for this caller, so probing ids reveals nothing about another analyst.
    """
    user = await _require_user(request)
    async with request.app.state.db_sessionmaker() as db:
        gone = await views_svc.delete_view(db, user.id, view_id)
    if not gone:
        raise HTTPException(status_code=404, detail={"reason": "not_found"})
    return {"ok": True}


# ── Dashboard layout (per user) ───────────────────────────────────────────────


class LayoutPanelIO(BaseModel):
    """One panel's slot. Strict integers: 1.5 columns and ``true`` are refused."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    x: StrictInt
    y: StrictInt
    w: StrictInt
    h: StrictInt


class DashboardLayoutIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    panels: list[LayoutPanelIO] = Field(max_length=64)


class DashboardLayoutOut(BaseModel):
    # None when the user keeps the shipped layout.
    panels: list[LayoutPanelIO] | None
    updated_at: str | None = None


_LAYOUT_HINT = (
    "A Dashboard layout belongs to a signed-in user. "
    "With authentication off, the browser keeps the layout."
)


def _layout_out(row: Any) -> DashboardLayoutOut:
    if row is None:
        return DashboardLayoutOut(panels=None)
    panels = layout_svc.sanitize_panels(row.panels_json)
    return DashboardLayoutOut(
        panels=[LayoutPanelIO(**p) for p in panels],
        updated_at=_iso_utc(row.updated_at) or None,
    )


@router.get("/me/dashboard-layout", response_model=DashboardLayoutOut)
async def get_my_dashboard_layout(request: Request) -> DashboardLayoutOut:
    """This user's Dashboard layout. ``panels`` is null for the shipped layout.

    A slot for a panel this build does not have is dropped on the way out.
    """
    user = await _require_user(request, hint=_LAYOUT_HINT)
    async with request.app.state.db_sessionmaker() as db:
        row = await layout_svc.get_layout(db, user.id)
    return _layout_out(row)


@router.put("/me/dashboard-layout", response_model=DashboardLayoutOut)
async def put_my_dashboard_layout(request: Request, body: DashboardLayoutIn) -> DashboardLayoutOut:
    """Keep this user's Dashboard layout, replacing the one before."""
    user = await _require_user(request, hint=_LAYOUT_HINT)
    slots: list[layout_svc.PanelSlot] = [
        {"id": p.id, "x": p.x, "y": p.y, "w": p.w, "h": p.h} for p in body.panels
    ]
    try:
        panels = layout_svc.validate_panels(slots)
    except layout_svc.LayoutInvalidError as exc:
        raise HTTPException(
            status_code=400, detail={"reason": exc.reason, "hint": exc.hint}
        ) from exc
    async with request.app.state.db_sessionmaker() as db:
        row = await layout_svc.put_layout(db, user.id, panels)
    return _layout_out(row)


@router.delete("/me/dashboard-layout")
async def delete_my_dashboard_layout(request: Request) -> dict[str, bool]:
    """Reset this user's Dashboard to the shipped layout.

    Idempotent: a user with no saved layout gets ``removed: false``.
    """
    user = await _require_user(request, hint=_LAYOUT_HINT)
    async with request.app.state.db_sessionmaker() as db:
        removed = await layout_svc.delete_layout(db, user.id)
    return {"ok": True, "removed": removed}


# ── Tour state (per user) ─────────────────────────────────────────────────────


class ToursStateIO(BaseModel):
    """The console's tour state: the global opt-out and the version of each
    tour the user saw. Strict types: ``"1"`` and ``true`` are no version."""

    model_config = ConfigDict(extra="forbid")

    off: StrictBool
    seen: dict[str, StrictInt]


_TOURS_HINT = (
    "Tour state belongs to a signed-in user. "
    "With authentication off, the browser keeps the tour state."
)


async def _tours_user_id(request: Request) -> int:
    """The user whose tour state this request reads and writes.

    A session user reads their own. A bearer token reads the state of the user
    who created it, so an automated check can open or skip a tour on purpose.
    With no user behind the request, the answer is the house 401, and the
    console keeps the state in the browser.
    """
    user = await current_user(request)
    if user is not None:
        return int(user.id)
    authz = request.headers.get("authorization", "")
    if authz.lower().startswith("bearer "):
        async with request.app.state.db_sessionmaker() as db:
            token = await auth_svc.check_api_token(db, authz[7:].strip())
        if token is not None:
            return int(token.created_by)
    raise HTTPException(status_code=401, detail={"reason": "no_session", "hint": _TOURS_HINT})


@router.get("/me/tours", response_model=ToursStateIO)
async def get_my_tours(request: Request) -> ToursStateIO:
    """This user's tour state. A user who saw no tour reads
    ``{"off": false, "seen": {}}``."""
    user_id = await _tours_user_id(request)
    async with request.app.state.db_sessionmaker() as db:
        state = await tours_svc.get_state(db, user_id)
    return ToursStateIO(**state)


@router.put("/me/tours", response_model=ToursStateIO)
async def put_my_tours(request: Request, body: ToursStateIO) -> ToursStateIO:
    """Replace this user's tour state whole.

    The body is capped at ``user_tours.MAX_BYTES`` (main._ROUTE_BODY_CAPS). A
    tour id or a version out of range, or more than ``user_tours.MAX_TOURS``
    tours, answers 400 ``invalid_tours_state`` and stores nothing.
    """
    user_id = await _tours_user_id(request)
    try:
        state = tours_svc.validate_state(body.model_dump())
    except tours_svc.ToursStateInvalidError as exc:
        raise HTTPException(
            status_code=400, detail={"reason": exc.reason, "hint": exc.hint}
        ) from exc
    async with request.app.state.db_sessionmaker() as db:
        stored = await tours_svc.put_state(db, user_id, state)
    return ToursStateIO(**stored)


# ── Upstream health (ES / LLM / PCAP) — drives the live status indicator ───────

_PCAP_PROBE_TTL_S = 300.0  # SSH is heavy; cache the PCAP probe between polls.
# ES + LLM probes are cheap HTTP, but the dashboard polls /health every ~30s and
# several tabs can poll at once — a short TTL keeps a burst of near-simultaneous
# polls from fanning out to the upstreams while still feeling live.
_HEALTH_PROBE_TTL_S = 15.0


class HealthComponentOut(BaseModel):
    ok: bool
    detail: str
    # "ok", "slow" or "down". A leg over its budget, or one that answered late,
    # is "slow" and never ok (fleet 2026-10-01, RA1).
    state: str = ""
    elapsed_ms: int | None = None
    # WHICH failure, when ok is False: "partial", "overloaded", "timeout",
    # "refused" (see soc_ai.webui.probes). Every surface used to hardcode
    # "<dep> not reachable", so a grid answering 429 — up, replying, shedding
    # load — sent the analyst off to check firewalls (dogfood 2026-08-14, D9).
    kind: str = ""
    # The audit leg only: the value of audit_fail_closed. A failing leg stops
    # each acknowledge, escalation and comment under fail-closed, and loses
    # the record under fail-open. The strip said "stops" in both settings
    # (review 2026-12-12, round 3).
    fail_closed: bool | None = None

    @model_serializer
    def _serialize(self) -> dict[str, Any]:
        """Carry ``kind`` only when the probe actually classified something.

        Presence then MEANS "this failure was identified", which is the contract
        the banner reads: a healthy component, an unclassified failure and a
        probe too old to classify are all indistinguishable on the wire, and all
        three correctly get the generic phrasing.
        """
        out: dict[str, Any] = {"ok": self.ok, "detail": self.detail}
        if self.kind:
            out["kind"] = self.kind
        if self.state:
            out["state"] = self.state
        if self.elapsed_ms is not None:
            out["elapsed_ms"] = self.elapsed_ms
        if self.fail_closed is not None:
            out["fail_closed"] = self.fail_closed
        return out


class HealthOut(BaseModel):
    es: HealthComponentOut
    llm: HealthComponentOut
    # The Security Onion web API. Not optional: it is the path every
    # acknowledge, escalate and case write travels, and the header pill it feeds
    # is the product's one always-on trust indicator. Leaving it out is what let
    # the pill say "connected" beside a card reporting a Security Onion timeout.
    so: HealthComponentOut
    pcap: HealthComponentOut | None = None  # only when pcap_enabled
    # The audit writes of this process: "ok", "degraded", "failing", or
    # "unknown" before the first write when soc-ai cannot read the facts of
    # the grid. Read from the logger's own record, never probed: a probe
    # would be a canary record in the hash chain. Under fail-closed a failing leg means each
    # acknowledge, escalation and comment stops, and on production the grid
    # refused every audit write for five days while the other four legs read
    # up (2026-12-12). None only when the app holds no audit logger.
    audit: HealthComponentOut | None = None
    # When the ES, LLM and Security Onion legs were last probed, and how old
    # that is. The legs are cached for a few seconds, and a cached "ok" read
    # as a live one (fleet 2026-10-01, RA1).
    checked_at: str | None = None
    age_s: float | None = None


async def _cached_pcap_probe(state: Any, settings: Settings) -> dict[str, Any]:
    """The pcap sensor probe result, TTL-cached (single-flight).

    Each probe is an ssh login to the sensor, bounded only by the ssh timeout,
    so concurrent polls against a cold cache must share ONE in-flight probe:
    result-only caching would fork one ssh child per dashboard tab, all pinned
    to a sensor that may already be the slow thing. The lock is separate from
    ``_health_probe_lock`` so a wedged sensor never holds up the ES/LLM/SO legs.
    """
    lock = getattr(state, "_pcap_probe_lock", None)
    if lock is None:
        lock = asyncio.Lock()
        state._pcap_probe_lock = lock
    async with lock:
        now = time.monotonic()
        cached = getattr(state, "_pcap_probe_cache", None)
        if cached is not None and now - cached[0] < _PCAP_PROBE_TTL_S:
            return cached[1]  # type: ignore[no-any-return]
        result = await probes.probe_pcap(settings)
        state._pcap_probe_cache = (now, result)
        return result


# Hard bound on ONE health probe leg. Without it, probe_es rides the ES
# client's own timeout+retry stack (~90s worst case with a down grid) — which
# made /health, the very endpoint the UI's degraded-mode banner keys off, the
# slowest thing on the page during an outage (dogfood 2026-08-05). It is the
# shared probe budget, so the pill, Test ES and the doctor wait the same time.
_HEALTH_PROBE_LEG_TIMEOUT_S = probes.PROBE_BUDGET_S

# A leg that answered but used more than this share of its budget is "slow",
# and slow is not ok. A size=1 search that takes 3 s on a grid whose real
# reads take 17 s is the grid stalling, and the pill said "connected" over it
# (fleet 2026-10-01, RA1).
_HEALTH_SLOW_SHARE = 0.6


async def _bounded_probe(coro: Any, dep: str, settings: Settings | None = None) -> dict[str, Any]:
    """One probe leg under the shared budget, with its state and its time.

    ``state`` is "ok", "slow" or "down". A leg that ran out of its budget is
    slow with kind "timeout", and a leg that answered late is slow with kind
    "slow". Neither is ok.
    """
    budget = min(_HEALTH_PROBE_LEG_TIMEOUT_S, probes.probe_budget_s(settings))
    started = time.monotonic()
    try:
        async with asyncio.timeout(budget):
            result: dict[str, Any] = dict(await coro)
    except TimeoutError:
        return {
            "ok": False,
            "kind": "timeout",
            "state": "slow",
            "elapsed_ms": int(budget * 1000),
            "detail": f"{dep} did not answer the probe in {budget:g} s. soc-ai treats it as down.",
        }
    elapsed = time.monotonic() - started
    result["elapsed_ms"] = int(elapsed * 1000)
    if not result.get("ok"):
        result["state"] = "down"
    elif elapsed > budget * _HEALTH_SLOW_SHARE:
        result.update(
            ok=False,
            kind="slow",
            state="slow",
            detail=(
                f"{dep} answered the probe in {elapsed:.1f} s. The budget is {budget:g} s. "
                "soc-ai treats it as slow."
            ),
        )
    else:
        result["state"] = "ok"
    return result


async def _cached_health_probes(state: Any, settings: Settings) -> dict[str, dict[str, Any]]:
    """The ES + LLM + Security Onion probe results, TTL-cached (single-flight).

    Both are cheap when healthy, but a 30s dashboard poll across several tabs
    would otherwise hit ES + the gateway every time; the short TTL collapses
    those into one probe per window. The LOCK matters as much as the TTL: with
    a down grid, N concurrent polls against a cold cache used to launch N
    parallel hanging probes (result-only caching has no single-flight), which
    ate the browser's connection budget exactly when the UI most needed
    /health to answer. Returns ``{"es": {...}, "llm": {...}, "so": {...}}``.

    The three legs run under one lock and one TTL on purpose: they feed a single
    indicator, so probing them on different clocks would let the pill's colour
    disagree with its own dropdown.
    """
    lock = getattr(state, "_health_probe_lock", None)
    if lock is None:
        lock = asyncio.Lock()
        state._health_probe_lock = lock
    async with lock:
        now = time.monotonic()
        cached = getattr(state, "_health_probe_cache", None)
        if cached is not None and now - cached[0] < _HEALTH_PROBE_TTL_S:
            return cached[1]  # type: ignore[no-any-return]
        result = {
            "es": await _bounded_probe(
                probes.probe_es(state.elastic, settings), "Elasticsearch", settings
            ),
            "llm": await _bounded_probe(probes.probe_llm(settings), "The LLM gateway", settings),
            "so": await _bounded_probe(
                probes.probe_so_api(getattr(state, "auth", None), settings),
                "Security Onion",
                settings,
            ),
        }
        state._health_probe_cache = (now, result)
        state._health_checked_at = datetime.now(tz=UTC)
        if cached is not None and _ok_flags(cached[1]) != _ok_flags(result):
            # A dependency flipped. The setup-health card reads a doctor run
            # cached for ten minutes, and it said "2 checks failing" beside a
            # pill that said "connected" (fleet 2026-10-01, RD5). Drop it so
            # the next poll runs the doctor against the state the pill shows.
            state._preflight_cache = None
        _note_dep_transitions(state, result)
        # The same results, kept past the recovery: a grid that stays
        # unreadable opens a stored gap, and the first good probe closes it.
        await grid_gap_probe.note_probe(state, result)
        return result


def _ok_flags(probed: dict[str, dict[str, Any]]) -> dict[str, bool]:
    return {dep: bool(res.get("ok")) for dep, res in probed.items()}


def health_ok_by_dependency(probed: dict[str, dict[str, Any]]) -> dict[str, bool]:
    """The live ES and Security Onion state, keyed by the agent-tools labels."""
    return {
        "Elasticsearch": bool(probed.get("es", {}).get("ok")),
        "Security Onion": bool(probed.get("so", {}).get("ok")),
    }


def _note_dep_transitions(state: Any, probed: dict[str, dict[str, Any]]) -> None:
    """Track when each dependency last flipped down, for status notifications.

    ``state._dep_down_since`` maps dep name -> naive-UTC datetime of the flip.
    Kept in process memory on purpose: a restart re-probes within one TTL and
    re-detects a still-down dep, and notification ids stay stable across polls
    within an outage (client-side dismissal keys on the id).

    ``state._dep_down_kind`` carries the CURRENT failure class beside it, so the
    bell can say which trouble this is. It is refreshed on every probe rather
    than pinned at the flip: a grid that starts refusing connections and comes
    back shedding load is one outage (same id, same dismissal) whose entry
    should stop saying "unreachable" the moment it is answering again.
    """
    down_since = getattr(state, "_dep_down_since", None)
    if down_since is None:
        down_since = {}
        state._dep_down_since = down_since
    down_kind = getattr(state, "_dep_down_kind", None)
    if down_kind is None:
        down_kind = {}
        state._dep_down_kind = down_kind
    for dep, res in probed.items():
        if res.get("ok"):
            down_since.pop(dep, None)
            down_kind.pop(dep, None)
            continue
        down_kind[dep] = str(res.get("kind") or "")
        if dep not in down_since:
            down_since[dep] = auth_svc.utcnow()


def _audit_component(state: Any, settings: Settings) -> dict[str, Any] | None:
    """The ``audit`` leg of /health, from the audit logger's write record."""
    from soc_ai.audit.write_health import AuditWriteHealth  # noqa: PLC0415 - lazy

    if is_demo(settings):
        # The demo has no real grid to write to. A failed write there is the
        # demo working as designed, like the other legs. The fake grid of the
        # interactive demo keeps the records in the view of the copy.
        return {
            "ok": True,
            "state": "ok",
            "detail": (
                "This is the demo. The audit records of your actions stay in your copy."
                if interactive(settings)
                else "This is the demo. soc-ai writes no audit record to a grid."
            ),
        }
    record = getattr(getattr(state, "audit", None), "write_health", None)
    if not isinstance(record, AuditWriteHealth):
        return None
    # A change of this leg drops the cached doctor run in _cached_preflight,
    # with or without a read of /health.
    leg = record.component()
    leg["fail_closed"] = bool(settings.audit_fail_closed)
    return leg


def _so_leg(state: Any, leg: dict[str, Any]) -> dict[str, Any]:
    """The Security Onion leg, degraded while soc-ai holds a record of a refused write.

    The probe reads GET /api/info, and the API can answer it while it
    refuses each write. The review of 2026-12-12, round 3, saw the next step
    "Open Status to see the state of Security Onion." lead to a green "Up"
    row. Two records of soc-ai say that the grid refused the writes:

    * the record of the writes (:class:`soc_ai.tools.write_exec.GridWriteRecord`).
      Each write path notes its result there, and the next write that
      Security Onion takes closes it. Before, only the pause below made the
      row degraded, so a manual write that Security Onion refused left the
      row green (F13).
    * the write pause of auto-triage
      (:class:`soc_ai.webui.autotriage_health.WritePause`), while Continuous
      Auto-Investigate and automatic acknowledge are on. Only a scheduled sweep
      closes an idle pause. With Auto-Investigate off, the pause stayed open and
      the row stayed degraded until a restart (recheck of round 3).

    The detail states the record first, in the past tense, then the pause.
    ``kind`` is ``writes_refused`` when Security Onion refused a write of the
    record, and ``writes_unconfirmed`` when each write of it can have landed.
    It is ``writes_paused`` for a pause with no record, because the pause does
    not hold whether Security Onion refused the write or did not answer it.
    A leg that the probe found down stays down. Reads the slots with
    ``getattr``, so a read creates nothing.
    """
    from soc_ai.tools.write_exec import GRID_RECORD_ATTR, GridWriteRecord  # noqa: PLC0415 - lazy
    from soc_ai.webui.autotriage import _STATE_ATTR  # noqa: PLC0415 - lazy
    from soc_ai.webui.autotriage_health import (  # noqa: PLC0415 - lazy
        _WRITE_CAUSE_WORDS,
        WRITE_CAUSE_GRID,
    )

    if not leg.get("ok"):
        return leg
    record = getattr(state, GRID_RECORD_ATTR, None)
    refused = record.sentence() if isinstance(record, GridWriteRecord) else ""
    pause = getattr(getattr(state, _STATE_ATTR, None), "write_pause", None)
    since = getattr(pause, "pause_since", None)
    settings = getattr(state, "settings", None)
    scheduled = bool(getattr(settings, "auto_triage_schedule_enabled", False))
    # With automatic acknowledge off, the jobs row and the Auto-Investigate panel
    # state no pause (routes_autotriage), so this row states none either.
    auto_ack = bool(getattr(settings, "auto_ack_fp_enabled", False))
    paused = (
        scheduled
        and auto_ack
        and since is not None
        and getattr(pause, "cause", None) == WRITE_CAUSE_GRID
    )
    if not refused and not paused:
        return leg
    sentences = [refused] if refused else []
    # The console says that a write failed only for a known refusal, and that
    # Security Onion did not confirm it only for a write that can have landed
    # (panel of 1.6.2, F10).
    if not refused:
        kind = "writes_paused"
    elif isinstance(record, GridWriteRecord) and record.refused > 0:
        kind = "writes_refused"
    else:
        kind = "writes_unconfirmed"
    if paused:
        if not refused:
            at = f" at {since.astimezone(UTC):%Y-%m-%d %H:%M} UTC" if since else ""
            sentences.append(f"{_WRITE_CAUSE_WORDS[WRITE_CAUSE_GRID]}{at}.")
        sentences.append("soc-ai paused automatic acknowledge.")
    sentences.append("The API answers the health check.")
    return {
        **leg,
        "ok": False,
        "state": "degraded",
        "kind": kind,
        "detail": " ".join(sentences),
    }


def _audit_signature(state: Any) -> tuple[str, str, bool, str] | None:
    """The signature of the audit write record, or None with no write record."""
    from soc_ai.audit.write_health import AuditWriteHealth  # noqa: PLC0415 - lazy

    record = getattr(getattr(state, "audit", None), "write_health", None)
    return record.signature() if isinstance(record, AuditWriteHealth) else None


def _egress_signature(settings: Settings) -> str | None:
    """The rows of the Egress policy page and the gateway host, as one value.

    The whole row counts, with its detail: only the detail names the model.
    None when the page has no rows to give, as the egress row of the doctor
    then says that the posture is unavailable.
    """
    try:
        from soc_ai.api.webui.routes_config import (  # noqa: PLC0415 - lazy
            _egress_destinations,
            gateway_host,
        )

        return repr((_egress_destinations(settings), gateway_host(settings)))
    except Exception:
        _LOGGER.warning("preflight: the egress settings were not read", exc_info=True)
        return None


@router.get("/health", response_model=HealthOut)
async def health(
    request: Request,
    settings: Settings = Depends(get_settings_dep),
) -> HealthOut:
    """Live status of the upstreams the UI depends on. ES, the model gateway and
    the Security Onion web API are cheap HTTP probes (short-TTL cached); PCAP
    (heavy SSH) is cached longer. The audit leg reads the audit logger's own
    write record, with no probe. Secret-free."""
    state = request.app.state
    probed = await _cached_health_probes(state, settings)
    checked = getattr(state, "_health_checked_at", None)
    out = HealthOut(
        es=HealthComponentOut(**probed["es"]),
        llm=HealthComponentOut(**probed["llm"]),
        so=HealthComponentOut(**_so_leg(state, probed["so"])),
        checked_at=(
            checked.isoformat().replace("+00:00", "Z") if isinstance(checked, datetime) else None
        ),
        age_s=(
            round((datetime.now(tz=UTC) - checked).total_seconds(), 1)
            if isinstance(checked, datetime)
            else None
        ),
    )
    if settings.pcap_enabled:
        out.pcap = HealthComponentOut(**await _cached_pcap_probe(request.app.state, settings))
    audit = _audit_component(state, settings)
    if audit is not None:
        out.audit = HealthComponentOut(**audit)
    return out


# ── Grid gaps: the hours soc-ai could not read the grid ─────────────────────


class GridGapOut(BaseModel):
    """One gap in the grid-gap ledger (``soc_ai.store.grid_gaps``)."""

    id: int
    # probe: the health probe found the grid unreadable. sweep: the grid
    # answered, and the profile sweep found one plane dark on most hosts.
    # operator: an operator recorded a gap soc-ai did not see.
    source: str
    # The dimension of a sweep gap. None for a probe gap.
    plane: str | None = None
    started_at: str
    # None while the gap is open.
    ended_at: str | None = None
    open: bool
    # The length in seconds. An open gap counts up to now.
    duration_s: int
    detail: str = ""
    # The hits this gap wrote that nobody marked benign yet. The strip offers
    # "Review N hits in this gap" when it is above zero. 0 for an open gap,
    # whose hours are not known yet. See soc_ai.hunting.gap_recovery.
    hits_to_review: int = 0


class GridGapsOut(BaseModel):
    since: str
    until: str
    gaps: list[GridGapOut]


# The window GET /grid/gaps reads when the caller names none, and the widest
# it reads.
_GAPS_DEFAULT_WINDOW = timedelta(days=7)
_GAPS_MAX_WINDOW = timedelta(days=366)


def _gap_moment(raw: str | None, *, name: str) -> datetime | None:
    """An ISO-8601 bound as aware UTC. A naive value is UTC. A bad value is a 400."""
    if raw is None or not raw.strip():
        return None
    try:
        value = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise api_error(
            400,
            "bad_time",
            f"{name} must be an ISO 8601 timestamp, for example 2026-10-19T00:00:00Z.",
        ) from exc
    # A time before 1970 or past the calendar in UTC overflowed in the window
    # arithmetic, and the route answered 500 (review 2026-12-12, finding 7).
    if not time_in_range(value):
        raise api_error(400, "bad_time", f"{name} is out of range. {TIME_HINT}")
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _z(value: datetime) -> str:
    aware = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _gap_out(row: Any, *, now: datetime, hits_to_review: int = 0) -> GridGapOut:
    """One ledger row as the API states it."""
    return GridGapOut(
        id=int(row.id),
        source=str(row.source),
        plane=row.plane,
        started_at=_z(row.started_at),
        ended_at=_z(row.ended_at) if row.ended_at is not None else None,
        open=row.ended_at is None,
        duration_s=int(gaps_svc.gap_hours(row, now=now) * 3600),
        detail=str(row.detail or ""),
        hits_to_review=hits_to_review,
    )


@router.get("/grid/gaps", response_model=GridGapsOut)
async def list_grid_gaps(
    request: Request,
    since: Annotated[
        str | None,
        Query(description="The start of the window, as ISO-8601. The default is 7 days ago."),
    ] = None,
    until: Annotated[
        str | None,
        Query(description="The end of the window, as ISO-8601. The default is now."),
    ] = None,
) -> GridGapsOut:
    """The grid gaps that overlap the window, oldest first.

    A gap is a span of hours the grid held no readable data for soc-ai. Each
    page that counts over a window shows these gaps, so a blind window does
    not read as a quiet one. The read uses the store only. It works while the
    grid is down.
    """
    now = datetime.now(UTC)
    hi = _gap_moment(until, name="until") or now
    lo = _gap_moment(since, name="since") or hi - _GAPS_DEFAULT_WINDOW
    if lo >= hi:
        raise api_error(400, "bad_time", "since must be before until.")
    lo = max(lo, hi - _GAPS_MAX_WINDOW)
    from soc_ai.hunting import gap_recovery  # noqa: PLC0415 - lazy

    settle = gaps_svc.settle_of(request.app.state.settings)
    async with request.app.state.db_sessionmaker() as db:
        rows = await gaps_svc.overlapping(db, since=lo, until=hi)
        # A closed gap counts the hits it wrote. An open gap has no end, and
        # its settle margin has not started.
        to_review = {
            int(row.id): len(await gap_recovery.hits_in_gap(db, row, settle=settle, now=now))
            for row in rows
            if row.ended_at is not None
        }
    return GridGapsOut(
        since=_z(lo),
        until=_z(hi),
        gaps=[_gap_out(row, now=now, hits_to_review=to_review.get(int(row.id), 0)) for row in rows],
    )


# ── Preflight (cached doctor checks minus fitness) — Dashboard setup-health ─
#
# The Wave-1 `soc-ai doctor` checks, reachable from the app itself: a closed
# projection any authenticated caller may read (DossierSweepHealthOut
# precedent, routes_dossier.py), plus an admin-only row-level detail. Fitness
# (worst-case ~130s, _FITNESS_TIMEOUT_S) is excluded — run_doctor's slowest
# remaining check is upstream reachability at _REACH_TIMEOUT_S=15s, and the
# gather runs concurrently, so a cold-cache first hit costs at most ~15s. That
# is fine for a background poll (the Dashboard card polls every 5 minutes)
# and never acceptable for a page load, which is why it is TTL-cached below.

_PREFLIGHT_TTL_S = 600.0  # 10 minutes: the checks hit SO/ES/the gateway, and
# the FE polls every 5 minutes, so this amortizes to about one real doctor run
# per two poll cycles instead of one per poll.


class PreflightSummaryOut(BaseModel):
    """Closed preflight projection any authenticated caller may read.

    ``extra="forbid"`` so a refactor can't quietly widen this past the four
    fields the Dashboard card is allowed to see — row-level detail (names,
    hints) is admin-only, via :class:`PreflightDetailOut`.
    """

    model_config = ConfigDict(extra="forbid")

    status: Literal["green", "degraded"]
    failing: int
    warned: int
    checked_at: str


class PreflightRowOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    status: str
    detail: str
    hint: str = ""


class PreflightDetailOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rows: list[PreflightRowOut]
    checked_at: str


async def _cached_preflight(request: Request, *, refresh: bool) -> tuple[list[CheckResult], str]:
    """The doctor checks (minus fitness), TTL-cached on app state (single-flight).

    Mirrors :func:`_cached_health_probes` exactly, including why the LOCK
    matters as much as the TTL: without it, several concurrent pollers hitting
    a cold or just-expired cache would each launch their own full doctor
    gather (worst case ~15s apiece, hitting SO/ES/the gateway every time)
    instead of collapsing onto one run. ``refresh=True`` (the detail route's
    ``?refresh=true``) bypasses a fresh-enough cache on purpose, for an
    explicit "recheck now" action; either way the result is re-cached so the
    TTL clock restarts from the run that actually happened.
    """
    state: Any = request.app.state
    settings = get_settings_dep(request)

    # Third instance of the demo false-alarm class already hotfixed for
    # probe_llm (soc_ai/webui/probes.py:226-233) and probe_model_fitness
    # (soc_ai/webui/probes.py:828-841): every check that reaches an upstream
    # would hit the egress guard and FAIL unconditionally — demo mode —
    # replayed fixtures, no live upstreams; the egress guard's refusal is the
    # demo working as designed, not degradation. Short-circuit before the
    # lock/doctor with a synthetic green result, cached normally so the TTL
    # machinery stays uniform.
    if is_demo(settings):
        now = time.monotonic()
        checked_at = datetime.now(tz=UTC).isoformat()
        result: tuple[list[CheckResult], str] = ([], checked_at)
        # Never actually read back: every future call re-hits this same
        # is_demo branch and returns before reaching the cache read further
        # down. Written anyway only so `_preflight_cache` holds the same
        # (monotonic-time, result) shape whether or not the branch above ran.
        state._preflight_cache = (now, result)
        return result

    lock = getattr(state, "_preflight_lock", None)
    if lock is None:
        lock = asyncio.Lock()
        state._preflight_lock = lock
    async with lock:
        now = time.monotonic()
        cached = getattr(state, "_preflight_cache", None)
        # Two concurrent ?refresh=true admins each pass the `not refresh` gate
        # and both re-run the doctor (serialized by the lock, not deduped) —
        # accepted: the route is admin-gated and the double-run is bounded by
        # however many admins click "recheck now" at once, not open to the
        # public.
        # The audit rows of the doctor read the write record of the server.
        # A cached run whose record had another state contradicts the audit
        # leg of /health: the walk of 2026-12-12 saw "each audit write fails"
        # beside a leg that said the writes succeeded, for minutes. So each
        # change of the audit state (failing, degraded, ok, unknown, the kind
        # of a degraded leg, the first write and the failure class) runs the
        # doctor again.
        audit_now = _audit_signature(state)
        same_audit = getattr(state, "_preflight_audit_state", audit_now) == audit_now
        # A reload of the threat feeds runs the doctor again too, so the row
        # states the set that the app uses now.
        feed_load = getattr(getattr(state, "feed_reloader", None), "last", None)
        same_feeds = getattr(state, "_preflight_feed_load", feed_load) is feed_load
        # A change of the egress settings runs the doctor again. Diagnostics
        # kept the old "zero egress" line for up to 10 minutes beside an Egress
        # policy page that reads the live settings (panel of 1.6.2, F11). The
        # settings change live, so the value is read before the doctor runs.
        egress_now = _egress_signature(settings)
        same_egress = getattr(state, "_preflight_egress", egress_now) == egress_now
        if (
            not refresh
            and cached is not None
            and same_egress
            and same_audit
            and same_feeds
            and now - cached[0] < _PREFLIGHT_TTL_S
        ):
            return cached[1]  # type: ignore[no-any-return]
        # The server's own audit write record: the CLI doctor cannot read it.
        write_health = getattr(getattr(state, "audit", None), "write_health", None)
        rows = await run_doctor(
            settings, include_fitness=False, write_health=write_health, feed_load=feed_load
        )
        checked_at = datetime.now(tz=UTC).isoformat()
        result = (rows, checked_at)
        state._preflight_cache = (now, result)
        state._preflight_audit_state = audit_now
        state._preflight_feed_load = feed_load
        state._preflight_egress = egress_now
        return result


@router.get("/health/preflight", response_model=PreflightSummaryOut)
async def health_preflight(request: Request) -> PreflightSummaryOut:
    """Closed setup-health summary for any authenticated caller.

    Backs the Dashboard's persistent setup-health card. ``degraded`` iff any
    check FAILed; WARN rows are counted but never flip the status (the same
    exit_code semantics ``soc-ai doctor`` uses on the CLI). INFO rows are
    excluded from both counts.

    Latency: a cold cache runs the full doctor gather concurrently, so
    worst-case first-hit latency is ~``_REACH_TIMEOUT_S`` (15s) — the slowest
    check still included once fitness is excluded. That is fine for a
    background poll and never acceptable for a page load; the FE polls this
    every 5 minutes, and ``_PREFLIGHT_TTL_S`` (10 minutes) amortizes it to
    roughly one real doctor run per two poll cycles.
    """
    rows, checked_at = await _cached_preflight(request, refresh=False)
    graded = [r for r in rows if r.status in ("PASS", "WARN", "FAIL")]
    failing = sum(1 for r in graded if r.status == "FAIL")
    warned = sum(1 for r in graded if r.status == "WARN")
    return PreflightSummaryOut(
        status="degraded" if failing else "green",
        failing=failing,
        warned=warned,
        checked_at=checked_at,
    )


@router.get(
    "/health/preflight/detail",
    response_model=PreflightDetailOut,
    dependencies=[Depends(require_admin_api)],
)
async def health_preflight_detail(request: Request, refresh: bool = False) -> PreflightDetailOut:
    """Admin-only row-level detail behind the summary above.

    ``?refresh=true`` bypasses the TTL cache for an explicit "recheck now"
    action; otherwise it serves the same cached rows the summary reads.
    """
    rows, checked_at = await _cached_preflight(request, refresh=refresh)
    return PreflightDetailOut(
        rows=[
            PreflightRowOut(name=r.name, status=r.status, detail=r.detail, hint=r.hint)
            for r in rows
        ],
        checked_at=checked_at,
    )


class AboutOut(BaseModel):
    version: str
    # The source commit, when the build or the deploy recorded one. Null on a
    # build that recorded none: a version alone cannot name an unreleased build.
    commit: str | None = None
    repo_url: str
    license: str
    update_check_enabled: bool
    general_chat_enabled: bool
    sigma_authoring_enabled: bool


class ChangedSettingsOut(BaseModel):
    """The names of the changed settings. Names only: never a value."""

    names: list[str]


class UpdateCheckOut(BaseModel):
    enabled: bool
    ok: bool = False
    current_version: str
    latest_version: str | None = None
    update_available: bool = False
    detail: str


@router.get("/about", response_model=AboutOut)
async def about(settings: Settings = Depends(get_settings_dep)) -> AboutOut:
    """Static build metadata for the About panel and the sidebar version line.

    Readable by any authenticated user; reaches no upstream and carries no
    secret. Whether the update check is available is reported so the UI can show
    the button only when an admin has opted in.

    ``general_chat_enabled`` rides along for the same reason, one screen earlier:
    the Dashboard mounts before it has any other way to learn the feature is off,
    so without this flag a disabled deployment would render the Ask box and then
    fail the first request an analyst made — an error on the landing screen of a
    deployment that turned the feature off deliberately.

    ``sigma_authoring_enabled`` rides along the same way for the detection-bridge
    "Draft detection" affordance (Investigation / hunt-finding screens): off by
    default, so the SPA hides the button rather than rendering one whose first
    click is a guaranteed 403.

    ``commit`` is the ``SOC_AI_COMMIT`` setting, else the value the image
    stamped. The range ran unreleased main as "1.5.2", the box has no version
    control tool, and nobody could tell which build ran (range dogfood,
    2026-10-05).
    """
    return AboutOut(
        version=__version__,
        commit=(settings.soc_ai_commit or "").strip() or __commit__,
        repo_url=updates_svc.REPO_URL,
        license=updates_svc.LICENSE,
        update_check_enabled=settings.update_check_enabled,
        general_chat_enabled=settings.general_chat_enabled,
        sigma_authoring_enabled=settings.sigma_authoring_enabled,
    )


def _holds_secret(annotation: Any) -> bool:
    """Whether a field annotation is ``SecretStr``, or a union or a list with it."""
    return annotation is SecretStr or any(_holds_secret(a) for a in get_args(annotation))


# Stamps of the deploy, which no operator chooses. The report has a line for the commit.
_BUILD_STAMPS = frozenset({"soc_ai_commit"})


def changed_setting_names(settings: Settings) -> list[str]:
    """The settings whose live value differs from the code default, by name.

    Three groups stay out. A build stamp is no choice of the operator. A setting
    with no code default has nothing to differ from. A secret stays out because its
    name in the list would tell every signed-in user which secrets the operator set,
    and only an admin reads that.
    An empty value and no value count as equal: ``.env.example`` ships bare keys.
    """
    names: list[str] = []
    for name, field in Settings.model_fields.items():
        if name in _BUILD_STAMPS or field.is_required() or _holds_secret(field.annotation):
            continue
        default = field.get_default(call_default_factory=True)
        live = getattr(settings, name)
        if live == default or (live in (None, "", []) and default in (None, "", [])):
            continue
        names.append(name)
    return sorted(names)


@router.get("/about/changed-settings", response_model=ChangedSettingsOut)
async def about_changed_settings(
    settings: Settings = Depends(get_settings_dep),
) -> ChangedSettingsOut:
    """The names of the settings that differ from their default, for a test report.

    Readable by any authenticated user, like ``/about``. It carries no value, so
    no address, host name or key can be in the answer. The console reads it for
    "Copy test report" in the Help menu.
    """
    return ChangedSettingsOut(names=changed_setting_names(settings))


@router.post(
    "/updates/check",
    response_model=UpdateCheckOut,
    dependencies=[Depends(require_admin_api)],
)
async def check_updates(settings: Settings = Depends(get_settings_dep)) -> UpdateCheckOut:
    """Manually compare the running version against the latest GitHub release.

    Admin-only and opt-in: off by default (no network I/O), never raises, and
    sends nothing about the deployment. See :func:`soc_ai.webui.updates.check_for_update`.
    """
    result = await updates_svc.check_for_update(settings)
    return UpdateCheckOut(**result)
