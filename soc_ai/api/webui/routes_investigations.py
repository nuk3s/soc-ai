"""Investigation list/detail/cancel/delete/rehunt/request-more-info endpoints."""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import math
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from soc_ai.api.bounds import StoreInt, StoreTime
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.security import identify_caller
from soc_ai.api.webui import (
    _event_timeline,
    _timeline,
    action_rules,
    routes_entity,
    routes_hunts,
)
from soc_ai.api.webui import failed_facts as failed_facts_svc
from soc_ai.api.webui._archive_out import ArchiveStateOut, archive_out
from soc_ai.api.webui._campaign_link import CampaignLinkOut, investigation_link_for, link_for
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._shared import (
    _ago,
    _iso_utc,
    _iso_z,
    _sev,
    _verdict,
    require_admin_api,
    router,
)
from soc_ai.api.webui._timeline import (
    CaseRefOut,
    InvestigationOut,
    InvMetaOut,
    StandingAnalystVerdictOut,
    SupersededRunOut,
    _alert_meta,
    _build_actions,
    _build_oracle,
    _build_timeline,
    _chat_msg_out,
    _collect_reasoning,
    _entity_graph,
    _graph_scope,
    _host_signals,
    action_tool_names,
)
from soc_ai.api.webui.routes_alerts import (
    CitationCountOut,
    _citation_count,
    _es_api_error_http,
    _grid_unavailable,
)
from soc_ai.campaigns import case as campaign_case
from soc_ai.campaigns import finding_names, threat_parts
from soc_ai.campaigns import service as campaign_svc
from soc_ai.campaigns.facts import chunked
from soc_ai.config import Settings
from soc_ai.demo import model as demo_model
from soc_ai.demo.guard import actions_closed, is_demo
from soc_ai.hunting.step_words import current_activity
from soc_ai.secret_scrub import scrub_secrets, scrub_value
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.so_client.fields import NOTICE_DATASET
from soc_ai.store import archive as archive_store
from soc_ai.store import authorized_activity as authorized_svc
from soc_ai.store import chat as chat_svc
from soc_ai.store import escalations as esc_svc
from soc_ai.store import event_at as event_at_rule
from soc_ai.store import first_line as first_line_svc
from soc_ai.store import host_machines, rule_marks
from soc_ai.store import investigations as inv_svc
from soc_ai.store.auth import utcnow
from soc_ai.store.models import Hunt, Investigation
from soc_ai.tools.get_alert_context import HOST_ALERTS_GAP_KEY
from soc_ai.triage_models import IMPACT_ORDER, is_pipeline_fallback, stored_impact
from soc_ai.webui import (
    anchor_check,
    case_links,
    finding_promotion,
    hunt_manager,
    needs_you_clear,
    needs_you_handled,
    no_answer,
    pair_cases,
)
from soc_ai.webui import related as related_svc

_LOGGER = logging.getLogger(__name__)

# ── Investigations ─────────────────────────────────────────────────────────

# The statuses the backend actually writes: running | complete | error |
# cancelled | interrupted. (The frontend union also lists a legacy "awaiting"
# that is never produced.) DERIVED from the store's tuple, not a second copy of
# it — the same tuple drives the SQL display-status CASE and this route's filter
# validation, so a status added there reaches the renderer and the filter
# together instead of leaving them to disagree about a value only one knows.
_STATUS = frozenset(inv_svc.DISPLAY_STATUSES)

# A search term longer than this is not a search, it is a payload. The columns
# it matches are a 512-char rule name and two address strings.
#
# REFUSED, not truncated. Truncating turns a substring match into a match on a
# PREFIX of what was typed, so the answer is a superset of the question — the
# screen renders rows that do not contain the search term and the header count
# agrees with them. A list quietly answering a different question is the exact
# failure this endpoint exists to have stopped doing.
_SEARCH_MAX = 200


def _note_or_none(value: object) -> str | None:
    """A validator note worth showing, or None.

    Models write the STRING "null" when they have nothing to say, and the page
    rendered "Post-validator override — null" as if that were a note.
    """
    text = str(value or "").strip()
    return text if text and text.lower() not in {"null", "none", "n/a", "nothing"} else None


def _row_status(inv: Investigation) -> str:
    """Effective display status for an investigation row.

    An unknown stored status falls back to 'error' (never silently 'complete'),
    and a finished run that produced NO verdict is reported as 'error' — it never
    reached a triage decision, so labelling it 'complete' would be a lie (the
    verdict shows 'untriaged'). A real verdict — including needs_more_info — keeps
    the stored status.

    The SQL twin is :func:`~soc_ai.store.investigations._display_status_sql`,
    which the Status filter runs on so the filter and the badge cannot part
    company; a differential test asserts the two agree row for row.
    """
    status = inv.status if inv.status in _STATUS else "error"
    if status == "complete" and not (inv.verdict or "").strip():
        return "error"
    return status


def _reached_no_verdict(inv: Investigation) -> bool:
    """This run ended in a failure state and produced no verdict.

    The Python twin of :func:`~soc_ai.store.investigations.failed_triage_sql`,
    kept beside :func:`_row_status` because it is that function's result plus
    the same blank-verdict test. One predicate behind the row flag, the dismiss
    guard and the SQL filter, so a run the Dashboard counts is a run the
    operator can clear.
    """
    return _row_status(inv) == "error" and not (inv.verdict or "").strip()


def _dismissed_by(inv: Investigation) -> str | None:
    """The actor of the Dismiss of a failed run, or None.

    None with no Dismiss, and on a row dismissed before migration 0077: that
    row has the time and no actor.
    """
    if inv.error_dismissed_at is None:
        return None
    return inv.error_dismissed_by or None


def _subject_type(inv: Investigation) -> str:
    """What this run investigated: ``"hunt"`` or ``"alert"``.

    Read off the stored subject (migration 0050), so a legacy row and an alert
    row both read ``"alert"``. Distinct from ``kind``, which says where the run
    came from and is unchanged: a run can be kind ``lead`` and subject type
    ``hunt``.
    """
    subject = getattr(inv, "subject_json", None)
    return "hunt" if isinstance(subject, dict) and subject.get("type") == "hunt" else "alert"


def _finding_focus_ids(inv: Investigation, hunt: Hunt | None) -> list[str] | None:
    """The document ids of the finding that a finding run judges, or None.

    None for an alert run, a lead run, an older run that judged the whole
    hunt, and a run whose hunt is gone. The Event timeline of such a run keeps
    every subject document. A finding run lists only the documents of its own
    finding and the documents that its verdict cites.
    """
    from soc_ai.hunting.findings import finding_document_ids  # noqa: PLC0415 - lazy

    subject = getattr(inv, "subject_json", None)
    ordinal = getattr(inv, "finding_ordinal", None)
    if not isinstance(subject, dict) or subject.get("judges") != "finding":
        return None
    if hunt is None or ordinal is None:
        return None
    findings = routes_hunts._hunt_report(hunt).get("findings") or []
    if not (0 <= int(ordinal) < len(findings)) or not isinstance(findings[int(ordinal)], dict):
        return None
    return finding_document_ids(findings[int(ordinal)])


def _subject_out(inv: Investigation, hunt: Hunt | None) -> dict[str, Any] | None:
    """The subject the drawer reads, or None for an alert subject.

    Served from the row, not rebuilt: the hunt row carries no foreign key and
    may be deleted, and the subject is a record of what THIS run read. The
    hunt's objective is topped up from the hunt when the row is still there and
    the stored record has none (a legacy hunt-subject row).
    """
    stored = getattr(inv, "subject_json", None)
    if not isinstance(stored, dict) or stored.get("type") != "hunt":
        return None
    out = dict(stored)
    if hunt is not None and not out.get("objective"):
        out["objective"] = hunt.objective
    return out


class InvestigationReadOut(InvestigationOut):
    """One investigation as ``GET /investigations/{id}`` answers it.

    ``archived`` is the archive state, or null. The record page states it and
    offers Restore.
    """

    archived: ArchiveStateOut | None = None


class RowHandledOut(BaseModel):
    """The newest action that a person applied to an investigation (review 2 B6).

    ``action`` is ``escalated``, ``acknowledged``, ``commented`` or
    ``dismissed``. ``at`` is the time of the press, ISO-8601 UTC, or None on an
    older record. ``caseId`` names the case of an escalate or a comment. The
    list showed no sign that a person had escalated an investigation.
    """

    action: str
    at: str | None = None
    caseId: str | None = None
    # The user name of the person who pressed. With authentication on it is
    # the user of the session. None on a record that names no one.
    by: str | None = None


# The word of the list for each tool of a recommended action.
_HANDLED_WORD = {
    "escalate_to_case": "escalated",
    "ack_alert": "acknowledged",
    "add_case_comment": "commented",
}


class InvestigationRowOut(BaseModel):
    id: str
    name: str
    kind: str
    # What the run investigated (migration 0050): "alert" or "hunt". `kind`
    # says where the run came from and does not change.
    subjectType: str = "alert"
    verdict: str
    conf: float | None = None
    host: str
    # Destination IP — paired with ``host`` (the source) so the list shows the
    # full source → destination flow, not just one end.
    dst: str | None = None
    # The machine the alert fired on (migration 0039). A host-log alert has no
    # destination, so the list names the machine and says "host log" in place
    # of an address and a dash. None on a legacy row.
    hostName: str | None = None
    status: str
    # The time when soc-ai started this run: the relative words and the ISO
    # time. Support for the analyst. The list states the event time first.
    when: str
    ts: str = ""
    # The time of the event that this run judges (migration 0072), ISO UTC,
    # and the relative words that ``when`` uses. The window, the order and
    # the When column of the list read it (owner, 2026-11-15).
    eventAt: str = ""
    eventWhen: str = ""
    chatCount: int = 0
    # The alert this run investigated — lets the UI cluster retries of the SAME
    # alert so errored/cancelled re-runs nest under the one that produced a verdict.
    alertId: str = ""
    # The canonical run for its alert: the latest COMPLETE run, else the latest of
    # any status. The UI surfaces this row and tucks the rest away as "earlier runs".
    isPrimary: bool = True
    # True when this run's verdict is a pipeline-failure fallback (E1.2) — a
    # needs_more_info the pipeline never actually reasoned to (model truncation,
    # gateway 5xx). The list renders it as a distinct "pipeline error — retry"
    # chip (not the amber Needs-info pill), makes it filterable, and the Dashboard
    # excludes it from the Needs-info KPI.
    fallback: bool = False
    # This run ended in a failure state having reached NO verdict: the other half
    # of "the pipeline produced nothing usable". A fallback at least wrote a
    # report to be marked; these wrote nothing at all, which is why they were
    # invisible to every count keyed on `fallback` alone. The Dashboard's
    # pipeline-error tile counts `(fallback or noVerdict) and not errorDismissed`
    # on a primary row.
    noVerdict: bool = False
    # Operator ack of a failed run (POST /investigations/{id}/dismiss-error).
    # The Dashboard's "N pipeline errors" KPI counts rows where `fallback` or
    # `noVerdict` is True AND this is False. The row stays a pipeline error
    # historically; the ack only silences the dashboard nag.
    errorDismissed: bool = False
    # The time (ISO, UTC) and the actor of that ack (migration 0077). The
    # "Dismissed" chip states both in its title. Null with no ack. A row that
    # was dismissed before 0077 has the time and a null actor.
    errorDismissedAt: str | None = None
    errorDismissedBy: str | None = None
    # What happened LAST to this row's alert, decided over the alert's WHOLE run
    # group exactly as `isPrimary` is. When it names a different run than this
    # one, the row is representative but not current — the case the list used to
    # hide entirely: a re-run that died against a down grid, folded into a bare
    # "1 earlier" chip while the row went on showing the older healthy verdict
    # (dogfood D8, 2026-08-14). Equal to this row's own id/status/when when this
    # run IS the newest, which is the ordinary case and renders nothing extra.
    latestRunId: str = ""
    latestRunStatus: str = ""
    latestRunWhen: str = ""
    # Migration 0032's synthetic-evaluation marker: this run investigated
    # PLANTED synthetic attack scenarios (directly, or promoted from a marked
    # hunt). Surfaced wherever the row is displayed — the SPA badges it so a
    # planted attack can never be read as real activity.
    isSynthEval: bool = False
    # The budget class the run ran in (migration 0058). None on a run stored
    # before the classes existed, and on a run still in flight.
    runClass: str | None = None
    # Who started the run: an analyst's name, the scheduler, a sweep, or
    # "backtest" for a backtest replay. The console marks a replay with a chip,
    # because a replay is a measurement and the list is the live work.
    ranBy: str = ""
    # The recommended actions of this run that wait for a person, under the
    # needs-you rule. Filled only when the list is asked for
    # ``pending_action=true``. None means the list did not count them.
    pendingActions: int | None = None
    # The waiting actions themselves, under the same filter only. The console
    # offers Execute and Dismiss on the row (dogfood 2026-10-19, R1-I1). None
    # means the list did not read them.
    waitingActions: list[_timeline.WaitingActionOut] | None = None
    # The authorized activity the run matched. ``authorizationId`` is the
    # stored link. ``authorization`` holds the label, the state and the
    # expiry. Both are null on a run that matched none. A panel that folds
    # the authorized runs into one row reads the two fields. A revoked
    # authorization has the state ``revoked``, and its runs get normal handling.
    authorizationId: int | None = None
    authorization: _timeline.AuthorizationRefOut | None = None
    # H2. What the hostile action of a true positive did: ``succeeded``,
    # ``attempted``, ``unknown`` or ``none``. Null for every other verdict, and
    # for a true positive that an older release stored.
    impact: str | None = None
    # The first line of the run, built by the server: the verdict, the impact
    # of a true positive, and the source and the target as "name (role)
    # address" where the Hosts data has a name or a role. A row of an older
    # release gets the line at read time, and its impact reads "not stated".
    # Null for a run with no verdict and for a pipeline error.
    firstLine: str | None = None
    # The headline of the run: the sentence the Alerts row and the
    # investigation page state, scrubbed. The list prints it under the name.
    # Null for a run with no verdict and for a pipeline error.
    headline: str | None = None
    # The active campaign that this run is a member of, or null.
    campaign: CampaignLinkOut | None = None
    # The reason of the impact guard when it lowered "succeeded": one line
    # under the headline (AA3). Null when the stored report holds no change
    # that stands.
    impactNote: str | None = None
    # The hosts that the finding of a finding run names, set when the row
    # holds no source. The list names them with no arrow, as the page does.
    # A row read "— → <address>" (dogfood 2026-11-17, N5). Null otherwise.
    findingHosts: list[str] | None = None
    # The failed view only (verdict filter ``pipeline_error``, QU5). Null on
    # every other row. ``failureKind`` is the class of the cause: ``gateway``,
    # ``token_limit``, ``time_limit``, ``stopped``, ``grid``, ``other``,
    # ``alert_gone`` or ``unrecorded``. ``failureCause`` is
    # the cause in one sentence, the words of the investigation page.
    # ``laterVerdict`` is the verdict of a later investigation of the same
    # alert, or a later verdict that the alert inherits by the pair key
    # (failed_facts.LaterVerdictOut).
    failureKind: str | None = None
    failureCause: str | None = None
    laterVerdict: failed_facts_svc.LaterVerdictOut | None = None
    # The newest action that a person applied: an escalate, an acknowledge, a
    # comment or a dismissal (review 2 B6). Null when no person acted.
    handled: RowHandledOut | None = None
    # How many of the checked citations of the verdict are in its evidence, as
    # the Alerts row counts them (panel 1.6.2, M7). Null when the check judged no
    # citation, on a pipeline error and after a manual override.
    citations: CitationCountOut | None = None
    # The archive state of the run, or null. The Archived view of the list
    # shows it and offers Restore.
    archived: ArchiveStateOut | None = None


def authorization_ref(mark: authorized_svc.Mark | None) -> _timeline.AuthorizationRefOut | None:
    """The mark of a run as the API states it, or None."""
    if mark is None:
        return None
    return _timeline.AuthorizationRefOut(
        id=mark.id,
        label=mark.label,
        state=mark.state,
        expiresAt=_iso_utc(mark.expires_at),
        by=mark.by,
    )


def _elapsed_sec(inv: Investigation) -> int:
    created = inv.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=UTC)
    end = inv.finished_at or datetime.now(UTC)
    if end.tzinfo is None:
        end = end.replace(tzinfo=UTC)
    return max(0, int((end - created).total_seconds()))


def _elapsed(inv: Investigation) -> str:
    s = _elapsed_sec(inv)
    return f"{s}s" if s < 60 else f"{s // 60}m {s % 60}s"


def _row(
    inv: Investigation,
    chat_count: int = 0,
    *,
    is_primary: bool = True,
    latest_run: inv_svc.RunRef | None = None,
    labels: dict[str, first_line_svc.HostLabel] | None = None,
    finding_hosts: Sequence[str] | None = None,
    mark: authorized_svc.Mark | None = None,
) -> InvestigationRowOut:
    """Map one persisted run to its list row.

    Every field is read straight off the ORM row: the sole caller is
    :func:`list_investigations`, which passes ``query_page`` results, so each
    attribute below is a mapped column that always exists. (It used to carry
    ``getattr`` guards for tests that mocked ``list_recent`` with
    ``SimpleNamespace``; the list is a real SQL query now and those tests seed
    real rows, so the guards were defending against nothing.)

    ``latest_run`` is the newest run of THIS row's alert (see
    :func:`_latest_runs`); omitting it says this run is its own alert's newest,
    which is what a caller with no group to consult can honestly claim.

    ``finding_hosts`` holds the hosts of the finding of a finding run. Its
    ends follow the rule of the page (:func:`_anchor_off_finding`).
    """
    src, dst = list_flow(inv, finding_hosts)
    host_name = inv.host_name
    if finding_hosts and _anchor_off_finding({}, inv, list(finding_hosts)):
        host_name = None
    # A finding run with no source names the hosts of its finding, and the
    # row draws no arrow from nothing.
    named_hosts = list(dict.fromkeys(str(h).strip() for h in finding_hosts or () if str(h).strip()))
    row_finding_hosts = named_hosts if named_hosts and not src else None
    # A RunRef carries no verdict, so the verdict half of `_row_status` (a
    # 'complete' run that reached no verdict displays as an error) cannot be
    # applied to a SIBLING run. It does not need to be: `_primary_run_ids`
    # counts 'complete' as live, so a newest run in that state is always this
    # very row, and its own Status cell already carries the mapping. Only the
    # unknown-status guard is reachable from here, and it is kept identical.
    latest_status = (
        _row_status(inv)
        if latest_run is None
        else (latest_run.status if latest_run.status in _STATUS else "error")
    )
    return InvestigationRowOut(
        id=inv.id,
        name=inv.rule_name or f"Alert {inv.alert_es_id or inv.id}",
        # Persisted since migration 0031. Legacy rows were backfilled
        # kind='suricata' regardless of their feed doc's real kind. The list
        # route corrects them from the stored alert context before this runs
        # (heal_detection_kinds, RL5).
        kind=inv.kind,
        subjectType=_subject_type(inv),
        verdict=_verdict(inv.verdict),
        conf=inv.confidence,
        host=src or "—",
        dst=dst,
        hostName=host_name,
        status=_row_status(inv),
        when=_ago(_iso_utc(inv.created_at)),
        # tz-AWARE ISO so the browser localizes correctly (naive → parsed as local).
        ts=_iso_utc(inv.created_at),
        eventAt=_iso_utc(inv.event_at or inv.created_at),
        eventWhen=_ago(_iso_utc(inv.event_at or inv.created_at)),
        chatCount=chat_count,
        # The group the row belongs to. A hunt-subject run groups under
        # itself: the document it anchors on is a time anchor, not its subject.
        alertId=inv_svc.alert_group_id(inv) or inv.id,
        isPrimary=is_primary,
        fallback=is_pipeline_fallback(inv.report),
        noVerdict=_reached_no_verdict(inv),
        errorDismissed=inv.error_dismissed_at is not None,
        errorDismissedAt=_iso_utc(inv.error_dismissed_at) or None,
        errorDismissedBy=_dismissed_by(inv),
        latestRunId=inv.id if latest_run is None else latest_run.id,
        latestRunStatus=latest_status,
        latestRunWhen=_ago(
            _iso_utc(inv.created_at if latest_run is None else latest_run.created_at)
        ),
        isSynthEval=bool(inv.is_synth_eval),
        runClass=_run_class_of(inv),
        ranBy=inv.started_by or "",
        authorizationId=inv.authorization_id,
        impact=None if is_pipeline_fallback(inv.report) else stored_impact(inv.report, inv.verdict),
        firstLine=_first_line(inv, labels),
        headline=_row_headline(inv, mark),
        impactNote=impact_note(inv.report, inv.verdict),
        findingHosts=row_finding_hosts,
        archived=archive_out(inv),
    )


# The line of a row whose impact the guard lowered from succeeded (AA3).
IMPACT_NOTE = "Impact: {impact}. The report cites no record that proves success."


def impact_note(report: Any, verdict: str | None) -> str | None:
    """The line of a run whose impact the guard lowered from succeeded, or None.

    Three true positives read "Successful LFI read-back" beside the impact
    "Attempted", and no row said why (dogfood 2026-11-17). The line shows
    only when the stored report holds the change of the impact guard and the
    change still stands (:func:`_timeline._impact_change_out`).
    """
    from soc_ai.agent.gates import IMPACT_GATE  # noqa: PLC0415 - the agent package is heavy

    held = report if isinstance(report, dict) else {}
    if is_pipeline_fallback(held):
        return None
    change = _timeline._impact_change_out(held, verdict)
    if change is None or change.gate != IMPACT_GATE or change.fromImpact != "succeeded":
        return None
    return IMPACT_NOTE.format(impact=change.toImpact)


def _row_headline(inv: Investigation, mark: authorized_svc.Mark | None) -> str | None:
    """The headline of a run for its list row, or None.

    The same sentence the Alerts row and the Needs you row state. The
    first line repeated the verdict chip and the Source to Dest cells of the
    row (polish review 2026-11-13).
    """
    if _verdict(inv.verdict) == "untriaged" or is_pipeline_fallback(inv.report):
        return None
    text = _timeline.list_headline(
        inv.report, rationale=inv.rationale, summary=inv.summary, mark=mark
    )
    return text.strip() or None


def run_headline(
    report: dict[str, Any], inv: Investigation, mark: authorized_svc.Mark | None
) -> str:
    """The bottom line of the verdict of a run, as the investigation page states it.

    The headline of :func:`_timeline._run_text` under the mark of the run,
    with any credential scrubbed, for the investigation page (``rationale``).
    A list row reads :func:`_timeline.list_headline`: the same line, but for an
    override with no reason.
    """
    _summary, headline, _model = _timeline._run_text(report, inv)
    return scrub_secrets(authorized_svc.run_text_for_mark(headline, mark))


def _first_line(
    inv: Investigation, labels: dict[str, first_line_svc.HostLabel] | None, *, now: bool = False
) -> str | None:
    """The first line of a run for the API, with any credential scrubbed."""
    line = first_line_svc.of_run(inv, labels, now=now)
    return scrub_secrets(line) if line else None


async def _earlier_receipts_out(
    request: Request,
    inv: Investigation,
    report: dict[str, Any],
    events: Sequence[Any],
    case_ids: Sequence[str] = (),
) -> list[_timeline.EarlierReceiptOut]:
    """The presses before an analyst verdict, each escalate with the case of the ledger.

    ``case_ids`` is the cases that the alert is on. A case that an analyst
    opened for a campaign adds one receipt: the override can take the
    investigation out of the campaign, and the page then named no person for
    the case (CI-10).
    """
    from soc_ai.campaigns import member_actions  # noqa: PLC0415 - lazy

    if _timeline.analyst_decided_at(report) is None:
        return []
    acts = _timeline._earlier_receipts(events, report)
    # The alert of a hunt subject is only a cited document.
    alert_of = {inv.id: inv.alert_es_id} if inv.alert_es_id and inv.kind != "hunt" else {}
    async with request.app.state.db_sessionmaker() as db:
        acts = await member_actions._with_cases(db, acts, alert_of)
        opened = await campaign_case.records_of_cases(db, case_ids)
    receipts = [
        _timeline.EarlierReceiptOut(
            action=act.action,
            by=act.by,
            at=act.at.isoformat(),
            caseId=act.case_id,
            already=act.already,
        )
        for act in acts
    ]
    receipts += [
        _timeline.EarlierReceiptOut(
            action=member_actions.ACTION_ESCALATED,
            by=record.by or None,
            at=_iso_utc(record.opened_at),
            caseId=case_id,
            already=False,
            campaignTitle=title,
        )
        for case_id, (title, record) in opened.items()
    ]
    return sorted(receipts, key=lambda r: datetime.fromisoformat(r.at))


async def _detail_labels(
    request: Request, settings: Any, inv: Investigation
) -> dict[str, first_line_svc.HostLabel]:
    """The Hosts data labels of the ends of one run, as they stand now (W6).

    The host chips of the page read the Hosts data of now, so the first line
    reads it too: one machine has one role on the page. The notes of the open
    questions read the same labels (B2).
    """
    async with request.app.state.db_sessionmaker() as db:
        return await first_line_svc.labels_for_settings(
            db, first_line_svc.line_values(inv), settings
        )


async def _host_labels(
    db: Any, settings: Any, runs: Sequence[Investigation]
) -> dict[str, first_line_svc.HostLabel]:
    """The Hosts data labels for the runs that store no first line.

    One read for a page. A run that stores its line needs none: the line
    holds the names as they stood when the run ended.
    """
    values = [
        value
        for inv in runs
        if not (isinstance(inv.report, dict) and inv.report.get(first_line_svc.FIRST_LINE_KEY))
        or (isinstance(inv.report, dict) and inv.report.get("resolution"))
        for value in first_line_svc.line_values(inv)
    ]
    if not values:
        return {}
    return await first_line_svc.labels_for_settings(db, values, settings)


class _RunLike(Protocol):
    """The four scalars primacy is decided from, however they arrive.

    :func:`_primary_run_ids` is a pure function over (id, alert_es_id, status,
    analyst_set).
    In the route it is handed :class:`~soc_ai.store.investigations.RunRef`
    tuples; its unit tests drive it with ``SimpleNamespace`` stand-ins, which is
    legitimate precisely because the algorithm touches nothing else. Annotating
    the parameter as ``Sequence[RunRef]`` would state a requirement the function
    does not have and its own callers already break.
    """

    @property
    def id(self) -> str: ...

    @property
    def alert_es_id(self) -> str | None: ...

    @property
    def status(self) -> str: ...

    @property
    def analyst_set(self) -> bool: ...


def _group_key(inv: Any) -> str | None:
    """The key of the group a run belongs to: its alert, or its hunt finding.

    None for a run that stands alone. The primacy rule reads one group per key.
    """
    alert = inv_svc.alert_group_id(inv)
    if alert is not None:
        return alert
    finding = inv_svc.finding_group_id(inv)
    return inv_svc.finding_group_key(finding) if finding is not None else None


async def _page_group_runs(db: Any, rows: Sequence[Any]) -> list[inv_svc.RunRef]:
    """Every run of each group that a page row names: the primacy input.

    The runs of one alert form a group, and the runs of one hunt finding form
    a group too. A retry or a Re-run of a finding left its older run on the
    list as the current answer (production, 2026-11-13).
    """
    alert_ids = sorted({g for inv in rows if (g := inv_svc.alert_group_id(inv))})
    out = list(await inv_svc.runs_for_alerts(db, alert_ids))
    finding_groups = sorted({f for inv in rows if (f := inv_svc.finding_group_id(inv))})
    for runs in (await inv_svc.runs_for_findings(db, finding_groups)).values():
        out.extend(runs)
    return out


def _primary_run_ids(rows: Sequence[_RunLike]) -> set[str]:
    """The canonical run id per alert: the most recent run that is RUNNING,
    COMPLETE, or failed with a verdict that a person set, else the most recent
    run of any status. ``rows`` are newest-first. The SQL twin is
    :func:`~soc_ai.store.investigations.superseded_sql`, and
    tests/test_df2_superseded_rule_parity.py holds the two together.

    A running run that is newer than the last complete one wins — clicking
    "re-investigate" must surface the in-flight run as the alert's current
    state, not tuck it under the stale verdict as an "earlier run". Errored/
    cancelled/interrupted re-runs still nest under the run that worked, unless
    a person set the verdict of the failed one (decision E-26). A verdict that
    the model left on a failed run replaces nothing.

    ``alert_es_id`` here is the GROUP key, which the caller fills through
    :func:`~soc_ai.store.investigations.alert_group_id`. A run that stands
    alone arrives with None and is its own group.
    """
    best_standing: dict[str, str] = {}
    best_any: dict[str, str] = {}
    for inv in rows:  # newest-first, so first-seen per key is the most recent
        key = inv.alert_es_id or inv.id
        best_any.setdefault(key, inv.id)
        if inv.status in ("running", "complete") or inv.analyst_set:
            best_standing.setdefault(key, inv.id)
    return {best_standing.get(key, run_id) for key, run_id in best_any.items()}


def _latest_runs(rows: Sequence[inv_svc.RunRef]) -> dict[str, inv_svc.RunRef]:
    """The newest run per alert, whatever its status. ``rows`` are newest-first.

    The twin of :func:`_primary_run_ids`, kept separate on purpose. That
    function answers which run REPRESENTS an alert, and its rule — prefer the
    newest run that stands — is right: it stops a pile of failed retries
    burying the run that actually landed a verdict. This one answers a different
    question, what happened to the alert LAST, and the two disagreeing is
    precisely the state the list had no way to show. Three re-investigations
    started against a down grid came back as two unchanged rows carrying their
    old healthy verdicts and a bare "1 earlier" chip, so a batch that mostly
    died read as a mostly-calm list (dogfood D8, 2026-08-14).

    Takes :class:`~soc_ai.store.investigations.RunRef` rather than the looser
    ``_RunLike`` because it reads ``created_at``, which only RunRef carries —
    stating a requirement it genuinely has.
    """
    latest: dict[str, inv_svc.RunRef] = {}
    for run in rows:  # newest-first, so first-seen per key is the most recent
        latest.setdefault(run.alert_es_id or run.id, run)
    return latest


# The verdict-filter vocabulary, mirroring the screen's VERDICT_FILTER_VALUES:
# the stored verdicts plus the synthetic pipeline_error (fallback-marked rows).
_VERDICT_FILTERS = (
    "true_positive",
    "false_positive",
    "needs_more_info",
    "inconclusive",
    inv_svc.PIPELINE_ERROR_VERDICT,
)


def _csv_filter(name: str, raw: str | None, allowed: tuple[str, ...]) -> list[str]:
    """Parse a comma-separated multi-value filter param, refusing unknowns.

    Unknown members used to be dropped, and an all-unknown filter read as no
    filter: ``status=garbage`` answered with the unfiltered total, a count that
    looked like an answer. The console already cleans a mangled deep link on
    its side (verdictFilterFromSearch, errorStateFromSearch) before it asks, so
    the server refuses what is left with the accepted values.
    """
    if not raw:
        return []
    members = [p.strip() for p in raw.split(",") if p.strip()]
    unknown = [v for v in members if v not in allowed]
    if unknown:
        raise api_error(
            422,
            "bad_filter",
            f"{name} accepts these values: {', '.join(allowed)}. "
            "Separate two or more values with commas.",
        )
    return members


def _impact_sort_and_clock(
    impact: str | None, sort: str | None, clock: str | None
) -> tuple[list[str], str, str]:
    """The impact filter, the order and the clock of the list, each refused when unknown."""
    impacts = _csv_filter("impact", impact, IMPACT_ORDER)
    if sort and sort not in inv_svc.PAGE_SORTS:
        raise api_error(
            422,
            "bad_filter",
            f"sort accepts one of these values: {', '.join(inv_svc.PAGE_SORTS)}.",
        )
    if clock and clock not in inv_svc.PAGE_CLOCKS:
        raise api_error(
            422,
            "bad_filter",
            f"clock accepts one of these values: {', '.join(inv_svc.PAGE_CLOCKS)}.",
        )
    return impacts, sort or inv_svc.SORT_NEWEST, clock or inv_svc.CLOCK_EVENT


# The two halves of a pipeline-error set. A run "needs a retry" when it produced
# nothing usable AND nobody has dealt with it: not dismissed by an operator, and
# not superseded by a later run of the same alert that did land a verdict.
# Re-running IS the fix, so a superseded error is resolved without an explicit
# ack. This is the Dashboard tile's predicate, and it lives here so the tile and
# the list it deep-links to cannot drift apart (dogfood 2026-09-07, D2).
_ERROR_STATES = ("live", "handled")


def _needs_retry(row: InvestigationRowOut) -> bool:
    """Whether this run still wants an operator's attention.

    The two shapes of "the pipeline produced nothing usable" are an E1.2
    fallback (a placeholder verdict the pipeline never reasoned to) and a run
    that died outright with no verdict at all. Either one still counts unless it
    has been dismissed or superseded.
    """
    return (row.fallback or row.noVerdict) and not row.errorDismissed and row.isPrimary


class DecidedCampaignOut(BaseModel):
    """A campaign with a decision in force and its true positives of the filter set."""

    id: int
    title: str
    state: str
    investigations: int


class WaitingCampaignOut(BaseModel):
    """A campaign with no decision in force that holds true positives that wait.

    The analyst decides on the campaign, so Needs you lists the campaign and
    not these investigations (review 2026-12-05, objects-2).
    """

    id: int
    title: str
    investigations: int


class EarlierCampaignOut(BaseModel):
    """A reopened campaign whose earlier decision covered true positives of the filter set (W2)."""

    id: int
    title: str
    investigations: int
    decision: str | None = None
    decidedAt: str | None = None


class TruePositivePartsOut(BaseModel):
    """The parts of the true positives of the filter set (round "decide once", DC3).

    ``waiting`` counts the true positives that wait on the analyst
    (:mod:`soc_ai.campaigns.threat_parts`). ``decided`` counts those that a
    campaign with a decision in force holds, and ``campaigns`` names those
    campaigns, the most first. ``authorized`` counts those that an
    authorization mark holds. ``earlier`` counts those that the earlier
    decision of a reopened campaign covered, and ``earlierCampaigns`` names
    those campaigns (W2). ``handled`` counts those on which the analyst
    decided: a resolution, each action applied or dismissed, or an
    acknowledge or an escalate of an investigation with no action (round
    "decide once" part 2, OW1). ``superseded`` counts those that a later run
    of the same alert or finding replaced, or that a follow-up answered.
    ``other`` counts the rest whose verdict does not stand: a run that is not
    complete, or a synthetic run. The parts add up to ``total``.
    """

    total: int
    waiting: int = 0
    decided: int = 0
    authorized: int = 0
    superseded: int = 0
    other: int = 0
    campaigns: list[DecidedCampaignOut] = Field(default_factory=list)
    handled: int = 0
    # Round 3 part 2, W2: the true positives that the earlier decision of a
    # reopened campaign covered, and those campaigns, the most first.
    earlier: int = 0
    earlierCampaigns: list[EarlierCampaignOut] = Field(default_factory=list)
    # Review 2026-12-05, objects-2: the part of ``waiting`` that a campaign
    # holds (:func:`soc_ai.campaigns.service.held`). Needs you lists each run
    # that waits and that no campaign holds, so ``waiting - waitingInCampaign``
    # is the count of the rule of Needs you, the count of the Hosts row. The
    # rest waits on the decision of its campaign, and ``waitingCampaigns``
    # names those campaigns, the most first. ``waiting`` does not change.
    waitingInCampaign: int = 0
    waitingCampaigns: list[WaitingCampaignOut] = Field(default_factory=list)


def _parts_out(parts: threat_parts.Parts) -> TruePositivePartsOut:
    counted = threat_parts.counts(parts.parts)
    # The runs that wait and that a campaign holds, by campaign (objects-2).
    waiting_held: dict[int, int] = {}
    for run_id in parts.ids(threat_parts.PART_WAITS):
        link = parts.links.get(run_id)
        if link is not None and campaign_svc.held(link):
            waiting_held[link.id] = waiting_held.get(link.id, 0) + 1
    held = parts.decided_campaigns()
    titles = {link.id: link for link in parts.links.values()}
    covered = parts.earlier_campaigns()
    return TruePositivePartsOut(
        earlier=counted[threat_parts.PART_EARLIER],
        earlierCampaigns=[
            EarlierCampaignOut(
                id=cid,
                title=titles[cid].title,
                investigations=n,
                decision=parts.covered[cid].earlier.decision if cid in parts.covered else None,
                decidedAt=(
                    _iso_utc(parts.covered[cid].earlier.at)
                    if cid in parts.covered and parts.covered[cid].earlier.at is not None
                    else None
                ),
            )
            for cid, n in sorted(covered.items(), key=lambda pair: (-pair[1], pair[0]))
            if cid in titles
        ],
        total=len(parts.parts),
        waiting=counted[threat_parts.PART_WAITS],
        decided=counted[threat_parts.PART_DECIDED],
        authorized=counted[threat_parts.PART_AUTHORIZED],
        handled=counted[threat_parts.PART_HANDLED],
        superseded=counted[threat_parts.PART_SUPERSEDED],
        other=counted[threat_parts.PART_OTHER],
        waitingInCampaign=sum(waiting_held.values()),
        waitingCampaigns=[
            WaitingCampaignOut(id=cid, title=titles[cid].title, investigations=n)
            for cid, n in sorted(waiting_held.items(), key=lambda pair: (-pair[1], pair[0]))
            if cid in titles
        ],
        campaigns=[
            DecidedCampaignOut(
                id=cid,
                title=titles[cid].title,
                state=titles[cid].state,
                investigations=n,
            )
            for cid, n in sorted(held.items(), key=lambda pair: (-pair[1], pair[0]))
            if cid in titles
        ],
    )


async def _waiting_ids(
    db: Any,
    since: datetime | None,
    until: datetime | None,
    only: set[str] | None,
    *,
    state: Any = None,
) -> set[str]:
    """The ids of the true positives that wait in the window (``waits``).

    ``only`` is the id filter of the other filters, or None.
    """
    threats = await threat_parts.in_window(
        db,
        since=routes_hunts._naive_utc(since) or datetime.min,
        until=routes_hunts._naive_utc(until) or utcnow(),
        state=state,
    )
    waiting = {inv.id for inv in threats.waiting()}
    return waiting if only is None else only & waiting


async def _tp_parts(
    db: Any, filters: Mapping[str, Any], verdicts: Sequence[str] | None, *, state: Any = None
) -> TruePositivePartsOut | None:
    """The parts of the true positives of the filter set (``tp_parts``), or None.

    None when a verdict filter leaves the true positives out, or when the
    set holds more true positives than one read takes.
    """
    if verdicts and "true_positive" not in verdicts:
        return None
    tps = await inv_svc.query_page(
        db, verdicts=["true_positive"], limit=inv_svc.MAX_PAGE_LIMIT, offset=0, **filters
    )
    if tps.total > len(tps.rows):
        return None
    return _parts_out(await threat_parts.split(db, [r.id for r in tps.rows], state=state))


class InvestigationListOut(BaseModel):
    """One SQL page of the list, with figures counted over the right sets.

    ``total`` / ``running`` / ``truePositives`` are counted in SQL over the SAME
    filter set as ``rows`` — never tallied from the page, which is how a header
    figure ends up describing 100 rows while reading as the query's (the
    phantom-untriaged defect, twice shipped). ``totalAll`` / ``active`` describe
    the WHOLE table: "empty store vs. filter matched nothing" and "poll while
    anything is running anywhere" cannot be answered from a filtered page.

    Under ``error_state`` the figures are counted over the PARTITION instead,
    still over the whole partition rather than the page, for the same reason.
    """

    rows: list[InvestigationRowOut]
    total: int
    running: int
    truePositives: int
    totalAll: int
    active: bool
    # The clamped values the server actually used — the client pages by these.
    limit: int
    offset: int
    # True when the answer was decided over a capped read that the filter set
    # outgrew, which makes ``total`` a FLOOR. Only ``error_state`` can set it:
    # its partition is decided in Python, over one page, because "superseded"
    # is a fact about an alert's whole run group rather than a column. A count
    # that silently stops being a count is the failure this flag exists for.
    partial: bool = False
    # The backtest replays the other filters match. With ``include_backtest``
    # off (the default) the rows and the figures above leave them out, and
    # this is the count the console names beside them. With it on, the rows
    # and the figures include them, and this says how many of them are replays.
    backtestReplays: int = 0
    # Echo of the request: whether the rows and the figures include replays.
    includesBacktest: bool = False
    # Echo of the ``entity`` filter: every key the filter matched on. The
    # machine of the entity is stored under each of its addresses and names.
    # Null when the request named no entity.
    entityKeys: list[str] | None = None
    # With ``tp_parts``, the parts of the true positives of the filter set.
    # Null when the request did not ask, or when the set outgrew one read.
    truePositiveParts: TruePositivePartsOut | None = None
    # The failed view only (verdict filter ``pipeline_error``, QU5): the
    # retry rule of a failed alert from the settings in force. Null otherwise.
    retryRule: failed_facts_svc.RetryRuleOut | None = None


@router.get("/investigations", response_model=InvestigationListOut)
async def list_investigations(  # noqa: PLR0915 - one linear read of the filter set
    request: Request,
    status: str | None = None,
    verdict: str | None = None,
    q: str | None = None,
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    error_state: str | None = None,
    limit: StoreInt = 100,
    offset: StoreInt = 0,
    include_backtest: bool = False,
    pending_action: bool = False,
    entity: str | None = None,
    authorization: StoreInt | None = None,
    campaign: StoreInt | None = None,
    needs_you: bool = False,
    impact: str | None = None,
    sort: str | None = None,
    primary_only: bool = False,
    clock: str | None = None,
    waits: bool = False,
    tp_parts: bool = False,
    archived: Literal["exclude", "only", "include"] = "exclude",
) -> InvestigationListOut:
    """Investigation rows, newest first — filtered, counted and paged in SQL.

    ``status`` / ``verdict`` are comma-separated multi-selects (single values —
    the old contract — parse identically). ``since``/``until`` bound the time
    of the event that a run judges (``eventAt``) inclusively, and the rows
    come newest event first. ``clock=investigated`` bounds and orders on the
    time when soc-ai started the run (``ts``) instead: the pipeline errors
    of 30 days are a list of what soc-ai did. ``q`` is free text matched
    against the rule name, source and destination — the columns the table shows.
    Filtering in SQL is the point: the old newest-100 page made every older
    errored run unreachable under ANY filter once one outcome saturated the
    page, and a client-side search box would have rebuilt exactly that.

    ``isPrimary`` is decided over each alert's WHOLE run group (one extra query
    over the page's alert ids), never over the filtered page — a filter changes
    which rows come back, not what "primary" means. So a filtered page can
    contain non-primary rows whose primary sibling is absent; the client tucks a
    retry under its primary only when that primary is present, and shows it
    top-level otherwise.

    ``error_state`` splits a pipeline-error set into the runs that still need a
    retry (``live``) and the ones somebody has already dealt with (``handled``:
    dismissed, or superseded by a later run that landed a verdict). It is the
    one filter that cannot be SQL, because "superseded" is a fact about an
    alert's whole run group rather than a column, so it is decided in Python
    over one capped read and the response says when the set outgrew that cap.
    An unknown value is refused with 422, like an unknown ``verdict`` member.

    ``entity`` keeps the real runs that name one machine: either end of the
    flow is one of its addresses, or the reporting host is one of its names.
    The value may be any key of the machine. A value that names no machine
    filters on itself. Synth-eval runs and backtest replays never match it,
    so the host page count and this list agree. ``q`` matched one key, and
    the host page of a domain controller found 1 of its 7 runs that way
    (dogfood 2026-10-19, R4-D3).

    ``include_backtest`` puts the backtest replays into the rows and the
    figures. Off by default: a replay is a measurement on an alert an analyst
    already closed, and the list and the Dashboard count live work. Each row
    carries ``ranBy``, so the console can mark a replay when it shows one.

    ``pending_action`` keeps only the runs with a recommended action that waits
    for a person, the runs the needs-you count counts
    (:func:`routes_meta.pending_action_runs`), inside ``since``/``until``. Each
    row then carries ``pendingActions`` and ``waitingActions``, the actions the
    console offers on the row (:func:`routes_meta.waiting_actions_by_run`). The
    needs-you line linked to the whole list, and the analyst paged through
    every run to find the actions (dogfood 2026-10-19, R1-I1). A replay never
    has a pending action, so the filter leaves replays out even with
    ``include_backtest``.

    ``authorization`` keeps only the runs that matched one authorized
    activity, by its id. The card of the authorization links here with its
    count. Each row carries ``authorizationId`` and ``authorization`` whatever
    the filter: a run inside an authorized scope stays in every list.

    ``campaign`` keeps only the investigations that one campaign holds: each
    member whose verdict does not differ, the runs that the fold
    "Investigations" of the campaign page counts. The campaign page links
    here. An unknown id keeps no run.

    ``needs_you`` keeps the runs that wait on the analyst: a verdict that
    needs more info, or a true positive that waits and that no campaign
    holds (:func:`routes_meta.needs_you_runs`), inside ``since``/``until``.
    A true positive with no action that the console can execute waits too,
    for a decision of the analyst (round "decide once" part 2, OW2). The
    rows carry ``pendingActions`` and ``waitingActions`` as under
    ``pending_action``. ``GET /needs-you`` counts
    ``investigations_waiting`` with this query, so the Investigations badge and
    the Needs you view state one number. The badge said 39 (9 runs plus 30
    actions) over a list of 64 other rows (production review 2026-11-12,
    ui-core 7). The other filters narrow the set.

    ``impact`` keeps the true positives whose impact is one of the values:
    ``succeeded``, ``attempted``, ``unknown``, ``none``. It is a
    comma-separated multi-select. ``unknown`` also matches a true positive
    that states no impact, which is every true positive of an older release.

    ``sort`` is ``newest`` (the default) or ``verdict``. ``verdict`` puts the
    worst verdict first: true positive, needs more info, inconclusive, false
    positive. Inside the true positives the impact is the first key, in the
    order above. The newest run is first inside each group. An unknown value
    is refused with 422.

    Each row carries ``impact`` and ``firstLine``.

    ``waits`` keeps the true positives that wait on the analyst, by the one
    rule of :mod:`soc_ai.campaigns.threat_parts`: the verdict stands, no
    campaign with a decision in force holds the run, and no authorization
    mark holds it. ``since``/``until`` bound the time of the event. The
    Dashboard tile counts these runs and links here, so the list opens
    exactly the counted runs.

    ``tp_parts`` adds ``truePositiveParts``: the true positives of the
    filter set, split into the parts above. The true positives view and the
    host page state the parts. The parts are null when the filter set holds
    more than one read of true positives, or when a verdict filter leaves
    the true positives out.

    ``archived`` keeps the live runs (``exclude``, the default), the archived
    runs (``only``, the Archived view of the list) or both (``include``). The
    rows and the figures of the filter set obey it. Each row carries
    ``archived``: the archive state, or null.
    """
    statuses = _csv_filter("status", status, inv_svc.DISPLAY_STATUSES)
    verdicts = _csv_filter("verdict", verdict, _VERDICT_FILTERS)
    impacts, order, window_clock = _impact_sort_and_clock(impact, sort, clock)
    if error_state and error_state not in _ERROR_STATES:
        raise api_error(
            422,
            "bad_filter",
            f"error_state accepts one of these values: {', '.join(_ERROR_STATES)}.",
        )
    wanted_state = error_state or None
    needle = (q or "").strip()
    if len(needle) > _SEARCH_MAX:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "search_too_long",
                "hint": f"A search term may be at most {_SEARCH_MAX} characters.",
            },
        )
    limit = min(max(limit, 1), inv_svc.MAX_PAGE_LIMIT)
    offset = max(0, offset)
    # Partitioning needs the WHOLE filter set in hand, not the caller's page:
    # the split is decided per row and the count has to describe the partition.
    read_limit = inv_svc.MAX_PAGE_LIMIT if wanted_state else limit
    read_offset = 0 if wanted_state else offset
    wanted_entity = (entity or "").strip()
    if len(wanted_entity) > _SEARCH_MAX:
        raise api_error(
            422,
            "bad_filter",
            f"An entity may be at most {_SEARCH_MAX} characters.",
        )
    async with request.app.state.db_sessionmaker() as db:
        pending: dict[str, int] | None = None
        # The true positives that wait and that no campaign holds, with the
        # count of the waiting actions of each: 0 for a run with none (OW2).
        waits_runs: dict[str, int] | None = None
        if pending_action or needs_you:
            from soc_ai.api.webui.routes_meta import (  # noqa: PLC0415 - cycle
                request_needs_you_runs,
            )

            # Once per request: GET /needs-you reads the same scan for its
            # pending_actions part.
            waits_runs = await request_needs_you_runs(
                request,
                db,
                since=routes_hunts._naive_utc(since),
                until=routes_hunts._naive_utc(until),
                clock=window_clock,
            )
            pending = {run_id: n for run_id, n in waits_runs.items() if n > 0}
        entity_keys = (
            await host_machines.entity_expansion(db, wanted_entity) if wanted_entity else None
        )
        only_ids = set(pending) if pending is not None and pending_action else None
        if authorization is not None:
            matched = set(await authorized_svc.run_ids(db, authorization))
            only_ids = matched if only_ids is None else only_ids & matched
        if campaign is not None:
            held = set(await campaign_svc.member_run_ids(db, campaign))
            only_ids = held if only_ids is None else only_ids & held
        if waits:
            only_ids = await _waiting_ids(db, since, until, only_ids, state=request.app.state)
        filters: dict[str, Any] = {
            "since": routes_hunts._naive_utc(since),
            "until": routes_hunts._naive_utc(until),
            "statuses": statuses,
            "q": needle or None,
            "include_backtest": include_backtest,
            "ids": None if only_ids is None else sorted(only_ids),
            "entity_keys": entity_keys,
            "needs_you_ids": sorted(waits_runs) if needs_you and waits_runs is not None else None,
            "impacts": impacts or None,
            "sort": order,
            "primary_only": primary_only,
            "clock": window_clock,
            "archived": archived,
        }
        page = await inv_svc.query_page(
            db, verdicts=verdicts, limit=read_limit, offset=read_offset, **filters
        )
        parts_out = (
            await _tp_parts(db, filters, verdicts, state=request.app.state) if tp_parts else None
        )
        marks = await authorized_svc.marks_for(db, [inv.authorization_id for inv in page.rows])
        # The Hosts data labels, and the hosts of the finding of each finding run.
        labels, finding_hosts = (
            await _host_labels(db, request.app.state.settings, page.rows),
            await _finding_hosts_of(db, page.rows),
        )
        # A row stored with the old "suricata" default shows the type its alert
        # document names (RL5). Corrected once, in place.
        await inv_svc.heal_detection_kinds(db, page.rows)
        chat_counts = await chat_svc.counts_for(db, [inv.id for inv in page.rows])
        from soc_ai.api.webui.routes_meta import beyond_waiting  # noqa: PLC0415 - cycle

        campaigns = await campaign_svc.links_of(db, [inv.id for inv in page.rows])
        beyond_waits = await beyond_waiting(db, campaigns, state=request.app.state)
        group_rows = await _page_group_runs(db, page.rows)
        waiting: dict[str, list[_timeline.WaitingActionOut]] | None = None
        if pending is not None:
            from soc_ai.api.webui.routes_meta import (  # noqa: PLC0415 - cycle
                waiting_actions_by_run,
            )

            waiting = await waiting_actions_by_run(
                db,
                [inv for inv in page.rows if inv.id in pending],
                demo=actions_closed(request.app.state.settings),
                state=request.app.state,
            )
    # Primacy over the FULL groups. A page row that names no group — a blank
    # alert_es_id, or a hunt-subject run, whose anchor document is a time
    # anchor and not its subject — contributes no group to fan out on, so it
    # is merged in as its own one-run group; otherwise it would carry the
    # default isPrimary and the decision would be made for it rather than
    # about it. Newest-first order is what _primary_run_ids assumes.
    seen = {r.id for r in group_rows}
    combined = group_rows + [
        inv_svc.RunRef(
            inv.id,
            _group_key(inv),
            inv.status,
            inv.created_at,
            inv_svc.failed_with_analyst_verdict(inv),
        )
        for inv in page.rows
        if inv.id not in seen
    ]
    combined.sort(key=lambda r: (r.created_at, r.id), reverse=True)
    primary = _primary_run_ids(combined)
    # Same groups, same pass, second question: what happened to each alert LAST.
    latest = _latest_runs(combined)
    rows = [
        _row(
            inv,
            chat_counts.get(inv.id, 0),
            is_primary=inv.id in primary,
            latest_run=latest.get(_group_key(inv) or inv.id),
            labels=labels,
            finding_hosts=finding_hosts.get(inv.id),
            mark=marks.get(inv.authorization_id or 0),
        )
        for inv in page.rows
    ]
    _apply_marks(rows, marks, campaigns, beyond_waits)
    async with request.app.state.db_sessionmaker() as db:
        handled = await handled_by_run(db, [row.id for row in rows])
    for row in rows:
        row.handled = handled.get(row.id)
    await _with_citation_counts(request, rows, page.rows)
    if pending is not None:
        for row in rows:
            row.pendingActions = pending.get(row.id, 0)
            row.waitingActions = (waiting or {}).get(row.id, [])
    # The failed view states the cause of each row and the retry rule (QU5).
    failed_view = inv_svc.PIPELINE_ERROR_VERDICT in verdicts
    retry_rule = failed_facts_svc.retry_rule(request.app.state.settings) if failed_view else None
    if wanted_state is None:
        if failed_view:
            await _with_failed_facts(request, rows, page.rows, combined)
        return InvestigationListOut(
            rows=rows,
            total=page.total,
            running=page.running,
            truePositives=page.true_positives,
            totalAll=page.total_all,
            active=page.active,
            limit=limit,
            offset=offset,
            backtestReplays=page.backtest_replays,
            includesBacktest=include_backtest,
            entityKeys=entity_keys,
            truePositiveParts=parts_out,
            retryRule=retry_rule,
        )
    kept = [r for r in rows if _needs_retry(r) == (wanted_state == "live")]
    shown = kept[offset : offset + limit]
    if failed_view:
        await _with_failed_facts(request, shown, page.rows, combined)
    return InvestigationListOut(
        rows=shown,
        total=len(kept),
        # Counted over the partition, for the same reason the SQL figures are
        # counted over the filter set: a figure tallied from the visible page
        # describes the page while reading as the query's.
        running=sum(1 for r in kept if r.status == inv_svc.VERDICTS_RUNNING),
        truePositives=sum(1 for r in kept if r.verdict == "true_positive" and not r.fallback),
        totalAll=page.total_all,
        active=page.active,
        limit=limit,
        offset=offset,
        partial=page.total > len(page.rows),
        # Counted over the partition like the figures above. With replays
        # left out, the partition holds none.
        backtestReplays=sum(1 for r in kept if inv_svc.is_backtest_actor(r.ranBy)),
        includesBacktest=include_backtest,
        entityKeys=entity_keys,
        retryRule=retry_rule,
    )


async def handled_by_run(db: Any, run_ids: Sequence[str]) -> dict[str, RowHandledOut]:
    """The newest action that a person applied to each run, in one read (review 2 B6).

    An ``action_executed`` event with success counts, and so does a dismissal
    that no undo ended. The newest event of a run wins.
    """
    from soc_ai.store.models import InvestigationEvent  # noqa: PLC0415 - one model

    ids = sorted({str(r) for r in run_ids if r})
    if not ids:
        return {}
    events: dict[str, list[InvestigationEvent]] = {}
    for chunk in chunked(ids):
        found = await db.scalars(
            select(InvestigationEvent)
            .where(
                InvestigationEvent.investigation_id.in_(chunk),
                InvestigationEvent.kind.in_(
                    ("action_executed", "action_dismissed", "action_restored")
                ),
            )
            .order_by(InvestigationEvent.investigation_id, InvestigationEvent.sequence)
        )
        for event in found.all():
            events.setdefault(event.investigation_id, []).append(event)
    out: dict[str, RowHandledOut] = {}
    for run_id, run_events in events.items():
        standing = set(map(id, _timeline.standing_dismissals(run_events)))
        newest: RowHandledOut | None = None
        for event in run_events:
            payload = event.payload or {}
            if event.kind == "action_executed" and payload.get("success"):
                word = _HANDLED_WORD.get(str(payload.get("tool_name") or ""))
                if word is None:
                    continue
                case = payload.get("case_id")
                newest = RowHandledOut(
                    action=word,
                    at=_str_at(payload.get("at")),
                    by=_str_at(payload.get("by")),
                    caseId=str(case) if case and word != "acknowledged" else None,
                )
            elif event.kind == "action_dismissed" and id(payload) in standing:
                newest = RowHandledOut(
                    action="dismissed", at=_str_at(payload.get("at")), by=_str_at(payload.get("by"))
                )
        if newest is not None:
            out[run_id] = newest
    return out


def _str_at(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


async def _with_citation_counts(
    request: Request, rows: Sequence[InvestigationRowOut], runs: Sequence[Investigation]
) -> None:
    """Put the citation counts on the rows. One read of the store for the page.

    A read that fails costs the counts, never the list.
    """
    try:
        async with request.app.state.db_sessionmaker() as db:
            events = await inv_svc.citation_events(db, [inv.id for inv in runs])
        counts = {inv.id: _citation_count(inv, events.get(inv.id, [])) for inv in runs}
    except Exception:
        _LOGGER.warning(
            "investigations: the citation counts were not read (continuing)", exc_info=True
        )
        return
    for row in rows:
        row.citations = counts.get(row.id)


async def _with_failed_facts(
    request: Request,
    rows: Sequence[InvestigationRowOut],
    runs: Sequence[Investigation],
    refs: Sequence[inv_svc.RunRef],
) -> None:
    """Give each failed row its cause and the later verdict of its alert (QU5).

    One read for the rows on the page. ``refs`` holds every run of the groups
    of the page, the input of the primacy rule.
    """
    wanted = {row.id for row in rows if row.fallback or row.noVerdict}
    failed = [inv for inv in runs if inv.id in wanted]
    if not failed:
        return
    async with request.app.state.db_sessionmaker() as db:
        facts = await failed_facts_svc.failed_facts(
            db,
            request.app.state.settings,
            failed,
            {inv.id: _group_key(inv) for inv in failed},
            refs,
        )
    for row in rows:
        found = facts.get(row.id)
        if found is not None:
            row.failureKind, row.failureCause = found.kind, found.cause
            row.laterVerdict = found.later


async def _inheriting_hold(request: Request, inv: Any, events: list[Any]) -> str | None:
    """The alerts that inherit this verdict and that soc-ai still leaves open, or None.

    An acknowledge of the rule on this page also writes these alerts, so the
    page names them before the press.
    """
    from soc_ai.webui import rule_decisions as rd  # noqa: PLC0415 - lazy

    if not any(e.kind == inv_svc.INHERITED_HOLD_EVENT_KIND for e in events):
        return None
    async with request.app.state.db_sessionmaker() as db:
        held = await rd.held_alerts(db, request.app.state.settings, rule_names=[inv.rule_name])
    return rd.held_alerts_sentence([a for a in held if a.source_id == str(inv.id)]) or None


def _page_event_at(inv: Investigation, alert: Mapping[str, Any]) -> str:
    """The event time that the page states, or "" while no alert gives one.

    The row is born with its start time as ``event_at``, because the list
    needs a time for its window. The end of the run settles the column. Until
    then the page takes the time from the stored alert, by the same rule. A
    run with no stored time states none: its start is no fact of the event.

    The console also reads "" as "no alert is loaded" and then names no
    detector, because ``kind`` is still the birth default. ``kind`` itself
    keeps the stored value: the group writes and the counts of the Alerts page
    address the row of a rule by its type and its name.
    """
    if inv.status == "complete":
        return _iso_utc(inv.event_at or inv.created_at)
    alert_at = event_at_rule.parse_time(alert.get("timestamp"))
    if alert_at is None and event_at_rule.stored_event_time(inv.report) is None:
        return ""
    return _iso_utc(
        event_at_rule.decide(report=inv.report, alert_at=alert_at, created_at=inv.created_at)
    )


@router.get("/investigations/{inv_id}", response_model=InvestigationReadOut)
async def get_investigation(  # noqa: PLR0915 - one linear read of the run and its context
    request: Request,
    inv_id: str,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> InvestigationReadOut:
    async with request.app.state.db_sessionmaker() as db:
        got = await inv_svc.get_with_events(db, inv_id)
        if got is None:
            # The drawer opens groups by alert es-id — resolve to its latest run.
            by_alert = await inv_svc.latest_for_alerts(db, [inv_id])
            inv0 = by_alert.get(inv_id)
            if inv0 is not None:
                got = await inv_svc.get_with_events(db, inv0.id)
        if got is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        inv, events = got
        await inv_svc.heal_detection_kinds(db, [inv])
        chat = await chat_svc.list_messages(db, inv.id)
        group_runs = await _group_runs(db, inv)
        # The newer run that replaced this one, read whole: the page names its
        # verdict in a banner, so a bookmarked older run never reads as the
        # current answer (dogfood 2026-10-06, investigation S1). A Re-run of a
        # hunt finding replaces the older run of the finding the same way.
        superseded_by = _superseded_by(inv, group_runs) or await _answered_by(db, inv)
        newer = await db.get(Investigation, superseded_by) if superseded_by else None
        standing_analyst, live_run = await _alert_verdicts(db, inv)
        # A promoted run that uses the alert of this run as its anchor. The
        # action rule refuses every write for that alert when the anchor is
        # not a Security Onion alert (V3-N2). The grid answers below.
        anchor = (
            (await inv_svc.hunt_anchor_kinds(db, [inv.alert_es_id])).get(inv.alert_es_id)
            if inv.alert_es_id and not inv_svc.is_promoted(inv)
            else None
        )
        typical = (
            routes_hunts._typical_run(await _recent_run_seconds(db))
            if inv.status == "running"
            else None
        )
        # Promotion provenance: hunt_id has no FK (the referenced hunt may be
        # deleted — see the Investigation model note), so this must degrade
        # gracefully rather than 404/500 when the row is gone.
        # A hunt-subject run reads its hunt too, whatever its kind: a lead
        # promotion is kind 'lead' and its subject is still a hunt.
        wants_hunt = inv.kind == "hunt" or _subject_type(inv) == "hunt"
        hunt = await db.get(Hunt, inv.hunt_id) if wants_hunt and inv.hunt_id else None
        # The authorized activity the run matched, and the line of a run
        # that is outside one.
        mark, outside_line = await _authorization_of(db, inv)
        links = await campaign_svc.links_of(db, [inv.id])
        beyond = await campaign_svc.beyond_reason(db, links.get(inv.id), inv)
        from soc_ai.api.webui.routes_meta import beyond_waiting  # noqa: PLC0415 - cycle

        campaign = investigation_link_for(
            links, inv.id, beyond, await beyond_waiting(db, links, state=request.app.state)
        )
        # The case of the campaign that holds the run: a comment may go to it.
        holder = links.get(inv.id)
        campaign_case_record = (
            await campaign_case.case_of(db, holder.id)
            if holder is not None and campaign_svc.held(holder)
            else None
        )
        # The stored exclusion of the run: the route of the press reads it too.
        campaign_excluded = inv.id in await campaign_svc.excluded_runs(db, [inv.id])
        # The rule of the queue decides the control "Close with no verdict"
        # and the control "Put back in Needs you".
        can_close = await inv_svc.waits_unsettled(db, inv.id)
        can_put_back = await needs_you_clear.can_put_back(db, inv)
        # The rule of the queue decides "Mark as handled" and its put back too.
        from soc_ai.api.webui.routes_meta import handled_controls  # noqa: PLC0415 - cycle

        can_mark, can_undo = await handled_controls(db, inv, state=request.app.state)

    # A row stored before the store-side scrub existed can still hold a
    # credential the model quoted. Scrub the model-written text on read too.
    report = scrub_value(inv.report or {})
    # Live acked state so an ack performed OUTSIDE this run (group-ack, another
    # run's auto-ack, the SO web UI) marks the ack action applied. False on any
    # ES error — the action is simply offered as before.
    ack_state = await _timeline._alert_ack_state(
        elastic,
        settings,
        inv.alert_es_id,
        at=await inv_svc.lookup_time(request.app.state.db_sessionmaker, inv.alert_es_id),
    )
    alert_acked = ack_state is True
    ack_hold = (
        None
        if alert_acked
        else _timeline._ack_pending_note(
            events,
            analyst_verdict=standing_analyst.verdict if standing_analyst is not None else None,
            analyst_read=bool(inv.alert_es_id) and not inv_svc.is_hunt_subject(inv),
        )
    ) or await _inheriting_hold(request, inv, events)
    actions = _build_actions(
        events,
        report,
        alert_acked=alert_acked,
        # The grid answered and the alert is not acknowledged: an ack the
        # record calls done reads as pending, so the card and the grid agree.
        alert_unacked=ack_state is False,
        ran_at=_iso_utc(inv.finished_at or inv.created_at) or None,
        replay=inv_svc.is_backtest(inv),
        # The analyst verdict that stands now. A hold that names an older
        # analyst verdict is stale after an override (review round 3, T10).
        # A hunt subject reads no analyst verdict of the alert.
        analyst_verdict=standing_analyst.verdict if standing_analyst is not None else None,
        analyst_read=bool(inv.alert_es_id) and not inv_svc.is_hunt_subject(inv),
    )
    anchor_status = (
        (await anchor_check.alert_status(request.app.state, [inv.alert_es_id])).get(
            inv.alert_es_id, anchor_check.UNKNOWN
        )
        if anchor is not None and inv.alert_es_id
        else anchor_check.NOT_ALERT
    )
    write_blocked, on_cases = await _apply_action_rule(
        request,
        elastic,
        settings,
        inv,
        events,
        report,
        actions,
        superseded_by=superseded_by,
        analyst=standing_analyst,
        anchor=anchor,
        anchor_status=anchor_status,
        alert_gone=ack_state == _timeline.ALERT_GONE_STATE,
        authorized=mark.label if mark is not None and mark.holds else None,
        campaign=campaign,
        campaign_case_id=(
            campaign_case_record.case_id if campaign_case_record is not None else None
        ),
        campaign_excluded=campaign_excluded,
    )
    if ack_state is None and inv.alert_es_id:
        _note_unread_ack_state(actions)
    # The step of Needs you for a run that waits with no waiting action and
    # no mark: the page states the wait of the row (R2C-02). The queue read
    # runs only when no card waits and an open card is blocked, so the load
    # of a page with a waiting card reads no queue (test_dismiss_leaves).
    waits_step: str | None = None
    if (
        not can_mark
        and not any(a.waits for a in actions)
        and any(a.blockedReason and not a.applied and not a.dismissed for a in actions)
    ):
        from soc_ai.api.webui.routes_meta import waits_no_action_step  # noqa: PLC0415 - cycle

        async with request.app.state.db_sessionmaker() as db:
            waits_step = await waits_no_action_step(db, inv, state=request.app.state)

    # The enriched-alert-context event carries the alert, the host's alert
    # profile, and indicator enrichments — everything the rail + graph need.
    enr_p: dict[str, Any] = {}
    for e in events:
        if e.kind in ("enriched_alert_context", "alert_context"):
            enr_p = e.payload or {}
            break
    _ao_raw = enr_p.get("alert") or {}
    alert_obj: dict[str, Any] = _ao_raw if isinstance(_ao_raw, dict) else {}
    _hp_raw = enr_p.get("host_alert_profile") or {}
    host_profile: dict[str, Any] = _hp_raw if isinstance(_hp_raw, dict) else {}
    _en_raw = enr_p.get("enrichments") or {}
    enrichments: dict[str, Any] = _en_raw if isinstance(_en_raw, dict) else {}

    # The demo points the grid address at its local mock, so its steps carry
    # no link to a Hunt page.
    timeline, tool_calls, pivots, has_oracle = _build_timeline(
        events,
        None if is_demo(settings) else str(settings.so_host or "") or None,
        terminal=inv.status not in ("running", "queued"),
    )
    # A tool result or a host summary in the timeline can quote a credential
    # from telemetry. The row stays verbatim in the store; the page does not
    # show the value.
    for step in timeline:
        step.title = scrub_secrets(step.title)
        step.detail = scrub_secrets(step.detail)
    # A finding run takes its source and its target from the hosts of its
    # finding (first_line.finding_pair). An anchor between other machines
    # gives no pair, so the page draws no flow, names no direction and shows
    # no host context for it. A row stored before the rule still holds the
    # flow of its anchor in its columns, and this read covers it.
    promoted = routes_hunts.promoted_finding_out(inv, hunt)
    finding_hosts: list[str] = list(promoted["hosts"]) if promoted is not None else []
    off_finding = bool(finding_hosts) and _anchor_off_finding(alert_obj, inv, finding_hosts)
    sample_data = is_demo(settings)
    nodes, edges, graph_note = (
        ([], [], None)
        if off_finding
        else _entity_graph(alert_obj, enrichments, inv, sample_data=sample_data)
    )
    # The text of the run. The headline never contradicts the final verdict,
    # and a row of an older release is repaired (B2).
    # A run inside a scope whose authorization holds: each sentence that
    # denies an authorization goes. The model never reads an authorization,
    # so such a sentence is ungrounded. The store keeps the report, so a
    # revoke returns the text (polish review 2026-11-13).
    # The headline is run_headline, the rule of this page.
    summary_text, _headline, model_text = _text_under_mark(report, inv, actions, mark)
    # The endpoints chip reads the alert's own fields. A host-reported alert
    # names a source address and a host, and no destination: the host is where
    # the alert came from, and it is never one end of the flow.
    src_addr = _str_or_none(alert_obj.get("source_ip")) or _str_or_none(inv.src_ip)
    dst_addr = _str_or_none(alert_obj.get("destination_ip")) or _str_or_none(inv.dest_ip)
    reporter = _str_or_none(alert_obj.get("host_name"))
    if off_finding:
        src_addr, dst_addr = first_line_svc.finding_ends(None, None, finding_hosts)
        reporter = None
    # Each host, address, user and domain the run names, with the page that
    # answers for it. The page renders each one as a link.
    async with request.app.state.db_sessionmaker() as db:
        entities = await routes_entity.investigation_entities(
            db,
            settings,
            src=src_addr,
            dst=dst_addr,
            reporter=reporter or (None if off_finding else _str_or_none(inv.host_name)),
            subject=_subject_out(inv, hunt),
        )
        # A known machine name in the text of the finding that is no host
        # of it: the note the campaign page shows for the same finding.
        name_note = (
            (await finding_names.notes_for_runs(db, [inv])).get(inv.id)
            if promoted is not None
            else None
        )
        # An open false positive waits on one decision for its rule (RS6).
        from soc_ai.api.webui.routes_rule_decisions import rule_decision_ref  # noqa: PLC0415
        from soc_ai.webui import feed_hold  # noqa: PLC0415 - lazy

        rule_ref = await rule_decision_ref(
            db,
            inv,
            alert_acked=alert_acked,
            threshold=settings.auto_ack_fp_threshold,
            blocklist=feed_hold.loaded_blocklist(request.app.state),
        )
    # What served the run (B4). The model line names the model that the run
    # asked for, when the run recorded it.
    served_model, requested_model, served_fallback = _timeline._served_model_of(report, events)
    meta = InvMetaOut(
        model=requested_model
        or demo_model.model_line(
            request.app.state, inv.id, inv.alert_es_id or "", settings.analyst_model
        ),
        lowReasoning=_timeline._low_reasoning_of(report, events),
        servedModel=served_model,
        requestedModel=requested_model,
        servedFallback=served_fallback,
        oracle=_oracle_line(settings, inv, has_oracle),
        ranBy=inv.started_by or "—",
        # tz-AWARE ISO (with +00:00) so the value is unambiguous UTC — the raw
        # naive string had no offset, so it couldn't be localized/interpreted.
        ranAt=_iso_utc(inv.created_at),
        eventAt=_page_event_at(inv, alert_obj),
        toolCalls=tool_calls,
        pivots=pivots,
    )
    # One read of the citations: the page links them, and the Event timeline
    # lists the documents they name (change D).
    citations = _timeline._citations_out(report, events)
    # The other verdicts on this activity, on a session of its own (AC2).
    related = await related_svc.for_investigation(
        request.app.state.db_sessionmaker, inv.id, request.app.state.settings
    )
    detail_labels = await _detail_labels(request, settings, inv)
    open_questions = authorized_svc.questions_for_mark(
        _timeline._open_questions_out(report, events), mark
    )
    earlier = await _earlier_receipts_out(
        request, inv, report, events, [c.id for c in on_cases.own]
    )
    return InvestigationReadOut(
        archived=archive_out(inv),
        id=inv.id,
        groupId=inv.alert_es_id or inv.id,
        name=inv.rule_name or f"Alert {getattr(inv, 'alert_es_id', None) or inv.id}",
        kind=inv.kind,
        host=src_addr or "—",
        ip=dst_addr or "—",
        srcIp=src_addr,
        dstIp=dst_addr,
        reportedBy=reporter,
        verdict=_verdict(inv.verdict),
        conf=inv.confidence if inv.confidence is not None else 0.0,
        rationale=run_headline(report, inv, mark),
        summary=[{"t": "text", "v": scrub_secrets(summary_text)}],
        status=(
            "investigating"
            if inv.status == "running"
            # Reaped/stuck runs are persisted as ``error`` — surface that to the
            # drawer so it can render a terminal "failed/interrupted" state
            # instead of an empty "complete" verdict.
            else "error"
            if inv.status == "error"
            # Operator-cancelled runs: a distinct terminal state, not a crash.
            else "cancelled"
            if inv.status == "cancelled"
            # Restart-interrupted runs: benign, re-huntable, not a failure.
            else "interrupted"
            if inv.status == "interrupted"
            else "complete"
        ),
        elapsedLabel=_elapsed(inv),
        elapsedSec=_elapsed_sec(inv),
        actions=actions,
        timeline=timeline,
        reasoning=_collect_reasoning(events),
        nodes=nodes,
        edges=edges,
        seedChat=[_chat_msg_out(m) for m in chat],
        meta=meta,
        oracle=_build_oracle(events),
        sev=_sev(alert_obj.get("severity_label")) if alert_obj else None,
        alert=_alert_meta(alert_obj, host_profile, inv),
        hostContext=[] if off_finding else _host_signals(host_profile),
        hostSignalsTotal=0 if off_finding else len(host_profile),
        hostContexts=(
            [] if off_finding else _timeline._host_contexts(enr_p.get("host_alert_profiles"))
        ),
        graphNote=graph_note,
        reputationUnchecked=_timeline.reputation_unchecked(enrichments),
        graphScope=(
            None
            if off_finding
            else _graph_scope(alert_obj, enrichments, inv, sample_data=sample_data)
        ),
        hostContextWindowHours=settings.host_risk_window_hours,
        openQuestions=open_questions,
        earlierReceipts=earlier,
        openQuestionGap=_timeline.open_question_gap(report, inv, open_questions, mark),
        openQuestionNotes=_timeline.open_question_notes(open_questions, detail_labels),
        citations=citations,
        failure=_timeline._failure_out(inv.status, events),
        resolution=report.get("resolution") or None,
        validatorNote=_note_or_none(report.get("validator_note")),
        modelText=scrub_secrets(model_text) if model_text else None,
        verdictChange=_timeline._verdict_change_out(report, events),
        impact=None if is_pipeline_fallback(report) else stored_impact(report, inv.verdict),
        impactChange=_timeline._impact_change_out(report, inv.verdict),
        gateSummary=_timeline._gate_summary_out(report, events, inv.verdict),
        hostContextGap=not off_finding
        and HOST_ALERTS_GAP_KEY in (enr_p.get("prefetch_gaps") or {}),
        gridReadsFailed=_timeline._failed_reads(events),
        gridNote=_timeline._grid_note_out(report, events, inv.verdict),
        runLimitMinutes=math.ceil(settings.investigation_run_timeout_s / 60),
        firstLine=_first_line(inv, detail_labels, now=True),
        oracleReasoning=_note_or_none(report.get("oracle_reasoning")),
        # Pipeline-failure provenance (E1.2) — non-None ONLY for a synth-failure
        # fallback run; drives the drawer's "failed before reaching a verdict"
        # panel instead of the amber Needs-info block.
        fallback=_timeline._fallback_out(report),
        errorDismissed=inv.error_dismissed_at is not None,
        errorDismissedAt=_iso_utc(inv.error_dismissed_at) or None,
        errorDismissedBy=_dismissed_by(inv),
        subject=_subject_out(inv, hunt),
        huntId=inv.hunt_id,
        huntObjective=(hunt.objective if hunt else None),
        promotedFinding=_with_flow(
            _with_name_note(_with_evidence(promoted, inv, hunt), name_note), inv, finding_hosts
        ),
        alertAcked=alert_acked,
        isSynthEval=bool(inv.is_synth_eval),
        supersededBy=superseded_by,
        supersededRun=_superseded_run_out(newer),
        standingAnalystVerdict=standing_analyst,
        writeBlockedReason=write_blocked,
        ackHold=ack_hold,
        promotedKind=action_rules.promoted_kind(inv),
        alertCases=on_cases.own,
        alertCasesComplete=on_cases.complete,
        pairCases=on_cases.pair,
        alertLiveRun=_superseded_run_out(live_run),
        currentStep=current_activity(events) if inv.status == "running" else None,
        typicalRun=typical.model_dump() if typical is not None else None,
        runClass=_run_class_of(inv),
        runClassReason=_str_or_none(report.get("run_class_reason")),
        entities=entities,
        eventTimeline=_event_timeline.investigation_event_timeline(
            events, citations, inv.status, focus_ids=_finding_focus_ids(inv, hunt)
        ),
        authorizationId=inv.authorization_id,
        authorization=authorization_ref(mark),
        outsideAuthorizedScope=outside_line,
        campaign=campaign,
        needsYouCleared=needs_you_clear.cleared_sentence(inv.report, verdict=inv.verdict),
        canCloseNoVerdict=can_close,
        canPutBack=can_put_back,
        needsYouHandled=needs_you_handled.handled_sentence(events, verdict=inv.verdict),
        canMarkHandled=can_mark,
        canUndoHandled=can_undo,
        waitsNoActionStep=waits_step,
        ruleDecision=rule_ref,
        related=related,
    )


def _apply_marks(
    rows: list[InvestigationRowOut],
    marks: dict[int, authorized_svc.Mark],
    campaigns: Mapping[str, campaign_svc.CampaignLink] | None = None,
    beyond_waits: Collection[str] = (),
) -> None:
    """Give each row its mark, the headline that its mark allows, and its campaign.

    A run whose authorization holds drops each sentence that denies an
    authorization (:func:`authorized_svc.run_text_for_mark`).
    """
    for row in rows:
        row.campaign = link_for(campaigns or {}, row.id, beyond_waits)
        mark = marks.get(row.authorizationId or 0)
        row.authorization = authorization_ref(mark)
        if row.headline:
            row.headline = authorized_svc.run_text_for_mark(row.headline, mark)


def _text_under_mark(
    report: dict[str, Any],
    inv: Investigation,
    actions: Sequence[_timeline.RecommendedActionOut],
    mark: authorized_svc.Mark | None,
) -> tuple[str, str, str | None]:
    """(summary, headline, model text) of a run under its mark.

    Each text drops each sentence that denies an authorization when the mark
    holds. The rationale of each action changes in place. The model text is
    the quote under "The model wrote". It follows the same rule: before D-38
    it was the summary of a lowered run, which dropped such a sentence.
    """
    summary, headline, model_text = _timeline._run_text(report, inv)
    for action in actions:
        action.rationale = authorized_svc.run_text_for_mark(action.rationale, mark)
    return (
        authorized_svc.run_text_for_mark(summary, mark),
        authorized_svc.run_text_for_mark(headline, mark),
        authorized_svc.run_text_for_mark(model_text, mark) if model_text else None,
    )


async def _authorization_of(
    db: Any, inv: Investigation
) -> tuple[authorized_svc.Mark | None, str | None]:
    """The mark of the authorization a run matched, and its outside line.

    The line is ``report["authorized_activity"]["line"]`` of a run that is
    outside a scope. It names an authorization. After a revoke that
    authorization covers nothing, so the line would point at a scope that is
    gone, and the page then shows none.
    """
    raw = inv.report.get(authorized_svc.REPORT_KEY) if isinstance(inv.report, dict) else None
    outside = (
        raw if isinstance(raw, dict) and raw.get("state") == authorized_svc.RUN_OUTSIDE else None
    )
    named = outside.get("id") if outside is not None else None
    marks = await authorized_svc.marks_for(
        db, [inv.authorization_id, named if isinstance(named, int) else None]
    )
    line = outside.get("line") if outside is not None else None
    scope = marks.get(named) if isinstance(named, int) else None
    shown = line if isinstance(line, str) and scope is not None and scope.holds else None
    return marks.get(inv.authorization_id or 0), shown


# The probe of the alert state did not answer: the grid was slow, or it gave
# no answer in the bound of the probe. The card then states that it does not
# know the state (range, 2026-12-21, ACK2-5).
ACK_STATE_UNREAD = (
    "soc-ai could not read the state of the alert from the grid. "
    "Security Onion can already hold the alert acknowledged."
)


def _note_unread_ack_state(actions: Sequence[Any]) -> None:
    """Add :data:`ACK_STATE_UNREAD` to each open acknowledge card that no rule blocks.

    The probe has a tight bound, so under load it gives no answer, and the
    page read that as an open alert. A read of 42 investigations in one loop
    stated 3 acknowledged alerts as open (ACK2-5). The card keeps its
    button, because an acknowledge of one alert writes nothing twice.
    """
    for action in actions:
        if action.tag != "ack" or action.applied or action.dismissed or action.blockedReason:
            continue
        action.pendingNote = " ".join(x for x in (action.pendingNote, ACK_STATE_UNREAD) if x)


@dataclasses.dataclass(frozen=True)
class _AlertCases:
    """The cases that an escalate of the page must name.

    ``own`` is the cases of the alert, and ``complete`` says whether the grid
    confirmed them. ``pair`` is the cases of other alerts with the same rule
    and machines (:mod:`soc_ai.webui.pair_cases`), read when ``own`` is empty.
    """

    own: list[CaseRefOut] = dataclasses.field(default_factory=list)
    complete: bool = False
    pair: list[CaseRefOut] = dataclasses.field(default_factory=list)


async def _ledger_case(request: Request, alert_id: str) -> str | None:
    """The case that the escalation ledger names for the alert, or None.

    Needs you reads the same row, so the page and the queue agree on whether
    the escalate waits. A failed read gives None, and the escalate then waits.
    """
    try:
        async with request.app.state.db_sessionmaker() as db:
            return (await esc_svc.cases_for_alerts(db, [alert_id])).get(alert_id)
    except Exception:
        _LOGGER.warning("the escalation ledger could not be read", exc_info=True)
        return None


async def _apply_action_rule(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    inv: Investigation,
    events: Sequence[Any],
    report: dict[str, Any],
    actions: Sequence[Any],
    *,
    superseded_by: str | None,
    analyst: StandingAnalystVerdictOut | None,
    anchor: str | None,
    anchor_status: str = anchor_check.NOT_ALERT,
    alert_gone: bool = False,
    authorized: str | None = None,
    campaign: CampaignLinkOut | None = None,
    campaign_case_id: str | None = None,
    campaign_excluded: bool = False,
) -> tuple[str | None, _AlertCases]:
    """Set the ``blockedReason`` of each action card, under the one action rule.

    The rule is :func:`action_rules.action_block`, the one the row of the
    pending-action list, the needs-you count and the execute route read, so
    the card and the row cannot disagree (V3-N2). Returns the run-level
    reason and the cases that an escalate of the page must name.

    The run-level reason holds the rules with no page state of their own: a
    promotion, and the anchor of a promotion. The settled bar and the
    escalate of the chat read it. The page shows the replay and the
    superseded run on its own, and the demo note at the press.

    The cases are read only when an escalate is open, or when a complete run
    recommends no action: the card "No automatic action" then offers an
    escalate. The page names each case and offers no second one. With no case
    of the alert, the page names the cases of its rule and its machines.
    After a verdict of an analyst the cases of the alert are read too: the
    override replaces the escalate, and the case stays (CI-10). Each other page
    of an alert reads the escalation ledger alone, for the override dialog. The
    Alerts page can open the case of an alert whose investigation offers no
    escalate, and that page load asks the grid nothing.

    A run that a campaign holds keeps its actions executable, except its
    Escalate: the campaign opens the one case. Each card then carries the
    note ``campaign`` and the link of the campaign: the analyst decides on
    the campaign (:func:`action_rules.action_note`).

    A comment goes to the case that covers the run
    (:func:`action_rules.comment_case`): the case that the escalate of the run
    opened, else ``campaign_case_id``, the case of the campaign that holds the
    run. The card of an open comment carries that case, and the card of a done
    escalate or comment carries the case of its receipt, each with its link.
    ``campaign_excluded`` is the stored exclusion of the run: the campaign
    then gives no case (:func:`action_rules.with_campaign`).
    """
    from soc_ai.api.webui.routes_actions import _observed_case_id  # noqa: PLC0415 - cycle

    promoted = action_rules.promoted_kind(inv)
    escalate_open = any(a.tag == "escalate" and not a.applied for a in actions)
    facts = action_rules.ActionFacts(
        replay=inv_svc.is_backtest(inv),
        superseded_by=superseded_by,
        promoted=promoted,
        anchor=anchor,
        anchor_status=anchor_status,
        alert_id=inv.alert_es_id,
        run_verdict=inv.verdict,
        analyst_verdict=analyst.verdict if analyst is not None else None,
        analyst_by=analyst.by if analyst is not None else None,
        case_id=_observed_case_id(list(events)),
        case_unknown=_timeline._escalate_done_with_no_case(
            _timeline._executed_actions(list(events))
        ),
        alert_case_id=(
            await _ledger_case(request, inv.alert_es_id)
            if inv.alert_es_id
            and promoted is None
            and (escalate_open or any(a.tag == "comment" and not a.applied for a in actions))
            else None
        ),
        authorized=authorized,
        demo=actions_closed(settings),
        alert_gone=alert_gone,
    )
    facts = action_rules.with_campaign(
        facts, campaign, case_id=campaign_case_id, excluded=campaign_excluded
    )
    note = action_rules.action_note(facts)
    comment_case = action_rules.comment_case(facts)
    # The rule of Needs you decides whether an action waits. The replay demo blocks
    # every write, and its count is the count of the deployment it plays.
    # Needs you reads no grid, so it cannot know that the grid no longer holds
    # the alert (ACK2-1), and it lists the acknowledge as the step. The page
    # counts that wait too and shows the write off beside the reason, with
    # the Dismiss on. It read "Nothing waits on you." while Needs you listed
    # the investigation (outside review 1, F2; range R2C-02).
    requests = action_rules.run_requests(inv)
    live = dataclasses.replace(facts, demo=False, alert_gone=False)
    for action, tool_name in zip(actions, action_tool_names(events, report), strict=False):
        block = action_rules.action_block(facts, tool_name)
        action.blockedReason = block.reason if block is not None else None
        action.blockedCode = block.code if block is not None else None
        if tool_name == "add_case_comment" and comment_case and not action.applied:
            action.case = CaseRefOut(id=comment_case)
            action.caseFrom = action_rules.comment_case_source(facts)
        if action.case is not None:
            action.case.url = case_links.case_url(settings, action.case.id)
        action.waits = (
            requests
            and not action.applied
            and not action.dismissed
            and action_rules.action_waits(live, tool_name)
        )
        if note is not None and not action.applied and not action.dismissed:
            action.noteCode = note.code
            action.note = note.reason
            action.noteHref = f"/campaigns/{facts.campaign_id}"
    write_blocked = action_rules.block_reason(
        dataclasses.replace(facts, replay=False, superseded_by=None, demo=False), None
    )
    escalate_offered = escalate_open or (not actions and inv.status == "complete")
    if not (
        inv.alert_es_id and facts.promoted is None and not facts.replay and not facts.superseded_by
    ):
        return write_blocked, _AlertCases()
    if not (escalate_offered or _timeline.analyst_decided_at(report) is not None):
        # An investigation in progress offers no override.
        if inv.status in ("running", "queued"):
            return write_blocked, _AlertCases()
        on_ledger = facts.alert_case_id or await _ledger_case(request, inv.alert_es_id)
        own = (
            [CaseRefOut(id=on_ledger, url=case_links.case_url(settings, on_ledger))]
            if on_ledger
            else []
        )
        return write_blocked, _AlertCases(own=own)
    # The page comes from the store, so a grid that does not answer must not hold
    # it. The read has the limit of the acknowledge probe. The scope of the press
    # reads the cases again with the whole limit.
    case_ids, complete = await case_links.cases_of_alert(
        request.app.state.db_sessionmaker,
        elastic,
        settings,
        inv.alert_es_id,
        timeout_s=_timeline._acked_probe_timeout_s(settings),
    )
    cases = [CaseRefOut(id=c, url=case_links.case_url(settings, c)) for c in case_ids]
    if case_ids and not facts.alert_case_id:
        # Only the grid names the case. The page offers no escalate, so a
        # comment must not ask for one (panel 1.6.2, M8). The wait of each card
        # stays as it is, because Needs you reads no grid.
        on_grid = action_rules.action_block(
            dataclasses.replace(facts, alert_case_id=case_ids[0]), "add_case_comment"
        )
        for action in actions:
            if on_grid is not None and action.blockedCode == action_rules.CODE_NO_CASE:
                action.blockedReason = on_grid.reason
    pair: list[CaseRefOut] = []
    if not cases and escalate_offered:
        pair = [
            CaseRefOut(id=c, url=case_links.case_url(settings, c))
            for c in await pair_cases.cases_of_pair(request.app.state.db_sessionmaker, inv.id)
        ]
        # An earlier escalate with no answer: the card names its case after a
        # reload too (audit 2026-12-22, walk-held-flows-6).
        earlier, held_until = await no_answer.note_for_alert(
            request.app.state.db_sessionmaker, inv.alert_es_id
        )
        for action in actions:
            if action.tag == "escalate" and not action.applied:
                action.pendingNote = earlier
                action.heldUntil = held_until
    return write_blocked, _AlertCases(own=cases, complete=complete, pair=pair)


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _run_class_of(inv: Investigation) -> str | None:
    """The budget class the run ran in: the column, else the stored report.

    A run still in flight has no column value yet. Its report has no class
    either, so the answer is None: the class is not known until the run ends.
    """
    if isinstance(inv.run_class, str) and inv.run_class:
        return inv.run_class
    report = inv.report if isinstance(inv.report, dict) else {}
    return _str_or_none(report.get("run_class"))


def _str_list(value: Any) -> list[str]:
    return [str(v) for v in value if isinstance(v, str | int)] if isinstance(value, list) else []


async def _finding_hosts_of(db: Any, runs: Sequence[Investigation]) -> dict[str, list[str]]:
    """The hosts of the finding of each finding run on a page, by run id. One read."""
    findings = await finding_names.findings_of_runs(db, runs)
    return {run_id: finding_names.hosts_of(finding) for run_id, finding in findings.items()}


def list_flow(
    inv: Investigation, finding_hosts: Sequence[str] | None
) -> tuple[str | None, str | None]:
    """(source, target) that the Investigations list row prints for a run.

    The columns of the row: the flow of the alert, or the flow of the anchor
    of a finding run, which :func:`first_line_svc.finding_pair` keeps in the
    direction of the anchor. A finding run whose anchor names no host of its
    finding prints its first host as the target and no source
    (:func:`_anchor_off_finding`). The stored ends of the report are not
    read, because they name the attacker and the victim
    (:func:`first_line_svc.finding_ends`). The anchor can be the answer of
    the victim, and its source is then the victim.
    """
    if finding_hosts and _anchor_off_finding({}, inv, list(finding_hosts)):
        return first_line_svc.finding_ends(None, None, finding_hosts)
    return inv.src_ip, inv.dest_ip


def finding_flow(inv: Investigation, finding_hosts: Sequence[str] | None) -> tuple[str, str] | None:
    """(source, target) of the anchor flow of a finding run, or None when it holds no direction.

    The rule of the Investigations list (:func:`list_flow`), for the Needs
    you row and the direction block of the investigation page (lab round
    2026-11-22, QU4). A finding that named only the internal machine that
    opened outbound sessions read "external address, arrow, internal
    machine" on both, and the list read the opposite (B5). None for a run
    that no finding promoted, and for a flow with one end or one address.
    """
    if getattr(inv, "finding_ordinal", None) is None:
        return None
    source, target = (str(end or "").strip() for end in list_flow(inv, finding_hosts))
    if not source or not target or source == target:
        return None
    return source, target


async def finding_hosts_of(db: Any, runs: Sequence[Investigation]) -> dict[str, list[str]]:
    """The hosts of the finding of each finding run, by run id: the read of the list."""
    return await _finding_hosts_of(db, runs)


def _anchor_off_finding(alert: dict[str, Any], inv: Investigation, hosts: list[str]) -> bool:
    """Whether the anchor of a finding run names an address and no host of its finding."""
    src = _str_or_none(alert.get("source_ip")) or _str_or_none(inv.src_ip)
    dst = _str_or_none(alert.get("destination_ip")) or _str_or_none(inv.dest_ip)
    return bool(src or dst) and first_line_svc.finding_pair(src, dst, hosts) == (None, None)


def _with_name_note(finding: dict[str, Any] | None, note: str | None) -> dict[str, Any] | None:
    """The promoted finding with its name note (``nameNote``), null when it has none."""
    return None if finding is None else {**finding, "nameNote": note}


def _with_flow(
    finding: dict[str, Any] | None, inv: Investigation, hosts: Sequence[str]
) -> dict[str, Any] | None:
    """The promoted finding with the direction of its anchor flow (QU4).

    ``source`` and ``target`` follow :func:`finding_flow`, the rule of the
    Investigations list. Both are null when the run holds no flow direction:
    the page then names the hosts of the finding with no arrow. ``attacker``
    and ``victim`` stay as the finding states them.
    """
    if finding is None:
        return None
    flow = finding_flow(inv, hosts)
    return {
        **finding,
        "source": flow[0] if flow else None,
        "target": flow[1] if flow else None,
    }


def _with_evidence(
    finding: dict[str, Any] | None, inv: Investigation, hunt: Hunt | None
) -> dict[str, Any] | None:
    """The promoted finding with its detail and its cited documents.

    The page shows the finding's evidence first (dogfood 2026-10-06, hunting
    C4). The finding stores both, so they are read from the same report.
    """
    if finding is None or hunt is None:
        return finding
    findings = routes_hunts._hunt_report(hunt).get("findings") or []
    ordinal = finding.get("ordinal")
    f = findings[ordinal] if isinstance(ordinal, int) and 0 <= ordinal < len(findings) else None
    if not isinstance(f, dict):
        return finding
    return {
        **finding,
        "detail": str(f.get("detail") or ""),
        "citations": _str_list(f.get("citations")),
    }


async def _recent_run_seconds(db: Any, *, limit: int = 20) -> list[float]:
    """The wall time of the newest finished investigations, in seconds."""
    rows = (
        await db.execute(
            select(Investigation.created_at, Investigation.finished_at)
            .where(
                Investigation.status == "complete",
                Investigation.finished_at.is_not(None),
            )
            .order_by(Investigation.finished_at.desc())
            .limit(limit)
        )
    ).all()
    return [
        (finished - created).total_seconds()
        for created, finished in rows
        if created is not None and finished is not None
    ]


def _oracle_line(settings: Settings, inv: Investigation, has_oracle: bool) -> str:
    """One sentence on the Oracle review of this verdict.

    Every row read "not escalated, local verdict", on a deployment where the
    Oracle was off, with no word on what the Oracle is (dogfood 2026-10-06,
    O1). The line now says why no review ran, or that the Oracle is off.
    """
    if has_oracle:
        return "Oracle review: done. The Oracle card shows its answer."
    if not settings.oracle_enabled:
        return "The Oracle is off on this deployment. No verdict goes to a review."
    conf = inv.confidence
    band = settings.oracle_escalate_below_confidence
    if inv.status != "complete" or conf is None:
        return "Oracle review: none. The investigation has no verdict to review."
    if conf >= band:
        return f"Oracle review: not needed. Confidence {conf:.2f} is above the review band."
    return f"Oracle review: not run. Confidence {conf:.2f} is under {band:.2f}."


async def _alert_verdicts(
    db: Any, inv: Investigation
) -> tuple[StandingAnalystVerdictOut | None, Investigation | None]:
    """The analyst verdict that stands on the alert, and a replay's live run.

    A new run from this page can replace the verdict of the alert. The page
    asks first when an analyst verdict stands on ANY run of the alert, and it
    names it (dogfood 2026-10-19, V1-A3). On a backtest replay it also names
    the live verdict the new run replaces (V1-A2). A hunt subject names a
    cited document, and the store reads no verdict of it as the alert's.
    """
    alert_id = inv.alert_es_id
    if not alert_id or inv_svc.is_hunt_subject(inv):
        return None, None
    found = (await inv_svc.analyst_verdicts_for_alerts(db, [alert_id])).get(alert_id)
    analyst = (
        StandingAnalystVerdictOut(
            investigationId=found.investigation_id,
            verdict=_verdict(found.verdict),
            by=found.resolved_by or None,
            via=found.resolved_via,
            at=found.resolved_at,
        )
        if found is not None
        else None
    )
    live = None
    if inv_svc.is_backtest(inv):
        live = (await inv_svc.standing_for_alerts(db, [alert_id])).get(alert_id)
    return analyst, live


def _superseded_run_out(newer: Investigation | None) -> SupersededRunOut | None:
    """What the newer run reached: its status, and its verdict once it has one."""
    if newer is None:
        return None
    status = _row_status(newer)
    if inv_svc.failed_with_analyst_verdict(newer):
        # A person set the verdict, and that is why this one replaced the older
        # one (decision E-26). The banner of the older page then names it.
        status = "complete"
    complete = status == "complete" and bool(newer.verdict)
    return SupersededRunOut(
        id=newer.id,
        status=status,
        verdict=_verdict(newer.verdict) if complete else None,
        conf=newer.confidence if complete else None,
    )


async def _answered_by(db: Any, inv: Investigation) -> str | None:
    """The run that answered this run's Request more info, when one exists.

    The alert group links a live run to its answer. A backtest replay stands
    alone, so its answer is read off the report (R2-D12). An answer that
    failed answers nothing, unless a person set its verdict, and the page
    keeps its actions.
    """
    fid = inv_svc.follow_up_id(inv)
    if not fid or fid == inv.id:
        return None
    answer = await db.get(Investigation, fid)
    if answer is None or not (
        answer.status in ("running", "complete") or inv_svc.failed_with_analyst_verdict(answer)
    ):
        return None
    return fid


async def _group_runs(db: Any, inv: Investigation) -> list[inv_svc.RunRef]:
    """Every run of the group of *inv*, newest first: its alert, or its hunt finding.

    Empty for a run that stands alone.
    """
    group_id = inv_svc.alert_group_id(inv)
    if group_id:
        return await inv_svc.runs_for_alerts(db, [group_id])
    finding = inv_svc.finding_group_id(inv)
    if finding is not None:
        return (await inv_svc.runs_for_findings(db, [finding])).get(finding, [])
    return []


async def superseding_run_id(db: Any, inv: Investigation) -> str | None:
    """The newer run that replaced *inv*, by the rule the detail page uses."""
    return _superseded_by(inv, await _group_runs(db, inv)) or await _answered_by(db, inv)


async def superseding_run_ids(db: Any, runs: Sequence[Investigation]) -> dict[str, str]:
    """:func:`superseding_run_id` for many runs: run id to the run that replaced it.

    One read of the alert groups and one of the finding groups for every run,
    so a list row pays no query of its own. A run that stands is not in the
    answer.
    """
    group_ids = sorted({g for inv in runs if (g := inv_svc.alert_group_id(inv))})
    by_group: dict[str, list[inv_svc.RunRef]] = {}
    for ref in await inv_svc.runs_for_alerts(db, group_ids):  # newest first
        by_group.setdefault(ref.alert_es_id or "", []).append(ref)
    by_finding = await inv_svc.runs_for_findings(
        db, [f for inv in runs if (f := inv_svc.finding_group_id(inv)) is not None]
    )
    out: dict[str, str] = {}
    for inv in runs:
        group_id = inv_svc.alert_group_id(inv)
        finding = inv_svc.finding_group_id(inv)
        if group_id:
            group_runs = by_group.get(group_id, [])
        elif finding is not None:
            group_runs = by_finding.get(finding, [])
        else:
            group_runs = []
        newer = _superseded_by(inv, group_runs)
        if newer is None:
            newer = await _answered_by(db, inv)
        if newer:
            out[inv.id] = newer
    return out


def _superseded_by(inv: Investigation, group_runs: Sequence[inv_svc.RunRef]) -> str | None:
    """The newer primary run of the same alert, when one replaced this run.

    None when this run is the alert's primary run, when it stands alone, and
    when the primary run is OLDER (an errored retry of a settled alert): no
    newer run replaced that one, and the page must not say so.
    """
    if not group_runs:
        return None
    primary = _primary_run_ids(group_runs)
    if inv.id in primary:
        return None
    this = next((r for r in group_runs if r.id == inv.id), None)
    for run in group_runs:  # newest-first
        if (
            run.id in primary
            and this is not None
            and (run.created_at, run.id)
            > (
                this.created_at,
                this.id,
            )
        ):
            return run.id
    return None


@router.post("/investigations/{inv_id}/cancel")
async def cancel_hunt(inv_id: str, request: Request) -> dict[str, bool]:
    """Cancel an in-flight hunt for an investigation.

    200 ``{"cancelled": true}`` if a running background task was stopped (the
    investigation lands as ``cancelled``, or as ``complete`` when its final report
    was already recorded); 404 if there is no in-flight hunt to cancel
    (it already finished, errored, or completed).
    """
    cancelled = hunt_manager.get_manager(request.app.state).cancel(inv_id)
    if not cancelled:
        raise HTTPException(
            status_code=404,
            detail={
                "reason": "not_running",
                "hint": "No hunt is running. This one already finished.",
            },
        )
    return {"cancelled": True}


# The session id of the audit records of a Dismiss and of its Undo.
ERROR_DISMISS_AUDIT_SESSION = "error-dismiss"


class ErrorDismissalOut(BaseModel):
    """The state after a Dismiss or an Undo: the fields of the detail and of the row.

    A repeat Dismiss answers the dismissal that stands, with the first time
    and the first actor. An Undo answers ``errorDismissed=False`` and two nulls.
    """

    ok: bool = True
    errorDismissed: bool = False
    errorDismissedAt: str | None = None
    errorDismissedBy: str | None = None


def _error_dismissal_out(inv: Investigation) -> ErrorDismissalOut:
    return ErrorDismissalOut(
        errorDismissed=inv.error_dismissed_at is not None,
        errorDismissedAt=_iso_utc(inv.error_dismissed_at) or None,
        errorDismissedBy=_dismissed_by(inv),
    )


async def _audit_error_dismissal(
    request: Request, kind: str, payload: dict[str, Any], *, by: str
) -> None:
    """Write the audit record of a Dismiss or of an Undo, after the store write.

    The Dismiss and the Undo change no decision of the analyst on a threat and
    nothing in Security Onion, so the record does not gate the write: it is
    not ``mutating``, and a failed write is logged and the press stands. The
    record of "Mark as handled" comes first and fails closed, because that
    mark takes an investigation out of Needs you. Needs you never counts a
    failed investigation.
    """
    try:
        audit = getattr(request.app.state, "audit", None)
        if audit is not None:
            await audit.log_kind(ERROR_DISMISS_AUDIT_SESSION, kind, payload, user=by)
    except Exception:
        change = "dismissal" if kind == "error_dismissed" else "Undo"
        _LOGGER.warning(
            "The audit record %s of investigation %s failed. The %s stands.",
            kind,
            payload.get("investigation_id"),
            change,
            exc_info=True,
        )


@router.post("/investigations/{inv_id}/dismiss-error", response_model=ErrorDismissalOut)
async def dismiss_pipeline_error(inv_id: str, request: Request) -> ErrorDismissalOut:
    """Acknowledge a run that produced no verdict so the Dashboard stops counting it.

    Both shapes the pipeline-error count holds are dismissible: an E1.2 fallback
    (the run wrote a placeholder verdict and marked the report) and a run that
    died outright, leaving no verdict at all. The second could not be cleared at
    all until now, which meant a count including it could never be worked down.
    188 such runs stood on the deployed instance, none of them acknowledged.

    Nothing about the run changes but the ack stamp: it stays visible under the
    Investigations "Pipeline error" filter as a historical fact, and stays
    re-runnable. Idempotent (a repeat ack is a no-op 200). 404 for an unknown id;
    409 when the run reached a verdict and did not fail (there is no error to
    dismiss; the button is only shown where there is one, but we guard
    server-side too). ``POST .../dismiss-error/undo`` takes the ack back.

    The ack stores the caller (``identify_caller``) beside the time, and a
    repeat keeps the first time and the first actor (owner, 2026-11-24). A
    press that wrote gets the audit record ``error_dismissed`` after the
    store write (:func:`_audit_error_dismissal`). The answer states the ack
    that stands.
    """
    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        if not is_pipeline_fallback(inv.report) and not _reached_no_verdict(inv):
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "not_pipeline_error",
                    "hint": (
                        "This investigation reached a verdict and did not fail. "
                        "There is nothing to dismiss."
                    ),
                },
            )
        got = await inv_svc.dismiss_error(db, inv_id, by=by)
        if got is None:
            raise api_error(404, "not_found", "No investigation has this id.")
        row, wrote = got
        out = _error_dismissal_out(row)
        payload = {
            "investigation_id": row.id,
            "status": row.status,
            "verdict": row.verdict,
            "user": by,
            "dismissed_at": out.errorDismissedAt,
        }
    if wrote:
        await _audit_error_dismissal(request, "error_dismissed", payload, by=by)
    return out


@router.post("/investigations/{inv_id}/dismiss-error/undo", response_model=ErrorDismissalOut)
async def undo_dismiss_pipeline_error(inv_id: str, request: Request) -> ErrorDismissalOut:
    """Take back the Dismiss of a run that produced no verdict.

    The Dismiss has no confirm, so the page offers this Undo while the
    dismissal stands. The route writes NULL back to the ack stamp, the state
    before the Dismiss: Status, the bell and the Needs retry view count the
    run again. It accepts the set of runs that the Dismiss accepts.
    Idempotent: a run with no ack answers 200 and changes nothing. 404
    ``not_found`` for an unknown id; 409 ``not_pipeline_error`` when the run
    reached a verdict and did not fail. The Undo clears the time and the
    actor. A press that cleared an ack gets the audit record
    ``error_dismissed_undone`` after the store write, with the time and the
    actor of the ack it removed.
    """
    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise api_error(404, "not_found", "No investigation has this id.")
        if not is_pipeline_fallback(inv.report) and not _reached_no_verdict(inv):
            raise api_error(
                409,
                "not_pipeline_error",
                "This investigation reached a verdict and did not fail. There is nothing to undo.",
            )
        removed = _error_dismissal_out(inv)
        got = await inv_svc.undo_dismiss_error(db, inv_id)
        if got is None:
            raise api_error(404, "not_found", "No investigation has this id.")
        row, wrote = got
        out = _error_dismissal_out(row)
        payload = {
            "investigation_id": row.id,
            "status": row.status,
            "verdict": row.verdict,
            "user": by,
            "dismissed_at": removed.errorDismissedAt,
            "dismissed_by": removed.errorDismissedBy,
        }
    if wrote:
        await _audit_error_dismissal(request, "error_dismissed_undone", payload, by=by)
    return out


# The audit session of the record of a delete.
_DELETE_AUDIT_SESSION = "investigation-delete"


def _deleted_record(inv: Investigation) -> dict[str, Any]:
    """The payload of the audit record ``investigation_deleted``: what the delete removes."""
    return {
        "investigation_id": inv.id,
        "alert_es_id": inv.alert_es_id,
        "rule_name": inv.rule_name,
        "verdict": inv.verdict,
        "status": inv.status,
        "event_at": _iso_z(inv.event_at),
        "created_at": _iso_z(inv.created_at),
        "archived": archive_store.row_is_archived(inv),
    }


@router.delete("/investigations/{inv_id}", dependencies=[Depends(require_admin_api)])
async def delete_investigation(inv_id: str, request: Request) -> dict[str, bool]:
    """Delete an investigation and its events + chat messages (admin only).

    For clearing broken/orphaned runs. Refuses to delete a still-``running``
    investigation (409) — cancel it first — so its background worker can't write
    rows back after the delete.

    The audit record ``investigation_deleted`` comes before the delete, with
    ``mutating=True``. A delete has no undo, so it never happens without its
    record: when the audit write fails, nothing changes and the route answers
    503 ``audit_unavailable``.
    """
    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise HTTPException(
                status_code=404, detail={"reason": "not_found", "hint": "investigation not found"}
            )
        if inv.status == "running":
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "still_running",
                    "hint": "Cancel the running hunt before you delete it.",
                },
            )
        record = _deleted_record(inv)
        audit = getattr(request.app.state, "audit", None)
        try:
            if audit is not None:
                await audit.log_kind(
                    _DELETE_AUDIT_SESSION, "investigation_deleted", record, user=by, mutating=True
                )
        except Exception as exc:
            _LOGGER.warning("investigations: the delete record failed, nothing deleted: %s", exc)
            raise api_error(
                503,
                "audit_unavailable",
                "soc-ai could not write the audit record, so it did not delete the "
                "investigation. Try again when the audit trail answers.",
            ) from exc
        # In the transaction of the delete: the alert keeps who deleted it.
        await rule_marks.note_deleted(db, inv, by=by)
        await inv_svc.delete(db, inv_id)
    return {"deleted": True}


_REHUNT_CAP = 50
# How many re-hunts a single bulk call actually STARTS. The rest are returned as
# skipped/"queued" so the operator re-runs them in a follow-up batch — bounding
# concurrent load on the single model route. Mirrors the hunts-side cap: a real
# incident showed 7 simultaneous runs all hitting the wall-clock and producing
# garbage, so fire-and-forget worker starts must be bounded here (the manager has
# no internal limit).
_REHUNT_START_CAP = 3


class RehuntIn(BaseModel):
    # Cap at the input boundary so an oversized payload is rejected before the
    # dedup loop deserializes/iterates it.
    inv_ids: list[str] = Field(max_length=_REHUNT_CAP)


class RehuntResultOut(BaseModel):
    started: list[dict[str, str]]  # [{invId, newInvId, alertEsId}]
    skipped: list[dict[str, str]]  # [{invId, reason}]


def _grid_skip_reason(exc: BaseException) -> str:
    """Label a mid-batch grid failure the way the raised guard would label it.

    Read off ``_es_api_error_http``'s own 4xx/5xx split instead of restating it,
    so one exception cannot get two diagnoses: the SAME ES rejection that answers
    400 ``bad_query`` when nothing has started yet is reported as ``bad_query``
    in the partial result too, rather than as an outage that never happened. It
    also means this label tracks that split for free if it is ever corrected.
    """
    if isinstance(exc, ApiError) and _es_api_error_http(exc).status_code == 400:
        return "bad_query"
    return "grid_unavailable"


async def _resolve_name(
    request: Request, settings: Settings, elastic: ElasticClient, alert_id: str
) -> str | None:
    """The name of an alert from the grid, in the time limit of one grid read.

    A grid error propagates. None when the grid does not hold the alert.
    """
    async with asyncio.timeout(settings.webui_grid_timeout_s):
        _, name = await routes_hunts.resolve_alert_for_hunt(
            elastic,
            settings,
            alert_id,
            at=await inv_svc.lookup_time(request.app.state.db_sessionmaker, alert_id),
        )
    return name


def _lead_promotion(inv: Investigation, anchor_kind: str | None) -> bool:
    """Whether a refused new run concerns a promoted lead, not a finding.

    A promoted row is a lead run when it is no finding run. Another row over
    a promoted anchor follows the promotion that anchors the document
    (``anchor_kind`` from :func:`inv_svc.hunt_anchor_kinds`). The console has
    a Re-run for a finding run and none for a lead run, so the refusal names
    the remedy that exists.
    """
    if inv_svc.is_promoted(inv):
        return inv.kind != "hunt" and inv.finding_ordinal is None
    return anchor_kind == "lead"


async def _in_progress(request: Request, alert_id: str) -> str | None:
    """The investigation of the alert that runs now, or None.

    The rule of ``POST /hunt``. The caller holds ``hunt_manager.start_lock`` of
    the alert from this read until the row of the new investigation exists.
    """
    async with request.app.state.db_sessionmaker() as db:
        newest = (await inv_svc.latest_for_alerts(db, [alert_id])).get(alert_id)
    return str(newest.id) if newest is not None and newest.status == "running" else None


@router.post("/investigations/rehunt", response_model=RehuntResultOut)
async def bulk_rehunt(  # noqa: PLR0915 — linear per-id skip/start loop, each guard is a short early continue
    request: Request,
    body: RehuntIn,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> RehuntResultOut:
    """Re-launch a fresh investigation for each of the supplied investigation ids.

    Deduplicates the input list. The cap is enforced by request validation
    (``RehuntIn.inv_ids`` has ``max_length=_REHUNT_CAP``, so an oversized
    request is rejected with 422 before reaching here).  Unknown ids are skipped
    with ``"not_found"``; ids whose investigation has no ``alert_es_id`` are
    skipped with ``"no_alert"``.  Successful entries receive a new investigation
    id via the same path as ``POST /hunt``. An alert whose investigation is in
    progress is skipped with ``"hunt_in_progress"``.
    """
    started_by = await identify_caller(request)
    # Deduplicate while preserving order.
    seen: set[str] = set()
    unique_ids: list[str] = []
    for inv_id in body.inv_ids:
        if inv_id not in seen:
            seen.add(inv_id)
            unique_ids.append(inv_id)

    started: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    # One grid budget for the WHOLE batch, not one per row. Every nameless id
    # runs the SAME resolver query, so once that has failed the rest will fail
    # the same way — and re-probing an accepting-but-silent grid costs a full
    # webui_grid_timeout_s every time. Nameless rows are exactly the runs that
    # died early, i.e. the ones an analyst bulk re-hunts to clean up AFTER an
    # outage, plausibly while the grid is still sick: at the 50-id cap that was
    # 49 consecutive timeouts, minutes past the SPA's own client timeout, with
    # the server still starting runs nobody is left watching for.
    #
    # The cost if the failure really was transient is bounded and small:
    # _REHUNT_START_CAP already limits this call to 3 starts and we only get here
    # with at least one, so at most two re-hunts are deferred — and they are
    # deferred into the skipped list, which the analyst re-runs, not dropped.
    grid_skip_reason: str | None = None

    # The cap is already guaranteed by RehuntIn's max_length validation;
    # all rows are fetched in a SINGLE query (was one session-open + one
    # SELECT per id — an N+1).
    eligible = unique_ids

    inv_by_id: dict[str, Investigation] = {}
    promoted_anchors: dict[str, str] = {}
    analyst_alerts: set[str] = set()
    if eligible:
        async with request.app.state.db_sessionmaker() as db:
            rows = (
                (await db.execute(select(Investigation).where(Investigation.id.in_(eligible))))
                .scalars()
                .all()
            )
            inv_by_id = {inv.id: inv for inv in rows}
            # Anchor-keyed, like POST /investigate and execute-action: a
            # re-investigation of a promoted finding lands an ordinary
            # kind="suricata" row over the same anchor, and relaunching THAT
            # row through the manager's default kind would run with SO writes
            # on over cited telemetry that has no SO alert behind it. An
            # anchor that is a real alert reruns (dogfood 2026-10-21).
            # The kind of the promotion picks the reason a skip names.
            promoted_anchors = await inv_svc.hunt_anchor_kinds(
                db, [inv.alert_es_id for inv in rows if inv.alert_es_id]
            )
            # A new run can replace an analyst verdict on any run of the
            # alert. The page asks first and names the verdict (dogfood
            # 2026-10-19, R2-D1 and V1-A3). This list has no confirm, so it
            # skips the alert and names the reason.
            analyst_alerts = set(
                await inv_svc.analyst_verdicts_for_alerts(
                    db, [inv.alert_es_id for inv in rows if inv.alert_es_id]
                )
            )

    # One grid search for the anchors of the batch, after the store session.
    anchor_states = await anchor_check.alert_status(
        request.app.state,
        [
            inv.alert_es_id
            for inv in inv_by_id.values()
            if inv.alert_es_id in promoted_anchors and not inv_svc.is_promoted(inv)
        ],
    )

    for inv_id in eligible:
        inv = inv_by_id.get(inv_id)
        if inv is None:
            skipped.append({"invId": inv_id, "reason": "not_found"})
            continue

        anchor_state = (
            anchor_states.get(inv.alert_es_id or "", anchor_check.UNKNOWN)
            if inv.alert_es_id in promoted_anchors
            else anchor_check.ALERT
        )
        if inv_svc.is_promoted(inv) or anchor_state == anchor_check.NOT_ALERT:
            # A promoted finding's anchor is cited telemetry, not an SO alert —
            # relaunching it here would mint an unlabeled kind="suricata"
            # duplicate carrying the finding title as rule_name (the exact
            # string the group-ack guard exists to keep out). Re-run on the
            # finding's investigation (the promote route with rerun) is the
            # sanctioned re-run. A lead run has no such Re-run, so its skip
            # names the lead.
            lead = _lead_promotion(inv, promoted_anchors.get(inv.alert_es_id or ""))
            skipped.append({"invId": inv_id, "reason": "lead_kind" if lead else "hunt_kind"})
            continue

        if anchor_state == anchor_check.UNKNOWN:
            # The grid did not say whether the anchor is an alert. The new
            # run could write to Security Onion, so the batch skips it.
            skipped.append({"invId": inv_id, "reason": "anchor_unread"})
            continue

        if not inv.alert_es_id:
            skipped.append({"invId": inv_id, "reason": "no_alert"})
            continue

        if inv.alert_es_id in analyst_alerts:
            skipped.append({"invId": inv_id, "reason": "analyst_verdict"})
            continue

        # Concurrency guard: start at most _REHUNT_START_CAP runs this call — the
        # hunt manager is fire-and-forget with no internal limit, so the cap lives
        # here. Eligible ids past the cap are deferred ("queued"). Checked BEFORE
        # the name-resolve below so we also avoid firing ES lookups we won't use.
        if len(started) >= _REHUNT_START_CAP:
            skipped.append({"invId": inv_id, "reason": "queued"})
            continue

        # Prefer the stored name; if this row was itself created nameless (a pre-fix
        # row, or a selected-id run that died early), re-resolve from ES so the new
        # row is named rather than inheriting the NULL.
        rehunt_name = inv.rule_name
        if rehunt_name == NOTICE_DATASET and grid_skip_reason is None:
            # An older release named each notice after its dataset, so the row
            # of the note on the Alerts page never showed the verdict. The new
            # run takes the name of the row. The test reads the name only: a run
            # that died early keeps the birth kind "suricata". The stored name
            # is a valid name, so a grid error never blocks the start.
            try:
                rehunt_name = (
                    await _resolve_name(request, settings, elastic, inv.alert_es_id) or rehunt_name
                )
            except (TimeoutError, TransportError, ApiError) as exc:
                _LOGGER.warning(
                    "rehunt: name lookup of the notice of %s failed (grid). "
                    "The investigation starts with the stored name",
                    inv_id,
                    exc_info=True,
                )
                grid_skip_reason = _grid_skip_reason(exc)
        if not rehunt_name:
            if grid_skip_reason is not None:
                # The grid already answered for this batch. Skip — reported, never
                # started and never silently dropped — without paying to ask again.
                skipped.append({"invId": inv_id, "reason": grid_skip_reason})
                continue
            try:
                rehunt_name = await _resolve_name(request, settings, elastic, inv.alert_es_id)
            except (TimeoutError, TransportError, ApiError) as exc:
                # A down grid must not discard re-hunts this call ALREADY started:
                # raising here would report failure for live background runs and
                # invite a retry that starts each of them a second time. With
                # nothing started yet there is no write to protect, so answer with
                # the house error; otherwise degrade this id to a skip and return
                # the honest partial result.
                if started:
                    _LOGGER.warning(
                        "rehunt: name resolve failed for %s (grid) — skipping it and "
                        "every remaining nameless row this call",
                        inv_id,
                        exc_info=True,
                    )
                    grid_skip_reason = _grid_skip_reason(exc)
                    skipped.append({"invId": inv_id, "reason": grid_skip_reason})
                    continue
                if isinstance(exc, ApiError):
                    raise _es_api_error_http(exc) from exc
                raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
        # One start of an alert at a time, as POST /hunt does it. A second press
        # then finds the investigation of the first one (L-08).
        async with hunt_manager.start_lock(inv.alert_es_id):
            if await _in_progress(request, inv.alert_es_id) is not None:
                skipped.append({"invId": inv_id, "reason": "hunt_in_progress"})
                continue
            new_inv_id = await hunt_manager.get_manager(request.app.state).start(
                request.app.state,
                alert_id=inv.alert_es_id,
                started_by=started_by,
                rule_name=rehunt_name,
            )
        if new_inv_id is None:
            skipped.append({"invId": inv_id, "reason": "could_not_start"})
            continue

        started.append({"invId": inv_id, "newInvId": new_inv_id, "alertEsId": inv.alert_es_id})

    return RehuntResultOut(started=started, skipped=skipped)


def _open_questions_of(inv: Investigation, events: Sequence[Any] = ()) -> list[str]:
    """The prior run's open questions: the report's, else the transcript's.

    Same source as the detail's ``openQuestions`` so the focused re-run targets
    the questions the analyst read on the page. The page drops a statement that
    an authorization answers. The re-run gets it, because the model never reads
    an authorization.
    """
    report = inv.report if isinstance(inv.report, dict) else {}
    return _timeline._open_questions_out(report, list(events))


def _focus_hint_from_questions(questions: list[str]) -> str:
    """Render prior open questions as a numbered focus block for the seed prompt."""
    return "\n".join(f"{i}. {q}" for i, q in enumerate(questions, 1))


@router.post("/investigations/{inv_id}/request-more-info")
async def request_more_info(
    inv_id: str,
    request: Request,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> dict[str, str]:
    """Launch a FOCUSED re-investigation to close a ``needs_more_info`` verdict.

    "One-click request more info": re-runs the investigation on the SAME alert
    as *inv_id* (identical mechanism to ``POST /hunt`` / rehunt), but SEEDS the
    fresh run with the prior investigation's open questions as a ``focus_hint``
    so the new investigation TARGETS those specific gaps instead of starting
    cold.

    Only valid when the source investigation landed ``needs_more_info`` — any
    other verdict is a 409 (the button is only shown for that verdict, but we
    guard server-side too). Returns ``{"investigation_id": <new_inv_id>}`` so
    the SPA can navigate + poll it exactly like a re-hunt.
    """
    started_by = await identify_caller(request)

    async with request.app.state.db_sessionmaker() as db:
        got = await inv_svc.get_with_events(db, inv_id)
        inv, inv_events = got if got is not None else (None, [])
        # Anchor-keyed, like bulk re-hunt: an ordinary row over a promoted
        # anchor (a re-investigation) is as much off-limits as the promoted
        # row itself — the manager's default kind would relaunch it with SO
        # writes on over cited telemetry that has no SO alert behind it. An
        # anchor that is a real alert reruns (dogfood 2026-10-21). The kind
        # of the promotion picks the remedy the refusal names.
        anchor_kind = (
            (await inv_svc.hunt_anchor_kinds(db, [inv.alert_es_id])).get(inv.alert_es_id)
            if inv is not None and inv.alert_es_id and not inv_svc.is_promoted(inv)
            else None
        )
        over_promoted_anchor = anchor_kind is not None

    if inv is None:
        raise HTTPException(status_code=404, detail={"reason": "not_found"})
    anchor_state = (
        (await anchor_check.alert_status(request.app.state, [inv.alert_es_id or ""])).get(
            inv.alert_es_id or "", anchor_check.UNKNOWN
        )
        if over_promoted_anchor
        else anchor_check.ALERT
    )
    if anchor_state == anchor_check.UNKNOWN:
        raise HTTPException(
            status_code=503,
            detail={"reason": "anchor_unread", "hint": action_rules.ANCHOR_UNREAD},
        )
    if inv_svc.is_promoted(inv) or anchor_state != anchor_check.ALERT:
        # Re-run on the finding's investigation (the promote route with
        # rerun) is the sanctioned re-run for a promoted finding —
        # relaunching here would mint an unlabeled kind="suricata" duplicate
        # against the same anchor telemetry doc. A lead run has no re-run in
        # the console, so its refusal names Resolve in chat.
        lead = _lead_promotion(inv, anchor_kind)
        raise HTTPException(
            status_code=409,
            detail={
                "reason": "hunt_kind_no_rerun",
                "hint": (
                    finding_promotion.LEAD_NO_RERUN_HINT
                    if lead
                    else finding_promotion.FINDING_RERUN_HINT
                ),
            },
        )
    if not inv.alert_es_id:
        raise HTTPException(
            status_code=409,
            detail={
                "reason": "no_alert",
                "hint": (
                    "This investigation has no alert reference. soc-ai cannot investigate it again."
                ),
            },
        )
    # `inconclusive` (a self-consistency vote split) is grouped with
    # needs_more_info here: both are terminal NON-committed verdicts, and a
    # focused re-investigation is exactly the right next step for either.
    if (inv.verdict or "").strip() not in ("needs_more_info", "inconclusive"):
        # A page that is older than the verdict sends this press too.
        words = first_line_svc.VERDICT_WORDS.get((inv.verdict or "").strip())
        held = f"the verdict {words.lower()}" if words else "no verdict"
        raise HTTPException(
            status_code=409,
            detail={
                "reason": "not_needs_more_info",
                "hint": (
                    f"This investigation has {held}. Only an investigation with the "
                    "verdict needs more info or inconclusive takes new questions. "
                    "Load the page again."
                ),
            },
        )

    await _refuse_answered(request, inv_id)

    questions = _open_questions_of(inv, inv_events)
    focus_hint = _focus_hint_from_questions(questions) if questions else None

    # Re-resolve the display name if the source row was created nameless.
    rmi_name = inv.rule_name
    if rmi_name == NOTICE_DATASET:
        # A notice of an older release takes the name of its row, as in the bulk
        # re-hunt above. A grid error keeps the stored name and starts.
        try:
            rmi_name = await _resolve_name(request, settings, elastic, inv.alert_es_id) or rmi_name
        except (TimeoutError, TransportError, ApiError):
            _LOGGER.warning(
                "request more info: name lookup of the notice of %s failed (grid). "
                "The investigation starts with the stored name",
                inv_id,
                exc_info=True,
            )
    if not rmi_name:
        try:
            rmi_name = await _resolve_name(request, settings, elastic, inv.alert_es_id)
        except (TimeoutError, TransportError) as exc:
            raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
        except ApiError as exc:
            raise _es_api_error_http(exc) from exc

    # One start of an alert at a time, as POST /hunt does it (L-08). The answer
    # is read again under the lock, because another press can have started it.
    # The lock covers the link too: a backtest replay finds its answer by it.
    async with hunt_manager.start_lock(inv.alert_es_id):
        await _refuse_answered(request, inv_id)
        running = await _in_progress(request, inv.alert_es_id)
        if running is not None:
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "hunt_in_progress",
                    "running_inv_id": running,
                    "hint": (
                        "An investigation is already running for this alert. "
                        "Open it, or cancel it before you start another."
                    ),
                },
            )
        new_inv_id = await hunt_manager.get_manager(request.app.state).start(
            request.app.state,
            alert_id=inv.alert_es_id,
            started_by=started_by,
            rule_name=rmi_name,
            focus_hint=focus_hint,
        )
        if new_inv_id is None:
            raise api_error(
                503,
                "could_not_start",
                "The console did not start the investigation. Check the model gateway in Settings.",
            )
        async with request.app.state.db_sessionmaker() as db:
            await inv_svc.record_follow_up(
                db, inv_id, follow_up_id=new_inv_id, requested_by=started_by
            )
    return {"investigation_id": new_inv_id}


async def _refuse_answered(request: Request, inv_id: str) -> None:
    """409 when a newer investigation answers this one, by the store as it stands now.

    One question, one answer. A second press started a second run on a run the
    page already called answered (R2-D12).
    """
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        answered = await superseding_run_id(db, inv) if inv is not None else None
    if answered:
        raise HTTPException(
            status_code=409,
            detail={
                "reason": "already_answered",
                "invId": answered,
                "hint": f"Investigation {answered} answers this investigation. Open it.",
            },
        )


# ── Close with no verdict (lab round 2026-11-22, EX4) ──────────────────────


class CloseNoVerdictIn(BaseModel):
    """A close of one investigation with no verdict, with the reason of the analyst."""

    reason: str = Field(default="", max_length=2000)


class CloseNoVerdictOut(BaseModel):
    """``needsYouCleared`` is the line of the investigation page after the
    write, as ``GET /investigations/{id}`` states it. Null after a put back."""

    needsYouCleared: str | None = None


async def _refuse_not_waiting(db: Any, inv: Investigation) -> None:
    """409 unless the investigation waits in Needs you with a verdict that is not settled.

    The rule is the rule of the queue (:func:`inv_svc.waits_unsettled`), so
    the route takes each investigation that the queue holds by its verdict,
    whatever its status, and no other. A second rule here took a status and a
    verdict: it refused an investigation that failed after its report, and it
    took an investigation that a newer one replaced and a backtest replay.
    ``already_cleared`` names an item that only a close holds out of the
    queue: the put back applies to it (:func:`needs_you_clear.can_put_back`).
    """
    if await inv_svc.waits_unsettled(db, inv.id):
        return
    if await needs_you_clear.can_put_back(db, inv):
        raise api_error(
            409,
            "already_cleared",
            "This item is closed already. Open the investigation to see who closed it.",
        )
    raise api_error(
        409,
        "not_waiting",
        "Close with no verdict applies only to an investigation that waits in Needs you "
        "with a verdict that needs more info.",
    )


@router.post("/investigations/{inv_id}/close-no-verdict", response_model=CloseNoVerdictOut)
async def close_with_no_verdict(
    inv_id: str, body: CloseNoVerdictIn, request: Request
) -> CloseNoVerdictOut:
    """Take one investigation with no settled verdict out of Needs you.

    The investigation must wait in Needs you with a verdict that is not
    settled, by the rule of the queue (:func:`_refuse_not_waiting`).

    The clear of ``soc-ai needs-you clear`` for this one investigation
    (:func:`needs_you_clear.close_one`): the audit record
    ``needs_you_cleared`` first, then the record
    ``report["needs_you_cleared"]`` with the person, the time and the reason.
    A failed audit write changes nothing. The close writes nothing to
    Security Onion, changes no verdict and dismisses no action. The mark is
    on this investigation only: a later investigation of the same alert
    waits again.

    Refusals: 404 ``not_found``; 409 ``not_waiting`` and
    ``already_cleared``; 422 ``reason_required``; 503 ``clear_failed``.
    """
    by = await identify_caller(request)
    reason = scrub_secrets(" ".join(body.reason.split()))
    if not reason:
        raise api_error(422, "reason_required", "State the reason.")
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise api_error(404, "not_found", "No investigation has this id.")
        await _refuse_not_waiting(db, inv)
        result = await needs_you_clear.close_one(
            db,
            inv,
            reason=reason,
            by=by,
            audit=getattr(request.app.state, "audit", None),
            state=request.app.state,
        )
        if result.failed is not None:
            raise api_error(
                503,
                "clear_failed",
                "soc-ai could not store the close, so it changed nothing. Try again.",
            )
        await db.refresh(inv)
        return CloseNoVerdictOut(needsYouCleared=needs_you_clear.cleared_sentence(inv.report))


@router.post("/investigations/{inv_id}/close-no-verdict/undo", response_model=CloseNoVerdictOut)
async def put_back_in_needs_you(inv_id: str, request: Request) -> CloseNoVerdictOut:
    """Put one investigation back in Needs you: remove the mark of a close with no verdict.

    :func:`needs_you_clear.restore`, the restore of the command: the audit
    record ``needs_you_restored`` first, then the record goes. The clear of a
    true positive also dismissed its actions, so the command restores it.

    The investigation must wait again after the press
    (:func:`needs_you_clear.can_put_back`, the rule of the page control). A
    later verdict or a newer investigation keeps it out of the queue, and the
    route then answers ``not_waiting`` and writes nothing.

    Refusals: 404 ``not_found`` and ``not_cleared``; 409 ``verdict_settled``
    and ``not_waiting``; 503 ``restore_failed``.
    """
    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise api_error(404, "not_found", "No investigation has this id.")
        report = inv.report if isinstance(inv.report, dict) else {}
        if not isinstance(report.get(inv_svc.NEEDS_YOU_CLEARED_KEY), dict):
            raise api_error(
                404, "not_cleared", "No close holds this investigation out of Needs you."
            )
        if not needs_you_clear.unsettled_record(report):
            raise api_error(
                409,
                "verdict_settled",
                "The clear of a true positive dismissed its actions. "
                "Restore it with the command soc-ai needs-you restore.",
            )
        if not await needs_you_clear.can_put_back(db, inv):
            raise api_error(
                409,
                "not_waiting",
                "Put back applies only to an investigation that then waits in Needs you.",
            )
        try:
            await needs_you_clear.restore(
                db, inv_id, by=by, audit=getattr(request.app.state, "audit", None)
            )
        except Exception as exc:
            await db.rollback()
            _LOGGER.warning("needs-you: the put back of %s failed: %s", inv_id, exc)
            raise api_error(
                503,
                "restore_failed",
                "soc-ai could not put the item back, so it changed nothing. Try again.",
            ) from exc
    return CloseNoVerdictOut(needsYouCleared=None)


# ── Mark as handled (owner decision 2026-11-23) ────────────────────────────


class HandledOut(BaseModel):
    """``needsYouHandled`` is the line of the investigation page after the
    write, as ``GET /investigations/{id}`` states it. Null after a put back.
    ``canUndoHandled`` is the page field of the put back after the write."""

    needsYouHandled: str | None = None
    canUndoHandled: bool = False


async def _handled_events(db: Any, inv_id: str) -> list[Any]:
    got = await inv_svc.get_with_events(db, inv_id)
    return list(got[1]) if got is not None else []


@router.post("/investigations/{inv_id}/handled", response_model=HandledOut)
async def mark_as_handled(inv_id: str, request: Request) -> HandledOut:
    """Take one true positive with no step that the console can write out of Needs you.

    The analyst agrees with the verdict and did the work by hand. The rule
    of the page control decides (:func:`routes_meta.handled_controls`): a
    true positive that waits in Needs you with text actions only, a
    promotion with no action, or writes that the promotion blocks for good.
    The press takes no note.

    :func:`needs_you_handled.mark`: the audit record ``needs_you_handled``
    first, then the investigation event with the person and the time. A
    failed audit write changes nothing. The mark writes nothing to Security
    Onion and changes no verdict, no report and no action. It is on this
    investigation only: a later investigation of the same alert waits again.

    Refusals: 404 ``not_found``; 409 ``already_handled`` and
    ``not_waiting``; 503 ``mark_failed``.
    """
    from soc_ai.api.webui.routes_meta import handled_controls  # noqa: PLC0415 - cycle

    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise api_error(404, "not_found", "No investigation has this id.")
        can_mark, can_undo = await handled_controls(db, inv, state=request.app.state)
        if can_undo:
            raise api_error(
                409,
                "already_handled",
                "This investigation is marked as handled already. "
                "Open the investigation to see who marked it.",
            )
        if not can_mark:
            raise api_error(
                409,
                "not_waiting",
                "Mark as handled applies only to a true positive that waits in Needs you "
                "with no action that soc-ai can execute.",
            )
        try:
            await needs_you_handled.mark(
                db, inv, by=by, audit=getattr(request.app.state, "audit", None)
            )
        except Exception as exc:
            await db.rollback()
            _LOGGER.warning("needs-you: the mark of %s failed: %s", inv_id, exc)
            raise api_error(
                503,
                "mark_failed",
                "soc-ai could not store the change, so it changed nothing. Try again.",
            ) from exc
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise api_error(404, "not_found", "No investigation has this id.")
        _can_mark, can_undo = await handled_controls(db, inv, state=request.app.state)
        events = await _handled_events(db, inv_id)
        return HandledOut(
            needsYouHandled=needs_you_handled.handled_sentence(events, verdict=inv.verdict),
            canUndoHandled=can_undo,
        )


@router.post("/investigations/{inv_id}/handled/undo", response_model=HandledOut)
async def put_back_handled(inv_id: str, request: Request) -> HandledOut:
    """Put one investigation back in Needs you: end the mark of "Mark as handled".

    :func:`needs_you_handled.undo`: the audit record
    ``needs_you_handled_undone`` first, then the investigation event of the
    put back. The investigation must wait again after the press
    (:func:`routes_meta.handled_controls`, the rule of the page control). A
    later write, a later verdict or a newer investigation keeps it out of
    the queue, and the route then answers ``not_waiting`` and writes nothing.

    Refusals: 404 ``not_found`` and ``not_handled``; 409 ``not_waiting``;
    503 ``restore_failed``.
    """
    from soc_ai.api.webui.routes_meta import handled_controls  # noqa: PLC0415 - cycle

    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise api_error(404, "not_found", "No investigation has this id.")
        if needs_you_handled.standing_mark(await _handled_events(db, inv_id)) is None:
            raise api_error(404, "not_handled", "This investigation is not marked as handled.")
        _can_mark, can_undo = await handled_controls(db, inv, state=request.app.state)
        if not can_undo:
            raise api_error(
                409,
                "not_waiting",
                "Put back applies only to an investigation that then waits in Needs you.",
            )
        try:
            await needs_you_handled.undo(
                db, inv, by=by, audit=getattr(request.app.state, "audit", None)
            )
        except Exception as exc:
            await db.rollback()
            _LOGGER.warning("needs-you: the put back of the mark of %s failed: %s", inv_id, exc)
            raise api_error(
                503,
                "restore_failed",
                "soc-ai could not put the item back, so it changed nothing. Try again.",
            ) from exc
    return HandledOut(needsYouHandled=None, canUndoHandled=False)
