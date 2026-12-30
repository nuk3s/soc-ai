"""Hunt console: hunt rows/detail/chat + starting hunts on alerts."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from datetime import UTC, datetime, time, timedelta
from time import monotonic
from typing import Any, NamedTuple

from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import and_, case, func, literal, or_, select
from sse_starlette.sse import EventSourceResponse

from soc_ai.agent.context import HuntSubject, build_hunt_subject
from soc_ai.agent.prompts import FocusOrigin
from soc_ai.api.bounds import StoreInt, StoreTime, check_window
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.hunt_runner import BLIND_HUNT_CAUSE
from soc_ai.api.hunt_runner import sse_encode as hunt_sse_encode
from soc_ai.api.security import identify_caller
from soc_ai.api.webui import action_rules
from soc_ai.api.webui._campaign_link import CampaignLinkOut, link_for, link_out
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._event_timeline import EventTimelineOut, hunt_event_timeline
from soc_ai.api.webui._shared import (
    _ago,
    _iso_utc,
    observation_source,
    require_admin_api,
    router,
)
from soc_ai.api.webui._timeline import (
    TimelineStepOut,
    _compact,
    _tool_step,
    grid_reads_sentence,
)
from soc_ai.api.webui.kind_labels import kind_label
from soc_ai.api.webui.routes_alerts import _es_api_error_http, _grid_unavailable
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import Settings
from soc_ai.demo.guard import (
    DEMO_NO_ALERT_HINT,
    DEMO_NO_RECORDING_HINT,
    actions_closed,
    interactive,
    is_demo,
)
from soc_ai.demo.hunt_replay import DEMO_NO_HUNT_HINT, pick_canned_hunt, recorded_hunt_for
from soc_ai.demo.replay import find_replay, sample_alert, start_background_replay
from soc_ai.hunting import campaign_block, finding_match
from soc_ai.secret_scrub import scrub_secrets
from soc_ai.so_client import id_lookup
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.so_client.fields import detection_name_of_source
from soc_ai.so_client.inventory import discover_datasets
from soc_ai.store import analytics as analytics_store
from soc_ai.store import first_line as first_line_svc
from soc_ai.store import host_dossier as dossier_store
from soc_ai.store import hunt_schedules as hs_svc
from soc_ai.store import hunt_templates as ht_svc
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.archive import ArchivedMode, archive_state, archived_cond
from soc_ai.store.models import (
    Hunt,
    HuntEvent,
    HuntSchedule,
    HuntTemplate,
    Investigation,
    Lead,
)
from soc_ai.store.observation_event_times import investigation_event_times
from soc_ai.tools.query_events import _MAX_TIME_RANGE_MINUTES
from soc_ai.webui import (
    anchor_check,
    finding_promotion,
    hunt_console_manager,
    hunt_findings,
    hunt_manager,
    timeline_labels,
)
from soc_ai.webui import related as related_svc

_LOGGER = logging.getLogger(__name__)

# ── Hunts (Hunt Console) ─────────────────────────────────────────────────────
# A Hunt is broader than an Investigation: it correlates across hosts/time or a
# free-form objective and lands findings + a narrative (HuntReport), rather than
# a single-alert verdict. Read-only in this phase. The chat-driven hunt runs on
# the hunt agent (soc_ai.agent.hunt) via the HuntConsoleManager background task.


# One sentence for the three places a console refuses to start a run. The
# console returns None when no model is reachable or the manager is saturated,
# and "could_not_start" alone sent the second dogfood to the server log.
_COULD_NOT_START_HINT = "The console did not start the work. Check the model gateway in Settings."


def _could_not_start() -> HTTPException:
    return api_error(503, "could_not_start", _COULD_NOT_START_HINT)


def _lead_not_found(lead_id: int) -> HTTPException:
    return api_error(
        404,
        "lead_not_found",
        f"No lead has the id {lead_id}. The Hunts page lists the open leads.",
    )


class HuntStatOut(BaseModel):
    label: str
    value: str
    sub: str
    tone: str


class ArchiveStateOut(BaseModel):
    """The archive state of one record (migration 0080).

    ``at`` is the time of the archive as ISO-8601 UTC, ``by`` the operator
    and ``reason`` the reason of the press. A record that is not archived
    carries null in place of this object.
    """

    at: str | None = None
    by: str | None = None
    reason: str | None = None


def archive_out(row: Any) -> ArchiveStateOut | None:
    """The archive state of a hunt or a lead for an answer, or None."""
    found = archive_state(row)
    if found is None:
        return None
    at = found.get("at")
    return ArchiveStateOut(
        at=_iso_utc(at) if isinstance(at, datetime) else None,
        by=found.get("by"),
        reason=found.get("reason"),
    )


class HuntRowOut(BaseModel):
    id: str
    objective: str
    kind: str
    status: str
    findingCount: int = 0
    # Findings that claim a threat, and how the hunt ended. A hunt whose only
    # finding is the record that it could not run is not "Complete · 1
    # finding": six rows read that way on one screen in the second dogfood.
    threatFindingCount: int = 0
    # How the hunt ended, one of soc_ai.hunting.outcome.OUTCOMES: threat_found,
    # no_threat, no_answer, suspicious, could_not_run, running, investigating,
    # threats_confirmed, no_threat_confirmed and not_confirmed. The list row, the
    # hunt page and the bell read this one field. A run that could not reach
    # the grid read "No threat observed" on three surfaces before it existed.
    outcome: str = ""
    # The words every surface prints for that outcome.
    outcome_label: str = ""
    # The sentence under the label: why a hunt could not run, the gap a hunt
    # could not answer, or the assessment of the hunt when the label claims
    # another one. Empty when the label says it all.
    outcome_headline: str = ""
    # The assessment the model stated in the report (soc_ai.hunting.assessment),
    # folded: no_malicious_indication, suspicious, malicious or
    # cannot_determine. Null on a report with no valid value, and on a hunt
    # from before the field. The outcome reads it (design 2026-11-24).
    assessment: str | None = None
    # The assessment the hunt states: the field above, else the opening words
    # of the narrative of a complete hunt (a report from before the field
    # states it there). The hunt page reads the two the same way. The list row
    # states the answer in the tone of the page when the verdicts oppose it
    # (review 2026-12-06, N2). Read model only: the outcome does not read it.
    stated_assessment: str | None = None
    # The plain title of the hunt (soc_ai.hunting.hunt_words.hunt_title). A
    # catalog run reads "<analytic title>, last 24 h" and a lead hunt reads
    # "Lead 6 hunt: domainadmin on SR-DC01". The objective stays the record.
    title: str = ""
    # The steps of a hunt that stopped (STOPPED_STATUSES). Null for any other
    # hunt. The row reads "Stopped with an error after 14 steps".
    steps: int | None = None
    affectedHosts: int = 0
    # The hosts that the hunt page lists under "Hosts named": each host that a
    # finding names, and the affected hosts (decision D-20). The list counted
    # the affected hosts, so it read 0 for a hunt whose page showed 1 host.
    hostsNamed: int = 0
    confidence: float | None = None
    startedBy: str = ""
    # The class that started the hunt: analyst, schedule, lead, campaign or
    # catalog. startedBy keeps the actor name. A lead-started hunt names its
    # lead.
    starter: str = "analyst"
    leadId: int | None = None
    when: str = ""
    ts: str = ""
    # Follow-up chat messages on this hunt — lets the list show a chat badge
    # (same affordance as the investigations list).
    chatCount: int = 0
    # Migration 0032's synthetic-evaluation marker: this hunt ran against
    # PLANTED synthetic attack scenarios. Surfaced wherever the row is
    # displayed — the SPA badges it so a planted attack can never be read as
    # real activity.
    isSynthEval: bool = False
    # The investigations of the subject findings (migration 0063): how many
    # findings are subjects, and how many of those have an ended
    # investigation. A failed one counts as ended. 0 and 0 on a hunt with no
    # subject and on a hunt from before the phase.
    findingsInvestigated: int = 0
    findingsTotal: int = 0
    # The threat findings whose investigation reached a true positive, and
    # those that reached a false positive. A finding that restates an earlier
    # finding counts the verdict that answers for it. The console writes the
    # one count sentence from these and threatFindingCount: "3 confirmed ·
    # 1 needs more info · of 4 threat findings".
    findingsConfirmed: int = 0
    findingsFalsePositive: int = 0
    # The degraded mark of a hunt that completed (soc_ai.hunting.outcome):
    # the reason code, and the sentence the console prints. Null on a hunt
    # with no mark. "no_reasoning_trace" is the one code today: the model
    # returned no reasoning trace, and earlier hunts carried one.
    degraded: str | None = None
    degradedNote: str | None = None
    # The campaign that the hunt is for (migration 0073): a hunt that the
    # campaign started, a lead hunt of a lead of the campaign, or a hunt whose
    # finding investigations one campaign holds. Null for any other hunt.
    campaign: CampaignLinkOut | None = None
    # The archive state (migration 0080). Null for a hunt that is not
    # archived. The Archived view of the hunt list (``archived=only``) offers
    # Restore in its bulk bar.
    archived: ArchiveStateOut | None = None


# Hunt-timeline grouping. The hunt agent emits the same generic tool_call /
# tool_result / model_response kinds as the investigator, so the shared
# _tool_step / _compact formatters apply; only the group buckets differ.
_HUNT_TL_GROUP = {
    "hunt_started": "Objective",
    "tool_call": "Tool calls",
    "hunt_report": "Findings",
    "error": "Findings",
}
# chat_user/chat_assistant carry the follow-up "Chat about this hunt" thread —
# surfaced via GET /hunts/{id}/chat, NOT the execution timeline.
# citation_validation is the E1.3 post-hunt gate's bookkeeping count (per-hunt
# tally of capped findings / stripped citations) — an audit record, not a hunt
# trace step, so it is skipped from the timeline (the validator's effect shows on
# the findings themselves via validatorNote).
# The statuses of a hunt that stopped before it finished. The list, the
# page, the lead page and the campaign fold count the steps of such a hunt:
# "Stopped with an error after 14 steps" (dogfood 2026-11-17, F5).
STOPPED_STATUSES = frozenset({"error", "cancelled", "interrupted"})

_HUNT_TL_SKIP = {
    "tool_result",
    "model_response",
    "done",
    # The model usage of the hunt agent run. It feeds the run counters on the
    # hunt row. It is not a step the analyst reads.
    "usage",
    "chat_user",
    "chat_assistant",
    "citation_validation",
}


class HuntFindingInvOut(BaseModel):
    id: str
    status: str  # running | complete | error | cancelled | interrupted
    verdict: str | None  # true_positive | false_positive | needs_more_info | inconclusive | None
    conf: float | None
    # The active campaign that this investigation is a member of, or null.
    campaign: CampaignLinkOut | None = None


class HuntFindingRestatesOut(BaseModel):
    # The earlier finding that this finding restates: the hunt that reported
    # it, its 0-based ordinal there, and its title. The investigation of that
    # finding answers for this one, and the hunt started no new one.
    huntId: str
    ordinal: int
    title: str
    # The verdict of the LATEST run of the earlier finding, read live: after
    # each Re-run and each analyst override. Null while that run has none.
    verdict: str | None = None
    # Whether that run answers for this finding. Only a true positive does.
    # False leaves this finding with no investigation, and the card offers
    # its own run.
    answers: bool = True


class HuntFindingOut(BaseModel):
    title: str
    detail: str
    severity: str = "info"
    # 'threat' | 'visibility_gap' | 'observation' — drives the disposition
    # headline (only THREAT findings may read as malicious/suspicious activity).
    category: str = "threat"
    hosts: list[str] = []
    citations: list[str] = []
    # Set by the E1.3 post-hunt citation gate when it stripped non-resolving
    # citations or capped the severity (mirrors InvestigationOut.validatorNote).
    validatorNote: str | None = None
    # A CATALOG finding's detail is two things joined: the spec's prose, written
    # when the detection was authored, and this run's result. Read as one
    # paragraph the author's measurements pass for fresh ones, so the page sets
    # them apart — and it used to find the seam by matching the sentence a
    # candidate finding ends with, which no visibility-gap finding contains.
    # ``soc_ai.hunting.findings`` knows where the seam is and now says so:
    # ``specRationale`` is the authored half, always the head of ``detail``.
    # Null for a model's finding, which has no authored half, and for a hunt
    # recorded before the composer carried it.
    specRationale: str | None = None
    # Documents the candidate matched, for the "3 of 4 matching documents" note
    # beside the citation chips. Null on a gap finding, which counted no
    # candidate documents, and on a model's finding.
    matchedDocs: int | None = None
    # Promotion state: the newest investigation promoted from this finding, or
    # null when never promoted. An errored/cancelled promotion frees the slot
    # (mirrors the promotion route's idempotency), so the UI shows Investigate
    # again — status is included so the card can tell running from complete.
    investigation: HuntFindingInvOut | None = None
    # The analytic an analyst drafted from this finding, while it is not
    # retired. The card links it and offers no second draft.
    analyticId: str | None = None
    # The investigation of this finding, flat (2026-10-07). The hunt opens one
    # for each subject finding, or reuses the investigation of the same
    # subject, and the analyst opens one by hand on any other finding. Null
    # on a finding with none.
    investigationId: str | None = None
    verdict: str | None = None
    confidence: float | None = None
    # The person who set that verdict, and when. Null on a verdict of soc-ai.
    # The page showed a verdict of a person beside the confidence of the hunt
    # and named no person.
    verdictBy: str | None = None
    verdictAt: str | None = None
    # queued | running | complete | failed | cancelled | over_cap, or null on
    # a finding with no investigation and none planned. ``failed`` covers an
    # error, a restart, a pipeline fallback and a run that never started. A
    # failed run that holds a verdict reads ``complete``.
    investigationStatus: str | None = None
    # The newest investigation of the finding, when it failed or was cancelled
    # with no verdict and the earlier verdict above stands. Null in every
    # other case.
    failedInvestigationId: str | None = None
    # Recommended actions of the investigation that wait for a person, by the
    # rule of the needs-you count: a true positive's actions that no receipt
    # carried out and no analyst dismissed.
    pendingActions: int = 0
    # Who put the investigation on the finding: "opened" (the hunt opened
    # it), "reused" (the hunt reused a run of the same subject) or "manual"
    # (an analyst opened it). Null on a finding with none.
    investigationOrigin: str | None = None
    # The other findings of this hunt, by 0-based ordinal, that read the same
    # investigation. The card says "Shares the investigation of F2".
    sharedWith: list[int] = []
    # The finding of this hunt, by 0-based ordinal, that the investigation was
    # opened for. Null when another hunt opened it, or with no investigation.
    investigationSubject: int | None = None
    # The earlier finding this one restates (soc_ai.hunting.finding_match): it
    # names no new entity and cites nothing new. The verdict above is the
    # verdict of that finding's investigation. The card reads "Restates
    # <earlier finding>, verdict <x>". Null on a finding with its own run.
    restates: HuntFindingRestatesOut | None = None
    # The campaign that holds this finding (soc_ai.hunting.campaign_hold),
    # with ``investigationStatus`` "campaign". The finding restates the
    # activity of the campaign and has no investigation of its own. Null on
    # every other finding.
    campaign: CampaignLinkOut | None = None


# The classifier lives in soc_ai.hunting.findings so the notifications bell and
# this page cannot disagree about what a gap is.
from soc_ai.hunting import outcome as _outcome  # noqa: E402
from soc_ai.hunting.assessment import normalize_assessment  # noqa: E402
from soc_ai.hunting.findings import (  # noqa: E402
    DOCUMENT_ID_RE,
    restate_failure,
    subject_fingerprint,
)
from soc_ai.hunting.findings import finding_category as _finding_category  # noqa: E402
from soc_ai.hunting.findings import hunt_outcome as _hunt_outcome  # noqa: E402
from soc_ai.hunting.hunt_words import first_sentence as _first_sentence  # noqa: E402
from soc_ai.hunting.hunt_words import (  # noqa: E402
    hunt_title,
    is_operator_step,
    plain_marks,
    validator_note,
)
from soc_ai.hunting.step_words import (  # noqa: E402
    current_activity,
    page_sentences,
    prevalence_title,
    search_title,
    translate_tool_error,
)
from soc_ai.hunting.wording import reword_legacy_summary  # noqa: E402


def _finding_rationale(f: dict[str, Any]) -> str | None:
    """The authored half of a catalog finding's detail, or None.

    Checked against the detail rather than trusted: the two are separate keys
    in a stored JSON document, and cutting the detail on a prefix it does not
    start with would drop text the analyst is meant to read. A mismatch renders
    whole, which is what a model's finding does anyway.
    """
    rationale = str(f.get("spec_rationale") or "").strip()
    if not rationale:
        return None
    detail = str(f.get("detail") or "").strip()
    return rationale if detail.startswith(rationale) and detail != rationale else None


def _finding_matched_docs(f: dict[str, Any]) -> int | None:
    matched = f.get("matched_docs")
    if isinstance(matched, bool) or not isinstance(matched, int) or matched < 0:
        return None
    return matched


def _finding_inv_out(
    inv: Investigation | None,
    campaigns: Mapping[str, campaign_svc.CampaignLink] | None = None,
    beyond_waits: Collection[str] = (),
) -> HuntFindingInvOut | None:
    """A finding's promotion-state card, or None when never promoted.

    ``status`` reuses ``_HUNT_STATUS`` (declared further down, same five-value
    vocabulary an Investigation and a Hunt share) rather than
    ``routes_investigations._row_status``: that module already imports THIS one
    (for the hunt-kind guards), so importing back would cycle. ``verdict`` is
    passed through RAW — unlike ``_verdict`` (which coerces None to the display
    sentinel "untriaged" for the investigations list), a promoted-but-undecided
    finding must stay a genuine ``null`` here so the client can tell "no verdict
    yet" from an actual untriaged badge.
    """
    if inv is None:
        return None
    return HuntFindingInvOut(
        id=inv.id,
        status=_HUNT_STATUS.get(inv.status, "error"),
        verdict=inv.verdict,
        conf=inv.confidence,
        campaign=link_for(campaigns or {}, inv.id, beyond_waits),
    )


class _FindingRun(NamedTuple):
    """The investigation of one finding, as the hunt page states it.

    ``origin`` says who put the run on the finding: ``opened``, ``reused`` or
    ``manual``. ``shared_with`` names the other findings of the hunt that read
    the same run. ``subject`` is the finding of this hunt the run was opened
    for, or None when another hunt opened it.
    """

    inv: Investigation | None
    status: str | None
    pending: int = 0
    origin: str | None = None
    shared_with: tuple[int, ...] = ()
    subject: int | None = None
    restates: HuntFindingRestatesOut | None = None
    # The campaign that holds the finding, while no run of its own replaced
    # the entry. None on every other finding.
    held_by: int | None = None
    # The person who set the verdict of the run, and when.
    verdict_by: str | None = None
    verdict_at: str | None = None
    # A newer run that ended with no verdict, while ``inv`` holds one.
    failed_id: str | None = None


# The entry states of a finding with no investigation row, as the page says them.
_LINK_STATUS = {
    "queued": "queued",
    "over_cap": "over_cap",
    "failed": "failed",
    "cancelled": "cancelled",
    # A campaign that the hunt read holds the finding (soc_ai.hunting.campaign_hold).
    "campaign": "campaign",
}


def _finding_run_status(link: Any, inv: Investigation | None) -> str | None:
    """``investigationStatus`` of one finding. The run's row decides when one exists.

    A failed run that holds a verdict reads ``complete``: the card and the
    brief show a verdict for this status only.
    """
    if inv is not None:
        if hunt_svc.holds_verdict(inv.status, inv.verdict, inv.is_fallback):
            return "complete"
        if inv.status == "running":
            return "running"
        if inv.status == "complete":
            return "failed" if inv.is_fallback is True else "complete"
        if inv.status == "cancelled":
            return "cancelled"
        return "failed"
    if link is None:
        return None
    return _LINK_STATUS.get(str(link.state))


def _run_answers(inv: Investigation) -> bool:
    """Whether a run answers for its finding: it runs, it is complete, or it holds a verdict.

    The finding-card columns only. A pipeline fallback is a failed run.
    """
    if inv.status in hunt_svc.STANDING_STATUSES:
        return inv.status == "running" or inv.is_fallback is not True
    return hunt_svc.holds_verdict(inv.status, inv.verdict, inv.is_fallback)


def _run_failed(inv: Investigation) -> bool:
    """Whether a run failed, so that the run that stands is read for its finding.

    A failed run with a verdict counts too: a verdict that the model left on it
    does not replace the verdict of a person (:func:`hunt_svc.takes_the_finding`).
    """
    return inv.status not in hunt_svc.STANDING_STATUSES


def _run_group(inv: Investigation) -> tuple[str, int] | None:
    """The hunt finding that a run investigates, as ``(hunt id, ordinal)``."""
    if not inv.hunt_id or inv.finding_ordinal is None:
        return None
    return str(inv.hunt_id), int(inv.finding_ordinal)


async def _standing_rows(
    db: Any, chosen: Mapping[int, tuple[Any, Investigation | None]]
) -> dict[int, Investigation]:
    """The run that stands, for each ordinal whose chosen run failed."""
    failed = {
        ordinal: group
        for ordinal, (_link, inv) in chosen.items()
        if inv is not None and _run_failed(inv) and (group := _run_group(inv)) is not None
    }
    if not failed:
        return {}
    standing = await hunt_svc.standing_runs(db, set(failed.values()))
    rows = await inv_svc.finding_runs_by_id(db, [run.id for run in standing.values()])
    return {
        ordinal: rows[standing[group].id]
        for ordinal, group in failed.items()
        if group in standing and standing[group].id in rows
    }


def _newer_failed_id(inv: Investigation | None, seen: Sequence[Investigation]) -> str | None:
    """The newest run of *seen* that failed after *inv*, while *inv* holds a verdict."""
    if inv is None or inv.status == "running" or not _run_answers(inv) or not inv.verdict:
        return None
    newer = [
        run
        for run in seen
        if _run_failed(run) and (run.created_at, run.id) > (inv.created_at, inv.id)
    ]
    return max(newer, key=lambda run: (run.created_at, run.id)).id if newer else None


async def _verdict_authors(db: Any, run_ids: Collection[str]) -> dict[str, tuple[str, str | None]]:
    """Who set the verdict of each run by hand, and when. A verdict of soc-ai is absent.

    The record is ``report["resolution"]``, the one that the investigation
    page reads. The finding card loads no report, because the hunt page polls,
    so this reads the one key.
    """
    if not run_ids:
        return {}
    rows = await db.execute(
        select(Investigation.id, Investigation.report["resolution"]).where(
            Investigation.id.in_(sorted(run_ids))
        )
    )
    out: dict[str, tuple[str, str | None]] = {}
    for run_id, resolution in rows.all():
        if not isinstance(resolution, dict):
            continue
        by = str(resolution.get("resolved_by") or "").strip()
        if resolution.get("resolved_via") not in inv_svc.ANALYST_RESOLUTIONS or not by:
            continue
        try:
            at = _iso_utc(datetime.fromisoformat(str(resolution.get("resolved_at") or "")))
        except ValueError:
            at = None
        out[str(run_id)] = (by, at)
    return out


async def _finding_runs(db: Any, hunt: Hunt, *, state: Any = None) -> dict[int, _FindingRun]:
    """The investigation of each finding of one hunt, keyed by ordinal.

    Two sources. The hunt row names the run it opened or reused for each
    subject finding (``finding_investigations``). A run an analyst promoted
    names the hunt and the ordinal itself (:func:`inv_svc.latest_per_finding`).
    A run that answers, one that runs or holds a verdict, wins over a failed
    run, so the page shows the run that the lead settle rule reads. Between
    two runs that both answer or both failed, the newer run wins, so a re-run
    of a failed finding replaces it on the page.
    When the chosen run failed, the earlier run that stands takes its place
    (:func:`hunt_svc.standing_runs`). The outcome of the hunt reads the same
    run, and the page showed that outcome beside a finding with no verdict
    after a failed Re-run (HHC-20). ``failed_id`` then names the failed run.
    ``state`` is the app state. The pending-action count reads the anchor
    check of :func:`routes_meta.pending_actions_by_run` through it.
    """
    # An entry on a finding that is not a subject by the current rule is an
    # older row's borrowed verdict: the observation that reused the run of a
    # threat on the same hosts. The card shows no verdict for it.
    links = hunt_svc.subject_links(hunt_svc.finding_links(hunt), _hunt_report(hunt).get("findings"))
    newest = await inv_svc.latest_per_finding(db, hunt.id)
    # A finding that restates an earlier finding reads the LATEST run of that
    # finding, live. A Re-run or an override of the earlier finding then shows
    # here at once. Only a true positive answers. Any other state leaves this
    # finding with no investigation, and the card offers its own run.
    live = await inv_svc.latest_finding_runs(
        db, [hunt_svc.restated_group(entry) for entry in links.values() if entry.restates]
    )
    answered: dict[int, str | None] = {}
    for position, entry in links.items():
        if entry.restates:
            latest = live.get(hunt_svc.restated_group(entry))
            answered[position] = latest.id if latest is not None and latest.answers else None
    linked = await inv_svc.finding_runs_by_id(
        db,
        [
            run_id
            for position, entry in links.items()
            if (run_id := answered.get(position, entry.investigation_id))
        ],
    )
    chosen: dict[int, tuple[Any, Investigation | None]] = {}
    seen: dict[int, list[Investigation]] = {}
    for ordinal in sorted(set(links) | set(newest)):
        link = links.get(ordinal)
        inv = newest.get(ordinal)
        linked_id = answered.get(ordinal, link.investigation_id if link is not None else None)
        other = linked.get(linked_id or "")
        if other is not None and (
            inv is None
            or (_run_answers(other), other.created_at, other.id)
            > (_run_answers(inv), inv.created_at, inv.id)
        ):
            inv = other
        chosen[ordinal] = (link, inv)
        seen[ordinal] = [run for run in (newest.get(ordinal), other) if run is not None]
    # The card of a failed run reads the run that stands for the finding.
    replaced: dict[int, str] = {}
    for ordinal, row in (await _standing_rows(db, chosen)).items():
        link, failed = chosen[ordinal]
        replaced[ordinal] = failed.id if failed is not None else ""
        chosen[ordinal] = (link, row)
    true_positives = [
        inv.id
        for _link, inv in chosen.values()
        if inv is not None and inv.verdict == action_rules.WAITING_VERDICT
    ]
    pending: dict[str, int] = {}
    if true_positives:
        from soc_ai.api.webui.routes_meta import pending_actions_by_run  # noqa: PLC0415 - cycle

        full = (
            await db.scalars(
                select(Investigation)
                .where(Investigation.id.in_(true_positives))
                .execution_options(populate_existing=True)
            )
        ).all()
        # The card columns hold no report, and the rule reads one for a failed run.
        standing = [inv for inv in full if action_rules.run_requests(inv)]
        pending = await pending_actions_by_run(db, standing, state=state)
    authors = await _verdict_authors(
        db, {inv.id for _link, inv in chosen.values() if inv is not None and inv.verdict}
    )
    readers: dict[str, list[int]] = {}
    for ordinal, (_link, inv) in sorted(chosen.items()):
        if inv is not None:
            readers.setdefault(inv.id, []).append(ordinal)

    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    def _origin(link: Any, inv: Investigation | None, ordinal: int) -> str | None:
        if inv is None:
            return None
        if link is not None and link.origin:
            if link.investigation_id == inv.id:
                return str(link.origin)
            # The entry names the failed run that this one stands for. A
            # reused run stays reused. The origin of a run of this finding is
            # its own, and the entry no longer holds it.
            if link.investigation_id == replaced.get(ordinal) and _subject(inv) != ordinal:
                return str(link.origin)
        if inv.finding_ordinal != ordinal:
            return None
        opened = _subject(inv) == ordinal and inv.started_by == leads_store.SYSTEM_HUNT_ACTOR
        return hunt_svc.ORIGIN_OPENED if opened else hunt_svc.ORIGIN_MANUAL

    def _subject(inv: Investigation | None) -> int | None:
        if inv is None or inv.hunt_id != hunt.id:
            return None
        return inv.finding_ordinal

    def _restates(
        ordinal: int, link: Any, inv: Investigation | None
    ) -> HuntFindingRestatesOut | None:
        if link is None or not link.restates:
            return None
        # A run an analyst opened by hand on this finding is the finding's
        # own, and the finding then restates nothing.
        if inv is not None and inv.id != answered.get(ordinal):
            return None
        latest = live.get(hunt_svc.restated_group(link))
        settled = latest is not None and latest.ended and not latest.is_fallback
        return HuntFindingRestatesOut(
            huntId=str(link.restates["hunt_id"]),
            ordinal=int(link.restates["ordinal"]),
            title=str(link.restates.get("title") or ""),
            verdict=latest.verdict if latest is not None and settled else None,
            answers=inv is not None,
        )

    return {
        ordinal: _FindingRun(
            inv=inv,
            pending=pending.get(inv.id, 0) if inv is not None else 0,
            origin=_origin(link, inv, ordinal),
            shared_with=tuple(o for o in readers.get(inv.id, []) if o != ordinal)
            if inv is not None
            else (),
            subject=_subject(inv),
            restates=(restated := _restates(ordinal, link, inv)),
            # A restating finding whose earlier finding no longer holds a true
            # positive has no investigation. The stored entry state says
            # "ended", and the card must offer the finding its own run.
            status=None
            if restated is not None and not restated.answers
            else _finding_run_status(link, inv),
            held_by=link.campaign_id if link is not None and link.held and inv is None else None,
            verdict_by=(author := authors.get(inv.id if inv is not None else "", (None, None)))[0],
            verdict_at=author[1],
            failed_id=_newer_failed_id(inv, seen.get(ordinal, [])),
        )
        for ordinal, (link, inv) in chosen.items()
    }


# Charts are stored inside the report dict already validated (the post-hunt chart
# gate dropped any that didn't resolve). Serialize defensively — a malformed
# stored point is skipped, never 500s the detail response — and drop a chart that
# ended up with no plottable series.
_CHART_KINDS = ("bar", "line", "timeline")


def _chart_point_out(p: Any) -> HuntChartPointOut | None:
    if not isinstance(p, dict):
        return None
    y = p.get("y")
    if y is None:
        return None
    try:
        return HuntChartPointOut(x=str(p.get("x") or ""), y=float(y))
    except (TypeError, ValueError):
        return None


def _chart_out(c: dict[str, Any]) -> HuntChartOut | None:
    kind = str(c.get("kind") or "").strip().lower()
    if kind not in _CHART_KINDS:
        return None
    series = [pt for p in (c.get("series") or []) if (pt := _chart_point_out(p)) is not None]
    if not series:  # nothing to plot — don't ship an empty chart
        return None
    return HuntChartOut(
        kind=kind,
        title=str(c.get("title") or ""),
        xLabel=str(c.get("x_label") or ""),
        yLabel=str(c.get("y_label") or ""),
        series=series,
        sourceCitations=[str(s) for s in (c.get("source_citations") or [])],
    )


class HuntActionOut(BaseModel):
    title: str
    rationale: str


class HuntChartPointOut(BaseModel):
    x: str
    y: float


class HuntChartOut(BaseModel):
    # Mirrors soc_ai.agent.hunt.HuntChart. Only charts that SURVIVED the E3.3
    # post-hunt chart gate (source_citations resolved to gathered evidence) are
    # serialized here — an invented series is dropped upstream and never reaches
    # the client.
    kind: str  # 'bar' | 'line' | 'timeline'
    title: str
    xLabel: str = ""
    yLabel: str = ""
    series: list[HuntChartPointOut] = []
    sourceCitations: list[str] = []


class HuntDiffEntryOut(BaseModel):
    # A single finding in a diff bucket — kept light: just enough to render the
    # "vs last run" strip's expandable list (title + severity + category).
    title: str
    severity: str = "info"
    category: str = "threat"


class HuntDiffOut(BaseModel):
    # The finding-level diff of THIS hunt vs the previous COMPLETE run of the same
    # objective (same objective_hash). ``new`` = findings with no match in the
    # prior run; ``persisting`` = findings that matched a prior finding;
    # ``notReported`` = prior findings with no match in this run. Present only
    # when a previous completed run exists (else HuntOut.diff is None).
    #
    # The third list was ``resolved`` until 2026-11-13. The comparison knows
    # that this run did not report the finding. It does not know that the
    # activity stopped, and prod showed an exploit that still ran as "resolved".
    new: list[HuntDiffEntryOut] = []
    persisting: list[HuntDiffEntryOut] = []
    notReported: list[HuntDiffEntryOut] = []
    # Deprecated alias of ``notReported``, kept for one release. A browser tab
    # that still runs the older bundle reads ``diff.resolved.length``.
    resolved: list[HuntDiffEntryOut] = []
    # The baseline run the diff is against (for the "· vs run from {ago}" label).
    previousHuntId: str = ""
    previousTs: str = ""
    previousWhen: str = ""


class HuntRunTimeOut(BaseModel):
    lowMin: int
    highMin: int
    medianMin: int
    samples: int


class HuntOut(BaseModel):
    id: str
    objective: str
    kind: str
    status: str
    narrative: str
    findings: list[HuntFindingOut] = []
    charts: list[HuntChartOut] = []
    affectedHosts: list[str] = []
    mitreTechniques: list[str] = []
    # The actions the analyst can take from the console (dogfood 2026-10-06
    # C5). A step that needs the grid, the sensors or the data pipeline goes
    # to operatorActions, and the page lists it apart.
    recommendedActions: list[HuntActionOut] = []
    operatorActions: list[HuntActionOut] = []
    # None when the report carries no confidence at all, which is the catalog
    # path: ``spec_report`` omits the key on purpose (a predicate matched or it
    # did not). Coercing that to 0.0 here made the detail page read "the
    # system has zero confidence in this" and forced the page to infer "no
    # model ran" from the actor. Same nullability as HuntRowOut, so the list
    # and the detail say the same thing about the same report.
    confidence: float | None = None
    startedBy: str = ""
    # The class that started the hunt, as HuntRowOut.starter. The hunt page
    # reads it: a campaign hunt starts its flow at the campaign and states the
    # change of the campaign. The detail sent none, so a campaign hunt read as
    # a hunt that is part of a campaign.
    starter: str = "analyst"
    elapsedLabel: str = ""
    elapsedSec: int = 0
    ts: str = ""
    timeline: list[TimelineStepOut] = []
    # "vs last run" finding-level diff — None when this is the first run of the
    # objective (no prior COMPLETE run with the same objective_hash to diff).
    diff: HuntDiffOut | None = None
    # Synthetic-evaluation marker (migration 0032) — see HuntRowOut.isSynthEval.
    isSynthEval: bool = False
    # The outcome, its label, its sentence and the assessment, the same four
    # the list row carries (see HuntRowOut).
    outcome: str = ""
    outcome_label: str = ""
    outcome_headline: str = ""
    assessment: str | None = None
    title: str = ""
    # The steps of a hunt that stopped, as HuntRowOut.steps. Null for any
    # other hunt.
    steps: int | None = None
    # The lead that started this hunt, when one did.
    leadId: int | None = None
    # W10. What a running hunt does now, in words: "the model reads the
    # results". None on a hunt that has ended.
    currentStep: str | None = None
    # How long agent hunts on this grid take, from the store: the middle half
    # of the recent finished runs, in whole minutes. None on a hunt that has
    # ended, and while the store holds too few runs to say.
    typicalRun: HuntRunTimeOut | None = None
    # The investigations of the subject findings and their verdicts. See
    # HuntRowOut.
    findingsInvestigated: int = 0
    findingsTotal: int = 0
    findingsConfirmed: int = 0
    findingsFalsePositive: int = 0
    threatFindingCount: int = 0
    # The documents the findings cite, in event-time order, with the waves
    # (change D). Built by ``_event_timeline.hunt_event_timeline`` from the
    # stored tool results. The step timeline above keeps tool-call order. None
    # while the hunt runs, and when fewer than two cited documents have a
    # stored time.
    eventTimeline: EventTimelineOut | None = None
    # The degraded mark of a hunt that completed. See HuntRowOut.
    # The sentence on the reads of the grid that failed or left out a cluster.
    gridNote: str | None = None
    degraded: str | None = None
    degradedNote: str | None = None
    # The raw error of a hunt that ended in an error: the exception name and
    # its message, from the ``error`` event of the hunt. The page states the
    # plain cause (outcome_headline) and shows this text behind a toggle.
    # Null on a hunt that did not end in an error, and when none was stored.
    errorDetail: str | None = None
    # The campaign that the hunt is for. See HuntRowOut.campaign.
    campaign: CampaignLinkOut | None = None
    # The other objects of the activity of this hunt (soc_ai.webui.related).
    # Null when the read failed.
    related: related_svc.RelatedOut | None = None
    # The archive state (migration 0080). Null for a hunt that is not archived.
    archived: ArchiveStateOut | None = None


_HUNT_STATUS = {
    "running": "running",
    # A hunt that landed its report and investigates its subject findings
    # (migration 0063). An investigation never holds this status.
    "investigating": "investigating",
    "complete": "complete",
    "error": "error",
    "cancelled": "cancelled",
    "interrupted": "interrupted",
}


def _hunt_elapsed_sec(hunt: Hunt) -> int:
    created = hunt.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=UTC)
    end = hunt.finished_at or datetime.now(UTC)
    if end.tzinfo is None:
        end = end.replace(tzinfo=UTC)
    return max(0, int((end - created).total_seconds()))


def _hunt_report(hunt: Hunt) -> dict[str, Any]:
    return hunt.report if isinstance(hunt.report, dict) else {}


def _report_confidence(report: dict[str, Any]) -> float | None:
    """The report's confidence as stored, or None when it has none.

    One reader for both the list row and the detail, so a report with no
    confidence (the catalog path) is absent on both rather than absent on one
    and 0.0 on the other. A stored 0.0 is a measurement and comes back as 0.0.
    """
    value = report.get("confidence")
    return None if value is None else float(value)


# One phrase per outcome, written once (soc_ai.hunting.outcome). The list, the
# lead pill, the hunt page and the bell print these words.
OUTCOME_LABEL: dict[str, str] = dict(_outcome.OUTCOME_LABEL)


def objective_headline(objective: str, names: dict[str, str] | None = None) -> str:
    """The plain title of a hunt: the bell, the API and the hunt page read it.

    A catalog objective loses its "[catalog] <spec-id>:" prefix and its window
    reads "last 24 h". A lead objective reads "Lead 6 hunt: domainadmin on
    SR-DC01". Any other objective is its first line, whole. No title is cut.
    """
    return hunt_title(objective, names=names)


def _supported_techniques(report: dict[str, Any], outcome: str) -> list[str]:
    """The ATT&CK techniques a threat finding supports. Empty without a threat.

    The lead 6 hunt found no DCSync and its page showed T1003.006: a catalog
    report names the analytic's techniques whatever the run found, and a model
    names the techniques of its hypothesis. A technique appears only beside a
    threat. A finding that names its own techniques decides, else the report.
    """
    if outcome != "threat_found":
        return []
    findings = [f for f in (report.get("findings") or []) if isinstance(f, dict)]
    threats = [f for f in findings if _finding_category(f) == "threat"]
    named = [str(m) for f in threats for m in (f.get("mitre_techniques") or [])]
    if named:
        return list(dict.fromkeys(named))
    return [str(m) for m in (report.get("mitre_techniques") or [])]


def _outcome_of(
    hunt: Hunt, verdicts: _outcome.FindingVerdicts | None = None
) -> tuple[int, str, str]:
    """(threat findings, public outcome, outcome headline) of one hunt.

    ``verdicts`` is the summary of the investigations of the hunt's subject
    findings (:func:`soc_ai.store.hunts.finding_verdicts`).
    """
    report = _hunt_report(hunt)
    findings = report.get("findings") or []
    status = _HUNT_STATUS.get(hunt.status, "error")
    threats, _internal = _hunt_outcome(status, findings)
    # A threat finding that a campaign holds is no new threat finding of the
    # hunt (soc_ai.hunting.campaign_hold), so the count leaves it out.
    threats = max(0, threats - (verdicts.held if verdicts is not None else 0))
    narrative = hunt.narrative or str(report.get("narrative") or "")
    assessment = report.get("assessment")
    outcome = _outcome.public_outcome(status, findings, narrative, verdicts, assessment)
    headline = _outcome.outcome_headline(outcome, status, findings, narrative, assessment) or ""
    return threats, outcome, headline


def _assessment_of(hunt: Hunt) -> str | None:
    """The folded assessment of the report, or None."""
    return normalize_assessment(_hunt_report(hunt).get("assessment"))


# The opening words of a narrative that states an assessment, in the order of
# frontend/src/lib/leadWords.ts OPENING_ASSESSMENT.
_OPENING_ASSESSMENT: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^no malicious indication\b", re.IGNORECASE), "no_malicious_indication"),
    (re.compile(r"^(?:cannot|can't|can not) determine\b", re.IGNORECASE), "cannot_determine"),
    (re.compile(r"^suspicious\b", re.IGNORECASE), "suspicious"),
    (re.compile(r"^malicious\b", re.IGNORECASE), "malicious"),
)


def _stated_assessment(hunt: Hunt) -> str | None:
    """The assessment the hunt states: the report field, else the opening words
    of the narrative of a complete hunt, or None. A read for the list row only."""
    field = _assessment_of(hunt)
    if field is not None:
        return field
    if _HUNT_STATUS.get(hunt.status, "error") != "complete":
        return None
    # A heading mark or an emphasis mark of markdown is no word of the answer.
    narrative = hunt.narrative or str(_hunt_report(hunt).get("narrative") or "")
    opening = narrative.strip().lstrip("#*_> ").strip()
    for pattern, value in _OPENING_ASSESSMENT:
        if pattern.match(opening):
            return value
    return None


def _phase_counts(
    hunt: Hunt, verdicts: _outcome.FindingVerdicts | None
) -> _outcome.FindingVerdicts:
    """The counts of the investigation phase. The row's own columns when no
    summary was read, so an investigating hunt still states its progress."""
    if verdicts is not None:
        return verdicts
    return _outcome.FindingVerdicts(
        total=int(getattr(hunt, "findings_total", 0) or 0),
        investigated=int(getattr(hunt, "findings_investigated", 0) or 0),
    )


async def host_names_for(
    db: Any, objectives: Sequence[str], *, min_confidence: float
) -> dict[str, str]:
    """The dossier host name of each address a lead objective names.

    One read for the whole list. An address the dossier cannot name stays an
    address in the title.
    """
    from soc_ai.hunting.hunt_words import lead_entities  # noqa: PLC0415 - lazy

    addresses: set[str] = set()
    for objective in objectives:
        parsed = lead_entities(objective)
        if parsed is not None:
            addresses.update(parsed[1])
    if not addresses:
        return {}
    names: dict[str, str] = {}
    try:
        rows = await dossier_store.get_dossiers(db, sorted(addresses)[:200])
    except Exception:
        _LOGGER.warning("hunt titles: the dossier read failed", exc_info=True)
        return {}
    for host, fields in rows:
        for row in fields:
            if row.field != "hostname":
                continue
            value = row.operator_value
            if (
                not value
                and row.inferred_retracted_at is None
                and (row.inferred_confidence or 0.0) >= min_confidence
            ):
                value = row.inferred_value
            if value:
                names[str(host.ip)] = str(value)
    return names


def title_confidence(settings: Any) -> float:
    """The confidence floor of a host name in the title of a lead hunt."""
    return float(getattr(settings, "dossier_min_confidence", 0.6) or 0.6)


def _min_confidence(request: Request) -> float:
    return title_confidence(request.app.state.settings)


def _hosts_named(report: Mapping[str, Any]) -> int:
    """How many hosts the hunt page lists under "Hosts named".

    The rule of ``huntHosts`` in frontend/src/lib/huntGraph.ts: the hosts of
    the findings and the affected hosts, each host once. The page leaves a
    failed query out, so this count leaves it out too.
    """
    hosts = {str(h) for h in (report.get("affected_hosts") or [])}
    for finding in report.get("findings") or []:
        if isinstance(finding, dict) and not _outcome.is_run_failure(finding):
            hosts.update(str(h) for h in (finding.get("hosts") or []))
    return len(hosts)


def _hunt_row(
    hunt: Hunt,
    chat_count: int = 0,
    names: dict[str, str] | None = None,
    verdicts: _outcome.FindingVerdicts | None = None,
    campaigns: Mapping[int, campaign_svc.CampaignLink] | None = None,
) -> HuntRowOut:
    report = _hunt_report(hunt)
    findings = report.get("findings") or []
    status = _HUNT_STATUS.get(hunt.status, "error")
    threats, outcome, headline = _outcome_of(hunt, verdicts)
    counts = _phase_counts(hunt, verdicts)
    return HuntRowOut(
        id=hunt.id,
        objective=hunt.objective,
        kind=hunt.kind,
        status=status,
        findingCount=len(findings) if isinstance(findings, list) else 0,
        threatFindingCount=threats,
        outcome=outcome,
        outcome_label=_outcome.outcome_label(outcome, counts),
        outcome_headline=headline,
        assessment=_assessment_of(hunt),
        stated_assessment=_stated_assessment(hunt),
        title=objective_headline(hunt.objective, names),
        affectedHosts=len(report.get("affected_hosts") or []),
        hostsNamed=_hosts_named(report),
        confidence=_report_confidence(report),
        startedBy=hunt.started_by or "—",
        starter=_starter_of(hunt),
        leadId=hunt.lead_id,
        when=_ago(_iso_utc(hunt.created_at)),
        # tz-AWARE ISO so the browser localizes correctly (naive → parsed as local).
        ts=_iso_utc(hunt.created_at),
        chatCount=chat_count,
        isSynthEval=bool(hunt.is_synth_eval),
        findingsInvestigated=counts.investigated,
        findingsTotal=counts.total,
        findingsConfirmed=counts.threats,
        findingsFalsePositive=counts.false_positives,
        degraded=(mark := _outcome.degraded_reason(report)),
        degradedNote=_outcome.degraded_note(mark),
        campaign=_campaign_of_hunt(hunt, campaigns),
        archived=archive_out(hunt),
    )


def _campaign_of_hunt(
    hunt: Hunt, campaigns: Mapping[int, campaign_svc.CampaignLink] | None
) -> CampaignLinkOut | None:
    """The campaign link of a hunt, or None."""
    if hunt.campaign_id is None or not campaigns:
        return None
    return link_out(campaigns.get(int(hunt.campaign_id)))


def _error_detail(hunt: Hunt, events: Sequence[HuntEvent]) -> str | None:
    """The raw error of an errored hunt, for the toggle on the hunt page.

    The newest ``error`` event holds the exception name and its message. A row
    stored before the plain causes holds the same two in its narrative. A
    credential value never reaches the page.
    """
    if hunt.status != "error":
        return None
    for event in reversed(events):
        if event.kind != "error":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        name = str(payload.get("type") or "").strip()
        message = str(payload.get("message") or payload.get("error") or "").strip()
        detail = ": ".join(part for part in (name, message) if part)
        if detail:
            return scrub_secrets(detail)
    stored = _outcome.stored_failure_detail(hunt.narrative)
    return scrub_secrets(stored) if stored else None


def _starter_of(hunt: Hunt) -> str:
    """The class that started the hunt. A catalog run reads catalog.

    The sweep records a catalog run with the default starter, so the kind
    decides it. The type filter on the Hunts page reads this word.
    """
    if hunt.kind == "triggered":
        return "catalog"
    return str(hunt.starter or "analyst")


# The pseudo-tool the agent returns its structured report through. It never
# lands a tool_result, so the shared formatter read it as "running" for ever,
# on a hunt that finished two days before. A hunt ends in findings, so the
# step is named for them.
_SYNTH_TOOL = "final_result"
_SYNTH_TITLE = "Findings synthesis"
_SYNTH_STATE: dict[str, str] = {
    "complete": "done",
    # The report has landed, and soc-ai investigates its findings.
    "investigating": "done",
    "cancelled": "stopped by a cancel request",
    "interrupted": "stopped by a service restart",
    "error": "did not finish",
}
# The outcome of a tool call with no result on a hunt that has ended.
_NO_RESULT_ON_A_TERMINAL_HUNT = "no result recorded"


def _event_time(payload: dict[str, Any]) -> str:
    """The wall-clock time the recorder stamped on the event, as HH:MM:SS UTC.

    Rows recorded before the stamp carry none, and the step shows no time.
    """
    raw = payload.get("_at")
    if not isinstance(raw, str) or not raw:
        return ""
    try:
        at = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if at.tzinfo is not None:
        at = at.astimezone(UTC)
    return at.strftime("%H:%M:%S")


def _objective_detail(p: dict[str, Any]) -> str:
    """The Objective step: the objective, then the earlier conclusions the hunt read.

    The source records of the earlier conclusions follow, by type and id, for
    the analyst. The model never reads the ids. A block the redaction dropped
    is named, so the step never shows text the model did not read.
    """
    from soc_ai.hunting import (  # noqa: PLC0415 - lazy, like the other hunt reads
        authorized,
        earlier,
    )

    parts = [str(p.get("objective") or "")]
    block = p.get("earlier")
    if isinstance(block, str) and block:
        parts.append(block)
    refs = p.get("earlier_refs")
    if isinstance(refs, dict) and refs:
        sentence = earlier.refs_sentence(refs)
        if sentence:
            parts.append(sentence)
    if p.get("earlier_dropped"):
        parts.append(earlier.dropped_sentence(p.get("earlier_dropped_parts")))
    # The authorized activity the hunt read, or the fact that it read none.
    known = p.get("authorized")
    if isinstance(known, str) and known:
        parts.append(known)
    # The campaign blocks the hunt read, or the fact that it did not read one.
    held = p.get("campaigns")
    if isinstance(held, str) and held:
        parts.append(held)
    if p.get("campaigns_dropped"):
        parts.append(campaign_block.DROPPED_SENTENCE)
    if p.get("authorized_dropped"):
        parts.append(authorized.DROPPED_SENTENCE)
    return "\n\n".join(parts)


def _build_hunt_timeline(
    events: list[HuntEvent],
    hunt_status: str = "running",
    names: dict[str, str] | None = None,
) -> list[TimelineStepOut]:
    """Reuse the shared tool-step formatter; bucket by the hunt group map.

    ``hunt_status`` settles the steps a running hunt leaves open. A step with
    no result on a hunt that has ended never reads "running": the synthesis
    step states how the hunt ended, and any other step states that no result
    was recorded. The rule reads the hunt's status, so an old stored row
    reads right with no backfill. ``names`` maps an address to its host name,
    as in the title of the page, for the title of the first step.
    """
    terminal = hunt_status not in ("running", "queued")
    result_by_call = {
        (e.payload or {}).get("tool_call_id"): (e.payload or {}).get("result")
        for e in events
        if e.kind == "tool_result"
    }
    # The position of each tool call, so a failed call can say whether the
    # agent called the same tool again after it.
    calls = [
        (i, str((e.payload or {}).get("tool_name", "")))
        for i, e in enumerate(events)
        if e.kind == "tool_call"
    ]
    timeline: list[TimelineStepOut] = []
    for index, e in enumerate(events):
        if e.kind in _HUNT_TL_SKIP:
            continue
        stamped = e.payload or {}
        p = {k: v for k, v in stamped.items() if k != "_at"}
        if e.kind == "tool_call":
            tn = str(p.get("tool_name", ""))
            result = result_by_call.get(p.get("tool_call_id"))
            args = p.get("args") or {}
            title, detail = _tool_step(tn, args, result)
            retried = any(j > index and name == tn for j, name in calls)
            if tn == _SYNTH_TOOL:
                state = _SYNTH_STATE.get(hunt_status, "running") if terminal else "running"
                title = f"{_SYNTH_TITLE}: {state}"
            elif (
                worded := search_title(
                    tn,
                    args if isinstance(args, dict) else {},
                    result,
                    running=not terminal,
                    retried=retried,
                )
            ) is not None:
                # W10: the search in words. "Event search: 0 matches" four
                # times on one page named nothing the analyst could check.
                title = worded
            elif (counted := prevalence_title(tn, result)) is not None:
                title = counted
            elif (
                isinstance(result, dict)
                and timeline_labels.is_tool_error(result)
                and (
                    plain := translate_tool_error(
                        str(result.get("message") or result.get("error")), retried=retried
                    )
                )
            ):
                title = f"{title.partition(':')[0]}: {plain}"
            elif result is None and terminal and title.endswith(": running"):
                title = title.removesuffix("running") + _NO_RESULT_ON_A_TERMINAL_HUNT
            title = page_sentences(title)
        elif e.kind == "hunt_started":
            # The whole objective. The step opens on a click, and a lead
            # objective past 400 characters was cut here with an ellipsis.
            # The title is the first sentence of the plain title of the hunt.
            # The group of the step reads "Objective" already.
            title = _first_sentence(objective_headline(str(p.get("objective") or ""), names))
            title = title or "Objective"
            detail = _objective_detail(p)
        elif e.kind == "hunt_report":
            findings = p.get("findings") or []
            n = len(findings) if isinstance(findings, list) else 0
            title = f"Hunt report: {n} finding" + ("" if n == 1 else "s")
            # The step prints as text. The Narrative fold renders the Markdown.
            detail = plain_marks(_compact(p.get("narrative") or ""))
        elif e.kind == "error":
            title = "Hunt stopped"
            detail = _compact(p.get("message") or p.get("error") or "")
        else:
            title = timeline_labels.title_for(e.kind, p)
            detail = _compact(p)
        timeline.append(
            TimelineStepOut(
                id=f"h{e.sequence}",
                group=_HUNT_TL_GROUP.get(e.kind, "Tool calls"),
                title=title,
                time=_event_time(stamped),
                detail=detail,
            )
        )
    return timeline


def _naive_utc(dt: datetime | None) -> datetime | None:
    """Normalize an (optionally tz-aware) query datetime to naive UTC.

    Stored timestamps are naive UTC (``store.auth.utcnow``); comparing them
    against a tz-aware bound is wrong on Postgres and undefined on SQLite
    (string-compared), so convert to UTC and strip the offset first.
    """
    if dt is None or dt.tzinfo is None:
        return dt
    return dt.astimezone(UTC).replace(tzinfo=None)


# The Hunt Console subtitle counts agent runs: analyst, schedule, lead. A
# catalog run is one query from a written analytic, with no model call.
_AGENT_RUN_EXCLUDES: tuple[str, ...] = ("triggered",)

# The type filter on the Hunts page names a catalog run "Catalog". The storage
# kind is "triggered". Both reach the same rows.
_KIND_ALIASES: dict[str, str] = {"catalog": "triggered"}

# The stored kinds that the type filter takes. A campaign hunt has the kind
# ``campaign`` (soc_ai.hunting.campaign_hunt).
HUNT_KINDS: tuple[str, ...] = ("chat", "scheduled", "triggered", "lead", "campaign")


@router.get("/hunts", response_model=list[HuntRowOut])
async def list_hunts(
    request: Request,
    status: str | None = None,
    kind: str | None = None,
    limit: StoreInt = 100,
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    archived: ArchivedMode = "exclude",
) -> list[HuntRowOut]:
    """Hunt rows, newest first. ``kind`` narrows to chat | scheduled | triggered
    | lead | campaign, and ``catalog`` is a second name for ``triggered`` (an unknown
    value is ignored, like an unknown ``status``). ``since``/``until`` (ISO
    datetimes) bound ``created_at`` inclusively on both ends; absent params
    keep the original unbounded behavior. An unparseable datetime is a 422
    (FastAPI-validated).

    A list with no ``kind`` holds every run, catalog runs included. The bell
    announced eight catalog runs that the list did not show, and the bell was
    the only path to them. Each row's ``starter`` names the type, and a
    catalog run reads ``catalog``.

    ``archived`` keeps the live hunts (``exclude``, the default), the
    archived hunts (``only``, the Archived view of the list) or both
    (``include``). An archived hunt is out of the list until a restore."""
    if status not in (None, *hunt_svc.LIST_STATUSES):
        status = None
    kind = _KIND_ALIASES.get(kind or "", kind)
    if kind not in (None, *HUNT_KINDS):
        kind = None
    async with request.app.state.db_sessionmaker() as db:
        rows = await hunt_svc.list_recent(
            db,
            status=status,
            kind=kind,
            limit=min(max(limit, 1), 500),
            since=_naive_utc(since),
            until=_naive_utc(until),
            archived=archived,
        )
        chat_counts = await hunt_svc.chat_counts_for(db, [h.id for h in rows])
        names = await host_names_for(
            db, [h.objective for h in rows], min_confidence=_min_confidence(request)
        )
        verdicts = await hunt_svc.finding_verdicts(db, [h.id for h in rows])
        campaigns = await campaign_svc.links_by_id(db, [h.campaign_id for h in rows])
        stopped = [h.id for h in rows if h.status in STOPPED_STATUSES]
        steps = await _step_counts(db, stopped)
    out = [
        _hunt_row(h, chat_counts.get(h.id, 0), names, verdicts.get(h.id), campaigns) for h in rows
    ]
    for row in out:
        if row.id in stopped:
            row.steps = steps.get(row.id, 0)
    return out


@router.get("/hunts/stats", response_model=list[HuntStatOut])
async def hunt_stats(request: Request) -> list[HuntStatOut]:
    """The counts the Hunt Console subtitle reads. Agent runs only."""
    async with request.app.state.db_sessionmaker() as db:
        recent = await hunt_svc.list_recent(
            db, status=None, exclude_kinds=_AGENT_RUN_EXCLUDES, limit=500
        )
    total = len(recent)
    running = sum(1 for h in recent if h.status in hunt_svc.OPEN_STATUSES)
    findings = sum(
        len(_hunt_report(h).get("findings") or []) for h in recent if h.status == "complete"
    )
    return [
        HuntStatOut(label="Hunts", value=str(total), sub="recent", tone="accent"),
        HuntStatOut(label="Findings", value=str(findings), sub="recorded", tone="warn"),
        HuntStatOut(label="In progress", value=str(running), sub="running now", tone="sigma"),
    ]


class HuntKindTotalsOut(BaseModel):
    """The counts of the hunts of one type in a window."""

    hunts: int = 0
    findings: int = 0
    threat_findings: int = 0
    # Hunts with the status ``running``: the "In progress" count of the page.
    running: int = 0


class HuntTotalsOut(HuntKindTotalsOut):
    """The counts of every hunt in a window, and the counts per type.

    ``by_kind`` is keyed by the stored kind (chat, scheduled, triggered, lead,
    campaign), the ids the type chips of the Hunts page use. A type with no hunt in the
    window is absent.
    """

    by_kind: dict[str, HuntKindTotalsOut] = Field(default_factory=dict)


@router.get("/hunts/totals", response_model=HuntTotalsOut)
async def hunt_totals(
    request: Request,
    since: StoreTime | None = None,
    until: StoreTime | None = None,
) -> HuntTotalsOut:
    """The counts of the whole window that ``GET /hunts`` pages through.

    The list route caps a page at 100 rows, and the Hunts page header counted
    that page. A window of 140 hunts read "100 hunts". This route takes the
    same ``since`` and ``until`` and counts every hunt in the window, with no
    cap, so the header, the section badge and the type chip state the window.
    The list route keeps its shape: it is a JSON array, and a field added to
    it would break every reader of that array.
    """
    async with request.app.state.db_sessionmaker() as db:
        per_kind = await hunt_svc.window_totals(
            db, since=_naive_utc(since), until=_naive_utc(until)
        )
    by_kind = {kind: HuntKindTotalsOut(**t._asdict()) for kind, t in sorted(per_kind.items())}
    return HuntTotalsOut(
        hunts=sum(t.hunts for t in per_kind.values()),
        findings=sum(t.findings for t in per_kind.values()),
        threat_findings=sum(t.threat_findings for t in per_kind.values()),
        running=sum(t.running for t in per_kind.values()),
        by_kind=by_kind,
    )


# ── E3.4: hunt diffing ("what changed since the last run of this objective") ──
#
# A finding is the same finding across two runs when the two name one machine
# and share a rule, a technique or a stored document (soc_ai.hunting.finding_match).
# The model words one subject in a new way on each run, so the title is not
# the identity: prod showed an exploit that still ran as "5 resolved"
# (2026-11-12). A finding that cites nothing has only its title, and for it the
# older rule holds: the normalized title and the host set, both equal.

_FINDING_PUNCT_RE = re.compile(r"[^a-z0-9\s]+")
_FINDING_WS_RE = re.compile(r"\s+")


def _norm_title(title: str) -> str:
    """Lowercase, strip punctuation, collapse whitespace — the title half of a
    finding's fuzzy identity."""
    low = _FINDING_PUNCT_RE.sub(" ", str(title or "").strip().lower())
    return _FINDING_WS_RE.sub(" ", low).strip()


def _finding_identity(f: dict[str, Any]) -> tuple[str, frozenset[str]]:
    """A finding's fuzzy identity key: (normalized title, sorted hosts set).

    Hosts are lowercased + de-duplicated into a frozenset so host ORDER never
    matters and ["A","B"] == ["b","a"]. Two findings are the "same" finding iff
    their identities are equal.
    """
    hosts = frozenset(str(h).strip().lower() for h in (f.get("hosts") or []) if str(h).strip())
    return _norm_title(f.get("title") or ""), hosts


def _diff_entry(f: dict[str, Any]) -> HuntDiffEntryOut:
    return HuntDiffEntryOut(
        title=str(f.get("title") or ""),
        severity=str(f.get("severity") or "info"),
        category=_finding_category(f),
    )


def _did_not_run(findings: list[dict[str, Any]]) -> bool:
    """True when every finding records a failed query: the run read nothing."""
    return bool(findings) and all(_outcome.is_run_failure(f) for f in findings)


def _title_identity(
    f: dict[str, Any], machines: Mapping[str, str] | None
) -> tuple[str, frozenset[str]]:
    """The older identity of a finding: its normalized title and its machines."""
    title, hosts = _finding_identity(f)
    return title, frozenset((machines or {}).get(h.rstrip("."), h) for h in hosts)


def _compute_hunt_diff(
    current: list[dict[str, Any]],
    previous: list[dict[str, Any]],
    prev_hunt: Hunt,
    *,
    current_documents: Mapping[str, finding_match.StoredDocument] | None = None,
    previous_documents: Mapping[str, finding_match.StoredDocument] | None = None,
    machines: Mapping[str, str] | None = None,
) -> HuntDiffOut:
    """Finding-level diff of ``current`` vs ``previous`` findings (both raw dicts).

    The match is many to many, so the order of the findings changes nothing.
    A current finding is ``persisting`` when it matches one previous finding
    or more, else ``new``. A previous finding is ``notReported`` only when no
    current finding matches it. A run that reports one exploit as one finding
    after a run that split it in two reports both again.

    Two findings match when they have one subject
    (:func:`finding_match.match_score`), or when their normalized titles and
    their machines are equal. ``current_documents`` and ``previous_documents``
    map a cited id to the document each run stored
    (:func:`finding_match.stored_documents`). A citation with no entry is no
    document. ``machines`` maps a host or an address to its machine
    (:func:`finding_match.machine_keys`).
    """
    cur_keys = [
        finding_match.finding_keys(f, documents=current_documents, machines=machines)
        for f in current
    ]
    prev_keys = [
        finding_match.finding_keys(f, documents=previous_documents, machines=machines)
        for f in previous
    ]
    cur_ids = [_title_identity(f, machines) for f in current]
    prev_ids = [_title_identity(f, machines) for f in previous]
    cur_matched = [False] * len(current)
    prev_matched = [False] * len(previous)
    for i, keys in enumerate(cur_keys):
        for j, other in enumerate(prev_keys):
            if finding_match.match_score(keys, other) > 0 or cur_ids[i] == prev_ids[j]:
                cur_matched[i] = True
                prev_matched[j] = True

    new = [_diff_entry(f) for f, hit in zip(current, cur_matched, strict=True) if not hit]
    persisting = [_diff_entry(f) for f, hit in zip(current, cur_matched, strict=True) if hit]
    not_reported = [
        _diff_entry(f) for f, hit in zip(previous, prev_matched, strict=True) if not hit
    ]

    prev_ts = _iso_utc(prev_hunt.created_at)
    return HuntDiffOut(
        new=new,
        persisting=persisting,
        notReported=not_reported,
        resolved=not_reported,
        previousHuntId=prev_hunt.id,
        previousTs=prev_ts,
        previousWhen=_ago(prev_ts),
    )


class _DiffContext(NamedTuple):
    """What the diff reads beside the two finding lists."""

    current_documents: dict[str, finding_match.StoredDocument]
    previous_documents: dict[str, finding_match.StoredDocument]
    machines: dict[str, str]


async def _diff_context(
    db: Any,
    events: Sequence[HuntEvent],
    prev_hunt: Hunt,
    current: list[dict[str, Any]],
    previous: list[dict[str, Any]],
) -> _DiffContext:
    """The stored documents of each run and the machines of their hosts.

    Each run cites the documents of its own day, so two runs that report one
    exploit share the rule of the alerts they cite. A citation is a document
    only when its run stored it. The previous run's events are read only when
    both runs cite an id that can name a document.
    """
    cur_ids = [d for f in current for d in finding_match.cited_ids(f)]
    prev_ids = [d for f in previous for d in finding_match.cited_ids(f)]
    cur_docs: dict[str, finding_match.StoredDocument] = {}
    prev_docs: dict[str, finding_match.StoredDocument] = {}
    if cur_ids and prev_ids:
        got = await hunt_svc.get_with_events(db, prev_hunt.id)
        cur_docs = finding_match.stored_documents(events, cur_ids)
        prev_docs = finding_match.stored_documents(got[1] if got is not None else [], prev_ids)
    machines = await finding_match.machine_keys(db, [*current, *previous])
    return _DiffContext(cur_docs, prev_docs, machines)


class HuntComposerOut(BaseModel):
    """What the New hunt dialog states before a hunt starts.

    ``max_range_days`` is the furthest back the event tools read: the cap of
    the query tool, in days. ``run_minutes_low`` and ``run_minutes_high`` are
    the first and the third quartile of the run time of the recent finished
    agent hunts. They are null below ``RUN_TIME_MIN_SAMPLE`` hunts, because a
    range read off two hunts is a guess.
    """

    max_range_days: int
    run_minutes_low: int | None = None
    run_minutes_high: int | None = None
    run_sample: int = 0


# The finished agent hunts the run-time range reads, newest first.
RUN_TIME_SAMPLE = 50
# Below this many finished hunts the dialog states no run time.
RUN_TIME_MIN_SAMPLE = 5


def _quartiles(values: Sequence[float]) -> tuple[float, float]:
    """The first and the third quartile, by the nearest rank."""
    ordered = sorted(values)
    n = len(ordered)

    def rank(q: float) -> float:
        return ordered[min(n - 1, max(0, round(q * (n - 1))))]

    return rank(0.25), rank(0.75)


@router.get("/hunts/composer", response_model=HuntComposerOut)
async def hunt_composer(request: Request) -> HuntComposerOut:
    """The range cap and the run time the New hunt dialog states.

    The dialog said nothing of the time window, the data limit or the run
    time. An analyst asked for 30 days over data 34 days old, and the hunt ran
    7 min 33 s and could not answer.
    """
    async with request.app.state.db_sessionmaker() as db:
        rows = (
            await db.execute(
                select(Hunt.created_at, Hunt.finished_at)
                .where(
                    Hunt.status == "complete",
                    Hunt.finished_at.is_not(None),
                    Hunt.kind.not_in(_AGENT_RUN_EXCLUDES),
                )
                .order_by(Hunt.finished_at.desc())
                .limit(RUN_TIME_SAMPLE)
            )
        ).all()
    minutes = [
        (finished - created).total_seconds() / 60.0
        for created, finished in rows
        if created is not None and finished is not None and finished >= created
    ]
    out = HuntComposerOut(max_range_days=HUNT_MAX_RANGE_DAYS, run_sample=len(minutes))
    if len(minutes) >= RUN_TIME_MIN_SAMPLE:
        low, high = _quartiles(minutes)
        out.run_minutes_low = max(1, int(low))
        out.run_minutes_high = max(out.run_minutes_low, int(high + 0.999))
    return out


def _hunt_grid_note(
    hunt: Hunt, report: dict[str, Any], events: list[Any], outcome: str
) -> str | None:
    """The sentence on the reads of the grid that failed or left out a cluster (F4).

    A search with a skipped cluster read as a full answer. None for a hunt
    with no report yet, and for a hunt that could not run: its outcome names
    the fault. The degraded mark speaks of the reasoning trace of the model
    (:func:`soc_ai.hunting.outcome.degraded_note`), so a hunt with the mark
    has this sentence too.
    """
    if not report or hunt.status == "running" or outcome == "could_not_run":
        return None
    return grid_reads_sentence(
        report, events, "The answer of the hunt rests on an incomplete read."
    )


def _stored_narrative(hunt: Hunt, report: dict[str, Any]) -> str:
    """The narrative of a hunt as the page reads it.

    A catalog hunt stored before the plain words keeps the grid client's raw
    text of a failed run. The page maps it on read (V1-H7). A model hunt's
    narrative is the model's text and is never rewritten.
    """
    narrative = str(hunt.narrative or report.get("narrative") or "")
    return restate_failure(narrative) if hunt.kind == "triggered" else narrative


def _held_status(run: _FindingRun, holders: Mapping[int, Any]) -> str | None:
    """``investigationStatus`` of a finding, with a held finding whose campaign is gone.

    A campaign that was withdrawn holds nothing. Its finding then reads no
    investigation and no plan, and the card offers its own run.
    """
    if run.held_by is not None and run.held_by not in holders:
        return None
    return run.status


def _stored_detail(finding: dict[str, Any]) -> str:
    """The detail of one finding. A failed-run finding is mapped on read."""
    detail = str(finding.get("detail") or "")
    return restate_failure(detail) if _outcome.is_run_failure(finding) else detail


@router.get("/hunts/{hunt_id}", response_model=HuntOut)
async def get_hunt(request: Request, hunt_id: str) -> HuntOut:
    diff: HuntDiffOut | None = None
    runs: dict[int, _FindingRun] = {}
    verdicts: _outcome.FindingVerdicts | None = None
    drafted: dict[int, str] = {}
    names: dict[str, str] = {}
    campaigns: dict[str, campaign_svc.CampaignLink] = {}
    beyond_waits: frozenset[str] = frozenset()
    own_campaign: dict[int, campaign_svc.CampaignLink] = {}
    holders: dict[int, Any] = {}
    async with request.app.state.db_sessionmaker() as db:
        got = await hunt_svc.get_with_events(db, hunt_id)
        if got is not None:
            hunt, _ = got
            drafted = await analytics_store.drafted_for_hunt(db, hunt_id)
            # The investigation of each finding: the one the hunt opened or
            # reused, or the newest one an analyst promoted. The card's
            # verdict, its link and the Open an investigation control.
            runs = await _finding_runs(db, hunt, state=request.app.state)
            campaigns = await campaign_svc.links_of(
                db, [run.inv.id for run in runs.values() if run.inv is not None]
            )
            from soc_ai.api.webui.routes_meta import (  # noqa: PLC0415 - cycle
                beyond_waiting,
            )

            beyond_waits = await beyond_waiting(db, campaigns, state=request.app.state)
            own_campaign = await campaign_svc.links_by_id(db, [hunt.campaign_id])
            holders = await campaign_block.campaign_links(
                db, [run.held_by for run in runs.values() if run.held_by is not None]
            )
            verdicts = (await hunt_svc.finding_verdicts(db, [hunt_id])).get(hunt_id)
            # Diff vs the previous COMPLETE run of the same objective. Only a
            # completed current hunt has settled findings worth diffing.
            if hunt.status == "complete":
                prev = await hunt_svc.previous_completed_run(
                    db,
                    objective_hash=hunt.objective_hash,
                    before_created_at=hunt.created_at,
                    exclude_id=hunt.id,
                )
                if prev is not None:
                    cur_findings = [
                        f for f in (_hunt_report(hunt).get("findings") or []) if isinstance(f, dict)
                    ]
                    prev_findings = [
                        f for f in (_hunt_report(prev).get("findings") or []) if isinstance(f, dict)
                    ]
                    # A run whose every query failed found nothing, and it
                    # lost nothing. Its failed-query record persisted from
                    # run to run as "1 persisting" (R3-D15). Either side
                    # that did not run leaves no diff.
                    if not _did_not_run(cur_findings) and not _did_not_run(prev_findings):
                        cur_real = [f for f in cur_findings if not _outcome.is_run_failure(f)]
                        prev_real = [f for f in prev_findings if not _outcome.is_run_failure(f)]
                        context = await _diff_context(db, got[1], prev, cur_real, prev_real)
                        diff = _compute_hunt_diff(
                            cur_real,
                            prev_real,
                            prev,
                            current_documents=context.current_documents,
                            previous_documents=context.previous_documents,
                            machines=context.machines,
                        )
        if got is not None:
            names = await host_names_for(
                db, [got[0].objective], min_confidence=_min_confidence(request)
            )
        typical: HuntRunTimeOut | None = None
        if got is not None and got[0].status == "running":
            typical = _typical_run(await hunt_svc.recent_run_seconds(db))
    if got is None:
        raise HTTPException(status_code=404, detail={"reason": "not_found"})
    hunt, events = got
    report = _hunt_report(hunt)
    findings = report.get("findings") or []
    charts = report.get("charts") or []
    actions = report.get("recommended_actions") or []
    elapsed = _hunt_elapsed_sec(hunt)  # compute once, not four times inline below
    threat_findings, outcome, headline = _outcome_of(hunt, verdicts)
    counts = _phase_counts(hunt, verdicts)
    no_run = _FindingRun(inv=None, status=None)
    action_rows = [
        HuntActionOut(title=str(a.get("title") or ""), rationale=str(a.get("rationale") or ""))
        for a in actions
        if isinstance(a, dict)
    ]
    return HuntOut(
        id=hunt.id,
        archived=archive_out(hunt),
        objective=hunt.objective,
        kind=hunt.kind,
        status=_HUNT_STATUS.get(hunt.status, "error"),
        narrative=_stored_narrative(hunt, report),
        findings=[
            HuntFindingOut(
                title=str(f.get("title") or ""),
                detail=_stored_detail(f),
                severity=str(f.get("severity") or "info"),
                category=_finding_category(f),
                hosts=[str(h) for h in (f.get("hosts") or [])],
                citations=[str(c) for c in (f.get("citations") or [])],
                validatorNote=validator_note(f.get("validator_note")),
                specRationale=_finding_rationale(f),
                matchedDocs=_finding_matched_docs(f),
                investigation=_finding_inv_out(run.inv, campaigns, beyond_waits),
                analyticId=drafted.get(i),
                investigationId=run.inv.id if run.inv is not None else None,
                verdict=run.inv.verdict if run.inv is not None else None,
                confidence=run.inv.confidence if run.inv is not None else None,
                verdictBy=run.verdict_by,
                verdictAt=run.verdict_at,
                investigationStatus=_held_status(run, holders),
                failedInvestigationId=run.failed_id,
                pendingActions=run.pending,
                investigationOrigin=run.origin,
                sharedWith=list(run.shared_with),
                investigationSubject=run.subject,
                restates=run.restates,
                campaign=link_out(holders.get(run.held_by)) if run.held_by is not None else None,
            )
            for i, f in enumerate(findings)
            if isinstance(f, dict) and (run := runs.get(i, no_run)) is not None
        ],
        charts=[out for c in charts if isinstance(c, dict) and (out := _chart_out(c)) is not None],
        affectedHosts=[str(h) for h in (report.get("affected_hosts") or [])],
        mitreTechniques=_supported_techniques(report, outcome),
        recommendedActions=[a for a in action_rows if not is_operator_step(a.title)],
        operatorActions=[a for a in action_rows if is_operator_step(a.title)],
        confidence=_report_confidence(report),
        startedBy=hunt.started_by or "—",
        starter=_starter_of(hunt),
        elapsedLabel=(f"{elapsed}s" if elapsed < 60 else f"{elapsed // 60}m {elapsed % 60}s"),
        elapsedSec=elapsed,
        # tz-AWARE ISO so the browser localizes correctly (naive → parsed as local).
        ts=_iso_utc(hunt.created_at),
        timeline=_build_hunt_timeline(events, _HUNT_STATUS.get(hunt.status, "error"), names),
        diff=diff,
        isSynthEval=bool(hunt.is_synth_eval),
        outcome=outcome,
        outcome_label=_outcome.outcome_label(outcome, counts),
        outcome_headline=headline,
        assessment=_assessment_of(hunt),
        title=objective_headline(hunt.objective, names),
        steps=(
            sum(1 for e in events if e.kind not in _HUNT_TL_SKIP)
            if hunt.status in STOPPED_STATUSES
            else None
        ),
        leadId=hunt.lead_id,
        currentStep=current_activity(events) if hunt.status == "running" else None,
        typicalRun=typical,
        findingsInvestigated=counts.investigated,
        findingsTotal=counts.total,
        findingsConfirmed=counts.threats,
        findingsFalsePositive=counts.false_positives,
        threatFindingCount=threat_findings,
        # The same dict-only list HuntOut.findings numbers, so the ordinals match.
        eventTimeline=hunt_event_timeline(
            events, [f for f in findings if isinstance(f, dict)], hunt.status
        ),
        degraded=(mark := _outcome.degraded_reason(report)),
        degradedNote=_outcome.degraded_note(mark),
        gridNote=_hunt_grid_note(hunt, report, events, outcome),
        errorDetail=_error_detail(hunt, events),
        campaign=_campaign_of_hunt(hunt, own_campaign),
        related=await related_svc.for_hunt(
            request.app.state.db_sessionmaker, hunt.id, request.app.state.settings
        ),
    )


# The fewest finished runs the estimate reads. Two runs say little about a grid.
_TYPICAL_MIN_SAMPLES = 3


def _typical_run(seconds: Sequence[float]) -> HuntRunTimeOut | None:
    """The middle half of recent agent run times, in whole minutes.

    "Hunts on this grid take 5 to 8 minutes". The low end rounds down and the
    high end rounds up, so a run inside the range never reads as late.
    """
    runs = sorted(s for s in seconds if s > 0)
    if len(runs) < _TYPICAL_MIN_SAMPLES:
        return None

    def at(q: float) -> float:
        pos = (len(runs) - 1) * q
        lo = int(pos)
        hi = min(lo + 1, len(runs) - 1)
        return runs[lo] + (runs[hi] - runs[lo]) * (pos - lo)

    low = max(1, int(at(0.25) // 60))
    high = max(low, -int(-at(0.75) // 60))
    median = max(1, round(at(0.5) / 60))
    return HuntRunTimeOut(lowMin=low, highMin=high, medianMin=median, samples=len(runs))


# Objective length cap, shared by the console, schedules and templates (the same
# analyst-written text lands in all three). Raised 2000 -> 12000 (dogfood
# 2026-08-06): 2000 chars is about one paragraph, and a real hunt brief — scope,
# exclusions, the specific behaviors to look for — routinely runs longer. It was
# rejected with a bare 422. Still bounded: the objective is prepended to the
# agent's prompt, so an unbounded paste would eat the context budget.
MAX_OBJECTIVE_CHARS = 12000

# The furthest back a hunt reads, in days: the cap of the event query tool.
# The New hunt dialog states it, and a longer range is refused.
HUNT_MAX_RANGE_DAYS = _MAX_TIME_RANGE_MINUTES // 1440


class HuntChatIn(BaseModel):
    # Non-blank objective — an empty hunt objective is a no-op that would burn a
    # model call for nothing.
    objective: str = Field(min_length=1, max_length=MAX_OBJECTIVE_CHARS)
    # Optional prior hunt id for a follow-up turn: its narrative seeds the new
    # hunt so the agent can pivot within the thread.
    prior_hunt_id: str | None = None
    # The starter this objective came from. It is read for two things: the
    # analytics the starter names and the tool hint of a builtin, which the
    # start path renders into the objective. The objective itself still
    # arrives as text, so an analyst who edited the starter's wording gets
    # what they typed.
    template_id: int | None = None
    # The time range the analyst chose in the New hunt dialog, in days. The
    # grid answers up to HUNT_MAX_RANGE_DAYS back, so a longer range is a 422.
    range_days: int | None = Field(default=None, ge=1, le=HUNT_MAX_RANGE_DAYS)


# The window a starter's analytics run over. Seven days is wide enough for a
# weekly pattern and narrow enough to stay inside one sweep's cost.
STARTER_ANALYTIC_WINDOW_DAYS = 7


def _objective_with_range(objective: str, range_days: int | None) -> str:
    """Add the time range the analyst chose to the objective, in the analyst's words.

    The objective is the brief the agent reads and the text the hunt page
    shows, so the range is stated once and both read it.
    """
    if range_days is None:
        return objective
    days = "the last day" if range_days == 1 else f"the last {range_days} days"
    return f"{objective.rstrip()}\n\nTime range: {days}."


def _objective_with_hint(objective: str, hint: str) -> str:
    """Append a builtin starter's tool hint to the agent's objective."""
    return f"{objective.rstrip()}\n\n{hint}" if hint else objective


def _objective_with_analytics(objective: str, analytic_ids: list[str]) -> str:
    """Prepend the starter's analytics to the objective it will run under.

    The objective is the agent's prompt. Naming the analytics there is how a
    starter steers the first tool call. A starter that names none is unchanged.
    """
    ids = [a for a in analytic_ids if a]
    if not ids:
        return objective
    return (
        "First run these analytics with t_run_analytic over the last "
        f"{STARTER_ANALYTIC_WINDOW_DAYS} days: " + ", ".join(ids) + ". "
        "Investigate every entity they return. Then: " + objective
    )


@router.post("/hunts/chat")
async def start_hunt_chat(
    request: Request,
    body: HuntChatIn,
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, str]:
    """Start a background chat-driven hunt; returns its id immediately.

    The Hunt Console UI opens the new hunt's detail and polls it live (mirrors
    the investigation-hunt POST /hunt flow). A dedicated SSE endpoint isn't used
    by the SPA because a POST can't drive an EventSource; the background drainer
    persists every event and the detail view polls the timeline.
    """
    started_by = await identify_caller(request)
    # Demo mode (SOC_AI_DEMO): return the SEEDED canned hunt's own id — a read, not
    # a write. That hunt is already a complete store row (seed_fixtures at startup)
    # carrying the narrative + timeline + report a run would produce, so the SPA
    # polls GET /hunts/{id} and renders a finished hunt. No new Hunt row and no
    # background task per POST: the hunt-side mirror of routes_chat._demo_thread,
    # which is what keeps an unauthenticated visitor from growing the Hunt table
    # (and the replay-task set) without bound. Finding:
    # demo-readonly-contract-violated-by-hunt-start. With no reportful canned hunt
    # seeded (not the shipped demo shape) fall through to the live path unchanged.
    if interactive(settings):
        # The interactive demo opens the recorded hunt of the same question, and only
        # that one. This route stores nothing there, so it never starts a hunt.
        asked = recorded_hunt_for(getattr(request.app.state, "demo_fixtures", None), body.objective)
        if asked is None:
            raise HTTPException(
                status_code=503, detail={"reason": "demo_mode", "hint": DEMO_NO_HUNT_HINT}
            )
        return {"hunt_id": asked}
    if settings.soc_ai_demo:
        hunt = pick_canned_hunt(getattr(request.app.state, "demo_fixtures", None))
        hid = hunt.get("id") if hunt else None
        if hid is not None:
            return {"hunt_id": str(hid)}
    prior: str | None = None
    if body.prior_hunt_id:
        async with request.app.state.db_sessionmaker() as db:
            got = await hunt_svc.get_with_events(db, body.prior_hunt_id)
        if got is not None:
            prior_hunt, _ = got
            prior = prior_hunt.narrative or _hunt_report(prior_hunt).get("narrative")
    objective = _objective_with_range(body.objective, body.range_days)
    if body.template_id is not None:
        async with request.app.state.db_sessionmaker() as db:
            tpl = await ht_svc.get(db, body.template_id)
        objective = _objective_with_analytics(objective, tpl.analytics if tpl else [])
        if tpl is not None:
            objective = _objective_with_hint(
                objective, ht_svc.tool_hint_for(tpl.name, bool(tpl.builtin))
            )
    hunt_id = await hunt_console_manager.get_manager(request.app.state).start(
        request.app.state, objective=objective, started_by=started_by, prior=prior
    )
    if hunt_id is None:
        raise _could_not_start()
    return {"hunt_id": hunt_id}


@router.post("/hunts/chat/stream")
async def stream_hunt_chat(request: Request, body: HuntChatIn) -> EventSourceResponse:
    """Stream a chat-driven hunt as Server-Sent Events (mirror of /investigate).

    Each SSE message is ``event: {kind}`` / ``data: {json}``. The stream is teed
    into the hunts store so the run is persisted regardless of caller; the leading
    ``hunt_created`` event carries the new row's id. The SPA uses the poll-based
    ``POST /hunts/chat`` above (a POST can't drive an ``EventSource``); this route
    is the streaming interface for API/CLI callers that read the trace live.
    """
    started_by = await identify_caller(request)
    prior: str | None = None
    if body.prior_hunt_id:
        async with request.app.state.db_sessionmaker() as db:
            got = await hunt_svc.get_with_events(db, body.prior_hunt_id)
        if got is not None:
            prior_hunt, _ = got
            prior = prior_hunt.narrative or _hunt_report(prior_hunt).get("narrative")
    # Started through the manager, not by driving hunt_recorded_run here: that is
    # what puts the hunt under the shared concurrency ceiling, gives it the cancel
    # token POST /hunts/{id}/cancel flips, and keeps the run alive if the reader
    # goes away. A stream that ran outside the manager was invisible to all three.
    started = await hunt_console_manager.get_manager(request.app.state).start_streaming(
        request.app.state, objective=body.objective, started_by=started_by, prior=prior
    )
    if started is None:
        raise _could_not_start()
    hunt_id, events = started

    async def stream() -> Any:
        yield hunt_sse_encode("hunt_created", {"hunt_id": hunt_id})
        while (item := await events.get()) is not None:
            yield hunt_sse_encode(*item)

    return EventSourceResponse(stream())


@router.post("/hunts/{hunt_id}/cancel")
async def cancel_hunt_chat(hunt_id: str, request: Request) -> dict[str, bool]:
    """Cancel an in-flight hunt (marks it ``cancelled``); 404 if none is live."""
    cancelled = hunt_console_manager.get_manager(request.app.state).cancel(hunt_id)
    if not cancelled:
        raise HTTPException(
            status_code=404,
            detail={
                "reason": "no_live_hunt",
                "hint": "No hunt is running, so there is nothing to cancel.",
            },
        )
    return {"cancelled": True}


# The audit session of a hunt delete. The record ``hunt_deleted`` comes
# before the delete and fails closed: no record, no delete.
_HUNT_DELETE_SESSION = "hunt-delete"
_HUNT_DELETE_AUDIT_HINT = (
    "soc-ai could not write the audit record, so it did not delete the hunt. Try again."
)


def _deleted_hunt_record(hunt: Hunt) -> dict[str, Any]:
    """What the record ``hunt_deleted`` keeps of one hunt: the record is gone after it."""
    return {
        "hunt_id": hunt.id,
        "kind": hunt.kind,
        "status": hunt.status,
        "objective": (hunt.objective or "")[:500],
        "created_at": _iso_utc(hunt.created_at),
        "lead_id": hunt.lead_id,
        "campaign_id": hunt.campaign_id,
    }


async def _record_hunt_delete(request: Request, payload: dict[str, Any], by: str) -> None:
    """Write ``hunt_deleted`` before a delete.

    The record is mutating, so it follows the fail policy of the audit trail,
    as each mutating record does (``audit_fail_closed``, on by default). With
    the policy on, a failed write raises, and the route answers 503
    ``audit_unavailable`` and deletes nothing. With the policy off, the logger
    logs the failed write, keeps the record for a later write and returns, and
    the delete goes on. The operator chose that trade for every mutating action.
    """
    audit = getattr(request.app.state, "audit", None)
    if audit is None:
        return
    try:
        await audit.log_kind(_HUNT_DELETE_SESSION, "hunt_deleted", payload, user=by, mutating=True)
    except Exception as exc:
        _LOGGER.warning("hunt delete: the audit record failed, nothing deleted: %s", exc)
        raise api_error(503, "audit_unavailable", _HUNT_DELETE_AUDIT_HINT) from exc


@router.delete("/hunts/{hunt_id}", dependencies=[Depends(require_admin_api)])
async def delete_hunt(hunt_id: str, request: Request) -> dict[str, bool]:
    """Delete a hunt and its events (admin only).

    For clearing broken/orphaned or no-longer-wanted hunts. Refuses to delete a
    still-``running`` hunt (409) — cancel it first — so its background drainer
    can't write rows back after the delete (mirrors delete_investigation).

    The audit record ``hunt_deleted`` comes before the delete. When the audit
    write fails under ``audit_fail_closed`` (the default), the route answers
    503 ``audit_unavailable`` and deletes nothing. Archive is the verb that
    keeps the record.
    """
    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        hunt = await db.get(Hunt, hunt_id)
        if hunt is None:
            raise HTTPException(
                status_code=404, detail={"reason": "not_found", "hint": "hunt not found"}
            )
        # An investigating hunt still writes its finding entries.
        if hunt.status in hunt_svc.OPEN_STATUSES:
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "still_running",
                    "hint": "Cancel the running hunt before you delete it.",
                },
            )
        await _record_hunt_delete(request, {"ids": [hunt_id], **_deleted_hunt_record(hunt)}, by)
        await hunt_svc.delete(db, hunt_id)
    return {"deleted": True}


# ── Bulk hunt actions (re-hunt / delete selected) ────────────────────────────
#
# Mirrors routes_investigations.py::bulk_rehunt, with one CRITICAL difference:
# a re-hunt is a CLEAN re-run of the objective — it starts a fresh hunt via the
# same path as a brand-new hunt (``hunt_console_manager.start(objective=…)`` with
# ``prior=None``), NEVER seeding the prior hunt's (possibly broken) narrative.
# Seeding a failed/partial run's narrative as a follow-up turn would poison the
# re-run; the objective_hash still matches, so the fresh run automatically gets
# the "vs last run" diff.
#
# CONCURRENCY GUARD: ``hunt_console_manager.start()`` is FIRE-AND-FORGET — it
# spawns one unbounded background ``asyncio.Task`` per call with no queue or
# semaphore (see soc_ai.webui.hunt_console_manager.HuntConsoleManager). Launching
# every selected hunt at once would put N concurrent hunts on the single model
# route; a real incident showed 7 simultaneous hunts all hitting the wall-clock
# and producing garbage. So the bulk endpoint starts at most ``_REHUNT_START_CAP``
# hunts per call and skips the rest with reason ``"queued"`` (re-hunt them in a
# smaller batch once these land) — it does NOT silently fire the whole selection.

_REHUNT_CAP = 50
# How many hunts a single bulk re-hunt actually STARTS. The rest are returned as
# skipped/"queued" so the operator re-hunts them in a follow-up batch — bounding
# concurrent load on the one model route (the 7-concurrent-hunts garbage incident).
_REHUNT_START_CAP = 3


class HuntRehuntIn(BaseModel):
    # Cap at the input boundary so an oversized payload is rejected before the
    # dedup loop deserializes/iterates it (mirrors RehuntIn on investigations).
    hunt_ids: list[str] = Field(max_length=_REHUNT_CAP)


class HuntRehuntResultOut(BaseModel):
    started: list[dict[str, str]]  # [{old_id, new_id, objective}]
    skipped: list[dict[str, str]]  # [{id, reason}]


@router.post("/hunts/rehunt", response_model=HuntRehuntResultOut)
async def bulk_rehunt(request: Request, body: HuntRehuntIn) -> HuntRehuntResultOut:
    """Re-run each supplied hunt as a CLEAN fresh hunt of the same objective.

    Deduplicates the input (order-preserving). The ``_REHUNT_CAP`` input cap is
    enforced by request validation (``HuntRehuntIn.hunt_ids`` ``max_length``, so
    an oversized request 422s before reaching here). A hunt that is unknown is
    skipped ``"not_found"``; one currently ``running`` is skipped ``"running"``
    (nothing to re-run yet — cancel/let it finish first). To bound concurrent
    load on the single model route, at most ``_REHUNT_START_CAP`` hunts are
    actually STARTED; any eligible ids past that cap are skipped ``"queued"`` so
    the operator re-hunts them in a smaller follow-up batch.

    A re-hunt starts via the same path as a brand-new hunt (``prior=None``) — it
    NEVER seeds the prior hunt's narrative, so a failed/partial run's broken
    narrative can't poison the re-run. The objective_hash still matches, so the
    fresh run automatically gets the "vs last run" diff.
    """
    started_by = await identify_caller(request)
    # Deduplicate while preserving order.
    seen: set[str] = set()
    unique_ids: list[str] = []
    for hunt_id in body.hunt_ids:
        if hunt_id not in seen:
            seen.add(hunt_id)
            unique_ids.append(hunt_id)

    started: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []

    # Fetch all rows in a SINGLE query (no N+1), then re-run in input order.
    hunt_by_id: dict[str, Hunt] = {}
    if unique_ids:
        async with request.app.state.db_sessionmaker() as db:
            rows = (await db.scalars(select(Hunt).where(Hunt.id.in_(unique_ids)))).all()
            hunt_by_id = {h.id: h for h in rows}

    manager = hunt_console_manager.get_manager(request.app.state)
    for hunt_id in unique_ids:
        hunt = hunt_by_id.get(hunt_id)
        if hunt is None:
            skipped.append({"id": hunt_id, "reason": "not_found"})
            continue
        if hunt.status in hunt_svc.OPEN_STATUSES:
            skipped.append({"id": hunt_id, "reason": "running"})
            continue
        # Concurrency guard: only start up to _REHUNT_START_CAP hunts this call —
        # the manager is fire-and-forget with no internal limit, so the cap lives
        # here. Ids past the cap are eligible but deferred ("queued").
        if len(started) >= _REHUNT_START_CAP:
            skipped.append({"id": hunt_id, "reason": "queued"})
            continue
        # CLEAN re-run: fresh-start path, NO prior seeding (prior defaults None).
        new_id = await manager.start(
            request.app.state, objective=hunt.objective, started_by=started_by
        )
        if new_id is None:
            skipped.append({"id": hunt_id, "reason": "could_not_start"})
            continue
        started.append({"old_id": hunt_id, "new_id": new_id, "objective": hunt.objective})

    return HuntRehuntResultOut(started=started, skipped=skipped)


class HuntBulkDeleteIn(BaseModel):
    hunt_ids: list[str] = Field(max_length=_REHUNT_CAP)


class HuntBulkDeleteResultOut(BaseModel):
    deleted: list[str]
    not_found: list[str]


@router.post("/hunts/bulk-delete", dependencies=[Depends(require_admin_api)])
async def bulk_delete_hunts(request: Request, body: HuntBulkDeleteIn) -> HuntBulkDeleteResultOut:
    """Delete each supplied hunt (admin — mirrors the single DELETE /hunts/{id}).

    Deduplicates the input (order-preserving). Each id is removed via the store's
    ``delete`` (hunt + events + chat projection, one transaction); a row that
    isn't there is reported in ``not_found`` rather than failing the batch. A
    still-``running`` hunt is NOT deleted — its background drainer could write
    rows back after the delete (same guard the single DELETE enforces with a 409)
    — and is reported in ``not_found`` so the caller re-lists it; the bulk UI only
    selects terminal rows, so this is the belt-and-braces path.

    One audit record ``hunt_deleted`` names every hunt that the press deletes,
    before the first delete. When the audit write fails under
    ``audit_fail_closed`` (the default), the route answers 503
    ``audit_unavailable`` and deletes nothing.
    """
    by = await identify_caller(request)
    seen: set[str] = set()
    unique_ids: list[str] = []
    for hunt_id in body.hunt_ids:
        if hunt_id not in seen:
            seen.add(hunt_id)
            unique_ids.append(hunt_id)

    deleted: list[str] = []
    not_found: list[str] = []
    async with request.app.state.db_sessionmaker() as db:
        eligible: list[Hunt] = []
        for hunt_id in unique_ids:
            hunt = await db.get(Hunt, hunt_id)
            if hunt is None:
                not_found.append(hunt_id)
                continue
            # Refuse a still-running hunt (its drainer can still write rows) —
            # report it as not-removed via not_found so the caller re-lists.
            if hunt.status in hunt_svc.OPEN_STATUSES:
                not_found.append(hunt_id)
                continue
            eligible.append(hunt)
        if eligible:
            await _record_hunt_delete(
                request,
                {
                    "ids": [h.id for h in eligible],
                    "hunts": [_deleted_hunt_record(h) for h in eligible],
                },
                by,
            )
        for hunt_id in [h.id for h in eligible]:
            if await hunt_svc.delete(db, hunt_id):
                deleted.append(hunt_id)
            else:
                not_found.append(hunt_id)
    return HuntBulkDeleteResultOut(deleted=deleted, not_found=not_found)


# ── "Chat about this hunt" — read-only follow-up Q&A on a COMPLETED hunt ──────
#
# Mirrors the investigation follow-up chat (GET+POST /investigations/{id}/chat):
# a background turn writes a pending assistant row, the SPA polls the thread until
# !pending. The thread lives as hunt_events (keyed by the hunt id); the agent is
# the SAME read-only chat agent — no write tools, no Oracle, no verdict proposals
# (a hunt never acks/escalates).


class HuntChatMessageOut(BaseModel):
    role: str  # "user" | "assistant"
    text: str
    tools: str | None = None
    # The chat action cards of the answer: ``[{id, token?}]``, the field of
    # ``ChatMessageOut.actions``. ``token`` only for the operator who asked
    # (:func:`soc_ai.api.webui._timeline.action_refs`).
    actions: list[dict[str, Any]] | None = None
    # The console link of the last list that the answer read
    # (:func:`soc_ai.api.webui._timeline.console_href_of`).
    consoleHref: str | None = None
    # The tools of the answer whose read failed, from the meta key
    # ``failed_tools``: one name for each failed call. Null when no read
    # failed, and on an answer stored before the key.
    failedTools: list[str] | None = None
    # The tools of the queries that the grid rejected and that no later query of
    # the tool repaired, from the meta key ``rejected_tools``. Null as above.
    rejectedTools: list[str] | None = None


class HuntChatThreadOut(BaseModel):
    messages: list[HuntChatMessageOut]
    pending: bool
    # Tools the in-flight turn has called so far, oldest first — the hunt-chat
    # mirror of ``ChatThreadOut.progress_tools`` (routes_chat.py). The SPA's
    # HuntChatPanel renders it as a live progress footer during a long follow-up
    # instead of a bare typing indicator. Empty unless a turn is pending.
    progress_tools: list[str] = []


def _hunt_chat_msg_out(ev: HuntEvent, caller: str | None = None) -> HuntChatMessageOut:
    """One hunt chat event on the wire. ``caller`` is the reader of the thread.

    Only the operator who asked for a chat action gets the token of its card.
    With no caller no reader gets one.
    """
    from soc_ai.api.webui._timeline import (  # noqa: PLC0415 - the chat serializer
        action_refs,
        console_href_of,
        failed_names,
    )

    p = ev.payload or {}
    meta = p.get("meta") if isinstance(p.get("meta"), dict) else {}
    tool_names = (meta or {}).get("tools") or []
    tools = ", ".join(tool_names) if tool_names else None
    role = "user" if ev.kind == "chat_user" else "assistant"
    return HuntChatMessageOut(
        role=role,
        text=str(p.get("content") or ""),
        tools=tools,
        actions=action_refs(meta or {}, caller),
        consoleHref=console_href_of(meta or {}),
        failedTools=failed_names(meta or {}, "failed_tools"),
        rejectedTools=failed_names(meta or {}, "rejected_tools"),
    )


def _hunt_chat_thread(events: list[HuntEvent], *, reader: str | None = None) -> HuntChatThreadOut:
    # Read live progress off the pending assistant row's meta, the same shape
    # the general/host chat expose (routes_chat.py:_thread). The shared turn
    # engine writes it there via ``hunt_svc.set_progress``.
    pending_evs = [e for e in events if (e.payload or {}).get("status") == "pending"]
    progress: list[str] = []
    if pending_evs:
        meta = (pending_evs[-1].payload or {}).get("meta")
        if isinstance(meta, dict):
            raw = meta.get("progress_tools")
            if isinstance(raw, list):
                progress = [str(t) for t in raw]
    return HuntChatThreadOut(
        messages=[_hunt_chat_msg_out(e, reader) for e in events],
        pending=bool(pending_evs),
        progress_tools=progress,
    )


def _demo_hunt_chat_thread(text: str, reply: str) -> HuntChatThreadOut:
    """One ephemeral turn — the visitor's question and the canned *reply*.

    The hunt chat's twin of :func:`soc_ai.api.webui.routes_chat._demo_thread`,
    and it exists for the same reason: on the public demo ``api_auth_required``
    is false, so every visitor is the same caller, and this thread is keyed on a
    hunt they ALL share. Persisted, that means visitor two reads visitor one's
    typed question and can be handed a 409 ``chat_busy`` from a turn they did not
    start. There is no per-browser identity to key on instead (no cookie is
    issued without a login, and anything client-supplied would be
    attacker-chosen), so the demo stores nothing at all: no rows, nothing to
    collide over, and the property holds under concurrency by construction.

    The visitor still sees a working conversation — the SPA renders the thread
    this POST returns. Only persistence across a reload is lost, which a canned
    reply should arguably not have.

    Not shared with ``routes_chat._demo_thread`` because the wire types differ:
    this surface serializes ``HuntChatMessageOut`` (which carries ``tools``) off
    ``hunt_events``, not ``ChatMessageOut`` off ``chat_messages``.
    """
    return HuntChatThreadOut(
        messages=[
            HuntChatMessageOut(role="user", text=text),
            # Sourced from the manager so the demo has ONE answer for this
            # surface, not two that can drift; the manager keeps its own
            # short-circuit as the backstop for any future path that does spawn a
            # turn (it must never build a model — the demo egress guard raises).
            HuntChatMessageOut(role="assistant", text=reply),
        ],
        pending=False,
    )


@router.get("/hunts/{hunt_id}/chat", response_model=HuntChatThreadOut)
async def get_hunt_chat(request: Request, hunt_id: str) -> HuntChatThreadOut:
    """Poll target — the hunt's follow-up chat thread, with a pending flag while
    the assistant works.

    On the public demo it is always empty — see :func:`_demo_hunt_chat_thread`.
    """
    async with request.app.state.db_sessionmaker() as db:
        if await db.get(Hunt, hunt_id) is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        if is_demo(request.app.state.settings):
            # Empty rather than a read of the shared thread — kept AFTER the 404
            # so a bogus hunt id still 404s as it does live. Returning empty
            # unconditionally makes "no visitor sees another's messages" a
            # property of this route instead of a bet on the table having stayed
            # empty.
            return _hunt_chat_thread([])
        msgs = await hunt_svc.list_chat_messages(db, hunt_id)
    return _hunt_chat_thread(msgs, reader=await identify_caller(request))


class HuntChatIn2(BaseModel):
    # Bound the follow-up turn: the value is stored and forwarded verbatim to the
    # LLM, so an unbounded body burns tokens / can blow the context window.
    message: str = Field(min_length=1, max_length=4000)


@router.post("/hunts/{hunt_id}/chat", response_model=HuntChatThreadOut)
async def post_hunt_chat(request: Request, hunt_id: str, body: HuntChatIn2) -> HuntChatThreadOut:
    """Ask a follow-up about a COMPLETED hunt. Writes the user turn + a pending
    assistant turn, spawns the background chat task, and returns the thread (poll
    GET .../chat until !pending). The turn itself writes nothing to the grid: a
    change is a chat action card that the operator presses.

    On the public demo it neither writes nor spawns anything — see
    :func:`_demo_hunt_chat_thread`.
    """
    text = body.message.strip()
    if not text:
        raise HTTPException(status_code=400, detail={"reason": "empty_message"})
    from soc_ai.webui.inproc import caller_of  # noqa: PLC0415 - the hunt chat POST only

    # The caller travels to the turn as an argument: its chat actions read and
    # propose with these credentials, and the user event names its author.
    caller = await caller_of(request)
    async with request.app.state.db_sessionmaker() as db:
        hunt = await db.get(Hunt, hunt_id)
        if hunt is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        if hunt.status == "running":
            # Can't chat about a hunt that hasn't landed its report yet.
            raise HTTPException(status_code=409, detail={"reason": "still_running"})
        if is_demo(request.app.state.settings):
            # AFTER the 404/still-running checks, so the demo rejects the same
            # requests a real deployment does — it answers differently, it does
            # not validate differently. Before the busy check and the writes,
            # which are the two that cross demo visitors.
            return _demo_hunt_chat_thread(
                text, hunt_console_manager.demo_chat_reply(request.app.state, hunt_id, text)
            )
        existing = await hunt_svc.list_chat_messages(db, hunt_id)
        if any((e.payload or {}).get("status") == "pending" for e in existing):
            # A prior turn's assistant is still working — one in-flight turn at a
            # time, or a second POST orphans a duplicate pending row.
            raise HTTPException(status_code=409, detail={"reason": "chat_busy"})
        # The author of the question goes in the payload of its event, in the
        # same commit: a hunt thread is shared, and the gate of a chat action
        # reads the earlier messages of the same author only.
        asked = await hunt_svc.add_chat_user_message(db, hunt_id, text, author=caller.username)
        pending = await hunt_svc.create_pending_chat_assistant(db, hunt_id)
        msgs = await hunt_svc.list_chat_messages(db, hunt_id)
    hunt_console_manager.get_chat_manager(request.app.state).start(
        request.app.state,
        hunt_id=hunt_id,
        assistant_event_id=pending.id,
        caller=caller,
        app=request.app,
        question_id=asked.id,
    )
    return _hunt_chat_thread(msgs, reader=caller.username)


# ── Mutations ──────────────────────────────────────────────────────────────
# CSRF: these are same-origin (the SPA at /app calls /api/v1) and the session
# cookie is SameSite=lax, which blocks cross-site cookie-bearing POSTs — the same
# protection the other /api/v1 JSON mutation routes rely on.


class HuntStartIn(BaseModel):
    # Non-blank: an empty id reaches ES as `ids:[""]` and 500s ("Ids can't be empty").
    alert_id: str = Field(min_length=1)
    # Force the full tool-driven loop for THIS run (the drawer's "deep re-run"
    # of a heuristic verdict). Ignored by the demo replay path.
    deep: bool = False


async def resolve_alert_for_hunt(
    elastic: ElasticClient, settings: Settings, alert_id: str, *, at: datetime | None = None
) -> tuple[bool, str | None]:
    """Resolve ``alert_id`` to ``(exists, rule_name)`` in one ES lookup.

    Mirrors the ``ids`` lookup ``get_alert_context`` does before fanning out
    pivots. Used to guard ``/hunt`` so a bad id (e.g. an AlertGroup whose
    ``latest_id`` was empty and fell back to the rule NAME, see alerts_query.py
    ``_group_from_bucket`` + the ``id=g.latest_id or g.rule_name`` mapping)
    fails VISIBLY with a 4xx instead of recording a synthetic 0.0 investigation.

    Returns the name of the doc's row on the Alerts page
    (:func:`soc_ai.so_client.fields.detection_name_of_source`: the rule, the
    note of a Zeek ATTACK notice, else the dataset), so the caller can seed the
    investigation's display name at creation — the row is then never anonymous,
    even if the run dies before its first alert_context event.

    Grid errors PROPAGATE, and every caller both BOUNDS this call in
    ``asyncio.timeout(webui_grid_timeout_s)`` and maps the error onto the house
    503/400. Neither belongs in here. The outage must never leave as the 404
    "alert not found" this returns for a genuinely absent alert — "I could not
    look" is not "not there" — and an unbounded caller holds Investigate, the
    most-clicked button in the product, for the ES client's whole retry budget
    (~90 s at shipped defaults) against an accepting-but-silent grid.

    ``at`` is the event time that the store holds for the alert, from an
    earlier run. The lookup searches a window around it
    (:mod:`soc_ai.so_client.id_lookup`). A new alert has no time, and its
    lookup searches every shard.
    """
    lookup = await id_lookup.find_ids(elastic, settings.events_index_pattern, [alert_id], times=at)
    if not lookup.hits:
        return False, None
    source = lookup.hits[0].get("_source", {})
    return True, detection_name_of_source(
        source, notices_by_note=getattr(settings, "webui_extra_detections", True)
    )


@router.post("/hunt")
async def start_hunt(
    request: Request,
    body: HuntStartIn,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> dict[str, str]:
    """Start a background investigation for an alert; returns its id immediately.

    The supplied ``alert_id`` must resolve to a real ES document. A group whose
    ``latest_id`` was blank surfaces its RULE NAME as the id (webui_api mapping
    ``g.latest_id or g.rule_name``); hunting that would otherwise SoNotFoundError
    deep in the prefetch and silently persist a degraded needs_more_info/0.0
    investigation. We resolve up front and 404 instead.
    """
    started_by = await identify_caller(request)
    # Demo mode (SOC_AI_DEMO): replay this alert's RECORDED run instead of a live
    # one — no ES resolve, no LLM. An alert with no recording gets the 403
    # ``demo_mode`` of each other refused action: the Alerts page lists the alert,
    # so the 404 below ("not on the grid") would be false. The 409 duplicate-guard
    # / 503 / response contract are shared unchanged.
    #
    # The interactive demo takes the live path below. Its hunt manager replays a
    # recording or runs the scripted model (soc_ai/demo/model.py).
    demo_replay = None
    if interactive(settings) and (
        sample_alert(getattr(request.app.state, "demo_fixtures", None), body.alert_id) is None
    ):
        # The grid of the demo also holds events that are no alerts.
        raise HTTPException(
            status_code=404, detail={"reason": "alert_not_found", "hint": DEMO_NO_ALERT_HINT}
        )
    if actions_closed(settings):
        demo_replay = find_replay(getattr(request.app.state, "demo_fixtures", None), body.alert_id)
        if demo_replay is None:
            raise HTTPException(
                status_code=403,
                detail={"reason": "demo_mode", "hint": DEMO_NO_RECORDING_HINT},
            )
        exists, rule_name = True, None
    else:
        try:
            known = await inv_svc.lookup_time(request.app.state.db_sessionmaker, body.alert_id)
            async with asyncio.timeout(settings.webui_grid_timeout_s):
                exists, rule_name = await resolve_alert_for_hunt(
                    elastic, settings, body.alert_id, at=known
                )
        except (TimeoutError, TransportError) as exc:
            # A down grid is a retryable 503, never the 404 below: telling the
            # analyst "alert not found — it may have aged out" when the sensor is
            # simply unreadable is a statement about their estate we cannot make.
            raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
        except ApiError as exc:
            # An ES ApiError is NOT a TransportError — without this arm an ES 4xx
            # still escapes the tuple above as an unhandled 500.
            raise _es_api_error_http(exc) from exc
    if not exists:
        raise HTTPException(
            status_code=404,
            detail={
                "reason": "alert_not_found",
                "hint": (
                    "The alert is not on the grid. It may have aged out. Re-open it "
                    "from the alerts list."
                ),
            },
        )
    # One start of an alert at a time, from the read of a running investigation
    # to the row of the new one. The second caller then gets the 409.
    async with hunt_manager.start_lock(body.alert_id):
        return await _start_unless_running(
            request,
            body,
            started_by=started_by,
            rule_name=rule_name,
            demo_replay=demo_replay,
        )


async def _start_unless_running(
    request: Request,
    body: HuntStartIn,
    *,
    started_by: str,
    rule_name: str | None,
    demo_replay: dict[str, Any] | None,
) -> dict[str, str]:
    """Start the investigation of an alert that has none in progress, or answer 409.

    MUST run under ``hunt_manager.start_lock`` of the alert.
    """
    # Block a duplicate hunt: if one is already running for this alert, send the
    # caller to it instead of spawning a second investigation for the same alert.
    async with request.app.state.db_sessionmaker() as db:
        existing = (await inv_svc.latest_for_alerts(db, [body.alert_id])).get(body.alert_id)
        # Reuse decision keys off ANY completed replay row for this alert, not the
        # newest row of any status — otherwise an `error` row left by a mid-stream
        # /investigate abort becomes "latest" and defeats reuse (same guard the
        # /investigate path uses).
        completed = await inv_svc.complete_for_alert(db, body.alert_id)
        anchored = bool(await inv_svc.hunt_anchor_ids(db, [body.alert_id]))
    # The anchor rule of POST /investigate: a new run over the anchor of a
    # promotion writes to Security Onion only when the alert feed holds the
    # document. A lead run is a hunt subject, so ``existing`` never shows it,
    # and the run over its anchor wrote with SO writes on.
    anchor_state = (
        (await anchor_check.alert_status(request.app.state, [body.alert_id])).get(
            body.alert_id, anchor_check.UNKNOWN
        )
        if anchored
        else anchor_check.ALERT
    )
    if existing is not None and existing.kind == "hunt" and anchor_state != anchor_check.ALERT:
        # Promotion already owns this doc as a finding's anchor — an ad-hoc
        # POST /hunt against the same alert_id would mint an unlabeled
        # kind='suricata' duplicate and re-enable SO writes on an event a
        # promoted finding already claims. Re-run on the finding's
        # investigation (the promote route with rerun) is the sanctioned
        # re-run (mirrors bulk_rehunt/request_more_info, 4fbe8132).
        # An alert_id promotion never touched (existing is None, or its latest
        # row isn't kind='hunt') is unaffected — this only fires once
        # promotion owns the latest row for the doc. A real alert reruns.
        unread = anchor_state == anchor_check.UNKNOWN
        hunt_kind_detail: dict[str, str] = (
            {"reason": "anchor_unread", "hint": action_rules.ANCHOR_UNREAD}
            if unread
            else {
                "reason": "hunt_kind_no_rerun",
                "hint": (
                    "This event is a promoted finding's anchor. "
                    f"{finding_promotion.FINDING_RERUN_HINT}"
                ),
            }
        )
        # The row this guard is blocking a re-run of may itself still be
        # running — carry its id the same way the hunt_in_progress branch
        # below does, so a caller that only checks for a deep-link (not the
        # specific reason) doesn't lose it to this guard firing first.
        if existing.status == "running":
            hunt_kind_detail["running_inv_id"] = existing.id
        raise HTTPException(status_code=503 if unread else 409, detail=hunt_kind_detail)
    if existing is not None and existing.status == "running":
        raise HTTPException(
            status_code=409,
            detail={
                "reason": "hunt_in_progress",
                "running_inv_id": existing.id,
                "hint": (
                    "An investigation is already running for this alert. "
                    "Open it, or cancel it before you start another."
                ),
            },
        )
    # Demo replay: reuse this alert's already-completed replay row instead of
    # persisting a fresh one per POST. The SPA polls GET /investigations/{id}, so
    # the row must exist — returning the completed one (no new row, no background
    # task) bounds demo replay rows to the recorded-alert set, the read-only
    # mirror the hunt-start path already uses. The first replay per alert (no
    # existing complete row) still creates it below.
    if demo_replay is not None and completed is not None:
        return {"investigation_id": completed.id}
    if demo_replay is not None:
        inv_id = await start_background_replay(
            request.app.state, replay=demo_replay, started_by=started_by
        )
    else:
        inv_id = await hunt_manager.get_manager(request.app.state).start(
            request.app.state,
            alert_id=body.alert_id,
            started_by=started_by,
            rule_name=rule_name,
            deep=body.deep,
            allow_so_writes=anchor_state == anchor_check.ALERT,
        )
    if inv_id is None:
        raise _could_not_start()
    return {"investigation_id": inv_id}


# ── Task 5: promote a hunt finding into an investigation of its cited evidence ──
# Not in the demo write-allowlist (main.py `_DEMO_WRITE_ALLOW*`) — a public demo
# has no recorded replay for a promoted finding, so the read-only middleware
# refuses it with the standard demo_mode 403 before this handler ever runs. No
# demo branch belongs here.

# The anchor rule lives in the promotion service, which the hunt runner shares.
# The names stay here for the eval journey and the tests that import them.
_DETECTOR_DATASETS = finding_promotion.DETECTOR_DATASETS
# Long-alphanumeric citation shapes only. A prose citation is no document id.
_ID_SHAPED = DOCUMENT_ID_RE
_resolve_finding_anchor = finding_promotion.resolve_finding_anchor
_anchor_from_subject = finding_promotion.anchor_from_subject


async def _hunt_subject_for(
    request: Request,
    *,
    settings: Settings,
    elastic: ElasticClient,
    hunt_id: str,
    finding_ordinal: int | None = None,
    lead_id: int | None = None,
    related_leads: Sequence[dict[str, Any]] | None = None,
) -> HuntSubject:
    """Build the subject of a promoted investigation.

    A finding promotion judges the claim of that finding, and the rest of the
    hunt is context. A lead promotion judges the hunt.

    One grid read, under the same timeout and with the same grid-failure
    answers as the anchor resolution, so a promotion has one refusal shape.
    """
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            async with request.app.state.db_sessionmaker() as db:
                return await build_hunt_subject(
                    db,
                    elastic=elastic,
                    settings=settings,
                    hunt_id=hunt_id,
                    finding_ordinal=finding_ordinal,
                    lead_id=lead_id,
                    related_leads=related_leads,
                )
    except (TimeoutError, TransportError) as exc:
        # The 503 body names the failure class. The log names the failure.
        _LOGGER.warning("hunt subject for hunt %s: grid read failed: %r", hunt_id, exc)
        raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail={"reason": "not_found"}) from exc


async def _start_promotion(
    request: Request,
    *,
    settings: Settings,
    elastic: ElasticClient,
    started_by: str,
    title: str,
    detail: str,
    hosts: list[str],
    citations: list[str],
    kind: str,
    hunt_id: str | None,
    finding_ordinal: int | None,
    focus_origin: FocusOrigin,
    is_synth_eval: bool,
    subject: HuntSubject | None = None,
) -> str:
    """Start an investigation of the hunt and return its id.

    A hunt finding and a lead both promote through this function. One path
    means one anchor rule, one grid-failure shape and one focus block.

    ``subject`` (D2) carries the hunt. The run reads the hunt's objective, its
    findings and every document they cite. The anchor is still one document,
    because the pipeline anchors its time windows on one timestamp. A finding
    promotion judges the claim of that finding, and a lead promotion judges
    the hunt.

    The work is the promotion service's (:mod:`soc_ai.webui.finding_promotion`),
    which the hunt runner shares. This wrapper gives its refusals and the grid
    failures their HTTP answers.
    """
    anchor_id = await _promotion_anchor(
        settings=settings, elastic=elastic, citations=citations, subject=subject
    )
    return await _start_on_anchor(
        request,
        anchor_id=anchor_id,
        started_by=started_by,
        title=title,
        detail=detail,
        hosts=hosts,
        kind=kind,
        hunt_id=hunt_id,
        finding_ordinal=finding_ordinal,
        focus_origin=focus_origin,
        is_synth_eval=is_synth_eval,
        subject=subject,
    )


async def _promotion_anchor(
    *,
    settings: Settings,
    elastic: ElasticClient,
    citations: list[str],
    subject: HuntSubject | None,
) -> str:
    """The anchor of a promotion, with the HTTP answers of :func:`_start_promotion`.

    The first half of :func:`_start_promotion`. It reads the grid, so the
    finding route runs it before it takes the start lock.
    """
    try:
        return await finding_promotion.promotion_anchor(
            settings=settings, elastic=elastic, citations=citations, subject=subject
        )
    except (TimeoutError, TransportError) as exc:
        raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc
    except finding_promotion.PromotionRefused as exc:
        raise api_error(exc.status, exc.reason, exc.hint) from exc


async def _start_on_anchor(
    request: Request,
    *,
    anchor_id: str,
    started_by: str,
    title: str,
    detail: str,
    hosts: list[str],
    kind: str,
    hunt_id: str | None,
    finding_ordinal: int | None,
    focus_origin: FocusOrigin,
    is_synth_eval: bool,
    subject: HuntSubject | None,
) -> str:
    """Start the promotion on its anchor. The second half of :func:`_start_promotion`."""
    try:
        return await finding_promotion.start_promotion(
            request.app.state,
            anchor_id=anchor_id,
            started_by=started_by,
            title=title,
            detail=detail,
            hosts=hosts,
            kind=kind,
            hunt_id=hunt_id,
            finding_ordinal=finding_ordinal,
            focus_origin=focus_origin,
            is_synth_eval=is_synth_eval,
            subject=subject,
        )
    except finding_promotion.PromotionRefused as exc:
        raise _could_not_start() from exc


def promoted_finding_out(inv: Investigation, hunt: Hunt | None) -> dict[str, Any] | None:
    """The finding an investigation was promoted from, for its page.

    ``label`` is the number the hunt page prints ("F2"). ``attacker`` and
    ``victim`` are the ends of :func:`first_line_svc.finding_ends`. The report
    stores them, and the run decided them with the two ports of the anchor.
    The row holds no port, so a run with no stored ends takes the ends that
    the two addresses of the row give. The list read "10.99.0.30 → 10.99.0.40"
    with the victim first, because the anchor alert was the server's response.
    A finding that names no end of the flow leaves the attacker out. None when
    no finding promoted the run. When the hunt is gone, the stored subject
    names the finding.
    """
    ordinal = getattr(inv, "finding_ordinal", None)
    if ordinal is None:
        return None
    if hunt is None:
        return _promoted_finding_from_subject(inv, int(ordinal))
    findings = _hunt_report(hunt).get("findings") or []
    if not (0 <= int(ordinal) < len(findings)) or not isinstance(findings[ordinal], dict):
        return None
    finding = findings[ordinal]
    hosts = [str(h) for h in (finding.get("hosts") or []) if str(h).strip()]
    report = getattr(inv, "report", None)
    if isinstance(report, dict) and isinstance(report.get(first_line_svc.ENDS_KEY), dict):
        attacker, victim = first_line_svc.run_ends(inv)
    else:
        attacker, victim = first_line_svc.finding_ends(inv.src_ip, inv.dest_ip, hosts)
    return {
        "ordinal": int(ordinal),
        "label": f"F{int(ordinal) + 1}",
        "title": str(finding.get("title") or ""),
        "hosts": hosts,
        "attacker": attacker,
        "victim": victim,
        "huntId": hunt.id,
        "huntTitle": objective_headline(hunt.objective),
    }


def _promoted_finding_from_subject(inv: Investigation, ordinal: int) -> dict[str, Any] | None:
    """The finding of a run whose hunt an admin deleted, from the stored subject.

    The subject record keeps the ordinal and the title of each finding, so the
    page still names the finding that the run judged. The record keeps no
    hosts, so the page shows no direction. None when the record does not name
    the ordinal.
    """
    subject = getattr(inv, "subject_json", None)
    if not isinstance(subject, dict) or subject.get("type") != "hunt":
        return None
    ordinals = subject.get("finding_ordinals")
    titles = subject.get("finding_titles")
    if not isinstance(ordinals, list) or not isinstance(titles, list):
        return None
    try:
        index = ordinals.index(ordinal)
    except ValueError:
        return None
    if index >= len(titles):
        return None
    objective = str(subject.get("objective") or "")
    return {
        "ordinal": ordinal,
        "label": f"F{ordinal + 1}",
        "title": str(titles[index] or ""),
        "hosts": [],
        "attacker": None,
        "victim": None,
        "huntId": str(subject.get("hunt_id") or getattr(inv, "hunt_id", None) or ""),
        "huntTitle": objective_headline(objective) if objective else "",
    }


class _FindingAnswer(NamedTuple):
    """The run that answers a press on a finding, and the finding's entry."""

    run: Investigation | None
    link: hunt_svc.FindingLink | None


async def _finding_answer(
    db: Any,
    *,
    hunt: Hunt,
    ordinal: int,
    finding: dict[str, Any],
    rerun: bool,
    is_synth_eval: bool,
) -> _FindingAnswer:
    """The run that answers a press on the finding, or no run.

    Without ``rerun``: a running or complete run of this exact finding, else
    the running or complete run the hunt links to the finding, else a running
    or complete run of another hunt with the same subject fingerprint from
    the last seven days. An errored or cancelled run frees the slot (the
    re-hunt guard of POST /hunt).

    With ``rerun``: only a run of this finding that still runs, or a running
    run the hunt links to the finding. A second run beside it is a duplicate.
    A run that ended, and a run of another hunt, stay as records.
    """
    existing = await inv_svc.latest_for_finding(db, hunt.id, ordinal)
    link = hunt_svc.finding_links(hunt).get(ordinal)
    linked_id = link.investigation_id if link is not None else None
    if link is not None and link.restates:
        # The entry names the run of an earlier finding. It answers only while
        # the latest run of that finding is a true positive. After a Re-run or
        # an override it does not, and the press starts this finding's own run.
        group = hunt_svc.restated_group(link)
        latest = (await inv_svc.latest_finding_runs(db, [group])).get(group)
        linked_id = latest.id if latest is not None and latest.answers else None
    linked = await db.get(Investigation, linked_id) if linked_id else None
    if rerun:
        if existing is None or existing.status != "running":
            existing = linked if linked is not None and linked.status == "running" else None
    elif existing is None or not inv_svc.blocks_rehunt(existing):
        if linked is not None and inv_svc.blocks_rehunt(linked):
            existing = linked
        else:
            same = await inv_svc.reusable_for_subject(
                db,
                alert_id=None,
                fingerprint=subject_fingerprint(finding),
                is_synth_eval=is_synth_eval,
                # Change E. A sibling finding of this hunt makes another
                # claim, so its run never answers for this finding.
                exclude_hunt_id=hunt.id,
            )
            if same is not None:
                existing = same
    if existing is not None and inv_svc.blocks_rehunt(existing):
        return _FindingAnswer(existing, link)
    return _FindingAnswer(None, link)


async def _answer_press(
    request: Request,
    hunt_id: str,
    ordinal: int,
    run: Investigation,
    link: hunt_svc.FindingLink | None,
    *,
    has_plan: bool,
) -> dict[str, Any]:
    """Return the run that answers a press, and name it on the hunt row.

    The run answers for the finding, so a finding the hunt planned for names
    it on the hunt row, the way the hunt phase records a reuse. The hunt page
    and the lead settle rule read that entry. Without it, a held lead stayed
    held on each press of the documented remedy.
    """
    if has_plan and (link is None or link.investigation_id != run.id):
        own = run.hunt_id == hunt_id and run.finding_ordinal == ordinal
        await hunt_findings.record_link(
            request.app.state,
            hunt_id,
            ordinal,
            hunt_svc.LINK_INVESTIGATING if run.status == "running" else hunt_svc.LINK_ENDED,
            investigation_id=run.id,
            origin=hunt_svc.ORIGIN_MANUAL if own else hunt_svc.ORIGIN_REUSED,
        )
    return {"investigation_id": run.id, "existing": True}


class PromoteFindingIn(BaseModel):
    """The options of a finding promotion.

    ``rerun`` asks for a new run of the finding. The route then starts a new
    run over a run that ended. A run of the finding that still runs answers.
    """

    rerun: bool = False


@router.post("/hunts/{hunt_id}/findings/{ordinal}/investigate")
async def promote_finding(
    request: Request,
    hunt_id: str,
    ordinal: StoreInt,
    body: PromoteFindingIn | None = None,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> dict[str, Any]:
    """Promote one hunt finding into an investigation of that finding.

    The investigation judges the claim of the finding. The rest of the hunt
    is context: its objective, the other findings and every document they
    cite. Idempotent: while a promotion for this exact finding is running or
    landed a verdict, re-posting returns it; only an errored/cancelled one
    frees the slot. A run of another hunt with the same subject fingerprint
    answers too. A run of a sibling finding of this hunt does not.

    ``{"rerun": true}`` is the Re-run of the investigation page. A run of
    this finding that still runs answers, and so does a running run the hunt
    links to the finding: a second run beside it is a duplicate. Every other
    run stays as a record, and a new run starts through the same promotion
    path. A finished needs_more_info run blocked each new run of its finding
    before this flag, and Request more info refuses a finding run.

    ``ordinal`` is the finding's index into ``hunt.report["findings"]`` — the
    FastAPI ``int`` path convertor already refuses a negative segment with a
    bare 404 before this body runs, so the ``0 <= ordinal`` check below only
    has to catch a positive ordinal past the end of the list.
    """
    started_by = await identify_caller(request)
    rerun = body is not None and body.rerun
    async with request.app.state.db_sessionmaker() as db:
        hunt = await db.get(Hunt, hunt_id)
        if hunt is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        if hunt.status == "running":
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "still_running",
                    "hint": (
                        "The hunt is still running. Open an investigation after the hunt "
                        "lands its report."
                    ),
                },
            )
        findings = _hunt_report(hunt).get("findings") or []
        if not (0 <= ordinal < len(findings)) or not isinstance(findings[ordinal], dict):
            raise HTTPException(
                status_code=404,
                detail={
                    "reason": "finding_not_found",
                    "hint": "That finding is not in this hunt's report.",
                },
            )
        finding = findings[ordinal]
        # Captured inside the session: a synth-eval hunt's finding is planted
        # evidence, so the promoted investigation must inherit the marker or a
        # planted attack could later be read back as a real verdict.
        hunt_is_synth_eval = bool(hunt.is_synth_eval)
        # The hunt planned an investigation for this finding (migration 0063).
        hunt_has_plan = ordinal in hunt_svc.finding_links(hunt)
        # The lead that started this hunt, when one did. Its observations and
        # its document ids join the subject, so a lead hunt is investigated
        # with the evidence that formed the lead in front of the model.
        lead_row = (
            await db.execute(select(Lead).where(Lead.hunt_id == hunt_id).limit(1))
        ).scalar_one_or_none()
        lead_id: int | None = int(lead_row.id) if lead_row is not None else None
        answer = await _finding_answer(
            db,
            hunt=hunt,
            ordinal=ordinal,
            finding=finding,
            rerun=rerun,
            is_synth_eval=hunt_is_synth_eval,
        )
    if answer.run is not None:
        return await _answer_press(
            request, hunt_id, ordinal, answer.run, answer.link, has_plan=hunt_has_plan
        )

    citations = finding.get("citations")
    if not isinstance(citations, list):
        citations = []
    # Stored report JSON isn't schema-enforced — a legacy or partially-written
    # report can carry a stray int/None in `citations`. Coerce to str (dropping
    # anything else) before `_ID_SHAPED.match`, which requires a str and would
    # otherwise TypeError on the first non-str entry — the same
    # don't-trust-stored-JSON posture as the ordinal/dict guards above.
    citations = [str(c) for c in citations if isinstance(c, (str, int))]
    subject = await _hunt_subject_for(
        request,
        settings=settings,
        elastic=elastic,
        hunt_id=hunt_id,
        finding_ordinal=ordinal,
        lead_id=lead_id,
    )
    # The row keeps the subject's fingerprint, so a later hunt that finds the
    # same subject reuses this run.
    subject = subject.model_copy(update={"subject_fingerprint": subject_fingerprint(finding)})
    anchor_id = await _promotion_anchor(
        settings=settings, elastic=elastic, citations=citations, subject=subject
    )
    # The grid reads above take seconds, and a second press on the finding can
    # start in that time: two tabs, an API client, a press after the client
    # timeout. The second check and the start run under the lock of the hunt
    # phase, so the second press reads the run of the first one. The entry
    # write below takes the same lock, so it runs after the lock is free.
    async with hunt_findings.start_lock(request.app.state):
        async with request.app.state.db_sessionmaker() as db:
            current = await db.get(Hunt, hunt_id)
            if current is None:
                raise HTTPException(status_code=404, detail={"reason": "not_found"})
            answer = await _finding_answer(
                db,
                hunt=current,
                ordinal=ordinal,
                finding=finding,
                rerun=rerun,
                is_synth_eval=hunt_is_synth_eval,
            )
        if answer.run is None:
            inv_id = await _start_on_anchor(
                request,
                anchor_id=anchor_id,
                started_by=started_by,
                title=str(finding.get("title") or "Hunt finding"),
                detail=str(finding.get("detail") or ""),
                hosts=[str(h) for h in (finding.get("hosts") or [])],
                kind="hunt",
                hunt_id=hunt_id,
                finding_ordinal=ordinal,
                focus_origin="hunt_finding",
                subject=subject,
                # Inherit the source hunt's synth-eval marker (migration 0032): a
                # finding a synth-eval hunt surfaced is planted evidence, and its
                # promoted investigation must stay marked as such forever.
                is_synth_eval=hunt_is_synth_eval,
            )
    if answer.run is not None:
        return await _answer_press(
            request, hunt_id, ordinal, answer.run, answer.link, has_plan=hunt_has_plan
        )
    # A finding the hunt planned for, past the cap, after a failed run or on
    # a re-run, now names the analyst's run on the hunt row.
    if hunt_has_plan:
        await hunt_findings.record_link(
            request.app.state,
            hunt_id,
            ordinal,
            hunt_svc.LINK_INVESTIGATING,
            investigation_id=inv_id,
            origin=hunt_svc.ORIGIN_MANUAL,
        )

    # The analyst read this finding and acted on it. That judgement is worth as
    # much as a catalog hit, so it joins the same observations table and counts
    # toward leads on the hosts the finding names.
    from soc_ai.hunting.sources import observe_hunt_finding  # noqa: PLC0415 - lazy

    try:
        async with request.app.state.db_sessionmaker() as db:
            await observe_hunt_finding(
                db, hunt_id=hunt_id, ordinal=ordinal, finding=finding, now=datetime.now(UTC)
            )
    except Exception:
        _LOGGER.exception("hunt finding observation failed for %s/%s", hunt_id, ordinal)
    return {"investigation_id": inv_id}


# ── E3.1: scheduled hunts (recurring hunts on an interval) ────────────────────
#
# A HuntSchedule row is one recurring hunt: an objective re-run every
# ``intervalMinutes`` by ``soc_ai.main._hunt_schedule_loop`` when the
# ``hunt_schedules_enabled`` master switch is on. Reads are analyst-readable;
# mutate is admin-gated (mirrors the runbook CRUD). Interval is MINUTES (not cron)
# and floored at the store's sane minimum — full cron is deliberately YAGNI.


class HuntScheduleIn(BaseModel):
    objective: str = Field(min_length=1, max_length=MAX_OBJECTIVE_CHARS)
    interval_minutes: int = Field(
        default=hs_svc.MIN_INTERVAL_MINUTES, ge=hs_svc.MIN_INTERVAL_MINUTES, le=43200
    )
    enabled: bool = True


class HuntSchedulePatch(BaseModel):
    """All fields optional — only the provided ones are updated."""

    objective: str | None = Field(default=None, min_length=1, max_length=MAX_OBJECTIVE_CHARS)
    interval_minutes: int | None = Field(default=None, ge=hs_svc.MIN_INTERVAL_MINUTES, le=43200)
    enabled: bool | None = None


class HuntScheduleOut(BaseModel):
    id: int
    objective: str
    intervalMinutes: int
    enabled: bool
    lastRunAt: str | None = None
    # The hunt the schedule last started, so "last ran" links to it. None
    # when no scheduled hunt with this objective is in the store.
    lastHuntId: str | None = None
    createdBy: str
    createdAt: str


def _schedule_out(row: HuntSchedule, last_hunt_id: str | None = None) -> HuntScheduleOut:
    return HuntScheduleOut(
        id=row.id,
        objective=row.objective,
        intervalMinutes=row.interval_minutes,
        enabled=row.enabled,
        lastRunAt=_iso_utc(row.last_run_at) if row.last_run_at is not None else None,
        lastHuntId=last_hunt_id if row.last_run_at is not None else None,
        createdBy=row.created_by,
        createdAt=_iso_utc(row.created_at),
    )


class HuntScheduleListOut(BaseModel):
    """Schedule rows plus the ``hunt_schedules_enabled`` global master switch, so
    the frontend can render an honest "paused globally" banner/pill without a
    second round trip to /config."""

    schedules: list[HuntScheduleOut]
    masterSwitchEnabled: bool


@router.get("/hunt-schedules", response_model=HuntScheduleListOut)
async def list_hunt_schedules(
    request: Request, settings: Settings = Depends(get_settings_dep)
) -> HuntScheduleListOut:
    """All recurring hunt schedules, most-recently-created first (analyst-readable),
    plus whether the ``hunt_schedules_enabled`` master switch is currently on."""
    async with request.app.state.db_sessionmaker() as db:
        rows = await hs_svc.list_all(db)
        last_runs = await hunt_svc.latest_scheduled_runs(db, [r.objective for r in rows])
    return HuntScheduleListOut(
        schedules=[_schedule_out(r, last_runs.get(r.objective)) for r in rows],
        masterSwitchEnabled=bool(getattr(settings, "hunt_schedules_enabled", False)),
    )


@router.post(
    "/hunt-schedules",
    response_model=HuntScheduleOut,
    dependencies=[Depends(require_admin_api)],
)
async def create_hunt_schedule(request: Request, body: HuntScheduleIn) -> HuntScheduleOut:
    """Create a recurring hunt schedule (admin)."""
    created_by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        row = await hs_svc.create(
            db,
            objective=body.objective,
            interval_minutes=body.interval_minutes,
            enabled=body.enabled,
            created_by=created_by,
        )
    return _schedule_out(row)


@router.put(
    "/hunt-schedules/{schedule_id}",
    response_model=HuntScheduleOut,
    dependencies=[Depends(require_admin_api)],
)
async def update_hunt_schedule(
    request: Request, schedule_id: StoreInt, body: HuntSchedulePatch
) -> HuntScheduleOut:
    """Update a schedule's fields (admin). 404 if it doesn't exist."""
    async with request.app.state.db_sessionmaker() as db:
        row = await hs_svc.update(
            db,
            schedule_id,
            objective=body.objective,
            interval_minutes=body.interval_minutes,
            enabled=body.enabled,
        )
    if row is None:
        raise HTTPException(
            status_code=404,
            detail={"reason": "not_found", "hint": "soc-ai has no hunt schedule with this id."},
        )
    return _schedule_out(row)


@router.delete(
    "/hunt-schedules/{schedule_id}",
    dependencies=[Depends(require_admin_api)],
)
async def delete_hunt_schedule(request: Request, schedule_id: StoreInt) -> dict[str, bool]:
    """Delete a schedule (admin). 404 if it doesn't exist."""
    async with request.app.state.db_sessionmaker() as db:
        ok = await hs_svc.delete(db, schedule_id)
    if not ok:
        raise HTTPException(
            status_code=404,
            detail={"reason": "not_found", "hint": "soc-ai has no hunt schedule with this id."},
        )
    return {"deleted": True}


# ── E3.2: hunt template library (curated, telemetry-filtered hunt starters) ───
#
# A HuntTemplate is a REUSABLE hunt objective the operator picks to seed a new
# hunt — the evolution of the Hunt Console's six static "canned pill" strings.
# ``GET /hunt-templates`` annotates each with ``available``/``missingDatasets``
# against the LIVE, TTL-cached grid inventory: a template needing telemetry the
# grid lacks renders FLAGGED ("missing telemetry: zeek.rdp"), NEVER hidden —
# honesty over hiding. Reads are analyst-readable; custom-template mutate is
# admin-gated (mirrors the runbook/schedule CRUD). Deleting a builtin is refused
# (409); custom templates delete freely.


class HuntTemplateIn(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    objective_template: str = Field(min_length=1, max_length=MAX_OBJECTIVE_CHARS)
    # The `event.dataset` names this hunt correlates over — a grid missing one
    # flags the template. An element may name alternatives separated by "|":
    # any one present satisfies it. Bounded so a custom template can't carry a
    # runaway list.
    required_datasets: list[str] = Field(default_factory=list, max_length=32)
    # The catalog analytics this starter runs BEFORE the investigation. The
    # start path renders them into the objective.
    analytics: list[str] = Field(default_factory=list, max_length=ht_svc.MAX_TEMPLATE_ANALYTICS)
    default_window_minutes: int = Field(default=1440, ge=1, le=43200)


class HuntTemplatePatch(BaseModel):
    """All fields optional — only the provided ones are updated."""

    name: str | None = Field(default=None, min_length=1, max_length=256)
    objective_template: str | None = Field(
        default=None, min_length=1, max_length=MAX_OBJECTIVE_CHARS
    )
    required_datasets: list[str] | None = Field(default=None, max_length=32)
    analytics: list[str] | None = Field(default=None, max_length=ht_svc.MAX_TEMPLATE_ANALYTICS)
    default_window_minutes: int | None = Field(default=None, ge=1, le=43200)


class HuntTemplateOut(BaseModel):
    id: int
    name: str
    objectiveTemplate: str
    requiredDatasets: list[str]
    # The analytic ids the starter runs first, in the order it runs them.
    analytics: list[str] = Field(default_factory=list)
    defaultWindowMinutes: int
    builtin: bool
    createdBy: str
    createdAt: str
    # Availability annotation vs the live grid inventory (E3.2's whole point):
    # ``available`` is False iff any requiredDataset is absent from the grid;
    # ``missingDatasets`` lists exactly which telemetry is absent. On an inventory
    # DISCOVERY failure both default to available/[] — we never HIDE (or falsely
    # flag) a template on an inventory error.
    available: bool = True
    missingDatasets: list[str] = []
    # Requirements the grid satisfies ONLY with imported documents: present and
    # queryable, and no sensor here is producing them. The template stays
    # available — hunting history is legitimate — but "available" alone reads
    # as "this grid is seeing it", and on the measured grid zeek.dns was 88%
    # backfill and system.security 98%. Each entry is the requirement as
    # written, so an alternatives element is labelled as a whole.
    backfillOnlyDatasets: list[str] = []
    # Was the availability axis actually EVALUATED? False when inventory
    # discovery failed, which is exactly when ``available`` fails open to True
    # for every template. Fail-open is right — an unreadable inventory must not
    # hide or falsely flag a hunt — but on its own it is indistinguishable from
    # "checked, and the telemetry is there", and the picker was drawing the
    # confident version: six highlighted chips on a grid whose datasets nobody
    # could read, and a hunt launched against telemetry the grid cannot see.
    # Unknown is not available. The client renders a third, neutral state off
    # this flag; the annotation stays absent rather than invented.
    availabilityKnown: bool = True
    # Environment-fit annotation — a SECOND, independent axis (hunt-fit).
    # ``available`` says the grid can SEE the telemetry; ``applicable`` says the
    # network HAS the machinery the hunt is about (a Windows host, a domain).
    # False iff a requirement in ht_svc.BUILTIN_ENV_REQUIREMENTS is met by NO
    # resolved dossier and by NO live Windows plane on the grid.
    # ``missingEnvironment`` carries the human phrases ("a domain-joined host").
    # A not-applicable template is DEMOTED in the picker, never hidden, and
    # stays fully runnable. Fail-open: custom templates, profile errors and a
    # never-built dossier table are all True.
    applicable: bool = True
    missingEnvironment: list[str] = []


def _environment_fit(
    row: HuntTemplate,
    profile: dossier_store.EnvironmentProfile | None,
    grid_env: frozenset[str] = frozenset(),
) -> tuple[bool, list[str]]:
    """``(applicable, missing-environment phrases)`` for one template.

    ``grid_env`` is the set of requirements the grid's live datasets satisfy
    on their own (:func:`ht_svc.environment_from_datasets`). A requirement in
    it is met whatever the dossier says: a domain controller that ships its
    Security log proves a Windows host and a domain even when no dossier has
    resolved an ``os_family`` or a ``domain_membership`` fact.

    FAIL-OPEN, all three rules mandatory:

    * a custom (non-builtin) template is always applicable — the operator knows
      their network better than the dossier table does;
    * ``profile is None`` (the query raised) → applicable: a broken profile
      must never demote a hunt;
    * ``built_hosts == 0`` → applicable: a table nothing ever built describes
      an UNKNOWN network, not an empty one.

    A requirement is met by EVEN ONE resolved host. An unknown requirement
    token (a future map entry this build doesn't understand) counts as met, in
    the same fail-open spirit.
    """
    if not row.builtin:
        return True, []
    requirements = ht_svc.BUILTIN_ENV_REQUIREMENTS.get(row.name, ())
    if not requirements:
        return True, []
    if profile is None or profile.built_hosts == 0:
        return True, []
    met = {
        ht_svc.ENV_WINDOWS: profile.windows_hosts > 0,
        ht_svc.ENV_DOMAIN: profile.domain_joined_hosts > 0,
    }
    missing = [
        ht_svc.ENV_REQUIREMENT_PHRASES.get(req, req)
        for req in requirements
        if req not in grid_env and not met.get(req, True)
    ]
    return not missing, missing


def _template_out(
    row: HuntTemplate,
    present: tuple[set[str], set[str]] | None,
    profile: dossier_store.EnvironmentProfile | None = None,
) -> HuntTemplateOut:
    """Serialize a template, annotating availability against ``present`` dataset names
    and environment fit against ``profile``.

    ``present is None`` means the inventory couldn't be discovered — the template
    is reported ``available=True, missingDatasets=[]`` (best-effort: an inventory
    error must never hide or falsely flag a template) and, crucially,
    ``availabilityKnown=False``, so the fail-open value is never mistaken for a
    measured one. ``profile is None`` fails open the same way on the environment
    axis (see :func:`_environment_fit`). The live dataset names in ``present``
    also feed the environment axis: a Windows plane on the grid reopens the
    Windows and domain hunts.
    """
    required = [str(d) for d in (row.required_datasets or [])]
    if present is None:
        missing: list[str] = []
        backfill_only: list[str] = []
    else:
        present_names, live_names = present
        # A requirement is met by ANY of its alternatives; what is reported
        # missing is the whole requirement, verbatim, so the operator sees
        # every plane that would have satisfied it.
        missing = [
            d for d in required if not any(alt in present_names for alt in ht_svc.alternatives(d))
        ]
        # Met, but by no live plane: every alternative that is present is an
        # import. Reported as the requirement, not the plane, for the same
        # reason ``missing`` is.
        backfill_only = [
            d
            for d in required
            if d not in missing and not any(alt in live_names for alt in ht_svc.alternatives(d))
        ]
    grid_env = ht_svc.environment_from_datasets(present[1]) if present is not None else frozenset()
    applicable, missing_environment = _environment_fit(row, profile, grid_env)
    return HuntTemplateOut(
        id=row.id,
        name=row.name,
        objectiveTemplate=row.objective_template or "",
        requiredDatasets=required,
        analytics=row.analytics,
        defaultWindowMinutes=row.default_window_minutes,
        builtin=row.builtin,
        createdBy=row.created_by,
        createdAt=_iso_utc(row.created_at),
        available=not missing,
        missingDatasets=missing,
        backfillOnlyDatasets=backfill_only,
        availabilityKnown=present is not None,
        applicable=applicable,
        missingEnvironment=missing_environment,
    )


# How long a failed inventory read answers for itself on the template route.
# Short: the picker polls every 60 s, so a recovered grid shows within a poll.
_INVENTORY_FAILURE_TTL_S = 60.0


async def _present_dataset_names(request: Request) -> tuple[set[str], set[str]] | None:
    """``(present, live)`` dataset-name sets, or ``None`` on failure.

    ``present`` is every dataset on the grid, backfill included — the
    availability question. ``live`` is the subset a sensor here is still
    producing — the disclosure question. Both come from the one inventory read.

    Reuses the TTL-cached :func:`discover_datasets` (300s) — annotating the whole
    template list is ONE inventory read, not one per template. Best-effort: any
    discovery failure returns ``None`` so the caller reports every template
    available rather than hiding them on an inventory error.

    Bounded by ``webui_grid_timeout_s``: on a cache miss this is a live grid read
    on a console route, and against a grid that accepts but never answers the ES
    client's retry budget would hold the Hunt Console for ~90 s. The timeout lands
    in the same fail-open branch as any other discovery failure.

    A failed read is remembered for ``_INVENTORY_FAILURE_TTL_S``. The inventory
    cache in :mod:`soc_ai.so_client.inventory` stores successes only, so on a
    grid that stalls every poll of the picker waited out the full timeout again
    (10 to 12 s per call, measured). Inside the window the route answers at
    once with ``None``, which the caller reports as ``availabilityKnown=False``:
    unknown, never "available" and never "missing". The memory lives on
    ``app.state`` so each app instance starts clean.
    """
    state = request.app.state
    failed_until: float | None = getattr(state, "hunt_template_inventory_failed_until", None)
    if failed_until is not None and monotonic() < failed_until:
        return None
    try:
        elastic = state.elastic
        settings = state.settings
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            inv = await discover_datasets(elastic, settings)
    except Exception:
        _LOGGER.warning("hunt-template availability: inventory discovery failed", exc_info=True)
        state.hunt_template_inventory_failed_until = monotonic() + _INVENTORY_FAILURE_TTL_S
        return None
    state.hunt_template_inventory_failed_until = None
    return set(inv.dataset_names()), set(inv.live_dataset_names())


async def _environment_profile(request: Request) -> dossier_store.EnvironmentProfile | None:
    """The network's resolved-dossier environment counts, or ``None`` on failure.

    One small two-query read per request, under the resolver's own gates
    (``dossier_min_confidence`` / ``dossier_staleness_hours``, read hot).
    Best-effort like :func:`_present_dataset_names`: any failure returns
    ``None`` and the caller reports every template applicable — a broken
    profile must never demote a hunt.
    """
    try:
        settings = request.app.state.settings
        async with request.app.state.db_sessionmaker() as db:
            return await dossier_store.environment_profile(
                db,
                min_confidence=float(
                    getattr(
                        settings, "dossier_min_confidence", dossier_store.DEFAULT_MIN_CONFIDENCE
                    )
                ),
                staleness_hours=int(
                    getattr(
                        settings, "dossier_staleness_hours", dossier_store.DEFAULT_STALENESS_HOURS
                    )
                ),
            )
    except Exception:
        _LOGGER.warning("hunt-template environment fit: profile query failed", exc_info=True)
        return None


@router.get("/hunt-templates", response_model=list[HuntTemplateOut])
async def list_hunt_templates(request: Request) -> list[HuntTemplateOut]:
    """All hunt templates, builtins first, ANNOTATED on two independent axes.

    * ``available``/``missingDatasets`` — can the GRID see the telemetry? Flagged
      against the live (TTL-cached) inventory, read ONCE for the whole list.
      ``availabilityKnown=False`` when that read failed: the values below it are
      fail-open defaults, not measurements, and the picker must say so instead of
      presenting an unchecked template as one that matches live telemetry.
    * ``applicable``/``missingEnvironment`` — does the NETWORK have the machinery
      the hunt targets (a Windows host, a domain)? Computed per request from the
      resolved dossier store, so it re-evaluates automatically after every
      dossier sweep — the moment the first domain join appears, the hunt
      reopens, with no cache to wait out.

    Neither axis ever hides a template: missing telemetry is flagged, a
    non-applicable hunt is demoted — and both stay fully runnable. An
    attacker's first domain join must not be invisible because the catalogue
    decided this network "doesn't do domains".
    """
    present = await _present_dataset_names(request)
    profile = await _environment_profile(request)
    async with request.app.state.db_sessionmaker() as db:
        rows = await ht_svc.list_all(db)
    return [_template_out(r, present, profile) for r in rows]


@router.post(
    "/hunt-templates",
    response_model=HuntTemplateOut,
    dependencies=[Depends(require_admin_api)],
)
async def create_hunt_template(request: Request, body: HuntTemplateIn) -> HuntTemplateOut:
    """Save a custom hunt template (admin; always ``builtin=False``)."""
    created_by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        row = await ht_svc.create(
            db,
            name=body.name,
            objective_template=body.objective_template,
            required_datasets=body.required_datasets,
            analytics=body.analytics,
            default_window_minutes=body.default_window_minutes,
            builtin=False,
            created_by=created_by,
        )
    # Annotate the freshly-created row too (cheap — the inventory is TTL-cached,
    # the profile two small queries; a custom row is always applicable anyway).
    present = await _present_dataset_names(request)
    profile = await _environment_profile(request)
    return _template_out(row, present, profile)


@router.put(
    "/hunt-templates/{template_id}",
    response_model=HuntTemplateOut,
    dependencies=[Depends(require_admin_api)],
)
async def update_hunt_template(
    request: Request, template_id: StoreInt, body: HuntTemplatePatch
) -> HuntTemplateOut:
    """Update a template's fields (admin). 404 if it doesn't exist; 409 on a builtin.

    A builtin's content is code-owned (re-seeded every startup), so editing one
    through the API would silently revert on the next restart — refuse it instead.
    """
    async with request.app.state.db_sessionmaker() as db:
        existing = await ht_svc.get(db, template_id)
        if existing is None:
            raise HTTPException(
                status_code=404,
                detail={"reason": "not_found", "hint": "soc-ai has no hunt template with this id."},
            )
        if existing.builtin:
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "builtin_immutable",
                    "hint": "soc-ai ships the built-in templates. Save a custom template.",
                },
            )
        row = await ht_svc.update(
            db,
            template_id,
            name=body.name,
            objective_template=body.objective_template,
            required_datasets=body.required_datasets,
            analytics=body.analytics,
            default_window_minutes=body.default_window_minutes,
        )
    present = await _present_dataset_names(request)
    profile = await _environment_profile(request)
    assert row is not None  # existed above + same session; narrow for mypy
    return _template_out(row, present, profile)


@router.delete(
    "/hunt-templates/{template_id}",
    dependencies=[Depends(require_admin_api)],
)
async def delete_hunt_template(request: Request, template_id: StoreInt) -> dict[str, bool]:
    """Delete a CUSTOM template (admin). 404 if none; 409 refusing a builtin.

    Builtin templates are code-owned (re-seeded on every startup) — deleting one
    would just resurrect it next restart, so refuse it (the picker flags an
    unavailable builtin rather than removing it anyway). Only custom
    (``builtin=False``) templates delete.
    """
    async with request.app.state.db_sessionmaker() as db:
        existing = await ht_svc.get(db, template_id)
        if existing is None:
            raise HTTPException(
                status_code=404,
                detail={"reason": "not_found", "hint": "soc-ai has no hunt template with this id."},
            )
        if existing.builtin:
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "builtin_undeletable",
                    "hint": "soc-ai ships the built-in templates. You cannot delete them.",
                },
            )
        await ht_svc.delete(db, template_id)
    return {"deleted": True}


# ---------------------------------------------------------------------------
# Leads — several observations that together are worth looking at
# ---------------------------------------------------------------------------


class LeadObservationOut(BaseModel):
    kind: str
    # The analyst's words for `kind`. The chip prints this one.
    kind_label: str = ""
    summary: str | None
    occurrences: int
    born_at: str | None
    first_seen_at: str | None
    # The newest document timestamp the observation cites. ``born_at`` is the
    # time soc-ai wrote the row. The page shows this one when present, and the
    # live weight decays from it. None when the writer had no document time.
    observed_at: str | None = None
    # Which adapter wrote it, and whether its analytic is live.
    source: str = "profile"
    shadow: bool = False
    # The event window of the observation: ``first_seen`` and ``last_seen`` of
    # its evidence, and the query that can state one. The list states the span
    # of the events in the sentence of the page, so it sends the times that
    # the page sends (panel 1.6.2, L4). The page sends the whole evidence.
    evidence: dict[str, Any] | None = None
    rerun_query: str | None = None


class LeadHuntOut(BaseModel):
    """One hunt on a lead, as the lead page names it.

    The page labelled a hunt by its id and gave none of its answer, so the
    analyst opened the hunt and read a long narrative to decide. ``answer`` is
    the first sentence of the narrative. ``not_checked`` holds the visibility
    gaps the hunt recorded, one sentence each. ``steps`` counts the steps the
    hunt page lists.
    """

    id: str
    status: str
    outcome: str = ""
    outcome_label: str = ""
    threat_findings: int = 0
    steps: int = 0
    elapsed_sec: int = 0
    started_at: str | None = None
    started_by: str = ""
    answer: str = ""
    not_checked: list[str] = []
    # Why the hunt stopped or could not run, in one sentence. Empty on any
    # other hunt. ``status`` and ``steps`` state how it stopped.
    cause: str = ""


class LeadOut(BaseModel):
    id: int
    status: str
    formed_at: str | None
    updated_at: str | None
    entities: list[list[str]]
    # The host name of each machine entity that the Hosts data names, keyed
    # by the stored value. The row names the host with its address after it,
    # as the lead page does (review 2 E3).
    machine_names: dict[str, str] = {}
    kinds: list[str]
    # The same kinds in the analyst's words, in the same order. `kinds` stays
    # the identifier list the app filters on.
    kind_labels: list[str] = []
    weight_at_formation: float
    scope_count: int
    hunt_id: str | None
    # Shadow leads are recorded and never surfaced as actions. The strip shows
    # them with the flag because the whole point of the shadow week is to READ
    # them; hiding them would make the week unreadable.
    shadow: bool
    dismissed_reason: str | None = None
    investigation_id: str | None = None
    # Whether the investigation the lead names is still in the table. The
    # column carries no foreign key, so a deleted investigation leaves the id
    # behind and Open investigation led to a page that says the thing is not
    # there. False when the lead names none.
    investigation_exists: bool = False
    # The attached hunt, so a lead can read Hunted once its hunt finished.
    hunt_status: str | None = None
    hunt_outcome_label: str | None = None
    # The code behind that label: threats, clean, no_answer or failed.
    # no_answer is a complete hunt that gave no answer
    # (soc_ai.hunting.outcome). An older server sent gap for a hunt whose
    # every finding is a visibility gap. A hunt that
    # investigated its findings sends the verdict outcome in their place:
    # investigating, threats_confirmed, no_threat_confirmed or not_confirmed.
    # The pill compares it with the hunts on record, and a label is words to
    # print.
    hunt_outcome: str | None = None
    # How many alerts of the lead have a true positive verdict. A hunt that
    # found no threat gives no green pill above 0 (E-18).
    true_positive_alerts: int = 0
    # The result of the attached hunt, as the lead page states it: the first
    # sentence of the narrative, and one sentence for each visibility gap.
    # Both are empty until the hunt is complete. Eight production leads
    # waited, and the row of the one real item read the same as the rest.
    hunt_answer: str = ""
    hunt_not_checked: list[str] = []
    # Why the finished hunt did not settle the lead, and the sentence to
    # print. The list reads the hold that the settle rule recorded.
    hold_reason: str | None = None
    hold_sentence: str | None = None
    # A closed lead only. How many observations joined it after the close, and
    # when the newest did. A true-positive alert of a rule the lead held joins
    # the closed lead for 207 hours and starts no hunt.
    repeats_after_close: int = 0
    last_repeat_at: str | None = None
    dismissed_at: str | None = None
    # True if one kind formed the lead by itself, by repeating until its weight
    # reached 1.0. The shadow week shows whether this flag is noise.
    single_signal: bool = False
    # How many open leads share an analytic, an external network or a
    # technique with this one. The row shows a chip that links to the lead
    # page, where the leads are named.
    related_count: int = 0
    # True when the auto-hunt loop will start this lead's hunt. The New pill
    # reads "New . hunt queued" from it, so the analyst can tell a lead nobody
    # has touched from a lead soc-ai is about to hunt.
    hunt_queued: bool = False
    # The campaign that holds every observation of the lead
    # (soc_ai.store.leads.campaign_lead_clause), or null. Such a lead waits on
    # its campaign: it is no Needs you item, and it is never hunt queued.
    campaign: CampaignLinkOut | None = None
    # Every hunt on record for this lead, and how many of them found a threat.
    # The pill read the newest hunt alone, so a lead whose earlier hunts found
    # a threat read "No threat observed" in green.
    hunt_count: int = 0
    hunt_threat_count: int = 0
    # True when the lead formed from backtest replays only. A replay is a
    # measurement on an alert an analyst already closed, not live evidence,
    # so the strip and the lead page mark the lead.
    formed_from_backtest: bool = False
    # True when soc-ai closed the lead because every subject finding of its
    # hunt has a verdict. The pill read "Promoted", the word of an analyst's
    # act (R3-D5).
    closed_by_hunt_verdicts: bool = False
    # The newest hunt of the lead (Hunt.lead_id, or the hunt the lead names),
    # with its outcome. A reopen clears ``hunt_id``, and the row read "Hunt
    # result: not hunted" and "New" over a lead that a hunt closed 49 days
    # before (study 2026-11-22, D7). Null for a lead with no hunt on record.
    newest_hunt: LeadHuntOut | None = None
    # True when the lead is open after a close and no hunt is attached since
    # the reopen. soc-ai reopens a closed lead when a new observation type
    # joins it. The pill reads "Reopened" from it.
    reopened: bool = False
    # True when an analyst dismissed or reopened the lead before
    # (leads_store.analyst_dismissed). The settle rule closes no such lead
    # after a hunt: the lead waits on the analyst. The Hunt again confirm read
    # "soc-ai closes the lead when the new hunt finds no threat" over such a
    # lead (walk of the range 2026-11-23, F3).
    analyst_decides: bool = False
    # The investigation of a finding of a hunt on this open lead that reached
    # a verdict the analyst has not answered: the lead page asks "Close the
    # lead on this investigation?". The list row asks the same question, so
    # the list, the lead page and the hunt page offer one decision (review
    # 2026-12-05, hunt-f2). Null when no verdict waits. The list route fills
    # it. The detail route sends the findings and the decisions instead.
    verdict_to_decide: LeadPromotedFindingOut | None = None
    observations: list[LeadObservationOut]
    # The archive state (migration 0080). Null for a lead that is not
    # archived. The chat and the bulk verb ``restore`` put a lead back. The
    # leads of the console have no Archived view yet.
    archived: ArchiveStateOut | None = None


class LeadRelatedOut(BaseModel):
    """One open lead that shares something with the lead on the page.

    ``reason`` is the analyst's sentence for the share. It names the thing:
    the analytic, the network or the technique.

    The fields after ``status`` are the ones :class:`LeadOut` carries, for
    the same reason: a lead whose hunt finished keeps the stored status
    ``hunting``, so a row that reads the status alone says In progress for
    ever. The panel, the strip and the page of the lead must read the same
    state for the same lead, so the row holds each fact that the pill reads.
    """

    lead_id: int
    entities: list[list[str]]
    # The host name of each machine entity, keyed by the stored value, as
    # :class:`LeadOut` holds it. The panel named the address alone.
    machine_names: dict[str, str] = {}
    reason: str
    formed_at: str | None = None
    status: str
    hunt_status: str | None = None
    hunt_outcome_label: str | None = None
    hunt_outcome: str | None = None
    hunt_answer: str = ""
    hunt_threat_count: int = 0
    true_positive_alerts: int = 0
    hunt_queued: bool = False
    reopened: bool = False
    campaign: CampaignLinkOut | None = None


class LeadObservationDetailOut(LeadObservationOut):
    """One observation on the lead detail page.

    The detail page shows the analytic, the live weight and the evidence ids.
    The strip shows none of these.
    """

    id: int
    spec_id: str
    weight_now: float
    birth_weight: float
    # Whether ``spec_id`` is an analytic the catalog lists. An alert verdict
    # and a promoted hunt finding are recorded under a spec id that names the
    # adapter, so the timeline row links to no analytic. Six of thirteen leads
    # on the range linked to a drawer that could not be read.
    analytic_exists: bool = False
    # The title of that analytic. The row printed the id, which is a name of
    # the catalog. Null when the catalog lists no analytic with the id.
    analytic_title: str | None = None
    # Migration 0057. The statistic that departed, its value and the value of
    # the baseline it departed from. None on a row that predates them.
    statistic: str | None = None
    statistic_value: float | None = None
    baseline_value: float | None = None
    # Up to 10 document ids the observation cites, and the OQL query that
    # shows the departure again. The page offers the query to the console.
    document_ids: list[str] = []
    # When an analyst retired the analytic that wrote the row. The row kept
    # its shadow chip after a reject, and nothing said the analytic was gone.
    analytic_retired_at: str | None = None
    # Migration 0062. Somebody marked the observation benign: the reason, the
    # note, the hand and the time. A benign observation counts toward no lead,
    # so its ``weight_now`` is 0 and the lead's weight leaves it out.
    dismissed_reason: str | None = None
    dismissed_note: str | None = None
    dismissed_by: str | None = None
    dismissed_at: str | None = None


class LeadKindWeightOut(BaseModel):
    """The live weight of one type on a lead, against the cap one type can reach.

    ``kind`` is the identifier the app filters on. ``kind_label`` is the
    analyst's word for it. The page reads "new served port 1.70 of 1.70,
    saturated" from this row, where it read a bare 25 before.
    """

    kind: str
    kind_label: str = ""
    weight: float
    cap: float
    saturated: bool


class LeadDecisionOut(BaseModel):
    """One decision on a lead, in the order it was taken.

    ``action`` is one of ``dismissed``, ``reopened``, ``promoted``,
    ``closed_by_hunt``, ``held`` and ``formed_from_backtest``. A held entry
    names why the settle rule left a clean hunt to the analyst in ``reason``.
    A ``formed_from_backtest`` entry says the lead formed from backtest
    replays only, and its ``note`` is the sentence the page shows.
    """

    action: str
    at: str | None = None
    by: str | None = None
    reason: str | None = None
    note: str | None = None
    hunt_id: str | None = None
    investigation_id: str | None = None
    # True on both entries of an undone pair: the dismissal of a bulk press
    # and the reopen of its Undo. No reader of the state, the wait time or
    # the reason counts them (owner decision 2026-12-19).
    undone: bool = False


def _decision_at(value: Any) -> str | None:
    """A stored decision time as the ISO the page parses as UTC."""
    if not isinstance(value, str) or not value:
        return None
    return value if value.endswith("Z") or "+" in value[10:] else value + "Z"


def _decisions_out(lead: Any) -> list[LeadDecisionOut]:
    """The whole history of the lead, with each entry of an undone pair marked."""
    from soc_ai.store.leads import history_of, undone_pairs  # noqa: PLC0415 - lazy

    history = history_of(lead)
    pairs = undone_pairs(history)
    out: list[LeadDecisionOut] = []
    for at, d in enumerate(history):
        out.append(
            LeadDecisionOut(
                action=str(d.get("action") or ""),
                at=_decision_at(d.get("at")),
                by=(str(d["by"]) if d.get("by") else None),
                reason=(str(d["reason"]) if d.get("reason") else None),
                note=(str(d["note"]) if d.get("note") else None),
                hunt_id=(str(d["hunt_id"]) if d.get("hunt_id") else None),
                investigation_id=(
                    str(d["investigation_id"]) if d.get("investigation_id") else None
                ),
                undone=at in pairs,
            )
        )
    return out


class LeadPromotedFindingOut(BaseModel):
    """One finding of a hunt on this lead that an analyst promoted.

    The investigation of the finding reached a verdict, and the lead page said
    nothing about it. The lead stayed in Needs you with Promote live, so a
    second analyst could start a second investigation of the same evidence.
    """

    investigation_id: str
    hunt_id: str
    # The index of the finding in the hunt report. The page names it F1, F2.
    finding_ordinal: int
    finding_title: str = ""
    promoted_by: str = ""
    promoted_at: str | None = None
    # The investigation: running, complete, error, cancelled or interrupted.
    status: str
    verdict: str | None = None
    confidence: float | None = None
    # The other subject findings of the same hunt that read this
    # investigation, by 0-based ordinal. The hunt reuses one run for two
    # findings on one subject, and the lead page counted one finding where
    # the stepper counted two (dogfood 2026-10-19, R3-D4).
    shared_with: list[int] = []


LeadOut.model_rebuild()


class LeadCampaignOut(BaseModel):
    """The campaign that a lead is part of, as the top of the lead page states it.

    ``decision`` is ``closed``, ``authorized``, ``case`` or null, with the time
    and the hand of the decision. ``closed_with_campaign`` is true for a lead
    that soc-ai closed with the close or the authorization of its campaign.
    ``closed_at`` is the time of that close, null for any other lead.
    """

    id: int
    title: str
    decision: str | None = None
    decided_at: str | None = None
    decided_by: str | None = None
    closed_with_campaign: bool = False
    closed_at: str | None = None
    # W4: the decision that closed the lead (``closed`` or ``authorized``),
    # its analyst, and the newest reopen of the campaign after the close.
    closed_by_decision: str | None = None
    closed_by: str | None = None
    reopened_at: str | None = None


class LeadAuthorizedOut(BaseModel):
    """The observations of a lead whose investigation matched one authorization."""

    label: str
    observations: int


class LeadAnswerOut(BaseModel):
    """What one other hunt found for this lead when it read it (migration 0074).

    ``outcome`` is ``new_activity``: a threat finding names a machine of the
    lead, or ``no_new_event``. ``finding_title`` names the finding behind
    ``new_activity``. ``hunt_at`` is the time that the hunt started.
    """

    hunt_id: str
    hunt_at: str | None = None
    starter: str
    outcome: str
    finding_ordinal: int | None = None
    finding_title: str | None = None


class LeadDetailOut(LeadOut):
    """One lead with its timeline, its live weight and its decisions."""

    weight_now: float
    # The live weight per type, each against the cap one type can reach.
    # The sum of these IS ``weight_now``.
    weight_by_kind: list[LeadKindWeightOut] = []
    single_signal: bool = False
    dismissed_reason: str | None = None
    dismissed_note: str | None = None
    dismissed_by: str | None = None
    dismissed_at: str | None = None
    investigation_id: str | None = None
    dismiss_reasons: list[str]
    # Every decision on the lead, oldest first: dismissals, reopens, the
    # promotion, the close by a clean hunt, and a hold.
    decisions: list[LeadDecisionOut] = []
    # Why a finished hunt did not close the lead, when the settle rule held
    # it: ``partial_read``, ``earlier_threat``, ``lead_link`` or ``no_verdict``.
    # ``hold_sentence`` is the line the page prints.
    hold_reason: str | None = None
    hold_sentence: str | None = None
    # The open leads this one shares an analytic, an external network or a
    # technique with, newest first. Computed on read.
    related: list[LeadRelatedOut] = []
    # Every hunt on this lead, newest first, each with its answer.
    hunts: list[LeadHuntOut] = []
    # The findings of those hunts that an analyst promoted, newest first, each
    # with the verdict its investigation reached.
    promoted_findings: list[LeadPromotedFindingOut] = []
    observations: list[LeadObservationDetailOut]  # type: ignore[assignment]
    # LH4: the campaign that the lead is part of, with its decision, and the
    # observations whose investigation matched an authorization.
    campaign_context: LeadCampaignOut | None = None
    authorized: list[LeadAuthorizedOut] = []
    # LH3: what the other hunts that read this lead found, newest first.
    answers: list[LeadAnswerOut] = []
    # The other objects of the activity of this lead (soc_ai.webui.related).
    # ``related`` holds the related leads, so this field has its own name.
    # GET /hunts/leads/{id} fills it. Null when the read failed.
    related_activity: related_svc.RelatedOut | None = None


class LeadDismissIn(BaseModel):
    reason: str
    note: str | None = None


def _iso(dt: Any) -> str | None:
    return dt.isoformat() + "Z" if isinstance(dt, datetime) else None


# Every value GET /leads takes for ``status``: the stored values, ``all`` and
# the five aliases. Anything else used to fall through to a WHERE on a
# status no row holds and answer [], which reads as "no leads".
#
# ``fleet_condition`` is a stored value. The list refused it, so the console
# had no tab for 47 of 70 leads on production (review 2026-11-12, F1).
_LEAD_STATUS_FILTERS = (
    "open",
    "hunting",
    "dismissed",
    "promoted",
    "fleet_condition",
    "all",
    "new",
    "closed",
    "needs_decision",
    "in_progress",
    "open_or_hunting",
)


def _check_lead_status(status: str) -> None:
    if status not in _LEAD_STATUS_FILTERS:
        raise api_error(
            422,
            "bad_filter",
            f"status accepts one of these values: {', '.join(_LEAD_STATUS_FILTERS)}.",
        )


def _check_lead_entity(entity: str | None) -> str | None:
    """The entity filter, stripped. None when the caller sent none.

    A blank value is refused. It used to be possible for a page with no key
    yet to send one, and a blank filter that matched every lead would list
    the whole estate on one host page.
    """
    if entity is None:
        return None
    entity = entity.strip()
    if not entity:
        raise api_error(
            422,
            "entity_required",
            "Name the entity in the 'entity' parameter, or leave the parameter out.",
        )
    return entity


# The statuses whose rule reads the hunt of the lead. The caller LEFT JOINs it.
_HUNT_JOINED_STATUSES = frozenset({"needs_decision", "in_progress"})


def _lead_status_clause(status: str, *, auto_hunt: bool) -> Any:
    """The status rule of GET /leads as one SQL condition. None for ``all``.

    A status of ``_HUNT_JOINED_STATUSES`` reads the hunt of the lead: the
    caller LEFT JOINs the hunt on ``Lead.hunt_id``.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Lead  # noqa: PLC0415 - lazy

    if status == "closed":
        return Lead.status.in_(("dismissed", "promoted"))
    if status == "new":
        return Lead.status == "open"
    if status == "open_or_hunting":
        return Lead.status.in_(("open", "hunting"))
    if status == "needs_decision":
        return leads_store.needs_decision_clause(auto_hunt=auto_hunt)
    if status == "in_progress":
        return leads_store.in_progress_clause()
    if status != "all":
        return Lead.status == status
    return None


def _where_lead_status(stmt: Any, status: str, *, auto_hunt: bool) -> Any:
    """The status rule of GET /leads, on any select over the lead table.

    The list and the count both read it, so the heading count and the rows
    under it come from one rule.
    """
    from soc_ai.store.models import Lead  # noqa: PLC0415 - lazy

    if status in _HUNT_JOINED_STATUSES:
        stmt = stmt.outerjoin(Hunt, Hunt.id == Lead.hunt_id)
    clause = _lead_status_clause(status, auto_hunt=auto_hunt)
    return stmt if clause is None else stmt.where(clause)


def _where_lead_window(stmt: Any, since: datetime | None, until: datetime | None) -> Any:
    """The window rule of GET /leads, on any select over the lead table.

    A lead is in the window when its newest observation is in it: the newest
    sighting of any observation that the lead holds. A lead that holds no
    observation row reads its formation time. The Hunts page sends its time
    filter for the tabs that hold history (lab round 2026-11-22, WI1). With
    no bound the rule adds nothing.

    A dismissed lead is also in the window when its dismissal time is in it.
    An analyst dismissed a lead with old observations, and the Closed tab
    then did not show it (review 2026-12-05, finding hunt-3). A promoted lead
    states its close time in its history only, so it keeps the rule of the
    newest observation.
    """
    from soc_ai.store.models import EntityObservation, Lead  # noqa: PLC0415 - lazy

    if since is None and until is None:
        return stmt
    newest = func.coalesce(
        select(func.max(EntityObservation.born_at))
        .where(EntityObservation.lead_id == Lead.id)
        .correlate(Lead)
        .scalar_subquery(),
        Lead.formed_at,
    )
    by_newest = []
    by_close = [Lead.status == "dismissed", Lead.dismissed_at.is_not(None)]
    if since is not None:
        by_newest.append(newest >= since)
        by_close.append(Lead.dismissed_at >= since)
    if until is not None:
        by_newest.append(newest <= until)
        by_close.append(Lead.dismissed_at <= until)
    return stmt.where(or_(and_(*by_newest), and_(*by_close)))


def _where_lead_archived(stmt: Any, archived: ArchivedMode) -> Any:
    """The archive rule of GET /leads, on any select over the lead table.

    ``exclude`` (the default) keeps the live leads, ``only`` keeps the
    archived leads (the Archived view) and ``include`` keeps both. The list,
    the counts and the entity scan read this one rule, so a heading count and
    the rows under it agree.
    """
    from soc_ai.store.models import Lead  # noqa: PLC0415 - lazy

    cond = archived_cond(Lead, archived)
    return stmt if cond is None else stmt.where(cond)


# The window check moved to soc_ai.api.bounds.check_window, so every route
# with since and until reads one rule. The name stays for the lead routes.
_check_lead_window = check_window


def _lead_names(entities: Any, key: str, host_keys: set[str]) -> bool:
    """Whether a lead's entities name this entity.

    The key as asked matches any entity type. Every key of the entity's
    machine joins a host entity only, in any case: a user account named like
    a host is a different thing. The observations route reads the same rule.
    """
    for entry in entities or []:
        if isinstance(entry, list | tuple) and len(entry) >= 2:
            kind, value = str(entry[0] or ""), str(entry[1] or "")
        elif isinstance(entry, dict):
            kind, value = str(entry.get("kind") or ""), str(entry.get("key") or "")
        else:
            continue
        if value == key or (kind == "host" and value.casefold() in host_keys):
            return True
    return False


async def _lead_ids_naming(
    db: Any,
    entity: str,
    status: str,
    *,
    auto_hunt: bool,
    since: datetime | None = None,
    until: datetime | None = None,
    archived: ArchivedMode = "exclude",
) -> list[int]:
    """The ids of every lead under ``status`` that names ``entity``, newest first.

    Scanned rather than queried: ``entities_json`` is a JSON array. The scan
    reads two columns of every lead under the status, with no row limit. A
    limit here is the defect this filter fixes: the host page kept the leads
    of the newest 50 overall, and an older lead on the host never showed.
    """
    from soc_ai.store import host_machines  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Lead  # noqa: PLC0415 - lazy

    keys = await host_machines.entity_expansion(db, entity)
    host_keys = {k.casefold() for k in keys} | {entity.casefold()}
    stmt = _where_lead_status(
        select(Lead.id, Lead.entities_json).order_by(Lead.formed_at.desc(), Lead.id.desc()),
        status,
        auto_hunt=auto_hunt,
    )
    stmt = _where_lead_archived(_where_lead_window(stmt, since, until), archived)
    rows = (await db.execute(stmt)).all()
    return [int(lead_id) for lead_id, entities in rows if _lead_names(entities, entity, host_keys)]


class LeadCountOut(BaseModel):
    """How many leads GET /leads would list with no row limit.

    ``in_campaign`` counts the open and hunting leads among them that an
    active campaign holds. Such a lead waits on its campaign: the Needs
    decision tab and the In progress tab leave it out.

    ``since`` and ``until`` echo the window of the count: the newest
    observation of each lead is in it. Both are null for a count at any age.
    """

    status: str
    entity: str | None = None
    total: int
    in_campaign: int = 0
    since: str | None = None
    until: str | None = None


@router.get("/leads/count", response_model=LeadCountOut)
async def count_leads(
    request: Request,
    status: str = "open",
    entity: str | None = None,
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    archived: ArchivedMode = "exclude",
) -> LeadCountOut:
    """The true total for one ``status`` and ``entity`` filter of GET /leads.

    The list stops at its ``limit``. A heading that counted the rows it held
    could never say more than 50. This route counts the whole match set.
    ``since`` and ``until`` keep the leads whose newest observation is in the
    window, by the rule of GET /leads.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Lead  # noqa: PLC0415 - lazy

    _check_lead_status(status)
    key = _check_lead_entity(entity)
    start, end = _check_lead_window(since, until)
    auto_hunt = _auto_hunt(request)
    async with request.app.state.db_sessionmaker() as db:
        if key is not None:
            ids = await _lead_ids_naming(
                db, key, status, auto_hunt=auto_hunt, since=start, until=end, archived=archived
            )
            total = len(ids)
            in_campaign = int(
                await db.scalar(
                    select(func.count(Lead.id)).where(
                        Lead.id.in_(ids), leads_store.waits_on_campaign_clause()
                    )
                )
                or 0
            )
        else:
            stmt = _where_lead_archived(
                _where_lead_window(
                    _where_lead_status(select(func.count(Lead.id)), status, auto_hunt=auto_hunt),
                    start,
                    end,
                ),
                archived,
            )
            total = int((await db.scalar(stmt)) or 0)
            in_campaign = int(
                await db.scalar(stmt.where(leads_store.waits_on_campaign_clause())) or 0
            )
    return LeadCountOut(
        status=status,
        entity=key,
        total=total,
        in_campaign=in_campaign,
        since=_iso(start),
        until=_iso(end),
    )


class LeadCountsOut(BaseModel):
    """The answer of GET /leads/count for each status, from one read.

    ``counts`` holds one entry for each status that GET /leads takes. Each
    entry is the answer of GET /leads/count for that status, with the same
    ``entity``, ``since`` and ``until``.
    """

    entity: str | None = None
    since: str | None = None
    until: str | None = None
    counts: dict[str, LeadCountOut]


@router.get("/leads/counts", response_model=LeadCountsOut)
async def count_leads_by_status(
    request: Request,
    entity: str | None = None,
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    archived: ArchivedMode = "exclude",
) -> LeadCountsOut:
    """GET /leads/count for every status, with one entity expansion and one scan.

    The lead tabs and the host page sent one count for each tab, and each
    count expanded the entity to every key of its machine again. Six of the
    twelve entity reads of a host page were these counts.
    """
    from soc_ai.store import host_machines  # noqa: PLC0415 - lazy
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Lead  # noqa: PLC0415 - lazy

    key = _check_lead_entity(entity)
    start, end = _check_lead_window(since, until)
    auto_hunt = _auto_hunt(request)
    statuses = _LEAD_STATUS_FILTERS
    rules = [_lead_status_clause(status, auto_hunt=auto_hunt) for status in statuses]
    waits = leads_store.waits_on_campaign_clause()
    in_status = [case((rule, 1), else_=0) if rule is not None else literal(1) for rule in rules]
    in_campaign = [
        case((and_(rule, waits) if rule is not None else waits, 1), else_=0) for rule in rules
    ]
    totals = [0] * len(statuses)
    campaigns = [0] * len(statuses)
    async with request.app.state.db_sessionmaker() as db:
        if key is None:
            stmt = select(
                *(func.coalesce(func.sum(flag), 0) for flag in (*in_status, *in_campaign))
            ).select_from(Lead)
            stmt = _where_lead_window(stmt.outerjoin(Hunt, Hunt.id == Lead.hunt_id), start, end)
            stmt = _where_lead_archived(stmt, archived)
            sums = [int(value or 0) for value in (await db.execute(stmt)).one()]
            totals, campaigns = sums[: len(statuses)], sums[len(statuses) :]
        else:
            keys = await host_machines.entity_expansion(db, key)
            host_keys = {k.casefold() for k in keys} | {key.casefold()}
            stmt = select(Lead.entities_json, *in_status, *in_campaign).select_from(Lead)
            stmt = _where_lead_window(stmt.outerjoin(Hunt, Hunt.id == Lead.hunt_id), start, end)
            stmt = _where_lead_archived(stmt, archived)
            for entities, *flags in (await db.execute(stmt)).all():
                if not _lead_names(entities, key, host_keys):
                    continue
                for i in range(len(statuses)):
                    totals[i] += int(flags[i])
                    campaigns[i] += int(flags[len(statuses) + i])
    return LeadCountsOut(
        entity=key,
        since=_iso(start),
        until=_iso(end),
        counts={
            status: LeadCountOut(
                status=status,
                entity=key,
                total=totals[i],
                in_campaign=campaigns[i],
                since=_iso(start),
                until=_iso(end),
            )
            for i, status in enumerate(statuses)
        },
    )


@router.get("/leads", response_model=list[LeadOut])
async def list_leads(
    request: Request,
    status: str = "open",
    limit: StoreInt = 50,
    entity: str | None = None,
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    archived: ArchivedMode = "exclude",
) -> list[LeadOut]:
    """Leads, newest first, each with the observations that formed it.

    ``status`` takes a stored value (``open``, ``hunting``, ``dismissed``,
    ``promoted``, ``fleet_condition``), ``all``, or one of five aliases:

    - ``new``: the same rows as ``open``.
    - ``closed``: dismissed or promoted.
    - ``needs_decision``: a hunt that finished, or a lead no loop will hunt.
    - ``in_progress``: hunting with a hunt that runs or is queued.
    - ``open_or_hunting``: open or hunting. The host page counts these as the
      open work on the host.

    ``needs_decision`` and ``in_progress`` name what the analyst must do, so
    the tab and the Needs-you strip read the same rule. The rule itself lives
    in the lead store, and it reads the ``lead_auto_hunt`` setting. With the
    loop on, a new lead waits on soc-ai. It does not wait on the analyst.

    ``needs_decision``, ``in_progress``, ``closed`` and ``fleet_condition``
    are the four tabs of the console. With the loop off they hold every lead
    that ``all`` holds. With the loop on, a new lead that waits on the loop
    is in ``all`` alone, and it carries ``hunt_queued``.

    ``entity`` keeps the leads that name one entity, under every key of its
    machine. The filter runs before ``limit``, so a host keeps a lead that
    is older than the newest 50 overall. GET /leads/count answers the total.

    ``since`` and ``until`` keep the leads whose newest observation is in the
    window. The Hunts page sends its time filter for the tabs that hold
    history, and the tabs of open work read every age.

    ``archived`` keeps the live leads (``exclude``, the default), the
    archived leads (``only``, the Archived view) or both (``include``). An
    archived lead returns to the list when soc-ai attaches a new observation
    to it or an observation of the lead fires again.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import EntityObservation, Lead  # noqa: PLC0415 - lazy

    _check_lead_status(status)
    key = _check_lead_entity(entity)
    start, end = _check_lead_window(since, until)
    limit = max(1, min(int(limit), 200))
    auto_hunt = _auto_hunt(request)
    async with request.app.state.db_sessionmaker() as db:
        stmt = select(Lead).order_by(Lead.formed_at.desc(), Lead.id.desc()).limit(limit)
        if key is not None:
            ids = (
                await _lead_ids_naming(
                    db,
                    key,
                    status,
                    auto_hunt=auto_hunt,
                    since=start,
                    until=end,
                    archived=archived,
                )
            )[:limit]
            stmt = stmt.where(Lead.id.in_(ids))
        else:
            stmt = _where_lead_archived(
                _where_lead_window(
                    _where_lead_status(stmt, status, auto_hunt=auto_hunt), start, end
                ),
                archived,
            )
        leads = (await db.scalars(stmt)).all()
        if not leads:
            return []
        obs_rows = (
            await db.scalars(
                select(EntityObservation)
                .where(EntityObservation.lead_id.in_([lead.id for lead in leads]))
                .order_by(EntityObservation.born_at.desc())
            )
        ).all()
        # The event time of the investigation behind an observation with no
        # document time, as the lead page reads it.
        event_times = await investigation_event_times(db, obs_rows)
        hunt_ids = [lead.hunt_id for lead in leads if lead.hunt_id]
        # One query for the attached hunts and every other hunt on these leads.
        # The pill reads the worst outcome on record, not the newest alone.
        hunts_by_id: dict[str, Hunt] = {
            h.id: h
            for h in (
                await db.scalars(
                    select(Hunt).where(
                        or_(
                            Hunt.id.in_(hunt_ids),
                            Hunt.lead_id.in_([lead.id for lead in leads]),
                        )
                    )
                )
            ).all()
        }
        # One query for the page, not one per promoted lead.
        live_investigations = await _investigations_that_exist(
            db, [lead.investigation_id for lead in leads]
        )
        # Two more queries for the page, not two per row.
        related_count = await leads_store.related_counts(db, leads)
        # The verdicts of the finding investigations, one read for the page.
        verdicts = await hunt_svc.finding_verdicts(db, list(hunts_by_id))
        # The newest hunt of each lead, and its steps, one read for the page.
        newest = {
            lead.id: on_lead[0]
            for lead in leads
            if (on_lead := _hunts_of(lead, hunts_by_id.values()))
        }
        newest_steps = await _step_counts(db, [h.id for h in newest.values()])
        # The verdict each open lead waits on, one read for the page.
        to_decide = await _verdicts_to_decide(db, leads, hunts_by_id.values())
        # The leads of a campaign on the page: they wait on their campaign.
        campaigns = await leads_store.campaign_leads(db, [int(lead.id) for lead in leads])
        links = await campaign_svc.links_by_id(db, campaigns.values())
        # The host names of the machine entities, one read for the page.
        name_values = [
            v for lead in leads for v in leads_store.lead_title_values(lead.entities_json)
        ]
        host_labels = (
            await first_line_svc.labels_for_settings(db, name_values, request.app.state.settings)
            if name_values
            else {}
        )
    by_lead: dict[int, list[EntityObservation]] = {}
    for o in obs_rows:
        by_lead.setdefault(int(o.lead_id or 0), []).append(o)
    tallies = {
        lead.id: _hunt_tally(_hunts_of(lead, hunts_by_id.values()), verdicts) for lead in leads
    }

    def _state(lead: Any) -> tuple[str | None, str | None]:
        h = hunts_by_id.get(lead.hunt_id or "")
        return _lead_hunt_state(h, verdicts.get(h.id) if h is not None else None)

    return [
        LeadOut(
            id=lead.id,
            machine_names=_machine_names(lead.entities_json, host_labels),
            hunt_count=tallies[lead.id][0],
            hunt_threat_count=tallies[lead.id][1],
            formed_from_backtest=leads_store.formed_from_backtest(lead),
            closed_by_hunt_verdicts=leads_store.closed_on_verdicts(lead),
            newest_hunt=(
                _lead_hunt_out(
                    newest[lead.id],
                    newest_steps.get(newest[lead.id].id, 0),
                    verdicts.get(newest[lead.id].id),
                )
                if lead.id in newest
                else None
            ),
            reopened=lead_reopened(lead),
            analyst_decides=leads_store.analyst_dismissed(lead),
            verdict_to_decide=to_decide.get(int(lead.id)),
            hunt_status=_state(lead)[0],
            hunt_outcome_label=_state(lead)[1],
            hunt_outcome=_lead_hunt_outcome(
                hunts_by_id.get(lead.hunt_id or ""), verdicts.get(lead.hunt_id or "")
            ),
            true_positive_alerts=true_positive_alerts(by_lead.get(lead.id, [])),
            hunt_answer=_lead_hunt_answer(hunts_by_id.get(lead.hunt_id or "")),
            hunt_not_checked=_lead_hunt_gaps(hunts_by_id.get(lead.hunt_id or "")),
            hold_reason=leads_store.hold_reason_of(lead),
            hold_sentence=leads_store.hold_sentence_of(lead, leads_store.hold_reason_of(lead)),
            repeats_after_close=leads_store.repeats_after_close(lead, by_lead.get(lead.id, []))[0],
            last_repeat_at=_iso(leads_store.repeats_after_close(lead, by_lead.get(lead.id, []))[1]),
            investigation_id=lead.investigation_id,
            investigation_exists=lead.investigation_id in live_investigations,
            status=lead.status,
            formed_at=_iso(lead.formed_at),
            updated_at=_iso(lead.updated_at),
            entities=[list(e) for e in (lead.entities_json or [])],
            kinds=list(lead.kinds_json or []),
            kind_labels=[kind_label(k) for k in (lead.kinds_json or [])],
            weight_at_formation=float(lead.weight_at_formation or 0.0),
            scope_count=int(lead.scope_count or 0),
            hunt_id=lead.hunt_id,
            shadow=bool(lead.shadow),
            dismissed_reason=lead.dismissed_reason,
            dismissed_at=_iso(lead.dismissed_at),
            single_signal=bool(lead.single_signal),
            related_count=related_count.get(lead.id, 0),
            hunt_queued=leads_store.hunt_is_queued(
                lead, auto_hunt=auto_hunt, of_campaign=int(lead.id) in campaigns
            ),
            campaign=link_out(links.get(campaigns.get(int(lead.id), -1))),
            observations=[
                LeadObservationOut(
                    kind=o.kind,
                    kind_label=kind_label(o.kind),
                    summary=reword_legacy_summary(
                        o.summary, observed_at=o.observed_at, source=o.source
                    ),
                    occurrences=int(o.occurrences or 1),
                    born_at=_iso(o.born_at),
                    first_seen_at=_iso(o.first_seen_at),
                    observed_at=_iso(o.observed_at or event_times.get(int(o.id))),
                    source=observation_source(o.source),
                    shadow=bool(o.shadow),
                    evidence=_event_window(o.evidence_json),
                    rerun_query=o.rerun_query,
                )
                for o in by_lead.get(lead.id, [])
            ],
            archived=archive_out(lead),
        )
        for lead in leads
    ]


def _event_window(evidence: Any) -> dict[str, Any] | None:
    """The two times of the evidence of an observation, or None when it holds no window."""
    keys = ("first_seen", "last_seen")
    if not isinstance(evidence, Mapping) or not all(evidence.get(k) for k in keys):
        return None
    return {k: evidence[k] for k in keys}


def true_positive_alerts(observations: Iterable[Any]) -> int:
    """How many alerts among the observations of a lead have a true positive verdict.

    One alert writes one observation for each internal host, under one
    fingerprint, and it counts once. An observation that an analyst marked
    benign does not count.
    """
    return len(
        {
            o.fingerprint
            for o in observations
            if o.spec_id == related_svc.ALERT_SPEC_ID
            and o.dismissed_at is None
            and isinstance(o.evidence_json, Mapping)
            and o.evidence_json.get("verdict") == "true_positive"
        }
    )


async def _investigations_that_exist(db: Any, ids: Sequence[str | None]) -> set[str]:
    """Which of these investigation ids are still rows.

    ``Lead.investigation_id`` carries no foreign key, so a deleted
    investigation leaves the id on the lead. The lead then offered Open
    investigation and the link answered 404. One query answers the whole page.
    """
    from soc_ai.store.models import Investigation  # noqa: PLC0415 - lazy

    wanted = [str(i) for i in ids if i]
    if not wanted:
        return set()
    rows = await db.scalars(select(Investigation.id).where(Investigation.id.in_(wanted)))
    return {str(r) for r in rows.all()}


def _lead_hunt_state(
    hunt: Hunt | None, verdicts: _outcome.FindingVerdicts | None = None
) -> tuple[str | None, str | None]:
    """The state and outcome of the hunt attached to a lead.

    ``verdicts`` is the summary of the hunt's finding investigations. With it
    the label carries the counts, "2 confirmed · 0 need more info · of 2 threat findings".

    A lead reads Hunted once its hunt finished. The list and the detail page
    both need this. The detail page said "Hunting" after the hunt was done,
    because only the list computed it.

    A hunt that ended in error, cancelled or interrupted reads "Could not
    run": the lead behind it is open and waits, and the row has to say why.
    """
    from soc_ai.store.leads import HUNT_FAILED_STATUSES  # noqa: PLC0415 - lazy

    if hunt is None:
        return None, None
    status = _HUNT_STATUS.get(hunt.status, "error")
    if status in HUNT_FAILED_STATUSES:
        return status, OUTCOME_LABEL["could_not_run"]
    if status == "running":
        return status, None
    # The public outcome, the one the hunt page and the bell print. A lead
    # pill that read "No threat observed" over a hunt the page called "No
    # answer" was one hunt with two results.
    _threats, outcome, _headline = _outcome_of(hunt, verdicts)
    return status, _outcome.outcome_label(outcome, _phase_counts(hunt, verdicts)) or None


# ── The end state of a closed lead, in the words of the lead list ───────────
#
# The pill of the lead list (frontend/src/components/LeadsStrip.tsx,
# LeadStatePill and closedOnVerdictsLabel) prints these words. The hit row of
# the Hunts page printed the raw status: "The lead that held this hit was
# dismissed." beside a list that read "Closed. The lead hunt found no
# threat.", and "was promoted" for a lead that soc-ai closed on the verdicts
# of its hunt (study 2026-11-22, D6).

LEAD_CLOSED_BY_HUNT = "Closed. The lead hunt found no threat."
# A lead that an earlier build closed on a hunt that now reads "No answer"
# (owner decision 2026-11-23). The lead stays closed. The words name the
# result of its hunt.
LEAD_CLOSED_BY_HUNT_NO_ANSWER = "Closed. The lead hunt gave no answer."
# CLOSE_RULE_CLAUSE in frontend/src/lib/leadDecisions.ts holds the same words. The
# subjects are the entity types of soc_ai.hunting.findings.finding_entities.
_CLOSE_RULE = (
    "Every threat finding of the hunt that names a machine, an address, a user or a domain "
    "has a verdict."
)
_LEAD_CLOSED_BY_CAMPAIGN: dict[str, str] = {
    "campaign_closed": "Closed. An analyst closed the campaign.",
    "campaign_authorized": "Closed. An admin authorized the campaign.",
}
LEAD_CLOSED_BY_INVESTIGATION = "Closed. An investigation closed the lead."
LEAD_DISMISSED_BY_ANALYST = "Dismissed by an analyst."


def closed_on_verdicts_label(hunt_label: str | None) -> str:
    """The pill words of a lead that soc-ai closed on the verdicts of its hunt.

    A clean answer and an unconfirmed answer name the lead hunt. A label with
    counts keeps its counts.
    """
    words = (hunt_label or "").strip().rstrip(".")
    if words == OUTCOME_LABEL["no_threat_confirmed"]:
        return "Closed. The lead hunt confirmed no threat."
    if words.startswith(OUTCOME_LABEL["not_confirmed"]):
        return f"Closed. The lead hunt {words[:1].lower()}{words[1:]}."
    return f"Closed. {words}." if words else f"Closed. {_CLOSE_RULE}"


def lead_end_label(lead: Any, hunt_label: str | None = None) -> str | None:
    """The end state of a closed lead, in the words of the lead list. None for an open lead.

    ``hunt_label`` is the outcome label of the attached hunt
    (:func:`_lead_hunt_state`). A close on the verdicts of the hunt reads
    it, and so does a close on a clean hunt: an earlier build closed a lead
    on a hunt that now reads "No answer". No end state uses the word
    "promoted": the console never defines it for the analyst.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    status = str(getattr(lead, "status", "") or "")
    if status not in leads_store.CLOSED_STATUSES:
        return None
    if status == "promoted":
        if leads_store.closed_on_verdicts(lead):
            return closed_on_verdicts_label(hunt_label)
        return LEAD_CLOSED_BY_INVESTIGATION
    reason = str(getattr(lead, "dismissed_reason", "") or "")
    if reason == leads_store.HUNT_CLEAN_REASON:
        if (hunt_label or "").strip().rstrip(".") == OUTCOME_LABEL["no_answer"]:
            return LEAD_CLOSED_BY_HUNT_NO_ANSWER
        return LEAD_CLOSED_BY_HUNT
    return _LEAD_CLOSED_BY_CAMPAIGN.get(reason, LEAD_DISMISSED_BY_ANALYST)


async def lead_end_labels(db: Any, leads: Sequence[Any]) -> dict[int, str | None]:
    """The end state of each lead, one read of the hunts for the whole page."""
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    # A close on the verdicts and a close on a clean hunt read the hunt label.
    labelled = [
        lead
        for lead in leads
        if lead.hunt_id
        and (
            leads_store.closed_on_verdicts(lead)
            or (
                lead.status == "dismissed"
                and lead.dismissed_reason == leads_store.HUNT_CLEAN_REASON
            )
        )
    ]
    hunts: dict[str, Hunt] = {}
    verdicts: dict[str, _outcome.FindingVerdicts] = {}
    if labelled:
        wanted = [str(lead.hunt_id) for lead in labelled]
        hunts = {
            str(h.id): h for h in (await db.scalars(select(Hunt).where(Hunt.id.in_(wanted)))).all()
        }
        verdicts = await hunt_svc.finding_verdicts(db, list(hunts))
    out: dict[int, str | None] = {}
    for lead in leads:
        hunt = hunts.get(str(lead.hunt_id or ""))
        label = _lead_hunt_state(hunt, verdicts.get(str(lead.hunt_id or "")))[1] if hunt else None
        out[int(lead.id)] = lead_end_label(lead, label)
    return out


# The short words of the pill of a lead, by the outcome of its hunt: SHORT_OUTCOME,
# EARLIER_THREAT_SHORT and HUNT_FOUND_NO_THREAT of frontend/src/lib/leadState.ts.
# tests/test_hunts_and_leads.py pins the two word tables equal.
LEAD_PILL_WORDS: dict[str, str] = {
    "threat_found": "Threat found",
    "threats_confirmed": "Threat confirmed",
    "no_threat": "No threat",
    "no_threat_confirmed": "No threat",
    "not_confirmed": "Not confirmed",
    "no_answer": "No answer",
    "suspicious": "Suspicious",
    "could_not_run": "Hunt stopped",
}
LEAD_PILL_EARLIER_THREAT = "Earlier threat"
LEAD_PILL_HUNT_NO_THREAT = "Hunt found no threat"
# A clean result over a true positive alert of the lead (E-18). A hunt whose threat
# findings are all false positives did state a threat, so it reads its own label.
LEAD_PILL_OVER_THREAT: dict[str, str] = {
    "no_threat": LEAD_PILL_HUNT_NO_THREAT,
    "no_threat_confirmed": OUTCOME_LABEL["no_threat_confirmed"],
}
# The word of a lead whose hunt is in progress or in the queue, as Related
# objects print it.
_LEAD_PILL_HUNTING = "Hunting"
# The word of a finished hunt whose outcome has no short words of its own.
_LEAD_PILL_HUNTED = "Hunted"
# The codes of the lead store in the words of the hunt page.
_LEAD_CODE_OUTCOME = {
    "threats": "threat_found",
    "clean": "no_threat",
    "failed": "could_not_run",
}


def lead_pill_label(
    lead: Any,
    hunts: Sequence[Hunt],
    verdicts: Mapping[str, _outcome.FindingVerdicts],
    observations: Iterable[Any],
) -> str | None:
    """The short words of an open lead with a hunt, or None for a lead with no hunt.

    A hunt that investigates its findings is in progress, as on the tab In
    progress. ``hunts`` holds every hunt on the lead. The order of the rules
    is the one of LeadStatePill: an open hunt first, then an earlier threat,
    then a true positive alert under a hunt with a clean result.
    """
    from soc_ai.store.leads import HUNT_RUNNING_STATUSES  # noqa: PLC0415 - lazy

    hunt = next((h for h in hunts if h.id == lead.hunt_id), None)
    if hunt is None:
        return None
    if hunt.status in HUNT_RUNNING_STATUSES:
        return _LEAD_PILL_HUNTING
    code = _lead_hunt_outcome(hunt, verdicts.get(hunt.id)) or ""
    outcome = _LEAD_CODE_OUTCOME.get(code, code)
    if outcome not in ("threat_found", "threats_confirmed") and _hunt_tally(hunts, verdicts)[1]:
        return LEAD_PILL_EARLIER_THREAT
    if outcome in LEAD_PILL_OVER_THREAT and true_positive_alerts(observations):
        return LEAD_PILL_OVER_THREAT[outcome]
    return LEAD_PILL_WORDS.get(outcome, _LEAD_PILL_HUNTED)


async def lead_pill_labels(db: Any, leads: Sequence[Any]) -> dict[int, str]:
    """The short words of each open lead with a hunt, in one batch read."""
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import EntityObservation  # noqa: PLC0415 - lazy

    hunted = [
        lead for lead in leads if lead.hunt_id and lead.status not in leads_store.CLOSED_STATUSES
    ]
    if not hunted:
        return {}
    ids = [int(lead.id) for lead in hunted]
    hunts = (
        await db.scalars(
            select(Hunt).where(
                or_(Hunt.id.in_([str(lead.hunt_id) for lead in hunted]), Hunt.lead_id.in_(ids))
            )
        )
    ).all()
    verdicts = await hunt_svc.finding_verdicts(db, [h.id for h in hunts])
    alerts: dict[int, list[EntityObservation]] = {}
    for o in await db.scalars(
        select(EntityObservation).where(
            EntityObservation.lead_id.in_(ids),
            EntityObservation.spec_id == related_svc.ALERT_SPEC_ID,
        )
    ):
        alerts.setdefault(int(o.lead_id or 0), []).append(o)
    words = {
        int(lead.id): lead_pill_label(
            lead, _hunts_of(lead, hunts), verdicts, alerts.get(int(lead.id), [])
        )
        for lead in hunted
    }
    return {lead_id: label for lead_id, label in words.items() if label}


def _lead_hunt_outcome(
    hunt: Hunt | None, verdicts: _outcome.FindingVerdicts | None = None
) -> str | None:
    """The outcome code of the hunt attached to a lead: :func:`_lead_outcome_code`."""
    from soc_ai.store.leads import HUNT_FAILED_STATUSES  # noqa: PLC0415 - lazy

    if hunt is None:
        return None
    status = _HUNT_STATUS.get(hunt.status, "error")
    if status in HUNT_FAILED_STATUSES:
        return "failed"
    return _lead_outcome_code(hunt, verdicts) or None


def _lead_outcome_code(hunt: Hunt, verdicts: _outcome.FindingVerdicts | None) -> str:
    """The one outcome code of a hunt on a lead: the pill, the row and the record read it.

    The lead-store codes clean, threats and failed, and no_answer. A hunt that
    investigated its findings gives the verdict outcome in their place. The
    host page card read "found a threat" from the store code while the pill
    read "No threat confirmed" from the verdicts (dogfood 2026-11-17, b05).

    A complete hunt that the hunt page reads as "No answer" gives
    ``no_answer`` over the store code clean or gap. The row read "Hunted · No
    threat found" over such a hunt (owner decision 2026-11-23). A hunt that
    the page reads as "Suspicious" gives ``suspicious`` the same way (design
    2026-11-24). The store code failed stays, because that lead returns to
    open for one more hunt.
    """
    status = _HUNT_STATUS.get(hunt.status, "error")
    _threats, outcome = _hunt_outcome(status, (_hunt_report(hunt).get("findings") or []))
    _threats, public, _headline = _outcome_of(hunt, verdicts)
    if public in _VERDICT_OUTCOMES:
        return public
    if public in ("no_answer", "suspicious") and outcome in ("clean", "gap"):
        return public
    return outcome


def _lead_hunt_answer(hunt: Hunt | None) -> str:
    """The first sentence of the narrative of a complete hunt, or empty."""
    if hunt is None or _HUNT_STATUS.get(hunt.status, "error") != "complete":
        return ""
    return _first_sentence(hunt.narrative or str(_hunt_report(hunt).get("narrative") or ""))


def _lead_hunt_gaps(hunt: Hunt | None) -> list[str]:
    """What a complete hunt could not check, one sentence for each visibility gap."""
    if hunt is None or _HUNT_STATUS.get(hunt.status, "error") != "complete":
        return []
    return _gap_sentences(hunt)


def _hunt_answer(hunt: Hunt | None) -> tuple[str, list[str]]:
    """What a finished hunt said, and what it could not check.

    One reader for the lead row and the lead page, so the two state one hunt
    in the same words. A hunt that did not complete answered nothing.
    """
    return _lead_hunt_answer(hunt), _lead_hunt_gaps(hunt)


def _hunts_of(lead: Any, hunts: Any) -> list[Hunt]:
    """The hunts on one lead, newest first: every hunt it started, and the one it names."""
    mine = [h for h in hunts if h.lead_id == lead.id or (lead.hunt_id and h.id == lead.hunt_id)]
    return sorted(mine, key=lambda h: (h.created_at or datetime.min, h.id), reverse=True)


# The decisions that open or close a lead. The newest of them is the state the
# lead is in. A ``held`` entry or a backtest mark changes no state.
_OPEN_CLOSE_ACTIONS = frozenset({"dismissed", "closed_by_hunt", "promoted", "reopened"})


def lead_reopened(lead: Any) -> bool:
    """True when the lead is open after a close and no hunt is attached since.

    soc-ai reopens a closed lead when a new observation type joins it
    (soc_ai.hunting.leads._apply_closed_leads). That reopen clears ``hunt_id``,
    so the lead read "New" and "not hunted" while a hunt had closed it. This
    reads the record and changes no rule. A hunt that starts on the lead
    attaches again, and the lead then reads its hunt.
    """
    from soc_ai.store.leads import decisions_of  # noqa: PLC0415 - lazy

    if str(getattr(lead, "status", "") or "") != "open" or getattr(lead, "hunt_id", None):
        return False
    for decision in reversed(decisions_of(lead)):
        if decision.get("action") in _OPEN_CLOSE_ACTIONS:
            return decision.get("action") == "reopened"
    return False


def _hunt_finds_a_threat(hunt: Hunt, verdicts: _outcome.FindingVerdicts | None = None) -> bool:
    """A threat by the one code: a threat finding, or a confirmed threat after the verdicts.

    A hunt whose investigations refuted every threat finding found none. A
    hunt that did not confirm a threat (``not_confirmed``) found none either:
    its own code states the open finding, and "An earlier hunt found a
    threat" would claim more than the verdicts say.
    """
    return _lead_outcome_code(hunt, verdicts) in ("threats", "threats_confirmed")


def _hunt_tally(
    hunts: Sequence[Hunt], verdicts: Mapping[str, _outcome.FindingVerdicts] | None = None
) -> tuple[int, int]:
    """How many hunts a lead has on record, and how many of them found a threat."""
    found = verdicts or {}
    return len(hunts), sum(1 for h in hunts if _hunt_finds_a_threat(h, found.get(h.id)))


def _gap_sentences(hunt: Hunt, limit: int = 3) -> list[str]:
    """What the hunt could not check: one sentence per visibility gap it recorded."""
    out: list[str] = []
    for f in _hunt_report(hunt).get("findings") or []:
        if not isinstance(f, dict) or _finding_category(f) != "visibility_gap":
            continue
        title = str(f.get("title") or "").strip().rstrip(".")
        detail = _first_sentence(str(f.get("detail") or ""))
        text = ". ".join(part for part in (title, detail.rstrip(".")) if part)
        # Two gaps of one hunt can read the same sentence. The row printed
        # the same "Not checked" sentence twice (review 2026-12-05, hunt-20).
        if text and f"{text}." not in out:
            out.append(f"{text}.")
        if len(out) >= limit:
            break
    return out


# The outcomes the investigations of a hunt's findings decide.
_VERDICT_OUTCOMES: frozenset[str] = frozenset(
    {"investigating", "threats_confirmed", "no_threat_confirmed", "not_confirmed"}
)


def _hunt_stop_cause(hunt: Hunt, outcome: str, headline: str) -> str:
    """Why a hunt stopped or could not run, in one sentence. Empty on any other hunt.

    ``headline`` is the sentence of the hunt page (:func:`_outcome_of`). For a
    hunt that read nothing it holds the whole narrative, so the finding that
    marks such a hunt gives the sentence.
    """
    if outcome != "could_not_run":
        return ""
    for finding in _hunt_report(hunt).get("findings") or []:
        cause = BLIND_HUNT_CAUSE.get(str(finding.get("title"))) if isinstance(finding, dict) else ""
        if cause:
            return cause
    return _first_sentence(headline)


def _lead_hunt_out(
    hunt: Hunt, steps: int, verdicts: _outcome.FindingVerdicts | None = None
) -> LeadHuntOut:
    report = _hunt_report(hunt)
    status = _HUNT_STATUS.get(hunt.status, "error")
    # The row keeps the lead codes (clean, threats, no_answer, failed).
    # A hunt that investigated its findings sends the verdict outcome in their
    # place, and its label carries the counts, the words the hunt page prints.
    threats, _code = _hunt_outcome(status, (report.get("findings") or []))
    _threats, public, headline = _outcome_of(hunt, verdicts)
    outcome = _lead_outcome_code(hunt, verdicts)
    answer, not_checked = _hunt_answer(hunt)
    return LeadHuntOut(
        id=hunt.id,
        status=status,
        outcome=outcome,
        outcome_label=_outcome.outcome_label(public, _phase_counts(hunt, verdicts)),
        threat_findings=threats,
        steps=steps,
        elapsed_sec=_hunt_elapsed_sec(hunt),
        started_at=_iso(hunt.created_at),
        started_by=hunt.started_by or "",
        answer=answer,
        not_checked=not_checked,
        cause=_hunt_stop_cause(hunt, public, headline),
    )


async def _promoted_findings(db: Any, hunts: Sequence[Hunt]) -> list[LeadPromotedFindingOut]:
    """The findings of these hunts that an analyst promoted, newest first.

    A finding promotion stores the hunt id and the finding ordinal on the
    investigation. A promotion of the lead itself stores no ordinal, so it is
    not a finding of the hunt and is left out.
    """
    by_id = {h.id: h for h in hunts}
    if not by_id:
        return []
    rows = (
        await db.scalars(
            select(Investigation)
            .where(
                Investigation.hunt_id.in_(list(by_id)),
                Investigation.finding_ordinal.is_not(None),
            )
            .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        )
    ).all()
    readers = {hunt_id: _plan_readers(hunt) for hunt_id, hunt in by_id.items()}
    out: list[LeadPromotedFindingOut] = []
    for inv in rows:
        ordinal = int(inv.finding_ordinal or 0)
        findings = _hunt_report(by_id[str(inv.hunt_id)]).get("findings") or []
        finding = findings[ordinal] if 0 <= ordinal < len(findings) else None
        title = str(finding.get("title") or "") if isinstance(finding, dict) else ""
        out.append(
            LeadPromotedFindingOut(
                investigation_id=inv.id,
                hunt_id=str(inv.hunt_id),
                finding_ordinal=ordinal,
                finding_title=title,
                promoted_by=inv.started_by or "",
                promoted_at=_iso(inv.created_at),
                status=inv.status,
                verdict=inv.verdict,
                confidence=inv.confidence,
                shared_with=_shared_with(inv, ordinal, readers.get(str(inv.hunt_id), {}), rows),
            )
        )
    return out


def verdict_to_decide(
    lead: Any, promoted: Sequence[LeadPromotedFindingOut]
) -> LeadPromotedFindingOut | None:
    """The promoted finding whose verdict an open lead waits on, or None.

    The rule of the lead page (frontend lib/leadWords.ts verdictToDecide): the
    newest investigation with a verdict that no kept-open answer names. A
    closed lead waits on nothing.
    """
    from soc_ai.store.leads import decisions_of  # noqa: PLC0415 - lazy

    if lead.status in ("dismissed", "promoted"):
        return None
    answered = {
        str(d.get("investigation_id"))
        for d in decisions_of(lead)
        if d.get("action") == "kept_open" and d.get("investigation_id")
    }
    return next((p for p in promoted if p.verdict and p.investigation_id not in answered), None)


async def _verdicts_to_decide(
    db: Any, leads: Sequence[Any], hunts: Any
) -> dict[int, LeadPromotedFindingOut]:
    """The verdict each open lead of a page waits on, by lead id.

    One read of the investigations for the page, never one per row.
    """
    open_leads = [lead for lead in leads if lead.status not in ("dismissed", "promoted")]
    on_lead = {int(lead.id): _hunts_of(lead, hunts) for lead in open_leads}
    every = {h.id: h for hs in on_lead.values() for h in hs}
    if not every:
        return {}
    promoted = await _promoted_findings(db, list(every.values()))
    out: dict[int, LeadPromotedFindingOut] = {}
    for lead in open_leads:
        mine = {h.id for h in on_lead[int(lead.id)]}
        found = verdict_to_decide(lead, [p for p in promoted if p.hunt_id in mine])
        if found is not None:
            out[int(lead.id)] = found
    return out


def _plan_readers(hunt: Hunt) -> dict[str, list[int]]:
    """The subject findings of one hunt that read each investigation, by id.

    The hunt row names the run it opened or reused for each subject finding.
    An entry on a finding that is no subject by the current rule is dropped,
    as the hunt page drops it (:func:`_finding_runs`).
    """
    links = hunt_svc.subject_links(hunt_svc.finding_links(hunt), _hunt_report(hunt).get("findings"))
    out: dict[str, list[int]] = {}
    for ordinal, link in sorted(links.items()):
        if link.investigation_id:
            out.setdefault(link.investigation_id, []).append(ordinal)
    return out


def _shared_with(
    inv: Investigation,
    ordinal: int,
    readers: dict[str, list[int]],
    rows: Sequence[Investigation],
) -> list[int]:
    """The other findings of the hunt that read ``inv``.

    A finding that has a newer run of its own reads that run on the hunt
    page, so it does not share this one.
    """

    def stamp(row: Investigation) -> tuple[datetime, str]:
        return (row.created_at or datetime.min, str(row.id))

    def newer_own(other: int) -> bool:
        return any(
            row.hunt_id == inv.hunt_id
            and row.finding_ordinal == other
            and row.id != inv.id
            and stamp(row) > stamp(inv)
            for row in rows
        )

    return [o for o in readers.get(inv.id, []) if o != ordinal and not newer_own(o)]


async def _retired_dates(db: Any, cat: Any, spec_ids: Sequence[str]) -> dict[str, datetime]:
    """When each retired analytic among these was retired: its newest move to retired."""
    from soc_ai.store.models import AnalyticVersion  # noqa: PLC0415 - lazy

    wanted = sorted({sid for sid in spec_ids if sid and cat.status_of(sid)[1] == "retired"})
    if not wanted:
        return {}
    rows = await db.execute(
        select(AnalyticVersion.analytic_id, func.max(AnalyticVersion.at))
        .where(AnalyticVersion.analytic_id.in_(wanted), AnalyticVersion.to_status == "retired")
        .group_by(AnalyticVersion.analytic_id)
    )
    return {str(sid): at for sid, at in rows.all() if at is not None}


async def _step_counts(db: Any, hunt_ids: Sequence[str]) -> dict[str, int]:
    """The steps the hunt page lists for each hunt, in one query."""
    if not hunt_ids:
        return {}
    rows = await db.execute(
        select(HuntEvent.hunt_id, func.count(HuntEvent.id))
        .where(HuntEvent.hunt_id.in_(list(hunt_ids)), HuntEvent.kind.not_in(tuple(_HUNT_TL_SKIP)))
        .group_by(HuntEvent.hunt_id)
    )
    return {str(hunt_id): int(n) for hunt_id, n in rows.all()}


def _auto_hunt(request: Request) -> bool:
    """Whether a lead starts its own hunt. Read live, like every hot setting."""
    return bool(getattr(request.app.state.settings, "lead_auto_hunt", False))


def _machine_names(entities: Any, labels: Mapping[str, Any]) -> dict[str, str]:
    """The host name of each machine entity of a lead, keyed by the stored value."""
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    return {
        value: str(label.name)
        for value in leads_store.lead_title_values(entities)
        if (label := labels.get(value)) is not None and label.name
    }


async def _related_leads_out(
    db: Any, related: Sequence[Any], *, auto_hunt: bool, settings: Any
) -> list[LeadRelatedOut]:
    """The rows of the panel Related leads, each with every fact of the pill of its lead.

    The row held the status and the label of the hunt alone. So it read "No
    threat found" over a lead that its own page named "Hunt found no threat"
    (HHC2-02, E-18). Each table is read one time for the panel.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import EntityObservation, Lead  # noqa: PLC0415 - lazy

    if not related:
        return []
    ids = [int(r.lead_id) for r in related]
    # The host names of the related leads.
    values = [v for r in related for v in leads_store.lead_title_values(r.entities)]
    labels = await first_line_svc.labels_for_settings(db, values, settings) if values else {}
    leads = {int(x.id): x for x in await db.scalars(select(Lead).where(Lead.id.in_(ids)))}
    hunts = (
        await db.scalars(
            select(Hunt).where(
                or_(Hunt.id.in_([r.hunt_id for r in related if r.hunt_id]), Hunt.lead_id.in_(ids))
            )
        )
    ).all()
    hunts_by_id = {h.id: h for h in hunts}
    verdicts = await hunt_svc.finding_verdicts(db, list(hunts_by_id))
    alerts: dict[int, list[Any]] = {}
    for o in await db.scalars(
        select(EntityObservation).where(
            EntityObservation.lead_id.in_(ids),
            EntityObservation.spec_id == related_svc.ALERT_SPEC_ID,
        )
    ):
        alerts.setdefault(int(o.lead_id or 0), []).append(o)
    campaigns = await leads_store.campaign_leads(db, ids)
    links = await campaign_svc.links_by_id(db, campaigns.values())
    out: list[LeadRelatedOut] = []
    for r in related:
        lead_id = int(r.lead_id)
        lead = leads[lead_id]
        hunt = hunts_by_id.get(r.hunt_id or "")
        found = verdicts.get(r.hunt_id or "")
        hunt_status, hunt_label = _lead_hunt_state(hunt, found)
        out.append(
            LeadRelatedOut(
                lead_id=lead_id,
                entities=[list(e) for e in (r.entities or [])],
                machine_names=_machine_names(r.entities, labels),
                reason=r.reason,
                formed_at=_iso(r.formed_at),
                status=r.status,
                hunt_status=hunt_status,
                hunt_outcome_label=hunt_label,
                hunt_outcome=_lead_hunt_outcome(hunt, found),
                hunt_answer=_lead_hunt_answer(hunt),
                hunt_threat_count=_hunt_tally(_hunts_of(lead, hunts), verdicts)[1],
                true_positive_alerts=true_positive_alerts(alerts.get(lead_id, [])),
                hunt_queued=leads_store.hunt_is_queued(
                    lead, auto_hunt=auto_hunt, of_campaign=lead_id in campaigns
                ),
                reopened=lead_reopened(lead),
                campaign=link_out(links.get(campaigns.get(lead_id, -1))),
            )
        )
    return out


async def _lead_detail_from_db(
    db: Any, lead: Any, lead_id: int, *, auto_hunt: bool = False, settings: Any = None
) -> LeadDetailOut:
    """The detail page for one lead: its timeline and the hunt attached to it."""
    from soc_ai.hunting.catalog_tiers import effective_catalog  # noqa: PLC0415 - lazy
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    rows = await leads_store.timeline(db, lead_id)
    hunt = await db.get(Hunt, lead.hunt_id) if lead.hunt_id else None
    live = await _investigations_that_exist(db, [lead.investigation_id])
    cat = await effective_catalog(db)
    related = await leads_store.related_leads(db, lead)
    from soc_ai.store.leads import derived_hold_reason  # noqa: PLC0415 - lazy

    # Every hunt on the lead, newest first, with the steps the hunt page lists.
    on_lead = _hunts_of(
        lead,
        (
            await db.scalars(
                select(Hunt).where(
                    or_(Hunt.lead_id == lead.id, Hunt.id == (lead.hunt_id or "")),
                )
            )
        ).all(),
    )
    steps = await _step_counts(db, [h.id for h in on_lead])
    # The verdicts of each hunt's finding investigations, one read for the page.
    verdicts = await hunt_svc.finding_verdicts(db, [h.id for h in on_lead])
    retired = await _retired_dates(db, cat, [str(o.spec_id) for o in rows])
    # A lead of a campaign waits on its campaign, and its page names it.
    campaign_id = (await leads_store.campaign_leads(db, [int(lead.id)])).get(int(lead.id))
    links = await campaign_svc.links_by_id(db, [campaign_id])
    out = _lead_detail(
        lead,
        rows,
        datetime.now(UTC),
        hunt,
        investigation_exists=lead.investigation_id in live,
        analytics={sid: spec.title for sid, spec in cat.listed.items()},
        related=await _related_leads_out(db, related, auto_hunt=auto_hunt, settings=settings),
        auto_hunt=auto_hunt,
        hold_reason=await derived_hold_reason(db, lead),
        lead_hunts=[_lead_hunt_out(h, steps.get(h.id, 0), verdicts.get(h.id)) for h in on_lead],
        hunt_tally=_hunt_tally(on_lead, verdicts),
        hunt_verdicts=verdicts.get(hunt.id) if hunt is not None else None,
        promoted_findings=await _promoted_findings(db, on_lead),
        retired=retired,
        campaign=link_out(links.get(int(campaign_id))) if campaign_id is not None else None,
        event_times=await investigation_event_times(db, rows),
    )
    await _lead_context(db, lead, out)
    return out


async def _lead_context(db: Any, lead: Any, out: LeadDetailOut) -> None:
    """LH3 and LH4: the campaign of the lead, its authorized observations and the answers."""
    from soc_ai.campaigns import lead_tags  # noqa: PLC0415 - lazy, like the store reads
    from soc_ai.hunting import hunt_answers  # noqa: PLC0415

    found = await lead_tags.lead_campaign(db, lead)
    if found is not None:
        out.campaign_context = LeadCampaignOut(
            id=found.id,
            title=found.title,
            decision=found.decision,
            decided_at=_iso(found.decided_at),
            decided_by=found.decided_by,
            closed_with_campaign=found.closed_with_campaign,
            closed_at=_iso(found.closed_at),
            closed_by_decision=found.closed_by_decision,
            closed_by=found.closed_by,
            reopened_at=_iso(found.reopened_at),
        )
    out.authorized = [
        LeadAuthorizedOut(label=part.label, observations=part.observations)
        for part in await lead_tags.authorized_parts(db, int(lead.id))
    ]
    views = await hunt_answers.answers_of(db, hunt_answers.SUBJECT_LEAD, [int(lead.id)])
    out.answers = [
        LeadAnswerOut(
            hunt_id=v.hunt_id,
            hunt_at=_iso(v.hunt_at),
            starter=v.starter,
            outcome=v.outcome,
            finding_ordinal=v.finding_ordinal,
            finding_title=scrub_secrets(v.finding_title) if v.finding_title else None,
        )
        for v in views
    ]


def _lead_detail(
    lead: Any,
    rows: Sequence[Any],
    now: datetime,
    hunt: Hunt | None = None,
    *,
    investigation_exists: bool = False,
    analytics: Mapping[str, str] | None = None,
    related: Sequence[LeadRelatedOut] | None = None,
    auto_hunt: bool = False,
    hold_reason: str | None = None,
    lead_hunts: Sequence[LeadHuntOut] | None = None,
    hunt_tally: tuple[int, int] = (0, 0),
    promoted_findings: Sequence[LeadPromotedFindingOut] | None = None,
    retired: dict[str, datetime] | None = None,
    hunt_verdicts: _outcome.FindingVerdicts | None = None,
    campaign: CampaignLinkOut | None = None,
    event_times: Mapping[int, datetime] | None = None,
) -> LeadDetailOut:
    """One lead, its observations and what each one is worth now.

    The live weight is computed on read. The page shows the weight now beside
    the weight at formation, because a lead that has gone quiet reads the same
    as a fresh one without both numbers.
    """
    from soc_ai.hunting.leads import decays_from  # noqa: PLC0415 - lazy
    from soc_ai.hunting.weight import (  # noqa: PLC0415 - lazy
        lead_total,
        live_weight,
        weight_by_kind,
    )
    from soc_ai.store.leads import (  # noqa: PLC0415 - lazy
        DISMISS_REASONS,
        analyst_dismissed,
        closed_on_verdicts,
        formed_from_backtest,
        hold_reason_of,
        hold_sentence_of,
        hunt_is_queued,
        repeats_after_close,
    )

    obs = []
    pairs: list[tuple[str, float]] = []
    for o in rows:
        # A benign observation counts toward no lead (weigh_entity). The page
        # summed it all the same, so a lead whose hits were all marked benign
        # kept the weight they gave it.
        w = (
            0.0
            if o.dismissed_at is not None
            else live_weight(
                float(o.birth_weight or 0.0),
                born_at=decays_from(o.observed_at, o.born_at),
                count=int(o.occurrences or 1),
                now=now,
            )
        )
        pairs.append((str(o.kind), w))
        obs.append(
            LeadObservationDetailOut(
                id=o.id,
                kind=o.kind,
                kind_label=kind_label(o.kind),
                spec_id=o.spec_id,
                summary=reword_legacy_summary(
                    o.summary, observed_at=o.observed_at, source=o.source
                ),
                occurrences=int(o.occurrences or 1),
                born_at=_iso(o.born_at),
                first_seen_at=_iso(o.first_seen_at),
                # An alert or a finding observation holds no document time.
                # Its investigation holds the time of the event (AB2). The
                # weight above keeps the stored time.
                observed_at=_iso(o.observed_at or (event_times or {}).get(int(o.id))),
                source=observation_source(o.source),
                shadow=bool(o.shadow),
                weight_now=round(w, 3),
                birth_weight=float(o.birth_weight or 0.0),
                evidence=o.evidence_json if isinstance(o.evidence_json, dict) else None,
                analytic_exists=o.spec_id in (analytics or {}),
                analytic_title=(analytics or {}).get(o.spec_id) or None,
                statistic=o.statistic,
                statistic_value=o.statistic_value,
                baseline_value=o.baseline_value,
                document_ids=[str(i) for i in (o.document_ids or []) if i],
                rerun_query=o.rerun_query,
                analytic_retired_at=_iso((retired or {}).get(str(o.spec_id))),
                dismissed_reason=o.dismissed_reason,
                dismissed_note=o.dismissed_note,
                dismissed_by=o.dismissed_by,
                dismissed_at=_iso(o.dismissed_at),
            )
        )
    # The same capped total formation wrote. Summed plainly, the page said 25
    # over a lead that formed at 25, and both numbers measured row count.
    total = lead_total(pairs)
    by_kind = [
        LeadKindWeightOut(
            kind=row.kind,
            kind_label=kind_label(row.kind),
            weight=round(row.weight, 3),
            cap=round(row.cap, 3),
            saturated=row.saturated,
        )
        for row in weight_by_kind(pairs)
    ]
    hunt_status, hunt_outcome_label = _lead_hunt_state(hunt, hunt_verdicts)
    hold = hold_reason if hold_reason is not None else hold_reason_of(lead)
    return LeadDetailOut(
        id=lead.id,
        archived=archive_out(lead),
        hunt_status=hunt_status,
        hunt_outcome_label=hunt_outcome_label,
        hunt_outcome=_lead_hunt_outcome(hunt, hunt_verdicts),
        true_positive_alerts=true_positive_alerts(rows),
        hunt_answer=_lead_hunt_answer(hunt),
        hunt_not_checked=_lead_hunt_gaps(hunt),
        repeats_after_close=repeats_after_close(lead, rows)[0],
        last_repeat_at=_iso(repeats_after_close(lead, rows)[1]),
        status=lead.status,
        formed_at=_iso(lead.formed_at),
        updated_at=_iso(lead.updated_at),
        entities=[list(e) for e in (lead.entities_json or [])],
        kinds=list(lead.kinds_json or []),
        kind_labels=[kind_label(k) for k in (lead.kinds_json or [])],
        weight_at_formation=float(lead.weight_at_formation or 0.0),
        weight_now=round(total, 3),
        weight_by_kind=by_kind,
        scope_count=int(lead.scope_count or 0),
        hunt_id=lead.hunt_id,
        shadow=bool(lead.shadow),
        dismissed_reason=lead.dismissed_reason,
        dismissed_at=_iso(lead.dismissed_at),
        single_signal=bool(lead.single_signal),
        hunt_queued=hunt_is_queued(lead, auto_hunt=auto_hunt, of_campaign=campaign is not None),
        campaign=campaign,
        dismissed_note=lead.dismissed_note,
        dismissed_by=lead.dismissed_by,
        investigation_id=lead.investigation_id,
        investigation_exists=investigation_exists,
        dismiss_reasons=list(DISMISS_REASONS),
        decisions=_decisions_out(lead),
        hold_reason=hold,
        hold_sentence=hold_sentence_of(lead, hold),
        related=list(related or []),
        related_count=len(related or []),
        hunts=list(lead_hunts or []),
        newest_hunt=lead_hunts[0] if lead_hunts else None,
        reopened=lead_reopened(lead),
        analyst_decides=analyst_dismissed(lead),
        promoted_findings=list(promoted_findings or []),
        formed_from_backtest=formed_from_backtest(lead),
        closed_by_hunt_verdicts=closed_on_verdicts(lead),
        hunt_count=hunt_tally[0],
        hunt_threat_count=hunt_tally[1],
        observations=obs,
    )


@router.get("/hunts/leads/{lead_id}", response_model=LeadDetailOut)
async def get_lead(request: Request, lead_id: StoreInt) -> LeadDetailOut:
    """One lead with its timeline and its live weight."""
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    async with request.app.state.db_sessionmaker() as db:
        lead = await leads_store.get(db, lead_id)
        if lead is None:
            raise _lead_not_found(lead_id)
        out = await _lead_detail_from_db(
            db, lead, lead_id, auto_hunt=_auto_hunt(request), settings=request.app.state.settings
        )
    out.related_activity = await related_svc.for_lead(
        request.app.state.db_sessionmaker, lead_id, request.app.state.settings
    )
    return out


def _hand_words(by: str | None) -> str:
    """The hand of a decision on a lead, in the words of the console (personWords.ts)."""
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    if not by or by == "anonymous":
        return "An analyst"
    if by == leads_store.AUTO_HUNT_ACTOR or by.startswith("system:"):
        return "soc-ai"
    return f"API token {by[6:]}" if by.startswith("token:") else by


def _lead_close_sentence(lead: Any) -> str:
    """Who closed the lead, and on what: the first sentence of a refusal.

    The hint names the hand and the reason in words, so the analyst can tell
    their own decision from a colleague's. The console prints the hint, so it
    holds no stored code of a reason.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.webui.chat_actions.views import lead_close_reason  # noqa: PLC0415 - lazy

    if lead is None:
        return "This lead is closed."
    if leads_store.closed_on_verdicts(lead):
        return f"soc-ai closed lead {lead.id} on the verdicts of its hunt."
    if lead.status == "promoted":
        # The store keeps the word "promoted" for two acts. The console names
        # each by its control: "Close the lead" on the verdict of a finding's
        # investigation, and "Open an investigation" (owner, 2026-10-07).
        close = next(
            (d for d in reversed(leads_store.decisions_of(lead)) if d.get("action") == "promoted"),
            {},
        )
        hand = _hand_words(close.get("by"))
        if close.get("reason") == leads_store.PROMOTED_FINDING_REASON:
            return f"{hand} closed lead {lead.id} on the verdict of its investigation."
        return f"{hand} opened investigation {lead.investigation_id} on lead {lead.id}."
    day = f" on {lead.dismissed_at.date().isoformat()}" if lead.dismissed_at else ""
    hand = _hand_words(lead.dismissed_by)
    if lead.dismissed_reason == leads_store.HUNT_CLEAN_REASON:
        # No claim on the result. An older release also closed a lead on a hunt
        # that now reads "No answer" (LEAD_CLOSED_BY_HUNT_NO_ANSWER).
        return f"{hand} closed lead {lead.id}{day}, after its hunt."
    words = lead_close_reason({"status": lead.status, "dismissed_reason": lead.dismissed_reason})
    why = f" Reason: {words[:1].upper()}{words[1:]}." if words else ""
    return f"{hand} dismissed lead {lead.id}{day}.{why}"


def _lead_is_closed(lead: Any, verb: str) -> HTTPException:
    """The 409 a closed lead answers a start with. It names the close and the way back.

    A dismissal is a decision. Starting work on a dismissed lead silently would
    lose it.
    """
    was = _lead_close_sentence(lead)
    return api_error(409, "lead_is_closed", f"{was} Reopen it before you {verb} it.")


@router.post("/hunts/leads/{lead_id}/dismiss", response_model=LeadDetailOut)
async def dismiss_lead(request: Request, lead_id: StoreInt, body: LeadDismissIn) -> LeadDetailOut:
    """Close the lead with a reason. The reason is required.

    A second dismissal answers 200 and changes nothing. The analyst clicked a
    button that was already true, and a 409 there teaches them to distrust the
    button.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        existing = await leads_store.get(db, lead_id)
        if existing is not None and existing.status == "dismissed":
            # The same read as the detail route, so the second click answers
            # with the same body as the first.
            return await _lead_detail_from_db(
                db,
                existing,
                lead_id,
                auto_hunt=_auto_hunt(request),
                settings=request.app.state.settings,
            )
        try:
            await leads_store.dismiss(db, lead_id, reason=body.reason, note=body.note, by=by)
        except ValueError as exc:
            raise api_error(
                422,
                "unknown_dismiss_reason",
                f"'{body.reason}' is not a dismissal reason. "
                f"Use one of: {', '.join(leads_store.DISMISS_REASONS)}.",
            ) from exc
        except LookupError as exc:
            raise _lead_not_found(lead_id) from exc
        lead = await leads_store.get(db, lead_id)
        return await _lead_detail_from_db(
            db, lead, lead_id, auto_hunt=_auto_hunt(request), settings=request.app.state.settings
        )


@router.post("/hunts/leads/{lead_id}/hunt")
async def hunt_lead(
    request: Request, lead_id: StoreInt, settings: Settings = Depends(get_settings_dep)
) -> dict[str, str]:
    """Start a hunt from the lead.

    A second call while that hunt runs returns the same hunt. A call after it
    has finished starts another one, which is Hunt again on the lead page.

    The body of the start lives in :mod:`soc_ai.hunting.lead_hunt`, because the
    auto-hunt loop starts the same hunt. This route turns the refusals into
    HTTP and does nothing else.
    """
    from soc_ai.hunting import lead_hunt  # noqa: PLC0415 - lazy

    started_by = await identify_caller(request)
    try:
        out = await lead_hunt.start_lead_hunt(
            request.app.state, lead_id=lead_id, started_by=started_by
        )
    except lead_hunt.LeadHuntRefused as exc:
        if exc.reason == "lead_not_found":
            raise _lead_not_found(lead_id) from exc
        if exc.reason == "lead_is_closed":
            raise _lead_is_closed(exc.lead, "hunt") from exc
        raise _could_not_start() from exc
    if out.existing:
        return {"hunt_id": out.hunt_id, "existing": "true"}
    return {"hunt_id": out.hunt_id}


@router.post("/hunts/leads/{lead_id}/promote")
async def promote_lead(
    request: Request,
    lead_id: StoreInt,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> dict[str, str]:
    """Start an investigation of the lead's hunt.

    The lead is hunted first and the investigation reads the hunt: its
    objective, its findings, every document they cite and the lead's own
    observations. A lead with no finished hunt is refused, because an
    investigation of one document answers a smaller question than the one the
    lead asks.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    started_by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        lead = await leads_store.get(db, lead_id)
        if lead is None:
            raise _lead_not_found(lead_id)
        # The second click on a promoted lead lands on its investigation. A
        # reopened lead keeps the id as history and is open to decide again,
        # so the id alone is not the answer: read it only while the
        # promotion stands. Promoting again writes the new id over it.
        if lead.investigation_id and lead.status == "promoted":
            return {"investigation_id": lead.investigation_id, "existing": "true"}
        if lead.status in leads_store.CLOSED_STATUSES:
            raise _lead_is_closed(lead, "open an investigation on")
        rows = await leads_store.timeline(db, lead_id)
        hunt = await db.get(Hunt, lead.hunt_id) if lead.hunt_id else None
        # Related leads, when the lead payload carries them. Fail-soft: the
        # panel is context for the hunt, never a reason to refuse a promotion.
        related: list[dict[str, Any]] = []
        try:
            detail_out = await _lead_detail_from_db(db, lead, lead_id)
            related = [
                r.model_dump() if hasattr(r, "model_dump") else dict(r)
                for r in (getattr(detail_out, "related", None) or [])
            ]
        except Exception:
            _LOGGER.exception("related leads unavailable for lead %s", lead_id)
    if hunt is None or hunt.status != "complete":
        # D1 starts a hunt as soon as a lead forms, so this is the rare path:
        # the loop is off, or behind, or the hunt is still running.
        raise api_error(
            409,
            "lead_not_hunted",
            (
                "The hunt is still running. The investigation reads the hunt's findings."
                if hunt is not None and hunt.status == "running"
                else "Hunt this lead first. The investigation reads the hunt's findings."
            ),
        )
    subject = await _hunt_subject_for(
        request,
        settings=settings,
        elastic=elastic,
        hunt_id=hunt.id,
        lead_id=lead_id,
        related_leads=related,
    )
    if not subject.documents:
        # Refused before any further grid call. An investigation with no cited
        # document spends a model call and lands a verdict on nothing.
        raise api_error(
            422,
            "no_citations",
            "This lead's hunt and observations cite no documents. Hunt it again to record them.",
        )
    hosts = [
        str(e[1])
        for e in (lead.entities_json or [])
        if isinstance(e, (list, tuple)) and len(e) == 2
    ]
    # The title names the host with its address (review 2 E3).
    async with request.app.state.db_sessionmaker() as db:
        lead_title = (await leads_store.lead_titles(db, [lead], settings)).get(int(lead.id))
    inv_id = await _start_promotion(
        request,
        settings=settings,
        elastic=elastic,
        started_by=started_by,
        title=lead_title or f"Lead {lead_id} on {', '.join(hosts) or 'an entity'}",
        detail=" ".join((o.summary or "") for o in rows[:6]),
        hosts=hosts,
        citations=subject.document_ids,
        kind="lead",
        hunt_id=hunt.id,
        finding_ordinal=None,
        subject=subject,
        focus_origin="lead",
        is_synth_eval=False,
    )
    async with request.app.state.db_sessionmaker() as db:
        try:
            await leads_store.mark_promoted(db, lead_id, investigation_id=inv_id, by=started_by)
        except ValueError as exc:
            # The lead closed while the console was starting the investigation.
            lead = await leads_store.get(db, lead_id)
            raise _lead_is_closed(lead, "open an investigation on") from exc
    return {"investigation_id": inv_id}


@router.post("/hunts/leads/{lead_id}/reopen", response_model=LeadDetailOut)
async def reopen_lead(request: Request, lead_id: StoreInt) -> LeadDetailOut:
    """Put a closed lead back to open. The dismissal moves to the history.

    A dismissal is reversible. The reason, the note, the hand and the time of
    the dismissal stay in the lead's decisions, so the page shows it as a
    timeline event. The current dismissal fields are cleared.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        try:
            lead = await leads_store.reopen(db, lead_id, by)
        except LookupError as exc:
            raise _lead_not_found(lead_id) from exc
        return await _lead_detail_from_db(
            db, lead, lead_id, auto_hunt=_auto_hunt(request), settings=request.app.state.settings
        )


class ObservationDismissOut(BaseModel):
    """One observation an analyst marked benign."""

    id: int
    dismissed_reason: str
    dismissed_note: str | None = None
    dismissed_by: str
    dismissed_at: str | None = None


@router.post("/hunts/observations/{observation_id}/benign", response_model=ObservationDismissOut)
async def mark_observation_benign(
    request: Request, observation_id: StoreInt, body: LeadDismissIn
) -> ObservationDismissOut:
    """Mark one observation benign, with a reason from the dismissal list.

    A live hit offered only "Hunt this entity". Five hits of one analytic were
    Windows updates, and the analyst had no way to say so on the hit. The
    observation then counts toward no lead. A second mark answers with the
    first one.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        try:
            row = await leads_store.dismiss_observation(
                db, observation_id, reason=body.reason, note=body.note, by=by
            )
        except ValueError as exc:
            raise api_error(
                422,
                "unknown_dismiss_reason",
                f"'{body.reason}' is not a dismissal reason. "
                f"Use one of: {', '.join(leads_store.DISMISS_REASONS)}.",
            ) from exc
        except LookupError as exc:
            raise api_error(
                404,
                "observation_not_found",
                f"No observation has the id {observation_id}. The Hunts page lists the hits.",
            ) from exc
    return ObservationDismissOut(
        id=row.id,
        dismissed_reason=str(row.dismissed_reason),
        dismissed_note=row.dismissed_note,
        dismissed_by=str(row.dismissed_by),
        dismissed_at=_iso(row.dismissed_at),
    )


class LeadInvestigationIn(BaseModel):
    """The investigation of a promoted hunt finding that an answer names."""

    investigation_id: str = Field(min_length=1, max_length=32)


async def _finding_investigation(db: Any, lead: Any, investigation_id: str) -> Any:
    """The investigation of a finding promoted from a hunt on this lead, or a 422.

    Only an investigation of this lead's own evidence can close it. Any other id
    is a wrong link, and closing a lead on it would record a false promotion.
    """
    inv = await db.get(Investigation, investigation_id)
    hunt = await db.get(Hunt, inv.hunt_id) if inv is not None and inv.hunt_id else None
    on_lead = hunt is not None and (hunt.lead_id == lead.id or hunt.id == lead.hunt_id)
    if inv is None or inv.finding_ordinal is None or not on_lead:
        raise api_error(
            422,
            "not_this_lead",
            f"Investigation {investigation_id} is not the investigation of a finding from a "
            f"hunt on lead {lead.id}. The lead page lists those investigations.",
        )
    return inv


@router.post("/hunts/leads/{lead_id}/close-promoted", response_model=LeadDetailOut)
async def close_lead_as_promoted(
    request: Request, lead_id: StoreInt, body: LeadInvestigationIn
) -> LeadDetailOut:
    """Close the lead as promoted on the verdict of a promoted hunt finding.

    An analyst promoted a finding of the lead's hunt, and its investigation
    reached a verdict. The lead stayed open and in Needs you, so a second
    analyst could promote the lead and start a second investigation of the
    same evidence. This closes the lead and names that investigation.

    A second call answers with the lead as it stands.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        lead = await leads_store.get(db, lead_id)
        if lead is None:
            raise _lead_not_found(lead_id)
        if lead.status == "promoted" and lead.investigation_id == body.investigation_id:
            return await _lead_detail_from_db(
                db,
                lead,
                lead_id,
                auto_hunt=_auto_hunt(request),
                settings=request.app.state.settings,
            )
        if lead.status in leads_store.CLOSED_STATUSES:
            raise _lead_is_closed(lead, "close")
        await _finding_investigation(db, lead, body.investigation_id)
        try:
            await leads_store.mark_promoted(
                db,
                lead_id,
                investigation_id=body.investigation_id,
                by=by,
                reason=leads_store.PROMOTED_FINDING_REASON,
            )
        except ValueError as exc:
            raise _lead_is_closed(await leads_store.get(db, lead_id), "close") from exc
        lead = await leads_store.get(db, lead_id)
        return await _lead_detail_from_db(
            db, lead, lead_id, auto_hunt=_auto_hunt(request), settings=request.app.state.settings
        )


@router.post("/hunts/leads/{lead_id}/keep-open", response_model=LeadDetailOut)
async def keep_lead_open(
    request: Request, lead_id: StoreInt, body: LeadInvestigationIn
) -> LeadDetailOut:
    """Keep the lead open over the verdict of a promoted hunt finding.

    The answer is recorded, so the lead page does not ask again about the
    same investigation. The lead keeps its status.
    """
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    by = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        lead = await leads_store.get(db, lead_id)
        if lead is None:
            raise _lead_not_found(lead_id)
        if lead.status in leads_store.CLOSED_STATUSES:
            raise api_error(
                409,
                "lead_is_closed",
                f"{_lead_close_sentence(lead)} Only an open lead can stay open.",
            )
        await _finding_investigation(db, lead, body.investigation_id)
        lead = await leads_store.keep_open(
            db, lead_id, investigation_id=body.investigation_id, by=by
        )
        return await _lead_detail_from_db(
            db, lead, lead_id, auto_hunt=_auto_hunt(request), settings=request.app.state.settings
        )


# ---------------------------------------------------------------------------
# Lead quality — the rule is instrumented, not moved
# ---------------------------------------------------------------------------

# The one sentence the block states, built from the constants themselves so
# the page cannot say one number while the rule uses another.
LEAD_QUALITY_NOTE = "A threshold moves only on a week of data."

# The label for a lead whose row carries no observation types.
NO_TYPES_RECORDED = "none recorded"
# The label for a dismissal with no reason on the row. The store demands a
# reason, so this counts the rows that predate it.
NO_REASON_RECORDED = "not_recorded"


def _lead_rule_sentence() -> str:
    """The formation rule in one sentence, read off the constants that decide it."""
    from soc_ai.hunting.leads import SINGLE_SIGNAL_THRESHOLD  # noqa: PLC0415 - lazy
    from soc_ai.hunting.weight import DEFAULT_LEAD_THRESHOLD  # noqa: PLC0415 - lazy

    return (
        f"A lead forms in three cases. Two or more types reach a weight of "
        f"{DEFAULT_LEAD_THRESHOLD}. One finding has no benign baseline. One type repeats to a "
        f"weight of {SINGLE_SIGNAL_THRESHOLD}."
    )


class LeadQualityWeekOut(BaseModel):
    """One ISO week of lead outcomes."""

    week: str
    formed: int = 0
    hunted: int = 0
    threat: int = 0
    promoted: int = 0
    # Leads the settle rule closed because their hunt found no threat. Counted
    # apart from the dismissals: a closure in the rule's hand is not a lesson
    # an analyst taught, and the sharpening loop reads only the lessons.
    closed_by_hunt: int = 0
    # Reason to count, for the reasons that occurred. A reason nobody gave is
    # absent rather than zero.
    dismissed: dict[str, int] = {}


class LeadQualityTypesOut(BaseModel):
    """One observation-type pair, and what the leads it formed came to."""

    types: str
    formed: int = 0
    dismissed: int = 0
    closed_by_hunt: int = 0
    threat: int = 0


class LeadQualityOut(BaseModel):
    """The lead rule, and what it did over the last few weeks."""

    weeks: list[LeadQualityWeekOut]
    by_types: list[LeadQualityTypesOut]
    rule: str
    note: str


def _iso_week(at: datetime) -> str:
    """``2026-W38``. The ISO year, which is not always the calendar year."""
    year, week, _weekday = at.isocalendar()
    return f"{year}-W{week:02d}"


def _types_label(kinds: Any) -> str:
    """The observation types that formed a lead, sorted and joined with ``+``.

    Sorted, so ``off_hours`` then ``analytic_match`` and the reverse are one
    pair. The analyst reads which combinations produce threats and which
    produce dismissals, which is the whole point of the breakdown.
    """
    values = sorted({str(k) for k in (kinds or []) if str(k)})
    return "+".join(values) if values else NO_TYPES_RECORDED


async def lead_quality(db: Any, *, weeks: int = 4, now: datetime | None = None) -> LeadQualityOut:
    """What the lead rule produced, per ISO week and per observation-type pair.

    A threat finding is the hunt outcome the Hunts page paints as "Threat
    findings", read from :func:`_hunt_outcome`, so the number here and the
    label there can never disagree.

    Weeks are newest first, and a week with no leads is still a row: an empty
    week is a measurement, and dropping it would make a quiet week look like a
    week that was never swept.
    """
    from soc_ai.store.leads import AUTO_HUNT_ACTOR, DISMISS_REASONS  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Lead  # noqa: PLC0415 - lazy

    weeks = max(1, min(int(weeks), 26))
    at = now or datetime.now(UTC)
    if at.tzinfo is not None:
        at = at.replace(tzinfo=None)
    this_monday = datetime.combine(at.date() - timedelta(days=at.date().isoweekday() - 1), time.min)
    start = this_monday - timedelta(weeks=weeks - 1)

    rows = list(
        (
            await db.scalars(
                select(Lead).where(Lead.formed_at >= start).order_by(Lead.formed_at.desc())
            )
        ).all()
    )
    hunt_ids = [str(lead.hunt_id) for lead in rows if lead.hunt_id]
    hunts_by_id: dict[str, Hunt] = {}
    if hunt_ids:
        hunts_by_id = {
            h.id: h for h in (await db.scalars(select(Hunt).where(Hunt.id.in_(hunt_ids)))).all()
        }

    def a_threat(lead: Any) -> bool:
        hunt = hunts_by_id.get(str(lead.hunt_id or ""))
        if hunt is None:
            return False
        status = _HUNT_STATUS.get(hunt.status, "error")
        _threats, outcome = _hunt_outcome(status, (_hunt_report(hunt).get("findings") or []))
        return outcome == "threats"

    labels = [_iso_week(this_monday - timedelta(weeks=i)) for i in range(weeks)]
    by_week: dict[str, LeadQualityWeekOut] = {
        label: LeadQualityWeekOut(week=label) for label in labels
    }
    by_types: dict[str, LeadQualityTypesOut] = {}

    for lead in rows:
        week = by_week.get(_iso_week(lead.formed_at))
        pair = _types_label(lead.kinds_json)
        types = by_types.setdefault(pair, LeadQualityTypesOut(types=pair))
        types.formed += 1
        if week is not None:
            week.formed += 1
        if lead.hunt_id and week is not None:
            week.hunted += 1
        if a_threat(lead):
            types.threat += 1
            if week is not None:
                week.threat += 1
        if lead.status == "promoted" and week is not None:
            week.promoted += 1
        if lead.status == "dismissed" and lead.dismissed_by == AUTO_HUNT_ACTOR:
            types.closed_by_hunt += 1
            if week is not None:
                week.closed_by_hunt += 1
        elif lead.status == "dismissed":
            types.dismissed += 1
            reason = str(lead.dismissed_reason or NO_REASON_RECORDED)
            if week is not None:
                week.dismissed[reason] = week.dismissed.get(reason, 0) + 1

    order = {reason: i for i, reason in enumerate(DISMISS_REASONS)}
    for week_row in by_week.values():
        week_row.dismissed = dict(
            sorted(week_row.dismissed.items(), key=lambda kv: (order.get(kv[0], 99), kv[0]))
        )

    return LeadQualityOut(
        weeks=[by_week[label] for label in labels],
        by_types=sorted(by_types.values(), key=lambda t: (-t.formed, t.types)),
        rule=_lead_rule_sentence(),
        note=LEAD_QUALITY_NOTE,
    )


@router.get("/leads/quality", response_model=LeadQualityOut)
async def get_lead_quality(request: Request, weeks: StoreInt = 4) -> LeadQualityOut:
    """The lead rule and what it produced, for the Analytics tab and the CLI.

    The block states the rule and the noise floor beside the numbers. A
    threshold that moves on one day of data moves on noise: the detection
    work measured a band of plus or minus 0.20 at a single batch.
    """
    async with request.app.state.db_sessionmaker() as db:
        return await lead_quality(db, weeks=weeks)
