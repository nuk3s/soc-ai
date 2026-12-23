"""Draft-detection routes (1.3 slice 3, Task 5): export-only, flag-gated.

Two POST routes let an analyst draft a Sigma detection rule (plus its OQL
would-have-fired dry run) from a confirmed hunt finding — one keyed off a
hunt id + finding ordinal directly, one off a promoted hunt-kind
investigation. Both are READ + draft only: no persistence, no Security Onion
write, no new ``WRITE_TOOL``. The drafted, validated
:class:`~soc_ai.detection.models.SigmaDraft` is returned inline for the
review pane; export (copy/download) happens client-side.

Gated behind ``settings.sigma_authoring_enabled`` (default off — see
:attr:`soc_ai.config.Settings.sigma_authoring_enabled`); the gated-off shape
mirrors ``crawl_page``'s disabled-tool refusal, applied at the route instead
of inside a tool. Route guards (hunt/finding lookup, ordinal bounds, the
running/complete status checks, the ES-timeout wrapper) mirror
``soc_ai.api.webui.routes_hunts.promote_finding``.

Confirm-first doctrine (owner-approved, STRICT): a detection may be drafted
ONLY from a finding whose promoted investigation completed with a
``true_positive`` verdict. Both routes enforce it — the hunt-finding route
looks up the finding's latest promotion
(:func:`soc_ai.store.investigations.latest_for_finding`), the
investigation route checks the investigation's own verdict — and refuse
anything else with a 409 ``not_confirmed_true_positive``.

Grounding: the drafter has no tools and never reads the grid, so its
evidence must carry the OBSERVED discriminating field values or the rule's
values are invented. Before drafting, the shared pipeline resolves the
finding's first few citations to real ES documents (full ``_source``,
bounded at :data:`_MAX_CITED_DOCS`) and folds their non-null notable fields
into the evidence string. A finding whose citations resolve to nothing on
the grid is refused with the same 422 ``no_promotable_evidence`` shape
``promote_finding`` uses. The first cited event's ``@timestamp`` also
anchors the would-have-fired dry-run window on when the activity happened,
not on now.

Egress: a hunt finding's evidence carries REAL internal IPs/hostnames
(``Hunt.report`` is desanitized before persistence), and
:func:`~soc_ai.detection.drafter.draft_detection` has no gateway-level
redaction of its own — this route is the only place that decides whether the
analyst-model call is guarded. When ``settings.analyst_cloud_redaction is
True``, both routes build an :class:`~soc_ai.agent.egress_guard.EgressGuard`
(reusing ``runbook_promotion._build_guard`` — same helper, same effective
internal-identifier set) while the DB session is still open, and pass it
into :func:`draft_detection`. The evidence string (cited-event field values
included) is part of the composed prompt, so it rides the guard's full
sanitize → residue-sweep → desanitize round trip. A fail-closed residue leak
(:class:`~soc_ai.agent.egress_guard.EgressResidueError`) is mapped to a 502
``egress_blocked`` response, mirroring
``soc_ai.api.webui.routes_runbooks.promote_runbook``.
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import yaml
from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field
from pydantic_ai.exceptions import AgentRunError
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.agent.egress_guard import EgressGuard, EgressResidueError, claim_host_identifiers
from soc_ai.api.bounds import StoreInt
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.security import identify_caller
from soc_ai.api.webui._shared import router
from soc_ai.api.webui.routes_alerts import _es_api_error_http, _grid_unavailable
from soc_ai.api.webui.routes_hunts import _ID_SHAPED, _hunt_report
from soc_ai.config import Settings
from soc_ai.detection.analytic_drafter import draft_analytic
from soc_ai.detection.analytic_models import (
    AnalyticDraft,
    AnalyticDraftOut,
    DraftReview,
    Generalization,
)
from soc_ai.detection.drafter import draft_detection
from soc_ai.detection.models import DryRunResult, SigmaDraft
from soc_ai.detection.untrusted import neutralize_untrusted
from soc_ai.detection.validators import (
    dry_run_detection,
    generalization_pins,
    validate_sigma_yaml,
)
from soc_ai.hunting.catalog_tiers import effective_catalog
from soc_ai.hunting.draft_review import alert_rule_repeats, logic_sentence, source_sentence
from soc_ai.hunting.execute import count_cited_matches, run_spec
from soc_ai.hunting.spec import HuntSpec, parse_spec
from soc_ai.so_client import id_lookup
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.so_client.fields import get_dotted
from soc_ai.store import analytics as analytics_store
from soc_ai.store import document_spans
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import Hunt, Investigation
from soc_ai.webui.runbook_promotion import _build_guard

_LOGGER = logging.getLogger(__name__)

# Citation-resolution bound: full ``_source`` is fetched for at most this many
# cited docs — enough to ground the drafter and anchor the dry-run window,
# small enough that fetching whole documents stays cheap.
_MAX_CITED_DOCS = 5

# Citation ids listed verbatim in the evidence string before eliding the rest.
_MAX_CITED_IDS_LISTED = 20

# Per-value render cap in the evidence string (a runaway field value must not
# blow up the drafter's prompt). Every untrusted splice below also goes
# through neutralize_untrusted (2026-08-25 audit, M1): control characters are
# escaped so a hostile value with an embedded newline cannot break out of its
# ``- id: path=value`` list item and render injected sentences as their own
# lines inside the drafter's ground-truth block.
_MAX_VALUE_CHARS = 120

# Dotted paths surfaced (when non-null) from each resolved cited doc — the
# OBSERVED discriminating values the drafter is told to key the rule on.
# ECS names first, ``zeek.*`` fallbacks after, mirroring the coalesce order
# in :mod:`soc_ai.so_client.fields`.
_OBSERVED_FIELDS: tuple[str, ...] = (
    "event.dataset",
    "event.action",
    "rule.name",
    "network.transport",
    "network.protocol",
    "source.ip",
    "source.port",
    "destination.ip",
    "destination.port",
    "dns.query.name",
    "dns.question.name",
    "zeek.dns.query",
    "dce_rpc.operation",
    "zeek.dce_rpc.operation",
    "zeek.dce_rpc.endpoint",
    "http.request.method",
    "url.original",
    "process.name",
    "user.name",
    "host.name",
    # The Windows event fields the role-scoped identity analytics read. A rule
    # drafted from one of their findings keys on these: the event code, the
    # provider and the discriminating value.
    "event.code",
    "event.provider",
    "winlog.channel",
    "winlog.event_data.SubjectUserName",
    "winlog.event_data.TargetUserName",
    "winlog.event_data.SubCategory",
    "winlog.event_data.AuditPolicyChangesDescription",
    "winlog.event_data.threat_name",
    "winlog.event_data.Severity Name",
    "winlog.event_data.Action Name",
)

_NOT_CONFIRMED_DETAIL: dict[str, str] = {
    "reason": "not_confirmed_true_positive",
    "hint": (
        "Investigate and confirm this finding as a true positive before drafting a detection."
    ),
}


def _require_sigma_authoring(settings: Settings) -> None:
    """403 in the gated-off shape when the detection bridge is disabled.

    Mirrors ``crawl_page``'s disabled-tool refusal (``settings.crawl4ai_enabled``
    check), applied at the route boundary rather than inside a tool.
    """
    if not settings.sigma_authoring_enabled:
        raise HTTPException(
            status_code=403,
            detail={
                "reason": "sigma_authoring_disabled",
                "hint": "Enable it in the config console.",
            },
        )


def _citation_ids(finding: dict[str, Any]) -> list[str]:
    """The finding's citation ids coerced to str, order preserved.

    Same don't-trust-stored-JSON coercion ``promote_finding`` applies: report
    JSON is not schema-enforced, so a stray int/None in ``citations`` must not
    TypeError downstream.
    """
    citations = finding.get("citations")
    if not isinstance(citations, list):
        return []
    return [str(c) for c in citations if isinstance(c, (str, int))]


def _cited_ids(citations: list[str]) -> list[str]:
    """The id-shaped citations that :func:`_resolve_cited_docs` reads, in order."""
    return [c for c in citations if _ID_SHAPED.match(c)][:_MAX_CITED_DOCS]


async def _cited_times(
    db: AsyncSession, hunt: Hunt, finding: dict[str, Any]
) -> document_spans.CitedTimes:
    """The known times of the citations of ``finding``: the store time of each first.

    Then the span of the lead observation that cites it, then the span of
    the hunt (:func:`soc_ai.store.document_spans.cited_spans`). The draft
    read each citation around the start of the hunt only. A lead hunt that
    cites a document more than 30 days older than its start then fell to the
    search with no window, and the draft answered 503 on the range (round 3
    of review 2026-12-12).
    """
    return await document_spans.cited_spans(db, _cited_ids(_citation_ids(finding)), hunt=hunt)


async def _resolve_cited_docs(
    elastic: ElasticClient,
    settings: Settings,
    citations: list[str],
    *,
    at: datetime | None = None,
    cited: document_spans.CitedTimes | None = None,
) -> list[dict[str, Any]]:
    """Resolve the finding's first few ID-shaped citations to real ES docs.

    Bounded at :data:`_MAX_CITED_DOCS` ids — few enough that fetching full
    ``_source`` per doc is fine. Citation order is preserved; ids that don't
    resolve are simply absent from the result.

    ``at`` is the time of the hunt. The lookup searches a window around it
    (:mod:`soc_ai.so_client.id_lookup`). The time is a hint: a lead hunt can
    cite a document of its lead that is older than both windows, so an id
    that they miss is searched with no window too (review 2026-12-12).
    ``cited`` comes before ``at`` (:func:`_cited_times`). A store time is the
    time of the document, so it is no hint.
    """
    ids = _cited_ids(citations)
    if not ids:
        return []
    times: id_lookup.Times = at
    hint: bool | set[str] = True
    if cited is not None:
        times, hint = cited.of(ids)
    lookup = await id_lookup.find_ids(
        elastic, settings.events_index_pattern, ids, times=times, hint=hint
    )
    hits = [h for h in (lookup.hits or []) if isinstance(h, dict)]
    by_id = {h.get("_id"): h for h in hits}
    return [by_id[i] for i in ids if i in by_id]


def _observed_values(doc: dict[str, Any]) -> list[str]:
    """Non-null notable field values of one cited doc, as ``path=value`` parts.

    Field values are ATTACKER-CONTROLLABLE telemetry: each is neutralized
    (control characters escaped, fence punctuation defused, capped at
    :data:`_MAX_VALUE_CHARS`) so it stays confined to its list item — see the
    module note on M1.
    """
    source = doc.get("_source")
    if not isinstance(source, dict):
        return []
    parts: list[str] = []
    for path in _OBSERVED_FIELDS:
        value = get_dotted(source, path)
        if value is None or value in ("", [], {}):
            continue
        rendered = neutralize_untrusted(str(value), cap=_MAX_VALUE_CHARS)
        parts.append(f"{path}={rendered}")
    return parts


def _cited_time_anchor(cited_docs: list[dict[str, Any]]) -> datetime | None:
    """``@timestamp`` of the first cited doc carrying a parseable one.

    Anchors the would-have-fired dry-run window on when the cited activity
    actually happened instead of on now — a hunt over last month's telemetry
    must not dry-run against an empty "past 30 days from today".
    """
    for doc in cited_docs:
        source = doc.get("_source")
        if not isinstance(source, dict):
            continue
        raw = source.get("@timestamp")
        if not isinstance(raw, str) or not raw:
            continue
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            continue
    return None


def _teach_drafter_guard(
    guard: EgressGuard | None, finding: dict[str, Any], cited_docs: list[dict[str, Any]]
) -> None:
    """Teach the egress guard the names of a finding and its cited documents.

    The evidence text writes each field as ``host.name=filesrv``, and the
    finding names its hosts in prose. The guard reads both as text, where no
    field role marks a name (finding N3 of the recheck). It learns them from
    the structure first.
    """
    if not isinstance(guard, EgressGuard):
        return
    hosts = claim_host_identifiers(finding.get("hosts"))
    if hosts:
        guard.learn(hosts)
    sources = [d["_source"] for d in cited_docs if isinstance(d.get("_source"), dict)]
    if sources:
        guard.learn(sources)


def _build_evidence(finding: dict[str, Any], cited_docs: list[dict[str, Any]]) -> str:
    """Format one hunt finding's own fields + resolved citations as the
    drafter's grounding evidence string.

    The finding's ``title``/``detail``/``hosts`` are folded into the drafter's
    prompt separately (:func:`soc_ai.detection.drafter._build_draft_prompt`);
    this adds severity, category, the citation ids (capped at
    :data:`_MAX_CITED_IDS_LISTED`, with an "… and N more" elision), and — the
    part that grounds the rule — the OBSERVED field values read from the
    resolved cited documents themselves.

    Everything spliced here is untrusted (report JSON is not schema-enforced;
    cited-doc values and ids come off the grid), so every piece rides through
    :func:`neutralize_untrusted` — a value cannot start a line of its own.
    """
    lines: list[str] = []
    severity = finding.get("severity")
    if severity:
        lines.append(f"Severity: {neutralize_untrusted(str(severity), cap=_MAX_VALUE_CHARS)}")
    category = finding.get("category")
    if category:
        lines.append(f"Category: {neutralize_untrusted(str(category), cap=_MAX_VALUE_CHARS)}")
    cite_ids = _citation_ids(finding)
    if cite_ids:
        listed = [
            neutralize_untrusted(c, cap=_MAX_VALUE_CHARS) for c in cite_ids[:_MAX_CITED_IDS_LISTED]
        ]
        suffix = f", and {len(cite_ids) - len(listed)} more" if len(cite_ids) > len(listed) else ""
        lines.append("Cited evidence (ES document ids): " + ", ".join(listed) + suffix)
    else:
        lines.append("No cited evidence ids on this finding.")
    if cited_docs:
        lines.append("")
        lines.append(
            "Observed field values from the cited events "
            "(ground truth — key the rule on these, never on invented values):"
        )
        for doc in cited_docs:
            parts = _observed_values(doc)
            rendered = "; ".join(parts) if parts else "(no notable field values)"
            doc_id = neutralize_untrusted(str(doc.get("_id")), cap=_MAX_VALUE_CHARS)
            lines.append(f"- {doc_id}: {rendered}")
    return "\n".join(lines)


def _stamp_provenance(
    draft: SigmaDraft, *, hunt_id: str, ordinal: int, investigation_id: str | None
) -> SigmaDraft:
    """Deterministically stamp the drafted rule's YAML with its origin.

    Server-side, never model-authored: a leading ``#`` comment naming the hunt
    + finding (+ investigation when known) and a Sigma ``author: soc-ai`` key
    (appended at top level, only when the YAML parses to a mapping without
    one), so the exported ``.yml`` carries where it came from. A comment can
    never change how YAML parses; the appended ``author`` key is re-checked by
    the caller's re-validation.
    """
    comment = f"# drafted by soc-ai from hunt {hunt_id} finding {ordinal}"
    if investigation_id:
        comment += f" (investigation {investigation_id})"
    lines = [comment, draft.sigma_yaml.rstrip("\n")]
    try:
        doc = yaml.safe_load(draft.sigma_yaml)
    except yaml.YAMLError:
        doc = None
    if isinstance(doc, dict) and "author" not in doc:
        lines.append("author: soc-ai")
    return draft.model_copy(update={"sigma_yaml": "\n".join(lines) + "\n"})


def _provenanced(
    draft: SigmaDraft, *, hunt_id: str, ordinal: int, investigation_id: str | None
) -> SigmaDraft:
    """Stamp provenance, then re-validate so ``schema_ok`` reflects the final
    exported YAML. If (pathologically) the appended ``author`` key breaks a
    previously-valid rule, fall back to the untouched draft rather than
    downgrade it — provenance must never cost validity.
    """
    stamped = validate_sigma_yaml(
        _stamp_provenance(
            draft, hunt_id=hunt_id, ordinal=ordinal, investigation_id=investigation_id
        )
    )
    if stamped.schema_ok is False and draft.schema_ok is not False:
        return draft
    return stamped


async def _drafted_detection(
    settings: Settings,
    elastic: ElasticClient,
    finding: dict[str, Any],
    *,
    guard: EgressGuard | None,
    hunt_id: str,
    ordinal: int,
    investigation_id: str | None,
    at: datetime | None = None,
    cited: document_spans.CitedTimes | None = None,
) -> SigmaDraft:
    """The shared resolve-evidence → draft → validate → stamp → dry-run
    pipeline both routes run.

    ``guard`` is threaded straight into :func:`draft_detection` — the caller
    (each route, below) already decided whether redaction applies and built
    it while its DB session was open; this function only round-trips it.
    :class:`~soc_ai.agent.egress_guard.EgressResidueError` (fail-closed
    redaction blocked the outbound prompt — the model was never called) is
    mapped to a 502 ``egress_blocked``, mirroring
    ``soc_ai.api.webui.routes_runbooks.promote_runbook``: the leaked COUNT is
    reported, never the values.

    The two grid touches (citation resolution, the dry run) are each wrapped
    in the ``webui_grid_timeout_s`` budget + ES-error mapping (same shape
    ``promote_finding`` wraps its own ES call in). The analyst-model call has
    its OWN wall-clock budget (``sigma_draft_timeout_s`` — deliberately below
    the SPA's client draft timeout, so a slow draft gets an honest 504 back
    before the client aborts and the server's work is discarded) and its own
    error map: a timeout is a 504 ``draft_timeout``; a transport/gateway
    failure or retry exhaustion (httpx errors, pydantic-ai's
    :class:`AgentRunError` family) is a 502 ``draft_model_unavailable`` —
    never a bare 500.
    """
    citations = _citation_ids(finding)
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            cited_docs = await _resolve_cited_docs(elastic, settings, citations, at=at, cited=cited)
    except (TimeoutError, TransportError) as exc:
        raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc
    if not cited_docs:
        raise HTTPException(
            status_code=422,
            detail={
                "reason": "no_promotable_evidence",
                "hint": (
                    "None of the finding's citations resolve to an event on the "
                    "grid. There is no observed evidence to ground a detection on."
                ),
            },
        )
    evidence = _build_evidence(finding, cited_docs)
    _teach_drafter_guard(guard, finding, cited_docs)
    time_anchor = _cited_time_anchor(cited_docs)

    try:
        async with asyncio.timeout(settings.sigma_draft_timeout_s):
            draft = await draft_detection(settings, finding=finding, evidence=evidence, guard=guard)
    except EgressResidueError as exc:
        raise HTTPException(
            status_code=502,
            detail={"reason": "egress_blocked", "leaked_count": len(exc.leaked)},
        ) from exc
    except TimeoutError as exc:
        raise HTTPException(
            status_code=504,
            detail={
                "reason": "draft_timeout",
                "hint": "Drafting the rule ran out of time. Try again.",
            },
        ) from exc
    except (httpx.HTTPError, AgentRunError) as exc:
        raise HTTPException(
            status_code=502,
            detail={
                "reason": "draft_model_unavailable",
                "hint": "The analyst model could not be reached or did not answer. Try again.",
            },
        ) from exc

    draft = validate_sigma_yaml(draft)
    draft = _provenanced(draft, hunt_id=hunt_id, ordinal=ordinal, investigation_id=investigation_id)
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            draft = await dry_run_detection(
                draft, elastic=elastic, settings=settings, time_anchor=time_anchor
            )
    except (TimeoutError, TransportError) as exc:
        raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc
    return draft


async def _guard_for(db: AsyncSession, settings: Settings) -> EgressGuard | None:
    """Build the egress guard iff cloud redaction is on, else ``None``.

    ``is True`` (not truthiness) so a non-Settings test double can never flip
    redaction on — the same guard-rail ``draft_runbook_for_rule`` uses. Must
    be called while *db* (the caller's open session) is still alive —
    ``_build_guard`` resolves the deployment's effective internal-identifier
    set from it.
    """
    if settings.analyst_cloud_redaction is True:
        return await _build_guard(db, settings)
    return None


# response_model=None on both draft routes: the SigmaDraft max_length caps
# validate the DRAFTER's output (inside draft_detection); the server-side
# provenance stamp then grows sigma_yaml by ~60-130 chars, so FastAPI
# re-validating the response would 500 a successful draft sitting within
# stamp headroom of the cap. The ``-> SigmaDraft`` annotation stays for
# typing; the pydantic object still serializes via jsonable_encoder.
@router.post("/hunts/{hunt_id}/findings/{ordinal}/draft-detection", response_model=None)
async def draft_hunt_finding_detection(
    request: Request,
    hunt_id: str,
    ordinal: StoreInt,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> SigmaDraft:
    """Draft a Sigma detection rule from one hunt finding, by ordinal.

    ``ordinal`` is the finding's index into ``hunt.report["findings"]`` — the
    same convention ``promote_finding`` uses (the FastAPI ``int`` path
    convertor already refuses a negative segment with a bare 404).

    Confirm-first: the finding must have been promoted to an investigation
    that completed with a ``true_positive`` verdict — anything else
    (unpromoted, still running, or any other verdict) is refused with a 409.
    """
    _require_sigma_authoring(settings)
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
                        "The hunt is still running. You can draft a detection from "
                        "a finding when the hunt has its report."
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
        promoted = await inv_svc.latest_for_finding(db, hunt_id, ordinal)
        if promoted is None or promoted.status != "complete" or promoted.verdict != "true_positive":
            raise HTTPException(status_code=409, detail=dict(_NOT_CONFIRMED_DETAIL))
        investigation_id = promoted.id
        guard = await _guard_for(db, settings)
        cited = await _cited_times(db, hunt, finding)
    return await _drafted_detection(
        settings,
        elastic,
        finding,
        guard=guard,
        hunt_id=hunt_id,
        ordinal=ordinal,
        investigation_id=investigation_id,
        at=hunt.created_at,
        cited=cited,
    )


@router.post("/investigations/{inv_id}/draft-detection", response_model=None)
async def draft_investigation_detection(
    request: Request,
    inv_id: str,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> SigmaDraft:
    """Draft a Sigma detection rule from a complete, hunt-kind investigation's
    promoted finding.

    ``hunt_id`` carries no foreign key (an investigation must survive hunt
    deletion — see the :class:`~soc_ai.store.models.Investigation` model
    note), so a dangling reference degrades to a 404 rather than an
    unhandled lookup failure.

    Confirm-first: the investigation must have landed a ``true_positive``
    verdict — a false positive or an inconclusive run is refused with a 409.
    """
    _require_sigma_authoring(settings)
    async with request.app.state.db_sessionmaker() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        if inv.kind != "hunt":
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "not_a_hunt_investigation",
                    "hint": "Only a promoted hunt finding can draft a detection.",
                },
            )
        if inv.status != "complete":
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "not_complete",
                    "hint": "The investigation must finish before drafting a detection.",
                },
            )
        if inv.verdict != "true_positive":
            raise HTTPException(status_code=409, detail=dict(_NOT_CONFIRMED_DETAIL))
        hunt = await db.get(Hunt, inv.hunt_id) if inv.hunt_id else None
        if hunt is None:
            raise HTTPException(status_code=404, detail={"reason": "hunt_not_found"})
        findings = _hunt_report(hunt).get("findings") or []
        ordinal = inv.finding_ordinal
        if (
            ordinal is None
            or not (0 <= ordinal < len(findings))
            or not isinstance(findings[ordinal], dict)
        ):
            raise HTTPException(status_code=404, detail={"reason": "finding_not_found"})
        finding = findings[ordinal]
        guard = await _guard_for(db, settings)
        cited = await _cited_times(db, hunt, finding)
    return await _drafted_detection(
        settings,
        elastic,
        finding,
        guard=guard,
        hunt_id=hunt.id,
        ordinal=ordinal,
        investigation_id=inv_id,
        at=hunt.created_at,
        cited=cited,
    )


async def _threat_finding_for_draft(
    request: Request, settings: Settings, hunt_id: str, ordinal: int
) -> tuple[dict[str, Any], EgressGuard | None, list[str], document_spans.CitedTimes]:
    """The finding, the guard, the taken analytic ids and the cited times, in one session.

    Refuses anything that cannot become an analytic: a hunt that is still
    running, an ordinal the report does not hold, and a finding that is not a
    threat finding. A visibility gap reports telemetry this grid does not
    have, and an analytic written from one would fire on nothing.
    """
    async with request.app.state.db_sessionmaker() as db:
        hunt = await db.get(Hunt, hunt_id)
        if hunt is None:
            raise HTTPException(status_code=404, detail={"reason": "not_found"})
        if hunt.status == "running":
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "still_running",
                    "hint": "The hunt is still running. Draft after it lands its report.",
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
        if (finding.get("category") or "threat") != "threat":
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "not_a_threat_finding",
                    "hint": "Only a threat finding can become an analytic.",
                },
            )
        guard = await _guard_for(db, settings)
        cat = await effective_catalog(db)
        cited = await _cited_times(db, hunt, finding)
    return finding, guard, list(cat.listed), cited


class AnalyticDraftIn(BaseModel):
    """The two steps of a draft from a finding.

    ``preview`` drafts and dry-runs the analytic and stores nothing. The
    console shows the id and the dry run, and the analyst confirms. The
    confirm sends the previewed ``spec_yaml`` back, and the route stores it
    with no second model call. An empty body drafts and stores in one call,
    as before.
    """

    preview: bool = False
    spec_yaml: str | None = Field(default=None, max_length=20000)
    # The confirm echoes whether the preview was a rewrite. The pins themselves
    # are computed again here from the confirmed text, never taken from the body.
    retried: bool = False


def _indicator_values(finding: dict[str, Any], cited_docs: list[dict[str, Any]]) -> list[str]:
    """The finding's indicator list: the one exception the generalization check allows.

    A finding has no ``indicators`` field today. One that carries it is read.
    The cited documents add every value under ``threat.indicator`` and under
    the ``indicator`` of each ``threat.enrichments`` entry, which is where a
    feed match lands. Nothing else counts as an indicator.
    """
    out: list[str] = []
    raw = finding.get("indicators")
    if isinstance(raw, list):
        out += [str(v) for v in raw if isinstance(v, (str, int))]

    def leaves(node: Any) -> None:
        if isinstance(node, dict):
            for value in node.values():
                leaves(value)
        elif isinstance(node, list):
            for value in node:
                leaves(value)
        elif isinstance(node, (str, int)) and str(node).strip():
            out.append(str(node))

    for doc in cited_docs:
        source = doc.get("_source")
        if not isinstance(source, dict):
            continue
        threat = source.get("threat")
        if isinstance(threat, dict):
            leaves(threat.get("indicator"))
            for entry in threat.get("enrichments") or []:
                if isinstance(entry, dict):
                    leaves(entry.get("indicator"))
        for key, value in source.items():
            if key.startswith("threat.indicator.") or key == "threat.indicator":
                leaves(value)
    return out


def _generalization_of(raw: dict[str, Any] | None) -> Generalization | None:
    return Generalization(**raw) if raw else None


# The note a draft carries when the grid did not answer the read of the cited
# documents. The draft then reads the stored finding only.
GRID_SLOW_DRAFT_NOTE = (
    "The grid did not answer in time. The draft reads the stored finding and not the "
    "cited documents."
)
GRID_SLOW_DRY_RUN = "The grid did not answer in time. The dry run did not run."


def _analytic_exists(analytic_id: str) -> HTTPException:
    return HTTPException(
        status_code=409,
        detail={
            "reason": "analytic_exists_for_finding",
            "hint": (
                f"This finding already has the analytic {analytic_id}. "
                "Open it in the Analytics tab."
            ),
            "analytic_id": analytic_id,
        },
    )


async def _store_drafted(
    request: Request,
    *,
    spec_text: str,
    by: str,
    hunt_id: str,
    ordinal: int,
    generalization: dict[str, Any] | None = None,
) -> str:
    """Store a drafted analytic as a candidate linked to its finding. Return its id."""
    async with request.app.state.db_sessionmaker() as db:
        # Checked again here: two clicks can both pass the check at the start.
        existing = await analytics_store.drafted_for_finding(db, hunt_id, ordinal)
        if existing is not None:
            raise _analytic_exists(existing)
        try:
            state = await analytics_store.create_local(
                db,
                spec_text=spec_text,
                by=by,
                why=analytics_store.drafted_from(hunt_id, ordinal),
                generalization=generalization,
            )
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(
                status_code=409, detail={"reason": "analytic_exists", "hint": str(exc)}
            ) from exc
    return state.analytic_id


# The ids the previews of one finding took, keyed by (hunt id, ordinal). The
# process holds them: a restart between two previews of one finding is rare,
# and the cost of a miss is one more id. Bounded so the map cannot grow.
_DRAFT_IDS_ATTR = "_analytic_draft_ids"
_DRAFT_IDS_CAP = 500
_ID_LINE = re.compile(r"(?m)^id:[ \t]*\S+[ \t]*$")


def _stable_draft_id(
    request: Request,
    hunt_id: str,
    ordinal: int,
    draft: AnalyticDraft,
    spec: HuntSpec,
    catalog_ids: list[str],
) -> tuple[AnalyticDraft, HuntSpec]:
    """The draft with the id the first preview of this finding took.

    The model names the id, and it named it again on each draft. An id the
    catalog already holds is never taken: a retired analytic keeps its id.
    """
    ids: dict[tuple[str, int], str] = getattr(request.app.state, _DRAFT_IDS_ATTR, None) or {}
    setattr(request.app.state, _DRAFT_IDS_ATTR, ids)
    key = (hunt_id, int(ordinal))
    first = ids.get(key)
    if first is None or first == spec.id or first in catalog_ids:
        if len(ids) >= _DRAFT_IDS_CAP:
            ids.pop(next(iter(ids)))
        ids[key] = spec.id
        return draft, spec
    text, n = _ID_LINE.subn(f"id: {first}", draft.spec_yaml, count=1)
    if n != 1:
        return draft, spec
    return draft.model_copy(update={"spec_yaml": text}), spec.model_copy(update={"id": first})


async def _draft_review(
    spec: HuntSpec,
    *,
    finding: dict[str, Any],
    cited_docs: list[dict[str, Any]],
    elastic: ElasticClient,
    settings: Settings,
) -> DraftReview:
    """The draft in words: title, logic, false positives and two checks.

    The source check counts the finding's own documents that the logic
    matches inside the dry-run window, and the ones older than it. A grid that
    does not answer leaves the check out. It never fails the draft.
    """
    ids = [c for c in _citation_ids(finding) if _ID_SHAPED.match(c)]
    matched: int | None = None
    if ids:
        try:
            async with asyncio.timeout(settings.webui_grid_timeout_s):
                matched = await count_cited_matches(
                    spec,
                    elastic=elastic,
                    settings=settings,
                    ids=ids,
                    since=f"now-{_DRY_RUN_DAYS}d",
                    until="now",
                )
        except TimeoutError:
            matched = None
    cutoff = datetime.now(UTC) - timedelta(days=_DRY_RUN_DAYS)
    older = 0
    for doc in cited_docs:
        stamp = _doc_time(doc)
        if stamp is not None and stamp < cutoff:
            older += 1
    return DraftReview(
        title=spec.title,
        logic=logic_sentence(spec),
        false_positives=[str(f) for f in spec.false_positives],
        source=source_sentence(
            cited=len(ids), matched=matched, older=older, window_days=_DRY_RUN_DAYS
        ),
        repeats_alerts=alert_rule_repeats(spec),
    )


def _doc_time(doc: dict[str, Any]) -> datetime | None:
    source = doc.get("_source")
    raw = source.get("@timestamp") if isinstance(source, dict) else None
    if not isinstance(raw, str):
        return None
    try:
        stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=UTC)


# The dry run reads 30 days. The draft review states the same window.
_DRY_RUN_DAYS = 30


@router.post("/hunts/{hunt_id}/findings/{ordinal}/draft-analytic")
async def draft_hunt_finding_analytic(  # noqa: PLR0915 - one linear path, each failure maps to one answer
    request: Request,
    hunt_id: str,
    ordinal: StoreInt,
    body: AnalyticDraftIn | None = None,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> AnalyticDraftOut:
    """Draft a catalog analytic from one threat finding and store it as a candidate.

    The finding must be a threat finding. It does not need a promotion: the
    candidate never runs until an analyst moves it to shadow. The dry run over
    the last 30 days is what an analyst reads before that move.

    A finding has one analytic. A second draft answers 409 with the id of the
    first, until the analyst retires it. The console used to write on one
    click, abort at its own 20 s budget while the server committed, and leave
    the button live, so the retry wrote a second candidate.

    A slow grid does not refuse the draft. The read of the cited documents
    and the dry run each have the grid budget. Past it, the draft reads the
    stored finding, and the dry run reports that it did not run.
    """
    if not settings.analytic_drafting_enabled:
        raise HTTPException(
            status_code=403,
            detail={
                "reason": "analytic_drafting_disabled",
                "hint": "Turn on 'Draft analytics from findings' in the config console.",
            },
        )
    body = body or AnalyticDraftIn()
    by = await identify_caller(request)
    finding, guard, catalog_ids, cited_times = await _threat_finding_for_draft(
        request, settings, hunt_id, ordinal
    )
    async with request.app.state.db_sessionmaker() as db:
        existing = await analytics_store.drafted_for_finding(db, hunt_id, ordinal)
    if existing is not None:
        raise _analytic_exists(existing)

    if body.spec_yaml is not None and not body.preview:
        # The confirm of a preview. The analyst read this text and its dry
        # run. No second model call, and no second dry run.
        try:
            spec = parse_spec(body.spec_yaml)
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(
                status_code=422, detail={"reason": "bad_draft", "hint": str(exc)}
            ) from exc
        if not spec.id.startswith("local-"):
            raise HTTPException(
                status_code=422,
                detail={
                    "reason": "bad_draft",
                    "hint": "A drafted analytic id must start with local-.",
                },
            )
        # The pins are computed again from the text the analyst confirmed. The
        # check is deterministic, so they match the preview. The cited
        # documents are read only when an indicator could excuse a pin, and a
        # grid that does not answer keeps the pins.
        hosts = list(finding.get("hosts") or [])
        indicators = _indicator_values(finding, [])
        pins = generalization_pins(spec, hosts=hosts, indicators=indicators)
        if pins and _citation_ids(finding):
            try:
                async with asyncio.timeout(settings.webui_grid_timeout_s):
                    cited = await _resolve_cited_docs(
                        elastic, settings, _citation_ids(finding), cited=cited_times
                    )
                pins = generalization_pins(
                    spec, hosts=hosts, indicators=_indicator_values(finding, cited)
                )
            except (TimeoutError, TransportError, ApiError) as exc:
                _LOGGER.warning("draft analytic: indicators unread on confirm: %r", exc)
        generalization = {"pinned": pins, "retried": body.retried} if pins or body.retried else None
        analytic_id = await _store_drafted(
            request,
            spec_text=body.spec_yaml,
            by=by,
            hunt_id=hunt_id,
            ordinal=ordinal,
            generalization=generalization,
        )
        return AnalyticDraftOut(
            analytic_id=analytic_id,
            spec_yaml=body.spec_yaml,
            rationale="",
            dry_run=DryRunResult(ran=False, error="The preview ran the dry run."),
            generalization=_generalization_of(generalization),
        )

    notes: list[str] = []
    # The evidence is built from the SAME resolved citations the Sigma route
    # uses, so the two drafters ground on one set of observed values.
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            cited_docs = await _resolve_cited_docs(
                elastic, settings, _citation_ids(finding), cited=cited_times
            )
    except (TimeoutError, TransportError) as exc:
        # The finding is stored, and its title, detail, hosts and citation ids
        # are evidence enough to draft from. The range answered 503 on five of
        # five tries here while the health check read the grid as ok.
        _LOGGER.warning("draft analytic: cited documents unread: %r", exc)
        cited_docs = []
        notes.append(GRID_SLOW_DRAFT_NOTE)
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc
    evidence = _build_evidence(finding, cited_docs)
    _teach_drafter_guard(guard, finding, cited_docs)

    try:
        async with asyncio.timeout(settings.sigma_draft_timeout_s):
            result = await draft_analytic(
                settings,
                finding=finding,
                evidence=evidence,
                catalog_ids=catalog_ids,
                guard=guard,
                indicators=_indicator_values(finding, cited_docs),
            )
    except EgressResidueError as exc:
        raise HTTPException(
            status_code=502,
            detail={"reason": "egress_blocked", "leaked_count": len(exc.leaked)},
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail={"reason": "bad_draft", "hint": str(exc)}
        ) from exc
    except TimeoutError as exc:
        raise HTTPException(
            status_code=504,
            detail={
                "reason": "draft_timeout",
                "hint": "Drafting the analytic ran out of time. Try again.",
            },
        ) from exc
    except (httpx.HTTPError, AgentRunError) as exc:
        raise HTTPException(
            status_code=502,
            detail={
                "reason": "draft_model_unavailable",
                "hint": "The analyst model could not be reached or did not answer. Try again.",
            },
        ) from exc
    draft, spec = result.draft, result.spec

    # The dry run is the receipt an analyst reads before the move to shadow. A
    # run that errored is reported as a run that did not run, never as zero.
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            run = await run_spec(
                spec, elastic=elastic, settings=settings, since="now-30d", until="now"
            )
        dry = DryRunResult(
            ran=run.error is None,
            hit_count=run.matched_docs,
            sample_ids=[c.anchor_id for c in run.candidates if c.anchor_id][:5],
            window_days=30,
            error=run.error,
            # The run groups its matches by the scope field, one candidate per
            # entity. One entity on a clause that reads as a behaviour is the
            # analyst's cue that the analytic still describes one case.
            entity_count=None if run.error is not None or run.blind else len(run.candidates),
            entity_count_is_lower_bound=run.truncated_docs > 0,
            scope_kind=str(spec.scope_kind),
        )
    except (TimeoutError, TransportError) as exc:
        # The model call is the expensive half, and it is done. A dry run that
        # did not run is reported as that, never as zero matches.
        _LOGGER.warning("draft analytic: dry run unread: %r", exc)
        dry = DryRunResult(ran=False, window_days=30, error=GRID_SLOW_DRY_RUN)
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc

    if body.preview:
        # One id per finding. Two drafts of one finding got two ids, and the
        # analyst could not tell whether they were one analytic or two.
        draft, spec = _stable_draft_id(request, hunt_id, ordinal, draft, spec, catalog_ids)
        review = await _draft_review(
            spec, finding=finding, cited_docs=cited_docs, elastic=elastic, settings=settings
        )
        return AnalyticDraftOut(
            analytic_id=spec.id,
            spec_yaml=draft.spec_yaml,
            rationale=draft.rationale,
            dry_run=dry,
            status="preview",
            notes=notes,
            generalization=_generalization_of(result.generalization),
            review=review,
        )
    analytic_id = await _store_drafted(
        request,
        spec_text=draft.spec_yaml,
        by=by,
        hunt_id=hunt_id,
        ordinal=ordinal,
        generalization=result.generalization,
    )
    return AnalyticDraftOut(
        analytic_id=analytic_id,
        spec_yaml=draft.spec_yaml,
        rationale=draft.rationale,
        dry_run=dry,
        notes=notes,
        generalization=_generalization_of(result.generalization),
    )
