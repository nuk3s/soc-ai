"""Alert list / group events / representative-event endpoints."""

from __future__ import annotations

import asyncio
import logging
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, case, func, select

from soc_ai.api.bounds import StoreInt, time_in_range, zone_of
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.webui._campaign_link import CampaignLinkOut, link_for
from soc_ai.api.webui._errors import api_error, oql_refusal
from soc_ai.api.webui._host_name import HostNameOut
from soc_ai.api.webui._shared import (
    _ago,
    _inv_ago,
    _iso_utc,
    _kind,
    _sev,
    _verdict,
    router,
)
from soc_ai.api.webui.needs_you_facts import (
    SEVERE,
    UntriagedGroups,
    alert_counts,
    open_questions_by_run,
)
from soc_ai.api.webui.reason_short import ReasonShort, activity_sentence, reason_short
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import DEFAULT_ALERT_LABELS, DEFAULT_ALERTS_QUERY, Settings
from soc_ai.errors import OqlValidationError
from soc_ai.event_time import as_utc, utc_text
from soc_ai.so_client import rejected_query
from soc_ai.so_client.elastic import (
    ElasticClient,
    GridPartialResultsError,
    GridQueryRejectedError,
)
from soc_ai.so_client.fields import detection_kind
from soc_ai.store import assignments as assign_svc
from soc_ai.store import authorized_activity as authorized_svc
from soc_ai.store import detection_overrides as override_svc
from soc_ai.store import escalations as esc_svc
from soc_ai.store import first_line, rule_marks
from soc_ai.store import grid_gaps as gaps_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import AlertEscalation, Investigation
from soc_ai.triage_models import is_pipeline_fallback
from soc_ai.webui import alert_siblings as sib
from soc_ai.webui import alerts_query as aq
from soc_ai.webui import related as related_svc
from soc_ai.webui import rule_decisions as rd
from soc_ai.webui.case_links import case_ids_for_alerts, case_url
from soc_ai.webui.no_answer import claim_note

_LOGGER = logging.getLogger(__name__)

# Cap the OQL filter query param: it parses synchronously (lark) on the event
# loop with no length/clause limit, so an oversized ``q`` is ~1 s of
# uninterruptible CPU. Reject it at validation (422) before the parse runs —
# the query-param mirror of ``AckGroupIn``'s ``_OQL_Q`` body cap.
_OQL_Q_MAXLEN = 2048

# The default 503 body: the grid never answered, because the connection was
# refused or the read ran out of time. "Retry shortly" is real advice there —
# the next attempt genuinely may succeed — and it must stay on those classes.
_GRID_UNAVAILABLE = {
    "reason": "grid_unavailable",
    "hint": (
        "The Security Onion grid did not answer. Elasticsearch is slow or unreachable. "
        "Retry shortly."
    ),
}

# An Elasticsearch exception TYPE token, e.g. ``circuit_breaking_exception``.
_ES_FAILURE_TYPE_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")


def _es_failure_type(reason: str | None) -> str | None:
    """The ES exception type from a shard-failure reason, or ``None``.

    Deliberately not the whole reason string. A shard failure reason carries
    node names and ``host:port`` pairs, and an operator-facing hint is the wrong
    place for grid internals — the type alone is the actionable half, and the
    pattern keeps everything else out by construction rather than by scrubbing.
    """
    if not reason:
        return None
    head = reason.split(":", 1)[0].strip()
    return head if _ES_FAILURE_TYPE_RE.fullmatch(head) else None


def _partial_read_hint(exc: GridPartialResultsError) -> str:
    """What to tell the operator when the grid answered from only some shards.

    A partial read is not slowness and not unreachability: the grid answered
    200, fast, off part of the index. Both halves of the default hint are wrong
    for it, and the second half is actively harmful — "retry shortly" sends the
    analyst around a loop that returns the same short answer every time, because
    nothing about the next request changes shard health. Say which shards were
    missed (the count the exception already carries), say the result is
    incomplete rather than empty, and point at the one system that can fix it.
    """
    parts: list[str] = []
    if exc.shards_failed:
        if exc.shards_total:
            read = max(exc.shards_total - exc.shards_failed, 0)
            parts.append(f"read only {read} of {exc.shards_total} shards")
        else:
            noun = "shard" if exc.shards_failed == 1 else "shards"
            parts.append(f"could not read {exc.shards_failed} {noun}")
    if exc.timed_out:
        parts.append("ran out of time before every shard answered")
    if not parts:
        # Defensive: a partial read with neither counter set still gets a
        # partial read's advice, never the unreachable-grid advice.
        parts.append("did not read every shard")
    cause = _es_failure_type(exc.reason)
    detail = f" The first shard failure is {cause}." if cause else ""
    return (
        f"The Security Onion grid answered. The search {' and '.join(parts)}.{detail} "
        "The results are incomplete. A short or empty answer here means unknown. "
        "The same search returns the same partial read until the Elasticsearch shards "
        "recover. Check the shard allocation of the cluster."
    )


def _check_filters(
    *,
    range_: str,
    from_: str | None,
    to: str | None,
    severity: str | None = None,
    sort: str | None = None,
) -> None:
    """Refuse a filter value the queue does not know, with the accepted values.

    Each of these used to fall back without a word: ``range=7days`` read the
    default 24 hours, ``severity=garbage`` read every severity and
    ``sort=bogus`` read by count. The page then answered for a window or a
    severity nobody asked for, and the empty-reason route called the grid
    quiet. "custom" is the console's own marker for an absolute window and
    needs both bounds.
    """
    if (from_ is None) != (to is None):
        raise api_error(422, "bad_time", "Send both from and to for a custom window.")
    if range_ == "custom":
        if from_ is None:
            raise api_error(
                422, "bad_time", "range custom needs from and to. Send both timestamps."
            )
    elif range_ not in aq.TIME_RANGES:
        raise api_error(
            422,
            "bad_range",
            f"range accepts one of these values: {', '.join(aq.TIME_RANGES)}. "
            "For a custom window, send from and to.",
        )
    if severity and severity not in aq.SELECTABLE_SEVERITIES:
        raise api_error(
            422,
            "bad_severity",
            f"severity accepts one of these values: {', '.join(aq.SELECTABLE_SEVERITIES)}. "
            "Leave it out for every severity.",
        )
    if sort is not None and sort not in aq.GROUP_SORTS:
        raise api_error(
            422,
            "bad_sort",
            f"sort accepts one of these values: {', '.join(aq.GROUP_SORTS)}.",
        )


def _check_rule_name(rule_name: str) -> None:
    if not rule_name.strip():
        raise api_error(422, "bad_request", "rule_name is required. Send the detection name.")


def _grid_unavailable(exc: BaseException | None = None) -> dict[str, str]:
    """The 503 body for a grid failure, with the hint chosen by failure CLASS.

    One hint for every way a grid can fail is one hint too few. A refused
    connection and a half-read index are different outages with different
    remedies, and the flat constant described the second as the first — "slow or
    unreachable" for a grid that answered in under 100 ms, followed by the only
    advice on screen being an action that cannot work.

    ``GridPartialResultsError`` gets the shard story; everything else keeps
    :data:`_GRID_UNAVAILABLE` unchanged, because "retry shortly" is true of a
    connect failure and a read timeout and pointing those at shard health would
    send the analyst to the wrong system.
    """
    if isinstance(exc, GridPartialResultsError):
        return {"reason": "grid_unavailable", "hint": _partial_read_hint(exc)}
    return _GRID_UNAVAILABLE


def _query_rejected(exc: GridQueryRejectedError) -> HTTPException:
    """The 400 for an analyst's query that the grid answered and rejected.

    The grid is up: the query is wrong for the type of a field on the shards
    that map the field (production 2026-11-19). The shard story of the 503 sent
    the analyst to the shard allocation of a healthy cluster. The hint holds
    the reason text of Elasticsearch and what to correct, in the
    ``{reason, hint}`` shape of every other refused filter.
    """
    return api_error(400, "query_rejected", rejected_query.analyst_hint(exc))


def _grid_read_error(exc: BaseException, *, analyst_query: str | None) -> HTTPException:
    """The answer to a failed grid read of a route that runs an analyst's query.

    A rejected query answers 400 ``query_rejected`` when the request carries
    a query that the analyst wrote. With no such query the search is soc-ai's
    own, and it keeps the 503 of today: the analyst has nothing to correct.
    """
    if isinstance(exc, GridQueryRejectedError) and (analyst_query or "").strip():
        return _query_rejected(exc)
    return HTTPException(status_code=503, detail=_grid_unavailable(exc))


def _es_api_error_http(exc: ApiError) -> HTTPException:
    """Map an ``elasticsearch.ApiError`` to a clean HTTP error.

    A ``BadRequestError`` (and its ApiError siblings) is NOT a ``TransportError``,
    so it slips past the ``(TimeoutError, TransportError)`` tuple and used to
    surface as an unhandled 500. A 4xx from ES is a bad query → 400; anything
    else (a 5xx the transport did not already retry) is a grid problem → 503.

    429 is the exception to that split, and it is not a corner case: it is what a
    saturated grid answers — search queue full, or an aggregation tripping the
    parent circuit breaker. Nothing is wrong with the query, the cluster is over
    its limits, and the same request succeeds once it recovers. Sorting it by HTTP
    number put it in the bad-query bucket and told the analyst to check fields and
    a time range they may never have typed (the dossier activity panel and the
    detection-tuning panel take no query at all), while hiding the one fact that
    matters: this is retryable. It is the grid's story, so it gets the grid's
    answer — a 503 the SPA already renders as a retryable card.

    408 joins it for the same reason, and more plainly still: a request-timeout
    status is a statement about the GRID, never about the query text. Nothing an
    analyst can type makes a search finish inside a proxy's patience, and RFC
    9110 says outright that the client may repeat the request — the definition of
    retryable. In practice a 408 in front of Elasticsearch is a load balancer
    giving up under load, and filing it as a bad query told the analyst to check
    the fields and time range of a filter they never typed. Three classifiers
    answer this question (here, ``webui.autotriage._is_query_class`` and
    ``agent.toolset._is_grid_unavailable``); the toolset had 408 right first.
    """
    status = getattr(getattr(exc, "meta", None), "status", None)
    if status is not None and 400 <= status < 500 and status not in (408, 429):
        return HTTPException(
            status_code=400,
            detail={
                "reason": "bad_query",
                "hint": "Elasticsearch rejected the query. Check the fields and the time range.",
            },
        )
    return HTTPException(status_code=503, detail=_GRID_UNAVAILABLE)


class AlertEventOut(BaseModel):
    id: str = ""  # es _id — needed by the upcoming per-event selection feature
    src: str
    dst: str
    host: str
    # Address of the machine the detection fired ON, when it is an endpoint agent
    # rather than a flow. Separate from src/dst on purpose: those are FLOW
    # endpoints, and a host detection has none. None for flow-shaped alerts.
    hostIp: str | None = None
    proto: str = ""
    # Normalized severity label. The default is the honest one: a caller that
    # sets no severity has not told us it is low.
    sev: str = "unknown"
    port: int | None = None  # destination port
    ts: str = ""  # raw ISO @timestamp (for sorting / tooltip)
    ago: str = ""  # short relative label ("3m")
    investigated: bool = False  # True when this exact event was investigated
    invId: str | None = None  # investigation whose verdict applies to this event
    inheritedReason: str | None = None  # human-readable reason when verdict is inherited
    # Relative time of the investigation that gave this event its verdict, for BOTH
    # the direct-investigated and inherited cases ("8m" → "investigated 8m ago").
    # The inheritedReason string also embeds it, but a structured field lets the row
    # render the investigation's time next to the alert's own time without regex.
    investigatedAt: str | None = None
    # The verdict and the confidence of that investigation. The chip said
    # "inherited 4d ago" with no verdict, so a true positive inside a group
    # read like every other event (dogfood 2026-10-06, S5). None while the run
    # is in flight and on an event no investigation covers.
    verdict: str | None = None
    conf: float | None = None
    # The person who set that verdict. The confidence of such a verdict is no
    # number of a model (AL-01). None when soc-ai set the verdict.
    # ``verdictSetAt`` is the ISO time when the person set it (P-09).
    verdictBy: str | None = None
    verdictSetAt: str | None = None
    # What the document says Security Onion did to this alert, read from
    # ``_source`` (see AlertEvent). The group row counted "4 acknowledged"
    # from the aggregation while each event offered Acknowledge as open
    # (review 2026-12-06, triage-w11). False means the grid states nothing:
    # an index mapped without the field reads false, so the console keeps
    # the button for it.
    acknowledged: bool = False
    escalated: bool = False
    # What an earlier escalate of this alert left open: Security Onion did not
    # answer it, and a case can exist (soc_ai.webui.no_answer.claim_note). None
    # on an alert with no such claim (panel 1.6.2, F10).
    escalationNote: str | None = None
    # Why soc-ai leaves this alert open under the false positive that it
    # inherits: a blocklist lists an indicator of the alert, or soc-ai holds
    # no result for one. The sentence ends with the step of the analyst. None
    # on every other event, and on an event that Security Onion acknowledged.
    holdReason: str | None = None
    holdNote: str | None = None
    # The machine of each end of the flow, or null when no machine with a name
    # or a role holds the address. The row prints it with the first paint.
    srcMachine: HostNameOut | None = None
    dstMachine: HostNameOut | None = None


class LastAttemptOut(BaseModel):
    """The newest investigation of a rule, when it failed (E2.1).

    Present only when the NEWEST run for a rule is terminal-non-complete
    (error/cancelled/interrupted) OR a pipeline fallback. Over an older, genuine
    verdict it answers the "stayed at Needs Info" mystery: the row keeps its real
    verdict, and this note surfaces that the last re-run crashed. With no verdict
    it is the one trace of the failure on the row (panel 1.6.2, M24). ``status`` ∈
    {error, cancelled, interrupted, fallback}; ``ago`` is a short relative label
    ("5m"); ``id`` is the failed investigation."""

    status: str
    ago: str
    id: str


class AlertSiblingOut(BaseModel):
    """Another group of the window that shares a flow with a row (R2-I9).

    ``signals`` holds ``flow`` when an alert of each group carries the same
    ``network.community_id`` within one hour of the other, and ``hosts`` when
    an alert of each group runs between the same two hosts within five
    minutes of the other. The rule is in :mod:`soc_ai.webui.alert_siblings`.
    """

    name: str
    kind: str
    # The verdict the row of the sibling shows: the worst verdict of its runs
    # in the page window, else its standing verdict, else "untriaged". None
    # for a pipeline error, which reached no verdict.
    verdict: str | None = None
    conf: float | None = None
    # The run behind that verdict. None for an untriaged sibling.
    invId: str | None = None
    signals: list[str] = []


class CaseLinkOut(BaseModel):
    """One Security Onion case, and where its console shows it."""

    id: str
    # None when the settings name no Security Onion host.
    url: str | None = None
    # The person who opened the case through soc-ai, from the escalation
    # ledger. None when the ledger does not hold the case, and when soc-ai
    # found the case in Security Onion: another person can have opened it
    # there (panel 1.6.2, F6). An older row of a found case still has the
    # person who pressed Escalate in soc-ai.
    escalatedBy: str | None = None
    # The ISO time of that escalate. None when ``escalatedBy`` is None.
    escalatedAt: str | None = None


class CitationCountOut(BaseModel):
    """How many of the checked citations of a report are in its evidence."""

    resolved: int
    total: int


class RowLeadOut(BaseModel):
    """The lead that a row names, and how many more open leads hold the alert."""

    id: int
    more: int = 0


class AlertGroupOut(BaseModel):
    id: str
    name: str
    kind: str
    sev: str
    count: int
    verdict: str
    conf: float | None = None
    latest: str
    latestTs: str = ""
    inherited: bool = False
    # The person who owns the rule, and the ISO time when that person took it (P-09).
    owner: str | None = None
    ownedAt: str | None = None
    # Human triage state on the assignment (E2.3): "owned" | "in_review" | "done".
    # None when the rule is unassigned (no assignment row) — the "unassigned"
    # state is the absence of an owner, so state is only meaningful with an owner.
    state: str | None = None
    # The person who set the state. It can be another person than the owner
    # (AL-16). None after an assign, and for a state from before migration 0085.
    stateBy: str | None = None
    # Representative flow (source → destination) from the group's latest event, so
    # the collapsed row shows BOTH hosts at a glance instead of hiding them.
    src: str | None = None
    dst: str | None = None
    # The machine the latest alert fired on, or the sensor that reported it,
    # and how many distinct sources the group holds. The row showed neither
    # (dogfood 2026-10-06, W3).
    host: str | None = None
    srcCount: int | None = None
    events: list[AlertEventOut] = []
    # The investigation whose verdict this badge shows — the drawer opens it
    # directly (None when the rule has never been investigated).
    invId: str | None = None
    # When inherited, why (so the analyst knows it wasn't investigated directly).
    inheritedReason: str | None = None
    # True when the rule's latest investigation is still running — the badge
    # will show "Triaging…" instead of "untriaged".
    triaging: bool = False
    # Count of acknowledged / escalated events in this group (from ES aggs), or
    # null where the grid cannot answer: Elastic Defend's endpoint alert index
    # does not map either flag, so its filter aggregation returns 0 for a group
    # that has been fully cleared exactly as it does for one nobody has touched
    # (soc_ai.webui.alerts_query.ACK_BLIND_DATASETS). A 0 there is a claim we
    # cannot support, so the row sends nothing and the chip says "unknown"
    # instead of drawing a green check that is never right.
    ackedCount: int | None = 0
    escalatedCount: int | None = 0
    # How many alerts of the group hold an escalate that Security Onion did not
    # answer. Such an alert has no escalated flag, so the row read as untouched
    # (panel 1.6.2, F10). Sent when the request asks for links.
    unconfirmedEscalations: int = 0
    # The person of the newest acknowledge that soc-ai has on record for an
    # alert of the group in the window. Another person can have acknowledged
    # the other alerts. ``deletedBy`` is the person who deleted the
    # investigation of an alert of the group, while no investigation of that
    # alert exists. ``ackedAt`` and ``deletedAt`` are the ISO times of the two acts.
    # Sent when the request asks for links
    # (soc_ai.store.rule_marks; panel 1.6.2, F6).
    ackedBy: str | None = None
    ackedAt: str | None = None
    deletedBy: str | None = None
    deletedAt: str | None = None
    # True when an operator has muted this rule (detection tuning). Muted groups
    # are EXCLUDED from the default feed; they appear (flagged) only with
    # ?include_muted=true.
    muted: bool = False
    # True when the rule's STANDING verdict is a pipeline-failure fallback (E1.2)
    # — a needs_more_info the pipeline never reasoned to (model truncation,
    # gateway 5xx). The Alerts row renders a distinct "pipeline error — retry"
    # chip, and the Dashboard excludes such groups from the Needs-info KPI.
    fallback: bool = False
    # A FAILED retry stacked on top of the STANDING verdict (E2.1): the newest run
    # for this rule crashed (error/cancelled/interrupted) or fell back, while an
    # older genuine verdict still stands. None when the newest run IS the standing
    # verdict (no failed retry) — surfaces the "stayed at Needs Info" mystery.
    lastAttempt: LastAttemptOut | None = None
    # The group has no verdict because its newest investigation failed, and no
    # person dismissed the failure. Needs you counts it
    # (:func:`untriaged_group_count`), and the answer does not send it.
    attemptFailed: bool = Field(default=False, exclude=True)
    # The ISO time of the run behind the standing verdict. The console states
    # the age of an inherited verdict from it. None when the rule has no
    # complete verdict.
    verdictAt: str | None = None
    # How many alerts of this rule each verdict holds: the newest complete run
    # of each alert, made inside the page window. The row said "False
    # positive" over a group whose events held a true positive (dogfood
    # 2026-10-06, S5).
    verdictCounts: dict[str, int] = {}
    # The window verdict: the worst of those verdicts and the run that holds
    # it. Runs made inside the page window decide the verdict of a group
    # (owner rule, 2026-10-14). None when the group has no run in the window.
    # The group then keeps its standing verdict, and the console marks it
    # inherited.
    windowVerdict: str | None = None
    windowConf: float | None = None
    windowInvId: str | None = None
    # The person who set the verdict of ``invId`` and of ``windowInvId``. The
    # row gave such a verdict to soc-ai (dogfood of the 1.6.2 panel, AL-01). None when
    # soc-ai set the verdict. ``analystBy`` names a person on any
    # investigation of the alert, also when a newer verdict replaced it.
    # ``verdictSetAt``, ``windowSetAt`` and ``analystSetAt`` are the ISO times
    # when the three persons set their verdicts, on the page or in the chat (P-09).
    verdictBy: str | None = None
    verdictSetAt: str | None = None
    windowBy: str | None = None
    windowSetAt: str | None = None
    # The window verdict again, only when it is worse than the standing
    # verdict. Kept for an older console. Since 2026-10-14 it reads the runs
    # of the page window only, the same as the window verdict.
    worstVerdict: str | None = None
    worstConf: float | None = None
    worstInvId: str | None = None
    # The verdict an analyst set on the alert behind the badge, on any run of
    # it, and that run. A newer model run hid it: the row read "False
    # positive 0.80" while the analyst true positive stood (dogfood
    # 2026-10-19, V1-A3). None when no person set a verdict on that alert.
    analystVerdict: str | None = None
    analystBy: str | None = None
    analystSetAt: str | None = None
    analystInvId: str | None = None
    # The other groups of the window that share a flow with this one, worst
    # verdict first, at most _SIBLINGS_SHOWN of them, and how many there are.
    # Sent when the request asks for links. None means no sibling data: the
    # request asked for none, or the grid did not answer. An empty list means
    # the read found none (dogfood 2026-10-19, R2-I9, R2-D9).
    siblings: list[AlertSiblingOut] | None = None
    siblingCount: int | None = None
    # True when a cap of the sibling read cut data that can hold a sibling of
    # this group, so the list and the count can miss one (V3-N1). None when
    # there is no sibling data.
    siblingsPartial: bool | None = None
    # The Security Onion cases the escalated alerts of the group are on, one
    # entry per case. soc-ai's escalation ledger answers first, and Security
    # Onion's case links answer for a case opened in its own console. Sent
    # when the request asks for links (R2-I2).
    cases: list[CaseLinkOut] = []
    # True when ``cases`` covers every escalated alert of the group. The row
    # reads the ids of the newest escalated alerts only, and an alert can be
    # on a case nobody can name. False means the list is partial.
    casesComplete: bool = False
    # The recommended actions that wait for a person on the true positive
    # runs of the group: its runs in the page window and the run behind its
    # standing verdict. The rule is the needs-you rule
    # (:func:`routes_meta.pending_actions_by_run`). The "Needs decision" view
    # held one needs-more-info group and left out nine true positives with a
    # waiting Escalate (prod review 2026-11-12, ui-core 8).
    waitingActions: int = 0
    # The headline of the run behind the standing verdict (``invId``) and of
    # the run behind the window verdict (``windowInvId``). The row states it
    # as its reason line. None when the group has no such run.
    headline: str | None = None
    windowHeadline: str | None = None
    # The reason of the row in one whole sentence (it can wrap), and
    # its label: "open" for a question that waits, else "why" (decision P-08,
    # :mod:`reason_short`). It is about the investigation whose verdict the row
    # shows: ``windowInvId``, else ``invId``. None when the group has no verdict.
    # Needs you gives the same sentence for the same investigation.
    reasonShort: str | None = None
    reasonShortLabel: Literal["why", "open"] | None = None
    # The answer of the citation check on the same two runs. The drawer
    # stated that a verdict rests on citations that are not in the evidence,
    # and the row did not (panel 1.6.2, M7). None when the check judged no
    # citation, on a pipeline error and after a manual override.
    citations: CitationCountOut | None = None
    windowCitations: CitationCountOut | None = None
    # The newest open lead that holds an observation of the alert of the same
    # two runs, or null.
    lead: RowLeadOut | None = None
    windowLead: RowLeadOut | None = None
    # The active campaign of the run behind the standing verdict (``invId``),
    # or null.
    campaign: CampaignLinkOut | None = None
    # The active campaign of the run behind ``windowInvId``, or null. The row
    # shows the campaign of the run whose verdict it shows. A row with an older
    # true positive showed the campaign of the newest run, or none (P-08).
    windowCampaign: CampaignLinkOut | None = None
    # The source and the target of the run behind ``invId`` and of the run
    # behind ``windowInvId`` (first_line.run_ends). The row shows the hosts of
    # the run whose verdict it shows. ``src`` and ``dst`` name the newest
    # alert of the group, and a row with a true positive pill named the flow
    # of a later false positive (dogfood 2026-11-17, AA4).
    verdictSrc: str | None = None
    verdictDst: str | None = None
    windowSrc: str | None = None
    windowDst: str | None = None
    # The alerts of the group in the page window that inherit a false positive
    # and that soc-ai leaves open for a blocklist or MISP fact of their own:
    # their count, whether an indicator is on a blocklist, and the sentence
    # that names the indicators. The row read "False positive" with no word on
    # them.
    heldAlerts: int = 0
    heldHit: bool = False
    heldNote: str | None = None
    # "escalated" or "acknowledged" when the alert of the run behind ``invId``
    # or ``windowInvId`` is hidden by ``hide_acked``. The row names the flow
    # and the reason of that run, and the open group did not list its event
    # (verify of 2026-12-22, v-first9-6). None when the event is in the list,
    # outside the window, or not read. Sent when the request asks for links.
    verdictClosed: Literal["escalated", "acknowledged"] | None = None
    windowClosed: Literal["escalated", "acknowledged"] | None = None


# The siblings one row lists. The count names the rest.
_SIBLINGS_SHOWN = 20


# Terminal statuses that mean a run FAILED without landing a verdict — the
# re-huntable set (mirrors :func:`inv_svc.blocks_rehunt`'s complement, minus
# "running" which is an in-flight retry surfaced by `triaging`, not a failure).
_FAILED_STATUSES = frozenset({"error", "cancelled", "interrupted"})


def _last_attempt(
    newest: Investigation | None,
    standing: Investigation | None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> LastAttemptOut | None:
    """The note of a failed newest investigation of a rule, or None (E2.1).

    ``newest`` is the rule's most-recent run of ANY status (``latest_for_rules``);
    ``standing`` is its latest COMPLETE verdict (``latest_complete_for_rules``).
    Over a GENUINE standing verdict it is a secondary hint, and the verdict chip
    stays primary. Concretely:

    * With no ``standing`` verdict, the failure is the one investigation of the
      rule. It shows when its event is in the page window (``since`` to
      ``until``) and no person dismissed it (panel 1.6.2, M24).
    * ``standing`` must NOT itself be a pipeline fallback — if the
      standing verdict is the fallback, E1.2's pipeline-error chip already owns the
      failure signal (and there is no genuine verdict to stack a failed retry on).
    * ``newest`` must be a DIFFERENT, LATER run than ``standing`` (a failed retry
      on top of it) — if the newest run IS the standing complete verdict, there is
      no failure to show.
    * ``newest`` must be terminal-non-complete (error/cancelled/interrupted) OR a
      pipeline fallback (a fallback is a ``complete`` row, so status alone misses
      it — see E1.2).

    No extra query: both inputs are already fetched by :func:`list_alerts`.
    """
    if newest is None:
        return None
    fell_back = is_pipeline_fallback(getattr(newest, "report", None))
    if newest.status not in _FAILED_STATUSES and not fell_back:
        return None
    if standing is None:
        at = newest.event_at or newest.created_at
        if (
            newest.error_dismissed_at is not None
            or (since is not None and at < since)
            or (until is not None and at > until)
        ):
            return None
    # A fallback standing verdict is E1.2's job, not E2.1's.
    elif is_pipeline_fallback(getattr(standing, "report", None)) or newest.id == standing.id:
        return None
    status = "fallback" if fell_back else newest.status
    ago = _inv_ago(newest) or "?"
    return LastAttemptOut(status=status, ago=ago, id=newest.id)


def _attempt_failed(
    newest: Investigation | None,
    standing: Investigation | None,
    attempt: LastAttemptOut | None,
) -> bool:
    """True when the rule has no verdict because its newest investigation failed.

    A pipeline fallback is a failure with a placeholder verdict, so a standing
    one counts. A cancel by a person is no failure. A dismissed failure and an
    investigation in progress do not count.
    """
    if newest is None or newest.status == "running":
        return False
    if standing is None:
        return attempt is not None and attempt.status != "cancelled"
    return newest.error_dismissed_at is None and is_pipeline_fallback(
        getattr(standing, "report", None)
    )


def _inherited_reason(inv: Investigation) -> str:
    """Human explanation for an inherited verdict — WHICH investigation and WHEN,
    so the analyst can trust (and open) the source rather than seeing an opaque
    'inherited' badge.

    The flow is named only when the source run HAS one. A host/process detection
    observes no network flow at all, and rendering its verdict as "on ? → ?" made
    a perfectly good inherited verdict read like missing data.
    """
    when = _ago(inv.created_at.isoformat()) if inv.created_at else "?"
    flow = f" on {inv.src_ip or '?'} → {inv.dest_ip or '?'}" if (inv.src_ip or inv.dest_ip) else ""
    return (
        f"Inherited from the same detection, investigated {when} ago{flow}. Investigation {inv.id}."
    )


class AlertQueueOut(BaseModel):
    """The grouped queue, and whether the rows are the whole queue.

    An envelope rather than the bare list this route used to return, for one
    reason: the grid caps every terms aggregation at
    :data:`soc_ai.webui.alerts_query.MAX_GROUPS`, and the console rendered
    "N detections · M events in window" off the rows it got. Past the cap both
    numbers are floors, and a floor rendered as a total is the one kind of
    under-report an analyst will act on wrongly — the queue looks smaller and
    calmer than it is. A bare list has nowhere to put a fact about the list.

    ``truncated`` is the query layer's, set by whichever cut fired. It is never
    re-derived here from ``len(groups)`` against the cap: an exactly-full page
    is not a cut one, and muting hides rows AFTER the cap is applied, so the
    length on the wire is not the length that was cut.
    """

    groups: list[AlertGroupOut]
    # Set when the grid could not return every distinct group, or when the
    # merge of the two source aggregations had to be re-cut. Either way the
    # rows are a floor.
    truncated: bool = False
    # Documents in groups the grid never returned, from the aggregation's own
    # ``sum_other_doc_count``. Zero alongside ``truncated`` is a real state:
    # the merge re-cut drops rows that WERE returned, whose documents are
    # already counted in the queue's totals.
    other_docs: int = 0
    # What the read of the grid left out, for example "1 of 2 clusters did not
    # answer in full (sensor-b skipped)". The rows and the counts are then
    # minimums, and an absent rule can still fire. None on a whole read. It is
    # apart from ``truncated``, whose words name the group limit (panel 1.6.2, F4).
    incomplete: str | None = None
    # The rules of the window whose groups the feed hides because an operator
    # muted them. 0 with ``include_muted``. The page states the count and
    # shows them on request (range walk 2026-11-22, w9).
    mutedHidden: int = 0
    # The rows of those rules. The browser applies the severity facet, the
    # verdict facet and the tab, so the count of the page needs each row: it
    # counts the hidden rules that the view shows after the press. Empty with
    # ``include_muted``, where the rows are in ``groups``.
    mutedGroups: list[AlertGroupOut] = []
    # The machine of each address that a row can show, null for an address that
    # no machine with a name or a role holds. The names came in a later read and
    # added a line to each row, so the rows moved under the pointer and a press
    # landed on another row. None without ``links``: only the Alerts page asks.
    hosts: dict[str, HostNameOut | None] | None = None


# The order of the verdicts, worst first. A group row names the worst verdict
# among its alerts, because one true positive in a group of false positives is
# the alert the analyst has to see.
_VERDICT_RANK: dict[str, int] = {
    "true_positive": 4,
    "needs_more_info": 3,
    "inconclusive": 2,
    "false_positive": 1,
}

# The length of each preset window, for the start of the verdict mix.
_RANGE_SPAN: dict[str, timedelta] = {
    "15m": timedelta(minutes=15),
    "1h": timedelta(hours=1),
    "4h": timedelta(hours=4),
    "24h": timedelta(hours=24),
    "3d": timedelta(days=3),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}

# The longest custom window the grid query reads. The mix clamps the start
# the same way, so it counts the runs of the window the grid answered for.
_MAX_MIX_WINDOW = timedelta(days=366)


def _naive_utc(value: str, zone_name: str) -> datetime | None:
    """A custom bound as a naive UTC time, the form the store keeps.

    A bound without an offset is a wall time in ``so_timezone``. The grid
    query reads it in that zone, so the mix reads it the same way. None for a
    value that is not ISO 8601, and for a time out of range. The grid query
    refuses such a value first. ``9999-12-31T23:59:59`` in a zone west of UTC
    passed the end of the calendar here, and the route answered 500 (review
    2026-12-12, round 4).
    """
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    zone = zone_of(zone_name)
    if not time_in_range(parsed, zone):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=zone)
    return parsed.astimezone(UTC).replace(tzinfo=None)


def _mix_window(
    range_: str, from_: str | None, to: str | None, zone_name: str
) -> tuple[datetime, datetime | None]:
    """The page window for the verdict mix, as naive UTC times.

    Runs inside the page window decide the verdict of a group (owner rule,
    2026-10-14). A run is inside it when its event is (owner, 2026-11-15).
    A custom window gives both bounds. The bounds alone make the window
    custom, the same as for the grid query: the console sent
    them without ``range=custom``, and the mix read the default 24 hours. A
    preset window starts its span before now and has no upper bound, because
    no run is newer than now.
    """
    if from_ and to:
        start, end = _naive_utc(from_, zone_name), _naive_utc(to, zone_name)
        if start is not None and end is not None:
            return max(start, end - _MAX_MIX_WINDOW), end
    now = datetime.now(UTC).replace(tzinfo=None)
    return now - _RANGE_SPAN.get(range_, timedelta(hours=24)), None


async def _verdict_mix(
    db: Any, rule_names: list[str], since: datetime, until: datetime | None = None
) -> tuple[dict[str, dict[str, int]], dict[str, Investigation]]:
    """Per rule: the verdict counts over its alerts, and the worst run.

    Only runs whose event is in ``[since, until]`` count. One alert counts
    once, with the verdict of its standing run: the newest complete run of
    the alert under any rule name, so a lead promotion counts. A pipeline
    fallback and a hunt-subject run decide nothing about an alert, so they
    are left out, as the verdict filter of the list leaves them out. A
    backtest replay is a measurement, and the standing verdict skips it too.
    """
    if not rule_names:
        return {}, {}
    # The time of the event (migration 0072): the runs of the alerts of the
    # window. A Re-run of today on an alert of 3 days ago is no verdict of
    # the last 24 hours. The newest run of an alert still decides.
    bounds = [Investigation.event_at >= since]
    if until is not None:
        bounds.append(Investigation.event_at <= until)
    # The runs that can stand for an alert. A pipeline fallback, a hunt
    # subject and a backtest decide nothing about an alert.
    standing_runs = (
        inv_svc.ended_with_verdict_sql(),
        Investigation.verdict.is_not(None),
        Investigation.is_fallback.isnot(True),
        Investigation.alert_es_id != "",
        inv_svc.not_hunt_subject(),
        inv_svc.not_backtest(),
    )
    on_page = and_(Investigation.rule_name.in_(rule_names), *bounds)
    # The alerts of the window: an alert with a run of a rule of the page
    # whose event is in the window. A subquery, so the store binds no value
    # for each alert.
    window_alerts = select(Investigation.alert_es_id).where(on_page, *standing_runs)
    # One pass over the runs of those alerts with two rankings. `rn` finds
    # the standing run: the newest run of the alert under any rule name, so a
    # lead promotion counts (review 2026-12-05, triage-f1). `rn_page` finds
    # the newest run of a rule of the page in the window: its rule takes the
    # count. An IN list over every alert of the window failed above 32766
    # alerts with "too many SQL variables", and it loaded the full row of
    # each run on every poll (skeptic round 4, backend-r1).
    order = (Investigation.created_at.desc(), Investigation.id.desc())
    page_first = case((on_page, 0), else_=1)
    ranked = (
        select(
            Investigation.id.label("id"),
            Investigation.alert_es_id.label("alert_es_id"),
            Investigation.rule_name.label("rule_name"),
            Investigation.verdict.label("verdict"),
            Investigation.created_at.label("created_at"),
            page_first.label("page_first"),
            func.row_number()
            .over(partition_by=Investigation.alert_es_id, order_by=order)
            .label("rn"),
            func.row_number()
            .over(partition_by=Investigation.alert_es_id, order_by=(page_first, *order))
            .label("rn_page"),
        )
        .where(Investigation.alert_es_id.in_(window_alerts), *standing_runs)
        .subquery()
    )
    rows = (
        await db.execute(
            select(
                ranked.c.alert_es_id,
                ranked.c.id,
                ranked.c.rule_name,
                ranked.c.verdict,
                ranked.c.created_at,
                ranked.c.rn,
                ranked.c.rn_page,
                ranked.c.page_first,
            ).where((ranked.c.rn == 1) | ((ranked.c.rn_page == 1) & (ranked.c.page_first == 0)))
        )
    ).all()
    rule_of: dict[str, str | None] = {}
    stands: dict[str, tuple[str, str | None, datetime]] = {}
    for alert, run_id, rule, verdict, created, rn, rn_page, page_first_ in rows:
        if rn_page == 1 and page_first_ == 0:
            rule_of[alert] = rule
        if rn == 1:
            stands[alert] = (run_id, verdict, created)
    counts: dict[str, dict[str, int]] = {}
    worst_id: dict[str, tuple[int, datetime, str]] = {}
    for alert, rule in rule_of.items():
        if alert not in stands:
            continue
        run_id, verdict, created = stands[alert]
        if not rule or not verdict:
            continue
        bucket = counts.setdefault(rule, {})
        bucket[verdict] = bucket.get(verdict, 0) + 1
        key = (_VERDICT_RANK.get(verdict, 0), created, run_id)
        if rule not in worst_id or key > worst_id[rule]:
            worst_id[rule] = key
    worst: dict[str, Investigation] = {}
    if worst_id:
        found = (
            await db.scalars(
                select(Investigation).where(Investigation.id.in_([k[2] for k in worst_id.values()]))
            )
        ).all()
        by_id = {inv.id: inv for inv in found}
        worst = {rule: by_id[k[2]] for rule, k in worst_id.items() if k[2] in by_id}
    return counts, worst


def _verdict_by(inv: Investigation | None) -> str | None:
    """The person who set the verdict of the investigation, or None for soc-ai."""
    resolution = inv_svc.analyst_resolution(inv)
    return str(resolution.get("resolved_by") or "") or None if resolution else None


def _verdict_set_at(inv: Investigation | None) -> str | None:
    """The ISO time when that person set the verdict, or None for soc-ai."""
    resolution = inv_svc.analyst_resolution(inv)
    return _utc_or_none(resolution.get("resolved_at")) if resolution else None


def _utc_or_none(value: Any) -> str | None:
    """A stored time as ISO UTC with its zone. The store writes some with no zone."""
    return _iso_utc(as_utc(value)) or None


async def _verdict_acts(db: Any, inv_ids: list[str]) -> dict[str, tuple[str, str | None]]:
    """The person and the ISO time of each verdict that a person set, by the investigation id."""
    persons = await inv_svc.verdict_persons(db, inv_ids)
    if not persons:
        return {}
    rows = await db.execute(
        select(
            Investigation.id, Investigation.report["resolution"]["resolved_at"].as_string()
        ).where(Investigation.id.in_(sorted(persons)))
    )
    return {str(i): (persons[str(i)], _utc_or_none(at)) for i, at in rows.all()}


def _run_ends(run: Investigation | None) -> tuple[str | None, str | None]:
    """The source and the target of one run of a row, or two Nones."""
    return first_line.run_ends(run) if run is not None else (None, None)


def _closed_of(
    run: Investigation | None, closed: dict[str, str]
) -> Literal["escalated", "acknowledged"] | None:
    """The state of the alert of a run that the list hides, or None."""
    state = closed.get(run.alert_es_id) if run is not None else None
    if state == "escalated":
        return "escalated"
    return "acknowledged" if state == "acknowledged" else None


def _worse_than(
    worst_run: Investigation | None, standing: str
) -> tuple[str | None, float | None, str | None]:
    """(verdict, confidence, run id) of the worst run, when it is worse than
    the standing verdict.

    A fallback standing verdict keeps its own chip, and a worse run still
    shows beside it. The stored needs_more_info of a fallback ranks below a
    true positive only, so a true positive is the one verdict that shows. A
    later pipeline error must not hide a true positive from the row or from
    the Dashboard breakdown, which counts the group under this verdict.
    """
    if worst_run is None:
        return None, None, None
    worst = _verdict(worst_run.verdict)
    if _VERDICT_RANK.get(worst, 0) <= _VERDICT_RANK.get(standing, 0):
        return None, None, None
    return worst, worst_run.confidence, worst_run.id


async def _waiting_by_rule(
    db: Any,
    state: Any,
    standing: dict[str, Investigation],
    since: datetime,
    until: datetime | None,
) -> dict[str, int]:
    """Per rule: the recommended actions that wait for a person.

    The runs are the true positive runs of the page window, the runs the
    needs-you count reads (:func:`routes_meta.pending_action_runs`), and the
    run behind the standing verdict of each rule when it is a true positive.
    A false positive recommends an acknowledgement, and the needs-you rule
    leaves that housekeeping out, so a false positive group counts nothing.
    """
    from soc_ai.api.webui.routes_meta import (  # noqa: PLC0415 - cycle
        pending_action_runs,
        pending_actions_by_run,
    )

    in_window = await pending_action_runs(db, since=since, until=until, state=state)
    rule_of: dict[str, str] = {}
    if in_window:
        rule_of = {
            run_id: rule
            for run_id, rule in (
                await db.execute(
                    select(Investigation.id, Investigation.rule_name).where(
                        Investigation.id.in_(list(in_window))
                    )
                )
            ).all()
            if rule
        }
    counts: dict[str, int] = {}
    for run_id, count in in_window.items():
        rule = rule_of.get(run_id)
        if rule:
            counts[rule] = counts.get(rule, 0) + count
    # The standing run of a rule can carry another rule name: a lead promotion
    # of its alert. It counts for the group that shows it too.
    for rule, inv in standing.items():
        if inv.id in in_window and rule_of.get(inv.id) != rule:
            counts[rule] = counts.get(rule, 0) + in_window[inv.id]
    # A standing run inside the window was read above.
    older = [
        inv
        for inv in standing.values()
        if _outside(getattr(inv, "created_at", None), since, until)
        and getattr(inv, "verdict", None) == "true_positive"
        and _recommends(getattr(inv, "report", None))
        and not is_pipeline_fallback(getattr(inv, "report", None))
        and not inv_svc.is_backtest(inv)
    ]
    if older:
        by_run = await pending_actions_by_run(db, older, state=state)
        for rule, inv in standing.items():
            if by_run.get(inv.id):
                counts[rule] = counts.get(rule, 0) + by_run[inv.id]
    return counts


def _recommends(report: Any) -> bool:
    """True when a stored report recommends an action."""
    return isinstance(report, dict) and bool(report.get("recommended_actions"))


def _outside(created: datetime | None, since: datetime, until: datetime | None) -> bool:
    """True when a run time falls outside ``[since, until]``."""
    if created is None:
        return False
    return created < since or (until is not None and created > until)


def _headline(
    inv: Investigation | None, marks: Mapping[int, authorized_svc.Mark] | None = None
) -> str | None:
    """The headline of a run on its list row, or None (:func:`_timeline.list_headline`).

    A run whose authorization holds drops each sentence that denies an
    authorization, as its page does (:func:`authorized_svc.run_text_for_mark`).
    """
    if inv is None:
        return None
    from soc_ai.api.webui._timeline import list_headline  # noqa: PLC0415 - lazy

    text = list_headline(
        getattr(inv, "report", None),
        rationale=getattr(inv, "rationale", None),
        summary=getattr(inv, "summary", None),
        mark=(marks or {}).get(getattr(inv, "authorization_id", None) or 0),
    )
    return text.strip() or None


def _shown_run(
    window_run: Investigation | None, standing: Investigation | None
) -> Investigation | None:
    """The investigation whose verdict the row shows, or None.

    The verdict of the window comes first, then the standing verdict. A pipeline
    fallback reached no verdict (``outcomeOf`` in the console has the same rule).
    """
    for run in (window_run, standing):
        if run is not None and _verdict(run.verdict) in _VERDICT_RANK:
            return None if is_pipeline_fallback(getattr(run, "report", None)) else run
    return None


async def _short_reasons(
    request: Request,
    runs: Iterable[Investigation | None],
    marks: Mapping[int, authorized_svc.Mark],
) -> dict[str, ReasonShort]:
    """The one-line reason of each run, by run id (decision P-08).

    The open questions of the runs that need more info come from one batched
    read. A read that fails costs the questions, never the list: the reason then
    states the headline or the facts of the report.
    """
    by_id = {run.id: run for run in runs if run is not None}
    open_runs = [run for run in by_id.values() if run.verdict == "needs_more_info"]
    questions: dict[str, list[str]] = {}
    if open_runs:
        try:
            async with request.app.state.db_sessionmaker() as db:
                questions = await open_questions_by_run(db, open_runs)
        except Exception:
            _LOGGER.warning("alerts: the open questions were not read (continuing)", exc_info=True)
    out: dict[str, ReasonShort] = {}
    for run_id, run in by_id.items():
        mark = marks.get(getattr(run, "authorization_id", None) or 0)
        report = getattr(run, "report", None)
        out[run_id] = reason_short(
            _headline(run, marks),
            verdict=run.verdict,
            report=report if isinstance(report, dict) else None,
            questions=authorized_svc.questions_for_mark(questions.get(run_id, []), mark),
            fallback=activity_sentence(run),
        )
    return out


def _citation_count(
    inv: Investigation, events: list[inv_svc.StoredEvent]
) -> CitationCountOut | None:
    """How many of the checked citations of a run are in its evidence, or None.

    The reader of the page counts (:func:`_timeline._citations_out`), so the
    row and the page state the same numbers. The page hides its note after a
    manual override and on a pipeline error, and the row does the same.
    """
    from soc_ai.api.webui._timeline import _citations_out  # noqa: PLC0415 - lazy

    report = inv.report if isinstance(inv.report, dict) else {}
    resolution = report.get("resolution")
    if is_pipeline_fallback(report) or (
        isinstance(resolution, dict) and resolution.get("resolved_via") == "manual"
    ):
        return None
    checked = [c.resolved for c in _citations_out(report, events) if c.resolved is not None]
    if not checked:
        return None
    return CitationCountOut(resolved=sum(checked), total=len(checked))


async def _row_marks(
    request: Request, runs: Iterable[Investigation]
) -> tuple[dict[str, CitationCountOut], dict[str, RowLeadOut]]:
    """The citation counts and the lead of each run behind a pill, by run id.

    Two batch reads of the store, each on a session of its own. A read that
    fails costs its mark, never the list.
    """
    by_id = {run.id: run for run in runs}
    counts: dict[str, CitationCountOut] = {}
    leads: dict[str, RowLeadOut] = {}
    if not by_id:
        return counts, leads
    sessions = request.app.state.db_sessionmaker
    try:
        async with sessions() as db:
            events = await inv_svc.citation_events(db, list(by_id))
        for run_id, run in by_id.items():
            if (count := _citation_count(run, events.get(run_id, []))) is not None:
                counts[run_id] = count
    except Exception:
        _LOGGER.warning("alerts: the citation counts were not read (continuing)", exc_info=True)
    alerts = {
        run_id: alert_id
        for run_id, run in by_id.items()
        if (alert_id := inv_svc.alert_group_id(run)) and not inv_svc.is_promoted(run)
    }
    try:
        async with sessions() as db:
            held = await related_svc.leads_of_alerts(db, alerts.values())
        for run_id, alert_id in alerts.items():
            if ids := held.get(alert_id):
                leads[run_id] = RowLeadOut(id=ids[0], more=len(ids) - 1)
    except Exception:
        _LOGGER.warning("alerts: the leads of the rows were not read (continuing)", exc_info=True)
    return counts, leads


async def _standing_verdicts(db: Any, rule_names: list[str]) -> dict[str, Investigation]:
    """The standing run per rule, moved forward to its alert's standing run.

    The rule's newest complete run names an alert. A newer complete run of
    that same alert can carry another rule name, a lead promotion for one, and
    then the row opened a run its own page called superseded (dogfood
    2026-10-19, R2-D3). The row now names the run the alert stands on.
    """
    verdicts = await inv_svc.latest_complete_for_rules(db, rule_names)
    return await _to_standing(db, verdicts)


async def _to_standing(db: Any, runs: dict[str, Investigation]) -> dict[str, Investigation]:
    """Each run per rule, moved forward to the standing run of its alert.

    A run moves only when the standing run of the same alert is newer. A run
    of another alert never replaces it. The window verdict of a row makes the
    same move inside :func:`_verdict_mix`, before its count and its ranking,
    so neither opens a superseded record (review 2026-12-05, triage-f1).
    """
    moved = dict(runs)
    alert_of = {rule: inv_svc.alert_group_id(inv) for rule, inv in moved.items()}
    standing = await inv_svc.standing_for_alerts(db, [a for a in alert_of.values() if a])
    for rule, inv in list(moved.items()):
        newer = standing.get(alert_of.get(rule) or "")
        if newer is None or newer.id == inv.id:
            continue
        if (newer.created_at, newer.id) > (inv.created_at, inv.id):
            moved[rule] = newer
    return moved


def _sibling_cache(request: Request) -> sib.SiblingCache:
    """The app's page reads of the last minute, made on first use."""
    cache = getattr(request.app.state, "sibling_cache", None)
    if not isinstance(cache, sib.SiblingCache):
        cache = sib.SiblingCache()
        request.app.state.sibling_cache = cache
    return cache


async def _read_siblings(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    range_: str,
    from_: str | None,
    to: str | None,
) -> sib.SiblingIndex | None:
    """The same-flow links of the window, or None when the grid did not answer.

    The page polls every 10 s, and each poll of each tab ran the read again.
    A read stays for a minute per window, so a poll reuses it, and the tabs
    that ask while a read runs wait for that read. Bounded by the grid
    timeout. A failure is never the page's failure: the rows then carry no
    sibling data, and the page answers as before.
    """

    async def load() -> sib.SiblingIndex | None:
        try:
            return await sib.fetch_sibling_index(
                elastic,
                settings,
                time_range=range_,
                abs_from=from_,
                abs_to=to,
                time_zone=settings.so_timezone,
                timeout_s=settings.webui_grid_timeout_s,
            )
        except Exception as exc:
            _LOGGER.info(
                "alerts: the same-flow read failed (%s). No sibling data.", type(exc).__name__
            )
            return None

    try:
        key = sib.window_key(
            settings, time_range=range_, abs_from=from_, abs_to=to, time_zone=settings.so_timezone
        )
    except Exception as exc:
        _LOGGER.info("alerts: the same-flow read failed (%s). No sibling data.", type(exc).__name__)
        return None
    return await _sibling_cache(request).read(key, load)


def _sibling_verdict(
    rule: str, verdicts: dict[str, Investigation], window_runs: dict[str, Investigation]
) -> tuple[str | None, float | None, str | None]:
    """(verdict, confidence, run id) that the row of ``rule`` shows.

    The order of the console's group outcome: the worst run in the page
    window, else the standing verdict, else untriaged. A pipeline fallback
    with no window run has no verdict.
    """
    window_run = window_runs.get(rule)
    if window_run is not None:
        return _verdict(window_run.verdict), window_run.confidence, window_run.id
    standing = verdicts.get(rule)
    if standing is None:
        return "untriaged", None, None
    if is_pipeline_fallback(getattr(standing, "report", None)):
        return None, None, standing.id
    return _verdict(standing.verdict), standing.confidence, standing.id


def _siblings_of(
    ref: sib.GroupRef,
    index: sib.SiblingIndex,
    *,
    kinds: dict[sib.GroupRef, str],
    hidden: set[str],
    verdicts: dict[str, Investigation],
    window_runs: dict[str, Investigation],
) -> tuple[list[AlertSiblingOut], int]:
    """The siblings of one group, worst verdict first, and how many there are.

    ``hidden`` holds the muted rule names the feed leaves out. A row the feed
    cannot show cannot be linked.
    """
    out: list[AlertSiblingOut] = []
    for other, signals in index.links(ref).items():
        if other.name in hidden:
            continue
        verdict, conf, inv_id = _sibling_verdict(other.name, verdicts, window_runs)
        kind = kinds.get(other)
        if kind is None:
            kind = other.field if other.field != "rule" else detection_kind(index.dataset(other))
        out.append(
            AlertSiblingOut(
                name=other.name,
                kind=_kind(kind),
                verdict=verdict,
                conf=conf,
                invId=inv_id,
                signals=[s for s in (sib.FLOW, sib.HOSTS) if s in signals],
            )
        )
    out.sort(
        key=lambda s: (
            -_VERDICT_RANK.get(s.verdict or "", 0),
            sib.FLOW not in s.signals,
            s.name,
        )
    )
    return out[:_SIBLINGS_SHOWN], len(out)


# The bound of the read of the hidden alerts. The list waits for it, and the
# row without it lacks one sentence only.
_CLOSED_READ_S = 3.0


async def _closed_alerts(
    elastic: ElasticClient,
    settings: Settings,
    runs: Iterable[Investigation],
    **window: Any,
) -> dict[str, str]:
    """The alerts of ``runs`` that the list hides, by id. Best-effort."""
    ids = [i for i in (inv_svc.alert_group_id(run) for run in runs) if i]
    try:
        async with asyncio.timeout(min(_CLOSED_READ_S, settings.webui_grid_timeout_s)):
            return await aq.closed_states(elastic, settings, ids, **window)
    except Exception as exc:
        _LOGGER.info("alerts: the hidden alerts were not read (%s)", type(exc).__name__)
        return {}


async def _lost_escalates(request: Request) -> list[str]:
    """The alerts whose escalate got no answer of Security Onion. Best-effort.

    At most :data:`soc_ai.store.escalations.STRANDED_LIMIT` of them. The mark is
    an addition to the row, so a store fault leaves it out and keeps the list.
    """
    now = datetime.now(UTC).replace(tzinfo=None)
    try:
        async with request.app.state.db_sessionmaker() as db:
            rows, _ = await esc_svc.stranded(db, now=now)
    except Exception:
        _LOGGER.warning("alerts: the open escalations could not be read", exc_info=True)
        return []
    return [r.alert_id for r in rows if esc_svc.open_claim_of(r, now=now).no_answer]


async def _case_openers(
    request: Request, case_ids: set[str]
) -> dict[str, tuple[str, datetime | None]]:
    """The person and the time of the first escalate to each case on the ledger. Best-effort.

    A case whose first row names nobody has no entry: a later person added alerts
    to it and did not open it.
    """
    if not case_ids:
        return {}
    try:
        async with request.app.state.db_sessionmaker() as db:
            rows = await db.execute(
                select(
                    AlertEscalation.case_id,
                    AlertEscalation.escalated_by,
                    AlertEscalation.created_at,
                )
                .where(AlertEscalation.case_id.in_(sorted(case_ids)))
                .order_by(AlertEscalation.created_at.desc(), AlertEscalation.id.desc())
            )
            # The newest first, so the oldest row of a case stays.
            first = {str(c): (by, at) for c, by, at in rows.all()}
            return {
                c: (str(by), at)
                for c, (by, at) in first.items()
                if by and by != esc_svc.UNKNOWN_ACTOR
            }
    except Exception:
        _LOGGER.warning("alerts: the openers of the cases could not be read", exc_info=True)
        return {}


async def _names_of_rules(
    request: Request, rule_names: list[str], since: datetime, until: datetime | None
) -> dict[str, rule_marks.RuleNames]:
    """Who acted on the alerts of each rule in the window. Best-effort."""
    if not rule_names:
        return {}
    try:
        async with request.app.state.db_sessionmaker() as db:
            return await rule_marks.names_for_rules(db, rule_names, since, until)
    except Exception:
        _LOGGER.warning("alerts: the names of the last acts could not be read", exc_info=True)
        return {}


async def _case_links(
    request: Request,
    elastic: ElasticClient,
    settings: Settings,
    groups: list[aq.AlertGroup],
) -> dict[str, tuple[list[CaseLinkOut], bool]]:
    """Per group name: the cases its escalated alerts are on, and whether they
    cover every escalated alert of the group. Best-effort.

    The ledger answers first. It holds every case soc-ai opened, and it is a
    store read. Security Onion's case links answer for the rest, in one read
    for the page, and only when the ledger left an alert without a case.
    """
    ids = [i for g in groups for i in g.escalated_ids]
    if not ids:
        return {}
    try:
        async with request.app.state.db_sessionmaker() as db:
            ledger = await esc_svc.cases_for_alerts(db, ids)
    except Exception:
        _LOGGER.warning("alerts: the escalation ledger could not be read", exc_info=True)
        ledger = {}
    known: dict[str, str] = {a: c for a, c in ledger.items() if c}
    missing = [i for i in dict.fromkeys(ids) if i not in known]
    if missing:
        try:
            async with asyncio.timeout(settings.webui_grid_timeout_s):
                known.update(await case_ids_for_alerts(elastic, settings, missing))
        except Exception as exc:
            _LOGGER.info("alerts: the case links were not read (%s)", type(exc).__name__)
    openers = await _case_openers(request, set(known.values()))
    out: dict[str, tuple[list[CaseLinkOut], bool]] = {}
    for g in groups:
        cases = dict.fromkeys(known[i] for i in g.escalated_ids if i in known)
        if not cases:
            continue
        complete = (
            g.escalated_count is not None
            and len(g.escalated_ids) >= g.escalated_count
            and all(i in known for i in g.escalated_ids)
        )
        out[g.rule_name] = (
            [
                CaseLinkOut(
                    id=c,
                    url=case_url(settings, c),
                    escalatedBy=opener[0],
                    escalatedAt=_iso_utc(opener[1]) or None,
                )
                for c in cases
                for opener in [openers.get(c, (None, None))]
            ],
            complete,
        )
    return out


async def _machines_of(
    request: Request, settings: Settings, ends: Iterable[str | None]
) -> dict[str, HostNameOut | None]:
    """Each address of ``ends`` with its machine, or null when it has none to show."""
    from soc_ai.api.webui.routes_hosts import names_of_addresses  # noqa: PLC0415 - cycle

    wanted = {end for end in ends if end}
    named = await names_of_addresses(request, settings, wanted)
    return {end: named.get(end) for end in wanted}


@router.get("/alerts", response_model=AlertQueueOut)
async def list_alerts(  # noqa: PLR0915 - one linear join of the grid rows and the store
    request: Request,
    range_: str = Query("24h", alias="range"),
    severity: str | None = None,
    q: str | None = Query(None, max_length=_OQL_Q_MAXLEN),
    sort: str = "count",
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    hide_acked: bool = Query(False),
    include_muted: bool = Query(False),
    links: bool = Query(False),
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> AlertQueueOut:
    """Grouped-by-detection rows for the Alerts console (events loaded lazily).

    Rules an operator has muted (detection tuning) are EXCLUDED from the default
    feed; pass ``include_muted=true`` to show them (each flagged ``muted: true``).

    ``links=true`` adds what links a row to other records: the groups that
    share its flow, and the cases its escalated alerts are on. The sibling
    read costs at most two more searches, run beside the page search, and
    stays a minute per window. A case-link read runs when the ledger cannot
    name a case. Only the Alerts page asks for it.
    """
    _check_filters(range_=range_, from_=from_, to=to, severity=severity, sort=sort)
    sibling_job = (
        asyncio.ensure_future(_read_siblings(request, elastic, settings, range_, from_, to))
        if links
        else None
    )
    try:
        claimed_ids = await _lost_escalates(request) if links else []
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            page = await aq.fetch_groups(
                elastic,
                settings,
                time_range=range_,
                severity=severity,
                oql=q,
                sort=sort,
                abs_from=from_,
                abs_to=to,
                time_zone=settings.so_timezone,
                hide_acked=hide_acked,
                escalated_ids=links,
                claimed_ids=claimed_ids,
            )
    except BaseException as exc:
        if sibling_job is not None:
            sibling_job.cancel()
        if isinstance(exc, OqlValidationError):
            raise oql_refusal(exc) from exc
        if isinstance(exc, TimeoutError | TransportError):
            # Fail fast with a clean error instead of hanging the console while
            # the ES client retries a slow/unreachable Security Onion grid. A
            # filter that the grid rejected is the analyst's to correct (400).
            raise _grid_read_error(exc, analyst_query=q) from exc
        if isinstance(exc, ApiError):
            # An ES ApiError (e.g. BadRequestError) is NOT a TransportError. Map
            # it here so a bad query is a 400, not an unhandled 500.
            raise _es_api_error_http(exc) from exc
        raise
    groups = page.groups
    sibling_index = await sibling_job if sibling_job is not None else None
    case_links = await _case_links(request, elastic, settings, groups) if links else {}
    # The rows of the page by group identity, and the sibling names off the
    # page. Their verdicts come from the same store reads as the rows.
    page_kinds = {sib.group_ref(g.kind, g.rule_name): _kind(g.kind) for g in groups}
    sibling_names: set[str] = set()
    mix_since, mix_until = _mix_window(range_, from_, to, settings.so_timezone)
    names = (
        await _names_of_rules(request, [g.rule_name for g in groups], mix_since, mix_until)
        if links
        else {}
    )
    if sibling_index is not None:
        for ref in page_kinds:
            sibling_names.update(r.name for r in sibling_index.links(ref))

    # Verdict badge per rule = the rule's STANDING verdict (its latest COMPLETE,
    # verdict-bearing investigation). A later interrupted run (error/cancelled/
    # still-running) must NOT erase that verdict — it only drives the separate
    # "Triaging…" flag. This keeps the group badge consistent with the per-event
    # labels (which already match on complete investigations). "inherited" = the
    # verdict came from a different alert than this group's latest event.
    # badge per rule: (verdict, conf, cross_alert_inherited, inv_id, investigated_pair)
    badges: dict[str, tuple[str, float | None, bool, str, str]] = {}
    mix: dict[str, dict[str, int]] = {}
    worst_runs: dict[str, Investigation] = {}
    assignments: dict[str, assign_svc.AssignmentRecord] = {}
    verdicts: dict[str, Investigation] = {}
    marks: dict[int, authorized_svc.Mark] = {}
    # Newest run of ANY status per rule — drives the "Triaging…" flag AND the E2.1
    # failed-retry note. Already fetched below; hoisted here so the render loop can
    # read it without a re-fetch (no N+1).
    latest_any: dict[str, Investigation] = {}
    running_rules: set[str] = set()
    muted_rules: set[str] = set()
    analyst_by_alert: dict[str, inv_svc.AnalystVerdict] = {}
    waiting_by_rule: dict[str, int] = {}
    campaigns: dict[str, campaign_svc.CampaignLink] = {}
    held_by_rule: dict[str, list[inv_svc.HeldInheritedAlert]] = {}
    beyond_waits: frozenset[str] = frozenset()
    if groups:
        from soc_ai.api.webui.routes_meta import beyond_waiting  # noqa: PLC0415 - cycle

        page_names = [g.rule_name for g in groups]
        rule_names = page_names + sorted(sibling_names - set(page_names))
        async with request.app.state.db_sessionmaker() as db:
            verdicts = await _standing_verdicts(db, rule_names)
            analyst_by_alert = await inv_svc.analyst_verdicts_for_alerts(
                db, [a for a in (inv_svc.alert_group_id(v) for v in verdicts.values()) if a]
            )
            latest_any = await inv_svc.latest_for_rules(db, rule_names)
            assignments = await assign_svc.assignments_for_rules(db, rule_names)
            muted_rules = await override_svc.muted_rule_names(db)
            mix, worst_runs = await _verdict_mix(db, rule_names, mix_since, mix_until)
            waiting_by_rule = await _waiting_by_rule(
                db, request.app.state, verdicts, mix_since, mix_until
            )
            campaigns = await campaign_svc.links_of(
                db, [run.id for run in [*verdicts.values(), *worst_runs.values()]]
            )
            for held in await rd.held_alerts(db, settings, rule_names=page_names, with_action=True):
                if rd.in_window(held, mix_since, mix_until):
                    held_by_rule.setdefault(held.rule_name, []).append(held)
            beyond_waits = await beyond_waiting(db, campaigns, state=request.app.state)
            marks = await authorized_svc.marks_for(
                db,
                [
                    getattr(run, "authorization_id", None)
                    for run in [*verdicts.values(), *worst_runs.values()]
                ],
            )
        # The id of the in-flight run per rule, so a "Triaging…" row links straight
        # to its live investigation (a running row has no completed verdict, so its
        # id never lands in `badges`/`verdicts`) — fixes the "only a Hunt link" gap.
        running_inv_ids = {r: inv.id for r, inv in latest_any.items() if inv.status == "running"}
        running_rules = set(running_inv_ids)
        latest_ids = {g.rule_name: g.latest_id for g in groups}
        for rule, inv in verdicts.items():
            inherited = inv.alert_es_id != latest_ids.get(rule)
            pair = f"{inv.src_ip or '?'} → {inv.dest_ip or '?'}"
            badges[rule] = (_verdict(inv.verdict), inv.confidence, inherited, inv.id, pair)

    shown_rules = {g.rule_name for g in groups}
    citation_counts, row_leads = await _row_marks(
        request,
        [run for kept in (verdicts, worst_runs) for r, run in kept.items() if r in shown_rules],
    )
    shown_runs = {
        rule: run
        for rule in shown_rules
        if (run := _shown_run(worst_runs.get(rule), verdicts.get(rule))) is not None
    }
    reasons = await _short_reasons(request, shown_runs.values(), marks)
    closed: dict[str, str] = {}
    if links and hide_acked and verdicts:
        # The newest alert of a group is in the list, so its run needs no read.
        newest = {g.latest_id for g in groups}
        on_rows = {g.rule_name for g in groups}
        closed = await _closed_alerts(
            elastic,
            settings,
            [
                run
                for shown in (verdicts, worst_runs)
                for rule, run in shown.items()
                if rule in on_rows and run.alert_es_id not in newest
            ],
            time_range=range_,
            abs_from=from_,
            abs_to=to,
            time_zone=settings.so_timezone,
        )

    out: list[AlertGroupOut] = []
    muted_hidden: set[str] = set()
    muted_out: list[AlertGroupOut] = []
    for g in groups:
        is_muted = g.rule_name in muted_rules
        # Detection tuning: a muted rule is hidden from the default feed (a soft,
        # soc-ai-side suppression — SO is untouched). It only surfaces, flagged,
        # when the caller explicitly asks to include muted rules. The row of a
        # hidden rule goes to ``mutedGroups``, apart from the list.
        hidden = is_muted and not include_muted
        if hidden:
            muted_hidden.add(g.rule_name)
        verdict, conf, inherited, inv_id, pair = badges.get(
            g.rule_name, ("untriaged", None, False, "", "")
        )
        is_running = g.rule_name in running_rules
        assigned = assignments.get(g.rule_name)
        # A verdict is reached by investigating ONE representative alert and then
        # applied to the whole group — so the other events inherit it. Surface
        # that coverage (the analyst should know it's a sampled verdict), and
        # flag the stronger case where even the representative differs.
        reason: str | None = None
        _inv = verdicts.get(g.rule_name)
        # The badge is a pipeline fallback when the rule's STANDING verdict run
        # carries the marker (E1.2). `latest_complete_for_rules` loads the full
        # ORM row, so `.report` (the JSON column) is available.
        is_fallback = _inv is not None and is_pipeline_fallback(getattr(_inv, "report", None))
        # E2.1: a failed RETRY stacked on the standing verdict. The newest run of
        # any status (`latest_any`) is the "last attempt"; it's a failure only when
        # it's newer than the genuine standing verdict AND terminal-non-complete or
        # a fallback. Reuses data already in hand — no per-rule query.
        newest_run = latest_any.get(g.rule_name)
        last_attempt = _last_attempt(newest_run, _inv, mix_since, mix_until)
        if inv_id and inherited and _inv is not None:
            reason = _inherited_reason(_inv)
        elif inv_id and g.count > 1:
            reason = f"Verdict from 1 of {g.count} events investigated"
        window_run = worst_runs.get(g.rule_name)
        acts = names.get(g.rule_name, rule_marks.RuleNames())
        worst_verdict, worst_conf, worst_inv = _worse_than(window_run, verdict)
        verdict_ends, window_ends = _run_ends(_inv), _run_ends(window_run)
        shown_run = shown_runs.get(g.rule_name)
        reason_line = reasons.get(shown_run.id) if shown_run is not None else None
        analyst = (
            analyst_by_alert.get(inv_svc.alert_group_id(_inv) or "") if _inv is not None else None
        )
        siblings: list[AlertSiblingOut] | None = None
        sibling_count: int | None = None
        siblings_partial: bool | None = None
        if sibling_index is not None:
            siblings_partial = sibling_index.partial(
                sib.group_ref(g.kind, g.rule_name), latest=_alert_time(g.latest_ts)
            )
            siblings, sibling_count = _siblings_of(
                sib.group_ref(g.kind, g.rule_name),
                sibling_index,
                kinds=page_kinds,
                hidden=set() if include_muted else muted_rules,
                verdicts=verdicts,
                window_runs=worst_runs,
            )
        (muted_out if hidden else out).append(
            AlertGroupOut(
                id=g.latest_id or g.rule_name,
                name=g.rule_name,
                kind=_kind(g.kind),
                sev=_sev(g.severity),
                count=g.count,
                verdict=verdict,
                conf=conf,
                latest=_ago(g.latest_ts),
                latestTs=g.latest_ts or "",
                inherited=inherited,
                owner=assigned["owner"] if assigned else None,
                ownedAt=_iso_utc(assigned["assigned_at"]) if assigned else None,
                state=assigned["state"] if assigned else None,
                stateBy=assigned["state_by"] if assigned else None,
                src=g.src_ip,
                dst=g.dst_ip,
                host=g.host,
                srcCount=g.source_count,
                events=[],
                # Completed verdict's investigation if there is one, else the
                # in-flight run's id so a "Triaging…" row opens its live drawer.
                invId=inv_id or running_inv_ids.get(g.rule_name) or None,
                inheritedReason=reason,
                # "Triaging…" means this group has a LIVE investigation right now —
                # keyed off the DB (latest run status == "running"), not the sweep's
                # queue. The worker is sequential, so exactly the in-flight group
                # shows it; the pill clears the instant that run finishes, and the
                # triaging count matches the running-investigations count. Queued
                # groups stay "untriaged" (their true state) until their turn.
                triaging=is_running,
                ackedCount=g.acked_count,
                escalatedCount=g.escalated_count,
                unconfirmedEscalations=g.unconfirmed_count,
                ackedBy=acts.acked_by,
                ackedAt=_iso_utc(acts.acked_at) or None,
                deletedBy=acts.deleted_by,
                deletedAt=_iso_utc(acts.deleted_at) or None,
                muted=is_muted,
                fallback=is_fallback,
                lastAttempt=last_attempt,
                attemptFailed=_attempt_failed(newest_run, _inv, last_attempt),
                verdictAt=_iso_utc(getattr(_inv, "created_at", None)) or None,
                verdictCounts=mix.get(g.rule_name, {}),
                windowVerdict=_verdict(window_run.verdict) if window_run is not None else None,
                windowConf=window_run.confidence if window_run is not None else None,
                windowInvId=window_run.id if window_run is not None else None,
                verdictBy=_verdict_by(_inv),
                verdictSetAt=_verdict_set_at(_inv),
                windowBy=_verdict_by(window_run),
                windowSetAt=_verdict_set_at(window_run),
                worstVerdict=worst_verdict,
                worstConf=worst_conf,
                worstInvId=worst_inv,
                analystVerdict=_verdict(analyst.verdict) if analyst is not None else None,
                analystBy=analyst.resolved_by if analyst is not None else None,
                analystSetAt=_utc_or_none(analyst.resolved_at) if analyst is not None else None,
                analystInvId=analyst.investigation_id if analyst is not None else None,
                siblings=siblings,
                siblingCount=sibling_count,
                siblingsPartial=siblings_partial,
                cases=case_links.get(g.rule_name, ([], False))[0],
                casesComplete=case_links.get(g.rule_name, ([], False))[1],
                waitingActions=waiting_by_rule.get(g.rule_name, 0),
                headline=_headline(_inv, marks),
                windowHeadline=_headline(window_run, marks),
                reasonShort=reason_line.text if reason_line is not None else None,
                reasonShortLabel=reason_line.label if reason_line is not None else None,
                citations=citation_counts.get(_inv.id) if _inv is not None else None,
                windowCitations=(
                    citation_counts.get(window_run.id) if window_run is not None else None
                ),
                lead=row_leads.get(_inv.id) if _inv is not None else None,
                windowLead=row_leads.get(window_run.id) if window_run is not None else None,
                campaign=link_for(campaigns, inv_id, beyond_waits),
                windowCampaign=link_for(
                    campaigns, window_run.id if window_run is not None else None, beyond_waits
                ),
                verdictSrc=verdict_ends[0],
                verdictDst=verdict_ends[1],
                windowSrc=window_ends[0],
                windowDst=window_ends[1],
                heldAlerts=len(held_by_rule.get(g.rule_name, [])),
                heldHit=any(a.reason == "ioc_hit" for a in held_by_rule.get(g.rule_name, [])),
                heldNote=rd.held_alerts_sentence(held_by_rule.get(g.rule_name, [])) or None,
                verdictClosed=_closed_of(_inv, closed),
                windowClosed=_closed_of(window_run, closed),
            )
        )
    hosts: dict[str, HostNameOut | None] | None = None
    if links:
        ends = (
            end
            for g in [*out, *muted_out]
            for end in (g.src, g.dst, g.verdictSrc, g.verdictDst, g.windowSrc, g.windowDst)
        )
        hosts = await _machines_of(request, settings, ends)
    return AlertQueueOut(
        groups=out,
        truncated=page.truncated,
        other_docs=page.other_docs,
        incomplete=page.incomplete,
        mutedHidden=len(muted_hidden),
        mutedGroups=muted_out,
        hosts=hosts,
    )


class InvestigationSiblingsOut(BaseModel):
    """The groups that share the flow of the alert of one report (R2-D9).

    The NTLMv1 report (a false positive) and the WMIExec report (a true
    positive) covered one attack step 2.6 s apart, and neither named the
    other. The investigation page names them from this.
    """

    # Worst verdict first, at most _SIBLINGS_SHOWN. None means no sibling
    # data, and ``reason`` says why.
    siblings: list[AlertSiblingOut] | None = None
    siblingCount: int | None = None
    # True when the read listed fewer groups than the flow holds. None when
    # there is no sibling data.
    partial: bool | None = None
    # The window the read covered, as ISO UTC. The Show action of the report
    # opens the Alerts list on it, so the row of each sibling is in the list.
    windowFrom: str | None = None
    windowTo: str | None = None
    # "no_alert": the run investigated no alert, a hunt or a lead. "grid":
    # the grid did not answer. None when the read answered.
    reason: Literal["no_alert", "grid"] | None = None


def _stored_alert(events: list[Any]) -> dict[str, Any]:
    """The alert the run stored with its context, or an empty mapping."""
    for e in events:
        if e.kind in ("enriched_alert_context", "alert_context"):
            alert = (e.payload or {}).get("alert")
            return alert if isinstance(alert, dict) else {}
    return {}


def _alert_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


@router.get("/alerts/siblings", response_model=InvestigationSiblingsOut)
async def investigation_siblings(
    request: Request,
    inv_id: str = Query(..., min_length=1, max_length=64),
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> InvestigationSiblingsOut:
    """The groups that share the flow of the alert of one investigation.

    One grid search, anchored on the stored alert time: its community id
    within one hour, and the same two hosts within five minutes. The verdict
    of each sibling is its standing verdict. A failed read answers 200 with
    no sibling data. Nothing here reaches the model.
    """
    async with request.app.state.db_sessionmaker() as db:
        got = await inv_svc.get_with_events(db, inv_id)
    if got is None:
        raise api_error(404, "not_found", "No investigation has this id.")
    inv, events = got
    subject = inv.subject_json
    if (
        inv.kind in inv_svc.PROMOTED_KINDS
        or (isinstance(subject, dict) and subject.get("type") == "hunt")
        or not inv.rule_name
    ):
        return InvestigationSiblingsOut(reason="no_alert")
    alert = _stored_alert(events)
    own = sib.group_ref(inv.kind, inv.rule_name)
    community = inv.community_id or alert.get("network_community_id")
    at = _alert_time(alert.get("timestamp"))
    around = (inv.created_at or datetime.now(UTC).replace(tzinfo=None)).replace(tzinfo=UTC)
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            index = await sib.fetch_alert_siblings(
                elastic,
                settings,
                own=own,
                community_id=str(community) if community else None,
                src=str(alert.get("source_ip") or inv.src_ip or "") or None,
                dst=str(alert.get("destination_ip") or inv.dest_ip or "") or None,
                at=at,
                around=around,
            )
    except Exception as exc:
        _LOGGER.info("alerts: the same-flow read of %s failed (%s)", inv_id, type(exc).__name__)
        return InvestigationSiblingsOut(reason="grid")
    names = sorted(r.name for r in index.links(own))
    verdicts: dict[str, Investigation] = {}
    if names:
        async with request.app.state.db_sessionmaker() as db:
            verdicts = await _standing_verdicts(db, names)
    siblings, count = _siblings_of(
        own, index, kinds={}, hidden=set(), verdicts=verdicts, window_runs={}
    )
    lo, hi = sib.alert_window(at, around)
    return InvestigationSiblingsOut(
        siblings=siblings,
        siblingCount=count,
        partial=index.partial(own),
        windowFrom=_iso_utc(lo),
        windowTo=_iso_utc(hi),
    )


class AlertsEmptyReasonOut(BaseModel):
    """Why the alerts feed is showing nothing, in the house ``{reason, hint}`` shape.

    An empty queue has two causes that look identical on screen: the grid is
    quiet, or the configured filter does not match how this grid labels an
    alert. The second one measured 2 documents against 25 on a live grid, hid
    22 unreviewed endpoint alerts, and read to the analyst as a calm night.

    ``reason`` is the machine half:

    * ``not_empty``       the feed is not empty; there is nothing to explain.
    * ``quiet``           no alert in this window matches an alert label.
    * ``gap``             no alert in this window matches an alert label, and
      the window overlaps a grid gap. The grid held no data for those hours,
      so the window is blind there. The hint names the gap hours. Never
      ``quiet``: a blind window and a quiet one read the same on screen.
    * ``filter_mismatch`` the configured filter matched nothing and another
      label did. The hint names which, how many, and one exact filter to set:
      the configured filter widened with that label, never the label on its
      own, since a grid can label its highest-value alerts one way and
      everything else another. Most matches wins, and a tie goes to a label
      the shipped default already unions.
    * ``bad_filter``      the configured filter is not valid OQL, so the feed
      is empty on every request whatever the grid holds. Nothing to widen and
      no counts to compare, so the hint names the shipped default.
    * ``unknown``         the counts could not be read. Never ``quiet``: an
      unreadable grid answered as a calm one is the failure this endpoint
      exists to end, and a half-read index undercounts every label at once,
      which can manufacture a perfect-looking mismatch out of nothing.

    ``extra="forbid"`` so a refactor cannot quietly widen this past the two
    fields (the ``PreflightSummaryOut`` precedent): per-label counts and the
    operator's filter text stay on the admin doctor read.
    """

    model_config = ConfigDict(extra="forbid")

    reason: Literal["not_empty", "quiet", "gap", "filter_mismatch", "bad_filter", "unknown"]
    hint: str


# The hint states what the counts show and nothing more. It said "The
# configuration is sound.", which no count can prove (dogfood 2026-10-06).
_QUIET_HINT = "No alert in this window matches an alert label. The grid is quiet."


async def _gap_hint(
    request: Request, settings: Settings, range_: str, from_: str | None, to: str | None
) -> str | None:
    """The hint for an empty window that overlaps a grid gap, or None.

    The store answers, never the grid. A store that cannot be read gives None,
    and the route says what it said before.
    """
    since, until = _mix_window(range_, from_, to, settings.so_timezone)
    end = until or datetime.now(UTC).replace(tzinfo=None)
    try:
        async with request.app.state.db_sessionmaker() as db:
            gaps = await gaps_svc.overlapping(db, since=since, until=end)
    except Exception:
        _LOGGER.warning("alerts empty-reason: the grid gaps could not be read", exc_info=True)
        return None
    if not gaps:
        return None
    named = " ".join(gaps_svc.describe(g) for g in gaps[:2])
    more = len(gaps) - 2
    rest = f" {more} more grid gaps overlap this window." if more > 0 else ""
    return (
        f"No alert in this window matches an alert label. {named}{rest} "
        "The alert count over those hours is unknown."
    )


@router.get("/alerts/empty-reason", response_model=AlertsEmptyReasonOut)
async def alerts_empty_reason(
    request: Request,
    range_: str = Query("24h", alias="range"),
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> AlertsEmptyReasonOut:
    """Tell a quiet grid apart from a filter that matched nothing.

    A SEPARATE request on purpose. Folding these counts into ``list_alerts``
    would put four extra searches on a screen that polls every ten seconds, for
    the case that is normal on a calm grid; the console calls this only when
    the list came back empty. It is still cheaper than the thing it explains:
    four ``size=0`` counts in one round trip, against the list route's two
    aggregations with ``top_hits``.

    Always answers 200. This is advice about an empty screen, and an advisory
    that can itself fail with an error card leaves the analyst worse off than
    the silence it replaced; every failure lands in ``unknown`` with the hint
    the list route's 503 would have carried. The one exception is a malformed
    absolute window, which is the caller's bug and 400s exactly as the list
    route 400s it.
    """
    _check_filters(range_=range_, from_=from_, to=to)
    # Tell the two OQL failures apart before they blur into one hint: parse the
    # configured filter on its own first, so a rejection there is unambiguously
    # the filter. Anything the counting call then rejects is the caller's
    # window, and a bad window is a 400, not an explanation of an empty feed.
    try:
        aq.build_filter(
            settings,
            time_range=range_,
            severity=None,
            oql=None,
            dataset_oqls=[settings.webui_alerts_query],
        )
    except OqlValidationError as exc:
        return AlertsEmptyReasonOut(
            reason="bad_filter",
            hint=(
                f"WEBUI_ALERTS_QUERY is not valid OQL. The parser says: {exc}. The alerts "
                f"feed is empty whatever the grid holds. Set it to {DEFAULT_ALERTS_QUERY}. "
                "In Settings it is Queries, then Alerts query of the console. Run "
                "`soc-ai doctor` for the count under every label on your grid."
            ),
        )

    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            counts = await aq.count_alert_labels(
                elastic,
                settings,
                time_range=range_,
                abs_from=from_,
                abs_to=to,
                time_zone=settings.so_timezone,
            )
    except OqlValidationError as exc:
        raise oql_refusal(exc) from exc
    except (TimeoutError, TransportError) as exc:
        return AlertsEmptyReasonOut(reason="unknown", hint=_grid_unavailable(exc)["hint"])
    except ApiError as exc:
        # _es_api_error_http owns the 400-vs-503 split (429 and 408 are the grid
        # struggling, not a bad query). Read the class off the status it chose
        # rather than its body, whose declared type is a plain string.
        query_side = _es_api_error_http(exc).status_code == 400
        return AlertsEmptyReasonOut(
            reason="unknown",
            hint=(
                "Elasticsearch rejected the count. Check EVENTS_INDEX_PATTERN and the time range."
                if query_side
                else _GRID_UNAVAILABLE["hint"]
            ),
        )

    configured, configured_row = next(iter(counts.items()))
    if configured_row.total > 0:
        return AlertsEmptyReasonOut(reason="not_empty", hint="")
    # Most matches wins; a tie goes to a label the shipped default already
    # unions. Before that second key, ties went to whichever label
    # ALERT_LABEL_CANDIDATES happened to list first, an order written for the
    # doctor's output and not for a recommendation — and it named ``tags:alerts``
    # over ``event.kind:alert``, a label this project has measured but cannot
    # explain and which the product does not ship, over one it does.
    #
    # ``default`` covers the state where the configured filter IS every known
    # label: nothing to compare against, so a zero best reads as quiet rather
    # than 500ing the one route an empty screen has left to ask.
    better, better_count = max(
        ((label, c.total) for label, c in counts.items() if label != configured),
        key=lambda pair: (pair[1], pair[0] in DEFAULT_ALERT_LABELS),
        default=("", 0),
    )
    if better_count == 0:
        # A window over a grid gap is blind for those hours. It must not read
        # as a quiet grid (dogfood 2026-10-19, R1-D2, R2-D2).
        gap_hint = await _gap_hint(request, settings, range_, from_, to)
        if gap_hint is not None:
            return AlertsEmptyReasonOut(reason="gap", hint=gap_hint)
        return AlertsEmptyReasonOut(reason="quiet", hint=_QUIET_HINT)
    return AlertsEmptyReasonOut(
        reason="filter_mismatch",
        hint=(
            f"The alerts feed matched nothing in this window. {better} matches "
            f"{better_count} that the feed cannot see. The queue is empty because of "
            "the filter. The grid is not quiet. Set WEBUI_ALERTS_QUERY="
            f"{aq.widen_alert_filter(configured, better)}. In Settings it is Queries, "
            "then Alerts query of the console. Run `soc-ai doctor` for the count under "
            "every label."
        ),
    )


def _state_hold(row: AlertEventOut, hold: inv_svc.HeldInheritedAlert | None) -> None:
    """Put the hold of an inheriting alert on its row, unless the alert is acknowledged."""
    if hold is not None and not row.acknowledged:
        row.holdReason = hold.reason
        row.holdNote = rd.held_alert_note(hold)


@router.get("/alerts/events", response_model=list[AlertEventOut])
async def list_group_events(
    request: Request,
    rule_name: str,
    kind: str = "suricata",
    range_: str = Query("24h", alias="range"),
    severity: str | None = None,
    q: str | None = Query(None, max_length=_OQL_Q_MAXLEN),
    hide_acked: bool = Query(False),
    size: int = Query(aq.EVENTS_PER_GROUP, ge=1, le=aq.MAX_EVENTS),
    offset: Annotated[StoreInt, Query(ge=0)] = 0,
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> list[AlertEventOut]:
    """Flat events for one detection group, newest first (the row-expand view).

    Paginate large groups with ``size`` + ``offset`` ("load more")."""
    _check_rule_name(rule_name)
    _check_filters(range_=range_, from_=from_, to=to, severity=severity)
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            events = await aq.fetch_group_events(
                elastic,
                settings,
                rule_name=rule_name,
                kind=kind,
                time_range=range_,
                severity=severity,
                oql=q,
                size=size,
                offset=offset,
                hide_acked=hide_acked,
                abs_from=from_,
                abs_to=to,
                time_zone=settings.so_timezone,
            )
    except OqlValidationError as exc:
        raise oql_refusal(exc) from exc
    except (TimeoutError, TransportError) as exc:
        raise _grid_read_error(exc, analyst_query=q) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc

    # Two batched DB lookups — no per-event queries (no N+1).
    # 1. Direct: events whose exact es_id was investigated.
    # 2. Pair: events matching a (rule, src_ip, dst_ip) from a complete investigation.
    # The verdict of the rule on other machines is not the verdict of an alert.
    # A third tier lent it, so an alert that nobody investigated showed the
    # verdict of another flow and offered no Investigate (panel 1.6.2, F9). The
    # row of the group shows the verdict of the rule and names its flow.
    async with request.app.state.db_sessionmaker() as db:
        direct = await inv_svc.latest_for_alerts(db, [e.es_id for e in events])
        # A missing endpoint DEGRADES to "" rather than dropping the event from the
        # pair tier — the same key the sweep planner's clustering builds, through
        # the same constructor. Filtering to both-endpoints-present meant a
        # host/process detection could never match its own cluster's verdict.
        keys = [inv_svc.pair_key(rule_name, e.src_ip, e.dst_ip, e.subject_host) for e in events]
        pair_map = await inv_svc.latest_for_pairs(
            db, keys, window_days=settings.webui_inherit_window_days
        )
        # The rows of the pair tier hold no report, so the store names their persons.
        pair_persons = await _verdict_acts(db, [inv.id for inv in pair_map.values()])
        held = {
            a.alert_es_id: a
            for a in await rd.held_alerts(db, settings, rule_names=[rule_name], with_action=True)
        }
        claims = await esc_svc.open_claims(
            db, [e.es_id for e in events], now=datetime.now(UTC).replace(tzinfo=None)
        )

    ends = [end for e in events for end in (e.src, e.dst)]
    machines = await _machines_of(request, settings, ends)
    out: list[AlertEventOut] = []
    for e in events:
        base = AlertEventOut(
            id=e.es_id,
            src=e.src,
            dst=e.dst,
            host=e.host,
            hostIp=e.host_ip,
            sev=_sev(e.severity),
            port=e.dst_port,
            ts=e.timestamp,
            ago=_ago(e.timestamp),
            acknowledged=e.acknowledged,
            escalated=e.escalated,
            escalationNote=claim_note(claims[e.es_id]) if e.es_id in claims else None,
            srcMachine=machines.get(e.src),
            dstMachine=machines.get(e.dst),
        )
        direct_inv = direct.get(e.es_id)
        pair_inv = pair_map.get(inv_svc.pair_key(rule_name, e.src_ip, e.dst_ip, e.subject_host))
        # A DIRECT run of this exact alert only "owns" it (investigated, NOT
        # inherited) when it is complete (a landed verdict) or still running (an
        # in-flight re-run), or when it failed and a person set its verdict. Any
        # other error/cancelled direct run produced no verdict, so
        # it must NOT claim the alert — fall through to the inherited pair
        # verdict (same re-huntable treatment as blocks_rehunt). This is the fix
        # for "re-ran ON this alert but the pill still says inherited": the fresh
        # re-run's alert_es_id == this event's es_id, so it lands here and clears
        # the inherited flag.
        # The verdict the chip shows. A run in flight has none yet, and a
        # pipeline fallback reached none. The pair tier reads complete,
        # non-fallback runs only, and loads only the columns it names, so its
        # verdict is read as is.
        source: Investigation | None = None
        by_person = direct_inv is not None and inv_svc.failed_with_analyst_verdict(direct_inv)
        if direct_inv is not None and (direct_inv.status in ("complete", "running") or by_person):
            base.investigated = True
            base.invId = direct_inv.id
            base.inheritedReason = None
            base.investigatedAt = _inv_ago(direct_inv)
            if (
                direct_inv.status == "complete" or by_person
            ) and direct_inv.is_fallback is not True:
                source = direct_inv
                base.verdictBy, base.verdictSetAt = (
                    _verdict_by(direct_inv),
                    _verdict_set_at(direct_inv),
                )
        elif pair_inv is not None:
            base.investigated = False
            base.invId = pair_inv.id
            base.inheritedReason = _inherited_reason(pair_inv)
            base.investigatedAt = _inv_ago(pair_inv)
            source = pair_inv
            base.verdictBy, base.verdictSetAt = pair_persons.get(pair_inv.id, (None, None))
        if source is not None and source.verdict:
            base.verdict = _verdict(source.verdict)
            base.conf = source.confidence
        _state_hold(base, held.get(e.es_id))
        out.append(base)
    return out


# ── Representative-event picker ────────────────────────────────────────────


class RepresentativeOut(BaseModel):
    alert_id: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    matched: int
    total: int
    reason: str


# The shape an event is clustered by when picking a representative: a missing
# endpoint coalesces to "" so no-flow events form their own legitimate shape
# instead of being excluded from the count.
_FlowKey = tuple[str, str, int | None]


def _flow_key(event: aq.AlertEvent) -> _FlowKey:
    return (event.src_ip or "", event.dst_ip or "", event.dst_port)


def _pick_representative(
    events: list[aq.AlertEvent],
) -> tuple[aq.AlertEvent, int, str]:
    """Return (event, matched_count, reason) for the most-representative event.

    Selection rule:
    1. Count occurrences of each (src_ip, dst_ip, dst_port) shape across ALL
       events, coalescing a missing endpoint to "" (see :func:`_flow_key`).
    2. Modal shape wins; ties broken by the most-recent event in that shape.
    3. Within the winning shape choose the *newest* event.

    Counting only both-endpoints-present events is what this used to do, and on a
    host/process detection — which carries no source/destination at all — it meant
    a single stray flow-bearing event could be elected "most representative" of a
    cluster it was a 1-in-N outlier of, sending the operator's hunt at the outlier.
    A group with no flow anywhere degenerates to one shape, so the representative
    is simply its newest event (what the old no-IP fallback did) — but ``matched``
    now reports the whole shape instead of a hardcoded 1.
    """
    counts: Counter[_FlowKey] = Counter(_flow_key(e) for e in events)
    # Find the maximum count, then among all shapes with that count pick the one
    # whose most-recent event is latest (tie-break by recency of the shape).
    max_count = max(counts.values())
    winning_keys = [t for t, c in counts.items() if c == max_count]

    def _key_newest_ts(key: _FlowKey) -> str:
        return max((e.timestamp for e in events if _flow_key(e) == key), default="")

    winning_key = max(winning_keys, key=_key_newest_ts)
    src_ip, dst_ip, dst_port = winning_key

    # Pick the newest event within the winning shape.
    candidates = [e for e in events if _flow_key(e) == winning_key]
    representative = max(candidates, key=lambda e: e.timestamp)

    if not src_ip and not dst_ip:
        # Never render "— → —": these events observed no flow, they didn't lose one.
        shape = "These events carry no network flow. The detection is host-shaped."
    else:
        dst_label = f"{dst_ip or '—'}:{dst_port}" if dst_port is not None else (dst_ip or "—")
        shape = f"The most common flow is {src_ip or '—'} → {dst_label}."
    reason = (
        f"{shape} {max_count} of {len(events)} events match it."
        f" The representative is the newest of them, from {utc_text(representative.timestamp)}."
    )
    return representative, max_count, reason


@router.get("/alerts/representative", response_model=RepresentativeOut)
async def get_representative(
    rule_name: str,
    kind: str = "suricata",
    range_: str = Query(aq.DEFAULT_RANGE, alias="range"),
    severity: str | None = None,
    q: str | None = Query(None, max_length=_OQL_Q_MAXLEN),
    hide_acked: bool = Query(False),
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> RepresentativeOut:
    """Pick the most-representative event for a detection group.

    Selects the event whose (src_ip, dst_ip, dst_port) tuple is the most
    common across up to 200 events in the cluster, breaking ties by recency.
    Returns the ES ``_id`` to hunt and a human-readable rationale so the UI
    can show the operator which event was chosen and why.

    Bounded by ``webui_grid_timeout_s`` like its sibling list routes. This one
    was the exception, and a grid that accepts connections without answering
    raises nothing for the arms below to catch — so the picker sat on the ES
    client's retry budget (~90 s at shipped defaults) while the analyst waited
    on the button that opens an investigation.
    """
    _check_rule_name(rule_name)
    _check_filters(range_=range_, from_=from_, to=to, severity=severity)
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            events = await aq.fetch_group_events(
                elastic,
                settings,
                rule_name=rule_name,
                kind=kind,
                time_range=range_,
                severity=severity,
                oql=q,
                size=aq.MAX_EVENTS,
                hide_acked=hide_acked,
                abs_from=from_,
                abs_to=to,
                time_zone=settings.so_timezone,
            )
    except OqlValidationError as exc:
        raise oql_refusal(exc) from exc
    except (TimeoutError, TransportError) as exc:
        raise _grid_read_error(exc, analyst_query=q) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc

    if not events:
        raise HTTPException(
            status_code=404,
            detail={"reason": "no_events", "hint": "The window holds no events for this rule."},
        )

    rep, matched, reason = _pick_representative(events)
    return RepresentativeOut(
        alert_id=rep.es_id,
        src_ip=rep.src_ip,
        dst_ip=rep.dst_ip,
        dst_port=rep.dst_port,
        matched=matched,
        total=len(events),
        reason=reason,
    )


# ── The alert part of the needs-you count ──────────────────────────────────

# The window the needs-you count reads alert groups over. The console links the
# count to the Alerts list on the same window, with acknowledged groups hidden,
# so the number on the badge is the number the list shows.
NEEDS_YOU_ALERT_RANGE = "7d"

# The longest window of the alert groups item of Needs you under a page
# window. A grid read of the alert groups over months is slow, and the Alerts
# presets end at 30 days (bulk plan, design-analyst section 4).
NEEDS_YOU_ALERT_CAP = timedelta(days=30)
# The page computes the bounds of a preset a moment before the server reads
# them. A window of 30 days and a few seconds is the preset of 30 days, and
# the cap does not cut it.
_ALERT_CAP_MARGIN = timedelta(minutes=5)


def needs_you_alert_window(
    since: datetime | None, until: datetime | None, now: datetime
) -> tuple[datetime, datetime, bool]:
    """The window of the alert groups item for a page window, and whether the cap cut it.

    All bounds are naive UTC. A window with no end ends at ``now``. A window
    with no start, or a window longer than :data:`NEEDS_YOU_ALERT_CAP`, keeps
    the last 30 days before its end. The end is the anchor of the window, as
    on the Alerts list.
    """
    end = until if until is not None else now
    floor = end - NEEDS_YOU_ALERT_CAP
    if since is None or since < floor - _ALERT_CAP_MARGIN:
        return floor, end, True
    return since, end, False


def _grid_bound(value: datetime) -> str:
    """A naive UTC bound as ISO text with a ``Z``: the grid reads it in UTC."""
    aware = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return aware.astimezone(UTC).replace(tzinfo=None).isoformat() + "Z"


async def untriaged_group_count(
    request: Request,
    *,
    range_: str = NEEDS_YOU_ALERT_RANGE,
    since: datetime | None = None,
    until: datetime | None = None,
) -> UntriagedGroups:
    """The alert groups with no verdict in the window.

    The count reads the Alerts list itself: the same grid query, the same mute
    rule and the same verdict join. A second query written for the count would
    drift from the list it links to. Acknowledged groups are hidden, as on the
    list the console opens. A group with a run in flight counts, because the
    list shows it under the "Untriaged" filter too.

    ``since`` and ``until`` read an absolute window, naive UTC, in place of
    ``range_``: the page window of Needs you. The window keeps at most its
    last 30 days (:func:`needs_you_alert_window`).

    ``count`` holds each waiting group of every read. After a cut read it holds
    the severe groups that the cut dropped, so the title of the item names no
    group that the count leaves out.

    A grid failure raises, like the list does. The caller decides how to say
    that one part of the count is unknown.
    """
    settings = request.app.state.settings
    from_: str | None = None
    to: str | None = None
    if since is not None or until is not None:
        start, end, _ = needs_you_alert_window(since, until, datetime.now(UTC).replace(tzinfo=None))
        range_, from_, to = "custom", _grid_bound(start), _grid_bound(end)

    async def read(severity: str | None) -> AlertQueueOut:
        return await list_alerts(
            request,
            range_=range_,
            severity=severity,
            q=None,
            sort="count",
            from_=from_,
            to=to,
            hide_acked=True,
            include_muted=False,
            settings=settings,
            elastic=get_elastic(request),
        )

    queue = await read(None)
    listed = list(queue.groups)
    rows = [g for g in queue.groups if _waits_for_verdict(g)]
    incomplete = queue.incomplete
    severe_floor = False
    failure: BaseException | None = None
    if queue.truncated:
        # The cut keeps the groups with the most events, so a malware alert
        # with one event is the first group that it drops. Two more reads name
        # the severe groups. A failed one leaves a count standing.
        for more in await asyncio.gather(*(read(s) for s in SEVERE), return_exceptions=True):
            if isinstance(more, BaseException):
                _LOGGER.warning("needs-you: a severity read failed (%s)", type(more).__name__)
                severe_floor = True
                failure = more
                continue
            severe_floor = severe_floor or more.truncated or more.incomplete is not None
            incomplete = incomplete or more.incomplete
            rows += [g for g in more.groups if _waits_for_verdict(g)]
            listed += more.groups
        if failure is not None and not rows:
            # No group was found, and one severity was not read. The count is
            # unknown: a zero here hides a severe alert.
            raise failure
    # A group with alerts of two severities is in two reads. It takes the
    # worst one.
    severe: dict[tuple[str, str], str] = {}
    for g in sorted(rows, key=lambda g: g.sev != "critical"):
        if g.sev in SEVERE:
            severe.setdefault((g.kind, g.name), g.sev)
    return UntriagedGroups(
        count=len({(g.kind, g.name) for g in rows}),
        floor=queue.truncated,
        severe=tuple((sev, name) for (_, name), sev in severe.items()),
        severe_floor=severe_floor,
        incomplete=incomplete,
        failed=len({(g.kind, g.name) for g in rows if g.attemptFailed}),
        alerts=alert_counts(listed),
    )


def _waits_for_verdict(g: AlertGroupOut) -> bool:
    """True when Needs you counts the group: the Untriaged filter of the list.

    A pipeline fallback holds a placeholder verdict. The group has no verdict,
    unless an investigation in the page window gave one. No other item of Needs
    you held such a group (panel 1.6.2, M24).
    """
    return g.verdict == "untriaged" or (g.fallback and g.windowVerdict is None)
