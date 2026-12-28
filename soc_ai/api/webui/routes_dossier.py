"""Host-dossier endpoints: see what the system believes about a host, and flip it.

The dossier keeps two physically separate lanes per field — what the network sweep
inferred, and what an operator declared — and there is no stored "current value"
column at all. Every response in this module therefore comes out of
:mod:`soc_ai.dossier.resolve`, the one function that decides what a field
effectively says. Reading a raw ``inferred_value`` / ``operator_value`` column
into a response body would be a second answer to that question, and the API and
the investigation prompt would start describing different hosts.

Read is the analyst default (the shared router carries ``require_api_auth``);
the four routes that change something are admin-gated, because relabelling a
host's criticality is how you bury it.

Absence is deliberately not an error. ``GET /dossiers/{ip}`` answers ``found:
false`` for an address the sweep has no row for, so the entity card can say "no
dossier for this host" — the same thing the prompt block says out loud — rather
than rendering an error state that reads as "nothing notable". A path segment
that is not an address at all IS a 404: this resource is keyed on IPs, and a
hostname cannot name a row in it.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.api.bounds import StoreInt, StoreTime, check_window
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.security import identify_caller
from soc_ai.api.webui._errors import api_error, oql_refusal
from soc_ai.api.webui._shared import _iso_utc, require_admin_api, router
from soc_ai.api.webui.routes_alerts import _es_api_error_http, _grid_unavailable
from soc_ai.config import Settings
from soc_ai.dossier.coverage import coverage_window, host_coverage, plane_label
from soc_ai.dossier.infer import ROLE_VOCABULARY
from soc_ai.dossier.resolve import (
    DEFAULT_MIN_CONFIDENCE,
    DEFAULT_STALENESS_HOURS,
    ResolvedConflict,
    ResolvedDossier,
    ResolvedField,
    resolve_dossier_from_settings,
    resolve_field,
    unknown_dossier,
)
from soc_ai.dossier.types import DOSSIER_FIELDS
from soc_ai.errors import OqlValidationError
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import entity_profiles, host_machines
from soc_ai.store import host_dossier as dossier_store
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import DossierRun
from soc_ai.webui import host_activity as activity_query
from soc_ai.webui.deps import current_user
from soc_ai.webui.host_activity_window import fetch_host_activity_between

_LOGGER = logging.getLogger(__name__)

# Sort keys the store understands. Spelled as a Literal so a typo is a 422 with
# the legal set in the OpenAPI schema rather than a silent fall back that
# leaves the operator wondering why the column header lied. "attention" — what
# needs the operator, worst first — is the default: sorted by last_seen the
# anonymous tail floats and the one host that matters lands last. "importance"
# — graded critical/high first, then named, then the rest of the grading — is
# what the Hosts SCREEN asks for and lands on; the two answer deliberately
# different questions (see the store's two order builders), and the screen
# names its own landing view.
DossierSort = Literal[
    "importance", "attention", "last_seen", "first_seen", "ip", "stale", "event_count"
]

# Audit kinds, as STRING LITERALS on purpose: the docs-vs-code accuracy gate
# scans for literal emissions, and the AuditKind enum lives in a module this one
# does not own.
_AUDIT_OVERRIDE = "dossier_override"
_AUDIT_CONFLICT = "dossier_conflict_nudge"


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class DossierConflictOut(BaseModel):
    """An OPEN disagreement between the two lanes, with its throttle state."""

    kind: str | None = None  # 'mismatch' | 'retracted' | 'rebound'
    first_seen_at: str | None = None
    observations: int = 0
    last_prompted_at: str | None = None
    # Doubles as the notification cycle id: a client-side dismissal keyed on it
    # sticks for this prod and does not hide the next one.
    prompt_count: int = 0
    snoozed_until: str | None = None


class DossierFieldBriefOut(BaseModel):
    """One resolved field, list-weight: the answer without the paper trail.

    The list can return 200 hosts x 12 fields; shipping each field's evidence
    blob and both lanes' bookkeeping would make the host list heavier than the
    detail card it links to. Everything here still comes from the resolver.
    """

    field: str
    value: str | None = None
    value_json: Any | None = None
    source: str | None = None  # 'operator', a provenance rung, or null
    confidence: float = 0.0
    strength: str = "none"
    # Null when the field resolved; otherwise why it did not
    # ('stale' | 'low_confidence' | 'no_signal').
    reason: str | None = None
    overridden: bool = False
    conflict_kind: str | None = None
    # The sweep's guess under a withheld answer, so a list row can name it
    # ("server · low confidence") and not a bare "possibly" over nothing.
    inferred_value: str | None = None
    # Last build that EVALUATED this field, even if it concluded nothing. Null
    # means never evaluated. A stale row states its age from it.
    last_run_at: str | None = None


class DossierFieldOut(DossierFieldBriefOut):
    """One resolved field with both lanes and the evidence behind them.

    The ``inferred_*`` attributes are the belief underneath the answer. They are
    populated even when an operator override wins, because an override suppresses
    EFFECT and never OBSERVATION — the conflict card argues from exactly this
    pair, and a response that dropped the losing lane could not show it.
    """

    evidence: dict[str, Any] = Field(default_factory=dict)
    observed_at: str | None = None
    first_seen: str | None = None
    retracted_at: str | None = None
    operator_actor: str | None = None
    operator_note: str | None = None
    operator_set_at: str | None = None
    inferred_value_json: Any | None = None
    inferred_confidence: float | None = None
    inferred_source: str | None = None
    # Why the inference lane alone does not resolve ('stale' |
    # 'low_confidence' | 'no_signal'), or null when it does. Under a
    # declaration it says what removing the declaration leaves.
    inference_reason: str | None = None
    conflict: DossierConflictOut | None = None


class DossierRowOut(BaseModel):
    """One host in the host list."""

    ip: str
    found: bool = True
    fields: list[DossierFieldBriefOut] = Field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    last_built_at: str | None = None
    last_observed_at: str | None = None
    event_count: int = 0
    # Set when a DIFFERENT machine appears to hold this address now — an override
    # on this row may describe a host that has moved on.
    identity_rebound_at: str | None = None
    build_error: str | None = None
    override_count: int = 0
    conflict_count: int = 0
    # An agent ON this machine is currently reporting about itself — any field
    # whose inference lane holds a live value at the 'hostlog' rung, per the
    # resolver's gates (ResolvedDossier.reporting). Explicit on the wire because
    # a client cannot derive it: an override masks the winning `source` on the
    # field it takes (a renamed host would read as agentless), and the staleness
    # window is a server knob. Same definition the summary's `reporting` counts.
    reporting: bool = False


class ProfileDimensionOut(BaseModel):
    """One dimension of a host's behavioural profile, for the host page.

    ``coverage`` is the load-bearing part. ``measured`` over an empty set means
    "this host genuinely does none of this"; ``blind`` means no plane on the
    grid can answer for it; ``learning`` means under seven days of history.
    Rendered identically, those are the most dangerous three words in the app.
    """

    dimension: str
    shape: str  # categorical | numeric | active_hours
    coverage: str
    # The Elasticsearch reason when ``coverage`` is ``unmeasurable``. The page
    # prints it in the row, so a refused query never reads as a quiet host.
    coverage_reason: str | None = None
    support_days: int
    window_days: int
    # A short, per-shape sentence the row can print without a client-side
    # interpreter: "8 ports · 445, 135, 88, …" or
    # "started per hour, median · work 42 · off 3 · weekend none".
    summary: str
    # For categorical dimensions, the members most often seen (name, count).
    top: list[tuple[str, int]] = Field(default_factory=list)


class DossierOut(DossierRowOut):
    """One host's full dossier: every field, both lanes, all evidence."""

    fields: list[DossierFieldOut] = Field(default_factory=list)  # type: ignore[assignment]
    # The behavioural profile the hunting layer scores departures against.
    # Served on the SAME read as the dossier so the two cannot describe
    # different builds of the same host.
    profile: list[ProfileDimensionOut] = Field(default_factory=list)
    # The other keys this machine is stored under: every address and every
    # name of the machine the address belongs to, and a first label no other
    # machine shares. Observations, leads and the host-log profile rows key on
    # ``host.name``, so a page that read the address alone showed none of them.
    aliases: list[str] = Field(default_factory=list)
    # Whether the profile sweep runs on this deployment. The profile panel
    # said "Turn profiles on in Config" over a host with too few events while
    # profiles were on. None from a route that does not read the setting.
    profiles_enabled: bool | None = None
    # The live ``dossier_lookback_days`` setting: the days of events each
    # sweep counts. The event count and the connection counts on the host
    # page cover this window, and the page states it beside each count. None
    # from a route that does not read the setting.
    lookback_days: int | None = None


class DossierListOut(BaseModel):
    rows: list[DossierRowOut]
    # The whole match set, not the page — the pager needs it and the client must
    # not have to guess from a short page.
    total: int
    limit: int
    offset: int


class DossierConflictRowOut(BaseModel):
    """One disagreement that has earned the operator's attention."""

    ip: str
    field: str
    kind: str | None = None
    first_seen_at: str | None = None
    observations: int = 0
    last_prompted_at: str | None = None
    prompt_count: int = 0
    snoozed_until: str | None = None
    # What the operator said vs what the builder keeps seeing — in BOTH lanes.
    # services_offered / activity_profile / management_plane are overridden
    # through value_json with the scalar left null, and those disagreements do
    # reach this list, so a row that carried only the scalars would render blank
    # on exactly the three fields whose conflict is hardest to read.
    operator_value: str | None = None
    operator_value_json: Any | None = None
    inferred_value: str | None = None
    inferred_value_json: Any | None = None
    identity_rebound_at: str | None = None
    href: str = ""


class DossierConflictsOut(BaseModel):
    # The nudge count, in the DetectionTuningSummaryOut.pending shape so the
    # dashboard renders it with the tuning nudge it already has.
    pending: int
    rows: list[DossierConflictRowOut]


class DossierSummaryOut(BaseModel):
    """Network-wide dossier counts — the WHOLE table, never the page on screen.

    The host list is paged in SQL at 50 rows against a 5,000-host cap, so every
    number here is answered by an aggregate. A client that derived any of them
    from the rows it happened to be holding would state a figure about a fiftieth
    of the network as if it were the network's.
    """

    hosts: int = 0
    never_built: int = Field(
        default=0,
        description=(
            "Hosts with no clean build on record: never swept at all, or the last "
            "sweep recorded an error."
        ),
    )
    named: int = Field(
        default=0,
        description=(
            "Hosts whose 'hostname' field the resolver asserts. The name comes from "
            "the operator lane, or it is an inferred name that clears the confidence "
            "floor and the staleness window. A stored name that the resolver withholds "
            "does not count, so this count agrees with the hostname column of the list."
        ),
    )
    reporting: int = Field(
        default=0,
        description=(
            "Hosts whose inference lane holds a value at the 'hostlog' rung. That "
            "value comes from an agent on the machine that reports about itself. The "
            "count reads the OBSERVATION, so an operator override on the field does "
            "not hide it."
        ),
    )
    conflicts: int = Field(
        default=0,
        description=(
            "Open disagreements past the observation gate. This is the count of "
            "/dossiers/conflicts."
        ),
    )
    roles: dict[str, int] = Field(
        default_factory=dict,
        description=(
            "Hosts per effective role. The role is the operator declaration if one "
            "exists. Otherwise it is an inferred role that the resolver asserts under "
            "the confidence floor and the staleness window. A host with no resolved "
            "role is in no bucket, so the values can sum to less than `hosts`. The "
            "difference is the unresolved remainder."
        ),
    )
    roles_low_confidence: int = Field(
        default=0,
        description=(
            "Hosts whose inferred role is fresh but sits below the confidence "
            "floor, and carries no operator value. Unscored by role-scoped hunts. "
            "The list's role filter '__low_confidence__' lists the same set."
        ),
    )
    roles_stale: int = Field(
        default=0,
        description=(
            "Hosts whose inferred role is older than the staleness window, and "
            "carries no operator value. The role filter '__stale__' lists them."
        ),
    )
    stale_hosts: int = Field(
        default=0,
        description=(
            "Hosts with a clean build older than the staleness window. A sweep "
            "that stopped running makes every answer stale."
        ),
    )
    reporting_stale: int = Field(
        default=0,
        description=(
            "Hosts whose agent was reporting at the last build, where that build "
            "is older than the staleness window. Not in 'reporting'."
        ),
    )
    staleness_hours: int = Field(
        default=DEFAULT_STALENESS_HOURS,
        description="The staleness window the counts above apply, in hours.",
    )
    last_built_at: str | None = Field(
        default=None,
        description="The newest build stamp in the table; null when nothing has ever been swept.",
    )
    schedule_enabled: bool = Field(
        default=False,
        description=(
            "Whether sweeps run on a schedule. Off by default, in which case these "
            "counts are only as fresh as the last manual Rebuild."
        ),
    )
    role_vocabulary: list[str] = Field(
        default_factory=lambda: list(ROLE_VOCABULARY),
        description=(
            "The classifier's closed role vocabulary (soc_ai.dossier.infer."
            "ROLE_VOCABULARY). Travels with the summary so the host filter and the "
            "declare datalist offer every role the classifier can emit, not only the "
            "ones a host on the current page happens to carry."
        ),
    )


class DossierOverrideIn(BaseModel):
    """An operator's declaration about one field.

    ``value_json`` exists for the three fields a scalar cannot carry
    (``services_offered``, ``activity_profile``, ``management_plane``); without
    it those would be the only fields an operator could never correct.
    """

    field: str = Field(min_length=1, max_length=64)
    value: str | None = Field(default=None, max_length=2000)
    value_json: Any | None = None
    note: str | None = Field(default=None, max_length=2000)


class DossierBulkOverrideIn(BaseModel):
    """One declaration, applied to a selection of hosts.

    Same three payload fields as :class:`DossierOverrideIn` plus the selection,
    because a bulk declare IS the single declare repeated — a second write shape
    would be a second way for the operator lane to be written, and the two-lane
    invariant only holds while there is one.
    """

    # Bounded well above MAX_BULK_HOSTS so an absurd payload is refused before it
    # is buffered, while a merely-too-large selection still gets the friendly 400.
    ips: list[str] = Field(default_factory=list, max_length=5000)
    field: str = Field(min_length=1, max_length=64)
    value: str | None = Field(default=None, max_length=2000)
    value_json: Any | None = None
    note: str | None = Field(default=None, max_length=2000)


class DossierBulkFailureOut(BaseModel):
    """One host the write did not land on, and why."""

    ip: str
    reason: str


class DossierBulkOverrideOut(BaseModel):
    """What the declaration did, host by host.

    A three-way partition, not a count: a selection can outlive a sweep, a
    single host can fail on its own, and "3 of 5" with no names leaves the
    operator re-checking all five by hand.

    ``updated`` took the declaration, ``not_found`` are hosts the sweep has
    never built a row for, ``failed`` hit an error of their own. Every arm names
    its hosts, and the audit line records what actually landed — a batch that
    half-succeeded and then 500'd was the one shape that told nobody anything.
    """

    updated: list[str]
    not_found: list[str]
    failed: list[DossierBulkFailureOut] = Field(default_factory=list)


class DossierRefreshOut(BaseModel):
    running: bool
    last_run: str | None = None
    last_summary: dict[str, Any] | None = None
    note: str | None = None


class DossierSweepHealthOut(BaseModel):
    """The sweep-health projection any authenticated caller may read.

    A CLOSED, six-field set — see :func:`dossier_sweep_health` for what each
    field is allowed to say and why nothing else crosses this boundary.
    ``extra="forbid"`` so a refactor that splats a richer object in here fails
    loudly instead of quietly widening the projection.
    """

    model_config = ConfigDict(extra="forbid")

    running: bool
    degraded: bool
    last_run: str | None = None
    error_count: int = 0
    schedule_enabled: bool
    schedule_interval_hours: int


# The activity models are built by splatting the query layer's dataclasses
# (``**asdict(peer)``), which makes them the one place in this module where the
# wire shape and an internal shape have to stay in step. Pydantic's default
# ``extra="ignore"`` would let a field added to the dataclass compile, typecheck
# and pass every test while never reaching the browser — the silent-drop class
# that once cost the agent its prefetched evidence. Fail loudly instead.
_WIRE_STRICT = ConfigDict(extra="forbid")


class HostPeerOut(BaseModel):
    """One address this host exchanged traffic with over the chosen window."""

    model_config = _WIRE_STRICT

    ip: str
    hostname: str | None = None
    direction: Literal["in", "out", "both"] = "out"
    ports: list[int] = Field(default_factory=list)
    events: int = 0
    alerted: bool = False
    # The key of the machine that holds the peer address, when the Hosts data
    # holds it. A peer link then opens the host page in one step. Each link
    # opened the entity page and redirected (lab round 2026-11-22, WI4).
    machine_key: str | None = None


class VolumePointOut(BaseModel):
    """One bar of the connection-volume chart.

    The series spans the whole range, and an empty hour or day is a zero bar.
    The bar count is not fixed: the first bar starts at the hour or day that
    holds the range start, so a 24 h series holds 25 bars. Render off ``ts``;
    never index by position.
    """

    model_config = _WIRE_STRICT

    ts: str
    events: int


class UserSeenOut(BaseModel):
    model_config = _WIRE_STRICT

    name: str
    events: int
    last_seen: str


class LatestInvestigationOut(BaseModel):
    model_config = _WIRE_STRICT

    id: str
    # Null while a run is still in flight — a live investigation is worth linking
    # to before it has concluded anything.
    verdict: str | None = None
    ts: str


class HostActivityOut(BaseModel):
    """What a host is DOING — read off the grid on the request that renders it.

    The dossier half of the host page is swept and cached; this half cannot be.
    A stale peer list would show a machine as quiet while it is beaconing.

    ``users`` is null, not ``[]``, for an address the grid holds no host-log
    authentication documents for; ``[]`` means it holds some that name nobody.
    The two need different copy — one is a coverage gap, the other a finding.

    Null is WINDOW-scoped. It means "no auth documents in the range you asked
    for", which an agent-carrying machine nobody logged into for 24h also
    returns. The page must say "no host auth logs in the last 24h" and must NOT
    say "this machine ships no host logs": the query cannot distinguish those,
    and asserting the stronger one sends someone to install an agent that is
    already running.
    """

    model_config = _WIRE_STRICT

    peers: list[HostPeerOut] = Field(default_factory=list)
    volume: list[VolumePointOut] = Field(default_factory=list)
    users: list[UserSeenOut] | None = None
    alerts_7d: int = 0
    # The alerts of the chosen range: the count the Alerts card shows.
    alerts: int = 0
    latest_investigation: LatestInvestigationOut | None = None
    # Set by the query layer's fold from the PRE-cut lengths, so the page's
    # "the N busiest…" footnotes state a cut that happened rather than
    # re-inferring one from a copied cap constant (which read exactly-cap lists
    # as truncated and went quietly false whenever the cap moved).
    peers_truncated: bool = Field(
        default=False,
        description="The server cap cut the ranked peer list. Rows fell off the end.",
    )
    users_truncated: bool = Field(
        default=False,
        description=(
            "The server cap cut the account list. This is always false when "
            "`users` is null, because an absent list is not a cut list."
        ),
    )
    conn_datasets: list[str] = Field(
        default_factory=list,
        description=(
            "Flow datasets that produced at least one conversation record for "
            "this host, busiest first. Empty means the host had no conversation "
            "records in the window. Only this list lets a client tell a quiet host "
            "from a grid whose sensor this build does not read. More than one entry "
            "means two sensors can count the same conversation, so the totals are "
            "an upper bound."
        ),
    )
    auth_datasets: list[str] = Field(
        default_factory=list,
        description=(
            "The host-log datasets that the users list reads. The list is the "
            "same for every host. It names what was read, also when `users` is null."
        ),
    )
    newest_event: str | None = Field(
        default=None,
        description=(
            "The time of the newest connection record for this host in the window. "
            "Null when the window holds no connection record."
        ),
    )
    window_end: str | None = Field(
        default=None,
        description=(
            "The end of the window, in UTC: the server time of the read, or "
            "`until` of the request. The window starts 24 hours or 7 days before "
            "it, or at `since` of the request."
        ),
    )
    window_start: str | None = Field(
        default=None,
        description=(
            "The start of the window, in UTC: `since` of the request, or 24 hours "
            "or 7 days before `window_end` for the range."
        ),
    )
    interval: str | None = Field(
        default=None,
        description="The bucket of the volume chart: hour, day or week.",
    )


# ---------------------------------------------------------------------------
# Serialization — resolver output in, wire shapes out
# ---------------------------------------------------------------------------


def _ts(value: datetime | None) -> str | None:
    """Stored naive-UTC timestamp -> timezone-aware ISO, or null.

    ``_iso_utc`` returns "" for None; the wire wants null, so a client renders
    "never" instead of an empty cell it has to special-case.
    """
    return _iso_utc(value) or None


def _brief_out(resolved: ResolvedField) -> DossierFieldBriefOut:
    return DossierFieldBriefOut(
        field=resolved.field,
        value=resolved.value,
        value_json=resolved.value_json,
        source=resolved.source,
        confidence=resolved.confidence,
        strength=resolved.strength,
        reason=resolved.reason,
        overridden=resolved.overridden,
        conflict_kind=resolved.conflict.kind if resolved.conflict else None,
        inferred_value=resolved.inferred_value,
        last_run_at=_ts(resolved.last_run_at),
    )


def _conflict_out(conflict: ResolvedConflict | None) -> DossierConflictOut | None:
    if conflict is None:
        return None
    return DossierConflictOut(
        kind=conflict.kind,
        first_seen_at=_ts(conflict.first_seen_at),
        observations=conflict.observations,
        last_prompted_at=_ts(conflict.last_prompted_at),
        prompt_count=conflict.prompt_count,
        snoozed_until=_ts(conflict.snoozed_until),
    )


def _field_out(resolved: ResolvedField) -> DossierFieldOut:
    return DossierFieldOut(
        **_brief_out(resolved).model_dump(),
        evidence=resolved.evidence,
        observed_at=_ts(resolved.observed_at),
        first_seen=_ts(resolved.first_seen),
        retracted_at=_ts(resolved.retracted_at),
        operator_actor=resolved.operator_actor,
        operator_note=resolved.operator_note,
        operator_set_at=_ts(resolved.operator_set_at),
        inferred_value_json=resolved.inferred_value_json,
        inferred_confidence=resolved.inferred_confidence,
        inferred_source=resolved.inferred_source,
        inference_reason=resolved.inference_reason,
        conflict=_conflict_out(resolved.conflict),
    )


def _header(resolved: ResolvedDossier) -> dict[str, Any]:
    """The per-host columns both the row and the detail shapes carry."""
    return {
        "ip": resolved.ip,
        "found": resolved.found,
        "first_seen": _ts(resolved.first_seen),
        "last_seen": _ts(resolved.last_seen),
        "last_built_at": _ts(resolved.last_built_at),
        "last_observed_at": _ts(resolved.last_observed_at),
        "event_count": resolved.event_count,
        "identity_rebound_at": _ts(resolved.identity_rebound_at),
        "build_error": resolved.build_error,
        "override_count": sum(1 for f in resolved.fields.values() if f.overridden),
        "conflict_count": sum(1 for f in resolved.fields.values() if f.conflict is not None),
        "reporting": resolved.reporting,
    }


def _row_out(resolved: ResolvedDossier) -> DossierRowOut:
    return DossierRowOut(
        **_header(resolved),
        fields=[_brief_out(f) for f in resolved.fields.values()],
    )


from soc_ai.dossier.profile import (  # noqa: E402 - imported after the router is built
    _MAX_MEMBERS as _PROFILE_MEMBER_CAP,
)
from soc_ai.dossier.profile import (  # noqa: E402 - imported after the router is built
    LOGON_CANDIDATES,
)

# "197 members" is the data model's word. The row names what it counted.
_PROFILE_NOUN: dict[str, tuple[str, str]] = {
    "served_ports": ("port", "ports"),
    "consumed_ports": ("port", "ports"),
    "peers_out": ("peer", "peers"),
    "dns_names": ("name", "names"),
    "process_names": ("process", "processes"),
    "process_parents": ("pair", "pairs"),
    "logon_users": ("user", "users"),
}


def _profile_summary(row: Any) -> tuple[str, list[tuple[str, int]]]:
    """A one-line sentence per shape, plus the top members for a set."""
    vec = row.vector if isinstance(row.vector, dict) else {}
    if row.coverage != "measured" and not vec:
        return ("", [])
    if row.shape == "numeric":
        # The baseline counts the connections this host STARTS, per hour,
        # median per cell. The page's Connections card counts both directions
        # over its window, so the row names its unit: "work 13/h" beside a
        # card of 236/h read as a collapse that was a different quantity.
        parts = []
        for cell in ("work", "off", "weekend"):
            c = vec.get(cell) or {}
            med = c.get("median")
            parts.append(f"{cell} {int(med)}" if isinstance(med, (int, float)) else f"{cell} none")
        return ("started per hour, median · " + " · ".join(parts), [])
    if row.shape == "active_hours":
        hours = sorted(int(h) for h in vec if str(h).lstrip("-").isdigit())
        if not hours:
            return ("no active hours observed", [])
        return (
            f"active in {len(hours)} of 24 hours",
            [(str(h), int((vec[str(h)] or {}).get("count", 0))) for h in hours],
        )
    members = sorted(
        ((str(k), int((v or {}).get("count", 0))) for k, v in vec.items()),
        key=lambda kv: -kv[1],
    )
    preview = ", ".join(k for k, _ in members[:8])
    more = f" +{len(members) - 8} more" if len(members) > 8 else ""
    one, many = _PROFILE_NOUN.get(str(row.dimension), ("member", "members"))
    noun = many if len(members) != 1 else one
    # The lane keeps at most _MAX_MEMBERS per entity. At the cap the number is
    # a floor, and "200 members" reads as a count that happens to be round.
    count = f"{len(members)}+" if len(members) >= _PROFILE_MEMBER_CAP else str(len(members))
    # Every member goes on the wire (the lane caps the set), so the page can
    # open "+189 more" instead of naming 189 things it cannot show.
    return (f"{count} {noun} · {preview}{more}" if members else "none observed", members)


# Why a blind row cannot be measured, per dimension. A blind row with no reason
# printed "cannot be measured for this host" beside an agent chip, and the
# reader could not tell a missing agent from a missing join. "The agent on this
# host reports no process events" then read as a dead agent on a host that
# shipped host logs and osquery (dogfood 2026-10-02). The reason names the
# plane the row needs and the planes the host ships.
_AGENT_EVENT_NOUN: dict[str, str] = {
    "process_names": "endpoint process events",
    "process_parents": "endpoint process events",
    "logon_users": "logon events",
}
# The coverage plane an agent dimension reads, where the coverage module names one.
# "logon" is the profile's logon plane. The coverage module files its datasets
# under host logs and Windows security, so the read marks it apart: a Linux
# host that ships system.auth ships its logons in its host logs, and the reason
# said "this host ships no logon events. It ships host logs." (dogfood
# 2026-10-19).
_LOGON_PLANE = "logon"
_AGENT_DIMENSION_PLANE: dict[str, str] = {
    "process_names": "process",
    "process_parents": "process",
    "logon_users": _LOGON_PLANE,
}
# The agent's own logs are its bookkeeping. They say nothing about the host.
_UNNAMED_PLANES = frozenset({"agent_self"})
# The coverage read is one size=0 search for one host. A grid that cannot answer
# in this time leaves the reason to the dossier's own facts.
_PLANE_READ_TIMEOUT_S = 3.0
_FLOW_BLIND_REASON: dict[str, str] = {
    "dns_names": "no DNS log on the grid names this host in the window",
}
_FLOW_BLIND_DEFAULT = "no flow log on the grid carries this data in the window"


def _join_words(items: list[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _blind_reason(
    dimension: str,
    *,
    reporting: bool,
    shipped: tuple[frozenset[str], list[str]] | None = None,
    reporting_unknown: bool = False,
    swept_on: str | None = None,
) -> str:
    """The reason a blind row states when the store recorded none.

    ``shipped`` is the coverage read: the planes present and their labels in
    render order. Without it, the dossier knows one plane: an agent that
    reports about itself ships host logs, because its self-report is read from
    the host-log datasets.

    ``reporting_unknown`` says the dossier build behind ``reporting`` is
    missing, failed or older than the staleness window. A false flag then
    says nothing about now: a Linux host 17 days past its build read "no host
    log in the window" beside 6 accounts from its own auth log (dogfood
    2026-10-19). With no coverage answer, the reason states the one fact a
    blind row always holds: the profile sweep, on ``swept_on``, found none.
    """
    noun = _AGENT_EVENT_NOUN.get(dimension)
    if noun is None:
        return _FLOW_BLIND_REASON.get(dimension, _FLOW_BLIND_DEFAULT)
    present, labels = shipped if shipped is not None else (frozenset(), [])
    if _AGENT_DIMENSION_PLANE.get(dimension) in present:
        return (
            f"the last profile sweep found no {noun} for this host. "
            "The host ships them now. The next profile sweep reads them."
        )
    if reporting or labels:
        return f"this host ships no {noun}. It ships {_join_words(labels or ['host logs'])}."
    if shipped is None and reporting_unknown:
        when = f" on {swept_on} UTC" if swept_on else ""
        return f"the last profile sweep{when} found no {noun} for this host"
    return "no host log in the window"


def _needs_plane_read(
    rows: dict[str, Any], *, reporting: bool, reporting_unknown: bool = False
) -> bool:
    """True when a blind agent row has no stored reason, and the dossier
    cannot state the reason alone: the host reports, or the flag is unknown.

    A host whose fresh build found no agent skips the read. The flag is a
    fact then, and the read would cost a search on every agentless host.
    """
    return (reporting or reporting_unknown) and any(
        dim in _AGENT_EVENT_NOUN
        and row.coverage == "blind"
        and getattr(row, "coverage_reason", None) is None
        for dim, row in rows.items()
    )


def _reporting_unknown(resolved: ResolvedDossier, *, now: datetime, settings: Settings) -> bool:
    """True when the build behind ``resolved.reporting`` cannot vouch for now.

    No build, a failed build, or a build older than the staleness window. The
    resolver marks every agent fact of such a build stale, so ``reporting``
    reads false whatever the host ships today.
    """
    built = resolved.last_built_at
    if built is None or resolved.build_error is not None:
        return True
    if built.tzinfo is None:
        built = built.replace(tzinfo=UTC)
    hours = int(getattr(settings, "dossier_staleness_hours", DEFAULT_STALENESS_HOURS))
    return now - built > timedelta(hours=hours)


def _swept_on(row: Any) -> str | None:
    """The UTC date of the profile sweep that wrote ``row``, or None."""
    built = getattr(row, "built_at", None)
    if not isinstance(built, datetime):
        return None
    if built.tzinfo is not None:
        built = built.astimezone(UTC)
    return built.date().isoformat()


async def _shipped_planes(
    request: Request,
    settings: Settings,
    *,
    address: str,
    names: list[str],
) -> tuple[frozenset[str], list[str]] | None:
    """The planes one host ships now, or ``None`` when the grid cannot say.

    One coverage read over the trailing window, bounded in time. A failed, a
    partial or a slow read is no answer, and the reason then states only what
    the dossier knows. It never states an absence that the read did not see.
    """
    elastic = getattr(request.app.state, "elastic", None)
    if elastic is None:
        return None
    addresses = [address]
    hosts: list[str] = []
    for value in names:
        try:
            addresses.append(str(ipaddress.ip_address(value)))
        except ValueError:
            hosts.append(value)
    since, until = coverage_window(None)
    try:
        async with asyncio.timeout(_PLANE_READ_TIMEOUT_S):
            coverage = await host_coverage(
                elastic, settings, addresses=addresses, names=hosts, since=since, until=until
            )
    except TimeoutError:
        return None
    if not coverage.read_ok:
        return None
    present = frozenset(p.plane for p in coverage.planes if p.present)
    datasets = {d.dataset for p in coverage.planes for d in p.datasets if d.count > 0}
    datasets |= {d.dataset for d in coverage.other if d.count > 0}
    if datasets & set(LOGON_CANDIDATES):
        present |= {_LOGON_PLANE}
    labels = [
        plane_label(p.plane)
        for p in coverage.planes
        if p.present and p.plane not in _UNNAMED_PLANES
    ]
    return present, labels


# Which of two rows for one dimension describes the machine better. A real
# measurement under the host's name beats the blind placeholder the sweep fills
# in under its address, and the address keeps a tie.
_COVERAGE_RANK: dict[str, int] = {
    "measured": 0,
    "learning": 1,
    "behind_proxy": 2,
    "unmeasurable": 3,
    "blind": 4,
}


def _merge_profiles(primary: dict[str, Any], *others: dict[str, Any]) -> dict[str, Any]:
    """One row per dimension out of the address's rows and its aliases' rows."""
    merged = dict(primary)
    for rows in others:
        for dim, row in rows.items():
            held = merged.get(dim)
            if held is None or _COVERAGE_RANK.get(str(row.coverage), 5) < _COVERAGE_RANK.get(
                str(held.coverage), 5
            ):
                merged[dim] = row
    return merged


def _profile_out(
    rows: dict[str, Any],
    *,
    reporting: bool = False,
    shipped: tuple[frozenset[str], list[str]] | None = None,
    reporting_unknown: bool = False,
) -> list[ProfileDimensionOut]:
    out: list[ProfileDimensionOut] = []
    for dim in (
        "served_ports",
        "consumed_ports",
        "peers_out",
        "dns_names",
        "process_names",
        "process_parents",
        "logon_users",
        "active_hours",
        "connection_rate",
    ):
        row = rows.get(dim)
        if row is None:
            continue
        summary, top = _profile_summary(row)
        reason = getattr(row, "coverage_reason", None)
        if reason is None and row.coverage == "blind":
            reason = _blind_reason(
                dim,
                reporting=reporting,
                shipped=shipped,
                reporting_unknown=reporting_unknown,
                swept_on=_swept_on(row),
            )
        out.append(
            ProfileDimensionOut(
                dimension=dim,
                shape=row.shape,
                coverage=row.coverage,
                coverage_reason=reason,
                support_days=int(row.support_days or 0),
                window_days=int(row.window_days or 0),
                summary=summary,
                top=top,
            )
        )
    return out


def _dossier_out(
    resolved: ResolvedDossier,
    profile: dict[str, Any] | None = None,
    aliases: list[str] | None = None,
    shipped: tuple[frozenset[str], list[str]] | None = None,
    reporting_unknown: bool = False,
) -> DossierOut:
    return DossierOut(
        **_header(resolved),
        fields=[_field_out(f) for f in resolved.fields.values()],
        profile=_profile_out(
            profile or {},
            reporting=resolved.reporting,
            shipped=shipped,
            reporting_unknown=reporting_unknown,
        ),
        aliases=list(aliases or []),
    )


# ---------------------------------------------------------------------------
# Request validation
# ---------------------------------------------------------------------------


def _require_ip(ip: str) -> str:
    """Normalize a path segment to a host key, or 404.

    A hostname or a slug cannot name a row in a table keyed on addresses, so
    the request itself is malformed: 400, with a hint that says what to send.
    A 404 here read as "this host is gone". Normalizing here (rather than
    letting the store return None) keeps "not an address" distinguishable from
    "address we have never seen". The console matches the phrase "keyed on IP
    addresses" in the hint, so keep it.
    """
    try:
        return dossier_store.normalize_host_key(ip)
    except ValueError:
        raise api_error(
            400,
            "not_an_ip",
            "The dossier is keyed on IP addresses. Send an IPv4 or IPv6 address.",
        ) from None


def _require_field(field: str) -> str:
    if field not in DOSSIER_FIELDS:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "unknown_field",
                "hint": f"field accepts one of these values: {', '.join(DOSSIER_FIELDS)}.",
            },
        )
    return field


async def _audit(
    request: Request,
    *,
    kind: str,
    ip: str,
    field: str,
    action: str,
    detail: dict[str, Any] | None = None,
) -> None:
    """Record an operator's change to the dossier. Best-effort, always.

    The kinds are string literals against an enum this module does not own, so an
    unbuilt kind raises inside the logger — and an audit index can be down. Either
    way the operator's declaration has already been committed, and losing it to a
    bookkeeping failure would be strictly worse than losing the audit line.
    """
    try:
        audit = getattr(request.app.state, "audit", None)
        if audit is None:
            return
        user = await current_user(request)
        await audit.log_kind(
            session_id=f"dossier:{ip}",
            kind=kind,
            payload={"ip": ip, "field": field, "action": action, **(detail or {})},
            user=user.username if user else "unknown",
        )
    except Exception:
        _LOGGER.warning("dossier %s audit write failed (continuing)", action, exc_info=True)


# ---------------------------------------------------------------------------
# Refresh: single-flight background sweep (the routes_discovery shape)
# ---------------------------------------------------------------------------

_DOSSIER_STATE_ATTR = "_dossier_status"


class _DossierStatus:
    """In-memory status for the manual refresh task on app.state.

    Shared with the scheduler loop, so a manual sweep and a scheduled one can
    never overlap. The DURABLE last-run stamp lives in the ``dossier_run`` table;
    this object is only what the button polls, and a restart legitimately clears
    it without re-sweeping the whole network.
    """

    def __init__(self) -> None:
        self.running: bool = False
        self.last_run: str | None = None
        self.last_summary: dict[str, Any] | None = None
        self._task: asyncio.Task[None] | None = None


def _get_dossier_status(state: Any) -> _DossierStatus:
    if not hasattr(state, _DOSSIER_STATE_ATTR):
        setattr(state, _DOSSIER_STATE_ATTR, _DossierStatus())
    return getattr(state, _DOSSIER_STATE_ATTR)  # type: ignore[no-any-return]


def _refresh_out(status: _DossierStatus, note: str | None = None) -> DossierRefreshOut:
    return DossierRefreshOut(
        running=status.running,
        last_run=status.last_run,
        last_summary=status.last_summary,
        note=note,
    )


async def last_finished_sweep(db: AsyncSession) -> DossierRun | None:
    """The newest sweep that finished, from the durable ``dossier_run`` table.

    ``GET /hosts/summary`` dates the store with it (``last_sweep_at``). The
    sweep status routes read it when the in-memory status holds no run. That
    status is empty after every restart, and sweep-health said ``last_run:
    null`` beside a summary that named the sweep (dogfood 2026-10-19). One
    query, so the two routes name the same run.
    """
    run: DossierRun | None = await db.scalar(
        select(DossierRun)
        .where(DossierRun.finished_at.is_not(None))
        .order_by(DossierRun.finished_at.desc())
        .limit(1)
    )
    return run


async def _stored_run(request: Request) -> tuple[str | None, list[str]]:
    """``(finish time, error strings)`` of the newest stored sweep.

    ``(None, [])`` when no sweep finished or the read failed. A failed read
    leaves the status as the process knows it. The stored errors are the same
    list the in-memory summary holds, because ``_close_run`` writes it.
    """
    try:
        async with request.app.state.db_sessionmaker() as db:
            run = await last_finished_sweep(db)
    except SQLAlchemyError as exc:
        _LOGGER.warning("dossier: could not read the last sweep row: %s", exc)
        return None, []
    if run is None:
        return None, []
    errors = run.errors if isinstance(run.errors, list) else []
    return _iso_utc(run.finished_at) or None, [e for e in errors if isinstance(e, str)]


async def _run_dossier_task(state: Any, *, trigger: str = "manual") -> None:
    """Background worker: one network sweep, summary stashed, never raises.

    ``trigger`` is what the ``dossier_run`` row records. The button passes
    nothing and the row says ``manual``; the scheduler passes ``schedule``.
    Every scheduled run in production read ``manual`` while this was fixed.

    The enrichment import sits INSIDE the guard along with the sweep: a task
    that died while holding the single-flight slot would wedge the Rebuild
    button until the next restart, and the slot is only released in ``finally``.
    """
    status = _get_dossier_status(state)
    try:
        from soc_ai.enrichment.host_dossier import run_dossier_refresh  # noqa: PLC0415 - lazy

        summary = await run_dossier_refresh(
            state.elastic, state.db_sessionmaker, state.settings, trigger=trigger
        )
        status.last_summary = asdict(summary)
    except Exception:
        _LOGGER.exception("host dossier: refresh task failed")
        status.last_summary = {"errors": ["the refresh failed. See the server logs."]}
    finally:
        status.running = False
        status.last_run = datetime.now(UTC).isoformat()


# NOTE: /dossiers/refresh, /dossiers/sweep-health, /dossiers/conflicts and
# /dossiers/summary are declared BEFORE /dossiers/{ip}. FastAPI matches in
# declaration order, and the other way round each would be swallowed as an
# ``ip`` path parameter — and answered with the 404 ``_require_ip`` raises for
# a segment that is not an address.


@router.post(
    "/dossiers/refresh",
    response_model=DossierRefreshOut,
    dependencies=[Depends(require_admin_api)],
)
async def start_dossier_refresh(request: Request) -> DossierRefreshOut:
    """Rebuild the network dossier NOW, in the background (single-flight).

    Poll ``GET /dossiers/refresh`` for status. A second POST while a sweep is in
    flight reports the running one rather than starting a second: a sweep is
    hundreds of hosts times several Elasticsearch round trips, and two of them at
    once is the connection-pool pressure that has frozen this app before.
    Returns a note when the master switch is off (nothing is started).
    """
    state = request.app.state
    status = _get_dossier_status(state)
    if status.running:
        return _refresh_out(status, note="already running")
    if not getattr(state.settings, "dossier_enabled", False):
        return _refresh_out(status, note="dossier disabled")
    status.running = True  # claim the slot BEFORE scheduling, or two POSTs race
    status._task = asyncio.create_task(_run_dossier_task(state))
    return _refresh_out(status, note="started")


@router.get(
    "/dossiers/refresh",
    response_model=DossierRefreshOut,
    dependencies=[Depends(require_admin_api)],
)
async def dossier_refresh_status(request: Request) -> DossierRefreshOut:
    """The status the Rebuild button polls.

    ``last_run`` falls back to the newest stored sweep when this process has
    run none. ``last_summary`` stays null then: the stored row holds counters,
    and the summary shape is the one the sweep returns.
    """
    out = _refresh_out(_get_dossier_status(request.app.state))
    if out.last_run is None:
        out.last_run, _errors = await _stored_run(request)
    return out


def _summary_error_count(last_summary: dict[str, Any] | None) -> int:
    """How many failure strings the last run recorded, read defensively.

    Mirrors the client's own guard (frontend ``lib/sweepErrors.ts``): the
    summary is a dataclass dumped whole, and a task that died outright writes a
    bare ``{"errors": [...]}``. Anything that is not a list counts as no errors
    — an unrecognised shape is not evidence of trouble — and only string
    entries count, so the two readers of this record cannot disagree about
    whether a run was degraded.
    """
    if not last_summary:
        return 0
    errors = last_summary.get("errors")
    if not isinstance(errors, list):
        return 0
    return sum(1 for e in errors if isinstance(e, str))


@router.get("/dossiers/sweep-health", response_model=DossierSweepHealthOut)
async def dossier_sweep_health(
    request: Request, settings: Settings = Depends(get_settings_dep)
) -> DossierSweepHealthOut:
    """The sweep's health, projected down to what ANY authenticated caller may learn.

    ACCESS-CONTROL BOUNDARY — read this before adding a field.

    ``GET /dossiers/refresh`` is admin-gated because ``last_summary`` carries
    the sweep's raw failure strings: index names, query text, whatever an
    exception chose to say about the estate. But gating ALL of it left a
    non-admin with no sweep record at all, and the Hosts and host screens'
    empty states fell back to "the sweep hasn't run yet" over a sweep that ran
    and died — a false all-clear, served precisely to the role least able to
    check. A blind sensor reported as calm outranks any loud error.

    So this route answers with a closed projection. The first four fields are
    something those screens already imply to any reader. The last two are not,
    and the written decision below admits them:

    * ``running``     — the Rebuild button's disabled state says this anyway.
    * ``degraded``    — the last completed run recorded errors. Keyed to the
      ``errors`` list and NOTHING else: advisory ``notes`` and zero counts are
      what a healthy run on a settled estate reports (see
      :func:`_summary_error_count`).
    * ``last_run``    — when it finished; the summary bar dates the data itself.
    * ``error_count`` — how many ways it failed. The COUNT only, never the
      strings.
    * ``schedule_enabled`` and ``schedule_interval_hours`` — the switch and the
      interval of the scheduled sweep.

    The written decision on the last two (D-35, 2026-12-25): an analyst may
    learn if the scheduled sweep is on and how often it starts. The Status page
    showed "Unknown" beside the fresh result of a sweep, because the switch came
    from ``GET /config``, which is for an admin. The switch and the interval are
    no secret: they name no host, no index and no failure. The switch is on only
    when ``dossier_enabled`` and ``dossier_schedule_enabled`` are both on, as in
    the schedule loop. The route does not say which of the two is off, and it
    states no other setting.

    Deliberately excluded, and to stay excluded: the error strings and the
    ``notes`` (the reason the full route is gated), and the run's counters
    (``hosts_built`` / ``fields_written`` stay on the admin read). Do not add a
    field here without deciding, in writing, that a non-privileged caller may
    learn it — and do not loosen the gate on the full status instead; the two
    routes exist so that trade never has to be made.
    """
    status = _get_dossier_status(request.app.state)
    # Read ``running`` with the other fields, before the await below. A first
    # sweep that ended during the stored read answered running false beside
    # the stored row of the sweep before it.
    running = status.running
    last_run = status.last_run
    error_count = _summary_error_count(status.last_summary)
    if last_run is None and status.last_summary is None:
        # This process has run no sweep. The stored row names the last one,
        # and its error count keeps a failed sweep degraded after a restart.
        last_run, errors = await _stored_run(request)
        error_count = len(errors)
    return DossierSweepHealthOut(
        running=running,
        degraded=error_count > 0,
        last_run=last_run,
        error_count=error_count,
        schedule_enabled=settings.dossier_enabled and settings.dossier_schedule_enabled,
        schedule_interval_hours=settings.dossier_schedule_interval_hours,
    )


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


@router.get("/dossiers/conflicts", response_model=DossierConflictsOut)
async def list_dossier_conflicts(
    request: Request,
    limit: int = Query(dossier_store.DEFAULT_LIST_LIMIT, ge=1, le=dossier_store.MAX_LIST_LIMIT),
    settings: Settings = Depends(get_settings_dep),
) -> DossierConflictsOut:
    """Open disagreements the builder has kept seeing, oldest first.

    A row stays here after it has prodded: the prompt interval throttles the
    NOTIFICATION, not the disagreement, and a row that vanished the moment it
    fired would be unresolvable from the UI. Snoozed rows are excluded — that is
    what "keep mine" bought. Resolve either way: accept the inference (DELETE the
    override) or keep yours (snooze).
    """
    now = datetime.now(UTC)
    async with request.app.state.db_sessionmaker() as db:
        pairs, total = await dossier_store.conflicts_due(
            db,
            now=now,
            min_observations=int(
                getattr(
                    settings,
                    "dossier_conflict_min_observations",
                    dossier_store.DEFAULT_CONFLICT_MIN_OBSERVATIONS,
                )
            ),
            limit=limit,
        )
        rows = []
        for host, field_row in pairs:
            # The per-field resolver rather than the whole-dossier one: a
            # conflicts page is a flat list of rows, not a set of hosts. Same
            # module either way — a second path to an effective value would be a
            # second answer.
            resolved = resolve_field(
                field_row,
                now=now,
                min_confidence=float(
                    getattr(settings, "dossier_min_confidence", DEFAULT_MIN_CONFIDENCE)
                ),
                staleness_hours=int(
                    getattr(settings, "dossier_staleness_hours", DEFAULT_STALENESS_HOURS)
                ),
            )
            conflict = resolved.conflict or ResolvedConflict()
            rows.append(
                DossierConflictRowOut(
                    ip=host.ip,
                    field=resolved.field,
                    kind=conflict.kind,
                    first_seen_at=_ts(conflict.first_seen_at),
                    observations=conflict.observations,
                    last_prompted_at=_ts(conflict.last_prompted_at),
                    prompt_count=conflict.prompt_count,
                    snoozed_until=_ts(conflict.snoozed_until),
                    operator_value=resolved.value if resolved.overridden else None,
                    operator_value_json=resolved.value_json if resolved.overridden else None,
                    inferred_value=resolved.inferred_value,
                    inferred_value_json=resolved.inferred_value_json,
                    identity_rebound_at=_ts(host.identity_rebound_at),
                    href=f"/entity/{host.ip}",
                )
            )
    return DossierConflictsOut(pending=total, rows=rows)


@router.get("/dossiers/summary", response_model=DossierSummaryOut)
async def dossier_summary(
    request: Request, settings: Settings = Depends(get_settings_dep)
) -> DossierSummaryOut:
    """The network-wide counts above the host list, in three aggregate queries.

    Deliberately an endpoint rather than something the host list computes for
    itself: that list is one SQL page of up to 5,000 hosts, and a headline count
    derived from the fifty rows on screen would describe a fiftieth of the
    network while reading as the whole of it. This app has shipped that exact
    defect twice.

    ``last_built_at`` and ``schedule_enabled`` travel WITH the counts because
    ``dossier_schedule_enabled`` is off until an operator turns it on: without
    them the strip cannot say that its numbers are as old as the last manual
    Rebuild, and stale counts read exactly like fresh ones.
    """
    async with request.app.state.db_sessionmaker() as db:
        summary = await dossier_store.summarize_dossiers(
            db,
            now=datetime.now(UTC),
            min_confidence=float(
                getattr(settings, "dossier_min_confidence", DEFAULT_MIN_CONFIDENCE)
            ),
            staleness_hours=int(
                getattr(settings, "dossier_staleness_hours", DEFAULT_STALENESS_HOURS)
            ),
            min_observations=int(
                getattr(
                    settings,
                    "dossier_conflict_min_observations",
                    dossier_store.DEFAULT_CONFLICT_MIN_OBSERVATIONS,
                )
            ),
        )
    return DossierSummaryOut(
        hosts=summary.hosts,
        never_built=summary.never_built,
        named=summary.named,
        reporting=summary.reporting,
        conflicts=summary.conflicts,
        roles=summary.roles,
        roles_low_confidence=int(getattr(summary, "roles_low_confidence", 0) or 0),
        roles_stale=summary.roles_stale,
        stale_hosts=summary.stale_hosts,
        reporting_stale=summary.reporting_stale,
        staleness_hours=int(getattr(settings, "dossier_staleness_hours", DEFAULT_STALENESS_HOURS)),
        last_built_at=_ts(summary.last_built_at),
        schedule_enabled=bool(getattr(settings, "dossier_schedule_enabled", False)),
        role_vocabulary=list(ROLE_VOCABULARY),
    )


@router.get("/dossiers", response_model=DossierListOut)
async def list_dossiers(
    request: Request,
    q: str | None = Query(None, max_length=253),
    role: str | None = Query(None, max_length=64),
    source: Literal["operator", "inferred"] | None = None,
    health: Literal["broken"] | None = Query(
        None,
        description=(
            "'broken' selects hosts with no clean build on record. A host is never "
            "built, or its last build errored. This is the set that never_built in "
            "the summary counts, so that KPI can open the rows behind its number."
        ),
    ),
    activity: Literal["active"] | None = Query(
        None,
        description="'active' keeps only hosts with observed events, where event_count "
        "is above 0. The screen uses it by default. Leave it out for the full census, "
        "with the DNS-only entries.",
    ),
    limit: int = Query(dossier_store.DEFAULT_LIST_LIMIT, ge=1, le=dossier_store.MAX_LIST_LIMIT),
    offset: Annotated[StoreInt, Query(ge=0)] = 0,
    sort: DossierSort = "attention",
    settings: Settings = Depends(get_settings_dep),
) -> DossierListOut:
    """A page of the network, every field resolved.

    Paged in SQL, unlike the internal-identifier list which ships its whole
    table: that contract is right for ~100 rows and wrong for a 5,000-host cap.
    ``role`` matches the effective role through the resolver's gates, the same
    expression the summary's role bar counts with, so a bucket and its filter
    list one set. ``__low_confidence__`` and ``__stale__`` list the two withheld
    buckets over the whole table.

    The default order is ``attention``: hosts with no clean build first (never
    built or errored — the same set ``health=broken`` filters and the summary's
    ``never_built`` counts, so the KPI's click-through leads its own order),
    then conflicts due, then hosts the operator has declared something about
    (critical first), then named hosts, then the rest by last seen — ranked in
    SQL, before the page is cut. ``sort=importance`` inverts the emphasis —
    graded critical or high, then named, then the rest of the grading, then
    declared-anything — and is what the Hosts screen asks for on arrival,
    because on an estate where almost nothing has been built yet "no clean
    build" is not a tier, it is the whole table. Only the two grades that assert
    the host matters lead the named ones: ranking every grade first would let a
    bulk tagging pass over a subnet of printers as ``low`` bury the named
    servers, which is the same defect this order answers.
    The knobs travel with the call because both ranked orders' "named" tier
    applies the resolver's own gates and the attention order's conflict tier the
    queue's own predicate; wired to different thresholds than the rows
    underneath, an order would promote a host whose row shows a dash.
    """
    now = datetime.now(UTC)
    async with request.app.state.db_sessionmaker() as db:
        page, total = await dossier_store.list_dossiers(
            db,
            q=q,
            role=role,
            source=source,
            health=health,
            activity=activity,
            limit=limit,
            offset=offset,
            sort=sort,
            now=now,
            min_confidence=float(
                getattr(settings, "dossier_min_confidence", DEFAULT_MIN_CONFIDENCE)
            ),
            staleness_hours=int(
                getattr(settings, "dossier_staleness_hours", DEFAULT_STALENESS_HOURS)
            ),
            min_observations=int(
                getattr(
                    settings,
                    "dossier_conflict_min_observations",
                    dossier_store.DEFAULT_CONFLICT_MIN_OBSERVATIONS,
                )
            ),
        )
        rows = [
            _row_out(resolve_dossier_from_settings(host, fields, now=now, settings=settings))
            for host, fields in page
        ]
    return DossierListOut(rows=rows, total=total, limit=limit, offset=offset)


@router.get("/dossiers/{ip}", response_model=DossierOut)
async def get_dossier(
    request: Request, ip: str, settings: Settings = Depends(get_settings_dep)
) -> DossierOut:
    """One host's dossier: every field resolved, both lanes, all evidence.

    An address the sweep has no row for answers 200 with ``found: false`` and
    twelve ``no_signal`` fields rather than 404 — "we have never looked at this
    host" is a real answer the entity card has to state, and a 404 there would
    render as an error where the honest reading is "unknown".
    """
    key = _require_ip(ip)
    return await _current_dossier(request, key, settings)


# ---------------------------------------------------------------------------
# Activity — the live half of the host page
# ---------------------------------------------------------------------------


async def _peer_machine_keys(request: Request, ips: list[str]) -> dict[str, str]:
    """The machine key of each peer address that a machine holds, in one read.

    Keyed on the caller's spelling of each address. The table keys on the
    ``ipaddress`` form, and for IPv6 the two can differ.
    """
    from soc_ai.hunting.leads import machines_of  # noqa: PLC0415 - lazy, avoids a cycle

    canonical: dict[str, str] = {}
    for ip in ips:
        try:
            canonical[ip] = str(ipaddress.ip_address(ip))
        except ValueError:
            canonical[ip] = ip
    if not canonical:
        return {}
    async with request.app.state.db_sessionmaker() as db:
        found = await machines_of(db, sorted(set(canonical.values())))
    return {ip: found[key].key for ip, key in canonical.items() if key in found}


def _peer_name_lookup(request: Request, settings: Settings) -> activity_query.PeerNameLookup:
    """Batch peer-IP -> hostname, THROUGH the resolver like every other read here.

    A peer row that read ``inferred_value`` straight off the column would be a
    second answer to "what is this host called" — the failure this module's
    docstring exists to prevent — and would ignore an operator's rename of the
    very machine the analyst is looking at.

    Names come back keyed on the caller's own spelling of each address: the
    aggregation hands over whatever text Elasticsearch stored, while the table is
    keyed on the ``ipaddress``-canonical form, and for IPv6 those differ.
    """

    async def _names(ips: list[str]) -> dict[str, str]:
        now = datetime.now(UTC)
        async with request.app.state.db_sessionmaker() as db:
            rows = await dossier_store.get_dossiers(db, ips)
            by_key: dict[str, str] = {}
            for host, fields in rows:
                resolved = resolve_dossier_from_settings(host, fields, now=now, settings=settings)
                hostname = resolved.fields.get("hostname")
                if hostname is not None and hostname.value:
                    by_key[host.host_key] = hostname.value
        named: dict[str, str] = {}
        for ip in ips:
            try:
                key = dossier_store.normalize_host_key(ip)
            except ValueError:
                continue
            if key in by_key:
                named[ip] = by_key[key]
        return named

    return _names


def _investigation_lookup(request: Request) -> activity_query.InvestigationLookup:
    """The newest investigation touching this address, whatever its status.

    ``for_entity`` is the store's existing per-IP lookup (the entity card's), and
    it orders newest-first across both endpoints — so a limit of one is the
    latest run rather than a scan the route has to sort itself.

    KNOWN GAP, pre-existing in ``for_entity``: it matches ``src_ip``/``dest_ip``
    only, while the activity endpoint's alert count also counts host-shaped
    detections (Sigma process/file rules carry an agent address and no flow at
    all). A machine whose only detections are host-shaped therefore shows a
    non-zero ``alerts_7d`` beside a null ``latest_investigation`` — the count is
    right and the link is missing, not the other way round. Closing it means
    teaching the investigations store about the host lane, which is a change to
    a shared query the alerts console also reads.
    """

    async def _latest(ip: str) -> activity_query.LatestInvestigation | None:
        async with request.app.state.db_sessionmaker() as db:
            rows = await inv_svc.for_entity(db, ip, limit=1)
        if not rows:
            return None
        newest = rows[0]
        return activity_query.LatestInvestigation(
            id=newest.id, verdict=newest.verdict, ts=_iso_utc(newest.created_at)
        )

    return _latest


# Route order: unlike /dossiers/refresh and /dossiers/conflicts above, this one
# is NOT at risk of being swallowed by /dossiers/{ip} — a path parameter matches
# a single segment, so "/dossiers/x/activity" cannot resolve against a
# one-segment template whatever the declaration order. Nothing else declares a
# two-segment GET under /dossiers either. Proven, not assumed, by
# test_activity_does_not_shadow_the_literal_dossier_routes.
@router.get("/dossiers/{ip}/activity", response_model=HostActivityOut)
async def get_dossier_activity(
    request: Request,
    ip: str,
    range_: Literal["24h", "7d"] = Query("24h", alias="range"),
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> HostActivityOut:
    """One host's live activity: peers, connection volume, users, alert count.

    Deliberately UNCACHED and deliberately separate from ``GET /dossiers/{ip}``.
    The dossier answers who a host is from the sweep and keeps answering while
    the grid is down; this answers what it is doing right now and cannot, so the
    page fetches the two independently and degrades only the half that failed.

    ``range`` is a closed set rather than the alerts console's time picker: the
    volume chart's bucket width is derived from it (hourly for 24h, daily for
    7d), so an unsupported window is a 422 and not a silently re-bucketed chart.

    ``since`` and ``until`` read an absolute window beside the two literals:
    the time filter of the host page (24 hours, 7 days, 30 days or a custom
    window). With either bound the route ignores ``range``. ``until`` with no
    ``since`` reads the 24 hours before it. The chart buckets by the hour up
    to 2 days, by the day up to 120 days and by the week past that, and
    ``interval`` names the bucket. A window that ends before it starts
    answers 422 ``bad_window``.
    """
    key = _require_ip(ip)
    start, end = check_window(since, until)
    if start is None and end is not None:
        start = end - timedelta(hours=24)
    interval: str = "hour" if range_ == "24h" else "day"
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            if start is not None:
                activity, interval = await fetch_host_activity_between(
                    elastic,
                    settings,
                    key,
                    since=start,
                    until=end,
                    dossier_lookup=_peer_name_lookup(request, settings),
                    investigation_lookup=_investigation_lookup(request),
                )
            else:
                activity = await activity_query.fetch_host_activity(
                    elastic,
                    settings,
                    key,
                    range=range_,
                    dossier_lookup=_peer_name_lookup(request, settings),
                    investigation_lookup=_investigation_lookup(request),
                )
    except OqlValidationError as exc:
        # The alert count is scoped by the same ``build_filter`` the alerts
        # console uses, so a misconfigured ``webui_alerts_query`` reaches both
        # surfaces. Answer it the way the console does, or one setting typed
        # wrong once produces a named 400 there and a bare 500 here.
        raise oql_refusal(exc) from exc
    except (TimeoutError, TransportError) as exc:
        # The console's standard degraded signal. An empty panel here would read
        # as "this host did nothing", which is the opposite of what is known.
        raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
    except ApiError as exc:
        # A saturated grid answers rather than dropping the connection: a full
        # search queue, an aggregation tripping the circuit breaker, a mapping
        # conflict on a mixed index. ``ApiError`` is NOT an ``elastic_transport``
        # ``TransportError`` — separate hierarchies — so the arm above misses
        # every one of them and this panel 500'd where its own contract promises
        # a clean degraded signal. Same split the alerts list makes: an ES 4xx is
        # a bad query (400), anything else is the grid (503).
        raise _es_api_error_http(exc) from exc
    machine_keys = await _peer_machine_keys(request, [peer.ip for peer in activity.peers])
    return HostActivityOut(
        peers=[
            HostPeerOut(**asdict(peer), machine_key=machine_keys.get(peer.ip))
            for peer in activity.peers
        ],
        volume=[VolumePointOut(**asdict(point)) for point in activity.volume],
        users=(
            None
            if activity.users is None
            else [UserSeenOut(**asdict(user)) for user in activity.users]
        ),
        alerts_7d=activity.alerts_7d,
        alerts=activity.alerts,
        latest_investigation=(
            LatestInvestigationOut(**asdict(activity.latest_investigation))
            if activity.latest_investigation is not None
            else None
        ),
        peers_truncated=activity.peers_truncated,
        users_truncated=activity.users_truncated,
        conn_datasets=list(activity.conn_datasets),
        auth_datasets=list(activity.auth_datasets),
        newest_event=activity.newest_event,
        window_end=activity.window_end,
        window_start=_window_start(activity.window_end, start, range_),
        interval=interval,
    )


def _window_start(window_end: str | None, start: datetime | None, range_: str) -> str | None:
    """The start of the window of an activity answer, as ISO-8601 UTC."""
    if start is not None:
        return _iso_utc(start) or None
    if not window_end:
        return None
    try:
        end = datetime.fromisoformat(window_end.replace("Z", "+00:00"))
    except ValueError:
        return None
    span = timedelta(hours=24) if range_ == "24h" else timedelta(days=7)
    return _iso_utc(end - span) or None


# ---------------------------------------------------------------------------
# Operator lane — admin only
# ---------------------------------------------------------------------------


async def _current_dossier(request: Request, key: str, settings: Settings) -> DossierOut:
    """Re-read one host through the resolver, for a mutation's response body.

    The card the operator is looking at re-renders from this, so a mutation
    answers with the whole resolved host rather than the single row it touched —
    setting ``role`` can clear a conflict, and a partial response would leave the
    UI showing a disagreement that no longer exists.
    """
    now = datetime.now(UTC)
    async with request.app.state.db_sessionmaker() as db:
        found = await dossier_store.get_dossier(db, key)
        resolved = (
            resolve_dossier_from_settings(found[0], found[1], now=now, settings=settings)
            if found is not None
            else unknown_dossier(key)
        )
        # No fingerprint passed: this is a RENDER, not a scoring, and the
        # operator must see a stale profile to know it is stale.
        profile = await entity_profiles.load_profiles(db, entity_kind="host", entity_key=key)
        # The host-log dimensions key on host.name. Read them under every name
        # and address of the machine this address belongs to, or the process
        # baseline reads blind on a host whose agent ships 175 process names.
        # The address's own row wins a tie: the per-address read stays per
        # address unless another key measured what this one could not.
        aliases = (await host_machines.entity_expansion(db, key))[1:] if found is not None else []
        alias_rows = [
            await entity_profiles.load_profiles(db, entity_kind="host", entity_key=variant)
            for variant in dossier_store.alias_key_variants(aliases)
            if variant != key
        ]
    merged = _merge_profiles(profile, *alias_rows)
    unknown = _reporting_unknown(resolved, now=now, settings=settings)
    # Outside the database session: the read waits on the grid, not on SQLite.
    shipped = (
        await _shipped_planes(request, settings, address=key, names=aliases)
        if _needs_plane_read(merged, reporting=resolved.reporting, reporting_unknown=unknown)
        else None
    )
    out = _dossier_out(resolved, merged, aliases, shipped, reporting_unknown=unknown)
    out.profiles_enabled = bool(getattr(settings, "entity_profiles_enabled", False))
    out.lookback_days = max(1, int(getattr(settings, "dossier_lookback_days", 14)))
    return out


# The two fields a bulk declare constrains to a closed vocabulary — one word
# each, both read by something other than the eye (the ROLES distribution and
# facet; the importance order). Named once so the vocabulary checks and the
# "not JSON-shaped" refusal cannot come to cover different fields.
_SCALAR_VOCABULARY_FIELDS: tuple[str, ...] = ("role", dossier_store.CRITICALITY_FIELD)


def _refuse_json_shaped_scalar(field: str, value_json: Any) -> None:
    """Refuse a role or grade sent as ``value_json`` — on either declare route.

    The bulk vocabulary gates read the SCALAR, so the same crafted request they
    refuse walked straight past them with the word in `value_json` instead — and
    landed worse than the hole they close. The resolver takes the operator lane
    whichever half holds the value, so the page renders `super-important`; the
    importance sort and the Hosts flags cell both read the scalar, so the order
    ranks the host as ungraded and the table shows no grade at all. Declared,
    unreadable, and invisible on the one screen the declaration was made from.

    The single-host declare has no vocabulary gate to walk past — its role
    vocabulary is open on purpose — but the burying is the same: the word an
    operator declared for one host lands in the column nothing ranks on. So the
    shape is refused on both routes, and the one writer keeps one contract.

    Refused rather than vocabulary-checked, because a role and a grade are
    single words: even `value_json: "critical"` is a valid grade written to the
    column that nothing ranks on. `value_json` exists for the three fields a
    scalar cannot carry, and these two are not among them.
    """
    if field in _SCALAR_VOCABULARY_FIELDS and value_json is not None:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "not_a_json_field",
                "hint": (
                    f"{field} is a single word. Send it as `value`. `value_json` is for "
                    "services_offered, activity_profile and management_plane."
                ),
            },
        )


@router.post(
    "/dossiers/{ip}/override",
    response_model=DossierOut,
    dependencies=[Depends(require_admin_api)],
)
async def set_dossier_override(
    request: Request,
    ip: str,
    body: DossierOverrideIn,
    settings: Settings = Depends(get_settings_dep),
) -> DossierOut:
    """Declare a field's value. The operator lane wins from here on.

    The override is not a hint the next build can outvote: it lands in a separate
    column family and the resolver reads it first, so no inference run can clobber
    it. The builder keeps observing regardless — persistent disagreement is what
    eventually earns one rate-limited prod, and it can only accumulate because the
    inference lane is still being written underneath.

    An override with neither a value nor a structured value is refused: it would
    resolve to nothing while looking like a decision. To hand a field back to the
    builder, DELETE the override. ``role`` and ``criticality`` are refused as
    ``value_json`` for the reason :func:`_refuse_json_shaped_scalar` gives.

    A BLANK value counts as no value. Whitespace is not a declaration, and stored
    as one it would still win in the resolver — pinning the field to empty and
    suppressing the inference underneath it until someone thinks to DELETE an
    override they never meant to make. Whitespace around a real value is a paste
    artefact and is trimmed off, so " hypervisor " and "hypervisor" are one claim
    rather than two the disagreement check has to fold together.
    """
    key = _require_ip(ip)
    field = _require_field(body.field)
    value = body.value.strip() if body.value is not None else None
    if not value:
        value = None
    if value is None and body.value_json is None:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "empty_override",
                "hint": "An override needs a value. DELETE it to accept the inference.",
            },
        )
    _refuse_json_shaped_scalar(field, body.value_json)
    actor = await identify_caller(request)
    async with request.app.state.db_sessionmaker() as db:
        row = await dossier_store.set_override(
            db, key, field, value, value_json=body.value_json, actor=actor, note=body.note
        )
    if row is None:
        raise HTTPException(
            status_code=404,
            detail={"reason": "not_found", "hint": "soc-ai has no dossier for this host yet."},
        )
    await _audit(
        request,
        kind=_AUDIT_OVERRIDE,
        ip=key,
        field=field,
        action="set",
        detail={"value": value, "note": body.note, "actor": actor},
    )
    return await _current_dossier(request, key, settings)


# A selection is bounded by what an operator can meaningfully review before
# clicking. It is also the ceiling on one request's write loop.
MAX_BULK_HOSTS = 500


@router.post(
    "/dossiers/bulk-override",
    response_model=DossierBulkOverrideOut,
    dependencies=[Depends(require_admin_api)],
)
async def bulk_set_dossier_override(
    request: Request, body: DossierBulkOverrideIn
) -> DossierBulkOverrideOut:
    """Declare one field across a selection of hosts.

    Tagging a subnet of unnamed printers, or grading a rack of servers, was a
    one-host-at-a-time chore — the Hosts list was the only list screen with no
    checkboxes at all (dogfood A4).

    This reuses :func:`~soc_ai.store.host_dossier.set_override`, host by host.
    That is the point and not an implementation detail: the operator lane has
    exactly one writer, so a bulk declare cannot drift from a single one, cannot
    skip the conflict-clock reset, and cannot invent a second precedence rule.
    The loop is a loop; a set-based UPDATE would be the second writer.

    Validation is all-or-nothing and happens BEFORE any write: a batch that is
    half-refused would leave the operator guessing which half. Hosts the sweep
    has never seen are the one per-host outcome, and they come back named.

    ``role`` and ``criticality`` are the two fields this path constrains harder
    than the single-host declare does — see the vocabulary checks below for why.

    Nothing here changes the list's order. ``criticality`` feeds the importance
    sort, where only ``critical`` and ``high`` rank above a named host — so
    tagging two hundred anonymous printers ``low`` cannot bury the domain
    controller under them, which is the failure this action would otherwise be
    the fastest way to cause.
    """
    field = _require_field(body.field)
    value = body.value.strip() if body.value is not None else None
    if not value:
        value = None
    if value is None and body.value_json is None:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "empty_override",
                "hint": ("An override needs a value. DELETE it per host to accept the inference."),
            },
        )
    _refuse_json_shaped_scalar(field, body.value_json)
    if field == "role" and value is not None and value not in ROLE_VOCABULARY:
        # BULK role is closed vocabulary; the SINGLE-host declare is deliberately
        # not. That asymmetry is the whole point. One operator who knows a
        # machine is a `jump_host` is telling the truth about one host they
        # looked at, and the distribution bar reads it as the one row it is —
        # refusing that would make the product argue with someone who knows
        # more than it does. Here the same keystroke lands on every selected
        # host, and a role is not a per-host label: it is a bucket in the ROLES
        # distribution and an entry in the role facet, for every user of the
        # deployment. `srever-typo-role` on three hosts is a new first-class
        # role everyone now has to read past. Checked server-side because the
        # API is not entitled to assume the caller is our own <select>.
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "unknown_role",
                "hint": (
                    "A bulk role declaration must be one of: "
                    f"{', '.join(ROLE_VOCABULARY)}. Declare a novel role one host at a time."
                ),
            },
        )
    if (
        field == dossier_store.CRITICALITY_FIELD
        and value is not None
        and value.lower() not in dossier_store.CRITICALITY_VOCABULARY
    ):
        # Same hole as `role`, one field over: the screen offers a four-option
        # <select> and the API accepted anything the caller typed. Criticality is
        # worse than a mislabel, because it is not a label at all — it is the top
        # key of the landing order (host_dossier._CRITICALITY_RANK). A grade
        # outside the four ranks as UNRANKED, i.e. exactly as "not stated": a
        # bulk declare of `super-important` therefore takes N hosts OUT of the
        # grading the operator selected them to be given, while still rendering
        # the word on every row. Silent, and the wrong way round.
        #
        # Folded lower() because the rank map compares lower(trim())-folded, so
        # "Critical" is already one claim with "critical" there; a gate stricter
        # than the order it guards would refuse a grade that sorts perfectly
        # well. The value is stored as typed — this validates, it does not
        # normalise, and rewriting the operator's capitalisation is a different
        # decision than the one this check is making.
        #
        # Single-host stays free text, for the reason spelled out above `role`.
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "unknown_criticality",
                "hint": (
                    "A bulk criticality declaration must be one of: "
                    f"{', '.join(dossier_store.CRITICALITY_VOCABULARY)}. The importance "
                    "order ranks on these grades."
                ),
            },
        )
    keys: list[str] = []
    for raw in body.ips:
        try:
            key = dossier_store.normalize_host_key(raw)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={
                    "reason": "not_an_ip",
                    "hint": f"The dossier is keyed on IP addresses. soc-ai got {raw!r}.",
                },
            ) from None
        if key not in keys:
            keys.append(key)
    if not keys:
        raise HTTPException(
            status_code=400,
            detail={"reason": "no_hosts", "hint": "Select at least one host."},
        )
    if len(keys) > MAX_BULK_HOSTS:
        raise HTTPException(
            status_code=400,
            detail={
                "reason": "too_many_hosts",
                "hint": f"Declare at most {MAX_BULK_HOSTS} hosts at a time.",
            },
        )

    actor = await identify_caller(request)
    updated: list[str] = []
    not_found: list[str] = []
    failed: list[DossierBulkFailureOut] = []
    async with request.app.state.db_sessionmaker() as db:
        for key in keys:
            # Per host, because each set_override COMMITS. Letting an exception
            # escape the loop left the hosts before it declared, with the audit
            # line (which sits after the loop) never written and a 500 telling
            # the operator nothing landed — a partial write that denies being
            # one. Partial writes are fine here: one writer, and each host is
            # independently meaningful. Partial writes with no record are not.
            try:
                row = await dossier_store.set_override(
                    db, key, field, value, value_json=body.value_json, actor=actor, note=body.note
                )
            except Exception as exc:  # one bad host must not sink the batch
                _LOGGER.warning("bulk dossier override failed for %s", key, exc_info=True)
                await db.rollback()
                failed.append(DossierBulkFailureOut(ip=key, reason=type(exc).__name__))
                continue
            (updated if row is not None else not_found).append(key)

    # One audit line for one operator action, ALWAYS emitted and always naming
    # what actually landed — including after a partial batch, which is exactly
    # when a record matters most. Five hundred lines saying the same thing at
    # the same second is not a better record of it.
    await _audit(
        request,
        # The same KIND as a single declare — it is the same act on the same
        # lane, and a reader filtering for "who changed this field" must not
        # have to know there are two spellings. `action` carries the difference.
        kind=_AUDIT_OVERRIDE,
        ip=f"{len(updated)} hosts",
        field=field,
        action="bulk_set",
        detail={
            "value": value,
            "note": body.note,
            "actor": actor,
            "ips": updated,
            "not_found": not_found,
            "failed": [f.ip for f in failed],
        },
    )
    return DossierBulkOverrideOut(updated=updated, not_found=not_found, failed=failed)


@router.delete(
    "/dossiers/{ip}/override/{field}",
    response_model=DossierOut,
    dependencies=[Depends(require_admin_api)],
)
async def clear_dossier_override(
    request: Request, ip: str, field: str, settings: Settings = Depends(get_settings_dep)
) -> DossierOut:
    """Accept the inference: drop the operator value and close the disagreement.

    404 for a host or field row that does not exist; 409 for a field carrying no
    override, because deleting an inferred value is not a thing that can happen —
    the next build writes it straight back. Same disambiguation the identifier
    delete/dismiss pair uses.
    """
    key = _require_ip(ip)
    field = _require_field(field)
    async with request.app.state.db_sessionmaker() as db:
        existing = await dossier_store.get_field(db, key, field)
        if existing is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "reason": "not_found",
                    "hint": "The dossier of this host has no such field.",
                },
            )
        if existing.operator_value is None and existing.operator_value_json is None:
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "no_operator_override",
                    "hint": (
                        f"no operator override is on '{field}'. You cannot delete an "
                        "inferred value. Every build recomputes it."
                    ),
                },
            )
        await dossier_store.clear_override(db, key, field)
    await _audit(request, kind=_AUDIT_OVERRIDE, ip=key, field=field, action="clear")
    return await _current_dossier(request, key, settings)


@router.post(
    "/dossiers/{ip}/conflicts/{field}/snooze",
    response_model=DossierOut,
    dependencies=[Depends(require_admin_api)],
)
async def snooze_dossier_conflict(
    request: Request, ip: str, field: str, settings: Settings = Depends(get_settings_dep)
) -> DossierOut:
    """ "Keep mine": postpone this disagreement, with a doubling backoff.

    Nothing is resolved — the override stands, the builder keeps observing, and
    the conflict re-surfaces later unless the evidence comes back into agreement
    (which clears the snooze along with the rest of the conflict state). The
    interval doubles per prod already fired and caps at 90 days, so the nag decays
    instead of repeating.

    409 when the row has no OPEN conflict: snoozing a disagreement that does not
    exist would silently do nothing, and the caller believes it just answered a
    question.
    """
    key = _require_ip(ip)
    field = _require_field(field)
    async with request.app.state.db_sessionmaker() as db:
        existing = await dossier_store.get_field(db, key, field)
        if existing is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "reason": "not_found",
                    "hint": "The dossier of this host has no such field.",
                },
            )
        if existing.conflict_first_seen_at is None:
            raise HTTPException(
                status_code=409,
                detail={
                    "reason": "no_open_conflict",
                    "hint": f"Nothing disagrees with the '{field}' override now.",
                },
            )
        row = await dossier_store.snooze_conflict(
            db,
            key,
            field,
            interval_hours=int(
                getattr(
                    settings,
                    "dossier_conflict_prompt_interval_hours",
                    dossier_store.DEFAULT_CONFLICT_PROMPT_INTERVAL_HOURS,
                )
            ),
        )
        # Read the new deadline while the row is still attached to its session.
        snoozed_until = _ts(row.conflict_snoozed_until) if row is not None else None
    await _audit(
        request,
        kind=_AUDIT_CONFLICT,
        ip=key,
        field=field,
        action="snooze",
        detail={"resolution": "keep_mine", "snoozed_until": snoozed_until},
    )
    return await _current_dossier(request, key, settings)
