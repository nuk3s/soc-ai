"""Machine endpoints: the Hosts list with one row per device.

The dossier routes (``routes_dossier``) answer per IP address. These answer per
machine: the set of addresses the sweep holds to be one device
(:mod:`soc_ai.store.host_machines`). Production had 14 rows for one proxy on
the address list; here it is one row with its addresses under it.

The list is built in Python over the whole estate, then filtered, sorted and
paged. The estate is under 5,000 machines, and an address sort has to be
numeric, which SQL text order is not. The summary is built from the SAME rows
with the same predicates, so each count equals the ``total`` of the list call
with the matching filter. That is a test, not a hope.

The role, the declared name and the flags are read live from the address
dossiers. A declaration the operator makes between two sweeps shows at once.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
import weakref
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from urllib.parse import quote

from elastic_transport import TransportError
from elasticsearch import ApiError
from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.api.bounds import StoreInt, StoreTime, check_window
from soc_ai.api.deps import get_elastic, get_settings_dep
from soc_ai.api.webui._campaign_link import HostCampaignOut, host_campaign_out
from soc_ai.api.webui._errors import api_error
from soc_ai.api.webui._host_name import HostNameOut
from soc_ai.api.webui._shared import _iso_utc, router
from soc_ai.api.webui.routes_alerts import _es_api_error_http, _grid_unavailable
from soc_ai.api.webui.routes_dossier import DossierOut, _current_dossier, last_finished_sweep
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import Settings
from soc_ai.dossier.infer import ROLE_VOCABULARY
from soc_ai.dossier.resolve import (
    DEFAULT_MIN_CONFIDENCE,
    DEFAULT_STALENESS_HOURS,
    resolve_field,
)
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.store import host_dossier as dossier_store
from soc_ai.store import host_machines
from soc_ai.store.host_machines import address_sort_key, normalize_mac, short_name
from soc_ai.store.models import HostDossier, HostDossierField, HostMachine
from soc_ai.webui import host_activity as activity_query

# "New" means first seen inside this window.
_NEW_DAYS = 7
# Rows on one page of the list.
_DEFAULT_LIMIT = 50
_MAX_LIMIT = 500
# Addresses a list row carries. The machine page lists all of them.
_ROW_ADDRESSES = 5

_SORTS: tuple[str, ...] = (
    "name",
    "address",
    "role",
    "agent",
    "events",
    "first_seen",
    "last_seen",
    "findings",
    "attention",
)
# The window of the confirmed threat count in the Findings column. The column
# header states it.
_FINDINGS_DAYS = 7
# The window of the departure count of the attention order. The row states it.
_DEPARTURE_DAYS = 7
# The addresses the list reads from the grid to sort on the newest event. Five
# searches of the page size of GET /hosts/last-events. A larger network sorts
# on the time of the last sweep, and the answer says so.
_LIVE_SORT_MAX = 1000
# The longest wait for that read. The list answers from the store after it.
_LIVE_SORT_TIMEOUT_S = 5
# Addresses one GET /hosts/last-events call reads. Four pages of 50 rows.
_LAST_EVENTS_MAX = 200
_DIRS: tuple[str, ...] = ("asc", "desc")
# The direction a column sorts in when the request names none: text and
# addresses A to Z, counts and times largest and newest first.
_DEFAULT_DIR: dict[str, str] = {
    "name": "asc",
    "address": "asc",
    "role": "asc",
    "agent": "asc",
    "events": "desc",
    "first_seen": "desc",
    "last_seen": "desc",
    "findings": "desc",
    "attention": "desc",
}
_ROLE_BUCKETS: tuple[str, ...] = ("unknown", "low_confidence", "stale")
# A role filter on a guess the resolver withheld: ``guess:<slug>`` lists the
# machines whose low-confidence or stale guess is that role. The role menu
# listed the guesses as two buckets with no role (dogfood 2026-10-19, R4-I6).
_GUESS_PREFIX = "guess:"
_GUESS_STATES = ("low_confidence", "stale")
_YES_NO: tuple[str, ...] = ("yes", "no")
_ACTIVITY: tuple[str, ...] = ("active", "all")
_SEEN: tuple[str, ...] = ("new",)
_HEALTH: tuple[str, ...] = ("broken", "attention", "stale")

RoleState = Literal["declared", "inferred", "low_confidence", "stale", "unknown"]
_AsMatched = Literal["address", "name", "mac", "agent"]
_KEY_MATCH: dict[str, _AsMatched] = {"agent": "agent", "mac": "mac", "ip": "address"}

# An address prefix: digits and dots, or hex digits and colons with a colon.
_V4_PREFIX = re.compile(r"^[0-9.]+$")
_V6_PREFIX = re.compile(r"^[0-9a-f:]+$")
_MAC_TEXT = re.compile(r"^[0-9a-f:.\-]+$")


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------


class MachineNameOut(BaseModel):
    value: str
    source: str


class MachineAgentOut(BaseModel):
    id: str
    name: str
    os: str | None = None
    last_report: str | None = None


class MachineRoleOut(BaseModel):
    """The role of the primary address, with the state that explains it."""

    value: str | None = None
    label: str | None = None
    confidence: float | None = None
    state: RoleState = "unknown"
    # The withheld inferred role, when the state is low_confidence or stale.
    guess: str | None = None
    # Hours since the last build that evaluated the role, for a stale state.
    stale_hours: float | None = None


class MachineFlagsOut(BaseModel):
    declared: bool = False
    conflict: bool = False
    broken: bool = False
    new: bool = False
    rebound: bool = False


class MachineFindingsOut(BaseModel):
    """The findings on one machine, for the Findings column of the list."""

    # Real runs that reached the verdict true positive in the last ``days``
    # days and name an address or the name of the machine. A run that a newer
    # run of the same alert replaced does not count.
    confirmed: int = 0
    # Leads that are open or hunting and name the machine, at any age.
    open_leads: int = 0
    days: int = _FINDINGS_DAYS


class MachineCountOut(BaseModel):
    """One count of a list row, with its window.

    ``days`` is the window in days. Null means at any age. The Findings column
    mixed a count of 7 days with a count at any age under one header (study
    2026-11-22, C15), so each count now states its own window.
    """

    count: int = 0
    days: int | None = None


class MachineCampaignOut(BaseModel):
    """The active campaign where the machine is a party, the newest one first.

    ``decision`` is the decision of the analyst in force: ``closed``,
    ``authorized``, ``case``, or null while the campaign waits.
    """

    id: int
    title: str
    href: str
    decision: str | None = None
    # The party role of the machine in the campaign: ``actor``, ``target``, or
    # ``both`` when the party table holds both rows. The campaign page reads
    # the same rows (review 2026-12-05, objects-10). ``named`` is a machine
    # that is no party, but a true positive investigation that names it waits
    # on the decision of the campaign (walk 3, objects-x3).
    role: str | None = None


class MachineLastEventsOut(BaseModel):
    """The newest grid event of each address, read live in one search."""

    # Address to the time of its newest connection record, ISO UTC. An
    # address with no record in the window is absent.
    events: dict[str, str] = Field(default_factory=dict)
    window: str = "24h"


class MachineRowOut(BaseModel):
    """One machine in the Hosts list."""

    key: str
    href: str
    name: str | None = None
    name_source: str | None = None
    names: list[MachineNameOut] = Field(default_factory=list)
    primary_ip: str
    address_count: int = 0
    addresses: list[str] = Field(default_factory=list)
    container_count: int = 0
    agent: MachineAgentOut | None = None
    role: MachineRoleOut = Field(default_factory=MachineRoleOut)
    events: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    flags: MachineFlagsOut = Field(default_factory=MachineFlagsOut)
    # The security column of the list (review 2026-11-12): the true positive
    # verdicts on the machine in the last 7 days, and the open leads that name
    # it. Two store reads for the whole list, no request per row.
    findings: MachineFindingsOut = Field(default_factory=MachineFindingsOut)
    # The error the last sweep stored on the primary address, when the build
    # failed. The list states it as a sentence on a machine with no clean build.
    build_error: str | None = None
    # The counts of the attention order, each with its window (lab round
    # 2026-11-22, WI3). ``true_positives`` is ``findings.confirmed`` in 7 days.
    # ``open_leads`` is ``findings.open_leads`` at any age. ``waiting`` counts
    # the true positives that wait for a decision, at any age: the rule of
    # Needs you. ``departures`` counts the live profile hits new or seen again
    # in 7 days.
    true_positives: MachineCountOut = Field(
        default_factory=lambda: MachineCountOut(days=_FINDINGS_DAYS)
    )
    open_leads: MachineCountOut = Field(default_factory=MachineCountOut)
    waiting: MachineCountOut = Field(default_factory=MachineCountOut)
    # The open leads that wait on a decision, at any age, by the clause of
    # Needs you (``store.leads.needs_decision_clause``). They are a part of
    # ``open_leads``, because both counts read one entity match.
    leads_waiting: MachineCountOut = Field(default_factory=MachineCountOut)
    departures: MachineCountOut = Field(
        default_factory=lambda: MachineCountOut(days=_DEPARTURE_DAYS)
    )
    campaign: MachineCampaignOut | None = None
    # Where ``last_seen`` comes from: the newest grid event that the list
    # read, or the newest event that the last sweep saw.
    last_seen_from: Literal["grid", "sweep"] = "sweep"


class MachineListOut(BaseModel):
    rows: list[MachineRowOut]
    total: int
    limit: int
    offset: int
    sort: str
    dir: str
    # The value the last seen sort read. ``grid``: the newest grid event of
    # each machine, the value the cell shows. ``sweep``: the time of the last
    # sweep, because the grid did not answer or the network is larger than
    # the read. Null under any other sort.
    last_seen_source: Literal["grid", "sweep"] | None = None
    # The window of the findings, the departures and "new" of each row, as
    # ISO-8601 UTC. 7 days when the request names no bound. ``window_until``
    # is null for a window that ends now.
    window_since: str | None = None
    window_until: str | None = None


class MachineSummaryOut(BaseModel):
    """The cards above the list. Each count is the total of one list filter."""

    machines: int = 0
    addresses: int = 0
    with_agent: int = 0
    without_agent: int = 0
    new_7d: int = 0
    named: int = 0
    unnamed: int = 0
    roles: dict[str, int] = Field(default_factory=dict)
    # Each role the resolver withheld as a guess, low confidence or stale,
    # with its machine count. A count is the total of ``role=guess:<slug>``.
    # The same machines sit in the low_confidence and stale buckets above.
    role_guesses: dict[str, int] = Field(default_factory=dict)
    needs_attention: int = 0
    # The two parts of needs_attention: a clean build older than the
    # staleness window, and no clean build at all. They sum to it.
    out_of_date: int = 0
    conflicts: int = 0
    # Every machine with no clean build: never built, or the last build
    # failed. The ``health=broken`` filter lists the same machines. The name
    # stays for older clients.
    never_built: int = 0
    # The part of never_built whose primary address holds a build error: the
    # last build failed. ``never_built - build_failed`` is the count of
    # machines that were never built.
    build_failed: int = 0
    last_sweep_at: str | None = None
    stale_hours: float | None = None
    # The days of events each sweep counts (``dossier_lookback_days``). The
    # Events column of the list counts this window, and its header states it
    # (review 2026-12-05, objects-12).
    lookback_days: int | None = None
    # The machines first seen in the window of the request. The window is 7
    # days when the request names no bound. ``new_7d`` counts the 7 days to
    # now under any window: the census card states "New in 7 days" over it.
    new_in_window: int = 0
    # The window of ``new_in_window``, as ISO-8601 UTC. ``window_until`` is
    # null for a window that ends now.
    window_since: str | None = None
    window_until: str | None = None


class MachineResolveOut(BaseModel):
    """The machine a value names. All three are null only on a request with
    ``empty=true`` for a value that names no machine."""

    key: str | None = None
    primary_ip: str | None = None
    matched: _AsMatched | None = None


class HostNamesOut(BaseModel):
    """Each asked address that a machine with a name or a role holds."""

    hosts: dict[str, HostNameOut] = Field(default_factory=dict)


class MachineAddressOut(BaseModel):
    ip: str
    kind: str
    primary: bool = False
    first_seen: str | None = None
    last_seen: str | None = None
    events: int = 0


class MachineContainerOut(BaseModel):
    ip: str
    first_seen: str | None = None
    last_seen: str | None = None
    events: int = 0


class MachineDetailOut(MachineRowOut):
    """One machine: every address, its containers, its MACs and the primary dossier."""

    addresses: list[MachineAddressOut] = Field(default_factory=list)  # type: ignore[assignment]
    containers: list[MachineContainerOut] = Field(default_factory=list)
    macs: list[str] = Field(default_factory=list)
    merged_from: list[str] = Field(default_factory=list)
    dossier: DossierOut | None = None
    # The active campaigns where this machine is a party, newest last event
    # first. Empty when the machine is in no campaign.
    campaigns: list[HostCampaignOut] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# The estate view: one machine, read live
# ---------------------------------------------------------------------------


@dataclass
class _Address:
    ip: str
    kind: str
    events: int
    first_seen: datetime | None
    last_seen: datetime | None


@dataclass
class _View:
    """One machine as the list, the summary and the detail all see it."""

    row: HostMachine
    members: list[_Address]
    containers: list[_Address]
    name: str | None
    name_source: str | None
    names: list[tuple[str, str]]
    role: MachineRoleOut
    events: int
    first_seen: datetime | None
    last_seen: datetime | None
    declared: bool
    conflict: bool
    broken: bool
    build_stale: bool
    new: bool
    rebound: bool
    build_error: str | None = None
    search_rank: int | None = field(default=None)
    confirmed: int = 0
    open_leads: int = 0
    waiting: int = 0
    leads_waiting: int = 0
    departures: int = 0
    campaign: MachineCampaignOut | None = None
    last_seen_from: Literal["grid", "sweep"] = "sweep"

    @property
    def primary_ip(self) -> str:
        return self.row.primary_ip or (self.members[0].ip if self.members else "")

    @property
    def needs_attention(self) -> bool:
        return self.broken or self.build_stale

    @property
    def holds_work(self) -> bool:
        """A true positive that waits, an open lead or an active campaign."""
        return self.waiting > 0 or self.open_leads > 0 or self.campaign is not None


@dataclass
class _Knobs:
    now: datetime
    min_confidence: float
    staleness_hours: int
    min_observations: int
    # The window of the findings, the departures and "new", naive UTC. None
    # for ``since`` reads the default of 7 days, and None for ``until`` is now.
    since: datetime | None = None
    until: datetime | None = None

    def window(self) -> tuple[datetime, datetime | None]:
        """The window of the counts of a row: 7 days to now when the request names no bound."""
        since = self.since
        if since is None:
            since = _naive(self.now) - timedelta(days=_NEW_DAYS)
        return since, self.until

    def window_days(self) -> int:
        """The span of the window in whole days, at least 1: the ``days`` of a row count."""
        since, until = self.window()
        end = until if until is not None else _naive(self.now)
        return max(1, round((end - since).total_seconds() / 86400))


def _knobs(settings: Settings) -> _Knobs:
    return _Knobs(
        now=datetime.now(UTC),
        min_confidence=float(getattr(settings, "dossier_min_confidence", DEFAULT_MIN_CONFIDENCE)),
        staleness_hours=int(getattr(settings, "dossier_staleness_hours", DEFAULT_STALENESS_HOURS)),
        min_observations=int(
            getattr(
                settings,
                "dossier_conflict_min_observations",
                dossier_store.DEFAULT_CONFLICT_MIN_OBSERVATIONS,
            )
        ),
    )


def _naive(value: datetime) -> datetime:
    return value.astimezone(UTC).replace(tzinfo=None) if value.tzinfo else value


def _first_seen_since(view: _View, since: datetime) -> bool:
    """Whether the machine of ``view`` was first seen at or after ``since``, naive UTC."""
    return view.first_seen is not None and _naive(view.first_seen) >= since


def _windowed(knobs: _Knobs, since: datetime | None, until: datetime | None) -> _Knobs:
    """The knobs with the window of the request, checked by ``check_window``.

    A window that ends before it starts answers 422 ``bad_window``. An
    ``until`` with no ``since`` reads the 7 days before ``until``.
    """
    start, end = check_window(since, until)
    if start is None and end is not None:
        start = end - timedelta(days=_NEW_DAYS)
    knobs.since, knobs.until = start, end
    return knobs


def _ts(value: datetime | None) -> str | None:
    return _iso_utc(value) or None


def _role(row: HostDossierField | None, knobs: _Knobs) -> MachineRoleOut:
    """The role state of one role row, as the resolver sees it."""
    if row is None:
        return MachineRoleOut()
    resolved = resolve_field(
        row,
        now=knobs.now,
        min_confidence=knobs.min_confidence,
        staleness_hours=knobs.staleness_hours,
    )
    value = (resolved.value or "").strip()
    if resolved.overridden and value and value.lower() != "unknown":
        return MachineRoleOut(value=value, label=_label(value), confidence=1.0, state="declared")
    if resolved.inference_assertable and value and value.lower() != "unknown":
        return MachineRoleOut(
            value=value, label=_label(value), confidence=resolved.confidence, state="inferred"
        )
    guess = (row.inferred_value or "").strip()
    if not guess or guess.lower() == "unknown" or resolved.overridden:
        return MachineRoleOut()
    if resolved.inference_reason == "stale":
        stamp = row.inferred_last_run_at
        hours = (
            round((_naive(knobs.now) - stamp).total_seconds() / 3600.0, 1)
            if stamp is not None
            else None
        )
        return MachineRoleOut(state="stale", guess=guess, stale_hours=hours)
    if resolved.inference_reason == "low_confidence":
        return MachineRoleOut(
            state="low_confidence", guess=guess, confidence=row.inferred_confidence
        )
    return MachineRoleOut()


def _label(value: str) -> str:
    return value.replace("_", " ")


def _names(
    row: HostMachine, declared: list[str]
) -> tuple[str | None, str | None, list[tuple[str, str]]]:
    """The machine's names with the live declarations first.

    The sweep wrote the names as they stood then. A declaration made or removed
    since shows now: the stored declared names are replaced by the live ones.
    """
    stored = [
        (str(entry.get("value")), str(entry.get("source") or "other"))
        for entry in (row.names_json or [])
        if isinstance(entry, dict) and entry.get("value")
    ]
    names: list[tuple[str, str]] = [(value, "declared") for value in declared]
    seen = {value.casefold() for value in declared}
    for value, source in stored:
        if source == "declared" or value.casefold() in seen:
            continue
        seen.add(value.casefold())
        names.append((value, source))
    if row.agent_name and row.agent_name.casefold() not in seen:
        names.insert(len(declared), (row.agent_name, "agent"))
    if not names:
        return None, None, []
    return names[0][0], names[0][1], names


async def _estate(db: AsyncSession, knobs: _Knobs, only: set[int] | None = None) -> list[_View]:
    """Every live machine, read with its addresses and the live dossier facts.

    ``only`` limits the read to those machine ids.
    """
    machine_where: list[Any] = [HostMachine.address_count > 0]
    host_where: list[Any] = [HostDossier.machine_id.is_not(None)]
    if only is not None:
        if not only:
            return []
        machine_where.append(HostMachine.id.in_(only))
        host_where.append(HostDossier.machine_id.in_(only))
    machines = (await db.scalars(select(HostMachine).where(*machine_where))).all()
    hosts = (await db.scalars(select(HostDossier).where(*host_where))).all()
    by_machine: dict[int, list[HostDossier]] = {}
    for host in hosts:
        by_machine.setdefault(int(host.machine_id or 0), []).append(host)
    host_by_ip = {host.ip: host for host in hosts}
    primary_ids = [
        host_by_ip[m.primary_ip].id for m in machines if m.primary_ip and m.primary_ip in host_by_ip
    ]
    roles = {
        row.dossier_id: row
        for row in (
            await db.scalars(
                select(HostDossierField).where(
                    HostDossierField.field == dossier_store.ROLE_FIELD,
                    HostDossierField.dossier_id.in_(primary_ids),
                )
            )
        ).all()
    }
    declared_ids = set(
        (
            await db.scalars(
                select(HostDossierField.dossier_id).where(
                    or_(
                        HostDossierField.operator_value.is_not(None),
                        HostDossierField.operator_value_json.is_not(None),
                    )
                )
            )
        ).all()
    )
    declared_names: dict[int, str] = {
        int(dossier_id): str(value).strip()
        for dossier_id, value in (
            await db.execute(
                select(HostDossierField.dossier_id, HostDossierField.operator_value).where(
                    HostDossierField.field == dossier_store.HOSTNAME_FIELD,
                    HostDossierField.operator_value.is_not(None),
                )
            )
        ).all()
        if isinstance(value, str) and value.strip()
    }
    conflict_ids = set(
        (
            await db.scalars(
                select(HostDossierField.dossier_id).where(
                    *dossier_store._conflict_due_conditions(
                        _naive(knobs.now), knobs.min_observations
                    )
                )
            )
        ).all()
    )
    fresh_since = _naive(knobs.now) - timedelta(hours=knobs.staleness_hours)
    new_since, new_until = knobs.window()
    out: list[_View] = []
    for machine in machines:
        rows = by_machine.get(machine.id, [])
        members = sorted(
            (_as_address(h) for h in rows if h.address_kind != "container"),
            key=lambda a: (a.ip != machine.primary_ip, address_sort_key(a.ip)),
        )
        if not members:
            continue
        containers = sorted(
            (_as_address(h) for h in rows if h.address_kind == "container"),
            key=lambda a: address_sort_key(a.ip),
        )
        primary = host_by_ip.get(machine.primary_ip or "")
        member_ids = [h.id for h in rows if h.address_kind != "container"]
        ordered_ids = ([primary.id] if primary is not None else []) + [
            i for i in member_ids if primary is None or i != primary.id
        ]
        declared = list(
            dict.fromkeys(declared_names[i] for i in ordered_ids if i in declared_names)
        )
        name, name_source, names = _names(machine, declared)
        # The machine row keeps the first sighting of its history and of any
        # machine merged into it, so a merged machine is not "new".
        firsts = [a.first_seen for a in members if a.first_seen is not None]
        if machine.first_seen is not None:
            firsts.append(machine.first_seen)
        lasts = [a.last_seen for a in members if a.last_seen is not None]
        first_seen = min(firsts) if firsts else None
        out.append(
            _View(
                row=machine,
                members=members,
                containers=containers,
                name=name,
                name_source=name_source,
                names=names,
                role=_role(roles.get(primary.id) if primary is not None else None, knobs),
                # The machine row holds the network's events over the members
                # plus the agent's own documents once. The address rows hold
                # the network figure only, so their sum undercounts an agent
                # host. The row wins when the sweep wrote it.
                events=max(int(machine.event_count or 0), sum(a.events for a in members)),
                first_seen=first_seen,
                last_seen=max(lasts) if lasts else machine.last_seen,
                declared=any(i in declared_ids for i in member_ids),
                conflict=any(i in conflict_ids for i in member_ids),
                broken=primary is None
                or primary.last_built_at is None
                or primary.build_error is not None,
                build_stale=primary is not None
                and primary.build_error is None
                and primary.last_built_at is not None
                and primary.last_built_at < fresh_since,
                new=first_seen is not None
                and first_seen >= new_since
                and (new_until is None or first_seen <= new_until),
                # The tripwire warns that an override may no longer apply, so
                # it shows only on a primary address that holds a declaration.
                rebound=primary is not None
                and primary.identity_rebound_at is not None
                and primary.id in declared_ids,
                build_error=primary.build_error if primary is not None else None,
            )
        )
    return out


def _as_address(host: HostDossier) -> _Address:
    return _Address(
        ip=host.ip,
        kind=host.address_kind or "network",
        events=int(host.event_count or 0),
        first_seen=host.first_seen,
        last_seen=host.last_seen,
    )


def _machine_index(views: list[_View]) -> tuple[dict[str, _View], dict[str, _View]]:
    """Each address and each unique name of the estate, to its machine."""
    by_ip: dict[str, _View] = {}
    by_name: dict[str, _View] = {}
    shared: set[str] = set()
    for view in views:
        for address in view.members:
            by_ip[address.ip] = view
        for value, _source in view.names:
            folded = value.casefold()
            if folded in by_name and by_name[folded] is not view:
                shared.add(folded)
            by_name[folded] = view
    for folded in shared:
        by_name.pop(folded, None)
    return by_ip, by_name


def _lead_machines(
    entities: Any, by_ip: dict[str, _View], by_name: dict[str, _View]
) -> list[_View]:
    """The machines that the entities of one lead name.

    An address entity matches a machine address. A host entity matches an
    address or a name that one machine holds. The open leads and the leads
    that wait read the same match, so the second count is a part of the first.
    """
    found: list[_View] = []
    for entry in entities or []:
        if isinstance(entry, list | tuple) and len(entry) >= 2:
            kind, value = str(entry[0] or ""), str(entry[1] or "")
        elif isinstance(entry, dict):
            kind, value = str(entry.get("kind") or ""), str(entry.get("key") or "")
        else:
            continue
        view = by_ip.get(value)
        if view is None and kind == "host":
            view = by_name.get(value.casefold())
        if view is not None and all(view is not seen for seen in found):
            found.append(view)
    return found


async def _attach_findings(
    db: AsyncSession,
    views: list[_View],
    now: datetime,
    window: tuple[datetime, datetime | None] | None = None,
) -> None:
    """Count the confirmed threats and the open leads of every machine.

    Two reads for the whole estate: the true positive runs of the window, and
    the open leads. Each is mapped to a machine by address, or by a name that
    one machine holds. A run counts once per machine even when both ends of
    the flow are its addresses.

    ``window`` bounds the event time of the true positives, naive UTC. The
    default is the 7 days to ``now``. The open leads count at any age, and
    an archived lead is no open lead.
    """
    from soc_ai.store import investigations as inv_svc  # noqa: PLC0415 - lazy
    from soc_ai.store.archive import not_archived  # noqa: PLC0415 - lazy
    from soc_ai.store.models import Investigation, Lead  # noqa: PLC0415 - lazy

    by_ip, by_name = _machine_index(views)
    if not by_ip:
        return
    since, until = window or (_naive(now) - timedelta(days=_FINDINGS_DAYS), None)
    in_window = [Investigation.event_at >= since]
    if until is not None:
        in_window.append(Investigation.event_at <= until)
    runs = (
        await db.execute(
            select(
                Investigation.id,
                Investigation.src_ip,
                Investigation.dest_ip,
                Investigation.host_name,
            ).where(
                inv_svc.ended_with_verdict_sql(),
                Investigation.verdict == "true_positive",
                Investigation.is_fallback.is_not(True),
                Investigation.is_synth_eval.is_(False),
                # The time of the event (migration 0072): a verdict of today
                # on an event of 10 days ago is no finding of the 7 days.
                *in_window,
                inv_svc.not_backtest(),
                ~inv_svc.superseded_sql(),
            )
        )
    ).all()
    confirmed: dict[int, set[str]] = {}
    for run_id, src, dst, host_name in runs:
        # Keyed by identity: a view is a mutable dataclass, so it has no hash.
        hit = {id(by_ip[ip]) for ip in (src, dst) if ip and ip in by_ip}
        if host_name and host_name.casefold() in by_name:
            hit.add(id(by_name[host_name.casefold()]))
        for key in hit:
            confirmed.setdefault(key, set()).add(str(run_id))
    leads = (
        await db.execute(
            select(Lead.id, Lead.entities_json).where(
                Lead.status.in_(("open", "hunting")), not_archived(Lead)
            )
        )
    ).all()
    open_leads: dict[int, set[int]] = {}
    for lead_id, entities in leads:
        for view in _lead_machines(entities, by_ip, by_name):
            open_leads.setdefault(id(view), set()).add(int(lead_id))
    for view in views:
        view.confirmed = len(confirmed.get(id(view), ()))
        view.open_leads = len(open_leads.get(id(view), ()))


async def _attach_attention(
    request: Request,
    db: AsyncSession,
    views: list[_View],
    now: datetime,
    window: tuple[datetime, datetime | None] | None = None,
) -> None:
    """Count the parts of the attention order on every machine.

    Four reads for the whole list: the true positives that wait, by the rule
    of Needs you at any age; the leads that wait on a decision, by the clause
    of Needs you; the live profile hits of 7 days, by the rule of every hit
    surface; and the parties of the active campaigns.

    ``window`` bounds the departures, naive UTC. The default is the 7 days
    to ``now``. The waits count at any age, as Needs you counts them.
    """
    from soc_ai.api.webui import routes_meta  # noqa: PLC0415 - cycle
    from soc_ai.hunting.ledger import new_in_window, seen_again_in_window  # noqa: PLC0415
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy
    from soc_ai.store.models import (  # noqa: PLC0415 - lazy
        Campaign,
        CampaignParty,
        EntityObservation,
        Hunt,
        Investigation,
        Lead,
    )

    by_ip, by_name = _machine_index(views)
    if not by_ip:
        return

    def machine_of(value: str | None) -> _View | None:
        if not value:
            return None
        return by_ip.get(value) or by_name.get(value.casefold())

    waits = await routes_meta.request_needs_you_runs(request, db, since=None)
    waiting: dict[int, set[str]] = {}
    for start in range(0, len(waits), 500):
        chunk = sorted(waits)[start : start + 500]
        rows = await db.execute(
            select(
                Investigation.id,
                Investigation.src_ip,
                Investigation.dest_ip,
                Investigation.host_name,
            ).where(Investigation.id.in_(chunk))
        )
        for run_id, src, dst, host_name in rows.all():
            hit = {id(by_ip[ip]) for ip in (src, dst) if ip and ip in by_ip}
            if host_name and host_name.casefold() in by_name:
                hit.add(id(by_name[host_name.casefold()]))
            for key in hit:
                waiting.setdefault(key, set()).add(str(run_id))

    since, until = window or (_naive(now) - timedelta(days=_DEPARTURE_DAYS), None)
    departed = await db.execute(
        select(EntityObservation.entity_key, func.count(EntityObservation.id))
        .where(
            EntityObservation.source == "profile",
            EntityObservation.shadow.is_(False),
            EntityObservation.entity_kind == "host",
            or_(new_in_window(since, until), seen_again_in_window(since, until)),
        )
        .group_by(EntityObservation.entity_key)
    )
    departures: dict[int, int] = {}
    for key, n in departed.all():
        view = machine_of(str(key))
        if view is not None:
            departures[id(view)] = departures.get(id(view), 0) + int(n or 0)

    parties = await db.execute(
        select(
            CampaignParty.machine_key,
            Campaign.id,
            Campaign.title,
            Campaign.decision,
            Campaign.last_event,
            CampaignParty.role,
        )
        .join(Campaign, Campaign.id == CampaignParty.campaign_id)
        .where(Campaign.status == campaign_svc.STATUS_ACTIVE)
    )
    party_rows = parties.all()
    # The party roles of each machine in each campaign: one machine can be a
    # party twice, once as the actor and once as a target.
    party_roles: dict[tuple[str, int], set[str]] = {}
    for machine_key, cid, _title, _decision, _last, role in party_rows:
        party_roles.setdefault((str(machine_key), int(cid)), set()).add(str(role))
    # One campaign for each machine. A campaign that waits on a decision
    # comes before a decided one, and the newest event breaks a tie. The
    # newest campaign alone hid an older campaign that waits, so the row
    # named no wait while the host page did (review 2026-12-06, objects-r2).
    newest: dict[str, tuple[tuple[bool, datetime], MachineCampaignOut]] = {}
    for machine_key, cid, title, decision, last_event, _role in party_rows:
        at = (decision is None, last_event or datetime.min)
        held = newest.get(str(machine_key))
        if held is None or at > held[0]:
            held_roles = party_roles[(str(machine_key), int(cid))]
            newest[str(machine_key)] = (
                at,
                MachineCampaignOut(
                    id=int(cid),
                    title=str(title),
                    href=f"/campaigns/{int(cid)}",
                    decision=decision,
                    role="both" if len(held_roles) > 1 else next(iter(held_roles)),
                ),
            )
    # The leads that wait on a decision, by the clause of Needs you and with
    # the live auto-hunt setting that Needs you reads. The list counted every
    # open lead as one neutral line, so a lead that Needs you and the host
    # page named as waiting read as no wait on the list (walk 2026-12-06,
    # objects-w1).
    auto_hunt = bool(getattr(request.app.state.settings, "lead_auto_hunt", False))
    waiting_leads = (
        await db.execute(
            select(Lead.id, Lead.entities_json)
            .outerjoin(Hunt, Hunt.id == Lead.hunt_id)
            .where(leads_store.needs_decision_clause(auto_hunt=auto_hunt))
        )
    ).all()
    leads_waiting: dict[int, set[int]] = {}
    for lead_id, entities in waiting_leads:
        for view in _lead_machines(entities, by_ip, by_name):
            leads_waiting.setdefault(id(view), set()).add(int(lead_id))

    named = await _named_by_waiting_campaign(
        request,
        db,
        [view for view in views if view.row.machine_key not in newest],
        by_ip,
        by_name,
    )
    for view in views:
        view.waiting = len(waiting.get(id(view), ()))
        view.leads_waiting = len(leads_waiting.get(id(view), ()))
        view.departures = departures.get(id(view), 0)
        found = newest.get(view.row.machine_key)
        view.campaign = found[1] if found else named.get(id(view))


async def _named_by_waiting_campaign(
    request: Request,
    db: AsyncSession,
    views: list[_View],
    by_ip: dict[str, _View],
    by_name: dict[str, _View],
) -> dict[int, MachineCampaignOut]:
    """The campaign that waits on a true positive that names a machine with no party row.

    The host page counts the true positives of a machine that a campaign with
    no decision holds, by the membership of the investigation. The engine can
    hold such an investigation in a campaign where the machine is no party.
    The Hosts row read the party rows only, so the row named no campaign while
    the host page said that the campaign waits (walk 3, objects-x3). The rule
    is the rule of the host page: :func:`soc_ai.campaigns.threat_parts.split`
    gives the part ``waits`` and :func:`soc_ai.campaigns.service.held` holds
    it. A machine named by more than one such campaign gets the one with the
    newest event. The party rule of the engine does not change.
    """
    from soc_ai.campaigns import threat_parts  # noqa: PLC0415 - lazy
    from soc_ai.store.models import (  # noqa: PLC0415 - lazy
        Campaign,
        CampaignMember,
        Investigation,
    )

    wanted = {id(view) for view in views}
    if not wanted:
        return {}
    members = (
        await db.execute(
            select(CampaignMember.run_id)
            .join(Campaign, Campaign.id == CampaignMember.campaign_id)
            .where(
                Campaign.status == campaign_svc.STATUS_ACTIVE,
                Campaign.decision.is_(None),
                CampaignMember.verdict_differs.is_(False),
            )
        )
    ).all()
    member_ids = sorted({str(run_id) for (run_id,) in members})
    if not member_ids:
        return {}
    # Keep only the runs that name a wanted machine before the split. The
    # split loads full investigation rows, so its cost grew with the members
    # of the campaigns and not with the machines on screen (pre-deploy review
    # 2026-12-06, named-read-cost). The part of a run does not depend on the
    # other runs of the set, so the result does not change.
    hits: dict[str, set[int]] = {}
    for chunk_start in range(0, len(member_ids), 500):
        rows = await db.execute(
            select(
                Investigation.id,
                Investigation.src_ip,
                Investigation.dest_ip,
                Investigation.host_name,
            ).where(Investigation.id.in_(member_ids[chunk_start : chunk_start + 500]))
        )
        for run_id, src, dst, host_name in rows.all():
            hit = {id(by_ip[ip]) for ip in (src, dst) if ip and ip in by_ip}
            if host_name and host_name.casefold() in by_name:
                hit.add(id(by_name[host_name.casefold()]))
            hit &= wanted
            if hit:
                hits[str(run_id)] = hit
    if not hits:
        return {}
    parts = await threat_parts.split(db, sorted(hits), state=request.app.state)
    held_waits = {
        run_id: link
        for run_id in parts.ids(threat_parts.PART_WAITS)
        if (link := parts.links.get(run_id)) is not None and campaign_svc.held(link)
    }
    if not held_waits:
        return {}
    campaign_rows = await db.execute(
        select(Campaign.id, Campaign.last_event).where(
            Campaign.id.in_({link.id for link in held_waits.values()})
        )
    )
    last_events: dict[int, datetime | None] = {int(cid): last for cid, last in campaign_rows.all()}
    out: dict[int, tuple[datetime, MachineCampaignOut]] = {}
    for run_id in sorted(held_waits):
        link = held_waits[run_id]
        at = last_events.get(link.id) or datetime.min
        for key in hits.get(run_id, ()):
            held = out.get(key)
            if held is None or at > held[0]:
                out[key] = (
                    at,
                    MachineCampaignOut(
                        id=link.id,
                        title=link.title,
                        href=f"/campaigns/{link.id}",
                        decision=None,
                        role="named",
                    ),
                )
    return {key: found for key, (_at, found) in out.items()}


# The newest grid event of each address, kept for a short time. The read asks
# the grid one filter for each address. On a production grid the read took 3 s
# for 128 machines, and each load, sort and filter of the list waited on it
# (measured 2026-11-22). One entry for one address, so a filter or a second
# page reads only the addresses that the app does not hold. A failed read
# keeps nothing.
_LIVE_SORT_TTL_S = 60.0
_LIVE_SORT_KEPT_MAX = 20_000
_live_sort_kept: weakref.WeakKeyDictionary[Any, dict[str, tuple[float, str | None]]] = (
    weakref.WeakKeyDictionary()
)


async def _newest_events_kept(
    elastic: ElasticClient, settings: Settings, addresses: list[str]
) -> dict[str, str]:
    """The newest grid event of each address, from the kept answers and one read for the rest."""
    try:
        kept: dict[str, tuple[float, str | None]] | None = _live_sort_kept.setdefault(elastic, {})
    except TypeError:
        # A client that takes no weak reference. The read then keeps nothing.
        kept = None
    now = time.monotonic()
    found: dict[str, str] = {}
    need: list[str] = []
    for ip in addresses:
        hit = kept.get(ip) if kept is not None else None
        if hit is not None and now - hit[0] <= _LIVE_SORT_TTL_S:
            if hit[1] is not None:
                found[ip] = hit[1]
        else:
            need.append(ip)
    if not need:
        return found
    chunks = [need[i : i + _LAST_EVENTS_MAX] for i in range(0, len(need), _LAST_EVENTS_MAX)]
    answers = await asyncio.gather(
        *(activity_query.fetch_newest_events(elastic, settings, c) for c in chunks)
    )
    read: dict[str, str] = {}
    for answer in answers:
        read.update(answer)
    if kept is not None:
        if len(kept) + len(need) > _LIVE_SORT_KEPT_MAX:
            kept.clear()
        at = time.monotonic()
        for ip in need:
            # An address with no record in the window is kept too, as None.
            kept[ip] = (at, read.get(ip))
    found.update(read)
    return found


async def _read_live_last_seen(
    views: list[_View], settings: Settings, elastic: ElasticClient
) -> Literal["grid", "sweep"]:
    """Set the last seen of each machine to its newest grid event, when newer.

    The read the cell made for its page, made once for the list, so the sort
    and the cell read one value. The grid down, a slow grid or a network over
    the read size leaves the time of the last sweep, and the answer says so.
    """
    addresses = list(dict.fromkeys(a.ip for v in views for a in v.members))
    if not addresses:
        return "grid"
    if len(addresses) > _LIVE_SORT_MAX:
        return "sweep"
    try:
        async with asyncio.timeout(min(settings.webui_grid_timeout_s, _LIVE_SORT_TIMEOUT_S)):
            answer = await _newest_events_kept(elastic, settings, addresses)
    except Exception:
        # A read path. The list answers from the store, and the answer says
        # which value it sorted on.
        return "sweep"
    newest: dict[str, datetime] = {}
    for ip, stamp in answer.items():
        try:
            at = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        except ValueError:
            continue
        newest[ip] = _naive(at)
    for view in views:
        seen = [newest[a.ip] for a in view.members if a.ip in newest]
        if not seen:
            continue
        live = max(seen)
        if view.last_seen is None or live >= view.last_seen:
            view.last_seen = live
            view.last_seen_from = "grid"
    return "grid"


# ---------------------------------------------------------------------------
# Search, filters, sort
# ---------------------------------------------------------------------------


def _text_rank(value: str | None, needle: str) -> int | None:
    """0 for an exact match, 1 for a prefix, 2 for a substring, case ignored."""
    if not value:
        return None
    folded = value.casefold()
    if folded == needle:
        return 0
    if folded.startswith(needle):
        return 1
    if needle in folded:
        return 2
    return None


def _whole_part_match(address: str, needle: str) -> bool:
    """True when *needle* covers whole parts of *address* where it is cut.

    ".31" and "2.31" find 192.0.2.31: an analyst half remembers the last
    parts of an address. A cut through the middle of a part does not match:
    "0.1" must not find 10.40.0.119, and "8.1" must not find 192.168.1.123.
    A needle that starts or ends with the separator states its own cut.
    """
    sep = ":" if ":" in address else "."
    core = needle.strip(sep)
    if not core:
        return False
    start = address.find(core)
    while start != -1:
        end = start + len(core)
        left = start == 0 or address[start - 1] == sep
        right = end == len(address) or address[end] == sep
        if left and right:
            return True
        start = address.find(core, start + 1)
    return False


def _search_rank(view: _View, q: str) -> int | None:
    """The match tier of one machine for the search box, or ``None``.

    Tier 0: a name or an address equals the query. Tier 1: a name or an
    address starts with it. Tier 2: any other match. Names from every source
    and the agent name match exactly, by prefix or as a substring. An address
    matches exactly, by prefix, or as a run of whole parts: ".31" finds
    192.0.2.31. A cut through the middle of a part never matches: "8.1" must
    not find 192.168.1.123. A MAC is an address too and matches exactly or by
    prefix in any written form. The OS and the role describe a machine and
    never name it, so a match there is tier 2 whatever its shape.
    """
    needle = q.strip().casefold()
    if not needle:
        return 0
    ranks: list[int] = []
    addresses = [a.ip for a in (*view.members, *view.containers)]
    try:
        exact = str(ipaddress.ip_address(needle))
    except ValueError:
        exact = None
    if exact is not None and exact in addresses:
        return 0
    is_prefix = bool(_V4_PREFIX.match(needle) or (":" in needle and _V6_PREFIX.match(needle)))
    if is_prefix and any(ip.casefold().startswith(needle) for ip in addresses):
        ranks.append(1)
    elif is_prefix and any(_whole_part_match(ip.casefold(), needle) for ip in addresses):
        ranks.append(2)
    texts = [value for value, _ in view.names]
    if view.row.agent_name:
        texts.append(view.row.agent_name)
    for text in texts:
        rank = _text_rank(text, needle)
        if rank is not None:
            ranks.append(rank)
    for described in (view.row.os, view.role.value, view.role.label, view.role.guess):
        if _text_rank(described, needle) is not None:
            ranks.append(2)
    if "." in needle and exact is None and not _V4_PREFIX.match(needle):
        # "depot.example.test" finds the machine whose agent calls it "depot".
        label = short_name(needle)
        if label and any(value.casefold() == label for value in texts):
            ranks.append(1)
    if _MAC_TEXT.match(needle):
        digits = re.sub(r"[^0-9a-f]", "", needle)
        if len(digits) >= 4:
            for mac in view.row.macs_json or []:
                held = re.sub(r"[^0-9a-f]", "", str(mac).casefold())
                if held == digits:
                    ranks.append(0)
                elif held.startswith(digits):
                    ranks.append(1)
    return min(ranks) if ranks else None


@dataclass
class _Filters:
    q: str | None = None
    role: str | None = None
    agent: str | None = None
    activity: str = "active"
    seen: str | None = None
    declared: str | None = None
    named: str | None = None
    health: str | None = None
    conflict: str | None = None


def _role_matches(view: _View, role: str) -> bool:
    if role in _ROLE_BUCKETS:
        return view.role.state == role
    if role.startswith(_GUESS_PREFIX):
        return (
            view.role.state in _GUESS_STATES
            and (view.role.guess or "").lower() == role[len(_GUESS_PREFIX) :]
        )
    return view.role.state in ("declared", "inferred") and (view.role.value or "").lower() == role


def _yes(value: str | None, actual: bool) -> bool:
    return value is None or (value == "yes") == actual


def _keep(view: _View, filters: _Filters) -> bool:
    """Every filter but the search box. One predicate per summary count."""
    if filters.role is not None and not _role_matches(view, filters.role):
        return False
    if not _yes(filters.agent, view.row.agent_id is not None):
        return False
    if filters.seen == "new" and not view.new:
        return False
    if not _yes(filters.declared, view.declared):
        return False
    if not _yes(filters.named, view.name is not None):
        return False
    if filters.health == "broken" and not view.broken:
        return False
    if filters.health == "attention" and not view.needs_attention:
        return False
    if filters.health == "stale" and not (view.build_stale and not view.broken):
        return False
    if not _yes(filters.conflict, view.conflict):
        return False
    # The search box ignores the activity filter: a machine an analyst names
    # must be found whether or not it talked this window. A machine with work
    # is not quiet: the default list hid a machine with an open lead, a
    # campaign and a true positive that waits (walk 2026-11-23, O2). The work
    # counts are on the view only after _attach_findings and _attach_attention.
    quiet = view.events <= 0 and not view.holds_work
    return not (filters.activity == "active" and not filters.q and quiet)


def _sort_value(view: _View, sort: str) -> Any:
    if sort == "name":
        return view.name.casefold() if view.name else None
    if sort == "address":
        return address_sort_key(view.primary_ip) if view.primary_ip else None
    if sort == "role":
        shown = view.role.value or view.role.guess
        return shown.casefold() if shown else None
    if sort == "agent":
        return view.row.agent_name.casefold() if view.row.agent_name else None
    if sort == "events":
        return view.events
    if sort == "first_seen":
        return view.first_seen
    if sort == "findings":
        return (view.confirmed, view.open_leads)
    if sort == "attention":
        # True positives that wait, then open leads, then a campaign that waits
        # on a decision, then departures, then each other campaign. A campaign
        # that waits asks for a decision, and a departure does not (E-25). A
        # machine with none of them sorts last.
        campaign = view.campaign
        key = (
            view.waiting,
            view.open_leads,
            int(campaign is not None and campaign.decision is None),
            view.departures,
            int(campaign is not None),
        )
        return key if any(key) else None
    return view.last_seen


def _sorted(views: list[_View], sort: str, direction: str, *, by_rank: bool) -> list[_View]:
    """Sorted on one column in either direction. Nulls go last both ways.

    Ties keep the machine key order, so two loads of the same data never swap
    rows under the cursor. A search orders by match tier first and by the
    column inside a tier. The console always sends a sort, and an exact name
    must not sink below a later machine that only contains the query.
    """
    stable = sorted(views, key=lambda v: v.row.machine_key)
    present = [v for v in stable if _sort_value(v, sort) is not None]
    absent = [v for v in stable if _sort_value(v, sort) is None]
    present.sort(key=lambda v: _sort_value(v, sort), reverse=direction == "desc")
    ordered = present + absent
    if by_rank:
        ordered.sort(key=lambda v: v.search_rank if v.search_rank is not None else 9)
    return ordered


def _refuse(name: str, value: str, legal: tuple[str, ...] | list[str]) -> None:
    raise api_error(
        422,
        f"unknown_{name}",
        f"The {name} '{value}' is not known. Send one of: {', '.join(legal)}.",
    )


def _check(name: str, value: str | None, legal: tuple[str, ...]) -> str | None:
    if value is None or value == "":
        return None
    folded = value.strip().lower()
    if folded not in legal:
        _refuse(name, value, legal)
    return folded


def _check_role(value: str | None, views: list[_View]) -> str | None:
    if value is None or value == "":
        return None
    folded = value.strip().lower()
    held = {(v.role.value or "").lower() for v in views if v.role.value}
    guessed = {(v.role.guess or "").lower() for v in views if v.role.guess}
    guesses = {f"{_GUESS_PREFIX}{slug}" for slug in {*ROLE_VOCABULARY, *guessed} if slug}
    legal = sorted({*ROLE_VOCABULARY, *_ROLE_BUCKETS, *held} - {""})
    if folded not in legal and folded not in guesses:
        _refuse("role", value, [*legal, f"{_GUESS_PREFIX}<role>"])
    return folded


def _row_out(view: _View, days: int | None = None) -> MachineRowOut:
    row = view.row
    return MachineRowOut(
        key=row.machine_key,
        href=f"/hosts/{quote(row.machine_key, safe='')}",
        name=view.name,
        name_source=view.name_source,
        names=[MachineNameOut(value=value, source=source) for value, source in view.names],
        primary_ip=view.primary_ip,
        address_count=len(view.members),
        addresses=[a.ip for a in view.members[:_ROW_ADDRESSES]],
        container_count=len(view.containers),
        agent=(
            MachineAgentOut(
                id=row.agent_id,
                name=row.agent_name or row.agent_id,
                os=row.os,
                last_report=_ts(row.agent_last_report),
            )
            if row.agent_id
            else None
        ),
        role=view.role,
        events=view.events,
        first_seen=_ts(view.first_seen),
        last_seen=_ts(view.last_seen),
        flags=MachineFlagsOut(
            declared=view.declared,
            conflict=view.conflict,
            broken=view.broken,
            new=view.new,
            rebound=view.rebound,
        ),
        build_error=view.build_error if view.broken else None,
        findings=MachineFindingsOut(confirmed=view.confirmed, open_leads=view.open_leads),
        true_positives=MachineCountOut(count=view.confirmed, days=days or _FINDINGS_DAYS),
        open_leads=MachineCountOut(count=view.open_leads),
        waiting=MachineCountOut(count=view.waiting),
        leads_waiting=MachineCountOut(count=view.leads_waiting),
        departures=MachineCountOut(count=view.departures, days=days or _DEPARTURE_DAYS),
        campaign=view.campaign,
        last_seen_from=view.last_seen_from,
    )


# ---------------------------------------------------------------------------
# Routes. /hosts/summary and /hosts/resolve are registered before /hosts/{key}.
# ---------------------------------------------------------------------------


@router.get("/hosts", response_model=MachineListOut)
async def list_machines(
    request: Request,
    q: str | None = Query(None, max_length=253),
    sort: str | None = Query(None, max_length=32),
    dir: str | None = Query(None, max_length=8),
    role: str | None = Query(None, max_length=64),
    agent: str | None = Query(None, max_length=8),
    activity: str | None = Query(None, max_length=8),
    seen: str | None = Query(None, max_length=8),
    declared: str | None = Query(None, max_length=8),
    named: str | None = Query(None, max_length=8),
    health: str | None = Query(None, max_length=16),
    conflict: str | None = Query(None, max_length=8),
    limit: int = Query(_DEFAULT_LIMIT, ge=1, le=_MAX_LIMIT),
    offset: Annotated[StoreInt, Query(ge=0)] = 0,
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> MachineListOut:
    """One row per machine, searched, filtered, sorted and paged.

    ``q`` matches every machine name from any source, every address (exact,
    then prefix, then a run of whole parts), every MAC, the OS, the role and the
    agent name. It ignores the activity filter. A search orders by match tier
    first and by the requested column inside a tier. Every column sorts in both
    directions and nulls sort last. An unknown filter value is a 422 that
    names the legal values.

    The default ``activity=active`` hides a quiet machine. A quiet machine has
    no events, no true positive that waits, no open lead and no active campaign.

    ``attention`` orders the true positives that wait, then the open leads,
    then the campaigns that wait on a decision, then the departures of 7 days,
    then each other campaign. The ``last_seen`` sort reads the newest grid
    event of each machine, the value the cell shows. The cell printed the newer
    of a grid read and the stored value while the server sorted on the stored
    value, so "16h ago" stood above "now" (study 2026-11-22, C14).

    ``since`` and ``until`` bound the counts of each row that have a time:
    the confirmed threats by event time, the departures, and "new" (first
    seen in the window). With no bound the window is the 7 days to now. The
    waits and the open leads count at any age. The answer states the window
    in ``window_since`` and ``window_until``.
    """
    sort_key = _check("sort", sort, _SORTS) or "last_seen"
    direction = _check("dir", dir, _DIRS) or _DEFAULT_DIR[sort_key]
    filters = _Filters(
        q=(q or "").strip() or None,
        agent=_check("agent", agent, _YES_NO),
        activity=_check("activity", activity, _ACTIVITY) or "active",
        seen=_check("seen", seen, _SEEN),
        declared=_check("declared", declared, _YES_NO),
        named=_check("named", named, _YES_NO),
        health=_check("health", health, _HEALTH),
        conflict=_check("conflict", conflict, _YES_NO),
    )
    knobs = _windowed(_knobs(settings), since, until)
    async with request.app.state.db_sessionmaker() as db:
        views = await _estate(db, knobs)
        await _attach_findings(db, views, knobs.now, knobs.window())
        await _attach_attention(request, db, views, knobs.now, knobs.window())
    filters.role = _check_role(role, views)
    kept: list[_View] = []
    for view in views:
        if not _keep(view, filters):
            continue
        if filters.q is not None:
            view.search_rank = _search_rank(view, filters.q)
            if view.search_rank is None:
                continue
        kept.append(view)
    source: Literal["grid", "sweep"] | None = None
    if sort_key == "last_seen":
        source = await _read_live_last_seen(kept, settings, elastic)
    ordered = _sorted(kept, sort_key, direction, by_rank=filters.q is not None)
    page = ordered[offset : offset + limit]
    return MachineListOut(
        rows=[_row_out(view, knobs.window_days()) for view in page],
        total=len(ordered),
        limit=limit,
        offset=offset,
        sort=sort_key,
        dir=direction,
        last_seen_source=source,
        window_since=_ts(knobs.window()[0]),
        window_until=_ts(knobs.window()[1]),
    )


@router.get("/hosts/summary", response_model=MachineSummaryOut)
async def machine_summary(
    request: Request,
    activity: str | None = Query(None, max_length=8),
    since: StoreTime | None = None,
    until: StoreTime | None = None,
    settings: Settings = Depends(get_settings_dep),
) -> MachineSummaryOut:
    """The cards above the Hosts list, and the counts in its header menus.

    Each count is the ``total`` of the list with one filter and the same
    ``activity``: ``with_agent`` is ``agent=yes``, ``new_7d`` is ``seen=new``,
    a role count is ``role=<slug>``, a guessed role count is
    ``role=guess:<slug>``, ``unknown`` is ``role=unknown``, ``named``
    is ``named=yes``, ``never_built`` is ``health=broken``, ``needs_attention``
    is ``health=attention`` and ``conflicts`` is ``conflict=yes``. Needs
    attention does not count conflicts, so no machine is counted twice on the
    cards. ``activity`` defaults to ``all``: the cards count every machine. The
    header menus send the activity of the list, so a menu count is the number
    of rows the filter shows. ``build_failed`` is the part of ``never_built``
    whose last build failed, so the card can name the two parts.

    ``since`` and ``until`` bound "new" (``new_in_window``, first seen in the
    window) and the work counts of the quiet filter, as on the list. With no
    bound the window is the 7 days to now. ``new_7d`` counts the machines
    first seen in the 7 days to now under any window, so the card that
    states "New in 7 days" counts 7 days.
    """
    scope = _check("activity", activity, _ACTIVITY) or "all"
    knobs = _windowed(_knobs(settings), since, until)
    week = _naive(knobs.now) - timedelta(days=_NEW_DAYS)
    async with request.app.state.db_sessionmaker() as db:
        views = await _estate(db, knobs)
        if scope == "active":
            # The quiet filter keeps a machine with work, so the menus read
            # the same work counts as the list.
            await _attach_findings(db, views, knobs.now, knobs.window())
            await _attach_attention(request, db, views, knobs.now, knobs.window())
        views = [v for v in views if _keep(v, _Filters(activity=scope))]
        last_run = await last_finished_sweep(db)
    last_sweep = last_run.finished_at if last_run is not None else None
    roles: dict[str, int] = {}
    for view in views:
        if view.role.state in ("declared", "inferred") and view.role.value:
            slug = view.role.value.lower()
            roles[slug] = roles.get(slug, 0) + 1
    for bucket in _ROLE_BUCKETS:
        roles[bucket] = sum(1 for view in views if view.role.state == bucket)
    guesses: dict[str, int] = {}
    for view in views:
        if view.role.state in _GUESS_STATES and view.role.guess:
            slug = view.role.guess.lower()
            guesses[slug] = guesses.get(slug, 0) + 1
    named = sum(1 for view in views if view.name is not None)
    with_agent = sum(1 for view in views if view.row.agent_id is not None)
    stale_hours = (
        round((_naive(knobs.now) - last_sweep).total_seconds() / 3600.0, 1)
        if last_sweep is not None
        else None
    )
    return MachineSummaryOut(
        machines=len(views),
        addresses=sum(len(view.members) for view in views),
        with_agent=with_agent,
        without_agent=len(views) - with_agent,
        new_7d=sum(1 for view in views if _first_seen_since(view, week)),
        new_in_window=sum(1 for view in views if view.new),
        window_since=_ts(knobs.window()[0]),
        window_until=_ts(knobs.window()[1]),
        named=named,
        unnamed=len(views) - named,
        roles=roles,
        role_guesses=guesses,
        needs_attention=sum(1 for view in views if view.needs_attention),
        out_of_date=sum(1 for view in views if view.build_stale and not view.broken),
        conflicts=sum(1 for view in views if view.conflict),
        never_built=sum(1 for view in views if view.broken),
        build_failed=sum(1 for view in views if view.broken and view.build_error is not None),
        last_sweep_at=_ts(last_sweep),
        stale_hours=stale_hours,
        lookback_days=max(1, int(getattr(settings, "dossier_lookback_days", 14))),
    )


@router.get("/hosts/last-events", response_model=MachineLastEventsOut)
async def machine_last_events(
    ip: list[str] = Query(default_factory=list),
    settings: Settings = Depends(get_settings_dep),
    elastic: ElasticClient = Depends(get_elastic),
) -> MachineLastEventsOut:
    """The newest grid event of each address, for the Last seen column.

    One search for a page of the list, never one per row. The list itself
    reads the store and keeps working while the grid is down. This route
    answers 503 then, and the column keeps the time the last sweep saw.
    """
    wanted: list[str] = []
    for value in ip:
        text = value.strip()
        try:
            ipaddress.ip_address(text)
        except ValueError:
            raise api_error(
                422, "invalid_ip", f"The value '{text[:64]}' is not an IP address."
            ) from None
        wanted.append(text)
    if len(wanted) > _LAST_EVENTS_MAX:
        raise api_error(
            422,
            "too_many_addresses",
            f"Send at most {_LAST_EVENTS_MAX} addresses in one request.",
        )
    try:
        async with asyncio.timeout(settings.webui_grid_timeout_s):
            events = await activity_query.fetch_newest_events(elastic, settings, wanted)
    except (TimeoutError, TransportError) as exc:
        raise HTTPException(status_code=503, detail=_grid_unavailable(exc)) from exc
    except ApiError as exc:
        raise _es_api_error_http(exc) from exc
    return MachineLastEventsOut(events=events, window="24h")


_NO_HOST_HINT = "No machine holds this value. Run a sweep, or search the Hosts list."


@router.get("/hosts/resolve", response_model=MachineResolveOut)
async def resolve_machine(
    request: Request,
    value: str = Query("", max_length=253),
    empty: bool = Query(False),
) -> MachineResolveOut:
    """An address, a name, a MAC or an agent id to a machine key. 404 when none.

    A name two machines share resolves to neither. The console sends an address
    in a ``/hosts/<address>`` link here and opens the machine it names.

    ``empty=true`` answers a value that names no machine with 200 and three
    nulls. The entity page of an external address asks with it, so the page
    makes no request that it expects to fail (dogfood 2026-11-17, N17).
    """
    if not value.strip():
        raise api_error(422, "value_required", "Send the address, name, MAC or agent id.")
    async with request.app.state.db_sessionmaker() as db:
        held = await host_machines.resolve_membership(db, value)
    if held is None or not held.primary_ip:
        if empty:
            return MachineResolveOut()
        raise api_error(404, "no_host", _NO_HOST_HINT)
    matched: _AsMatched = (
        _KEY_MATCH.get(held.key.split(":", 1)[0], "agent")
        if held.matched == "key"
        else held.matched
    )
    return MachineResolveOut(key=held.key, primary_ip=held.primary_ip, matched=matched)


# Addresses one names read takes. A list page shows at most a few hundred.
_NAMES_MAX = 200


@router.get("/hosts/names", response_model=HostNamesOut)
async def host_names(
    request: Request,
    ip: list[str] = Query(default_factory=list),
    settings: Settings = Depends(get_settings_dep),
) -> HostNamesOut:
    """The machine name and role of each address, in one read for a list page.

    The Alerts and Investigations lists showed "10.x.x.x → 10.y.y.y" while the
    Hosts list knew the name and the role of both ends (prod review
    2026-11-12, ui-core 9). The name and the role are the ones the Hosts list
    shows. A container address and an address no machine holds are left out.
    A machine with no name and no role is left out, so the console prints the
    address alone. More than ``_NAMES_MAX`` addresses is a 422.
    """
    wanted = {value.strip() for value in ip if value and value.strip()}
    if len(wanted) > _NAMES_MAX:
        raise api_error(
            422, "too_many_addresses", f"Send at most {_NAMES_MAX} addresses in one read."
        )
    return HostNamesOut(hosts=await names_of_addresses(request, settings, wanted))


async def names_of_addresses(
    request: Request, settings: Settings, wanted: Collection[str]
) -> dict[str, HostNameOut]:
    """The machine of each address that a machine with a name or a role holds."""
    if not wanted:
        return {}
    knobs = _knobs(settings)
    async with request.app.state.db_sessionmaker() as db:
        machine_ids = {
            int(machine_id)
            for machine_id in (
                await db.scalars(
                    select(HostDossier.machine_id).where(
                        HostDossier.ip.in_(wanted),
                        HostDossier.machine_id.is_not(None),
                        or_(
                            HostDossier.address_kind.is_(None),
                            HostDossier.address_kind != "container",
                        ),
                    )
                )
            ).all()
            if machine_id is not None
        }
        views = await _estate(db, knobs, only=machine_ids)
    out: dict[str, HostNameOut] = {}
    for view in views:
        role = view.role
        firm = role.state in ("declared", "inferred") and bool(role.value)
        slug = role.value if firm else role.guess
        if view.name is None and not slug:
            continue
        entry = HostNameOut(
            key=view.row.machine_key,
            name=view.name,
            role=slug or None,
            roleGuess=bool(slug) and not firm,
        )
        for member in view.members:
            if member.ip in wanted:
                out[member.ip] = entry
    return out


@router.get("/hosts/{key}", response_model=MachineDetailOut)
async def get_machine(
    request: Request, key: str, settings: Settings = Depends(get_settings_dep)
) -> MachineDetailOut:
    """One machine: every address with its type, the containers, the MACs and the merges.

    ``dossier`` is the per-address dossier of the primary address. A key that an
    earlier sweep merged into this machine answers with this machine.
    ``campaigns`` holds the active campaigns where the machine is a party.
    """
    knobs = _knobs(settings)
    async with request.app.state.db_sessionmaker() as db:
        views = await _estate(db, knobs)
    view = next((v for v in views if v.row.machine_key == key), None)
    if view is None:
        view = next((v for v in views if key in (v.row.merged_from_json or [])), None)
    if view is None:
        raise api_error(404, "no_host", _NO_HOST_HINT)
    async with request.app.state.db_sessionmaker() as db:
        campaigns = await campaign_svc.campaigns_of_machine(
            db, [view.row.machine_key, *(str(k) for k in view.row.merged_from_json or [])]
        )
    base = _row_out(view).model_dump(exclude={"addresses"})
    primary = view.primary_ip
    dossier = await _current_dossier(request, primary, settings) if primary else None
    return MachineDetailOut(
        **base,
        addresses=[
            MachineAddressOut(
                ip=a.ip,
                kind=a.kind,
                primary=a.ip == primary,
                first_seen=_ts(a.first_seen),
                last_seen=_ts(a.last_seen),
                events=a.events,
            )
            for a in view.members
        ],
        containers=[
            MachineContainerOut(
                ip=c.ip, first_seen=_ts(c.first_seen), last_seen=_ts(c.last_seen), events=c.events
            )
            for c in view.containers
        ],
        macs=[m for m in (normalize_mac(str(m)) for m in view.row.macs_json or []) if m],
        merged_from=[str(k) for k in view.row.merged_from_json or []],
        dossier=dossier,
        campaigns=[host_campaign_out(c) for c in campaigns],
    )


__all__ = [
    "MachineDetailOut",
    "MachineListOut",
    "MachineResolveOut",
    "MachineRowOut",
    "MachineSummaryOut",
    "get_machine",
    "list_machines",
    "machine_summary",
    "resolve_machine",
]
