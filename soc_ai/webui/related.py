"""The related objects of one activity: a read model (lab round 2026-11-22, W1).

One DNS event from one workstation gave production an alert investigation
with a true positive that waited in the queue, a second alert investigation of
the same rule and the same second to a second resolver with a false positive,
two leads, two lead hunts and a finding of a scheduled hunt that needed more
info. No page linked them, and the analyst decided on the true positive with
no sight of the other verdicts (study 2026-11-22, B1 and D10).

This module names the other objects of an investigation, a lead or a hunt.
Each relation is exact and named. It rests on a stored link or on a stated
key, never on a likeness:

``same_alert``
    An earlier or a later investigation of the same alert or of the same hunt
    finding: :func:`~soc_ai.store.investigations.alert_group_id` and
    :func:`~soc_ai.store.investigations.finding_group_id`.
``same_detection``
    An alert investigation of the same rule from the same source machine,
    with an event time within :data:`DETECTION_SPAN`. The machine is the
    machine of the Hosts data when soc-ai holds one by a party join, else the
    address. This key joins the two resolvers of the example.
``lead_of``
    A lead that holds an observation of this investigation: the alert
    observation (``spec_id="alert"``, the alert id as the fingerprint) or the
    observation of a promoted hunt finding (``spec_id="hunt"``, the
    fingerprint of the hunt and the ordinal).
``hunt_of_lead``
    A hunt of such a lead (``Hunt.lead_id``, ``Lead.hunt_id``).
``finding_of_hunt``
    The investigation of a threat finding of such a hunt
    (``Hunt.finding_investigations``, ``Investigation.hunt_id`` and
    ``finding_ordinal``).
``investigation_of_lead``
    The investigation that a lead promotion started (``Lead.investigation_id``,
    the ``lead_id`` of its hunt subject).
``cites_alert``
    A hunt finding whose citations hold the alert document of this
    investigation. A hunt finding stores its citations as ES ``_id`` strings.
    Production held 29 citations of an alert document in 30 days.

The reverse of a stored link has its own code: ``hunt_of_finding``,
``lead_of_hunt``, ``lead_of_investigation``, ``observation_of_lead`` and
``cited_alert``.

The limits. A lead collects every observation of one machine, so a closure
through a lead joins unrelated alerts. The read follows the chain
investigation, lead, hunt, finding investigation and stops there, and two
observations of one lead never relate to each other. The findings of a hunt
with no lead are separate activities, so they do not relate to each other. A
synthetic evaluation investigation, a synthetic hunt and a backtest replay
never relate. One object names at most :data:`MAX_RELATED` objects, and
``more`` counts the rest.

Each investigation that a walk reaches reads as the primary run of its group
(:func:`~soc_ai.store.investigations.superseded_sql`). A replaced run is
listed only as ``same_alert``, and the summary reads current verdicts only:
an older run that a Re-run replaced is no disagreement on the activity.

The module reads. It writes no row and changes no verdict, no acknowledge,
no inheritance, no campaign and no queue membership. No writer imports it.
``tests/test_related_activity.py`` holds both statements.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import EntityObservation, HostDossier, Hunt, Investigation, Lead

_LOGGER = logging.getLogger(__name__)

# The most related objects that one object names. The rest are counted.
MAX_RELATED = 25
# The widest gap between two alerts of one detection.
DETECTION_SPAN = timedelta(hours=1)
# The most values that one statement binds. SQLite limits the variables.
_CHUNK = 200
# The subjects of one same-detection read: three values for each.
_WINDOW_CHUNK = 100
# A hunt can cite a document only after the document exists. The hunts read
# for citations start this long before the oldest event of the subjects.
_CITE_SLACK = timedelta(days=1)

SAME_ALERT = "same_alert"
SAME_DETECTION = "same_detection"
LEAD_OF = "lead_of"
HUNT_OF_LEAD = "hunt_of_lead"
FINDING_OF_HUNT = "finding_of_hunt"
INVESTIGATION_OF_LEAD = "investigation_of_lead"
CITES_ALERT = "cites_alert"
HUNT_OF_FINDING = "hunt_of_finding"
LEAD_OF_HUNT = "lead_of_hunt"
LEAD_OF_INVESTIGATION = "lead_of_investigation"
OBSERVATION_OF_LEAD = "observation_of_lead"
CITED_ALERT = "cited_alert"

# The first code wins when two links name one object, in the order of the chain.
_PRIORITY: tuple[str, ...] = (
    SAME_ALERT,
    SAME_DETECTION,
    LEAD_OF,
    LEAD_OF_HUNT,
    LEAD_OF_INVESTIGATION,
    HUNT_OF_FINDING,
    HUNT_OF_LEAD,
    FINDING_OF_HUNT,
    INVESTIGATION_OF_LEAD,
    OBSERVATION_OF_LEAD,
    CITES_ALERT,
    CITED_ALERT,
)

# The spec ids of the two observations that an investigation writes
# (soc_ai.hunting.sources.ALERT_SPEC_ID and HUNT_SPEC_ID). The test of this
# module pins them equal.
ALERT_SPEC_ID = "alert"
HUNT_SPEC_ID = "hunt"
# The joins of the Hosts data that name a machine
# (soc_ai.campaigns.facts.PARTY_JOINS). The test pins them equal.
PARTY_JOINS = frozenset({"agent", "dhcp", "network"})
# The words of a lead that is not closed and that holds no finished hunt, as
# the lead list prints them (frontend/src/components/LeadsStrip.tsx,
# LEAD_STATUS_LABEL). A lead whose hunt ended reads the words of its pill
# (routes_hunts.lead_pill_labels): it read "Hunting" over a hunt that gave no
# answer (dogfood 2026-12-27, P-09).
_LEAD_OPEN_WORDS: dict[str, str] = {
    "open": "New",
    "hunting": "Hunting",
    "fleet_condition": "Fleet condition",
}

TYPE_INVESTIGATION = "investigation"
TYPE_LEAD = "lead"
TYPE_HUNT = "hunt"

SessionMaker = Callable[[], Any]


# ── The API shape ─────────────────────────────────────────────────────────


class RelatedObjectOut(BaseModel):
    """One related object.

    ``type`` is ``investigation``, ``lead`` or ``hunt``. ``href`` is the page
    of the object in the console. ``verdict`` and ``confidence`` belong to an
    investigation, and ``outcome`` is the outcome label of a lead or a hunt.
    ``eventAt`` is the time of the event of an investigation and the newest
    document time of a lead, as ISO-8601 UTC. A hunt has none. ``relation``
    is the code of the link and ``sentence`` states it. ``superseded`` is
    true for an investigation that a newer investigation of the same alert or
    finding replaces.
    """

    type: str
    id: str
    href: str
    title: str
    verdict: str | None = None
    confidence: float | None = None
    outcome: str | None = None
    eventAt: str | None = None
    relation: str
    sentence: str
    superseded: bool = False


class RelatedOut(BaseModel):
    """The related objects of one object, the worst verdict first, at most 25.

    ``more`` counts the objects past the cap. ``verdicts`` holds the distinct
    current verdicts of the investigations of the set, the object itself
    included, worst first by the verdict rank of the Alerts page.
    ``worstVerdict`` is the first of them, and ``verdictsDiffer`` is true when
    the set holds more than one.
    """

    items: list[RelatedObjectOut] = []
    more: int = 0
    verdicts: list[str] = []
    worstVerdict: str | None = None
    verdictsDiffer: bool = False


@dataclass(frozen=True)
class QueueFacts:
    """The related facts of one investigation item or one lead item of Needs you.

    ``related_count`` counts every related object. ``differing`` counts the
    current related investigations whose verdict differs from the verdict of
    the item. ``group_id`` is equal for the items of one related set.

    A lead item holds ``group_id`` alone, and the counts are None. The walk
    from the investigation items holds each link to a lead, and no read of
    the lead in full (browser walk 2026-11-23, Q5).
    """

    related_count: int | None
    verdicts_differ: bool | None
    differing: int | None
    group_id: str


def lead_key(lead_id: int | str) -> str:
    """The key of a lead item among the investigation items of one queue read."""
    return f"lead:{lead_id}"


# ── Rows ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Run:
    """The columns of one investigation that the read model reads."""

    id: str
    alert_es_id: str | None
    kind: str | None
    rule_name: str | None
    verdict: str | None
    confidence: float | None
    src_ip: str | None
    dest_ip: str | None
    status: str
    started_by: str | None
    created_at: datetime | None
    event_at: datetime | None
    hunt_id: str | None
    finding_ordinal: int | None
    is_synth_eval: bool
    is_fallback: bool
    subject_json: dict[str, Any] | None
    superseded: bool


_RUN_COLUMNS = (
    Investigation.id,
    Investigation.alert_es_id,
    Investigation.kind,
    Investigation.rule_name,
    Investigation.verdict,
    Investigation.confidence,
    Investigation.src_ip,
    Investigation.dest_ip,
    Investigation.status,
    Investigation.started_by,
    Investigation.created_at,
    Investigation.event_at,
    Investigation.hunt_id,
    Investigation.finding_ordinal,
    Investigation.is_synth_eval,
    Investigation.is_fallback,
    Investigation.subject_json,
)


def _chunks[T](values: Sequence[T], size: int = _CHUNK) -> Iterator[list[T]]:
    for start in range(0, len(values), size):
        yield list(values[start : start + size])


async def _runs(db: AsyncSession, *where: Any, real: bool = True) -> list[_Run]:
    """The runs that match *where*. ``real`` leaves out synthetic runs and backtest replays."""
    if real:
        where = (Investigation.is_synth_eval.is_(False), inv_svc.not_backtest(), *where)
    rows = await db.execute(
        select(*_RUN_COLUMNS, inv_svc.superseded_sql().label("superseded")).where(*where)
    )
    return [
        _Run(
            id=str(row.id),
            alert_es_id=row.alert_es_id,
            kind=row.kind,
            rule_name=row.rule_name,
            verdict=row.verdict,
            confidence=row.confidence,
            src_ip=row.src_ip,
            dest_ip=row.dest_ip,
            status=str(row.status or ""),
            started_by=row.started_by,
            created_at=row.created_at,
            event_at=row.event_at,
            hunt_id=row.hunt_id,
            finding_ordinal=row.finding_ordinal,
            is_synth_eval=bool(row.is_synth_eval),
            is_fallback=bool(row.is_fallback),
            subject_json=row.subject_json if isinstance(row.subject_json, dict) else None,
            superseded=bool(row.superseded),
        )
        for row in rows.all()
    ]


async def _runs_by_id(
    db: AsyncSession, ids: Iterable[str], *, real: bool = True
) -> dict[str, _Run]:
    out: dict[str, _Run] = {}
    for part in _chunks(sorted({i for i in ids if i})):
        out.update({r.id: r for r in await _runs(db, Investigation.id.in_(part), real=real)})
    return out


async def _current(db: AsyncSession, *where: Any) -> list[_Run]:
    """The primary runs of their groups that match *where*."""
    return await _runs(db, ~inv_svc.superseded_sql(), *where)


def _group(run: _Run) -> tuple[str, str, int] | None:
    """The group of a run: its alert, or its hunt finding. None for a run alone."""
    alert = inv_svc.alert_group_id(run)
    if alert:
        return ("alert", str(alert), 0)
    finding = inv_svc.finding_group_id(run)
    if finding is not None:
        return ("finding", finding[0], finding[1])
    return None


def _is_alert_run(run: _Run) -> bool:
    """A run of an alert of Security Onion: it writes the alert observation."""
    return inv_svc.alert_group_id(run) is not None and not inv_svc.is_promoted(run)


def _finding_of(run: _Run) -> tuple[str, int] | None:
    """The hunt finding that a run judges: its finding group, or the older promoted shape.

    A promoted finding of an older release kept the anchor document as its
    alert and no hunt subject. It names the hunt and the ordinal all the same.
    """
    finding = inv_svc.finding_group_id(run)
    if finding is not None:
        return finding
    if run.hunt_id and run.finding_ordinal is not None and inv_svc.is_promoted(run):
        return str(run.hunt_id), int(run.finding_ordinal)
    return None


def _subject_lead(run: _Run) -> int | None:
    raw = (run.subject_json or {}).get("lead_id")
    try:
        return int(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None


async def _alert_runs(db: AsyncSession, alert_ids: Iterable[str]) -> dict[str, _Run]:
    """The primary alert run of each alert id."""
    out: dict[str, _Run] = {}
    for part in _chunks(sorted({a for a in alert_ids if a})):
        for run in await _current(db, Investigation.alert_es_id.in_(part)):
            if _is_alert_run(run):
                out[str(run.alert_es_id)] = run
    return out


async def _finding_runs(db: AsyncSession, hunt_ids: Iterable[str]) -> dict[tuple[str, int], _Run]:
    """The primary run of each hunt finding of the hunts."""
    out: dict[tuple[str, int], _Run] = {}
    for part in _chunks(sorted({h for h in hunt_ids if h})):
        for run in await _current(db, Investigation.hunt_id.in_(part), inv_svc.finding_group_sql()):
            if (finding := inv_svc.finding_group_id(run)) is not None:
                out[finding] = run
    return out


async def _primaries(db: AsyncSession, runs: Iterable[_Run]) -> dict[str, _Run]:
    """The primary run of the group of each run, keyed by the id of the run.

    A run that stands alone, and a primary run, map to itself.
    """
    out: dict[str, _Run] = {}
    pending: list[_Run] = []
    for run in runs:
        if _group(run) is None or not run.superseded:
            out[run.id] = run
        else:
            pending.append(run)
    if not pending:
        return out
    groups = [g for run in pending if (g := _group(run)) is not None]
    by_alert = await _alert_runs(db, [g[1] for g in groups if g[0] == "alert"])
    by_finding = await _finding_runs(db, [g[1] for g in groups if g[0] == "finding"])
    for run in pending:
        group = _group(run)
        primary: _Run | None = None
        if group is not None and group[0] == "alert":
            primary = by_alert.get(group[1])
        elif group is not None:
            primary = by_finding.get((group[1], group[2]))
        out[run.id] = primary or run
    return out


# ── Machines ──────────────────────────────────────────────────────────────


async def _observing_leads(
    db: AsyncSession, keys: Iterable[tuple[str, str]]
) -> dict[tuple[str, str], set[int]]:
    """The leads that hold an observation of each key, a spec id and a fingerprint."""
    wanted = set(keys)
    out: dict[tuple[str, str], set[int]] = {}
    for part in _chunks(sorted({fingerprint for _spec, fingerprint in wanted})):
        rows = await db.execute(
            select(
                EntityObservation.lead_id,
                EntityObservation.spec_id,
                EntityObservation.fingerprint,
            ).where(
                EntityObservation.spec_id.in_([ALERT_SPEC_ID, HUNT_SPEC_ID]),
                EntityObservation.fingerprint.in_(part),
                EntityObservation.lead_id.is_not(None),
            )
        )
        for lead_id, spec_id, fingerprint in rows.all():
            if (key := (str(spec_id), str(fingerprint))) in wanted:
                out.setdefault(key, set()).add(int(lead_id))
    return out


async def leads_of_alerts(db: AsyncSession, alert_ids: Iterable[str]) -> dict[str, list[int]]:
    """The open leads that hold an observation of each alert, newest lead first.

    The Alerts row names them (panel 1.6.2, M7). It is the read of the walk,
    with one filter that the walk does not have: a closed or an archived lead
    is left out, because a row states the present work. A shadow lead stays,
    because the analyst decides on it. soc-ai records no observation of a
    false positive, so such an alert has no lead here.
    """
    from soc_ai.hunting.leads import MERGEABLE_STATUSES  # noqa: PLC0415 - lazy

    holders = await _observing_leads(db, [(ALERT_SPEC_ID, a) for a in alert_ids if a])
    live: set[int] = set()
    for part in _chunks(sorted({i for ids in holders.values() for i in ids})):
        rows = await db.scalars(
            select(Lead.id).where(
                Lead.id.in_(part),
                Lead.status.in_(MERGEABLE_STATUSES),
                Lead.archived_at.is_(None),
            )
        )
        live.update(int(i) for i in rows.all())
    return {
        alert_id: sorted(found, reverse=True)
        for (_spec, alert_id), ids in holders.items()
        if (found := ids & live)
    }


async def _machine_keys(
    db: AsyncSession, addresses: Iterable[str]
) -> Callable[[str | None], str | None]:
    """The machine of each address: the machine key of the Hosts data, else the address.

    The address must join its machine by a party join, and an address on a
    container bridge names no machine. Two reads for all addresses: the
    machines, and the container addresses of the bridge rule.
    """
    from soc_ai.store import authorized_activity as authorized_svc  # noqa: PLC0415 - lazy

    refs: dict[str, Any] = {}
    for part in _chunks(sorted({a for a in addresses if a})):
        refs.update(await authorized_svc.machine_refs(db, part))
    prefixes: set[str] = set()
    if any(ref is not None for ref in refs.values()):
        containers = await db.scalars(
            select(HostDossier.ip).where(HostDossier.address_kind == "container")
        )
        prefixes = {ip.rsplit(".", 1)[0] + "." for ip in containers.all() if ip and ":" not in ip}

    def key(address: str | None) -> str | None:
        if not address:
            return None
        ref = refs.get(address)
        bridge = ":" not in address and address.rsplit(".", 1)[0] + "." in prefixes
        if ref is not None and ref.kind in PARTY_JOINS and not bridge:
            return str(ref.key)
        return f"ip:{address}"

    return key


# ── Hunts ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _HuntRow:
    id: str
    lead_id: int | None
    findings: list[dict[str, Any]]
    # The finding ordinal to the investigation that the row names for it.
    links: dict[int, str]

    def is_threat(self, ordinal: int) -> bool:
        from soc_ai.hunting.findings import finding_category  # noqa: PLC0415 - lazy

        if not 0 <= ordinal < len(self.findings):
            return False
        return finding_category(self.findings[ordinal]) == "threat"

    def citations(self, ordinal: int) -> list[str]:
        if not 0 <= ordinal < len(self.findings):
            return []
        raw = self.findings[ordinal].get("citations")
        return [str(c) for c in raw if c] if isinstance(raw, list) else []


async def _hunts(db: AsyncSession, *where: Any) -> dict[str, _HuntRow]:
    """The real hunts that match *where*: a synthetic hunt never relates."""
    from soc_ai.store import hunts as hunt_svc  # noqa: PLC0415 - lazy

    rows = await db.execute(
        select(Hunt.id, Hunt.lead_id, Hunt.report, Hunt.finding_investigations).where(
            Hunt.is_synth_eval.is_(False), *where
        )
    )
    out: dict[str, _HuntRow] = {}
    for row in rows.all():
        raw = row.report.get("findings") if isinstance(row.report, dict) else None
        findings = [f if isinstance(f, dict) else {} for f in raw] if isinstance(raw, list) else []
        links = hunt_svc.subject_links(hunt_svc.finding_links_from(row.finding_investigations), raw)
        out[str(row.id)] = _HuntRow(
            id=str(row.id),
            lead_id=int(row.lead_id) if row.lead_id is not None else None,
            findings=findings,
            links={k: v.investigation_id for k, v in links.items() if v.investigation_id},
        )
    return out


# ── Links ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Link:
    type: str
    id: str
    relation: str
    sentence: str


@dataclass
class _Found:
    """The links of one subject. One link for each object: the first of the chain."""

    links: dict[tuple[str, str], _Link] = field(default_factory=dict)

    def add(self, kind: str, object_id: str, relation: str, sentence: str) -> None:
        key = (kind, object_id)
        held = self.links.get(key)
        if held is None or _PRIORITY.index(relation) < _PRIORITY.index(held.relation):
            self.links[key] = _Link(kind, object_id, relation, sentence)


def _gap_words(seconds: float) -> str:
    if seconds < 60:
        n = int(seconds)
        return f"{n} second" if n == 1 else f"{n} seconds"
    n = round(seconds / 60)
    return f"{n} minute" if n == 1 else f"{n} minutes"


def _detection_sentence(subject: _Run, other: _Run, machine: str | None) -> str:
    """ "The same rule on the same machine, 0 seconds apart, to a second destination."

    ``machine`` is the key of the source. An ``ip:`` key is an address that
    soc-ai holds no machine for, and the sentence then names the address.
    """
    gap = 0.0
    if subject.event_at is not None and other.event_at is not None:
        gap = abs((other.event_at - subject.event_at).total_seconds())
    where = "on the same machine"
    if (machine or "").startswith("ip:"):
        where = "from the same address"
    elif (other.src_ip or "") != (subject.src_ip or ""):
        where = "on the same machine from a second address"
    to = ""
    if subject.dest_ip and other.dest_ip:
        same = subject.dest_ip == other.dest_ip
        to = ", to the same destination" if same else ", to a second destination"
    return f"The same rule {where}, {_gap_words(gap)} apart{to}."


def _what(run: _Run) -> str:
    return "alert" if _is_alert_run(run) else "hunt finding"


def _finding_label(ordinal: int) -> str:
    """The name of a finding on the hunt page: F1 for ordinal 0."""
    return f"F{ordinal + 1}"


def _finding_key(evidence: Any) -> tuple[str, int] | None:
    """The hunt and the ordinal that the evidence of a hunt observation names."""
    if not isinstance(evidence, Mapping):
        return None
    hunt_id, ordinal = evidence.get("hunt_id"), evidence.get("ordinal")
    try:
        return (str(hunt_id), int(ordinal)) if hunt_id and ordinal is not None else None
    except (TypeError, ValueError):
        return None


# ── The star of a lead ────────────────────────────────────────────────────


@dataclass
class _Star:
    """One lead and its stored links: its hunts, their findings, its investigations.

    Each member of the star relates to each other member, with one exception:
    two investigations of the observations of the lead do not relate.
    """

    lead_id: int
    hunts: list[str] = field(default_factory=list)
    # (hunt id, run id) of each finding investigation.
    findings: list[tuple[str, str]] = field(default_factory=list)
    promotions: list[str] = field(default_factory=list)
    # The run id of each observation, to "alert" or "hunt finding".
    observations: dict[str, str] = field(default_factory=dict)


class _Reader:
    """The rows of one batch read. Each step reads all the subjects at once."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.leads: dict[int, Lead] = {}
        self.hunts: dict[str, _HuntRow] = {}
        self.stars: dict[int, _Star] = {}
        self.runs: dict[str, _Run] = {}

    async def load_leads(self, ids: Iterable[int]) -> None:
        wanted = sorted({i for i in ids if i not in self.leads})
        for part in _chunks(wanted):
            for lead in (await self.db.scalars(select(Lead).where(Lead.id.in_(part)))).all():
                self.leads[int(lead.id)] = lead

    async def load_hunts(self, ids: Iterable[str]) -> None:
        wanted = sorted({i for i in ids if i and i not in self.hunts})
        for part in _chunks(wanted):
            self.hunts.update(await _hunts(self.db, Hunt.id.in_(part)))

    def keep(self, runs: Mapping[str, _Run]) -> dict[str, str]:
        """Hold the primary runs, and give the primary id of each run id."""
        self.runs.update({r.id: r for r in runs.values()})
        return {run_id: run.id for run_id, run in runs.items()}

    async def build_stars(self, lead_ids: Iterable[int], *, observations: bool) -> None:
        """The star of each lead.

        ``observations`` reads the investigations of the observations of each
        lead too. A star that serves a subject that holds an observation of
        the lead needs none: two observations of one lead do not relate.
        """
        await self.load_leads(lead_ids)
        wanted = sorted({i for i in lead_ids if i in self.leads and i not in self.stars})
        if not wanted:
            return
        stars = {i: _Star(i) for i in wanted}
        self.stars.update(stars)
        await self._star_hunts(stars)
        await self._star_findings(stars)
        await self._star_promotions(stars)
        if observations:
            await self._star_observations(stars)

    async def _star_hunts(self, stars: Mapping[int, _Star]) -> None:
        """The hunts of each lead: the hunt names the lead, or the lead names the hunt."""
        named = {str(self.leads[i].hunt_id): i for i in stars if self.leads[i].hunt_id}
        for part in _chunks(sorted(stars)):
            self.hunts.update(await _hunts(self.db, Hunt.lead_id.in_(part)))
        await self.load_hunts(named)
        for hunt in self.hunts.values():
            for lead_id in (hunt.lead_id, named.get(hunt.id)):
                star = stars.get(lead_id) if lead_id is not None else None
                if star is not None and hunt.id not in star.hunts:
                    star.hunts.append(hunt.id)

    async def _star_findings(self, stars: Mapping[int, _Star]) -> None:
        """The investigation of each threat finding of the hunts of each lead.

        The hunt row names the investigation, or the investigation names the
        hunt and the ordinal of a threat finding.
        """
        hunt_ids = sorted({h for star in stars.values() for h in star.hunts})
        pairs: list[tuple[str, int, str]] = [
            (h, ordinal, run_id)
            for h in hunt_ids
            for ordinal, run_id in self.hunts[h].links.items()
        ]
        named = await _runs_by_id(self.db, [run_id for _, _, run_id in pairs])
        promoted: list[_Run] = []
        for part in _chunks(hunt_ids):
            promoted += await _runs(
                self.db, Investigation.hunt_id.in_(part), Investigation.finding_ordinal.is_not(None)
            )
        for run in promoted:
            hunt = self.hunts.get(str(run.hunt_id))
            ordinal = run.finding_ordinal
            if hunt is not None and ordinal is not None and hunt.is_threat(ordinal):
                pairs.append((hunt.id, ordinal, run.id))
        primary = self.keep(await _primaries(self.db, [*named.values(), *promoted]))
        for star in stars.values():
            held = set(star.hunts)
            for hunt_id, _ordinal, run_id in sorted(pairs):
                found = primary.get(run_id)
                if hunt_id in held and found is not None and (hunt_id, found) not in star.findings:
                    star.findings.append((hunt_id, found))

    async def _star_promotions(self, stars: Mapping[int, _Star]) -> None:
        """The investigation of each lead: the lead names it, or it names the lead."""
        runs: list[_Run] = []
        for part in _chunks(sorted(stars)):
            named = [
                str(self.leads[i].investigation_id) for i in part if self.leads[i].investigation_id
            ]
            runs += await _runs(
                self.db,
                or_(
                    Investigation.id.in_(named),
                    and_(
                        Investigation.kind == "lead",
                        Investigation.subject_json["lead_id"].as_integer().in_(part),
                    ),
                ),
            )
        primary = self.keep(await _primaries(self.db, runs))
        for lead_id, star in stars.items():
            lead = self.leads[lead_id]
            for run in runs:
                if run.id == lead.investigation_id or _subject_lead(run) == lead_id:
                    star.promotions.append(primary[run.id])

    async def _star_observations(self, stars: Mapping[int, _Star]) -> None:
        """The investigation of each alert observation and each hunt observation of each lead."""
        observed: list[tuple[int, str, Any]] = []
        for part in _chunks(sorted(stars)):
            rows = await self.db.execute(
                select(
                    EntityObservation.lead_id,
                    EntityObservation.spec_id,
                    EntityObservation.fingerprint,
                    EntityObservation.evidence_json,
                ).where(
                    EntityObservation.lead_id.in_(part),
                    EntityObservation.spec_id.in_([ALERT_SPEC_ID, HUNT_SPEC_ID]),
                )
            )
            for lead_id, spec_id, fingerprint, evidence in rows.all():
                value = fingerprint if spec_id == ALERT_SPEC_ID else _finding_key(evidence)
                observed.append((int(lead_id), str(spec_id), value))
        by_alert = await _alert_runs(
            db=self.db, alert_ids=[str(v) for _, s, v in observed if s == ALERT_SPEC_ID]
        )
        keys = [v for _, s, v in observed if s == HUNT_SPEC_ID and v is not None]
        by_finding = await _finding_runs(self.db, [h for h, _ in keys])
        self.keep(by_alert)
        self.keep({run.id: run for run in by_finding.values()})
        for lead_id, spec_id, value in observed:
            if spec_id == ALERT_SPEC_ID:
                found, what = by_alert.get(str(value)), "alert"
            else:
                found, what = (by_finding.get(value) if value is not None else None), "hunt finding"
            if found is not None:
                stars[lead_id].observations[found.id] = what


def _add_star(
    found: _Found,
    star: _Star,
    *,
    own_runs: set[str],
    own_hunts: set[str],
    observer: bool,
    subject_hunt: str | None = None,
) -> None:
    """The links of one subject through the star of one lead.

    ``own_runs`` are the subject and the runs of its group. ``own_hunts`` are
    the hunts that the subject is a finding of. ``subject_hunt`` is the
    subject when the subject is a hunt. ``observer`` is true when the subject
    holds an observation of the lead and no other place in the star: the
    other observations of the lead then stay out.
    """
    lead = star.lead_id
    another = bool(own_hunts & set(star.hunts)) or subject_hunt is not None
    for hunt_id in star.hunts:
        if hunt_id == subject_hunt:
            continue
        if hunt_id in own_hunts:
            found.add(TYPE_HUNT, hunt_id, HUNT_OF_FINDING, "The hunt of this finding.")
        else:
            word = "Another hunt" if another else "A hunt"
            found.add(TYPE_HUNT, hunt_id, HUNT_OF_LEAD, f"{word} of lead {lead}.")
    for hunt_id, run_id in star.findings:
        if run_id in own_runs:
            continue
        if hunt_id == subject_hunt:
            sentence = "A finding of this hunt."
        elif hunt_id in own_hunts:
            sentence = "Another finding of the same hunt."
        else:
            sentence = f"A finding of a hunt of lead {lead}."
        found.add(TYPE_INVESTIGATION, run_id, FINDING_OF_HUNT, sentence)
    for run_id in star.promotions:
        if run_id not in own_runs:
            sentence = f"The investigation of lead {lead}."
            found.add(TYPE_INVESTIGATION, run_id, INVESTIGATION_OF_LEAD, sentence)
    if observer:
        return
    for run_id, what in star.observations.items():
        if run_id not in own_runs:
            sentence = f"Lead {lead} holds an observation of the {what}."
            found.add(TYPE_INVESTIGATION, run_id, OBSERVATION_OF_LEAD, sentence)


# ── The walk from investigations ──────────────────────────────────────────


def _since(runs: Sequence[_Run]) -> datetime:
    """The start of the hunts that can cite a document of *runs*."""
    times = [t for s in runs if (t := s.event_at or s.created_at) is not None]
    if not times:
        return datetime.min
    oldest = min(times)
    return oldest - _CITE_SLACK if oldest - datetime.min > _CITE_SLACK else datetime.min


class _Walk:
    """The links of many investigation subjects. A fixed number of reads for the batch."""

    def __init__(self, db: AsyncSession, subjects: Sequence[_Run]) -> None:
        self.db = db
        self.reader = _Reader(db)
        self.live = [s for s in subjects if not s.is_synth_eval and not inv_svc.is_backtest(s)]
        self.found: dict[str, _Found] = {s.id: _Found() for s in subjects}
        self.own_runs: dict[str, set[str]] = {s.id: {s.id} for s in self.live}
        self.observer_of: dict[str, set[int]] = {s.id: set() for s in self.live}
        self.member_of: dict[str, set[int]] = {s.id: set() for s in self.live}
        self.member_hunts: dict[str, set[tuple[str, int]]] = {s.id: set() for s in self.live}
        # A document id to the (hunt, ordinal) of each finding that cites it.
        self.cites: dict[str, list[tuple[str, int]]] = {}

    def link(self, subject: _Run, run: _Run, relation: str, sentence: str) -> None:
        self.reader.runs[run.id] = run
        self.found[subject.id].add(TYPE_INVESTIGATION, run.id, relation, sentence)

    async def run(self) -> None:
        if not self.live:
            return
        await self.same_alert()
        await self.same_detection()
        await self.observations()
        await self.hunts_and_leads()
        await self.stars()
        await self.citations()

    async def same_alert(self) -> None:
        """The other runs of the alert or of the hunt finding of each subject."""
        mates: dict[tuple[str, str, int], dict[str, _Run]] = {}
        groups = [g for s in self.live if (g := _group(s)) is not None]
        for part in _chunks(sorted({g[1] for g in groups if g[0] == "alert"})):
            for run in await _runs(self.db, Investigation.alert_es_id.in_(part)):
                if (g := _group(run)) is not None:
                    mates.setdefault(g, {})[run.id] = run
        for part in _chunks(sorted({g[1] for g in groups if g[0] == "finding"})):
            for run in await _runs(
                self.db, Investigation.hunt_id.in_(part), inv_svc.finding_group_sql()
            ):
                if (g := _group(run)) is not None:
                    mates.setdefault(g, {})[run.id] = run
        for s in self.live:
            group = _group(s)
            if group is None:
                continue
            what = "alert" if group[0] == "alert" else "hunt finding"
            for run in mates.get(group, {}).values():
                self.own_runs[s.id].add(run.id)
                if run.id == s.id:
                    continue
                later = (run.created_at or datetime.min, run.id) > (
                    s.created_at or datetime.min,
                    s.id,
                )
                word = "A later" if later else "An earlier"
                self.link(s, run, SAME_ALERT, f"{word} investigation of the same {what}.")

    async def same_detection(self) -> None:
        """The alert runs of the same rule from the same machine within the span."""
        subjects = [
            s for s in self.live if _is_alert_run(s) and s.rule_name and s.src_ip and s.event_at
        ]
        candidates: list[_Run] = []
        for part in _chunks(subjects, _WINDOW_CHUNK):
            windows = [
                and_(
                    Investigation.rule_name == s.rule_name,
                    Investigation.event_at >= at - DETECTION_SPAN,
                    Investigation.event_at <= at + DETECTION_SPAN,
                )
                for s in part
                if (at := s.event_at) is not None
            ]
            candidates += await _current(
                self.db,
                or_(*windows),
                func.coalesce(Investigation.src_ip, "") != "",
                func.coalesce(Investigation.alert_es_id, "") != "",
                inv_svc.not_hunt_subject(),
                func.coalesce(Investigation.kind, "").not_in(inv_svc.PROMOTED_KINDS),
            )
        if not candidates:
            return
        machine = await _machine_keys(self.db, [r.src_ip or "" for r in [*subjects, *candidates]])
        for s in subjects:
            mine = machine(s.src_ip)
            for run in candidates:
                if run.id in self.own_runs[s.id] or run.rule_name != s.rule_name:
                    continue
                if not _is_alert_run(run) or run.event_at is None or s.event_at is None:
                    continue
                if abs(run.event_at - s.event_at) > DETECTION_SPAN or machine(run.src_ip) != mine:
                    continue
                self.link(s, run, SAME_DETECTION, _detection_sentence(s, run, mine))

    async def observations(self) -> None:
        """The leads that hold an observation of each subject."""
        from soc_ai.hunting.leads import content_fingerprint  # noqa: PLC0415 - lazy

        wanted: dict[tuple[str, str], list[str]] = {}
        for s in self.live:
            if _is_alert_run(s):
                wanted.setdefault((ALERT_SPEC_ID, str(s.alert_es_id)), []).append(s.id)
            elif (finding := _finding_of(s)) is not None:
                key = (HUNT_SPEC_ID, content_fingerprint(finding[0], finding[1]))
                wanted.setdefault(key, []).append(s.id)
        for key, lead_ids in (await _observing_leads(self.db, wanted)).items():
            for subject_id in wanted[key]:
                self.observer_of[subject_id] |= lead_ids

    async def hunts_and_leads(self) -> None:
        """The hunts and the leads that each subject is a part of.

        Its own hunt, a hunt whose row names it, the lead of its hunt, the lead
        that its subject names and the lead that names it. One read of the
        hunts since the oldest event also indexes the citations.
        """
        scanned = await _hunts(
            self.db, Hunt.created_at >= _since(self.live), Hunt.report.is_not(None)
        )
        self.reader.hunts.update(scanned)
        names: dict[str, list[tuple[str, int]]] = {}
        for hunt in scanned.values():
            for ordinal in range(len(hunt.findings)):
                for citation in hunt.citations(ordinal):
                    self.cites.setdefault(citation, []).append((hunt.id, ordinal))
            for ordinal, run_id in hunt.links.items():
                names.setdefault(run_id, []).append((hunt.id, ordinal))
        for s in self.live:
            if (finding := _finding_of(s)) is not None:
                self.member_hunts[s.id].add(finding)
            self.member_hunts[s.id].update(names.get(s.id, []))
            if (lead_id := _subject_lead(s)) is not None:
                self.member_of[s.id].add(lead_id)
        hunt_ids = sorted({h for pairs in self.member_hunts.values() for h, _ in pairs})
        await self.reader.load_hunts(hunt_ids)
        hunt_lead = {h: lead for h in hunt_ids if (lead := self._lead_of_hunt(h)) is not None}
        for part in _chunks(hunt_ids):
            rows = await self.db.execute(
                select(Lead.id, Lead.hunt_id).where(Lead.hunt_id.in_(part))
            )
            hunt_lead.update({str(hunt_id): int(lead_id) for lead_id, hunt_id in rows.all()})
        for part in _chunks([s.id for s in self.live]):
            rows = await self.db.execute(
                select(Lead.id, Lead.investigation_id).where(Lead.investigation_id.in_(part))
            )
            for lead_id, run_id in rows.all():
                self.member_of[str(run_id)].add(int(lead_id))
        for s in self.live:
            for hunt_id, _ordinal in self.member_hunts[s.id]:
                if hunt_id in hunt_lead:
                    self.member_of[s.id].add(hunt_lead[hunt_id])

    def _lead_of_hunt(self, hunt_id: str) -> int | None:
        hunt = self.reader.hunts.get(hunt_id)
        return hunt.lead_id if hunt is not None else None

    async def stars(self) -> None:
        """The links of each subject through the star of each of its leads."""
        members = {i for ids in self.member_of.values() for i in ids}
        observers = {i for ids in self.observer_of.values() for i in ids} - members
        await self.reader.build_stars(members, observations=True)
        await self.reader.build_stars(observers, observations=False)
        for s in self.live:
            found = self.found[s.id]
            own_hunts = {h for h, _ in self.member_hunts[s.id] if h in self.reader.hunts}
            for lead_id in sorted(self.observer_of[s.id] | self.member_of[s.id]):
                star = self.reader.stars.get(lead_id)
                if star is None:
                    continue
                member = lead_id in self.member_of[s.id]
                if member and own_hunts & set(star.hunts):
                    sentence = "The hunt of this finding is a hunt of the lead."
                    found.add(TYPE_LEAD, str(lead_id), LEAD_OF_HUNT, sentence)
                elif member:
                    sentence = "This investigation judges the lead."
                    found.add(TYPE_LEAD, str(lead_id), LEAD_OF_INVESTIGATION, sentence)
                else:
                    sentence = f"The lead holds an observation of this {_what(s)}."
                    found.add(TYPE_LEAD, str(lead_id), LEAD_OF, sentence)
                _add_star(
                    found,
                    star,
                    own_runs=self.own_runs[s.id],
                    own_hunts=own_hunts,
                    observer=not member,
                )
            for hunt_id in own_hunts:
                found.add(TYPE_HUNT, hunt_id, HUNT_OF_FINDING, "The hunt of this finding.")

    async def citations(self) -> None:
        """A finding that cites the alert of a subject, and the alert that a finding cites."""
        cited: dict[str, list[str]] = {
            s.id: [
                c
                for hunt_id, ordinal in self.member_hunts[s.id]
                if (hunt := self.reader.hunts.get(hunt_id)) is not None
                for c in hunt.citations(ordinal)
            ]
            for s in self.live
        }
        by_alert = await _alert_runs(self.db, [c for cs in cited.values() for c in cs])
        citing = {
            s.id: self.cites.get(str(s.alert_es_id), []) for s in self.live if _is_alert_run(s)
        }
        hunt_ids = {hunt_id for hits in citing.values() for hunt_id, _ in hits}
        by_finding = await _finding_runs(self.db, hunt_ids)
        named = await _runs_by_id(
            self.db,
            [
                run_id
                for hits in citing.values()
                for hunt_id, ordinal in hits
                if (run_id := self.reader.hunts[hunt_id].links.get(ordinal)) is not None
            ],
        )
        named_primary = await _primaries(self.db, named.values())
        for s in self.live:
            for citation in cited[s.id]:
                run = by_alert.get(citation)
                if run is not None and run.id not in self.own_runs[s.id]:
                    self.link(s, run, CITED_ALERT, "This finding cites the alert.")
            for hunt_id, ordinal in citing.get(s.id, []):
                sentence = f"Finding {_finding_label(ordinal)} of the hunt cites this alert."
                self.found[s.id].add(TYPE_HUNT, hunt_id, CITES_ALERT, sentence)
                finding_run = by_finding.get((hunt_id, ordinal))
                if finding_run is None:
                    run_id = self.reader.hunts[hunt_id].links.get(ordinal)
                    finding_run = named_primary.get(run_id) if run_id else None
                if finding_run is not None and finding_run.id not in self.own_runs[s.id]:
                    self.link(s, finding_run, CITES_ALERT, "The finding cites this alert.")


# ── The output ────────────────────────────────────────────────────────────


def _rank(verdict: str | None) -> int:
    from soc_ai.api.webui.routes_alerts import _VERDICT_RANK  # noqa: PLC0415 - the one order

    return _VERDICT_RANK.get(str(verdict or ""), 0)


def _counts(run: _Run) -> bool:
    """A verdict that speaks for the activity: a current run that is no pipeline error."""
    return bool(run.verdict) and not run.superseded and not run.is_fallback


def _summary(verdicts: Iterable[str]) -> tuple[list[str], str | None, bool]:
    ordered = sorted(set(verdicts), key=lambda v: (-_rank(v), v))
    return ordered, (ordered[0] if ordered else None), len(ordered) > 1


def _iso(value: datetime | None) -> str | None:
    from soc_ai.api.webui.needs_you_facts import iso  # noqa: PLC0415 - lazy

    return iso(value)


# What a clean hunt of a lead says beside a true positive of the same activity. The
# row read "No threat found" there, as if it judged the alert (review of 1.7.0-rc1).
LEAD_HUNT_NOTE = "It answers the question of the lead. The alert keeps its own verdict."


async def _hunt_labels(
    db: AsyncSession, hunt_ids: Sequence[str], settings: Any = None
) -> dict[str, tuple[str, str | None, str | None]]:
    """The title and the outcome label of each hunt, in the words of the hunt list.

    The third value is the label over a true positive alert, for a clean outcome
    only: the words of the pill of the lead (``LEAD_PILL_OVER_THREAT``, E-18).
    """
    from soc_ai.api.webui import routes_hunts  # noqa: PLC0415 - cycle
    from soc_ai.hunting import outcome as hunt_outcome  # noqa: PLC0415 - lazy
    from soc_ai.store import hunts as hunt_svc  # noqa: PLC0415 - lazy

    rows: list[Hunt] = []
    for part in _chunks(sorted(set(hunt_ids))):
        rows += list((await db.scalars(select(Hunt).where(Hunt.id.in_(part)))).all())
    verdicts = await hunt_svc.finding_verdicts(db, [h.id for h in rows]) if rows else {}
    names = await routes_hunts.host_names_for(
        db,
        [hunt.objective or "" for hunt in rows],
        min_confidence=routes_hunts.title_confidence(settings),
    )
    out: dict[str, tuple[str, str | None, str | None]] = {}
    for hunt in rows:
        counts = verdicts.get(hunt.id)
        over = None
        try:
            _threats, outcome, _headline = routes_hunts._outcome_of(hunt, counts)
            words = hunt_outcome.outcome_label(outcome, routes_hunts._phase_counts(hunt, counts))
            # A finding that needs more info makes the label name it, and that label stays.
            if words == hunt_outcome.OUTCOME_LABEL.get(outcome):
                over = routes_hunts.LEAD_PILL_OVER_THREAT.get(outcome)
        except Exception:  # a malformed stored report costs the words, not the row
            _LOGGER.warning("related: the outcome of hunt %s did not read", hunt.id, exc_info=True)
            words = ""
        title = routes_hunts.objective_headline(hunt.objective or "", names) or str(hunt.id)
        out[str(hunt.id)] = (title, words or None, over)
    return out


async def _lead_labels(
    db: AsyncSession, reader: _Reader, lead_ids: Sequence[int], settings: Any = None
) -> dict[int, tuple[str, str | None, datetime | None]]:
    """The title, the outcome label and the newest document time of each lead.

    The title is the one of the lead page (:func:`soc_ai.store.leads.lead_titles`).
    The list named the address alone while the lead page named the machine.
    """
    from soc_ai.api.webui import routes_hunts  # noqa: PLC0415 - cycle
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - lazy

    await reader.load_leads(lead_ids)
    held = [reader.leads[i] for i in sorted(set(lead_ids)) if i in reader.leads]
    ends = await routes_hunts.lead_end_labels(db, held) if held else {}
    pills = await routes_hunts.lead_pill_labels(db, held) if held else {}
    titles = await leads_store.lead_titles(db, held, settings) if held else {}
    newest: dict[int, datetime] = {}
    for part in _chunks([int(lead.id) for lead in held]):
        rows = await db.execute(
            select(EntityObservation.lead_id, func.max(EntityObservation.observed_at))
            .where(EntityObservation.lead_id.in_(part))
            .group_by(EntityObservation.lead_id)
        )
        newest.update({int(i): at for i, at in rows.all() if at is not None})
    return {
        int(lead.id): (
            titles[int(lead.id)],
            ends.get(int(lead.id))
            or pills.get(int(lead.id))
            or _LEAD_OPEN_WORDS.get(str(lead.status or "")),
            newest.get(int(lead.id)),
        )
        for lead in held
    }


def _sort_key(item: RelatedObjectOut) -> tuple[int, int, float, str]:
    """The worst verdict first, then the leads, the hunts and the replaced runs."""
    if item.type == TYPE_INVESTIGATION:
        group = 4 if item.superseded else (0 if item.verdict else 1)
    else:
        group = 2 if item.type == TYPE_LEAD else 3
    # The newest event first inside a rank.
    at = datetime.fromisoformat(item.eventAt).timestamp() if item.eventAt else 0.0
    return (group, -_rank(item.verdict), -at, item.id)


def _item(
    link: _Link,
    reader: _Reader,
    hunts: Mapping[str, tuple[str, str | None, str | None]],
    leads: Mapping[int, tuple[str, str | None, datetime | None]],
    *,
    beside_threat: bool = False,
) -> RelatedObjectOut | None:
    """The row of one link. ``beside_threat`` is true when an alert of the set is a true positive.

    A clean hunt of a lead then takes the words of the pill of the lead, and its
    sentence says what the hunt answers.
    """
    if link.type == TYPE_INVESTIGATION:
        run = reader.runs.get(link.id)
        if run is None:
            return None
        return RelatedObjectOut(
            type=link.type,
            id=link.id,
            relation=link.relation,
            sentence=link.sentence,
            href=f"/investigation/{run.id}",
            title=run.rule_name or f"Investigation {run.id}",
            verdict=run.verdict,
            confidence=run.confidence,
            eventAt=_iso(run.event_at),
            superseded=run.superseded,
        )
    if link.type == TYPE_LEAD:
        title, words, at = leads.get(int(link.id), (f"Lead {link.id}", None, None))
        return RelatedObjectOut(
            type=link.type,
            id=link.id,
            relation=link.relation,
            sentence=link.sentence,
            href=f"/leads/{link.id}",
            title=title,
            outcome=words,
            eventAt=_iso(at),
        )
    title, words, over = hunts.get(link.id, (link.id, None, None))
    sentence = link.sentence
    hunt = reader.hunts.get(link.id)
    of_lead = link.relation == HUNT_OF_LEAD or (hunt is not None and hunt.lead_id is not None)
    if beside_threat and of_lead and over is not None:
        words, sentence = over, f"{sentence} {LEAD_HUNT_NOTE}"
    return RelatedObjectOut(
        type=link.type,
        id=link.id,
        relation=link.relation,
        sentence=sentence,
        href=f"/hunts/{link.id}",
        title=title,
        outcome=words,
    )


def _current_runs(reader: _Reader, found: _Found, subject: _Run | None) -> list[_Run]:
    """The investigations of one set with a current verdict, the subject included."""
    runs = [
        run
        for link in found.links.values()
        if link.type == TYPE_INVESTIGATION and (run := reader.runs.get(link.id)) is not None
    ]
    if subject is not None:
        runs.append(subject)
    return [run for run in runs if _counts(run)]


def _verdicts(reader: _Reader, found: _Found, subject: _Run | None) -> list[str]:
    """The current verdicts of the investigations of one set, the subject included."""
    return [str(run.verdict) for run in _current_runs(reader, found, subject)]


async def _outputs(
    db: AsyncSession,
    reader: _Reader,
    found: Mapping[str, _Found],
    own: Mapping[str, _Run],
    settings: Any = None,
) -> dict[str, RelatedOut]:
    links = [link for f in found.values() for link in f.links.values()]
    hunts = await _hunt_labels(db, [link.id for link in links if link.type == TYPE_HUNT], settings)
    leads = await _lead_labels(
        db, reader, [int(link.id) for link in links if link.type == TYPE_LEAD], settings
    )
    out: dict[str, RelatedOut] = {}
    for key, f in found.items():
        runs = _current_runs(reader, f, own.get(key))
        threat = any(_is_alert_run(run) and run.verdict == "true_positive" for run in runs)
        items = [
            item
            for link in f.links.values()
            if (item := _item(link, reader, hunts, leads, beside_threat=threat)) is not None
        ]
        items.sort(key=_sort_key)
        names, worst, differ = _summary(str(run.verdict) for run in runs)
        out[key] = RelatedOut(
            items=items[:MAX_RELATED],
            more=max(0, len(items) - MAX_RELATED),
            verdicts=names,
            worstVerdict=worst,
            verdictsDiffer=differ,
        )
    return out


# ── The entry points ──────────────────────────────────────────────────────


async def related_for_runs(
    db: AsyncSession, run_ids: Sequence[str], settings: Any = None
) -> dict[str, RelatedOut]:
    """The related objects of each investigation, in one batch read.

    ``settings`` holds the confidence floor of the host names in the titles.
    """
    subjects = await _runs_by_id(db, run_ids, real=False)
    walk = _Walk(db, list(subjects.values()))
    await walk.run()
    return await _outputs(db, walk.reader, walk.found, subjects, settings)


async def related_for_lead(db: AsyncSession, lead_id: int, settings: Any = None) -> RelatedOut:
    """The related objects of one lead: its hunts, their findings, its investigations."""
    reader = _Reader(db)
    await reader.build_stars([lead_id], observations=True)
    found = _Found()
    star = reader.stars.get(lead_id)
    if star is not None:
        for hunt_id in star.hunts:
            found.add(TYPE_HUNT, hunt_id, HUNT_OF_LEAD, "A hunt of this lead.")
        for _hunt_id, run_id in star.findings:
            sentence = "A finding of a hunt of this lead."
            found.add(TYPE_INVESTIGATION, run_id, FINDING_OF_HUNT, sentence)
        for run_id in star.promotions:
            sentence = "The investigation of this lead."
            found.add(TYPE_INVESTIGATION, run_id, INVESTIGATION_OF_LEAD, sentence)
        for run_id, what in star.observations.items():
            sentence = f"The lead holds an observation of the {what}."
            found.add(TYPE_INVESTIGATION, run_id, OBSERVATION_OF_LEAD, sentence)
    return (await _outputs(db, reader, {"lead": found}, {}, settings))["lead"]


async def related_for_hunt(db: AsyncSession, hunt_id: str, settings: Any = None) -> RelatedOut:
    """The related objects of one hunt.

    A lead hunt answers one lead: the lead, its other hunts, the findings and
    the investigations of the lead. The findings of a hunt with no lead are
    separate activities, so they do not relate. Each hunt names the alert
    investigations that its findings cite.
    """
    reader = _Reader(db)
    await reader.load_hunts([hunt_id])
    hunt = reader.hunts.get(hunt_id)
    if hunt is None:
        return RelatedOut()
    found = _Found()
    lead_ids = {hunt.lead_id} if hunt.lead_id is not None else set()
    rows = await db.scalars(select(Lead.id).where(Lead.hunt_id == hunt_id))
    lead_ids |= {int(i) for i in rows.all()}
    await reader.build_stars(lead_ids, observations=True)
    for lead_id in sorted(lead_ids):
        star = reader.stars.get(lead_id)
        if star is None:
            continue
        found.add(TYPE_LEAD, str(lead_id), LEAD_OF_HUNT, "This hunt is a hunt of the lead.")
        _add_star(
            found, star, own_runs=set(), own_hunts=set(), observer=False, subject_hunt=hunt_id
        )
    cited = [(o, c) for o in range(len(hunt.findings)) for c in hunt.citations(o)]
    by_alert = await _alert_runs(db, [c for _, c in cited])
    for ordinal, citation in cited:
        run = by_alert.get(citation)
        if run is not None:
            reader.runs[run.id] = run
            sentence = f"Finding {_finding_label(ordinal)} of this hunt cites the alert."
            found.add(TYPE_INVESTIGATION, run.id, CITED_ALERT, sentence)
    return (await _outputs(db, reader, {"hunt": found}, {}, settings))["hunt"]


async def _guarded[T](what: str, read: Callable[[], Awaitable[T]]) -> T | None:
    """A read that fails costs the related objects, never the page."""
    try:
        return await read()
    except Exception:
        _LOGGER.warning("related: the read of %s failed (continuing)", what, exc_info=True)
        return None


async def for_investigation(
    sessionmaker: SessionMaker, run_id: str, settings: Any = None
) -> RelatedOut | None:
    """The related objects of one investigation, on a session of its own. None on a failure."""

    async def read() -> RelatedOut:
        async with sessionmaker() as db:
            return (await related_for_runs(db, [run_id], settings)).get(run_id, RelatedOut())

    return await _guarded(f"investigation {run_id}", read)


async def for_lead(
    sessionmaker: SessionMaker, lead_id: int, settings: Any = None
) -> RelatedOut | None:
    """The related objects of one lead, on a session of its own. None on a failure."""

    async def read() -> RelatedOut:
        async with sessionmaker() as db:
            return await related_for_lead(db, lead_id, settings)

    return await _guarded(f"lead {lead_id}", read)


async def for_hunt(
    sessionmaker: SessionMaker, hunt_id: str, settings: Any = None
) -> RelatedOut | None:
    """The related objects of one hunt, on a session of its own. None on a failure."""

    async def read() -> RelatedOut:
        async with sessionmaker() as db:
            return await related_for_hunt(db, hunt_id, settings)

    return await _guarded(f"hunt {hunt_id}", read)


# ── Needs you ─────────────────────────────────────────────────────────────


def queue_groups(
    order: Sequence[str], related: Mapping[str, set[str]], alert_items: set[str]
) -> dict[str, str]:
    """The group of each item: equal for the items of one related set.

    Two items join when one relates to the other. A group never holds two
    alert investigations that do not relate to each other, so a lead hunt
    that answers two alerts of one machine does not join the two alerts. The
    items join in the order of the queue, and the first item names the group.
    """
    position = {item: n for n, item in enumerate(order)}
    parent = {item: item for item in order}
    members: dict[str, list[str]] = {item: [item] for item in order}

    def root(item: str) -> str:
        while parent[item] != item:
            item = parent[item]
        return item

    def relates(a: str, b: str) -> bool:
        return b in related.get(a, set()) or a in related.get(b, set())

    for n, a in enumerate(order):
        for b in order[n + 1 :]:
            ra, rb = root(a), root(b)
            if ra == rb or not relates(a, b):
                continue
            alerts_a = [m for m in members[ra] if m in alert_items]
            alerts_b = [m for m in members[rb] if m in alert_items]
            if any(not relates(x, y) for x in alerts_a for y in alerts_b):
                continue
            first, second = (ra, rb) if position[ra] < position[rb] else (rb, ra)
            parent[second] = first
            members[first] += members.pop(second)
    return {item: root(item) for item in order}


async def queue_facts(
    sessionmaker: SessionMaker, run_ids: Sequence[str], lead_ids: Sequence[int] = ()
) -> dict[str, QueueFacts] | None:
    """The related facts of each investigation item of Needs you, in one batch.

    The read costs a fixed number of SQL queries for the whole queue, chunked
    by 200 ids, and no grid query. None on a failure: the items then carry no
    related facts, and the queue stays as it is.

    ``lead_ids`` are the lead items of the queue. Each one joins the group of
    the investigation items that link to it, under the rule of
    :func:`queue_groups`, and its facts are under :func:`lead_key`. The lead
    links come from the walk of the investigation items, so a lead costs no
    query. The GeoServer page named "Lead 9", and the two rows of Needs you
    had no link (browser walk 2026-11-23, Q5).
    """

    async def read() -> dict[str, QueueFacts]:
        async with sessionmaker() as db:
            subjects = await _runs_by_id(db, run_ids, real=False)
            walk = _Walk(db, list(subjects.values()))
            await walk.run()
        related: dict[str, set[str]] = {}
        facts: dict[str, tuple[int, bool, int]] = {}
        leads = {str(i) for i in lead_ids}
        for run_id in run_ids:
            found = walk.found.get(run_id, _Found())
            runs = [
                run
                for link in found.links.values()
                if link.type == TYPE_INVESTIGATION and (run := walk.reader.runs.get(link.id))
            ]
            related[run_id] = {run.id for run in runs} | {
                lead_key(link.id)
                for link in found.links.values()
                if link.type == TYPE_LEAD and link.id in leads
            }
            subject = subjects.get(run_id)
            own = subject.verdict if subject is not None else None
            differing = sum(1 for run in runs if _counts(run) and run.verdict != own)
            differ = _summary(_verdicts(walk.reader, found, subject))[2]
            facts[run_id] = (len(found.links), differ, differing)
        alerts = {i for i in run_ids if (s := subjects.get(i)) is not None and _is_alert_run(s)}
        lead_items = [lead_key(i) for i in dict.fromkeys(lead_ids)]
        groups = queue_groups([*run_ids, *lead_items], related, alerts)
        out = {
            run_id: QueueFacts(count, differ, differing, groups[run_id])
            for run_id, (count, differ, differing) in facts.items()
        }
        out.update({key: QueueFacts(None, None, None, groups[key]) for key in lead_items})
        return out

    return await _guarded("the Needs you queue", read)
