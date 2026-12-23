"""Observations from every source.

The observations table held profile departures only. A catalog hit was a hunt
row. A triaged alert was an alert. Three tables cannot form one lead. These
three adapters write through :func:`soc_ai.hunting.leads.record_observation`,
so fingerprints, refresh on repeat and stacking behave the same for all
sources. Each adapter then calls :func:`form_leads` for the entities it
touched.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.hunting.execute import Candidate
from soc_ai.hunting.findings import detail_sentence
from soc_ai.hunting.leads import (
    STATUS_OPEN,
    LeadOutcome,
    _lead_shape,
    content_fingerprint,
    form_leads,
    record_observation,
)
from soc_ai.hunting.spec import HuntSpec
from soc_ai.hunting.weight import DEFAULT_FLOOR, DEFAULT_HALF_LIFE_HOURS, Kind, alert_weight
from soc_ai.store.hunt_spec_state import GAP_SCOPE
from soc_ai.store.models import EntityObservation, Hunt, Lead
from soc_ai.store.relay import is_internal

__all__ = [
    "ALERT_DROP_NOTE",
    "ALERT_SPEC_ID",
    "HUNT_SPEC_ID",
    "alert_snapshot",
    "internal_hosts",
    "observe_alert_verdict",
    "observe_catalog_hits",
    "observe_hunt_finding",
    "restore_alert",
]

# The spec_id an alert or a hunt finding is recorded under. Neither is an
# analytic in the catalog. The fingerprint carries the identity.
ALERT_SPEC_ID = "alert"
HUNT_SPEC_ID = "hunt"

_SCOPE_TO_ENTITY = {"host": "host", "ip": "host", "user": "user"}

# The note and the hand of the dismissal of a lead that lost its last alert
# observation to a false positive (:func:`_drop_from_leads`). The undo of a
# chat apply reads both to find that dismissal (:func:`restore_alert`).
ALERT_DROP_NOTE = "A later triage marked the alert that formed this lead as a false positive."
ALERT_DROP_BY = "soc-ai"
# The time columns of an observation, as the snapshot of the undo holds them.
_OBSERVATION_TIMES = frozenset(
    {"born_at", "first_seen_at", "observed_at", "read_at", "dismissed_at"}
)


def internal_hosts(values: Iterable[str | None]) -> list[str]:
    """The private unicast addresses in *values*, in order, without repeats.

    Python reports the IETF documentation and benchmarking ranges as private.
    No deployment numbers its hosts out of them, and the fixtures and the
    tests of this project use them, so they are no internal host
    (:func:`soc_ai.store.relay.is_internal`). The dossier sweep purges
    observations outside the configured ranges later. This function needs no
    settings, so the store can call it.
    """
    out: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in out:
            continue
        if is_internal(text):
            out.append(text)
    return out


def _event_time(value: str | None) -> datetime | None:
    """An Elasticsearch date string as an aware datetime, or None if unreadable."""
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else stamp.replace(tzinfo=UTC)


async def observe_catalog_hits(
    db: AsyncSession,
    *,
    spec: HuntSpec,
    candidates: Sequence[Candidate],
    now: datetime,
    shadow: bool = False,
    receipts: dict[str, dict[str, Any]] | None = None,
) -> LeadOutcome:
    """Record one observation per fresh candidate and form leads.

    A gap candidate is a coverage record. It is never an observation. The kind
    comes from the analytic: a no-baseline analytic writes a finding-grade
    observation, any other analytic writes ``catalog_match``.

    The evidence carries the hosts the candidate's own documents named, under
    ``related``. A hit scoped on an account is about a machine as well, and
    without that pair the account's lead and the machine's lead are two leads
    about one event. A lateral-movement hit scoped on a host names the other
    end the same way.

    ``receipts`` is keyed by scope key and carries the receipts packet of a
    shadow hit. The app shows a hit without complete receipts as "could not
    run" and names the missing part.
    """
    kind = Kind.PRIOR_NO_BASELINE if spec.no_benign_baseline else Kind.CATALOG_MATCH
    # ``scope_kind`` is a Literal with no empty member, so the old
    # ``or "host"`` could never run. The fallback that does the work is the
    # lookup's own default: a scope kind this table does not name is recorded
    # against a host.
    entity_kind = _SCOPE_TO_ENTITY.get(spec.scope_kind, "host")
    touched: set[tuple[str, str]] = set()
    for candidate in candidates:
        if candidate.scope_key == GAP_SCOPE or not candidate.scope_key:
            continue
        # ``Candidate.hosts`` already excludes the scope key, so a host-scoped
        # candidate names only the other end.
        related = [["host", host] for host in candidate.hosts]
        # The quoted fields ride in the summary, so the hit card and the lead
        # name the threat, the change or the group without a click.
        quoted = detail_sentence(candidate.details)
        await record_observation(
            db,
            entity_kind=entity_kind,
            entity_key=candidate.scope_key,
            kind=kind,
            spec_id=spec.id,
            fingerprint=content_fingerprint(spec.id, candidate.scope_key),
            summary=(
                f"{spec.title}: {candidate.scope_key} "
                f"({candidate.doc_count} document{'' if candidate.doc_count == 1 else 's'})"
                f"{'. ' + quoted if quoted else ''}"
            ),
            evidence={
                "sample_ids": list(candidate.sample_ids),
                "anchor_id": candidate.anchor_id,
                "anchor_index": candidate.anchor_index,
                "first_seen": candidate.first_seen,
                "last_seen": candidate.last_seen,
                **({"related": related} if related else {}),
                **(
                    {"details": {label: list(values) for label, values in candidate.details}}
                    if candidate.details
                    else {}
                ),
                **({"level": candidate.level} if candidate.level else {}),
                **(
                    {"receipts": receipts[candidate.scope_key]}
                    if receipts and candidate.scope_key in receipts
                    else {}
                ),
            },
            now=now,
            # The source is the adapter, not the status. A shadow hit is a
            # catalog hit that is marked shadow, and writing "candidate" here
            # made the two facts one field that could only say one of them.
            source="catalog",
            shadow=shadow,
            # The newest matched document. The hit decays from the event,
            # not from the sweep that found it.
            observed_at=_event_time(candidate.last_seen),
            # A catalog hit is a count of the documents that matched. The
            # analytic is the query, and the lead page links to it.
            statistic="documents",
            statistic_value=float(candidate.doc_count),
        )
        touched.add((entity_kind, candidate.scope_key))
    if not touched:
        return LeadOutcome()
    return await form_leads(db, entity_keys=sorted(touched), now=now)


async def observe_alert_verdict(
    db: AsyncSession,
    *,
    alert_id: str,
    rule_name: str | None,
    verdict: str | None,
    confidence: float | None,
    hosts: Sequence[str | None],
    now: datetime,
) -> LeadOutcome:
    """Record a triaged alert on its internal hosts, weighted by verdict.

    A false positive is not recorded. A verdict changed to false positive
    deletes the observation. The alert id is the fingerprint, so a new verdict
    refreshes the row.
    """
    weight = alert_weight(verdict)
    entities = internal_hosts(hosts)
    if weight is None:
        mine = (
            EntityObservation.spec_id == ALERT_SPEC_ID,
            EntityObservation.fingerprint == alert_id,
        )
        attached = sorted(
            {
                int(i)
                for i in (
                    await db.execute(select(EntityObservation.lead_id).where(*mine))
                ).scalars()
                if i is not None
            }
        )
        await db.execute(delete(EntityObservation).where(*mine))
        await db.commit()
        await _drop_from_leads(db, attached, now=now)
        return LeadOutcome()
    if not entities:
        return LeadOutcome()
    label = str(verdict or "").replace("_", " ")
    conf = f" at {confidence:.2f}" if isinstance(confidence, (int, float)) else ""
    for host in entities:
        await record_observation(
            db,
            entity_kind="host",
            entity_key=host,
            kind=Kind.ALERT,
            spec_id=ALERT_SPEC_ID,
            fingerprint=alert_id,
            summary=f"{rule_name or 'alert'}: {label}{conf}",
            evidence={
                "alert_id": alert_id,
                "verdict": verdict,
                "confidence": confidence,
                "rule_name": rule_name,
            },
            now=now,
            source="alert",
            weight=weight,
        )
    return await form_leads(db, entity_keys=[("host", h) for h in entities], now=now)


async def _drop_from_leads(db: AsyncSession, lead_ids: Sequence[int], *, now: datetime) -> None:
    """Reshape or close the open leads whose alert observation was just deleted.

    A true positive is finding-grade and forms a lead alone. Deleting the
    observation used to leave that lead open with no evidence: nothing else
    closes a lead, so it sat in the queue for good, and with the loop on it
    read as "hunt queued" while every wake skipped it for citing nothing. A
    lead that has nothing left is dismissed, which keeps the analyst's answer
    in the ledger. A lead that still holds other observations is reshaped
    from them, the way a sweep would reshape it.

    A lead under a hunt, or one whose hunt ran, or one an analyst already
    closed, is left as it is. The hunt ran on the evidence as it stood, and
    the decision on it is the analyst's. An open lead that still names a
    hunt is one whose hunt did not run: the settle rule returned it to open
    and kept the hunt as the record. No hunt read its evidence, so it is
    closed or reshaped like a lead that never had one.
    """
    if not lead_ids:
        return
    # The import is local: soc_ai.store.leads reaches back into this module.
    from soc_ai.store import leads as leads_store  # noqa: PLC0415 - avoids an import cycle

    for lead_id in lead_ids:
        lead = await db.get(Lead, lead_id)
        if lead is None or lead.status != STATUS_OPEN:
            continue
        if lead.hunt_id:
            hunt = await db.get(Hunt, str(lead.hunt_id))
            if hunt is not None and not leads_store.hunt_did_not_run(hunt):
                continue
        kinds, subjects, _shadow = await _lead_shape(
            db, lead.id, at=now, half_life_hours=DEFAULT_HALF_LIFE_HOURS, floor=DEFAULT_FLOOR
        )
        if not subjects:
            await leads_store.dismiss(
                db,
                lead.id,
                reason="other",
                note=ALERT_DROP_NOTE,
                by=ALERT_DROP_BY,
                now=now,
            )
            continue
        # The entities the remaining observations are about lead the list;
        # the ones the lead merely named follow, as on an extend.
        named = {tuple(e) for e in (lead.entities_json or []) if len(e) == 2} | subjects
        names = [*sorted(subjects), *sorted(named - subjects)]
        lead.kinds_json = sorted(kinds)
        lead.entities_json = [list(e) for e in names]
        lead.scope_count = len(subjects)
        lead.updated_at = now.replace(tzinfo=None)
        await db.commit()


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _naive(value: Any) -> datetime | None:
    """An ISO time of the snapshot as naive UTC, the form of the stored columns."""
    if not isinstance(value, str) or not value:
        return None
    at = datetime.fromisoformat(value)
    return at.astimezone(UTC).replace(tzinfo=None) if at.tzinfo is not None else at


async def alert_snapshot(db: AsyncSession, alert_id: str) -> dict[str, Any]:
    """The observations of an alert and their open leads, for the undo of a chat apply.

    A false positive deletes the observations of its alert, and a lead that
    holds nothing else is dismissed (:func:`observe_alert_verdict`). The undo
    puts both back from this snapshot (:func:`restore_alert`). Each
    observation keeps every column but its id. Each open lead keeps its id,
    the time of its last write, its shape and the length of its history. A
    lead that holds another observation is reshaped and not dismissed
    (:func:`_drop_from_leads`), and the undo puts back its shape and its time
    too. The value is JSON: it lives in the meta of the proposal message.
    """
    from soc_ai.store.leads import history_of  # noqa: PLC0415 - avoids an import cycle

    rows = (
        await db.scalars(
            select(EntityObservation)
            .where(
                EntityObservation.spec_id == ALERT_SPEC_ID,
                EntityObservation.fingerprint == alert_id,
            )
            .order_by(EntityObservation.id)
        )
    ).all()
    keys = [c.key for c in EntityObservation.__table__.columns if c.key != "id"]
    observations = [
        {
            key: _iso(value) if isinstance(value := getattr(row, key), datetime) else value
            for key in keys
        }
        for row in rows
    ]
    lead_ids = sorted({int(row.lead_id) for row in rows if row.lead_id is not None})
    leads = (
        (
            await db.scalars(select(Lead).where(Lead.id.in_(lead_ids), Lead.status == STATUS_OPEN))
        ).all()
        if lead_ids
        else []
    )
    return {
        "observations": observations,
        "leads": [
            {
                "id": int(lead.id),
                "updated_at": _iso(lead.updated_at),
                "kinds": copy.deepcopy(lead.kinds_json),
                "entities": copy.deepcopy(lead.entities_json),
                "scope_count": lead.scope_count,
                "history": len(history_of(lead)),
            }
            for lead in leads
        ],
    }


def _dropped(lead: Lead) -> bool:
    """Whether the newest decision on the lead is the dismissal of :func:`_drop_from_leads`.

    The whole history is read (:func:`soc_ai.store.leads.history_of`), so the
    entry that :func:`restore_alert` takes off is the entry this checks.
    """
    from soc_ai.store.leads import history_of  # noqa: PLC0415 - avoids an import cycle

    history = history_of(lead)
    last = history[-1] if history else {}
    return (
        lead.status == "dismissed"
        and lead.dismissed_by == ALERT_DROP_BY
        and lead.dismissed_note == ALERT_DROP_NOTE
        and last.get("action") == "dismissed"
        and last.get("by") == ALERT_DROP_BY
        and last.get("note") == ALERT_DROP_NOTE
    )


def _restore_shape(lead: Lead, entry: dict[str, Any], *, history: int) -> None:
    """Put back the shape and the time of an open lead of the snapshot that holds no new decision.

    An entry of a snapshot written before round 2 dogfood holds no shape, and
    the lead stays as it is.
    """
    if lead.status != STATUS_OPEN or entry.get("history") != history or "kinds" not in entry:
        return
    earlier = _naive(entry.get("updated_at"))
    scope = entry.get("scope_count")
    if earlier is None or not isinstance(scope, int):
        return
    lead.kinds_json = entry.get("kinds")
    lead.entities_json = entry.get("entities")
    lead.scope_count = scope
    lead.updated_at = earlier


async def restore_alert(db: AsyncSession, snapshot: Any) -> list[int]:
    """Put back the observations and the leads of :func:`alert_snapshot`. The caller commits.

    A lead that was open at the snapshot and whose newest decision is the
    dismissal of :func:`_drop_from_leads` opens again: the dismissal leaves
    the history, and the lead takes back the time of its last write when the
    dismissal was the last write. The observation that comes back is the
    reason for the dismissal no more. A lead with a later decision of an
    operator stays as the operator left it.

    A lead that is still open with no decision since the snapshot takes back
    its shape and the time of its last write. :func:`_drop_from_leads`
    reshaped it from its other observations and wrote the time of the apply.
    The refresh of the alert after the commit then shaped it again and wrote
    the time of the undo (round 2 dogfood, U-6). With the shape of the
    snapshot back, that refresh finds no change and keeps the time. A shape
    that a sweep changed after the apply differs from the shape of the
    snapshot, so the refresh writes it again with its own time.

    An observation that the store no longer holds comes back with its
    columns, under a new id, and with its lead when that lead is open. A new
    verdict of the alert then refreshes it like any repeat, so no second lead
    forms. Returns the ids of the leads that opened again.
    """
    from soc_ai.store.leads import _clear_dismissal, history_of  # noqa: PLC0415 - cycle

    held = snapshot if isinstance(snapshot, dict) else {}
    reopened: list[int] = []
    for entry in held.get("leads") or []:
        lead = await db.get(Lead, int(entry.get("id") or 0)) if isinstance(entry, dict) else None
        if lead is None:
            continue
        if not _dropped(lead):
            _restore_shape(lead, entry, history=len(history_of(lead)))
            continue
        last_write = lead.updated_at == lead.dismissed_at
        # history_of keeps the undone pairs of a bulk Undo: decisions_of
        # leaves them out, and a write of it would drop them from the store.
        lead.decisions_json = history_of(lead)[:-1]
        lead.status = STATUS_OPEN
        _clear_dismissal(lead)
        if last_write and (earlier := _naive(entry.get("updated_at"))) is not None:
            lead.updated_at = earlier
        reopened.append(int(lead.id))
    observations = [o for o in held.get("observations") or [] if isinstance(o, dict)]
    named = sorted({int(o["lead_id"]) for o in observations if o.get("lead_id")})
    open_ids = set(reopened)
    if named:
        found = await db.scalars(
            select(Lead.id).where(Lead.id.in_(named), Lead.status == STATUS_OPEN)
        )
        open_ids |= {int(i) for i in found.all()}
    for values in observations:
        same = await db.scalar(
            select(EntityObservation.id).where(
                EntityObservation.entity_kind == values.get("entity_kind"),
                EntityObservation.entity_key == values.get("entity_key"),
                EntityObservation.spec_id == values.get("spec_id"),
                EntityObservation.fingerprint == values.get("fingerprint"),
            )
        )
        if same is not None:
            continue
        row = {
            key: _naive(value) if key in _OBSERVATION_TIMES else value
            for key, value in values.items()
            if key in EntityObservation.__table__.columns and key != "id"
        }
        if row.get("lead_id") not in open_ids:
            row["lead_id"] = None
        db.add(EntityObservation(**row))
    return reopened


async def observe_hunt_finding(
    db: AsyncSession,
    *,
    hunt_id: str,
    ordinal: int,
    finding: dict[str, Any],
    now: datetime,
) -> LeadOutcome:
    """Record a promoted hunt finding on each internal host it names."""
    entities = internal_hosts(finding.get("hosts") or [])
    if not entities:
        return LeadOutcome()
    title = str(finding.get("title") or "Hunt finding")
    for host in entities:
        await record_observation(
            db,
            entity_kind="host",
            entity_key=host,
            kind=Kind.HUNT_FINDING,
            spec_id=HUNT_SPEC_ID,
            fingerprint=content_fingerprint(hunt_id, ordinal),
            summary=title,
            evidence={
                "hunt_id": hunt_id,
                "ordinal": ordinal,
                "citations": list(finding.get("citations") or []),
            },
            now=now,
            source="hunt",
        )
    return await form_leads(db, entity_keys=[("host", h) for h in entities], now=now)
