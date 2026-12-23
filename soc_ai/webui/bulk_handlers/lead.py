"""The bulk verbs of one item type: Lead.

Two verbs apply to a lead (decision 19 of the bulk plan):

* ``dismiss`` replays ``POST /hunts/leads/bulk-dismiss`` in chunks of
  :data:`~soc_ai.api.webui.routes_lead_bulk.LEAD_BULK_MAX` leads. The route
  holds the rules of a lead dismissal: one reason of
  :data:`soc_ai.store.leads.DISMISS_REASONS`, no closed lead, no shadow lead,
  no lead under a running hunt, and no lead that changed after the page
  loaded. Each lead gets the history row of a single dismissal. The undo
  replays ``POST /hunts/leads/bulk-reopen`` with the change token of the
  dismissal, so it reopens only the leads that did not change after it. The
  replay names the press (``undo``): each lead takes back its status, and
  its wait time and its reason do not change (owner decision 2026-12-19).
  The Dismiss plan names the lead reasons twice: in ``reasons``, for a press
  of leads only, and in ``lead_reasons``, a key that no other type uses. The
  engine merges the options of the plans of a mixed press in type order, so
  ``reasons`` then holds the reasons of a campaign, and ``lead_reasons``
  stays. The press sends the reason of the leads in
  ``options["lead_reason"]``. With no such option the leads take the reason
  of the press.
* ``archive`` and ``restore`` go through :class:`ArchiveMixin`. A lead
  returns from the archive when soc-ai attaches a new observation to it or
  an observation of the lead fires again.

Acknowledge does not apply: a lead holds no alert.

The filter of a preview selects the leads that wait on a decision, by the
rule of Needs you (:func:`soc_ai.store.leads.needs_decision_clause`). With
``archived`` true it selects each archived lead, as the Archived view of the
leads lists them, or under the scope ``needs_you`` the archived leads that
would wait, as the Archived view of Needs you lists them. The window
reads the rule of ``GET /leads``: the newest observation of the lead, or its
dismissal time for a dismissed lead. The Hunts page sends the ids of the rows
that the analyst selected, and ``seen`` is ``updated_at`` of each lead as the
page read it.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import func, select

from soc_ai.store import archive as archive_store
from soc_ai.store import leads as leads_store
from soc_ai.store.models import EntityObservation, Hunt, Lead
from soc_ai.webui.bulk_handlers._archive import SKIP_CHANGED, SKIP_GONE, ArchiveMixin
from soc_ai.webui.bulk_verbs import (
    PREVIEW_SCOPE,
    BulkFilter,
    ItemResult,
    ItemType,
    Plan,
    PressCtx,
    PressStopped,
    Target,
    Verb,
    plan_budget,
    register,
)

# The routes that a dismissal and its undo replay.
DISMISS_PATH = "/api/v1/hunts/leads/bulk-dismiss"
REOPEN_PATH = "/api/v1/hunts/leads/bulk-reopen"

# The leads of one replay: the cap of the bulk routes of the leads.
CHUNK = 200

# The words of each dismissal reason, in the order of the form. The console
# shows them in the reason select of the bulk bar.
REASON_LABELS: dict[str, str] = {
    "expected_for_role": "Expected for this role",
    "known_change": "A known change",
    "benign_repeat": "A benign repeat",
    "bad_baseline": "The baseline is wrong",
    "authorized_test": "Authorized test or scan",
    "duplicate": "Duplicate of another lead or investigation",
    "bad_analytic_logic": "The analytic logic is wrong",
    "lab_host": "Lab or test host",
    "other": "Other",
}

# The skips of a dismissal, as the route names them.
SKIP_SHADOW = "shadow"
SKIP_CLOSED = "already_closed"
SKIP_HUNT_RUNNING = "hunt_running"
# A lead past the replays that the press has left: the types before the
# leads used them (recheck 2026-12-16, finding 18).
SKIP_OVER_CAP = "over_cap"

_HINTS = {
    SKIP_SHADOW: "This is a shadow lead. Decide on a shadow lead from its own row.",
    SKIP_CLOSED: "The lead is closed. Reopen it before you decide again.",
    SKIP_HUNT_RUNNING: "A hunt runs on this lead. Wait for the hunt to end.",
}
_HINT_NO_REASON = "Pick a dismissal reason for the leads, then press again."

# The option of a press that holds the reason of the leads, and the option of
# a plan that names the lead reasons. A press of Needs you can hold leads and
# campaigns, and the two types share no reason.
LEAD_REASON_OPTION = "lead_reason"
LEAD_REASONS_OPTION = "lead_reasons"


def press_reason(ctx: PressCtx) -> str:
    """The dismissal reason of the leads of a press.

    ``options["lead_reason"]`` when the press names one, else the reason of
    the press. A value that the lead form does not hold is no reason.
    """
    named = ctx.options.get(LEAD_REASON_OPTION) if isinstance(ctx.options, dict) else None
    reason = named if isinstance(named, str) and named else (ctx.reason or "")
    return reason if reason in leads_store.DISMISS_REASONS else ""


_HINT_NO_ANSWER = "The route gave no answer for this lead. Open the lead to see its state."

# The answers of a replay that each next replay meets too: the press stops.
_SYSTEMIC = frozenset({401, 403, 429})


def _iso(value: datetime | None) -> str | None:
    """The change token of a lead in the form that GET /leads and the bulk routes write."""
    return value.isoformat() + "Z" if isinstance(value, datetime) else None


def _title(lead: Lead) -> str:
    entities = [
        str(entity[1])
        for entity in (lead.entities_json or [])
        if isinstance(entity, list | tuple) and len(entity) == 2
    ]
    return f"Lead {lead.id} on {', '.join(entities) or 'an entity'}"


def _hint_of(body: Any) -> str | None:
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict) and isinstance(detail.get("hint"), str):
        return str(detail["hint"])
    return None


async def _newest_sightings(db: Any, ids: Sequence[int]) -> dict[int, datetime]:
    """The newest sighting of the observations of each lead: the clock of the window."""
    out: dict[int, datetime] = {}
    for at in range(0, len(ids), archive_store.WRITE_CHUNK):
        chunk = list(ids[at : at + archive_store.WRITE_CHUNK])
        rows = await db.execute(
            select(EntityObservation.lead_id, func.max(EntityObservation.born_at))
            .where(EntityObservation.lead_id.in_(chunk))
            .group_by(EntityObservation.lead_id)
        )
        out.update({int(lead_id): when for lead_id, when in rows.all() if when is not None})
    return out


class LeadHandler(ArchiveMixin):
    """Dismiss, archive and restore of leads."""

    item_type: ItemType = "lead"
    # The filter takes the window and the archive flag only (bulk_verbs.filter_gap).
    filter_fields: frozenset[str] = frozenset()

    def __init__(self) -> None:
        super().__init__(Lead)

    def seen_of(self, row: Any) -> str | None:
        return _iso(row.updated_at)

    async def resolve(self, state: Any, flt: BulkFilter, ids: list[str] | None) -> list[Target]:
        from soc_ai.api.webui.routes_hunts import _where_lead_window  # noqa: PLC0415 - cycle

        async with state.db_sessionmaker() as db:
            if ids is not None:
                keys = archive_store.ids_for(Lead, ids)
                leads: list[Lead] = []
                for at in range(0, len(keys), archive_store.WRITE_CHUNK):
                    chunk = keys[at : at + archive_store.WRITE_CHUNK]
                    leads.extend((await db.scalars(select(Lead).where(Lead.id.in_(chunk)))).all())
                leads.sort(key=lambda lead: (lead.formed_at, lead.id), reverse=True)
            else:
                stmt = select(Lead).order_by(Lead.formed_at.desc(), Lead.id.desc())
                if flt.archived and PREVIEW_SCOPE.get() != "needs_you":
                    # The Archived view of the leads: each archived lead.
                    stmt = stmt.where(archive_store.is_archived(Lead))
                else:
                    # Needs you, live or archived: the leads that wait on a
                    # decision, by the rule of its list. Its Archived view lists
                    # only the archived leads that would wait, so a press takes
                    # the leads that the page counts.
                    auto_hunt = bool(getattr(state.settings, "lead_auto_hunt", False))
                    stmt = stmt.outerjoin(Hunt, Hunt.id == Lead.hunt_id).where(
                        leads_store.needs_decision_clause(
                            auto_hunt=auto_hunt,
                            archived="only" if flt.archived else "exclude",
                        )
                    )
                since, until = flt.window()
                stmt = _where_lead_window(stmt, since, until)
                leads = list((await db.scalars(stmt)).all())
            newest = await _newest_sightings(db, [int(lead.id) for lead in leads])
            # The title names the host with its address (review 2 E3).
            titles = await leads_store.lead_titles(db, leads, state.settings)
        return [
            Target(
                "lead",
                str(lead.id),
                None,
                titles.get(int(lead.id)) or _title(lead),
                newest.get(int(lead.id), lead.formed_at),
            )
            for lead in leads
        ]

    async def plan(
        self, state: Any, verb: Verb, targets: list[Target], flt: BulkFilter
    ) -> Plan | None:
        if verb in ("archive", "restore"):
            return await self.archive_plan(state, verb, targets, flt)
        if verb != "dismiss":
            return None
        reasons = [
            {"value": value, "label": REASON_LABELS.get(value, value)}
            for value in leads_store.DISMISS_REASONS
        ]
        rows = await self.rows_of(state, [t.id for t in targets])
        running = await self._running_hunts(state, rows.values())
        skips: dict[str, int] = {}
        applies = 0
        # One replay of the bulk route for each chunk of the targets. The
        # replays of one press are one budget for each type, in the order of
        # the work: a lead in a chunk past the budget is held back by the
        # press, so the plan counts it as over the cap (recheck 2026-12-16,
        # finding 18).
        budget = plan_budget()
        chunks = max(0, min(-(-len(targets) // CHUNK), budget.calls))
        for at, target in enumerate(targets):
            why = self._dismiss_skip(rows.get(target.id), running)
            if why is None and at >= chunks * CHUNK:
                why = SKIP_OVER_CAP
            if why is None:
                applies += 1
            else:
                skips[why] = skips.get(why, 0) + 1
        budget.calls -= chunks
        return Plan(
            verb="dismiss",
            applies=applies,
            writes_so=False,
            can_undo=True,
            skips=[{"reason": r, "count": n} for r, n in sorted(skips.items())],
            options={"reasons": reasons, LEAD_REASONS_OPTION: reasons},
        )

    @staticmethod
    def _dismiss_skip(lead: Lead | None, running: set[str]) -> str | None:
        """The skip of one lead at the preview, by the rules of the bulk dismiss route."""
        if lead is None:
            return SKIP_GONE
        if lead.shadow:
            return SKIP_SHADOW
        if lead.status in leads_store.CLOSED_STATUSES:
            return SKIP_CLOSED
        if lead.hunt_id and str(lead.hunt_id) in running:
            return SKIP_HUNT_RUNNING
        return None

    @staticmethod
    async def _running_hunts(state: Any, leads: Any) -> set[str]:
        hunt_ids = sorted({str(lead.hunt_id) for lead in leads if lead.hunt_id})
        if not hunt_ids:
            return set()
        out: set[str] = set()
        async with state.db_sessionmaker() as db:
            for at in range(0, len(hunt_ids), archive_store.WRITE_CHUNK):
                rows = await db.scalars(
                    select(Hunt.id).where(
                        Hunt.id.in_(hunt_ids[at : at + archive_store.WRITE_CHUNK]),
                        Hunt.status.in_(leads_store.HUNT_RUNNING_STATUSES),
                    )
                )
                out.update(str(r) for r in rows.all())
        return out

    def apply(self, ctx: PressCtx, verb: Verb, targets: list[Target]) -> AsyncIterator[ItemResult]:
        if verb in ("archive", "restore"):
            return self.apply_archive(ctx, verb, targets)
        return self._dismiss(ctx, targets)

    def undo(self, ctx: PressCtx, verb: Verb, done: list[ItemResult]) -> AsyncIterator[ItemResult]:
        if verb == "archive":
            return self.undo_archive(ctx, verb, done)
        return self._reopen(ctx, done)

    async def _dismiss(self, ctx: PressCtx, targets: list[Target]) -> AsyncIterator[ItemResult]:
        """Replay the bulk dismiss of the leads, one chunk at a time."""
        reason = press_reason(ctx)
        if not reason:
            for target in targets:
                yield ItemResult("lead", target.id, "failed", "no_reason", _HINT_NO_REASON)
            return
        note = ctx.note.strip() or None
        for at in range(0, len(targets), CHUNK):
            chunk = targets[at : at + CHUNK]
            body: dict[str, Any] = {
                "ids": [int(t.id) for t in chunk],
                "expected": len(chunk),
                "reason": reason,
                "note": note,
            }
            seen = {t.id: t.seen for t in chunk if t.seen is not None}
            if seen:
                body["seen"] = seen
            async for result in self._replay(
                ctx, DISMISS_PATH, body, chunk_ids=[t.id for t in chunk]
            ):
                yield result

    async def _reopen(self, ctx: PressCtx, done: list[ItemResult]) -> AsyncIterator[ItemResult]:
        """Undo a dismissal: replay the bulk reopen with the change token of the dismissal."""
        ready: list[ItemResult] = []
        for item in done:
            token = (item.undo or {}).get("updated_at")
            if isinstance(token, str) and token:
                ready.append(item)
            else:
                yield ItemResult(
                    "lead", item.id, "skipped", SKIP_CHANGED, self.skip_hint(SKIP_CHANGED)
                )
        for at in range(0, len(ready), CHUNK):
            chunk = ready[at : at + CHUNK]
            body: dict[str, Any] = {
                "ids": [int(i.id) for i in chunk],
                "expected": len(chunk),
                "seen": {i.id: (i.undo or {}).get("updated_at") for i in chunk},
            }
            # The press that this undo reverses: each lead reads as before
            # the press (owner decision 2026-12-19).
            if ctx.undo_of is not None:
                body["undo"] = {"pressId": ctx.undo_of}
            async for result in self._replay(
                ctx, REOPEN_PATH, body, chunk_ids=[i.id for i in chunk]
            ):
                yield result

    async def _replay(
        self, ctx: PressCtx, path: str, body: dict[str, Any], *, chunk_ids: list[str]
    ) -> AsyncIterator[ItemResult]:
        """One replay of a bulk route of the leads, and one result for each lead of the chunk.

        An answer of 401, 403, 429 or 5xx meets each next chunk too, so the
        press stops: the leads of this chunk and of the later chunks are held
        back. A 5xx can come after a write, so the leads of its chunk are
        ``unconfirmed``. Another refusal fails the leads of its chunk with
        the sentence of the route, and the next chunk goes on.
        """
        status, answer = await ctx.call("POST", path, json=body)
        if status in _SYSTEMIC:
            raise PressStopped(f"http_{status}")
        if status >= 500:
            for lead_id in chunk_ids:
                yield ItemResult("lead", lead_id, "unconfirmed", f"http_{status}", _hint_of(answer))
            raise PressStopped(f"http_{status}")
        if status != 200 or not isinstance(answer, dict):
            hint = _hint_of(answer) or "The route refused the press."
            for lead_id in chunk_ids:
                yield ItemResult("lead", lead_id, "failed", f"http_{status}", hint)
            return
        reached: set[str] = set()
        for row in answer.get("done") or []:
            lead_id = str(row.get("id"))
            reached.add(lead_id)
            yield ItemResult("lead", lead_id, "done", undo={"updated_at": row.get("updated_at")})
        for status_name in ("skipped", "failed"):
            for row in answer.get(status_name) or []:
                lead_id = str(row.get("id"))
                reached.add(lead_id)
                yield ItemResult(
                    "lead",
                    lead_id,
                    "skipped" if status_name == "skipped" else "failed",
                    str(row.get("reason") or ""),
                    row.get("hint") or _HINTS.get(str(row.get("reason"))),
                )
        for lead_id in chunk_ids:
            if lead_id not in reached:
                yield ItemResult("lead", lead_id, "failed", "no_answer", _HINT_NO_ANSWER)


register(LeadHandler())

__all__ = [
    "CHUNK",
    "DISMISS_PATH",
    "LEAD_REASONS_OPTION",
    "LEAD_REASON_OPTION",
    "REASON_LABELS",
    "REOPEN_PATH",
    "LeadHandler",
    "press_reason",
]
