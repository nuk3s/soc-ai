"""The frozen scopes of bulk presses and the proposals of the chat (migration 0080).

One table, ``action_proposals``, holds both. A console preview
(``POST /bulk/preview``) writes a row with ``source="console"``. A proposal
tool of the chat writes a row with ``source="chat"`` and the thread that it
belongs to.

The row holds the sha256 of a one-time token, never the token. The token is
``secrets.token_urlsafe(32)`` and lives :data:`PROPOSAL_TTL`. The press
claims the row with one compare-and-set UPDATE from ``open`` to ``claimed``,
with the token hash, the owner and the expiry in the WHERE clause
(:func:`claim`). Two presses at the same time give one winner on SQLite and
on PostgreSQL.

States: ``open``, ``claimed``, then ``done``, ``partial`` or ``failed``
(:func:`finish`). A row can also end ``expired``, ``superseded`` or
``discarded``. :func:`reopen` puts a claimed row back to ``open`` after a
failed intent record, so the operator can press again.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Literal

from sqlalchemy import String, cast, delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from soc_ai.store.auth import utcnow
from soc_ai.store.ids import add_with_next_id
from soc_ai.store.models import ActionProposal

PROPOSAL_TTL = timedelta(minutes=15)
"""How long a token works after the preview or the proposal."""

Source = Literal["console", "chat"]

ProposalState = Literal[
    "open", "claimed", "done", "partial", "failed", "expired", "superseded", "discarded"
]
# The states after a press. finish() takes one of them.
FINAL_STATES: frozenset[str] = frozenset({"done", "partial", "failed", "discarded"})

ClaimResult = Literal["ok", "bad_token", "already_used", "expired", "not_yours"]
"""The answer of :func:`claim`. Only ``ok`` changes the row."""

PRUNE_AFTER = timedelta(hours=24)
"""How long a row keeps its frozen targets. :func:`prune` reads it."""

# The states of a console row that no press took. prune() deletes such a row.
_UNPRESSED: tuple[str, ...] = ("open", "expired", "superseded", "discarded")

OWNER_MAX = 64
"""The length of ``created_by`` and ``claimed_by``."""

# A claim that lost the compare-and-set and then reads an open row that is
# not past its expiry tries the compare-and-set this many times in all. The
# other press gave the row back (reopen) between the two statements.
_CLAIM_TRIES = 2


def owner_key(by: str) -> str:
    """The form of an owner name that the row keeps and that each check compares.

    A session user has at most 64 characters. A bearer token is the caller
    ``token:<name>``, and a name of 64 characters gives 70. The row keeps
    the first 64, so each compare of an owner uses this form on both sides.
    Two token names that share their first 58 characters read as one owner.
    The secret token of the row still binds the press to the caller that
    got it.
    """
    return by[:OWNER_MAX]


@dataclass(frozen=True)
class ChatRef:
    """The chat thread of a proposal: the surface, the thread and the message."""

    surface: str  # general | investigation | host | lead | hunt
    thread_ref: str
    message_id: int | None = None


def token_hash(token: str) -> str:
    """The sha256 of a token, as the row holds it."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def targets_digest(keys: Sequence[str]) -> str:
    """The sha256 of the sorted target keys (``type|id``)."""
    return hashlib.sha256("\n".join(sorted(keys)).encode("utf-8")).hexdigest()


async def create(
    db: AsyncSession,
    *,
    source: Source,
    created_by: str,
    action: str | None,
    params: dict[str, Any],
    targets: list[dict[str, Any]],
    sample: list[dict[str, Any]],
    plans: list[dict[str, Any]],
    chat: ChatRef | None = None,
    request_text: str | None = None,
    target_count: int | None = None,
    digest: str | None = None,
) -> tuple[ActionProposal, str]:
    """Write one open row and return it with the raw token. The function commits.

    ``target_count`` defaults to the length of ``targets``, and ``digest`` to
    the sha256 of the sorted ``type|id`` keys of ``targets``. A chat action
    whose targets the press reads again (the freeze mode ``plan``) passes
    its own count.

    The intent record of a press names the row, so its id is never the id of
    an earlier row (:mod:`soc_ai.store.ids`).
    """
    token = secrets.token_urlsafe(32)
    now = utcnow()
    keys = [f"{t.get('type')}|{t.get('id')}" for t in targets]
    row = await add_with_next_id(
        db,
        ActionProposal,
        token_hash=token_hash(token),
        source=source,
        created_by=owner_key(created_by),
        created_at=now,
        expires_at=now + PROPOSAL_TTL,
        state="open",
        action=action,
        params=params,
        targets=targets,
        target_count=len(targets) if target_count is None else target_count,
        digest=digest or targets_digest(keys),
        sample=sample,
        plans=plans,
        surface=chat.surface if chat is not None else None,
        thread_ref=chat.thread_ref if chat is not None else None,
        message_id=chat.message_id if chat is not None else None,
        request_text=request_text,
    )
    await db.commit()
    await db.refresh(row)
    return row, token


async def get(db: AsyncSession, proposal_id: int) -> ActionProposal | None:
    """The row of ``proposal_id``, read fresh from the store."""
    found = await db.execute(
        select(ActionProposal)
        .where(ActionProposal.id == proposal_id)
        .execution_options(populate_existing=True)
    )
    return found.scalar_one_or_none()


async def by_token(db: AsyncSession, token: str) -> ActionProposal | None:
    """The row whose token hash matches ``token``, in any state, or None."""
    if not token:
        return None
    found = await db.execute(
        select(ActionProposal)
        .where(ActionProposal.token_hash == token_hash(token))
        .execution_options(populate_existing=True)
    )
    return found.scalar_one_or_none()


async def claim(db: AsyncSession, proposal_id: int, token: str, *, by: str) -> ClaimResult:
    """Claim the row for one press with one compare-and-set UPDATE.

    The UPDATE moves the row from ``open`` to ``claimed`` when the token
    hash, the owner and the expiry match. Twenty presses at the same time
    give one ``ok``: on PostgreSQL a second UPDATE waits for the row lock and
    reads ``state`` again, and SQLite runs one writer at a time. A press that
    claims nothing reads the row to name the refusal: ``bad_token``,
    ``not_yours``, ``expired`` or ``already_used``. An open row past its
    expiry becomes ``expired``. The function commits.

    An open row that is not past its expiry gets one more compare-and-set:
    a press that held the claim gave it back (:func:`reopen`) between the
    UPDATE and the read. The owner compares in the form of
    :func:`owner_key`.
    """
    digest = token_hash(token)
    owner = owner_key(by)
    for _attempt in range(_CLAIM_TRIES):
        now = utcnow()
        result = await db.execute(
            update(ActionProposal)
            .where(
                ActionProposal.id == proposal_id,
                ActionProposal.token_hash == digest,
                ActionProposal.state == "open",
                ActionProposal.expires_at > now,
                ActionProposal.created_by == owner,
            )
            .values(state="claimed", claimed_by=owner, claimed_at=now)
            .execution_options(synchronize_session=False)
        )
        await db.commit()
        if _rowcount(result) == 1:
            return "ok"
        row = await get(db, proposal_id)
        if row is None or not secrets.compare_digest(row.token_hash, digest):
            return "bad_token"
        if row.created_by != owner:
            return "not_yours"
        if row.state == "expired":
            return "expired"
        if row.state != "open":
            return "already_used"
        if row.expires_at <= now:
            await db.execute(
                update(ActionProposal)
                .where(
                    ActionProposal.id == proposal_id,
                    ActionProposal.state == "open",
                    ActionProposal.expires_at <= now,
                )
                .values(state="expired")
                .execution_options(synchronize_session=False)
            )
            await db.commit()
            return "expired"
    # The row is open and live, and another press holds it again: the
    # second press of a double press. The row stays open.
    return "already_used"


async def finish(
    db: AsyncSession,
    proposal_id: int,
    *,
    state: str,
    result: dict[str, Any],
    press_id: int | None,
) -> None:
    """Store the end state and the result of a claimed row. The function commits."""
    if state not in FINAL_STATES:
        raise ValueError(f"{state!r} is no end state of a proposal")
    await db.execute(
        update(ActionProposal)
        .where(ActionProposal.id == proposal_id)
        .values(state=state, result=result, press_id=press_id)
        .execution_options(synchronize_session=False)
    )
    await db.commit()


async def reopen(db: AsyncSession, proposal_id: int) -> None:
    """Put a claimed row back to ``open``. Only after a failed intent record.

    The press wrote nothing, so the operator can press again while the token
    lives. The function commits.
    """
    await db.execute(
        update(ActionProposal)
        .where(ActionProposal.id == proposal_id, ActionProposal.state == "claimed")
        .values(state="open", claimed_by=None, claimed_at=None)
        .execution_options(synchronize_session=False)
    )
    await db.commit()


async def supersede(db: AsyncSession, *, created_by: str, surface: str, thread_ref: str) -> int:
    """Set the open chat rows of one author in one thread to ``superseded``. Returns the count.

    A new proposal calls it first, so one author holds one open card per
    thread. The function commits.
    """
    result = await db.execute(
        update(ActionProposal)
        .where(
            ActionProposal.created_by == owner_key(created_by),
            ActionProposal.surface == surface,
            ActionProposal.thread_ref == thread_ref,
            ActionProposal.state == "open",
        )
        .values(state="superseded")
        .execution_options(synchronize_session=False)
    )
    await db.commit()
    return _rowcount(result)


async def prune(db: AsyncSession) -> dict[str, int]:
    """Drop the old previews of the console and the old frozen targets. The function commits.

    The bulk bar of the console asks for a preview on each change of a
    selection, and each preview writes one row with up to 2,000 frozen
    targets. No token lives past :data:`PROPOSAL_TTL`, so no press reads a
    row after :data:`PRUNE_AFTER`. Two statements:

    * A console row that no press took is deleted.
    * Each other row keeps its count, its sample, its plans and its result.
      A pressed row is in the audit trail with its ids, and the press row
      keeps the result of each target. A card of the chat reads its row.
      The frozen targets of such a row become an empty list.

    Returns ``{"deleted": n, "emptied": m}``. The main loop of the reaper
    calls it.
    """
    cutoff = utcnow() - PRUNE_AFTER
    gone = await db.execute(
        delete(ActionProposal)
        .where(
            ActionProposal.source == "console",
            ActionProposal.state.in_(_UNPRESSED),
            ActionProposal.created_at < cutoff,
        )
        .execution_options(synchronize_session=False)
    )
    emptied = await db.execute(
        update(ActionProposal)
        .where(
            ActionProposal.created_at < cutoff,
            cast(ActionProposal.targets, String) != "[]",
        )
        .values(targets=[])
        .execution_options(synchronize_session=False)
    )
    await db.commit()
    return {"deleted": _rowcount(gone), "emptied": _rowcount(emptied)}


def _rowcount(result: Any) -> int:
    count = getattr(result, "rowcount", 0)
    return int(count) if isinstance(count, int) and count > 0 else 0


__all__ = [
    "FINAL_STATES",
    "OWNER_MAX",
    "PROPOSAL_TTL",
    "PRUNE_AFTER",
    "ChatRef",
    "ClaimResult",
    "ProposalState",
    "Source",
    "by_token",
    "claim",
    "create",
    "finish",
    "get",
    "owner_key",
    "prune",
    "reopen",
    "supersede",
    "targets_digest",
    "token_hash",
]
