"""The chat verdict card: the warning before Apply, and the Undo after it.

Owner decision of bulk-chat round 2 (plan section 6, item 11). A verdict
proposal of the investigation chat stays outside the verb gate of the chat
actions, because an operator asks for a verdict with a question. A token of 8
or more characters from a tool result grounds a citation, so an injected
payload can produce a passing false positive card. The dogfood saw a card
offer false positive at 0.60 over the true positive of an analyst. Two parts
close the gap.

**The warning.** Before the press, the server reads the investigation from
the store and states each loss of the press in fixed sentences
(:func:`card_read`): the press replaces a verdict of the model that is a true
positive or a false positive, or a verdict that an analyst set on this
investigation or on another investigation of the alert, or it takes the
investigation out of Needs you. No text of the model is in a
sentence: the names come from the resolution that the server wrote, and the
times from the row. The read also gives a key (``verdictState`` on the wire).
The console sends it back with the press, and ``/resolve`` refuses the press
with 409 ``card_changed`` when the investigation changed after the read.

**The Undo.** The apply stores the earlier state in the meta of the proposal
message (:data:`UNDO_KEY`): the snapshot of
:func:`soc_ai.store.investigations.verdict_snapshot`, the presser, the time,
the sequence of the newest event, and a one-time token. The token reaches the
presser and an admin on the wire (:func:`undo_fields`), never another
analyst. ``POST /investigations/{id}/resolve/undo`` puts the state back. It
refuses when the verdict changed after the apply, and when an operator
executed an action after the apply (:func:`undo_refusal`).
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import inspect as sa_inspect
from sqlalchemy import not_, select

from soc_ai.api.webui import action_rules
from soc_ai.campaigns import service as campaign_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.action_proposals import owner_key
from soc_ai.store.archive import archived_cond
from soc_ai.store.models import Investigation, InvestigationEvent
from soc_ai.triage_models import drop_case_comments_without_a_case, is_pipeline_fallback
from soc_ai.webui.chat_actions.propose import may_press
from soc_ai.webui.inproc import Caller

_LOGGER = logging.getLogger(__name__)

# The meta key of the proposal message that holds the undo of its apply.
UNDO_KEY = "undo"
# The meta kind of a chat verdict proposal (soc_ai.webui.chat_manager).
VERDICT_PROPOSAL = "verdict_proposal"
_NEEDS_MORE_INFO = "needs_more_info"

# A verdict in the words of a sentence: "This replaces the <words> that ...".
_VERDICT_WORDS = {
    "true_positive": "true positive",
    "false_positive": "false positive",
    "needs_more_info": "needs more info verdict",
}
LINE_ANALYST = "This replaces the {verdict} that {who} set on {when}."
LINE_ANALYST_NO_TIME = "This replaces the {verdict} that {who} set."
LINE_OTHER = "This replaces the {verdict} that {who} set on {when} in investigation {inv}."
LINE_OTHER_NO_TIME = "This replaces the {verdict} that {who} set in investigation {inv}."
LINE_MODEL_TP = "This replaces the true positive that soc-ai found on {when}."
LINE_MODEL_TP_NO_TIME = "This replaces the true positive that soc-ai found."
# A change of a false positive of the model. The card of a true positive over
# a false positive of the model showed no warning (range test of 2026-12-21,
# CHAT2-14).
LINE_MODEL_FP = "This replaces the false positive that soc-ai found on {when}."
LINE_MODEL_FP_NO_TIME = "This replaces the false positive that soc-ai found."
LINE_NEEDS_YOU = "This takes the investigation out of Needs you."
# The line of a read that failed. The card then has no key, and the console
# offers no Apply.
LINE_NO_READ = "soc-ai could not read the investigation. Read the card again before you apply."
# The line of a card on an investigation that a newer investigation replaced,
# and the hint of the refusal of its apply. The card has no key either.
# The line of an applied card that a later verdict replaced. The card then
# offers no Undo: the undo would answer ``verdict_changed`` each time.
LINE_REPLACED = "A later verdict replaced this verdict. Set the verdict on the investigation page."
LINE_SUPERSEDED = (
    "Investigation {inv} replaced this one. Ask for a verdict in the chat of that investigation."
)

# The words of an executed action in the refusal of an undo, by tool name.
_ACTION_WORDS = {
    "ack_alert": "the action Acknowledge",
    "escalate_to_case": "the action Escalate to case",
    "add_case_comment": "the action Add comment",
}
HINT_EXECUTED = (
    "An operator executed {action} after this verdict. An undo cannot take back a write to "
    "Security Onion, so soc-ai changed nothing. Set the verdict on the investigation page."
)
HINT_CHANGED = (
    "The verdict changed after this apply, so soc-ai changed nothing. "
    "Set the verdict on the investigation page."
)
HINT_CLEARED = (
    "An operator cleared this investigation from Needs you after this verdict, so soc-ai "
    "changed nothing. Set the verdict on the investigation page."
)


@dataclass(frozen=True)
class CardRead:
    """The warning of one card and the key of the read that gave it."""

    lines: tuple[str, ...]
    key: str


def _when(value: Any) -> str | None:
    """A time as "2026-12-19 10:03 UTC", or None. A naive time is UTC."""
    at = value
    if isinstance(at, str):
        try:
            at = datetime.fromisoformat(at.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(at, datetime):
        return None
    if at.tzinfo is not None:
        at = at.astimezone(UTC)
    return at.strftime("%Y-%m-%d %H:%M UTC")


def _verdict_words(verdict: Any) -> str:
    return _VERDICT_WORDS.get(str(verdict or ""), "verdict")


def _who(value: Any) -> str:
    """The actor of a resolution. The server wrote it from the caller of the request."""
    return str(value) if isinstance(value, str) and value else "an operator"


def _analyst_line(verdict: Any, resolution: Mapping[str, Any]) -> str:
    when = _when(resolution.get("resolved_at"))
    words = {"verdict": _verdict_words(verdict), "who": _who(resolution.get("resolved_by"))}
    return (LINE_ANALYST if when else LINE_ANALYST_NO_TIME).format(when=when, **words)


async def proposal_actions(
    db: Any, inv_id: str, proposal: Mapping[str, Any]
) -> list[dict[str, Any]] | None:
    """The recommended actions that an apply of ``proposal`` writes, or None for none.

    A proposal is model text too. A comment that it recommends needs a case
    that this investigation opened, like a comment in a report. The apply and
    the warning read the same list.
    """
    from soc_ai.api.webui.routes_actions import _observed_case_id  # noqa: PLC0415 - route cycle

    actions = proposal.get("recommended_actions")
    if not isinstance(actions, list):
        return None
    got = await inv_svc.get_with_events(db, inv_id)
    opened = _observed_case_id(list(got[1])) if got is not None else None
    kept, _dropped = drop_case_comments_without_a_case(actions, case_open=bool(opened))
    return list(kept)


async def waits_in_needs_you(db: Any, inv: Investigation, *, state: Any) -> bool:
    """Whether Needs you holds the investigation now, by the two rules of the queue.

    A needs more info verdict waits by :func:`inv_svc.waits_unsettled`. A true
    positive waits by the SQL half of
    :func:`soc_ai.api.webui.routes_meta.needs_you_runs` and its Python half,
    :func:`soc_ai.api.webui.routes_meta.waiting_of`.
    """
    from soc_ai.api.webui import routes_meta  # noqa: PLC0415 - route cycle

    if inv.verdict == _NEEDS_MORE_INFO:
        return await inv_svc.waits_unsettled(db, inv.id)
    if inv.verdict != action_rules.WAITING_VERDICT:
        return False
    row = await db.scalar(
        select(Investigation).where(Investigation.id == inv.id, *routes_meta._needs_you_sql())
    )
    if row is None:
        return False
    return inv.id in await routes_meta.waiting_of(db, [row], state=state)


def _after_apply(inv: Investigation, verdict: str, actions: list[dict[str, Any]] | None) -> Any:
    """A copy of the row in the state after the apply, outside the session.

    The copy holds the verdict, the resolution and the actions that
    :func:`inv_svc.resolve` writes. It is no row of the store: the Python half
    of the Needs you rule reads it, and nothing writes it.
    """
    values = {attr.key: getattr(inv, attr.key) for attr in sa_inspect(Investigation).column_attrs}
    report = dict(inv.report or {})
    report["resolution"] = {
        "original_verdict": inv.verdict,
        "resolved_via": "chat",
        "resolved_by": "",
        "resolved_at": datetime.now(UTC).replace(tzinfo=None).isoformat(),
    }
    if actions is not None:
        report["recommended_actions"] = actions
    values.update(verdict=verdict, report=report, is_fallback=is_pipeline_fallback(report))
    return Investigation(**values)


async def _waits_after(
    db: Any, inv: Investigation, verdict: str, proposal: Mapping[str, Any], *, state: Any
) -> bool:
    """Whether Needs you holds the investigation after an apply of ``proposal``.

    Each rule of the queue has terms that read the verdict and the fallback
    flag, and terms that read neither. The second set reads the stored row,
    because the apply does not change it. The first set reads the state after
    the apply (:func:`_after_apply`), and so does the analyst verdict of the
    alert that the rules of the actions read (:func:`_analyst_after`). A
    false positive waits by no rule.
    """
    from soc_ai.api.webui import routes_meta  # noqa: PLC0415 - route cycle

    if verdict not in (_NEEDS_MORE_INFO, action_rules.WAITING_VERDICT):
        return False
    after = _after_apply(inv, verdict, await proposal_actions(db, inv.id, proposal))
    if after.is_fallback:
        return False
    archive = archived_cond(Investigation, "exclude")
    stable = [
        Investigation.id == inv.id,
        not_(inv_svc.superseded_sql()),
        inv_svc.not_backtest(),
        *([archive] if archive is not None else []),
    ]
    if verdict == _NEEDS_MORE_INFO:
        # inv_svc.waits_unsettled_sql: no clear of Needs you holds the row.
        cleared = (after.report or {}).get(inv_svc.NEEDS_YOU_CLEARED_KEY)
        if isinstance(cleared, dict) and cleared.get("at") is not None:
            return False
        return await db.scalar(select(Investigation.id).where(*stable)) is not None
    # routes_meta._needs_you_sql, with the terms of the verdict and the fallback left out.
    found = await db.scalar(
        select(Investigation.id).where(
            *stable,
            # The apply is a verdict of a person, so it counts on a failed run too.
            Investigation.status != "running",
            Investigation.is_synth_eval.isnot(True),
            not_(campaign_svc.held_sql()),
        )
    )
    if found is None:
        return False
    return inv.id in await routes_meta.waiting_after(
        db, [after], state=state, analyst=_analyst_after(after, verdict)
    )


def _analyst_after(after: Any, verdict: str) -> dict[str, inv_svc.AnalystVerdict]:
    """The analyst verdict of the alert after an apply: the verdict of the apply.

    An apply is an analyst verdict, and the newest one of the alert stands
    (:func:`inv_svc.analyst_verdicts_for_alerts`). The rules of the actions
    read it (:func:`action_rules.analyst_decided`). The store still holds the
    verdict that the apply replaces, so the read of the state after the
    apply passes this one over it. An analyst needs more info over a true
    positive blocked the Escalate in the read, and the line said that the
    investigation left Needs you while it stayed (review of round 2,
    finding 4).
    """
    if not after.alert_es_id or inv_svc.is_hunt_subject(after):
        return {}
    resolution = (after.report or {}).get("resolution") or {}
    return {
        after.alert_es_id: inv_svc.AnalystVerdict(
            investigation_id=after.id,
            alert_es_id=after.alert_es_id,
            verdict=verdict,
            resolved_via="chat",
            resolved_by=resolution.get("resolved_by") or None,
            resolved_at=resolution.get("resolved_at"),
            rationale=after.rationale,
        )
    }


async def superseded_by(db: Any, inv: Investigation) -> str | None:
    """The id of the newer investigation that replaced ``inv``, or None.

    The rule of the detail page and of the override route
    (:func:`soc_ai.api.webui.routes_investigations.superseding_run_id`). The
    page locks every write on a replaced investigation, and the override
    refuses it. An apply on it made an analyst verdict stand for the alert
    over the verdict of the newer investigation, so the apply refuses it too.
    """
    from soc_ai.api.webui.routes_investigations import (  # noqa: PLC0415 - route cycle
        superseding_run_id,
    )

    return await superseding_run_id(db, inv)


async def _standing(db: Any, inv: Investigation) -> inv_svc.AnalystVerdict | None:
    """The analyst verdict of the alert over each of its investigations, or None."""
    if not inv.alert_es_id or inv_svc.is_hunt_subject(inv):
        return None
    found = await inv_svc.analyst_verdicts_for_alerts(db, [inv.alert_es_id])
    return found.get(inv.alert_es_id)


async def card_read(
    db: Any, inv: Investigation, proposal: Mapping[str, Any], *, state: Any
) -> CardRead:
    """The warning of a card before the press, from the store only.

    One line for each loss of the press:

    * the verdict of this investigation that an analyst set, by a chat apply
      or on the page, with the name and the time of the resolution;
    * else a true positive or a false positive of the model, with the time of
      the investigation;
    * the newest analyst verdict of the alert when it is on another
      investigation: an apply is an analyst verdict, and the newest one of
      the alert stands (:func:`inv_svc.analyst_verdicts_for_alerts`);
    * the investigation leaves Needs you.

    The key hashes the verdict, the confidence, the resolution, the analyst
    verdict of the alert and the lines. A change of any of them after the read
    changes the key.
    """
    proposed = str(proposal.get("verdict") or "")
    current = inv.verdict
    lines: list[str] = []
    own = inv_svc.analyst_resolution(inv)
    if proposed != current:
        if own is not None:
            lines.append(_analyst_line(current, own))
        elif current == action_rules.WAITING_VERDICT:
            when = _when(inv.finished_at)
            lines.append(LINE_MODEL_TP.format(when=when) if when else LINE_MODEL_TP_NO_TIME)
        elif current == "false_positive":
            when = _when(inv.finished_at)
            lines.append(LINE_MODEL_FP.format(when=when) if when else LINE_MODEL_FP_NO_TIME)
    standing = await _standing(db, inv)
    other = standing is not None and standing.investigation_id != inv.id
    if standing is not None and other and standing.verdict != proposed:
        when = _when(standing.resolved_at)
        words = {
            "verdict": _verdict_words(standing.verdict),
            "who": _who(standing.resolved_by),
            "inv": standing.investigation_id,
        }
        lines.append((LINE_OTHER if when else LINE_OTHER_NO_TIME).format(when=when, **words))
    if await waits_in_needs_you(db, inv, state=state) and not await _waits_after(
        db, inv, proposed, proposal, state=state
    ):
        lines.append(LINE_NEEDS_YOU)
    report = inv.report if isinstance(inv.report, dict) else {}
    basis = [
        current,
        inv.confidence,
        report.get("resolution"),
        (standing.investigation_id, standing.verdict, standing.resolved_at) if standing else None,
        lines,
    ]
    digest = hashlib.sha256(json.dumps(basis, sort_keys=True, default=str).encode()).hexdigest()
    return CardRead(lines=tuple(lines), key=digest[:32])


def may_undo(undo: Mapping[str, Any], caller: Caller, settings: Any) -> bool:
    """Whether ``caller`` can undo the apply of ``undo``: the presser or an admin.

    The caller needs a session, or the open posture of the app
    (:func:`soc_ai.webui.chat_actions.propose.may_press`). A bearer token
    cannot undo. With ``api_auth_required`` off every caller is ``anonymous``,
    and so is the presser.
    """
    if not may_press(caller, settings):
        return False
    if caller.role == "admin":
        return True
    by = undo.get("by")
    return isinstance(by, str) and owner_key(by) == owner_key(caller.username)


def undo_fields(meta: Mapping[str, Any], reader: Caller | None, settings: Any) -> dict[str, Any]:
    """The fields of the Undo of a card on the wire, for one reader.

    ``appliedBy`` and ``appliedAt`` name the press. ``undoneBy`` and
    ``undoneAt`` name the undo. ``undoToken`` reaches only a reader that can
    undo (:func:`may_undo`), and only before the undo.
    """
    undo = meta.get(UNDO_KEY)
    if not meta.get("applied") or not isinstance(undo, Mapping):
        return {}
    out: dict[str, Any] = {"appliedBy": undo.get("by"), "appliedAt": undo.get("at")}
    done = undo.get("done")
    if isinstance(done, Mapping):
        out["undoneBy"] = done.get("by")
        out["undoneAt"] = done.get("at")
    elif reader is not None and may_undo(undo, reader, settings):
        token = undo.get("token")
        out["undoToken"] = token if isinstance(token, str) and token else None
    return out


def clear_id(inv: Investigation) -> str | None:
    """The id of the clear of Needs you that the report holds, or None.

    The apply stores it in the undo record, and :func:`undo_refusal` compares
    it with the clear that the report holds at the undo.
    """
    report = inv.report if isinstance(inv.report, dict) else {}
    record = report.get(inv_svc.NEEDS_YOU_CLEARED_KEY)
    found = record.get("id") if isinstance(record, Mapping) else None
    return str(found) if found else None


def replaced(inv: Investigation, message_id: int, meta: Mapping[str, Any]) -> bool:
    """Whether the verdict or the resolution of ``inv`` is no longer the one of this apply.

    An override or another apply came after the apply of message ``message_id``.
    """
    proposal = meta.get("proposal")
    applied = proposal.get("verdict") if isinstance(proposal, Mapping) else None
    report = inv.report if isinstance(inv.report, dict) else {}
    resolution = report.get("resolution")
    return (
        inv.verdict != applied
        or not isinstance(resolution, Mapping)
        or resolution.get("resolved_via") != "chat"
        or resolution.get("source_message_id") != message_id
    )


async def undo_refusal(
    db: Any, inv: Investigation, message_id: int, meta: Mapping[str, Any]
) -> tuple[str, str] | None:
    """Why the undo of an apply cannot go, as ``(reason, hint)``, or None.

    ``verdict_changed``: the verdict or the resolution of the investigation is
    no longer the one that this apply wrote. An override or another apply came
    after it, and an undo would remove that later decision.

    ``needs_you_cleared``: an operator cleared the investigation from Needs
    you after the apply. The clear is a later decision, and the clear of a
    true positive dismissed its actions. An undo restored a verdict that then
    did not wait in Needs you, and the console could not put it back. The
    apply stores the id of the clear that stood before it (``cleared``), so a
    clear that the earlier state held does not count.

    ``action_executed``: an operator executed an action of the investigation
    after the apply. The write to Security Onion stays, so the verdict stays.
    A failed execution changed nothing in Security Onion, and does not count.
    """
    undo = meta.get(UNDO_KEY)
    if replaced(inv, message_id, meta):
        return "verdict_changed", HINT_CHANGED
    earlier = undo.get("cleared") if isinstance(undo, Mapping) else None
    if (now := clear_id(inv)) is not None and now != earlier:
        return "needs_you_cleared", HINT_CLEARED
    after = undo.get("sequence") if isinstance(undo, Mapping) else None
    events: Sequence[InvestigationEvent] = (
        await db.scalars(
            select(InvestigationEvent)
            .where(
                InvestigationEvent.investigation_id == inv.id,
                InvestigationEvent.kind == "action_executed",
                InvestigationEvent.sequence > (after if isinstance(after, int) else 0),
            )
            .order_by(InvestigationEvent.sequence)
        )
    ).all()
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if payload.get("success"):
            words = _ACTION_WORDS.get(str(payload.get("tool_name") or ""), "an action")
            return "action_executed", HINT_EXECUTED.format(action=words)
    return None


def _open_card(meta: Mapping[str, Any]) -> bool:
    """A verdict card that passed the gate and waits for its press."""
    return (
        meta.get("kind") == VERDICT_PROPOSAL
        and not meta.get("applied")
        and meta.get("validation") == "pass"
    )


async def decorate(
    db: Any,
    inv: Investigation,
    rows: Sequence[Any],
    out: Sequence[Any],
    *,
    reader: Caller | None,
    state: Any,
) -> None:
    """Add the warning, its key and the Undo to each verdict card of a thread.

    ``rows`` are the stored messages and ``out`` their wire form, in the same
    order. An open card that passed the gate gets ``warning`` and
    ``verdictState``. An applied card gets the fields of :func:`undo_fields`.
    An applied card that a later verdict replaced (:func:`replaced`) gets the
    line ``LINE_REPLACED`` and no undo token: its Undo would refuse each time
    (dogfood round 2, U-5). A read that fails gives one line and no key, so the console offers no
    Apply. So does a card on an investigation that a newer investigation
    replaced (:func:`superseded_by`): its line names the newer one.
    """
    settings = getattr(state, "settings", None)
    reads: dict[str, CardRead | None] = {}
    metas = [row.meta if isinstance(row.meta, dict) else {} for row in rows]
    newer: str | None = None
    failed = False
    if any(_open_card(meta) for meta in metas):
        try:
            newer = await superseded_by(db, inv)
        except Exception:  # each open card states the failure, and offers no Apply
            _LOGGER.warning("verdict card: the read failed for %s", inv.id, exc_info=True)
            failed = True
    for row, meta, message in zip(rows, metas, out, strict=True):
        if meta.get("kind") != VERDICT_PROPOSAL:
            continue
        if meta.get("applied"):
            fields = undo_fields(meta, reader, settings)
            for name, value in fields.items():
                setattr(message, name, value)
            if "appliedBy" in fields and "undoneAt" not in fields and replaced(inv, row.id, meta):
                message.undoToken = None
                message.warning = [LINE_REPLACED]
            continue
        if not _open_card(meta):
            continue
        if failed or newer:
            message.warning = [LINE_SUPERSEDED.format(inv=newer) if newer else LINE_NO_READ]
            message.verdictState = None
            continue
        raw = meta.get("proposal")
        proposal: dict[str, Any] = raw if isinstance(raw, dict) else {}
        cache_key = json.dumps(
            [proposal.get("verdict"), proposal.get("recommended_actions")],
            sort_keys=True,
            default=str,
        )
        if cache_key not in reads:
            try:
                reads[cache_key] = await card_read(db, inv, proposal, state=state)
            except Exception:  # the card states the failure, and offers no Apply
                _LOGGER.warning("verdict card: the read failed for %s", inv.id, exc_info=True)
                reads[cache_key] = None
        read = reads[cache_key]
        message.warning = list(read.lines) if read is not None else [LINE_NO_READ]
        message.verdictState = read.key if read is not None else None


__all__ = [
    "UNDO_KEY",
    "CardRead",
    "card_read",
    "clear_id",
    "decorate",
    "may_undo",
    "proposal_actions",
    "replaced",
    "superseded_by",
    "undo_fields",
    "undo_refusal",
    "waits_in_needs_you",
]
