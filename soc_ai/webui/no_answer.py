"""An escalate that Security Onion did not answer: the hold, the look and the words.

An escalate creates a case and then attaches the alert to it. Security Onion
can take either request and lose the answer: a timeout, a 5xx of a proxy, or
a 200 with an empty body. The case can then exist, and soc-ai cannot tell.

The ledger claim names the case and holds the alert for the settling window
(:func:`soc_ai.store.escalations.hold_no_answer`). A press in that time opens
no case and states where to look. After the window, a press that would open a
new case looks for the case of the earlier press first (:func:`lost_cases`),
by its number or by its title. An open case that does not hold the alert keeps
the press from a new case.
A create with no answer leaves no case link, because the attach never went
out, so the case links alone cannot show that case.

Both escalates read this module: the escalate of an investigation and the
escalate of a group. So does the one-claim check of the Status page.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from soc_ai.config import Settings
from soc_ai.so_client.elastic import ElasticClient
from soc_ai.so_client.models import CaseReadError, SoCase
from soc_ai.store import escalations as esc_svc
from soc_ai.tools.query_cases import query_cases

_LOGGER = logging.getLogger(__name__)

# How many cases one look reads. More cases in the time of the press make the
# look incomplete, and an incomplete look opens no case.
_LOOK_LIMIT = 1000

# The clocks of soc-ai and of Security Onion can differ by this much.
_CLOCK_SKEW = timedelta(minutes=5)

_CLOSED = "closed"

# The start of the description of a case that a group escalate opens, and the
# start of its last line. The ids after it say which alerts the create was for.
_CASE_TEXT = "Escalated from soc-ai: "
_ALERTS_LINE = "Alerts: "


@dataclass(frozen=True)
class HeldClaim:
    """One alert that an earlier escalate with no answer keeps from a new case."""

    alert_id: str
    # The title of the case that the earlier escalate asked for.
    title: str
    # The case whose attach got no answer. None when the create got no answer.
    case_id: str | None = None
    # The open case that soc-ai found after the hold ended, by its title or by
    # ``case_id``. It does not hold the alert.
    found_case_id: str | None = None
    # True when only the title and the time match ``found_case_id``. The case can
    # then be for other machines, so soc-ai writes nothing on it.
    found_by_title: bool = False
    # When the hold of the claim ends, in UTC.
    held_until: datetime | None = None


@dataclass(frozen=True)
class LostCase:
    """The open case that a claim with no answer can have opened (:func:`lost_cases`)."""

    case_id: str
    # False when the claim holds the number of the case, or when the case names
    # the alert of the claim (:func:`group_case_text`).
    by_title: bool


def held_claim(alert_id: str, claim: esc_svc.OpenClaim) -> HeldClaim:
    """The held alert of a claim that the ledger marks as "no answer"."""
    return HeldClaim(
        alert_id=alert_id,
        title=claim.no_answer_title or "",
        case_id=claim.no_answer_case_id,
        held_until=_utc(claim.claimed_at) + esc_svc.SETTLING if claim.claimed_at else None,
    )


def _minutes() -> int:
    return int(esc_svc.SETTLING.total_seconds() // 60)


def look_for(title: str) -> str:
    """Where the analyst looks for a case that soc-ai cannot name by its id."""
    return f'Look in the Cases page of Security Onion for the title "{title}".'


def hold_sentence() -> str:
    """How long the hold of the alert lasts."""
    return f"soc-ai opens no other case for this alert for {_minutes()} minutes."


def unconfirmed_create_sentence(title: str) -> str:
    """What follows the fault of a create with no answer, on the card of its press."""
    return f"A case can exist. {look_for(title)} {hold_sentence()}"


def title_match_order(case_id: str) -> str:
    """What to do with a case that only its title matches. It can be for other machines."""
    return (
        f"If case {case_id} is for the same machines, attach the alert to it in Security Onion. "
        "If it is not, open a case for the alert in Security Onion."
    )


def held_sentence(held: HeldClaim) -> str:
    """What a later press states for an alert that an earlier escalate holds."""
    if held.found_case_id and held.found_case_id == held.case_id:
        return (
            f"An earlier escalate opened the case {held.case_id}, and the attach of the alert got "
            f"no answer. Case {held.case_id} is open and does not show the alert. soc-ai opened no "
            f"case. Attach the alert to case {held.case_id} in Security Onion, or close that "
            "case. Then escalate the alert again."
        )
    if held.found_case_id:
        order = (
            title_match_order(held.found_case_id)
            if held.found_by_title
            else f"Attach the alert to case {held.found_case_id} in Security Onion, or close that "
            "case. Then escalate the alert again."
        )
        return (
            f'Security Onion has case {held.found_case_id} with the title "{held.title}". '
            "An earlier escalate of this alert got no answer, and it can have opened that case. "
            f"soc-ai opened no case. {order}"
        )
    if held.case_id:
        return (
            f"An earlier escalate of this alert opened the case {held.case_id}, and the attach of "
            f"the alert got no answer. soc-ai opened no second case. Open case {held.case_id} in "
            "Security Onion to check for the alert."
        )
    return (
        "An earlier escalate of this alert got no answer from Security Onion. A case can exist. "
        f"soc-ai opened no second case. {look_for(held.title)}"
    )


def pair_note(claims: Iterable[HeldClaim]) -> str | None:
    """What the escalate card states of ``claims``, the lost escalates of its pair.

    The claims are of other alerts with the rule and the machines of the card.
    The press of the card still opens a case. None for no claim.
    """
    same = "an earlier escalate on the same machines"
    facts: list[str] = []
    for claim in claims:
        if claim.found_case_id and claim.found_by_title:
            facts.append(
                f"Case {claim.found_case_id} is open in Security Onion. soc-ai matched it to "
                f"{same} by its title only."
            )
        elif claim.case_id:
            facts.append(
                f"An{same[2:]} opened the case {claim.case_id}, and the attach of its alert got no "
                "answer."
            )
        elif claim.found_case_id:
            facts.append(f"An{same[2:]} got no answer. Its case {claim.found_case_id} is open.")
        elif claim.held_until is None:
            facts.append(f"An{same[2:]} has no result yet.")
        else:
            facts.append(
                f"Security Onion did not confirm the case of {same}. A case can exist. "
                f"{look_for(claim.title)}"
            )
    if not facts:
        return None
    return " ".join([*dict.fromkeys(facts), "This press opens a case of its own."])


def _hold_end(claim: esc_svc.OpenClaim) -> datetime | None:
    """The first full minute at or after the end of the hold of ``claim``, in UTC.

    The card prints the minute alone. The minute before the end is a time at
    which the server still refuses the press.
    """
    if claim.claimed_at is None:
        return None
    end = _utc(claim.claimed_at) + esc_svc.SETTLING
    minute = end.replace(second=0, microsecond=0)
    return minute if minute == end else minute + timedelta(minutes=1)


def _held_until(claim: esc_svc.OpenClaim) -> str:
    """The minute when the hold of ``claim`` ends, as the last words of a sentence."""
    end = _hold_end(claim)
    return f" until {end:%H:%M} UTC" if end is not None else ""


def claim_note(claim: esc_svc.OpenClaim, *, ledger: bool = False) -> str | None:
    """What the escalate card states before a press, from the claim of the alert.

    The case number of an attach with no answer stood on the card of its
    press only. A reload dropped it, and the press after the hold opened a
    second case and named no first one (audit 2026-12-22, walk-held-flows-6).
    None for a claim whose press got an answer.

    ``ledger`` is True for the row of the Status page. The row says
    "Escalation sent 2 minutes ago." before the note, so the note speaks of
    that escalate and names no earlier one.
    """
    if not claim.no_answer:
        return None
    if claim.no_answer_case_id:
        case_id = claim.no_answer_case_id
        parts = [
            f"{'Security Onion' if ledger else 'An earlier escalate'} opened the case {case_id}, "
            "and the attach of the alert got no answer."
        ]
        parts.append(
            f"Open case {case_id} in Security Onion to check for the alert. "
            f"soc-ai opens no second case{_held_until(claim)}."
            if claim.in_flight
            else f"Attach the alert to case {case_id} in Security Onion, or close that case. "
            f"soc-ai opens no other case for the alert while case {case_id} is open."
        )
        return " ".join(parts)
    lost = (
        "Security Onion did not answer it."
        if ledger
        else "An earlier escalate got no answer from Security Onion."
    )
    parts = [f"{lost} A case can exist."]
    parts.append(look_for(claim.no_answer_title or ""))
    parts.append(
        f"soc-ai opens no second case{_held_until(claim)}."
        if claim.in_flight
        else "The next escalate searches for that case first."
    )
    return " ".join(parts)


async def note_for_alert(db_sessionmaker: Any, alert_id: str) -> tuple[str | None, datetime | None]:
    """:func:`claim_note` of one alert, and the end of its hold, in UTC. Best effort.

    The end is None when no claim holds the alert now.
    """
    if not alert_id:
        return None, None
    now = datetime.now(UTC).replace(tzinfo=None)
    try:
        async with db_sessionmaker() as db:
            claim = (await esc_svc.open_claims(db, [alert_id], now=now)).get(alert_id)
    except Exception:
        _LOGGER.warning("escalate: the claim of alert %s was not read", alert_id, exc_info=True)
        return None, None
    if claim is None:
        return None, None
    held = claim.no_answer and claim.in_flight
    return claim_note(claim), _hold_end(claim) if held else None


def _utc(at: datetime) -> datetime:
    return at if at.tzinfo is not None else at.replace(tzinfo=UTC)


def _window(claimed_at: datetime | None) -> tuple[datetime, datetime]:
    """The time in which the case of a press at ``claimed_at`` can have been created."""
    if claimed_at is None:
        raise ValueError("the claim has no time, so its case cannot be looked for")
    start = _utc(claimed_at)
    return start - _CLOCK_SKEW, start + esc_svc.SETTLING + _CLOCK_SKEW


def _merged(windows: Iterable[tuple[datetime, datetime]]) -> list[tuple[datetime, datetime]]:
    """``windows`` with each overlap joined. The claims of one press give one window."""
    out: list[tuple[datetime, datetime]] = []
    for start, end in sorted(windows):
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def _readable(read: Iterable[SoCase | CaseReadError]) -> list[SoCase]:
    """The cases of a read. Raises for a case document that soc-ai cannot read."""
    out: list[SoCase] = []
    for case in read:
        if not isinstance(case, SoCase):
            raise ValueError(f"the case document {case.id} is not readable: {case.reason}")
        out.append(case)
    return out


def _is_open(case: SoCase) -> bool:
    return case.status.strip().lower() != _CLOSED


def group_case_text(subject: str, alert_ids: Iterable[str]) -> str:
    """The description of the case of a group escalate. Its last line names the alerts.

    Each pair of a group escalate asks for a case with the same title, and in
    the same second. When the creates get no answer, that line says which case
    belongs to which alerts.
    """
    return f"{_CASE_TEXT}{subject}\n{_ALERTS_LINE}{', '.join(alert_ids)}"


def _named_alerts(case: SoCase) -> frozenset[str]:
    """The alerts that :func:`group_case_text` names on ``case``. Empty for any other text.

    A model can write a line with the same first word, so the start counts too.
    """
    text = (case.description or "").strip()
    lines = [line.strip() for line in text.splitlines()] if text.startswith(_CASE_TEXT) else []
    named = [line for line in lines if line.startswith(_ALERTS_LINE)]
    if not named:
        return frozenset()
    ids = named[-1].removeprefix(_ALERTS_LINE).split(",")
    return frozenset(i.strip() for i in ids if i.strip())


async def _cases_created(
    elastic: ElasticClient, settings: Settings, windows: Iterable[tuple[datetime, datetime]]
) -> list[SoCase]:
    """Each case created in ``windows``. Raises when the read is not complete.

    The read takes no title. A search by the words of the title read the 100
    newest matches, and one shared word is a match, so newer cases hid the
    lost case (audit 2026-12-22, S-escalate-1).
    """
    found: dict[str, SoCase] = {}
    for window in _merged(windows):
        read = await query_cases(
            "*",
            elastic=elastic,
            settings=settings,
            max_results=_LOOK_LIMIT,
            require_complete=True,
            created_between=window,
        )
        found.update((case.id, case) for case in _readable(read))
    return list(found.values())


async def shown_cases(
    elastic: ElasticClient, settings: Settings, case_ids: Iterable[str]
) -> dict[str, bool]:
    """The cases of ``case_ids`` that Security Onion shows, and whether each is open.

    A case that is absent is gone, or the case index did not refresh since its
    create. Raises for a partial read.
    """
    read = await query_cases(
        "*",
        elastic=elastic,
        settings=settings,
        max_results=_LOOK_LIMIT,
        require_complete=True,
        case_ids=sorted(set(case_ids)),
    )
    return {case.id: _is_open(case) for case in _readable(read)}


async def _known_open(
    elastic: ElasticClient, settings: Settings, claims: Mapping[str, esc_svc.OpenClaim]
) -> dict[str, str]:
    """The open case of each claim whose attach got no answer, by alert id.

    soc-ai knows the number of such a case, so it reads the case itself. The
    press after the hold opened a second case while the first one was open
    (audit 2026-12-22, S-escalate-2). A case that is closed or that Security
    Onion no longer holds keeps back no alert.
    """
    known = {a: c.no_answer_case_id for a, c in claims.items() if c.no_answer_case_id}
    if not known:
        return {}
    shown = await shown_cases(elastic, settings, known.values())
    return {alert_id: case_id for alert_id, case_id in known.items() if shown.get(case_id)}


def _can_be(case: SoCase, title: str, claimed_at: datetime | None) -> bool:
    """Whether ``case`` can be the lost case of a press at ``claimed_at``.

    A closed case does not count, so the analyst can close a lost case and
    escalate again. A case with no readable creation time counts.
    """
    if case.title.strip() != title.strip() or not _is_open(case):
        return False
    if case.created is None or claimed_at is None:
        return True
    start, end = _window(claimed_at)
    return start <= _utc(case.created) <= end


async def lost_cases(
    db_sessionmaker: Any,
    elastic: ElasticClient,
    settings: Settings,
    claims: Mapping[str, esc_svc.OpenClaim],
) -> dict[str, LostCase]:
    """The open case that each claim of ``claims`` can have opened, by alert id.

    The caller found no case link for the alerts. A claim whose attach got no
    answer names its case (:func:`_known_open`). For a claim whose create got
    no answer, the read takes the cases created in the time of the press
    (:func:`_cases_created`).

    A case that names its alerts (:func:`group_case_text`) answers the claims of
    those alerts and no other claim. It does so also when an alert that a
    person attached already names it. For each other case the title is
    compared. Such a case answers the claims of one create: they have one title
    and one claim time (:func:`soc_ai.store.escalations.start_create`). A case
    that another claim names is the case of that claim. A person can open a case
    for other machines with the same title, so the answer marks a case that only
    its title matches (:attr:`LostCase.by_title`). No caller writes on it.

    A read that fails, a partial read, a read over the limit and a case
    document that soc-ai cannot read all raise. The caller then opens no case,
    because "not found" is no fact.
    """
    known_open = await _known_open(elastic, settings, claims)
    found = {a: LostCase(case_id, by_title=False) for a, case_id in known_open.items()}
    wanted = {a: c for a, c in claims.items() if c.no_answer_title and not c.no_answer_case_id}
    if not wanted:
        return found
    cases = await _cases_created(
        elastic, settings, [_window(claim.claimed_at) for claim in wanted.values()]
    )
    async with db_sessionmaker() as db:
        known = await esc_svc.known_case_ids(db, [c.id for c in cases])
    free: list[SoCase] = []
    for case in cases:
        if named := _named_alerts(case):
            if _is_open(case):
                found.update({a: LostCase(case.id, by_title=False) for a in wanted if a in named})
        elif case.id not in known:
            free.append(case)
    creates: dict[tuple[str, datetime | None], list[str]] = {}
    for alert_id, claim in wanted.items():
        if alert_id in found:
            continue
        creates.setdefault((claim.no_answer_title or "", claim.claimed_at), []).append(alert_id)
    for (title, claimed_at), alert_ids in creates.items():
        match = next((c for c in free if _can_be(c, title, claimed_at)), None)
        if match is not None:
            free.remove(match)
            found.update(dict.fromkeys(alert_ids, LostCase(match.id, by_title=True)))
    return found
