"""What the answer of a group escalate means for the chat card that pressed it.

``POST /alerts/escalate-group`` answers 200 for each press, and its body
states what happened (``EscalateGroupOut``). The chat card read the status
only, so it stated "The change is done." for a case that Security Onion
refused, and for an alert that is on no confirmed case (audit 2026-12-22,
sem-writes-1).

The sentences are the ones of the toast of the Alerts page
(frontend/src/lib/groupWriteMessages.ts). A card is pressed once, so the next
step reads "Ask again" where the toast reads "Press Escalate again".
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any, Literal

from soc_ai.audit.write_health import AUDIT_CHECK, AUDIT_FAILING
from soc_ai.tools.write_exec import GRID_CHECK, SYSTEMIC_AUDIT, SYSTEMIC_GRID
from soc_ai.webui.no_answer import look_for

# done: each alert that the press took is on a case.
# part: some alerts are on a case, and others are not, or soc-ai did not read
#       every alert of the group.
# unconfirmed: no alert is on a confirmed case, and a case can exist.
# failed: no alert is on a case of this press, and one or more need a step.
# unchanged: no alert needed a case.
EscalateOutcome = Literal["done", "part", "unconfirmed", "failed", "unchanged"]

# The words of the toast (READ_INCOMPLETE of groupWriteMessages.ts).
_READ_INCOMPLETE = (
    "soc-ai did not read every alert of this alert group. Some alerts can still be open."
)


def _alerts(n: int) -> str:
    return f"{n:,} {'alert' if n == 1 else 'alerts'}"


def _cases(ids: list[str]) -> str:
    return f"{'case' if len(ids) == 1 else 'cases'} {', '.join(ids)}"


class _Body:
    """The counts and the names of the answer. A wrong type reads as absent."""

    def __init__(self, answer: Mapping[str, Any]) -> None:
        self._answer = answer

    def count(self, key: str) -> int:
        value = self._answer.get(key)
        ok = isinstance(value, int) and not isinstance(value, bool)
        return max(0, value) if ok and isinstance(value, int) else 0

    def names(self, key: str, field: str = "id") -> list[str]:
        value = self._answer.get(key)
        rows = value if isinstance(value, list) else []
        found = [r.get(field) if isinstance(r, Mapping) else r for r in rows]
        return [str(f) for f in found if f]

    def minute(self, key: str) -> str:
        """The time of day of a UTC time, or an empty text."""
        try:
            return f"{datetime.fromisoformat(str(self._answer.get(key))):%H:%M} UTC"
        except ValueError:
            return ""


def is_escalate_answer(answer: Any) -> bool:
    """Whether ``answer`` is the body of a group escalate (``EscalateGroupOut``)."""
    return (
        isinstance(answer, Mapping)
        and isinstance(answer.get("escalated"), int)
        and "already_escalated" in answer
    )


def _failure_sentences(answer: Mapping[str, Any], body: _Body) -> list[str]:
    """The sentences of the alerts that this press tried and put on no confirmed case."""
    out: list[str] = []
    failed = body.count("failed")
    if not failed:
        return out
    out.append(f"The escalation of {_alerts(failed)} failed.")
    if empty := body.names("empty_cases"):
        out.append(f"Security Onion opened the {_cases(empty)} with no alert.")
        out.append("Close or reuse each empty case in Security Onion.")
    unconfirmed = body.names("unconfirmed_cases")
    # One case can wait for more than one alert.
    attaches = body.count("unconfirmed_attaches") or len(unconfirmed)
    if len(unconfirmed) == 1:
        case_id, one = unconfirmed[0], attaches == 1
        what = "alert" if one else "alerts"
        out.append(
            f"Security Onion opened the case {case_id}, and the attach of "
            f"{'the alert' if one else _alerts(attaches)} got no answer. "
            f"Open case {case_id} in Security Onion to check for the {what}."
        )
    elif unconfirmed:
        what = "alerts" if attaches > len(unconfirmed) else "alert"
        out.append(
            f"Security Onion opened {len(unconfirmed)} cases, and the attach of each alert got no "
            f"answer: {', '.join(unconfirmed)}. "
            f"Open each case in Security Onion to check for its {what}."
        )
    creates = body.count("unconfirmed_creates")
    if creates:
        out.append(
            f"Security Onion did not confirm that it opened the case of {_alerts(creates)}. "
            "A case can exist."
        )
        if title := answer.get("case_title"):
            out.append(look_for(str(title)))
    cause = answer.get("failed_cause")
    if cause == SYSTEMIC_AUDIT:
        out.append(f"{AUDIT_FAILING} {AUDIT_CHECK}")
    elif cause == SYSTEMIC_GRID and failed <= creates + attaches:
        out.append(GRID_CHECK)
    elif cause == SYSTEMIC_GRID:
        out.append(f"Security Onion did not accept the escalation. {GRID_CHECK}")
    elif failed > creates + attaches:
        out.append("Ask for the escalation again.")
    return out


def _skip_sentences(body: _Body) -> list[str]:
    """The sentences of the alerts that this press opened no case for."""
    out: list[str] = []
    if on_case := body.count("already_escalated"):
        verb = "is" if on_case == 1 else "are"
        ids = body.names("existing_cases")
        out.append(f"{_alerts(on_case)} {verb} already on a case.")
        if ids:
            # The id comes from the ledger or from the case links of Security
            # Onion, and an alert can have a case with no id here.
            out.append(f"soc-ai found {_cases(ids)}.")
    if acked := body.count("already_acked"):
        out.append(f"{_alerts(acked)} {'is' if acked == 1 else 'are'} already acknowledged.")
    if campaign := body.count("campaign_held"):
        # The campaign opens the one case (panel 1.6.2, M8).
        out.append(f"{_alerts(campaign)} {'is' if campaign == 1 else 'are'} in a campaign.")
        out.extend(body.names("campaigns", "note"))
    if held := body.count("held"):
        out.append(
            f"An earlier escalate of {_alerts(held)} got no answer from Security Onion. "
            f"soc-ai opened no second case for {'it' if held == 1 else 'them'}."
        )
        if ids := body.names("held_cases"):
            what = "alert" if held == 1 else "alerts"
            out.append(f"Open {_cases(ids)} in Security Onion to check for the {what}.")
        found = body.names("found_cases")
        out.extend(
            f"Attach {'its alerts' if held > len(found) else 'the alert'} to case {case_id} in "
            "Security Onion, or close that case. Then escalate again."
            for case_id in found
            if case_id not in body.names("unsure_cases")
        )
        out.extend(look_for(title) for title in body.names("held_titles"))
    if unknown := max(0, body.count("unresolved") - held):
        verb = "has" if unknown == 1 else "have"
        out.append(
            f"{_alerts(unknown)} {verb} an earlier escalate with an unknown outcome. "
            f"soc-ai left {'it' if unknown == 1 else 'them'} alone."
        )
    if unread := body.count("case_unread"):
        ids = body.names("unread_cases")
        them = "it" if unread == 1 else "them"
        what = _cases(ids) if ids else "the earlier cases of the same machines"
        out.append(f"soc-ai could not read {what}. It opened no new case for {_alerts(unread)}.")
        out.append(
            f"Ask again, or attach {them} to {_cases(ids)} in Security Onion."
            if ids
            else f"Ask again for {them}."
        )
    out += _wait_sentences(body)
    out += _unsure_sentences(body)
    if retry := body.count("retry_now"):
        out.append(
            f"The other escalate of {_alerts(retry)} ended with no case id. "
            f"Ask again for {'it' if retry == 1 else 'them'}."
        )
    return out


def _wait_sentences(body: _Body) -> list[str]:
    """The alerts that wait for an earlier escalate on the same machines.

    No read failed, and a press before the end of the hold gives the same
    answer, so the text states the time.
    """
    waits = body.count("case_waits")
    if not waits:
        return []
    none = f"soc-ai opened no new case for {_alerts(waits)}."
    until = body.minute("case_wait_until")
    if not until:
        return [
            f"An earlier escalate on the same machines has no result yet. {none}",
            f"Ask again for {'it' if waits == 1 else 'them'}.",
        ]
    attach = (
        "Attach the alert to that case"
        if waits == 1
        else "Attach each alert to the case of its machines"
    )
    return [
        "Security Onion did not confirm the case of an earlier escalate on the same machines. "
        + none,
        *(look_for(title) for title in body.names("case_wait_titles")),
        f"{attach}, or ask again after {until}.",
    ]


def _unsure_sentences(body: _Body) -> list[str]:
    """The cases that soc-ai matched by their title only, and the alerts with no case for that.

    Such a case can be for other machines, so the text gives no plain order to
    attach an alert to it.
    """
    ids, waits = body.names("unsure_cases"), body.count("case_unsure")
    out = [f"soc-ai opened no new case for {_alerts(waits)}."] if waits else []
    if len(ids) == 1:
        one = waits + body.count("held") == 1
        return [
            *out,
            f"soc-ai matched case {ids[0]} to an earlier escalate by its title only.",
            f"If the case is for the same machines, attach the {'alert' if one else 'alerts'} to "
            "it in Security Onion.",
            f"If it is not, open a case for {'it' if one else 'them'} in Security Onion.",
            f"soc-ai opens none while case {ids[0]} is open.",
        ]
    if ids:
        out += [
            f"soc-ai matched {_cases(ids)} to earlier escalates by their titles only.",
            "Attach each alert to the case of its machines in Security Onion.",
            "If no case is for its machines, open one in Security Onion.",
            "soc-ai opens none while the matched cases are open.",
        ]
    return out


def _done_sentences(body: _Body) -> list[str]:
    """The cases that the press opened, and the open cases that it added alerts to."""
    out: list[str] = []
    escalated, joined = body.count("escalated"), body.count("joined")
    ids = body.names("cases")
    if escalated > joined:
        opened = len(ids) or escalated
        named = f": {', '.join(ids)}" if ids else ""
        out.append(f"soc-ai opened {opened:,} {'case' if opened == 1 else 'cases'}{named}.")
        if escalated - joined > opened:
            holds = "The case holds" if opened == 1 else "The cases hold"
            out.append(f"{holds} {_alerts(escalated - joined)}.")
    if joined:
        out.append(f"soc-ai added {_alerts(joined)} to open {_cases(body.names('joined_cases'))}.")
    return out


def escalate_result(answer: Mapping[str, Any]) -> tuple[EscalateOutcome, str]:
    """The outcome of a group escalate and the sentences that state it."""
    body = _Body(answer)
    escalated, failed = body.count("escalated"), body.count("failed")
    remaining = body.count("remaining")
    unconfirmed = body.count("unconfirmed_creates") + len(body.names("unconfirmed_cases"))
    keys = ("unresolved", "retry_now", "case_unread", "case_waits", "case_unsure")
    waits = sum(body.count(key) for key in keys)
    parts = _done_sentences(body)
    parts += _failure_sentences(answer, body)
    parts += _skip_sentences(body)
    if not escalated and not unconfirmed and not body.names("empty_cases"):
        parts.append("soc-ai opened no case.")
    if remaining:
        verb = "is" if remaining == 1 else "are"
        parts.append(f"{_alerts(remaining)} {verb} left. Ask again for the rest.")
    # A part of the grid did not answer the read of the group, so other alerts
    # can wait for a case (``EscalateGroupOut.read_incomplete``).
    incomplete = answer.get("read_incomplete") is True
    if incomplete:
        parts.append(_READ_INCOMPLETE)
    outcome: EscalateOutcome
    if escalated:
        outcome = "part" if failed or waits or remaining or incomplete else "done"
    elif unconfirmed:
        outcome = "unconfirmed"
    elif failed or waits:
        outcome = "failed"
    else:
        outcome = "unchanged"
    return outcome, " ".join(parts)
