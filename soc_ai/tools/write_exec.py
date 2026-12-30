"""Write-tool execution primitive shared by the HTTP layer and the agent.

:func:`execute_write_tool` is the single audited path through which ANY
SO-mutating tool runs — the web UI's direct actions (ack-group /
escalate-group / apply-recommended-action) and the orchestrator's opt-in
auto-ack all call it. It lives here — below both the api and agent
packages — so the agent never has to import the HTTP layer to write an ack.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any, Final
from uuid import uuid4

import elastic_transport
import httpx

from soc_ai.audit.logger import AuditLogger, AuditWriteError, _saved_event, _stamp_origin
from soc_ai.audit.schemas import AuditEvent
from soc_ai.audit.write_health import AUDIT_CHECK, FAILURE_SENTENCE
from soc_ai.config import Settings
from soc_ai.errors import SoApiError, SoAuthError
from soc_ai.so_client.auth import GENERIC_400_TEXT, ReadOnlyAuth, SoAuthClient, watch_generic_400
from soc_ai.store.audit_outbox import (
    NOT_KNOWN,
    UNCONFIRMED,
    WRITE_ID,
    AuditOutbox,
    StoppedWrite,
    StoppedWrites,
    recorded_after,
)
from soc_ai.tools._registry import get_tool
from soc_ai.tools.escalate_to_case import never_sent, refused_before_a_case

_LOGGER = logging.getLogger(__name__)

# The tools a report may recommend, and the only names the execute route takes
# from a recommended action.
WRITE_TOOLS = frozenset({"ack_alert", "escalate_to_case", "add_case_comment"})

# The write the execute route makes for a promoted hunt finding: a case built
# from the stored finding (soc_ai.tools.escalate_to_case.open_finding_case).
# Deliberately NOT in WRITE_TOOLS. That set is what a recommended action may
# name, and every argument of this tool is a write target (the alerts to
# attach) that must come from the stored finding. A report or a chat proposal
# that names this tool is refused as "not a write" before any argument is read.
FINDING_CASE_TOOL: Final = "open_finding_case"

# The write of "Open one case" on a campaign: one case built from the stored
# campaign (soc_ai.tools.escalate_to_case.open_campaign_case). Not in
# WRITE_TOOLS for the same reason as FINDING_CASE_TOOL: the alerts it attaches
# are a write target that must come from the store.
CAMPAIGN_CASE_TOOL: Final = "open_campaign_case"

# The two writes of a group escalate: one case for the alerts of one rule and
# machine pair, and the attach of more alerts to that case while it is open
# (soc_ai.tools.escalate_to_case). Not in WRITE_TOOLS for the same reason: the
# alerts and the case must come from the scan and from the ledger.
GROUP_CASE_TOOL: Final = "open_group_case"
ATTACH_TOOL: Final = "attach_to_case"

# Everything execute_write_tool will run.
_EXECUTABLE_TOOLS = WRITE_TOOLS | {
    FINDING_CASE_TOOL,
    CAMPAIGN_CASE_TOOL,
    GROUP_CASE_TOOL,
    ATTACH_TOOL,
}

# The head of an error string of execute_write_tool. A write that the audit
# trail stopped has a text of its own (audit_stopped_text), and its cause
# SYSTEMIC_AUDIT tells the callers what happened.
_INVOCATION_FAILED: Final = "tool invocation failed: "

# The two failures of one write that every next write meets too
# (systemic_failure). An unattended loop stops on them.
SYSTEMIC_AUDIT: Final = "audit"
SYSTEMIC_GRID: Final = "grid"

# The HTTP answers of Security Onion that the next write gets too: a session
# that SOC refuses, a role or a session that SOC forbids, a throttle, and the
# answers of a proxy or a manager that is down. A 400 and a 404 belong to one
# alert. SO 3.0 answers 400 for an alert that is acknowledged already, and for
# a filter that matches nothing. A 403 repeats on each press: the walk of
# 2026-12-13 saw "Press Escalate to try again." after 403 for each case of a
# group, because the answer named no cause.
_UNAUTHORIZED: Final = 401
_FORBIDDEN: Final = 403
_TOO_MANY_REQUESTS: Final = 429
_SERVER_ERROR: Final = 500

# The answers of the proxy in front of Security Onion that can follow an
# acknowledge that landed. The attach of a case reads them the same way
# (soc_ai.tools.escalate_to_case).
_PROXY_LOST: Final = frozenset({502, 504})

# The errors that say no answer came from the grid: a transport error of the
# Security Onion client (httpx), a connection error of the Elasticsearch
# client, a timeout, and an error of the socket.
_UNREACHABLE: Final = (
    httpx.TransportError,
    elastic_transport.ConnectionError,
    elastic_transport.ConnectionTimeout,
    TimeoutError,
    OSError,
)

# The links of a cause chain that _no_answer reads.
_CAUSE_LINKS: Final = 5


class WriteError(str):
    """The ``error`` string of :func:`execute_write_tool`, with its cause.

    A ``str``, so each caller keeps the ``(result, error)`` contract and
    renders the text as before. ``cause`` is :data:`SYSTEMIC_AUDIT` or
    :data:`SYSTEMIC_GRID` for a failure that every next write meets too, and
    None for a failure of one write. ``refused`` is True when Security Onion
    answered the write with an error, or did not answer it: the text is then
    the raw answer, for the log, and :func:`refused_text` gives the analyst
    the sentence. ``answered`` is False when no answer came: a transport
    error, a timeout or an error of the socket. A 502 or a 504 of the proxy to
    an acknowledge that left soc-ai is no answer of Security Onion either,
    because the write can have landed. ``sent`` is False when the write never
    left: the login failed, or no connection opened. Such a write changed
    nothing in Security Onion.
    """

    cause: str | None
    refused: bool
    answered: bool
    sent: bool

    def __new__(
        cls,
        text: str,
        cause: str | None = None,
        *,
        refused: bool = False,
        answered: bool = True,
        sent: bool = True,
    ) -> WriteError:
        error = super().__new__(cls, text)
        error.cause = cause
        error.refused = refused
        error.answered = answered
        error.sent = sent
        return error


# The error of a write tool in a context that holds a ReadOnlyAuth.
READ_ONLY_CONTEXT: Final = (
    "This context cannot write to Security Onion. "
    "soc-ai refused the write tool and sent no request."
)

# The next step of a write that Security Onion did not accept or did not
# answer, for a cause that every next write meets too. The console gives the same step
# (frontend/src/lib/writeWords.ts, held by tests/test_audit_one_wording.py).
GRID_CHECK: Final = "Open Status to see the state of Security Onion."

# The sentence of an escalate that found its alert on a case already. The
# toast of a group escalate states the same sentence
# (frontend/src/lib/writeWords.ts, held by tests/test_write_one_wording.py).
NO_SECOND_CASE: Final = "soc-ai opened no second case."

# The word of each write in the sentence of a refused write. The console
# names the group writes with the same words.
_WRITE_WORD: Final = {
    "ack_alert": "acknowledge",
    "escalate_to_case": "escalation",
    "add_case_comment": "comment",
}

# The three case writes make one case each. A case is a thing and not an
# action, so their sentence states the case: "Security Onion did not accept
# the case." and "Try the case again." were weak English (review 2026-12-12,
# round 4).
_CASE_TOOLS: Final = frozenset({FINDING_CASE_TOOL, CAMPAIGN_CASE_TOOL, GROUP_CASE_TOOL})

# The word of each write in the sentence of the GridWriteRecord. For the same
# reason, the record names the write of a case and not the case: "Security
# Onion did not accept a case write at ...".
_RECORD_WORD: Final = {
    **_WRITE_WORD,
    **dict.fromkeys(_CASE_TOOLS, "case write"),
    GROUP_CASE_TOOL: "escalation",
    ATTACH_TOOL: "escalation",
}

# The writes that put an alert on a case for its escalate. A read that finds the
# case of the alert settles each of them (GridWriteRecord.settle).
_ESCALATE_TOOLS: Final = frozenset({"escalate_to_case", GROUP_CASE_TOOL, ATTACH_TOOL})


def _unconfirmed(tool_name: str, error: WriteError) -> bool:
    """Whether a failed write of ``tool_name`` can have taken effect.

    True for a case write that got a 5xx or no answer: the case can exist
    (:func:`refused_before_a_case`). The card and the record then say "did not
    confirm" (review 2026-12-13). True for an escalate by the same rule, and
    for an acknowledge or a comment that got no answer, when the write left
    soc-ai. The record said "did not accept 2 writes" for an acknowledge and
    an escalate that both landed (panel of 1.6.2, F10). Each other failed
    write says "did not accept".
    """
    if tool_name in _CASE_TOOLS:
        return not refused_before_a_case(error)
    if not error.sent:
        return False
    if tool_name == "escalate_to_case":
        return not refused_before_a_case(error)
    return not error.answered


# A write that Security Onion answered with a client error. The generic 400
# is left out for the reason that a case create leaves it out
# (soc_ai.tools.escalate_to_case): Security Onion can store first and then fail.
_REFUSED_RE = re.compile(
    rf"^(?:ack_alert|add_case_comment) returned (?!400: {re.escape(GENERIC_400_TEXT)})4\d\d:"
)


def _can_have_landed(
    tool_name: str, tool_args: Mapping[str, Any], text: str, *, sent: bool, answered: bool
) -> bool:
    """Whether the journal keeps a failed write that an automatic writer meets again.

    True for an acknowledge and for a campaign comment with no clear refusal: a
    5xx and the generic 400 prove nothing. ``sent`` is False only when no
    request of the write can have reached Security Onion.
    """
    if not sent or _REFUSED_RE.match(text):
        return False
    if tool_name == "ack_alert":
        # Any other error with an answer is a fault of soc-ai before the request.
        return not answered or text.startswith("ack_alert returned ")
    return recorded_after(tool_name, tool_args)


def _result_unconfirmed(result: Any) -> bool:
    """Whether a case write came back with no error and with a part that got no answer.

    The create or an attach can still take effect. Such a result closed the
    record as a landed write does (panel of 1.6.2, F10).
    """
    return isinstance(result, dict) and any(
        result.get(key) for key in ("create_unknown", "attach_unknown", "alerts_attach_unknown")
    )


def _case_refused_text(error: WriteError) -> str:
    """The sentence of a case write that Security Onion did not accept or did not answer.

    A 4xx proves that no case exists (:func:`refused_before_a_case`). A 5xx
    and a write with no answer prove nothing, because the create can have
    taken effect. Their sentence claims no refusal: the finding case states
    "A case can exist." after it.
    """
    if not refused_before_a_case(error):
        return f"Security Onion did not confirm that it opened the case. {GRID_CHECK}"
    step = GRID_CHECK if error.cause == SYSTEMIC_GRID else "Try to open the case again."
    return f"Security Onion did not open the case. {step}"


def refused_text(tool_name: str, error: str) -> str:
    """The error of one write as the analyst reads it.

    A write that Security Onion did not accept read as the raw answer, for
    example ``ack_alert returned 500: {"error": "ERROR_ACK_FAILED"}``. It
    named a tool, an HTTP code and a JSON body (review 2026-12-12, round 3).
    The text now has the words of the group writes of the console and the
    next step. The raw answer stays in the log and in the audit record.
    A write that got no answer states that Security Onion did not answer.
    The bulk press states "Security Onion did not answer." for the same
    write, and the Needs you row said "did not accept" beside it (round 2
    dogfood, R2-BAR-10). Any other error keeps its text. The step
    of a failure of one write names no button: the row of Needs you shows
    the same text and has no Retry button. The two case writes state the
    case (:func:`_case_refused_text`).
    """
    if not (isinstance(error, WriteError) and error.refused):
        return error
    if tool_name in _CASE_TOOLS:
        return _case_refused_text(error)
    write = _WRITE_WORD.get(tool_name, "write")
    step = GRID_CHECK if error.cause == SYSTEMIC_GRID else f"Try the {write} again."
    verb = "accept" if error.answered else "answer"
    return f"Security Onion did not {verb} the {write}. {step}"


def _article(word: str) -> str:
    return "an" if word[:1] in "aeiou" else "a"


def _utc_minute(at: datetime) -> str:
    return f"{at.astimezone(UTC):%Y-%m-%d %H:%M} UTC"


# The attribute of app.state that holds the GridWriteRecord.
GRID_RECORD_ATTR: Final = "grid_write_record"


@dataclass(frozen=True)
class _FailedWrite:
    """One write of the :class:`GridWriteRecord`."""

    at: datetime
    tool: str
    # The alerts of the write, for GridWriteRecord.settle. Empty for a write of no alert.
    targets: frozenset[str]
    # Whether the write can have taken effect (_unconfirmed).
    unconfirmed: bool


@dataclass
class GridWriteRecord:
    """The writes that Security Onion did not accept or did not answer. Every time is aware UTC.

    The Security Onion row of the Status page reads it
    (:func:`soc_ai.api.webui.routes_meta._so_leg`). A write that Security Onion
    refused with the grid cause says "Open Status to see the state of
    Security Onion." (:data:`GRID_CHECK`). The health check reads GET
    /api/info, and the API can answer it while it refuses each write. Review
    2026-12-12, round 3, F13: the row then read green "Up" after a manual
    write that Security Onion refused, because only the write pause of
    auto-triage made it degraded.

    Each write path passes the record of app.state to
    :func:`execute_write_tool`, which notes the result of each write. A
    refused write with :data:`SYSTEMIC_GRID` opens the record or counts in
    it. So does a write that got no answer, and a case write whose create or
    attach got none (:meth:`note_unconfirmed`). So does a case create that got
    the generic 400: Security Onion can store the case before that answer. The
    next write that Security Onion takes closes it. Any other failure leaves
    it: another 400 or a 404 for one alert, an audit stop with no request to
    Security Onion, and an argument that the tool refused say nothing of the
    grid. A process keeps the record
    in memory, so a restart closes it.

    ``stopped`` holds the writes that a stop of soc-ai cut (P-13). The server
    shares it with the store (:mod:`soc_ai.store.audit_outbox`), so a restart
    keeps it. A landed write of another thing does not close such a write.

    A write that can have taken effect counts apart, with the verb of its card:
    "did not confirm" (:func:`_unconfirmed`). A later read that finds the
    result of such a write removes that one write (:meth:`settle`). The other
    writes stay, because the read says nothing of them.
    """

    # The open writes, the oldest first. Empty while the record is closed.
    writes: list[_FailedWrite] = field(default_factory=list)
    stopped: StoppedWrites = field(default_factory=StoppedWrites)

    @property
    def open(self) -> bool:
        return bool(self.writes)

    @property
    def first_at(self) -> datetime | None:
        """The first write since the record opened. None while it is closed."""
        return self.writes[0].at if self.writes else None

    @property
    def last_at(self) -> datetime | None:
        return self.writes[-1].at if self.writes else None

    @property
    def count(self) -> int:
        return len(self.writes)

    @property
    def word(self) -> str:
        """The word of the last write (_RECORD_WORD)."""
        return _RECORD_WORD.get(self.writes[-1].tool, "write") if self.writes else ""

    @property
    def unconfirmed(self) -> int:
        """The writes of ``count`` that can have taken effect."""
        return sum(w.unconfirmed for w in self.writes)

    @property
    def refused(self) -> int:
        """The writes of ``count`` that changed nothing."""
        return self.count - self.unconfirmed

    def note(
        self,
        tool_name: str,
        error: str | None,
        *,
        at: datetime | None = None,
        target: str | Iterable[str] = "",
    ) -> None:
        """Record the result of one write of ``tool_name`` on the alert or alerts ``target``.

        ``error`` is None for a write that landed.
        """
        if error is None:
            self.writes.clear()
            return
        if not (isinstance(error, WriteError) and error.refused):
            return
        unconfirmed = _unconfirmed(tool_name, error)
        # The card of a case create with no proof says "Open Status", also
        # after the generic 400, which has no grid cause.
        opens_case = tool_name in _CASE_TOOLS or tool_name == "escalate_to_case"
        if error.cause == SYSTEMIC_GRID or (opens_case and unconfirmed):
            self._add(tool_name, target, at, unconfirmed=unconfirmed)

    def note_unconfirmed(
        self,
        tool_name: str,
        *,
        at: datetime | None = None,
        target: str | Iterable[str] = "",
    ) -> None:
        """Record a write with no error that Security Onion did not confirm in full."""
        self._add(tool_name, target, at, unconfirmed=True)

    def _add(
        self, tool: str, target: str | Iterable[str], at: datetime | None, *, unconfirmed: bool
    ) -> None:
        targets = frozenset(t for t in ([target] if isinstance(target, str) else target) if t)
        self.writes.append(_FailedWrite(at or datetime.now(UTC), tool, targets, unconfirmed))

    def settle(self, tool_name: str, target: str) -> None:
        """Remove the unconfirmed writes of ``tool_name`` on the alert ``target``.

        A read of Security Onion found their result. A refused write stays:
        it is a fact of the grid that the read does not change. A settled
        escalate settles the write that opened the case of its group too: that
        case exists. An attach to a case that was open before stays for its
        other alerts, because the read says nothing of them.
        """
        if not target:
            return
        self.stopped.settle(tool_name, {"alert_id": target})
        tools = _ESCALATE_TOOLS if tool_name == "escalate_to_case" else {tool_name}
        left: list[_FailedWrite] = []
        for w in self.writes:
            if not (w.unconfirmed and w.tool in tools and target in w.targets):
                left.append(w)
            elif w.tool == ATTACH_TOOL and len(w.targets) > 1:
                left.append(replace(w, targets=w.targets - {target}))
        self.writes = left

    def sentence(self) -> str:
        """The open record as the Status page states it, in the past tense. Empty when closed.

        Each stopped write follows, with what to check.
        """
        stopped = [stopped_text(write) for write in self.stopped.shown()]
        return " ".join(filter(None, [self._failed_sentence(), *stopped]))

    def _failed_sentence(self) -> str:
        if self.first_at is None or self.last_at is None:
            return ""
        last = f"{_article(self.word)} {self.word} at {_utc_minute(self.last_at)}"
        if self.count == 1:
            verb = "confirm" if self.unconfirmed else "accept"
            return f"Security Onion did not {verb} {last}."
        parts = [
            f"did not {verb} {n} {'write' if n == 1 else 'writes'}"
            for verb, n in (("accept", self.refused), ("confirm", self.unconfirmed))
            if n > 0
        ]
        return (
            f"Security Onion {' and '.join(parts)} since "
            f"{_utc_minute(self.first_at)}. The last one was {last}."
        )


def stopped_text(write: StoppedWrite) -> str:
    """One write whose result is not known, and what the analyst checks in Security Onion."""
    word = _RECORD_WORD.get(write.tool, "write")
    alerts = sorted(write.alerts)
    named = f"the alert {alerts[0]}" if len(alerts) == 1 else f"the alerts {', '.join(alerts)}"
    case = f"the case {write.args.get('case_id')}"
    if write.tool == "ack_alert":
        check = f"Check that {named} is acknowledged."
    elif write.tool == "add_case_comment":
        check = f"Check that {case} holds the comment."
    elif write.tool == ATTACH_TOOL:
        check = f"Check that {case} holds {named}."
    elif write.tool in _ESCALATE_TOOLS:
        check = f"Check if a case holds {named}."
    else:
        check = f'Check if the case "{write.args.get("case_title")}" exists.'
    cause = "Security Onion did not confirm" if write.unconfirmed else "soc-ai stopped during"
    return (
        f"{cause} {_article(word)} {word} at {_utc_minute(write.at)}, so its result "
        f"is not known. soc-ai does not send it again by itself. {check}"
    )


# The writers that act with no person. Each one can meet the same alert or the
# same campaign change again after a restart.
_AUTOMATIC_USERS: Final = frozenset({"auto-ack", "auto-ack:inherited", "system:campaign"})

HELD_AFTER_STOP: Final = (
    "The result of an earlier write of this action is not known. "
    "soc-ai sent no second write. Check the result in Security Onion."
)


NOT_SAVED: Final = (
    "soc-ai could not save this automatic action in its store, so it stopped the action. "
    "Nothing changed in Security Onion. Check the log of soc-ai."
)


def _journal(audit: Any) -> AuditOutbox | None:
    outbox = getattr(audit, "outbox", None)
    return outbox if isinstance(outbox, AuditOutbox) else None


def _keeps_journal(audit: Any) -> bool:
    """Whether the writes of *audit* go in the journal. The command line keeps none."""
    return isinstance(audit, AuditLogger) and _journal(audit) is not None


def stopped_before(audit: Any, tool_name: str, tool_args: Mapping[str, Any]) -> StoppedWrite | None:
    """The earlier write with the same effect that the journal still holds, or None."""
    journal = _journal(audit)
    return None if journal is None else journal.stopped.find(tool_name, tool_args)


def held_after_stop(audit: Any, tool_name: str, tool_args: Mapping[str, Any]) -> bool:
    """Whether the journal holds the same write from before.

    An automatic writer sends no such write again. A person can.
    """
    return stopped_before(audit, tool_name, tool_args) is not None


@dataclass
class _OpenWrite:
    """The journal row of one write while the write works."""

    journal: AuditOutbox
    row_id: int
    write_id: str
    # True from the moment before the request can leave for Security Onion.
    started: bool = False
    at: datetime = field(default_factory=lambda: datetime.now(UTC))
    # True for a failed write that can have landed (_can_have_landed).
    unconfirmed: bool = False
    # Not empty after a request of the write got the generic 400 (watch_generic_400).
    generic_400: list[bool] = field(default_factory=list)

    async def end(self) -> None:
        await self.journal.end_write(self.row_id)

    async def hold(self, tool: str, args: Mapping[str, Any]) -> None:
        """Keep a write that can have landed, so no automatic writer repeats it after a restart.

        This process still sends an acknowledge again: a second one changes
        nothing on the grid. An acknowledge that an earlier process left is
        held, and it stays held.
        """
        retry = tool == "ack_alert" and self.journal.stopped.find(tool, args) is None
        write = StoppedWrite(self.write_id, tool, args, self.at, unconfirmed=True, retry=retry)
        await self.journal.hold(self.row_id, write)

    def failed(
        self, tool: str, args: Mapping[str, Any], text: str, *, sent: bool, answered: bool
    ) -> dict[str, Any]:
        """What the result of a failed write states when the write can have landed.

        The next start reads the write from this record when a stop comes before
        :meth:`hold`. So it holds each argument, as the intent does.
        """
        self.unconfirmed = _can_have_landed(tool, args, text, sent=sent, answered=answered) or (
            tool == "ack_alert" and bool(self.generic_400)
        )
        if not self.unconfirmed:
            return {}
        return {
            "args": args,
            "outcome": NOT_KNOWN,
            UNCONFIRMED: True,
            "started_at": self.at.isoformat(),
        }

    def landed(self, tool: str, args: Mapping[str, Any]) -> None:
        """Hold a landed comment until its campaign records it (AuditOutbox.recorded_in)."""
        self.journal.stopped.writes[self.write_id] = StoppedWrite(
            self.write_id, tool, args, datetime.now(UTC), landed=True
        )

    async def cut(self) -> None:
        """The task of the write was cancelled.

        Before the request, the audit logger closes the intent by itself.
        """
        if not self.started:
            await self.end()
            return
        try:
            await self.journal.leave(self.row_id)
        except Exception:
            _LOGGER.warning(
                "soc-ai could not close a cancelled write. The next start closes it.",
                exc_info=True,
            )


async def _open_journal(
    tool_name: str, tool_args: dict[str, Any], *, audit: Any, session_id: str, user: str
) -> _OpenWrite | None:
    """Save the closing record of the write before its intent goes out.

    A stop at any later step then leaves a row. The record says that the result
    is not known, also when the request never left: soc-ai cannot tell.
    """
    journal = _journal(audit)
    if journal is None or not isinstance(audit, AuditLogger):
        return None
    write_id = uuid4().hex
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "tool": tool_name,
        "args": tool_args,
        "phase": "result",
        "ok": None,
        "outcome": NOT_KNOWN,
        "error": "soc-ai stopped during this write, so its result is not known.",
        "started_at": now.isoformat(),
        WRITE_ID: write_id,
    }
    if tool_name in _CASE_TOOLS or tool_name == "escalate_to_case":
        payload["create_unknown"] = True
    event = AuditEvent(
        session_id=session_id,
        user=user,
        approved_by=_approver(user),
        timestamp=now,
        kind="tool_result",
        payload=payload,
    )
    _stamp_origin(event)
    audit._redact(event)
    row_id = await journal.open_write(
        _saved_event(event), now, needs_intent=audit._settings.audit_fail_closed
    )
    return None if row_id is None else _OpenWrite(journal, row_id, write_id, at=now)


# The saves of cancelled writes, so that no task is collected before its end.
_CUTS: set[asyncio.Task[None]] = set()


def _approver(user: str) -> str:
    """The structured ``approved_by`` of a write.

    The approver/executor identity resolved by the endpoint (identify_caller):
    a token or username, or the literal "anonymous" when no auth is present.
    The bare "unknown" default becomes "anonymous", so an executed write is
    never attributed to the missing-field sentinel.
    """
    return user if user != "unknown" else "anonymous"


def grid_write_record(state: Any) -> GridWriteRecord:
    """The record of ``state``, the app.state of the server. The first call creates it."""
    record = getattr(state, GRID_RECORD_ATTR, None)
    if not isinstance(record, GridWriteRecord):
        record = GridWriteRecord()
        setattr(state, GRID_RECORD_ATTR, record)
    return record


def _grid_cause(exc: BaseException) -> str | None:
    """:data:`SYSTEMIC_GRID` when the next write meets the failure ``exc`` too, else None.

    A login that fails (:class:`SoAuthError`) fails each next write, because
    each write logs in again. Review 2026-12-12: a check of the class name in
    the error text missed the login, an HTTP 401, a 502 to 504 of the proxy, a
    builtin timeout and an error of the socket. A 403 forbids the role or the
    session of the account, so the next write meets it too (walk 2026-12-13).
    """
    if isinstance(exc, SoAuthError):
        return SYSTEMIC_GRID
    if isinstance(exc, SoApiError):
        code = exc.status_code
        if code is not None and (
            code in (_UNAUTHORIZED, _FORBIDDEN, _TOO_MANY_REQUESTS) or code >= _SERVER_ERROR
        ):
            return SYSTEMIC_GRID
        return None
    if isinstance(exc, _UNREACHABLE):
        return SYSTEMIC_GRID
    return None


def _no_answer(exc: BaseException) -> bool:
    """Whether no answer of the grid came for the failure ``exc``.

    The login of the Security Onion client wraps a transport error in
    :class:`SoAuthError`, so the cause chain is read too. The hermetic walk of
    round 4 showed "did not accept" for a fresh session on an unreachable
    grid. The read stops after a few links.
    """
    link: BaseException | None = exc
    for _ in range(_CAUSE_LINKS):
        if link is None:
            return False
        if isinstance(link, _UNREACHABLE):
            return True
        link = link.__cause__
    return False


def _create_unknown(tool_name: str, text: str, *, sent: bool) -> bool:
    """Whether the error of a case write leaves open if Security Onion opened the case.

    The audit record of the write states it as ``create_unknown``, as the
    record of a 200 with no case id does, so one field finds each such create.
    """
    is_create = tool_name in _CASE_TOOLS or tool_name == "escalate_to_case"
    return is_create and sent and not refused_before_a_case(text)


def audit_stopped_text(failure: str) -> str:
    """The error of a write that the audit trail stopped, as the analyst reads it.

    The card of the action shows this text. The hermetic walk of 2026-12-12
    showed "aborted: audit write failed; mutating action aborted (fail-closed).
    Check the audit ES index/credential and retry." The text now says what
    happened, that Security Onion did not change, and what to check.
    ``failure`` is the failure class of the logger. Its sentence names the
    cause with no exception text.
    """
    reason = FAILURE_SENTENCE.get(failure, FAILURE_SENTENCE["error"])
    # AUDIT_CHECK is the step that the console gives for a group press too.
    return (
        "soc-ai could not write the audit record of this action, so it stopped the "
        f"action. Nothing changed in Security Onion. {reason} {AUDIT_CHECK} Then run "
        "soc-ai doctor on the soc-ai host."
    )


def systemic_failure(error: str | None) -> str | None:
    """The cause when a failed write says that the next write fails too, else None.

    ``audit``: the audit trail did not take the intent record, so the write
    aborted with no request to Security Onion (fail-closed). ``grid``: Security
    Onion refused the session, answered with an error of its own, or did not
    answer. Any other failure belongs to one write: a 404 for one alert, a
    400, an argument that the tool refused.

    Reads the cause that :func:`execute_write_tool` puts on its error string
    (:class:`WriteError`). A plain string has no cause.
    """
    return error.cause if isinstance(error, WriteError) else None


async def execute_write_tool(
    tool_name: str,
    tool_args: dict[str, Any],
    *,
    auth: SoAuthClient,
    settings: Settings,
    audit: AuditLogger | None = None,
    session_id: str = "write-tool",
    user: str = "unknown",
    grid_record: GridWriteRecord | None = None,
) -> tuple[Any, str | None]:
    """Execute one write tool against Security Onion. See :func:`_execute_write_tool`.

    ``grid_record`` is the :class:`GridWriteRecord` of app.state. The result of
    the write goes to it, so the Security Onion row of the Status page states
    a write that Security Onion refused. Each write path of the server passes
    it (tests/test_grid_write_record.py holds that).

    The journal of the open writes holds a row from before the intent until
    the result is recorded (:func:`_open_journal`). An automatic writer sends
    no write whose earlier result is not known (:func:`held_after_stop`). It
    sends none that the journal cannot hold, because the next start would not
    know of it. The row of a campaign comment stays until the campaign records
    the comment (:mod:`soc_ai.campaigns.case_comments`). The row of a failed
    write that can have landed stays too (:func:`_can_have_landed`).
    """
    if user in _AUTOMATIC_USERS and held_after_stop(audit, tool_name, tool_args):
        return None, WriteError(HELD_AFTER_STOP)
    opened: _OpenWrite | None = None
    if tool_name in _EXECUTABLE_TOOLS and not isinstance(auth, ReadOnlyAuth):
        opened = await _open_journal(
            tool_name, tool_args, audit=audit, session_id=session_id, user=user
        )
        if opened is None and user in _AUTOMATIC_USERS and _keeps_journal(audit):
            # Each next automatic write meets the same store.
            return None, WriteError(NOT_SAVED, SYSTEMIC_AUDIT)
    try:
        with watch_generic_400() as seen:
            if opened is not None:
                opened.generic_400 = seen
            result, error = await _execute_write_tool(
                tool_name,
                tool_args,
                auth=auth,
                settings=settings,
                audit=audit,
                session_id=session_id,
                user=user,
                opened=opened,
            )
    except BaseException:
        if opened is not None:
            task = asyncio.create_task(opened.cut())
            _CUTS.add(task)
            task.add_done_callback(_CUTS.discard)
            await asyncio.shield(task)
        raise
    if opened is not None:
        if error is None and recorded_after(tool_name, tool_args):
            opened.landed(tool_name, tool_args)
        elif opened.unconfirmed:
            await opened.hold(tool_name, tool_args)
        else:
            await opened.end()
            if error is None and not _result_unconfirmed(result):
                opened.journal.stopped.settle(tool_name, tool_args)
    # Status names a held comment by itself (stopped_text).
    held_comment = opened is not None and opened.unconfirmed and tool_name != "ack_alert"
    if grid_record is not None and not held_comment:
        target = (
            [str(a) for a in tool_args.get("alert_ids") or []]
            if tool_name in (GROUP_CASE_TOOL, ATTACH_TOOL)
            else str(tool_args.get("alert_id") or "")
        )
        if error is None and _result_unconfirmed(result):
            grid_record.note_unconfirmed(tool_name, target=target)
        else:
            grid_record.note(tool_name, error, target=target)
    return result, error


# The facts of a case write that its audit record keeps, when the result holds
# them. An attach follows the create, so "the call returned" says nothing of
# the alert (audit 2026-12-22, sem-writes-3).
_CASE_FACTS: Final = (
    "alert_linked",
    "marked_escalated",
    "create_unknown",
    "attach_unknown",
    "link_error",
    "mark_error",
    "raw_answer",
    "alerts_attached",
    "alerts_unattached",
    "alerts_attach_unknown",
    "alerts_unmarked",
)


def _case_record(tool_name: str, result: Any) -> dict[str, Any]:
    """What the audit record of a case write states beside the arguments.

    The case number goes in, so the audit trail keeps it when the store write
    after it fails (cloud review 3, Q16c). ``ok`` of an escalate is False when
    the alert is on no confirmed case: the case can exist, and ``case_id``
    names it. The same holds for a group write with none of its alerts on the
    case. ``attach_unknown`` and ``create_unknown`` say that the request
    got no answer, so a False is no proof that it did not land. The case of a
    finding or a campaign is complete with no alert on it, so its ``ok`` stays
    True and its lists name each alert.
    """
    if not isinstance(result, dict):
        return {}
    record = {key: result[key] for key in _CASE_FACTS if key in result}
    if result.get("case_id"):
        record["case_id"] = str(result["case_id"])
    if tool_name == "escalate_to_case" and not result.get("alert_linked"):
        record["ok"] = False
    if tool_name in (GROUP_CASE_TOOL, ATTACH_TOOL) and not result.get("alerts_attached"):
        record["ok"] = False
    return record


def _tool_call(
    tool_name: str, tool_args: dict[str, Any], auth: SoAuthClient, settings: Settings
) -> tuple[Any, dict[str, Any], dict[str, Any]]:
    """The function of a tool, the arguments that it declares, and what soc-ai injects."""
    spec = get_tool(tool_name)
    sig = inspect.signature(spec.func)
    allowed = {
        name
        for name, param in sig.parameters.items()
        if param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    }
    filtered_args = {k: v for k, v in tool_args.items() if k in allowed}

    infra_kwargs: dict[str, Any] = {
        k: v for k, v in (("auth", auth), ("settings", settings)) if k in sig.parameters
    }
    return spec.func, filtered_args, infra_kwargs


async def _execute_write_tool(
    tool_name: str,
    tool_args: dict[str, Any],
    *,
    auth: SoAuthClient,
    settings: Settings,
    audit: AuditLogger | None = None,
    session_id: str = "write-tool",
    user: str = "unknown",
    opened: _OpenWrite | None = None,
) -> tuple[Any, str | None]:
    """Execute one write tool against Security Onion.

    Filters ``tool_args`` to the tool's real signature (models invent extra
    kwargs), injects ``auth``/``settings`` when declared, and returns
    ``(result, error)`` — ``error`` is a string on a tool failure, never a raise.
    Refuses anything outside :data:`WRITE_TOOLS`, :data:`FINDING_CASE_TOOL`,
    :data:`CAMPAIGN_CASE_TOOL`, :data:`GROUP_CASE_TOOL` and :data:`ATTACH_TOOL`.
    Refuses every tool when ``auth`` is a
    :class:`~soc_ai.so_client.auth.ReadOnlyAuth` (an eval context).

    Audit/fail-closed: when ``audit`` is provided, a *mutating* audit record is
    written BEFORE the SO call (the intent), so under ``audit_fail_closed`` a
    failed audit write aborts the mutation — the SO state change never runs
    without an audit record. The audit failure surfaces as the ``error`` string
    (the SO write is not attempted). A second audit record captures the result.
    """
    if tool_name not in _EXECUTABLE_TOOLS:
        return None, f"not an executable write tool: {tool_name!r}"

    if isinstance(auth, ReadOnlyAuth):
        # An eval context. The refusal comes before the intent record: there
        # is no intent to write, and the context has no audit logger.
        _LOGGER.warning("soc-ai refused the write tool %s in a read-only context", tool_name)
        return None, WriteError(READ_ONLY_CONTEXT)

    approver = _approver(user)
    # The intent and the result of a write in the journal share its id.
    write_key = {WRITE_ID: opened.write_id} if opened is not None else {}

    if audit is not None:
        try:
            await audit.log_kind(
                session_id,
                "tool_call",
                {"tool": tool_name, "args": tool_args, "phase": "intent", **write_key},
                user=user,
                approved_by=approver,
                mutating=True,
            )
        except AuditWriteError as e:
            # Fail-closed: do NOT touch Security Onion without an audit record.
            return None, WriteError(audit_stopped_text(e.failure), SYSTEMIC_AUDIT)

    func, filtered_args, infra_kwargs = _tool_call(tool_name, tool_args, auth, settings)
    dropped = set(tool_args) - set(filtered_args)

    async def record_refusal(
        text: str,
        status_code: int | None,
        *,
        sent: bool,
        answered: bool = True,
        left: bool | None = None,
    ) -> None:
        # The raw text goes to the audit record. The record is not mutating,
        # so a failed audit write cannot stop or permit a write here.
        if audit is not None:
            record = {
                "tool": tool_name,
                "args": filtered_args,
                "phase": "result",
                "ok": False,
                "status_code": status_code,
                "error": text,
                **write_key,
            }
            if _create_unknown(tool_name, text, sent=sent):
                record["create_unknown"] = True
            if opened is not None:
                left = sent if left is None else left
                record |= opened.failed(tool_name, tool_args, text, sent=left, answered=answered)
            await audit.log_kind(
                session_id,
                "tool_result",
                record,
                user=user,
                approved_by=approver,
                mutating=False,
            )

    if opened is not None:
        opened.started = True
    try:
        result = await func(**filtered_args, **infra_kwargs)
    except SoApiError as e:
        text = f"{e}; dropped_args={sorted(dropped)}" if dropped else str(e)
        # The raw answer of Security Onion, with its status code and body,
        # goes to the log and the audit record. The analyst reads
        # refused_text.
        # A login that got a 502 or a 504 sent no write after it, so nothing
        # can have landed.
        sent = not never_sent(e)
        answered = not _no_answer(e) and not (
            sent and tool_name == "ack_alert" and e.status_code in _PROXY_LOST
        )
        verb = "accept" if answered else "answer"
        _LOGGER.warning("Security Onion did not %s the write %s: %s", verb, tool_name, text)
        await record_refusal(text, e.status_code, sent=sent, answered=answered)
        return None, WriteError(text, _grid_cause(e), refused=True, answered=answered, sent=sent)
    except (TypeError, ValueError) as e:
        # The intent is in the audit trail, so its result goes there too. The
        # trail held an intent and no result for an id of 5 characters (panel
        # of 1.6.2, F5). The record does not say that the write never left:
        # an answer that soc-ai cannot decode raises a ValueError too.
        text = f"{_INVOCATION_FAILED}{e}; dropped_args={sorted(dropped)}"
        # A comment tool checks its arguments with a ValueError before the
        # request. A TypeError comes from an answer of the wrong shape.
        await record_refusal(text, None, sent=False, left=isinstance(e, TypeError))
        return None, text
    except Exception as e:
        # Everything else the tool can throw is still a tool failure the caller
        # must see as ``error``: an SO that is unreachable (httpx transport
        # errors are not SoApiError — the client never got a response to wrap)
        # and model-authored arguments of the wrong type (``case_title: null``
        # reaches ``.strip()`` as AttributeError). The endpoint renders the
        # string; a raise here would turn the analyst's Execute into a bare 500
        # and abort an unattended ack batch on its first failure.
        text = f"{_INVOCATION_FAILED}{type(e).__name__}: {e}; dropped_args={sorted(dropped)}"
        cause = _grid_cause(e)
        sent = not never_sent(e)
        if cause != SYSTEMIC_GRID:
            # For example an answer that the client cannot decode. Each intent
            # gets its result, and a case write states if the case can exist.
            await record_refusal(text, None, sent=sent, answered=not isinstance(e, httpx.HTTPError))
            return None, WriteError(text, cause)
        # No answer came from Security Onion (review 2026-12-12, round 4).
        # The raw text goes to the log and the audit record. The analyst
        # reads refused_text, as for an HTTP error answer.
        _LOGGER.warning("Security Onion did not answer the write %s: %s", tool_name, text)
        await record_refusal(text, None, sent=sent, answered=False)
        return None, WriteError(text, cause, refused=True, answered=False, sent=sent)

    if audit is not None:
        # Result record is best-effort (fail-open): the SO state change already
        # happened and the intent record above already proved auditability.
        done: dict[str, Any] = {
            "tool": tool_name,
            "args": filtered_args,
            "phase": "result",
            "ok": True,
            **write_key,
        }
        if tool_name in _CASE_TOOLS or tool_name in _ESCALATE_TOOLS:
            done.update(_case_record(tool_name, result))
        await audit.log_kind(
            session_id,
            "tool_result",
            done,
            user=user,
            approved_by=approver,
            mutating=False,
        )
    return result, None


__all__ = [
    "ATTACH_TOOL",
    "CAMPAIGN_CASE_TOOL",
    "FINDING_CASE_TOOL",
    "GRID_CHECK",
    "GRID_RECORD_ATTR",
    "GROUP_CASE_TOOL",
    "HELD_AFTER_STOP",
    "NOT_SAVED",
    "NO_SECOND_CASE",
    "READ_ONLY_CONTEXT",
    "SYSTEMIC_AUDIT",
    "SYSTEMIC_GRID",
    "WRITE_TOOLS",
    "GridWriteRecord",
    "WriteError",
    "audit_stopped_text",
    "execute_write_tool",
    "grid_write_record",
    "held_after_stop",
    "refused_text",
    "stopped_before",
    "stopped_text",
    "systemic_failure",
]
