"""What the audit logger of this process knows about its own writes.

Measured on production, 2026-12-12: the grid refused every new audit index
for five days, and under ``audit_fail_closed`` 125,843 mutating writes
aborted. Each abort wrote one ERROR line to the log, and that was all. The
health route listed the grid, the gateway, the Security Onion API and PCAP,
all of them up. The doctor read a privilege grant and an empty day of records
and said PASS and INFO. Nothing that an operator looks at said that
auto-acknowledge and each analyst write had stopped.

:class:`AuditWriteHealth` is the record that was missing. The logger notes
each outcome of :meth:`~soc_ai.audit.logger.AuditLogger.log` here, and the
health route, the in-process doctor and the scheduled chain check read it.
It holds times, counts and a short failure class. It never holds an
exception text, because a transport error can carry a URL with credentials.

The record lives in process memory, like the other alarm slots of the
server. A restart clears it, and the next write fills it again.

Before the first write of a process the record knows no outcome. The range
walk of 2026-12-12 saw the leg read ok with "soc-ai has written no audit
record since it started" for at least 5 minutes after a restart, on a grid
that refused the audit index. So the server reads the grid facts of the
doctor once at its start (:func:`soc_ai.main._read_audit_outlook`), and
:meth:`AuditWriteHealth.note_outlook` keeps the result until the first
write. Facts that say the next write cannot land read "failing". Facts that
say it lands in an older index read "degraded". Facts that soc-ai cannot
read, or no facts yet, read "unknown", and the detail says that soc-ai does
not know yet. The review of 2026-12-12, round 3, saw a green "Up" and a
green pill over that detail: the documented grant gives no right to read the
shard count, so on a grid with no audit index the facts stay unread.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Literal

from elastic_transport import ConnectionError as TransportConnectionError
from elastic_transport import ConnectionTimeout
from elasticsearch import ApiError, AuthenticationException, AuthorizationException

_LOGGER = logging.getLogger(__name__)

FailureClass = Literal[
    "shard_limit",
    "timeout",
    "partial_read",
    "claim_exhausted",
    "auth",
    "unreachable",
    "refused",
    "error",
]

WriteState = Literal["ok", "degraded", "failing", "unknown"]

# What the grid facts at the start of the server say of the first audit write:
# it "lands" in the monthly index or in an older one, it goes to the
# "fallback" index, it is "blocked" because no index can take it, or the
# facts are "unknown".
Outlook = Literal["unknown", "lands", "fallback", "blocked"]

NO_WRITE_YET = "soc-ai has written no audit record since it started."
NOT_KNOWN_YET = "soc-ai does not know yet whether the grid takes the next audit record."

# The words of a failing audit trail. The console states the same sentences
# (frontend/src/lib/writeWords.ts, held by tests/test_audit_one_wording.py).
# The merge of 2026-12-12 put "soc-ai cannot write the audit trail." in the
# console beside "Audit writes fail." in the bell and "The audit trail cannot
# be written" in the log, so one fact had three forms.
AUDIT_FAILING = "soc-ai cannot write the audit trail."
AUDIT_STOPS = "Each acknowledge, escalation and comment stops until an audit write succeeds."
# With audit_fail_closed off no action stops, and the records wait in the store
# (soc_ai.store.audit_outbox, MAX_WAITING). The name is from the time when they
# were lost.
AUDIT_LOSES = "soc-ai keeps up to 20,000 audit records until an audit write succeeds."
AUDIT_FALLBACK = "soc-ai writes the audit records to an older index."
AUDIT_CHECK = "Check the Audit trail row on the Status page."
# The state of now after a recent failed write: the Dependencies row, the
# situation strip and the log line of the end of an alarm. The strip said "An
# audit write failed in the last hour." beside this sentence of the row
# (review 2026-12-12, round 3).
AUDIT_RECOVERED = "The audit writes succeed again."

# One sentence for each failure class, for the health route, the doctor and
# the operator alarm. Each one names the fact, never the exception text. Each
# one states the cause of a failed write in the past tense, at the time of the
# write. "The grid has no free shard" stood beside "The audit index exists."
# and beside "The grid has free shards." in one row (review 2026-12-12, round
# 3).
FAILURE_SENTENCE: dict[str, str] = {
    "shard_limit": "The grid had no free shard to create the audit index.",
    "timeout": "The grid did not answer the audit write in time.",
    "partial_read": "The grid read only part of the audit index.",
    "claim_exhausted": "Another writer took each chain position that soc-ai tried.",
    "auth": "The grid refused the ES identity of soc-ai.",
    "unreachable": "soc-ai could not connect to the grid.",
    "refused": "The grid refused the audit write.",
    "error": "The audit write failed with an unexpected error.",
}

# A failure that a later success followed keeps the state "degraded" this
# long. An operator who looks within the hour sees that records were lost;
# a day-old transient no longer colours the health pill.
RECENT_FAILURE_S = 3600.0

# A failure is "sustained", and worth one operator alarm, when this many
# writes in a row failed and the first of them is this old. One timeout on a
# busy grid is neither, because a write that lands ends the series. The
# hermetic walk of 2026-12-12 measured 9 min 46 s from the first failed write
# to the bell row, with 3 writes, 300 s and a watcher that woke each 300 s.
# With these values and a watcher that wakes each 30 s (soc_ai.main), the row
# comes about 90 s after the first failure. Under the write pause of the
# sweep, the second write is the test write one minute after the first.
SUSTAINED_FAILURES = 2
SUSTAINED_FOR_S = 60.0


def classify_failure(exc: BaseException, *, shard_limit: bool = False) -> FailureClass:
    """The failure class of an exception from an audit write.

    ``shard_limit`` is the caller's own reading of the refusal text (see
    :func:`soc_ai.audit.logger._shard_limit_refused`). It wins, because the
    grid answers the shard limit with a 400 that looks like any other refusal.
    """
    if shard_limit:
        return "shard_limit"
    if isinstance(exc, TimeoutError | ConnectionTimeout):
        return "timeout"
    if isinstance(exc, AuthenticationException | AuthorizationException):
        return "auth"
    if isinstance(exc, TransportConnectionError):
        return "unreachable"
    if isinstance(exc, ApiError):
        return "refused"
    return "error"


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _hhmm(at: datetime) -> str:
    """A moment as the operator reads it: ``2026-12-12 09:30 UTC``."""
    return f"{at.astimezone(UTC):%Y-%m-%d %H:%M} UTC"


def fallback_sentence(monthly: str | None, older: str) -> str:
    """The fact of the shard-limit fallback, for the health leg and the doctor alike."""
    return (
        f"The grid has no free shard to create the audit index "
        f"{monthly or 'of this month'}. soc-ai writes the audit records to the older "
        f"index {older}."
    )


def _writes(n: int) -> str:
    return f"{n} audit write" if n == 1 else f"{n} audit writes"


@dataclass
class AuditWriteHealth:
    """The outcomes of the audit writes of this process, since it started.

    ``dropped`` counts the records that were lost and that stopped nothing:
    a best-effort write, or a mutating write with ``audit_fail_closed`` off.
    ``aborted`` counts the mutating writes that failed under fail-closed, so
    the action they guarded did not run. ``waiting`` counts the records in the
    store that wait for the grid, and ``late`` the ones that the grid took
    after a wait. ``failed_retries`` counts the failures of the present series
    that are a new try of a waiting record. ``fallback_index`` is set while the
    logger writes to an older index, because the grid has no shard to create
    ``fallback_for``, the monthly index.
    """

    clock: Callable[[], datetime] = field(default=_utcnow, repr=False)
    started_at: datetime = field(default_factory=_utcnow)
    last_ok_at: datetime | None = None
    last_failed_at: datetime | None = None
    last_failure: str = ""
    consecutive_failures: int = 0
    failed_retries: int = 0
    failing_since: datetime | None = None
    writes_ok: int = 0
    dropped: int = 0
    aborted: int = 0
    waiting: int = 0
    late: int = 0
    fallback_index: str | None = None
    fallback_for: str | None = None
    # The grid facts at the start, until the first write (see note_outlook).
    outlook: Outlook = "unknown"
    outlook_detail: str = ""
    # Who wants to know at once when the state changes or a series of failed
    # writes ends. The alarm of soc_ai.main clears its bell row here, at the
    # first write that lands, and not at the next wake of its watcher.
    _listeners: dict[str, Callable[[], None]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    def subscribe(self, key: str, listener: Callable[[], None]) -> None:
        """Call *listener* after each change of the state, and at the end of a series.

        One listener for each *key*: a second call with the same key replaces
        the first. The listener runs inside the write of the logger, so it
        must be quick. An exception of a listener is logged and goes no
        further.
        """
        self._listeners[key] = listener

    def _changed(self, before: WriteState, *, series_ended: bool = False) -> None:
        if not series_ended and self.state() == before:
            return
        for key, listener in list(self._listeners.items()):
            try:
                listener()
            except Exception:
                _LOGGER.warning("The audit write listener %s failed.", key, exc_info=True)

    def note_ok(self) -> None:
        """One audit record landed."""
        before = self.state()
        ended = self.consecutive_failures > 0
        self.last_ok_at = self.clock()
        self.writes_ok += 1
        self.consecutive_failures = 0
        self.failed_retries = 0
        self.failing_since = None
        self._changed(before, series_ended=ended)

    def note_failure(
        self, failure: FailureClass, *, aborted: bool, lost: bool = True, retry: bool = False
    ) -> None:
        """One audit record did not land. *aborted* when its action stopped.

        *lost* is False for a record that waits in the store. *retry* is True
        for a new try of such a record. The state and the alarm read it as any
        failure, and :meth:`describe` does not count it as one more write.
        """
        before = self.state()
        now = self.clock()
        self.last_failed_at = now
        self.last_failure = failure
        if self.consecutive_failures == 0:
            self.failing_since = now
        self.consecutive_failures += 1
        self.failed_retries += retry
        if aborted:
            self.aborted += 1
        elif lost:
            self.dropped += 1
        self._changed(before)

    def note_fallback(self, index: str | None, monthly: str | None = None) -> None:
        """The logger writes to *index* in place of *monthly*, or None when it stops."""
        before = self.state()
        self.fallback_index = index
        self.fallback_for = monthly if index is not None else None
        self._changed(before)

    def note_outlook(self, outlook: Outlook, detail: str) -> None:
        """The grid facts of the start say *outlook* of the first write, in *detail*.

        The record uses them only until the first write. A write then gives
        the real outcome.
        """
        before = self.state()
        self.outlook = outlook
        self.outlook_detail = detail
        self._changed(before)

    def tried(self) -> bool:
        """True after the first audit write of this process, landed or failed."""
        return self.last_ok_at is not None or self.last_failed_at is not None

    def state(self, now: datetime | None = None) -> WriteState:
        """``failing`` when the latest write failed, ``degraded`` in the fallback
        or within :data:`RECENT_FAILURE_S` of a failure, else ``ok``.

        Before the first write, the outlook of the start decides: ``failing``
        when no index can take the next record, ``degraded`` when an older
        index takes it, ``ok`` when the next record lands, and ``unknown``
        when soc-ai cannot tell. The console shows ``unknown`` in a neutral
        colour. Green stood for a state that soc-ai did not know.
        """
        now = now or self.clock()
        if self.consecutive_failures > 0:
            return "failing"
        if self.fallback_index is not None:
            return "degraded"
        if self.last_failed_at is not None and (now - self.last_failed_at) <= timedelta(
            seconds=RECENT_FAILURE_S
        ):
            return "degraded"
        if not self.tried():
            if self.outlook == "blocked":
                return "failing"
            if self.outlook == "fallback":
                return "degraded"
            if self.outlook == "unknown":
                return "unknown"
        return "ok"

    def sustained_failure(self, now: datetime | None = None) -> bool:
        """True while the latest writes fail, and have failed for a while."""
        now = now or self.clock()
        if self.consecutive_failures < SUSTAINED_FAILURES or self.failing_since is None:
            return False
        return (now - self.failing_since) >= timedelta(seconds=SUSTAINED_FOR_S)

    def failed_since(self, since: datetime) -> bool:
        """True when a write failed at *since* or later."""
        return self.last_failed_at is not None and self.last_failed_at >= since

    def failure_sentence(self) -> str:
        return FAILURE_SENTENCE.get(self.last_failure, FAILURE_SENTENCE["error"])

    def losses_sentence(self) -> str:
        """The stopped actions, and the lost, waiting and late records, or ''."""
        parts: list[str] = []
        if self.aborted == 1:
            parts.append(
                "soc-ai stopped 1 mutating action since it started, because its audit "
                "record failed."
            )
        elif self.aborted:
            parts.append(
                f"soc-ai stopped {self.aborted} mutating actions since it started, "
                "because the audit record of each one failed."
            )
        if self.dropped:
            parts.append(
                f"soc-ai lost {self.dropped} audit "
                f"{'record' if self.dropped == 1 else 'records'} since it started."
            )
        if self.waiting:
            one = self.waiting == 1
            parts.append(
                f"{self.waiting} audit {'record waits' if one else 'records wait'} in soc-ai. "
                f"soc-ai writes {'it' if one else 'them'} when the grid takes an audit write."
            )
        if self.late:
            parts.append(
                f"soc-ai wrote {self.late} audit {'record' if self.late == 1 else 'records'} late."
            )
        return " ".join(parts)

    def describe(self, now: datetime | None = None) -> str:
        """The state in STE sentences, for the health route and the doctor."""
        now = now or self.clock()
        losses = self.losses_sentence()
        if not self.tried():
            return f"{NO_WRITE_YET} {self.outlook_detail or NOT_KNOWN_YET} {losses}".strip()
        state = self.state(now)
        if state == "failing":
            since = self.failing_since or self.last_failed_at or now
            # The row said "The last 23 audit writes failed." beside "21 audit
            # records wait in soc-ai." The other 2 were retries (SS-43).
            writes = max(1, self.consecutive_failures - self.failed_retries)
            text = (
                f"The last {_writes(writes)} failed. The first "
                f"failure of the series was at {_hhmm(since)}. {self.failure_sentence()}"
            )
            return f"{text} {losses}".strip()
        if state == "degraded" and self.fallback_index is not None:
            text = fallback_sentence(self.fallback_for, self.fallback_index)
            return f"{text} {losses}".strip()
        if state == "degraded" and self.last_failed_at is not None:
            # The row said "Degraded" beside "The audit writes succeed again."
            # and gave no time for the end of that state (SS-17).
            ends = self.last_failed_at + timedelta(seconds=RECENT_FAILURE_S)
            text = (
                f"An audit write failed at {_hhmm(self.last_failed_at)}. "
                f"{self.failure_sentence()} Each later audit write succeeded. This state "
                f"ends at {_hhmm(ends)} if no audit write fails before then."
            )
            return f"{text} {losses}".strip()
        if self.last_ok_at is None:
            return NO_WRITE_YET
        text = f"The last audit write succeeded at {_hhmm(self.last_ok_at)}."
        return f"{text} {losses}" if self.waiting else text

    def kind(self, now: datetime | None = None) -> str:
        """The trouble of the leg for the console, or '' while the state is ok.

        ``failing`` when the latest write failed, ``fallback`` while the
        records go to an older index, and ``recovered`` when a recent failure
        had a success after it. Before the first write, the outlook of the
        start gives ``failing`` or ``fallback`` in the same words, and
        ``unknown`` when soc-ai cannot tell.
        """
        state = self.state(now)
        if state in ("failing", "unknown"):
            return state
        if state == "degraded":
            fallback = self.fallback_index is not None or (
                not self.tried() and self.outlook == "fallback"
            )
            return "fallback" if fallback else "recovered"
        return ""

    def signature(self, now: datetime | None = None) -> tuple[str, str, bool, str]:
        """The state, the kind, the first write and the failure class.

        A cache of a reading of this record drops when the signature changes.
        The blocked outlook of the start and a failed write are both
        "failing", so the state alone kept a doctor run of the start for up
        to 10 minutes after the first write (review 2026-12-12, round 3). A
        new failure class drops the cache too, because the row names it.
        """
        return self.state(now), self.kind(now), self.tried(), self.last_failure

    def component(self, now: datetime | None = None) -> dict[str, object]:
        """The ``audit`` leg of ``GET /api/v1/health``. See :meth:`kind` for ``kind``."""
        now = now or self.clock()
        state = self.state(now)
        out: dict[str, object] = {"ok": state == "ok", "state": state, "detail": self.describe(now)}
        kind = self.kind(now)
        if kind:
            out["kind"] = kind
        return out


__all__ = [
    "AUDIT_CHECK",
    "AUDIT_FAILING",
    "AUDIT_FALLBACK",
    "AUDIT_LOSES",
    "AUDIT_RECOVERED",
    "AUDIT_STOPS",
    "FAILURE_SENTENCE",
    "NOT_KNOWN_YET",
    "NO_WRITE_YET",
    "RECENT_FAILURE_S",
    "SUSTAINED_FAILURES",
    "SUSTAINED_FOR_S",
    "AuditWriteHealth",
    "FailureClass",
    "Outlook",
    "WriteState",
    "classify_failure",
    "fallback_sentence",
]
