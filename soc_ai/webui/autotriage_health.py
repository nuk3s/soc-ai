"""Auto-Investigate health: the retry wait, the alarm and the pause.

On 2026-10-27 the model gateway refused the triage schema from 00:16 to 11:25
UTC. Every cheap-class run failed in about 0.3 s with ModelHTTPError in
synth_first_round1. A pipeline fallback does not count as triaged, so the
scheduler planned the same two alerts on every 5-minute cycle and ran each of
them 109 times: 226 fallbacks in 11 hours. 42 standard-class false positives
landed between the failures, so a rule of "five failures in a row" never
fired. The bell showed each fallback as a needs_more_info verdict, and no
surface named the fault.

On 2026-10-28 one alert failed 6 times before it reached a verdict: 2 whole-run
timeouts, 3 run_cancelled stops at about 600 s and 1 ModelHTTPError in
investigation_loop.

This module holds three guards. The state lives in the process, the same way
the Oracle route breaker holds its state (:mod:`soc_ai.oracle.breaker`).

- The retry wait. A failed alert waits 15 minutes before its first retry, and
  each next retry waits twice as long. After ``auto_triage_retry_limit``
  retries it runs once each 6 hours. The count comes from the store
  (:func:`soc_ai.store.investigations.failed_runs_for_alerts`).
- The alarm. Five failed runs with the same error in two hours open one bell
  alarm, also when verdicts land between them. While it is open, one failed
  alert runs each hour as a probe. A verdict on an alert that failed with that
  error closes the alarm and gives the other alerts with that error their
  retries back.
- The pause. Five failed runs in a row with no verdict between them stop the
  scheduled runs for 15 minutes. Each failure after that doubles the pause, up
  to one hour. A verdict ends the pause.

From 2026-11-01 to 2026-11-12 the gateway could not reach the model engine in
eight windows. 62 runs failed in 5 to 12 seconds each, and the sweep started
the next alert at once. The pause above opened six times, after five alerts
each time. 33 alerts kept an error and no verdict. So a fourth guard exists:

- The gateway pause. Two gateway connection errors in sequence stop the
  scheduled runs. The pause has no end time. The scheduler tests the gateway
  before each scheduled run (:func:`soc_ai.webui.autotriage.probe_gateway`).
  The pause closes when the gateway is reachable: a test that gets an answer
  that is no connection failure, or a verdict from any run. A gateway that
  answers 401 or 404 is reachable, and the alarm and the pause above handle
  that error. The alerts that failed on the gateway then run again at once:
  their failed runs before the recovery no longer count toward the retry
  wait.

For about 27 hours to 2026-12-12 the audit trail could not take a record. Each
unattended acknowledge is fail-closed, so each one aborted, and the inherited
acknowledge loop went on to the next alert. Each sweep tried the full list
again: 125,843 aborted writes, about one each second, against a grid at its
shard limit. So a fifth guard exists:

- The write pause (:class:`WritePause`). A write that the audit trail refuses
  opens the pause at once. A write that Security Onion does not accept opens
  it only when the write of the next alert fails too, because one alert can
  answer 502 or time out while the grid answers the others. The open pause
  stops the unattended acknowledges of the sweep. After one minute one
  acknowledge is the test. A test that passes ends the pause, and the sweep
  acknowledges the other alerts. When the grid fails the test, the sweep
  writes the next alert, and an answer to that write ends the pause too. When
  that write fails too, or no other alert waits, the wait doubles, up to 30
  minutes. A test that the audit trail refuses doubles it too. A pass after
  the wait that finds no alert to acknowledge ends the pause. A failure of
  one alert, such as a 404, does not open it.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from soc_ai.audit.write_health import AUDIT_FAILING
from soc_ai.oracle import breaker
from soc_ai.store.investigations import FailedRuns

_LOGGER = logging.getLogger(__name__)

RETRY_FIRST_WAIT = timedelta(minutes=15)
"""The wait before the first retry of a failed alert. Each next wait doubles."""
RETRY_SLOW_WAIT = timedelta(hours=6)
"""The wait of an alert past its retry limit, and the longest wait of all."""
ALARM_AFTER = 5
"""Failed runs with one error in ALARM_WINDOW that open the alarm."""
ALARM_WINDOW = timedelta(hours=2)
# One alert alone puts at most 4 failures in any 2 h window at any limit up to
# 10: its waits are 15, 30, 60 and 120 minutes. So only two or more alerts can
# open the alarm.
ALARM_STALE = timedelta(hours=2)
"""An alarm with no failure for this long closes on the next verdict."""
PROBE_EVERY = timedelta(hours=1)
"""While an alarm is open, one failed alert runs again this often."""
PAUSE_AFTER = 5
"""Failed runs in a row, with no verdict between them, that pause the scheduler."""
PAUSE_FIRST = timedelta(minutes=15)
PAUSE_MAX = timedelta(hours=1)
MEMORY = timedelta(hours=24)
"""How long the failed error of an alert and its heal stay in memory."""

TIMEOUT_KEY = "timeout"
# Every shape a run that ran out of time takes. One timeout that recovers says
# the backend answers again, so they share one key.
_TIMEOUT_PHASES = frozenset(
    {"whole_run_backstop", "run_cancelled", "per_target_cap", "investigation_loop_timeout"}
)
_TIMEOUT_TYPES = frozenset({"TimeoutError", "CancelledError"})

RETRY_WAIT = "retry_wait"
RETRY_LIMIT = "retry_limit"

GATEWAY_PAUSE_AFTER = 2
"""Gateway connection errors in sequence that open the gateway pause."""

WRITE_PAUSE_FIRST = timedelta(minutes=1)
"""The wait before the first test write of an open write pause. Each failed test doubles it."""
WRITE_PAUSE_MAX = timedelta(minutes=30)
"""The longest wait between two test writes."""
# The causes of the write pause. They are the values of
# soc_ai.tools.write_exec.systemic_failure.
WRITE_CAUSE_AUDIT = "audit"
WRITE_CAUSE_GRID = "grid"
# The cause words of the log lines. The audit cause is the sentence of the
# console (soc_ai.audit.write_health.AUDIT_FAILING) with no stop, because the
# line adds it.
_WRITE_CAUSE_WORDS = {
    WRITE_CAUSE_AUDIT: AUDIT_FAILING.removesuffix("."),
    # A refusal and a lost answer have this one cause, so the words name both
    # (panel of 1.6.2, F10).
    WRITE_CAUSE_GRID: "Security Onion did not accept an acknowledge or did not answer it",
}

# The words of a connection that did not open, in the text of a model error.
# The production body: "litellm.InternalServerError: Hosted_vllmException -
# Cannot connect to host <engine>:8888".
_CONNECT_WORDS = (
    "cannot connect",
    "connection error",
    "connection refused",
    "connect call failed",
    "all connection attempts failed",
    "no route to host",
    "network is unreachable",
    "name or service not known",
)
# HTTP 502 and 503: the gateway names an engine that it cannot reach.
_UNREACHABLE_STATUS_RE = re.compile(r"status_code:\s*50[23]\b")
_SERVER_ERROR_RE = re.compile(r"status_code:\s*500\b")
# The model error of a gateway answer, and the errors of a connection to the
# gateway that did not open.
_HTTP_ERROR_TYPES = frozenset({"ModelHTTPError"})
_CONNECT_ERROR_TYPES = frozenset({"APIConnectionError", "ConnectError", "ConnectTimeout"})
_API_ERROR_TYPES = frozenset({"ModelAPIError"})


def _now() -> datetime:
    """The clock, aware UTC. Tests patch this."""
    return datetime.now(UTC)


def error_key(phase: str, error_type: str) -> str:
    """The error class of a failed run. All timeout shapes share one key."""
    if phase in _TIMEOUT_PHASES or error_type in _TIMEOUT_TYPES:
        return TIMEOUT_KEY
    return f"{error_type} in {phase}"


def is_gateway_connection_error(error_type: str, message: str) -> bool:
    """True when a run failed because the model engine could not be reached.

    Three shapes count: a gateway answer of HTTP 502 or 503, a gateway answer
    of HTTP 500 whose body names a connection that did not open, and a
    connection to the gateway itself that did not open. A timeout does not
    count, and an answer that refuses the request does not count: the engine
    answered. Those keep the rule of five failed runs in a row.
    """
    text = (message or "").lower()
    if error_type in _HTTP_ERROR_TYPES:
        if _UNREACHABLE_STATUS_RE.search(text):
            return True
        return bool(_SERVER_ERROR_RE.search(text)) and any(w in text for w in _CONNECT_WORDS)
    if error_type in _CONNECT_ERROR_TYPES:
        return True
    if error_type in _API_ERROR_TYPES:
        return any(w in text for w in _CONNECT_WORDS)
    return False


def describe(phase: str, error_type: str) -> str:
    """The error name the operator reads: "ModelHTTPError in synth_first_round1"."""
    return f"{error_type} in {phase}" if phase else error_type


def _doubled(times: int) -> int:
    """2 to the power ``times``, held at 2**8. The waits it scales stop at 6 hours.

    A pause that a long outage extends hundreds of times would otherwise
    multiply a timedelta past its range.
    """
    factor: int = 2 ** min(max(times, 0), 8)
    return factor


def retry_wait(count: int, limit: int) -> timedelta:
    """The wait after the ``count``-th failed run of one alert."""
    if count > limit:
        return RETRY_SLOW_WAIT
    return min(RETRY_FIRST_WAIT * _doubled(count - 1), RETRY_SLOW_WAIT)


def _count_words(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _span_words(wait: timedelta) -> str:
    minutes = int(wait.total_seconds() // 60)
    if minutes % 60 == 0:
        return _count_words(minutes // 60, "hour", "hours")
    return _count_words(minutes, "minute", "minutes")


def retry_rule_sentence(
    *, enabled: bool, interval_minutes: int, limit: int, window_words: str
) -> str:
    """The retry rule of a failed alert in force, in the words of the failed list.

    The rule of :class:`soc_ai.webui.autotriage._RetryBudget` and
    :func:`retry_wait`: only a scheduled sweep retries a failed alert, and the
    sweep reads the alerts of ``window_words``. No surface said whether
    soc-ai retries the failed alerts by itself (usability study 2026-11-22,
    B9). The words read the waits from the constants of this module, so the
    sentence follows a change of the rule.
    """
    if not enabled:
        return (
            "Continuous Auto-Investigate is off. soc-ai does not investigate a failed alert "
            "again by itself. Investigate again to get a verdict."
        )
    head = (
        "Continuous Auto-Investigate is on. A sweep starts every "
        f"{_count_words(interval_minutes, 'minute', 'minutes')} and reads the alerts of "
        f"{window_words}. The sweep investigates a failed alert of that window again."
    )
    slow = _span_words(RETRY_SLOW_WAIT)
    if limit <= 0:
        waits = f"Each retry waits {slow}."
    else:
        capped = f", up to {slow}" if retry_wait(limit, limit) >= RETRY_SLOW_WAIT else ""
        waits = (
            f"The first retry waits {_span_words(RETRY_FIRST_WAIT)}, and each next retry "
            f"waits twice as long{capped}. After {_count_words(limit, 'retry', 'retries')}, "
            f"the sweep retries the alert once every {slow}."
        )
    return f"{head} {waits} A verdict on the alert resets the count."


def retry_hold(limit: int, failed: FailedRuns | None, *, now: datetime) -> str | None:
    """Why the sweep holds a failed alert back, or None when it may run.

    ``now`` is naive UTC, the clock of ``failed.last_at``. The answer is a skip
    reason: ``retry_limit`` past the limit, else ``retry_wait``.
    """
    if failed is None or now - failed.last_at >= retry_wait(failed.count, limit):
        return None
    return RETRY_LIMIT if failed.count > limit else RETRY_WAIT


def _stamp(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")


def pause_text(until: datetime, streak: int, error: str) -> str:
    """The bell title while the pause is open."""
    return (
        f"Continuous Auto-Investigate is paused until {_stamp(until)} UTC. The last "
        f"{streak} investigations failed, and no investigation reached a verdict. "
        f"The last error is {error}. An investigation that reaches a verdict ends the pause."
    )


def gateway_pause_text(streak: int, error: str) -> str:
    """The bell title while the gateway pause is open."""
    return (
        f"Continuous Auto-Investigate is paused. The model gateway failed {streak} "
        f"investigations in a row with a connection error. The last error is {error}. soc-ai "
        "tests the gateway before each scheduled sweep. A test that passes ends the pause."
    )


def alarm_text(failures: int, error: str) -> str:
    """The bell title while an alarm is open."""
    return (
        f"{failures} investigations of Auto-Investigate failed with the same error: {error}. "
        "A failed alert waits longer before each retry. A verdict on one of these alerts closes "
        "this alarm."
    )


@dataclass
class ErrorAlarm:
    """One open alarm: runs keep failing with one error class."""

    key: str
    phase: str
    error_type: str
    since: datetime
    failures: int
    last_at: datetime
    last_probe_at: datetime | None = None

    def describe(self) -> str:
        return describe(self.phase, self.error_type)


@dataclass
class TriageHealth:
    """The alarms, the pause, the probes and the heals of this process.

    Every time is aware UTC.
    """

    # Failure times per error class in the last ALARM_WINDOW.
    recent: dict[str, list[datetime]] = field(default_factory=dict)
    alarms: dict[str, ErrorAlarm] = field(default_factory=dict)
    # alert id -> (error class, time) of its last failure.
    failed_class: dict[str, tuple[str, datetime]] = field(default_factory=dict)
    # alert id -> the verdict that healed its error class.
    forgiven: dict[str, datetime] = field(default_factory=dict)
    # Failed runs since the last verdict.
    streak: int = 0
    last_error: tuple[str, str] | None = None
    paused_until: datetime | None = None
    pause_since: datetime | None = None
    pause_count: int = 0
    # Gateway connection errors in sequence, and the gateway pause that two of
    # them open. The pause has no end time: a gateway test that passes ends it.
    gateway_streak: int = 0
    gateway_pause_since: datetime | None = None
    # The gateway connection errors of the open pause: the two that opened it
    # and each one after. The bell prints this count. Another failure resets
    # the streak, and the count of the open pause stays.
    gateway_pause_failures: int = 0
    # alert id -> the time of its last gateway connection error.
    gateway_failed: dict[str, datetime] = field(default_factory=dict)

    def _prune(self, at: datetime) -> None:
        for key in list(self.recent):
            kept = [t for t in self.recent[key] if at - t < ALARM_WINDOW]
            if kept:
                self.recent[key] = kept
            else:
                del self.recent[key]
        self.failed_class = {
            a: (k, t) for a, (k, t) in self.failed_class.items() if at - t < MEMORY
        }
        self.forgiven = {a: t for a, t in self.forgiven.items() if at - t < MEMORY}
        self.gateway_failed = {a: t for a, t in self.gateway_failed.items() if at - t < MEMORY}

    @property
    def gateway_paused(self) -> bool:
        """True while the gateway pause is open."""
        return self.gateway_pause_since is not None

    def blocks_sweep(self, at: datetime | None = None) -> bool:
        """True while a scheduled run must not start: either pause is open."""
        return self.gateway_paused or self.is_paused(at)

    def _record_gateway(self, alert_id: str, is_gateway: bool, at: datetime) -> None:
        """Count the gateway connection errors in sequence. Two open the pause."""
        if not is_gateway:
            self.gateway_streak = 0
            return
        self.gateway_streak += 1
        self.gateway_failed[alert_id] = at
        if self.gateway_pause_since is not None:
            self.gateway_pause_failures += 1
        elif self.gateway_streak >= GATEWAY_PAUSE_AFTER:
            self.gateway_pause_since = at
            self.gateway_pause_failures = self.gateway_streak
            _LOGGER.warning(
                "auto-triage: the model gateway failed %d runs in a row with a connection "
                "error. Continuous Auto-Investigate is paused. A gateway test that passes "
                "ends the pause.",
                self.gateway_streak,
            )

    def record_gateway_recovered(
        self, stored_alerts: list[str] | None = None, *, at: datetime | None = None
    ) -> list[str]:
        """The gateway is reachable: close the gateway pause. Returns the healed alerts.

        A gateway test that gets an answer calls this, and so does a verdict
        of any run.

        Each alert that failed on the gateway gets its runs back: its failed
        runs before this moment no longer count toward the retry wait, so the
        next sweep runs it at once. ``stored_alerts`` are the alerts that the
        store names with a gateway connection error and no verdict, which
        covers the failures of an earlier process.
        """
        at = at or _now()
        healed = sorted({*self.gateway_failed, *(stored_alerts or [])})
        for alert_id in healed:
            self.forgiven[alert_id] = at
        self.gateway_failed = {}
        self.gateway_streak = 0
        self.gateway_pause_since = None
        self.gateway_pause_failures = 0
        return healed

    def record_failure(
        self,
        alert_id: str,
        phase: str,
        error_type: str,
        *,
        message: str = "",
        at: datetime | None = None,
    ) -> tuple[bool, bool]:
        """Record one failed run. Returns (the alarm opened, the pause opened).

        Only a transition returns True, so a caller can log once per outage.
        ``message`` is the error text of the run. It tells a gateway
        connection error from another failure, for the gateway pause.
        """
        at = at or _now()
        self._prune(at)
        self._record_gateway(alert_id, is_gateway_connection_error(error_type, message), at)
        key = error_key(phase, error_type)
        self.recent.setdefault(key, []).append(at)
        self.failed_class[alert_id] = (key, at)
        self.last_error = (phase, error_type)
        self.streak += 1

        alarm_opened = False
        alarm = self.alarms.get(key)
        if alarm is not None:
            alarm.failures += 1
            alarm.last_at = at
            alarm.phase = phase
            alarm.error_type = error_type
        elif len(self.recent[key]) >= ALARM_AFTER:
            alarm = ErrorAlarm(
                key=key,
                phase=phase,
                error_type=error_type,
                since=at,
                failures=len(self.recent[key]),
                last_at=at,
            )
            self.alarms[key] = alarm
            alarm_opened = True
            _LOGGER.warning(
                "auto-triage: %d runs failed with the same error in two hours: %s. "
                "The bell shows an alarm.",
                alarm.failures,
                alarm.describe(),
            )

        pause_opened = False
        if self.streak >= PAUSE_AFTER:
            self.paused_until = at + min(PAUSE_FIRST * _doubled(self.pause_count), PAUSE_MAX)
            self.pause_count += 1
            if self.pause_since is None:
                self.pause_since = at
                pause_opened = True
                _LOGGER.warning(
                    "auto-triage: %d runs failed in a row, and no run reached a verdict. "
                    "Continuous Auto-Investigate is paused until %s.",
                    self.streak,
                    breaker.iso(self.paused_until),
                )
        return alarm_opened, pause_opened

    def record_verdict(self, alert_id: str, *, at: datetime | None = None) -> None:
        """Record a run that reached a real verdict. Idempotent.

        The verdict ends the pause and gives no retries back. A verdict on an
        alert that failed with error class K closes alarm K and heals every
        alert that failed with K. Any other alarm with no failure for
        ALARM_STALE closes too, and heals nothing.
        """
        at = at or _now()
        self.streak = 0
        self.gateway_streak = 0
        if self.gateway_pause_since is not None:
            # A run reached a verdict, so the gateway answers. The pause held
            # the scheduled runs after a press had reached a verdict.
            self.record_gateway_recovered(at=at)
            _LOGGER.info("auto-triage: a run reached a verdict. The gateway pause is closed.")
        if self.pause_since is not None:
            self.paused_until = None
            self.pause_since = None
            self.pause_count = 0
            _LOGGER.info("auto-triage: a run reached a verdict. The pause is closed.")
        entry = self.failed_class.get(alert_id)
        if entry is not None:
            key = entry[0]
            for other, (other_key, _t) in self.failed_class.items():
                if other_key == key:
                    self.forgiven[other] = at
            self.recent.pop(key, None)
            alarm = self.alarms.pop(key, None)
            if alarm is not None:
                _LOGGER.info(
                    "auto-triage: a run of a failed alert reached a verdict. "
                    "The alarm for %s is closed.",
                    alarm.describe(),
                )
            self.failed_class.pop(alert_id, None)
        for key, alarm in list(self.alarms.items()):
            if at - alarm.last_at >= ALARM_STALE:
                del self.alarms[key]
                _LOGGER.info(
                    "auto-triage: no run failed with %s in two hours. The alarm is closed.",
                    alarm.describe(),
                )

    def is_paused(self, at: datetime | None = None) -> bool:
        """True while the scheduled runs wait."""
        at = at or _now()
        return self.paused_until is not None and self.paused_until > at

    def take_probe(self, alert_id: str, *, at: datetime | None = None) -> bool:
        """Admit a held alert as the probe of its open alarm, once an hour."""
        at = at or _now()
        entry = self.failed_class.get(alert_id)
        if entry is None:
            return False
        alarm = self.alarms.get(entry[0])
        if alarm is None:
            return False
        last = alarm.last_at
        if alarm.last_probe_at is not None and alarm.last_probe_at > last:
            last = alarm.last_probe_at
        if at - last < PROBE_EVERY:
            return False
        alarm.last_probe_at = at
        _LOGGER.info(
            "auto-triage: alert_id=%s runs again as a test of the alarm for %s.",
            alert_id,
            alarm.describe(),
        )
        return True

    def heal_since(self, alert_id: str) -> datetime | None:
        """The verdict that healed the error class of this alert, or None."""
        return self.forgiven.get(alert_id)

    def newest_alarm(self) -> ErrorAlarm | None:
        if not self.alarms:
            return None
        return max(self.alarms.values(), key=lambda a: a.since)

    def bell_row(self, at: datetime | None = None) -> tuple[str, str, datetime] | None:
        """(id, title, since) of the one bell row, or None when all is well.

        The id carries the start of the outage: the newest alarm, else the
        pause. One id holds for one outage, and a new error class gets a new id.
        """
        at = at or _now()
        alarm = self.newest_alarm()
        paused = self.is_paused(at)
        if self.gateway_pause_since is not None:
            # The gateway pause is the cause that the operator can act on, so
            # it has the bell row while it is open.
            error = describe(*self.last_error) if self.last_error else "an unknown error"
            return (
                f"auto-triage-gateway:{breaker.iso(self.gateway_pause_since)}",
                gateway_pause_text(self.gateway_pause_failures, error),
                self.gateway_pause_since,
            )
        if alarm is None and not paused:
            return None
        since = alarm.since if alarm is not None else (self.pause_since or at)
        row_id = f"auto-triage-failing:{breaker.iso(since)}"
        if alarm is not None and not paused:
            return row_id, alarm_text(alarm.failures, alarm.describe()), since
        if self.last_error is not None:
            error = describe(*self.last_error)
        elif alarm is not None:
            error = alarm.describe()
        else:
            error = "an unknown error"
        until = self.paused_until or at
        return row_id, pause_text(until, self.streak, error), since

    def status_fields(self, at: datetime | None = None) -> dict[str, Any]:
        """The fields GET /auto-triage adds for the Status page."""
        at = at or _now()
        paused = self.is_paused(at)
        alarm = self.newest_alarm()
        gateway_paused = self.gateway_paused
        if alarm is not None:
            alarm_error: str | None = alarm.describe()
        elif (paused or gateway_paused) and self.last_error is not None:
            alarm_error = describe(*self.last_error)
        else:
            alarm_error = None
        # The end of the last pause holds until a verdict closes the pause.
        # The next scheduled run comes up to one interval after it, so the
        # Status page measures an overdue run from this moment.
        open_pause = self.pause_since is not None and self.paused_until is not None
        return {
            "paused_until": breaker.iso(self.paused_until) if paused else None,
            "pause_ends": breaker.iso(self.paused_until) if open_pause else None,
            "failed_in_a_row": (
                self.gateway_pause_failures if gateway_paused else self.streak if paused else 0
            ),
            # The gateway pause has no end time, so paused_until stays None.
            "gateway_paused": gateway_paused,
            "alarm_error": alarm_error,
            "alarm_failures": alarm.failures if alarm is not None else 0,
        }


@dataclass
class WritePause:
    """The pause of the unattended acknowledges of auto-triage. Every time is aware UTC.

    The shape of the Oracle route breaker (:mod:`soc_ai.oracle.breaker`): a
    failure opens it, it holds a wait, and an answer closes it. The caller
    (:func:`soc_ai.webui.autotriage._ack_inherited_fps`) decides what a
    failure is. An audit abort opens the pause at once. A grid failure opens
    it only when the write of the next alert fails too, because one alert can
    answer 502 while the grid answers the others (review 2026-12-12).

    The difference from the breaker is the test: when the wait is over, the
    pause stays open and lets one write through. A write that the audit trail
    takes and the grid answers closes it. When the grid fails the test, the
    caller writes the next alert, and an answer to that write closes it too.
    A test that fails with the write after it, or with no next alert, doubles
    the wait, up to WRITE_PAUSE_MAX.

    A pass after the wait that finds no alert to acknowledge closes it too
    (:meth:`record_idle`). No alert waits then, so nothing is paused. Review
    2026-12-12: an analyst acknowledged the waiting alerts by hand, and the
    pause stayed open with its wait in the past until a restart.
    """

    # The first failure of the open pause. None while no pause is open.
    pause_since: datetime | None = None
    # The end of the wait: from then one write runs as a test.
    paused_until: datetime | None = None
    # WRITE_CAUSE_AUDIT or WRITE_CAUSE_GRID, the cause of the last failure.
    cause: str | None = None
    # Failures since the pause opened. Each one doubles the next wait.
    failures: int = 0
    # The alerts that the last pass with a failed write held back: the alert
    # of that write, and each later one that passed every guard. A pass inside
    # the wait reads nothing, so it reports this count.
    waiting: int = 0

    def allows(self, at: datetime | None = None) -> bool:
        """True when a write may run: no pause is open, or its wait is over."""
        if self.paused_until is None:
            return True
        return (at or _now()) >= self.paused_until

    def record_failure(self, cause: str, *, at: datetime | None = None) -> bool:
        """Record a write that every next write fails too. True when this opened the pause.

        Only the transition logs a warning. A failed test moves the wait and
        logs at debug level, so an outage of a day writes one warning.
        """
        at = at or _now()
        self.paused_until = at + min(WRITE_PAUSE_FIRST * _doubled(self.failures), WRITE_PAUSE_MAX)
        self.failures += 1
        self.cause = cause
        words = _WRITE_CAUSE_WORDS.get(cause, "An acknowledge failed")
        if self.pause_since is not None:
            _LOGGER.debug(
                "auto-triage: the test acknowledge failed. %s. The next test is at %s.",
                words,
                breaker.iso(self.paused_until),
            )
            return False
        self.pause_since = at
        _LOGGER.warning(
            "auto-triage: %s. Automatic acknowledge is paused. soc-ai tests one acknowledge "
            "at %s. A test that passes ends the pause.",
            words,
            breaker.iso(self.paused_until),
        )
        return True

    def record_answer(self, *, at: datetime | None = None) -> bool:
        """Record a write that the audit trail took and the grid answered.

        True when this closed the pause. A 404 for one alert counts: the
        intent record landed, and the grid answered.
        """
        if self.pause_since is None:
            return False
        _LOGGER.info(
            "auto-triage: a test acknowledge passed. Automatic acknowledge continues. "
            "The pause started at %s.",
            breaker.iso(self._close()),
        )
        return True

    def record_idle(self, *, at: datetime | None = None) -> bool:
        """Record a pass after the wait that made no write. True when this closed the pause.

        The pass found no alert to acknowledge: each candidate was acknowledged
        already or held back by a guard, or the sweep planned no candidate.
        Inside the wait the pause holds, because the failure is recent.
        """
        if self.pause_since is None or not self.allows(at):
            return False
        _LOGGER.info(
            "auto-triage: no alert waits for an automatic acknowledge. The pause ends. "
            "The pause started at %s.",
            breaker.iso(self._close()),
        )
        return True

    def _close(self) -> datetime | None:
        """Close the pause and return its start."""
        since = self.pause_since
        self.pause_since = None
        self.paused_until = None
        self.cause = None
        self.failures = 0
        self.waiting = 0
        return since

    def status_fields(self) -> dict[str, Any]:
        """The fields GET /auto-triage adds for the console."""
        return {
            "ack_paused_since": breaker.iso(self.pause_since),
            "ack_paused_until": breaker.iso(self.paused_until),
            "ack_pause_cause": self.cause,
        }


__all__ = [
    "ALARM_AFTER",
    "ALARM_STALE",
    "ALARM_WINDOW",
    "GATEWAY_PAUSE_AFTER",
    "MEMORY",
    "PAUSE_AFTER",
    "PAUSE_FIRST",
    "PAUSE_MAX",
    "PROBE_EVERY",
    "RETRY_FIRST_WAIT",
    "RETRY_LIMIT",
    "RETRY_SLOW_WAIT",
    "RETRY_WAIT",
    "WRITE_CAUSE_AUDIT",
    "WRITE_CAUSE_GRID",
    "WRITE_PAUSE_FIRST",
    "WRITE_PAUSE_MAX",
    "ErrorAlarm",
    "TriageHealth",
    "WritePause",
    "alarm_text",
    "describe",
    "error_key",
    "gateway_pause_text",
    "is_gateway_connection_error",
    "pause_text",
    "retry_hold",
    "retry_wait",
]
