"""The bounds of a bulk write: the caps of one press and the one acknowledge fan-out.

Caps of one press:

* :data:`STORE_CAP`: a store verb (dismiss, archive, restore) takes at most
  2,000 records. Production held 1,207 old false positives, so one press
  covers them.
* :data:`SYNC_CAP`: up to 500 records finish in the request. A larger press
  answers 202 and works in the background.
* :data:`ACK_RULE_CAP` and :data:`ACK_ALERT_CAP`: an Acknowledge press takes
  at most 200 rules and 2,000 alerts. It always answers 202.
* :data:`INNER_CALL_CAP`: one press makes at most 200 replays of a route.
  The rate limit of the app is 1,200 calls a minute.

A press over a cap takes the cap, and its label states it: "Archive 2,000 of
3,410 investigations".

Every acknowledge fan-out calls :func:`ack_bounded`. It writes one alert at a
time and stops at the first failure that each next write meets too (the audit
trail refused the intent record, or Security Onion refused or did not answer).
After a write with no answer it reads the state of the alert again, so the
press states what landed. It holds one lock for each alert, so two presses at
the same moment make one write of each alert (:class:`_AckGuard`).
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from weakref import WeakValueDictionary

STORE_CAP = 2000
SYNC_CAP = 500
ACK_ALERT_CAP = 2000
ACK_RULE_CAP = 200
INNER_CALL_CAP = 200
# The grid reads of a plan that run at once: the counts of the alert groups.
# The acknowledge writes go one at a time (ack_bounded).
ACK_CONCURRENCY = 8
# The pause before the read of an alert after a write with no answer.
# Security Onion runs the write as an update by query with a refresh, and a
# write whose answer timed out can still end in the grid. The read after the
# pause has a better chance to see it.
REREAD_PAUSE_S = 2.0
# How long the guard keeps the time of a write that landed. A press reads the
# grid and then writes at most ACK_ALERT_CAP alerts, one at a time.
LANDING_KEPT_S = 15 * 60.0

_LOGGER = logging.getLogger(__name__)


@dataclass
class AckReport:
    """The result of one acknowledge fan-out, per alert id.

    ``done``: the writes that landed. ``failed``: the writes that Security
    Onion refused for one alert, and the writes that raised. ``refused``: the
    part of ``failed`` that Security Onion answered with an error. ``held_back``:
    the alerts that got no write, because an earlier write met a failure that
    each next write meets too. ``unconfirmed``: the writes with no answer
    that the read after them did not find acknowledged. They can have taken
    effect, and the next read of the grid state settles them. A read that
    found the alert open proves nothing: Security Onion can end the update
    after the read (round 2 dogfood, safety S4). ``already_acknowledged``: the caller read
    the alert as acknowledged in the grid state, so it got no write.
    ``overtaken`` is the part of ``already_acknowledged`` that another press
    wrote after the caller read the grid state (panel of 1.6.2, L13).
    ``cause`` is ``grid`` or ``audit`` when the fan-out stopped, else None.
    ``rechecked`` holds the state that the read after a write with no answer
    found: True for an alert that the grid holds acknowledged. ``no_answer``
    is True when the write that stopped the fan-out got no answer, so the
    console states "did not answer" and not "did not accept" (recheck of
    round 2, RC-CON-05).
    """

    done: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    held_back: list[str] = field(default_factory=list)
    unconfirmed: list[str] = field(default_factory=list)
    already_acknowledged: list[str] = field(default_factory=list)
    overtaken: list[str] = field(default_factory=list)
    cause: str | None = None
    rechecked: dict[str, bool] = field(default_factory=dict)
    no_answer: bool = False

    @property
    def answered(self) -> bool:
        """True when Security Onion answered the write that stopped the fan-out with an error."""
        return self.cause == "grid" and not self.no_answer

    def landed(self) -> dict[str, bool]:
        """True for each alert whose write landed or that was acknowledged before."""
        ok = set(self.done) | set(self.already_acknowledged)
        ids = [
            *self.done,
            *self.failed,
            *self.held_back,
            *self.unconfirmed,
            *self.already_acknowledged,
        ]
        return {alert_id: alert_id in ok for alert_id in ids}


class _AckGuard:
    """What the presses in progress share: one lock and one landing for each alert.

    Each press reads the grid state and then writes, with awaits between the
    two. Two presses at the same moment both read an alert as open and both
    wrote it. A press now takes the lock of the alert for its write and the
    read after it, and it sends no write when a write of the alert landed
    after the press read the grid. A write that failed, or that nobody
    confirmed, leaves no landing, so the next press tries. soc-ai is one
    process, so the memory of the app is enough.
    """

    def __init__(self) -> None:
        self._locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()
        # The monotonic time of the last landing of each alert, the oldest first.
        self._landed: dict[str, float] = {}

    def lock(self, alert_id: str) -> asyncio.Lock:
        """The one lock of the alert. No await comes between the get and the create."""
        lock = self._locks.get(alert_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[alert_id] = lock
        return lock

    def landed_since(self, alert_id: str, since: float) -> bool:
        """Whether a write of the alert landed at or after ``since``."""
        at = self._landed.get(alert_id)
        return at is not None and at >= since

    def record(self, alert_id: str) -> None:
        """Note that a write of the alert landed now, and drop the old landings."""
        now = time.monotonic()
        self._landed.pop(alert_id, None)
        self._landed[alert_id] = now
        while (first := next(iter(self._landed))) and self._landed[first] < now - LANDING_KEPT_S:
            del self._landed[first]


def _ack_guard(app_state: Any) -> _AckGuard:
    """The guard of the app, made at its first press."""
    guard = getattr(app_state, "_ack_guard", None)
    if not isinstance(guard, _AckGuard):
        guard = _AckGuard()
        app_state._ack_guard = guard
    return guard


def refused_hint(failed: int, refused: int) -> str | None:
    """The cause of ``failed`` writes as the toast states it, or None when no cause is known.

    ``refused`` counts the part of ``failed`` that Security Onion answered
    with an error. The toast states the counts itself, so the hint holds no
    count: the toast read "1 alert failed. 1 alert failed." and no cause.
    """
    if failed <= 0 or refused < failed:
        return None
    return f"Security Onion did not accept the {'write' if failed == 1 else 'writes'}."


async def reread_acknowledged(app_state: Any, alert_id: str, at: str | None) -> bool | None:
    """``event.acknowledged`` of one alert, read in a narrow window around ``at``.

    True or False when the grid answered with the alert. None when no time is
    known, when the window holds no such alert, or when the read failed or ran
    past ``webui_grid_timeout_s``. With no time there is no read: a search
    for one id with no window took 37.8 s on the range, and the grid that did
    not answer the write is already slow. The window is the near window of the
    id lookup (:data:`soc_ai.so_client.id_lookup.NEAR` on each side) and
    nothing wider. The read takes ``_source``, because an Elastic Defend index
    does not map the field and Security Onion writes it there.
    """
    from soc_ai.so_client import id_lookup  # noqa: PLC0415 - lazy
    from soc_ai.so_client.fields import get_dotted  # noqa: PLC0415 - lazy

    elastic = getattr(app_state, "elastic", None)
    settings = getattr(app_state, "settings", None)
    if at is None or elastic is None or settings is None:
        return None
    try:
        if REREAD_PAUSE_S > 0:
            await asyncio.sleep(REREAD_PAUSE_S)
        async with asyncio.timeout(float(settings.webui_grid_timeout_s)):
            found = await id_lookup.find_ids(
                elastic,
                settings.events_index_pattern,
                [alert_id],
                times={alert_id: at},
                margins=(id_lookup.NEAR,),
                source=["event.acknowledged"],
            )
    except Exception as exc:  # the read failed: the write stays unconfirmed
        _LOGGER.warning(
            "bulk acknowledge: the read of %s after the write failed: %r", alert_id, exc
        )
        return None
    for hit in found.hits:
        if str(hit.get("_id")) == alert_id:
            return bool(get_dotted(hit.get("_source") or {}, "event.acknowledged"))
    return None


async def reread_lost_acknowledge(app_state: Any, alert_id: str, at: str | None) -> bool | None:
    """:func:`reread_acknowledged` after an acknowledge with no answer, with its result kept.

    A read that finds the alert acknowledged also takes that one write out of
    the record of the Status page. The record said "did not accept" for a
    write that this read had settled (panel of 1.6.2, F10). Each path that
    reads an alert again after its write calls this function.
    """
    from soc_ai.tools.write_exec import grid_write_record  # noqa: PLC0415 - lazy

    state = await reread_acknowledged(app_state, alert_id, at)
    if state:
        grid_write_record(app_state).settle("ack_alert", alert_id)
    return state


# The fields that name the row of an alert on the Alerts page
# (soc_ai.so_client.fields.detection_name_of_source).
_NAME_FIELDS = ("rule.name", "notice.note", "event.dataset", "event.category")


async def read_acknowledged(
    app_state: Any,
    alert_ids: Sequence[str],
    times: Mapping[str, Any],
    *,
    rules: dict[str, str] | None = None,
) -> set[str]:
    """The alerts of ``alert_ids`` that the grid holds acknowledged, by one complete read.

    The read asks each alert with a known time in the near window of the id
    lookup, and no alert with no time: a search for one id with no window
    took 37.8 s on the range. An alert with no time is in no answer, and its
    write goes out as before. The read asks for a complete answer and has the
    bound of a grid read of the console. An error, a partial answer and the
    bound raise, so the caller sends no write on a read that it did not get.
    A real grid, 2026-12-21: a second acknowledge of the same alert sent a
    second write, because the route read no state first. ``rules`` takes the
    name of the Alerts row of each alert that the read found.
    """
    from soc_ai.so_client import id_lookup  # noqa: PLC0415 - lazy
    from soc_ai.so_client.fields import (  # noqa: PLC0415 - lazy
        detection_name_of_source,
        get_dotted,
    )

    elastic = getattr(app_state, "elastic", None)
    settings = getattr(app_state, "settings", None)
    timed = {
        alert_id: at
        for alert_id in dict.fromkeys(str(i or "") for i in alert_ids)
        if alert_id and (at := id_lookup.as_utc(times.get(alert_id))) is not None
    }
    if elastic is None or settings is None or not timed:
        return set()
    async with asyncio.timeout(float(settings.webui_grid_timeout_s)):
        found = await id_lookup.find_ids(
            elastic,
            settings.events_index_pattern,
            list(timed),
            times=timed,
            margins=(id_lookup.NEAR,),
            source=["event.acknowledged", *(_NAME_FIELDS if rules is not None else ())],
            require_complete=True,
        )
    for hit in found.hits if rules is not None else ():
        name = detection_name_of_source(
            hit.get("_source") or {},
            notices_by_note=getattr(settings, "webui_extra_detections", True),
        )
        if rules is not None and name:
            rules[str(hit.get("_id"))] = name
    return {
        str(hit.get("_id"))
        for hit in found.hits
        if str(hit.get("_id")) in timed
        and bool(get_dotted(hit.get("_source") or {}, "event.acknowledged"))
    }


def _open_ids(
    alert_ids: Sequence[str], acked: Collection[str], report: AckReport, record: Any
) -> list[str]:
    """The alerts that take a write, each one time. The others go on the report."""
    ids: dict[str, None] = {}
    for alert_id in dict.fromkeys(str(raw or "") for raw in alert_ids):
        if not alert_id:
            continue
        if alert_id in acked:
            report.already_acknowledged.append(alert_id)
            # An earlier write of this alert with no answer landed.
            record.settle("ack_alert", alert_id)
            continue
        ids[alert_id] = None
    return list(ids)


async def _send_ack(
    app_state: Any,
    alert_id: str,
    at: str | None,
    report: AckReport,
    record: Any,
    *,
    session_id: str,
    user: str,
) -> str | None:
    """Send one acknowledge, and put its result on the report. The cause of a stop, or None."""
    from soc_ai.tools.write_exec import (  # noqa: PLC0415 - lazy, keeps the import light
        SYSTEMIC_GRID,
        execute_write_tool,
        systemic_failure,
    )

    args: dict[str, Any] = {"alert_id": alert_id}
    if at is not None:
        args["alert_time"] = at
    try:
        _result, error = await execute_write_tool(
            "ack_alert",
            args,
            auth=app_state.auth,
            settings=app_state.settings,
            audit=getattr(app_state, "audit", None),
            session_id=session_id,
            user=user,
            grid_record=record,
        )
    except Exception as exc:  # one write that raised fails alone
        _LOGGER.warning("bulk acknowledge: the write of %s raised: %r", alert_id, exc)
        report.failed.append(alert_id)
        return None
    if error is None:
        report.done.append(alert_id)
        return None
    cause = systemic_failure(error)
    if getattr(error, "answered", True) is not False:
        report.failed.append(alert_id)
        if getattr(error, "refused", False):
            report.refused.append(alert_id)
        return cause
    report.no_answer = True
    state = await reread_lost_acknowledge(app_state, alert_id, at)
    if state is not None:
        report.rechecked[alert_id] = state
    (report.done if state else report.unconfirmed).append(alert_id)
    return cause or SYSTEMIC_GRID


async def ack_bounded(
    app_state: Any,
    alert_ids: Sequence[str],
    *,
    session_id: str,
    user: str,
    known_acked: Collection[str] = (),
    times: Mapping[str, Any] | None = None,
    since: float | None = None,
    rules: str | Mapping[str, str] | None = None,
) -> AckReport:
    """Acknowledge each alert through the audited write path, one at a time, with the systemic stop.

    Each write goes through :func:`soc_ai.tools.write_exec.execute_write_tool`
    with the record of refused writes of ``app_state``, so each write keeps
    its own fail-closed intent record.

    * The writes go one at a time. The auth client holds one lock for each
      write anyway, and a write that waited on the lock had passed the check
      of the stop already. The range, 2026-12-18: a press of 6 alerts gave 6
      read timeouts of 30 s in a row and stalled Elasticsearch for 5 minutes.
    * The first failure that each next write meets too stops the fan-out
      (:func:`soc_ai.tools.write_exec.systemic_failure`: ``grid`` or
      ``audit``), and so does the first write with no answer. Each alert
      after it is ``held_back``, with no write and no intent record. A grid
      outage therefore costs one write.
    * After a write with no answer, :func:`reread_lost_acknowledge` reads the
      alert again. True: the write landed (``done``). False or no answer:
      ``unconfirmed``, because the write can still take effect. Only an
      answer of Security Onion makes a write ``failed``.
    * ``times`` holds the time of each alert, for example its ``@timestamp``.
      The write passes it as ``alert_time``, so Security Onion searches a
      narrow range (:mod:`soc_ai.tools.ack_alert`), and the read after a write
      with no answer searches near it.
    * ``known_acked`` names the alerts that the caller read as acknowledged in
      the grid state. They get no write and count as ``already_acknowledged``.
      Security Onion answers one generic 400 for an alert that was
      acknowledged before and for other faults, so the error text cannot tell.
    * ``since`` is the :func:`time.monotonic` time from before the caller read
      the grid state, and the default is the time of this call. An alert that
      another press wrote after it gets no second write. It counts as
      ``already_acknowledged`` and as ``overtaken`` (:class:`_AckGuard`).
    * ``rules`` names the rule of all alerts, or of each alert. The store keeps
      ``user`` as the person of the last acknowledge of each alert that this
      call wrote (:mod:`soc_ai.store.rule_marks`), also when the fan-out ends
      early. A write that only the read after it found done names nobody.
    """
    from soc_ai.store import rule_marks  # noqa: PLC0415 - lazy, keeps the import light
    from soc_ai.store.auth import utcnow  # noqa: PLC0415 - lazy
    from soc_ai.tools._so_api import alert_time_text  # noqa: PLC0415 - lazy
    from soc_ai.tools.write_exec import (  # noqa: PLC0415 - lazy, keeps the import light
        grid_write_record,
    )

    report = AckReport()
    read_at = time.monotonic() if since is None else since
    guard = _ack_guard(app_state)
    record = grid_write_record(app_state)
    ids = _open_ids(alert_ids, set(known_acked), report, record)
    if not ids:
        return report
    known = times or {}
    landed: dict[str, datetime] = {}

    async def write(alert_id: str) -> str | None:
        """One write under the lock of its alert. The cause that stops the fan-out, or None."""
        async with guard.lock(alert_id):
            if guard.landed_since(alert_id, read_at):
                report.already_acknowledged.append(alert_id)
                report.overtaken.append(alert_id)
                return None
            stop = await _send_ack(
                app_state,
                alert_id,
                alert_time_text(known.get(alert_id)),
                report,
                record,
                session_id=session_id,
                user=user,
            )
            if report.done and report.done[-1] == alert_id:
                guard.record(alert_id)
                if alert_id not in report.rechecked:
                    landed[alert_id] = utcnow()
            return stop

    try:
        for index, alert_id in enumerate(ids):
            stopped = await write(alert_id)
            if stopped is not None:
                report.cause = stopped
                report.held_back.extend(ids[index + 1 :])
                _stop_log(report, alert_id, stopped)
                break
    finally:
        await rule_marks.note_acknowledged(
            getattr(app_state, "db_sessionmaker", None),
            landed,
            by=user,
            times=known,
            rules=rules,
        )
    return report


# The read after a write with no answer, in the words of the stop log.
_REREAD_WORDS = {
    True: "The read after it found the alert acknowledged.",
    False: "The read after it found the alert open.",
}


def _stop_log(report: AckReport, alert_id: str, cause: str) -> None:
    """The log line of a stop, in the words of the write that stopped the fan-out.

    The line read "a write failed, and each next write fails too" for a write
    with no answer that the read after it found acknowledged (Fable review of
    round 2, lane 2).
    """
    if alert_id in report.rechecked:
        what = (
            f"Security Onion did not answer the write of {alert_id}. "
            f"{_REREAD_WORDS[report.rechecked[alert_id]]}"
        )
    elif alert_id in report.unconfirmed:
        what = (
            f"Security Onion did not answer the write of {alert_id}. "
            "The read after it got no answer."
        )
    else:
        what = f"The write of {alert_id} failed, and each next write fails too."
    _LOGGER.warning(
        "bulk acknowledge: %s The cause is %s. %d alerts after it get no write.",
        what,
        cause,
        len(report.held_back),
    )


__all__ = [
    "ACK_ALERT_CAP",
    "ACK_CONCURRENCY",
    "ACK_RULE_CAP",
    "INNER_CALL_CAP",
    "LANDING_KEPT_S",
    "REREAD_PAUSE_S",
    "STORE_CAP",
    "SYNC_CAP",
    "AckReport",
    "ack_bounded",
    "read_acknowledged",
    "refused_hint",
    "reread_acknowledged",
    "reread_lost_acknowledge",
]
