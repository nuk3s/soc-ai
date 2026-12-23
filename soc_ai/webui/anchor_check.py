"""Whether the anchor document of a promotion is a Security Onion alert.

The anchor rule refuses a Security Onion write on a document that a promoted
finding or lead uses as its anchor. An anchor is often plain telemetry: a Zeek
or host-log record with no alert behind it. A later run on the same document
must not turn that record into a write. The rule refused real alerts too. On
the range lead 17 cites the Suricata alert WMIExec, and "Escalate to case" on
the investigation of that alert was refused (dogfood 2026-10-21).

The rule now refuses only an anchor that is not an alert. A document is an
alert when the alert feed holds it: the filter of the Alerts page and of the
doctor's "alerts feed filter" row (:func:`alerts_query.feed_sources`). The age
of the document does not change the answer. :func:`alert_status` answers a
batch of ids with a few grid searches, so a list page pays a few searches, and
the answers stay in a cache per app.

A search with no time window opened every shard of the grid. On the range
(374 shards) it took 37.8 s, past the 12 s bound, so the check answered
:data:`UNKNOWN` on each call (review 2026-12-12, finding 4). The store holds
the event time of each anchor (:func:`inv_svc.lookup_times`), and the check
searches a window around it (:mod:`soc_ai.so_client.id_lookup`):

1. the feed in the near window;
2. the documents of the near window, with no feed filter, for the ids that
   step 1 did not find. A document there is telemetry, and it costs no wider
   search. An anchor is often telemetry, so this step saves the far search;
3. the feed in the far window, for the ids that the near window does not hold.

An id with no stored time is asked with no window, as before. That search
runs beside steps 1 to 3.

One bound of ``webui_grid_timeout_s`` covers the near phase (steps 1 and 2)
and the phase with no window of a batch. Each phase answers for its own ids.
Each phase has its own failure hold, so an answer of the near window does not
end the hold of a far search that fails.

The far phase (step 3) runs outside the request path. On the range the far
search for an anchor that the grid no longer holds took 27 s cold. The list
call held 12 s, the anchor stayed UNKNOWN, and the search ran again each time
the hold expired (round 3 of review 2026-12-12). The cache now owns one
background task that runs the far searches one at a time, each with its own
bound of :data:`FAR_TIMEOUT_S`. A call answers from the cache. It waits at
most :data:`FAR_WAIT_S` for a far search, so a warm grid still answers on the
first call. An id whose far search has not answered is UNKNOWN. A far search
that fails holds for :data:`FAR_FAILURE_HOLD_S`, and the hold doubles up to
:data:`FAR_FAILURE_HOLD_MAX_S`. A far search with no hit answers NOT_ALERT,
the answer that an aged-out alert had before the time windows, on a grid that
answered.

A grid failure answers :data:`UNKNOWN`, and the rule refuses an unknown anchor
with its own sentence. A failure is not a "no": the grid can hold the alert.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

from soc_ai.so_client import id_lookup
from soc_ai.store import investigations as inv_svc
from soc_ai.webui import alerts_query

_LOGGER = logging.getLogger(__name__)

# The answers of :func:`alert_status`.
ALERT = "alert"
NOT_ALERT = "not_alert"
UNKNOWN = "unknown"

# How long an answer stands. A document does not move in or out of the feed,
# so the bound is for memory and for a filter change.
ANSWER_TTL_S = 6 * 3600.0
# How long a failed read stands. The needs-you count polls every 15 seconds
# from each tab. A sick grid then gets one read in this time, from all tabs.
# Each failure in a row doubles the hold, up to FAILURE_HOLD_MAX_S, and an
# answer resets it. A read of a dead grid waits for the whole grid timeout,
# so a fixed hold of 15 s made every second poll of the list wait 12 s. The
# failures of calls that run at the same time count once (AnchorAlertCache.failed).
FAILURE_HOLD_S = 15.0
FAILURE_HOLD_MAX_S = 120.0
# The far phase runs in the background (module note). Its bound, the time that
# a call waits for it, and its failure hold. A failed far search repeats on a
# cold grid, and the grid never holds an aged-out anchor again, so the hold of
# the far phase starts at 5 minutes. It grew to the life of an answer, 6 hours.
# Each unknown entry keeps the hold of its own put, so after a long outage a
# write on such an anchor answered "unknown anchor" for hours (review
# 2026-12-12, round 3, finding 7). The hold now stops at 30 minutes.
FAR_TIMEOUT_S = 60.0
FAR_WAIT_S = 0.25
FAR_FAILURE_HOLD_S = 300.0
FAR_FAILURE_HOLD_MAX_S = 1800.0
CACHE_SIZE = 4096
# The most ids one search asks about. The pending-action scan of the needs-you
# count reads at most 500 runs, so one search covers it.
BATCH_SIZE = 500

# The phases of a lookup (module note). Each has its own failure hold.
NEAR_PHASE = "near"
FAR_PHASE = "far"
UNTIMED_PHASE = "untimed"
_PHASE_WORDS = {
    NEAR_PHASE: "the near window",
    FAR_PHASE: "the far window",
    UNTIMED_PHASE: "no window",
}

# The first hold and the longest hold of a failure, by phase.
_HOLDS: dict[str, tuple[float, float]] = {FAR_PHASE: (FAR_FAILURE_HOLD_S, FAR_FAILURE_HOLD_MAX_S)}

_Key = tuple[str, str]
# The ids of one phase, and their answers. None: the grid did not answer.
_Part = tuple[str, list[str], dict[str, str] | None]


class AnchorAlertCache:
    """The answers of :func:`alert_status`, by feed filter and document id.

    A bounded LRU. An answer stands for :data:`ANSWER_TTL_S`. An unknown
    stands for the hold of :meth:`failure_hold` at the time of the failure.
    """

    def __init__(self, *, size: int = CACHE_SIZE, clock: Callable[[], float] = time.monotonic):
        self.size = size
        self.clock = clock
        self._entries: OrderedDict[_Key, tuple[float, str, float]] = OrderedDict()
        # The failed reads in a row, for each phase. An answer of the grid in
        # a phase resets the count of that phase only.
        self._failures: dict[str, int] = {}
        # The clock time of the last failure that the count took, for each
        # phase. A failure inside the hold of that failure is the same outage.
        self._counted_at: dict[str, float] = {}
        # The ids that wait for the far search, with their stored times, and
        # the one task that runs the far searches (module note).
        self._far_wanted: dict[_Key, datetime] = {}
        self._far_task: asyncio.Task[None] | None = None

    def failure_hold(self, phase: str) -> float:
        """How long the last failure of ``phase`` stands.

        15 s, doubled for each failure of the phase in a row, up to 120 s. The
        far phase starts at :data:`FAR_FAILURE_HOLD_S` and grows up to
        :data:`FAR_FAILURE_HOLD_MAX_S`.
        """
        first, longest = _HOLDS.get(phase, (FAILURE_HOLD_S, FAILURE_HOLD_MAX_S))
        failures = self._failures.get(phase, 0)
        if failures <= 1:
            return first
        return min(first * (1 << min(failures - 1, 16)), longest)

    def failed(self, phase: str) -> None:
        """Count a failed read of ``phase``, once for each hold.

        Calls that run at the same time fail on the same outage: the tabs poll
        the needs-you count, and the list reads with waits=true. Each failed
        call counted once, so four calls on one timeout held UNKNOWN for 120 s
        (review 2026-12-12). A failure inside the hold of the last counted
        failure is now the same outage, and the count does not change.
        """
        now = self.clock()
        last = self._counted_at.get(phase)
        if last is not None and now - last < self.failure_hold(phase):
            return
        self._failures[phase] = self._failures.get(phase, 0) + 1
        self._counted_at[phase] = now

    def answered(self, phase: str) -> None:
        self._failures.pop(phase, None)
        self._counted_at.pop(phase, None)

    def get(self, key: _Key) -> str | None:
        hit = self._entries.get(key)
        if hit is None:
            return None
        at, status, ttl = hit
        if self.clock() - at > ttl:
            del self._entries[key]
            return None
        self._entries.move_to_end(key)
        return status

    def put(self, key: _Key, status: str, *, phase: str = UNTIMED_PHASE) -> None:
        """Keep an answer. An UNKNOWN stands for the failure hold of ``phase``."""
        ttl = self.failure_hold(phase) if status == UNKNOWN else ANSWER_TTL_S
        self._entries[key] = (self.clock(), status, ttl)
        self._entries.move_to_end(key)
        while len(self._entries) > self.size:
            self._entries.popitem(last=False)

    # -- the far phase, outside the request path --------------------------------

    def far_pending(self, key: _Key) -> bool:
        """True while the far search of ``key`` has not answered."""
        return key in self._far_wanted

    def schedule_far(self, state: Any, feed: str, times: Mapping[str, datetime]) -> None:
        """Queue ``times`` for the far search, and start the task when none runs.

        A task of another event loop is no task: a test runs each call in a
        loop of its own.
        """
        for doc_id, at in times.items():
            self._far_wanted.setdefault((feed, doc_id), at)
        task = self._far_task
        loop = asyncio.get_running_loop()
        if self._far_wanted and (task is None or task.done() or task.get_loop() is not loop):
            self._far_task = loop.create_task(self._drain_far(state), name="anchor-check-far")

    async def settle_far(self, wait_s: float) -> None:
        """Wait at most ``wait_s`` for the far searches that are queued. Cancel nothing."""
        task = self._far_task
        if task is None or task.done() or wait_s <= 0:
            return
        if task.get_loop() is asyncio.get_running_loop():
            await asyncio.wait({task}, timeout=wait_s)

    def tasks(self) -> list[asyncio.Task[None]]:
        """The background task of the cache, for the drain at shutdown."""
        task = self._far_task
        return [task] if task is not None and not task.done() else []

    async def _drain_far(self, state: Any) -> None:
        """Run the far searches that are queued, one batch at a time."""
        while self._far_wanted:
            feed = next(iter(self._far_wanted))[0]
            batch = [key for key in self._far_wanted if key[0] == feed][:BATCH_SIZE]
            if feed != _feed_key(state.settings):
                # The filter changed. The next call asks again, with the new filter.
                for key in batch:
                    self._far_wanted.pop(key, None)
                continue
            ids = [key[1] for key in batch]
            times = {key[1]: self._far_wanted[key] for key in batch}
            deadline = asyncio.get_running_loop().time() + FAR_TIMEOUT_S
            found = await _bounded(
                deadline, FAR_PHASE, len(ids), _feed(state, ids, times, id_lookup.FAR)
            )
            if found is None:
                self.failed(FAR_PHASE)
            else:
                self.answered(FAR_PHASE)
            answers = dict.fromkeys(ids, UNKNOWN) if found is None else _answers(ids, found)
            for key in batch:
                self.put(key, answers[key[1]], phase=FAR_PHASE)
                self._far_wanted.pop(key, None)


def _cache(state: Any) -> AnchorAlertCache:
    """The cache of the app, made on first use."""
    cache = getattr(state, "anchor_alert_cache", None)
    if not isinstance(cache, AnchorAlertCache):
        cache = AnchorAlertCache()
        state.anchor_alert_cache = cache
    return cache


def _feed_key(settings: Any) -> str:
    """The identity of the feed: the index and the sources it reads.

    A filter change in Settings starts new answers, and the old ones age out.
    """
    return json.dumps(
        [settings.events_index_pattern, alerts_query.feed_sources(settings)], sort_keys=True
    )


async def _feed(
    state: Any, ids: list[str], times: Mapping[str, datetime] | None, margin: timedelta | None
) -> set[str]:
    """The ids that the alert feed holds: in ``margin`` around each time, or with no window."""
    settings = state.settings
    result = await id_lookup.find_ids(
        state.elastic,
        settings.events_index_pattern,
        ids,
        times=times,
        query=lambda batch: alerts_query.feed_ids_query(settings, batch),
        margins=() if margin is None else (margin,),
        source=False,
        # A shard that failed can hold the alert. A partial read is "could
        # not see", never "not an alert".
        require_complete=True,
    )
    return {str(hit.get("_id")) for hit in result.hits}


async def _near(
    state: Any, ids: list[str], times: Mapping[str, datetime]
) -> tuple[set[str], list[str]]:
    """Steps 1 and 2: the alerts, and the ids that the near window does not hold."""
    alerts = await _feed(state, ids, times, id_lookup.NEAR)
    rest = [i for i in ids if i not in alerts]
    if not rest:
        return alerts, []
    present = await id_lookup.find_ids(
        state.elastic,
        state.settings.events_index_pattern,
        rest,
        times=times,
        margins=(id_lookup.NEAR,),
        source=False,
        require_complete=True,
    )
    held = {str(hit.get("_id")) for hit in present.hits}
    return alerts, [i for i in rest if i not in held]


async def _bounded[T](deadline: float, phase: str, count: int, work: Awaitable[T]) -> T | None:
    """``work`` inside the bound of the batch, or None when the grid did not answer."""
    try:
        async with asyncio.timeout_at(deadline):
            return await work
    except Exception:
        _LOGGER.warning(
            "anchor check: the grid did not answer for %d ids. The search window: %s.",
            count,
            _PHASE_WORDS[phase],
            exc_info=True,
        )
        return None


def _answers(ids: list[str], alerts: set[str]) -> dict[str, str]:
    return {i: ALERT if i in alerts else NOT_ALERT for i in ids}


async def _timed(
    state: Any, ids: list[str], times: Mapping[str, datetime], deadline: float
) -> tuple[list[_Part], dict[str, datetime]]:
    """The near phase, and the ids that the near window does not hold, with their times.

    Those ids go to the far search in the background (module note).
    """
    near = await _bounded(deadline, NEAR_PHASE, len(ids), _near(state, ids, times))
    if near is None:
        return [(NEAR_PHASE, ids, None)], {}
    alerts, wider = near
    settled = [i for i in ids if i not in wider]
    return [(NEAR_PHASE, settled, _answers(settled, alerts))], {i: times[i] for i in wider}


async def _untimed(
    state: Any, ids: list[str], deadline: float
) -> tuple[list[_Part], dict[str, datetime]]:
    """The phase with no window, for the ids with no stored time."""
    found = await _bounded(deadline, UNTIMED_PHASE, len(ids), _feed(state, ids, None, None))
    return [(UNTIMED_PHASE, ids, None if found is None else _answers(ids, found))], {}


async def _read(
    state: Any, ids: list[str], times: Mapping[str, Any]
) -> tuple[list[_Part], dict[str, datetime]]:
    """The answers for ``ids`` by phase, and the ids for the far search.

    The near phase and the phase with no window share one bound.
    """
    deadline = asyncio.get_running_loop().time() + state.settings.webui_grid_timeout_s
    known = id_lookup.known_times(ids, times)
    timed = [i for i in ids if i in known]
    untimed = [i for i in ids if i not in known]
    work: list[Awaitable[tuple[list[_Part], dict[str, datetime]]]] = []
    if timed:
        work.append(_timed(state, timed, known, deadline))
    if untimed:
        work.append(_untimed(state, untimed, deadline))
    parts: list[_Part] = []
    far: dict[str, datetime] = {}
    for got, wider in await asyncio.gather(*work):
        parts.extend(got)
        far.update(wider)
    return parts, far


async def alert_status(state: Any, ids: Iterable[str]) -> dict[str, str]:
    """Each id: :data:`ALERT`, :data:`NOT_ALERT` or :data:`UNKNOWN`.

    ``state`` is the app state: it holds the grid client, the settings, the
    store and the cache. The ids that the cache does not hold cost one read
    of the store and at most three grid searches for each :data:`BATCH_SIZE`
    ids. The far search runs in the background, and the call waits at most
    :data:`FAR_WAIT_S` for it (module note). A blank id gets no answer.
    """
    wanted = list(dict.fromkeys(i for i in ids if i))
    if not wanted:
        return {}
    cache = _cache(state)
    feed = _feed_key(state.settings)
    out: dict[str, str] = {}
    missing: list[str] = []
    waiting: list[str] = []
    for doc_id in wanted:
        status = cache.get((feed, doc_id))
        if status is not None:
            out[doc_id] = status
        elif cache.far_pending((feed, doc_id)):
            waiting.append(doc_id)
        else:
            missing.append(doc_id)
    times: dict[str, Any] = (
        dict(await inv_svc.lookup_times(getattr(state, "db_sessionmaker", None), missing))
        if missing
        else {}
    )
    for start in range(0, len(missing), BATCH_SIZE):
        batch = missing[start : start + BATCH_SIZE]
        parts, far = await _read(state, batch, times)
        for phase, part, read in parts:
            if read is None:
                cache.failed(phase)
            else:
                cache.answered(phase)
            answers = dict.fromkeys(part, UNKNOWN) if read is None else read
            for doc_id, status in answers.items():
                cache.put((feed, doc_id), status, phase=phase)
            out.update(answers)
        cache.schedule_far(state, feed, far)
        waiting.extend(far)
    if waiting:
        # A task that stopped with ids still queued starts again here.
        cache.schedule_far(state, feed, {})
        await cache.settle_far(FAR_WAIT_S)
        for doc_id in waiting:
            out[doc_id] = cache.get((feed, doc_id)) or UNKNOWN
    return out


def background_tasks(state: Any) -> list[asyncio.Task[None]]:
    """The background tasks of the anchor check of the app, for the drain at shutdown."""
    cache = getattr(state, "anchor_alert_cache", None)
    return cache.tasks() if isinstance(cache, AnchorAlertCache) else []
