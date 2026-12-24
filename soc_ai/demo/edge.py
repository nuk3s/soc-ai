"""The edge of the interactive demo: the cookie, the origin, the limits, and the selector.

:class:`DemoDoor`, the outermost layer, bounds the requests in the app. The
innermost layer, :class:`DemoEdge`, serves each request of the app. In this
order it:

1. refuses a write that is on no open route (:mod:`soc_ai.demo.open_routes`);
2. counts the request against its visitor, or against its address with no cookie;
3. checks the origin, the size, and the text of a write;
4. finds the private copy of the visitor, or makes it at the first write;
5. waits for a place of the :class:`Gate`, where each visitor has a share;
6. replaces ``scope["app"]`` with the app of the copy or of the reader, and runs
   the request in a task whose context names that visitor.

The cookie is the only name of a copy. No header, address, query, path, or body
can name one. The cookie holds 128 random bits and an HMAC with a key of this
process, so the server never takes an id that it did not make.

:func:`soc_ai.main.create_app` adds the middleware only when
:func:`soc_ai.demo.guard.interactive` is true.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import fcntl
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import struct
import sys
import tempfile
import termios
import weakref
from collections import Counter, OrderedDict
from collections.abc import AsyncIterator, Callable, Iterable, Iterator
from contextvars import copy_context
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from uvicorn.protocols.http.h11_impl import H11Protocol

from soc_ai.demo import limits
from soc_ai.demo.guard import (
    REFUSE_CLOSED,
    REFUSE_COOKIE,
    REFUSE_ENDED,
    REFUSE_ORIGIN,
    REFUSE_OVERLOAD,
    REFUSE_PRESS_SIZE,
    REFUSE_RATE,
    REFUSE_SHARE,
    REFUSE_SLOW_BODY,
    REFUSE_TOO_LARGE,
    DemoRefusal,
    demo_public_origin,
)
from soc_ai.demo.open_routes import SAFE_METHODS, open_route
from soc_ai.demo.sandbox import (
    CURRENT,
    GRID_ANSWERS,
    INNER_KEY,
    WARM,
    Client,
    Copy,
    DemoRegistry,
    GridAnswers,
    Rate,
    Reader,
    address_key,
)

_LOGGER = logging.getLogger(__name__)

Scope = dict[str, Any]
Message = dict[str, Any]

API_PREFIX = "/api/v1/"
STATUS_PATH = "/api/v1/demo-status"
RESET_PATH = "/api/v1/demo/reset"
# The page of the console, which sets the cookie before the first API call.
PAGE_PATH = "/app/"
REHUNT_PATH = "/api/v1/investigations/rehunt"
# The key of :class:`Visit` in the scope, for the routes of ``routes_demo.py``.
VISIT_KEY = "soc_ai.demo.visit"
# The key of the place that the door gave to the request.
_PLACE_KEY = "soc_ai.demo.place"
# The keys of the time limit of the body, and of the connection.
_CLOCK_KEY = "soc_ai.demo.clock"
_LINE_KEY = "soc_ai.demo.line"

# The longest wait for the body of a write, and for one part of an answer to leave.
# :class:`DemoProtocol` has the exact rule for a slow reader. The second value holds with
# another parser too. It is the time of one part at half of the lowest speed.
_BODY_SECONDS = limits.BODY_SECONDS
_SEND_SECONDS = 2 * 64 * 1024 / limits.TAKE_BYTES_PER_SECOND
_SEND_PART_BYTES = 64 * 1024
# The answers that leave after they gave their place back. Above this sum, an
# answer keeps its place until the client has it.
_LEAVING_BYTES = 8 * 1024 * 1024

# The queries whose answer readers share. A name or a value outside these sets can
# hold text that a visitor typed, so its answer is not kept.
_SHARED_QUERY = frozenset(
    {"range", "limit", "offset", "sort", "dir", "days", "weeks", "status", "window", "activity"}
)
_SHARED_VALUE = re.compile(r"[A-Za-z0-9_.-]{0,32}")

# The line that ends a connection after its answer.
_CLOSE = (b"connection", b"close")
# The words of uvicorn for a request that breaks the rules of HTTP.
_BAD_REQUEST = "Invalid HTTP request received."

# The share of the console files for all requests with no cookie at a shared address.
_NO_COOKIE = "no cookie"
# The time between two looks at the clients that hold a file place, while a request waits.
_PLACES_LOOK_SECONDS = 0.2
# The places count as full for this time after a request waited too long. The next requests
# of the same page then do not wait for the patience again.
_FULL_SECONDS = 10.0

_COOKIE_VALUE = re.compile(r"([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})")


@dataclass(frozen=True)
class Visit:
    """What the routes of the demo know about the request: the registry and the visitor."""

    registry: DemoRegistry
    visitor_id: str | None


class Cookies:
    """The cookie of a visitor: 128 random bits and an HMAC with a key of the process."""

    def __init__(self, *, secure: bool) -> None:
        self.name = limits.COOKIE_NAME_SECURE if secure else limits.COOKIE_NAME
        self._secure = secure
        self._key = secrets.token_bytes(32)

    def _sign(self, visitor_id: str) -> str:
        digest = hmac.new(self._key, visitor_id.encode("ascii"), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")

    def new_id(self) -> str:
        return secrets.token_urlsafe(limits.COOKIE_ID_BYTES)

    def read(self, headers: Headers) -> str | None:
        """The visitor of the request. None for no cookie, a false one, or two of them."""
        values = [
            value.strip()
            for line in headers.getlist("cookie")
            for name, _, value in (part.partition("=") for part in line.split(";"))
            if name.strip() == self.name
        ]
        match = _COOKIE_VALUE.fullmatch(values[0]) if len(values) == 1 else None
        if match is None or not hmac.compare_digest(match[2], self._sign(match[1])):
            return None
        return match[1]

    def header(self, visitor_id: str) -> str:
        parts = [
            f"{self.name}={visitor_id}.{self._sign(visitor_id)}",
            f"Max-Age={limits.COOKIE_MAX_AGE_SECONDS}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
        ]
        return "; ".join([*parts, "Secure"] if self._secure else parts)


# The cookies of each registry, for the door. The door is above the edge that makes them.
_COOKIES: weakref.WeakKeyDictionary[Any, Cookies] = weakref.WeakKeyDictionary()


def _is_console_file(path: str) -> bool:
    """Whether the path is a page or a file of the console. They hold no data."""
    return path in ("/", "/app") or path.startswith(PAGE_PATH)


def _is_page(path: str) -> bool:
    """Whether a path of the console gives its page. The page has less than 1 KB, so it
    leaves at once, also when the client takes nothing."""
    return not path.startswith(f"{PAGE_PATH}assets/")


def _is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def origin_ok(headers: Headers, public_origin: str) -> bool:
    """Whether a write comes from the page of the demo.

    A page of another site can send a form with no body to each open route, and
    a browser names the origin of each such request. A request that names no
    origin is refused too. With no public origin, the origin must be a loopback
    name and equal the ``Host`` header, so a foreign name that points to this
    machine does not pass.
    """
    if any(site != "same-origin" for site in headers.getlist("sec-fetch-site")):
        return False
    origins = headers.getlist("origin")
    if len(origins) != 1:
        return False
    if public_origin:
        return origins[0] == public_origin
    hosts = headers.getlist("host")
    try:
        parts = urlsplit(origins[0])
        return (
            parts.scheme in ("http", "https")
            and len(hosts) == 1
            and origins[0].lower() == f"{parts.scheme}://{hosts[0].lower()}"
            and _is_loopback(parts.hostname)
        )
    except ValueError:
        return False


def body_refusal(body: bytes) -> DemoRefusal | None:
    """The refusal of a body with a text that is too long or a list that is too long.

    A body that is no JSON passes: the route refuses it and stores nothing.
    """
    if not body:
        return None
    try:
        parsed = json.loads(body)
    except RecursionError:
        return REFUSE_TOO_LARGE
    except ValueError:
        return None
    waiting = [parsed]
    while waiting:
        value = waiting.pop()
        if isinstance(value, str):
            if len(value) > limits.TYPED_TEXT_CHARS:
                return REFUSE_TOO_LARGE
        elif isinstance(value, (list, dict)):
            if len(value) > limits.ALERTS_PER_PRESS:
                return REFUSE_PRESS_SIZE
            if isinstance(value, dict):
                waiting.extend(value.keys())
                waiting.extend(value.values())
            else:
                waiting.extend(value)
    return None


def _starts(path: str, body: bytes) -> int:
    """The number of investigations that a request asks for."""
    if path != REHUNT_PATH:
        return 1
    try:
        ids = json.loads(body).get("inv_ids")
    except (ValueError, AttributeError, RecursionError):
        return 1
    return len(ids) if isinstance(ids, list) else 1


@dataclass
class Answer:
    """One complete answer of the app."""

    status: int
    headers: list[tuple[bytes, bytes]]
    body: bytes

    @classmethod
    def refuse(cls, refusal: DemoRefusal) -> Answer:
        made = JSONResponse(
            refusal.content(), status_code=refusal.status, headers=refusal.headers()
        )
        return cls(made.status_code, list(made.raw_headers), bytes(made.body))

    @classmethod
    def bad_request(cls) -> Answer:
        """The answer of uvicorn to a request that it cannot read. It ends the connection."""
        made = PlainTextResponse(_BAD_REQUEST, status_code=400)
        return cls(made.status_code, [*made.raw_headers, _CLOSE], bytes(made.body))


def _started(path: str, answer: Answer) -> int:
    """The number of investigations that a route started. A rehunt can skip each one."""
    if answer.status >= 400:
        return 0
    return len(json.loads(answer.body)["started"]) if path == REHUNT_PATH else 1


class AnswerCache:
    """The answers of the reader pages, for a short time, with a bound on each measure.

    Readers only: an answer of a private copy never enters. Two equal reads at
    the same time do the work one time. When the first one still waits for its place,
    another one waits for its own place too. The one who gets a place first does the
    work, so nobody waits behind the other requests of another visitor.
    """

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._kept: OrderedDict[str, tuple[float, Answer]] = OrderedDict()
        self.size = 0
        self._under_way: dict[str, asyncio.Future[Answer | None]] = {}
        # Those that have their place. Each key has at most one.
        self._at_work: dict[str, asyncio.Future[Answer | None]] = {}

    @staticmethod
    def key(scope: Scope, headers: Headers) -> str | None:
        """The key of a read that readers share, or None."""
        path = scope["path"]
        if scope["method"] != "GET" or not path.startswith(API_PREFIX) or path == STATUS_PATH:
            return None
        if "authorization" in headers:
            return None
        query = scope.get("query_string", b"").decode("latin-1")
        if len(path) + len(query) > limits.ANSWER_CACHE_KEY_CHARS:
            return None
        for name, value in parse_qsl(query, keep_blank_values=True):
            if name not in _SHARED_QUERY or not _SHARED_VALUE.fullmatch(value):
                return None
        return f"{path}?{query}"

    def _drop(self, key: str) -> None:
        _, answer = self._kept.pop(key)
        self.size -= len(answer.body)

    def __len__(self) -> int:
        return len(self._kept)

    def _get(self, key: str) -> Answer | None:
        held = self._kept.get(key)
        if held is None:
            return None
        if held[0] <= self._clock():
            self._drop(key)
            return None
        self._kept.move_to_end(key)
        return held[1]

    def _put(self, key: str, answer: Answer) -> bool:
        if answer.status != 200 or len(answer.body) > limits.ANSWER_CACHE_ENTRY_BYTES:
            return False
        if key in self._kept:
            self._drop(key)
        self._kept[key] = (self._clock() + limits.ANSWER_CACHE_SECONDS, answer)
        self.size += len(answer.body)
        while (
            len(self._kept) > limits.ANSWER_CACHE_ENTRIES or self.size > limits.ANSWER_CACHE_BYTES
        ):
            self._drop(next(iter(self._kept)))
        return True

    async def answer(
        self,
        key: str,
        work: Callable[[], Any],
        place: Callable[[], Any] = contextlib.nullcontext,
        can_wait: Callable[[], bool] = lambda: False,
    ) -> Answer:
        """The kept answer, or the answer of ``work`` inside of ``place``.

        ``can_wait`` says whether this request can wait for a place of its own.
        """
        made: Answer
        kept = self._get(key)
        if kept is not None:
            return kept
        other = self._at_work.get(key)
        if other is None and not can_wait():
            other = self._under_way.get(key)
        if other is not None:
            return await self._share(other, work, place)
        mine: asyncio.Future[Answer | None] = asyncio.get_running_loop().create_future()
        self._under_way[key] = mine
        shared = None
        try:
            async with place():
                # Another visitor can have come first while this request waited.
                shared = self._get(key)
                if shared is not None:
                    return shared
                other = self._at_work.get(key)
                if other is None:
                    self._at_work[key] = mine
                    made = await work()
            if other is not None:
                made = await self._share(other, work, place)
                shared = self._get(key)
                return made
            if self._put(key, made):
                shared = made
            return made
        finally:
            for register in (self._under_way, self._at_work):
                if register.get(key) is mine:
                    del register[key]
            mine.set_result(shared)

    @staticmethod
    async def _share(
        other: asyncio.Future[Answer | None], work: Callable[[], Any], place: Callable[[], Any]
    ) -> Answer:
        """The answer of another request. With none to share, this one does the work."""
        shared = await asyncio.shield(other)
        if shared is not None:
            return shared
        async with place():
            made: Answer = await work()
        return made


@dataclass(frozen=True)
class Share:
    """The part of the gate that one visitor or one address can use."""

    key: str
    at_work: int
    # At work and waiting together.
    present: int


@dataclass(eq=False)
class _Turn:
    """A request that waits for its place. The result is False when it gets none."""

    comes: asyncio.Future[bool]
    shares: tuple[Share, ...]
    line: DemoProtocol | None
    since: float


class Gate:
    """A bound on the requests that work at one time and on those that wait.

    A request brings the shares that it counts against. A share at its limit of work
    waits, and a request of another visitor goes first. No visitor can thus hold all
    places or fill the queue.
    """

    def __init__(self, at_work: int, waiting: int) -> None:
        self.free = at_work
        self._most_waiting = waiting
        self._queue: list[_Turn] = []
        # Only the keys of present requests are here.
        self._at_work: Counter[str] = Counter()
        self._present: Counter[str] = Counter()

    def over_share(self, shares: tuple[Share, ...]) -> bool:
        """Whether one more request of these shares is too many."""
        return any(self._present[share.key] >= share.present for share in shares)

    def _can_work(self, shares: tuple[Share, ...]) -> bool:
        return all(self._at_work[share.key] < share.at_work for share in shares)

    @property
    def waiting(self) -> int:
        return len(self._queue)

    def has_room(self, shares: tuple[Share, ...]) -> bool:
        """Whether one more request can wait while half of the queue stays free."""
        return len(self._queue) < self._most_waiting // 2 and not self.over_share(shares)

    async def enter(self, shares: tuple[Share, ...] = (), line: DemoProtocol | None = None) -> bool:
        """Take a place. False when too many requests wait already."""
        starts = self.free > 0 and self._can_work(shares)
        if not starts and len(self._queue) >= self._most_waiting:
            return False
        self._present.update(share.key for share in shares)
        if starts:
            self._start(shares)
            return True
        loop = asyncio.get_running_loop()
        entry = _Turn(loop.create_future(), shares, line, loop.time())
        self._queue.append(entry)
        try:
            return await entry.comes
        except asyncio.CancelledError:
            if entry in self._queue:
                self._queue.remove(entry)
                _count_down(self._present, shares)
            elif entry.comes.result():  # the turn came, and the request left in the same moment
                Gate.leave(self, shares)
            raise

    def _next(self, ready: list[_Turn]) -> _Turn:
        """The visitor with the least work goes first. Equal ones keep their order."""
        return min(ready, key=self._work_of)

    def _work_of(self, entry: _Turn) -> int:
        return sum(self._at_work[share.key] for share in entry.shares)

    def _start(self, shares: tuple[Share, ...]) -> None:
        self.free -= 1
        self._at_work.update(share.key for share in shares)

    def leave(self, shares: tuple[Share, ...] = ()) -> None:
        self.free += 1
        _count_down(self._at_work, shares)
        _count_down(self._present, shares)
        while self.free > 0:
            # A cancelled wait stays in the queue until its request notices the cancel.
            ready = [
                entry
                for entry in self._queue
                if not entry.comes.done() and self._can_work(entry.shares)
            ]
            if not ready:
                return
            entry = self._next(ready)
            self._queue.remove(entry)
            self._start(entry.shares)
            entry.comes.set_result(True)


def _count_down(counts: Counter[str], shares: tuple[Share, ...]) -> None:
    for share in shares:
        counts[share.key] -= 1
        if counts[share.key] <= 0:
            del counts[share.key]


class FilePlaces(Gate):
    """The places of the console files. A slow client loses its place to one that waits.

    A file keeps its place until the client has it, because the place bounds the memory of
    the answers. A few clients that take nothing could thus hold all places. While a request
    waits for longer than ``FILE_PATIENCE_SECONDS``, each client must take its file with
    ``FILE_BYTES_PER_SECOND``. The slowest ones end first, and only as many as requests wait.
    With no request that waits, a slow client keeps its place.
    """

    def __init__(self, at_work: int, waiting: int) -> None:
        super().__init__(at_work, waiting)
        self._holders: dict[DemoProtocol, tuple[Share, ...]] = {}
        self._timer: asyncio.TimerHandle | None = None
        # Until this time, the places are full, and no request waits for the patience.
        self._full_until = 0.0
        self._last_goes = False

    async def enter(self, shares: tuple[Share, ...] = (), line: DemoProtocol | None = None) -> bool:
        if self._timer is None and not (self.free > 0 and self._can_work(shares)):
            self._look_soon(asyncio.get_running_loop())
        entered = await super().enter(shares, line)
        if entered and line is not None:
            self._holders[line] = shares
        return entered

    def give_back(self, shares: tuple[Share, ...], line: DemoProtocol | None) -> None:
        if line is not None:
            self._holders.pop(line, None)
        self.leave(shares)

    def _next(self, ready: list[_Turn]) -> _Turn:
        """In full places, the last and the first one of equal requests go in turn.

        A client can keep hundreds of requests in the queue. The files of a new visitor
        would all wait behind them. With the last one alone, a file that waited for some
        time would never get a place.
        """
        self._last_goes = not self._last_goes
        if not self._last_goes or asyncio.get_running_loop().time() >= self._full_until:
            return super()._next(ready)
        return min(ready, key=lambda entry: (self._work_of(entry), -entry.since))

    def _look_soon(self, loop: asyncio.AbstractEventLoop) -> None:
        self._timer = loop.call_later(_PLACES_LOOK_SECONDS, self._look, loop)

    def _look(self, loop: asyncio.AbstractEventLoop) -> None:
        """Look at the holders while a request waits."""
        now = loop.time()
        self._timer = None
        for entry in list(self._queue):
            if entry.line is None or entry.line.open or entry.comes.done():
                continue
            # Its client left. With such requests, a client could fill the queue.
            self._queue.remove(entry)
            _count_down(self._present, entry.shares)
            entry.comes.set_result(False)
        if not self._queue:
            return
        self._look_soon(loop)
        if any(now - each.since > limits.FILE_PATIENCE_SECONDS for each in self._queue):
            self._full_until = now + _FULL_SECONDS
        if now >= self._full_until:
            return
        if self.free <= 0:
            wanted = sum(self._can_work(each.shares) for each in self._queue)
            self._end_slowest(list(self._holders), wanted, now)
        if self._at_work[_NO_COOKIE] >= limits.FILES_HELD_PER_ADDRESS:
            # Many visitors can be in this share, so one of them must not fill it.
            wanted = sum(_is_no_cookie(each.shares) for each in self._queue)
            crowd = [line for line, shares in self._holders.items() if _is_no_cookie(shares)]
            self._end_slowest(crowd, wanted, now)

    @staticmethod
    def _end_slowest(holders: list[DemoProtocol], wanted: int, now: float) -> None:
        many = wanted > limits.FILES_HELD
        free = limits.FILE_FREE_SECONDS_CROWDED if many else limits.FILE_FREE_SECONDS
        # A connection that ended gives its place back in a moment.
        wanted -= sum(not line.open for line in holders)
        slow = [(line.slow_speed(now, free), line) for line in holders if line.open]
        found = [(speed, line) for speed, line in slow if speed is not None]
        for _speed, line in sorted(found, key=lambda each: each[0])[: max(0, wanted)]:
            line.drop()


def _is_no_cookie(shares: tuple[Share, ...]) -> bool:
    return any(share.key == _NO_COOKIE for share in shares)


class _Refused(Exception):
    def __init__(self, refusal: DemoRefusal) -> None:
        super().__init__(refusal.reason)
        self.refusal = refusal


class BodyClock:
    """The time limit of one body, next to the server.

    A layer of Starlette between the edge and the server can swallow a cancel that comes
    together with a part of the body. A time limit around such a layer then never ends the
    wait. So the limit is here, below each layer. When it passes, the wait gives an
    ordinary message, which no layer can lose.
    """

    def __init__(self, receive: Any, unread: bool) -> None:
        self._receive = receive
        self.unread = unread
        self.late = False
        self._ends = asyncio.get_running_loop().time() + _BODY_SECONDS
        self._wait: asyncio.Timeout | None = None

    async def receive(self) -> Message:
        """The next message of the server. ``late`` says why the body did not end."""
        message: Message
        if not self.unread:
            message = await self._receive()
            return message
        if not self.late:
            loop = asyncio.get_running_loop()
            try:
                async with asyncio.timeout_at(self._ends) as self._wait:
                    message = await self._receive()
                if message["type"] != "http.request":
                    return message
                self.unread = message.get("more_body", False)
                # A client that sends one byte in each wait is late too.
                if not self.unread or loop.time() < self._ends:
                    return message
            except TimeoutError:
                pass
            finally:
                self._wait = None
            self.late = True
        return {"type": "http.disconnect"}

    def end(self) -> None:
        """The time is over now."""
        self._ends = 0.0
        if self._wait is not None and not self._wait.expired():
            self._wait.reschedule(self._ends)


@dataclass(eq=False)
class _Wait:
    clock: BodyClock
    shares: tuple[Share, ...]
    ended: bool = False


class Bodies:
    """The requests that wait for their body, with a bound on the number and the time.

    A client can declare a body and send none. When too many requests wait, one wait
    ends: the oldest one of the address and of the cookie with the most waits. A browser
    sends its body at once, so it does not lose. A wait counts until its request goes on.
    """

    def __init__(self) -> None:
        self._waits: dict[_Wait, None] = {}

    def __len__(self) -> int:
        return len(self._waits)

    async def read(
        self,
        headers: Headers,
        receive: Any,
        clock: BodyClock | None = None,
        shares: tuple[Share, ...] = (),
    ) -> bytes:
        """The whole body of a write, or the refusal. ``clock`` is the one of the door."""
        declared = headers.get("content-length", "0")
        if not declared.isdigit() or int(declared) > limits.WRITE_BODY_BYTES:
            raise _Refused(REFUSE_TOO_LARGE)
        if clock is None:
            clock = BodyClock(receive, unread=True)
            receive = clock.receive
        wait = _Wait(clock, shares)
        self._waits[wait] = None
        try:
            self._end_one()
            return await _parts_of_body(receive, clock)
        finally:
            del self._waits[wait]

    def _end_one(self) -> None:
        waits = [wait for wait in self._waits if not wait.ended]
        if len(waits) <= limits.BODIES_AWAITED:
            return
        counts = Counter(share.key for wait in waits for share in wait.shares)
        # The address is the last share. The first one of equal waits is the oldest.
        most = max(waits, key=lambda wait: [counts[share.key] for share in wait.shares[::-1]])
        most.ended = True
        most.clock.end()


async def _parts_of_body(receive: Any, clock: BodyClock) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if clock.late:
            raise _Refused(REFUSE_SLOW_BODY)
        if message["type"] != "http.request":
            raise _Refused(REFUSE_OVERLOAD)  # the client left
        chunks.append(message.get("body", b""))
        size += len(chunks[-1])
        if size > limits.WRITE_BODY_BYTES:
            raise _Refused(REFUSE_TOO_LARGE)
        if not message.get("more_body", False):
            return b"".join(chunks)


class Place:
    """The place of one request in the door. The request gives it back while it waits."""

    def __init__(
        self, door: DemoDoor, client: Client | None, line: DemoProtocol | None = None
    ) -> None:
        self._door = door
        self.client = client
        self.line = line
        self.held = False

    def refusal(self) -> DemoRefusal | None:
        """Take the place, or say why there is none."""
        door, key = self._door, self.client.key if self.client is not None else ""
        if (
            self.client is not None
            and door.by_address[key] >= limits.REQUESTS_HELD_PER_ADDRESS
            and door.limited(self.client)
        ):
            return REFUSE_SHARE
        if door.held >= limits.REQUESTS_HELD and not door.end_slowest():
            return REFUSE_OVERLOAD
        door.places.add(self)
        door.held += 1
        door.by_address[key] += 1
        self.held = True
        return None

    @contextlib.contextmanager
    def lent(self) -> Iterator[None]:
        """Give the place back while the request waits for its body, and count the wait."""
        self.leave()
        self._door.awaited += 1
        try:
            yield
        finally:
            self._door.awaited -= 1

    def leave(self) -> None:
        if not self.held:
            return
        self.held = False
        door, key = self._door, self.client.key if self.client is not None else ""
        door.places.discard(self)
        door.held -= 1
        door.by_address[key] -= 1
        if door.by_address[key] <= 0:
            del door.by_address[key]


class DemoDoor:
    """The outermost layer. It bounds the requests in the app, and what a body can hold.

    A burst of requests costs most in the layers between this one and the edge,
    so the bound is here. A request holds its place while it works and while its
    answer leaves. It holds none while it waits for its body, see :class:`Bodies`.
    The server keeps the part of a body that came for the life of the connection. An
    answer to a request whose body nobody read to its
    end thus closes the connection.

    :class:`DemoProtocol` ends an answer above 4 KB only when the client has all of it. A
    request thus keeps its place until then. In full places, a client that takes its
    answer too slowly loses its place, see :class:`FilePlaces`.

    A first load of the console asks for about 75 files at one time. A file above the
    share of its address thus waits here, and the door does not refuse it.
    """

    def __init__(self, app: Any) -> None:
        self.app = app
        self.held = 0
        # The places of each address with a request here.
        self.by_address: Counter[str] = Counter()
        self.places: set[Place] = set()
        # Before this time, the door does not look for a slow client again.
        self._look_at = 0.0
        self.files = FilePlaces(limits.FILES_HELD, limits.FILES_WAITING)
        # The page has places of its own, so no slow file closes it.
        self.pages = FilePlaces(limits.PAGES_HELD, limits.PAGES_WAITING)
        # The requests that wait for their body. None of them has a place.
        self.awaited = 0
        self.bodies = Bodies()
        self._registry: DemoRegistry | None = None
        self._server_checked = False

    def counts(self) -> dict[str, int]:
        """What the door holds now. No route gives these numbers."""
        files = limits.FILES_HELD - self.files.free
        return {
            "held": self.held,
            "files": files,
            "pages": limits.PAGES_HELD - self.pages.free,
            "files_waiting": self.files.waiting + self.pages.waiting,
            "bodies": self.awaited,
        }

    def end_slowest(self) -> bool:
        """Free the place of the slowest client that takes its answer too slowly.

        The rule is the one of :class:`FilePlaces`. With no such rule, 256 clients that take
        nothing closed the API for all visitors. False: each client is fast enough.
        """
        now = asyncio.get_running_loop().time()
        if now < self._look_at:
            return False
        slow = [
            (speed, number, place)
            for number, place in enumerate(self.places)
            if place.line is not None
            and place.line.open
            and (speed := place.line.slow_speed(now, limits.FILE_FREE_SECONDS)) is not None
        ]
        if not slow:
            self._look_at = now + _PLACES_LOOK_SECONDS
            return False
        *_, place = min(slow)
        if place.line is not None:
            place.line.drop()
        place.leave()
        return True

    def limited(self, client: Client) -> bool:
        return self._registry is not None and self._registry.addresses.limited(client)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        # A call from inside the app is a part of a request that holds a place. The
        # server never writes the key.
        if scope["type"] != "http" or INNER_KEY in scope:
            await self.app(scope, receive, send)
            return
        if not self._server_checked:
            # uvicorn does not tell the app its connection class at the start. The first
            # request can: DemoProtocol puts itself in each scope. The liveness check of the
            # container comes soon after the start.
            self._server_checked = True
            if _LINE_KEY not in scope:
                _LOGGER.warning(
                    "The demo with private copies runs with no limits on its connections. "
                    "Start it with docker/demo-entrypoint.sh."
                )
        if self._registry is None:
            self._registry = getattr(scope["app"].state, "demo_registry", None)
        headers = Headers(scope=scope)
        if "content-length" in headers and "transfer-encoding" in headers:
            # Two programs can read such a body in two ways, and one of them then finds a
            # second request in it. h11 permits both headers. The parser of a real
            # deployment refuses them with this answer.
            await _send(send, Answer.bad_request())
            return
        unread = headers.get("content-length", "0") != "0" or "transfer-encoding" in headers
        clock = BodyClock(receive, unread)
        take = clock.receive

        async def answer(message: Message) -> None:
            if clock.unread and message["type"] == "http.response.start":
                lines = message.get("headers", [])
                if _CLOSE not in lines:
                    message["headers"] = [*lines, _CLOSE]
            await send(message)

        # The liveness check needs no place, and a refusal there restarts the demo.
        if scope["path"] == "/healthz":
            await self.app(scope, take, answer)
            return
        client = client_of(scope, self._registry.settings) if self._registry else None
        line: DemoProtocol | None = scope.get(_LINE_KEY)
        if line is not None:
            line.came_from(client, self)
        if unread and scope["method"] not in SAFE_METHODS:
            body = await self._body(client, scope, clock, answer)
            if body is None:
                return
            take = _replay(body, take)
        scope = {**scope, _CLOCK_KEY: clock}
        if scope["method"] in SAFE_METHODS and _is_console_file(scope["path"]):
            await self._file(client, line, scope, take, answer)
        else:
            await self._hold(Place(self, client, line), scope, take, answer)

    async def _body(
        self, client: Client | None, scope: Scope, clock: BodyClock, send: Any
    ) -> bytes | None:
        """The whole body of a request, before any other layer works. None after a refusal.

        Each layer of Starlette above the edge starts two tasks for each part of a body. A
        connection that sent one byte in each second cost 3 ms of CPU there until its
        refusal, and it costs 0.5 ms here (measured). 400 such connections stopped a demo
        with 10 percent of one CPU. The edge finds the body complete.
        """
        headers = Headers(scope=scope)
        cookies = _COOKIES.get(self._registry)
        visitor_id = cookies.read(headers) if cookies is not None else None
        names = [f"visitor {visitor_id}" if visitor_id else _NO_COOKIE]
        if client is not None:
            names.append(f"address {client.key}")
        self.awaited += 1
        try:
            shares = tuple(Share(name, 0, 0) for name in names)
            return await self.bodies.read(headers, clock.receive, clock, shares)
        except _Refused as refused:
            await _turn_away(send, refused.refusal, scope)
            return None
        finally:
            self.awaited -= 1

    def _file_shares(self, client: Client | None, scope: Scope) -> tuple[Share, ...]:
        """The part of the places for the visitor of a file.

        It is the address, when an address is one client. At an address that all visitors can
        share, it is the cookie. The page sets the cookie before the browser asks for a file.
        """
        at_work = (
            limits.PAGES_HELD // 2 if _is_page(scope["path"]) else limits.FILES_HELD_PER_ADDRESS
        )
        present = at_work + limits.FILES_WAITING_PER_ADDRESS
        if client is not None and self.limited(client):
            return (Share(client.key, at_work, present),)
        if client is None or _is_page(scope["path"]):
            return ()
        cookies = _COOKIES.get(self._registry)
        visitor_id = cookies.read(Headers(scope=scope)) if cookies is not None else None
        if visitor_id is None:
            return (Share(_NO_COOKIE, at_work, limits.FILES_HELD + limits.FILES_WAITING),)
        return (Share(f"visitor {visitor_id}", at_work, present),)

    async def _file(
        self,
        client: Client | None,
        line: DemoProtocol | None,
        scope: Scope,
        receive: Any,
        send: Any,
    ) -> None:
        """Serve a file of the console. A flood of other requests takes no place of it."""
        places = self.pages if _is_page(scope["path"]) else self.files
        shares = self._file_shares(client, scope)
        if places.over_share(shares):
            await _turn_away(send, REFUSE_SHARE, scope)
            return
        try:
            async with asyncio.timeout(limits.FILE_WAIT_SECONDS):
                entered = await places.enter(shares, line)
        except TimeoutError:
            entered = False
        if not entered:
            await _turn_away(send, REFUSE_OVERLOAD, scope)
            return
        try:
            await self.app(scope, receive, send)
        finally:
            places.give_back(shares, line)

    async def _hold(self, place: Place, scope: Scope, receive: Any, send: Any) -> None:
        """Run the app while the request has its place."""
        refusal = place.refusal()
        if refusal is not None:
            await _turn_away(send, refusal, scope)
            return
        try:
            await self.app({**scope, _PLACE_KEY: place}, receive, send)
        finally:
            place.leave()


def client_of(scope: Scope, settings: Any) -> Client:
    """The address of a request, and what it says about the visitor."""
    from soc_ai.api.webui._shared import (  # noqa: PLC0415 - import cycle
        client_ip,
        peer_is_trusted_proxy,
    )

    request = Request(scope)
    address = client_ip(request, settings)
    key = address_key(address)
    if key is None:
        return Client("unknown", "shared")
    peer = request.client.host if request.client else ""
    if peer_is_trusted_proxy(peer, settings):
        # The address of the proxy itself means that it named nobody.
        return Client(key, "shared" if address == peer else "named")
    forwarded = "x-forwarded-for" in request.headers or "forwarded" in request.headers
    return Client(key, "shared" if forwarded else "direct")


class DemoEdge:
    """The middleware. See the module docstring."""

    def __init__(self, app: Any, registry: DemoRegistry) -> None:
        self.app = app
        self.registry = registry
        settings = registry.settings
        self._public_origin = demo_public_origin(settings)
        self.cookies = _COOKIES[registry] = Cookies(
            secure=self._public_origin.startswith("https://")
        )
        clock = registry.clock
        self._visitor_calls = Rate(limits.API_CALLS_PER_MINUTE, clock)
        self._address_calls = Rate(limits.API_CALLS_PER_MINUTE_NO_COOKIE, clock)
        self._new_cookies = Rate(limits.NEW_COOKIES_PER_MINUTE, clock)
        self._gate = Gate(limits.REQUESTS_AT_WORK, limits.REQUESTS_WAITING)
        self.bodies = Bodies()
        self.cache = AnswerCache(clock)
        self._leaving = 0

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":  # the app has no WebSocket route
            await send({"type": "websocket.close", "code": 1008})
            return
        mark = scope.get(INNER_KEY)
        if mark is WARM:
            await self.app(scope, receive, send)
        elif isinstance(mark, (Copy, Reader)):
            await self._inner(mark, scope, receive, send)
        else:
            await self._outer(scope, receive, send)

    # -- a call from inside the app --------------------------------------------

    async def _inner(self, visitor: Copy | Reader, scope: Scope, receive: Any, send: Any) -> None:
        """A replay of a route by a press. The press passed the checks and the count."""
        if visitor.closed:
            await _send(send, Answer.refuse(REFUSE_ENDED))
            return
        route = open_route(scope["method"], scope["path"])
        if scope["method"] not in SAFE_METHODS and (
            route is None or (route.needs_copy and not isinstance(visitor, Copy))
        ):
            await _send(send, Answer.refuse(REFUSE_CLOSED))
            return
        CURRENT.set(visitor)
        await self.app({**scope, "app": visitor.app}, receive, send)

    # -- a request from the network --------------------------------------------

    async def _outer(self, scope: Scope, receive: Any, send: Any) -> None:
        registry = self.registry
        headers = Headers(scope=scope)
        path, method = scope["path"], scope["method"]
        if not registry.ready:
            await _send(send, Answer.refuse(REFUSE_OVERLOAD))
            return
        route = open_route(method, path)
        if method not in SAFE_METHODS and route is None:
            await _send(send, Answer.refuse(REFUSE_CLOSED))
            return
        visitor_id = self.cookies.read(headers)
        known = visitor_id is not None
        client = client_of(scope, registry.settings)
        # Many visitors can share an address that no proxy named. A limit there would
        # keep new visitors out and stop no client, see ``limits.py``.
        one_client = registry.addresses.limited(client)
        cookie = None
        if method == "GET" and path in (PAGE_PATH, STATUS_PATH):
            # A new Max-Age on each of them, so the cookie outlives the copy.
            if visitor_id is None and (not one_client or self._new_cookies.allow(client.key)):
                visitor_id = self.cookies.new_id()
            if visitor_id is not None:
                cookie = self.cookies.header(visitor_id)
        if path == "/healthz" or _is_console_file(path):
            # The files of the console and the liveness check hold no data.
            await self._plain(scope, receive, send, cookie)
            return
        # The files of the console and the checks of the host do not count here.
        registry.addresses.note(client)
        shares = self._shares(visitor_id, client)
        allowed = (
            self._visitor_calls.allow(visitor_id or "")
            if known
            else not one_client or self._address_calls.allow(client.key)
        )
        try:
            if not allowed:
                raise _Refused(REFUSE_RATE)
            if method in SAFE_METHODS:
                await self._read(scope, headers, receive, send, visitor_id, cookie, shares)
            else:
                await self._write(scope, headers, receive, send, visitor_id, client, shares)
        except _Refused as refused:
            await _send(send, Answer.refuse(refused.refusal), cookie)

    def _shares(self, visitor_id: str | None, client: Client) -> tuple[Share, ...]:
        """The shares of the gate for a request. All with no cookie at one address have one."""
        visitor = Share(
            f"none {client.key}" if visitor_id is None else f"visitor {visitor_id}",
            limits.REQUESTS_AT_WORK_PER_COOKIE,
            limits.REQUESTS_IN_GATE_PER_COOKIE,
        )
        if not self.registry.addresses.limited(client):
            return (visitor,)
        address = Share(
            f"address {client.key}",
            limits.REQUESTS_AT_WORK_PER_ADDRESS,
            limits.REQUESTS_IN_GATE_PER_ADDRESS,
        )
        return (visitor, address)

    async def _plain(self, scope: Scope, receive: Any, send: Any, cookie: str | None) -> None:
        async def with_cookie(message: Message) -> None:
            if cookie is not None and message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), _set_cookie(cookie)]
            async with asyncio.timeout(_SEND_SECONDS):
                await send(message)

        CURRENT.set(self.registry.reader)
        await self.app({**scope, "app": self.registry.reader.app}, receive, with_cookie)

    async def _read(
        self,
        scope: Scope,
        headers: Headers,
        receive: Any,
        send: Any,
        visitor_id: str | None,
        cookie: str | None,
        shares: tuple[Share, ...],
    ) -> None:
        # The state of the copy is a fact of the registry, and the question for it does
        # not use the copy.
        acted = limits.NO_ACTION_HEADER not in headers
        held = None if scope["path"] == STATUS_PATH else self.registry.find(visitor_id, acted=acted)
        key = None if held is not None else self.cache.key(scope, headers)
        if key is None:
            answer = await self._gated(held, scope, receive, visitor_id, shares)
        else:
            # The work outlives a client that leaves, because another one can wait for it.
            answer = await self.cache.answer(
                key,
                lambda: self._run(None, scope, receive, None),
                lambda: self._place(shares),
                lambda: self._gate.has_room(shares),
            )
        await self._leave(send, answer, shares, cookie)

    async def _body(
        self, scope: Scope, headers: Headers, receive: Any, shares: tuple[Share, ...]
    ) -> bytes:
        """The body of a write. The request gives its place in the door back for the wait."""
        place: Place | None = scope.get(_PLACE_KEY)
        clock: BodyClock | None = scope.get(_CLOCK_KEY)
        if place is None:
            return await self.bodies.read(headers, receive, clock, shares)
        with place.lent():
            body = await self.bodies.read(headers, receive, clock, shares)
        self._check(place.refusal())
        return body

    async def _write(
        self,
        scope: Scope,
        headers: Headers,
        receive: Any,
        send: Any,
        visitor_id: str | None,
        client: Client,
        shares: tuple[Share, ...],
    ) -> None:
        registry = self.registry
        route = open_route(scope["method"], scope["path"])
        assert route is not None
        if not origin_ok(headers, self._public_origin):
            raise _Refused(REFUSE_ORIGIN)
        body = await self._body(scope, headers, receive, shares)
        refusal = body_refusal(body)
        if refusal is not None:
            raise _Refused(refusal)
        held = registry.find(visitor_id)
        receive = _replay(body, receive)
        if not route.needs_copy:
            # The reset ends the copy, so it does not run inside of it.
            inside = None if scope["path"] == RESET_PATH else held
            answer = await self._gated(inside, scope, receive, visitor_id, shares)
            await self._leave(send, answer, shares)
            return
        if visitor_id is None:
            raise _Refused(REFUSE_COOKIE)
        if held is None and registry.tell_end(visitor_id):
            raise _Refused(REFUSE_ENDED)
        wanted = _starts(scope["path"], body) if route.starts_investigation else 0
        if wanted:
            self._check(registry.admit_start(visitor_id, held, wanted, client))
        if held is None:
            made = await registry.create(visitor_id, client)
            if isinstance(made, DemoRefusal):
                raise _Refused(made)
            held = made
        # No wait between the copy and this line, so no equal write ends it here.
        held.writing += 1
        accepted = False
        try:
            self._check(registry.admit_write(held))
            if wanted:
                # Again, because the copy can come from an equal request at the same time.
                self._check(registry.admit_start(visitor_id, held, wanted, client))
                answer = await self._start(held, scope, receive, visitor_id, shares)
            else:
                answer = await self._gated(held, scope, receive, visitor_id, shares)
            accepted = not 400 <= answer.status < 500
        except _Refused:
            raise
        except BaseException:
            accepted = True  # nobody knows what the route stored before the error
            raise
        finally:
            await registry.settle_write(held, accepted=accepted)
        await self._leave(send, answer, shares)

    async def _start(
        self,
        held: Copy,
        scope: Scope,
        receive: Any,
        visitor_id: str,
        shares: tuple[Share, ...],
    ) -> Answer:
        """The answer of a route that starts an investigation."""
        held.starting += 1
        try:
            answer = await self._gated(held, scope, receive, visitor_id, shares)
            held.investigations += _started(scope["path"], answer)
        finally:
            held.starting -= 1
        return answer

    @staticmethod
    def _check(refusal: DemoRefusal | None) -> None:
        if refusal is not None:
            raise _Refused(refusal)

    async def _gated(
        self,
        held: Copy | None,
        scope: Scope,
        receive: Any,
        visitor_id: str | None,
        shares: tuple[Share, ...],
    ) -> Answer:
        """Run the app for one visitor, with one place of the gate."""
        async with self._place(shares):
            # The copy can end while its request waits.
            if held is not None and held.closed:
                raise _Refused(self._tell_end(visitor_id))
            return await self._run(held, scope, receive, visitor_id)

    @contextlib.asynccontextmanager
    async def _place(self, shares: tuple[Share, ...]) -> AsyncIterator[None]:
        """One place of the gate, or the refusal."""
        await self._enter(shares)
        try:
            yield
        finally:
            self._gate.leave(shares)

    def _tell_end(self, visitor_id: str | None) -> DemoRefusal:
        """The refusal of a request whose copy ended. The next action makes a new copy."""
        if visitor_id is not None:
            self.registry.tell_end(visitor_id)
        return REFUSE_ENDED

    async def _enter(self, shares: tuple[Share, ...]) -> None:
        if self._gate.over_share(shares):
            raise _Refused(REFUSE_SHARE)
        if len(_RUNNING) >= limits.TASKS_AFTER_ANSWER or not await self._gate.enter(shares):
            raise _Refused(REFUSE_OVERLOAD)

    async def _run(
        self, held: Copy | None, scope: Scope, receive: Any, visitor_id: str | None
    ) -> Answer:
        """The complete answer of the app, from a task whose context names the visitor.

        The task goes on after the answer, because a route can start work that
        ends later. A client that reads slowly holds no place of the gate.
        """
        visitor: Copy | Reader = held if held is not None else self.registry.reader
        status = 0
        headers: list[tuple[bytes, bytes]] = []
        chunks: list[bytes] = []
        complete = asyncio.Event()

        async def collect(message: Message) -> None:
            nonlocal status, headers
            if message["type"] == "http.response.start":
                status, headers = message["status"], list(message.get("headers", []))
            elif message["type"] == "http.response.body":
                chunks.append(bytes(message.get("body", b"")))
                if not message.get("more_body", False):
                    complete.set()

        inner = {**scope, "app": visitor.app, VISIT_KEY: Visit(self.registry, visitor_id)}
        context = copy_context()
        context.run(CURRENT.set, visitor)
        grid = GridAnswers()
        context.run(GRID_ANSWERS.set, grid)
        loop = asyncio.get_running_loop()
        task = loop.create_task(self.app(inner, receive, collect), context=context)
        _RUNNING.add(task)
        task.add_done_callback(_settle)
        task.add_done_callback(lambda _task: complete.set())
        try:
            await complete.wait()
        except asyncio.CancelledError:
            task.cancel()
            raise
        ended = visitor.closed
        if not status or (task.done() and (task.cancelled() or task.exception()) and status >= 500):
            if ended:
                return Answer.refuse(self._tell_end(visitor_id))
            if task.done() and not task.cancelled() and (error := task.exception()):
                refusal = grid.refusal(500, write=True)
                if refusal is not None:  # the copy is at its limit, and that is no fault
                    return Answer.refuse(refusal)
                raise error  # the outer layer logs it and answers 500
            return Answer.refuse(REFUSE_OVERLOAD)
        if ended:
            # A route that tolerates a failed store gives a false answer with status 200.
            return Answer.refuse(self._tell_end(visitor_id))
        # An error in the work after the answer reaches nobody, so the log has it.
        task.add_done_callback(_log_late_error)
        refusal = grid.refusal(status, write=scope["method"] not in SAFE_METHODS)
        if refusal is not None:
            return Answer.refuse(refusal)
        return Answer(status, headers, b"".join(chunks))

    async def _leave(
        self, send: Any, answer: Answer, shares: tuple[Share, ...], cookie: str | None = None
    ) -> None:
        """Send an answer. Each API answer belongs to one visitor, so nobody keeps it."""
        size = len(answer.body)
        crowded = self._leaving + size > _LEAVING_BYTES
        if crowded:
            try:
                await self._enter(shares)
            except _Refused as refused:
                answer, size = Answer.refuse(refused.refusal), 0
                crowded = False
        self._leaving += size
        try:
            await _send(send, answer, cookie)
        finally:
            self._leaving -= size
            if crowded:
                self._gate.leave(shares)


# The requests whose route still works after its answer. A task with no strong
# reference can be collected while it runs.
_RUNNING: set[asyncio.Task[Any]] = set()


def _settle(task: asyncio.Task[Any]) -> None:
    _RUNNING.discard(task)
    if not task.cancelled():
        task.exception()  # read it, so asyncio does not log it a second time


def _log_late_error(task: asyncio.Task[Any]) -> None:
    if not task.cancelled() and (error := task.exception()) is not None:
        _LOGGER.warning("demo: the work after an answer failed", exc_info=error)


def _set_cookie(value: str) -> tuple[bytes, bytes]:
    return b"set-cookie", value.encode("latin-1")


class Watch:
    """The connections of one server, and the look at each of them once in a second.

    A connection is here until it ended and none of its requests works.
    """

    def __init__(self) -> None:
        self.lines: set[DemoProtocol] = set()
        self.door: DemoDoor | None = None
        # The connections that a limit ended.
        self.ended = 0
        self._timer: asyncio.TimerHandle | None = None

    def add(self, line: DemoProtocol) -> None:
        """Count a new connection. With too many, one of the address with the most ends."""
        self.lines.add(line)
        if self._timer is None:
            self._timer = line.loop.call_later(_LOOK_SECONDS, self._look, line.loop)
        here = [each for each in self.lines if each.open]
        if len(here) > limits.CONNECTIONS:
            counts = Counter(each.address for each in here)
            most = max(counts.values())
            crowd = [each for each in here if counts[each.address] == most and each is not line]
            self._least(crowd or here, line.loop.time()).drop()

    @staticmethod
    def _least(crowd: list[DemoProtocol], now: float) -> DemoProtocol:
        """The connection that ends for a new one: the oldest idle one, if there is one.

        The first request of a visitor needs a moment to arrive, so a young connection is
        not idle yet. A client can open young connections without an end. When they are the
        half of all, the oldest of them ends, and the requests at work stay.
        """
        idle = [each for each in crowd if not each.at_work]
        first = min(idle, key=lambda each: each.since, default=None)
        busy = [each for each in crowd if each.at_work]
        if first is not None and (
            not busy
            or now - first.since > limits.YOUNG_SECONDS
            or 2 * len(idle) > limits.CONNECTIONS
        ):
            return first
        return min(busy, key=lambda each: each.since)

    def counts(self) -> dict[str, int]:
        """The numbers of this moment. ``requests`` counts those with no client too."""
        return {
            "connections": sum(each.open for each in self.lines),
            "requests": sum(len(each.works) for each in self.lines),
            "ended_by_a_limit": self.ended,
            **(self.door.counts() if self.door is not None else {}),
        }

    def _look(self, loop: asyncio.AbstractEventLoop) -> None:
        self._timer = loop.call_later(_LOOK_SECONDS, self._look, loop) if self.lines else None
        for line in list(self.lines):
            line.look(loop.time())
        _write_counts(self.counts())


_WATCHES: weakref.WeakKeyDictionary[Any, Watch] = weakref.WeakKeyDictionary()
_LOOK_SECONDS = 1.0
# A cancel can get lost, so a request that must end gets it again after this time. An
# earlier one could stop the request while it cleans up.
_CANCEL_AGAIN_SECONDS = 10.0
# The longest pause between two looks at the last bytes of an answer.
_TAKEN_PAUSE_SECONDS = 0.1
# The first byte of TCP_INFO is the state. This one is TCP_CLOSE of Linux.
_TCP_CLOSE = b"\x07"
_COUNTS_NAME = "soc-ai-demo-counts"
_counts_file: int | None = None


def _write_counts(counts: dict[str, int]) -> None:
    """Put the counts in an open file that has no path any more.

    ``scripts/demo/load_check.py`` reads it under ``/proc/<pid>/fd``. Only the user of
    this process can do that, and no route gives the counts to a visitor.
    """
    global _counts_file
    try:
        if _counts_file is None:
            _counts_file, path = tempfile.mkstemp(prefix=_COUNTS_NAME)
            os.unlink(path)
        os.pwrite(_counts_file, json.dumps(counts).encode().ljust(512), 0)
    except OSError:  # a full disk must not stop the look at the connections
        _LOGGER.debug("demo: cannot write the counts", exc_info=True)


class DemoProtocol(H11Protocol):
    """The HTTP connection of the demo with copies, with a bound on each wait.

    uvicorn bounds only the idle time after an answer. A client that sends no request, a
    part of a request, or takes no answer keeps its connection for ever there. The memory
    of the sockets counts in the limit of the host, and an app cannot see it.

    ``docker/demo-entrypoint.sh``, the start of the container, gives this class to uvicorn
    with ``--http``, for the demo with copies only. No other place selects it, so a start
    without that script has none of these limits.

    The limits need Linux: ``TIOCOUTQ``, ``TCP_USER_TIMEOUT``, and the size of the socket
    buffers. A socket that refuses an option keeps its connection and each limit here.

    The class reads and overrides names that uvicorn does not document. It was tested with
    uvicorn 0.46.0. ``tests/test_demo_connection.py`` lists each name and fails when the
    installed uvicorn does not have it.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._loaded_app: Any = self.app
        self.app = self._serve
        self.watch = _WATCHES.setdefault(self.server_state, Watch())
        self.address = ""
        self.open = False
        # The start of the wait for a request, or the start of the request.
        self.since = self.loop.time()
        # The requests that work, with their start. One can outlive its connection.
        self.works: dict[asyncio.Task[Any], float] = {}
        self._cancelled: dict[asyncio.Task[Any], float] = {}
        # The bytes of this answer, and those of them at the last time the client had all.
        self._sent = self._mark = 0
        self._marked = 0.0

    # -- the connection --------------------------------------------------------

    def connection_made(self, transport: Any) -> None:
        try:
            super().connection_made(transport)
        except OSError:  # the socket has no address, so no client is there
            transport.abort()
            return
        self._set_option(socket.SOL_SOCKET, socket.SO_SNDBUF, limits.SOCKET_BUFFER_BYTES)
        self._set_option(socket.SOL_SOCKET, socket.SO_RCVBUF, limits.SOCKET_BUFFER_BYTES)
        transport.set_write_buffer_limits(high=limits.SOCKET_BUFFER_BYTES)
        host = self.client[0] if self.client else ""
        self.address = address_key(host) or host
        self.open = True
        self.watch.add(self)

    def _socket(self) -> Any | None:
        """The open socket. None when it is closed, or when the transport has none."""
        line = self.transport.get_extra_info("socket")
        return line if line is not None and line.fileno() >= 0 else None

    def _set_option(self, level: int, name: int, value: int | bytes) -> None:
        """Set an option of the socket, if it takes the option.

        A socket that the client reset can refuse it, and so can a Unix socket. An error
        here must not stop the count or the end of the connection.
        """
        line = self._socket()
        if line is not None:
            with contextlib.suppress(OSError):
                line.setsockopt(level, name, value)

    def came_from(self, client: Client | None, door: DemoDoor) -> None:
        """The door knows the address of the client behind a proxy."""
        self.watch.door = door
        if client is not None:
            self.address = client.key

    def connection_lost(self, exc: Exception | None) -> None:
        self.open = False
        try:
            # The system still sends the last bytes. It must not wait for ever for a client
            # that takes none, because no count here holds the connection any more.
            wait = int(limits.LAST_BYTES_SECONDS * 1_000)
            self._set_option(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, wait)
            super().connection_lost(exc)
        finally:
            self._forget()

    def eof_received(self) -> bool:  # type: ignore[override]
        """The client sends no more. True keeps the connection for the rest of an answer.

        Without that, the system would hold the rest for a client that takes nothing, and
        no limit of this process would count it.
        """
        if self._answers():
            self.cycle.keep_alive = False
            return True
        return False

    def _should_upgrade(self) -> bool:
        return False  # the demo has no WebSocket, and such a connection has no limits here

    def send_400_response(self, msg: str) -> None:
        """Refuse bytes that are no HTTP. uvicorn wrote one line to the log before this.

        The app can still work on the request that the bytes belong to. Its answer has no
        place on the connection any more, so uvicorn must take it for an answer with no
        client. Else the answer raises an error, and the log gets a traceback.
        """
        if not self.at_work:
            super().send_400_response(msg)
            return
        started = self._answers()
        self.cycle.disconnected = True
        self.cycle.message_event.set()
        if started:  # a part of another answer is on its way, so no 400 can follow
            self.transport.abort()
        else:
            super().send_400_response(msg)

    def drop(self) -> None:
        """End the connection now. The system throws the bytes away that nobody took."""
        if not self.open:
            return
        self.open = False
        self.watch.ended += 1
        self._set_option(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        if not self._answers():
            if self.at_work:
                # asyncio tells uvicorn the end of the connection after the cancel. Without
                # this, uvicorn logs an error and a status 500 for a client that is gone.
                self.cycle.disconnected = True
            self._cancel()
        self.transport.abort()

    def _forget(self) -> None:
        if not self.open and not self.works:
            self.watch.lines.discard(self)

    # -- its requests ----------------------------------------------------------

    @property
    def at_work(self) -> bool:
        return self.cycle is not None and not self.cycle.response_complete

    def _answers(self) -> bool:
        return self.at_work and self.cycle.response_started

    def on_response_complete(self) -> None:
        self.since = self.loop.time()
        super().on_response_complete()

    async def _serve(self, scope: Any, receive: Any, send: Any) -> None:
        """Run the app for one request, and count the request until the app is done."""
        task = asyncio.current_task()
        assert task is not None
        cycle = self.cycle
        self.works[task] = self.since = self.loop.time()
        self._sent = self._mark = 0

        async def out(message: Message) -> None:
            if message["type"] == "http.response.start":
                self._marked = self.loop.time()
            elif message["type"] == "http.response.body":
                body = message.get("body", b"")
                if not message.get("more_body", False):
                    if len(body) > limits.UNTAKEN_BYTES:
                        await send({**message, "more_body": True})
                        self._sent += len(body)
                        message = {"type": "http.response.body", "body": b"", "more_body": False}
                    # The answer ends when the client has it. So a connection has one
                    # answer at work, and the request keeps its places until then.
                    # Each pause is a part of the time that the client needed so far. So the
                    # end comes at most that part too late, and a slow client costs few looks.
                    waits = self.loop.time()
                    # The system can throw the last bytes away when the connection ends, see
                    # LAST_BYTES_SECONDS. So only an answer that is small ends before them.
                    most = 0 if self._sent > limits.UNTAKEN_BYTES else limits.UNTAKEN_BYTES
                    while self.unsent() > most and not cycle.disconnected:
                        waited = self.loop.time() - waits
                        await asyncio.sleep(min(max(waited / 8, 0.001), _TAKEN_PAUSE_SECONDS))
            await send(message)
            # Only now. The send waits for room, and a part that waits is not on its way.
            self._sent += len(message.get("body", b""))

        try:
            await self._loaded_app({**scope, _LINE_KEY: self}, receive, out)
        except asyncio.CancelledError:
            if task not in self._cancelled:
                raise
        finally:
            del self.works[task]
            self._cancelled.pop(task, None)
            self._forget()

    def _cancel(self) -> None:
        now = self.loop.time()
        for task in self.works:
            if now - self._cancelled.get(task, -_CANCEL_AGAIN_SECONDS) >= _CANCEL_AGAIN_SECONDS:
                self._cancelled[task] = now
                task.cancel()

    # -- the limits ------------------------------------------------------------

    def unsent(self) -> int:
        """The bytes of the answer that the client did not take, here and in the system."""
        line = self._socket()
        kept = b""
        if line is not None:
            # An error here would stop the look at each other connection.
            with contextlib.suppress(OSError):
                kept = fcntl.ioctl(line.fileno(), termios.TIOCOUTQ, b"\0" * 4)
        return self.transport.get_write_buffer_size() + int.from_bytes(kept, sys.byteorder)

    def _is_gone(self) -> bool:
        """The client reset the connection, and asyncio did not see it.

        asyncio watches no event of a connection whose reading stopped. That is the case
        after the client ended its side, and while a second request waits. The count of
        ``unsent`` keeps its last value on such a socket, so the client looks slow.
        """
        line = self._socket()
        if line is None:
            return False
        with contextlib.suppress(OSError):
            state: bytes = line.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)
            return state == _TCP_CLOSE
        return False

    def look(self, now: float) -> None:
        """End the connection, or a request with no client, when a limit passed."""
        if self.open and self._is_gone():
            self.drop()
        elif self._cancelled or any(
            now - start > (limits.REQUEST_SECONDS if self.open else limits.WORK_SECONDS)
            for start in self.works.values()
        ):
            self.drop()
            self._cancel()
        elif self.open and self._is_late(now):
            self.drop()

    def _took(self, now: float) -> tuple[int, float] | None:
        """The bytes that the client took since it had all, and the seconds of that time.

        None: the client has all, so it waits for the app.
        """
        left = self.unsent()
        if left == 0:
            self._mark, self._marked = self._sent, now
            return None
        # The system of the client can take a large part at one time and then nothing for a
        # while, so a stop alone says little.
        return max(0, self._sent - left - self._mark), now - self._marked

    def slow_speed(self, now: float, free: float) -> float | None:
        """The bytes in one second of a client that is too slow for full places.

        None: the client is fast enough, it is new, or it waits for the app. ``free`` is the
        time with no demand.
        """
        took = self._took(now) if self._answers() else None
        if took is None or took[1] < free:
            return None
        speed = took[0] / took[1]
        return speed if speed < limits.FILE_BYTES_PER_SECOND else None

    def _is_late(self, now: float) -> bool:
        if not self.at_work:
            return now - self.since > limits.HEAD_SECONDS
        if not self._answers():
            most = limits.BODY_STOP_SECONDS if self.cycle.more_body else limits.WORK_SECONDS
            return now - self.since > most
        took = self._took(now)
        if took is None:
            return False
        return took[1] > limits.TAKE_SECONDS + took[0] / limits.TAKE_BYTES_PER_SECOND


async def _send(send: Any, answer: Answer, cookie: str | None = None) -> None:
    headers = [(k, v) for k, v in answer.headers if k.lower() != b"cache-control"]
    headers.append((b"cache-control", b"no-store"))
    if cookie is not None:
        headers.append(_set_cookie(cookie))
    async with asyncio.timeout(_SEND_SECONDS):
        await send({"type": "http.response.start", "status": answer.status, "headers": headers})
    for part in _parts(answer.body):
        # A client that takes nothing for this time loses the connection.
        async with asyncio.timeout(_SEND_SECONDS):
            await send({"type": "http.response.body", "body": part, "more_body": True})
    await send({"type": "http.response.body", "body": b"", "more_body": False})


# The code word of a refusal of the door. The short page does not show it.
_REASON_HEADER = b"x-demo-refusal"


def _wants_page(scope: Scope) -> bool:
    """Whether a browser loads a page. For a script, a style, or an API call it is false."""
    kinds = ",".join(Headers(scope=scope).getlist("accept")).split(",")
    return any(kind.partition(";")[0].strip().lower() == "text/html" for kind in kinds)


async def _turn_away(send: Any, refusal: DemoRefusal, scope: Scope) -> None:
    """A refusal of the door, which also ends the connection.

    A person who loads a page gets a short page, and each other client gets the JSON.

    A client can send many requests on one connection at one time. Without the end, each
    of them would wait for a place in its turn, and the connection would stay for minutes.
    """
    answer = Answer.refuse(refusal)
    if _wants_page(scope):
        made = PlainTextResponse(
            refusal.page(), refusal.status, refusal.headers(), media_type="text/html"
        )
        answer = Answer(made.status_code, list(made.raw_headers), bytes(made.body))
    answer.headers += [(_REASON_HEADER, refusal.reason.encode()), _CLOSE]
    await _send(send, answer)


def _parts(body: bytes) -> Iterable[bytes]:
    return (body[at : at + _SEND_PART_BYTES] for at in range(0, len(body), _SEND_PART_BYTES))


def _replay(body: bytes, receive: Any) -> Any:
    sent = False

    async def again() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        message: Message = await receive()
        return message

    return again


__all__ = [
    "RESET_PATH",
    "STATUS_PATH",
    "VISIT_KEY",
    "Answer",
    "AnswerCache",
    "Bodies",
    "BodyClock",
    "Cookies",
    "DemoDoor",
    "DemoEdge",
    "DemoProtocol",
    "FilePlaces",
    "Gate",
    "Share",
    "Visit",
    "Watch",
    "body_refusal",
    "client_of",
    "origin_ok",
]
