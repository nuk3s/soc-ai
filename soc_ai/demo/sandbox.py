"""The private copies of the interactive demo: one store, one state, one grid view each.

Three kinds of store exist:

* The base is the store of the process. The start and the background loops use it.
* The template is a frozen copy of the base. Each visitor with no copy reads it.
  Such a visitor is the reader here. The store of the reader keeps no write.
* A private copy is a copy of the template. One visitor uses it.

:mod:`soc_ai.demo.edge` reads the cookie of a request and replaces
``scope["app"]`` with the app of the reader or of the copy. Each read of
``request.app.state`` in the product then gives the state of that visitor, with
no change at the place of the read. A state holds its own store, grid client,
audit logger, caches, and task registers. It shares the objects in
:data:`SHARED_NAMES` only. Another name raises ``AttributeError``, so a new cache
of the product is private with no further work.

:data:`CURRENT` names the reader or the copy in each task that a visitor starts.
The four clients of the base are behind a :class:`Tripwire`. It raises when a
task of a visitor touches one, so a place that the selector does not reach gives
an error and no leak.

:func:`soc_ai.main.create_app` makes a registry only when
:func:`soc_ai.demo.guard.interactive` is true.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import ctypes
import fcntl
import gc
import ipaddress
import logging
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import time
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable, Iterable, Iterator, MutableMapping
from contextvars import ContextVar, copy_context
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlsplit

import aiosqlite
import httpx
from elasticsearch import ApiError
from sqlalchemy import event, make_url, text
from sqlalchemy.engine import Engine, ExceptionContext
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool

from soc_ai.audit.logger import AuditLogger
from soc_ai.demo import egress, limits
from soc_ai.demo.guard import (
    REFUSE_ADDRESS_BUSY,
    REFUSE_ADDRESS_FULL,
    REFUSE_ADDRESS_RATE,
    REFUSE_BUSY,
    REFUSE_FULL,
    REFUSE_LIMIT,
    REFUSE_NEW_COPY_RATE,
    REFUSE_OVERLOAD,
    REFUSE_OWN_BUSY,
    REFUSE_RATE,
    REFUSE_VISITOR_LIMIT,
    DemoRefusal,
    demo_copies,
    is_store_limit,
)
from soc_ai.demo.own_store import COPIES_DIR
from soc_ai.store.db import (
    SQLITE_CONNECT_ARGS,
    SQLITE_DRIVER,
    SQLITE_SIBLING_SUFFIXES,
    StoreConnection,
    make_private_dir,
    make_sessionmaker,
    sqlite_store_file,
    store_url,
)

_LOGGER = logging.getLogger(__name__)

# The objects of the app that every visitor shares. None of them holds data of a
# visitor, and no open route writes one. Each other name on ``app.state`` is
# private. Read what a new entry holds before you add it here.
SHARED_NAMES = frozenset(
    {
        "settings",
        "settings_baseline",
        "secret_box",
        "misp",
        "enrichment",
        "decision_signer",
        "demo_fixtures",
        "tls_at_start",
        "tls_loaded_at",
        "spa_mounted",
    }
)

# The clients of the base that no task of a visitor may touch.
GUARDED_NAMES = ("db_sessionmaker", "db_engine", "elastic", "auth", "audit")

# The reason of the end of a copy whose first write the product refused.
_REFUSED = "first write refused"

CopyStatus = Literal["none", "active", "ended"]

_TEMPLATE = "template.db"
# The wake of the housekeeping task.
_WAKE_SECONDS = 2.0
# The tries of a campaign build of a copy that fails each time.
_BUILD_TRIES = 5
# The wait at the start for the fake grid, which starts beside the app.
_GRID_WAIT_SECONDS = 60.0
# Free pages that a copy keeps, so a write near the limit gets the refusal of the
# demo and not the "disk is full" of SQLite.
_STORE_RESERVE_BYTES = 256 * 1024
# The ended copies that the registry remembers for ``demo-status``.
_ENDED_KEPT = 1_000
# The counts of visitors after a reset. The demo makes 1,200 copies in the two hours
# for which it keeps a count, so no visitor pushes the count of another one out.
_USAGE_KEPT = 2_000
# A view that the grid did not drop. The grid can still work on the lost request that
# makes the view, so the answer "no such view" counts from this time on only.
_VIEW_SETTLED_SECONDS = 60.0


class CopyEnded(RuntimeError):
    """A task of a copy asked for the store after the end of the copy."""


class SelectorEscape(RuntimeError):
    """A task of a visitor touched a client of the base."""


class Reader:
    """The mark of a request with no copy, and the app that serves it."""

    closed = False

    def __init__(self) -> None:
        self.app: Any = None
        self.state: Any = None


# The reader or the copy of the running task. None: a task of the process.
CURRENT: ContextVar[Reader | Copy | None] = ContextVar("soc_ai_demo_current", default=None)


class CopyState:
    """The ``app.state`` of one visitor. See the module docstring."""

    def __init__(self, base: Any, **own: Any) -> None:
        self.__dict__["_demo_base"] = base
        self.__dict__.update(own)

    def __getattr__(self, name: str) -> Any:
        if name in SHARED_NAMES:
            return getattr(self.__dict__["_demo_base"], name)
        raise AttributeError(name)


class CopyApp:
    """The app of one visitor: the real app with the state of the visitor.

    An inner call of the product (``soc_ai/webui/inproc.py``) sends its request
    to this object. The object marks the scope, so the edge knows the call as an
    inner one and takes the visitor from the mark. A request from the network
    never comes here, and nothing in it can set the mark.
    """

    def __init__(self, app: Any, state: CopyState, visitor: Reader | Copy) -> None:
        self._app = app
        self.state = state
        self._visitor = visitor

    def __getattr__(self, name: str) -> Any:
        return getattr(self._app, name)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await self._app({**scope, INNER_KEY: self._visitor}, receive, send)


# The key of the mark in an ASGI scope. The server builds the scope of a request
# from the network, and it never writes this key.
INNER_KEY = "soc_ai.demo.inner"
# The mark of the reads that warm the base before the first visitor.
WARM = object()


class Tripwire:
    """A client of the base. A task of a visitor that touches it gets an error."""

    def __init__(self, real: Any, name: str) -> None:
        self.__dict__["_demo_real"] = real
        self.__dict__["_demo_name"] = name

    def _check(self, what: str) -> None:
        if CURRENT.get() is None:
            return
        name = self.__dict__["_demo_name"]
        _LOGGER.error(
            "demo: a task of a visitor touched the shared %s (%s)", name, what, stack_info=True
        )
        raise SelectorEscape(f"a task of a visitor touched the shared {name}")

    def __getattr__(self, name: str) -> Any:
        self._check(name)
        return getattr(self.__dict__["_demo_real"], name)

    def __setattr__(self, name: str, value: Any) -> None:
        self._check(name)
        setattr(self.__dict__["_demo_real"], name, value)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        self._check("call")
        return self.__dict__["_demo_real"](*args, **kwargs)


@dataclass
class GridAnswers:
    """What the fake grid said to the calls of one request.

    The product reports each refusal of the grid as a refusal of Security Onion. The
    edge reads this note and gives the words of the demo.
    """

    stored: int = 0
    at_limit: bool = False
    # The visitor is at a limit that a reset does not end.
    visitor_limit: bool = False
    busy: bool = False

    def note(self, status: int, body: Any, *, write: bool) -> None:
        if status == httpx.codes.TOO_MANY_REQUESTS:
            words = str(body)
            self.at_limit |= "demo_view_limit" in words
            self.busy |= "demo_grid_busy" in words
        elif write and status < httpx.codes.BAD_REQUEST:
            self.stored += 1

    def refusal(self, status: int, *, write: bool) -> DemoRefusal | None:
        """The refusal that takes the place of an answer with this status, or None.

        A bulk write answers 200 and counts its failures. It keeps that answer when
        the grid stored a part of it, so the visitor sees the count of that part.
        """
        failed = status >= httpx.codes.BAD_REQUEST or (write and not self.stored)
        if self.visitor_limit and failed:
            return REFUSE_VISITOR_LIMIT
        if self.at_limit and failed:
            return REFUSE_LIMIT
        return REFUSE_OVERLOAD if self.busy and failed else None


# The note of the request that the task serves. None: no request of a visitor.
GRID_ANSWERS: ContextVar[GridAnswers | None] = ContextVar("soc_ai_demo_grid", default=None)


# The path of a new case in the API of Security Onion.
_CASE_PATH = "/api/case"


class _ViewAuth:
    """The shared sign-in of Security Onion, with the view of one copy on each request.

    It counts the new cases for the visitor. The grid counts them for the view, and
    each copy has a new view.
    """

    def __init__(self, real: Any, token: str, usage: Usage) -> None:
        self._real = real
        self._token = token
        self._usage = usage

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        headers = {**(kwargs.pop("headers", None) or {}), limits.GRID_VIEW_HEADER: self._token}
        seen = GRID_ANSWERS.get()
        new_case = method.upper() == "POST" and urlsplit(str(url)).path.rstrip("/") == _CASE_PATH
        if new_case:
            if self._usage.cases >= limits.CASES_PER_COPY:
                if seen is not None:
                    seen.visitor_limit = True
                return httpx.Response(
                    httpx.codes.TOO_MANY_REQUESTS,
                    json={"error": {"type": "demo_visitor_limit"}},
                    request=httpx.Request(method, f"http://127.0.0.1{_CASE_PATH}"),
                )
            self._usage.cases += 1  # before the wait, so two requests do not pass together
        stored = False
        try:
            answer: httpx.Response = await self._real.request(
                method, url, headers=headers, **kwargs
            )
            stored = answer.status_code < httpx.codes.BAD_REQUEST
        finally:
            if new_case and not stored:
                self._usage.cases -= 1
        if seen is not None:
            seen.note(answer.status_code, answer.text, write=method.upper() != "GET")
        return answer

    async def aclose(self) -> None:
        """The process owns the sign-in, so the end of a copy does not close it."""


def _view_elastic(real: Any, token: str | None) -> Any:
    """A grid client of its own for one state, on the shared connections.

    Some modules keep facts under the identity of the client object, so two
    states never share one object. No token gives the view of the reader.
    """
    client = copy.copy(real)
    client._field_types = {}
    client._field_types_failed = {}
    headers = {} if token is None else {limits.GRID_VIEW_HEADER: token}
    client._client = real._client.options(headers=headers)
    send = client._client.perform_request

    async def noted(*args: Any, **kwargs: Any) -> Any:
        try:
            return await send(*args, **kwargs)
        except ApiError as error:
            if (seen := GRID_ANSWERS.get()) is not None:
                seen.note(error.status_code, error.body, write=False)
            raise

    client._client.perform_request = noted
    return client


class Statements(MutableMapping[Any, Any]):
    """The compiled statements of the engines, with a bound on the number and on the text.

    The memory of a statement grows with its text, and a visitor can ask for the long
    ones. The statement with the oldest use goes first.
    """

    def __init__(self) -> None:
        self._kept: OrderedDict[Any, Any] = OrderedDict()
        self.chars = 0

    def __getitem__(self, key: Any) -> Any:
        found = self._kept[key]
        self._kept.move_to_end(key)
        return found

    def __setitem__(self, key: Any, compiled: Any) -> None:
        self.pop(key, None)
        self._kept[key] = compiled
        self.chars += _sql_chars(compiled)
        while len(self._kept) > limits.COMPILED_STATEMENTS or (
            self.chars > limits.COMPILED_SQL_CHARS
        ):
            del self[next(iter(self._kept))]

    def __delitem__(self, key: Any) -> None:
        self.chars -= _sql_chars(self._kept.pop(key))

    def __iter__(self) -> Iterator[Any]:
        return iter(self._kept)

    def __len__(self) -> int:
        return len(self._kept)


def _sql_chars(compiled: Any) -> int:
    return len(getattr(compiled, "string", None) or "")


class _Engines:
    """Cheap engines: no pool, one dialect, and one cache of compiled statements.

    A default engine keeps compiled statements of its own and costs about 16 MB
    for each visitor (measured). Engines that share the dialect and the public
    execution option ``compiled_cache`` cost less than 1 MB.

    A visitor chooses the filters of a page, and each combination is a statement of
    its own. The cache keeps the newest ones only.
    """

    def __init__(self) -> None:
        self._shared: dict[bool, tuple[Any, Statements]] = {}

    async def _dialect(self, path: Path, *, reader: bool) -> tuple[Any, Statements]:
        if reader not in self._shared:
            first = create_async_engine(
                f"{SQLITE_DRIVER}:///{path}", poolclass=NullPool, connect_args=SQLITE_CONNECT_ARGS
            )
            async with first.connect() as conn:  # the first connect completes the dialect
                await conn.execute(text("SELECT 1"))
            dialect = first.sync_engine.dialect
            await first.dispose()
            if reader:
                # Some pages store what they computed. The reader computes the same
                # page and drops the write, so no reader sees a write of another one.
                # This stops no SAVEPOINT, see ``_ReaderConnection``.
                dialect.do_commit = dialect.do_rollback  # type: ignore[method-assign]
            self._shared[reader] = (dialect, Statements())
        return self._shared[reader]

    async def make(self, path: Path, *, reader: bool, check: Callable[[], None]) -> AsyncEngine:
        """An engine on ``path``. ``check`` runs before each new connection."""
        dialect, cache = await self._dialect(path, reader=reader)
        url = make_url(f"{SQLITE_DRIVER}:///{path}")
        _, kwargs = dialect.create_connect_args(url)
        # Mode rw opens a file and never makes one. A thread that connects after
        # the end of the copy gets an error, and no empty file stays.
        address = f"file:{quote(str(path))}?mode=rw"
        opened: dict[str, Any] = {**kwargs, **SQLITE_CONNECT_ARGS, "uri": True}
        if reader:
            opened = {"async_creator_fn": lambda _address: _open_reader(path)}
        on_connect = dialect.on_connect()
        pragmas = ["PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000"]
        if reader:
            pragmas = pragmas[:1]  # nothing locks the template
        else:
            # The file is in WAL mode already, see _new_store.
            pragmas += [
                # A copy does not survive a restart, so a lost write costs nothing.
                "PRAGMA synchronous=OFF",
                f"PRAGMA max_page_count={limits.STORE_FILE_BYTES // _page_size(path)}",
                f"PRAGMA journal_size_limit={limits.STORE_JOURNAL_BYTES}",
                f"PRAGMA wal_autocheckpoint={limits.STORE_LOG_ROOM_BYTES // _page_size(path)}",
                # The changed pages that a commit can still add to the log.
                f"PRAGMA cache_size=-{limits.STORE_LOG_ROOM_BYTES // 1024}",
            ]
        log = path.with_name(path.name + "-wal")
        blocked, next_wait = 0, 0.0

        def connect() -> Any:
            nonlocal blocked, next_wait
            check()
            connection = dialect.connect(address, **opened)
            if on_connect is not None:
                on_connect(connection)
            cursor = connection.cursor()
            for pragma in pragmas:
                cursor.execute(pragma)
            if not reader:
                # ATTACH could open the template, or the copy of another visitor, for writes.
                # VACUUM needs an attached file too, and no code runs it on a copy.
                connection.run_async(
                    lambda raw: raw._execute(raw._conn.setlimit, sqlite3.SQLITE_LIMIT_ATTACHED, 0)
                )
                if _file_bytes(log) > limits.STORE_LOG_EMPTY_BYTES:
                    # A read that was open at each commit kept the log from its start.
                    # The checkpoint waits for that read, and then it empties the file.
                    # One request can open 30 connections, so not each one waits that long.
                    long = blocked < limits.STORE_LOG_WAITS or time.monotonic() >= next_wait
                    wait = limits.STORE_LOG_WAIT_MS if long else limits.STORE_LOG_SHORT_WAIT_MS
                    cursor.execute(f"PRAGMA busy_timeout={wait}")
                    cursor.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    if not cursor.fetchone()[0]:
                        blocked = 0
                    elif long:  # the read is still open
                        blocked += 1
                        next_wait = time.monotonic() + limits.STORE_LOG_WAIT_AGAIN_SECONDS
                    cursor.execute("PRAGMA busy_timeout=5000")
                connection.run_async(lambda raw: _bound_log(raw, log))
            cursor.close()
            return connection

        engine = Engine(
            NullPool(connect, dialect=dialect),
            dialect,
            url,
            execution_options={"compiled_cache": cache},
            # A database error must not put the text of a visitor in the log.
            hide_parameters=True,
        )
        if not reader:
            event.listen(engine, "handle_error", _note_store_limit)
        return AsyncEngine(engine)


def _note_store_limit(context: ExceptionContext) -> None:
    """Tell the edge that the store of the copy refused a write of this request.

    Some routes catch the error and answer 503 with other words, so the edge cannot
    find it in the answer.
    """
    if is_store_limit(context.original_exception) and (seen := GRID_ANSWERS.get()) is not None:
        seen.at_limit = True


def _open_reader(path: Path) -> aiosqlite.Connection:
    """A connection of the reader to the template, see :class:`_ReaderConnection`."""

    def connect() -> Any:  # it acts as a connection of the driver
        return _ReaderConnection(path)

    return StoreConnection(connect, iter_chunk_size=64)


# A statement that only reads. A PRAGMA counts as one, because it cannot change the
# read-only file. A statement of another form that reads is only slower.
_READS = re.compile(
    r"\s*(?:SELECT|EXPLAIN|PRAGMA|WITH(?!.*\b(?:INSERT|UPDATE|DELETE|REPLACE)\b))\b",
    re.IGNORECASE | re.DOTALL,
)


class _ReaderConnection:
    """A SQLite connection that reads the template and never writes it.

    SQLite opens the template read-only, so no form of a statement can change it. A
    guard on the commit alone is not enough, because the driver sends no BEGIN before a
    SAVEPOINT, and its RELEASE then commits.

    Some pages store what they computed. The first statement that is no read moves the
    connection to a copy of the template. The copy is a file with no name, and it ends
    with the connection. The template never changes, so the page sees the same data
    before and after the move. The process holds only the pages of a file that the
    session touches, and a connection that only reads makes no copy.
    """

    def __init__(self, template: Path) -> None:
        self._template = template
        self._functions: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        # Nothing writes the template, so SQLite needs no lock on it.
        self._reads = _connect_only(template, "mode=ro&immutable=1")
        self.now = self._reads

    def __getattr__(self, name: str) -> Any:
        return getattr(self.now, name)

    def create_function(self, *args: Any, **kwargs: Any) -> None:
        self._functions.append((args, kwargs))
        self.now.create_function(*args, **kwargs)

    def cursor(self) -> _ReaderCursor:
        return _ReaderCursor(self)

    def execute(self, *args: Any) -> _ReaderCursor:
        return self.cursor().execute(*args)

    def executemany(self, *args: Any) -> _ReaderCursor:
        return self.cursor().executemany(*args)

    def executescript(self, script: str) -> _ReaderCursor:
        return self.cursor().executescript(script)

    def close(self) -> None:
        self.now.close()
        self._reads.close()

    def before(self, statement: str) -> None:
        """Move to a copy before the first statement that is no read."""
        if self.now is not self._reads or _READS.match(statement):
            return
        [foreign_keys] = self._reads.execute("PRAGMA foreign_keys").fetchone()
        number, name = tempfile.mkstemp(prefix="reader-", suffix=".db", dir=self._template.parent)
        os.close(number)
        path = Path(name)
        try:
            shutil.copyfile(self._template, path)
            own = _connect_only(path, "mode=rw")
        finally:
            path.unlink()
        for args, kwargs in self._functions:
            own.create_function(*args, **kwargs)
        for pragma in (
            f"foreign_keys={foreign_keys}",
            "journal_mode=MEMORY",  # the file has no name, so no file can stand beside it
            "synchronous=OFF",
            f"max_page_count={limits.STORE_FILE_BYTES // _page_size(self._template)}",
        ):
            own.execute(f"PRAGMA {pragma}")
        self.now = own


class _ReaderCursor:
    """A cursor of a :class:`_ReaderConnection`. Each statement goes to its file of now."""

    def __init__(self, connection: _ReaderConnection) -> None:
        self.connection = connection
        self._cursor = connection.now.cursor()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)

    def __iter__(self) -> Iterator[Any]:
        return iter(self._cursor)

    def _ready(self, statement: str) -> sqlite3.Cursor:
        self.connection.before(statement)
        if self._cursor.connection is not self.connection.now:
            self._cursor.close()
            self._cursor = self.connection.now.cursor()
        return self._cursor

    def execute(self, statement: str, *args: Any) -> _ReaderCursor:
        self._ready(statement).execute(statement, *args)
        return self

    def executemany(self, statement: str, *args: Any) -> _ReaderCursor:
        self._ready(statement).executemany(statement, *args)
        return self

    def executescript(self, script: str) -> _ReaderCursor:
        self._ready("").executescript(script)  # it can hold more than one statement
        return self


def _connect_only(path: Path, how: str) -> sqlite3.Connection:
    """A connection to one file. It cannot open a second file with ATTACH."""
    made = sqlite3.connect(f"file:{quote(str(path))}?{how}", uri=True, check_same_thread=False)
    made.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
    return made


def _file_bytes(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


async def _bound_log(connection: aiosqlite.Connection, log: Path) -> None:
    """End a write that takes the log of a copy to its limit. The error is "interrupted".

    ``journal_size_limit`` is no bound. It shortens the log at its next start from the
    beginning, and a read that stays open delays that start for as long as it lasts.
    The driver sends BEGIN before a write only, so a SELECT is not in a transaction.
    """

    def over() -> bool:
        return connection.in_transaction and (
            _file_bytes(log) > limits.STORE_JOURNAL_BYTES - limits.STORE_LOG_ROOM_BYTES
        )

    await connection.set_progress_handler(over, limits.STORE_LOG_CHECK_STEPS)


def _page_size(path: Path) -> int:
    """The page size of a SQLite file: two bytes of its header, where 1 means 65,536."""
    with path.open("rb") as file:
        size = int.from_bytes(file.read(18)[16:18], "big")
    return 65_536 if size == 1 else size


class Rate:
    """A count of events in the last 60 s for each key, with a bound on the keys."""

    def __init__(self, limit: int, clock: Callable[[], float], keys: int = 4_096) -> None:
        self._limit = limit
        self._clock = clock
        self._keys = keys
        self._events: OrderedDict[str, deque[float]] = OrderedDict()

    def has_room(self, key: str) -> bool:
        """Whether one more event is within the limit. This counts nothing."""
        now = self._clock()
        events = self._events.get(key, deque())
        while events and now - events[0] >= 60:
            events.popleft()
        return len(events) < self._limit

    def allow(self, key: str) -> bool:
        """Count one event. False at the limit, and then it does not count."""
        now = self._clock()
        # The keys are in the order of their last use. Those with no event of the last
        # minute go first, so the events of one minute are all that stays in memory.
        while self._events:
            oldest = next(iter(self._events.values()))
            if oldest and now - oldest[-1] < 60:
                break
            self._events.popitem(last=False)
        events = self._events.setdefault(key, deque())
        self._events.move_to_end(key)
        if not self.has_room(key):
            return False
        events.append(self._clock())
        while len(self._events) > self._keys:
            self._events.popitem(last=False)
        return True

    def give_back(self, key: str) -> None:
        """Take the newest event of a key out of the count."""
        if events := self._events.get(key):
            events.pop()


@dataclass(frozen=True)
class Client:
    """The address that a request came from, and what the address says about the visitor.

    * ``named``: a proxy in ``PROXY_TRUSTED_IPS`` named the address of the visitor.
    * ``direct``: the address is the peer, and nothing says that it is a proxy.
    * ``shared``: the address is a proxy. Many visitors come from it.
    """

    key: str
    source: Literal["named", "direct", "shared"] = "direct"


def address_key(address: str) -> str | None:
    """The key of an address in each limit. None for a text that is no address.

    One client can have many IPv6 addresses, so its network is the key. The reason for
    the size of the network is in ``limits.py``.
    """
    try:
        ip = ipaddress.ip_address(address.partition("%")[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, limits.IPV6_CLIENT_PREFIX), strict=False))
    return str(ip)


class Addresses:
    """The addresses in use, and the rule for the limits of one address.

    With no ``PROXY_TRUSTED_IPS`` on the host, all visitors can come from one address.
    A limit for each address would then close the demo for all of them.
    """

    def __init__(self, clock: Callable[[], float], keys: int = 4_096) -> None:
        self._clock = clock
        self._keys = keys
        self._seen: OrderedDict[str, float] = OrderedDict()

    def note(self, client: Client) -> None:
        self._seen[client.key] = self._clock()
        self._seen.move_to_end(client.key)
        while len(self._seen) > self._keys:
            self._seen.popitem(last=False)

    def several(self) -> bool:
        """Whether more than one address is in use now."""
        now = self._clock()
        while self._seen:
            key, seen = next(iter(self._seen.items()))
            if now - seen < limits.ADDRESS_IN_USE_SECONDS:
                break
            del self._seen[key]
        return len(self._seen) > 1

    def shares(self, client: Client | None) -> bool:
        """Whether the address must leave a part for another one."""
        return client is not None and client.source != "shared" and self.several()

    def limited(self, client: Client | None) -> bool:
        """Whether the limits of one address hold for this one.

        They always hold for an address that a proxy of the settings named. A client
        that is alone could else fill the demo before the next visitor comes.
        """
        return client is not None and (client.source == "named" or self.shares(client))


@dataclass
class Usage:
    """What one visitor did. A reset does not start these counts again."""

    since: float
    # The writes of the last minute and in total.
    write_times: deque[float] = field(default_factory=deque)
    writes: int = 0
    investigations: int = 0
    cases: int = 0


class Copy:
    """One private copy."""

    def __init__(
        self,
        visitor_id: str,
        slot: int,
        path: Path,
        token: str,
        born: float,
        *,
        usage: Usage | None = None,
        client: Client | None = None,
    ) -> None:
        self.visitor_id = visitor_id
        self.slot = slot
        self.path = path
        self.token = token
        self.born = born
        self.seen = born
        self.closed = False
        self.gone = asyncio.Event()
        self.app: Any = None
        self.state: Any = None
        self.engine: AsyncEngine | None = None
        self.usage = usage if usage is not None else Usage(born)
        self.client = client
        # The writes that work now. The copy is for them alone until the product
        # accepts one. Before that, the visitor reads the sample data.
        self.writing = 0
        self.kept = False
        # The start of this copy ended the copy of another visitor.
        self.evicted = False
        # Starts whose route has not answered yet.
        self.starting = 0
        # A write since the last build of the campaigns.
        self.dirty = False
        # That build, while it works. The event loop alone does not keep a task.
        self.build: asyncio.Task[None] | None = None
        # The builds in a row that failed.
        self.failed_builds = 0

    def __repr__(self) -> str:
        return f"<demo copy in slot {self.slot}>"  # never the id of the visitor

    @property
    def write_times(self) -> deque[float]:
        return self.usage.write_times

    @property
    def writes(self) -> int:
        return self.usage.writes

    @writes.setter
    def writes(self, count: int) -> None:
        self.usage.writes = count

    @property
    def investigations(self) -> int:
        return self.usage.investigations

    @investigations.setter
    def investigations(self, count: int) -> None:
        self.usage.investigations = count

    def check_open(self) -> None:
        if self.closed:
            raise CopyEnded("the demo ended this copy")

    def store_bytes(self) -> int:
        try:
            return self.path.stat().st_size
        except FileNotFoundError:
            return 0

    def running(self) -> int:
        """The investigations of the copy that run or start now."""
        from soc_ai.webui import hunt_manager  # noqa: PLC0415 - lazy, it imports the agent

        tasks: list[asyncio.Task[Any]] = list(hunt_manager.get_manager(self.state)._tasks.values())
        tasks += getattr(self.state, "demo_replay_tasks", ())
        return self.starting + sum(not task.done() for task in tasks)


class DemoRegistry:
    """The copies of the process, the reader, and the rules for a new copy."""

    def __init__(
        self, app: Any, settings: Any, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.app = app
        self.settings = settings
        self.clock = clock
        self.reader = Reader()
        self.ready = False
        self._limit = demo_copies(settings)
        self._copies: dict[str, Copy] = {}
        self._slots: set[int] = set()
        # The visitors whose copy ended. The value is True after the visitor knows it.
        self._ended: OrderedDict[str, bool] = OrderedDict()
        # The counts of the visitors who reset a copy.
        self._usage: OrderedDict[str, Usage] = OrderedDict()
        self.addresses = Addresses(clock)
        self._new_copies = Rate(limits.NEW_COPIES_PER_MINUTE, clock)
        self._cookie_copies = Rate(limits.NEW_COPIES_PER_MINUTE_PER_COOKIE, clock)
        self._address_copies = Rate(limits.NEW_COPIES_PER_MINUTE_PER_ADDRESS, clock)
        self._cookie_refused = Rate(limits.REFUSED_FIRST_WRITES_PER_MINUTE, clock)
        self._address_refused = Rate(limits.REFUSED_FIRST_WRITES_PER_MINUTE_PER_ADDRESS, clock)
        # The views that the grid may still hold, with the time of the last failure.
        self._lost_views: OrderedDict[str, float] = OrderedDict()
        self._making = asyncio.Lock()
        self._engines = _Engines()
        self._real: dict[str, Any] = {}
        self._dir = Path()
        self._lock: int | None = None
        self._reader_engine: AsyncEngine | None = None
        self._housekeeping: asyncio.Task[None] | None = None
        self._http: httpx.AsyncClient | None = None
        self._grid_pid: int | None = None
        # The last time that free memory went back, and the memory in use after it.
        self._gave_back: float | None = None
        self._memory_kept = 0
        self._copy_ended = False
        self._prepare: Callable[[Any], None] = lambda _state: None

    # -- the start -------------------------------------------------------------

    async def open(self, prepare: Callable[[Any], None] | None = None) -> None:
        """Warm the base, freeze the template, and put the tripwire on the base.

        ``prepare`` sets what the start of the app put on ``app.state`` beside
        the clients. It runs one time for each new state.
        """
        if prepare is not None:
            self._prepare = prepare
        host, port = await self._check_start()
        folder = Path(self.settings.soc_ai_data_dir) / COPIES_DIR
        self._lock = _lock_dir(folder)
        grid = f"http://{host}:{port}"
        self._http = httpx.AsyncClient(base_url=grid, timeout=10.0, trust_env=False)
        await self._wait_for_grid()
        self._grid_pid = listener_pid(port)
        # The product ends an investigation at this limit and says so on its page.
        self.settings.investigation_run_timeout_s = limits.INVESTIGATION_SECONDS
        await self._warm()
        self._dir = _empty_dir(folder)
        template = self._dir / _TEMPLATE
        base_file = sqlite_store_file(store_url(self.settings))
        assert base_file is not None
        await asyncio.to_thread(_vacuum_into, base_file, template)
        for name in GUARDED_NAMES:
            self._real[name] = getattr(self.app.state, name)
        reader = self.reader
        self._reader_engine = await self._engines.make(template, reader=True, check=lambda: None)
        reader.state = self._state(self._reader_engine)
        reader.app = CopyApp(self.app, reader.state, reader)
        # Complete the dialect of the copies on a scratch file, before the first visitor.
        scratch = self._dir / "first.db"
        await asyncio.to_thread(_new_store, template, scratch)
        engine = await self._engines.make(scratch, reader=False, check=lambda: None)
        await engine.dispose()
        _delete_store(scratch, self._dir)
        for name, real in self._real.items():
            setattr(self.app.state, name, Tripwire(real, name))
        egress.install(host, port)
        # The warm reads compiled each long statement of the pages on the base. No visitor
        # uses the base from here on, and the reader and the copies keep their own statements.
        self._real["db_engine"].clear_compiled_cache()
        # The start leaves millions of objects that stay. With them in each full
        # collection, Python starts one very late, and the memory of a burst of
        # requests stays in use. Frozen objects do not count.
        gc.collect()
        gc.freeze()
        _give_back_memory()
        self._memory_kept = self._memory()
        self._housekeeping = asyncio.create_task(self._keep_house())
        self.ready = True
        _LOGGER.info("demo: ready for visitors, with at most %d private copies", self._limit)

    async def _check_start(self) -> tuple[str, int]:
        """The address of the fake grid. Raises when the settings do not fit the demo."""
        settings = self.settings
        problems = []
        if settings.api_auth_required:
            problems.append("Set API_AUTH_REQUIRED=false. The demo has no accounts.")
        if sqlite_store_file(store_url(settings)) is None:
            problems.append("Remove SOC_AI_DATABASE_URL. The demo copies a SQLite file.")
        hosts = [str(host).rstrip("/") for host in settings.es_hosts]
        grid = urlsplit(hosts[0]) if len(hosts) == 1 else urlsplit("")
        # The demo grid listens on this address only. A name needs a lookup, and
        # the egress hook refuses each lookup.
        if grid.scheme != "http" or grid.hostname != "127.0.0.1" or not grid.port:
            problems.append("Set ES_HOSTS to the address of the demo grid on 127.0.0.1.")
        if hosts != [str(settings.so_host).rstrip("/")]:
            problems.append("Set SO_HOST to the address in ES_HOSTS.")
        if type(asyncio.get_running_loop()).__module__.startswith("uvloop"):
            problems.append("Start uvicorn with --loop asyncio. The egress check needs it.")
        if os.environ.get("WEB_CONCURRENCY", "1").strip() not in ("", "1"):
            problems.append("Set WEB_CONCURRENCY=1. One process holds the copies.")
        if not problems and await self._foreign_rows():
            problems.append(
                "Give the demo an empty data directory. The store holds records that "
                "are not in the sample data."
            )
        if problems:
            raise RuntimeError("The interactive demo does not start. " + " ".join(problems))
        return "127.0.0.1", int(grid.port or 0)

    async def _foreign_rows(self) -> bool:
        from soc_ai.demo.catalog_trail import CATALOG_HUNT_ID  # noqa: PLC0415 - lazy

        fixtures = getattr(self.app.state, "demo_fixtures", None) or {}
        async with self.app.state.db_sessionmaker() as db:
            for table in ("investigations", "hunts"):
                known = {CATALOG_HUNT_ID, *(str(row["id"]) for row in fixtures.get(table, []))}
                rows = await db.execute(text(f"SELECT id FROM {table}"))  # noqa: S608 - two names
                if any(str(row[0]) not in known for row in rows):
                    return True
            users = await db.scalar(text("SELECT count(*) FROM users"))
            tokens = await db.scalar(text("SELECT count(*) FROM api_tokens"))
        return bool(tokens) or int(users or 0) > 1

    async def _wait_for_grid(self) -> None:
        assert self._http is not None
        end = time.monotonic() + _GRID_WAIT_SECONDS
        while True:
            try:
                if (await self._http.get("/")).status_code == httpx.codes.OK:
                    return
            except httpx.HTTPError:
                pass
            if time.monotonic() > end:
                raise RuntimeError(
                    "The interactive demo does not start. The demo grid does not answer."
                )
            await asyncio.sleep(0.25)

    async def _warm(self) -> None:
        """Read the pages whose first read stores a result, so each copy starts with it."""

        async def app(scope: Any, receive: Any, send: Any) -> None:
            await self.app({**scope, INNER_KEY: WARM}, receive, send)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1", timeout=120
        ) as client:

            async def read(path: str) -> Any:
                answer = await client.get(f"/api/v1/{path}")
                if answer.status_code != httpx.codes.OK:
                    raise RuntimeError(
                        f"The interactive demo does not start. The page {path} gave "
                        f"{answer.status_code}."
                    )
                return answer.json()

            campaigns = [row["id"] for row in (await read("campaigns"))["rows"]]
            # The second read of a page sees what the first read stored.
            for _ in range(2):
                for campaign in campaigns:
                    await read(f"campaigns/{campaign}")
                items = (await read("needs-you/items"))["items"]
                for item in items:
                    if item["type"] == "rule":
                        await read(f"rule-decisions/{quote(str(item['id']), safe='')}")
            await read("campaigns")

    def _state(self, engine: AsyncEngine, held: Copy | None = None) -> CopyState:
        token = None if held is None else held.token
        elastic = _view_elastic(self._real["elastic"], token)
        auth = self._real["auth"]
        state = CopyState(
            self.app.state,
            db_engine=engine,
            db_sessionmaker=make_sessionmaker(engine),
            elastic=elastic,
            auth=auth if held is None else _ViewAuth(auth, held.token, held.usage),
            audit=AuditLogger(self.settings, elastic),
        )
        self._prepare(state)
        return state

    # -- one visitor -----------------------------------------------------------

    def find(self, visitor_id: str | None, *, acted: bool = True) -> Copy | None:
        """The open copy of the visitor. No copy: None.

        A request sets the idle time back, except a read with no action of the visitor.
        """
        found = self._open_copy(visitor_id)
        if found is not None and acted:
            found.seen = self.clock()
        return found

    def _open_copy(self, visitor_id: str | None) -> Copy | None:
        """The copy that the visitor reads now. This sets no time back."""
        found = self._copies.get(visitor_id) if visitor_id is not None else None
        if found is None or found.closed or not found.kept:
            return None
        # The housekeeping ends a copy that is over at the next wake.
        return None if self._is_over(found, self.clock()) else found

    def _is_over(self, held: Copy, now: float) -> bool:
        return (
            now - held.seen >= limits.COPY_IDLE_SECONDS
            or now - held.born >= limits.COPY_LIFE_SECONDS
        )

    def status(self, visitor_id: str | None) -> tuple[CopyStatus, datetime | None]:
        """The state of the copy of a visitor, and its end if no action comes.

        The question sets no idle time back. A client that only asks for the state
        would else keep a place of a full demo.
        """
        held = self._open_copy(visitor_id)
        if held is not None:
            left = (
                min(held.seen + limits.COPY_IDLE_SECONDS, held.born + limits.COPY_LIFE_SECONDS)
                - self.clock()
            )
            return "active", datetime.now(UTC) + timedelta(seconds=left)
        if visitor_id is not None and (visitor_id in self._ended or self._had_copy(visitor_id)):
            self._remember_end(visitor_id, told=True)
            return "ended", None
        return "none", None

    def _had_copy(self, visitor_id: str) -> bool:
        """Whether a copy of the visitor is present that the visitor knows about."""
        held = self._copies.get(visitor_id)
        return held is not None and held.kept

    def tell_end(self, visitor_id: str) -> bool:
        """Whether the visitor must still learn that the copy ended. True one time."""
        if self._had_copy(visitor_id):  # over, and the housekeeping did not end it yet
            first = not self._ended.get(visitor_id, False)
        else:
            first = self._ended.get(visitor_id) is False
        if first:
            self._remember_end(visitor_id, told=True)
        return first

    def _remember_end(self, visitor_id: str, *, told: bool) -> None:
        self._ended[visitor_id] = told or self._ended.get(visitor_id, False)
        self._ended.move_to_end(visitor_id)
        while len(self._ended) > _ENDED_KEPT:
            self._ended.popitem(last=False)

    def admit_write(self, held: Copy) -> DemoRefusal | None:
        """Count one write of a copy, or the refusal at a limit."""
        now = self.clock()
        refusal = self._usage_refusal(held.usage)
        if refusal is not None:
            return refusal
        if held.store_bytes() > limits.STORE_FILE_BYTES - _STORE_RESERVE_BYTES:
            return REFUSE_LIMIT
        held.write_times.append(now)
        held.writes += 1
        held.dirty = True
        return None

    def _usage_refusal(self, usage: Usage) -> DemoRefusal | None:
        if usage.writes >= limits.WRITES_PER_COPY:
            return REFUSE_VISITOR_LIMIT
        while usage.write_times and self.clock() - usage.write_times[0] >= 60:
            usage.write_times.popleft()
        return REFUSE_RATE if len(usage.write_times) >= limits.WRITES_PER_MINUTE else None

    def _usage_of(self, visitor_id: str) -> Usage:
        """The counts of a visitor with no copy: those before a reset, or new ones."""
        kept = self._usage.get(visitor_id)
        now = self.clock()
        if kept is not None and now - kept.since < limits.COPY_LIFE_SECONDS:
            return kept
        return Usage(now)

    def admit_start(
        self, visitor_id: str, held: Copy | None, wanted: int, client: Client | None
    ) -> DemoRefusal | None:
        """The refusal of a start of ``wanted`` investigations, or None."""
        if wanted > limits.INVESTIGATIONS_AT_ONCE_PER_COPY:
            return REFUSE_OWN_BUSY
        usage = held.usage if held is not None else self._usage_of(visitor_id)
        if usage.investigations >= limits.INVESTIGATIONS_PER_COPY:
            return REFUSE_VISITOR_LIMIT
        if held is not None and held.running() >= limits.INVESTIGATIONS_AT_ONCE_PER_COPY:
            return REFUSE_OWN_BUSY
        # A copy that ends counts too, because its investigation can still work.
        running = [(each.client, each.running()) for each in self._copies.values()]
        if sum(count for _, count in running) >= limits.INVESTIGATIONS_AT_ONCE:
            return REFUSE_BUSY
        client = held.client if held is not None and held.client is not None else client
        if client is not None and self.addresses.shares(client):
            own = sum(count for each, count in running if each and each.key == client.key)
            if own >= limits.INVESTIGATIONS_AT_ONCE_PER_ADDRESS:
                return REFUSE_ADDRESS_BUSY
        return None

    async def create(self, visitor_id: str, client: Client | None = None) -> Copy | DemoRefusal:
        """The copy of the visitor, new or present. A refusal when no place is free.

        The limits of the cookie and of the address come before the limits that all
        visitors share, so one client cannot use a shared limit alone.
        """
        async with self._making:
            now = self.clock()
            held = self._copies.get(visitor_id)
            if held is not None:
                if not held.closed and not self._is_over(held, now):
                    held.seen = now
                    return held
                await self.end(held, "over")
            usage = self._usage_of(visitor_id)
            refusal = self._usage_refusal(usage)
            if refusal is not None:
                return refusal
            if not self._cookie_copies.has_room(visitor_id):
                return REFUSE_NEW_COPY_RATE
            address = client.key if client is not None and self.addresses.limited(client) else None
            if address is not None and not self._address_copies.has_room(address):
                return REFUSE_ADDRESS_RATE
            if not self._has_memory():
                return REFUSE_FULL
            # The eviction is last. It ends the copy of another visitor, so
            # nothing after it may refuse the new one.
            if not self._new_copies.has_room(""):
                return REFUSE_FULL
            evicted = False
            if address is not None:
                own = [each for each in self._copies.values() if _is_from(each, address)]
                if len(own) >= limits.COPIES_PER_ADDRESS:
                    evicted = await self._evict(own)
                    if not evicted:
                        return REFUSE_ADDRESS_FULL
            if len(self._copies) >= self._limit:
                evicted = await self._evict(self._copies.values())
                if not evicted:
                    return REFUSE_FULL
            self._new_copies.allow("")
            self._cookie_copies.allow(visitor_id)
            if client is not None:
                self._address_copies.allow(client.key)
            slot = next(n for n in range(self._limit + 1) if n not in self._slots)
            path = self._dir / f"copy-{slot}-{secrets.token_hex(8)}.db"
            token = secrets.token_urlsafe(limits.GRID_VIEW_TOKEN_BYTES)
            held = Copy(visitor_id, slot, path, token, self.clock(), usage=usage, client=client)
            held.evicted = evicted
            try:
                await asyncio.to_thread(_new_store, self._dir / _TEMPLATE, path)
                await self._view("PUT", token, httpx.codes.CREATED)
                held.engine = await self._engines.make(path, reader=False, check=held.check_open)
                held.state = self._state(held.engine, held)
                held.app = CopyApp(self.app, held.state, held)
            except (OSError, httpx.HTTPError, sqlite3.Error):
                _LOGGER.warning("demo: cannot make a copy", exc_info=True)
                held.closed = True
                await self._drop(held)
                self._lose_view(token)
                return REFUSE_FULL
            self._slots.add(slot)
            self._copies[visitor_id] = held
            _LOGGER.info("demo: new copy in slot %d, %d in use", slot, len(self._copies))
            return held

    async def settle_write(self, held: Copy, *, accepted: bool) -> None:
        """One write of a copy is over. The copy stays from its first accepted write on.

        When the product refuses the first write, the visitor changed nothing. The copy
        then ends, and the limits on new copies get it back.
        """
        held.writing -= 1
        if held.kept or held.closed:
            return
        if accepted:
            held.kept = True
            self._ended.pop(held.visitor_id, None)
            return
        async with self._making:
            if held.kept or held.closed or held.writing:
                return  # an equal write at the same time decides
            await self.end(held, _REFUSED)
            client = held.client
            if held.evicted or not self._cookie_refused.allow(held.visitor_id):
                return
            if (
                client is not None
                and self.addresses.limited(client)
                and not self._address_refused.allow(client.key)
            ):
                return
            self._new_copies.give_back("")
            self._cookie_copies.give_back(held.visitor_id)
            if client is not None:
                self._address_copies.give_back(client.key)

    async def _evict(self, among: Iterable[Copy]) -> bool:
        """End the copy with the longest idle time, if that time is long enough."""
        open_copies = [each for each in among if not each.closed]
        if not open_copies:
            return False
        oldest = min(open_copies, key=lambda each: each.seen)
        if self.clock() - oldest.seen < limits.COPY_EVICT_IDLE_SECONDS:
            return False
        await self.end(oldest, "evicted")
        return True

    async def reset(self, visitor_id: str | None) -> None:
        """End the copy at the wish of the visitor. The next write makes a new one.

        The new copy goes on with the counts of this one.
        """
        if visitor_id is None:
            return
        async with self._making:
            held = self._copies.get(visitor_id)
            if held is not None:
                await self.end(held, "reset")
                self._usage[visitor_id] = held.usage
                self._usage.move_to_end(visitor_id)
                while len(self._usage) > _USAGE_KEPT:
                    self._usage.popitem(last=False)
            self._ended.pop(visitor_id, None)

    # -- the end of a copy -----------------------------------------------------

    async def end(self, held: Copy, reason: str) -> None:
        """End one copy: its store, its tasks, its view, its file, and its slot."""
        if held.closed:
            await held.gone.wait()
            return
        held.closed = True  # from here, each new connection to the store raises CopyEnded
        try:
            await _stop_tasks(held)
            await self._drop(held)
        finally:
            self._copies.pop(held.visitor_id, None)
            self._slots.discard(held.slot)
            self._copy_ended = True
            if reason != _REFUSED:
                self._usage.pop(held.visitor_id, None)
                self._remember_end(held.visitor_id, told=False)
            held.gone.set()
        _LOGGER.info(
            "demo: ended the copy in slot %d (%s), %d in use", held.slot, reason, len(self._copies)
        )

    async def _drop(self, held: Copy) -> None:
        if held.engine is not None:
            await held.engine.dispose()
            _forget_store(str(held.engine.url))
        try:
            await self._view("DELETE", held.token, httpx.codes.NO_CONTENT, httpx.codes.GONE)
        except httpx.HTTPError:
            _LOGGER.warning("demo: cannot drop a view of the grid", exc_info=True)
            self._lose_view(held.token)
        _delete_store(held.path, self._dir)

    def _lose_view(self, token: str) -> None:
        self._lost_views[token] = self.clock()
        while len(self._lost_views) > limits.MAX_COPIES:  # the grid holds no more views
            self._lost_views.popitem(last=False)

    async def _drop_lost_views(self) -> None:
        """Try again to drop each view that the grid may still hold."""
        for token, lost in list(self._lost_views.items()):
            try:
                gone = await self._view("DELETE", token, httpx.codes.NO_CONTENT, httpx.codes.GONE)
            except httpx.HTTPError:
                # The grid still does not answer. The next wake tries again.
                self._lost_views[token] = self.clock()
                return
            if gone == httpx.codes.NO_CONTENT or self.clock() - lost >= _VIEW_SETTLED_SECONDS:
                self._lost_views.pop(token, None)

    async def _view(self, method: str, token: str, *expected: int) -> int:
        assert self._http is not None
        answer = await self._http.request(method, limits.GRID_VIEW_PATH.format(token=token))
        if answer.status_code not in expected:
            raise httpx.HTTPStatusError(
                f"the grid answered {answer.status_code} to {method} of a view",
                request=answer.request,
                response=answer,
            )
        return answer.status_code

    async def _keep_house(self) -> None:
        while True:
            await asyncio.sleep(_WAKE_SECONDS)
            try:
                await self.sweep()
            except Exception:
                _LOGGER.warning("demo: the housekeeping of the copies failed", exc_info=True)

    async def sweep(self) -> None:
        """End each copy that is over, and build the campaigns of a changed copy.

        Give free memory back after the end of a copy and after a load. The memory then
        does not stay near the limit for new copies.
        """
        grown = self._memory() - self._memory_kept
        if self._copy_ended or grown > limits.GIVE_BACK_GROWTH_BYTES:
            self._give_back_memory()
        await self._drop_lost_views()
        now = self.clock()
        for held in list(self._copies.values()):
            if self._is_over(held, now):
                await self.end(held, "over")
            elif (
                held.dirty
                and not held.closed
                # A build in the middle of a write can miss the change of that write.
                and not held.writing
                and held.running() == 0
                and (held.build is None or held.build.done())
            ):
                # The refresh loop of the product serves the base only.
                held.dirty = False
                held.build = run_as(held, _build_campaigns(held))

    def _memory(self) -> int:
        return resident_bytes([os.getpid(), self._grid_pid])

    def _has_memory(self) -> bool:
        """Whether the memory in use lets a new copy start."""
        memory = self._memory()
        if memory > limits.NEW_COPY_RSS_STOP_BYTES and self._give_back_memory():
            memory = self._memory()
        if memory <= limits.NEW_COPY_RSS_STOP_BYTES:
            return True
        _LOGGER.warning("demo: no new copy, because the memory is %d bytes", memory)
        return False

    def _give_back_memory(self) -> bool:
        """Give free memory back, but not again within a short time.

        The collection holds the event loop, and a visitor can cause many calls.
        """
        now = self.clock()
        if self._gave_back is not None and now - self._gave_back < limits.GIVE_BACK_SECONDS:
            return False
        _give_back_memory()
        self._gave_back = self.clock()
        self._memory_kept = self._memory()
        self._copy_ended = False
        return True

    async def close(self) -> None:
        """End all copies and give the app its own clients back, at the shutdown."""
        self.ready = False
        if self._housekeeping is not None:
            self._housekeeping.cancel()
            await asyncio.wait({self._housekeeping})
        for held in list(self._copies.values()):
            await self.end(held, "shutdown")
        await _stop_tasks(self.reader)
        if self._reader_engine is not None:
            await self._reader_engine.dispose()
        for name, real in self._real.items():
            setattr(self.app.state, name, real)
        self._real.clear()
        if self._http is not None:
            await self._http.aclose()
        egress.release()
        if self._dir.name == COPIES_DIR:
            _empty_dir(self._dir)
        gc.unfreeze()
        if self._lock is not None:
            os.close(self._lock)
            self._lock = None

    @property
    def copies(self) -> int:
        return len(self._copies)


def _is_from(held: Copy, address: str) -> bool:
    return held.client is not None and held.client.key == address


def run_as(visitor: Reader | Copy, work: Awaitable[None]) -> asyncio.Task[None]:
    """Run ``work`` in a task whose context names the visitor."""

    async def body() -> None:
        await work

    context = copy_context()
    context.run(CURRENT.set, visitor)
    return asyncio.get_running_loop().create_task(body(), context=context)


async def _stop_tasks(visitor: Reader | Copy) -> None:
    """Cancel each task that the visitor started, also one that no register holds."""
    end = time.monotonic() + limits.COPY_END_WAIT_SECONDS
    own = asyncio.current_task()
    while True:
        # A cancelled task can start another one while it cleans up.
        tasks = {
            task
            for task in asyncio.all_tasks()
            if task is not own and task.get_context().get(CURRENT) is visitor
        }
        left = end - time.monotonic()
        if not tasks:
            return
        if left <= 0:
            _LOGGER.warning("demo: %d task(s) of %r did not end", len(tasks), visitor)
            return
        for task in tasks:
            task.cancel()
        await asyncio.wait(tasks, timeout=min(left, 1.0))


async def _build_campaigns(held: Copy) -> None:
    """Build the campaigns of a copy. The next wake starts a build that failed again.

    A build that fails each time stops after some tries. Each later write gives it one more.
    """
    if await _refresh_campaigns(held.state) is not False:
        held.failed_builds = 0
        return
    held.failed_builds += 1
    if held.failed_builds < _BUILD_TRIES:
        held.dirty = True


async def _refresh_campaigns(state: Any) -> bool:
    """Build the campaigns of a copy again after a change, as the loop does for the base.

    False when a step failed. Each step logs its own warning.
    """
    from soc_ai.campaigns import lead_tags, service  # noqa: PLC0415 - they import the store

    try:
        async with state.db_sessionmaker() as db:
            fresh = await service.ensure_fresh(db, audit=state.audit)
            now = datetime.now(UTC).replace(tzinfo=None)
            tagged = await lead_tags.after_rebuild(db, now=now)
            await service.refresh_behind(
                db, state.elastic, state.settings, now=now, end_checks=False
            )
    except CopyEnded:
        return False
    except Exception:
        _LOGGER.warning("demo: cannot build the campaigns of a copy", exc_info=True)
        return False
    return fresh and tagged is not None


def _forget_store(url: str) -> None:
    """Drop the process-wide campaign keys of a store that is gone."""
    from soc_ai.campaigns import service  # noqa: PLC0415 - it imports the store

    forget = getattr(service, "forget_store", None)
    if forget is not None:
        forget(url)


# -- files -------------------------------------------------------------------


def _vacuum_into(source: Path, target: Path) -> None:
    connection = sqlite3.connect(source)
    try:
        connection.execute("VACUUM INTO ?", (str(target),))
    finally:
        connection.close()
    target.chmod(0o400)  # nothing writes the template after this


def _new_store(template: Path, path: Path) -> None:
    """Copy the template, and switch the copy to WAL before a second connection exists.

    A switch needs the file for itself. Two first connections that both switch
    give "database is locked", and SQLite does not wait there.
    """
    shutil.copyfile(template, path)
    path.chmod(0o600)
    with contextlib.closing(sqlite3.connect(path)) as connection:
        connection.execute("PRAGMA synchronous=OFF")
        connection.execute("PRAGMA journal_mode=WAL")


def _lock_dir(path: Path) -> int:
    """The directory of the copies, with mode 0700, locked for this process.

    Each process has its own copies and its own cookie key, and its start empties
    the directory. ``uvicorn --workers`` starts more than one process. The lock
    ends with the process.
    """
    if path.is_symlink():
        raise RuntimeError(f"The interactive demo does not start. {path} is a link.")
    make_private_dir(path)
    lock = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock)
        raise RuntimeError(
            f"The interactive demo does not start. Another process uses {path}. "
            "Start uvicorn without --workers."
        ) from None
    return lock


def _empty_dir(path: Path) -> Path:
    """The directory of the copies, with no file in it."""
    for entry in path.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            raise RuntimeError(f"The interactive demo does not start. {path} holds a directory.")
        entry.unlink()
    return path


def _delete_store(path: Path, directory: Path) -> None:
    """Delete one store file and its journals, inside the directory of the copies only."""
    if path.parent != directory or path.name == _TEMPLATE:
        raise ValueError(f"{path} is no file of a copy")
    for suffix in ("", *SQLITE_SIBLING_SUFFIXES):
        path.with_name(path.name + suffix).unlink(missing_ok=True)


# -- memory of the two processes ---------------------------------------------


def resident_bytes(pids: Iterable[int | None]) -> int:
    """The resident memory of the processes that no file backs. 0 for an unreadable one.

    The pages of a file, such as a library, do not count. The system drops them when
    another part needs the memory, so they do not end a process.
    """
    total = 0
    for pid in pids:
        if pid is None:
            continue
        try:
            fields = Path(f"/proc/{pid}/statm").read_text().split()
            pages = int(fields[1]) - int(fields[2])
        except (OSError, IndexError, ValueError):
            continue
        total += pages * os.sysconf("SC_PAGE_SIZE")
    return total


def _give_back_memory() -> None:
    """Free the garbage of past requests, and return its pages to the system."""
    gc.collect()
    with contextlib.suppress(OSError, AttributeError):  # a C library with no malloc_trim
        ctypes.CDLL(None).malloc_trim(0)


def listener_pid(port: int) -> int | None:
    """The process that listens on 127.0.0.1:``port``. None when Linux does not say."""
    try:
        rows = [line.split() for line in Path("/proc/net/tcp").read_text().splitlines()[1:]]
    except OSError:
        return None
    wanted = f"0100007F:{port:04X}"
    sockets = {f"socket:[{row[9]}]" for row in rows if row[1] == wanted and row[3] == "0A"}
    if not sockets:
        return None
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            handles = os.listdir(entry / "fd")
        except OSError:  # the process ended, or another user has it
            continue
        for handle in handles:
            # A process closes handles during this loop. The list also holds its own handle.
            with contextlib.suppress(OSError):
                if os.readlink(entry / "fd" / handle) in sockets:
                    return int(entry.name)
    return None


__all__ = [
    "CURRENT",
    "GRID_ANSWERS",
    "INNER_KEY",
    "SHARED_NAMES",
    "WARM",
    "Addresses",
    "Client",
    "Copy",
    "CopyApp",
    "CopyEnded",
    "CopyState",
    "DemoRegistry",
    "GridAnswers",
    "Rate",
    "Reader",
    "SelectorEscape",
    "Tripwire",
    "Usage",
    "address_key",
    "listener_pid",
    "resident_bytes",
    "run_as",
]
