"""The store of the reader, and the memory that the interactive demo counts and gives back.

Each visitor with no copy reads the template. No statement of a reader may change it, and
a connection of a reader may not cost a copy of it in memory (review finding A-2, and the
regression R-1 of its first repair).
"""

from __future__ import annotations

import contextlib
import hashlib
import mmap
import os
import sqlite3
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from soc_ai.demo import limits, sandbox
from soc_ai.demo.guard import REFUSE_FULL, DemoRefusal
from soc_ai.demo.sandbox import CURRENT, _ReaderConnection, resident_bytes
from soc_ai.store import investigations as inv_svc
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.demo_app import Demo, running_demo

pytestmark = pytest.mark.asyncio(loop_scope="module")

MARK = "MARKER-7F3A"
WRITE = f"UPDATE investigations SET rationale = '{MARK}'"
FOUND = f"SELECT count(*) FROM investigations WHERE rationale = '{MARK}'"


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def demo(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("demo")) as running:
        yield running


@contextlib.contextmanager
def unchanged(demo: Demo) -> Iterator[Any]:
    """The sessions of the reader. The template and its directory must stay the same."""
    template = demo.folder / "template.db"

    def state() -> tuple[str, list[str]]:
        names = sorted(path.name for path in demo.folder.iterdir())
        return hashlib.sha256(template.read_bytes()).hexdigest(), names

    before = state()
    token = CURRENT.set(demo.registry.reader)
    try:
        yield demo.registry.reader.state.db_sessionmaker
    finally:
        CURRENT.reset(token)
    assert state() == before


# -- the template stays as it is ---------------------------------------------------------


@pytest.mark.parametrize(
    "statements",
    [
        ["SAVEPOINT a", WRITE, "RELEASE a"],
        ["SAVEPOINT a", "SAVEPOINT b", WRITE, "RELEASE b", "RELEASE a"],
        ["SAVEPOINT a", WRITE, "ROLLBACK TO a", WRITE, "RELEASE a"],
        ["BEGIN IMMEDIATE", WRITE, "COMMIT"],
        ["BEGIN EXCLUSIVE", WRITE, "END"],
        ["PRAGMA query_only=OFF", WRITE, "COMMIT"],
        ["PRAGMA journal_mode=WAL", WRITE, "COMMIT"],
        ["PRAGMA locking_mode=EXCLUSIVE", WRITE, "COMMIT"],
        ["PRAGMA writable_schema=ON", WRITE, "COMMIT"],
        [WRITE, "ROLLBACK", "SAVEPOINT a", WRITE, "RELEASE a"],
        [f"WITH one AS (SELECT 1) {WRITE}"],
        [f"/* SELECT */ {WRITE}", "COMMIT"],
    ],
    ids=lambda statements: "; ".join(statements).replace(WRITE, "write"),
)
async def test_no_form_of_a_write_reaches_the_template(demo: Demo, statements: list[str]) -> None:
    with unchanged(demo) as sessions:
        async with sessions() as db:
            for statement in statements:
                await db.execute(text(statement))
            # The control: the write is real, and its own session reads it.
            assert await db.scalar(text(FOUND)) > 0
            await db.commit()
        async with sessions() as db:
            assert await db.scalar(text(FOUND)) == 0


@pytest.mark.parametrize(
    "statement",
    [
        "PRAGMA user_version=77",
        "PRAGMA application_id=77",
        "VACUUM",
        "VACUUM INTO '{folder}/other.db'",
        "ATTACH DATABASE '{folder}/template.db' AS t",
        "ATTACH DATABASE 'file:{folder}/template.db?mode=rw' AS t",
    ],
)
async def test_sqlite_refuses_a_statement_that_could_reach_a_file(
    demo: Demo, statement: str
) -> None:
    with unchanged(demo) as sessions:
        async with sessions() as db:
            with pytest.raises(DBAPIError, match=r"readonly database|too many attached"):
                await db.execute(text(statement.format(folder=demo.folder)))
        async with sessions() as db:  # the same after the session has a file of its own
            await db.execute(text(WRITE))
            await db.execute(text("ROLLBACK"))
            with contextlib.suppress(DBAPIError):
                await db.execute(text(statement.format(folder=demo.folder)))


async def test_a_schema_change_and_a_script_stay_with_their_connection(demo: Demo) -> None:
    with unchanged(demo) as sessions:
        async with sessions() as db:
            await db.execute(text("CREATE TABLE extra (a)"))
            await db.commit()
        engine = demo.registry.reader.state.db_engine
        async with engine.connect() as connection:
            raw = (await connection.get_raw_connection()).driver_connection
            await raw.executescript(f"BEGIN; {WRITE}; COMMIT; DROP TABLE leads;")
            [found] = await (await raw.execute(FOUND)).fetchone()
            assert found > 0
        async with sessions() as db:
            assert await db.scalar(text(FOUND)) == 0
            assert await db.scalar(text("SELECT count(*) FROM leads")) > 0
            names = text("SELECT count(*) FROM sqlite_master WHERE name = 'extra'")
            assert await db.scalar(names) == 0


async def test_the_savepoints_of_the_product_stay_with_their_session(demo: Demo) -> None:
    with unchanged(demo) as sessions:
        async with sessions() as db:
            found = await db.scalar(text("SELECT id FROM investigations LIMIT 1"))
        async with sessions() as db:
            event = {"kind": "note", "payload": {"text": MARK}}
            assert await inv_svc.append_next_events(db, found, [event])
            await db.commit()
        async with sessions.begin() as db:
            async with db.begin_nested():
                await db.execute(text(WRITE))
            async with db.begin_nested() as inner:
                await db.execute(text("DELETE FROM investigation_events"))
                await inner.rollback()
            assert await db.scalar(text(FOUND)) > 0
    async with demo.with_copy() as (_, copy):
        assert MARK.encode() not in copy.path.read_bytes()


# -- what a connection costs -------------------------------------------------------------


async def test_a_connection_that_reads_makes_no_copy(demo: Demo) -> None:
    """30 open connections with a copy in memory each took 68 MiB."""
    engine = demo.registry.reader.state.db_engine
    template = demo.folder / "template.db"
    files = sorted(demo.folder.iterdir())
    query = text("SELECT count(*), sum(length(quote(rationale))) FROM investigations")
    with_one = text("WITH one AS (SELECT 1 AS a) SELECT a FROM one")
    async with contextlib.AsyncExitStack() as stack:
        before = resident_bytes([os.getpid()])
        for _ in range(30):
            connection = await stack.enter_async_context(engine.connect())
            await connection.execute(query)
            await connection.execute(with_one)
            [row] = await connection.execute(text("PRAGMA database_list"))
            assert Path(row[2]) == template
        assert sorted(demo.folder.iterdir()) == files
        grown = resident_bytes([os.getpid()]) - before
    assert grown < 30 * 1024 * 1024


async def test_the_move_to_a_file_of_its_own_changes_nothing_else(tmp_path: Path) -> None:
    template = tmp_path / "template.db"
    with contextlib.closing(sqlite3.connect(template)) as made:
        made.executescript(
            "CREATE TABLE a (id INTEGER PRIMARY KEY);"
            "CREATE TABLE b (a INTEGER REFERENCES a (id));"
            "INSERT INTO a VALUES (1), (2), (3);"
        )
    with contextlib.closing(_ReaderConnection(template)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.create_function("twice", 1, lambda value: 2 * value)
        rows = connection.execute("SELECT id FROM a ORDER BY id")
        assert rows.fetchone() == (1,)
        connection.execute("INSERT INTO b VALUES (1)")
        # An open read goes on, a function stays, and the foreign keys hold.
        assert rows.fetchall() == [(2,), (3,)]
        assert connection.execute("SELECT twice(a) FROM b").fetchall() == [(2,)]
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO b VALUES (9)")
        connection.rollback()
        assert connection.execute("SELECT count(*) FROM b").fetchone() == (0,)
    assert os.listdir(tmp_path) == ["template.db"]


# -- memory that goes back to the system -------------------------------------------------


class _Memory:
    """A stand-in for the memory of both processes, and the count of the give-back steps."""

    def __init__(self, demo: Demo, monkeypatch: pytest.MonkeyPatch) -> None:
        self.used = 0
        self.garbage = 0
        self.steps = 0
        monkeypatch.setattr(sandbox, "resident_bytes", lambda _pids: self.used + self.garbage)
        monkeypatch.setattr(sandbox, "_give_back_memory", self._step)
        monkeypatch.setattr(demo.registry, "_gave_back", None)
        monkeypatch.setattr(demo.registry, "_memory_kept", 0)
        monkeypatch.setattr(demo.registry, "_copy_ended", False)

    def _step(self) -> None:
        self.steps += 1
        self.garbage = 0


async def test_the_base_keeps_no_statement_of_the_warm_reads(demo: Demo) -> None:
    """The warm reads compiled about 360 statements on the base, about 30 MB of the process.

    No visitor uses the base after the start. The loops of the process can compile some.
    """
    engine = demo.registry._real["db_engine"].sync_engine
    kept = [str(compiled) for compiled in engine._compiled_cache.values()]
    assert len(kept) < 100, len(kept)
    # The control: the cache of the reader holds the statements of the pages.
    async with demo.arrived() as client:
        assert (await client.get("/api/v1/needs-you/items")).status_code == 200
    _dialect, statements = demo.registry._engines._shared[True]
    assert len(statements) >= 20


async def test_the_housekeeping_gives_memory_back_after_a_load(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The process kept the memory of a load, so it stayed near the limit for new copies."""
    memory = _Memory(demo, monkeypatch)
    memory.garbage = limits.GIVE_BACK_GROWTH_BYTES
    await demo.registry.sweep()
    assert memory.steps == 0  # a small growth costs no work
    memory.used = 1
    await demo.registry.sweep()
    assert (memory.steps, memory.garbage) == (1, 0)
    # Memory that is in use gives nothing back, and the next wake does not try again.
    memory.used = 2 * limits.GIVE_BACK_GROWTH_BYTES
    demo.clock.now += limits.GIVE_BACK_SECONDS - 1
    await demo.registry.sweep()
    assert memory.steps == 1
    demo.clock.now += 1
    await demo.registry.sweep()
    demo.clock.now += limits.GIVE_BACK_SECONDS
    await demo.registry.sweep()
    assert memory.steps == 2


async def test_the_housekeeping_gives_memory_back_after_the_end_of_a_copy(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with demo.with_copy() as (_, copy):
        memory = _Memory(demo, monkeypatch)
        await demo.registry.sweep()
        assert memory.steps == 0
        await demo.registry.end(copy, "over")
        for _ in range(2):
            await demo.registry.sweep()
            demo.clock.now += limits.GIVE_BACK_SECONDS
        assert memory.steps == 1


async def test_refused_starts_do_not_hold_the_app_with_give_back_steps(
    demo: Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each step holds the event loop, and a client can ask for many copies."""
    memory = _Memory(demo, monkeypatch)
    memory.used = limits.NEW_COPY_RSS_STOP_BYTES + 1
    for number in range(20):
        assert await demo.registry.create(f"visitor {number}") is REFUSE_FULL
    assert memory.steps == 1
    memory.used -= 1
    assert not isinstance(await demo.registry.create("visitor"), DemoRefusal)


async def test_the_memory_check_leaves_out_the_pages_of_a_file(tmp_path: Path) -> None:
    """The system drops such pages when it needs the memory, so they end no process."""
    size = 64 * 1024 * 1024
    path = tmp_path / "pages"
    with path.open("wb") as file:
        file.write(b"x" * size)
    before = resident_bytes([os.getpid()])
    with path.open("rb") as file, mmap.mmap(file.fileno(), size, access=mmap.ACCESS_READ) as pages:
        assert pages[:: mmap.PAGESIZE].count(b"x") == size // mmap.PAGESIZE
        assert resident_bytes([os.getpid()]) - before < size // 2
    own = bytearray(b"x") * size  # the control: memory of the process counts
    assert resident_bytes([os.getpid()]) - before > size // 2
    del own
