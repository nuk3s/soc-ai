"""A task that is cancelled two times during a store read ends, and its connection closes.

SQLAlchemy closes the connection of a cancelled read in a task of its own. A second
cancel then asks the worker thread of the driver to stop, and the close asks it one more
time. The thread ends at the first request, so the driver waited with no end for the
answer to the second one. A shutdown during the investigations of a hunt cancels each of
them two times, and it stood there.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import sqlite3
import threading
from pathlib import Path

import pytest
import soc_ai
from soc_ai.config import Settings
from soc_ai.demo import sandbox
from soc_ai.hunting import spec_replay
from soc_ai.store import db as store_db
from sqlalchemy import event, make_url, text
from sqlalchemy.ext.asyncio import AsyncEngine

LIMIT_S = 10.0


@pytest.fixture(params=["store", "demo copy", "demo reader", "spec replay"])
async def engine(
    request: pytest.FixtureRequest, settings_kratos: Settings, tmp_path: Path
) -> AsyncEngine:
    """Each SQLite engine of the product, made by the code that the product uses."""
    settings = settings_kratos.model_copy(update={"soc_ai_data_dir": tmp_path})
    if request.param == "store":
        return store_db.make_engine(settings)
    path = tmp_path / "other.db"
    with contextlib.closing(sqlite3.connect(path)) as made:
        made.execute("PRAGMA journal_mode=WAL")
        made.execute("CREATE TABLE t (n INTEGER)")
    if request.param == "spec replay":
        return spec_replay._read_only_engine(make_url(f"{store_db.SQLITE_DRIVER}:///{path}"))
    reader = request.param == "demo reader"
    return await sandbox._Engines().make(path, reader=reader, check=lambda: None)


async def test_a_read_that_is_cancelled_two_times_ends(engine: AsyncEngine) -> None:
    started, go_on = threading.Event(), threading.Event()

    def hold() -> int:
        started.set()
        go_on.wait(LIMIT_S)
        return 1

    @event.listens_for(engine.sync_engine, "connect")
    def _add_hold(dbapi_connection: object, _record: object) -> None:
        raw = dbapi_connection.driver_connection  # type: ignore[attr-defined]
        raw._conn.create_function("hold", 0, hold)

    before = asyncio.all_tasks()

    async def read() -> None:
        async with store_db.make_sessionmaker(engine)() as db:
            await db.execute(text("SELECT hold()"))

    task = asyncio.create_task(read())
    try:
        assert await asyncio.to_thread(started.wait, LIMIT_S)
        task.cancel()
        # The first cancel reaches the read, and the close of the connection starts.
        await asyncio.sleep(0.05)
        assert not task.done()
        task.cancel()
        await asyncio.sleep(0.05)
    finally:
        go_on.set()
    rest = asyncio.all_tasks() - before
    _done, stuck = await asyncio.wait(rest, timeout=LIMIT_S)
    names = [str(t.get_coro()) for t in stuck]
    for left in stuck:
        left.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await left
    await engine.dispose()
    assert names == []
    # The driver can name the closed connection in place of the cancel. The task ends.
    assert task.done()


async def test_a_second_close_during_a_stop_returns(engine: AsyncEngine) -> None:
    async with engine.connect() as conn:
        driver = (await conn.get_raw_connection()).driver_connection
        assert driver is not None
        driver.stop()
        await asyncio.wait_for(asyncio.gather(driver.close(), return_exceptions=True), LIMIT_S)
        driver.stop()
        await asyncio.wait_for(driver.close(), LIMIT_S)
        await conn.invalidate()
    await engine.dispose()


def test_each_sqlite_engine_of_the_product_uses_the_connection_that_stops_once() -> None:
    engines = 0
    by_hand = []
    for path in sorted(Path(soc_ai.__file__).parent.rglob("*.py")):
        source = path.read_text("utf-8")
        assert not re.search(r"aiosqlite\.connect\(|aiosqlite\.Connection\(\w", source), path.name
        # An engine of SQLite, or the one engine of PostgreSQL.
        for call in re.findall(r"\bcreate_async_engine\((.*?)\n\n", source, re.DOTALL):
            engines += 1
            assert "SQLITE_CONNECT_ARGS" in call or "server_settings" in call, path.name
        # An engine on a pool of its own names no connect_args here. The tests above open it.
        by_hand += [path.name] * len(re.findall(r"(?<!\w)Engine\(", source))
    assert engines >= 4
    assert by_hand == ["sandbox.py"]
