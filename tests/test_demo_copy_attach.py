"""A session of a private copy reaches its own store file and no other one.

No code of the product sends ATTACH. These tests hold the second barrier: SQLite
refuses the statement, also when a defect lets a visitor write SQL.
"""

from __future__ import annotations

import contextlib
import hashlib
import sqlite3
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from soc_ai.demo import limits
from soc_ai.demo.sandbox import _refresh_campaigns, run_as
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from tests.demo_app import RESET, STATUS, Demo, running_demo, touch

pytestmark = pytest.mark.asyncio(loop_scope="module")

MARK = "MARKER-7F3A"
RUNS = "SELECT run_id FROM campaign_members WHERE campaign_id = 1"
STATUS_OF_1 = "SELECT status FROM campaigns WHERE id = 1"


@pytest_asyncio.fixture(scope="module", loop_scope="module")
async def running(tmp_path_factory: pytest.TempPathFactory) -> AsyncIterator[Demo]:
    async with running_demo(tmp_path_factory.mktemp("demo")) as demo:
        yield demo


@pytest_asyncio.fixture(loop_scope="module")
async def demo(running: Demo) -> Demo:
    await running.fresh()
    return running


def template_hash(demo: Demo) -> str:
    return hashlib.sha256((demo.folder / "template.db").read_bytes()).hexdigest()


@pytest.mark.parametrize("form", ["{path}", "file:{path}?mode=rw", "file:{path}?mode=ro"])
@pytest.mark.parametrize("target", ["template", "other copy"])
async def test_a_copy_session_cannot_attach_another_store(
    demo: Demo, form: str, target: str
) -> None:
    before = template_hash(demo)
    async with demo.with_copy() as (_, own), demo.with_copy() as (_, other):
        path = demo.folder / "template.db" if target == "template" else other.path
        # Each session has a new connection, so a second one must refuse it too.
        for _ in range(2):
            async with own.state.db_sessionmaker() as db:
                with pytest.raises(DBAPIError, match="too many attached databases - max 0"):
                    await db.execute(text(f"ATTACH DATABASE '{form.format(path=path)}' AS t"))
                with pytest.raises(DBAPIError):
                    await db.execute(text(f"UPDATE t.investigations SET rationale = '{MARK}'"))
                await db.commit()
        # The control: a plain connection can attach the file, so the path is right.
        with contextlib.closing(sqlite3.connect("file::memory:", uri=True)) as plain:
            plain.execute(f"ATTACH DATABASE 'file:{path}?mode=ro' AS t")
            found = "SELECT count(*) FROM t.investigations WHERE rationale = ?"
            assert plain.execute(found, (MARK,)).fetchone() == (0,)
    assert template_hash(demo) == before


async def test_a_copy_session_writes_no_other_file(demo: Demo) -> None:
    async with demo.with_copy() as (_, own):
        before = sorted(path.name for path in demo.folder.iterdir() if "-" not in path.suffix)
        async with own.state.db_sessionmaker() as db:
            with pytest.raises(DBAPIError, match="too many attached databases - max 0"):
                await db.execute(text(f"VACUUM INTO '{demo.folder}/other.db'"))
        after = sorted(path.name for path in demo.folder.iterdir() if "-" not in path.suffix)
        assert after == before


async def test_a_copy_lives_through_its_whole_life_with_no_attach(demo: Demo) -> None:
    """A write, the build of the campaigns, a temporary table, a reset, and a new copy."""
    before = template_hash(demo)
    async with demo.with_copy() as (client, own):
        async with own.state.db_sessionmaker() as db:
            await db.execute(text(f"UPDATE investigations SET rationale = '{MARK}'"))
            await db.commit()
            runs = (await db.execute(text(RUNS))).scalars().all()
            assert await db.scalar(text(STATUS_OF_1)) == "active"
        for run in runs:
            answer = await client.post(
                f"/api/v1/investigations/{run}/override",
                json={"verdict": "false_positive", "rationale": "x"},
            )
            assert answer.status_code == 200
        await run_as(own, _refresh_campaigns(own.state))
        async with own.state.db_sessionmaker() as db:
            assert await db.scalar(text(STATUS_OF_1)) == "withdrawn"
            # The temporary store of SQLite is no attached database.
            await db.execute(text("CREATE TEMP TABLE seen AS SELECT id FROM investigations"))
            assert await db.scalar(text("SELECT count(*) FROM seen")) > 0
        assert (await client.post(RESET)).status_code == 200
        assert not own.path.exists()
        assert (await client.get(STATUS)).json()["copy"] == "none"
        assert (await touch(client)).status_code == 200
        new = demo.copy_of(client)
        assert new is not own
        async with new.state.db_sessionmaker() as db:
            found = text(f"SELECT count(*) FROM investigations WHERE rationale = '{MARK}'")
            assert await db.scalar(found) == 0
        await demo.registry.end(new, "over")
        assert not new.path.exists()
    assert template_hash(demo) == before


async def fill(db: AsyncSession, *, commit: bool) -> None:
    for _ in range(200):  # 20 MB
        await db.execute(text("INSERT INTO filler VALUES (randomblob(100000))"))
        if commit:
            await db.commit()


async def test_a_copy_keeps_the_limits_of_its_store_and_of_its_log(demo: Demo) -> None:
    async with demo.with_copy() as (_, own):
        log = own.path.with_name(own.path.name + "-wal")
        async with own.state.db_sessionmaker() as db:
            await db.execute(text("CREATE TABLE filler (a BLOB)"))
            await db.commit()
            with pytest.raises(DBAPIError, match="interrupted"):  # the limit of the log
                await fill(db, commit=False)
            assert 0 < log.stat().st_size <= limits.STORE_JOURNAL_BYTES
        async with own.state.db_sessionmaker() as db:
            with pytest.raises(DBAPIError, match="full"):  # the limit of the store file
                await fill(db, commit=True)
            assert own.path.stat().st_size <= limits.STORE_FILE_BYTES
        async with own.state.db_sessionmaker() as db:  # a checkpoint still empties the log
            found = (await db.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))).one()
            assert found[0] == 0
            assert log.stat().st_size == 0
