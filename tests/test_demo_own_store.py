"""Each start of the demo has fresh sample data, and the demo deletes no store but its own."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import hashlib
import os
import shutil
import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import SecretStr
from soc_ai.config import Settings
from soc_ai.demo import own_store, sandbox
from soc_ai.store.db import make_engine, run_migrations

from tests.demo_app import demo_settings, running_demo, touch
from tests.test_demo_mode import _app_client, _demo_app_settings

GRID = "http://127.0.0.1:9200"
KEPT = "soc-ai keeps the store as it is"
DELETED = "deleted the sample data of the last start"


@pytest.fixture
def data(tmp_path: Path) -> Path:
    folder = tmp_path / "data"
    folder.mkdir()
    return folder


@contextlib.contextmanager
def _started(data: Path, **update: Any) -> Iterator[None]:
    """The part of the start that this module tests, without the app."""
    lock = own_store.open_fresh_store(demo_settings(GRID, data, **update))
    try:
        yield
    finally:
        if lock is not None:
            os.close(lock)


async def _migrated(settings: Settings) -> None:
    engine = make_engine(settings)
    await run_migrations(engine)
    await engine.dispose()


async def _made_by_the_demo(data: Path) -> Path:
    with _started(data):
        await _migrated(demo_settings(GRID, data))
    return data / "soc-ai.db"


async def _made_by_a_deployment(data: Path) -> Path:
    await _migrated(demo_settings(GRID, data, soc_ai_demo=False))
    return data / "soc-ai.db"


def _change(store: Path, statement: str) -> None:
    with contextlib.closing(sqlite3.connect(store)) as db, db:
        db.execute(statement)


def _prints(folder: Path) -> dict[str, str]:
    return {
        str(path.relative_to(folder)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


# The demo writes to none of these tables in its own store.
USER = (
    "INSERT INTO users (username, password_hash, role, disabled, created_at)"
    " VALUES ('{}', 'x', 'analyst', 0, '2026-01-01')"
)
INVESTIGATION = (
    "INSERT INTO investigations (id, alert_es_id, status, started_by, created_at)"
    " VALUES ('{}', '{}', 'complete', 'x', '2026-01-01')"
)


# -- the rule ----------------------------------------------------------------


async def test_the_next_start_replaces_the_store_of_the_demo(
    data: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("INFO")
    store = await _made_by_the_demo(data)
    _change(store, INVESTIGATION.format("01DEMO0000", "a"))
    for end in ("-wal", "-shm"):
        store.with_name(store.name + end).write_bytes(b"")
    copies = data / sandbox.COPIES_DIR
    copies.mkdir()
    for name in ("template.db", "copy-0-aa.db", "copy-0-aa.db-wal", "reader-x.db", "notes.txt"):
        (copies / name).write_text("x")
    (data / "decision_signing_ed25519.key").write_text("key")
    with _started(data):
        assert store.stat().st_mode & 0o777 == 0o600
        # The new file has no table, so no row of the last start is in it.
        with contextlib.closing(sqlite3.connect(store)) as db:
            assert db.execute("SELECT count(*) FROM sqlite_master").fetchone() == (0,)
        assert not store.with_name("soc-ai.db-wal").exists()
        # Only the files that the demo names go.
        assert [path.name for path in copies.iterdir()] == ["notes.txt"]
        assert (data / "decision_signing_ed25519.key").read_text() == "key"
    assert DELETED in caplog.text
    assert KEPT not in caplog.text


async def test_the_mark_survives_the_migration_and_the_wal_mode(data: Path) -> None:
    store = await _made_by_the_demo(data)
    with contextlib.closing(sqlite3.connect(store)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert db.execute("PRAGMA application_id").fetchone() == (own_store.STORE_MARK,)


async def test_a_store_of_a_deployment_survives_byte_for_byte(
    data: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The negative control: a person points the demo at a real store."""
    store = await _made_by_a_deployment(data)
    copies = data / sandbox.COPIES_DIR
    copies.mkdir()
    (copies / "copy-0-aa.db").write_text("x")
    # A write that is still in the journal, as a deployment that did not stop well leaves it.
    with contextlib.closing(sqlite3.connect(store)) as db:
        db.execute(USER.format("someone"))
        db.commit()
        assert store.with_name("soc-ai.db-wal").stat().st_size > 0
        before = _prints(data)
        with _started(data):
            assert _prints(data) == before
    assert f"The demo did not create {store}." in caplog.text
    assert sum(KEPT in record.getMessage() for record in caplog.records) == 1


async def test_a_real_store_in_the_place_of_the_demo_store_survives(
    data: Path, tmp_path: Path
) -> None:
    """The mark is in the file, so the directory of the demo proves nothing."""
    store = await _made_by_the_demo(data)
    real = tmp_path / "real"
    real.mkdir()
    shutil.copyfile(await _made_by_a_deployment(real), store)
    before = store.read_bytes()
    with _started(data):
        assert store.read_bytes() == before


@pytest.mark.parametrize(
    ("statements", "table"),
    [
        ([INVESTIGATION.format("01KDA7Z0000000000000000000", "a real alert")], "investigations"),
        ([USER.format("one"), USER.format("two")], "users"),
    ],
)
async def test_a_store_that_a_deployment_continued_to_use_survives(
    data: Path, caplog: pytest.LogCaptureFixture, statements: list[str], table: str
) -> None:
    store = await _made_by_the_demo(data)
    for statement in statements:
        _change(store, statement)
    before = store.read_bytes()
    with _started(data):
        assert store.read_bytes() == before
    assert f"rows in the table {table} that the demo did not write" in caplog.text


async def test_the_records_of_a_replay_do_not_keep_the_store(data: Path) -> None:
    """The replay demo writes one investigation with a new id for each recorded alert."""
    from soc_ai.demo.fixtures import DEFAULT_FIXTURES, load_fixtures

    alert = load_fixtures(DEFAULT_FIXTURES)["replays"][0]["alert_es_id"]
    store = await _made_by_the_demo(data)
    _change(store, INVESTIGATION.format("01KDA7Z0000000000000000000", alert))
    _change(store, USER.format("admin"))
    with _started(data), contextlib.closing(sqlite3.connect(store)) as db:
        assert db.execute("SELECT count(*) FROM sqlite_master").fetchone() == (0,)


@pytest.mark.parametrize("content", [b"", b"not a store", b"SQLite format 3\x00"])
def test_a_file_that_the_demo_cannot_prove_survives(data: Path, content: bytes) -> None:
    store = data / "soc-ai.db"
    store.write_bytes(content)
    with _started(data):
        assert store.read_bytes() == content


def test_a_marked_file_that_does_not_read_survives(
    data: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = data / "soc-ai.db"
    with _started(data):
        pass
    store.write_bytes(store.read_bytes()[:100] + b"\xff" * 5_000)
    before = store.read_bytes()
    with _started(data):
        assert store.read_bytes() == before
    assert "soc-ai cannot read" in caplog.text


async def test_a_link_to_a_store_survives(data: Path, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    target = await _made_by_the_demo(other)
    before = target.read_bytes()
    link = data / "soc-ai.db"
    link.symlink_to(target)
    with _started(data):
        assert link.is_symlink()
        assert target.read_bytes() == before


def test_a_journal_with_no_store_stays(data: Path) -> None:
    journal = data / "soc-ai.db-wal"
    journal.write_bytes(b"rows")
    with _started(data):
        assert journal.read_bytes() == b"rows"
        assert not (data / "soc-ai.db").exists()


def test_a_link_in_the_place_of_the_copies_keeps_its_target(data: Path, tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "template.db").write_text("x")
    (data / sandbox.COPIES_DIR).symlink_to(target)
    with _started(data):
        pass
    with _started(data):
        assert (target / "template.db").read_text() == "x"


def test_a_second_process_does_not_delete_the_store_of_the_first(
    data: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = asyncio.run(_made_by_the_demo(data))
    before = store.read_bytes()
    code = (
        "import fcntl, os, sys; fcntl.flock(os.open(sys.argv[1], os.O_RDONLY), fcntl.LOCK_EX);"
        "print('held', flush=True); sys.stdin.read()"
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", code, str(data)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline() == "held\n"
        with _started(data):
            assert store.read_bytes() == before
        assert "Another process of the demo uses" in caplog.text
    finally:
        holder.communicate()
    with _started(data):  # the lock ends with the process
        assert store.read_bytes() != before


def test_a_postgresql_store_is_not_touched(data: Path, caplog: pytest.LogCaptureFixture) -> None:
    with _started(data, soc_ai_database_url=SecretStr("postgresql://127.0.0.1/soc")):
        assert list(data.iterdir()) == []
    assert "The store is not a SQLite file." in caplog.text


# -- the start of the app ----------------------------------------------------

COUNTS = (
    "SELECT (SELECT count(*) FROM investigations), (SELECT count(*) FROM hunts),"
    " (SELECT count(*) FROM leads), (SELECT count(*) FROM campaigns),"
    " (SELECT count(*) FROM hunts WHERE status = 'running'),"
    " (SELECT max(created_at) FROM investigations)"
)


def _counts(data: Path) -> tuple[Any, ...]:
    with contextlib.closing(sqlite3.connect(data / "soc-ai.db")) as db:
        row: tuple[Any, ...] = db.execute(COUNTS).fetchone()
    return row


def _replay_demo(data: Path) -> Any:
    settings = _demo_app_settings().model_copy(update={"soc_ai_data_dir": data})
    return _app_client(settings)


def test_the_replay_demo_has_the_same_data_after_a_second_start(data: Path) -> None:
    """The defect: the second start had no hunt in flight and kept the times of the first."""
    with _replay_demo(data):
        first = _counts(data)
    _change(data / "soc-ai.db", "DELETE FROM leads")
    with _replay_demo(data):
        second = _counts(data)
    assert first[4] == 1
    assert second[:5] == first[:5]
    assert second[5] > first[5]  # the times move with the start, as those of the grid do


async def test_the_demo_with_copies_has_the_same_data_after_a_second_start(data: Path) -> None:
    async with running_demo(data) as demo, demo.arrived() as client:
        assert (await touch(client)).status_code == 200
        first = _counts(data)
    async with running_demo(data) as demo:
        second = _counts(data)
        assert demo.registry.copies == 0
    assert first[4] == 1
    assert second[:5] == first[:5]
    assert second[5] > first[5]


def test_the_app_gives_the_data_directory_back(data: Path) -> None:
    def is_free() -> bool:
        number = os.open(data, os.O_RDONLY)
        try:
            fcntl.flock(number, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        finally:
            os.close(number)
        return True

    with _replay_demo(data):
        assert not is_free()
    assert is_free()


@pytest.mark.parametrize("copies", [0, 5])
def test_with_the_demo_off_no_start_replaces_a_store(data: Path, copies: int) -> None:
    """A real deployment keeps its rows, also in a store with the mark of the demo."""
    asyncio.run(_made_by_the_demo(data))
    _change(data / "soc-ai.db", INVESTIGATION.format("01DEMO0000", "a"))
    settings = _demo_app_settings().model_copy(
        update={"soc_ai_data_dir": data, "soc_ai_demo": False, "soc_ai_demo_copies": copies}
    )
    with (
        patch("soc_ai.demo.own_store.open_fresh_store") as reset,
        _app_client(settings) as client,
    ):
        assert client.get("/healthz").status_code == 200
    reset.assert_not_called()
    assert _counts(data)[0] == 1


def test_with_the_demo_off_a_new_store_has_no_mark_and_the_module_stays_out(data: Path) -> None:
    code = (
        "import asyncio, sys\n"
        "from pathlib import Path\n"
        "from soc_ai.main import create_app\n"
        "async def main():\n"
        "    app = create_app()\n"
        "    async with app.router.lifespan_context(app):\n"
        "        pass\n"
        "asyncio.run(main())\n"
        "print('soc_ai.demo.own_store' in sys.modules)\n"
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(Path(__file__).resolve().parent.parent),
        "SO_HOST": GRID,
        "ES_HOSTS": GRID,
        "SO_USERNAME": "x",
        "SO_PASSWORD": "changeme",
        "LITELLM_BASE_URL": GRID,
        "SOC_AI_DATA_DIR": str(data),
        "SOC_AI_DEMO": "false",
        "SOC_AI_DEMO_COPIES": "5",
    }
    out = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        cwd=data,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert out.returncode == 0, out.stderr[-2000:]
    assert out.stdout.splitlines()[-1] == "False"
    with contextlib.closing(sqlite3.connect(data / "soc-ai.db")) as db:
        assert db.execute("PRAGMA application_id").fetchone() == (0,)
