"""Fresh sample data at each start of the demo.

A container that starts again keeps its filesystem, and so the store of the last start.
The seeder skips the rows that exist, the start-up code ends the sample hunt that is in
flight, and the fake grid moves its alerts to the new start. The store then no longer
agrees with the sample data or with the grid. So the demo deletes its store at each start,
and the usual start makes a new one.

**The proof.** A person can point the demo at a real store by mistake. The demo deletes a
store only when all of these hold:

* The store file has the mark of the demo. The mark is the ``application_id`` in the header
  of the SQLite file. The demo writes it when it creates the store in a place that has no
  store, and no other code of soc-ai writes it. It is a part of the file, so a store that a
  person puts in the same place does not have it.
* The store holds no investigation, hunt, user, token, setting, saved view or chat message of
  another use (``_other_use``). A real deployment can continue on a store that the demo made.
  The check does not read other tables, such as the runbooks or the hunt schedules.
* No other process of the demo uses the data directory.

Every other store stays as it is, and one line of the log states the reason. The other files of
the data directory stay too, for example the signing key.

The app calls :func:`open_fresh_store` with ``SOC_AI_DEMO`` on only, before it opens the store.
"""

from __future__ import annotations

import contextlib
import fcntl
import logging
import os
import re
import sqlite3
from pathlib import Path

from soc_ai.config import Settings
from soc_ai.store.db import (
    SQLITE_SIBLING_SUFFIXES,
    make_private_dir,
    restrict_file,
    sqlite_store_file,
    store_url,
)

_LOGGER = logging.getLogger(__name__)

# The directory of the private copies, inside the data directory.
COPIES_DIR = "demo-copies"
# The names that soc_ai.demo.sandbox gives its files there.
_COPY_FILE = re.compile(r"(template|first|copy-.+|reader-.+)\.db(-wal|-shm|-journal)?")

# "SDEM" in ASCII. Every other store of soc-ai has 0, the default of SQLite.
STORE_MARK = 0x5344454D
_SQLITE_MAGIC = b"SQLite format 3\x00"
_MARK_AT = slice(68, 72)

# Each id of the sample data starts so. The id of a real record is a ULID, and the
# alphabet of a ULID has no letter O.
_SAMPLE_ID = "01DEMO%"
# The rows that the demo does not write into its own store, with the number that it has.
_OTHER_USE = (
    ("users", 1),
    ("api_tokens", 0),
    ("config_overrides", 0),
    ("saved_view", 0),
    ("chat_messages", 0),
    ("general_chat_messages", 0),
)


def open_fresh_store(settings: Settings) -> int | None:
    """Delete the store of the last start of the demo, and mark a new one.

    Returns the lock on the data directory, a file descriptor that the caller closes at
    the shutdown. None means that this process holds no lock. Never raises for a store that
    it cannot read or delete: the start then continues with that store.
    """
    store = sqlite_store_file(store_url(settings))
    if store is None:
        _say_kept("The store is not a SQLite file.")
        return None
    lock: int | None = None
    try:
        lock = _lock(make_private_dir(settings.soc_ai_data_dir))
        if lock is None:
            _say_kept(f"Another process of the demo uses {store.parent}.")
            return None
        if _exists(store):
            reason = _reason_to_keep(store)
            if reason is not None:
                _say_kept(reason)
                return lock
            _delete(store)
            _LOGGER.info("demo mode: deleted the sample data of the last start")
        _create(store)
    except (OSError, sqlite3.Error) as exc:
        _say_kept(f"soc-ai cannot replace {store}: {exc}.")
    return lock


def _say_kept(reason: str) -> None:
    _LOGGER.warning(
        "demo mode: soc-ai keeps the store as it is, so the sample data can be old. %s "
        "For fresh sample data, give the demo an empty data directory.",
        reason,
    )


def _lock(directory: Path) -> int | None:
    """A lock on the data directory that ends with the process. None when another has it."""
    lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(lock)
        if isinstance(exc, BlockingIOError):
            return None
        raise
    return lock


def _files(store: Path) -> list[Path]:
    """The journals and then the store. A delete that stops early leaves the mark."""
    return [*(store.with_name(store.name + end) for end in SQLITE_SIBLING_SUFFIXES), store]


def _exists(store: Path) -> bool:
    """Whether the place holds a store, a part of one, or a link to one."""
    return any(os.path.lexists(path) for path in _files(store))


def _reason_to_keep(store: Path) -> str | None:
    """Why the store is not the demo's own to delete. None when the proof is complete."""
    if store.is_symlink() or not store.is_file() or not _has_mark(store):
        return f"The demo did not create {store}."
    try:
        other = _other_use(store)
    except (sqlite3.Error, OSError, ValueError) as exc:
        return f"soc-ai cannot read {store}: {exc}."
    return f"{store} holds {other} that the demo did not write." if other else None


def _has_mark(store: Path) -> bool:
    with store.open("rb") as file:
        header = file.read(100)
    return header.startswith(_SQLITE_MAGIC) and (
        int.from_bytes(header[_MARK_AT], "big") == STORE_MARK
    )


def _other_use(store: Path) -> str | None:
    """The table with a record that the demo does not write, or None."""
    from soc_ai.demo.fixtures import DEFAULT_FIXTURES, load_fixtures  # noqa: PLC0415 - lazy

    # The replay demo adds one investigation for each recorded alert.
    recorded = load_fixtures(DEFAULT_FIXTURES).get("replays") or []
    replays = [str(row["alert_es_id"]) for row in recorded]
    marks = ", ".join("?" * len(replays))
    with contextlib.closing(
        sqlite3.connect(f"{store.absolute().as_uri()}?mode=ro", uri=True)
    ) as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        questions = [
            (
                "investigations",
                "SELECT count(*) FROM investigations WHERE id NOT LIKE ? "  # noqa: S608 - question marks only
                f"AND alert_es_id NOT IN ({marks})",
                (_SAMPLE_ID, *replays),
                0,
            ),
            ("hunts", "SELECT count(*) FROM hunts WHERE id NOT LIKE ?", (_SAMPLE_ID,), 0),
            *(
                (table, f"SELECT count(*) FROM {table}", (), most)  # noqa: S608 - our names
                for table, most in _OTHER_USE
            ),
        ]
        for table, question, values, most in questions:
            # A start that ended before the migration leaves a store with no table.
            if table in tables and db.execute(question, values).fetchone()[0] > most:
                return f"rows in the table {table}"
    return None


def _delete(store: Path) -> None:
    """Delete the store, its journals, and the files of the private copies."""
    copies = store.parent / COPIES_DIR
    if copies.is_dir() and not copies.is_symlink():
        for entry in copies.iterdir():
            if _COPY_FILE.fullmatch(entry.name) and not entry.is_dir():
                entry.unlink()
    for path in _files(store):
        path.unlink(missing_ok=True)


def _create(store: Path) -> None:
    """Write an empty SQLite file with the mark. Fails when the place is not empty."""
    with contextlib.closing(sqlite3.connect(":memory:")) as db:
        db.execute(f"PRAGMA application_id={STORE_MARK}")
        empty = db.serialize()
    with store.open("xb") as file:
        file.write(empty)
    restrict_file(store)
