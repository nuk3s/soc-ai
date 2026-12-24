"""The history file of the public demo: its form and its clock.

``scripts/demo/build_history.py`` writes the file, and the fake grid of the demo
(``scripts/demo/demo_grid.py``) reads it. The file is SQLite, because the parsed records need about 4 KB of memory each and
the hosted instance has 512 MB. This module imports the standard library only.

The form, version 1:

* ``doc (ts INTEGER, idx TEXT, id TEXT, body TEXT)``, in time order, with an index on
  ``ts`` and one on ``id``. ``ts`` is epoch milliseconds. ``body`` is the ``_source`` of
  the record as JSON. The only time in it is ``@timestamp``;
* ``meta (key TEXT, value TEXT)`` with ``form``, ``anchor_ms``, ``first_ms``,
  ``last_ms``, ``days``, ``seed``, ``records``, ``digest`` and ``origin``. The origin is
  always "sample": a script generated each record.

**The clock.** The records hold office hours and weekends, so they move by whole weeks
only. A move by "now minus anchor" puts the office at work at night. The move puts the
end of the file :data:`RUNWAY_MS` or more after now, and up to 7 days more than that.
The fake grid hides the records after now. So new records appear while the demo runs, for 2 days or
more, and a visitor has 19 to 26 days of history.

:func:`week_shift_ms` runs once, when the process starts. A second call in a process that
lives for days could move the whole history by one more week under a reader.
The fake grid holds the rule itself, because it runs without this file.
``soc_ai.demo.fixtures`` moves the baselines by the same rule, and
``tests/test_demo_history.py`` holds the two together.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

FORM = "1"
ORIGIN = "sample"

DAY_MS = 86_400_000
WEEK_MS = 7 * DAY_MS
# The records that a process still has to show when it starts.
RUNWAY_MS = 2 * DAY_MS


def week_shift_ms(anchor_ms: int, now_ms: int) -> int:
    """The move of the history in whole weeks, for a process that starts at ``now_ms``."""
    return -((anchor_ms - now_ms - RUNWAY_MS) // WEEK_MS) * WEEK_MS


def to_ms(at: datetime) -> int:
    """Epoch milliseconds. A time with no zone is UTC."""
    aware = at if at.tzinfo is not None else at.replace(tzinfo=UTC)
    delta = aware - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * 1000 + delta.microseconds // 1000


def to_text(ms: int) -> str:
    """The form of ``@timestamp`` in the records."""
    at = datetime.fromtimestamp(ms // 1000, UTC)
    return at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def write(
    path: Path, records: Iterable[tuple[int, str, str, dict[str, Any]]], meta: dict[str, str]
) -> None:
    """Write ``(ts, index, id, source)`` records in the given order. Replaces the file."""
    path.unlink(missing_ok=True)
    db = sqlite3.connect(path, isolation_level=None)
    try:
        db.execute("PRAGMA page_size = 4096")
        db.execute("BEGIN")
        db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID")
        db.execute(
            "CREATE TABLE doc (ts INTEGER NOT NULL, idx TEXT NOT NULL, id TEXT NOT NULL, "
            "body TEXT NOT NULL)"
        )
        db.executemany(
            "INSERT INTO doc VALUES (?, ?, ?, ?)",
            (
                (ts, index, doc_id, json.dumps(source, separators=(",", ":")))
                for ts, index, doc_id, source in records
            ),
        )
        db.execute("CREATE INDEX doc_ts ON doc (ts)")
        db.execute("CREATE UNIQUE INDEX doc_id ON doc (id)")
        db.executemany("INSERT INTO meta VALUES (?, ?)", sorted({**meta, "form": FORM}.items()))
        db.execute("COMMIT")
        db.execute("VACUUM")
    finally:
        db.close()
