"""Load the demo fixture set and seed it into the store.

Schema (version 2), built by ``scripts/demo/build_story.py``:

* ``anchor``: the instant the file's timestamps are written against. Every
  ISO-8601 datetime string in the file, at any depth, moves by
  ``now - anchor`` when the demo starts (:func:`rebase_document`). The anchor
  lands at the seed instant, so "the last 24 hours" holds data on every boot,
  and the gaps between rows in different sections stay as written. The mock
  grid (``scripts/demo/mock_es.py``) moves its documents the same way.
* ``investigations[]`` and ``hunts[]``: store rows, each with its ordered
  ``events[]`` (``{kind, sequence, payload}``), the rows that
  :class:`~soc_ai.store.models.InvestigationEvent` and
  :class:`~soc_ai.store.models.HuntEvent` hold.
* ``backtests[]``, ``hunt_schedules[]``, ``quality_snapshots[]``: store rows.
* ``tables``: ``{table name: [row, ...]}`` for every other store table the
  demo fills (hosts, profiles, observations, leads, grid gaps, analytic
  history, escalations, runbooks and more). Only the tables in
  :data:`SEEDED_TABLES` are accepted, in that order. A row names every
  primary key, so a restart skips the rows it already holds.
* ``autotriage``: the last Auto-Investigate batch, set on ``app.state`` at
  startup (the panel reads process memory, not the store).
* ``weekly_profiles[]``: the ids of the ``entity_profiles`` rows that soc-ai computed
  from the generated history (``scripts/demo/build_history.py``). They move by whole
  weeks (:func:`_move_baselines`), because the history of the grid does.
* ``origin`` on a row of ``investigations``, ``hunts``, ``backtests``,
  ``hunt_schedules``, ``quality_snapshots`` and ``replays``: "recorded" for a recording
  of soc-ai on a test grid, "sample" for a record that a script or a person wrote
  (:func:`record_origin`). It is no store column, so the seeder leaves it out.
* ``alerts[]``, ``documents[]``, ``traffic``: the mock grid's documents and
  host traffic. The seeder ignores them.
* ``replays[]`` and ``chats[]``: request-time content for
  :mod:`soc_ai.demo.replay` and :mod:`soc_ai.demo.chat`. The seeder ignores
  them.

Seeding is idempotent per row: a row whose primary key is already present is
skipped. A missing or invalid file is the caller's fail-soft concern (see the
demo hook in :func:`soc_ai.main._init_store`).
"""

from __future__ import annotations

import copy
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import DateTime, Table, insert, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.types import TypeDecorator

from soc_ai.demo.catalog_trail import CATALOG_HUNT_ID
from soc_ai.store import investigations as inv_svc
from soc_ai.store.models import (
    Backtest,
    Base,
    Hunt,
    HuntEvent,
    HuntSchedule,
    Investigation,
    InvestigationEvent,
    QualitySnapshot,
)

DEFAULT_FIXTURES = Path(__file__).parent / "fixtures.json"

FIXTURES_VERSION = 2

# The store tables a fixture file may fill through ``tables``, in insert order:
# a parent table comes before the table that holds a key to it. The list is
# also the allowlist. A fixture can never write users, sessions, tokens or
# config overrides.
SEEDED_TABLES: tuple[str, ...] = (
    "host_machine",
    "host_dossier",
    "host_dossier_field",
    "dossier_run",
    "entity_profiles",
    "member_prevalence",
    "leads",
    "entity_observations",
    "grid_gaps",
    "analytic_state",
    "analytic_versions",
    "hunt_spec_sweeps",
    "prior_spec_runs",
    "alert_assignments",
    "alert_escalations",
    "detection_override",
    "runbook",
    "internal_identifier",
    "rule_prior_decisions",
    "rule_decisions",
    # The campaign decisions of the demo (scripts/demo/story_states.py). A
    # seeded campaign row is withdrawn: the first rebuild after the seed
    # revives it with its id and keeps its decision.
    "authorized_activity",
    "campaigns",
    "campaign_changes",
    "hunt_answers",
)

# A full ISO-8601 datetime, the only string shape the rebase moves. A date
# alone, a version string or an id never matches.
_ISO_DATETIME = re.compile(
    r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})?$"
)


def load_fixtures(path: Path = DEFAULT_FIXTURES) -> dict[str, Any]:
    """Parse and check the fixture file.

    Returns the whole document as written, timestamps still against the
    anchor. Call :func:`rebase_document` for the copy that reads as current.
    ``chats[]`` entries are shape-checked (see :func:`_validate_chats`), so a
    malformed canned-chat entry fails here and not at chat time.
    """
    data: dict[str, Any] = json.loads(path.read_text())
    if data.get("version") != FIXTURES_VERSION:
        raise ValueError(f"unsupported fixtures version: {data.get('version')!r}")
    anchor = data.get("anchor")
    if not isinstance(anchor, str) or _ISO_DATETIME.match(anchor) is None:
        raise ValueError(f"fixtures anchor must be an ISO-8601 datetime, got {anchor!r}")
    tables = data.get("tables") or {}
    unknown = sorted(set(tables) - set(SEEDED_TABLES))
    if unknown:
        raise ValueError(f"fixtures name tables the demo does not seed: {unknown}")
    _validate_chats(data.get("chats", []))
    return data


# The chat surfaces of the demo. Each page has a recorded sample answer for
# each suggested question (cloud review 1, D3).
_CHAT_TARGETS = frozenset({"investigation", "hunt", "general", "host", "lead"})


def _validate_chats(chats: list[Any]) -> None:
    """Fail loud on a malformed ``chats[]`` entry.

    This is a loader-side guard, not a schema framework: each entry must name
    a ``target`` (one of :data:`_CHAT_TARGETS`), a non-empty ``id``, and
    a ``messages`` list — the exact shape :func:`soc_ai.demo.chat.canned_reply`
    indexes by. A bad entry would otherwise surface only as a silent fallback
    reply at chat time, with no clue which fixture row was wrong.
    """
    for i, entry in enumerate(chats):
        if not isinstance(entry, dict):
            raise ValueError(f"chats[{i}]: expected an object, got {type(entry).__name__}")
        target = entry.get("target")
        if target not in _CHAT_TARGETS:
            raise ValueError(
                f"chats[{i}]: target must be one of {sorted(_CHAT_TARGETS)}, got {target!r}"
            )
        entry_id = entry.get("id")
        if not isinstance(entry_id, str) or not entry_id:
            raise ValueError(f"chats[{i}]: id must be a non-empty string, got {entry_id!r}")
        if not isinstance(entry.get("messages"), list):
            messages = entry.get("messages")
            raise ValueError(f"chats[{i}]: messages must be a list, got {type(messages).__name__}")


def _parse_naive_utc(value: str) -> datetime:
    """Parse an ISO-8601 string to a naive-UTC datetime, the store's form."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


def shift_iso(value: str, delta: timedelta) -> str:
    """Move one ISO-8601 datetime string by ``delta`` and keep its format.

    The suffix stays as written (``Z``, an offset, or none for a naive UTC
    value), and so does the number of fraction digits. A string that is not a
    full datetime comes back unchanged.
    """
    match = _ISO_DATETIME.match(value)
    if match is None:
        return value
    _date, _time, fraction, suffix = match.groups()
    moved = _parse_naive_utc(value) + delta
    out = moved.strftime("%Y-%m-%dT%H:%M:%S")
    if fraction:
        digits = len(fraction) - 1
        out += "." + f"{moved.microsecond:06d}"[:digits]
    if suffix == "Z":
        out += "Z"
    elif suffix:
        out += "+00:00"
    return out


def shift_tree(node: Any, delta: timedelta) -> Any:
    """A copy of ``node`` with every datetime string value moved by ``delta``.

    Dict keys never move. Only a whole string value that is a full datetime
    moves; a datetime inside prose stays as written.
    """
    if isinstance(node, str):
        return shift_iso(node, delta)
    if isinstance(node, dict):
        return {key: shift_tree(value, delta) for key, value in node.items()}
    if isinstance(node, list):
        return [shift_tree(item, delta) for item in node]
    return node


def rebase_document(data: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    """A copy of the fixture document with every timestamp moved to read as current.

    The anchor lands at ``now`` (the seed instant, naive or aware UTC), and
    every other datetime string keeps its distance from the anchor. The
    input is never changed, so one loaded document can be rebased again.
    """
    anchor = _parse_naive_utc(str(data["anchor"]))
    current = now or datetime.now(UTC)
    if current.tzinfo is not None:
        current = current.astimezone(UTC).replace(tzinfo=None)
    rebased: dict[str, Any] = shift_tree(data, current - anchor)
    rebased["anchor"] = current.isoformat() + "+00:00"
    _move_baselines(data, rebased, anchor, current)
    return rebased


# The clock of the generated history. scripts/demo/history_file.py holds the same rule
# for the fake grid, which runs without this package. tests/test_demo_history.py holds
# the two together.
_WEEK = timedelta(days=7)
_RUNWAY = timedelta(days=2)
# A profile stops this long before its build, so it holds nothing newer.
_PROFILE_LAG = timedelta(hours=24)


def week_shift(anchor: datetime, now: datetime) -> timedelta:
    """The move of the generated history for a demo that starts at ``now``.

    Whole weeks only: a move by "now minus anchor" puts the office at work at night.
    The history then ends 2 to 9 days after now, and the grid hides what is after now.
    """
    return -((anchor - now - _RUNWAY) // _WEEK) * _WEEK


def _move_baselines(
    data: dict[str, Any], rebased: dict[str, Any], anchor: datetime, now: datetime
) -> None:
    """Move the baselines of the history by whole weeks, as the records behind them.

    A baseline states nothing that is newer than its window: a time after the window
    becomes the end of the window, and the hourly series stops there. The hours in which
    the sensor was down hold null, as the profile build writes them.
    """
    weekly = set(data.get("weekly_profiles") or [])
    moved = (rebased.get("tables") or {}).get("entity_profiles") or []
    written = (data.get("tables") or {}).get("entity_profiles") or []
    shift, end = week_shift(anchor, now), now - _PROFILE_LAG
    silent = [
        (_parse_naive_utc(span["start"]), _parse_naive_utc(span["end"]))
        for span in (rebased.get("traffic") or {}).get("silent") or []
    ]
    for row, raw in zip(moved, written, strict=True):
        if raw.get("id") not in weekly:
            continue
        vector = _not_after(shift_tree(raw["vector_json"], shift), end)
        hourly = vector.get("hourly") if isinstance(vector, dict) else None
        if isinstance(hourly, dict):
            start = _parse_naive_utc(shift_iso(raw["vector_json"]["hourly"]["start"], shift))
            hours = max(0, int((end - start) / timedelta(hours=1)))
            hourly["counts"] = [
                None if _is_silent(start + timedelta(hours=n), silent) else count
                for n, count in enumerate(hourly["counts"][:hours])
            ]
        row["vector_json"] = vector


def _is_silent(hour: datetime, silent: list[tuple[datetime, datetime]]) -> bool:
    return any(low < hour + timedelta(hours=1) and hour < high for low, high in silent)


def _not_after(node: Any, end: datetime) -> Any:
    """A copy of ``node`` in which each time after ``end`` is ``end``."""
    if isinstance(node, str):
        if _ISO_DATETIME.match(node) is None or _parse_naive_utc(node) <= end:
            return node
        return shift_iso(node, end - _parse_naive_utc(node))
    if isinstance(node, dict):
        return {key: _not_after(value, end) for key, value in node.items()}
    return node


Origin = Literal["recorded", "sample"]

# Each section with a mark on its rows, and the field that names a row.
_MARKED_SECTIONS: dict[str, str] = {
    "investigations": "id",
    "hunts": "id",
    "backtests": "id",
    "hunt_schedules": "id",
    "quality_snapshots": "id",
    "replays": "alert_es_id",
}


def record_origin(data: dict[str, Any] | None, section: str, record_id: Any) -> Origin | None:
    """Where a seeded record comes from, or None for a record that the demo did not seed.

    ``section`` is a named section of the file or a table of ``tables``. A replay is named
    by its alert id. A script wrote each row of ``tables``, so such a row is a sample.
    """
    if not data:
        return None
    if section == "hunts" and record_id == CATALOG_HUNT_ID:
        return "sample"
    if section in _MARKED_SECTIONS:
        key = _MARKED_SECTIONS[section]
        rows = (row for row in data.get(section) or [] if row.get(key) == record_id)
        found = next(rows, None)
        return None if found is None else _origin_of(found)
    rows = (row for row in (data.get("tables") or {}).get(section) or [])
    return "sample" if any(row.get("id") == record_id for row in rows) else None


def _origin_of(row: dict[str, Any]) -> Origin:
    """The mark of a row. A row with no mark is a sample: a recording must say that it is one."""
    return "recorded" if row.get("origin") == "recorded" else "sample"


def _table(name: str) -> Table:
    table = Base.metadata.tables.get(name)
    if table is None:
        raise ValueError(f"no store table {name!r}")
    return table


def _store_row(table: Table, raw: dict[str, Any]) -> dict[str, Any]:
    """One fixture row as the column values the store takes.

    A DateTime column gets a naive-UTC datetime. An unknown key fails loud:
    a builder mistake must not seed a row with a silently missing value.
    """
    columns = table.columns
    raw = {name: value for name, value in raw.items() if name != "origin"}
    unknown = sorted(set(raw) - set(columns.keys()))
    if unknown:
        raise ValueError(f"{table.name}: unknown column(s) {unknown}")
    row = dict(raw)
    for name, value in raw.items():
        if isinstance(value, str) and _is_datetime(columns[name].type):
            row[name] = _parse_naive_utc(value)
    return row


def _is_datetime(column_type: Any) -> bool:
    """Whether a column holds a datetime. The store's type wraps ``DateTime``."""
    if isinstance(column_type, TypeDecorator):
        column_type = column_type.impl
    return isinstance(column_type, DateTime)


async def _seed_table(db: AsyncSession, table_name: str, rows: list[dict[str, Any]]) -> int:
    """Insert the rows of one table whose primary key the store does not hold."""
    if not rows:
        return 0
    table = _table(table_name)
    pk_cols = list(table.primary_key.columns)
    names = [col.name for col in pk_cols]
    for i, row in enumerate(rows):
        missing = [name for name in names if row.get(name) is None]
        if missing:
            raise ValueError(f"{table_name}[{i}]: the primary key {missing} is missing")
    keys = [tuple(row[name] for name in names) for row in rows]
    have: set[tuple[Any, ...]] = set()
    if len(names) == 1:
        found = await db.scalars(select(pk_cols[0]).where(pk_cols[0].in_([k[0] for k in keys])))
        have = {(value,) for value in found}
    else:
        result = await db.execute(select(*pk_cols).where(tuple_(*pk_cols).in_(keys)))
        have = {tuple(r) for r in result}
    fresh = [_store_row(table, row) for row, key in zip(rows, keys, strict=True) if key not in have]
    # One executemany per set of keys: a row that leaves a column out takes the
    # column default, and a row that names it None stores NULL.
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for row in fresh:
        groups.setdefault(tuple(sorted(row)), []).append(row)
    for group in groups.values():
        await db.execute(insert(table), group)
    return len(fresh)


async def seed_fixtures(
    sessionmaker: async_sessionmaker[AsyncSession],
    data: dict[str, Any],
    *,
    now: datetime | None = None,
) -> int:
    """Insert the fixture rows; skip any primary key that already exists.

    Rebases a copy of ``data`` to ``now`` first (:func:`rebase_document`), so
    the caller's document is never changed and can be seeded again. Returns
    the number of rows added: the parent rows of the named sections plus the
    rows of ``tables``. Child events ride along uncounted.
    """
    doc = rebase_document(data, now)
    added = 0
    async with sessionmaker() as db:
        for raw in doc.get("investigations", []):
            inv = copy.deepcopy(raw)
            events = inv.pop("events", [])
            if await db.get(Investigation, inv["id"]) is not None:
                continue
            row = Investigation(**_store_row(_table("investigations"), inv))
            db.add(row)
            # Parent before children: no ORM relationships are declared, so
            # flush the parent row before its FK event rows.
            await db.flush()
            for ev in events:
                db.add(InvestigationEvent(investigation_id=inv["id"], **ev))
            # The event time by the rule of the store: the report, else the
            # stored alert, else the time of the investigation.
            await inv_svc.settle_event_at(db, [row])
            added += 1
        for raw in doc.get("hunts", []):
            hunt = copy.deepcopy(raw)
            events = hunt.pop("events", [])
            if await db.get(Hunt, hunt["id"]) is not None:
                continue
            db.add(Hunt(**_store_row(_table("hunts"), hunt)))
            await db.flush()
            for ev in events:
                db.add(HuntEvent(hunt_id=hunt["id"], **ev))
            added += 1
        for section, model in (
            ("backtests", Backtest),
            ("hunt_schedules", HuntSchedule),
            ("quality_snapshots", QualitySnapshot),
        ):
            for raw in doc.get(section, []):
                if await db.get(model, raw["id"]) is None:
                    db.add(model(**_store_row(_table(model.__tablename__), raw)))
                    added += 1
        await db.flush()
        tables = doc.get("tables") or {}
        for table_name in SEEDED_TABLES:
            added += await _seed_table(db, table_name, tables.get(table_name) or [])
        await db.commit()
    return added
