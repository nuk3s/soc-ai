"""Migration 0078: one sequence for one event of an investigation.

Steps 0077 to 0078 by name on a store that already holds repeated sequences,
the state that production reached before the fix (review 2026-12-12,
finding 9). The upgrade must give each event its own sequence before it
creates the unique index:

- no event is lost, and no payload changes;
- the sequences of each investigation are unique;
- two events with different sequences keep their order, and two events with
  one sequence keep the order of their ids;
- an investigation with no repeat keeps every value, its gaps too;
- the index then refuses a second event at a taken sequence.

The downgrade drops the index, and a second upgrade renumbers again.
"""

from __future__ import annotations

from typing import Any

import pytest
from alembic import command
from soc_ai.config import Settings
from soc_ai.store.db import _migration_config, make_engine
from soc_ai.store.models import Base
from sqlalchemy import Connection, insert, inspect, select
from sqlalchemy.exc import IntegrityError

_RUNS = Base.metadata.tables["investigations"]
_EVENTS = Base.metadata.tables["investigation_events"]

# (id, investigation, sequence, kind). Run A holds two repeats: two events
# at 2 and three at 4. Event 8 has a lower sequence than event 7 and a
# higher id. Run B holds no repeat and keeps its gaps.
_SEED = [
    (1, "run-a", 1, "session_start"),
    (2, "run-a", 2, "tool_call"),
    (3, "run-a", 4, "triage_report"),
    (4, "run-a", 2, "action_executed"),
    (5, "run-a", 4, "needs_you_handled"),
    (6, "run-a", 4, "inherited_ack"),
    (7, "run-a", 9, "action_dismissed"),
    (8, "run-a", 6, "oracle_retry_dropped"),
    (9, "run-b", 1, "session_start"),
    (10, "run-b", 3, "tool_call"),
    (11, "run-b", 7, "triage_report"),
]

# Run A in the order sequence, then id: 1, 2, 4, 3, 5, 6, 8, 7. Each event
# takes its sequence or one more than the event before it.
_EXPECTED = {
    1: 1,
    2: 2,
    4: 3,
    3: 4,
    5: 5,
    6: 6,
    8: 7,
    7: 9,
    9: 1,
    10: 3,
    11: 7,
}


def _upgrade_to(connection: Connection, revision: str) -> None:
    cfg = _migration_config()
    cfg.attributes["connection"] = connection
    command.upgrade(cfg, revision)


def _downgrade_to(connection: Connection, revision: str) -> None:
    cfg = _migration_config()
    cfg.attributes["connection"] = connection
    command.downgrade(cfg, revision)


def _seed(connection: Connection) -> None:
    for run in ("run-a", "run-b"):
        connection.execute(
            insert(_RUNS).values(
                id=run, alert_es_id=f"alert-{run}", status="complete", started_by="tester"
            )
        )
    connection.execute(
        insert(_EVENTS),
        [
            {"id": i, "investigation_id": run, "sequence": seq, "kind": kind, "payload": {"n": i}}
            for i, run, seq, kind in _SEED
        ],
    )


def _read(connection: Connection) -> list[tuple[Any, ...]]:
    rows = connection.execute(
        select(
            _EVENTS.c.id,
            _EVENTS.c.investigation_id,
            _EVENTS.c.sequence,
            _EVENTS.c.kind,
            _EVENTS.c.payload,
        ).order_by(_EVENTS.c.id)
    ).all()
    return [tuple(r) for r in rows]


def _unique_indexes(connection: Connection) -> dict[str | None, list[str | None]]:
    return {
        ix["name"]: ix["column_names"]
        for ix in inspect(connection).get_indexes("investigation_events")
        if ix.get("unique")
    }


def _duplicate(connection: Connection, event_id: int) -> None:
    connection.execute(
        insert(_EVENTS).values(
            id=event_id, investigation_id="run-b", sequence=3, kind="note", payload={}
        )
    )


def _check(rows: list[tuple[Any, ...]]) -> None:
    # No event is lost, and no kind or payload moves.
    assert [(r[0], r[1], r[3], r[4]) for r in rows] == [
        (i, run, kind, {"n": i}) for i, run, _seq, kind in _SEED
    ]
    assert {int(r[0]): int(r[2]) for r in rows} == _EXPECTED
    for run in ("run-a", "run-b"):
        sequences = [int(r[2]) for r in rows if r[1] == run]
        assert len(set(sequences)) == len(sequences)
    # Two events with different sequences before keep their order.
    seeded = {i: seq for i, _run, seq, _kind in _SEED}
    for a in _SEED:
        for b in _SEED:
            if a[1] == b[1] and seeded[a[0]] < seeded[b[0]]:
                assert _EXPECTED[a[0]] < _EXPECTED[b[0]], (a, b)


async def test_0078_renumbers_repeated_sequences_and_adds_the_index(
    settings_kratos: Settings,
) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0077")
        await conn.run_sync(_seed)
        assert await conn.run_sync(_unique_indexes) == {}
        await conn.run_sync(_upgrade_to, "0078")
        rows = await conn.run_sync(_read)
        indexes = await conn.run_sync(_unique_indexes)
    await engine.dispose()

    _check(rows)
    assert indexes == {"ux_investigation_events_sequence": ["investigation_id", "sequence"]}


async def test_0078_index_refuses_a_taken_sequence(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0077")
        await conn.run_sync(_seed)
        await conn.run_sync(_upgrade_to, "0078")
    with pytest.raises(IntegrityError):
        async with engine.begin() as conn:
            await conn.run_sync(_duplicate, 12)
    await engine.dispose()


async def test_0078_downgrade_drops_the_index_and_a_second_upgrade_renumbers(
    settings_kratos: Settings,
) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0077")
        await conn.run_sync(_seed)
        await conn.run_sync(_upgrade_to, "0078")
        await conn.run_sync(_downgrade_to, "0077")
        assert await conn.run_sync(_unique_indexes) == {}
        # The schema of 0077 takes a repeat again.
        await conn.run_sync(_duplicate, 12)
        await conn.run_sync(_upgrade_to, "0078")
        rows = await conn.run_sync(_read)
    await engine.dispose()

    run_b = {int(r[0]): int(r[2]) for r in rows if r[1] == "run-b"}
    # Event 12 repeats sequence 3 after event 10, so it takes 4. Event 11 keeps 7.
    assert run_b == {9: 1, 10: 3, 12: 4, 11: 7}
    assert len(rows) == len(_SEED) + 1
