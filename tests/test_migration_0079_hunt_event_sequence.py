"""Migration 0079: one sequence for one event of a hunt.

Steps 0078 to 0079 by name on a store that already holds repeated sequences.
Two messages of the chat of a hunt took one sequence when two writers read
the same top sequence. The upgrade must give each event its own sequence
before it creates the unique index:

- no event is lost, and no payload changes;
- the sequences of each hunt are unique;
- two events with different sequences keep their order, and two events with
  one sequence keep the order of their ids;
- a hunt with no repeat keeps every value, its gaps too;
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

_HUNTS = Base.metadata.tables["hunts"]
_EVENTS = Base.metadata.tables["hunt_events"]

# (id, hunt, sequence, kind). Hunt A holds two repeats: two chat messages at
# 4 and three at 6. Event 9 has a lower sequence than event 8 and a higher
# id. Hunt B holds no repeat and keeps its gaps.
_SEED = [
    (1, "hunt-a", 1, "hunt_started"),
    (2, "hunt-a", 2, "tool_call"),
    (3, "hunt-a", 3, "done"),
    (4, "hunt-a", 4, "chat_user"),
    (5, "hunt-a", 4, "chat_user"),
    (6, "hunt-a", 6, "chat_assistant"),
    (7, "hunt-a", 6, "chat_assistant"),
    (8, "hunt-a", 9, "chat_user"),
    (9, "hunt-a", 6, "chat_user"),
    (10, "hunt-b", 1, "hunt_started"),
    (11, "hunt-b", 3, "tool_call"),
    (12, "hunt-b", 7, "done"),
]

# Hunt A in the order sequence, then id: 1, 2, 3, 4, 5, 6, 7, 9, 8. Each
# event takes its sequence or one more than the event before it.
_EXPECTED = {
    1: 1,
    2: 2,
    3: 3,
    4: 4,
    5: 5,
    6: 6,
    7: 7,
    9: 8,
    8: 9,
    10: 1,
    11: 3,
    12: 7,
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
    for hunt in ("hunt-a", "hunt-b"):
        connection.execute(insert(_HUNTS).values(id=hunt, objective=f"objective of {hunt}"))
    connection.execute(
        insert(_EVENTS),
        [
            {"id": i, "hunt_id": hunt, "sequence": seq, "kind": kind, "payload": {"n": i}}
            for i, hunt, seq, kind in _SEED
        ],
    )


def _read(connection: Connection) -> list[tuple[Any, ...]]:
    rows = connection.execute(
        select(
            _EVENTS.c.id,
            _EVENTS.c.hunt_id,
            _EVENTS.c.sequence,
            _EVENTS.c.kind,
            _EVENTS.c.payload,
        ).order_by(_EVENTS.c.id)
    ).all()
    return [tuple(r) for r in rows]


def _unique_indexes(connection: Connection) -> dict[str | None, list[str | None]]:
    return {
        ix["name"]: ix["column_names"]
        for ix in inspect(connection).get_indexes("hunt_events")
        if ix.get("unique")
    }


def _duplicate(connection: Connection, event_id: int) -> None:
    connection.execute(
        insert(_EVENTS).values(
            id=event_id, hunt_id="hunt-b", sequence=3, kind="chat_user", payload={}
        )
    )


def _check(rows: list[tuple[Any, ...]]) -> None:
    # No event is lost, and no kind or payload moves.
    assert [(r[0], r[1], r[3], r[4]) for r in rows] == [
        (i, hunt, kind, {"n": i}) for i, hunt, _seq, kind in _SEED
    ]
    assert {int(r[0]): int(r[2]) for r in rows} == _EXPECTED
    for hunt in ("hunt-a", "hunt-b"):
        sequences = [int(r[2]) for r in rows if r[1] == hunt]
        assert len(set(sequences)) == len(sequences)
    # Two events with different sequences before keep their order.
    seeded = {i: seq for i, _hunt, seq, _kind in _SEED}
    for a in _SEED:
        for b in _SEED:
            if a[1] == b[1] and seeded[a[0]] < seeded[b[0]]:
                assert _EXPECTED[a[0]] < _EXPECTED[b[0]], (a, b)


async def test_0079_renumbers_repeated_sequences_and_adds_the_index(
    settings_kratos: Settings,
) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0078")
        await conn.run_sync(_seed)
        assert await conn.run_sync(_unique_indexes) == {}
        await conn.run_sync(_upgrade_to, "0079")
        rows = await conn.run_sync(_read)
        indexes = await conn.run_sync(_unique_indexes)
    await engine.dispose()

    _check(rows)
    assert indexes == {"ux_hunt_events_sequence": ["hunt_id", "sequence"]}


async def test_0079_index_refuses_a_taken_sequence(settings_kratos: Settings) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0078")
        await conn.run_sync(_seed)
        await conn.run_sync(_upgrade_to, "0079")
    with pytest.raises(IntegrityError):
        async with engine.begin() as conn:
            await conn.run_sync(_duplicate, 13)
    await engine.dispose()


async def test_0079_downgrade_drops_the_index_and_a_second_upgrade_renumbers(
    settings_kratos: Settings,
) -> None:
    engine = make_engine(settings_kratos)
    async with engine.begin() as conn:
        await conn.run_sync(_upgrade_to, "0078")
        await conn.run_sync(_seed)
        await conn.run_sync(_upgrade_to, "0079")
        await conn.run_sync(_downgrade_to, "0078")
        assert await conn.run_sync(_unique_indexes) == {}
        # The schema of 0078 takes a repeat again.
        await conn.run_sync(_duplicate, 13)
        await conn.run_sync(_upgrade_to, "0079")
        rows = await conn.run_sync(_read)
    await engine.dispose()

    hunt_b = {int(r[0]): int(r[2]) for r in rows if r[1] == "hunt-b"}
    # Event 13 repeats sequence 3 after event 11, so it takes 4. Event 12 keeps 7.
    assert hunt_b == {10: 1, 11: 3, 13: 4, 12: 7}
    assert len(rows) == len(_SEED) + 1
