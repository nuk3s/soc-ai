"""Tests for the alert-assignment store service (E2.3 triage state).

Exercises set_assignment / set_state / assignments_for_rules / owners_for_rules /
clear_assignment against a real SQLite file migrated to head (which proves the
0015 assignment_state migration applies). Uses the ``settings_kratos`` fixture,
isolated per-test by the autouse ``clean_env`` fixture.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store import assignments as assign_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import AlertAssignment
from sqlalchemy import update


async def _db(settings: Settings):  # type: ignore[no-untyped-def]
    engine = make_engine(settings)
    await run_migrations(engine)
    return engine, make_sessionmaker(engine)


def _marks(record: assign_svc.AssignmentRecord) -> dict[str, str | None]:
    """The record with no time: the tests of the time are at the end of the file."""
    return {key: value for key, value in record.items() if key != "assigned_at"}  # type: ignore[misc]


async def test_set_assignment_defaults_to_owned(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE A", "alice")
    async with maker() as db:
        recs = await assign_svc.assignments_for_rules(db, ["ET RULE A"])
    assert _marks(recs["ET RULE A"]) == {"owner": "alice", "state": "owned", "state_by": None}
    await engine.dispose()


async def test_set_state_persists(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE B", "bob")
        applied = await assign_svc.set_state(db, "ET RULE B", "in_review", "alice")
    assert applied is True
    async with maker() as db:
        recs = await assign_svc.assignments_for_rules(db, ["ET RULE B"])
    assert _marks(recs["ET RULE B"]) == {"owner": "bob", "state": "in_review", "state_by": "alice"}
    await engine.dispose()


async def test_set_state_no_row_returns_false(settings_kratos: Settings) -> None:
    """State requires an owner: setting state on an unassigned rule is a no-op."""
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        applied = await assign_svc.set_state(db, "ET NEVER ASSIGNED", "done", "alice")
    assert applied is False
    await engine.dispose()


async def test_set_state_rejects_unknown_state(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE C", "carol")
        with pytest.raises(ValueError):
            await assign_svc.set_state(db, "ET RULE C", "unassigned", "alice")
        with pytest.raises(ValueError):
            await assign_svc.set_state(db, "ET RULE C", "bogus", "alice")
    await engine.dispose()


async def test_reassign_resets_state_to_owned(settings_kratos: Settings) -> None:
    """Re-assigning an in-review rule to a new owner resets the triage state."""
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE D", "dan")
        await assign_svc.set_state(db, "ET RULE D", "in_review", "alice")
        await assign_svc.set_assignment(db, "ET RULE D", "erin")
    async with maker() as db:
        recs = await assign_svc.assignments_for_rules(db, ["ET RULE D"])
    assert _marks(recs["ET RULE D"]) == {"owner": "erin", "state": "owned", "state_by": None}
    await engine.dispose()


async def test_clear_removes_owner_and_state(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE E", "frank")
        await assign_svc.set_state(db, "ET RULE E", "done", "alice")
        await assign_svc.clear_assignment(db, "ET RULE E")
    async with maker() as db:
        recs = await assign_svc.assignments_for_rules(db, ["ET RULE E"])
    assert "ET RULE E" not in recs  # absence of a row == unassigned
    await engine.dispose()


async def test_owners_for_rules_backcompat(settings_kratos: Settings) -> None:
    """owners_for_rules stays a thin owner-only wrapper over the state-aware lookup."""
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE F", "gina")
        await assign_svc.set_state(db, "ET RULE F", "in_review", "alice")
    async with maker() as db:
        owners = await assign_svc.owners_for_rules(db, ["ET RULE F", "ET UNSEEN"])
    assert owners == {"ET RULE F": "gina"}
    await engine.dispose()


async def test_assignments_for_rules_empty_input(settings_kratos: Settings) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        assert await assign_svc.assignments_for_rules(db, []) == {}
    await engine.dispose()


# ── P-09: the time of the owner, and the owner that the caller names ────────


async def test_the_time_of_the_owner_survives_a_state_and_a_second_assign(
    settings_kratos: Settings,
) -> None:
    engine, maker = await _db(settings_kratos)
    taken = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=3)

    async def read() -> datetime:
        async with maker() as db:
            return (await assign_svc.assignments_for_rules(db, ["ET RULE G"]))["ET RULE G"][
                "assigned_at"
            ]

    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE G", "alice")
        await db.execute(update(AlertAssignment).values(assigned_at=taken))
        await db.commit()
    async with maker() as db:
        await assign_svc.set_state(db, "ET RULE G", "in_review", "bob")
    assert await read() == taken
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE G", "alice")
    assert await read() == taken
    # A new owner starts a new time.
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE G", "bob")
    assert await read() > taken
    await engine.dispose()


@pytest.mark.parametrize("write", ["take", "release", "state"])
async def test_a_write_that_names_another_owner_changes_nothing(
    settings_kratos: Settings, write: str
) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE H", "alice")
    async with maker() as db:
        press = {
            "take": lambda: assign_svc.set_assignment(db, "ET RULE H", "bob", owners={None, "bob"}),
            "release": lambda: assign_svc.clear_assignment(db, "ET RULE H", owners={None, "bob"}),
            "state": lambda: assign_svc.set_state(db, "ET RULE H", "done", "bob", owners={"bob"}),
        }[write]
        with pytest.raises(assign_svc.OwnerDiffersError) as refused:
            await press()
    assert refused.value.record is not None
    assert refused.value.record["owner"] == "alice"
    async with maker() as db:
        recs = await assign_svc.assignments_for_rules(db, ["ET RULE H"])
    assert _marks(recs["ET RULE H"]) == {"owner": "alice", "state": "owned", "state_by": None}
    await engine.dispose()


@pytest.mark.parametrize("write", ["release", "state"])
async def test_a_colleague_who_takes_the_rule_between_the_read_and_the_write_keeps_it(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch, write: str
) -> None:
    """The write names the owner that it read, so a take in between ends in a refusal."""
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await assign_svc.set_assignment(db, "ET RULE I", "alice")
    present = assign_svc._present
    raced = False

    async def slow(db: Any, rule: str, owners: Any) -> Any:
        nonlocal raced
        record = await present(db, rule, owners)
        await db.commit()
        if not raced:
            raced = True
            async with maker() as other:
                await assign_svc.set_assignment(other, "ET RULE I", "carol")
        return record

    monkeypatch.setattr(assign_svc, "_present", slow)
    async with maker() as db:
        press = {
            "release": lambda: assign_svc.clear_assignment(db, "ET RULE I", owners={"alice"}),
            "state": lambda: assign_svc.set_state(
                db, "ET RULE I", "done", "alice", owners={"alice"}
            ),
        }[write]
        with pytest.raises(assign_svc.OwnerDiffersError):
            await press()
    assert raced
    async with maker() as db:
        recs = await assign_svc.assignments_for_rules(db, ["ET RULE I"])
    assert _marks(recs["ET RULE I"]) == {"owner": "carol", "state": "owned", "state_by": None}
    await engine.dispose()
