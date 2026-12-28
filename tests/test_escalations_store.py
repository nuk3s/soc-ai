"""The escalation ledger: soc-ai's own record of which alerts are on a case.

The point of the table is that the claim and the guard are the same write. A
read-then-write check has a window, and two operators escalating overlapping
groups land in it; the unique index does not.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from soc_ai.config import Settings
from soc_ai.store import escalations as esc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import AlertEscalation
from sqlalchemy import event, inspect, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.asyncio


async def _db(settings: Settings):  # type: ignore[no-untyped-def]
    engine = make_engine(settings)
    await run_migrations(engine)
    return engine, make_sessionmaker(engine)


async def test_migration_creates_the_ledger(settings_kratos: Settings) -> None:
    engine, _maker = await _db(settings_kratos)
    async with engine.connect() as conn:
        tables = await conn.run_sync(lambda sc: inspect(sc).get_table_names())
        assert "alert_escalations" in tables
        indexes = await conn.run_sync(lambda sc: inspect(sc).get_indexes("alert_escalations"))
        by_name = {ix["name"]: ix for ix in indexes}
        assert by_name["ix_alert_escalations_alert_id"]["unique"], (
            "without the unique index the claim is a suggestion, not a guard"
        )
        # A SECOND head canary, despite the note in tests/test_hunts_store.py
        # claiming the repo keeps exactly one. Bump both when a migration lands.
        row = await conn.execute(text("SELECT version_num FROM alembic_version"))
        assert row.scalar_one() == "0085"
    await engine.dispose()


async def test_a_second_claim_on_the_same_alert_is_refused(settings_kratos: Settings) -> None:
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        claimed, already = await esc.claim(db, ["a-1", "a-2"], actor="analyst")
        assert claimed == ["a-1", "a-2"]
        assert already == []

        claimed, already = await esc.claim(db, ["a-2", "a-3"], actor="other")
        assert claimed == ["a-3"], "a-2 was already held"
        assert already == ["a-2"]


async def test_a_collision_does_not_roll_back_the_claims_beside_it(
    settings_kratos: Settings,
) -> None:
    """One taken alert in a group must not cost the operator the rest of it."""
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["held"], actor="first")
        claimed, already = await esc.claim(db, ["new-1", "held", "new-2"], actor="second")
        assert claimed == ["new-1", "new-2"]
        assert already == ["held"]
        assert set(await esc.cases_for_alerts(db, ["new-1", "new-2", "held"])) == {
            "new-1",
            "new-2",
            "held",
        }


async def test_a_claim_answers_in_the_order_of_its_caller(settings_kratos: Settings) -> None:
    """The store takes the alerts in the order of their ids. The answer does not show that."""
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["c", "a"], actor="first")
        assert await esc.claim(db, ["d", "c", "b", "a"], actor="second") == (["d", "b"], ["c", "a"])


async def test_a_claim_and_a_takeover_write_in_the_order_of_the_alert_ids(
    settings_kratos: Settings,
) -> None:
    """Two presses that write the same alerts in two orders wait for each other on PostgreSQL."""
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["c", "a", "b"], actor="first")
        by_row = await db.scalars(select(AlertEscalation.alert_id).order_by(AlertEscalation.id))
        assert by_row.all() == ["a", "b", "c"]
        await esc.end_press(db, ["a", "b", "c"])
        read = await esc.open_claims(db, ["a", "b", "c"], now=_now())

    names = {claim.row_id: alert_id for alert_id, claim in read.items()}
    updated: list[str] = []

    def note(_conn: Any, _cur: Any, statement: str, params: Any, *_more: Any) -> None:
        if statement.startswith("UPDATE alert_escalations"):
            updated.extend(names[p] for p in params if isinstance(p, int))

    event.listen(engine.sync_engine, "before_cursor_execute", note)
    async with maker() as db:
        stale = {alert_id: read[alert_id] for alert_id in ("c", "a", "b")}
        taken, lost = await esc.retake_settled(db, stale, actor="second", now=_now())
    assert (taken, lost) == (["c", "a", "b"], [])
    assert updated == ["a", "b", "c"]


async def test_one_read_gives_the_cases_and_the_open_claims(settings_kratos: Settings) -> None:
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1", "a-2"], actor="first")
        await esc.record_case(db, "a-1", "case-1")
        now = _now()
        cases, claims = await esc.read_claims(db, ["a-1", "a-2", "never"], now=now)
        assert cases == {"a-1": "case-1", "a-2": None}
        assert claims == await esc.open_claims(db, ["a-1", "a-2", "never"], now=now)
        assert set(claims) == {"a-2"}
        assert await esc.read_claims(db, [], now=now) == ({}, {})


async def test_two_concurrent_claims_split_the_alerts_between_them(
    settings_kratos: Settings,
) -> None:
    """Two operators escalating overlapping groups at once. Every alert goes to
    exactly one of them, so the overlap opens one case, not two."""
    _engine, maker = await _db(settings_kratos)
    overlap = [f"ev-{i}" for i in range(6)]

    async def press(actor: str) -> list[str]:
        async with maker() as db:
            claimed, _already = await esc.claim(db, overlap, actor=actor)
            return claimed

    first, second = await asyncio.gather(press("analyst-a"), press("analyst-b"))

    assert sorted(first + second) == overlap
    assert not set(first) & set(second), "the same alert was claimed twice"


async def test_the_case_id_is_written_onto_the_claim(settings_kratos: Settings) -> None:
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1"], actor="analyst")
        assert await esc.cases_for_alerts(db, ["a-1"]) == {"a-1": None}
        assert esc.unresolved({"a-1": None}) == ["a-1"]

        await esc.record_case(db, "a-1", "case-7")
        assert await esc.cases_for_alerts(db, ["a-1"]) == {"a-1": "case-7"}
        assert esc.unresolved({"a-1": "case-7"}) == []


async def test_the_first_case_an_alert_reached_is_the_one_kept(
    settings_kratos: Settings,
) -> None:
    """A skip is justified by a case that exists. Letting a later write move the
    answer would make the ledger point at whichever duplicate landed last."""
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1"], actor="analyst")
        await esc.record_case(db, "a-1", "case-first")
        await esc.record_case(db, "a-1", "case-second")
        assert await esc.cases_for_alerts(db, ["a-1"]) == {"a-1": "case-first"}


async def test_recording_a_case_for_an_unclaimed_alert_does_nothing(
    settings_kratos: Settings,
) -> None:
    """Negative control. ``record_case`` resolves a claim; it must never be a
    back door that inserts one, or a caller could mark an alert escalated
    without ever having reserved it."""
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.record_case(db, "never-claimed", "case-9")
        assert await esc.cases_for_alerts(db, ["never-claimed"]) == {}


async def test_the_ledger_offers_no_way_to_record_a_case_without_claiming_it(
    settings_kratos: Settings,
) -> None:
    """The single-alert escalate used to record its case here after the fact,
    which is a report rather than a reservation: it could not collide with a
    group escalate opening a case for the same alert in the same instant. Both
    paths claim first now, and the helper that let one of them skip that is
    gone, so the next escalate path cannot quietly be written the old way."""
    assert not hasattr(esc, "remember")


async def test_releasing_a_claim_frees_the_alert_to_be_escalated(
    settings_kratos: Settings,
) -> None:
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1", "a-2"], actor="analyst")
        await esc.release(db, ["a-1"])
        assert await esc.cases_for_alerts(db, ["a-1", "a-2"]) == {"a-2": None}
        claimed, already = await esc.claim(db, ["a-1"], actor="analyst")
        assert claimed == ["a-1"]
        assert already == []


# ---------------------------------------------------------------------------
# stranded(): the only reader here that is not keyed by a list of alert ids.
#
# Every other reader takes the ids the caller already has, which is what the
# press path needs and no use at all for "what is this table holding". So a
# claim that never got its answer could only be found by opening the database,
# while it went on refusing every escalate of its alert.


def _utc_now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


async def _age(maker, alert_id: str, *, minutes: int) -> None:  # type: ignore[no-untyped-def]
    """Backdate a claim, since ``claim`` always stamps it now."""
    # Through the ORM, so the stamp has the store's naive UTC shape on both dialects.
    aged = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=minutes)
    async with maker() as db:
        await db.execute(
            update(AlertEscalation)
            .where(AlertEscalation.alert_id == alert_id)
            .values(created_at=aged)
        )
        await db.commit()


async def test_a_claim_that_never_got_an_answer_can_be_found(settings_kratos: Settings) -> None:
    """The whole defect. Reconciliation is lazy and press-scoped, so a claim
    whose alert has left the queue is permanent — and it was invisible."""
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-stuck"], actor="analyst")
    await _age(maker, "a-stuck", minutes=90)

    async with maker() as db:
        rows, total = await esc.stranded(db, now=datetime.now(UTC).replace(tzinfo=None))
    assert [r.alert_id for r in rows] == ["a-stuck"]
    assert (total, rows[0].escalated_by) == (1, "analyst")


async def test_a_settled_or_fresh_claim_is_not_stranded(settings_kratos: Settings) -> None:
    """NEGATIVE CONTROL, and it is two controls, not one.

    A claim that reached a case is a working escalate. A claim taken seconds
    ago is a request in flight — the ledger is deliberately claim-first, so
    reporting those would call the healthy path broken on every press, which is
    the fastest way to make the panel ignorable.
    """
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-settled", "a-fresh"], actor="analyst")
        await esc.record_case(db, "a-settled", "case-1")
    # Old enough to be stranded if it were still open. It is not.
    await _age(maker, "a-settled", minutes=90)

    async with maker() as db:
        rows, total = await esc.stranded(db, now=datetime.now(UTC).replace(tzinfo=None))
    assert (rows, total) == ([], 0)


async def test_a_young_claim_whose_press_got_no_answer_is_stranded_at_once(
    settings_kratos: Settings,
) -> None:
    """Panel of 1.6.2, F10. The store knows at once that a lost create has no
    answer, and Status said "Nothing is waiting." for 15 minutes.

    The controls: a claim whose press still works on its create has a title
    and no end, and a claim whose press ended with a known result has an end
    and no title. Neither one is stranded before the settling window.
    """
    _engine, maker = await _db(settings_kratos)
    ids = ["a-lost", "a-working", "a-known"]
    async with maker() as db:
        await esc.claim(db, ids, actor="analyst")
        await esc.start_create(db, ["a-working"], title="T", taken_at=_utc_now())
        await esc.hold_no_answer(db, "a-lost", title="T")
        await esc.end_press(db, ["a-known"])
    for alert_id in ids:
        await _age(maker, alert_id, minutes=2)

    async with maker() as db:
        rows, total = await esc.stranded(db, now=_utc_now())
    assert ([r.alert_id for r in rows], total) == (["a-lost"], 1)


async def test_the_oldest_stranded_claims_come_first(settings_kratos: Settings) -> None:
    """Oldest first, because a stranded claim does not improve with age.

    Newest-first would put the claims most likely to still resolve on their own
    at the top of a capped list, and push the alert that has been unescalatable
    longest off the bottom.
    """
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-recent", "a-ancient", "a-middle"], actor="analyst")
    await _age(maker, "a-recent", minutes=30)
    await _age(maker, "a-middle", minutes=600)
    await _age(maker, "a-ancient", minutes=6000)

    async with maker() as db:
        rows, _total = await esc.stranded(db, now=datetime.now(UTC).replace(tzinfo=None))
    assert [r.alert_id for r in rows] == ["a-ancient", "a-middle", "a-recent"]


async def test_the_stranded_count_is_the_whole_set_not_the_page(
    settings_kratos: Settings,
) -> None:
    """The cap is silent unless the total is counted separately.

    ``len(rows)`` as the total is the same under-report the surface exists to
    end: a ledger holding two hundred stuck claims would report the size of the
    list that fitted on screen and read as a small, manageable problem.
    """
    _engine, maker = await _db(settings_kratos)
    ids = [f"a-{i:03d}" for i in range(12)]
    async with maker() as db:
        await esc.claim(db, ids, actor="analyst")
    for alert_id in ids:
        await _age(maker, alert_id, minutes=90)

    async with maker() as db:
        rows, total = await esc.stranded(db, now=datetime.now(UTC).replace(tzinfo=None), limit=5)
    assert len(rows) == 5
    assert total == 12, "the total must count the whole set, not the page"


async def test_empty_input_touches_nothing(settings_kratos: Settings) -> None:
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        assert await esc.claim(db, [], actor="analyst") == ([], [])
        assert await esc.claim(db, ["", ""], actor="analyst") == ([], [])
        assert await esc.cases_for_alerts(db, []) == {}
        await esc.release(db, [])


# ─────────────────────────────────────────────────────────────────────────────
# A claim in flight (cloud review 3, Q6). A second press released the claim of
# a press that was still opening its case, and Security Onion got two cases.
# ─────────────────────────────────────────────────────────────────────────────


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


async def test_a_fresh_claim_is_in_flight_until_its_press_ends(settings_kratos: Settings) -> None:
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1", "a-2"], actor="analyst")
        await esc.record_case(db, "a-2", "case-2")
        claims = await esc.open_claims(db, ["a-1", "a-2"], now=_now())
        assert set(claims) == {"a-1"}, "a claim with its case id is not open"
        assert claims["a-1"].in_flight

        await esc.end_press(db, ["a-1", "a-2"])
        claims = await esc.open_claims(db, ["a-1"], now=_now())
        assert not claims["a-1"].in_flight
        # The case id stays, and the claim with a case id gets no end.
        assert await esc.cases_for_alerts(db, ["a-2"]) == {"a-2": "case-2"}
        row = await esc.get_claim(db, "a-2")
        assert row is not None
        assert row.press_ended_at is None


async def test_a_claim_of_a_press_that_died_leaves_the_flight_after_the_settling_window(
    settings_kratos: Settings,
) -> None:
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1"], actor="died")
    await _age(maker, "a-1", minutes=14)
    async with maker() as db:
        assert (await esc.open_claims(db, ["a-1"], now=_now()))["a-1"].in_flight
    await _age(maker, "a-1", minutes=16)
    async with maker() as db:
        assert not (await esc.open_claims(db, ["a-1"], now=_now()))["a-1"].in_flight


async def test_a_claim_in_flight_cannot_be_retaken(settings_kratos: Settings) -> None:
    """NEGATIVE CONTROL. The takeover repeats the test of a settled claim in
    its WHERE clause, so a claim read as settled that is in flight again by
    the time of the write stays with its press."""
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1"], actor="first")
        read = await esc.open_claims(db, ["a-1"], now=_now())
        stale = {"a-1": esc.OpenClaim(row_id=read["a-1"].row_id, in_flight=False)}
        assert await esc.retake_settled(db, stale, actor="second", now=_now()) == ([], ["a-1"])
        row = await esc.get_claim(db, "a-1")
        assert row is not None
        assert row.escalated_by == "first"


async def test_two_concurrent_takeovers_of_a_settled_claim_have_one_winner(
    settings_kratos: Settings,
) -> None:
    """Both presses read the same settled claim. One UPDATE wins, and the
    other matches no row, so one press opens the case."""
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1"], actor="earlier")
        await esc.end_press(db, ["a-1"])
        read = await esc.open_claims(db, ["a-1"], now=_now())

    async def press(actor: str) -> list[str]:
        async with maker() as db:
            taken, _lost = await esc.retake_settled(db, read, actor=actor, now=_now())
            return taken

    first, second = await asyncio.gather(press("analyst-a"), press("analyst-b"))

    assert sorted(first + second) == ["a-1"], "both presses took the same claim"
    async with maker() as db:
        claims = await esc.open_claims(db, ["a-1"], now=_now())
        assert claims["a-1"].in_flight, "the winner's claim is in flight again"
        assert claims["a-1"].row_id == read["a-1"].row_id


async def test_a_release_by_row_keeps_a_claim_taken_over_after_the_read(
    settings_kratos: Settings,
) -> None:
    """The one-claim check reads an old claim, then reads the grid. A press
    that took the claim over in that time made it young again, so the
    release by row matches nothing and the claim stays in flight."""
    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1", "a-2"], actor="earlier")
    await _age(maker, "a-1", minutes=16)
    await _age(maker, "a-2", minutes=16)
    async with maker() as db:
        read = await esc.open_claims(db, ["a-1", "a-2"], now=_now())
        await esc.retake_settled(db, {"a-1": read["a-1"]}, actor="press", now=_now())

        assert await esc.release_settled(db, read["a-1"].row_id, now=_now()) is False
        assert (await esc.open_claims(db, ["a-1"], now=_now()))["a-1"].in_flight
        assert await esc.release_settled(db, read["a-2"].row_id, now=_now()) is True
        assert await esc.cases_for_alerts(db, ["a-1", "a-2"]) == {"a-1": None}


# Review 2026-12-22, ESC-3. A restart after the claim and before the create
# left a claim in flight that no press owned. For 15 minutes each Escalate of
# the alert waited and opened no case. At the start of the app no press is
# alive, so the start ends the press of each claim with no case id.


async def test_the_start_of_the_app_ends_the_press_of_each_open_claim(
    settings_kratos: Settings,
) -> None:
    from soc_ai.main import _reap_orphans_at_startup

    _engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-open", "a-case", "a-ended"], actor="analyst")
        await esc.record_case(db, "a-case", "case-1")
        await esc.end_press(db, ["a-ended"])
        ended_at = (await esc.get_claim(db, "a-ended")).press_ended_at  # type: ignore[union-attr]
        assert (await esc.open_claims(db, ["a-open"], now=_now()))["a-open"].in_flight

    await _reap_orphans_at_startup(maker)

    async with maker() as db:
        claims = await esc.open_claims(db, ["a-open", "a-case", "a-ended"], now=_now())
        assert claims["a-open"].in_flight is False, "the claim of a dead press stays in flight"
        # The negative controls: a case id stays, and an earlier end keeps its time.
        assert "a-case" not in claims
        assert (await esc.get_claim(db, "a-case")).case_id == "case-1"  # type: ignore[union-attr]
        assert (await esc.get_claim(db, "a-ended")).press_ended_at == ended_at  # type: ignore[union-attr]


# Audit 2026-12-22, S-escalate-3. The press writes the title of its case on
# the claim before the create leaves.


async def test_a_create_starts_only_on_the_claim_of_its_own_press(
    settings_kratos: Settings,
) -> None:
    """The creates of a group wait for each other, so another press can take a
    claim over before its create leaves. The first press then sends none."""
    _engine, maker = await _db(settings_kratos)
    first_taken_at = _now() - timedelta(minutes=20)
    async with maker() as db:
        await esc.claim(db, ["a-1"], actor="first")
    await _age(maker, "a-1", minutes=20)
    async with maker() as db:
        read = await esc.open_claims(db, ["a-1"], now=_now())
        assert await esc.retake_settled(db, read, actor="second", now=_now()) == (["a-1"], [])

        assert await esc.start_create(db, ["a-1"], title="T", taken_at=first_taken_at) == []
        assert await esc.start_create(db, ["a-1"], title="T", taken_at=_now()) == ["a-1"]
        live = (await esc.open_claims(db, ["a-1"], now=_now()))["a-1"]
        assert (live.in_flight, live.no_answer) == (True, False)


async def test_the_claim_time_counts_from_the_create(settings_kratos: Settings) -> None:
    _engine, maker = await _db(settings_kratos)
    taken_at = _now() - timedelta(minutes=14)
    async with maker() as db:
        await esc.claim(db, ["a-1"], actor="group")
    await _age(maker, "a-1", minutes=14)
    async with maker() as db:
        assert await esc.start_create(db, ["a-1"], title="T", taken_at=taken_at) == ["a-1"]
        claimed_at = (await esc.open_claims(db, ["a-1"], now=_now()))["a-1"].claimed_at
        assert claimed_at is not None
        assert _now() - claimed_at < timedelta(minutes=1)


# ── a store that is busy with the writes of other presses (L-11) ────────────


def _lock(monkeypatch: pytest.MonkeyPatch, *, commits: int) -> list[int]:
    """The next ``commits`` commits fail as SQLite does when another write holds the lock."""
    real, tried = AsyncSession.commit, [0]

    async def commit(self: AsyncSession) -> None:
        tried[0] += 1
        if tried[0] <= commits:
            raise OperationalError("COMMIT", {}, Exception("database is locked"))
        await real(self)

    monkeypatch.setattr(AsyncSession, "commit", commit)
    monkeypatch.setattr(esc, "CLAIM_RETRY_WAIT_S", 0.0, raising=False)
    return tried


async def test_a_locked_store_gets_a_new_try_of_the_whole_claim(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, maker = await _db(settings_kratos)
    async with maker() as db:
        await esc.claim(db, ["a-1"], actor="other")
    tried = _lock(monkeypatch, commits=1)
    async with maker() as db:
        claimed, already = await esc.claim(db, ["a-1", "a-2", "a-3"], actor="analyst")
    assert (claimed, already, tried[0]) == (["a-2", "a-3"], ["a-1"], 2)
    async with maker() as db:
        rows = (await db.scalars(select(AlertEscalation))).all()
    assert sorted((r.alert_id, r.escalated_by) for r in rows) == [
        ("a-1", "other"),
        ("a-2", "analyst"),
        ("a-3", "analyst"),
    ]
    await engine.dispose()


async def test_a_store_that_stays_locked_claims_nothing(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, maker = await _db(settings_kratos)
    with monkeypatch.context() as patched:
        tried = _lock(patched, commits=99)
        async with maker() as db:
            with pytest.raises(OperationalError):
                await esc.claim(db, ["a-1"], actor="analyst")
        assert tried[0] == esc.CLAIM_ATTEMPTS
    async with maker() as db:
        assert await esc.cases_for_alerts(db, ["a-1"]) == {}
        assert await esc.claim(db, ["a-1"], actor="analyst") == (["a-1"], [])
    await engine.dispose()
