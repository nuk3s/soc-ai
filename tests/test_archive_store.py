"""The archive state of investigations, hunts, leads and campaigns (migration 0080).

The store writes and the read rules of :mod:`soc_ai.store.archive`, and the
readers of lane A that take the rule: the investigations list and the
needs-you rule of a needs-more-info verdict, the hunt list, the lead rule of
Needs you, and the waiting campaigns.

Two races run on PostgreSQL too (the module is in ``POSTGRES_MODULES``):

- C2: two archive presses with shared ids archive each id once.
- C3: an archive and a restore race, and each row ends whole: the four
  columns are all set or all empty.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import Settings
from soc_ai.store import archive as archive_store
from soc_ai.store import hunts as hunt_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store import leads as leads_store
from soc_ai.store.auth import utcnow
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Campaign, Hunt, Investigation, Lead
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

Maker = async_sessionmaker[AsyncSession]


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[Maker]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def _investigations(maker: Maker, n: int, *, verdict: str = "false_positive") -> list[str]:
    ids = []
    async with maker() as db:
        for i in range(n):
            inv = await inv_svc.create(
                db, alert_es_id=f"alert-{i}", started_by="seed", rule_name=f"ET RULE {i}"
            )
            ids.append(inv.id)
        await db.execute(
            update(Investigation)
            .where(Investigation.id.in_(ids))
            .values(status="complete", verdict=verdict)
        )
        await db.commit()
    return ids


async def _campaign(maker: Maker, *, last_event_days_ago: int = 2) -> int:
    now = utcnow()
    async with maker() as db:
        row = Campaign(
            status="active",
            seed_run_id="seed-1",
            title="actor-a against web-1",
            bottom_line="a",
            first_event=now - timedelta(days=10),
            last_event=now - timedelta(days=last_event_days_ago),
            member_count=1,
            detail={},
            built_at=now,
        )
        db.add(row)
        await db.commit()
        return int(row.id)


async def _state(maker: Maker, model: Any, ids: list[Any]) -> list[tuple[Any, ...]]:
    async with maker() as db:
        rows = await db.execute(
            select(
                model.id,
                model.archived_at,
                model.archived_by,
                model.archive_reason,
                model.archive_press_id,
            )
            .where(model.id.in_(ids))
            .order_by(model.id)
        )
        return [tuple(r) for r in rows.all()]


async def test_archive_writes_the_four_columns_once(maker: Maker) -> None:
    ids = await _investigations(maker, 3)
    async with maker() as db:
        written = await archive_store.archive(
            db, Investigation, ids[:2], by="casey", reason="old_no_action", press_id=7
        )
    assert sorted(written) == sorted(ids[:2])
    rows = {r[0]: r for r in await _state(maker, Investigation, ids)}
    for inv_id in ids[:2]:
        _id, at, by, reason, press = rows[inv_id]
        assert at is not None
        assert (by, reason, press) == ("casey", "old_no_action", 7)
    assert rows[ids[2]][1:] == (None, None, None, None)
    # A second archive of the same ids writes nothing.
    async with maker() as db:
        again = await archive_store.archive(
            db, Investigation, ids, by="other", reason="dup", press_id=8
        )
    assert again == [ids[2]]
    rows = {r[0]: r for r in await _state(maker, Investigation, ids)}
    assert rows[ids[0]][2:] == ("casey", "old_no_action", 7)


async def test_restore_by_press_restores_only_that_press(maker: Maker) -> None:
    ids = await _investigations(maker, 4)
    async with maker() as db:
        await archive_store.archive(db, Investigation, ids[:2], by="a", reason="r", press_id=1)
    async with maker() as db:
        await archive_store.archive(db, Investigation, ids[2:], by="a", reason="r", press_id=2)
    async with maker() as db:
        back = await archive_store.restore(db, Investigation, press_id=1, by="a")
    assert sorted(back) == sorted(ids[:2])
    async with maker() as db:
        # The ids of press 2 with the press of 1: nothing comes back.
        assert await archive_store.restore(db, Investigation, ids=ids[2:], press_id=1, by="a") == []
    async with maker() as db:
        assert sorted(await archive_store.restore(db, Investigation, ids=ids, by="a")) == sorted(
            ids[2:]
        )
    with pytest.raises(ValueError):
        async with maker() as db:
            await archive_store.restore(db, Investigation, by="a")


async def test_the_numeric_ids_of_leads_and_campaigns(maker: Maker) -> None:
    async with maker() as db:
        lead = Lead(status="open", shadow=False)
        db.add(lead)
        await db.commit()
        lead_id, updated = int(lead.id), lead.updated_at
    async with maker() as db:
        written = await archive_store.archive(
            db, Lead, [str(lead_id), "x", "9" * 40, str(lead_id)], by="a", reason="r", press_id=1
        )
    assert written == [lead_id]
    async with maker() as db:
        row = await db.get(Lead, lead_id)
        assert row is not None
        # An archive is no change of the lead.
        assert row.updated_at == updated
    assert archive_store.ids_for(Campaign, ["12", "a", "", "12", " 3 "]) == [12, 3]


async def test_the_read_rules_of_each_list(maker: Maker) -> None:
    live, gone = await _investigations(maker, 2)
    async with maker() as db:
        await archive_store.archive(db, Investigation, [gone], by="a", reason="r", press_id=1)
        page = await inv_svc.query_page(db)
        assert [r.id for r in page.rows] == [live]
        assert page.total == 1
        assert page.total_all == 2
        only = await inv_svc.query_page(db, archived="only")
        assert [r.id for r in only.rows] == [gone]
        both = await inv_svc.query_page(db, archived="include")
        assert sorted(r.id for r in both.rows) == sorted([live, gone])
        recent = await inv_svc.list_recent(db)
        assert [r.id for r in recent] == [live]
        assert [r.id for r in await inv_svc.list_recent(db, archived="only")] == [gone]

    async with maker() as db:
        h1 = await hunt_svc.create(db, objective="hunt one", started_by="a")
        h2 = await hunt_svc.create(db, objective="hunt two", started_by="a")
        h1_id, h2_id = h1.id, h2.id
    async with maker() as db:
        await archive_store.archive(db, Hunt, [h2_id], by="a", reason="r", press_id=2)
        assert [h.id for h in await hunt_svc.list_recent(db)] == [h1_id]
        assert [h.id for h in await hunt_svc.list_recent(db, archived="only")] == [h2_id]
        assert len(await hunt_svc.list_recent(db, archived="include")) == 2
    with pytest.raises(ValueError):
        archive_store.archived_cond(Investigation, "sometimes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        archive_store.not_archived(object)


async def test_an_archived_needs_more_info_run_waits_on_nobody(maker: Maker) -> None:
    keep, gone = await _investigations(maker, 2, verdict="needs_more_info")
    async with maker() as db:
        await archive_store.archive(db, Investigation, [gone], by="a", reason="r", press_id=1)
        page = await inv_svc.query_page(db, needs_you_ids=[], archived="include")
        assert [r.id for r in page.rows] == [keep]
        assert await inv_svc.waits_unsettled(db, keep)
        assert not await inv_svc.waits_unsettled(db, gone)
    async with maker() as db:
        await archive_store.restore(db, Investigation, ids=[gone], by="a")
        assert await inv_svc.waits_unsettled(db, gone)


async def test_an_archived_lead_leaves_needs_you_and_returns_on_a_join(maker: Maker) -> None:
    from soc_ai.hunting import leads as hunting_leads
    from soc_ai.store.models import EntityObservation

    async with maker() as db:
        lead = Lead(status="open", shadow=False)
        db.add(lead)
        await db.commit()
        lead_id = int(lead.id)

    async def waiting() -> list[int]:
        async with maker() as db:
            rows = await db.scalars(
                select(Lead.id)
                .outerjoin(Hunt, Hunt.id == Lead.hunt_id)
                .where(leads_store.needs_decision_clause(auto_hunt=False))
            )
            return [int(i) for i in rows.all()]

    assert await waiting() == [lead_id]
    async with maker() as db:
        await archive_store.archive(db, Lead, [lead_id], by="a", reason="r", press_id=1)
    assert await waiting() == []
    # A new observation joins the lead: the lead returns from the archive.
    async with maker() as db:
        obs = EntityObservation(
            entity_kind="host",
            entity_key="10.0.0.5",
            kind="alert",
            spec_id="alert",
            fingerprint="f-1",
        )
        db.add(obs)
        await db.commit()
        obs_id = int(obs.id)
    async with maker() as db:
        weighed = SimpleNamespace(id=obs_id, lead_id=None)
        assert await hunting_leads._join_lead(db, lead_id, [weighed])  # type: ignore[list-item]
        await db.commit()
    assert await waiting() == [lead_id]
    async with maker() as db:
        row = await db.get(Lead, lead_id)
        assert row is not None
        assert (row.archived_at, row.archived_by, row.archive_press_id) == (None, None, None)


async def test_an_archived_campaign_returns_on_a_new_event(maker: Maker) -> None:
    cid = await _campaign(maker)
    async with maker() as db:
        assert await campaign_svc.waiting_count(db) == 1
        await archive_store.archive(db, Campaign, [cid], by="a", reason="r", press_id=1)
    async with maker() as db:
        assert await campaign_svc.waiting_count(db) == 0
        assert await campaign_svc.list_campaigns(db) == []
        assert [r.id for r in await campaign_svc.list_campaigns(db, archived="only")] == [cid]
        # A rebuild with no new event keeps the archive.
        await db.execute(update(Campaign).where(Campaign.id == cid).values(title="rebuilt"))
        await db.commit()
    async with maker() as db:
        assert await campaign_svc.waiting_count(db) == 0
        # A new event after the archive brings the campaign back.
        await db.execute(
            update(Campaign)
            .where(Campaign.id == cid)
            .values(last_event=utcnow() + timedelta(minutes=1))
        )
        await db.commit()
    async with maker() as db:
        assert await campaign_svc.waiting_count(db) == 1
        assert [r.id for r in await campaign_svc.list_campaigns(db)] == [cid]
        assert await campaign_svc.list_campaigns(db, archived="only") == []
        row = await db.get(Campaign, cid)
        assert row is not None
        assert not archive_store.row_is_archived(row)
        assert archive_store.archive_state(row) is None
        # A second archive of the returned campaign writes it again.
        assert await archive_store.archive(
            db, Campaign, [cid], by="b", reason="again", press_id=2
        ) == [cid]


async def test_two_archive_presses_with_shared_ids_archive_each_id_once(maker: Maker) -> None:
    """C2: the compare-and-set UPDATE gives each id to one press."""
    ids = await _investigations(maker, 40)

    async def press(press_id: int, chosen: list[str]) -> list[str]:
        async with maker() as db:
            written = await archive_store.archive(
                db, Investigation, chosen, by=f"p{press_id}", reason="r", press_id=press_id
            )
            return [str(w) for w in written]

    a, b = await asyncio.gather(press(1, ids[:30]), press(2, ids[10:]))
    assert not set(a) & set(b)
    assert set(a) | set(b) == set(ids)
    rows = {r[0]: r for r in await _state(maker, Investigation, ids)}
    for inv_id in a:
        assert rows[inv_id][4] == 1
    for inv_id in b:
        assert rows[inv_id][4] == 2


async def test_an_archive_and_a_restore_race_and_each_row_ends_whole(maker: Maker) -> None:
    """C3: the four columns of a row are all set or all empty after the race."""
    ids = await _investigations(maker, 30)
    async with maker() as db:
        await archive_store.archive(db, Investigation, ids[::2], by="a", reason="r", press_id=1)

    async def restore() -> list[Any]:
        async with maker() as db:
            return await archive_store.restore(db, Investigation, ids=ids, by="b")

    async def archive() -> list[Any]:
        async with maker() as db:
            return await archive_store.archive(
                db, Investigation, ids, by="c", reason="again", press_id=2
            )

    for _round in range(3):
        await asyncio.gather(restore(), archive(), restore(), archive())
        for _id, at, by, reason, press in await _state(maker, Investigation, ids):
            set_cols = [at is not None, by is not None, reason is not None, press is not None]
            assert all(set_cols) or not any(set_cols), (_id, at, by, reason, press)
            if at is not None:
                assert (by, reason, press) in {("a", "r", 1), ("c", "again", 2)}

    async with maker() as db:
        total = await db.scalar(select(func.count(Investigation.id)))
    assert total == 30


async def test_the_evidence_readers_of_the_store_keep_the_archived_runs(maker: Maker) -> None:
    """The archive changes no verdict: the rule counts and the prior verdicts read it.

    Lane C owns the test of each reader of decision 23. This test holds the
    two readers of the investigations store that the archive must not touch.
    """
    ids = await _investigations(maker, 2)
    async with maker() as db:
        await db.execute(
            update(Investigation)
            .where(Investigation.id.in_(ids))
            .values(rule_name="ET SHARED RULE", src_ip="10.0.0.5", dest_ip="203.0.113.9")
        )
        await db.commit()
        before = await inv_svc.verdict_counts_by_rule(db, ["ET SHARED RULE"])
        await archive_store.archive(db, Investigation, ids, by="a", reason="r", press_id=1)
    async with maker() as db:
        after = await inv_svc.verdict_counts_by_rule(db, ["ET SHARED RULE"])
        prior = await inv_svc.prior_outcomes(
            db,
            rule_name="ET SHARED RULE",
            src_ip="10.0.0.5",
            dest_ip="203.0.113.9",
            exclude_id=None,
            window_days=30,
            limit=10,
        )
    assert after == before
    assert after["ET SHARED RULE"]["false_positive"] == 2
    assert {p.get("id") or p.get("investigation_id") for p in prior} & set(ids)
