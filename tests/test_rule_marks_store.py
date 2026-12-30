"""The store of the names on an Alerts row, on SQLite and on PostgreSQL (F6, migration 0084).

The module is in ``POSTGRES_MODULES``: the upsert that keeps the newest act,
the window function of the read and the end of a delete mark differ by dialect.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import datetime, timedelta

import pytest
from soc_ai.config import Settings
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_marks
from soc_ai.store.auth import utcnow
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Investigation, RuleMark
from soc_ai.store.rule_marks import RuleNames
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

RULE = "ET POLICY curl User-Agent Outbound"
Maker = async_sessionmaker[AsyncSession]


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[Maker]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def _seed(db: AsyncSession, alert_id: str, at: datetime) -> Investigation:
    inv = await inv_svc.create(db, alert_es_id=alert_id, started_by="t", rule_name=RULE)
    inv.event_at, inv.status, inv.verdict = at, "complete", "true_positive"
    await db.commit()
    return inv


async def test_the_newest_act_stays_and_the_window_reads_the_time_of_the_alert(
    maker: Maker,
) -> None:
    now = utcnow()
    old = now - timedelta(hours=30)
    for by, alert, event_at, marked_at in (
        ("analyst-2", "alert-1", now, now),
        # A slower press writes its older act later.
        ("analyst-1", "alert-1", now, now - timedelta(seconds=5)),
        ("analyst-3", "alert-old", old, now + timedelta(seconds=5)),
    ):
        await rule_marks.note_acknowledged(
            maker, {alert: marked_at}, by=by, times={alert: event_at}, rules=RULE
        )
    async with maker() as db:
        assert await db.scalar(select(func.count(RuleMark.id))) == 2
        day = await rule_marks.names_for_rules(db, [RULE, "other"], now - timedelta(hours=24))
        week = await rule_marks.names_for_rules(db, [RULE], now - timedelta(days=7))
        past = await rule_marks.names_for_rules(
            db, [RULE], old - timedelta(hours=1), old + timedelta(hours=1)
        )
    assert day == {RULE: RuleNames(acked_by="analyst-2", acked_at=now)}
    assert (
        week == past == {RULE: RuleNames(acked_by="analyst-3", acked_at=now + timedelta(seconds=5))}
    )


async def test_an_investigation_of_the_alert_ends_the_mark_of_a_delete(maker: Maker) -> None:
    now = utcnow()
    since = now - timedelta(hours=1)
    async with maker() as db:
        inv = await _seed(db, "alert-1", now)
        await rule_marks.note_deleted(db, inv, by="admin")
        await inv_svc.delete(db, inv.id)
        await _seed(db, "alert-2", now)
        names = await rule_marks.names_for_rules(db, [RULE], since)
        deleted_at = await db.scalar(select(RuleMark.marked_at))
        assert deleted_at is not None
        assert names == {RULE: RuleNames(deleted_by="admin", deleted_at=deleted_at)}
        inv = await _seed(db, "alert-1", now)
        assert await rule_marks.names_for_rules(db, [RULE], since) == {}
        # Any investigation of the alert ends the mark, also one that started before the delete.
        inv.created_at = now - timedelta(hours=2)
        await db.commit()
        assert await rule_marks.names_for_rules(db, [RULE], since) == {}
