"""The evidence readers keep archived investigations (plan decision 23, risk 11).

Archive takes a record out of Needs you and out of the default lists. It
changes no verdict, no outcome count and no campaign membership. A wrong
``not_archived`` in an evidence reader would change later verdicts with no
visible sign, so each reader has its own test here. Each test reads the
reader before and after the archive of the evidence: the answer is the same.

The readers of decision 23:

* ``prior_outcomes`` and the verdict counts (``verdict_counts_by_rule``):
  lane A pinned both in ``tests/test_archive_store.py``
  (``test_the_evidence_readers_of_the_store_keep_the_archived_runs``). This
  module does not test them again.
* ``earlier_verdicts``: the verdicts of this rule on this pair.
* the rule prior: ``rule_prior.model_backed_runs``, the runs that teach it.
* ``superseded_sql``: a newer run that is archived still replaces the older run.
* the campaign engine: a rebuild keeps an archived investigation as a member.

The data is synthetic: placeholder addresses, names and rule names.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from soc_ai.campaigns import service as campaign_svc
from soc_ai.config import Settings
from soc_ai.store import archive as archive_store
from soc_ai.store import investigations as inv_svc
from soc_ai.store import rule_prior
from soc_ai.store.auth import utcnow
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import CampaignMember, Investigation
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_campaign_facts import OUTSIDE, RULE, seed_hosts, seed_run
from tests.test_campaign_needs_you import _escalate

Maker = async_sessionmaker[AsyncSession]
SRC = "192.0.2.50"


@pytest.fixture
async def maker(settings_kratos: Settings) -> AsyncIterator[Maker]:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def _archive(maker: Maker, ids: list[str]) -> None:
    async with maker() as db:
        written = await archive_store.archive(
            db, Investigation, ids, by="casey", reason="old_no_action", press_id=9
        )
    assert sorted(written) == sorted(ids)


async def test_earlier_verdicts_read_an_archived_investigation(maker: Maker) -> None:
    async with maker() as db:
        ids = [
            await seed_run(
                db,
                f"alert-e{n}",
                src=SRC,
                dst=OUTSIDE,
                verdict="false_positive",
                event_hours_ago=48 + n,
            )
            for n in range(2)
        ]

    async def read() -> inv_svc.EarlierVerdicts:
        async with maker() as db:
            found = await inv_svc.earlier_verdicts(
                db,
                rule_name=RULE,
                src_ip=SRC,
                dest_ip=OUTSIDE,
                alert_es_id="alert-new",
                alert_at=utcnow(),
                window_days=30,
                limit=10,
            )
        assert found is not None
        return found

    before = await read()
    await _archive(maker, ids)
    after = await read()
    assert after.counts == before.counts == {"false_positive": 2}
    assert [v.id for v in after.newest] == [v.id for v in before.newest]


async def test_the_rule_prior_learns_from_an_archived_investigation(maker: Maker) -> None:
    async with maker() as db:
        ids = [
            await seed_run(db, f"alert-r{n}", src=SRC, dst=OUTSIDE, verdict="false_positive")
            for n in range(3)
        ]
    since = utcnow() - timedelta(days=30)

    async def read() -> list[str]:
        async with maker() as db:
            return sorted(r.id for r in await rule_prior.model_backed_runs(db, RULE, since=since))

    before = await read()
    assert set(ids) <= set(before)
    await _archive(maker, ids)
    assert await read() == before


async def test_an_archived_newer_run_still_supersedes_the_older_run(maker: Maker) -> None:
    async with maker() as db:
        older = await seed_run(db, "alert-s1", src=SRC, dst=OUTSIDE, created_minutes_ago=60)
        # A Re-run of the same alert: a newer run of the same group.
        newer = await seed_run(db, "alert-s1", src=SRC, dst=OUTSIDE, created_minutes_ago=5)

    async def superseded() -> set[str]:
        async with maker() as db:
            rows = await db.scalars(
                select(Investigation.id).where(
                    Investigation.id.in_([older, newer]), inv_svc.superseded_sql()
                )
            )
            return set(rows.all())

    before = await superseded()
    assert before == {older}
    await _archive(maker, [newer])
    assert await superseded() == before


async def test_the_campaign_engine_keeps_an_archived_member(maker: Maker) -> None:
    async with maker() as db:
        await seed_hosts(db)
        ids = [
            await seed_run(
                db, f"alert-c{n}", event_hours_ago=5 - n, report=_escalate(f"alert-c{n}")
            )
            for n in range(3)
        ]
        await campaign_svc.rebuild(db)

    async def members() -> list[str]:
        async with maker() as db:
            rows = await db.scalars(select(CampaignMember.run_id))
            return sorted(rows.all())

    before = await members()
    assert set(ids) <= set(before)
    await _archive(maker, ids[:2])
    async with maker() as db:
        await campaign_svc.rebuild(db)
    assert await members() == before
