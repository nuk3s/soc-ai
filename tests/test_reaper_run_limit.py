"""The reaper waits for the run limit of an investigation (review 3, R16c).

Review 3, R16c: with ``investigation_run_timeout_s=3600`` the periodic
reaper marked a 31-minute-old live investigation ``error`` at the reaper age
of 30 minutes. The reaper now waits for the run limit plus a margin when
that is longer. The defaults keep the age of 30 minutes.

The data is synthetic.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from soc_ai.config import Settings
from soc_ai.main import investigation_reap_minutes
from soc_ai.store import auth as auth_svc
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker, run_migrations
from soc_ai.store.models import Investigation

from tests.test_main_scheduler import _run_reaper_once


def test_the_defaults_keep_the_age_of_thirty_minutes(settings_kratos: Settings) -> None:
    assert settings_kratos.investigation_run_timeout_s == 900
    assert investigation_reap_minutes(settings_kratos) == 30


def test_a_long_run_limit_moves_the_age(settings_kratos: Settings) -> None:
    long = settings_kratos.model_copy(update={"investigation_run_timeout_s": 3600})
    assert investigation_reap_minutes(long) == 65
    odd = settings_kratos.model_copy(update={"investigation_run_timeout_s": 3601})
    assert investigation_reap_minutes(odd) == 66


async def _row(maker: object, minutes: int) -> str:
    async with maker() as db:  # type: ignore[operator]
        inv = await inv_svc.create(db, alert_es_id=f"ev-age-{minutes}", started_by="t")
        inv.created_at = auth_svc.utcnow() - timedelta(minutes=minutes)
        await db.commit()
        return str(inv.id)


async def _status(maker: object, inv_id: str) -> str:
    async with maker() as db:  # type: ignore[operator]
        row = await db.get(Investigation, inv_id)
        assert row is not None
        return str(row.status)


@pytest.mark.asyncio
async def test_the_reaper_spares_a_run_inside_a_long_run_limit(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = settings_kratos.model_copy(update={"investigation_run_timeout_s": 3600})
    engine = make_engine(settings)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    live = await _row(maker, 31)
    stale = await _row(maker, 70)

    await _run_reaper_once(monkeypatch, maker, settings)

    assert await _status(maker, live) == "running"
    assert await _status(maker, stale) == "error"
    await engine.dispose()


@pytest.mark.asyncio
async def test_control_the_default_reaper_marks_a_run_past_thirty_minutes(
    settings_kratos: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = make_engine(settings_kratos)
    await run_migrations(engine)
    maker = make_sessionmaker(engine)
    old = await _row(maker, 31)

    await _run_reaper_once(monkeypatch, maker, settings_kratos)

    assert await _status(maker, old) == "error"
    await engine.dispose()
