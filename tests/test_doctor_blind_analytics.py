"""Setup health counts the live analytics that read no data (lab round 2026-11-22, AN2).

Status showed seven live analytics "blind on the last run", four of them
critical. Setup health read "3 checks warning" and named the password, the
blocklists and the backups. No check named the gap.

Blind: the precondition query of the analytic found no document. A query
that the grid refused is a failed run, and it is no blind run.
"""

from __future__ import annotations

import inspect
from datetime import UTC, datetime, timedelta
from pathlib import Path

from soc_ai import doctor
from soc_ai.config import Settings
from soc_ai.hunting.execute import SpecRun
from soc_ai.store import analytics as analytics_store
from soc_ai.store import hunt_spec_sweeps as sweeps_svc
from soc_ai.store.db import make_engine, make_sessionmaker

from tests.test_doctor import _migrate, _settings

_DCSYNC = "identity-4662-dcsync-nonmachine"
_AUDIT = "identity-4719-audit-policy-change"
_GROUP = "identity-privileged-group-change"
_DEFENDER = "identity-defender-detection"
_RC4 = "identity-4769-rc4-service-ticket"
_DECOY = "decoy-opencanary-interaction"


async def _sweep(settings: Settings, rows: dict[str, str]) -> None:
    """One trail row per analytic: ``blind``, ``seeing`` or ``failed``."""
    now = datetime.now(UTC).replace(tzinfo=None)
    engine = make_engine(settings)
    try:
        async with make_sessionmaker(engine)() as db:
            for spec_id, state in rows.items():
                run = SpecRun(
                    spec_id,
                    "now-1h",
                    "now",
                    state == "blind",
                    0 if state == "blind" else 12,
                    0,
                    error=(
                        "precondition: ApiError(503, 'cluster_block_exception')"
                        if state == "failed"
                        else None
                    ),
                )
                db.add(
                    sweeps_svc.sweep_row(
                        spec_id=spec_id,
                        run=run,
                        hunt_id=None,
                        shadow=False,
                        since="now-1h",
                        until="now",
                        now=now - timedelta(minutes=5),
                    )
                )
            await db.commit()
    finally:
        await engine.dispose()


async def _check(tmp_path: Path, rows: dict[str, str]) -> list[doctor.CheckResult]:
    settings = _settings(tmp_path)
    await _migrate(settings)
    await _sweep(settings, rows)
    return await doctor.check_blind_analytics(settings)


async def test_a_blind_live_analytic_warns_with_the_count_titles_and_the_fix(
    tmp_path: Path,
) -> None:
    [row] = await _check(tmp_path, {_DCSYNC: "blind", _DECOY: "seeing"})
    assert row.name == "blind analytics"
    assert row.status == "WARN"
    assert row.detail == (
        '1 live analytic was blind on its last sweep: "A non-machine account requests '
        'directory replication: DCSync". The grid holds no event of the type that it reads.'
    )
    assert row.hint == (
        "Add the telemetry that each blind analytic reads, or retire the analytic. "
        "Status lists the blind analytics."
    )


async def test_the_line_names_three_titles_and_counts_the_rest(tmp_path: Path) -> None:
    [row] = await _check(
        tmp_path,
        {_DCSYNC: "blind", _AUDIT: "blind", _GROUP: "blind", _DEFENDER: "blind", _RC4: "blind"},
    )
    assert row.status == "WARN"
    assert row.detail.startswith("5 live analytics were blind on their last sweep: ")
    assert " and 2 more. The grid holds no event of the type that they read." in row.detail
    # The critical analytics come first.
    assert row.detail.count('"') == 6
    assert "RC4" not in row.detail


async def test_a_refused_query_is_no_blind_analytic(tmp_path: Path) -> None:
    """NEGATIVE CONTROL: a failed run reads no document, and it is a failed run."""
    [row] = await _check(tmp_path, {_DCSYNC: "failed", _DECOY: "seeing"})
    assert row.status == "PASS"
    assert row.detail == "every live analytic read data on its last sweep. 2 analytics checked."


async def test_a_blind_analytic_out_of_live_does_not_count(tmp_path: Path) -> None:
    """NEGATIVE CONTROL: a retired analytic runs no more. Its last row is old news."""
    settings = _settings(tmp_path)
    await _migrate(settings)
    await _sweep(settings, {_DCSYNC: "blind", _DECOY: "seeing"})
    engine = make_engine(settings)
    try:
        async with make_sessionmaker(engine)() as db:
            await analytics_store.retire_shipped(
                db,
                _DCSYNC,
                shipped_text="id: x\n",
                by="analyst",
                why="the grid has no Windows telemetry",
            )
    finally:
        await engine.dispose()
    [row] = await doctor.check_blind_analytics(settings)
    assert row.status == "PASS"


async def test_no_row_before_the_first_sweep(tmp_path: Path) -> None:
    assert await _check(tmp_path, {}) == []


async def test_no_row_on_a_store_with_no_schema(tmp_path: Path) -> None:
    """The store row names a store that is not migrated. This row adds no second FAIL."""
    assert await doctor.check_blind_analytics(_settings(tmp_path)) == []


def test_setup_health_runs_the_check() -> None:
    """The preflight route reads run_doctor, so the row reaches Setup health."""
    source = inspect.getsource(doctor.run_doctor)
    assert "check_blind_analytics(settings)" in source
