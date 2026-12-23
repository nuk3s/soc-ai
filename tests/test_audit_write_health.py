"""The audit writes report their own health: the logger, /health, the doctor, the schedule.

Measured on production, 2026-12-12, while the grid refused every new audit
index for the shard limit: the log held 125,843 aborted mutating writes, and
every surface an operator reads said that all was well.

- ``soc-ai doctor`` printed "PASS audit write grant" (a ``_has_privileges``
  check), "INFO audit chain: the last 24 h hold no audit record. A quiet day
  has none." and "20 passed, 4 warnings, 0 failures".
- ``GET /api/v1/health`` held es, llm, so and pcap, and no audit leg.
- The scheduled chain check read the empty window as intact.

So nothing said that auto-acknowledge and each analyst write had stopped. The
tests here reproduce that state exactly and hold each surface to a "not ok":
the grant passes, the monthly index is absent, the cluster is at its shard
limit, and the last 24 h hold no record.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from elasticsearch import AuthorizationException
from soc_ai import doctor
from soc_ai import main as _main
from soc_ai.audit.chain import GENESIS_PREV_HASH
from soc_ai.audit.logger import AuditWriteError, audit_index_name
from soc_ai.audit.write_health import (
    RECENT_FAILURE_S,
    SUSTAINED_FOR_S,
    AuditWriteHealth,
    classify_failure,
)
from soc_ai.config import Settings
from soc_ai.doctor import exit_code, run_doctor
from soc_ai.store import investigations as inv_svc
from soc_ai.store.db import make_engine, make_sessionmaker

from tests.es_doubles import _meta, shard_limit_error
from tests.test_audit_monthly_index import _chain, _event, _FullGrid, _logger, _prod_grid
from tests.test_audit_verify import _FakeES
from tests.test_audit_verify_schedule import (
    _app,
    _noop_fire,
    _patch_verify,
    _result,
    _run_iterations,
)
from tests.test_audit_verify_schedule import _settings as _loop_settings
from tests.test_doctor import (
    _by_name,
    _fake_proc,
    _fitness,
    _migrate,
    _proc_line,
    _StubAuth,
    _StubElastic,
    _touch_backup,
    _touch_fresh_feeds,
)
from tests.test_doctor import _settings as _doctor_settings

_ALIAS = "soc-ai-audit"


class _AppGrid(_FullGrid):
    """The full-grid double, with the calls the app makes at start and stop."""

    async def close(self) -> None:
        return None


def _grid_with_no_audit_index() -> _FullGrid:
    """A full grid that holds no audit index at all: no fallback is possible."""
    return _AppGrid(free_shards=0)


# ── the logger keeps the record ───────────────────────────────────────────────


async def test_failed_mutating_writes_read_failing(settings_kratos: Settings) -> None:
    """The grid refuses the index and no older index exists: each write aborts."""
    grid = _grid_with_no_audit_index()
    audit, _clock = _logger(grid, settings_kratos)
    for n in range(3):
        with pytest.raises(AuditWriteError):
            await audit.log(_event(n), mutating=True)

    health = audit.write_health
    assert health.state() == "failing"
    assert health.consecutive_failures == 3
    assert health.aborted == 3
    assert health.dropped == 0
    assert health.last_failure == "shard_limit"
    leg = health.component()
    assert leg["ok"] is False
    assert leg["kind"] == "failing"
    assert "The last 3 audit writes failed." in str(leg["detail"])
    assert "no free shard" in str(leg["detail"])
    assert "stopped 3 mutating actions" in str(leg["detail"])


async def test_a_lost_best_effort_record_counts_as_dropped(settings_kratos: Settings) -> None:
    audit, _clock = _logger(_grid_with_no_audit_index(), settings_kratos)
    await audit.log(_event(0))
    assert audit.write_health.dropped == 1
    assert audit.write_health.aborted == 0
    assert audit.write_health.state() == "failing"


async def test_the_fallback_reads_degraded_and_names_both_indices(
    settings_kratos: Settings,
) -> None:
    """The production grid with older daily indices: records land, but not in place."""
    grid, _records = _prod_grid()
    audit, _clock = _logger(grid, settings_kratos)
    await audit.log(_event(0), mutating=True)

    health = audit.write_health
    assert health.state() == "degraded"
    leg = health.component()
    assert leg["ok"] is False
    assert leg["kind"] == "fallback"
    assert "the audit index soc-ai-audit-2026.12." in str(leg["detail"])
    assert "the older index soc-ai-audit-2026.12.07." in str(leg["detail"])


async def test_a_landed_write_ends_the_series_and_the_trace_fades(
    settings_kratos: Settings,
) -> None:
    grid = _grid_with_no_audit_index()
    audit, _clock = _logger(grid, settings_kratos)
    start = datetime(2026, 12, 12, 9, 0, tzinfo=UTC)
    now = {"t": start}
    audit.write_health.clock = lambda: now["t"]
    with pytest.raises(AuditWriteError):
        await audit.log(_event(0), mutating=True)

    grid.free_shards = 1  # the operator freed a shard
    now["t"] = start + timedelta(minutes=5)
    await audit.log(_event(1), mutating=True)

    health = audit.write_health
    assert health.consecutive_failures == 0
    assert health.state() == "degraded"
    assert health.component()["kind"] == "recovered"
    now["t"] = start + timedelta(seconds=RECENT_FAILURE_S + 400)
    assert health.state() == "ok"
    assert health.component()["ok"] is True


async def test_a_write_with_no_answer_is_a_timeout(settings_kratos: Settings) -> None:
    settings = settings_kratos.model_copy(update={"webui_grid_timeout_s": 1})
    grid = _FullGrid(free_shards=1)
    grid.hang_writes_to = audit_index_name(_ALIAS, _event(0).timestamp)
    audit, _clock = _logger(grid, settings)
    with pytest.raises(AuditWriteError):
        await audit.log(_event(0), mutating=True)
    assert audit.write_health.last_failure == "timeout"


def test_the_cause_of_a_failed_write_is_stated_in_the_past() -> None:
    """Review 2026-12-12, round 3: "An audit write failed at 01:05 UTC. The grid
    has no free shard ..." beside "The audit index soc-ai-audit-2026.12 exists."."""
    record = AuditWriteHealth()
    record.note_failure("shard_limit", aborted=True)
    record.note_ok()
    detail = record.describe()
    assert "The grid had no free shard to create the audit index." in detail
    assert "has no free shard" not in detail
    unreachable = AuditWriteHealth()
    unreachable.note_failure("unreachable", aborted=True)
    assert "soc-ai could not connect to the grid." in unreachable.describe()


def test_the_count_of_one_stopped_action_reads_in_the_singular() -> None:
    """Review 2026-12-12, round 3: "soc-ai stopped 1 mutating action since it
    started, because the audit record of each one failed."."""
    one = AuditWriteHealth()
    one.note_failure("shard_limit", aborted=True)
    assert one.losses_sentence() == (
        "soc-ai stopped 1 mutating action since it started, because its audit record failed."
    )
    two = AuditWriteHealth()
    for _ in range(2):
        two.note_failure("shard_limit", aborted=True)
    assert two.losses_sentence() == (
        "soc-ai stopped 2 mutating actions since it started, because the audit record of "
        "each one failed."
    )


def test_the_failure_class_names_no_exception_text() -> None:
    assert classify_failure(shard_limit_error(), shard_limit=True) == "shard_limit"
    refused = AuthorizationException("security_exception", meta=_meta(403), body={})
    assert classify_failure(refused) == "auth"
    assert classify_failure(TimeoutError()) == "timeout"
    assert classify_failure(RuntimeError("https://user:secret@grid")) == "error"
    health = AuditWriteHealth()
    health.note_failure("error", aborted=False)
    assert "secret" not in health.describe()


# ── GET /api/v1/health carries the audit leg ──────────────────────────────────


def _health_after_writes(tmp_path: Path, grid: _FullGrid, writes: int) -> dict[str, Any]:
    """GET /api/v1/health after *writes* mutating audit writes against *grid*."""
    from fastapi.testclient import TestClient
    from soc_ai.main import create_app

    settings = _doctor_settings(tmp_path)
    with (
        patch("soc_ai.so_client.elastic.AsyncElasticsearch", return_value=grid),
        patch("soc_ai.main.make_auth", return_value=AsyncMock()),
        patch("soc_ai.main.get_settings", return_value=settings),
    ):
        app = create_app()
        with TestClient(app) as client:
            audit = app.state.audit
            for n in range(writes):
                log = functools.partial(audit.log_kind, f"s{n}", "tool_call", {}, mutating=True)
                with contextlib.suppress(AuditWriteError):
                    client.portal.call(log)  # type: ignore[union-attr]
            body: dict[str, Any] = client.get("/api/v1/health").json()
    return body


def test_the_health_route_reports_failing_audit_writes(tmp_path: Path) -> None:
    body = _health_after_writes(tmp_path, _grid_with_no_audit_index(), writes=2)
    assert set(body) >= {"es", "llm", "so", "audit"}
    leg = body["audit"]
    assert leg["ok"] is False
    assert leg["state"] == "failing"
    assert leg["kind"] == "failing"
    assert "no free shard" in leg["detail"]
    assert leg["fail_closed"] is True


@pytest.mark.parametrize("fail_closed", [True, False])
def test_the_audit_leg_names_the_fail_closed_setting(
    fail_closed: bool, settings_kratos: Settings
) -> None:
    """Review 2026-12-12, round 3: the strip said that each write stops under fail-open too.

    The leg carried no setting, so the console could not pick the sentence of
    the bell.
    """
    from soc_ai.api.webui.routes_meta import HealthComponentOut, _audit_component

    record = AuditWriteHealth()
    for _ in range(2):
        record.note_failure("shard_limit", aborted=fail_closed)
    settings = settings_kratos.model_copy(update={"audit_fail_closed": fail_closed})
    state = SimpleNamespace(audit=SimpleNamespace(write_health=record))
    leg = _audit_component(state, settings)
    assert leg is not None
    assert HealthComponentOut(**leg).model_dump()["fail_closed"] is fail_closed


def test_the_health_route_reports_the_fallback_as_not_ok(tmp_path: Path) -> None:
    grid, _records = _prod_grid()
    grid.__class__ = _AppGrid
    # The records the production grid held carry dates of 2026-12; this
    # write is stamped now, so the monthly index of now is the one refused.
    body = _health_after_writes(tmp_path, grid, writes=1)
    leg = body["audit"]
    assert leg["ok"] is False
    assert leg["state"] == "degraded"
    assert leg["kind"] == "fallback"


def test_the_health_route_reads_ok_after_a_landed_write(tmp_path: Path) -> None:
    """The negative control: a grid with room takes the write, and the leg is ok."""
    body = _health_after_writes(tmp_path, _AppGrid(free_shards=5), writes=1)
    assert body["audit"]["ok"] is True
    assert body["audit"]["state"] == "ok"
    assert "kind" not in body["audit"]


# ── the doctor, in the production state ───────────────────────────────────────


class _ProdIndices:
    """``_client.indices``: the monthly index is absent, the daily ones exist."""

    def __init__(self, *, monthly_exists: bool = False) -> None:
        self.monthly_exists = monthly_exists
        self.exists_calls: list[str] = []

    async def exists(self, *, index: str, **_kw: Any) -> bool:
        self.exists_calls.append(index)
        return self.monthly_exists

    async def resolve_index(self, *, name: str, **_kw: Any) -> dict[str, Any]:
        day = datetime.now(tz=UTC) - timedelta(days=5)
        return {
            "indices": [
                {"name": f"{_ALIAS}-{day - timedelta(days=1):%Y.%m.%d}", "attributes": ["open"]},
                {"name": f"{_ALIAS}-{day:%Y.%m.%d}", "attributes": ["open"]},
            ],
            "aliases": [],
            "data_streams": [],
        }


def _shards(used: int, limit: int) -> dict[str, Any]:
    """The ``shards_capacity`` indicator as Elasticsearch 8.17 sends it.

    The indicator is red below 10 free shards and yellow below 20. Only a
    yellow or red indicator names ``current_used_shards``. A green one holds
    the limit alone. Measured on a scratch 8.17.4 with 15 of 1000 shards in use.
    """
    free = limit - used
    status = "red" if free < 10 else "yellow" if free < 20 else "green"
    data: dict[str, Any] = {"max_shards_in_cluster": limit}
    if status != "green":
        data["current_used_shards"] = used
    return {
        "cluster_name": "so-grid",
        "indicators": {
            "shards_capacity": {
                "status": status,
                "details": {"data": data, "frozen": {"max_shards_in_cluster": 3000}},
            }
        },
    }


class _ProdElastic(_StubElastic):
    """The grid of 2026-12-12 as the doctor sees it.

    The grant is whole, the monthly index is absent, the cluster holds 1000 of
    1000 shards, and the audit records stop five days ago.
    """

    def __init__(
        self,
        *,
        used: int = 1000,
        limit: int = 1000,
        monthly_exists: bool = False,
        health_exc: Exception | None = None,
    ) -> None:
        super().__init__(has_all_requested=True)
        self.indices = _ProdIndices(monthly_exists=monthly_exists)
        five_days_ago = datetime.now(tz=UTC) - timedelta(days=5)
        records = _chain(0, 4, GENESIS_PREV_HASH, five_days_ago)
        fake_es = _FakeES(records)
        self.health_calls: list[Any] = []

        async def _health_report(**kwargs: Any) -> dict[str, Any]:
            self.health_calls.append(kwargs)
            if health_exc is not None:
                raise health_exc
            return _shards(used, limit)

        self._client = SimpleNamespace(
            security=self._client.security,
            indices=self.indices,
            health_report=_health_report,
            search=fake_es.search,
        )


async def _seed_investigations(
    settings: Settings, n: int, *, run_class: str | None = None, is_synth_eval: bool = False
) -> None:
    engine = make_engine(settings)
    try:
        async with make_sessionmaker(engine)() as db:
            for i in range(n):
                inv = await inv_svc.create(db, alert_es_id=f"alert-{i}", started_by="auto-triage")
                if run_class is not None:
                    inv.run_class = run_class
                inv.is_synth_eval = is_synth_eval
            await db.commit()
    finally:
        await engine.dispose()


async def _seed_stopped_acks(settings: Settings, n: int) -> None:
    """Automatic acknowledges that the audit trail stopped, as the store records them."""
    from soc_ai.tools.write_exec import SYSTEMIC_AUDIT

    engine = make_engine(settings)
    try:
        async with make_sessionmaker(engine)() as db:
            for i in range(n):
                inv = await inv_svc.create(db, alert_es_id=f"stopped-{i}", started_by="auto-triage")
                payload = {"es_id": f"stopped-{i}", "success": False, "cause": SYSTEMIC_AUDIT}
                await inv_svc.add_event(db, inv.id, "auto_ack", payload)
            await db.commit()
    finally:
        await engine.dispose()


async def _run_doctor_on(
    tmp_path: Path, elastic: _StubElastic, *, stopped: int = 0
) -> list[doctor.CheckResult]:
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    _touch_fresh_feeds(settings)
    _touch_backup(settings)
    # The auto-triage of the last hours: each run wrote audit records, or tried to.
    await _seed_investigations(settings, 2)
    await _seed_stopped_acks(settings, stopped)
    listing = AsyncMock(return_value=([settings.analyst_model], None))
    probe = AsyncMock(return_value=_fitness("pass", "model passed all fitness checks"))
    with (
        patch("soc_ai.doctor.make_auth", return_value=_StubAuth()),
        patch("soc_ai.doctor.ElasticClient", return_value=elastic),
        patch("soc_ai.doctor.list_gateway_models", listing),
        patch("soc_ai.doctor.probe_model_fitness", probe),
        patch("soc_ai.doctor._classify_endpoint", return_value=("", "resolves and connects")),
        patch("soc_ai.doctor._read_proc_net", _fake_proc([_proc_line("127.0.0.1", 8443)])),
    ):
        return await run_doctor(settings)


async def test_the_doctor_fails_in_the_production_state(tmp_path: Path) -> None:
    """The negative control of 2026-12-12: the doctor must not exit 0 here.

    The store of production held the automatic acknowledges that the audit
    trail stopped. The store now keeps the cause of each one, and the audit
    chain row reads them as the evidence of failed audit writes.
    """
    results = await _run_doctor_on(tmp_path, _ProdElastic(), stopped=3)

    # The grant is whole, exactly as on production.
    assert _by_name(results, "audit write grant").status == "PASS"
    # Production printed "20 passed, 4 warnings, 0 failures" and exited 0.
    assert exit_code(results) == 1, [(r.name, r.status) for r in results if r.status != "PASS"]

    # The logger of today writes to the older daily index in this state, so
    # the row is a WARN with the words of the health leg (review 2026-12-12).
    # The logger of 1.6.1 had no fallback, and the FAIL comes from the chain.
    writes = _by_name(results, "audit writes")
    assert writes.status == "WARN", writes
    monthly = audit_index_name(_ALIAS, datetime.now(tz=UTC))
    assert f"no free shard to create the audit index {monthly}" in writes.detail
    assert "soc-ai writes the audit records to the older index" in writes.detail
    assert "1000 of 1000 shards" in writes.detail
    assert "consolidate-audit-indices.sh" in writes.hint

    chain = _by_name(results, "audit chain")
    assert chain.status == "FAIL", chain
    assert "the last 24 h hold no audit record" in chain.detail
    assert "3 actions" in chain.detail
    assert "A quiet day has none" not in chain.hint


async def test_the_production_state_with_no_audit_index_fails_on_the_writes_row(
    tmp_path: Path,
) -> None:
    """The second negative control: no index can take the next record."""
    elastic = _ProdElastic()

    async def _none(**_kw: Any) -> dict[str, Any]:
        return {"indices": [], "aliases": [], "data_streams": []}

    elastic.indices.resolve_index = _none  # type: ignore[method-assign]
    results = await _run_doctor_on(tmp_path, elastic)
    assert _by_name(results, "audit writes").status == "FAIL"
    assert exit_code(results) == 1


async def test_the_doctor_passes_when_the_monthly_index_exists(tmp_path: Path) -> None:
    settings = _doctor_settings(tmp_path)
    elastic = _ProdElastic(monthly_exists=True)
    with patch("soc_ai.doctor.ElasticClient", return_value=elastic):
        row = await doctor.check_audit_writes(settings)
    assert row.status == "PASS"
    assert elastic.health_calls == []  # no shard read when the index is there


async def test_the_doctor_passes_when_the_grid_has_room(tmp_path: Path) -> None:
    settings = _doctor_settings(tmp_path)
    with patch("soc_ai.doctor.ElasticClient", return_value=_ProdElastic(used=990)):
        row = await doctor.check_audit_writes(settings)
    assert row.status == "PASS"
    assert "10 free shards" in row.detail


async def test_the_doctor_prints_no_count_when_the_report_names_no_used_shards(
    tmp_path: Path,
) -> None:
    """Review 2026-12-12: a green indicator holds the limit and no used count.

    The row read the absent count as 0 and printed the limit, 1000, as the
    free count. The grid held 15 shards, so 985 were free.
    """
    settings = _doctor_settings(tmp_path)
    elastic = _ProdElastic(used=15)
    data = _shards(15, 1000)["indicators"]["shards_capacity"]["details"]["data"]
    assert "current_used_shards" not in data
    with patch("soc_ai.doctor.ElasticClient", return_value=elastic):
        row = await doctor.check_audit_writes(settings)
    assert row.status == "PASS"
    assert "1000 free" not in row.detail
    assert "The grid has free shards, so the next audit write creates it." in row.detail


async def test_the_doctor_warns_when_it_cannot_read_the_shard_count(tmp_path: Path) -> None:
    settings = _doctor_settings(tmp_path)
    denied = AuthorizationException("security_exception", meta=_meta(403), body={})
    with patch("soc_ai.doctor.ElasticClient", return_value=_ProdElastic(health_exc=denied)):
        row = await doctor.check_audit_writes(settings)
    assert row.status == "WARN"
    assert "monitor cluster privilege" in row.detail


async def test_the_server_record_of_the_fallback_joins_a_row_with_no_shard_count(
    tmp_path: Path,
) -> None:
    """Review 2026-12-12: the identity holds no monitor privilege, and the fallback writes.

    The grid refused the monthly index, and the server knows it. The row
    said only that soc-ai cannot tell whether the grid has a free shard.

    The joined row then held the record and the old row both: a known fact,
    and then a denial of it (review 2026-12-12, round 2). The row now gives
    the record and the reason that soc-ai cannot read the shard count.
    """
    settings = _doctor_settings(tmp_path)
    monthly = audit_index_name(_ALIAS, datetime.now(tz=UTC))
    record = AuditWriteHealth()
    record.note_ok()
    record.note_fallback("soc-ai-audit-2026.12.07", monthly)
    denied = AuthorizationException("security_exception", meta=_meta(403), body={})
    with patch("soc_ai.doctor.ElasticClient", return_value=_ProdElastic(health_exc=denied)):
        row = await doctor.check_audit_writes(settings, write_health=record)
    assert row.status == "WARN"
    assert row.detail.startswith(f"The grid has no free shard to create the audit index {monthly}.")
    assert "to the older index soc-ai-audit-2026.12.07." in row.detail
    assert "cannot tell whether the grid has a free shard" not in row.detail
    assert "does not exist yet" not in row.detail
    assert "soc-ai cannot read the shard count of the grid, because the ES identity" in row.detail
    assert "monitor cluster privilege" in row.detail
    assert "consolidate-audit-indices.sh" in row.hint


async def test_the_doctor_fails_with_no_index_to_fall_back_to(tmp_path: Path) -> None:
    settings = _doctor_settings(tmp_path)
    elastic = _ProdElastic()

    async def _none(**_kw: Any) -> dict[str, Any]:
        return {"indices": [], "aliases": [], "data_streams": []}

    elastic.indices.resolve_index = _none  # type: ignore[method-assign]
    with patch("soc_ai.doctor.ElasticClient", return_value=elastic):
        row = await doctor.check_audit_writes(settings)
    assert row.status == "FAIL"
    assert "No older audit index exists" in row.detail
    assert "Each acknowledge, escalation and comment stops" in row.detail


async def test_the_server_record_fails_the_row_whatever_the_grid_says(tmp_path: Path) -> None:
    """In the server, the write record wins: the index exists, the writes fail."""
    settings = _doctor_settings(tmp_path)
    record = AuditWriteHealth()
    for _ in range(4):
        record.note_failure("auth", aborted=True)
    with patch("soc_ai.doctor.ElasticClient", return_value=_ProdElastic(monthly_exists=True)):
        row = await doctor.check_audit_writes(settings, write_health=record)
    assert row.status == "FAIL"
    assert "The last 4 audit writes failed." in row.detail
    assert "refused the ES identity" in row.detail


async def test_a_quiet_day_stays_info(tmp_path: Path) -> None:
    """The positive control: no work in the store, no record, no alarm."""
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    verify = AsyncMock(return_value=_result(records_verified=0, first_seq=None, last_seq=None))
    with patch("soc_ai.audit.verify.verify_audit_chain", verify):
        row = await doctor.check_audit_chain(settings)
    assert row.status == "INFO"
    assert "Nothing to verify" in row.detail


async def test_a_rule_prior_copy_is_no_audited_work(tmp_path: Path) -> None:
    """A rule-prior investigation writes no audit record, so it proves nothing."""
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    await _seed_investigations(settings, 3, run_class="rule_prior")
    verify = AsyncMock(return_value=_result(records_verified=0, first_seq=None, last_seq=None))
    with patch("soc_ai.audit.verify.verify_audit_chain", verify):
        row = await doctor.check_audit_chain(settings)
    assert row.status == "INFO"


async def test_an_eval_investigation_is_no_audited_work(tmp_path: Path) -> None:
    """The journey eval records investigations with no audit logger, by design."""
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    await _seed_investigations(settings, 3, is_synth_eval=True)
    verify = AsyncMock(return_value=_result(records_verified=0, first_seq=None, last_seq=None))
    with patch("soc_ai.audit.verify.verify_audit_chain", verify):
        row = await doctor.check_audit_chain(settings)
    assert row.status == "INFO"


async def test_an_empty_day_with_failed_server_writes_fails(tmp_path: Path) -> None:
    settings = _doctor_settings(tmp_path)
    await _migrate(settings)
    record = AuditWriteHealth()
    record.note_failure("shard_limit", aborted=True)
    verify = AsyncMock(return_value=_result(records_verified=0, first_seq=None, last_seq=None))
    with patch("soc_ai.audit.verify.verify_audit_chain", verify):
        row = await doctor.check_audit_chain(settings, write_health=record)
    assert row.status == "FAIL"
    assert "failed in that time" in row.detail
    # Review 2026-12-12, round 3: the row repeated 4 to 5 sentences of the
    # audit writes row above it. It keeps its own fact and points there.
    assert record.describe() not in row.detail
    assert "The last 1 audit write failed." not in row.detail
    assert row.detail.endswith("See the audit writes check.")


# ── the scheduled chain check and the one alarm ───────────────────────────────


async def _watch_iterations(
    monkeypatch: pytest.MonkeyPatch, app: Any, settings: Any, n: int = 1
) -> list[float]:
    """Run the watch loop of the audit writes for *n* wakes. The waits it asked for."""
    waits: list[float] = []
    real_sleep = asyncio.sleep

    async def _sleep(seconds: float) -> None:
        waits.append(seconds)
        if len(waits) > n:
            raise asyncio.CancelledError()

    monkeypatch.setattr(_main.asyncio, "sleep", _sleep)
    try:
        with contextlib.suppress(asyncio.CancelledError):
            await _main._audit_write_watch_loop(app, settings)
    finally:
        monkeypatch.setattr(_main.asyncio, "sleep", real_sleep)
    return waits


def _failing_record(*, failures: int, for_s: float) -> AuditWriteHealth:
    start = datetime.now(UTC) - timedelta(seconds=for_s)
    clock = {"t": start}
    record = AuditWriteHealth(clock=lambda: clock["t"])
    for _ in range(failures):
        record.note_failure("shard_limit", aborted=True)
    clock["t"] = datetime.now(UTC)
    record.clock = lambda: datetime.now(UTC)
    return record


async def test_an_empty_window_with_failed_writes_is_not_intact(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from soc_ai.api.webui.routes_config import _get_audit_verify_status

    audit = SimpleNamespace(write_health=_failing_record(failures=2, for_s=60))
    app = _app(audit)
    _patch_verify(monkeypatch, [_result(records_verified=0, first_seq=None, last_seq=None)])
    monkeypatch.setattr("soc_ai.notify.fire_safe", _noop_fire)
    with caplog.at_level(logging.WARNING, logger="soc_ai.main"):
        await _run_iterations(monkeypatch, app, _loop_settings())

    status = _get_audit_verify_status(app.state)
    assert status.last_outcome == "writes_failing"
    assert any("cannot call the trail intact" in r.getMessage() for r in caplog.records)


# Review 2026-12-12, round 3, states F and C: the check ran 300 s after the
# start, on a grid with no audit index. It verified 0 records and recorded
# "intact". The jobs row read "The last check found the chain intact." for a
# day, while the audit writes failed. An empty window proves nothing.


async def test_an_empty_window_with_no_failed_write_is_empty_and_never_intact(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from soc_ai.api.webui.routes_config import _get_audit_verify_status

    audit = SimpleNamespace(write_health=AuditWriteHealth())
    app = _app(audit)
    _patch_verify(monkeypatch, [_result(records_verified=0, first_seq=None, last_seq=None)])
    with caplog.at_level(logging.INFO, logger="soc_ai.main"):
        await _run_iterations(monkeypatch, app, _loop_settings())
    assert _get_audit_verify_status(app.state).last_outcome == "empty"
    assert any(
        "The audit index holds no record for the window." in r.getMessage() for r in caplog.records
    )
    assert not any("audit chain verified" in r.getMessage() for r in caplog.records)


async def test_an_empty_window_with_a_blocked_outlook_is_writes_failing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No write failed yet, and the facts of the start say that no write can land."""
    from soc_ai.api.webui.routes_config import _get_audit_verify_status

    record = AuditWriteHealth()
    record.note_outlook("blocked", "The grid has no free shard to create the audit index.")
    app = _app(SimpleNamespace(write_health=record))
    _patch_verify(monkeypatch, [_result(records_verified=0, first_seq=None, last_seq=None)])
    await _run_iterations(monkeypatch, app, _loop_settings())
    assert _get_audit_verify_status(app.state).last_outcome == "writes_failing"


async def test_the_check_of_an_empty_window_runs_again_after_a_write_lands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The row said "Failed" for a day after the writes landed again."""
    from soc_ai.api.webui.routes_config import _get_audit_verify_status

    record = _failing_record(failures=2, for_s=60)
    app = _app(SimpleNamespace(write_health=record))
    seen = _patch_verify(
        monkeypatch,
        [
            _result(records_verified=0, first_seq=None, last_seq=None),
            _result(),
        ],
    )
    await _run_iterations(monkeypatch, app, _loop_settings())
    status = _get_audit_verify_status(app.state)
    assert status.last_outcome == "writes_failing"
    # A second wake with no landed write runs no check: the interval holds.
    await _run_iterations(monkeypatch, app, _loop_settings())
    assert len(seen["calls"]) == 1
    record.note_ok()
    await _run_iterations(monkeypatch, app, _loop_settings())
    assert len(seen["calls"]) == 2
    assert status.last_outcome == "intact"


async def test_negative_control_a_window_with_records_is_intact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from soc_ai.api.webui.routes_config import _get_audit_verify_status

    app = _app(SimpleNamespace(write_health=AuditWriteHealth()))
    _patch_verify(monkeypatch, [_result()])
    await _run_iterations(monkeypatch, app, _loop_settings())
    assert _get_audit_verify_status(app.state).last_outcome == "intact"


async def test_a_sustained_failure_raises_one_alarm_and_clears_on_a_landed_write(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from soc_ai.api.webui.routes_config import _get_audit_verify_status
    from soc_ai.api.webui.routes_meta import _audit_write_notifications

    record = _failing_record(failures=5, for_s=SUSTAINED_FOR_S + 60)
    app = _app(SimpleNamespace(write_health=record))
    fired: list[Any] = []

    async def _fire_safe(event: Any, _settings: Any, _audit: Any = None) -> None:
        fired.append(event)

    monkeypatch.setattr("soc_ai.notify.fire_safe", _fire_safe)
    settings = _loop_settings(audit_verify_schedule_enabled=False, audit_fail_closed=True)
    with caplog.at_level(logging.INFO, logger="soc_ai.main"):
        # Three wakes in one series: one alarm, one webhook, one ERROR line.
        await _watch_iterations(monkeypatch, app, settings, n=3)

    assert len(fired) == 1
    assert fired[0].kind == "audit_write_failing"
    assert fired[0].severity == "critical"
    assert "Each acknowledge, escalation and comment stops" in fired[0].body
    errors = [r for r in caplog.records if "AUDIT WRITES FAILING" in r.getMessage()]
    assert len(errors) == 1
    assert errors[0].levelno == logging.ERROR

    status = _get_audit_verify_status(app.state)
    assert status.write_alarm is not None
    request = SimpleNamespace(app=SimpleNamespace(state=app.state))
    app.state.settings = settings
    rows = _audit_write_notifications(request)  # type: ignore[arg-type]
    assert len(rows) == 1
    assert rows[0].tone == "danger"
    assert rows[0].id == f"audit-writes-failing:{status.write_alarm['since']}"

    caplog.clear()
    with caplog.at_level(logging.INFO, logger="soc_ai.main"):
        # The first write that lands clears the alarm at once, with no wake.
        record.note_ok()
    assert status.write_alarm is None
    assert _audit_write_notifications(request) == []  # type: ignore[arg-type]
    assert any("The audit writes succeed again" in r.getMessage() for r in caplog.records)
    # A wake after it finds nothing to clear, and logs no second line.
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="soc_ai.main"):
        await _watch_iterations(monkeypatch, app, settings, n=1)
    assert not [r for r in caplog.records if "succeed again" in r.getMessage()]


@pytest.mark.parametrize(("failures", "for_s"), [(1, 600), (2, 30)])
async def test_a_short_series_raises_no_alarm(
    monkeypatch: pytest.MonkeyPatch, failures: int, for_s: float
) -> None:
    """One failure, or two failures half a minute old, are no sustained failure."""
    from soc_ai.api.webui.routes_config import _get_audit_verify_status

    app = _app(SimpleNamespace(write_health=_failing_record(failures=failures, for_s=for_s)))
    fired: list[Any] = []

    async def _fire_safe(event: Any, _settings: Any, _audit: Any = None) -> None:
        fired.append(event)

    monkeypatch.setattr("soc_ai.notify.fire_safe", _fire_safe)
    await _watch_iterations(
        monkeypatch, app, _loop_settings(audit_verify_schedule_enabled=False), n=2
    )
    assert fired == []
    assert _get_audit_verify_status(app.state).write_alarm is None


async def test_the_alarm_comes_about_a_minute_after_the_first_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The hermetic walk of 2026-12-12: 9 min 46 s from the first failed write to the row.

    The watcher woke each 300 s with the chain check, and a series needed 3
    writes and 300 s. Two failed writes a minute apart are now a sustained
    failure, and the watcher wakes each 30 s.
    """
    from soc_ai.api.webui.routes_config import _get_audit_verify_status

    app = _app(SimpleNamespace(write_health=_failing_record(failures=2, for_s=61)))
    monkeypatch.setattr("soc_ai.notify.fire_safe", _noop_fire)
    waits = await _watch_iterations(
        monkeypatch, app, _loop_settings(audit_verify_schedule_enabled=False), n=1
    )
    assert waits[0] == 30
    assert _get_audit_verify_status(app.state).write_alarm is not None


def test_the_bell_row_reads_the_live_write_record() -> None:
    """A slot that no landed write cleared yet gives no row once the series ended."""
    from soc_ai.api.webui.routes_meta import _audit_write_notifications

    record = _failing_record(failures=2, for_s=120)
    slot = SimpleNamespace(write_alarm={"since": "2026-12-12T22:29:17+00:00", "failure": "x"})
    state = SimpleNamespace(
        _audit_verify_status=slot, audit=SimpleNamespace(write_health=record), settings=None
    )
    request = SimpleNamespace(app=SimpleNamespace(state=state))
    assert len(_audit_write_notifications(request)) == 1  # type: ignore[arg-type]
    record.consecutive_failures = 0  # a write landed, and no listener ran
    assert _audit_write_notifications(request) == []  # type: ignore[arg-type]


async def test_the_demo_raises_no_write_alarm(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The demo has no grid, so its failed writes are expected, as on the health leg."""
    from soc_ai.api.webui.routes_config import _get_audit_verify_status

    app = _app(
        SimpleNamespace(write_health=_failing_record(failures=5, for_s=SUSTAINED_FOR_S + 60))
    )
    fired: list[Any] = []

    async def _fire_safe(event: Any, _settings: Any, _audit: Any = None) -> None:
        fired.append(event)

    monkeypatch.setattr("soc_ai.notify.fire_safe", _fire_safe)
    settings = _loop_settings(audit_verify_schedule_enabled=False, soc_ai_demo=True)
    with caplog.at_level(logging.INFO, logger="soc_ai.main"):
        await _watch_iterations(monkeypatch, app, settings, n=2)
    assert fired == []
    assert _get_audit_verify_status(app.state).write_alarm is None
    assert not [r for r in caplog.records if "AUDIT WRITES FAILING" in r.getMessage()]


def test_a_flapping_grid_sends_one_write_alarm_an_hour(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each series of failures is a new alarm, but the webhook keeps the hourly dedup.

    A grid that flaps starts a new series at each wake of the watcher. With
    the start of the series in the dedup entity, that could send twelve
    critical webhooks in an hour.
    """
    from collections import OrderedDict

    from soc_ai import notify

    monkeypatch.setattr(notify, "_dedup_seen", OrderedDict())
    on = SimpleNamespace(notify_on_audit_chain_break=True)
    now = datetime(2026, 12, 12, 10, 5, tzinfo=UTC)
    sent = []
    for minute in (0, 10, 20):
        event = notify.event_for_audit_writes_failing(
            since=(now + timedelta(minutes=minute)).isoformat(),
            failure="The grid has no free shard to create the audit index.",
            detail="The last 3 audit writes failed.",
            fail_closed=True,
            settings=on,
        )
        assert event is not None
        sent.append(notify._dedup_should_send(event, now=now + timedelta(minutes=minute)))
    assert sent == [True, False, False]


def test_the_write_alarm_follows_the_audit_chain_toggle() -> None:
    from soc_ai import notify

    args: dict[str, Any] = {
        "since": "2026-12-07T10:00:00+00:00",
        "failure": "The grid has no free shard to create the audit index.",
        "detail": "The last 5 audit writes failed.",
        "fail_closed": True,
    }
    off = SimpleNamespace(notify_on_audit_chain_break=False)
    assert notify.event_for_audit_writes_failing(**args, settings=off) is None
    on = SimpleNamespace(notify_on_audit_chain_break=True)
    event = notify.event_for_audit_writes_failing(**args, settings=on)
    assert event is not None
    assert notify._trigger_enabled(on, event.kind) is True


def test_the_demo_states_its_audit_line_in_whole_sentences() -> None:
    from soc_ai.api.webui.routes_meta import _audit_component

    leg = _audit_component(SimpleNamespace(), _loop_settings(soc_ai_demo=True))
    assert leg is not None
    assert leg["detail"] == "This is the demo. soc-ai writes no audit record to a grid."
